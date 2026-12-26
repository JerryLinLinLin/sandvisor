#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"
#include "sv_atomics.h"
#include "sv_crt_runtime.h"
#include "sv_module_hooks.h"
#include "sv_ntapi.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_seh.h"
#include "sv_syscall_ic.h"
#include "sv_tlv_encoder.h"
#include "sv_trampoline.h"

// MSVC linker-synthesized base address of this PE image (zero IAT/OS calls, unspoofable).
extern IMAGE_DOS_HEADER __ImageBase;

typedef struct SvPeNtHeaderPrefix {
  DWORD signature;
  IMAGE_FILE_HEADER file_header;
} SvPeNtHeaderPrefix;

_Static_assert(sizeof(SvPeNtHeaderPrefix) == offsetof(IMAGE_NT_HEADERS, OptionalHeader),
               "SvPeNtHeaderPrefix size must match Signature + IMAGE_FILE_HEADER");

enum {
  kSvMinOptHeaderForSecurityDir =
      (int)(offsetof(IMAGE_OPTIONAL_HEADER, DataDirectory) +
            ((IMAGE_DIRECTORY_ENTRY_SECURITY + 1u) * sizeof(IMAGE_DATA_DIRECTORY))),
};

#if defined(_M_AMD64)
_Static_assert(kSvMinOptHeaderForSecurityDir == 152,
               "PE32+ OptionalHeader prefix through Security Directory must be 152 bytes");
#else
_Static_assert(kSvMinOptHeaderForSecurityDir == 136,
               "PE32 OptionalHeader prefix through Security Directory must be 136 bytes");
#endif

static volatile uint32_t g_dll_attach_verified = 0u;
static volatile uint32_t g_hook_initialized = 0u;

NTSTATUS NTAPI SvHookInit(_Inout_ SvBootstrapBlock* block);

// Fail-closed check ensuring this DLL never executes while still carrying an embedded Authenticode
// signature (host copies are signed only for distribution/Store verification and are stripped in
// memory by PeAuthenticodeStripper before guest deployment). Marked noinline so its ~360B stack
// frame stays isolated from SvHookInit (preserving the zero-__chkstk Release MAP gate).
__declspec(noinline) static bool IsSelfImageUnsigned(_In_ const void* module_base) {
  if (module_base == NULL) {
    return false;
  }

  IMAGE_DOS_HEADER dos = {0};
  if (!SvSafeCopyBytes(&dos, module_base, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE) {
    return false;
  }
  if (dos.e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || dos.e_lfanew > 0x4000) {
    return false;
  }

  const uintptr_t base_va = (uintptr_t)module_base;
  const uintptr_t max_va = ~(uintptr_t)0u;
  const size_t nt_off = (size_t)(uint32_t)dos.e_lfanew;
  if (nt_off > (max_va - base_va)) {
    return false;
  }

  const size_t opt_off = nt_off + sizeof(SvPeNtHeaderPrefix);
  if (opt_off < nt_off || opt_off > (max_va - base_va)) {
    return false;
  }
  if ((size_t)kSvMinOptHeaderForSecurityDir > (max_va - (base_va + opt_off))) {
    return false;
  }

  const uint8_t* const base = (const uint8_t*)module_base;
  SvPeNtHeaderPrefix nt_prefix = {0};
  if (!SvSafeCopyBytes(&nt_prefix, base + nt_off, sizeof(nt_prefix)) ||
      nt_prefix.signature != IMAGE_NT_SIGNATURE) {
    return false;
  }

#if defined(_M_AMD64)
  if (nt_prefix.file_header.Machine != IMAGE_FILE_MACHINE_AMD64) {
    return false;
  }
#else
  if (nt_prefix.file_header.Machine != IMAGE_FILE_MACHINE_I386) {
    return false;
  }
#endif

  if (nt_prefix.file_header.SizeOfOptionalHeader < (WORD)kSvMinOptHeaderForSecurityDir) {
    return false;
  }

  IMAGE_OPTIONAL_HEADER opt = {0};
  if (!SvSafeCopyBytes(&opt, base + opt_off, (size_t)kSvMinOptHeaderForSecurityDir)) {
    return false;
  }

#if defined(_M_AMD64)
  if (opt.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    return false;
  }
#else
  if (opt.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
    return false;
  }
#endif

  if (opt.SizeOfImage < 0x1000u) {
    return false;
  }

  const uintptr_t self_fn_va = (uintptr_t)&SvHookInit;
  if (self_fn_va < base_va || (self_fn_va - base_va) >= (uintptr_t)opt.SizeOfImage) {
    return false;
  }

  const size_t min_headers = opt_off + (size_t)kSvMinOptHeaderForSecurityDir;
  if ((size_t)opt.SizeOfHeaders < min_headers || opt.SizeOfHeaders > opt.SizeOfImage) {
    return false;
  }

  if (opt.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_SECURITY ||
      opt.NumberOfRvaAndSizes > IMAGE_NUMBEROF_DIRECTORY_ENTRIES) {
    return false;
  }

  // DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY].VirtualAddress is a raw file offset to the
  // unmapped EOF WIN_CERTIFICATE overlay (never an RVA); inspect the 8-byte header entry only.
  const IMAGE_DATA_DIRECTORY sec_dd = opt.DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY];
  return sec_dd.VirtualAddress == 0u && sec_dd.Size == 0u;
}

// Loader-Lock-safe DllMain with fail-closed Authenticode self-refusal.
// All ring mapping and hook installation happens outside LdrpLoaderLock in SvHookInit.
_Use_decl_annotations_ BOOL WINAPI SvDllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH) {
    const void* const self_base = (const void*)&__ImageBase;
    if ((const void*)instance != self_base || !IsSelfImageUnsigned(self_base)) {
      return FALSE;
    }
    (void)LdrDisableThreadCalloutsForDll((PVOID)instance);
    SvModuleHooksSetSelfModule((PVOID)instance);
    SvAtomicStoreU32(&g_dll_attach_verified, 1u);
  }
  return TRUE;
}

static void PinSelfModuleOutsideLoaderLock(void) {
  PVOID const self_base = (PVOID)&__ImageBase;

  UNICODE_STRING ntdll_name = {0};
  RtlInitUnicodeString(&ntdll_name, L"ntdll.dll");
  PVOID ntdll_base = NULL;
  if (!NT_SUCCESS(LdrGetDllHandle(NULL, NULL, &ntdll_name, &ntdll_base)) || ntdll_base == NULL) {
    return;
  }

  SvPeExportInfo nt_exp = {0};
  if (!SvPeGetExportInfo(ntdll_base, &nt_exp)) {
    return;
  }

  SvLdrAddRefDllFn add_ref_fn =
      (SvLdrAddRefDllFn)SvPeResolveExport(ntdll_base, &nt_exp, "LdrAddRefDll");
  if (add_ref_fn != NULL) {
    (void)add_ref_fn(0x1u /* LDR_ADDREF_DLL_PIN */, self_base);
  }
}

// Ordinal-1 initialization entry invoked by the 3-arg W^X APC bootstrap stub
// strictly AFTER LdrLoadDll returns and releases LdrpLoaderLock.
NTSTATUS NTAPI SvHookInit(_Inout_ SvBootstrapBlock* block) {
  const void* const self_base = (const void*)&__ImageBase;
  if (SvAtomicLoadU32(&g_dll_attach_verified) == 0u || SvModuleHooksGetSelfModule() != self_base ||
      !IsSelfImageUnsigned(self_base)) {
    return STATUS_ACCESS_DENIED;
  }

  if (block == NULL) {
    return STATUS_INVALID_PARAMETER;
  }
  if (block->magic != kSvBootstrapMagic || block->version != kSvHookAbiVersion ||
      block->struct_size != sizeof(SvBootstrapBlock)) {
    return STATUS_INVALID_PARAMETER;
  }

  if (SvAtomicCompareExchangeU32(&g_hook_initialized, 1u, 0u) != 0u) {
    block->out_status = (int32_t)STATUS_ALREADY_INITIALIZED;
    return STATUS_ALREADY_INITIALIZED;
  }

  PVOID const saved_stub_base = (PVOID)(uintptr_t)block->self_stub_base;
  const bool should_free_block = (saved_stub_base != NULL && (((uintptr_t)block & 0xFFFu) == 0u));
  const bool is_late_attach = (block->init_flags & kSvBootstrapFlagLateAttach) != 0u;

  SvReentrancyInit();

  NTSTATUS status = SvRingInit(block);
  if (!NT_SUCCESS(status)) {
    if (should_free_block) {
      RtlSecureZeroMemory(block, sizeof(*block));
      PVOID blk = (PVOID)block;
      SIZE_T zero_sz = 0u;
      (void)NtFreeVirtualMemory(SV_NT_CURRENT_PROCESS, &blk, &zero_sz, MEM_RELEASE);
    } else {
      block->out_status = (int32_t)status;
    }
    return status;
  }

  // Wipe bootstrap block immediately after SvRingInit succeeds; defer MEM_RELEASE until after
  // SvHooksInstallAll so 32-bit WoW64 bottom-up trampoline slab allocation does not reuse
  // remoteBlock's VA before HookInitialized is observed.
  if (should_free_block) {
    RtlSecureZeroMemory(block, sizeof(*block));
  }

  // Pin our own DLL outside Loader Lock so FreeLibrary / LdrUnloadDll can never unmap our image
  // while inline detours are active.
  PinSelfModuleOutsideLoaderLock();

  SvTrampolineSetLateAttachMode(is_late_attach);
  SvSyscallIcSetLateAttachMode(is_late_attach);
  SvSyscallIcInitProcessIdentity();

  status = SvTrampolineEngineInit();
  if (!NT_SUCCESS(status)) {
    if (should_free_block) {
      PVOID blk = (PVOID)block;
      SIZE_T zero_sz = 0u;
      (void)NtFreeVirtualMemory(SV_NT_CURRENT_PROCESS, &blk, &zero_sz, MEM_RELEASE);
    }
    SvRingSetInitResult(status, 0u);
    SvArmPendingFreeStub(saved_stub_base, SvGetCurrentThreadId(), NULL);
    return status;
  }

  // Under Late-Attach, duplicate a SYNCHRONIZE handle to this ephemeral bootstrap thread BEFORE
  // installing hooks so SvReentrancyEnter can safely release the bootstrap stub page from any
  // hooked thread once this thread has exited.
  HANDLE late_boot_thread = NULL;
  if (is_late_attach && saved_stub_base != NULL) {
    if (!NT_SUCCESS(NtDuplicateObject(SV_NT_CURRENT_PROCESS, SV_NT_CURRENT_THREAD,
                                      SV_NT_CURRENT_PROCESS, &late_boot_thread, SYNCHRONIZE, 0u,
                                      0u))) {
      late_boot_thread = NULL;
    }
  }

  uint32_t installed_count = 0u;
  status = SvHooksInstallAll(&installed_count);
  if (NT_SUCCESS(status)) {
    (void)SvSyscallIcInit();
  }
  if (!NT_SUCCESS(status) || installed_count == 0u) {
    if (late_boot_thread != NULL) {
      (void)NtClose(late_boot_thread);
      late_boot_thread = NULL;
    }
  }
  SvRingSetInitResult(status, installed_count);

  if (should_free_block) {
    PVOID blk = (PVOID)block;
    SIZE_T zero_sz = 0u;
    (void)NtFreeVirtualMemory(SV_NT_CURRENT_PROCESS, &blk, &zero_sz, MEM_RELEASE);
  }

  if (NT_SUCCESS(status)) {
    const uint32_t arch = (sizeof(void*) == 8u) ? 64u : 32u;
    const uint64_t arch_and_hooks = ((uint64_t)arch << 32) | (uint64_t)installed_count;
    SvTlvBuilder tlv;
    SvTlvInit(&tlv);
    (void)SvTlvAddU32(&tlv, 0u, arch);
    (void)SvTlvAddU32(&tlv, 1u, installed_count);
    (void)SvRingPublishApiEventTlv(kSvApiHookInitialized, kSvApiCatLifecycle, tlv.flags,
                                   (int32_t)STATUS_SUCCESS, (uint32_t)kSvCallerTrustSystemUi, 0u,
                                   arch_and_hooks, tlv.buf, tlv.len, NULL, 0u);
  }

  SvArmPendingFreeStub(saved_stub_base, SvGetCurrentThreadId(), late_boot_thread);
  return status;
}
