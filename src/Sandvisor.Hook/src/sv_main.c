#include <stdbool.h>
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
#include "sv_syscall_ic.h"
#include "sv_tlv_encoder.h"
#include "sv_trampoline.h"

static volatile uint32_t g_hook_initialized = 0u;

// Pure no-op Loader-Lock-safe DllMain.
// All ring mapping and hook installation happens outside LdrpLoaderLock in SvHookInit.
_Use_decl_annotations_ BOOL WINAPI SvDllMain(HINSTANCE instance, DWORD reason, LPVOID reserved) {
  (void)reserved;
  if (reason == DLL_PROCESS_ATTACH) {
    (void)LdrDisableThreadCalloutsForDll((PVOID)instance);
    SvModuleHooksSetSelfModule((PVOID)instance);
  }
  return TRUE;
}

NTSTATUS NTAPI SvHookInit(_Inout_ SvBootstrapBlock* block);

static void PinSelfModuleOutsideLoaderLock(void) {
  PVOID self_base = SvModuleHooksGetSelfModule();
  if (self_base == NULL) {
    (void)RtlPcToFileHeader((PVOID)(uintptr_t)&SvHookInit, &self_base);
    if (self_base != NULL) {
      SvModuleHooksSetSelfModule(self_base);
    }
  }
  if (self_base == NULL) {
    return;
  }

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
