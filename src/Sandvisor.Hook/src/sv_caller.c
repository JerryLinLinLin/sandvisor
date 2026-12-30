#include "sv_caller.h"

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
#include "sv_seh.h"

enum {
  kSvCallerCacheSize = 128u,
  kSvCallerCacheNameCap = 64u,
  kSvCallerClrJitAllocSlots = 32u,
};

_Static_assert((kSvCallerCacheSize & (kSvCallerCacheSize - 1u)) == 0u,
               "kSvCallerCacheSize must be a power of 2");
_Static_assert((kSvCallerClrJitAllocSlots & (kSvCallerClrJitAllocSlots - 1u)) == 0u,
               "kSvCallerClrJitAllocSlots must be a power of 2");

typedef struct SvCallerCacheEntry {
  volatile uint32_t seq;  // Seqlock generation: even = stable, odd = writer active
  uint32_t trust_tier;
  uintptr_t base_va;
  uintptr_t end_va;  // base_va + SizeOfImage (0 = empty/invalidated)
  uint16_t module_len;
  uint8_t is_thunk;
  uint8_t clr_engine_kind;
  char basename[kSvCallerCacheNameCap];
} SvCallerCacheEntry;

static uintptr_t g_self_base = 0u;
static size_t g_self_size = 0u;

static SvCallerCacheEntry g_caller_cache[kSvCallerCacheSize];
static volatile uint32_t g_caller_cache_next_slot = 0u;
static volatile uint32_t g_caller_cache_write_lock = 0u;
static volatile uint32_t g_unload_generation = 0u;

static volatile uint64_t g_clr_jit_alloc_bases[kSvCallerClrJitAllocSlots];
static volatile uint32_t g_clr_jit_alloc_cursor = 0u;
static volatile uint32_t g_clr_jit_alloc_count = 0u;
static volatile uint32_t g_clr_jit_write_lock = 0u;

bool SvCallerHasClrJitAllocBases(void) {
  return SvAtomicLoadU32(&g_clr_jit_alloc_count) != 0u;
}

_Use_decl_annotations_ bool SvCallerIsClrJitAllocBase(uint64_t alloc_base) {
  if (alloc_base < 0x10000ULL || SvAtomicLoadU32(&g_clr_jit_alloc_count) == 0u) {
    return false;
  }
  for (uint32_t i = 0u; i < kSvCallerClrJitAllocSlots; ++i) {
    if (SvAtomicLoadU64(&g_clr_jit_alloc_bases[i]) == alloc_base) {
      return true;
    }
  }
  return false;
}

// Maintains strict invariant `g_clr_jit_alloc_count >= live_nonzero_slots` under a leaf
// writer lock so lock-free readers (SvCallerIsClrJitAllocBase) never observe transient zero
// counts or missed revocations, and concurrent inserts never allocate duplicate slots.
_Use_decl_annotations_ void SvCallerRegisterClrJitAllocBase(const void* alloc_base) {
  const uint64_t base_va = (uint64_t)(uintptr_t)alloc_base;
  if (base_va < 0x10000ULL) {
    return;
  }

  while (SvAtomicCompareExchangeU32(&g_clr_jit_write_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }

  uint32_t empty_idx = kSvCallerClrJitAllocSlots;
  bool exists = false;
  for (uint32_t i = 0u; i < kSvCallerClrJitAllocSlots; ++i) {
    const uint64_t cur = SvAtomicLoadU64(&g_clr_jit_alloc_bases[i]);
    if (cur == base_va) {
      exists = true;
      break;
    }
    if (empty_idx == kSvCallerClrJitAllocSlots && cur == 0u) {
      empty_idx = i;
    }
  }

  if (!exists) {
    if (empty_idx < kSvCallerClrJitAllocSlots) {
      (void)SvAtomicIncrementU32(&g_clr_jit_alloc_count);
      SvAtomicMemoryBarrier();
      SvAtomicStoreU64(&g_clr_jit_alloc_bases[empty_idx], base_va);
    } else {
      const uint32_t slot = (SvAtomicIncrementU32(&g_clr_jit_alloc_cursor) - 1u) &
                            (kSvCallerClrJitAllocSlots - 1u);
      SvAtomicStoreU64(&g_clr_jit_alloc_bases[slot], base_va);
    }
  }

  SvAtomicStoreU32(&g_clr_jit_write_lock, 0u);
}

_Use_decl_annotations_ void SvCallerRevokeClrJitAllocBase(const void* alloc_base) {
  const uint64_t base_va = (uint64_t)(uintptr_t)alloc_base;
  if (base_va < 0x10000ULL || SvAtomicLoadU32(&g_clr_jit_alloc_count) == 0u) {
    return;
  }

  while (SvAtomicCompareExchangeU32(&g_clr_jit_write_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }

  for (uint32_t i = 0u; i < kSvCallerClrJitAllocSlots; ++i) {
    if (SvAtomicLoadU64(&g_clr_jit_alloc_bases[i]) == base_va) {
      SvAtomicStoreU64(&g_clr_jit_alloc_bases[i], 0u);
      SvAtomicMemoryBarrier();
      (void)SvAtomicDecrementU32(&g_clr_jit_alloc_count);
    }
  }

  SvAtomicStoreU32(&g_clr_jit_write_lock, 0u);
}

static void LockCallerCacheWriters(void) {
  while (SvAtomicCompareExchangeU32(&g_caller_cache_write_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
}

static void UnlockCallerCacheWriters(void) {
  SvAtomicStoreU32(&g_caller_cache_write_lock, 0u);
}

_Use_decl_annotations_ void SvCallerSetSelfModule(const void* module_base, size_t image_size) {
  g_self_base = (uintptr_t)module_base;
  g_self_size = image_size;
}

_Use_decl_annotations_ void SvCallerInvalidateModule(const void* module_base) {
  if (module_base == NULL) {
    return;
  }
  const uintptr_t target_base = (uintptr_t)module_base;

  LockCallerCacheWriters();
  (void)SvAtomicIncrementU32(&g_unload_generation);
  for (uint32_t i = 0u; i < kSvCallerCacheSize; ++i) {
    SvCallerCacheEntry* e = &g_caller_cache[i];
    if (e->base_va == target_base) {
      const uint32_t seq = SvAtomicLoadU32(&e->seq);
      SvAtomicStoreU32(&e->seq, seq + 1u);
      SvAtomicMemoryBarrier();
      e->base_va = 0u;
      e->end_va = 0u;
      e->module_len = 0u;
      e->is_thunk = 0u;
      e->clr_engine_kind = 0u;
      e->trust_tier = (uint32_t)kSvCallerTrustApp;
      SvAtomicStoreU32(&e->seq, seq + 2u);
    }
  }
  UnlockCallerCacheWriters();
}

static bool IsSelfAddress(_In_opt_ const void* addr) {
  if (addr == NULL || g_self_base == 0u || g_self_size == 0u) {
    return false;
  }
  const uintptr_t va = (uintptr_t)addr;
  return va >= g_self_base && (va - g_self_base) < g_self_size;
}

static bool IsExecutableProtection(_In_ DWORD protect) {
  const DWORD base = protect & 0xFFu;
  return base == PAGE_EXECUTE || base == PAGE_EXECUTE_READ || base == PAGE_EXECUTE_READWRITE ||
         base == PAGE_EXECUTE_WRITECOPY;
}

static bool IsForwardingThunkBasename(_In_reads_(len) const char* base, _In_ size_t len) {
  // Never stack-walk when the immediate caller is ntdll.dll: ntdll internal paths
  // (e.g. LdrpProtectMrdata / LdrpInsertModuleToInvertedFunctionTable) hold non-reentrant
  // SRWLocks that RtlCaptureStackBackTrace -> RtlLookupFunctionEntry would self-deadlock on.
  // Include Windows AppCompat shim DLLs (apphelp/aclayers/acgenral) so unmanifested WoW64/x64
  // callers shimmed by Windows (e.g. user32!EnumWindows) unwind back to the real app caller.
  return SvAsciiEqualsIgnoreCase(base, len, "kernelbase.dll", 14u) ||
         SvAsciiEqualsIgnoreCase(base, len, "kernel32.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(base, len, "win32u.dll", 10u) ||
         SvAsciiEqualsIgnoreCase(base, len, "advapi32.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(base, len, "sechost.dll", 11u) ||
         SvAsciiEqualsIgnoreCase(base, len, "ucrtbase.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(base, len, "msvcrt.dll", 10u) ||
         SvAsciiEqualsIgnoreCase(base, len, "apphelp.dll", 11u) ||
         SvAsciiEqualsIgnoreCase(base, len, "aclayers.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(base, len, "acgenral.dll", 12u);
}

static bool IsKnownUiFrameworkBasename(_In_reads_(len) const char* base, _In_ size_t len) {
  return SvAsciiEqualsIgnoreCase(base, len, "PresentationCore.dll", 20u) ||
         SvAsciiStartsWithIgnoreCase(base, len, "wpfgfx", 6u) ||
         SvAsciiEqualsIgnoreCase(base, len, "chrome.dll", 10u) ||
         SvAsciiEqualsIgnoreCase(base, len, "msedge.dll", 10u) ||
         SvAsciiStartsWithIgnoreCase(base, len, "Qt5", 3u) ||
         SvAsciiStartsWithIgnoreCase(base, len, "Qt6", 3u);
}

static bool IsKnownClrEngineBasename(_In_reads_(len) const char* base, _In_ size_t len) {
  return SvAsciiEqualsIgnoreCase(base, len, "clr.dll", 7u) ||
         SvAsciiEqualsIgnoreCase(base, len, "coreclr.dll", 11u) ||
         SvAsciiEqualsIgnoreCase(base, len, "clrjit.dll", 10u) ||
         SvAsciiEqualsIgnoreCase(base, len, "mscorwks.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(base, len, "mscorjit.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(base, len, "compatjit.dll", 13u) ||
         SvAsciiEqualsIgnoreCase(base, len, "hostfxr.dll", 11u) ||
         SvAsciiEqualsIgnoreCase(base, len, "hostpolicy.dll", 14u) ||
         SvAsciiEqualsIgnoreCase(base, len, "mscoreei.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(base, len, "mscoree.dll", 11u);
}

static bool IsWindowsSystemDirectoryPath(_In_reads_(chars) const uint16_t* path,
                                         _In_ size_t chars) {
  const size_t kVolumePrefixLen = 22u;
  if (path == NULL ||
      !SvWideStartsWithAsciiIgnoreCase(path, chars, "\\Device\\HarddiskVolume", kVolumePrefixLen)) {
    return false;
  }

  size_t k = kVolumePrefixLen;
  while (k < chars && path[k] >= L'0' && path[k] <= L'9') {
    ++k;
  }
  if (k == kVolumePrefixLen || k >= chars || path[k] != L'\\') {
    return false;
  }

  const uint16_t* rest = path + k;
  const size_t rest_chars = chars - k;
  return SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Windows\\System32\\", 18u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Windows\\SysWOW64\\", 18u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Windows\\WinSxS\\", 16u);
}

// Grants SystemUi trust ONLY to verified CLR engine DLLs installed under admin-protected
// .NET runtime roots (keeps all BCL DLLs like System.Private.CoreLib.dll / mscorlib.ni.dll
// at kSvCallerTrustApp so C#/PowerShell malware BCL calls retain full visibility).
static bool IsTrustedClrEngineImage(_In_reads_(chars) const uint16_t* path, _In_ size_t chars,
                                    _In_reads_(base_len) const char* basename,
                                    _In_ size_t base_len) {
  if (!IsKnownClrEngineBasename(basename, base_len)) {
    return false;
  }
  const size_t kVolumePrefixLen = 22u;
  if (path == NULL ||
      !SvWideStartsWithAsciiIgnoreCase(path, chars, "\\Device\\HarddiskVolume", kVolumePrefixLen)) {
    return false;
  }

  size_t k = kVolumePrefixLen;
  while (k < chars && path[k] >= L'0' && path[k] <= L'9') {
    ++k;
  }
  if (k == kVolumePrefixLen || k >= chars || path[k] != L'\\') {
    return false;
  }

  const uint16_t* rest = path + k;
  const size_t rest_chars = chars - k;
  return SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Windows\\Microsoft.NET\\", 23u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Program Files\\dotnet\\", 22u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Program Files (x86)\\dotnet\\", 28u);
}

// Verifies self-contained coreclr.dll (outside Program Files\dotnet) or .NET 6-10 single-file
// self-contained hosts (singlefilehost.exe, where CoreCLR + ClrJit are statically linked into
// the main .exe) via canonical CoreCLR exports (and DotNetRuntimeInfo header signature) once on
// caller-cache miss. Always keeps trust_tier == kSvCallerTrustApp globally; callers restrict
// non-trusted-path engines strictly to MEM_MAPPED W^X Syscall-IC tracking (never RwToRxUnpack
// suppression or MEM_PRIVATE VirtualAlloc whitelisting).
__declspec(noinline) static uint8_t IdentifySelfContainedCoreClr(
    _In_ PVOID image_base, _In_reads_(base_len) const char* basename, _In_ size_t base_len) {
  if (image_base == NULL || base_len == 0u) {
    return (uint8_t)kSvClrEngineNone;
  }
  const bool is_coreclr_dll = SvAsciiEqualsIgnoreCase(basename, base_len, "coreclr.dll", 11u);
  const bool is_exe =
      (base_len >= 4u && SvAsciiEqualsIgnoreCase(basename + (base_len - 4u), 4u, ".exe", 4u));
  if (!is_coreclr_dll && !is_exe) {
    return (uint8_t)kSvClrEngineNone;
  }
  SvPeExportInfo exp = {0};
  if (!SvPeGetExportInfo(image_base, &exp) || exp.num_names < 3u) {
    return (uint8_t)kSvClrEngineNone;
  }
  if (is_coreclr_dll) {
    if (SvPeResolveExport(image_base, &exp, "coreclr_initialize") != NULL &&
        SvPeResolveExport(image_base, &exp, "coreclr_execute_assembly") != NULL &&
        SvPeResolveExport(image_base, &exp, "coreclr_shutdown") != NULL &&
        SvPeResolveExport(image_base, &exp, "MetaDataGetDispenser") != NULL) {
      return (uint8_t)kSvClrEngineSelfContainedDll;
    }
    return (uint8_t)kSvClrEngineNone;
  }
  if (exp.num_names < 5u) {
    return (uint8_t)kSvClrEngineNone;
  }
  PVOID rt_info = SvPeResolveExport(image_base, &exp, "DotNetRuntimeInfo");
  if (rt_info == NULL || SvPeResolveExport(image_base, &exp, "CLRJitAttachState") == NULL ||
      SvPeResolveExport(image_base, &exp, "g_CLREngineMetrics") == NULL ||
      SvPeResolveExport(image_base, &exp, "g_dacTable") == NULL ||
      SvPeResolveExport(image_base, &exp, "MetaDataGetDispenser") == NULL) {
    return (uint8_t)kSvClrEngineNone;
  }
  char sig[18] = {0};
  if (!SvSafeCopyBytes(sig, rt_info, sizeof(sig)) ||
      memcmp(sig, "DotNetRuntimeInfo", 18u) != 0) {
    return (uint8_t)kSvClrEngineNone;
  }
  return (uint8_t)kSvClrEngineSingleFileHost;
}

static void ExtractWideBasenameToUtf8(_In_reads_(chars) const uint16_t* path, _In_ size_t chars,
                                      _Out_ SvCallerInfo* out_info) {
  size_t last_sep = 0u;
  bool found_sep = false;
  for (size_t i = 0u; i < chars; ++i) {
    if (path[i] == L'\\' || path[i] == L'/') {
      last_sep = i;
      found_sep = true;
    }
  }

  const uint16_t* start = found_sep ? (path + last_sep + 1u) : path;
  const size_t base_chars = found_sep ? (chars - last_sep - 1u) : chars;
  const size_t written =
      SvUtf16ToUtf8(start, base_chars, out_info->caller_module, kSvCallerModuleMaxLen, NULL);
  out_info->module_len = (uint16_t)written;
}

// SEH-safe PE SizeOfImage reader for MEM_IMAGE cache range insertion.
static size_t SafeReadPeSizeOfImage(_In_ const void* image_base) {
  IMAGE_DOS_HEADER dos = {0};
  if (!SvSafeCopyBytes(&dos, image_base, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
      dos.e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) || dos.e_lfanew > 0x4000) {
    return 0u;
  }

  const uint8_t* base = (const uint8_t*)image_base;
  IMAGE_NT_HEADERS nt = {0};
  if (!SvSafeCopyBytes(&nt, base + dos.e_lfanew, sizeof(nt)) ||
      nt.Signature != IMAGE_NT_SIGNATURE) {
    return 0u;
  }

#if defined(_M_AMD64)
  if (nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
    return 0u;
  }
#else
  if (nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
    return 0u;
  }
#endif

  return (nt.OptionalHeader.SizeOfImage >= 0x1000u) ? (size_t)nt.OptionalHeader.SizeOfImage : 0u;
}

// Lock-free seqlock fast-path lookup (~15 ns, zero syscalls).
_Success_(return) static bool LookupCallerCache(_In_ uintptr_t va, _Out_ SvCallerInfo* out_info,
                                                _Out_ bool* out_is_thunk) {
  for (uint32_t i = 0u; i < kSvCallerCacheSize; ++i) {
    const SvCallerCacheEntry* e = &g_caller_cache[i];
    const uint32_t seq1 = SvAtomicLoadU32(&e->seq);
    if ((seq1 & 1u) != 0u) {
      continue;
    }

    const uintptr_t base_va = e->base_va;
    const uintptr_t end_va = e->end_va;
    if (base_va == 0u || va < base_va || va >= end_va) {
      continue;
    }

    const uint32_t trust_tier = e->trust_tier;
    const uint16_t raw_len = e->module_len;
    const uint8_t is_thunk = e->is_thunk;
    const uint8_t clr_engine_kind = e->clr_engine_kind;
    const uint16_t copy_len =
        (raw_len <= kSvCallerModuleMaxLen) ? raw_len : (uint16_t)kSvCallerModuleMaxLen;
    char local_name[kSvCallerModuleMaxLen];
    if (copy_len > 0u) {
      memcpy(local_name, e->basename, copy_len);
    }

    SvAtomicMemoryBarrier();
    const uint32_t seq2 = SvAtomicLoadU32(&e->seq);
    if (seq1 != seq2) {
      continue;
    }

    out_info->trust_tier = trust_tier;
    const uintptr_t delta = va - base_va;
    out_info->caller_rva = (delta <= 0xFFFFFFFFu) ? (uint32_t)delta : 0u;
    out_info->module_base = base_va;
    out_info->module_len = copy_len;
    out_info->clr_engine_kind = clr_engine_kind;
    out_info->reserved = 0u;
    if (copy_len > 0u) {
      memcpy(out_info->caller_module, local_name, copy_len);
    }
    if (copy_len < kSvCallerModuleMaxLen) {
      memset(out_info->caller_module + copy_len, 0, kSvCallerModuleMaxLen - copy_len);
    }
    *out_is_thunk = (is_thunk != 0u);
    return true;
  }
  return false;
}

static void InsertCallerCache(_In_ uintptr_t base_va, _In_ uintptr_t end_va,
                              _In_ uint32_t trust_tier, _In_ bool is_thunk,
                              _In_ uint8_t clr_engine_kind,
                              _In_reads_(name_len) const char* basename, _In_ uint16_t name_len,
                              _In_ uint32_t expected_unload_gen) {
  if (base_va == 0u || end_va <= base_va) {
    return;
  }
  const uint16_t clamped_len =
      (name_len <= kSvCallerCacheNameCap) ? name_len : (uint16_t)kSvCallerCacheNameCap;

  LockCallerCacheWriters();

  // Abort insertion if any module unloaded since NtQueryVirtualMemory began.
  if (SvAtomicLoadU32(&g_unload_generation) != expected_unload_gen) {
    UnlockCallerCacheWriters();
    return;
  }

  // Reuse an existing slot for the same base_va or an empty slot before evicting round-robin.
  uint32_t target_idx = kSvCallerCacheSize;
  uint32_t empty_idx = kSvCallerCacheSize;
  for (uint32_t i = 0u; i < kSvCallerCacheSize; ++i) {
    if (g_caller_cache[i].base_va == base_va) {
      target_idx = i;
      break;
    }
    if (empty_idx == kSvCallerCacheSize && g_caller_cache[i].base_va == 0u) {
      empty_idx = i;
    }
  }

  if (target_idx == kSvCallerCacheSize) {
    if (empty_idx < kSvCallerCacheSize) {
      target_idx = empty_idx;
    } else {
      target_idx =
          (SvAtomicIncrementU32(&g_caller_cache_next_slot) - 1u) & (kSvCallerCacheSize - 1u);
    }
  }

  SvCallerCacheEntry* e = &g_caller_cache[target_idx];
  const uint32_t seq = SvAtomicLoadU32(&e->seq);
  SvAtomicStoreU32(&e->seq, seq + 1u);
  SvAtomicMemoryBarrier();

  e->base_va = base_va;
  e->end_va = end_va;
  e->trust_tier = trust_tier;
  e->is_thunk = is_thunk ? 1u : 0u;
  e->clr_engine_kind = clr_engine_kind;
  e->module_len = clamped_len;
  if (clamped_len > 0u) {
    memcpy(e->basename, basename, clamped_len);
  }
  if (clamped_len < kSvCallerCacheNameCap) {
    memset(e->basename + clamped_len, 0, kSvCallerCacheNameCap - clamped_len);
  }

  SvAtomicStoreU32(&e->seq, seq + 2u);
  UnlockCallerCacheWriters();
}

static bool ClassifySingleAddress(_In_opt_ const void* addr, _Out_ SvCallerInfo* out_info,
                                  _Out_ bool* out_is_thunk) {
  memset(out_info, 0, sizeof(*out_info));
  out_info->trust_tier = (uint32_t)kSvCallerTrustApp;
  *out_is_thunk = false;

  if (addr == NULL || IsSelfAddress(addr)) {
    *out_is_thunk = true;
    return false;
  }

  const uintptr_t va = (uintptr_t)addr;
  if (LookupCallerCache(va, out_info, out_is_thunk)) {
    return true;
  }

  const uint32_t gen = SvAtomicLoadU32(&g_unload_generation);

  MEMORY_BASIC_INFORMATION mbi = {0};
  SIZE_T ret_len = 0u;
  NTSTATUS status = NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)addr,
                                         kSvMemoryBasicInformation, &mbi, sizeof(mbi), &ret_len);
  if (!NT_SUCCESS(status)) {
    return false;
  }

  // Unbacked MEM_PRIVATE / MEM_MAPPED executable regions are NEVER cached so dynamic shellcode
  // is always classified kSvCallerTrustUnbackedExec immediately, except verified CLR JIT code
  // heap AllocationBases (tracked cross-architecture) which classify as kSvCallerTrustApp.
  if ((mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) && IsExecutableProtection(mbi.Protect)) {
    if (mbi.AllocationBase != NULL &&
        SvCallerIsClrJitAllocBase((uint64_t)(uintptr_t)mbi.AllocationBase)) {
      out_info->trust_tier = (uint32_t)kSvCallerTrustApp;
      out_info->caller_rva = 0u;
      out_info->module_base = (uintptr_t)mbi.AllocationBase;
      memcpy(out_info->caller_module, "<clrjit>", 8u);
      out_info->module_len = 8u;
      return true;
    }
    out_info->trust_tier = (uint32_t)kSvCallerTrustUnbackedExec;
    out_info->caller_rva = 0u;
    memcpy(out_info->caller_module, "<unbacked>", 10u);
    out_info->module_len = 10u;
    return true;
  }

  if (mbi.Type == MEM_IMAGE && mbi.AllocationBase != NULL) {
    const uintptr_t base_va = (uintptr_t)mbi.AllocationBase;
    const uintptr_t delta = va - base_va;
    out_info->caller_rva = (delta <= 0xFFFFFFFFu) ? (uint32_t)delta : 0u;
    out_info->module_base = base_va;

    // Query mapped section filename (fits comfortably under 600 bytes on stack).
    struct {
      UNICODE_STRING name;
      uint16_t chars[260];
    } mapped_name = {0};

    status =
        NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)addr, kSvMemoryMappedFilenameInformation,
                             &mapped_name, sizeof(mapped_name), &ret_len);
    if (NT_SUCCESS(status) && mapped_name.name.Buffer != NULL && mapped_name.name.Length > 0u) {
      const size_t char_count = (size_t)(mapped_name.name.Length / sizeof(uint16_t));
      const uint16_t* wide_buf = (const uint16_t*)mapped_name.name.Buffer;
      ExtractWideBasenameToUtf8(wide_buf, char_count, out_info);

      if (IsForwardingThunkBasename(out_info->caller_module, out_info->module_len)) {
        *out_is_thunk = true;
      }

      const bool trusted_clr = IsTrustedClrEngineImage(wide_buf, char_count,
                                                       out_info->caller_module,
                                                       out_info->module_len);
      uint8_t clr_engine_kind = trusted_clr ? (uint8_t)kSvClrEngineTrustedPath
                                            : (uint8_t)kSvClrEngineNone;
      if (IsWindowsSystemDirectoryPath(wide_buf, char_count) ||
          IsKnownUiFrameworkBasename(out_info->caller_module, out_info->module_len) ||
          trusted_clr) {
        out_info->trust_tier = (uint32_t)kSvCallerTrustSystemUi;
      } else {
        out_info->trust_tier = (uint32_t)kSvCallerTrustApp;
        clr_engine_kind = IdentifySelfContainedCoreClr(
            mbi.AllocationBase, out_info->caller_module, out_info->module_len);
      }
      out_info->clr_engine_kind = clr_engine_kind;

      const size_t img_size = SafeReadPeSizeOfImage(mbi.AllocationBase);
      if (img_size > 0u && base_va + img_size > base_va && va >= base_va &&
          va < base_va + img_size) {
        InsertCallerCache(base_va, base_va + img_size, out_info->trust_tier, *out_is_thunk,
                          clr_engine_kind, out_info->caller_module, out_info->module_len, gen);
      }
      return true;
    }
  }

  return false;
}

static LONG CallerStackWalkFilter(_In_ DWORD code) {
  if (code == EXCEPTION_ACCESS_VIOLATION || code == EXCEPTION_IN_PAGE_ERROR ||
      code == EXCEPTION_DATATYPE_MISALIGNMENT) {
    return EXCEPTION_EXECUTE_HANDLER;
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

static USHORT SafeCaptureBackTrace(_Out_writes_(cap) PVOID* frames, _In_ ULONG cap) {
  USHORT count = 0u;
  __try {
    count = RtlCaptureStackBackTrace(1u, cap, frames, NULL);
  } __except (CallerStackWalkFilter(GetExceptionCode())) {
    count = 0u;
  }
  return count;
}

_Use_decl_annotations_ void SvClassifyCallerAddressNoWalk(const void* return_address,
                                                          SvCallerInfo* out_info) {
  if (out_info == NULL) {
    return;
  }
  bool is_thunk = false;
  (void)ClassifySingleAddress(return_address, out_info, &is_thunk);
}

_Use_decl_annotations_ void SvClassifyCallerAddress(const void* return_address,
                                                    SvCallerInfo* out_info) {
  if (out_info == NULL) {
    return;
  }

  bool is_thunk = false;
  SvCallerInfo primary = {0};
  const bool primary_ok = ClassifySingleAddress(return_address, &primary, &is_thunk);

  if (primary_ok && !is_thunk) {
    *out_info = primary;
    return;
  }

  // Return address landed inside a forwarding OS DLL (kernelbase/kernel32/etc.) or self.
  // Walk a tiny bounded stack slice to attribute the true caller cleanly.
  PVOID frames[8] = {0};
  const USHORT captured = SafeCaptureBackTrace(frames, 8u);
  for (USHORT i = 0u; i < captured; ++i) {
    if (frames[i] == NULL || IsSelfAddress(frames[i])) {
      continue;
    }
    SvCallerInfo cand = {0};
    bool cand_thunk = false;
    if (ClassifySingleAddress(frames[i], &cand, &cand_thunk)) {
      if (!cand_thunk) {
        *out_info = cand;
        return;
      }
    }
  }

  *out_info = primary;
}
