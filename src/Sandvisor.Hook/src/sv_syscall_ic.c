#include "sv_syscall_ic.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#include "sv_atomics.h"
#include "sv_crt_runtime.h"
#include "sv_ntapi.h"
#include "sv_seh.h"

// ---------------------------------------------------------------------------
// Cross-Architecture Kernel-Immutable Trusted Chromium Process & Caller Check
// ---------------------------------------------------------------------------

static volatile uint32_t g_ic_proc_id_once = 0u;
static volatile uint32_t g_ic_is_trusted_chromium_proc = 0u;
static uint16_t g_ic_os_vol_prefix[48] = {0};
static size_t g_ic_os_vol_prefix_chars = 0u;

static bool IsOnTrustedOsVolumeSubdir(_In_reads_(chars) const uint16_t* path, _In_ size_t chars,
                                      _In_ bool allow_system32) {
  const size_t vol_chars = g_ic_os_vol_prefix_chars;
  if (path == NULL || vol_chars == 0u || chars <= vol_chars || path[vol_chars] != L'\\') {
    return false;
  }
  if (SvWideContainsAsciiIgnoreCase(path, chars, "..", 2u)) {
    return false;
  }
  for (size_t i = 0u; i < vol_chars; ++i) {
    uint16_t a = path[i];
    uint16_t b = g_ic_os_vol_prefix[i];
    if (a >= L'A' && a <= L'Z') {
      a = (uint16_t)(a + (L'a' - L'A'));
    }
    if (b >= L'A' && b <= L'Z') {
      b = (uint16_t)(b + (L'a' - L'A'));
    }
    if (a != b) {
      return false;
    }
  }

  const uint16_t* rest = path + vol_chars;
  const size_t rest_chars = chars - vol_chars;
  if (allow_system32 &&
      (SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Windows\\System32\\", 18u) ||
       SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Windows\\SysWOW64\\", 18u))) {
    return true;
  }
  return SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Program Files (x86)\\Microsoft\\Edge\\",
                                         36u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars,
                                         "\\Program Files (x86)\\Microsoft\\EdgeWebView\\", 43u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars,
                                         "\\Program Files (x86)\\Microsoft\\EdgeCore\\", 40u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Program Files\\Microsoft\\Edge\\",
                                         30u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars,
                                         "\\Program Files\\Microsoft\\EdgeWebView\\", 37u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Program Files\\Microsoft\\EdgeCore\\",
                                         34u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Program Files\\Google\\Chrome\\",
                                         29u) ||
         SvWideStartsWithAsciiIgnoreCase(rest, rest_chars, "\\Program Files (x86)\\Google\\Chrome\\",
                                         35u);
}

// Queries the kernel-immutable NT device path (\Device\HarddiskVolumeN\...) of an image base
// via MemoryMappedFilenameInformation (immune to subst drives and user-mode PEB tampering).
_Success_(return > 0) __declspec(noinline) static size_t
QueryKernelMappedImagePath(_In_opt_ PVOID addr,
                           _Out_writes_to_(cap, return) uint16_t* out_path,
                           _In_ size_t cap) {
  if (addr == NULL || out_path == NULL || cap == 0u) {
    return 0u;
  }
  struct {
    UNICODE_STRING name;
    uint16_t chars[260];
  } mapped = {0};
  SIZE_T ret_len = 0u;
  if (!NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, addr,
                                       kSvMemoryMappedFilenameInformation, &mapped, sizeof(mapped),
                                       &ret_len)) ||
      mapped.name.Buffer == NULL || mapped.name.Length == 0u) {
    return 0u;
  }
  size_t copy_chars = (size_t)(mapped.name.Length / sizeof(uint16_t));
  if (copy_chars > cap) {
    copy_chars = cap;
  }
  if (!SvSafeCopyBytes(out_path, mapped.name.Buffer, copy_chars * sizeof(uint16_t))) {
    return 0u;
  }
  return copy_chars;
}

// Detects legitimate Edge / WebView2 / Chrome executables strictly by comparing the kernel-immutable
// ProcessImageFileName (EPROCESS->SeAuditProcessCreationInfo.ImageFileName) against ntdll.dll's OS
// volume prefix + Program Files (immune to subst drives and user-mode PEB tampering).
__declspec(noinline) static bool DetectTrustedChromiumInstallProcess(_In_opt_ PVOID ntdll_base) {
  if (ntdll_base == NULL) {
    return false;
  }

  uint16_t nt_path[260] = {0};
  const size_t nt_chars = QueryKernelMappedImagePath(ntdll_base, nt_path, 260u);
  const size_t kVolPrefixLen = 22u;  // "\Device\HarddiskVolume"
  if (nt_chars <= kVolPrefixLen ||
      !SvWideStartsWithAsciiIgnoreCase(nt_path, nt_chars, "\\Device\\HarddiskVolume",
                                       kVolPrefixLen)) {
    return false;
  }
  size_t vol_end = kVolPrefixLen;
  while (vol_end < nt_chars && nt_path[vol_end] >= L'0' && nt_path[vol_end] <= L'9') {
    ++vol_end;
  }
  if (vol_end == kVolPrefixLen || vol_end >= nt_chars || nt_path[vol_end] != L'\\' ||
      vol_end > 48u) {
    return false;
  }
  memcpy(g_ic_os_vol_prefix, nt_path, vol_end * sizeof(uint16_t));
  g_ic_os_vol_prefix_chars = vol_end;

  struct {
    UNICODE_STRING name;
    uint16_t chars[320];
  } proc_img = {0};
  ULONG ret_len = 0u;
  if (!NT_SUCCESS(NtQueryInformationProcess(SV_NT_CURRENT_PROCESS,
                                            (PROCESSINFOCLASS)kSvProcessImageFileNameClass,
                                            &proc_img, (ULONG)sizeof(proc_img), &ret_len)) ||
      proc_img.name.Buffer == NULL || proc_img.name.Length == 0u ||
      (proc_img.name.Length % sizeof(uint16_t)) != 0u) {
    return false;
  }

  const uintptr_t buf_start = (uintptr_t)&proc_img;
  const uintptr_t buf_end = (uintptr_t)(&proc_img + 1);
  const uintptr_t str_start = (uintptr_t)proc_img.name.Buffer;
  const uintptr_t str_len = (uintptr_t)proc_img.name.Length;
  if (str_start < buf_start || str_start > buf_end || str_len > (buf_end - str_start)) {
    return false;
  }

  const uint16_t* img_path = (const uint16_t*)proc_img.name.Buffer;
  const size_t img_chars = (size_t)(proc_img.name.Length / sizeof(uint16_t));
  if (img_chars == 0u || !IsOnTrustedOsVolumeSubdir(img_path, img_chars, false)) {
    return false;
  }

  return SvWideEndsWithAsciiIgnoreCase(img_path, img_chars, "\\msedge.exe", 11u) ||
         SvWideEndsWithAsciiIgnoreCase(img_path, img_chars, "\\msedgewebview2.exe", 19u) ||
         SvWideEndsWithAsciiIgnoreCase(img_path, img_chars, "\\chrome.exe", 11u);
}

void SvSyscallIcInitProcessIdentity(void) {
  if (SvAtomicCompareExchangeU32(&g_ic_proc_id_once, 1u, 0u) != 0u) {
    return;
  }
  PVOID ntdll_base = NULL;
  UNICODE_STRING ntdll_us = {0};
  RtlInitUnicodeString(&ntdll_us, L"ntdll.dll");
  (void)LdrGetDllHandle(NULL, NULL, &ntdll_us, &ntdll_base);
  const bool is_trusted = DetectTrustedChromiumInstallProcess(ntdll_base);
  SvAtomicStoreU32(&g_ic_is_trusted_chromium_proc, is_trusted ? 1u : 0u);
}

_Use_decl_annotations_ bool SvSyscallIcIsTrustedChromiumCaller(const void* caller_addr) {
  if (caller_addr == NULL || SvAtomicLoadU32(&g_ic_is_trusted_chromium_proc) == 0u ||
      g_ic_os_vol_prefix_chars == 0u) {
    return false;
  }

  MEMORY_BASIC_INFORMATION mbi = {0};
  SIZE_T ret_len = 0u;
  if (!NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)caller_addr,
                                       kSvMemoryBasicInformation, &mbi, sizeof(mbi), &ret_len)) ||
      mbi.State != MEM_COMMIT || mbi.Type != MEM_IMAGE) {
    return false;
  }

  uint16_t mod_path[260] = {0};
  const size_t mod_chars = QueryKernelMappedImagePath((PVOID)caller_addr, mod_path, 260u);
  return mod_chars > 0u && IsOnTrustedOsVolumeSubdir(mod_path, mod_chars, true);
}

#if defined(_M_AMD64)

#include "../include/sv_hook_abi.h"
#include "sv_caller.h"
#include "sv_module_hooks.h"
#include "sv_reentrancy.h"
#include "sv_ring.h"
#include "sv_tlv_encoder.h"

// ---------------------------------------------------------------------------
// ABI Contracts & Shared MASM State (sv_rt_x64.asm)
// ---------------------------------------------------------------------------

enum {
  kSvIcProcessInstrumentationCallbackClass = 40u,
  kSvIcCoreRangeCount = 16u,
  kSvIcPinnedCoreSlots = 4u,  // 0=self, 1=ntdll, 2=kernelbase, 3=kernel32
  kSvIcActiveTidSlots = 64u,
  kSvIcBitmapQwords = 32u,  // 32 * 64 = 2048 bits -> 32768 bytes at 16-byte stride
  kSvIcBitmapWindowBytes = 32768u,
  kSvIcMaxPendingStubs = 128u,
  kSvIcDedupSlots = 64u,
  kSvIcClrJitAllocSlots = 32u,
  kSvIcMaxValidSsn = 0x2000u,
};

typedef enum SvIcReasonHint {
  kSvIcReasonDirect = 1u,        // R10 outside [ntdll, win32u]
  kSvIcReasonHookedStub = 2u,    // R10 hit hooked-stub bitmap, caller not in self
  kSvIcReasonUnhookedMiss = 3u,  // R10 at unhooked ntdll 0F 05 C3, caller missed L1 cache
} SvIcReasonHint;

// 16-byte range entry consumed lock-free by sv_rt_x64.asm fast path.
// Empty/invalid sentinel is {start = UINT64_MAX, end = 0}:
// - Insert:  write end, MemoryBarrier(), write start.
// - Remove:  write start = UINT64_MAX, MemoryBarrier(), write end = 0.
// Under x86-64 TSO, a reader testing (va >= start && va < end) can NEVER observe a false hit.
typedef struct SvIcRange {
  volatile uint64_t start;
  volatile uint64_t end;
} SvIcRange;

typedef struct SvProcessInstrumentationCallbackInfo {
  ULONG version;   // 0 for native x64 callback
  ULONG reserved;  // 0
  PVOID callback;  // Address of SvInstrumentationCallbackStub (must be in .gfids)
} SvProcessInstrumentationCallbackInfo;

typedef NTSTATUS(NTAPI* SvNtSetInfoProcIcFn)(_In_ HANDLE process_handle, _In_ ULONG info_class,
                                             _In_ PVOID info, _In_ ULONG length);

typedef ULONG(NTAPI* SvNtGetCurrentProcessorNumberFn)(void);

_Static_assert(sizeof(SvIcRange) == 16u, "SvIcRange must be 16 bytes for sv_rt_x64.asm");
_Static_assert(offsetof(SvIcRange, start) == 0u, "SvIcRange.start offset mismatch");
_Static_assert(offsetof(SvIcRange, end) == 8u, "SvIcRange.end offset mismatch");
_Static_assert(sizeof(SvProcessInstrumentationCallbackInfo) == 16u,
               "PROCESS_INSTRUMENTATION_CALLBACK_INFORMATION must be 16 bytes on x64");
_Static_assert(offsetof(SvTebPrefix, client_id) + offsetof(CLIENT_ID, UniqueThread) == 0x48u,
               "TEB.ClientId.UniqueThread offset must be 0x48 on x64");

// Pure-MASM entry stub defined in sv_rt_x64.asm.
extern void SvInstrumentationCallbackStub(void);

// C17 slow-path handler invoked via balanced call/ret from sv_rt_x64.asm.
// Wraps the body in __try/__finally so g_ic_active_tids[tid_slot] is always released
// even on abnormal exception unwind.
void SvOnSyscallIcSlowPathGuarded(_In_ uint64_t r10_rip, _In_ uint64_t orig_rsp,
                                  _In_ uint64_t rax_status, _In_ uint32_t reason_hint,
                                  _In_ uint32_t tid_slot);

// Shared globals read/written directly by sv_rt_x64.asm (all zero-initialized in .bss,
// 0 bytes on disk; empty range sentinels initialized to {UINT64_MAX, 0} before activation).
// Slot [kSvIcCoreRangeCount] is an immutable {0, 0} terminator consumed by sv_ic_core_loop.
volatile uint32_t g_ic_enabled = 0u;
volatile uint64_t g_ic_ki_user_exception_dispatcher = 0u;
volatile uint64_t g_ic_probe_tid = 0u;
volatile uint32_t g_ic_probe_hit = 0u;
volatile uint64_t g_ic_self_base = 0u;
volatile uint64_t g_ic_self_end = 0u;
volatile uint64_t g_ic_ntdll_base = 0u;
volatile uint64_t g_ic_ntdll_end = 0u;
volatile uint64_t g_ic_ntdll_stub_min_va = 0u;
volatile uint64_t g_ic_win32u_base = 0u;
volatile uint64_t g_ic_win32u_end = 0u;
volatile uint64_t g_ic_hooked_stub_bitmap[kSvIcBitmapQwords];
SvIcRange g_ic_core_ranges[kSvIcCoreRangeCount + 1u];
volatile uint64_t g_ic_active_tids[kSvIcActiveTidSlots];

_Static_assert(sizeof(g_ic_core_ranges) == ((size_t)(kSvIcCoreRangeCount + 1u) * 16u),
               "g_ic_core_ranges must have 16 slots plus 1 immutable {0, 0} terminator");

// Internal module-private state.
static volatile uint32_t g_ic_state_lock = 0u;
static volatile uint32_t g_ic_init_once = 0u;
static volatile uint32_t g_ic_late_attach = 0u;
static volatile uint32_t g_ic_probe_lock = 0u;
static volatile uint32_t g_ic_tamper_reported = 0u;
static volatile uint32_t g_ic_dynamic_range_cursor = 0u;
static bool g_ic_sentinels_ready = false;
static volatile uint64_t g_ic_kernelbase_base = 0u;
static volatile uint64_t g_ic_kernelbase_end = 0u;
static SvNtGetCurrentProcessorNumberFn g_ic_fn_get_cur_proc_num = NULL;

static uint64_t g_ic_pending_stub_rets[kSvIcMaxPendingStubs];
static uint32_t g_ic_pending_stub_count = 0u;

static volatile uint64_t g_ic_direct_dedup[kSvIcDedupSlots];
static volatile uint32_t g_ic_direct_dedup_cursor = 0u;
static volatile uint64_t g_ic_indirect_dedup[kSvIcDedupSlots];
static volatile uint32_t g_ic_indirect_dedup_cursor = 0u;
static volatile uint64_t g_ic_spoof_dedup[kSvIcDedupSlots];
static volatile uint32_t g_ic_spoof_dedup_cursor = 0u;
static volatile uint64_t g_ic_late_inflight_tids[kSvIcDedupSlots];
static volatile uint32_t g_ic_late_inflight_cursor = 0u;
static volatile uint64_t g_ic_clr_jit_alloc_bases[kSvIcClrJitAllocSlots];
static volatile uint32_t g_ic_clr_jit_alloc_cursor = 0u;
static volatile uint32_t g_ic_clr_jit_alloc_count = 0u;
static volatile uint32_t g_ic_clr_jit_write_lock = 0u;

// ---------------------------------------------------------------------------
// Lock & Range Cache Helpers
// ---------------------------------------------------------------------------

static void LockIcState(void) {
  while (SvAtomicCompareExchangeU32(&g_ic_state_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }
}

static void UnlockIcState(void) {
  SvAtomicStoreU32(&g_ic_state_lock, 0u);
}

static bool IsInRange(_In_ uint64_t va, _In_ uint64_t start, _In_ uint64_t end) {
  return va >= start && va < end;
}

static void PublishRangeOrdered(_Inout_ volatile uint64_t* start_ptr,
                                _Inout_ volatile uint64_t* end_ptr, _In_ uint64_t start,
                                _In_ uint64_t end) {
  if (start == 0u || end <= start) {
    return;
  }
  SvAtomicStoreU64(start_ptr, UINT64_MAX);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU64(end_ptr, end);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU64(start_ptr, start);
}

static void ClearRangeOrdered(_Inout_ volatile uint64_t* start_ptr,
                              _Inout_ volatile uint64_t* end_ptr) {
  SvAtomicStoreU64(start_ptr, UINT64_MAX);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU64(end_ptr, 0u);
}

static void EnsureSentinelsLocked(void) {
  if (g_ic_sentinels_ready) {
    return;
  }
  if (SvAtomicLoadU64(&g_ic_self_end) == 0u) {
    ClearRangeOrdered(&g_ic_self_base, &g_ic_self_end);
  }
  if (SvAtomicLoadU64(&g_ic_ntdll_end) == 0u) {
    ClearRangeOrdered(&g_ic_ntdll_base, &g_ic_ntdll_end);
  }
  if (SvAtomicLoadU64(&g_ic_win32u_end) == 0u) {
    ClearRangeOrdered(&g_ic_win32u_base, &g_ic_win32u_end);
  }
  if (SvAtomicLoadU64(&g_ic_kernelbase_end) == 0u) {
    ClearRangeOrdered(&g_ic_kernelbase_base, &g_ic_kernelbase_end);
  }
  for (uint32_t i = 0u; i < kSvIcCoreRangeCount; ++i) {
    if (SvAtomicLoadU64(&g_ic_core_ranges[i].end) == 0u) {
      ClearRangeOrdered(&g_ic_core_ranges[i].start, &g_ic_core_ranges[i].end);
    }
  }
  SvAtomicStoreU64(&g_ic_core_ranges[kSvIcCoreRangeCount].start, 0u);
  SvAtomicStoreU64(&g_ic_core_ranges[kSvIcCoreRangeCount].end, 0u);
  g_ic_sentinels_ready = true;
}

static void SetCoreRangeSlotLocked(_In_ uint32_t slot, _In_ uint64_t start, _In_ uint64_t end) {
  EnsureSentinelsLocked();
  if (slot >= kSvIcCoreRangeCount || start == 0u || end <= start) {
    return;
  }
  PublishRangeOrdered(&g_ic_core_ranges[slot].start, &g_ic_core_ranges[slot].end, start, end);
}

static void InsertCoreRangeLocked(_In_ uint64_t start, _In_ uint64_t end) {
  EnsureSentinelsLocked();
  if (start == 0u || end <= start) {
    return;
  }

  // Deduplicate existing entry across all 16 slots.
  for (uint32_t i = 0u; i < kSvIcCoreRangeCount; ++i) {
    if (SvAtomicLoadU64(&g_ic_core_ranges[i].start) == start) {
      PublishRangeOrdered(&g_ic_core_ranges[i].start, &g_ic_core_ranges[i].end, start, end);
      return;
    }
  }

  // Prefer an empty dynamic slot [kSvIcPinnedCoreSlots .. kSvIcCoreRangeCount) before evicting.
  uint32_t target = kSvIcCoreRangeCount;
  for (uint32_t i = kSvIcPinnedCoreSlots; i < kSvIcCoreRangeCount; ++i) {
    if (SvAtomicLoadU64(&g_ic_core_ranges[i].end) == 0u) {
      target = i;
      break;
    }
  }

  if (target >= kSvIcCoreRangeCount) {
    const uint32_t dyn_count = kSvIcCoreRangeCount - kSvIcPinnedCoreSlots;
    const uint32_t idx = SvAtomicIncrementU32(&g_ic_dynamic_range_cursor) - 1u;
    target = kSvIcPinnedCoreSlots + (idx % dyn_count);
  }

  SetCoreRangeSlotLocked(target, start, end);
}

static void InsertCoreRange(_In_ uint64_t start, _In_ uint64_t end) {
  if (start == 0u || end <= start) {
    return;
  }
  LockIcState();
  InsertCoreRangeLocked(start, end);
  UnlockIcState();
}

static bool IsCoreOsCacheBasename(_In_reads_(len) const char* name, _In_ size_t len) {
  return SvAsciiEqualsIgnoreCase(name, len, "ntdll.dll", 9u) ||
         SvAsciiEqualsIgnoreCase(name, len, "kernelbase.dll", 14u) ||
         SvAsciiEqualsIgnoreCase(name, len, "kernel32.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(name, len, "win32u.dll", 10u) ||
         SvAsciiEqualsIgnoreCase(name, len, "user32.dll", 10u) ||
         SvAsciiEqualsIgnoreCase(name, len, "ucrtbase.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(name, len, "msvcrt.dll", 10u) ||
         SvAsciiEqualsIgnoreCase(name, len, "advapi32.dll", 12u) ||
         SvAsciiEqualsIgnoreCase(name, len, "sechost.dll", 11u) ||
         SvAsciiEqualsIgnoreCase(name, len, "combase.dll", 11u) ||
         SvAsciiEqualsIgnoreCase(name, len, "rpcrt4.dll", 10u) ||
         SvAsciiEqualsIgnoreCase(name, len, "gdi32.dll", 9u) ||
         SvAsciiEqualsIgnoreCase(name, len, "gdi32full.dll", 13u) ||
         SvAsciiEqualsIgnoreCase(name, len, "ole32.dll", 9u) ||
         SvAsciiEqualsIgnoreCase(name, len, "ws2_32.dll", 10u);
}

static void SetBitmapBitForStubRet(_In_ uint64_t syscall_ret_va) {
  const uint64_t min_va = SvAtomicLoadU64(&g_ic_ntdll_stub_min_va);
  if (min_va == 0u || syscall_ret_va < min_va) {
    return;
  }
  const uint64_t delta = syscall_ret_va - min_va;
  if (delta >= (uint64_t)kSvIcBitmapWindowBytes) {
    return;
  }
  const uint32_t bit_idx = (uint32_t)(delta >> 4);
  const uint32_t qword_idx = bit_idx >> 6;
  const uint64_t mask = 1ULL << (bit_idx & 63u);
  if (qword_idx >= kSvIcBitmapQwords) {
    return;
  }
  for (;;) {
    const uint64_t cur = SvAtomicLoadU64(&g_ic_hooked_stub_bitmap[qword_idx]);
    if ((cur & mask) != 0u) {
      return;
    }
    if (SvAtomicCompareExchangeU64(&g_ic_hooked_stub_bitmap[qword_idx], cur | mask, cur) == cur) {
      return;
    }
  }
}

static bool DedupKeyOnce(_Inout_updates_(kSvIcDedupSlots) volatile uint64_t* table,
                         _Inout_ volatile uint32_t* cursor, _In_ uint64_t key) {
  if (key == 0u) {
    return true;
  }
  for (uint32_t i = 0u; i < kSvIcDedupSlots; ++i) {
    if (SvAtomicLoadU64(&table[i]) == key) {
      return false;
    }
  }
  const uint32_t slot = (SvAtomicIncrementU32(cursor) - 1u) & (kSvIcDedupSlots - 1u);
  SvAtomicStoreU64(&table[slot], key);
  return true;
}

// ---------------------------------------------------------------------------
// Syscall Stub SSN & Preceding CALL-Opcode Verification Helpers
// ---------------------------------------------------------------------------

// Scans ntdll.dll PE exports for all Zw* syscall stubs (`4C 8B D1` = `mov r10, rcx`)
// to find the lowest stub VA (aligned down to 16 bytes) for the 256-byte bitset anchor.
static uint64_t FindNtdllMinSyscallStubVa(_In_ PVOID ntdll_base, _In_ const SvPeExportInfo* exp) {
  if (ntdll_base == NULL || exp == NULL || exp->num_names == 0u || exp->export_dir_rva == 0u) {
    return 0u;
  }

  const uint8_t* base = (const uint8_t*)ntdll_base;
  uint64_t min_va = UINT64_MAX;

  for (uint32_t i = 0u; i < exp->num_names; ++i) {
    const uint32_t rva_off = exp->addr_of_names + (i * (uint32_t)sizeof(uint32_t));
    uint32_t name_rva = 0u;
    if (rva_off + sizeof(uint32_t) > exp->size_of_image ||
        !SvSafeReadU32(base + rva_off, &name_rva) || name_rva + 3u >= exp->size_of_image) {
      continue;
    }

    char prefix[3] = {0};
    if (!SvSafeCopyBytes(prefix, base + name_rva, sizeof(prefix))) {
      continue;
    }
    if (prefix[0] != 'Z' || prefix[1] != 'w') {
      continue;
    }

    uint16_t ordinal = 0u;
    const uint32_t ord_off = exp->addr_of_ordinals + (i * (uint32_t)sizeof(uint16_t));
    if (ord_off + sizeof(uint16_t) > exp->size_of_image ||
        !SvSafeCopyBytes(&ordinal, base + ord_off, sizeof(ordinal)) ||
        (uint32_t)ordinal >= exp->num_functions) {
      continue;
    }

    uint32_t func_rva = 0u;
    const uint32_t fn_off =
        exp->addr_of_functions + ((uint32_t)ordinal * (uint32_t)sizeof(uint32_t));
    if (fn_off + sizeof(uint32_t) > exp->size_of_image ||
        !SvSafeReadU32(base + fn_off, &func_rva) || func_rva == 0u ||
        func_rva >= exp->size_of_image) {
      continue;
    }
    if (func_rva >= exp->export_dir_rva &&
        (func_rva - exp->export_dir_rva) < exp->export_dir_size) {
      continue;
    }

    uint8_t prologue[4] = {0};
    if (!SvSafeCopyBytes(prologue, base + func_rva, sizeof(prologue))) {
      continue;
    }
    if (prologue[0] == 0x4Cu && prologue[1] == 0x8Bu && prologue[2] == 0xD1u &&
        prologue[3] == 0xB8u) {
      const uint64_t va = (uint64_t)(uintptr_t)(base + func_rva);
      if (va < min_va) {
        min_va = va;
      }
    }
  }

  if (min_va == UINT64_MAX) {
    return 0u;
  }
  return min_va & ~0xFULL;
}

static uint32_t ExtractNtdllStubSsn(_In_ uint64_t r10_rip) {
  if (r10_rip < 0x10020ULL) {
    return 0u;
  }
  uint8_t buf[24] = {0};
  if (!SvSafeCopyBytes(buf, (const void*)(uintptr_t)(r10_rip - 24u), sizeof(buf))) {
    return 0u;
  }
  // Standard Win11 x64 ntdll!Nt* stub:
  //   -0x14 (buf[4]): 4C 8B D1 B8 <ssn32> ... 0F 05 C3 (r10_rip at +0x14)
  //   -0x17 (buf[1]): 4C 8B D1 B8 <ssn32> ... CD 2E C3 (r10_rip at +0x17)
  static const size_t kOffsets[2] = {4u, 1u};
  for (size_t k = 0u; k < 2u; ++k) {
    const size_t o = kOffsets[k];
    if (buf[o] == 0x4Cu && buf[o + 1u] == 0x8Bu && buf[o + 2u] == 0xD1u && buf[o + 3u] == 0xB8u) {
      uint32_t ssn = 0u;
      memcpy(&ssn, buf + o + 4u, sizeof(ssn));
      if (ssn < kSvIcMaxValidSsn) {
        return ssn;
      }
    }
  }
  return 0u;
}

static uint32_t ExtractDirectSyscallSsn(_In_ uint64_t r10_rip) {
  if (r10_rip < 0x10008ULL) {
    return 0u;
  }
  // Clamp lookback to the current 4 KiB page so direct-syscall stubs placed at offset +0
  // of a freshly allocated VirtualAlloc page do not cross into an unmapped preceding page.
  const uint64_t page_off = r10_rip & 0xFFFu;
  size_t lookback = 20u;
  if (page_off >= 7u && page_off < lookback) {
    lookback = (size_t)page_off;
  }
  if (lookback < 7u) {
    return 0u;
  }
  uint8_t buf[20] = {0};
  if (!SvSafeCopyBytes(buf, (const void*)(uintptr_t)(r10_rip - (uint64_t)lookback), lookback)) {
    return 0u;
  }
  // Scan backwards from right before `0F 05` / `CD 2E` (buf[lookback - 2]) for `B8 xx xx 00 00`.
  for (int i = (int)lookback - 7; i >= 0; --i) {
    if (buf[i] == 0xB8u && buf[i + 3] == 0x00u && buf[i + 4] == 0x00u) {
      uint32_t ssn = 0u;
      memcpy(&ssn, buf + i + 1, sizeof(ssn));
      if (ssn < kSvIcMaxValidSsn) {
        return ssn;
      }
    }
  }
  return 0u;
}

// Verifies whether [caller_rip - 7 .. caller_rip - 1] ends in a legitimate x64 CALL instruction.
// Rejects synthetic call-stack spoofing gadgets (ret, jmp rbx, add rsp / ret, etc.).
static bool HasLegitimatePrecedingCall(_In_ uint64_t caller_rip) {
  if (caller_rip < 0x10008ULL) {
    return false;
  }
  uint8_t b[7] = {0};
  if (!SvSafeCopyBytes(b, (const void*)(uintptr_t)(caller_rip - 7u), sizeof(b))) {
    // Fallback for callers very near a section boundary where -7 might fail.
    if (!SvSafeCopyBytes(b + 5, (const void*)(uintptr_t)(caller_rip - 2u), 2u)) {
      return false;
    }
    return (b[5] == 0xFFu && ((b[6] >= 0xD0u && b[6] <= 0xD7u) ||
                              (b[6] >= 0x10u && b[6] <= 0x17u && b[6] != 0x14u && b[6] != 0x15u)));
  }

  // -5: E8 rel32 (`call rel32`)
  if (b[2] == 0xE8u) {
    return true;
  }
  // -6: FF 15 disp32 (`call [rip + disp32]`, IAT & CFG dispatch)
  if (b[1] == 0xFFu && b[2] == 0x15u) {
    return true;
  }
  // -7: REX + FF 15 disp32 (`41 FF 15`, `48 FF 15`, etc.)
  if ((b[0] & 0xF0u) == 0x40u && b[1] == 0xFFu && b[2] == 0x15u) {
    return true;
  }
  // -2: FF D0..D7 (`call reg`) or FF 10..17 (`call [reg]`, excl. SIB/RIP)
  if (b[5] == 0xFFu && ((b[6] >= 0xD0u && b[6] <= 0xD7u) ||
                        (b[6] >= 0x10u && b[6] <= 0x17u && b[6] != 0x14u && b[6] != 0x15u))) {
    return true;
  }
  // -3: REX + FF D0..D7 (`41 FF D0..D7`) or REX + FF 10..17 (`41 FF 10..17`)
  if ((b[4] & 0xF0u) == 0x40u && b[5] == 0xFFu &&
      ((b[6] >= 0xD0u && b[6] <= 0xD7u) ||
       (b[6] >= 0x10u && b[6] <= 0x17u && b[6] != 0x14u && b[6] != 0x15u))) {
    return true;
  }
  // -3: FF 50..57 disp8 (`call [reg + disp8]`) or FF 14 sib (`call [SIB]`)
  if (b[4] == 0xFFu && ((b[5] >= 0x50u && b[5] <= 0x57u && b[5] != 0x54u) || b[5] == 0x14u)) {
    return true;
  }
  // -4: REX + FF 50..57 disp8, FF 54 sib disp8, or REX + FF 14 sib
  if (((b[3] & 0xF0u) == 0x40u && b[4] == 0xFFu &&
       ((b[5] >= 0x50u && b[5] <= 0x57u && b[5] != 0x54u) || b[5] == 0x14u)) ||
      (b[3] == 0xFFu && b[4] == 0x54u)) {
    return true;
  }
  // -5: REX + FF 54 sib disp8
  if ((b[2] & 0xF0u) == 0x40u && b[3] == 0xFFu && b[4] == 0x54u) {
    return true;
  }
  // -6: FF 90..97 disp32 (`call [reg + disp32]`)
  if (b[1] == 0xFFu && b[2] >= 0x90u && b[2] <= 0x97u && b[2] != 0x94u) {
    return true;
  }
  // -7: REX + FF 90..97 disp32, FF 94 sib disp32, or FF 14 25 abs32
  if (((b[0] & 0xF0u) == 0x40u && b[1] == 0xFFu && b[2] >= 0x90u && b[2] <= 0x97u &&
       b[2] != 0x94u) ||
      (b[0] == 0xFFu && b[1] == 0x94u) || (b[0] == 0xFFu && b[1] == 0x14u && b[2] == 0x25u)) {
    return true;
  }

  return false;
}

static bool IsRegisteredClrJitAllocBase(_In_ uint64_t alloc_base) {
  if (alloc_base == 0u || SvAtomicLoadU32(&g_ic_clr_jit_alloc_count) == 0u) {
    return false;
  }
  for (uint32_t i = 0u; i < kSvIcClrJitAllocSlots; ++i) {
    if (SvAtomicLoadU64(&g_ic_clr_jit_alloc_bases[i]) == alloc_base) {
      return true;
    }
  }
  return false;
}

// Rejects direct CALL instructions (`E8 rel32` or `FF 15 disp32` / `REX + FF 15 disp32`) whose
// target resolves directly to the mid-stub `syscall; ret` gadget (`r10_rip - 2`) rather than
// the syscall stub entry point.
static bool IsDirectCallToMidStubGadget(_In_ uint64_t caller_rip, _In_ uint64_t r10_rip) {
  if (caller_rip < 0x10008ULL || r10_rip < 0x10008ULL) {
    return false;
  }
  const uint64_t gadget_va = r10_rip - 2u;
  uint8_t b[7] = {0};
  if (!SvSafeCopyBytes(b, (const void*)(uintptr_t)(caller_rip - 7u), sizeof(b))) {
    return false;
  }

  // -5: E8 rel32 (`call rel32`)
  if (b[2] == 0xE8u) {
    int32_t rel32 = 0;
    memcpy(&rel32, b + 3, sizeof(rel32));
    const uint64_t target = (uint64_t)((int64_t)caller_rip + (int64_t)rel32);
    if (target == gadget_va) {
      return true;
    }
  }

  // -6: FF 15 disp32 (`call [rip + disp32]`) or -7: REX + FF 15 disp32
  if (b[1] == 0xFFu && b[2] == 0x15u) {
    int32_t disp32 = 0;
    memcpy(&disp32, b + 3, sizeof(disp32));
    const uint64_t ptr_va = (uint64_t)((int64_t)caller_rip + (int64_t)disp32);
    uint64_t target = 0u;
    if (ptr_va >= 0x10000ULL && SvSafeReadU64((const void*)(uintptr_t)ptr_va, &target) &&
        target == gadget_va) {
      return true;
    }
  }
  return false;
}

// Detects raw indirect-syscall stub setup (`mov r10, rcx` via `4C 8B D1` or `49 89 CA` AND
// `mov eax, ssn` via `B8 xx xx 00 00`, excluding REX.W `48..4F B8 imm64`) in EITHER order
// immediately preceding a CALL inside a CLR JIT CodeHeap (catches JIT-stomping and SysWhispers3 /
// Hell's Hall style inline indirect-syscall stubs planted in managed heaps).
static bool HasRawSyscallSetupBeforeCall(_In_ uint64_t caller_rip) {
  if (caller_rip < 0x10008ULL) {
    return false;
  }
  const uint64_t page_off = caller_rip & 0xFFFu;
  size_t lookback = 32u;
  if (page_off < lookback) {
    lookback = (size_t)page_off;
  }
  if (lookback < 10u) {
    return false;
  }

  uint8_t buf[32] = {0};
  if (!SvSafeCopyBytes(buf, (const void*)(uintptr_t)(caller_rip - (uint64_t)lookback), lookback)) {
    return false;
  }

  bool saw_mov_r10_rcx = false;
  bool saw_mov_eax_ssn = false;
  for (size_t i = 0u; i + 3u <= lookback; ++i) {
    if (!saw_mov_r10_rcx &&
        ((buf[i] == 0x4Cu && buf[i + 1u] == 0x8Bu && buf[i + 2u] == 0xD1u) ||
         (buf[i] == 0x49u && buf[i + 1u] == 0x89u && buf[i + 2u] == 0xCAu))) {
      saw_mov_r10_rcx = true;
    }
    if (!saw_mov_eax_ssn && i + 5u <= lookback && buf[i] == 0xB8u && buf[i + 3u] == 0x00u &&
        buf[i + 4u] == 0x00u) {
      // Reject REX.W `mov rax, imm64` (`48..4F B8 ...`) so 64-bit pointer loads near a 4 GiB
      // boundary never false-positive as `mov eax, ssn`.
      if (i == 0u || (buf[i - 1u] & 0xF8u) != 0x48u) {
        uint32_t ssn = 0u;
        memcpy(&ssn, buf + i + 1u, sizeof(ssn));
        if (ssn < kSvIcMaxValidSsn) {
          saw_mov_eax_ssn = true;
        }
      }
    }
    if (saw_mov_r10_rcx && saw_mov_eax_ssn) {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Isolated No-Inline Telemetry Emitters (Keep Slow-Path Stack Frame < 2 KiB)
// ---------------------------------------------------------------------------

__declspec(noinline) static void EmitDirectSyscallTelemetry(_In_ uint64_t r10_rip,
                                                            _In_ uint64_t rax_status,
                                                            _In_ uint32_t ssn,
                                                            _In_ const SvCallerInfo* caller) {
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddPtr(&tlv, 0u, (const void*)(uintptr_t)r10_rip);
  (void)SvTlvAddU32(&tlv, 1u, ssn);
  (void)SvTlvAddNtStatus(&tlv, 2u, (int32_t)rax_status);
  if (caller->module_len > 0u) {
    (void)SvTlvAddUtf8(&tlv, 3u, caller->caller_module, caller->module_len);
  }

  const void* detail = (caller->module_len > 0u) ? caller->caller_module : NULL;
  const uint16_t detail_len = (caller->module_len > 0u) ? caller->module_len : 0u;
  (void)SvRingPublishApiEventTlv(kSvApiDirectSyscall, kSvApiCatSyscallMonitor, tlv.flags,
                                 (int32_t)rax_status, caller->trust_tier, caller->caller_rva,
                                 r10_rip, tlv.buf, tlv.len, detail, detail_len);

  (void)SvRingPublishSecuritySignal(kSvSignalDirectSyscallDetected, kSvSeverityCritical, 98u,
                                    caller->trust_tier, caller->caller_rva, r10_rip, NULL, 0u);
}

__declspec(noinline) static void EmitIndirectSyscallTelemetry(
    _In_ uint64_t r10_rip, _In_ uint64_t caller_rip, _In_ uint64_t rax_status, _In_ uint32_t ssn,
    _In_ const SvCallerInfo* caller, _In_ SvSignalCode signal_code, _In_ uint16_t score) {
  SvTlvBuilder tlv;
  SvTlvInit(&tlv);
  (void)SvTlvAddPtr(&tlv, 0u, (const void*)(uintptr_t)r10_rip);
  (void)SvTlvAddPtr(&tlv, 1u, (const void*)(uintptr_t)caller_rip);
  (void)SvTlvAddU32(&tlv, 2u, ssn);
  (void)SvTlvAddNtStatus(&tlv, 3u, (int32_t)rax_status);

  const void* detail = (caller->module_len > 0u) ? caller->caller_module : NULL;
  const uint16_t detail_len = (caller->module_len > 0u) ? caller->module_len : 0u;
  (void)SvRingPublishApiEventTlv(kSvApiIndirectSyscall, kSvApiCatSyscallMonitor, tlv.flags,
                                 (int32_t)rax_status, caller->trust_tier, caller->caller_rva,
                                 r10_rip, tlv.buf, tlv.len, detail, detail_len);

  (void)SvRingPublishSecuritySignal(signal_code, kSvSeverityCritical, score, caller->trust_tier,
                                    caller->caller_rva, r10_rip, NULL, 0u);
}

// ---------------------------------------------------------------------------
// Slow-Path Anomaly Detector (Invoked from SvInstrumentationCallbackSlowPath)
// ---------------------------------------------------------------------------

static void SvSyscallIcReleaseTidSlot(_In_ uint32_t tid_slot) {
  if (tid_slot < (uint32_t)kSvIcActiveTidSlots) {
    SvAtomicStoreU64(&g_ic_active_tids[tid_slot], 0u);
  }
}

// Verifies the exact Chromium ServiceResolverThunk / ntdll x64 syscall stub opcode structure:
// `4C 8B D1 B8 <ssn:u16> 00 00 ... (0F 05 | CD 2E) C3` (`mov r10, rcx; mov eax, ssn; ...; syscall; ret`).
static bool HasValidChromiumSyscallStubOpcodes(_In_ uint64_t r10_rip) {
  if (r10_rip < 0x10020ULL) {
    return false;
  }

  // Require immediate `C3` (ret) right at r10_rip so execution MUST return to [orig_rsp]
  // (blocks MEM_PRIVATE shellcode that pushes a fake caller return address and runs `add rsp, 8`).
  uint8_t post_op = 0u;
  if (!SvSafeCopyBytes(&post_op, (const void*)(uintptr_t)r10_rip, sizeof(post_op)) ||
      post_op != 0xC3u) {
    return false;
  }

  // Clamp the pre-syscall lookback to the current 4 KiB page so a valid ServiceResolverThunk
  // placed at offset +0x00 of a committed page never reads into an unmapped preceding page.
  const uint64_t syscall_va = r10_rip - 2u;
  const uint64_t page_off = syscall_va & 0xFFFu;
  const size_t lookback = (page_off < 24u) ? (size_t)page_off : 24u;
  if (lookback < 8u) {
    return false;
  }

  // Require the standard `4C 8B D1 B8 <ssn:u16> 00 00` prologue preceding `0F 05`.
  uint8_t pre[24] = {0};
  if (!SvSafeCopyBytes(pre, (const void*)(uintptr_t)(syscall_va - lookback), lookback)) {
    return false;
  }
  for (int i = (int)lookback - 8; i >= 0; --i) {
    if (pre[i] == 0x4Cu && pre[i + 1] == 0x8Bu && pre[i + 2] == 0xD1u && pre[i + 3] == 0xB8u &&
        pre[i + 6] == 0x00u && pre[i + 7] == 0x00u) {
      uint32_t ssn = 0u;
      memcpy(&ssn, pre + i + 4, sizeof(ssn));
      if (ssn > 0u && ssn < kSvIcMaxValidSsn) {
        return true;
      }
    }
  }
  return false;
}

__declspec(noinline) static bool IsChromiumServiceResolverThunk(_In_ uint64_t r10_rip,
                                                                _In_ uint64_t orig_rsp) {
  if (SvAtomicLoadU32(&g_ic_is_trusted_chromium_proc) == 0u || g_ic_os_vol_prefix_chars == 0u) {
    return false;
  }

  // 1. Chromium's ServiceResolverThunk pages are locked to non-writable PAGE_EXECUTE_READ and
  //    reside either in MEM_PRIVATE (InterceptionManager::PatchClientFunctions) or inside a
  //    trusted Chromium Program Files image section (e.g., msedge_elf.dll / chrome_elf.dll
  //    `.crthunk`), emitting `4C 8B D1 B8 <ssn> ... 0F 05 C3`.
  MEMORY_BASIC_INFORMATION thunk_mbi = {0};
  SIZE_T ret_len = 0u;
  if (!NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)(uintptr_t)r10_rip,
                                       kSvMemoryBasicInformation, &thunk_mbi, sizeof(thunk_mbi),
                                       &ret_len)) ||
      thunk_mbi.Protect != PAGE_EXECUTE_READ) {
    return false;
  }

  uint16_t path_buf[260] = {0};
  if (thunk_mbi.Type == MEM_IMAGE) {
    const size_t thunk_chars =
        QueryKernelMappedImagePath((PVOID)(uintptr_t)r10_rip, path_buf, 260u);
    if (thunk_chars == 0u || !IsOnTrustedOsVolumeSubdir(path_buf, thunk_chars, false)) {
      return false;
    }
  } else if (thunk_mbi.Type != MEM_PRIVATE) {
    return false;
  }

  if (!HasValidChromiumSyscallStubOpcodes(r10_rip)) {
    return false;
  }

  // 2. Caller return address must have a legitimate preceding CALL opcode (and since r10_rip is
  //    verified `C3` ret, control MUST return there) and reside in a real PE image backed by
  //    System32 or the trusted Chromium Program Files install tree.
  uint64_t caller_rip = 0u;
  if (!SvSafeReadU64((const void*)(uintptr_t)orig_rsp, &caller_rip) || caller_rip < 0x10000ULL ||
      !HasLegitimatePrecedingCall(caller_rip)) {
    return false;
  }

  MEMORY_BASIC_INFORMATION caller_mbi = {0};
  if (!NT_SUCCESS(NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)(uintptr_t)caller_rip,
                                       kSvMemoryBasicInformation, &caller_mbi, sizeof(caller_mbi),
                                       &ret_len)) ||
      caller_mbi.Type != MEM_IMAGE) {
    return false;
  }

  const size_t caller_chars =
      QueryKernelMappedImagePath((PVOID)(uintptr_t)caller_rip, path_buf, 260u);
  return caller_chars > 0u && IsOnTrustedOsVolumeSubdir(path_buf, caller_chars, true);
}

__declspec(noinline) static void SvOnSyscallIcSlowPath(_In_ uint64_t r10_rip,
                                                       _In_ uint64_t orig_rsp,
                                                       _In_ uint64_t rax_status,
                                                       _In_ uint32_t reason_hint) {
  if (SvAtomicLoadU32(&g_ic_enabled) == 0u || !SvRingIsActive()) {
    return;
  }
  if (r10_rip < 0x10000ULL) {
    return;
  }

  // Case 1: R10 outside [ntdll, win32u] -> verify 0F 05 / CD 2E before alerting!
  // Eliminates 100% of NtContinue / RtlRestoreContext / SEH / C++ EH / V8 / CLR trap FPs.
  if (reason_hint == (uint32_t)kSvIcReasonDirect) {
    uint16_t op = 0u;
    if (!SvSafeCopyBytes(&op, (const void*)(uintptr_t)(r10_rip - 2u), sizeof(op))) {
      return;
    }
    if (op != 0x050Fu && op != 0x2ECDu) {
      return;
    }

    if (IsChromiumServiceResolverThunk(r10_rip, orig_rsp)) {
      return;
    }

    const uint64_t page_key = r10_rip >> 12;
    if (!DedupKeyOnce(g_ic_direct_dedup, &g_ic_direct_dedup_cursor, page_key)) {
      return;
    }

    SvCallerInfo caller = {0};
    SvClassifyCallerAddressNoWalk((const void*)(uintptr_t)r10_rip, &caller);
    const uint32_t ssn = ExtractDirectSyscallSsn(r10_rip);
    EmitDirectSyscallTelemetry(r10_rip, rax_status, ssn, &caller);
    return;
  }

  // Case 2: Layer 1 — Hooked-stub indirect syscall bypass.
  if (reason_hint == (uint32_t)kSvIcReasonHookedStub) {
    uint8_t inst[3] = {0};
    if (!SvSafeCopyBytes(inst, (const void*)(uintptr_t)(r10_rip - 2u), sizeof(inst))) {
      return;
    }
    const bool is_syscall_ret =
        (((inst[0] == 0x0Fu && inst[1] == 0x05u) || (inst[0] == 0xCDu && inst[1] == 0x2Eu)) &&
         inst[2] == 0xC3u);
    if (!is_syscall_ret) {
      return;
    }

    uint64_t caller_rip = 0u;
    if (!SvSafeReadU64((const void*)(uintptr_t)orig_rsp, &caller_rip) || caller_rip < 0x10000ULL) {
      return;
    }

    // Legitimate calls through our hooks return into [self_base, self_end), and internal
    // ntdll routines may invoke Zw* stubs directly from [ntdll_base, ntdll_end).
    if (IsInRange(caller_rip, SvAtomicLoadU64(&g_ic_self_base), SvAtomicLoadU64(&g_ic_self_end)) ||
        IsInRange(caller_rip, SvAtomicLoadU64(&g_ic_ntdll_base),
                  SvAtomicLoadU64(&g_ic_ntdll_end))) {
      return;
    }

    SvCallerInfo caller = {0};
    SvClassifyCallerAddressNoWalk((const void*)(uintptr_t)caller_rip, &caller);

    // Under Late-Attach, threads already blocked inside an ntdll syscall (e.g., Sleep/I/O)
    // before our +8 patch was installed will return ONCE to their original Windows system-DLL
    // call site (such as kernelbase.dll). Restrict suppression strictly to:
    //   1) Verified Windows system DLLs (kSvCallerTrustSystemUi, never app/malware MEM_IMAGE),
    //   2) Legitimate preceding CALL instruction,
    //   3) Stub's +8 E9 hook is STILL intact (handles both 0F 05 C3 @ +20 and CD 2E C3 @ +23),
    //   4) At most ONE return per thread ID (subsequent calls from that thread enter +0 -> +8 E9).
    if (SvAtomicLoadU32(&g_ic_late_attach) != 0u &&
        caller.trust_tier == (uint32_t)kSvCallerTrustSystemUi &&
        HasLegitimatePrecedingCall(caller_rip)) {
      const uint64_t stub_offset = (inst[0] == 0xCDu && inst[1] == 0x2Eu) ? 23u : 20u;
      uint8_t stub_head[12] = {0};
      if (r10_rip >= stub_offset &&
          SvSafeCopyBytes(stub_head, (const void*)(uintptr_t)(r10_rip - stub_offset),
                          sizeof(stub_head)) &&
          stub_head[0] == 0x4Cu && stub_head[1] == 0x8Bu && stub_head[2] == 0xD1u &&
          stub_head[3] == 0xB8u && stub_head[8] == 0xE9u) {
        const SvTebPrefix* teb = (const SvTebPrefix*)NtCurrentTeb();
        const uint64_t tid_key =
            (teb != NULL) ? (uint64_t)(uintptr_t)teb->client_id.UniqueThread : 0u;
        if (tid_key != 0u &&
            DedupKeyOnce(g_ic_late_inflight_tids, &g_ic_late_inflight_cursor, tid_key)) {
          return;
        }
      }
    }

    const uint64_t dedup_key = (caller_rip >> 12) ^ ((r10_rip & 0xFFFFULL) << 40);
    if (!DedupKeyOnce(g_ic_indirect_dedup, &g_ic_indirect_dedup_cursor, dedup_key)) {
      return;
    }

    const uint32_t ssn = ExtractNtdllStubSsn(r10_rip);
    EmitIndirectSyscallTelemetry(r10_rip, caller_rip, rax_status, ssn, &caller,
                                 kSvSignalIndirectSyscallBypass, 96u);
    return;
  }

  // Case 3: Layer 2 — Unhooked-gadget indirect syscall & call-stack spoofing.
  if (reason_hint == (uint32_t)kSvIcReasonUnhookedMiss) {
    uint64_t caller_rip = 0u;
    if (!SvSafeReadU64((const void*)(uintptr_t)orig_rsp, &caller_rip) || caller_rip < 0x10000ULL) {
      return;
    }

    if (IsInRange(caller_rip, SvAtomicLoadU64(&g_ic_self_base), SvAtomicLoadU64(&g_ic_self_end)) ||
        IsInRange(caller_rip, SvAtomicLoadU64(&g_ic_ntdll_base),
                  SvAtomicLoadU64(&g_ic_ntdll_end))) {
      return;
    }

    MEMORY_BASIC_INFORMATION mbi = {0};
    SIZE_T ret_len = 0u;
    const NTSTATUS qst =
        NtQueryVirtualMemory(SV_NT_CURRENT_PROCESS, (PVOID)(uintptr_t)caller_rip,
                             kSvMemoryBasicInformation, &mbi, sizeof(mbi), &ret_len);
    if (!NT_SUCCESS(qst)) {
      return;
    }

    if (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) {
      // Verified CLR JIT / P/Invoke stub AllocationBase: still enforce 3 anti-evasion invariants
      // so JIT-stomped indirect syscalls and spoofed return frames inside a managed heap are
      // still caught while legitimate .NET P/Invokes to unhooked syscalls do not false-positive.
      if (mbi.AllocationBase != NULL &&
          IsRegisteredClrJitAllocBase((uint64_t)(uintptr_t)mbi.AllocationBase)) {
        if (!HasLegitimatePrecedingCall(caller_rip)) {
          const uint64_t dedup_key = (caller_rip >> 12) ^ ((r10_rip & 0xFFFFULL) << 40);
          if (DedupKeyOnce(g_ic_spoof_dedup, &g_ic_spoof_dedup_cursor, dedup_key)) {
            SvCallerInfo caller = {0};
            SvClassifyCallerAddressNoWalk((const void*)(uintptr_t)caller_rip, &caller);
            const uint32_t ssn = ExtractNtdllStubSsn(r10_rip);
            EmitIndirectSyscallTelemetry(r10_rip, caller_rip, rax_status, ssn, &caller,
                                         kSvSignalCallStackSpoofedSyscall, 95u);
          }
          return;
        }
        if (!IsDirectCallToMidStubGadget(caller_rip, r10_rip) &&
            !HasRawSyscallSetupBeforeCall(caller_rip)) {
          return;
        }
      }

      const uint64_t dedup_key = (caller_rip >> 12) ^ ((r10_rip & 0xFFFFULL) << 40);
      if (!DedupKeyOnce(g_ic_indirect_dedup, &g_ic_indirect_dedup_cursor, dedup_key)) {
        return;
      }

      SvCallerInfo caller = {0};
      SvClassifyCallerAddressNoWalk((const void*)(uintptr_t)caller_rip, &caller);
      const uint32_t ssn = ExtractNtdllStubSsn(r10_rip);
      EmitIndirectSyscallTelemetry(r10_rip, caller_rip, rax_status, ssn, &caller,
                                   kSvSignalIndirectSyscallBypass, 96u);
      return;
    }

    if (mbi.Type == MEM_IMAGE && mbi.AllocationBase != NULL) {
      if (HasLegitimatePrecedingCall(caller_rip)) {
        // Benign MEM_IMAGE caller: promote into L1 range cache for ~25-cycle fast path.
        SvPeExportInfo img_exp = {0};
        if (SvPeGetExportInfo(mbi.AllocationBase, &img_exp) && img_exp.size_of_image >= 0x1000u) {
          const uint64_t img_base = (uint64_t)(uintptr_t)mbi.AllocationBase;
          const uint64_t img_end = img_base + (uint64_t)img_exp.size_of_image;
          if (img_end > img_base && caller_rip >= img_base && caller_rip < img_end) {
            InsertCoreRange(img_base, img_end);
          }
        }
        return;
      }

      // No preceding CALL opcode -> synthetic return frame / call-stack spoofing!
      if (IsInRange(caller_rip, SvAtomicLoadU64(&g_ic_kernelbase_base),
                    SvAtomicLoadU64(&g_ic_kernelbase_end))) {
        return;
      }

      const uint64_t dedup_key = (caller_rip >> 12) ^ ((r10_rip & 0xFFFFULL) << 40);
      if (!DedupKeyOnce(g_ic_spoof_dedup, &g_ic_spoof_dedup_cursor, dedup_key)) {
        return;
      }

      SvCallerInfo caller = {0};
      SvClassifyCallerAddressNoWalk((const void*)(uintptr_t)caller_rip, &caller);
      const uint32_t ssn = ExtractNtdllStubSsn(r10_rip);
      EmitIndirectSyscallTelemetry(r10_rip, caller_rip, rax_status, ssn, &caller,
                                   kSvSignalCallStackSpoofedSyscall, 95u);
    }
  }
}

void SvOnSyscallIcSlowPathGuarded(_In_ uint64_t r10_rip, _In_ uint64_t orig_rsp,
                                  _In_ uint64_t rax_status, _In_ uint32_t reason_hint,
                                  _In_ uint32_t tid_slot) {
  __try {
    SvOnSyscallIcSlowPath(r10_rip, orig_rsp, rax_status, reason_hint);
  } __finally {
    SvSyscallIcReleaseTidSlot(tid_slot);
  }
}

// ---------------------------------------------------------------------------
// Module Range Tracking, Hooked-Stub Bitmap, Init & Watchdog
// ---------------------------------------------------------------------------

static size_t ExtractWideBasenameAscii(_In_reads_(full_chars) const uint16_t* full_path,
                                       _In_ size_t full_chars,
                                       _Out_writes_to_(out_cap, return) char* out_ascii,
                                       _In_ size_t out_cap) {
  size_t last_sep = 0u;
  bool found = false;
  for (size_t i = 0u; i < full_chars; ++i) {
    if (full_path[i] == L'\\' || full_path[i] == L'/') {
      last_sep = i;
      found = true;
    }
  }
  const size_t start = found ? (last_sep + 1u) : 0u;
  return SvUtf16ToUtf8(full_path + start, full_chars - start, out_ascii, out_cap, NULL);
}

_Use_decl_annotations_ void SvSyscallIcSetSelfModule(PVOID module_base, size_t image_size) {
  if (module_base == NULL || image_size < 0x1000u) {
    return;
  }
  const uint64_t start = (uint64_t)(uintptr_t)module_base;
  const uint64_t end = start + (uint64_t)image_size;
  if (end <= start) {
    return;
  }
  LockIcState();
  PublishRangeOrdered(&g_ic_self_base, &g_ic_self_end, start, end);
  SetCoreRangeSlotLocked(0u, start, end);
  UnlockIcState();
}

_Use_decl_annotations_ void SvSyscallIcSetLateAttachMode(bool late_attach) {
  SvAtomicStoreU32(&g_ic_late_attach, late_attach ? 1u : 0u);
}

bool SvSyscallIcIsEnabled(void) {
  return SvAtomicLoadU32(&g_ic_enabled) != 0u;
}

bool SvSyscallIcHasClrJitAllocBases(void) {
  return SvAtomicLoadU32(&g_ic_clr_jit_alloc_count) != 0u;
}

// Maintains strict invariant `g_ic_clr_jit_alloc_count >= live_nonzero_slots` under a leaf
// writer lock so lock-free IC readers (`IsRegisteredClrJitAllocBase`) never observe transient
// zero counts or missed revocations, and concurrent inserts never allocate duplicate slots.
_Use_decl_annotations_ void SvSyscallIcRegisterClrJitAllocBase(const void* alloc_base) {
  const uint64_t base_va = (uint64_t)(uintptr_t)alloc_base;
  if (base_va < 0x10000ULL) {
    return;
  }

  while (SvAtomicCompareExchangeU32(&g_ic_clr_jit_write_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }

  uint32_t empty_idx = kSvIcClrJitAllocSlots;
  bool exists = false;
  for (uint32_t i = 0u; i < kSvIcClrJitAllocSlots; ++i) {
    const uint64_t cur = SvAtomicLoadU64(&g_ic_clr_jit_alloc_bases[i]);
    if (cur == base_va) {
      exists = true;
      break;
    }
    if (empty_idx == kSvIcClrJitAllocSlots && cur == 0u) {
      empty_idx = i;
    }
  }

  if (!exists) {
    if (empty_idx < kSvIcClrJitAllocSlots) {
      (void)SvAtomicIncrementU32(&g_ic_clr_jit_alloc_count);
      SvAtomicMemoryBarrier();
      SvAtomicStoreU64(&g_ic_clr_jit_alloc_bases[empty_idx], base_va);
    } else {
      const uint32_t slot =
          (SvAtomicIncrementU32(&g_ic_clr_jit_alloc_cursor) - 1u) & (kSvIcClrJitAllocSlots - 1u);
      SvAtomicStoreU64(&g_ic_clr_jit_alloc_bases[slot], base_va);
    }
  }

  SvAtomicStoreU32(&g_ic_clr_jit_write_lock, 0u);
}

_Use_decl_annotations_ void SvSyscallIcRevokeClrJitAllocBase(const void* alloc_base) {
  const uint64_t base_va = (uint64_t)(uintptr_t)alloc_base;
  if (base_va < 0x10000ULL || SvAtomicLoadU32(&g_ic_clr_jit_alloc_count) == 0u) {
    return;
  }

  while (SvAtomicCompareExchangeU32(&g_ic_clr_jit_write_lock, 1u, 0u) != 0u) {
    SvCpuRelax();
  }

  for (uint32_t i = 0u; i < kSvIcClrJitAllocSlots; ++i) {
    if (SvAtomicLoadU64(&g_ic_clr_jit_alloc_bases[i]) == base_va) {
      SvAtomicStoreU64(&g_ic_clr_jit_alloc_bases[i], 0u);
      SvAtomicMemoryBarrier();
      (void)SvAtomicDecrementU32(&g_ic_clr_jit_alloc_count);
    }
  }

  SvAtomicStoreU32(&g_ic_clr_jit_write_lock, 0u);
}

_Use_decl_annotations_ void SvSyscallIcRegisterHookedNtdllStub(const void* target_addr) {
  if (target_addr == NULL) {
    return;
  }
  uint8_t code[32] = {0};
  if (!SvSafeCopyBytes(code, target_addr, sizeof(code))) {
    return;
  }

  // Locate exact `0F 05` (`syscall`) followed by `C3` (`ret`) inside [target_addr .. +32).
  // Handles NtQuerySystemTime's 16-byte stride shift with exact precision.
  uint64_t syscall_ret_va = 0u;
  for (size_t i = 0u; i + 2u < sizeof(code); ++i) {
    if (code[i] == 0x0Fu && code[i + 1u] == 0x05u && code[i + 2u] == 0xC3u) {
      syscall_ret_va = (uint64_t)(uintptr_t)target_addr + (uint64_t)(i + 2u);
      break;
    }
  }
  if (syscall_ret_va == 0u) {
    return;
  }

  LockIcState();
  bool dup = false;
  for (uint32_t i = 0u; i < g_ic_pending_stub_count; ++i) {
    if (g_ic_pending_stub_rets[i] == syscall_ret_va) {
      dup = true;
      break;
    }
  }
  if (!dup && g_ic_pending_stub_count < kSvIcMaxPendingStubs) {
    g_ic_pending_stub_rets[g_ic_pending_stub_count++] = syscall_ret_va;
  }
  if (SvAtomicLoadU64(&g_ic_ntdll_stub_min_va) != 0u) {
    SetBitmapBitForStubRet(syscall_ret_va);
  }
  UnlockIcState();
}

_Use_decl_annotations_ void SvSyscallIcNotifyModuleLoaded(PVOID module_base, size_t image_size,
                                                          const char* basename, size_t name_len) {
  if (module_base == NULL || image_size < 0x1000u || basename == NULL || name_len == 0u) {
    return;
  }
  const uint64_t start = (uint64_t)(uintptr_t)module_base;
  const uint64_t end = start + (uint64_t)image_size;
  if (end <= start) {
    return;
  }

  if (SvAsciiEqualsIgnoreCase(basename, name_len, "win32u.dll", 10u)) {
    LockIcState();
    PublishRangeOrdered(&g_ic_win32u_base, &g_ic_win32u_end, start, end);
    InsertCoreRangeLocked(start, end);
    UnlockIcState();
    return;
  }

  if (SvAsciiEqualsIgnoreCase(basename, name_len, "ntdll.dll", 9u)) {
    LockIcState();
    PublishRangeOrdered(&g_ic_ntdll_base, &g_ic_ntdll_end, start, end);
    SetCoreRangeSlotLocked(1u, start, end);
    UnlockIcState();
    return;
  }

  if (SvAsciiEqualsIgnoreCase(basename, name_len, "kernelbase.dll", 14u)) {
    LockIcState();
    PublishRangeOrdered(&g_ic_kernelbase_base, &g_ic_kernelbase_end, start, end);
    SetCoreRangeSlotLocked(2u, start, end);
    UnlockIcState();
    return;
  }

  if (SvAsciiEqualsIgnoreCase(basename, name_len, "kernel32.dll", 12u)) {
    LockIcState();
    SetCoreRangeSlotLocked(3u, start, end);
    UnlockIcState();
    return;
  }

  if (IsCoreOsCacheBasename(basename, name_len)) {
    InsertCoreRange(start, end);
  }
}

_Use_decl_annotations_ void SvSyscallIcNotifyModuleUnloaded(PVOID module_base) {
  if (module_base == NULL) {
    return;
  }
  const uint64_t target_start = (uint64_t)(uintptr_t)module_base;

  LockIcState();
  if (SvAtomicLoadU64(&g_ic_win32u_base) == target_start) {
    ClearRangeOrdered(&g_ic_win32u_base, &g_ic_win32u_end);
  }
  if (SvAtomicLoadU64(&g_ic_kernelbase_base) == target_start) {
    ClearRangeOrdered(&g_ic_kernelbase_base, &g_ic_kernelbase_end);
  }
  for (uint32_t i = 0u; i < kSvIcCoreRangeCount; ++i) {
    if (SvAtomicLoadU64(&g_ic_core_ranges[i].start) == target_start) {
      ClearRangeOrdered(&g_ic_core_ranges[i].start, &g_ic_core_ranges[i].end);
    }
  }
  UnlockIcState();
}

static PVOID DiscoverInitialModulesFromPeb(void) {
  const SvTebPrefix* teb = (const SvTebPrefix*)NtCurrentTeb();
  const PPEB peb = (teb != NULL) ? teb->process_environment_block : NULL;
  PPEB_LDR_DATA ldr = NULL;
  if (peb == NULL || !SvSafeReadPtr(&peb->Ldr, (PVOID*)&ldr) || ldr == NULL) {
    return NULL;
  }

  PVOID ntdll_base = NULL;
  const LIST_ENTRY* head = &ldr->InMemoryOrderModuleList;
  LIST_ENTRY* cur = NULL;
  if (!SvSafeReadPtr(&head->Flink, (PVOID*)&cur)) {
    return NULL;
  }

  for (uint32_t iter = 0u; iter < 512u && cur != NULL && cur != head; ++iter) {
    const LDR_DATA_TABLE_ENTRY* entry =
        CONTAINING_RECORD(cur, LDR_DATA_TABLE_ENTRY, InMemoryOrderLinks);
    PVOID dll_base = NULL;
    (void)SvSafeReadPtr(&entry->DllBase, &dll_base);

    LIST_ENTRY* next_link = NULL;
    if (!SvSafeReadPtr(&cur->Flink, (PVOID*)&next_link)) {
      break;
    }
    cur = next_link;

    if (dll_base == NULL) {
      continue;
    }

    SvPeExportInfo exp = {0};
    if (!SvPeGetExportInfo(dll_base, &exp) || exp.size_of_image < 0x1000u) {
      continue;
    }

    uint16_t full_wide[200] = {0};
    size_t full_chars = 0u;
    char base_ascii[64] = {0};
    size_t base_len = 0u;
    if (SvSafeReadUnicodeString(&entry->FullDllName, full_wide, 200u, &full_chars, NULL) &&
        full_chars > 0u) {
      base_len = ExtractWideBasenameAscii(full_wide, full_chars, base_ascii, sizeof(base_ascii));
    } else if (exp.dll_name_len > 0u) {
      base_len = (exp.dll_name_len < sizeof(base_ascii)) ? exp.dll_name_len : sizeof(base_ascii);
      memcpy(base_ascii, exp.dll_name, base_len);
    }

    if (base_len > 0u) {
      if (SvAsciiEqualsIgnoreCase(base_ascii, base_len, "ntdll.dll", 9u) && ntdll_base == NULL) {
        ntdll_base = dll_base;
      }
      SvSyscallIcNotifyModuleLoaded(dll_base, exp.size_of_image, base_ascii, base_len);
    }
  }

  return ntdll_base;
}

NTSTATUS SvSyscallIcInit(void) {
  // Activate strictly when ControlPage explicitly opts into syscall instrumentation.
  if ((SvRingGetControlFlags() & kSvControlFlagEnableSyscallInstrumentation) == 0u) {
    return STATUS_SUCCESS;
  }

  if (SvAtomicCompareExchangeU32(&g_ic_init_once, 1u, 0u) != 0u) {
    return STATUS_ALREADY_INITIALIZED;
  }

  // Ensure self range is known even if SvSyscallIcInit is called without SvDllMain.
  if (SvAtomicLoadU64(&g_ic_self_end) == 0u) {
    PVOID self_base = NULL;
    if (RtlPcToFileHeader((PVOID)(uintptr_t)&SvSyscallIcInit, &self_base) != NULL &&
        self_base != NULL) {
      SvPeExportInfo self_exp = {0};
      if (SvPeGetExportInfo(self_base, &self_exp) && self_exp.size_of_image >= 0x1000u) {
        SvSyscallIcSetSelfModule(self_base, self_exp.size_of_image);
      }
    }
  }

  PVOID ntdll_base = DiscoverInitialModulesFromPeb();
  if (ntdll_base == NULL) {
    UNICODE_STRING ntdll_us = {0};
    RtlInitUnicodeString(&ntdll_us, L"ntdll.dll");
    (void)LdrGetDllHandle(NULL, NULL, &ntdll_us, &ntdll_base);
  }
  if (ntdll_base == NULL) {
    return STATUS_UNSUCCESSFUL;
  }

  SvPeExportInfo nt_exp = {0};
  if (!SvPeGetExportInfo(ntdll_base, &nt_exp) || nt_exp.size_of_image < 0x1000u) {
    return STATUS_UNSUCCESSFUL;
  }

  SvSyscallIcNotifyModuleLoaded(ntdll_base, nt_exp.size_of_image, "ntdll.dll", 9u);
  SvSyscallIcInitProcessIdentity();

  PVOID ki_user_exc = SvPeResolveExport(ntdll_base, &nt_exp, "KiUserExceptionDispatcher");
  SvNtSetInfoProcIcFn fn_set_info_proc =
      (SvNtSetInfoProcIcFn)SvPeResolveExport(ntdll_base, &nt_exp, "NtSetInformationProcess");
  SvNtGetCurrentProcessorNumberFn fn_get_cur_proc =
      (SvNtGetCurrentProcessorNumberFn)SvPeResolveExport(ntdll_base, &nt_exp,
                                                         "NtGetCurrentProcessorNumber");

  if (fn_set_info_proc == NULL) {
    return STATUS_UNSUCCESSFUL;
  }

  const uint64_t min_stub_va = FindNtdllMinSyscallStubVa(ntdll_base, &nt_exp);

  LockIcState();
  EnsureSentinelsLocked();
  SvAtomicStoreU64(&g_ic_ki_user_exception_dispatcher, (uint64_t)(uintptr_t)ki_user_exc);
  SvAtomicStoreU64(&g_ic_ntdll_stub_min_va, min_stub_va);
  g_ic_fn_get_cur_proc_num = fn_get_cur_proc;

  // Replay all ntdll!Nt* hooks registered during SvHooksInstallAll() into the 256B bitmap.
  if (min_stub_va != 0u) {
    for (uint32_t i = 0u; i < g_ic_pending_stub_count; ++i) {
      SetBitmapBitForStubRet(g_ic_pending_stub_rets[i]);
    }
  }
  UnlockIcState();

  // Take address of SvInstrumentationCallbackStub under /guard:cf so MSVC emits its RVA
  // into the PE Guard CF Function Table (.gfids), required by ntoskrnl on CFG processes.
  SvProcessInstrumentationCallbackInfo ic_info = {0};
  ic_info.version = 0u;
  ic_info.reserved = 0u;
  ic_info.callback = (PVOID)(uintptr_t)&SvInstrumentationCallbackStub;

  // Keep g_ic_enabled == 0 until NtSetInformationProcess(40) succeeds so a concurrent
  // SvSyscallIcVerifyWatchdog call cannot race ahead of kernel callback registration.
  uint32_t reent_slot = 0u;
  const bool entered = SvReentrancyEnter(&reent_slot);

  const NTSTATUS status =
      fn_set_info_proc(SV_NT_CURRENT_PROCESS, (ULONG)kSvIcProcessInstrumentationCallbackClass,
                       &ic_info, (ULONG)sizeof(ic_info));

  if (entered) {
    SvReentrancyLeave(reent_slot);
  }

  if (!NT_SUCCESS(status)) {
    return status;
  }

  SvAtomicStoreU32(&g_ic_enabled, 1u);
  SvAtomicMemoryBarrier();
  return STATUS_SUCCESS;
}

_Use_decl_annotations_ void SvSyscallIcVerifyWatchdog(const SvCallerInfo* caller) {
  if (SvAtomicLoadU32(&g_ic_enabled) == 0u || !SvRingIsActive() ||
      g_ic_fn_get_cur_proc_num == NULL) {
    return;
  }

  // Non-blocking try-lock: if another thread is already running a probe, skip cleanly.
  if (SvAtomicCompareExchangeU32(&g_ic_probe_lock, 1u, 0u) != 0u) {
    return;
  }

  const SvTebPrefix* teb = (const SvTebPrefix*)NtCurrentTeb();
  const uint64_t my_tid = (teb != NULL) ? (uint64_t)(uintptr_t)teb->client_id.UniqueThread : 0u;
  if (my_tid == 0u) {
    SvAtomicStoreU32(&g_ic_probe_lock, 0u);
    return;
  }

  SvAtomicStoreU32(&g_ic_probe_hit, 0u);
  SvAtomicMemoryBarrier();
  SvAtomicStoreU64(&g_ic_probe_tid, my_tid);
  SvAtomicMemoryBarrier();

  // Real 0F 05 syscall (Win11 26H2 SSN 0xFC); never uses user-mode-only NtQuerySystemTime.
  (void)g_ic_fn_get_cur_proc_num();

  SvAtomicStoreU64(&g_ic_probe_tid, 0u);
  SvAtomicMemoryBarrier();
  const uint32_t hit = SvAtomicLoadU32(&g_ic_probe_hit);
  SvAtomicStoreU32(&g_ic_probe_lock, 0u);

  if (hit == 0u && SvAtomicLoadU32(&g_ic_enabled) != 0u && SvRingIsActive()) {
    if (SvAtomicCompareExchangeU32(&g_ic_tamper_reported, 1u, 0u) == 0u) {
      SvRingIncrementUnhookDetected();
      const uint32_t trust = (caller != NULL) ? caller->trust_tier : (uint32_t)kSvCallerTrustApp;
      const uint32_t rva = (caller != NULL) ? caller->caller_rva : 0u;
      (void)SvRingPublishSecuritySignal(kSvSignalInstrumentationCallbackTampered,
                                        kSvSeverityCritical, 98u, trust, rva, 0u, NULL, 0u);
    }
  }
}

#else

// x86 (WoW64): ntoskrnl blocks KPROCESS+0x168 callback registration from WoW64 processes;
// compile cleanly as passive no-ops.

_Use_decl_annotations_ void SvSyscallIcSetSelfModule(PVOID module_base, size_t image_size) {
  (void)module_base;
  (void)image_size;
}

_Use_decl_annotations_ void SvSyscallIcSetLateAttachMode(bool late_attach) {
  (void)late_attach;
}

bool SvSyscallIcIsEnabled(void) {
  return false;
}

bool SvSyscallIcHasClrJitAllocBases(void) {
  return false;
}

_Use_decl_annotations_ void SvSyscallIcRegisterClrJitAllocBase(const void* alloc_base) {
  (void)alloc_base;
}

_Use_decl_annotations_ void SvSyscallIcRevokeClrJitAllocBase(const void* alloc_base) {
  (void)alloc_base;
}

_Use_decl_annotations_ void SvSyscallIcRegisterHookedNtdllStub(const void* target_addr) {
  (void)target_addr;
}

_Use_decl_annotations_ void SvSyscallIcNotifyModuleLoaded(PVOID module_base, size_t image_size,
                                                          const char* basename, size_t name_len) {
  (void)module_base;
  (void)image_size;
  (void)basename;
  (void)name_len;
}

_Use_decl_annotations_ void SvSyscallIcNotifyModuleUnloaded(PVOID module_base) {
  (void)module_base;
}

NTSTATUS SvSyscallIcInit(void) {
  return STATUS_SUCCESS;
}

_Use_decl_annotations_ void SvSyscallIcVerifyWatchdog(const SvCallerInfo* caller) {
  (void)caller;
}

#endif
