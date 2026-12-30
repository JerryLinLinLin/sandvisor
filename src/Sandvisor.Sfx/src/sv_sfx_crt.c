#include "sv_sfx_crt.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <intrin.h>
#include <sal.h>

// ---------------------------------------------------------------------------
// /GS Security Cookie + Load Configuration (CFG / EHCONT / DependentLoadFlags)
// ---------------------------------------------------------------------------

#define SV_SFX_DEFAULT_SECURITY_COOKIE ((uintptr_t)0x00002B992DDFA232ULL)

__declspec(align(64)) uintptr_t __security_cookie = SV_SFX_DEFAULT_SECURITY_COOKIE;
uintptr_t __security_cookie_complement = ~SV_SFX_DEFAULT_SECURITY_COOKIE;

extern const unsigned char _guard_dispatch_icall_nop;
extern const unsigned char _guard_xfg_dispatch_icall_nop;

static void __fastcall SvSfxGuardCheckIcallNop(_In_ uintptr_t target) {
  (void)target;
}

#pragma section(".00cfg", read)

__declspec(allocate(".00cfg")) volatile PVOID __guard_check_icall_fptr =
    (PVOID)SvSfxGuardCheckIcallNop;

__declspec(allocate(".00cfg")) volatile PVOID __guard_xfg_check_icall_fptr =
    (PVOID)SvSfxGuardCheckIcallNop;

__declspec(allocate(".00cfg")) volatile PVOID __guard_dispatch_icall_fptr =
    (PVOID)&_guard_dispatch_icall_nop;

__declspec(allocate(".00cfg")) volatile PVOID __guard_xfg_dispatch_icall_fptr =
    (PVOID)&_guard_xfg_dispatch_icall_nop;

__declspec(allocate(".00cfg")) volatile PVOID __guard_xfg_table_dispatch_icall_fptr =
    (PVOID)&_guard_xfg_dispatch_icall_nop;

// Linker-synthesized CFG / EHCONT symbols.
extern PVOID __guard_fids_table[];
extern ULONG __guard_fids_count;
extern ULONG __guard_flags;
extern PVOID __guard_iat_table[];
extern ULONG __guard_iat_count;
extern PVOID __guard_longjmp_table[];
extern ULONG __guard_longjmp_count;
extern PVOID __enclave_config;
extern PVOID __guard_eh_cont_table[];
extern ULONG __guard_eh_cont_count;

// Load configuration directory read by the Windows loader for /GS, CFG, EHCONT,
// and /DEPENDENTLOADFLAG:0x800 (the linker patches DependentLoadFlags in place).
const IMAGE_LOAD_CONFIG_DIRECTORY _load_config_used = {
    .Size = sizeof(IMAGE_LOAD_CONFIG_DIRECTORY),
    .SecurityCookie = (uintptr_t)&__security_cookie,
    .GuardCFCheckFunctionPointer = (uintptr_t)&__guard_check_icall_fptr,
    .GuardCFDispatchFunctionPointer = (uintptr_t)&__guard_dispatch_icall_fptr,
    .GuardCFFunctionTable = (uintptr_t)__guard_fids_table,
    .GuardCFFunctionCount = (uintptr_t)&__guard_fids_count,
    .GuardFlags = (DWORD)(uintptr_t)&__guard_flags,
    .GuardAddressTakenIatEntryTable = (uintptr_t)__guard_iat_table,
    .GuardAddressTakenIatEntryCount = (uintptr_t)&__guard_iat_count,
    .GuardLongJumpTargetTable = (uintptr_t)__guard_longjmp_table,
    .GuardLongJumpTargetCount = (uintptr_t)&__guard_longjmp_count,
    .EnclaveConfigurationPointer = (uintptr_t)&__enclave_config,
    .GuardEHContinuationTable = (uintptr_t)__guard_eh_cont_table,
    .GuardEHContinuationCount = (uintptr_t)&__guard_eh_cont_count,
    .GuardXFGCheckFunctionPointer = (uintptr_t)&__guard_xfg_check_icall_fptr,
    .GuardXFGDispatchFunctionPointer = (uintptr_t)&__guard_xfg_dispatch_icall_fptr,
    .GuardXFGTableDispatchFunctionPointer = (uintptr_t)&__guard_xfg_table_dispatch_icall_fptr,
};

// ---------------------------------------------------------------------------
// Minimal /GS Unwind Helper (__GSHandlerCheck)
// ---------------------------------------------------------------------------

extern void __security_check_cookie(_In_ uintptr_t cookie);

typedef struct SvSfxGsHandlerData {
  union {
    ULONG bits;
    struct {
      ULONG e_handler : 1;
      ULONG u_handler : 1;
      ULONG has_alignment : 1;
      ULONG cookie_offset : 29;
    } flags;
  } u;
  LONG aligned_base_offset;
  LONG alignment;
} SvSfxGsHandlerData;

typedef struct SvSfxUnwindInfoPrefix {
  uint8_t version_and_flags;
  uint8_t size_of_prolog;
  uint8_t count_of_codes;
  uint8_t frame_register_and_offset;
} SvSfxUnwindInfoPrefix;

EXCEPTION_DISPOSITION __GSHandlerCheck(_In_ PEXCEPTION_RECORD exception_record,
                                       _In_ PVOID establisher_frame,
                                       _Inout_ PCONTEXT context_record,
                                       _Inout_ PDISPATCHER_CONTEXT dispatcher_context) {
  (void)exception_record;
  (void)context_record;

  const SvSfxGsHandlerData* gs_data = (const SvSfxGsHandlerData*)dispatcher_context->HandlerData;
  uintptr_t cookie_base = (uintptr_t)establisher_frame;
  if (gs_data->u.flags.has_alignment != 0u && gs_data->alignment != 0u) {
    cookie_base = (cookie_base + (uintptr_t)(intptr_t)gs_data->aligned_base_offset) &
                  ~((uintptr_t)gs_data->alignment - 1u);
  }

  const intptr_t cookie_offset = (intptr_t)(int32_t)(gs_data->u.bits & ~7u);
  const uintptr_t stored_cookie = *(const uintptr_t*)((const uint8_t*)cookie_base + cookie_offset);

  uintptr_t xor_base = (uintptr_t)establisher_frame;
  if (dispatcher_context->FunctionEntry != NULL) {
    const SvSfxUnwindInfoPrefix* unwind_info =
        (const SvSfxUnwindInfoPrefix*)((uintptr_t)dispatcher_context->ImageBase +
                                       (uintptr_t)dispatcher_context->FunctionEntry->UnwindData);
    const uint8_t frame_register = unwind_info->frame_register_and_offset & 0x0Fu;
    if (frame_register != 0u) {
      const uint8_t frame_offset = (unwind_info->frame_register_and_offset >> 4) & 0x0Fu;
      xor_base += (uintptr_t)frame_offset * 16u;
    }
  }

  __security_check_cookie(stored_cookie ^ xor_base);
  return ExceptionContinueSearch;
}

// ---------------------------------------------------------------------------
// Zero-CRT Entry Point
// ---------------------------------------------------------------------------

static __declspec(safebuffers) void InitSecurityCookie(void) {
  if (__security_cookie != SV_SFX_DEFAULT_SECURITY_COOKIE && __security_cookie != 0u) {
    return;
  }

  LARGE_INTEGER qpc = {0};
  FILETIME sys_time = {0};
  (void)QueryPerformanceCounter(&qpc);
  GetSystemTimeAsFileTime(&sys_time);

  uint64_t entropy = (uint64_t)qpc.QuadPart ^
                     (((uint64_t)sys_time.dwHighDateTime << 32) | (uint64_t)sys_time.dwLowDateTime);
  entropy ^= (uint64_t)(uintptr_t)GetModuleHandleW(NULL);
  entropy ^= (uint64_t)(uintptr_t)&__security_cookie;
  entropy ^= ((uint64_t)GetCurrentProcessId() << 16) ^ (uint64_t)GetCurrentThreadId();
  entropy ^= __rdtsc();

  uintptr_t cookie = (uintptr_t)(entropy & 0x0000FFFFFFFFFFFFULL);
  if (cookie == SV_SFX_DEFAULT_SECURITY_COOKIE || cookie == 0u) {
    cookie = SV_SFX_DEFAULT_SECURITY_COOKIE + 1u;
  }

  __security_cookie = cookie;
  __security_cookie_complement = ~cookie;
}

__declspec(safebuffers) __declspec(noreturn) void WINAPI SvSfxEntry(void) {
  InitSecurityCookie();
  const uint32_t exit_code = SvSfxMain();
  ExitProcess(exit_code);
}

__declspec(noreturn) void __cdecl __report_rangecheckfailure(void) {
  __fastfail(FAST_FAIL_RANGE_CHECK_FAILURE);
}

// ---------------------------------------------------------------------------
// Compiler-Emitted Intrinsic Memory Functions (zero-CRT)
// ---------------------------------------------------------------------------

#pragma function(memset)
_Use_decl_annotations_ void* __cdecl memset(void* dst, int val, size_t count) {
  const uint8_t byte_val = (uint8_t)val;
#pragma warning(suppress : 6001)  // Null-guarding _Out_ destination pointer before __stosb.
  if (dst != NULL && count > 0u) {
#pragma warning(suppress : 6001)  // __stosb initializes every byte of dst[0..count-1].
    __stosb((uint8_t*)dst, byte_val, count);
  }
#pragma warning(suppress : 6001)  // dst was fully initialized by __stosb when count > 0.
  return dst;
}

#pragma function(memcpy)
_Use_decl_annotations_ void* __cdecl memcpy(void* dst, const void* src, size_t count) {
#pragma warning(suppress : 6001)  // Null-guarding _Out_ destination pointer before __movsb.
  if (dst != NULL && src != NULL && count > 0u) {
#pragma warning(suppress : 6001)  // __movsb writes every byte of dst[0..count-1].
    __movsb((uint8_t*)dst, (const uint8_t*)src, count);
  }
#pragma warning(suppress : 6001)  // dst was fully initialized by __movsb when count > 0.
  return dst;
}

#pragma function(memmove)
_Use_decl_annotations_ void* __cdecl memmove(void* dst, const void* src, size_t count) {
#pragma warning(suppress : 6001)  // Pointer alias to initialize dst byte-by-byte below.
  volatile uint8_t* d = (volatile uint8_t*)dst;
  const volatile uint8_t* s = (const volatile uint8_t*)src;
  if (d == NULL || s == NULL || d == s || count == 0u) {
#pragma warning(suppress : 6001)  // No-op move when aliases match, NULL, or count is zero.
    return dst;
  }
  if ((uintptr_t)d < (uintptr_t)s) {
    for (size_t i = 0u; i < count; ++i) {
      d[i] = s[i];
    }
  } else {
    for (size_t i = count; i > 0u; --i) {
      d[i - 1u] = s[i - 1u];
    }
  }
#pragma warning(suppress : 6001)  // Loop above initialized all count bytes of dst.
  return dst;
}

#pragma function(memcmp)
_Use_decl_annotations_ int __cdecl memcmp(const void* lhs, const void* rhs, size_t count) {
  const uint8_t* a = (const uint8_t*)lhs;
  const uint8_t* b = (const uint8_t*)rhs;
  if (a == NULL || b == NULL) {
    return 0;
  }
  for (size_t i = 0u; i < count; ++i) {
    if (a[i] != b[i]) {
      return (a[i] < b[i]) ? -1 : 1;
    }
  }
  return 0;
}
