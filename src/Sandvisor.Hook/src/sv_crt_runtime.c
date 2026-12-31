#include "sv_crt_runtime.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <intrin.h>
#include <sal.h>

#include "sv_ntapi.h"

// ---------------------------------------------------------------------------
// /GS Security Cookie + Load Configuration (CFG / EHCONT / SAFESEH)
// ---------------------------------------------------------------------------

#if defined(_M_AMD64)
#define SV_DEFAULT_SECURITY_COOKIE ((uintptr_t)0x00002B992DDFA232ULL)
#else
#define SV_DEFAULT_SECURITY_COOKIE ((uintptr_t)0xBB40E64Eu)
#endif

__declspec(align(64)) uintptr_t __security_cookie = SV_DEFAULT_SECURITY_COOKIE;
uintptr_t __security_cookie_complement = ~SV_DEFAULT_SECURITY_COOKIE;

// CFG check/dispatch function pointers placed in .00cfg read-only loader section.
#if defined(_M_AMD64)
extern const unsigned char _guard_dispatch_icall_nop;
extern const unsigned char _guard_xfg_dispatch_icall_nop;
#endif

static void __fastcall SvGuardCheckIcallNop(_In_ uintptr_t target) {
  (void)target;
}

#pragma section(".00cfg", read)

__declspec(allocate(".00cfg")) volatile PVOID __guard_check_icall_fptr =
    (PVOID)SvGuardCheckIcallNop;

__declspec(allocate(".00cfg")) volatile PVOID __guard_xfg_check_icall_fptr =
    (PVOID)SvGuardCheckIcallNop;

#if defined(_M_AMD64)
__declspec(allocate(".00cfg")) volatile PVOID __guard_dispatch_icall_fptr =
    (PVOID)&_guard_dispatch_icall_nop;

__declspec(allocate(".00cfg")) volatile PVOID __guard_xfg_dispatch_icall_fptr =
    (PVOID)&_guard_xfg_dispatch_icall_nop;

__declspec(allocate(".00cfg")) volatile PVOID __guard_xfg_table_dispatch_icall_fptr =
    (PVOID)&_guard_xfg_dispatch_icall_nop;
#endif

// Linker-synthesized CFG / EHCONT / SAFESEH symbols.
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

#if defined(_M_IX86)
extern PVOID __safe_se_handler_table[];
extern BYTE __safe_se_handler_count;
#endif

// Load configuration directory read by ntdll loader for /GS, CFG, EHCONT, and SAFESEH.
// Uses Windows SDK IMAGE_LOAD_CONFIG_DIRECTORY directly.
const IMAGE_LOAD_CONFIG_DIRECTORY _load_config_used = {
    .Size = sizeof(IMAGE_LOAD_CONFIG_DIRECTORY),
    .SecurityCookie = (uintptr_t)&__security_cookie,
#if defined(_M_IX86)
    .SEHandlerTable = (uintptr_t)__safe_se_handler_table,
    .SEHandlerCount = (uintptr_t)&__safe_se_handler_count,
#endif
    .GuardCFCheckFunctionPointer = (uintptr_t)&__guard_check_icall_fptr,
#if defined(_M_AMD64)
    .GuardCFDispatchFunctionPointer = (uintptr_t)&__guard_dispatch_icall_fptr,
#endif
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
#if defined(_M_AMD64)
    .GuardXFGCheckFunctionPointer = (uintptr_t)&__guard_xfg_check_icall_fptr,
    .GuardXFGDispatchFunctionPointer = (uintptr_t)&__guard_xfg_dispatch_icall_fptr,
    .GuardXFGTableDispatchFunctionPointer = (uintptr_t)&__guard_xfg_table_dispatch_icall_fptr,
#endif
};

// ---------------------------------------------------------------------------
// Minimal SEH Runtime Bridge (x86 _except_handler4, x64 __GSHandlerCheck*)
// ---------------------------------------------------------------------------

#if defined(_M_IX86)
extern void __fastcall __security_check_cookie(_In_ uintptr_t cookie);

extern EXCEPTION_DISPOSITION __cdecl _except_handler4_common(
    _In_ PUINT_PTR cookie_pointer, _In_ void(__fastcall* cookie_check_function)(uintptr_t),
    _In_ PEXCEPTION_RECORD exception_record, _In_ PVOID establisher_frame,
    _Inout_ PCONTEXT context_record, _Inout_ PVOID dispatcher_context);

EXCEPTION_DISPOSITION __cdecl _except_handler4(_In_ PEXCEPTION_RECORD exception_record,
                                               _In_ PVOID establisher_frame,
                                               _Inout_ PCONTEXT context_record,
                                               _Inout_ PVOID dispatcher_context) {
  return _except_handler4_common(&__security_cookie, __security_check_cookie, exception_record,
                                 establisher_frame, context_record, dispatcher_context);
}
#endif

#if defined(_M_AMD64)
extern void __security_check_cookie(_In_ uintptr_t cookie);

typedef struct SvGsHandlerData {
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
} SvGsHandlerData;

typedef struct SvUnwindInfoPrefix {
  uint8_t version_and_flags;
  uint8_t size_of_prolog;
  uint8_t count_of_codes;
  uint8_t frame_register_and_offset;
} SvUnwindInfoPrefix;

static void SvGsHandlerCheckCommon(_In_ PVOID establisher_frame,
                                   _In_ PDISPATCHER_CONTEXT dispatcher_context,
                                   _In_ const SvGsHandlerData* gs_data) {
  uintptr_t cookie_base = (uintptr_t)establisher_frame;
  if (gs_data->u.flags.has_alignment != 0u) {
    // Reconstruct aligned frame base when stack was dynamically over-aligned.
    const ULONG alignment = gs_data->alignment;
    if (alignment != 0u) {
      cookie_base = (cookie_base + (uintptr_t)(intptr_t)gs_data->aligned_base_offset) &
                    ~((uintptr_t)alignment - 1u);
    }
  }

  // Sign-extend the 32-bit cookie offset to match MSVC 14.51 libcmt!__GSHandlerCheckCommon.
  const intptr_t cookie_offset = (intptr_t)(int32_t)(gs_data->u.bits & ~7u);
  const uintptr_t stored_cookie = *(const uintptr_t*)((const uint8_t*)cookie_base + cookie_offset);

  // Compute XOR base from establisher_frame + UNWIND_INFO FrameOffset * 16 (when FrameRegister !=
  // 0), independent of HasAlignment, matching MSVC 14.51 libcmt!__GSHandlerCheckCommon.
  uintptr_t xor_base = (uintptr_t)establisher_frame;
  if (dispatcher_context != NULL && dispatcher_context->FunctionEntry != NULL) {
    const SvUnwindInfoPrefix* unwind_info =
        (const SvUnwindInfoPrefix*)((uintptr_t)dispatcher_context->ImageBase +
                                    (uintptr_t)dispatcher_context->FunctionEntry->UnwindData);
    const uint8_t frame_register = unwind_info->frame_register_and_offset & 0x0Fu;
    if (frame_register != 0u) {
      const uint8_t frame_offset = (unwind_info->frame_register_and_offset >> 4) & 0x0Fu;
      xor_base += (uintptr_t)frame_offset * 16u;
    }
  }

  __security_check_cookie(stored_cookie ^ xor_base);
}

EXCEPTION_DISPOSITION __GSHandlerCheck(_In_ PEXCEPTION_RECORD exception_record,
                                       _In_ PVOID establisher_frame,
                                       _Inout_ PCONTEXT context_record,
                                       _Inout_ PDISPATCHER_CONTEXT dispatcher_context) {
  (void)exception_record;
  (void)context_record;
  SvGsHandlerCheckCommon(establisher_frame, dispatcher_context,
                         (const SvGsHandlerData*)dispatcher_context->HandlerData);
  return ExceptionContinueSearch;
}

EXCEPTION_DISPOSITION __GSHandlerCheck_SEH(_In_ PEXCEPTION_RECORD exception_record,
                                           _In_ PVOID establisher_frame,
                                           _Inout_ PCONTEXT context_record,
                                           _Inout_ PDISPATCHER_CONTEXT dispatcher_context) {
  const ULONG* scope_count = (const ULONG*)dispatcher_context->HandlerData;
  const uintptr_t gs_offset = sizeof(ULONG) + ((uintptr_t)(*scope_count) * (4u * sizeof(ULONG)));
  const SvGsHandlerData* gs_data =
      (const SvGsHandlerData*)((const uint8_t*)dispatcher_context->HandlerData + gs_offset);
  SvGsHandlerCheckCommon(establisher_frame, dispatcher_context, gs_data);
  const bool is_unwinding = (exception_record->ExceptionFlags & 0x66u) != 0u;
  if (is_unwinding ? (gs_data->u.flags.u_handler != 0u) : (gs_data->u.flags.e_handler != 0u)) {
    return __C_specific_handler(exception_record, establisher_frame, context_record,
                                dispatcher_context);
  }
  return ExceptionContinueSearch;
}
#endif

// ---------------------------------------------------------------------------
// Zero-CRT Entry Point (initializes /GS cookie before any guarded frame runs)
// ---------------------------------------------------------------------------

static __declspec(safebuffers) void InitSecurityCookie(_In_ HINSTANCE instance) {
  if (__security_cookie != SV_DEFAULT_SECURITY_COOKIE && __security_cookie != 0u) {
    return;
  }

  LARGE_INTEGER qpc = {0};
  LARGE_INTEGER sys_time = {0};
  (void)NtQueryPerformanceCounter(&qpc, NULL);
  (void)NtQuerySystemTime(&sys_time);

  uint64_t entropy = (uint64_t)qpc.QuadPart ^ ((uint64_t)sys_time.QuadPart << 7);
  entropy ^= (uint64_t)(uintptr_t)instance;
  entropy ^= (uint64_t)(uintptr_t)&__security_cookie;
  entropy ^= ((uint64_t)SvGetCurrentProcessId() << 16) ^ (uint64_t)SvGetCurrentThreadId();
  entropy ^= __rdtsc();

#if defined(_M_AMD64)
  uintptr_t cookie = (uintptr_t)(entropy & 0x0000FFFFFFFFFFFFULL);
  if (cookie == SV_DEFAULT_SECURITY_COOKIE || cookie == 0u) {
    cookie = SV_DEFAULT_SECURITY_COOKIE + 1u;
  }
#else
  uintptr_t cookie = (uintptr_t)((uint32_t)(entropy ^ (entropy >> 32)));
  if (cookie == SV_DEFAULT_SECURITY_COOKIE || cookie == 0u || (cookie & 0xFFFF0000u) == 0u) {
    cookie = SV_DEFAULT_SECURITY_COOKIE + 1u;
  }
#endif

  __security_cookie = cookie;
  __security_cookie_complement = ~cookie;
}

__declspec(safebuffers) BOOL WINAPI SvDllEntry(_In_ HINSTANCE instance, _In_ DWORD reason,
                                               _In_opt_ LPVOID reserved) {
  if (reason == DLL_PROCESS_ATTACH) {
    InitSecurityCookie(instance);
  }
  return SvDllMain(instance, reason, reserved);
}

// /GS static array bounds check failure handler (zero-CRT fast-fail via int 29h).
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

// ---------------------------------------------------------------------------
// Bounded Zero-CRT String Utilities
// ---------------------------------------------------------------------------

static char AsciiToLower(_In_ char c) {
  if (c >= 'A' && c <= 'Z') {
    return (char)(c + ('a' - 'A'));
  }
  return c;
}

size_t SvUtf16ToUtf8(_In_reads_(src_chars) const uint16_t* src, _In_ size_t src_chars,
                     _Out_writes_bytes_to_(dst_cap, return) char* dst, _In_ size_t dst_cap,
                     _Out_opt_ bool* truncated) {
  if (truncated != NULL) {
    *truncated = false;
  }
  if (src == NULL || dst == NULL || dst_cap == 0u || src_chars == 0u) {
    return 0u;
  }

  size_t out = 0u;
  for (size_t i = 0u; i < src_chars; ++i) {
    uint32_t cp = src[i];
    if (cp == 0u) {
      // Windows uses every character of a counted name, so what follows the NUL is part of it. Even
      // a NUL at the very end makes it another registry key.
      if (truncated != NULL) {
        *truncated = true;
      }
      break;
    }

    // Handle UTF-16 surrogate pairs safely.
    if (cp >= 0xD800u && cp <= 0xDBFFu) {
      if (i + 1u < src_chars && src[i + 1u] >= 0xDC00u && src[i + 1u] <= 0xDFFFu) {
        cp = 0x10000u + (((cp - 0xD800u) << 10) | ((uint32_t)src[i + 1u] - 0xDC00u));
        ++i;
      } else {
        cp = 0xFFFDu;
      }
    } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
      cp = 0xFFFDu;
    }

    if (cp < 0x80u) {
      if (out + 1u > dst_cap) {
        if (truncated != NULL) {
          *truncated = true;
        }
        break;
      }
      dst[out++] = (char)cp;
    } else if (cp < 0x800u) {
      if (out + 2u > dst_cap) {
        if (truncated != NULL) {
          *truncated = true;
        }
        break;
      }
      dst[out++] = (char)(0xC0u | (cp >> 6));
      dst[out++] = (char)(0x80u | (cp & 0x3Fu));
    } else if (cp < 0x10000u) {
      if (out + 3u > dst_cap) {
        if (truncated != NULL) {
          *truncated = true;
        }
        break;
      }
      dst[out++] = (char)(0xE0u | (cp >> 12));
      dst[out++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
      dst[out++] = (char)(0x80u | (cp & 0x3Fu));
    } else {
      if (out + 4u > dst_cap) {
        if (truncated != NULL) {
          *truncated = true;
        }
        break;
      }
      dst[out++] = (char)(0xF0u | (cp >> 18));
      dst[out++] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
      dst[out++] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
      dst[out++] = (char)(0x80u | (cp & 0x3Fu));
    }
  }

  return out;
}

bool SvAsciiContainsIgnoreCase(_In_reads_(haystack_len) const char* haystack,
                               _In_ size_t haystack_len, _In_reads_(needle_len) const char* needle,
                               _In_ size_t needle_len) {
  if (needle == NULL || needle_len == 0u) {
    return true;
  }
  if (haystack == NULL || haystack_len < needle_len) {
    return false;
  }

  const size_t limit = haystack_len - needle_len;
  for (size_t i = 0u; i <= limit; ++i) {
    size_t j = 0u;
    while (j < needle_len && (i + j) < haystack_len &&
           AsciiToLower(haystack[i + j]) == AsciiToLower(needle[j])) {
      ++j;
    }
    if (j == needle_len) {
      return true;
    }
  }
  return false;
}

bool SvWideEndsWithAsciiIgnoreCase(_In_reads_(text_chars) const uint16_t* text,
                                   _In_ size_t text_chars,
                                   _In_reads_(suffix_len) const char* suffix,
                                   _In_ size_t suffix_len) {
  if (text == NULL || suffix == NULL || text_chars < suffix_len) {
    return false;
  }
  const size_t start = text_chars - suffix_len;
  for (size_t i = 0u; i < suffix_len && (start + i) < text_chars; ++i) {
    const uint16_t wc = text[start + i];
    if (wc > 0x7Fu) {
      return false;
    }
    if (AsciiToLower((char)wc) != AsciiToLower(suffix[i])) {
      return false;
    }
  }
  return true;
}

size_t SvAsciiLen(_In_opt_z_ const char* text, _In_ size_t max_len) {
  if (text == NULL) {
    return 0u;
  }
  size_t len = 0u;
  while (len < max_len && text[len] != '\0') {
    ++len;
  }
  return len;
}

bool SvAsciiEqualsIgnoreCase(_In_reads_(a_len) const char* a, _In_ size_t a_len,
                             _In_reads_(b_len) const char* b, _In_ size_t b_len) {
  if (a == NULL || b == NULL || a_len != b_len) {
    return false;
  }
  for (size_t i = 0u; i < a_len; ++i) {
    if (AsciiToLower(a[i]) != AsciiToLower(b[i])) {
      return false;
    }
  }
  return true;
}

bool SvAsciiStartsWithIgnoreCase(_In_reads_(text_len) const char* text, _In_ size_t text_len,
                                 _In_reads_(prefix_len) const char* prefix,
                                 _In_ size_t prefix_len) {
  if (text == NULL || prefix == NULL || text_len < prefix_len) {
    return false;
  }
  for (size_t i = 0u; i < prefix_len; ++i) {
    if (AsciiToLower(text[i]) != AsciiToLower(prefix[i])) {
      return false;
    }
  }
  return true;
}

bool SvWideEqualsAsciiIgnoreCase(_In_reads_(text_chars) const uint16_t* text,
                                 _In_ size_t text_chars, _In_reads_(ascii_len) const char* ascii,
                                 _In_ size_t ascii_len) {
  if (text == NULL || ascii == NULL || text_chars != ascii_len) {
    return false;
  }
  for (size_t i = 0u; i < ascii_len; ++i) {
    const uint16_t wc = text[i];
    if (wc > 0x7Fu || AsciiToLower((char)wc) != AsciiToLower(ascii[i])) {
      return false;
    }
  }
  return true;
}

bool SvWideStartsWithAsciiIgnoreCase(_In_reads_(text_chars) const uint16_t* text,
                                     _In_ size_t text_chars,
                                     _In_reads_(prefix_len) const char* prefix,
                                     _In_ size_t prefix_len) {
  if (text == NULL || prefix == NULL || text_chars < prefix_len) {
    return false;
  }
  for (size_t i = 0u; i < prefix_len; ++i) {
    const uint16_t wc = text[i];
    if (wc > 0x7Fu || AsciiToLower((char)wc) != AsciiToLower(prefix[i])) {
      return false;
    }
  }
  return true;
}

bool SvWideContainsAsciiIgnoreCase(_In_reads_(text_chars) const uint16_t* text,
                                   _In_ size_t text_chars,
                                   _In_reads_(needle_len) const char* needle,
                                   _In_ size_t needle_len) {
  if (needle == NULL || needle_len == 0u) {
    return true;
  }
  if (text == NULL || text_chars < needle_len) {
    return false;
  }
  const size_t limit = text_chars - needle_len;
  for (size_t i = 0u; i <= limit; ++i) {
    size_t j = 0u;
    while (j < needle_len && (i + j) < text_chars) {
      const uint16_t wc = text[i + j];
      if (wc > 0x7Fu || AsciiToLower((char)wc) != AsciiToLower(needle[j])) {
        break;
      }
      ++j;
    }
    if (j == needle_len) {
      return true;
    }
  }
  return false;
}

size_t SvHexEncode(_In_reads_bytes_(src_len) const uint8_t* src, _In_ size_t src_len,
                   _Out_writes_bytes_to_(dst_cap, return) char* dst, _In_ size_t dst_cap) {
  static const char kHexDigits[17] = "0123456789abcdef";
  if (src == NULL || dst == NULL || dst_cap < 2u || src_len == 0u) {
    return 0u;
  }
  size_t out = 0u;
  for (size_t i = 0u; i < src_len && (out + 2u) <= dst_cap; ++i) {
    dst[out] = kHexDigits[(src[i] >> 4) & 0xFu];
    dst[out + 1u] = kHexDigits[src[i] & 0xFu];
    out += 2u;
  }
  return out;
}

static void WriteHexByteUpper(_Out_writes_bytes_(2) char* dst, _In_ uint8_t val) {
  static const char kHexUpper[17] = "0123456789ABCDEF";
  dst[0] = kHexUpper[(val >> 4) & 0xFu];
  dst[1] = kHexUpper[val & 0xFu];
}

size_t SvFormatGuid(_In_ const GUID* guid, _Out_writes_bytes_to_(dst_cap, return) char* dst,
                    _In_ size_t dst_cap) {
  if (guid == NULL || dst == NULL || dst_cap < 38u) {
    return 0u;
  }
  size_t p = 0u;
  dst[p++] = '{';
  WriteHexByteUpper(dst + p, (uint8_t)(guid->Data1 >> 24));
  p += 2u;
  WriteHexByteUpper(dst + p, (uint8_t)(guid->Data1 >> 16));
  p += 2u;
  WriteHexByteUpper(dst + p, (uint8_t)(guid->Data1 >> 8));
  p += 2u;
  WriteHexByteUpper(dst + p, (uint8_t)(guid->Data1));
  p += 2u;
  dst[p++] = '-';
  WriteHexByteUpper(dst + p, (uint8_t)(guid->Data2 >> 8));
  p += 2u;
  WriteHexByteUpper(dst + p, (uint8_t)(guid->Data2));
  p += 2u;
  dst[p++] = '-';
  WriteHexByteUpper(dst + p, (uint8_t)(guid->Data3 >> 8));
  p += 2u;
  WriteHexByteUpper(dst + p, (uint8_t)(guid->Data3));
  p += 2u;
  dst[p++] = '-';
  WriteHexByteUpper(dst + p, guid->Data4[0]);
  p += 2u;
  WriteHexByteUpper(dst + p, guid->Data4[1]);
  p += 2u;
  dst[p++] = '-';
  for (size_t i = 2u; i < 8u; ++i) {
    WriteHexByteUpper(dst + p, guid->Data4[i]);
    p += 2u;
  }
  dst[p++] = '}';
  return p;
}

size_t SvAppendAscii(_Inout_updates_(dst_cap) char* dst, _In_ size_t dst_cap, _In_ size_t pos,
                     _In_z_ const char* text) {
  for (size_t i = 0u; text[i] != '\0' && pos < dst_cap; ++i) {
    dst[pos++] = text[i];
  }
  return pos;
}

size_t SvFormatU32Dec(_In_ uint32_t value, _Out_writes_bytes_to_(dst_cap, return) char* dst,
                      _In_ size_t dst_cap) {
  if (dst == NULL || dst_cap == 0u) {
    return 0u;
  }
  char tmp[12];
  size_t n = 0u;
  do {
    tmp[n++] = (char)('0' + (value % 10u));
    value /= 10u;
  } while (value != 0u && n < sizeof(tmp));

  const size_t out_len = (n < dst_cap) ? n : dst_cap;
  for (size_t i = 0u; i < out_len; ++i) {
    dst[i] = tmp[n - 1u - i];
  }
  return out_len;
}

size_t SvFormatIpv4Port(_In_reads_bytes_(4) const uint8_t ipv4[4], _In_ uint16_t port,
                        _Out_writes_bytes_to_(dst_cap, return) char* dst, _In_ size_t dst_cap) {
  if (ipv4 == NULL || dst == NULL || dst_cap < 8u) {
    return 0u;
  }
  size_t p = 0u;
  for (size_t i = 0u; i < 4u; ++i) {
    if (i > 0u && p < dst_cap) {
      dst[p++] = '.';
    }
    p += SvFormatU32Dec((uint32_t)ipv4[i], dst + p, dst_cap - p);
  }
  if (p < dst_cap) {
    dst[p++] = ':';
  }
  p += SvFormatU32Dec((uint32_t)port, dst + p, dst_cap - p);
  return p;
}

size_t SvFormatU64Hex(_In_ uint64_t value, _Out_writes_bytes_to_(dst_cap, return) char* dst,
                      _In_ size_t dst_cap) {
  static const char kHexDigits[17] = "0123456789abcdef";
  if (dst == NULL || dst_cap < 3u) {
    return 0u;
  }
  size_t p = 0u;
  dst[p++] = '0';
  dst[p++] = 'x';
  bool started = false;
  for (int shift = 60; shift >= 0 && p < dst_cap; shift -= 4) {
    const uint8_t nib = (uint8_t)((value >> (uint32_t)shift) & 0xFu);
    if (nib != 0u || started || shift == 0) {
      dst[p++] = kHexDigits[nib];
      started = true;
    }
  }
  return p;
}

uint64_t SvFnv1a64(_In_reads_bytes_(len) const void* data, _In_ size_t len) {
  uint64_t hash = 14695981039346656037ULL;
  if (data == NULL) {
    return hash;
  }
  const uint8_t* bytes = (const uint8_t*)data;
  for (size_t i = 0u; i < len; ++i) {
    hash ^= (uint64_t)bytes[i];
    hash *= 1099511628211ULL;
  }
  return hash;
}
