#ifndef SANDVISOR_HOOK_SRC_SV_SEH_H_
#define SANDVISOR_HOOK_SRC_SV_SEH_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#ifdef __cplusplus
extern "C" {
#endif

// Isolated leaf SEH memory-probe helpers.
// Every function catches ONLY expected memory-fault exceptions
// (ACCESS_VIOLATION, IN_PAGE_ERROR, DATATYPE_MISALIGNMENT) and performs
// zero side effects or lock acquisitions inside __try.

_Success_(return) bool SvSafeCopyBytes(_Out_writes_bytes_(size) void* dst, _In_opt_ const void* src,
                                       _In_ size_t size);

_Success_(return) bool SvSafeReadU32(_In_opt_ const void* src, _Out_ uint32_t* out_val);

_Success_(return) bool SvSafeReadU64(_In_opt_ const void* src, _Out_ uint64_t* out_val);

_Success_(return) bool SvSafeReadPtr(_In_opt_ const void* src, _Out_ PVOID* out_ptr);

// Safely copies bytes from an untrusted UNICODE_STRING into dst_chars (UTF-16LE code units).
// Uses anti-TOCTOU single-fetch of Length and Buffer before copying.
// On success, *out_chars receives the number of UTF-16 code units written (<= dst_cap_chars).
_Success_(return) bool SvSafeReadUnicodeString(_In_opt_ const UNICODE_STRING* untrusted_us,
                                               _Out_writes_to_(dst_cap_chars, *out_chars)
                                                   uint16_t* dst_chars,
                                               _In_ size_t dst_cap_chars, _Out_ size_t* out_chars,
                                               _Out_opt_ bool* truncated);

// Safely copies a NUL-terminated untrusted UTF-16LE string into dst_chars.
_Success_(return) bool SvSafeReadWideString(_In_opt_ const uint16_t* untrusted_str,
                                            _Out_writes_to_(dst_cap_chars, *out_chars)
                                                uint16_t* dst_chars,
                                            _In_ size_t dst_cap_chars, _Out_ size_t* out_chars,
                                            _Out_opt_ bool* truncated);

// Safely copies a NUL-terminated untrusted ANSI/UTF-8 string into dst.
_Success_(return) bool SvSafeReadAnsiString(_In_opt_ const char* untrusted_str,
                                            _Out_writes_to_(dst_cap, *out_len) char* dst,
                                            _In_ size_t dst_cap, _Out_ size_t* out_len,
                                            _Out_opt_ bool* truncated);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_SEH_H_
