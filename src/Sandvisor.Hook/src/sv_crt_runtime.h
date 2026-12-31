#ifndef SANDVISOR_HOOK_SRC_SV_CRT_RUNTIME_H_
#define SANDVISOR_HOOK_SRC_SV_CRT_RUNTIME_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>

#ifdef __cplusplus
extern "C" {
#endif

// Module DllMain invoked by SvDllEntry after /GS security cookie initialization.
// Must remain minimal, non-blocking, and Loader-Lock safe.
BOOL WINAPI SvDllMain(_In_ HINSTANCE instance, _In_ DWORD reason, _In_opt_ LPVOID reserved);

// Zero-CRT bounded UTF-16LE to UTF-8 conversion.
// Returns the number of UTF-8 bytes written (never exceeds dst_cap).
// Does not append a NUL terminator unless space permits; length is explicit.
// Stops at a NUL. *truncated is set when not all of src_chars were converted, for lack of space or
// because of a NUL. For a terminated string, pass its length and not that of its buffer.
size_t SvUtf16ToUtf8(_In_reads_(src_chars) const uint16_t* src, _In_ size_t src_chars,
                     _Out_writes_bytes_to_(dst_cap, return) char* dst, _In_ size_t dst_cap,
                     _Out_opt_ bool* truncated);

// Bounded NUL-terminated ASCII length (capped at max_len).
size_t SvAsciiLen(_In_opt_z_ const char* text, _In_ size_t max_len);

// Case-insensitive ASCII equality over bounded spans.
bool SvAsciiEqualsIgnoreCase(_In_reads_(a_len) const char* a, _In_ size_t a_len,
                             _In_reads_(b_len) const char* b, _In_ size_t b_len);

// Case-insensitive ASCII prefix check over bounded spans.
bool SvAsciiStartsWithIgnoreCase(_In_reads_(text_len) const char* text, _In_ size_t text_len,
                                 _In_reads_(prefix_len) const char* prefix, _In_ size_t prefix_len);

// Case-insensitive ASCII substring search over bounded byte spans.
bool SvAsciiContainsIgnoreCase(_In_reads_(haystack_len) const char* haystack,
                               _In_ size_t haystack_len, _In_reads_(needle_len) const char* needle,
                               _In_ size_t needle_len);

// Case-insensitive ASCII equality against bounded UTF-16LE buffer.
bool SvWideEqualsAsciiIgnoreCase(_In_reads_(text_chars) const uint16_t* text,
                                 _In_ size_t text_chars, _In_reads_(ascii_len) const char* ascii,
                                 _In_ size_t ascii_len);

// Case-insensitive ASCII prefix check over bounded UTF-16LE buffer.
bool SvWideStartsWithAsciiIgnoreCase(_In_reads_(text_chars) const uint16_t* text,
                                     _In_ size_t text_chars,
                                     _In_reads_(prefix_len) const char* prefix,
                                     _In_ size_t prefix_len);

// Case-insensitive ASCII suffix check over bounded UTF-16LE buffer.
bool SvWideEndsWithAsciiIgnoreCase(_In_reads_(text_chars) const uint16_t* text,
                                   _In_ size_t text_chars,
                                   _In_reads_(suffix_len) const char* suffix,
                                   _In_ size_t suffix_len);

// Case-insensitive ASCII substring check over bounded UTF-16LE buffer.
bool SvWideContainsAsciiIgnoreCase(_In_reads_(text_chars) const uint16_t* text,
                                   _In_ size_t text_chars,
                                   _In_reads_(needle_len) const char* needle,
                                   _In_ size_t needle_len);

// Encodes up to src_len bytes as lowercase ASCII hex into dst (returns bytes written).
size_t SvHexEncode(_In_reads_bytes_(src_len) const uint8_t* src, _In_ size_t src_len,
                   _Out_writes_bytes_to_(dst_cap, return) char* dst, _In_ size_t dst_cap);

// Formats a GUID as "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" (38 bytes, no NUL required).
size_t SvFormatGuid(_In_ const GUID* guid, _Out_writes_bytes_to_(dst_cap, return) char* dst,
                    _In_ size_t dst_cap);

// Formats an IPv4 address + host-order port as "a.b.c.d:port".
size_t SvFormatIpv4Port(_In_reads_bytes_(4) const uint8_t ipv4[4], _In_ uint16_t port,
                        _Out_writes_bytes_to_(dst_cap, return) char* dst, _In_ size_t dst_cap);

// Copies text to dst + pos, as much as fits, without a terminator. Returns the new end position.
size_t SvAppendAscii(_Inout_updates_(dst_cap) char* dst, _In_ size_t dst_cap, _In_ size_t pos,
                     _In_z_ const char* text);

// Formats an unsigned 32-bit decimal integer into dst (returns bytes written).
size_t SvFormatU32Dec(_In_ uint32_t value, _Out_writes_bytes_to_(dst_cap, return) char* dst,
                      _In_ size_t dst_cap);

// Formats an unsigned 64-bit hex value with "0x" prefix (returns bytes written).
size_t SvFormatU64Hex(_In_ uint64_t value, _Out_writes_bytes_to_(dst_cap, return) char* dst,
                      _In_ size_t dst_cap);

// 64-bit FNV-1a hash (used for AMSI dedup cache; zero division, x86/x64 clean).
uint64_t SvFnv1a64(_In_reads_bytes_(len) const void* data, _In_ size_t len);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_CRT_RUNTIME_H_
