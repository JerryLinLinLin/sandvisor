#ifndef SANDVISOR_HOOK_SRC_SV_TLV_ENCODER_H_
#define SANDVISOR_HOOK_SRC_SV_TLV_ENCODER_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"

#ifdef __cplusplus
extern "C" {
#endif

// Compact Binary TLV v2 stack-allocated builder (zero-CRT, zero heap, < 1.1 KiB frame).
//
// Wire entry layout (little-endian, packed):
//   [uint8_t slot (0..239)][uint8_t wire_type (SvTlvWireType)][value bytes...]
//
// Invariants:
// - Never exceeds kSvTlvMaxPayloadBytes (1024). If an entry does not fit, sets
//   `flags |= kSvEventFlagTruncated` and leaves `len` cleanly aligned to prior entries.
// - SEH memory probes for untrusted caller buffers live in leaf helpers; bad pointers
//   set `flags |= kSvEventFlagBadPointerRecovered` without crashing or mutating prior entries.

typedef struct SvTlvBuilder {
  uint8_t buf[kSvTlvMaxPayloadBytes];
  uint16_t len;
  uint16_t flags;
} SvTlvBuilder;

// Initializes a stack-allocated SvTlvBuilder without zeroing the 1024-byte buffer.
static inline void SvTlvInit(_Out_ SvTlvBuilder* b) {
  b->len = 0u;
  b->flags = 0u;
}

bool SvTlvAddU32(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_ uint32_t value);

bool SvTlvAddI32(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_ int32_t value);

bool SvTlvAddU64(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_ uint64_t value);

bool SvTlvAddI64(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_ int64_t value);

bool SvTlvAddPtr(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_opt_ const void* ptr);

bool SvTlvAddNtStatus(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_ int32_t status);

bool SvTlvAddWin32Err(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_ uint32_t err);

bool SvTlvAddUtf8(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot,
                  _In_reads_bytes_opt_(len) const char* utf8, _In_ size_t len);

// Reads a NUL-terminated untrusted ANSI/UTF-8 string via SEH and emits kSvTlvUtf8.
bool SvTlvAddAnsiString(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot,
                        _In_opt_ const char* untrusted_ansi, _In_ size_t max_len);

// Reads a NUL-terminated untrusted UTF-16LE string via SEH.
// Fast-path: if all code units <= 0x7F, emits compact 1-byte kSvTlvUtf8;
// otherwise emits raw kSvTlvUtf16Le without UTF-8 conversion overhead in-guest.
bool SvTlvAddWideString(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot,
                        _In_opt_ const uint16_t* untrusted_wide, _In_ size_t max_chars);

// Reads an untrusted UNICODE_STRING via SEH with the same 1-byte ASCII fast-path.
// A NUL in it sets kSvEventFlagTruncated, because the reader of the record stops there.
bool SvTlvAddUnicodeString(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot,
                           _In_opt_ const UNICODE_STRING* untrusted_us, _In_ size_t max_chars);

// Reads an untrusted OBJECT_ATTRIBUTES->ObjectName via SEH with the 1-byte ASCII fast-path.
bool SvTlvAddObjAttrPath(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot,
                         _In_opt_ const OBJECT_ATTRIBUTES* untrusted_oa, _In_ size_t max_chars);

// Reads up to max_cap_len bytes from untrusted_buf via SEH and emits kSvTlvBytesPreview.
bool SvTlvAddBytesPreview(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot,
                          _In_opt_ const void* untrusted_buf, _In_ uint32_t total_len,
                          _In_ uint16_t max_cap_len);

// Reads an untrusted sockaddr (AF_INET / AF_INET6) via SEH and emits kSvTlvSockAddr.
bool SvTlvAddSockAddr(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_opt_ const void* untrusted_sa,
                      _In_ int namelen);

// Emits a 16-byte Windows GUID as kSvTlvGuid.
bool SvTlvAddGuid(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_ const GUID* guid);

// Emits a (handle, pid) pair as kSvTlvHandlePid.
bool SvTlvAddHandlePid(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_opt_ HANDLE handle,
                       _In_ uint32_t pid);

// Emits a TLS keylog secret as kSvTlvTlsSecret: [label_id][secret_len][32B cr][secret].
bool SvTlvAddTlsSecret(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_ uint8_t label_id,
                       _In_reads_bytes_(32) const uint8_t client_random[32],
                       _In_reads_bytes_(secret_len) const uint8_t* secret, _In_ uint8_t secret_len);

#ifdef __cplusplus
}
#endif

#endif  // SANDVISOR_HOOK_SRC_SV_TLV_ENCODER_H_
