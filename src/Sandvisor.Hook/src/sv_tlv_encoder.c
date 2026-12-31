#include "sv_tlv_encoder.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

#include "../include/sv_hook_abi.h"
#include "sv_seh.h"

enum {
  kSvTlvMaxValidSlotExclusive = 240u,
  kSvTlvWideScratchChars = 180u,
  kSvTlvMaxBytesPreviewCap = 160u,
  kSvTlvMaxSockAddrBytes = 28u,
  kSvTlvMaxTlsSecretBytes = 64u,
};

static bool ReserveEntrySpace(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot,
                              _In_ size_t needed_bytes) {
  if (b == NULL || slot >= kSvTlvMaxValidSlotExclusive || b->len > kSvTlvMaxPayloadBytes) {
    return false;
  }
  const size_t avail = (size_t)kSvTlvMaxPayloadBytes - (size_t)b->len;
  if (needed_bytes > avail) {
    b->flags |= (uint16_t)kSvEventFlagTruncated;
    return false;
  }
  return true;
}

static void WriteU16Le(_Out_writes_bytes_(2) uint8_t* dst, _In_ uint16_t value) {
  dst[0] = (uint8_t)(value & 0xFFu);
  dst[1] = (uint8_t)((value >> 8) & 0xFFu);
}

static void WriteU32Le(_Out_writes_bytes_(4) uint8_t* dst, _In_ uint32_t value) {
  dst[0] = (uint8_t)(value & 0xFFu);
  dst[1] = (uint8_t)((value >> 8) & 0xFFu);
  dst[2] = (uint8_t)((value >> 16) & 0xFFu);
  dst[3] = (uint8_t)((value >> 24) & 0xFFu);
}

static void WriteU64Le(_Out_writes_bytes_(8) uint8_t* dst, _In_ uint64_t value) {
  WriteU32Le(dst, (uint32_t)(value & 0xFFFFFFFFu));
  WriteU32Le(dst + 4, (uint32_t)(value >> 32));
}

static bool EmitFixed4(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_ SvTlvWireType wire_type,
                       _In_ uint32_t value) {
  if (!ReserveEntrySpace(b, slot, 6u)) {
    return false;
  }
  uint8_t* p = b->buf + b->len;
  p[0] = slot;
  p[1] = (uint8_t)wire_type;
  WriteU32Le(p + 2, value);
  b->len = (uint16_t)(b->len + 6u);
  return true;
}

static bool EmitFixed8(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot, _In_ SvTlvWireType wire_type,
                       _In_ uint64_t value) {
  if (!ReserveEntrySpace(b, slot, 10u)) {
    return false;
  }
  uint8_t* p = b->buf + b->len;
  p[0] = slot;
  p[1] = (uint8_t)wire_type;
  WriteU64Le(p + 2, value);
  b->len = (uint16_t)(b->len + 10u);
  return true;
}

// Emits a captured UTF-16LE buffer using the 1-byte ASCII fast-path when all code units <= 0x7F.
static bool EmitCapturedWideBuffer(_Inout_ SvTlvBuilder* b, _In_ uint8_t slot,
                                   _In_reads_(wide_chars) const uint16_t* wide_buf,
                                   _In_ size_t wide_chars) {
  if (b == NULL || slot >= kSvTlvMaxValidSlotExclusive || b->len > kSvTlvMaxPayloadBytes ||
      wide_chars == 0u) {
    return false;
  }

  bool all_ascii = true;
  for (size_t i = 0u; i < wide_chars; ++i) {
    if (wide_buf[i] > 0x7Fu) {
      all_ascii = false;
      break;
    }
  }

  const size_t avail = (size_t)kSvTlvMaxPayloadBytes - (size_t)b->len;
  if (avail <= 4u) {
    b->flags |= (uint16_t)kSvEventFlagTruncated;
    return false;
  }
  const size_t max_payload = avail - 4u;

  if (all_ascii) {
    size_t emit_len = wide_chars;
    if (emit_len > max_payload) {
      emit_len = max_payload;
      b->flags |= (uint16_t)kSvEventFlagTruncated;
    }
    if (emit_len == 0u) {
      return false;
    }
    uint8_t* p = b->buf + b->len;
    p[0] = slot;
    p[1] = (uint8_t)kSvTlvUtf8;
    WriteU16Le(p + 2, (uint16_t)emit_len);
    for (size_t i = 0u; i < emit_len; ++i) {
      p[4u + i] = (uint8_t)wide_buf[i];
    }
    b->len = (uint16_t)(b->len + 4u + emit_len);
    return true;
  }

  size_t emit_chars = wide_chars;
  const size_t max_chars_fit = max_payload / sizeof(uint16_t);
  if (emit_chars > max_chars_fit) {
    emit_chars = max_chars_fit;
    b->flags |= (uint16_t)kSvEventFlagTruncated;
  }
  if (emit_chars == 0u) {
    return false;
  }
  const size_t byte_len = emit_chars * sizeof(uint16_t);
  uint8_t* p = b->buf + b->len;
  p[0] = slot;
  p[1] = (uint8_t)kSvTlvUtf16Le;
  WriteU16Le(p + 2, (uint16_t)byte_len);
  memcpy(p + 4, wide_buf, byte_len);
  b->len = (uint16_t)(b->len + 4u + byte_len);
  return true;
}

_Use_decl_annotations_ bool SvTlvAddU32(SvTlvBuilder* b, uint8_t slot, uint32_t value) {
  return EmitFixed4(b, slot, kSvTlvU32, value);
}

_Use_decl_annotations_ bool SvTlvAddI32(SvTlvBuilder* b, uint8_t slot, int32_t value) {
  return EmitFixed4(b, slot, kSvTlvI32, (uint32_t)value);
}

_Use_decl_annotations_ bool SvTlvAddU64(SvTlvBuilder* b, uint8_t slot, uint64_t value) {
  return EmitFixed8(b, slot, kSvTlvU64, value);
}

_Use_decl_annotations_ bool SvTlvAddI64(SvTlvBuilder* b, uint8_t slot, int64_t value) {
  return EmitFixed8(b, slot, kSvTlvI64, (uint64_t)value);
}

_Use_decl_annotations_ bool SvTlvAddPtr(SvTlvBuilder* b, uint8_t slot, const void* ptr) {
  return EmitFixed8(b, slot, kSvTlvPtr, (uint64_t)(uintptr_t)ptr);
}

_Use_decl_annotations_ bool SvTlvAddNtStatus(SvTlvBuilder* b, uint8_t slot, int32_t status) {
  return EmitFixed4(b, slot, kSvTlvNtStatus, (uint32_t)status);
}

_Use_decl_annotations_ bool SvTlvAddWin32Err(SvTlvBuilder* b, uint8_t slot, uint32_t err) {
  return EmitFixed4(b, slot, kSvTlvWin32Err, err);
}

_Use_decl_annotations_ bool SvTlvAddUtf8(SvTlvBuilder* b, uint8_t slot, const char* utf8,
                                         size_t len) {
  if (b == NULL || utf8 == NULL || len == 0u || slot >= kSvTlvMaxValidSlotExclusive ||
      b->len > kSvTlvMaxPayloadBytes) {
    return false;
  }
  const size_t avail = (size_t)kSvTlvMaxPayloadBytes - (size_t)b->len;
  if (avail <= 4u) {
    b->flags |= (uint16_t)kSvEventFlagTruncated;
    return false;
  }
  size_t emit_len = len;
  if (emit_len > avail - 4u) {
    emit_len = avail - 4u;
    b->flags |= (uint16_t)kSvEventFlagTruncated;
  }
  uint8_t* p = b->buf + b->len;
  p[0] = slot;
  p[1] = (uint8_t)kSvTlvUtf8;
  WriteU16Le(p + 2, (uint16_t)emit_len);
  memcpy(p + 4, utf8, emit_len);
  b->len = (uint16_t)(b->len + 4u + emit_len);
  return true;
}

__declspec(noinline) _Use_decl_annotations_ bool SvTlvAddAnsiString(SvTlvBuilder* b, uint8_t slot,
                                                                    const char* untrusted_ansi,
                                                                    size_t max_len) {
  if (b == NULL || untrusted_ansi == NULL || max_len == 0u || slot >= kSvTlvMaxValidSlotExclusive ||
      b->len > kSvTlvMaxPayloadBytes) {
    return false;
  }
  const size_t avail = (size_t)kSvTlvMaxPayloadBytes - (size_t)b->len;
  if (avail <= 4u) {
    b->flags |= (uint16_t)kSvEventFlagTruncated;
    return false;
  }
  size_t cap = avail - 4u;
  if (cap > max_len) {
    cap = max_len;
  }
  uint8_t* p = b->buf + b->len;
  size_t actual_len = 0u;
  bool trunc = false;
  if (!SvSafeReadAnsiString(untrusted_ansi, (char*)(p + 4), cap, &actual_len, &trunc)) {
    b->flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    return false;
  }
  if (trunc) {
    b->flags |= (uint16_t)kSvEventFlagTruncated;
  }
  if (actual_len == 0u) {
    return false;
  }
  p[0] = slot;
  p[1] = (uint8_t)kSvTlvUtf8;
  WriteU16Le(p + 2, (uint16_t)actual_len);
  b->len = (uint16_t)(b->len + 4u + actual_len);
  return true;
}

__declspec(noinline) _Use_decl_annotations_ bool SvTlvAddWideString(SvTlvBuilder* b, uint8_t slot,
                                                                    const uint16_t* untrusted_wide,
                                                                    size_t max_chars) {
  if (b == NULL || untrusted_wide == NULL || max_chars == 0u ||
      slot >= kSvTlvMaxValidSlotExclusive || b->len > kSvTlvMaxPayloadBytes) {
    return false;
  }
  uint16_t wide_tmp[kSvTlvWideScratchChars];
  const size_t cap = (max_chars < kSvTlvWideScratchChars) ? max_chars : kSvTlvWideScratchChars;
  size_t wide_chars = 0u;
  bool trunc = false;
  if (!SvSafeReadWideString(untrusted_wide, wide_tmp, cap, &wide_chars, &trunc)) {
    b->flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    return false;
  }
  if (trunc) {
    b->flags |= (uint16_t)kSvEventFlagTruncated;
  }
  if (wide_chars == 0u) {
    return false;
  }
  return EmitCapturedWideBuffer(b, slot, wide_tmp, wide_chars);
}

__declspec(noinline) _Use_decl_annotations_ bool SvTlvAddUnicodeString(
    SvTlvBuilder* b, uint8_t slot, const UNICODE_STRING* untrusted_us, size_t max_chars) {
  if (b == NULL || untrusted_us == NULL || max_chars == 0u || slot >= kSvTlvMaxValidSlotExclusive ||
      b->len > kSvTlvMaxPayloadBytes) {
    return false;
  }
  uint16_t wide_tmp[kSvTlvWideScratchChars];
  const size_t cap = (max_chars < kSvTlvWideScratchChars) ? max_chars : kSvTlvWideScratchChars;
  size_t wide_chars = 0u;
  bool trunc = false;
  if (!SvSafeReadUnicodeString(untrusted_us, wide_tmp, cap, &wide_chars, &trunc)) {
    b->flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    return false;
  }
  // The reader of the record stops at a NUL, but Windows uses the whole name.
  for (size_t i = 0u; i < wide_chars && !trunc; ++i) {
    trunc = wide_tmp[i] == 0u;
  }
  if (trunc) {
    b->flags |= (uint16_t)kSvEventFlagTruncated;
  }
  if (wide_chars == 0u) {
    return false;
  }
  return EmitCapturedWideBuffer(b, slot, wide_tmp, wide_chars);
}

__declspec(noinline) _Use_decl_annotations_ bool SvTlvAddObjAttrPath(
    SvTlvBuilder* b, uint8_t slot, const OBJECT_ATTRIBUTES* untrusted_oa, size_t max_chars) {
  if (b == NULL || untrusted_oa == NULL || max_chars == 0u) {
    return false;
  }
  OBJECT_ATTRIBUTES local_oa = {0};
  if (!SvSafeCopyBytes(&local_oa, untrusted_oa, sizeof(local_oa))) {
    b->flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    return false;
  }
  if (local_oa.ObjectName == NULL) {
    return false;
  }
  return SvTlvAddUnicodeString(b, slot, local_oa.ObjectName, max_chars);
}

__declspec(noinline) _Use_decl_annotations_ bool SvTlvAddBytesPreview(SvTlvBuilder* b, uint8_t slot,
                                                                      const void* untrusted_buf,
                                                                      uint32_t total_len,
                                                                      uint16_t max_cap_len) {
  if (b == NULL || slot >= kSvTlvMaxValidSlotExclusive || b->len > kSvTlvMaxPayloadBytes) {
    return false;
  }
  const size_t avail = (size_t)kSvTlvMaxPayloadBytes - (size_t)b->len;
  if (avail < 8u) {
    b->flags |= (uint16_t)kSvEventFlagTruncated;
    return false;
  }
  uint16_t cap_len = 0u;
  if (untrusted_buf != NULL && total_len > 0u && max_cap_len > 0u) {
    uint32_t desired = total_len;
    if (desired > max_cap_len) {
      desired = max_cap_len;
    }
    if (desired > kSvTlvMaxBytesPreviewCap) {
      desired = kSvTlvMaxBytesPreviewCap;
    }
    if (desired > avail - 8u) {
      desired = (uint32_t)(avail - 8u);
      b->flags |= (uint16_t)kSvEventFlagTruncated;
    }
    cap_len = (uint16_t)desired;
  }

  uint8_t* p = b->buf + b->len;
  if (cap_len > 0u && untrusted_buf != NULL) {
    if (!SvSafeCopyBytes(p + 8, untrusted_buf, cap_len)) {
      b->flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
      cap_len = 0u;
    }
  }

  p[0] = slot;
  p[1] = (uint8_t)kSvTlvBytesPreview;
  WriteU32Le(p + 2, total_len);
  WriteU16Le(p + 6, cap_len);
  b->len = (uint16_t)(b->len + 8u + cap_len);
  return true;
}

__declspec(noinline) _Use_decl_annotations_ bool SvTlvAddSockAddr(SvTlvBuilder* b, uint8_t slot,
                                                                  const void* untrusted_sa,
                                                                  int namelen) {
  if (b == NULL || untrusted_sa == NULL || namelen < 2 || slot >= kSvTlvMaxValidSlotExclusive) {
    return false;
  }
  const uint16_t sa_len = (namelen > (int)kSvTlvMaxSockAddrBytes) ? (uint16_t)kSvTlvMaxSockAddrBytes
                                                                  : (uint16_t)namelen;
  if (!ReserveEntrySpace(b, slot, 4u + (size_t)sa_len)) {
    return false;
  }
  uint8_t* p = b->buf + b->len;
  if (!SvSafeCopyBytes(p + 4, untrusted_sa, sa_len)) {
    b->flags |= (uint16_t)kSvEventFlagBadPointerRecovered;
    return false;
  }
  p[0] = slot;
  p[1] = (uint8_t)kSvTlvSockAddr;
  WriteU16Le(p + 2, sa_len);
  b->len = (uint16_t)(b->len + 4u + sa_len);
  return true;
}

_Use_decl_annotations_ bool SvTlvAddGuid(SvTlvBuilder* b, uint8_t slot, const GUID* guid) {
  if (guid == NULL || !ReserveEntrySpace(b, slot, 18u)) {
    return false;
  }
  uint8_t* p = b->buf + b->len;
  p[0] = slot;
  p[1] = (uint8_t)kSvTlvGuid;
  memcpy(p + 2, guid, 16u);
  b->len = (uint16_t)(b->len + 18u);
  return true;
}

_Use_decl_annotations_ bool SvTlvAddHandlePid(SvTlvBuilder* b, uint8_t slot, HANDLE handle,
                                              uint32_t pid) {
  if (!ReserveEntrySpace(b, slot, 14u)) {
    return false;
  }
  uint8_t* p = b->buf + b->len;
  p[0] = slot;
  p[1] = (uint8_t)kSvTlvHandlePid;
  WriteU64Le(p + 2, (uint64_t)(uintptr_t)handle);
  WriteU32Le(p + 10, pid);
  b->len = (uint16_t)(b->len + 14u);
  return true;
}

_Use_decl_annotations_ bool SvTlvAddTlsSecret(SvTlvBuilder* b, uint8_t slot, uint8_t label_id,
                                              const uint8_t client_random[32],
                                              const uint8_t* secret, uint8_t secret_len) {
  if (secret == NULL || secret_len == 0u || secret_len > kSvTlvMaxTlsSecretBytes) {
    return false;
  }
  const size_t total = 2u + 2u + 32u + (size_t)secret_len;
  if (!ReserveEntrySpace(b, slot, total)) {
    return false;
  }
  uint8_t* p = b->buf + b->len;
  p[0] = slot;
  p[1] = (uint8_t)kSvTlvTlsSecret;
  p[2] = label_id;
  p[3] = secret_len;
  memcpy(p + 4, client_random, 32u);
  memcpy(p + 36, secret, secret_len);
  b->len = (uint16_t)(b->len + total);
  return true;
}
