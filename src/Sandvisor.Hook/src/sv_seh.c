#include "sv_seh.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <sal.h>
#include <winternl.h>

static LONG SvMemoryFaultFilter(_In_ DWORD exception_code) {
  if (exception_code == EXCEPTION_ACCESS_VIOLATION || exception_code == EXCEPTION_IN_PAGE_ERROR ||
      exception_code == EXCEPTION_DATATYPE_MISALIGNMENT) {
    return EXCEPTION_EXECUTE_HANDLER;
  }
  return EXCEPTION_CONTINUE_SEARCH;
}

_Use_decl_annotations_ bool SvSafeCopyBytes(void* dst, const void* src, size_t size) {
  if (dst == NULL || src == NULL || size == 0u) {
    return false;
  }

  uint8_t* out = (uint8_t*)dst;
  const volatile uint8_t* in = (const volatile uint8_t*)src;
  bool ok = false;

  __try {
    for (size_t i = 0u; i < size; ++i) {
      out[i] = in[i];
    }
    ok = true;
  } __except (SvMemoryFaultFilter(GetExceptionCode())) {
    ok = false;
  }

  return ok;
}

_Use_decl_annotations_ bool SvSafeReadU32(const void* src, uint32_t* out_val) {
  if (out_val == NULL) {
    return false;
  }
  *out_val = 0u;
  if (src == NULL) {
    return false;
  }

  uint32_t tmp = 0u;
  if (!SvSafeCopyBytes(&tmp, src, sizeof(tmp))) {
    return false;
  }
  *out_val = tmp;
  return true;
}

_Use_decl_annotations_ bool SvSafeReadU64(const void* src, uint64_t* out_val) {
  if (out_val == NULL) {
    return false;
  }
  *out_val = 0u;
  if (src == NULL) {
    return false;
  }

  uint64_t tmp = 0u;
  if (!SvSafeCopyBytes(&tmp, src, sizeof(tmp))) {
    return false;
  }
  *out_val = tmp;
  return true;
}

_Use_decl_annotations_ bool SvSafeReadPtr(const void* src, PVOID* out_ptr) {
  if (out_ptr == NULL) {
    return false;
  }
  *out_ptr = NULL;
  if (src == NULL) {
    return false;
  }

  PVOID tmp = NULL;
  if (!SvSafeCopyBytes(&tmp, src, sizeof(tmp))) {
    return false;
  }
  *out_ptr = tmp;
  return true;
}

_Use_decl_annotations_ bool SvSafeReadUnicodeString(const UNICODE_STRING* untrusted_us,
                                                    uint16_t* dst_chars, size_t dst_cap_chars,
                                                    size_t* out_chars, bool* truncated) {
  if (out_chars != NULL) {
    *out_chars = 0u;
  }
  if (truncated != NULL) {
    *truncated = false;
  }
  if (untrusted_us == NULL || dst_chars == NULL || dst_cap_chars == 0u || out_chars == NULL) {
    return false;
  }

  // Anti-TOCTOU single fetch of UNICODE_STRING header before copying payload.
  UNICODE_STRING local_us = {0};
  if (!SvSafeCopyBytes(&local_us, untrusted_us, sizeof(local_us))) {
    return false;
  }

  if (local_us.Length == 0u) {
    *out_chars = 0u;
    return true;
  }
  if (local_us.Buffer == NULL) {
    return false;
  }

  size_t chars_to_copy = (size_t)(local_us.Length / sizeof(uint16_t));
  if (chars_to_copy > dst_cap_chars) {
    chars_to_copy = dst_cap_chars;
    if (truncated != NULL) {
      *truncated = true;
    }
  }
  if (chars_to_copy == 0u) {
    *out_chars = 0u;
    return true;
  }

  if (!SvSafeCopyBytes(dst_chars, local_us.Buffer, chars_to_copy * sizeof(uint16_t))) {
    *out_chars = 0u;
    return false;
  }

  *out_chars = chars_to_copy;
  return true;
}

_Use_decl_annotations_ bool SvSafeReadWideString(const uint16_t* untrusted_str, uint16_t* dst_chars,
                                                 size_t dst_cap_chars, size_t* out_chars,
                                                 bool* truncated) {
  if (out_chars != NULL) {
    *out_chars = 0u;
  }
  if (truncated != NULL) {
    *truncated = false;
  }
  if (untrusted_str == NULL || dst_chars == NULL || dst_cap_chars == 0u || out_chars == NULL) {
    return false;
  }

  const volatile uint16_t* in = (const volatile uint16_t*)untrusted_str;
  size_t count = 0u;
  bool hit_nul = false;
  bool ok = false;

  __try {
    while (count < dst_cap_chars) {
      const uint16_t wc = in[count];
      if (wc == 0u) {
        hit_nul = true;
        break;
      }
      dst_chars[count] = wc;
      ++count;
    }
    ok = true;
  } __except (SvMemoryFaultFilter(GetExceptionCode())) {
    ok = false;
    count = 0u;
  }

  if (!ok) {
    *out_chars = 0u;
    return false;
  }

  if (!hit_nul && truncated != NULL) {
    *truncated = true;
  }
  *out_chars = count;
  return true;
}

_Use_decl_annotations_ bool SvSafeReadAnsiString(const char* untrusted_str, char* dst,
                                                 size_t dst_cap, size_t* out_len, bool* truncated) {
  if (out_len != NULL) {
    *out_len = 0u;
  }
  if (truncated != NULL) {
    *truncated = false;
  }
  if (untrusted_str == NULL || dst == NULL || dst_cap == 0u || out_len == NULL) {
    return false;
  }

  const volatile char* in = (const volatile char*)untrusted_str;
  size_t count = 0u;
  bool hit_nul = false;
  bool ok = false;

  __try {
    while (count < dst_cap) {
      const char ch = in[count];
      if (ch == '\0') {
        hit_nul = true;
        break;
      }
      dst[count] = ch;
      ++count;
    }
    ok = true;
  } __except (SvMemoryFaultFilter(GetExceptionCode())) {
    ok = false;
    count = 0u;
  }

  if (!ok) {
    *out_len = 0u;
    return false;
  }

  if (!hit_nul && truncated != NULL) {
    *truncated = true;
  }
  *out_len = count;
  return true;
}
