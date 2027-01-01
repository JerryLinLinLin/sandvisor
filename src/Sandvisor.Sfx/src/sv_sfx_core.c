#include "sv_sfx_core.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <windows.h>

#include <bcrypt.h>
#include <sal.h>
#include <sddl.h>

#include "Lzma2Dec.h"
#include "sv_sfx_format.h"

// ---------------------------------------------------------------------------
// Bounded Zero-CRT String & Diagnostic Helpers
// ---------------------------------------------------------------------------

static char AsciiToLowerChar(_In_ char c) {
  if (c >= 'A' && c <= 'Z') {
    return (char)(c + ('a' - 'A'));
  }
  return c;
}

static wchar_t WideToLowerAscii(_In_ wchar_t c) {
  if (c >= L'A' && c <= L'Z') {
    return (wchar_t)(c + (L'a' - L'A'));
  }
  return c;
}

static size_t AsciiLen(_In_opt_z_ const char* s, _In_ size_t max_len) {
  if (s == NULL) {
    return 0u;
  }
  size_t n = 0u;
  while (n < max_len && s[n] != '\0') {
    ++n;
  }
  return n;
}

static void SetErrorMsg(_Out_writes_opt_z_(cap) char* buf, _In_ size_t cap,
                        _In_z_ const char* msg) {
  if (buf == NULL || cap == 0u) {
    return;
  }
  size_t i = 0u;
  while (i + 1u < cap && msg[i] != '\0') {
    buf[i] = msg[i];
    ++i;
  }
  buf[i] = '\0';
}

static bool AsciiEqualsExact(_In_reads_(a_len) const char* a, _In_ size_t a_len,
                             _In_z_ const char* b) {
  size_t b_len = AsciiLen(b, kSvSvpkMaxPathBytes + 1u);
  if (a_len != b_len) {
    return false;
  }
  for (size_t i = 0u; i < a_len; ++i) {
    if (a[i] != b[i]) {
      return false;
    }
  }
  return true;
}

static bool AsciiEqualsIgnoreCase(_In_reads_(a_len) const char* a, _In_ size_t a_len,
                                  _In_z_ const char* b) {
  size_t b_len = AsciiLen(b, kSvSvpkMaxPathBytes + 1u);
  if (a_len != b_len) {
    return false;
  }
  for (size_t i = 0u; i < a_len; ++i) {
    if (AsciiToLowerChar(a[i]) != AsciiToLowerChar(b[i])) {
      return false;
    }
  }
  return true;
}

static size_t WideLen(_In_opt_z_ const wchar_t* s, _In_ size_t max_len) {
  if (s == NULL) {
    return 0u;
  }
  size_t n = 0u;
  while (n < max_len && s[n] != L'\0') {
    ++n;
  }
  return n;
}

static bool WideCopy(_Out_writes_z_(dst_cap) wchar_t* dst, _In_ size_t dst_cap,
                     _In_z_ const wchar_t* src) {
  if (dst == NULL || dst_cap == 0u || src == NULL) {
    return false;
  }
  size_t i = 0u;
  while (src[i] != L'\0') {
    if (i + 1u >= dst_cap) {
      dst[0] = L'\0';
      return false;
    }
    dst[i] = src[i];
    ++i;
  }
  dst[i] = L'\0';
  return true;
}

static bool WideAppend(_Inout_updates_z_(dst_cap) wchar_t* dst, _In_ size_t dst_cap,
                       _In_z_ const wchar_t* suffix) {
  if (dst == NULL || dst_cap == 0u || suffix == NULL) {
    return false;
  }
  size_t cur = WideLen(dst, dst_cap);
  if (cur >= dst_cap) {
    return false;
  }
  size_t i = 0u;
  while (suffix[i] != L'\0') {
    if (cur + i + 1u >= dst_cap) {
      return false;
    }
    dst[cur + i] = suffix[i];
    ++i;
  }
  dst[cur + i] = L'\0';
  return true;
}

static bool WideEqualsAsciiIgnoreCase(_In_reads_(len) const wchar_t* w, _In_ size_t len,
                                      _In_z_ const char* ascii) {
  size_t a_len = AsciiLen(ascii, 64u);
  if (len != a_len) {
    return false;
  }
  for (size_t i = 0u; i < len; ++i) {
    if (w[i] > 0x7Fu) {
      return false;
    }
    if (WideToLowerAscii(w[i]) != (wchar_t)AsciiToLowerChar(ascii[i])) {
      return false;
    }
  }
  return true;
}

// ---------------------------------------------------------------------------
// Path Validation (Shared Contract Between Packer & SFX Extractor)
// ---------------------------------------------------------------------------

static bool IsReservedDosDeviceName(_In_reads_(seg_len) const char* seg, _In_ size_t seg_len) {
  // Inspect stem before the first '.', trimming trailing spaces before '.' (Win32 alias rule).
  size_t stem_len = 0u;
  while (stem_len < seg_len && seg[stem_len] != '.') {
    ++stem_len;
  }
  while (stem_len > 0u && seg[stem_len - 1u] == ' ') {
    --stem_len;
  }
  if (stem_len == 0u) {
    return true;
  }

  static const char* const kReservedNames[] = {
      "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$",
  };
  for (size_t i = 0u; i < sizeof(kReservedNames) / sizeof(kReservedNames[0]); ++i) {
    if (AsciiEqualsIgnoreCase(seg, stem_len, kReservedNames[i])) {
      return true;
    }
  }

  // COM1..COM9, LPT1..LPT9 (also block COM0/LPT0 defensively).
  if (stem_len == 4u && seg[3] >= '0' && seg[3] <= '9') {
    if (AsciiEqualsIgnoreCase(seg, 3u, "COM") || AsciiEqualsIgnoreCase(seg, 3u, "LPT")) {
      return true;
    }
  }

  return false;
}

_Use_decl_annotations_ bool SvSfxValidateRelativePathUtf8(
    const char* utf8_path, size_t utf8_len, wchar_t* wide_rel_path, size_t wide_cap,
    char* canonical_lower_utf8, size_t canonical_cap) {
  if (wide_rel_path != NULL && wide_cap > 0u) {
    wide_rel_path[0] = L'\0';
  }
  if (canonical_lower_utf8 != NULL && canonical_cap > 0u) {
    canonical_lower_utf8[0] = '\0';
  }

  if (utf8_path == NULL || wide_rel_path == NULL || canonical_lower_utf8 == NULL) {
    return false;
  }
  if (utf8_len == 0u || utf8_len > kSvSvpkMaxPathBytes) {
    return false;
  }
  if (canonical_cap <= utf8_len || wide_cap <= utf8_len) {
    return false;
  }
  if (utf8_path[0] == '/' || utf8_path[utf8_len - 1u] == '/') {
    return false;
  }

  // Validate ASCII-range disallowed characters and segment structure.
  size_t seg_start = 0u;
  uint32_t segment_count = 0u;
  for (size_t i = 0u; i <= utf8_len; ++i) {
    const bool at_end = (i == utf8_len);
    const unsigned char ch = at_end ? (unsigned char)'/' : (unsigned char)utf8_path[i];

    if (!at_end) {
      if (ch < 0x20u || ch == 0x7Fu) {
        return false;
      }
      if (ch == ':' || ch == '\\' || ch == '*' || ch == '?' || ch == '"' || ch == '<' ||
          ch == '>' || ch == '|') {
        return false;
      }
    }

    if (ch == '/') {
      const size_t seg_len = i - seg_start;
      if (seg_len == 0u) {
        return false;
      }
      ++segment_count;
      if (segment_count > kSvSvpkMaxPathDepth) {
        return false;
      }
      const char* seg = utf8_path + seg_start;
      if ((seg_len == 1u && seg[0] == '.') || (seg_len == 2u && seg[0] == '.' && seg[1] == '.')) {
        return false;
      }
      if (seg[seg_len - 1u] == '.' || seg[seg_len - 1u] == ' ') {
        return false;
      }
      if (IsReservedDosDeviceName(seg, seg_len)) {
        return false;
      }
      seg_start = i + 1u;
    }
  }

  // Strict UTF-8 -> UTF-16 conversion (rejects invalid sequences rather than substituting U+FFFD).
  const int wide_written = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, utf8_path,
                                               (int)utf8_len, wide_rel_path, (int)(wide_cap - 1u));
  if (wide_written <= 0 || (size_t)wide_written >= wide_cap) {
    wide_rel_path[0] = L'\0';
    return false;
  }
  wide_rel_path[wide_written] = L'\0';

  for (int i = 0; i < wide_written; ++i) {
    if (wide_rel_path[i] == L'/') {
      wide_rel_path[i] = L'\\';
    } else if (wide_rel_path[i] == L'\0') {
      wide_rel_path[0] = L'\0';
      return false;
    }
  }

  size_t out_i = 0u;
  for (; out_i < utf8_len && (out_i + 1u) < canonical_cap; ++out_i) {
    canonical_lower_utf8[out_i] = AsciiToLowerChar(utf8_path[out_i]);
  }
  canonical_lower_utf8[out_i] = '\0';
  return out_i == utf8_len;
}

// ---------------------------------------------------------------------------
// Command-Line Parsing & Silent Flag Detection (Zero Mutation of raw_args)
// ---------------------------------------------------------------------------

_Use_decl_annotations_ const wchar_t* SvSfxExtractArgsTail(const wchar_t* cmd_line) {
  if (cmd_line == NULL) {
    return L"";
  }

  // Windows argv[0] parsing rule: double quotes toggle quote mode; backslashes do NOT escape
  // quotes inside argv[0].
  const wchar_t* p = cmd_line;
  bool in_quotes = false;
  while (*p != L'\0') {
    if (*p == L'"') {
      in_quotes = !in_quotes;
    } else if (!in_quotes && (*p == L' ' || *p == L'\t')) {
      break;
    }
    ++p;
  }

  while (*p == L' ' || *p == L'\t') {
    ++p;
  }
  return p;
}

_Use_decl_annotations_ bool SvSfxHasSilentFlag(const wchar_t* raw_args) {
  if (raw_args == NULL) {
    return false;
  }

  // CommandLineToArgvW-compliant tokenizer inspecting each decoded token without mutating input.
  // Silent tokens are at most 11 characters ("/VERYSILENT"); longer tokens cannot match.
  const wchar_t* p = raw_args;
  while (*p != L'\0') {
    while (*p == L' ' || *p == L'\t') {
      ++p;
    }
    if (*p == L'\0') {
      break;
    }

    wchar_t token[24];
    size_t tok_len = 0u;
    bool overflowed = false;
    bool in_quotes = false;

    while (*p != L'\0') {
      if (!in_quotes && (*p == L' ' || *p == L'\t')) {
        break;
      }

      if (*p == L'\\') {
        size_t bs_count = 0u;
        while (*p == L'\\') {
          ++bs_count;
          ++p;
        }
        if (*p == L'"') {
          // 2n backslashes + quote -> n backslashes + quote toggles mode.
          // 2n+1 backslashes + quote -> n backslashes + literal quote.
          const size_t emit_bs = bs_count / 2u;
          for (size_t i = 0u; i < emit_bs; ++i) {
            if (tok_len < sizeof(token) / sizeof(token[0])) {
              token[tok_len++] = L'\\';
            } else {
              overflowed = true;
            }
          }
          if ((bs_count & 1u) != 0u) {
            if (tok_len < sizeof(token) / sizeof(token[0])) {
              token[tok_len++] = L'"';
            } else {
              overflowed = true;
            }
          } else {
            in_quotes = !in_quotes;
          }
          ++p;
        } else {
          for (size_t i = 0u; i < bs_count; ++i) {
            if (tok_len < sizeof(token) / sizeof(token[0])) {
              token[tok_len++] = L'\\';
            } else {
              overflowed = true;
            }
          }
        }
        continue;
      }

      if (*p == L'"') {
        if (in_quotes && p[1] == L'"') {
          // Escaped literal quote inside quoted argument (VC++ 2008+ / CommandLineToArgvW rule).
          if (tok_len < sizeof(token) / sizeof(token[0])) {
            token[tok_len++] = L'"';
          } else {
            overflowed = true;
          }
          p += 2;
        } else {
          in_quotes = !in_quotes;
          ++p;
        }
        continue;
      }

      if (tok_len < sizeof(token) / sizeof(token[0])) {
        token[tok_len++] = *p;
      } else {
        overflowed = true;
      }
      ++p;
    }

    if (!overflowed) {
      // --store is the Microsoft Store switch; Sandvisor.Setup expands it to a silent install.
      if (WideEqualsAsciiIgnoreCase(token, tok_len, "--silent") ||
          WideEqualsAsciiIgnoreCase(token, tok_len, "--store") ||
          WideEqualsAsciiIgnoreCase(token, tok_len, "/S") ||
          WideEqualsAsciiIgnoreCase(token, tok_len, "/SILENT") ||
          WideEqualsAsciiIgnoreCase(token, tok_len, "/VERYSILENT")) {
        return true;
      }
    }
  }

  return false;
}

// ---------------------------------------------------------------------------
// VirtualAlloc LZMA2 Allocator (Hard Allocation Ceiling)
// ---------------------------------------------------------------------------

static void* SvLzmaAlloc(_In_ ISzAllocPtr p, _In_ size_t size) {
  (void)p;
  if (size == 0u || size > kSvSvlzMaxAllocBytes) {
    return NULL;
  }
  return VirtualAlloc(NULL, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void SvLzmaFree(_In_ ISzAllocPtr p, _In_opt_ void* address) {
  (void)p;
  if (address != NULL) {
    (void)VirtualFree(address, 0u, MEM_RELEASE);
  }
}

// ---------------------------------------------------------------------------
// Streaming SVPK Parser & Dual SHA-256 Extractor
// ---------------------------------------------------------------------------

typedef enum SvSvpkParseState {
  kSvpkStateHeader = 0,
  kSvpkStateEntryHeader = 1,
  kSvpkStateEntryPath = 2,
  kSvpkStateEntryData = 3,
  kSvpkStateDone = 4,
} SvSvpkParseState;

typedef struct SvSfxExtractContext {
  const wchar_t* dest_dir;
  size_t dest_dir_len;

  BCRYPT_ALG_HANDLE sha256_alg;
  DWORD hash_obj_size;
  BCRYPT_HASH_HANDLE stream_hash;
  uint8_t* stream_hash_obj;
  BCRYPT_HASH_HANDLE file_hash;
  uint8_t* file_hash_obj;

  SvSvpkParseState state;
  uint32_t file_count;
  uint32_t files_done;

  uint8_t scratch[kSvSvpkMaxPathBytes + 1];
  size_t scratch_pos;
  size_t scratch_need;

  uint16_t cur_path_len;
  uint64_t cur_file_remaining;
  uint8_t cur_expected_sha256[kSvSha256Size];
  HANDLE cur_file_handle;

  char seen_paths[kSvSvpkMaxFileCount][kSvSvpkMaxPathBytes + 1];
  uint32_t seen_count;

  wchar_t path_scratch[MAX_PATH + 64];
} SvSfxExtractContext;

static bool IsNonReparseDirectory(_In_z_ const wchar_t* path) {
  const DWORD attrs = GetFileAttributesW(path);
  if (attrs == INVALID_FILE_ATTRIBUTES) {
    return false;
  }
  return (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0u &&
         (attrs & FILE_ATTRIBUTE_REPARSE_POINT) == 0u;
}

static bool EnsureParentDirsSafe(_Inout_ SvSfxExtractContext* ctx,
                                 _In_z_ const wchar_t* wide_rel_path,
                                 _Inout_updates_z_(error_cap) char* error_buf,
                                 _In_ size_t error_cap) {
  // Build full path incrementally in ctx->path_scratch and create each parent directory component.
  if (!WideCopy(ctx->path_scratch, sizeof(ctx->path_scratch) / sizeof(wchar_t), ctx->dest_dir)) {
    SetErrorMsg(error_buf, error_cap, "Destination directory path too long.");
    return false;
  }
  if (ctx->dest_dir_len == 0u || ctx->path_scratch[ctx->dest_dir_len - 1u] != L'\\') {
    if (!WideAppend(ctx->path_scratch, sizeof(ctx->path_scratch) / sizeof(wchar_t), L"\\")) {
      SetErrorMsg(error_buf, error_cap, "Destination directory path too long.");
      return false;
    }
  }

  const size_t base_len = WideLen(ctx->path_scratch, sizeof(ctx->path_scratch) / sizeof(wchar_t));
  size_t rel_pos = 0u;
  while (wide_rel_path[rel_pos] != L'\0') {
    size_t seg_end = rel_pos;
    while (wide_rel_path[seg_end] != L'\0' && wide_rel_path[seg_end] != L'\\') {
      ++seg_end;
    }
    if (wide_rel_path[seg_end] == L'\0') {
      // Final filename component; parent directories are all created.
      break;
    }

    const size_t prefix_len = base_len + seg_end;
    if (prefix_len + 1u >= sizeof(ctx->path_scratch) / sizeof(wchar_t)) {
      SetErrorMsg(error_buf, error_cap, "Extracted directory path exceeds maximum length.");
      return false;
    }
    for (size_t i = rel_pos; i < seg_end; ++i) {
      ctx->path_scratch[base_len + i] = wide_rel_path[i];
    }
    ctx->path_scratch[prefix_len] = L'\0';

    if (!CreateDirectoryW(ctx->path_scratch, NULL)) {
      const DWORD err = GetLastError();
      if (err != ERROR_ALREADY_EXISTS) {
        SetErrorMsg(error_buf, error_cap, "Failed to create payload subdirectory.");
        return false;
      }
      if (!IsNonReparseDirectory(ctx->path_scratch)) {
        SetErrorMsg(error_buf, error_cap, "Refused reparse point or non-directory in payload path.");
        return false;
      }
    }

    ctx->path_scratch[prefix_len] = L'\\';
    rel_pos = seg_end + 1u;
  }

  // Append final filename to produce full file path in ctx->path_scratch.
  const size_t total_rel_len = WideLen(wide_rel_path, kSvSvpkMaxPathBytes + 1u);
  if (base_len + total_rel_len + 1u >= sizeof(ctx->path_scratch) / sizeof(wchar_t)) {
    SetErrorMsg(error_buf, error_cap, "Extracted file path exceeds maximum length.");
    return false;
  }
  for (size_t i = rel_pos; i < total_rel_len; ++i) {
    ctx->path_scratch[base_len + i] = wide_rel_path[i];
  }
  ctx->path_scratch[base_len + total_rel_len] = L'\0';
  return true;
}

static bool FinalizeCurrentFile(_Inout_ SvSfxExtractContext* ctx,
                                _Inout_updates_z_(error_cap) char* error_buf,
                                _In_ size_t error_cap) {
  if (ctx->cur_file_handle != INVALID_HANDLE_VALUE) {
    const BOOL closed = CloseHandle(ctx->cur_file_handle);
    ctx->cur_file_handle = INVALID_HANDLE_VALUE;
    if (!closed) {
      SetErrorMsg(error_buf, error_cap, "Failed to close extracted payload file.");
      return false;
    }
  }

  uint8_t computed[kSvSha256Size];
  const NTSTATUS status = BCryptFinishHash(ctx->file_hash, computed, kSvSha256Size, 0u);
  (void)BCryptDestroyHash(ctx->file_hash);
  ctx->file_hash = NULL;
  if (status < 0) {
    SetErrorMsg(error_buf, error_cap, "Failed to finalize payload file SHA-256.");
    return false;
  }

  if (!SvConstantTimeEquals(computed, ctx->cur_expected_sha256, kSvSha256Size)) {
    SetErrorMsg(error_buf, error_cap, "Payload file SHA-256 integrity verification failed.");
    return false;
  }

  ++ctx->files_done;
  if (ctx->files_done == ctx->file_count) {
    ctx->state = kSvpkStateDone;
  } else {
    ctx->state = kSvpkStateEntryHeader;
    ctx->scratch_pos = 0u;
    ctx->scratch_need = kSvSvpkEntryHeaderSize;
  }
  return true;
}

static bool WriteAllToFile(_In_ HANDLE h_file, _In_reads_bytes_(len) const uint8_t* data,
                           _In_ size_t len) {
  size_t written_total = 0u;
  while (written_total < len) {
    const size_t rem = len - written_total;
    const DWORD chunk = (rem > 0x1000000u) ? 0x1000000u : (DWORD)rem;
    DWORD written = 0u;
    if (!WriteFile(h_file, data + written_total, chunk, &written, NULL) || written == 0u) {
      return false;
    }
    written_total += written;
  }
  return true;
}

static bool SvpkFeedBytes(_Inout_ SvSfxExtractContext* ctx,
                          _In_reads_bytes_(len) const uint8_t* data, _In_ size_t len,
                          _Inout_updates_z_(error_cap) char* error_buf, _In_ size_t error_cap) {
  size_t pos = 0u;
  while (pos < len) {
    switch (ctx->state) {
      case kSvpkStateHeader: {
        const size_t take = (len - pos < ctx->scratch_need - ctx->scratch_pos)
                                ? (len - pos)
                                : (ctx->scratch_need - ctx->scratch_pos);
        memcpy(ctx->scratch + ctx->scratch_pos, data + pos, take);
        ctx->scratch_pos += take;
        pos += take;

        if (ctx->scratch_pos == kSvSvpkHeaderSize) {
          if (ctx->scratch[0] != 'S' || ctx->scratch[1] != 'V' || ctx->scratch[2] != 'P' ||
              ctx->scratch[3] != 'K') {
            SetErrorMsg(error_buf, error_cap, "Invalid SVPK archive magic.");
            return false;
          }
          const uint32_t version = SvReadU32Le(ctx->scratch + 4);
          const uint32_t file_count = SvReadU32Le(ctx->scratch + 8);
          const uint32_t reserved = SvReadU32Le(ctx->scratch + 12);
          if (version != kSvSvpkVersion || reserved != 0u || file_count == 0u ||
              file_count > kSvSvpkMaxFileCount) {
            SetErrorMsg(error_buf, error_cap, "Invalid SVPK archive header fields.");
            return false;
          }

          ctx->file_count = file_count;
          ctx->files_done = 0u;
          ctx->state = kSvpkStateEntryHeader;
          ctx->scratch_pos = 0u;
          ctx->scratch_need = kSvSvpkEntryHeaderSize;
        }
        break;
      }

      case kSvpkStateEntryHeader: {
        const size_t take = (len - pos < ctx->scratch_need - ctx->scratch_pos)
                                ? (len - pos)
                                : (ctx->scratch_need - ctx->scratch_pos);
        memcpy(ctx->scratch + ctx->scratch_pos, data + pos, take);
        ctx->scratch_pos += take;
        pos += take;

        if (ctx->scratch_pos == kSvSvpkEntryHeaderSize) {
          const uint16_t path_len = SvReadU16Le(ctx->scratch);
          const uint16_t reserved = SvReadU16Le(ctx->scratch + 2);
          const uint64_t file_size = SvReadU64Le(ctx->scratch + 4);
          if (path_len == 0u || path_len > kSvSvpkMaxPathBytes || reserved != 0u ||
              file_size > kSvSvpkMaxFileBytes) {
            SetErrorMsg(error_buf, error_cap, "Invalid SVPK file entry header.");
            return false;
          }

          ctx->cur_path_len = path_len;
          ctx->cur_file_remaining = file_size;
          memcpy(ctx->cur_expected_sha256, ctx->scratch + 12, kSvSha256Size);
          ctx->state = kSvpkStateEntryPath;
          ctx->scratch_pos = 0u;
          ctx->scratch_need = path_len;
        }
        break;
      }

      case kSvpkStateEntryPath: {
        const size_t take = (len - pos < ctx->scratch_need - ctx->scratch_pos)
                                ? (len - pos)
                                : (ctx->scratch_need - ctx->scratch_pos);
        memcpy(ctx->scratch + ctx->scratch_pos, data + pos, take);
        ctx->scratch_pos += take;
        pos += take;

        if (ctx->scratch_pos == ctx->cur_path_len) {
          wchar_t wide_rel[kSvSvpkMaxPathBytes + 1];
          char canonical_lower[kSvSvpkMaxPathBytes + 1];
          if (!SvSfxValidateRelativePathUtf8((const char*)ctx->scratch, ctx->cur_path_len, wide_rel,
                                             sizeof(wide_rel) / sizeof(wchar_t), canonical_lower,
                                             sizeof(canonical_lower))) {
            SetErrorMsg(error_buf, error_cap, "Rejected unsafe relative path in payload archive.");
            return false;
          }

          // Reject case-insensitive duplicate paths.
          const size_t canon_len = AsciiLen(canonical_lower, sizeof(canonical_lower));
          for (uint32_t i = 0u; i < ctx->seen_count; ++i) {
            if (AsciiEqualsExact(canonical_lower, canon_len, ctx->seen_paths[i])) {
              SetErrorMsg(error_buf, error_cap, "Duplicate entry path in payload archive.");
              return false;
            }
          }
          if (ctx->seen_count >= kSvSvpkMaxFileCount) {
            SetErrorMsg(error_buf, error_cap, "Payload archive exceeds maximum entry count.");
            return false;
          }
          memcpy(ctx->seen_paths[ctx->seen_count], canonical_lower, canon_len + 1u);
          ++ctx->seen_count;

          if (!EnsureParentDirsSafe(ctx, wide_rel, error_buf, error_cap)) {
            return false;
          }

          ctx->cur_file_handle =
              CreateFileW(ctx->path_scratch, GENERIC_WRITE, 0u, NULL, CREATE_NEW,
                          FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
          if (ctx->cur_file_handle == INVALID_HANDLE_VALUE) {
            SetErrorMsg(error_buf, error_cap, "Failed to create extracted payload file.");
            return false;
          }

          const NTSTATUS hst =
              BCryptCreateHash(ctx->sha256_alg, &ctx->file_hash, ctx->file_hash_obj,
                               ctx->hash_obj_size, NULL, 0u, 0u);
          if (hst < 0) {
            SetErrorMsg(error_buf, error_cap, "Failed to initialize per-file SHA-256 hasher.");
            return false;
          }

          if (ctx->cur_file_remaining == 0u) {
            // Immediately finalize 0-byte files (including as the final entry in SVPK).
            if (!FinalizeCurrentFile(ctx, error_buf, error_cap)) {
              return false;
            }
          } else {
            ctx->state = kSvpkStateEntryData;
          }
        }
        break;
      }

      case kSvpkStateEntryData: {
        const size_t avail = len - pos;
        const size_t take =
            ((uint64_t)avail < ctx->cur_file_remaining) ? avail : (size_t)ctx->cur_file_remaining;

        if (!WriteAllToFile(ctx->cur_file_handle, data + pos, take)) {
          SetErrorMsg(error_buf, error_cap, "Failed to write extracted payload file.");
          return false;
        }
        const NTSTATUS hst = BCryptHashData(ctx->file_hash, (PUCHAR)(data + pos), (ULONG)take, 0u);
        if (hst < 0) {
          SetErrorMsg(error_buf, error_cap, "Failed to update per-file SHA-256 hasher.");
          return false;
        }

        pos += take;
        ctx->cur_file_remaining -= (uint64_t)take;

        if (ctx->cur_file_remaining == 0u) {
          if (!FinalizeCurrentFile(ctx, error_buf, error_cap)) {
            return false;
          }
        }
        break;
      }

      case kSvpkStateDone:
        SetErrorMsg(error_buf, error_cap, "Unexpected trailing bytes after SVPK archive.");
        return false;
    }
  }

  return true;
}

_Use_decl_annotations_ bool SvSfxExtractFromBuffer(const uint8_t* svlz_data, size_t svlz_size,
                                                   const wchar_t* dest_dir, char* error_buf,
                                                   size_t error_cap) {
  SetErrorMsg(error_buf, error_cap, "");
  if (svlz_data == NULL || dest_dir == NULL) {
    SetErrorMsg(error_buf, error_cap, "Invalid extraction arguments.");
    return false;
  }
  if (!IsNonReparseDirectory(dest_dir)) {
    SetErrorMsg(error_buf, error_cap, "Extraction directory is missing or is a reparse point.");
    return false;
  }
  if (svlz_size <= kSvSvlzHeaderSize) {
    SetErrorMsg(error_buf, error_cap, "Embedded payload resource is truncated.");
    return false;
  }

  // Validate SVLZ v1 header via explicit little-endian readers.
  if (svlz_data[0] != 'S' || svlz_data[1] != 'V' || svlz_data[2] != 'L' || svlz_data[3] != 'Z') {
    SetErrorMsg(error_buf, error_cap, "Invalid SVLZ payload header magic.");
    return false;
  }
  const uint32_t version = SvReadU32Le(svlz_data + 4);
  const uint8_t lzma2_prop = svlz_data[8];
  if (version != kSvSvlzVersion || svlz_data[9] != 0u || svlz_data[10] != 0u ||
      svlz_data[11] != 0u) {
    SetErrorMsg(error_buf, error_cap, "Unsupported SVLZ version or non-zero reserved header bytes.");
    return false;
  }
  const uint32_t dic_size = SvLzma2DicSizeFromProp(lzma2_prop);
  if (lzma2_prop > kSvSvlzMaxDictProp || dic_size == 0u || dic_size > kSvSvlzMaxDictBytes) {
    SetErrorMsg(error_buf, error_cap, "SVLZ LZMA2 dictionary size exceeds security limit.");
    return false;
  }

  const uint64_t uncompressed_size = SvReadU64Le(svlz_data + 12);
  const uint64_t compressed_size = SvReadU64Le(svlz_data + 20);
  const uint8_t* expected_stream_sha256 = svlz_data + 28;

  if (uncompressed_size < kSvSvlzMinUncompressedBytes ||
      uncompressed_size > kSvSvlzMaxUncompressedBytes) {
    SetErrorMsg(error_buf, error_cap, "SVLZ uncompressed payload size out of bounds.");
    return false;
  }
  if (compressed_size == 0u || compressed_size != (uint64_t)(svlz_size - kSvSvlzHeaderSize)) {
    SetErrorMsg(error_buf, error_cap, "SVLZ compressed payload size mismatch.");
    return false;
  }

  bool ok = false;
  SvSfxExtractContext* ctx = (SvSfxExtractContext*)VirtualAlloc(
      NULL, sizeof(SvSfxExtractContext), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  uint8_t* out_buf = (uint8_t*)VirtualAlloc(NULL, kSvSfxDecodeChunkBytes,
                                            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  CLzma2Dec dec;
  Lzma2Dec_CONSTRUCT(&dec);
  bool dec_allocated = false;
  ISzAlloc lzma_alloc = {SvLzmaAlloc, SvLzmaFree};

  if (ctx == NULL || out_buf == NULL) {
    SetErrorMsg(error_buf, error_cap, "Insufficient memory to initialize installer extractor.");
    goto cleanup;
  }

  ctx->dest_dir = dest_dir;
  ctx->dest_dir_len = WideLen(dest_dir, MAX_PATH);
  ctx->cur_file_handle = INVALID_HANDLE_VALUE;
  ctx->state = kSvpkStateHeader;
  ctx->scratch_pos = 0u;
  ctx->scratch_need = kSvSvpkHeaderSize;

  if (BCryptOpenAlgorithmProvider(&ctx->sha256_alg, BCRYPT_SHA256_ALGORITHM, NULL, 0u) < 0) {
    SetErrorMsg(error_buf, error_cap, "Failed to open Windows CNG SHA-256 provider.");
    goto cleanup;
  }

  DWORD prop_written = 0u;
  if (BCryptGetProperty(ctx->sha256_alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&ctx->hash_obj_size,
                        sizeof(ctx->hash_obj_size), &prop_written, 0u) < 0 ||
      ctx->hash_obj_size == 0u || ctx->hash_obj_size > 65536u) {
    SetErrorMsg(error_buf, error_cap, "Failed to query CNG SHA-256 object length.");
    goto cleanup;
  }

  ctx->stream_hash_obj = (uint8_t*)VirtualAlloc(NULL, ctx->hash_obj_size,
                                                MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  ctx->file_hash_obj = (uint8_t*)VirtualAlloc(NULL, ctx->hash_obj_size,
                                              MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (ctx->stream_hash_obj == NULL || ctx->file_hash_obj == NULL) {
    SetErrorMsg(error_buf, error_cap, "Failed to allocate SHA-256 state buffers.");
    goto cleanup;
  }

  if (BCryptCreateHash(ctx->sha256_alg, &ctx->stream_hash, ctx->stream_hash_obj,
                       ctx->hash_obj_size, NULL, 0u, 0u) < 0) {
    SetErrorMsg(error_buf, error_cap, "Failed to initialize stream SHA-256 hasher.");
    goto cleanup;
  }

  if (Lzma2Dec_Allocate(&dec, lzma2_prop, &lzma_alloc) != SZ_OK) {
    SetErrorMsg(error_buf, error_cap, "Failed to allocate LZMA2 decompression dictionary.");
    goto cleanup;
  }
  dec_allocated = true;
  Lzma2Dec_Init(&dec);

  const uint8_t* in_buf = svlz_data + kSvSvlzHeaderSize;
  size_t in_pos = 0u;
  uint64_t out_total = 0u;
  bool finished_with_mark = false;

  while (!finished_with_mark) {
    const uint64_t remaining_out = uncompressed_size - out_total;
    SizeT in_step = (size_t)compressed_size - in_pos;
    SizeT out_step = (remaining_out < (uint64_t)kSvSfxDecodeChunkBytes)
                         ? (SizeT)remaining_out
                         : (SizeT)kSvSfxDecodeChunkBytes;
    const ELzmaFinishMode finish_mode =
        (remaining_out <= (uint64_t)kSvSfxDecodeChunkBytes) ? LZMA_FINISH_END : LZMA_FINISH_ANY;
    ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;

    const SRes res = Lzma2Dec_DecodeToBuf(&dec, out_buf, &out_step, in_buf + in_pos, &in_step,
                                          finish_mode, &status);
    if (res != SZ_OK) {
      SetErrorMsg(error_buf, error_cap, "LZMA2 decompression failed (corrupt payload).");
      goto cleanup;
    }

    in_pos += in_step;

    if (out_step > 0u) {
      if ((uint64_t)out_step > uncompressed_size - out_total) {
        SetErrorMsg(error_buf, error_cap, "Decompressed payload exceeded declared size.");
        goto cleanup;
      }
      out_total += (uint64_t)out_step;

      if (BCryptHashData(ctx->stream_hash, out_buf, (ULONG)out_step, 0u) < 0) {
        SetErrorMsg(error_buf, error_cap, "Failed to hash decompressed payload stream.");
        goto cleanup;
      }

      if (!SvpkFeedBytes(ctx, out_buf, out_step, error_buf, error_cap)) {
        goto cleanup;
      }
    }

    if (status == LZMA_STATUS_FINISHED_WITH_MARK) {
      finished_with_mark = true;
      break;
    }

    if (in_step == 0u && out_step == 0u) {
      SetErrorMsg(error_buf, error_cap, "LZMA2 decompression stalled before EOF marker.");
      goto cleanup;
    }
  }

  if (in_pos != (size_t)compressed_size || out_total != uncompressed_size ||
      ctx->state != kSvpkStateDone || ctx->files_done != ctx->file_count) {
    SetErrorMsg(error_buf, error_cap, "Decompressed payload ended prematurely or had trailing data.");
    goto cleanup;
  }

  uint8_t computed_stream_sha[kSvSha256Size];
  if (BCryptFinishHash(ctx->stream_hash, computed_stream_sha, kSvSha256Size, 0u) < 0) {
    SetErrorMsg(error_buf, error_cap, "Failed to finalize stream SHA-256.");
    goto cleanup;
  }

  if (!SvConstantTimeEquals(computed_stream_sha, expected_stream_sha256, kSvSha256Size)) {
    SetErrorMsg(error_buf, error_cap, "Payload stream SHA-256 verification failed.");
    goto cleanup;
  }

  ok = true;

cleanup:
  if (dec_allocated) {
    Lzma2Dec_Free(&dec, &lzma_alloc);
  }
  if (out_buf != NULL) {
    (void)VirtualFree(out_buf, 0u, MEM_RELEASE);
  }
  if (ctx != NULL) {
    if (ctx->cur_file_handle != INVALID_HANDLE_VALUE) {
      (void)CloseHandle(ctx->cur_file_handle);
    }
    if (ctx->file_hash != NULL) {
      (void)BCryptDestroyHash(ctx->file_hash);
    }
    if (ctx->stream_hash != NULL) {
      (void)BCryptDestroyHash(ctx->stream_hash);
    }
    if (ctx->file_hash_obj != NULL) {
      (void)VirtualFree(ctx->file_hash_obj, 0u, MEM_RELEASE);
    }
    if (ctx->stream_hash_obj != NULL) {
      (void)VirtualFree(ctx->stream_hash_obj, 0u, MEM_RELEASE);
    }
    if (ctx->sha256_alg != NULL) {
      (void)BCryptCloseAlgorithmProvider(ctx->sha256_alg, 0u);
    }
    (void)VirtualFree(ctx, 0u, MEM_RELEASE);
  }
  return ok;
}

// ---------------------------------------------------------------------------
// Post-Order Safe Directory Cleanup (No Reparse Traversal)
// ---------------------------------------------------------------------------

enum {
  kSvMaxCleanDepth = 16,
  kSvCleanRetryCount = 10,
  kSvCleanRetryDelayMs = 200,
};

static bool CleanDirRecursive(_In_z_ const wchar_t* dir_path, _In_ uint32_t depth,
                              _In_ bool register_reboot_on_fail) {
  if (depth > kSvMaxCleanDepth) {
    return false;
  }

  const DWORD dir_attrs = GetFileAttributesW(dir_path);
  if (dir_attrs == INVALID_FILE_ATTRIBUTES) {
    return true;
  }
  if ((dir_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0u ||
      (dir_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
    return false;
  }

  wchar_t* pattern = (wchar_t*)VirtualAlloc(NULL, (MAX_PATH + 64u) * sizeof(wchar_t),
                                            MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  wchar_t* child = (wchar_t*)VirtualAlloc(NULL, (MAX_PATH + 64u) * sizeof(wchar_t),
                                          MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (pattern == NULL || child == NULL) {
    if (pattern != NULL) {
      (void)VirtualFree(pattern, 0u, MEM_RELEASE);
    }
    if (child != NULL) {
      (void)VirtualFree(child, 0u, MEM_RELEASE);
    }
    return false;
  }

  bool all_removed = true;
  if (!WideCopy(pattern, MAX_PATH + 64u, dir_path) ||
      !WideAppend(pattern, MAX_PATH + 64u, L"\\*")) {
    all_removed = false;
  } else {
    WIN32_FIND_DATAW fd;
    HANDLE h_find = FindFirstFileExW(pattern, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL,
                                     FIND_FIRST_EX_LARGE_FETCH);
    if (h_find != INVALID_HANDLE_VALUE) {
      do {
        if ((fd.cFileName[0] == L'.' && fd.cFileName[1] == L'\0') ||
            (fd.cFileName[0] == L'.' && fd.cFileName[1] == L'.' && fd.cFileName[2] == L'\0')) {
          continue;
        }

        if (!WideCopy(child, MAX_PATH + 64u, dir_path) ||
            !WideAppend(child, MAX_PATH + 64u, L"\\") ||
            !WideAppend(child, MAX_PATH + 64u, fd.cFileName)) {
          all_removed = false;
          continue;
        }

        // Never follow reparse points.
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
          all_removed = false;
          continue;
        }

        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u) {
          if (!CleanDirRecursive(child, depth + 1u, register_reboot_on_fail)) {
            all_removed = false;
          }
        } else {
          if ((fd.dwFileAttributes & FILE_ATTRIBUTE_READONLY) != 0u) {
            (void)SetFileAttributesW(child, fd.dwFileAttributes & ~FILE_ATTRIBUTE_READONLY);
          }
          if (!DeleteFileW(child)) {
            all_removed = false;
            if (register_reboot_on_fail) {
              (void)MoveFileExW(child, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
            }
          }
        }
      } while (FindNextFileW(h_find, &fd));
      (void)FindClose(h_find);
    }
  }

  (void)VirtualFree(pattern, 0u, MEM_RELEASE);
  (void)VirtualFree(child, 0u, MEM_RELEASE);

  if ((dir_attrs & FILE_ATTRIBUTE_READONLY) != 0u) {
    (void)SetFileAttributesW(dir_path, dir_attrs & ~FILE_ATTRIBUTE_READONLY);
  }

  if (!RemoveDirectoryW(dir_path)) {
    const DWORD err = GetLastError();
    if (err != ERROR_FILE_NOT_FOUND && err != ERROR_PATH_NOT_FOUND) {
      all_removed = false;
      if (register_reboot_on_fail) {
        (void)MoveFileExW(dir_path, NULL, MOVEFILE_DELAY_UNTIL_REBOOT);
      }
    }
  }

  return all_removed;
}

_Use_decl_annotations_ bool SvSfxCleanDirectoryTree(const wchar_t* dir_path,
                                                    bool allow_reboot_fallback) {
  if (dir_path == NULL || dir_path[0] == L'\0') {
    return false;
  }

  for (uint32_t attempt = 0u; attempt < kSvCleanRetryCount; ++attempt) {
    if (CleanDirRecursive(dir_path, 0u, false)) {
      return true;
    }
    if (attempt + 1u < kSvCleanRetryCount) {
      Sleep(kSvCleanRetryDelayMs);
    }
  }

  if (allow_reboot_fallback) {
    (void)CleanDirRecursive(dir_path, 0u, true);
  }
  return GetFileAttributesW(dir_path) == INVALID_FILE_ATTRIBUTES;
}

// ---------------------------------------------------------------------------
// Console Attachment, Error Reporting & Child Process Execution
// ---------------------------------------------------------------------------

static bool IsValidStdHandle(_In_opt_ HANDLE h) {
  return h != NULL && h != INVALID_HANDLE_VALUE && GetFileType(h) != FILE_TYPE_UNKNOWN;
}

static bool IsInheritableStdHandle(_In_opt_ HANDLE h) {
  if (h == NULL || h == INVALID_HANDLE_VALUE || GetFileType(h) == FILE_TYPE_UNKNOWN) {
    return false;
  }
  DWORD flags = 0u;
  return GetHandleInformation(h, &flags) != FALSE && (flags & HANDLE_FLAG_INHERIT) != 0u;
}

static void AttachParentConsolePreservingRedirection(void) {
  HANDLE orig_in = GetStdHandle(STD_INPUT_HANDLE);
  HANDLE orig_out = GetStdHandle(STD_OUTPUT_HANDLE);
  HANDLE orig_err = GetStdHandle(STD_ERROR_HANDLE);

  const bool valid_in = IsValidStdHandle(orig_in);
  const bool valid_out = IsValidStdHandle(orig_out);
  const bool valid_err = IsValidStdHandle(orig_err);

  if (valid_out && valid_err) {
    return;
  }

  if (AttachConsole(ATTACH_PARENT_PROCESS)) {
    if (valid_in) {
      (void)SetStdHandle(STD_INPUT_HANDLE, orig_in);
    }
    if (valid_out) {
      (void)SetStdHandle(STD_OUTPUT_HANDLE, orig_out);
    }
    if (valid_err) {
      (void)SetStdHandle(STD_ERROR_HANDLE, orig_err);
    }
  }
}

static void ReportSfxError(_In_z_ const char* ascii_msg, _In_ bool is_silent,
                           _In_ bool show_dialog) {
  if (is_silent || !show_dialog) {
    HANDLE h_err = GetStdHandle(STD_ERROR_HANDLE);
    if (IsValidStdHandle(h_err)) {
      const char prefix[] = "Sandvisor Setup bootstrap error: ";
      const char nl[] = "\r\n";
      DWORD written = 0u;
      (void)WriteFile(h_err, prefix, (DWORD)(sizeof(prefix) - 1u), &written, NULL);
      (void)WriteFile(h_err, ascii_msg, (DWORD)AsciiLen(ascii_msg, 512u), &written, NULL);
      (void)WriteFile(h_err, nl, (DWORD)(sizeof(nl) - 1u), &written, NULL);
    }
    return;
  }

  wchar_t wmsg[512];
  const int n = MultiByteToWideChar(CP_UTF8, 0u, ascii_msg, -1, wmsg,
                                    (int)(sizeof(wmsg) / sizeof(wchar_t)));
  if (n > 0) {
    (void)MessageBoxW(NULL, wmsg, L"Sandvisor Setup", MB_ICONERROR | MB_OK);
  }
}

static bool CreateRandomizedSfxDir(_In_z_ const wchar_t* parent_dir, _In_ bool apply_admin_dacl,
                                   _Out_writes_z_(out_cap) wchar_t* out_dir, _In_ size_t out_cap) {
  out_dir[0] = L'\0';
  if (!IsNonReparseDirectory(parent_dir)) {
    return false;
  }

  uint8_t rand_bytes[16];
  if (BCryptGenRandom(NULL, rand_bytes, sizeof(rand_bytes), BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0) {
    return false;
  }

  static const wchar_t kHex[] = L"0123456789abcdef";
  wchar_t suffix[33];
  for (size_t i = 0u; i < sizeof(rand_bytes); ++i) {
    suffix[i * 2u] = kHex[(rand_bytes[i] >> 4) & 0xFu];
    suffix[i * 2u + 1u] = kHex[rand_bytes[i] & 0xFu];
  }
  suffix[32] = L'\0';

  if (!WideCopy(out_dir, out_cap, parent_dir)) {
    return false;
  }
  const size_t len = WideLen(out_dir, out_cap);
  if (len == 0u) {
    return false;
  }
  if (out_dir[len - 1u] != L'\\') {
    if (!WideAppend(out_dir, out_cap, L"\\")) {
      return false;
    }
  }
  if (!WideAppend(out_dir, out_cap, L"Sandvisor-Sfx-") || !WideAppend(out_dir, out_cap, suffix)) {
    return false;
  }

  if (!apply_admin_dacl) {
    return CreateDirectoryW(out_dir, NULL) != FALSE;
  }

  // Explicit O:BA prevents CIS/STIG NoDefaultAdminOwner=1 hosts from setting a personal user SID
  // as owner while protecting the directory to SYSTEM + Builtin Administrators FullControl only.
  PSECURITY_DESCRIPTOR sd = NULL;
  if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
          L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &sd, NULL)) {
    return false;
  }

  SECURITY_ATTRIBUTES sa;
  sa.nLength = sizeof(sa);
  sa.lpSecurityDescriptor = sd;
  sa.bInheritHandle = FALSE;

  BOOL created = CreateDirectoryW(out_dir, &sa);
  DWORD create_err = created ? ERROR_SUCCESS : GetLastError();
  (void)LocalFree(sd);
  sd = NULL;

  if (!created && create_err == ERROR_INVALID_OWNER) {
    // Fallback for restricted service tokens that cannot explicitly set O:BA.
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &sd, NULL)) {
      sa.lpSecurityDescriptor = sd;
      created = CreateDirectoryW(out_dir, &sa);
      (void)LocalFree(sd);
    }
  }

  return created != FALSE;
}

static bool SpawnAndWaitChild(_In_z_ const wchar_t* child_exe_path,
                              _Inout_z_ wchar_t* child_cmd_line,
                              _In_z_ const wchar_t* working_dir, _In_ bool is_silent,
                              _Out_ uint32_t* out_exit_code) {
  *out_exit_code = 1u;

  if (!is_silent) {
    // AllowSetForegroundWindow(ASFW_ANY) before CreateProcessW avoids the cold-start race of
    // passing pi.dwProcessId before the child process creates a Win32 GUI message queue.
    (void)AllowSetForegroundWindow(ASFW_ANY);
  }

  HANDLE h_in = GetStdHandle(STD_INPUT_HANDLE);
  HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
  HANDLE h_err = GetStdHandle(STD_ERROR_HANDLE);

  const bool in_ok = IsInheritableStdHandle(h_in);
  const bool out_ok = IsInheritableStdHandle(h_out);
  const bool err_ok = IsInheritableStdHandle(h_err);

  HANDLE inherit_list[3];
  DWORD inherit_count = 0u;
  if (in_ok) {
    inherit_list[inherit_count++] = h_in;
  }
  if (out_ok && (!in_ok || h_out != h_in)) {
    inherit_list[inherit_count++] = h_out;
  }
  if (err_ok && (!in_ok || h_err != h_in) && (!out_ok || h_err != h_out)) {
    inherit_list[inherit_count++] = h_err;
  }

  PROCESS_INFORMATION pi;
  memset(&pi, 0, sizeof(pi));
  BOOL started = FALSE;

  if (inherit_count > 0u) {
    SIZE_T attr_list_size = 0u;
    (void)InitializeProcThreadAttributeList(NULL, 1u, 0u, &attr_list_size);
    if (attr_list_size > 0u && attr_list_size <= 4096u) {
      LPPROC_THREAD_ATTRIBUTE_LIST attr_list = (LPPROC_THREAD_ATTRIBUTE_LIST)VirtualAlloc(
          NULL, attr_list_size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
      if (attr_list != NULL) {
        if (InitializeProcThreadAttributeList(attr_list, 1u, 0u, &attr_list_size)) {
          if (UpdateProcThreadAttribute(attr_list, 0u, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                                        inherit_list, (SIZE_T)inherit_count * sizeof(HANDLE), NULL,
                                        NULL)) {
            STARTUPINFOEXW siex;
            memset(&siex, 0, sizeof(siex));
            siex.StartupInfo.cb = sizeof(siex);
            siex.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            siex.StartupInfo.hStdInput = in_ok ? h_in : NULL;
            siex.StartupInfo.hStdOutput = out_ok ? h_out : NULL;
            siex.StartupInfo.hStdError = err_ok ? h_err : NULL;
            siex.lpAttributeList = attr_list;

            started = CreateProcessW(child_exe_path, child_cmd_line, NULL, NULL, TRUE,
                                     EXTENDED_STARTUPINFO_PRESENT, NULL, working_dir,
                                     &siex.StartupInfo, &pi);
          }
          DeleteProcThreadAttributeList(attr_list);
        }
        (void)VirtualFree(attr_list, 0u, MEM_RELEASE);
      }
    }
  } else {
    STARTUPINFOW si;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    started = CreateProcessW(child_exe_path, child_cmd_line, NULL, NULL, FALSE, 0u, NULL,
                             working_dir, &si, &pi);
  }

  if (!started) {
    return false;
  }

  (void)CloseHandle(pi.hThread);
  (void)WaitForSingleObject(pi.hProcess, INFINITE);

  DWORD code = 1u;
  if (!GetExitCodeProcess(pi.hProcess, &code)) {
    code = 1u;
  }
  (void)CloseHandle(pi.hProcess);
  *out_exit_code = code;
  return true;
}

_Use_decl_annotations_ uint32_t SvSfxRunFromResource(const wchar_t* child_rel_exe_name,
                                                     const wchar_t* temp_root_override,
                                                     bool apply_admin_dacl,
                                                     bool show_error_dialog) {
  // 1. Harden DLL search order (defense-in-depth alongside /DEPENDENTLOADFLAG:0x800).
  (void)SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

  // 2. Resolve %WINDIR% and immediately move CWD to System32 so SFX never locks its launch dir.
  wchar_t win_dir[MAX_PATH];
  const UINT win_dir_len = GetWindowsDirectoryW(win_dir, MAX_PATH);
  if (win_dir_len == 0u || win_dir_len >= MAX_PATH - 16u || !IsNonReparseDirectory(win_dir)) {
    ReportSfxError("Unable to resolve valid Windows directory.", true, false);
    return 1u;
  }

  wchar_t system32_dir[MAX_PATH];
  if (!WideCopy(system32_dir, MAX_PATH, win_dir) ||
      !WideAppend(system32_dir, MAX_PATH, L"\\System32")) {
    ReportSfxError("Unable to construct System32 path.", true, false);
    return 1u;
  }
  (void)SetCurrentDirectoryW(system32_dir);

  // 3. Parse untouched raw argument tail, detect silent flags, and attach console cleanly.
  const wchar_t* raw_args = SvSfxExtractArgsTail(GetCommandLineW());
  const bool is_silent = SvSfxHasSilentFlag(raw_args);
  AttachParentConsolePreservingRedirection();

  // 4. Resolve parent temp directory and create randomized extraction directory.
  wchar_t temp_parent[MAX_PATH];
  if (temp_root_override != NULL && temp_root_override[0] != L'\0') {
    if (!WideCopy(temp_parent, MAX_PATH, temp_root_override)) {
      ReportSfxError("Temporary directory override path too long.", is_silent, show_error_dialog);
      return 1u;
    }
  } else {
    if (!WideCopy(temp_parent, MAX_PATH, win_dir) ||
        !WideAppend(temp_parent, MAX_PATH, L"\\Temp")) {
      ReportSfxError("Unable to construct Windows Temp path.", is_silent, show_error_dialog);
      return 1u;
    }
  }

  wchar_t sfx_dir[MAX_PATH];
  if (!CreateRandomizedSfxDir(temp_parent, apply_admin_dacl, sfx_dir, MAX_PATH)) {
    ReportSfxError("Failed to create secure temporary extraction directory.", is_silent,
                   show_error_dialog);
    return 1u;
  }

  uint32_t exit_code = 1u;
  wchar_t* child_cmd = NULL;

  // 5. Locate embedded SVLZ payload resource (RT_RCDATA = 10, ID 101) and stream-extract.
  HRSRC h_res = FindResourceW(NULL, MAKEINTRESOURCEW(kSvSfxPayloadResourceId), MAKEINTRESOURCEW(10));
  if (h_res == NULL) {
    ReportSfxError("Embedded installer payload resource not found.", is_silent, show_error_dialog);
    goto cleanup;
  }

  const DWORD rsrc_size = SizeofResource(NULL, h_res);
  HGLOBAL h_mem = LoadResource(NULL, h_res);
  const void* rsrc_ptr = (h_mem != NULL) ? LockResource(h_mem) : NULL;
  if (rsrc_ptr == NULL || rsrc_size <= kSvSvlzHeaderSize) {
    ReportSfxError("Failed to load embedded installer payload resource.", is_silent,
                   show_error_dialog);
    goto cleanup;
  }

  char extract_err[256];
  if (!SvSfxExtractFromBuffer((const uint8_t*)rsrc_ptr, (size_t)rsrc_size, sfx_dir, extract_err,
                              sizeof(extract_err))) {
    ReportSfxError(extract_err[0] != '\0' ? extract_err : "Failed to extract installer payload.",
                   is_silent, show_error_dialog);
    goto cleanup;
  }

  // 6. Verify extracted child executable is a regular non-reparse file.
  wchar_t child_exe[MAX_PATH];
  if (!WideCopy(child_exe, MAX_PATH, sfx_dir) || !WideAppend(child_exe, MAX_PATH, L"\\") ||
      !WideAppend(child_exe, MAX_PATH, child_rel_exe_name)) {
    ReportSfxError("Extracted setup executable path too long.", is_silent, show_error_dialog);
    goto cleanup;
  }

  const DWORD child_attrs = GetFileAttributesW(child_exe);
  if (child_attrs == INVALID_FILE_ATTRIBUTES || (child_attrs & FILE_ATTRIBUTE_DIRECTORY) != 0u ||
      (child_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
    ReportSfxError("Extracted setup executable is missing or invalid.", is_silent,
                   show_error_dialog);
    goto cleanup;
  }

  // 7. Build verbatim child command line: "<sfxDir>\<child>" --sfx-staged[ <raw_args>].
  child_cmd = (wchar_t*)VirtualAlloc(NULL, (size_t)kSvSfxMaxCommandLineChars * sizeof(wchar_t),
                                     MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
  if (child_cmd == NULL) {
    ReportSfxError("Insufficient memory to build setup command line.", is_silent,
                   show_error_dialog);
    goto cleanup;
  }

  if (!WideCopy(child_cmd, kSvSfxMaxCommandLineChars, L"\"") ||
      !WideAppend(child_cmd, kSvSfxMaxCommandLineChars, child_exe) ||
      !WideAppend(child_cmd, kSvSfxMaxCommandLineChars, L"\" --sfx-staged")) {
    ReportSfxError("Setup command line exceeds maximum Windows limit.", is_silent,
                   show_error_dialog);
    goto cleanup;
  }

  if (raw_args[0] != L'\0') {
    if (!WideAppend(child_cmd, kSvSfxMaxCommandLineChars, L" ") ||
        !WideAppend(child_cmd, kSvSfxMaxCommandLineChars, raw_args)) {
      ReportSfxError("Forwarded arguments exceed maximum Windows command line limit.", is_silent,
                     show_error_dialog);
      goto cleanup;
    }
  }

  if (!SpawnAndWaitChild(child_exe, child_cmd, system32_dir, is_silent, &exit_code)) {
    ReportSfxError("Failed to launch extracted Sandvisor Setup executable.", is_silent,
                   show_error_dialog);
    exit_code = 1u;
  }

cleanup:
  if (child_cmd != NULL) {
    (void)VirtualFree(child_cmd, 0u, MEM_RELEASE);
  }
  (void)SvSfxCleanDirectoryTree(sfx_dir, apply_admin_dacl);
  return exit_code;
}
