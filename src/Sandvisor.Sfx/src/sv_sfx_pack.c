#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <windows.h>

#include <bcrypt.h>
#include <sal.h>

#include "Alloc.h"
#include "Lzma2Enc.h"
#include "sv_sfx_core.h"
#include "sv_sfx_format.h"

// Host build-time packer (sv_sfx_pack.exe): packs staged payload files + Sandvisor-Setup.exe
// into a deterministic single-block solid LZMA2 archive (SVLZ v1 wrapping SVPK v1).

typedef struct SvPackEntry {
  wchar_t full_path[MAX_PATH + 64];
  char rel_utf8[kSvSvpkMaxPathBytes + 1];
  size_t rel_utf8_len;
  char canonical_lower[kSvSvpkMaxPathBytes + 1];
  uint32_t sort_tier;
  uint64_t file_size;
  uint8_t sha256[kSvSha256Size];
} SvPackEntry;

typedef struct SvPackList {
  SvPackEntry entries[kSvSvpkMaxFileCount];
  uint32_t count;
} SvPackList;

static uint32_t ResolveSortTier(_In_z_ const char* canonical_lower) {
  // Tier 0 keeps all 6 .NET Native AOT binaries adjacent so the 64 MiB LZMA2 dictionary window
  // deduplicates shared CoreLib and Avalonia machine code across executables.
  static const char* const kTier0Order[] = {
      "sandvisor.app.exe",
      "sandvisor-setup.exe",
      "sandvisor.service.exe",
      "sandvisor.guestagent.exe",
      "sandvisor.exe",
      "shellext/sandvisor.shellext.dll",
  };
  for (uint32_t i = 0u; i < (uint32_t)(sizeof(kTier0Order) / sizeof(kTier0Order[0])); ++i) {
    if (strcmp(canonical_lower, kTier0Order[i]) == 0) {
      return i;
    }
  }
  return 100u;
}

static int ComparePackEntries(_In_ const void* lhs, _In_ const void* rhs) {
  const SvPackEntry* a = (const SvPackEntry*)lhs;
  const SvPackEntry* b = (const SvPackEntry*)rhs;
  if (a->sort_tier != b->sort_tier) {
    return (a->sort_tier < b->sort_tier) ? -1 : 1;
  }
  return strcmp(a->canonical_lower, b->canonical_lower);
}

static bool WideToUtf8Strict(_In_z_ const wchar_t* wide, _Out_writes_z_(dst_cap) char* dst,
                             _In_ size_t dst_cap, _Out_ size_t* out_len) {
  *out_len = 0u;
  const int n = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide, -1, dst, (int)dst_cap,
                                    NULL, NULL);
  if (n <= 1 || (size_t)n > dst_cap) {
    dst[0] = '\0';
    return false;
  }
  *out_len = (size_t)(n - 1);
  return true;
}

static bool AddSingleEntry(_Inout_ SvPackList* list, _In_z_ const wchar_t* full_path,
                           _In_z_ const char* rel_utf8, _In_ bool reject_manifest_names) {
  if (list->count >= kSvSvpkMaxFileCount) {
    fprintf(stderr, "sv_sfx_pack: exceeded maximum file count (%u).\n",
            (unsigned)kSvSvpkMaxFileCount);
    return false;
  }

  const size_t rel_len = strlen(rel_utf8);
  wchar_t wide_rel[kSvSvpkMaxPathBytes + 1];
  char canonical_lower[kSvSvpkMaxPathBytes + 1];
  if (!SvSfxValidateRelativePathUtf8(rel_utf8, rel_len, wide_rel,
                                     sizeof(wide_rel) / sizeof(wchar_t), canonical_lower,
                                     sizeof(canonical_lower))) {
    fprintf(stderr, "sv_sfx_pack: invalid or unsafe relative path '%s'.\n", rel_utf8);
    return false;
  }

  if (reject_manifest_names) {
    const char* slash = strrchr(canonical_lower, '/');
    const char* leaf = (slash != NULL) ? (slash + 1) : canonical_lower;
    if (strcmp(leaf, "manifest.sha256") == 0 || strcmp(leaf, "stage-manifest.sha256") == 0) {
      fprintf(stderr, "sv_sfx_pack: refusing stray manifest file '%s' in payload.\n", rel_utf8);
      return false;
    }
  }

  for (uint32_t i = 0u; i < list->count; ++i) {
    if (strcmp(list->entries[i].canonical_lower, canonical_lower) == 0) {
      fprintf(stderr, "sv_sfx_pack: duplicate relative path '%s'.\n", rel_utf8);
      return false;
    }
  }

  const DWORD attrs = GetFileAttributesW(full_path);
  if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0u ||
      (attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
    fprintf(stderr, "sv_sfx_pack: source file missing or reparse point for '%s'.\n", rel_utf8);
    return false;
  }

  SvPackEntry* entry = &list->entries[list->count];
  if (wcslen(full_path) >= sizeof(entry->full_path) / sizeof(wchar_t)) {
    fprintf(stderr, "sv_sfx_pack: source path too long for '%s'.\n", rel_utf8);
    return false;
  }
  wcscpy_s(entry->full_path, sizeof(entry->full_path) / sizeof(wchar_t), full_path);
  memcpy(entry->rel_utf8, rel_utf8, rel_len + 1u);
  entry->rel_utf8_len = rel_len;
  memcpy(entry->canonical_lower, canonical_lower, rel_len + 1u);
  entry->sort_tier = ResolveSortTier(canonical_lower);
  ++list->count;
  return true;
}

static bool EnumerateDirRecursive(_Inout_ SvPackList* list, _In_z_ const wchar_t* dir_path,
                                  _In_z_ const char* rel_prefix_utf8, _In_ uint32_t depth,
                                  _In_ bool reject_manifest_names) {
  if (depth > kSvSvpkMaxPathDepth) {
    fprintf(stderr, "sv_sfx_pack: directory nesting exceeds max depth (%u).\n",
            (unsigned)kSvSvpkMaxPathDepth);
    return false;
  }

  const DWORD dir_attrs = GetFileAttributesW(dir_path);
  if (dir_attrs == INVALID_FILE_ATTRIBUTES || (dir_attrs & FILE_ATTRIBUTE_DIRECTORY) == 0u ||
      (dir_attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
    fprintf(stderr, "sv_sfx_pack: directory missing or is a reparse point.\n");
    return false;
  }

  wchar_t pattern[MAX_PATH + 64];
  if (swprintf_s(pattern, sizeof(pattern) / sizeof(wchar_t), L"%ls\\*", dir_path) < 0) {
    fprintf(stderr, "sv_sfx_pack: directory path too long.\n");
    return false;
  }

  WIN32_FIND_DATAW fd;
  HANDLE h_find = FindFirstFileExW(pattern, FindExInfoBasic, &fd, FindExSearchNameMatch, NULL,
                                   FIND_FIRST_EX_LARGE_FETCH);
  if (h_find == INVALID_HANDLE_VALUE) {
    return GetLastError() == ERROR_FILE_NOT_FOUND;
  }

  bool ok = true;
  do {
    if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) {
      continue;
    }

    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
      fprintf(stderr, "sv_sfx_pack: refusing reparse point inside payload directory.\n");
      ok = false;
      break;
    }

    wchar_t child_full[MAX_PATH + 64];
    if (swprintf_s(child_full, sizeof(child_full) / sizeof(wchar_t), L"%ls\\%ls", dir_path,
                   fd.cFileName) < 0) {
      fprintf(stderr, "sv_sfx_pack: child path too long.\n");
      ok = false;
      break;
    }

    char leaf_utf8[kSvSvpkMaxPathBytes + 1];
    size_t leaf_len = 0u;
    if (!WideToUtf8Strict(fd.cFileName, leaf_utf8, sizeof(leaf_utf8), &leaf_len)) {
      fprintf(stderr, "sv_sfx_pack: filename invalid UTF-8 or too long.\n");
      ok = false;
      break;
    }

    char child_rel[kSvSvpkMaxPathBytes + 2];
    memset(child_rel, 0, sizeof(child_rel));
    if (rel_prefix_utf8[0] == '\0') {
      if (leaf_len > kSvSvpkMaxPathBytes) {
        ok = false;
        break;
      }
      memcpy(child_rel, leaf_utf8, leaf_len);
      child_rel[leaf_len] = '\0';
    } else {
      if (snprintf(child_rel, sizeof(child_rel), "%s/%s", rel_prefix_utf8, leaf_utf8) < 0 ||
          strlen(child_rel) > kSvSvpkMaxPathBytes) {
        fprintf(stderr, "sv_sfx_pack: relative path exceeds %u bytes.\n",
                (unsigned)kSvSvpkMaxPathBytes);
        ok = false;
        break;
      }
    }

    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u) {
      if (!EnumerateDirRecursive(list, child_full, child_rel, depth + 1u, reject_manifest_names)) {
        ok = false;
        break;
      }
    } else {
      if (!AddSingleEntry(list, child_full, child_rel, reject_manifest_names)) {
        ok = false;
        break;
      }
    }
  } while (FindNextFileW(h_find, &fd));

  (void)FindClose(h_find);
  return ok;
}

static bool HashAllEntries(_Inout_ SvPackList* list, _In_ BCRYPT_ALG_HANDLE sha_alg,
                           _In_ DWORD hash_obj_size, _Out_ uint64_t* out_uncompressed_size) {
  *out_uncompressed_size = 0u;
  uint8_t* hash_obj = (uint8_t*)malloc(hash_obj_size);
  uint8_t* io_buf = (uint8_t*)malloc(kSvSfxDecodeChunkBytes);
  if (hash_obj == NULL || io_buf == NULL) {
    free(hash_obj);
    free(io_buf);
    return false;
  }

  uint64_t total_stream = kSvSvpkHeaderSize;
  bool ok = true;

  for (uint32_t i = 0u; i < list->count; ++i) {
    SvPackEntry* e = &list->entries[i];
    HANDLE h_file = CreateFileW(e->full_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                                FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    if (h_file == INVALID_HANDLE_VALUE) {
      fprintf(stderr, "sv_sfx_pack: failed to open '%s' for hashing.\n", e->rel_utf8);
      ok = false;
      break;
    }

    BY_HANDLE_FILE_INFORMATION fi;
    if (!GetFileInformationByHandle(h_file, &fi) ||
        (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u) {
      (void)CloseHandle(h_file);
      fprintf(stderr, "sv_sfx_pack: failed to stat or rejected reparse point '%s'.\n", e->rel_utf8);
      ok = false;
      break;
    }

    const uint64_t size = ((uint64_t)fi.nFileSizeHigh << 32) | (uint64_t)fi.nFileSizeLow;
    if (size > kSvSvpkMaxFileBytes) {
      (void)CloseHandle(h_file);
      fprintf(stderr, "sv_sfx_pack: file '%s' exceeds max size limit.\n", e->rel_utf8);
      ok = false;
      break;
    }

    BCRYPT_HASH_HANDLE h_hash = NULL;
    if (BCryptCreateHash(sha_alg, &h_hash, hash_obj, hash_obj_size, NULL, 0u, 0u) < 0) {
      (void)CloseHandle(h_file);
      ok = false;
      break;
    }

    uint64_t hashed = 0u;
    while (hashed < size) {
      DWORD bytes_read = 0u;
      if (!ReadFile(h_file, io_buf, kSvSfxDecodeChunkBytes, &bytes_read, NULL)) {
        ok = false;
        break;
      }
      if (bytes_read == 0u) {
        ok = false;
        break;
      }
      if (BCryptHashData(h_hash, io_buf, bytes_read, 0u) < 0) {
        ok = false;
        break;
      }
      hashed += (uint64_t)bytes_read;
    }

    (void)CloseHandle(h_file);
    if (!ok || hashed != size || BCryptFinishHash(h_hash, e->sha256, kSvSha256Size, 0u) < 0) {
      (void)BCryptDestroyHash(h_hash);
      ok = false;
      break;
    }
    (void)BCryptDestroyHash(h_hash);

    e->file_size = size;
    const uint64_t entry_bytes =
        (uint64_t)kSvSvpkEntryHeaderSize + (uint64_t)e->rel_utf8_len + size;
    if (entry_bytes > kSvSvlzMaxUncompressedBytes - total_stream) {
      fprintf(stderr, "sv_sfx_pack: total uncompressed payload exceeds 512 MiB limit.\n");
      ok = false;
      break;
    }
    total_stream += entry_bytes;
  }

  free(hash_obj);
  free(io_buf);
  if (ok) {
    *out_uncompressed_size = total_stream;
  }
  return ok;
}

// ---------------------------------------------------------------------------
// Streaming SVPK Input Stream + Output File Stream for Lzma2Enc
// ---------------------------------------------------------------------------

typedef struct SvSvpkInStream {
  ISeqInStream vt;
  const SvPackList* list;
  BCRYPT_HASH_HANDLE stream_hash;
  uint64_t total_produced;

  int stage;  // 0=svpk header, 1=entry header+path, 2=entry data, 3=eof
  uint32_t entry_idx;
  uint8_t hdr_buf[kSvSvpkEntryHeaderSize + kSvSvpkMaxPathBytes];
  size_t hdr_pos;
  size_t hdr_len;
  HANDLE cur_file;
  uint64_t cur_file_remaining;
  bool failed;
} SvSvpkInStream;

static void PrepareNextEntryHeader(_Inout_ SvSvpkInStream* s) {
  if (s->entry_idx >= s->list->count) {
    s->stage = 3;
    return;
  }
  const SvPackEntry* e = &s->list->entries[s->entry_idx];
  SvWriteU16Le(s->hdr_buf, (uint16_t)e->rel_utf8_len);
  SvWriteU16Le(s->hdr_buf + 2, 0u);
  SvWriteU64Le(s->hdr_buf + 4, e->file_size);
  memcpy(s->hdr_buf + 12, e->sha256, kSvSha256Size);
  memcpy(s->hdr_buf + kSvSvpkEntryHeaderSize, e->rel_utf8, e->rel_utf8_len);
  s->hdr_pos = 0u;
  s->hdr_len = kSvSvpkEntryHeaderSize + e->rel_utf8_len;
  s->stage = 1;
}

static SRes SvpkInStreamRead(_In_ ISeqInStreamPtr p, _Pre_writable_byte_size_(*size) void* buf,
                             _Inout_ size_t* size) {
  SvSvpkInStream* s = Z7_CONTAINER_FROM_VTBL(p, SvSvpkInStream, vt);
  const size_t want = *size;
  size_t written = 0u;
  uint8_t* dst = (uint8_t*)buf;

  while (written < want && s->stage != 3) {
    if (s->stage == 0 || s->stage == 1) {
      const size_t avail = s->hdr_len - s->hdr_pos;
      const size_t take = (want - written < avail) ? (want - written) : avail;
      memcpy(dst + written, s->hdr_buf + s->hdr_pos, take);
      if (BCryptHashData(s->stream_hash, s->hdr_buf + s->hdr_pos, (ULONG)take, 0u) < 0) {
        s->failed = true;
        *size = 0u;
        return SZ_ERROR_FAIL;
      }
      s->hdr_pos += take;
      written += take;

      if (s->hdr_pos == s->hdr_len) {
        if (s->stage == 0) {
          s->entry_idx = 0u;
          PrepareNextEntryHeader(s);
        } else {
          const SvPackEntry* e = &s->list->entries[s->entry_idx];
          if (e->file_size == 0u) {
            ++s->entry_idx;
            PrepareNextEntryHeader(s);
          } else {
            s->cur_file =
                CreateFileW(e->full_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING,
                            FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
            if (s->cur_file == INVALID_HANDLE_VALUE) {
              s->failed = true;
              *size = 0u;
              return SZ_ERROR_READ;
            }
            s->cur_file_remaining = e->file_size;
            s->stage = 2;
          }
        }
      }
    } else if (s->stage == 2) {
      size_t max_read = want - written;
      if ((uint64_t)max_read > s->cur_file_remaining) {
        max_read = (size_t)s->cur_file_remaining;
      }
      if (max_read > 0x1000000u) {
        max_read = 0x1000000u;
      }
      DWORD did_read = 0u;
#pragma warning(suppress : 6386)  // max_read <= want - written <= *size is enforced directly above.
      if (!ReadFile(s->cur_file, dst + written, (DWORD)max_read, &did_read, NULL) ||
          did_read == 0u || (size_t)did_read > max_read) {
        (void)CloseHandle(s->cur_file);
        s->cur_file = INVALID_HANDLE_VALUE;
        s->failed = true;
        *size = 0u;
        return SZ_ERROR_READ;
      }
      if (BCryptHashData(s->stream_hash, dst + written, did_read, 0u) < 0) {
        (void)CloseHandle(s->cur_file);
        s->cur_file = INVALID_HANDLE_VALUE;
        s->failed = true;
        *size = 0u;
        return SZ_ERROR_FAIL;
      }
      written += did_read;
      s->cur_file_remaining -= (uint64_t)did_read;
      if (s->cur_file_remaining == 0u) {
        (void)CloseHandle(s->cur_file);
        s->cur_file = INVALID_HANDLE_VALUE;
        ++s->entry_idx;
        PrepareNextEntryHeader(s);
      }
    }
  }

  s->total_produced += (uint64_t)written;
  *size = written;
  return SZ_OK;
}

typedef struct SvFileOutStream {
  ISeqOutStream vt;
  HANDLE h_file;
  uint64_t total_written;
  bool failed;
} SvFileOutStream;

static size_t SvFileOutStreamWrite(_In_ ISeqOutStreamPtr p, _In_reads_bytes_(size) const void* buf,
                                   _In_ size_t size) {
  SvFileOutStream* s = Z7_CONTAINER_FROM_VTBL(p, SvFileOutStream, vt);
  const uint8_t* src = (const uint8_t*)buf;
  size_t done = 0u;
  while (done < size) {
    const size_t rem = size - done;
    const DWORD chunk = (rem > 0x1000000u) ? 0x1000000u : (DWORD)rem;
    DWORD written = 0u;
    if (!WriteFile(s->h_file, src + done, chunk, &written, NULL) || written == 0u) {
      s->failed = true;
      return done;
    }
    done += written;
  }
  s->total_written += (uint64_t)done;
  return done;
}

static void PrintUsage(void) {
  fprintf(stderr,
          "Usage: sv_sfx_pack.exe --payload-dir <dir> --output <file.svlz> "
          "[--setup-exe <path>] [--dict-mb <1..128>] [--allow-manifest]\n");
}

int wmain(int argc, wchar_t* argv[]) {
  const wchar_t* payload_dir = NULL;
  const wchar_t* setup_exe = NULL;
  const wchar_t* output_path = NULL;
  uint32_t dict_mb = 64u;
  bool reject_manifest_names = true;

  for (int i = 1; i < argc; ++i) {
    if (wcscmp(argv[i], L"--payload-dir") == 0 && i + 1 < argc) {
      payload_dir = argv[++i];
    } else if (wcscmp(argv[i], L"--setup-exe") == 0 && i + 1 < argc) {
      setup_exe = argv[++i];
    } else if (wcscmp(argv[i], L"--output") == 0 && i + 1 < argc) {
      output_path = argv[++i];
    } else if (wcscmp(argv[i], L"--dict-mb") == 0 && i + 1 < argc) {
      const unsigned long parsed = wcstoul(argv[++i], NULL, 10);
      if (parsed < 1u || parsed > 128u) {
        fprintf(stderr, "sv_sfx_pack: --dict-mb must be between 1 and 128.\n");
        return 2;
      }
      dict_mb = (uint32_t)parsed;
    } else if (wcscmp(argv[i], L"--allow-manifest") == 0) {
      reject_manifest_names = false;
    } else {
      PrintUsage();
      return 2;
    }
  }

  if (payload_dir == NULL || output_path == NULL) {
    PrintUsage();
    return 2;
  }

  SvPackList* list = (SvPackList*)calloc(1u, sizeof(SvPackList));
  if (list == NULL) {
    fprintf(stderr, "sv_sfx_pack: out of memory.\n");
    return 1;
  }

  if (!EnumerateDirRecursive(list, payload_dir, "", 0u, reject_manifest_names)) {
    free(list);
    return 1;
  }

  if (setup_exe != NULL) {
    if (!AddSingleEntry(list, setup_exe, "Sandvisor-Setup.exe", false)) {
      free(list);
      return 1;
    }
  }

  if (list->count == 0u) {
    fprintf(stderr, "sv_sfx_pack: no files to pack.\n");
    free(list);
    return 1;
  }

  qsort(list->entries, list->count, sizeof(SvPackEntry), ComparePackEntries);

  BCRYPT_ALG_HANDLE sha_alg = NULL;
  if (BCryptOpenAlgorithmProvider(&sha_alg, BCRYPT_SHA256_ALGORITHM, NULL, 0u) < 0) {
    fprintf(stderr, "sv_sfx_pack: failed to open CNG SHA-256.\n");
    free(list);
    return 1;
  }

  DWORD hash_obj_size = 0u;
  DWORD written_prop = 0u;
  if (BCryptGetProperty(sha_alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&hash_obj_size,
                        sizeof(hash_obj_size), &written_prop, 0u) < 0 ||
      hash_obj_size == 0u) {
    (void)BCryptCloseAlgorithmProvider(sha_alg, 0u);
    free(list);
    return 1;
  }

  uint64_t expected_uncompressed = 0u;
  if (!HashAllEntries(list, sha_alg, hash_obj_size, &expected_uncompressed)) {
    (void)BCryptCloseAlgorithmProvider(sha_alg, 0u);
    free(list);
    return 1;
  }

  wchar_t temp_output[MAX_PATH + 64];
  if (swprintf_s(temp_output, sizeof(temp_output) / sizeof(wchar_t), L"%ls.tmp", output_path) < 0) {
    fprintf(stderr, "sv_sfx_pack: output path too long.\n");
    (void)BCryptCloseAlgorithmProvider(sha_alg, 0u);
    free(list);
    return 1;
  }

  int exit_code = 1;
  uint8_t* stream_hash_obj = (uint8_t*)malloc(hash_obj_size);
  BCRYPT_HASH_HANDLE stream_hash = NULL;
  HANDLE h_out = INVALID_HANDLE_VALUE;
  CLzma2EncHandle enc = NULL;
  SvSvpkInStream in_stream;
  memset(&in_stream, 0, sizeof(in_stream));
  in_stream.cur_file = INVALID_HANDLE_VALUE;

  if (stream_hash_obj == NULL ||
      BCryptCreateHash(sha_alg, &stream_hash, stream_hash_obj, hash_obj_size, NULL, 0u, 0u) < 0) {
    fprintf(stderr, "sv_sfx_pack: failed to initialize stream SHA-256.\n");
    goto done;
  }

  h_out = CreateFileW(temp_output, GENERIC_WRITE, 0u, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
                      NULL);
  if (h_out == INVALID_HANDLE_VALUE) {
    fprintf(stderr, "sv_sfx_pack: failed to create output file.\n");
    goto done;
  }

  uint8_t header_placeholder[kSvSvlzHeaderSize];
  memset(header_placeholder, 0, sizeof(header_placeholder));
  DWORD hdr_written = 0u;
  if (!WriteFile(h_out, header_placeholder, kSvSvlzHeaderSize, &hdr_written, NULL) ||
      hdr_written != kSvSvlzHeaderSize) {
    fprintf(stderr, "sv_sfx_pack: failed to write SVLZ header placeholder.\n");
    goto done;
  }

  enc = Lzma2Enc_Create(&g_Alloc, &g_BigAlloc);
  if (enc == NULL) {
    fprintf(stderr, "sv_sfx_pack: Lzma2Enc_Create failed.\n");
    goto done;
  }

  CLzma2EncProps props;
  Lzma2EncProps_Init(&props);
  props.lzmaProps.level = 7;
  props.lzmaProps.dictSize = dict_mb * 1024u * 1024u;
  // Single solid block guarantees maximum cross-binary deduplication and 100% determinism across
  // host CPU core counts, while lzmaProps.numThreads=2 parallelizes match-finding via LzFindMt.
  props.numBlockThreads_Max = 1;
  props.lzmaProps.numThreads = 2;

  if (Lzma2Enc_SetProps(enc, &props) != SZ_OK) {
    fprintf(stderr, "sv_sfx_pack: Lzma2Enc_SetProps failed.\n");
    goto done;
  }

  const Byte lzma2_prop = Lzma2Enc_WriteProperties(enc);
  if (lzma2_prop > kSvSvlzMaxDictProp) {
    fprintf(stderr, "sv_sfx_pack: encoder produced prop=%u > max %u.\n", (unsigned)lzma2_prop,
            (unsigned)kSvSvlzMaxDictProp);
    goto done;
  }

  in_stream.vt.Read = SvpkInStreamRead;
  in_stream.list = list;
  in_stream.stream_hash = stream_hash;
  in_stream.hdr_buf[0] = 'S';
  in_stream.hdr_buf[1] = 'V';
  in_stream.hdr_buf[2] = 'P';
  in_stream.hdr_buf[3] = 'K';
  SvWriteU32Le(in_stream.hdr_buf + 4, kSvSvpkVersion);
  SvWriteU32Le(in_stream.hdr_buf + 8, list->count);
  SvWriteU32Le(in_stream.hdr_buf + 12, 0u);
  in_stream.hdr_pos = 0u;
  in_stream.hdr_len = kSvSvpkHeaderSize;
  in_stream.stage = 0;

  SvFileOutStream out_stream;
  memset(&out_stream, 0, sizeof(out_stream));
  out_stream.vt.Write = SvFileOutStreamWrite;
  out_stream.h_file = h_out;

  const SRes enc_res = Lzma2Enc_Encode2(enc, &out_stream.vt, NULL, NULL, &in_stream.vt, NULL, 0u,
                                        NULL);
  if (enc_res != SZ_OK || in_stream.failed || out_stream.failed) {
    fprintf(stderr, "sv_sfx_pack: Lzma2Enc_Encode2 failed (res=%d).\n", (int)enc_res);
    goto done;
  }

  if (in_stream.total_produced != expected_uncompressed) {
    fprintf(stderr, "sv_sfx_pack: uncompressed byte count mismatch.\n");
    goto done;
  }

  uint8_t stream_sha256[kSvSha256Size];
  if (BCryptFinishHash(stream_hash, stream_sha256, kSvSha256Size, 0u) < 0) {
    fprintf(stderr, "sv_sfx_pack: failed to finalize stream SHA-256.\n");
    goto done;
  }

  uint8_t final_header[kSvSvlzHeaderSize];
  final_header[0] = 'S';
  final_header[1] = 'V';
  final_header[2] = 'L';
  final_header[3] = 'Z';
  SvWriteU32Le(final_header + 4, kSvSvlzVersion);
  final_header[8] = lzma2_prop;
  final_header[9] = 0u;
  final_header[10] = 0u;
  final_header[11] = 0u;
  SvWriteU64Le(final_header + 12, expected_uncompressed);
  SvWriteU64Le(final_header + 20, out_stream.total_written);
  memcpy(final_header + 28, stream_sha256, kSvSha256Size);

  LARGE_INTEGER zero_pos = {0};
  if (!SetFilePointerEx(h_out, zero_pos, NULL, FILE_BEGIN) ||
      !WriteFile(h_out, final_header, kSvSvlzHeaderSize, &hdr_written, NULL) ||
      hdr_written != kSvSvlzHeaderSize || !FlushFileBuffers(h_out)) {
    fprintf(stderr, "sv_sfx_pack: failed to finalize SVLZ header.\n");
    goto done;
  }

  (void)CloseHandle(h_out);
  h_out = INVALID_HANDLE_VALUE;

  if (!MoveFileExW(temp_output, output_path, MOVEFILE_REPLACE_EXISTING)) {
    fprintf(stderr, "sv_sfx_pack: failed to move temporary archive into place.\n");
    goto done;
  }

  printf("sv_sfx_pack: packed %u files | raw=%llu bytes | compressed=%llu bytes | prop=%u\n",
         list->count, (unsigned long long)expected_uncompressed,
         (unsigned long long)out_stream.total_written, (unsigned)lzma2_prop);
  exit_code = 0;

done:
  if (in_stream.cur_file != INVALID_HANDLE_VALUE) {
    (void)CloseHandle(in_stream.cur_file);
  }
  if (enc != NULL) {
    Lzma2Enc_Destroy(enc);
  }
  if (h_out != INVALID_HANDLE_VALUE) {
    (void)CloseHandle(h_out);
    (void)DeleteFileW(temp_output);
  }
  if (stream_hash != NULL) {
    (void)BCryptDestroyHash(stream_hash);
  }
  free(stream_hash_obj);
  (void)BCryptCloseAlgorithmProvider(sha_alg, 0u);
  free(list);
  return exit_code;
}
