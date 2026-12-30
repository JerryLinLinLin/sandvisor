#ifndef SANDVISOR_SFX_INCLUDE_SV_SFX_FORMAT_H_
#define SANDVISOR_SFX_INCLUDE_SV_SFX_FORMAT_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <sal.h>

// Wire format constants shared by sv_sfx_pack.exe and Sandvisor.Sfx.
// All multi-byte fields are little-endian and decoded via explicit byte readers.
enum {
  kSvSfxPayloadResourceId = 101,

  kSvSha256Size = 32,

  // Outer compressed container (SVLZ v1):
  //   0..3   magic ("SVLZ")
  //   4..7   version (1)
  //   8      lzma2_prop (0..30; max dict 128 MiB)
  //   9..11  reserved (0, 0, 0)
  //   12..19 uncompressed_size (16 .. 512 MiB)
  //   20..27 compressed_size (1 .. rsrc_size - 60)
  //   28..59 stream_sha256 (SHA-256 of entire uncompressed SVPK stream)
  //   60..   raw LZMA2 stream terminated with EOF marker 0x00
  kSvSvlzHeaderSize = 60,
  kSvSvlzVersion = 1,
  kSvSvlzMaxDictProp = 30,
  kSvSvlzMaxDictBytes = 128u * 1024u * 1024u,
  kSvSvlzMaxAllocBytes = 129u * 1024u * 1024u,
  kSvSvlzMinUncompressedBytes = 16,
  kSvSvlzMaxUncompressedBytes = 512u * 1024u * 1024u,

  // Inner uncompressed solid stream (SVPK v1):
  //   0..3   magic ("SVPK")
  //   4..7   version (1)
  //   8..11  file_count (1..256)
  //   12..15 reserved (0)
  // Repeated file_count times:
  //   0..1   path_len (1..160 UTF-8 bytes)
  //   2..3   reserved (0)
  //   4..11  file_size (0 .. 256 MiB)
  //   12..43 file_sha256 (32 bytes)
  //   44..   path_utf8[path_len], followed by file_bytes[file_size]
  kSvSvpkHeaderSize = 16,
  kSvSvpkEntryHeaderSize = 44,
  kSvSvpkVersion = 1,
  kSvSvpkMaxFileCount = 256,
  kSvSvpkMaxPathBytes = 160,
  kSvSvpkMaxPathDepth = 4,
  kSvSvpkMaxFileBytes = 256u * 1024u * 1024u,

  // Streaming decode chunk size (heap/VirtualAlloc allocated, never on stack).
  kSvSfxDecodeChunkBytes = 65536,

  // Maximum CreateProcessW command line length (including trailing NUL).
  kSvSfxMaxCommandLineChars = 32767,
};

_Static_assert(kSvSvlzHeaderSize == 4 + 4 + 1 + 3 + 8 + 8 + kSvSha256Size,
               "SVLZ header size mismatch.");
_Static_assert(kSvSvpkHeaderSize == 4 + 4 + 4 + 4, "SVPK header size mismatch.");
_Static_assert(kSvSvpkEntryHeaderSize == 2 + 2 + 8 + kSvSha256Size,
               "SVPK entry header size mismatch.");

// Mirrors LZMA2 dictionary size property decoding from Lzma2Dec.c:
//   prop 26 -> 32 MiB, prop 28 -> 64 MiB, prop 30 -> 128 MiB.
static inline uint32_t SvLzma2DicSizeFromProp(_In_ uint8_t prop) {
  if (prop > kSvSvlzMaxDictProp) {
    return 0u;
  }
  return (((uint32_t)2u | ((uint32_t)prop & 1u)) << (((uint32_t)prop / 2u) + 11u));
}

static inline uint16_t SvReadU16Le(_In_reads_bytes_(2) const uint8_t* p) {
  return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static inline uint32_t SvReadU32Le(_In_reads_bytes_(4) const uint8_t* p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline uint64_t SvReadU64Le(_In_reads_bytes_(8) const uint8_t* p) {
  return (uint64_t)SvReadU32Le(p) | ((uint64_t)SvReadU32Le(p + 4) << 32);
}

static inline void SvWriteU16Le(_Out_writes_bytes_(2) uint8_t* p, _In_ uint16_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
}

static inline void SvWriteU32Le(_Out_writes_bytes_(4) uint8_t* p, _In_ uint32_t v) {
  p[0] = (uint8_t)(v & 0xFFu);
  p[1] = (uint8_t)((v >> 8) & 0xFFu);
  p[2] = (uint8_t)((v >> 16) & 0xFFu);
  p[3] = (uint8_t)((v >> 24) & 0xFFu);
}

static inline void SvWriteU64Le(_Out_writes_bytes_(8) uint8_t* p, _In_ uint64_t v) {
  SvWriteU32Le(p, (uint32_t)(v & 0xFFFFFFFFULL));
  SvWriteU32Le(p + 4, (uint32_t)(v >> 32));
}

static inline bool SvConstantTimeEquals(_In_reads_bytes_(len) const uint8_t* a,
                                        _In_reads_bytes_(len) const uint8_t* b, _In_ size_t len) {
  uint8_t diff = 0u;
  for (size_t i = 0u; i < len; ++i) {
    diff |= (uint8_t)(a[i] ^ b[i]);
  }
  return diff == 0u;
}

#endif  // SANDVISOR_SFX_INCLUDE_SV_SFX_FORMAT_H_
