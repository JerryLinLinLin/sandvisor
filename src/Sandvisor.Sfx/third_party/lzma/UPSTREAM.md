# Upstream Provenance: 7-Zip / LZMA SDK

- **Project**: 7-Zip / LZMA SDK (C LZMA2 Decoder & Encoder Subset)
- **Author**: Igor Pavlov
- **License**: Public Domain (see `LICENSE` in this directory)
- **Release Tag**: `26.07`
- **Release URL**: `https://github.com/ip7z/7zip/releases/tag/26.07`
- **Official Archive**: `https://github.com/ip7z/7zip/releases/download/26.07/lzma2607.7z`
  - Archive Size: `1,791,089` bytes
  - Archive SHA-256: `bdea43c68b8b9aabe38b7c7f4ceac5a837ff3bfffa0fa69cdf71f17e3334b609`

## Subset Scope

All files below are copied byte-for-byte unmodified from `C/` inside `lzma2607.7z`:

- **Runtime SFX decoder subset** (compiled zero-CRT into `Sandvisor.Sfx`): `7zTypes.h`, `Compiler.h`, `CpuArch.h`, `Precomp.h`, `LzmaDec.h`, `LzmaDec.c`, `Lzma2Dec.h`, `Lzma2Dec.c`. (`CpuArch.c` is intentionally omitted from the zero-CRT SFX link because x64 `LzmaDec.c`/`Lzma2Dec.c` require only `CpuArch.h` endian/unaligned macros.)
- **Host build-time encoder subset** (compiled solely into `sv_sfx_pack.exe`, never shipped): `7zStream.c`, `7zWindows.h`, `Alloc.h`, `Alloc.c`, `CpuArch.c`, `LzFind.h`, `LzFind.c`, `LzFindMt.h`, `LzFindMt.c`, `LzFindOpt.c`, `LzHash.h`, `LzmaEnc.h`, `LzmaEnc.c`, `Lzma2Enc.h`, `Lzma2Enc.c`, `MtCoder.h`, `MtCoder.c`, `MtDec.h`, `MtDec.c`, `Threads.h`, `Threads.c`.

## Unmodified File Verification (SHA-256)

| File | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `7zStream.c` | 4,766 | `b387e633a5ec9ff80f4585b88f995a4f3ca1c9714a7457cf3eb28b56f33f27f3` |
| `7zTypes.h` | 16,476 | `126c3ce886391042443fcc82764d26be7aacda2298588c6ec9bb7ce8c7b47732` |
| `7zWindows.h` | 2,644 | `228be01470e87c8cee44ee2e6c1cc2a431ed26ec3a325edfbaa166b7ef4f492e` |
| `Alloc.c` | 19,246 | `c698bb6207a73999e34ebc747388b49a4911784a98497089f5036f1c0b02e444` |
| `Alloc.h` | 2,479 | `6abdf70765e50c22a9f088c768efa58c4df6d256caa84b7ea3c5cd2067a159db` |
| `Compiler.h` | 11,049 | `cfafaa89ba98a7f4f38cc589533fc03facb98ae1176dfe29d58217767ed5f149` |
| `CpuArch.c` | 26,333 | `7bdfbc300d458950ba5008d152d6de1ce1bd40395a23619dd0c07f2c7947b56d` |
| `CpuArch.h` | 20,733 | `207f823fe5c7c0e3b13349f27f6e53946844da1dd4bcfa3abc72bd1357b833c5` |
| `LzFind.c` | 44,632 | `546a2732ef38443ff308f52fb48f9d910886de2a5331622657894617f17efd35` |
| `LzFind.h` | 4,595 | `8851874557d312f0ead5d499fe19d72fe93f020028f1ff8ad9690d166329b1e4` |
| `LzFindMt.c` | 41,755 | `86bbf2a0114baa4ec10cf0ffed15f4986f1721f64bcea2bbfd2e395bd6a237d6` |
| `LzFindMt.h` | 2,721 | `23bda64dea2af6200cdf0381418d0e400200ea6705401be70f1eb06c887a647d` |
| `LzFindOpt.c` | 15,211 | `6dcda06021f2e514d6fbb83215c9e1e78d0f92362c9222e8fc1639754d6d5f2a` |
| `LzHash.h` | 881 | `0b62b556951fe8448963dc8facc0f3c9ae9e0d00141e23133017c18a40a622f4` |
| `Lzma2Dec.c` | 13,372 | `18c2fff9594dc9ab523087963f0a740ab5ffaea457746385c86771f32c8ef4a2` |
| `Lzma2Dec.h` | 3,902 | `9f91dc1124b0767ceb77dd084259899bd4bcf88182dba906cdd182ab674fe31c` |
| `Lzma2Enc.c` | 19,806 | `984b77a0c470e24f3aded1450a4c04ff5a260bf2b826d7ecf13f72bccc13b7f8` |
| `Lzma2Enc.h` | 1,812 | `525df865592a974e249810eb23e63ab9ae7a6a4a0f4d583fb97849fb0c983ac5` |
| `LzmaDec.c` | 39,574 | `8a9d33dd01259a71b3c3cfbf645d06944bef65a152d307671372c332e9e0e022` |
| `LzmaDec.h` | 7,403 | `3a3b0ece1ba58601a8265a421a91b9720b39ee92ce898fadecb22f052bc3011f` |
| `LzmaEnc.c` | 84,307 | `db9c2d44b7b4c773b6954d5dc7fe0c67c3e4e472e8381a4536ffd3fd486291da` |
| `LzmaEnc.h` | 3,436 | `e6e59c65860205424a41851b3c03dfc1f8c689744a2b09383394f02a1f8dd6f2` |
| `MtCoder.c` | 15,112 | `381e3546dad0121183c5727034e81d5d66663e866ba5003cbabae8da2af749a4` |
| `MtCoder.h` | 2,948 | `8c6dfe93296a4a032cf18ec7d79906cc0b32491c5fb2befef5ddbea88a001c5a` |
| `MtDec.c` | 29,716 | `5f2a359e82b5e8efbc976083d3a086aeb7cc5527feee1af0e76327b6d20903b5` |
| `MtDec.h` | 4,630 | `8002a8ebae7adcbd95a17951e5ce63f8379e2fbc904d83aff77cd520211c0a8a` |
| `Precomp.h` | 3,393 | `88acadbc12902012872fa29337c86564bb8f9198d6be416aad6119bb537425d1` |
| `Threads.c` | 22,855 | `e38c568f0f0bfde71ac62184c1a19b2707df68f76c051b2f74ceb96bb46d2526` |
| `Threads.h` | 7,750 | `8466769ec332e25f0f0523e908d2c1a25211f1614c2b4f59ea9b3ab4e8c72f4b` |
