# Upstream Provenance: Zydis

- **Project**: Zyan Disassembler Library (Zydis) + bundled Zyan Core Library (Zycore-C)
- **License**: MIT License (see `LICENSE` in this directory)
- **Release Tag**: `v4.1.0`
- **Upstream Commit**: `569320ad3c4856da13b9dbf1f0d9e20bda63870e`
- **Release URL**: `https://github.com/zyantific/zydis/releases/tag/v4.1.0`
- **Official Amalgamated Archive**: `https://github.com/zyantific/zydis/releases/download/v4.1.0/zydis-amalgamated.zip`
  - Archive SHA-256: `6ce26e5bf812aa9384af4a514fe81afa53f3fd00d579ba9d80a710e2218f48ff`
- **LICENSE URL**: `https://github.com/zyantific/zydis/blob/v4.1.0/LICENSE`

## Notes on Version Selection

`v4.1.0` is the latest Zydis v4.1.x release with an official upstream `zydis-amalgamated.zip` release artifact. Subsequent `v4.1.1` (`a2278f1d254e492f6a6b39f6cb5d1f5d515659dc`) added Meson build files, removed casts in `ZYDIS_VERSION` macros, and bumped Zycore from `v1.5.0` to `v1.5.2` (Haiku/clang-cl/MinGW/test fixes only), with zero changes to Zydis C decoder sources or instruction tables, and did not publish a pre-generated amalgamated archive.

## Unmodified File Verification (SHA-256)

All files below are kept byte-for-byte unmodified from upstream. Zero-libc static compilation is configured via compiler preprocessor definitions (`ZYAN_NO_LIBC`, `ZYCORE_STATIC_BUILD`, `ZYDIS_STATIC_BUILD`) with `/Gy /Gw` and linker `/OPT:REF /OPT:ICF` so unreferenced encoder, formatter, and disassembler code/tables are completely dead-stripped. Do **not** define `ZYDIS_DISABLE_ENCODER`, `ZYDIS_DISABLE_FORMATTER`, or `ZYDIS_DISABLE_KNC` when compiling the unmodified amalgamated `Zydis.c`, because upstream `amalgamate.py` concatenates `Disassembler.c`, `Encoder.c`, and `Formatter*.c` unconditionally without `#ifndef ZYDIS_DISABLE_*` guards.

| File | Size (bytes) | SHA-256 |
| --- | ---: | --- |
| `Zydis.h` | 408,941 | `0012d639a791c92ddd127bd59861aff9aa5105ada88f1c307ba58998ed4f2e02` |
| `Zydis.c` | 11,919,723 | `d0c460af81f545971b62a1f5031f3b326e5702d6b34dfa0d99bb5c560e64a5e0` |
| `LICENSE` | 1,122 | `e5e99718209e94baaf3e9cbf6f64aa3329c9e73c63b1ab47e10f29d81974e6f3` |
