---
name: msvc-c17-coding-standards
description: |
  Enforces pure MSVC C17, Google-derived style, and Microsoft Win32/DLL
  security and testing standards for Sandvisor.Hook (zero-CRT, ntdll.lib-only
  injected x64 and x86/WoW64 DLLs). Use whenever writing, reviewing, building,
  or testing C17 source, headers, build scripts, or native test harnesses
  under src/Sandvisor.Hook.
---

# MSVC C17 Coding & Testing Standards (`Sandvisor.Hook`)

This standard synthesizes the **Google C/C++ Style Guide** (adapted cleanly for pure C17 with explicit `Sv`/`sv_` prefixes) with **Microsoft's official MSVC C17, SAL, `/analyze`, `DllMain` Loader Lock, CFG/CET/SAFESEH, and SEH guidelines**. Every compiler, linker, runtime, and atomic rule below is empirically verified against MSVC `19.51` (Visual Studio toolset `14.51`, Windows SDK `10.0.28000.0`) on both `x64` and `x86` (WoW64).

## 1. Compiler, Linker, and Hardening Baseline (x64 & x86)

All production code in `src/Sandvisor.Hook` is pure **ISO C17 (`/std:c17 /TC`)**, zero-CRT, and imports **only `ntdll.dll`**.

### Compiler flags (`cl.exe`)

| Scope | Required Flags |
| --- | --- |
| Common (all configs) | `/nologo /c /std:c17 /TC /W4 /WX /Oi /GS /guard:cf /Zc:preprocessor /Zc:inline /utf-8 /DWIN32_LEAN_AND_MEAN /external:anglebrackets /external:W0 /analyze /analyze:external-` |
| x64 only | `/guard:ehcont` (emits SEH continuation RVAs for CET Shadow Stack) |
| x86 only | *(omit `/guard:ehcont`; `cl` ignores it on x86 and `link` rejects it with `LNK1246`)* |
| Release | `/O2 /Gy /GL /DNDEBUG` |
| Debug | `/Od /Zi /D_DEBUG` *(never `/RTC1` — `/RTC1` emits CRT `__RTC_CheckEsp`/`_RTC_InitBase` calls that fail under `/NODEFAULTLIB`)* |

### Linker flags (`link.exe`)

| Scope | Required Flags |
| --- | --- |
| Common (all configs) | `/NOLOGO /DLL /NODEFAULTLIB /ENTRY:SvDllEntry /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO /DEBUG:FULL` |
| x64 only | `/HIGHENTROPYVA /GUARD:EHCONT` |
| x86 only | `/SAFESEH` *(omit `/HIGHENTROPYVA` and `/GUARD:EHCONT`)* |
| Release | `/OPT:REF /OPT:ICF /LTCG` |
| Link inputs | `ntdll.lib`, MSVC's dependency-free `chkstk.obj`, and a tiny generated import lib (`ntdll_rt_{x64,x86}.lib` from `.def`) importing only `__C_specific_handler` (x64) or `_except_handler4_common` (x86) from `ntdll.dll` |

- **Why `ntdll_rt_{x64,x86}.lib` is needed**: Windows SDK `um\{x64,x86}\ntdll.lib` intentionally omits CRT-named runtime exports to avoid collisions in normal CRT apps, even though `System32\ntdll.dll` exports `__C_specific_handler` and `SysWOW64\ntdll.dll` exports `_except_handler4_common`. Generating a 2-line `.def` import library keeps imports strictly limited to `ntdll.dll` without pulling in `libcmt.lib`, `libvcruntime.lib`, or `kernel32.dll`.
- **Mandatory PE verification gate**: Every build of `Sandvisor.Hook.x64.dll` and `Sandvisor.Hook.x86.dll` must verify via `dumpbin`:
  - `dumpbin /imports`: lists **only `ntdll.dll`** (zero `kernel32.dll`, `ucrtbase.dll`, `vcruntime140.dll`, or `api-ms-win-crt-*`).
  - `dumpbin /headers`: confirms `Dynamic base`, `High Entropy Virtual Addresses` (x64), `NX compatible`, `Control Flow Guard`, and `CET compatible`.
  - `dumpbin /loadconfig`: confirms non-zero `Security Cookie`, `CF instrumented` + `FID table present`, `EH Continuation table` (x64), and `Safe Exception Handler Table` (x86).

## 2. Formatting, Headers, Include Order, and Comments

Formatting is enforced automatically by `src/Sandvisor.Hook/.clang-format` (Google-based, verified with VS LLVM `clang-format` 22.1.3):

- **Layout**: 2-space indent, 4-space continuation indent, no tabs, K&R (`Attach`) braces, 100-column limit, UTF-8 without BOM, LF line endings, trailing newline at EOF, at most one consecutive blank line.
- **Braces & pointers**: Always use braces `{}` for `if`/`else`/`for`/`while`/`do` blocks (no single-line braceless control flow). Attach `*` to the type (`const uint8_t* buffer`, `void* ctx`) and declare one pointer variable per declaration.
- **Header guards (Google path-based `#ifndef`)**: Every `.h` file must use an `#ifndef` guard derived from its repo path (do not rely solely on `#pragma once`):
  ```c
  #ifndef SANDVISOR_HOOK_SV_RING_BUFFER_H_
  #define SANDVISOR_HOOK_SV_RING_BUFFER_H_
  // ...
  #endif  // SANDVISOR_HOOK_SV_RING_BUFFER_H_
  ```
- **Self-contained headers**: Every `.h` must compile standalone without requiring callers to pre-include other headers. Every `.c` file must include its own paired `.h` first to enforce this invariant.
- **Include order** (grouped with blank lines, alphabetical inside each group, enforced by `.clang-format`):
  1. Paired module header (`"sv_ring_buffer.h"` in `sv_ring_buffer.c`)
  2. C17 standard headers (`<limits.h>`, `<stdbool.h>`, `<stddef.h>`, `<stdint.h>`)
  3. `<windows.h>` (pinned before dependent Win32/NT headers; `WIN32_LEAN_AND_MEAN` is defined globally via `/DWIN32_LEAN_AND_MEAN`)
  4. Other Windows / MSVC headers (`<intrin.h>`, `<sal.h>`, `<winternl.h>`)
  5. Project headers (`"sv_atomics.h"`, `"sv_seh.h"`)
- **Comments**: Prefer `//` over `/* */`. Document every public header function's contract (preconditions, thread safety, Loader Lock safety, SEH behavior, ownership). Keep implementation comments focused on *why* and invariants, never restating obvious syntax. Format TODOs as `// TODO(area/#issue): actionable description`.

## 3. Naming Conventions & C17 Language Hygiene

Because C17 has no namespaces and the DLL is injected into arbitrary host processes, every non-`static` symbol must carry an explicit Sandvisor prefix (`Sv` / `sv_` / `SV_`) to avoid symbol collisions:

- **Files**: lowercase `snake_case` with `sv_` prefix (`sv_ring_buffer.h`, `sv_ring_buffer.c`, `sv_nt_hooks.c`).
- **Types (`struct`, `union`, `enum`, `typedef`)**: `SvPascalCase` (`typedef struct SvRingHeader { ... } SvRingHeader;`, `typedef enum SvEventKind { ... } SvEventKind;`). Never start identifiers with a leading underscore (reserved by ISO C17, except for mandatory MSVC/Win32 runtime symbols in `sv_crt_runtime.c`).
- **Functions**: Cross-TU and exported functions use `SvPascalCase` (`SvRingTryPush`, `SvSafeCopyUnicodeString`). File-local helpers must be marked `static` and use `PascalCase` (`static uint32_t AlignUp8(uint32_t value)`).
- **Variables, parameters, struct fields**: lowercase `snake_case` (`write_offset`, `max_bytes`, `payload_len`). Mutable file-scope/global state uses a `g_` prefix (`static volatile LONG g_hook_state = 0;`) so global state in an injected DLL is immediately obvious.
- **Constants & enum values**: Google `k`-prefixed `PascalCase` with `Sv` module prefix (`kSvRingCapacityBytes`, `kSvEventKindFileCreate`).
- **Macros (strictly minimized)**: `SV_ALL_CAPS_WITH_UNDERSCORES`. Prefer `static inline` functions, `enum` constants, and `static const` objects over macros. Reserve macros strictly for header guards, compile-time assertions, or unavoidable attribute/token wrappers. Never export unprefixed macros from headers.
- **Fixed-width types & ABI safety**:
  - Use `<stdint.h>` (`uint8_t`, `uint32_t`, `uint64_t`, `int32_t`, `int64_t`, `uintptr_t`), `size_t`, and `bool` (`<stdbool.h>`) for all internal logic. Use Win32/NT types (`NTSTATUS`, `HANDLE`, `PVOID`, `ULONG`, `UNICODE_STRING`) strictly at syscall boundaries.
  - Shared-memory structs exchanged across WoW64 (`x86` producer to `x64` consumer) MUST use fixed-width fields (`uint32_t`, `uint64_t`), explicit padding, and `_Static_assert` checks on both `sizeof` and `offsetof` — never embed raw pointers, `size_t`, or `ULONG_PTR` in cross-bitness records.
  - Always write explicit `(void)` on zero-argument C functions (`bool SvInit(void)`, never `bool SvInit()`).
  - Never use VLAs (unsupported by MSVC), `alloca`/`_alloca`, or implicit narrowing conversions.

## 4. Zero-CRT, `ntdll.lib`-Only, and `DllMain` Loader Lock Rules

### Zero-CRT & Security-Hardening Runtime (`sv_crt_runtime.c`)

- **Forbidden**: UCRT (`malloc`/`free`/`calloc`/`realloc`, `<stdio.h>`, `<stdlib.h>`), `kernel32.lib`, `libcmt.lib`, `libvcruntime.lib`, C++ runtime, `/RTC1`, and per-syscall dynamic allocation.
- **Keep `/GS` enabled (never weaken to `/GS-`)**: Provide a small, audited `sv_crt_runtime.c` (plus a 20-line x64 MASM `sv_rt_x64.asm` for `_guard_dispatch_icall_nop` `jmp rax` and `__security_check_cookie`) that supplies:
  1. `_load_config_used` (`const IMAGE_LOAD_CONFIG_DIRECTORY`) wiring `__security_cookie`, CFG check/dispatch/FID tables (`.00cfg` section), x64 `GuardEHContinuationTable`, and x86 `SEHandlerTable` (`__safe_se_handler_table`).
  2. `__security_cookie` (64-byte aligned) and `__security_cookie_complement`. Initialize `__security_cookie` once on `DLL_PROCESS_ATTACH` inside `__declspec(safebuffers) BOOL WINAPI SvDllEntry(...)` using `NtQueryPerformanceCounter` + `NtQuerySystemTime` + PID/TID/ASLR module address entropy **before** calling `SvDllMain`. Never mutate `__security_cookie` inside any function that has a `/GS` stack cookie (returning from that function would immediately fast-fail).
  3. `__security_check_cookie` invoking `__fastfail(FAST_FAIL_STACK_COOKIE_CHECK_FAILURE)` on mismatch.
  4. Minimal SEH bridge: x64 imports `__C_specific_handler` from `ntdll.dll` (and provides minimal `__GSHandlerCheck` / `__GSHandlerCheck_SEH` if ever needed); x86 defines `_except_handler4` delegating to `ntdll!_except_handler4_common(&__security_cookie, __security_check_cookie, ...)` (which requires `/GS` and automatically populates the `/SAFESEH` handler table).
  5. Compiler-emitted intrinsic stubs (`#pragma function(memset)` / `memcpy` / `memmove` / `memcmp` using `__stosb`/`__movsb` or `volatile`-guarded loops), because `<winnt.h>` maps `RtlZeroMemory` to `memset` and `/O2` emits `memset`/`memcpy` calls for struct zero-initialization and copies.
- **Stack budget & `__chkstk`**: Link MSVC's `chkstk.obj` as a backstop, AND keep every detour/hook function stack frame strictly **< 4096 bytes** (target <= 1024 bytes) so injected threads with small stacks never overflow or incur page-probe traps.
- **x86 64-bit math**: Avoid 64-bit division/modulo (`/` or `%` on `uint64_t`/`int64_t`) so MSVC x86 does not emit CRT `_alldiv`/`_aulldiv`/`_allrem`/`_aullrem` calls; enforce power-of-two ring capacities and use bitmasks/shifts.
- **No static TLS (`__declspec(thread)` / `_Thread_local`)**: Static TLS forces Windows loader notifications on every thread create/exit and causes `LdrDisableThreadCalloutsForDll` to fail. Track per-thread re-entrancy using lock-free thread-ID tables keyed by `NtCurrentTeb()->ClientId.UniqueThread` (never hardcode undocumented TEB offsets).

### `DllMain` & Loader Lock Safety

- `DllMain` executes under the OS Loader Lock. Keep `SvDllMain` minimal, non-blocking, and infallible: for normal unsigned guest images always return `TRUE` (even if telemetry initialization later fails, degrade to passive no-op rather than crashing the target process). The sole intentional fail-closed exception is rejecting images that still carry an embedded Authenticode Security Directory (`DataDirectory[IMAGE_DIRECTORY_ENTRY_SECURITY]` non-zero) or invalid self PE headers on `DLL_PROCESS_ATTACH`, returning `FALSE` so `LdrLoadDll` immediately fails and unmaps the signed binary.
- On `DLL_PROCESS_ATTACH`: call `LdrDisableThreadCalloutsForDll(instance)` immediately.
- **Strictly forbidden inside `DllMain`**: calling `LoadLibrary`/`LdrLoadDll`/`FreeLibrary`, creating or joining threads, waiting on events/mutexes/pipes/locks held by arbitrary threads, invoking `kernel32`/`user32`/COM/UCRT, or performing blocking I/O.
- On `DLL_PROCESS_DETACH`: when `reserved != NULL` (process termination), return `TRUE` immediately — never unhook, free heap memory, or synchronize with other threads during process teardown.

## 5. Native SEH (`__try` / `__except`) Isolation Rules

- **Dedicated leaf probe helpers**: Isolate every untrusted caller-memory read (`OBJECT_ATTRIBUTES`, `UNICODE_STRING`, registry values, network `sockaddr`, process parameters) into small, dedicated leaf functions (`SvSafeCopyBytes`, `SvSafeReadUnicodeString`). Never wrap an entire hook detour in a giant `__try` block.
- **Null-check and bounds-check before `__try`**: Reject `NULL` pointers and zero lengths before entering `__try` (avoids exception-dispatch overhead on common `NULL` inputs and prevents `/analyze` `C28182`).
- **Narrow exception filters only**: Filter strictly for expected memory-fault codes (`EXCEPTION_ACCESS_VIOLATION`, `EXCEPTION_IN_PAGE_ERROR`, `EXCEPTION_DATATYPE_MISALIGNMENT`) and return `EXCEPTION_CONTINUE_SEARCH` for everything else. Never catch `STATUS_STACK_OVERFLOW`, `STATUS_GUARD_PAGE_VIOLATION`, breakpoints, or C++ exceptions.
- **Anti-TOCTOU single fetch**: Read untrusted pointers and lengths once into local `volatile`-loaded variables, validate bounds against the destination buffer capacity, and copy only the captured byte count inside `__try`.
- **Zero side effects inside `__try`**: Never acquire locks, modify shared ring cursors, or allocate resources inside `__try`. Keep SEH helper functions free of large or over-aligned stack arrays so x64 frames stay minimal and `/guard:ehcont` continuation tables remain tight.

## 6. Concurrency & Atomics Rules (Verified MSVC 14.51)

- **Do NOT use `<stdatomic.h>` or `/experimental:c11atomics`**:
  - Under MSVC `19.51` `/std:c17`, `__STDC_NO_ATOMICS__` is defined as `1`, and `#include <stdatomic.h>` fails with `fatal error C1189: "C atomic support is not enabled"`.
  - Even with `/experimental:c11atomics`, `vcruntime_c11_atomic_support.h` includes `<crtdbg.h>` and emits unresolved UCRT calls (`_invalid_parameter`, `_CrtDbgReport`) in `_DEBUG` builds, breaking `/NODEFAULTLIB`.
- **Use a single `sv_atomics.h` wrapper over `<intrin.h>` + `<winnt.h>`** (zero external symbols in Debug and Release on both x64 and x86):
  - **32-bit atomics**: `ReadAcquire` / `WriteRelease` for acquire-load / release-store; `_InterlockedCompareExchange`, `_InterlockedExchange`, `_InterlockedExchangeAdd`, `_InterlockedIncrement`, `_InterlockedDecrement` for RMW.
  - **64-bit atomics (critical x86 tearing + read-only page rule)**: On 32-bit x86 (`_M_IX86`), `<winnt.h>` `ReadAcquire64` and `WriteRelease64` compile to two non-atomic 32-bit `mov` instructions (torn reads/writes!), AND `_InterlockedCompareExchange64(ptr, 0, 0)` (`lock cmpxchg8b`) ALWAYS issues a write cycle and raises `0xC0000005` on `PAGE_READONLY` shared pages (`SvControlPage`). Always wrap 64-bit load/store:
    ```c
    static inline int64_t SvAtomicLoad64(_In_ volatile const int64_t* ptr) {
    #if defined(_M_AMD64)
      return ReadAcquire64((volatile const LONG64*)ptr);
    #else
      // Aligned 8-byte SSE2 movq is architecturally atomic on x86 (Intel SDM Vol. 3A 8.1.1)
      // and performs a pure read cycle safe on PAGE_READONLY ControlPage views.
      __m128i v = _mm_loadl_epi64((const __m128i*)ptr);
      MemoryBarrier();
      return (int64_t)_mm_cvtsi128_si64(v);
    #endif
    }

    static inline void SvAtomicStore64(_Inout_ volatile int64_t* ptr, _In_ int64_t value) {
    #if defined(_M_AMD64)
      WriteRelease64((volatile LONG64*)ptr, value);
    #else
      (void)InterlockedExchange64((volatile LONG64*)ptr, value);
    #endif
    }
    ```
  - **Barriers & spin-wait**: Use `MemoryBarrier()` for full fences and `_mm_pause()` inside bounded spin-wait loops. Do not use deprecated `_ReadWriteBarrier()` (`C4996`).
- **Lock-free, non-blocking hot paths**: Hook detours publish telemetry to the shared MPSC ring using lock-free reservation + release-store commit. If the ring is full, increment an atomic drop counter and return immediately — never block or spin unboundedly on consumer progress, and never hold locks across original syscall trampolines.

## 7. SAL Annotations & `/analyze` Static Analysis

- Every translation unit compiles with `/analyze /analyze:external- /external:anglebrackets /external:W0` plus `/W4 /WX`, making static-analysis findings build-breaking errors.
- Keep SAL annotations identical between `.h` declarations and `.c` definitions (mismatches trigger `C28251`/`C28252`), or use `_Use_decl_annotations_` on definitions:
  - Parameters: `_In_`, `_Out_`, `_Inout_`, `_In_opt_`, `_Out_opt_`, `_In_reads_bytes_(n)`, `_Out_writes_bytes_(n)`, `_Out_writes_bytes_to_(cap, *written)`, `_Outptr_result_maybenull_`.
  - Returns & contracts: `_Ret_maybenull_`, `_Ret_notnull_`, `_Check_return_`, `_Must_inspect_result_`, `_Success_(expr)`.
  - Locking discipline: `_Requires_no_locks_held_`, `_Requires_lock_held_(lock)`, `_Acquires_lock_(lock)`, `_Releases_lock_(lock)`, `_Guarded_by_(lock)`.
- Never disable `/analyze` or warning categories project-wide. If a compiler intrinsic (such as `__stosb` inside `memset`) lacks SAL postconditions, scope `#pragma warning(suppress : NNNN)` to that single statement with a concrete one-line reason.

## 8. Native C17 Testing Discipline

Follow `.claude/skills/sandvisor-testing/SKILL.md` (integration-first, zero mock bloat), tailored to injected native x64 and x86/WoW64 DLLs:

1. **Real x64 AND x86 (WoW64) native test executables**: Build and execute standalone native test binaries for **both** architectures that `LoadLibrary` the real built `Sandvisor.Hook.x64.dll` and `Sandvisor.Hook.x86.dll` under live Windows process semantics.
2. **PE hardening & zero-CRT verification test**: Inspect both built DLLs programmatically (or via `dumpbin`) to fail CI if any non-`ntdll.dll` import appears or if `DYNAMICBASE`, `HIGHENTROPYVA` (x64), `NXCOMPAT`, `GUARD:CF` + FID table, `CETCOMPAT`, `GUARD:EHCONT` (x64), `SAFESEH` (x86), or `SecurityCookie` regresses.
3. **Multi-threaded MPSC ring stress (including cross-bitness)**: Run 8–16 concurrent producer threads and a live consumer across thousands of ring wrap-arounds on both x64 and x86 WoW64 (plus x86 producer -> x64 consumer via shared memory section), asserting zero torn records, monotonic integrity, and exact drop-counter accounting under backpressure.
4. **Bad-pointer & TOCTOU SEH recovery tests**: Exercise `NULL`, unmapped low addresses (`0x1234`), `PAGE_NOACCESS`, `PAGE_GUARD` boundary-straddling buffers (valid prefix + unmapped tail), and non-null-terminated `UNICODE_STRING`s on both x64 and x86, asserting clean failure status with zero crash and zero leaked handles/state.
5. **OS exploit-mitigation compatibility tests (CFG / CET / ACG / CIG)**: Spawn real child test processes with `PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY` enforcing CFG (`CONTROL_FLOW_GUARD_ALWAYS_ON`), ACG (`PROHIBIT_DYNAMIC_CODE_ALWAYS_ON`), CIG awareness (`BLOCK_NON_MICROSOFT_BINARIES`), and CET Shadow Stack (`CET_USER_SHADOW_STACKS_ALWAYS_ON` where CPU-supported), verifying safe DLL loading, indirect CFG dispatch, SEH unwinding, and clean fallback behavior without fast-fail termination.
6. **Untrusted ring consumer fuzzing**: Feed malformed and adversarial shared-memory ring states (out-of-bounds cursors, `record_size = 0`, `record_size = UINT32_MAX`, truncated tails, invalid magic/version) into the consumer parser to verify zero out-of-bounds reads, zero hangs, and deterministic recovery.
7. **Forbidden test anti-patterns**: Do not write tautological constant/macro/getter unit tests, fake syscall mock layers that hide real NT/SEH/WoW64 behavior, or brittle byte-hash snapshots of compiled binaries. Every test must deterministically clean up created sections, handles, temp files, and child processes.
