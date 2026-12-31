**English** | [简体中文](06-deep-api-tracing-engine.zh-CN.md) | [Architecture Index](README.md)

# Chapter 6: Opt-in zero-CRT deep API tracing engine

## 1. Opt-in architecture and closing kernel ETW blind spots

Kernel-mode Event Tracing for Windows (ETW)[^etw] gives Sandvisor a tamper-resistant view of process creation, filesystem writes, registry persistence, and network sockets. Because kernel callbacks execute above user-mode applications, malicious software inside a sandbox cannot silence kernel telemetry through ordinary API tampering. However, kernel tracing sits below user-mode language runtimes and cryptographic libraries. Six classes of behavior remain opaque when observed from the kernel alone.

First, network encryption hides application payloads before packets reach the Windows network stack. By the time a socket write enters the kernel, Transport Layer Security (TLS)[^tls] and QUIC[^quic] libraries have already encrypted the bytes. Observing decrypted HTTP, HTTP/3, and raw TLS traffic requires hooks above Schannel and SSPI[^schannel], CNG and CryptoAPI[^cng], and DPAPI[^dpapi]. Sandvisor also hooks OpenSSL, BoringSSL, Mozilla NSS and NSPR[^nss], WinHTTP, WinINet, and MsQuic. Those user-mode hooks also capture TLS 1.2 and TLS 1.3 session key derivation.

Second, fileless scripts and managed payloads run inside user-mode runtimes without writing executables to disk. Intercepting the Antimalware Scan Interface (AMSI)[^amsi] before the scan routine runs preserves plaintext buffers even if the process later patches AMSI. Sandvisor reads AMSI strings up to 2 MiB of UTF-16LE text and deduplicates them with a 64-slot hash cache. For `.NET` workloads, hooks on Just-in-Time (JIT)[^jit] compilation at `ICorJitCompiler::compileMethod` scan backward through private or mapped memory. That scan extracts embedded `Assembly.Load(byte[])` Portable Executable (PE)[^pe] images before execution. Legacy JScript, VBScript, Component Object Model (COM), Windows Management Instrumentation (WMI), and Volume Shadow Copy Service (VSS)[^com] interfaces also require user-mode hooks.

Third, memory-evasion and process-injection techniques span multiple user-mode virtual memory and thread-pool calls. Detecting in-memory code unpacking during read-write to execute-read page transitions requires capturing buffers as protection changes occur. The same holds for Process Hollowing, Process Ghosting, Process Herpaderping, and Early Cascade. Waiting Thread Hijacking and PoolParty worker-factory abuse also require recording memory state and API arguments before injected code runs.

Fourth, evasive binaries bypass standard Windows libraries to avoid user-mode hooks. Attackers issue direct system calls, jump into unhooked `ntdll.dll` or `win32u.dll` instruction gadgets, or forge call-stack return addresses. Others overwrite ETW, AMSI, and hook prologues, or unhook `ntdll.dll` by reading a fresh copy from `\KnownDlls\ntdll.dll` or disk. Detecting these methods requires syscall return monitoring, periodic prologue integrity checks, and flagging unbacked executable reads of `\system32\ntdll.dll` or `\syswow64\ntdll.dll`.

Fifth, statically linked Go binaries bypass Windows networking and cryptography DLLs completely. A compiled Go executable embeds its own TLS, HTTP, DNS, process-spawning, and system-call runtime inside the main image. It imports no high-level Windows network libraries.

Sixth, ransomware, credential theft, and surveillance often start with specialized user-mode APIs that produce sparse kernel signals. Examples include Windows Restart Manager[^restartmanager] file-lock queries, VSS shadow-copy deletion, and process memory dumps through `MiniDumpWriteDump`. Other signals include Chromium App-Bound Encryption[^abe] COM elevator probes and keyboard or display surveillance. Anti-VM checks also catch direct `NtQuerySystemInformation` (`SystemFirmwareTableInformation`, class 76) queries for `'RSMB'` or `'ACPI'` tables from callers bypassing `GetSystemFirmwareTable`.

To close these six blind spots without adding overhead to everyday sandboxes, Sandvisor provides an opt-in tracing library named `Sandvisor.Hook`. The library uses zero-CRT[^crt] C17 and MASM[^masm], built separately for x64 and x86 WoW64[^wow64] targets. Deep API tracing defaults to off globally and per sandbox. Turning Behavior Monitoring off forces deep API tracing off at once. Changing the global preference requires an administrator session lease on the host service. At runtime, a shared-memory kill switch drops every hooked process into zero-overhead pass-through.

![Figure 1 Opt-in zero-CRT C17 deep API tracing and host PE unmapping pipeline](../assets/fig6-deep-api-tracing-engine.svg)

Figure 1 traces the end-to-end tracing and memory-forensics pipeline from an untrusted guest process across the virtualization boundary to the host Behavior Inspector:

1. Inside each eligible x64 or x86 WoW64 guest process, `Sandvisor.Hook` loads via an early-bird Asynchronous Procedure Call (APC)[^apc] entering ordinal `@1` (`NONAME`) after the loader lock releases. It permanently pins itself, erases its bootstrap block and remote APC stub, and protects its image, slabs, and ring mappings against tampering. The library installs Zydis[^zydis] Write XOR Execute (W^X)[^wx] trampolines, the x64 syscall instrumentation callback, and the Go scratch-stack pivot. Behind Structured Exception Handling (SEH)[^seh] and caller-trust guards, hooks capture TLS, AMSI, `.NET`, and COM telemetry as Compact Binary Type-Length-Value (TLV)[^tlv] v2 records.
2. Telemetry moves from the hooked process to the privileged guest agent over an ABI v2 asymmetric shared-memory ring using opaque non-ASCII magics. The 4 KiB control page maps read-only inside the untrusted process and read-write inside the guest agent. The data ring reverses that layout: read-write in the target process and read-only in the guest agent. After mapping both views, the hook closes both duplicated section handles right away.
3. Inside the guest Session 0 agent, one background thread drains up to 128 concurrent hooked processes. Before parsing, it copies each frame into private memory to stop Time-of-Check to Time-of-Use (TOCTOU)[^toctou] races and verifies the ABI hash. It coordinates verified grandchild APC handoffs and runs post-init reverse monitoring over randomized hook paths and protected infrastructure PIDs. It streams inline memory payloads directly over the mutually authenticated `SVA1` Hyper-V Socket (HvSocket)[^hvsocket] channel with zero guest-disk writes. If three fatal target crashes occur within 10 seconds, a global circuit breaker trips the kill switch.
4. When hooks request large memory captures or hollowing checks, an out-of-process memory snapshot worker wakes independently from the event ring. It compares live PE headers and entry-point bytes against on-disk files to distinguish Process Ghosting, Process Herpaderping, and Process Hollowing. The worker reads up to 16 MiB out-of-process and streams 256 KiB chunks over the `SVA1` HvSocket channel.
5. Across the VMBus hardware virtualization boundary, the host PE unmapper verifies chunk SHA-256[^sha256] digests and reassembles each dump. It scans for intact PE signatures to reconstruct wiped `MZ` headers. It then re-aligns virtually mapped PE section tables to raw on-disk offsets so static reverse-engineering tools open captured binaries.
6. The host service stores API events, security signals, and host-verified memory-capture Artifacts in the per-sandbox SQLite WAL[^sqlitewal] database. The desktop Behavior Inspector links API timelines, MITRE ATT&CK[^mitre] alerts, process trees, and Artifact drawers in one view.

## 2. Zero-CRT C17 and MASM design, W^X trampolines, and runtime safety guards

Injecting a standard C, C++, or managed DLL into arbitrary Windows processes creates severe stability hazards. Conventional C runtime startup acquires process heap locks and initializes static Thread Local Storage (TLS)[^static-tls] directories. It also runs complex setup inside `DllMain` while Windows holds the global loader lock. During early-bird APC injection, Win32 subsystems above `ntdll.dll` have not initialized yet, so standard runtimes deadlock or crash. Large compiler stack frames can touch unallocated guard pages on compact thread stacks. They can also trigger termination under Control Flow Guard (CFG)[^cfg] and Intel Control-flow Enforcement Technology (CET)[^cet].

Sandvisor avoids these failure modes by compiling `Sandvisor.Hook` as a zero-CRT C17 and MASM binary governed by seven build-time PE gates:

1. Single-library import discipline restricts the PE import table to `ntdll.dll` alone. The DLL loads before Win32 subsystems initialize.
2. Static TLS directories and writable-and-executable PE sections are prohibited and verified absent on every build.
3. Release linker map inspection confirms zero stack-probe calls (`__chkstk`). Every compiled function frame stays under 4 KiB.
4. Raw-binary ASCII and UTF-16LE scanning rejects debug directories, PDB paths, developer paths, and forensic product or detector strings in Release binaries. Hook signal payloads omit hardcoded prose descriptions and emit concise tags or numeric identifiers instead. Size gates enforce ceilings of 780 KiB for x64 and 640 KiB for x86.
5. PE headers require Address Space Layout Randomization (ASLR) and Data Execution Prevention (DEP/NX)[^aslr], high-entropy 64-bit addresses on x64, and CFG instrumentation with valid indirect-call tables. Binaries also enable Intel CET shadow stack compatibility and `/GS` stack cookies seeded from high-entropy sources before guarded frames run. Exception safety relies on Guard EH Continuation tables (`EHCONT`) on x64 and `SAFESEH` on x86.
6. On x64 Release builds, two gates verify syscall instrumentation invariants. One confirms the callback entry stub sits in the PE Guard CF Function Table (`.gfids`). The second disassembles every `ntdll.dll` hook wrapper to confirm zero CFG indirect tail-calls. An indirect tail-call replaces a call-and-return with a jump that reuses the caller's frame, erasing the hook wrapper's return address from the stack. Without those jumps, every hooked syscall leaves a `Sandvisor.Hook` return address for the instrumentation callback to verify.
7. An export-surface gate verifies the neutral internal export DLL name (`msdisp_runtime_core.dll`, never `Sandvisor.Hook`) on both x64 and x86. It enforces strictly 1 ordinal-only `[NONAME]` export (`@1`) and 0 named exports, and confirms ordinal `@1` sits in the PE `.gfids` table.

At load time, `DllMain` runs as a loader-lock-safe no-op. It disables thread attach and detach callouts, records its module base address, and returns without mapping memory or patching instructions. Ring initialization and trampoline installation run through the ordinal-only `@1` entry invoked by the APC bootstrap stub after `LdrLoadDll` releases the loader lock. Throughout its lifetime, the library makes zero heap allocations. All state tables, caches, and scratch stacks live in static `.bss`[^bss] storage that adds zero bytes to the binary on disk.

Post-loader-lock initialization hardens the injected library against tampering and forensic discovery through four self-defense controls:

1. Outside the loader lock, the initializer permanently pins its own module through `LdrAddRefDll` using the pin flag. Repeated `FreeLibrary` or `LdrUnloadDll` calls cannot unmap the DLL while inline detours remain active.
2. Immediately after mapping the control page and data ring views, the library closes both duplicated section handles via `NtClose`. Zero lingering hook section handles remain in the target process's handle table.
3. After ring setup succeeds, the library securely zeroes the bootstrap block and defers `MEM_RELEASE` until hook installation finishes. Deferring release stops 32-bit WoW64 trampoline allocations from reusing that address prematurely. The library then arms one-shot `MEM_RELEASE` of the remote execute-read APC shellcode page on the initializing thread's next hook entry.
4. Self-memory protection detects both `-1` pseudo-handles and real limited-access self-handles through `NtCompareObjects`. Hooks on `NtProtectVirtualMemory` block unauthorized protection changes across the control page, data ring, self DLL image, and trampoline slabs. Hooks on `NtUnmapViewOfSection` and `NtUnmapViewOfSectionEx` block self-unmapping of the self DLL image, control page, and data ring. Blocked tampering attempts return `STATUS_ACCESS_DENIED` and emit a critical tamper alert.

Inline detour hooking intercepts a function by overwriting its first few instruction bytes with a jump to a hook wrapper. Before patching, the engine copies and relocates those overwritten prologue instructions into an executable trampoline so the hook can invoke the original function. Because Windows W^X memory protection forbids pages that are both writable and executable, trampolines cannot remain writable after code emission.

Installing inline detours across diverse Windows binaries demands accurate instruction decoding and sound memory protection. `Sandvisor.Hook` embeds the unmodified amalgamated Zydis decoder and runs a two-stage pass on every target prologue. Stage one decodes instruction lengths and attributes, and stage two decodes full operands only on relative instructions. Relative jumps, calls, conditional branches, and x64 `RIP`-relative operands relocate into the trampoline. The engine rejects `INT3` padding, early returns or unconditional branches shorter than the patch span, and loops targeting stolen prologue bytes. On x64, whenever stolen bytes contain a relocated `CALL` instruction, the engine registers dynamic unwind metadata so Windows exception unwinding traverses the trampoline.

Trampolines reside in a tiered W^X slab allocator. Startup batches allocate 16 KiB slabs. Post-initialization dynamic DLL loads allocate 4 KiB lazy slabs capped at 64 slabs (256 KiB per process). On x64, near-slab allocation keeps virtual addresses within plus or minus 2,016 MiB of the target function. That range lets a compact 5-byte relative jump reach a slab relay without overwriting 14 prologue bytes. Each slab transitions one-way from read-write to execute-read and never becomes writable again or frees mid-process. Before patching any prologue, all 16-byte-aligned trampoline entries batch-register with CFG in groups of up to 64 targets per kernel call.

Prologue patching respects low-level Windows invariants on both architectures. On `ntdll.dll` syscall stubs, the engine detects the System Service Number (SSN)[^ssn] load prefix and advances the patch offset past those bytes. It bans 14-byte far jumps on syscall stubs so adjacent stubs remain untouched. For ordinary exports, the engine detects same-page 5-byte hotpatch caves (`NOP` or `INT3` padding before entry). It also supports lock-free hotpatch chaining when another tool has placed a 2-byte short jump back to offset `-5`. Every patch applies atomically through hardware Compare-and-Swap (CAS)[^cas] instructions. Five-byte near jumps patch an 8-byte atomic window using 64-bit `LOCK CMPXCHG` on x64 and `LOCK CMPXCHG8B` on x86. Hotpatch caves and chaining use 1-to-4-byte CAS, while 14-byte x64 far jumps require 16-byte alignment and use `LOCK CMPXCHG16B`. Pending patches sort by 4 KiB page so protection flips and instruction-cache flushes run once per page. On x64, trampoline relays emit `jmp qword ptr [rip + 0]` indirect jumps with zero `push` and `ret` pairs to keep the Intel CET Shadow Stack balanced. On x86, a 5-byte relative jump spans the entire 4 GiB address space without a relay.

Four runtime safety guards protect hooked processes from malformed pointers, recursion, high-frequency API noise, and loader deadlocks:

1. Leaf SEH helpers wrap every read from untrusted caller memory. For Windows `UNICODE_STRING` parameters, an atomic header copy captures length and buffer pointers before reading characters. This eliminates TOCTOU length mismatches and recovers from invalid pointers without crashing the target.
2. A lock-free 512-slot open-addressed active Thread ID (TID) hash table replaces static TLS for reentrancy protection. When all 512 slots are busy, the guard fails open and invokes the original API.
3. A lock-free 32-slot coarse-window rate limiter packs an approximately 0.84-second window ID and per-window count into one atomic 64-bit word. The window ID comes from right-shifting Windows 100-nanosecond system time by 23 bits. Hot APIs default to 64 events per window while accumulating suppressed counts in 512 bytes of static `.bss` storage.
4. A 32-entry seqlock[^seqlock]-protected module range cache classifies callers in roughly 15 nanoseconds with zero syscalls. It assigns three trust tiers: System or UI frameworks, application images, and unbacked private or mapped executable memory. Unbacked executable regions never enter the cache so new shellcode triggers unbacked classification on first call. For forwarding OS shims (`kernelbase.dll`, `kernel32.dll`, or AppCompat DLLs), the classifier walks at most 8 stack frames to identify the true caller. Direct calls from `ntdll.dll` skip stack walking to avoid deadlocking on internal loader reader-writer locks.

## 3. Declarative code generation, compact TLV v2, and asymmetric-protection shared-memory ring

Maintaining a C17 native library, a Native AOT C# guest agent, and test suites manually across hundreds of Windows APIs invites schema drift. Sandvisor enforces one source of truth through declarative JSON hook specifications compiled by a build-time code generator. The catalog declares 15 API categories, 273 API definitions, 38 security signals, and 27 bitmask and enum tables. Those 273 definitions cover 271 static export entries across 40 tracked DLLs (including `NtUnmapViewOfSectionEx`) plus Go runtime and dynamic non-exported hooks. The generator emits synchronized C17 headers, Native AOT C# metadata decoders, and coverage manifests stamped with a deterministic 64-bit FNV-1a Application Binary Interface (ABI)[^abi] hash. Continuous integration checks generation parity on every build, and the guest agent validates the ABI hash when a target attaches its ring.

To keep in-process hook latency low and stack frames under 4 KiB, string formatting, bitmask expansion, and hexadecimal rendering run in the guest agent. Hooks encode arguments in Compact Binary TLV v2 inside a stack-allocated builder under 1.1 KiB. The wire format defines 14 typed encodings covering integers, pointers, NTSTATUS and Win32 error codes, socket addresses, and GUIDs. It also encodes handle-PID pairs, TLS keylog secrets, and bounded byte previews. When reading UTF-16LE strings, the encoder checks whether every code unit is 7-bit ASCII and packs pure-ASCII text into single-byte UTF-8 without heap buffers. Each TLV payload caps at 1,024 bytes and sets a truncation flag if extra fields exceed the budget.

Moving telemetry out of an untrusted process requires hardware page-table isolation between producer and consumer. Hook ABI v2 replaces readable ASCII shared-memory signatures with opaque non-ASCII 32-bit magics (`0x8A3F1C92`, `0xB4D17E29`, and `0xE71A54C3`). After mapping both views inside the target process, the hook closes both duplicated section handles immediately. Sandvisor splits its lock-free Multi-Producer Single-Consumer (MPSC)[^mpsc] ring across two unnamed kernel sections with opposite permissions:

1. The 4 KiB control page stores the consumer's monotonic read cursor, the global kill switch, enabled category masks, rate caps, and snapshot acknowledgements. The guest agent maps this section read-write, while the hooked process maps a read-only handle as `PAGE_READONLY`. Compromised target code cannot alter consumer cursors, raise snapshot quotas, or clear the kill switch.
2. The data ring contains a 4 KiB cache-line-separated header followed by a power-of-two ring buffer. The hooked process maps this section read-write. After initializing header metadata, the guest agent unmaps its writable view and remaps the entire data ring as `PAGE_READONLY`. The privileged consumer never writes into untrusted shared memory.
3. Ring capacity scales with workload and session count. Root and high-throughput processes receive 1 MiB rings, and normal child processes receive 256 KiB rings. Child allocations step down to 128 KiB once active hooked sessions exceed 48.

Producer threads reserve 8-byte-aligned slots in the data ring through atomic CAS on a monotonic write offset. When a record would cross the physical buffer end, the producer emits a wrap-padding header and starts at offset zero. Each producer writes the full header and body first, then release-stores a commit position equal to the monotonic offset plus one. The consumer reads the slot at its current cursor with acquire semantics and accepts the frame only when the commit position equals `cursor + 1`. Because monotonic offsets keep advancing across wraps, stale bytes from earlier laps never validate even though the consumer never zeroes the ring.

Three-tier priority watermarks protect forensic alerts during high-volume event floods. Bulk API events yield when free ring space drops to 48 KiB (16 KiB on 64 KiB minimum rings). Inline memory payloads up to 32 KiB yield when free space drops to 16 KiB. Critical security signals retain exclusive access to the final 16 KiB emergency lane.

Tools that list open handles copy every handle of every process, without access rights, only to read its name. A disk utility can make thousands of such copies per second. The hook folds identical copies of this kind into one record with a repeat count. It publishes the first copy at once, so no process that was touched stays hidden. A copy that requests access rights is never folded. Held counts are published after one second, after 1,024 calls, or when the process exits.

Win32 `WaitForMultipleObjects` caps each thread at 64 handles. The ring consumer bypasses that limit by registering Windows thread-pool waits on each session's data-ready event and process-exit handle. One background consumer thread multiplexes up to 128 concurrent hooked processes. The consumer sweeps every 15 ms during normal load and switches to a 2 ms fast-drain cadence under backlog. Before decoding any frame, it copies bounded bytes into private memory to defeat shared-memory TOCTOU mutations. Any framing violation, out-of-range length, or ABI hash mismatch isolates that session. The consumer also monitors fatal exit codes across hooked sessions: access violations (`0xC0000005`), stack buffer overruns (`0xC0000409`), and heap corruption (`0xC0000374`). Three fatal crashes within 10 seconds trip a global circuit breaker that activates the kill switch and blocks new injections.

Beyond event decoding, the ring consumer streams inline memory payloads up to 32 KiB directly to the host over `SVA1` HvSocket. Inline streaming writes zero guest-disk files by default and caps volume at 16 payloads or 4 MiB per sandbox. Once hooks finish initializing, the consumer also enforces post-init reverse monitoring. It flags probes targeting each sandbox's randomized hook staging directory or DLL names, and invasive `OpenProcess` or `TerminateProcess` calls targeting protected guest infrastructure PIDs.

## 4. Hardened x64 syscall instrumentation callback and Go runtime hooking

### 4.1 Hardened x64 syscall instrumentation callback

Inline hooks on `ntdll.dll` cannot see system calls that skip the patched prologue. Evasive payloads execute raw `syscall` (`0F 05`) instructions from their own memory. Others jump into unhooked `ntdll.dll` or `win32u.dll` `syscall; ret` gadgets while forging synthetic return addresses on the stack. Windows provides a kernel-managed `ProcessInstrumentationCallback`[^syscall] setting that routes every kernel return through a registered user-mode stub. On entry, the kernel places the intended return address in `R10` and the return status in `RAX`.

Implementing an instrumentation callback safely on Windows 11 is fragile for three reasons. First, when a thread exhausts its stack and triggers `STATUS_STACK_OVERFLOW`, the kernel routes execution to `KiUserExceptionDispatcher` through the callback. A naive stub that pushes a large register frame touches unmapped guard pages and turns a recoverable overflow into a double-fault crash. Second, callbacks that restore registers through `RtlRestoreContext` or `NtContinue` break Intel CET Shadow Stacks. Third, storing a reentrancy flag at an undocumented offset in the Thread Environment Block (TEB)[^teb] risks corruption across Windows updates.

Sandvisor implements a hardened pure-MASM and C17 instrumentation callback on x64 processes. On x86 WoW64, where the Windows kernel rejects callback registration, the module compiles as a passive no-op. At entry, the assembly stub pushes only 8 bytes (`RFLAGS`) and compares `R10` against `KiUserExceptionDispatcher`. On a match, it pops `RFLAGS` and exits via `jmp r10` without touching extra stack pages. On other returns, the stub saves and restores every volatile general-purpose register, `RFLAGS`, `MXCSR`, and `XMM0` through `XMM5` bit-for-bit. It avoids `RtlCaptureContext` and `RtlRestoreContext`, exiting through `jmp r10` to keep the Intel CET Shadow Stack balanced. Build-time gates confirm the entry stub sits in the PE `.gfids` table so CFG-hardened processes accept registration. Slow-path reentrancy avoids undocumented TEB writes. It uses a lock-free 64-slot active-TID table keyed by the thread identifier stored in the Thread Environment Block. Each slot releases inside a C17 SEH `__finally` block so abnormal unwinds never leak slots.

The fast path finishes in 20 to 30 CPU cycles and drives a three-layer detection pipeline:

1. When `R10` falls outside `ntdll.dll` and `win32u.dll`, the slow path inspects the two bytes before `R10` under SEH. It confirms a genuine `syscall` (`0F 05`) or `int 2eh` (`CD 2E`) opcode before alerting. Requiring those opcodes rules out benign `NtContinue`, SEH, CLR, and V8 transitions before emitting a direct-syscall alert.
2. When `R10` lands inside `ntdll.dll`, a 256-byte bitmap tests in constant time whether that stub carries an active hook. The bitmap holds 2,048 bits at 16-byte stride across a 32 KiB stub window. Because the build gate bans CFG indirect tail-calls inside `ntdll.dll` hook wrappers, legitimate hooked calls return into `Sandvisor.Hook`. Internal `ntdll.dll` callers are exempted because `ntdll.dll` routines invoke `Zw*` stubs legitimately. Any external caller entering a hooked stub from outside `Sandvisor.Hook` emits an indirect-syscall bypass alert.
3. When `R10` lands on an unhooked `ntdll.dll` stub or inside `win32u.dll`, the fast path checks for a return gadget. It matches `syscall; ret` (`0F 05 C3`) or `int 2eh; ret` (`CD 2E C3`). It then checks the caller's return address at the top of the user stack against a 16-entry tear-proof L1 core OS DLL cache. That cache pins 4 slots for self, `ntdll.dll`, `kernelbase.dll`, and `kernel32.dll`, plus 12 dynamic slots updated with ordered barriers. Cache misses enter the slow path to inspect memory backing. Unbacked callers emit an indirect-syscall bypass alert. Mapped image callers are decoded backward to verify a preceding x64 `CALL` instruction (`E8` relative or `FF /2` indirect). Return addresses inside `kernelbase.dll` are exempted from spoofing checks, while other mapped callers lacking a preceding `CALL` emit a call-stack spoofing alert.

An active watchdog detects attempts to clear or replace the process callback. It periodically arms a probe TID and invokes `NtGetCurrentProcessorNumber`, which executes a real kernel `0F 05` transition. User-mode clock readers such as `NtQuerySystemTime` read shared memory without entering the kernel and never exercise the callback. If the callback fails to set the probe hit flag, Sandvisor emits a critical callback-tampering alert.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart TD
    S1["1. Kernel returns to x64 IC stub (R10 = return address)"]
    S2{"2. 8-byte guard: R10 == KiUserExceptionDispatcher?"}
    FastExit["Restore RFLAGS and jmp r10 (CET safe)"]
    S3{"3. Where does R10 land?"}
    S4["4. Outside system stubs: verify preceding 0F 05 or CD 2E opcode"]
    SigDirect["Emit direct-syscall alert"]
    S5{"5. Inside ntdll.dll 256-byte hooked-stub bitmap?"}
    S5Check{"Caller inside Sandvisor.Hook or ntdll.dll?"}
    SigIndirect["Emit indirect-syscall bypass alert"]
    S6{"6. Unhooked 0F 05 C3 gadget: caller in 16-entry L1 core DLL cache?"}
    SlowCheck{"Slow-path memory backing and x64 CALL opcode check"}
    SigSpoof["Emit call-stack spoofing alert"]
    NormalExit["Restore registers and jmp r10"]

    S1 --> S2
    S2 -->|Yes| FastExit
    S2 -->|No| S3
    S3 -->|Outside both| S4
    S4 -->|Verified| SigDirect
    S4 -->|Benign transition| NormalExit
    S3 -->|Inside ntdll.dll| S5
    S3 -->|Inside win32u.dll| S6
    S5 -->|Yes| S5Check
    S5Check -->|Yes| NormalExit
    S5Check -->|No| SigIndirect
    S5 -->|No| S6
    S6 -->|Cache hit| NormalExit
    S6 -->|Cache miss| SlowCheck
    SlowCheck -->|Unbacked caller| SigIndirect
    SlowCheck -->|Forged return outside kernelbase.dll| SigSpoof
    SlowCheck -->|Valid CALL or exempted OS caller| NormalExit
```

Figure 2 traces the x64 syscall instrumentation fast path and three-layer anomaly detection tree:

1. Every kernel-to-user syscall return redirects execution to the `.gfids`-verified assembly entry stub. On entry, `R10` holds the intended return address and `RAX` holds the return status.
2. After pushing only 8 bytes for `RFLAGS`, the stub checks whether `R10` equals `KiUserExceptionDispatcher`. On a match, it exits via `jmp r10` so `STATUS_STACK_OVERFLOW` dispatch never faults on exhausted stack pages.
3. For ordinary returns, the fast path checks the watchdog probe and global enable flag. It then routes `R10` across three branches: inside `ntdll.dll`, inside `win32u.dll`, or outside both system libraries.
4. Outside `ntdll.dll` and `win32u.dll`, the slow path verifies under SEH that the preceding two bytes encode `0F 05` or `CD 2E`. Benign `NtContinue` and managed transitions return without alerting, while confirmed `syscall` or `int 2eh` instructions emit a direct-syscall alert.
5. When `R10` lands inside `ntdll.dll`, the stub tests the 256-byte hooked-stub bitmap. On a hit, it checks whether the caller's return address at the top of the user stack lies inside `Sandvisor.Hook`. Internal `ntdll.dll` callers invoking `Zw*` stubs are exempted, while external callers emit an indirect-syscall bypass alert.
6. Calls landing in `win32u.dll` or an unhooked `ntdll.dll` `syscall; ret` gadget skip the hooked-stub bitmap. Legitimate calls clear the 16-entry L1 core OS DLL cache at register speed. Cache misses enter the slow path. Unbacked shellcode triggers an indirect-syscall bypass alert. Mapped callers outside `kernelbase.dll` lacking a preceding x64 `CALL` trigger a call-stack spoofing alert.

### 4.2 Go runtime discovery and scratch-stack pivoting

Go 1.18 and later binaries break conventional Windows hooking for four structural reasons. First, Go uses a register-based calling convention (`ABIInternal`) whose argument registers differ from Win64. It reserves `R14` for the goroutine pointer and keeps `XMM15` fixed at zero. Second, goroutines start on 2 KiB growable stacks without Windows `.pdata` unwind tables. Executing C17 hook code plus a Windows 11 XSTATE[^xstate] exception frame (roughly 3.7 KiB) overflows a goroutine stack at once. Third, Go function prologues run a split-stack check that calls `runtime.morestack` when headroom is low. After growth, execution re-enters offset `+0`, causing naive entry hooks to fire twice. Fourth, Go links its TLS, HTTP, process-spawning, and syscall packages statically with zero PE exports.

Sandvisor solves all four problems on x64 targets through a four-stage Go instrumentation design:

1. At startup, the engine scans the main image's `.gopclnt`, `.rdata`, and `.text` sections for Program Counter Line Table (`.gopclntab`)[^gopclntab] headers. It supports Go 1.18 to 1.19 (`0xFFFFFFF0`) and Go 1.20 to 1.25+ (`0xFFFFFFF1`). It validates function counts, section bounds, and Register ABI layout. It then locates six core runtime targets: `crypto/tls` Read and Write, `net/http` RoundTrip, `os/exec` Start, `net` Dial, and `syscall.SyscallN`.
2. For each target, Zydis scans past the split-stack guard check and its conditional branch to `runtime.morestack`. The engine installs the trampoline after that check. Each Go call records once even when the runtime grows and moves the goroutine stack.
3. Each Go hook enters a pure-MASM bridge that pushes only 56 bytes onto the goroutine stack. It then uses wait-free atomic bit-test-and-set (`LOCK BTS`) across a 16-bit mask to claim one of 16 static 8 KiB `.bss` scratch stacks. Those stacks consume 128 KiB of virtual memory and zero bytes on disk. If all 16 are busy, the bridge fails open and tail-jumps to the original trampoline without altering Go state. Once a stack is acquired, the bridge snapshots all 15 Go general-purpose registers (including `R14`), `RFLAGS`, and `XMM0` through `XMM5`, `XMM14`, and `XMM15`.
4. Before invoking the C17 observer, the bridge updates the TEB's `NT_TIB` stack bounds to match the 8 KiB scratch stack. It calls a scratch-stack helper carrying a registered Win64 unwind handler so inner SEH reads of Go strings and slices pass stack-bounds checks. If an exception unwinds out of the observer, that unwind handler restores original `NT_TIB` bounds and frees the scratch stack bit atomically. On normal return, the bridge restores every Go register and `NT_TIB` bound bit-for-bit and releases the scratch stack. It exits with an indirect tail jump to the original trampoline while keeping the Intel CET Shadow Stack balanced.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    G1["1. Post-split-stack trampoline entry"]
    G2["2. Touch 56 B on goroutine stack and claim 8 KiB .bss stack"]
    G3["3. Save Go ABI registers and swap NT_TIB bounds"]
    G4["4. Run SEH-safe C17 TLV telemetry on scratch stack"]
    G5["5. Restore NT_TIB and registers, CET-safe tail jump"]
    Orig["Original Go function body"]

    G1 --> G2
    G2 -->|Slot acquired| G3
    G2 -->|All 16 busy, fail open| Orig
    G3 --> G4
    G4 --> G5
    G5 --> Orig
```

Figure 3 illustrates the five-step Go scratch-stack pivot sequence:

1. Execution enters the hook stub after Go's `runtime.morestack` prologue check. Goroutine stack expansion never double-fires telemetry.
2. The MASM bridge touches only 56 bytes on the 2 KiB goroutine stack. It then attempts a wait-free atomic claim on one of 16 static 8 KiB `.bss` scratch stacks. If all 16 slots are busy, execution fails open to the original Go function.
3. After claiming a scratch stack, the bridge saves all 15 Go general-purpose registers (preserving `R14`), `RFLAGS`, and vector registers (preserving `XMM15`). It then pivots `RSP` onto the scratch stack and updates the TEB's `NT_TIB` stack bounds inside an unwind-guarded frame.
4. The C17 observer runs on the 8 KiB scratch stack with SEH-guarded memory reads. It captures Go strings, HTTP URLs, TLS plaintext, or command arguments and publishes Compact TLV v2 telemetry to the ring.
5. Before exiting, the bridge restores all Go registers bit-for-bit, returns `RSP` to the goroutine stack, and restores original `NT_TIB` bounds. It releases the scratch-stack slot atomically and tail-jumps to the relocated trampoline with the Intel CET Shadow Stack balanced.

## 5. Dynamic hooking, early-bird injection, memory snapshots, and host-side PE unmapping

### 5.1 Two-pass module enumeration, dynamic notification, and non-exported hooks

At initialization, `Sandvisor.Hook` walks the Process Environment Block (PEB)[^peb] loaded-module list in two passes. Pass 1 hooks 8 core system and cryptographic libraries: `ntdll.dll`, `kernelbase.dll`, `sechost.dll`, `combase.dll`, `bcrypt.dll`, `ncrypt.dll`, `cryptsp.dll`, and `sspicli.dll`. Pass 2 hooks the remaining 32 tracked modules, including forwarding wrappers (`kernel32.dll`, `advapi32.dll`, and `ole32.dll`) and higher-level subsystem libraries. That ordering avoids duplicate telemetry and preserves caller resolution. Hooks on `NtProtectVirtualMemory` install last in the startup batch so initial page-protection transitions complete before monitoring activates.

Applications often load cryptographic, scripting, and networking libraries lazily after startup, or bundle renamed copies of OpenSSL and Mozilla NSS. After initial enumeration, `Sandvisor.Hook` registers a loader callback through `LdrRegisterDllNotification`. Each newly loaded DLL undergoes three-tier identification: filename lookup, PE export directory internal name inspection, and export-signature probing. Signature probing recognizes renamed OpenSSL, BoringSSL, and NSS binaries. When a DLL unloads, the callback invalidates caller-trust and syscall-IC caches for that base address and recycles its trampoline slots. An anti-thrash table caps dynamic re-hooking at 32 reload cycles per module basename so load-unload loops cannot exhaust lazy slabs.

Several runtime targets expose no static PE exports. Once their hosting libraries load, `Sandvisor.Hook` installs dynamic inline hooks on resolved implementation addresses. Targets include `.NET` `ICorJitCompiler::compileMethod`, `MsQuic` `StreamSend` callbacks, and verified in-process COM, WMI, VSS, and ActiveScript methods. On x86, a dedicated MASM stub bridges `__thiscall` and `__stdcall` calling conventions for the `.NET` JIT hook. Before placing any dynamic COM hook, the engine verifies the target resides inside an allowed in-process implementation DLL. It refuses to patch read-only `.rdata` vtables or stubless RPC[^rpc] proxy DLLs (`oleaut32.dll`, `combase.dll`, `ole32.dll`, `rpcrt4.dll`, and `TaskSchdPS.dll`).

### 5.2 Early-bird suspended injection, WoW64 support, and randomized binary staging

Injecting hooks before untrusted code executes its first instruction prevents startup evasion and preserves process lineage. Root sandbox launches and child processes created through hooked `NtCreateUserProcess` calls start suspended. Before allocating remote memory, the guest agent inspects target exploit mitigations. It fails open on processes protected by Arbitrary Code Guard (ACG), Code Integrity Guard (CIG)[^acg], Protected Process Light (PPL), or `AppContainer`[^ppl] isolation.

For eligible processes, the agent allocates a remote W^X page and writes a position-independent 3-argument APC bootstrap stub. It transitions that page one-way from read-write to execute-read and registers its entry point as a CFG call target. When the x64 guest agent injects an x86 WoW64 target, it resolves `LdrLoadDll` and `LdrGetProcedureAddress` by parsing `SysWOW64\ntdll.dll` exports. The agent duplicates least-privilege, non-inheritable handles for the control section, data section, and events into the target process. It writes a cross-bitness bootstrap block containing no plaintext export name, passes the remote stub base address, and resolves the hook entry strictly by ordinal `@1`. Before returning from ordinal `@1`, the hook library zeroes and frees the bootstrap block. After returning, it releases the remote stub page once on the initializing thread's next hook entry. The agent queues this early-bird APC without calling `ResumeThread` prematurely.

Grandchild injection coordinates through a seqlock-protected handoff slot in the data ring header. When a hooked parent calls `NtCreateUserProcess`, the hook forces child creation suspended and writes child identifiers and handles into the handoff slot. It then waits up to 1,500 ms while the guest agent validates parent-child PID ownership and queues the early-bird APC. If the wait times out or the kill switch activates, the hook fails open. When the parent originally requested a suspended child, the hook preserves that suspended state so subsequent Process Hollowing steps remain observable.

Hook binary distribution runs only when the guest agent is up to date across startup, live toggles, and reconnect resyncs. In CI releases, `Sandvisor.Hook.x64.dll` and `Sandvisor.Hook.x86.dll` carry neutral-metadata Authenticode[^authenticode] signatures to satisfy Microsoft Store policy. Before streaming bytes into the guest, the host service verifies each signature and strips the `WIN_CERTIFICATE` table in memory. It then patches the PE export directory's internal DLL name in place to each sandbox's randomized neutral filename and recomputes the 16-bit folded PE checksum. Zero unsigned temporary files touch host disk, and zero publisher certificate metadata enters the sandbox.

Each sandbox receives a randomized staging directory under `C:\ProgramData\Microsoft\Windows` with deterministic neutral DLL filenames of at most 19 characters. Those filenames fit in place over the 23-byte build-time placeholder (`msdisp_runtime_core.dll`). Persistent sandboxes record their staging directory in `state.json`, while ephemeral sandboxes generate a fresh directory on every launch. The `state.json` schema remains at version 5, and base-image and template guest-environment compatibility versions remain at version 2. Inside the guest, the stager verifies SHA-256 digests and rejects NTFS reparse points[^reparsepoint] along every ancestor directory and target file path. It writes updates through neutral temporary and locked-sibling filenames and runs one-shot cleanup of the legacy `SysCacheHook` directory. Read-execute-only Access Control Lists (ACLs)[^acl] for non-SYSTEM accounts let low-privilege processes load the hook DLLs without modifying them.

### 5.3 Out-of-process memory snapshots and host-side PE unmapping

Copying multi-megabyte hollowed images or `.NET` assemblies inside a hooked process would saturate shared-memory rings and disrupt target threads. Payloads up to 32 KiB ride inline inside the data ring and stream directly to the host over `SVA1` HvSocket with zero guest-disk writes. Inline streaming caps at 16 payloads or 4 MiB per sandbox. Larger captures up to 16 MiB enqueue onto an 8-slot lock-free snapshot ring in the data ring header. A dedicated out-of-process memory snapshot worker inside the guest agent services that ring. For time-critical transitions such as `NtResumeThread` on a hollowed target, producers may request a synchronous wait up to 150 ms. The wait fails open on timeout or kill switch. That brief window lets the worker capture injected memory before the resumed thread runs its first instruction.

When draining a snapshot slot, the worker resolves remote thread handles to target PIDs. It compares live PE headers and entry-point bytes against the on-disk backing file. Missing or deleted backing files identify Process Ghosting. Corrupted or altered on-disk headers identify Process Herpaderping. Live headers or entry points that diverge from disk identify Process Hollowing. The worker reads up to 16 MiB out-of-process under anti-DoS budgets backed by a 512-entry SHA-256 deduplication cache. Budgets cap captures at 8 dumps and 32 MiB per process, or 64 dumps and 128 MiB per sandbox. Captured payloads stream to the host in 256 KiB chunks over the mutually authenticated `SVA1` HvSocket telemetry channel.

Static reverse-engineering tools cannot load raw virtual memory dumps. Windows expands PE sections to page-aligned virtual addresses in RAM while on-disk headers still point to compact raw file offsets. Evasive loaders also frequently wipe the initial `MZ` magic bytes or the NT header offset. The host PE unmapper verifies the reassembled payload's SHA-256 digest first. It then scans up to 4 KiB for valid `PE\0\0` signatures to recover wiped DOS and NT header pointers. When section bytes prove the buffer already matches raw file alignment, such as in-memory `.NET` `Assembly.Load(byte[])` payloads, the unmapper leaves it unchanged. Otherwise, it re-aligns each section's raw file offset and size alongside the image headers to match the virtual layout without section overlap. The resulting standard PE binary opens in disassemblers and appears as a host-verified memory-capture Artifact in the Behavior Inspector. Table 1 summarizes the verified engineering bounds and safety limits of the tracing engine.

Table 1: Verified engineering bounds and safety limits of the deep API tracing engine

| Subsystem | Verified bound or limit | Safety purpose |
| :--- | :--- | :--- |
| Release hook DLL build gates | 780 KiB (x64) / 640 KiB (x86); `< 4 KiB` stack frame (zero `__chkstk`); 1 `[NONAME]` `@1` export in `.gfids`; forensic string scan | Keeps footprint compact, eliminates named exports and detector strings, and avoids stack overflows |
| Declarative hook ABI catalog | 15 categories, 273 APIs (271 static exports across 40 DLLs), 38 signals, 27 enums/bitmasks | Enforces C17 and Native AOT C# parity via 64-bit FNV-1a ABI hash |
| W^X trampoline slabs and CFG batching | 16 KiB initial, 4 KiB lazy (max 64 lazy slabs / 256 KiB); x64 near radius `±2,016 MiB`; 64 CFG targets/call | Supports 5-byte relative jumps without writable-executable pages |
| Runtime safety and trust tables | 512 TID reentrancy slots; 32 rate slots (~0.84 s, 64 events/window); 32-entry caller cache (~15 ns); 8-frame walk | Stops deadlocks, rate floods, and slow syscall attribution overhead |
| Compact TLV v2 wire format | 1,024 B max payload across 14 wire types (`< 1.1 KiB` stack builder) | Moves string and bitmask formatting out of untrusted guest processes |
| Asymmetric MPSC ring and watermarks | ABI v2 opaque magics; closed section handles; 1 MiB root, 256 KiB child, 128 KiB (>48 sessions); 48 / 16 / 16 KiB lanes | Protects consumer memory, leaves zero section handles, and reserves emergency alert space |
| Consumer scaling and circuit breaker | 128 concurrent sessions; 15 ms normal / 2 ms fast drain; 3 fatal crashes in 10 s | Bypasses 64-handle wait cap and halts tracing automatically on instability |
| x64 syscall instrumentation callback | 20 to 30 cycle fast path; 256 B hooked-stub bitmap; 16-entry L1 core cache; 64 active TID slots | Detects direct syscalls, indirect bypasses, and spoofed stacks |
| Go runtime scratch-stack pivot | 6 target functions; 56 B goroutine stack touch; 16 static 8 KiB `.bss` scratch stacks | Prevents 2 KiB goroutine stack overflow while preserving `R14` and `XMM15` |
| Dynamic reload and injection timeouts | 32 reload cycles per module basename; 1,500 ms child APC timeout; 150 ms max pre-resume snapshot wait | Stops trampoline thrashing and guarantees fail-open process execution |
| Memory captures (inline and out-of-process) | Inline `<= 32 KiB` zero-disk stream (16 payloads / 4 MiB per sandbox); out-of-process 16 MiB max (8 / 32 MiB per PID; 64 / 128 MiB per sandbox); 256 KiB chunks | Bounds memory and bandwidth with zero guest-disk inline capture while retaining hollowed payloads |

Previous: [Chapter 5: Zero-trust behavior telemetry and host-side forensics](05-zero-trust-telemetry-and-forensics.md) | Index: [Architecture Index](README.md) | Next: [Chapter 7: Scriptable CLI, headless execution, and multi-sandbox GUI automation](07-cli-automation-and-gui-control.md)

## Terminology notes

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows kernel tracing framework used inside the sandbox to capture process, file, registry, and network events without relying on user-mode hooks.

[^tls]: TLS (Transport Layer Security) is the standard cryptographic protocol encrypting HTTPS and application network streams in transit.

[^quic]: QUIC is a UDP-based encrypted transport protocol underlying HTTP/3; Microsoft implements it on Windows through `msquic.dll`.

[^schannel]: Schannel (Secure Channel) is the built-in Windows TLS security provider accessed by applications through the Security Support Provider Interface (SSPI).

[^cng]: CNG (Cryptography API: Next Generation) and legacy CryptoAPI (CAPI) are Microsoft's user-mode cryptographic libraries (`bcrypt.dll`, `ncrypt.dll`, and `crypt32.dll`) handling encryption, hashing, and certificate operations.

[^dpapi]: DPAPI (Data Protection API) is the Windows local encryption service used by desktop software to protect stored credentials and application secrets.

[^nss]: NSS (Network Security Services) and NSPR (Netscape Portable Runtime) are cross-platform TLS and runtime libraries used by Mozilla Firefox and related desktop clients.

[^amsi]: AMSI (Antimalware Scan Interface) is a Windows interface that lets script hosts such as PowerShell, WSH, and `.NET` submit in-memory scripts and buffers for security inspection before execution.

[^jit]: JIT (Just-in-Time) compilation translates managed `.NET` intermediate language bytecode into native machine instructions before execution.

[^pe]: PE (Portable Executable) is the standard Windows binary file format for `.exe` and `.dll` images, defining DOS/NT headers, section tables, import/export directories, and optional Authenticode signatures.

[^com]: COM (Component Object Model) is Microsoft's binary interface standard used across Windows subsystems including Windows Management Instrumentation (WMI) for system management and Volume Shadow Copy Service (VSS) for disk backup snapshots.

[^restartmanager]: Windows Restart Manager is a system API (`rstrtmgr.dll`) that identifies processes holding locks on files; ransomware frequently abuses it to locate and terminate applications locking target documents.

[^abe]: Chromium App-Bound Encryption protects browser cookies and credentials by binding decryption to an elevated COM `IElevator` service tied to the browser executable's identity.

[^crt]: CRT (C Runtime Library) is the standard C runtime providing heap allocators, startup code, and library helpers; omitting it lets `Sandvisor.Hook` depend only on `ntdll.dll`.

[^masm]: MASM (Microsoft Macro Assembler) is Microsoft's x86/x64 assembler used in `Sandvisor.Hook` for low-level syscall callbacks, stack pivots, and calling-convention bridges.

[^wow64]: WoW64 (Windows 32-bit on Windows 64-bit) is the Windows subsystem that runs 32-bit x86 applications on 64-bit Windows 11 using a separate `SysWOW64` library tree.

[^apc]: APC (Asynchronous Procedure Call) is a Windows kernel mechanism that queues a routine to run on a specific thread; early-bird APC injection queues initialization on a newly created suspended thread before its main entry point runs.

[^zydis]: Zydis is an open-source x86/x86-64 instruction decoder library embedded in `Sandvisor.Hook` to calculate instruction boundaries and relocate relative operands accurately.

[^wx]: W^X (Write XOR Execute) is a memory security invariant prohibiting any memory page from being simultaneously writable and executable, reducing code-injection exposure and preserving compatibility with hardened processes.

[^seh]: SEH (Structured Exception Handling) is the Windows mechanism for catching hardware exceptions such as access violations; `EHCONT` (x64 Guard EH Continuation) and `SAFESEH` (x86) restrict exception unwind targets to compiler-verified addresses.

[^tlv]: TLV (Type-Length-Value) is a compact binary serialization format encoding each field with a slot tag, type code, and length-delimited value.

[^toctou]: TOCTOU (Time-of-Check to Time-of-Use) is a race condition in which an untrusted actor mutates shared data between validation and consumption; copying frames into private memory before parsing eliminates it.

[^hvsocket]: HvSocket (Hyper-V Socket) is a direct host-to-guest socket transport over the VMBus hardware channel that requires no guest TCP/IP network stack; `SVA1` is Sandvisor's per-boot HMAC-authenticated stream protocol over HvSocket.

[^sha256]: SHA-256 is a 256-bit cryptographic hash function used to verify hook binary integrity and deduplicate captured memory Artifacts.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a database journaling mode allowing continuous background telemetry writes and concurrent interactive Behavior Inspector reads.

[^mitre]: MITRE ATT&CK is a globally recognized knowledge base of adversary tactics and techniques used by Sandvisor to classify high-confidence security signals.

[^static-tls]: Static TLS (Thread Local Storage) is a PE data directory that asks the Windows loader to allocate per-thread variable slots dynamically; injected DLLs loaded via early-bird APC omit static TLS to avoid loader corruption.

[^cfg]: CFG (Control Flow Guard) is a Windows exploit mitigation that validates indirect call and jump targets against a bitmap of approved addresses (`.gfids` or dynamically registered call targets) before transferring control.

[^cet]: Intel CET (Control-flow Enforcement Technology) Shadow Stack is a hardware security feature that maintains a protected copy of `CALL` return addresses and terminates the process if a `RET` instruction does not match.

[^aslr]: ASLR (Address Space Layout Randomization) randomizes module load addresses, and DEP/NX (Data Execution Prevention) marks data pages non-executable in processor page tables.

[^bss]: `.bss` (Block Started by Symbol) is a PE section holding zero-initialized static variables that consumes zero bytes in the on-disk binary and requires zero runtime heap allocation.

[^ssn]: SSN (System Service Number) is the numeric kernel dispatch index loaded into `EAX` by each `ntdll.dll` stub before executing `syscall`.

[^cas]: CAS (Compare-and-Swap) is an atomic CPU instruction family that replaces memory only if it still holds an expected value. It uses `LOCK CMPXCHG` for 1 to 4 bytes, 64-bit `LOCK CMPXCHG` (x64) or `LOCK CMPXCHG8B` (x86) for 8 bytes, and `LOCK CMPXCHG16B` for 16 bytes. It supports lock-free code patching and ring-slot reservation.

[^seqlock]: Seqlock (Sequence Lock) is a lock-free synchronization primitive using an odd/even generation counter so readers verify consistency without blocking writers or taking locks.

[^abi]: ABI (Application Binary Interface) defines exact binary struct layouts, alignments, and calling conventions across compiled modules; FNV-1a is a deterministic 64-bit hash verifying ABI parity across C17 and C# artifacts.

[^mpsc]: MPSC (Multi-Producer Single-Consumer) is a concurrent queue architecture allowing multiple threads inside a hooked process to write records simultaneously while one dedicated guest-agent thread drains them in order.

[^syscall]: A system call (`syscall` on x64 or `int 2eh` legacy gate) transitions CPU execution from user mode into the Windows kernel; `ProcessInstrumentationCallback` is a per-process kernel setting that routes syscall returns through a registered user-mode inspection stub.

[^teb]: TEB (Thread Environment Block) is a per-thread Windows user-mode structure addressed via the `GS` segment register on x64; its leading `NT_TIB` header stores the current thread's stack bounds checked during exception dispatch.

[^xstate]: XSTATE is the Windows extended processor state format saving vector and AVX registers during exception dispatch and context switches; on Windows 11 it expands SEH frames to roughly 3.7 KiB.

[^gopclntab]: `.gopclntab` (Go Program Counter Line Table) is an internal metadata table embedded in Go executables mapping symbol names, source files, and machine-code addresses even when standard PE exports are absent.

[^peb]: PEB (Process Environment Block) is a per-process Windows user-mode structure containing loader metadata, including the linked list of loaded DLLs and the process image base address.

[^rpc]: RPC (Remote Procedure Call) is the Windows inter-process communication protocol backing COM and system services; stubless RPC proxy DLLs marshal calls across process boundaries and contain no local implementation code.

[^acg]: ACG (Arbitrary Code Guard) blocks processes from allocating or modifying executable dynamic code pages, and CIG (Code Integrity Guard) restricts DLL loading to Microsoft-signed or Store-signed binaries.

[^ppl]: PPL (Protected Process Light) is a Windows kernel protection level blocking non-protected processes from opening privileged handles; `AppContainer` is a low-privilege Windows process sandbox used by modern browsers and UWP apps.

[^authenticode]: Authenticode is Microsoft's PE code-signing format for verifying publisher identity and binary integrity prior to execution.

[^reparsepoint]: An NTFS reparse point is a filesystem metadata tag powering symbolic links, directory junctions, and volume mount points; rejecting reparse points during binary staging prevents path-redirection attacks.

[^acl]: ACL (Access Control List) is a Windows security rule list specifying which accounts may read, execute, or modify a file, directory, or kernel object.
