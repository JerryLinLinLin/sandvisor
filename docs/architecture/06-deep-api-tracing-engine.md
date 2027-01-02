**English** | [简体中文](06-deep-api-tracing-engine.zh-CN.md) | [Architecture Index](README.md)

# Chapter 6: Deep user-mode API tracing engine

## 1. Why kernel tracing alone is not enough

Sandvisor runs untrusted programs in a virtual machine. The Windows system inside it is called the guest, and the PC that runs Sandvisor is called the host. In the guest, Event Tracing for Windows (ETW)[^etw] records new processes, file writes, registry changes, and network connections. These records come from the kernel, the core of Windows. Normal programs run in user mode, which has fewer rights. A malicious program therefore cannot silence the kernel records by changing ordinary Windows functions (APIs). However, the kernel does not see what a program does with the libraries in its own process. Six kinds of behavior cannot be understood from kernel records alone.

First, network data is already encrypted when it reaches the kernel. Transport Layer Security (TLS)[^tls] and QUIC[^quic], the usual protocols for encrypted connections, work in user-mode libraries. To see HTTP, HTTP/3, and other TLS data in readable form, Sandvisor must observe the calls to these libraries. It uses hooks for this purpose. A hook is a small piece of code at the start of a function that sees each call first. The hooks cover Schannel and SSPI[^schannel], CNG and CryptoAPI[^cng], DPAPI[^dpapi], WinHTTP, WinINet, and MsQuic. They also cover OpenSSL, BoringSSL, and Mozilla NSS and NSPR[^nss]. In addition, they record how TLS 1.2 and TLS 1.3 derive their session keys.

Second, scripts and .NET code can run in memory without an executable file on disk. Script programs pass their code to the Antimalware Scan Interface (AMSI)[^amsi] before they run it. Sandvisor reads the code before the scan starts. It therefore keeps a readable copy even if the process later disables AMSI. It reads up to 2 MiB of UTF-16LE text at a time and compares it with 64 stored hash values to avoid duplicates. For .NET, Sandvisor observes the Just-in-Time (JIT)[^jit] compiler at `ICorJitCompiler::compileMethod`. It then searches backward through memory from this code for a program in the Portable Executable (PE)[^pe] format. This finds programs loaded with `Assembly.Load(byte[])` before they run. Other hooks observe the start of the .NET runtime and reveal native programs that load .NET code. The older script languages JScript and VBScript also require hooks in user mode. The same applies to the Component Object Model (COM), Windows Management Instrumentation (WMI), and the Volume Shadow Copy Service (VSS)[^com].

Third, malicious programs can hide code in memory or place it in another process. They combine several calls for memory and threads to do this. A program that unpacks code first writes it to memory and then makes that memory executable. The content must be saved at the moment the permission changes. The same holds for Process Hollowing, Process Ghosting, Process Herpaderping, and Early Cascade. These methods run foreign code in a process that looks harmless. Waiting Thread Hijacking and PoolParty misuse waiting threads and the Windows thread pool. For them, the memory and the parameters of the calls must be recorded before the foreign code runs.

Fourth, some programs avoid the Windows libraries because hooks may be there. A program enters the kernel through a system call, which is normally made by `ntdll.dll` or `win32u.dll`. An attacker can execute the system call instruction directly or jump to a place in these libraries that has no hook. The attacker can also forge the return addresses on the call stack, which show where a call came from. Other programs overwrite the start of ETW, AMSI, or hooked functions. Some remove the hooks by reading a clean copy of `ntdll.dll` from `\KnownDlls\ntdll.dll` or from disk. To detect these methods, Sandvisor observes the return from system calls and regularly checks the start of hooked functions. It also reports when code in memory that does not belong to any file reads `\system32\ntdll.dll` or `\syswow64\ntdll.dll`.

Fifth, programs written in Go do not use the Windows libraries for networking and encryption. A compiled Go program contains its own code for TLS, HTTP, DNS, starting processes, and system calls. It imports none of the high-level network libraries of Windows.

Sixth, ransomware, password theft, and surveillance often begin with special user-mode functions that leave few traces in the kernel. Ransomware may ask the Windows Restart Manager[^restartmanager] which programs lock a file, or delete shadow copies through VSS. Other programs save the memory of a process with `MiniDumpWriteDump` or record the keyboard and the screen. Some call the COM service behind App-Bound Encryption[^abe] in Chromium browsers. Sandvisor also detects programs that check whether they run in a virtual machine. They may read the firmware tables `'RSMB'` and `'ACPI'` directly with `NtQuerySystemInformation` and bypass the usual `GetSystemFirmwareTable`.

To record these six kinds of behavior without slowing down everyday sandboxes, Sandvisor offers an optional tracing library named `Sandvisor.Hook`. It is written in C17, a version of the C language, and in assembly language. It works without the C runtime library (CRT)[^crt]. There is one build for 64-bit programs (x64) and one for 32-bit programs (x86), which run under WoW64[^wow64]. API tracing is off by default, both globally and for each sandbox. It depends on Behavior Monitoring, so turning that feature off also turns off API tracing at once. Changing the global setting requires an administrator lease, a temporary approval that the background service on the host keeps. A switch in shared memory can stop tracing in all programs while they run. The hooks then only forward calls and record nothing.

![Figure 1 Optional API tracing in the guest and PE restoration on the host](../assets/fig6-deep-api-tracing-engine.svg)

Figure 1 shows the path of the data from an untrusted program in the guest to the Behavior Inspector on the host:

1. The tracing library is loaded into each suitable x64 or x86 process. An Asynchronous Procedure Call (APC)[^apc] starts it before the program runs, through its only exported function, `@1` (`NONAME`). The library prevents its own removal, deletes the data used for its start, and protects its memory. It then places the hooks with the help of the Zydis[^zydis] decoder. The memory for its code follows the rule Write XOR Execute (W^X)[^wx]. On x64, the library also sets up the system call check and the separate stacks for Go. Structured Exception Handling (SEH)[^seh] lets a hook continue after an invalid memory address. Each TLS, AMSI, .NET, or COM event becomes a compact record in the Type-Length-Value (TLV)[^tlv] format, version 2.
2. The records reach the guest agent, the Sandvisor service inside the guest, through shared memory. The program can only read the 4 KiB control page, while the agent can write to it. For the data ring, the permissions are reversed. After both parts are mapped, the library closes the two handles that it received for them. A handle is a number with which a process refers to a Windows object.
3. The guest agent runs in the service session (Session 0). One background thread reads the records of up to 128 programs. It copies each record into its own memory before it checks the format. The program therefore cannot change a record between the check and its use (TOCTOU)[^toctou]. The thread also helps to trace new child processes and reports attempts to find the hook files or attack protected processes. Small memory contents go directly to the host over the `SVA1` connection of HvSocket[^hvsocket] and are not written to the guest disk. After three crashes of traced programs within 10 seconds, the agent stops all tracing.
4. A separate worker in the guest agent handles large memory contents and checks for disguised processes. It compares the program in memory with its file on disk to recognize Process Ghosting, Process Herpaderping, and Process Hollowing. It reads up to 16 MiB from outside the process and sends the data over HvSocket in blocks of 256 KiB.
5. The data crosses the boundary of the virtual machine over VMBus, the internal bus of Hyper-V. The host verifies the SHA-256[^sha256] values and joins the blocks. It looks for a valid PE signature to restore a deleted `MZ` header. It then corrects the section table so that analysis tools can open the file.
6. The background service stores API events, security signals, and saved memory contents in the SQLite WAL[^sqlitewal] database of the sandbox. The Behavior Inspector on the desktop shows the API timeline, MITRE ATT&CK[^mitre] alerts, the process tree, and the saved Artifacts in one view.

## 2. Design of the tracing library: safe loading, trampolines, and protection at run time

Loading an ordinary DLL into any Windows process can make that process unstable. The usual C runtime takes locks on the heap, the general memory store of the process. It also sets up static Thread Local Storage (TLS)[^static-tls]. Much of this happens in `DllMain`, the start function of a DLL, while Windows holds the loader lock. This lock allows only one thread at a time to load libraries, so any waiting there can block the process forever. The tracing library also starts very early, when only the lowest Windows library, `ntdll.dll`, is ready. A normal runtime would hang or crash at this point. Functions that need much stack memory are another risk, because the stack of some threads is small. In programs with Control Flow Guard (CFG)[^cfg] or Intel Control-flow Enforcement Technology (CET)[^cet], such an error ends the process.

Sandvisor therefore builds the library without the CRT. Seven automatic checks examine each build:

1. The library may import functions only from `ntdll.dll`. It can therefore load before the other Windows libraries are ready.
2. The file must not contain static TLS data or a section that is both writable and executable.
3. The list of linked functions must not contain `__chkstk`, which compilers add to functions that need a large stack. Every function therefore uses less than 4 KiB of stack.
4. Release files must not contain debug information, paths from a development PC, or names of forensic products and detectors. The check searches for ASCII and UTF-16LE text. Security signals therefore carry short tags or numbers and no descriptions. The size limit is 780 KiB for x64 and 640 KiB for x86.
5. The protection features of Windows must be active. They include Address Space Layout Randomization (ASLR) and Data Execution Prevention (DEP/NX)[^aslr]. On x64, ASLR uses the large 64-bit address range. The file must contain valid CFG tables and support the CET shadow stack. The `/GS` option places random check values on the stack, which are set before the first protected function runs. Tables of permitted exception handlers are also required, `EHCONT` on x64 and `SAFESEH` on x86.
6. Two more checks support the system call monitoring on x64, described in Section 4.1. The first confirms that the entry point of the callback is in the `.gfids` table, the CFG list of valid targets. The second examines every hook for `ntdll.dll`. A compiler can replace the last call of a function with a jump, which would remove the return address of the hook from the stack. The check confirms that no hook contains such a jump. Every hooked system call therefore leaves a return address in `Sandvisor.Hook` that the callback can verify.
7. The library may export exactly one function, which has the number `@1` and no name (`[NONAME]`). This function must also be in the `.gfids` table. The internal name of the DLL must be `msdisp_runtime_core.dll` and never `Sandvisor.Hook`. This check covers x64 and x86.

At load time, `DllMain` does only what is safe while Windows holds the loader lock. It first inspects its own image and refuses to load if a code signature is present, because a signature inside the guest would reveal the publisher. It then turns off notifications about starting and ending threads, records its own memory address, and returns. It does not map memory or change instructions. The rest of the setup runs in the function `@1`. The startup code calls it after `LdrLoadDll` has finished and released the loader lock. The library never allocates memory from the heap. Its tables, caches, and extra stacks are in memory areas that belong to the library and take up no space in the file.

During the setup, four measures protect the library against removal and discovery:

1. The library asks Windows through `LdrAddRefDll` to keep it loaded permanently. Repeated calls to `FreeLibrary` or `LdrUnloadDll` cannot remove it while its hooks are active.
2. As soon as the shared memory is mapped, the library closes both handles to it. The handle list of the process then shows no trace of this memory.
3. When the shared memory is ready, the library overwrites its start parameters with zeros. It frees that memory only after all hooks are in place. Otherwise, code for 32-bit hooks could reuse the address too early. The memory page that holds the startup code is freed last. The thread that ran the initialization frees it the next time that thread enters a hook.
4. The library blocks attempts of the program to change this memory. It recognizes the usual pseudo handle `-1` as well as real handles with limited rights. A hook on `NtProtectVirtualMemory` protects the permissions of the shared memory, the library, and its trampolines, which are explained below. Hooks on `NtUnmapViewOfSection` and `NtUnmapViewOfSectionEx` prevent the removal of the library and the shared memory. A blocked attempt returns `STATUS_ACCESS_DENIED` and raises a critical alert.

To place a hook, the library replaces the first instructions of a function with a jump to its own code. It first copies the replaced instructions to a separate piece of executable memory, called a trampoline. Through the trampoline, the hook can still call the original function. Under the W^X rule, memory must not be writable and executable at the same time. A trampoline therefore loses its write permission before it is used.

Instructions have different lengths and must not be cut in the middle. The library contains the unmodified Zydis decoder, which reads the start of each function in two steps. The first step finds the length and type of each instruction. The second step examines only instructions with relative addresses in detail. Such an address depends on the position of the instruction, so it must be recalculated for the trampoline. This applies to jumps, calls, conditional branches, and relative data access on x64. The library rejects a function if its start consists of `INT3` filler bytes, or if it ends or jumps away too early. It also rejects a function with a loop that leads back into the replaced part. If the replaced part contains a call on x64, the library registers additional data with Windows. Exceptions can then pass through the trampoline correctly.

Trampolines are stored in larger blocks of memory. Blocks created at the start have 16 KiB. Blocks for DLLs that are loaded later have 4 KiB, and their number is limited to 64 (256 KiB per process). On x64, a block lies at most 2,016 MiB before or after the target function. A 5-byte jump can cover this distance, so 14 bytes do not have to be replaced. Each block changes once from writable to executable. It never becomes writable again and is not freed while the process runs. Before any function is changed, the entry points of the trampolines are registered as valid CFG targets. They are aligned to 16 bytes, and one call to the kernel registers up to 64 of them.

The library must also change code without disturbing running threads or neighboring functions. A system call function in `ntdll.dll` first loads the number of the system call. The library keeps this part and places its jump after it. It never uses a 14-byte jump there, because that would damage the next function. Some other functions have 5 unused bytes in front of them on the same memory page, which are reserved for such changes. The library uses this space when it is available. It can also cooperate with another tool that has already placed a jump there. Every change uses an atomic Compare-and-Swap (CAS)[^cas] instruction, so another thread never sees a half-written jump. A 5-byte jump is written as part of 8 bytes, and changes in the reserved space use 1 to 4 bytes. A 14-byte jump on x64 is written as part of 16 bytes and needs an address aligned to 16 bytes. Changes are grouped by 4 KiB memory page, so each page is unlocked and refreshed only once. On x64, the jump to the hook avoids the instructions `push` and `ret`, which would disturb the CET shadow stack. On x86, a 5-byte jump reaches the whole 4 GiB address space directly.

Four safeguards protect the traced program while the hooks run:

1. Every read from the memory of the program is protected by SEH, so an invalid address does not crash the program. For the Windows string type `UNICODE_STRING`, the length and the address are copied together before the text is read. The program cannot change the length in between.
2. A hook must not trigger itself. A table with 512 entries records which threads (Thread ID, TID) are currently in a hook. It replaces static TLS and works without locks. If all entries are in use, the hook calls the original function and records nothing.
3. Some functions are called very often. For these, 32 counters limit the number of events in a time window of about 0.84 seconds. The default is 64 events per window, and the library counts the events that it leaves out. All counters together need 512 bytes.
4. A table with 32 memory ranges shows who called a function. A lookup takes about 15 nanoseconds and needs no system call. The table separates system and user interface libraries from the files of the application. The third group is executable memory that does not belong to any file. It is never stored in the table, so new malicious code is recognized at its first call. Some Windows libraries only pass calls on, such as `kernelbase.dll`, `kernel32.dll`, and the compatibility DLLs (AppCompat). For these, the library follows the call stack for at most 8 steps to find the real caller. It does not do this for direct calls from `ntdll.dll`, because it could then wait forever for a lock of the Windows loader.

## 3. One shared definition, compact records, and the shared-memory ring

Sandvisor observes hundreds of Windows functions. The tracing library in C, the guest agent in C#, and the tests must all agree on every one of them. Keeping them in step by hand would lead to errors. Each hook is therefore described once in a JSON file, and a tool generates the matching code when Sandvisor is built. The files define 15 categories, 289 functions, 38 security signals, and 30 tables of named values and flags. The 289 definitions cover 285 exported functions in 43 DLLs. They also cover functions of the Go runtime and functions that a DLL does not export. The generated code contains a 64-bit check value (FNV-1a) of the Application Binary Interface (ABI)[^abi]. Every build in continuous integration confirms that the generated files match the definitions. The guest agent compares the check value when it connects to a traced program.

A hook must be fast and use less than 4 KiB of stack. It therefore does not turn values into readable text, and the guest agent does this later. The hook writes the parameters in the compact TLV format into a buffer of less than 1.1 KiB on the stack. The format has 14 types of values. They include integers, pointers, Windows error codes, network addresses, and GUIDs. Handles with process numbers, TLS keys, and short extracts of data are also included. Windows usually stores text with two bytes per character (UTF-16LE). If a text contains only ASCII characters, the hook stores one byte per character. A record holds at most 1,024 bytes of data. A flag shows when some of the data did not fit.

The traced program is not trusted, so it must not be able to disturb the guest agent. The memory protection of the processor enforces this separation. Sandvisor uses a lock-free ring for multiple producers and a single consumer (MPSC)[^mpsc]. Many threads of the program write records, and one thread of the agent reads them. The shared memory has no name, and its format markers contain no readable text. The library closes its handles as soon as both parts are mapped. The two parts have opposite permissions:

1. The control page has 4 KiB. It holds the read position of the agent, the switch that stops tracing, the selected categories, the rate limits, and the confirmations for memory snapshots. The agent can write to this page, and the program can only read it (`PAGE_READONLY`). Even a program under the control of an attacker cannot change the read position, raise the snapshot limits, or reset the switch.
2. The data ring begins with a 4 KiB header. The fields in the header are kept apart so that processor cores do not slow each other down. The space for records follows, and its size is a power of two. The program can write to the data ring. The agent fills in the header once and then maps the whole ring as `PAGE_READONLY`. From then on, it never writes to this untrusted memory.
3. The size of the ring depends on the program and on the number of traced processes. The first process of a sandbox and processes with many events receive 1 MiB. Other child processes receive 256 KiB, or 128 KiB when more than 48 processes are traced.

Several threads can write at the same time. Each thread first reserves space with an atomic operation on a counter that only increases. The space is always a multiple of 8 bytes. If a record does not fit before the end of the ring, the thread fills the rest with an empty entry and continues at the beginning. The thread writes the complete record first and marks it as finished afterwards. The mark is the counter value of the record plus one. The agent accepts a record only if the mark matches the position that it expects next. The counter never starts again, so old data from an earlier round is never accepted. The agent therefore does not need to clear the ring.

A burst of events can fill the ring. Watermarks, which are fixed limits for the remaining free space, keep room for important records. Ordinary API events are dropped when only 48 KiB are free, or 16 KiB in the smallest ring of 64 KiB. Memory contents of up to 32 KiB are dropped when only 16 KiB are free. The last 16 KiB are reserved for critical security signals.

Tools that list open handles copy every handle of every process, without access rights, only to read its name. A disk utility can make thousands of such copies per second. The hook folds identical copies of this kind into one record with a repeat count. It publishes the first copy at once, so no process that was touched stays hidden. A copy that requests access rights is never folded. Held counts are published after one second, after 1,024 calls, or when the process exits.

A Windows thread can normally wait for at most 64 objects at once (`WaitForMultipleObjects`). The guest agent instead lets the Windows thread pool wait for new data and for the end of each process. One background thread can therefore serve up to 128 traced processes. It checks the rings every 15 ms, or every 2 ms when many records are waiting. It copies each record into its own memory before it reads the content, so the program cannot change the record during the check. If a record has an invalid structure or length, or the ABI value does not match, the agent stops reading from that process. The agent also watches how traced programs end. It counts access violations (`0xC0000005`), stack buffer overruns (`0xC0000409`), and heap corruption (`0xC0000374`). Three such crashes within 10 seconds activate a circuit breaker, an automatic safety switch. It stops tracing in all processes and blocks new injections.

Memory contents of up to 32 KiB travel through the ring and go directly to the host over the `SVA1` connection of HvSocket. By default, they are not written to the guest disk. The limit for each sandbox is 16 such contents or 4 MiB. After the hooks are in place, the agent also watches for programs that look for the tracing library. It reports access to the random folder or the random file names of the library. It also reports the use of `OpenProcess` or `TerminateProcess` against protected Sandvisor processes in the guest.

## 4. System call monitoring and tracing of Go programs on x64

### 4.1 The callback for returning system calls

Hooks in `ntdll.dll` do not see a system call that avoids the changed start of a function. Malicious code can execute the system call instruction in its own memory. It can also jump to such an instruction in an unhooked part of `ntdll.dll` or `win32u.dll` and place forged return addresses on the stack. Windows offers a setting that makes these calls visible, `ProcessInstrumentationCallback`[^syscall]. With it, every return from the kernel first passes through a function in the process, called a callback. The callback learns where the program will continue and what result the call had.

Such a callback is difficult to build safely on Windows 11 for three reasons. First, when a thread has used up its stack, the kernel reports this error through the callback as well. If the callback then stores many registers on the stack, it touches memory that is not available. An error that the program could have handled becomes a crash. Second, a callback that restores the registers with `RtlRestoreContext` or `NtContinue` disturbs the CET shadow stack. Third, a callback must notice when it is called again while it is still running. Storing this information in an undocumented field of the Thread Environment Block (TEB)[^teb] could damage thread data after a Windows update.

Sandvisor uses its callback only in x64 processes. Windows does not accept such a callback for x86 programs under WoW64, so that build contains an empty version. At its start, the callback stores only 8 bytes on the stack. It then checks whether the program will continue in `KiUserExceptionDispatcher`, the place where Windows begins to handle an exception. If so, the callback ends at once and uses no more stack memory. In all other cases, it saves the registers that it may change and restores them exactly. It returns with a jump and does not use `RtlCaptureContext` or `RtlRestoreContext`, so the CET shadow stack stays correct. A build check confirms that CFG accepts the entry point. To notice repeated calls, the callback uses its own table with 64 entries for active threads and writes nothing to the TEB. Each entry is released even if an exception interrupts the callback.

Most returns take a short path of 20 to 30 processor cycles. Only unusual cases need a closer check. The callback distinguishes three situations:

1. The program continues outside `ntdll.dll` and `win32u.dll`. The callback reads the two bytes in front of this address. If they are a system call instruction (`syscall` or `int 2eh`), the program made the call itself, and Sandvisor reports a direct system call. Normal returns through `NtContinue`, exception handling, .NET, or the JavaScript engine V8 have no such instruction there and cause no alert.
2. The program continues in `ntdll.dll`. A table of 256 bytes shows at once whether this function has a hook. Its 2,048 bits stand for steps of 16 bytes in an area of 32 KiB. If the function has a hook, a normal call returns to `Sandvisor.Hook`, as the build check in Section 2 guarantees. Calls from `ntdll.dll` itself are also normal. Any other caller has bypassed the hook, and Sandvisor reports an indirect system call.
3. The program continues in `win32u.dll` or in a function of `ntdll.dll` without a hook. If a system call instruction and a return instruction are found there, the callback checks the caller. It first looks in a table of 16 known libraries. Four entries are fixed: the tracing library, `ntdll.dll`, `kernelbase.dll`, and `kernel32.dll`. The other 12 entries are filled as needed. If the caller is not in the table, the callback examines its memory. A caller in memory that does not belong to any file is reported as an indirect system call. For a caller in a loaded file, the instruction before the return address must be a call. If it is not, the return address is forged, and Sandvisor reports call stack spoofing. Return addresses in `kernelbase.dll` are exempt from this last check.

An attacker could remove or replace the callback, so the library tests it regularly. It marks a thread for the test and calls `NtGetCurrentProcessorNumber`, which really enters the kernel. Functions that read the time, such as `NtQuerySystemTime`, are not suitable. They only read shared memory and never reach the callback. If the callback does not register the test call, Sandvisor raises a critical alert about tampering.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart TD
    S1["1. Kernel returns to the callback"]
    S2{"2. Does an exception follow (KiUserExceptionDispatcher)?"}
    FastExit["Return at once without using more stack"]
    S3{"3. Where will the program continue?"}
    S4["4. Outside both libraries: look for a system call instruction"]
    SigDirect["Report a direct system call"]
    S5{"5. Does this ntdll.dll function have a hook?"}
    S5Check{"Is the caller Sandvisor.Hook or ntdll.dll?"}
    SigIndirect["Report an indirect system call"]
    S6{"6. No hook: is the caller in the table of 16 known libraries?"}
    SlowCheck{"Check the memory of the caller and its call instruction"}
    SigSpoof["Report call stack spoofing"]
    NormalExit["Restore the registers and return"]

    S1 --> S2
    S2 -->|Yes| FastExit
    S2 -->|No| S3
    S3 -->|Outside both| S4
    S4 -->|Found| SigDirect
    S4 -->|Not found| NormalExit
    S3 -->|In ntdll.dll| S5
    S3 -->|In win32u.dll| S6
    S5 -->|Yes| S5Check
    S5Check -->|Yes| NormalExit
    S5Check -->|No| SigIndirect
    S5 -->|No| S6
    S6 -->|Yes| NormalExit
    S6 -->|No| SlowCheck
    SlowCheck -->|Memory without a file| SigIndirect
    SlowCheck -->|Forged return address outside kernelbase.dll| SigSpoof
    SlowCheck -->|Valid call or exempt library| NormalExit
```

Figure 2 shows how the callback examines the return from a system call on x64:

1. Every return from the kernel to user mode goes to the entry point of the callback. The callback receives the address where the program will continue and the result of the call.
2. It stores 8 bytes on the stack and checks for `KiUserExceptionDispatcher`. If an exception such as a stack overflow is about to be handled, the callback returns at once. It does not touch the used-up stack.
3. For all other returns, it first checks for a test call and whether tracing is switched on. It then chooses one of three paths. The address can be in `ntdll.dll`, in `win32u.dll`, or outside both.
4. Outside both libraries, it looks for `syscall` or `int 2eh` in the two bytes before the address. If one is found, it reports a direct system call. Normal returns through `NtContinue` or .NET pass without an alert.
5. In `ntdll.dll`, the table of 256 bytes shows whether the function has a hook. If it does, the caller must be `Sandvisor.Hook` or `ntdll.dll` itself. Any other caller is reported as an indirect system call.
6. In `win32u.dll` and in functions without a hook, callers from the 16 known libraries pass quickly. Other callers are examined more closely. Code in memory without a file is reported as an indirect system call. A caller in a loaded file without a call instruction before the return address is reported as call stack spoofing, except in `kernelbase.dll`.

### 4.2 Finding Go functions and switching to a separate stack

Programs built with Go 1.18 or later do not work with ordinary Windows hooks, for four reasons. First, Go passes parameters in other registers than Windows does. It also reserves some registers for its own use, for example for the current goroutine, a lightweight thread of Go. Second, a goroutine starts with a stack of only 2 KiB, and Windows has no data for handling exceptions on it. The data that Windows 11 stores for an exception takes about 3.7 KiB, so a hook would overflow this stack. Third, every Go function first checks whether enough stack is left. If not, it calls `runtime.morestack` to get a larger stack and then starts again from the beginning. An ordinary hook would record the call twice. Fourth, Go builds TLS, HTTP, process start, and system calls into the program and exports none of these functions.

Sandvisor solves these problems on x64 in four steps:

1. At the start, the library searches the sections `.gopclnt`, `.rdata`, and `.text` of the program for the function table of Go (`.gopclntab`)[^gopclntab]. It supports the formats of Go 1.18 to 1.19 and Go 1.20 to 1.25+. It checks the number of functions, the section limits, and the way parameters are passed. It then locates six functions: Read and Write in `crypto/tls`, RoundTrip in `net/http`, Start in `os/exec`, Dial in `net`, and `syscall.SyscallN`.
2. In each of these functions, the Zydis decoder finds the end of the stack check. The hook is placed after this check. Each call is therefore recorded only once, even if Go enlarges and moves the stack.
3. The hook uses only 56 bytes of the goroutine stack and then switches to a separate stack. The library holds 16 such stacks of 8 KiB each. Together they take 128 KiB of memory and no space in the file. An atomic operation reserves one of them without waiting. If all 16 are in use, the call continues in the original function and is not recorded. Otherwise, the hook saves all 15 general registers of Go and the vector registers that it may change.
4. Windows checks the limits of the stack when it handles an exception. The hook therefore enters the limits of the separate stack in the TEB before it reads any data. Reading Go text under SEH then works even if an address is invalid. If an exception leaves the hook, a special handler restores the original limits and releases the stack. After a normal end, the hook restores all registers and limits exactly and releases the stack. It then jumps to the original function, and the CET shadow stack stays correct.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    G1["1. Enter the hook after the stack check of Go"]
    G2["2. Use 56 bytes of the goroutine stack and reserve an 8 KiB stack"]
    G3["3. Save the registers and set the new stack limits"]
    G4["4. Record the call on the separate stack"]
    G5["5. Restore the stack limits and registers, then jump back"]
    Orig["Original Go function"]

    G1 --> G2
    G2 -->|Stack reserved| G3
    G2 -->|All 16 in use: do not record| Orig
    G3 --> G4
    G4 --> G5
    G5 --> Orig
```

Figure 3 shows the five steps of a hook in a Go program:

1. The hook starts after Go has checked the stack with `runtime.morestack`. A larger stack therefore does not cause a second record.
2. The hook uses 56 bytes of the goroutine stack, which may have only 2 KiB. It then tries to reserve one of the 16 separate stacks of 8 KiB. If all are in use, the original function runs without a record.
3. The hook saves the 15 general registers and the vector registers. It switches to the separate stack and enters the new stack limits in the TEB.
4. The recording code runs on the separate stack and reads memory under SEH. It collects Go text, HTTP addresses, readable TLS data, or command parameters and writes a TLV record to the ring.
5. The hook restores all registers exactly, returns to the goroutine stack, and restores the original limits. It releases the separate stack and jumps to the trampoline of the original function. The CET shadow stack stays correct.

## 5. Placing hooks, entering processes, and saving memory contents

### 5.1 Order of the hooks, DLLs loaded later, and functions that are not exported

Windows keeps a list of the loaded DLLs in the Process Environment Block (PEB)[^peb] of each process. At the start, the tracing library goes through this list twice. The first pass places hooks in 8 basic libraries: `ntdll.dll`, `kernelbase.dll`, `sechost.dll`, `combase.dll`, `bcrypt.dll`, `ncrypt.dll`, `cryptsp.dll`, and `sspicli.dll`. The second pass covers the other 35 observed DLLs. They include the .NET runtime libraries, other high-level libraries, and DLLs that mostly pass calls on, such as `kernel32.dll`, `advapi32.dll`, and `ole32.dll`. This order avoids duplicate records and keeps the real caller visible. The hook on `NtProtectVirtualMemory` is the last of all hooks placed at the start. The library must change memory permissions itself during the setup, and these changes should be complete before monitoring begins.

Many programs load libraries for encryption, scripts, or networking only when they need them. Some bring their own renamed copies of OpenSSL or Mozilla NSS. The tracing library therefore asks Windows through `LdrRegisterDllNotification` to report every DLL that is loaded or unloaded. It identifies a new DLL in three ways: by its file name, by the internal name in the file, and by its exported functions. The last method recognizes OpenSSL, BoringSSL, and NSS even under another name. When a DLL is unloaded, the library deletes the stored information about its callers and system calls and reuses its trampoline entries. A program could load and unload the same DLL again and again to use up the memory for trampolines. The library therefore places hooks in a DLL of the same name at most 32 times.

Some functions are not exported by any DLL. After the DLL that contains such a function has been loaded, the library finds the address of the function and places a hook there. This applies to `ICorJitCompiler::compileMethod` in .NET and the `StreamSend` callbacks of MsQuic. It also applies to selected COM, WMI, VSS, and ActiveScript functions that run in the same process. On x86, the .NET compiler passes parameters in a different way (`__thiscall`) than the hook (`__stdcall`), so a small piece of assembly code converts between them. Before the library places a hook in a COM function, it checks that the function is in a permitted DLL. It never changes function tables in read-only memory (`.rdata`). It also leaves DLLs alone that only pass COM calls to another process through RPC[^rpc]. These are `oleaut32.dll`, `combase.dll`, `ole32.dll`, `rpcrt4.dll`, and `TaskSchdPS.dll`.

### 5.2 Early injection, 32-bit programs, and random file names

If the hooks are in place before a program executes its first instruction, the program cannot avoid them during its start. The parent-child relationships of all processes also stay complete. The first process of a sandbox and all child processes created through the hooked function `NtCreateUserProcess` therefore start in a suspended state. The guest agent first checks the protection of the process. It does not trace processes that use Arbitrary Code Guard (ACG) or Code Integrity Guard (CIG)[^acg]. It also skips processes that run as Protected Process Light (PPL) or in an `AppContainer`[^ppl]. These processes run normally without hooks.

For all other processes, the agent reserves a memory page in the process and writes a small piece of startup code there. It then changes the page once from writable to executable and registers it as a valid CFG target. The agent is a 64-bit program. For a 32-bit program under WoW64, it reads the exported functions of `SysWOW64\ntdll.dll` to find the 32-bit addresses of `LdrLoadDll` and `LdrGetProcedureAddress`. It gives the process handles to the two parts of the shared memory and to the events. These handles have only the necessary rights and are not passed on to child processes. A block of start parameters works for both 32-bit and 64-bit programs. It contains the address of the startup code but no readable function name, because the startup code finds the library function only by its number `@1`. Before `@1` returns, the library overwrites the parameters with zeros and frees them. The page with the startup code is freed once, by the thread that ran the initialization, the next time that thread enters a hook. The agent queues the startup code as an APC and does not let the process run early.

Child processes are traced with the help of their parent. When a traced program calls `NtCreateUserProcess`, the hook creates the child in a suspended state. It then writes the process number and the handles of the child to a reserved place in the header of the data ring. The hook waits up to 1,500 ms. In this time, the agent checks that the child really belongs to the parent and queues the startup code. If the time runs out or tracing is stopped, the child starts without hooks. If the parent itself asked for a suspended child, the child stays suspended. Later steps of Process Hollowing can then still be observed.

Users can also turn on API tracing while programs are already running. The early method no longer applies at that point, because it depends on a process that has not started its first instruction. The guest agent instead lists the monitored processes that are still alive and starts a new thread inside each one, which loads the hook library and exits. Before doing so, it compares the Process Start Key, a value that identifies one particular start of a process. A process number that is used again therefore cannot lead it to the wrong program. Protected processes and the components of Sandvisor itself are skipped. The new thread ends right after loading, so it cannot free the page with the startup code itself. The first thread that enters a hook after the new thread has ended frees that page. Hooks attached in this way report everything from that moment on. Calls made earlier were never recorded and cannot be recovered.

The host sends the library files to the guest at the start, when tracing is turned on, and after a lost connection. It does so only if the guest agent is up to date. In official releases, `Sandvisor.Hook.x64.dll` and `Sandvisor.Hook.x86.dll` have an Authenticode[^authenticode] signature with neutral information, as the rules of the Microsoft Store require. The background service verifies this signature first and then removes it in memory. It also replaces the internal name of the DLL with a random neutral file name for the sandbox and recalculates the PE checksum. No unsigned temporary file is written to the host disk, and no information about the publisher enters the sandbox.

Each sandbox has its own folder with a random name under `C:\ProgramData\Microsoft\Windows`. The names of the DLL files are neutral and have at most 19 characters. They therefore fit into the space of the original name `msdisp_runtime_core.dll`, which has 23 bytes. A persistent sandbox keeps its folder name in `state.json`, and a temporary sandbox receives a new one at every start. The version of the `state.json` format remains 5, and the version of the guest environment in base images and templates remains 2. In the guest, the agent verifies the SHA-256 values of the files. It checks every folder on the path and rejects reparse points[^reparsepoint], which could redirect the path. Updates are first written under a neutral temporary name. If the old file is in use, the new file receives another name in the same folder. The agent also deletes the old folder `SysCacheHook` once. An Access Control List (ACL)[^acl] lets all accounts except the system account only read and execute the files.

### 5.3 Memory snapshots from outside the process and PE restoration on the host

Some memory contents are several megabytes in size, for example a replaced program or a .NET program in memory. Copying them inside the traced process would fill the ring and slow down its threads. Only contents of up to 32 KiB therefore travel in the ring. They go directly to the host without being written to the guest disk, up to 16 contents or 4 MiB per sandbox. For larger contents of up to 16 MiB, the hook only places a request in a queue with 8 places in the header of the data ring. A separate worker in the guest agent processes these requests from outside the process. Sometimes the content must be saved before a thread continues, for example at `NtResumeThread` after Process Hollowing. The hook can then wait up to 150 ms, so the worker can read the memory before the thread executes its first instruction. If the time runs out or tracing is stopped, the program continues without waiting.

The worker first finds the process that belongs to the request. It then compares the header and the first instructions of the program in memory with the file on disk. If the file is missing or was deleted, this indicates Process Ghosting. If the header in the file is damaged or changed, this indicates Process Herpaderping. If the header or the first instructions in memory differ from the file, this indicates Process Hollowing. Limits prevent a program from overloading the worker. One snapshot can contain up to 16 MiB. A process can cause at most 8 snapshots or 32 MiB, and a sandbox at most 64 snapshots or 128 MiB. The worker remembers 512 SHA-256 values, so it does not save the same content twice. It sends the data to the host in blocks of 256 KiB over the verified HvSocket connection.

Analysis tools cannot open such a copy of memory directly. When Windows loads a program, it places the sections of the PE file at the beginning of memory pages. The header still describes the more compact arrangement in the file. Malicious programs also often delete the `MZ` mark at the beginning or the position of the PE header. The host first verifies the SHA-256 value of the complete data. It then searches the first 4 KiB for a valid `PE\0\0` signature to restore the deleted information. Some contents are already arranged like a file, for example programs loaded with `Assembly.Load(byte[])` in .NET. The host recognizes this from the section data and leaves them unchanged. In all other cases, it corrects the position and size of each section in the header to match the arrangement in memory. The sections do not overlap. The result is a normal PE file that disassemblers can open. The Behavior Inspector shows it as an Artifact that was verified by the host.

A saved program can be real malware, and antivirus software on the host would delete it as a threat. The host therefore encrypts every saved memory content in its own memory with AES-256-GCM[^aesgcm] before it writes the file. The key is stored at the beginning of the same file. The encryption only prevents the evidence from being mistaken for an active threat. Access to the files is restricted by their Windows permissions. Table 1 lists the limits of the tracing engine.

Table 1: Limits of the API tracing engine

| Area | Value | Purpose |
| :--- | :--- | :--- |
| Checks for release files | At most 780 KiB (x64) and 640 KiB (x86). Less than 4 KiB of stack per function (no `__chkstk`). One export `@1` without a name (`[NONAME]`), listed in `.gfids`. Search for revealing text. | Keeps the files small, reveals no names, and avoids stack overflows |
| Shared hook definitions | 15 categories, 289 functions (285 exported functions in 43 DLLs), 38 signals, 30 tables of named values and flags | Keeps the C and C# code identical, verified by a 64-bit FNV-1a value |
| Trampolines | Blocks of 16 KiB at the start and 4 KiB later (at most 64 later blocks, 256 KiB). Distance on x64 at most 2,016 MiB. 64 CFG targets per call. | Allows 5-byte jumps without memory that is writable and executable |
| Safeguards at run time | Thread table with 512 entries. 32 counters (about 0.84 s, 64 events per window). Caller table with 32 entries (about 15 ns). At most 8 steps on the call stack. | Prevents endless recursion and blocking, limits frequent events, and finds callers quickly |
| Record format TLV version 2 | At most 1,024 bytes of data, 14 types of values, buffer of less than 1.1 KiB on the stack | Moves the conversion to readable text out of the traced program |
| Shared-memory ring | No readable markers, and handles closed after mapping. 1 MiB for the first process, 256 KiB for child processes, 128 KiB with more than 48 processes. Watermarks at 48 KiB and 16 KiB, with the last 16 KiB reserved. | Protects the memory of the agent, leaves no handles behind, and keeps space for critical signals |
| Reading and circuit breaker | 128 processes at once. Check every 15 ms, or every 2 ms with many records. Stop after 3 crashes in 10 s. | Avoids the limit of 64 objects per thread and stops tracing if programs become unstable |
| System call callback on x64 | 20 to 30 cycles on the short path. Hook table of 256 bytes. Table of 16 known libraries. 64 entries for active threads. | Detects direct and indirect system calls and forged call stacks |
| Separate stacks for Go | 6 functions. 56 bytes of the goroutine stack. 16 separate stacks of 8 KiB. | Prevents an overflow of the 2 KiB goroutine stack and preserves the registers of Go |
| Repeated loading and waiting times | At most 32 times per DLL name. At most 1,500 ms for a child process. At most 150 ms for a snapshot before a thread continues. | Protects the memory for trampolines and makes sure that programs always continue |
| Saved memory contents | In the ring: up to 32 KiB each, 16 contents or 4 MiB per sandbox, not written to the guest disk. From outside: up to 16 MiB each, 8 or 32 MiB per process, 64 or 128 MiB per sandbox. Blocks of 256 KiB. | Limits memory and data transfer and still preserves hidden programs |

Previous: [Chapter 5: Zero-trust behavior telemetry and host-side forensics](05-zero-trust-telemetry-and-forensics.md) | Index: [Architecture Index](README.md) | Next: [Chapter 7: CLI automation and multi-sandbox GUI control](07-cli-automation-and-gui-control.md)

## Terminology notes

[^etw]: ETW (Event Tracing for Windows) is the recording feature of Windows for process, file, registry, and network activity.

[^tls]: TLS (Transport Layer Security) is the usual encryption protocol for network connections. HTTPS is built on it.

[^quic]: QUIC is an encrypted network protocol based on UDP. HTTP/3 uses it, and Microsoft provides it in `msquic.dll`.

[^schannel]: Schannel (Secure Channel) is the TLS component of Windows. Programs use it through the Security Support Provider Interface (SSPI).

[^cng]: CNG (Cryptography API: Next Generation) and the older CryptoAPI (CAPI) are the encryption libraries of Windows. They include `bcrypt.dll`, `ncrypt.dll`, and `crypt32.dll`.

[^dpapi]: DPAPI (Data Protection API) is the encryption feature of Windows that protects keys and passwords stored on the PC.

[^nss]: NSS (Network Security Services) and NSPR (Netscape Portable Runtime) are libraries of Mozilla for encryption and basic functions. Firefox uses them.

[^amsi]: AMSI (Antimalware Scan Interface) is a Windows interface for security checks. PowerShell, Windows Script Host, .NET, and other programs pass it code from memory before they run the code.

[^jit]: JIT (Just-in-Time) compilation turns the intermediate code of a .NET program into machine code shortly before it runs.

[^pe]: PE (Portable Executable) is the file format of Windows programs and DLLs. A header describes the sections of the file and the functions that it imports and exports.

[^com]: COM (Component Object Model) is the Microsoft standard through which Windows components offer functions to other programs. WMI uses it for system management, and VSS uses it for snapshots of disks.

[^restartmanager]: The Windows Restart Manager (`rstrtmgr.dll`) finds out which programs have a file open. Ransomware misuses it to close programs that lock documents.

[^abe]: App-Bound Encryption protects the cookies and passwords in Chromium browsers. Only a COM service with higher rights (`IElevator`) can decrypt them, and it checks which program is asking.

[^crt]: CRT (C Runtime Library) is the library of basic functions that most C programs use. A component without it is smaller and cannot conflict with the version used by the target program.

[^wow64]: WoW64 is the part of 64-bit Windows that runs 32-bit programs. Its libraries are in the folder `SysWOW64`.

[^apc]: An APC (Asynchronous Procedure Call) is a function that Windows runs in a particular thread. If it is queued before the thread starts, it runs before the program itself. This method is known as early-bird injection.

[^zydis]: Zydis is an open source decoder for x86 and x64 machine code. It shows where each instruction begins and ends and which addresses it uses.

[^wx]: W^X (Write XOR Execute) is a security rule for memory. A memory page may be writable or executable but never both, which makes it harder to run injected code.

[^seh]: SEH (Structured Exception Handling) is the Windows method for handling errors such as access to an invalid address. The tables `EHCONT` (x64) and `SAFESEH` (x86) list the permitted places where a program may continue after an error.

[^tlv]: TLV (Type-Length-Value) is a compact data format. Each entry states its type and its length, followed by the value.

[^toctou]: TOCTOU (Time-of-Check to Time-of-Use) is an error in which data changes between its check and its use. A private copy of the data prevents it.

[^hvsocket]: HvSocket (Hyper-V Socket) is a direct connection between the host and a virtual machine. It needs no network adapter or IP address. With the `SVA1` handshake, both sides prove their identity with a key that is new for every start of the virtual machine.

[^sha256]: SHA-256 calculates a check value of 256 bits from data. Different contents practically never have the same value.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a mode of the SQLite database in which records can be written and queried at the same time.

[^mitre]: MITRE ATT&CK is a public knowledge base of attacker goals and methods. Security products use its identifiers so that their findings can be compared and looked up.

[^static-tls]: Static TLS (Thread Local Storage) gives each thread its own copy of certain variables. The Windows loader sets it up, which can fail in a library that is injected very early. It is unrelated to the network protocol TLS.

[^cfg]: CFG (Control Flow Guard) is a protection of Windows. Before a program jumps to a calculated address, CFG checks whether this address is a permitted target. The `.gfids` table in the file lists such targets.

[^cet]: Intel CET (Control-flow Enforcement Technology) is a protection in the processor. Its shadow stack keeps a second, protected copy of the return addresses. If a return address does not match, the program is ended.

[^aslr]: ASLR (Address Space Layout Randomization) loads programs at random addresses. DEP/NX (Data Execution Prevention) prevents data in memory from being executed as code.

[^cas]: CAS (Compare-and-Swap) is a processor instruction that changes a value in memory only if it still has the expected content. The change happens in one step, so other threads never see an intermediate state.

[^abi]: An ABI (Application Binary Interface) defines how separately built programs arrange and exchange data in memory. FNV-1a is a simple method for calculating a check value.

[^mpsc]: MPSC (Multi-Producer Single-Consumer) is a queue into which several threads write at the same time and from which one thread reads.

[^syscall]: With a system call, a program asks the Windows kernel to do something. On x64, this is the instruction `syscall` or the older `int 2eh`. `ProcessInstrumentationCallback` is a setting for one process that sends the return from the kernel through a chosen function.

[^teb]: The TEB (Thread Environment Block) is a memory area with the data of one thread. Among other things, it contains the limits of the stack.

[^gopclntab]: `.gopclntab` (Go Program Counter Line Table) is a table in every Go program. It lists the names and addresses of its functions, even if the program exports nothing.

[^peb]: The PEB (Process Environment Block) is a memory area with the data of one process, such as the list of its loaded DLLs.

[^rpc]: RPC (Remote Procedure Call) is the Windows method for calling a function in another process. COM uses special DLLs for this that only pass the call on.

[^acg]: ACG (Arbitrary Code Guard) prevents a process from creating new executable memory. CIG (Code Integrity Guard) allows it to load only DLLs that are signed by Microsoft or the Microsoft Store.

[^ppl]: PPL (Protected Process Light) is a protection level of the Windows kernel that keeps other programs out of a process. An `AppContainer` is an environment with few rights, used by browsers and Store apps.

[^authenticode]: Authenticode is the digital signature format of Microsoft. It shows who published a program and whether the program was changed afterwards.

[^aesgcm]: AES-256-GCM is an encryption method with a 256-bit key. It also detects any change to the encrypted data.

[^reparsepoint]: A reparse point is a mark in the file system that redirects a path to another place. Symbolic links, directory junctions, and mount points use it.

[^acl]: An ACL (Access Control List) is a set of rules that states who may access a file, a folder, or another resource.
