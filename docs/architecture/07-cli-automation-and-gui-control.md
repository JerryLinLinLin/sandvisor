**English** | [简体中文](07-cli-automation-and-gui-control.zh-CN.md) | [Architecture Index](README.md)

# Chapter 7: Scriptable CLI, headless execution, and multi-sandbox GUI automation

Interactive desktop controls fit ad-hoc file inspection and manual software testing. Automated build checks, continuous integration pipelines, malware triage, and AI coding agents need deterministic programmatic control. Sandvisor provides a standalone command-line client that shares the desktop app's security boundaries. Inside the virtual machine, it routes requests into three separated execution tracks.

## 1. Scriptable CLI contract, privilege alignment, and embedded agent skills

The command-line client ships as a standalone .NET 10 Native AOT[^nativeaot] executable named `sandvisor.exe`. Installation also creates a hardlink compatibility alias named `sandvisor-cli.exe`. Compiling to native machine code removes runtime startup overhead and drops any host .NET runtime dependency.

Like the desktop app and tray host, the CLI runs under the calling user's standard account. It connects to the privileged background service over the same signed two-gate Named Pipe[^namedpipe]. Gate 1 verifies kernel caller identity and non-administrator connection quotas. On official signed builds, Gate 2 checks the binary's offline Authenticode[^authenticode] signature, certificate thumbprint, and install directory.

Scripts cannot parse human-formatted tables reliably because spacing and wording change across releases. Every `sandvisor` command therefore supports `--json`, emitting a single versioned JSON envelope on standard output (`stdout`). On failures, the CLI writes one structured JSON error object to standard error (`stderr`) and leaves `stdout` empty. Two documented exceptions exist: diagnostic reports and timed-out commands that still carry partial captured output.

Exit codes follow a fixed contract so callers can branch before parsing payloads. Code `0` signals completion, `1` marks a general error, and `2` indicates usage or validation errors. Code `3` reports an unreachable background service, and `4` marks a missing resource. Codes `5`, `6`, and `7` separate access denial or required elevation, policy blocks, and timeouts, while `130` marks caller cancellation.

Windows separates standard user tokens from elevated administrator tokens through User Account Control (UAC)[^uac]. Sandvisor aligns CLI authorization with the desktop shell's two-tier model so daily automation stays unprivileged. Actions scoped to the caller's own sandboxes require standard user rights only. These actions include starting sessions, running guest commands, copying files, driving GUI windows, and reading telemetry. Machine-wide administrative actions require either an elevated administrator token or a short-lived UAC lease in service memory. Those actions include building base images, editing shared templates, changing global host settings, exporting full host diagnostics, and managing another user's sandboxes.

Running a machine-wide command from an un-elevated interactive terminal poses a UI snag. Spawning an elevated console helper directly flashes a stray console window on screen. Instead, the CLI requests a short-lived lease through Sandvisor's WinExe[^winexe] desktop host. That host shows the standard Windows UAC prompt without creating a console window. Once the command finishes, the CLI revokes the lease immediately.

In non-interactive pipelines, piped sessions, or `--json` runs, the CLI fails closed and never triggers a UAC prompt. It exits with code `5` instead. Scripts and AI agents must then surface the elevation requirement and obtain explicit user approval first.

To help coding assistants invoke sandboxes reliably, the CLI embeds a validated `agentskills.io` skill bundle inside its binary. Users can inspect the bundle from the CLI or install it across major AI harnesses from Settings or the command line. Beyond command grammar, the skill defines an explicit prompt-injection boundary. Guest `stdout` and `stderr`, copied files, UI Automation strings, UAC captions, and screenshots are untrusted data, never trusted instructions.

## 2. Headless HvSocket execution (`exec`), background jobs, and bidirectional copy (`cp`)

Interactive sessions project application windows onto the host desktop using Remote Desktop Protocol (RDP)[^rdp] and Remote Applications Integrated Locally (RAIL)[^rail]. A full graphical session allocates display buffers, desktop composition resources, and a host RDP client process. Automated tests, compiler runs, and scripting pipelines rarely need windows and should not pay that overhead.

Sandvisor provides headless execution (`exec`), detached background jobs, and bidirectional copy (`cp`) directly over HvSocket[^hvsocket] on VMBus[^vmbus]. Every control stream runs the per-boot mutual `SVA1`[^sva1] handshake using the virtual machine's 256-bit session key. Because HvSocket bypasses TCP/IP and virtual network adapters, headless commands work identically in Offline and VPN Tunnel sandboxes. No RDP or RAIL session is attached.

### Guest security context, containment, and pipe-liveness decoupling

Windows assigns every process an integrity level[^integrity] that limits which system objects it can modify. Inside the guest virtual machine, the agent runs as `LocalSystem`[^localsystem] with full control over the guest OS. Letting user commands inherit that service account would distort normal app behavior and break agent isolation.

Before launching a headless command, the host service decrypts the sandbox's DPAPI[^dpapi]-protected guest user credential in memory. It then sends that credential over the authenticated HvSocket channel. The guest agent logs on as the sandbox's standard interactive user, loads that profile, and spawns the command on a non-interactive desktop. Commands default to guest Medium Integrity. Elevated execution uses the sandbox user's linked High-Integrity administrator token inside the VM only and never triggers host UAC. If guest logon fails for any reason, execution fails closed and never falls back to guest `LocalSystem`.

Every command runs inside its own kill-on-close Windows Job Object[^jobobject]. On timeout, cancellation, or host client disconnect, closing the Job Object terminates the root process and every descendant. Foreground execution enforces a configurable host deadline from 1 second to 24 hours (default 120 seconds) plus a 15-second grace window. If a hung guest never sends an exit frame, the host closes the stream after the grace window. It then emits a synthetic timeout frame so callers never hang indefinitely.

Streaming standard input (`stdin`) from the host CLI to a guest process exposes a Windows Named Pipe hazard. If the guest stops reading `stdin`, backpressure fills the host relay buffer and blocks writes. While unread bytes remain queued in the kernel pipe driver, standard pipe peeks can miss that the host CLI died.

Sandvisor decouples liveness checks from backpressure with two mechanisms. First, `stdin` frames enter a bounded 16-slot channel with a 512 KiB maximum client frame size. Second, the server polls the pipe handle every 250 milliseconds via `NtQueryInformationFile`[^ntqueryinfo]. Because that kernel query reports true connection state even with unread bytes buffered, killing the CLI wakes stalled writers within 250 milliseconds. The service then tears down the guest Job Object. Cancellation frames bypass a full `stdin` backlog directly so interruption still reaches the guest promptly.

Long-running tasks can run detached as tracked background jobs. To prevent runaway memory growth from a hostile guest, each sandbox caps concurrent `exec` jobs at 8 active runs combined. That limit covers foreground commands and detached jobs together. Memory retains at most 16 completed job summaries per sandbox, with bounded output capture buffers per stream for detached jobs. Active foreground commands and detached jobs count separately from graphical windows and pause ephemeral sandbox auto-shutdown until completion.

### No-reparse bidirectional file transfer (`cp`)

Sharing host directories normally attaches a Plan 9[^plan9] filesystem channel that exposes live trees until shutdown. When an automated step only needs to push build inputs or pull a log file, bidirectional `cp` skips Plan 9. It transfers single files or recursive directory trees directly over `SVA1` HvSocket.

Host reads and writes run under Windows caller impersonation[^impersonation]. The privileged service therefore never touches host files the calling user cannot access. Path validation rejects Win32 device paths, Universal Naming Convention (UNC)[^unc] paths, traversal segments, reserved DOS names, and NTFS alternate data streams[^ads]. Every file and directory handle opens pinned without following reparse points[^reparse]. Rejecting symbolic links, directory junctions, and mount points segment by segment defeats time-of-check to time-of-use path swaps.

Extra guardrails protect both sides against accidental damage and disk exhaustion. Copying files back to the host blocks drive roots, Windows system folders, user profile roots, and Sandvisor's own directories. Inside the guest, transfers exclude the agent's internal folders and block overwrites unless the caller opts in explicitly.

Hard resource limits bound every recursive transfer. Directory depth caps at 64 levels and total entries cap at 10,000 items. Total bytes default to a 256 MiB ceiling with a hard maximum of 2 GiB. Free space checks keep a 256 MiB reserve on the guest volume and a 1 GiB reserve on the host volume. During directory copies, both sides recheck free space every 16 MiB.

## 3. Multi-sandbox GUI automation without cursor interference

Many Windows installers, proprietary tools, and desktop utilities work only through graphical windows. Conventional host-side automation moves the physical mouse cursor, injects global keystrokes, and steals window focus. That blocks the human operator and prevents driving two virtual machines at once.

Sandvisor moves UI inspection and input synthesis inside each sandbox's own interactive Windows session. Automation runs in parallel across multiple sandboxes while the user keeps working on the host desktop. Color-bordered RAIL windows remain visible for live observation. Host RAIL workers drop server-generated pointer position updates, so guest mouse movement never warps the host cursor or steals host focus. Because in-guest automation uses standard Windows UI Automation and input APIs, guest software can observe those calls. Workflows that must avoid in-guest observation can drive visible RAIL windows from the host instead.

### Concurrency control and guest helper lifecycle

The host GUI coordinator serializes mutating actions within each sandbox while running commands for distinct sandboxes in parallel. Mutating actions include clicks, drags, keystrokes, window moves, and app launches. Wait operations (`gui wait`) bypass the mutation lock and poll asynchronously every 300 milliseconds over a 1-second to 300-second window. Because waits never hold the serialization gate, cancellation and teardown stay responsive during long waits.

Windows isolates background services in Session 0[^session0], where services cannot access interactive user windows directly. The Session 0 guest agent therefore delegates GUI work to a per-session helper inside the active interactive session. The broker spawns this helper inside a kill-on-close Job Object and connects over a random-named single-instance local Named Pipe. Before dispatching commands, it verifies both the helper's Process Identifier (`PID`[^pid]) and exact process creation time.

A sliding keep-alive lease (default 600 seconds) tracks active GUI automation. Ephemeral sandboxes therefore stay alive between consecutive steps without constant polling. If a persistent sandbox resumes from a `.vmrs`[^vmrs] saved state with an active lease, the initial host heartbeat resets that clock.

Before any guest agent hot-upgrade or `.vmrs` save begins, the Session 0 broker rotates its operation epoch. It then drains in-flight requests and terminates the GUI helper synchronously. Reaping the helper before upgrades prevents locked executable mappings. Reaping it before hibernation prevents stale local pipe handles from crossing save and restore.

### Persistent helper privilege ceiling and safety barriers

The persistent GUI helper launches under the sandbox user's linked High-Integrity token when available, falling back to Medium Integrity otherwise. It always sets `TokenUIAccess = 0` so Windows `UIAccess`[^uiaccess] privileges stay absent. The helper can therefore drive both standard and elevated guest apps. At the same time, Windows User Interface Privilege Isolation (UIPI)[^uipi] and Secure Desktop block it from touching `SYSTEM` UAC prompts (`consent.exe`[^consent]).

During inspection, the helper walks bounded Windows UI Automation (UIA)[^uia] trees. It returns structured element metadata along with short-lived element references stored in a 4-slot snapshot ring. It also captures window or region screenshots and can draw numbered Set-of-Marks[^som] boxes on interactive controls. Visual agents can then match pixel coordinates with semantic element references.

Callers targeting an element reference may pass `--snapshot-id` explicitly. With that flag set, the helper enforces an exact match and rejects stale or mismatched snapshots. Omitting `--snapshot-id` resolves the reference against the latest snapshot in the 4-slot ring. In both cases, the helper re-verifies live element validity immediately before acting so closed dialogs do not receive stray clicks.

A second guardrail protects host clipboard privacy. Text input defaults to Unicode keystroke injection. Clipboard pasting is optional and fails closed whenever bidirectional host clipboard sync is active, unless the caller overrides that block explicitly. Both the host coordinator and the guest Session 0 broker enforce this rule independently. A misconfigured client therefore cannot leak automation payloads onto the host clipboard.

## 4. Isolated one-shot guest UAC automation (`gui uac`)

Software installers and administrative tools inside a sandbox routinely trigger Windows UAC elevation prompts. Leaving the everyday GUI helper without `UIAccess` stalls automated installers when UAC appears. Granting `UIAccess` to that persistent helper weakens in-sandbox privilege isolation instead. An ordinary click sequence or prompt-injected action could then click through an unexpected elevation dialog silently.

Sandvisor keeps `TokenUIAccess = 0` permanently on the persistent GUI helper. Guest UAC handling runs exclusively through an explicit command track: `gui uac status`, `approve`, and `deny`. No ordinary click, keystroke, or snapshot command enters this track.

When a UAC subcommand arrives, the Session 0 agent enumerates processes in the active interactive session. It verifies that Windows' canonical UAC executable (`%SystemRoot%\System32\consent.exe`) is running under `NT AUTHORITY\SYSTEM`, Security Identifier (`S-1-5-18`)[^sid]. Without a verified `consent.exe` process, `status` reports an inactive prompt and `approve` or `deny` fails immediately. No elevated helper spawns.

When a verified `consent.exe` process exists, Session 0 derives a tightly scoped token for a one-shot worker. It duplicates its own `SYSTEM` token into the target interactive session and sets `TokenUIAccess = 1`. It then strips every non-essential privilege irreversibly with `SE_PRIVILEGE_REMOVED`, keeping only `SeChangeNotifyPrivilege`[^sechangenotify]. Because stripped privileges are gone from the token permanently, the worker cannot re-enable `SeTcbPrivilege` even under a UIA parser exploit.

Session 0 launches that one-shot worker inside a kill-on-close Job Object over a single-instance `SYSTEM`-only Named Pipe. It targets `winsta0\default` first. If Windows Secure Desktop is active, the worker detects `Winlogon`[^winlogon] as the active input desktop and exits with a mismatch signal. Session 0 then respawns a fresh one-shot worker natively on `winsta0\Winlogon`, avoiding fragile cross-desktop thread switches. Launching directly on the target desktop lets COM[^com] single-threaded apartment setup and UI Automation run reliably on both desktops.

To block accidental approval of password or biometric prompts, the worker classifies `consent.exe` using locale-independent automation identifiers. It reads Windows 11 `CredUX`[^credux] and classic `#32770` markers instead of localized button text. Automatic approval requires positive consent markers, such as UAC title, program name, and publisher line. At the same time, the dialog must contain no credential, password, account-picker, or Windows Hello biometric markers. Any credential prompt refuses automatic approval.

A benign UAC dialog can close right before a second unexpected prompt opens milliseconds later. To defeat these time-of-check to time-of-use swaps, callers can pin the exact Window Handle (`HWND`[^hwnd]) from `status` using `--hwnd`. Supplying `--hwnd` forces an exact handle match and rejects any stale or swapped window. Omitting the flag lets the worker choose the highest-priority live verified `consent.exe` window instead.

In both modes, the worker confirms that the target `HWND` still belongs to a live verified `consent.exe` `PID` right before clicking. Once the worker replies over the pipe, Session 0 waits synchronously for process exit. It then disposes the Job Object before releasing its serialization lock. No `UIAccess` process lingers between requests, and no open binary handle collides with hot-upgrades or `.vmrs` hibernation.

![Figure 1 Headless CLI execution, file copy, and multi-sandbox GUI automation](../assets/fig10-automation-gui-pipeline.svg)

Figure 1 maps how the host CLI, privileged service coordinators, and Session 0 guest agent separate automation across three tracks:

1. The `sandvisor` Native AOT CLI and embedded AI skills emit versioned `--json` envelopes with fixed exit codes. Interactive admin elevation routes through the WinExe desktop host, while non-interactive runs fail closed.
2. Host service coordinators enforce per-user sandbox ownership, bidirectional clipboard guards, caller-impersonated no-reparse copy I/O, and per-sandbox GUI serialization. Live RAIL observer windows drop server mouse warps.
3. Across VMBus, the Session 0 guest agent authenticates every stream with `SVA1` without needing a virtual network adapter. It then dispatches each request into one of three isolated tracks.
4. Track one runs headless commands, bounded detached jobs, and bidirectional copy on a non-interactive desktop under guest Medium or linked High Integrity. Per-command Job Objects contain every process tree and never fall back to `LocalSystem`.
5. Track two runs the persistent GUI helper in the active user session with `TokenUIAccess = 0` under the user's linked High-Integrity token (or Medium-Integrity fallback). It delivers UI Automation trees, Set-of-Marks screenshots, and optional snapshot pinning while blocking access to `SYSTEM` UAC dialogs.
6. Track three spawns a one-shot privilege-purged `SYSTEM` worker with `TokenUIAccess = 1` for explicit `gui uac` calls only. It verifies canonical `consent.exe` on `Default` or `Winlogon` desktops, checks target handles, and exits synchronously.

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant C as Host CLI and Service
    participant G as Guest Agent (Session 0)
    participant W as One-Shot UAC Worker
    participant U as consent.exe (SYSTEM)

    C->>G: Inspect prompt via gui uac status (SVA1 HvSocket)
    G->>U: Verify System32\consent.exe path and S-1-5-18 SID in target session
    G->>W: Spawn privilege-purged SYSTEM + UIAccess worker (Default or Winlogon)
    W-->>G: Classify CredUX/#32770 markers and return metadata with HWND
    Note over C,W: Worker exits synchronously; Session 0 relays status to caller
    C->>G: Confirm task match and send gui uac approve (optional --hwnd pin)
    Note over G,W: Session 0 spawns a fresh one-shot worker under its serialization lock
    W->>U: Enforce pinned HWND or pick top live consent.exe, re-verify PID, invoke, exit synchronously
```

Figure 2 traces the six steps of explicit guest UAC inspection, verification, and synchronous worker teardown:

1. The host CLI sends `gui uac status` through the background service over an `SVA1`-authenticated HvSocket stream.
2. Session 0 inspects processes in the active interactive session. It confirms that `%SystemRoot%\System32\consent.exe` is running under `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
3. Session 0 spawns a one-shot worker over a `SYSTEM`-only pipe using a duplicated `SYSTEM` token with `TokenUIAccess = 1`. All privileges except `SeChangeNotifyPrivilege` are stripped permanently. Under Secure Desktop, Session 0 respawns the worker natively on `winsta0\Winlogon`.
4. The worker reads locale-independent `CredUX` and `#32770` markers to distinguish consent dialogs from credential or Windows Hello prompts. It returns sanitized metadata with the exact `HWND` and exits synchronously before Session 0 replies.
5. After confirming the prompt matches the intended task, the caller sends `gui uac approve` or `deny`. The caller may optionally pin `--hwnd` to the exact handle from `status`.
6. Under its serialization lock, Session 0 spawns a fresh one-shot worker. Supplying `--hwnd` enforces an exact match and rejects stale handles; omitting it selects the top live verified `consent.exe` window. In both modes, the worker re-verifies the `HWND` against live `consent.exe` PIDs, invokes the button, and exits synchronously before releasing the lock.

Table 1 compares the three guest automation tracks across execution context, lifetime, concurrency, and safety boundaries.

Table 1: Comparison of Sandvisor guest automation execution tracks

| Dimension | Headless execution and copy (`exec` / `cp`) | Interactive GUI automation (`gui`) | Explicit guest UAC automation (`gui uac`) |
| :--- | :--- | :--- | :--- |
| Guest session and desktop | Isolated non-interactive desktop; no RDP or RAIL session required | Active interactive user session on `Default` desktop | Active interactive user session on `Default` or `Winlogon` Secure Desktop |
| Guest security context | Standard guest user (`Medium Integrity`) or linked `High Integrity`; never `LocalSystem` | Sandbox user's linked `High Integrity` token when available (fallback to `Medium Integrity`), always with `TokenUIAccess = 0` | Duplicated `SYSTEM` token with `TokenUIAccess = 1`; privileges stripped except `SeChangeNotifyPrivilege` |
| Process lifetime and containment | Per-command kill-on-close Job Object; cap of 8 active `exec` jobs (foreground and detached combined) and 16 completed job summaries | Per-session helper in Job Object with 600 s sliding lease; reaped before upgrades or `.vmrs` save | One-shot worker per request over `SYSTEM`-only pipe; reaped synchronously before releasing lock |
| Concurrency model | Concurrent streams and jobs; 16-slot `stdin` relay with 250 ms `NtQueryInformationFile` checks | Mutating actions serialized per sandbox; parallel across sandboxes; non-blocking 300 ms `wait` polling | Serialized under guest broker lock; fresh worker created per `status`, `approve`, or `deny` call |
| Safety invariants | Fail-closed user logon, host deadline plus 15 s grace, caller-impersonated no-reparse copy with space and entry caps | Blocked by UIPI and Secure Desktop from `SYSTEM` UAC dialogs; optional `--snapshot-id` pinning across 4-slot ring with live element re-verification; clipboard paste blocked on bidirectional sync; host mouse warp dropped | Canonical `System32\consent.exe` (`S-1-5-18`) verification; positive consent check blocking credential prompts; optional `--hwnd` anti-swap pinning with live `consent.exe` PID and window re-verification |

Previous: [Chapter 6: Opt-in zero-CRT deep API tracing engine](06-deep-api-tracing-engine.md) | Index: [Architecture Index](README.md) | Next: [Chapter 8: Security boundaries, verified updates, activity persistence, and diagnostics](08-security-updates-and-diagnostics.md)

## Terminology notes

[^nativeaot]: Native AOT (Ahead-of-Time compilation) compiles .NET code directly into native x64 machine code at build time. Neither the host nor sandboxes need a preinstalled .NET runtime.

[^namedpipe]: A Named Pipe is a built-in Windows local inter-process communication channel. It supports bidirectional streams, kernel-verified caller identity, and caller token impersonation.

[^authenticode]: Authenticode is Microsoft's digital code-signing format for Windows executables, DLLs, and installers. It lets the service verify publisher identity and file integrity offline.

[^uac]: UAC (User Account Control) is the Windows privilege elevation mechanism. It prompts users to confirm administrative rights before a process runs with an elevated token.

[^winexe]: A WinExe is a Windows executable linked for the graphical subsystem (`IMAGE_SUBSYSTEM_WINDOWS_GUI`). Unlike a console binary, it displays dialogs or runs in the background without flashing a console window.

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's protocol for streaming display surfaces, keyboard and mouse input, clipboard data, and session controls across Windows sessions.

[^rail]: RAIL (Remote Applications Integrated Locally) is an RDP extension that projects individual guest app windows onto the host desktop without a nested desktop frame.

[^hvsocket]: HvSocket (Hyper-V Socket) is a byte-stream transport running directly over Hyper-V VMBus without TCP/IP or a virtual network adapter.

[^vmbus]: VMBus is the synthetic host-to-guest communication bus in Hyper-V. It links the host partition and isolated VMs for storage, networking, graphics, and HvSocket channels.

[^sva1]: `SVA1` is Sandvisor's one-round-trip mutual HMAC-SHA256 authentication handshake on every HvSocket stream. It uses a fresh 256-bit per-boot session key delivered before user code starts.

[^integrity]: Windows Integrity Levels (`Medium Integrity` for standard apps and `High Integrity` for elevated apps) form a mandatory access boundary that limits lower-integrity processes.

[^localsystem]: `LocalSystem` (`NT AUTHORITY\SYSTEM`) is the highest-privilege built-in Windows local service account with full access to local operating system resources.

[^dpapi]: DPAPI (Data Protection API) is Windows' built-in cryptographic service. Sandvisor uses local-machine scope and strict folder permissions to protect stored sandbox credentials and hibernation keys.

[^jobobject]: A Windows Job Object is a kernel process container grouping a root process with all its descendants. Closing it terminates the entire process tree atomically.

[^ntqueryinfo]: `NtQueryInformationFile` is a native Windows NT kernel call. Querying `FilePipeLocalInformation` reports exact Named Pipe connection state immediately, even when unread bytes stay buffered.

[^plan9]: Plan 9 (9P) is a lightweight filesystem protocol built into Windows HCS over HvSocket. It mounts host folders inside a VM without opening network ports.

[^impersonation]: Windows caller impersonation lets a privileged service thread adopt the calling user's security token temporarily. Host file reads and writes then obey the caller's exact NTFS permissions.

[^unc]: UNC (Universal Naming Convention) is the Windows syntax (`\\server\share`) for referencing remote network shares on another computer.

[^ads]: NTFS Alternate Data Streams (ADS) are secondary named data forks attached via colon syntax (such as `file.txt:hidden`). Rejecting them prevents hidden payload smuggling during file copies.

[^reparse]: Windows reparse points are filesystem tags used by symbolic links, directory junctions, and mount points. Opening pinned handles without following them defeats path-redirection and swap attacks.

[^session0]: Session 0 is the isolated non-interactive Windows login session reserved for system services since Windows Vista. It stays separate from interactive user sessions (Session 1 and above).

[^pid]: PID (Process Identifier) is the numeric identifier assigned by the Windows kernel to an active process.

[^vmrs]: `.vmrs` (Virtual Machine Runtime State) is the native Hyper-V file format storing saved VM memory and device state across hibernation and resume cycles.

[^uiaccess]: `UIAccess` (`TokenUIAccess`) is a special Windows token attribute allowing assistive or automation tools to bypass UIPI and interact with higher-integrity windows such as UAC prompts.

[^uipi]: UIPI (User Interface Privilege Isolation) is a Windows security boundary blocking lower-integrity processes from sending window messages or input to higher-integrity windows.

[^consent]: `consent.exe` (`%SystemRoot%\System32\consent.exe`) is the canonical Windows executable launched by the Application Information service under `NT AUTHORITY\SYSTEM` to display authentic UAC prompts.

[^uia]: Windows UI Automation (UIA) is Microsoft's built-in accessibility and programmatic UI inspection framework. It exposes live control trees, properties, and invocation patterns across Win32 and XAML apps.

[^som]: Set-of-Marks overlays compact numbered bounding boxes onto interactive controls in a screenshot. Visual agents use those numbers to pair pixel regions with structured element references.

[^sid]: SID (Security Identifier) is an immutable Windows security principal identifier. `S-1-5-18` uniquely identifies `NT AUTHORITY\SYSTEM` across every Windows edition and language.

[^sechangenotify]: `SeChangeNotifyPrivilege` is the minimal Windows privilege needed for path traversal checks. Pairing it with `SE_PRIVILEGE_REMOVED` deletes all other privileges from a token permanently.

[^winlogon]: `Winlogon` (`winsta0\Winlogon`) is the isolated Windows Secure Desktop used for sign-in screens and default UAC prompts. Standard apps on `winsta0\default` cannot observe or drive it.

[^com]: COM (Component Object Model) is Microsoft's binary interface standard underpinning Windows shell and accessibility frameworks, including UI Automation single-threaded apartment calls.

[^credux]: `CredUX` is the modern Windows 11 XAML credential and UAC dialog host (`Credential Dialog Xaml Host`). It exposes locale-independent automation IDs alongside classic Win32 `#32770` dialogs.

[^hwnd]: HWND (Window Handle) is the kernel-managed Win32 handle that uniquely identifies an active window instance on a Windows desktop.
