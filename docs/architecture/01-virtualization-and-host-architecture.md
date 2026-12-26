**English** | [简体中文](01-virtualization-and-host-architecture.zh-CN.md) | [Architecture Index](README.md)

# Chapter 1: Virtualization foundation and host architecture

## 1. Hardware virtualization and the Windows HCS interface

Modern x64 processors include hardware virtualization extensions, Intel VT-x[^vtx] and AMD-V[^amdv], that add a privileged execution mode beneath the operating system kernel. A Hypervisor[^hypervisor] runs in that mode to schedule virtual processors and mediate hardware access across isolated partitions. Processors divide system memory in silicon through Second Level Address Translation (SLAT)[^slat]. Intel names this mechanism Extended Page Tables (EPT), while AMD names it Nested Page Tables (NPT). SLAT inserts a hardware-managed translation layer between guest physical addresses and host physical RAM.

Each Sandvisor sandbox runs an independent Windows 11 kernel inside its own SLAT-bounded memory partition. Even if untrusted software gains administrator rights or exploits a guest kernel flaw, the processor blocks access to host RAM and host kernel structures.

Windows 11 exposes three public user-mode programming interfaces above the Hyper-V virtualization engine. At the lowest layer, the Windows Hypervisor Platform (WHP)[^whp] provides raw virtual processors and memory page mappings. Running a full Windows guest directly on WHP requires building custom firmware, virtual storage controllers, paravirtualized network adapters, and synthetic bus devices independently. At the highest layer, the legacy Hyper-V Windows Management Instrumentation (WMI)[^wmi] interface targets server administration. Hyper-V WMI excludes Windows 11 Home editions and stores machine definitions in opaque system directories managed by server tools.

Between those layers sit the Host Compute System (HCS)[^hcs] and Host Compute Network (HCN)[^hcn] interfaces. Microsoft built HCS and HCN to power lightweight modern virtualization features on Windows 11, including WSL 2[^wsl2] and Windows Sandbox[^wsb]. HCS accepts declarative JSON documents defining virtual processor counts, memory limits, virtual disks, graphics assignment, and cross-boundary socket tables. HCN configures virtual switches, address translation gateways, and network endpoint policies in the same declarative format.

Sandvisor builds directly on HCS and HCN with no custom host kernel drivers. Compute isolation, virtual disk attachment, and host packet filtering rely on built-in Windows platform components maintained alongside the operating system. GPU Paravirtualization (GPU-PV)[^gpupv] and inter-partition transport over VMBus[^vmbus] use the same built-in platform stack.

Choosing HCS and HCN also broadens host operating system compatibility. Both interfaces require only the optional Virtual Machine Platform[^vmp] feature, which Windows 11 includes across Home, Pro, Enterprise, and Education editions. Workstations running Windows 11 Home can run hardware-isolated sandboxes without installing the full Hyper-V management role.

That partial feature configuration introduces a Windows platform gap. When Virtual Machine Platform is enabled without the full Hyper-V role, Windows omits a local virtualization service certificate from the local machine certificate store. Windows runs Hyper-V and HCS worker processes under the built-in `NT VIRTUAL MACHINE\Virtual Machines` group identity. Without that certificate and private-key read permission for that group, worker processes cannot open the certificate and initial HCS virtual machine boots fail. At startup, the Sandvisor background service checks the local machine certificate store for a valid virtualization service certificate. When the certificate is missing or near expiration, the service provisions a local certificate automatically. It also ensures private-key read access for `NT VIRTUAL MACHINE\Virtual Machines` on both existing valid certificates and newly created ones. Windows 11 Home hosts therefore boot as reliably as Pro and Enterprise systems.

Host edition flexibility does not apply to the guest operating system image. Guest virtual machines require Windows 11 x64 Pro, Enterprise, or Education. Windows 11 Home guest images omit the built-in Remote Desktop service needed for Remote Applications Integrated Locally (RAIL)[^rail] window projection.

## 2. Host privilege separation and UIPI compatibility

Creating HCS compute systems, attaching VHDX[^vhdx] virtual disks, and configuring HCN virtual switches require administrator or `LocalSystem` privileges. Installing host kernel Windows Filtering Platform (WFP)[^wfp] rules requires the same privileges. Granting those privileges to the desktop application itself produces two immediate failures on Windows 11.

First, Windows User Account Control (UAC)[^uac] prompts the user for administrative approval on every launch. Second, Windows enforces User Interface Privilege Isolation (UIPI)[^uipi] across integrity levels. File Explorer runs at standard medium integrity under the interactive user's token. Windows therefore drops drag-and-drop and window messages sent from File Explorer to a high-integrity elevated window. Running the desktop UI elevated would break File Explorer drag-and-drop and expose graphical rendering parsers to administrative privileges.

Sandvisor avoids both problems by running every interactive surface as a standard user at medium integrity. The resident tray host, desktop management interface, per-sandbox window workers, File Explorer shell extension, and `sandvisor` CLI all run under the user's standard account. Drag-and-drop from File Explorer works natively because both processes share medium integrity.

A single Windows background service running as `LocalSystem` owns the privileged control plane on the host. That service handles virtualization lifecycles, storage chain mutations, network switches, and kernel firewall rules. It also manages the standby pool, telemetry persistence, and host state-file writes. Standard-user processes never read or write host state files directly.

Every standard-user component sends control requests to the background service over an authenticated local Named Pipe[^namedpipe]. On signed releases, the service verifies the client binary's Authenticode[^authenticode] signature, certificate thumbprint, installation path, and executable allowlist offline before evaluating permissions. The service then reads the caller's kernel-verified Security Identifier (SID)[^sid] to enforce two authorization tiers. Standard users launch and manage their own sandboxes with no UAC prompts, while per-SID ownership isolates users on shared workstations. Machine-wide administrative actions include base image import, template edits, machine settings, and cross-user sandbox control. Those actions require an elevated administrator token or a short-lived, memory-only UAC administrator lease bound to the caller's Process Identifier (PID)[^pid] and creation time.

## 3. Process lifetime split: thin Win32 tray host, on-demand UI, and isolated window workers

Standard-user host processes face two separate engineering pressures: idle memory overhead and fault isolation across active sandbox sessions. Cross-platform GPU-accelerated UI frameworks built on Skia[^skia] and Direct3D deliver responsive layouts. Keeping a full rendering stack resident while minimized to the system tray, however, holds substantial RAM and video memory continuously. Hosting Remote Desktop Protocol (RDP)[^rdp] clients inside the main dashboard process creates a second hazard. RDP Component Object Model (COM)[^com] hooks run inside the host process and can interfere with the dashboard's taskbar identity. Coupling them also ties the survival of every open sandbox window to the management window.

Every Sandvisor binary compiles with .NET 10 Native AOT[^nativeaot] to avoid preinstalled runtime dependencies. Within host user space, Sandvisor splits its desktop executable into three distinct process roles selected at startup.

In default tray mode, the executable runs as a resident pure-Win32 tray host. It loads no cross-platform UI framework, Skia, or GPU libraries, holding roughly 10 MB of resident RAM and near-zero idle CPU. It handles single-instance activation and batches rapid File Explorer multi-file launches. It also presents native Desktop Window Manager (DWM)[^dwm] rounded tray menus and a hover-triggered or click-pinned Win32 status flyout for live sandbox control. Finally, it delivers Windows Runtime (WinRT)[^winrt] progress and update notifications, runs periodic update checks, and supervises every active window worker.

When the user opens the management window, the tray host spawns an on-demand desktop UI child process. Both processes communicate over a random Globally Unique Identifier (GUID)[^guid] local bridge pipe. The tray host restricts bridge connections to the current user's SID, the spawned child PID, and a matching signature on signed builds. Before creating the main window, the UI child fetches a single-round-trip startup snapshot over that bridge under a 300 ms timeout. The snapshot carries saved window bounds and visual preferences covering theme, language, Mica[^mica], and animations. It also supplies active RAIL window counts, worker PIDs, updater state, and the tray host's cached service snapshot. During the session, the bridge continues synchronizing window geometry, notifications, and user preferences.

Before constructing controls, the UI child applies theme and locale immediately. That pre-hydration eliminates cold-start blank frames and redraw flicker without keeping a UI framework resident. It validates saved window coordinates against visible monitor working areas, accepting Windows 11 left-snapped `-8px` resize margins and centering the window if off-screen. Next, it races a live service status query against a 150 ms pre-show budget before calling `Show()`. The first frame therefore opens populated even when the background service is busy or offline. Unverified cached settings cannot write back to the service or overwrite CLI debug logging before a live query succeeds. Closing the management window revokes any active UAC administrator lease and terminates the UI child process completely. The operating system reclaims all UI framework and GPU memory immediately while active sandboxes keep running under the tray host.

Borderless custom-chrome windows normally strip Win32 `WS_CAPTION` and `WS_SYSMENU` styles, which disables Windows 11 DWM open, close, minimize, restore, and snap animations. Across its desktop app and installer windows, Sandvisor retains both styles while extending the client area behind empty drawn decorations. Explicit `WM_NCHITTEST` hit-test roles separate title-bar drag regions from client controls, so Windows 11 renders native rounded frames and DWM transitions intact.

Each running sandbox receives its own isolated RAIL window worker supervised by the tray host. In seamless window mode, this out-of-process worker runs on a pure-Win32 Single-Threaded Apartment (STA)[^sta] message dispatcher and loads no UI framework libraries. Before initializing the RDP client, the worker assigns a per-sandbox `AppUserModelID`[^aumid]. Windows then groups that sandbox's projected windows on the taskbar separately from both the management window and other sandboxes. Each worker connects exclusively to a peer-verified local loopback bridge exposed by the background service.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    T["1. Thin Win32 tray host (no UI framework or GPU)"] -->|"2. Random-GUID bridge pipe (SID, child PID, signature)"| U["3. On-demand UI child (exits on close)"]
    T -->|"4. Worker supervision"| R["5. Isolated RAIL workers (one per sandbox)"]
    T -->|"WinRT COM ABI"| N["6. Native AOT WinRT notifications"]
    T -->|"Signed Named Pipe"| S["7. Privileged LocalSystem service"]
    U -->|"Pooled signed Named Pipe"| S
    R -->|"Peer-verified loopback bridge"| S
```

Figure 1 shows the three user-space host roles and their authenticated paths to the background service:

1. The resident Win32 tray host stays lightweight with no UI framework or GPU libraries, coordinating activation, tray controls, and background checks.
2. A random-GUID bridge pipe links the tray host to its single UI child after verifying SID, child PID, and signature. It also delivers the pre-show startup snapshot.
3. The on-demand UI child hydrates preferences and cached state before calling `Show()`. On close, it revokes active UAC leases and exits to release UI memory.
4. Out-of-process worker supervision isolates running sandboxes from the management window so opening or closing the dashboard never disrupts active applications.
5. Each RAIL worker runs one sandbox on a pure-Win32 STA dispatcher with a dedicated `AppUserModelID` for separate taskbar grouping.
6. Native AOT WinRT bindings deliver Windows 11 launch progress and update notifications directly from the standard-user tray host.
7. All three user-space roles reach virtualization, storage, networking, and host state exclusively through the `LocalSystem` service over authenticated local channels.

Table 1: Privilege-separated architectural components across host and guest

| Component | Execution context | Primary responsibilities |
| :--- | :--- | :--- |
| Thin Win32 tray host | Host standard user (resident) | Single-instance activation, DWM tray menu, Win32 status flyout, Explorer multi-file batching, WinRT notifications, update checks, and RAIL worker supervision |
| On-demand desktop UI | Host standard user (exits on close) | Interactive management workspace rendering, local WinGet[^winget] index queries, behavior inspection views, configuration requests, and UAC lease revocation on close |
| Isolated RAIL window worker | Host standard user (one per sandbox) | Pure-Win32 STA RDP client hosting, per-sandbox `AppUserModelID` grouping, paired High-DPI scaling, mouse-warp blocking, and DWM security borders |
| Shell extension and `sandvisor` CLI | Host standard user | Signed sparse MSIX[^msix] File Explorer top-level menu in `ShellExt\` and standalone CLI for lifecycle control, headless `exec`, file copy, and GUI automation |
| Background control service | Host `LocalSystem` service | Authenticated two-gate Named Pipe server, caller-impersonated file I/O, HCS, HCN, and WFP control, VHDX and GPU driver cache orchestration, Warm Standby, SQLite[^sqlite] telemetry ingestion, and update staging |
| Guest agent service | Guest `LocalSystem` service | Per-template randomized service handling `SVA1` mutual HvSocket[^hvsocket] authentication, Plan 9[^plan9] and GPU mounts, VPN multiplexing, kernel ETW[^etw], headless execution, GUI helpers, and privileged Job Object[^jobobject] tracking |
| Standalone installer and updater | Host administrator (on demand) | Non-blocking Windows 11 installation, hardened DLL search paths, Windows Restart Manager[^restartmanager] `dllhost.exe` lock release, rollback-safe upgrades, and synchronous silent uninstallation |

## 4. Windows 11 sparse MSIX shell integration and target lifecycle

Windows 11 redesigned the File Explorer context menu and moved legacy registry shell extensions behind the secondary "Show more options" submenu. Top-level menu integration requires a signed MSIX package identity implementing the `IExplorerCommand` COM interface.

Sandvisor distributes as a classic Win32 desktop installer without running its host executables inside an AppContainer[^appcontainer]. It therefore registers its File Explorer integration exclusively as a signed MSIX sparse package with an external location. Sandvisor places that external location inside a dedicated `ShellExt\` subfolder away from the main installation directory. Isolating the shell extension keeps the install layout orderly and confines file locks held by the COM surrogate (`dllhost.exe`) to one subfolder. During upgrades and removal, the installer queries Windows Restart Manager to release `dllhost.exe` locks on the shell extension DLL. File Explorer keeps running without a restart, so open desktop folder windows stay intact.

File Explorer selections pass through the shell extension dynamically across single files, folders, multi-file sets, and mixed selections. Small selections pass inline on the child process command line. Large multi-file selections exceed Windows command-line length limits, so the extension writes them to a temporary UTF-8 paths file in local app data. Before writing that file, the extension checks the Sandvisor and temporary directories under local app data for an NTFS Reparse Point[^reparsepoint]. When rapid activations arrive from File Explorer, the resident tray host merges them within a short batching window into one sandbox launch. Launches started while the management window is closed run in the background. Native AOT WinRT App Notifications report live progress for virtual machine setup, file transfer, and app startup. Those notifications support direct cancellation and dismiss automatically once the first sandbox window appears and takes focus.

Determining when an ephemeral sandbox has finished its task requires more than monitoring a single process identifier. Many Windows installers are short-lived bootstrappers that extract a secondary setup binary into a temporary directory and exit immediately. Documents, archives, and MSIX packages activate through Windows shell verbs and out-of-process application brokers. Execution then moves to a host process outside the original launcher's direct child tree. Watching only the first PID would shut down the sandbox while the real application or setup wizard remained active.

Inside the guest, Sandvisor routes each target by file type. Standard executables start suspended, join the sandbox's Windows Job Object and behavior monitoring scope before their first instruction executes, and then resume. Batch scripts, PowerShell scripts, and `.msi` packages invoke their canonical system interpreters directly. Folders open in a dedicated File Explorer instance. Documents, archives, and packaged apps activate through Windows shell verbs and retry with elevation when an executable requires administrator privileges. Windows blocks medium-integrity processes from opening elevated processes with Job-assignment rights. The standard-privilege launcher therefore hands elevated targets to the guest `LocalSystem` service, which attaches them to a separate privileged Job Object.

Ephemeral exit detection fuses three live signals evaluated continuously inside the guest. The standard-user Job Object tracks active standard user processes. The privileged Job Object managed by the guest `LocalSystem` service tracks UAC-elevated installers and their descendant trees. Desktop enumeration counts visible or minimized top-level user windows to catch shell-opened editors and brokered MSIX apps outside the initial Job Object. Headless commands started through `sandvisor exec` use a separate counter. Active command execution therefore pauses ephemeral teardown without interfering with graphical window tracking.

Short bounded grace periods cover normal Windows activation transitions without letting stray background helpers hold a disposable sandbox open forever. A brief startup grace window covers shell verb handoffs and fast-exiting launcher stubs before an initial user window appears. After at least one user window has appeared and every visible or minimized window later closes, a brief remnant grace period starts. That period lets background helper processes such as browser crash handlers or WebView2 workers settle before shutdown. Windows minimized to the taskbar keep the session active.

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant U as User and File Explorer
    participant C as Shell Extension, Tray Host, UI, or CLI
    participant S as Background Service (LocalSystem)
    participant H as HCS, HCN, Static WFP, Virtual Disk
    participant G as Guest Agent and Remote Desktop
    participant R as Isolated RAIL Window Worker

    U->>C: Right-click, drop, or run target items
    C->>S: Send launch request over signed Named Pipe
    S->>H: Claim standby VM or prepare LUN 0/1 VHDX and network
    S->>G: Bootstrap SVA1 session key and hot-plug GPU if enabled
    S->>G: Deliver files, attach Plan 9 shares, and launch target
    R->>S: Connect to peer-verified loopback bridge for RAIL session
    S-->>G: Relay encrypted RAIL display stream and ingest ETW telemetry
    G-->>R: Present native app windows, UAC prompts, and color borders
    Note over G: Fuse standard Job Object, privileged Job Object, user windows, and exec jobs
    G->>S: Report session exit after all signals and grace periods clear
    S->>H: Shut down VM, run optional offline VHDX diff, clean ephemeral disks
```

Figure 2 traces the ten steps from target launch through ephemeral teardown or persistent shutdown:

1. The user launches one or more targets from File Explorer, the desktop interface, or the `sandvisor` CLI. Large File Explorer selections pass through a temporary paths file, and rapid activations merge inside the tray host's batching window.
2. The standard-user client sends target paths, per-item delivery modes, lifecycle settings, network policy, and launch overrides to the `LocalSystem` service over the signed Named Pipe.
3. For matching ephemeral launches, the service immediately claims a paused Warm Standby virtual machine. A match checks template, network mode, graphics settings (including driver hash), compute quotas, and caller SID when session-primed. Otherwise, the service derives a fresh Logical Unit Number (LUN)[^lun] 0 differencing VHDX disk and attaches a read-only LUN 1 driver leaf when GPU-PV is enabled. It then configures HCN and static WFP network rules and boots the virtual machine through HCS.
4. On cold boots, the service sends a random 256-bit per-boot session key via a write-once bootstrap command before user code runs. That key activates `SVA1` mutual HMAC-SHA256[^hmac] authentication across every HvSocket stream. When GPU-PV is enabled, the guest mounts its LUN 1 driver volume and receives a deferred graphics hot-plug.
5. Once the guest user profile is ready, the service delivers host items according to each item's configured mode. It streams isolated copies over HvSocket, exposes read-only single files through Virtual Plan 9, or mounts caller-authenticated Plan 9 folders. Standard executables start suspended, enter the Job Object and monitoring scope, and then resume.
6. The tray host starts or reuses the sandbox's isolated RAIL window worker. That worker connects to the service's peer-verified local loopback bridge and signs silently into the guest Remote Desktop session inside a hidden Win32 window.
7. The service relays encrypted RAIL display frames and user input over authenticated HvSocket while recording kernel ETW telemetry in the sandbox's SQLite database.
8. Sandboxed applications and interactive guest UAC dialogs appear directly on the host desktop with color-coded DWM security borders. Any active WinRT launch progress notification dismisses automatically once the first sandbox window takes focus.
9. Inside the guest, exit detection monitors standard and privileged Job Objects, visible or minimized user windows, and active headless `exec` jobs. Once all tracked signals and brief transition grace periods clear, the guest agent reports session exit to the host service.
10. The background service shuts down the virtual machine and runs optional sequential read-only offline VHDX verification to confirm persisted Artifacts. It deletes any LUN 1 driver leaf disk. Finally, it deletes the ephemeral LUN 0 disk or keeps the persistent workspace disk for future sessions.

Index: [Architecture Index](README.md) | Next: [Chapter 2: Virtual storage, immutable templates, and headless software management](02-storage-templates-and-software-store.md)

## Terminology notes

[^vtx]: Intel VT-x is Intel's x64 processor hardware virtualization extension that enables a hypervisor to execute isolated guest operating systems directly on physical CPU cores.

[^amdv]: AMD-V is AMD's x64 processor hardware virtualization extension that delivers hardware-assisted guest execution and partition isolation equivalent to Intel VT-x.

[^hypervisor]: A Hypervisor is a low-level virtualization layer running beneath the operating system that schedules physical processor cores and isolates memory across independent virtual machines.

[^slat]: SLAT (Second Level Address Translation, implemented as Intel EPT and AMD NPT) is a processor hardware feature mapping guest physical addresses to host physical RAM so a virtual machine cannot read or modify host memory.

[^whp]: WHP (Windows Hypervisor Platform) is the lowest-level public Windows user-mode virtualization API exposing raw virtual CPU execution and memory mapping without built-in device emulation.

[^wmi]: WMI (Windows Management Instrumentation) is the legacy Windows system management interface used by traditional Hyper-V administrative tools and absent on Windows 11 Home hosts.

[^hcs]: HCS (Host Compute System) is the modern Windows virtualization API that creates and manages virtual machines and containers through declarative JSON documents.

[^hcn]: HCN (Host Compute Network) is the companion Windows virtual networking API for configuring virtual switches, address translation gateways, network endpoints, and port access policies.

[^wsl2]: WSL 2 (Windows Subsystem for Linux 2) is Microsoft's Linux subsystem on Windows built on lightweight HCS and HCN virtual machines.

[^wsb]: Windows Sandbox is the built-in disposable desktop environment in Windows 11 Pro and Enterprise built on HCS without persistent workspace support.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows display driver capability that lets the host and virtual machines share a physical GPU for Direct3D rendering and hardware video encoding.

[^vmbus]: VMBus is the high-speed synthetic communication bus connecting the host partition and isolated virtual machines in Hyper-V for storage, networking, graphics, and sockets.

[^vmp]: Virtual Machine Platform is an optional built-in Windows 11 feature that enables HCS virtualization across Windows 11 Home, Pro, Enterprise, and Education hosts.

[^rail]: RAIL (Remote Applications Integrated Locally) is a Remote Desktop Protocol extension that projects individual guest application windows onto the host desktop without a nested desktop frame.

[^vhdx]: VHDX (Hyper-V Virtual Hard Disk v2) is the native Windows virtual disk format supporting resilient metadata logs and Copy-on-Write parent-child differencing chains.

[^wfp]: WFP (Windows Filtering Platform) is the built-in Windows host kernel packet filtering framework used in static session mode to drop prohibited sandbox network traffic before address translation.

[^uac]: UAC (User Account Control) is the Windows privilege elevation mechanism that prompts the user before a program executes with administrative rights.

[^uipi]: UIPI (User Interface Privilege Isolation) is a Windows security boundary that blocks standard medium-integrity processes such as File Explorer from sending drag-and-drop or window messages to high-integrity elevated windows.

[^namedpipe]: A Named Pipe is a built-in Windows local inter-process communication channel supporting bidirectional streams, kernel-verified caller identity, and security token impersonation.

[^authenticode]: Authenticode is Microsoft's digital code-signing format for attaching cryptographically verifiable publisher signatures to Windows executables, DLLs, and packages.

[^sid]: SID (Security Identifier) is a unique identifier assigned by Windows to every user account, security group, and logon session for ownership and access control verification.

[^pid]: PID (Process Identifier) is the numeric identifier assigned by the Windows kernel to a running process.

[^skia]: Skia is a cross-platform 2D graphics rendering library used by modern desktop UI frameworks to draw hardware-accelerated interfaces.

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's protocol for streaming display surfaces, keyboard and mouse input, clipboard data, audio, and device redirection across sessions.

[^com]: COM (Component Object Model) is Microsoft's binary interface standard used by Windows Shell extensions, WinRT APIs, and the Windows Remote Desktop client control.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) compiles .NET binaries directly into standalone native machine code with no runtime JIT compiler or preinstalled .NET runtime dependency.

[^dwm]: DWM (Desktop Window Manager) is the Windows desktop compositor responsible for window frames, rounded popup menus, and exact visible window bounds without drop-shadow margins.

[^winrt]: WinRT (Windows Runtime) is Microsoft's COM-based modern Windows API platform invoked through Native AOT bindings to present Windows 11 App Notifications.

[^guid]: GUID (Globally Unique Identifier) is a 128-bit unique identifier used by Windows to distinguish local bridge pipes, partitions, and Hyper-V endpoints without collisions.

[^mica]: Mica is a Windows 11 translucent window backdrop material rendered by DWM that samples the user's desktop wallpaper subtly behind application frames.

[^sta]: STA (Single-Threaded Apartment) is a Windows COM threading model required by Win32 UI windows and COM controls such as the Windows Remote Desktop client.

[^aumid]: `AppUserModelID` (Application User Model ID) is a Windows Shell process identifier that controls how the Windows taskbar groups windows belonging to separate applications or sandbox workers.

[^winget]: WinGet (Windows Package Manager) is Microsoft's official package manager for discovering, installing, and updating Windows desktop software from the community repository.

[^msix]: MSIX is Microsoft's modern Windows packaging format supporting sparse packages with an external location for registering native Windows 11 top-level File Explorer context menus.

[^sqlite]: SQLite is an embedded relational database engine used by Sandvisor to store per-sandbox behavior telemetry and read local package indexes.

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream channel running directly over VMBus without TCP/IP or a virtual network adapter, carrying control, display, file transfer, VPN, and telemetry traffic.

[^plan9]: Plan 9 (9P) is a lightweight filesystem protocol built into Windows HCS over HvSocket to share host files and folders into virtual machines without opening network ports.

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows kernel tracing framework used inside the sandbox to capture process, file, registry, and network activity.

[^jobobject]: A Job Object is a Windows kernel process container that groups a root process with all descendants it creates so Sandvisor can track or terminate entire process trees reliably.

[^restartmanager]: Windows Restart Manager is a built-in operating system service that identifies processes locking files slated for upgrade or removal, letting the installer release `dllhost.exe` without restarting File Explorer.

[^appcontainer]: AppContainer is a Windows process isolation environment used by packaged applications; sparse MSIX packages let classic desktop applications integrate with Windows 11 Shell APIs without running inside an AppContainer.

[^reparsepoint]: An NTFS Reparse Point is a filesystem attribute used by symbolic links, directory junctions, and mount points; Sandvisor checks directory segments against reparse points to prevent path traversal.

[^lun]: LUN (Logical Unit Number) identifies an individual virtual disk on a virtual SCSI controller; Sandvisor attaches the operating system disk on LUN 0 and optional GPU driver cache disks on LUN 1.

[^hmac]: HMAC-SHA256 is a keyed cryptographic message authentication code used in Sandvisor's `SVA1` per-boot mutual HvSocket authentication handshake.
