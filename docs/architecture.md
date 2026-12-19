**English** | [简体中文](architecture.zh-CN.md)

# Sandvisor technical architecture specification

Version: 1.3
Target platform: Windows 11 x64
Core technologies: .NET 10 Native AOT, Avalonia, Sandvisor.UI, Windows HCS, Windows HCN, Static WFP, VHDX, GPU-PV, RDP RAIL, Mutual HvSocket Auth, Kernel ETW, SQLite WAL, WinRT App Notifications

## 1. Overview and design goals

Running an unverified installer, auditing an unfamiliar code repository, or isolating a background commercial client on a daily workstation carries clear risks. Unwanted software can alter system configuration, read personal credentials, or probe local network devices. Traditional desktop isolation tools follow two main paths. File and registry filter drivers intercept system calls inside the host operating system kernel and redirect writes to a private directory. They start quickly, yet maintaining signed host kernel drivers is costly, and any host kernel vulnerability still affects the shared operating system. Full desktop virtual machines separate the kernel through hardware virtualization, yet they require managing a nested desktop window, manual file transfers, and separate forensic tools.

Sandvisor combines hardware-virtualized isolation, native Windows application windows, opt-in paravirtualized graphics acceleration, and operating-system-level behavior monitoring in one desktop system. Users right-click an executable, installer, archive, document, or folder in File Explorer, or drag it onto the desktop window, to run it inside a complete Windows 11 virtual machine that supports both user-mode applications and kernel-mode drivers. Running applications appear directly on the Windows 11 desktop as independent top-level windows without a nested virtual desktop. Inside the sandbox, operating system tracing records process creation, file modifications, registry changes, and network connections for live and post-run inspection.

Each sandbox supports two lifecycle modes. An ephemeral sandbox shuts down automatically after the target application and all of its child processes exit, then deletes the differencing disk created for that session. A persistent sandbox preserves installed software, configuration changes, and working files across restarts, and supports read-only snapshots, fast rollback, saved memory states, and offline disk compaction. A Windows 11 Fluent desktop interface brings together decoupled base image and software template setup, per-sandbox hardware, graphics, device, and network profiles, a behavior inspector, multi-component diagnostics, automatic updates, and activity history.

Five engineering principles guide the architecture. First, Sandvisor installs zero custom kernel drivers on the host operating system. Virtualization, crash-surviving packet filtering, virtual storage, cross-boundary transport, graphics paravirtualization, native notifications, and behavior monitoring all rely on built-in Windows platform interfaces. Second, virtual machines separate pure immutable operating system base images from randomized software templates and per-VM differencing disks, keeping finalized base images reusable across major component upgrades while staging host graphics drivers through a separate read-only cache disk chain with zero offline mounting of active OS disks. Third, host user-space processes split cleanly by resource and failure boundary: a zero-framework Win32 tray host stays resident at minimal memory and zero idle CPU, spawning the Avalonia desktop interface only while open and isolating each running sandbox's windows inside a dedicated native hidden Win32 window worker. Fourth, trust boundaries enforce defense in depth on both sides of the hypervisor: signed two-gate Named Pipe authorization and caller-impersonated file I/O protect the host control plane, while per-boot mutual cryptographic authentication protects every cross-boundary channel and strict resource bounds guard against guest-to-host denial of service. Fifth, every component builds as a standalone native binary with dual-channel verified automatic updates, reversible in-place upgrades, and redacted multi-component diagnostics. Table 1 summarizes these core architectural choices.

Table 1: Core architectural decisions

| Architectural area | Selected approach | Rationale |
| :--- | :--- | :--- |
| Isolation boundary | Hardware virtualization (Hyper-V architecture) | Runs a complete Windows kernel and memory space per sandbox supporting both user-mode apps and kernel-mode drivers without custom host kernel drivers |
| Host OS support | Windows 11 x64 Home, Pro, Enterprise, or Education | Depends only on the built-in Virtual Machine Platform feature, removing the full Hyper-V role requirement |
| Guest OS image | Windows 11 x64 Pro, Enterprise, or Education | Seamless application windows require the built-in Remote Desktop service absent in Home editions |
| Virtual storage model | Pure immutable OS base image, randomized templates, LUN 0 OS diffs, and per-VM LUN 1 GPU driver diffs | Keeps base images permanently reusable across upgrades while sharing host GPU drivers across concurrent VMs without multi-attach lock conflicts |
| Host and guest trust boundaries | Signed two-gate Named Pipe IPC, process-bound UAC leases, caller-impersonated I/O, and per-boot mutual HvSocket authentication | Keeps desktop interaction at standard privileges with per-user isolation while cryptographically authenticating every cross-boundary control, display, and VPN channel |
| Window presentation and graphics | Dedicated per-sandbox RDP RAIL worker in a cloaked Win32 container over HvSocket, with opt-in list-mode GPU-PV | Projects guest apps and elevation prompts as native top-level windows without mixed-DPI scrollbar drift and accelerates graphics on demand with clean software fallback |
| Network isolation | HCN virtual switch with crash-surviving static kernel WFP rules, live host IP tracking, and adapter-free HvSocket VPN tunnel | Blocks host, private LAN, CGNAT, IPv6 ULA, NAT64, and peer sandbox traffic before NAT even across service crashes, or pins guest egress strictly to a host VPN adapter |
| Behavior monitoring and DoS bounds | Kernel-filtered ETW collection, per-sandbox SQLite WAL with idle eviction, PNG header checks, and bounded offline VHDX diff | Captures process trees, cross-process provenance, Artifacts, persistence keys, and DNS domains while preventing decompression bombs and unbounded host disk reads |
| Desktop shell and updates | Thin Win32 tray host, on-demand Avalonia UI (`Sandvisor.UI`), Native AOT WinRT toasts, and dual-channel verified auto-updates | Holds near-zero idle memory and CPU when closed, renders adaptive top-bar status and Win11 progress notifications, and delivers rollback-safe signed updates |
| Diagnostics and deployment | .NET 10 Native AOT, separated rolling logs, Windows Event Log capture, and ephemeral HMAC export redaction | Eliminates runtime prerequisites, bundles offline guest runtimes, supports four UI languages, and exports correlation-preserving redacted support archives |

## 2. Virtualization foundation and system architecture

Modern processors include hardware virtualization extensions that allow a Hypervisor[^hypervisor] to run beneath the operating system. Using hardware Second Level Address Translation (SLAT)[^slat], the Hypervisor divides physical memory into isolated address spaces. Each sandbox runs a complete guest Windows kernel inside its own address space. Even when a program obtains administrator privileges inside the sandbox, hardware memory isolation prevents it from reading host memory or accessing host kernel objects.

Windows 11 exposes three public user-mode interfaces to this virtualization stack. At the lowest level, the Windows Hypervisor Platform (WHP)[^whp] provides virtual processor execution and memory page mapping primitives, requiring callers to implement firmware boot, interrupt controllers, virtual disks, and virtual network devices themselves. At the highest level, the Hyper-V WMI[^wmi] management interface targets traditional Hyper-V Manager deployments, restricts hosts to Pro or higher editions, and stores configuration in opaque system directories.

Between those extremes sit the Host Compute System (HCS)[^hcs] and Host Compute Network (HCN)[^hcn] interfaces, which also power WSL 2[^wsl2] and Windows Sandbox[^wsb]. HCS accepts structured configuration documents describing virtual processors, memory, storage, graphics devices, and communication channels. HCN defines virtual switches, network address translation gateways, and network endpoints through matching structured policies. Building on HCS and HCN lets Sandvisor drive the full virtual machine lifecycle through declarative configuration while relying on the virtualization engine maintained by Microsoft.

HCS and HCN require only the optional Virtual Machine Platform[^vmp] feature on the host, which is available on Windows 11 Home as well as Pro editions. Devices that enable Virtual Machine Platform without the full Hyper-V management role lack a local virtualization service certificate by default. During startup initialization, the Sandvisor background service checks for this certificate and provisions it automatically so Windows 11 Home hosts can boot sandboxes reliably.

Privilege boundaries and idle resource efficiency shape the host process layout. Creating virtual machines, configuring HCN endpoints, and registering kernel firewall filters require system administrator privileges. On modern Windows 11 builds, even standard accounts belonging to the local Hyper-V Administrators group are denied permission to create HCN endpoints directly. Calling these interfaces from the desktop application would trigger repeated User Account Control (UAC)[^uac] prompts on every launch. Sandvisor separates user interaction from privileged control by running all user-facing components under standard user privileges while delegating virtualization, storage, networking, and update staging to a background system service. Both sides communicate over a local Named Pipe[^namedpipe] protected by a two-gate host trust boundary. On Authenticode[^authenticode]-signed official releases, the service verifies the connecting executable's digital signature offline, checks that its certificate thumbprint matches the service binary, and restricts connections to allowlisted executables in the same installation directory. Next, the service verifies the caller's Security Identifier (SID)[^sid] and enforces two-tier authorization: standard users view and control only their own sandboxes, while machine-wide actions require an elevated administrator token or a short-lived, memory-only, process-bound UAC administrator session lease.

Inside host user space, Sandvisor further splits background residency from rich graphical rendering. A lightweight native Win32 tray host stays resident with zero UI-framework or GPU assemblies loaded, owning the system tray icon, native Win11 progress toast notifications, update coordination, and RAIL worker supervision. When the user opens the management window, the tray host spawns an on-demand Avalonia desktop process built on the standalone `Sandvisor.UI` design system and links to it over a single-instance, PID-bound local bridge pipe. Closing the main window exits the UI process completely, releasing all graphical memory while keeping running sandbox windows alive.

![Figure 1 Sandvisor layered system architecture](assets/fig1-system-architecture.svg)

Figure 1 shows the complete layered architecture from user-space desktop entry points down to the isolated virtual machine:

1. The File Explorer context menu integrates exclusively through a signed Windows 11 MSIX[^msix] sparse package shell extension placed in the top-level menu. When a user launches one or more selected items, the extension invokes the desktop executable directly with zero console window flash; the resident tray host batches multi-file arguments over a brief window and executes launches silently with native Windows 11 progress notifications whenever the main window is unfocused or closed. A companion command-line interface shares the same Named Pipe protocol for scripted workflows and diagnostic exports.
2. The thin Win32 tray host and on-demand desktop management interface run under standard user privileges so Windows User Interface Privilege Isolation (UIPI)[^uipi] never blocks drag-and-drop from File Explorer. The desktop interface never reads or writes host state files directly. It houses the Quick Launch drop zone and per-launch override toggles, Sandboxes, Templates, Base Images, Behavior Inspector, Activity Log, sticky-search Settings, and the adaptive top-bar status and update popover.
3. The privileged background system service enforces the two-gate Named Pipe trust boundary and caller-impersonated host file access. It coordinates six core subsystems: behavior telemetry ingestion, SQLite WAL storage, and redacted multi-component diagnostics; GPU-PV driver cache generation and signed auto-update package staging; sandbox lifecycle and GPU-ready background standby; VHDX differencing chains and bounded offline disk diffing; HCN virtual switches, crash-surviving static kernel WFP isolation, and host VPN tunneling; and the mutually authenticated HvSocket bridge carrying display, control, tunnel, and telemetry streams.
4. The Windows virtualization platform layer consists exclusively of built-in host services with zero custom kernel drivers. The background service orchestrates virtual machines and list-mode GPU-PV hot-plug through HCS, manages LUN 0 operating system chains and per-VM LUN 1 driver cache chains through the Windows Virtual Disk Service, configures virtual switches and persistent kernel packet filters through HCN and static WFP, and establishes cross-boundary transport over the Hypervisor and VMBus[^vmbus].
5. The isolated virtual machine runs a complete Windows 11 Pro environment beneath the hardware virtualization boundary, with its own kernel, registry, and virtual storage view supporting both user-mode software and kernel-mode drivers. Inside the virtual machine run sandboxed applications tracked by Job Objects, virtual storage combining LUN 0 OS disks, LUN 1 read-only GPU driver volumes, and Mount Manager Plan 9 shares, the Remote Desktop service configured for seamless windows, UAC projection, and native clipboard policy, and the randomized per-template guest agent enforcing mutual HvSocket authentication and kernel event collection.
6. The seamless application window layer executes in a separate per-sandbox worker process in host user space, isolated from both the tray host and the management UI. It connects to a peer-verified local loopback endpoint exposed by the background service and hosts the Remote Desktop client inside a native cloaked Win32 window container. That worker renders guest applications and elevation dialogs as native top-level windows on the Windows 11 desktop and draws an anti-spoofing color-coded security border around each isolated window.

## 3. Storage hierarchy, differencing chains, and immutability

A complete Windows 11 installation consumes many gigabytes of disk space. Copying an entire system disk for every sandbox would exhaust storage quickly and delay startup by several minutes. Sandvisor uses the native Windows VHDX[^vhdx] virtual hard disk format arranged into a multi-layer differencing chain based on Copy-on-Write[^cow].

A differencing chain works like stacked transparent sheets over a locked master drawing. The bottom base image is locked read-only so no running sandbox can alter its disk blocks. When Sandvisor creates a new sandbox, the Virtual Disk Service creates a thin differencing file with a minimal initial footprint and links its header to the parent disk. While the sandbox runs, every new file, registry modification, and temporary cache is written strictly to that top differencing disk. When the virtual machine reads data, the storage stack checks the top layer first and walks down the parent chain until it finds the requested block, falling back to the base image for untouched operating system files.

Unlike Windows Sandbox, which relies on dynamic host image projection restricted to Pro editions, Sandvisor separates pure operating system imaging from guest runtime provisioning across two immutable parent tiers and decouples their setup workflows completely. During base image import, the user selects an official Windows 11 Pro, Enterprise, or Education ISO image. The background service creates a dynamically expanding VHDX disk, applies the Windows image directly with Deployment Image Servicing and Management (DISM)[^dism], writes the UEFI[^uefi] boot configuration, compacts unused space, and locks the Tier 0 base image permanently read-only. This Tier 0 disk runs no Windows Out-of-Box Experience (OOBE)[^oobe] specialization and contains no guest agent, no WinFsp[^winfsp] framework, and no VPN tunnel runtimes. Because no Sandvisor-specific binaries or layout assumptions enter the base image, a finalized base image stays compatible across major component upgrades so users never need to re-import a Windows ISO.

Guest specialization and runtime staging live one tier higher inside Tier 1 software templates, created independently after a base image is ready. When a user creates a software template from a base image, the background service derives a differencing disk and executes an automated unattended Windows specialization pass that configures display, hardware graphics policies, interactive UAC elevation, and guest paging floor settings while disabling guest hibernation. During template provisioning, the service generates a cryptographically randomized guest environment layout unique to that template: randomized service and executable names, installation paths, internal tracking pipes, event tracing session names, guest hostname, and guest credentials. Provisioning stages a guest agent binary whose Portable Executable (PE)[^pe] metadata has been stripped, alongside the official SHA-256[^sha256]-verified WinFsp MSI installer and bundled VPN tunnel runtimes shipped inside the host installer. Provisioning completes entirely offline without downloading dependencies mid-setup. Once specialization finishes, the template shuts down cleanly, compacts free space offline, and auto-finalizes to read-only so multiple sandboxes can share it immediately.

Two independent compatibility versions govern these two parent tiers. Minor guest updates deploy automatically over HvSocket without modifying read-only parent disks. When a future breaking guest-environment upgrade changes template layout requirements, Sandvisor enforces a two-tier compatibility lockout. Only outdated templates and their derived sandboxes transition to a delete-only state with one-click cascade cleanup. Compatible Tier 0 base images stay reusable, and historical SQLite behavior telemetry remains accessible in read-only mode.

In addition to the primary operating system disk chain on SCSI Logical Unit Number (LUN)[^lun] 0, Sandvisor supports a secondary content-addressed VHDX chain on SCSI LUN 1 dedicated to GPU-PV host driver delivery. Section 4.2 details how each GPU-enabled virtual machine attaches an ephemeral LUN 1 differencing disk over a shared read-only driver cache parent disk without ever mounting the sandbox's active operating system disk read-write on the host. All host-side VHDX attachments for base image building, driver cache construction, compaction, and offline disk verification are serialized through a process-wide attachment gate so concurrent virtual disk mounts never collide inside the Windows partition manager.

![Figure 2 Multi-layer VHDX differencing chain and Copy-on-Write model](assets/fig2-storage-layering.svg)

Figure 2 illustrates the primary LUN 0 operating system storage hierarchy and Copy-on-Write read and write boundaries:

1. Tier 0 holds the pure, immutable read-only Windows 11 OS base image produced solely from DISM image application and UEFI boot configuration, with zero Windows OOBE specialization, guest agent, WinFsp, or VPN runtimes. Filesystem read-only protection and parent dependency checks prevent any running sandbox or product upgrade from modifying this file in place, keeping base images reusable across major updates without re-importing an ISO.
2. Tier 1 holds provisioned, read-only software templates derived independently from a base image. Each template runs automated Windows specialization, stages randomized per-template guest components, a stripped-metadata guest agent, SHA-256-verified WinFsp, and bundled VPN tunnel runtimes, and auto-finalizes read-only on completion. Users can later open a template in writable maintenance mode to install browsers, developer toolchains, or specialized tools; after shutdown, the service compacts unused space offline and restores the read-only lock. Templates also anchor the two-tier compatibility boundary so breaking guest upgrades invalidate only outdated templates and derived sandboxes.
3. Tier 2 on the left represents an ephemeral sandbox differencing disk built for one-time tasks. Every download, temporary file, and system change remains isolated inside this top layer. After the application process tree exits and the virtual machine shuts down, the service physically deletes the differencing disk.
4. Tier 2 on the right represents a persistent sandbox differencing disk built for long-lived workspaces. When applications close, the virtual machine shuts down cleanly and preserves the disk alongside its metadata. Creating a snapshot freezes the active differencing disk as a read-only restore point and attaches a new writable active layer above it. Rolling back discards the active layer and creates a fresh writable layer from the selected restore point within seconds.
5. The right panel shows the Copy-on-Write boundary. Reads walk top-down from the active layer through the template layer to the base image, presenting one unified system drive to the virtual machine. Writes stop strictly at the top active layer and never penetrate read-only parent disks. Before mounting or modifying any disk, Sandvisor walks the parent chain to detect missing links or cycles, and allows offline compaction when a persistent sandbox is powered off to reclaim blocks freed by deleted files. Table 2 lists the permissions and lifecycle of each disk layer across both SCSI LUN 0 and LUN 1.

Table 2: VHDX storage layer specifications

| Disk tier | Access mode | Footprint behavior | Lifecycle and protection policy |
| :--- | :--- | :--- | :--- |
| Tier 0 base image (LUN 0) | Permanently read-only | Pure Windows 11 OS files (DISM and UEFI boot only) | Contains zero OOBE state, guest agent, WinFsp, or VPN runtimes; stays compatible across major upgrades; deletion blocked while templates depend on it |
| Tier 1 software template (LUN 0) | Auto-finalized read-only | Specialized OS layer plus incremental software changes | Stages randomized guest layout, stripped-metadata agent, WinFsp, and VPN runtimes; writable only during maintenance; anchors two-tier compatibility lockout |
| Tier 2 ephemeral disk (LUN 0) | Read-write while running | Minimal initial size, grows with session writes | Deleted immediately after shutdown once all tracked processes and windows exit |
| Tier 2 persistent disk (LUN 0) | Read-write while running | Minimal initial size, retains workspace data | Preserved across runs; supports offline verification scans and powered-off compaction |
| Persistent snapshot layer (LUN 0) | Read-only once frozen | Captures disk state at snapshot time | Supports fast rollback; creating, restoring, or compacting automatically invalidates stale hibernation states and their paired keys |
| GPU driver cache parent (LUN 1) | Permanently read-only | Content-addressed host GPU DriverStore snapshot | Built under serialized attach gate with no-drive-letter and AppContainer ACLs; stale caches pruned automatically on service startup |
| Per-VM GPU driver diff (LUN 1) | Attached read-only per VM | Minimal thin leaf over cache parent | Eliminates multi-VM exclusive leaf lock conflicts across concurrent sandboxes and standby; deleted deterministically on VM exit |

## 4. Seamless application windows, UAC projection, and hybrid GPU-PV acceleration

To let isolated software behave like ordinary desktop applications, Sandvisor uses the Remote Desktop Protocol (RDP)[^rdp] Remote Applications Integrated Locally (RAIL)[^rail] extension together with the Graphics Pipeline Extension (RDPEGFX)[^rdpegfx]. Unlike full-desktop remoting, RAIL tracks each top-level application window inside the virtual machine and transmits its position, size, title, icon, and visual surface independently. The host client creates matching native Win32 top-level windows on the Windows 11 desktop, supporting multi-monitor dragging, Alt+Tab window switching, and standard taskbar grouping.

### 4.1 Network-independent RAIL pipeline, UAC projection, and window hardening

Delivering reliable, tamper-resistant RAIL windows inside strongly isolated sandboxes across offline environments, administrator elevation prompts, and tight memory budgets requires five coordinated mechanisms.

First, encrypted window streaming works with zero virtual network adapters and mutual cross-boundary authentication. Standard RDP clients connect over TCP/IP, which is unavailable in an air-gapped virtual machine. Hyper-V provides Hyper-V Sockets (HvSocket)[^hvsocket] over VMBus, bypassing TCP/IP completely. Connecting the system RDP client directly to HvSocket would bypass standard TLS and credential negotiation. Sandvisor therefore builds a mutually authenticated dual-loopback bridge. Inside the virtual machine, the Remote Desktop service listens on its local loopback interface, which stays active without any virtual network adapter, and the guest agent bridges byte streams between that loopback service and an HvSocket endpoint bound strictly to the parent host partition. Every new HvSocket display stream completes a one-round-trip mutual HMAC-SHA256[^hmac] handshake using the virtual machine's per-boot session key before forwarding a single byte of RDP traffic (Section 8.2 details the complete protocol). On the host, the background service opens an ephemeral local loopback listener per running sandbox and revokes blanket same-user access, allowing connections strictly from the authorized worker process identity verified by PID and signed executable checks. The host RAIL worker connects over standard local loopback TCP, preserving full TLS encryption and automated credential authentication even in completely offline sandboxes.

Second, window hosting is isolated per sandbox inside a native cloaked Win32 container and protected against visual border spoofing. Desktop Windows editions allow one active Remote Desktop session per user, so Sandvisor maintains one persistent RAIL session per running sandbox and launches additional programs into that same session without replacing existing windows. Each running sandbox is served by its own dedicated host worker process separated from both the tray host and the management UI, so a stalled display session leaves the rest of the desktop shell unaffected. Inside that worker, Sandvisor hosts the Remote Desktop client engine directly inside a native, cloaked Win32 window handle (HWND)[^hwnd] container, keeping multi-monitor coordinate mapping exact across mixed-DPI displays without spurious host scrollbars. The worker queries the Desktop Window Manager (DWM)[^dwm] for each window's true visible frame excluding transparent drop shadows, pins a custom color-coded security border immediately above the window in Z-order, and prefixes the window title with the sandbox name. To stop malicious guest programs from hiding their security borders through crafted tool windows or spoofed titles, the border manager enforces strict minimum size tracking on both titled and untitled tool windows and restricts border exemptions to exact system logon helper titles and executable paths.

Third, administrator elevation prompts appear directly on the host desktop while preserving strict tracking boundaries. By default, when an installer requests elevation inside Windows, the operating system switches to a separate secure desktop for the consent dialog, which blanks or disconnects a RAIL session. Sandvisor configures the guest security policy during Tier 1 software template provisioning and verifies it on session startup so elevation prompts render on the interactive desktop inside the sandbox, streaming across RAIL onto the host desktop with the matching security border. When a standard-privilege guest launcher starts an elevated process, it notifies the privileged guest agent over a hardened internal tracker pipe to register the elevated process in a privileged Job Object. That tracker pipe enforces non-zero session verification, exact guest agent executable path matching, per-connection session ownership, and matching user SID and session checks before attaching any process ID, preventing unauthorized guest processes from hijacking session tracking or injecting system PIDs. If a RAIL session disconnects abnormally and does not reconnect after a brief grace period, the guest agent cleans up orphaned elevated processes automatically.

Fourth, clipboard and peripheral redirection channels enforce defense in depth at both guest and host layers. When a sandbox is configured for host-to-sandbox-only clipboard mode, the guest agent applies the native Windows 11 Remote Desktop policy registry setting (`SCClipLevel`) inside the guest to block guest-to-host clipboard transmission at the protocol layer while keeping host-to-sandbox pasting active. On the host, the RAIL worker disables unneeded device redirection classes explicitly (smart cards, Plug and Play devices, point-of-sale devices, dynamic drives, dynamic devices, and location redirection) and uses bounded retry backoff when evicting disallowed clipboard data so transient host clipboard locks cannot defeat policy enforcement.

Fifth, virtual memory commit capacity is protected under host memory overcommit. To keep physical memory usage low across concurrent sandboxes and background standby instances, Sandvisor enables HCS memory overcommit and cold-page reclamation hints. Because aggressive working-set reclamation can exhaust a small automatically sized guest paging file during large installer or browser runs, Tier 1 template provisioning disables guest hibernation and configures a dedicated minimum-to-maximum guest paging file range, maintaining steady virtual commit headroom.

![Figure 3 Network-independent authenticated HvSocket tunnel and seamless RAIL pipeline](assets/fig3-rail-hvsocket-pipeline.svg)

Figure 3 traces display rendering, elevation prompts, and user input across the hardware isolation boundary:

1. Sandboxed applications and elevation dialogs render through standard Windows graphics interfaces. When opt-in GPU-PV acceleration is enabled, rendering executes on the host physical GPU through the Virtual Render Device backed by the LUN 1 driver cache; otherwise, it falls back cleanly to WARP[^warp] software rasterization.
2. The guest Remote Desktop service runs in RAIL and RDPEGFX mode, capturing individual top-level windows and elevation dialogs without streaming a desktop wallpaper, enforcing native guest clipboard policy, and listening on the guest local loopback interface with standard TLS security.
3. The guest agent runs as a native system service inside the virtual machine under randomized per-template service names, paths, and internal channels. Its HvSocket listeners bind strictly to the parent host partition, reject in-guest loopback peers, and require per-boot mutual `SVA1` authentication on display, VPN, and control channels.
4. The host background service connects to the guest agent over VMBus HvSocket after completing the `SVA1` mutual handshake and exposes a per-sandbox ephemeral loopback port on the host, verifying the connecting local process identity by PID and signed binary checks to block unauthorized host processes from attaching.
5. The isolated host RAIL worker process drives the Windows Remote Desktop client engine inside a native cloaked Win32 HWND container, decrypts stored credentials via the Windows Data Protection API (DPAPI)[^dpapi] for silent sign-in, disables unneeded peripheral channels, binds configured clipboard and audio policies, and launches the target program.
6. Native top-level application windows and UAC elevation dialogs appear directly on the Windows 11 desktop. The border controller aligns each anti-spoofing color-coded security frame through DWM, and keyboard and mouse input travels back along the same authenticated path to the sandboxed process. Table 3 lists the baseline guest policies provisioned inside each software template.

Table 3: Guest software template policies for display, elevation, clipboard, and memory stability

| Policy area | Configured behavior | Architectural purpose |
| :--- | :--- | :--- |
| Remote Desktop listener | Enabled on guest loopback | Allows the guest agent to bridge encrypted RDP sessions without a virtual network adapter |
| Dynamic RemoteApp launch | Unlisted application launch allowed | Runs arbitrary executables, installers, and documents without maintaining a static allowlist |
| Initial program inheritance | Direct program startup enabled | Launches the requested application directly without starting a nested guest desktop shell |
| Hardware graphics preference | Hardware adapter enumerated first | Directs RAIL rendering through the GPU-PV Virtual Render Device whenever enabled |
| High-clarity video encoding | AVC 444 and hardware encoding preferred | Improves text sharpness and reduces CPU overhead during interactive window updates |
| Elevation prompt desktop | Interactive desktop UAC prompts | Projects administrator elevation prompts over RAIL with matching security borders while keeping the display active |
| Guest clipboard policy | Native `SCClipLevel` applied dynamically for host-to-sandbox mode | Blocks guest-to-host clipboard transmission inside the guest RDS stack while keeping host-to-sandbox paste active |
| Guest paging floor | Dedicated paging range with guest hibernation disabled | Prevents virtual memory commit exhaustion during host memory overcommit and page reclamation |

### 4.2 Zero-offline-mount hybrid GPU-PV acceleration

Hardware graphics acceleration inside Hyper-V virtual machines uses GPU Paravirtualization (GPU-PV)[^gpupv], which exposes a Virtual Render Device (VRD)[^vrd] inside the guest to forward Direct3D rendering and hardware video encoding over VMBus to a physical host GPU. Making GPU-PV dependable across diverse NVIDIA, AMD, and Intel driver stacks on everyday Windows 11 machines requires solving three subtle platform behaviors.

First, a GPU-PV guest cannot use a generic inbox driver: the guest's Virtual Render Device must load the exact matching user-mode driver binaries from the host's Windows DriverStore, together with vendor companion packages and `CopyToVm*` system libraries. Copying drivers offline into each sandbox's active operating system VHDX requires slow host-side read-write mounts and breaks parent immutability, while serving drivers over Plan 9 introduces user-mode filesystem latency and startup races with the guest Plug and Play (PnP)[^pnp] subsystem.

Second, attaching one shared read-only NTFS VHDX directly to multiple virtual machines fails under the Windows virtual disk driver (`vhdmp.sys`) due to exclusive leaf ownership locks. Concurrent sandboxes and background standby instances therefore cannot share a single raw leaf disk directly.

Third, assigning GPU-PV at initial virtual machine creation with HCS `AssignmentMode` set to `Default` suffers from two failure modes: early guest boot can enumerate the virtual GPU before host driver files are visible inside the guest, and the Hyper-V compute service silently skips non-POST display adapters in `Default` mode whenever virtual display adapters, remote desktop sessions, or driver resets clear the host POST adapter reference, returning success while providing zero virtual GPUs.

Sandvisor resolves all three constraints with a zero-offline-mount hybrid GPU-PV architecture. GPU acceleration defaults to OFF across Quick Launch, Settings, and new sandbox creation so sandboxes expose zero host GPU attack surface unless the user opts in, and the Compute interface adapts automatically to hosts with zero, one, or multiple partitionable GPUs.

![Figure 4 Zero-offline-mount hybrid GPU-PV architecture and per-VM LUN 1 cache](assets/fig3b-gpupv-architecture.svg)

Figure 4 traces the six stages of Sandvisor's zero-offline-mount hybrid GPU-PV pipeline across host and guest:

1. Host GPU discovery enumerates live partitionable graphics adapters via Windows configuration manager device interfaces and canonicalizes each interface path by preserving live prefix casing while uppercasing the `GPUPARAV` segment so case-sensitive HCS matching always succeeds. For each selected GPU, Sandvisor walks the complete host DriverStore closure (rejecting any reparse point segments): the primary INF package, extension INFs, included INFs, child software component packages (such as vendor OpenGL, Vulkan, and OpenCL companions), and display-class or service-key `CopyToVm*` directives validated strictly inside the driver directory while excluding protected system C++ runtime binaries.
2. Sandvisor hashes the sorted driver package metadata and copy manifest with SHA-256 to derive a content-addressed cache disk path. Under the process-wide host VHDX attachment gate, it builds a dynamic GPT NTFS cache VHDX in two diskpart phases: setting the `NO_DRIVE_LETTER` partition attribute before formatting so no drive letter flashes in File Explorer, copying the DriverStore repository, system DLLs, and JSON manifest, applying protected NTFS permissions that grant read-and-execute access to standard users, AppContainer[^appcontainer], and Low Privilege AppContainer (LPAC) identities (required by Chromium, Edge, Electron, WebView2, and UWP GPU sandboxes), locking and dismounting the volume cleanly, setting `NO_DRIVE_LETTER | READ_ONLY`, granting virtual machine read access, and locking the host cache file read-only. Stale cache disks from older driver versions are pruned automatically on service startup.
3. Because multiple virtual machines cannot attach the same leaf VHDX simultaneously, Sandvisor derives a thin, ephemeral per-VM differencing VHDX backed by the immutable driver cache parent and attaches it read-only on SCSI LUN 1. Each running GPU sandbox and GPU-ready standby instance receives its own LUN 1 leaf, eliminating exclusive-lock conflicts while sharing 100 percent of the underlying driver cache blocks, and deletes the leaf deterministically on VM stop or exit.
4. Once the guest boots and its agent completes readiness, the guest agent locates the LUN 1 volume matching the expected driver cache hash, clears any stale mount entry safely without traversing reparse points, and binds the read-only NTFS volume natively at `C:\Windows\System32\HostDriverStore\` using the Windows volume mount point API. Because Windows mounts this volume directly in kernel NTFS instead of routing through Plan 9 or WinFsp, it operates at native disk speed and survives guest agent restarts. The guest agent then syncs any `CopyToVm*` libraries into the guest system directories with normal file attributes (skipping unchanged files via version and timestamp checks). On persistent sandboxes booted with GPU acceleration turned off, the agent clears any leftover mount point cleanly.
5. Only after host drivers and system DLLs are in place inside the guest does the host service perform a deferred HCS runtime hot-plug targeting the virtual machine's GPU topology. Sandvisor always issues explicit `AssignmentMode` list requests keyed by canonical uppercase `GPUPARAV` paths with vendor extensions enabled, bypassing `Default` mode's silent non-POST adapter skips. Inside the guest, the agent polls Plug and Play until the Virtual Render Device reaches a started state with zero problem code; if Windows reports a transient Code 43 or Code 10 startup error, the agent executes a single automated device disable-and-enable recycle before reporting status.
6. With the Virtual Render Device active, Direct3D rendering and H.264 AVC 444 hardware video encoding execute on the selected host physical GPU. If driver staging or PnP startup fails, the session degrades cleanly to WARP software rendering and logs an explicit activity warning. While GPU-PV is enabled on a sandbox, Sandvisor blocks memory hibernation (`.vmrs`) strictly because HCS does not support saving GPU-PV state. Background standby pre-attaches LUN 1 and completes Step 4 before pausing without issuing Step 5, so a GPU-ready paused standby VM holds zero host VRAM and zero virtual GPU partitions while idle, then completes list-mode hot-plug instantaneously on launch.

## 5. Network isolation layers, VPN tunneling, file transfer, and shared folders

Network policy and host-to-sandbox file exchange define the data exfiltration boundary. Sandvisor provides five per-sandbox network policies in unified order: Offline, Internet Only, VPN Tunnel, Local Network Bridge, and Custom NAT. Together they combine HCN virtual switch filtering, crash-surviving static host kernel firewall rules, live host IP tracking, and an adapter-free HvSocket VPN tunnel bridge, paired with per-sandbox isolated file reception and Mount Manager volume integration for shared folders.

### 5.1 HCN virtual networking and crash-surviving kernel WFP filtering

A conventional virtual machine behind basic NAT can reach external websites, yet it can also probe ports listening on the host workstation, corporate file servers, home routers, carrier-grade VPN mesh peers, and other machines on the same local area network.

Sandvisor enforces network boundaries using both the Virtual Filtering Platform (VFP)[^vfp] inside the Hyper-V virtual switch and the host kernel Windows Filtering Platform (WFP)[^wfp], installing no custom network driver. When creating a virtual network and endpoint through HCN, the background service applies virtual switch Access Control Lists (ACLs)[^acl] that disable peer-to-peer communication between sandboxes and block private IPv4 and IPv6 destinations at the switch port. In parallel, it opens a static (non-dynamic) host kernel WFP session and registers prioritized filters across transport, forwarding, and pre-NAT inbound packet layers. Using a static WFP session ensures that kernel isolation rules remain active and fail closed even if the Sandvisor background service crashes unexpectedly, while still clearing cleanly across operating system reboots. During service startup cleanup and graceful shutdown, Sandvisor enumerates and deletes every filter belonging to its dedicated WFP sublayer transactionally so orphaned filters never accumulate even if zero HCN networks remain.

Inspecting packets before host network address translation identifies the originating sandbox IP address accurately. Rules evaluate in strict priority order: essential DNS and DHCP resolution is permitted first, explicit user allowlist entries evaluate next, and all remaining packets targeting live host IPv4 and IPv6 addresses, private RFC 1918 local network ranges, Carrier-Grade NAT (CGNAT)[^cgnat] ranges (`100.64.0.0/10`, covering Tailscale and mesh networks), link-local ranges, IPv6 Unique Local Addresses (ULA)[^ula] (`fc00::/7`), NAT64[^nat64] translation prefixes (`64:ff9b::/96`), or peer sandbox subnets are dropped in the kernel. Whenever an Internet Only or Custom NAT endpoint is active, the service also subscribes to host network address change notifications with debounced IPv4 and IPv6 fingerprinting and automatically refreshes both HCN ACLs and WFP filters across active sandboxes if the workstation changes Wi-Fi networks, docks, or renews host IP addresses.

![Figure 5 Four network isolation topologies using HCN and crash-surviving kernel WFP](assets/fig4-hcn-network-topology.svg)

Figure 5 compares the four adapter-level and HCN network topologies (Section 5.2 covers the fifth mode, VPN Tunnel, which routes traffic over HvSocket without a virtual network card):

1. Offline (Air-Gapped) mode serves malware inspection and confidential offline document review. Sandvisor omits the virtual network adapter from the virtual machine configuration completely, removing any IP network path. Seamless windows, file transfers, and behavior monitoring continue operating over mutually authenticated VMBus HvSocket.
2. Internet Only mode is the recommended default for everyday software testing and safe browsing. Sandvisor attaches an isolated HCN NAT subnet backed by VFP and crash-surviving static kernel WFP filters that block traffic toward all live host IPv4 and IPv6 addresses, private local network ranges, CGNAT (`100.64.0.0/10`), link-local ranges, IPv6 ULA and NAT64 prefixes, and peer sandboxes. Sandboxed apps reach public internet services and DNS normally while local assets stay unreachable even if the host service restarts.
3. Custom NAT with Allowlist serves development and debugging workflows. Starting from the same crash-surviving NAT isolation baseline, users can explicitly allow a host proxy port or specific internal test endpoints while all unapproved private addresses remain blocked, with automatic rule refresh when host IP addresses change.
4. Local Network Bridge (Transparent Bridge) mode connects the virtual network adapter to an external virtual switch bound to a physical network card, giving the virtual machine its own Layer 2 MAC address and local network IP address. Because the sandbox shares the host's physical broadcast domain, the interface displays a clear warning and reserves this mode for trusted local network testing.

Because HCS does not support adding or removing Hyper-V virtual network adapters while a virtual machine is running, switching between adapter-free topologies (Offline and VPN Tunnel) and Hyper-V virtual-NIC topologies (Internet Only, Local Network Bridge, and Custom NAT) takes effect on the next restart. Within compatible topologies, Sandvisor applies changes live with no restart: switching between Internet Only and Custom NAT or editing allowlist rules updates the kernel WFP session immediately, while toggling between Offline and VPN Tunnel or changing the target host VPN adapter takes effect live over HvSocket.

### 5.2 Host VPN virtual adapter tunneling

Many desktop workflows require routing sandboxed software through a VPN client already running on the host, such as WireGuard, Clash or Mihomo TUN clients, Tailscale, OpenVPN, or a corporate VPN agent. Standard virtualization networking cannot satisfy this requirement reliably for two structural reasons.

First, Hyper-V external virtual switches operate at Layer 2 and expect an Ethernet adapter that exchanges frames carrying hardware MAC addresses. Modern VPN clients instead create Layer 3 TUN[^tun] virtual network interfaces that exchange raw IP packets directly with no Ethernet framing or MAC address, so Hyper-V refuses to bind an external Layer 2 virtual switch to them.

Second, attaching a standard Hyper-V NAT virtual switch and relying on host IP forwarding breaks under real-world VPN configurations. Split-tunnel VPN clients leave the host's default route pointed at the physical Ethernet or Wi-Fi adapter, causing forwarded sandbox NAT packets to bypass the VPN and exit directly onto the local ISP network. Conversely, VPN clients that enforce strict host kill-switches or custom routing policies frequently drop or misroute traffic forwarded from separate Hyper-V NAT subnets.

Sandvisor solves both constraints by eliminating the Hyper-V virtual network adapter completely and building a dedicated Layer 3 tunnel across mutually authenticated HvSocket. A VPN Tunnel sandbox starts with the exact same adapter-free virtual machine topology as Offline mode, leaving zero virtualization-layer network path to the host NAT subnet or physical local network.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    A["1. Guest apps and drivers"] --> B["2. Guest Wintun L3 TUN and local bridge"]
    B --> C["3. SVA1-authenticated credit-controlled HvSocket mux"]
    C --> D["4. Host VPN bridge (policy, validated DNS, kill-switch)"]
    D --> E["5. Interface-pinned sockets on host VPN adapter"]
```

Figure 6 traces how sandbox traffic crosses the hardware isolation boundary and exits strictly through the chosen host VPN virtual adapter:

1. All user-mode applications, system services, and kernel-mode drivers inside the sandbox generate ordinary IPv4, IPv6, TCP, UDP, and DNS traffic with no per-application proxy configuration required.
2. Inside the sandbox, the guest agent brings up an isolated Layer 3 virtual network interface using the signed Wintun[^wintun] driver and pairs it with a local user-mode packet-to-stream SOCKS5[^socks5] bridge stored inside a hardened administrator-only runtime directory. That bridge connects strictly to an authenticated loopback listener inside the guest agent that verifies the tunnel process identity, preventing arbitrary guest processes from injecting traffic directly into the transport channel.
3. The guest agent multiplexes concurrent TCP connections and UDP sessions over a single ordered HvSocket connection authenticated via the per-boot `SVA1` handshake, using a bidirectional credit-flow-controlled stream protocol. Incoming unauthenticated mux transports are authenticated asynchronously before replacing an active session so a stalled peer cannot disrupt live traffic. Strict per-VM resource bounds cap concurrent multiplexed streams at 512, enforce a 32 MiB global queued receive budget across all streams, cap concurrent UDP sessions at 64, and tear down stalled UDP sessions after a 10-second write timeout so a hostile guest cannot exhaust host memory or hold host sockets open by withholding flow-control credits.
4. On the host, the privileged background service enforces four isolation barriers before any packet leaves the workstation. An egress access policy blocks host local IPv4 and IPv6 addresses, loopback, link-local, multicast, broadcast, host private LAN subnets, CGNAT, peer sandbox subnets, IPv6 ULA (`fc00::/7`), NAT64 well-known and local-use prefixes (`64:ff9b::/96` and `64:ff9b:1::/48`), and the full IPv6 prefix of every non-VPN host adapter. SOCKS5 connection replies return zeroed bind addresses (`0.0.0.0:0` or `[::]:0`) so the host VPN adapter's local IP and ephemeral port are never disclosed to the guest. DNS forwarding removes TCP port-53 bypass exemptions, validates direct UDP port-53 payloads strictly against RFC 1035[^rfc1035] query framing before reaching allowed VPN DNS servers, tracks direct targets separately from virtual-gateway DNS rewrites with bounded TTL and session caps, and verifies sender IP, sender port, response flags, and transaction IDs on host-side resolutions to block spoofed UDP replies. An IPv6 leak guard rejects IPv6 outbound connections and suppresses IPv6 resolution whenever the chosen VPN adapter lacks an active IPv6 interface or address.
5. For every permitted connection or datagram, the host bridge pins the outbound socket directly to the selected host VPN adapter's interface index and local IP address at the Windows socket layer. Pinning egress by interface index forces packets through the chosen VPN virtual adapter even in split-tunnel mode when no host default route targets the VPN. Continuous adapter health checks enforce an automatic kill-switch: if the selected VPN disconnects, loses its address, or disappears, the host bridge immediately rejects new requests, closes all active host sockets, and resets every open multiplexed stream with zero fallback to the physical network. If a sandbox starts while its configured VPN adapter is missing or disconnected, Sandvisor launches with traffic blocked and reports a clear warning banner alongside an activity log record.

Because Offline and VPN Tunnel share the same adapter-free virtual machine topology, users can switch the target host VPN adapter live or toggle a running sandbox between Offline and VPN Tunnel without restarting. During Tier 1 software template provisioning, the signed Wintun driver and packet-to-stream tunnel binary are bundled, verified against pinned SHA-256 digests, and staged offline alongside the official WinFsp installer. When an upgraded release ships newer VPN tunnel components, the host service streams and verifies them automatically over HvSocket into the sandbox's active differencing disk while leaving read-only parent disks untouched.

### 5.3 Isolated file transfer, shared folders, and peripheral controls

Moving files or folders into a sandbox requires keeping host exposure minimal and honoring every host filesystem permission. HCS includes a built-in Plan 9[^plan9] file sharing server running directly over HvSocket. It exposes no network file-sharing ports, supports host-enforced read-only locks, and works identically in Offline and VPN Tunnel sandboxes.

Because Windows guests do not ship with a native Plan 9 client driver, the Sandvisor host installer bundles the unmodified official WinFsp MSI installer verified with SHA-256. During Tier 1 software template provisioning, Sandvisor stages WinFsp offline alongside the Plan 9 client inside the guest agent with no mid-setup internet download. Standard WinFsp directory mounts create low-level device reparse junctions that cause the Windows Application Information Service (AppInfo)[^appinfo] to fail path verification when an installer inside a shared folder requests UAC elevation. To eliminate this failure mode, the guest agent registers each Plan 9 volume directly with the Windows Mount Manager[^mountmgr] to obtain a canonical volume symbolic link and binds that canonical volume to the target folder. Installers and executables launched directly from shared folders then pass AppInfo signature verification cleanly and open normal elevation prompts.

Host-side file operations strictly enforce the calling user's filesystem permissions. Whenever a caller supplies a host file path for sandbox launch, ISO image validation, Desktop path resolution, Artifact export, update package staging, or diagnostic export, the privileged background service executes the file operation under Windows client impersonation[^impersonation] using the caller's verified security token. Running host reads and exports under client impersonation lets NTFS Access Control Lists govern every path, and OneDrive cloud placeholder files work normally under the caller's token. For shared folders, Sandvisor attaches user-configured Plan 9 shares strictly at runtime under the caller's verified primary identity token on a fail-closed basis, keeping them out of the initial virtual machine boot document. Under this runtime identity binding, host filesystem ACLs govern even directory junctions or symbolic links located inside a shared folder.

For individual files dragged into the app or launched from File Explorer, Sandvisor avoids any shared host staging folder that could expose files across sandboxes. Before delivering files or binding folder mounts, the guest agent ensures the sandbox user's profile directory is initialized, then places incoming files and default folder mounts inside the user's own profile locations (Desktop or Downloads) inside the sandbox. The background service streams each file under caller impersonation over the sandbox's mutually authenticated HvSocket control channel into that private user-profile location stored strictly inside the sandbox's differencing disk, assigning unique names to avoid collisions. When an ephemeral sandbox closes, its incoming files are destroyed together with its differencing disk. When a user drops a mixed selection of files and folders, files copy into the configured sandbox user-profile drop location while folders mount read-only over Plan 9, and the sandbox opens File Explorer to display them. Clipboard sync, audio output, microphone access, and device redirection reuse the RDP virtual channels underneath RAIL with independent per-sandbox policies and native guest-side clipboard enforcement. Table 4 lists these transfer and peripheral controls.

Table 4: File transfer, folder sharing, and peripheral redirection policies

| Capability | Underlying mechanism | Works offline | Default security policy |
| :--- | :--- | :--- | :--- |
| Single-file launch or drag-and-drop | Caller-impersonated host read streamed over authenticated HvSocket into guest Desktop or Downloads | Yes | Strictly isolated inside each sandbox's own disk; enforces host ACLs and keeps host originals untouched |
| Shared folders and persistent mounts | Runtime-attached HCS Plan 9 with verified caller identity, WinFsp, and Mount Manager canonical volumes | Yes | Read-only by default; fail-closed caller identity enforces host ACLs across junctions; compatible with UAC installer verification |
| Clipboard text and file sync | RDP clipboard virtual channel paired with native guest `SCClipLevel` policy and host eviction retry | Yes | Configurable per sandbox: disabled, host-to-sandbox only, or bidirectional |
| Audio output and microphone input | RDP audio virtual channels | Yes | Audio output enabled by default; microphone input disabled by default |
| Printers, COM ports, and peripheral devices | RDP device redirection channels with explicit blocking of smart cards, PnP, POS, dynamic drives, and location | Yes | Disabled by default; printers and COM ports enabled explicitly per sandbox only when needed |

## 6. OS-level behavior monitoring, DoS resilience, and offline artifact verification

When testing an unfamiliar installer or script, containment alone rarely answers every question. Users also need visibility into which child processes started, which files were created or modified, whether startup registry keys were written, and which external domains were contacted. Sandvisor monitors process, file, registry, and network activity directly at the operating system level inside the sandbox, building a DoS-hardened pipeline from kernel event collection to interactive desktop inspection and offline disk verification.

![Figure 7 OS-level behavior monitoring, DoS bounds, and offline verification](assets/fig5-behavior-telemetry-pipeline.svg)

Figure 7 shows the six stages of the behavior monitoring and offline verification pipeline:

1. Kernel-filtered event collection runs inside the sandbox through Event Tracing for Windows (ETW)[^etw] using a randomized per-template tracing session name. The guest agent configures event-identifier filtering directly inside the guest kernel so irrelevant system noise is discarded before entering user-mode buffers. Monitoring subscribes to core operating system activity providers (process, file, registry, network, and DNS resolution) alongside cross-process and activation sources (WMI, Windows services, scheduled tasks, shell verbs, and packaged app activation).
2. Process correlation and scoping execute inside the guest agent. The engine anchors the monitored scope to the sandbox Job Object[^jobobject] and identifies every process instance with its monotonic 64-bit Process Start Key[^processstartkey], eliminating parent-child confusion when Windows reuses numeric process IDs after short-lived processes exit. A short parent retention window keeps children spawned by transient launchers linked to the correct tree. Cross-process launches are correlated through operating system events, while bounded buffers control memory overhead. The agent also extracts native executable icons for visual clarity in the desktop inspector and supports on-demand full-memory process dumps streamed back over authenticated HvSocket.
3. Host-side telemetry storage receives event batches over mutually authenticated HvSocket and writes them into a dedicated SQLite WAL[^sqlitewal] database per sandbox inside the hardened host data directory. Write-ahead logging lets background ingestion and interactive desktop queries run concurrently without blocking. Each database caps its SQLite page cache at 2 MB and evicts stopped-sandbox handles automatically after 90 seconds of inactivity following a passive WAL checkpoint and memory shrink. To defend against decompression bombs or database bloat from hostile guests, every untrusted PNG process icon is validated at SQLite ingest, SQLite read, and UI decode against strict PNG signature, 13-byte IHDR[^ihdr] geometry (at most 256 by 256 pixels and 64 KiB), bit depth, color type, and interlace checks, with process icon storage capped at 512 rows and 4 MiB per query. A configurable rolling storage quota trims the oldest detail rows automatically at 95 percent capacity and falls back to trimming oldest Artifacts and icons when event tables are empty. All telemetry queries enforce per-user ownership isolation, compile-time allowlisted column mappings, and strictly bound parameters, while keeping historical databases readable even if an outdated sandbox is locked to delete-only.
4. Offline VHDX disk verification provides an independent check of files genuinely written to disk after shutdown or on user request, complementing live event streams. Mounting a parent template disk and its child differencing disk simultaneously triggers GUID Partition Table (GPT)[^gpt] signature collisions in Windows. To prevent conflicts, the verifier mounts the parent template and the active sandbox disk sequentially in strict read-only mode under the host attachment gate, excludes the template's randomized internal agent paths, skips NTFS sparse files, and blocks NTFS Reparse Points[^reparsepoint] at every directory segment so malicious symbolic links inside an untrusted disk cannot redirect host reads outside the mounted volume. Hard resource limits protect the host from crafted filesystem trees: at most 25,000 directories, maximum traversal depth 32, 5,000 recorded file events, a 45-second per-scan timeout, streaming incremental SHA-256 hashing capped at 64 MiB per file and 512 MiB cumulative per diff, and Artifact export limits of 512 MiB per file and 2 GiB per ZIP batch with a mandatory 1 GiB host free-disk reserve written under Windows client impersonation. Live guest file reads and full-memory dumps enforce matching transfer bounds (512 MiB per file over a 5-minute budget; 8 GiB per memory dump over a 10-minute budget) with per-chunk validation and the same 1 GiB free-space floor.
5. The Behavior Inspector workbench in the desktop application fetches paged data from the background service across six synchronized views: Behavior Graph, Process Tree, Artifacts, File Events, Registry, and Network. The Behavior Graph presents process, file, registry, and network entities on an interactive canvas with automatic collision-avoidance layout, 4 px pointer drag thresholds that prevent node dragging from accidentally opening drawers, smooth pan and zoom, ambient motion paused when unfocused, and entity filter chips. The Process Tree draws parent-child hierarchy connectors, displays validated native guest process icons and collapsed descendant counts, and surfaces cross-process provenance badges. Navigating away from the Behavior Inspector unmounts its visual tree and clears cached icon bitmaps immediately to reclaim memory.
6. Multi-condition filtering and the forensic detail drawer span all six views. Users can open single-column filter popups from table headers or combine arbitrary AND and OR conditions in a global filter builder with common presets and removable filter chips. Selecting any graph node, process, Artifact, registry modification, or network connection opens the side detail drawer with full command lines, SHA-256 hashes, persistence markers, and domain details, alongside direct controls for bounded memory dumps and ZIP Artifact export.

To maintain visibility when sandboxed software spawns activity outside direct parent-child creation, the guest correlation engine combines event headers, process start keys, and operating system activation providers. Table 5 lists these cross-process attribution rules.

Table 5: Cross-process attribution signals

| Provenance badge | Operating system signal sources | Correlation behavior and noise reduction |
| :--- | :--- | :--- |
| Remote Thread | Kernel process and thread start events | Brings a target process into scope when a monitored process creates a remote thread inside it, suppressing normal startup thread initialization noise |
| Parent Process Spoofing | Process creation event header vs declared parent | Compares the actual creating process recorded by the kernel against the declared parent attribute, flagging mismatches initiated inside scope |
| WMI | WMI activity and kernel process events | Links processes launched through the WMI provider host back to the monitored process that issued the request |
| Service | Windows service control and registry events | Correlates service registry modifications and service starts initiated from scope while ignoring long-running pre-existing service host processes |
| Scheduled Task | Task Scheduler, task file, and registry events | Associates tasks created by monitored processes with the child processes subsequently launched by the scheduler |
| Shell Open / Packaged App | Desktop shell and application model events | Tracks documents, archives, and MSIX applications activated via shell verbs using target paths and package identities without pulling in unrelated desktop noise |

Table 6 outlines the safety, DoS defense, and query guarantees enforced across the host telemetry and offline verification pipeline.

Table 6: Host telemetry query and guest-to-host DoS safeguards

| Safeguard | Enforcement mechanism | Security and reliability benefit |
| :--- | :--- | :--- |
| Compile-time column allowlist and bound values | Each inspector tab accepts only predefined columns; unknown fields return empty results and all filter values bind as typed parameters | Prevents SQL injection and fails closed on unexpected queries while supporting wildcard escaping and byte-unit parsing |
| PNG header and geometry validation | Validates 8-byte PNG signature, 13-byte IHDR bounds (256 by 256 px, 64 KiB), bit depth, and color type at ingest, read, and decode; 512-row icon cap | Stops malicious guest processes from triggering host memory exhaustion via PNG decompression bombs |
| Bounded file, Artifact, and dump transfers | 512 MiB per file/Artifact, 2 GiB ZIP batch, 8 GiB memory dump, per-chunk validation, overall timeouts, and 1 GiB free-disk reserve | Prevents hostile guests from filling host storage or stalling host service threads indefinitely |
| Bounded sequential offline VHDX diff | Sequential read-only mount, no reparse points, sparse-file skip, 25,000-dir / 32-depth / 45 s scan caps, and 64 MiB file / 512 MiB total hash caps | Eliminates GPT disk collisions, symlink traversal escapes, and CPU or disk exhaustion on adversarial filesystems |

Because sandboxed software or guest operating system events can occasionally restart or stall the guest agent inside a running virtual machine, the host background service monitors the guest control channel continuously. If the guest agent restarts, it reloads its volatile `LocalSystem`-only per-boot session key from memory-backed registry state, allowing the host to reconnect over authenticated HvSocket automatically and resynchronize active Plan 9 mounts, VPN tunnel configuration, clipboard policy, and behavior monitoring preferences. If repeated health probes fail without reconnection, the service marks the agent unresponsive, surfaces an amber status indicator across Home, Sandboxes, and the Behavior Inspector, blocks unsafe control operations, and exposes one-click Restart Sandbox and Force Stop recovery controls.

## 7. Process lifecycle, startup acceleration, and File Explorer integration

A practical desktop sandbox must launch installers, portable tools, scripts, archives, documents, and modern packaged applications smoothly, detect when every window and background child has finished, and respond within seconds.

### 7.1 File routing, exit detection, and launch sequence

Many Windows applications launch helper processes and exit immediately. Installers unpack temporary executables, documents open through file-association handlers, and MSIX packages activate through the system application model. Watching only the initial launcher process would terminate the sandbox while the real application window is still open.

Sandvisor routes each target according to its file type. Standard executables launch in a suspended state with a normal desktop parent relationship, join the sandbox Job Object and behavior monitoring scope before their first instruction executes, and then resume so no early activity is missed. Batch scripts, PowerShell scripts, and Windows Installer packages invoke their standard system interpreters explicitly, and folders open in an isolated File Explorer instance. Archives, documents, and MSIX packages launch through standard Windows shell open verbs, retrying with elevation automatically when a target requires administrator privileges, and enter the monitored process tree through shell and application-model correlation.

Exit detection combines three live signals: active process count in the standard-user Job Object, active process count in the privileged Job Object, and visible or minimized top-level application windows (excluding system shell chrome). Short grace periods cover installer handoffs, shell activations, and silent background lingerers after the last user window closes, letting installers finish cleanly while stray background helpers never block ephemeral cleanup.

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant U as User and File Explorer
    participant C as Shell Extension, Tray Host, UI, or CLI
    participant S as Background System Service
    participant H as HCS, HCN, Static WFP, Virtual Disk
    participant G as Guest Agent and Remote Desktop
    participant R as Isolated RAIL Window Worker

    U->>C: Right-click or drop target files and folders
    C->>S: Named Pipe request (signed client and two-tier auth)
    S->>H: Claim standby VM or create LUN 0/1 VHDX and static WFP rules
    S->>G: Bootstrap or verify SVA1 session key and hot-plug GPU if enabled
    S->>G: Stream file to user profile or mount caller-identity Plan 9 share
    R->>S: Connect to peer-verified loopback bridge for RAIL handshake
    S-->>G: Relay encrypted RAIL stream and receive ETW batches over SVA1 HvSocket
    G-->>R: Display native app windows, UAC prompts, and anti-spoofing borders
    Note over G: Track Job Objects, elevated processes, and user windows
    G->>S: Notify service after all windows and processes exit
    S->>H: Shut down cleanly, run bounded offline diff, delete LUN 1 and ephemeral disks
```

Figure 8 traces the complete ten-step sequence from launch trigger to shutdown and cleanup:

1. The user right-clicks one or more files or folders in File Explorer or drags them onto the Sandvisor desktop window. From File Explorer, the signed Windows 11 MSIX sparse package shell extension invokes the desktop executable directly with zero console window flash; the resident Win32 tray host batches multi-file launches over 180 milliseconds and reports staged progress through native Windows 11 WinRT progress notifications whenever the management UI is closed or unfocused.
2. The client sends the target paths, lifecycle choice, network policy, and per-launch overrides (clipboard, behavior monitoring, GPU acceleration) to the background service over a local Named Pipe. On signed releases, the service verifies the client's Authenticode signature, thumbprint, installation path, and executable allowlist, then checks the caller's SID and two-tier authorization scope.
3. For an ephemeral run matching the default template and GPU mode, the service claims a paused background standby instance; otherwise, it prepares a LUN 0 VHDX differencing disk (plus a per-VM LUN 1 GPU driver differencing disk if GPU acceleration is enabled) using server-generated paths, applies HCN endpoints and crash-surviving static kernel WFP filters, and boots the virtual machine through HCS.
4. For fresh boots, the service provisions a random 256-bit per-boot session key over the one-shot bootstrap command before any interactive user process starts, then enforces mutual `SVA1` authentication on all subsequent channels. When GPU acceleration is enabled, the guest mounts LUN 1 natively at `HostDriverStore`, syncs `CopyToVm*` binaries, and receives a deferred HCS list-mode GPU hot-plug.
5. Once the guest user profile initializes, the service reads single files under Windows client impersonation and streams them into the guest user's Desktop or Downloads folder. For directories, the service attaches Plan 9 shares read-only at runtime under the caller's verified identity token, configures clipboard policy, and sends the launch command and monitoring preference.
6. On the host, a dedicated RAIL worker process connects to the service's peer-verified ephemeral loopback port, initializes a native cloaked Win32 HWND container, and completes encrypted automatic sign-in using DPAPI-protected credentials.
7. The background service relays the encrypted RAIL display stream over `SVA1`-authenticated HvSocket to the guest Remote Desktop service while receiving operating system behavior event batches into the sandbox's SQLite WAL database.
8. Application windows and UAC elevation dialogs render on the Windows 11 desktop with anti-spoofing color-coded security borders, suppressing redundant completion notifications once a RAIL window takes foreground focus.
9. Once the three-signal monitor confirms that all user windows, standard processes, and elevated process trees have exited, the guest agent notifies the background service that the sandbox is ready for teardown.
10. The background service shuts down the virtual machine cleanly, performs optional bounded offline Artifact verification, deletes any LUN 1 leaf disk, and either destroys the ephemeral LUN 0 disk or preserves the persistent workspace.

### 7.2 Startup latency optimization, GPU-ready standby, hibernation safety, and bounded recovery

Booting a fresh Windows 11 virtual machine from scratch takes noticeably longer than opening a native desktop app. Although HCS supports saving virtual machine memory to a hibernation state file (`.vmrs`) for rapid resume, the platform enforces a strict constraint: HCS refuses memory hibernation whenever a virtual machine attaches GPU-PV graphics or Plan 9 shared folder devices.

Sandvisor pairs two acceleration mechanisms to stay responsive across both ephemeral and persistent workflows. For ephemeral runs, background standby boots a clean virtual machine from the default compatible template while the workstation is idle, applies any pending guest agent update, bootstraps its per-boot `SVA1` session key, enables HCS memory overcommit and page reclamation hints, and pauses the standby instance at zero idle CPU usage. The standby pool awaits HCS process exit notifications asynchronously instead of polling on a periodic timer, eliminating idle host CPU wakes completely. When default GPU acceleration is enabled, standby also pre-attaches its per-VM LUN 1 differencing disk and stages `HostDriverStore` and `CopyToVm*` files before pausing without hot-plugging GPU-PV, so the paused instance holds zero host VRAM and zero virtual GPU partitions while cutting GPU launch latency sharply upon claim.

If standby preparation fails due to transient host resource pressure, the pool tears down all temporary VM, network, and LUN 1 resources deterministically before clearing its preparing flag, records a concise error reason, and caps automatic retries at three generation-guarded backoff intervals (5 seconds, 15 seconds, and 45 seconds). While failed, the desktop top-bar status trigger switches to a calm amber warning indicator pointing users to the Activity Log, and standby automatically attempts self-recovery once a running sandbox stops and frees host resources.

For eligible persistent sandboxes that attach neither GPU-PV nor live Plan 9 folders and carry no pending restart-required hardware edits, Sandvisor can save memory state on close for rapid resumption. After saving VM state to disk, the host service encrypts the virtual machine's per-boot `SVA1` session key with machine-scoped DPAPI and writes an atomic sibling key file alongside the `.vmrs` state file. On restore, the service resumes the virtual machine from `.vmrs`, unprotects and re-registers that session key for the resumed runtime ID before opening any HvSocket channels, and deletes both the `.vmrs` file and its sibling key file together. Whenever the application upgrades, a user creates, restores, or compacts snapshots, a template changes, or a persistent sandbox enables GPU-PV, live Plan 9 sharing, or pending hardware edits, the service deletes both the `.vmrs` state file and its paired `.vmrs.key` file atomically and performs a clean full startup from the intact persistent differencing disk with zero data loss.

```mermaid
%%{init: {'theme': 'neutral'}}%%
stateDiagram-v2
    [*] --> TemplateReady : 1. Base image and provisioned templates verified
    TemplateReady --> StandbyPaused : 2. GPU-ready standby prepared and paused (0% CPU, 0 VRAM)
    TemplateReady --> StandbyFailed : Bounded 3-retry backoff exhausted (amber warning)
    StandbyFailed --> StandbyPaused : Auto-recover after sandbox exit frees resources
    TemplateReady --> FullStartup : 2. Fresh startup for persistent or custom template
    TemplateReady --> Hibernated : Eligible persistent .vmrs + DPAPI .vmrs.key saved
    Hibernated --> Running : Rapid resume with restored SVA1 session key
    Hibernated --> FullStartup : Safe fallback (upgrade, snapshot, GPU, Plan 9, or edits)
    StandbyPaused --> Running : 3. Claim standby, hot-plug GPU if enabled, launch in seconds
    FullStartup --> Running : Boot, bootstrap SVA1 key, establish RAIL session
    Running --> ShuttingDown : 4. All windows and tracked process trees exit
    ShuttingDown --> Destroyed : 5. Ephemeral shutdown, optional diff, delete LUN 0 and LUN 1
    ShuttingDown --> Persisted : 5. Persistent shutdown, delete LUN 1, preserve LUN 0
    Persisted --> FullStartup : Remount existing disk on next launch
    Destroyed --> [*]
```

Figure 9 illustrates the complete sandbox lifecycle state machine across five stages:

1. Template Ready indicates that the Tier 0 base image and independently provisioned Tier 1 software templates have passed compatibility, read-only, and parent-chain validation and are ready to spawn sandboxes.
2. Preparation branches across three paths: background standby maintains a paused zero-CPU, zero-VRAM instance for rapid ephemeral launches (with bounded three-attempt retry backoff and automatic self-recovery if preparation fails); persistent or custom-template runs enter full startup; and eligible persistent sandboxes resume from a saved `.vmrs` memory state paired with its DPAPI-protected `.vmrs.key`, falling back cleanly to full startup whenever upgrades, snapshots, compaction, GPU-PV, Plan 9 shares, or pending topology edits invalidate the saved state.
3. Running represents an active virtual machine paired with its isolated host RAIL worker, supporting multiple concurrent windows, projected UAC prompts, live OS-level behavior monitoring, automatic authenticated guest agent reconnection across restarts, and immediate live updates to border colors, monitoring switches, compatible NAT rules, target host VPN adapters, Offline and VPN Tunnel toggling, and Plan 9 shares.
4. Shutting Down begins once all three exit signals confirm that no user windows, standard processes, or elevated processes remain active, allowing a brief grace period before cleanly flushing virtual disk buffers and powering off.
5. Terminal handling depends on the sandbox lifecycle: ephemeral sandboxes transition to Destroyed, deleting their LUN 0 and LUN 1 differencing disks, temporary network endpoints, and static WFP rules while scheduling a fresh background standby instance; persistent sandboxes transition to Persisted, deleting any ephemeral LUN 1 leaf while preserving their LUN 0 workspace disk and SQLite behavior database for future sessions.

### 7.3 File Explorer context menu integration, Native AOT Win11 notifications, and cross-system boundaries

Sandvisor integrates into Windows 11 File Explorer exclusively through a signed MSIX sparse package shell extension placed directly inside the top-level File Explorer context menu. For any selected file, multi-file selection, folder, or directory background, the menu exposes three concise actions: run in an ephemeral sandbox, run in a persistent sandbox, or open the desktop selector to pick a template or existing sandbox.

When the user triggers a menu command, the shell extension invokes the desktop executable directly with zero console window flash, and the resident tray host merges rapid multi-item invocations into a single batched sandbox launch. Whenever the main window is closed or lacks real Win32 foreground focus, launches execute silently and surface live status through inbox Windows 11 App Notifications implemented via zero-dependency Native AOT WinRT[^winrt] COM ABI bindings. These notifications render live data-bound progress bars that update in place across preparation, copying, VPN setup, sharing, and launching stages, support click activation back to the relevant desktop view or sandbox, and clean up Action Center entries automatically. To avoid redundant notifications when the user is actively watching a launch, the focus guard checks the real Win32 foreground window and recognizes active RAIL worker process IDs, suppressing completion toasts and clearing progress toasts in place the moment a sandboxed application window takes focus. During installation, the setup engine writes the authoritative Application User Model ID (AUMID)[^aumid] and toast activator COM class ID onto Start Menu shortcuts and machine-wide registry keys, removing stale per-user overrides on upgrade and tearing down both machine and loaded user hive entries cleanly on uninstall.

Windows File Explorer hosts modern shell extensions out-of-process inside the Windows COM surrogate host (`dllhost.exe`), which can hold open locks on the shell extension library during maintenance. During upgrades and uninstalls, the standalone installer uses Windows Restart Manager[^restartmanager] to release only `dllhost.exe` surrogate locks holding the shell extension library without terminating File Explorer or disrupting open desktop windows. On startup, the desktop shell verifies per-user sparse-package registration automatically against the user's Settings preference while unsigned local builds leave registration disabled.

Portable applications, standalone installers, scripts, archives, documents, and source code folders run or open directly inside a sandbox. Because each sandbox maintains its own isolated registry and system folders, dragging an executable from a commercial application already installed on the host workstation often fails due to missing host dependencies. When the desktop application detects a path inside the host's installed programs folder, it explains this boundary clearly and offers a direct choice between attempting launch anyway or dropping the original installer into a software template or persistent sandbox.

## 8. Privilege-separated security, auto-updates, diagnostics, and desktop shell

### 8.1 Privilege-separated components and thin Win32 tray host architecture

Every Sandvisor component compiles with .NET 10 Native AOT[^nativeaot] using source-generated serialization and direct native system bindings, with no C++ hybrid codebase and no preinstalled .NET runtime required on either the host or the guest virtual machine. Splitting responsibilities across both Windows privilege levels and process lifetimes minimizes the host attack surface while reducing idle desktop memory and CPU overhead to near zero.

The host desktop executable (`Sandvisor.App.exe`) dispatches into three distinct roles depending on invocation mode. In default resident mode, it runs a pure Win32 tray host that loads zero Avalonia, Skia, or Direct3D assemblies, holding roughly 10 MB of working set, zero GPU memory, and zero idle CPU. This thin tray host owns the single-instance activation pipe, system tray icon, native DWM-rounded Win32 popup menu, pure Win32/DWM/GDI+ status and quick-action flyout (`320 px` logical width, zero Avalonia, Skia, or GPU dependencies, supporting per-monitor DPI scaling, automatic Light/Dark theme parity, hybrid non-activating hover dwell with cursor-bridge grace period plus focus-managed left-click pinning to inspect running sandboxes and open new windows, hibernate, restart, or stop them directly), Native AOT WinRT toast service, dual-channel update coordinator, and out-of-process RAIL worker controller. When the user opens the window, the tray host spawns an on-demand Avalonia UI child process (`--ui`) built atop the modular `Sandvisor.UI` library and connects to it over a hardened, per-daemon random-GUID bridge pipe (single-instance connection cap, caller SID verification, exact spawned child PID binding, Gate 1 Authenticode verification on signed builds, and a single-reader FIFO command channel preserving toast and preference order). Closing the main window revokes any active UAC admin lease, persists window placement, and exits the `--ui` process completely while keeping running RAIL windows and template maintenance sessions alive. Inside the active UI process, visibility-gated animation controls suspend infinite XAML spinners whenever hidden or minimized, polling adapts to focus state, persistent Named Pipe clients pool up to two liveness-checked connections, heavy Behavior Inspector and Activity views unmount immediately on navigate-away, Skia GPU caches cap at 16 MiB, and both host service and desktop processes run with memory-conserving garbage collection enabled.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    T["1. Thin Win32 Tray Host (0 MB Avalonia/GPU)"] -->|"2. Hardened GUID Bridge Pipe (PID + SID + Signed)"| U["3. On-Demand Avalonia UI (--ui, exits on close)"]
    T -->|"4. Process Supervision"| R["5. Isolated RAIL Workers (--rail-worker)"]
    T -->|"WinRT COM ABI"| N["6. Win11 Progress & Update Toasts"]
    T -->|"Signed Named Pipe"| S["7. Privileged LocalSystem Service"]
    U -->|"Pooled Signed Named Pipe"| S
    R -->|"Peer-Verified Loopback"| S
```

Figure 10 shows the three-role host user-space process split and its authenticated communication channels:

1. The thin Win32 tray host stays resident across the user session without loading Avalonia or GPU graphics libraries, coordinating single-instance activation, Explorer multi-file launch batching, automatic update checks, native rounded tray menus, and a hover or click-pinned Win32/GDI+ status flyout for direct sandbox controls.
2. A per-daemon random-GUID Named Pipe bridge links the tray host exclusively to its single spawned UI child process, enforcing caller SID checks, strict child PID matching, Gate 1 Authenticode checks on signed builds, and FIFO serialization for ordered toast updates and preference sync.
3. The on-demand Avalonia UI process renders the Fluent management workspace (`Sandvisor.UI`), lazily mounts views, unmounts heavy forensic views on leave, revokes admin leases on close, and terminates completely when dismissed so idle desktop overhead returns to zero.
4. The tray host supervises per-sandbox RAIL worker processes independently so closing or restarting the management window never closes running sandboxed application windows, and preserves locally owned template maintenance sessions across status reconciliation.
5. Each isolated RAIL worker process renders one sandbox's native desktop windows inside a cloaked Win32 HWND container and connects to the service's peer-verified local loopback endpoint.
6. The tray host drives inbox Windows 11 WinRT App Notifications directly via Native AOT COM bindings for staged launch progress, silent shell feedback, and update alerts, suppressing completion toasts whenever the UI or an active RAIL worker holds foreground focus.
7. All three user-space processes communicate with the privileged background system service across authenticated local IPC or loopback endpoints without ever opening host state files directly. Table 7 summarizes all architectural components and their privilege boundaries.

Table 7: Privilege-separated architectural components

| Architectural component | Execution context | Primary responsibilities |
| :--- | :--- | :--- |
| Thin Win32 tray host | Host standard user (resident) | Zero-Avalonia Win32 tray icon, DWM popup menu, and hover or click-pinned GDI+ status flyout, single-instance activation, 180 ms Explorer batching, Native AOT WinRT toasts, dual-channel update coordinator, and RAIL worker supervision |
| On-demand desktop UI (`--ui`) | Host standard user (exits on close) | Renders the `Sandvisor.UI` Fluent workspace in four languages, Quick Launch overrides, sticky-search Settings, adaptive top-bar status popover, decoupled onboarding, Behavior Inspector, and on-demand UAC lease requests |
| Isolated window worker (`--rail-worker`) | Host standard user (one per active sandbox) | Hosts the RDP RAIL client inside a cloaked native Win32 HWND container, enforces peripheral and clipboard policies, and aligns anti-spoofing DWM security borders |
| Shell extension and CLI | Host standard user | Signed Windows 11 MSIX sparse package top-level File Explorer menu invoking batched launches, plus standalone CLI for sandbox control and online or offline diagnostic export |
| Background control service | Host LocalSystem service | Enforces two-gate Named Pipe auth, caller-impersonated file I/O, runtime Plan 9 identity binding, `SVA1` mutual HvSocket auth, HCS/HCN/static WFP, VHDX chains, GPU-PV driver cache, standby, SQLite WAL, update staging, and diagnostic bundles |
| Guest agent service | Guest LocalSystem service | Runs inside every sandbox under randomized per-template paths, protected directory ACLs, and stripped PE metadata for parent-only `SVA1` HvSocket channels, native `HostDriverStore` GPU mounts, Mount Manager Plan 9 shares, VPN muxing, Job Objects, ETW collection, and anti-TOCTOU hot-updates |
| Standalone installer and updater | Host administrator (on demand) | Hardens DLL search paths (`/DEPENDENTLOADFLAG:0x800`), uses an admin-only lock file, verifies SHA-256 embedded libraries, releases only `dllhost.exe` locks via Restart Manager, runs compact `--update` upgrades with rollback, and fails closed if standard-user UI de-elevation is unavailable |

### 8.2 Defense-in-depth security model: host control plane and mutual HvSocket authentication

Sandvisor defends two distinct trust boundaries: the host privilege boundary between unprivileged local processes and the `LocalSystem` background service, and the virtualization boundary between an untrusted guest operating system and the host workstation.

#### Host two-gate Named Pipe trust boundary and storage invariants

Unverified local programs or other standard user accounts on a shared workstation must not hijack virtualization operations, inspect another user's private files, or alter machine-wide images. Sandvisor protects the host control plane through two sequential Named Pipe verification gates, caller-impersonated filesystem operations, server-side path integrity, and hardened host directories.

Gate 1 enforces signed release client verification. On Authenticode-signed official releases, the background service verifies each connecting client executable's digital signature offline with zero network revocation lookups and caches results per file. It checks that the client's signing certificate thumbprint matches the service's own certificate and restricts connections strictly to an explicit allowlist of Sandvisor executables residing inside the same installation directory. Unsigned local development and test builds detect the unsigned service binary automatically and bypass Gate 1 without configuration flags.

Gate 2 enforces two-tier authorization and on-demand UAC session leases. After Gate 1 succeeds, the service evaluates the caller's verified Windows Security Identifier and divides operations into two tiers. Standard users see and manage only their own sandboxes, with strict per-user ownership isolation across status responses, activity logs, and SQLite behavior telemetry queries. Because everyday sandbox launches stay inside the standard-user tier, the desktop interface never requires permanent elevation, and UIPI never blocks File Explorer drag-and-drop. Machine-wide operations (importing or deleting base images, building or maintaining software templates, modifying machine-wide service configuration, exporting full host diagnostic bundles, and viewing or managing other users' sandboxes) require either an elevated administrator token or a short-lived, memory-only, process-bound UAC administrator session lease.

When a standard-user desktop window triggers a machine-wide action, the service returns an explicit elevation requirement. The desktop application prompts Windows UAC once through a short-lived elevated helper invocation that grants a session lease bound strictly to the UI window's process identifier and exact process creation time, preventing process-ID reuse attacks. The lease lives only in service memory, expires automatically after an idle window (pruned periodically by the service without being extended by background status polling), and revokes immediately when the main window closes or hides to the system tray. Command-line invocations that attempt machine-wide operations without administrator elevation return clear elevation guidance and exit with Windows access-denied exit code 5.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart TD
    A["1. Local client connects over Named Pipe"] --> B["2. Gate 1: Offline Authenticode, thumbprint, install path, allowlist"]
    B --> C["3. Gate 2: Verified caller SID and two-tier authorization"]
    C -->|Own sandbox action| D["4. Standard-user tier: per-user ownership isolation"]
    C -->|Machine-wide action| E["5. Administrator tier: elevated token or process-bound UAC lease"]
    D --> F["6. Caller-impersonated I/O, runtime Plan 9 identity, server-side paths"]
    E --> F
```

Figure 11 traces how every host control request passes through the two-gate trust boundary before touching host storage or virtualization resources:

1. The thin tray host, on-demand desktop UI, or command-line utility opens a local Named Pipe connection to the privileged background service using Windows impersonation support.
2. On Authenticode-signed official releases, Gate 1 verifies the connecting client executable's signature offline with cached results, checks for an exact certificate thumbprint match against the service itself, and confirms the executable belongs to the allowlist inside the same installation directory. Unsigned development and test builds bypass this gate automatically.
3. Gate 2 extracts the caller's kernel-verified Security Identifier and classifies the requested command into either the standard-user sandbox tier or the machine-wide administrator tier.
4. Standard-user requests are scoped strictly to sandboxes owned by the calling SID across status snapshots, activity logs, and behavior telemetry databases, keeping user-space components unprivileged so File Explorer drag-and-drop stays unblocked.
5. Machine-wide requests require either an elevated administrator process token or an active memory-only UAC session lease verified against both process ID and process creation time. Background status polling never extends the idle timeout, closing the UI window revokes the lease immediately, and unprivileged command-line calls fail with exit code 5 and elevation instructions.
6. Authorized requests execute host file reads, ISO validation, update staging intake, and exports under Windows client impersonation, attach user Plan 9 shares strictly at runtime under the caller's verified identity token, and construct all managed disk paths server-side.

Three additional host invariants harden storage and deployment boundaries. First, all managed VHDX, snapshot, and saved-state paths are generated exclusively by the background service from strictly validated resource identifiers, ignoring client-supplied disk paths; guest credentials are redacted from status responses, and virtual disk sizes are computed server-side with epoch-invalidated caching. Second, the host data directory (`C:\ProgramData\Sandvisor`) is locked strictly to `LocalSystem` and local `Administrators` through handle-based security enforcement combined with non-reparse recursive subtree hardening; fresh installations quarantine any untrusted pre-existing directory before initializing a clean root, while in-place upgrades preserve data safely. Third, the standalone installer hardens its DLL search paths, enforces an administrator-only lock file under `%WINDIR%\Temp`, verifies SHA-256 hashes of native libraries extracted from its signed payload into an admin-only temporary directory, and fails closed without opening an elevated desktop UI if standard-user de-elevation is unavailable.

#### Cross-boundary mutual HvSocket authentication (`SVA1`) and guest hardening

Because a sandbox is designed to execute untrusted code, Sandvisor treats the guest operating system as potentially hostile once user workloads begin. Four cross-boundary controls harden the HvSocket and guest agent interface against impersonation, lateral spoofing, and tampering.

First, HCS HvSocket Security Descriptor Definition Language (SDDL)[^sddl] policies remove unprivileged host user SIDs and disable wildcard binds across all Sandvisor service tables, restricting host-side HvSocket bindings strictly to `LocalSystem` and local `Administrators` (retaining the virtual machine worker SID only in the default descriptor required by built-in Hyper-V and Plan 9 services). Inside the guest, all three HvSocket listeners (Control, VPN, and RDP) bind strictly to the parent host partition GUID instead of wildcard addresses and explicitly reject any accepted connection whose remote VM ID is the guest loopback identifier, blocking in-guest lateral HvSocket connections.

Second, every host-to-guest HvSocket stream enforces a one-round-trip mutual HMAC-SHA256 authentication protocol (`SVA1`) bound to a per-boot 256-bit session key. Before any interactive user process starts (during background standby pre-warming or cold-boot startup before shares, user apps, VPN, or RDP are activated), the host generates a random 32-byte key and delivers it via a one-shot bootstrap command. The guest agent commits the key write-once for that boot, immediately closes the bootstrap stream, and terminates any concurrent unauthenticated control connections. In guest Windows Service mode, the agent mirrors the session key to a volatile (`REG_OPTION_VOLATILE`), `LocalSystem`-only registry key so guest agent restarts and hot-updates retain the key with zero disk writes while a reboot erases it automatically. Unauthenticated VPN and RDP channels fail closed whenever the key is not yet bootstrapped. Across hibernation (`.vmrs`), the host protects the session key with machine-scoped DPAPI in an atomic sibling `.vmrs.key` file, restores and re-registers it on resume, and deletes both files together.

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant H as Host Background Service
    participant G as Guest Agent (LocalSystem)
    participant V as Volatile Guest Key / DPAPI .vmrs.key

    Note over H,G: Pre-userland boot (Standby pre-warm or Cold start)
    H->>G: BootstrapSessionKey (256-bit random K_vm, write-once)
    G->>V: Store K_vm in REG_OPTION_VOLATILE (LocalSystem-only ACL)
    G-->>H: Lock bootstrap and close any unauthenticated control streams
    Note over H,G: Every Control (1), VPN (2), or RDP (3) HvSocket stream
    H->>G: ClientHello ("SVA1" + channelId + 16B clientNonce)
    G-->>H: ServerHello (16B serverNonce + HMAC(K_vm, "SVA1-S" || ch || cNonce || sNonce))
    H->>G: Verify ServerMac constant-time and send ClientMac (HMAC "SVA1-C")
    G-->>H: Verify ClientMac constant-time and promote authenticated channel
    Note over H,V: On hibernate, DPAPI-protect K_vm to .vmrs.key, then restore and delete both on resume
```

Figure 12 traces the per-boot mutual HvSocket authentication lifecycle across bootstrap, channel handshakes, agent restarts, and hibernation:

1. Before any user program runs inside the virtual machine, the host background service generates a fresh 256-bit random session key and delivers it to the guest agent over the one-shot bootstrap command, verifying key commitment with an authenticated identity probe if a transport reset occurs mid-bootstrap.
2. In guest service mode, the guest agent writes the key into a memory-backed volatile registry key locked strictly to `LocalSystem`, keeping zero key material on disk while surviving agent crashes or hot-updates.
3. Immediately upon committing the key, the guest agent seals the write-once bootstrap state, closes the bootstrap connection, and drops any concurrent unauthenticated control streams.
4. For every subsequent Control, VPN, or RDP HvSocket connection, the host sends a 21-byte `ClientHello` carrying the `SVA1` magic header, the exact channel identifier byte, and a fresh 16-byte random client nonce.
5. The guest agent replies with a 48-byte `ServerHello` containing a fresh 16-byte server nonce and a 32-byte HMAC-SHA256 tag over the directional server label (`SVA1-S`), channel identifier, and both nonces.
6. The host verifies the server tag in constant time to authenticate the guest agent and replies with a 32-byte `ClientMac` computed over the directional client label (`SVA1-C`), channel identifier, and both nonces, preventing cross-channel relay or reflection attacks.
7. The guest agent verifies the client tag in constant time before activating the stream (authenticating VPN mux transports asynchronously so an unauthenticated peer cannot block accept or tear down a live tunnel). When an eligible persistent sandbox hibernates, the host saves the key in a DPAPI-protected sibling `.vmrs.key` file and deletes both files together upon resume or invalidation.

Third, inside the guest, the agent hardens its own binary directories with protected Access Control Lists that strip inheritance and skip reparse points: the guest agent directory grants full control only to `LocalSystem` and `Administrators` with read-and-execute access for standard users (preserving interactive RAIL launcher execution without write privileges), while the separate VPN runtime directory grants access strictly to `LocalSystem` and `Administrators`. During in-place guest agent hot-updates, the agent enforces anti-TOCTOU checks by verifying that the staged binary is a direct non-reparse child of its directory, resetting inherited permissions before opening a read-shared handle-locked stream for SHA-256 verification, and promoting the executable atomically on the same volume.

### 8.3 Dual-channel automatic updates, non-destructive upgrades, and two-tier compatibility

A desktop virtualization tool intended for long-term use must deliver security fixes smoothly without forcing users to re-import Windows ISOs, lose persistent workspaces, or forfeit historical inspection records. Sandvisor combines a verified dual-channel automatic update pipeline with atomic, rollback-safe upgrades and two-tier storage compatibility.

#### Verified dual-channel automatic update architecture

Sandvisor supports two independent release channels: Stable and Pre-release. Every official release published through the protected signing workflow updates channel manifests (`updates/stable.json` for stable releases and `updates/prerelease.json` for all releases) hosted on GitHub Pages via a serialized job guarded by strict Semantic Versioning (SemVer)[^semver] 2.0.0 monotonic comparison so no feed can ever regress to an older version. Each manifest declares its schema version, channel, release version, minimum Windows build, minimum supported Tier 0 base image and Tier 1 template compatibility versions, and installer asset metadata (filename, exact size, and SHA-256 digest).

The single-flight update coordinator runs inside the resident thin Win32 tray host on signed production installations (matching the registered machine uninstall path). It defaults to the installed build's channel until the user explicitly chooses Stable or Pre-release in Settings. Switching from a pre-release build back to Stable enters an explicit ahead-of-stable state without forcing a downgrade, waiting cleanly until Stable surpasses the installed version. Periodic checks apply randomized startup jitter, run every six hours with exponential failure backoff, and resume automatically on system wake or network reconnection.

![Figure 13 Dual-channel verified automatic update and compact installer pipeline](assets/fig9-auto-update-pipeline.svg)

Figure 13 traces the six stages of the end-to-end verified automatic update and compact upgrade pipeline:

1. Channel manifest discovery instantiates a fresh ephemeral HTTPS client per check (eliminating idle tray sockets and picking up current system proxies immediately) restricted strictly to HTTPS default port 443 with no embedded credentials, manual redirect validation up to five hops, and a host allowlist pinned to Sandvisor's GitHub Pages endpoint. Background checks send persisted per-channel HTTP ETag[^etag] headers (`304 Not Modified`) to minimize bandwidth, while manual checks bypass cached ETags and clear skipped versions.
2. When a newer SemVer 2.0.0 version satisfies the host's Windows build requirement, the ephemeral downloader derives the official GitHub Releases installer URL strictly from the verified version tag and never trusts URL fields inside the manifest JSON, enforcing host allowlists across redirects, exact content-length bounds, a 512 MiB cap, free-space pre-checks on both temporary and staging drives, and constant-time SHA-256 verification. Before starting an automatic background download, a Native AOT COM check against the Windows Network Cost Manager detects metered connections (cellular, fixed cap, roaming, or data-limit warning) and pauses background downloads automatically while keeping manual downloads available.
3. Once downloaded into user temp space, the tray host invokes the Authenticode-gated update staging command on the privileged background service. Under Windows client impersonation, the service opens the caller's file with an exclusive write lock and no-reparse flags, verifies handle identity, and copies bounded bytes into an administrator-only temporary staging directory. Holding a single locked file handle throughout, the service computes a streaming SHA-256 hash, validates Authenticode via `WinVerifyTrust` directly on the open handle (checking online revocation with offline fallback while hard-rejecting revoked certificates), confirms the Code Signing extended key usage and a valid RFC 3161[^rfc3161] cryptographic timestamp counter-signature, pins the publisher against the installed binary (supporting exact thumbprint match or normalized Subject and Issuer organization match for annual certificate renewal), verifies signed PE version metadata, and enforces strict anti-downgrade and channel rules.
4. Only after every cryptographic and metadata check passes does the service move the installer atomically into a version-derived subdirectory under the hardened sibling staging root (`C:\ProgramData\SandvisorUpdates\`). That sibling root keeps `.tmp\` locked strictly to `LocalSystem` and `Administrators` while granting `Users` read-and-execute permissions on verified version directories so standard-user elevation requests can launch the staged installer without exposing `C:\ProgramData\Sandvisor`. Staging enforces a two-version retention quota, evicts abandoned temporary files, logs post-upgrade version transitions on startup, and schedules staged-cache cleanup after a 60-second delay so the exiting updater completes cleanly.
5. Once staged, the adaptive top-bar trigger transforms into a crisp blue `CircleArrowUp` ready indicator (adding an amber corner indicator whenever the update raises minimum base image or template compatibility versions), and the Win32 tray menu prepends a matching restart-to-update entry. Before launching UAC, safety gates block updates while a base image or template build is active and display a confirmation dialog listing running sandboxes, other users' active sandboxes, active template maintenance, or compatibility impacts. Immediately prior to elevation, the tray host re-verifies the staged installer path, ownership, and local Authenticode signature before invoking UAC and exiting cleanly.
6. The elevated installer executes in compact `--update` mode (`440 px` borderless progress window) with hardened DLL search paths (`/DEPENDENTLOADFLAG:0x800`), an administrator-only single-instance lock file, strict anti-downgrade enforcement, non-tree-killing process shutdown, and Windows Restart Manager release of `dllhost.exe` shell extension locks without terminating File Explorer. It preserves existing context-menu and desktop-shortcut opt-outs, backs up current host binaries with full automatic rollback on any failure, relaunches the desktop host de-elevated under the interactive user token (failing closed if de-elevation is unavailable), and emits a one-shot post-upgrade confirmation toast.

#### Non-destructive data migrations, two-tier compatibility, and automatic guest updates

Alongside host binary updates, Sandvisor protects persisted user data across four layers. First, global host state (`state.json`, currently schema version 4) and per-sandbox SQLite behavior databases carry explicit schema versions inside the hardened host data directory. Configuration writes flush to temporary staging files before atomic replacement, and every forward migration creates a timestamped pre-migration backup automatically (for example, migrating legacy GPU defaults safely to opt-in disabled while preserving explicit user GPU device selections and backfilling ownership metadata).

Second, Tier 0 base images contain only pure Windows 11 OS files from DISM and UEFI boot configuration and stay permanently immutable and reusable across major upgrades without re-importing an ISO. Tier 1 software templates anchor randomized guest provisioning and two-tier compatibility lockouts so breaking guest upgrades invalidate only outdated templates and their child sandboxes while keeping compatible base images reusable and historical SQLite behavior databases readable.

Third, minor guest agent updates and bundled VPN tunnel runtimes deploy automatically over authenticated HvSocket without touching read-only parent disks. When the host service connects to a running virtual machine, it compares the guest agent version against the release version, streams the stripped-metadata binary with its SHA-256 digest into the guest agent directory, verifies integrity over a locked handle after ACL normalization, swaps executables atomically on the same volume, and restarts the service cleanly while preserving the volatile `SVA1` session key. For ephemeral sandboxes, background standby completes guest updates before pausing, adding zero wait time on launch. Table 8 summarizes all upgrade and compatibility safeguards.

Table 8: Upgrade safety, auto-update, and compatibility guarantees

| Managed asset | Integrity and version tracking | Protection and recovery mechanism |
| :--- | :--- | :--- |
| Dual-channel auto-update packages | SemVer 2.0.0 monotonic feeds, derived GitHub URLs, handle-locked SHA-256, Authenticode, RFC 3161, publisher pin, and PE anti-downgrade | Metered-network auto-download pause, sibling `SandvisorUpdates` staging with 2-version quota, pre-UAC re-verification, and running-sandbox / compatibility-impact safety gates |
| Host binaries and shell extension | Single release version, hardened DLL search paths, admin-only lock file, and signed payload SHA-256 verification | Pre-upgrade backup with automatic rollback; Restart Manager releases only `dllhost.exe` locks; preserved shortcut/menu opt-outs; fail-closed standard-user relaunch |
| Host data directory and configuration state | Explicit schema version (v4), handle-based System/Admin ACLs, and atomic replacement | Fresh installs quarantine untrusted folders; upgrades preserve data with timestamped pre-migration backups and non-destructive migrations |
| Bundled offline guest installers and runtimes | Bundled with installer and checked against pinned SHA-256 digests | Official WinFsp MSI and VPN tunnel runtimes stage offline during Tier 1 template provisioning with no mid-setup download |
| Tier 0 base images | Independent base-image format version, read-only lock, and parent dependency checks | Pure Windows 11 OS disk stays permanently immutable and reusable across major upgrades with no ISO re-import |
| Tier 1 software templates and derived sandboxes | Independent template environment version and read-only lock | Breaking guest upgrades mark only outdated templates and child sandboxes delete-only with one-click cascade cleanup while preserving base images |
| Per-sandbox behavior databases | Per-database schema version metadata | Automatic pre-migration backup; historical SQLite telemetry stays readable in read-only mode even when a sandbox is locked outdated |
| Guest agent and VPN tunnel runtimes | Handshake version check, anti-TOCTOU handle-locked SHA-256 verification | Atomic same-volume swap preserving volatile `SVA1` key; read-only parent disks remain untouched |
| Hibernation memory files and keys | Bound to product version, snapshot chain, hardware edits, and device topology | Both `.vmrs` and DPAPI-protected `.vmrs.key` deleted atomically on upgrades, snapshots, compaction, GPU/Plan 9 activation, or hardware edits |

### 8.4 Multi-component diagnostics, Windows Event Log capture, and export redaction

Diagnosing virtualization, GPU-PV, networking, or desktop shell issues across host services, user-space processes, and isolated virtual machines requires unified observability that never leaks personal workstation identifiers when a user shares a support bundle.

Sandvisor implements a zero-dependency multi-component diagnostic architecture built around a lightweight sink abstraction, zero-allocation interpolated debug handlers, and a shared Native AOT exception formatter that preserves nested inner-exception chains, Win32 and socket error codes, and structured HCS/HCN result payloads. All host processes write size-capped UTF-8 rolling logs (5 MiB per file, up to 8 retained archives) with a 5-second identical-message deduplication window to prevent log storms. Storage separates machine-wide logs (`C:\ProgramData\Sandvisor\logs\` for `service.log`, `setup.log`, and persisted `guest-*.log` snapshots capped at 2 per sandbox and 16 total) from per-user interactive logs (`%LocalAppData%\Sandvisor\logs\` for `tray.log`, `ui.log`, `rail-worker-*.log`, `cli.log`, and failure-only `shellext.log`). Inside the UI process, an Avalonia diagnostics bridge routes framework warnings and unhandled UI-thread exceptions directly into `ui.log`. Inside every sandbox, the guest agent maintains a split in-memory ring buffer holding 64 permanently pinned startup entries alongside a 1,500-entry rolling tail, forwards RAIL launcher diagnostics into the ring buffer, and attaches live ETW, GPU-PV, and Plan 9 subsystem snapshots within a strict 1 MiB payload budget that preserves both header/startup sections and the newest tail.

Two operational log levels (`Standard` for lifecycle milestones, warnings, and errors; `Debug` for verbose IPC, HCS/HCN, and Avalonia traces) synchronize live across the service, tray host, UI, spawned workers, and running guest agents without restarting any process. Alongside rolling logs, a Native AOT Windows Event Log collector queries Warning, Error, and Critical events from the past 48 hours across seven virtualization and application channels (Application, System Service Control Manager, Hyper-V Compute Admin and Operational, Hyper-V Worker Admin, Host Network Service Admin, and WinNat Operational) bounded by a 3-second wall-clock budget, a 50-event global cap, and DTD-disabled XML parsing.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    M["1. Machine Logs (Service, Setup, Guest 1 MiB)"] --> B["4. Service Online Bundle (Env, State, Event Logs)"]
    E["2. 7-Channel Windows Event Logs (48 h, 3 s Cap)"] --> B
    U["3. Per-User Logs (Tray, UI, RAIL, CLI, ShellExt)"] --> C["5. Client Append or Offline Fallback ZIP"]
    B -->|"Ephemeral 128-bit HMAC Key via IPC"| C
    C --> R["6. Streaming Redacted Support ZIP (Zero Lookup Table)"]
```

Figure 14 traces how multi-component logs and environment snapshots combine into a correlation-preserving redacted support archive:

1. Machine-wide rolling logs record background service activity (tagged with 8-character IPC request correlation IDs), self-contained installer actions (releasing file handles immediately after each write so uninstall cleanup never blocks), and budgeted 1 MiB guest snapshots persisted on export, failure, or warning conditions.
2. On export, the Native AOT Windows Event Log collector gathers bounded 48-hour Warning, Error, and Critical records from seven host virtualization and system channels within a hard 3-second timeout, annotating inaccessible channels cleanly without aborting export.
3. Per-user interactive processes flush their separate rolling logs (`tray.log`, `ui.log`, `rail-worker-*.log`, `cli.log`, and failure-only `shellext.log`) together with display topology and local updater state summaries.
4. During online export (from Settings or `sandvisor-cli export-diagnostics`), the background service pulls fresh diagnostics from running sandboxes, generates a fresh ephemeral 128-bit random HMAC-SHA256 key, redacts host environment, `state-redacted.json` (with protected passwords pre-scrubbed), activity timeline, Windows Event Logs, and prefix-quota-selected machine logs into an admin-only staging archive, writes the ZIP to the caller's chosen path under Windows client impersonation, and returns the ephemeral key for that single export.
5. The desktop UI or CLI uses the exact same ephemeral HMAC key to append redacted per-user logs, display topology, and updater state into the archive so anonymized user and host tokens match consistently across service and client files. Whenever the service is offline or UAC elevation is unavailable or cancelled, both Settings and CLI fall back automatically to generating an offline client diagnostic bundle containing local logs, display metadata, service statuses, and user-readable event logs.
6. Streaming line-by-line redaction replaces credentials and tokens with `[REDACTED]` and maps personal user profile names, domain SIDs, UNC hostnames, structured username/host/domain fields, email addresses, and non-generic host machine names to stable 6-hex-character pseudonyms (`<USER-xxxxxx>`, `<HOST-xxxxxx>`, `<EMAIL-xxxxxx>`), discarding the ephemeral HMAC key immediately after export with zero persisted lookup table.

### 8.5 Windows 11 Fluent desktop shell, `Sandvisor.UI`, decoupled onboarding, and live configuration

The desktop interface follows the Windows 11 Fluent Design System[^fluent], powered by the standalone Native-AOT-compatible `Sandvisor.UI` design system library defining design tokens, motion primitives, compact unified controls, and Lucide outline icons. Complete localization covers four UI languages (`en-US`, `zh-CN`, `zh-TW`, and `ja-JP`) with BCP-47[^bcp47] fallback across the desktop shell, background service messages, standalone installer, and Windows 11 shell extension.

Windows 11 Mica[^mica] backdrop material renders strictly on the collapsible left navigation rail (`204 px` expanded, `58 px` collapsed) using grayscale text antialiasing to eliminate ClearType subpixel fringing, paired with a theme-reactive solid fallback whenever transparency is unavailable and a live Settings toggle (`Sidebar Mica effect`) that switches backdrop state without restarting. The navigation rail stays dedicated exclusively to pure navigation: Home at the top, followed by Sandboxes, Templates, Base Images, Behavior Inspector, Activity Log, and Settings anchored at the bottom with Fluent left-edge selection pills.

Global health, standby readiness, background tasks, and automatic update alerts live in an adaptive top-bar status trigger positioned in the window chrome. When idle, it displays a quiet outline Activity icon with a corner status dot (turning blue when an update is available). When an update is staged and ready to install, the icon transforms in place with zero width shift into an Apple Pro Blue `CircleArrowUp` indicator (with an optional amber corner dot for compatibility impacts). When tasks are active, standby preparation has failed, or the service is offline, the trigger expands automatically into a compact status pill. Clicking the trigger opens a `292 px` floating popover displaying Quick Launch standby readiness, service status, active task progress with jump links, contextual update action cards, and a link to the Activity Log.

The Quick Launch Home composer pairs a recessed drag-and-drop well on the left with compact horizontal key-value controls on the right: launch target (New or Existing sandbox), post-close lifecycle (Auto-clean or Keep data), network policy (Offline, Internet, or Custom covering VPN Tunnel, Local Network Bridge, and Custom NAT), and compatible template selection. Beneath a subtle hairline divider sit per-launch overrides for Clipboard direction and a paired toggle row for Behavior monitoring (UAC-free per-launch override) and opt-in GPU acceleration (default OFF). Beneath the composer, a flat hairline list shows recent and active sandboxes that accept direct file drops onto any row and surface unresponsive-agent recovery icons when needed.

Inside Sandboxes, a collapsible, user-resizable list rail sits beside a six-tab workspace covering live overview metrics, general settings, network isolation, shared folders and peripherals, compute and GPU selection (adapting to zero, one, or multiple GPUs), and snapshot management. Settings pins a sticky search bar at the top (`Ctrl+F` focus, `Esc` clear) backed by a compiled multi-term filter spanning all sections and localized aliases, alongside a compact About section with an in-app Third-Party Licenses viewer. First-run onboarding presents a decoupled three-stage progress flow (ISO and edition selection, independent Base Image build, and independent Software Template creation with live checklist progress and cancellation), routing Skip directly to the currently active section (`Base Images` during an image build, `Templates` during a template build, or `Home` otherwise) while reflecting active builds on the Home composer overlay.

Configuration controls distinguish cleanly between live settings and restart-required hardware settings. On any running ephemeral or persistent sandbox, users can change the security border color, toggle behavior monitoring, adjust compatible NAT modes and allowlist rules, switch the target host VPN adapter, toggle between Offline and VPN Tunnel modes, and add or remove Plan 9 shared folders immediately with no restart. Hardware topology controls (virtual CPU count, memory limit, GPU-PV toggle and device selection, and switching between adapter-free and Hyper-V virtual-NIC topologies) queue for the next restart on persistent sandboxes and lock cleanly on running ephemeral sandboxes.

![Figure 15 Windows 11 Fluent desktop shell (Sandvisor.UI), status popover, and detached windows](assets/fig8-fluent-ui-layout.svg)

Figure 15 illustrates the desktop shell structure, top-bar status popover, thin tray residency, and detached native sandbox windows:

1. The collapsible left Mica navigation rail separates pure navigation from global status. Home sits active at the top with a Fluent left accent pill, followed by Sandboxes, Templates, Base Images, Behavior Inspector, and Activity Log, with Settings (featuring sticky `Ctrl+F` search) anchored cleanly at the bottom.
2. The adaptive top-bar status and update trigger sits quietly in the window chrome and opens the floating status popover on demand, surfacing Quick Launch standby readiness, service connection state, active task progress, contextual automatic update cards (such as Update Ready with one-click restart), and a direct link to the Activity Log.
3. The left recessed drop well inside the Quick Launch composer accepts dragged files, installers, archives, and folders alongside file picker, folder picker, and `Ctrl+V` clipboard paste triggers, routing single files into isolated guest user-profile storage and folders into read-only Plan 9 mounts.
4. The adjacent right panel arranges launch controls in compact horizontal rows (Target, After closing, Network, Template) separated by a hairline from per-launch overrides for Clipboard direction and paired Behavior monitoring and opt-in GPU acceleration toggles.
5. The lower section lists recent and active sandboxes separated by clean hairlines. Active rows display live window counts and unresponsive-agent badges when needed, jump directly into the Behavior Inspector, and serve as drop targets to open additional files inside an existing sandbox.
6. Launching a target opens detached native application windows and projected UAC elevation dialogs through a dedicated isolated RAIL worker process backed by a cloaked Win32 HWND container and anti-spoofing DWM security borders. Beneath the management window, the resident thin Win32 tray host keeps RAIL windows running after the UI process exits completely on close and delivers native Windows 11 WinRT progress notifications.

A complete catalog of user-facing capabilities and end-to-end usage scenarios is available in [docs/feature-list.md](feature-list.md).

## 9. Platform constraints and architectural mitigations

Table 9 lists the major Windows virtualization, graphics, networking, and desktop platform boundaries and how Sandvisor addresses each one at the architectural level.

Table 9: Platform constraints and architectural mitigations

| Platform constraint | Practical impact | Sandvisor architectural mitigation |
| :--- | :--- | :--- |
| HCS `AssignmentMode="Default"` silently skips non-POST GPUs and `vhdmp.sys` enforces exclusive leaf VHDX locks | Default GPU-PV fails silently on virtual-display or RDP hosts, and concurrent VMs cannot share one raw driver VHDX | Builds a content-addressed read-only NTFS driver cache parent VHDX, attaches an ephemeral per-VM LUN 1 differencing leaf, mounts natively at `HostDriverStore`, and hot-plugs via explicit `AssignmentMode="List"` with canonical uppercase `GPUPARAV` paths and single Code 43 recycle |
| HCS does not support memory hibernation when GPU-PV or Plan 9 is attached | Sandboxes with GPU acceleration or live shared folders cannot save `.vmrs` memory states | Ephemeral runs use GPU-ready paused standby holding zero VRAM while idle; eligible persistent sandboxes save `.vmrs` paired with DPAPI `.vmrs.key` and invalidate both cleanly on GPU, Plan 9, upgrade, snapshot, or hardware changes |
| Dynamic WFP sessions drop isolation rules if the host service crashes | A transient service crash could expose running NAT sandboxes to host and LAN traffic | Pairs a static (non-dynamic) IPv4 WFP session (with transactional sublayer orphan cleanup, CGNAT blocking, and debounced live host IP refresh) with kernel HCN VFP virtual switch ACLs blocking IPv6 ULA, NAT64, and host IPv6 addresses |
| Modern Windows 11 restricts HCN networking and WFP filtering to system privileges | Standard users and local Hyper-V Administrators cannot create virtual networks directly, while a privileged local service creates a host trust boundary | Isolates privileged operations in a LocalSystem service behind a two-gate Named Pipe (offline Authenticode check plus two-tier SID ownership and process-bound UAC leases) without permanent UI elevation |
| Untrusted guest workloads can target cross-boundary HvSocket channels, icon decoders, or offline disk scans | Unauthenticated HvSocket peers, crafted PNG icons, huge transfers, or symlinked disks could attack or exhaust the host | Enforces parent-only guest binds, per-boot mutual `SVA1` HMAC-SHA256 auth across Control/VPN/RDP, strict PNG IHDR validation, mux/transfer/differ bounds, and native guest `SCClipLevel` clipboard enforcement |
| Privileged host services risk file-access escalation over untrusted user paths and junctions | A LocalSystem service reading caller-supplied paths or mounting shared folders directly can bypass host NTFS ACLs | Executes caller-supplied host reads, ISO validation, update staging intake, and exports under Windows client impersonation, attaches Plan 9 shares strictly at runtime with verified caller identity (fail-closed), and generates managed disk paths server-side |
| Rich cross-platform desktop UI frameworks hold resident RAM and GPU resources when minimized to tray | Keeping Avalonia/Skia resident permanently increases background memory and idle wake overhead | Splits a pure zero-Avalonia Win32 tray host from an on-demand `--ui` process that exits completely on close, gates infinite animations on effective visibility, unmounts heavy views on leave, and uses event-driven standby exit waits |
| Windows 11 App Notifications require medium-integrity identity and AUMID shortcut registration | Elevated processes cannot emit WinRT toasts and legacy tray balloons lack live progress bars | Runs Native AOT WinRT COM ABI bindings inside the standard-user tray host with Start Menu `IPropertyStore` AUMID/CLSID registration and RAIL foreground focus suppression |
| Windows 11 Home hosts lack a local virtualization service certificate, and Home guest ISOs omit Remote Desktop | Home hosts fail initial HCS boots without a certificate; Home guest ISOs cannot stream RAIL windows | Service provisions the host virtualization certificate automatically on startup; onboarding validates guest ISOs and guides users to Pro, Enterprise, or Education editions |
| Launching a desktop app from an elevated installer triggers UIPI drag blocks, and `dllhost.exe` locks modern MSIX extensions | File Explorer cannot drag files onto elevated windows, and shell extension upgrades can fail or force Explorer restarts | Installer uses Restart Manager to release only `dllhost.exe` locks, hardens DLL search paths, and relaunches the desktop host via the interactive standard user token, failing closed if de-elevation is unavailable |
| Mixed-DPI multi-monitor hosting can introduce spurious scrollbars in cross-platform UI wrappers | Hosting the ActiveX RDP client inside a cross-platform framework window causes scaling drift across monitors | Each isolated window worker hosts the Remote Desktop client directly inside a native cloaked Win32 HWND container |
| Breaking guest-environment updates traditionally require rebuilding full OS images | Users lose time re-importing multi-gigabyte Windows ISOs when internal guest layouts change | Decoupled Tier 0 base images contain only DISM OS files and UEFI boot configuration, while Tier 1 templates hold randomized guest provisioning and anchor delete-only compatibility lockouts without invalidating base images or historical telemetry |
| Standard WinFsp directory junctions fail Windows AppInfo elevation path checks | Launching installers directly from shared folders fails UAC signature path resolution | Guest agent registers Plan 9 volumes directly with the Windows Mount Manager to bind canonical volume mount points |
| Hyper-V external switches cannot bind Layer 3 TUN VPN adapters and host NAT forwarding breaks under split-tunnel or kill-switch VPNs | Traditional bridging fails on WireGuard, Clash TUN, Tailscale, and corporate VPN adapters, while NAT forwarding leaks or stalls | Runs VPN Tunnel sandboxes with zero Hyper-V virtual NIC, bridges a guest Layer 3 Wintun adapter over `SVA1`-authenticated credit-controlled multiplexed HvSocket, and pins host sockets directly to the chosen VPN interface index with kill-switch, validated DNS forwarding, and IPv6 leak guard |
| Aggressive host memory overcommit can exhaust small guest paging files | Large installers or browsers can crash when physical pages are reclaimed | Software template provisioning disables guest hibernation and establishes a dedicated guest paging floor for steady virtual commit capacity |
| HCS requires UEFI Class 3 guests and does not hot-plug virtual network adapters | Legacy BIOS images are unsupported; switching between adapter-free and virtual-NIC topologies requires restart | Standardizes on Generation 2 UEFI base images; applies compatible NAT edits, target host VPN adapter switches, and Offline / VPN Tunnel toggles live without restarting |

## Terminology notes

[^hypervisor]: A Hypervisor is a low-level virtualization layer running beneath the operating system that schedules physical processor cores and isolates memory across multiple independent virtual machines.

[^slat]: SLAT (Second Level Address Translation, known as Intel EPT or AMD NPT) is a processor hardware feature that maps guest physical memory addresses to host physical memory, preventing a virtual machine from reading or modifying host memory.

[^whp]: WHP (Windows Hypervisor Platform) is the lowest-level public Windows user-mode virtualization interface, exposing virtual processor scheduling and memory mapping primitives without device emulation.

[^wmi]: WMI (Windows Management Instrumentation) is the Windows system management framework used both by legacy Hyper-V management tools and by scripts or programs that trigger cross-process launches.

[^hcs]: HCS (Host Compute System) is the modern Windows virtualization orchestration interface used to define and manage virtual machines and containers through structured configuration documents.

[^hcn]: HCN (Host Compute Network) is the companion Windows networking interface used to configure virtual switches, NAT gateways, network endpoints, and virtual switch policies.

[^wsl2]: WSL 2 (Windows Subsystem for Linux 2) is Microsoft's Linux subsystem on Windows, built atop lightweight HCS and HCN virtual machines.

[^wsb]: Windows Sandbox is the built-in disposable desktop environment in Windows 11 Pro and Enterprise editions, built on HCS without persistent workspace support.

[^vmp]: Virtual Machine Platform is an optional built-in Windows 11 feature that enables HCS virtualization support on Windows 11 Home as well as Pro editions.

[^uac]: UAC (User Account Control) is the Windows privilege elevation mechanism that prompts the user before allowing a program to run with administrator permissions.

[^namedpipe]: A Named Pipe is a built-in Windows inter-process communication channel supporting bidirectional streams, kernel-verified client identity checks, and client token impersonation.

[^authenticode]: Authenticode is Microsoft's digital code-signing standard for attaching cryptographic signatures to Windows executables and packages so callers can verify publisher identity and binary integrity offline.

[^sid]: SID (Security Identifier) is a unique identifier assigned by Windows to every user account, group, and logon session for access control verification.

[^msix]: MSIX is Microsoft's modern Windows application package format supporting declarative shell extensions such as signed sparse packages for the Windows 11 top-level File Explorer context menu.

[^uipi]: UIPI (User Interface Privilege Isolation) is a Windows security boundary that prevents standard-privilege applications such as File Explorer from sending window messages or drag-and-drop input to elevated administrator windows.

[^vmbus]: VMBus is the high-speed synthetic communication channel connecting the host and guest partitions in the Hyper-V architecture for virtual storage, networking, graphics, and sockets.

[^vhdx]: VHDX (Hyper-V Virtual Hard Disk v2) is the native Windows virtual disk format supporting resilient metadata logging and parent-child Copy-on-Write differencing chains.

[^cow]: Copy-on-Write is a storage technique where multiple virtual machines share read-only base blocks and write modifications exclusively to their own top differencing layer.

[^dism]: DISM (Deployment Image Servicing and Management) is the built-in Windows imaging tool used to apply an official Windows installation image directly onto a clean virtual disk without booting an interactive setup wizard.

[^uefi]: UEFI (Unified Extensible Firmware Interface) is the modern firmware standard required by Generation 2 Hyper-V and HCS virtual machines in place of legacy BIOS boot.

[^oobe]: OOBE (Out-of-Box Experience) is the Windows first-boot specialization phase that configures accounts, computer names, and initial operating system settings, deferred from Tier 0 base images to Tier 1 software templates.

[^winfsp]: WinFsp (Windows File System Proxy) is a signed open-source user-mode filesystem framework for Windows, bundled and SHA-256 verified with the Sandvisor installer and staged offline during Tier 1 software template provisioning so virtual filesystems mount as standard local volumes without custom host drivers.

[^pe]: PE (Portable Executable) is the standard Windows binary format for executables and libraries; optional version strings and compiler metadata are stripped from the guest agent binary during build, while signed host installers carry authoritative version resources verified during auto-updates.

[^sha256]: SHA-256 is a cryptographic hash algorithm used to fingerprint Artifacts, derive content-addressed GPU driver cache identities, and verify binary integrity across bundled runtimes, signed updates, and guest agent hot-updates.

[^lun]: LUN (Logical Unit Number) identifies an individual virtual storage device attached to a virtual SCSI controller; Sandvisor attaches the sandbox operating system differencing disk on LUN 0 and optional per-VM GPU driver cache differencing disks on LUN 1.

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's protocol for transmitting display graphics, keyboard and mouse input, clipboard data, audio, and device redirection across sessions.

[^rail]: RAIL (Remote Applications Integrated Locally) is an RDP extension that projects individual application windows onto the local desktop and taskbar without showing a nested desktop.

[^rdpegfx]: RDPEGFX (Remote Desktop Protocol Graphics Pipeline Extension) is the modern RDP graphics transport supporting per-window composition and hardware H.264/AVC video encoding.

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream socket channel running directly over VMBus, addressed by virtual machine and service identifiers without requiring a virtual network card or TCP/IP, carrying display streams, control messages, file transfers, VPN tunnel traffic, and behavior telemetry.

[^hmac]: HMAC-SHA256 (Hash-based Message Authentication Code using SHA-256) is a keyed cryptographic authentication primitive used both for Sandvisor's per-boot mutual HvSocket channel handshake (`SVA1`) and for ephemeral correlation-preserving pseudonymization during diagnostic bundle redaction.

[^hwnd]: HWND (Window Handle) is the native Win32 kernel-managed identifier for a desktop or offscreen window; hosting the RAIL client directly in a cloaked native HWND avoids mixed-DPI scaling artifacts from cross-platform window wrappers.

[^dwm]: DWM (Desktop Window Manager) is the Windows compositing window manager responsible for assembling application window surfaces, shadows, rounded menu corners, and exact visible window bounds.

[^warp]: WARP (Windows Advanced Rasterization Platform) is the built-in CPU-based Direct3D software rasterizer in Windows, providing reliable graphics output when GPU acceleration is disabled or unavailable.

[^dpapi]: DPAPI (Data Protection API) is the built-in Windows local encryption service that binds protected secrets to the local machine or user account; Sandvisor uses local-machine scope combined with hardened host directory ACLs to protect template credentials and hibernated `.vmrs.key` session keys.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows display driver model capability that lets the host and multiple virtual machines share one physical GPU for rendering and hardware video encoding.

[^vrd]: VRD (Virtual Render Device) is the paravirtualized graphics adapter presented inside a GPU-PV-enabled virtual machine to forward Direct3D work to the host GPU driver.

[^pnp]: PnP (Plug and Play) is the Windows device management subsystem that detects hardware or virtual devices, loads matching drivers, and tracks device operational status and problem codes.

[^appcontainer]: AppContainer and LPAC (Low Privilege AppContainer) are Windows process isolation security contexts used by modern browsers and UWP apps; granting them read-and-execute ACLs on the GPU driver cache VHDX allows sandboxed GPU worker processes inside browsers to load host graphics drivers cleanly.

[^vfp]: VFP (Virtual Filtering Platform) is the packet filtering engine built into the Hyper-V virtual switch that enforces firewall policies directly at the virtual network port.

[^wfp]: WFP (Windows Filtering Platform) is the built-in Windows host kernel network filtering framework capable of inspecting and dropping packets across multiple layers before and after address translation.

[^acl]: ACL (Access Control List) is an ordered set of permit and deny rules defining which addresses, ports, or accounts may access a network endpoint, directory, registry key, or system resource.

[^cgnat]: CGNAT (Carrier-Grade NAT, RFC 6598 range `100.64.0.0/10`) is a shared private address range commonly used by internet service providers and mesh VPN overlays such as Tailscale; Sandvisor blocks it alongside RFC 1918 subnets in Internet Only mode.

[^ula]: ULA (Unique Local Address, `fc00::/7`) is the IPv6 private local-network address range equivalent to IPv4 RFC 1918 subnets, blocked by Sandvisor's HCN ACLs and VPN egress policy to prevent internal IPv6 reconnaissance.

[^nat64]: NAT64 (`64:ff9b::/96` well-known prefix and `64:ff9b:1::/48` local-use prefix) is an IPv6-to-IPv4 translation mechanism that embeds IPv4 destinations inside IPv6 addresses; blocking NAT64 prefixes prevents IPv6 packets from bypassing IPv4 private-address restrictions.

[^tun]: TUN (Network Tunnel) is a Layer 3 virtual network interface that handles raw IP packets directly without Ethernet framing or MAC addresses, used by VPN clients such as WireGuard, Clash/Mihomo, Tailscale, and OpenVPN.

[^wintun]: Wintun is a signed Layer 3 virtual network driver developed by WireGuard LLC and bundled with Sandvisor to provide a fast virtual TUN interface inside VPN Tunnel sandboxes.

[^socks5]: SOCKS5 is a standard session-layer proxy protocol (RFC 1928) used internally between the guest Wintun packet-to-stream bridge and the host VPN tunnel bridge to multiplex TCP connections and UDP datagrams cleanly over HvSocket.

[^rfc1035]: RFC 1035 defines the wire format for Domain Name System (DNS) queries and responses; Sandvisor validates direct UDP port-53 payloads against RFC 1035 query framing to prevent non-DNS tunneling through allowed VPN DNS servers.

[^plan9]: Plan 9 (9P) is a lightweight distributed filesystem protocol built into Windows HCS over HvSocket to expose host folders to virtual machines without opening network sharing ports.

[^appinfo]: AppInfo (Application Information Service) is the Windows system service responsible for UAC elevation handling and verifying executable signature paths.

[^mountmgr]: Windows Mount Manager is the kernel subsystem that assigns persistent volume identities and canonical volume symbolic links so local and virtual volumes behave consistently across Windows services.

[^impersonation]: Windows client impersonation is a built-in operating system mechanism that allows a privileged service thread to temporarily assume the calling user's security token so file opens, reads, staging intake, and exports obey the caller's exact NTFS Access Control Lists.

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows tracing architecture capable of filtering process, file, registry, and network events directly inside the operating system kernel.

[^jobobject]: A Job Object is a Windows kernel process container that automatically groups a launched process with every descendant it creates, enabling reliable lifecycle tracking.

[^processstartkey]: Process Start Key is a monotonically increasing 64-bit kernel sequence number assigned to each created process in Windows, keeping process instances distinct even after numeric process IDs are reused.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a concurrency mode for SQLite databases that lets background ingestion and interactive desktop queries run simultaneously without blocking.

[^ihdr]: IHDR is the mandatory 13-byte header chunk at the start of every PNG image file specifying image width, height, bit depth, color type, compression, filter, and interlace parameters; validating it before decoding prevents PNG decompression bombs.

[^gpt]: GPT (GUID Partition Table) is the modern UEFI disk partitioning standard containing a unique disk identifier that conflicts if a parent disk and its child differencing disk are mounted simultaneously.

[^reparsepoint]: An NTFS Reparse Point is a filesystem attribute used for symbolic links, directory junctions, and mount points that must be blocked during offline inspection, update staging, and ACL hardening to prevent path traversal onto the host.

[^winrt]: WinRT (Windows Runtime) is Microsoft's modern COM-based Windows API platform; Sandvisor invokes inbox `Windows.UI.Notifications` WinRT interfaces directly via Native AOT COM ABI bindings with zero third-party notification dependencies.

[^aumid]: AUMID (Application User Model ID) is a Windows application identifier registered on Start Menu shortcuts and registry keys so Windows 11 can attribute, group, and route click activations for native App Notifications accurately.

[^restartmanager]: Windows Restart Manager is a built-in Windows service that identifies processes holding open locks on files scheduled for update or removal so installers can release targeted surrogate processes (`dllhost.exe`) without terminating File Explorer.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) compiles .NET applications directly into standalone native machine code executables with no runtime JIT compiler or preinstalled .NET runtime dependency.

[^sddl]: SDDL (Security Descriptor Definition Language) is the standardized Windows string syntax used to declare strict owner and Access Control List permissions on kernel objects, HvSocket endpoints, directories, and volatile registry keys.

[^semver]: SemVer (Semantic Versioning 2.0.0) is a structured `MAJOR.MINOR.PATCH[-PRERELEASE]` versioning specification used by Sandvisor's dual-channel update feeds and installer anti-downgrade verification to compare stable and pre-release versions unambiguously.

[^etag]: ETag (Entity Tag) is an HTTP response validator identifying a specific version of a resource; sending `If-None-Match` lets Sandvisor's update client receive compact `304 Not Modified` responses when a channel manifest has not changed.

[^rfc3161]: RFC 3161 is the internet standard for trusted cryptographic timestamping, proving that a binary was signed while its code-signing certificate was valid so signatures stay verifiable after certificate expiration or renewal.

[^fluent]: Fluent Design System is Microsoft's Windows 11 visual design language emphasizing clear hierarchy, adaptive light and dark themes, and consistent keyboard and mouse feedback.

[^mica]: Mica is a dynamic Windows 11 desktop backdrop material that softly tints application surfaces with the user's desktop wallpaper at low rendering cost.

[^bcp47]: BCP-47 is the IETF standard for language and region tags such as `en-US`, `zh-CN`, `zh-TW`, and `ja-JP`, allowing software to match system preferences and resolve ordered fallbacks predictably.
