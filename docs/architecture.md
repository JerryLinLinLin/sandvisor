**English** | [简体中文](architecture.zh-CN.md)

# Sandvisor technical architecture specification

Version: 1.6
Target platform: Windows 11 x64
Core technologies: .NET 10 Native AOT, Avalonia, Sandvisor.UI, Windows HCS, Windows HCN, Static WFP, VHDX, GPU-PV, RDP RAIL, Virtual Plan 9, WinGet Index, Mutual HvSocket Auth, UI Automation, Kernel ETW, SQLite WAL, WinRT App Notifications

## 1. Overview and design goals

Running an unverified installer, inspecting an unfamiliar code repository, or isolating a commercial desktop client on a daily workstation carries clear security risks. Untrusted software can read personal files, inspect saved credentials, modify system settings, or probe other devices on the local network.

For decades, desktop isolation on Windows followed two distinct approaches, each carrying a structural trade-off. The first approach is the filter-driver sandbox. A filter-driver sandbox installs a custom driver inside the host Windows kernel, intercepts file and registry operations, and redirects writes into a private directory. Applications start quickly because they continue sharing the host operating system. However, maintaining signed host kernel drivers is fragile across Windows updates, kernel-mode installers frequently fail inside redirected layers, and any host kernel vulnerability still affects the shared workstation.

The second approach is the traditional desktop virtual machine. A full virtual machine isolates the operating system in processor hardware, offering a strong security boundary that supports both user-mode programs and kernel-mode drivers. In everyday desktop use, however, traditional virtual machines impose heavy operational overhead. Users must interact with a nested desktop window, wait through full operating system boots, copy files manually across boundaries, and assemble separate tools to inspect program behavior.

Sandvisor combines hardware virtualization with the ergonomics of native Windows 11 desktop applications. Users can right-click files or folders in File Explorer, drop items onto the main window, or control sandboxes from the command line. Every sandbox runs a complete, isolated Windows 11 virtual machine that supports both user-mode software and kernel-mode drivers. Sandboxed applications appear directly on the host desktop as standard top-level windows framed by a color-coded security border, eliminating the nested desktop window.

Each sandbox operates in one of two lifecycle modes. An ephemeral sandbox handles disposable tasks: once the target application and all of its descendant processes exit, Sandvisor shuts down the virtual machine and deletes its session disk automatically. A persistent sandbox maintains long-term workspaces across restarts. It preserves installed software, configuration, and files, and supports read-only snapshots, rapid rollback, saved memory states, and offline disk compaction.

Five design principles govern the system architecture. First, Sandvisor installs zero custom kernel drivers on the host machine. Virtualization, virtual storage, packet filtering, graphics sharing, and desktop notifications build strictly on built-in Windows platform interfaces.

Second, virtual storage separates clean Windows base images from reusable software templates and per-sandbox working disks. Users import an official Windows 11 ISO once, keep that base image reusable across major Sandvisor updates, and manage pre-installed template applications through a built-in Software Store.

Third, host processes separate cleanly by privilege level and lifetime. A lightweight Win32 tray host stays resident with minimal memory overhead, the desktop management interface runs only while its window is open, and each running sandbox receives its own isolated window worker process.

Fourth, security boundaries enforce defense in depth on both sides of the virtualization boundary. Signed inter-process communication and per-user access control protect the host background service, while per-boot cryptographic authentication and strict resource limits protect the host against untrusted guests.

Fifth, every component compiles to standalone native machine code with verified automatic updates, multi-channel signed distribution, and privacy-safe diagnostic exports. Table 1 summarizes these architectural decisions.

Table 1: Core architectural decisions

| Architectural area | Selected approach | Rationale |
| :--- | :--- | :--- |
| Isolation boundary | Hardware virtualization (Hyper-V architecture) | Runs an independent Windows 11 kernel per sandbox for both user-mode apps and kernel-mode drivers with zero custom host drivers |
| Host operating system | Windows 11 x64 Home, Pro, Enterprise, or Education | Relies only on the built-in Virtual Machine Platform feature rather than the full Hyper-V management role |
| Guest operating system | Windows 11 x64 Pro, Enterprise, or Education | Seamless application windows require the built-in Remote Desktop service absent from Home guest editions |
| Storage and templates | Pure base images, read-only templates with built-in Software Store, and per-VM LUN 1 GPU cache disks | Keeps base images valid across upgrades, automates template app setup, and prevents multi-VM disk lock conflicts |
| Window display and graphics | Per-sandbox RDP RAIL worker with live DPI scaling, mouse-warp blocking, and opt-in GPU-PV | Displays sandbox apps and UAC prompts as native desktop windows and enables hardware graphics on demand with software fallback |
| Network and file exchange | Five network modes (HCN, static WFP, adapter-free VPN tunnel) plus isolated copy, Virtual Plan 9, and folder sharing | Blocks host and local network access even after a service crash, routes traffic through host VPN adapters, and controls file exposure per item |
| Behavior inspection | Kernel-filtered ETW collection, per-sandbox SQLite WAL storage, and sequential offline VHDX diffing | Records processes, files, registry persistence, and DNS activity live while verifying created Artifacts after shutdown |
| Automation and AI integration | Scriptable `sandvisor` CLI, headless HvSocket `exec` and `cp`, multi-sandbox GUI automation, and explicit guest UAC handling | Supports both headless scripts and live visual automation without interfering with the host mouse cursor |
| Security and updates | Signed two-gate Named Pipe, per-boot mutual HvSocket auth, non-blocking setup, and dual-channel verified auto-updates | Keeps daily UI unprivileged, separates users on shared PCs, enforces signed updates, and preserves user data across upgrades |
| Diagnostics and build | .NET 10 Native AOT, separated rolling logs, Windows Event Logs, and ephemeral HMAC redaction | Removes runtime prerequisites, supports four UI languages, and exports privacy-safe support archives |

## 2. Virtualization foundation and system architecture

Modern x64 processors include hardware virtualization extensions that allow a low-level Hypervisor[^hypervisor] to execute beneath the operating system. Using hardware Second Level Address Translation (SLAT)[^slat], the Hypervisor divides physical memory into hardware-enforced compartments. Each sandbox executes its own complete Windows 11 kernel inside an assigned memory compartment. Even if untrusted software obtains full administrator privileges inside a sandbox, processor hardware prevents it from reading host memory or modifying host kernel objects.

Windows 11 provides three public user-mode programming interfaces to this virtualization engine, each designed for a different layer of control. At the lowest level, the Windows Hypervisor Platform (WHP)[^whp] exposes raw virtual processors and memory pages, requiring callers to implement firmware, storage controllers, and virtual network devices independently. At the highest level, the traditional Hyper-V WMI[^wmi] interface targets server administration, excludes Windows 11 Home editions, and stores configuration inside opaque system directories.

Between those two extremes sit the Host Compute System (HCS)[^hcs] and Host Compute Network (HCN)[^hcn] interfaces. Microsoft built HCS and HCN to power lightweight modern virtualization features including WSL 2[^wsl2] and Windows Sandbox[^wsb]. HCS accepts structured JSON documents declaring processor counts, memory limits, virtual disks, graphics devices, and communication channels. HCN configures virtual switches, address translation gateways, and network endpoints in the same declarative style. Building directly on HCS and HCN gives Sandvisor fine-grained lifecycle control while relying on Microsoft's maintained virtualization engine.

This choice also brings broad hardware and edition compatibility. HCS and HCN require only the optional Virtual Machine Platform[^vmp] feature, which ships on Windows 11 Home as well as Pro, Enterprise, and Education editions. On systems that enable Virtual Machine Platform without installing the full Hyper-V management tools, Windows omits a local virtualization service certificate by default, causing initial virtual machine boots to fail. During startup, the Sandvisor background service checks for this certificate and provisions it automatically so Windows 11 Home systems start sandboxes reliably.

Windows privilege boundaries shape the host process architecture as well. Creating virtual machines, configuring virtual switches, and installing host kernel firewall rules require system administrator rights. Running the desktop management window with administrator privileges would create two immediate problems. First, Windows would trigger a User Account Control (UAC)[^uac] prompt every time a user opened the application. Second, Windows User Interface Privilege Isolation (UIPI)[^uipi] prevents standard-privilege applications such as File Explorer from dragging and dropping files onto elevated windows.

Sandvisor avoids both problems by running every user-facing component under standard user privileges. The tray host, desktop management interface, File Explorer context menu, and command-line tool all run under the interactive user's regular account. When those components need virtualization, disk, or network actions, they send requests to a privileged background Windows service over a local Named Pipe[^namedpipe]. This design resembles a secure office building: user-facing tools serve as the public reception desk where files enter, while the background service operates as the restricted server room that verifies credentials before performing privileged work.

Within host user space, Sandvisor separates background residency from graphical rendering. Modern cross-platform UI frameworks offer responsive layouts, yet keeping a full rendering engine resident while minimized consumes substantial RAM and video memory. Sandvisor therefore runs a pure Win32 tray host that loads zero UI-framework or GPU libraries and holds roughly 10 MB of memory while idle. Opening the management window starts an on-demand Avalonia desktop UI process built on `Sandvisor.UI`. Closing the window terminates that UI process completely and returns its memory to the operating system while active sandbox windows remain open.

![Figure 1 Sandvisor layered system architecture](assets/fig1-system-architecture.svg)

Figure 1 illustrates the layered architecture from user-space entry points down to the isolated virtual machine:

1. File Explorer integration uses a signed Windows 11 MSIX[^msix] sparse package registered in the top-level right-click menu, launching the desktop host with zero console window flash. Alongside the menu, the standalone `sandvisor` command-line tool uses the same local pipe for scripts, headless execution, file copies, GUI automation, and built-in AI agent skills.
2. The thin Win32 tray host and the on-demand desktop UI execute under standard user privileges so UIPI never blocks File Explorer drag-and-drop. Neither process reads or writes host state files directly. The management UI hosts Quick Launch, Sandboxes, Templates with the built-in Software Store, Base Images, Behavior Inspector, Activity Log, and Settings.
3. The privileged background system service is the single control plane on the host. It coordinates virtual machine lifecycles, background standby, storage chains, Plan 9[^plan9] shares, Software Store jobs, and GPU driver caches. It also manages HCN and Windows Filtering Platform (WFP)[^wfp] networking, VPN tunneling, telemetry databases, verified updates, and authenticated Hyper-V Socket (HvSocket)[^hvsocket] channels.
4. The Windows virtualization platform layer consists strictly of built-in operating system services with zero custom host drivers. The service drives virtual machines and graphics assignment through HCS, manages virtual disks through the Virtual Disk Service, enforces virtual switches and packet filters through HCN and WFP, and exchanges cross-boundary data over the Hypervisor and VMBus[^vmbus].
5. The isolated virtual machine runs a complete Windows 11 Pro environment beneath the hardware virtualization boundary. Sandboxed applications execute inside Windows Job Objects[^jobobject] over layered virtual disks and shared folders. Alongside them run the Remote Desktop service for seamless windows and the randomized guest agent responsible for authentication, telemetry, automation, and VPN tunneling.
6. Each running sandbox's seamless windows are hosted by an isolated window worker process in host user space. That worker connects to a peer-verified local loopback bridge exposed by the background service, renders guest windows and UAC dialogs with live High-DPI scaling, and draws a color-coded security border around each isolated window.

## 3. Storage hierarchy, software templates, and built-in Software Store

### 3.1 Multi-layer VHDX differencing chains and immutability

A full Windows 11 installation occupies tens of gigabytes of disk space. Copying an entire operating system disk for every sandbox launch would exhaust laptop storage rapidly and delay startup by several minutes.

Windows addresses this storage constraint natively through the VHDX[^vhdx] virtual disk format and Copy-on-Write[^cow] differencing chains. A differencing chain behaves like a stack of transparent tracing sheets layered over a locked master drawing. The bottom sheet contains the base Windows 11 system files and remains permanently read-only so no sandbox can modify it. When a sandbox launches, the Virtual Disk Service creates a thin writable top sheet linked to its parent. Every downloaded file, installed program, and registry modification stays within that top sheet, while reads for unmodified system files pass downward through the stack to the shared parent.

Traditional virtualization workflows often combine base operating system imaging and sandbox agent setup inside a single template disk. That coupling creates upgrade friction: whenever the virtualization product alters its internal guest agent layout, users must re-import a multi-gigabyte Windows ISO from scratch. Sandvisor prevents this by splitting operating system imaging and guest runtime specialization across two immutable parent layers.

Tier 0 is the pure Windows 11 base image. During base image import, the user selects an official Windows 11 Pro, Enterprise, or Education ISO. The background service creates a dynamic VHDX disk, applies the Windows image directly with Deployment Image Servicing and Management (DISM)[^dism], writes UEFI[^uefi] boot files, compacts free space, and locks the Tier 0 disk permanently read-only. This Tier 0 disk executes no Windows Out-of-Box Experience (OOBE)[^oobe] specialization and contains zero Sandvisor binaries, WinFsp[^winfsp] files, or VPN components. Because it stores only unmodified Windows system files, one finalized base image stays reusable across major Sandvisor updates without re-importing an ISO.

Tier 1 is the software template layer derived from that base image. When creating a template, the service derives a differencing disk and performs an automated unattended Windows specialization pass. That pass configures Remote Desktop policies, interactive UAC elevation prompts, and paging file headroom. It also applies standard Windows and Microsoft Edge policies that turn off guest Windows telemetry and Edge background auto-updates so idle sandboxes remain quiet. During the same pass, provisioning generates a randomized per-template internal layout (service names, installation directories, tracking pipes, tracing session names, computer name, and local credentials) and stages the guest agent, SHA-256[^sha256]-verified WinFsp, and bundled VPN runtimes offline. Once setup completes, the template shuts down cleanly, compacts free space, and locks itself read-only so multiple sandboxes can share it immediately.

Two independent compatibility versions govern these two parent tiers. Routine Sandvisor updates deploy updated guest agents automatically over HvSocket without modifying read-only parent disks. If a future breaking update changes template layout requirements, only outdated Tier 1 templates and their child sandboxes enter a delete-only state with one-click cleanup. Compatible Tier 0 base images remain valid and reusable, and historical behavior telemetry stays readable.

Alongside the primary operating system chain on virtual SCSI[^scsi] Logical Unit Number (LUN)[^lun] 0, Sandvisor attaches an optional secondary VHDX chain on SCSI LUN 1 for GPU driver delivery. Section 4.2 explains how this LUN 1 chain shares host graphics drivers across concurrent sandboxes without mounting any sandbox OS disk on the host. Every host-side virtual disk mount passes through a serialized attachment gate so concurrent operations never collide inside the Windows partition manager.

![Figure 2 Multi-layer VHDX differencing chains for LUN 0 OS and LUN 1 GPU cache](assets/fig2-storage-layering.svg)

Figure 2 presents both the primary LUN 0 operating system chain and the optional LUN 1 GPU driver cache chain:

1. Tier 0 is the pure read-only Windows 11 base image built strictly from DISM imaging and UEFI boot files. Filesystem read-only locks and parent dependency checks block in-place modifications so one base image serves all templates across future upgrades.
2. Tier 1 stores read-only software templates derived from the base image. Users can retain a clean system template or maintain specialized templates populated through the built-in Software Store or manual maintenance sessions. After any maintenance finishes, the service compacts unused blocks and restores the read-only lock.
3. Tier 2 on the left is an ephemeral sandbox disk for disposable tasks. Every temporary download, installation, and registry edit remains inside this leaf disk and is deleted physically once the sandbox closes.
4. Tier 2 on the right is a persistent sandbox disk for long-term workspaces whose contents persist across restarts. Taking a snapshot freezes the active layer as a read-only restore point and attaches a fresh writable leaf above it, enabling rollback in seconds.
5. The right panel summarizes Copy-on-Write I/O boundaries. Reads walk downward from the active leaf through the template to the base image, presenting one unified drive inside Windows. Writes stop strictly at the active leaf and never touch read-only parent disks.
6. The bottom strip shows the optional SCSI LUN 1 GPU driver cache chain. A content-hashed read-only cache disk holds host GPU driver packages, while each GPU-enabled virtual machine attaches its own thin ephemeral leaf disk read-only and deletes that leaf on exit. Table 2 lists the specifications of every disk layer.

Table 2: VHDX storage layer specifications

| Disk layer | Access mode | Size behavior | Lifecycle and protection |
| :--- | :--- | :--- | :--- |
| Tier 0 base image (LUN 0) | Permanently read-only | Pure Windows 11 OS files | Contains no OOBE state or guest runtimes; stays valid across major upgrades; deletion blocked while templates depend on it |
| Tier 1 software template (LUN 0) | Auto-finalized read-only | Specialized OS layer plus installed apps | Stages randomized guest layout, WinFsp, and VPN runtimes; editable via Software Store or maintenance mode, then compacted and re-locked |
| Tier 2 ephemeral disk (LUN 0) | Read-write while running | Minimal initial footprint, grows with writes | Deleted immediately after all tracked windows and processes exit |
| Tier 2 persistent disk (LUN 0) | Read-write while running | Minimal initial footprint, retains data | Preserved across sessions; supports offline compaction and disk verification |
| Persistent snapshot layer (LUN 0) | Read-only once created | Preserves disk state at snapshot time | Enables rapid rollback; snapshot actions and compaction invalidate stale hibernation states |
| GPU driver cache parent (LUN 1) | Permanently read-only | Content-hashed host DriverStore copy | Built under serialized attach gate with hidden drive letter; stale caches pruned on service startup |
| Per-VM GPU driver leaf (LUN 1) | Attached read-only per VM | Thin leaf over shared cache parent | Prevents exclusive leaf lock conflicts across concurrent VMs; deleted automatically on VM exit |

### 3.2 Built-in Software Store, WinGet index, and three-tier icons

In conventional virtual machine workflows, customizing a software template requires substantial manual effort. Pre-installing common tools such as Git, Python, VS Code, and 7-Zip meant booting an interactive maintenance desktop, opening a browser inside the VM, downloading each installer manually, completing graphical setup wizards, and sealing the template afterward. Checking whether installed packages had newer versions also required booting the virtual machine first.

Sandvisor automates template software management through a built-in Software Store and installed software inventory integrated directly into Templates. Browsing more than 250 curated open-source and commercial applications across 10 standard categories, inspecting official WinGet package details, searching packages, and checking for outdated versions occur on the host without booting any virtual machine. A daily repository workflow validates curated WinGet package identifiers against Microsoft's official index, harvests official descriptions and icons from Microsoft's WinGet CDN and public icon repositories, normalizes every icon to 64x64 PNG, and publishes the SHA-256-verified v2 catalog to GitHub Pages. When the user opens the Software Store, the desktop UI refreshes this catalog using HTTP ETag[^etag] caching and falls back smoothly to built-in defaults while offline.

To search the broader Windows Package Manager (WinGet)[^winget] ecosystem and display full package details beyond curated picks, the desktop UI downloads Microsoft's Authenticode[^authenticode]-signed community index archive (`source2.msix`) lazily from Microsoft's official CDN. After verifying Microsoft's signature and extracting the embedded SQLite database under a strict uncompressed size cap, the UI queries thousands of community packages read-only, compares installed template versions against current releases, and retrieves SHA-256-verified merged WinGet manifests directly from Microsoft's CDN on demand for the slide-over package detail drawer. Because SQLite initializes lazily inside the on-demand UI process, the resident Win32 tray host carries zero database memory overhead.

Rendering accurate application icons across curated entries, manually installed tools, and community WinGet packages relies on a three-tier icon hierarchy. First, curated entries render their SHA-256-verified 64x64 store PNGs from local cache. Second, whenever a template finishes a software job or manual maintenance session, the guest agent scans installed applications and extracts native Portable Executable (PE)[^pe] icons directly from the template. The host service validates those PNG icons (up to 64x64 px) and stores them in an admin-only template icon cache so every template reflects its actual installed software. Third, for non-curated community WinGet packages seen in earlier templates, the UI maintains a bounded 60-day learned icon cache before falling back to a clean neutral icon.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    A["1. Curated Catalog & Signed WinGet Index (Host UI)"] --> B["2. Software Store Selection & Queue"]
    B --> C["3. Service Job Coordinator & WinGet Bootstrap"]
    C --> D["4. Headless Maintenance VM & Interactive Prime"]
    D --> E["5. Reboot Bounce, Inventory Scan & Icon Extract"]
    E --> F["6. Auto-Compact & Seal Read-Only Template"]
```

Figure 3 traces template software installations and upgrades from host browsing to a sealed read-only template:

1. The desktop UI loads the curated catalog from GitHub Pages and queries Microsoft's signed WinGet community SQLite index read-only on the host. Users can browse categories, search thousands of packages, and identify outdated apps before starting a virtual machine.
2. Inside the Software Store modal, the user queues up to 48 install, upgrade, or uninstall operations against a template.
3. The background service job coordinator acquires a short-lived state lock to prevent concurrent seal or delete races. When a template needs WinGet prepared for the first time, the host fetches SHA-256-pinned, Microsoft-signed WinGet bootstrap packages and stages them into the maintenance session.
4. The coordinator starts the template in headless writable maintenance mode. Because some desktop installers fail unless an interactive user desktop session exists, the service automatically primes an interactive guest session before running WinGet.
5. Queued operations execute serially inside the guest with WinGet telemetry disabled. When an installer reports a reboot-required exit code, the coordinator automatically restarts the maintenance VM so pending installations settle cleanly. Afterward, the guest agent scans installed applications, records exact versions, and extracts validated native PE icons back to the host.
6. Once the inventory scan completes, the coordinator shuts down the maintenance VM, compacts unused disk blocks, and locks the template back to read-only automatically. Sealing finishes in the background even if the user closes the desktop UI to the tray.

## 4. Seamless application windows, UAC projection, and hybrid GPU-PV acceleration

### 4.1 Network-independent RAIL pipeline, High-DPI scaling, and UAC projection

A central drawback of traditional virtual machines is the nested desktop window. Managing a second Windows taskbar, start menu, and wallpaper inside a bounded viewport disrupts everyday multitasking. To make sandboxed programs behave like ordinary Windows 11 apps, Sandvisor uses Microsoft's Remote Desktop Protocol (RDP)[^rdp] together with two extensions: Remote Applications Integrated Locally (RAIL)[^rail] and the Graphics Pipeline Extension (RDPEGFX)[^rdpegfx]. Rather than streaming a full desktop wallpaper inside one box, RAIL tracks each top-level guest window individually and creates a matching native Windows 11 window on the host desktop. Those windows move smoothly across multiple monitors, participate in Alt+Tab switching, and group cleanly on the host taskbar.

Delivering native-grade seamless windows inside isolated or completely offline sandboxes requires four coordinated mechanisms.

First, display streaming must operate with zero virtual network cards. Standard RDP runs over TCP/IP, which does not exist in an offline virtual machine. Hyper-V addresses this with HvSocket over VMBus, which operates like a private wire running directly across the virtualization boundary without touching a network card or switch. Inside the guest, the Remote Desktop service listens on its own internal loopback address, which remains active offline. The guest agent bridges that loopback stream over an authenticated HvSocket channel to the host background service, which exposes an ephemeral host loopback endpoint restricted strictly to the sandbox's window worker. This dual-loopback design preserves standard RDP Transport Layer Security (TLS)[^tls] encryption and silent credential sign-in even when the sandbox is completely offline.

Second, window hosting isolates each sandbox in its own worker process on the host, separate from both the tray host and the management UI. Because desktop Windows permits one active Remote Desktop session per user, launching additional applications into a running sandbox reuses that same session without replacing open windows. Inside each worker, Sandvisor hosts the Remote Desktop client inside a hidden native Win32 window handle (HWND)[^hwnd] rather than wrapping it inside a cross-platform UI control.

Third, High-DPI clarity and input independence require explicit protocol tuning. During connection and whenever a window moves across monitors with different scaling factors, the worker queries the actual monitor DPI and sends both the desktop scale factor and discrete device scale factor (`100`, `140`, or `180`) required by the RDP specification. Text and icons therefore render sharply on High-DPI monitors instead of falling back to blurry 100 percent scaling. The worker also instructs the RDP client to ignore server-generated mouse moves, ensuring programmatic clicks inside a sandbox never hijack the user's physical host cursor.

Fourth, every isolated window displays an unmistakable visual identity and supports interactive elevation prompts. The worker queries the Desktop Window Manager (DWM)[^dwm] for each window's true visible bounds without drop-shadow margins, attaches a color-coded security border directly above it, and prefixes the title with the sandbox name. Sized untitled tool windows are tracked alongside titled windows so guest apps cannot hide their isolation frame. Because default Windows UAC prompts switch to a separate secure desktop that blanks or disconnects RAIL sessions, template setup configures guest UAC to render on the interactive desktop. Elevation prompts therefore appear directly on the host desktop inside the matching colored border, and approved elevated processes join the guest agent's privileged Job Object so exit tracking covers both standard and elevated child trees.

![Figure 4 Network-independent authenticated HvSocket tunnel and RAIL pipeline](assets/fig3-rail-hvsocket-pipeline.svg)

Figure 4 traces display rendering, elevation prompts, and user input across the hardware isolation boundary:

1. Sandboxed applications and elevation prompts render through standard Windows graphics interfaces. When opt-in GPU-PV is enabled, rendering executes on the physical host GPU; otherwise, Windows falls back cleanly to WARP[^warp] CPU software rendering.
2. The guest Remote Desktop service runs in RAIL and RDPEGFX mode, capturing individual windows and interactive UAC prompts, enforcing guest clipboard rules, and listening on guest loopback with standard TLS encryption.
3. The guest agent executes as a system service inside the VM, accepting HvSocket connections strictly from the parent host partition and requiring mutual authentication before bridging RDP traffic.
4. The host background service authenticates over VMBus HvSocket and exposes a per-sandbox local loopback bridge restricted strictly to the verified host window worker process.
5. The isolated host RAIL worker drives the Remote Desktop client inside a hidden native Win32 HWND. It signs in silently using credentials protected by the Windows Data Protection API (DPAPI)[^dpapi], negotiates paired High-DPI scale factors, and blocks server-generated mouse warps.
6. Native application windows and projected UAC dialogs appear directly on the Windows 11 desktop with DWM-aligned color borders, returning keyboard and mouse input along the same authenticated path. Table 3 summarizes the baseline policies applied to every software template.

Table 3: Baseline guest software template policies

| Policy area | Configured behavior | Architectural purpose |
| :--- | :--- | :--- |
| Remote Desktop listener | Enabled on guest loopback | Enables encrypted RAIL display streaming with zero virtual network adapters |
| Dynamic RemoteApp launch | Arbitrary unlisted apps allowed | Launches executables, installers, documents, and folders without a static allowlist |
| Hardware graphics and video | Hardware adapter preferred, full-chroma AVC 444 encoding | Directs rendering through GPU-PV when enabled and keeps text sharp over RAIL |
| Elevation prompt desktop | Interactive desktop UAC prompts | Projects guest UAC prompts onto the host desktop inside the sandbox's color border |
| Guest clipboard policy | Native guest clipboard direction policy applied | Blocks guest-to-host clipboard leaks inside the guest RDP stack during host-to-sandbox mode |
| Guest paging floor | Dedicated paging range with guest hibernation off | Prevents virtual memory commit exhaustion during host memory overcommit |
| Background cleanliness | Windows telemetry and Edge background auto-updates disabled | Eliminates unnecessary guest CPU, disk, and network noise using standard Windows and Edge policies |

### 4.2 Zero-offline-mount hybrid GPU-PV acceleration

By default, a virtual machine renders graphics on the CPU using software rasterization. CPU rendering handles documents, browsers, and general utilities reliably, yet 3D viewers, CAD tools, and smooth hardware video playback benefit from physical graphics hardware. Windows provides GPU Paravirtualization (GPU-PV)[^gpupv] for this purpose. GPU-PV exposes a Virtual Render Device (VRD)[^vrd] inside the sandbox that forwards Direct3D rendering and hardware video encoding over VMBus to a physical NVIDIA, AMD, or Intel GPU on the host.

Making GPU-PV dependable across everyday Windows 11 workstations requires resolving three platform limits. First, a GPU-PV guest cannot rely on a generic display driver. It requires the exact matching driver packages from the host DriverStore together with companion system libraries marked `CopyToVm*`. Older scripts copied those drivers offline into each sandbox OS disk, slowing startup and violating parent disk immutability. Serving drivers over Plan 9 introduces filesystem latency and startup timing conflicts with Windows Plug and Play (PnP)[^pnp]. Second, the Windows virtual disk driver enforces exclusive locks on leaf VHDX files, preventing multiple virtual machines from sharing a single raw driver disk simultaneously. Third, assigning GPU-PV at initial VM creation under the default HCS mode can enumerate the virtual GPU before drivers are mounted and silently skips secondary GPUs whenever virtual displays or RDP sessions clear the primary display reference.

Sandvisor resolves all three limits with a zero-offline-mount hybrid GPU-PV architecture. Because exposing host GPU drivers expands the driver attack surface slightly, GPU acceleration defaults to OFF across Quick Launch, Settings, and new sandboxes until explicitly enabled.

Preparing host graphics drivers happens once per driver version on the host. First, Sandvisor enumerates partitionable host GPUs and normalizes each device path's `GPUPARAV` segment to uppercase so case-sensitive HCS matching succeeds. Next, it resolves the selected GPU's full host DriverStore dependency set: primary INF[^inf], extension INFs, included INFs, vendor component packages (such as OpenGL, Vulkan, and OpenCL libraries), and `CopyToVm*` files while skipping protected system C++ runtimes.

Sandvisor hashes that sorted file list with SHA-256 to create a content-hashed NTFS cache VHDX under the serialized host attachment gate. During cache creation, it marks the partition with a hidden-drive-letter attribute so no stray drive flashes in File Explorer. It then grants read-and-execute access to standard users as well as AppContainer[^appcontainer] and Low Privilege AppContainer identities (needed by browser GPU sandboxes), and locks both the partition and the host VHDX file read-only. Stale cache disks from older host GPU drivers are pruned automatically on service startup.

![Figure 5 Zero-offline-mount hybrid GPU-PV architecture and per-VM LUN 1 cache](assets/fig3b-gpupv-architecture.svg)

Figure 5 traces the six stages of Sandvisor's hybrid GPU-PV pipeline:

1. Host GPU discovery enumerates partitionable graphics adapters, normalizes each `GPUPARAV` path, and resolves the complete host DriverStore dependency set for the selected GPU.
2. Under the serialized host attachment gate, Sandvisor builds or reuses the content-hashed read-only NTFS driver cache VHDX with hidden drive letter and browser-compatible read permissions.
3. To prevent multi-VM exclusive leaf lock conflicts, Sandvisor derives a thin ephemeral differencing disk over the shared cache parent for each GPU-enabled VM and attaches it read-only on SCSI LUN 1. Concurrent VMs share 100 percent of the underlying cache blocks, and each leaf is deleted on exit.
4. Once the guest boots, the guest agent locates its LUN 1 volume and mounts it natively in kernel NTFS at `C:\Windows\System32\HostDriverStore\` using the Windows volume mount point interface. Native NTFS operates at full disk speed without WinFsp and survives agent restarts, after which the agent synchronizes any updated `CopyToVm*` system libraries.
5. Only after the drivers are mounted inside the guest does the host service trigger a deferred HCS hot-plug using an explicit list-mode request for the exact `GPUPARAV` path. Inside the guest, the agent waits for the Virtual Render Device to report healthy PnP status and runs one automatic disable-and-enable recovery cycle if Windows reports a transient display driver error code.
6. Direct3D rendering and full-chroma H.264 AVC 444 video encoding then execute on the physical host GPU. If driver setup or PnP startup fails, the session falls back cleanly to WARP software rendering and logs an activity warning. Section 7.2 explains how GPU-PV interacts with Warm Standby zero-video-memory deferral and persistent hibernation.

## 5. Network isolation layers, VPN tunneling, and flexible file exchange

Hardware isolation protects host memory and local disks, yet network rules and shared folders govern what data can enter or leave a sandbox. Sandvisor provides five per-sandbox network modes alongside three distinct methods for delivering host files and folders into an isolated environment.

### 5.1 HCN virtual networking and crash-surviving kernel WFP filtering

Standard virtual machine networking behind Network Address Translation (NAT)[^nat] allows internet access, yet it leaves a significant local exposure. A conventional NAT virtual machine can probe open ports on the host PC, reach home routers and network storage devices, and connect to corporate intranets or mesh VPN peers.

Sandvisor closes this gap by combining two built-in Windows layers with zero custom network drivers: the Virtual Filtering Platform (VFP)[^vfp] inside the Hyper-V virtual switch, and the Windows Filtering Platform (WFP) inside the host kernel. When HCN creates an isolated NAT endpoint, the background service applies virtual switch Access Control Lists (ACLs)[^acl] that block peer-to-peer traffic between sandboxes and restrict private IPv4 and IPv6 ranges at the virtual switch port. In parallel, the service opens a static host kernel WFP session and registers prioritized filters before host address translation runs.

Selecting a static kernel session provides a crucial failure guarantee. A standard dynamic WFP session disappears automatically if the host process that registered it exits unexpectedly. A static session acts like a mechanical deadbolt that stays locked even if the service stops: if the Sandvisor background service crashes, the Windows kernel continues dropping prohibited local-network traffic until service cleanup or system reboot.

Inspecting packets before address translation also identifies each sandbox's exact source IP reliably. Rules evaluate in strict priority order. Essential DNS and DHCP traffic passes first, followed by explicit user allowlist entries. The kernel then drops all remaining traffic targeting live host IPv4 and IPv6 addresses, RFC 1918[^rfc1918] private networks, link-local addresses, and peer sandbox subnets. It also drops Carrier-Grade NAT (CGNAT)[^cgnat] ranges (`100.64.0.0/10`, covering Tailscale and similar mesh overlays), IPv6 Unique Local Addresses (ULA)[^ula] (`fc00::/7`), and NAT64[^nat64] prefixes (`64:ff9b::/96`). While an isolated NAT sandbox runs, the background service monitors host network changes and refreshes both HCN ACLs and WFP filters automatically whenever the workstation switches Wi-Fi networks or renews its IP address.

![Figure 6 Four network isolation topologies using HCN and static kernel WFP](assets/fig4-hcn-network-topology.svg)

Figure 6 compares the four adapter-level and HCN network modes (Section 5.2 covers the fifth mode, VPN Tunnel):

1. Offline (Air-Gapped) mode omits the virtual network adapter completely, leaving zero IP network path inside the VM. Seamless windows, file transfer, automation, and behavior monitoring continue operating normally over HvSocket.
2. Internet Only mode is the default for everyday software testing. HCN VFP switch ACLs and static kernel WFP rules permit public internet access while blocking the host PC, local private networks, CGNAT overlays, IPv6 ULA and NAT64 prefixes, and peer sandboxes.
3. Custom NAT with Allowlist begins from the same isolated NAT baseline and lets users permit specific host proxy ports or internal test servers. Allowlist edits apply live without restarting the sandbox.
4. Local Network Bridge attaches the virtual network card directly to an external virtual switch bound to a physical host adapter. Because the sandbox joins the physical local network directly, the UI displays an explicit risk warning and reserves this mode for trusted lab testing.

HCS does not support adding or removing a virtual network adapter while a virtual machine is running. Switching between adapter-free modes (Offline, VPN Tunnel) and virtual-NIC modes (Internet Only, Custom NAT, Local Network Bridge) therefore takes effect on the next restart. Within compatible groups, changes apply live immediately: users can edit Custom NAT allowlists, switch target host VPN adapters, or toggle between Offline and VPN Tunnel without restarting.

### 5.2 Host VPN virtual adapter tunneling

Many workflows require routing all sandbox network traffic through a VPN client already active on the host workstation, such as WireGuard, Clash or Mihomo, Tailscale, OpenVPN, or a corporate VPN. Traditional virtual switches cannot perform this reliably for two structural reasons. First, Hyper-V external switches operate at Layer 2 Ethernet and require adapters with MAC addresses, whereas modern VPN clients expose Layer 3 TUN[^tun] adapters that carry raw IP packets with no Ethernet frame layer. Second, forwarding a VM through a standard Hyper-V NAT switch breaks under split-tunnel VPNs (where host default routes leak traffic out over physical Wi-Fi) and under strict host VPN kill-switches (which drop forwarded NAT subnets completely).

Sandvisor resolves both constraints by omitting the Hyper-V virtual network card entirely. A VPN Tunnel sandbox boots with the same adapter-free virtual machine layout as Offline mode, leaving zero virtualization-layer path to the host LAN or physical network. Instead, Sandvisor builds a dedicated Layer 3 tunnel directly across the authenticated HvSocket channel.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    A["1. Guest apps and drivers"] --> B["2. Guest Wintun L3 TUN and local bridge"]
    B --> C["3. Authenticated credit-controlled HvSocket mux"]
    C --> D["4. Host VPN bridge (policy, DNS guard, kill-switch)"]
    D --> E["5. Interface-pinned sockets on host VPN adapter"]
```

Figure 7 traces how sandbox traffic routes exclusively through the chosen host VPN virtual adapter:

1. User-mode applications, Windows services, and kernel drivers inside the sandbox generate ordinary TCP, UDP, IPv4, IPv6, and DNS traffic with no per-application proxy configuration required.
2. Inside the guest, the guest agent brings up a Layer 3 virtual interface using the signed Wintun[^wintun] driver paired with a local packet-to-stream SOCKS5[^socks5] bridge. That bridge connects strictly to an authenticated guest-agent loopback listener that verifies the bridge's process identity.
3. The guest agent multiplexes concurrent TCP streams and UDP sessions across one authenticated, credit-flow-controlled HvSocket channel.
4. On the host, the VPN bridge blocks connections targeting host local addresses, private LAN subnets, CGNAT, IPv6 ULA, NAT64 prefixes, and non-VPN host IPv6 prefixes. It returns zeroed SOCKS5 bind addresses so the host VPN adapter's local IP remains hidden from the guest. Direct UDP port-53 DNS requests undergo strict RFC 1035[^rfc1035] framing and anti-spoofing checks, and IPv6 traffic is suppressed automatically whenever the chosen VPN adapter lacks IPv6.
5. Every permitted connection or datagram binds at the Windows socket layer directly to the chosen host VPN adapter's interface index and local IP. Pinning egress by interface index forces traffic into the VPN even when split-tunnel routes exist on the host. Continuous adapter health monitoring enforces an automatic kill-switch: if the VPN disconnects or disappears, the host bridge closes active sockets immediately and blocks new requests with zero fallback to physical Wi-Fi or Ethernet.

### 5.3 Isolated copy, Virtual Plan 9 file mapping, and folder sharing

Different workflows require different boundaries around host files. Testing an untrusted installer calls for an isolated copy inside the sandbox's own disk so the host original remains untouched. Reviewing a multi-gigabyte video or code repository benefits from zero-copy read-only sharing. Exporting output files occasionally requires an explicitly confirmed read-write folder share. Sandvisor supports all three delivery modes with per-item controls in Quick Launch, the Launch Options dialog, and the File Explorer right-click menu.

Isolated copy is the default for individual files. Under Windows client impersonation[^impersonation], the background service reads each file strictly under the calling user's NTFS permissions and streams it over authenticated HvSocket into the sandbox user's Desktop or Downloads folder. Large copies stream live cancellable progress to both the desktop UI and Windows 11 progress notifications. When an ephemeral sandbox closes, its copied files vanish along with its session disk.

Read-only and read-write folder sharing rely on the Plan 9 file server built into HCS over HvSocket. Because Plan 9 runs over HvSocket, it opens zero network ports and works identically in Offline and VPN Tunnel sandboxes. Windows guests lack a native Plan 9 client, so Tier 1 templates stage the unmodified SHA-256-verified WinFsp framework offline during setup. Standard WinFsp directory mounts expose low-level reparse junctions that cause the Windows Application Information Service (AppInfo)[^appinfo] to reject UAC signature checks for installers inside shared folders. To keep installers working reliably, the guest agent registers each Plan 9 share with the Windows Mount Manager[^mountmgr] so Windows assigns it a canonical volume path.

To support zero-copy read-only mapping of selected individual files without exposing sibling files in the parent host folder, Sandvisor runs a dedicated Virtual Plan 9 file server over HvSocket. That virtual filesystem presents only the explicitly selected files inside a synthetic read-only directory inside the guest. On the host side, sensitive path guards block read-write sharing of system drive roots, Windows folders, program directories, and Sandvisor data folders, and require explicit confirmation for non-system drive roots or one-shot read-write shares. Running sandboxes also support temporary session mounts with one-click unmount for read-only shares and two-step confirmation for read-write shares. Table 4 compares all file delivery and peripheral channels.

Table 4: File delivery, folder sharing, and peripheral redirection policies

| Capability | Underlying mechanism | Works offline | Default policy |
| :--- | :--- | :--- | :--- |
| Isolated file or folder copy | Caller-impersonated host read streamed over HvSocket into guest profile with live progress | Yes | Default for files; isolated inside the sandbox disk; host originals remain untouched |
| Single or multi-file read-only map | Virtual Plan 9 read-only server exposing only selected files over HvSocket | Yes | Zero-copy read-only access without exposing sibling files in the parent folder |
| Shared folders and temporary mounts | Runtime HCS Plan 9 with verified caller identity, WinFsp, and Mount Manager canonical volumes | Yes | Default for folders (read-only); read-write requires explicit confirmation; live unmount supported |
| Clipboard synchronization | RDP clipboard channel plus native guest clipboard direction policy | Yes | Configurable per sandbox: disabled, host-to-sandbox only, or bidirectional |
| Audio, microphone, and devices | RDP redirection channels with unused device classes explicitly disabled | Yes | Audio on by default; microphone, printers, and COM ports off unless enabled per sandbox |

## 6. OS-level behavior monitoring and offline artifact verification

Containment alone protects the host workstation, yet security analysts and developers also need to observe what an untrusted program actually did. Sandvisor records process creation, file writes, registry persistence edits, and DNS-resolved network connections directly inside the sandbox at the operating system level, then supplements live telemetry with offline disk verification after shutdown.

Two design problems shape reliable behavior monitoring on Windows. First, short-lived helper processes exit quickly and Windows reuses numeric process IDs (PIDs), which can distort parent-child trees in naive monitors. Sandvisor anchors monitoring scope to the sandbox Job Object and identifies every process instance using its monotonic 64-bit Process Start Key[^processstartkey], preventing PID reuse confusion completely. Second, storing live telemetry on the host must stay fast without letting a noisy sandbox exhaust disk space or block UI queries. Each sandbox therefore writes into its own SQLite WAL[^sqlitewal] database with a 2 MB page cache, 90-second idle handle eviction for stopped sandboxes, automatic oldest-row trimming at 95 percent of its rolling quota, allowlisted column filtering, and strict per-user ownership checks.

Offline verification complements live tracing after shutdown to detect files that genuinely persisted on disk, including changes that bypassed live hooks. Because mounting a parent template and its child differencing disk simultaneously triggers GUID[^guid] Partition Table (GPT)[^gpt] disk signature collisions in Windows, the verifier mounts them sequentially in strict read-only mode under the serialized host attachment gate. Scanning excludes internal agent paths, skips sparse files, rejects NTFS Reparse Points[^reparsepoint] at every folder segment, and hashes created or modified Artifacts incrementally with SHA-256.

![Figure 8 OS-level behavior monitoring, DoS bounds, and offline verification](assets/fig5-behavior-telemetry-pipeline.svg)

Figure 8 follows the six stages from in-guest kernel tracing to interactive desktop inspection:

1. Kernel-filtered event collection runs inside the sandbox through Event Tracing for Windows (ETW)[^etw] under a randomized per-template session name. Event-identifier filtering executes inside the guest kernel to discard routine OS noise before it reaches user space, covering process, file, registry, network, DNS, WMI, service, scheduled task, shell open, and packaged app events.
2. Process correlation executes inside the guest agent using Job Objects and 64-bit Process Start Keys. The agent also extracts native executable icons for the desktop UI and captures on-demand full-memory dumps over HvSocket.
3. Host telemetry storage ingests event batches into each sandbox's dedicated SQLite WAL database under strict cache, quota, column-allowlist, and per-user ownership bounds.
4. Offline VHDX verification mounts the template and sandbox disks sequentially in read-only mode after shutdown to confirm persistent disk Artifacts safely and compute SHA-256 digests.
5. The Behavior Inspector workbench presents paged data across seven synchronized views: Behavior Graph, Process Tree, Artifacts, File Events, Registry, Network, and API. When opt-in deep API tracing is enabled, user-mode hooks record structured API arguments, decrypted traffic previews, host-reconstructed in-memory payloads, and MITRE ATT&CK security signals that cross-link the Graph, Process Tree, Artifacts, and API tabs alongside tamper-aware host auditing. Leaving the Inspector unmounts its visual tree and frees cached bitmaps immediately.
6. Multi-condition filtering and the forensic detail drawer operate across all seven views. Users can filter columns or combine AND and OR rules globally, inspect decoded API parameters, decrypted previews, full command lines, SHA-256 digests, and persistence flags, and export bounded memory dumps or ZIP Artifact archives in one click.

Software sometimes conceals execution chains by triggering work indirectly through Windows services, scheduled tasks, or WMI rather than spawning a direct child process. Table 5 lists how the guest correlation engine attributes these indirect launches.

Table 5: Cross-process attribution signals

| Provenance badge | Operating system signal sources | Correlation behavior |
| :--- | :--- | :--- |
| Remote Thread | Kernel process and thread start events | Pulls a target process into scope when a monitored process injects a remote thread into it |
| Parent Process Spoofing | Event header creator vs declared parent | Compares the true kernel creating process against the declared parent attribute and flags mismatches |
| WMI | WMI activity and kernel process events | Links processes spawned by the WMI provider host back to the monitored caller |
| Service | Service control and registry events | Correlates newly registered or started services while ignoring pre-existing system service hosts |
| Scheduled Task | Task Scheduler, task file, and registry events | Links tasks created by monitored software to the child processes later launched by the scheduler |
| Shell Open / Packaged App | Desktop shell and app model events | Tracks documents, archives, and MSIX apps launched via shell verbs without pulling in unrelated desktop noise |

## 7. Process lifecycle, startup acceleration, and File Explorer integration

### 7.1 File routing, three-signal exit detection, and launch sequence

Determining when an ephemeral sandbox has finished its task is more complex than watching one executable. Many Windows installers unpack a secondary setup binary and exit immediately. Documents open inside an associated editor or browser, and MSIX packages activate through the Windows application model. Monitoring only the first process ID would terminate the sandbox while the actual application remained open.

Sandvisor routes each launch target according to file type. Standard executables start suspended, join the sandbox Job Object and monitoring scope before their first instruction executes, and then resume. Scripts and MSI packages invoke their standard interpreters explicitly, folders open in File Explorer, and archives, documents, and MSIX apps launch through Windows shell verbs with automatic elevation retry when required.

Exit detection combines three live signals: active processes in the standard Job Object, active processes in the privileged Job Object, and visible or minimized top-level user windows. Headless CLI commands executed via `sandvisor exec` are tracked separately so they pause ephemeral cleanup while active without interfering with graphical window tracking. Short grace periods cover installer process handoffs while preventing stray background helpers from blocking cleanup indefinitely.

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

    U->>C: Right-click, drop, or run target items
    C->>S: Named Pipe request (signed client and user auth)
    S->>H: Claim standby VM or prepare LUN 0/1 VHDX and network
    S->>G: Bootstrap or verify HvSocket key and hot-plug GPU if enabled
    S->>G: Copy files, mount Virtual Plan 9, or attach Plan 9 folders
    R->>S: Connect to peer-verified loopback bridge for RAIL session
    S-->>G: Relay encrypted RAIL stream and receive ETW telemetry
    G-->>R: Present native app windows, UAC prompts, and color borders
    Note over G: Track Job Objects, elevated trees, and user windows
    G->>S: Signal exit after all windows, apps, and exec jobs end
    S->>H: Shut down VM, run optional offline diff, delete ephemeral disks
```

Figure 9 traces the ten steps from launching a target to cleaning up the sandbox:

1. The user right-clicks selected items in File Explorer, drops them onto Quick Launch, or executes a CLI command. Rapid multi-file clicks from File Explorer are merged within a brief batching window into a single launch.
2. The client sends target paths, per-item delivery modes, lifecycle choice, network policy, and per-launch overrides to the background service over the signed Named Pipe.
3. When an ephemeral launch matches the default template and GPU setting, the service claims a paused Warm Standby VM immediately. Otherwise, it creates a LUN 0 differencing disk (plus a LUN 1 GPU leaf if enabled), sets up networking, and boots the VM through HCS.
4. On fresh boots, the service delivers a random 256-bit per-boot session key before any user process runs, then enables mutual HvSocket authentication (detailed in Section 9.2) across every channel. When GPU-PV is enabled, the guest mounts LUN 1 and receives a deferred list-mode GPU hot-plug.
5. Once the guest user profile is ready, the service delivers host items according to each item's mode. It streams isolated files over HvSocket with live progress, exposes Virtual Plan 9 single-file shares, or attaches Plan 9 folders under the caller's identity, then starts the target.
6. The host RAIL worker connects to the service's peer-verified loopback bridge and signs into the guest Remote Desktop session silently inside its hidden native HWND.
7. The service relays the encrypted display stream and keyboard and mouse input over authenticated HvSocket while storing incoming ETW telemetry in the sandbox's SQLite database.
8. Native windows and projected UAC prompts appear on the host desktop with color-coded borders, dismissing launch progress notifications cleanly once the first sandbox window takes focus.
9. Once all three exit signals confirm that windows, standard processes, elevated trees, and any headless commands have ended, the guest agent signals shutdown.
10. The service shuts down the VM cleanly, runs optional offline Artifact verification, deletes any LUN 1 leaf disk, and either deletes the ephemeral LUN 0 disk or preserves the persistent workspace.

### 7.2 Power-aware Warm Standby, hibernation safety, and recovery

Cold-booting a complete Windows 11 virtual machine takes noticeably longer than launching a native desktop program. Sandvisor therefore combines two complementary startup mechanisms: Warm Standby for ephemeral sessions and memory hibernation for eligible persistent sandboxes.

Warm Standby prepares one clean virtual machine from the default compatible template in the background. It applies any pending guest agent update, initializes its per-boot HvSocket session key, enables HCS memory overcommit, and pauses the VM at zero idle CPU usage. The standby pool awaits HCS exit events asynchronously instead of polling on a timer. It also tracks Windows Modern Standby[^modernstandby] sleep and resume cycles on laptops, avoiding unnecessary disk churn while the system sleeps and reconciling cleanly after wake.

Standby preparation also coordinates cleanly with GPU acceleration and host resource limits. When default GPU acceleration is enabled, a standby VM attaches LUN 1 and mounts host drivers before pausing, skipping virtual GPU hot-plug until launch so it consumes zero host video memory while idle. If standby preparation fails under host memory or disk pressure, the pool cleans up temporary files and retries up to three times with increasing backoff intervals (5, 15, and 45 seconds). Exhausted retries surface a calm amber indicator in the top bar and recover automatically once a running sandbox exits.

For persistent sandboxes without GPU-PV, live Plan 9 shares, or pending hardware edits, Sandvisor can save VM memory to a `.vmrs` hibernation file on close. Because HCS cannot serialize live GPU-PV or Plan 9 device state, hibernation remains disabled while those devices are attached. On save, the service encrypts the VM's per-boot HvSocket session key with machine-scoped DPAPI into a paired `.vmrs.key` file. On resume, it restores both files together and deletes the pair. If Sandvisor upgrades, the user edits hardware or snapshots, or a restore fails after a Windows update, Sandvisor deletes the stale `.vmrs` and `.vmrs.key` files and falls back automatically to a clean cold boot from the intact persistent disk so saved data is never lost.

```mermaid
%%{init: {'theme': 'neutral'}}%%
stateDiagram-v2
    [*] --> TemplateReady : 1. Base image and templates verified
    TemplateReady --> StandbyPaused : 2. Power-aware standby paused (0% CPU, 0 VRAM)
    TemplateReady --> StandbyFailed : 3-retry backoff exhausted (amber warning)
    StandbyFailed --> StandbyPaused : Auto-recover after sandbox exit
    TemplateReady --> FullStartup : 2. Fresh start for persistent or custom template
    TemplateReady --> Hibernated : Eligible persistent .vmrs + DPAPI .vmrs.key saved
    Hibernated --> Running : Rapid resume with restored session key
    Hibernated --> FullStartup : Safe fallback on upgrade, snapshot, GPU, Plan 9, or edits
    StandbyPaused --> Running : 3. Claim standby, hot-plug GPU if enabled
    FullStartup --> Running : Boot, bootstrap session key, attach RAIL or headless
    Running --> ShuttingDown : 4. All windows, processes, and exec jobs exit
    ShuttingDown --> Destroyed : 5. Ephemeral exit, delete LUN 0 and LUN 1
    ShuttingDown --> Persisted : 5. Persistent exit, delete LUN 1, keep LUN 0
    Persisted --> FullStartup : Remount existing disk on next start
    Destroyed --> [*]
```

Figure 10 summarizes the five stages of the sandbox lifecycle state machine:

1. Template Ready confirms that the Tier 0 base image and Tier 1 templates pass compatibility, read-only, and parent-chain validation.
2. Preparation selects one of three paths: claiming a power-aware paused standby VM, cold-booting a persistent or custom-template VM, or resuming an eligible persistent sandbox from `.vmrs` and `.vmrs.key` with automatic cold-boot fallback on any incompatibility.
3. Running is an active sandbox supporting seamless RAIL windows, live configuration changes, headless CLI commands, GUI automation, and automatic reconnection if the guest agent restarts inside the VM.
4. Shutting Down begins once all windows, Job Objects, and headless exec jobs finish, flushing virtual disks cleanly before power-off.
5. Terminal handling deletes ephemeral disks and prepares the next standby VM, or keeps persistent disks and telemetry databases intact for future runs.

### 7.3 Selection-aware File Explorer menu and Win11 App Notifications

Windows 11 redesigned the File Explorer context menu so legacy registry shell extensions appear only under "Show more options." Sandvisor integrates exclusively through a signed Windows 11 MSIX sparse package placed directly in the top-level menu. To keep the installation root tidy, the sparse package places its `ExternalLocation` inside a dedicated `ShellExt\` subfolder. The menu adapts dynamically to single files, multiple files, folders, or mixed selections, offering isolated copy, read-only mapping, and Launch Options without exposing an accidental one-click read-write entry. Large multi-file selections pass through a temporary paths file, and menu text switches language immediately whenever the user changes UI language.

When triggered while the main window is closed or in the background, launches execute silently and report live progress through native Windows 11 App Notifications built on Native AOT[^nativeaot] WinRT[^winrt] bindings. The progress bar updates in place across VM startup, file copying, and window launch, supports in-toast cancellation, and dismisses automatically once the first sandbox window appears and takes focus.

Dragging an executable directly from the host's installed programs folder often fails inside a clean VM because installed software depends on host registry keys and shared libraries absent inside the guest. Sandvisor detects host program paths and presents a clear prompt allowing the user to drop the original setup installer instead or proceed anyway.

## 8. Headless CLI, multi-sandbox GUI automation, and AI agent integration

Modern engineering and security workflows increasingly combine human oversight with scripted pipelines and AI coding agents. Interactive desktop controls work well for manual inspection, yet repeatable build verification, automated installer analysis, and AI-driven testing require reliable programmatic control. Sandvisor provides that interface through the standalone Native AOT `sandvisor` CLI (retaining `sandvisor-cli.exe` as a compatibility alias) alongside embedded `agentskills.io` agent skills.

### 8.1 Scriptable CLI, JSON contract, and Settings Integrations

Every `sandvisor` command supports a `--json` flag that writes a single versioned JSON envelope to `stdout`. Commands also return deterministic exit codes (`0` for success, plus distinct non-zero codes separating general, usage, service-availability, missing-resource, access-denied or elevation, precondition or policy, timeout, and cancellation outcomes). Command groups span the full product: sandboxes, snapshots, networking and NAT allowlists, behavior telemetry and Artifact exports, templates, base images, host environment diagnostics, settings, support bundles, updates, and shell menu registration.

Privilege alignment matches the desktop application strictly. Standard-user and own-sandbox operations execute without elevation. Machine-wide commands require an administrator token or an on-demand UAC lease. In an interactive terminal, the CLI requests a short-lived lease through the GUI desktop host so no flashing console window appears, then revokes the lease immediately upon completion. In non-interactive scripts or `--json` mode, the CLI never displays unexpected UAC prompts; it exits cleanly with the access-denied code so scripts or AI agents can confirm with the user before passing `--elevate`.

To let AI coding assistants invoke Sandvisor accurately without hand-written prompts, the CLI embeds a validated `agentskills.io` skill package (`SKILL.md` plus modular reference documents) readable via `sandvisor skill show`. Users can install or update that skill in one click from Settings Integrations or via `sandvisor skill install`. Supported targets include Claude Code, Cursor, OpenAI Codex, GitHub Copilot, Google Antigravity, Gemini CLI, OpenCode, Devin, OpenClaw, Cline, Kilo Code, Kiro, Trae, and the cross-agent `.agents` standard.

### 8.2 Headless command execution (`exec`), background jobs, and bidirectional copy (`cp`)

Running automated builds, tests, or scripts does not require a graphical desktop or Remote Desktop session. `sandvisor exec`, `sandvisor sandbox job`, and `sandvisor cp` communicate directly over authenticated HvSocket, operating identically in Offline and VPN Tunnel sandboxes with zero RAIL display session attached.

Inside the virtual machine, every headless command executes under the sandbox's standard interactive user account with a loaded user profile on an isolated non-interactive desktop. Commands default to guest Medium Integrity. Passing `--elevated` uses that guest user's linked High-Integrity token strictly inside the VM without ever triggering host UAC. If guest user logon fails, execution fails closed and never falls back to guest `LocalSystem`. Every invocation executes inside its own Windows Job Object so timeouts, cancellations, or client disconnects terminate the entire spawned process tree cleanly. Long-running `--detach` background jobs are tracked in memory under bounded limits of 8 concurrent active jobs and 16 completed summaries per sandbox.

Bidirectional `sandvisor cp` transfers single files or recursive directories between the host and any running sandbox over HvSocket without attaching Plan 9 shares. Host reads and writes execute under caller Windows impersonation and reject symbolic links, junctions, mount points, device paths, and alternate data streams segment by segment. Host write targets block drive roots, system directories, user profile roots, and Sandvisor folders. Inside the guest, transfers block internal agent directories and refuse overwriting existing files unless `--overwrite` is supplied explicitly.

### 8.3 Multi-sandbox GUI automation and explicit guest UAC automation

Many Windows applications still require interacting with graphical windows, installation wizards, or configuration dialogs. Traditional desktop automation tools move the physical mouse cursor and capture foreground focus, preventing concurrent desktop work and blocking parallel multi-VM automation. Sandvisor provides GuestAgent-native GUI inspection and automation (`sandvisor gui ...`) that operates across multiple running interactive sandboxes simultaneously while the user watches live in native RAIL windows. Because input executes inside each guest session and the host RAIL worker blocks server-generated mouse warps, the host mouse and keyboard remain untouched.

Standard GUI automation executes inside a session-scoped helper under the sandbox user's regular token without Windows `UIAccess`[^uiaccess] privileges. It builds bounded Windows UI Automation (UIA)[^uia] trees with short-lived element references and captures window or region screenshots with optional Set-of-Marks annotations (numbered visual labels overlaid on interactive controls). It also manages window placement, launches GUI applications, and drives clicks, drags, scrolls, typing, and key chords. Passing an element reference alongside its snapshot identifier fails safely if the interface changed before the action arrived. Whenever a sandbox enables bidirectional clipboard sync, clipboard-based paste typing is blocked by default to prevent leaking automation text onto the host clipboard unless explicitly overridden.

Omitting `UIAccess` from the everyday GUI helper creates an intentional safety barrier: regular automated clicks cannot accidentally approve a Windows UAC prompt inside the sandbox. When an automation workflow genuinely requires inspecting or answering an in-sandbox UAC prompt, it calls the dedicated `sandvisor gui uac` subcommands (`status`, `approve`, or `deny`).

This UAC path functions like a single-use key kept separate from everyday tools and restricted strictly to one door. For each request, the guest agent running in Session 0 (the isolated background service session) spawns a one-shot worker over a `SYSTEM`-only pipe using a privilege-purged `SYSTEM` token with `UIAccess` enabled. That worker verifies that the target window belongs to Windows' canonical UAC prompt executable (`%SystemRoot%\System32\consent.exe`) running as `NT AUTHORITY\SYSTEM`, covering both standard interactive and secure UAC desktops. It refuses automatic approval on credential or Windows Hello prompts, validates the caller's target window handle to prevent dialog-swap races, and terminates immediately after responding.

![Figure 11 Headless CLI execution, file copy, and multi-sandbox GUI automation](assets/fig10-automation-gui-pipeline.svg)

Figure 11 traces how the host CLI and AI agents drive headless commands, interactive GUI automation, and explicit guest UAC handling across the hardware isolation boundary:

1. The `sandvisor` CLI and AI agent tools send structured `--json` requests with deterministic exit codes, routing interactive admin elevation through the GUI desktop host so no console window flashes.
2. Privileged service coordinators enforce per-user sandbox ownership, clipboard safety gates, caller-impersonated no-reparse file copy I/O, and per-sandbox command serialization while permitting parallel automation across distinct sandboxes. Native RAIL windows allow live human supervision without host cursor interference.
3. Inside the virtual machine, the Session 0 guest agent receives mutually authenticated HvSocket commands and dispatches each request to its execution track.
4. Headless `exec`, background jobs, and bidirectional `cp` execute on an isolated non-interactive desktop under the guest user's Medium or linked High-Integrity token with per-command Job Object containment and zero GUI dependency.
5. Interactive GUI automation executes inside the active user session through the standard-privilege GUI helper, delivering UI Automation snapshots, annotated screenshots, and window input without access to UAC dialogs.
6. Explicit `gui uac` commands spawn a one-shot privilege-purged `SYSTEM` worker with `UIAccess` enabled, validating canonical `consent.exe` prompts and target window handles before terminating immediately.

## 9. Security boundaries, updates, diagnostics, and desktop shell

### 9.1 Privilege-separated components and thin Win32 tray host

Every Sandvisor binary compiles with .NET 10 Native AOT using source-generated serialization and direct native system calls, eliminating any prerequisite .NET runtime on the host or inside guests. Separating host components by privilege level and lifetime narrows the attack surface and keeps background memory consumption minimal.

The host desktop executable (`Sandvisor.App.exe`) fulfills three distinct roles depending on launch mode. In default tray mode, it runs a pure Win32 tray host loading zero Avalonia, Skia, or GPU libraries, using roughly 10 MB of RAM and zero idle CPU. This resident host manages single-instance activation, File Explorer multi-file batching, native DWM-rounded tray menus, WinRT toast notifications, automatic update checks, and RAIL worker supervision. It also provides a hover-triggered (after a brief stationary hover delay) or click-pinned Win32 status flyout so users can inspect and control running sandboxes without opening the management window.

Opening the management window launches an on-demand Avalonia UI child process connected to the tray host over a random-GUID local bridge pipe verified by Security Identifier (SID)[^sid], exact child PID, and executable digital signature. Closing the management window revokes any active UAC administrator lease and terminates the UI child process completely while open sandbox windows keep running.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    T["1. Thin Win32 Tray Host (0 MB Avalonia/GPU)"] -->|"2. Random-GUID Bridge Pipe (PID + SID + Signed)"| U["3. On-Demand Avalonia UI (exits on close)"]
    T -->|"4. Worker Supervision"| R["5. Isolated RAIL Workers (one per sandbox)"]
    T -->|"WinRT COM ABI"| N["6. Win11 Progress & Update Toasts"]
    T -->|"Signed Named Pipe"| S["7. Privileged LocalSystem Service"]
    U -->|"Pooled Signed Named Pipe"| S
    R -->|"Peer-Verified Loopback"| S
```

Figure 12 illustrates the three-role host user-space process split:

1. The thin Win32 tray host remains resident with zero UI-framework overhead, managing tray menus, the Win32 status flyout, Explorer batching, update checks, and worker supervision.
2. A random-GUID local bridge pipe connects the tray host strictly to its single spawned UI child, verifying caller SID, exact child PID, and executable signature while keeping toast and preference updates ordered.
3. The on-demand Avalonia UI child renders `Sandvisor.UI`, revokes administrator leases on close, and terminates completely when the window closes.
4. The tray host supervises per-sandbox RAIL workers independently so closing or reopening the management window never disrupts open sandboxed apps.
5. Each RAIL worker hosts one sandbox's native windows inside a hidden Win32 container connected to the service's verified loopback bridge.
6. Native AOT WinRT bindings deliver Windows 11 progress and update notifications directly from the standard-user tray host.
7. All user-space processes communicate with the privileged background service over authenticated local channels and never open host state files directly. Table 6 summarizes every component and its execution context.

Table 6: Privilege-separated architectural components

| Architectural component | Execution context | Primary responsibilities |
| :--- | :--- | :--- |
| Thin Win32 tray host | Host standard user (resident) | Zero-Avalonia tray icon, DWM menu, Win32 status flyout, Explorer batching, WinRT toasts, auto-update coordinator, RAIL supervision |
| On-demand desktop UI | Host standard user (exits on close) | `Sandvisor.UI` workspace in four languages, Quick Launch, Software Store and WinGet index reader, Inspector, Settings, Integrations |
| Isolated window worker | Host standard user (one per sandbox) | Hidden native Win32 RDP RAIL host, paired High-DPI scaling, mouse-warp blocking, clipboard/device policy, DWM borders |
| Shell extension and `sandvisor` CLI | Host standard user | Isolated `ShellExt\` MSIX top-level Explorer menu plus standalone CLI for lifecycle, headless `exec`/`cp`, GUI automation, and skills |
| Background control service | Host `LocalSystem` service | Two-gate Named Pipe, impersonated I/O, mutual HvSocket auth, HCS/HCN/WFP, VHDX/GPU cache, standby, Software Store jobs, SQLite, update staging |
| Guest agent service | Guest `LocalSystem` service | Randomized per-template service handling mutual HvSocket auth, GPU mounts, Plan 9/WinFsp, VPN mux, ETW, WinGet jobs, headless exec, GUI helper, and one-shot UAC worker |
| Standalone installer and updater | Host administrator (on demand) | Non-blocking Win11 setup, hardened DLL load paths, Restart Manager `dllhost.exe` release, rollback-safe compact upgrades, synchronous silent uninstall |

### 9.2 Defense-in-depth security model: host control plane, `SVA1` auth, and Denial-of-Service bounds

Sandvisor enforces defense in depth across two distinct trust boundaries: the host privilege wall between unprivileged local processes and the `LocalSystem` service, and the virtualization wall between an untrusted guest VM and the host workstation.

#### Host two-gate Named Pipe trust boundary and storage invariants

On official signed releases, every local client connecting to the background service's Named Pipe passes two independent gates. Gate 1 verifies the connecting executable's Authenticode digital signature offline, checks that its certificate thumbprint matches the service binary, and restricts callers to Sandvisor's allowlisted executables inside the same installation folder. Unsigned local development builds detect the unsigned service binary automatically and bypass Gate 1 while keeping identity and access rules active.

Gate 2 reads the caller's kernel-verified SID and enforces two-tier authorization. Standard users can view and control only their own sandboxes across status snapshots, activity logs, and behavior telemetry databases. On shared PCs, one user never sees another user's sandboxes, while everyday launches never require elevation. Machine-wide actions include building base images or templates, editing machine settings, exporting full host diagnostics, and managing another user's sandboxes. These actions require either an elevated administrator token or a short-lived, memory-only UAC session lease tied strictly to the requesting process's PID and exact creation time. Leases expire automatically when idle (background polling never extends them) and revoke immediately when the UI closes.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart TD
    A["1. Local client connects over Named Pipe"] --> B["2. Gate 1: Offline Authenticode, thumbprint, install path, allowlist"]
    B --> C["3. Gate 2: Verified caller SID and two-tier authorization"]
    C -->|Own sandbox action| D["4. Standard-user tier: per-user ownership isolation"]
    C -->|Machine-wide action| E["5. Administrator tier: elevated token or PID-bound UAC lease"]
    D --> F["6. Caller-impersonated I/O, runtime Plan 9 identity, server-side paths"]
    E --> F
```

Figure 13 traces how every host control request passes both gates before touching storage or virtualization APIs:

1. The tray host, desktop UI, or CLI connects to the service's Named Pipe with impersonation enabled.
2. On signed releases, Gate 1 verifies the client executable's signature, certificate thumbprint, installation folder, and binary allowlist offline.
3. Gate 2 extracts the caller's kernel-verified SID and classifies the request into standard-user or machine-wide administrator scope.
4. Standard-user requests remain confined strictly to sandboxes, logs, and telemetry owned by that SID.
5. Machine-wide requests require an elevated token or an active PID-and-creation-time-bound UAC lease in service memory.
6. Authorized requests perform host file reads, copies, update intake, and exports under Windows client impersonation. Plan 9 shares attach strictly at runtime under the caller's identity token (fail-closed), and all managed VHDX and snapshot paths are constructed server-side from validated resource identifiers.

Strict host storage and deployment invariants reinforce these access checks. The host data root (`C:\ProgramData\Sandvisor`) is locked strictly to `LocalSystem` and local `Administrators` with non-reparse recursive ACLs, quarantining any untrusted pre-existing directory on fresh installs.

A separate invariant governs guest runtime signing. Microsoft Store policies require every executable bundled in an installer to carry a valid digital signature, yet guest binaries must not leak host product metadata inside sandboxes. Release builds therefore sign `Sandvisor.GuestAgent.exe`, `hev-socks5-tunnel.exe`, `Sandvisor.Hook.x64.dll`, and `Sandvisor.Hook.x86.dll` with neutral Authenticode metadata on the host. Before deploying those binaries into a VHDX disk or over HvSocket, the host service verifies their signatures and strips the signature blocks in memory. Zero unsigned temporary files touch host storage, and zero certificate metadata enters the guest.

#### Cross-boundary mutual HvSocket authentication (`SVA1`) and Denial-of-Service bounds

Once user software starts inside a sandbox, Sandvisor treats the entire guest operating system as untrusted. HCS HvSocket Security Descriptor Definition Language (SDDL)[^sddl] policies remove standard user SIDs and forbid wildcard binds. Inside the guest, all HvSocket listeners bind strictly to the parent host partition GUID and reject guest loopback peers.

Every host-to-guest Control, VPN, and RDP HvSocket stream executes a one-round-trip mutual HMAC-SHA256[^hmac] handshake named `SVA1`, keyed by a fresh 256-bit per-boot session key. Before any interactive user process starts, the host delivers that random key through a one-shot bootstrap command. The guest agent commits it write-once, seals bootstrap, and closes any unauthenticated control streams. It mirrors the key into a memory-backed volatile, `LocalSystem`-only registry key so guest agent restarts keep the key with zero disk writes while reboots erase it automatically.

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant H as Host Background Service
    participant G as Guest Agent (LocalSystem)
    participant V as Volatile Guest Key / DPAPI .vmrs.key

    Note over H,G: Pre-userland boot (Standby pre-warm or Cold start)
    H->>G: BootstrapSessionKey (256-bit random K_vm, write-once)
    G->>V: Store K_vm in volatile registry key (LocalSystem-only ACL)
    G-->>H: Seal bootstrap and close unauthenticated streams
    Note over H,G: Every Control (1), VPN (2), or RDP (3) HvSocket stream
    H->>G: ClientHello ("SVA1" + channelId + 16B clientNonce)
    G-->>H: ServerHello (16B serverNonce + HMAC "SVA1-S")
    H->>G: Verify ServerMac constant-time and send ClientMac ("SVA1-C")
    G-->>H: Verify ClientMac constant-time and promote channel
    Note over H,V: On hibernate, DPAPI-protect K_vm to .vmrs.key, restore and delete both on resume
```

Figure 14 traces the `SVA1` authentication lifecycle:

1. Before user code runs, the host generates a random 256-bit session key and sends it through the one-shot bootstrap command.
2. The guest agent stores that key in a volatile, `LocalSystem`-only registry key that never writes to disk.
3. Immediately after storing the key, the guest agent seals bootstrap and closes any concurrent unauthenticated streams.
4. On every Control, VPN, or RDP HvSocket connection, the host sends `ClientHello` with the `SVA1` header, exact channel byte, and a 16-byte random client nonce.
5. The guest replies with `ServerHello` containing a 16-byte server nonce and an HMAC-SHA256 tag over the directional server label (`SVA1-S`), channel byte, and both nonces.
6. The host verifies the server tag in constant time and replies with `ClientMac` computed over `SVA1-C`, channel byte, and both nonces, blocking cross-channel replay or reflection attacks.
7. The guest verifies `ClientMac` in constant time before activating the stream. Across hibernation, the host encrypts the key into `.vmrs.key` with DPAPI and deletes both files on resume.

Inside the guest, protected non-reparse ACLs lock the agent binary folder to `LocalSystem` and `Administrators` (with read-and-execute for standard users) and lock the VPN runtime folder strictly to `LocalSystem` and `Administrators`. Guest hot-updates normalize permissions, verify SHA-256 over a locked non-reparse handle, and perform an atomic same-volume replacement.

Even though a hostile guest cannot escape hardware isolation, it could still attempt Denial-of-Service (DoS) resource exhaustion against host memory, CPU, or disk space. Sandvisor enforces hard limits at every cross-boundary parser and transfer path. Table 7 summarizes these safeguards.

Table 7: Guest-to-host Denial-of-Service and integrity safeguards

| Protected surface | Enforced bounds and validation |
| :--- | :--- |
| VPN HvSocket multiplexer | At most 512 concurrent streams, 32 MiB queued receive budget, 64 concurrent UDP sessions, and 10-second stalled UDP teardown |
| Guest process and template PNG icons | Strict 8-byte PNG signature and 13-byte IHDR[^ihdr] geometry checks (at most 256x256 px / 64 KiB for process icons, 64x64 px / 16 KiB for template icons) at ingest, read, and decode |
| File copy, Artifact export, and memory dumps | `cp` capped by `--max-mb` (default 256 MiB, max 2 GiB), Artifact exports capped at 512 MiB per file and 2 GiB per ZIP, memory dumps capped at 8 GiB / 10 minutes, all enforcing a 1 GiB host free-disk floor |
| Offline VHDX disk diffing | Sequential read-only mounts, zero reparse points, sparse-file skip, max 25,000 folders, depth 32, 20-second baseline and 30-second active scan timeouts, and 64 MiB per-file / 512 MiB total SHA-256 hash budgets |
| Software Store catalog and WinGet index | HTTPS host allowlists, 5-hop redirect checks, SHA-256 icon verification, Microsoft Authenticode verification on `source2.msix` and bootstrap packages, and a 256 MiB uncompressed `index.db` extraction cap |
| RDP peripheral redirection and prompt injection | Smart cards, PnP, Point-of-Service (POS) devices, dynamic drives, and location redirection disabled explicitly; CLI and skill contracts classify all guest text, GUI trees, and screenshots as untrusted data |

### 9.3 Non-blocking setup, dual-channel auto-updates, and multi-channel distribution

Many virtualization applications abort installation if Virtual Machine Platform is still disabled, forcing users to navigate system feature dialogs manually before setup finishes. Sandvisor uses a non-blocking installation model on Windows 11 Home and Pro. The standalone installer finishes cleanly, allows the background service to start in a safe waiting state, and lets the desktop application guide the user through one-click Virtual Machine Platform activation, graceful restart, or BIOS virtualization instructions.

System compatibility and user preferences remain tightly controlled during setup and removal. On unsupported Windows 10 systems, Sandvisor displays a clear operating system requirement dialog and exits background tray launches immediately with zero background residency. Auto-start registers strictly in the per-user registry (`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Sandvisor`), honoring installer opt-outs required by Microsoft Store policy and migrating legacy machine-wide registry (`HKLM`) entries safely during upgrades. Silent uninstall executes synchronously until all cleanup completes.

Official signed installations include verified dual-channel automatic updates covering Stable and Pre-release feeds hosted on GitHub Pages. Sandvisor checks for updates once during first-run onboarding and periodically every six hours thereafter with ETag caching. Version comparisons follow Semantic Versioning (SemVer)[^semver] 2.0.0 strictly, and upgrading from a Pre-release build to a Stable build preserves the user's Pre-release channel selection.

![Figure 15 Dual-channel verified automatic update and compact installer pipeline](assets/fig9-auto-update-pipeline.svg)

Figure 15 traces the six stages of verified automatic updates:

1. Channel discovery runs on first-run onboarding and on a jittered six-hour schedule using a short-lived HTTPS client restricted to Sandvisor's GitHub Pages host with ETag `304` caching.
2. When a newer SemVer 2.0.0 release satisfies the Windows build requirement, the downloader derives the official GitHub Releases installer URL strictly from the version tag. It pauses background downloads on metered networks via Windows Network Cost Manager, enforces size and free-space caps, and verifies SHA-256.
3. The tray host asks the background service to stage the installer over signed IPC. Under caller impersonation, the service opens the file with an exclusive write lock and no-reparse flags and copies it into admin-only temporary storage. On that locked handle, it verifies streaming SHA-256, Authenticode signing, RFC 3161[^rfc3161] timestamping, publisher pinning, signed version metadata, and anti-downgrade rules.
4. Verified installers move atomically into `C:\ProgramData\SandvisorUpdates\<version>\`, keeping `.tmp\` admin-only while allowing standard users read-and-execute access on verified version folders. The folder keeps at most two versions and removes stale copies 60 seconds after startup.
5. The top-bar status trigger switches to a blue update-ready icon, adding an amber dot if minimum base image or template compatibility versions increase. Before elevation, safety gates block updates during active image or template builds, warn about running sandboxes, and re-verify the staged signature immediately prior to UAC.
6. The elevated installer runs in compact upgrade mode with hardened DLL load paths, an admin-only instance lock, and a 45-second graceful service stop window. It uses Windows Restart Manager[^restartmanager] to release only `dllhost.exe` locks on the shell extension without restarting File Explorer, rolls back recursively on failure, preserves per-user auto-start and shortcut opt-outs, and relaunches the desktop host strictly as a standard user.

Persisted user data migrates non-destructively across releases. Global settings (`state.json`) and per-sandbox SQLite telemetry databases (tracking explicit schema revisions in their `meta` table) write timestamped pre-migration backups automatically and refuse to wipe newer schemas after a downgrade. Routine guest agent and VPN updates stream over authenticated HvSocket without modifying read-only parent disks.

Official releases distribute across four synchronized channels from CI. Pushing a `v*` tag triggers the release workflow inside a protected signing environment to sign host binaries, neutrally sign guest runtimes, pack and sign `ShellExt\Sandvisor.ShellExt.msix`, sign the final installer, and publish GitHub Releases plus GitHub Pages update manifests. For stable tags, downstream workflows mirror the verified installer to Cloudflare R2 (`https://dl.sandvisor.app`) for redirect-free `200 OK` delivery, submit updated WinGet manifests to `microsoft/winget-pkgs`, and submit the latest R2 package URL to Microsoft Partner Center using keyless GitHub Actions OpenID Connect (OIDC)[^oidc]. Table 8 summarizes these upgrade and distribution guarantees.

Table 8: Upgrade safety and multi-channel release guarantees

| Managed asset | Integrity and version tracking | Protection and recovery |
| :--- | :--- | :--- |
| Signed release distribution | Certum Authenticode, RFC 3161 timestamps, SHA-256 gates, keyless OIDC | Synchronized GitHub Releases, GitHub Pages feeds, immutable R2 mirror, WinGet PRs, and Microsoft Store submissions |
| Auto-update staging | Derived GitHub URLs, handle-locked SHA-256, Authenticode, publisher pin, anti-downgrade | Metered-network pause, sibling `SandvisorUpdates` root, pre-UAC re-check, and running-sandbox safety gates |
| Host install and upgrades | Hardened DLL search paths, admin lock file, 45-second graceful stop | Recursive backup with automatic rollback, `dllhost.exe`-only Restart Manager release, preserved per-user opt-outs |
| `state.json` and SQLite DBs | Explicit JSON schema version and SQLite `meta` table `schema_version` | Atomic writes, automatic pre-migration backups, transactional schema migrations, and downgrade preservation |
| Base images, templates, and `.vmrs` | Independent base-image and template compatibility versions | Pure base images stay valid across upgrades; outdated templates lock delete-only; stale `.vmrs` falls back to cold boot |

### 9.4 Multi-component diagnostics and ephemeral HMAC redaction

Troubleshooting virtualization issues requires logs spanning the background service, installer, user-space desktop processes, and guest VMs, yet users understandably avoid sharing raw logs containing personal usernames, computer names, or email addresses. Sandvisor addresses both requirements through separated rolling logs and privacy-safe redacted support exports.

Every component writes UTF-8 logs with bounded disk budgets, summarized in Table 9. Switching between `Standard` and `Debug` log levels takes effect live across host processes and running guests without restarting. During diagnostic export, a Native AOT Windows Event Log collector also gathers Warning, Error, and Critical events from the past 48 hours across seven Windows virtualization and application channels within a 3-second budget and 50-event cap.

Table 9: Multi-component diagnostic log layout and retention bounds

| Component log | Storage location | Retention and rotation limits |
| :--- | :--- | :--- |
| `service.log` | `C:\ProgramData\Sandvisor\logs\` | 5 MiB per file, 8 archives, 5-second duplicate suppression |
| `setup.log` | `C:\ProgramData\Sandvisor\logs\` | 2 MiB per file, 5 archives |
| `guest-*.log` snapshots | `C:\ProgramData\Sandvisor\logs\` | 1 MiB budgeted boot and tail snapshots per sandbox |
| `tray`, `ui`, `cli` logs | `%LocalAppData%\Sandvisor\logs\` | 5 MiB per file, 8 archives, 5-second duplicate suppression |
| `rail-worker-*.log` | `%LocalAppData%\Sandvisor\logs\` | 5 MiB per file, 10 archives, 5-second duplicate suppression |
| `shellext.log` | `%LocalAppData%\Sandvisor\logs\` | Single 256 KiB failure-only log |

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    M["1. Machine Logs (Service, Setup, Guest 1 MiB)"] --> B["4. Service Online Bundle (Env, State, Events)"]
    E["2. 7-Channel Windows Event Logs (48 h, 3 s Cap)"] --> B
    U["3. Per-User Logs (Tray, UI, RAIL, CLI, ShellExt)"] --> C["5. Client Append or Offline Fallback ZIP"]
    B -->|"Ephemeral 128-bit HMAC Key via IPC"| C
    C --> R["6. Streaming Redacted Support ZIP (Zero Lookup Table)"]
```

Figure 16 traces how multi-component logs assemble into a single redacted support archive:

1. Machine-wide logs record correlation-tagged service operations, installer actions, and 1 MiB guest snapshots.
2. The Windows Event Log collector reads bounded virtualization and service errors across seven host channels without stalling export.
3. Interactive user processes flush their local logs alongside display topology and updater status summaries.
4. During online export from Settings or `sandvisor diagnostics export`, the service pulls fresh guest logs and generates a one-time random 128-bit HMAC key. It redacts host state and machine logs into a ZIP written under caller impersonation, then returns that ephemeral key strictly for the active export.
5. The UI or CLI appends redacted per-user logs using that exact same ephemeral key so anonymized user and machine tokens correlate across all files. When the service is offline or elevation is unavailable, the client automatically builds an offline diagnostic bundle instead.
6. Line-by-line streaming redaction scrubs credentials into `[REDACTED]` and replaces usernames, hostnames, emails, and SIDs with consistent 6-hex-character pseudonyms (`<USER-xxxxxx>`, `<HOST-xxxxxx>`, `<EMAIL-xxxxxx>`). Once export completes, Sandvisor discards the ephemeral key immediately and saves zero lookup table.

### 9.5 Windows 11 Fluent desktop shell, `Sandvisor.UI`, and live configuration

The desktop interface follows the Windows 11 Fluent Design System[^fluent] using the standalone `Sandvisor.UI` library and crisp Lucide outline icons. Four full UI localizations (`en-US`, `zh-CN`, `zh-TW`, `ja-JP`) ship built in with BCP-47[^bcp47] fallback.

Windows 11 Mica[^mica] backdrop material applies strictly to the collapsible left navigation rail with grayscale text antialiasing, solid fallback, and a live Settings toggle. The rail stays dedicated to navigation: Home, Sandboxes, Templates (housing the Software Store and installed app inventory), Base Images, Behavior Inspector, Activity Log (using orbit-ring status icons), and Settings pinned at the bottom. Sandboxes, templates, and base images support direct inline renaming.

An adaptive top-bar trigger surfaces standby readiness, active background jobs, and update availability inside a compact floating popover. Quick Launch pairs a recessed drag-and-drop well with compact rows for target sandbox, file handling mode, post-close retention, network mode, template selection, and per-launch overrides for clipboard, behavior monitoring, and opt-in GPU acceleration. Settings provides a sticky `Ctrl+F` multi-term search bar, an Integrations section for one-click AI agent skill setup, and an in-app Third-Party Licenses viewer.

First-run onboarding separates setup into clear, skippable stages: one-click Virtual Machine Platform readiness, optional first-run update checks, ISO selection (linking directly to Microsoft's official Windows 11 download page), Base Image creation, and Software Template creation. Users can skip into the workspace at any time while background builds continue. On running sandboxes, border color, behavior monitoring, compatible NAT rules, target VPN adapter, Offline and VPN toggling, and shared folder mounts apply live, while hardware topology edits queue cleanly for the next restart.

![Figure 17 Windows 11 Fluent desktop shell, status popover, and detached windows](assets/fig8-fluent-ui-layout.svg)

Figure 17 illustrates the desktop shell, top-bar popover, thin tray residency, and detached native sandbox windows:

1. The collapsible Mica left rail keeps navigation clean across Home, Sandboxes, Templates and Store, Base Images, Behavior Inspector, Activity Log, and searchable Settings.
2. The adaptive top-bar trigger opens the floating status and update popover on demand, surfacing Warm Standby readiness, active jobs, ready updates, and a direct Activity Log link.
3. The recessed Quick Launch drop well accepts dragged files and folders, file pickers, and `Ctrl+V` pastes for isolated copy or read-only mapping.
4. Compact adjacent rows configure target sandbox, file handling mode, post-close retention, network isolation, template, clipboard direction, and paired behavior monitoring and GPU acceleration overrides, with full per-item tuning in Launch Options.
5. The lower hairline list displays recent and active sandboxes that accept direct file drops and inline renaming while linking straight into the Behavior Inspector.
6. Launching a target spawns detached native windows and projected UAC dialogs through an isolated RAIL worker. Even after the main UI closes, the thin Win32 tray host keeps sandbox windows alive and exposes a hover or pinned Win32 status flyout alongside Win11 progress notifications.

For a complete user-facing capability catalog and end-to-end usage scenarios, see [docs/feature-list.md](feature-list.md).

## 10. Platform constraints and architectural mitigations

Table 10 summarizes the major Windows platform limits encountered in desktop virtualization and how Sandvisor addresses each one.

Table 10: Platform constraints and architectural mitigations

| Platform constraint | Practical impact | Sandvisor architectural mitigation |
| :--- | :--- | :--- |
| Windows 11 Home lacks a local HCS certificate, and Home guest ISOs omit Remote Desktop | Home hosts fail initial VM boots; Home guest ISOs cannot project RAIL windows | Service provisions the host certificate automatically; onboarding guides users to Pro, Enterprise, or Education guest ISOs |
| Default HCS GPU-PV assignment skips secondary GPUs, and the Windows virtual disk driver locks shared leaf VHDXs | Default GPU-PV fails silently on virtual displays, and concurrent VMs collide on one cache disk | Content-hashed read-only LUN 1 cache parent plus ephemeral per-VM LUN 1 leaves, native NTFS `HostDriverStore` mount, and explicit list-mode hot-plug |
| HCS refuses `.vmrs` hibernation when GPU-PV or Plan 9 is attached | GPU or shared-folder sandboxes cannot save memory state | Ephemeral sessions use zero-video-memory paused standby; persistent sandboxes invalidate `.vmrs` cleanly and fall back to cold boot on errors |
| Dynamic WFP sessions drop filters if the host service crashes | A service crash could briefly expose NAT sandboxes to the host and LAN | Uses a static host kernel WFP session paired with HCN VFP switch ACLs and live host IP refresh |
| Hyper-V external switches cannot bind Layer 3 VPN TUN adapters, and NAT leaks under split-tunnel VPNs | Traditional VM networking breaks on WireGuard, Clash, Tailscale, and corporate VPNs | Adapter-free VPN Tunnel bridges guest Wintun over `SVA1` HvSocket and pins host sockets directly to the chosen VPN interface index with an automatic kill-switch |
| Standard RDP ignores desktop scale without discrete device scale and warps the host cursor on guest mouse moves | Sandboxed windows blur on High-DPI screens, and GUI automation hijacks the user's mouse | Sends paired desktop and device scale factors on monitor DPI changes and blocks server-generated mouse moves on the RAIL client |
| Standard WinFsp directory junctions fail Windows AppInfo UAC verification | Installers launched from shared folders fail elevation checks | Registers Plan 9 volumes with the Windows Mount Manager to bind canonical volume paths |
| Guest `UIAccess` is needed for UAC dialogs yet risky for general GUI automation | Granting `UIAccess` broadly could let ordinary clicks bypass guest UAC | Runs the everyday GUI helper without `UIAccess` and isolates explicit `gui uac` in a one-shot privilege-purged `SYSTEM` worker verifying canonical `consent.exe` and the target window handle |
| Microsoft Store requires every bundled PE binary to be signed, yet guest binaries must carry zero host metadata | Unsigned guest binaries fail Store compliance, while signed guest binaries leak host identity inside VMs | Signs guest binaries with neutral metadata on the host, verifies them before deployment, and strips signatures in memory on VM injection |
| Cross-platform UI frameworks consume resident RAM and GPU when minimized, and `dllhost.exe` locks MSIX shell extensions | Minimizing a rich UI wastes memory; upgrades can fail or restart Explorer | Splits a zero-Avalonia Win32 tray host from an on-demand UI process, isolates the sparse package in `ShellExt\`, and releases only `dllhost.exe` locks via Restart Manager |

## Terminology notes

[^hypervisor]: A Hypervisor is a low-level virtualization layer running beneath the operating system that schedules physical processor cores and isolates memory across independent virtual machines.

[^slat]: SLAT (Second Level Address Translation, also called Intel EPT or AMD NPT) is a processor hardware feature mapping guest physical memory to host physical memory so a virtual machine cannot read or modify host memory.

[^whp]: WHP (Windows Hypervisor Platform) is the lowest-level public Windows user-mode virtualization API providing raw CPU execution and memory mapping without device emulation.

[^wmi]: WMI (Windows Management Instrumentation) is the Windows system management interface used by traditional Hyper-V tools and by programs that trigger cross-process launches.

[^hcs]: HCS (Host Compute System) is the modern Windows virtualization API that creates and controls virtual machines and containers through structured JSON documents.

[^hcn]: HCN (Host Compute Network) is the companion Windows virtual networking API for configuring virtual switches, NAT gateways, network endpoints, and switch policies.

[^wsl2]: WSL 2 (Windows Subsystem for Linux 2) is Microsoft's Linux subsystem on Windows built on lightweight HCS and HCN virtual machines.

[^wsb]: Windows Sandbox is the built-in disposable desktop environment in Windows 11 Pro and Enterprise built on HCS without persistent workspace support.

[^vmp]: Virtual Machine Platform is an optional built-in Windows 11 feature that enables HCS virtualization on Windows 11 Home as well as Pro editions.

[^uac]: UAC (User Account Control) is the Windows elevation mechanism that prompts users to approve administrative permissions before a program runs elevated.

[^uipi]: UIPI (User Interface Privilege Isolation) is a Windows security boundary preventing standard-privilege apps such as File Explorer from sending drag-and-drop messages to elevated windows.

[^namedpipe]: A Named Pipe is a built-in Windows inter-process communication channel supporting bidirectional streams, kernel-verified client identity, and token impersonation.

[^msix]: MSIX is Microsoft's modern Windows packaging format supporting sparse packages for registering native Windows 11 top-level File Explorer context menus.

[^plan9]: Plan 9 (9P) is a lightweight filesystem protocol built into Windows HCS over HvSocket to share host files and folders into virtual machines without opening network ports.

[^wfp]: WFP (Windows Filtering Platform) is the built-in Windows host kernel packet filtering framework used in static session mode to drop prohibited sandbox traffic before NAT.

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream channel running directly over VMBus without TCP/IP or a virtual network adapter, carrying display, control, exec, file, VPN, and telemetry streams.

[^vmbus]: VMBus is the high-speed synthetic communication bus connecting the host partition and isolated virtual machines in Hyper-V for storage, networking, graphics, and sockets.

[^jobobject]: A Job Object is a Windows kernel process container that groups a root process with all descendants it creates so Sandvisor can track or terminate whole process trees cleanly.

[^vhdx]: VHDX (Hyper-V Virtual Hard Disk v2) is the native Windows virtual disk format supporting resilient metadata logs and Copy-on-Write parent-child differencing chains.

[^cow]: Copy-on-Write is a storage design where multiple virtual machines share read-only parent blocks and write changes exclusively to their own top differencing disk.

[^dism]: DISM (Deployment Image Servicing and Management) is the built-in Windows imaging tool used to apply an official Windows image directly onto a clean virtual disk.

[^uefi]: UEFI (Unified Extensible Firmware Interface) is the modern firmware standard required by Generation 2 Hyper-V and HCS virtual machines in place of legacy BIOS.

[^oobe]: OOBE (Out-of-Box Experience) is the Windows first-boot specialization phase that creates user accounts, computer names, and initial OS settings.

[^winfsp]: WinFsp (Windows File System Proxy) is a signed open-source user-mode filesystem framework bundled with Sandvisor so Plan 9 shared folders mount cleanly inside Windows guests.

[^sha256]: SHA-256 is a cryptographic hash algorithm used to verify file integrity across installers, bundled runtimes, Software Store icons, GPU caches, and extracted Artifacts.

[^scsi]: SCSI (Small Computer System Interface) is the virtual storage controller interface used by Generation 2 Hyper-V virtual machines to attach system and data disks.

[^lun]: LUN (Logical Unit Number) identifies an individual virtual storage device on a virtual SCSI controller; Sandvisor attaches the OS disk on LUN 0 and optional GPU driver caches on LUN 1.

[^etag]: ETag (Entity Tag) is an HTTP cache validator letting clients ask whether a manifest has changed and receive lightweight `304 Not Modified` responses when current.

[^winget]: WinGet (Windows Package Manager) is Microsoft's official package manager for discovering, installing, and updating Windows desktop software from the community repository.

[^authenticode]: Authenticode is Microsoft's digital code-signing format for attaching verifiable cryptographic signatures to Windows executables, DLLs, and packages.

[^pe]: PE (Portable Executable) is the standard Windows binary file format for executables and libraries, carrying icons, version metadata, and optional Authenticode signatures.

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's protocol for streaming display surfaces, keyboard and mouse input, clipboard data, audio, and device redirection across sessions.

[^rail]: RAIL (Remote Applications Integrated Locally) is an RDP extension that projects individual guest application windows onto the host desktop without a nested desktop frame.

[^rdpegfx]: RDPEGFX (Remote Desktop Protocol Graphics Pipeline Extension) is the modern RDP graphics transport supporting per-window composition and full-chroma H.264 AVC 444 encoding (preserving full color precision for sharp desktop text).

[^tls]: TLS (Transport Layer Security) is the standard cryptographic protocol encrypting RDP display and credential streams in transit.

[^hwnd]: HWND (Window Handle) is the native Win32 kernel handle representing a window; hosting RAIL directly in a hidden native HWND prevents scaling glitches across mixed-DPI monitors.

[^dwm]: DWM (Desktop Window Manager) is the Windows desktop compositor responsible for window frames, drop shadows, rounded popup menus, and exact visible window bounds.

[^warp]: WARP (Windows Advanced Rasterization Platform) is Microsoft's built-in CPU-based Direct3D software rasterizer used whenever hardware GPU acceleration is disabled or unavailable.

[^dpapi]: DPAPI (Data Protection API) is the built-in Windows encryption service used with local-machine scope and strict folder ACLs to protect template credentials and hibernated `.vmrs.key` session keys.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows display driver capability allowing the host and virtual machines to share a physical GPU for Direct3D rendering and video encoding.

[^vrd]: VRD (Virtual Render Device) is the paravirtualized graphics adapter presented inside a GPU-PV guest to forward Direct3D work to the host GPU driver.

[^pnp]: PnP (Plug and Play) is the Windows device management subsystem that detects virtual hardware, loads matching drivers, and reports device health or error codes.

[^inf]: INF (Setup Information File) is the standard Windows driver installation manifest describing driver binaries, companion components, and registry settings inside the Windows DriverStore.

[^appcontainer]: AppContainer and LPAC (Low Privilege AppContainer) are Windows process sandbox identities used by modern browsers and UWP apps; granting them read access on the GPU cache VHDX lets browser GPU processes load drivers cleanly.

[^nat]: NAT (Network Address Translation) is a routing mechanism allowing a virtual machine to share the host workstation's outbound internet connection behind a private virtual subnet.

[^vfp]: VFP (Virtual Filtering Platform) is the packet filtering engine built into the Hyper-V virtual switch that enforces firewall ACLs directly at the virtual port.

[^acl]: ACL (Access Control List) is an ordered rule list defining which accounts, addresses, or ports may access a network endpoint, folder, registry key, or system object.

[^rfc1918]: RFC 1918 defines the three standard private IPv4 local-network address blocks (`10.0.0.0/8`, `172.16.0.0/12`, and `192.168.0.0/16`) used by home routers and corporate intranets.

[^cgnat]: CGNAT (Carrier-Grade NAT, `100.64.0.0/10`) is a shared private IPv4 address block used by ISPs and mesh VPNs such as Tailscale, blocked alongside RFC 1918 subnets in Internet Only mode.

[^ula]: ULA (Unique Local Address, `fc00::/7`) is the IPv6 private local-network address range equivalent to IPv4 RFC 1918 subnets, blocked in Internet Only and VPN Tunnel modes.

[^nat64]: NAT64 (`64:ff9b::/96` and `64:ff9b:1::/48`) is an IPv6-to-IPv4 translation prefix that can embed IPv4 targets inside IPv6 addresses; blocking it prevents IPv4 firewall bypasses.

[^tun]: TUN (Network Tunnel) is a Layer 3 virtual network interface handling raw IP packets without Ethernet framing, used by VPN clients such as WireGuard, Clash/Mihomo, Tailscale, and OpenVPN.

[^wintun]: Wintun is a signed Layer 3 virtual network driver developed by WireGuard LLC and bundled with Sandvisor for guest-side VPN tunneling.

[^socks5]: SOCKS5 is a standard proxy protocol (RFC 1928) used internally between the guest Wintun packet bridge and the host VPN bridge to multiplex TCP and UDP streams over HvSocket.

[^rfc1035]: RFC 1035 defines the standard wire format for DNS queries and responses; validating direct UDP port-53 payloads against it prevents non-DNS tunneling through VPN DNS servers.

[^impersonation]: Windows client impersonation lets a privileged service thread temporarily adopt the calling user's security token so host file reads, copies, and exports obey the caller's exact NTFS permissions.

[^appinfo]: AppInfo (Application Information Service) is the Windows service responsible for handling UAC elevation requests and verifying executable paths and signatures.

[^mountmgr]: Windows Mount Manager is the kernel subsystem that assigns persistent canonical volume links so installers inside Plan 9 shared folders pass UAC path verification.

[^processstartkey]: Process Start Key is a monotonically increasing 64-bit kernel identifier assigned to every new process in Windows, preventing confusion when numeric process IDs are reused.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a concurrency mode for SQLite databases that allows background telemetry ingestion and interactive desktop queries to run at the same time.

[^guid]: GUID (Globally Unique Identifier) is a 128-bit unique identifier used by Windows to identify partitions, local bridge pipes, and Hyper-V partition endpoints without collisions.

[^gpt]: GPT (GUID Partition Table) is the modern UEFI disk partition format carrying a unique disk identifier that causes signature conflicts if a parent disk and child disk mount simultaneously.

[^reparsepoint]: An NTFS Reparse Point is a filesystem attribute used by symbolic links, directory junctions, and mount points that Sandvisor blocks during offline scans, file copies, and ACL hardening to prevent path traversal.

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows tracing framework used inside the sandbox to filter and capture process, file, registry, and network events in the kernel.

[^modernstandby]: Modern Standby is the low-power connected sleep mode used on modern Windows 11 laptops that replaces legacy S3 sleep and sends suspend and resume power notifications to system services.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) compiles .NET programs directly into standalone native machine code executables with no runtime JIT compiler or preinstalled .NET runtime dependency.

[^winrt]: WinRT (Windows Runtime) is Microsoft's modern COM-based Windows API platform invoked directly through Native AOT bindings for Windows 11 App Notifications.

[^uiaccess]: `UIAccess` is a special Windows access token privilege required to read or send input to elevated system dialogs such as UAC prompts; omitting it from normal automation prevents accidental UAC clicks.

[^uia]: UI Automation (UIA) is Microsoft's accessibility and programmatic UI inspection framework used inside sandboxes to read window trees and invoke standard controls reliably.

[^sid]: SID (Security Identifier) is a unique identifier assigned by Windows to every user account, group, and logon session for ownership and access control verification.

[^sddl]: SDDL (Security Descriptor Definition Language) is the standardized Windows syntax for declaring strict owner and access permissions on pipes, folders, registry keys, and HvSocket tables.

[^hmac]: HMAC-SHA256 is a keyed cryptographic message authentication code used for Sandvisor's per-boot mutual HvSocket handshake (`SVA1`) and for ephemeral diagnostic log pseudonymization.

[^ihdr]: IHDR is the mandatory 13-byte header chunk at the start of every PNG file declaring image width, height, and encoding parameters, validated before decoding to stop decompression bombs.

[^semver]: SemVer (Semantic Versioning 2.0.0) is a structured `MAJOR.MINOR.PATCH[-PRERELEASE]` versioning standard used by update channels and installer anti-downgrade checks.

[^rfc3161]: RFC 3161 is the internet standard for trusted cryptographic timestamping, proving a binary was signed while its certificate was valid so signatures stay trusted after renewal.

[^restartmanager]: Windows Restart Manager is a built-in OS service that identifies processes locking files slated for upgrade or removal, letting setup release `dllhost.exe` without restarting File Explorer.

[^oidc]: OIDC (OpenID Connect) is an identity token protocol used by GitHub Actions to authenticate to Microsoft Partner Center with short-lived assertions and zero stored client secrets.

[^fluent]: Fluent Design System is Microsoft's Windows 11 design language emphasizing visual hierarchy, adaptive Light and Dark themes, and responsive controls.

[^bcp47]: BCP-47 is the IETF standard for language and region tags (`en-US`, `zh-CN`, `zh-TW`, `ja-JP`) used to match system locales and apply predictable fallback rules.

[^mica]: Mica is a Windows 11 backdrop material that softly tints the navigation rail with the desktop wallpaper at low graphics cost.
