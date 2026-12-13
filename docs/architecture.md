**English** | [简体中文](architecture.zh-CN.md)

# Sandvisor technical architecture specification

Version: 1.2
Target platform: Windows 11 x64
Core technologies: .NET 10 Native AOT, Avalonia, Windows HCS, Windows HCN, WFP, VHDX, RDP RAIL, Kernel ETW, SQLite WAL

## 1. Overview and design goals

Running an unverified installer, auditing an unfamiliar code repository, or isolating a background commercial client on a daily workstation carries clear risks. Unwanted files can alter system configuration, and untrusted code can read personal credentials or scan local network devices. Traditional desktop isolation tools follow two main paths. File and registry filter drivers intercept system calls inside the host operating system kernel and redirect writes to a private folder. They start fast, yet maintaining signed host kernel drivers is costly, and any host kernel vulnerability still affects the shared operating system. Full desktop virtual machines separate the kernel through hardware virtualization, yet they require managing a nested desktop window, manual file transfers, and separate forensic tools.

Sandvisor combines hardware-virtualized isolation, native Windows application windows, and operating-system-level behavior monitoring in one desktop system. Users right-click an executable, installer, archive, document, or folder in File Explorer, or drag it onto the main desktop window, to run it inside a complete Windows 11 virtual machine that supports both user-mode applications and kernel-mode drivers. Running applications appear directly on the Windows 11 desktop as independent top-level windows, removing the friction of a nested virtual desktop. Inside the sandbox, built-in operating system tracing records process creation, file modifications, registry changes, and network connections for live and post-run inspection.

Each sandbox supports two lifecycle modes. An ephemeral sandbox shuts down automatically after the target application and all of its child processes exit, then deletes the differencing disk created for that session. A persistent sandbox preserves installed software, configuration changes, and working files across restarts, and supports read-only snapshots, fast rollback, saved memory states, and offline disk compaction. A Windows 11 Fluent desktop interface brings together base image setup, reusable software templates, per-sandbox hardware, device, and network profiles, a behavior inspector, and system activity logs.

Five engineering principles guide the architecture. First, Sandvisor installs zero custom kernel drivers on the host operating system. Virtualization, network packet filtering, virtual storage, cross-boundary transport, and behavior monitoring all rely on built-in Windows platform interfaces. Second, virtual machines run from pure read-only Windows 11 base images layered beneath provisioned software templates and sandbox differencing disks, avoiding undocumented container internals and keeping finalized base images strictly immutable across major upgrades. Third, each running sandbox renders its application windows and User Account Control elevation prompts through a dedicated window worker process backed by a native hidden Win32 window container, isolating display failures from the management interface. Fourth, behavior monitoring operates directly at the operating system event tracing and Job Object layers inside the sandbox, while host control enforces signed client verification, two-tier privilege separation, and caller-impersonated file access. Fifth, every component builds as a standalone native binary with reversible in-place upgrades and no host runtime dependency. Table 1 lists these architectural choices.

Table 1: Core architectural decisions

| Architectural area | Selected approach | Rationale |
| :--- | :--- | :--- |
| Isolation boundary | Hardware virtualization (Hyper-V architecture) | Runs a complete Windows kernel and memory space per sandbox supporting both user-mode apps and kernel-mode drivers without host kernel drivers |
| Host OS support | Windows 11 x64 Home, Pro, Enterprise, or Education | Depends only on the built-in Virtual Machine Platform feature, removing the full Hyper-V role requirement |
| Guest OS image | Windows 11 x64 Pro, Enterprise, or Education | Seamless application windows require the built-in Remote Desktop service absent in Home editions |
| Virtual storage model | Pure immutable OS base image with provisioned software templates and VHDX differencing disks | Keeps base images permanently reusable across component updates while isolating randomized guest provisioning inside templates |
| Host security boundary | Signed client IPC gate, two-tier UAC session leases, and caller-impersonated file access | Keeps the desktop interface at standard privileges with per-user sandbox isolation while requiring administrator approval for machine-wide actions |
| Window presentation | Dedicated per-sandbox RDP RAIL worker in a native hidden Win32 container over HvSocket | Displays guest apps and elevation prompts as native top-level host windows without mixed-DPI scrollbar drift even when offline |
| Network isolation | HCN virtual switch with host kernel WFP filtering and HvSocket VPN tunneling | Blocks host, private LAN, and cross-sandbox traffic before NAT, or pins full guest traffic to a host VPN virtual adapter without a guest virtual NIC |
| Behavior monitoring | OS-level kernel ETW collection with per-sandbox SQLite WAL storage | Records process hierarchies, cross-process launches, Artifacts, persistence keys, and DNS-resolved connections |
| Shell integration | Signed Windows 11 MSIX sparse package shell extension | Integrates directly into the top-level File Explorer context menu with batched multi-file launches, silent tray startup, and zero console flash |
| Deployment stack | .NET 10 Native AOT and Avalonia Fluent UI | Eliminates runtime prerequisites, bundles offline guest runtimes, supports four UI languages, and provides atomic rollback-safe upgrades |

## 2. Virtualization foundation and system architecture

Modern processors include hardware virtualization extensions that allow a Hypervisor[^hypervisor] to run beneath the operating system. Using hardware Second Level Address Translation (SLAT)[^slat], the Hypervisor divides physical memory into isolated address spaces. Each sandbox runs a complete guest Windows kernel inside its own address space. Even when a program obtains administrator privileges inside the sandbox, hardware memory isolation prevents it from reading host memory or accessing host kernel objects.

Windows 11 exposes three public user-mode interfaces to this virtualization stack. At the lowest level, the Windows Hypervisor Platform (WHP)[^whp] provides virtual processor execution and memory page mapping primitives, requiring callers to implement firmware boot, interrupt controllers, virtual disks, and virtual network devices themselves. At the highest level, the Hyper-V WMI[^wmi] management interface serves traditional Hyper-V Manager deployments, restricts hosts to Pro or higher editions, and stores configuration in opaque system directories.

Between those extremes sit the Host Compute System (HCS)[^hcs] and Host Compute Network (HCN)[^hcn] interfaces, which also power WSL 2[^wsl2] and Windows Sandbox[^wsb]. HCS accepts structured configuration documents describing virtual processors, memory, storage, graphics devices, and communication channels. HCN defines virtual switches, network address translation gateways, and network endpoints through matching structured policies. Building on HCS and HCN lets Sandvisor drive the full virtual machine lifecycle through clean declarative configuration while relying on the virtualization engine maintained by Microsoft.

HCS and HCN require only the optional Virtual Machine Platform[^vmp] feature on the host, which is available on Windows 11 Home as well as Pro editions. Devices that enable Virtual Machine Platform without the full Hyper-V management role lack a local virtualization service certificate by default. During startup initialization, the Sandvisor background service checks for this certificate and provisions it automatically so Windows 11 Home hosts can boot sandboxes reliably.

Privilege boundaries also shape the host process layout. Creating virtual machines, configuring HCN network endpoints, and registering kernel firewall filters require system administrator privileges. On modern Windows 11 builds, even standard accounts belonging to the local Hyper-V Administrators group are denied permission to create HCN endpoints directly. Calling these interfaces from the desktop application would trigger repeated User Account Control (UAC)[^uac] prompts on every launch. Sandvisor separates user interaction from privileged control by running the desktop interface, shell extension, and command-line utility under standard user privileges while delegating virtualization operations to a background system service. Both sides communicate over a local Named Pipe[^namedpipe] protected by a two-gate host trust boundary. On Authenticode[^authenticode]-signed official releases, the service first verifies the connecting executable's digital signature offline, checks that its certificate thumbprint matches the service binary, and restricts connections to allowlisted executables in the same installation directory. Next, the service verifies the caller's Security Identifier (SID)[^sid] and enforces two-tier authorization: standard users view and control only their own sandboxes, while machine-wide actions require an elevated administrator token or a short-lived, memory-only, process-bound UAC administrator session lease. Section 8.2 details the complete host security model.

![Figure 1 Sandvisor layered system architecture](assets/fig1-system-architecture.svg)

Figure 1 shows the complete layered architecture from user-space desktop entry points down to the isolated virtual machine:

1. The File Explorer context menu integrates exclusively through a signed Windows 11 MSIX[^msix] sparse package shell extension placed in the top-level menu. When a user launches one or more selected items, the extension invokes the desktop application directly with batched file arguments and zero console window flash, supporting silent system-tray execution with native Windows 11 progress toast notifications whenever the main window is unfocused or hidden. A companion command-line interface shares the same Named Pipe protocol for scripted workflows.
2. The desktop management application runs under standard user privileges so Windows User Interface Privilege Isolation (UIPI)[^uipi] never blocks drag-and-drop from File Explorer. It never reads or writes host state files directly, and houses the quick launch drop zone, sandbox management tabs, software templates, base image management, the activity log, and the Behavior Inspector workbench.
3. The privileged background system service enforces the two-gate Named Pipe trust boundary and caller-impersonated host file access. It coordinates six core subsystems: behavior telemetry ingestion and per-sandbox SQLite WAL storage, versioned state migration and guest runtime updates, sandbox lifecycle and background standby scheduling, VHDX differencing chains and offline disk verification, HCN/WFP network isolation and host VPN adapter tunneling, and the HvSocket bridge carrying display, control, tunnel, and telemetry traffic.
4. The Windows virtualization platform layer consists exclusively of built-in host services with zero custom kernel drivers. The background service orchestrates virtual machines through HCS, manages differencing disks through the Windows Virtual Disk Service, configures virtual switches and kernel packet filters through HCN and WFP, and establishes cross-boundary transport over the Hypervisor and VMBus[^vmbus].
5. The isolated virtual machine runs a complete Windows 11 Pro environment beneath the hardware virtualization boundary, with its own kernel, registry, and virtual disk view supporting both user-mode software and kernel-mode drivers. Inside the virtual machine run sandboxed applications tracked by Job Objects, virtual storage and shared folders, the Remote Desktop service configured for seamless window and UAC projection, and the randomized per-template guest agent service that bridges cross-boundary channels and collects operating system events.
6. The seamless application window layer executes in a separate per-sandbox worker process in host user space, isolated from the main desktop management application. It connects to an identity-verified local loopback endpoint exposed by the background service and hosts the Remote Desktop client inside a native hidden Win32 window container. That worker renders guest applications and elevation dialogs as native top-level windows on the Windows 11 desktop and draws a color-coded security border around each isolated window.

## 3. Storage hierarchy, differencing chains, and immutability

A complete Windows 11 installation consumes many gigabytes of disk space. Copying an entire system disk for every sandbox would exhaust storage quickly and delay startup by several minutes. Sandvisor uses the native Windows VHDX[^vhdx] virtual hard disk format arranged into a multi-layer differencing chain based on Copy-on-Write[^cow].

A differencing chain works like stacked transparent sheets over a locked master drawing. The bottom base image is locked read-only so no running sandbox can alter its disk blocks. When Sandvisor creates a new sandbox, the Virtual Disk Service creates a thin differencing file with a minimal initial footprint and links its header to the parent disk. While the sandbox runs, every new file, registry modification, and temporary cache is written strictly to that top differencing disk. When the virtual machine reads data, the storage stack checks the top layer first and walks down the parent chain until it finds the requested block, falling back to the base image for untouched operating system files.

Unlike Windows Sandbox, which depends on dynamic host image projection restricted to Pro editions, Sandvisor separates pure operating system imaging from guest runtime provisioning across two immutable parent tiers. During base image import, the user selects an official Windows 11 Pro, Enterprise, or Education ISO image in the onboarding wizard. The background service creates a dynamically expanding VHDX disk, applies the Windows image directly with Deployment Image Servicing and Management (DISM)[^dism], writes the UEFI[^uefi] boot configuration, compacts unused space, and locks the Tier 0 base image permanently read-only. This Tier 0 disk runs no Windows Out-of-Box Experience (OOBE)[^oobe] specialization and contains no guest agent, no WinFsp[^winfsp] framework, and no VPN tunnel runtimes. Because no Sandvisor-specific binaries or layout assumptions enter the base image, a base image remains permanently compatible across major component updates so users never need to re-import a Windows ISO.

Guest specialization and runtime staging live one tier higher inside Tier 1 software templates. When a user creates a software template from a base image, the background service derives a differencing disk and executes an automated unattended Windows specialization pass that configures display, graphics, interactive UAC elevation, and guest paging floor policies while disabling guest hibernation. During template provisioning, the service generates a cryptographically randomized guest environment layout unique to that template: randomized service and executable names, installation paths, internal display and tracking channels, event tracing session names, guest hostname, and guest credentials. The provisioning workflow stages a guest agent binary whose Portable Executable (PE)[^pe] metadata has been stripped, alongside the official SHA-256[^sha256]-verified WinFsp MSI installer and bundled VPN tunnel runtimes shipped inside the host installer. Provisioning completes entirely offline without downloading dependencies mid-setup. Once specialization finishes, the template shuts down cleanly, compacts free space offline, and auto-finalizes to read-only so multiple sandboxes can share it immediately.

Two independent compatibility versions govern these two parent tiers. Minor guest updates deploy automatically over HvSocket without modifying read-only parent disks. When a future breaking guest-environment upgrade changes template layout requirements, Sandvisor enforces a two-tier compatibility lockout. Only outdated templates and their derived sandboxes transition to a delete-only state with one-click cascade cleanup. Compatible Tier 0 base images stay reusable, and historical SQLite behavior telemetry remains accessible in read-only mode.

![Figure 2 Multi-layer VHDX differencing chain and Copy-on-Write model](assets/fig2-storage-layering.svg)

Figure 2 illustrates the storage hierarchy and Copy-on-Write read and write boundaries:

1. Tier 0 holds the pure, immutable read-only Windows 11 OS base image produced solely from DISM image application and UEFI boot configuration, with zero Windows OOBE specialization, guest agent, WinFsp, or VPN runtimes. Filesystem read-only protection and parent dependency checks prevent any running sandbox or product upgrade from modifying this file in place, keeping base images reusable across major updates without re-importing an ISO.
2. Tier 1 holds provisioned, read-only software templates derived from the base image. Each template runs automated Windows specialization, stages randomized per-template guest components, a stripped-metadata guest agent, SHA-256-verified WinFsp, and bundled VPN tunnel runtimes, and auto-finalizes read-only on completion. Users can later open a template in writable maintenance mode to install browsers, developer toolchains, or specialized tools; after shutdown, the service compacts unused space offline and restores the read-only lock. Templates also anchor the two-tier compatibility boundary so breaking guest upgrades invalidate only outdated templates and derived sandboxes.
3. Tier 2 on the left represents an ephemeral sandbox differencing disk built for one-time tasks. Every download, temporary file, and system change remains isolated inside this top layer. After the application process tree exits and the virtual machine shuts down, the service physically deletes the differencing disk.
4. Tier 2 on the right represents a persistent sandbox differencing disk built for long-lived workspaces. When applications close, the virtual machine shuts down cleanly and preserves the disk alongside its metadata. Creating a snapshot freezes the active differencing disk as a read-only restore point and attaches a new writable active layer above it. Rolling back discards the active layer and creates a fresh writable layer from the selected restore point within seconds.
5. The right panel shows the Copy-on-Write boundary. Reads walk top-down from the active layer through the template layer to the base image, presenting one unified system drive to the virtual machine. Writes stop strictly at the top active layer and never penetrate read-only parent disks. Before mounting or modifying any disk, Sandvisor walks the parent chain to detect missing links or cycles, and allows offline compaction when a persistent sandbox is powered off to reclaim blocks freed by deleted files. Table 2 lists the permissions and lifecycle of each disk layer.

Table 2: VHDX storage layer specifications

| Disk tier | Access mode | Footprint behavior | Lifecycle and protection policy |
| :--- | :--- | :--- | :--- |
| Tier 0 base image | Permanently read-only | Pure Windows 11 OS files (DISM and UEFI boot only) | Contains zero OOBE state, guest agent, WinFsp, or VPN runtimes; stays compatible across major upgrades; deletion blocked while templates depend on it |
| Tier 1 software template | Auto-finalized read-only | Specialized OS layer plus incremental software changes | Stages randomized guest layout, stripped-metadata agent, WinFsp, and VPN runtimes; writable only during maintenance; anchors two-tier compatibility lockout |
| Tier 2 ephemeral disk | Read-write while running | Minimal initial size, grows with session writes | Deleted immediately after shutdown once all tracked processes and windows exit |
| Tier 2 persistent disk | Read-write while running | Minimal initial size, retains workspace data | Preserved across runs; supports offline verification scans and powered-off compaction |
| Persistent snapshot layer | Read-only once frozen | Captures disk state at snapshot time | Supports fast rollback; creating or reverting snapshots automatically invalidates stale memory hibernation states |

## 4. Seamless application windows, UAC projection, and network-independent display

To let isolated software behave like ordinary desktop applications, Sandvisor uses the Remote Desktop Protocol (RDP)[^rdp] Remote Applications Integrated Locally (RAIL)[^rail] extension together with the Graphics Pipeline Extension (RDPEGFX)[^rdpegfx]. Unlike full-desktop remoting, RAIL tracks each top-level application window inside the virtual machine and transmits its position, size, title, icon, and visual surface independently. The host client creates matching native Win32 top-level windows on the Windows 11 desktop, supporting multi-monitor dragging, Alt+Tab window switching, and standard taskbar grouping.

Delivering reliable RAIL windows inside strongly isolated sandboxes while supporting offline environments, administrator elevation prompts, graphics acceleration, and tight memory budgets requires five coordinated mechanisms.

First, encrypted window streaming must work even when a sandbox has no virtual network adapter. Standard RDP clients connect over TCP/IP, which is unavailable in an air-gapped virtual machine. Hyper-V provides Hyper-V Sockets (HvSocket)[^hvsocket] over VMBus, bypassing the TCP/IP stack completely. Connecting the system RDP client directly to HvSocket would bypass standard TLS and credential negotiation. Sandvisor solves this with a dual-loopback bridge. Inside the virtual machine, the Remote Desktop service listens on its local loopback interface, which remains active without any virtual network adapter, and the guest agent forwards byte streams between that loopback service and a dedicated HvSocket endpoint. On the host, the background service opens an ephemeral local loopback listener per running sandbox, verifies the connecting client's process identity, and bridges the stream across HvSocket. The host RAIL worker connects over standard local loopback TCP, preserving full TLS encryption and automated credential authentication even in completely offline sandboxes.

Second, window hosting is isolated per sandbox inside a native hidden Win32 container and paired with visual ownership cues. Desktop Windows editions allow one active Remote Desktop session per user, so Sandvisor maintains one persistent RAIL session per running sandbox and launches additional programs into that same session without replacing existing windows. Each running sandbox is served by its own dedicated host worker process separated from the main desktop management interface, so a stalled display session leaves the management application unaffected. Inside that worker, Sandvisor hosts the Remote Desktop client engine directly inside a native, cloaked Win32 window handle (HWND)[^hwnd] container. This native container keeps multi-monitor coordinate mapping exact across mixed-DPI displays and prevents spurious host scrollbars. The worker queries the Desktop Window Manager (DWM)[^dwm] for each window's true visible frame excluding transparent drop shadows. It then pins a custom color-coded security border immediately above the window in Z-order and prefixes the window title with the sandbox name so users can distinguish isolated windows at a glance.

Third, administrator elevation prompts appear directly on the host desktop without interrupting the session. By default, when an installer requests elevation inside Windows, the operating system switches to a separate secure desktop for the consent dialog, which blanks or disconnects a RAIL session. Sandvisor configures the guest security policy during Tier 1 software template provisioning and verifies it on session startup so elevation prompts render on the interactive desktop inside the sandbox. The prompt then streams across the existing RAIL channel directly onto the host desktop with the matching sandbox security border. Because a standard-privilege guest launcher cannot directly attach a newly elevated process to a non-privileged Job Object, it notifies the privileged guest agent to register the elevated process in a privileged Job Object so the entire elevated tree remains tracked. If a RAIL session disconnects abnormally and does not reconnect after a brief grace period, the guest agent cleans up orphaned elevated processes automatically.

Fourth, hardware graphics acceleration uses GPU Paravirtualization (GPU-PV)[^gpupv]. When enabled, the virtual machine attaches a Virtual Render Device (VRD)[^vrd] that forwards Direct3D rendering calls over VMBus to the host physical GPU. Because Remote Desktop sessions default to CPU software rendering, Tier 1 template provisioning enables Microsoft group policies that prioritize hardware graphics adapters and high-clarity H.264 AVC 444 hardware video encoding for crisp text and smooth motion. On hosts where GPU-PV is disabled or unavailable, graphics rendering falls back cleanly to the built-in Windows Advanced Rasterization Platform (WARP)[^warp] software rasterizer.

Fifth, virtual memory commit capacity is protected under host memory overcommit. To keep physical memory usage low across concurrent sandboxes and background standby instances, Sandvisor enables HCS memory overcommit and cold-page reclamation hints. When physical working sets are reclaimed aggressively, an automatically sized small guest paging file can cause large installers or web browsers to hit virtual commit limits and crash. During software template provisioning, Sandvisor disables guest hibernation and configures a dedicated minimum-to-maximum guest paging file range, giving applications steady commit headroom during memory pressure.

![Figure 3 Network-independent HvSocket tunnel and seamless RAIL pipeline](assets/fig3-rail-hvsocket-pipeline.svg)

Figure 3 traces display rendering, elevation prompts, and user input across the hardware isolation boundary:

1. Sandboxed applications and elevation dialogs render through standard Windows graphics interfaces. When GPU-PV is enabled, rendering executes on the host physical GPU through the Virtual Render Device; otherwise, it falls back cleanly to WARP software rasterization.
2. The guest Remote Desktop service runs in RAIL and RDPEGFX mode, capturing individual top-level windows and elevation dialogs without streaming a desktop wallpaper, and listens on the guest local loopback interface with standard TLS and credential security.
3. The guest agent runs as a native system service inside the virtual machine under randomized per-template service names, paths, and internal channels. Its display bridge relays encrypted streams between the guest loopback interface and HvSocket, while its control channel handles file reception, shared folder mounting, process tracking, elevated process handoff, and behavior event streaming.
4. The host background service connects to the guest agent over VMBus HvSocket and exposes a per-sandbox ephemeral loopback port on the host, authenticating the connecting local process to block unauthorized host processes from attaching.
5. The isolated host RAIL worker process drives the Windows Remote Desktop client engine inside a native hidden Win32 HWND container, decrypts stored credentials via the Windows Data Protection API (DPAPI)[^dpapi] for silent sign-in, binds configured clipboard, audio, and device channels, and launches the target program.
6. Native top-level application windows and UAC elevation dialogs appear directly on the Windows 11 desktop. The border controller aligns each color-coded security frame through DWM, and keyboard and mouse input travels back along the same path to the sandboxed process. Table 3 lists the baseline guest policies provisioned inside each software template.

Table 3: Guest software template policies for display, elevation, and memory stability

| Policy area | Configured behavior | Architectural purpose |
| :--- | :--- | :--- |
| Remote Desktop listener | Enabled on guest loopback | Allows the guest agent to bridge encrypted RDP sessions without a virtual network adapter |
| Dynamic RemoteApp launch | Unlisted application launch allowed | Runs arbitrary executables, installers, and documents without maintaining a static allowlist |
| Initial program inheritance | Direct program startup enabled | Launches the requested application directly without starting a nested guest desktop shell |
| Hardware graphics preference | Hardware adapter enumerated first | Directs RAIL rendering through the GPU-PV Virtual Render Device whenever enabled |
| High-clarity video encoding | AVC 444 and hardware encoding preferred | Improves text sharpness and reduces CPU overhead during interactive window updates |
| Elevation prompt desktop | Interactive desktop UAC prompts | Projects administrator elevation prompts over RAIL with matching security borders while keeping the display active |
| Guest paging floor | Dedicated paging range with guest hibernation disabled | Prevents virtual memory commit exhaustion during host memory overcommit and page reclamation |

## 5. Network isolation layers, VPN tunneling, file transfer, and shared folders

Network policy and host-to-sandbox file exchange define the data exfiltration boundary. Sandvisor provides five per-sandbox network policies in unified order: Offline, Internet Only, VPN Tunnel, Local Network Bridge, and Custom NAT. Together they combine HCN virtual switch filtering, multi-layer host kernel firewall rules, and an adapter-free HvSocket VPN tunnel bridge, paired with per-sandbox isolated file reception and Mount Manager volume integration for shared folders.

### 5.1 HCN virtual networking and multi-layer kernel WFP filtering

A conventional virtual machine behind basic NAT can reach external websites, yet it can also probe ports listening on the host workstation, corporate file servers, home routers, and other machines on the same local area network.

Sandvisor enforces network boundaries using both the Virtual Filtering Platform (VFP)[^vfp] inside the Hyper-V virtual switch and the host kernel Windows Filtering Platform (WFP)[^wfp], installing no custom network driver. When creating a virtual network and endpoint through HCN, the background service applies virtual switch Access Control Lists (ACLs)[^acl] that disable peer-to-peer communication between sandboxes. In parallel, it opens a dynamic host kernel WFP session and registers prioritized filters across transport, forwarding, and pre-NAT inbound packet layers. Inspecting packets before host network address translation identifies the originating sandbox IP address accurately. Rules evaluate in strict priority order: essential DNS and DHCP resolution is permitted first, explicit user allowlist entries evaluate next, and all remaining packets targeting the host, private RFC 1918 local network ranges, link-local ranges, or peer sandbox subnets are dropped in the kernel. Because filters live inside a dynamic WFP session, the Windows kernel removes every temporary rule automatically if the background service stops unexpectedly, leaving no stale network blocks behind.

![Figure 4 Four network isolation topologies using HCN and kernel WFP](assets/fig4-hcn-network-topology.svg)

Figure 4 compares the four adapter-level and HCN network topologies (Section 5.2 covers the fifth mode, VPN Tunnel, which routes traffic over HvSocket without a virtual network card):

1. Offline (Air-Gapped) mode serves malware inspection and confidential offline document review. Sandvisor omits the virtual network adapter from the virtual machine configuration completely, removing any IP network path. Seamless windows, file transfers, and behavior monitoring continue operating over VMBus HvSocket.
2. Internet Only mode is the recommended default for everyday software testing and safe browsing. Sandvisor attaches an isolated HCN NAT subnet backed by VFP and multi-layer kernel WFP filters that block traffic toward the host workstation, private local network ranges, link-local addresses, and peer sandboxes. Sandboxed apps reach public internet services and DNS normally while local assets stay unreachable.
3. Custom NAT with Allowlist serves development and debugging workflows. Starting from the same NAT isolation baseline, users can explicitly allow a host proxy port or specific internal test endpoints while all unapproved private addresses remain blocked.
4. Local Network Bridge (Transparent Bridge) mode connects the virtual network adapter to an external virtual switch bound to a physical network card, giving the virtual machine its own Layer 2 MAC address and local network IP address. Because the sandbox shares the host's physical broadcast domain, the interface displays a clear warning and reserves this mode for trusted local network testing.

Because HCS does not support adding or removing Hyper-V virtual network adapters while a virtual machine is running, switching between adapter-free topologies (Offline and VPN Tunnel) and Hyper-V virtual-NIC topologies (Internet Only, Local Network Bridge, and Custom NAT) takes effect on the next restart. Within compatible topologies, Sandvisor applies changes live with no restart: switching between Internet Only and Custom NAT or editing allowlist rules updates the kernel WFP session immediately, while toggling between Offline and VPN Tunnel or changing the target host VPN adapter takes effect live over HvSocket.

### 5.2 Host VPN virtual adapter tunneling

Many desktop workflows require routing sandboxed software through a VPN client already running on the host, such as WireGuard, Clash or Mihomo TUN clients, Tailscale, OpenVPN, or a corporate VPN agent. Standard virtualization networking cannot satisfy this requirement reliably for two structural reasons.

First, Hyper-V external virtual switches operate at Layer 2 and expect an Ethernet adapter that exchanges frames carrying hardware MAC addresses. Modern VPN clients instead create Layer 3 TUN[^tun] virtual network interfaces. A TUN interface sends and receives raw IP packets directly with no Ethernet framing or MAC address, so Hyper-V refuses to bind an external Layer 2 virtual switch to it.

Second, attaching a standard Hyper-V NAT virtual switch and relying on host IP forwarding breaks under real-world VPN configurations. Split-tunnel VPN clients leave the host's default route pointed at the physical Ethernet or Wi-Fi adapter, causing forwarded sandbox NAT packets to bypass the VPN and exit directly onto the local ISP network. Conversely, VPN clients that enforce strict host kill-switches or custom routing policies frequently drop or misroute traffic forwarded from separate Hyper-V NAT subnets.

Sandvisor solves both constraints by eliminating the Hyper-V virtual network adapter completely and building a dedicated Layer 3 tunnel across HvSocket. A VPN Tunnel sandbox starts with the exact same adapter-free virtual machine topology as Offline mode, leaving zero virtualization-layer network path to the host NAT subnet or physical local network.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    A["1. Guest apps and drivers"] --> B["2. Guest Wintun L3 TUN and local bridge"]
    B --> C["3. Credit-controlled multiplexed HvSocket"]
    C --> D["4. Host VPN bridge (policy, DNS, kill-switch)"]
    D --> E["5. Interface-pinned sockets on host VPN adapter"]
```

Figure 4b traces how sandbox traffic crosses the hardware isolation boundary and exits strictly through the chosen host VPN virtual adapter:

1. All user-mode applications, system services, and kernel-mode drivers inside the sandbox generate ordinary IPv4, IPv6, TCP, UDP, and DNS traffic with no per-application proxy configuration required.
2. Inside the sandbox, the guest agent brings up an isolated Layer 3 virtual network interface using the signed Wintun[^wintun] driver and pairs it with a local user-mode packet-to-stream bridge. That bridge connects strictly to an authenticated loopback listener inside the guest agent that verifies the tunnel process identity, preventing arbitrary guest processes from injecting traffic directly into the transport channel.
3. The guest agent multiplexes all concurrent TCP connections and UDP sessions over a single ordered HvSocket connection using a bidirectional credit-flow-controlled stream protocol. Independent per-stream receive windows provide backpressure so one saturated download cannot starve interactive connections or DNS queries sharing the same HvSocket transport.
4. On the host, the privileged background service enforces three isolation barriers before any packet leaves the workstation. An egress access policy blocks host local addresses, loopback, link-local, multicast, broadcast, host private LAN subnets, and peer sandbox subnets. A virtual DNS forwarder intercepts queries sent to the tunnel's virtual gateway address, forwards them exclusively to the chosen VPN adapter's DNS servers, and restores the virtual gateway source address on replies so guest lookups never leak to the host's physical DNS resolver. An IPv6 leak guard rejects IPv6 outbound connections and suppresses IPv6 resolution whenever the chosen VPN adapter lacks an active IPv6 interface or address.
5. For every permitted connection or datagram, the host bridge pins the outbound socket directly to the selected host VPN adapter's interface index and local IP address at the Windows socket layer. Pinning egress by interface index forces packets through the chosen VPN virtual adapter even in split-tunnel mode when no host default route targets the VPN. Continuous adapter health checks enforce an automatic kill-switch: if the selected VPN disconnects, loses its address, or disappears, the host bridge immediately rejects new requests, closes all active host sockets, and resets every open multiplexed stream with zero fallback to the physical network. If a sandbox starts while its configured VPN adapter is missing or disconnected, Sandvisor launches with traffic blocked and reports a clear warning banner alongside an activity log record.

Because Offline and VPN Tunnel share the same adapter-free virtual machine topology, users can switch the target host VPN adapter live or toggle a running sandbox between Offline and VPN Tunnel without restarting. During Tier 1 software template provisioning, the signed Wintun driver and packet-to-stream tunnel binary are bundled, verified against pinned SHA-256 digests, and staged offline alongside the official WinFsp installer. When an upgraded release ships newer VPN tunnel components, the host service streams and verifies them automatically over HvSocket into the sandbox's active differencing disk while leaving read-only parent disks untouched.

### 5.3 Isolated file transfer, shared folders, and peripheral controls

Moving files or folders into a sandbox requires keeping host exposure minimal and honoring every host filesystem permission. HCS includes a built-in Plan 9[^plan9] file sharing server running directly over HvSocket. It exposes no network file-sharing ports, supports host-enforced read-only locks, and works identically in Offline and VPN Tunnel sandboxes.

Because Windows guests do not ship with a native Plan 9 client driver, the Sandvisor host installer bundles the unmodified official WinFsp MSI installer verified with SHA-256. During Tier 1 software template provisioning, Sandvisor stages WinFsp offline alongside the Plan 9 client inside the guest agent with no mid-setup internet download. Standard WinFsp directory mounts create low-level device reparse junctions that cause the Windows Application Information Service (AppInfo)[^appinfo] to fail path verification when an installer inside a shared folder requests UAC elevation. To eliminate this failure mode, the guest agent registers each Plan 9 volume directly with the Windows Mount Manager[^mountmgr] to obtain a canonical volume symbolic link and binds that canonical volume to the target folder. Installers and executables launched directly from shared folders then pass AppInfo signature verification cleanly and open normal elevation prompts.

Host-side file operations strictly enforce the calling user's filesystem permissions. Whenever a caller supplies a host file path for sandbox launch, ISO image validation, Desktop path resolution, Artifact export, or diagnostic export, the privileged background service executes the file operation under Windows client impersonation[^impersonation] using the caller's verified security token. Running host reads and exports under client impersonation lets NTFS Access Control Lists govern every path, and OneDrive cloud placeholder files work normally under the caller's token. For shared folders, Sandvisor attaches user-configured Plan 9 shares strictly at runtime under the caller's verified primary identity token on a fail-closed basis, keeping them out of the initial virtual machine boot document. Under this runtime identity binding, host filesystem ACLs govern even directory junctions or symbolic links located inside a shared folder.

For individual files dragged into the app or launched from File Explorer, Sandvisor avoids any shared host staging folder that could expose files across sandboxes. Before delivering files or binding folder mounts, the guest agent ensures the sandbox user's profile directory is initialized, then places incoming files and default folder mounts inside the user's own profile locations (Desktop or Downloads) inside the sandbox. The background service streams each file under caller impersonation over the sandbox's own HvSocket control channel into that private user-profile location stored strictly inside the sandbox's differencing disk, assigning unique names to avoid collisions. When an ephemeral sandbox closes, its incoming files are destroyed together with its differencing disk. When a user drops a mixed selection of files and folders, files copy into the configured sandbox user-profile drop location while folders mount read-only over Plan 9, and the sandbox opens File Explorer to display them. Clipboard sync, audio output, microphone access, and device redirection reuse the RDP virtual channels underneath RAIL with independent per-sandbox policies. Table 4 lists these transfer and peripheral controls.

Table 4: File transfer, folder sharing, and peripheral redirection policies

| Capability | Underlying mechanism | Works offline | Default security policy |
| :--- | :--- | :--- | :--- |
| Single-file launch or drag-and-drop | Caller-impersonated host read streamed over HvSocket into guest user Desktop or Downloads | Yes | Strictly isolated inside each sandbox's own disk; enforces host ACLs and keeps host originals untouched |
| Shared folders and persistent mounts | Runtime-attached HCS Plan 9 with verified caller identity, WinFsp, and Mount Manager canonical volumes | Yes | Read-only by default; fail-closed caller identity enforces host ACLs across junctions; compatible with UAC installer verification |
| Clipboard text and file sync | RDP clipboard virtual channel | Yes | Configurable per sandbox: disabled, host-to-sandbox only, or bidirectional |
| Audio output and microphone input | RDP audio virtual channels | Yes | Audio output enabled by default; microphone input disabled by default |
| Printers and peripheral devices | RDP device redirection channel | Yes | Disabled by default; enabled explicitly per sandbox when needed |

## 6. OS-level behavior monitoring and offline artifact verification

When testing an unfamiliar installer or script, containment alone rarely answers every question. Users also need visibility into which child processes started, which files were created or modified, whether startup registry keys were written, and which external domains were contacted. Sandvisor monitors process, file, registry, and network activity directly at the operating system level inside the sandbox, building an end-to-end pipeline from kernel event collection to interactive desktop inspection and offline disk verification.

![Figure 5 OS-level behavior monitoring and offline verification pipeline](assets/fig5-behavior-telemetry-pipeline.svg)

Figure 5 shows the six stages of the behavior monitoring and offline verification pipeline:

1. Kernel-filtered event collection runs inside the sandbox through Event Tracing for Windows (ETW)[^etw] using a randomized per-template tracing session name. The guest agent configures event-identifier filtering directly inside the guest kernel so irrelevant system noise is discarded before entering user-mode buffers. Monitoring subscribes to core operating system activity providers (process, file, registry, network, and DNS resolution) alongside cross-process and activation sources (WMI, Windows services, scheduled tasks, shell verbs, and packaged app activation).
2. Process correlation and scoping execute inside the guest agent. The engine anchors the monitored scope to the sandbox Job Object[^jobobject] and identifies every process instance with its monotonic 64-bit Process Start Key[^processstartkey], eliminating parent-child confusion when Windows reuses numeric process IDs after short-lived processes exit. A short parent retention window keeps children spawned by transient launchers linked to the correct tree. Cross-process launches are correlated through operating system events, while bounded buffers control memory overhead. The agent also extracts native executable icons for visual clarity in the desktop inspector and supports on-demand full-memory process dumps streamed back over HvSocket.
3. Host-side telemetry storage receives event batches over HvSocket and writes them into a dedicated SQLite WAL[^sqlitewal] database per sandbox inside the hardened host data directory. Write-ahead logging allows concurrent ingestion and interactive UI queries without blocking each other. Each database organizes metadata, process icons, processes, Artifacts, file events, registry events (flagging persistence locations), and network events enriched with DNS hostnames. All telemetry queries enforce per-user sandbox ownership isolation so standard users inspect only their own sandboxes, and historical databases remain readable in read-only mode even after a breaking guest-environment upgrade locks outdated templates and sandboxes to delete-only. A configurable rolling storage quota trims the oldest detail records automatically and reclaims space before database growth consumes host storage. Queries pass through compile-time allowlisted column mappings with unknown fields rejected safely, and every filter value uses strictly bound parameters to prevent query injection while supporting wildcard escaping and byte-unit parsing.
4. Offline VHDX disk verification provides an independent check of files genuinely written to disk after shutdown or on user request, complementing live event streams. Mounting a parent template disk and its child differencing disk simultaneously triggers GUID Partition Table (GPT)[^gpt] signature collisions in Windows. To prevent conflicts, the verifier mounts the parent template and the active sandbox disk sequentially in strict read-only mode, automatically excludes the template's randomized internal agent paths, and compares major system and user directories. At every directory segment, it blocks NTFS Reparse Points[^reparsepoint] so malicious symbolic links inside an untrusted disk cannot redirect host file reads outside the mounted volume. The verifier computes SHA-256 digests for created or modified Artifacts and writes user-selected Artifacts into a ZIP archive under Windows client impersonation for safe export.
5. The Behavior Inspector workbench in the desktop application fetches paged data from the background service across six synchronized views: Behavior Graph, Process Tree, Artifacts, File Events, Registry, and Network. The Behavior Graph presents process, file, registry, and network entities on an interactive canvas with automatic collision-avoidance layout, smooth pan and zoom, a coordinate-locked grid, and entity filter chips. The Process Tree draws clear parent-child hierarchy connectors, displays native guest process icons and collapsed descendant counts, and surfaces cross-process provenance badges.
6. Multi-condition filtering and the forensic detail drawer span all six views. Users can open quick single-column filter popups from table headers or combine arbitrary AND and OR conditions in a global filter builder with common presets and removable filter chips. Selecting any graph node, process, Artifact, registry modification, or network connection opens the side detail drawer with full command lines, SHA-256 hashes, persistence markers, and domain details, along with direct controls for live memory dumps and ZIP Artifact export.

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

Table 6 outlines the safety and query rules enforced by the host filtering engine.

Table 6: Parameterized multi-condition query guarantees

| Safeguard | Enforcement mechanism | Security and usability benefit |
| :--- | :--- | :--- |
| Compile-time column allowlist | Each inspector tab accepts only its predefined field set; unknown fields evaluate to an empty result | Prevents column-name injection and fails closed on unexpected queries |
| Parameterized value binding | Every user filter value binds as a typed database parameter, never as concatenated query text | Eliminates SQL injection and reuses compiled database query plans |
| Composite logic and operators | Supports combined AND and OR groups across equality, substring, prefix, and numeric range comparisons | Enables fast triage across process paths, file sizes, domains, and persistence flags |
| Domain-aware parsing | Automatically escapes wildcard characters and parses human-readable file size units and boolean flags | Delivers accurate database-side filtering from natural user input |

Because sandboxed software or guest operating system events can occasionally restart or stall the guest agent inside a running virtual machine, the host background service monitors the guest control channel continuously. If the guest agent restarts, the host detects the new agent instance automatically, reconnects over HvSocket, and resynchronizes active runtime state including Plan 9 shared folder mounts, VPN tunnel configuration, and behavior monitoring preferences. If repeated health probes fail without reconnection, the service marks the agent unresponsive and surfaces an explicit status indicator in the desktop interface and activity log. It then blocks unsafe control operations and exposes a one-click recovery control so the user can restart or cleanly stop the sandbox.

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
    participant C as Shell Extension, Desktop App, or CLI
    participant S as Background System Service
    participant H as HCS, HCN, WFP, Virtual Disk
    participant G as Guest Agent and Remote Desktop
    participant R as Isolated RAIL Window Worker

    U->>C: Right-click or drop target files and folders
    C->>S: Named Pipe request (signed client and two-tier auth)
    S->>H: Claim standby VM or create VHDX disk and WFP filters
    S->>G: Stream file to user profile or mount caller-identity Plan 9 share
    R->>S: Connect to local loopback bridge for RAIL handshake
    S-->>G: Relay encrypted RAIL stream and receive ETW batches over HvSocket
    G-->>R: Display native app windows, UAC prompts, and security borders
    Note over G: Track Job Objects, elevated processes, and user windows
    G->>S: Notify service after all windows and processes exit
    S->>H: Shut down cleanly, run optional offline diff, delete or retain disk
```

Figure 6 traces the complete end-to-end sequence from launch trigger to shutdown and cleanup:

1. The user right-clicks one or more files or folders in File Explorer or drags them onto the Sandvisor desktop window. From File Explorer, the signed Windows 11 MSIX sparse package shell extension invokes the desktop application directly with batched file arguments and zero console window flash. When the main window is unfocused or hidden in the system tray, the launch runs silently and reports live progress and completion through native Windows 11 app notifications.
2. The client sends the target paths, lifecycle choice, and network policy to the background service over a local Named Pipe. On signed releases, the service verifies the client's Authenticode signature, thumbprint, installation path, and executable allowlist, then checks the caller's SID and two-tier authorization scope.
3. For an ephemeral run matching the default template, the service claims a paused background standby instance; otherwise, it prepares a VHDX differencing disk using server-generated paths, applies HCN endpoints and kernel WFP filters, and boots the virtual machine through HCS.
4. Once the guest agent connects over HvSocket and initializes the guest user profile, the service reads single files under Windows client impersonation and streams them into the guest user's Desktop or Downloads folder. For directories, the service attaches Plan 9 shares read-only at runtime under the caller's verified identity token, then sends the launch command and monitoring preference.
5. On the host, a dedicated RAIL worker process connects to the service's ephemeral loopback port, initializes a native hidden Win32 HWND container, and completes encrypted automatic sign-in using DPAPI-protected credentials.
6. The background service relays the encrypted RAIL display stream over HvSocket to the guest Remote Desktop service while receiving operating system behavior event batches into the sandbox's SQLite WAL database.
7. Application windows and UAC elevation dialogs render on the Windows 11 desktop with color-coded security borders.
8. Once the three-signal monitor confirms that all user windows, standard processes, and elevated process trees have exited, the guest agent notifies the background service to begin shutdown.
9. The background service shuts down the virtual machine cleanly, performs optional offline Artifact verification, and either deletes the ephemeral disk or preserves the persistent workspace.

### 7.2 Startup latency optimization, background standby, and hibernation safety

Booting a fresh Windows 11 virtual machine from scratch takes noticeably longer than opening a native desktop app. Although HCS supports saving virtual machine memory to a hibernation state file for rapid resume, the platform enforces a strict constraint: HCS refuses memory hibernation whenever a virtual machine attaches GPU-PV graphics or Plan 9 shared folder devices.

Sandvisor pairs two acceleration mechanisms to stay responsive across both ephemeral and persistent workflows. For ephemeral runs, background standby boots a clean virtual machine from the default compatible template while the workstation is idle, applies any pending guest agent update, enables HCS memory overcommit and page reclamation hints, and pauses the standby instance at zero idle CPU usage with a modest memory footprint. When the user drops or launches a file, Sandvisor resumes that prepared instance immediately, copies the target file over HvSocket, and displays the native window within a couple of seconds; a replacement standby instance then prepares asynchronously in the background. For eligible persistent sandboxes that do not attach GPU-PV or Plan 9 devices, Sandvisor can save memory state on close for rapid resumption on the next launch.

To guarantee that stale saved memory never corrupts an updated system, Sandvisor enforces strict hibernation invalidation. Whenever the application upgrades, a user creates or reverts a disk snapshot, offline compaction runs, a template changes, or a persistent sandbox enables GPU-PV or Plan 9 sharing, the service discards any saved hibernation file automatically. On the next launch, the sandbox performs a clean full startup from its intact persistent differencing disk with zero data loss.

```mermaid
%%{init: {'theme': 'neutral'}}%%
stateDiagram-v2
    [*] --> TemplateReady : 1. Base image and provisioned templates verified
    TemplateReady --> StandbyPaused : 2. Background standby prepared and paused (0% CPU)
    TemplateReady --> FullStartup : 2. Fresh startup for persistent or custom template
    TemplateReady --> Hibernated : Lightweight persistent state saved
    Hibernated --> Running : Rapid resume after compatibility check
    Hibernated --> FullStartup : Safe fallback after upgrade, snapshot, or device change
    StandbyPaused --> Running : 3. Claim standby and launch target in seconds
    FullStartup --> Running : Guest boots and establishes RAIL session
    Running --> ShuttingDown : 4. All windows and tracked process trees exit
    ShuttingDown --> Destroyed : 5. Ephemeral shutdown, optional diff, delete disk
    ShuttingDown --> Persisted : 5. Persistent shutdown and preserve disk
    Persisted --> FullStartup : Remount existing disk on next launch
    Destroyed --> [*]
```

Figure 7 illustrates the complete sandbox lifecycle state machine across five stages:

1. Template Ready indicates that the Tier 0 base image and provisioned Tier 1 software templates have passed compatibility, read-only, and parent-chain validation and are ready to spawn sandboxes.
2. Preparation branches across three paths: background standby maintains a paused zero-CPU instance for rapid ephemeral launches; persistent or custom-template runs enter full startup; and eligible persistent sandboxes resume from a saved hibernation state unless upgrades, snapshots, compaction, or hardware changes invalidate it and trigger a safe full startup fallback.
3. Running represents an active virtual machine paired with its isolated host RAIL worker, supporting multiple concurrent windows, projected UAC prompts, live OS-level behavior monitoring, automatic guest agent reconnection across restarts, and immediate live updates to border colors, monitoring switches, compatible NAT rules, target host VPN adapters, Offline and VPN Tunnel mode toggling, and Plan 9 shares.
4. Shutting Down begins once all three exit signals confirm that no user windows, standard processes, or elevated processes remain active, allowing a brief grace period before cleanly flushing virtual disk buffers and powering off.
5. Terminal handling depends on the sandbox lifecycle: ephemeral sandboxes transition to Destroyed, deleting their differencing disk, temporary network endpoint, and WFP rules while scheduling a fresh background standby instance; persistent sandboxes transition to Persisted, preserving their disk and behavior database for future sessions.

### 7.3 File Explorer context menu integration and cross-system boundaries

Sandvisor integrates into Windows 11 File Explorer exclusively through a signed MSIX sparse package shell extension placed directly inside the top-level File Explorer context menu. For any selected file, multi-file selection, folder, or directory background, the menu exposes three direct actions: run in an ephemeral sandbox, run in a persistent sandbox, or open the desktop selector to pick a template or existing sandbox.

When the user triggers a menu command, the shell extension invokes the desktop application directly with batched multi-file arguments. This direct handoff produces zero console window flash and opens multiple selected items together inside one sandbox. When the main desktop window is unfocused or hidden in the system tray, the application executes the launch silently and reports live staged progress, completion, or alerts through native Windows 11 app notifications. On startup, the desktop application checks per-user sparse-package registration automatically to synchronize with the user's Settings preference, while unsigned local development builds leave registration disabled. During upgrades from earlier releases, the registrar removes legacy per-user registry context menu entries automatically in a single pass.

Windows File Explorer hosts modern shell extensions out-of-process inside the Windows COM surrogate host (`dllhost.exe`), which can keep the shell extension library locked during software maintenance. During upgrades and uninstalls, the standalone installer uses Windows Restart Manager[^restartmanager] to detect and release only surrogate locks (`dllhost.exe`) holding the shell extension library without terminating File Explorer or disrupting open desktop windows.

Portable applications, standalone installers, scripts, archives, documents, and source code folders run or open directly inside a sandbox. Because each sandbox maintains its own isolated registry and system folders, dragging an executable from a large commercial application already installed on the host workstation often fails due to missing host dependencies. When the desktop application detects that a user dropped an executable from the host's installed programs folder, it displays clear guidance explaining this boundary and presents a direct choice between trying to launch it anyway or installing the original setup package inside a software template or persistent sandbox.

## 8. Privilege-separated deployment, host security model, upgrade guarantees, and desktop interface

### 8.1 Privilege-separated components and standalone native deployment

Every Sandvisor component builds with .NET 10 Native AOT[^nativeaot] using source-generated serialization and direct native system bindings, with no C++ hybrid codebase and no preinstalled .NET runtime required on either the host or the guest virtual machine. Separating responsibilities strictly by Windows privilege level minimizes the attack surface exposed to untrusted desktop interactions while eliminating repetitive elevation prompts. Table 7 lists each architectural component and its privilege boundary.

Table 7: Privilege-separated architectural components

| Architectural component | Execution context | Primary responsibilities |
| :--- | :--- | :--- |
| Desktop management application | Host standard user | Renders the Fluent interface in four languages, quick launch drop zone, onboarding wizard, system tray with native notifications, Behavior Inspector, About third-party licenses view, and on-demand UAC lease requests; never reads host state files directly |
| Isolated window worker | Host standard user (one per active sandbox) | Hosts the RDP RAIL client inside a native hidden Win32 HWND container, renders native desktop windows and UAC prompts, and aligns DWM security borders |
| Shell extension and CLI | Host standard user | Signed Windows 11 MSIX sparse package top-level File Explorer menu invoking the desktop app with batched launches, plus standalone CLI sharing the signed Named Pipe protocol |
| Background control service | Host LocalSystem service | Enforces the two-gate IPC trust boundary, caller-impersonated host file I/O, runtime Plan 9 identity binding, hardened data-directory ACLs, HCS, HCN, WFP, VHDX chains, background standby, HvSocket tunneling, VPN bridging, SQLite WAL storage, and offline diffing |
| Guest agent service | Guest LocalSystem service | Runs inside every sandbox under randomized per-template paths and stripped PE metadata for HvSocket bridging, Mount Manager Plan 9 shares, Layer 3 VPN tunnel orchestration, Job Object tracking, ETW collection, resilient resynchronization, and self-updates |
| Standalone installer and updater | Host administrator (on demand) | Hardens DLL search paths, loads SHA-256-verified native libraries from its signed payload into admin-only temporary directories, releases only shell-extension `dllhost.exe` locks via Restart Manager, locks host data ACLs, backs up binaries with rollback safety, and fails closed if standard-user UI de-elevation is unavailable |

### 8.2 Host security model and privilege separation

Operating a LocalSystem background service behind a local Named Pipe establishes a clear host trust boundary. Unverified local programs or other standard user accounts on a shared workstation must not hijack virtualization operations, inspect another user's private files, or alter machine-wide images. Sandvisor protects the host control plane through two sequential Named Pipe verification gates, caller-impersonated filesystem operations, server-side path integrity, and hardened host directories.

Gate 1 enforces signed release client verification. On Authenticode-signed official releases, the background service verifies each connecting client executable's digital signature offline with zero network revocation lookups and caches results per file. It checks that the client's signing certificate thumbprint matches the service's own certificate and restricts connections strictly to an explicit allowlist of Sandvisor executables residing inside the same installation directory. Unsigned local development and test builds detect the unsigned service binary automatically and bypass Gate 1 without configuration flags.

Gate 2 enforces two-tier authorization and on-demand UAC session leases. After Gate 1 succeeds, the service evaluates the caller's verified Windows Security Identifier and divides operations into two tiers. Standard users see and manage only their own sandboxes, with strict per-user ownership isolation across status responses, activity logs, and SQLite behavior telemetry queries. Because everyday sandbox launches stay inside the standard-user tier, the desktop management application never requires permanent elevation, and UIPI never blocks File Explorer drag-and-drop. Machine-wide operations (importing or deleting base images, building or maintaining software templates, modifying machine-wide service configuration, exporting diagnostic bundles, and viewing or managing other users' sandboxes) require either an elevated administrator token or a short-lived, memory-only, process-bound UAC administrator session lease.

When a standard-user desktop window triggers a machine-wide action, the service returns an explicit elevation requirement. The desktop application prompts Windows UAC once through a short-lived elevated helper invocation that grants a session lease bound strictly to the desktop window's process identifier and exact process creation time, preventing process-ID reuse attacks. The lease lives only in service memory, expires automatically after an idle window without being extended by background status polling, and revokes immediately when the main window hides to the system tray. Command-line invocations that attempt machine-wide operations without administrator elevation return clear elevation guidance and exit with Windows access-denied exit code 5.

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

Figure 7b traces how every host control request passes through the two-gate trust boundary before touching host storage or virtualization resources:

1. The desktop application, Windows 11 shell extension handoff, or command-line utility opens a local Named Pipe connection to the privileged background service using Windows impersonation support.
2. On Authenticode-signed official releases, Gate 1 verifies the connecting client executable's signature offline with cached results, checks for an exact certificate thumbprint match against the service itself, and confirms the executable belongs to the allowlist inside the same installation directory. Unsigned development and test builds bypass this gate automatically.
3. Gate 2 extracts the caller's kernel-verified Security Identifier and classifies the requested command into either the standard-user sandbox tier or the machine-wide administrator tier.
4. Standard-user requests are scoped strictly to sandboxes owned by the calling SID across status snapshots, activity logs, and behavior telemetry databases, keeping the desktop application unprivileged so File Explorer drag-and-drop stays unblocked.
5. Machine-wide requests require either an elevated administrator process token or an active memory-only UAC session lease verified against both process ID and process creation time. Background status polling never extends the idle timeout, hiding the main window to the system tray revokes the lease immediately, and unprivileged command-line calls fail with exit code 5 and elevation instructions.
6. Authorized requests execute host file reads, ISO validation, and exports under Windows client impersonation, attach user Plan 9 shares strictly at runtime under the caller's verified identity token, and construct all managed disk paths server-side.

Three additional host invariants harden storage and deployment boundaries. First, all managed VHDX, snapshot, and saved-state paths are generated exclusively by the background service from strictly validated resource identifiers, ignoring client-supplied disk paths. Guest credentials are redacted from base image and software template status responses, and virtual disk file sizes are computed server-side by the service. Second, the host data directory storing virtual disks, host state, and behavior databases is locked strictly to LocalSystem and local Administrators through handle-based security enforcement combined with non-reparse recursive subtree hardening. Fresh installations quarantine any untrusted pre-existing data directory before initializing a clean hardened root, whereas in-place upgrades preserve existing data safely and backfill ownership records for legacy sandboxes. The desktop application never reads or writes host state files directly. Third, the standalone installer hardens its native library search paths at startup and extracts its native UI libraries directly from its signed embedded payload into an administrator-only random temporary directory and verifies each library with SHA-256 before loading. After an elevated install or upgrade, it fails closed without opening an elevated UI window whenever standard-user de-elevation is unavailable.

### 8.3 Non-destructive upgrades, two-tier compatibility, and automatic guest agent updates

A desktop virtualization tool intended for long-term use must upgrade cleanly without forcing users to re-import Windows ISOs, lose persistent workspaces, or forfeit historical inspection records. Sandvisor enforces four upgrade guarantees across its entire stack.

First, release versioning flows from a single authoritative source across all components, release manifests, and guest agent expectations. When a user runs the standalone installer for an in-place upgrade, it hardens library search paths, verifies package integrity against cryptographic hashes, and uses Windows Restart Manager to release only shell-extension surrogate locks (`dllhost.exe`) without terminating File Explorer. It then stops the background service and backs up existing host binaries before copying new files. Any installation or service-restart error triggers automatic rollback to the backup snapshot. After an elevated install or upgrade finishes, the installer retrieves the interactive desktop shell's standard user token to launch the desktop application under standard user privileges. If de-elevation is unavailable, the installer fails closed without opening an elevated window so UIPI never blocks File Explorer drag-and-drop.

Second, persisted host configuration and per-sandbox SQLite behavior databases carry explicit schema version numbers inside the hardened host data directory. Configuration writes flush to disk atomically through temporary staging files before replacing the active file, so unexpected power loss cannot leave a partial file. Whenever a newer service opens an older configuration or behavior database, it writes a timestamped backup copy first, performs a non-destructive forward migration, and backfills ownership metadata for legacy sandboxes while retaining existing configurations and historical forensic data.

Third, two-tier storage separates permanent OS image immutability from guest-environment evolution. Tier 0 base images contain only pure Windows 11 OS files from DISM and UEFI boot configuration and remain strictly read-only and reusable across major upgrades without re-importing a Windows ISO. Tier 1 software templates anchor randomized guest provisioning and compatibility checks. When a future breaking guest-environment upgrade changes template layout requirements, only outdated templates and their derived sandboxes enter a delete-only compatibility lockout with one-click cascade cleanup. Compatible base images stay reusable, and historical SQLite behavior databases remain readable in the Behavior Inspector.

Fourth, minor guest agent updates and bundled VPN tunnel runtimes deploy automatically over HvSocket without modifying read-only parent disks. When the host service establishes a control channel with a running virtual machine, it compares the guest agent version against the expected release version. If the guest agent is older, the host streams the new stripped-metadata native binary over HvSocket into a staging file alongside the running agent together with its expected SHA-256 digest. After verifying the hash and normalizing file permissions, the guest agent atomically swaps the executable names and restarts itself cleanly through a detached helper process. Likewise, when a sandbox requires updated bundled VPN tunnel runtimes, the host service streams and verifies those files over HvSocket into the active differencing disk. For ephemeral sandboxes, background standby finishes guest agent updates automatically before pausing, adding zero wait time when the user launches a file. For persistent sandboxes, updated agent binaries and VPN tunnel runtimes write once into the sandbox's active differencing disk and stay current on every subsequent launch. Table 8 lists these upgrade protections.

Table 8: Upgrade safety and compatibility guarantees

| Managed asset | Integrity and version tracking | Protection and recovery mechanism |
| :--- | :--- | :--- |
| Host binaries and shell extension | Single release version, signed payload SHA-256 verification, and hardened DLL search paths | Pre-upgrade backup with automatic rollback; Restart Manager releases only `dllhost.exe` locks without terminating File Explorer; fail-closed standard-user UI launch avoids UIPI blocks |
| Host data directory and configuration state | Explicit schema version, handle-based System and Admin ACLs, and atomic replacement | Fresh installs quarantine untrusted folders; upgrades preserve data with timestamped pre-migration backups and legacy ownership backfill |
| Bundled offline guest installers and runtimes | Bundled with installer and checked against pinned SHA-256 digests | Official WinFsp MSI and VPN tunnel runtimes stage offline during Tier 1 software template provisioning with no mid-setup download |
| Tier 0 base images | Independent base-image format version, read-only lock, and parent dependency checks | Pure Windows 11 OS disk stays permanently immutable and reusable across major upgrades with no ISO re-import |
| Tier 1 software templates and derived sandboxes | Independent template environment version and read-only lock | Breaking guest-environment upgrades mark only outdated templates and child sandboxes delete-only with one-click cascade cleanup while preserving base images |
| Per-sandbox behavior databases | Per-database schema version metadata | Automatic pre-migration backup; historical SQLite telemetry stays readable in read-only mode even when a sandbox is locked outdated |
| Guest agent and VPN tunnel runtimes | Handshake version check and SHA-256 verification | Atomic binary swap and automatic VPN runtime deployment over HvSocket; read-only parent disks remain untouched |
| Hibernation memory files | Bound to product version, snapshot chain, and device topology | Automatically discarded on upgrades, snapshots, compaction, or device changes with clean full-startup fallback |

### 8.4 Windows 11 Fluent interface, localization, diagnostics, and live configuration

The desktop application follows the Windows 11 Fluent Design System[^fluent] with native Mica[^mica] backdrop material, automatic light and dark theme synchronization, and unified Lucide outline icons. Complete localization covers four UI languages (`en-US`, `zh-CN`, `zh-TW`, and `ja-JP`) with BCP-47[^bcp47] language fallback across desktop views, background service messages, the standalone installer, and the Windows 11 shell extension.

The workspace balances everyday drag-and-drop simplicity with deep inspection workflows through a two-tier collapsible layout. The primary left navigation rail collapses smoothly to save horizontal space while keeping Quick Launch at the top, followed by Sandboxes, Templates, Base Images, Behavior Inspector, and Activity Log, with a plain-language standby indicator and Settings anchored at the bottom. Inside the Sandboxes view, a collapsible, user-resizable list rail sits beside a six-tab workspace covering live overview metrics and quick inspector links, general settings, network isolation, shared folders and peripherals, compute allocation, and snapshot management. On a multi-user workstation where other users own sandboxes and the current desktop window does not yet hold administrator access, the Sandboxes list header displays a quiet administrator view button to request an on-demand UAC session lease. If a running sandbox's guest agent stops responding to health probes, the interface surfaces a clear unresponsive-agent status badge alongside a one-click recovery control.

Configuration controls distinguish clearly between live settings and restart-required hardware settings. On any running ephemeral or persistent sandbox, users can change the security border color, toggle behavior monitoring, adjust compatible NAT modes and allowlist rules, switch the target host VPN adapter, toggle between Offline and VPN Tunnel modes, and add or remove Plan 9 shared folders. Every change propagates immediately across the virtual machine, kernel WFP session, VPN bridge, and host window worker. Hardware topology controls cover virtual CPU count, memory limit, GPU-PV toggle, and switching between adapter-free topologies (Offline and VPN Tunnel) and Hyper-V virtual-NIC topologies (Internet Only, Local Network Bridge, and Custom NAT). On persistent sandboxes these controls queue for the next restart, and on running ephemeral sandboxes they lock cleanly to avoid ambiguity.

Diagnostic visibility spans every host process through whole-application rolling diagnostic logging. In standard mode, host components write warnings and errors into size-capped rolling log files with minimal disk overhead. Enabling optional verbose debug mode records detailed trace diagnostics without cluttering the interactive Activity Log. Additional desktop utilities include a step-by-step first-run onboarding wizard, a persistent system tray entry with native Windows tray notifications for silent shell launches, one-click redacted diagnostic archive export under caller impersonation, and an in-app Third-Party Licenses viewer on the About page in Settings.

![Figure 8 Windows 11 Fluent desktop interface and detached native windows](assets/fig8-fluent-ui-layout.svg)

Figure 8 shows the desktop shell structure and its relationship with detached native sandbox windows:

1. The collapsible left navigation rail separates everyday launching from advanced administration. Quick Launch opens by default at the top, followed by Sandboxes, Templates, Base Images, Behavior Inspector, and Activity Log, while the footer pins the background standby indicator and Settings.
2. The upper-left drop zone inside the Quick Launch composer accepts dragged files, installers, archives, and folders alongside file picker, folder picker, and Ctrl+V clipboard paste triggers, routing single files into isolated guest user-profile storage and folders into read-only Plan 9 mounts.
3. The adjacent preference panel presents clear segmented switches for launch destination (new or existing sandbox), post-close handling (auto-clean or keep data), network access (Offline, Internet Only, or custom modes covering VPN Tunnel, Local Network Bridge, and Custom NAT), and software environment template.
4. The lower section lists recent and running sandboxes separated by clean hairlines. Active rows display live window counts, unresponsive-agent recovery badges when needed, support immediate live settings adjustments, jump straight into the Behavior Inspector, and act as direct drag-and-drop targets to launch new files into an existing sandbox.
5. Launching a target opens detached native application windows and UAC elevation dialogs through a dedicated host RAIL worker process backed by a native hidden Win32 HWND container. DWM-aligned security borders mark window ownership clearly, and three-signal lifecycle tracking cleans up or saves the sandbox automatically when all windows and processes exit.

A complete catalog of user-facing capabilities and end-to-end usage scenarios is available in [docs/feature-list.md](feature-list.md).

## 9. Platform constraints and architectural mitigations

Table 9 lists the main Windows virtualization and desktop platform boundaries and how Sandvisor addresses each one at the architectural level.

Table 9: Platform constraints and architectural mitigations

| Platform constraint | Practical impact | Sandvisor architectural mitigation |
| :--- | :--- | :--- |
| HCS does not support memory hibernation when GPU-PV or Plan 9 is attached | Sandboxes with GPU acceleration or live shared folders cannot save hibernation states | Ephemeral runs use paused background standby for rapid launches; eligible persistent sandboxes support saved memory states and fall back cleanly to full startup if hardware topology changes |
| Windows 11 Home guest images omit the Remote Desktop service | Home ISOs cannot power seamless RAIL windows inside a virtual machine | Host OS supports Home and Pro alike; onboarding validates the selected guest ISO and guides users to Pro, Enterprise, or Education editions |
| Modern Windows 11 restricts HCN networking and WFP filtering to system privileges | Standard users and local Hyper-V Administrators cannot create virtual networks directly, while a privileged local service creates a host trust boundary | Isolates privileged operations in a LocalSystem service behind a two-gate Named Pipe (offline Authenticode client check plus two-tier SID ownership and process-bound UAC leases) without permanent UI elevation |
| Privileged host services risk file-access escalation over untrusted user paths and junctions | A LocalSystem service reading caller-supplied paths or mounting shared folders directly can bypass host NTFS ACLs | Executes caller-supplied host reads, ISO validation, and exports under Windows client impersonation, attaches Plan 9 shares strictly at runtime with verified caller identity (fail-closed), and generates managed disk paths server-side |
| Windows 11 Home hosts lack a local virtualization service certificate | Enabling only Virtual Machine Platform causes initial HCS virtual machine startup failures | Background service detects the missing certificate during initialization and provisions it automatically |
| Launching a desktop app from an elevated installer triggers UIPI drag blocks | Standard-privilege File Explorer cannot drag files onto an elevated application window | Installer acquires the desktop shell's standard user token after installation and fails closed without launching an elevated window when de-elevation is unavailable |
| File Explorer locks modern MSIX shell extension libraries inside `dllhost.exe` | Upgrading or uninstalling shell extensions can fail or force disruptive File Explorer restarts | Installer uses Windows Restart Manager to release only `dllhost.exe` surrogate locks holding the shell extension without terminating File Explorer |
| Mixed-DPI multi-monitor hosting can introduce spurious scrollbars in cross-platform UI wrappers | Hosting the ActiveX RDP client inside a cross-platform framework window causes scaling drift across monitors | Each isolated window worker hosts the Remote Desktop client directly inside a native cloaked Win32 HWND container |
| Breaking guest-environment updates traditionally require rebuilding full OS images | Users lose time re-importing multi-gigabyte Windows ISOs when internal guest layouts change | Pure Tier 0 base images contain only DISM OS files and UEFI boot configuration, while Tier 1 templates hold randomized guest provisioning and anchor delete-only compatibility lockouts without invalidating base images or historical telemetry |
| Standard WinFsp directory junctions fail Windows AppInfo elevation path checks | Launching installers directly from shared folders fails UAC signature path resolution | Guest agent registers Plan 9 volumes directly with the Windows Mount Manager to bind canonical volume mount points |
| Hyper-V external switches cannot bind Layer 3 TUN VPN adapters and host NAT forwarding breaks under split-tunnel or kill-switch VPNs | Traditional bridging fails on WireGuard, Clash TUN, Tailscale, and corporate VPN adapters, while NAT forwarding leaks or stalls | Runs VPN Tunnel sandboxes with zero Hyper-V virtual NIC, bridges a guest Layer 3 Wintun adapter over credit-flow-controlled multiplexed HvSocket, and pins host sockets directly to the chosen VPN interface index with kill-switch, DNS forwarding, and IPv6 leak guard |
| Aggressive host memory overcommit can exhaust small guest paging files | Large installers or browsers can crash when physical pages are reclaimed | Software template provisioning disables guest hibernation and establishes a dedicated guest paging floor for steady virtual commit capacity |
| Mounting parent and child VHDX disks together causes GPT signature conflicts and symlink risks | Offline disk scanning can collide on disk identity or follow malicious guest links to host files | Offline verifier mounts parent and active disks sequentially in read-only mode, excludes randomized internal agent paths, and blocks NTFS reparse points at every path segment |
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

[^pe]: PE (Portable Executable) is the standard Windows binary format for executables and libraries; optional version strings and compiler metadata are stripped from the guest agent binary during build.

[^sha256]: SHA-256 is a cryptographic hash algorithm used to generate unique fingerprints for Artifacts and verify binary integrity for bundled installers, product upgrades, embedded installer payloads, guest agent updates, and VPN tunnel runtime deployments.

[^winfsp]: WinFsp (Windows File System Proxy) is a signed open-source user-mode filesystem framework for Windows, bundled and SHA-256 verified with the Sandvisor installer and staged offline during Tier 1 software template provisioning so virtual filesystems mount as standard local volumes without custom host drivers.

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's protocol for transmitting display graphics, keyboard and mouse input, clipboard data, audio, and device redirection across sessions.

[^rail]: RAIL (Remote Applications Integrated Locally) is an RDP extension that projects individual application windows onto the local desktop and taskbar without showing a nested desktop.

[^rdpegfx]: RDPEGFX (Remote Desktop Protocol Graphics Pipeline Extension) is the modern RDP graphics transport supporting per-window composition and hardware H.264/AVC video encoding.

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream socket channel running directly over VMBus, addressed by virtual machine and service identifiers without requiring a virtual network card or TCP/IP, carrying display streams, control messages, file transfers, VPN tunnel traffic, and behavior telemetry.

[^hwnd]: HWND (Window Handle) is the native Win32 kernel-managed identifier for a desktop or offscreen window; hosting the RAIL client directly in a cloaked native HWND avoids mixed-DPI scaling artifacts from cross-platform window wrappers.

[^dwm]: DWM (Desktop Window Manager) is the Windows compositing window manager responsible for assembling application window surfaces, shadows, and exact visible window bounds.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows display driver model capability that lets the host and multiple virtual machines share one physical GPU for rendering and hardware video encoding.

[^vrd]: VRD (Virtual Render Device) is the paravirtualized graphics adapter presented inside a GPU-PV-enabled virtual machine to forward Direct3D work to the host GPU driver.

[^warp]: WARP (Windows Advanced Rasterization Platform) is the built-in CPU-based Direct3D software rasterizer in Windows, providing reliable graphics output when GPU acceleration is disabled or unavailable.

[^dpapi]: DPAPI (Data Protection API) is the built-in Windows local encryption service that binds protected credentials to the local machine or user account; Sandvisor uses local-machine scope combined with hardened host directory ACLs and IPC redaction so the LocalSystem service can protect template credentials for authorized RAIL sessions.

[^vfp]: VFP (Virtual Filtering Platform) is the packet filtering engine built into the Hyper-V virtual switch that enforces firewall policies directly at the virtual network port.

[^wfp]: WFP (Windows Filtering Platform) is the built-in Windows host kernel network filtering framework capable of inspecting and dropping packets across multiple layers before and after address translation.

[^acl]: ACL (Access Control List) is an ordered set of permit and deny rules defining which addresses, ports, or accounts may access a network endpoint, directory, or system resource.

[^tun]: TUN (Network Tunnel) is a Layer 3 virtual network interface that handles raw IP packets directly without Ethernet framing or MAC addresses, used by VPN clients such as WireGuard, Clash/Mihomo, Tailscale, and OpenVPN.

[^wintun]: Wintun is a signed Layer 3 virtual network driver developed by WireGuard LLC and bundled with Sandvisor to provide a fast virtual TUN interface inside VPN Tunnel sandboxes.

[^plan9]: Plan 9 (9P) is a lightweight distributed filesystem protocol built into Windows HCS over HvSocket to expose host folders to virtual machines without opening network sharing ports.

[^appinfo]: AppInfo (Application Information Service) is the Windows system service responsible for UAC elevation handling and verifying executable signature paths.

[^mountmgr]: Windows Mount Manager is the kernel subsystem that assigns persistent volume identities and canonical volume symbolic links so local and virtual volumes behave consistently across Windows services.

[^impersonation]: Windows client impersonation is a built-in operating system mechanism that allows a privileged service thread to temporarily assume the calling user's security token so file opens, reads, and exports obey the caller's exact NTFS Access Control Lists.

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows tracing architecture capable of filtering process, file, registry, and network events directly inside the operating system kernel.

[^jobobject]: A Job Object is a Windows kernel process container that automatically groups a launched process with every descendant it creates, enabling reliable lifecycle tracking.

[^processstartkey]: Process Start Key is a monotonically increasing 64-bit kernel sequence number assigned to each created process in Windows, keeping process instances distinct even after numeric process IDs are reused.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a concurrency mode for SQLite databases that lets background ingestion and interactive desktop queries run simultaneously without blocking.

[^gpt]: GPT (GUID Partition Table) is the modern UEFI disk partitioning standard containing a unique disk identifier that conflicts if a parent disk and its child differencing disk are mounted simultaneously.

[^reparsepoint]: An NTFS Reparse Point is a filesystem attribute used for symbolic links, directory junctions, and mount points that must be blocked during offline inspection of untrusted disks to prevent path traversal onto the host.

[^restartmanager]: Windows Restart Manager is a built-in Windows service that identifies processes holding open locks on files scheduled for update or removal so installers can release targeted surrogate processes (`dllhost.exe`) without terminating File Explorer.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) compiles .NET applications directly into standalone native machine code executables with no runtime JIT compiler or preinstalled .NET runtime dependency.

[^fluent]: Fluent Design System is Microsoft's Windows 11 visual design language emphasizing clear hierarchy, adaptive light and dark themes, and consistent keyboard and mouse feedback.

[^mica]: Mica is a dynamic Windows 11 desktop backdrop material that softly tints application surfaces with the user's desktop wallpaper at low rendering cost.

[^bcp47]: BCP-47 is the IETF standard for language and region tags such as `en-US`, `zh-CN`, `zh-TW`, and `ja-JP`, allowing software to match system preferences and resolve ordered fallbacks predictably.
