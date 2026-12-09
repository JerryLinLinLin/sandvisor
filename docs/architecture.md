**English** | [简体中文](architecture.zh-CN.md)

# Sandvisor technical architecture specification

Version: 1.0
Target platform: Windows 11 (x64 and ARM64)
Core technologies: .NET 10 Native AOT, Avalonia, Windows HCS, Windows HCN, WFP, VHDX, RDP RAIL, Kernel ETW, SQLite WAL

## 1. Overview and design goals

Running an unverified installer, auditing an unfamiliar code repository, or isolating a background commercial client on a daily workstation carries clear risks. Unwanted files can alter system configuration, and untrusted code can read personal credentials or scan local network devices. Traditional desktop isolation tools follow two main paths. File and registry filter drivers intercept system calls inside the host operating system kernel and redirect writes to a private folder. They start fast, yet maintaining signed host kernel drivers is costly, and any host kernel vulnerability still affects the shared operating system. Full desktop virtual machines separate the kernel through hardware virtualization, yet they require managing a nested desktop window, manual file transfers, and separate forensic tools.

Sandvisor combines hardware-virtualized isolation, native Windows application windows, and operating-system-level behavior monitoring in one desktop system. Users right-click an executable, installer, archive, document, or folder in File Explorer, or drag it onto the main desktop window, to run it inside a complete Windows 11 virtual machine that supports both user-mode applications and kernel-mode drivers. Running applications appear directly on the Windows 11 desktop as independent top-level windows, removing the friction of a nested virtual desktop. Inside the sandbox, built-in operating system tracing records process creation, file modifications, registry changes, and network connections for live and post-run inspection.

Each sandbox supports two lifecycle modes. An ephemeral sandbox shuts down automatically after the target application and all of its child processes exit, then deletes the differencing disk created for that session. A persistent sandbox preserves installed software, configuration changes, and working files across restarts, and supports read-only snapshots, fast rollback, saved memory states, and offline disk compaction. A Windows 11 Fluent desktop interface brings together base image setup, reusable software templates, per-sandbox hardware, device, and network profiles, a behavior inspector, and system activity logs.

Five engineering principles guide the architecture. First, Sandvisor installs zero custom kernel drivers on the host operating system. Virtualization, network packet filtering, virtual storage, cross-boundary transport, and behavior monitoring all rely on built-in Windows platform interfaces. Second, virtual machines run from standard read-only base images layered with differencing disks, avoiding undocumented container internals and keeping finalized parent disks strictly immutable across product upgrades. Third, each running sandbox renders its application windows and User Account Control elevation prompts through a dedicated window worker process, isolating display failures from the management interface. Fourth, behavior monitoring operates directly at the operating system event tracing and Job Object layers inside the sandbox. Fifth, every component builds as a standalone native binary with reversible in-place upgrades and no host runtime dependency. Table 1 summarizes these architectural choices.

Table 1: Core architectural decisions

| Architectural area | Selected approach | Rationale |
| :--- | :--- | :--- |
| Isolation boundary | Hardware virtualization (Hyper-V architecture) | Runs a complete Windows kernel and memory space per sandbox supporting both user-mode apps and kernel-mode drivers without host kernel drivers |
| Host OS support | Windows 11 Home, Pro, Enterprise, or Education | Depends only on the built-in Virtual Machine Platform feature, removing the full Hyper-V role requirement |
| Guest OS image | Windows 11 Pro, Enterprise, or Education | Seamless application windows require the built-in Remote Desktop service absent in Home editions |
| Virtual storage model | Immutable read-only base image with layered VHDX differencing disks | Enables reusable software templates, rapid instance creation, clean ephemeral deletion, snapshots, and offline verification |
| Window presentation | Dedicated per-sandbox RDP RAIL worker over HvSocket | Displays guest apps and elevation prompts as native top-level host windows even when completely offline |
| Network isolation | HCN virtual switch with host kernel WFP filtering and HvSocket VPN tunneling | Blocks host, private LAN, and cross-sandbox traffic before NAT, or pins full guest traffic to a host VPN virtual adapter without a guest virtual NIC |
| Behavior monitoring | OS-level kernel ETW collection with per-sandbox SQLite WAL storage | Records process hierarchies, cross-process launches, Artifacts, persistence keys, and DNS-resolved connections |
| Shell integration | Per-user classic cascading menu and Windows 11 top-level sparse package | Supports elevation-free installation alongside native Windows 11 primary context menu integration |
| Deployment stack | .NET 10 Native AOT and Avalonia Fluent UI | Eliminates runtime prerequisites and supports atomic, rollback-safe upgrades with offline bundled guest runtimes |

## 2. Virtualization foundation and system architecture

Modern processors include hardware virtualization extensions that allow a Hypervisor[^hypervisor] to run beneath the operating system. Using hardware Second Level Address Translation (SLAT)[^slat], the Hypervisor divides physical memory into isolated address spaces. Each sandbox runs a complete guest Windows kernel inside its own address space. Even when a program obtains administrator privileges inside the sandbox, hardware memory isolation prevents it from reading host memory or accessing host kernel objects.

Windows 11 exposes three public user-mode interfaces to this virtualization stack. At the lowest level, the Windows Hypervisor Platform (WHP)[^whp] provides virtual processor execution and memory page mapping primitives, requiring callers to implement firmware boot, interrupt controllers, virtual disks, and virtual network devices themselves. At the highest level, the Hyper-V WMI[^wmi] management interface serves traditional Hyper-V Manager deployments, restricts hosts to Pro or higher editions, and stores configuration in opaque system directories.

Between those extremes sit the Host Compute System (HCS)[^hcs] and Host Compute Network (HCN)[^hcn] interfaces, which also power WSL 2[^wsl2] and Windows Sandbox[^wsb]. HCS accepts structured configuration documents describing virtual processors, memory, storage, graphics devices, and communication channels. HCN defines virtual switches, network address translation gateways, and network endpoints through matching structured policies. Building on HCS and HCN lets Sandvisor drive the full virtual machine lifecycle through clean declarative configuration while relying on the virtualization engine maintained by Microsoft.

HCS and HCN require only the optional Virtual Machine Platform[^vmp] feature on the host, which is available on Windows 11 Home as well as Pro editions. Devices that enable Virtual Machine Platform without the full Hyper-V management role lack a local virtualization service certificate by default. During startup initialization, the Sandvisor background service checks for this certificate and provisions it automatically so Windows 11 Home hosts can boot sandboxes reliably.

Privilege boundaries also shape the host process layout. Creating virtual machines, configuring HCN network endpoints, and registering kernel firewall filters require system administrator privileges. On modern Windows 11 builds, even standard accounts belonging to the local Hyper-V Administrators group are denied permission to create HCN endpoints directly. Calling these interfaces from the desktop application would trigger repeated User Account Control (UAC)[^uac] prompts on every launch. Sandvisor separates user interaction from privileged control by running the desktop interface and launcher under standard user privileges while delegating virtualization operations to a background system service. Both sides communicate over a local Named Pipe[^namedpipe], and the service verifies the caller's Security Identifier (SID)[^sid] before accepting any request so only the active authorized desktop user can control sandboxes.

![Figure 1 Sandvisor layered system architecture](assets/fig1-system-architecture.svg)

Figure 1 shows the complete layered architecture from user-space desktop entry points down to the isolated virtual machine:

1. The File Explorer context menu provides both a per-user classic cascading menu and a native Windows 11 top-level shell extension. When a user triggers a launch, a lightweight command-line launcher forwards the target path and sandbox preferences to the background service over the local Named Pipe and exits promptly without blocking File Explorer.
2. The desktop management application runs under standard user privileges so Windows interface isolation never blocks drag-and-drop from File Explorer. It houses the quick launch drop zone, sandbox management tabs, software templates, base image management, the activity log, and the Behavior Inspector workbench.
3. The privileged background system service coordinates six core areas: behavior telemetry ingestion and per-sandbox SQLite WAL storage, versioned state migration and guest runtime updates, sandbox lifecycle and background standby scheduling, VHDX differencing chains and offline disk verification, HCN/WFP network isolation and host VPN adapter tunneling, and the HvSocket bridge carrying display, control, tunnel, and telemetry traffic.
4. The Windows virtualization platform layer consists exclusively of built-in host services with zero custom kernel drivers. The background service orchestrates virtual machines through HCS, manages differencing disks through the Windows Virtual Disk Service, configures virtual switches and kernel packet filters through HCN and WFP, and establishes cross-boundary transport over the Hypervisor and VMBus[^vmbus].
5. The isolated virtual machine runs a complete Windows 11 Pro environment beneath the hardware virtualization boundary, with its own kernel, registry, and virtual disk view supporting both user-mode software and kernel-mode drivers. Inside the virtual machine run the user's sandboxed applications tracked by Job Objects, virtual storage and shared folders, the Remote Desktop service configured for seamless window and UAC projection, and the guest agent service that bridges cross-boundary channels and collects operating system events.
6. The seamless application window layer executes in a separate per-sandbox worker process in host user space, isolated from the main desktop management application. It connects to an identity-verified local loopback endpoint exposed by the background service, renders guest applications and elevation dialogs as native Win32 top-level windows on the Windows 11 desktop, and draws a color-coded security border around each isolated window.

## 3. Storage hierarchy, differencing chains, and immutability

A complete Windows 11 installation consumes many gigabytes of disk space. Copying an entire system disk for every sandbox would exhaust storage quickly and delay startup by several minutes. Sandvisor uses the native Windows VHDX[^vhdx] virtual hard disk format arranged into a multi-layer differencing chain based on Copy-on-Write[^cow].

A differencing chain works like stacked transparent sheets over a locked master drawing. The bottom base image is locked read-only so no running sandbox can alter its disk blocks. When Sandvisor creates a new sandbox, the Virtual Disk Service creates a thin differencing file with a minimal initial footprint and links its header to the parent disk. While the sandbox runs, every new file, registry modification, and temporary cache is written strictly to that top differencing disk. When the virtual machine reads data, the storage stack checks the top layer first and walks down the parent chain until it finds the requested block, falling back to the base image for untouched operating system files.

Unlike Windows Sandbox, which depends on dynamic host image projection restricted to Pro editions, Sandvisor builds standard, self-contained VHDX base images using public storage interfaces. During first-time setup, the user selects an official Windows 11 Pro, Enterprise, or Education ISO image in the onboarding wizard. The background service creates a dynamically expanding VHDX disk and attaches an unattended setup configuration that applies default credentials, skips first-boot prompts, configures seamless window and graphics policies, disables guest hibernation, and establishes a reliable guest paging floor. Because the Sandvisor host installer bundles and verifies the official WinFsp MSI installer and signed VPN tunnel runtime components with SHA-256 digests, base-image provisioning completes offline without downloading dependencies mid-setup. After automated installation finishes, the setup workflow installs the guest agent, the bundled WinFsp user-mode filesystem framework, and the bundled VPN tunnel runtimes, shuts down cleanly, compacts free space, and locks the resulting base image as permanently read-only. Existing read-only base images created with earlier releases require no rebuild because Sandvisor streams and SHA-256 verifies the VPN tunnel runtime components automatically over HvSocket when a sandbox first enables VPN tunneling.

![Figure 2 Multi-layer VHDX differencing chain and Copy-on-Write model](assets/fig2-storage-layering.svg)

Figure 2 illustrates the storage hierarchy and Copy-on-Write read and write boundaries:

1. Tier 0 holds the immutable read-only base image containing a clean Windows 11 Pro installation, the guest agent, and baseline display and memory policies. Once finalized, filesystem read-only protection and parent dependency checks prevent any running sandbox or product upgrade from modifying this file in place, guaranteeing block integrity across every child chain.
2. Tier 1 holds reusable software templates derived from the base image. When a user opens a template for maintenance, Sandvisor attaches the template disk in writable mode so browsers, developer toolchains, or specialized tools can be installed. After shutdown, the service compacts unused space offline and restores the read-only lock. Each template stores only the incremental changes relative to the base image and can be shared simultaneously by many sandboxes.
3. Tier 2 on the left represents an ephemeral sandbox differencing disk built for one-time tasks. Every download, temporary file, and system change remains isolated inside this top layer. After the application process tree exits and the virtual machine shuts down, the service physically deletes the differencing disk.
4. Tier 2 on the right represents a persistent sandbox differencing disk built for long-lived workspaces. When applications close, the virtual machine shuts down cleanly and preserves the disk alongside its metadata. Creating a snapshot freezes the active differencing disk as a read-only restore point and attaches a new writable active layer above it. Rolling back simply discards the active layer and creates a fresh writable layer from the selected restore point within seconds.
5. The right panel shows the Copy-on-Write boundary. Reads walk top-down from the active layer through the template layer to the base image, presenting one unified system drive to the virtual machine. Writes stop strictly at the top active layer and never penetrate read-only parent disks. Before mounting or modifying any disk, Sandvisor walks the parent chain to detect missing links or cycles, and allows offline compaction when a persistent sandbox is powered off to reclaim blocks freed by deleted files. Table 2 summarizes the permissions and lifecycle of each disk layer.

Table 2: VHDX storage layer specifications

| Disk tier | Access mode | Footprint behavior | Lifecycle and protection policy |
| :--- | :--- | :--- | :--- |
| Tier 0 base image | Permanently read-only | Full baseline Windows installation | Provisioned once from official ISO; strictly immutable across upgrades; deletion blocked while children exist |
| Tier 1 software template | Read-only once prepared | Incremental changes above base image | Writable only during maintenance sessions; compacted offline and re-locked on shutdown; shared across sandboxes |
| Tier 2 ephemeral disk | Read-write while running | Minimal initial size, grows with session writes | Deleted immediately after shutdown once all tracked processes and windows exit |
| Tier 2 persistent disk | Read-write while running | Minimal initial size, retains workspace data | Preserved across runs; supports offline verification scans and powered-off compaction |
| Persistent snapshot layer | Read-only once frozen | Captures disk state at snapshot time | Enables fast rollback; creating or reverting snapshots automatically invalidates stale memory hibernation states |

## 4. Seamless application windows, UAC projection, and network-independent display

To let isolated software behave like ordinary desktop applications, Sandvisor uses the Remote Desktop Protocol (RDP)[^rdp] Remote Applications Integrated Locally (RAIL)[^rail] extension together with the Graphics Pipeline Extension (RDPEGFX)[^rdpegfx]. Unlike full-desktop remoting, RAIL tracks each top-level application window inside the virtual machine and transmits its position, size, title, icon, and visual surface independently. The host client creates matching native Win32 top-level windows on the Windows 11 desktop, supporting multi-monitor dragging, Alt+Tab window switching, and standard taskbar grouping.

Delivering reliable RAIL windows inside strongly isolated sandboxes while supporting offline environments, administrator elevation prompts, graphics acceleration, and tight memory budgets requires five coordinated mechanisms.

First, encrypted window streaming must work even when a sandbox has no virtual network adapter. Standard RDP clients connect over TCP/IP, which is unavailable in an air-gapped virtual machine. Hyper-V provides Hyper-V Sockets (HvSocket)[^hvsocket] over VMBus, bypassing the TCP/IP stack completely. Connecting the system RDP client directly to HvSocket would bypass standard TLS and credential negotiation. Sandvisor solves this with a dual-loopback bridge. Inside the virtual machine, the Remote Desktop service listens on its local loopback interface, which remains active without any virtual network adapter, and the guest agent forwards byte streams between that loopback service and a dedicated HvSocket endpoint. On the host, the background service opens an ephemeral local loopback listener per running sandbox, verifies the connecting client's process identity, and bridges the stream across HvSocket. The host RAIL worker connects over standard local loopback TCP, preserving full TLS encryption and automated credential authentication even in completely offline sandboxes.

Second, window hosting is isolated per sandbox and paired with visual ownership cues. Desktop Windows editions allow one active Remote Desktop session per user, so Sandvisor maintains one persistent RAIL session per running sandbox and launches additional programs into that same session without replacing existing windows. Each running sandbox is served by its own hidden host worker process separated from the main desktop management interface. If a display session stalls or resets, the management application stays unaffected. The worker queries the Desktop Window Manager (DWM)[^dwm] for each window's true visible frame excluding transparent drop shadows, pins a custom color-coded security border immediately above the window in Z-order, and prefixes the window title with the sandbox name so users can distinguish isolated windows at a glance.

Third, administrator elevation prompts appear directly on the host desktop without interrupting the session. By default, when an installer requests elevation inside Windows, the operating system switches to a separate secure desktop for the consent dialog, which blanks or disconnects a RAIL session. Sandvisor configures the guest security policy in the base image and verifies it on session startup so elevation prompts render on the interactive desktop inside the sandbox. The prompt then streams across the existing RAIL channel directly onto the host desktop with the matching sandbox security border. Because a standard-privilege guest launcher cannot directly attach a newly elevated process to a non-privileged Job Object, it notifies the privileged guest agent to register the elevated process in a privileged Job Object so the entire elevated tree remains tracked. If a RAIL session disconnects abnormally and does not reconnect after a brief grace period, the guest agent cleans up orphaned elevated processes automatically.

Fourth, hardware graphics acceleration uses GPU Paravirtualization (GPU-PV)[^gpupv]. When enabled, the virtual machine attaches a Virtual Render Device (VRD)[^vrd] that forwards Direct3D rendering calls over VMBus to the host physical GPU. Because Remote Desktop sessions default to CPU software rendering, the base image enables Microsoft group policies that prioritize hardware graphics adapters and high-clarity H.264 AVC 444 hardware video encoding for crisp text and smooth motion. On hosts where GPU-PV is disabled or unavailable, graphics rendering falls back cleanly to the built-in Windows Advanced Rasterization Platform (WARP)[^warp] software rasterizer.

Fifth, virtual memory commit capacity is protected under host memory overcommit. To keep physical memory usage low across concurrent sandboxes and background standby instances, Sandvisor enables HCS memory overcommit and cold-page reclamation hints. When physical working sets are reclaimed aggressively, an automatically sized small guest paging file can cause large installers or web browsers to hit virtual commit limits and crash. During base image provisioning, Sandvisor disables guest hibernation and configures a dedicated minimum-to-maximum guest paging file range, giving applications steady commit headroom during memory pressure.

![Figure 3 Network-independent HvSocket tunnel and seamless RAIL pipeline](assets/fig3-rail-hvsocket-pipeline.svg)

Figure 3 traces display rendering, elevation prompts, and user input across the hardware isolation boundary:

1. Sandboxed applications and elevation dialogs render through standard Windows graphics interfaces. When GPU-PV is enabled, rendering executes on the host physical GPU through the Virtual Render Device; otherwise, it falls back cleanly to WARP software rasterization.
2. The guest Remote Desktop service runs in RAIL and RDPEGFX mode, capturing individual top-level windows and elevation dialogs without streaming a desktop wallpaper, and listens on the guest local loopback interface with standard TLS and credential security.
3. The guest agent runs as a native system service inside the virtual machine. Its display bridge relays encrypted streams between the guest loopback interface and HvSocket, while its control channel handles file reception, shared folder mounting, process tracking, elevated process handoff, and behavior event streaming.
4. The host background service connects to the guest agent over VMBus HvSocket and exposes a per-sandbox ephemeral loopback port on the host, authenticating the connecting local process to block unauthorized host processes from attaching.
5. The isolated host RAIL worker process drives the Windows Remote Desktop client engine inside a hidden host container, decrypts stored credentials via the Windows Data Protection API (DPAPI)[^dpapi] for silent sign-in, binds configured clipboard, audio, and device channels, and launches the target program.
6. Native top-level application windows and UAC elevation dialogs appear directly on the Windows 11 desktop. The border controller aligns each color-coded security frame through DWM, and keyboard and mouse input travels back along the same path to the sandboxed process. Table 3 summarizes the baseline guest policies provisioned in the base image.

Table 3: Guest base image policies for display, elevation, and memory stability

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

Because Offline and VPN Tunnel share the same adapter-free virtual machine topology, users can switch the target host VPN adapter live or toggle a running sandbox between Offline and VPN Tunnel without restarting. For new base images, the signed Wintun driver and packet-to-stream tunnel binary are bundled, SHA-256 verified, and staged offline alongside the official WinFsp installer during base-image setup. For existing read-only base images built earlier, the host service streams and SHA-256 verifies those VPN tunnel components into the sandbox automatically over HvSocket on first activation while leaving the immutable base image untouched.

### 5.3 Isolated file transfer, shared folders, and peripheral controls

Moving files or folders into a sandbox requires keeping host exposure minimal. HCS includes a built-in Plan 9[^plan9] file sharing server running directly over HvSocket. It exposes no network file-sharing ports, supports host-enforced read-only locks, and works identically in Offline and VPN Tunnel sandboxes.

Because Windows guests do not ship with a native Plan 9 client driver, the Sandvisor host installer bundles the unmodified official WinFsp[^winfsp] MSI installer verified with SHA-256 and stages it offline into the base image alongside the Plan 9 client inside the guest agent, requiring no mid-setup internet download. Standard WinFsp directory mounts create low-level device reparse junctions that cause the Windows Application Information Service (AppInfo)[^appinfo] to fail path verification when an installer inside a shared folder requests UAC elevation. To eliminate this failure mode, the guest agent registers each Plan 9 volume directly with the Windows Mount Manager[^mountmgr] to obtain a canonical volume symbolic link and binds that canonical volume to the target folder. Installers and executables launched directly from shared folders then pass AppInfo signature verification cleanly and open normal elevation prompts.

For individual files dragged into the app or launched from File Explorer, Sandvisor avoids any shared host staging folder that could expose files across sandboxes. The background service streams each file over the sandbox's own HvSocket control channel into a private incoming directory stored strictly inside that sandbox's differencing disk, assigning unique names to avoid collisions. When an ephemeral sandbox closes, its incoming files are destroyed together with its differencing disk. When a user drops a mixed selection of files and folders, files copy into the configured sandbox incoming location while folders mount read-only over Plan 9, and the sandbox opens File Explorer to display them. Clipboard sync, audio output, microphone access, and device redirection reuse the RDP virtual channels underneath RAIL with independent per-sandbox policies. Table 4 summarizes these transfer and peripheral controls.

Table 4: File transfer, folder sharing, and peripheral redirection policies

| Capability | Underlying mechanism | Works offline | Default security policy |
| :--- | :--- | :--- | :--- |
| Single-file launch or drag-and-drop | Streamed copy over HvSocket into a per-sandbox incoming folder | Yes | Strictly isolated inside each sandbox's own disk; host original stays untouched |
| Shared folders and persistent mounts | HCS Plan 9 with WinFsp and Windows Mount Manager canonical volumes | Yes | Read-only by default to prevent host tampering; compatible with UAC installer verification |
| Clipboard text and file sync | RDP clipboard virtual channel | Yes | Configurable per sandbox: disabled, host-to-sandbox only, or bidirectional |
| Audio output and microphone input | RDP audio virtual channels | Yes | Audio output enabled by default; microphone input disabled by default |
| Printers and peripheral devices | RDP device redirection channel | Yes | Disabled by default; enabled explicitly per sandbox when needed |

## 6. OS-level behavior monitoring and offline artifact verification

When testing an unfamiliar installer or script, containment alone rarely answers every question. Users also need visibility into which child processes started, which files were created or modified, whether startup registry keys were written, and which external domains were contacted. Sandvisor monitors process, file, registry, and network activity directly at the operating system level inside the sandbox, building an end-to-end pipeline from kernel event collection to interactive desktop inspection and offline disk verification.

![Figure 5 OS-level behavior monitoring and offline verification pipeline](assets/fig5-behavior-telemetry-pipeline.svg)

Figure 5 shows the six stages of the behavior monitoring and offline verification pipeline:

1. Kernel-filtered event collection runs inside the sandbox through Event Tracing for Windows (ETW)[^etw]. The guest agent configures event-identifier filtering directly inside the guest kernel so irrelevant system noise is discarded before entering user-mode buffers. Monitoring subscribes to core operating system activity providers (process, file, registry, network, and DNS resolution) alongside cross-process and activation sources (WMI, Windows services, scheduled tasks, shell verbs, and packaged app activation).
2. Process correlation and scoping execute inside the guest agent. The engine anchors the monitored scope to the sandbox Job Object[^jobobject] and identifies every process instance with its monotonic 64-bit Process Start Key[^processstartkey], eliminating parent-child confusion when Windows reuses numeric process IDs after short-lived processes exit. A short parent retention window ensures children spawned by transient launchers stay linked to the correct tree. Cross-process launches are correlated through operating system events, while bounded buffers control memory overhead. The agent also extracts native executable icons for visual clarity in the desktop inspector and supports on-demand full-memory process dumps streamed back over HvSocket.
3. Host-side telemetry storage receives event batches over HvSocket and writes them into a dedicated SQLite WAL[^sqlitewal] database per sandbox. Write-ahead logging allows concurrent ingestion and interactive UI queries without blocking each other. Each database organizes metadata, process icons, processes, Artifacts, file events, registry events (flagging persistence locations), and network events enriched with DNS hostnames. A configurable rolling storage quota trims the oldest detail records automatically and reclaims space before database growth consumes host storage. Queries pass through compile-time allowlisted column mappings with unknown fields rejected safely, and every filter value uses strictly bound parameters to prevent query injection while supporting wildcard escaping and byte-unit parsing.
4. Offline VHDX disk verification provides an independent check of files genuinely written to disk after shutdown or on user request, complementing live event streams. Mounting a parent template disk and its child differencing disk simultaneously triggers GUID Partition Table (GPT)[^gpt] signature collisions in Windows. To prevent conflicts, the verifier mounts the parent template and the active sandbox disk sequentially in strict read-only mode and compares key system and user directories. At every directory segment, it blocks NTFS Reparse Points[^reparsepoint] so malicious symbolic links inside an untrusted disk cannot redirect host file reads outside the mounted volume. The verifier computes SHA-256[^sha256] digests for created or modified Artifacts and packages user-selected Artifacts into a ZIP archive for safe export.
5. The Behavior Inspector workbench in the desktop application fetches paged data from the background service across six synchronized views: Behavior Graph, Process Tree, Artifacts, File Events, Registry, and Network. The Behavior Graph presents process, file, registry, and network entities on an interactive canvas with automatic collision-avoidance layout, smooth pan and zoom, a coordinate-locked grid, and entity filter chips. The Process Tree draws clear parent-child hierarchy connectors, displays native guest process icons and collapsed descendant counts, and surfaces cross-process provenance badges.
6. Multi-condition filtering and the forensic detail drawer span all six views. Users can open quick single-column filter popups from table headers or combine arbitrary AND and OR conditions in a global filter builder featuring common presets and removable filter chips. Selecting any graph node, process, Artifact, registry modification, or network connection opens the side detail drawer with full command lines, SHA-256 hashes, persistence markers, and domain details, along with direct controls for live memory dumps and ZIP Artifact export.

To maintain visibility when sandboxed software spawns activity outside direct parent-child creation, the guest correlation engine combines event headers, process start keys, and operating system activation providers. Table 5 summarizes these cross-process attribution rules.

Table 5: Cross-process attribution signals

| Provenance badge | Operating system signal sources | Correlation behavior and noise reduction |
| :--- | :--- | :--- |
| Remote Thread | Kernel process and thread start events | Brings a target process into scope when a monitored process creates a remote thread inside it, suppressing normal startup thread initialization noise |
| Parent Process Spoofing | Process creation event header vs declared parent | Compares the actual creating process recorded by the kernel against the declared parent attribute, flagging mismatches initiated inside scope |
| WMI | WMI activity and kernel process events | Links processes launched through the WMI provider host back to the monitored process that issued the request |
| Service | Windows service control and registry events | Correlates service registry modifications and service starts initiated from scope while ignoring long-running pre-existing service host processes |
| Scheduled Task | Task Scheduler, task file, and registry events | Associates tasks created by monitored processes with the child processes subsequently launched by the scheduler |
| Shell Open / Packaged App | Desktop shell and application model events | Tracks documents, archives, and MSIX[^msix] applications activated via shell verbs using target paths and package identities without pulling in unrelated desktop noise |

Table 6 outlines the safety and query rules enforced by the host filtering engine.

Table 6: Parameterized multi-condition query guarantees

| Safeguard | Enforcement mechanism | Security and usability benefit |
| :--- | :--- | :--- |
| Compile-time column allowlist | Each inspector tab accepts only its predefined field set; unknown fields evaluate to an empty result | Prevents column-name injection and fails closed on unexpected queries |
| Parameterized value binding | Every user filter value binds as a typed database parameter, never as concatenated query text | Eliminates SQL injection and reuses compiled database query plans |
| Composite logic and operators | Supports combined AND and OR groups across equality, substring, prefix, and numeric range comparisons | Enables fast triage across process paths, file sizes, domains, and persistence flags |
| Domain-aware parsing | Automatically escapes wildcard characters and parses human-readable file size units and boolean flags | Delivers accurate database-side filtering from natural user input |

## 7. Process lifecycle, startup acceleration, and File Explorer integration

A practical desktop sandbox must launch installers, portable tools, scripts, archives, documents, and modern packaged applications smoothly, detect when every window and background child has finished, and respond within seconds.

### 7.1 File routing, exit detection, and launch sequence

Many Windows applications launch helper processes and exit immediately. Installers unpack temporary executables, documents open through file-association handlers, and MSIX packages activate through the system application model. Watching only the initial launcher process would terminate the sandbox while the real application window is still open.

Sandvisor routes each target according to its file type. Standard executables launch in a suspended state with a normal desktop parent relationship, join the sandbox Job Object and behavior monitoring scope before their first instruction executes, and then resume so no early activity is missed. Batch scripts, PowerShell scripts, and Windows Installer packages invoke their standard system interpreters explicitly, and folders open in an isolated File Explorer instance. Archives, documents, and MSIX packages launch through standard Windows shell open verbs, retrying with elevation automatically when a target requires administrator privileges, and enter the monitored process tree through shell and application-model correlation.

Exit detection combines three live signals: active process count in the standard-user Job Object, active process count in the privileged Job Object, and visible or minimized top-level application windows (excluding system shell chrome). Short grace periods cover installer handoffs, shell activations, and silent background lingerers after the last user window closes, ensuring installers finish cleanly while stray background helpers never block ephemeral cleanup.

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant U as User and File Explorer
    participant C as Launcher or Desktop App
    participant S as Background System Service
    participant H as HCS, HCN, WFP, Virtual Disk
    participant G as Guest Agent and Remote Desktop
    participant R as Isolated RAIL Window Worker

    U->>C: Right-click or drop target files and folders
    C->>S: Named Pipe request with verified user SID
    S->>H: Claim standby VM or create VHDX disk and WFP filters
    S->>G: Stream file to isolated folder or mount Plan 9 share
    R->>S: Connect to local loopback bridge for RAIL handshake
    S-->>G: Relay encrypted RAIL stream and receive ETW batches over HvSocket
    G-->>R: Display native app windows, UAC prompts, and security borders
    Note over G: Track Job Objects, elevated processes, and user windows
    G->>S: Notify service after all windows and processes exit
    S->>H: Shut down cleanly, run optional offline diff, delete or retain disk
```

Figure 6 traces the complete end-to-end sequence from launch trigger to shutdown and cleanup:

1. The user right-clicks a file or folder in File Explorer or drags it onto the Sandvisor desktop window, invoking the shell extension, lightweight launcher, or desktop application.
2. The client sends the target path, lifecycle choice, and network policy to the background service over a local Named Pipe after SID verification.
3. For an ephemeral run matching the default template, the service claims a paused background standby instance; otherwise, it prepares a VHDX differencing disk, applies HCN endpoints and kernel WFP filters, and boots the virtual machine through HCS.
4. Once the guest agent connects over HvSocket, the service streams single files into the sandbox's private incoming folder or mounts shared folders read-only through Plan 9 and the Windows Mount Manager, then sends the launch command and monitoring preference.
5. On the host, a dedicated RAIL worker process connects to the service's ephemeral loopback port and completes encrypted automatic sign-in using DPAPI-protected credentials.
6. The background service relays the encrypted RAIL display stream over HvSocket to the guest Remote Desktop service while receiving operating system behavior event batches into the sandbox's SQLite WAL database.
7. Application windows and UAC elevation dialogs render on the Windows 11 desktop with color-coded security borders. Once the three-signal monitor confirms that all windows and process trees have exited, the service shuts down the virtual machine cleanly, performs optional offline Artifact verification, and either deletes the ephemeral disk or preserves the persistent workspace.

### 7.2 Startup latency optimization, background standby, and hibernation safety

Booting a fresh Windows 11 virtual machine from scratch takes noticeably longer than opening a native desktop app. Although HCS supports saving virtual machine memory to a hibernation state file for rapid resume, the platform enforces a strict constraint: HCS refuses memory hibernation whenever a virtual machine attaches GPU-PV graphics or Plan 9 shared folder devices.

Sandvisor pairs two acceleration mechanisms to stay responsive across both ephemeral and persistent workflows. For ephemeral runs, background standby boots a clean virtual machine from the default template while the workstation is idle, applies any pending guest agent update, enables HCS memory overcommit and page reclamation hints, and pauses the standby instance at zero idle CPU usage with a modest memory footprint. When the user drops or launches a file, Sandvisor resumes that prepared instance immediately, copies the target file over HvSocket, and displays the native window within a couple of seconds; a replacement standby instance then prepares asynchronously in the background. For eligible persistent sandboxes that do not attach GPU-PV or Plan 9 devices, Sandvisor can save memory state on close for rapid resumption on the next launch.

To guarantee that stale saved memory never corrupts an updated system, Sandvisor enforces strict hibernation invalidation. Whenever the application upgrades, a user creates or reverts a disk snapshot, offline compaction runs, a template changes, or a persistent sandbox enables GPU-PV or Plan 9 sharing, the service discards any saved hibernation file automatically. On the next launch, the sandbox performs a clean full startup from its intact persistent differencing disk with zero data loss.

```mermaid
%%{init: {'theme': 'neutral'}}%%
stateDiagram-v2
    [*] --> TemplateReady : 1. Base image and read-only templates verified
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

1. Template Ready indicates that the base image and read-only software templates have passed integrity and parent-chain validation and are ready to spawn sandboxes.
2. Preparation branches across three paths: background standby maintains a paused zero-CPU instance for rapid ephemeral launches; persistent or custom-template runs enter full startup; and eligible persistent sandboxes resume from a saved hibernation state unless upgrades, snapshots, compaction, or hardware changes invalidate it and trigger a safe full startup fallback.
3. Running represents an active virtual machine paired with its isolated host RAIL worker, supporting multiple concurrent windows, projected UAC prompts, live OS-level behavior monitoring, and immediate live updates to border colors, monitoring switches, compatible NAT rules, target host VPN adapters, Offline and VPN Tunnel mode toggling, and Plan 9 shares.
4. Shutting Down begins once all three exit signals confirm that no user windows, standard processes, or elevated processes remain active, allowing a brief grace period before cleanly flushing virtual disk buffers and powering off.
5. Terminal handling depends on the sandbox lifecycle: ephemeral sandboxes transition to Destroyed, deleting their differencing disk, temporary network endpoint, and WFP rules while scheduling a fresh background standby instance; persistent sandboxes transition to Persisted, preserving their disk and behavior database for future sessions.

### 7.3 File Explorer context menu integration and cross-system boundaries

Sandvisor integrates into Windows File Explorer through two complementary mechanisms that share the same lightweight launcher and Named Pipe protocol. A classic per-user cascading menu registers strictly inside the current user's profile, requiring no administrator prompt or code-signing certificate while appearing under Show More Options in Windows 11. Alongside it, a native Windows 11 shell extension registered through an MSIX sparse package places Sandvisor directly inside the primary top-level File Explorer context menu. Both menus expose three direct actions for any file, folder, or directory background: run in an ephemeral sandbox, run in a persistent sandbox, or open the desktop selector to pick a template or existing sandbox.

Portable applications, standalone installers, scripts, archives, documents, and source code folders run or open directly inside a sandbox. Because each sandbox maintains its own isolated registry and system folders, dragging an executable from a large commercial application already installed on the host workstation often fails due to missing host dependencies. When the desktop application detects that a user dropped an executable from the host's installed programs folder, it displays clear guidance explaining this boundary and offers a direct choice between trying to launch it anyway or installing the original setup package inside a software template or persistent sandbox.

## 8. Privilege-separated deployment, upgrade guarantees, and desktop interface

### 8.1 Privilege-separated components and standalone native deployment

Every Sandvisor component builds with .NET 10 Native AOT[^nativeaot] using source-generated serialization and direct native system bindings, with no C++ hybrid codebase and no preinstalled .NET runtime required on either the host or the guest virtual machine. Separating responsibilities strictly by Windows privilege level minimizes the attack surface exposed to untrusted desktop interactions while eliminating repetitive elevation prompts. Table 7 outlines each architectural component and its privilege boundary.

Table 7: Privilege-separated architectural components

| Architectural component | Execution context | Primary responsibilities |
| :--- | :--- | :--- |
| Desktop management application | Host standard user | Renders the Fluent interface, quick launch drop zone, onboarding wizard, system tray, Behavior Inspector, and Settings -> About Third-Party Licenses viewer |
| Isolated window worker | Host standard user (one per active sandbox) | Hosts the RDP RAIL client session, renders native desktop windows and UAC prompts, and aligns DWM security borders |
| Launcher and shell extension | Host standard user | Provides classic and Windows 11 top-level File Explorer menus and forwards launch requests over Named Pipe |
| Background control service | Host LocalSystem service | Orchestrates HCS, HCN, WFP, VHDX chains, background standby, HvSocket tunneling, host VPN adapter bridging, SQLite WAL storage, and offline diffing |
| Guest agent service | Guest LocalSystem service | Runs inside every sandbox for HvSocket bridging, Mount Manager Plan 9 shares, Layer 3 VPN tunnel orchestration, Job Object tracking, ETW collection, and self-updates |
| Standalone installer and updater | Host administrator (on demand) | Verifies package integrity, bundles SHA-256 verified WinFsp and VPN tunnel runtimes, backs up and replaces binaries with rollback safety, registers services, and starts the UI under standard privileges |

### 8.2 Non-destructive upgrades, immutable base images, and automatic guest agent updates

A desktop virtualization tool intended for long-term use must upgrade cleanly without forcing users to rebuild base images, reconfigure templates, or lose persistent workspaces and historical inspection records. Sandvisor enforces four upgrade guarantees across its entire stack.

First, release versioning flows from a single authoritative source across all components, release manifests, and guest agent expectations. When a user runs the standalone installer for an in-place upgrade, the installer validates package integrity against cryptographic hashes, stops the background service, and backs up existing host binaries before copying new files. Any installation or service-restart error triggers automatic rollback to the backup snapshot. After an elevated install or upgrade finishes, the installer retrieves the interactive desktop shell's standard user token to launch the desktop application under standard user privileges. Launching without elevation ensures Windows User Interface Privilege Isolation (UIPI)[^uipi] never blocks standard-privilege File Explorer from dragging and dropping files onto the Sandvisor window.

Second, persisted host configuration and per-sandbox SQLite behavior databases carry explicit schema version numbers. Configuration writes flush to disk atomically through temporary staging files before replacing the active file, protecting against power loss. Whenever a newer service opens an older configuration or behavior database, it writes a timestamped backup copy first and performs a non-destructive forward migration, preserving existing sandboxes, templates, and historical forensic data.

Third, finalized base images and software templates remain strictly read-only and untouched across every upgrade. Users never need to re-import a Windows ISO or reinstall template software after updating Sandvisor.

Fourth, the guest agent and optional guest VPN tunnel runtimes deploy and update automatically over HvSocket without modifying read-only base images. When the host service establishes a control channel with a running virtual machine, it compares the guest agent version against the expected release version. If the guest agent is older, the host streams the new native binary over HvSocket into a staging file alongside the running agent along with its expected SHA-256 digest. After verifying the hash and normalizing file permissions, the guest agent atomically swaps the executable names and restarts itself cleanly through a detached helper process. Likewise, when a sandbox running on an existing base image activates VPN Tunnel mode for the first time, the host service streams and SHA-256 verifies the bundled VPN tunnel runtime files over HvSocket into the sandbox's active differencing disk. For ephemeral sandboxes, background standby finishes guest agent updates quietly before pausing, adding zero wait time when the user launches a file. For persistent sandboxes, updated agent binaries and VPN tunnel runtimes write once into the sandbox's active differencing disk and stay current on every subsequent launch. Table 8 summarizes these upgrade protections.

Table 8: Upgrade safety and compatibility guarantees

| Managed asset | Integrity and version tracking | Protection and recovery mechanism |
| :--- | :--- | :--- |
| Host application and service binaries | Single release version and SHA-256 manifest | Pre-upgrade binary backup with automatic rollback; post-install UI launch under standard user privileges to avoid UIPI drag blocks |
| Bundled offline guest installers and runtimes | Bundled with installer and checked against pinned SHA-256 digests | Official WinFsp MSI and VPN tunnel runtimes stage offline during base-image creation with no mid-setup download |
| Host configuration state | Explicit schema version and atomic file replacement | Automatic timestamped pre-migration backup followed by non-destructive forward upgrade |
| Per-sandbox behavior databases | Per-database schema version metadata | Automatic pre-migration backup preserving historical process, Artifact, and network records |
| Base images and software templates | Read-only filesystem lock and parent dependency checks | Strictly immutable across upgrades; no ISO re-import required |
| Guest agent and VPN tunnel runtimes | Handshake version check and SHA-256 verification | Atomic binary swap and automatic VPN runtime deployment over HvSocket; read-only base images remain untouched |
| Hibernation memory files | Bound to product version, snapshot chain, and device topology | Automatically discarded on upgrades, snapshots, compaction, or device changes with clean full-startup fallback |

### 8.3 Windows 11 Fluent interface and live configuration

The desktop application follows the Windows 11 Fluent Design System[^fluent] with native Mica[^mica] backdrop material, automatic light and dark theme synchronization, unified Lucide outline icons, and complete English and Simplified Chinese localization across both desktop views and background service messages.

The workspace balances everyday drag-and-drop simplicity with deep inspection workflows through a two-tier collapsible layout. The primary left navigation rail collapses smoothly to save horizontal space while keeping Quick Launch at the top, followed by Sandboxes, Templates, Base Images, Behavior Inspector, and Activity Log, with a plain-language standby indicator and Settings anchored at the bottom. Inside the Sandboxes view, a collapsible, user-resizable list rail sits beside a six-tab workspace covering live overview metrics and quick inspector links, general settings, network isolation, shared folders and peripherals, compute allocation, and snapshot management.

Configuration controls distinguish clearly between live settings and restart-required hardware settings. On any running sandbox, ephemeral or persistent, users can change the security border color, toggle behavior monitoring, adjust compatible NAT modes and allowlist rules, switch the target host VPN adapter, toggle live between Offline and VPN Tunnel modes, and add or remove Plan 9 shared folders with immediate effect across the virtual machine, kernel WFP session, VPN bridge, and host window worker. Hardware topology controls such as virtual CPU count, memory limit, GPU-PV toggle, and switching between adapter-free topologies (Offline and VPN Tunnel) and Hyper-V virtual-NIC topologies (Internet Only, Local Network Bridge, and Custom NAT) queue for the next restart on persistent sandboxes and lock cleanly on running ephemeral sandboxes to avoid ambiguity. Additional desktop utilities include a step-by-step first-run onboarding wizard, a persistent system tray entry for quick access, one-click redacted diagnostic archive export from the activity log, and an in-app Third-Party Licenses viewer under Settings -> About.

![Figure 8 Windows 11 Fluent desktop interface and detached native windows](assets/fig8-fluent-ui-layout.svg)

Figure 8 shows the desktop shell structure and its relationship with detached native sandbox windows:

1. The collapsible left navigation rail separates everyday launching from advanced administration. Quick Launch opens by default at the top, followed by Sandboxes, Templates, Base Images, Behavior Inspector, and Activity Log, while the footer pins the background standby indicator and Settings.
2. The upper-left drop zone inside the Quick Launch composer accepts dragged files, installers, archives, and folders alongside file picker, folder picker, and Ctrl+V clipboard paste triggers, routing single files into isolated sandbox storage and folders into read-only Plan 9 mounts.
3. The adjacent preference panel presents clear segmented switches for launch destination (new or existing sandbox), post-close handling (auto-clean or keep data), network access (Offline, Internet Only, or custom modes covering VPN Tunnel, Local Network Bridge, and Custom NAT), and software environment template.
4. The lower section lists recent and running sandboxes separated by clean hairlines. Active rows display live window counts, support immediate live settings adjustments, jump straight into the Behavior Inspector, and act as direct drag-and-drop targets to launch new files into an existing sandbox.
5. Launching a target opens detached native application windows and UAC elevation dialogs through a dedicated host RAIL worker process. DWM-aligned security borders mark window ownership clearly, and three-signal lifecycle tracking cleans up or saves the sandbox automatically when all windows and processes exit.

A complete catalog of user-facing capabilities and end-to-end usage scenarios is available in [docs/feature-list.md](feature-list.md).

## 9. Platform constraints and architectural mitigations

Table 9 summarizes the key Windows virtualization and desktop platform boundaries and how Sandvisor addresses each one at the architectural level.

Table 9: Platform constraints and architectural mitigations

| Platform constraint | Practical impact | Sandvisor architectural mitigation |
| :--- | :--- | :--- |
| HCS does not support memory hibernation when GPU-PV or Plan 9 is attached | Sandboxes with GPU acceleration or live shared folders cannot save hibernation states | Ephemeral runs use paused background standby for rapid launches; eligible persistent sandboxes support saved memory states and fall back cleanly to full startup if hardware topology changes |
| Windows 11 Home guest images omit the Remote Desktop service | Home ISOs cannot power seamless RAIL windows inside a virtual machine | Host OS supports Home and Pro alike; onboarding validates the selected guest ISO and guides users to Pro, Enterprise, or Education editions |
| Modern Windows 11 restricts HCN networking and WFP filtering to system privileges | Standard users and local Hyper-V Administrators cannot create virtual networks directly | Isolates privileged operations in a LocalSystem background service accessed over a SID-verified Named Pipe without repeated UAC prompts |
| Windows 11 Home hosts lack a local virtualization service certificate | Enabling only Virtual Machine Platform causes initial HCS virtual machine startup failures | Background service detects the missing certificate during initialization and provisions it automatically |
| Launching a desktop app from an elevated installer triggers UIPI drag blocks | Standard-privilege File Explorer cannot drag files onto an elevated application window | Installer acquires the desktop shell's standard user token after installation and launches the desktop interface under standard privileges |
| Standard WinFsp directory junctions fail Windows AppInfo elevation path checks | Launching installers directly from shared folders fails UAC signature path resolution | Guest agent registers Plan 9 volumes directly with the Windows Mount Manager to bind canonical volume mount points |
| Hyper-V external switches cannot bind Layer 3 TUN VPN adapters and host NAT forwarding breaks under split-tunnel or kill-switch VPNs | Traditional bridging fails on WireGuard, Clash TUN, Tailscale, and corporate VPN adapters, while NAT forwarding leaks or stalls | Runs VPN Tunnel sandboxes with zero Hyper-V virtual NIC, bridges a guest Layer 3 Wintun adapter over credit-flow-controlled multiplexed HvSocket, and pins host sockets directly to the chosen VPN interface index with kill-switch, DNS forwarding, and IPv6 leak guard |
| Aggressive host memory overcommit can exhaust small guest paging files | Large installers or browsers can crash when physical pages are reclaimed | Base image disables guest hibernation and establishes a dedicated guest paging floor for steady virtual commit capacity |
| Mounting parent and child VHDX disks together causes GPT signature conflicts and symlink risks | Offline disk scanning can collide on disk identity or follow malicious guest links to host files | Offline verifier mounts parent and active disks sequentially in read-only mode and blocks NTFS reparse points at every path segment |
| HCS requires UEFI[^uefi] Class 3 guests and does not hot-plug virtual network adapters | Legacy BIOS images are unsupported; switching between adapter-free and virtual-NIC topologies requires restart | Standardizes on Generation 2 UEFI base images; applies compatible NAT edits, target host VPN adapter switches, and Offline / VPN Tunnel toggles live without restarting |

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

[^namedpipe]: A Named Pipe is a built-in Windows inter-process communication channel supporting bidirectional streams and kernel-verified client identity checks.

[^sid]: SID (Security Identifier) is a unique identifier assigned by Windows to every user account, group, and logon session for access control verification.

[^vmbus]: VMBus is the high-speed synthetic communication channel connecting the host and guest partitions in the Hyper-V architecture for virtual storage, networking, graphics, and sockets.

[^vhdx]: VHDX (Hyper-V Virtual Hard Disk v2) is the native Windows virtual disk format supporting resilient metadata logging and parent-child Copy-on-Write differencing chains.

[^cow]: Copy-on-Write is a storage technique where multiple virtual machines share read-only base blocks and write modifications exclusively to their own top differencing layer.

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's protocol for transmitting display graphics, keyboard and mouse input, clipboard data, audio, and device redirection across sessions.

[^rail]: RAIL (Remote Applications Integrated Locally) is an RDP extension that projects individual application windows onto the local desktop and taskbar without showing a nested desktop.

[^rdpegfx]: RDPEGFX (Remote Desktop Protocol Graphics Pipeline Extension) is the modern RDP graphics transport supporting per-window composition and hardware H.264/AVC video encoding.

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream socket channel running directly over VMBus, addressed by virtual machine and service identifiers without requiring a virtual network card or TCP/IP, carrying display streams, control messages, file transfers, VPN tunnel traffic, and behavior telemetry.

[^dwm]: DWM (Desktop Window Manager) is the Windows compositing window manager responsible for assembling application window surfaces, shadows, and exact visible window bounds.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows display driver model capability that lets the host and multiple virtual machines share one physical GPU for rendering and hardware video encoding.

[^vrd]: VRD (Virtual Render Device) is the paravirtualized graphics adapter presented inside a GPU-PV-enabled virtual machine to forward Direct3D work to the host GPU driver.

[^warp]: WARP (Windows Advanced Rasterization Platform) is the built-in CPU-based Direct3D software rasterizer in Windows, providing reliable graphics output when GPU acceleration is disabled or unavailable.

[^dpapi]: DPAPI (Data Protection API) is the built-in Windows local encryption service that binds protected credentials to the current host user account.

[^vfp]: VFP (Virtual Filtering Platform) is the packet filtering engine built into the Hyper-V virtual switch that enforces firewall policies directly at the virtual network port.

[^wfp]: WFP (Windows Filtering Platform) is the built-in Windows host kernel network filtering framework capable of inspecting and dropping packets across multiple layers before and after address translation.

[^acl]: ACL (Access Control List) is an ordered set of permit and deny rules defining which addresses, ports, or accounts may access a network endpoint or system resource.

[^tun]: TUN (Network Tunnel) is a Layer 3 virtual network interface that handles raw IP packets directly without Ethernet framing or MAC addresses, used by VPN clients such as WireGuard, Clash/Mihomo, Tailscale, and OpenVPN.

[^wintun]: Wintun is a signed Layer 3 virtual network driver developed by WireGuard LLC and bundled with Sandvisor to provide a fast virtual TUN interface inside VPN Tunnel sandboxes.

[^plan9]: Plan 9 (9P) is a lightweight distributed filesystem protocol built into Windows HCS over HvSocket to expose host folders to virtual machines without opening network sharing ports.

[^winfsp]: WinFsp (Windows File System Proxy) is a signed open-source user-mode filesystem framework for Windows, bundled and SHA-256 verified with the Sandvisor installer so virtual or remote filesystems mount as standard local volumes without custom host drivers or mid-setup downloads.

[^appinfo]: AppInfo (Application Information Service) is the Windows system service responsible for UAC elevation handling and verifying executable signature paths.

[^mountmgr]: Windows Mount Manager is the kernel subsystem that assigns persistent volume identities and canonical volume symbolic links so local and virtual volumes behave consistently across Windows services.

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows tracing architecture capable of filtering process, file, registry, and network events directly inside the operating system kernel.

[^jobobject]: A Job Object is a Windows kernel process container that automatically groups a launched process with every descendant it creates, enabling reliable lifecycle tracking.

[^processstartkey]: Process Start Key is a monotonically increasing 64-bit kernel sequence number assigned to each created process in Windows, keeping process instances distinct even after numeric process IDs are reused.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a concurrency mode for SQLite databases that lets background ingestion and interactive desktop queries run simultaneously without blocking.

[^gpt]: GPT (GUID Partition Table) is the modern UEFI disk partitioning standard containing a unique disk identifier that conflicts if a parent disk and its child differencing disk are mounted simultaneously.

[^reparsepoint]: An NTFS Reparse Point is a filesystem attribute used for symbolic links, directory junctions, and mount points that must be blocked during offline inspection of untrusted disks to prevent path traversal onto the host.

[^sha256]: SHA-256 is a cryptographic hash algorithm used to generate unique fingerprints for Artifacts and verify binary integrity for bundled installers, product upgrades, guest agent updates, and VPN tunnel runtime deployments.

[^msix]: MSIX is Microsoft's modern Windows application package format supporting declarative shell extensions such as sparse packages for the Windows 11 top-level context menu.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) compiles .NET applications directly into standalone native machine code executables with no runtime JIT compiler or preinstalled .NET runtime dependency.

[^uipi]: UIPI (User Interface Privilege Isolation) is a Windows security boundary that prevents standard-privilege applications such as File Explorer from sending window messages or drag-and-drop input to elevated administrator windows.

[^fluent]: Fluent Design System is Microsoft's Windows 11 visual design language emphasizing clear hierarchy, adaptive light and dark themes, and consistent keyboard and mouse feedback.

[^mica]: Mica is a dynamic Windows 11 desktop backdrop material that softly tints application surfaces with the user's desktop wallpaper at low rendering cost.

[^uefi]: UEFI (Unified Extensible Firmware Interface) is the modern firmware standard required by Generation 2 Hyper-V and HCS virtual machines in place of legacy BIOS boot.
