**English** | [简体中文](README.zh-CN.md)

# Sandvisor technical architecture specification

Target platform: Windows 11 x64 (Home, Pro, Enterprise, and Education)
Core platform primitives: Windows HCS, HCN, static kernel WFP, VHDX, GPU-PV, RDP RAIL, and .NET 10 Native AOT

## 1. Architectural problem and design principles

Running an unverified installer, inspecting an unfamiliar code repository, or isolating a proprietary desktop application exposes a daily Windows workstation to security risks. Untrusted code can read personal documents, extract saved credentials, modify host settings, and probe devices on the local network.

Desktop isolation on Windows has historically followed two opposing models. Filter-driver sandboxes install a custom driver inside the host Windows kernel to intercept filesystem and registry calls and redirect writes into a private store. Programs start quickly because they share the host operating system, yet that shared kernel creates lasting flaws. Signed host drivers can break across Windows updates. Software that installs its own kernel drivers fails inside redirected layers, and a host kernel vulnerability still reaches the workstation.

Traditional desktop virtual machines isolate memory in processor hardware through Second Level Address Translation (SLAT)[^slat] under a Hypervisor[^hypervisor]. Each guest runs a complete Windows kernel and supports kernel-mode drivers natively. Daily desktop work still carries heavy friction. Users operate inside a nested desktop viewport and wait through full operating system cold boots. They must also copy files manually across boundaries and assemble separate tools to inspect runtime behavior.

Sandvisor pairs hardware virtualization with native Windows 11 desktop execution across ephemeral and persistent lifecycles. Each sandbox runs an independent Windows 11 virtual machine. Guest applications appear directly on the host desktop as standard top-level windows framed by color-coded security borders. Ephemeral sandboxes handle disposable tasks and delete their session disks once all tracked windows, process trees, and headless commands exit. Persistent sandboxes retain installed software and workspace state across restarts. They also support read-only snapshots, rapid rollback, encrypted memory hibernation, and offline disk compaction.

Five engineering principles govern the architecture. First, Sandvisor installs no custom kernel drivers on the host. Compute isolation and virtual networking use built-in Windows 11 interfaces: Host Compute System (HCS)[^hcs] and Host Compute Network (HCN)[^hcn]. Storage and packet filtering rely on VHDX[^vhdx] and static kernel Windows Filtering Platform (WFP)[^wfp]. Graphics assignment and cross-boundary transport use GPU Paravirtualization (GPU-PV)[^gpupv] and Hyper-V Socket (HvSocket)[^hvsocket] over VMBus[^vmbus].

Second, virtual storage separates immutable operating system layers from mutable session disks through Copy-on-Write[^cow] differencing chains. Pure Windows 11 base images stay independent of software templates and per-sandbox working disks. Parent disks lock read-only right after creation. One imported Windows image therefore stays valid across major Sandvisor upgrades, and concurrent virtual machines share parent blocks without write contention.

Third, host processes split by privilege level and memory lifetime. User-facing components run under standard user privileges, so everyday launches trigger no User Account Control (UAC)[^uac] prompts. Standard integrity also preserves File Explorer drag-and-drop under User Interface Privilege Isolation (UIPI)[^uipi]. A pure Win32 tray host stays resident with minimal memory overhead, while the desktop management process exits completely on close. Each active sandbox runs its seamless windows in an isolated worker process, and one privileged background service is the sole host control plane.

Fourth, zero-trust defense in depth applies on both sides of the hardware virtualization boundary. On the host, signed Named Pipe[^namedpipe] checks, kernel-verified Security Identifiers (SIDs)[^sid], and process-bound elevation leases isolate local users and guard the background service. Once user software starts inside a sandbox, Sandvisor treats the guest operating system as untrusted. Per-boot mutual cryptographic authentication, host-side network and storage cross-checks, pure user-mode offline forensics, and resource limits defend the host against tampering and exhaustion.

Fifth, every component compiles to standalone native machine code with verified lifecycle upgrades. Managed host, service, command-line, and guest binaries compile with .NET 10 Native AOT[^nativeaot] and require no preinstalled runtime. Opt-in deep API tracing ships as zero-CRT[^crt] C17 and MASM[^masm] native DLLs. Official releases enforce Authenticode[^authenticode] signatures and two-phase offline-first automatic updates. The installer stages files before mutating the host, and persisted schemas migrate without data loss across upgrades and downgrades.

## 2. Architecture chapters

| Chapter | Engineering scope | Primary problems addressed |
| :--- | :--- | :--- |
| [1. Virtualization foundation and host architecture](01-virtualization-and-host-architecture.md) | HCS and HCN virtualization, Windows 11 Home certificate setup, host privilege separation, Win32 tray pre-hydration, DWM[^dwm] window animations, sparse MSIX[^msix] menu, and three-signal exit tracking | HCS boot on Windows 11 Home over Virtual Machine Platform[^vmp], UIPI drag-and-drop preservation, flicker-free low-RAM UI startup, and installer-handoff exit tracking across Job Objects[^jobobject] |
| [2. Storage hierarchy, templates, and Software Store](02-storage-templates-and-software-store.md) | Two-tier immutable VHDX chains, serialized attach gate, atomic publication, v2 258-app WinGet[^winget] store, verified merged manifests, three-tier icons, and non-SYSTEM icon extraction | Base image reuse across upgrades, attach and slot race avoidance, zero-boot verified WinGet details, headless multi-reboot automation, and safe shell icon extraction outside `LocalSystem` |
| [3. RAIL display, startup latency, and GPU-PV](03-rail-latency-standby-and-gpupv.md) | RDP[^rdp] RAIL[^rail] display over HvSocket, Win32 STA[^sta] workers, High-DPI and DWM borders, Session 1 pre-warming with Dekker barriers[^dekker], SCSI[^scsi] LUN 1[^lun] GPU-PV, and DPAPI[^dpapi] `.vmrs`[^vmrs] hibernation | Network-free encrypted windows and UAC projection, High-DPI sharpness and cursor isolation, fast cold boots without session leaks, and multi-VM GPU sharing without idle VRAM[^vram] |
| [4. Networking, VPN tunneling, and file exchange](04-networking-vpn-and-file-exchange.md) | Four-layer static WFP, source-pinned HCN VFP[^vfp] ACLs[^acl], adapter-free Layer 3 VPN tunnel with RFC 1035[^rfc1035] DNS guard, caller-impersonated copy, Mount Manager[^mountmgr] Plan 9[^plan9], and single-file Plan 9 | Crash-surviving host and local-network isolation, Layer 3 TUN[^tun] VPN routing under split tunnels, UAC signature checks inside shares, and isolated single-file read-only exposure |
| [5. Zero-trust telemetry and offline forensics](05-zero-trust-telemetry-and-forensics.md) | Four-session kernel ETW[^etw], atomic PID bitmap, unmanaged ring buffers, process lineage, host-side zero-trust auditing, sequential VHDX diffing, user-mode Marvin32[^marvin32] registry diffing, and SQLite WAL[^sqlitewal] | High-rate kernel capture without GC[^gc] stalls or PID reuse confusion, external detection of guest monitoring evasion, and safe offline disk and hive inspection without GPT[^gpt] collisions |
| [6. Deep user-mode API tracing engine](06-deep-api-tracing-engine.md) | Randomized x64 and WoW64[^wow64] hook staging, PE[^pe] gates, Early-Bird APC[^apc] self-defense, Zydis[^zydis] W^X[^wx] trampolines, TLV[^tlv] v2 buffer, syscall callback, Go `.gopclntab`[^gopclntab] hooks, and host unmapping | Anti-fingerprinting hook staging, plaintext TLS[^tls], script, direct-syscall, and Go visibility under CFG[^cfg] and CET[^cet], ring-buffer isolation, and off-guest payload reconstruction |
| [7. CLI automation and multi-sandbox GUI control](07-cli-automation-and-gui-control.md) | Scriptable `sandvisor` CLI JSON contract, headless HvSocket `exec`, bounded jobs, no-reparse bidirectional `cp`, non-`UIAccess`[^uiaccess] UIA[^uia] helper, and one-shot `SYSTEM` guest UAC worker | Repeatable headless pipelines and parallel multi-sandbox visual control without moving the host cursor, reparse-point traversal defense, and isolated guest UAC approval |
| [8. Security boundaries, updates, and diagnostics](08-security-updates-and-diagnostics.md) | Signed Named Pipe boundary, per-user SID isolation, PID-bound UAC leases, mutual `SVA1` HvSocket auth, neutral guest signing, offline-first updates, SQLite Activity Log, and HMAC-SHA256[^hmac] diagnostics | Host and cross-VM trust boundaries, Store signing compliance without host metadata inside VMs, lock-safe upgrades with downgrade-safe schemas, and privacy-redacted support exports |

## 3. Layered system overview

![Figure 1 Sandvisor layered system architecture](../assets/fig1-system-architecture.svg)

1. File Explorer integration uses a signed Windows 11 MSIX sparse package in the top-level context menu and starts the desktop host without a console flash. The standalone `sandvisor` CLI uses the same local Named Pipe for lifecycle control, headless execution, file copies, GUI automation, and embedded AI agent skills.
2. The thin Win32 tray host and on-demand desktop UI run under standard user privileges, so UIPI never blocks File Explorer drag-and-drop. The resident tray host loads no UI framework or graphics libraries. It manages window workers, the status flyout, and periodic update checks. The on-demand desktop UI hosts management workflows and the Software Store, then exits completely on close. Neither process accesses host state files directly.
3. The privileged background system service is the single host control plane. It coordinates VM lifecycles, headless execution, GUI automation, VHDX chains, Plan 9 shares, and offline disk and registry diffing. It also handles Software Store jobs, GPU driver caches, staged updates, HCN and static WFP networking, and Layer 3 VPN tunneling. Finally, it records SQLite WAL telemetry, exports redacted diagnostics, and terminates mutually authenticated `SVA1` HvSocket channels.
4. The built-in Windows virtualization platform runs without custom host kernel drivers. The background service drives virtual machines and list-mode GPU-PV through HCS. It manages LUN 0 operating system disks and LUN 1 GPU cache disks through the Windows Virtual Disk API (`virtdisk.dll`). It enforces virtual switches and crash-surviving packet filters through HCN and static WFP, while the Hypervisor and VMBus carry cross-boundary streams.
5. Each isolated virtual machine runs a complete Windows 11 Pro kernel beneath the hardware SLAT boundary. Sandboxed applications and kernel drivers execute inside Job Objects over layered virtual disks, Plan 9 shares, and the NTFS GPU driver mount. The guest Remote Desktop service provides loopback RAIL projection. Alongside it, a randomized guest agent handles `SVA1` authentication, four-session kernel ETW, opt-in API tracing, headless execution, GUI helpers, and VPN tunneling.
6. Each running sandbox projects its top-level windows and interactive UAC prompts through an isolated pure-Win32 RAIL worker in host user space. Each worker connects to a peer-verified local loopback bridge exposed by the background service. It negotiates paired High-DPI scale factors, blocks server-generated mouse warps, and frames every guest window with a DWM-aligned security border.

Table 1: Core architectural decisions

| Architectural pillar | Selected design | Engineering rationale |
| :--- | :--- | :--- |
| Virtualization and host architecture | Windows HCS and HCN over Virtual Machine Platform, `LocalSystem` control service, pure-Win32 tray host, on-demand desktop UI, and sparse MSIX Explorer menu | Provides hardware SLAT isolation for user-mode apps and kernel drivers on Windows 11 Home and Pro without custom host drivers, while keeping drag-and-drop and low idle RAM |
| Storage, templates, and Software Store | Pure Tier 0 base image, randomized Tier 1 templates, serialized host attach gate, atomic slot publication, v2 258-app WinGet store with verified merged manifests, and three-tier icon cache | Keeps base images reusable across major upgrades, removes disk and build-slot races, resolves verified WinGet details with zero VM boot, automates template setup, and avoids `LocalSystem` shell icon calls |
| Display, startup latency, and GPU-PV | Per-sandbox pure-Win32 STA RAIL worker over `SVA1` HvSocket, hidden-desktop Session 1 pre-warming with Dekker barriers, hybrid LUN 1 GPU-PV, and DPAPI `.vmrs` hibernation | Removes nested desktop viewports and network dependencies for display, lowers cold-boot latency without session leaks, and supports opt-in hardware graphics without idle standby VRAM |
| Networking, VPN, and file exchange | Four-layer static kernel WFP, source-pinned HCN VFP ACLs, adapter-free Layer 3 VPN tunnel, caller-impersonated copy, Mount Manager Plan 9, and Virtual Read-Only Plan 9 | Preserves local-network blocking across service crashes, routes traffic through Layer 3 TUN VPN adapters under split tunnels, and controls host file exposure per item |
| Zero-trust telemetry and offline forensics | Four-session kernel ETW with atomic PID bitmap and unmanaged ring buffers, host-side network and agent auditing, sequential VHDX diffing, pure user-mode Marvin32 registry diffing, and SQLite WAL | Sustains high-rate kernel capture without GC stalls or PID reuse bugs, detects guest tampering from outside the VM, and inspects untrusted disks and hives offline |
| Deep user-mode API tracing | Randomized zero-CRT C17 and MASM x64/x86 DLLs, Early-Bird APC self-defense, PE gates, Zydis W^X trampolines, TLV v2 ring buffer, syscall callback, Go `.gopclntab` hooks, and host unmapping | Hides hook staging metadata, resists pre-entry tampering, captures decrypted TLS, scripts, direct syscalls, and Go calls under CFG and CET, and reconstructs payloads off-guest |
| CLI automation and GUI control | Versioned `--json` `sandvisor` CLI, headless HvSocket `exec`, bounded jobs, no-reparse `cp`, non-`UIAccess` UIA helper, and one-shot `SYSTEM` UAC worker | Supports repeatable scripts and parallel multi-sandbox visual automation without moving the host cursor or exposing guest UAC to routine automation clicks |
| Security, updates, and diagnostics | Two-gate signed Named Pipe, per-user SID isolation, PID-bound UAC leases, mutual `SVA1` HvSocket auth, in-memory guest signature stripping, two-phase updates, persistent SQLite Activity Log, and ephemeral HMAC redaction | Separates local users and untrusted guests across every boundary, meets Store signing rules without leaking host metadata, survives downgrades, and redacts support exports without lookup tables |

## 4. Platform constraints and architectural mitigations

Table 2: Platform constraints and architectural mitigations

| Windows platform constraint | Operational impact | Sandvisor architectural mitigation |
| :--- | :--- | :--- |
| Windows 11 Home omits the local HCS service certificate, and Home guest ISOs omit Remote Desktop. | Home hosts fail initial VM boots, and Home guest images cannot project RAIL windows. | The background service checks and provisions the host virtualization certificate on startup. Base image creation requires Pro, Enterprise, or Education guest ISOs. |
| Default HCS GPU assignment skips secondary GPUs when virtual displays or RDP sessions clear Windows' primary boot-display reference. Windows also locks shared leaf VHDX files exclusively. | Default GPU-PV fails silently with no virtual GPUs, and concurrent VMs collide on one shared driver disk. | Uses list-mode HCS GPU-PV hot-plug with canonical `GPUPARAV` paths. A SHA-256[^sha256] content-hashed read-only LUN 1 cache parent backs per-VM ephemeral leaves mounted via native NTFS at `HostDriverStore`. |
| HCS cannot serialize live GPU-PV or Plan 9 device state into `.vmrs` hibernation files. | Sandboxes with active GPU acceleration or shared folders cannot save VM memory state. | Warm Standby defers GPU hot-plug until launch to avoid idle VRAM. Persistent sandboxes disable hibernation while GPU-PV or Plan 9 is active, DPAPI-encrypt `.vmrs` keys, and fall back to cold boot on stale states. |
| Dynamic host WFP sessions remove all registered kernel filters if the owning service crashes. | A service crash would briefly expose Network Address Translation (NAT)[^nat] sandboxes to the host and local network. | Registers crash-surviving static kernel WFP filters across four inspection layers, paired with source-pinned HCN VFP switch ACLs and live host address refreshes. |
| Hyper-V external switches require Layer 2 Ethernet adapters with MAC addresses, and Hyper-V NAT leaks under split-tunnel VPNs. | Standard VM networking fails on Layer 3 TUN VPN adapters such as WireGuard, Clash, Tailscale, and corporate VPNs. | An adapter-free VPN Tunnel bridges guest Wintun[^wintun] over a credit-flow-controlled `SVA1` HvSocket multiplexer. It pins host egress sockets by VPN interface index, enforces a kill-switch, and validates direct DNS against RFC 1035. |
| RDP ignores desktop scale without a discrete device scale and warps the host cursor on guest clicks. Setting `DisableRdpdr` in Windows 11 `mstscax.dll` aborts dynamic virtual channel loading. | Windows blur on High-DPI monitors, GUI automation hijacks the physical cursor, and `DisableRdpdr` breaks RDPEGFX[^rdpegfx] and RAIL. | Sends paired desktop and discrete device scale factors (`100`, `140`, `180`) on DPI changes and blocks server-generated mouse moves. Disables individual device classes while keeping `DisableRdpdr` unset. |
| Pre-warming a guest RDP session on the visible desktop flashes startup windows and risks cross-user session leakage on concurrent claims. | Users see stray boot popups, and interrupted standby handoffs could expose a partially prepared VM. | Pre-warms a disconnected Session 1 on a hidden desktop inside eligible Warm Standby VMs. Enforces single-user SID isolation, coordinates handoff with Dekker barriers, and discards tainted VMs fail-closed. |
| Standard WinFsp[^winfsp] directory junctions expose low-level reparse paths that fail Windows Application Information Service (AppInfo)[^appinfo] UAC signature verification. | Installers launched directly from Plan 9 shared folders fail elevation checks. | The guest agent registers each Plan 9 share with the Windows Mount Manager to bind canonical volume paths that pass AppInfo verification. |
| Calling host kernel `RegLoadKeyW` on untrusted or dirty guest hives exposes the host kernel to malformed hive flaws. Simultaneous parent-child VHDX mounts also trigger GPT collisions. | Host-side offline registry inspection could crash or compromise the host kernel or fail to mount disks. | Mounts parent and child VHDX disks sequentially read-only. Parses guest `regf` hives with Marvin32 `.LOG1` and `.LOG2` transaction replay in pure host user mode. |
| Evasive code bypasses user-mode hooks with direct or indirect syscalls. Go binaries also use custom register Application Binary Interfaces (ABIs)[^abi] and growable split stacks. | Standard Win64 inline hooks miss direct syscalls and corrupt Go goroutine stacks. | Enforces a build-time-verified, CFG- and CET-safe x64 Syscall Instrumentation Callback for unauthorized return addresses. Parses Go `.gopclntab` tables to hook post-split-stack sites via MASM scratch-stack pivoting. |
| Interacting with elevated guest UAC prompts requires `UIAccess`, yet broad `UIAccess` grants let routine GUI automation approve elevation silently. | General UI scripts could bypass guest UAC boundaries unintentionally. | Runs the session GUI helper without `UIAccess`. Isolates `gui uac` commands in a one-shot privilege-stripped `SYSTEM` worker that verifies canonical `consent.exe` and the target window handle. |
| Microsoft Store policy requires every bundled PE binary to carry a valid signature, yet guest binaries must not expose host certificate metadata inside VMs. | Unsigned guest runtimes fail Store certification, while host-branded signatures identify the sandbox environment. | CI signs guest binaries with neutral Authenticode metadata, and offline VHDX template staging strips signatures from the guest agent and VPN tunnel in memory. Online HvSocket deployment verifies host signatures first, then strips those binaries plus opt-in x64 and x86 hook DLLs in memory. For each hook DLL, it also patches the PE export directory name in memory to match the sandbox's randomized neutral filename and recomputes the checksum. Neither path writes unsigned host files or leaks certificates into guests. |
| Resident cross-platform UI frameworks consume substantial idle RAM and GPU memory. During upgrades, `dllhost.exe` also locks sparse MSIX shell extension DLLs. | Minimized desktop apps waste workstation memory, and upgrades can fail or force File Explorer restarts. | Splits a pure-Win32 tray host from an on-demand UI process and isolates the sparse MSIX package inside `ShellExt`. Uses Windows Restart Manager[^restartmanager] to release only `dllhost.exe` locks. |

For the user-facing capability catalog and everyday usage scenarios, see [docs/feature-list.md](../feature-list.md).

## Terminology notes

[^slat]: SLAT (Second Level Address Translation, implemented as Intel EPT or AMD NPT) is a processor hardware mechanism that translates guest physical memory to host physical memory so a virtual machine cannot read or modify host memory.

[^hypervisor]: A Hypervisor is a privileged software layer running directly beneath operating systems to schedule physical processor cores and enforce hardware memory isolation between virtual machines.

[^hcs]: HCS (Host Compute System) is the modern Windows virtualization API that creates and manages virtual machines and containers from structured JSON specifications.

[^hcn]: HCN (Host Compute Network) is the companion Windows virtual networking API for configuring virtual switches, NAT gateways, endpoints, and virtual switch policies.

[^vhdx]: VHDX (Hyper-V Virtual Hard Disk v2) is the native Windows virtual disk format that supports crash-resilient metadata logs and Copy-on-Write parent-child differencing chains.

[^wfp]: WFP (Windows Filtering Platform) is the built-in Windows host kernel packet-filtering framework that Sandvisor runs in static session mode so isolation rules survive background service crashes.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows display driver feature that partitions a physical host GPU across the host and virtual machines for Direct3D rendering and hardware video encoding.

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream transport running directly over VMBus with no TCP/IP stack or virtual network card; it carries control, display, execution, file, VPN, and telemetry channels.

[^vmbus]: VMBus is the high-speed synthetic communication bus that connects the host partition and isolated virtual machines in Hyper-V.

[^cow]: Copy-on-Write is a virtual storage design in which multiple virtual machines read shared immutable parent blocks while directing all writes into private leaf differencing disks.

[^uac]: UAC (User Account Control) is the Windows elevation subsystem that prompts users to approve administrative actions before a process runs with elevated privileges.

[^uipi]: UIPI (User Interface Privilege Isolation) is a Windows security boundary that stops lower-privilege processes such as File Explorer from sending window messages or drag-and-drop inputs to elevated windows.

[^namedpipe]: A Named Pipe is a built-in Windows inter-process communication channel that supports bidirectional streams, kernel-verified client identity, and caller token impersonation.

[^sid]: SID (Security Identifier) is the immutable identifier Windows assigns to each user account, group, and logon session for ownership and access control checks.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) compiles .NET programs directly into standalone native machine code executables with no runtime JIT compiler or preinstalled .NET runtime dependency.

[^crt]: CRT (C Runtime Library) is the standard C support library; omitting it produces minimal, self-contained native DLLs that depend only on `ntdll.dll` and avoid loader-lock or runtime conflicts inside arbitrary target processes.

[^masm]: MASM (Microsoft Macro Assembler) is Microsoft's native x64 and x86 assembler used for low-level syscall callbacks, stack-pivoting stubs, and ABI-preserving trampolines.

[^authenticode]: Authenticode is Microsoft's digital code-signing format for attaching verifiable cryptographic signatures and publisher metadata to Windows executables, DLLs, and packages.

[^dwm]: DWM (Desktop Window Manager) is the Windows desktop compositor responsible for window rendering, transitions, shadows, and exact visible window bounds.

[^msix]: MSIX is Microsoft's modern Windows packaging format that supports sparse packages to register native Windows 11 top-level File Explorer context menus.

[^vmp]: Virtual Machine Platform is an optional built-in Windows 11 feature that activates HCS hardware virtualization on Windows 11 Home, Pro, Enterprise, and Education editions.

[^jobobject]: A Job Object is a Windows kernel process container that binds a root process and its descendants together for reliable exit tracking and whole-tree termination.

[^winget]: WinGet (Windows Package Manager) is Microsoft's official package manager for discovering, installing, upgrading, and removing Windows desktop applications.

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's protocol for streaming display surfaces, keyboard and mouse input, clipboard data, audio, and device redirection across sessions.

[^rail]: RAIL (Remote Applications Integrated Locally) is an RDP extension that projects individual guest application windows onto the host desktop without a nested desktop frame.

[^sta]: STA (Single-Threaded Apartment) is a Windows COM threading model required by the ActiveX Remote Desktop client control so window messages and COM callbacks stay serialized on one thread.

[^dekker]: A Dekker barrier is a lock-free two-party memory-ordering handshake using store-then-load fencing so concurrent producers and consumers cannot miss each other's state transition.

[^scsi]: SCSI (Small Computer System Interface) is the virtual storage controller bus used by Generation 2 Hyper-V and HCS virtual machines to attach operating system and cache disks.

[^lun]: LUN (Logical Unit Number) identifies an individual virtual disk slot on a virtual SCSI controller; Sandvisor assigns LUN 0 to the OS disk chain and LUN 1 to the optional GPU driver cache chain.

[^dpapi]: DPAPI (Data Protection API) is the built-in Windows local cryptographic service used with machine scope and tight folder ACLs to protect template credentials and hibernated `.vmrs` session keys.

[^vmrs]: A `.vmrs` (Virtual Machine Runtime State) file stores a paused virtual machine's serialized RAM and virtual device state for fast hibernation resume.

[^vram]: VRAM (Video Random Access Memory) is dedicated graphics adapter memory used to store framebuffers, textures, and GPU driver allocations.

[^vfp]: VFP (Virtual Filtering Platform) is the packet filtering engine inside the Hyper-V virtual switch that enforces port-level access control rules before traffic leaves the switch.

[^acl]: ACL (Access Control List) is an ordered rule set that defines which accounts, addresses, ports, or protocols may access a network endpoint, directory, registry path, or kernel object.

[^rfc1035]: RFC 1035 defines the standard wire format for DNS queries and responses; validating direct port-53 UDP datagrams against it blocks non-DNS covert tunneling through VPN resolvers.

[^mountmgr]: Windows Mount Manager is the kernel subsystem that binds persistent canonical volume links so installers inside Plan 9 shared folders satisfy UAC path verification.

[^plan9]: Plan 9 (9P) is the lightweight filesystem protocol built into Windows HCS over HvSocket for sharing host files and folders into virtual machines without network ports.

[^tun]: TUN (Network Tunnel) is a Layer 3 virtual network interface carrying raw IP packets without Ethernet frames, used by WireGuard, Clash, Tailscale, OpenVPN, and corporate VPN clients.

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows kernel tracing framework used inside sandboxes to capture process, file, registry, and network events with kernel-side filtering.

[^marvin32]: Marvin32 is the 64-bit keyed hash function used by Windows Registry transaction logs (`.LOG1` and `.LOG2`) to verify dirty-page integrity during offline hive replay.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a SQLite concurrency mode that lets background telemetry or activity writes and desktop UI queries execute concurrently without blocking each other.

[^gc]: GC (Garbage Collection) is automatic managed memory reclamation; moving hot telemetry ring buffers into unmanaged memory prevents collector pauses from dropping burst kernel events.

[^gpt]: GPT (GUID Partition Table) is the UEFI disk partitioning format carrying a disk GUID that triggers signature collisions in Windows if a parent disk and child disk mount simultaneously.

[^wow64]: WoW64 (Windows 32-bit on Windows 64-bit) is the Windows subsystem that executes 32-bit x86 applications on 64-bit Windows 11, requiring a matching x86 native hook DLL.

[^pe]: PE (Portable Executable) is the standard Windows binary format for executables and DLLs; it stores headers, section tables, export tables, icons, and optional Authenticode signatures.

[^apc]: APC (Asynchronous Procedure Call) is a Windows mechanism that queues executable callbacks onto a specific thread; Early-Bird APC injection queues initialization before a suspended process runs its entry point.

[^zydis]: Zydis is an open-source x86 and x86-64 instruction decoder used to relocate prologue instructions safely when installing inline API hook trampolines.

[^wx]: W^X (Write XOR Execute) is a memory-protection discipline that forbids any memory page from being writable and executable at the same time; pages transition from read-write to read-execute.

[^tlv]: TLV (Type-Length-Value) is a compact binary record encoding where each field carries a type tag, byte length, and raw payload for allocation-free parsing.

[^gopclntab]: `.gopclntab` is the Go runtime's Program Counter Line Table embedded inside Go binaries that maps symbol names and function entry addresses even in stripped executables.

[^tls]: TLS (Transport Layer Security) is the cryptographic protocol that encrypts network connections and RDP display streams in transit.

[^cfg]: CFG (Control Flow Guard) is a Windows exploit mitigation that validates indirect call and jump targets against a compile-time function table (`.gfids`) before transfer.

[^cet]: CET (Control-flow Enforcement Technology) is a processor hardware mitigation that uses a hardware shadow stack to validate function return addresses against tampering.

[^uiaccess]: `UIAccess` is a privileged Windows token attribute required to read or send input to elevated system windows such as UAC prompts.

[^uia]: UI Automation (UIA) is Microsoft's programmatic accessibility and window-tree inspection framework used inside sandboxes to read controls and trigger UI actions.

[^hmac]: HMAC-SHA256 is a keyed cryptographic message authentication code used for Sandvisor's mutual `SVA1` HvSocket handshake and ephemeral diagnostic log pseudonymization.

[^sha256]: SHA-256 is a cryptographic hash function used to verify file integrity across installers, GPU driver caches, Software Store icons, and extracted Artifacts.

[^nat]: NAT (Network Address Translation) is a routing mechanism that lets virtual machines behind a private virtual subnet share the host workstation's outbound internet connection.

[^wintun]: Wintun is a signed Layer 3 virtual network adapter driver created by WireGuard LLC and bundled for guest-side VPN tunneling.

[^rdpegfx]: RDPEGFX (Remote Desktop Protocol Graphics Pipeline Extension) is the modern RDP graphics channel that supports per-window composition and full-chroma H.264 AVC 444 encoding.

[^winfsp]: WinFsp (Windows File System Proxy) is a signed user-mode filesystem framework bundled in guest templates to mount Plan 9 shared directories on Windows.

[^appinfo]: AppInfo (Application Information Service) is the Windows service that handles UAC elevation requests and verifies executable paths and digital signatures.

[^abi]: ABI (Application Binary Interface) defines low-level calling conventions, register usage, and stack layout for compiled machine code; Go's register ABI and split stacks differ from the standard Windows x64 ABI.

[^restartmanager]: Windows Restart Manager is the built-in OS service that identifies processes holding file locks during software updates so setup can release `dllhost.exe` without restarting File Explorer.
