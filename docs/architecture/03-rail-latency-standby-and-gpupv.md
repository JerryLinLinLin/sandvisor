**English** | [简体中文](03-rail-latency-standby-and-gpupv.zh-CN.md) | [Architecture Index](README.md)

# Chapter 3: Seamless RAIL windows, startup latency optimization, standby, and GPU-PV

## 1. Network-independent RAIL display, protocol hardening, and DWM borders

### Why nested desktops and network-bound RDP fail everyday isolation

Traditional desktop virtual machines render an entire secondary Windows desktop inside one bounded viewport. That viewport carries its own taskbar, Start menu, wallpaper, and window switcher. Moving between a host browser and a sandboxed document forces repeated focus switching across two desktops. That split breaks multi-monitor layouts and standard Alt+Tab workflows.

Microsoft's Remote Applications Integrated Locally (RAIL)[^rail] extension to the Remote Desktop Protocol (RDP)[^rdp] removes the nested desktop frame. Paired with the Remote Desktop Protocol Graphics Pipeline Extension (RDPEGFX)[^rdpegfx], RAIL tracks each top-level guest window individually. It then materializes a matching native window on the host Windows 11 desktop. Sandboxed windows move freely across monitors, join host Alt+Tab switching, and group on the host taskbar.

Conventional RDP relies on TCP/IP over a virtual network adapter. That dependency fails in offline sandboxes and in adapter-free VPN tunnel sandboxes. Both modes omit the virtual network card to eliminate Layer 2 and Layer 3 exposure. Display streaming must therefore operate without a virtual network adapter.

### Dual-loopback `SVA1` HvSocket RAIL tunnel

Hyper-V exposes Hyper-V Socket (HvSocket)[^hvsocket] over VMBus[^vmbus]. That interface creates a byte stream across the virtualization boundary without a network card or virtual switch. Inside the guest, the Windows Remote Desktop service listens on guest loopback (`127.0.0.1:3389`). That listener stays active without a virtual network adapter and protects credentials and graphics frames with Transport Layer Security (TLS)[^tls].

Sandvisor connects host and guest through a dual-loopback bridge. Inside the VM, the guest agent binds its HvSocket listener to the parent host partition and rejects guest loopback peers. Each incoming display stream completes the `SVA1` one-round-trip mutual HMAC-SHA256[^hmac] handshake using the VM's per-boot 256-bit session key. Only after mutual authentication succeeds does the agent forward bytes to `127.0.0.1:3389`.

On the host, the privileged background service opens an ephemeral `127.0.0.1` loopback listener per running sandbox and pairs it with that HvSocket channel. Because any local host process can dial `127.0.0.1`, the bridge authenticates every connecting socket before relaying bytes. It queries the kernel TCP connection table via `GetExtendedTcpTable` to resolve the client process identifier (PID). It also checks the process creation timestamp to block PID recycling races. On every connection, the bridge confirms an exact Security Identifier (SID)[^sid] match with the sandbox owner. Official signed builds also enforce Authenticode[^authenticode] signature matching so only that sandbox's dedicated host RAIL worker can cross the bridge.

### Pure-Win32 zero-Avalonia headless RAIL workers

Each running sandbox receives an isolated RAIL worker process in host user space, separate from the tray host and management window. These headless seamless workers load no cross-platform UI frameworks and no Skia graphics libraries. Inside each worker, Sandvisor hosts the Windows Remote Desktop ActiveX control (`mstscax.dll`)[^mstscax] in an unshown native Win32 popup window handle (HWND)[^hwnd]. Desktop Window Manager (DWM)[^dwm] cloaking keeps that native container invisible. Anchoring the hidden container at primary monitor origin `(0, 0)` without activation lets `mstscax.dll` read monitor geometry and scaling while keeping container chrome off screen.

Hosting `mstscax.dll` requires a Win32 Single-Threaded Apartment (STA)[^sta] message pump because Component Object Model (COM)[^com] callbacks and ActiveX events have single-thread affinity. Sandvisor runs each worker on a dedicated message-only (`HWND_MESSAGE`) STA dispatcher. Cross-thread posts merge wake messages through an atomic flag so high-frequency events cannot overflow the Win32 message queue. Synchronous COM calls inside `mstscax.dll` can pump nested modal message loops that swallow wake notifications early. The dispatcher therefore loops until its work queue is empty so no queued task gets stranded. Shutdown requests defer pre-quit cleanup until re-entrant drain depth reaches zero before posting `PostQuitMessage`. Deferring teardown avoids destroying ActiveX controls inside an active COM callback or WinEvent window-tracking hook.

### Critical Windows 11 RDP protocol engineering

Driving `mstscax.dll` reliably over an offline HvSocket bridge on Windows 11 requires five protocol controls.

First, Sandvisor enforces TCP-only transport on both sides. Windows 11 Remote Desktop clients try to negotiate the UDP transport extension (RDPEUDP)[^rdpeudp] alongside TCP. Over a TCP-only HvSocket tunnel, UDP probing causes avoidable connection stalls. A hostile guest could also send unsolicited `MULTITRANSPORT_REQUEST` Protocol Data Units (PDUs)[^pdu] to make `mstscax.dll` emit UDP packets over host loopback. Software templates therefore lock guest Remote Desktop policy to TCP-only transport. On the host, the worker disables both multi-transport negotiation and UDP transport on `mstscax.dll`. It verifies both settings by property readback and refuses to connect if property readback does not confirm both settings.

Second, Sandvisor disables unused peripherals one by one while keeping the base device-redirection channel loader active. Enabling the global `DisableRdpdr` flag on Windows 11 skips internal registration of the device-redirection configuration object and leaves an internal pointer null. The dynamic virtual channel loader then aborts with a null-pointer error before loading `RDPEGFX` and `RAIL`, which breaks seamless windows. Keeping the base loader intact, Sandvisor disables drives, smart cards, Plug and Play (PnP)[^pnp] devices, and Point-of-Service (POS) devices individually. It also disables dynamic devices, dynamic drives, and location redirection. The worker turns off server redirection PDU processing and confirms the disabled state by readback fail-closed. That safeguard stops a compromised guest from steering the client off loopback onto host network interfaces.

Third, Sandvisor pairs continuous and discrete High-DPI scale factors and blocks server-generated mouse warps. Under the RDP core protocol specification, a Windows server ignores continuous desktop scaling without a paired discrete device scale factor (`100`, `140`, or `180`). At connect time and across monitor changes, the worker reads the monitor Dots Per Inch (DPI)[^dpi] and sends both continuous and mapped discrete factors. The worker also instructs `mstscax.dll` to drop incoming server-generated pointer updates. Programmatic mouse calls or GUI automation inside a sandbox can therefore never move the user's physical host cursor.

Fourth, Sandvisor prevents first-open RDP white screens during session reconnection. Sending a synchronous display mode-set PDU as login completes on a reconnected session can crash the guest Remote Desktop Indirect Display Driver (`RdpIdd.dll`)[^rdpidd]. That crash leaves seamless windows stuck on a blank white frame. The worker records active desktop dimensions and scale on connect, skips redundant updates when geometry matches, and debounces resize and DPI updates by 250 milliseconds. Hidden session priming also connects at matching host virtual-desktop geometry and DPI so reconnection renders without an immediate mode switch.

Fifth, Sandvisor enforces one-way clipboard transfer from both sides under Native AOT[^aot]. In host-to-sandbox clipboard mode, guest Remote Desktop policy blocks guest-to-host transfer inside the VM. On the host, the RAIL worker enables manual clipboard synchronization on `mstscax.dll` and confirms that setting by property readback. If readback fails or the required COM interface is absent, the worker fails closed and turns off clipboard redirection.

### Hardened DWM security borders and UAC projection

Every visible sandboxed window carries a color-coded security border and sandbox label so users distinguish isolated apps from host software at a glance. Standard Win32 window rectangles include invisible Windows 11 drop-shadow margins. The border manager queries DWM extended frame bounds so each border aligns with the visible window edge with no transparent gap.

Window stacking follows Win32 Z-order bands. Windows separates top-level windows into a normal band and an elevated always-on-top band. A static always-on-top border floats above unrelated host foreground windows. A static normal border sinks behind always-on-top guest dialogs and popups. Sandvisor monitors foreground switches and desktop reorder events to track band transitions accurately. Each border stays right above its target sandbox window inside the matching band.

Visual borders also enforce anti-spoofing rules and host handle limits. A hostile guest application can create untitled, borderless, or off-screen-origin windows to imitate a host dialog. Sandvisor frames every visible RAIL window measuring at least 24 by 24 Device-Independent Pixels (DIP)[^dip], regardless of title or style. Only small non-activatable tooltips (at most 48 by 48 DIP) and invisible, protocol-authenticated shell icon HWNDs are exempt. The border manager evicts each shell-icon exemption on window destruction so recycled HWND values cannot inherit stale trust. Windows caps each host process at 10,000 USER handles by default, so thousands of hidden guest windows could exhaust that quota. To prevent exhaustion, the border manager allocates overlay HWNDs lazily when a tracked window becomes visible. It destroys each overlay on hide or minimize and caps each session at 512 tracked windows and 128 active overlays.

By default, Windows User Account Control (UAC)[^uac] switches to a separate secure desktop that blanks or disconnects RAIL sessions. Template provisioning configures guest UAC for the interactive desktop so `consent.exe` renders on the host desktop inside the sandbox's color-coded border. When the user approves elevation, the guest agent attaches the elevated process and its descendants to its privileged Windows Job Object[^jobobject]. Ephemeral exit tracking therefore covers both standard and elevated process trees.

![Figure 1 Network-independent authenticated HvSocket tunnel and RAIL pipeline](../assets/fig3-rail-hvsocket-pipeline.svg)

Figure 1 traces display rendering, elevation prompts, and user input across the hardware isolation boundary:

1. Sandboxed apps and elevation prompts draw via Windows graphics APIs. Opt-in GPU Paravirtualization (GPU-PV)[^gpupv] uses the host GPU; otherwise, Windows uses the WARP[^warp] CPU software rasterizer.
2. The guest Remote Desktop service runs in RAIL and RDPEGFX mode. It captures top-level windows and interactive UAC prompts, applies guest clipboard policy, and listens on `127.0.0.1:3389` with TLS.
3. The guest agent accepts HvSocket connections from the parent host partition, rejects guest loopback peers, and completes `SVA1` mutual HMAC-SHA256 authentication before forwarding to port 3389.
4. The host service opens an ephemeral `127.0.0.1` loopback bridge paired with HvSocket. Before relaying traffic, it checks client PID (`GetExtendedTcpTable`), creation time, user SID, and Authenticode signature.
5. The pure-Win32 RAIL worker hosts `mstscax.dll` in a cloaked HWND on its STA loop. It signs in using Windows Data Protection API (DPAPI)[^dpapi] credentials, locks TCP transport, sends paired High-DPI scales, and drops server mouse warps.
6. Native windows and projected `consent.exe` UAC dialogs render on Windows 11 with DWM-aligned Z-order borders. Keyboard and mouse input return over the same authenticated channel.

Table 1: Baseline guest software template policies

| Policy area | Configured behavior | Architectural purpose |
| :--- | :--- | :--- |
| Remote Desktop listener | Enabled on guest loopback (`127.0.0.1:3389`) | Enables TLS-encrypted RAIL display streaming without a virtual network card |
| Transport protocol | Guest TCP-only policy (`SelectTransport = 1`) paired with host UDP disablement | Eliminates RDPEUDP stalls over HvSocket and blocks loopback UDP emission |
| Dynamic RemoteApp launch | Arbitrary unlisted programs allowed | Launches executables, installers, documents, and folders without static allowlists |
| Hardware graphics and video | Hardware adapter preferred, full-chroma H.264 AVC 444[^avc444] | Uses GPU-PV when enabled and keeps desktop text sharp over RAIL |
| Elevation prompt desktop | Interactive desktop UAC prompts | Projects `consent.exe` onto the host desktop inside the sandbox's color border |
| Empty-session retention | 1-hour empty-session and RemoteApp logoff policies | Preserves pre-warmed `WTSDisconnected` Session 1 across idle Warm Standby pauses |
| Guest clipboard policy | Native guest clipboard direction policy applied | Pairs with host manual clipboard sync readback to stop guest-to-host leaks |
| Guest paging and cleanliness | Dedicated paging range, guest hibernation off, Windows and Edge auto-updates disabled | Prevents commit exhaustion under memory overcommit and reduces background noise |

## 2. Three-tier first-screen startup latency optimization and hidden-desktop priming

Even with a booted background VM, launching the first graphical app incurs three startup delays on Windows 11. First, starting a cross-platform UI host on the workstation adds framework startup and graphics context setup before RDP connects. Second, waiting for the guest RDP listener and building a first-time user profile (`UsrClass.dat`, Active Setup, AppReadiness, and inbox AppX[^appx] registration) takes several seconds. Third, an interactive Windows Terminal Services (WTS)[^wts] logon initializes `userinit.exe`, `rdpinit.exe`, and `rdpshell.exe` sequentially before the first RemoteApp window paints.

### Tier 1: Host worker, transport, and parallel launch preparation

Tier 1 removes avoidable host serialization and UI framework startup from the launch path. Headless seamless workers run pure Win32 code without Avalonia or Skia and reach RDP connection setup in milliseconds. Locking TCP-only transport on both sides removes UDP fallback timeouts over HvSocket.

The host service also overlaps independent launch tasks. Isolated file transfers run concurrently with guest VPN startup, and guest VPN binaries deploy in parallel over HvSocket. If Warm Standby is already booting a matching configuration when a launch arrives, lock-free adoption claims that in-flight VM. Claiming an in-flight VM avoids an unnecessary pause-and-resume round-trip.

The same tier trims smaller micro-stalls. Pre-applying clipboard policy during standby avoids redundant guest control requests at launch. GPU readiness polling checks every 50 milliseconds to detect driver startup promptly. A 15-second cooldown armed at claim or launch time delays standby replenishment until the new app finishes first paint. Delaying replenishment keeps a new background VM boot from competing for SSD bandwidth and CPU cores.

### Tier 2: Socket-free RDP probing, template first-logon baking, and guest background hardening

Tier 2 cuts guest startup wait time and background contention before interactive sign-in begins. Opening probe TCP connections to port 3389 triggers noisy TLS handshakes inside the guest Remote Desktop service. The guest agent avoids probe sockets by reading the guest kernel TCP listener table through `GetExtendedTcpTable`. It confirms an active IPv4 (`0.0.0.0` or `127.0.0.1`) or dual-stack IPv6 wildcard listener on port 3389. Readiness also waits until Windows Setup and the Out-of-Box Experience (OOBE)[^oobe] report completion in the Windows setup registry state. Waiting prevents premature sign-in while system registry hives are still initializing.

First-logon profile creation moves out of daily launches into one-time template building. Before sealing a new Tier 1 software template, Sandvisor runs a best-effort hidden full-desktop logon inside the template VM. Windows 11 builds `UsrClass.dat`, runs Active Setup, completes AppReadiness, and registers inbox AppX packages once into the template disk. Every sandbox later spawned from that read-only template starts with a ready user profile.

Sandvisor also keeps CPU and disk bandwidth free during startup by applying the two-phase guest background hardening and Smart App Control policy described in [Chapter 2](02-storage-templates-and-software-store.md). By default, templates suppress Windows and Microsoft Edge update noise, background scheduled tasks, Smart App Control evaluation checks, and transient logon console flashes, while new sandboxes disable in-guest SmartScreen and Windows Defender real-time scanning dynamically unless re-enabled in Default Sandbox Settings.

### Tier 3: Hidden-desktop `WTSDisconnected` RAIL Session 1 pre-warming

With host startup and user-profile baking solved, the largest remaining delay on a standby VM is interactive RDP session creation (`userinit.exe`, `rdpinit.exe`, and `rdpshell.exe`). On hosts with at least 12 GiB of RAM, Tier 3 moves that logon into idle Warm Standby preparation. Before pausing the standby VM, the service pre-warms an authenticated RAIL Session 1 inside the guest. Once the RemoteApp shell settles, the client disconnects so Windows leaves Session 1 in the `WTSDisconnected` state. Configured 1-hour empty-session and RemoteApp logoff policies keep Windows from tearing down that idle session. Pausing the VM then holds it with no CPU or video memory consumption until launch.

Running a background RDP client on the host requires two guarantees: no visual intrusion on the user's screen and multi-user isolation. Sandvisor satisfies both with a two-process hidden-desktop design.

Windows groups interactive user sessions inside a Window Station (`WinSta0`), which can host multiple isolated Desktop objects with independent window trees. Only the active desktop appears on the physical monitor. The service first spawns Coordinator P1 suspended inside a kill-on-close Job Object on the default interactive desktop (`winsta0\default`). P1 queries real virtual-desktop geometry and monitor DPI so the primed session matches future RAIL clients without a mode reset. P1 then calls `CreateDesktop` on `WinSta0` to allocate a private hidden desktop without the `DESKTOP_SWITCHDESKTOP` access right. Because priming processes cannot switch the active desktop, the user's screen never shows popups or loses input focus.

Next, P1 spawns Worker P2 suspended onto that hidden desktop inside its own kill-on-close Job Object. P1 reports P2's process ID and creation timestamp to the service over an authenticated pipe. Before opening the loopback RDP tunnel, the service validates P2 across eight kernel checks. It confirms active process status, membership in P1's Job Object, creation timestamp, and parent PID equal to P1. It also verifies matching interactive WTS session ID, user SID, token elevation level, and canonical `Sandvisor.App.exe` image path. The service holds P2's open process handle across tunnel registration so the kernel blocks PID recycling and authorizes only P2.

Multi-user hosts and concurrent launches require clear session ownership. Session 1 authenticates with host user credentials during priming, so a primed VM binds permanently to that user's SID. A race can occur when a foreground launch for User B adopts an in-flight VM as background priming starts preparing it for User A. Without synchronization, User B could inherit a session primed with User A's credentials. Sandvisor closes this race with a two-sided Dekker memory-barrier protocol[^dekker]. Before touching the RDP tunnel (Side A), priming writes the target user SID, executes a StoreLoad fence, and checks for an existing adopter. On the foreground path (Side B), an adopter claims the slot via atomic compare-and-swap and re-reads the priming SID. If priming for a different user has already started, the adopter aborts at once.

Once the service allowlists and resumes P2, it latches the VM as exposed to that user SID. If priming fails, times out, or disconnects early, the service destroys that tainted VM fail-closed. Exposed instances never return to the shared unprimed standby pool.

Elevated template operations enforce an additional token boundary. Under Windows UAC, an administrator logon has two linked tokens: a filtered Medium Integrity Level (IL)[^il] token and a full High-IL token. Querying the session with `WTSQueryUserToken` returns only the filtered Medium-IL token. Spawning a template priming helper at Medium IL would let unprivileged processes in the same desktop session tamper with it. For elevated template provisioning or maintenance priming, the service resolves the linked full token via `TokenLinkedToken` and runs P1 and P2 at High IL.

Two runtime refinements keep primed sessions transparent to settings changes. Session 1 launches `rdpclip.exe` during priming under the default clipboard policy. If a launch changes guest clipboard policy while `rdpclip.exe` runs, the guest agent stops it and relaunches verified `%SystemRoot%\System32\rdpclip.exe` under the standard guest user token. Second, Warm Standby tracks the active interactive desktop user (excluding system service accounts), including across Windows Fast User Switching. Whenever that user's effective template, network, GPU, CPU, memory, or clipboard settings change, Warm Standby reconciles standby VMs automatically.

![Figure 2 Tier 3 hidden-desktop RAIL session pre-warming and Dekker adopter barrier](../assets/fig3a-startup-latency-priming.svg)

Figure 2 walks through the six stages of Tier 3 hidden-desktop RAIL pre-warming:

1. On hosts with at least 12 GiB of RAM, Warm Standby publishes the active user SID and passes the Dekker Side A barrier.
2. The service spawns P1 on `winsta0\default` (at High IL for elevated templates) to read display geometry and create a non-switchable hidden desktop.
3. P1 spawns P2 on the hidden desktop while the service verifies eight kernel checks, pins P2's handle, and allowlists P2 on loopback.
4. Resuming P2 latches exposure as P2 signs into guest RAIL over `SVA1`, finishing Session 1 initialization with no visible host screen activity.
5. Once Session 1 settles, P2 disconnects into `WTSDisconnected` and Warm Standby pauses the VM; any post-exposure failure destroys the VM.
6. A matching launch claims the slot via Dekker Side B, recycles `rdpclip.exe` only on clipboard change, and reconnects into Session 1.

## 3. Zero-offline-mount hybrid LUN 1 GPU-PV acceleration

### Three Windows platform obstacles for desktop GPU-PV

CPU software rasterization through WARP handles office apps, terminals, and ordinary web pages reliably. Three-dimensional CAD viewers, GPU-accelerated browsers, and high-resolution video playback benefit substantially from physical graphics hardware. Windows exposes GPU-PV for this purpose, presenting a Virtual Render Device (VRD)[^vrd] (`vrd.inf`) inside the guest. That virtual adapter forwards Direct3D rendering and hardware video encoding over VMBus to a physical NVIDIA, AMD, or Intel host GPU.

Running GPU-PV dependably on Windows 11 workstations requires solving three platform constraints.

First, a GPU-PV guest cannot use a generic display driver. The guest graphics runtime needs the exact host DriverStore packages and companion `CopyToVm*` system libraries. Copying gigabytes of host drivers offline into each sandbox OS VHDX[^vhdx] slows startup and violates parent disk immutability. Sharing host DriverStore folders over Plan 9[^plan9] adds user-mode filesystem latency and causes Plug and Play timing failures before shares finish mounting.

Second, the Windows virtual disk driver takes exclusive locks on leaf VHDX files. Attaching one read-only cache VHDX to two concurrent virtual machines triggers a sharing conflict.

Third, assigning GPU-PV at VM creation via the Host Compute System (HCS)[^hcs] default mode creates two operational bugs. Default mode enumerates the virtual GPU before guest drivers mount. It also silently skips non-boot (non-POST) secondary GPUs whenever virtual displays or host RDP sessions clear the primary display reference. Attaching a virtual GPU at boot also holds host video memory on idle Warm Standby VMs.

### Content-hashed LUN 1 cache, per-VM leaves, and deferred `List`-mode hot-plug

Sharing host GPU driver stacks slightly enlarges the host kernel driver attack surface. GPU-PV is therefore opt-in and defaults to OFF across Quick Launch, Settings, and new sandboxes. When enabled, Sandvisor solves all three platform constraints with a zero-offline-mount hybrid design.

Driver preparation runs once per host graphics driver version. Host GPU discovery enumerates partitionable adapters and normalizes the `GPUPARAV` path segment to uppercase for case-sensitive HCS matching. Discovery then resolves the adapter's complete DriverStore closure: primary INF[^inf], extension INFs, included INFs, and vendor component packages (OpenGL, Vulkan, and OpenCL). It also collects `CopyToVm*` entries while excluding protected Visual C++ runtime libraries.

Hashing that sorted dependency list with SHA-256[^sha256] names an immutable read-only NTFS cache VHDX built under the serialized host attachment gate. During creation, Sandvisor sets the GUID Partition Table (GPT)[^gpt] no-drive-letter attribute (`NO_DRIVE_LETTER`) so File Explorer never flashes an unexpected drive letter. It grants read-and-execute Access Control Lists (ACLs)[^acl] to standard users alongside AppContainer (`S-1-15-2-1`) and Low Privilege AppContainer (`S-1-15-2-2`)[^appcontainer] identities. Those permissions let Chromium and Edge GPU sandbox processes load graphics libraries without errors. Once finalized, the GPT partition locks with no-drive-letter and read-only partition attributes, while the host VHDX file locks with the NTFS read-only file attribute. Service startup prunes stale caches left by previous host driver versions automatically.

To eliminate leaf lock contention across concurrent sandboxes, Sandvisor never attaches the cache parent to a VM. Each GPU-enabled sandbox gets a thin ephemeral Copy-on-Write[^cow] differencing leaf over that cache parent, attached read-only on virtual SCSI[^scsi] Logical Unit Number (LUN)[^lun] 1. Concurrent virtual machines share 100 percent of cache blocks without lock conflicts, and each leaf is deleted on exit.

Inside the guest, the guest agent locates the LUN 1 volume and binds it to `C:\Windows\System32\HostDriverStore\` via `SetVolumeMountPointW`. That mount runs natively in the Windows kernel NTFS driver without Plan 9 or WinFsp[^winfsp] overhead and survives guest agent restarts. The agent then copies `CopyToVm*` binaries incrementally into `System32` and the 32-bit system folder (`SysWOW64`) as normal writable files. It skips protected Visual C++ runtime libraries.

Hardware attachment waits until guest drivers are verified on disk. Warm Standby attaches LUN 1 and mounts drivers before pausing and defers GPU hot-plug until launch. Paused standby VMs therefore hold no host video memory and no virtual GPU partitions. At launch, the host service issues a `List`-mode HCS GPU hot-plug with the canonical uppercase `GPUPARAV` path to bypass default-mode bugs. Inside the guest, the agent polls `vrd.inf` PnP status every 50 milliseconds for up to 6 seconds. If Windows reports transient Problem Code 43 or Code 10, the agent runs one automatic PnP disable-and-enable recovery cycle. If hardware startup still fails, the session falls back to WARP software rendering and logs an activity warning.

![Figure 3 Zero-offline-mount hybrid GPU-PV architecture and per-VM LUN 1 cache](../assets/fig3b-gpupv-architecture.svg)

Figure 3 walks through the six stages of Sandvisor's hybrid GPU-PV pipeline:

1. Host discovery enumerates partitionable GPUs, normalizes `GPUPARAV` paths to uppercase, and resolves the full DriverStore closure and `CopyToVm*` files.
2. Under the serialized host attachment gate, Sandvisor builds a SHA-256 cache VHDX with AppContainer read-execute ACLs. Its GPT partition locks with no-drive-letter and read-only attributes, and the host file locks read-only.
3. Each GPU-enabled VM mounts its own thin ephemeral differencing leaf read-only on SCSI LUN 1 to avoid multi-VM lock conflicts.
4. Inside the guest, the agent binds LUN 1 to `HostDriverStore` natively via `SetVolumeMountPointW` and syncs `CopyToVm*` files without WinFsp.
5. Warm Standby pauses here with no VRAM held; launch triggers `List`-mode HCS hot-plug with 50-millisecond `vrd.inf` polling and Code 43/10 recovery.
6. Direct3D and H.264 AVC 444 encoding run on the host GPU. Failures fall back to WARP, and an attached GPU blocks `.vmrs` hibernation.

## 4. Power-aware Warm Standby, DPAPI-protected `.vmrs` hibernation, and lifecycle state machine

### Power-aware Warm Standby and bounded recovery

Background standby must speed up ephemeral launches without draining laptop batteries, writing to the SSD during sleep, or looping under low memory. Sandvisor replaces periodic health timers with asynchronous HCS exit event waiting so paused standby VMs use no polling CPU.

On Windows 11 laptops, the service tracks Windows Modern Standby[^modernstandby] suspend and resume events. When the system enters sleep, Warm Standby cancels pending retries and defers in-flight preparation to avoid disk writes. After wake, a brief settle delay lets host networking and storage stabilize before standby reconciliation resumes.

If standby preparation fails under memory or disk pressure, the pool cleans up partial artifacts and retries up to three times. Retries follow exponential backoff intervals of 5 seconds, 15 seconds, and 45 seconds. After three failed attempts, the pool halts retries and shows an amber indicator in the top bar. Automatic recovery triggers as soon as an active sandbox exits and frees host resources.

### DPAPI-protected `.vmrs` hibernation for persistent sandboxes

For persistent sandboxes, saving live guest memory into a Hyper-V saved-state file (`.vmrs`) speeds up reopening a workspace. HCS cannot serialize live GPU-PV partitions or live Plan 9 and Virtual Plan 9 shares. Sandvisor therefore enables hibernation only for persistent sandboxes with GPU-PV off, no live Plan 9 shares attached, and no pending hardware edits.

Saving state follows an ordered sequence to protect filesystem consistency and session keys. The service cancels active headless command scopes, stops watchers and VPN bridges, shuts down guest GUI helpers, flushes guest NTFS volumes, and closes the RDP tunnel. After removing any stale saved-state pair, HCS writes guest memory to `.vmrs`. Because `SVA1` authentication depends on the VM's volatile 256-bit per-boot session key in guest RAM, the host encrypts that key before shutdown. It protects the key with machine-scoped DPAPI with UI prompts suppressed and writes it atomically to `.vmrs.key` inside the admin-only sandbox folder.

On resume, the service restores guest memory from `.vmrs`, decrypts `.vmrs.key` to resume `SVA1` channels, and deletes both files. Saved memory states require an unchanged virtualization platform. Any Sandvisor upgrade, snapshot, offline compaction, hardware edit, or Windows-update incompatibility deletes stale `.vmrs` and `.vmrs.key` files automatically. The sandbox then falls back to a cold boot from the intact persistent VHDX without losing workspace files.

```mermaid
%%{init: {'theme': 'neutral'}}%%
stateDiagram-v2
    [*] --> TemplateReady : 1. Base image and templates verified
    TemplateReady --> StandbyPaused : 2. Power-aware standby paused (0% CPU, 0 VRAM)
    TemplateReady --> StandbyFailed : 3-retry backoff (5s, 15s, 45s) exhausted
    StandbyFailed --> StandbyPaused : Auto-recover after sandbox exit
    TemplateReady --> FullStartup : 2. Cold start for persistent or custom template
    StandbyPaused --> Running : 3. Claim standby, hot-plug GPU-PV if enabled
    FullStartup --> Running : Boot, bootstrap SVA1 key, attach RAIL or headless
    Running --> ShuttingDown : 4. All windows, Job Objects, and exec jobs exit
    Running --> Hibernated : 4. Explicit save state and NTFS flush (.vmrs + DPAPI .vmrs.key)
    Hibernated --> Running : 2. Rapid resume with restored SVA1 session key
    Hibernated --> FullStartup : 2. Cold-boot fallback on upgrade, snapshot, GPU-PV, Plan 9, or edits
    ShuttingDown --> Destroyed : 5. Ephemeral exit, delete LUN 0 and LUN 1
    ShuttingDown --> Persisted : 5. Persistent exit, delete LUN 1, keep LUN 0
    Persisted --> FullStartup : Remount persistent VHDX on next start
    Destroyed --> [*]
```

Figure 4 summarizes the sandbox lifecycle state machine from verified templates to terminal cleanup:

1. Template Ready confirms that the Tier 0 base image and Tier 1 software templates pass compatibility, read-only lock, and parent-chain validation.
2. Preparation chooses one of three entry paths. Ephemeral default launches claim a paused standby VM (with 5-second, 15-second, and 45-second failure backoff and post-exit recovery). Persistent or custom-template launches cold-boot, while eligible hibernated persistent sandboxes resume from `.vmrs` and `.vmrs.key` with cold-boot fallback.
3. Running hosts seamless RAIL windows (reconnecting to a primed Session 1 when available), deferred GPU-PV rendering, live setting updates, headless commands, and GUI automation.
4. Automatic shutdown starts once all tracked user windows, standard and privileged Job Objects, and headless jobs exit. Separately, explicit persistent hibernation flushes guest NTFS volumes and saves `.vmrs` and DPAPI-protected `.vmrs.key` when GPU-PV and Plan 9 are inactive.
5. Terminal cleanup deletes both LUN 0 and LUN 1 on ephemeral exit and triggers standby auto-recovery if prior retries were exhausted. On persistent exit, it deletes any ephemeral LUN 1 GPU leaf while keeping the LUN 0 disk and telemetry database intact.

Previous: [Chapter 2: Virtual storage, immutable templates, and headless software management](02-storage-templates-and-software-store.md) | Index: [Architecture Index](README.md) | Next: [Chapter 4: Network isolation, VPN tunneling, and file exchange](04-networking-vpn-and-file-exchange.md)

## Terminology notes

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's protocol for streaming display surfaces, keyboard and mouse input, clipboard data, audio, and device redirection across Windows sessions.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows display driver capability allowing the host and isolated virtual machines to share a physical GPU for Direct3D rendering and hardware video encoding.

[^rail]: RAIL (Remote Applications Integrated Locally) is an RDP extension that projects individual guest top-level application windows onto the host desktop without a nested desktop viewport.

[^rdpegfx]: RDPEGFX (Remote Desktop Protocol Graphics Pipeline Extension) is the modern RDP graphics pipeline supporting per-window composition and full-chroma H.264 AVC 444 encoding.

[^hvsocket]: HvSocket (Hyper-V Socket) is a Hyper-V address family providing stream sockets between host and guest partitions over VMBus without virtual network cards.

[^vmbus]: VMBus is the high-speed synthetic inter-partition communication bus provided by the Windows Hypervisor between the host partition and guest virtual machines.

[^tls]: TLS (Transport Layer Security) is the cryptographic transport protocol encrypting RDP credentials, session negotiation, and display traffic inside the guest loopback listener.

[^hmac]: HMAC-SHA256 is a keyed cryptographic message authentication code used in Sandvisor's `SVA1` one-round-trip mutual handshake to authenticate every Control, VPN, RDP/RAIL, and Virtual Plan 9 HvSocket stream.

[^sid]: SID (Security Identifier) is a unique kernel-verified identifier assigned by Windows to every user account, group, and logon session for ownership and access enforcement.

[^authenticode]: Authenticode is Microsoft's digital code-signing format for verifying the publisher identity and file integrity of Windows executables and libraries.

[^mstscax]: `mstscax.dll` is Microsoft's built-in Remote Desktop ActiveX client library hosted inside each isolated Sandvisor RAIL worker.

[^hwnd]: HWND (Window Handle) is the native Win32 handle representing a desktop or message-only window.

[^dwm]: DWM (Desktop Window Manager) is the Windows desktop compositor responsible for window frames, drop shadows, cloaking, and extended frame bounds.

[^sta]: STA (Single-Threaded Apartment) is a Windows COM threading model requiring objects such as ActiveX controls to run and receive callbacks on one dedicated thread pumping a Win32 message loop.

[^com]: COM (Component Object Model) is Microsoft's binary interface standard used to configure and control `mstscax.dll` in Native AOT code.

[^rdpeudp]: RDPEUDP (Remote Desktop Protocol UDP Transport Extension) is an optional UDP transport layer for RDP that Sandvisor disables on both host and guest over TCP-only HvSocket.

[^pdu]: PDU (Protocol Data Unit) is a structured protocol message exchanged between an RDP client and server, such as multi-transport, display mode-set, or server redirection requests.

[^pnp]: PnP (Plug and Play) is the Windows kernel device management subsystem that enumerates hardware and virtual devices, loads drivers, and tracks device health codes.

[^dpi]: DPI (Dots Per Inch) measures display pixel density and determines Windows monitor scaling percentages (such as 100%, 150%, or 200%).

[^rdpidd]: `RdpIdd.dll` is the Windows Remote Desktop Indirect Display Driver inside the guest responsible for rendering virtual display outputs for RDP and RAIL sessions.

[^aot]: Native AOT (Ahead-of-Time compilation) compiles .NET 10 binaries into standalone native machine code with no runtime JIT compiler or preinstalled .NET runtime.

[^dip]: DIP (Device-Independent Pixel) is a DPI-normalized logical pixel unit equal to one physical pixel at 96 DPI (100% scaling).

[^uac]: UAC (User Account Control) is the Windows elevation mechanism displaying `consent.exe` approval dialogs before granting administrative privileges.

[^jobobject]: A Windows Job Object is a kernel container grouping processes and their descendants so Sandvisor can track process tree lifetimes and terminate helper trees deterministically.

[^warp]: WARP (Windows Advanced Rasterization Platform) is Microsoft's built-in CPU-based Direct3D software rasterizer used whenever hardware GPU-PV acceleration is disabled or unavailable.

[^dpapi]: DPAPI (Data Protection API) is the built-in Windows encryption service used with local-machine scope to protect credentials and `.vmrs.key` session keys.

[^avc444]: H.264 AVC 444 is a full-chroma 4:4:4 video encoding mode in RDPEGFX that preserves color precision at single-pixel text edges.

[^appx]: AppX is the modern packaged application format used by built-in Windows 11 inbox applications that register during a user's first interactive logon.

[^wts]: WTS (Windows Terminal Services) is the Windows session management subsystem tracking interactive console, Remote Desktop, active, and `WTSDisconnected` user sessions.

[^oobe]: OOBE (Out-of-Box Experience) is the Windows first-boot specialization phase that finalizes system hives, local accounts, and initial OS configuration.

[^dekker]: A Dekker memory-barrier protocol is a lock-free two-sided synchronization pattern using atomic writes, full StoreLoad memory barriers, and cross-reads so two concurrent actors cannot both miss each other's state transition.

[^il]: Integrity Level (IL) is the Windows Mandatory Integrity Control tier assigned to process tokens (such as Medium IL for standard desktop apps and High IL for elevated administrator processes) to block lower-privilege tampering.

[^vrd]: VRD (Virtual Render Device, installed via `vrd.inf`) is the paravirtualized graphics adapter presented inside a GPU-PV guest to forward Direct3D and video work to the host GPU.

[^vhdx]: VHDX (Virtual Hard Disk v2) is Microsoft's native virtual disk format supporting dynamic expansion and Copy-on-Write differencing chains.

[^plan9]: Plan 9 (9P) is the virtual filesystem protocol exposed by HCS over HvSocket for sharing host directories into virtual machines without network ports.

[^hcs]: HCS (Host Compute System) is Microsoft's declarative Windows virtualization API used to create, pause, resume, hot-plug, and save virtual machines.

[^inf]: INF (Setup Information File) is the standard Windows driver manifest describing driver binaries, extension packages, and system copy rules inside the Windows DriverStore.

[^sha256]: SHA-256 is a cryptographic hash algorithm used to name immutable GPU driver caches by content and verify binary integrity.

[^gpt]: GPT (GUID Partition Table) is the modern UEFI partition table format supporting per-partition no-drive-letter (`NO_DRIVE_LETTER`) and read-only attributes.

[^acl]: ACL (Access Control List) is an ordered rule set defining which user accounts, system services, or sandbox identities may read, execute, or write a filesystem or kernel object.

[^appcontainer]: AppContainer (`S-1-15-2-1`) and Low Privilege AppContainer (`S-1-15-2-2`) are restricted Windows sandbox identities used by modern browser GPU processes when loading display driver libraries.

[^cow]: Copy-on-Write (CoW) is a virtual storage mechanism in which a thin child disk reads shared blocks from a read-only parent disk and stores only new writes locally.

[^scsi]: SCSI (Small Computer System Interface) is the virtual storage controller interface used by Generation 2 Hyper-V and HCS virtual machines.

[^lun]: LUN (Logical Unit Number) identifies a disk slot on a virtual SCSI controller; Sandvisor attaches the OS disk on LUN 0 and optional GPU driver leaves on LUN 1.

[^winfsp]: WinFsp (Windows File System Proxy) is a user-mode filesystem framework required for guest Plan 9 mounts, avoided by Sandvisor's native kernel NTFS LUN 1 GPU driver mount.

[^modernstandby]: Modern Standby is the connected low-power sleep model on modern Windows 11 laptops that sends suspend and resume power events to background system services.
