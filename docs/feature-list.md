**English** | [简体中文](feature-list.zh-CN.md)

# Sandvisor feature catalog and user stories

Version: 1.3
Architecture reference: [docs/architecture.md](architecture.md)

## 1. Product experience principles

Most people open a desktop sandbox with a direct goal: run an untrusted program, installer, kernel driver, archive, or folder inside a complete Windows environment, observe what it does, and decide whether to discard everything on close or keep the workspace for later. Traditional virtualization tools expose virtual switches, differencing disks, and hardware tuning on the first screen, forcing users through lengthy setup dialogs before they can launch a single file.

Sandvisor opens directly into a side-by-side Quick Launch view built around everyday intent. The left panel holds a recessed drag-and-drop area, while the right panel aligns five core launch controls beside it (launch target, file handling, post-close handling, network access, and software template) separated by a subtle divider from per-launch overrides for clipboard direction, behavior monitoring, and opt-in GPU acceleration. Users can drop a file or folder and start working in seconds, or open the Launch Options dialog to review target and per-item file handling rules. Deeper customization and analysis tools live inside the pure-navigation collapsible Mica left rail across Sandboxes, Templates, Base Images, Behavior Inspector, Activity Log, and sticky-search Settings, while an adaptive top-bar status trigger surfaces standby readiness, background tasks, and automatic updates in a compact popover without cluttering the workspace. Closing the window exits the graphical UI process completely into a lightweight Win32 tray host that consumes minimal memory while keeping active sandbox windows running.

## 2. Complete feature catalog

Table 1 organizes all 52 capabilities delivered in Sandvisor across eight functional areas.

Table 1: Sandvisor feature catalog

| ID | Area | Capability | User benefit |
| :--- | :--- | :--- | :--- |
| F-01 | Quick launch and drop | Side-by-side home drop zone | Drop single or multiple apps, installers, documents, and folders, or use file pickers and `Ctrl+V` paste |
| F-02 | Quick launch and drop | Isolated copy and flexible host file or folder mapping | Supports isolated file and recursive directory copy over authenticated HvSocket[^hvsocket] with live cancellable progress, read-only single-file and multi-file mapping over an authenticated virtual Plan 9[^plan9] share, read-only folder mapping, and confirmation-gated read-write folder mapping with sensitive system path protection |
| F-03 | Quick launch and drop | Universal file and shell verb launch | Opens archives, MSIX[^msix] packages, office documents, and folders through system shell associations with full activity tracking |
| F-04 | Quick launch and drop | Launch intent controls, Launch Options modal, and quick overrides | Switches target sandbox, file handling (Auto, Isolated copy, Read-only share, or one-shot Read-write share), auto-clean or keep data, network policy, and software template in compact rows, plus per-launch overrides for clipboard, UAC-free behavior monitoring, and opt-in GPU acceleration, and a Launch Options modal with per-item handling overrides and native Windows Explorer item icons |
| F-05 | Quick launch and drop | Direct drop onto recent and active sandboxes | Lists frequent and running sandboxes on the home screen; drop files onto any row to open them inside that sandbox or jump straight to inspection |
| F-06 | Quick launch and drop | Guidance for host-installed software | Detects executables dropped from the host's installed programs folder, explains cross-system dependency limits, and guides users toward running the installer |
| F-07 | Quick launch and drop | GPU-ready zero-idle-CPU background standby | Maintains a paused standby instance with event-driven exit tracking and optional pre-staged LUN 1 GPU drivers holding zero VRAM while idle, paired with bounded retry backoff, amber top-bar failure visibility, and automatic post-exit recovery |
| F-08 | Context menu integration | Selection-aware Windows 11 File Explorer menu | Integrates into the primary Windows 11 File Explorer right-click menu via a signed native sparse package shell extension, dynamically adapting actions and counts for single-file, multi-file, folder, and mixed selections (supporting isolated copy, read-only mapping, and Launch Options without exposing one-click read-write access), transferring large selections via paths files, and releasing `dllhost.exe` locks via Restart Manager[^restartmgr] during maintenance |
| F-09 | Context menu integration | Silent launch and cancellable Win11 progress notifications | Runs context-menu launches silently when the main window is closed or unfocused, updating inbox WinRT[^winrt] progress bars in place across launch and directory copy stages with in-toast cancellation, in-app Continue in background controls, and automatic toast suppression once a sandbox window takes focus |
| F-10 | Seamless windows and UAC[^uac] | Isolated per-sandbox native windows | Projects individual sandboxed apps onto the host desktop as native top-level windows using RDP RAIL[^rail] inside a dedicated cloaked Win32 worker process |
| F-11 | Seamless windows and UAC | Network-independent display transport | Carries encrypted display surfaces and input over mutually authenticated VMBus[^vmbus] HvSocket so completely offline sandboxes render smoothly |
| F-12 | Seamless windows and UAC | Multi-app concurrency and high-DPI scaling | Opens additional programs inside a running sandbox over the existing session with multi-monitor dragging, Alt+Tab, and exact mixed-DPI scaling without spurious scrollbars |
| F-13 | Seamless windows and UAC | Anti-spoofing DWM[^dwm] security borders and title prefixes | Draws custom color-coded borders tightly aligned to every tracked application and sized untitled tool window with exact system-helper exemptions and sandbox title prefixes |
| F-14 | Seamless windows and UAC | Projected UAC elevation prompts and hardened tracking | Displays sandbox administrator elevation dialogs on the host desktop with matching borders while tracking elevated child trees over a session-owned, image-verified internal pipe |
| F-15 | Seamless windows and UAC | Shared-folder elevation compatibility | Mounts shared folders as canonical volumes via the Windows Mount Manager[^mountmgr] so installers inside shared folders pass UAC signature verification |
| F-16 | Core virtualization and lifecycle | Complete Windows environment (user-mode and kernel-mode) | Runs a full independent Windows 11 kernel per sandbox over hardware virtualization, supporting everyday desktop apps, Windows services, and kernel-mode drivers with zero custom host drivers |
| F-17 | Core virtualization and lifecycle | Three-signal exit detection and auto-cleanup | Tracks standard Job Objects[^jobobject], privileged Job Objects, and user windows together, shutting down cleanly and deleting ephemeral LUN 0 and LUN 1 VHDX[^vhdx] disks on exit |
| F-18 | Core virtualization and lifecycle | Persistent workspaces and offline compaction | Saves installed software, settings, and files cleanly on shutdown and reclaims deleted-file disk blocks through powered-off compaction |
| F-19 | Core virtualization and lifecycle | One-click snapshots and fast rollback | Freezes read-only restore points before risky changes and rolls a persistent sandbox back within seconds |
| F-20 | Core virtualization and lifecycle | Saved memory resume with DPAPI keys and safe fallback | Resumes eligible persistent sandboxes rapidly from `.vmrs` memory states paired with DPAPI-protected session keys, invalidating both cleanly whenever upgrades, snapshots, GPU-PV, Plan 9, or hardware edits occur |
| F-21 | Core virtualization and lifecycle | Live configuration and temporary session mounts | Updates security border color, behavior monitoring, compatible NAT allowlist rules, target host VPN adapter selection, live Offline and VPN Tunnel toggling, persistent shared folders or read-only files, and temporary session mounts (with one-click read-only unmount and two-step read-write unmount confirmation) without restarting |
| F-22 | Core virtualization and lifecycle | Guest virtual memory commit protection | Configures a dedicated guest paging range during template specialization to prevent commit exhaustion crashes under host memory overcommit |
| F-23 | Core virtualization and lifecycle | Authenticated guest agent resilience and recovery | Reloads the volatile per-boot session key to reconnect automatically over authenticated HvSocket after agent restarts; surfaces amber unresponsive indicators across Home, Sandboxes, and Inspector with one-click Restart and Force Stop recovery |
| F-24 | Behavior inspection | OS-level behavior monitoring | Captures process, file, registry persistence, and DNS-resolved network activity directly through kernel-filtered ETW[^etw] inside the sandbox |
| F-25 | Behavior inspection | Cross-process attribution badges | Uses 64-bit process start keys to avoid PID reuse confusion and flags remote threads, spoofed parents, WMI, services, scheduled tasks, and shell launches |
| F-26 | Behavior inspection | Interactive Behavior Graph canvas | Maps relationships across processes, files, registry entries, and domains with collision-avoidance layout, drag-vs-click threshold protection, smooth pan and zoom, unfocused animation pause, and type filters |
| F-27 | Behavior inspection | Collapsible Process Tree with validated native icons | Draws true parent-child hierarchy connectors with PNG-validated native executable icons, collapsed descendant counts, and a synchronized forensic detail drawer |
| F-28 | Behavior inspection | Single-column and global AND/OR filtering | Supports column-header filter popups and a global multi-condition query builder with removable chips, presets, compile-time allowlists, and parameterized paged queries |
| F-29 | Behavior inspection | Bounded offline VHDX diff, Artifact export, and memory dumps | Runs sequential read-only disk diffing with symlink, sparse-file, directory, time, and SHA-256[^sha256] hash budgets, exports bounded ZIP Artifacts under caller impersonation, captures memory dumps, and evicts idle SQLite[^sqlite] connections automatically |
| F-30 | Images, templates, graphics, and network | Pure immutable Windows 11 base images | Builds, compacts, and locks a pure read-only Windows 11 OS disk from an official ISO independently of templates, avoiding ISO re-imports across routine updates |
| F-31 | Images, templates, graphics, and network | Randomized software templates and outdated lockout | Provisions each template asynchronously with randomized guest paths and bundled, SHA-256 verified WinFsp[^winfsp] and VPN tunnel runtimes, auto-finalizes read-only, supports writable maintenance, and enforces two-tier outdated lockout with read-only telemetry preservation |
| F-32 | Images, templates, graphics, and network | Opt-in hybrid GPU-PV[^gpupv] hardware acceleration | Delivers host GPU drivers via a content-addressed read-only NTFS cache VHDX and per-VM LUN 1 differencing leaf mounted natively at `HostDriverStore`, hot-plugs via HCS list mode with single Code 43 recycle, defaults OFF with adaptive 0 / 1 / 2+ GPU controls, and degrades cleanly to software rendering |
| F-33 | Images, templates, graphics, and network | Offline and crash-surviving Internet Only isolation | Supports adapter-free Offline sandboxes or default Internet Only combining HCN[^hcn] VFP virtual switch ACLs (blocking host IPv6, IPv6 ULA, NAT64, and private switch destinations) with static IPv4 kernel WFP[^wfp] rules that survive service crashes, block host IPv4, RFC 1918, CGNAT[^cgnat], and peer sandboxes, and refresh automatically when host IPs change |
| F-34 | Images, templates, graphics, and network | Hardened Host VPN Virtual Adapter Tunnel | Routes all sandbox traffic through a chosen host VPN TUN[^tun] adapter with automatic kill-switch, RFC 1035 DNS validation and anti-spoofing, IPv6 non-VPN prefix and NAT64 leak blocking, zeroed SOCKS5 bind privacy, mux memory/stream caps, live adapter switching, and live Offline toggling |
| F-35 | Images, templates, graphics, and network | Local Network Bridge and Custom NAT modes | Provides Layer 2 Local Network Bridge to a physical network card with explicit risk warnings for lab testing, or Custom NAT allowlists permitting specific host proxy ports or internal test servers on demand |
| F-36 | Images, templates, graphics, and network | Per-sandbox compute, peripheral, and native clipboard isolation | Customizes CPU cores, memory limits, audio, microphone, printers, COM ports, shared folders, and clipboard mode independently per sandbox, applying native guest `SCClipLevel` blocking for host-to-sandbox-only clipboard and disabling unneeded RDP redirection channels |
| F-37 | Host security and isolation | Signed releases and offline client verification | Signs host binaries, the Windows 11 shell extension MSIX package, and the standalone installer with Authenticode[^authenticode] and RFC 3161[^rfc3161] timestamps; verifies caller signatures and install-directory location offline while letting unsigned local dev builds run freely |
| F-38 | Host security and isolation | Per-user isolation, on-demand UAC leases, and caller-impersonated I/O | Restricts standard users to their own sandboxes while keeping drag-and-drop unblocked; requires process-bound memory-only UAC leases for machine-wide actions, enforces caller-impersonated file access and Plan 9[^plan9] runtime identity binding, and locks host data directories to LocalSystem and Administrators |
| F-39 | Host security and isolation | Per-boot mutual HvSocket auth and guest hardening | Authenticates every Control, VPN, and RDP HvSocket connection with per-boot `SVA1` HMAC-SHA256 handshakes, binds guest listeners strictly to the parent partition, removes user SIDs from HCS HvSocket descriptors, locks guest binary directories, and enforces anti-TOCTOU hot-updates |
| F-40 | Desktop shell, diagnostics, and updates | Modular `Sandvisor.UI` Fluent shell with Mica[^mica] rail | Renders Windows 11 Fluent[^fluent] styling with Lucide outline icons and a pure-navigation collapsible Mica left sidebar rail featuring grayscale text antialiasing, solid fallback, and a live Settings Mica toggle |
| F-41 | Desktop shell, diagnostics, and updates | Adaptive top-bar status and update popover | Surfaces global status through a quiet top-bar trigger (Activity icon with status dot, `CircleArrowUp` icon transform when an update is ready, or auto-expanding pill on busy, warning, or offline states) opening a compact floating status popover |
| F-42 | Desktop shell, diagnostics, and updates | Thin Win32 tray host, status flyout, and zero-idle footprint | Runs a zero-Avalonia native Win32 tray host with DWM rounded popup menus and a hover or click-pinned status flyout (inspecting running sandboxes to open new windows, pause and save state, restart, or stop them directly without launching UI) alongside an on-demand `--ui` process that exits completely on close, paired with a hardened random-GUID bridge pipe, lazy view unmounting, visibility-gated animations, adaptive polling, and pooled Named Pipe clients |
| F-43 | Desktop shell, diagnostics, and updates | Non-blocking setup, decoupled onboarding, and sticky Settings search | Allows installation on Windows 11 Home and Pro without requiring Virtual Machine Platform beforehand, guides one-click in-app virtualization enablement with graceful restart or BIOS instructions, handles unsupported Windows versions cleanly without background residency, guides ISO selection, independent Base Image creation, and independent Software Template creation with smart Skip routing, and provides a sticky `Ctrl+F` multi-term search bar across all Settings sections |
| F-44 | Desktop shell, diagnostics, and updates | Multi-component rolling diagnostics and Windows Event Logs | Records separated machine-wide (`service`, `setup`, `guest`) and per-user (`tray`, `ui`, `rail-worker`, `cli`, `shellext`) rolling logs with 5-second deduplication, live Standard or Debug switching, 1 MiB budgeted guest ring buffers, and bounded 7-channel 48-hour Windows Event Log collection |
| F-45 | Desktop shell, diagnostics, and updates | Ephemeral HMAC-redacted online and offline diagnostic bundles | Exports support ZIP archives from Settings or `sandvisor export-diagnostics`, scrubbing secrets and mapping personal usernames, hostnames, emails, and SIDs to correlation-preserving ephemeral HMAC pseudonyms with automatic offline client fallback |
| F-46 | Desktop shell, diagnostics, and updates | Four UI languages with BCP-47[^bcp47] fallback | Provides full localization in English (`en-US`), Simplified Chinese (`zh-CN`), Traditional Chinese (`zh-TW`), and Japanese (`ja-JP`) across desktop views, shell menus, installer screens, and service messages with instant switching |
| F-47 | Desktop shell, diagnostics, and updates | In-app Third-Party Licenses viewer and compact About links | Displays complete open-source license notices for bundled host libraries and guest runtimes alongside concise release and repository links under Settings -> About |
| F-48 | Desktop shell, diagnostics, and updates | Dual-channel verified automatic updates and compact updater | Checks Stable and Pre-release GitHub Pages feeds using SemVer[^semver] 2.0.0 and ETags, pauses background downloads on metered networks, verifies Authenticode, RFC 3161, publisher pinning, and PE anti-downgrade over locked handles into sibling `SandvisorUpdates` staging, enforces running-sandbox and compatibility safety gates, and upgrades via a compact `--update` progress window |
| F-49 | Desktop shell, diagnostics, and updates | Rollback-safe upgrades and automatic HvSocket runtime updates | Hardens installer DLL search paths and admin-only instance locks, preserves shortcut and context-menu opt-outs, backs up host binaries with automatic rollback, keeps Tier 0 base images immutable, and deploys guest agent and VPN runtime updates automatically over HvSocket |
| F-50 | Automation & AI integration | Full-featured `sandvisor` CLI with JSON output, UAC elevation, and AI Agent Skills | Provides a Native AOT English CLI (`sandvisor`, with `sandvisor-cli` preserved as a compatibility alias) covering sandboxes, snapshots, networking and NAT ACLs, behavior telemetry and Artifact extraction, templates, base images, host doctor/remediation, settings, diagnostics, updates, and context menu management with versioned `--json` envelopes, deterministic exit codes, on-demand PID-bound UAC leases, and built-in `agentskills.io` skill retrieval (`sandvisor skill show`) and one-click installation via Settings -> Integrations or `sandvisor skill install` for Claude Code, Cursor, OpenAI Codex, GitHub Copilot, Google Antigravity, Gemini CLI, OpenCode, Devin, OpenClaw, Cline, Kilo Code, Kiro, Trae, and the cross-agent `.agents` standard |
| F-51 | Automation & AI integration | Headless sandbox command execution, background jobs, and bidirectional file copy | Runs foreground streaming or detached background commands (`sandvisor exec`, `sandbox job list/status/wait/kill`) and bidirectional Host <-> Sandbox file/directory transfers (`sandvisor cp`) directly over mutually authenticated HvSocket without requiring GUI or RDP sessions, with per-execution Job Object containment, guest Medium/High Integrity control, caller-impersonated no-reparse path hardening, and one-shot `--ephemeral` automation |
| F-52 | Automation & AI integration | Multi-sandbox GUI inspection and automation | Inspects Windows UI Automation trees, captures annotated screenshots, manages windows, launches apps, waits for UI conditions, and drives mouse/keyboard input inside one or more running interactive sandboxes concurrently (`sandvisor gui ...`) while the user watches live in RAIL windows, without hijacking the host cursor or disconnecting RDP |

## 3. End-to-end user stories

Eight everyday scenarios show how the capabilities in Table 1 work together in practice. Figure 1 summarizes the primary user path across these workflows.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    U["1. Receive file, installer, or folder"] --> E1["2. Drop on home zone or Ctrl+V"]
    U --> E2["2. Right-click in File Explorer"]
    U --> E3["2. Drop onto an existing sandbox row"]
    E1 --> C["3. Confirm options or quick overrides"]
    E2 --> C
    E3 --> R["4. Use bordered native windows, Inspector, or updates"]
    C --> R
    R --> D1["5. Close all windows to auto-clean ephemeral disk"]
    R --> D2["5. Close all windows to preserve persistent workspace"]
```

Figure 1 outlines the five-step desktop workflow:

1. A user downloads an archive or installer from the web, receives an unverified email attachment, or opens a long-running isolated workspace.
2. The user starts the task through the most convenient entry point: dragging onto the Quick Launch drop zone, selecting an item from the Windows 11 File Explorer right-click menu, or dropping files directly onto a frequent or running sandbox row.
3. For general launches, the user keeps safe defaults (auto-clean on exit, internet-only isolation, clean template, GPU acceleration off) or flips per-launch overrides for clipboard, behavior monitoring, or GPU acceleration right beside the drop well; single files copy into isolated sandbox storage while folders mount read-only.
4. The sandbox opens within seconds, displaying the target application and any UAC elevation prompts as native top-level windows wrapped in anti-spoofing color-coded security borders. While running, the user can adjust live settings, review activity in the Behavior Inspector, or close the management window to free UI memory while active sandbox windows stay open.
5. After the user closes the last window and all background child processes exit, Sandvisor finishes automatically by deleting the temporary differencing disks for ephemeral runs or saving the persistent workspace and behavior database.

### Story 1: Try an unverified utility once and leave zero trace

Lin finds a free unsigned PDF batch-renaming tool distributed as a ZIP archive by an independent developer. He wants to rename a batch of scanned receipts without risking background installers or unwanted changes on his primary computer, yet setting up a full manual virtual machine feels too heavy for a five-minute task.

He opens Sandvisor and sees the Quick Launch screen. The quiet status trigger in the top bar confirms that the background standby instance is ready, and the horizontal option rows sit on New, Auto-clean, Internet, and Clean System with GPU acceleration off. Without changing a single setting, he drops the archive into the recessed drop zone.

Within a couple of seconds, the archive copies over authenticated HvSocket strictly into that sandbox's private storage and opens through the guest system shell. Lin extracts and runs the renaming utility. A thin blue security border wraps the native application window, and the title bar displays the temporary sandbox identifier. He adds a temporary writable output folder inside the running sandbox's details view, exports his renamed PDFs, and closes both the utility and the Sandvisor window. Once the three-signal monitor confirms that the application and every child process have exited, Sandvisor shuts down the virtual machine and deletes the temporary differencing disk, leaving only the thin Win32 tray host idle in the background and his host system completely untouched.

### Story 2: Review an unfamiliar code repository while protecting host credentials

Zhou works as a full-stack developer who regularly audits third-party pull requests and external front-end repositories. Installing project dependencies triggers third-party post-install scripts, while his workstation holds SSH keys, cloud access tokens, Tailscale mesh routes, and corporate intranet credentials.

After downloading the repository folder, Zhou right-clicks it in Windows 11 File Explorer, opens the primary top-level Sandvisor menu, selects Run in Ephemeral Sandbox, and picks his preconfigured Developer Tools template. Even though the Sandvisor management window is closed and only the thin Win32 tray host is running, the launch proceeds silently with zero console flash and updates an inbox Windows 11 progress notification across each stage until the editor window takes foreground focus. Sandvisor mounts the source folder read-only over Plan 9 and the Windows Mount Manager under Zhou's own Windows caller identity, then opens native color-bordered terminal and editor windows on his desktop.

He runs package installation and test suites safely inside the isolated windows. If a malicious dependency attempts to probe host proxy ports, corporate private subnets, Tailscale CGNAT addresses, or IPv6 local prefixes, the HCN VFP virtual switch ACLs and crash-surviving static kernel WFP filters drop the packets before network address translation. Midway through debugging, Zhou needs to reach one internal staging endpoint, so he adds a single allowlist rule in the running sandbox's network tab; the policy takes effect immediately without restarting. When testing ends, he closes the editor and terminal, and Sandvisor deletes hundreds of megabytes of temporary dependency caches automatically.

### Story 3: Keep background commercial clients persistent and update effortlessly

Chen handles monthly financial reconciliation and must run several corporate banking helpers alongside a legacy tax-invoicing client that installs kernel-mode security drivers and requires administrator privileges during setup. Installing these tools directly on her work laptop leaves persistent drivers and background services running at startup.

On the Sandvisor Quick Launch screen, she switches After closing to Keep data, creates a persistent sandbox named Finance and Banking, and drops each installer in turn. Because each sandbox runs a complete Windows environment with its own isolated kernel, both user-mode banking apps and their kernel-mode security plugins install and run normally while leaving her host kernel untouched. When an installer requests administrator permissions, Sandvisor projects the UAC elevation dialog straight onto her desktop inside the same color-coded security border. After verifying every client works properly, she opens the Snapshots tab and saves a clean read-only restore point.

Months later, a mandatory security plugin update breaks the invoicing app; she rolls back to her clean snapshot in seconds and finishes her filing on time. When a newer signed release of Sandvisor arrives on the Stable channel, the background tray host verifies its Authenticode signature, RFC 3161 timestamp, and SHA-256 hash automatically and transforms the top-bar status icon into a blue update-ready badge. Chen clicks Restart to update, confirms no running sandboxes will be disrupted, approves one UAC prompt, and watches the compact update progress window complete an atomic upgrade in seconds while keeping her base image, templates, persistent financial sandbox, and snapshots intact.

### Story 4: Inspect suspicious email attachments completely offline

Wu works in legal compliance and frequently checks external contract drafts and spreadsheets containing macro scripts. His primary concern is a malicious macro silently exfiltrating document contents or downloading a second-stage payload as soon as the file opens.

Upon receiving a questionable spreadsheet attachment, Wu opens Sandvisor, switches Network to Offline, sets Clipboard to Host to sandbox only right inside the Quick Launch panel, and drops the file onto the drop zone. Sandvisor starts a virtual machine with no virtual network adapter attached, copies the spreadsheet into isolated storage, and launches the office suite through system file associations. Display surfaces travel over mutually authenticated VMBus HvSocket directly, so the spreadsheet renders crisply on his primary monitor with zero network connectivity.

Throughout his review, the color security border reminds him that the document lives inside an offline boundary, and the native guest clipboard policy blocks the sandbox from copying anything back to his host clipboard. Once he closes the spreadsheet, Sandvisor deletes the entire temporary sandbox along with any macro payloads.

### Story 5: Share one base image across templates and opt into GPU acceleration per sandbox

Su splits her workday between reviewing 3D CAD assets and testing everyday utilities. She wants separate environments for browsing external files and running graphics tools without filling her laptop's solid-state drive.

During decoupled first-run onboarding, she approves a single on-demand UAC session lease from her standard user account, imports an official Windows 11 Pro ISO once to build a pure immutable read-only base image, and then creates two software templates named Clean Browsing and Graphics Toolkit independently. Each template provisions its own randomized guest components asynchronously and auto-finalizes read-only so both share the underlying operating system disk and consume only incremental space. For her Graphics Toolkit persistent sandbox, she enables GPU acceleration in its Compute tab (or toggles the opt-in GPU switch on Quick Launch for quick tests). Sandvisor stages her laptop's host GPU drivers through a content-addressed read-only cache VHDX and a per-VM LUN 1 differencing disk mounted natively inside the guest, then hot-plugs GPU-PV so 3D previews accelerate on her physical graphics hardware.

Later that afternoon, while viewing a model inside Graphics Toolkit, a colleague sends a supplementary asset file. Su drops the new file directly onto the active Graphics Toolkit row on Home. Sandvisor reuses the existing RAIL session and opens a second matching color-bordered application window immediately across her dual monitors.

### Story 6: Clear guidance when a new user drops a host-installed program

Wang is using hardware-virtualized desktop sandboxing for the first time. Right after installing Sandvisor, he tries to test a large commercial video editor already installed on his host computer by dragging its main executable from the host's installed programs folder into the drop zone.

Sandvisor recognizes that the path comes from the host's installed programs folder and shows a clear, brief prompt explaining that installed software depends on host registry entries and shared libraries absent inside an isolated virtual machine. The prompt gives him two direct actions: try launching it anyway, or drop the original setup installer to install it cleanly inside a persistent sandbox. Wang drops the original installer instead, builds a clean workspace, and uses the sticky `Ctrl+F` search bar in Settings to explore defaults and open the Third-Party Licenses viewer without hunting through nested menus.

### Story 7: Investigate a suspicious installer with OS-level behavior inspection and redacted diagnostics

Zhao is a security analyst who evaluates unfamiliar installers regularly and wants full visibility into spawned processes, dropped Artifacts, startup persistence keys, and outbound domain lookups without sifting through scattered raw log files.

After receiving a suspicious setup package, Zhao flips the Behavior monitoring quick toggle on Quick Launch without needing elevation, switches the running sandbox's border to a distinct alert color, and drops the sample in. He switches to the Behavior Inspector in the Mica navigation rail as the installer executes. Kernel-filtered ETW collection captures every stage as the installer extracts a helper script, schedules a hidden background task, and writes an auto-start registry value. Even if a hostile sample restarts the guest agent or embeds malformed process icons, the agent reloads its volatile session key to reconnect over authenticated HvSocket automatically, while PNG header validation rejects malformed icons before they reach the UI.

In the Behavior Graph tab, dragging nodes repositions the layout without accidentally opening the side drawer, while clicking opens detailed command lines and provenance badges. Switching to the Process Tree tab shows the hidden task process accurately anchored via 64-bit process start keys with its validated native icon and Scheduled Task badge. Zhao combines global AND rules to isolate persistence registry changes and external domains, captures a bounded full memory dump with one click, and after shutdown runs bounded sequential offline VHDX verification to hash created Artifacts and export two samples as a ZIP archive. Whenever he files an upstream bug report, he clicks Export Diagnostics in Settings (or runs `sandvisor export-diagnostics`) to produce a single redacted archive covering service, UI, guest, and Windows Event Logs with personal usernames and hostnames replaced by consistent ephemeral pseudonyms.

### Story 8: Route an isolated sandbox through a host VPN virtual adapter

Gao works remotely across regional environments and needs to test an untrusted desktop client over a WireGuard or corporate VPN connection running on his workstation. He wants every connection and DNS lookup from that sandbox to exit exclusively through the VPN, with zero access to his host machine, local IPv6 prefixes, or home router, and immediate cutoff if the VPN drops.

In the Sandvisor network tab, Gao selects VPN Tunnel and picks his active WireGuard virtual adapter from the detected host adapter list. Sandvisor starts the sandbox with no Hyper-V virtual network card attached and routes all guest traffic through an authenticated, credit-controlled tunnel bound directly to that VPN adapter. Direct DNS queries are validated against RFC 1035 framing and forwarded strictly through the VPN adapter without leaking to his physical ISP resolver, host VPN bind addresses remain hidden, and IPv6 traffic stays blocked whenever the VPN adapter lacks IPv6 or targets non-VPN local prefixes. Halfway through testing, Gao switches to his Clash TUN adapter live without restarting the sandbox. When his VPN disconnects briefly during a meeting, the automatic kill-switch blocks all sandbox traffic immediately and alerts him in the interface, preventing any packets from falling back to his physical network. Later, while inspecting downloaded files, he toggles the running sandbox directly to Offline with one click.

Table 2 maps each user story to the feature IDs in Table 1.

Table 2: User stories and feature coverage

| User story | Representative persona | Covered feature IDs |
| :--- | :--- | :--- |
| Story 1: Try an unverified utility once | Everyday desktop user | F-01, F-02, F-03, F-04, F-07, F-10, F-13, F-17, F-21, F-41, F-42 |
| Story 2: Audit an unfamiliar code repository | Software developer | F-08, F-09, F-15, F-17, F-21, F-31, F-33, F-35, F-38, F-42 |
| Story 3: Persistent banking clients and auto-updates | Finance and office user | F-04, F-05, F-10, F-14, F-16, F-18, F-19, F-20, F-37, F-41, F-48, F-49 |
| Story 4: Inspect suspicious attachments offline | Legal and compliance reviewer | F-01, F-02, F-03, F-04, F-11, F-13, F-17, F-33, F-36, F-39 |
| Story 5: Multi-template reuse and opt-in GPU-PV | Designer and multitasker | F-05, F-12, F-22, F-30, F-31, F-32, F-38, F-43 |
| Story 6: Guidance for host-installed software | First-time sandbox user | F-01, F-06, F-18, F-40, F-43, F-46, F-47 |
| Story 7: Behavior inspection and redacted diagnostics | Security analyst | F-04, F-17, F-21, F-23, F-24, F-25, F-26, F-27, F-28, F-29, F-39, F-44, F-45 |
| Story 8: Route an isolated sandbox through a host VPN | Remote tester and privacy user | F-04, F-11, F-16, F-21, F-30, F-34, F-39, F-44, F-49 |

## Terminology notes

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream channel running over the Hyper-V VMBus that transfers display streams, files, control commands, VPN tunnel traffic, and behavior events between the host and sandbox without requiring a virtual network adapter or TCP/IP.

[^msix]: MSIX is Microsoft's modern Windows application package format, supporting managed app installation as well as sparse packages for registering native Windows 11 top-level File Explorer context menus.

[^restartmgr]: Windows Restart Manager is a built-in operating system service that identifies processes holding locks on files targeted for replacement or removal, allowing upgrades and uninstalls to release shell extension surrogate processes cleanly without rebooting.

[^winrt]: WinRT (Windows Runtime) is Microsoft's modern COM-based Windows API platform used directly via Native AOT bindings to drive native Windows 11 progress toast notifications without third-party dependencies.

[^uac]: UAC (User Account Control) is the Windows security elevation mechanism that prompts users to approve administrative actions before granting elevated privileges.

[^rail]: RAIL (Remote Applications Integrated Locally) is a Microsoft Remote Desktop extension that renders sandboxed applications and UAC elevation dialogs as individual native top-level windows on the host desktop.

[^vmbus]: VMBus is the Hyper-V high-speed synthetic memory bus connecting the host partition and isolated virtual machines for device I/O and HvSocket communication.

[^dwm]: DWM (Desktop Window Manager) is the Windows compositor responsible for rendering window frames, visual effects, rounded popup menus, and exact visible bounding boxes on the host desktop.

[^mountmgr]: Windows Mount Manager is the kernel subsystem that assigns persistent volume identities and canonical volume links, allowing installers inside shared folders to pass UAC signature verification.

[^jobobject]: A Job Object is a Windows kernel process container that automatically tracks a root application alongside every child process it spawns so Sandvisor knows accurately when an application has fully exited.

[^vhdx]: VHDX (Hyper-V Virtual Hard Disk v2) is the native Windows virtual disk format supporting Copy-on-Write differencing chains for minimal initial footprints, clean ephemeral deletion, per-VM LUN 1 driver caches, snapshots, offline compaction, and offline disk diffing.

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows kernel and system tracing framework used inside the sandbox to capture process, file, registry, and network activity directly at the operating system level.

[^sha256]: SHA-256 is a cryptographic hash algorithm used to fingerprint Artifacts during offline verification, address GPU driver cache disks, and validate binary integrity for bundled installers, signed automatic updates, and guest runtime updates.

[^sqlite]: SQLite is an embedded relational database engine that stores each sandbox's behavior events in a standalone local database file so historical telemetry remains queryable even after a sandbox stops or becomes outdated.

[^winfsp]: WinFsp (Windows File System Proxy) is a signed open-source user-mode filesystem framework bundled with the Sandvisor installer to mount Plan 9 shared folders cleanly inside Windows sandboxes without writing custom kernel drivers.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows display driver capability that shares physical host GPU rendering and hardware video encoding resources with virtual machines on an opt-in basis.

[^hcn]: HCN (Host Compute Network) is the built-in Windows virtual networking platform used to configure isolated virtual switches, network address translation gateways, and sandbox network endpoints.

[^wfp]: WFP (Windows Filtering Platform) is the built-in Windows host kernel packet filtering framework used in static session mode to block sandbox connections to the host, private local networks, CGNAT ranges, and peer sandboxes before address translation.

[^cgnat]: CGNAT (Carrier-Grade NAT, `100.64.0.0/10`) is a shared private address range used by ISPs and mesh VPN overlays such as Tailscale, blocked alongside RFC 1918 ranges in Internet Only mode.

[^tun]: TUN (Network Tunnel) is a Layer 3 virtual network interface that handles raw IP packets directly without Ethernet framing, used by VPN clients such as WireGuard, Clash/Mihomo, Tailscale, and OpenVPN.

[^authenticode]: Authenticode is Microsoft's digital signature format for Windows binaries and packages, allowing the operating system and Sandvisor's service to verify publisher identity and file integrity offline.

[^rfc3161]: RFC 3161 is the internet standard for trusted cryptographic timestamping, proving that a binary was signed while its code-signing certificate was valid so signatures stay verifiable after certificate expiration or renewal.

[^plan9]: Plan 9 (9P) is a lightweight network filesystem protocol used by Windows HCS to share selected host folders into isolated virtual machines while honoring the caller's Windows file permissions.

[^mica]: Mica is a dynamic Windows 11 backdrop material that blends the user's desktop wallpaper softly into the collapsible left navigation rail at low graphics overhead.

[^fluent]: Fluent Design System is Microsoft's Windows 11 desktop design language emphasizing clear visual hierarchy, adaptive light and dark themes, and responsive keyboard and mouse controls.

[^bcp47]: BCP-47 is the IETF standard for language and region tags (`en-US`, `zh-CN`, `zh-TW`, and `ja-JP`) used to match operating system locales and fall back predictably when a regional variant is missing.

[^semver]: SemVer (Semantic Versioning 2.0.0) is a structured versioning format used by Sandvisor's Stable and Pre-release update channels to compare releases unambiguously and prevent downgrades.
