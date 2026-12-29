**English** | [简体中文](feature-list.zh-CN.md)

# Sandvisor feature catalog and user stories

Version: 1.6
Architecture reference: [docs/architecture/README.md](architecture/README.md)

## 1. Product experience principles

Most people open a desktop sandbox with a clear goal. They want to run an untrusted program, installer, kernel driver, archive, or folder inside a real Windows environment. They watch what it does, then decide whether to discard everything on close or keep the workspace for later. Traditional virtualization tools bury daily tasks under virtual switches, virtual disk wizards, and nested desktop windows.

Sandvisor opens directly into a side-by-side Quick Launch screen built around user intent. A recessed drop zone sits on the left. Compact option rows sit on the right for launch target, file handling, post-close cleanup, network isolation, and software template. Quick per-launch switches below control clipboard direction, behavior monitoring, and opt-in GPU acceleration.

Users can drop a file or folder and launch in seconds. They can also open Launch Options to choose copy, read-only mapping, or read-write sharing per item. Deeper tools live in the collapsible Mica[^mica] left navigation rail across three groups: Workspace (Home, Apps, Sandboxes), Environment (Templates with the built-in Software Store, Base Images), and Records (Behavior Inspector, Activity Log), plus searchable Settings. Closing the window exits the graphical UI process into a quiet Win32 tray host while open sandbox windows keep running.

## 2. Complete feature catalog

Table 1 organizes all 60 user-facing capabilities across ten functional areas.

Table 1: Sandvisor feature catalog

| ID | Area | Capability | User benefit |
| :--- | :--- | :--- | :--- |
| F-01 | Quick launch and file delivery | Side-by-side drop zone and clipboard paste | Drop single or multiple apps, installers, documents, and folders, use pickers, or press `Ctrl+V` to launch |
| F-02 | Quick launch and file delivery | Isolated copy with live cancellable progress | Copies files and folders into private sandbox storage over authenticated HvSocket[^hvsocket] while streaming live cancellable progress |
| F-03 | Quick launch and file delivery | Single and multi-file read-only mapping | Maps selected files read-only via Virtual Plan 9[^plan9] without copying data or exposing sibling files in the parent folder |
| F-04 | Quick launch and file delivery | Read-only and confirmation-gated read-write folder sharing | Shares folders read-only by default or read-write after explicit confirmation, with sensitive system path protection |
| F-05 | Quick launch and file delivery | Launch Options modal and quick overrides | Customizes per-item file delivery with native Explorer icons, plus quick Home toggles for clipboard, behavior monitoring, and opt-in GPU acceleration |
| F-06 | Quick launch and file delivery | Universal file type and shell verb launch | Opens archives, MSIX[^msix] packages, office documents, scripts, and folders through Windows associations with full tracking |
| F-07 | Quick launch and file delivery | Direct drop onto recent and active sandboxes | Drop files onto any Home row to open additional items inside an existing sandbox or jump straight into inspection |
| F-08 | Quick launch and file delivery | Guidance for host-installed software | Detects executables dropped from the host's installed programs folder and guides users toward running the original setup installer |
| F-09 | Quick launch and file delivery | Three-tier startup acceleration and idle Warm Standby | Combines pure-Win32 headless RAIL[^rail] workers, template first-logon baking, and hidden-desktop pre-warming without startup popups; syncs per-user Warm Standby defaults while idling at 0% CPU and 0 VRAM across Modern Standby |
| F-10 | Context menu integration | Selection-aware Windows 11 File Explorer menu | Integrates into the top-level Windows 11 right-click menu via an isolated `ShellExt\` sparse package, adapting to single, multi-file, folder, and mixed selections |
| F-11 | Context menu integration | Real-time menu language sync and lock-free upgrades | Updates Explorer menu text immediately when UI language changes and uses Restart Manager[^restartmgr] to release only `dllhost.exe` during upgrades |
| F-12 | Context menu integration | Background launch with native Win11 progress notifications | Runs right-click launches in the background with in-place WinRT[^winrt] progress bars, cancellation, and automatic dismissal when the app window appears |
| F-13 | Seamless windows and UAC[^uac] | Isolated native windows and multi-instance apps | Projects guest apps as independent desktop windows using RDP[^rdp] RAIL, letting users run multiple isolated instances or accounts of the same app side by side |
| F-14 | Seamless windows and UAC | Network-independent display streaming | Streams encrypted window surfaces and input over HvSocket so completely offline sandboxes render smoothly |
| F-15 | Seamless windows and UAC | Paired High-DPI[^dpi] scaling and mouse-warp protection | Keeps text crisp across mixed-DPI monitors and blocks server-generated mouse warps so guest automation never hijacks the host cursor |
| F-16 | Seamless windows and UAC | Color-coded DWM[^dwm] security borders and title prefixes | Draws tight color-coded isolation frames around tracked apps and sized tool windows alongside sandbox title prefixes |
| F-17 | Seamless windows and UAC | Projected UAC prompts and shared-folder elevation | Displays sandbox elevation prompts on the host desktop with matching borders and mounts Plan 9 shares via Mount Manager[^mountmgr] so shared installers elevate properly |
| F-18 | Core virtualization and lifecycle | Full Windows 11 OS for apps and kernel drivers | Runs a complete isolated Windows 11 kernel per sandbox, supporting desktop apps, services, and kernel-mode drivers with no custom host drivers |
| F-19 | Core virtualization and lifecycle | Three-signal exit detection and auto-cleanup | Tracks standard Job Objects[^jobobject], privileged Job Objects, and user windows together (plus active headless execs) to remove ephemeral disks reliably |
| F-20 | Core virtualization and lifecycle | Persistent workspaces, snapshots, and compaction | Preserves long-lived workspaces across restarts, creates read-only snapshots for fast rollback, and compacts powered-off disks offline |
| F-21 | Core virtualization and lifecycle | Saved memory resume with automatic cold-boot fallback | Resumes eligible persistent sandboxes rapidly from `.vmrs`[^vmrs] memory states and falls back automatically to cold boot if upgrades or edits invalidate saved state |
| F-22 | Core virtualization and lifecycle | Live configuration and temporary session mounts | Updates border color, monitoring, compatible NAT[^nat] rules, VPN adapter, Offline/VPN mode, and temporary mounts with instant unmount without restarting |
| F-23 | Core virtualization and lifecycle | Inline renaming and guest performance controls | Supports direct inline renaming of sandboxes, templates, and base images, lets templates toggle background service trimming and Smart App Control disablement, and disables SmartScreen and Windows Defender inside new sandboxes by default with a per-sandbox toggle |
| F-24 | Core virtualization and lifecycle | Guest paging headroom and agent recovery | Sets a dedicated guest paging floor under memory overcommit, reconnects automatically if the guest agent restarts, and surfaces one-click recovery controls |
| F-25 | Behavior inspection | Four-session ETW, host auditing, and opt-in C17 deep API tracing | Four kernel-filtered ETW[^etw] sessions, host WFP[^wfp]/HCN[^hcn]/VPN cross-auditing, guest VPN/WinFsp[^winfsp]/Hyper-V probe reverse monitoring, tamper checks, and forensic hold; opt-in x64/x86 C17 tracing (off by default) uses randomized per-sandbox staging and in-process anti-tamper self-defense to capture TLS[^tls]/HTTP/QUIC[^quic] plaintext, AMSI[^amsi]/.NET/Go, x64 direct/indirect syscalls, in-memory PE[^pe] unmapping, and MITRE ATT&CK[^mitre] signals across Graph, Tree, Artifacts, and API views |
| F-26 | Behavior inspection | Cross-process attribution badges | Uses 64-bit process start keys to avoid process ID reuse mix-ups and flags remote threads, spoofed parents, WMI[^wmi], services, scheduled tasks, and shell launches |
| F-27 | Behavior inspection | Interactive Behavior Graph canvas | Visualizes relationships across processes, files, registry keys, and domains with collision-avoidance layout, smooth zoom, and drag-vs-click protection |
| F-28 | Behavior inspection | Borderless Inspector overview, history retention, and collapsible Process Tree | Opens on a borderless sandbox overview displaying real Explorer launch icons, tamper health status, retained histories from stopped ephemeral or deleted sandboxes with a configurable retention cap, and multi-select edit mode (batch delete, Artifact extraction, inline rename, and HTML/JSON/ZIP report export), drilling into a collapsible Process Tree with hierarchy connectors, native executable icons, descendant counts, and a synchronized forensic detail drawer |
| F-29 | Behavior inspection | Column filters and global AND/OR query builder | Filters any inspector view by column or multi-condition AND/OR rules with presets and removable chips backed by parameterized SQLite[^sqlite] queries |
| F-30 | Behavior inspection | Offline VHDX[^vhdx] and Registry hive diff, Artifact export, and memory dumps | Runs sequential offline VHDX file diffing with SHA-256[^sha256] hashing and pure user-mode offline Windows Registry hive diffing with dirty transaction log replay, alongside bounded ZIP Artifact export and process memory dumps |
| F-31 | Images, templates, and Software Store | Pure immutable Windows 11 base images | Builds a read-only Windows 11 OS base once from an official ISO and keeps it reusable across major upgrades without re-importing |
| F-32 | Images, templates, and Software Store | Randomized software templates and compatibility lockout | Provisions templates offline with randomized guest layouts and bundled WinFsp and VPN runtimes, locking only outdated templates delete-only on breaking upgrades |
| F-33 | Images, templates, and Software Store | Template edit path choice, Software Store, WinGet[^winget] details, and MSIX updates | Presents Software Store and Interactive Desktop as equal template edit paths; browses 250+ curated apps across 10 standard categories, searches the Microsoft-signed WinGet index, opens SHA-256-verified WinGet package details on the host without booting a VM, and queues installs, uninstalls, and MSIX updates |
| F-34 | Images, templates, and Software Store | Installed software inventory and three-tier real icons | Scans template software versions automatically, handles installer reboots, auto-seals read-only, and renders real icons across store, template, and learned caches |
| F-35 | Graphics, networking, and peripherals | Opt-in hybrid GPU-PV[^gpupv] hardware acceleration | Stages host GPU drivers via a shared read-only cache disk and per-VM leaves mounted natively in Windows, defaults OFF, adapts to multi-GPU PCs, and falls back to software rendering automatically |
| F-36 | Graphics, networking, and peripherals | Offline and crash-surviving Internet Only modes | Supports adapter-free Offline sandboxes or default Internet Only blocking the host, private LAN, CGNAT[^cgnat], IPv6 private and translation ranges (ULA and NAT64), and peer sandboxes even across service crashes |
| F-37 | Graphics, networking, and peripherals | Host VPN virtual adapter tunnel with kill-switch | Routes all sandbox traffic through any host VPN TUN[^tun] adapter with validated DNS forwarding, IPv6 leak blocking, live adapter switching, and automatic disconnect cutoff |
| F-38 | Graphics, networking, and peripherals | Local Network Bridge and Custom NAT allowlists | Offers Layer 2 bridge mode with explicit warnings for lab testing, or Custom NAT allowlists for specific host proxy ports and internal endpoints |
| F-39 | Graphics, networking, and peripherals | Per-sandbox compute, audio, devices, and clipboard | Customizes CPU, RAM, audio, mic, printers, COM ports, and clipboard mode per sandbox with native guest host-to-sandbox clipboard enforcement |
| F-40 | Security, setup, and updates | Signed releases, neutral guest signing, and offline checks | Signs host binaries, shell package, and installer with Authenticode[^authenticode] and RFC 3161[^rfc3161]; signs guest runtimes neutrally on host, strips signatures in memory on VM injection, and patches opt-in hook DLL PE export names in memory |
| F-41 | Security, setup, and updates | Per-user isolation, on-demand UAC leases, and impersonated I/O | Isolates standard users on shared PCs without elevating daily UI, uses process-bound UAC leases for machine actions, and runs host file I/O under caller permissions |
| F-42 | Security, setup, and updates | Per-boot mutual HvSocket authentication and resource limits | Authenticates every Control, VPN, RDP, and Virtual Plan 9 HvSocket stream with per-boot cryptographic handshakes and enforces PNG, transfer, mux, and offline scan caps |
| F-43 | Security, setup, and updates | Non-blocking Win11 Home/Pro install and guided setup | Installs smoothly even before Virtual Machine Platform is enabled, provides one-click in-app setup and Windows 11 ISO links, and exits clearly on Windows 10 |
| F-44 | Security, setup, and updates | Dual-channel auto-updates and first-run onboarding check | Checks Stable and Pre-release feeds during first-run onboarding and periodically using SemVer[^semver] 2.0.0 and ETags, pauses on metered links, and verifies signatures over locked handles |
| F-45 | Security, setup, and updates | Rollback-safe compact upgrades and synchronous silent uninstall | Backs up binaries with automatic rollback, respects per-user auto-start and shortcut opt-outs, and runs synchronous silent uninstalls for Store and WinGet compliance |
| F-46 | Desktop shell and diagnostics | Modular `Sandvisor.UI` Fluent[^fluent] shell and progressive-disclosure Settings | Preserves native Windows 11 DWM window animations and rounded frames across custom-chrome windows, paired with Lucide outline icons, toggleable Mica sidebar, orbit-ring status icons, progressive-disclosure Settings rows with tooltips, and sticky `Ctrl+F` search |
| F-47 | Desktop shell and diagnostics | Adaptive top-bar status and update popover | Surfaces standby readiness, background tasks, and ready updates from a quiet chrome button without crowding the workspace |
| F-48 | Desktop shell and diagnostics | Thin Win32 tray host, pre-hydrated cold start, and status flyout | Exits the graphical UI on close into a ~10 MB, 0 VRAM Win32 tray host with a dwell-guarded status flyout to control running sandboxes directly, and applies cached theme, language, window bounds, and workspace state before the first UI frame on reopen |
| F-49 | Desktop shell and diagnostics | Multi-component rolling logs and Windows Event Logs | Separates machine and per-user rolling logs with live Standard/Debug switching, 1 MiB guest snapshots, and bounded 7-channel 48-hour Event Log capture |
| F-50 | Desktop shell and diagnostics | Ephemeral HMAC[^hmac]-redacted online and offline diagnostics | Exports support ZIP archives replacing usernames, hostnames, emails, and Windows security IDs (SIDs[^sid]) with consistent ephemeral pseudonyms, with automatic offline fallback |
| F-51 | Desktop shell and diagnostics | Four UI languages and in-app Third-Party Licenses | Provides 100 percent localized `en-US`, `zh-CN`, `zh-TW`, and `ja-JP` catalogs with BCP-47[^bcp47] fallback plus an in-app open-source licenses viewer |
| F-52 | Desktop shell and diagnostics | Persistent SQLite Activity Log with retention cap and lazy loading | Stores sandbox, template, and system activity in a local SQLite database across restarts and upgrades, with a configurable storage retention cap, lazy pagination, and CLI query support |
| F-53 | Automation and AI integration | Full `sandvisor` CLI with JSON contract and UAC alignment | Provides scriptable Native AOT[^nativeaot] control (`sandvisor`) with versioned `--json` envelopes, deterministic exit codes, and windowless UAC leases |
| F-54 | Automation and AI integration | Built-in `agentskills.io` skill and Settings Integrations | Ships embedded AI agent skill docs (`sandvisor skill show`) with one-click installation from Settings Integrations or CLI across 14 major AI coding harnesses |
| F-55 | Automation and AI integration | Headless command execution (`exec`) and background jobs | Runs foreground or detached background commands over HvSocket with no GUI or RDP required, guest Medium/High Integrity control, and per-command Job Objects |
| F-56 | Automation and AI integration | Bidirectional host and sandbox file copy (`cp`) | Copies single files or recursive directories between host and running sandboxes over HvSocket with caller-impersonated no-reparse path protection |
| F-57 | Automation and AI integration | Multi-sandbox GUI inspection and background automation (`gui`) | Captures UI Automation[^uia] trees and numbered Set-of-Marks annotated screenshots, launches apps, waits for conditions, and drives mouse/keyboard concurrently across sandboxes while keeping seamless sandbox windows in the background so host foreground focus stays untouched (with optional `--background` silent launch and per-user preference) |
| F-58 | Automation and AI integration | Explicit guest UAC automation (`gui uac`) | Inspects and explicitly approves or denies in-sandbox Windows UAC prompts through a one-shot, tightly scoped elevated worker verifying genuine system UAC dialogs and target window handles |
| F-59 | Automation and AI integration | Multi-channel official distribution | Publishes signed releases automatically across GitHub Releases, GitHub Pages feeds, Cloudflare R2 direct mirror, WinGet, and Microsoft Store, skipping Store resubmission automatically when a prior review is pending |
| F-60 | Quick launch and file delivery | Apps Launcher, host badged shortcuts, and `sandvisor app` CLI | Lists desktop apps installed in sealed templates with real icons and live running-instance count badges, launches lightweight sessions (behavior monitoring off by default) in temporary or persistent sandboxes with remembered launch and re-click choices, adds new apps through a three-step Software Store wizard, creates collision-safe Windows Desktop and Start Menu shortcuts carrying the app's icon with a Sandvisor corner badge, and exposes `sandvisor app list` and `sandvisor app run` |

## 3. End-to-end user stories

Ten everyday scenarios show how the capabilities in Table 1 work together in practice. Figure 1 outlines the primary desktop launch flow.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    U["1. Receive file, installer, or folder"] --> E1["2. Drop on Home or press Ctrl+V"]
    U --> E2["2. Right-click in File Explorer"]
    U --> E3["2. Drop on a recent sandbox row"]
    E1 --> C["3. Keep defaults or pick Launch Options"]
    E2 --> C
    E3 --> R["4. Work in bordered native windows or Inspector"]
    C --> R
    R --> D1["5. Close windows to auto-clean ephemeral disk"]
    R --> D2["5. Close windows to save persistent workspace"]
```

Figure 1 outlines the five-step desktop workflow:

1. A user receives an archive, installer, document, or folder, or wants to open an isolated persistent workspace.
2. The user starts from the fastest entry point: Quick Launch drag-and-drop, the Windows 11 File Explorer right-click menu, or an existing sandbox row.
3. Safe defaults apply automatically: auto-clean on close, Internet Only isolation, isolated file copy, read-only folder sharing, and GPU acceleration off. Quick toggles or Launch Options adjust any rule per item.
4. Sandboxed apps and elevation dialogs open directly on the desktop inside color-coded security borders. Users can adjust live settings, open Behavior Inspector, or close the main window while sandbox windows stay open.
5. Closing the last application window triggers automatic cleanup for ephemeral sandboxes or saves state for persistent workspaces.

### Story 1: Try an unverified utility once and leave no trace

Lin downloads a free unsigned PDF renaming utility in a ZIP archive. He wants to run it once without leaving background installers or registry debris on his main PC. He opens Sandvisor, checks that the top bar shows Warm Standby ready, and drops the ZIP onto Quick Launch with defaults intact.

Within seconds, the pre-warmed sandbox copies the archive into private storage with live progress. It then opens natively inside a blue-bordered window without startup popups. Lin extracts the tool and mounts a temporary writable output folder from the sandbox's details view to save his renamed PDFs. After he closes the app and Sandvisor, three-signal tracking confirms all processes and windows exited. Sandvisor shuts down the VM, deletes the temporary disk, and leaves only the quiet Win32 tray host idle in the background.

### Story 2: Audit an unfamiliar code repository safely

Zhou regularly reviews third-party pull requests whose post-install scripts could inspect host SSH keys, cloud credentials, or Tailscale corporate routes. He right-clicks the repository folder in Windows 11 File Explorer and opens it in an ephemeral sandbox using his Developer Tools template.

Even with Sandvisor closed, the launch runs in the background with a cancellable Windows 11 progress notification. That notification clears once the editor window appears. Sandvisor shares the folder read-only over Plan 9 under Zhou's Windows permissions. When a script probes local ports or Tailscale CGNAT addresses, built-in virtual switch and static kernel firewall rules drop the traffic automatically. Midway through debugging, Zhou adds one Custom NAT allowlist entry for an internal staging port without restarting. Closing the editor discards all temporary dependencies automatically.

### Story 3: Run persistent commercial clients and update smoothly

Chen must run corporate banking tools and a legacy tax client that installs kernel-mode security drivers. She switches Quick Launch to Keep data, names a persistent sandbox Finance and Banking, and installs each client in turn. Because each sandbox runs a complete Windows 11 kernel, both user-mode apps and kernel drivers install without touching her host kernel. Elevation prompts appear on her desktop inside the matching color border.

After setup, Chen saves a read-only snapshot. Months later, a broken tax plugin update breaks the app, so she rolls back to that snapshot in seconds. When a signed Sandvisor release arrives, the top-bar icon turns into a blue update-ready indicator. She clicks Restart to update and approves one UAC prompt. The atomic upgrade finishes while keeping her base image, templates, persistent workspace, snapshots, and persistent activity history intact.

### Story 4: Inspect suspicious email attachments completely offline

Wu reviews external contract spreadsheets containing macros and wants no outbound data leaks or clipboard exfiltration. On Quick Launch, he sets Network to Offline and Clipboard to Host to sandbox only. He then drops the spreadsheet onto the drop well.

Sandvisor boots an adapter-free VM with no IP networking and streams the native office window over authenticated HvSocket. A color-coded security border frames the window to mark its offline isolation boundary. Native guest clipboard enforcement blocks the sandbox from sending anything back to his host clipboard. Closing the spreadsheet destroys the temporary disk and any macro payload.

### Story 5: Reuse one base image across templates and opt into GPU acceleration

Su switches between reviewing 3D CAD models and testing everyday utilities on a single laptop SSD. During guided onboarding on her Windows 11 Home PC, Sandvisor enables Virtual Machine Platform in one click. She imports an official Windows 11 Pro ISO once to create a read-only base image, then builds two templates sharing that base disk.

For her Graphics Toolkit sandbox, she turns on GPU acceleration in Compute settings. Sandvisor attaches a per-VM GPU driver cache leaf natively inside the guest and hot-plugs GPU-PV so 3D previews run on her physical GPU. When a colleague sends an extra asset file, she drops it onto the running sandbox row on Home. A second bordered window opens inside the same session across her dual monitors.

### Story 6: Clear guidance when dropping a host-installed program

Wang tries Sandvisor for the first time and drags an executable from his host's installed programs folder into Quick Launch. Sandvisor recognizes that path and explains why installed software relies on host registry keys and shared libraries missing inside a clean VM. It offers a direct choice to drop the original installer instead or proceed anyway.

Wang drops the setup installer into a persistent sandbox and uses inline renaming to label it clearly. He then opens Settings and uses the `Ctrl+F` search bar to explore tooltip-guided preferences, adjust his activity history storage cap, and view Third-Party Licenses.

### Story 7: Investigate a suspicious installer with deep tracing and redacted diagnostics

Zhao evaluates unknown installers and needs visibility into spawned processes, dropped Artifacts, registry persistence, and outbound traffic. He enables Behavior monitoring, turns on opt-in deep API tracing for that sandbox, picks an alert border color, and drops the sample.

Opening Behavior Inspector starts on a borderless sandbox overview showing real Explorer launch icons and tamper health status. Four kernel-filtered ETW sessions track OS activity inside the VM. Meanwhile, host WFP, HCN, and VPN cross-auditing verifies isolation integrity and triggers forensic hold if tampering occurs. The opt-in C17 tracing engine captures decrypted TLS, HTTP, and QUIC previews, AMSI scripts, x64 direct or indirect syscalls, and unmapped in-memory PE payloads. Correlated MITRE ATT&CK signals link across the Graph, Process Tree, Artifacts, and API views.

The Process Tree anchors every process with 64-bit start keys, native icons, and Scheduled Task provenance badges. The Behavior Graph maps those relationships without opening the detail drawer while dragging nodes. Zhao captures a bounded process memory dump and stops the sandbox. He then runs sequential offline VHDX file diffing and pure user-mode offline Registry hive diffing with dirty log replay to verify dropped Artifacts and persistence keys. After exporting two samples as a ZIP archive, he clicks Export Diagnostics to save an HMAC-redacted support archive with usernames and hostnames replaced by consistent pseudonyms.

In the Analysis view he compares host safety with individual model estimates. Higher numbers indicate greater estimated safety. A square marks partial coverage, and an amber marker means the model had insufficient evidence. With rules only, findings still appear and the Inspector leaves the model history empty. The [privacy guide](../PRIVACY.md) describes what a configured endpoint receives.

For an offline packet review he runs `sandvisor telemetry inspect-network capture.pcap --guest-ip 192.0.2.10 --json`. He can add `--eve eve.json` for alerts generated separately by Suricata. He supplies `--events events.json --same-boot` only when those network events came from the same boot with aligned clocks. He adds `--loss` if records may be missing. A packet association identifies a candidate process. Imported alerts do not change the saved safety score.

### Story 8: Route a sandbox exclusively through a host VPN adapter

Gao tests regional clients over a WireGuard or Clash TUN VPN running on his PC. Every packet and DNS lookup must exit through that VPN with instant cutoff if it drops. He selects VPN Tunnel, picks his WireGuard adapter, and launches.

Sandvisor starts an adapter-free VM and routes all guest TCP, UDP, and validated DNS traffic through an authenticated HvSocket tunnel. That tunnel binds directly to the WireGuard interface index while blocking host LAN, CGNAT, and non-VPN IPv6 traffic. Midway through testing, Gao switches live to another host VPN adapter without restarting. When his VPN disconnects briefly, the automatic kill-switch cuts all sandbox traffic immediately with no fallback to his physical Wi-Fi.

### Story 9: Pre-install and update a toolchain with the built-in Software Store

Mei maintains a shared Developer Tools template containing Git, Python, VS Code, and 7-Zip. She wants to keep those tools updated without opening manual maintenance desktops every month. She opens Templates, clicks Edit, and picks Software Store from the dialog offering Software Store or Interactive Desktop equally. Inside the modal, she browses the 10 standard categories and searches the full WinGet index on the host without booting a VM. Before queuing an app, she opens the SHA-256-verified WinGet package detail drawer to review publisher and installer metadata.

She queues four apps and clicks Apply. Sandvisor starts a headless maintenance session, primes an interactive guest session for GUI-sensitive installers, and handles an installer reboot automatically. It then scans exact installed versions and native icons before sealing the template read-only, even after Mei closes the window to the tray. The completed maintenance run stays recorded in the persistent SQLite Activity Log across restarts. Weeks later, installed inventory badges flag two available updates (including an MSIX package) from the host WinGet index, and Mei updates both in one click.

### Story 10: Let an AI coding agent run headless tests and automate multi-sandbox GUI apps

Devon uses an AI coding assistant to verify an untrusted Windows installer and reproduce a UI regression across two browser environments at once. He opens Settings Integrations and installs Sandvisor's built-in `agentskills.io` skill into his AI assistant in one click.

First, the AI runs `sandvisor exec --ephemeral --network air-gapped --json` to execute a build script headlessly without any GUI. It then retrieves the generated report using `sandvisor cp`. Next, the AI launches and drives two interactive sandboxes silently in the background (`--background`) using `sandvisor gui snapshot --annotate` and `sandvisor gui click --ref`. Devon sees both apps respond live in color-bordered seamless windows while typing uninterrupted in his editor. Background focus protection and mouse-warp blocking keep both his active window focus and physical cursor untouched, and clicking any sandbox window brings it to the front naturally.

When an installer inside one sandbox triggers a Windows UAC dialog, the AI inspects it with `sandvisor gui uac status --json`. It confirms the expected publisher with Devon first. After he approves, the AI answers the prompt by window handle using `sandvisor gui uac approve --hwnd` inside that isolated sandbox alone.

Table 2 maps each user story to the feature IDs in Table 1.

Table 2: User stories and feature coverage

| User story | Representative persona | Covered feature IDs |
| :--- | :--- | :--- |
| Story 1: Try an unverified utility once | Everyday desktop user | F-01, F-02, F-05, F-06, F-09, F-13, F-16, F-19, F-22, F-47, F-48 |
| Story 2: Audit an unfamiliar code repository | Software developer | F-04, F-10, F-11, F-12, F-17, F-19, F-22, F-32, F-36, F-38, F-41 |
| Story 3: Persistent banking clients and updates | Finance and office user | F-05, F-07, F-13, F-17, F-18, F-20, F-21, F-40, F-44, F-45, F-47, F-52, F-59 |
| Story 4: Inspect suspicious attachments offline | Legal and compliance reviewer | F-01, F-02, F-03, F-05, F-06, F-14, F-16, F-19, F-36, F-39, F-42 |
| Story 5: Multi-template reuse and opt-in GPU-PV | Designer and multitasker | F-07, F-13, F-15, F-24, F-31, F-32, F-35, F-41, F-43 |
| Story 6: Guidance for host-installed software | First-time sandbox user | F-01, F-08, F-20, F-23, F-43, F-46, F-51, F-52 |
| Story 7: Behavior inspection and redacted diagnostics | Security analyst | F-05, F-19, F-22, F-24, F-25, F-26, F-27, F-28, F-29, F-30, F-42, F-49, F-50 |
| Story 8: Route a sandbox through a host VPN | Remote tester and privacy user | F-05, F-14, F-18, F-22, F-31, F-37, F-42, F-49 |
| Story 9: Pre-install and update with Software Store | Developer and power user | F-23, F-31, F-32, F-33, F-34, F-40, F-47, F-48, F-52 |
| Story 10: AI agent headless execution and GUI/UAC control | AI-assisted engineer | F-15, F-19, F-42, F-53, F-54, F-55, F-56, F-57, F-58 |

## Terminology notes

[^mica]: Mica is a Windows 11 dynamic backdrop material that softly tints the navigation rail with the desktop wallpaper at low graphics overhead.

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream channel running directly over Hyper-V VMBus without TCP/IP or a virtual network card. It carries display, control, file, VPN, exec, and telemetry data.

[^plan9]: Plan 9 (9P) is a lightweight filesystem protocol built into Windows HCS over HvSocket. It shares host files and folders into sandboxes while honoring the caller's Windows permissions.

[^msix]: MSIX is Microsoft's modern Windows packaging format supporting sparse packages for registering native Windows 11 top-level File Explorer context menus.

[^rail]: RAIL (Remote Applications Integrated Locally) is a Microsoft Remote Desktop extension rendering individual sandboxed apps and UAC prompts as native windows on the host desktop.

[^restartmgr]: Windows Restart Manager is a built-in OS service identifying processes locking files slated for update, letting upgrades release `dllhost.exe` without restarting File Explorer.

[^winrt]: WinRT (Windows Runtime) is Microsoft's modern COM-based Windows API platform used via Native AOT bindings to show native Windows 11 progress toast notifications.

[^uac]: UAC (User Account Control) is the Windows elevation mechanism that prompts users to approve administrative permissions before a program runs elevated.

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's protocol for streaming window surfaces, keyboard and mouse input, audio, and controlled clipboard or device channels across sessions.

[^dpi]: DPI (Dots Per Inch) measures display pixel density; paired High-DPI scaling keeps text and interfaces sharp across monitors with different scale factors.

[^dwm]: DWM (Desktop Window Manager) is the Windows compositor responsible for window frames, rounded menus, and exact visible window bounds.

[^mountmgr]: Windows Mount Manager is the kernel subsystem assigning persistent canonical volume paths so installers inside Plan 9 shared folders pass UAC signature verification.

[^jobobject]: A Job Object is a Windows kernel process container tracking a launched program and all its descendants for reliable exit detection and whole-tree termination.

[^vmrs]: `.vmrs` (Virtual Machine Runtime State) is the native Hyper-V file format storing saved virtual machine memory and device state across hibernation and resume cycles.

[^nat]: NAT (Network Address Translation) translates private sandbox IP addresses through a host virtual switch so isolated VMs can reach allowed destinations without sharing the host LAN.

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows tracing framework used inside the sandbox to filter and capture process, file, registry, and network events in the kernel.

[^wfp]: WFP (Windows Filtering Platform) is the Windows kernel packet-filtering framework used to enforce outbound isolation rules and audit host-side network traffic.

[^hcn]: HCN (Host Compute Network) is the Windows virtual networking service that manages Hyper-V virtual switches, NAT compartments, and endpoint policies for sandboxes.

[^winfsp]: WinFsp (Windows File System Proxy) is a signed open-source user-mode filesystem framework bundled with Sandvisor to mount Plan 9 shared folders inside sandboxes.

[^tls]: TLS (Transport Layer Security) encrypts network connections such as HTTPS. Opt-in API tracing reads plaintext buffers at user-mode library boundaries before encryption or after decryption.

[^quic]: QUIC is a UDP-based encrypted transport protocol used by HTTP/3 and modern clients, inspected at user-mode API boundaries when opt-in deep API tracing is enabled.

[^amsi]: AMSI (Antimalware Scan Interface) is a Windows interface allowing scripting hosts such as PowerShell to pass decoded scripts to security monitors before execution.

[^pe]: PE (Portable Executable) is the standard Windows binary format for executables and DLLs. PE unmapping rebuilds an analyzable file image from mapped process memory.

[^mitre]: MITRE ATT&CK is an industry-standard knowledge base of adversary tactics and techniques used to classify suspicious sandbox behaviors consistently.

[^wmi]: WMI (Windows Management Instrumentation) is the Windows system management interface that programs sometimes use to spawn indirect child processes.

[^sqlite]: SQLite is an embedded relational database engine storing each sandbox's behavior telemetry and persistent activity history locally across restarts and shutdowns.

[^vhdx]: VHDX (Hyper-V Virtual Hard Disk v2) is the native Windows virtual disk format supporting Copy-on-Write differencing chains, snapshots, offline compaction, and offline disk diffing.

[^sha256]: SHA-256 is a cryptographic hash algorithm verifying file integrity for installers, Software Store icons, bundled runtimes, GPU driver caches, and extracted Artifacts.

[^winget]: WinGet (Windows Package Manager) is Microsoft's official package manager for discovering, installing, and updating Windows software from the community repository.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows display driver capability allowing VMs to share the host's physical GPU for Direct3D rendering and video encoding on an opt-in basis.

[^cgnat]: CGNAT (Carrier-Grade NAT, `100.64.0.0/10`) is a shared private IPv4 address block used by ISPs and mesh VPN overlays such as Tailscale, blocked in Internet Only mode.

[^tun]: TUN (Network Tunnel) is a Layer 3 virtual network interface handling raw IP packets without Ethernet framing, used by VPN clients such as WireGuard, Clash/Mihomo, Tailscale, and OpenVPN.

[^authenticode]: Authenticode is Microsoft's digital signature format for Windows binaries and packages. It enables offline verification of publisher identity and binary integrity.

[^rfc3161]: RFC 3161 is the internet standard for trusted cryptographic timestamping. It keeps digital signatures verifiable after certificate expiration or renewal.

[^semver]: SemVer (Semantic Versioning 2.0.0) is a structured versioning standard used by Sandvisor's Stable and Pre-release update channels to compare versions unambiguously and prevent downgrades.

[^fluent]: Fluent Design System is Microsoft's Windows 11 desktop design language emphasizing visual clarity, adaptive Light and Dark themes, and responsive controls.

[^hmac]: HMAC (Hash-based Message Authentication Code) is a keyed cryptographic function used with a one-time random key to turn personal names into consistent pseudonyms during diagnostic exports.

[^sid]: SID (Security Identifier) is a unique binary identifier assigned by Windows to every user account, security group, and logon session for ownership and access control.

[^bcp47]: BCP-47 is the IETF standard for language and region tags (`en-US`, `zh-CN`, `zh-TW`, `ja-JP`) used to match operating system locales and apply predictable fallback.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) compiles .NET programs directly into standalone native executables with no preinstalled .NET runtime required.

[^uia]: UI Automation (UIA) is Microsoft's accessibility and programmatic UI inspection framework used inside sandboxes to inspect window trees and interact with standard controls reliably.
