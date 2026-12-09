**English** | [简体中文](feature-list.zh-CN.md)

# Sandvisor feature catalog and user stories

Version: 1.0
Architecture reference: [docs/architecture.md](architecture.md)

## 1. Product experience principles

Most people open a desktop sandbox with a direct goal: run an untrusted program, installer, kernel driver, archive, or folder inside a complete Windows environment, observe what it does, and decide whether to discard everything on close or keep the workspace for later. Traditional virtualization tools expose virtual switches, differencing disks, and hardware tuning on the first screen, forcing users through lengthy setup dialogs before they can launch a single file.

Sandvisor opens directly into a side-by-side Quick Launch view built around everyday intent. The left panel holds a recessed drag-and-drop area, while the right panel places four clear controls directly beside it: launch destination, post-close handling, network access, and software environment. Users can drop a file and start working in seconds. Deeper customization and analysis tools live inside the collapsible left navigation rail across Sandboxes, Templates, Base Images, Behavior Inspector, Activity Log, and Settings, where users configure reusable software templates, snapshots, saved states, and per-sandbox hardware, device, and network profiles without cluttering the home screen.

## 2. Complete feature catalog

Table 1 organizes all 41 capabilities delivered in Sandvisor v1.0 across seven functional areas.

Table 1: Sandvisor v1.0 feature catalog

| ID | Area | Capability | User benefit | Release |
| :--- | :--- | :--- | :--- | :--- |
| F-01 | Quick launch and drop | Side-by-side home drop zone | Drop single or multiple apps, installers, documents, and folders, or use file pickers and Ctrl+V paste | V1.0 |
| F-02 | Quick launch and drop | Per-sandbox isolated file transfer | Copies individual files over HvSocket[^hvsocket] strictly inside the target sandbox disk, separating mixed file and folder drops cleanly | V1.0 |
| F-03 | Quick launch and drop | Universal file and shell verb launch | Opens archives, MSIX[^msix] packages, office documents, and folders through system shell associations with full activity tracking | V1.0 |
| F-04 | Quick launch and drop | Clear intent switches | Switches between new or existing sandbox, auto-clean or keep data, Offline, Internet Only, or custom network policies (VPN Tunnel, Local Network Bridge, Custom NAT), and software templates in one click | V1.0 |
| F-05 | Quick launch and drop | Direct drop onto recent and active sandboxes | Lists frequent and running sandboxes on the home screen; drop files onto any row to open them inside that sandbox or jump straight to inspection | V1.0 |
| F-06 | Quick launch and drop | Guidance for host-installed software | Detects executables dropped from the host's installed programs folder, explains cross-system dependency limits, and guides users toward running the installer | V1.0 |
| F-07 | Quick launch and drop | Zero-idle-CPU background standby | Prepares and pauses a low-memory standby instance while idle so ephemeral drag-and-drop or context menu launches open within seconds | V1.0 |
| F-08 | Context menu integration | File, folder, and directory background menus | Right-click any file, folder, or empty folder background in File Explorer to launch ephemeral, persistent, or custom sandboxes | V1.0 |
| F-09 | Context menu integration | Elevation-free per-user cascading menu | Registers a classic cascading menu strictly inside the current user profile with no administrator prompt or signing requirement | V1.0 |
| F-10 | Context menu integration | Native Windows 11 top-level menu | Integrates directly into the primary Windows 11 File Explorer right-click menu through a native sparse package extension | V1.0 |
| F-11 | Seamless windows and UAC | Isolated per-sandbox native windows | Projects individual sandboxed apps onto the host desktop as native top-level windows using RDP RAIL[^rail] inside a dedicated worker process | V1.0 |
| F-12 | Seamless windows and UAC | Network-independent display transport | Carries display surfaces and input over VMBus HvSocket so completely offline sandboxes render smoothly | V1.0 |
| F-13 | Seamless windows and UAC | Multi-app concurrency and high-DPI scaling | Opens additional programs inside a running sandbox over the existing session with multi-monitor dragging, Alt+Tab, and crisp high-DPI scaling | V1.0 |
| F-14 | Seamless windows and UAC | DWM-aligned security borders and title prefixes | Draws custom color-coded borders aligned tightly to each window frame and prefixes window titles with the sandbox name | V1.0 |
| F-15 | Seamless windows and UAC | Projected UAC elevation prompts and tracking | Displays sandbox administrator elevation dialogs on the host desktop with matching borders while tracking elevated child processes | V1.0 |
| F-16 | Seamless windows and UAC | Shared-folder elevation compatibility | Mounts shared folders as canonical volumes via the Windows Mount Manager[^mountmgr] so installers inside shared folders pass UAC verification | V1.0 |
| F-17 | Core virtualization and lifecycle | Complete Windows environment (user-mode and kernel-mode) | Runs a full independent Windows 11 kernel per sandbox over hardware virtualization, supporting everyday desktop apps, Windows services, and kernel-mode drivers with zero custom host drivers | V1.0 |
| F-18 | Core virtualization and lifecycle | Three-signal exit detection and auto-cleanup | Tracks standard Job Objects[^jobobject], privileged Job Objects, and user windows together, shutting down cleanly and deleting ephemeral VHDX[^vhdx] disks on exit | V1.0 |
| F-19 | Core virtualization and lifecycle | Persistent workspaces and offline compaction | Saves installed software, settings, and files cleanly on shutdown and reclaims deleted-file disk blocks through powered-off compaction | V1.0 |
| F-20 | Core virtualization and lifecycle | One-click snapshots and fast rollback | Freezes read-only restore points before risky changes and rolls a persistent sandbox back within seconds | V1.0 |
| F-21 | Core virtualization and lifecycle | Saved memory resume with safe startup fallback | Resumes eligible persistent sandboxes rapidly from saved memory states and falls back automatically to full startup whenever upgrades, snapshots, or device changes invalidate the state | V1.0 |
| F-22 | Core virtualization and lifecycle | Live configuration on running sandboxes | Updates security border color, behavior monitoring, compatible NAT allowlist rules, target host VPN adapter selection, live Offline and VPN Tunnel toggling, and shared folders immediately without restarting | V1.0 |
| F-23 | Core virtualization and lifecycle | Guest virtual memory commit protection | Configures a dedicated guest paging range inside the base image to prevent commit exhaustion crashes under host memory overcommit | V1.0 |
| F-24 | Behavior inspection | OS-level behavior monitoring | Captures process, file, registry persistence, and DNS-resolved network activity directly through kernel-filtered ETW[^etw] inside the sandbox | V1.0 |
| F-25 | Behavior inspection | Cross-process attribution badges | Uses 64-bit process start keys to avoid PID reuse confusion and flags remote threads, spoofed parents, WMI, services, scheduled tasks, and shell launches | V1.0 |
| F-26 | Behavior inspection | Interactive Behavior Graph canvas | Maps relationships across processes, files, registry entries, and domains with automatic collision-avoidance layout, smooth pan and zoom, and type filters | V1.0 |
| F-27 | Behavior inspection | Collapsible Process Tree with native icons | Draws true parent-child hierarchy connectors with native executable icons, collapsed descendant counts, and a synchronized forensic detail drawer | V1.0 |
| F-28 | Behavior inspection | Single-column and global AND/OR filtering | Supports column-header filter popups and a global multi-condition query builder with removable chips, presets, and parameterized paged queries | V1.0 |
| F-29 | Behavior inspection | Offline VHDX diff, Artifact export, and memory dumps | Runs read-only sequential disk diffing with SHA-256[^sha256] hashing, packages selected Artifacts into ZIP archives, captures on-demand process memory dumps, and enforces rolling storage quotas | V1.0 |
| F-30 | Images, templates, and network | Offline bundled base image setup | Builds, configures, compacts, and locks an immutable read-only Windows 11 base image from an official ISO using the bundled, SHA-256 verified official WinFsp[^winfsp] MSI and VPN tunnel runtimes with no mid-setup download | V1.0 |
| F-31 | Images, templates, and network | Reusable software templates and custom profiles | Installs reusable toolsets during writable maintenance sessions, compacts space offline, re-locks templates read-only for shared use, and pairs them with customizable per-sandbox profiles | V1.0 |
| F-32 | Images, templates, and network | Offline and Internet Only isolation modes | Supports adapter-free Offline sandboxes or default Internet Only networking over HCN backed by kernel WFP[^wfp] rules blocking host, private LAN, and cross-sandbox traffic before NAT | V1.0 |
| F-33 | Images, templates, and network | Host VPN Virtual Adapter Tunnel (VPN Tunnel) | Routes all sandbox traffic through a selected host VPN virtual adapter (WireGuard, Clash/Mihomo TUN[^tun], Tailscale, OpenVPN, corporate VPNs) with automatic kill-switch on disconnect, unavailable-adapter startup warning, leak-free DNS forwarding, IPv6 leak guard, host and LAN isolation, live adapter switching, and live Offline / VPN Tunnel toggling | V1.0 |
| F-34 | Images, templates, and network | Local Network Bridge and Custom NAT modes | Provides Layer 2 Local Network Bridge to a physical network card with explicit risk warnings for lab testing, or Custom NAT allowlists permitting specific host proxy ports or internal test servers on demand | V1.0 |
| F-35 | Images, templates, and network | Per-sandbox hardware, device, and GPU-PV profiles | Customizes CPU cores, memory limits, GPU-PV[^gpupv] hardware graphics, clipboard direction, audio, microphone, printers, and shared folders independently per sandbox | V1.0 |
| F-36 | Desktop shell and upgrades | Fluent interface with two-tier collapsible rails | Uses Windows 11 Fluent[^fluent] styling, Mica[^mica] backdrop, and Lucide outline icons with an animated navigation rail and resizable sandbox list rail | V1.0 |
| F-37 | Desktop shell and upgrades | First-run onboarding wizard and system tray | Checks host virtualization readiness, guides initial ISO import step by step, and stays accessible from the system tray | V1.0 |
| F-38 | Desktop shell and upgrades | Activity log and redacted diagnostic bundle | Displays a timeline of sandbox lifecycle events and exports a redacted support archive containing configuration summaries and recent logs | V1.0 |
| F-39 | Desktop shell and upgrades | Complete English and Simplified Chinese localization | Provides full bilingual parity across every desktop view, guidance prompt, and background service message with instant language switching | V1.0 |
| F-40 | Desktop shell and upgrades | In-app Third-Party Licenses viewer | Displays complete open-source license notices for bundled host libraries and guest runtimes directly under Settings -> About | V1.0 |
| F-41 | Desktop shell and upgrades | Rollback-safe upgrades and automatic runtime updates | Verifies installer integrity, backs up binaries and databases, starts the UI under standard user privileges, preserves immutable base images, and deploys guest agent and VPN tunnel runtime updates automatically over HvSocket | V1.0 |

## 3. End-to-end user stories

Eight everyday scenarios show how the capabilities in Table 1 work together in practice. Figure 1 summarizes the primary user path across these workflows.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    U["1. Receive file, installer, or folder"] --> E1["2. Drop on home zone or Ctrl+V"]
    U --> E2["2. Right-click in File Explorer"]
    U --> E3["2. Drop onto an existing sandbox row"]
    E1 --> C["3. Confirm defaults and isolate files"]
    E2 --> C
    E3 --> R["4. Use color-bordered native windows and Inspector"]
    C --> R
    R --> D1["5. Close all windows to auto-clean ephemeral disk"]
    R --> D2["5. Close all windows to preserve persistent workspace"]
```

Figure 1 outlines the five-step desktop workflow:

1. A user downloads an archive or installer from the web, receives an unverified email attachment, or opens a long-running isolated workspace.
2. The user starts the task through the most convenient entry point: dragging onto the Quick Launch drop zone, selecting an item from the Windows 11 File Explorer right-click menu, or dropping files directly onto a frequent or running sandbox row.
3. For general launches, the user keeps the safe defaults (auto-clean on exit, internet-only isolation, clean environment) or adjusts destination, network policy, and template in the adjacent preference panel; single files copy into isolated sandbox storage while folders mount read-only.
4. The sandbox opens within seconds, displaying the target application and any UAC elevation prompts as native top-level windows wrapped in color-coded security borders. While the sandbox runs, the user can adjust live settings or review activity in the Behavior Inspector.
5. After the user closes the last window and all background child processes exit, Sandvisor finishes automatically by deleting the temporary differencing disk for ephemeral runs or saving the disk and behavior database for persistent workspaces.

### Story 1: Try an unverified utility once and leave zero trace

Lin finds a free unsigned PDF batch-renaming tool distributed as a ZIP archive by an independent developer. He wants to rename a batch of scanned receipts without risking background installers or unwanted changes on his primary computer, yet setting up a full manual virtual machine feels too heavy for a five-minute task.

He opens Sandvisor and sees the Quick Launch screen. The bottom of the navigation rail shows that the background standby instance is ready, and the preference switches sit on New Sandbox, Auto-Clean, Internet-Only, and Clean System. Without changing a single setting, he drops the archive into the recessed drop zone.

Within a couple of seconds, the archive copies strictly into that sandbox's private storage and opens through the guest system shell. Lin extracts and runs the renaming utility. A thin blue security border wraps the native application window, and the title bar displays the temporary sandbox identifier. He adds a temporary writable output folder inside the running sandbox's details view, exports his renamed PDFs, and closes the utility. Once the three-signal monitor confirms that the application and every child process have exited, Sandvisor shuts down the virtual machine and deletes the temporary differencing disk. His host registry, startup entries, and local network remain completely untouched.

### Story 2: Review an unfamiliar code repository while protecting host credentials

Zhou works as a full-stack developer who regularly audits third-party pull requests and external front-end repositories. Installing project dependencies triggers third-party post-install scripts, while his workstation holds SSH keys, cloud access tokens, and corporate intranet credentials.

After downloading the repository folder, Zhou right-clicks it in Windows 11 File Explorer, opens the primary top-level Sandvisor menu, selects Run in Ephemeral Sandbox, and picks his preconfigured Developer Tools template. Sandvisor mounts the source folder read-only over Plan 9 and the Windows Mount Manager, then opens native color-bordered terminal and editor windows on his desktop.

He runs package installation and test suites safely inside the isolated windows. If a malicious dependency attempts to probe host proxy ports or scan corporate private subnets, the kernel WFP filters drop the packets before network address translation. Midway through debugging, Zhou needs to reach one internal staging endpoint, so he adds a single allowlist rule in the running sandbox's network tab; the policy takes effect immediately without restarting. When testing ends, he closes the editor and terminal. After background build daemons exit, Sandvisor deletes hundreds of megabytes of temporary dependency caches automatically.

### Story 3: Keep background commercial clients inside a dedicated persistent room

Chen handles monthly financial reconciliation and must run several corporate banking helpers alongside a legacy tax-invoicing client that installs kernel-mode security drivers and requires administrator privileges during setup. Installing these tools directly on her work laptop leaves persistent drivers and background services running at startup and scattered files after uninstallation.

On the Sandvisor Quick Launch screen, she toggles post-close handling to Keep Data, creates a persistent sandbox named Finance and Banking, and drops each installer in turn. Because each sandbox runs a complete Windows environment with its own isolated kernel, both user-mode banking apps and their kernel-mode security plugins install and run normally while leaving her host kernel untouched. When an installer requests administrator permissions, Sandvisor projects the UAC elevation dialog straight onto her desktop inside the same color-coded security border. Installation finishes smoothly with zero blank screens or path errors. After verifying every client works properly, she opens the Snapshots tab and saves a clean read-only restore point.

Every month since, she clicks Finance and Banking in the recent sandboxes list on the home screen and launches her invoicing tool as a native desktop window with all previous settings intact. Months later, a mandatory security plugin update breaks the invoicing app; she opens the Snapshots tab, rolls back to her clean restore point in seconds, and finishes her filing on time. When a newer release of Sandvisor arrives, she runs the installer in place. Her base image, persistent financial sandbox, and snapshots stay completely intact while the guest agent updates automatically in the background.

### Story 4: Inspect suspicious email attachments completely offline

Wu works in legal compliance and frequently checks external contract drafts and spreadsheets containing macro scripts. His primary concern is a malicious macro silently exfiltrating document contents or downloading a second-stage payload as soon as the file opens.

Upon receiving a questionable spreadsheet attachment, Wu opens Sandvisor, switches Network to Offline, and drops the file onto the drop zone. Sandvisor starts a virtual machine with no virtual network adapter attached, copies the spreadsheet into isolated storage, and launches the office suite through system file associations. Display surfaces travel over VMBus HvSocket directly, so the spreadsheet renders crisply on his primary monitor with zero network connectivity.

Throughout his review, the color security border reminds him that the document lives inside an offline boundary, and the default clipboard policy prevents accidentally pasting confidential host notes into the isolated window. Once he closes the spreadsheet, Sandvisor deletes the entire temporary sandbox along with any macro payloads.

### Story 5: Share one base image across multiple templates and add files to a running sandbox

Su splits her workday between reviewing 3D CAD assets and testing desktop utilities. She wants separate environments for browsing external files and running graphics tools without filling her laptop's solid-state drive.

During initial onboarding, she imports an official Windows 11 Pro ISO once to build her immutable read-only base image, then creates two software templates named Clean Browsing and Graphics Toolkit. Because templates rely on Copy-on-Write differencing disks and compact free space automatically after maintenance, both templates share the underlying operating system and consume only incremental disk space. In the Graphics Toolkit compute settings, she enables GPU-PV so 3D previews accelerate on her laptop's physical graphics hardware.

Later that afternoon, while viewing a model inside Graphics Toolkit, a colleague sends a supplementary asset file. Su drops the new file directly onto the active Graphics Toolkit row in the home screen sandbox list. Sandvisor reuses the existing RAIL session and opens a second matching color-bordered application window immediately, letting her arrange both windows side by side across dual monitors.

### Story 6: Clear guidance when a new user drops a host-installed program

Wang is using hardware-virtualized desktop sandboxing for the first time. Right after installing Sandvisor, he tries to test a large commercial video editor already installed on his host computer by dragging its main executable from the host's installed programs folder into the drop zone.

Sandvisor recognizes that the path comes from the host's installed programs folder and shows a clear, brief prompt explaining that installed software depends on host registry entries and shared libraries absent inside an isolated virtual machine. The prompt gives him two direct actions: try launching it anyway, or drop the original setup installer to install it cleanly inside a persistent sandbox. Wang drops the original installer instead, builds a clean workspace, and avoids confusing missing-library error dialogs.

### Story 7: Investigate a suspicious installer with OS-level behavior inspection

Zhao is a security analyst who evaluates unfamiliar installers regularly and wants full visibility into spawned processes, dropped Artifacts, startup persistence keys, and outbound domain lookups without sifting through scattered raw log files.

After receiving a suspicious setup package, Zhao enables behavior monitoring for a temporary sandbox, switches its border to a distinct alert color while running, and drops the sample in. He switches to the Behavior Inspector in the navigation rail as the installer executes. Operating-system-level kernel event collection inside the sandbox captures every stage as the installer extracts a helper script, schedules a hidden background task, and writes an auto-start registry value.

In the Behavior Graph tab, the collision-avoidance canvas lays out the connections among processes, files, registry entries, and domains clearly. Switching to the Process Tree tab shows the hidden task process accurately anchored under the monitored hierarchy via 64-bit process start keys, displaying its native icon and a Scheduled Task provenance badge. Zhao opens the global multi-condition filter dialog, combines AND rules to isolate persistence registry changes and external domains, and captures a full memory dump of the suspicious process with one click. After the sample exits, offline VHDX verification mounts the disks sequentially in read-only mode, lists every created or modified Artifact with its SHA-256 hash, lets Zhao export two suspicious Artifacts as a ZIP archive, and then safely destroys the temporary sandbox.

### Story 8: Route an isolated sandbox through a host VPN virtual adapter

Gao works remotely across regional environments and needs to test an untrusted desktop client over a WireGuard or corporate VPN connection running on his workstation. He wants every connection and DNS lookup from that sandbox to exit exclusively through the VPN, with zero access to his host machine or home router and immediate cutoff if the VPN drops.

In the Sandvisor network tab, Gao selects VPN Tunnel and picks his active WireGuard virtual adapter from the detected host adapter list. Sandvisor starts the sandbox with no Hyper-V virtual network card attached and routes all guest traffic through an isolated tunnel bound directly to that VPN adapter. DNS lookups forward through the VPN adapter without leaking to his physical ISP resolver, and IPv6 traffic stays blocked whenever the VPN adapter has no IPv6 address. Halfway through testing, Gao needs to verify behavior from a second region, so he switches to his Clash TUN adapter live without restarting the sandbox. When his VPN disconnects briefly during a meeting, the automatic kill-switch blocks all sandbox traffic immediately and warns him in the interface, preventing any packets from falling back to his physical network. Later, while inspecting downloaded files, he toggles the running sandbox directly to Offline with one click.

Table 2 maps each user story to the feature IDs in Table 1.

Table 2: User stories and feature coverage

| User story | Representative persona | Covered feature IDs |
| :--- | :--- | :--- |
| Story 1: Try an unverified utility once | Everyday desktop user | F-01, F-02, F-03, F-04, F-07, F-11, F-14, F-18, F-22 |
| Story 2: Audit an unfamiliar code repository | Software developer | F-08, F-10, F-16, F-18, F-22, F-31, F-32, F-34 |
| Story 3: Isolate persistent banking and tax clients | Finance and office user | F-04, F-05, F-11, F-15, F-17, F-19, F-20, F-21, F-36, F-41 |
| Story 4: Inspect suspicious attachments offline | Legal and compliance reviewer | F-01, F-02, F-03, F-04, F-12, F-14, F-18, F-32, F-35 |
| Story 5: Multi-template reuse and live file drops | Designer and multitasker | F-05, F-13, F-23, F-30, F-31, F-35, F-37 |
| Story 6: Guidance for host-installed software | First-time sandbox user | F-01, F-06, F-19, F-36, F-37, F-39, F-40 |
| Story 7: Investigate a suspicious installer | Security analyst | F-18, F-22, F-24, F-25, F-26, F-27, F-28, F-29, F-38 |
| Story 8: Route an isolated sandbox through a host VPN | Remote tester and privacy user | F-04, F-12, F-17, F-22, F-30, F-33, F-38, F-41 |

## Terminology notes

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream channel running over the Hyper-V VMBus that transfers display streams, files, control commands, VPN tunnel traffic, and behavior events between the host and sandbox without requiring a virtual network adapter or TCP/IP.

[^msix]: MSIX is Microsoft's modern Windows application package format, supporting managed app installation as well as sparse packages for registering native Windows 11 top-level File Explorer context menus.

[^rail]: RAIL (Remote Applications Integrated Locally) is a Microsoft Remote Desktop extension that renders sandboxed applications and UAC elevation dialogs as individual native top-level windows on the host desktop.

[^mountmgr]: Windows Mount Manager is the kernel subsystem that assigns persistent volume identities and canonical volume links, allowing installers inside shared folders to pass UAC signature verification.

[^jobobject]: A Job Object is a Windows kernel process container that automatically tracks a root application alongside every child process it spawns so Sandvisor knows accurately when an application has fully exited.

[^vhdx]: VHDX (Hyper-V Virtual Hard Disk v2) is the native Windows virtual disk format supporting Copy-on-Write differencing chains for minimal initial footprints, clean ephemeral deletion, snapshots, offline compaction, and offline disk diffing.

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows kernel and system tracing framework used inside the sandbox to capture process, file, registry, and network activity directly at the operating system level.

[^sha256]: SHA-256 is a cryptographic hash algorithm used to fingerprint Artifacts during offline verification and validate binary integrity for bundled installers, product upgrades, and automatic guest runtime updates.

[^winfsp]: WinFsp (Windows File System Proxy) is a signed open-source user-mode filesystem framework bundled with the Sandvisor installer to mount Plan 9 shared folders cleanly inside Windows sandboxes without writing custom kernel drivers.

[^wfp]: WFP (Windows Filtering Platform) is the built-in Windows host kernel packet filtering framework used to block sandbox connections to the host, private local networks, and peer sandboxes before address translation.

[^tun]: TUN (Network Tunnel) is a Layer 3 virtual network interface that handles raw IP packets directly without Ethernet framing, used by VPN clients such as WireGuard, Clash/Mihomo, Tailscale, and OpenVPN.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows display driver capability that shares physical host GPU rendering and hardware video encoding resources with virtual machines.

[^fluent]: Fluent Design System is Microsoft's Windows 11 desktop design language emphasizing clear visual hierarchy, adaptive light and dark themes, and responsive keyboard and mouse controls.

[^mica]: Mica is a dynamic Windows 11 backdrop material that blends the user's desktop wallpaper softly into application window backgrounds at low graphics overhead.
