**English** | [简体中文](feature-list.zh-CN.md)

# Sandvisor feature catalog and user stories

Version: 1.8
Architecture reference: [docs/architecture/README.md](architecture/README.md)

## 1. Product experience principles

Most people open a desktop sandbox with a clear goal. They want to run an untrusted program, installer, kernel driver, archive, or folder in a real Windows environment. Once they have seen what it does, they decide whether to erase everything or keep it for later use. Traditional virtual machines ask users to set up virtual switches and virtual disks first, and then to work inside a second full desktop.

Sandvisor opens directly on the Quick Launch page. The drop area is on the left. The options on the right cover where to run, how files are delivered, what happens after closing, network isolation, and the software template. The switches below apply only to the current launch. They control clipboard direction, behavior monitoring, and GPU acceleration.

Users can drop a file or folder and start within seconds. They can also open Launch Options and choose isolated copy, read-only sharing, or read-write sharing for each item. Other features are in a collapsible Mica[^mica] sidebar with three groups. Workspace contains Home, Sandboxes, and Apps. Environment contains Templates, which includes the Software Store, and Base Images. Records contains Inspector and Activity. This document calls the Inspector page the Behavior Inspector. A searchable Settings page is at the bottom of the sidebar. When the main window closes, the graphical process exits and only a small tray program remains. Sandbox windows that are already open keep running.

## 2. Feature catalog

Table 1 lists all 64 user-facing features of Sandvisor in ten areas.

Table 1: Sandvisor feature catalog

| ID | Area | Feature | Description |
| :--- | :--- | :--- | :--- |
| F-01 | Quick launch and file delivery | Drop or paste to launch | Drop one or more apps, installers, documents, or folders to start. File pickers and `Ctrl+V` also work |
| F-02 | Quick launch and file delivery | Isolated copy | Copies files and folders to the sandbox's own disk over HvSocket[^hvsocket]. The window shows live progress, and the copy can be cancelled at any time |
| F-03 | Quick launch and file delivery | Read-only sharing of one or more files | Shares only the selected files through Virtual Plan 9[^plan9], without copying them. The sandbox cannot see other files in the same folder |
| F-04 | Quick launch and file delivery | Folder sharing | Shares folders read-only by default. Read-write sharing needs a second confirmation, and sensitive system folders are protected |
| F-05 | Quick launch and file delivery | Launch Options and one-time switches | Sets the delivery method for each item. Switches on Home change clipboard, behavior monitoring, and GPU acceleration for one launch |
| F-06 | Quick launch and file delivery | Support for all file types | Opens archives, MSIX[^msix] packages, office documents, scripts, and folders through Windows file associations, and tracks the programs that start as a result |
| F-07 | Quick launch and file delivery | Drop onto an existing sandbox | Drop a file on a sandbox row on Home to open it in that sandbox. The same row also leads to the Behavior Inspector |
| F-08 | Quick launch and file delivery | Guidance for software installed on the host | When a user drops a program that is installed on the host, explains that it depends on other host files and suggests the original installer |
| F-09 | Quick launch and file delivery | Fast startup and standby sandbox | Starts one sandbox in advance, signs in, and pauses it, so a dropped file opens within seconds. The paused sandbox uses no processor time and no video memory. Templates complete the first Windows sign-in while they are built, which shortens the wait further |
| F-10 | Context menu | Windows 11 context menu | Works from the top level of the File Explorer right-click menu. The entries adapt to a single file, several files, a folder, or a mixed selection |
| F-11 | Context menu | Menu language and smooth upgrades | Updates the menu text as soon as the interface language changes. During an upgrade, Restart Manager[^restartmgr] closes only the `dllhost.exe` process that holds the files, so File Explorer does not restart |
| F-12 | Context menu | Background launch with progress | Starts from the context menu without opening the main window. A Windows 11 notification (WinRT[^winrt]) shows progress, offers Cancel, and closes when the app window appears |
| F-13 | Native windows and UAC[^uac] | Native windows and multiple instances | Shows sandboxed programs as separate windows on the host desktop through the RAIL[^rail] feature of RDP[^rdp]. The same app can run in several sandboxes at once, each with its own accounts and data |
| F-14 | Native windows and UAC | Display without a network | Sends encrypted window images and input over HvSocket. Windows keep working when the sandbox is completely offline |
| F-15 | Native windows and UAC | High-DPI[^dpi] display and mouse protection | Keeps text sharp on monitors with different scaling. Programs in the sandbox cannot move the host mouse pointer |
| F-16 | Native windows and UAC | Colored frames and title prefixes | Gets exact window positions from DWM[^dwm], draws a colored frame around each sandbox window, and puts the sandbox name before the title |
| F-17 | Native windows and UAC | Sandbox UAC prompts on the host desktop | Shows administrator prompts from the sandbox on the host desktop with the same colored frame. Shared folders receive a standard volume path from Mount Manager[^mountmgr], so installers inside them can also request administrator rights |
| F-18 | Virtualization and lifecycle | Complete Windows 11 system | Runs a separate Windows 11 kernel in every sandbox, with support for desktop apps, services, and kernel drivers. The host needs no additional drivers |
| F-19 | Virtualization and lifecycle | Reliable exit detection and cleanup | Uses Job Objects[^jobobject] to track normal and administrator processes. Deletes a temporary disk only after all processes, windows, and running commands have ended |
| F-20 | Virtualization and lifecycle | Persistent sandboxes, snapshots, and disk compaction | Keeps software and files in persistent sandboxes. Read-only snapshots restore an earlier state within seconds. Disk files can be compacted after shutdown to free space |
| F-21 | Virtualization and lifecycle | Hibernation and resume | Saves the memory of an eligible persistent sandbox to a `.vmrs`[^vmrs] file and resumes it quickly later. If an upgrade or hardware setting makes the file unusable, the sandbox starts normally instead |
| F-22 | Virtualization and lifecycle | Changes while running | Changes the frame color, monitoring, NAT[^nat] rules, and VPN adapter without a restart. Also switches between Offline and VPN, and disconnects temporary shared folders at any time |
| F-23 | Virtualization and lifecycle | Renaming and performance options | Renames sandboxes, templates, and images directly in the list. Templates can reduce background services and turn off Smart App Control. New templates use the Windows username chosen in Settings. New sandboxes turn off SmartScreen and Windows Defender by default, and each sandbox can turn them back on |
| F-24 | Virtualization and lifecycle | Memory reserve and agent recovery | Gives the sandbox a large enough page file, so programs keep running when host memory is scarce. Reconnects automatically when the in-sandbox agent restarts, and offers one-click recovery when it fails |
| F-25 | Behavior inspection | Behavior records, host checks, and deep API tracing | Records process, file, registry, network, and script activity in four ETW[^etw] sessions. Compares these records with data from the host firewall (WFP[^wfp]), the virtual network (HCN[^hcn]), and the VPN. Detects programs that look for VPN, WinFsp[^winfsp], or Hyper-V components, and keeps the evidence when monitoring has been tampered with. Optional deep API tracing is off by default. It adds decrypted TLS[^tls], HTTP, and QUIC[^quic] content, AMSI[^amsi] scripts, .NET and Go activity, direct and indirect system calls, and PE[^pe] programs that exist only in memory. Results carry MITRE ATT&CK[^mitre] techniques and link to the processes and API calls behind them |
| F-26 | Behavior inspection | Where a process really came from | Uses 64-bit process start keys to tell apart processes that reuse the same number. Marks programs started through remote threads, false parent processes, WMI[^wmi], services, scheduled tasks, or the desktop shell |
| F-27 | Behavior inspection | Behavior Graph | Draws the relationships among processes, files, registry keys, and domains. Users can zoom, pan, and drag |
| F-28 | Behavior inspection | Sandbox overview, history, and process tree | Lists each sandbox with its app icon, safety score, and verdict. Records of deleted sandboxes remain up to a configurable limit. Users can select several entries to delete, extract Artifacts from, or export to HTML, JSON, or ZIP. They can also rename a saved record. Each sandbox opens into detections, live analysis, the report, and raw records. The process tree can be collapsed, and selecting a process shows its details |
| F-29 | Behavior inspection | Filters and combined queries | Filters by column or combines several conditions with AND and OR. Common conditions are ready to pick, and SQLite[^sqlite] runs the queries |
| F-30 | Behavior inspection | Disk comparison after shutdown, Artifact export, and memory dumps | Compares the VHDX[^vhdx] disk read-only after shutdown and calculates SHA-256[^sha256] values for files. Also compares registry files, including changes that are still in the registry logs. Exports selected Artifacts as an encrypted ZIP with a size limit and the password `infected`, and saves the memory of a process |
| F-31 | Images, templates, and Software Store | Read-only Windows 11 base image | Needs one import of an official ISO. The image stays usable after major Sandvisor upgrades |
| F-32 | Images, templates, and Software Store | Software templates and compatibility protection | Gives Sandvisor's in-sandbox components different random names in each template, and includes the WinFsp and VPN components. After an incompatible upgrade, only templates that are too old are locked, and they can then only be deleted |
| F-33 | Images, templates, and Software Store | Software Store and WinGet[^winget] | Edits a template through the Software Store or an interactive desktop. The Templates page and the Add App wizard open the same store. It offers more than 250 selected apps in 10 categories and searches the full WinGet catalog. Viewing app details does not start a virtual machine. Installs and updates can be queued. Programs are uninstalled in the interactive desktop |
| F-34 | Images, templates, and Software Store | Installed software list | Lists the version and icon of each program in a template. Finds software that was installed by hand when the template is locked, and removes uninstalled programs from the list and the Apps page. Handles installers that require a restart, then makes the template read-only again |
| F-35 | Graphics, networking, and peripherals | GPU-PV[^gpupv] graphics acceleration | Lets a sandbox use the host GPU. This feature is off by default. The host GPU drivers are stored on a shared read-only disk, and each sandbox uses them through its own differencing disk. Users with several GPUs can choose one, and software rendering takes over when the GPU is unavailable |
| F-36 | Graphics, networking, and peripherals | Offline and Internet Only | Offline provides no virtual network adapter. Internet Only, the default, blocks access to the host, the local network, CGNAT[^cgnat] addresses, IPv6 private and translation addresses (ULA and NAT64), and other sandboxes. The limits remain in force even if the background service crashes |
| F-37 | Graphics, networking, and peripherals | Use of a host VPN | Sends all sandbox traffic through one chosen host VPN adapter (TUN[^tun]). DNS queries are checked, and IPv6 traffic cannot leak. The adapter can be changed while the sandbox runs, and traffic stops at once when the VPN disconnects |
| F-38 | Graphics, networking, and peripherals | Local Network Bridge and Custom NAT | Bridge mode connects the sandbox directly to the local network for testing and shows a warning first. Custom NAT allows only the listed host ports and internal addresses |
| F-39 | Graphics, networking, and peripherals | Separate resources and devices per sandbox | Sets processor, memory, audio, microphone, printer, serial port, and clipboard options for each sandbox. With a one-way clipboard, Windows inside the sandbox blocks copying back to the host |
| F-40 | Security, setup, and updates | Digital signatures | Signs the host programs, the context menu component, and the installer with Authenticode[^authenticode] and RFC 3161[^rfc3161] time stamps. Signatures on in-sandbox components are removed in memory before the components enter a sandbox, and the internal name of the optional tracing component is replaced |
| F-41 | Security, setup, and updates | Separate users and administrator approval | Hides each user's sandboxes from other users of the same PC. Daily use needs no administrator rights, and only changes to the whole machine ask for UAC approval. The background service reads and writes files with the rights of the user who asked |
| F-42 | Security, setup, and updates | HvSocket mutual authentication and resource limits | After every sandbox start, the host and the sandbox verify each other before they open control, VPN, RDP, or Virtual Plan 9 connections. Icon parsing, file transfer, network connections, and disk scans have resource limits |
| F-43 | Security, setup, and updates | Guided setup on Home and Pro | Installs even when Virtual Machine Platform is still off, and turns it on later with one click in the app. The app links to the official ISO. On Windows 10, it shows a message and exits |
| F-44 | Security, setup, and updates | Automatic updates | Checks the Stable or Pre-release channel at first run and at regular intervals, and compares versions by the SemVer[^semver] rules. Downloads pause on metered networks. The installer stays locked while its signature is checked, so it cannot be replaced |
| F-45 | Security, setup, and updates | Recovery from failed upgrades | Backs up program files before an upgrade and restores them if it fails. Keeps the user's choices for startup and shortcuts. A silent uninstall ends only after cleanup is complete, as the Microsoft Store and WinGet require |
| F-46 | Desktop app and diagnostics | Fluent[^fluent] interface, Settings search, and network proxy | Uses the native window frames and animations of Windows 11, with a sidebar whose Mica effect can be turned off. `Ctrl+F` searches Settings. Each user can follow the system proxy, set a custom proxy, or connect directly. This choice applies to app updates, the Software Store and WinGet catalog, and external AI models |
| F-47 | Desktop app and diagnostics | Status in the top bar | Opens a small panel from the top bar that shows the standby sandbox, running tasks, and available updates |
| F-48 | Desktop app and diagnostics | Small tray program | Exits the graphical interface when the main window closes and leaves a tray program of about 10 MB that uses no video memory. A tray panel controls running sandboxes. When the window opens again, its theme, language, position, and content return at once |
| F-49 | Desktop app and diagnostics | Logs | Keeps machine logs and user logs apart and can switch to detailed logging while running. Diagnostics can collect up to 1 MiB of logs from a sandbox and the last 48 hours of seven Windows event log channels |
| F-50 | Desktop app and diagnostics | Diagnostics without personal names | Exports a ZIP in which HMAC[^hmac] replaces user names, host names, email addresses, and Windows security identifiers (SIDs[^sid]) with substitute names. One name always has the same substitute within one export. The export also works when the background service is unavailable |
| F-51 | Desktop app and diagnostics | Four interface languages | Supports `en-US`, `zh-CN`, `zh-TW`, and `ja-JP`, and matches the system language by the BCP-47[^bcp47] rules. Settings shows the third-party open-source licenses |
| F-52 | Desktop app and diagnostics | Activity records | Stores sandbox, template, and system activity in a local SQLite database that survives restarts and upgrades. An administrator can set a size limit, and users can query the records from the command line |
| F-53 | Automation and AI | `sandvisor` command line | A command-line tool for scripts, compiled with Native AOT[^nativeaot], so it needs no .NET installation. It offers `--json` output in a fixed format and documented exit codes. When administrator rights are needed, a UAC prompt appears without an extra console window |
| F-54 | Automation and AI | Built-in AI skill | Includes instructions in the `agentskills.io` format that AI coding tools can read (`sandvisor skill show`). The Integrations page in Settings or the command line installs them into 14 tools |
| F-55 | Automation and AI | Commands inside a sandbox (`exec`) | Runs commands in the foreground or background with no window and no remote desktop. Commands use normal or administrator rights inside the sandbox, and each command can be stopped together with everything it started |
| F-56 | Automation and AI | File copy in both directions (`cp`) | Copies files or whole folders between the host and a running sandbox. Host files are accessed with the rights of the current user, and links that point elsewhere are not followed |
| F-57 | Automation and AI | Interface automation for several sandboxes (`gui`) | Reads interface controls through UI Automation[^uia], takes screenshots with numbered marks, starts apps, and sends mouse and keyboard input. It can work in several sandboxes at the same time. Their windows stay in the background and do not disturb the window the user is working in |
| F-58 | Automation and AI | Handling UAC prompts inside a sandbox (`gui uac`) | Reads a UAC prompt inside the sandbox and lets the caller explicitly allow or deny it. A dedicated process runs once for this task. It first confirms that the prompt comes from Windows and that the window has not changed |
| F-59 | Automation and AI | Several official download channels | Publishes signed releases automatically to GitHub Releases, the GitHub Pages update feed, a Cloudflare R2 mirror, WinGet, and the Microsoft Store. Skips the Store submission while an earlier one is still under review |
| F-60 | Quick launch and file delivery | Apps page, shortcuts, and the `sandvisor app` command | Lists the software installed in templates with icons and the number of running copies. Apps start in a temporary or persistent sandbox, and the user's choice can be remembered. Settings holds the defaults for new apps, such as the run mode, isolation, behavior monitoring, and shortcuts. Behavior monitoring is off unless the user turns it on. A three-step wizard adds software from the Software Store. Other software can be installed by hand in the desktop of a template, and Sandvisor then offers the new apps for this page. Desktop and Start menu shortcuts keep the app icon, add a Sandvisor mark in the corner, and never overwrite existing files. The commands are `sandvisor app list` and `sandvisor app run` |
| F-61 | Behavior inspection | Built-in detection rules | Checks behavior in real time against built-in rule packs. The packs cover everyday software, misuse of Windows features, threat behaviors, deep API tracing, multi-step attacks, and host integrity. Findings are ordered by severity and include their evidence. Administrators can turn packs on or off and import packs in JSON format |
| F-62 | Behavior inspection | Safety score and behavior profile | Starts the score at 100 and lowers it as suspicious behavior adds up, with 0 as the minimum. The verdict is Safe, Suspicious, or Malicious. A chart shows why the score changed. The behavior profile compares the session with six kinds of everyday software and six kinds of malware |
| F-63 | Behavior inspection | Analysis report | Writes a report with a summary, main findings, and recommended actions after a monitored sandbox stops. An interim report is available while it runs. The built-in offline report needs no AI model |
| F-64 | Behavior inspection | Connection to the user's own AI models | Connects cloud or local AI models for live scoring and report writing. This feature is off by default. Host identity information is removed before anything is sent, and strict mode also removes paths, commands, and network destinations from inside the sandbox. API keys are stored encrypted. Offline analysis takes over when a model is unavailable |

## 3. Everyday user stories

Ten everyday scenarios show how the features in Table 1 work together. Figure 1 shows the basic launch flow on the desktop.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    U["1. Receive a file, installer, or folder"] --> E1["2. Drop on Home or press Ctrl+V"]
    U --> E2["2. Right-click in File Explorer"]
    U --> E3["2. Drop on an existing sandbox"]
    E1 --> C["3. Keep defaults or open Launch Options"]
    E2 --> C
    E3 --> R["4. Use the framed windows or the Behavior Inspector"]
    C --> R
    R --> D1["5. Close all windows to erase the temporary disk"]
    R --> D2["5. Close all windows and keep the persistent sandbox"]
```

Figure 1 shows five steps:

1. The user receives an archive, installer, document, or folder, or wants to use a persistent sandbox.
2. The user picks the most convenient way to start. This can be a drop on Home, the Windows 11 File Explorer context menu, or a drop on an existing sandbox.
3. The default settings favor safety: cleanup after closing, Internet Only, isolated file copy, read-only folder sharing, and GPU acceleration off. Quick switches or Launch Options change them.
4. Sandboxed apps and permission prompts appear on the desktop in windows with colored frames. The user can change settings, open the Behavior Inspector, or close the main window.
5. After the last app window closes, a temporary sandbox is cleaned up and a persistent sandbox keeps its content.

### Story 1: Try an unknown utility once and leave no trace

Lin downloads a free, unsigned PDF renaming tool in a ZIP archive. He wants to run it once without leaving background programs or registry entries on his PC. He opens Sandvisor and sees in the top bar that the standby sandbox is ready. He keeps the defaults and drops the archive onto Quick Launch.

A few seconds later, the standby sandbox has copied the archive to its own disk and shown the progress. The archive opens in a window with a blue frame. Lin extracts the tool and temporarily shares a writable folder from the sandbox details, where he saves the renamed PDFs. After he closes the tool and the main window, Sandvisor confirms that all processes and windows have ended. It then shuts the sandbox down and deletes the temporary disk. Only the small tray program remains.

### Story 2: Review an unfamiliar code repository safely

Zhou often reviews code submitted by third parties. Its install scripts might read SSH keys or cloud credentials on the host, or reach the company's Tailscale network. He right-clicks the repository folder in File Explorer, picks his Developer Tools template, and opens the folder in a temporary sandbox.

The launch runs in the background even though the main window is closed. A Windows 11 notification shows progress and offers Cancel. It closes when the editor window appears. Sandvisor shares the folder read-only with Zhou's own Windows permissions. When a script tries to reach host ports or Tailscale CGNAT addresses, the virtual switch and kernel firewall rules drop the traffic. During debugging, Zhou needs an internal test port. He adds one Custom NAT rule, and the sandbox does not need to restart. When he closes the editor, all temporary dependencies are erased.

### Story 3: Use business software for years and upgrade smoothly

Chen must run corporate banking tools and an old tax program that installs a kernel security driver. She selects Keep data in Quick Launch, creates a persistent sandbox named Finance and Banking, and installs the programs one by one. Each sandbox has its own Windows 11 kernel, so normal programs and kernel drivers both install without changing the host kernel. Permission prompts appear on her desktop with the same colored frame.

After setup, Chen saves a read-only snapshot. Months later, a faulty plugin update breaks the tax program, and she returns to the snapshot within seconds. When a new version of Sandvisor is available, the icon in the top bar turns blue. She clicks Restart to update and approves one UAC prompt. After the upgrade, her base image, templates, persistent sandbox, snapshots, and activity records are unchanged.

### Story 4: Check suspicious email attachments offline

Wu reviews contract spreadsheets from outside the company that contain macros. He wants to prevent data from leaving through the network or the clipboard. In Quick Launch, he sets Network to Offline and Clipboard to Host to sandbox only, and then drops the spreadsheet.

Sandvisor starts a virtual machine without a network adapter and shows the office window over authenticated HvSocket. The colored frame reminds him that the window belongs to a sandbox. Windows inside the sandbox blocks copying anything back to the host clipboard. When he closes the spreadsheet, the temporary disk is deleted together with any files the macros left.

### Story 5: Share one image across templates and turn on GPU acceleration

Su previews 3D CAD models and tests everyday tools on one laptop that runs Windows 11 Home. During the first-run guide, she turns on Virtual Machine Platform with one click. She imports an official Windows 11 Pro ISO once to create a read-only base image, and then builds two templates from it.

For her Graphics Toolkit sandbox, she turns on GPU acceleration in the Compute settings. Sandvisor connects a disk that holds the GPU drivers and then connects the host GPU through GPU-PV, so the 3D previews run on the real GPU. When a colleague sends another file, she drops it on the running sandbox on Home. A second window opens in the same sandbox across her two monitors, with the same frame color.

### Story 6: Guidance after dropping an installed program

Wang uses Sandvisor for the first time and drops a program file from the host's installed programs folder. Sandvisor recognizes the location. It explains that installed software depends on host registry entries and shared libraries that a new sandbox does not have. It offers two choices: use the original installer, or try to run the program anyway.

Wang drops the original installer into a persistent sandbox and renames the sandbox directly in the list. He then opens Settings, uses `Ctrl+F` to find options, changes the size limit for activity records, and views the third-party licenses.

### Story 7: Analyze a suspicious installer and export diagnostics

Zhao evaluates installers from unknown sources. He needs to know which processes they start, which files they write, whether they set themselves to start automatically, and which addresses they contact. He turns on behavior monitoring and the optional deep API tracing for the sandbox, picks a frame color that stands out, and drops the sample.

He opens the Behavior Inspector, and the overview shows the app icon and safety score of each sandbox. Inside the sandbox, four ETW sessions record system activity. The host compares WFP, HCN, and VPN data to confirm that isolation works, and it keeps all evidence if the monitoring has been tampered with. Deep API tracing records parts of decrypted TLS, HTTP, and QUIC traffic, and the scripts that AMSI sees. It also finds direct and indirect system calls and restores programs that exist only in memory. Each finding on the Detections tab names the matching rule and its MITRE ATT&CK techniques, and it opens the related process and records.

The Live Analysis page shows the safety score falling as evidence adds up. Zhao selects a point on the chart to see which findings lowered the score. His company forbids sending data to outside services, so he connects no AI model and relies on the built-in offline scoring.

The process tree uses 64-bit process start keys to tell every process apart, and it marks programs that were started by scheduled tasks. The Behavior Graph shows how they are related. Zhao saves the memory of one process and stops the sandbox. He first reads the summary and recommended actions in the analysis report. He then compares the VHDX disk and the registry after shutdown to confirm the Artifacts and automatic start entries that the program created. He exports two samples as an encrypted ZIP. Finally, he exports diagnostics in which user names and host names have been replaced.

### Story 8: Let a sandbox use only a host VPN

Gao tests clients for different regions through a WireGuard or Clash TUN VPN on his PC. All data and DNS queries must go through the VPN, and traffic must stop if the VPN disconnects. He selects VPN Tunnel in the network settings, picks the WireGuard adapter, and starts the sandbox.

Sandvisor starts a virtual machine without a network adapter and forwards TCP, UDP, and DNS traffic through an authenticated HvSocket tunnel. The tunnel uses only the WireGuard adapter he picked. It blocks access to the host's local network, CGNAT addresses, and IPv6 networks outside the VPN. During the test, he switches to another VPN adapter without restarting the sandbox. When the VPN disconnects briefly, sandbox traffic stops at once and does not move to Wi-Fi.

### Story 9: Install and update template tools with the Software Store

Mei maintains a Developer Tools template with Git, Python, VS Code, and 7-Zip. She does not want to open a virtual machine desktop every month to update each tool. On the Templates page, she clicks Edit and picks Software Store. She can browse 10 categories or search the full WinGet catalog, and none of this starts a virtual machine. Before she queues an app, she opens its details and checks the publisher and installer information, which has been verified with SHA-256.

She selects four tools and clicks Apply. Sandvisor starts the template in the background, prepares a signed-in session for installers that need a user interface, and handles restarts during installation. When the work is done, it records the version and icon of each program and makes the template read-only again. The task continues even after she closes the window, and it is saved in the activity records. Weeks later, the template shows two available updates, one of them an MSIX package, and Mei installs both with one click.

### Story 10: Let an AI coding assistant run tests and operate several sandboxes

Devon uses an AI coding assistant to check an untrusted Windows installer and to reproduce an interface problem in two browser environments. On the Integrations page in Settings, he installs the built-in `agentskills.io` skill into the assistant with one click.

First, the assistant runs a build script in an offline temporary sandbox with `sandvisor exec --ephemeral --network air-gapped --json`. No window opens. It then copies the report back to the host with `sandvisor cp`. Next, it starts two sandboxes in the background with `--background`. It takes screenshots with numbered marks through `sandvisor gui snapshot --annotate`, and it operates both sandboxes at the same time through `sandvisor gui click --ref`. Devon can watch both apps change while he keeps typing in his editor. His active window and mouse are not affected. When he wants to step in, he clicks a sandbox window and it comes to the front.

One of the sandboxes then shows a Windows UAC prompt. The assistant reads it with `sandvisor gui uac status --json` and asks Devon to confirm the publisher. After he agrees, the assistant allows the prompt with `sandvisor gui uac approve --hwnd`. The approval is valid only inside that sandbox.

Table 2 lists the features used in each story.

Table 2: User stories and features

| User story | Typical user | Related feature IDs |
| :--- | :--- | :--- |
| Story 1: Try an unknown utility once | Everyday desktop user | F-01, F-02, F-05, F-06, F-09, F-13, F-16, F-19, F-22, F-47, F-48 |
| Story 2: Review an unfamiliar code repository | Software developer | F-04, F-10, F-11, F-12, F-17, F-19, F-22, F-32, F-36, F-38, F-41 |
| Story 3: Business software and upgrades | Finance and office user | F-05, F-07, F-13, F-17, F-18, F-20, F-21, F-40, F-44, F-45, F-47, F-52, F-59 |
| Story 4: Check suspicious attachments offline | Legal and compliance reviewer | F-01, F-02, F-03, F-05, F-06, F-14, F-16, F-19, F-36, F-39, F-42 |
| Story 5: One image for several templates, and GPU acceleration | Designer and multitasker | F-07, F-13, F-15, F-24, F-31, F-32, F-35, F-41, F-43 |
| Story 6: Guidance after dropping an installed program | First-time sandbox user | F-01, F-08, F-20, F-23, F-43, F-46, F-51, F-52 |
| Story 7: Behavior analysis and diagnostics export | Security analyst | F-05, F-19, F-22, F-24, F-25, F-26, F-27, F-28, F-29, F-30, F-42, F-49, F-50, F-61, F-62, F-63 |
| Story 8: Let a sandbox use only a host VPN | Remote tester and privacy user | F-05, F-14, F-18, F-22, F-31, F-37, F-42, F-49 |
| Story 9: Install and update tools with the Software Store | Developer and power user | F-23, F-31, F-32, F-33, F-34, F-40, F-47, F-48, F-52 |
| Story 10: AI assistant runs tests and operates interfaces | Engineer who uses AI | F-15, F-19, F-42, F-53, F-54, F-55, F-56, F-57, F-58 |

## Terminology notes

[^mica]: Mica is a Windows 11 background material that lightly tints a window with the colors of the desktop wallpaper. It uses very little graphics power.

[^hvsocket]: HvSocket (Hyper-V Socket) is a private channel between the host and a virtual machine. Hyper-V provides it directly, so it needs no network adapter or TCP/IP. Sandvisor uses it for display, control commands, files, VPN traffic, and behavior records.

[^plan9]: Plan 9 (9P) is a lightweight file-sharing protocol that is built into the Windows virtualization platform. Sandvisor uses it over HvSocket to share host files with a sandbox, and it follows the file permissions of the current user.

[^msix]: MSIX is Microsoft's modern app package format. Apps must register in this format to appear in the top level of the Windows 11 context menu.

[^rail]: RAIL (Remote Applications Integrated Locally) is an extension of Microsoft Remote Desktop. It shows a single app from a remote system as a separate window on the local desktop.

[^restartmgr]: Restart Manager is a service built into Windows. It finds the processes that hold files waiting to be updated and closes only those processes.

[^winrt]: WinRT (Windows Runtime) is Microsoft's modern Windows app interface. Sandvisor uses it to show native Windows 11 notifications.

[^uac]: UAC (User Account Control) is the Windows elevation mechanism that prompts users to approve administrative permissions before a program runs elevated.

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's standard remote desktop protocol. It carries images, keyboard and mouse input, sound, and controlled clipboard and device access.

[^dpi]: DPI (Dots Per Inch) describes the pixel density of a screen. Windows uses it to decide how much to scale text and controls.

[^dwm]: DWM (Desktop Window Manager) is the Windows component that combines and displays all windows.

[^mountmgr]: Mount Manager is the Windows component that assigns fixed paths to disk volumes. UAC needs such a path to verify an installer in a shared folder.

[^jobobject]: A Job Object is the Windows mechanism for managing a group of processes. Child processes join the same group automatically, so the whole group can be tracked and stopped together.

[^vmrs]: `.vmrs` (Virtual Machine Runtime State) is the Hyper-V file that stores the memory and device state of a virtual machine so it can resume later.

[^nat]: NAT (Network Address Translation) gives a virtual machine a private address and lets it reach the network through the host. The virtual machine does not appear on the local network itself.

[^etw]: ETW (Event Tracing for Windows) is the event recording system built into Windows. It reports process, file, registry, and network activity.

[^wfp]: WFP (Windows Filtering Platform) is the network filtering system in the Windows kernel. Sandvisor uses it to limit what a sandbox can reach and to check traffic on the host side.

[^hcn]: HCN (Host Compute Network) is the Windows virtual network service. It manages virtual switches, NAT, and the network rules of each sandbox.

[^winfsp]: WinFsp is a signed open-source component that lets ordinary programs provide a file system. Sandvisor uses it to show shared folders inside a sandbox.

[^tls]: TLS (Transport Layer Security) encrypts network connections such as HTTPS. Deep API tracing reads the content before a program encrypts it or after it decrypts it.

[^quic]: QUIC is the encrypted transport protocol of HTTP/3. It is built on UDP.

[^amsi]: AMSI (Antimalware Scan Interface) is a Windows security interface. Programs such as PowerShell use it to hand a script to security software before running it.

[^pe]: PE (Portable Executable) is the standard file format of Windows programs and DLLs. Its layout changes when it is loaded into memory, and Sandvisor can turn it back into a file that is easy to analyze.

[^mitre]: MITRE ATT&CK is a widely used knowledge base of attack techniques. It gives each technique a common name and number.

[^wmi]: WMI (Windows Management Instrumentation) is the Windows system management interface that programs sometimes use to spawn indirect child processes.

[^sqlite]: SQLite is an embedded database that keeps its data in a local file and needs no separate database server.

[^vhdx]: VHDX is the virtual disk file format of Windows. A differencing disk stores only what differs from its parent disk, so many sandboxes can share one system.

[^sha256]: SHA-256 is a cryptographic hash algorithm verifying file integrity for installers, Software Store icons, bundled runtimes, GPU driver caches, and extracted Artifacts.

[^winget]: WinGet (Windows Package Manager) is Microsoft's official package manager for discovering, installing, and updating Windows software from the community repository.

[^gpupv]: GPU-PV (GPU Paravirtualization) is a Windows feature that lets virtual machines share the physical GPU of the host for rendering and video encoding.

[^cgnat]: CGNAT (Carrier-Grade NAT, `100.64.0.0/10`) is a shared private IPv4 address range. Internet providers and VPN services such as Tailscale use it. Internet Only mode blocks it.

[^tun]: A TUN (Network Tunnel) adapter is a virtual network adapter that carries IP packets. VPN clients such as WireGuard, Clash/Mihomo, Tailscale, and OpenVPN use it.

[^authenticode]: Authenticode is Microsoft's digital signature format for Windows binaries and packages. It enables offline verification of publisher identity and binary integrity.

[^rfc3161]: RFC 3161 is the standard for trusted time stamps. With a time stamp, a signature can still be verified after the certificate expires.

[^semver]: SemVer (Semantic Versioning 2.0.0) is a common set of rules for version numbers. It decides which of two versions is newer.

[^fluent]: Fluent is Microsoft's design language for Windows 11 interfaces.

[^hmac]: HMAC (Hash-based Message Authentication Code) is a calculation that uses a secret key. Sandvisor uses a new random key for every export and turns names into substitutes that cannot be reversed.

[^sid]: A SID (Security Identifier) is the unique number Windows gives to each user, group, and sign-in session. Windows uses it to decide access rights.

[^bcp47]: BCP-47 is the international standard for language and region codes such as `en-US` and `zh-CN`.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) turns a .NET program into a standalone executable that needs no .NET installation.

[^uia]: UI Automation (UIA) is Microsoft's accessibility interface. Programs use it to read and operate the controls in a window.
