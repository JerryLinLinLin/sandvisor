**English** | [简体中文](README.zh-CN.md)

# Sandvisor technical architecture specification

Target platform: Windows 11 x64 (Home, Pro, Enterprise, and Education)
Main platform technologies: Windows HCS, HCN, WFP, VHDX, GPU-PV, RDP RAIL, and .NET 10 Native AOT

## 1. Architectural problem and design principles

Running an installer from an unknown source or reviewing an unfamiliar code repository on an everyday Windows PC is a security risk. Untrusted code can read personal documents, steal saved passwords, change system settings, and scan other devices on the local network.

Desktop isolation on Windows has long followed two approaches. The first installs a filter driver in the Windows kernel of the host. The driver intercepts access to files and the registry and redirects writes to a separate folder. Programs share one operating system with the host, so they start quickly. The shared kernel also causes three problems. The driver can stop working after a Windows update. Software that needs its own kernel driver cannot run. A vulnerability in the host kernel still affects the whole PC.

The second approach is the traditional desktop virtual machine. A Hypervisor[^hypervisor] is a management program that runs beneath the operating system. It uses a processor feature called Second Level Address Translation (SLAT)[^slat] to keep the memory of each virtual machine separate. Each virtual machine runs a complete Windows kernel, so kernel drivers work. The cost is convenience. Users work inside a second full desktop, wait for it to boot, copy files back and forth by hand, and look for their own tools to study program behavior.

Sandvisor combines the isolation of a virtual machine with the native desktop experience of Windows 11. Each sandbox is a separate Windows 11 virtual machine. The PC that runs Sandvisor is called the host, and the Windows system inside the virtual machine is called the guest. Guest apps appear on the host desktop as normal windows with a colored frame. There are two kinds of sandbox. A temporary sandbox is for one-time tasks, and its disk is deleted after all windows, processes, and commands have ended. A persistent sandbox keeps software and files across restarts, and it also supports snapshots, rollback, encrypted hibernation, and disk compaction.

The architecture follows five principles.

First, Sandvisor installs no kernel driver of its own on the host and uses only features that are part of Windows 11. The Host Compute System (HCS)[^hcs] runs virtual machines, and the Host Compute Network (HCN)[^hcn] provides virtual networks. Virtual disks use the VHDX[^vhdx] format, and network filtering uses the Windows Filtering Platform (WFP)[^wfp]. GPU sharing uses GPU Paravirtualization (GPU-PV)[^gpupv]. The host and guest communicate through Hyper-V Sockets (HvSocket)[^hvsocket], which are built on VMBus[^vmbus].

Second, read-only system disks are stored apart from writable session disks. This separation relies on Copy-on-Write[^cow]. Many sandboxes read the same read-only content, and each one writes changes to its own disk. Base images, software templates, and sandbox disks are independent of each other. Base images and templates become read-only as soon as they are complete. Users therefore import a Windows image only once and can keep using it after major Sandvisor upgrades. Several virtual machines can also read the same system content at the same time.

Third, host programs are separated by privilege and by how long they run. Programs that users work with directly run with standard user rights, so everyday launches show no User Account Control (UAC)[^uac] prompt. This also keeps drag-and-drop working, because User Interface Privilege Isolation (UIPI)[^uipi] stops a normal program from dropping files onto an administrator program. The tray program runs all the time and uses little memory. The management interface exits completely when its window closes. A separate process displays the windows of each sandbox. Only one background service has system rights, and it carries out every privileged operation.

Fourth, both sides of the virtualization boundary follow the zero-trust principle, which means that everything is verified before it is trusted. On the host, programs talk to the background service through a Named Pipe[^namedpipe]. The service checks the digital signature and the user's Security Identifier (SID)[^sid], so users cannot reach each other's sandboxes. An administrator approval is valid only for one process, and it expires. On the guest side, Sandvisor treats the whole guest as untrusted as soon as user software starts. Both sides verify each other again after every sandbox start. The host compares guest reports with its own network and disk data, and it limits how much of each resource can be used.

Fifth, all programs are compiled to native machine code, and upgrades are verified. C# programs are compiled with .NET 10 Native AOT[^nativeaot], so users do not need to install .NET. The optional deep API tracing library is written in C and does not depend on the C Runtime Library (CRT)[^crt]. Official releases carry Authenticode[^authenticode] signatures, and automatic updates verify them before installation. The installer prepares all files before it changes the system. User data is preserved after an upgrade and after a return to an older version.

## 2. Architecture chapters

| Chapter | Contents | Problems solved |
| :--- | :--- | :--- |
| [1. Virtualization foundation and host architecture](01-virtualization-and-host-architecture.md) | How virtual machines are built on the Virtual Machine Platform[^vmp] of Windows, how host programs divide privileges, the Windows 11 context menu (MSIX[^msix]), and how Sandvisor knows that a program has ended | Running sandboxes on Windows 11 Home, keeping drag-and-drop, using little memory when idle, and tracking processes reliably in Job Objects[^jobobject] |
| [2. Storage hierarchy, templates, and Software Store](02-storage-templates-and-software-store.md) | The layers of base images, software templates, and sandbox disks, the Software Store built on WinGet[^winget], and how software icons are read | Using one image many times, preventing tasks from changing a disk at the same time, and installing and updating template software automatically |
| [3. RAIL display, startup latency, and GPU-PV](03-rail-latency-standby-and-gpupv.md) | App windows through the RAIL[^rail] feature of the Remote Desktop Protocol (RDP)[^rdp], the standby sandbox, GPU sharing, and `.vmrs`[^vmrs] hibernation files protected with DPAPI[^dpapi] | Displaying windows without a network, keeping them sharp on high-resolution screens, shortening startup, and sharing one GPU among sandboxes |
| [4. Network isolation, VPN tunneling, and file exchange](04-networking-vpn-and-file-exchange.md) | Network filter rules and Access Control Lists (ACLs)[^acl], the VPN tunnel, file copy, and folder sharing through Plan 9[^plan9] | Keeping the network isolated when the background service crashes, limiting a sandbox to one VPN adapter (TUN[^tun]), and sharing only the files the user selected |
| [5. Zero-trust behavior telemetry and host-side forensics](05-zero-trust-telemetry-and-forensics.md) | Behavior recording with Event Tracing for Windows (ETW)[^etw], how the host checks the records, disk and registry comparison after shutdown, and the SQLite WAL[^sqlitewal] database | Keeping important records when there are many events, detecting tampering with monitoring inside the guest, and examining untrusted disks safely |
| [6. Deep user-mode API tracing engine](06-deep-api-tracing-engine.md) | How the optional tracing library enters a program, protects itself, and records API calls, for 64-bit programs and for 32-bit programs under WoW64[^wow64] | Seeing TLS[^tls] content before encryption, scripts, and direct system calls, and restoring programs in memory to PE[^pe] files |
| [7. CLI automation and multi-sandbox GUI control](07-cli-automation-and-gui-control.md) | The `sandvisor` command line, running commands and copying files in a sandbox, and operating app windows through UI Automation[^uia] | Letting scripts and AI tools use several sandboxes at once without taking the host mouse, and handling guest UAC prompts separately |
| [8. Security boundaries, automatic updates, activity records, and diagnostics](08-security-updates-and-diagnostics.md) | Identity checks on the Named Pipe, mutual authentication between host and guest, digital signatures, automatic updates, activity records, and diagnostics that hide personal information with HMAC[^hmac] | Separating users and untrusted guests, upgrading safely, and protecting privacy in exported diagnostics |
| [9. Behavior detection, safety score, and analysis reports](09-behavior-detection-and-safety-score.md) | Detection rules mapped to MITRE ATT&CK[^mitreattack], file and signature checks, the safety score, optional AI models, and analysis reports | Turning thousands of events into conclusions that a person can check, telling normal installers from malware, and limiting the influence of AI models |

## 3. Layered system overview

![Figure 1 Sandvisor layered system architecture](../assets/fig1-system-architecture.svg)

1. Users can start a sandbox from the File Explorer context menu, which is registered through a signed MSIX package. Scripts and AI tools can use the `sandvisor` command line. Both talk to the background service through the same Named Pipe.
2. The tray program and the management interface run with standard user rights. The tray program runs all the time and loads no graphics framework. It starts the processes that display sandbox windows, shows the status panel, and checks for updates. The management interface opens only when needed. It contains the management pages and the Software Store, and it exits completely when closed. Neither program changes the data of the background service directly.
3. The background system service is the only program with system rights. It manages virtual machines, disks, file sharing, networks, the GPU driver cache, and software installation. It also receives behavior records from the guest, stores them in a database, runs the detection rules, and calculates the safety score. Command execution, interface automation, update preparation, and diagnostics export are its tasks as well.
4. The layer below is the virtualization platform that is part of Windows. The background service runs virtual machines and shares the GPU through HCS. It manages system disks and GPU driver disks through the Windows virtual disk interface, and networks through HCN and WFP. The Hypervisor and VMBus provide isolation and communication.
5. Each virtual machine runs a complete Windows 11 Pro kernel. Apps and drivers use layered virtual disks and can access shared folders. The Remote Desktop service of the guest supplies the images of app windows. The guest agent is the Sandvisor service that runs in the guest. It handles mutual authentication, behavior recording, command execution, interface automation, and the VPN tunnel.
6. A separate process on the host displays the windows and UAC prompts of each sandbox. It receives the images through a local connection that the background service provides. It adjusts scaling to the monitor, stops the guest from moving the host mouse, and draws a colored frame around each window. The Desktop Window Manager (DWM)[^dwm] supplies the frame position.

Table 1: Main architectural decisions

| Area | Selected design | Reason |
| :--- | :--- | :--- |
| Virtualization and host architecture | HCS and HCN from Windows, one system service that manages everything, and a tray program separate from the management interface | Home and Pro both get hardware isolation without additional drivers, and idle memory use stays low |
| Storage, templates, and Software Store | Read-only base images and templates, a separate writable disk for each sandbox, and a Software Store that uses the WinGet catalog | Images last a long time, sandboxes do not affect each other, and viewing software details needs no running virtual machine |
| Display, startup speed, and GPU | One separate RAIL process per sandbox, one standby sandbox prepared in the background, and GPU sharing on request | Apps appear as normal windows, display needs no network, startup is faster, and the standby sandbox uses no video memory |
| Networking, VPN, and file exchange | Static WFP rules in the kernel, a VPN tunnel without a virtual network adapter, and file access with the user's own rights | Rules remain in force after a service crash, traffic cannot bypass the VPN, and users control every shared item |
| Telemetry and offline forensics | Four separate ETW sessions, independent checks on the host, and read-only comparison of disks and the registry after shutdown | Many events cannot push out important records, and tampering can be detected from outside the virtual machine |
| Deep API tracing | A tracing library that is off by default, protects itself, and has a random name in each sandbox | It adds what ETW cannot see, and malware has a harder time recognizing or disabling it |
| Command line and interface automation | JSON output in a fixed format, command execution without windows, and a dedicated process for UAC prompts | Scripts give repeatable results, automation does not disturb the user, and it cannot click a permission prompt by mistake |
| Security, updates, and diagnostics | Two identity checks, data separated by user, signature verification before installation, and diagnostics without personal information | Every boundary is checked, failed upgrades can be undone, and diagnostics do not reveal personal information |
| Behavior detection and safety score | Detection rules that run on the host, checks of signatures and process origin, and optional AI models with limited influence | Every conclusion comes with evidence, normal software causes fewer false alarms, and everything works offline by default |

## 4. Platform limits and how Sandvisor handles them

Some Windows features have limits of their own. Table 2 lists the limits that affect Sandvisor most and the way each one is handled.

Table 2: Platform limits and solutions

| Limit in Windows | Effect in practice | Solution in Sandvisor |
| :--- | :--- | :--- |
| Windows 11 Home lacks the service certificate that HCS needs, and Home images do not include the Remote Desktop service. | The first virtual machine start fails on a Home PC. A virtual machine built from a Home image cannot display app windows. | The background service checks for the certificate at startup and creates it. An imported image must contain Pro, Enterprise, or Education. |
| With a virtual display or a remote desktop session, Windows may not assign the GPU to a virtual machine. Windows also does not let several virtual machines use the same differencing disk at once. | GPU acceleration stops working without an error message. Several sandboxes cannot share one driver disk. | Sandvisor names the GPU to use explicitly. GPU drivers are stored on one read-only disk, and each sandbox reads them through its own temporary differencing disk. |
| HCS cannot save the memory of a virtual machine that uses GPU acceleration or shared folders. | Such a sandbox cannot hibernate. | Hibernation is turned off while these features are in use. The standby sandbox connects the GPU only when it is actually launched. DPAPI encrypts the keys of hibernation files, and the sandbox boots normally if a file is no longer valid. |
| Windows deletes dynamic WFP rules when the program that created them exits. | After a crash of the background service, a sandbox that uses Network Address Translation (NAT)[^nat] could briefly reach the host and the local network. | Sandvisor uses static rules that remain after the service exits and adds a second layer of rules on the virtual switch. The rules are updated when host addresses change. |
| External Hyper-V switches support only Ethernet adapters. Normal NAT traffic can bypass a VPN that handles only part of the traffic. | A sandbox cannot use VPN adapters such as WireGuard, Clash, and Tailscale directly. | VPN mode uses no virtual network adapter. Traffic goes to the host over HvSocket and leaves through the chosen VPN adapter. It stops at once when the VPN disconnects. |
| Remote Desktop ignores scaling unless it receives two scaling values together. Clicks in the guest also move the host mouse. | Text is blurred on high-resolution screens, and interface automation disturbs the user's mouse. | Sandvisor always sends both values together and stops the guest from moving the mouse. |
| Signing in to the guest in advance on the visible desktop makes startup windows flash. An interrupted handover of the standby sandbox could leave the state of an earlier user behind. | Users see unexpected windows, and the separation between users could suffer. | Sign-in takes place on a hidden desktop. Each standby sandbox belongs to one user, and it is deleted if the handover fails. |
| Folders shared through WinFsp[^winfsp] have no standard Windows volume path. | UAC cannot verify an installer that is started directly from a shared folder. | The guest agent registers a standard path for the shared folder with the Windows Mount Manager[^mountmgr]. |
| Opening an untrusted registry file with the Windows kernel is dangerous. A VHDX disk and its parent also cannot be connected at the same time. | A malformed file could crash the host or even give an attacker privileges. Connecting both disks at once fails. | Disks are opened one after another, read-only. Sandvisor reads registry files with its own user-mode parser and never passes them to the host kernel. |
| Malware can make system calls directly and so avoid user-mode API tracing. Go programs use their own calling method and stack layout. | Ordinary tracing misses direct system calls and can crash Go programs. | A system call callback in Windows reveals calls from unusual places. The function table inside each Go program shows where tracing is safe. |
| Operating a UAC prompt requires a special right called `UIAccess`[^uiaccess]. | If interface automation always had this right, a script could make a program an administrator by mistake. | Everyday automation does not have this right. Only the `gui uac` command starts a dedicated process, once, and that process confirms that the prompt really comes from Windows. |
| The Microsoft Store requires a signature on every program in the installer, but signature details would let programs in the guest recognize the sandbox. | Components without a signature fail certification. A signature with product details reveals the sandbox. | The signatures of guest components do not name the product. The host verifies each signature and then removes it in memory before the component enters the guest. Files without a signature are never written to the host disk. |
| Graphics frameworks use a lot of memory and video memory when they run all the time. During an upgrade, `dllhost.exe` holds the context menu component. | Idle programs waste resources. Upgrades can fail or require a restart of File Explorer. | The tray program is separate from the management interface. During an upgrade, Restart Manager[^restartmanager] closes only the `dllhost.exe` process that holds the file. |

For the user-facing feature list and everyday usage scenarios, see [docs/feature-list.md](../feature-list.md).

## Terminology notes

[^hypervisor]: A Hypervisor runs beneath the operating system. It assigns processor time and memory to virtual machines and keeps them separate.
[^slat]: SLAT (Second Level Address Translation) is a processor feature, called EPT on Intel and NPT on AMD processors. It lets a virtual machine reach only the memory assigned to it.
[^hcs]: HCS (Host Compute System) is the Windows interface for creating and managing virtual machines and containers.
[^hcn]: HCN (Host Compute Network) is the network interface that belongs to HCS. It manages virtual switches, virtual network adapters, and network rules.
[^vhdx]: VHDX is the virtual disk file format of Windows. It supports differencing disks, which store only what differs from a parent disk.
[^wfp]: WFP (Windows Filtering Platform) is the network filter built into the Windows kernel. It allows or blocks packets.
[^gpupv]: GPU-PV (GPU Paravirtualization) lets several virtual machines share one physical GPU with the host.
[^hvsocket]: HvSocket (Hyper-V Socket) is a direct connection between the host and a virtual machine. It needs no network adapter or IP address.
[^vmbus]: VMBus is the internal bus of Hyper-V. It moves data between the host and virtual machines at high speed.
[^cow]: Copy-on-Write is a storage method that saves space. Virtual machines read the same data, and only changed parts are written to their own disks.
[^uac]: UAC (User Account Control) is the Windows permission prompt. Windows asks the user before a program receives administrator rights.
[^uipi]: UIPI (User Interface Privilege Isolation) is a Windows protection that stops programs with low privileges from operating the windows of programs with high privileges.
[^namedpipe]: A Named Pipe is a way for programs on the same Windows PC to communicate. The receiver can find out which user and which process is calling.
[^sid]: SID (Security Identifier) is the unique number that Windows assigns to each user and group.
[^nativeaot]: Native AOT (Ahead-of-Time compilation) turns a .NET program into machine code when it is published, so it runs without a separate .NET installation.
[^crt]: CRT (C Runtime Library) is the library of basic functions that most C programs use. A component without it is smaller and cannot conflict with the version used by the target program.
[^authenticode]: Authenticode is the digital signature format of Microsoft. It shows who published a program and whether the program was changed afterwards.
[^vmp]: The Virtual Machine Platform is an optional feature of Windows 11 that is available in every edition, including Home.
[^msix]: MSIX is the app package format of Microsoft. Windows 11 requires it for entries in the top level of the context menu.
[^jobobject]: A Job Object is a Windows feature that manages a group of processes as one unit. It can limit their resources or end them together.
[^winget]: WinGet (Windows Package Manager) is the software installation tool of Microsoft and comes with a public software catalog.
[^rail]: RAIL is an extension of RDP that shows single app windows without the rest of the remote desktop.
[^rdp]: RDP (Remote Desktop Protocol) is the Microsoft protocol that carries screen images, keyboard, mouse, and sound.
[^vmrs]: A `.vmrs` file stores the memory and device state of a hibernated virtual machine, which continues from that state later.
[^dpapi]: DPAPI (Data Protection API) is the encryption feature of Windows that protects keys and passwords stored on the PC.
[^acl]: An ACL (Access Control List) is a set of rules that states who may access a file, a network address, or another resource.
[^plan9]: Plan 9 (9P) is a file sharing protocol. Windows uses it to offer host folders to a virtual machine without opening a network port.
[^tun]: TUN is a virtual network adapter that carries IP packets directly. Many VPN programs use one.
[^etw]: ETW (Event Tracing for Windows) is the recording feature of Windows for process, file, registry, and network activity.
[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a mode of the SQLite database in which records can be written and queried at the same time.
[^wow64]: WoW64 is the part of 64-bit Windows that runs 32-bit programs.
[^tls]: TLS (Transport Layer Security) is the usual encryption protocol for network connections. HTTPS is built on it.
[^pe]: PE (Portable Executable) is the file format of Windows programs and DLLs.
[^uia]: UI Automation (UIA) is the accessibility interface of Microsoft. Programs can use it to read and operate the controls in a window.
[^hmac]: HMAC is a verification method that uses a secret key. Sandvisor uses it to verify both ends of a connection and to replace personal information in diagnostics with codes.
[^mitreattack]: MITRE ATT&CK is a public knowledge base of attacker goals and methods. Security products use its identifiers so that their findings can be compared and looked up.
[^dwm]: DWM (Desktop Window Manager) is the part of Windows that draws windows, shadows, and animations.
[^nat]: NAT (Network Address Translation) lets virtual machines reach the internet through the network connection of the host.
[^winfsp]: WinFsp is a signed open source component that lets a normal program provide a folder or drive to Windows. Sandboxes use it to show shared folders.
[^mountmgr]: The Windows Mount Manager keeps the standard path of each disk volume.
[^uiaccess]: `UIAccess` is a special Windows right. A program that has it can operate windows with high privileges, such as UAC prompts.
[^restartmanager]: Windows Restart Manager finds the processes that hold a file and asks them to close, which avoids a restart of the PC.
