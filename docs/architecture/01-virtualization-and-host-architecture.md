**English** | [简体中文](01-virtualization-and-host-architecture.zh-CN.md) | [Architecture Index](README.md)

# Chapter 1: Virtualization foundation and host architecture

## 1. Hardware virtualization and the Windows HCS interface

Modern x64 processors can run several operating systems side by side. Intel calls this feature VT-x[^vtx], and AMD calls it AMD-V[^amdv]. It adds an execution mode with more privileges than the kernel, which is the core of an operating system. A Hypervisor[^hypervisor] runs in this mode. It divides processor time among the virtual machines and controls their access to hardware. The processor also keeps the memory of each virtual machine separate through Second Level Address Translation (SLAT)[^slat]. Intel calls its version Extended Page Tables (EPT), and AMD calls it Nested Page Tables (NPT). The operating system in a virtual machine uses memory addresses that it takes for physical ones. SLAT adds a second translation in hardware, which maps these addresses to the real memory of the PC.

Each Sandvisor sandbox runs its own Windows 11 kernel in its own separate memory. The PC that runs Sandvisor is called the host, and the Windows system inside the virtual machine is called the guest. Untrusted software may gain administrator rights in the guest or exploit a flaw in the guest kernel. Even then, the processor blocks access to the memory and the kernel of the host.

Windows 11 offers three public programming interfaces for virtual machines. The lowest one is the Windows Hypervisor Platform (WHP)[^whp], which provides only virtual processors and memory mapping. A full Windows guest also needs firmware, a virtual disk controller, a virtual network adapter, and virtual bus devices. A product based on WHP would have to build all of these itself. The highest one is the older Hyper-V interface, which uses Windows Management Instrumentation (WMI)[^wmi] and is meant for server administration. It is not available on Windows 11 Home. It also stores the definitions of virtual machines in system folders that belong to the server tools.

The Host Compute System (HCS)[^hcs] and the Host Compute Network (HCN)[^hcn] lie between these two. Microsoft built them for the lightweight virtualization features of Windows 11, such as WSL 2[^wsl2] and Windows Sandbox[^wsb]. A program describes the virtual machine it needs in a JSON document, and HCS creates it. The document states the number of virtual processors, the memory limit, the virtual disks, and the graphics settings. It also lists the permitted connections between host and guest. HCN uses the same kind of description for virtual switches, address translation, and network rules.

Sandvisor is built directly on HCS and HCN and installs no kernel driver of its own on the host. Isolation, virtual disks, and network filtering on the host all use components that are part of Windows and are updated with it. The same is true of GPU Paravirtualization (GPU-PV)[^gpupv], which shares the graphics card with virtual machines, and of VMBus[^vmbus], which connects host and guest.

HCS and HCN also allow Sandvisor to run on more editions of Windows. Both need only an optional feature called Virtual Machine Platform[^vmp], which is included in Windows 11 Home, Pro, Enterprise, and Education. A PC with Windows 11 Home can therefore run hardware-isolated sandboxes without the full Hyper-V role.

This setup exposes a gap in Windows. The virtualization service of Windows needs a certificate. When only Virtual Machine Platform is enabled, without the full Hyper-V role, Windows does not create this certificate. The processes that run virtual machines belong to a built-in group named `NT VIRTUAL MACHINE\Virtual Machines`. If they cannot open the certificate and read its private key, the first start of a virtual machine fails. The Sandvisor background service, which the next section describes, therefore checks the certificate store of the PC each time it starts. If no valid certificate exists, or if it is about to expire, the service creates a new local one. The service uses only a certificate that it created itself, and it gives the group permission to read the private key of that certificate. It does not change the permissions of other certificates on the PC. Virtual machines therefore start as reliably on Windows 11 Home as on Pro and Enterprise.

This freedom applies only to the edition of the host. The Windows image used for sandboxes must be Windows 11 x64 Pro, Enterprise, or Education. Home images do not contain the Remote Desktop service. Sandvisor needs this service to show single app windows on the host desktop, a method called Remote Applications Integrated Locally (RAIL)[^rail].

## 2. Separating privileges on the host and keeping drag-and-drop

Windows reserves some of the operations that Sandvisor needs for administrators and for `LocalSystem`, the account used by system services. These operations include creating virtual machines, connecting VHDX[^vhdx] virtual disks, and configuring virtual switches. The Windows Filtering Platform (WFP)[^wfp], the network filter in the host kernel, also accepts new rules only from such accounts. Giving these rights to the desktop application would cause two problems on Windows 11.

First, User Account Control (UAC)[^uac] would ask the user for approval at every launch. Second, dragging files from File Explorer would stop working. Windows assigns every program an integrity level, which states how much it may change. File Explorer runs at the medium level like other normal programs, while administrator programs run at the high level. User Interface Privilege Isolation (UIPI)[^uipi] stops a medium-level program from sending files or window messages to a high-level window. There is also a security concern. The code that draws the interface has to process images and other complex data, and a flaw in it would be more dangerous with administrator rights.

Sandvisor avoids both problems by running every program that users work with as a standard user at the medium level. These programs are the tray program, the management interface, the window process of each sandbox, the File Explorer menu component, and the `sandvisor` command line tool. Dragging files from File Explorer works as usual, because both sides have the same integrity level.

A single background service runs as `LocalSystem` and carries out every privileged operation on the host. It starts and stops virtual machines, manages their disks, and configures virtual switches and kernel firewall rules. It also maintains the standby sandbox, a virtual machine that is started in advance and waits for the next launch. Behavior records and the files in which Sandvisor stores its own state are written by this service as well. Programs that run as a standard user never read or write these state files directly.

Programs of the standard user send their requests to the service through a Named Pipe[^namedpipe], a communication channel between programs on the same PC. The service checks every caller in two steps. In signed releases, the first step examines the calling program. The service verifies its Authenticode[^authenticode] signature, the fingerprint of its certificate, and its installation path. It also confirms that the program is on a fixed list of permitted programs. All of these checks work offline.

The second step examines the user. Windows itself tells the service the Security Identifier (SID)[^sid] of the caller, so the caller cannot forge it. There are two levels of permission. Standard users can start and manage their own sandboxes without a UAC prompt. Every sandbox belongs to one SID, so people who share a PC cannot reach each other's sandboxes. Operations that affect the whole PC need administrator rights. They include importing base images, editing software templates, changing machine settings, and controlling the sandboxes of other users. The caller must either run as an administrator or hold an administrator lease. A lease is a temporary approval that a user grants through a UAC prompt. The service keeps it only in memory for a short time. It is valid only for the process that requested it, which is identified by its Process Identifier (PID)[^pid] and creation time.

## 3. Host processes: tray program, management interface, and window processes

The programs of the standard user have to meet two goals. They should use little memory while idle, and a problem in one of them should not affect running sandboxes. Modern user interface frameworks draw with the GPU through libraries such as Skia[^skia] and Direct3D. A program that keeps such a framework loaded while it waits in the system tray constantly occupies a large amount of memory and video memory. Displaying sandbox windows raises a second difficulty. It requires a client for the Remote Desktop Protocol (RDP)[^rdp], which is a Component Object Model (COM)[^com] component and runs inside the program that uses it. Inside the management interface, this client could disturb the way the taskbar identifies the program. All sandbox windows would also disappear whenever the management interface ended.

All C# programs in Sandvisor are compiled with .NET 10 Native AOT[^nativeaot], so neither the host nor the guest needs a .NET installation. The desktop program can start in three roles, and each role is a separate process.

The first role is the tray program, which runs all the time. It uses only Win32, the basic programming interface of Windows, and loads no user interface framework, Skia, or GPU library. It occupies about 10 MB of memory and almost no processor time while idle. Only one copy runs at a time. When the user opens several files in File Explorer, it combines them into one launch. It provides the tray menu, whose rounded corners come from the Desktop Window Manager (DWM)[^dwm]. A small status panel for controlling running sandboxes appears when the mouse rests on the tray icon, and a click keeps it open. The tray program also shows progress and update notifications through the Windows Runtime (WinRT)[^winrt] and checks for updates regularly. It starts and supervises the window process of every sandbox.

The second role is the management interface. The tray program starts it as a separate process when the user opens it. Both communicate through a private pipe on the PC, whose name contains a random Globally Unique Identifier (GUID)[^guid]. The tray program accepts only the process that it started itself and only under the same user. Signed builds must also have the matching signature. Before the management interface creates its window, it asks the tray program once for the current state and waits at most 300 ms. The answer contains the saved window position and the display preferences, which are theme, language, Mica[^mica] background, and animations. It also contains the number of open sandbox windows, the PIDs of the window processes, the update state, and the last known state of the background service. While the management interface is open, both sides keep the window position, notifications, and preferences synchronized.

The management interface applies the theme and language before it creates any buttons or lists. The user therefore sees no blank window and no redrawing, although no framework stays in memory. It then checks whether the saved window position is still visible on a monitor and centers the window if it is not. A window that Windows 11 has snapped to the left edge starts at `-8px`, and the check accepts this value. Next, it asks the background service for live data and waits at most 150 ms before it shows the window. The window therefore opens with content even when the service is busy or offline. Stored settings are only displayed at first. Until live data confirms them, they are not written back to the service and cannot replace a debug logging setting made on the command line.

When the window closes, the management interface gives up its administrator lease and exits completely. Windows then reclaims all memory and video memory that the framework used. Running sandboxes continue, because the tray program supervises them.

Sandvisor draws its own title bars. Many programs with custom title bars remove two window properties of Win32, `WS_CAPTION` and `WS_SYSMENU`. Windows 11 then no longer animates opening, closing, minimizing, restoring, and snapping. The desktop program and the installer keep both properties and draw their own content over the standard title bar area. When Windows asks through the message `WM_NCHITTEST` what lies under the mouse, the program answers whether it is title bar or content. Windows 11 can therefore draw its rounded frame and play its animations as usual.

The third role is the window process. Each running sandbox has its own window process, which the tray program starts and supervises. When it shows single app windows, it uses only Win32 and loads no user interface framework. The Remote Desktop client must run on a thread of a special type, called Single-Threaded Apartment (STA)[^sta]. Before the client loads, the window process sets an `AppUserModelID`[^aumid] of its own, the identifier by which the taskbar groups windows. The windows of one sandbox therefore form a separate group next to the management interface and other sandboxes. The window process connects only to a local connection of the background service, and the service checks which process is connecting.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    T["1. Tray program (no UI framework or GPU library)"] -->|"2. Private pipe (user, process, and signature checked)"| U["3. Management interface (exits on close)"]
    T -->|"4. Starts and supervises"| R["5. Window processes (one per sandbox)"]
    T -->|"Windows Runtime"| N["6. Windows notifications"]
    T -->|"Named Pipe"| S["7. Background service (system rights)"]
    U -->|"Named Pipe"| S
    R -->|"Verified local connection"| S
```

Figure 1 shows the three roles on the host and how each one reaches the background service:

1. The tray program runs all the time and stays small, because it loads no user interface framework or GPU library. It handles launches, the tray menu, and regular checks in the background.
2. A private pipe with a random name connects the tray program to the management interface. The tray program checks the user, the process, and the signature. The pipe also carries the state that the management interface needs before it shows its window.
3. The management interface loads preferences and stored state before the window appears. When it closes, it gives up its administrator lease and exits, which frees its memory.
4. Window processes belong to the tray program. Opening or closing the management interface therefore never interrupts running apps.
5. Each window process displays one sandbox. It has its own `AppUserModelID`, so the taskbar shows the windows of each sandbox as a separate group.
6. The tray program shows launch progress and updates as Windows 11 notifications. It needs no administrator rights for this.
7. All three roles use virtual machines, disks, networks, and stored state only through the background service, over local connections that verify the caller.

Table 1: Components on the host and in the guest, and their privileges

| Component | Runs as | Main tasks |
| :--- | :--- | :--- |
| Tray program | Standard user on the host, always running | Provides the tray menu, status panel, and notifications. Combines launches of several files, checks for updates, and supervises the window processes. |
| Management interface | Standard user on the host, exits on close | Shows the management pages and behavior records and searches the local WinGet[^winget] index. Sends changes to the background service and gives up its administrator lease on close. |
| Window process | Standard user on the host, one per sandbox | Runs the Remote Desktop client and gives each sandbox its own taskbar group. Sends the two display scaling values together, stops the guest from moving the host mouse, and draws the colored security frames. |
| File Explorer menu component and `sandvisor` command line tool | Standard user on the host | The menu component is a signed sparse MSIX[^msix] package in the folder `ShellExt\` and adds entries to the top level of the menu. The command line tool manages sandboxes, runs commands without a window through `exec`, copies files, and operates app windows. |
| Background service | `LocalSystem` service on the host | Checks callers in two steps and accesses host files with the rights of the caller. Controls HCS, HCN, WFP, virtual disks, the GPU driver cache, and the standby sandbox. Stores behavior records in SQLite[^sqlite] and prepares updates. |
| Guest agent | `LocalSystem` service in the guest | Has a random name in each template. Performs mutual authentication over HvSocket[^hvsocket] with the `SVA1` protocol, connects Plan 9[^plan9] shares and GPU drivers, and carries VPN traffic. Records behavior through ETW[^etw], runs commands, operates app windows, and tracks administrator programs in a Job Object[^jobobject]. |
| Installer and updater | Administrator on the host, when needed | Installs in a window that stays responsive and loads DLLs only from protected locations. Uses Windows Restart Manager[^restartmanager] to make `dllhost.exe` release its files, and undoes a failed upgrade. A silent uninstall returns only when it is complete. |

## 4. File Explorer menu and detecting when a program has ended

Windows 11 introduced a new context menu in File Explorer. Entries that older programs add through the registry now appear only under "Show more options". An entry in the top level requires a signed MSIX package and a component with the COM interface `IExplorerCommand`.

Sandvisor is installed as a classic Win32 desktop program. Its host programs do not run in an AppContainer[^appcontainer], the restricted environment for packaged apps. It therefore registers its menu only through a sparse MSIX package. Such a package contains the registration, while the program files stay in a normal folder outside the package. Sandvisor uses a separate subfolder named `ShellExt\` for these files. Windows loads the menu component into a helper process named `dllhost.exe`, which keeps the file open. Because of the separate subfolder, only files in that folder can be locked. During an upgrade or removal, the installer asks Windows Restart Manager to make `dllhost.exe` release the component. File Explorer does not restart, so open folder windows remain open.

The menu works for single files, folders, several files, and mixed selections. A small selection is passed on the command line of the program that the menu starts. A large selection would exceed the length limit of the Windows command line. The menu component then writes the paths to a temporary UTF-8 file in the local application data folder of the user. Before it writes this file, it checks the Sandvisor folder and the temporary folder there for NTFS reparse points[^reparsepoint], which can redirect a path to another location. If File Explorer sends several launches in quick succession, the tray program waits briefly and combines them into one sandbox launch.

Launches that begin while the management interface is closed run in the background. Windows notifications show the progress of virtual machine startup, file transfer, and app startup. The user can cancel the launch from the notification. The notification disappears once the first sandbox window is visible and has the focus.

A temporary sandbox is deleted when its task is finished, so Sandvisor has to recognize that moment. Watching a single process is not enough. Many Windows installers begin with a small program that unpacks the real setup program into a temporary folder, starts it, and exits at once. Documents, archives, and MSIX packages are opened by the program that Windows associates with them, often through a helper process of the system. The program that does the work is then not a child of the process that was started first. If Sandvisor watched only the first PID, it would shut down the sandbox while the real application or setup wizard was still open.

Inside the guest, the file type decides how a target is started. A normal executable is created in a suspended state, so that none of its code runs yet. It is added to a Job Object and to behavior monitoring, and then it is allowed to run. A Job Object is a Windows feature that manages a group of processes as one unit. Batch files, PowerShell scripts, and `.msi` packages are passed directly to the Windows program that runs them. Folders open in a separate File Explorer process. Documents, archives, and packaged apps are opened with their associated program. If that program needs administrator rights, the launch is repeated with a request for these rights. Windows does not allow a program with standard rights to add an administrator program to a Job Object. The launcher therefore passes such programs to the guest agent, which has system rights and adds them to a second, privileged Job Object.

The guest agent combines three signals to decide whether a temporary sandbox is finished. The first Job Object shows which programs with standard rights are still running. The privileged Job Object shows installers with administrator rights and all programs that they started. The third signal is the number of app windows on the desktop, including minimized ones. It covers editors and MSIX apps that Windows started outside the first Job Object. Commands started with `sandvisor exec` have no window and are counted separately. The sandbox is not deleted while such a command is running, and the count does not affect the tracking of windows.

Short waiting periods cover the normal gaps between one program and the next. Their length is limited, so that a leftover background process cannot keep a temporary sandbox open forever. The first period follows the launch. Before a window appears, Windows may need time to open a file with its associated program. A small starter program may also need time to hand over to the real one. The second period begins when at least one window has appeared and all visible or minimized windows have closed. It gives background processes, such as the crash handler of a browser or WebView2, time to finish before the shutdown. A window that is minimized to the taskbar keeps the sandbox running.

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant U as User and File Explorer
    participant C as Menu, tray program, management interface, or CLI
    participant S as Background service (system rights)
    participant H as HCS, HCN, WFP, virtual disks
    participant G as Guest agent and Remote Desktop
    participant R as Window process of the sandbox

    U->>C: Right-click, drop, or run files
    C->>S: Send launch request over Named Pipe
    S->>H: Take over standby sandbox, or prepare disks and network
    S->>G: Send session key and connect GPU if enabled
    S->>G: Deliver files, connect shared folders, start target
    R->>S: Connect to verified local connection
    S-->>G: Relay window images, receive behavior records
    G-->>R: Show app windows and UAC prompts with colored frame
    Note over G: Watch both Job Objects, app windows, and exec commands
    G->>S: Report end of session after waiting periods
    S->>H: Shut down, compare disk if enabled, delete temporary disks
```

Figure 2 follows a launch in ten steps, up to the deletion of a temporary sandbox or the shutdown of a persistent one:

1. The user starts one or more files from File Explorer, the management interface, or the `sandvisor` command line. A large selection is passed through a temporary file with the paths. Launches in quick succession are combined by the tray program.
2. The program of the standard user sends the launch request to the background service over the Named Pipe. The request contains the paths, the way each item is delivered, the type of sandbox, the network mode, and any settings that apply only to this launch.
3. For a temporary sandbox, the service first tries to take over the paused standby sandbox. The template, network mode, graphics settings with the driver version, and processor and memory limits must match. If a user is already signed in to the standby sandbox, the launch must come from the same user. Otherwise, the service creates a new differencing VHDX disk, which stores only the changes made in this sandbox. It is connected under Logical Unit Number (LUN)[^lun] 0. With GPU-PV, a read-only disk with the graphics driver is connected as LUN 1. The service then sets up HCN and static WFP rules and starts the virtual machine through HCS.
4. When a virtual machine starts from the beginning, the service sends it a random 256-bit key before any user code runs. The guest accepts such a key only once per start. From then on, `SVA1` authentication with HMAC-SHA256[^hmac] protects every HvSocket connection, and both sides prove that they know the key. With GPU-PV, the guest first mounts the driver disk on LUN 1, and the GPU is connected afterwards.
5. When the user profile in the guest is ready, the service delivers each item in the way the user chose. It can copy the item into the sandbox over HvSocket. It can also share a single file read-only through Plan 9, or share a folder through Plan 9 with the rights of the user. A normal executable is created suspended, added to the Job Object and to monitoring, and then allowed to run.
6. The tray program starts the window process of the sandbox, or reuses it if it is already running. The window process connects to the verified local connection of the service. It signs in to the Remote Desktop service of the guest inside a hidden window, without asking the user.
7. The service relays the encrypted window images and the input of the user over authenticated HvSocket. At the same time, it stores the ETW behavior records in the SQLite database of the sandbox.
8. App windows and UAC prompts from the guest appear directly on the host desktop with a colored security frame. The progress notification disappears when the first sandbox window has the focus.
9. Inside the guest, the agent watches both Job Objects, the visible or minimized windows, and running `exec` commands. When all of them have ended and the short waiting periods are over, it reports the end of the session to the service. A restart of Windows inside the sandbox does not count as an end, as [Chapter 3](03-rail-latency-standby-and-gpupv.md) explains.
10. The service shuts down the virtual machine. If the check is enabled, it then examines the stopped disks one after another, read-only, to confirm which files the programs left behind. These files are called Artifacts. The service deletes the temporary driver disk on LUN 1. Finally, it deletes the LUN 0 disk of a temporary sandbox, or keeps the disk of a persistent sandbox for the next start.

The PC itself can also restart or shut down while sandboxes are running. The service therefore asks Windows to be told before other services stop. Windows then waits up to 45 seconds, and the service uses this time to shut down the persistent sandboxes in the normal way. An update of Sandvisor waits just as long. If a virtual machine does not end in this time, the service stops without it and cleans up at its next start.

Index: [Architecture Index](README.md) | Next: [Chapter 2: Storage hierarchy, templates, and Software Store](02-storage-templates-and-software-store.md)

## Terminology notes

[^vtx]: Intel VT-x is the virtualization feature of Intel x64 processors. It lets the operating system of a virtual machine run directly on the processor.

[^amdv]: AMD-V is the virtualization feature of AMD x64 processors. It does the same as Intel VT-x.

[^hypervisor]: A Hypervisor runs beneath the operating system. It assigns processor time and memory to virtual machines and keeps them separate.

[^slat]: SLAT (Second Level Address Translation) is a processor feature, called EPT on Intel and NPT on AMD processors. It lets a virtual machine reach only the memory assigned to it.

[^whp]: WHP (Windows Hypervisor Platform) is the most basic public virtualization interface of Windows. It runs virtual processors and maps memory, but it does not provide virtual devices.

[^wmi]: WMI (Windows Management Instrumentation) is the older management interface of Windows. The traditional Hyper-V tools use it, and its Hyper-V part is not available on Windows 11 Home.

[^hcs]: HCS (Host Compute System) is the Windows interface for creating and managing virtual machines and containers.

[^hcn]: HCN (Host Compute Network) is the network interface that belongs to HCS. It manages virtual switches, virtual network adapters, and network rules.

[^wsl2]: WSL 2 (Windows Subsystem for Linux 2) runs Linux on Windows in a lightweight virtual machine based on HCS and HCN.

[^wsb]: Windows Sandbox is a disposable desktop included in Windows 11 Pro and Enterprise. It is based on HCS and does not keep files after it closes.

[^gpupv]: GPU-PV (GPU Paravirtualization) lets several virtual machines share one physical GPU with the host, for 3D graphics and for video encoding.

[^vmbus]: VMBus is the internal bus of Hyper-V. It moves data between the host and virtual machines at high speed.

[^vmp]: The Virtual Machine Platform is an optional feature of Windows 11 that is available in every edition, including Home.

[^rail]: RAIL (Remote Applications Integrated Locally) is an extension of RDP that shows single app windows without the rest of the remote desktop.

[^vhdx]: VHDX is the virtual disk file format of Windows. It supports differencing disks, which store only what differs from a parent disk.

[^wfp]: WFP (Windows Filtering Platform) is the network filter built into the Windows kernel. Sandvisor uses static rules, which stay in force after a service crash and block forbidden traffic before address translation.

[^uac]: UAC (User Account Control) is the Windows permission prompt. Windows asks the user before a program receives administrator rights.

[^uipi]: UIPI (User Interface Privilege Isolation) is a Windows protection that stops programs with low privileges from operating the windows of programs with high privileges.

[^namedpipe]: A Named Pipe is a way for programs on the same Windows PC to communicate. The receiver can find out which user and which process is calling.

[^authenticode]: Authenticode is the digital signature format of Microsoft. It shows who published a program and whether the program was changed afterwards.

[^sid]: SID (Security Identifier) is the unique number that Windows assigns to each user and group.

[^pid]: PID (Process Identifier) is the number that Windows assigns to a running process.

[^skia]: Skia is an open source library for 2D graphics. Many user interface frameworks use it to draw with the GPU.

[^rdp]: RDP (Remote Desktop Protocol) is the Microsoft protocol that carries screen images, keyboard, mouse, and sound.

[^com]: COM (Component Object Model) is the Microsoft standard that lets programs use components written by others. File Explorer menus and the Remote Desktop client are based on it.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) turns a .NET program into machine code when it is published, so it runs without a separate .NET installation.

[^dwm]: DWM (Desktop Window Manager) is the part of Windows that draws windows, shadows, and animations. It can also report the exact visible edge of a window.

[^winrt]: WinRT (Windows Runtime) is the modern programming interface of Windows. Sandvisor uses it to show Windows 11 notifications.

[^guid]: GUID (Globally Unique Identifier) is a 128-bit number that is practically never assigned twice.

[^mica]: Mica is a window background of Windows 11 that shows a soft tint of the desktop wallpaper.

[^sta]: STA (Single-Threaded Apartment) is a COM rule that a component is used by only one thread. Window components such as the Remote Desktop client require it.

[^aumid]: `AppUserModelID` is an identifier that a program gives to its windows. The Windows taskbar shows windows with the same identifier as one group.

[^winget]: WinGet (Windows Package Manager) is the software installation tool of Microsoft and comes with a public software catalog.

[^msix]: MSIX is the app package format of Microsoft. Windows 11 requires it for entries in the top level of the context menu. A sparse package contains only the registration, and the program files stay in a normal folder.

[^sqlite]: SQLite is a small database that runs inside a program and stores its data in a file. Sandvisor uses it for behavior records and for reading the local software index.

[^hvsocket]: HvSocket (Hyper-V Socket) is a direct connection between the host and a virtual machine. It needs no network adapter or IP address.

[^plan9]: Plan 9 (9P) is a file sharing protocol. Windows uses it to offer host folders to a virtual machine without opening a network port.

[^etw]: ETW (Event Tracing for Windows) is the recording feature of Windows for process, file, registry, and network activity.

[^jobobject]: A Job Object is a Windows feature that manages a group of processes as one unit. It can limit their resources or end them together.

[^restartmanager]: Windows Restart Manager finds the processes that hold a file and asks them to close, which avoids a restart of the PC or of File Explorer.

[^appcontainer]: AppContainer is a restricted environment in which Windows runs packaged apps. A sparse MSIX package lets a classic desktop program use the Windows 11 menu without running in it.

[^reparsepoint]: An NTFS reparse point is a special entry in the file system that redirects a path to another location. Symbolic links and directory junctions use it. Sandvisor checks for reparse points so that nobody can redirect its files.

[^lun]: LUN (Logical Unit Number) is the number of a disk on a virtual disk controller. Sandvisor connects the system disk as LUN 0 and the optional graphics driver disk as LUN 1.

[^hmac]: HMAC-SHA256 is a verification method that uses a secret key. Host and guest use it to verify each other with the key created for each start.
