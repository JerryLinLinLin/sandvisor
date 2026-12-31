**English** | [简体中文](03-rail-latency-standby-and-gpupv.zh-CN.md) | [Architecture Index](README.md)

# Chapter 3: RAIL display, startup latency, and GPU-PV

## 1. Displaying app windows without a network

### Limits of nested desktops and ordinary remote desktop connections

A traditional desktop virtual machine shows a second, complete Windows desktop in a single window. This desktop has its own taskbar, Start menu, wallpaper, and window switcher. A user who works with a browser on the PC and a document in the virtual machine has to switch between two desktops again and again. This also disrupts window layouts on several monitors and switching with Alt+Tab.

The Remote Desktop Protocol (RDP)[^rdp] of Microsoft has an extension called RAIL[^rail] that shows single app windows without the desktop around them. RAIL works together with RDPEGFX[^rdpegfx], the graphics extension of RDP. It follows every main window in the guest, the Windows system inside the virtual machine. For each one, it creates a native window on the desktop of the host, the PC that runs Sandvisor. Sandbox windows can move across monitors, appear in Alt+Tab, and form groups on the host taskbar.

An ordinary RDP connection uses TCP/IP over a virtual network adapter. Two kinds of sandboxes have no such adapter: those without network access and those that use the VPN tunnel. The adapter is left out so that the sandbox cannot reach the network through it. The images of the windows therefore need a path that works without a network adapter.

### A local connection through HvSocket

Hyper-V offers such a path with HvSocket[^hvsocket], which runs over VMBus[^vmbus]. It carries data directly between the host and the virtual machine, without a network adapter or virtual switch. In the guest, the Remote Desktop service of Windows waits for connections at the loopback address `127.0.0.1:3389`. A loopback address can be reached only from the same system, and it works without a network adapter. TLS[^tls] encrypts the sign-in data and the images there.

Sandvisor joins a local connection in the guest and a local connection on the host through HvSocket. The guest agent is the Sandvisor service inside the guest. It accepts HvSocket connections only from the host and rejects connections from inside the guest. Every display connection begins with `SVA1`, the mutual authentication of Sandvisor. Host and guest prove to each other with HMAC-SHA256[^hmac] that they know the same key, and this takes only one exchange of messages. The key has 256 bits and is created anew for each start of the virtual machine. After both sides are verified, the guest agent passes the data on to `127.0.0.1:3389`.

On the host, the background service is the only Sandvisor program with system rights. It opens a temporary loopback address at `127.0.0.1` for each running sandbox and links it to the HvSocket connection. Any program on the host could connect to this address, so the service checks every connection before it passes on data. Windows keeps a table of TCP connections, from which the service reads the process ID (PID) of the connecting program. It also checks when that process was created, because Windows can give the PID of an ended process to a new one. The Security Identifier (SID)[^sid] of the user must match the owner of the sandbox. Official releases also check the Authenticode[^authenticode] signature. Only the window process of that sandbox can therefore use the connection.

### One window process for each sandbox

Each running sandbox has its own window process on the host, separate from the tray program and the management interface. It is compiled with Native AOT[^aot]. When it shows single app windows, it loads neither a user interface framework nor the Skia graphics library. The process uses `mstscax.dll`[^mstscax], the Remote Desktop component of Windows. This component needs a window of its own, which Windows identifies by a window handle (HWND)[^hwnd]. Users never see this window, because the Desktop Window Manager (DWM)[^dwm] hides it. It lies at position `(0, 0)` of the primary monitor and never becomes the active window. From there, the component can read the size and scaling of the monitors.

The Remote Desktop component is based on the Component Object Model (COM)[^com] and may be used only from one thread. Windows calls this rule Single-Threaded Apartment (STA)[^sta]. Each window process therefore has a dedicated thread that receives messages and handles them one after another. When many events arrive at once, one wake-up message stands for all of them, so the message queue of Windows cannot overflow. While the component is busy, it can take such a wake-up message out of the queue too early. The thread therefore keeps working until no task is left. On exit, it first waits until all calls of the component have returned. Removing the component during a call would not be safe.

### Five adjustments to Remote Desktop on Windows 11

Five adjustments make Remote Desktop on Windows 11 work reliably over HvSocket.

First, both sides use only TCP. The Remote Desktop client of Windows 11 normally also tries UDP through the RDPEUDP[^rdpeudp] extension. HvSocket carries only the TCP connection, so these attempts cause unnecessary waiting. A hostile guest could also send an unexpected protocol message (PDU)[^pdu] that requests UDP. The component would then send UDP packets to the loopback address of the host. Every software template therefore limits the Remote Desktop service to TCP. On the host, the window process turns off the two UDP settings of the component. It reads both settings back and refuses to connect if either one is not confirmed.

Second, Sandvisor turns off unused devices one by one. RDP can make devices of the host available in the guest. Windows 11 has a single setting that turns all of this off, but using it causes an error inside the component. RDPEGFX and RAIL are then not loaded, and app windows cannot be shown. Sandvisor therefore keeps the general function active and turns off each kind of device separately. This covers drives, smart cards, Plug and Play (PnP)[^pnp] devices, and point-of-service (POS) devices. It also covers devices and drives that are added later, and the location of the PC. A Remote Desktop server can also ask the client to connect to a different server. The window process turns this function off, reads the setting back, and refuses to connect if it is not confirmed. A compromised guest therefore cannot redirect the connection to a network adapter of the host.

Third, Sandvisor sends two scaling values and ignores mouse positions from the guest. The RDP specification has one value for the exact scaling of the desktop and one for the device, which can only be `100`, `140`, or `180`. Windows ignores the first value if the second is missing. When it connects, the window process reads the DPI[^dpi] of the monitor and sends both values. The interactive desktop, which shows the whole desktop of the guest in one window, sends them again when the scaling changes. The window process also tells the component to discard mouse positions that the guest sends. Programs and automation in the sandbox therefore cannot move the mouse of the host.

Fourth, Sandvisor avoids white windows after a reconnection. The screen size must not change at the moment when the sign-in to an existing session is completed. Such a change can crash `RdpIdd.dll`[^rdpidd], the display driver of Remote Desktop in the guest, and the windows then stay white. The interactive desktop therefore remembers the size and scaling of its connection and sends an update only when they have really changed. It waits until 250 milliseconds have passed without another change. The advance sign-in described in section 2 also uses the screen size and scaling of the host. A later connection can therefore show windows without changing the screen size first.

Fifth, both sides enforce a clipboard that works in only one direction. If the user allows copying only from the host to the sandbox, the Remote Desktop policy of the guest blocks the opposite direction. On the host, the window process switches the component to manual clipboard synchronization and reads the setting back. If the setting is not confirmed or a required interface is missing, the process turns off the shared clipboard.

### Colored window frames and UAC prompts

Every visible sandbox window has a colored frame and a label with the name of the sandbox. Users can therefore tell sandbox apps from host programs at a glance. The window size that Windows normally reports includes an invisible margin for the shadow. Sandvisor asks DWM for the visible edges instead, so the frame touches the window without a gap.

The frame must also be at the right level among the other windows. Windows sorts windows into a normal level and a level that always stays on top. A frame that is always on top would cover unrelated host windows. A frame on the normal level would disappear behind sandbox dialogs that are always on top. Sandvisor watches for changes of the active window and of the window order. Each frame stays directly above its sandbox window and on the same level.

The frames also protect against deception. A hostile program in the guest can open a window without a title or border, or outside the visible screen, to imitate a dialog of the host. Sandvisor therefore draws a frame around every visible sandbox window of at least 24x24 device-independent pixels (DIP)[^dip], whatever its title or style. There are two exceptions. The first covers small tooltips of at most 48x48 DIP that cannot become active. The second covers invisible windows that only hold an icon and are identified as such by the RAIL protocol. This second exception ends as soon as the window is closed, because Windows may give the same handle to a new window.

A guest must not be able to use up the resources of the host either. By default, Windows allows each process 10,000 window objects, called USER handles. Thousands of hidden guest windows could reach this limit. Sandvisor therefore creates a frame only when a window becomes visible and deletes it when the window is hidden or minimized. Each session is limited to 512 monitored windows and 128 visible frames.

By default, User Account Control (UAC)[^uac] shows its prompt on a separate secure desktop. A RAIL connection then turns black or disconnects. The software template therefore sets the guest to show UAC prompts on the normal desktop. The prompt, which comes from the Windows program `consent.exe`, appears on the host desktop with the colored frame of the sandbox. If the user approves, the guest agent adds the elevated process and its child processes to a second, privileged Job Object[^jobobject]. Sandvisor can therefore tell when all programs of a temporary sandbox have ended, with or without administrator rights.

### Windows that stay in the background

A program that opens a window normally receives keyboard focus. This is helpful when a person starts the program and disruptive when a script does so while the person types in another window. Sandvisor therefore separates the two cases. During GUI automation, new sandbox windows open behind the window in use, and existing ones may not move to the front on their own. The restriction is temporary: each automation command renews it for about a minute, and it ends soon after the last command. A click on the window or its taskbar button still brings it forward at once, because that action shows clear intent. Users who prefer this behavior at all times can turn on the setting that keeps sandbox windows in the background.

![Figure 1 Displaying app windows over an authenticated HvSocket connection](../assets/fig3-rail-hvsocket-pipeline.svg)

Figure 1 follows window images, UAC prompts, and user input between the guest and the host:

1. Sandbox apps and UAC prompts draw their windows through the graphics interfaces of Windows. If GPU Paravirtualization (GPU-PV)[^gpupv] is turned on, the GPU of the host does the drawing. Otherwise, the WARP[^warp] software of Windows draws on the processor.
2. The Remote Desktop service in the guest uses RAIL and RDPEGFX to capture main windows and UAC prompts. It applies the clipboard policy of the guest and waits for connections at `127.0.0.1:3389`, protected by TLS.
3. The guest agent accepts HvSocket connections only from the host and rejects those from inside the guest. After the mutual `SVA1` authentication with HMAC-SHA256, it passes the data on to port 3389.
4. The background service opens a temporary loopback address at `127.0.0.1` and links it to HvSocket. Before it passes on data, it checks the PID, the creation time, the user, and the Authenticode signature of the connecting process.
5. The window process runs `mstscax.dll` in a hidden window on its STA thread. It signs in with credentials protected by DPAPI[^dpapi], uses only TCP, sends both scaling values, and discards mouse positions from the guest.
6. App windows and UAC prompts appear on the Windows 11 desktop with frames that match their edges and level. Keyboard and mouse input returns over the same authenticated connection.

Table 1: Guest settings in every software template

| Area | Setting | Purpose |
| :--- | :--- | :--- |
| Remote Desktop address | Turned on at the loopback address of the guest (`127.0.0.1:3389`) | Displays app windows with TLS encryption and without a virtual network adapter |
| Transport protocol | Only TCP in the guest, UDP turned off on the host | Avoids waiting times over HvSocket and prevents UDP packets on the loopback address of the host |
| Starting programs | Any program may start, even if it is not on a list | Opens programs, installers, documents, and folders without a list of approved apps |
| Graphics and video | Hardware graphics preferred, H.264 video in full color (AVC 444)[^avc444] | Uses the GPU when GPU-PV is turned on and keeps desktop text sharp |
| UAC prompts | Shown on the normal desktop | Shows `consent.exe` on the host desktop with the colored frame of the sandbox |
| Sessions without windows | Kept for 1 hour before Windows signs out | Preserves the prepared session while the standby sandbox waits |
| Clipboard | Windows policy for the allowed direction | Works together with the check on the host, so data cannot leave the sandbox against the setting |
| Memory and background activity | Fixed size range for the paging file, no hibernation in the guest, no automatic updates of Windows and Edge | Prevents a shortage of virtual memory when more memory is promised than is physically available, and reduces background activity |

## 2. Shorter startup and advance sign-in

Three things delay the first app window on Windows 11, even if a virtual machine is already running in the background. First, a program with a large user interface framework needs time to load before it can begin the RDP connection. Second, the Remote Desktop service of the guest must become available, and Windows must create the profile of a new user. This takes several seconds. Windows creates the user registry file `UsrClass.dat`, runs its first-use tasks (Active Setup and AppReadiness), and registers the included AppX[^appx] apps. Third, a new session in Windows Terminal Services (WTS)[^wts] starts the programs `userinit.exe`, `rdpinit.exe`, and `rdpshell.exe` one after another. Only then can the first window appear.

Sandvisor shortens these delays with three measures. The last one relies on the standby sandbox. This is a virtual machine that Sandvisor starts in advance and then pauses until the next launch of a temporary sandbox.

### Measure 1: Start faster on the host

The first measure removes unnecessary waiting on the host. For app windows, the window process uses only Win32 code and loads neither the Avalonia framework nor Skia. It therefore begins the RDP connection within milliseconds. Because both sides use only TCP, no time is lost on failed UDP attempts.

The background service also runs independent tasks at the same time. While the VPN starts in the guest, files are already being copied into the sandbox. The VPN programs are sent to the guest in parallel as well. A launch may also arrive while a standby sandbox with matching settings is still starting. In this case, the launch takes over that virtual machine directly, which saves a pause and a resume.

Several short delays are reduced too. The clipboard policy is set while the standby sandbox is prepared, so a launch needs fewer requests to the guest. After the GPU is connected, Sandvisor checks every 50 milliseconds whether it is ready. After a launch, Sandvisor waits 15 seconds before it prepares the next standby sandbox. The new app can then show its first window without competing with another virtual machine for the SSD and the processor.

### Measure 2: Do less work in the guest

The second measure shortens the time before the sign-in. Sandvisor has to know when the Remote Desktop service is ready. Test connections to port 3389 would each start an unnecessary TLS exchange in this service. The guest agent therefore reads the list of open TCP ports from the Windows kernel. It looks for port 3389 at the IPv4 addresses `0.0.0.0` or `127.0.0.1`, or at a general IPv6 address that also accepts IPv4. The agent also waits until Windows records in the registry that Windows Setup and the first-boot setup (OOBE)[^oobe] are complete. This prevents a sign-in while Windows is still setting up parts of the registry.

The user profile is created once, when the template is made, and no longer at every launch. Before a new software template becomes read-only, Sandvisor tries to sign in to the full desktop of its virtual machine in a hidden window. If this attempt fails, the template is still completed. During the sign-in, Windows 11 creates `UsrClass.dat`, runs Active Setup, completes AppReadiness, and registers the included AppX apps. The results remain in the template. Every sandbox based on it starts with a finished user profile.

Less background activity also keeps the processor and the disk free during startup. [Chapter 2](02-storage-templates-and-software-store.md) describes the settings for this. By default, templates turn off automatic updates of Windows and Microsoft Edge, scheduled background tasks, and the evaluation mode of Smart App Control. They also prevent command windows from flashing at sign-in. New sandboxes turn off SmartScreen and the real-time protection of Microsoft Defender in the guest during startup. Users can turn both on again in Default Sandbox Settings.

### Measure 3: Sign in to the standby sandbox in advance

After the first two measures, the sign-in itself is the longest remaining delay. If the host has at least 12 GiB of memory, Sandvisor completes the sign-in while it prepares the standby sandbox. The background service opens a RAIL connection that signs in to session 1 of the guest. When the RAIL programs in the guest are ready, the connection closes. Windows then keeps the session in the `WTSDisconnected` state, which means that the user stays signed in without a connection. The template settings keep such a session for 1 hour, so Windows does not end it too early. The virtual machine is then paused. It uses no processor time and no video memory until a launch.

The advance sign-in needs an RDP client that runs in the background on the PC of the user. It must not disturb the screen, and it must keep users apart. Sandvisor meets both requirements with two processes and a hidden desktop.

A Windows session can contain several desktops, each with its own windows. The monitor shows only the active one. The service first starts a coordinator process, called P1, on the normal desktop. P1 is created suspended, so none of its code runs yet. It belongs to a Job Object that ends the process as soon as the service closes the object. Once it runs, P1 reads the screen size and the scaling of the monitors. The prepared session therefore matches later connections, and the screen size does not have to change. P1 then creates a private, hidden desktop without the right to switch the monitor to it. The user therefore sees no unexpected windows and does not lose keyboard focus.

P1 then creates a worker process, called P2, on the hidden desktop. P2 is also suspended at first and has a Job Object of the same kind. P1 reports the PID and the creation time of P2 to the service through an authenticated pipe. Before the service opens the RDP connection, it checks P2 in eight ways. P2 must still exist, belong to the Job Object of P1, have the reported creation time, and be a child process of P1. It must also belong to the same WTS session, the same user, and the same privilege level, and it must run from the correct `Sandvisor.App.exe` file. While P2 is being approved, the service keeps a handle to it open. A handle is a reference to a process, and Windows does not reuse the PID while one is open. Only P2 may use the connection.

A PC can have several users, and launches can overlap. Session 1 is prepared on behalf of one host user, so the virtual machine belongs to that user permanently from then on. A conflict could arise if user B starts an app while Sandvisor begins to prepare the same virtual machine for user A. Without protection, user B could receive a session that was prepared for user A. Sandvisor prevents this with the Dekker protocol[^dekker]. Each side first announces what it is doing and then checks what the other side has announced. The preparation records its user and then checks whether a launch has taken over the virtual machine. It does this before it opens the RDP connection. The launch first takes over the virtual machine and then checks for which user it is being prepared. A memory barrier makes the processor keep this order, so the two sides cannot both miss each other. If the preparation has already begun for a different user, the launch gives up this virtual machine immediately.

As soon as the service lets P2 connect, it records that the virtual machine has been opened for this user. If the preparation then fails, takes too long, or is interrupted, the service deletes the virtual machine. A virtual machine that was opened for one user is never offered to others again.

Work on templates with administrator rights needs one more safeguard. When an administrator signs in, Windows creates two linked access tokens. An access token is the record of the rights that a process has. One token is limited and has a Medium Integrity Level (IL)[^il]. The other has full rights and a High IL. A normal query returns only the limited token. If the helper processes ran with it, any ordinary program on the same desktop could tamper with them. When the service prepares or maintains a template with administrator rights, it therefore uses the full token and runs P1 and P2 at High IL.

Settings may change after a session has been prepared. The program `rdpclip.exe` handles the clipboard in the guest and starts during the preparation with the default setting. If a launch needs a different clipboard policy, the guest agent ends this program. It then starts the verified file `%SystemRoot%\System32\rdpclip.exe` again with standard user rights. Sandvisor also keeps track of the user who is working at the PC, even after Fast User Switching. System service accounts do not count. When this user changes the template, network, GPU, processor, memory, or clipboard settings, Sandvisor updates the standby sandbox automatically.

![Figure 2 Advance sign-in on a hidden desktop](../assets/fig3a-startup-latency-priming.svg)

Figure 2 shows the advance sign-in in six stages:

1. On hosts with at least 12 GiB of memory, Sandvisor records the active user. It then checks whether a launch has already taken over the virtual machine.
2. The service starts P1 on the normal desktop, at High IL for templates that need administrator rights. P1 reads the screen size and scaling and creates a hidden desktop that cannot be brought to the monitor.
3. P1 creates P2 on the hidden desktop. The service checks P2 in eight ways, keeps a handle to it open, and lets only P2 use the loopback connection.
4. When P2 begins to run, the virtual machine counts as opened for this user. P2 signs in to the guest over a connection with `SVA1` authentication and completes session 1. Nothing appears on the screen of the host.
5. When session 1 is ready, P2 disconnects. The session enters the `WTSDisconnected` state, and Sandvisor pauses the virtual machine. If anything fails after the virtual machine was opened for the user, it is deleted.
6. A matching launch by the same user takes over the virtual machine and checks the recorded user once more. `rdpclip.exe` restarts only if the clipboard policy has changed. The window process then connects to session 1.

## 3. GPU sharing with a separate driver disk

### Three obstacles on Windows

Office apps, terminals, and ordinary websites run reliably when WARP draws them on the processor. Programs for 3D design, browsers with GPU acceleration, and high-resolution video benefit greatly from a physical GPU. Windows offers GPU-PV for this purpose. The guest receives a virtual graphics adapter called Virtual Render Device (VRD)[^vrd]. This adapter sends Direct3D graphics and video encoding over VMBus to the NVIDIA, AMD, or Intel GPU of the host.

Reliable use of GPU-PV on Windows 11 PCs is made difficult by three limits of Windows.

First, a guest with GPU-PV cannot use a general display driver. It needs exactly the same driver packages as the host. Windows keeps them in a folder called DriverStore. The guest also needs additional system files, which the driver lists under names that begin with `CopyToVm`. Copying several gigabytes of drivers into the VHDX[^vhdx] disk of every sandbox would slow down startup. The disk would also have to be opened on the host, and shared parent disks must never change. Sharing the DriverStore folder through Plan 9[^plan9] would make file access slower. Windows might also look for the driver before the folder is available, and starting the device would then fail.

Second, the virtual disk driver of Windows locks the top disk file of a chain for one virtual machine. If two virtual machines connect the same driver disk at the same time, a sharing conflict occurs, even if the disk is read-only.

Third, two problems arise if the GPU is assigned in the default mode of the Host Compute System (HCS)[^hcs] when a virtual machine is created. HCS is the Windows interface for virtual machines. In this mode, the virtual GPU appears before the driver is available in the guest. If a virtual display or a Remote Desktop session is used on the host, HCS also skips additional GPUs that are not used to start the PC. It gives no error message. In addition, a GPU connected at startup occupies video memory of the host, even while the standby sandbox is waiting.

### Driver disk on LUN 1 and later connection of the GPU

Sharing the graphics driver gives attackers slightly more ways to reach the kernel drivers of the host. GPU-PV is therefore off by default in Quick Launch, in Settings, and for new sandboxes. When it is on, Sandvisor overcomes all three limits with a separate driver disk. The Windows disk of the sandbox is never opened on the host for this.

The driver files are collected once for each version of the host graphics driver. Sandvisor first finds the GPUs that can be shared. It writes the device path in the capital letters that HCS expects, because HCS distinguishes between capital and small letters. It then finds every file that belongs to the driver. These files are named in the main driver description (INF)[^inf], in its extensions, and in other INF files that it includes. The packages for OpenGL, Vulkan, and OpenCL belong to them as well. Sandvisor also collects the `CopyToVm` files, but it leaves out the protected Visual C++ runtime libraries.

Sandvisor sorts the file list and calculates its SHA-256[^sha256] checksum, which becomes the name of the driver disk. This read-only VHDX disk uses the NTFS file system. It is created under the mount lock, which lets the host connect only one virtual disk at a time. An entry in the partition table (GPT)[^gpt] tells Windows not to assign a drive letter, so no unexpected drive appears in File Explorer. Access Control Lists (ACLs)[^acl] allow standard users to read and run the files. The same rights are given to AppContainer and Low Privilege AppContainer[^appcontainer], the restricted identities that the GPU processes of Chromium and Edge use. These browsers can therefore load the graphics libraries without errors. When the disk is complete, the partition and the disk file on the host are both marked read-only. Driver disks of older driver versions are deleted when the background service starts.

The shared driver disk is never connected to a virtual machine directly. Each sandbox with GPU acceleration receives its own small, temporary differencing disk above it, which uses Copy-on-Write[^cow]. This disk is connected read-only to the virtual SCSI[^scsi] controller as Logical Unit Number (LUN)[^lun] 1. All virtual machines read the same driver data without lock conflicts. Each differencing disk is deleted when its virtual machine exits.

In the guest, the guest agent finds the volume on LUN 1 and connects it to the folder `C:\Windows\System32\HostDriverStore\`. The NTFS driver in the Windows kernel reads this folder directly, so neither Plan 9 nor WinFsp[^winfsp] slows it down. The connection also remains when the guest agent restarts. The agent then copies new or changed `CopyToVm` files to `System32` and to `SysWOW64`, the system folder for 32-bit programs. These copies are normal writable files. The protected Visual C++ runtime libraries are skipped.

The GPU is connected only after the drivers are in the guest. For a standby sandbox, Sandvisor connects LUN 1 and prepares the drivers before the pause. It connects the GPU at launch. A paused standby sandbox therefore uses no video memory of the host and no share of the GPU. At launch, the service tells HCS exactly which GPU to connect and so avoids the problems of the default mode. The guest agent then checks the virtual graphics adapter every 50 milliseconds for up to 6 seconds. If Windows reports device error 43 or 10, which can be temporary, the agent turns the device off and on again once. If the GPU still does not start, the session uses WARP, and Sandvisor adds a warning to the activity records.

![Figure 3 GPU sharing with a separate driver disk for each virtual machine](../assets/fig3b-gpupv-architecture.svg)

Figure 3 shows the six stages of GPU sharing:

1. Sandvisor finds the GPUs of the host that can be shared and collects all files of the driver, including the `CopyToVm` files.
2. Under the mount lock, it creates a VHDX driver disk that is named after a SHA-256 checksum. The restricted GPU processes of browsers may read and run its files. The partition has no drive letter, and both the partition and the disk file are read-only.
3. Each virtual machine with GPU acceleration connects its own temporary differencing disk read-only as LUN 1, which avoids lock conflicts.
4. In the guest, the agent connects LUN 1 to the `HostDriverStore` folder without WinFsp. It then copies new or changed `CopyToVm` files.
5. The standby sandbox pauses at this point and uses no video memory. At launch, the service connects the selected GPU. The agent checks the device every 50 milliseconds and restarts it once after device error 43 or 10.
6. Direct3D graphics and H.264 AVC 444 encoding run on the GPU of the host. If the GPU fails, WARP takes over. While a GPU is connected, the sandbox cannot hibernate to a `.vmrs` file.

## 4. Standby sandbox, hibernation, and lifecycle

### Saving power and handling errors in standby

The standby sandbox makes temporary sandboxes start faster. It must not use up the battery of a laptop, write to the SSD during sleep, or try again endlessly when memory is low. HCS tells the background service when a virtual machine has ended, so the service does not have to check at regular intervals. A paused standby sandbox therefore causes no processor work for such checks.

On Windows 11 laptops, the service is notified when Modern Standby[^modernstandby] begins and ends. When the PC goes to sleep, the service cancels planned retries and postpones a preparation that has already begun. This avoids writing to the disk during sleep. After the PC wakes up, the service waits briefly until the network and the disks of the host are stable. It then checks and prepares the standby sandbox again.

The preparation can fail when memory or disk space is short. In this case, the service deletes the incomplete files and retries up to three times, after 5 seconds, 15 seconds, and 45 seconds. If all three retries fail, it stops and shows an amber status in the top bar. As soon as a running sandbox closes and frees resources of the host, the service tries again automatically.

### Encrypted hibernation of persistent sandboxes

A persistent sandbox can save the running memory of its guest to a Hyper-V file with the extension `.vmrs`. The user can then return to the workspace faster. HCS cannot save the memory while a GPU or a shared folder is connected to the virtual machine. This applies to GPU-PV, to Plan 9, and to Virtual Plan 9, the read-only file sharing of Sandvisor. Hibernation is therefore possible only for persistent sandboxes without these connections and without hardware changes that still have to take effect.

Saving follows a fixed order that protects the files and the session key. The service first cancels running commands. It then stops monitoring and the VPN connection and closes the programs for interface automation in the guest. Next, the guest writes all pending data to its NTFS volumes, and the service closes the RDP connection. After it has deleted older hibernation files, HCS writes the memory to the `.vmrs` file. The restored guest will continue with the same 256-bit key for `SVA1` authentication, which is created at each start and exists only in memory. The host therefore encrypts this key before the virtual machine is turned off. It uses DPAPI with a key that belongs to this PC, and no prompt appears. The encrypted key is written as `.vmrs.key` in a single step that cannot leave a partial file. The folder of the sandbox is open only to administrators.

When the sandbox resumes, the service restores the memory from `.vmrs`. It decrypts `.vmrs.key`, continues the `SVA1` connections, and deletes both files. A saved state can be used only if the virtualization environment has not changed. A Sandvisor upgrade, a snapshot, an offline compaction, or a hardware change therefore deletes both files automatically. The same happens if a Windows update makes them incompatible. The sandbox then starts normally from its undamaged persistent disk, and no workspace files are lost.

### Restarting Windows inside a sandbox

Some installers finish their work only after Windows restarts. On a physical computer the machine simply starts again. A virtual machine created through HCS ends instead, and Hyper-V reports to the host why it ended. When the reason is a restart requested from inside, Sandvisor completes the restart on behalf of the guest. It releases the old virtual machine and starts a new one from the same disk, with a new network endpoint and a new session key. It then connects shared folders and monitoring again.

As with any restart, files survive and the contents of memory do not. This also holds for temporary sandboxes, whose disk is kept until the sandbox really closes. Sandvisor does not start the original program a second time, because an installer that needs to continue has registered itself with Windows for that purpose.

The host declines the restart in two situations. A sandbox that shows signs of tampering is preserved for investigation. A sandbox that restarts too often within a few minutes is closed, so that a fault or a hostile program cannot trap the host in an endless cycle.

```mermaid
%%{init: {'theme': 'neutral'}}%%
stateDiagram-v2
    [*] --> TemplateReady : 1. Base image and templates checked
    TemplateReady --> StandbyPaused : 2. Standby sandbox prepared and paused (no CPU, no video memory)
    TemplateReady --> StandbyFailed : Three retries failed (5s, 15s, 45s)
    StandbyFailed --> StandbyPaused : New attempt after a sandbox closes
    TemplateReady --> FullStartup : 2. Normal start for a persistent sandbox or custom template
    StandbyPaused --> Running : 3. Launch takes over the standby sandbox, GPU connected if turned on
    FullStartup --> Running : Windows starts, SVA1 key sent, windows or commands connected
    Running --> Restarting : 3. Windows inside the sandbox restarts
    Restarting --> Running : 3. Same disk, new virtual machine and session key
    Running --> ShuttingDown : 4. All windows, processes, and commands have ended
    Running --> Hibernated : 4. State saved on request (.vmrs and encrypted .vmrs.key)
    Hibernated --> Running : 2. Memory and SVA1 key restored
    Hibernated --> FullStartup : 2. Normal start after an upgrade, snapshot, GPU-PV, Plan 9, or other changes
    ShuttingDown --> Destroyed : 5. Temporary sandbox, disks on LUN 0 and LUN 1 deleted
    ShuttingDown --> Persisted : 5. Persistent sandbox, LUN 1 deleted, LUN 0 kept
    Persisted --> FullStartup : Next start from the persistent disk
    Destroyed --> [*]
```

Figure 4 shows the lifecycle of a sandbox, from the checked template to the final cleanup:

1. In the state TemplateReady, the base image and the software templates have passed three checks. They are compatible, they are read-only, and their disk chain is complete.
2. A sandbox can start in one of three ways. A temporary sandbox with default settings takes over the paused standby sandbox. If preparing it fails, the service retries after 5, 15, and 45 seconds, and again when another sandbox closes. A persistent sandbox or a sandbox with a custom template starts Windows normally. A hibernated persistent sandbox resumes from `.vmrs` and `.vmrs.key`, or starts normally if the files are no longer valid.
3. A running sandbox shows app windows and connects to the prepared session 1 if there is one. The GPU can be connected at this stage, and settings can change while the sandbox runs. Commands without windows and GUI automation are also possible. A restart requested inside the guest leads through Restarting back to Running on the same disk.
4. The sandbox shuts down automatically when all monitored windows, all processes in the standard and privileged Job Objects, and all commands have ended. A persistent sandbox can also hibernate, but only on request and only without GPU-PV and Plan 9. The guest first writes pending data to its NTFS volumes. The service then saves `.vmrs` and the key file `.vmrs.key`, which DPAPI protects.
5. For a temporary sandbox, cleanup deletes the disks on LUN 0 and LUN 1. It also starts a new attempt to prepare the standby sandbox if all earlier retries failed. For a persistent sandbox, cleanup deletes only the temporary graphics driver disk on LUN 1. The disk on LUN 0 and the database with behavior records remain.

Previous: [Chapter 2: Storage hierarchy, templates, and Software Store](02-storage-templates-and-software-store.md) | Index: [Architecture Index](README.md) | Next: [Chapter 4: Network isolation, VPN tunneling, and file exchange](04-networking-vpn-and-file-exchange.md)

## Terminology notes

[^rdp]: RDP (Remote Desktop Protocol) is the Microsoft protocol that carries screen images, keyboard, mouse, and sound.
[^gpupv]: GPU-PV (GPU Paravirtualization) lets several virtual machines share one physical GPU with the host.
[^rail]: RAIL (Remote Applications Integrated Locally) is an extension of RDP that shows single app windows without the rest of the remote desktop.
[^rdpegfx]: RDPEGFX (Remote Desktop Protocol Graphics Pipeline Extension) is the extension of RDP that carries images. It supports single windows and video with full color.
[^hvsocket]: HvSocket (Hyper-V Socket) is a direct connection between the host and a virtual machine. It needs no network adapter or IP address.
[^vmbus]: VMBus is the internal bus of Hyper-V. It moves data between the host and virtual machines at high speed.
[^tls]: TLS (Transport Layer Security) is the usual encryption protocol for network connections. HTTPS is built on it.
[^hmac]: HMAC-SHA256 is a verification method that uses a secret key. It proves that a message comes from someone who knows the key and that the message was not changed.
[^sid]: SID (Security Identifier) is the unique number that Windows assigns to each user and group.
[^authenticode]: Authenticode is the digital signature format of Microsoft. It shows who published a program and whether the program was changed afterwards.
[^mstscax]: `mstscax.dll` is the Remote Desktop client that comes with Windows. Other programs can use it as a component.
[^hwnd]: An HWND (window handle) is the number by which Windows identifies a window.
[^dwm]: DWM (Desktop Window Manager) is the part of Windows that draws windows, shadows, and animations.
[^sta]: STA (Single-Threaded Apartment) is a mode of COM in which all calls to a component run on the same thread.
[^com]: COM (Component Object Model) is the Microsoft standard through which programs use components of Windows.
[^rdpeudp]: RDPEUDP is the extension of RDP that sends data over UDP. Sandvisor turns it off on the host and in the guest.
[^pdu]: A PDU (Protocol Data Unit) is a single message of a protocol. The RDP client and server exchange such messages.
[^pnp]: PnP (Plug and Play) is the part of Windows that detects devices, loads their drivers, and reports device errors.
[^dpi]: DPI (Dots Per Inch) states how many pixels a monitor has per inch. Windows uses it to choose a scaling such as 100%, 150%, or 200%.
[^rdpidd]: `RdpIdd.dll` is the Windows driver that provides a virtual monitor for Remote Desktop sessions.
[^aot]: Native AOT (Ahead-of-Time compilation) turns a .NET program into machine code when it is published, so it runs without a separate .NET installation.
[^dip]: A DIP (Device-Independent Pixel) is a unit of length that does not depend on the monitor. At 100% scaling (96 DPI), it equals one pixel.
[^uac]: UAC (User Account Control) is the Windows permission prompt. Windows asks the user before a program receives administrator rights.
[^jobobject]: A Job Object is a Windows feature that manages a group of processes as one unit. It can limit their resources or end them together.
[^warp]: WARP (Windows Advanced Rasterization Platform) is the part of Windows that draws Direct3D graphics on the processor when no GPU is available.
[^dpapi]: DPAPI (Data Protection API) is the encryption feature of Windows that protects keys and passwords stored on the PC.
[^avc444]: AVC 444 is a form of H.264 video that keeps the full color of every pixel. Edges of small text therefore stay sharp.
[^appx]: AppX is the older app package format of Windows. Many apps that come with Windows still use it and are registered at the first sign-in of a user.
[^wts]: WTS (Windows Terminal Services) is the part of Windows that manages user sessions. It separates background services from signed-in users.
[^oobe]: OOBE (Out-of-Box Experience) is the setup that Windows runs at its first start. It sets the computer name, the region, and the user accounts.
[^dekker]: The Dekker protocol is a method by which two tasks avoid a conflict without a lock. Each task announces its action first and then checks the action of the other.
[^il]: An IL (Integrity Level) is a level of trust that Windows gives to each process. A process with a lower level cannot change one with a higher level.
[^vrd]: The VRD (Virtual Render Device) is the virtual graphics adapter that a guest sees with GPU-PV. Windows installs it with the driver file `vrd.inf`.
[^vhdx]: VHDX is the virtual disk file format of Windows. It supports differencing disks, which store only what differs from a parent disk.
[^plan9]: Plan 9 (9P) is a file sharing protocol. Windows uses it to offer host folders to a virtual machine without opening a network port.
[^hcs]: HCS (Host Compute System) is the Windows interface for creating and managing virtual machines and containers.
[^inf]: An INF file (Setup Information File) is a text file that tells Windows which files belong to a driver and where to copy them.
[^sha256]: SHA-256 is a method that calculates a checksum of 256 bits from data. If the data changes, the checksum changes as well.
[^gpt]: GPT (GUID Partition Table) is the list of partitions on a modern disk. It can mark a partition as read-only or as having no drive letter.
[^acl]: An ACL (Access Control List) is a set of rules that states who may access a file, a network address, or another resource.
[^appcontainer]: AppContainer (`S-1-15-2-1`) and Low Privilege AppContainer (`S-1-15-2-2`) are restricted Windows identities. Browsers use them to run risky work with few rights.
[^cow]: Copy-on-Write is a storage method that saves space. Virtual machines read the same data, and only changed parts are written to their own disks.
[^scsi]: SCSI (Small Computer System Interface) is a standard for connecting disks. Hyper-V offers virtual machines a virtual SCSI controller.
[^lun]: A LUN (Logical Unit Number) is the number of a disk on a SCSI controller. Sandvisor uses LUN 0 for Windows and LUN 1 for graphics drivers.
[^winfsp]: WinFsp is a signed open source component that lets a normal program provide a folder or drive to Windows. Sandboxes use it to show shared folders.
[^modernstandby]: Modern Standby is the sleep mode of many Windows 11 laptops. The PC uses little power but can stay connected to the network.
