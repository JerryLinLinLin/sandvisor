**English** | [简体中文](02-storage-templates-and-software-store.zh-CN.md) | [Architecture Index](README.md)

# Chapter 2: Storage hierarchy, templates, and Software Store

## 1. Layered virtual disks

A full Windows 11 installation takes up tens of gigabytes. Copying a complete image for every sandbox would fill the disk of the host, the PC that runs Sandvisor. It would also add several minutes to every launch. The VHDX[^vhdx] virtual disk format of Windows avoids this with Copy-on-Write[^cow]. A differencing disk stores only what differs from another disk, which is called its parent. Several differencing disks can be stacked into a chain above a parent that never changes. The Windows system inside the virtual machine is called the guest. When the guest reads an unmodified file, the virtual disk driver finds the data in a parent disk. New downloads, installed software, and registry changes are written only to the top disk of the chain.

Many virtualization tools keep the operating system and their own guest software in one template disk. This makes maintenance difficult. When a new version changes its guest software, services, or default policies, users must import a Windows ISO[^iso] of several gigabytes again. Sandvisor uses two separate read-only layers. The lower layer contains only Windows. The upper layer contains everything that Sandvisor adds.

The lowest layer, Tier 0, is the base image. On first import, the user provides an official ISO of Windows 11 Pro, Enterprise, or Education. The background service, the only Sandvisor program with system rights, creates a virtual disk that grows as data is written. It copies the chosen Windows edition to this disk with DISM[^dism]. It then adds the UEFI[^uefi] startup files and creates the BCD[^bcd] startup configuration directly, without starting a virtual machine. Finally, it compacts the disk and makes it permanently read-only. The first-boot setup of Windows (OOBE)[^oobe] has not run on this disk. The disk also contains no files from Sandvisor, WinFsp[^winfsp], or the VPN feature. Because it holds only original Windows files, one base image remains usable across major Sandvisor versions.

Tier 1 is the software template. The service creates a differencing disk above the base image and prepares it in two steps. It first adds files while the virtual machine is off. It then starts the virtual machine and lets the first-boot setup of Windows run without user input. Each template receives its own random names. They cover the install folder, file name, and Windows service name of the guest agent, which is the Sandvisor service inside the guest. The computer name, the password of the local administrator, and the Named Pipe[^namedpipe] used to track windows are random as well. The ETW[^etw] recording session is named with a neutral prefix and random hexadecimal digits. The host encrypts the generated password with DPAPI[^dpapi] and a key that belongs to this PC. Only then does it save the information about the template.

On the host, the guest agent and the VPN tunnel program carry Authenticode[^authenticode] signatures. When a template is prepared offline, the host removes these signatures in memory and then writes the files to the template disk. It also compares the included WinFsp installer with a fixed SHA-256[^sha256] checksum and adds the signed Wintun[^wintun] network driver.

Running virtual machines receive components through HvSocket[^hvsocket]. In this case, the host first verifies the full signature and then removes it in memory. This applies to the guest agent, the VPN tunnel program, and the optional API tracing library. The library is written in C and is never stored in a template. It is a PE[^pe] file that also records its own name. The host replaces this name in memory with the random, neutral file name used in that sandbox. It then recalculates the checksum in the file header and sends the file. No certificate information from the host enters the guest.

Each template also reduces background activity in the guest, using standard policy settings of Windows and Microsoft Edge. This happens in two steps. The first step runs whenever the guest starts. It reads each registry value and writes only values that differ. It starts no other programs, so it adds little time. The second step runs once while the template is created. It adds firewall rules that stop browsers from updating themselves, and it turns off scheduled tasks that cause unnecessary activity.

Two options under Template Defaults are on by default, and users can change them before they create a template. One reduces background services and automatic updates. The other switches Smart App Control from evaluation mode to off. Smart App Control is a Windows 11 feature that checks whether a program is trustworthy before it runs.

Template Defaults also sets the username of the local administrator in the guest. Windows creates this account during the first-boot setup of a template, so neither the base image nor a finished template can take a new name. A changed setting applies to templates created afterwards. Every sandbox uses the username of its template, and a copied template keeps the username of the original. The name can contain only English letters, digits, periods, hyphens, and underscores, because setup scripts with system rights also use it.

While a clean template is prepared offline, the host also turns off Tamper Protection in Microsoft Defender. Defender itself remains intact in the template. Without Tamper Protection, a sandbox can turn off SmartScreen and the real-time protection of Defender during startup. New sandboxes do this by default, because apps then start faster. Users can turn both protections on again in Default Sandbox Settings or for a single sandbox. The template does not have to be rebuilt.

Some startup settings always apply. For example, the scheduled `rgnupdt` registry tasks are disabled, because they would briefly show a command window at sign-in. The Windows Delivery Optimization service (`DoSvc`) starts only when it is needed. It downloads over HTTP only and exchanges no data with other PCs. It stays idle during normal use, but it can still download AppX[^appx] packages and the MSIX[^msix] packages that WinGet[^winget] installs.

After the first-boot setup, the service signs in to the guest once in advance if a user is signed in to the desktop of the host. Chapter 3 explains how this shortens later launches. The service then shuts down the virtual machine and applies the offline registry settings again. Finally, it compacts the disk and makes the template read-only.

Tier 2 is the writable disk of one sandbox. A temporary sandbox receives a temporary differencing disk for its changes. This disk is deleted after all monitored processes and windows have ended. A persistent sandbox keeps its disk across restarts. The disk can be compacted while the sandbox is off, and it supports read-only snapshots. A snapshot turns the current disk into a read-only restore point and places a new writable disk above it. This makes a rollback fast.

A virtual machine reaches its disks through a virtual SCSI[^scsi] controller, and each disk has a number called a LUN[^lun]. The Windows disk chain is connected as LUN 0. LUN 1 is optional and provides graphics drivers. The driver packages of the host are stored on a shared read-only disk that is named after a checksum of its contents. Each virtual machine with GPU acceleration has its own small, temporary differencing disk above the shared disk and connects it read-only. Windows locks the disk file that a virtual machine uses, so a separate file for each virtual machine avoids conflicts. All virtual machines still read the same driver data. The Windows disk of a sandbox is never opened on the host for this purpose. Chapter 3 explains how LUN 1 works together with GPU-PV[^gpupv].

The base image and the template each have a version number that shows whether they still work with the installed Sandvisor. Both are currently at version 2. Normal updates send the new guest agent to running virtual machines over HvSocket and do not change the read-only disks. If a future version has new requirements for templates, Sandvisor raises the lowest accepted template version. Older templates and their sandboxes can then only be deleted. Compatible base images remain usable, so the Windows ISO does not have to be imported again.

![Figure 1 Virtual disk layers: Windows on LUN 0 and graphics drivers on LUN 1](../assets/fig2-storage-layering.svg)

Figure 1 shows the Windows disk chain on LUN 0 and the optional graphics driver disks on LUN 1:

1. Tier 0 is the read-only Windows 11 base image, created with DISM and UEFI startup files. A read-only lock and a check for dependent disks prevent changes, so one base image serves all templates across future upgrades.
2. Tier 1 contains the read-only software templates based on Tier 0. A clean template contains only the prepared Windows system. Other templates also contain software from the Software Store or from the interactive desktop. After each editing session, Sandvisor compacts the disk and makes it read-only again.
3. The left disk in Tier 2 belongs to a temporary sandbox. Downloads, installed software, and registry changes stay on this disk, which is deleted after the sandbox closes.
4. The right disk in Tier 2 belongs to a persistent sandbox and keeps files and apps across restarts. A snapshot makes the current disk read-only and adds a new writable disk above it, so a rollback is fast.
5. The right column shows how Copy-on-Write handles reading and writing. A read request goes from the top disk down through the template to the base image, and Windows sees one drive. A write request changes only the top disk.
6. The strip at the bottom shows the optional driver disks on LUN 1. Each virtual machine with GPU acceleration connects its own temporary differencing disk read-only above the shared driver disk. This disk is deleted when the virtual machine exits.

Table 1: Virtual disk layers

| Disk layer | Access | Contents and size | Lifetime and protection |
| :--- | :--- | :--- | :--- |
| Tier 0 base image (LUN 0) | Permanently read-only | Original Windows 11 files | Contains no first-boot setup results and no Sandvisor components. Usable across major updates. Cannot be deleted while templates depend on it. |
| Tier 1 software template (LUN 0) | Read-only when complete | Changes from the Windows setup, plus installed apps | Contains the random names, WinFsp, and VPN components. Can be edited through the Software Store or the interactive desktop, then compacted and locked again. |
| Tier 2 temporary disk (LUN 0) | Readable and writable while running | Small at first, grows with changes | Deleted after all monitored windows, processes, and commands have ended. |
| Tier 2 persistent disk (LUN 0) | Readable and writable while running | Small at first, keeps its data | Kept across restarts. Can be compacted while off and examined after shutdown. |
| Snapshot of a persistent sandbox (LUN 0) | Read-only after creation | Exact disk contents at the time of the snapshot | Allows a fast rollback. Creating a snapshot, rolling back, or compacting makes older hibernation files invalid. |
| Shared graphics driver disk (LUN 1) | Permanently read-only | Copy of the host driver packages, named after its checksum | Created under the mount lock, which section 2.1 explains, and marked to receive no drive letter. Outdated driver versions are removed when the service starts. |
| Driver disk of one virtual machine (LUN 1) | Connected read-only | Small differencing disk above the shared driver disk | Avoids lock conflicts between virtual machines. Deleted automatically when the virtual machine exits. |

## 2. Safe disk access and reliable completion

The background service works on several tasks at once. With layered disks, this can cause two kinds of problems. Related disks conflict when the host connects them at the same time. A task can also report completion while its cleanup is still running.

### 2.1 One disk at a time and a fixed order of locks

Every differencing disk has the same identifiers as its parent. They are stored in the partition table (GPT)[^gpt] as unique numbers called GUIDs[^guid], and Windows uses them to tell disks and partitions apart. The host connects disks of the same family in many situations. Examples are importing a base image, setting up a template, creating the graphics driver disk, compacting a disk, and comparing disks after shutdown. If two tasks connect related disks at the same time, Windows finds two disks with the same identifiers. A volume may then fail to appear or may work incorrectly. A second risk concerns parent disks. If a parent is opened for writing while other disks depend on it, its timestamps change. The whole chain above it then becomes unusable.

Sandvisor follows three rules to prevent this damage. First, the host connects only one virtual disk at a time. A mount lock makes every other task wait until that disk is disconnected. ISO files are exempt, because they are opened read-only and do not cause this conflict. Second, every template and every sandbox has its own lock. Work on different templates or sandboxes can run at the same time, while work on the same one runs in turn. When the last task has finished with a lock, the lock is removed from memory, so memory use does not keep growing. Third, a task that needs several locks always takes them in the same order. Template locks come before sandbox locks, and locks of the same kind are sorted by identifier. This prevents a deadlock, in which two tasks wait for each other forever.

Parent disks are protected in two places. As soon as a differencing disk is created, the file of its parent is marked read-only. The service also checks its saved records before it unlocks, edits, compacts, or opens a disk for writing. It refuses the request if another disk depends on this one. Compaction is allowed only for writable disks without dependent disks, and it takes place under the mount lock. It has two phases. In the first phase, the disk is connected read-only without a drive letter, and Windows uses the NTFS[^ntfs] file system to find unused space. In the second phase, the disk is disconnected, and a search for blocks that contain only zeros frees the remaining space.

### 2.2 Completion is reported only after cleanup

Base images and templates are created in the background, while other programs regularly ask the service for the progress. During this work, a task occupies the only build slot, keeps the ISO file open, and uses temporary folders. A problem would arise if the task reported completion before it closed the ISO, deleted the folders, and released the slot. Another program could see the report and send its next request immediately. That request would collide with the cleanup and fail with a misleading conflict or file sharing error.

Sandvisor therefore separates the work from the report. The task first records its result internally. It then closes all files and deletes the temporary folders, while the build slot stays occupied. After the cleanup, it takes the lock for the build status once. Under this lock, it publishes the final progress, adds the new image or template to the list, and releases the build slot. Other programs see these changes as a single step. Whoever sees the completed status can start the next task right away.

A similar rule protects a base image while a template is being created from it. The request to create a template first takes the lock for the build status. It confirms that the base image is not being deleted, reserves the build slot, and marks the base image as in use. A request to delete a base image takes the same lock and registers the deletion before it looks for dependent templates. If a template is being created from the base image, the deletion fails immediately. If the deletion was registered first, no template can be created from that base image.

## 3. Installing template software automatically

Maintaining a template by hand takes many steps. The user starts the desktop of the virtual machine, downloads installers in the guest, clicks through setup wizards, and makes the disk read-only again. Even a check for newer versions normally requires a running virtual machine. Sandvisor searches for software and compares versions on the host instead. It starts the virtual machine only when software has to be installed, updated, or removed.

### 3.1 Software catalog and WinGet index on the host

The management interface, which opens only when needed, uses two sources of software information. The first is a curated catalog with 257 open source and commercial apps in 10 categories, plus 4 starter collections. A daily workflow in the project repository publishes version 2 of this catalog under `catalog/v2/` on GitHub Pages. The workflow looks up every app in `source2.msix`, the package index that Microsoft signs for WinGet. If a few apps are missing there, the workflow leaves them out and records a warning, so users never see an app that cannot be installed. If too many are missing, or if strict checking is requested, it publishes nothing.

The workflow also collects official descriptions in several languages and an icon for each app. It converts each icon to a 64x64 PNG image with transparency and records the SHA-256 checksum. It calculates the brightness of the icon according to the Rec. 709[^rec709] standard to find dark icons that need a light background in the dark theme. The version numbers in the older `catalog/v1/` are updated as well, so earlier Sandvisor versions still receive current information. When the user opens the Software Store, the management interface asks for changes by means of an ETag[^etag] and downloads the catalog only if it is new. Without a connection, it uses the catalog that is built into Sandvisor.

The second source is the public package index of WinGet. It lets users search the whole community catalog and check for updates. The management interface downloads `source2.msix` from the CDN[^cdn] of Microsoft. It requires HTTPS, follows redirects only to approved domains, and accepts at most 128 MiB. Windows verifies the Microsoft signature before the archive is read. The archive contains the index as a SQLite[^sqlite] database, which may have at most 256 MiB after unpacking. This limit stops decompression bombs, which are small files that expand to an enormous size. The database is opened read-only, and both the current v2 and the older v1 format of WinGet are supported. Only the management interface loads the database. The tray program, which runs all the time, uses no memory for it.

Package details can also be shown without starting a virtual machine. WinGet publishes them in several files, and each file is verified with a checksum from the file before it. The signed index is the starting point. It contains the SHA-256 checksum of a small archive for each package, named `versionData.mszyml`. The management interface downloads this archive from the CDN of Microsoft. It allows only approved HTTPS domains, at most 5 redirects, and at most 512 KiB. It verifies the checksum before it unpacks the archive. The data is compressed as MSZIP[^mszip], which the `cabinet.dll` library of Windows can unpack. Sandvisor first asks for the unpacked size and rejects anything above 1 MiB before it reserves memory. The archive states where the package description is stored and which checksum it must have. The path must begin with `manifests/`, may have at most 512 characters, and may not lead outside this folder. The management interface then downloads the description, a YAML[^yaml] file of at most 512 KiB, and verifies its checksum.

A parser reads the verified description. It generates no code at run time, as Native AOT[^nativeaot] requires. If the description is not available in the language of the user, the parser selects a related language according to the BCP-47[^bcp47] standard. If a package has several installers, the parser prefers `x64`, followed by `neutral`, `x86`, and `arm64`. Verified files are stored on the PC for each user for 7 days, up to 256 files. Whenever this storage is used, Sandvisor checks the path for reparse points, which are entries that redirect to another location. Links in the package details must use `http` or `https` and may not point to the PC itself.

An unlocked template can be edited in two ways. The Software Store installs software through a queue without showing a desktop. The interactive desktop shows the complete Windows desktop of the template. Both ways change the same differencing disk and apply the same check for dependent sandboxes. Both also end with the same steps: Sandvisor takes an inventory of the installed software, compacts the disk, and makes it read-only.

A template can be edited only when no sandbox depends on it, because the disk of every sandbox stores just its differences from the template. Changing the template underneath would corrupt them. When sandboxes still exist, Sandvisor offers two ways forward. The user can clone the template and install the software into the copy, which leaves the existing sandboxes as they are. Alternatively, the user can remove the sandboxes and change the original. If one of them is held for investigation or belongs to another user, only cloning is offered.

### 3.2 Four Windows obstacles during automatic maintenance

Running WinGet and desktop installers in a virtual machine without a visible desktop meets four limits of Windows. The guest agent and the background service handle each of them.

1. No user is signed in (error `0x80073D19`). WinGet can install MSIX packages only while a user is signed in. Windows Terminal Services (WTS)[^wts] places background services in session 0 and the signed-in user in session 1. A request that comes only from session 0 fails with this error. Before WinGet runs and after every maintenance restart, the background service checks whether session 1 exists. If it does not, the service starts a small helper program on the host desktop of the user. The helper receives its connection details through a Named Pipe that works only once. The pipe also verifies the process and the user. The helper then signs in to the guest through an authenticated local RDP[^rdp] connection. Its window is hidden, so the user sees nothing. If another connection already exists, such as the interactive desktop, the service waits for that session and does not disconnect the user.
2. Delivery Optimization is disabled (error `0x80070422`). When the Windows Delivery Optimization service (`DoSvc`) is disabled, installing and updating MSIX packages fails with this error. In current templates, the service starts only when needed and uses only HTTP. It causes no traffic while idle and uploads nothing to other PCs. In an older template, the service may still be disabled. The Service Control Manager (SCM)[^scm] reads this setting when Windows starts. Windows 11 protects the setting while it is running, even from system services. The guest agent therefore corrects the value in the registry. If the SCM still reports the service as disabled, the agent asks the host to restart the virtual machine once before WinGet runs.
3. WinGet is missing or outdated. In a new Windows 11 installation, WinGet is often not registered for the user or not up to date. The guest agent first looks for an existing program and tries to register the package that is already in Windows. If this is not enough, the host downloads up to 8 packages from approved Microsoft and GitHub addresses. They contain C++ runtimes, interface libraries, and the App Installer, which includes WinGet. Each package must carry a Microsoft signature and match a fixed SHA-256 checksum. The host checks both and then sends the packages to the guest over HvSocket. Before it installs software, the agent sets WinGet to use the WinINet[^wininet] download component and turns off telemetry for this user.
4. Installers require restarts. One job can contain up to 48 installations and updates, which run one after another. Users can add items, remove them, or cancel waiting ones while the job runs. The service holds the lock of the template only while it updates the status, never during long downloads. As long as a job is active, requests to lock, rename, or delete the template are refused. The service restarts the virtual machine in three cases. An older template restarts before WinGet runs if `DoSvc` must be enabled. The virtual machine restarts immediately if an installer returns exit code `1641` or if the connection is lost during an operation. Exit code `3010` asks for a restart later. In this case, the virtual machine restarts after all items are done, so that Windows can complete installations and replace files during startup.

When the guest is stable and session 1 is ready, the guest agent takes an inventory of the installed software. It combines the uninstall entries in the Windows registry with the list from WinGet. It leaves out the components of Sandvisor and reads the original icon of each app. Automatic completion is on by default, and the user can turn it off while the job runs. If it is on, the background service then shuts down the virtual machine, compacts the disk, and makes the template read-only. It also does this when some items failed or the user stopped the job, so that the apps already installed can be used. This work continues in the background even if the user has closed the management interface.

### 3.3 Starting template software like a local program

Software installed in a template should be as easy to start as software installed on the computer. The Apps page collects it in one place. During the inventory, the guest agent reads the Start menu shortcuts and packaged apps of the template. The page therefore lists the programs that a user would find in the Start menu and leaves out helper components.

Some software is not in the Software Store, so users can also install it by hand in the interactive desktop. They may then shut down Windows before the guest agent has taken an inventory. The background service therefore checks the disk each time such a template is locked. It attaches the disk of the stopped template as read-only and starts no virtual machine. It reads the uninstall entries from the registry files and the shortcuts from the Start menu and the desktop. It then compares the result with the previous check. Programs that appear for the first time are shown on the Apps page as new, and the user selects the ones to keep there. A program without an installer is found if it has a shortcut. Many uninstallers ask questions and cannot run unattended, so users also uninstall software in the interactive desktop. A program that was in the previous inventory and is missing from the new one leaves the Apps page together with its settings. Packaged apps are visible only to the inventory in the guest.

This disk comes from a guest and is not trusted. The service reads registry files and shortcuts with its own parsers, which limit the size and number of entries. It skips paths with reparse points, runs no program from the disk, and does not pass shortcuts to the Windows Shell. If the check fails, the template is still locked, and the user can repeat the check from the Apps page. While a template is being edited, its apps stay visible on the page but cannot be started.

Each app opens in a sandbox with settings of its own. An app that the user has not changed takes its settings from the app defaults on the Settings page. Its network, clipboard, graphics, and window border follow the defaults for new sandboxes, unless the user chooses separate values for apps. A temporary sandbox starts clean every time and disappears afterwards. A persistent sandbox keeps the documents and settings of the app for the next session. The user can also place an app on the desktop or in the Start menu. The shortcut shows the original icon with a small Sandvisor badge and needs no administrator rights, because it belongs to the current user only. Hiding an app removes it from the page and leaves the software in the template.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    A["1. Search the catalog and WinGet index on the host"] --> B["2. Choose the Software Store or the interactive desktop"]
    B --> C["3. Check WinGet and DoSvc"]
    C --> D["4. Start the virtual machine and sign in out of view"]
    D --> E["5. Install, restart if needed, take the inventory"]
    E --> F["6. Compact the disk and make it read-only"]
```

Figure 2 shows how template software is installed in six stages, from the search on the host to the finished read-only template:

1. The management interface updates the catalog of 257 apps in 10 categories by means of an ETag and searches the signed WinGet index on the host. When the user opens the details of a package, it downloads them and verifies their SHA-256 checksums. No virtual machine is started for this.
2. The user edits an unlocked template through the Software Store, with up to 48 operations in the queue, or through the interactive desktop.
3. The background service checks the package identifiers. If WinGet is missing, it sends up to 8 packages signed by Microsoft to the guest. It also confirms that Delivery Optimization is available.
4. The service starts the template in a writable maintenance mode or uses the virtual machine that is already running. It signs in to session 1 in a hidden window, because WinGet and MSIX packages need a signed-in user.
5. The operations run one after another, with WinINet as the download component and with telemetry turned off. The virtual machine restarts if `DoSvc`, exit code `1641`, or exit code `3010` requires it. The guest agent then takes the inventory and reads the icons from the PE files.
6. Unless the user turned off automatic completion, the service shuts down the virtual machine and compacts the disk under the mount lock. It then makes the template read-only in the background.

## 4. Reading software and file icons safely

Icons help users recognize the software in a template and the file that a sandbox opened. Some of these icons come from guests, which are not trusted, and others come from files on the host. A malformed image or a third-party extension could harm the host. Sandvisor therefore checks the format and size of icons. Third-party extensions run only with standard user rights.

### 4.1 Three sources for template software icons

The management interface looks for the icon of a program in three places, in this order.

1. Icons from the curated catalog come first. For each app, the catalog states where the icon is stored and gives its SHA-256 checksum of 64 characters. The catalog publishes icons at 64x64 pixels. The management interface verifies the checksum and accepts at most 128x128 pixels and 64 KiB before it decodes an icon. Verified icons are stored for each user, and storage paths that redirect to another location are rejected. Up to 512 decoded icons stay in memory.
2. Icons from the template itself come second. They cover software that was installed by hand, community packages, and entries without a stored catalog icon. During the inventory, the guest agent finds the icon source of each app in the registry and reads a 48-pixel icon from its PE file. The background service receives the icon over HvSocket. It accepts only PNG images of at most 64x64 pixels and 16 KiB, and it stores up to 64 icons per template. Only administrators can open the storage folder. The management interface runs with standard user rights, so it requests the icons through a read-only inter-process communication (IPC)[^ipc] query.
3. Icons learned from other templates come third. They cover WinGet community packages whose icon was found earlier in another template. The management interface stores them for each user for 60 days, and the index file may have at most 512 KiB. If none of the three sources has a valid icon, the management interface shows a neutral icon.

### 4.2 Reading File Explorer icons with standard user rights

Sandbox cards, launch dialogs, and the header of the Behavior Inspector show the icon of the host file or folder that was opened in the sandbox. It is the same icon that File Explorer shows. The background service must not read these icons itself, for two reasons. First, Windows reads icons with the help of extensions from other installed programs. If such an extension ran inside a service with system rights, it could give an attacker the same rights. Second, the service runs outside the profile of the user and does not know the file associations stored in `HKCU`[^hkcu]. Its icons would differ from those in File Explorer.

The management interface therefore reads all host icons with standard user rights. The work runs on a separate background thread, so the window stays responsive. The thread uses the Component Object Model (COM)[^com] in Single-Threaded Apartment (STA)[^sta] mode, which the Windows interfaces for icons require. An old message mechanism called Dynamic Data Exchange (DDE)[^dde] is turned off on this thread, because it can make programs wait for each other forever. Sandvisor is compiled with Native AOT and calls the COM interfaces directly, without the COM support built into .NET. It uses the public Windows interface `IShellItemImageFactory` and the system list of icons.

Before Sandvisor asks Windows for an icon, it checks where the file is. For an existing file, folder, shortcut, or program on a local drive, it requests a 96x96 icon. It requests only the icon, so Windows neither runs the program nor starts a component that creates document previews. For moved, deleted, or network files, Sandvisor accesses neither the disk nor the network. Network files include all paths in the UNC[^unc] format. In these cases, it uses only the file name extension, or a general folder icon, and takes the matching icon from the local system list. A slow network therefore causes no delay, and no sign-in data reaches a remote SMB[^smb] server. A sandbox that shows only a desktop uses the standard PC icon of the host.

Windows returns icons as DIB[^dib] images, which Sandvisor converts to PNG files. In many of these images, the colors are already multiplied by the transparency. A PNG file expects the original colors. Without a correction, the transparency would be applied twice, and dark edges would appear around the icon. Sandvisor examines the partly transparent pixels and restores the original colors where necessary. Other icons remain unchanged. Older 32-bit icons without transparency come with a separate black-and-white mask, which Sandvisor applies. Every converted or stored icon may have at most 256x256 pixels and 64 KiB, which stops decompression bombs. Verified icons are stored for each user, and up to 256 of them stay in memory. Icons of removed sandboxes are deleted in the background. A sandbox therefore keeps its original icon even after the file on the host is moved or deleted.

Previous: [Chapter 1: Virtualization foundation and host architecture](01-virtualization-and-host-architecture.md) | Index: [Architecture Index](README.md) | Next: [Chapter 3: RAIL display, startup latency, and GPU-PV](03-rail-latency-standby-and-gpupv.md)

## Terminology notes

[^vhdx]: VHDX is the virtual disk file format of Windows. A VHDX file can hold up to 64 TB, grow as needed, and serve as a differencing disk.
[^cow]: Copy-on-Write is a storage method that saves space. Virtual machines read the same data, and only changed parts are written to their own disks.
[^iso]: An ISO file is an exact copy of an installation disc. Microsoft offers Windows 11 in this form.
[^dism]: DISM (Deployment Image Servicing and Management) is a Windows tool that checks Windows installation images and writes them to a disk.
[^uefi]: UEFI (Unified Extensible Firmware Interface) is the software that starts a modern PC or virtual machine before Windows runs. It replaced the older BIOS.
[^bcd]: BCD (Boot Configuration Data) is a small database that tells the PC which operating system to start and from where.
[^oobe]: OOBE (Out-of-Box Experience) is the setup that Windows runs at its first start. It sets the computer name, the region, and the user accounts.
[^winfsp]: WinFsp is a signed open source component that lets a normal program provide a folder or drive to Windows. Sandboxes use it to show shared folders.
[^namedpipe]: A Named Pipe is a way for programs on the same Windows PC to communicate. The receiver can find out which user and which process is calling.
[^etw]: ETW (Event Tracing for Windows) is the recording feature of Windows for process, file, registry, and network activity.
[^dpapi]: DPAPI (Data Protection API) is the encryption feature of Windows that protects keys and passwords stored on the PC.
[^authenticode]: Authenticode is the digital signature format of Microsoft. It shows who published a program and whether the program was changed afterwards.
[^sha256]: SHA-256 is a method that calculates a checksum of 256 bits from a file. If the file changes, its checksum changes as well.
[^wintun]: Wintun is a small virtual network adapter for Windows from the WireGuard project. Its driver is signed by Microsoft.
[^hvsocket]: HvSocket (Hyper-V Socket) is a direct connection between the host and a virtual machine. It needs no network adapter or IP address.
[^pe]: PE (Portable Executable) is the file format of Windows programs and DLLs. PE files can also contain icons.
[^appx]: AppX is the older app package format of Windows. Many apps that come with Windows still use it.
[^winget]: WinGet (Windows Package Manager) is the software installation tool of Microsoft and comes with a public software catalog.
[^msix]: MSIX is the current app package format of Microsoft and the successor to AppX. Packages are signed and can be removed cleanly.
[^scsi]: SCSI (Small Computer System Interface) is a standard for connecting disks. Hyper-V offers virtual machines a virtual SCSI controller.
[^lun]: A LUN (Logical Unit Number) is the number of a disk on a SCSI controller. Sandvisor uses LUN 0 for Windows and LUN 1 for graphics drivers.
[^gpupv]: GPU-PV (GPU Paravirtualization) lets several virtual machines share one physical GPU with the host.
[^gpt]: GPT (GUID Partition Table) is the list of partitions on a modern disk. It gives the disk and each partition a unique number.
[^guid]: A GUID (Globally Unique Identifier) is a number of 128 bits that Windows uses to identify disks, partitions, and other objects.
[^ntfs]: NTFS (New Technology File System) is the standard file system of Windows. It also stores access rights for files and folders.
[^rec709]: Rec. 709 (ITU-R BT.709) is a standard for colors on screens. It defines how strongly red, green, and blue contribute to brightness.
[^etag]: An ETag (Entity Tag) is a version mark that a web server gives to a file. A program can use it to ask whether the file has changed.
[^cdn]: A CDN (Content Delivery Network) is a group of servers in many places that delivers files from a server near the user.
[^sqlite]: SQLite is a small database that is stored in a single file and needs no separate server.
[^mszip]: MSZIP is a compression method of Microsoft that Windows can unpack without additional software.
[^yaml]: YAML is a text format for structured data that people can also read. WinGet uses it for package descriptions.
[^nativeaot]: Native AOT (Ahead-of-Time compilation) turns a .NET program into machine code when it is published, so it runs without a separate .NET installation.
[^bcp47]: BCP-47 is the standard for language codes such as `en-US` and `zh-CN`. It also describes how to find a related language.
[^wts]: WTS (Windows Terminal Services) is the part of Windows that manages user sessions. It separates background services from signed-in users.
[^rdp]: RDP (Remote Desktop Protocol) is the Microsoft protocol that carries screen images, keyboard, mouse, and sound.
[^scm]: The SCM (Service Control Manager) is the part of Windows that starts and stops services and manages their settings.
[^wininet]: WinINet (Windows Internet) is a download component of Windows. It uses the proxy settings of the user.
[^ipc]: IPC (Inter-Process Communication) means that programs on the same PC exchange data. Sandvisor uses Named Pipes for this and verifies the caller.
[^hkcu]: `HKCU` (`HKEY_CURRENT_USER`) is the part of the Windows registry that holds the settings of the signed-in user, including file associations.
[^com]: COM (Component Object Model) is the Microsoft standard through which programs use components of Windows.
[^sta]: STA (Single-Threaded Apartment) is a mode of COM in which all calls to a component run on the same thread.
[^dde]: DDE (Dynamic Data Exchange) is an old method by which Windows programs exchange data through window messages.
[^unc]: UNC (Universal Naming Convention) is the Windows format for network paths, such as `\\server\share\path`.
[^smb]: SMB (Server Message Block) is the file sharing protocol of Windows. It signs the user in to the remote server.
[^dib]: A DIB (Device-Independent Bitmap) is a Windows image format that stores the color of every pixel and, if needed, its transparency.
