**English** | [简体中文](08-security-updates-and-diagnostics.zh-CN.md) | [Architecture Index](README.md)

# Chapter 8: Security boundaries, automatic updates, activity records, and diagnostics

Sandvisor protects two boundaries. The PC that runs Sandvisor is called the host, and the Windows system inside a virtual machine is called the guest. The first boundary lies on the host. It separates the programs of the user from the background service, which has system rights. The second boundary lies between host and guest. Sandvisor treats the whole guest as untrusted as soon as user software starts. This chapter explains both boundaries first. It then describes how updates are verified and installed, how activity records are kept across upgrades and downgrades, and how diagnostic packages protect personal information.

## 1. The boundary between user programs and the background service

Windows programs normally run with standard user rights, so everyday actions cannot change the settings of the whole PC. Some tasks need more rights. Creating Hyper-V virtual machines, managing virtual switches, and storing disks under `C:\ProgramData` require a Windows service. It runs under the system account `LocalSystem`. User programs communicate with this background service through a Named Pipe[^namedpipe]. Both ends verify each other before the service accepts a command.

### How both ends of the Named Pipe are verified

Verification begins before the client sends any data. Programs find a Named Pipe by its name, and any program can create one. A malicious program could take the name that Sandvisor uses before the service has started. The programs of the user would then send their commands to it. Sandvisor prevents this at both ends.

The service creates its first pipe at the very beginning of its startup, before the slower preparation of disks and virtual machines. It also requires that no other pipe with this name exists yet. While the service runs, it always creates the next pipe before it hands over a connection or closes a failed one. The name is therefore never free for another program.

The tray program, the management interface, and the command line check the pipe before they send anything. They ask the Windows kernel for the owner of the pipe. The owner's Security Identifier (SID)[^sid] must be that of `LocalSystem` or the built-in `Administrators` group. For the regular control pipe, they also ask the Windows Service Control Manager for the Process Identifier (PID)[^pid] of the running Sandvisor service. This number must match the process at the other end of the pipe. If anything differs, the client disconnects at once.

### Two identity checks and two levels of permission

The background service verifies every incoming connection in two steps. The faster check comes first. A large number of connections from programs without administrator rights can therefore not use up the threads or the processor time of the service.

The first check establishes who is calling. The information comes from the Windows kernel, so the client cannot falsify it. It consists of the PID, the SID of the user, the logon session, the exact start time of the process, and whether the process has administrator rights. The start time matters because Windows reuses the PID of a process that has ended. Without it, a new process could be mistaken for an old one with the same number. The first check also limits the connections of programs without administrator rights. One user can have 16 active connections, and all standard users together can have 64. The service rejects further connections before it checks a signature with `WinVerifyTrust`[^winverifytrust], because that step takes much more processor time.

The second check establishes which program is calling. It applies to official releases, which carry a digital signature. The service gets the path of the program file from the kernel and checks its Authenticode[^authenticode] signature without using the network. Four conditions must be met. The signature must be valid and trusted. It must come from the same certificate as the signature of the service. The program must be in the same installation folder as the service. Its file name must be `Sandvisor.App.exe`, `sandvisor.exe`, or `Sandvisor-Setup.exe`.

If the service cannot verify its own signature at startup, it rejects every client. Only local developer builds that are confirmed to be unsigned skip the second check. The first check, the connection limits, the separation of users, and the rules for administrator rights still apply to them.

The verified identity decides what the caller may do. There are two levels of permission:

1. Standard users can do their daily work with sandboxes without a User Account Control (UAC)[^uac] prompt. They see and control only their own sandboxes, activity records, and behavior databases. People who share a PC are therefore kept apart. A standard user can have at most 64 sandboxes. Each sandbox can have at most 32 snapshots and 64 rules for shared folders.
2. Administrators can make changes that affect the whole PC. These include building base images or templates, changing global settings, exporting the complete host diagnostics, and managing the sandboxes of other users. Such a request needs either a process with administrator rights or a lease. A lease is a temporary permission that the service keeps only in memory.

A lease can be granted only by a process that already has administrator rights and belongs to the same Windows logon session. The program that receives it must be on a fixed list. The service ties the lease to the PID, the user SID, and the exact start time of this program. A lease ends after 30 minutes without use. Status requests that run automatically in the background do not extend it. When the user closes the management interface, the lease ends immediately.

Some requests read or write host files that the user has chosen. Examples are file copies, the transfer of update packages, and the export of diagnostic packages. The service handles these files with the identity of the calling user, which Windows calls impersonation. It also does not follow redirections in the path. The service can therefore never read or overwrite a file to which the user has no access. The paths of virtual disks and snapshots never come from the caller. The service builds them itself from identifiers that it has checked.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart TD
    A["1. The client connects and verifies the service"] --> B["2. First check: identity of the caller and number of connections"]
    B --> C["3. Second check: signature, certificate, folder, and file name"]
    C -->|Own sandboxes| D["4. Standard user: own data only, with fixed limits"]
    C -->|Whole PC| E["5. Administrator: administrator rights or a lease"]
    D --> F["6. File access with the identity of the user"]
    E --> F
```

Figure 1 shows how each request passes the boundary before it reaches virtual machines or stored data:

1. The client opens the pipe and allows the service to use the identity of the user. It checks that the pipe belongs to `LocalSystem` or `Administrators`. It also checks that the process at the other end is the running Sandvisor service.
2. The first check reads the PID, the user SID, the administrator rights, the logon session, and the start time from the kernel. It then applies the limits of 16 connections per user and 64 for all standard users.
3. On official releases, the second check verifies the signature of the client and compares its certificate with that of the service. It also checks the installation folder and the file name.
4. Requests from standard users reach only their own data and need no UAC prompt. The limits are 64 sandboxes per user, and 32 snapshots and 64 shared folder rules per sandbox.
5. Requests that affect the whole PC need administrator rights or an active lease. The lease is valid only for one process, which is identified by its PID, SID, and start time.
6. The service reads and writes files chosen by the user with the identity of that user and rejects redirections. It determines the paths of virtual disks and snapshots itself.

### Protection of the data folder

Windows protects files with Access Control Lists (ACLs)[^acl], which state who may read them, write them, or change their permissions. A common attack against services uses Reparse Points[^reparsepoint], such as symbolic links, directory junctions, and mount points. These redirections can lead a service with system rights into a protected system folder.

Sandvisor stores its data in `C:\ProgramData\Sandvisor` by default. A Discretionary Access Control List (DACL)[^dacl] gives full access to this folder only to `LocalSystem` and the built-in `Administrators` group. The folder does not inherit permissions from the folder above it. The service opens the folder without following redirections before it sets the owner and the permissions. It compares the volume and the file number before and after the change of owner, so it notices if the folder has been replaced. During a new installation, an untrusted folder or a redirection may already exist at this path. The service moves it aside and creates a clean folder.

An administrator can choose another data folder. The service rejects unsafe locations. These are the root of a drive, Windows system folders, other folders in `ProgramData`, and folders that overlap with the installation or update folders. No part of the path may be a Reparse Point. The folder receives the same permissions only after every part of the path has passed these checks.

## 2. The boundary between host and guest

Hardware virtualization keeps the memory and the processor state of the guest apart from the host. Both sides still exchange commands, screen images, network packets, files, and behavior records. Once user software runs in a sandbox, Sandvisor assumes that an attacker may control the whole guest, including its `LocalSystem` account. Every connection between the two sides is therefore authenticated. Every program file for the guest is verified first. Every host component that processes data from the guest works with fixed limits.

### Mutual authentication after every start (`SVA1`)

Host and guest communicate through Hyper-V Sockets (HvSocket)[^hvsocket]. The Host Compute System (HCS)[^hcs] provides them over VMBus[^vmbus], so they need no virtual network adapter and no TCP/IP. Sandvisor uses four HvSocket services. Each has its own Globally Unique Identifier (GUID)[^guid]. When Sandvisor creates a virtual machine, it sets access rules for all four services in the Security Descriptor Definition Language (SDDL)[^sddl]. On the host, only `LocalSystem` and `Administrators` may use the services. A program also may not listen for connections from all virtual machines at once. In the guest, the services accept connections only from the host and reject programs inside the guest.

These rules cannot stop malicious software in the guest from posing as the guest agent, which is the Sandvisor service in the guest. Such software could also record messages and send them again on another channel. Host and guest agent therefore share a secret. For each start of the virtual machine, the host creates a random 256-bit key, called `K_vm`. This happens before any user program runs, both in a normal start and in a standby sandbox. A standby sandbox is started in advance and waits for the next launch. The host sends the key with a command that the guest accepts only once.

The guest agent stores the key in a registry entry that exists only in memory. Only the `LocalSystem` account of the guest can read it. The key therefore remains available when the guest agent restarts or is updated. It is never written to the virtual disk, and it disappears when the virtual machine restarts. After it has stored the key, the agent accepts no other key until the next start. It also closes all control connections that are not authenticated.

From then on, every HvSocket connection begins with a mutual check called `SVA1`, which is based on HMAC-SHA256[^hmac]. Each side proves that it knows the key without sending it. The check must be complete within 5 seconds. It applies to all four channels. Channel 1 carries control commands, and channel 2 carries VPN traffic. Channel 3 uses the Remote Desktop Protocol (RDP)[^rdp]. Channel 4 belongs to the read-only file server, which uses Plan 9[^plan9]. The host first sends the message `ClientHello`, which contains the name `SVA1`, the channel number, and a 16-byte random number. The guest replies with `ServerHello`, which contains its own 16-byte random number and a 32-byte proof. The guest calculates this proof with the key from the label `SVA1-S`, the channel number, and both random numbers.

The host verifies the proof and replies with `ClientMac`, its own 32-byte proof. It is calculated in the same way, but with the label `SVA1-C`. Both sides compare the proofs in constant time, so an attacker learns nothing from the duration of the comparison. The two labels ensure that a proof cannot be sent back to the side that created it. The channel number ensures that a proof cannot be used on another channel.

When a sandbox hibernates, the host encrypts `K_vm` with the Windows Data Protection API (DPAPI)[^dpapi]. The encryption is tied to this PC. The result is stored in a separate `.vmrs.key` file in the protected data folder. When the sandbox resumes, the service decrypts the key into memory. It then deletes the `.vmrs.key` file together with the saved memory state, which is no longer needed.

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant H as Background service on the host
    participant G as Guest agent
    participant V as Key storage in memory

    Note over H,G: Before any user program runs
    H->>G: Send the random 256-bit key K_vm, accepted only once
    G->>V: Store K_vm in memory, readable only by LocalSystem
    G-->>H: Accept no other key and close unauthenticated connections
    Note over H,G: For every connection: control (1), VPN (2), RDP (3), read-only files (4)
    H->>G: ClientHello: SVA1, channel number, 16-byte random number
    G-->>H: ServerHello: 16-byte random number and proof with label SVA1-S
    H->>G: Verify the proof and send ClientMac with label SVA1-C
    G-->>H: Verify ClientMac and open the channel
    Note over H,V: During hibernation, DPAPI encrypts K_vm in the file .vmrs.key, which is deleted after resuming
```

Figure 2 shows how the key is delivered and how each connection is authenticated:

1. Before user software runs, the host creates a random 256-bit key (`K_vm`) and sends it with a command that the guest accepts only once.
2. The guest agent stores the key in a registry entry in memory that only `LocalSystem` can read. The key is never written to the disk, and it survives a restart of the agent.
3. The guest agent then accepts no other key until the next start and closes unauthenticated control connections.
4. For each connection, the host sends `ClientHello` with the name `SVA1`, the channel number, and a 16-byte random number. This applies to the control, VPN, RDP, and read-only file channels.
5. The guest replies with `ServerHello`. It contains a 16-byte random number and an HMAC-SHA256 proof, calculated from `SVA1-S`, the channel number, and both random numbers.
6. The host verifies this proof and sends `ClientMac`, calculated from `SVA1-C`, the channel number, and both random numbers. The different labels prevent the reuse of a proof in the other direction or on another channel.
7. The guest verifies `ClientMac` and only then opens the channel. During hibernation, the key is stored in the `.vmrs.key` file, encrypted with DPAPI. The host restores the key when the sandbox resumes and deletes the file.

### Signatures of guest components

Two requirements conflict when Sandvisor delivers its programs for the guest. Microsoft Store Policy 10.2.9 requires a valid digital signature on every Portable Executable (PE)[^pe] file in an installer. A signature with the product name or website of Sandvisor would let software in the guest recognize the sandbox.

Sandvisor therefore treats files on the host disk and files in the guest differently. Programs for the host carry a signature with all product details. Four components for the guest carry a signature without product details: `Sandvisor.GuestAgent.exe`, `hev-socks5-tunnel.exe`, `Sandvisor.Hook.x64.dll`, and `Sandvisor.Hook.x86.dll`. The host removes even this signature before a component enters the guest. The signatures of other vendors on `wintun.dll`[^wintun] and the `winfsp`[^winfsp] installer stay unchanged.

The components reach the guest in two ways. The first is the creation of a software template, when the host writes to a virtual disk in the VHDX[^vhdx] format before a virtual machine uses it. This disk receives `Sandvisor.GuestAgent.exe` and `hev-socks5-tunnel.exe`. The optional API tracing library, `Sandvisor.Hook`, has one version for 64-bit programs and one for 32-bit programs. It is never stored in a template. The second way is the transfer to a running guest over HvSocket, which covers all four components. The tracing library is sent only if the guest agent is up to date. Before a transfer, the host verifies that the signature on each file comes from the same publisher as the service. For `hev-socks5-tunnel.exe`, it also compares the checksum of the program content with a known value.

In both ways, the host removes the signature only in memory. It checks the structure of the PE file, cuts off the signature at the end, and clears the entry in the file header that points to it. The two libraries need one more step. They are built with the neutral internal name `msdisp_runtime_core.dll` and offer a single function that has only a number and no name (`@1`, `NONAME`). The host replaces the internal name with the random neutral file name used in this sandbox. It then recalculates the checksum of the file. The host never stores an unsigned temporary file on its own disk. Neither signature details nor the original internal name reach the guest.

### Limits that protect the host from overload

Hardware isolation prevents the guest from reading the memory of the host directly. Malicious code in the guest can still try a Denial-of-Service (DoS)[^dos] attack, which overloads the host. It could send very large amounts of data or create deeply nested folders. It could also send a decompression bomb, a small compressed file that expands to an enormous size. Every host component that reads such data therefore has fixed limits. Table 1 lists these limits, together with the checks for data from the internet.

Table 1: Limits and checks that protect the host

| Area | Limits and checks |
| :--- | :--- |
| VPN channel over HvSocket | At most 512 connections at the same time, 32 MiB of unread data, and 64 UDP sessions. A UDP session that accepts no data for 10 seconds is closed. |
| Transfer of behavior records | The guest can send at most 8 packets before the host confirms them. A packet may have 8 MiB compressed and 24 MiB decompressed. It may contain 65,536 texts of 64 KiB each, 4,000 processes, and 16,000 events per category. It may also contain 4,000 security signals, 512 values about the state of monitoring, and 256 icons. Captured memory content (Artifacts) is limited to 16 MiB per item and sent in parts of 256 KiB. |
| Database of behavior records | The size limit can be set between 64 MiB and 16 GiB, with 1 GiB as the default. The database also holds at most 10,000 processes, 8,000 security signals from the guest, and 2,000 from the host. It holds at most 5,000 values about the state of monitoring and 512 icons. |
| Shared memory of the API tracing library | The buffer has 64 KiB to 4 MiB, with 1 MiB as the default. A record may have 2 KiB, and a data field in TLV[^tlv] format 1 KiB. The binary format (ABI[^abi] version 2) uses identification values that are not readable text. By default, a frequently called function produces at most 64 records per window of about 0.84 seconds. Captured memory is sent directly, without a file on the disk, in pieces of up to 32 KiB. The default is 8 pieces per process, or 4 if no number is set. One sandbox can send 16 pieces and 4 MiB. |
| Memory snapshots taken by a separate process | The queue has 8 places. One snapshot may have 16 MiB. The limits are 8 snapshots and 32 MiB per process, and 64 snapshots and 128 MiB per sandbox. Data is sent in parts of 256 KiB, and the examined program waits at most 150 ms. |
| Icons of programs and templates (PNG) | The 8-byte PNG signature and the image size in the 13-byte IHDR[^ihdr] block are checked when an icon is received, read, and decoded. This blocks decompression bombs. Program icons may have 256x256 pixels and 64 KiB, template icons 64x64 pixels and 16 KiB. |
| File copy (`cp`), export of Artifacts, and memory dumps | Copying from the command line has an adjustable limit of 256 MiB by default and 2 GiB at most. Exports are limited to 512 MiB per file and 2 GiB per ZIP file, memory dumps to 8 GiB and 10 minutes. Exported Artifacts are encrypted while they are read, so that no unencrypted copy reaches the host disk. All of these operations leave at least 1 GiB free on the host disk. |
| Comparison of files on virtual disks | Disks are connected one after another and read-only. Reparse Points are not followed, and sparse files are skipped. The limits are 25,000 folders, a depth of 32, 20 seconds for the original state, and 30 seconds for the current disk. SHA-256[^sha256] checksums are calculated for at most 64 MiB per file and 512 MiB in total. |
| Registry files in REGF[^regf] format | Sandvisor reads these files and their `HvLE` logs with its own C# parser in user mode and never passes them to the host kernel. The limits are 256 MiB per file, 32 MiB per log, a depth of 32, 20,000 visited keys, 16,384 subkeys, and 4,096 values per key. A log may have 4,096 entries with 16,384 changed pages each. At most 32 user profiles and 2,000 differences are processed. |
| Colored window frames (DWM[^dwm]) | At most 512 app windows are tracked and 128 frames are active per sandbox session. Every visible window of at least 24x24 DIP (pixels before scaling) receives a frame. A guest dialog therefore cannot pass for a host window without a frame. |
| Catalog of selected software | HTTPS servers must be on a fixed list, and each of at most 5 redirects is checked. The catalog (version 2) may have 2 MiB. Icons may have 64 KiB and 128x128 pixels, and their PNG header and SHA-256 checksum are checked. At most 512 icons are kept in memory. Packages that set up WinGet may have 128 MiB and must have a Microsoft signature and the expected SHA-256 checksum. |
| WinGet[^winget] index and package descriptions | HTTPS servers must be on a fixed list (`cdn.winget.microsoft.com`, `winget.azureedge.net`), and each of at most 5 redirects is checked. The index `source2.msix` may have 128 MiB and must be signed by Microsoft. The database `index.db` in it may have 256 MiB. A version list (`versionData.mszyml`) may have 512 KiB and must match its SHA-256 checksum. It is compressed with MSZIP[^mszip], and its decompressed size is checked against 1 MiB before memory is reserved. Paths must stay inside `manifests/` and may have 512 characters. A package description in YAML[^yaml] may have 512 KiB and must match its SHA-256 checksum. The cache keeps 256 files for 7 days and is checked for Reparse Points. The details page opens only `http` and `https` links that do not lead to the PC itself. |
| RDP devices and instructions hidden in content | Smart cards, Plug and Play devices, point-of-sale devices, newly connected drives, and location are turned off. The command line and the skill for AI tools treat all text, window controls, and screenshots from the guest as untrusted data. An AI tool must not follow instructions hidden in them. |

## 3. Automatic updates, installation, and releases

An updater downloads programs from the internet and installs them with administrator rights. An error in the verification or in the replacement of files could give an attacker control over the PC. Sandvisor therefore divides the work. Programs with standard user rights look for updates and download them. The background service verifies the downloaded file. An installer that can undo its changes then performs the update.

### Update verification in two phases

Sandvisor finds new versions in two small JSON files on its GitHub Pages site, which this chapter calls the update feed. `stable.json` lists stable releases, and `prerelease.json` lists test versions. Sandvisor reads them during the first setup, at a random time between 75 and 135 seconds after startup, and then every 6 hours. After a failure, the waiting time grows step by step from 15 minutes to 6 hours. Requests use short HTTPS connections, and only servers on a fixed list are allowed. With an ETag[^etag], the server can answer `304 Not Modified` if a file has not changed. Sandvisor compares version numbers according to Semantic Versioning (SemVer)[^semver] 2.0.0.

If a newer version supports the Windows version of the PC, the installer can be downloaded. The program builds the address on GitHub Releases from the version number alone. It ignores any other download address in the update feed. Background downloads pause while Windows reports a metered connection. The expected file size and the free disk space are checked before any data is written.

After the download, the tray program asks the background service to check the file and store it. The request uses the verified Named Pipe, a form of Inter-Process Communication (IPC)[^ipc]. The service opens the file with the identity of the user and does not follow redirections. It keeps the file open and locked during all checks, so other programs can read the file but not change it. This prevents an attacker from replacing the file after a check and before its use, which is called a TOCTOU[^toctou] attack. The service also checks the file size. It copies the file to the `.tmp` folder in `C:\ProgramData\SandvisorUpdates`, which only administrators can open.

The service verifies the locked file in two phases:

1. The first phase does not use the network. The service calculates the SHA-256 checksum and compares it with the value in the update feed. It then checks the signature with `WinVerifyTrust` and uses only certificate data that is already on the PC. The certificate must be intended for signing programs, which its Enhanced Key Usage (EKU)[^eku] states. A trusted timestamp according to RFC 3161[^rfc3161] must confirm when the file was signed. The publisher must be the same as that of the running service. Either the certificates are identical, or the publisher name, the issuing organization, and the root certificate all match. The root certificate is the starting point of the chain of trust, and its SHA-256 checksum is fixed in advance. Finally, the version details in the signed file must match the update exactly (`ProductName`, `OriginalFilename`, `InternalName`, and `ProductVersion`). An older version or the same version is rejected, and so is a test version on the stable channel.
2. The second phase starts only if the first one succeeds. It asks the issuer of the certificate over the internet whether the certificate has been revoked (CRL/OCSP)[^crlocsp]. If an earlier answer on the PC is still valid, no request is needed. The order of the phases is important. A forged certificate can name any server for this request. If the online check came first, a standard user could make the service contact the server of an attacker.

After both phases, the service moves the installer to `C:\ProgramData\SandvisorUpdates\<version>\`. It takes the version number in this path from the verified program file. The move is a single operation, so an incomplete file never appears there. Standard users may read and run files in this folder, while `.tmp` remains limited to `LocalSystem` and `Administrators`. At most two newer versions are kept. A cleanup removes outdated installers 60 seconds after the service starts.

Four checks take place before the UAC prompt appears. The update cannot start while a base image or template is being built. The user is told which sandboxes are running. If the new version affects the compatibility of base images or templates, the user must confirm this. The signature of the stored installer is also verified once more.

Before the user agrees to an update, the management interface shows what it changes. A dialog lists the release notes under the headings Added, Changed, Performance, Fixed, and Security. The notes come from the update feed or, if they are missing there, from the public GitHub page of the release. They are plain text from the network, so the app displays them without interpreting any embedded code. The dialog also names the sandboxes that must close first and lets the user postpone the update or skip that version.

### Installation that changes nothing until all files are ready

On Windows 11 Home and Pro, Sandvisor can be installed even if the Virtual Machine Platform is still turned off. This Windows feature is needed to run virtual machines. The background service waits until the user turns it on in the management interface. Windows 10 is not supported. There, Sandvisor shows the system requirements and exits, and nothing keeps running in the background.

The setup program checks the path and the drive before it changes an installation folder. It rejects network paths in Universal Naming Convention (UNC)[^unc] format, device paths, and NTFS Alternate Data Streams (ADS)[^ads]. Quotes, wildcards, semicolons, percent signs, and control characters are not allowed either. It also rejects the root of a drive, Windows system folders, `ProgramData`, and paths that overlap with the data or update folders of Sandvisor. A folder that already contains files of other programs is rejected as well. The drive must use the file system `NTFS` or `ReFS`[^ntfsrefs], because these support all Windows permissions.

The setup program then checks every folder above the installation folder, up to the root of the drive. None of them may be a Reparse Point. Each must belong to `LocalSystem`, `Administrators`, or `TrustedInstaller`. The setup program also reads the entries in the permission list (ACE)[^ace]. No entry may allow a user without administrator rights to delete the folder, change its permissions, or take ownership of it. Otherwise, a standard user could rename a parent folder during an update and replace the program files with others.

The installer that users download is a small native program wrapped around one compressed archive. A complete installation contains many large files, and compressing them together makes the download much smaller. The wrapper runs with administrator rights before anything else has been checked, so it is kept simple on purpose. It loads libraries only from the Windows system folder. It unpacks the archive into a folder with a random name that only administrators and the system can open. It rejects any file path that would lead outside that folder. It verifies the SHA-256 checksum of every file and of the archive as a whole. It then starts the setup program inside, waits for the result, and deletes the folder.

Nothing in the existing installation changes until the new files are complete and verified. The setup program copies the files named in its list into a second protected folder and compares every checksum again. On signed releases, it also confirms that the service program comes from the same publisher as the installer. After that, it takes a lock that only administrators can hold, so two installations never run at the same time. It waits up to 45 seconds for running sandboxes and the service to stop normally. Files in the `ShellExt\` folder, which contains the context menu component, may still be in use by `dllhost.exe`. The setup program uses the Windows Restart Manager[^restartmanager] to close only this process. File Explorer does not have to restart.

The setup program moves the old files into a backup folder before it copies the new ones. If any step fails, it restores the previous version completely. An upgrade keeps the choices of each user about automatic start and shortcuts, which are stored in `HKCU`[^registry]. Older versions stored the automatic start for the whole PC in `HKLM`, and the setup program moves this setting to the current user. A silent uninstall ends only after everything has been removed, and a temporary helper program carries it out. After an installation, the tray program starts with standard user rights and never with the administrator rights of the installer.

### Automatic checks, signatures, and release channels

Every proposed change to the source code (pull request) must pass automatic checks before it becomes part of the main version, called `main`. Three groups of checks run at the same time. The first group builds the API tracing library and tests it in five stages. The first stage sends random damaged data to the shared buffer. The second traces 64-bit programs and the programs they start from beginning to end. The third applies strict checks with Control Flow Guard (CFG). The fourth traces 32-bit programs under WoW64[^wow64]. The fifth confirms correct behavior in processes that Arbitrary Code Guard (ACG)[^cfgacg] protects. The second group builds the installer wrapper and tests how it handles damaged and malicious archives. The third group builds all programs and treats every warning as an error. When all three succeed, the regression and user interface tests run in four parallel parts. A final step named `ci-gate` checks all results, and a change is accepted only if this step passes.

After each change to `main`, or when started by hand, the system also compiles six programs for 64-bit Windows (`win-x64`) with Native AOT[^nativeaot]. This shows early whether they can be published. The six programs are `Sandvisor.App`, `Sandvisor.Setup`, `Sandvisor.ShellExt`, `Sandvisor.Service`, `Sandvisor.GuestAgent`, and `Sandvisor.Cli`.

A version tag (`v*`) in the source code repository starts the release. Files are signed in the protected `release-signing` environment with the Certum SimplySign service. Host programs receive the full signature, and guest components receive the signature without product details. The MSIX[^msix] package for the context menu in `ShellExt\` is built and signed as well. The installer receives two signatures. The inner setup program is signed first, then packed into the compressed archive, and finally the wrapper around it is signed. Windows can thus verify the file that the user downloads, and setup can still prove its own origin after unpacking. GitHub Releases and the update feed on GitHub Pages are then published together.

A stable release starts three more steps automatically. The first copies the signed installer to Cloudflare R2 (`https://dl.sandvisor.app`). A published file never changes there, and the server delivers it directly (`200 OK`) without a redirect. The second step uses the tool `komac` to submit the new version to the public WinGet catalog. The third step submits the address of the installer on R2 to the Microsoft Store through Microsoft Partner Center. It signs in with short-lived OpenID Connect (OIDC)[^oidc] tokens from GitHub Actions, so no permanent key has to be stored. If Partner Center is still reviewing an earlier version, this step records a warning and submits nothing. The release itself does not fail.

![Figure 3 From the update check to the installed version](../assets/fig9-auto-update-pipeline.svg)

Figure 3 shows the six stages of an update:

1. Sandvisor looks for updates during the first setup, 75 to 135 seconds after startup, and every 6 hours. After failures, it waits 15 minutes to 6 hours. It reads the update feed from an allowed server over HTTPS, uses ETag and `304` to avoid repeated downloads, and compares versions according to SemVer 2.0.0.
2. If a suitable version exists, the download address is built from the version number alone. Background downloads pause on metered connections. The free disk space and the SHA-256 checksum are checked.
3. The service opens the file with the identity of the user, locks it against changes, and copies it to a folder for administrators only. The first phase checks the SHA-256 checksum, signature, purpose of the certificate, RFC 3161 timestamp, publisher, root certificate, and version without using the network. The second phase asks online whether the certificate has been revoked, unless a valid answer is already stored.
4. The verified installer is moved to `C:\ProgramData\SandvisorUpdates\<version>\` in a single operation. At most two newer versions are kept, and `.tmp` is limited to administrators. Outdated installers are removed 60 seconds after the service starts.
5. The update cannot start while a base image or template is being built. The user sees the running sandboxes and confirms effects on compatibility. The signature is verified again before the UAC prompt, and the tray program exits normally.
6. The installer unpacks itself into a protected folder and starts the setup program. The setup program checks the path, the NTFS or ReFS drive, and the permissions of all parent folders. It prepares all files and verifies their SHA-256 checksums before it changes anything. It closes only `dllhost.exe`, keeps a backup of the old files and the user settings in `HKCU`, and starts the tray program with standard user rights.

Table 2 summarizes how releases, upgrades, and stored data are protected.

Table 2: Protection of releases, upgrades, and stored data

| Subject | Integrity and version checks | Recovery and compatibility |
| :--- | :--- | :--- |
| Automatic checks and signed releases | Every change passes `ci-gate`. It confirms that generated tracing code matches its specification (HookGen) and tests the C17 tracing library in 5 stages. It also tests the installer wrapper, and it builds and tests the release version. Changes to `main` also compile 6 programs with Native AOT. Releases carry Certum Authenticode signatures and RFC 3161 timestamps, and sign-in uses OIDC without a stored key. | GitHub Releases and the update feed are published together. The R2 copy at `dl.sandvisor.app` never changes, and `komac` submits WinGet updates. A Microsoft Store review in progress does not interrupt the release. |
| Verification of automatic updates | The download address comes from the version number. The locked file is checked with SHA-256, publisher, and root certificate without the network, and then for revocation online (CRL/OCSP). Older versions are rejected. | Downloads pause on metered connections. The separate `SandvisorUpdates` folder keeps 2 versions and is cleaned after 60 seconds. The signature is verified again before the UAC prompt. Effects on compatibility need confirmation, and running builds block the update. |
| Installer | The path, the NTFS or ReFS drive, and the owner and permissions of all parent folders are checked. SHA-256 checksums are verified during unpacking and again after the files have been prepared. Only one installation can run, and it waits up to 45 seconds for a normal stop. | After a failure, all old files are restored. The Restart Manager closes only `dllhost.exe`. User choices in `HKCU` are kept. A silent uninstall ends only when it is complete, and programs start with standard user rights. |
| `state.json` and SQLite databases | The JSON file contains a format version. For SQLite, the version is read directly from the database file and its WAL file (`user_version`) and is also recorded in the `meta` table. | Files are replaced in a single operation. A backup is made before a conversion, and an interrupted conversion is undone. After a return to an older Sandvisor version, newer data is not changed. |
| Base images, templates, and saved memory (`.vmrs`) | Base images and templates have separate compatibility versions. | Read-only parent disks never change. Updates of the guest agent are sent over HvSocket with `SVA1` authentication. If a `.vmrs` file no longer fits, the sandbox starts normally. |

## 4. Activity records and diagnostics

Building a base image, installing template software, updating Sandvisor, and dealing with sandbox errors can extend over several restarts. Sandvisor keeps a permanent record of these activities in a SQLite database. Technical messages go into separate log files, which are limited in size and replaced over time. When a user exports a diagnostic package, personal information is removed from both.

### Activity records in a SQLite database

The records are stored in `<DataRoot>\activity\activity.db`. SQLite runs in Write-Ahead Logging (WAL)[^sqlitewal] mode, which adds the files `activity.db-wal` and `activity.db-shm`. Before the service opens the database, it confirms that the folder and all three files are not Reparse Points. A new database is set up with `auto_vacuum = INCREMENTAL`. Space that is no longer needed can then be returned to Windows in small steps. Otherwise, SQLite would have to rebuild the whole database, and other work would have to wait.

Six indexes speed up the queries. An index is a sorted list that lets the database find records without reading the whole table:

1. The first index contains all completed records. It is sorted by time in milliseconds (UTC) and record number, with the newest first.
2. The second index contains only completed warnings and errors, in the same order.
3. The third index contains tasks that are still running, in the same order.
4. The fourth index contains the completed private records of each user. It is sorted by the SID of the owner, then by time with the newest first, and then by record number.
5. The fifth index contains messages about the whole PC that all local users may see. It is sorted by time with the newest first, and then by record number.
6. The sixth index contains the revision number of each record. The number increases with every change, so a program can request only what has changed since its last query.

When a standard user opens the history, the service returns the records of this user and the messages for all users. If the SID of the caller is missing, it returns only the messages for all users. For callers without administrator rights, it also removes internal error traces and details about the startup of the service.

A return to an older Sandvisor version needs special care, because the database may already have a newer format. Merely opening it with SQLite can change it. SQLite may repair the database from the WAL file or create the `-wal` and `-shm` files before Sandvisor can check the version. The service therefore reads the version without SQLite. At startup, it opens `activity.db` as an ordinary file, for reading only. It checks the 16-byte identification at the beginning and the page size. It then reads the version number `user_version` from bytes 60 to 63.

A newer version number may also exist only in the WAL file, if it has not yet been transferred to the main file. The service therefore reads `activity.db-wal` directly as well. It checks the 32-byte header and the checksums of all completed transactions. A transaction is a group of changes that takes effect as a whole. The service uses the last version number that was completely saved in this way. The main file or the WAL file may have a version that this program does not support. In this case, the service writes nothing to the disk and leaves the files unchanged. It then keeps new records in memory, with at most 400 entries and 1,048,576 characters.

The size limit of the database can be set between 64 MiB and 16 GiB, with 1 GiB as the default. A cleanup in the background starts when the database and the WAL file together reach 95% of this limit. In its first phase, it shortens the WAL file and returns unused space to Windows in small steps until the size has fallen to 85%. If this is not enough, the second phase deletes the oldest completed records, at most 5,000 at a time, and returns their space as well. The cleanup pauses between the steps and releases the database, so requests from other programs do not have to wait.

Programs can read the records in four ways. The command line reads them in the order of their numbers. A program can also request all running tasks, all changes since a certain revision, or single pages of the history. Each page begins after the time and number `(timestamp, id)` of the last record shown, a method called keyset pagination[^keyset]. A program may be more than 1,000 revisions behind, or the records may have been cleared or rebuilt. In these cases, it receives the first page again, and the service does not have to search a long history. Each reply is limited to an estimated 4 MiB. The estimate assumes 6 bytes per character, because Chinese, Japanese, and Korean characters can need this much space in JSON (`\uXXXX`).

The service is also prepared for restarts, damage, and misuse. At startup, it marks tasks that a crash or an upgrade has cut short as interrupted. If SQLite reports a damaged database, the service moves the `.db`, `-wal`, and `-shm` files to a backup with a timestamp and creates a new database. Record numbers and revision numbers continue from the previous values, so open programs can load the new data without errors. User programs may report only certain interface errors, and a token bucket[^tokenbucket] limits how many each user can report. It allows 20 reports at once and adds 30 more per minute. The service keeps this count for at most 128 users and removes a user after 10 minutes without a report.

### Log files and diagnostic packages without personal information

Sandvisor keeps logs about the whole PC separate from the logs of each user. All log files have fixed size limits, which Table 3 lists. The level of detail can be switched between `Standard` and `Debug`. The change takes effect at once in all host programs and in the guest agents of running sandboxes, without a restart.

Table 3: Log files and their limits

| Log | Location | Size and number of files |
| :--- | :--- | :--- |
| `service.log` | `C:\ProgramData\Sandvisor\logs\` | 5 MiB per file, 8 older files, repeated messages within 5 seconds are left out |
| `setup.log` | `C:\ProgramData\Sandvisor\logs\` | 2 MiB per file, 5 older files |
| `guest-*.log` | `C:\ProgramData\Sandvisor\logs\` | Copy of the beginning and the end of the guest log, 1 MiB per sandbox |
| `tray`, `ui`, `cli` logs | `%LocalAppData%\Sandvisor\logs\` (`cli` with administrator rights writes to `C:\ProgramData\Sandvisor\logs\`) | 5 MiB per file, 8 older files, repeated messages within 5 seconds are left out |
| `rail-worker-*.log` | `%LocalAppData%\Sandvisor\logs\` | 5 MiB per file, 10 older files, repeated messages within 5 seconds are left out |
| `shellext.log` | `%LocalAppData%\Sandvisor\logs\` | One file of 256 KiB that records only errors |

A diagnostic package also contains warnings, errors, and critical events from the Windows event log of the past 48 hours. Sandvisor reads seven sources. These are `Application`, the entries of the Service Control Manager in `System`, `Hyper-V-Compute-Admin`, `Hyper-V-Compute-Operational`, `Hyper-V-Worker-Admin`, `Host-Network-Service-Admin`, and `WinNat/Oper`. Reading stops after 3 seconds or 50 events in total, so a slow source cannot delay the export.

Logs often contain user names, computer names, SIDs, email addresses, or passwords. For an export, the service first fetches the current logs from the guests. It then creates a random 128-bit key that is used only once. With HMAC-SHA256 and this key, it replaces personal information in the logs of the PC, the settings, and the details of the environment. It does the same in the recent activity records and in the summary of the seven event sources. It also adds a privacy notice. The text is processed in parts of 16,384 characters that end at separators, so very long lines do not slow the export down. The service first creates the ZIP file in a temporary folder that only administrators can open. It then copies the finished file with the identity of the user to the chosen location. It returns the key only to the program that requested this export.

The management interface or the command line uses the same key to add the logs of the user (`tray`, `ui`, `cli`, `rail-worker-*`, and `shellext`). It also adds the arrangement of the monitors and a summary of the update status. Because all parts use one key, the same name receives the same code of 6 hexadecimal characters in every file. User names become `<USER-xxxxxx>`, computer names become `<HOST-xxxxxx>`, and email addresses become `<EMAIL-xxxxxx>`. User SIDs become `S-1-5-21-<SID-xxxxxx>`. Passwords, sign-in data in web requests, and login details in links are replaced with `[REDACTED]`.

The names of built-in Windows accounts such as `SYSTEM` and `Administrators` remain readable, because they help with troubleshooting. If the service cannot be reached or administrator rights are not available, the management interface or the command line creates a smaller package on its own. It contains the logs of the user and basic information about the host, also without personal information. After the export, all programs delete the key from memory. No list that links the codes to the original names is ever written to the disk.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    M["1. Logs of the whole PC and copies of guest logs"] --> B["4. The service removes personal information and creates the ZIP file"]
    E["2. Windows event log: 7 sources, 48 hours"] --> B
    U["3. Logs of the user"] --> C["5. The management interface or command line adds the user logs"]
    B -->|"128-bit key, used once"| C
    C --> R["6. Finished diagnostic package without personal information"]
```

Figure 4 shows how a diagnostic package is created:

1. The logs in `C:\ProgramData\Sandvisor\logs\` record the work of the service, the steps of the installer, and commands with administrator rights. They also include up to 1 MiB of log data from each guest.
2. Sandvisor reads warnings, errors, and critical events of the past 48 hours from seven sources of the Windows event log. It stops after 3 seconds or 50 events.
3. User programs keep their own logs with fixed size limits in `%LocalAppData%\Sandvisor\logs\`. The arrangement of the monitors and the update status are added to them.
4. The service creates a random 128-bit key for this export. It replaces personal information and creates the ZIP file in a folder for administrators only. The file contains logs, settings, activity records, the event summary, and a privacy notice. The service copies it to the chosen location with the identity of the user and returns the key.
5. The management interface or the command line adds the logs of the user with the same key, so the codes match in all files. If the service cannot be reached, it creates a smaller package without the service.
6. In the finished package, passwords and similar secrets are replaced with `[REDACTED]`. User names, computer names, email addresses, and user SIDs are replaced with codes of 6 hexadecimal characters. All programs then delete the key, and no list of the original names is stored.

Previous: [Chapter 7: CLI automation and multi-sandbox GUI control](07-cli-automation-and-gui-control.md) | Index: [Architecture Index](README.md) | Next: [Chapter 9: Behavior detection, safety score, and analysis reports](09-behavior-detection-and-safety-score.md)

## Terminology notes

[^namedpipe]: A Named Pipe is a way for programs on the same Windows PC to communicate. The receiver can find out which user and which process is calling.

[^sid]: SID (Security Identifier) is the unique number that Windows assigns to each user and group.

[^pid]: PID (Process Identifier) is the number that Windows assigns to a running process. After the process ends, Windows can give the same number to another process.

[^winverifytrust]: `WinVerifyTrust` is the Windows function that checks digital signatures, certificates, timestamps, and revocation.

[^authenticode]: Authenticode is the digital signature format of Microsoft. It shows who published a program and whether the program was changed afterwards.

[^uac]: UAC (User Account Control) is the Windows permission prompt. Windows asks the user before a program receives administrator rights.

[^acl]: An ACL (Access Control List) is a set of rules that states who may access a file, a folder, or another resource.

[^reparsepoint]: An NTFS Reparse Point is a mark on a file or folder that redirects access to another place. Symbolic links, directory junctions, and mount points use it.

[^dacl]: A DACL (Discretionary Access Control List) is the ACL of a file or folder that allows or denies access to certain users and groups.

[^hcs]: HCS (Host Compute System) is the Windows interface for creating and managing virtual machines.

[^hvsocket]: HvSocket (Hyper-V Socket) is a direct connection between the host and a virtual machine. It needs no network adapter or IP address.

[^vmbus]: VMBus is the internal bus of Hyper-V. It moves data between the host and virtual machines at high speed.

[^sddl]: SDDL (Security Descriptor Definition Language) is the text format in which Windows describes owners and access rules.

[^guid]: A GUID (Globally Unique Identifier) is a 128-bit number that is practically never assigned twice. Windows uses it to identify services and virtual machines.

[^hmac]: HMAC-SHA256 is a verification method that uses a secret key. Sandvisor uses it to verify both ends of a connection and to replace personal information in diagnostics with codes.

[^rdp]: RDP (Remote Desktop Protocol) is the Microsoft protocol that carries screen images, keyboard, mouse, and sound.

[^plan9]: Plan 9 (9P) is a file sharing protocol. It offers host files to a virtual machine without opening a network port.

[^dpapi]: DPAPI (Data Protection API) is the encryption feature of Windows that protects keys and passwords stored on the PC.

[^pe]: PE (Portable Executable) is the file format of Windows programs and DLLs. It has room for version details and a signature.

[^wintun]: Wintun is a signed driver from WireGuard LLC that provides a virtual network adapter. Sandvisor uses it for the VPN Tunnel mode.

[^winfsp]: WinFsp is a signed open source component that lets a normal program provide a folder or drive to Windows. Sandboxes use it to show shared folders.

[^vhdx]: VHDX is the virtual disk file format of Windows. It supports differencing disks, which store only what differs from a parent disk.

[^dos]: DoS (Denial-of-Service) is an attack that uses up memory, processor time, or disk space so that a system becomes slow or stops working.

[^abi]: An ABI (Application Binary Interface) defines how data is arranged in memory when separately built programs exchange it.

[^tlv]: TLV (Type-Length-Value) is a simple data format. Each field states its type, its length, and then its content.

[^ihdr]: IHDR is the first data block of every PNG image. It states the width and height, so oversized images can be rejected before decoding.

[^sha256]: SHA-256 calculates a checksum of 256 bits from any data. If the data changes, the checksum changes as well.

[^regf]: REGF is the file format in which Windows stores the registry, for example in `SOFTWARE`, `SYSTEM`, and `NTUSER.DAT`. The `HvLE` logs (`.LOG1`, `.LOG2`) contain changes that are not yet in the main file.

[^dwm]: DWM (Desktop Window Manager) is the part of Windows that draws windows, shadows, and animations.

[^winget]: WinGet (Windows Package Manager) is the software installation tool of Microsoft and comes with a public software catalog.

[^mszip]: MSZIP is a compression format of Microsoft that Windows can decompress with `cabinet.dll`. WinGet uses it for its version lists.

[^yaml]: YAML is a text format for structured data that people can read easily. WinGet uses it to describe software packages.

[^etag]: An ETag is an identifier that a web server gives to a version of a file. A program can use it to ask whether the file has changed.

[^semver]: SemVer (Semantic Versioning 2.0.0) is a rule for version numbers in the form `MAJOR.MINOR.PATCH[-PRERELEASE]`. It defines which version is newer.

[^ipc]: IPC (Inter-Process Communication) means the exchange of data between programs on the same PC.

[^toctou]: TOCTOU (Time-of-Check to Time-of-Use) is a security problem in which a file is replaced after it has been checked and before it is used.

[^eku]: EKU (Enhanced Key Usage) is an entry in a certificate that states its permitted purpose, for example signing programs (`1.3.6.1.5.5.7.3.3`).

[^rfc3161]: RFC 3161 is the internet standard for trusted timestamps. A signature with such a timestamp remains valid after the certificate has expired.

[^crlocsp]: CRL (Certificate Revocation List) and OCSP (Online Certificate Status Protocol) are two ways to find out whether a certificate was declared invalid before its end date.

[^unc]: UNC (Universal Naming Convention) is the way Windows writes the path of a folder on another computer, such as `\\server\share`.

[^ads]: An Alternate Data Stream (ADS) is additional content that NTFS can attach to a file under a second name, written as `file:stream`.

[^ntfsrefs]: NTFS (New Technology File System) and ReFS (Resilient File System) are Windows file systems that support all Windows permissions.

[^ace]: An ACE (Access Control Entry) is a single entry in an ACL. It allows or denies certain actions to one user or group.

[^restartmanager]: Windows Restart Manager finds the processes that hold a file and asks them to close, which avoids a restart of the PC.

[^registry]: `HKCU` (`HKEY_CURRENT_USER`) is the part of the Windows registry for the settings of one user. `HKLM` (`HKEY_LOCAL_MACHINE`) contains the settings for the whole PC.

[^wow64]: WoW64 is the part of 64-bit Windows that runs 32-bit programs.

[^cfgacg]: CFG (Control Flow Guard) and ACG (Arbitrary Code Guard) are Windows protections against attacks. CFG checks the targets of indirect function calls, and ACG stops a process from creating new program code in memory.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) turns a .NET program into machine code when it is published, so it runs without a separate .NET installation.

[^msix]: MSIX is the app package format of Microsoft. Windows 11 requires it for entries in the top level of the context menu.

[^oidc]: OIDC (OpenID Connect) is a sign-in protocol. It lets one service prove its identity to another with a short-lived token and without a stored password.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a mode of the SQLite database. Changes first go into a separate `-wal` file, so records can be written and queried at the same time.

[^keyset]: Keyset pagination loads long lists page by page. Each page starts after the last entry of the previous page, so new entries do not shift the pages.

[^tokenbucket]: A token bucket is a method for limiting requests. Each request uses up a token, and new tokens are added at a steady rate up to a maximum.
