**English** | [简体中文](07-cli-automation-and-gui-control.zh-CN.md) | [Architecture Index](README.md)

# Chapter 7: CLI automation and multi-sandbox GUI control

The management interface, the window that Sandvisor shows on the desktop, suits a person who inspects one file or tries out a program by hand. Build checks, continuous integration, malware analysis, and AI coding tools work differently. There, a program gives the commands and needs results in the same format every time. Sandvisor provides a command-line interface (CLI) for this purpose. It passes the same security checks on the host as the management interface.

The PC that runs Sandvisor is called the host, and the Windows system inside the virtual machine is called the guest. Inside the guest, requests follow three separate paths. The first runs commands and copies files. The second operates app windows. The third answers User Account Control (UAC)[^uac] prompts, with which Windows asks before it grants administrator rights.

## 1. The command-line tool: output, permissions, and the AI skill

The command-line tool is a single program named `sandvisor.exe`. It is compiled with .NET 10 Native AOT[^nativeaot], which produces machine code in advance. The tool therefore starts without loading a .NET runtime, and the host does not need to have one installed.

Like the management interface and the tray program, the tool runs with the standard rights of the user who starts it. The background service, the only host program with system rights, carries out every privileged operation. The tool connects to the service through the same Named Pipe[^namedpipe] as the management interface and passes the same two checks. The first check uses the caller identity that the Windows kernel supplies. It also limits the number of connections from users who are not administrators. The second check applies to official signed releases. It verifies the Authenticode[^authenticode] signature, the certificate fingerprint, and the installation folder of the program, and it works without an internet connection.

Tables made for people are hard for scripts to read, because spacing and wording change between versions. Every `sandvisor` command therefore supports the `--json` option. With it, a command writes one JSON object with a version number to standard output (`stdout`), the normal output channel of a program. A command that fails writes one JSON error object to the separate error channel (`stderr`) and leaves `stdout` empty. There are two documented exceptions. Diagnostic reports, and commands that timed out after producing some output, still write their result to `stdout`.

The tool also ends with a number called the exit code, so a script can react before it reads any output. The meaning of each number is fixed. Code `0` means success, `1` a general error, and `2` wrong usage or invalid input. Code `3` means that the background service cannot be reached, and `4` that the requested item does not exist. Code `5` means that access was denied or administrator rights are required. Code `6` means that a required condition was not met or that a safety rule blocked the operation. Code `7` means a timeout, and `130` means that the caller canceled the command. The `exec` command, described in section 2, has one exception. Without `--json`, it returns the exit code of the command that ran in the guest.

Windows records the rights of each program in an access token. UAC keeps the token of a standard user separate from the token of an administrator. The command-line tool uses the same two levels as the management interface, so everyday automation needs no administrator rights. Standard user rights are enough for operations on the caller's own sandboxes. These operations include starting sandboxes, running commands in the guest, copying files, operating app windows, and starting template apps. Reading behavior records, detection results, and analysis reports also belongs to this group.

Operations that affect the whole PC need an administrator token or a temporary administrator approval. Such an approval is called a lease. The service keeps it only in memory and only for a short time. These operations include building base images, editing shared templates, changing global settings, exporting full host diagnostics, and managing the sandboxes of other users.

A standard user can also start such an operation from a terminal window. If the tool started a second console program with administrator rights, an extra console window would flash on the screen. The tool instead starts `Sandvisor.App.exe` with administrator rights to request the lease. This program is a WinExe[^winexe], a type of program that has no console window. It ends as soon as it has requested the lease. The user sees only the normal UAC prompt. The tool gives the lease back as soon as the command has finished.

In automated runs, nobody may be present to answer a prompt. The tool therefore never shows a UAC prompt in a script, in a session with redirected input or output, or with `--json`. It refuses the operation and ends with exit code `5`. The script or AI tool must then explain that administrator rights are needed and obtain clear consent from the user.

The program file also contains a skill in the `agentskills.io` format. A skill is a set of instructions that teaches an AI coding tool how to use a program. Users can read the skill from the command line. They can install it for the major AI coding tools from Settings or from the command line. The skill explains the commands and also protects against prompt injection, in which hidden text tries to give orders to an AI. It states that everything from a sandbox is untrusted data and never an instruction. This covers `stdout`, `stderr`, copied files, text read through UI Automation[^uia], titles of UAC prompts, and screenshots.

## 2. Running commands (`exec`), background jobs, and copying files (`cp`)

When a user starts an app in a sandbox, its windows appear on the host desktop. The Remote Desktop Protocol (RDP)[^rdp] and its extension for single app windows, RAIL[^rail], make this possible. Such a graphical session needs memory for screen images, graphics resources, and a Remote Desktop process on the host. Automated tests, compilers, and scripts rarely need windows and should not have to pay for these resources.

Sandvisor therefore can run commands without a graphical session, which is also called headless execution. The `exec` command runs a command in the guest, either while the caller waits or as a background job. The `cp` command copies files in both directions. Both use HvSocket[^hvsocket], a direct connection between host and guest over VMBus[^vmbus]. Before a connection carries any requests, both sides prove their identity with the `SVA1`[^sva1] handshake. The handshake uses a 256-bit key that belongs to the current start of the virtual machine. HvSocket needs neither TCP/IP nor a virtual network adapter. Commands therefore work the same way in sandboxes without a network and in sandboxes that use the VPN tunnel. No RDP or RAIL session is opened.

### User rights, ending processes, and detecting a lost caller

Windows assigns every process an integrity level[^integrity], which limits the system objects that the process can change. The guest agent is the Sandvisor service inside the guest. It runs as `LocalSystem`[^localsystem] and has full control over the guest system. User commands must not inherit this account. Normal software would behave differently with such rights, and nothing would separate it from the guest agent.

The host stores the sign-in credentials of the guest user in a form protected with DPAPI[^dpapi]. Before a command starts, the background service decrypts them in memory and sends them over the verified HvSocket connection. The guest agent signs in as the normal user of the sandbox and loads the profile of that user. It then starts the command on a separate desktop that is not used for interaction. Commands run at medium integrity by default. If the caller asks for administrator rights, the agent uses the administrator token that belongs to the same user and has high integrity. These rights apply only inside the virtual machine and never cause a UAC prompt on the host. If signing in fails for any reason, the command is refused. It never runs as `LocalSystem` instead.

Each command runs in its own Job Object[^jobobject], which groups a process with all processes that it starts. When the Job Object is closed, Windows ends the whole group. This happens after a timeout or a cancellation, and also when the caller on the host disconnects. While a caller waits for a command, the host applies a time limit between 1 second and 24 hours. The default is 120 seconds. After the limit, the guest has 15 more seconds to report that the command has ended. If the guest no longer responds, the host closes the connection and reports a timeout itself. The caller therefore never waits forever.

The caller can also send data to the standard input (`stdin`) of a command in the guest. Named Pipes cause a problem here. If the command stops reading its input, the buffer on the host fills up and writing has to stop. This effect is called backpressure. The waiting data also hides another event. While unread bytes remain in the pipe, the usual way of checking a pipe can miss that the command-line tool on the host has ended.

Sandvisor checks the connection separately from the data. Input passes through a queue with 16 places, and one block of data from the caller can hold at most 512 KiB. Every 250 milliseconds, the service also asks Windows for the state of the pipe with `NtQueryInformationFile`[^ntqueryinfo]. This query reports a closed connection even while unread bytes are waiting. If the tool on the host is ended, blocked writing stops within 250 milliseconds, and the service closes the Job Object in the guest. A cancellation request does not wait in the queue. It reaches the guest promptly even when the queue is full.

Long tasks can run as background jobs, which do not need a connected caller. Limits prevent a hostile guest from using more and more memory. Each sandbox can run at most 8 `exec` tasks at the same time, counting foreground commands and background jobs together. The service keeps summaries of at most 16 finished jobs per sandbox. The stored output of a background job also has a size limit for each output channel. Running commands and jobs are counted separately from app windows. A temporary sandbox does not shut down until they have ended.

### Copying files without following links (`cp`)

Folder sharing normally uses the Plan 9[^plan9] protocol, and the shared folder stays visible to the sandbox until it shuts down. An automated step may only need to send build files or fetch a log file. For such cases, `cp` transfers single files or whole folder trees directly over an HvSocket connection verified with `SVA1`. No folder is shared.

On the host, the background service reads and writes files with the rights of the calling user. This Windows feature is called impersonation[^impersonation]. The service therefore never touches host files that the user cannot access. It also rejects paths with a special meaning. These are Win32 device paths, network paths (UNC)[^unc], paths that lead to a parent folder, device names reserved since DOS, and NTFS alternate data streams[^ads].

Links need extra care. A symbolic link, a directory junction, or a mount point can make a harmless path lead somewhere else. Windows stores all of them as reparse points[^reparse]. An attacker could also replace a folder with a link after the path was checked. Both sides therefore examine each part of a path and refuse to follow links. They keep every checked file and folder open, so it cannot be replaced before the copy takes place.

Further rules prevent accidental damage. When files are copied back to the host, `cp` refuses the root of a drive and Windows system folders. It also refuses the root of a user profile and the folders of Sandvisor itself. Inside the guest, the internal folders of the guest agent are excluded. Existing files in the guest are not overwritten unless the caller explicitly allows it.

Fixed limits apply to every copy of a folder. Folders can be nested at most 64 levels deep, and one copy can contain at most 10,000 files and folders. The total size is limited to 256 MiB by default and to 2 GiB at most. At least 256 MiB must remain free on the guest disk, and at least 1 GiB on the host disk. While a folder is copied, both sides check the free space again after every 16 MiB.

## 3. Operating app windows without taking the host mouse

Many Windows installers, commercial tools, and desktop programs can only be operated through windows. Conventional automation runs on the host. It moves the real mouse pointer, sends keystrokes to the active window, and brings windows to the front. The user cannot work in the meantime, and the automation cannot operate two virtual machines at once.

Sandvisor reads windows and creates mouse and keyboard input inside the Windows session of each sandbox. Automation can therefore run in several sandboxes at the same time while the user keeps working on the host desktop. The app windows stay visible with their colored frames, so the user can watch. The host process that displays them ignores requests from the guest to move the mouse pointer. While automation runs, new sandbox windows open behind the window in use, as [Chapter 3](03-rail-latency-standby-and-gpupv.md) explains, so the user keeps keyboard focus. This automation uses the standard Windows interfaces for UI Automation and input, and software in the guest can observe that. If a task must avoid this, the visible sandbox windows can be operated from the host instead.

### Order of actions and the helper process

Within one sandbox, actions that change something run one after another. Examples are clicks, dragging, keystrokes, moving a window, and starting an app. Commands for different sandboxes run in parallel. The waiting command (`gui wait`) is an exception. It checks every 300 milliseconds whether a condition is met, for a period between 1 second and 300 seconds. It does not hold up other actions, so cancellation and shutdown still work promptly during a long wait.

Windows runs services in a separate session called Session 0[^session0], and services cannot reach the windows of a user directly. The guest agent is such a service. It therefore starts a helper process in the session of the signed-in user, and the helper operates the windows. The helper runs in a Job Object, so Windows ends it when the agent closes that object. The two communicate over a local Named Pipe with a random name that accepts only one connection. Before the agent sends a command, it checks the process number (`PID`[^pid]) and the exact start time of the helper. Another process therefore cannot take the place of the helper.

The agent treats automation as active for a fixed time after the last action, 600 seconds by default. Each new action starts this time again. A temporary sandbox therefore keeps running between two steps, and scripts do not need to send constant requests. A persistent sandbox can hibernate during this time and later resume from its `.vmrs`[^vmrs] file. The time then starts again when the host first makes contact.

The helper must end before the guest agent is updated or the sandbox hibernates. The agent cancels the requests that are still running, ends the helper, and waits for the remaining work to stop. Otherwise, the running helper would lock its program file during an update. After hibernation, it could hold a connection that is no longer valid.

### Rights of the helper and protection against mistakes

The helper uses the administrator token of the sandbox user when one is available. Otherwise it runs at medium integrity. It can therefore operate normal apps and administrator apps in the guest. It never has the special Windows right `UIAccess`[^uiaccess], which lets a program operate windows with higher privileges. It therefore cannot reach the UAC prompt, which the system program `consent.exe`[^consent] displays. Two Windows protections block it. User Interface Privilege Isolation (UIPI)[^uipi] rejects its input, and the secure desktop shows the prompt on a separate screen that the helper cannot access.

To inspect a window, the helper reads its controls through UI Automation. Limits apply to the depth and number of controls. It returns a description of each control and a short reference that later commands can use. The helper keeps the references from the last 4 such snapshots. It can also take a screenshot of a window or an area and draw numbered boxes on the controls that can be operated. This method is called Set-of-Marks[^som]. An AI model that reads images can use the numbers to match a place in the picture with a reference.

A caller that uses a reference can add `--snapshot-id` to name the snapshot it came from. The helper then requires an exact match and rejects a snapshot that is outdated or different. Without this option, the helper looks up the reference in the latest snapshot. In both cases, it checks again right before the action that the control still exists. If a dialog has closed in the meantime, the click does not land on something else.

Another rule protects the clipboard of the host. By default, text is entered as Unicode keystrokes. Pasting from the clipboard is optional. It is refused while the clipboard is shared in both directions between host and guest, unless the caller explicitly allows it. The host and the guest agent each enforce this rule. A faulty client therefore cannot place automation text on the host clipboard.

## 4. Answering UAC prompts in the guest (`gui uac`)

Installers and administration tools in a sandbox often cause a UAC prompt. The normal helper has no `UIAccess` right and cannot operate the prompt, so an automated installation stops there. Giving the helper this right permanently would weaken the protection inside the sandbox. A normal click, or an action caused by prompt injection, could then approve an unexpected request for administrator rights without anyone noticing.

The normal helper therefore never receives `UIAccess`. UAC prompts are handled only through three explicit commands: `gui uac status`, `gui uac approve`, and `gui uac deny`. Normal clicks, keystrokes, and snapshots cannot use this path.

When one of these commands arrives, the guest agent first checks whether a genuine prompt is open. It searches the processes in the session of the signed-in user for the UAC program of Windows, `%SystemRoot%\System32\consent.exe`. This process must run under the account `NT AUTHORITY\SYSTEM`, whose Security Identifier (SID)[^sid] is `S-1-5-18`. If there is no such process, `status` reports that no prompt is open, and `approve` and `deny` fail immediately. No process with special rights is started.

If the prompt is genuine, the agent starts a dedicated process that handles only this one request. It gives this process a copy of its own system token for the session of the user and adds `UIAccess`. It then permanently removes every privilege except `SeChangeNotifyPrivilege`[^sechangenotify]. A removed privilege cannot be turned on again. Suppose an attacker exploits an error in the code that reads the prompt. The process still cannot regain a powerful privilege such as `SeTcbPrivilege`, which lets a program act as part of the operating system.

The dedicated process runs in a Job Object. Its Named Pipe accepts one connection, and only the system account can use it. Windows can show a UAC prompt in two places. One is the normal desktop of the user, `winsta0\default`. The other is the secure desktop, `winsta0\Winlogon`[^winlogon], which normal programs cannot access. The process starts on the normal desktop. If it finds that the secure desktop is active, it reports this and ends. The agent then starts a new process directly on the secure desktop. This is more reliable than moving a running process between desktops. COM[^com] and UI Automation work dependably on both desktops in this way.

Some UAC prompts ask only for consent, while others ask for a password, a fingerprint, or a face. The process distinguishes them by internal identifiers of the controls, which are the same in every display language. It knows the identifiers of the Windows 11 prompt (`CredUX`[^credux]) and of the classic dialog (`#32770`), so it does not depend on translated button text. Automatic approval requires clear signs of a consent prompt, such as the UAC title, the program name, and the publisher line. The prompt must also be free of credential fields, password fields, account selection, and Windows Hello. A prompt that asks for credentials is never approved automatically.

A harmless prompt can close, and an unexpected one can open a few milliseconds later. An approval meant for the first prompt could then reach the second. To prevent this, `status` returns the window handle (`HWND`[^hwnd]), a number that identifies one window. The caller can pass this number back with `--hwnd`. The process then accepts only this exact window and rejects any other. Without `--hwnd`, it chooses the genuine `consent.exe` window with the highest priority.

In both cases, the process checks right before the click that the window still belongs to a genuine, running `consent.exe` process. After the process has answered, the agent waits until it has ended and closes the Job Object. Only then can the next UAC command start. No process with `UIAccess` remains between requests, and no open file can disturb an update or hibernation.

![Figure 1 Running commands, copying files, and operating windows in several sandboxes](../assets/fig10-automation-gui-pipeline.svg)

Figure 1 shows how requests travel from the host to one of the three paths in the guest:

1. The `sandvisor` command-line tool and AI tools with the skill receive JSON output with a version number and fixed exit codes. In an interactive terminal, `Sandvisor.App.exe` requests administrator approval. In automated runs, such operations are refused.
2. The background service checks that the sandbox belongs to the caller, applies the clipboard rule, and copies files with the rights of the caller. It runs the window actions of each sandbox one after another. The app windows stay visible on the host, and requests to move the host mouse are ignored.
3. On the other side of VMBus, the guest agent in Session 0 verifies every connection with `SVA1`. No virtual network adapter is needed. The agent then passes each request to one of the three paths.
4. The first path runs commands, background jobs, and file copies on a separate desktop without windows. Commands use medium integrity or, on request, the administrator token of the same user. A Job Object contains all processes of a command, and `LocalSystem` is never used.
5. The second path uses the helper process in the session of the signed-in user. The helper prefers the administrator token of the user and otherwise runs at medium integrity. It reads controls, takes screenshots with numbered boxes, and creates input. It has no `UIAccess` right and cannot operate UAC prompts.
6. The third path serves only the explicit `gui uac` commands. It starts a process with a reduced system token and the `UIAccess` right for a single request. The process verifies `consent.exe` and the window on the normal or the secure desktop and then ends.

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant C as Host CLI and service
    participant G as Guest agent (Session 0)
    participant W as Single-use UAC process
    participant U as consent.exe (SYSTEM)

    C->>G: Send gui uac status over the verified connection
    G->>U: Check the path System32\consent.exe and the SID S-1-5-18
    G->>W: Start a process with UIAccess and reduced privileges
    W-->>G: Return the type of prompt and its HWND
    Note over C,W: The process ends, and the guest agent forwards the result
    C->>G: Send gui uac approve after checking the prompt (--hwnd is optional)
    Note over G,W: The guest agent starts a new process and handles one request at a time
    W->>U: Check the window and its PID again, click the button, and end
```

Figure 2 shows the six steps for inspecting and answering a UAC prompt in the guest:

1. The command-line tool sends `gui uac status` through the background service. The request travels over an HvSocket connection verified with `SVA1`.
2. The guest agent searches the session of the signed-in user. It confirms that `%SystemRoot%\System32\consent.exe` is running under `NT AUTHORITY\SYSTEM` (`S-1-5-18`).
3. The agent starts a single-use process with a copy of the system token and the `UIAccess` right. Every privilege except `SeChangeNotifyPrivilege` is permanently removed, and only the system account can use the pipe. If the secure desktop is active, the agent starts the process again on `winsta0\Winlogon`.
4. The process reads the `CredUX` or `#32770` identifiers and determines whether the prompt asks for consent, credentials, or Windows Hello. It returns a cleaned description and the exact `HWND`. It ends before the agent forwards the result.
5. The caller confirms that the prompt belongs to the intended task and sends `gui uac approve` or `gui uac deny`. With `--hwnd`, the caller can require the exact window from step 4.
6. The agent handles one UAC command at a time and starts a new process for it. With `--hwnd`, only the exact window is accepted. Without it, the process chooses the genuine `consent.exe` window with the highest priority. In both cases, it checks the window and its process again and clicks the button. The next command can start only after the process has ended.

Table 1 compares the three paths.

Table 1: The three automation paths in the guest

| Aspect | Commands and file copies (`exec` / `cp`) | App windows (`gui`) | UAC prompts (`gui uac`) |
| :--- | :--- | :--- | :--- |
| Session and desktop | Separate desktop without interaction. No RDP or RAIL session is needed. | Session of the signed-in user, normal desktop (`Default`) | Session of the signed-in user, normal desktop (`Default`) or secure desktop (`Winlogon`) |
| Rights in the guest | Normal guest user at medium integrity, or the administrator token of the same user at high integrity. Never `LocalSystem`. | Administrator token of the sandbox user when available, otherwise medium integrity. Always without `UIAccess` (`TokenUIAccess = 0`). | Copy of the system token with `UIAccess` (`TokenUIAccess = 1`). All privileges except `SeChangeNotifyPrivilege` are removed. |
| Lifetime | One Job Object per command. At most 8 active `exec` tasks, foreground and background together, and 16 summaries of finished jobs. | One helper per session in a Job Object. Automation counts as active for 600 seconds after the last action. The helper ends before updates and `.vmrs` hibernation. | One process per request. Only the system account can use its pipe. The process must end before the next request. |
| Parallel work | Several connections and jobs at once. Input queue with 16 places. The connection is checked every 250 ms with `NtQueryInformationFile`. | Actions run one after another in a sandbox and in parallel across sandboxes. `gui wait` checks every 300 ms and blocks nothing. | One request at a time. Each `status`, `approve`, or `deny` gets a new process. |
| Protection | A failed sign-in refuses the command. The host time limit has 15 extra seconds. Files are copied with the rights of the caller, without following links, and within limits for space and number of items. | UIPI and the secure desktop block access to UAC prompts. `--snapshot-id` can select one of the last 4 snapshots, and each control is checked again before use. Pasting is refused while the clipboard is shared in both directions. The host mouse is not moved. | The program must be `System32\consent.exe` under `S-1-5-18`. Prompts for credentials are not approved. `--hwnd` can require one exact window, and the window and its `PID` are checked again before the click. |

Previous: [Chapter 6: Deep user-mode API tracing engine](06-deep-api-tracing-engine.md) | Index: [Architecture Index](README.md) | Next: [Chapter 8: Security boundaries, automatic updates, activity records, and diagnostics](08-security-updates-and-diagnostics.md)

## Terminology notes

[^nativeaot]: Native AOT (Ahead-of-Time compilation) turns a .NET program into machine code when it is published. Neither the host nor the sandboxes need a separate .NET installation.

[^namedpipe]: A Named Pipe is a way for programs on the same Windows PC to communicate. The receiver can find out which user and which process is calling.

[^authenticode]: Authenticode is the digital signature format of Microsoft. It shows who published a program and whether the program was changed afterwards, and it can be checked offline.

[^uac]: UAC (User Account Control) is the Windows permission prompt. Windows asks the user before a program receives administrator rights.

[^winexe]: A WinExe is a Windows program that is marked as a graphical program. Windows does not open a console window when it starts.

[^rdp]: RDP (Remote Desktop Protocol) is the Microsoft protocol that carries screen images, keyboard, mouse, clipboard, and sound.

[^rail]: RAIL (Remote Applications Integrated Locally) is an extension of RDP that shows single app windows without the rest of the remote desktop.

[^hvsocket]: HvSocket (Hyper-V Socket) is a direct connection between the host and a virtual machine. It needs no network adapter or IP address.

[^vmbus]: VMBus is the internal bus of Hyper-V. It moves data between the host and virtual machines at high speed.

[^sva1]: `SVA1` is the handshake that Sandvisor performs on every HvSocket connection. Both sides use HMAC-SHA256, a verification method with a secret key, to prove that they know the same key. One message in each direction is enough. The 256-bit key is new for every start of the virtual machine and is delivered before user programs run.

[^integrity]: Windows integrity levels rank processes by trust. Normal apps have medium integrity, and administrator apps have high integrity. A process cannot change objects of a higher level.

[^localsystem]: `LocalSystem` (`NT AUTHORITY\SYSTEM`) is the built-in Windows service account with the highest rights on the local PC.

[^dpapi]: DPAPI (Data Protection API) is the encryption feature of Windows that protects keys and passwords stored on the PC. Sandvisor uses it for sandbox credentials and hibernation keys and also restricts access to the folder that holds them.

[^jobobject]: A Job Object is a Windows feature that manages a group of processes as one unit. Closing it can end a process and everything that it started.

[^ntqueryinfo]: `NtQueryInformationFile` is a low-level Windows function that returns information about an open file or pipe. For a Named Pipe, it reports the exact connection state even while unread data is waiting.

[^plan9]: Plan 9 (9P) is a file sharing protocol. Windows uses it to offer host folders to a virtual machine without opening a network port.

[^impersonation]: Impersonation lets a Windows service temporarily work with the rights of the user who called it. File access then follows the permissions of that user.

[^unc]: UNC (Universal Naming Convention) is the Windows notation for folders on another computer, for example `\\server\share`.

[^ads]: An NTFS alternate data stream is additional data attached to a file under a second name, for example `file.txt:hidden`. Most programs do not show it, so it could carry hidden content.

[^reparse]: A reparse point is a mark in the file system that redirects a path to another place. Symbolic links, directory junctions, and mount points use it.

[^session0]: Session 0 is the Windows session reserved for system services. The desktops of signed-in users are in Session 1 and higher.

[^pid]: PID (Process Identifier) is the number that Windows assigns to a running process.

[^vmrs]: A `.vmrs` file stores the memory and device state of a hibernated virtual machine, which continues from that state later.

[^uiaccess]: `UIAccess` is a special Windows right. A program that has it can operate windows with high privileges, such as UAC prompts. The token property `TokenUIAccess` turns it on (1) or off (0).

[^uipi]: UIPI (User Interface Privilege Isolation) is a Windows protection that stops programs with low privileges from operating the windows of programs with high privileges.

[^consent]: `consent.exe` is the Windows program that displays UAC prompts. A Windows service starts it under the system account.

[^uia]: UI Automation (UIA) is the accessibility interface of Microsoft. Programs can use it to read and operate the controls in a window.

[^som]: Set-of-Marks is a method that draws numbered boxes on the controls in a screenshot. An AI model can then name a control by its number.

[^sid]: SID (Security Identifier) is the unique number that Windows assigns to each user and group. `S-1-5-18` always means the system account, in every edition and language of Windows.

[^sechangenotify]: `SeChangeNotifyPrivilege` is a basic Windows privilege that lets a process pass through folders on the way to a file. Normal programs have it as well.

[^winlogon]: `Winlogon` is the secure desktop of Windows. It shows the sign-in screen and, by default, UAC prompts. Programs on the normal desktop cannot see or operate it.

[^com]: COM (Component Object Model) is the Microsoft standard through which Windows components offer functions to other programs. UI Automation is built on it.

[^credux]: `CredUX` is the part of Windows 11 that displays modern dialogs for credentials and UAC. `#32770` is the internal name of classic Windows dialogs.

[^hwnd]: HWND (Window Handle) is the number with which Windows identifies an open window.
