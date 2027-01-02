**English** | [简体中文](05-zero-trust-telemetry-and-forensics.zh-CN.md) | [Architecture Index](README.md)

# Chapter 5: Zero-trust behavior telemetry and host-side forensics

Hardware isolation keeps untrusted software away from the host, the PC that runs Sandvisor. Security analysis and software testing also need an accurate record of what a program did in the sandbox. Such a record is difficult to trust. The monitoring components run in the guest, the Windows system inside the virtual machine, and so does the untrusted program. A program that gains administrator rights in the guest or loads a kernel driver can interfere with them. It can fill the event buffers until records are lost, stop the monitoring services, or forge records. It can also try to make the host delete a temporary disk too early.

Sandvisor therefore observes a sandbox from two places. The first is inside the guest. The guest agent, a Sandvisor service that runs there, records behavior through Event Tracing for Windows (ETW)[^etw]. The records cover started programs, including those started indirectly, file and registry changes, network connections, and attempts to disturb the monitoring. The second place is the background service on the host. It treats everything that arrives from the guest as untrusted input. It compares the network records with independent sources in the host kernel and the virtual switch. If it detects tampering, it marks the sandbox and preserves the evidence. After shutdown, it examines the stopped virtual disks one after another, read-only. It reads the registry files of the guest with its own parser, which does not run in the host kernel. The results are stored in a separate SQLite database for each sandbox, which uses WAL[^sqlitewal] mode.

## 1. Recording behavior in four ETW sessions

Windows can report the activity of the system through ETW. A component that reports events is called a provider. Providers write their events into buffers in kernel memory, and each recording session has its own buffers. A monitoring program opens a session and names a callback, which is a function that Windows calls. Whenever a buffer is delivered, Windows passes its events to this function.

A single session for all events would fail under heavy load or during an attack, for four reasons. First, process starts and security events would share their buffers with file and registry events, which are far more numerous. A program that quickly reads and writes many files could fill the buffers and push out the important events. Second, command lines are most reliable when they come from the kernel. The alternative is to read them from the memory of each new process, which may already have ended by then. The kernel provider for this purpose, `SystemProcessProvider`, works only in a special type of session named `SystemLogger`. Third, an attacker who stops the only session would end all monitoring at once. Fourth, the callback must never have to wait. Memory allocation, garbage collection (GC)[^gc], and locks between threads can delay it, and Windows then drops events.

Sandvisor therefore uses four independent sessions. Events are divided by volume, by the type of session they need, and by their importance for security. A large number of file events can then not push out process starts or signs of tampering. The session names are partly random and differ between templates, which makes them harder to recognize. Each name begins with a neutral word in the style of Windows, such as `SysDiagTrace` or `PerfMonSess`, followed by eight random hexadecimal characters. Three of the sessions add their own ending to this name. Table 1 describes the sessions. The kernel buffers belong to Windows. The ring buffer belongs to the guest agent and holds received events until they are processed.

Table 1: The four ETW sessions in the guest

| Session | Kernel buffers | Ring buffer | Session type and thread priority | Providers | Purpose |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Critical | 1 to 4 MiB (16 to 64 buffers of 64 KiB) | 4 MiB | Real-time session, highest thread priority (`TIME_CRITICAL`) | `Kernel-Process`, `Kernel-Network`, `TCPIP` (failed binds and connections), `DNS-Client`, `Bits-Client` (background downloads), `WMI-Activity`, `Services`, `TaskScheduler`, `Shell-Core`, `AppModel-Runtime`, `Kernel-Audit-API-Calls`, `DotNETRuntime` (`ModuleLoad`) | Keeps the most important events apart from file activity. These are process starts, indirect launches, network connections, signs of tampering, and `.NET` programs loaded without a file. |
| SysProc | 0.5 to 2 MiB (8 to 32 buffers of 64 KiB) | 4 MiB | Real-time session of type `SystemLogger`, highest thread priority (`TIME_CRITICAL`) | `SystemProcessProvider` | Receives command lines from the kernel without accessing other processes. They are matched with the events of `Kernel-Process` within 2 seconds, whichever arrives first. |
| Bulk | 8 to 32 MiB (32 to 128 buffers of 256 KiB) | 16 MiB | Real-time session, thread priority above normal | `Kernel-File`, `Kernel-Registry`, PowerShell script text, and script scans of the Antimalware Scan Interface (AMSI)[^amsi]. The kernel delivers only selected event types. | Receives the large volume of file, registry, and script events. It can temporarily collect less without slowing down the more important sessions. |
| Watchdog | 64 to 128 KiB (4 to 8 buffers of 16 KiB) | 256 KiB | Real-time session, thread priority above normal | `Kernel-EventTracing` with detailed output (keywords `Session` and `Provider`) | Notices when a program stops or changes one of the four sessions, edits its access control list (ACL)[^acl], or disables a provider. The guest agent then repairs the session. |

The callbacks of all four sessions follow two rules. They do not allocate managed .NET memory, and they discard events of unrelated system processes as early as possible.

On every Windows PC, dozens of system processes constantly access files and the registry. If all these events were copied before checking which process they belong to, they would waste processor time and fill the ring buffers. The guest agent therefore keeps a table of 64 KiB that holds one bit for each Process Identifier (PID)[^pid]. The bit states whether the process is monitored. The table covers 524,288 PIDs and is small enough to stay in the fast cache of the processor. PIDs above 524,287 are rare and are kept in a separate list, which is searched only when it contains entries. The callbacks for the Bulk session and for `DotNETRuntime` check this bit first. The check takes about 15 nanoseconds, needs no lock, and does not allocate memory. Events of unrelated processes are therefore discarded before any of their content is copied.

Receiving process starts and file activity in separate sessions creates a short gap. Windows delivers the buffers of a real-time session once per second. A new child process can start, write files, and exit before the guest agent has processed its start event. Its bit would not be set yet, and its first file events would be discarded.

The callback of the Critical session closes this gap of up to 1 second. When a process start arrives, the callback immediately looks up the stated parent process and the process that requested the start. If one of them is monitored, it marks the new process as monitored too. It does the same when all programs started from the desktop of the sandbox are to be monitored. This mark is provisional. A separate thread then examines the complete process tree and removes the mark if the process does not belong to the monitored programs.

Accepted events go to this processing thread through four ring buffers, one for each session. A ring buffer is a block of memory of fixed size that is reused in a circle. Exactly one thread writes to each buffer and one thread reads from it, a design called SPSC[^spsc], so no locks are needed. The buffers lie outside the managed .NET memory and cause no garbage collection. An event in the Bulk session can be up to 64 KiB long, because it may contain script text. In the other sessions, the limit is 8 KiB.

In each round, the processing thread takes up to 256 events from every ring buffer, in the order Watchdog, Critical, SysProc, and Bulk. It normally wakes up when Windows has delivered a complete buffer. Signs of tampering and provisionally marked processes wake it immediately. Only this thread uses the data about process trees and file paths, so it never has to wait for another thread.

Under load, a process start and its command line can arrive in either order, because they come from different sessions. The guest agent therefore keeps unmatched entries of both kinds for 2 seconds in two tables of limited size. Every 2 seconds, it also asks Windows how many events and buffers were lost, and counts the events that did not fit into the ring buffers. These numbers become part of the health data of the sandbox.

Very heavy disk activity can still fill the 16 MiB ring buffer of the Bulk session. If it stays more than 85 percent full for 2 seconds, the guest agent deliberately collects less. For 10 seconds, it pauses the two most frequent event types, which are opening and reading files. Writes, renames, deletions, and all registry events continue. The agent first notes that it is making this change itself, so that the Watchdog session does not report it as tampering. If another program stops a session, changes its access rights, or disables a provider, the Watchdog session raises an urgent critical alert. After 3 seconds, the agent enables the provider again or creates a new session. Events that are already in the ring buffers are kept.

API call records have their own rule for overload. They come from the optional API tracing in [Chapter 6](06-deep-api-tracing-engine.md), which uses hooks, small pieces of code that record calls inside a program. When their queue fills or the host reads too slowly, the guest agent first leaves out records that no host rule or analysis can use. A fixed table names these calls and the conditions under which the host might still need them. An automated test compares the table with the built-in rules. It fails when a rule needs a record that the agent would leave out. A call that the table does not name is never left out deliberately. Records that are lost anyway are counted separately, so the host can tell a deliberate omission from a gap in its evidence.

## 2. Process trees, indirect launches, and attempts to disturb the monitoring

Two properties of Windows make it difficult to determine which program started which. First, Windows reuses PIDs soon after a process has ended. A monitor that relies only on the PID can therefore mix up unrelated programs. Second, installers, script programs, and malware often start other programs indirectly, so the new process does not appear as their child. They can start a thread in another process, state a false parent process, or use Windows Management Instrumentation (WMI)[^wmi]. They can also register a service, create a scheduled task, or have the Windows shell open a file.

When Sandvisor starts an app in the sandbox, the guest agent places its first process in a Job Object[^jobobject]. Windows adds direct child processes to the same Job Object and reports each start and exit. This gives the tracking a reliable starting point. Sandvisor also identifies every process by its Process Start Key[^processstartkey], a 64-bit number that is part of the ETW events. The kernel increases this number with every new process until Windows restarts. Two processes that had the same PID at different times therefore remain separate entries.

Small starter programs often start another program and exit before the start event of that program has been processed. Sandvisor therefore remembers a monitored parent process for 10 seconds after it exits, by both its PID and its Process Start Key. A parent process may also be recognized late, for example by its command line or as the cause of an indirect launch. In this case, Sandvisor goes through its children, then their children, and so on, and brings them under monitoring afterwards. It compares the Process Start Key of the parent whenever one is available, so a reused PID cannot add an unrelated process. Children that have already ended keep their recorded exit time and exit code.

On the host, the database of a persistent sandbox contains processes from many starts of Windows. When more than 16 records share a PID or a Process Start Key, the host sorts them by time. A binary search then quickly finds the parent process that is closest in time.

Some programs prepare work for the next start of the machine. A setup program may register a service that runs only after a restart, when the process that created it no longer exists. The host therefore keeps a watch list of such entries. The list comes from the recorded startup keys, services, scheduled tasks, and programs that were written to disk in the sandbox. The host sends it to the guest at the next start, so that programs launched from these entries are monitored from their first moment. Every start of Windows inside the sandbox also receives its own number, which keeps processes from different starts apart. Resuming from hibernation continues the same start and keeps the same number.

The guest agent recognizes seven kinds of indirect launches and assigns the new process to the program that caused it. Table 2 lists them.

Table 2: Indirect launches and how they are assigned

| Kind of launch | Information used | Assignment, and conditions that avoid false alarms |
| :--- | :--- | :--- |
| Remote thread | Thread start events from `Kernel-Process` | If a monitored process starts a thread in a process that is not monitored, the target process is brought under monitoring. Windows itself creates the first thread of every new process. The agent therefore ignores such threads in a direct child for 500 milliseconds after its start. |
| Forged parent process | The process that the kernel recorded as the creator, and the parent process stated in the event | If the two differ, the launch is marked as a forged parent process. The new process is assigned to its real creator. |
| WMI | `WMI-Activity` process creation events and `Kernel-Process` | The WMI event contains the PID of the program that made the request. Processes that `WmiPrvSE.exe` starts within 2 minutes are assigned to this program. |
| Windows service | Events from `Services` and changes to service entries reported by `Kernel-Registry` | The service process is assigned to the monitored program that registered or started the service. Processes that were already running when the start was requested are skipped, such as `lsass.exe` or a shared `svchost.exe`. Without a recorded request, a shared `svchost.exe` older than 5 seconds is skipped. |
| Scheduled task | Task Scheduler events (`106`, `129`, `140`), registry entries under `TaskCache\Tree`, task files in `Windows\System32\Tasks`, and `schtasks.exe` command lines | Together, the four sources show who created a task and which process it started. If an event does not name a monitored creator, the task is assigned to `schtasks.exe`, provided that this program ran within the previous 10 seconds. Tasks that belong to Windows are excluded from this rule. |
| Associated program or MSIX app | `Shell-Core` events and app starts from `AppModel-Runtime` | After a document, an archive, or an MSIX[^msix] app is opened, the agent waits up to 15 seconds for the matching process. The Windows helper processes `RuntimeBroker.exe` and `BackgroundTransferHost.exe` are included only if they belong to a monitored app or a requested launch. Components of the Windows shell are excluded. |
| Program written to disk | `Kernel-File` create and write events from monitored processes | New files with the extensions `.exe`, `.tmp`, `.msi`, `.com`, `.bat`, `.cmd`, `.ps1`, and `.scr` are added to a watch list. If one of them is started later, it is monitored even without a direct connection to the program that wrote it. |

Some malware loads a `.NET` program directly into memory through `Assembly.Load(byte[])` and writes no file to disk. To detect this, the Critical session receives event 152 (`ModuleLoad`) from the `DotNETRuntime` provider, which reports every loaded module. The PID check described above comes first. A module that was loaded from disk reports a path that contains a backslash. A module that was loaded from memory reports an empty path or only a name. The Common Language Runtime (CLR)[^clr] also creates harmless modules of this kind for code that it generates itself, and Sandvisor leaves them out. It records every other load from memory as an API event and as a signal of high severity.

`DotNETRuntime` works inside the monitored process, so an attacker can try to turn it off with environment variables. Sandvisor looks for such attempts in three places. The first is the new process itself. The guest agent reads its environment variables from the Process Environment Block (PEB)[^peb], up to 64 KiB, after confirming that the memory can be read safely. The other two are the recorded command lines and changes to the monitored registry entries. The variables are `COMPlus_ETWEnabled`, `DOTNET_EnableDiagnostics`, and `COMPlus_EnableDiagnostics`. If one of them turns the reporting off, the agent reports tampering.

The guest agent also detects attempts to find, inspect, or disable the monitoring itself:

1. The kernel provider `Kernel-Audit-API-Calls` reports when a program ends or opens another process. The agent uses it to protect all Sandvisor processes in the guest, including itself and the active VPN tunnel (`hev-socks5-tunnel`). Any attempt to end one of them with `TerminateProcess` triggers a critical alert at once. For processes and threads that are opened with `OpenProcess` or `OpenThread`, requests from system processes that are not monitored are ignored first. For all others, the requested rights decide. A critical signal follows if the program asks to end or suspend the target, access its memory, or duplicate its handles. The same applies to changes of its execution state or security settings. A handle is the reference through which a program uses an open object. A request without any of these rights cannot change the agent. It is only recorded, whether or not Windows refuses it. When the optional API hooks are active, they report the same calls, and the same rules apply. The right to duplicate handles has one exception, described below the list.
2. Queries through WMI can reveal that a PC is a virtual machine. The agent checks `WMI-Activity` for queries about temperature zones, fans, BIOS tables, and the computer model. A shared Windows process answers these queries. The event also contains the PID of the program that asked, so the agent can assign the query to the right program.
3. Some attempts are checked before the agent filters out routine system activity, because the filter would otherwise remove them. Access to the randomly named folder of the guest agent, or to the folder of the VPN tunnel, triggers a critical alert. The same applies to the pipe that tracks app windows for Remote Applications Integrated Locally (RAIL)[^rail]. It also applies to opening the service entry of the guest agent in the registry, or a key under `WMI\Autologger`. Windows stores recording sessions that begin at startup there. Programs that list services or search the registry open such keys only for reading. If the hooks show that this is the case, the access is recorded without an alert. Access to the installation folder of WinFsp[^winfsp] raises an alert of high severity. With active API hooks, a search for the random folder or DLL names of the hooks does the same. The agent also notices when a program lists all Named Pipes (`NamedPipe`). It further notices searches for drivers, pipes, and registry entries of VirtualBox, VMware, Sandboxie, or Parallels that end with the reply "name not found" (`STATUS_OBJECT_NAME_NOT_FOUND`). Direct queries of existing registry keys that reveal a sandbox count as signals of medium severity. These keys are `\Microsoft\Virtual Machine\Guest\Parameters`, `\SOFTWARE\WinFsp`, and `\SOFTWARE\WOW6432Node\WinFsp`. The path `\Enum\VMBUS` is excluded, because it is accessed very often.
4. The agent also checks command lines. A command that stops, removes, or reconfigures the guest agent, a recording session, a security log, or a Windows security component raises an urgent critical alert. The check looks at the command, the action, and the target together. It covers `logman`, `wevtutil`, `sc`, `net`, `fltmc`, and the PowerShell commands for services and ETW. An installer that stops its own service raises no alert. Commands that gather information about sessions and hardware (`qwinsta`, `query session`, and `wmic`) count as signals of medium severity.

Disk tools ask every process for the right to duplicate handles, because they need to know which program keeps a drive in use. Such a scan includes the guest agent. The same right can also lead to full control over the agent. The agent therefore reports a finding of medium severity only when everything known about the program fits a scan. Kernel events must show that it opened at least ten other processes with the same rights at that time. They must also show that Windows or the agent started it, that it started nothing itself, and that no other program opened it. The program must run as an ordinary user or administrator, and its API hooks must have been active without gaps. If any condition fails, or fails later while the program runs, the finding becomes critical. A request to read memory that belongs to such a scan is only recorded, because it cannot change the agent. Hook records can only make the finding more severe, because a program controls the hooks inside its own process.

A program that checks dozens of registry keys or pipes could cause hundreds of signals and raise the risk score too far. The agent therefore reports each type of signal only once per process. Two types need an additional comparison. The first is process hollowing, in which the code of a process is replaced. The second is a change to protected system code. For both, the agent also compares where the calling code came from and which process it targeted, so a harmless signal cannot hide a hostile one. Signals about searching and gathering information that are not critical can add at most 40 points per process and category. Critical tampering signals have no such limit and are sent to the host immediately.

An installer and malware that imitates one can take the same steps, so the host also considers who performed them. The guest inspects each program file when it starts. It sends the file hash (a fingerprint of the content) and the Authenticode[^authenticode] data to the host. The host verifies the signature, stores the result under the Process Start Key, and follows the chain of parent processes. A valid signature lowers the weight only of findings that can also have a harmless explanation. A finding that shows an attack by itself, such as code injection, counts in full for every program, because attackers also run their code inside signed programs. The lower weight no longer applies when an untrusted program started the process, or when the process loads an unsigned library that was placed beside it.

A short list of reviewed exceptions covers programs whose normal work matches a severe rule, such as Firefox preparing its own child processes. Each exception names the verified publisher, the exact behavior, and a review date. The finding stays visible with its explanation and does not affect the verdict. If the signature result has not arrived yet, the host holds the finding for up to 15 seconds and then reports it.

## 3. Checks on the host, tamper states, and the forensic hold

Records from the guest show in detail what each process does. Once untrusted code runs, however, an attacker may reach every component in the guest. The host is therefore designed for the worst case, in which an attacker controls the entire guest. A malicious program with administrator or kernel rights could end or modify the guest agent, stop the ETW sessions, or send forged data to the host. It could also send many unimportant events to push out alerts, or label its own signals as verified by the host. In the most serious case, it could falsely report that all programs have ended. The host would then delete the disk of a temporary sandbox too early.

Protection begins with the connection. The guest sends its records to the host through a Hyper-V Socket (HvSocket)[^hvsocket] on VMBus[^vmbus]. The connection stays open and does not depend on the network of the guest. Before any user code runs, the host creates a new random 256-bit key for this start of Windows. It stores the key in a part of the guest registry that exists only in memory, and the guest then accepts no other key. Every control connection that carries records begins with `SVA1`[^sva1]. In this exchange, both sides prove with HMAC-SHA256[^hmac] that they know the key. The calculation includes the direction, the number of the channel, and random numbers from both sides. An attacker can therefore neither pretend to be the other side nor reuse messages from another channel.

The guest then sends its events in a compact binary format that stores repeated text only once. Data of 256 bytes or more is compressed with `Deflate`[^deflate]. If compression makes it larger, it is sent uncompressed. A malicious guest could announce enormous lengths or send small data that expands to an enormous size, in order to use up the memory of the host. The host therefore limits each message to 8 MiB when compressed and 24 MiB when decompressed. It also limits how many strings, processes, events, signals, icons, and blocks of captured memory one batch may contain. Each memory block is at most 256 KiB in size.

The host also controls how fast the guest may send, a method called backpressure. It uses credits, which are permissions to send. A new connection has 8 credits, and each batch uses one of them. The host returns 1 credit only after it has stored the batch in SQLite. One credit is always reserved for important data. When only 1 credit is left, the guest pauses file, registry, network, and API events as well as memory blocks. Security signals, changes to the process tree, and the last records before the guest agent or Windows stops can still be sent.

A guest under the control of an attacker can stop the recording and still keep the connection open. The host therefore compares the network records of the guest with three independent sources outside the virtual machine:

1. The Windows Filtering Platform (WFP)[^wfp] in the host kernel reports each outgoing packet of the sandbox that it blocked, as a `CLASSIFY_DROP` event.
2. The Host Compute Network (HCN)[^hcn] counts how many bytes the virtual network adapter actually sent.
3. The VPN tunnel on the host records every TCP, UDP, and DNS connection that leaves through a host VPN adapter. Routine background traffic of Windows is left out. It includes DHCP[^dhcp], NTP[^ntp], the connection test of Windows (NCSI)[^ncsi], and Windows Update.

The host makes this comparison every 10 seconds. If the guest agent is not healthy and the host sees real outgoing traffic, it raises a critical tampering alert. The alert is marked as verified by the host. One of three conditions is enough to count as real traffic. The host has seen at least 3 network events, or at least 2 connections to destinations outside routine Windows traffic. The third condition is 64 KiB of outgoing data according to HCN. The rules for a healthy sandbox are stricter. The host waits until 15 seconds after startup and ignores the routine background traffic of Windows. It raises an alert when the VPN tunnel shows at least 2 connections to other destinations, but the guest reports no network activity at all. Two consecutive checks must give this result.

The host assigns one of three states to each sandbox: Healthy, Unresponsive, or Tampered. A working sandbox is Healthy. If the guest agent no longer answers and the host cannot confirm that the virtual machine is still running, the state becomes Unresponsive. The third state, Tampered, is permanent. It also starts a forensic hold. The host then keeps the disk and the records of the sandbox for examination. Each of the following four events changes the state to Tampered:

1. The guest agent does not answer 7 consecutive checks, although the Host Compute System (HCS)[^hcs] of Windows confirms that the virtual machine is still running.
2. A message on any connection between host and guest fails the `SVA1` check.
3. The guest agent restarts too often. The host normally reconnects to a restarted agent. It does not do so within 15 seconds of the previous restart, or more than 5 times within any 5 minutes.
4. The comparison on the host finds network activity that the guest did not report, or shows that the recording in the guest no longer works.

Three protections on the host preserve the evidence. First, in the Tampered state or during a forensic hold, the host no longer deletes a temporary sandbox merely because the guest reports that all programs have ended. Malware therefore cannot cause an early deletion of the disk. Second, the host marks every security signal from the guest as reported by the guest. A guest under the control of an attacker therefore cannot present its own signals as verified by the host. Third, the database keeps up to 8,000 signals reported by the guest and, separately, up to 2,000 signals verified by the host. The regular cleanup removes neither group, so a large number of guest events cannot push out the alerts of the host.

When a sandbox under forensic hold stops, the host secures the evidence automatically. Before it turns off the virtual machine, it saves the memory in an emergency `.vmrs` file. This requires a virtual machine that supports saved states and at least 1 GiB of free disk space. After the shutdown, the host closes the SQLite database and examines the disk as described in the next section. It checks the SHA-256[^sha256] hash of the guest agent, looks for files that were not reported, and examines startup entries in the registry. For a temporary sandbox, it then moves the evidence to the folder `ForensicHold`, which only administrators can open. The evidence consists of the VHDX[^vhdx] disk, the state file of the virtual machine, a copy of the database, and a text file that describes the case. The folder holds at most 5 entries and 20 GiB in total, and the oldest entries are removed first.

![Figure 1 Recording behavior, checks on the host, and offline forensics](../assets/fig5-behavior-telemetry-pipeline.svg)

Figure 1 shows the six stages, from recording in the guest to the display of the evidence:

1. Four ETW sessions with partly random names record behavior in the virtual machine. The Critical, SysProc, Bulk, and Watchdog sessions are separate, and the kernel delivers only selected event types.
2. The guest agent uses the 64 KiB table of monitored PIDs to discard unrelated events and passes the others through four ring buffers. One thread then connects processes through their 64-bit Process Start Keys, Job Objects, and the rules for indirect launches. The results go to the host in compressed batches over the authenticated `SVA1` connection. One credit is reserved for important data, and the last records before a shutdown are sent immediately.
3. The host compares the network records with blocked packets from WFP, byte counts from HCN, and the records of the VPN tunnel. From the result, it sets the state to Healthy, Unresponsive, or Tampered and starts a forensic hold when needed.
4. Each sandbox has its own SQLite database in WAL mode. One connection writes with a 16 MiB cache, and another reads with an 8 MiB cache. Memory-mapped files are turned off (`mmap_size = 0`), and an unused database closes after 90 seconds. Security signals have fixed limits, the `IHDR`[^ihdr] header of PNG icons is checked, and queries can use only permitted columns.
5. After shutdown, the host compares the VHDX disks one after another, read-only. It verifies files by SHA-256 and handles reparse points and sparse files safely. It also compares the registry files with its own parser outside the kernel, and it applies pending changes from the registry logs after checking them with Marvin32.
6. The Behavior Inspector presents the evidence in ten tabs. The first five show conclusions: Detections, Live Analysis, Report, Graph, and Artifacts. The other five show the recorded events: Process Tree, Files, Registry, Network, and API. It also offers MITRE ATT&CK[^mitreattack] labels, tamper badges, filters with several conditions, and exports with a size limit.

## 4. Offline examination: comparing disks and the registry

Recording inside the running guest can miss some changes. A program may write files after the recording has stopped, a malicious kernel driver may hide them, or a forced shutdown may interrupt the recording. After shutdown, the host therefore examines the stopped virtual disk itself. This examination does not depend on the Windows system in the guest. A temporary sandbox is ended without a normal shutdown, so the host first gives the guest up to two seconds to write its pending data to the disk.

Comparing the disks requires a precaution. The disk of a sandbox is a differencing VHDX. It uses Copy-on-Write[^cow] and stores only what differs from the read-only disk of its software template. Both disks therefore carry the same identifiers in their GUID Partition Table (GPT)[^gpt]. Such an identifier is a Globally Unique Identifier (GUID)[^guid]. If both disks are connected at the same time, Windows detects a conflict. It then takes one disk offline or changes its identifier.

Sandvisor avoids the conflict by connecting the disks one after the other. All virtual disks that are examined on the host use one shared lock, called the mount lock, so only one of them is open at a time. Each disk is opened read-only and without a drive letter, and Sandvisor reaches it through its volume GUID path. Windows writes nothing to the disk. A persistent sandbox that was hibernated can therefore still continue from its `.vmrs` file.

The examination has two steps. In the first, the host opens the template disk and records its file information and, if needed, a snapshot of its registry. This step may take up to 20 seconds. The host then disconnects the template disk completely. If the scan reaches a limit or runs out of time, the host discards the incomplete result. It then compares the files with the creation time of the sandbox instead. Template files that were not reached are therefore not reported as new. In the second step, the host opens the sandbox disk for up to 30 seconds and searches eight folders where new programs and startup entries usually appear. They are `Users`, `ProgramData`, `Program Files`, `Program Files (x86)`, `Windows\Temp`, `Windows\Tasks`, `Windows\System32\Tasks`, and `Windows\System32\drivers`. The scan leaves out the folders of Sandvisor itself, so that its own files are not reported as Artifacts. These are the randomly named folder for the API hooks, its older version `SysCacheHook`, and the folders of the guest agent, the VPN tunnel, and WinFsp.

An untrusted guest can prepare its disk so that the scan itself harms the host. Such an attack is called Denial-of-Service (DoS)[^dos]. The guest could create millions of folders or huge sparse files, which claim several terabytes but contain almost no data. It could also create NTFS reparse points[^reparsepoint] that lead to folders of the host. Four rules prevent this:

1. The scan uses breadth-first search (BFS)[^bfs] and takes one folder from each of the eight starting folders in turn. A huge folder tree in `Windows\Temp` can therefore not prevent the scan of `Users` or `Windows\System32\Tasks`.
2. The scan has fixed limits. It covers at most 25,000 folders and 32 levels. For each starting folder, at most 8,192 folders can wait in the queue, and at most 2,048 subfolders of a single folder are read. It reports at most 5,000 file events.
3. Every part of a path is checked for reparse points, beginning at the root of the disk. Symbolic links, directory junctions, and mount points are always rejected.
4. Sparse files are skipped when the hashes of normal Artifacts are calculated. The host calculates SHA-256 only for files up to 64 MiB, and for at most 512 MiB per scan.

Antivirus software on the host creates another difficulty. It checks a file when a program opens it, and it may then block, delete, or quarantine the file. The sandbox disk can contain real malware. Opening its files one by one would raise alerts on the host, and some evidence could then no longer be read. The host therefore opens the volume as a whole and does not open the individual files. It asks Windows where the content of a file is stored on the volume, and it reads these places directly. NTFS[^ntfs] keeps the content of very small files in its own file table, and the host reads it from there. The information about these places comes from an untrusted disk, so the host checks every position and length before it uses them.

Some files are still opened in the normal way. They are compressed, sparse, or encrypted files, because only Windows can assemble their content, and the registry files. If the content of a file cannot be read, the file stays in the results without a hash. The user then sees the number of these files and a note that security software may have blocked them.

While the sandbox disk is open, the host makes two further checks. The first concerns files that the user copied into the sandbox. When a file is copied, the host stores its size, time, and SHA-256 hash in SQLite, and unchanged files are later not reported as Artifacts. A program could change such a file and restore its size and time. The host therefore calculates the hash again, for files up to 512 MiB and at most 1 GiB in total. If the file was turned into a sparse file, or the limit is exceeded, the host treats it as changed. The second check concerns the program file of the guest agent. After checking every part of its path for reparse points, the host compares the file with the expected SHA-256 hash. The expected hash belongs to the host copy of the guest agent without its digital signature, because the signature is removed before installation. If the file is missing, unreadable, or changed, the host raises a critical alert that is marked as verified by the host.

A comparison of files alone does not show which startup entries or services were changed in the registry while the recording was not working. For this, the host must read the registry files of the guest, which are called hives and use the `regf`[^regf] format. Windows tools normally load such files with `RegLoadKeyW` or `RegLoadAppKeyW`. Both functions pass the untrusted file to the kernel of the host. A manipulated file could crash the host or give an attacker higher rights. A second difficulty appears after a sudden shutdown or a forensic hold. The latest changes may exist only in the transaction logs `.LOG1` and `.LOG2`, because Windows has not yet written them to the main file.

Sandvisor solves both problems with its own parser, which runs outside the kernel and never calls the functions that load registry files. The parser reads a hive of up to 256 MiB into memory and checks its `regf` signature. It then compares two sequence numbers in the file. If they differ, some changes are still missing from the main file. In this case, the parser also reads `.LOG1` and `.LOG2` from the same folder. Each may be up to 32 MiB in size and is checked for reparse points. The logs consist of `HvLE`[^hvle] entries, which contain the changed parts of the hive, called pages. The parser reads up to 4,096 entries per log and up to 16,384 changed pages per entry. It checks the header and the content of each entry with the Windows checksum Marvin32[^marvin32].

Windows alternates between `.LOG1` and `.LOG2`, so that one complete log remains if the PC loses power while writing. When both logs contain valid entries, the parser compares their sequence numbers. If one log begins directly after the end of the other, it applies both in this order. Otherwise, it uses the log that begins at the secondary sequence number of the hive or at the next number. If this is true of both logs or of neither, it uses the log with the higher final number. Before it changes anything in memory, it checks the position and length of every page and the resulting size of the hive. It then applies the changes only to the copy in memory and writes nothing to the disk.

The parser then goes through the completed copy in memory. It reads keys, values, large values, and lists of subkeys, and it detects lists that refer back to themselves. It visits at most 20,000 keys per hive and 32 levels. It reads at most 16,384 entries per list of subkeys and 4,096 values per key, and it reports at most 2,000 differences. Table 3 shows the main registry areas that are compared after shutdown. The host also checks whether the service entry of the guest agent was deleted, disabled (`Start = 4`), or changed in its startup values. In that case, it raises a critical alert that is marked as verified by the host.

Table 3: Registry files and areas examined after shutdown

| Registry file | Scope | Areas examined |
| :--- | :--- | :--- |
| `SOFTWARE` | Settings for the whole system | The startup entries `Run`, `RunOnce`, and `Policies\Explorer\Run`, the Image File Execution Options (`Debugger`, `GlobalFlag`, `MonitorProcess`, `VerifierDlls`), which can make Windows run other code when a program starts or ends, and scheduled tasks under `Schedule\TaskCache\Tree` |
| `SYSTEM` | `ControlSet001` and `Select\Current` | Windows services, recording sessions under the WMI key `Autologger`, and the service entry of the guest agent (deleted, `Start = 4`, or changed startup values) |
| `NTUSER.DAT` | Up to 32 user profiles in the guest | The startup entries `Run`, `RunOnce`, and `Policies\Explorer\Run` of each user |

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    A["1. Open the template disk read-only and record files and registry"] --> B["2. Disconnect the template disk to avoid an identifier conflict"]
    B --> C["3. Open the sandbox disk read-only and scan without following links"]
    C --> D["4. Read the registry files outside the kernel and apply pending changes"]
    D --> E["5. Compare files, startup entries, and the guest agent, then store the results"]
```

Figure 2 shows the five steps that the host performs after shutdown:

1. The host takes the mount lock and opens the template disk read-only and without a drive letter. It records file information and a snapshot of the relevant registry areas within 20 seconds and writes nothing to the disk.
2. The host disconnects the template disk completely before it opens the sandbox disk. This avoids a conflict between the identical identifiers of the two disks and their partitions.
3. The host opens the sandbox disk read-only for up to 30 seconds and searches the eight folders in turn. It rejects reparse points, skips sparse files among the normal Artifacts, and observes the limits for folders, depth, and hashes.
4. The parser reads `SOFTWARE`, `SYSTEM`, and up to 32 `NTUSER.DAT` files. It checks the sequence numbers, the Marvin32 checksums of the `HvLE` entries, and the limits of all changed pages. It then applies the changes in memory without calling the registry functions of the kernel.
5. The host compares the Artifacts, the copied files, the hash of the guest agent, and the startup entries in the registry with the recorded values. It stores confirmed Artifacts and critical alerts in the SQLite database of the sandbox and marks the alerts as verified by the host.

## 5. Storing, querying, and classifying the evidence

Recorded evidence is useful only if it survives, remains readable, and stays private. An active sandbox can produce thousands of events per second while a user filters the same data in the Behavior Inspector. A hostile program may also try to bury an alert under millions of meaningless events. The storage design answers these pressures.

Each sandbox has its own SQLite database. Separate files keep the histories of different sandboxes and users apart, and removing one sandbox never touches the records of another. A database holds several kinds of information. The first is the raw record of processes, files, registry changes, network connections, and API calls. The second consists of running counts and summaries, which allow the interface to show totals without reading every row. The third holds the results that [Chapter 9](09-behavior-detection-and-safety-score.md) describes, including findings, score history, and reports. A merged index places events from all sources on one timeline.

Before storing an icon that the guest extracted from a program, the host checks its PNG signature, its size, and the dimensions declared in its `IHDR` header. The check blocks small files that would expand into enormous images.

SQLite runs in WAL mode, in which new data goes to a separate log before it is merged into the main file. Sandvisor opens one connection for writing and another for reading. The service can therefore store incoming events while the user pages through older ones, and neither waits for the other. Both connections avoid memory-mapped files, because Windows refuses to delete or move a file that is still mapped into memory. When a sandbox stops, the host marks the remaining processes as exited, merges the log, and closes the database. A database that is opened later for review closes again after 90 seconds without use.

The database format changes as Sandvisor evolves. Each file records the version of its format. Before converting an older file, the service saves a backup copy that carries the old version number, provided that the disk has enough room for it. If the user returns to an earlier Sandvisor release, that release recognizes a newer format and leaves the file untouched. A damaged database is moved aside under a new name, and recording continues in a fresh one.

Storage is limited. An administrator sets one quota for the whole PC, between 64 MiB and 16 GiB, with 1 GiB as the default. It applies to each sandbox separately. The service also stops writing when the host disk itself runs low. Cleanup begins when a database reaches 90 percent of its quota. The oldest file, registry, network, and API records are removed first, in small portions near the threshold and in larger ones as the limit approaches. Supporting records, such as old process entries, follow only if this is not enough. Security signals, findings, score history, reports, and health statistics are exempt and have their own fixed limits. Even a large number of ordinary events therefore cannot push an alert out of the database.

Temporary sandboxes leave their behavior record behind after they close, so that the user can still examine it. By default the service keeps the 50 most recent records. An administrator can choose another number, keep none, or remove the limit. Records of sandboxes under forensic hold are not removed automatically.

Every read passes through two safeguards. The first concerns the query itself. A filter may name only the columns on a fixed list. Values typed by the user are passed separately from the query text, so a filter cannot change the meaning of a query. The second concerns ownership. Each database stores the Windows Security Identifier (SID)[^sid] of the user who created the sandbox. A standard user can open only databases that carry the same SID. An export of Artifacts or of a memory dump runs with the permissions of the requesting user and has fixed limits. They are 512 MiB for one Artifact, 2 GiB for one archive, and 8 GiB or 10 minutes for one memory dump.

The collectors described in this chapter and the API tracing of [Chapter 6](06-deep-api-tracing-engine.md) also raise security signals directly. A signal is a notable observation, such as an attempt to stop a recording session. To make signals easier to compare with published research, the Inspector labels many of them with a technique from MITRE ATT&CK, as Table 4 shows. The detection rules in [Chapter 9](09-behavior-detection-and-safety-score.md) build on the same records and refer to a wider set of techniques.

Table 4: Security signals and their MITRE ATT&CK techniques

| ATT&CK ID | Signal group | Observations from ETW, the checks on the host, and the API hooks (Chapter 6) |
| :--- | :--- | :--- |
| `T1106` | Direct Syscall | Calls that reach the Windows kernel without the usual system library, directly or through borrowed code (a trampoline). Also forged call stacks, and switches from 32-bit to 64-bit code in WoW64[^wow64], known as Heaven's Gate (Chapter 6) |
| `T1055` | Process Injection | Methods that run code inside another process. They are process hollowing, PoolParty (misuse of thread pools), Early Cascade, takeover of waiting threads, and writing a Portable Executable (PE)[^pe] into the process (Chapter 6) |
| `T1055.013` | Process Tampering | Process Ghosting and Process Herpaderping, which delete or change the program file so that security software cannot examine what really runs (Chapter 6) |
| `T1562.001` | Defense Evasion and Tampering | Changes to the ETW function `EtwEventWrite`, to AMSI, or to the API hooks, and a second copy of `ntdll.dll`[^ntdll] loaded to avoid the hooks. Interference with the ETW reporting of `.NET` or with the callback for system calls. Network or disk activity that the guest did not report, and other alerts marked as tampering |
| `T1555` | Credential Access | Extraction of keys that Chromium browsers protect with App-Bound Encryption, and API calls typical of the theft of stored sign-in data (Chapter 6) |
| `T1489` | Service Stop and Ransomware | Deletion of Windows shadow copies, which are used to restore files, and misuse of Restart Manager to close programs that hold files open (Chapter 6) |
| `T1027` | Unpacking and Obfuscation | Memory that is first written and then made executable (`RW` to `RX`), which is typical of programs that unpack hidden code and prepare it to run (Chapter 6) |
| `T1620` | Reflective Code Loading | `.NET` programs loaded from memory without a file, detected through the ETW event `ModuleLoad` of `DotNETRuntime` and through hooks in the CLR |
| `T1497` | Anti-Analysis and Virtualization Evasion | Checks for a debugger, and long waits that delay suspicious behavior. Searches for signs of a virtual machine in firmware tables, devices, MAC addresses, and RDP (Chapter 6) |
| `T1056` | Input and Screen Collection | Recording of keyboard input and API calls that capture the screen (Chapter 6) |
| `T1053` | Scheduled Task and Execution Persistence | Scheduled tasks created through the Component Object Model (COM)[^com] and programs started through WMI (Chapter 6) |
| `T1553.004` | Untrusted Root Certificate | Installation of an untrusted root certificate in a Windows certificate store (Chapter 6) |

Some signals have no matching technique, for example an attempt to stop a recording session from outside or a startup entry found only on the stopped disk. They appear with the same prominence. Selecting a signal in the Behavior Inspector opens its details. From there, the user can go to the process that caused it and to the API calls of that process.

Previous: [Chapter 4: Network isolation, VPN tunneling, and file exchange](04-networking-vpn-and-file-exchange.md) | Index: [Architecture Index](README.md) | Next: [Chapter 6: Deep user-mode API tracing engine](06-deep-api-tracing-engine.md)

## Terminology notes

[^etw]: ETW (Event Tracing for Windows) is the recording feature of Windows for process, file, registry, and network activity.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a mode of the SQLite database in which records can be written and queried at the same time.

[^gc]: GC (Garbage Collection) is the automatic release of memory in .NET programs. It can pause a program briefly, so the ETW callbacks avoid the kind of memory that needs it.

[^acl]: An ACL (Access Control List) is a set of rules that states who may access a file, an ETW session, or another resource.

[^pid]: PID (Process Identifier) is the number that Windows assigns to a running process. It is used again soon after the process has ended.

[^spsc]: SPSC (Single-Producer Single-Consumer) is a design for a ring buffer with exactly one writing and one reading thread. The two do not need a lock.

[^wmi]: WMI (Windows Management Instrumentation) is a management interface of Windows. Programs use it to query hardware and system information and can also start other programs through it.

[^jobobject]: A Job Object is a Windows feature that manages a group of processes as one unit. It can limit their resources or end them together.

[^processstartkey]: The Process Start Key is a 64-bit number that the Windows kernel assigns to every new process. Unlike the PID, it is not used again until Windows restarts.

[^msix]: MSIX is the app package format of Microsoft. Windows itself starts apps that are installed this way, so they do not appear as children of the program that opened them.

[^clr]: CLR (Common Language Runtime) is the part of .NET that runs .NET programs. It reports loaded modules through the ETW provider `DotNETRuntime`.

[^peb]: PEB (Process Environment Block) is a memory area in every Windows process. It contains the startup parameters, the list of loaded modules, and the environment variables.

[^rail]: RAIL (Remote Applications Integrated Locally) is an extension of RDP that shows single app windows without the rest of the remote desktop.

[^winfsp]: WinFsp is a signed open source component that lets a normal program provide a folder or drive to Windows. Sandboxes use it to show shared folders.

[^hvsocket]: HvSocket (Hyper-V Socket) is a direct connection between the host and a virtual machine. It needs no network adapter or IP address.

[^vmbus]: VMBus is the internal bus of Hyper-V. It moves data between the host and virtual machines at high speed.

[^sva1]: `SVA1` is the name of the method by which the host and the guest of Sandvisor verify each other. It protects all four HvSocket channels, which carry control messages and records, VPN traffic, app windows (RDP and RAIL), and shared folders (Plan 9).

[^hmac]: HMAC-SHA256 is a verification method that uses a secret key. Host and guest use it to verify each other with the key created for each start.

[^deflate]: Deflate is a widely used compression method that loses no data. ZIP files use it too.

[^wfp]: WFP (Windows Filtering Platform) is the network filter built into the Windows kernel. It allows or blocks packets and reports blocked ones as `CLASSIFY_DROP` events.

[^hcn]: HCN (Host Compute Network) is the Windows interface that manages virtual switches, virtual network adapters, and network rules. It also counts the bytes that each virtual network adapter transfers.

[^dhcp]: DHCP (Dynamic Host Configuration Protocol) is the protocol by which a device automatically receives its IP address.

[^ntp]: NTP (Network Time Protocol) is the protocol by which Windows sets its clock over the network.

[^ncsi]: NCSI (Network Connectivity Status Indicator) is the Windows feature that regularly tests whether the PC is connected to the internet.

[^hcs]: HCS (Host Compute System) is the Windows interface for creating and managing virtual machines and containers.

[^sha256]: SHA-256 is a method that calculates a short fingerprint, called a hash, from a file. If the file changes, its hash changes as well.

[^authenticode]: Authenticode is the digital signature format of Microsoft. It shows who published a program and whether the program was changed afterwards.

[^vhdx]: VHDX is the virtual disk file format of Windows. It supports differencing disks, which store only what differs from a parent disk.

[^ihdr]: IHDR is the first block of every PNG file. It is 13 bytes long and states the width, height, and color format of the image.

[^mitreattack]: MITRE ATT&CK is a public knowledge base of attacker goals and methods. Security products use its identifiers so that their findings can be compared and looked up.

[^cow]: Copy-on-Write is a storage method that saves space. Virtual machines read the same data, and only changed parts are written to their own disks.

[^guid]: GUID (Globally Unique Identifier) is a 128-bit number that is practically never assigned twice.

[^gpt]: GPT (GUID Partition Table) is the usual format in which a disk stores the list of its partitions. The disk and every partition have a GUID.

[^dos]: DoS (Denial of Service) is an attack that makes a system unusable by using up its processor time, memory, or disk space.

[^reparsepoint]: An NTFS reparse point is a special entry in the file system that redirects a path to another location. Symbolic links, directory junctions, and mount points use it.

[^ntfs]: NTFS (New Technology File System) is the standard file system of Windows. Its file table contains one or more records for every file.

[^bfs]: BFS (Breadth-First Search) is a method of searching a folder tree level by level instead of following one branch to its end.

[^regf]: `regf` is the file format in which Windows stores the registry, for example in the files `SOFTWARE`, `SYSTEM`, and `NTUSER.DAT`.

[^hvle]: `HvLE` (Hive Log Entry) is an entry in the transaction logs of the registry. It contains changed 4 KiB pages that have not yet been written to the main file.

[^marvin32]: Marvin32 is a checksum method of Microsoft with a 64-bit result. Windows uses it to detect damaged entries in the registry logs. It does not protect against deliberate forgery.

[^sid]: SID (Security Identifier) is the unique number that Windows assigns to each user and group.

[^wow64]: WoW64 is the part of 64-bit Windows that runs 32-bit programs.

[^pe]: PE (Portable Executable) is the file format of Windows programs and DLLs.

[^amsi]: AMSI (Antimalware Scan Interface) is a Windows interface through which PowerShell, other script programs, and .NET submit code to security software before it runs.

[^ntdll]: `ntdll.dll` is the Windows library through which programs normally call the kernel. Its functions begin with `Nt` or `Zw`.

[^com]: COM (Component Object Model) is the Microsoft standard that lets programs use components written by others. Task Scheduler and WMI are based on it.
