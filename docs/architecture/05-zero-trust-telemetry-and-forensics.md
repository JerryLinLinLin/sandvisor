**English** | [简体中文](05-zero-trust-telemetry-and-forensics.zh-CN.md) | [Architecture Index](README.md)

# Chapter 5: Zero-trust behavior telemetry and host-side forensics

Hardware isolation keeps untrusted software from damaging the host workstation. Security investigation and software testing still require an accurate record of what ran inside the sandbox. Capturing that record under adversarial conditions creates a trust problem. Every monitoring component inside a virtual machine shares the guest operating system with the untrusted workload. Once an executable gains guest administrator rights or loads a kernel driver, it can disrupt monitoring. It can flood event buffers, stop monitoring services, forge telemetry records, or trigger early disk cleanup.

Sandvisor addresses this trust boundary with a two-tier observability architecture. Inside the guest, a four-session kernel Event Tracing for Windows (ETW)[^etw] engine feeds lock-free unmanaged ring buffers. It captures process lineage, cross-process breakaways, file and registry activity, network connections, and tampering attempts. Outside the virtualization boundary, the host background service treats every incoming guest frame as untrusted input. It audits network behavior against independent host kernel and virtual switch truth sources. It also runs a tamper state machine with automatic forensic preservation. After shutdown, the host inspects stopped virtual disks sequentially in read-only mode and parses guest registry hives in host user space. Indexed evidence is stored in per-sandbox SQLite WAL[^sqlitewal] databases.

## 1. Four-session kernel ETW engine and zero-GC ingestion

Windows records low-level operating system activity through Event Tracing for Windows, a kernel-managed tracing framework. Event providers emit structured binary records into per-session kernel memory buffers. A user-mode consumer opens a real-time trace session and registers a native callback. As kernel buffers flush, the Windows `ProcessTrace` loop invokes that callback to deliver events.

Running all security monitoring in one ETW session fails under bursty or hostile workloads for four structural reasons. First, high-volume file and registry operations share one kernel buffer pool with process creation and audit events. A rapid filesystem loop can overflow that pool and drop lineage or tamper records. Second, kernel-level command-line capture without race-prone cross-process reads requires the classic `SystemProcessProvider`. That provider mandates Windows `SystemLogger` session mode. Third, an adversary who stops or modifies a single session blinds the entire monitor in one call. Fourth, managed heap allocations, garbage collection (GC)[^gc], or mutex locks inside native `ProcessTrace` callbacks stall the consumer thread. Those stalls trigger cascading kernel buffer drops.

Sandvisor splits guest monitoring into four independent real-time ETW sessions under a randomized per-template prefix. Each template combines a neutral Windows-style base name (such as `SysDiagTrace` or `PerfMonSess`) with eight random hexadecimal characters. Secondary sessions append distinct suffixes to that base prefix. Splitting providers by volume, privilege mode, and security priority isolates routine I/O bursts from lineage and tamper events. Table 1 lists the kernel buffers, unmanaged ring capacity, execution mode, providers, and isolation role of each session.

Table 1: Four-session guest ETW engine layout and resource isolation

| Session | Kernel buffers | Unmanaged ring | Mode and consumer priority | Subscribed providers | Isolation role |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Critical | 1 to 4 MiB (16 to 64 buffers of 64 KiB) | 4 MiB | Real-time independent, `TIME_CRITICAL` thread | `Kernel-Process`, `Kernel-Network`, `DNS-Client`, `WMI-Activity`, `Services`, `TaskScheduler`, `Shell-Core`, `AppModel-Runtime`, `Kernel-Audit-API-Calls`, `DotNETRuntime` (`ModuleLoad`) | Protects process starts, breakaway attribution, network flows, tamper audits, and fileless `.NET` loads from I/O floods |
| SysProc | 0.5 to 2 MiB (8 to 32 buffers of 64 KiB) | 4 MiB | Real-time independent `SystemLogger`, `TIME_CRITICAL` thread | Classic `SystemProcessProvider` | Delivers kernel-captured command lines with zero cross-process system calls and joins bidirectionally with `Kernel-Process` within 2 seconds |
| Bulk | 8 to 32 MiB (32 to 128 buffers of 256 KiB) | 16 MiB | Real-time independent, above-normal thread | `Kernel-File`, `Kernel-Registry` with kernel-side event-ID allowlists | Absorbs heavy filesystem and registry bursts and supports temporary adaptive shedding without stalling higher-priority sessions |
| Watchdog | 64 to 128 KiB (4 to 8 buffers of 16 KiB) | 256 KiB | Real-time independent, above-normal thread | `Kernel-EventTracing` at verbose level (`Session` and `Provider` keywords) | Detects external attempts to stop, modify, alter access control lists (ACLs)[^acl], or disable providers on any of the four sessions and triggers self-recovery |

Two rules govern the native consumer path across all four sessions: zero managed heap allocations inside callbacks and early discard of unrelated system noise.

Every Windows machine runs dozens of background system processes that generate constant file and registry activity. Copying every Bulk event into user space before checking process ownership wastes CPU cycles and fills ring buffers. Sandvisor places a 64 KiB atomic Process Identifier (PID)[^pid] membership bitmap inside the native callback path. The bitmap holds 524,288 bits across 16,384 32-bit words and fits inside L1 and L2 processor cache. An atomic-counter-gated concurrent overflow map handles rare PIDs above 524,287 without slowing the fast path. Inside the Bulk and `DotNETRuntime` callbacks, a PID check takes about 15 nanoseconds with zero locks and zero allocations. Unrelated system chatter drops before a single payload byte is copied.

Splitting process starts and file activity into separate ETW sessions introduces a short timing gap. Real-time ETW flushes kernel buffers on a 1-second timer. A new child process can run, write files, and exit before the correlator consumes its `Kernel-Process` start event from Critical. Without coordination, the Bulk callback would see an unset PID bit and drop the child's earliest writes.

Sandvisor closes this 1-second child-blindness window inside the native Critical callback. When `Kernel-Process` delivers a start record, the callback reads raw payload byte offsets with zero locks and zero allocations. It checks whether the declared parent PID or header creator PID is already marked in the bitmap. If either bit is set, or if interactive shell child tracking is active, it speculatively sets the child PID bit and wakes the correlator. Once the correlator evaluates full lineage rules, it clears that speculative bit if the child falls outside sandbox scope.

Accepted events move from native callbacks to a dedicated correlator thread through four unmanaged Single-Producer Single-Consumer (SPSC)[^spsc] ring buffers. Each ring is allocated in native memory on 64-byte boundaries. Producer cursors (write offset and drop count) and the consumer read offset occupy separate 64-byte cache lines to prevent false sharing. Callbacks write a 48-byte fixed header plus up to 8 KiB of raw event bytes using release-acquire memory ordering. This path creates zero managed GC pressure.

The correlator thread drains up to 256 records per ring per cycle in priority order: Watchdog, Critical, SysProc, and Bulk. Buffer-completion edge notifications wake the correlator once per flushed ETW buffer. Watchdog alerts and speculative child starts wake it right away. Keeping all lineage dictionaries and path caches on this single thread removes lock contention during high-frequency parsing.

Under load, `Kernel-Process` starts and `SystemProcessProvider` records arrive from their separate sessions in variable order. Two bounded 2-second join tables correlate command lines regardless of which session delivers its event first. Every 2 seconds, the correlator queries Windows trace statistics for kernel `EventsLost`, `RealTimeBuffersLost`, and ring drop counts. It records those counters into the sandbox health metrics stream.

Sustained disk storms can still saturate the 16 MiB Bulk ring despite kernel allowlists and the 15-nanosecond filter. If Bulk occupancy stays above 85 percent for 2 continuous seconds, the correlator activates adaptive bulk shedding. It disables the high-volume `Kernel-File` file-create keyword for 10 seconds while keeping writes, renames, deletes, and all registry events active. Before modifying Bulk, the correlator sets an internal self-shedding flag so Watchdog does not raise a false tamper alert. When external code stops a session, alters its security descriptor, or disables a provider without that flag, Watchdog fires an urgent critical alert. After a 3-second cooldown, the engine re-enables the provider or recreates the session without resetting active ring buffers.

API call records from the optional hooks have their own overload rule. When their queue fills or the host reads too slowly, the guest first declines records that no host rule or correlation can use. A fixed table names these calls and the conditions under which the host might still need them. The test suite compares that table with the built-in rules and fails when a rule needs a record that the guest would decline. A call that the table does not name is never declined. Records that are lost anyway are counted separately, so the host can tell a deliberate omission from a gap in its evidence.

## 2. Process lineage, cross-process attribution, and reverse-monitoring detection

Tracking software lineage on Windows faces two persistent complications. First, Windows recycles numeric PIDs rapidly after short-lived utilities exit. Monitors indexed only by PID merge unrelated executables into corrupted process trees. Second, installers, scripting engines, and malware often break direct parent-child chains. They inject threads, spoof parent PIDs, invoke Windows Management Instrumentation (WMI)[^wmi], register services, create scheduled tasks, or launch shell handlers.

When Sandvisor launches an application inside the sandbox, the guest launcher assigns its root process to a Windows Job Object[^jobobject]. Windows propagates job membership to direct descendants and posts entry and exit events over an I/O completion port to anchor initial tracking. Alongside Job Objects, Sandvisor keys every process instance on its 64-bit monotonic Process Start Key[^processstartkey] from ETW extended headers and `Kernel-Process` payloads. Because the kernel increments start keys monotonically across the boot, two lifetimes sharing a recycled PID remain distinct records.

Short-lived bootstrappers often spawn a child and exit before the child's start event finishes correlation. Sandvisor retains exited tracked parents in a 10-second grace window indexed by both PID and Process Start Key. When a parent enters scope late through command-line matching or delayed breakaway attribution, the correlator runs retroactive breadth-first adoption. Adoption verifies parent start keys whenever present so recycled PIDs cannot enter the tree erroneously. Fast-exiting children keep their recorded exit timestamps and exit codes. On the host query side, persistent sandboxes accumulate process histories across multiple boots. When more than 16 SQLite rows share a PID or start key, the query engine builds a sorted timeline index. That index resolves the nearest matching parent incarnation in `O(log N)` binary-search time.

To keep indirect launches attached to the monitored process tree, the correlator applies seven cross-process attribution rules summarized in Table 2.

Table 2: Cross-process breakaway attribution and scope expansion rules

| Attribution class | Operating system signal sources | Correlation behavior and noise guards |
| :--- | :--- | :--- |
| Remote Thread | `Kernel-Process` thread-start events | Pulls an untracked target process into scope when a tracked process starts a thread inside it; a 500-millisecond child-startup suppression window ignores the initial thread that Windows `CreateProcess` creates in a direct child |
| Parent Process Spoofing | ETW event header creator PID vs payload parent PID | Compares the true kernel creating process against the caller-supplied parent attribute and flags mismatches while adopting the spawned process under the true creator |
| WMI | `WMI-Activity` process-creation events and `Kernel-Process` | Reads the calling client PID from WMI telemetry to attribute processes launched beneath `WmiPrvSE.exe` back to the monitored caller within a 2-minute window |
| Windows Services | `Services` ETW control events and `Kernel-Registry` service writes | Links started service processes back to the monitored registering or starting client while skipping any host process that was already running when the start was requested, such as `lsass.exe` or a shared `svchost.exe`; without a recorded request, a shared `svchost.exe` older than 5 seconds is skipped |
| Scheduled Tasks | Task Scheduler ETW (`106`, `129`, `140`), `TaskCache\Tree` registry writes, `Windows\System32\Tasks` XML writes, and `schtasks.exe` command lines | Correlates task execution across four independent sources and includes a 10-second `schtasks.exe` creator fallback for non-Windows system tasks |
| Shell Open and MSIX Packaged App | `Shell-Core` verb events and `AppModel-Runtime` package starts | Tracks documents, archives, and MSIX[^msix] apps across a 15-second pending activation window, admitting out-of-process brokers (`RuntimeBroker.exe`, `BackgroundTransferHost.exe`) only when tied to a tracked package or explicit activation while excluding built-in OS shell packages |
| Dropped executable auto-watch | `Kernel-File` create and write events from tracked processes | Automatically adds newly written files with executable or script extensions (`.exe`, `.tmp`, `.msi`, `.com`, `.bat`, `.cmd`, `.ps1`, `.scr`) to the watched-target set so detached later launches still enter scope |

Modern Windows malware often loads `.NET` payloads in memory through `Assembly.Load(byte[])` and writes no binary to disk. Sandvisor subscribes the Critical session to the user-mode `DotNETRuntime` provider using only the loader keyword and event ID 152 (`ModuleLoad`). Events pass through the 15-nanosecond PID bitmap before copying. Disk-backed assemblies report a path containing a backslash separator. In-memory byte-array loads report an empty path or a bare module name with no backslash. After excluding benign Common Language Runtime (CLR)[^clr] dynamic-method placeholders, Sandvisor records each fileless load as an API event and high-severity signal.

Because `DotNETRuntime` runs in user space inside the target process, an adversary can try to suppress it with diagnostic environment variables. Sandvisor monitors three independent surfaces for CLR ETW tampering. At process startup, the collector verifies memory protections against guard or no-access pages. It then reads the process's environment variables through its Process Environment Block (PEB)[^peb] (capped at 64 KiB). The collector also scans captured command lines and monitored registry writes for `COMPlus_ETWEnabled`, `DOTNET_EnableDiagnostics`, and `COMPlus_EnableDiagnostics`. If any channel disables diagnostics, the collector raises a tampering signal.

Beyond monitoring workload behavior, the guest correlator detects attempts to locate, inspect, or disable the monitoring infrastructure itself:

1. Invasive handle and termination audits use `Kernel-Audit-API-Calls` to protect all guest infrastructure PIDs, including the guest agent and active guest VPN tunnel (`hev-socks5-tunnel`). Any `TerminateProcess` call against a protected PID triggers a critical alert immediately. For `OpenProcess` and `OpenThread`, audits skip noisy untracked system processes before checking access rights. Any call requesting termination, memory access, handle duplication, suspension, context edits, or security descriptor writes emits a critical signal. An open that asks for none of these rights cannot change the agent and is only recorded, whether or not Windows refuses it. Once opt-in API hooks initialize, user-mode hooks report the same calls through the same decision. The handle-duplication right has one exception, described below the list.
2. WMI anti-VM reconnaissance checks `WMI-Activity` queries for common hardware probes covering thermal zones, fans, BIOS tables, and computer systems. It reads the calling client PID from the event payload and attributes each probe to the requesting process. This avoids misattributing probes to the shared WMI host.
3. Pre-filter probe detection runs before routine OS noise filters, directory checks, and read-only `FILE_OPEN` suppression. It raises critical alerts for accesses to the randomized guest agent directory, guest VPN tunnel runtime directory, and Remote Applications Integrated Locally (RAIL)[^rail] tracker pipe. Opening the guest agent service key or a `WMI\Autologger` key triggers the same critical alert. If the hook shows that a program opened such a key only for reading, as service listings and registry searches do, the open is recorded without an alert. Accesses to the WinFsp[^winfsp] installation directory raise high-severity alerts. Once opt-in API hooks initialize, user-mode hooks also raise high-severity alerts on probes targeting each sandbox's randomized API hook staging directory or DLL names. The same pre-filter catches `NamedPipe` root enumerations and failed `STATUS_OBJECT_NAME_NOT_FOUND` searches for VirtualBox, VMware, Sandboxie, or Parallels drivers, pipes, and registry entries. For existing registry keys, it catches direct queries targeting `\Microsoft\Virtual Machine\Guest\Parameters` (excluding noisy `\Enum\VMBUS`) and `\SOFTWARE\WinFsp` or `\SOFTWARE\WOW6432Node\WinFsp` as medium-severity probes.
4. Command-line inspection raises an urgent critical alert when a command stops, removes, or reconfigures the guest agent, a tracing session, a security log, or a Windows security component. It reads the command, the action, and the target of `logman`, `wevtutil`, `sc`, `net`, `fltmc`, and the PowerShell service and ETW cmdlets. An installer that stops its own service raises no alert. The same inspection flags session and hardware reconnaissance commands (`qwinsta`, `query session`, and `wmic`) as medium-severity signals.

Disk utilities ask every process for the right to duplicate handles, because they need to know which program keeps a drive in use. Such a scan includes the guest agent. The same right can also lead to full control over the agent, so the correlator reports a medium finding only when everything known about the program supports a scan. Kernel events must show that it opened at least ten other processes with the same rights at that time. They must also show that Windows or the agent started it, that it started nothing itself, and that no other program opened it. The program must run as an ordinary user or administrator, and its API hooks must have been active without gaps. If any condition fails, or fails later while the program runs, the finding becomes critical. A request to read memory that belongs to such a scan is only recorded, because it cannot change the agent. Hook records can only make the finding more severe, because a program controls the hooks inside its own process.

Without rate bounds, a noisy binary scanning dozens of keys or pipes could emit hundreds of probing signals and skew risk triage. The correlator deduplicates signals by process instance and signal code. For process hollowing and for changes to protected system code, it also compares the origin of the calling code and the target process, so a harmless signal cannot hide a hostile one. It caps non-critical probing and reconnaissance categories at 40 points per process instance per category. Critical tampering signals bypass that cap and wake the host stream right away.

An installer and malware that imitates one can take the same steps, so the host also weighs who performed them. The guest inspects each program file when it starts and sends the file hash and Authenticode[^authenticode] data to the host. The host verifies the signature, stores the result under the Process Start Key, and follows the chain of parent processes. A valid signature lowers the weight of ambiguous findings only. A finding that shows an attack by itself, such as code injection, counts in full for every program, because attackers also run their code inside signed programs. The discount ends when an untrusted program started the process, or when the process loads an unsigned library planted beside it.

A short list of reviewed exceptions covers programs whose normal work matches a severe rule, such as Firefox preparing its own child processes. Each exception names the verified publisher, the exact behavior, and a review date. The finding stays visible with its explanation and does not affect the verdict. If the signature result has not arrived yet, the host holds the finding for up to 15 seconds and then reports it.

## 3. Zero-trust host auditing, tamper state machine, and forensic hold

Guest telemetry provides detailed process visibility inside the virtual machine. Every component inside that guest still sits within an attacker's reach once untrusted code runs. Sandvisor's host control plane assumes a fully compromised guest threat model. A hostile guest with administrator or kernel privileges might terminate or patch the guest agent, blind ETW sessions, or forge cross-boundary frames. It might also flood low-value events to evict alerts or stamp fake host-verified labels on guest signals. Worse, it could send a fabricated process-tree exit notice to force early deletion of an ephemeral sandbox disk.

Cross-boundary defense starts at the transport layer. Telemetry travels from guest to host over a persistent Hyper-V Socket (HvSocket)[^hvsocket] stream on VMBus[^vmbus], with zero guest network dependency. Before any interactive user code runs, the host injects a fresh 256-bit random per-boot session key into a volatile guest registry key and seals bootstrap. Every control channel carrying telemetry runs the `SVA1`[^sva1] mutual HMAC-SHA256[^hmac] handshake. Directional server and client tags bind the handshake to the channel identifier and random nonces to block spoofing and cross-channel replay.

Over that authenticated stream, the guest pushes compact binary frames using string interning. Payloads of 256 bytes or more use `Deflate`[^deflate] compression, and the encoder reverts to raw framing if compression enlarges them. To stop memory exhaustion from crafted lengths or decompression bombs, the host decoder enforces hard frame ceilings. Compressed frames cap at 8 MiB and decompressed frames cap at 24 MiB. The decoder also bounds per-batch counts of strings, processes, events, signals, icons, and 256 KiB memory-artifact chunks.

Flow control uses explicit credit-based backpressure. A new stream starts with 8 credits. The host returns an acknowledgement granting 1 credit only after the batch commits to SQLite. One credit stays permanently reserved for high-priority traffic. When available credits drop to 1, the guest pauses bulk file, registry, network, API, and memory-artifact chunk frames. Security signals, process tree updates, and urgent pre-termination flush frames still cross the boundary without starvation.

A compromised guest can silence ETW without dropping the HvSocket stream. The host therefore cross-audits guest network telemetry against three independent truth sources outside the virtual machine:

1. Host kernel Windows Filtering Platform (WFP)[^wfp] `CLASSIFY_DROP` NetEvents record blocked sandbox egress packets inside the host firewall engine.
2. Host Compute Network (HCN)[^hcn] endpoint traffic counters report actual egress byte deltas across the virtual network adapter.
3. The host VPN tunnel bridge logs every outbound TCP, UDP, and DNS connection routed through a host VPN adapter. It filters routine Windows background traffic, including DHCP[^dhcp], NTP[^ntp], Network Connectivity Status Indicator (NCSI)[^ncsi] probes, and Windows Update.

Every 10 seconds, the host compares these truth sources against recorded guest network events. Unhealthy sandboxes trigger a critical host-verified tampering alert upon real host egress. Real egress means at least 3 host network events, 2 user-domain events, or a 64 KiB HCN egress byte delta. After a 15-second post-boot grace period, healthy sandboxes ignore routine Windows background traffic. The host raises a host-verified mismatch alert when the VPN bridge logs at least 2 user-domain events while guest ETW reports zero. That silence must persist across two consecutive 10-second checks before the mismatch alert fires.

Host health tracking maintains three states: Healthy, Unresponsive, and Tampered. Normal sandboxes stay Healthy, and missed probes degrade the state to Unresponsive. Four independent triggers move the sandbox to Tampered and permanently latch forensic hold:

1. The guest agent misses 7 consecutive health probes while Hyper-V Host Compute System (HCS)[^hcs] confirms the virtual machine is still running.
2. An `SVA1` message authentication code check fails on any cross-boundary channel.
3. Repeated guest agent restarts exhaust the restart resync cap of 5 resyncs per rolling 5-minute window, with a 15-second cooldown after the first restart.
4. Host cross-auditing detects unreported network activity or telemetry blinding.

Latching Tampered or forensic hold activates three host containment guards. First, the host ignores guest-reported process-tree exit notices for ephemeral cleanup so malware cannot trigger early disk deletion. Second, host ingestion stamps every guest security signal as guest-reported so a hostile guest cannot forge host-verified trust. Third, the security-signals table enforces separate caps of 8,000 guest-reported rows and 2,000 host-verified rows. Both partitions stay exempt from rolling storage eviction so guest event storms cannot erase host alerts.

Teardown under forensic hold runs an automated preservation sequence. Before power-off, the host captures an emergency `.vmrs` memory snapshot if the VM supports saved state and 1 GiB of free disk space remains. After shutdown and clean SQLite closure, the host runs an offline forensic audit. That audit verifies the guest agent SHA-256[^sha256] digest, unreported disk artifacts, and offline registry persistence. For ephemeral sandboxes under hold, the host quarantines the ephemeral VHDX[^vhdx], VM guest state file, SQLite copy, and a hold manifest. Those files move into an administrator-only `ForensicHold` folder capped at 5 entries and 20 GiB total, with oldest-first eviction.

![Figure 1 Zero-trust behavior telemetry, four-session ETW, and offline forensics pipeline](../assets/fig5-behavior-telemetry-pipeline.svg)

Figure 1 connects the six stages of Sandvisor's zero-trust behavior telemetry and offline forensics pipeline:

1. A four-session kernel ETW engine runs inside the isolated virtual machine under randomized per-template prefixes. It separates the Critical, SysProc, Bulk, and Watchdog sessions and applies kernel event-ID allowlists.
2. Unmanaged zero-GC SPSC rings, the 64 KiB atomic PID bitmap, and the single-threaded correlator track 64-bit Process Start Keys, Job Objects, and cross-process breakaways. The guest then pushes compressed `SVA1` batches over HvSocket with a reserved critical credit lane and urgent pre-termination flushes.
3. The host auditor cross-checks guest ETW against kernel WFP drop audits, HCN endpoint byte counters, and host VPN bridge logs. It drives the Healthy, Unresponsive, and Tampered state machine alongside forensic hold.
4. Each sandbox uses a dedicated SQLite WAL store with dual connections (16 MiB writer and 8 MiB reader caches, `mmap_size = 0`, and 90-second idle eviction). The store enforces partitioned signal quotas, PNG `IHDR`[^ihdr] icon validation, and allowlisted parameterized SQL.
5. Host offline forensics runs after shutdown with sequential read-only VHDX diffing, SHA-256 verification, and reparse-point and sparse-file guards. It also performs pure user-mode offline Windows Registry hive diffing with Marvin32 dirty log replay.
6. The Behavior Inspector presents seven synchronized views: Behavior Graph, Process Tree, Artifacts, File Events, Registry, Network, and API. It adds MITRE ATT&CK[^mitreattack] tags, tamper badges, multi-condition filters, a detail drawer, and bounded ZIP and memory-dump exports.

## 4. Host-side offline forensics: sequential VHDX diffing and pure user-mode registry hive diffing

Live in-guest tracing can miss artifacts written after telemetry stops, hidden by a guest rootkit, or dropped before forced termination. Host-side offline forensics removes reliance on the guest operating system. It inspects the stopped virtual disk from the host after shutdown.

Comparing virtual disks offline on Windows requires resolving a storage collision. An active sandbox disk is a Copy-on-Write[^cow] differencing VHDX derived from a read-only parent template VHDX. Both virtual disks contain identical Globally Unique Identifier (GUID)[^guid] Partition Table (GPT)[^gpt] disk and partition identifiers. Attaching both disks at once triggers a Windows partition manager signature collision. Windows then forces one disk offline or rewrites its disk signature.

Sandvisor avoids collisions and preserves disk immutability through sequential, serialized, read-only attachment. Every host disk mount passes through a single serialized attachment gate. Each VHDX mounts read-only with no drive letter assigned, accessed through canonical volume GUID paths. Windows writes zero bytes to the disk image. That keeps hibernated `.vmrs` saved-state compatibility intact for persistent sandboxes.

First, the verifier attaches the parent template VHDX and captures baseline file metadata and optional registry snapshots within 20 seconds. It then detaches the parent completely before touching the child disk. If template scanning hits any cap or times out, the verifier discards the partial baseline and compares against the sandbox creation timestamp. That fallback prevents unvisited template files from being misreported as new artifacts. Next, the verifier attaches the active sandbox VHDX under a 30-second budget and scans eight high-signal roots. Those roots are `Users`, `ProgramData`, `Program Files`, `Program Files (x86)`, `Windows\Temp`, `Windows\Tasks`, `Windows\System32\Tasks`, and `Windows\System32\drivers`. During traversal, the scanner dynamically excludes each sandbox's randomized API hook staging directory and the legacy `SysCacheHook` directory alongside guest agent, VPN, and WinFsp infrastructure directories. That exclusion prevents staged hook DLLs and guest runtime binaries from being misreported as dropped Artifacts.

An untrusted guest can mount a host Denial-of-Service (DoS)[^dos] attack during offline scanning. It might build a million-directory tree, plant recursive NTFS Reparse Points[^reparsepoint] targeting host paths, or create multi-terabyte sparse files. Sandvisor neutralizes those vectors at the traversal layer:

1. Round-robin breadth-first search (BFS)[^bfs] pulls one directory at a time across all eight root queues. A deep folder bomb in `Windows\Temp` cannot starve scans of `Users` or `Windows\System32\Tasks`.
2. Hard bounds cap traversal at 25,000 total directories, depth 32, 8,192 queued folders per root, 2,048 subdirectories per folder, and 5,000 reported file events.
3. Every path segment from the volume root downward is checked for NTFS Reparse Point attributes. Symbolic links, directory junctions, and mount points are rejected unconditionally.
4. Standard artifact hashing skips NTFS sparse files. It caps SHA-256 hashing at 64 MiB per file and 512 MiB total across the scan.

Two integrity checks run during the same read-only active-disk pass. First, the host records each copied input file's size, timestamp, and SHA-256 digest in SQLite at copy time. Unmodified copied inputs stay out of reported Artifacts. In-place edits are caught even when size and timestamps match, by recomputing SHA-256 up to 512 MiB per file and 1 GiB total. If an attacker converts a copied input into a sparse file or exceeds that budget, the check fails closed and marks it modified. Second, the verifier checks the on-disk guest agent binary after validating every path segment against reparse points. It compares the binary against the expected SHA-256 digest of the host's signature-stripped guest agent. A missing, unreadable, or modified binary emits a critical host-verified alert.

File diffing alone cannot reveal registry persistence keys or tampered services written while ETW was blinded. Inspecting guest Windows Registry hive files (`regf`[^regf] format) on the host introduces a severe host-kernel attack surface. Standard Windows tools load offline hives with `RegLoadKeyW` or `RegLoadAppKeyW`. Those calls hand untrusted guest binaries to the host kernel registry parser. A malformed hive can trigger a kernel bug check or privilege escalation. Abrupt shutdowns and forensic hold teardowns add a second forensic gap. Recent registry changes often sit in uncommitted dirty transaction logs (`.LOG1` and `.LOG2`) before flushing to the base hive file.

Sandvisor resolves both gaps with a pure user-mode binary `regf` parser and dirty-log replayer. It never calls host kernel registry-loading APIs. The parser reads each hive into host user memory under a 256 MiB cap and checks the `regf` base block signature. It then compares the primary and secondary sequence numbers to determine whether the hive is dirty. For dirty hives, it reads sibling `.LOG1` and `.LOG2` files, each reparse-checked and capped at 32 MiB. It walks sequential `HvLE`[^hvle] log entries, bounded at 4,096 entries per log and 16,384 dirty pages per entry. Every entry's payload and header pass Windows Marvin32[^marvin32] checksum validation.

Windows alternates registry commits between `.LOG1` and `.LOG2` so a crash mid-flush always leaves one intact predecessor log. When both files contain valid logs, the replayer orders contiguous alternating chains by sequence number. If logs are not contiguous, it selects the highest valid chain matching the hive's secondary sequence. Before mutating a byte in memory, it pre-validates every dirty page offset, length, and target hive size bound. Valid pages replay inside the user-space buffer and update in-memory sequence numbers with zero disk writes.

From that clean in-memory hive buffer, the parser traverses key nodes, value records, subkey index lists with cycle detection, and big-data cells. Hard bounds cap traversal at 20,000 keys per hive, recursion depth 32, 16,384 subkey entries, 4,096 values per key, and 2,000 diff entries. Table 3 summarizes the watched offline hives and persistence key families audited on shutdown. Deleting the guest agent service key, disabling it (`Start = 4`), or altering its startup values raises a critical host-verified tamper signal.

Table 3: Watched offline registry hives and audited persistence families

| Offline hive | Scope | Audited persistence and integrity key families |
| :--- | :--- | :--- |
| `SOFTWARE` | Machine-wide software hive | Autostart `Run` and `RunOnce` keys, `Policies\Explorer\Run`, Image File Execution Options (`Debugger`, `GlobalFlag`, `MonitorProcess`, `VerifierDlls`), and `Schedule\TaskCache\Tree` |
| `SYSTEM` | `ControlSet001` and `Select\Current` | Windows Services, WMI `Autologger` entries, and the guest agent service key (deletion, `Start = 4`, or altered startup values) |
| `NTUSER.DAT` | Up to 32 guest user profiles | Per-user autostart `Run`, `RunOnce`, and `Policies\Explorer\Run` keys |

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    A["1. Serialized Read-Only Template Baseline (VHDX and REGF)"] --> B["2. Detach Parent Disk to Avoid GPT Collision"]
    B --> C["3. Read-Only Active Disk Attach and Reparse-Free Walk"]
    C --> D["4. Pure User-Mode REGF and Marvin32 Dirty Log Replay"]
    D --> E["5. Host-Verified SHA-256 Diff, Persistence, and Binary Integrity Audit"]
```

Figure 2 traces the five-stage host-side offline forensic sequence executed after shutdown:

1. Through the serialized attachment gate, the verifier mounts the parent template VHDX read-only with no drive letter. It captures baseline file metadata and watched registry snapshots within 20 seconds while writing zero bytes.
2. The verifier detaches the parent template VHDX completely before opening the child disk. This prevents Windows GPT disk and partition signature collisions.
3. Under a 30-second budget, the verifier mounts the active sandbox VHDX read-only and scans eight roots via round-robin BFS. It blocks NTFS Reparse Points, skips sparse files for standard artifacts, and enforces directory, depth, and hash caps.
4. Across `SOFTWARE`, `SYSTEM`, and up to 32 `NTUSER.DAT` hives, the pure user-mode `regf` parser checks sequence numbers and Marvin32 `HvLE` logs. It pre-validates dirty page bounds and replays dirty pages in host user memory without calling kernel registry APIs.
5. The audit compares active artifacts, host-copied inputs, guest agent SHA-256 digests, and replayed registry persistence keys against baselines. Confirmed artifacts and critical host-verified tampering or mismatch alerts are written into the sandbox SQLite database.

## 5. Per-sandbox SQLite WAL storage, O(1) recency, and MITRE ATT&CK signal taxonomy

Host telemetry storage balances high ingestion throughput from active sandboxes against responsive filtering in the Behavior Inspector. It also prevents a noisy sandbox from exhausting host disk space or exposing data across Windows user accounts.

Each sandbox receives its own SQLite WAL database containing 11 tables. Those tables hold metadata, process icons, processes, artifacts, file, registry, network, and API events, copied inputs, security signals, and health metrics. Before storing guest-extracted process icons, the host validates each PNG signature, byte length (up to 64 KiB), and `IHDR` dimensions (up to 256 by 256 pixels). This header check blocks pixel decompression bombs, and the icon table stays capped at 512 rows per sandbox. Schema revision 5 is tracked in both the metadata table and SQLite `PRAGMA user_version`. Before migrating an older database, Sandvisor writes a version-tagged backup (`.bak-v<version>`). If an older binary encounters a newer schema after a downgrade, it refuses to mutate the file. On corruption, the service moves the database, WAL, and shared-memory files to a timestamped `.corrupt-*` suffix and creates a clean replacement.

Each open database maintains separate writer and read-only connections with 16 MiB writer and 8 MiB reader page caches. Background `SVA1` ingestion commits batches through cached prepared statements on the writer connection. The Behavior Inspector runs paged queries concurrently on the reader connection without blocking writes. Both connections set `PRAGMA mmap_size = 0`. On Windows, SQLite memory-mapped file views can cause sharing violations during deletion or quarantine, so disabling memory mapping keeps cleanup deterministic. When a sandbox stops, the host marks running processes exited, checkpoints the WAL, shrinks native caches, and closes both handles. Historical databases reopened later evict their handles automatically after 90 seconds of inactivity.

Rendering the sandbox summary list requires finding each sandbox's latest telemetry timestamp quickly, even with hundreds of thousands of API records. Sandvisor performs an `O(1)` latest-timestamp seek across all event tables. Indexed timestamp columns on the process, artifact, file, registry, and network tables resolve `MAX(...)` at the rightmost B-tree[^btree] leaf page. The API event table omits a secondary timestamp index to avoid write amplification during deep tracing. Queries read its latest timestamp from the integer primary key tail in constant time with zero table scans.

Disk usage stays bounded by a user-configurable rolling quota from 64 MiB to 16 GiB (default 1 GiB). Ingestion also checks a 1 GiB minimum host free-disk floor before writing. When the combined database and WAL size reaches 95 percent of quota, Sandvisor trims the oldest 15 percent of bulk event rows. Those bounded passes cover file, registry, network, and API tables, followed by `PRAGMA incremental_vacuum` and WAL truncation. If secondary tables hold most of the volume, pruning trims older secondary rows while preserving at least 100 process rows. Security signals (8,000 guest-reported and 2,000 host-verified rows) and health metrics (5,000 rows) stay exempt from rolling eviction. File or API floods therefore cannot erase security alerts or drop statistics.

Query safety and multi-user isolation apply at every read and export boundary. Column filters and global AND/OR rule groups translate through compile-time column allowlists that fail closed on unknown field names. Every user-supplied value binds as a typed SQLite parameter. Each database records its owning user's Windows Security Identifier (SID)[^sid] in metadata. Standard users can query and export only sandboxes owned by their own SID. Exporting selected Artifacts as a ZIP archive or streaming a process memory dump runs under Windows caller impersonation and checks reparse-free host destinations. Hard ceilings cap exports at 512 MiB per Artifact file, 2 GiB per ZIP archive, and 8 GiB or 10 minutes per memory dump.

The Behavior Inspector combines detections from kernel ETW, host cross-auditing, offline forensics, and optional user-mode API hooking detailed in [Chapter 6](06-deep-api-tracing-engine.md). It normalizes raw signal codes into 12 standard MITRE ATT&CK techniques listed in Table 4.

Table 4: MITRE ATT&CK signal taxonomy across kernel ETW, host audits, and opt-in API tracing

| ATT&CK ID | Normalized signal group | Covered detections (kernel ETW, host audit, and Chapter 6 API hooks) |
| :--- | :--- | :--- |
| `T1106` | Direct Syscall | Direct syscalls, indirect syscall trampolines, spoofed call stacks, and WoW64[^wow64] Heaven's Gate stubs (Chapter 6) |
| `T1055` | Process Injection | Process hollowing, PoolParty thread-pool injection, Early Cascade injection, waiting-thread hijacking, and remote Portable Executable (PE)[^pe] injection (Chapter 6) |
| `T1055.013` | Process Tampering | Process Ghosting and Process Herpaderping file-backed execution evasion (Chapter 6) |
| `T1562.001` | Defense Evasion and Tampering | User-mode `EtwEventWrite`, Antimalware Scan Interface (AMSI)[^amsi], hook, and `ntdll.dll`[^ntdll] remapping alerts, `.NET` ETW and instrumentation-callback tampering, host-verified network or disk telemetry mismatch, and tamper-tagged alerts |
| `T1555` | Credential Access | Chromium App-Bound Encryption extraction and credential-dumping API patterns (Chapter 6) |
| `T1489` | Service Stop and Ransomware | Volume Shadow Copy deletion and Restart Manager file-lock shutdown abuse (Chapter 6) |
| `T1027` | Unpacking and Obfuscation | Read-write to read-execute (`RW` to `RX`) dynamic memory unpacking and shellcode staging (Chapter 6) |
| `T1620` | Reflective Code Loading | Fileless in-memory `.NET` assembly loading detected via `DotNETRuntime` `ModuleLoad` ETW and CLR hooks |
| `T1497` | Anti-Analysis and Virtualization Evasion | Anti-debug checks, firmware table, root-device, MAC address, and RDP anti-VM probes, and evasive long sleeps (Chapter 6) |
| `T1056` | Input and Screen Collection | Keyboard hooks and desktop screen-capture API sequences (Chapter 6) |
| `T1053` | Scheduled Task and Execution Persistence | In-process Component Object Model (COM)[^com] Task Scheduler registration and WMI lateral execution (Chapter 6) |
| `T1553.004` | Rogue Root Certificate | Installation of untrusted root certificates into Windows certificate stores (Chapter 6) |

Additional detections surface as high-severity or host-verified alerts even without a mapped ATT&CK technique identifier. Examples include external ETW session stopping, provider blinding, WMI or foreign-VM probes, and offline registry persistence. Inside the Behavior Inspector, mapped and unmapped alerts synchronize across all seven views. Those views are Behavior Graph, Process Tree, Artifacts, File Events, Registry, Network, and API. Selecting a host-verified tamper banner or ATT&CK badge jumps to the responsible process node, host-verified disk Artifact, or filtered API trace from [Chapter 6](06-deep-api-tracing-engine.md).

Previous: [Chapter 4: Network isolation, VPN tunneling, and file exchange](04-networking-vpn-and-file-exchange.md) | Index: [Architecture Index](README.md) | Next: [Chapter 6: Opt-in zero-CRT deep API tracing engine](06-deep-api-tracing-engine.md)

## Terminology notes

[^etw]: ETW (Event Tracing for Windows) is the built-in Windows kernel and user-mode tracing subsystem. It streams structured operating system events into real-time memory buffers for low-overhead monitoring.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) is a database journaling mode that lets concurrent reader queries run alongside background writer transactions without blocking.

[^gc]: GC (Garbage Collection) is the managed runtime memory reclamation mechanism. Native ETW callbacks exclude heap allocations and GC pauses to prevent kernel buffer drops.

[^acl]: ACL (Access Control List) is a Windows security descriptor list controlling which users or processes can read, modify, stop, or reconfigure a system object or ETW session.

[^pid]: PID (Process Identifier) is the numeric identifier Windows assigns to a running process and reuses rapidly after termination.

[^spsc]: SPSC (Single-Producer Single-Consumer) is a lock-free ring buffer pattern where one thread writes and one thread reads via cache-line-separated atomic cursors.

[^wmi]: WMI (Windows Management Instrumentation) is the Windows management interface used for system hardware queries and indirect cross-process execution.

[^jobobject]: A Job Object is a Windows kernel process container that groups a root process with its direct descendants for reliable lifecycle tracking.

[^processstartkey]: Process Start Key is a monotonically increasing 64-bit kernel identifier assigned to every new Windows process. It distinguishes separate lifetimes even when numeric PIDs recycle.

[^msix]: MSIX is Microsoft's modern Windows application packaging format. Packaged apps activate through the Windows AppModel Runtime and out-of-process broker hosts.

[^clr]: CLR (Common Language Runtime) is the execution engine for .NET Framework and modern .NET applications that emits user-mode `DotNETRuntime` ETW loader events.

[^peb]: PEB (Process Environment Block) is a per-process Windows user-mode structure holding startup parameters, loaded module lists, and the process environment variables.

[^rail]: RAIL (Remote Applications Integrated Locally) is a Remote Desktop extension projecting individual sandbox windows onto the host desktop without a nested desktop frame.

[^winfsp]: WinFsp (Windows File System Proxy) is a Windows user-mode filesystem framework used inside the sandbox to mount host-shared Virtual Plan 9 directories.

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream transport running over VMBus with zero TCP/IP stack or virtual network adapter dependency.

[^vmbus]: VMBus is the high-speed synthetic communication bus connecting the Hyper-V host partition and isolated guest virtual machines for storage, display, and socket channels.

[^sva1]: `SVA1` is Sandvisor's one-round-trip mutual HMAC-SHA256 authentication handshake across all four HvSocket channels (Control, VPN, RDP/RAIL, and Virtual Plan 9). Telemetry streams over the authenticated Control channel using a per-boot 256-bit key.

[^hmac]: HMAC-SHA256 is a keyed cryptographic message authentication code used by `SVA1` to authenticate host and guest peers per boot and per channel.

[^deflate]: Deflate is a lossless binary compression algorithm combining LZ77 and Huffman coding, used in `SVA1` telemetry batches of 256 bytes or larger.

[^wfp]: WFP (Windows Filtering Platform) is the host Windows kernel packet filtering framework whose `CLASSIFY_DROP` NetEvents record blocked sandbox traffic outside the guest.

[^hcn]: HCN (Host Compute Network) is the Windows virtual networking API whose endpoint traffic byte counters measure actual sandbox network egress from the host.

[^dhcp]: DHCP (Dynamic Host Configuration Protocol) is the standard protocol guests use for IP configuration, excluded as routine OS noise during VPN mismatch auditing.

[^ntp]: NTP (Network Time Protocol) is the standard Windows clock-synchronization protocol, excluded as routine OS noise during VPN mismatch auditing.

[^ncsi]: NCSI (Network Connectivity Status Indicator) is Windows' built-in background connectivity probe service, excluded as routine OS noise during VPN mismatch auditing.

[^hcs]: HCS (Host Compute System) is the modern Windows virtualization API that creates, queries, saves, and terminates isolated Hyper-V virtual machines.

[^sha256]: SHA-256 is a cryptographic hash function used to verify file integrity across host-copied inputs, extracted Artifacts, and on-disk guest agent executables.

[^authenticode]: Authenticode is Microsoft's digital code-signing format. It identifies the publisher of a Windows program and shows whether the file changed after signing.

[^vhdx]: VHDX (Hyper-V Virtual Hard Disk v2) is the native Windows virtual disk format supporting crash-resilient metadata logs and Copy-on-Write differencing chains.

[^ihdr]: IHDR is the mandatory 13-byte header chunk at the start of every PNG file declaring image dimensions and color layout. Validating it before storage blocks decompression bombs.

[^mitreattack]: MITRE ATT&CK is a standard knowledge base of adversary tactics and techniques used to classify kernel, host-audit, and API hook security signals uniformly.

[^cow]: Copy-on-Write is a storage layering technique where child virtual disks share read-only parent blocks and store only new or modified sectors locally.

[^guid]: GUID (Globally Unique Identifier) is a 128-bit identifier Windows uses to distinguish disks, partitions, ETW providers, and Hyper-V endpoints without collisions.

[^gpt]: GPT (GUID Partition Table) is the modern UEFI disk partitioning scheme whose shared identifiers trigger Windows signature collisions when parent and child disks mount together.

[^dos]: DoS (Denial of Service) is an attack aimed at exhausting CPU, memory, or disk resources through pathological inputs such as deep directory bombs or decompression bombs.

[^reparsepoint]: An NTFS Reparse Point is a filesystem tag backing symbolic links, directory junctions, and mount points. Offline scans and host exports reject it at every path segment to block path traversal.

[^bfs]: BFS (Breadth-First Search) is a level-by-level directory traversal algorithm run round-robin across root queues so one deep subtree cannot starve sibling directories.

[^regf]: `regf` is the binary format of Windows Registry hive files (`SOFTWARE`, `SYSTEM`, `NTUSER.DAT`). Sandvisor parses it in host user space without calling kernel registry loaders.

[^hvle]: `HvLE` (Hive Log Entry) is the binary record structure in `.LOG1` and `.LOG2` transaction logs holding dirty 4 KiB hive pages not yet flushed to disk.

[^marvin32]: Marvin32 is Microsoft's 64-bit non-cryptographic checksum algorithm used by Windows to verify `HvLE` headers and dirty-page payloads in registry transaction logs.

[^btree]: B-tree is SQLite's internal balanced tree index structure. It lets minimum and maximum queries on indexed columns or integer primary keys resolve in constant time at leaf boundaries.

[^sid]: SID (Security Identifier) is a unique identifier assigned by Windows to every user account and security principal to isolate telemetry databases and exports per user.

[^wow64]: WoW64 (Windows 32-bit on Windows 64-bit) is the Windows compatibility subsystem that executes 32-bit x86 binaries on 64-bit x64 Windows kernels.

[^pe]: PE (Portable Executable) is the standard Windows binary format for executables and dynamic-link libraries, including in-memory headers reconstructed during process injection analysis.

[^amsi]: AMSI (Antimalware Scan Interface) is the Windows user-mode interface allowing scripts and managed runtimes to submit dynamic code buffers for inspection before execution.

[^ntdll]: `ntdll.dll` is the lowest-level Windows user-mode system library containing native system-call stubs (`Nt*` and `Zw*`) that transition execution into the Windows kernel.

[^com]: COM (Component Object Model) is Microsoft's binary object interface standard used by Windows subsystems such as Task Scheduler and WMI.
