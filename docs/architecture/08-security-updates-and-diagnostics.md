**English** | [简体中文](08-security-updates-and-diagnostics.zh-CN.md) | [Architecture Index](README.md)

# Chapter 8: Security boundaries, verified updates, activity persistence, and diagnostics

Sandvisor enforces isolation across two security boundaries. On the host workstation, a local privilege boundary separates standard-user desktop tools from the `LocalSystem` control service. Across the hypervisor boundary, Sandvisor treats every guest virtual machine as untrusted as soon as user software starts. The same discipline governs verified automatic updates, rollback-safe installation, downgrade-safe activity persistence, and privacy-preserving diagnostics.

## 1. Host control-plane trust boundary and storage invariants

On Windows, user-space programs run with standard user privileges so everyday actions cannot alter machine configuration. Creating Hyper-V virtual machines, managing virtual switches, and storing disks under `C:\ProgramData` require a `LocalSystem` Windows service. Sandvisor connects those layers over a local Named Pipe[^namedpipe]. Both endpoints verify identity before accepting any control message.

### Mutual Named Pipe verification

Pipe authentication begins before the client writes a single byte. On Windows, an unprivileged user could register a well-known pipe name before a service finishes starting and intercept desktop traffic. To prevent local pipe squatting, Sandvisor combines server-side startup binding with client-side kernel verification.

During service startup, the background service claims the first control pipe instance synchronously with first-instance exclusivity. That claim happens before long-running storage or virtualization initialization starts. Inside the accept loop, the service creates each next listening instance before handing off a client or closing a failed handshake. The pipe namespace never drops to an unowned state while the service runs.

Whenever the tray host, desktop app, or CLI connects, it inspects the pipe handle through the Windows kernel first. The client verifies that the pipe owner Security Identifier (SID)[^sid] is `LocalSystem` or built-in `Administrators`. For the production control pipe, the client also queries the Windows Service Control Manager for the live Sandvisor service Process Identifier (PID)[^pid]. It then confirms that this PID matches the pipe's kernel-reported server PID. Any mismatch aborts the connection immediately.

### Two-gate server verification and two-tier authorization

Every incoming client connection passes two independent server gates in order. This layout stops unprivileged connection floods from exhausting service threads or CPU.

Gate 1 extracts the caller's kernel-verified identity from the pipe. That record holds the client PID, user SID, administrator elevation state, logon session ID, and exact process creation timestamp. Recording the exact creation timestamp defeats PID recycling attacks, where a new process inherits an exited process's numeric PID. Next, Gate 1 applies non-administrator connection quotas: 16 active connections per user SID and 64 across all standard users. Excess connections fail before signature verification so floods cannot spin `WinVerifyTrust`[^winverifytrust] CPU.

Gate 2 checks binary provenance on official signed releases. The service resolves the connecting executable path through the kernel and verifies its Authenticode[^authenticode] signature offline with no network calls. Gate 2 checks four rules together. First, the binary carries a valid trusted signature. Second, its leaf certificate thumbprint matches the service binary's own verified signer. Third, the executable sits inside the exact same install folder as the service binary. Fourth, its filename belongs to an allowlist: `Sandvisor.App.exe`, `sandvisor.exe`, `sandvisor-cli.exe`, or `Sandvisor-Setup.exe`.

If the service cannot verify its own signature at startup, Gate 2 fails closed and rejects every client. Only confirmed unsigned local developer builds skip Gate 2. Even then, Gate 1 identity, quotas, isolation, and elevation checks remain enforced.

Using that verified identity, the service enforces a two-tier authorization model:

1. Standard-user tier covers daily sandbox work without User Account Control (UAC)[^uac] prompts. Standard users see and control only their own sandboxes, activity entries, and telemetry databases. On shared PCs, local users stay isolated from one another. Per-user quotas cap standard accounts at 64 sandbox profiles, 32 snapshots per sandbox, and 64 shared folder rules per sandbox.
2. Administrator tier governs machine-wide changes. Covered actions include building base images or templates, editing global settings, exporting full host diagnostics, and managing another user's sandboxes. These commands require an elevated administrator token or a short-lived, memory-only UAC session lease.

An administrator lease is granted only by an elevated caller in the same Windows logon session for an allowlisted target binary. The service binds the lease to the requesting process's PID, user SID, and exact creation timestamp. Leases expire after 30 minutes of inactivity, background status polling never extends that timer, and closing the UI revokes the lease immediately.

After both gates pass, any operation touching user-supplied host files runs under Windows caller impersonation with non-reparse handle checks. That covers file copies, update package intake, and diagnostic archive writes. As a result, the `LocalSystem` service never reads or overwrites a host path the calling user cannot access. Managed virtual disks and snapshot files always use server-constructed paths derived from validated resource IDs.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart TD
    A["1. Local client connects with mutual server SID and SCM PID check"] --> B["2. Gate 1: Kernel caller identity (PID, SID, elevation, creation time) and non-admin quotas (16/SID, 64 global)"]
    B --> C["3. Gate 2: Offline Authenticode, thumbprint, install folder, allowlist"]
    C -->|Own sandbox action| D["4. Standard-user tier: Per-user SID isolation and quotas"]
    C -->|Machine-wide action| E["5. Administrator tier: Elevated token or PID-bound UAC lease"]
    D --> F["6. Caller-impersonated no-reparse I/O and server-constructed paths"]
    E --> F
```

Figure 1 traces how every host control request crosses the Named Pipe trust boundary before reaching virtualization or storage APIs:

1. The local client opens the pipe with impersonation enabled and verifies the kernel owner SID (`LocalSystem` or `Administrators`). It also confirms that the server PID matches the live service registered in the Service Control Manager.
2. Gate 1 reads kernel-verified PID, user SID, elevation flag, logon session, and exact process creation time to block PID reuse. It then enforces non-administrator quotas (16 per SID, 64 global) before `WinVerifyTrust` runs.
3. On official signed releases, Gate 2 verifies the client's Authenticode signature offline and matches its signer thumbprint against the service. It also verifies the shared install directory and executable filename allowlist.
4. Standard-user actions stay inside the caller's SID boundary without UAC prompts. Per-user quotas cap standard accounts at 64 sandboxes, 32 snapshots per sandbox, and 64 shared folder rules per sandbox.
5. Machine-wide administrative actions require an elevated administrator token or an active memory-only UAC lease. Each lease binds to exact PID, SID, and process creation time.
6. Authorized requests access user-supplied host files under caller impersonation with reparse points blocked. All managed virtual disk and snapshot paths are constructed on the server.

### Host data root hardening and custom path validation

Windows filesystem security relies on Access Control Lists (ACLs)[^acl] that declare which accounts may read, write, or change permissions. A common local privilege escalation attack abuses NTFS reparse points[^reparsepoint] such as symbolic links, junctions, and mount points. Those links can redirect a privileged service toward a protected system directory.

Sandvisor protects its default data root (`C:\ProgramData\Sandvisor`) with handle-based Discretionary Access Control Lists (DACLs)[^dacl]. Inheritance stays disabled, and full control goes only to `LocalSystem` and built-in `Administrators`. Before setting ownership or permissions, the service opens handles without following reparse points. It confirms that file volume and index identity remain unchanged across ownership transfer. On a fresh install, any untrusted or reparse-backed folder occupying the default path is quarantined before creating a clean root.

When an administrator chooses a custom data root, path validation blocks unsafe locations. It rejects drive roots, Windows system folders, other `ProgramData` paths, and folders overlapping install or update staging paths. It also rejects any ancestor or target reparse point. Only after every segment passes does the service apply the same administrator-only ACL layout.

## 2. Cross-boundary mutual HvSocket authentication (`SVA1`), neutral guest signing, and DoS bounds

Hardware virtualization isolates guest memory and processor state. Host and guest still exchange control commands, display frames, network packets, file streams, and telemetry. Once user software starts in a sandbox, Sandvisor assumes the entire guest OS may be compromised, including guest `LocalSystem`. Every cross-boundary socket, guest binary, and host parser therefore enforces cryptographic authentication and hard resource caps.

### Per-boot mutual HvSocket authentication (`SVA1`)

Host Compute System (HCS)[^hcs] provides Hyper-V Sockets (HvSocket)[^hvsocket] directly over Hyper-V VMBus[^vmbus] without virtual NICs or TCP/IP. During VM creation, Sandvisor sets explicit Security Descriptor Definition Language (SDDL)[^sddl] policies on all four HvSocket service Globally Unique Identifiers (GUIDs)[^guid]. Those policies restrict host access to `LocalSystem` and `Administrators` and forbid wildcard listener binds. Inside the guest, every HvSocket listener binds only to the parent host partition GUID and drops guest loopback peers.

Transport isolation alone cannot stop compromised guest software from impersonating the guest agent or replaying frames across channels. Before any interactive user process starts (during Warm Standby or cold boot), the host generates a random 256-bit per-boot session key (`K_vm`). It sends `K_vm` over a write-once bootstrap command.

Upon receiving `K_vm`, the guest agent stores it inside a memory-backed volatile registry key whose DACL permits only guest `LocalSystem`. Volatile kernel storage lets the agent survive restarts or hot-updates without losing session state. No key material touches the virtual disk, and rebooting the VM clears the key automatically. Immediately after saving `K_vm`, the agent seals the bootstrap command for that boot and closes any concurrent unauthenticated control streams.

Every subsequent HvSocket stream runs a one-round-trip mutual HMAC-SHA256[^hmac] handshake named `SVA1` under a 5-second timeout. That rule applies to Control (channel 1), VPN (channel 2), Remote Desktop Protocol (RDP)[^rdp] (channel 3), and Virtual Plan 9[^plan9] (channel 4). First, the host sends `ClientHello`, containing the 4-byte `SVA1` header, exact channel byte, and 16-byte random client nonce. Next, the guest sends `ServerHello` with a 16-byte random server nonce and a 32-byte HMAC-SHA256 tag. That tag covers the directional server label (`SVA1-S`), channel byte, and both nonces.

The host validates that tag in constant time and replies with a 32-byte `ClientMac`. `ClientMac` covers the directional client label (`SVA1-C`), channel byte, and both nonces. Binding distinct direction labels and exact channel bytes defeats reflection and cross-channel replay attacks.

During hibernation, the host encrypts `K_vm` with machine-scoped Windows Data Protection API (DPAPI)[^dpapi] into a companion `.vmrs.key` file inside the hardened data root. On resume, the service decrypts `K_vm` back into memory and deletes `.vmrs.key` alongside the consumed saved-state file.

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant H as Host Background Service
    participant G as Guest Agent (LocalSystem)
    participant V as Volatile Guest Key / DPAPI .vmrs.key

    Note over H,G: Pre-userland boot (Warm Standby or Cold Start)
    H->>G: Write-once bootstrap command (256-bit random K_vm)
    G->>V: Store K_vm in volatile LocalSystem-only registry key
    G-->>H: Seal bootstrap and close unauthenticated streams
    Note over H,G: Every Control (1), VPN (2), RDP (3), or Virtual Plan 9 (4) stream
    H->>G: ClientHello ("SVA1" + channelId + 16B clientNonce)
    G-->>H: ServerHello (16B serverNonce + HMAC "SVA1-S")
    H->>G: Verify server HMAC tag constant-time and send ClientMac ("SVA1-C")
    G-->>H: Verify ClientMac constant-time and promote channel
    Note over H,V: On hibernate, DPAPI-protect K_vm to .vmrs.key; restore and delete on resume
```

Figure 2 traces the seven stages of `SVA1` bootstrap and per-stream mutual authentication:

1. Before user software runs in the VM, the host generates a fresh 256-bit random key (`K_vm`) and sends it via the write-once bootstrap command.
2. The guest agent stores `K_vm` in a memory-backed volatile registry key restricted to guest `LocalSystem`. No key material reaches disk, and the key survives agent restarts.
3. Immediately after storing `K_vm`, the agent seals the bootstrap endpoint for the rest of that boot and closes unauthenticated control streams.
4. On every Control, VPN, RDP, or Virtual Plan 9 HvSocket connection, the host sends `ClientHello`. It carries the `SVA1` header, target channel byte, and 16-byte client nonce.
5. The guest replies with `ServerHello`, containing a 16-byte server nonce and an HMAC-SHA256 tag over `SVA1-S`, the channel byte, and both nonces.
6. The host checks that tag in constant time and sends `ClientMac` bound to `SVA1-C`, the channel byte, and both nonces. Distinct labels block reflection and cross-channel replay.
7. The guest verifies `ClientMac` in constant time before promoting the channel. On hibernation, the host DPAPI-protects `K_vm` into `.vmrs.key`, then restores the key and deletes `.vmrs.key` on resume.

### Neutral-metadata guest signing and in-memory Authenticode stripping

Shipping guest runtime binaries creates a tension between store compliance and guest operational privacy. Microsoft Store Policy 10.2.9 requires every Portable Executable (PE)[^pe] file in an installer to carry a valid digital signature on host disk. However, placing binaries stamped with Sandvisor's product name or publisher URL inside a VM reveals virtualization tooling to guest software.

Sandvisor separates host disk verification from in-memory guest staging. Release builds sign host executables with full Sandvisor Authenticode metadata. By contrast, four guest-bound binaries receive neutral Authenticode metadata: `Sandvisor.GuestAgent.exe`, `hev-socks5-tunnel.exe`, `Sandvisor.Hook.x64.dll`, and `Sandvisor.Hook.x86.dll`. Vendor signatures on `wintun.dll`[^wintun] and the bundled `winfsp`[^winfsp] installer remain untouched.

Deployment follows two distinct paths. During offline Virtual Hard Disk v2 (VHDX)[^vhdx] template staging, the host strips `Sandvisor.GuestAgent.exe` and `hev-socks5-tunnel.exe` in memory before writing them to disk. The opt-in x64 and x86 hook DLLs never enter offline templates. At build time, both hook DLLs expose a single ordinal-only (`@1`, `NONAME`) export and carry the neutral placeholder export name `msdisp_runtime_core.dll`. Online HvSocket deployment covers all four binaries, with hook DLL delivery running only when the guest agent is up to date. Before streaming a binary, the host verifies its on-disk Authenticode publisher signature against the service signer. For `hev-socks5-tunnel.exe`, the host also verifies the PE Authenticode image hash.

On both paths, an in-memory PE parser validates the headers, truncates the appended `WIN_CERTIFICATE` table in RAM, and zeroes the 8-byte security directory entry. For each hook DLL, that in-memory pass also patches the PE export directory's internal DLL name in place to match the sandbox's randomized neutral filename. The parser then recomputes the 16-bit folded PE checksum in memory before sending the buffer. No unsigned temporary file ever touches host storage, and no certificate metadata or placeholder DLL name enters the guest.

### Guest-to-host Denial-of-Service and integrity safeguards

Hardware isolation blocks a compromised guest from reading host memory directly. Malicious guest code can still attempt Denial-of-Service (DoS)[^dos] exhaustion by flooding queues, sending decompression bombs, or building deep directory trees. Every host parser, stream multiplexer, offline scanner, and UI overlay therefore enforces hard bounds. Table 1 summarizes these safeguards.

Table 1: Guest-to-host Denial-of-Service and integrity safeguards

| Protected surface | Enforced bounds and integrity checks |
| :--- | :--- |
| VPN HvSocket multiplexer | At most 512 concurrent streams, 32 MiB queued receive budget, 64 concurrent UDP sessions, and 10-second stalled UDP teardown |
| Telemetry wire framing | 8-credit flow control; 8 MiB compressed and 24 MiB decompressed frame caps; per-batch caps of 65,536 strings (64 KiB each), 4,000 processes, 16,000 events per category, 4,000 signals, 512 health metrics, and 256 icons; 16 MiB memory Artifact cap (256 KiB chunks) |
| Telemetry SQLite quotas | Configurable SQLite quota (64 MiB to 16 GiB, default 1 GiB) with bounded table limits: 10,000 processes, 8,000 guest and 2,000 host security signals, 5,000 health metrics, and 512 icons |
| C17 user-mode hook ring | Hook Application Binary Interface (ABI)[^abi] v2 opaque non-ASCII magics; shared ring bounded from 64 KiB to 4 MiB (1 MiB default), 2 KiB max record, 1 KiB max TLV[^tlv] payload, and 64 events per ~0.84-second window default hot-API cap; zero-disk inline memory payload streaming capped at 32 KiB each (default 8 per process via control page, 4 fallback; 16 payloads and 4 MiB per sandbox) |
| Out-of-process memory snapshots | 8-slot lock-free snapshot queue with 16 MiB max dump, 8 dumps and 32 MiB per process, 64 dumps and 128 MiB per sandbox, 256 KiB HvSocket chunks, and 150 ms synchronous wait timeout |
| Guest process and template PNG icons | 8-byte PNG signature and 13-byte IHDR[^ihdr] geometry checks at ingest, read, and decode (at most 256x256 px and 64 KiB for process icons; 64x64 px and 16 KiB for template icons) to block decompression bombs |
| File copy (`cp`), Artifact exports, and memory dumps | Headless file copy capped by configurable limit (default 256 MiB, max 2 GiB); Artifact exports capped at 512 MiB per file and 2 GiB per ZIP; memory dumps capped at 8 GiB and 10 minutes; every path enforces a 1 GiB host free-disk reserve |
| Offline VHDX file diffing | Sequential read-only mounts, no reparse points, sparse-file skip, max 25,000 folders, depth 32, 20-second baseline and 30-second active scan timeouts, and 64 MiB per-file with 512 MiB total SHA-256[^sha256] hash budgets |
| Pure user-mode REGF[^regf] hive parsing | Pure-C# REGF and `HvLE` log parser (never calling host kernel registry mount APIs) capped at 256 MiB hive, 32 MiB log, depth 32, 20,000 visited keys, 16,384 subkeys, 4,096 values per key, 4,096 `HvLE` entries (16,384 dirty pages each), 32 user profiles, and 2,000 diff entries |
| DWM[^dwm] border overlays | At most 512 tracked RAIL windows and 128 active overlay windows per sandbox session; enforces minimum perimeter borders on visible windows of 24x24 DIP or larger so guest dialogs cannot pose as unbordered host windows |
| Curated Software Store catalog | HTTPS host allowlists, 5-hop redirect checks, and 2 MiB v2 manifest cap; 64 KiB and 128x128 px PNG header and SHA-256 icon checks (512 in-memory bitmap cap); 128 MiB Microsoft-signed and SHA-256-verified bootstrap packages |
| WinGet[^winget] index and on-demand manifests | HTTPS allowlists (`cdn.winget.microsoft.com`, `winget.azureedge.net`) and 5-hop redirect checks; 128 MiB Microsoft-signed `source2.msix` and 256 MiB uncompressed `index.db` cap; 512 KiB SHA-256-verified `versionData.mszyml` with 1 MiB pre-allocation `cabinet.dll` MSZIP[^mszip] decompression-bomb cap; `manifests/` relative-path traversal guard (up to 512 characters); 512 KiB SHA-256-verified merged YAML[^yaml] cap; 256-file and 7-day manifest cache with reparse-point checks; non-loopback `http` and `https`-only drawer link filtering |
| RDP peripheral redirection and prompt-injection boundaries | Smart cards, Plug and Play, Point-of-Service devices, dynamic drives, and location redirection disabled explicitly; CLI and agent-skill contracts treat all guest text, GUI control trees, and screenshots as untrusted data |

## 3. Two-phase verified auto-updates, stage-before-mutate installer, and multi-channel CI

Software updaters download executable code over the internet and deploy it with administrative privileges. Any flaw in verification or file replacement leads to host compromise. Sandvisor keeps discovery and downloading in standard user space, performs handle-locked verification inside the privileged service, and installs through a rollback-safe compact setup.

### Two-phase handle-locked update verification

Update discovery reads lightweight JSON channel feeds (`stable.json` and `prerelease.json`) on Sandvisor's GitHub Pages domain. Checks run during first-run onboarding, after a jittered startup delay of 75 to 135 seconds, and every 6 hours thereafter. Failures back off exponentially from 15 minutes to 6 hours. Each request uses a short-lived HTTPS client bound to an explicit host allowlist with ETag[^etag] `304 Not Modified` caching and Semantic Versioning (SemVer)[^semver] 2.0.0 comparison.

When a newer release matches the host Windows build requirement, the user-space downloader constructs the official GitHub Releases installer URL from the version tag alone. It ignores arbitrary download URLs inside feed fields. Windows Network Cost Manager pauses background transfers on metered connections. File-size bounds and disk-space checks run before writing temporary bytes.

After downloading, the tray host asks the background service over signed IPC[^ipc] to verify and stage the file. Under Windows caller impersonation, the service opens the caller's file with no-reparse flags and an exclusive write lock (`FILE_SHARE_READ` only). It checks file size bounds and copies the stream into an administrator-only `.tmp` directory inside `C:\ProgramData\SandvisorUpdates`. Holding an exclusive write lock on the open handle eliminates Time-of-Check to Time-of-Use (TOCTOU)[^toctou] replacement races across every check.

Verification executes in two phases directly against that open handle:

1. Phase 1 runs completely offline with no network I/O. It streams a SHA-256 hash over the open handle and compares it in constant time against the manifest digest. It then calls `WinVerifyTrust` with cache-only URL retrieval, verifies the Code Signing Enhanced Key Usage (EKU)[^eku], and checks an RFC 3161[^rfc3161] trusted timestamp countersignature. Next, it pins publisher identity against the running service binary. Either the leaf certificate thumbprint matches, or the normalized subject, issuer organization, and pinned Root CA SHA-256 thumbprint all match. Phase 1 also validates signed PE version metadata (`ProductName`, `OriginalFilename`, `InternalName`, `ProductVersion`) for an exact SemVer match. It blocks downgrades, equal versions, and pre-release packages on the Stable channel.
2. Phase 2 runs online Certificate Revocation List and Online Certificate Status Protocol (CRL/OCSP)[^crlocsp] checks only after Phase 1 proves publisher identity, Root CA pinning, and PE metadata. If an unexpired local cache entry already confirmed certificate status, Phase 2 skips the network round-trip. Running Phase 1 offline stops an unprivileged user from forcing `LocalSystem` to query attacker-controlled revocation servers in a forged certificate.

Once both phases pass, the service derives the target path from the verified PE SemVer string. It moves the installer atomically into `C:\ProgramData\SandvisorUpdates\<version>\`. Verified version folders grant standard users read-and-execute rights, while `.tmp` stays restricted to `LocalSystem` and `Administrators`. The root keeps at most two newer versions, and a deferred cleanup task runs 60 seconds after service startup to remove obsolete installers.

Before triggering UAC elevation, safety gates run four checks. They block upgrades while base images or templates are building, alert users to running sandboxes, require confirmation when base-image or template compatibility impacts apply, and re-verify the staged file signature.

### Stage-before-mutate installer and ancestor DACL verification

On Windows 11 Home and Pro, installation is non-blocking even when Virtual Machine Platform is still disabled. The background service starts in safe standby until the user enables Virtual Machine Platform inside the desktop app. On unsupported Windows 10 systems, Sandvisor shows an OS requirement notice and exits without background residency.

Before touching an install folder, setup runs strict path and volume checks. Path validation rejects Universal Naming Convention (UNC)[^unc] paths, device paths, NTFS Alternate Data Streams (ADS)[^ads], quotes, wildcards, semicolons, percent signs, and control characters. It also rejects drive roots, Windows system folders, `ProgramData`, paths overlapping Sandvisor data or update folders, and foreign non-empty folders. Volume verification confirms that the destination drive uses `NTFS` or `ReFS`[^ntfsrefs] for full Windows ACL support.

Setup then walks every ancestor folder from the install target up to the volume root. Each ancestor must have no reparse points and privileged ownership (`LocalSystem`, `Administrators`, or `TrustedInstaller`). Setup rejects any non-administrator Access Control Entry (ACE)[^ace] granting delete, permission-change, or take-ownership rights. Blocking weak ancestors prevents a standard user from renaming a parent folder during an elevated upgrade to hijack binary replacement.

File deployment follows a stage-before-mutate rule. Setup extracts the entire embedded payload into an administrator-only staging folder and verifies every file's SHA-256 digest against the manifest. On signed releases, it also confirms that the staged service binary matches the installer's publisher. Only after full verification does setup acquire an administrator-only single-instance lock. It waits up to 45 seconds for running sandboxes and the service to stop normally. It then uses Windows Restart Manager[^restartmanager] to release only `dllhost.exe` locks inside the isolated `ShellExt\` folder without restarting File Explorer.

Before copying new files, setup moves replaced binaries into a rollback backup directory. Any failure triggers recursive restoration of the previous version. Upgrades preserve per-user `HKCU`[^registry] auto-start and shortcut opt-outs while migrating legacy machine-wide `HKLM` auto-start entries. Silent uninstalls run synchronously through a temporary worker until full cleanup finishes. Post-install launch starts the tray host under a standard-user token, never under the elevated installer token.

### Multi-channel signed CI distribution

Every pull request must pass the pre-merge `ci-gate` workflow before landing on `main`. That gate checks generated hook metadata parity and runs a five-stage native C17 Hook verification suite. Those five stages cover untrusted ring fuzzing, x64 full hook and grandchild tracking, and x64 Control Flow Guard (CFG) strict checks. They also cover x86 WoW64[^wow64] hook tracking and x64 Arbitrary Code Guard (ACG)[^cfgacg] fail-open verification. Next, `ci-gate` builds the full solution in Release mode with warnings treated as errors and runs the non-privileged regression and headless UI suites.

On pushes to `main` and manual runs, CI also runs a parallel six-project Native AOT[^nativeaot] `win-x64` publish smoke check. That check covers `Sandvisor.App`, `Sandvisor.Setup`, `Sandvisor.ShellExt`, `Sandvisor.Service`, `Sandvisor.GuestAgent`, and `Sandvisor.Cli`.

Pushing a release tag (`v*`) starts the protected `release-signing` Certum SimplySign pipeline. It signs host binaries, applies neutral metadata signatures to guest runtimes, builds and signs the `ShellExt\` MSIX[^msix] package, and signs the standalone setup executable. It then publishes synchronized GitHub Releases and GitHub Pages update manifests.

Stable releases trigger three downstream distribution workflows automatically. One mirrors the signed installer to Cloudflare R2 (`https://dl.sandvisor.app`) for immutable, redirect-free `200 OK` delivery. A second submits updated WinGet package manifests to the community repository using `komac`. The third authenticates to Microsoft Partner Center via keyless GitHub Actions OpenID Connect (OIDC)[^oidc] tokens and submits the verified R2 package URL. When Partner Center already has an active certification review, the Store workflow logs a warning and skips resubmission without failing the release.

![Figure 3 Dual-channel verified automatic update and compact installer pipeline](../assets/fig9-auto-update-pipeline.svg)

Figure 3 illustrates the six stages connecting user-space update discovery to privileged staging and rollback-safe installation:

1. Channel discovery runs during onboarding, after a 75 to 135 second startup delay, and every 6 hours with exponential failure backoff (15 minutes to 6 hours). A short-lived allowlisted HTTPS client fetches GitHub Pages feeds with ETag `304` caching and SemVer 2.0.0 comparison.
2. When a compatible update exists, the downloader derives the GitHub Releases URL from the version tag alone. It pauses background downloads on metered links, checks free space, and validates SHA-256.
3. Over signed IPC, the service opens the caller's file under impersonation with an exclusive write lock and no-reparse flags, copying it into admin-only temporary storage. Phase 1 runs offline: SHA-256, cache-only `WinVerifyTrust`, Code Signing EKU, RFC 3161 timestamp, publisher and Root CA pinning, PE version checks, and anti-downgrade. Phase 2 then checks online CRL/OCSP revocation when not cached.
4. Verified installers move atomically into `C:\ProgramData\SandvisorUpdates\<version>\`. The staging root keeps at most two newer versions, restricts `.tmp` to administrators, and clears obsolete packages 60 seconds after service startup.
5. Safety gates block restarts during base-image or template builds, warn on active sandboxes, and require confirmation for base-image or template compatibility impacts. They re-verify the staged signature before UAC elevation and exit the tray host normally.
6. The elevated installer validates paths, NTFS/ReFS volumes, and ancestor DACLs, staging and SHA-256-verifying the payload before mutating disk. It releases only `dllhost.exe` locks via Restart Manager, backs up replaced files for rollback, preserves `HKCU` preferences, and relaunches the desktop host as a standard user.

Table 2 summarizes the integrity and recovery guarantees spanning releases, host upgrades, and persisted state.

Table 2: Upgrade safety and multi-channel release guarantees

| Managed asset | Integrity and version controls | Recovery and compatibility safeguards |
| :--- | :--- | :--- |
| Multi-channel CI and signing | Pre-merge PR `ci-gate` (HookGen parity, 5-stage C17 Hook verification, Release build and tests), `main`-push 6-project Native AOT smoke, Certum Authenticode, RFC 3161 timestamps, keyless OIDC | Synchronized GitHub Releases, GitHub Pages feeds, immutable `dl.sandvisor.app` R2 mirror, automated `komac` WinGet PRs, and ongoing-submission-safe Store publishing |
| Two-phase auto-update staging | Tag-derived release URLs, handle-locked streaming SHA-256, offline-first publisher and Root CA pinning, online CRL/OCSP, anti-downgrade | Metered-network pause, sibling `SandvisorUpdates` root, 2-version cap, 60-second deferred cleanup, pre-UAC signature re-check, compatibility-impact confirmation, and active-build safety gates |
| Stage-before-mutate installer | Path and NTFS/ReFS validation, ancestor ownership and DACL walk, full staged SHA-256 check, admin instance lock, 45-second normal stop | Recursive backup rollback on failure, `dllhost.exe`-only Restart Manager release, preserved `HKCU` opt-outs, synchronous silent uninstall, standard-user relaunch |
| Persisted `state.json` and SQLite databases | Explicit JSON schema version, SQLite `user_version` raw WAL probe, and `meta` table tracking | Atomic file replacement, pre-migration backups, transactional migrations, and no-write preservation after a software downgrade |
| Base images, templates, and `.vmrs` saved state | Independent base-image and template compatibility versions | Read-only parent disks stay immutable; guest agent updates stream over `SVA1` HvSocket; stale `.vmrs` files fall back to cold boot |

## 4. Persistent SQLite activity log and ephemeral HMAC-redacted diagnostics

Long-running virtualization tasks such as base-image builds, template installs, updates, and sandbox errors span multiple restarts. Sandvisor stores structured operational history in a persistent SQLite database while keeping rolling diagnostic text logs separate. During support export, both streams pass through ephemeral key redaction.

### Persistent SQLite WAL activity log and downgrade-safe raw WAL probing

Structured activity records live under `<DataRoot>\activity\activity.db` in SQLite Write-Ahead Logging (WAL)[^sqlitewal] mode. Before opening the database, the service confirms that the folder and all three files (`activity.db`, `activity.db-wal`, `activity.db-shm`) have no reparse points. New databases configure `auto_vacuum = INCREMENTAL` before creating tables or switching to WAL mode. Freed pages can then return to the host filesystem without blocking table rebuilds.

Six specialized partial and covering indexes serve every query without full table scans:

1. Completed history index covers finished records, ordered by descending UTC millisecond timestamp and entry ID.
2. Completed issues index filters to warnings and errors, ordered by descending UTC millisecond timestamp and entry ID.
3. Active operations index covers live in-progress jobs, ordered by descending UTC millisecond timestamp and entry ID.
4. Per-user owner index covers non-public completed records for one SID, ordered by owner SID, descending UTC timestamp, and entry ID.
5. Public system events index covers machine-wide notices visible to all local users, ordered by descending UTC timestamp and entry ID.
6. Monotonic revision index tracks each entry's revision counter to support incremental delta sync.

When a standard user queries history, the service runs a bounded `UNION ALL` across the caller's SID index and the public index. If a caller SID is missing, the query fails closed to public system events alone. Non-administrator responses also strip internal stack traces and host service startup details before serialization.

Downgrading from a newer Sandvisor version to an older build introduces a SQLite hazard. Opening a future-schema WAL database through SQLite can trigger WAL recovery or create `-wal` and `-shm` files before application code checks the version. Sandvisor prevents any disk modification with a raw binary pre-open probe that never invokes SQLite. At startup, the service opens `activity.db` read-only with standard file I/O. It checks the 16-byte SQLite format header and page size, then reads the big-endian `user_version` integer from bytes 60 through 63.

A newer build may also have bumped `user_version` inside an uncheckpointed WAL transaction. The probe therefore parses `activity.db-wal` directly as well. It validates the 32-byte WAL header magic in both little-endian and big-endian checksum modes, checks header salts, and verifies cumulative frame checksums across committed frames. It records the latest page-1 `user_version` at each transaction frame carrying a non-zero post-commit database size. If either the main header or latest committed WAL frame exceeds the supported schema version, startup leaves the files untouched with no disk writes. It falls back to an in-memory buffer capped at 400 entries and 1,048,576 characters.

Disk usage stays within a configurable retention cap from 64 MiB to 16 GiB (default 1 GiB) via a non-blocking two-phase pruner. When combined database and WAL size hits 95% of the cap, Phase 1 runs incremental vacuum slices and truncating WAL checkpoints until size drops to 85%. If reclaiming freelist pages cannot reach 85%, Phase 2 deletes the oldest completed records in batches of up to 5,000 rows followed by incremental vacuum slices. Between slices, the pruner releases its store lock and yields so live IPC calls never stall.

The store exposes four query modes: forward ID drain for CLI streaming, active-operation reads, revision delta polling, and composite `(timestamp, id)` keyset pagination[^keyset]. Delta polling includes an O(1) anti-DoS reset guard. Whenever a client lags by more than 1,000 revisions or follows a clear or rebuild, the store returns a fresh first page instead of scanning deep history. Every query also caps estimated response size at 4 MiB, calculated at 6 bytes per character so JSON-escaped CJK text (`\uXXXX`) stays within IPC frame budgets.

Resilience checks handle restarts, corruption, and client abuse. On startup, reconciliation marks orphaned in-progress entries from crashes or upgrades as interrupted. If SQLite reports corruption, the service quarantines `.db`, `-wal`, and `-shm` into timestamped backups and rebuilds a fresh database. Monotonic ID and revision watermarks carry forward so live UI clients reset smoothly. Client-submitted entries are limited to allowlisted UI error keys and pass through a per-SID token-bucket[^tokenbucket] limiter. That limiter allows a burst of 20 tokens refilling at 30 per minute, tracking at most 128 SIDs with 10-minute idle eviction.

### Multi-component rolling logs and streaming ephemeral 128-bit HMAC redaction

Diagnostic logging separates machine-scoped logs from user-scoped logs under fixed rolling disk budgets, summarized in Table 3. Switching between `Standard` and `Debug` verbosity propagates live across host processes and running guest agents without restarting sandboxes.

Table 3: Multi-component diagnostic log layout and retention bounds

| Component log | Storage location | Retention and rotation limits |
| :--- | :--- | :--- |
| `service.log` | `C:\ProgramData\Sandvisor\logs\` | 5 MiB per file, 8 archives, 5-second duplicate suppression |
| `setup.log` | `C:\ProgramData\Sandvisor\logs\` | 2 MiB per file, 5 archives |
| `guest-*.log` snapshots | `C:\ProgramData\Sandvisor\logs\` | 1 MiB budgeted boot and tail snapshots per sandbox |
| `tray`, `ui`, `cli` logs | `%LocalAppData%\Sandvisor\logs\` (elevated `cli` writes to `C:\ProgramData\Sandvisor\logs\`) | 5 MiB per file, 8 archives, 5-second duplicate suppression |
| `rail-worker-*.log` | `%LocalAppData%\Sandvisor\logs\` | 5 MiB per file, 10 archives, 5-second duplicate suppression |
| `shellext.log` | `%LocalAppData%\Sandvisor\logs\` | Single 256 KiB failure-only log |

During support export, a Native AOT Windows Event Log collector gathers Warning, Error, and Critical events from the past 48 hours. It reads seven channels: `Application`, `System` Service Control Manager, `Hyper-V-Compute-Admin`, `Hyper-V-Compute-Operational`, `Hyper-V-Worker-Admin`, `Host-Network-Service-Admin`, and `WinNat/Oper`. Collection enforces a 3-second wall-clock timeout and a 50-event global ceiling so a slow channel never delays export.

Raw logs often reveal personal usernames, hostnames, domain SIDs, emails, or credentials. During online export, the service pulls fresh guest snapshots and creates a one-time random 128-bit HMAC-SHA256 key. It redacts machine logs, configuration state, environment details, recent activity, the 7-channel event summary, and a privacy notice. Streaming redaction runs in 16,384-character delimiter-aligned chunks to prevent quadratic regex backtracking on long lines. The service writes the ZIP archive inside an administrator-only temporary folder first. It then copies the finished archive to the caller's target path under impersonation and returns the ephemeral key for that single export request.

The desktop UI or CLI uses that same ephemeral key to append redacted per-user logs (`tray`, `ui`, `cli`, `rail-worker-*`, `shellext`) plus display topology and update summaries. Because every component shares one key, identical identifiers map to matching 6-hex pseudonyms across all files. Usernames become `<USER-xxxxxx>`, hostnames become `<HOST-xxxxxx>`, emails become `<EMAIL-xxxxxx>`, and user SIDs become `S-1-5-21-<SID-xxxxxx>`. Passwords, authorization headers, and URL credentials are replaced with `[REDACTED]`.

Built-in Windows accounts such as `SYSTEM` and `Administrators` stay readable for troubleshooting. If the service is unreachable or elevation is unavailable, clients fall back to an offline redacted ZIP of user-space logs and host diagnostics. Once archive creation completes, both service and client discard the ephemeral key immediately without writing any lookup table to disk.

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    M["1. Machine Logs (service, setup, elevated cli, 1 MiB guest snapshots)"] --> B["4. Service Admin-Temp Staging (env, state, activity, events, notice) & Impersonated Copy"]
    E["2. 7-Channel Windows Event Logs (48 h, 3 s and 50-event cap)"] --> B
    U["3. Per-User Logs (tray, ui, standard cli, rail-worker, shellext)"] --> C["5. Client Append via 128-bit HMAC Key or Offline Fallback"]
    B -->|"One-time 128-bit HMAC key via IPC"| C
    C --> R["6. Streaming Redacted Support ZIP (zero lookup table)"]
```

Figure 4 traces the six-step redacted diagnostic export pipeline from rolling logs to the final archive:

1. Machine-wide rolling logs record service activity, installer steps, elevated CLI runs, and 1 MiB guest log snapshots under `C:\ProgramData\Sandvisor\logs\`.
2. The Native AOT Event Log collector gathers up to 50 Warning, Error, and Critical events from the past 48 hours across seven channels within a 3-second cap.
3. User-space processes keep bounded logs under `%LocalAppData%\Sandvisor\logs\` alongside display topology and updater status summaries.
4. During online export, the service generates a one-time random 128-bit HMAC key and builds the redacted machine ZIP in an admin-only temp folder. That archive includes machine logs, state, activity, event summaries, and a privacy notice. The service copies the finished ZIP to the caller's path under impersonation and returns the key for that active export.
5. The UI or CLI appends redacted per-user logs with that same key so pseudonyms match across all files. If the service is unreachable, the client creates an offline redacted bundle instead.
6. Delimiter-aligned streaming redaction (16,384-character chunks) replaces secrets with `[REDACTED]` and hashes usernames, hostnames, emails, and user SIDs to 6-hex pseudonyms. Both sides then discard the ephemeral key without writing any lookup table to disk.

Previous: [Chapter 7: Scriptable CLI, headless execution, and multi-sandbox GUI automation](07-cli-automation-and-gui-control.md) | Index: [Architecture Index](README.md)

## Terminology notes

[^namedpipe]: A Named Pipe is a built-in Windows local inter-process communication channel. It supports bidirectional byte streams, kernel-verified caller identity, and caller token impersonation.

[^sid]: SID (Security Identifier) is a unique binary identifier assigned by Windows to every user account, security group, and logon session for ownership and access control.

[^pid]: PID (Process Identifier) is a numeric handle assigned by the Windows kernel to a running process. Pairing a PID with its exact creation timestamp prevents PID-reuse confusion.

[^winverifytrust]: `WinVerifyTrust` is the Windows cryptography API that checks Authenticode signatures, certificate chains, timestamps, and revocation status on executables and packages.

[^authenticode]: Authenticode is Microsoft's digital code-signing format that embeds verifiable cryptographic publisher signatures inside Windows executables, DLLs, and installers.

[^uac]: UAC (User Account Control) is the Windows privilege elevation mechanism that prompts users to confirm administrative rights before an app runs elevated.

[^acl]: ACL (Access Control List) is a Windows security structure listing permissions granted or denied to specific accounts and groups on files, folders, registry keys, or kernel objects.

[^reparsepoint]: An NTFS Reparse Point is a filesystem attribute used by symbolic links, directory junctions, and volume mount points to redirect path traversal.

[^dacl]: DACL (Discretionary Access Control List) is the portion of a Windows security descriptor specifying which users and groups are permitted or denied access to an object.

[^hcs]: HCS (Host Compute System) is the modern Windows virtualization API that creates, configures, and controls Hyper-V virtual machines through structured JSON documents.

[^hvsocket]: HvSocket (Hyper-V Socket) is a stream transport running directly over VMBus without TCP/IP or virtual network adapters.

[^vmbus]: VMBus is the synthetic host-to-guest communication bus in Hyper-V connecting the host partition and isolated virtual machines for storage, networking, graphics, and HvSocket channels.

[^sddl]: SDDL (Security Descriptor Definition Language) is the standardized Windows text format declaring owner and access permissions on pipes, folders, registry keys, and HvSocket endpoints.

[^guid]: GUID (Globally Unique Identifier) is a 128-bit identifier used by Windows and Hyper-V to name VM partitions and HvSocket service endpoints uniquely.

[^hmac]: HMAC-SHA256 is a keyed message authentication code combining a secret key with SHA-256. Sandvisor uses it for `SVA1` authentication and consistent diagnostic pseudonyms.

[^rdp]: RDP (Remote Desktop Protocol) is Microsoft's protocol for streaming window surfaces, keyboard and mouse input, audio, and controlled clipboard or device channels across sessions.

[^plan9]: Plan 9 (9P) is a lightweight filesystem protocol built into Windows HCS over HvSocket to share host files into virtual machines without opening network ports.

[^dpapi]: DPAPI (Data Protection API) is Windows' built-in local encryption service using machine-bound or user-bound keys managed by the operating system.

[^pe]: PE (Portable Executable) is the standard Windows binary format for `.exe` and `.dll` files, containing headers, code sections, version metadata, and an optional certificate table.

[^wintun]: Wintun is a signed Layer 3 virtual network adapter driver developed by WireGuard LLC and bundled with Sandvisor for VPN Tunnel sandboxes.

[^winfsp]: WinFsp (Windows File System Proxy) is a signed open-source user-mode filesystem framework bundled with Sandvisor to mount Plan 9 shares inside guest VMs.

[^vhdx]: VHDX (Hyper-V Virtual Hard Disk v2) is Microsoft's native virtual disk format supporting metadata logging and parent-child Copy-on-Write differencing chains.

[^dos]: DoS (Denial-of-Service) is an attack or failure pattern that exhausts memory, CPU, handles, or storage quotas to slow or halt host software.

[^abi]: ABI (Application Binary Interface) defines exact binary struct layouts, alignments, and wire constants shared across compiled C17 and C# modules.

[^tlv]: TLV (Type-Length-Value) is a compact binary framing format encoding each field's type tag, byte length, and raw value sequentially for bounded parsing.

[^ihdr]: IHDR is the mandatory 13-byte header chunk starting every PNG image. Checking its pixel dimensions before decoding rejects decompression bombs.

[^sha256]: SHA-256 is a 256-bit cryptographic hash function verifying exact byte integrity for installers, extracted payloads, icons, and Artifacts.

[^regf]: REGF is the on-disk binary format of Windows Registry hive files (`SOFTWARE`, `SYSTEM`, `NTUSER.DAT`). It pairs with `HvLE` transaction logs (`.LOG1`, `.LOG2`) storing uncommitted dirty pages.

[^dwm]: DWM (Desktop Window Manager) is the Windows compositor rendering desktop windows and reporting visible window frame bounds without transparent drop shadows.

[^winget]: WinGet (Windows Package Manager) is Microsoft's official package manager for discovering, installing, and updating Windows apps from signed catalogs.

[^mszip]: MSZIP is Microsoft's DEFLATE-based Cabinet compression format supported natively by Windows `cabinet.dll` and used for WinGet CDN version indexes.

[^yaml]: YAML is a human-readable structured text format used by WinGet community package manifests to declare publisher metadata, versions, and installer links.

[^etag]: ETag (Entity Tag) is an HTTP cache validator letting clients check whether a remote manifest changed and receive lightweight `304 Not Modified` replies.

[^semver]: SemVer (Semantic Versioning 2.0.0) is a structured `MAJOR.MINOR.PATCH[-PRERELEASE]` specification used to order releases and block unintended downgrades.

[^ipc]: IPC (Inter-Process Communication) refers to local communication channels such as Windows Named Pipes connecting standard-user desktop processes to the privileged background service.

[^toctou]: TOCTOU (Time-of-Check to Time-of-Use) is a race condition where a file or path swaps between verification and execution. An exclusive write-locked handle closes that window.

[^eku]: EKU (Enhanced Key Usage) is an X.509 certificate extension restricting a certificate's allowed cryptographic role, such as Code Signing (`1.3.6.1.5.5.7.3.3`).

[^rfc3161]: RFC 3161 is the internet standard for trusted cryptographic timestamping. It keeps signed installers verifiable after their signing certificate expires or renews.

[^crlocsp]: CRL (Certificate Revocation List) and OCSP (Online Certificate Status Protocol) are standard mechanisms checking whether a Certificate Authority revoked a signing certificate early.

[^unc]: UNC (Universal Naming Convention) is the Windows syntax (`\\server\share`) for referencing remote network shares on another computer.

[^ads]: ADS (Alternate Data Stream) is an NTFS feature attaching secondary named streams (`file:stream`) to a path, blocked during install and file-copy validation.

[^ntfsrefs]: NTFS (New Technology File System) and ReFS (Resilient File System) are the two Windows local disk filesystems that enforce full Windows ACL descriptors.

[^ace]: ACE (Access Control Entry) is an individual permission record inside a DACL granting or denying specific filesystem rights to one user or group SID.

[^restartmanager]: Windows Restart Manager is a built-in OS facility identifying processes locking files slated for upgrade. Setup uses it to release `dllhost.exe` without restarting File Explorer.

[^registry]: `HKCU` (`HKEY_CURRENT_USER`) stores per-user Windows registry settings, whereas `HKLM` (`HKEY_LOCAL_MACHINE`) stores machine-wide configuration shared by all local accounts.

[^wow64]: WoW64 (Windows 32-bit on Windows 64-bit) is the Windows subsystem running 32-bit x86 binaries on 64-bit Windows, traced by Sandvisor's x86 hook library.

[^cfgacg]: CFG (Control Flow Guard) and ACG (Arbitrary Code Guard) are Windows exploit mitigations validating indirect call targets and restricting dynamic executable memory allocation.

[^nativeaot]: Native AOT (Ahead-of-Time compilation) compiles .NET apps directly into standalone native machine code binaries with no preinstalled .NET runtime dependency.

[^msix]: MSIX is Microsoft's modern Windows application package format. Sandvisor uses a sparse MSIX package inside `ShellExt\` to register Windows 11 top-level Explorer context menus.

[^oidc]: OIDC (OpenID Connect) is an identity token protocol letting GitHub Actions authenticate to Microsoft Partner Center via short-lived assertions with no stored client secrets.

[^sqlitewal]: SQLite WAL (Write-Ahead Logging) appends writes sequentially to a separate `-wal` file so concurrent readers do not block writers and crash recovery stays atomic.

[^keyset]: Keyset pagination is a cursor-based paging technique using composite sort keys such as `(timestamp, id)` to fetch stable pages in logarithmic index time.

[^tokenbucket]: A token bucket is a rate-limiting algorithm permitting short bursts up to a fixed capacity while capping sustained request rates at a steady refill speed.
