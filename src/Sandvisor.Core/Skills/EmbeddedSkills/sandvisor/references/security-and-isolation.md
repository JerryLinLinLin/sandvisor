# Sandvisor Security, Isolation & UAC Reference

## Network Isolation Modes (`--network`)

| Mode | Aliases | Behavior |
| --- | --- | --- |
| `air-gapped` | `offline`, `AirGapped` | Zero virtual NIC attached; display & control run exclusively over HvSocket. |
| `internet-only` | `InternetOnly` | Default. HCN VFP ACLs + crash-surviving static kernel WFP rules allow public internet while blocking host IPv4/IPv6, RFC 1918, CGNAT (`100.64.0.0/10`), IPv6 ULA/NAT64, and peer sandboxes. |
| `standard-nat` | `StandardNat` | NAT with explicit IPv4/CIDR allowlist rules managed via `network acl add|remove|clear`. |
| `transparent` | `Transparent` | Layer-2 bridge to a physical host adapter (`--bridge-adapter`). Use only for lab testing with explicit user consent. |
| `vpn-tunnel` | `vpn`, `VpnTunnel` | Adapter-free guest routed strictly through a chosen host VPN TUN adapter (`--vpn-adapter`) with automatic kill-switch and DNS anti-spoofing. |

- **Fail-Closed Running Network Override:** Passing `--network`, `--vpn-adapter`, or `--bridge-adapter` on `run --sandbox <id>` or `sandbox start <id>` when `<id>` is already running with a different network fails closed (`Exit Code 6`, `PreconditionFailed`). Use `network set <id>` for compatible live toggles (e.g., `air-gapped` <-> `vpn-tunnel` or live VPN adapter switching) or stop the sandbox first.

## File Delivery & Sensitive Path Policy

- `auto` (default): Files are copied into isolated sandbox storage over authenticated HvSocket; folders are mounted read-only via HCS Plan 9.
- `copy`: Forces isolated copy into sandbox storage.
- `map-ro`: Read-only mapping (single/multi-file via authenticated Virtual Plan 9; folders via HCS Plan 9).
- `map-rw`: Read-write folder mapping ONLY. Single-file `map-rw` is always rejected (`SingleFileReadWriteUnsupported`, Exit Code `6`).
- **Hard-blocked paths:** System drive root (`C:\`), `%SystemRoot%`, `C:\ProgramData` root, `C:\Users` root, Sandvisor data/updates roots; plus `%USERPROFILE%` root, `Program Files*`, and `%ProgramData%\*` for `map-rw`.
- **Drive-root `map-rw` confirmation:** Mapping a non-system drive root (e.g., `D:\`) read-write requires `--confirm-drive-root-rw`.
- **Plan 9 Restart Rules:** Mapping a folder into a running persistent sandbox without a Plan 9 device (`Plan9RestartRequired`) or into a saved-state sandbox (`SavedStateBlocksPlan9`) exits `6`; pass `--restart-for-plan9` (with user consent) or use `--delivery copy`.

## Headless Command Execution (`exec`) & Bidirectional File Copy (`cp`)

- **Authenticated HvSocket Only (`SVA1`):** Both `exec` / `sandbox job` and `cp` require an active per-boot HvSocket session key (`K_vm`) and fail closed if the guest agent has not completed authenticated bootstrap or does not support headless execution streams.
- **Guest User Integrity & Zero `LocalSystem` Fallback:** Headless commands execute under the sandbox's interactive user account with a loaded user profile (`LoadUserProfileW`) on an isolated non-interactive desktop (`lpDesktop = ""`). By default, commands run at Medium Integrity. Passing `--elevated` launches using the guest user's linked High-Integrity token strictly inside the VM (never elevates the host or triggers host UAC). Guest logon failures fail closed—commands never fall back to guest `LocalSystem`.
- **Process-Tree Containment & Zero GUI Interference:** Each `exec` runs inside its own Windows Job Object (`KILL_ON_JOB_CLOSE`) and terminates its entire process tree on timeout, cancellation, or client disconnect. Headless `exec` processes are excluded from GUI `activeProcessCount` (surfaced separately as `activeExecCount`), do not break RAIL exit detection, and pause ephemeral auto-shutdown while active. Background jobs (`--detach`) are bounded in memory (up to 8 concurrent active executions and 16 completed retained per sandbox).
- **Bidirectional `cp` Path & Reparse Hardening:**
  - Host reads and writes execute under caller Windows impersonation (`PipeSecurityHelper`), rejecting symlinks, NTFS junctions, mount points, UNC/device paths, and alternate data streams (`:`) segment-by-segment.
  - Host write destinations (`from-sandbox`) block drive roots (`C:\`, `D:\`), `%SystemRoot%`, `Program Files*`, `ProgramData*`, `Users` root, `%USERPROFILE%` root, and Sandvisor data/updates roots (`SensitivePathBlocked`, Exit Code `6`).
  - Guest reads and writes reject UNC/device/ADS/reparse paths and block Sandvisor's internal guest runtime directories (`GuestAgent`, VPN tunnel).
  - Existing destination files fail closed (`Conflict`, Exit Code `6`) unless `--overwrite` is explicitly passed. Total transfer size is bounded by `--max-mb` (default `256` MiB, max `2048` MiB) plus host/guest free-space reserves.

## Privilege Boundaries & UAC Elevation

- **Guest-Only UAC Automation (`gui uac status|approve|deny`):** Normal `--gui-helper` automation stays at the sandbox user's standard/High-Integrity token (`TokenUIAccess = 0`) so arbitrary `gui click` coordinates can never accidentally click through a UAC prompt. Explicit `gui uac` commands verify the target process is canonical `%SystemRoot%\System32\consent.exe` running as `NT AUTHORITY\SYSTEM` (`S-1-5-18`) in the target interactive session, then run a short-lived one-shot `SYSTEM + TokenUIAccess=1` worker (with all non-essential token privileges permanently removed via `SE_PRIVILEGE_REMOVED`) over a `SYSTEM`-only pipe (`D:P(A;;GA;;;SY)`). It handles both `WinSta0\Default` and `WinSta0\Winlogon`, refuses automatic approval on credential/biometric/admin-blocked prompts, and never touches host UAC.
- **Standard User:** `status`, `sandbox list`, `app list`, `telemetry rules list`, `template list|get`, `image list|get`, `host doctor|prerequisites|gpus`, `network adapters|vpn-adapters`, `settings get`, `activity list`, `update status|check`, `menu status|install|uninstall`, `skill *`, `diagnostics export --offline`.
- **Owner or Admin:** Launching, stopping, saving state, restarting, editing, snapshotting, compacting, sharing, networking, headless `exec`, `sandbox job *`, `cp`, and inspecting telemetry for the caller's own sandboxes. Accessing another user's sandbox or `maint-*` returns `ElevationRequired` (Exit Code `5`).
- **Admin / UAC (Service IPC Lease):** `image inspect-iso|build|delete`, `template create|build-cancel|clone|maintain|seal|delete`, `host remediate|restart`, `activity clear`, `telemetry rules enable|disable|import|delete`, online `diagnostics export`, and machine-wide `settings set` keys (`data-root`, `warm-standby`, `log-level`, `behavior-monitoring`, `api-hooking`, `max-telemetry-mb`, `max-ephemeral-history`, `max-activity-mb`, `template-*`).
  - Interactive TTY: auto-requests UAC via signed `Sandvisor.App.exe --grant-admin-session <pid>` and revokes immediately after completion (or before `--wait` polling).
  - Non-interactive / piped / `--json`: fails fast with Exit Code `5`; re-run with `--elevate` only after user approval.
- **Local Elevated Terminal Only:** `menu uninstall --all-users` requires the CLI process itself to run elevated (an IPC lease does not elevate local PowerShell).
