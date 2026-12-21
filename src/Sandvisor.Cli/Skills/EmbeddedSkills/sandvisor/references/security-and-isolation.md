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

## Privilege Boundaries & UAC Elevation

- **Standard User:** `status`, `sandbox list`, `template list|get`, `image list|get`, `host doctor|prerequisites|gpus`, `network adapters|vpn-adapters`, `settings get`, `activity list`, `update status|check`, `menu status|install|uninstall`, `skill *`, `diagnostics export --offline`.
- **Owner or Admin:** Launching, stopping, saving state, restarting, editing, snapshotting, compacting, sharing, networking, and inspecting telemetry for the caller's own sandboxes. Accessing another user's sandbox or `maint-*` returns `ElevationRequired` (Exit Code `5`).
- **Admin / UAC (Service IPC Lease):** `image inspect-iso|build|delete`, `template create|build-cancel|clone|maintain|seal|delete`, `host remediate|restart`, `activity clear`, online `diagnostics export`, and machine-wide `settings set` keys (`data-root`, `warm-standby`, `log-level`, `behavior-monitoring`, `max-telemetry-mb`, `template-*`).
  - Interactive TTY: auto-requests UAC via signed `sandvisor-cli.exe --grant-admin-session <pid>` and revokes immediately after completion (or before `--wait` polling).
  - Non-interactive / piped / `--json`: fails fast with Exit Code `5`; re-run with `--elevate` only after user approval.
- **Local Elevated Terminal Only:** `menu uninstall --all-users` requires the CLI process itself to run elevated (an IPC lease does not elevate local PowerShell).
