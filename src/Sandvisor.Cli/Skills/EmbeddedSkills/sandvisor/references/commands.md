# Sandvisor CLI Complete Command Reference

All commands support global flags anywhere before `--`:
`--json`, `--quiet` (`-q`), `--no-color`, `--elevate`, `--no-elevate`, `--non-interactive`, `--timeout <seconds>`, `--help` (`-h`), `--version` (`-V`).

## Core & Quick Launch

- `sandvisor-cli version [--check-service]` `[Standard User]`
- `sandvisor-cli status` `[Standard User | Admin sees all users]`
- `sandvisor-cli run [options] [path...]` `[Owner or Admin]`
  - Target paths may be omitted when `--no-attach` is passed (boots a clean headless sandbox and returns `guestUserProfilePath`, `copiedGuestPaths`, and `activeExecCount`).
  - `--mode ephemeral|persistent` (default `ephemeral`; incompatible with `--sandbox`)
  - `--delivery auto|copy|map-ro|map-rw` (default `auto`)
  - `--target <auto|copy|map-ro|map-rw>:<host-path>` (repeatable; merged with positional paths and `--paths-file`)
  - `--sandbox <id-or-name>` (launch into existing sandbox; incompatible with creation-only overrides)
  - `--template <id-or-name>`
  - `--network air-gapped|internet-only|standard-nat|transparent|vpn-tunnel` (aliases: `offline`, `vpn`)
  - `--vpn-adapter <name-or-id>`, `--bridge-adapter <name>`
  - `--clipboard disabled|host-to-guest|bidirectional`
  - `--monitoring` / `--no-monitoring`
  - `--gpu disabled|default|specific`, `--gpu-device <device-interface-path>` (required iff `--gpu specific`)
  - `--args <string>`, `--force`, `--confirm-drive-root-rw`, `--restart-for-plan9`, `--paths-file <file>`, `--operation-id <id>`, `--no-attach`, `--open-ui-on-warning`
- `sandvisor-cli exec [options] <sandbox-id-or-name> -- <command> [args...]` *(alias: `sandbox exec`)* `[Owner or Admin | maint-* Admin]`
- `sandvisor-cli exec --ephemeral [launch & exec options] -- <command> [args...]` `[Owner or Admin]`
  - Headless command execution over authenticated HvSocket (no GUI/RDP required; works in `air-gapped` and `vpn-tunnel`). Always place `--` before the guest command so guest flags are not parsed by `sandvisor-cli`.
  - Execution options:
    - `--shell|-s cmd|powershell|pwsh` (wrap single command string in `cmd.exe`, Windows PowerShell 5.1, or PowerShell 7; omit for direct process argv execution)
    - `--workdir|-w <guest-path>` (guest working directory; defaults to guest user profile)
    - `--env|-e <KEY=VALUE>` (repeatable; overrides guest environment variables)
    - `--elevated` (run with guest High-Integrity linked token strictly inside the sandbox; never triggers host UAC)
    - `--stdin` / `--no-stdin` (stream host stdin to the guest process; auto-enabled when stdin is redirected, immediate EOF on interactive TTY)
    - `--timeout <seconds>` (command timeout; default `120`s foreground, none for `--detach`; separate from `--start`/`--ephemeral` VM boot timeout)
    - `--max-output-kb <1..8192>` (per-stream output capture cap in `--json`/`--detach` modes; default `1024` foreground / `512` detached)
    - `--output-encoding utf8|base64` (`--json`-only; default `utf8`)
    - `--start` (headlessly start a stopped or saved persistent sandbox before running; incompatible with `--ephemeral`)
    - `--detach` (start as an in-memory background job and return `executionId` immediately; incompatible with `--ephemeral` without `--keep`, `--stdin`, `--output-encoding`)
  - One-shot `--ephemeral` launch options: `--template <id-or-name>`, `--network <mode>`, `--target <auto|copy|map-ro|map-rw>:<host-path>` (repeatable), `--monitoring` / `--no-monitoring`, `--keep` (keep the ephemeral sandbox running after command completion instead of auto-stopping). For advanced launch options (GPU, VPN adapter, clipboard), use `run --mode ephemeral --no-attach ...` followed by `exec <id> -- <command>`.
  - Exit behavior: With `--json`, exits `0` on completion (`data.exitCode` carries the guest exit code) or `7` on timeout (with `ok: true`, `status: "timed-out"`, `timedOut: true`, and partial `stdout`/`stderr` on `stdout`). Without `--json`, streams live `stdout`/`stderr` and passes through the guest exit code (`7` on timeout).
- `sandvisor-cli cp [options] <host-path> <sandbox-id-or-name>:<guest-path>` *(alias: `sandbox cp`)* `[Owner or Admin | maint-* Admin]`
- `sandvisor-cli cp [options] <sandbox-id-or-name>:<guest-path> <host-path>` *(alias: `sandbox cp`)* `[Owner or Admin | maint-* Admin]`
  - Bidirectional host <-> sandbox single-file or recursive directory copy over authenticated HvSocket without GUI/Plan 9.
  - `--overwrite` (overwrite existing destination files; refused by default with Exit Code `6` `Conflict`)
  - `--max-mb <1..2048>` (total transfer limit in MiB; default `256`)
  - `--start` (headlessly start a stopped or saved persistent sandbox before copying)
- `sandvisor-cli choose [--mode ...] [--delivery ...] [--paths-file <file>] [path...]` `[Standard User]`
- `sandvisor-cli launch cancel <operation-id>` `[Owner or Admin]`

## Sandboxes (`sandbox`)

- `sandvisor-cli sandbox list [--running] [--lifecycle ephemeral|persistent]` `[Standard User]`
- `sandvisor-cli sandbox get <id-or-name>` `[Owner or Admin]`
- `sandvisor-cli sandbox create --name <name> [--template <id-or-name>] [config flags]` `[Standard User]`
  - Config flags: `--cpu <n>`, `--memory-mb <mb>`, `--overcommit`/`--no-overcommit`, `--cold-discard`/`--no-cold-discard`, `--gpu disabled|default|specific`, `--gpu-device <path>`, `--network ...`, `--vpn-adapter ...`, `--bridge-adapter ...`, `--clipboard ...`, `--audio`/`--no-audio`, `--mic`/`--no-mic`, `--printers`/`--no-printers`, `--com-ports`/`--no-com-ports`, `--monitoring`/`--no-monitoring`, `--border-color <#RRGGBB>`, `--pin`/`--no-pin`, `--add-share <ro|rw|copy>:<host-path>` (repeatable), `--confirm-drive-root-rw`
- `sandvisor-cli sandbox update <id-or-name> [config flags + --remove-share <id-or-path>]` `[Owner or Admin]`
  - Live-only subset applies to running ephemeral (`eph-*`) sandboxes; non-live changes exit `6`.
- `sandvisor-cli sandbox delete <id-or-name> [--yes]` `[Owner or Admin]`
- `sandvisor-cli sandbox start <id-or-name> [--no-attach] [--network ...] [--vpn-adapter ...] [--bridge-adapter ...]` `[Owner or Admin]`
- `sandvisor-cli sandbox stop <id-or-name>` *(alias: `stop`)* `[Owner or Admin]`
- `sandvisor-cli sandbox restart <id-or-name> [--no-attach]` *(alias: `restart`)* `[Owner or Admin]`
- `sandvisor-cli sandbox save-state <id-or-name>` *(alias: `save-state`)* `[Owner or Admin]`
- `sandvisor-cli sandbox compact <id-or-name>` `[Owner or Admin]`
- `sandvisor-cli sandbox attach <id-or-name>` `[Owner or Admin]`
- `sandvisor-cli sandbox share list <id-or-name>` `[Owner or Admin]`
- `sandvisor-cli sandbox share add <id-or-name> --host <path> --mode ro|rw|copy [--guest <guest-path>] [--confirm-drive-root-rw]` `[Owner or Admin]`
- `sandvisor-cli sandbox share remove <id-or-name> <share-id-or-host-path>` `[Owner or Admin]`
- `sandvisor-cli sandbox share unmount <id-or-name> <share-id>` `[Owner or Admin]`
- `sandvisor-cli sandbox exec ...` *(alias for `sandvisor-cli exec ...`)* `[Owner or Admin | maint-* Admin]`
- `sandvisor-cli sandbox cp ...` *(alias for `sandvisor-cli cp ...`)* `[Owner or Admin | maint-* Admin]`
- `sandvisor-cli sandbox job list <sandbox-id-or-name>` `[Owner or Admin | maint-* Admin]`
- `sandvisor-cli sandbox job status <sandbox-id-or-name> <execution-id> [--output-encoding utf8|base64]` `[Owner or Admin | maint-* Admin]`
- `sandvisor-cli sandbox job wait <sandbox-id-or-name> <execution-id> [--timeout <1..900>] [--output-encoding utf8|base64]` `[Owner or Admin | maint-* Admin]`
- `sandvisor-cli sandbox job kill <sandbox-id-or-name> <execution-id>` `[Owner or Admin | maint-* Admin]`

## Snapshots (`snapshot`)

- `sandvisor-cli snapshot list <sandbox-id-or-name>` `[Owner or Admin]`
- `sandvisor-cli snapshot create <sandbox-id-or-name> [--name <name>]` `[Owner or Admin]`
- `sandvisor-cli snapshot rollback <sandbox-id-or-name> <snapshot-id-or-name> [--yes]` `[Owner or Admin]`
- `sandvisor-cli snapshot delete <sandbox-id-or-name> <snapshot-id-or-name> [--yes]` `[Owner or Admin]`

## Networking & VPN (`network`)

- `sandvisor-cli network adapters` `[Standard User]`
- `sandvisor-cli network vpn-adapters [--up-only]` `[Standard User]`
- `sandvisor-cli network set <sandbox-id-or-name> --mode <mode> [--vpn-adapter ...] [--bridge-adapter ...]` `[Owner or Admin]`
- `sandvisor-cli network acl list <sandbox-id-or-name>` `[Owner or Admin]`
- `sandvisor-cli network acl add <sandbox-id-or-name> --address <ipv4-cidr-csv> --protocol <tcp|udp|both|icmp|any> [--ports <ports-or-star>] [--description <text>]` `[Owner or Admin]`
- `sandvisor-cli network acl remove <sandbox-id-or-name> <rule-id>` `[Owner or Admin]`
- `sandvisor-cli network acl clear <sandbox-id-or-name> [--yes]` `[Owner or Admin]`

## Behavior Telemetry & Forensics (`telemetry`)

- `sandvisor-cli telemetry summary <sandbox-id-or-name> [--include-graph] [--include-icons]` `[Owner or Admin]`
- `sandvisor-cli telemetry query <sandbox-id-or-name> --tab processes|artifacts|files|registry|network [--page N] [--page-size N] [--search text] [--filter field:op:value] [--logic and|or] [--sort col] [--desc] [--include-icons]` `[Owner or Admin]`
- `sandvisor-cli telemetry events <sandbox-id-or-name> [--after-seq N] [--include-icons]` `[Owner or Admin]`
- `sandvisor-cli telemetry scan <sandbox-id-or-name>` `[Owner or Admin]`
- `sandvisor-cli telemetry extract <sandbox-id-or-name> [--path <guest-path>...] [-o|--output <zip-path>]` `[Owner or Admin]`
- `sandvisor-cli telemetry dump-memory <sandbox-id-or-name> --pid <guest-pid> [-o|--output <dmp-path>]` `[Owner or Admin]`

## Software Templates (`template`) & Base Images (`image`)

- `sandvisor-cli template list` / `template get <id-or-name>` / `template build-status` `[Standard User]`
- `sandvisor-cli template create --name <name> --base-image <id-or-name> [--description <text>] [--wait]` `[Admin / UAC]`
- `sandvisor-cli template build-cancel` `[Admin / UAC]`
- `sandvisor-cli template clone <id-or-name> --name <new-name>` `[Admin / UAC]`
- `sandvisor-cli template maintain <id-or-name> [--target <host-path>] [--no-attach]` `[Admin / UAC]`
- `sandvisor-cli template seal <id-or-name>` `[Admin / UAC]`
- `sandvisor-cli template delete <id-or-name> [--yes]` `[Admin / UAC]`
- `sandvisor-cli image list` / `image get <id-or-name>` / `image build-status` `[Standard User]`
- `sandvisor-cli image inspect-iso <host-iso-path>` `[Admin / UAC]`
- `sandvisor-cli image build --iso <host-iso-path> --index <n> --name <name> [--wait]` `[Admin / UAC]`
- `sandvisor-cli image delete <id-or-name> [--yes]` `[Admin / UAC]`

## Host, Settings, Activity, Diagnostics, Updates, Menu & Skills

- `sandvisor-cli host doctor` *(returns exit `0` ready, `3` service unavailable, `6` prerequisites not ready; with `--json` still emits the structured doctor report on `stdout`)* / `host prerequisites` / `host gpus` / `host remediation-status` `[Standard User]`
- `sandvisor-cli host remediate [--actions <csv>] [--wait]` `[Admin / UAC]`
- `sandvisor-cli host restart --yes` `[Admin / UAC]`
- `sandvisor-cli settings get [key]` `[Standard User]`
- `sandvisor-cli settings set <key> <value> [--yes]` `[User keys: Standard User | Machine keys: Admin / UAC]`
- `sandvisor-cli activity list [--after <id>] [--limit <n>] [--category ...] [--severity ...]` `[Standard User]`
- `sandvisor-cli activity clear [--yes]` `[Admin / UAC]`
- `sandvisor-cli diagnostics export [output-path] [-o|--output <path>] [--offline] [--no-fallback]` *(alias: `export-diagnostics`)* `[Online: Admin / UAC | Offline: Standard User]`
- `sandvisor-cli update status` / `update check [--channel stable|prerelease]` `[Standard User]`
- `sandvisor-cli menu status` / `menu install` *(alias: `install-menu`)* / `menu uninstall [--all-users]` *(alias: `uninstall-menu`; `--all-users` requires local elevated terminal)*
- `sandvisor-cli skill list|show|status|install|uninstall|export` *(plural alias: `skills`)* `[Standard User]`
