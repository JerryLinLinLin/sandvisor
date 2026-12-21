# Sandvisor CLI Complete Command Reference

All commands support global flags anywhere before `--`:
`--json`, `--quiet` (`-q`), `--no-color`, `--elevate`, `--no-elevate`, `--non-interactive`, `--timeout <seconds>`, `--help` (`-h`), `--version` (`-V`).

## Core & Quick Launch

- `sandvisor-cli version [--check-service]` `[Standard User]`
- `sandvisor-cli status` `[Standard User | Admin sees all users]`
- `sandvisor-cli run [options] [path...]` `[Owner or Admin]`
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
