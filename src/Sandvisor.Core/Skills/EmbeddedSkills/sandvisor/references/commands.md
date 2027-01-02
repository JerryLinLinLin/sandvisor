# Sandvisor CLI Complete Command Reference

All commands use `sandvisor` and support global flags anywhere before `--`:
`--json`, `--quiet` (`-q`), `--no-color`, `--elevate`, `--no-elevate`, `--non-interactive`, `--timeout <seconds>`, `--help` (`-h`), `--version` (`-V`).

## Core & Quick Launch

- `sandvisor version [--check-service]` `[Standard User]`
- `sandvisor status` `[Standard User | Admin sees all users]`
- `sandvisor run [options] [path...]` `[Owner or Admin]`
  - Target paths may be omitted when `--no-attach` is passed (boots a clean headless sandbox and returns `guestUserProfilePath`, `copiedGuestPaths`, and `activeExecCount`).
  - `--mode ephemeral|persistent` (default `ephemeral`; incompatible with `--sandbox`)
  - `--delivery auto|copy|map-ro|map-rw` (default `auto`)
  - `--target <auto|copy|map-ro|map-rw>:<host-path>` (repeatable; merged with positional paths and `--paths-file`)
  - `--sandbox <id-or-name>` (launch into existing sandbox; incompatible with creation-only overrides)
  - `--template <id-or-name>`
  - `--network air-gapped|internet-only|standard-nat|transparent|vpn-tunnel` (aliases: `offline`, `vpn`)
  - `--vpn-adapter <name-or-id>`, `--bridge-adapter <name>`
  - `--clipboard disabled|host-to-guest|bidirectional`
  - `--monitoring` / `--no-monitoring`, `--api-hook` / `--no-api-hook`
  - `--gpu disabled|default|specific`, `--gpu-device <device-interface-path>` (required iff `--gpu specific`)
  - `--args <string>`, `--force`, `--confirm-drive-root-rw`, `--restart-for-plan9`, `--paths-file <file>`, `--operation-id <id>`, `--no-attach`, `--background`, `--open-ui-on-warning`
- `sandvisor exec [options] <sandbox-id-or-name> -- <command> [args...]` *(alias: `sandbox exec`)* `[Owner or Admin | maint-* Admin]`
- `sandvisor exec --ephemeral [launch & exec options] -- <command> [args...]` `[Owner or Admin]`
  - Headless command execution over authenticated HvSocket (no GUI/RDP required; works in `air-gapped` and `vpn-tunnel`). Always place `--` before the guest command so guest flags are not parsed by `sandvisor`.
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
  - One-shot `--ephemeral` launch options: `--template <id-or-name>`, `--network <mode>`, `--target <auto|copy|map-ro|map-rw>:<host-path>` (repeatable), `--monitoring` / `--no-monitoring`, `--api-hook` / `--no-api-hook`, `--keep` (keep the ephemeral sandbox running after command completion instead of auto-stopping). For advanced launch options (GPU, VPN adapter, clipboard), use `run --mode ephemeral --no-attach ...` followed by `exec <id> -- <command>`.
  - Exit behavior: With `--json`, exits `0` on completion (`data.exitCode` carries the guest exit code) or `7` on timeout (with `ok: true`, `status: "timed-out"`, `timedOut: true`, and partial `stdout`/`stderr` on `stdout`). Without `--json`, streams live `stdout`/`stderr` and passes through the guest exit code (`7` on timeout).
- `sandvisor cp [options] <host-path> <sandbox-id-or-name>:<guest-path>` *(alias: `sandbox cp`)* `[Owner or Admin | maint-* Admin]`
- `sandvisor cp [options] <sandbox-id-or-name>:<guest-path> <host-path>` *(alias: `sandbox cp`)* `[Owner or Admin | maint-* Admin]`
  - Bidirectional host <-> sandbox single-file or recursive directory copy over authenticated HvSocket without GUI/Plan 9.
  - `--overwrite` (overwrite existing destination files; refused by default with Exit Code `6` `Conflict`)
  - `--max-mb <1..2048>` (total transfer limit in MiB; default `256`)
  - `--start` (headlessly start a stopped or saved persistent sandbox before copying)
- `sandvisor gui <subcommand> <sandbox-id-or-name> [options]` *(alias: `sandbox gui`)* `[Owner or Admin | maint-* Admin]`
  - GuestAgent-native multi-sandbox GUI inspection and automation over authenticated HvSocket while the user keeps working uninterrupted in host apps (zero host focus stealing, zero host cursor hijacking, zero RDP disconnect, zero host UAC for own sandboxes). Automatically arms a sliding 60-second background focus lease on every `gui` command. Every `gui` subcommand also accepts `--lease-ttl <30..3600>` to set how long automation keeps an ephemeral sandbox alive; pass `--background` on launch/start/attach for Frame-0 silent startup.
  - `gui status <sandbox>`: interactive session state (`active`/`locked`/`none`), session ID/type (`rail`/`desktop`/`console`), elevated helper status, DPI scale, virtual screen bounds, foreground window.
  - `gui windows <sandbox> [--all]`: list visible GUI windows (`hwnd`, `pid`, `processName`, `title`, `className`, `rect`, `minimized`, `foreground`, `zIndex`).
  - `gui window <focus|move|resize|minimize|maximize|restore|close> <sandbox> [--hwnd <hex-or-dec>] [--x N] [--y N] [--width N] [--height N]`: manage window state and geometry.
  - `gui launch <sandbox> (--exe <guest-path> | --file <guest-path>) [--args <str>] [--workdir <guest-path>] [--elevated]`: launch a GUI app, file, folder, or MSIX/UWP app inside the active interactive session (tracked in Session 0 job object and ETW telemetry).
  - `gui snapshot <sandbox> [--hwnd <id>] [--max-depth 1..16] [--max-nodes 1..1000] [--screenshot <host-path>] [--overwrite] [--annotate] [--format png|jpeg] [--quality 30..100] [--max-width 160..7680]`: capture a bounded UI Automation tree (`snapshotId` + `e1..eN` refs, auto-including owned/same-PID popups) and optional Set-of-Marks annotated screenshot.
  - `gui screenshot <sandbox> [-o|--output <host-path>] [--overwrite] [--hwnd <id>] [--window-union] [--rect x,y,w,h] [--max-width 160..7680] [--format png|jpeg] [--quality 30..100] [--annotate]`: capture window (`PrintWindow` with black-frame BitBlt fallback + popup compositing), region, window-union, or virtual screen; writes atomically to host disk in Medium-IL CLI with header/dimension validation (or inline base64 with `--json` when `-o` is omitted).
  - `gui click <sandbox> (--ref <eN> [--snapshot-id <id>] | --x N --y N) [--hwnd <id>] [--button left|right|middle] [--double] [--method auto|uia|input]`: invoke UIA pattern (`Invoke`/`Toggle`/`SelectionItem`/`ExpandCollapse`) or send DPI-aware virtual-desktop mouse click.
  - `gui drag <sandbox> --from-x N --from-y N --to-x N --to-y N [--hwnd <id>] [--button left|right|middle] [--duration-ms 50..5000]`: smooth interpolated mouse drag.
  - `gui scroll <sandbox> --delta N [--ref <eN> [--snapshot-id <id>] | --x N --y N] [--hwnd <id>] [--horizontal] [--method auto|uia|input]`: UIA `ScrollPattern` or mouse wheel scroll.
  - `gui type <sandbox> (<text> | --text <text>) [--ref <eN> [--snapshot-id <id>]] [--hwnd <id>] [--clear] [--enter] [--method auto|uia|unicode|paste] [--allow-clipboard-sync]`: type via UIA `ValuePattern`, `KEYEVENTF_UNICODE`, or guarded guest-local clipboard paste (blocked with Exit Code `6` `ClipboardPolicyConflict` when `ClipboardMode.Bidirectional` is active unless `--allow-clipboard-sync` is passed).
  - `gui key <sandbox> (<combo> | --key <combo>) [--hwnd <id>]`: send scancode-mapped key chords (`ctrl+s`, `alt+f4`, `ctrl+shift+esc`, `enter`, `f5`).
  - `gui wait <sandbox> [--window-title <substr>] [--name <substr>] [--automation-id <id>] [--hwnd <id>] [--timeout 1..300]`: non-blocking service-side polling until a matching window or UIA element appears (Exit Code `7` on timeout).
  - `gui uac <status|approve|deny> <sandbox> [--hwnd <hex-or-dec>]`: inspect or explicitly approve/deny an active guest Windows UAC (`consent.exe`) consent prompt inside the isolated sandbox via a one-shot privilege-purged `SYSTEM + UIAccess` worker (handles both `Default` and `Winlogon` desktops; refuses blind approval on credential/Windows Hello/admin-blocked prompts; pass `--hwnd` from `gui uac status` to prevent UAC-swap races).
- `sandvisor app list` `[Standard User]`
  - List the apps installed in software templates and how many instances run.
- `sandvisor app run <id-or-name> [--mode ephemeral|persistent] [--sandbox <id-or-name>] [--monitoring|--no-monitoring] [--no-attach]` `[Owner or Admin]`
  - Start a template app in a temporary or persistent sandbox, or in an existing persistent sandbox that contains the app.
  - Without `--mode` and `--sandbox`, the app opens in its own run mode (`ask` counts as temporary). When that mode is persistent, the first run creates a sandbox and saves it for the app, and later runs reuse it. Pass `--mode ephemeral` when a task needs a clean sandbox each time.
- `sandvisor choose [--mode ...] [--delivery ...] [--paths-file <file>] [path...]` `[Standard User]`
- `sandvisor launch cancel <operation-id>` `[Owner or Admin]`

## Sandboxes (`sandbox`)

- `sandvisor sandbox list [--running] [--lifecycle ephemeral|persistent]` `[Standard User]`
- `sandvisor sandbox get <id-or-name>` `[Owner or Admin]`
- `sandvisor sandbox create --name <name> [--template <id-or-name>] [config flags]` `[Standard User]`
  - Config flags: `--cpu <n>`, `--memory-mb <mb>`, `--overcommit`/`--no-overcommit`, `--cold-discard`/`--no-cold-discard`, `--gpu disabled|default|specific`, `--gpu-device <path>`, `--network ...`, `--vpn-adapter ...`, `--bridge-adapter ...`, `--clipboard ...`, `--audio`/`--no-audio`, `--mic`/`--no-mic`, `--printers`/`--no-printers`, `--com-ports`/`--no-com-ports`, `--monitoring`/`--no-monitoring`, `--api-hook`/`--no-api-hook`, `--border-color <#RRGGBB>`, `--pin`/`--no-pin`, `--add-share <ro|rw|copy>:<host-path>` (repeatable), `--confirm-drive-root-rw`
- `sandvisor sandbox update <id-or-name> [config flags + --remove-share <id-or-path>]` `[Owner or Admin]`
  - Live-only subset applies to running ephemeral (`eph-*`) sandboxes; non-live changes exit `6`.
- `sandvisor sandbox delete <id-or-name> [--keep-telemetry] [--yes]` `[Owner or Admin]`
- `sandvisor sandbox start <id-or-name> [--no-attach] [--background] [--network ...] [--vpn-adapter ...] [--bridge-adapter ...] [--api-hook|--no-api-hook]` `[Owner or Admin]`
- `sandvisor sandbox launch [<id-or-name> | <host-path>] [--sandbox <id-or-name>] [--mode ephemeral|persistent] [--template <id-or-name>] [--network ...] [--vpn-adapter ...] [--bridge-adapter ...] [--clipboard ...] [--gpu ...] [--gpu-device <path>] [--args <str>] [--monitoring|--no-monitoring] [--api-hook|--no-api-hook] [--no-attach] [--background]` `[Owner or Admin]`
- `sandvisor sandbox stop <id-or-name>` *(alias: `stop`)* `[Owner or Admin]`
- `sandvisor sandbox restart <id-or-name> [--no-attach] [--background]` *(alias: `restart`)* `[Owner or Admin]`
- `sandvisor sandbox save-state <id-or-name>` *(alias: `save-state`)* `[Owner or Admin]`
- `sandvisor sandbox compact <id-or-name>` `[Owner or Admin]`
- `sandvisor sandbox attach <id-or-name> [--background]` `[Owner or Admin]`
- `sandvisor sandbox share list <id-or-name>` `[Owner or Admin]`
- `sandvisor sandbox share add <id-or-name> --host <path> --mode ro|rw|copy [--guest <guest-path>] [--confirm-drive-root-rw]` `[Owner or Admin]`
- `sandvisor sandbox share remove <id-or-name> <share-id-or-host-path>` `[Owner or Admin]`
- `sandvisor sandbox share unmount <id-or-name> <share-id>` `[Owner or Admin]`
- `sandvisor sandbox exec ...` *(alias for `sandvisor exec ...`)* `[Owner or Admin | maint-* Admin]`
- `sandvisor sandbox cp ...` *(alias for `sandvisor cp ...`)* `[Owner or Admin | maint-* Admin]`
- `sandvisor sandbox gui ...` *(alias for `sandvisor gui ...`)* `[Owner or Admin | maint-* Admin]`
- `sandvisor sandbox job list <sandbox-id-or-name>` `[Owner or Admin | maint-* Admin]`
- `sandvisor sandbox job status <sandbox-id-or-name> <execution-id> [--output-encoding utf8|base64]` `[Owner or Admin | maint-* Admin]`
- `sandvisor sandbox job wait <sandbox-id-or-name> <execution-id> [--timeout <1..900>] [--output-encoding utf8|base64]` `[Owner or Admin | maint-* Admin]`
- `sandvisor sandbox job kill <sandbox-id-or-name> <execution-id>` `[Owner or Admin | maint-* Admin]`

## Snapshots (`snapshot`)

- `sandvisor snapshot list <sandbox-id-or-name>` `[Owner or Admin]`
- `sandvisor snapshot create <sandbox-id-or-name> [--name <name>]` `[Owner or Admin]`
- `sandvisor snapshot rollback <sandbox-id-or-name> <snapshot-id-or-name> [--yes]` `[Owner or Admin]`
- `sandvisor snapshot delete <sandbox-id-or-name> <snapshot-id-or-name> [--yes]` `[Owner or Admin]`

## Networking & VPN (`network`)

- `sandvisor network adapters` `[Standard User]`
- `sandvisor network vpn-adapters [--up-only]` `[Standard User]`
- `sandvisor network set <sandbox-id-or-name> --mode <mode> [--vpn-adapter ...] [--bridge-adapter ...]` `[Owner or Admin]`
- `sandvisor network acl list <sandbox-id-or-name>` `[Owner or Admin]`
- `sandvisor network acl add <sandbox-id-or-name> --address <ipv4-cidr-csv> --protocol <tcp|udp|both|icmp|any> [--ports <ports-or-star>] [--description <text>]` `[Owner or Admin]`
- `sandvisor network acl remove <sandbox-id-or-name> <rule-id>` `[Owner or Admin]`
- `sandvisor network acl clear <sandbox-id-or-name> [--yes]` `[Owner or Admin]`

## Behavior Telemetry & Forensics (`telemetry`)

- `sandvisor telemetry list [--archived | --running | --stopped]` `[Standard User]`
- `sandvisor telemetry summary <sandbox-id-or-name> [--include-graph] [--include-icons]` `[Owner or Admin]`
- `sandvisor telemetry query <sandbox-id-or-name> --tab processes|artifacts|files|registry|network|api|signals [--page N] [--page-size N] [--search text] [--filter field:op:value] [--logic and|or] [--sort col] [--desc] [--include-icons]` `[Owner or Admin]`
- `sandvisor telemetry api <sandbox-id-or-name> [--category <cat>] [--flagged] [--pid N] [--search text] [--page N] [--page-size N] [--filter field:op:value] [--logic and|or] [--sort col] [--desc]` `[Owner or Admin]`
- `sandvisor telemetry signals <sandbox-id-or-name> [--severity <sev> | --min-severity <sev>] [--pid N] [--search text] [--page N] [--page-size N]` `[Owner or Admin]`
- `sandvisor telemetry analysis <sandbox-id-or-name> [--boot-seq N]` `[Owner or Admin]`
  - Safety score (100 down to 0), verdict (`Safe`, `Suspicious`, `Malicious`, or `Unknown` while no score exists yet), findings with ATT&CK techniques, and score history.
- `sandvisor telemetry report <sandbox-id-or-name> [--generate] [--model <id-or-name>] [--boot-seq N]` `[Owner or Admin]`
  - Prints the stored analysis report. `--generate` creates a new one, and `--model` (only with `--generate`) selects a configured AI model.
- `sandvisor telemetry rules [list]` `[Standard User]`
- `sandvisor telemetry rules enable|disable <pack-id>` / `telemetry rules import <json-path> [--name <display-name>]` / `telemetry rules delete <pack-id>` `[Admin / UAC]`
- `sandvisor telemetry events <sandbox-id-or-name> [--after-seq N] [--include-icons]` `[Owner or Admin]`
- `sandvisor telemetry scan <sandbox-id-or-name>` `[Owner or Admin]`
- `sandvisor telemetry extract <sandbox-id-or-name> [--path <guest-path>...] [-o|--output <zip-path>]` `[Owner or Admin]`
  - Writes an encrypted ZIP, because the files may be live malware. The password is `infected`. `manifest.txt` in the ZIP lists every file and the ones that could not be exported.
- `sandvisor telemetry dump-memory <sandbox-id-or-name> --pid <guest-pid> [-o|--output <dmp-path>]` `[Owner or Admin]`
- `sandvisor telemetry export <sandbox-id-or-name>... [--format html|json|zip] [-o|--output <path>]` `[Owner or Admin]`
- `sandvisor telemetry rename <sandbox-id-or-name> <new-name>` *(archived history only)* `[Owner or Admin]`
- `sandvisor telemetry delete <sandbox-id-or-name>... [--yes]` `[Owner or Admin]`

## Software Templates (`template`) & Base Images (`image`)

- `sandvisor template list` / `template get <id-or-name>` / `template build-status` `[Standard User]`
- `sandvisor template create --name <name> --base-image <id-or-name> [--description <text>] [--wait]` `[Admin / UAC]`
- `sandvisor template build-cancel` `[Admin / UAC]`
- `sandvisor template clone <id-or-name> --name <new-name>` `[Admin / UAC]`
- `sandvisor template maintain <id-or-name> [--target <host-path>] [--no-attach]` `[Admin / UAC]`
- `sandvisor template seal <id-or-name>` `[Admin / UAC]`
- `sandvisor template delete <id-or-name> [--yes]` `[Admin / UAC]`
- `sandvisor image list` / `image get <id-or-name>` / `image build-status` `[Standard User]`
- `sandvisor image inspect-iso <host-iso-path>` `[Admin / UAC]`
- `sandvisor image build --iso <host-iso-path> --index <n> --name <name> [--wait]` `[Admin / UAC]`
- `sandvisor image delete <id-or-name> [--yes]` `[Admin / UAC]`

## Host, Settings, Activity, Diagnostics, Updates, Menu & Skills

- `sandvisor host doctor` *(returns exit `0` ready, `3` service unavailable, `6` prerequisites not ready; with `--json` still emits the structured doctor report on `stdout`)* / `host prerequisites` / `host gpus` / `host remediation-status` `[Standard User]`
- `sandvisor host remediate [--actions <csv>] [--wait]` `[Admin / UAC]`
- `sandvisor host restart --yes` `[Admin / UAC]`
- `sandvisor settings get [key]` `[Standard User]`
- `sandvisor settings set <key> <value> [--yes]` `[User keys: Standard User | Machine keys: Admin / UAC]`
  - Keys that affect automation and downloads: `keep-windows-in-background true|false`, `host-proxy-mode system|custom|direct`, `host-custom-proxy-url <url>` (host downloads only; never sandbox traffic).
  - Defaults for apps that the user has not changed: `app-launch-mode ask|ephemeral|persistent`, `app-reclick ask|focus|new`, `app-behavior-monitoring true|false`, `app-desktop-shortcut true|false`, `app-start-menu-shortcut true|false`, `app-isolation sandbox|separate`.
  - `app-network`, `app-vpn-adapter`, `app-bridge-adapter`, `app-clipboard`, `app-gpu`, and `app-border-color` take the same values as their `default-*` counterparts. Setting one switches `app-isolation` to `separate`.
- `sandvisor activity list [--after <id> | --before <id> [--before-ts <ms>]] [--limit <1..200>] [--category ...] [--severity ...]` `[Standard User]`
- `sandvisor activity clear [--yes]` `[Admin / UAC]`
- `sandvisor diagnostics export [output-path] [-o|--output <path>] [--offline] [--no-fallback]` *(alias: `export-diagnostics`)* `[Online: Admin / UAC | Offline: Standard User]`
- `sandvisor update status` / `update check [--channel stable|prerelease]` `[Standard User]`
- `sandvisor menu status` / `menu install` *(alias: `install-menu`)* / `menu uninstall [--all-users]` *(alias: `uninstall-menu`; `--all-users` requires local elevated terminal)*
- `sandvisor skill list|show|status|install|uninstall|export` *(plural alias: `skills`)* `[Standard User]`
