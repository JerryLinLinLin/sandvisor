using Sandvisor.Core.Skills;

namespace Sandvisor.Cli.Commands;

internal static class HelpCommand
{
    public static int PrintHelp(TextWriter stdout, string? topic = null)
    {
        if (string.IsNullOrWhiteSpace(topic))
        {
            PrintRootHelp(stdout);
            return 0;
        }

        string normalized = topic.Trim().ToLowerInvariant();
        switch (normalized)
        {
            case "run":
                stdout.WriteLine("Usage: sandvisor run [options] [path...]");
                stdout.WriteLine("Privilege: [Owner or Admin]");
                stdout.WriteLine();
                stdout.WriteLine("Launch file(s), folder(s), or an existing sandbox inside a Windows 11 Hyper-V sandbox.");
                stdout.WriteLine();
                stdout.WriteLine("Options:");
                stdout.WriteLine("  --mode <ephemeral|persistent>                 Lifecycle mode (default: ephemeral)");
                stdout.WriteLine("  --delivery <auto|copy|map-ro|map-rw>          Default delivery mode (default: auto)");
                stdout.WriteLine("  --target <mode>:<host-path>                   Per-item delivery mode (repeatable; merges with positionals)");
                stdout.WriteLine("  --sandbox <id-or-name>                        Launch into an existing sandbox (paths optional)");
                stdout.WriteLine("  --template <id-or-name>                       Software template for new sandbox");
                stdout.WriteLine("  --network <air-gapped|internet-only|standard-nat|transparent|vpn-tunnel>");
                stdout.WriteLine("  --vpn-adapter <name-or-id>                    Host VPN TUN adapter (implies vpn-tunnel)");
                stdout.WriteLine("  --bridge-adapter <name>                       Physical adapter (requires transparent)");
                stdout.WriteLine("  --clipboard <disabled|host-to-guest|bidirectional>");
                stdout.WriteLine("  --monitoring | --no-monitoring                Override kernel ETW behavior monitoring");
                stdout.WriteLine("  --api-hook | --no-api-hook                    Override opt-in user-mode deep API tracing");
                stdout.WriteLine("  --gpu <disabled|default|specific>             Override opt-in GPU-PV mode");
                stdout.WriteLine("  --gpu-device <interface-path>                 Required when --gpu specific");
                stdout.WriteLine("  --args <string>                               Arguments passed to target executable");
                stdout.WriteLine("  --force                                       Override host-installed executable warning");
                stdout.WriteLine("  --confirm-drive-root-rw                       Confirm read-write mapping of a non-system drive root");
                stdout.WriteLine("  --restart-for-plan9                           Allow restarting persistent/saved sandbox for folder mapping");
                stdout.WriteLine("  --paths-file <file>                           Read and consume UTF-8 target paths file");
                stdout.WriteLine("  --operation-id <id>                           Operation ID for cancellation tracking");
                stdout.WriteLine("  --no-attach                                   Boot VM & stage files without attaching RAIL display (allows empty targets)");
                stdout.WriteLine("  --background                                  Attach RAIL display silently in background without taking host focus");
                stdout.WriteLine("  --open-ui-on-warning                          Open desktop Launch Options on host-installed warning");
                stdout.WriteLine();
                stdout.WriteLine("Examples:");
                stdout.WriteLine("  sandvisor run --mode ephemeral --monitoring C:\\Downloads\\sample.exe");
                stdout.WriteLine("  sandvisor run --mode ephemeral --no-attach --json");
                stdout.WriteLine("  sandvisor run --network air-gapped --clipboard host-to-guest C:\\Docs\\file.xlsx");
                stdout.WriteLine("  sandvisor run --target map-ro:C:\\Repos\\demo --target copy:C:\\Tools\\test.ps1 --json");
                return 0;

            case "exec":
                stdout.WriteLine("Usage: sandvisor exec <sandbox-id-or-name> [options] -- <command> [args...]");
                stdout.WriteLine("       sandvisor exec --ephemeral [launch-options] [options] -- <command> [args...]");
                stdout.WriteLine("Alias: sandvisor sandbox exec ...");
                stdout.WriteLine("Privilege: [Owner or Admin] (maint-* sessions: [Admin / UAC])");
                stdout.WriteLine();
                stdout.WriteLine("Execute a command headlessly inside a Windows 11 sandbox without requiring GUI/RDP.");
                stdout.WriteLine();
                stdout.WriteLine("Options:");
                stdout.WriteLine("  -s, --shell <cmd|powershell|pwsh>             Wrap command in cmd.exe, Windows PowerShell, or PowerShell 7");
                stdout.WriteLine("  -w, --workdir <guest-path>                    Working directory inside the sandbox (default: guest user profile)");
                stdout.WriteLine("  -e, --env <KEY=VALUE>                         Set or override guest environment variable (repeatable)");
                stdout.WriteLine("  --elevated                                    Run with elevated High-Integrity token inside the sandbox (guest-only)");
                stdout.WriteLine("  --stdin | --no-stdin                          Control stdin forwarding (auto-enabled when piped; EOF on TTY)");
                stdout.WriteLine("  --timeout <seconds>                           Execution timeout (default: 120s foreground; none for --detach)");
                stdout.WriteLine("  --max-output-kb <1..8192>                     Max captured KB per stream in --json or --detach (default: 1024 / 512)");
                stdout.WriteLine("  --output-encoding <utf8|base64>               Output encoding in --json mode only (default: utf8)");
                stdout.WriteLine("  --start                                       Headlessly start a stopped/saved persistent sandbox before executing");
                stdout.WriteLine("  --detach                                      Start command in background and return executionId immediately");
                stdout.WriteLine();
                stdout.WriteLine("One-Shot Ephemeral Options:");
                stdout.WriteLine("  --ephemeral                                   Boot a clean ephemeral sandbox, run command, then auto-destroy");
                stdout.WriteLine("  --template <id-or-name>                       Template for --ephemeral sandbox");
                stdout.WriteLine("  --network <mode>                              Network mode for --ephemeral sandbox");
                stdout.WriteLine("  --target <mode>:<host-path>                   Stage host file/folder into --ephemeral sandbox (repeatable)");
                stdout.WriteLine("  --monitoring | --no-monitoring                Override ETW behavior monitoring for --ephemeral sandbox");
                stdout.WriteLine("  --api-hook | --no-api-hook                    Override deep API tracing for --ephemeral sandbox");
                stdout.WriteLine("  --keep                                        Keep --ephemeral sandbox running after command finishes");
                stdout.WriteLine();
                stdout.WriteLine("Examples:");
                stdout.WriteLine("  sandvisor exec Dev-Box -- python --version");
                stdout.WriteLine("  sandvisor exec Dev-Box --shell powershell --json -- \"Get-Process | Select-Object -First 5\"");
                stdout.WriteLine("  sandvisor exec --ephemeral --network air-gapped --json -- cmd /c \"echo hello\"");
                stdout.WriteLine("  sandvisor exec Dev-Box --detach --json -- python server.py");
                return 0;

            case "cp":
                stdout.WriteLine("Usage: sandvisor cp <host-path> <sandbox-id-or-name>:<guest-path> [--overwrite] [--max-mb <mb>] [--start]");
                stdout.WriteLine("       sandvisor cp <sandbox-id-or-name>:<guest-path> <host-path> [--overwrite] [--max-mb <mb>] [--start]");
                stdout.WriteLine("Alias: sandvisor sandbox cp ...");
                stdout.WriteLine("Privilege: [Owner or Admin] (maint-* sessions: [Admin / UAC])");
                stdout.WriteLine();
                stdout.WriteLine("Copy a file or directory between the host and a running sandbox over the authenticated control channel.");
                stdout.WriteLine();
                stdout.WriteLine("Options:");
                stdout.WriteLine("  --overwrite                                   Overwrite existing destination files");
                stdout.WriteLine("  --max-mb <1..2048>                            Max total transfer size in MB (default: 256)");
                stdout.WriteLine("  --start                                       Headlessly start a stopped/saved persistent sandbox before copying");
                stdout.WriteLine();
                stdout.WriteLine("Examples:");
                stdout.WriteLine("  sandvisor cp .\\script.py Dev-Box:work\\script.py");
                stdout.WriteLine("  sandvisor cp Dev-Box:C:\\Users\\admin\\out.json .\\out.json --overwrite --json");
                return 0;

            case "gui":
                stdout.WriteLine("Usage: sandvisor gui <subcommand> <sandbox-id-or-name> [options]");
                stdout.WriteLine("Alias: sandvisor sandbox gui ...");
                stdout.WriteLine("Privilege: [Owner or Admin] (maint-* sessions: [Admin / UAC])");
                stdout.WriteLine();
                stdout.WriteLine("Inspect and automate GUI applications running inside one or more interactive Windows 11 sandboxes.");
                stdout.WriteLine("Works simultaneously across multiple sandboxes in the background without stealing host foreground focus.");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  status <sandbox>                              Inspect interactive GUI session state, DPI, and foreground window");
                stdout.WriteLine("  windows <sandbox> [--all]                     List visible GUI windows (hwnd, pid, title, rect, zIndex)");
                stdout.WriteLine("  window <focus|move|resize|minimize|maximize|restore|close> <sandbox> [--hwnd <id>] [--x N] [--y N] [--width N] [--height N]");
                stdout.WriteLine("  launch <sandbox> (--exe <path> | --file <path>) [--args <str>] [--workdir <dir>] [--elevated]");
                stdout.WriteLine("  snapshot <sandbox> [--hwnd <id>] [--max-depth 1..16] [--max-nodes 1..1000] [--screenshot <host-path>] [--overwrite] [--annotate]");
                stdout.WriteLine("  screenshot <sandbox> [-o <host-path>] [--overwrite] [--hwnd <id>] [--window-union] [--rect x,y,w,h] [--max-width N] [--format png|jpeg] [--quality 30..100] [--annotate]");
                stdout.WriteLine("  click <sandbox> (--ref <eN> [--snapshot-id <id>] | --x N --y N) [--hwnd <id>] [--button left|right|middle] [--double] [--method auto|uia|input]");
                stdout.WriteLine("  drag <sandbox> --from-x N --from-y N --to-x N --to-y N [--hwnd <id>] [--button left|right|middle] [--duration-ms 50..5000]");
                stdout.WriteLine("  scroll <sandbox> --delta N [--ref <eN> [--snapshot-id <id>] | --x N --y N] [--hwnd <id>] [--horizontal] [--method auto|uia|input]");
                stdout.WriteLine("  type <sandbox> (<text> | --text <text>) [--ref <eN> [--snapshot-id <id>]] [--hwnd <id>] [--clear] [--enter] [--method auto|uia|unicode|paste] [--allow-clipboard-sync]");
                stdout.WriteLine("  key <sandbox> (<combo> | --key <combo>) [--hwnd <id>]");
                stdout.WriteLine("  wait <sandbox> [--window-title <substr>] [--name <substr>] [--automation-id <id>] [--hwnd <id>] [--timeout 1..300]");
                stdout.WriteLine("  uac <status|approve|deny> <sandbox> [--hwnd <id>]");
                stdout.WriteLine();
                stdout.WriteLine("Examples:");
                stdout.WriteLine("  sandvisor gui status Dev-Box --json");
                stdout.WriteLine("  sandvisor gui snapshot Dev-Box --annotate --screenshot .\\ui.png --overwrite --json");
                stdout.WriteLine("  sandvisor gui click Dev-Box --ref e12 --snapshot-id snap-1 --json");
                stdout.WriteLine("  sandvisor gui type Dev-Box --ref e14 --clear --enter --text \"hello\" --json");
                stdout.WriteLine("  sandvisor gui wait Dev-Box --window-title \"Save As\" --timeout 20 --json");
                stdout.WriteLine("  sandvisor gui uac status Dev-Box --json");
                stdout.WriteLine("  sandvisor gui uac approve Dev-Box --hwnd 0x1234 --json");
                return 0;

            case "app":
                stdout.WriteLine("Usage: sandvisor app <list|run> [options]");
                stdout.WriteLine("Privilege: [Owner or Admin] (list: [Standard User])");
                stdout.WriteLine();
                stdout.WriteLine("List and launch Sandvisor Apps installed inside sealed software templates.");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  list                                          List launcher apps and running instance counts");
                stdout.WriteLine("  run <id-or-name> [options]                    Launch an app in a temporary or persistent sandbox");
                stdout.WriteLine();
                stdout.WriteLine("Run Options:");
                stdout.WriteLine("  --mode <ephemeral|persistent>                 Override lifecycle mode");
                stdout.WriteLine("  --sandbox <id-or-name>                        Launch into an existing compatible persistent sandbox");
                stdout.WriteLine("  --monitoring | --no-monitoring                Override behavior monitoring (default: off for apps)");
                stdout.WriteLine("  --no-attach                                   Boot VM and launch app without attaching RAIL display");
                return 0;

            case "choose":
                stdout.WriteLine("Usage: sandvisor choose [--mode ephemeral|persistent] [--delivery auto|copy|map-ro|map-rw] [--paths-file <file>] [path...]");
                stdout.WriteLine("Privilege: [Standard User]");
                stdout.WriteLine("Open target path(s) in the desktop Sandvisor Launch Options dialog.");
                return 0;

            case "launch":
                stdout.WriteLine("Usage: sandvisor launch cancel <operation-id>");
                stdout.WriteLine("Privilege: [Owner or Admin]");
                stdout.WriteLine("Cancel an in-flight file or directory copy launch operation.");
                return 0;

            case "sandbox":
            case "stop":
            case "restart":
            case "save-state":
                stdout.WriteLine("Usage: sandvisor sandbox <subcommand> [options]");
                stdout.WriteLine("Privilege: [Owner or Admin] (list: [Standard User])");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  list [--running] [--lifecycle ephemeral|persistent]");
                stdout.WriteLine("  get <id-or-name>");
                stdout.WriteLine("  create --name <name> [--template <id-or-name>] [config flags]");
                stdout.WriteLine("  update <id-or-name> [config flags] [--remove-share <id-or-path>]");
                stdout.WriteLine("  delete <id-or-name> [--keep-telemetry] [--yes]");
                stdout.WriteLine("  start <id-or-name> [--no-attach] [--background] [--network ...] [--vpn-adapter ...] [--bridge-adapter ...] [--api-hook|--no-api-hook]");
                stdout.WriteLine("  launch [--template <id-or-name>] [--network ...] [--monitoring|--no-monitoring] [--api-hook|--no-api-hook] [--no-attach] [--background] [path...]");
                stdout.WriteLine("  stop <id-or-name>                             (alias: sandvisor stop)");
                stdout.WriteLine("  restart <id-or-name> [--no-attach] [--background]  (alias: sandvisor restart)");
                stdout.WriteLine("  save-state <id-or-name>                       (alias: sandvisor save-state)");
                stdout.WriteLine("  compact <id-or-name>");
                stdout.WriteLine("  attach <id-or-name> [--background]");
                stdout.WriteLine("  share list|add|remove|unmount <id-or-name> ...");
                stdout.WriteLine("  exec <id-or-name> [options] -- <command> ...  (alias: sandvisor exec)");
                stdout.WriteLine("  cp <src> <dst> [options]                      (alias: sandvisor cp)");
                stdout.WriteLine("  gui <subcommand> <id-or-name> [options]       (alias: sandvisor gui)");
                stdout.WriteLine("  job list|status|wait|kill <id-or-name> [execution-id]");
                stdout.WriteLine();
                stdout.WriteLine("Config flags (create / update):");
                stdout.WriteLine("  --cpu <n>  --memory-mb <mb>  --overcommit|--no-overcommit  --cold-discard|--no-cold-discard");
                stdout.WriteLine("  --gpu <disabled|default|specific>  --gpu-device <path>");
                stdout.WriteLine("  --network <mode>  --vpn-adapter <name-or-id>  --bridge-adapter <name>");
                stdout.WriteLine("  --clipboard <mode>  --audio|--no-audio  --mic|--no-mic  --printers|--no-printers  --com-ports|--no-com-ports");
                stdout.WriteLine("  --monitoring|--no-monitoring  --api-hook|--no-api-hook  --border-color <#RRGGBB>  --pin|--no-pin");
                stdout.WriteLine("  --add-share <ro|rw|copy>:<host-path> (repeatable)  --confirm-drive-root-rw");
                return 0;

            case "snapshot":
                stdout.WriteLine("Usage: sandvisor snapshot <list|create|rollback|delete> ...");
                stdout.WriteLine("Privilege: [Owner or Admin]");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  list <sandbox-id-or-name>");
                stdout.WriteLine("  create <sandbox-id-or-name> [--name <name>]");
                stdout.WriteLine("  rollback <sandbox-id-or-name> <snapshot-id-or-name> [--yes]");
                stdout.WriteLine("  delete <sandbox-id-or-name> <snapshot-id-or-name> [--yes]");
                return 0;

            case "network":
                stdout.WriteLine("Usage: sandvisor network <adapters|vpn-adapters|set|acl> ...");
                stdout.WriteLine("Privilege: adapters/vpn-adapters: [Standard User]; set/acl: [Owner or Admin]");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  adapters");
                stdout.WriteLine("  vpn-adapters [--up-only]");
                stdout.WriteLine("  set <sandbox-id-or-name> --mode <mode> [--vpn-adapter <name-or-id>] [--bridge-adapter <name>]");
                stdout.WriteLine("  acl list <sandbox-id-or-name>");
                stdout.WriteLine("  acl add <sandbox-id-or-name> --address <ipv4-cidr-csv> --protocol <tcp|udp|both|icmp|any> [--ports <ports|*>] [--description <text>]");
                stdout.WriteLine("  acl remove <sandbox-id-or-name> <rule-id>");
                stdout.WriteLine("  acl clear <sandbox-id-or-name> [--yes]");
                return 0;

            case "telemetry":
                stdout.WriteLine("Usage: sandvisor telemetry <list|summary|inspect-network|query|api|signals|analysis|report|rules|events|scan|extract|dump-memory|rename|delete|export> ...");
                stdout.WriteLine("Privilege: [Owner or Admin] (rules mutations: [Admin / UAC])");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  list [--archived | --running | --stopped]");
                stdout.WriteLine("  summary <sandbox-id-or-name> [--include-graph] [--include-icons]");
                stdout.WriteLine("  inspect-network <capture.pcap> --guest-ip <address> [--eve <eve.json>] [--events <events.json> --same-boot] [--loss]");
                stdout.WriteLine("    Offline only. Supply events from one boot with aligned clocks. Mark loss or uncertainty with --loss.");
                stdout.WriteLine("  query <sandbox-id-or-name> --tab <processes|artifacts|files|registry|network|api|signals> [--page N] [--page-size N] [--search text] [--filter field:op:value] [--logic and|or] [--sort col] [--desc] [--include-icons]");
                stdout.WriteLine("  api <sandbox-id-or-name> [--category <cat>] [--flagged] [--pid N] [--search text] [--page N] [--page-size N]");
                stdout.WriteLine("  signals <sandbox-id-or-name> [--severity <sev>] [--pid N] [--page N] [--page-size N] [--search text]");
                stdout.WriteLine("  analysis <sandbox-id-or-name> [--boot-seq N]");
                stdout.WriteLine("  report <sandbox-id-or-name> [--generate] [--model <id-or-name>] [--boot-seq N]");
                stdout.WriteLine("  rules [list | enable <pack-id> | disable <pack-id> | import <json-path> [--name <name>] | delete <pack-id>]");
                stdout.WriteLine("  events <sandbox-id-or-name> [--after-seq N] [--include-icons]");
                stdout.WriteLine("  scan <sandbox-id-or-name>");
                stdout.WriteLine("  extract <sandbox-id-or-name> [--path <guest-path>...] [-o|--output <zip-path>]");
                stdout.WriteLine("  dump-memory <sandbox-id-or-name> --pid <guest-pid> [-o|--output <dmp-path>]");
                stdout.WriteLine("  rename <sandbox-id-or-name> <new-name>");
                stdout.WriteLine("  delete <sandbox-id-or-name>... [--yes]");
                stdout.WriteLine("  export <sandbox-id-or-name>... [--format html|json|zip] [-o|--output <path>]");
                return 0;

            case "template":
                stdout.WriteLine("Usage: sandvisor template <list|get|create|build-status|build-cancel|clone|maintain|seal|delete> ...");
                stdout.WriteLine("Privilege: list/get/build-status: [Standard User]; mutations: [Admin / UAC]");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  list");
                stdout.WriteLine("  get <id-or-name>");
                stdout.WriteLine("  create --name <name> --base-image <id-or-name> [--description <text>] [--wait]");
                stdout.WriteLine("  build-status");
                stdout.WriteLine("  build-cancel");
                stdout.WriteLine("  clone <id-or-name> --name <new-name>");
                stdout.WriteLine("  maintain <id-or-name> [--target <host-installer-path>] [--no-attach]");
                stdout.WriteLine("  seal <id-or-name>");
                stdout.WriteLine("  delete <id-or-name> [--yes]");
                return 0;

            case "image":
                stdout.WriteLine("Usage: sandvisor image <list|get|inspect-iso|build|build-status|delete> ...");
                stdout.WriteLine("Privilege: list/get/build-status: [Standard User]; mutations/inspect: [Admin / UAC]");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  list");
                stdout.WriteLine("  get <id-or-name>");
                stdout.WriteLine("  inspect-iso <host-iso-path>");
                stdout.WriteLine("  build --iso <host-iso-path> --index <edition-index> --name <name> [--wait]");
                stdout.WriteLine("  build-status");
                stdout.WriteLine("  delete <id-or-name> [--yes]");
                return 0;

            case "host":
                stdout.WriteLine("Usage: sandvisor host <doctor|prerequisites|gpus|remediate|remediation-status|restart> ...");
                stdout.WriteLine("Privilege: doctor/prerequisites/gpus/remediation-status: [Standard User]; remediate/restart: [Admin / UAC]");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  doctor");
                stdout.WriteLine("  prerequisites");
                stdout.WriteLine("  gpus");
                stdout.WriteLine("  remediate [--actions <csv>] [--wait]");
                stdout.WriteLine("  remediation-status");
                stdout.WriteLine("  restart --yes");
                return 0;

            case "settings":
                stdout.WriteLine("Usage: sandvisor settings <get|set> ...");
                stdout.WriteLine("Privilege: get & user keys: [Standard User]; machine-wide keys: [Admin / UAC]");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  get [key]");
                stdout.WriteLine("  set <key> <value> [--yes]");
                return 0;

            case "activity":
                stdout.WriteLine("Usage: sandvisor activity <list|clear> ...");
                stdout.WriteLine("Privilege: list: [Standard User]; clear: [Admin / UAC]");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  list [--after <id> | --before <id> [--before-ts <ms>]] [--limit <1..200>] [--category <cat>] [--severity <sev>]");
                stdout.WriteLine("  clear [--yes]");
                return 0;

            case "diagnostics":
            case "export-diagnostics":
                stdout.WriteLine("Usage: sandvisor diagnostics export [output-path] [-o|--output <path>] [--offline] [--no-fallback]");
                stdout.WriteLine("Alias: sandvisor export-diagnostics [output-path] [-o|--output <path>] [--offline] [--no-fallback]");
                stdout.WriteLine("Privilege: online: [Admin / UAC]; offline: [Standard User]");
                return 0;

            case "update":
                stdout.WriteLine("Usage: sandvisor update <status|check> ...");
                stdout.WriteLine("Privilege: [Standard User]");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  status");
                stdout.WriteLine("  check [--channel stable|prerelease]");
                return 0;

            case "menu":
            case "install-menu":
            case "uninstall-menu":
                stdout.WriteLine("Usage: sandvisor menu <status|install|uninstall [--all-users]>");
                stdout.WriteLine("Aliases: sandvisor install-menu | sandvisor uninstall-menu [--all-users]");
                stdout.WriteLine("Privilege: current-user: [Standard User]; --all-users: [Local Elevated Terminal]");
                return 0;

            case "skill":
            case "skills":
                stdout.WriteLine("Usage: sandvisor skill <list|show|status|install|uninstall|export> [options]");
                stdout.WriteLine("Alias: sandvisor skills ...");
                stdout.WriteLine("Privilege: [Standard User]");
                stdout.WriteLine();
                stdout.WriteLine("Subcommands:");
                stdout.WriteLine("  list                                          List embedded AI agent skills & references");
                stdout.WriteLine("  show [name] [--ref <ref-name>] [--bundle]     Print SKILL.md (or reference) to stdout");
                stdout.WriteLine("  status [--scope global|project|all] [--project-dir <dir>]");
                stdout.WriteLine("  install [--agent <id>...] [--detected] [--all] [--dir <parent-dir>] [--scope global|project] [--project-dir <dir>] [--force] [--dry-run] [--yes]");
                stdout.WriteLine("  uninstall [--agent <id>...] [--all] [--dir <parent-dir>] [--scope global|project] [--project-dir <dir>] [--force] [--dry-run]");
                stdout.WriteLine("  export --dir <parent-dir> [--force]");
                stdout.WriteLine();
                string harnessList = string.Join(", ", HarnessRegistry.All.Select(static h => h.Id));
                stdout.WriteLine($"Supported harnesses (--agent): {harnessList}");
                return 0;

            case "status":
                stdout.WriteLine("Usage: sandvisor status");
                stdout.WriteLine("Privilege: [Standard User | Admin sees all users]");
                stdout.WriteLine("Display Sandvisor service status, warm standby readiness, running sandboxes, and resource counts.");
                return 0;

            case "version":
                stdout.WriteLine("Usage: sandvisor version [--check-service]");
                stdout.WriteLine("Privilege: [Standard User]");
                stdout.WriteLine("Display CLI, runtime, OS, and optional SandvisorService version information.");
                return 0;

            default:
                PrintRootHelp(stdout);
                return 0;
        }
    }

    private static void PrintRootHelp(TextWriter stdout)
    {
        stdout.WriteLine("Sandvisor CLI — Windows 11 Hardware-Isolated Sandbox Control");
        stdout.WriteLine();
        stdout.WriteLine("Usage:");
        stdout.WriteLine("  sandvisor <command> [subcommand] [options]");
        stdout.WriteLine();
        stdout.WriteLine("Core Commands:");
        stdout.WriteLine("  status                 Show service health, warm standby, running sandboxes, and counts");
        stdout.WriteLine("  version                Show CLI, runtime, OS, and optional service version");
        stdout.WriteLine("  run                    Launch file(s), folder(s), or an existing/headless sandbox");
        stdout.WriteLine("  exec                   Execute a command headlessly inside a sandbox (no GUI required)");
        stdout.WriteLine("  cp                     Copy files or directories between host and sandbox");
        stdout.WriteLine("  gui                    Inspect and automate GUI applications inside running sandboxes");
        stdout.WriteLine("  app                    List and launch Sandvisor Apps installed in sealed templates");
        stdout.WriteLine("  choose                 Open target(s) in the desktop Launch Options dialog");
        stdout.WriteLine("  launch                 Manage in-flight launch operations (cancel)");
        stdout.WriteLine();
        stdout.WriteLine("Management Commands:");
        stdout.WriteLine("  sandbox                Manage sandboxes (list, get, create, update, delete, start, stop, restart, save-state, compact, attach, share, exec, cp, gui, job)");
        stdout.WriteLine("  snapshot               Manage persistent sandbox snapshots (list, create, rollback, delete)");
        stdout.WriteLine("  network                Inspect host/VPN adapters and manage sandbox network & NAT ACLs");
        stdout.WriteLine("  telemetry              Inspect behavior telemetry, detection analysis, reports, rules, disk scans, Artifacts, and memory dumps");
        stdout.WriteLine("  template               Manage software templates (list, get, create, clone, maintain, seal, delete)");
        stdout.WriteLine("  image                  Manage Windows 11 base images (list, get, inspect-iso, build, delete)");
        stdout.WriteLine("  host                   Check prerequisites, GPUs, doctor report, remediation, and restart");
        stdout.WriteLine("  settings               Inspect and update global Sandvisor settings");
        stdout.WriteLine("  activity               View or clear the Sandvisor activity log");
        stdout.WriteLine("  diagnostics            Export redacted support diagnostic bundles");
        stdout.WriteLine("  update                 Check update status and release manifests");
        stdout.WriteLine("  menu                   Manage the Windows 11 File Explorer modern context menu");
        stdout.WriteLine("  skill                  Show, export, or install AI agent skills (Claude, Cursor, Codex, Copilot, Antigravity, Gemini, OpenCode, Devin, OpenClaw, etc.)");
        stdout.WriteLine();
        stdout.WriteLine("Compatible Shorthand Aliases:");
        stdout.WriteLine("  sandvisor stop <sandbox-id>");
        stdout.WriteLine("  sandvisor save-state <sandbox-id>");
        stdout.WriteLine("  sandvisor restart <sandbox-id>");
        stdout.WriteLine("  sandvisor export-diagnostics [output-path]");
        stdout.WriteLine("  sandvisor install-menu");
        stdout.WriteLine("  sandvisor uninstall-menu [--all-users]");
        stdout.WriteLine();
        stdout.WriteLine("Global Options:");
        stdout.WriteLine("  --json                 Structured JSON output on stdout, JSON errors on stderr");
        stdout.WriteLine("  -q, --quiet            Minimal output (IDs or output paths only)");
        stdout.WriteLine("  --no-color             Disable colored output (also honors NO_COLOR)");
        stdout.WriteLine("  --elevate              Allow interactive Windows UAC elevation prompt even when piped");
        stdout.WriteLine("  --no-elevate           Never request UAC; exit 5 immediately when elevation is required");
        stdout.WriteLine("  --non-interactive      Disable all prompts and UAC requests");
        stdout.WriteLine("  --timeout <seconds>    Override IPC / --wait timeout");
        stdout.WriteLine("  -h, --help             Show help for any command");
        stdout.WriteLine("  -V, --version          Show CLI version");
        stdout.WriteLine();
        stdout.WriteLine("Exit Codes: 0=Success, 1=Error, 2=Usage, 3=ServiceUnavailable, 4=NotFound, 5=AccessDenied/Elevation, 6=PreconditionFailed, 7=Timeout, 130=Canceled");
        stdout.WriteLine("AI Agents: run 'sandvisor skill show' for complete usage & safety guidelines, or pass --json on any command.");
    }
}
