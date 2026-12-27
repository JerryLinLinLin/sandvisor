# Sandvisor open rule tool

Validate a selection of local UTF-8 JSON packs before using them in a monitored sandbox. Import and export create independent files. Replay evaluates an existing trace and never runs the programs or commands named in that trace. The tool leaves the service configuration untouched.

[Rule authoring guide](../../src/Sandvisor.Service/Detection/Rules/Sandvisor.OpenRules.md) | [Format and capabilities](FORMAT.md) | [Service integration](../../docs/behavior-detection.md) | [Noise controls](../../docs/behavior-noise-control.md)

## Try the examples

Run these commands in an ordinary PowerShell window from this directory. Use a new name for each output directory. If Source Link rejects a 64-character Git revision, append `-p:EnableSourceLink=false` to the publish command. This disables source links for that build only.

~~~powershell
dotnet publish .\Sandvisor.OpenRules.csproj -c Release -r win-x64
$tool = '.\bin\Release\net10.0-windows\win-x64\publish\Sandvisor.OpenRules.exe'
& $tool validate .\examples\starter.json
& $tool replay .\examples\starter.json .\examples\events.jsonl
~~~

Expect three hits in [the starter replay](examples/events.jsonl). Rows 3 and 7 belong to the same startup group. Row 6 completes a two-step rule. Row 5 describes the same rename from a different process and cannot complete that sequence.

Try the v2 examples with the same executable. Each pairing uses its own synthetic records.

| PowerShell command | What to inspect |
| --- | --- |
| `& $tool replay examples/correlation.json examples/correlation.jsonl` | Compare a distinct path threshold, a child launch, a verified file revision and a process tree. |
| `& $tool replay examples/activity-graph.json examples/activity-graph.jsonl` | `example.launch` correlates paths. `example.reports` joins two independently identified file revisions across parent and child. Compare the [expected evidence arrays](FORMAT.md#mixed-file-and-process-graphs). |
| `& $tool replay examples/file-rate.json examples/file-rate.jsonl` | Compare file rate tiers at the exact time limit. |

## Import, edit and export several packs

~~~powershell
$rules = '..\..\src\Sandvisor.Service\Detection\Rules'
$packs = @("$rules\Sandvisor.Community.json", "$rules\Sandvisor.System.json", "$rules\Sandvisor.Monitoring.json")
& $tool validate @packs
& $tool import @packs --to .\working
~~~

Edit a file in `working`. Check all selected packs together and export them to a new directory.

~~~powershell
$selection = (Get-ChildItem -LiteralPath .\working -Filter '*.json' -File | Sort-Object Name).FullName
& $tool validate @selection
& $tool replay @selection .\examples\reference.jsonl
& $tool export @selection --to .\ready
~~~

The three [default v2 packs](../../docs/behavior-detection.md#what-is-included) enable 219 of 233 rules. With all three selected, [the reference trace](examples/reference.jsonl) expects ten individual hits, partial coverage and exit code 3. The first row matches the recorded process name with or without an image path. Partial coverage begins on row 8, which omits a policy value. Its general write still appears. Row 9 includes a nonrestrictive value and row 10 includes the restrictive value. Check both the general and specific hits in row 10.

To check the optional [hook rules](FORMAT.md#hook-events) alongside the defaults, run `& $tool validate @packs "$rules\Sandvisor.Hooks.json"`. The fourth pack adds 71 enabled rules for a total of 290 enabled out of 304. The reference trace contains no hook observations, so adding this pack leaves its ten hits unchanged.

The tool reads at most four packs, each up to 1 MiB and 512 rules including disabled members. A rule ID must be unique across the entire selection, ignoring case. Group IDs are local to a pack. Two packs can use the same group label without sharing state. When replacing a default pack with an edited copy, select the replacement alone for that family.

Import and export both parse and validate the selection, then write normalized JSON with explicit defaults. Formatting and the order of alternatives can change. Rule order, disabled members, descriptions and matching behavior survive. Use distinct file names ending in `.json`. Use up to 128 characters including the extension. Start with an ASCII letter or digit. The remaining characters can include ASCII letters, digits, dots, underscores and hyphens. The profile name `engines.json` and device names such as `CON.json` are reserved. Output directories and their ancestors must be free of links and junctions. The parent directory must already exist. A selection is staged together and appears at the requested location only once every pack has been written. No existing output is replaced. For one file, use `import old.json new.json` or `export old.json new.json`. Review exported conditions for private strings before sharing. These examples use reference copies. Installing packs is a separate administrative action.

## Author a rule

[The starter file](examples/starter.json) contains three editable v1 rules. The [format reference](FORMAT.md#choose-a-rule-form) covers v2, both editor schemas and file and process graphs. A selection can contain both versions. Each pack needs at least one rule. Both versions support the following properties.

| Property | Meaning |
| --- | --- |
| `id`, `title` | A stable ID of up to 64 ASCII letters, digits, dots, underscores and hyphens starting with a letter or digit. The display title accepts up to 160 characters. |
| `description` | An optional single line of up to 240 characters. Explain the behavior and any uncertainty. |
| `group`, `groupTitle` | Set both to group related rules. Use the same spelling and title for every member. |
| `severity`, `enabled` | Defaults are `info` and `true`. Other severity labels are `suspicious` and `malicious`. |
| `event`, `where` | The event name and a nonempty set of conditions. All conditions must match. |
| `except` | A narrow exception. A matching or unresolved exception suppresses the hit. |
| `after`, `withinSeconds` | Require an earlier event with its own `event` and `where` in this time window. |
| `count`, `withinSeconds` | Use a threshold of 2–256 events in place of `after`. The rule fires when the count crosses the threshold. |

The `after` and `count` forms accept 1–86,400 seconds. They require the same process ID and process start key. Values never carry over from the previous event automatically. For a file shared across several steps or programs, see [activity graphs](FORMAT.md#mixed-file-and-process-graphs).

In v1, use one string or an array of alternatives per condition. Field names and operators are case sensitive. Plain fields use equality. Append `|equals`, `|startsWith`, `|endsWith` or `|contains` for explicit comparisons. String values use ordinal case-insensitive matching except for exact `name` on `object.observed`. Each condition block accepts up to 16 conditions and each condition up to 16 choices. A choice can contain up to 1,024 UTF-16 code units. Each v1 pack accepts up to 4,096 choices across all conditions. Version 2 keeps this shorthand and adds [nested expressions, patterns and numeric comparisons](FORMAT.md#expressions) with its own cost limits.

## Replay contract

Use one normalized JSON object per line in capture order. Each event requires `event`, `sequence`, `timestampUtc`, `processId`, `processStartKey` and `fields`. Use UTC timestamps ending in `Z` or `+00:00`. Positive operation numbers start at 1 and increase by one across event types, including `api.call`. A missing number clears pending sequences and counts before evaluating the current event. Replay reports partial coverage even if the first operation starts above 1. Process start snapshots may repeat with sequence zero. Each `api.signal` uses a separate, strictly increasing signal number. Neither advances the operation sequence.

Run a separate replay for each guest execution and collector epoch. Every field value, including a port, is a string. Omit unavailable fields. The base events below permit `process`. The [hook events](FORMAT.md#hook-events) accept only normalized identifiers and status labels.

For a process relationship, supply `parentProcessId` and `parentProcessStartKey` on the start. For strict revision matching supply both `artifactId` and `artifactVersion` where verified. These numeric properties belong alongside `fields`. See [extended event fields](FORMAT.md#fields-and-collection) for v2 additions such as `sizeBytes`, which belongs inside `fields` as a string.

| Base event | Other fields |
| --- | --- |
| `process.start` | `imagePath`, `commandLine` |
| `file.read`, `file.write`, `file.create`, `file.delete` | `path` |
| `file.rename` | `path`, `oldPath` |
| `registry.set` | `key`, `value`, `data` when a preview is available |
| `registry.delete` | `key`, `value` |
| `registry.createKey`, `registry.deleteKey` | `key` |
| `network.observe` | `protocol`, `endpoint`, `port`, `domain` |
| `object.create`, `object.observed` | `kind`, `name`. Replay only. Observing an object does not establish creation. |

A read or write observation alone cannot establish success. The conditional count warns about dependencies such as registry previews, file reads, direct event-log deletion, lineage or specific file identities. Other fields can also be missing. A known gap is a separate line containing `{"gap":true}`. Gaps clear pending correlations in every session. Missing evidence can withhold one finding while allowing unrelated rules to match.

Replay writes JSON lines to standard output. A single pack produces individual hits. With multiple packs, each line contains the one-based `source` position in the command and a `hit` object. The tool keeps one independent session per source. Diagnostics and counts go to standard error. Input is limited to 16 MiB, 32,768 lines and 64 KiB per line. Output is buffered up to 8 MiB so malformed trailing input cannot publish preceding hits. Exit codes are 0 for success, 1 for rejected input or file errors, 2 for incorrect usage and 3 for partial replay. Keep the hits from a partial replay and investigate the missing evidence.

For a process tree, `graphProcessStartKeys` follows node order. A mixed graph returns `activityProcessStartKeys` and `activitySequences` in action order, with `artifactBinding` set to `path` or `version`. A zero sequence identifies a process snapshot. The service's grouped summary retains a representative witness. Replay prints each member hit independently of the service's optional repeat marking.

Run `.\Test-OpenRules.ps1 -Tool $tool` in PowerShell 7.4 or later to exercise selection, export, import, duplicate handling, replay and overwrite protection.
