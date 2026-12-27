# Open rule format and compatibility

Start with [a small v1 pack](examples/starter.json) or [a v2 pack with multiple steps](examples/correlation.json). The [bundled packs](../../src/Sandvisor.Service/Detection/Rules/Sandvisor.OpenRules.md) use v2. The service accepts v1 and v2 together. The selection file `engines.json` keeps its own version 1. [Repeat marking](../../docs/behavior-noise-control.md) is a service option independent of rule syntax.

## Choose a rule form

| What do you need to establish? | Rule form | Evidence boundary |
| --- | --- | --- |
| A literal match, prefix, suffix or substring | `where` and optional `except` in either version | A missing field can leave either condition unresolved. |
| Wildcards, regular expressions, nested AND, OR or NOT, explicit case selection or numeric comparison | [v2 expressions](#expressions) | Numeric comparisons accept only supported numeric fields. |
| Repeated behavior within a time window | `count` with `withinSeconds` in either version. Add `distinctBy` in v2. | Counts apply to one process generation and the observations delivered. |
| One event must precede a second | `after` with `withinSeconds` in either version | Both observations need the same process generation. |
| Several ordered actions, possibly across processes | [v2 `sequence`](#process-trees-and-sequences) | Use process relations between adjacent steps. `sameArtifact` requires a verified file ID and version. |
| A parent and child, ancestors or siblings | [v2 `graph`](#process-trees-and-sequences) | Each node represents a distinct process lifetime. A numeric process ID alone cannot prove ancestry. |
| File creation or a write followed by execution, or several actors touching shared files | [v2 `activityGraph`](#mixed-file-and-process-graphs) | Choose between matching the observed path and requiring the exact file revision. The live guest currently supplies paths. |
| File activity at a specified rate | [v2 `fileRate`](#file-activity-rates) | A fixed clock starts with the first qualifying operation. |
| An observed call or a guest report | [v2 hook events](#hook-events) | A call alone cannot establish completion. Reports have a separate sequence. |

## Try a six-event capture

From this directory, set `$tool` to the executable path as shown in [the tool guide](README.md#try-the-examples). Run `& $tool validate examples/starter.json examples/correlation.json` to check both versions together. Then run `& $tool replay examples/correlation.json examples/correlation.jsonl`.

The [synthetic capture](examples/correlation.jsonl) starts an editor, writes two reports, launches a viewer, reads one report and launches an exporter. Expect these hits in order.

| Rule | Evidence |
| --- | --- |
| `sample.batch` | The editor wrote a second distinct report path within 60 seconds. |
| `sample.delivery` | The same editor wrote a report, then a child viewer started with the preview switch. |
| `sample.version` | A child read the same artifact ID and version that the editor wrote. The fixture supplies these IDs. A path alone cannot establish this. |
| `sample.tree` | A viewer and an exporter have the editor as their verified parent. The output includes the three generation keys in node order. |

## Document contract

Use [schema 1](schemas/open-rules-v1.schema.json) or [schema 2](schemas/open-rules-v2.schema.json) in the editor's schema association settings. Both use JSON Schema draft 2020-12. Keep editor settings outside the pack. The importer rejects undeclared keys, including a top-level `$schema` key. The schemas check structure. The importer also checks event and field combinations, repeated properties, ID collisions, references, pattern support, graph validity and resource limits. Run it on the entire selection before activation.

The root contains an integer `version`, a nonempty array `rules` and, in v2, optional `lists`. Each list has a pack-local identifier and an array of 1 to 256 strings. References use the exact spelling. A pack can define 64 lists. The importer reserves rule IDs even for disabled rules. A group combines related findings within one source. It does not merge their evidence into a new condition.

Every rule has an `id`, a `title`, optional `description`, paired `group` and `groupTitle`, optional `enabled` and optional `severity`. The severity defaults to `info`. Choose exactly one matching form.

| Form | Required fields | Meaning |
| --- | --- | --- |
| Event | `event`, `where` | Match one event. Optional `except` suppresses a match. |
| Threshold | Event plus `count`, `withinSeconds` | Fire when the same process generation crosses a count from 2 to 256. In v2, add `distinctBy` to count distinct field values. |
| Prerequisite | Event plus `after`, `withinSeconds` | `after` supplies an earlier event and condition in the same generation. |
| Ordered sequence, v2 | `sequence`, `withinSeconds` | Two to eight positive observations in order. A step cannot satisfy its own prerequisite. |
| File activity rate, v2 | `fileRate` | Test a fixed interval from the first qualifying file operation per generation and activity. |
| Process graph, v2 | `graph`, `withinSeconds` | Two to eight distinct generations connected by up to 16 directed edges. Nodes can arrive out of order. |
| Mixed file and process graph, v2 | `activityGraph`, `withinSeconds` | Two to sixteen actions bound to process generations and files. Partial ordering permits independent branches. |

Time windows specified by `withinSeconds` cover the complete match and accept 1 to 86,400 seconds. Threshold windows slide. Repeated values refresh their last observation. Distinct values use invariant uppercase, except observed object names retain case. Two path spellings can still denote the same file. Use a version join when physical identity matters.

## Coverage across versions

A missing process field can arrive in a later snapshot. v1 keeps an unresolved process start pending. v2 also marks the session partial immediately and retains that warning even if later evidence resolves the rule. A known gap clears unfinished correlations. A pending condition alone does not clear unrelated windows.

In [the reference capture](examples/reference.jsonl), the first process lacks an image path and the eighth event lacks a registry preview. The bundled v2 rules can report incomplete evidence on the first row. The later missing preview prevents the specific restriction check on that write. Keep other supported findings even when replay exits with code 3.

## Expressions

A field map joins its entries with AND. A value array supplies alternatives. In v2, `all` takes an array of conditions that must all match. `any` accepts a match from any element. `not` takes one condition and reverses its known result. These forms can nest. For an editor writing a report, put the first two conditions below in `where.all` and the third in `except`.

| Purpose | Condition |
| --- | --- |
| Look up a process in a pack's `editors` list | `{"field":"process","op":"equals","list":"editors"}` |
| Require a capital R at the start of a report name | `{"field":"fileName","op":"glob","value":"Report-*.txt","caseSensitive":true}` |
| Exclude a draft report | `{"fileName\|contains":"draft"}` |

For a file under a changing profile use `{"path|windowsPath":"?:\\Users\\*\\AppData\\Local\\Temp\\**\\*.exe"}`. JSON doubles each backslash. A literal drive or `?:` anchors the path. In each component Win32 `*` and `?` stay within the directory boundary and `*.*` also accepts extensionless names. Sandvisor adds one optional `**` directory component for zero or more nested directories. It cannot appear last. Omit it for immediate children. The matcher accepts drive paths with or without `\\?\` and `\??\` prefixes. Relative paths, UNC paths, streams, unresolved device paths and ambiguous components produce unknown. No variables are expanded from the host. The pattern assumes the standard guest profile layout and cannot identify redirected folders automatically.

Choose either `value` or `list` for an explicit leaf. Use strings even for numeric thresholds. Literal operators use ordinal comparison. Regex and glob follow invariant regular expression case rules. For exact spelling, including non-ASCII identifiers, explicitly set `caseSensitive`. Conditions on unavailable fields evaluate to unknown. Negation preserves unknown. In an AND, a definite failure settles the result. In an OR, a definite match settles it. A finding needs a true condition and a false or omitted exception.

| Operators | Semantics |
| --- | --- |
| `equals`, `startsWith`, `endsWith`, `contains` | Literal comparisons. The default is ordinal case-insensitive, except exact observed object names. An explicit v2 leaf can set `caseSensitive`. |
| `windowsPath` | Matches a drive-qualified guest path on `path`, `oldPath` or `imagePath` using [Win32 filename expressions](https://learn.microsoft.com/dotnet/api/system.io.enumeration.filesystemname.matcheswin32expression) per component. The limit is 256 characters. |
| `glob` | Matches the whole field. `*` and `?` also match path separators. Backslash represents itself after JSON decoding. |
| `regex` | Searches the field. Use anchors for whole-field checks. The nonbacktracking engine uses invariant culture and a 100 ms timeout. A timeout produces unknown. Patterns accept at most 256 characters, with counted repetitions up to 256. Nested counted repetitions, lookarounds, inline flags, backreferences and class subtraction are unsupported. |
| `lt`, `lte`, `gt`, `gte` | One unsigned decimal threshold on numeric fields. A missing size or an invalid number cannot establish zero. |
| `commandTerm`, `commandSwitch` | Positive lexical checks on `commandLine`. Use the name without the switch prefix. Pair with an explicit process condition. The token alone cannot establish execution. Exclusions and negation cannot contain these tests. |

Use `{"field":"sizeBytes","op":"gt","value":"0"}` for a positive requested byte count. Numeric operators accept `port`, `bytesSent`, `sizeBytes`, `nameLength`, `oldNameLength`, `commandLength`, `integrityLevel`, `imageFolder`, `registryNumber`, `registryType` or `dataBytes` when the event supports that field. Omit `caseSensitive` for these operators.

## File activity rates

Replay [this pack](examples/file-rate.json) against [five events](examples/file-rate.jsonl). The first finding recognizes a preview argument. The first actor then writes twice in one second. The second actor writes twice in exactly two seconds. With the two tiers in the example, the expected IDs in order are `sample.arguments`, `sample.fast` and `sample.slow`.

Use `create` for a matching final extension, `write` for a positive-size write, `rename` for a changed path with a matching old or new extension, `innerExtension` for a write such as `report.txt.backup`, and `suffixAppended` for a rename such as `report.txt` to `report.txt.backup`. An event can count toward two different activities. A write to the same file twice counts twice. For unique paths, use `distinctBy` instead.

Within a pack, all tiers share a named list of unique lowercase extensions without dots. Each has 1 to 128 ASCII letters, digits, underscores or hyphens. A pack allows 256 rate rules, each with a unique tier from 0 to 255 within its activity, including disabled tiers. Choose a count from 1 to 1,000,000 and a time limit from 1 to 86,400,000 milliseconds. Elapsed time must be strictly below that limit. With increasing tier numbers, the required count must stay the same or increase, and the time limit must increase. These checks prevent an earlier trigger from making a tier unreachable. The lowest eligible tier number wins on that event. An actor can trigger each activity only once per capture epoch.

The first qualifying event starts the clock. This clock never slides. An explicitly observed zero-byte write and an alternate data stream are outside these counters. A missing byte count leaves the write unresolved. The service omits an unmeasured size, so the absence of a size field cannot establish a zero-byte write. An explicit gap, missing required evidence, invalid actor identity, clock reversal or exhaustion of the 2,000-actor table stops rate matching in the affected pack until the next epoch. Other rule forms continue to evaluate available evidence. A rate hit describes activity only. It cannot prove file contents changed or establish intent.

## Process trees and sequences

A graph node contains `where` and optionally `except`, both evaluated on a process start. An edge gives zero-based `parent` and `child` indexes plus `relation`. Use `child` for one generation or `descendant` for a longer chain. On a descendant edge, optional `distance` requires exactly 1 to 8 hops. The graph must be acyclic and connected unless `distinctOnly: true` explicitly allows disconnected components. Independent nodes establish co-occurrence only. A graph emits its first assignment per session. The final declared node owns the hit even if a missing ancestor arrived last.

Each sequence step contains `event`, `where` and optional `except`. From the second step onward, `relation` describes the new actor relative to the immediately preceding actor. The default is `sameProcess`. Other options are `child`, `descendant`, `parent`, `ancestor` and `anyProcess`. Only `anyProcess` requires `sameArtifact: true`. Other relations can also require this binding. Each binding compares adjacent steps. Repeat it on each edge to maintain identity across a chain. A sequence uses delivery order and nondecreasing timestamps. It does not insert late enrichment into earlier steps.

A path identifies a location. A competing writer, intervening delete or replacement can break the link between a write and a later launch. When revision evidence is available, a conflict also rules out that binding. An unresolved mutation withdraws pending path-based writer links and marks coverage partial. Only observed changes can invalidate a link. Use `version` for a claim about the exact file revision.

For replay, include `parentProcessId` and `parentProcessStartKey` on a start when known. Optional `processExitTicks` uses UTC .NET ticks. A verified parent starts strictly earlier and has not already exited at the child's start time. Equal timestamps leave ancestry unresolved. Supply positive `artifactId` and `artifactVersion` together on eligible events. Their scope is one execution epoch. Never manufacture these identifiers from a path, a PID or equal file hashes.

## Mixed file and process graphs

Use `activityGraph` when an action must refer back to a particular file or actor, or when two independent branches must both complete. For example, a parent creates a file called `Viewer.exe`. A child starts at that path three seconds later. The matching name raises a question about execution. The file could have been replaced between events.

Run `& $tool replay examples/activity-graph.json examples/activity-graph.jsonl` with [the two rules](examples/activity-graph.json) and [seven synthetic observations](examples/activity-graph.jsonl). The replay describes two different strengths of evidence.

| Rule in expected hit order | Evidence required | `activityProcessStartKeys` | `activitySequences` |
| --- | --- | --- | --- |
| `example.launch` | The executable creation request and a direct child's image share a path within 30 seconds. | `[101,102]` | `[1,0]` |
| `example.reports` | A parent issued writes to two different files. Its child requested reads of those exact revisions within 60 seconds. The trace supplies both file identities. | `[101,101,102,102]` | `[3,2,4,5]` |

Replay lists evidence in declared action order. The second report was written first, which the rule permits. A zero sequence denotes a process snapshot. The final action owns the finding. The service summary keeps that witness and its `artifactBinding`. Use replay to inspect the whole assignment. A match says nothing about successful transfer of bytes or the program's intent.

The numbers below are positions in `actions`. The two writes can arrive in either order. The last read needs both a matching write and the first read.

```mermaid
flowchart LR
    subgraph writer["Parent / generation 101"]
        direction TB
        a["0. Write one.txt"]
        b["1. Write two.txt"]
    end
    subgraph viewer["Child / generation 102"]
        direction TB
        c["2. Read one.txt"] -->|before| d["3. Read two.txt"]
    end
    a -->|file 10, revision 1| c
    b -->|file 20, revision 2| d
    d --> hit["One finding"]
```

### Writing the graph

Give the rule a `withinSeconds` limit. Inside `activityGraph`, specify one `identity` policy, an `actions` array and optional `edges`. Use one number for each actor and one for each file. These are local labels in the rule. The matcher binds them to actual observations.

| Property | Meaning |
| --- | --- |
| `actions[].event` | Choose `file.create`, `file.write`, `file.read`, `file.rename`, `file.delete`, `process.start`, `module.load` or `script.observe`. The last two need additional input. |
| `actions[].where` and optional `except` | Apply [expressions](#expressions) to this action. A write requires a positive `sizeBytes`. An overwrite request with no measured size cannot establish a write for this graph. |
| `actions[].actor` | Number up to eight actors consecutively from zero. Reuse a number for the same process ID and generation. Different numbers require distinct generations. Each actor may have at most one start action. |
| `actions[].artifact` | Number up to eight files separately from zero. Reuse a number to require the same target. Different numbers require distinct targets under the chosen identity policy. |
| `actions[].after` | List indexes of earlier actions that must precede this one. Use `[1,2]` when both are required. Omit the array for independent starting actions. This property differs from a two-event rule's `after` object. |
| `edges` | Link actor numbers with `parent`, `child` and `relation`. For example, `{"parent":0,"child":1,"relation":"child"}` requires a direct child. Use `descendant` for a chain and optional `distance` for an exact depth. |

All branches must lead to the last action. The actors must connect through a shared target or a process relationship. A time window alone cannot join unrelated actors. A later action must have a strictly later timestamp than each prerequisite. When both have positive operation sequence numbers, those must increase too. One operation cannot occupy two actions. The matcher searches for one assignment when a terminal observation arrives. A later process snapshot cannot complete a missed launch retroactively.

### Choosing file identity

| `identity` | What establishes a join | Limits |
| --- | --- | --- |
| `path` | Compare a process's `imagePath` with the other actions' `path` using invariant uppercase spelling. A rename binds its destination. | Require a drive-qualified path such as `C:\Example\Viewer.exe`. Reject a bare filename, a relative path, a network share, an alternate stream or ambiguous components. Case-sensitive directories, hard links and replacements limit what a path means. Only `info` and `suspicious` are allowed. |
| `version` | Each action needs positive `artifactId` and `artifactVersion` at the top level of the event. Both must agree for the same slot. | Different slots must have different file IDs. Two revisions of one file cannot fill two slots. Missing identifiers prevent a match. The standard live guest supplies no verified revision pair. |

For creation followed by execution, see `example.launch`. To require a nonempty write request first, change its initial `event` from `file.create` to `file.write` and provide the measured request size. To require the same bytes to be identified across events, use a source that can establish the exact revision and choose `version`. The matcher never relaxes that requirement to a path comparison.

## Fields and collection

The [base event table](README.md#replay-contract) lists the original observations. These v2 fields extend it. A decoder accepting a field does not imply that a particular guest supplied it.

| Scope | Additional evidence |
| --- | --- |
| Process start | `creationMethod`, `originalFileName`, `signer`, `signatureStatus`, `companyName`, `productName`, `imageSha256`, `integrityLevel`, `fileDescription`, `managed`, `imageFolder`, `role`, `fileKind`, `internalName`, `productVersion`, `fileVersion`, `signatureType`, `signatureValid`, `removableVolume`, `systemAccount`, `administrator` |
| File operation | `sizeBytes`, `sha256`, `fileKind`, `managed`, `originalFileName`, `fileDescription`, `productName`, `productVersion`, `fileVersion` |
| Registry set | `registryType`, `registryNumber`, `dataBytes`. A preview in `data` is separate from these typed values. |
| Network observation | `blocked`, `bytesSent` |
| Module load | `module.load` with `path`, `signer`, `signatureStatus`, `originalFileName`, `imageSha256`, `signatureType`, `signatureValid`, `removableVolume` |
| Script observation | `script.observe` with `path`, `interpreter`, `content`, `commandLine` |
| Hook observation | `api.call` or `api.signal` with `api` and optional `category`, `operation`, `outcome`, `trust` |

The matcher derives `fileName`, `stem`, `directory`, `extension`, `nameLength` and `stream` from image and file paths. The extension omits its leading dot. Name length measures the stem. A known file without an extension has an empty extension. A missing path leaves the extension unknown. The directory includes its trailing separator. For a rename, use `oldFileName`, `oldStem`, `oldDirectory`, `oldExtension`, `oldNameLength` or `oldStream` for the source. `commandLength` measures the command line. On a process start, `arguments` removes the executable token and separating whitespace only when the token agrees with the observed image path, file name or stem. Missing identity, malformed quoting and a different executable leave it unknown. The remaining text stays literal. A complete executable token with no arguments yields a known empty string. An unquoted executable path with spaces requires a full match to the observed image path followed by a space, tab or the end of the line. Do not put derived fields into replay records. The replay reader treats attempts to override them as invalid evidence.

A positive removable-volume flag establishes that the source identified removable storage. An absent flag cannot establish a fixed drive. Offline signature status does not include online revocation checks.

The basic service can use process generation and parent keys, creation method, file paths, positive sizes, hashes, network blocking evidence and positive transfer sizes when present. Specialized image metadata, raw scripts, modules, typed registry data and durable file versions require additional observations. Replay can exercise those conditions with verified fixtures. Treat any rule requiring them as conditional until its source is verified.

### Hook events

The optional [hook pack](../../src/Sandvisor.Service/Detection/Rules/Sandvisor.Hooks.json) uses reports from the guest. An API[^api] hook records that a process requested a function. The service checks the function ID, name, module and category against its [packaged catalog](../../specs/hooks/catalog). Selecting rules alone cannot supply missing hook observations.

Use positive `processId`, `processStartKey` and `sequence` values on both kinds of event. The only permitted keys in `fields` appear below. Omit argument text, process names, paths, module names, numeric return codes and report details. For process-name checks, use a separate `process.start` step.

| Field | Meaning |
| --- | --- |
| `api` | Required. Use the canonical function name for `api.call`, such as `NtOpenFile`, or the report code for `api.signal`, such as `ScreenCapture`. |
| `category` | The catalog's display category, such as `File`, `Input` or `Integrity`. |
| `operation` | The service's operation label, such as `file.open`, `registry.set` or `hook.signal`. An identical label cannot identify a target. |
| `outcome` | Use `success` or `failure` only for a recorded native return with a known interpretation. An absent or ambiguous result stays unknown. |
| `trust` | The guest labels the caller as `system` for a system interface, `app` for application code or `other` for executable memory with no backing image. These labels cannot verify the caller on the host. |

Replay accepts up to 96 ASCII letters, digits, underscores, dots or hyphens per identifier. A dot or hyphen cannot come first. For `outcome` and `trust`, omission and the token `unknown` both leave the field unresolved, including under negation. Signals permit only these unresolved forms for both fields.

Calls share the operation sequence with Event Tracing for Windows (ETW)[^etw]. For example, a first step of `{"event":"api.call","where":{"api":"NtOpenFile"}}` followed by `{"event":"file.write","where":{"extension":"txt"}}` asks whether the same process generation issued those requests in order. The two requests may concern different files. Neither hook event supplies an artifact identity. A hook loss clears unfinished call correlations while independent ETW rules can continue.

Use `api.signal` only as a single event. Each report has its own increasing positive sequence number, independent of calls and ETW. A signal numbered 2 between operations 1 and 3 leaves operation 2 missing. A duplicate or older signal cannot fire again, even after a gap.

[^api]: An application programming interface (API) is a set of functions that software can call.
[^etw]: Event Tracing for Windows records events from the operating system and applications.

## Extension and resource policy

- Keep the v1 reader, field meanings, defaults and canonical export stable. Never silently upgrade an imported file. New readers accept old packs. An old reader must reject an unknown version or semantic key.
- For an additive feature, define the evidence and missing-value semantics first. Update the event catalog, parser, canonical writer, evaluation cost, schema, collection warning, examples and replay tests together. Use a new version for changed meaning or defaults. Append process fields to the checkpoint field table without reordering it. Before adding a 32nd field, version and widen the persisted mask. Keep executable code and arbitrary callbacks out of rule files.
- Test each new operator with a match, a miss and missing evidence. Cover exclusions, mixed versions, canonical round trips, bounded state and the actual service path. Review extensions against both the enabled and disabled examples.
- Each source accepts 512 rules and 1 MiB including canonical output. Across four sources, the combined limit is 128 enabled `graph` and `activityGraph` rules. The v2 expression budget is 4,096 units per file. Each list entry costs one when defined. Each expanded alternative costs one per use, eight for `windowsPath`, or 64 for `regex` and `glob`. Groups and inline arrays allow 16 entries. An expression allows 64 leaves and eight levels.
- Sessions bound process identities to 4,096, windows to 2,048 and pending paths to 64 per sequence. Process graphs allow 65,536 memberships and 100,000 search steps per start. Activity graphs keep up to 64 candidates per nonterminal action and 65,536 entries per session, with 100,000 search steps per observation. A sequence walks up to 32 generations. A gap clears incomplete matches. Previously seen actors can still establish lineage. They cannot replay an old start as fresh evidence. Reopening a database restores findings and start markers, discards unfinished windows and reports partial coverage.
