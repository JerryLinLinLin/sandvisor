# Open rule editor and Behavior Inspector handoff

A user reviewing an installer should be able to answer two questions. Which startup setting changed? Would hiding repeated reports also hide a different program changing that setting? Show the matching evidence first. Let the user try a change on recorded events before it affects future runs.

[Service boundary](#service-boundary) | [Controls](#controls-and-defaults) | [Findings](#reading-a-finding) | [Rule editor](#editing-a-rule) | [Bulk changes](#working-with-many-rules) | [Import and export](#import-and-export) | [Noise](#reducing-noise-without-losing-evidence) | [Acceptance checks](#desktop-acceptance-checks)

## Edit a mixed selection

Read the version from each file. Associate [schema 1](../tools/Sandvisor.OpenRules/schemas/open-rules-v1.schema.json) or [schema 2](../tools/Sandvisor.OpenRules/schemas/open-rules-v2.schema.json) in the editor. Preserve the version during ordinary edits and bulk changes. When an edit needs v2, offer to save a separate upgraded copy. Show the old and new match sets against the same capture before replacing the original.

Use an event form by default. Offer a sequence timeline for ordered steps, a tree for process ancestry and a separate view for [mixed file and process graphs](#editing-a-mixed-graph). Show which fields the selected collector can supply. Disable activation on an unsupported version or invalid condition and preserve the original file for export. A schema check alone cannot authorize a pack. Run the [full selection validator](../tools/Sandvisor.OpenRules/README.md#import-edit-and-export-several-packs) after every bulk edit.

## Service boundary

See the [service and persistence contract](behavior-detection.md) and [repeat marking contract](behavior-noise-control.md) before implementing the Inspector client. The [rule authoring guide](../src/Sandvisor.Service/Detection/Rules/Sandvisor.OpenRules.md) identifies the nine v2 additions by ID.

The service evaluates local rule packs against monitored behavior. Each pack is a JSON[^json] file. A member is one rule. A group joins related members under a common finding, such as changes to automatic startup. The host exposes a bounded set of recent grouped findings through its telemetry summary. The [command-line tool](../tools/Sandvisor.OpenRules/README.md) can validate packs, copy them and replay recorded events.

The desktop detection panel, editor, notification controls and baseline workflows below are proposals. Behavior monitoring already has a Settings entry. Start with a read-only Inspector view. Editing personal drafts can follow independently. Publishing changes from the desktop needs an authorized service operation and a way to confirm the loaded revision.

| Service configuration | Effect |
| --- | --- |
| No `detection/engines.json` under the service data root | The three v2 bundles enable 75 Community, 123 System and 21 Monitoring rules. The 14 disabled Community examples remain editable in a personal copy. Read live counts from the service. |
| An explicit version 1 profile | Its `sources` array replaces the whole selection. Each bundled entry supplies `bundle`. A personal entry supplies a unique `id` and a local `file` name. |
| Three defaults plus a personal pack | Keep all three bundled entries. Add a fourth source with `id` set to `personal` and `file` set to `MyRules.json`. Store that file beside the profile. |
| Empty `sources` array | Matching is off. Keep the user's monitoring preference intact. |
| A rejected profile or source | Treat the configuration as unavailable. Surface the error and offer recovery from a previously validated copy. |

The service reads the configuration at startup. An administrator must place the selected files in the protected directory and restart the service to activate changes. Finish current runs before a planned restart. Each source ID must be unique ignoring case. Use up to 64 letters from the English alphabet, digits, dots, hyphens or underscores. Begin with a letter or digit. Pack file names use the same character rules and accept up to 128 characters including `.json`. Reject paths, reserved device names and `engines.json` as a pack name.

In the proposed editor, read the active selection from the service. A reference file beside the application can differ from the version the service loaded. Keep a draft separate and label the last confirmed running revision. A saved file alone cannot confirm that a running sandbox uses the change.

## Controls and defaults

Place detection settings under Behavior analysis. Give each setting a searchable name. Reuse the existing monitoring control. Preserve the chosen packs when collection is temporarily off.

| Proposed control | Scope and initial choice | Effect |
| --- | --- | --- |
| Behavior monitoring | Existing collection setting | When off, display “Monitoring off”. Keep the editor and recorded replay available. |
| Match open rules | Service profile, on with the default selection | Off writes an explicit empty selection through the authorized configuration flow. Remember the previous selection for restoration. |
| Collect general file reads | Service profile, off | A read request may add considerable volume. Explain that direct event-log observations are selected separately by the matching rules. |
| Mark repeated informational activity | Service profile, off | Set `markRepeatedInfo` through an authorized configuration change. Show the live setting and whether a restart is pending. Preserve the user's existing sources and file read setting. |
| Sort repeats last | Inspector view, follow service order | Within a severity, place fresh findings before rows carrying a known `LatestInfoRepeat` reason. Offer chronological sort and keep all rows accessible. |
| Community, System, Monitoring | Three independent pack selections, initially on | Show the enabled member count and which inputs depend on guest support. Preview affected groups before removing a pack. |
| Personal packs | Local files, initially empty | Offer Import, Export, Replace and Remove. Explain the four-source limit when full. Removing a selection leaves the file intact. |
| Minimum displayed severity | Inspector view, initially Information | Filter the visible list. Keep a count of hidden findings and a one-click reset. |
| Group repeats | Inspector view, initially on | Collapse repeated observations. Offer individual occurrences only when the underlying records are available. |
| Notify on findings | Per-user preference, initially off | If enabled, start at Suspicious. Coalesce repeated alerts for the same run, actor and group. Escalation to a higher severity should notify again. |
| Show muted findings | Inspector view, initially off | Reveal the original severity, reason and expiration. Always show how many findings a mute hid. |
| Compare with baseline | Per matching sandbox configuration, initially off | Compare observed activity with a reviewed local reference. Keep comparisons unavailable when evidence or configuration differs. |

Do not place guest collection controls inside the rule editor. A rule needing a missing field can link to the relevant monitoring setting when one exists. Keep extra collection opt-in and explain the privacy and resource cost before enabling it.

## Reading a finding

Use the [Inspector analysis API](inspector-analysis.md) for the timeline, radar, network evidence and intent reports. Add a Findings view alongside the process and event views. Use the same sandbox and run identity as the displayed telemetry. Cancel stale requests when the user switches sandboxes. Replace the previous summary when the run changes. Never add counts from successive snapshots of the same run.

Show the group title, highest reported severity, latest observation time and occurrence count where available. Expand a row to show its source, matching member IDs, descriptions and available evidence references. Resolve labels against the revision that produced the hit. If it is unavailable, show the recorded ID and explain why the current rule might differ.

A single registry write can satisfy two members. For example, one records the policy name and another recognizes a restrictive value. Present one grouped observation with both reasons. Preserve the difference between member matches, grouped observations and distinct processes. An authored severity describes the behavior. It cannot establish the program's intent.

| Proposed display state | Interpretation |
| --- | --- |
| Monitoring off or matching off | Explain which setting disabled evaluation. |
| No findings yet | No retained match is available for this run. A clean verdict would require additional evidence. |
| Input depends on guest | The rule needs an optional field, a particular collection mode or replay-only data. |
| Missing field | A candidate was missing data needed for a condition or exception. Keep unrelated findings visible. |
| Incomplete history | An event gap, capacity limit or truncated result affects what the user can infer. Distinguish missing events from a list that shows only recent results. |
| Unavailable | The selected rules could not load, or the service cannot provide the result. Offer diagnostics with sensitive values removed. |

Use the states the service actually supplies. If a source, field or link is absent, display “Unknown” and disable the corresponding action. Link to a process only when its generation[^generation] is known. A numeric process ID by itself can refer to a later program. Show command lines, paths and registry data only through the existing authorized evidence view. Treat every label and captured value as plain text.

For a retained mixed graph, map `ArtifactBinding` to “Same path” or “Same verified revision”. If the binding is absent, omit the badge. Follow the retained witness to its specific operation or process generation. The summary does not contain every step. Only draw a full match when the individual evidence references are available, as in a recorded replay.

## Editing a rule

Use a searchable pack list, a rule table and a details drawer. The drawer should show a readable sentence above the conditions, such as “Report changes to this startup location by the selected process.” Allow a switch between a guided form and raw JSON. Both edit one draft. Validate through the same parser the service uses. If a future property cannot be represented safely, preserve the source as read-only and explain the limitation.

| Authoring step | Contract |
| --- | --- |
| Identify the behavior | Require a stable member ID and title. Allow a one-line description of up to 240 characters. A group requires both its ID and title. Group names belong to their source. |
| Choose an event | Offer only valid fields for that event. File rename supplies the new path and may supply the old path. Only a registry value set can supply a data preview. Named-object events currently require recorded replay. |
| Match conditions | In a simple map all fields must match. Offer equality, prefix, suffix and substring. In v2 add `all`, `any`, `not`, lists, `windowsPath` for guest paths, `glob`, `regex`, case selection and supported numeric comparisons. Show when a condition is unknown. |
| Add an exception | If `except` is true or unresolved, the matcher withholds the hit. Warn about commonly missing fields. Negating an unknown value still leaves it unknown. |
| Link earlier activity | A two-step `after` or a repeat `count` needs `withinSeconds` and one process generation. For v2, offer `distinctBy` on counts, `fileRate` for a fixed clock and `sequence` for two to eight ordered actions. Label sequence transitions with the process relation and any `sameArtifact` requirement. |
| Select severity | Default to `info`. Use `suspicious` for evidence warranting review. Require a rationale in the review workflow before assigning `malicious`. Store only supported fields in the exported pack. |

Keep an example that should match and an unrelated control beside the preview. Show the condition outcomes and missing fields. A write request alone cannot prove the write succeeded. A missing policy preview cannot establish whether a setting became more restrictive. The [field reference](../tools/Sandvisor.OpenRules/README.md#replay-contract) lists the accepted observation names and fields.

## Editing a mixed graph

Open [the two teaching rules](../tools/Sandvisor.OpenRules/examples/activity-graph.json) beside [their recorded input](../tools/Sandvisor.OpenRules/examples/activity-graph.jsonl). A user should be able to describe “a parent creates a file, then its child starts at that path” without editing numeric indexes. Show the following controls for `activityGraph`.

| Control | What the editor should preserve |
| --- | --- |
| Actors and files | Give each actor and file a readable local name. Reusing a name joins evidence. Map each list separately to consecutive indexes starting at zero on export. |
| Required actions | Add 2 to 16 rows. Each row names an event, actor, target and expression. Offer event-specific fields and an optional exception. Warn when a write lacks a positive size. |
| Order | Let users select earlier actions using checkboxes. The resulting `after` array links action indexes. Every branch must reach the final action. Reordering must update references without changing the dependencies. |
| Process relationships | Link actor indexes in `edges`. Choose direct child or descendant, with optional exact distance for a descendant. A temporal link alone cannot prove ancestry. |
| Identity | Require an explicit choice. `path` compares qualified drive paths and limits severity to informational or suspicious. `version` requires captured IDs and revisions. Show that the current live guest cannot supply that pair. Preserve strict rules for replay. |
| Replay | Highlight each action's process generation and operation number in declared order. Explain why a missing identity, a second actor with the wrong parent or an expired window prevents a hit. |

The [format reference](../tools/Sandvisor.OpenRules/FORMAT.md#mixed-file-and-process-graphs) gives the expected assignments. Preserve the same identity choice during bulk edits. If a user selects “Set severity to malicious”, list path-based graphs as incompatible before applying any change. Never silently switch a rule to `version` to complete a bulk action.

## Working with many rules

At the current limit, four packs can hold 2,048 members. Each file accepts up to 512 members, including disabled members, and up to 1 MiB[^mib]. The whole selection permits 128 enabled process and activity graphs combined. Index the searchable text once per revision. Render only visible rows. Filter by pack, group, event, severity, input requirements, enabled state and local edits. Keep selection by source and member ID through sorting.

1. The header checkbox selects the current page. Offer “Select all 143 matching rules” as a separate action with the actual filtered count.
2. Freeze the selected IDs and source revisions for the preview. Clear the selection on filter changes, or require an explicit decision about hidden rows.
3. Show changed, unchanged, hidden and read-only counts. Flag groups where only some members will change. Offer Enable, Disable, Set severity and Export. Keep destructive removal separate.
4. Review the affected rows and compare old and new results against the same trace. Reject stale revisions and preserve the draft if another edit arrived.
5. Apply the operation as one undoable draft change. Save draft edits locally. Publishing to the service requires a separate review.

## Import and export

The existing CLI[^cli] supports the following operations on local files. Run the examples from a directory containing the named packs. The [working example](../tools/Sandvisor.OpenRules/README.md#import-edit-and-export-several-packs) includes a build command and sample paths.

| Command | Result |
| --- | --- |
| `Sandvisor.OpenRules validate A.json B.json` | Checks both files together. Duplicate member IDs fail even when casing differs or a member is disabled. |
| `Sandvisor.OpenRules import A.json B.json --to working` | Creates a new directory with one normalized file per input. |
| `Sandvisor.OpenRules replay A.json B.json trace.jsonl` | Reports source position and member matches. Exit code 3 retains results and indicates partial evidence. |
| `Sandvisor.OpenRules export A.json B.json --to ready` | Writes the entire validated selection to a new directory. The inputs need distinct file names. Existing output stays untouched. |

For the desktop, validate the full proposed selection in memory before writing anything. List new, identical, conflicting and unsupported members. A renamed file can still contain the same rule IDs. When editing a shipped source, replace that source with its personal copy. Adding the copy beside the original causes duplicate IDs. Export a complete group by default and warn when a selection omits members. Flag local paths and other potentially sensitive constants before sharing.

Treat future provider updates as separate proposals. Keep the last accepted original, the proposed revision and the user's edits. Compare each member across all three versions. Preserve local-only changes and ask about simultaneous edits, renamed IDs and deletions. Keep the last working revision active until validation succeeds. This release supports local files only.

~~~mermaid
flowchart LR
    A["1. Local draft"] --> B["2. Validate selection"]
    B -->|Accepted| C["3. Replay and compare"]
    B -->|Conflict| A
    C -->|Reviewed| D["4. Authorized publication"]
    D --> E["5. Confirm revision"]
    E -->|Failed| F["6. Restore prior selection"]
~~~

1. The editor saves a draft under the user's account.
2. The matcher validates every selected pack together.
3. The reviewer inspects added, lost and unchanged findings on fixed input.
4. A proposed service operation checks authorization, revision and file contents again. It accepts bounded data and controlled source names. It must never accept a privileged destination chosen by the desktop.
5. The editor waits for confirmation from the service. Label changes as pending until the active revision agrees. Keep the revision used by earlier runs available for inspection.
6. Restore the previous profile and its matching pack files as one unit if activation fails. Report a failed restore separately.

## Reducing noise without losing evidence

Use the service's [repeat fields](behavior-noise-control.md#desktop-and-cli-contract) when enabled. For five occurrences with four marked repeats, show “5 observations, 4 repeats”. The repeat count is a subset. A missing or unfamiliar reason leaves a finding prominent. A poll can include both a new observation and a repeat. Never mute a severity increase or suppress a notification solely because the latest observation repeated.

Start with reversible display filters. A repeated installer write can collapse into one row with a count. A user can silence notifications for that group and actor for the current run. Keep the underlying match and show the mute in the findings list. A name shared by several programs is too weak for a persistent exception.

For a local baseline[^baseline], use a disposable copy of the same template. Record an idle interval, then repeat the ordinary application, installer or developer workflow separately. Store the template revision, operating system build, enabled software, monitoring configuration, rule revision, workload and coverage status. Reject incomplete runs as evidence of absence. Keep the baseline local and give it an expiration date.

Compare distinct runs with a finding, occurrences per run and the affected actor and target where evidence allows. Keep raw member totals separate from grouped findings. Mark recurrent behavior as expected only after a reviewer checks the context. A new target, a different process generation without corroborating identity or a severity increase should remain visible. Require a new baseline after a relevant template, collector or rule change.

Offer “Mute for this run” before “Create exception”. A lasting exception should name a specific member, narrow actor and target conditions, the reason and the reviewer. Keep expiry and reviewer data in local management records outside the rule grammar. Preview the suppression on benign traces and positive controls. If the ordinary activity and the positive control disappear together, keep the rule and narrow the display filter instead. Removing a mute should reveal retained matches immediately. Reversing a rule exception requires replay or a new run.

## Desktop acceptance checks

Use the current desktop control styles. Support keyboard selection, predictable focus after refresh and Escape to close details. Give icon buttons accessible names. Announce selection counts and validation errors to assistive technology. Show severity as text and preserve contrast in light and dark themes. At compact widths, open details on demand.

Keep application strings and parameter placeholders in sync across English, Simplified Chinese, Traditional Chinese and Japanese. Translate labels while preserving rule IDs, paths and imported descriptions. Update Settings search terms and counts when adding controls.

Before shipping, exercise an empty selection, missing guest inputs, a malformed import, a pack collision and an unavailable service. Verify that an interrupted publish can restore the previous selection. Check 2,048 rows with hidden selections, group splits and undo. Switch sandboxes during a refresh and confirm that a finding from the old run cannot appear under the new one.

[^json]: JavaScript Object Notation is the plain text format used for profiles and rules. The matcher reads data only.
[^generation]: A process generation identifies one lifetime of a process. A start key distinguishes programs that reused the same process number.
[^mib]: One mebibyte equals 1,048,576 bytes.
[^cli]: The command-line interface accepts file names and writes results to the terminal. A replay trace uses one JSON object per line.
[^baseline]: A baseline is a reviewed recording of expected activity under a particular sandbox configuration.
