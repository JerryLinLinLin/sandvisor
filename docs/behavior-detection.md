# Integrating open behavior rules

Sandvisor can turn monitored activity into a small list of findings while the sandbox runs. An installer might register several menu handlers. The user should see one expandable shell registration finding with a count and supporting event. A later change with stronger evidence can raise that group's severity. Monitoring stays under the existing sandbox setting. The rules provide observations only and cannot block a guest operation.

[Rule authoring guide](../src/Sandvisor.Service/Detection/Rules/Sandvisor.OpenRules.md) | [Tool and replay](../tools/Sandvisor.OpenRules/README.md) | [Rule formats](../tools/Sandvisor.OpenRules/FORMAT.md) | [Noise controls](behavior-noise-control.md) | [Inspector and editor design](open-rule-editor.md) | [Inspector analysis API](inspector-analysis.md)

See the [Windows handoff](inspector-integration.md) for the implementation boundary and rule provenance.

## Rule versions

The three default embedded JSON[^json] packs use v2. An existing v1 pack can run alongside them. The configuration file keeps its separate version 1. Use the [rule form comparison](../tools/Sandvisor.OpenRules/FORMAT.md#choose-a-rule-form) to choose between a single event, an ordered sequence, a process tree or a mixed graph. The parser checks the whole selection before starting a monitored run.

## Review route

1. Start with the additive fields in [TelemetryModels](../src/Sandvisor.Core/Models/TelemetryModels.cs) and the [finding contract](../src/Sandvisor.Core/Models/BehaviorRuleSummary.cs). Old clients may have no rule summary. Keep that case distinct from an empty result.
2. Follow a guest event through [the collector](../src/Sandvisor.GuestAgent/Telemetry/KernelTelemetryCollector.cs), [batch projection](../src/Sandvisor.Service/Detection/OpenEventAdapter.cs), [the matcher](../src/Sandvisor.Matcher/OpenRules/OpenRuleSession.cs) and [the host run](../src/Sandvisor.Service/Detection/OpenRuleRun.cs).
3. Review [selection and file access](../src/Sandvisor.Service/Detection/DetectionProfile.cs) and [the SQLite transaction](../src/Sandvisor.Service/Telemetry/SandboxTelemetryDatabase.OpenRules.cs). The service owns the configuration. The guest never sends rule files or host paths to open.
4. Use [service tests](../tests/Sandvisor.Tests/Integration/OpenRuleServiceTests.cs) and [guest tests](../tests/Sandvisor.Tests/Integration/GuestOpenTelemetryTests.cs) as executable examples.

```mermaid
flowchart LR
  subgraph Guest
    E[1. Windows events] --> T[Tracked processes]
    T --> P[2. Ordered telemetry pages]
  end
  subgraph Service
    P --> M[3. Merge the guest page]
    M --> D[(Existing telemetry database)]
    M --> A[Project event fields]
    R[Validated local packs] --> S[4. Per-pack sessions]
    A --> S
    S --> G[5. Retain a grouped finding]
    G --> D
  end
  D --> I[6. Authorized telemetry summary]
  I -. proposed .-> V[Inspector findings]
```

1. The guest records Windows events for tracked processes.
2. It sends process snapshots and numbered operations in bounded pages.
3. The service merges the page and projects the fields the matcher can use.
4. Each selected pack evaluates those fields in its own session.
5. The service groups hits and stores a representative observation with the event data in one transaction.
6. Authorized callers read a snapshot. The desktop findings view remains a proposal.

## What is included

| Bundled v2 pack | Enabled | Off | Active groups | Informational | Suspicious | Conditional inputs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| [Community (Behmon.A)](../src/Sandvisor.Service/Detection/Rules/Sandvisor.Community.json) | 75 | 14 | 46 | 71 | 4 | 4 |
| [System (Behmon.B)](../src/Sandvisor.Service/Detection/Rules/Sandvisor.System.json) | 123 | 0 | 24 | 92 | 31 | 10 |
| [Monitoring (Behmon.C)](../src/Sandvisor.Service/Detection/Rules/Sandvisor.Monitoring.json) | 21 | 0 | 10 | 15 | 6 | 7 |
| Total | 219 | 14 | 80 | 178 | 41 | 21 |

The optional fourth bundle adds 28 API request rules and 43 guest report rules. The [Inspector integration guide](inspector-analysis.md#inspect-guest-api-evidence) describes collection, limits, evidence and independent controls. The table covers the three default bundles.

By default, 219 of 233 members are enabled. The optional full profile selects all 233 with 25 conditional inputs. The final column counts enabled rules with known input dependencies. Measuring detection rates requires independent observations. For example, nine system rules and two monitoring rules require registry value previews. The system staging rule also needs a measured write size. One community rule needs general file reads. Four monitoring rules depend on direct event-log file observations. A missing preview can leave the general write visible while preventing a more specific restriction finding.

The nine new examples include a parent with two distinct children, a temporary script followed by a startup write, two restrictive settings from one actor, exact channel settings and a burst of renames across distinct paths. See the [authoring guide](../src/Sandvisor.Service/Detection/Rules/Sandvisor.OpenRules.md#version-2-examples) for their IDs.

The library runs inside the service. The standalone tool is for authoring, validating, importing, exporting and offline replay. The runtime requires no second process, network connection or separate service. The desktop work described in the [editor proposal](open-rule-editor.md) can ship independently.

## Configuration and packaging

Enable behavior monitoring for the sandbox. With no explicit profile, the service uses the three default embedded resources. The published service also includes reference JSON files and an authoring guide. Check installer packaging separately if these reference copies or the optional command-line tool are to be exposed to end users. Editing a reference copy does not affect an embedded resource.

An administrator can place a complete selection in `detection/engines.json` beneath the existing service data directory and restart the service. The [profile example](../src/Sandvisor.Service/Detection/Rules/Sandvisor.OpenRules.md#activate-the-selection) retains all three bundles and adds one reviewed file.

| Profile setting | Initial state | Effect |
| --- | --- | --- |
| `version` | 1 | Keep the profile version independent of each source's rule format. |
| `sources` | Three default bundles when the profile is absent | An explicit array selects the entire set. An empty array turns off matching. |
| `enableAllBundledRules` | Off | Activates all informational members in the selected embedded packs. External packs keep their authored settings. |
| `captureBehaviorSlices` | Off | Returns the last 48 intervals of minimized evidence for Inspector clients. |
| `captureSocketEvidence` | Off | With intervals enabled, permits scoped requests for recent socket and process evidence. |
| `captureFileReads` | Off | Enables general file read requests when a selected rule uses them. |
| `markRepeatedInfo` | Off | Marks eligible repeats in a fixed 30-second interval. The service keeps counts and evidence. See [noise controls](behavior-noise-control.md) for eligibility and display rules. |

* Use the existing administrator-only data root. Keep the profile and packs in that same protected subdirectory. The elevated loader checks ownership and access rights using handles. It rejects paths through reparse points, device names and directory components. A non-elevated development console can read its own files.
* A selection replaces all defaults. An empty source list turns matching off. A malformed profile or a rejected pack disables the entire selection. Correct the files and restart. Removing the profile restores the embedded defaults.
* Each pack accepts up to 512 members and 1 MiB. Source IDs and member IDs must be unique in their respective namespaces across a selection. Disabled members reserve their IDs. Use up to four packs. Keep old revisions outside the selection for comparison.
* General read requests are opt-in because of their volume. The switch takes effect only for packs using reads. Direct observation of event-log files uses its own narrow path selection. Both require behavior monitoring and a compatible guest. A file read never creates a new extractable artifact.
* The matcher runs at service ingestion time. A different profile affects new incoming batches. To compare selections on the same input, use the replay tool with an explicit trace. There is no automatic historical rescan or live configuration reload.

## Guest and host semantics

The guest uses Windows event tracing[^etw] and existing tracking filters. Process membership and original parentage remain separate when an interaction admits another process. A bounded window lets a completed headless command receive late events within its verified lifetime. File paths can be absent. A read, write or log reference cannot establish successful access. The matcher cannot infer policy state from a missing value or infer that logging stopped from a settings change.

A job may report a child before the kernel supplies a process generation. The matcher skips that provisional record, reports limited coverage and keeps pending matches between other verified actors. A missing operation sequence still breaks a pending match. A late parent link or image path cannot recreate a missed terminal launch. The mixed graph compares the destination of a rename. Its path match never proves the same file revision.

The guest can combine repeated file requests from the same actor, action and path over two seconds. It keeps the first write with a positive requested size separate from an overwrite request with no measured size. Counts refer to delivered observations. Turning off repeat marking cannot recover events combined during collection.

The guest reserves separate space for 20,000 file mutations and 2,000 read requests. It merges the queues in sequence order into file pages of up to 4,000 events. Sequence loss invalidates pending correlations. The guest can still lose observations before assigning a sequence. A quiet page is insufficient evidence of complete Windows coverage.

The host projects process starts and ordered file, registry and network events. It merges process snapshots into a page by event time while preserving operation sequence numbers. A temporal rule requires both process ID and start key[^generation]. Missing inputs can withhold one condition while allowing an independent fact to match. The reference selection contains no network or named-object rules.

### Following a file into a process

In the [mixed graph replay](../tools/Sandvisor.OpenRules/FORMAT.md#mixed-file-and-process-graphs), a parent requests creation of an executable. Three seconds later a direct child starts at that path. The service can match `activityGraph` with `identity` set to `path` using qualified drive paths and corroborated parent keys. A bare file name is insufficient. When only a name is available, the guest can query the live image if the process creation time agrees with the start record. It leaves a drive-relative path unresolved.

The program may have replaced the file between observations. Display “Same path” for a `path` result. Such a rule permits informational or suspicious severity. A `version` result requires matching file IDs and revisions from an independent source. Only the supplied replay provides that evidence here. The current guest cannot verify that the bytes written were the bytes executed.

### Persistence and limits

The database writer updates event rows and a bounded finding snapshot in one transaction. The matcher indexes rules by event type. Its two-million-unit budget per batch accounts for expanded conditions and graph searches. Exhausting the budget stops evaluation of the remaining batch and marks the snapshot truncated. Raw ingestion continues. Each pack allows 2,048 temporal windows and 4,096 process identities. Profile the writer under a representative workload before increasing the limits.

Live matching can use the original rename path and the process start key on individual operations. The existing SQLite event pages omit those fields. A stored summary preserves the finding, but exporting just the event pages cannot reproduce every identity and rename decision. Keep the original event stream for full replay.

The metadata keys `open_rule_summary_v1` and `open_rule_starts_v1` belong to the latest VM, guest agent instance and selected pack revisions. The latter saves process identities, start times, field presence and pending rule bits. It contains no command text. On database reopen, the service restores findings and start deduplication but discards unfinished temporal windows and reports partial coverage. A new VM, collector identity or selection cannot inherit old findings. Older databases need no new event table. Existing retention may remove an event before its finding disappears.

## Inspector contract

The text summary shows rule status, group count and coverage warnings. Use the existing authorized `GetSandboxTelemetrySummary` call. Read `TelemetrySummaryResponse.BehaviorRules` or inspect `data.behaviorRules` in `telemetry summary <sandbox> --json`. Replace the previous view on refresh. Never sum cumulative counts across polls. When monitoring is off or the sandbox is stopped, distinguish a retained snapshot from a live result.

| Value | Display |
| --- | --- |
| Missing summary | Service did not supply this feature |
| `waiting` | Waiting for a monitored page |
| `off` | Matching disabled by selection |
| `unavailable` | Matching unavailable. Check the protected configuration and service health |
| `active` | Show the findings and source coverage flags |
| `loaded` source | No known input dependency or detected gap. Windows may still have omitted events. |
| `conditional` source | One or more selected rules depend on optional inputs |
| `limited` source | A relevant field was missing |
| `partial` source | A gap or restart affected correlation |
| `Truncated` | Some evidence or groups could not be retained or evaluated |

Group by source, grouped flag and group ID. The snapshot holds up to 128 groups and 16 distinct member IDs per group. Occurrences count matching observations within a group. Two members on one policy write contribute one occurrence. A group can span actors. Show the strongest retained witness separately from first and last observation times. A later routine observation must never be presented as the reason for a higher severity.

Use `EvidenceSequence` to navigate to the retained file, registry or network event in the correct table. `GuestSequence` belongs to the guest and differs from the host row number. For a process start use the process ID and start key. If the row has expired, show the witness time and explain that the original row is unavailable. Treat all guest text and authored labels as plain text. Never launch an event value or make a guest path a host hyperlink.

The summary retains the final observation of a mixed graph and the associated `ArtifactBinding` when that observation represents the group. An absent binding makes no file identity claim. The replay tool also includes the process generations and operation numbers for the full match. Use `RepeatedInfoCount` as a subset of `Occurrences`. Only `LatestInfoRepeat` describes the latest occurrence. [Noise controls](behavior-noise-control.md#desktop-and-cli-contract) explain how to keep severity increases visible across polls.

## Release checks

Build the complete solution first. Tests use the managed Setup and Shell Extension assemblies. Run each step from the repository root in PowerShell.

| Check | Command |
| --- | --- |
| Build | `dotnet build Sandvisor.slnx -c Release -p:PublishAot=false` |
| Ordinary tests | `dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --no-build --filter 'Category!=PrivilegedHyperV'` |
| Service | `dotnet publish src/Sandvisor.Service/Sandvisor.Service.csproj -c Release -r win-x64` |
| Guest | `dotnet publish src/Sandvisor.GuestAgent/Sandvisor.GuestAgent.csproj -c Release -r win-x64` |
| Authoring tool | `dotnet publish tools/Sandvisor.OpenRules/Sandvisor.OpenRules.csproj -c Release -r win-x64` |
| Validate and replay | `./tools/Sandvisor.OpenRules/Test-OpenRules.ps1 -Tool ./tools/Sandvisor.OpenRules/bin/Release/net10.0-windows/win-x64/publish/Sandvisor.OpenRules.exe` |

Validate the three default JSON files together and then repeat with the optional hooks bundle. Import and export to fresh directories and compare canonical digests. The [reference trace](../tools/Sandvisor.OpenRules/examples/reference.jsonl) expects ten individual hits. The identity query on row 1 uses the process name. The missing policy value on row 8 is the first gap in coverage. Partial coverage and exit code 3 are intentional. Row 10 should match both the general write and the more specific restriction. Replay the [mixed graph trace](../tools/Sandvisor.OpenRules/examples/activity-graph.jsonl) separately with [its own pack](../tools/Sandvisor.OpenRules/examples/activity-graph.json). Expect one path result and one version result.

For a field check use a disposable child with the current guest, monitoring on, clipboard disabled and networking isolated. Record each command's PID, image, exit status and times independently. Include ordinary utilities, compiler help, shell enumeration, install, use and uninstall operations. Verify the loaded digests, the last event before shutdown, guest cleanup and parent integrity. Compare this with a quiet run and a known-positive synthetic replay. Never disable an actual monitoring channel just to test an example.

### Windows x64 field check

These historical results used an earlier revision of all three packs. They describe the field procedure and its limitations. Repeat the test with the current pack hashes before making a live coverage claim.

Two air-gapped Windows 11 guests ran the same 24 workloads from a sealed template. Each used the collector and three v2 packs available at the time. The second added three local rules and enabled repeat marking. The test build also used an isolated control pipe, guest update verification, a final poll and shutdown diagnostics. Those test controls stay outside the product.

| Check | Three bundled packs | Bundled packs and local rules |
| --- | ---: | ---: |
| Workloads completed and attributed to a process generation | 24 of 24 | 24 of 24 |
| Grouped findings after utilities, compiler, installer and file operations | 2 | 2 |
| Final grouped findings in both live and stored summaries | 4 | 7 |
| Suspicious or malicious groups | 0 | 0 |
| Shell with both inventory children | 1 | 1 |
| File creation followed by a launch at that path | Rule absent | 1 |
| Nonempty write request followed by a launch at that path | Rule absent | 1 |
| File rule hits for the wrong directory or a replaced file | Rule absent | 0 |
| Setting writes in the local rule group | Rule absent | 3 |
| Registry previews for six known writes | 0 | 0 |
| Reported ETW event and buffer losses | 0 | 0 |

The local rules used `?:\\Users\\*\\**\\SandvisorExample.exe` in JSON. A parent wrote an executable, then started it as a direct child within 60 seconds. Two different file operations identified the same launch. The comparison cases used a different folder with the same filename and a second writer that deleted and replaced the file. The database contained the expected operations in both cases. Nine ordinary backup renames produced no burst alert.

Both summaries reported partial coverage without truncation. Some process rows remained provisional. Three integer writes and three string writes per guest had no value preview, so the local rule could report changes to the setting by name but could not mark them as identical repeats. Synthetic tests cover complete previews and repeat classification. A live path match still cannot prove file revision.

Both guests passed the pack digest and final poll checks. They exited gracefully and the runner removed both disposable children, restored the prior selection and verified the sealed parent hashes. The initial quiet snapshots were still waiting for telemetry. These runs check specific outcomes and cannot establish a background false-positive rate.

[^json]: JavaScript Object Notation encodes a rule as text containing named properties and values.
[^etw]: Event Tracing for Windows records operations reported by Windows providers. Providers can omit or lose events.
[^generation]: A process generation identifies one lifetime. Its start key distinguishes programs that reused a numeric process ID.
