# Inspector integration for Windows

The Windows guest collects events. The service runs the open matcher and commits a bounded timeline alongside the existing summary. The desktop process decides whether to score intervals, inspect a selected capture or ask a local model about intent. It owns the model runtime and the results. None of these actions can block a guest operation.

Use [Sandvisor.Matcher](../src/Sandvisor.Matcher) and [Sandvisor.Analysis](../src/Sandvisor.Analysis) from .NET 10. Both libraries target the portable framework. Keep Windows collection, authorized IPC and artifact extraction in their existing projects. A different client can consume the same observation format. No desktop controls, weights, packet files, external rules or inference executables are installed by these libraries.

See the [Windows handoff](inspector-integration.md) for the review sequence, rule origins and acceptance checks.

## Start a monitored run

Enable behavior monitoring. An administrator can select the full embedded rule profile under the service data directory in `detection/engines.json` and restart the service. Back up the old settings first. Older services reject unknown fields, so restore the earlier profile before a downgrade.

```json
{
  "version": 1,
  "sources": [
    { "bundle": "community" },
    { "bundle": "system" },
    { "bundle": "monitoring" },
    { "bundle": "hooks" }
  ],
  "enableAllBundledRules": true,
  "captureFileReads": true,
  "captureBehaviorSlices": true,
  "captureSocketEvidence": true
}
```

All four switches default to false. Use the first two for the broadest open-rule coverage. The third enables the timeline. The fourth adds transient local and remote endpoint evidence and requires the timeline. Keep it off unless process attribution is needed. The separate API monitor setting controls guest hook collection. No profile option enables a model.

* The default packs select 219 of 233 members. Enabling all restores eight launch observations, two file-write observations and four registry-preview checks. They are informational and may add noise. The service applies the switch only to embedded packs. It computes a digest for the effective selection. Edited local packs retain their own member flags.
* In those three packs, 21 default checks and 25 full-profile checks need conditional inputs. A missing value preview, file size, read or direct log observation can prevent a hit. The [wire replay](../tests/Sandvisor.Tests/Integration/InspectorRuleReachabilityTests.cs) checks both profiles with supplied evidence. Live collection depends on guest version, tracked process lifetime, configuration and loss.
* The optional [hooks bundle](../src/Sandvisor.Service/Detection/Rules/Sandvisor.Hooks.json) adds 71 conditional rules in 29 groups. Selecting all four bundles enables 290 members, or 304 with the full switch. Omit the hooks entry to retain the previous selection. With no API rules selected, the timeline can still count API receipts but omits the semantic breakdown.

## Inspect guest API evidence

Check `SupportsApiHooking` for the current agent and the sandbox's effective `IsApiHookingEnabled` setting separately from the selected rules. A loaded bundle establishes rule availability only. Missing hooks, unsupported processes and missing reports leave behavior unknown. Call `HookCoverage.Assess(summary.BehaviorRules?.Window, supported, enabled)` for a receipt indicator alongside the effective settings. A silent enabled monitor returns `NoReceipts`. The indicator distinguishes unattributed counts, reports only and attributed calls in the displayed window. Earlier receipts remain visible after disabling capture. Incomplete or absent evidence cannot establish a benign verdict. Check the publisher architecture and sensor health during a Windows acceptance run.

1. **Distinguish requests from reports.** The [host adapter](../src/Sandvisor.Service/Detection/HookCatalog.cs) matches the canonical ID, API, module and category against the bundled specification. It recognizes 279 declared APIs across 15 categories and 43 guest report codes, including five monitor reports. The 28 `api.call` rules group selected requests for context. The 43 `api.signal` rules recognize specific guest reports. These facts are guest claims. An API request can fail and a successful return need not imply an observed effect. Unknown, pending and placeholder results remain unknown. Managed runtime ETW and synthetic memory capture rows only advance the cursor.
2. **Link the correct witness.** For `api.call`, query `TelemetryPageTab.Api` with `api:{EvidenceSequence}`. For `api.signal`, query `TelemetryPageTab.HookSignal` with `signal:{EvidenceSequence}`. This exact lookup returns a single minimized `HookSignal`, even if the recent summary has rolled over. Keep the link unavailable if an older service or a pruned row returns no record. Verify the actor and timestamp. Never substitute `GuestSequence`. Calls share the operation cursor with ETW. Reports use a separate cursor and can arrive on a page with no operations.
3. **Show nearby ETW separately.** Optional `NearbyEtw` links a second host row by `Event` and `EvidenceSequence` using the corresponding `file:`, `reg:` or `net:` lookup. `OffsetTicks` is ETW time minus call time. A pair requires the same live PID and process start key, a compatible operation, and exactly one candidate in each direction within 250 ms on the same page. Eligible pairs cover file deletion, registry writes and deletions, explicit moves (`MoveFileWithProgressW` and rename), and Winsock `connect` or `WSAConnect` alongside a complete unblocked kernel TCP connect. HTTP handle creation and file opens have no such link. Known failures, loss, competing candidates and page boundaries preclude pairing. The guest schema supplies no reliable shared target ID. A pair cannot confirm causality or increase operation totals. A mixed v2 sequence has its own ordered-event semantics in the [format guide](../tools/Sandvisor.OpenRules/FORMAT.md).
4. **Preserve coverage.** The service reuses an omitted process list only for an unchanged revision. Missing identities, duplicate sequences, counter changes and clipped evidence affect coverage. Hook-only loss interrupts dependent joins while independent ETW rules continue. A failed stream commit receives no credit acknowledgement. A database reopen restores findings and the timeline, and marks the interruption.
5. **Group by actor.** `ObservationSlice.Hooks` version 1 is optional. Each of the 24 retained actor/category entries counts attempts, distinct APIs, successful and failed returns, guest-reported unbacked callers, possible ETW pairs and reports. Subtract successes and failures from calls to get unknown returns. Calls already contribute to `ApiCalls`. A full breakdown gives reports priority and leaves omitted actors in the unattributed counts. Collection can continue matching beyond that display limit. The interval holds up to 16 rule references and favors warnings when full. Surface partial coverage.

The [portable pipeline tests](../tests/Sandvisor.Tests/Integration/InspectorHookPipelineTests.cs) exercise declared observations over synthetic binary frames. The [database tests](../tests/Sandvisor.Tests/Integration/InspectorHookDatabaseTests.cs) exercise both transports, independent cursors, evidence lookup, replay and rollback. They do not establish native producer coverage.

The wire format allows larger frames than the storage transaction. Both live transports require at most 2,000 process records, 4,000 rows per operation category, 4,000 reports and 512 health entries per page. The current agent pages within these limits. The service declines an oversized page before merging it. A stream closes without credit and polling retains the previous cursor. The producer must retry in smaller pages. Icon previews remain best effort.

A dense batch can exhaust the matcher budget. When reports are present, up to a quarter of that same budget is reserved for the independent signal cursor. The Inspector keeps counting admitted operations and marks truncated matching as partial. Acknowledging a stored batch does not mean every rule ran. A shutdown-only frame can return a credit without a database write only at the already committed cursor and without payload.

## Bind the Inspector

The [UI reference](inspector-ui-reference.md) and [offline native views and guided example](inspector-ui-reference.html) show how the nine views share evidence and selection state.

Read `TelemetrySummaryResponse.BehaviorRules` on the existing authorized summary route. Leave prior controls usable if the property or its optional `Window` is absent. Keep an unavailable source distinct from an active source with no matches. Use the existing grouped findings for the evidence list. They contain a representative event, occurrence count and optional artifact binding.

Create one [InspectorSession](../src/Sandvisor.Analysis/InspectorSession.cs) per run, epoch and model selection. Poll sequentially off the UI thread. The following example uses host-supplied providers. Passing no options leaves scoring disabled.

```csharp
var options = new ExperimentalScoringOptions { Mode = ExperimentalScoringMode.LocalModel };
var inspector = new InspectorSession(options, localScorer, localAdvisor);

// Repeat on each successful poll. Empty pages contain no new measurement.
if (summary.BehaviorRules?.Window is { Slices.Count: > 0 } window)
{
    await inspector.UpdateAsync(window, cancellationToken);
}

// Capture before awaiting model inference. Later polls cannot move the cutoff.
var clicked = inspector.Snapshot();
var plot = clicked.Scores;
var radar = clicked.PredictCategories(cancellationToken);
var explanation = await clicked.AnalyzeNowAsync(cancellationToken);
```

The service returns the latest 48 nonempty or lossy pages in version 1. Each interval ends at host receipt time in UTC. Observations represent changes since the preceding page. Long silent periods do not imply continuous monitoring. The client retains 256 intervals. A late join or omitted interval marks the report incomplete. A summary covers retained evidence and can lose earlier detail. Preserve a separate approved history if longer retention is required. Drop late results after a run or epoch change. Use a new session when changing models and label any replay separately.

| Control | Data to render |
| --- | --- |
| Experimental scoring | Off, local model, or explicitly selected feature baseline. Display the backend and predictor ID. A missing or failed local model yields an unavailable interval. |
| Suspicion over time | Plot `Points` using `EndUtc` and `Score` from 0 to 100. Higher means more preference for review. Break the line across `Gaps` and mark partial evidence. Show insufficient evidence as a distinct hollow marker. |
| Current, peak and overall | Use `Latest`, `Peak` and `Overall.Assessment`. If the latest point is unavailable, label any older score with its time. A peak can be an abstention. The overall assessment summarizes decisions and coverage across the run. |
| Why the score changed | Select a point to inspect all three weights, its evidence links, the interval and whether context reset. Show feature contributions only when the backend supplies them. |
| Category radar | Use `RunSummary.Axes` or the selected entry in `Slices`. Render the radar value and level with evidence, caveats and model version. Leave unknown axes blank. |
| ATT&CK | Group the rule links by candidate technique. Preserve the triggering actor, reference and interval. A mapping alone cannot establish intent. |
| Analyze so far | Capture the latest snapshot at the click. Show the cutoff and coverage while the local provider works. Label the hypothesis, alternative explanations, observed facts and limitations separately. |
| Final analysis | After the final poll, take a new snapshot. Allow the user to add selected network or file evidence. Keep the live result visible for comparison. |

The score is the rounded value of 100 times the suspicious weight. For routine, suspicious and insufficient weights of 0.33, 0.34 and 0.33, the score is 34 and review narrowly leads. With weights of 0.10, 0.19 and 0.71 the score is 19 and the model abstains. The scale has no fixed decision threshold. It is an uncalibrated preference. Never convert the remaining weight into a safety percentage or sum scores across time.

The [category predictor](../src/Sandvisor.Analysis/Categories/BehaviorCategories.cs) evaluates reviewed open signals per actor and interval, then combines supporting evidence within continuous segments. It is a deterministic, multi-label decision model. A radar value measures evidence strength independently of the experimental score. Office, mining and worm behavior lack direct support in the current packs and remain unknown. The [catalog](../src/Sandvisor.Analysis/Categories/BehaviorRuleCatalog.cs) reviews 233 IDs and maps 29 to 13 distinct Enterprise ATT&CK v20.2 Windows identifiers. The optional bundle adds 12 mapped reports across nine identifiers. The combined set covers 21 distinct identifiers, counting parents and sub-techniques separately. Generic calls carry no technique or radar credit. Repeated reports of one feature retain a single witness. Corroborating evidence must come from a different feature in the same continuous actor history.

## Connect a local model

Choose a trusted runtime in the unprivileged client. For three-choice inference, pass a callback to `LocalChoiceScorer` that applies the model's chat template, evaluates the supplied prompt and returns routine, suspicious and insufficient weights in that order. The prompt uses up to eight intervals, time deltas, event counts, selected reviewed hints and evidence quality. Version 2 adds compact hook columns and up to three category counts for each retained row. Dense hook windows use six intervals. Only reviewed descriptions from the host enter the choice prompt. The Advisor receives citable `hook:{interval}` records alongside rule and technique links. Never send raw API arguments, caller modules, report detail or extracted bytes to either model. Set a deadline and honor cancellation. Avoid accumulating a queue of model requests behind incoming telemetry. Keep polling independently, coalesce overlapping windows and expose lost intervals.

For an out-of-process model, [LocalInferenceSession](../src/Sandvisor.Analysis/LocalInference/LocalInferenceSession.cs) implements both provider interfaces. Use dedicated authenticated local streams per run and separate sessions for concurrent scoring and Advisor requests. The client owns process lifetime, access control, deadlines and closing both streams after failure. Use an offline runtime without tools or network access. The library does not start a model or authenticate an arbitrary pipe.

Each message starts with a four-byte little-endian byte count followed by UTF-8 JSON. Echo the complete version 1 header including session, request ID, run, epoch, model and operation. Reply to `score` with exactly one three-element `weights` or `logits` array. Reply to `advisor` with an `advisor` object matching the [prompt contract](../src/Sandvisor.Analysis/Advisor/AdvisorPromptFormatter.cs). A timeout, malformed reply or mismatched header cannot supply a later score. See the [pipe tests](../tests/Sandvisor.Tests/Integration/InspectorLocalInferenceTests.cs).

The Advisor supplies minimized interval counts, reviewed rule IDs, candidate techniques, score changes, coverage and optional final evidence. The model may propose intent and benign alternatives. A citation must be visible in the prompt. Factual rows come from the cited records. The model can still misinterpret valid evidence. Show its hypothesis as an inference. Identify the deterministic fallback and reason whenever local generation is unavailable or fails validation.

## Add file evidence after the run

Use the existing authorized `ExtractArtifactsRequest` flow for selected guest paths while the sandbox disk is still available. Verify that the extraction belongs to this completed run. Only the caller knows the extraction scope and skipped entries. Set `FinalArtifactMetrics.Partial` if anything was omitted or completeness is unknown. Never pass an arbitrary guest path to a host file API.

* Use `snapshot.AnalyzePostmortemAsync(metrics, token)` for aggregate counts or previously approved stream summaries. For before-and-after comparisons, use `ArtifactStreamAnalyzer.AnalyzeWithBaselineAsync` with two verified versions of the same file.
* For a selected Sandvisor ZIP, use `snapshot.AnalyzeArchiveAsync(run, epoch, approvedStream, metrics, token)`. Supply the independently recorded run and epoch. The reader accepts seekable archives up to 8 MiB and up to 16 files. It skips the manifest and inspects at most 1 MiB per entry in memory. It never extracts files onto disk. The caller retains responsibility for the original ZIP and its provenance.
* A truncated digest describes only the inspected prefix. A changed signature and rising entropy across many modified files can justify investigation. Unknown formats, compressed data and high entropy alone cannot prove encryption, ransomware or an intent to conceal activity. The prompt excludes names, raw bytes and file paths.

## Inspect a selected network capture

1. Record the run, epoch, boot association and capture completeness independently. The client accepts a bounded capture from an approved recorder. It does not turn on packet recording or change VM networking. Missing loss information cannot establish completeness.
2. Request socket detail only when needed. Set `IpcRequest.SocketEvidence = new SocketEvidenceQuery(run, epoch)` on the existing sandbox summary request. Check `BehaviorRules.SocketEvidence` for status and `TelemetrySummaryResponse.SocketEvidence` for the owner-authorized snapshot. The service keeps up to 4,096 tuples across 48 intervals in memory. A restart or stale scope can make detail unavailable. The boot token is opaque.
3. Call `PacketCaptureReader.ReadAsync(stream, run, epoch, token)` for classic PCAP or PCAPNG. The decoder limits input to 16 MiB and 50,000 packets. It keeps transport metadata, with explicit loss and unsupported record indicators. It does not verify packet checksums.
4. Offer an opt-in local Suricata scan. Let the user select a reviewed, compatible `.rules` file such as an approved ET Open subset. Set up a `SuricataRequest` with independently approved SHA-256 pins for the executable, self-contained offline YAML, capture and rules. Require regular EVE alert and total stats output. Run only in a trusted unprivileged context with private temporary storage. The runner stages the capture and EVE output transiently and executes a local process. It supplies no OS isolation for an untrusted executable or configuration.
5. Call `NetworkInspection.InspectAsync(request, capture, socketSnapshot, sourceComplete, expectedBoot, token)`. Check status, reason, packet count, loaded rules and capture-level alerts separately. Use `Correlation.Flows` for the network panel. A rejected or incomplete scan cannot establish a clean result.
6. When verified `Signals` exist, call `snapshot.WithNetworkEvidence(scan)` to create a separate Advisor snapshot. Only exact links to retained complete intervals qualify. An ambiguous tuple leaves other independently verified tuples available. Never promote a process-only association to a rule hit. The original score history stays unchanged.

The correlator compares TCP or UDP, both endpoints, process generation, lifetime, direction, clock and evidence quality. The default witness window extends 100 ms on each side of the socket event. Long TCP sessions, tuple reuse, loopback with two plausible actors, loss and address translation can leave traffic unattributed. Show unresolved traffic at capture level. Never guess from a remote address or PID alone. The [offline scan test](../tests/Sandvisor.Tests/Integration/InspectorSuricataTests.cs) uses one benign UDP packet and a synthetic rule. It requires an approved local Suricata 8 executable and its hash in `SANDVISOR_TEST_SURICATA` and `SANDVISOR_TEST_SURICATA_SHA256`. No external rules ship with this feature.
