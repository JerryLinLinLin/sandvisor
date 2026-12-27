English · [简体中文](inspector-ui-reference.zh-CN.md) · [Windows handoff](inspector-integration.md)

# Inspector UI reference for Windows

This guide describes the nine views implemented in the macOS prototype and suggests ways to adapt them to Windows. The integration supplies the backend and client libraries. Windows developers can rearrange the layout, combine views or implement them in stages.

[Download the offline Inspector](inspector-ui-reference.html) and open the raw HTML file in a browser. It includes two independent examples.

* Native Inspector shows 17 states rendered from the SwiftUI views at 1180 × 830. The review harness used a synthetic archive of 18 intervals over 26.8 seconds. It replaced identifying labels and omitted unavailable integrations. The tabs and marked controls switch between renders. Select “Show links” to see them. Other controls are static.
* Guided example redraws a shorter run of six intervals over twelve seconds. Use it to exercise cross-view navigation and compare two Advisor cutoffs. Both examples use invented observations, scores and interpretations. They read no live evidence and run no models.

## Trace the selected interval

1. Open the native Analysis view at 4.4 seconds. P3 moved a script into a Startup folder. The selected Mac behavior score is 75. The green 12 in the header belongs to Engine B at the end of the run.
2. Select the P3 row. Events shows the Engine B peak of 86 and the records for interval 3. The P2 socket activity in the same interval belongs to another process. The saved interpretation at the right covers the entire run.
3. Choose Timeline. Its interval selector stays on 3. Return to Analysis and choose Latest. The cumulative Mac score ends at 43. Open Advisor to compare the peak and last review scores. The score change alone cannot explain intent.
4. In API, compare Signals with Source quality. The replay contains receipts but gives no proof of live ARM64 support. In Network, expand the packet row and compare guest flow matches with retained process links. The example titles, identifiers and hashes are illustrative.

## Connect the Windows client

| Boundary | Owner and contract |
| --- | --- |
| Collection → service | The guest publishes observations. The service matches open rules and exposes the [authorized summary](../src/Sandvisor.Core/Models/TelemetryModels.cs). The GUI reads `BehaviorRules`, `GraphProcesses` and related rows. The service controls capture settings. |
| Summary → analysis | Keep one [InspectorSession](../src/Sandvisor.Analysis/InspectorSession.cs) per run, epoch and model selection. Feed nonempty windows sequentially off the UI thread. Await each `UpdateAsync` before submitting the next window. Consecutive windows can repeat intervals. Replace the displayed grouped totals on refresh. Adding them again duplicates hits. |
| Analysis → UI | Keep a client index of accepted `Window.Slices` for browsing. Use [Snapshot()](../src/Sandvisor.Analysis/InspectorSnapshot.cs) for scoring, radar and Advisor. The service window holds up to 48 intervals. The analysis session retains up to 256. Show missing ranges. Preserve the original tree if the service omits the window. |
| Navigation → detail | Store run, epoch, interval index, optional actor alias and signal reference with the originating view and filters. Only a verified link can resolve a detail row. A signal reference, a display ordinal and an operation sequence serve different purposes. |
| Completion → report | Take a new snapshot after the final poll. Keep the click-time snapshot intact. Discard late responses for a different run or epoch. The client supplies model isolation, cancellation, report storage and retention policy. |

The [C# integration example](inspector-analysis.md#bind-the-inspector) shows the poll and snapshot calls. Use the prototype to review layout and transitions. Windows should source all values from its own contracts. The Mac scoring formula, archive format, sensor labels and packet recorder are outside the portable client library.

## Where to extend the existing Windows Inspector

1. Start at [InspectorViewModel.ApplySummaryAsync](../src/Sandvisor.App/Inspector/InspectorViewModel.cs). Its current `AreSummariesEquivalent` check ignores `BehaviorRules` and `SocketEvidence`. Dispatch behavior updates before the early return or extend the comparison. Test with two replies that keep the same `LastSequence` and operation counts but change coverage or socket availability. The badge should update once. Repeated slices must leave the chart unchanged.
2. Keep selection and score state in the view model. Bind the top strip and pages in [InspectorView.axaml](../src/Sandvisor.App/Views/InspectorView.axaml). Extend the [existing drawer](../src/Sandvisor.App/Views/InspectorDetailDrawerView.axaml) to show the representative witness, offset and coverage. Use the view model’s `BuildPageQueryRequest` to pass the correct lookup key.
3. Reuse the [process key logic](../src/Sandvisor.App/Inspector/InspectorViewModel.ProcessTree.cs) and [graph and detail builders](../src/Sandvisor.App/Inspector/InspectorViewModel.GraphAndDetails.cs). The tree can use a time-based display key when the start key is absent. Require stronger identity for a verified join.

## Follow one finding in the guided example

In Analysis, select the Startup folder finding at eight seconds. Check that Events opens interval 4 for process P2. Go back, then open Advisor and compare the eight-second snapshot with the final interpretation at twelve seconds. Collection was incomplete between eight and ten seconds. Later evidence should affect only the final interpretation.

1. Keep the run selector, collection status, rule counts and latest Engine B result visible. If the newest interval is unscored, show when the last score was recorded.
2. Start on Analysis. Let users follow a finding, chart point, radar axis or candidate technique to supporting evidence and return to their previous selection.
3. Use Events as the shared detail view. Preserve the run, collection epoch, interval, process generation and evidence reference across views. Clear stale selections on a new run.
4. Offer the final report after the last poll. Let the user opt into model interpretation and artifact inspection separately. Show which evidence was available when each interpretation ran.

## The nine views

### Analysis

Why should I look closer? The left column groups a behavior score ring, two six-axis radars and candidate ATT&CK[^attack] techniques. The right column shows a stepped history, coverage gaps and evidence for the selected interval. Selecting a radar axis reveals its sources.

Keep the score direction explicit. The prototype’s cumulative behavior score falls as risk increases. Engine B’s review score rises with suspicion. Plot Engine B directly on Windows. The two scores use different evidence, so subtracting either from 100 cannot produce the other.

See [InspectorSnapshot.Scores · PredictCategories()](../src/Sandvisor.Analysis/InspectorSnapshot.cs).

| Control | Windows source | Interaction and limit |
| --- | --- | --- |
| Score ring and history | `Scores.Points` · `Latest` · `Peak` · `Gaps` | At 4.4 s the Mac ring reads 75. Engine B’s review score peaks at 86, then returns to 12 at 26.8 s. Use the rising review scale for the Windows chart. Keep the current value visible when scrubbing. |
| Radar and techniques | `PredictCategories()` · `RunSummary.Axes` · `Slices` | Choose the retained history (up to 256 intervals) or one interval. Skip axes where `IsUnknown` is true. Follow `Evidence` by `SliceIndex` and `SignalReference`. Group candidate techniques from `BehaviorSignal.Techniques`. |

[ScoringContracts.cs](../src/Sandvisor.Analysis/Scoring/ScoringContracts.cs)

### Graph

Which process was responsible? A process graph links observed actors to related activity. Select a node to inspect its evidence. Switch between cumulative scope and a single interval, and jump from the detail view to Events.

Start from the existing process tree. Identify each actor by run, collection epoch and process generation. Reuse the same display name across views. Mark provisional or missing parents as unresolved.

See [Process tree · BehaviorRules.Findings · evidence references](inspector-analysis.md#bind-the-inspector).

| Control | Windows source | Interaction and limit |
| --- | --- | --- |
| Process sidebar and edges | `GraphProcesses` · `ProcessStartKey` · `ParentProcessStartKey` | Within a run and epoch, match both ends by `BootSeq` and start keys, then check process IDs. Leave ambiguous parents unresolved. P3 is a display label. |
| Layers and node details | `GraphFiles` · `GraphRegistry` · `GraphNetwork` | Build layout and filters in the client. Resolve a node to its observed lifetime before attaching rows. An opaque signal alias needs a verified mapping to that process. |

[TelemetryModels.cs](../src/Sandvisor.Core/Models/TelemetryModels.cs)

### Timeline

When did this happen? Process lanes share one time axis. A range selection dims activity outside the window. Actor filters, interval stepping and partial-coverage bands help relate a score change to the underlying activity.

Plot scores at interval end times and keep the original timestamps for individual records. Leave gaps visible. A bar covering observed activity gives no guarantee that the process ran for the full span.

See [BehaviorRules.Window · ObservationSlice.EndUtc](../src/Sandvisor.Analysis/ObservationSlice.cs).

| Control | Windows source | Interaction and limit |
| --- | --- | --- |
| Time range and lanes | `ObservationSlice.Index` · `EndUtc` · `Partial` | Use host receipt time for interval boundaries. Derive actor activity from timestamped rows. The aggregate counters cannot reconstruct continuous process lifetimes. |
| Interval explanation | `ScoringPoint.Weights` · `EvidenceLinks` · `ContextResetBeforeSlice` | For interval 3 show 9% routine, 86% review and 5% insufficient evidence. Show a contribution only when supplied in `FeatureFactors`. Model input byte counts are specific to the prototype. |

[ObservationWindow.cs](../src/Sandvisor.Analysis/ObservationWindow.cs)

### Artifacts

What changed on disk? File evidence separates requests, successful responses, other outcomes and unresolved results. Retained versions and contributing actors give the reviewer a route back to the relevant interval.

Allow extraction only for authorized evidence. Distinguish a path match from a verified file revision. A write request, a successful return or high entropy alone cannot establish encryption.

See [Artifact bindings · AnalyzeArchiveAsync()](inspector-analysis.md#add-file-evidence-after-the-run).

| Control | Windows source | Interaction and limit |
| --- | --- | --- |
| Version details | `TelemetryPageTab.Artifacts` · `BehaviorRuleFinding.ArtifactBinding` | The Windows artifact row identifies a guest path. `ArtifactBinding` describes the matching policy (`path` or `version`). Look up the row by its own item key. Verify any saved revision independently. |
| Final comparison | `ExtractArtifactsRequest` · `ArtifactStreamAnalyzer.AnalyzeWithBaselineAsync` | Extract approved paths before disposal. Compare only independently retained streams of verified versions of the same file. Pass aggregate metrics with `Partial` when collection was incomplete. Keep file bytes out of the model. |

[ArtifactStreamAnalyzer.cs](../src/Sandvisor.Analysis/Advisor/ArtifactStreamAnalyzer.cs)

### API

What did the probe actually see? A review view, API[^api] calls and source quality are separate views. Actor selection and interval links distinguish recorded calls from guest reports and kernel observations.

Show support, enablement, recorded calls and collection loss separately. Keep counts visible even when the actor is unknown. A nearby kernel event supports a call but cannot prove success.

See [HookCoverage.Assess() · ObservationSlice.Hooks](inspector-analysis.md#inspect-guest-api-evidence).

| Control | Windows source | Interaction and limit |
| --- | --- | --- |
| Calls, reports and loss | `HookCoverage.Assess(window, supported, enabled)` · `ObservationSlice.Hooks` | Use actual agent support, effective settings and receipts. The ARM64 replay shows why a nonzero count cannot establish live coverage. A guest report and a requested call are different records. |
| Open the witness | `TelemetryPageQueryRequest.LocateItemKey` · `EvidenceSequence` | For `api.call` use tab `Api` with `api:{EvidenceSequence}`. For `api.signal` use `HookSignal` with `signal:{EvidenceSequence}`. Verify actor and time. Display optional `NearbyEtw` separately. |

[HookCoverage.cs](../src/Sandvisor.Analysis/HookCoverage.cs)

### Network

Can this flow be attributed? A process sidebar narrows live socket activity. The network view also separates capture status, per-flow attribution and provider results. A linked flow can open the related interval.

Start with socket observations. Offer a separate offline Suricata scan of an approved capture. Keep ambiguous alerts at capture level. Enrich an Advisor snapshot only for an exact match to a retained socket in a complete interval.

See [NetworkInspection.InspectAsync() · WithNetworkEvidence()](inspector-analysis.md#inspect-a-selected-network-capture).

| Control | Windows source | Interaction and limit |
| --- | --- | --- |
| Socket list | `GraphNetwork` · `TelemetryPageTab.Network` · `SocketEvidenceQuery` | Use network rows for the live list. The service exposes status through `BehaviorRules.SocketEvidence`. Only an authorized request for this run and epoch can return tuple detail in `summary.SocketEvidence`. |
| Capture and alerts | `NetworkInspection.InspectAsync()` · `Correlation.Flows` · `WithNetworkEvidence(scan)` | Scan an approved capture with separately supplied Suricata rules. Of 18 example flows, 14 match guest evidence, two are ambiguous and two unknown. Require verified signals for a new Advisor snapshot. A scan leaves scores and radar unchanged. |

[NetworkInspection.cs](../src/Sandvisor.Analysis/Suricata/NetworkInspection.cs)

### Advisor

What might the program be trying to do? The user can request an interpretation during a run, select cited intervals, and request a separate final interpretation. A local summary remains available when model output is unavailable.

Freeze the snapshot before starting inference. Show the cutoff, facts, possible intent, alternative explanations and missing evidence. Preserve the earlier answer after the final poll. Keep automatic final analysis opt-in.

See [Snapshot() · AnalyzeNowAsync() · AnalyzePostmortemAsync()](inspector-analysis.md#connect-a-local-model).

| Control | Windows source | Interaction and limit |
| --- | --- | --- |
| Analyze now | `InspectorSession.Snapshot()` · `ThroughIndex` · `AnalyzeNowAsync()` | Freeze at the click, before waiting for the model. Display the cutoff, hypothesis, alternative explanations and citations. Selecting a historical point does not rewind the available snapshot. |
| Auto post-mortem | `AnalyzePostmortemAsync(metrics, token)` · `AnalyzeArchiveAsync()` | After the last poll use a fresh snapshot. Preserve the earlier answer separately. Keep evidence browsing available with inference off, cancelled or unavailable. |

[AdvisorModels.cs](../src/Sandvisor.Analysis/Advisor/AdvisorModels.cs)

### Report

What can I conclude after the run? The report has a pending state, key metrics, findings and a summary mode. Evidence rows return to the relevant interval. Network findings link back to Network.

Wait for the final poll. Show partial coverage prominently. Keep the summary usable without a model. Never describe an incomplete scan as a clean result.

See [BehaviorRules · InspectorSnapshot.ThroughIndex](inspector-analysis.md#bind-the-inspector).

| Control | Windows source | Interaction and limit |
| --- | --- | --- |
| Summary and coverage | `BehaviorRules.Status` · `Partial` · `Truncated` · `Scores.Overall.Assessment` | Display the retained range, gaps and source status. Distinguish three rule hits from the five displayed signals in this example. Count unique candidate techniques separately. |
| Key findings | `BehaviorRules.Findings` · `MemberIds` · `Occurrences` · `WitnessUtc` | Keep one representative witness distinct from the group count. Windows owns report layout, saving and archive navigation. Disclose the scope of any optional capture and artifact evidence. |

[InspectorSnapshot.cs](../src/Sandvisor.Analysis/InspectorSnapshot.cs)

### Events

What is the evidence for this claim? The event browser combines a summary strip, an optional score history, searchable intervals and an event detail pane. Other views open the selected interval and can carry the selected actor when available.

Use stored evidence references to open details. The timeline retains a limited number of intervals. Explain when an older record has expired. Never substitute a nearby record or another process with the same ID.

See [BehaviorRules.Window.Slices · BehaviorRules.Findings](behavior-detection.md#inspector-contract).

| Control | Windows source | Interaction and limit |
| --- | --- | --- |
| Rows and search | `BehaviorRules.Window.Slices` · `BehaviorSignal.Reference` · `Actor` | Scope a signal to the run, epoch and interval. Filter authoritative detail rows separately. At 4.4 s, P2’s connections and P3’s file rename share a time interval but have different owners. |
| Evidence and return | `BehaviorRuleFinding.Event` · `EvidenceSequence` · `ProcessStartKey` | Route a retained witness by event type and sequence. Scope process starts by boot and start key, then verify the process ID. Keep the previous selection on return. If a row expires, explain the gap. |

[BehaviorRuleSummary.cs](../src/Sandvisor.Core/Models/BehaviorRuleSummary.cs)

## Implementation sequence

| Phase | Deliverable | Acceptance check |
| --- | --- | --- |
| 1 | Run header, Analysis and Events | Select a suspicious point, follow the finding and return to the same run and interval. An older service without a window keeps the existing process tree usable. |
| 2 | Graph, Timeline, Artifacts, API and Network | Distinguish two actors that reused a process ID. Unknown attribution, missing previews and gaps remain visible. Only supported actor links appear. |
| 3 | Advisor and Report | Trigger analysis, let another interval arrive, then finish the run. The first explanation retains its original cutoff. The final one can cite the later evidence. |

Reuse the Windows navigation, process tree and details pane where practical. Graph layout, search, archive browsing and report presentation remain client responsibilities. See the [binding examples](inspector-analysis.md#bind-the-inspector).

[^api]: An application programming interface (API) lets software request an operation. This view displays calls and reports recorded by the guest monitor.
[^attack]: MITRE ATT&CK is a knowledge base of adversary tactics and techniques. A candidate mapping connects evidence to a technique. It cannot establish malicious intent on its own.
