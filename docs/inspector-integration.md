# Windows Inspector handoff

[简体中文](inspector-integration.zh-CN.md) · [Service and matcher](behavior-detection.md) · [Desktop API and examples](inspector-analysis.md) · [Replay tool](../tools/Sandvisor.OpenRules/README.md)

Start with one monitored Windows sandbox and its existing summary request. Keep the process tree and event tabs usable when the summary has no `BehaviorRules` or the optional timeline is absent. The change supplies the backend and client libraries. Windows desktop controls, a model runtime, capture setup and any external rules remain separate work.

The [UI reference](inspector-ui-reference.md) walks through the nine views in the macOS prototype and suggests Windows adaptations. Download the [native views and guided example](inspector-ui-reference.html) to explore it offline in a browser.

## Follow one observation

1. The [guest collector](../src/Sandvisor.GuestAgent/Telemetry/KernelTelemetryCollector.cs) pages operations and process snapshots. A start key distinguishes reused process IDs. A bounded page may carry a process prefix. Its revision orders those actors for lookups while the full snapshot acknowledgement stays pending. The binary frame stores the prefix revision in the existing revision word with its presence bit clear. Older readers ignore that word. Older pages without a revision cannot supersede a known revision.
2. The [service](../src/Sandvisor.Service/Detection/OpenRuleRun.cs) projects events and runs [the matcher](../src/Sandvisor.Matcher/OpenRules). The service groups findings, saves evidence references and optionally records intervals. API requests, guest reports and nearby kernel observations have different meanings. A request alone cannot establish success. A nearby event is supporting evidence. Check process identity and lifetime before showing an association.
3. In the Windows client, create one [InspectorSession](../src/Sandvisor.Analysis/InspectorSession.cs) per run, epoch and model choice. Apply polls serially off the UI thread. Bind the grouped findings first, then the selected actor, interval and evidence. The [example](inspector-analysis.md#bind-the-inspector) covers score history and the two Advisor actions. Portable matching and analysis target .NET 10. The guest and authorized service own collection and storage.

## Select features deliberately

| Desktop feature | Activation and expected result |
| --- | --- |
| Open rules (Engine A) | With monitoring enabled, the default profile selects 219 of 233 rules. The [full profile](inspector-analysis.md#start-a-monitored-run) enables 14 additional informational rules. File reads, value previews and measured sizes depend on actual sensor inputs. |
| API monitor | Select the hooks bundle and check capability, sandbox setting and [observed receipts](inspector-analysis.md#inspect-guest-api-evidence) separately. The 28 API request and 43 report rules bring the totals to 290 or 304. Never infer hook coverage from a loaded profile. |
| Score timeline (Engine B) | Enable behavior slices and explicitly select a [local provider](inspector-analysis.md#connect-a-local-model). Scoring defaults to off. Higher scores mean more reason for review. Show abstention, unavailable input and gaps distinctly. Model accuracy needs separate validation. |
| Radar and ATT&CK | Use the deterministic category predictor even with scoring off. The default mappings cover 13 candidate technique IDs and reach 21 with hooks. Preserve unknown axes and show the supporting actor and interval. |
| Network | Socket evidence requires slices. A user supplies a trusted Suricata 8 installation, local rules and an authorized offline capture. Show [unattributed alerts](inspector-analysis.md#inspect-a-selected-network-capture) at capture level. Only exact matches to retained sockets can enrich the Advisor. A generic signature ID cannot establish a feed publisher. |
| AI Advisor | Freeze a snapshot when the user asks about intent. After the final poll, take another snapshot and let the user opt into [artifact evidence](inspector-analysis.md#add-file-evidence-after-the-run). Present facts, possible intent, alternatives and missing evidence separately. No model or rule feed is downloaded. |

## Open rule provenance

Three independent authors worked in separate directories. Each received the Sandvisor rule schema, the public compatibility fields for its family (ID, group, event, severity and default state) and functional requirements. They wrote the predicates, thresholds, labels and explanations without access to earlier rule bodies, external signature collections or the other authors’ drafts. Review used synthetic event traces and Windows policy templates. Stable IDs let existing profiles, annotations and tests keep referring to each behavior. Match behavior can change under an existing ID. Record the effective pack digest with a run.

| Family | Scope | Example boundary to retest |
| --- | --- | --- |
| [Community](../src/Sandvisor.Service/Detection/Rules/Sandvisor.Community.json) | 89 rules for launches, files and policy activity | Check machine backup settings against WindowsBackup.admx. A redirected write cannot prove a policy took effect. |
| [System](../src/Sandvisor.Service/Detection/Rules/Sandvisor.System.json) | 123 rules for system changes and persistence | A Task Manager setting write is informational. Escalation needs the user policy location and an exact restrictive preview. |
| [Monitoring](../src/Sandvisor.Service/Detection/Rules/Sandvisor.Monitoring.json) | 21 rules for trace channels, task files and rename bursts | Repeated renames of one path cannot meet the distinct-path test. Overlapping bursts share one radar feature. |

The optional hook bundle uses the guest's declared API identities and report codes. For new checks, describe the observable behavior first, verify the event fields against the producer, and write an original rule with positive and near-miss traces. Do not import or translate external signatures into these packs.

## Verify a change

1. Follow the [Windows build and release checks](behavior-detection.md#release-checks). Run the [reference trace](../tools/Sandvisor.OpenRules/examples/reference.jsonl) with the three defaults. Expect ten hits, partial coverage beginning on row 8 and exit code 3. Rows 9 and 10 distinguish an ordinary write from a restrictive setting.
2. Inspect the [wire replay](../tests/Sandvisor.Tests/Integration/InspectorRuleReachabilityTests.cs), [hook database tests](../tests/Sandvisor.Tests/Integration/InspectorHookDatabaseTests.cs) and [offline scan test](../tests/Sandvisor.Tests/Integration/InspectorSuricataTests.cs). Synthetic reachability proves supplied evidence can reach the Inspector. It cannot measure live sensor coverage or false positive rates.
3. On an isolated Windows x64 test system, confirm actual API receipts for a benign process, collect matching kernel events, test reconnect and shutdown, then reopen the summary. Check live registry previews and path representation. A numbered control set can miss a rule expecting CurrentControlSet. Never treat every numbered set as active.
4. Back up the profile before enabling options. Restore the compatible profile before downgrading. An old hooks-only checkpoint can recount process generations once on first reconnect if it lacks stored identities. Retain loss indicators and check final evidence independently after a transport interruption. Critical alerts take priority over waiting for process metadata. Such a report can be stored without a verified actor and will not produce a process-level hook finding.
