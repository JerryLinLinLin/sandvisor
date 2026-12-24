# Reducing noise in the Behavior Inspector

An application saves the same setting five times. The Inspector can show one informational row with five observations, four repeats and a link to the latest write. A later restriction in that group raises the severity and becomes the evidence. Another routine save cannot replace that stronger evidence.

The service can mark repeats and move them below fresh informational findings. This option starts **off**. It keeps the first match, every subsequent occurrence in the count and all the telemetry that would otherwise be stored. It makes no judgment about whether an application is safe.

## Enable the service option

Set `markRepeatedInfo` in the service data root's `detection/engines.json`. Keep the existing sources and the file read option. A complete example using only the three bundled sources follows.

```json
{
  "version": 1,
  "markRepeatedInfo": true,
  "sources": [
    { "bundle": "community" },
    { "bundle": "system" },
    { "bundle": "monitoring" }
  ]
}
```

This is a service-wide setting. It works with both v1 and v2 rule files. An administrator must apply it using the [service configuration procedure](behavior-detection.md) and restart the service. Removing the property or setting it to `false` stops new markings. A malformed setting makes the rule selection unavailable. Older strict readers may reject this key, so remove it before downgrading.

## Which findings qualify

The first qualifying event opens a 30-second interval measured in guest event time. At exactly 30 seconds, the next matching event starts a new interval. Repeats cannot keep extending the interval. Each tracked group stores one recent comparison, bounded by the service limit of 128 findings.

The comparison stays within a sandbox, VM run, guest agent instance, rule source, group or ungrouped rule, and member rule. The PID, positive process start key, process name, event kind and every projected field must match exactly. The service keeps a temporary digest of those fields in memory. It never puts comparison data into the finding.

| Latest reason | Requirements in addition to the common checks | Interpretation |
| --- | --- | --- |
| `same_registry_preview_30s` | `registry.set` with key, value name and nonempty data preview | The previews match. Two complete values may still differ. |
| `same_file_30s` | `file.create`, `file.read` or `file.write` with path, positive size and either a valid nonzero SHA-256 digest or a bound file ID and version | The observed file metadata matches. Requests may differ in unobserved parameters or fail. A path by itself never qualifies. |

Only a stored operation that matched single-event informational rules in the same source qualifies. A group must have exactly one matching member on that operation. Sequences, thresholds, graphs, elevated severity, changes of actor or target, missing required values and backdated observations stay prominent. A partial source or a truncated summary loses its live hints. An unresolved non-root process generation also prevents marking, even while independently verified process and file relationships can still match. A database reopen clears all live windows and hints. A compatible checkpoint keeps historical counts even when marking is later disabled.

Files without a size and identity are common in live traces. No repeat tag is expected for those files. The current live projection has no file version. Registry previews may also be unavailable. Never manufacture either field for noise reduction.

## Desktop and CLI contract

Read `TelemetrySummaryResponse.BehaviorRules` or the CLI's `data.behaviorRules` in `telemetry summary <sandbox> --json`. No graph or icon switch is needed. A missing summary means the client has no result. Display unavailable, partial and truncated states beside the findings.

| Field | Meaning |
| --- | --- |
| `markRepeatedInfo` | Current service option. Missing means off. |
| `findings[].occurrences` | Matched observations for this group. Multiple matching members for one operation count once. |
| `findings[].repeatedInfoCount` | Historical subset of occurrences marked as repeats. Missing means zero. |
| `findings[].latestInfoRepeat` | Reason for the latest observation only. An absent or unknown value means display normally. It describes the time of the event, not a timer for hiding it. |
| `findings[].witnessUtc`, `evidenceSequence` | Time of the strongest retained witness and, when available, its row in the host timeline. For a process start, locate the process by PID and start key. |
| `findings[].artifactBinding` | For a retained mixed file and process graph, `path` means path correlation only. A file could have been replaced. Only `version` requests an exact artifact revision. Absence makes no identity claim. |

The following controls are recommendations for the desktop. The service and CLI already expose the data.

* **Mark repeated informational activity** belongs in administrator settings. Show the active setting returned by the service and indicate when a change awaits restart.
* **Sort repeats last** belongs in the Inspector. The service orders by severity, then fresh before repeated, then most recent first. Offer chronological sorting and show all rows in either order. Include the repeat count, the reason in plain language and a link to the witness. The bounded summary does not store a separate list of every contributing event.
* **Notify on findings** can default to off, with a suggested threshold of Suspicious. For informational notifications, never mute the first observation, a new actor, a severity increase or an uncertain run. A poll can include both a change and a repeat. Only treat an update as pure repetition if the increase in occurrences equals a positive increase in repeats and the latest reason is known. Require a continuous run, complete coverage, the same source ID and digest, grouping flag, group and actor generation. If run continuity cannot be established from the available data, show the update.

## Collection, rule exceptions and local baselines

The guest already combines selected file observations for the same actor, action and path within two seconds. Counts refer to delivered operations. Turning off repeat marking cannot reconstruct guest events that were never delivered. A rule's `except` condition also has a different effect. It prevents a finding, so test it against both ordinary and positive examples before using it.

For a [local baseline](open-rule-editor.md#reducing-noise-without-losing-evidence), repeat an idle run and each ordinary workload separately on the same template and software versions. Compare trigger counts and inspect changed targets, actors and severity. Reject incomplete captures as evidence of absence. Refresh comparisons after a template, software, monitoring or rule revision. The service does not learn exceptions across runs. Avoid permanent exclusions by application name, publisher or folder.
