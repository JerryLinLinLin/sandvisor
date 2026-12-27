# Sandvisor open rules

Enable behavior monitoring for a sandbox to collect events. Sandvisor checks these events against local JSON rule packs. A rule describes an observation worth reviewing. A match does not block an operation or prove that it succeeded.

## Default selection

| Reference file | Behavior | Active rules | Off |
| --- | --- | ---: | ---: |
| [Sandvisor.Community.json](Sandvisor.Community.json) | Behmon.A covers process launches, file activity and user or system settings. | 75 | 14 |
| [Sandvisor.System.json](Sandvisor.System.json) | Behmon.B covers startup, sign-in, desktop restrictions and other system changes. | 123 | 0 |
| [Sandvisor.Monitoring.json](Sandvisor.Monitoring.json) | Behmon.C covers monitoring channels, task files and bursts of document renames. | 21 | 0 |
| Total | 233 rules, with 178 informational and 41 suspicious rules active. | 219 | 14 |

The optional [hook pack](Sandvisor.Hooks.json) adds 71 conditional rules. Add `{ "bundle": "hooks" }` as a source and enable API monitoring separately on a supported guest. It consumes guest reports and API requests. A request alone cannot demonstrate an effect. The service accepts up to four sources. A local file needs a free slot.

The service embeds its default packs. Editing a reference copy beside the service leaves the active selection unchanged. To change a default, edit a personal copy and replace that source in the profile below. Keep the shipped reference files intact so you can compare revisions.

A rule such as `Behmon.B.autostart.run` identifies one pattern within the `Behmon.B.autostart` group. Related patterns share a group title. For example, startup folder activity and a registry startup entry can contribute to the same group. The command-line replay prints each rule match. A grouped view can retain the contributing IDs and display the highest matching severity.

## Choosing a version

The three default packs use version 2. The starter below uses version 1. You can run both together. Keep the profile itself at version 1. Use version 2 for reusable lists, nested conditions, wildcards, regular expressions, case selection, numeric checks and correlations across processes or files. The [format reference in the source repository](../../../../tools/Sandvisor.OpenRules/FORMAT.md) links to both editor schemas. Validate the complete selection with the matching version of the tool.

## Create a personal pack

Save the following example as `MyRules.json` in a local working directory. It selects report files under a particular folder and ignores files in other folders.

~~~json
{
  "version": 1,
  "rules": [
    {
      "id": "personal.reports.created",
      "title": "Report created in the demo folder",
      "description": "Records a file creation event for a report under the demo directory.",
      "group": "personal.reports",
      "groupTitle": "Demo reports",
      "severity": "info",
      "enabled": true,
      "event": "file.create",
      "where": {
        "path|startsWith": "C:\\Demo\\",
        "path|endsWith": ".report"
      }
    }
  ]
}
~~~

Use a stable rule ID unique across all selected files. IDs are case insensitive and remain reserved while disabled. Give related rules the same `group` and `groupTitle` within a file, or omit both fields. A short `description` can explain why the observation matters and what might cause it during ordinary use.

In this simple form, every condition in `where` must match. A list of values accepts any listed alternative. Plain field names test equality. The operators `|contains`, `|startsWith` and `|endsWith` test parts of a string. Double each backslash in JSON paths. An optional `except` object excludes an event when its expression matches. If a required field is missing and the result is uncertain, the matcher withholds the hit.

Use `info` for context, including common setup actions. Use `suspicious` for a narrow observation that needs review. Reserve `malicious` for independently validated, high-confidence evidence. None of the defaults labels an ordinary process launch malicious.

For a sequence example, inspect `Behmon.C.sysmonchange.sequence`. Its `after` condition requires a prior command line mentioning Sysmon. The later settings write must come from the same process generation within 60 seconds. For a threshold example, `Behmon.C.renameburst.documents` uses `count` with `withinSeconds`. One file may be renamed several times. Do not use `after` and `count` on the same rule.

## Match Windows paths across drives

Use `windowsPath` in a version 2 rule to match the full path. Start with `?:\` for any drive letter or `D:\` to restrict the rule to one drive. The pattern checks the path text alone. A second Windows installation on another drive can match too.

Within a component, `*` matches zero or more characters and `?` matches one character. Under Win32 rules a question mark can also match zero at a dot or the end of a name. Neither crosses a backslash. A single `**` between components allows zero or more folders. Double each backslash in JSON.

```json
{
  "path|windowsPath": "?:\\Users\\*\\AppData\\Local\\Temp\\**\\*"
}
```

This condition matches both `D:\Users\Sam\AppData\Local\Temp\setup.exe` and `D:\Users\Sam\AppData\Local\Temp\bin\setup.exe`. The Startup rules end in `\Programs\Startup\*` so they match only immediate entries. A file under `Startup\Backup\` does not trigger them.

## Version 2 examples

Search for these IDs in the three reference files to see the nine additions.

| Rule | What it shows |
| --- | --- |
| `Behmon.A.discovery.inventory` | Match Whoami and Tasklist under one command shell. Both parent links must be known. |
| `Behmon.A.archivechild.temp` | Follow a script host to its child shell and then to a write by that child. The write does not prove execution. |
| `Behmon.A.staging.url` | Check a PowerShell URL argument followed by a positive write size on a temporary program or script. |
| `Behmon.B.startupscript.staged` | Link a temporary script and a startup setting through the same process. The setting may refer to a different file. |
| `Behmon.B.startupscript.renamed` | Require a drive-qualified source and a script destination. Use `windowsPath` to limit the new path to an immediate entry in a Startup folder. |
| `Behmon.B.restrictions.paired` | Require two different restrictive policy values in 30 seconds. Rewriting the same value cannot satisfy the pair. |
| `Behmon.C.sysmonsettings.disable` | Check for an exact zero preview of the Sysmon operational channel's own `Enabled` setting. |
| `Behmon.C.etwsettings.disable` | Apply the same check specifically to the Windows tracing diagnostics channel. |
| `Behmon.C.renameburst.distinct` | Count distinct source paths and exclude common backup or temporary suffixes. |

The [mixed graph examples in the source repository](../../../../tools/Sandvisor.OpenRules/examples/activity-graph.json) are separate teaching rules. In `example.launch`, a parent reports an executable creation request and a child starts at the same path within 30 seconds. The two actions share `artifact: 0` and use different actors. The child names the first action in `after: [0]`. A `child` edge requires a verified parent relationship.

A matching path cannot establish which file revision ran. For `identity: "path"` use `info` or `suspicious`. The second example, `example.reports`, uses `identity: "version"` and requires verified IDs and revisions for both reports. The [sample trace](../../../../tools/Sandvisor.OpenRules/examples/activity-graph.jsonl) supplies them. The standard live guest presently cannot. See [mixed graph syntax and proof](../../../../tools/Sandvisor.OpenRules/FORMAT.md#mixed-file-and-process-graphs) before editing these examples.

## Validate, replay and share

Use the Sandvisor.OpenRules command-line tool as an ordinary user. From your working directory, put the three reference JSON files beside `MyRules.json`. Copy `reference.jsonl` from `tools/Sandvisor.OpenRules/examples` in the source tree and make the tool available on your command path.

~~~powershell
Sandvisor.OpenRules validate Sandvisor.Community.json Sandvisor.System.json Sandvisor.Monitoring.json MyRules.json
Sandvisor.OpenRules replay MyRules.json reference.jsonl
Sandvisor.OpenRules export Sandvisor.Community.json MyRules.json --to SharedRules
Sandvisor.OpenRules import SharedRules\Sandvisor.Community.json SharedRules\MyRules.json --to ReviewedRules
~~~

The personal example should match row 6. Row 5 has the same file extension outside the demo folder. Replaying the system pack against this example deliberately omits a policy preview at row 8. Exit code 3 signals partial coverage and retains known matches. Code 0 means completion, 1 means failure and 2 indicates incorrect usage.

Import and export create validated local copies. Use a new destination directory each time. Inspect paths and matching strings for sensitive information before sharing. These commands leave the service configuration unchanged. Validate the exact combination of packs you plan to activate. A selection supports up to four packs with at most 512 rules and 1 MiB per pack, including disabled examples.

## Activate the selection

An administrator can stop the service and back up its configuration. Place the reviewed `MyRules.json` and the following `engines.json` in the `detection` folder beneath the service data root. Keep the directory and file permissions restricted to administrators and the system account. Use local filenames without directory components.

~~~json
{
  "version": 1,
  "sources": [
    { "bundle": "community" },
    { "bundle": "system" },
    { "bundle": "monitoring" },
    { "id": "personal", "file": "MyRules.json" }
  ]
}
~~~

Restart the service and start a new monitored sandbox. An explicit profile specifies the entire selection. Replace a bundle with your edited file if the copy retains its rule IDs. Including both causes a duplicate ID error. An invalid profile disables matching for that selection. To recover, restore the last valid files and restart the service. Removing the profile restores the embedded defaults on restart. An empty `sources` array turns matching off.

General file-read collection is off by default. To test rules that need it, set `"captureFileReads": true` alongside `"version": 1` in the profile and select a pack that uses file reads. This can increase event volume. A monitoring rule that specifically names an event log can request its direct read or deletion separately. Keep general reads off for routine analysis unless they add useful evidence.

To mark repeated informational observations, add `"markRepeatedInfo": true` alongside `"version": 1` in the profile. This option starts off. Eligible repeats within 30 seconds stay in the occurrence count. A matching path alone cannot qualify. Graph and sequence findings stay visible. The [noise control guide in the source repository](../../../../docs/behavior-noise-control.md) describes the checks and display fields.

## Read the evidence

Nine system rules and two monitoring rules require a registry value preview. The guest may omit it. A write to the user Task Manager policy still provides useful information when the value is missing. Only an exact restrictive preview adds a suspicious marker. The preview is text and does not establish the resulting policy state.

A file read reports a request. It does not show that the program received any bytes. Four monitoring rules rely on optional direct event-log file observations. A reference to a Sysmon or ETW channel does not prove that the program inspected the channel. Changing a setting can also enable logging. The two channel disable markers require an exact zero preview for `Enabled` on the relevant channel. Removing a monitored file or channel registration warrants review. None of these events proves that tracing stopped.

Start with a benign replay. Compare a normal launch, an installation and the activity of interest under the same guest settings. If a common event causes noise, prefer a narrower match, a documented exception or a lower severity. Check that the revised rule still matches a positive example. Missing observations limit what a quiet run can establish.
