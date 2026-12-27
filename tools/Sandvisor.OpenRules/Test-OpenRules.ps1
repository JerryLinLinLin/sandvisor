#Requires -Version 7.4
# Run against a local build as an ordinary user. All output goes under the process temp directory.
param([Parameter(Mandatory)][string] $Tool)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
$Tool = (Resolve-Path -LiteralPath $Tool).Path
$starter = Join-Path $PSScriptRoot 'examples\starter.json'
$events = Join-Path $PSScriptRoot 'examples\events.jsonl'
$work = [System.IO.Directory]::CreateTempSubdirectory('sandvisor-rules-')

function Invoke-RuleTool([int] $Expected, [string[]] $Arguments) {
    $stdout = & $Tool @Arguments 2> $diagnostics
    if ($LASTEXITCODE -ne $Expected) {
        throw "Unexpected exit $LASTEXITCODE for $($Arguments[0]). $(Get-Content -LiteralPath $diagnostics -Raw)"
    }
    $stdout
}

# Probe the entire editor vocabulary through both parsers. A new catalog entry
# needs a legal example here if it cannot use the default process selector.
function Test-RuleVocabulary([string] $Schema, [string] $Destination) {
    $definitions = (Get-Content -LiteralPath $Schema -Raw | ConvertFrom-Json -AsHashtable).'$defs'
    $rules = foreach ($event in $definitions.event.enum) {
        $condition = switch ($event) {
            'api.call' { @{ api = 'NtOpenFile' } }
            'api.signal' { @{ api = 'ScreenCapture' } }
            default { @{ process = 'example.exe' } }
        }
        @{ id = "event.$event"; title = 'Event'; event = $event; where = $condition }
    }
    $rules += foreach ($field in $definitions.field.enum) {
        $event = switch -Regex ($field) {
            '^(old|sizeBytes$|sha256$|path$)' { 'file.rename' }
            '^(registry.*|key|value|data|dataBytes)$' { 'registry.set' }
            '^(protocol|endpoint|port|domain|blocked|bytesSent)$' { 'network.observe' }
            '^(name|kind)$' { 'object.observed' }
            '^(interpreter|content)$' { 'script.observe' }
            '^(api|category|operation|outcome|trust)$' { 'api.call' }
            default { 'process.start' }
        }
        $leaf = @{ field = $field; op = 'equals'; value = 'example' }
        @{ id = "field.$field"; title = 'Field'; event = $event; where = @{ any = @(@{ $field = 'example' }, $leaf) } }
    }
    $rules += foreach ($op in $definitions.predicate.properties.op.enum) {
        $numeric = $op -in 'gt', 'lt', 'gte', 'lte'
        $field = if ($numeric) { 'commandLength' } else { 'commandLine' }
        $value = if ($numeric) { '4' } else { 'example' }
        if ($op -eq 'windowsPath') {
            $field = 'imagePath'
            $value = '?:\Users\*\Tools\*.exe'
        }
        $leaf = @{ field = $field; op = $op; value = $value }
        @{ id = "op.$op"; title = 'Operator'; event = 'process.start'; where = @{ any = @(@{ "$field|$op" = $value }, $leaf) } }
    }
    $pack = @{ version = 2; rules = $rules } | ConvertTo-Json -Depth 12 -Compress
    if (!(Test-Json -Json $pack -SchemaFile $Schema)) {
        throw 'An editor catalog item has no corresponding map or explicit predicate.'
    }
    Set-Content -LiteralPath $Destination -Value $pack -Encoding utf8
    Invoke-RuleTool 0 @('validate', $Destination)
}

try {
    $diagnostics = Join-Path $work.FullName 'stderr.txt'
    $advanced = Join-Path $PSScriptRoot 'examples\correlation.json'
    $trace = Join-Path $PSScriptRoot 'examples\correlation.jsonl'
    $canonical = Join-Path $work.FullName 'canonical.json'
    $v1 = Join-Path $PSScriptRoot 'schemas\open-rules-v1.schema.json'
    $v2 = Join-Path $PSScriptRoot 'schemas\open-rules-v2.schema.json'
    Test-RuleVocabulary $v2 (Join-Path $work.FullName 'vocabulary.json')
    $shipped = @(Get-ChildItem -LiteralPath "$PSScriptRoot\..\..\src\Sandvisor.Service\Detection\Rules" -Filter '*.json' -File | Sort-Object Name)
    $body = Get-Content -LiteralPath $starter -Raw
    if (!(Test-Json -Json $body -SchemaFile $v1)) { throw 'Invalid v1 starter.' }
    $document = [System.Text.Json.Nodes.JsonNode]::Parse($body)
    $document['version'] = [System.Text.Json.Nodes.JsonValue]::Create([int]2)
    $promoted = Join-Path $work.FullName 'promoted.json'
    Set-Content -LiteralPath $promoted -NoNewline -Encoding utf8 -Value $document.ToJsonString()
    $before = @(Invoke-RuleTool 0 @('replay', $starter, $events))
    $after = @(Invoke-RuleTool 0 @('replay', $promoted, $events))
    if (!$before.Count -or ($before -join [char]10) -cne ($after -join [char]10)) {
        throw 'The starter changed when using v2 shorthand.'
    }

    $mixed = Join-Path $PSScriptRoot 'examples\activity-graph.json'
    foreach ($file in @($mixed, $advanced, $promoted) + $shipped.FullName) {
        if (!(Test-Json -Json (Get-Content -LiteralPath $file -Raw) -SchemaFile $v2)) {
            throw "The v2 schema rejected $file."
        }
    }
    $mixedTrace = Join-Path $PSScriptRoot 'examples\activity-graph.jsonl'
    $proofs = @(Invoke-RuleTool 0 @('replay', $mixed, $mixedTrace) | ConvertFrom-Json)
    if (($proofs.id -join ',') -ne 'example.launch,example.reports' -or
        ($proofs.artifactBinding -join ',') -ne 'path,version' -or
        ($proofs[0].activitySequences -join ',') -ne '1,0' -or
        ($proofs[1].activitySequences -join ',') -ne '3,2,4,5' -or
        ($proofs[1].activityProcessStartKeys -join ',') -ne '101,101,102,102') {
        throw 'Unexpected mixed graph witnesses.'
    }
    # All four slots are occupied by the bundled selection. Check the starter separately.
    Invoke-RuleTool 0 (@('validate') + $shipped.FullName)
    Invoke-RuleTool 2 (@('validate', $starter) + $shipped.FullName)
    $folder = Join-Path $work.FullName 'defaults'
    Invoke-RuleTool 0 (@('export') + $shipped.FullName + @('--to', $folder))
    $copies = @(Get-ChildItem -LiteralPath $folder -File | Sort-Object Name).FullName
    $reference = Join-Path $PSScriptRoot 'examples\reference.jsonl'
    $originals = @(Invoke-RuleTool 3 (@('replay') + $shipped.FullName + $reference))
    $withImages = Join-Path $work.FullName 'with-images.jsonl'
    Get-Content -LiteralPath $reference | ForEach-Object {
        $row = [System.Text.Json.Nodes.JsonNode]::Parse($_)
        if ($row['event'].ToString() -eq 'process.start' -and !$row['fields']['imagePath']) {
            $row['fields']['imagePath'] = [System.Text.Json.Nodes.JsonValue]::Create('C:\Example\' + $row['fields']['process'].ToString())
        }
        $row.ToJsonString()
    } | Set-Content -LiteralPath $withImages -Encoding utf8
    foreach ($selection in @($shipped.FullName, $copies)) {
        foreach ($inputFile in $reference, $withImages) {
            $observed = @(Invoke-RuleTool 3 (@('replay') + $selection + $inputFile))
            if ($originals.Count -ne 10 -or ($originals -join [char]10) -cne ($observed -join [char]10) -or
                !(Select-String -LiteralPath $diagnostics -SimpleMatch "Partial coverage from line 8." -Quiet)) {
                throw 'Unexpected default pack findings or missing-field handling.'
            }
        }
    }
    $invalid = '{"version":2,"rules":[{"id":"bad","title":"Invalid","event":"process.start","where":{"not":{"commandLine|commandTerm":"demo"}}}]}'
    if (Test-Json -Json $invalid -SchemaFile $v2 -ErrorAction SilentlyContinue) {
        throw 'The editor schema accepted a negative command token.'
    }
    $invalidPath = Join-Path $work.FullName 'invalid.json'
    Set-Content -LiteralPath $invalidPath -Value $invalid
    Invoke-RuleTool 1 @('validate', $invalidPath)
    Invoke-RuleTool 0 @('validate', $starter, $advanced)
    Invoke-RuleTool 0 @('export', $advanced, $canonical)
    if ((Get-Content -LiteralPath $canonical -Raw | ConvertFrom-Json).version -ne 2) {
        throw 'Export lost v2 semantics.'
    }
    $advancedHits = Invoke-RuleTool 0 @('replay', $canonical, $trace) | ConvertFrom-Json
    if (($advancedHits.id -join ',') -ne 'sample.batch,sample.delivery,sample.version,sample.tree' -or
        ($advancedHits[-1].graphProcessStartKeys -join ',') -ne '101,102,103') {
        throw 'Unexpected correlated findings or process graph.'
    }
    $rates = Join-Path $PSScriptRoot 'examples\file-rate.json'
    $writes = Join-Path $PSScriptRoot 'examples\file-rate.jsonl'
    if (!(Test-Json -Json (Get-Content -LiteralPath $rates -Raw) -SchemaFile $v2)) {
        throw 'The editor schema rejected the file rate example.'
    }
    $rateHits = Invoke-RuleTool 0 @('replay', $rates, $writes) | ConvertFrom-Json
    if (($rateHits.id -join ',') -ne 'sample.arguments,sample.fast,sample.slow') {
        throw 'Unexpected command arguments or rate priority.'
    }
    $other = Join-Path $work.FullName 'local.json'
    $copy = Join-Path $work.FullName 'copy'
    $roundTrip = Join-Path $work.FullName 'round-trip'
    Set-Content -LiteralPath $other -Value '{"version":1,"rules":[{"id":"local.write","title":"Write","event":"file.write","where":{"path|endsWith":".txt"}}]}'
    Invoke-RuleTool 0 @('validate', $starter, $other)
    Invoke-RuleTool 0 @('import', $starter, $other, '--to', $copy)
    Invoke-RuleTool 0 @('export', "$copy\starter.json", "$copy\local.json", '--to', $roundTrip)
    Invoke-RuleTool 1 @('export', $starter, '--to', $roundTrip)
    Invoke-RuleTool 1 @('export', $starter, "$roundTrip\local.json")
    $hits = Invoke-RuleTool 0 @('replay', "$roundTrip\starter.json", "$roundTrip\local.json", $events) | ConvertFrom-Json
    if (($hits.source -join ',') -ne '1,2,1,1' -or ($hits.hit.sequence -join ',') -ne '3,4,6,7') {
        throw 'Round-trip changed source identities or match order.'
    }

    $failed = Join-Path $work.FullName 'failed'
    Invoke-RuleTool 1 @('export', $starter, "$copy\starter.json", '--to', $failed)
    if (!(Select-String -LiteralPath $diagnostics -SimpleMatch 'Duplicate rule ID' -Quiet) -or
        (Test-Path -LiteralPath $failed)) {
        throw 'Duplicate selection did not fail before writing.'
    }
    $bad = Join-Path $work.FullName 'bad.jsonl'
    Set-Content -LiteralPath $bad -Value ((Get-Content -LiteralPath $events -Raw).TrimEnd() + [char]10 + '{')
    if (Invoke-RuleTool 1 @('replay', $starter, $other, $bad)) {
        throw 'Malformed replay emitted partial output.'
    }
    foreach ($name in 'Engines.JSON', 'nul.preview.json', 'COM1.json', 'bad name.json', '-bad.json', 'pack.txt', (('a' * 124) + '.json')) {
        Invoke-RuleTool 1 @('export', $starter, (Join-Path $work.FullName $name))
        if (!(Select-String -LiteralPath $diagnostics -SimpleMatch 'allowed .json' -Quiet)) {
            throw 'Invalid pack name was not rejected by the leaf policy.'
        }
    }
    $reserved = Join-Path $work.FullName 'engines.json'
    Copy-Item -LiteralPath $starter -Destination $reserved
    Invoke-RuleTool 1 @('import', $reserved, $other, '--to', $failed)
    if (Test-Path -LiteralPath $failed) {
        throw 'A reserved file name reached the export directory.'
    }

    $link = Join-Path $work.FullName 'link'
    $nested = New-Item -ItemType Directory -Path "$copy\nested"
    $null = New-Item -ItemType Junction -Path $link -Target $copy
    try {
        Copy-Item -LiteralPath $starter -Destination "$copy\read.json"
        Invoke-RuleTool 0 @('validate', "$copy\read.json")
        Invoke-RuleTool 1 @('validate', "$link\read.json")
        Invoke-RuleTool 1 @('export', $starter, "$link\nested\demo.json")
        Invoke-RuleTool 1 @('import', $starter, $other, '--to', "$link\nested\output")
        if (Get-ChildItem -LiteralPath $nested.FullName -Force) {
            throw 'A write crossed a directory junction.'
        }
    }
    finally {
        Remove-Item -LiteralPath $link -Force
    }

    $fixture = Join-Path $work.FullName 'timeline.jsonl'
    $rows = Get-Content -LiteralPath $events
    $snapshot = '{"event":"process.start","sequence":0,"timestampUtc":"2026-01-01T11:59:59Z","processId":41,"processStartKey":101,"fields":{"process":"DemoEditor.exe"}}'
    Set-Content -LiteralPath $fixture -Value ($rows[0..3] + $snapshot + $snapshot + $rows[4..6])
    $continuous = Invoke-RuleTool 0 @('replay', $starter, $fixture) | ConvertFrom-Json
    if (($continuous.sequence -join ',') -ne '3,6,7') {
        throw 'A repeated process snapshot interrupted the sequence.'
    }
    Set-Content -LiteralPath $fixture -Value ($rows[0..3] + $snapshot + $rows[5..6])
    $broken = Invoke-RuleTool 3 @('replay', $other, $starter, $fixture) | ConvertFrom-Json
    if (($broken.hit.sequence -join ',') -ne '3,4,7' -or
        !(Select-String -LiteralPath $diagnostics -SimpleMatch 'sequence gaps: 1' -Quiet)) {
        throw 'A missing event did not invalidate the pending sequence.'
    }
    Set-Content -LiteralPath $fixture -Value $rows[2]
    $late = Invoke-RuleTool 3 @('replay', $starter, $fixture) | ConvertFrom-Json
    if ($late.sequence -ne 3) {
        throw 'An initial sequence gap suppressed the current observation.'
    }
    Write-Output 'Passed multi-pack selection, round-trip, replay, gaps, leaf policy, junction and overwrite checks.'
}
finally {
    if ($work.Parent.FullName -ne [System.IO.Path]::TrimEndingDirectorySeparator([System.IO.Path]::GetTempPath()) -or
        !$work.Name.StartsWith('sandvisor-rules-', [System.StringComparison]::Ordinal)) {
        throw 'Unexpected test directory.'
    }
    Remove-Item -LiteralPath $work.FullName -Recurse -Force
}
