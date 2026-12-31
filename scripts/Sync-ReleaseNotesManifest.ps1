<#
.SYNOPSIS
    Copies the current GitHub Release notes of a version into the update channel manifests.

.DESCRIPTION
    Updates only the releaseNotes value of prerelease.json and stable.json in UpdatesDir, and only in
    a manifest whose version equals Version. Every other field keeps its exact text, including the
    ISO-8601 publishedAtUtc timestamp.

    Notes are normalized like the publish-update-manifest job in release.yml: LF line endings, trimmed,
    and capped at 65536 characters. Blank notes leave the manifests untouched.

    Writes the full path of each updated manifest to the pipeline, and nothing when all are up to date.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$Version,

    [Parameter(Mandatory)]
    [AllowEmptyString()]
    [string]$ReleaseNotes,

    [Parameter(Mandatory)]
    [string]$UpdatesDir
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$maxNotesLength = 65536

$notes = $ReleaseNotes.Replace("`r`n", "`n").Replace("`r", "`n").Trim()
if ($notes.Length -gt $maxNotesLength) {
    $notes = $notes.Substring(0, $maxNotesLength).TrimEnd()
}
if ([string]::IsNullOrWhiteSpace($notes)) {
    Write-Warning "Release notes for v$Version are blank; leaving update manifests untouched."
    return
}

# JsonNode keeps timestamps as plain strings. ConvertFrom-Json would turn them into DateTime values.
$jsonOptions = [System.Text.Json.JsonSerializerOptions]::new()
$jsonOptions.WriteIndented = $true
$jsonOptions.Encoder = [System.Text.Encodings.Web.JavaScriptEncoder]::UnsafeRelaxedJsonEscaping

$updatesRoot = (Resolve-Path -LiteralPath $UpdatesDir).ProviderPath
foreach ($fileName in @('prerelease.json', 'stable.json')) {
    $path = Join-Path -Path $updatesRoot -ChildPath $fileName
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        Write-Host "Skipping ${fileName}: file does not exist."
        continue
    }

    $manifest = [System.Text.Json.Nodes.JsonNode]::Parse([System.IO.File]::ReadAllText($path))
    $manifestVersion = [string]$manifest['version']
    if ($manifestVersion -cne $Version) {
        Write-Host "Skipping ${fileName}: it serves v$manifestVersion, not v$Version."
        continue
    }
    # Ordinal, because -ceq ignores zero-width characters and would skip edits that only change those.
    if ([string]::Equals([string]$manifest['releaseNotes'], $notes, [System.StringComparison]::Ordinal)) {
        Write-Host "$fileName already has the current v$Version release notes."
        continue
    }

    $manifest['releaseNotes'] = [System.Text.Json.Nodes.JsonNode]$notes
    $json = $manifest.ToJsonString($jsonOptions).Replace("`r`n", "`n") + "`n"
    [System.IO.File]::WriteAllText($path, $json, [System.Text.UTF8Encoding]::new($false))
    Write-Host "Updated $fileName with the current v$Version release notes."
    Write-Output $path
}
