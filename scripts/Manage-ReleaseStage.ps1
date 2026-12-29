<#
.SYNOPSIS
    Writes or verifies and merges tamper-evident SHA-256 manifests for parallel release staging shards.

.DESCRIPTION
    -Action Write:
        Scans StageDir (rejecting reparse points on ancestors/tree, stray manifest files, and empty
        stages), writes a deterministic sorted UTF-8 (no BOM) stage-manifest.sha256 file in StageDir,
        prints its digest, and optionally writes manifest_sha256=<hex> to GitHubOutputPath.

    -Action Assemble:
        Validates PayloadDir and its ancestors against reparse points, wipes and recreates PayloadDir,
        verifies every shard's stage-manifest.sha256 against its expected SHA-256 digest from GitHub
        Actions job outputs, rejects reparse points, path traversal, trailing-dot/space Win32 aliasing,
        unlisted files (including hidden/system files), manifest files at any depth, and unexpected
        cross-shard collisions (allowing only byte-identical e_sqlite3.dll overlap between App and
        Service), and copies all verified files into PayloadDir.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateSet('Write', 'Assemble')]
    [string]$Action,

    [string]$StageDir = '',

    [string]$GitHubOutputPath = '',

    [string]$PayloadDir = '',

    [string[]]$Shards = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$manifestFileName = 'stage-manifest.sha256'
$utf8NoBom = [System.Text.UTF8Encoding]::new($false)

function Assert-NoReparsePoint {
    param([Parameter(Mandatory)][string]$Path)

    $item = Get-Item -LiteralPath $Path -Force
    if (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw "Refusing to process symlink/junction reparse point: '$Path'."
    }
}

function Resolve-PowerShellFullPath {
    param([Parameter(Mandatory)][string]$Path)

    # Resolve relative paths against PowerShell's $PWD.ProviderPath rather than .NET's [Environment]::CurrentDirectory.
    return [System.IO.Path]::GetFullPath($Path, $PWD.ProviderPath)
}

function Assert-NoReparsePointsOnExistingAncestors {
    param([Parameter(Mandatory)][string]$Path)

    $full = Resolve-PowerShellFullPath -Path $Path
    $root = [System.IO.Path]::GetPathRoot($full)
    $cur = $full
    while (-not [string]::IsNullOrWhiteSpace($cur) -and -not $cur.Equals($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        if (Test-Path -LiteralPath $cur) {
            Assert-NoReparsePoint -Path $cur
        }
        $parent = [System.IO.Path]::GetDirectoryName($cur)
        if ([string]::IsNullOrWhiteSpace($parent) -or $parent.Equals($cur, [System.StringComparison]::OrdinalIgnoreCase)) {
            break
        }
        $cur = $parent
    }
}

function Assert-NoReparsePointsInTree {
    param([Parameter(Mandatory)][string]$RootDir)

    Assert-NoReparsePointsOnExistingAncestors -Path $RootDir
    foreach ($entry in (Get-ChildItem -LiteralPath $RootDir -Recurse -Force)) {
        if (($entry.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Refusing to process symlink/junction reparse point inside stage tree: '$($entry.FullName)'."
        }
    }
}

function Resolve-SafeRelativePath {
    param(
        [Parameter(Mandatory)][string]$BaseDir,
        [Parameter(Mandatory)][string]$RelativePath
    )

    if ([string]::IsNullOrWhiteSpace($RelativePath)) {
        throw 'Empty relative path in stage manifest.'
    }
    if ($RelativePath.Contains(':') -or $RelativePath.StartsWith('/') -or $RelativePath.StartsWith('\')) {
        throw "Disallowed rooted or drive-qualified path in stage manifest: '$RelativePath'."
    }

    $normalized = $RelativePath.Replace('\', '/')
    $segments = $normalized.Split('/')
    foreach ($seg in $segments) {
        if ([string]::IsNullOrEmpty($seg) -or $seg -eq '.' -or $seg -eq '..') {
            throw "Disallowed path segment in stage manifest: '$RelativePath'."
        }
        if ($seg.EndsWith('.') -or [char]::IsWhiteSpace($seg[$seg.Length - 1])) {
            throw "Disallowed trailing dot or whitespace path segment in stage manifest: '$RelativePath'."
        }
    }

    $baseFull = [System.IO.Path]::GetFullPath($BaseDir).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $candidateFull = [System.IO.Path]::GetFullPath((Join-Path -Path $BaseDir -ChildPath ($segments -join [System.IO.Path]::DirectorySeparatorChar)))
    if (-not $candidateFull.StartsWith($baseFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Resolved path escapes base directory '$BaseDir': '$RelativePath' -> '$candidateFull'."
    }

    $canonicalRel = [System.IO.Path]::GetRelativePath($baseFull, $candidateFull).Replace('\', '/')
    if (-not $canonicalRel.Equals($normalized, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Non-canonical relative path in stage manifest: '$RelativePath' resolved to '$canonicalRel'."
    }

    return [PSCustomObject]@{
        NormalizedRelative = $normalized
        LeafName           = $segments[$segments.Length - 1]
        FullPath           = $candidateFull
    }
}

if ($Action -eq 'Write') {
    if ([string]::IsNullOrWhiteSpace($StageDir)) {
        throw "StageDir not found or not a directory: '$StageDir'."
    }

    $stageFullPath = Resolve-PowerShellFullPath -Path $StageDir
    if (-not (Test-Path -LiteralPath $stageFullPath -PathType Container)) {
        throw "StageDir not found or not a directory: '$StageDir'."
    }

    Assert-NoReparsePointsOnExistingAncestors -Path $stageFullPath
    $resolvedStageDir = (Resolve-Path -LiteralPath $stageFullPath).Path
    Assert-NoReparsePointsInTree -RootDir $resolvedStageDir

    $manifestPath = Join-Path -Path $resolvedStageDir -ChildPath $manifestFileName
    if (Test-Path -LiteralPath $manifestPath) {
        Remove-Item -LiteralPath $manifestPath -Force
    }

    $allFiles = @(Get-ChildItem -LiteralPath $resolvedStageDir -File -Recurse -Force)
    foreach ($candidate in $allFiles) {
        if ($candidate.Name.Equals($manifestFileName, [System.StringComparison]::OrdinalIgnoreCase) -or
            $candidate.Name.Equals('manifest.sha256', [System.StringComparison]::OrdinalIgnoreCase)) {
            $badRel = [System.IO.Path]::GetRelativePath($resolvedStageDir, $candidate.FullName).Replace('\', '/')
            throw "Refusing to write stage manifest because stray manifest file exists in stage directory: '$badRel'."
        }
    }

    $fileRecords = New-Object 'System.Collections.Generic.List[PSCustomObject]'
    foreach ($file in $allFiles) {
        $rel = [System.IO.Path]::GetRelativePath($resolvedStageDir, $file.FullName).Replace('\', '/')
        $fileRecords.Add([PSCustomObject]@{
            RelativePath = $rel
            FullName     = $file.FullName
        })
    }

    if ($fileRecords.Count -eq 0) {
        throw "Refusing to write empty stage manifest for '$resolvedStageDir'."
    }

    $fileRecords.Sort([System.Comparison[PSCustomObject]]{
        param($a, $b)
        return [System.StringComparer]::Ordinal.Compare($a.RelativePath, $b.RelativePath)
    })

    $lines = New-Object 'System.Collections.Generic.List[string]'
    foreach ($rec in $fileRecords) {
        $hash = (Get-FileHash -LiteralPath $rec.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $lines.Add("$hash  $($rec.RelativePath)")
    }

    [System.IO.File]::WriteAllText($manifestPath, ($lines -join "`n") + "`n", $utf8NoBom)
    $manifestHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()

    if (-not [string]::IsNullOrWhiteSpace($GitHubOutputPath)) {
        "manifest_sha256=$manifestHash" | Out-File -FilePath $GitHubOutputPath -Append -Encoding utf8
    }

    Write-Host "Wrote $manifestFileName ($($fileRecords.Count) files, manifest_sha256=$manifestHash)"
    return
}

# Action -eq 'Assemble'
if ([string]::IsNullOrWhiteSpace($PayloadDir)) {
    throw 'Parameter -PayloadDir is required for -Action Assemble.'
}
if ($Shards.Count -eq 0) {
    throw 'Parameter -Shards must contain at least one shard spec ("name|stageDir|expectedManifestSha256").'
}

$payloadFullPath = Resolve-PowerShellFullPath -Path $PayloadDir
Assert-NoReparsePointsOnExistingAncestors -Path $payloadFullPath
if (Test-Path -LiteralPath $payloadFullPath -PathType Leaf) {
    throw "PayloadDir exists as a file, not a directory: '$PayloadDir'."
}
if (Test-Path -LiteralPath $payloadFullPath -PathType Container) {
    Assert-NoReparsePointsInTree -RootDir $payloadFullPath
    Remove-Item -LiteralPath $payloadFullPath -Recurse -Force
}
New-Item -ItemType Directory -Path $payloadFullPath -Force | Out-Null
Assert-NoReparsePointsOnExistingAncestors -Path $payloadFullPath
$resolvedPayloadDir = (Resolve-Path -LiteralPath $payloadFullPath).Path

# Only e_sqlite3.dll is legitimately produced by both App and Service publishes (same pinned package version).
$allowedOverlapPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
[void]$allowedOverlapPaths.Add('e_sqlite3.dll')

$mergedFiles = [System.Collections.Generic.Dictionary[string, PSObject]]::new([System.StringComparer]::OrdinalIgnoreCase)
$seenShardNames = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

foreach ($spec in $Shards) {
    $parts = $spec.Split('|', 3)
    if ($parts.Count -ne 3) {
        throw "Invalid shard spec '$spec'. Expected 'name|stageDir|expectedManifestSha256'."
    }

    $shardName = $parts[0].Trim()
    $shardDirRaw = $parts[1].Trim()
    $expectedManifestSha = $parts[2].Trim().ToLowerInvariant()

    if ([string]::IsNullOrWhiteSpace($shardName) -or -not $seenShardNames.Add($shardName)) {
        throw "Missing or duplicate shard name in spec: '$spec'."
    }
    if ($expectedManifestSha -notmatch '^[0-9a-f]{64}$') {
        throw "Invalid expected manifest SHA-256 for shard '$shardName': '$expectedManifestSha'."
    }
    $shardFullPath = Resolve-PowerShellFullPath -Path $shardDirRaw
    if (-not (Test-Path -LiteralPath $shardFullPath -PathType Container)) {
        throw "Stage directory missing for shard '$shardName': '$shardDirRaw'."
    }

    Assert-NoReparsePointsOnExistingAncestors -Path $shardFullPath
    $resolvedShardDir = (Resolve-Path -LiteralPath $shardFullPath).Path
    Assert-NoReparsePointsInTree -RootDir $resolvedShardDir

    $manifestPath = Join-Path -Path $resolvedShardDir -ChildPath $manifestFileName
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "Expected '$manifestFileName' missing in shard '$shardName' ('$resolvedShardDir')."
    }

    $actualManifestSha = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualManifestSha -ne $expectedManifestSha) {
        throw "Manifest SHA-256 mismatch for shard '$shardName': expected '$expectedManifestSha', got '$actualManifestSha'."
    }

    $manifestEntries = [System.Collections.Generic.Dictionary[string, string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($line in (Get-Content -LiteralPath $manifestPath -Encoding UTF8)) {
        if ($line.Length -eq 0) {
            continue
        }
        if ($line -cnotmatch '^([0-9a-f]{64})  (.+)$') {
            throw "Malformed line in '$manifestPath' (shard '$shardName'): '$line'."
        }

        $entryHash = $Matches[1]
        $entryRelRaw = $Matches[2]
        $safeSrc = Resolve-SafeRelativePath -BaseDir $resolvedShardDir -RelativePath $entryRelRaw
        $relNorm = $safeSrc.NormalizedRelative

        if ($safeSrc.LeafName.Equals($manifestFileName, [System.StringComparison]::OrdinalIgnoreCase) -or
            $safeSrc.LeafName.Equals('manifest.sha256', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "Disallowed manifest filename '$relNorm' inside shard '$shardName'."
        }

        if ($manifestEntries.ContainsKey($relNorm)) {
            throw "Duplicate manifest entry '$relNorm' inside shard '$shardName'."
        }
        $manifestEntries[$relNorm] = $entryHash
    }

    if ($manifestEntries.Count -eq 0) {
        throw "Shard '$shardName' manifest contains 0 entries."
    }

    # Verify zero unlisted files (including hidden/system files) exist anywhere inside the shard directory.
    $actualShardFiles = @(
        Get-ChildItem -LiteralPath $resolvedShardDir -File -Recurse -Force |
            Where-Object { -not $_.FullName.Equals($manifestPath, [System.StringComparison]::OrdinalIgnoreCase) }
    )
    foreach ($actualFile in $actualShardFiles) {
        $relNorm = [System.IO.Path]::GetRelativePath($resolvedShardDir, $actualFile.FullName).Replace('\', '/')
        if (-not $manifestEntries.ContainsKey($relNorm)) {
            throw "Unlisted file '$relNorm' found in shard '$shardName' directory."
        }
    }

    # Verify every manifest entry exists, matches its SHA-256, and merge safely into PayloadDir.
    foreach ($kvp in $manifestEntries.GetEnumerator()) {
        $relNorm = $kvp.Key
        $expectedFileHash = $kvp.Value

        $safeSrc = Resolve-SafeRelativePath -BaseDir $resolvedShardDir -RelativePath $relNorm
        if (-not (Test-Path -LiteralPath $safeSrc.FullPath -PathType Leaf)) {
            throw "Manifest entry '$relNorm' missing on disk in shard '$shardName'."
        }

        $actualFileHash = (Get-FileHash -LiteralPath $safeSrc.FullPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($actualFileHash -ne $expectedFileHash) {
            throw "File SHA-256 mismatch for '$relNorm' in shard '$shardName': expected '$expectedFileHash', got '$actualFileHash'."
        }

        $safeDst = Resolve-SafeRelativePath -BaseDir $resolvedPayloadDir -RelativePath $relNorm
        if ($mergedFiles.ContainsKey($relNorm)) {
            $prior = $mergedFiles[$relNorm]
            if (-not $allowedOverlapPaths.Contains($relNorm)) {
                throw "Unexpected cross-shard file collision for '$relNorm' between shards '$($prior.Shard)' and '$shardName'."
            }
            if ($prior.Hash -ne $actualFileHash) {
                throw "Cross-shard SHA-256 mismatch for shared file '$relNorm': shard '$($prior.Shard)'=$($prior.Hash), shard '$shardName'=$actualFileHash."
            }
            Write-Host "  [DEDUP]    $relNorm (verified identical across '$($prior.Shard)' and '$shardName')"
            continue
        }

        $dstParent = Split-Path -Path $safeDst.FullPath -Parent
        if (-not [string]::IsNullOrWhiteSpace($dstParent)) {
            if (-not (Test-Path -LiteralPath $dstParent)) {
                New-Item -ItemType Directory -Path $dstParent -Force | Out-Null
            }
            Assert-NoReparsePointsOnExistingAncestors -Path $dstParent
        }

        Copy-Item -LiteralPath $safeSrc.FullPath -Destination $safeDst.FullPath -Force
        $mergedFiles[$relNorm] = [PSCustomObject]@{
            Shard = $shardName
            Hash  = $actualFileHash
        }
    }

    Write-Host "  [VERIFIED] shard '$shardName' ($($manifestEntries.Count) files, manifest_sha256=$actualManifestSha)"
}

Write-Host "Assembled $($mergedFiles.Count) verified payload files into '$resolvedPayloadDir'." -ForegroundColor Green
