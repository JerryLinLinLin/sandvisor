<#
.SYNOPSIS
    Runs a deterministic, zero-drop shard of an xUnit v3 test assembly via dotnet test.

.DESCRIPTION
    Discovers all tests and their traits directly from the xUnit v3 standalone test executable
    (<TestAssembly>.exe -list full/json), filters by excluded/included Category traits prior to
    sharding, deterministically packs test classes across ShardCount buckets using LPT (Longest
    Processing Time first by test count, tie-broken by ordinal class name), validates partition
    completeness and VSTest substring-match safety, and executes only ShardIndex via dotnet test.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [string]$TestAssembly,

    [Parameter(Mandatory)]
    [ValidateRange(0, 63)]
    [int]$ShardIndex,

    [Parameter(Mandatory)]
    [ValidateRange(1, 64)]
    [int]$ShardCount,

    [string[]]$ExcludeCategories = @(),

    [string[]]$IncludeCategories = @(),

    [string]$ResultsDirectory = 'TestResults',

    [string]$TrxFileName = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($ShardIndex -ge $ShardCount) {
    throw "ShardIndex ($ShardIndex) must be less than ShardCount ($ShardCount)."
}

if (-not (Test-Path -LiteralPath $TestAssembly -PathType Leaf)) {
    throw "Test assembly not found: '$TestAssembly'."
}

$resolvedDll = (Resolve-Path -LiteralPath $TestAssembly).Path
$testExe = [System.IO.Path]::ChangeExtension($resolvedDll, '.exe')
if (-not (Test-Path -LiteralPath $testExe -PathType Leaf)) {
    throw "Expected xUnit v3 standalone test executable not found beside '$resolvedDll': '$testExe'."
}

if ([string]::IsNullOrWhiteSpace($TrxFileName)) {
    $TrxFileName = "sandvisor-ci-shard-$ShardIndex.trx"
}

function Escape-VsTestFilterValue {
    param([Parameter(Mandatory)][string]$Value)

    # Escape VSTest filter syntax metacharacters: \, (, ), &, |, =, !, ~
    return [regex]::Replace($Value, '([\\()&|=!~])', '\$1')
}

function Get-CategoryTraitValues {
    param([Parameter(Mandatory)]$TestItem)

    $values = New-Object System.Collections.Generic.List[string]
    if (-not $TestItem.PSObject.Properties['Traits'] -or $null -eq $TestItem.Traits) {
        return $values.ToArray()
    }

    foreach ($prop in $TestItem.Traits.PSObject.Properties) {
        if ($prop.Name.Equals('Category', [System.StringComparison]::OrdinalIgnoreCase) -and $null -ne $prop.Value) {
            foreach ($v in @($prop.Value)) {
                if ($null -ne $v -and -not [string]::IsNullOrWhiteSpace([string]$v)) {
                    $values.Add([string]$v)
                }
            }
        }
    }

    return $values.ToArray()
}

# 1. Discover tests + traits from xUnit v3 standalone runner (avoids VSTest --list-tests ignoring --filter).
$prevNativePref = $PSNativeCommandUseErrorActionPreference
$PSNativeCommandUseErrorActionPreference = $false
try {
    $listStdout = & $testExe -list full/json
    $listExitCode = $LASTEXITCODE
}
finally {
    $PSNativeCommandUseErrorActionPreference = $prevNativePref
}

if ($listExitCode -ne 0) {
    throw "'$testExe -list full/json' failed with exit code $listExitCode."
}

$rawJson = ($listStdout -join "`n").Trim()
if ([string]::IsNullOrWhiteSpace($rawJson)) {
    throw "'$testExe -list full/json' produced empty output."
}

$discovered = @($rawJson | ConvertFrom-Json -ErrorAction Stop)
if ($discovered.Count -eq 0) {
    throw "No tests were discovered in '$testExe'."
}

$excludeSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($cat in $ExcludeCategories) {
    if (-not [string]::IsNullOrWhiteSpace($cat)) {
        [void]$excludeSet.Add($cat.Trim())
    }
}

$includeSet = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
foreach ($cat in $IncludeCategories) {
    if (-not [string]::IsNullOrWhiteSpace($cat)) {
        [void]$includeSet.Add($cat.Trim())
    }
}

# 2. Filter tests by Category traits and group by exact Class name.
$classCounts = [System.Collections.Generic.Dictionary[string, int]]::new([System.StringComparer]::Ordinal)
$totalEligibleTests = 0

foreach ($item in $discovered) {
    if (-not $item.PSObject.Properties['Class'] -or [string]::IsNullOrWhiteSpace([string]$item.Class)) {
        throw "Discovered test entry is missing required 'Class' property: $($item | ConvertTo-Json -Compress)"
    }

    $categories = @(Get-CategoryTraitValues -TestItem $item)
    $isExcluded = $false
    foreach ($cat in $categories) {
        if ($excludeSet.Contains($cat)) {
            $isExcluded = $true
            break
        }
    }
    if ($isExcluded) {
        continue
    }

    if ($includeSet.Count -gt 0) {
        $isIncluded = $false
        foreach ($cat in $categories) {
            if ($includeSet.Contains($cat)) {
                $isIncluded = $true
                break
            }
        }
        if (-not $isIncluded) {
            continue
        }
    }

    $className = [string]$item.Class
    if ($classCounts.ContainsKey($className)) {
        $classCounts[$className] = $classCounts[$className] + 1
    }
    else {
        $classCounts[$className] = 1
    }
    $totalEligibleTests++
}

if ($classCounts.Count -eq 0) {
    throw "Zero eligible test classes matched filters (Exclude=[$($ExcludeCategories -join ',')], Include=[$($IncludeCategories -join ',')])."
}

# 3. Guard against VSTest '~' substring collisions across eligible class names.
[string[]]$eligibleClassNames = [string[]]$classCounts.Keys
[System.Array]::Sort($eligibleClassNames, [System.StringComparer]::Ordinal)
for ($i = 0; $i -lt $eligibleClassNames.Count; $i++) {
    $prefixA = $eligibleClassNames[$i] + '.'
    for ($j = 0; $j -lt $eligibleClassNames.Count; $j++) {
        if ($i -eq $j) { continue }
        $prefixB = $eligibleClassNames[$j] + '.'
        if ($prefixB.IndexOf($prefixA, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            throw "VSTest FullyQualifiedName~ collision: '$prefixA' is a substring of '$prefixB'."
        }
    }
}

# 4. Deterministic LPT bin-packing (Count descending, Class ordinal ascending).
$orderedClasses = New-Object 'System.Collections.Generic.List[PSCustomObject]'
foreach ($cls in $eligibleClassNames) {
    $orderedClasses.Add([PSCustomObject]@{
        Class = $cls
        Count = $classCounts[$cls]
    })
}
$orderedClasses.Sort([System.Comparison[PSCustomObject]]{
    param($a, $b)
    $cmp = $b.Count.CompareTo($a.Count)
    if ($cmp -ne 0) {
        return $cmp
    }
    return [System.StringComparer]::Ordinal.Compare($a.Class, $b.Class)
})

$shardLoads = New-Object 'int[]' $ShardCount
$shardBuckets = New-Object 'System.Collections.Generic.List[object][]' $ShardCount
for ($s = 0; $s -lt $ShardCount; $s++) {
    $shardBuckets[$s] = New-Object 'System.Collections.Generic.List[object]'
}

foreach ($entry in $orderedClasses) {
    $bestShard = 0
    for ($s = 1; $s -lt $ShardCount; $s++) {
        if ($shardLoads[$s] -lt $shardLoads[$bestShard]) {
            $bestShard = $s
        }
    }
    $shardBuckets[$bestShard].Add($entry)
    $shardLoads[$bestShard] += $entry.Count
}

# Assert partition completeness and disjointness invariant across all shards.
$seenClasses = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$partitionTestSum = 0
for ($s = 0; $s -lt $ShardCount; $s++) {
    foreach ($entry in $shardBuckets[$s]) {
        if (-not $seenClasses.Add($entry.Class)) {
            throw "Internal sharding error: duplicate class '$($entry.Class)' across shards."
        }
        $partitionTestSum += $entry.Count
    }
}
if ($seenClasses.Count -ne $classCounts.Count -or $partitionTestSum -ne $totalEligibleTests) {
    throw "Internal sharding invariant failed: partitioned $($seenClasses.Count)/$($classCounts.Count) classes and $partitionTestSum/$totalEligibleTests tests."
}

$myEntries = $shardBuckets[$ShardIndex]
$myTestCount = $shardLoads[$ShardIndex]
Write-Host "==> Test Shard $ShardIndex/$ShardCount : $($myEntries.Count) classes, $myTestCount/$totalEligibleTests eligible tests" -ForegroundColor Cyan
foreach ($entry in $myEntries) {
    Write-Host ("    - {0} ({1} tests)" -f $entry.Class, $entry.Count)
}

if ($myEntries.Count -eq 0) {
    Write-Host "Shard $ShardIndex has 0 assigned classes (ShardCount=$ShardCount > eligible classes=$($classCounts.Count)); exiting cleanly."
    exit 0
}

# 5. Build VSTest execution filter and run dotnet test on the prebuilt assembly.
$filterClauses = New-Object 'System.Collections.Generic.List[string]'
foreach ($cat in ($excludeSet | Sort-Object)) {
    $escaped = Escape-VsTestFilterValue -Value $cat
    $filterClauses.Add("Category!=$escaped")
}

if ($includeSet.Count -gt 0) {
    $incParts = @(
        ($includeSet | Sort-Object) | ForEach-Object {
            "Category=$(Escape-VsTestFilterValue -Value $_)"
        }
    )
    $filterClauses.Add('(' + ($incParts -join '|') + ')')
}

$classParts = @(
    $myEntries | ForEach-Object {
        "FullyQualifiedName~$(Escape-VsTestFilterValue -Value ($_.Class + '.'))"
    }
)
$filterClauses.Add('(' + ($classParts -join '|') + ')')

$fullFilter = $filterClauses -join '&'
if ($fullFilter.Length -gt 28000) {
    throw "Constructed VSTest filter length ($($fullFilter.Length)) exceeds safe Windows CreateProcess command-line margin."
}

& dotnet test $resolvedDll `
    --filter $fullFilter `
    --logger "trx;LogFileName=$TrxFileName" `
    --results-directory $ResultsDirectory `
    --nologo `
    -- RunConfiguration.TreatNoTestsAsError=true
exit $LASTEXITCODE
