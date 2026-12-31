[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",

    [switch]$BuildTests,

    [switch]$Clean,

    [switch]$Regen,

    [switch]$SkipHookGen,

    [switch]$SkipVerify
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($Regen -and $SkipHookGen) {
    throw "Parameters -Regen and -SkipHookGen are mutually exclusive."
}

$HookRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RepoRoot = (Resolve-Path (Join-Path $HookRoot "..\..")).Path
$HookGenProj = Join-Path $RepoRoot "tools\Sandvisor.HookGen\Sandvisor.HookGen.csproj"
$SrcDir = Join-Path $HookRoot "src"
$IncDir = Join-Path $HookRoot "include"
$ZydisDir = Join-Path $HookRoot "third_party\zydis"
$TestsDir = Join-Path $HookRoot "tests"
$OutDir = Join-Path $HookRoot "out\$Configuration"
$ObjRoot = Join-Path $HookRoot "out\obj\$Configuration"

if (Test-Path $HookGenProj) {
    if ($Regen) {
        Write-Host "==> [HookGen] Regenerating ABI metadata from specs/hooks/..." -ForegroundColor Cyan
        & dotnet run --project $HookGenProj -c Release -- --generate
        if ($LASTEXITCODE -ne 0) {
            throw "Sandvisor.HookGen --generate failed with exit code $LASTEXITCODE."
        }
    } elseif (-not $SkipVerify -and -not $SkipHookGen) {
        Write-Host "==> [HookGen] Checking generated metadata parity..." -ForegroundColor Cyan
        & dotnet run --project $HookGenProj -c Release -- --check
        if ($LASTEXITCODE -ne 0) {
            throw "Sandvisor.HookGen --check failed (run Build-Hook.ps1 -Regen or dotnet run --project tools/Sandvisor.HookGen -c Release -- --generate)."
        }
    }
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $ObjRoot | Out-Null

function Find-VisualStudioPath {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path $vswhere)) {
        throw "vswhere.exe not found at '$vswhere'. Install Visual Studio Build Tools with C++ x86/x64 workload."
    }

    $installPath = & $vswhere -latest -products * `
        -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
        -property installationPath
    if ([string]::IsNullOrWhiteSpace($installPath)) {
        throw "No Visual Studio installation with Microsoft.VisualStudio.Component.VC.Tools.x86.x64 found."
    }
    return $installPath.Trim()
}

function Start-VsDevCmdAsync {
    param(
        [string]$VcVarsBat,
        [string]$WorkingDirectory,
        [string]$BatchBody,
        [string]$Label
    )

    $tempCmd = Join-Path $ObjRoot ("build_" + $Label + ".cmd")
    $logPath = Join-Path $ObjRoot ("build_" + $Label + ".log")
    if (Test-Path -LiteralPath $logPath) {
        Remove-Item -LiteralPath $logPath -Force
    }

    $content = "@echo off`r`n" +
        "call `"$VcVarsBat`" >nul`r`n" +
        "if errorlevel 1 exit /b 1`r`n" +
        "cd /d `"$WorkingDirectory`"`r`n" +
        "if errorlevel 1 exit /b 1`r`n" +
        $BatchBody + "`r`n"
    [System.IO.File]::WriteAllText($tempCmd, $content, [System.Text.Encoding]::ASCII)

    $psi = [System.Diagnostics.ProcessStartInfo]::new()
    $psi.FileName = "cmd.exe"
    # /s strips strictly the outermost quote pair so quoted batch + log paths with redirection parse reliably.
    $psi.Arguments = "/s /c `"`"$tempCmd`" > `"$logPath`" 2>&1`""
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $proc) {
        throw "Failed to launch cmd.exe for build step '$Label'."
    }

    return [PSCustomObject]@{
        Label   = $Label
        Process = $proc
        LogPath = $logPath
    }
}

function Find-RawPatternInBytes {
    param(
        [byte[]]$Bytes,
        [string]$Pattern,
        [bool]$IgnoreCase
    )

    $comparison = if ($IgnoreCase) {
        [System.StringComparison]::OrdinalIgnoreCase
    } else {
        [System.StringComparison]::Ordinal
    }

    # 1. Exact/case-insensitive single-byte ASCII scan across entire binary.
    $latin1 = [System.Text.Encoding]::Latin1.GetString($Bytes)
    if ($latin1.IndexOf($Pattern, $comparison) -ge 0) {
        return "ASCII"
    }

    # 2. UTF-16LE scan at both even and odd byte alignments.
    $patternLower = $Pattern.ToLowerInvariant()
    $patLen = $Pattern.Length
    $byteLen = $patLen * 2
    if ($Bytes.Length -ge $byteLen) {
        for ($offset = 0; $offset -le ($Bytes.Length - $byteLen); $offset++) {
            $matched = $true
            for ($c = 0; $c -lt $patLen; $c++) {
                $lo = $Bytes[$offset + ($c * 2)]
                $hi = $Bytes[$offset + ($c * 2) + 1]
                if ($hi -ne 0) {
                    $matched = $false
                    break
                }
                if ($IgnoreCase) {
                    $ch = if ($lo -ge 65 -and $lo -le 90) { $lo + 32 } else { $lo }
                    if ($ch -ne [int][char]$patternLower[$c]) {
                        $matched = $false
                        break
                    }
                } else {
                    if ($lo -ne [int][char]$Pattern[$c]) {
                        $matched = $false
                        break
                    }
                }
            }
            if ($matched) {
                return "UTF-16LE"
            }
        }
    }

    return $null
}

function Verify-HookDllPe {
    param(
        [string]$DllPath,
        [string]$MapPath,
        [ValidateSet("x64", "x86")]
        [string]$Arch,
        [ValidateSet("Release", "Debug")]
        [string]$BuildConfig
    )

    Write-Host "==> [PE Gate $Arch] Verifying $DllPath ..." -ForegroundColor Cyan
    $importsOut = Join-Path $ObjRoot ("dumpbin_imports_" + $Arch + ".txt")
    $exportsOut = Join-Path $ObjRoot ("dumpbin_exports_" + $Arch + ".txt")
    $headersOut = Join-Path $ObjRoot ("dumpbin_headers_" + $Arch + ".txt")
    $loadcfgOut = Join-Path $ObjRoot ("dumpbin_loadconfig_" + $Arch + ".txt")
    $disasmOut = Join-Path $ObjRoot ("dumpbin_disasm_" + $Arch + ".txt")

    $requiredDumpFiles = @($importsOut, $exportsOut, $headersOut, $loadcfgOut)
    if ($Arch -eq "x64" -and $BuildConfig -eq "Release") {
        $requiredDumpFiles += $disasmOut
    }
    foreach ($dumpFile in $requiredDumpFiles) {
        if (-not (Test-Path -LiteralPath $dumpFile -PathType Leaf) -or (Get-Item -LiteralPath $dumpFile).Length -eq 0) {
            throw "[$Arch PE Gate FAIL] Expected dumpbin output missing or empty: '$dumpFile'."
        }
    }

    $importsText = Get-Content -Raw $importsOut
    $exportsText = Get-Content -Raw $exportsOut
    $headersText = Get-Content -Raw $headersOut
    $loadcfgText = Get-Content -Raw $loadcfgOut

    # 1. Verify ONLY ntdll.dll appears in imports.
    $importedDlls = @([regex]::Matches($importsText, '(?m)^\s{4}([A-Za-z0-9_\-\.]+\.dll)\s*$') |
        ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } |
        Select-Object -Unique)
    if ($importedDlls.Count -ne 1 -or $importedDlls[0] -ne "ntdll.dll") {
        throw "[$Arch PE Gate FAIL] Expected ONLY ntdll.dll import, found: $($importedDlls -join ', ')"
    }

    # 2. Verify PE security headers.
    $requiredHeaders = @("Dynamic base", "NX compatible", "Control Flow Guard", "CET compatible")
    if ($Arch -eq "x64") {
        $requiredHeaders += "High Entropy Virtual Addresses"
    }
    foreach ($req in $requiredHeaders) {
        if ($headersText -notmatch [regex]::Escape($req)) {
            throw "[$Arch PE Gate FAIL] Missing required PE header characteristic: '$req'"
        }
    }

    # 3. Verify Load Configuration (Security Cookie, CFG FID, EHCONT on x64, SAFESEH on x86).
    if ($loadcfgText -notmatch '([1-9A-Fa-f][0-9A-Fa-f]*)\s+Security Cookie') {
        throw "[$Arch PE Gate FAIL] Missing non-zero Security Cookie in load config."
    }
    if ($loadcfgText -notmatch 'CF instrumented' -or $loadcfgText -notmatch 'FID table present') {
        throw "[$Arch PE Gate FAIL] Missing CFG instrumentation / FID table in load config."
    }
    if ($Arch -eq "x64") {
        if ($loadcfgText -cnotmatch 'EH Continuation table present' -or
            $loadcfgText -cnotmatch '(?m)^[ \t]*0*([1-9A-Fa-f][0-9A-Fa-f]*)[ \t]+Guard EH continuation table[ \t]*\r?$' -or
            $loadcfgText -cnotmatch '(?m)^[ \t]*0*([1-9A-Fa-f][0-9A-Fa-f]*)[ \t]+Guard EH continuation count[ \t]*\r?$') {
            throw "[$Arch PE Gate FAIL] Missing non-zero x64 Guard EH continuation table/count in load config."
        }
    } else {
        if ($loadcfgText -cnotmatch '(?m)^[ \t]*0*([1-9A-Fa-f][0-9A-Fa-f]*)[ \t]+Safe Exception Handler Table[ \t]*\r?$' -or
            $loadcfgText -cnotmatch '(?m)^[ \t]*0*([1-9A-Fa-f][0-9A-Fa-f]*)[ \t]+Safe Exception Handler Count[ \t]*\r?$') {
            throw "[$Arch PE Gate FAIL] Missing non-zero x86 Safe Exception Handler Table/Count in load config."
        }
    }

    # 4. Binary PE structural checks: TLS Directory RVA == 0 and zero RWX/WX sections.
    $dllBytes = [System.IO.File]::ReadAllBytes($DllPath)
    $sizeBytes = $dllBytes.Length
    if ($sizeBytes -lt 0x100) {
        throw "[$Arch PE Gate FAIL] DLL is unexpectedly small ($sizeBytes bytes)."
    }
    $eLfanew = [System.BitConverter]::ToInt32($dllBytes, 0x3C)
    $peSig = [System.BitConverter]::ToUInt32($dllBytes, $eLfanew)
    if ($peSig -ne 0x00004550) {
        throw "[$Arch PE Gate FAIL] Invalid PE signature at e_lfanew=$eLfanew."
    }
    $numSections = [System.BitConverter]::ToUInt16($dllBytes, $eLfanew + 6)
    $sizeOfOptHeader = [System.BitConverter]::ToUInt16($dllBytes, $eLfanew + 20)
    $optOff = $eLfanew + 24
    $optMagic = [System.BitConverter]::ToUInt16($dllBytes, $optOff)
    $imageBase = if ($optMagic -eq 0x020B) {
        [System.BitConverter]::ToUInt64($dllBytes, $optOff + 24)
    } elseif ($optMagic -eq 0x010B) {
        [uint64][System.BitConverter]::ToUInt32($dllBytes, $optOff + 28)
    } else {
        throw "[$Arch PE Gate FAIL] Unknown OptionalHeader Magic 0x$($optMagic.ToString('X4'))."
    }
    $dataDirOff = if ($optMagic -eq 0x020B) { $optOff + 112 } else { $optOff + 96 }

    # 4a. Verify ordinal-only NONAME export + neutral DLL export name + .gfids coverage of ordinal @1.
    $exportsWithoutBanner = ($exportsText -replace '(?m)^Dump of file .*$', '')
    if ($exportsWithoutBanner -notmatch '(?m)Section contains the following exports for msdisp_runtime_core\.dll\s*$' -or
        $exportsWithoutBanner -match '(?i)Sandvisor\.Hook') {
        throw "[$Arch PE Gate FAIL] Export directory DLL name must be 'msdisp_runtime_core.dll' (and never 'Sandvisor.Hook')."
    }
    if ($exportsWithoutBanner -notmatch '(?m)^\s*1\s+number of functions\s*$' -or
        $exportsWithoutBanner -notmatch '(?m)^\s*0\s+number of names\s*$') {
        throw "[$Arch PE Gate FAIL] Expected strictly 1 ordinal-only function and 0 named exports in dumpbin /exports."
    }
    $ord1Match = [regex]::Match($exportsWithoutBanner, '(?m)^\s*1\s+([0-9A-Fa-f]{8})\s+\[NONAME\]')
    if (-not $ord1Match.Success) {
        throw "[$Arch PE Gate FAIL] Could not extract ordinal @1 [NONAME] RVA from dumpbin /exports."
    }
    $ord1Rva = [System.Convert]::ToUInt64($ord1Match.Groups[1].Value, 16)
    $ord1Va = $imageBase + $ord1Rva

    $gfidsTableMatch = [regex]::Match(
        $loadcfgText,
        '(?s)Guard CF Function Table\s+Address\s+-+\s+(.*?)(\r?\n\r?\n|\z)'
    )
    if (-not $gfidsTableMatch.Success) {
        throw "[$Arch PE Gate FAIL] Could not locate Guard CF Function Table in dumpbin /loadconfig."
    }
    $gfidsSet = New-Object 'System.Collections.Generic.HashSet[UInt64]'
    foreach ($addrMatch in [regex]::Matches($gfidsTableMatch.Groups[1].Value, '(?m)^\s*(?:[A-Z]+\s+)?([0-9A-Fa-f]{8,16})\b')) {
        [void]$gfidsSet.Add([System.Convert]::ToUInt64($addrMatch.Groups[1].Value, 16))
    }
    if (-not $gfidsSet.Contains($ord1Va)) {
        throw ("[$Arch PE Gate FAIL] Ordinal @1 (SvHookInit, RVA=0x{0:X8}, VA=0x{1:X16}) is missing from Guard CF Function Table (.gfids)." -f $ord1Rva, $ord1Va)
    }
    $tlsDirOff = $dataDirOff + (9 * 8)  # IMAGE_DIRECTORY_ENTRY_TLS = 9
    $tlsRva = [System.BitConverter]::ToUInt32($dllBytes, $tlsDirOff)
    $tlsSize = [System.BitConverter]::ToUInt32($dllBytes, $tlsDirOff + 4)
    if ($tlsRva -ne 0 -or $tlsSize -ne 0) {
        throw "[$Arch PE Gate FAIL] Non-zero TLS Directory detected (RVA=0x$($tlsRva.ToString('X8')), Size=$tlsSize). Static TLS is forbidden."
    }

    $secTableOff = $optOff + $sizeOfOptHeader
    for ($s = 0; $s -lt $numSections; $s++) {
        $secOff = $secTableOff + ($s * 40)
        $secName = [System.Text.Encoding]::ASCII.GetString($dllBytes, $secOff, 8).TrimEnd([char]0)
        $secChars = [System.BitConverter]::ToUInt32($dllBytes, $secOff + 36)
        $isExec = ($secChars -band 0x20000000) -ne 0
        $isWrite = ($secChars -band 0x80000000) -ne 0
        if ($isExec -and $isWrite) {
            throw "[$Arch PE Gate FAIL] Writable+Executable (RWX/WX) section '$secName' detected (Characteristics=0x$($secChars.ToString('X8')))."
        }
    }

    # 5. Tier-1 Release static gates: zero __chkstk/_alloca_probe in MAP, raw-binary forensic scan, and size ceiling.
    if ($BuildConfig -eq "Release") {
        $headersWithoutBanner = ($headersText -replace '(?m)^Dump of file .*$', '')
        if ($headersWithoutBanner -match '\bRSDS\b' -or
            $headersWithoutBanner -match '(?i)\.pdb\b' -or
            $headersWithoutBanner -match '(?i)Sandvisor') {
            throw "[$Arch PE Gate FAIL] Release DLL headers still contain RSDS or Sandvisor PDB debug strings."
        }

        if ([string]::IsNullOrWhiteSpace($MapPath) -or -not (Test-Path $MapPath)) {
            throw "[$Arch PE Gate FAIL] Expected linker MAP file not found at '$MapPath'."
        }
        $mapText = Get-Content -Raw $MapPath
        $stackProbeMatches = @([regex]::Matches($mapText, '(?mi)^.*(?:__chkstk|_chkstk|_alloca_probe\w*).*$') |
            ForEach-Object { $_.Value.Trim() })
        if ($stackProbeMatches.Count -gt 0) {
            throw "[$Arch PE Gate FAIL] Stack probe (__chkstk / _alloca_probe) survived /OPT:REF in Release MAP:`n$($stackProbeMatches -join "`n")"
        }

        $forbiddenRawPatterns = @(
            @{ Pattern = "RSDS"; IgnoreCase = $false },
            @{ Pattern = "NB10"; IgnoreCase = $false },
            @{ Pattern = ".pdb"; IgnoreCase = $true },
            @{ Pattern = "\worktrees\"; IgnoreCase = $true },
            @{ Pattern = "\Users\"; IgnoreCase = $true },
            @{ Pattern = "Sandvisor"; IgnoreCase = $true },
            @{ Pattern = "SvHook"; IgnoreCase = $true },
            @{ Pattern = "Direct syscall"; IgnoreCase = $true },
            @{ Pattern = "PoolParty"; IgnoreCase = $true },
            @{ Pattern = "Early Cascade"; IgnoreCase = $true },
            @{ Pattern = "Waiting Thread"; IgnoreCase = $true },
            @{ Pattern = "CLSID_ChromiumIElevator"; IgnoreCase = $true }
        )
        foreach ($entry in $forbiddenRawPatterns) {
            $hitKind = Find-RawPatternInBytes -Bytes $dllBytes -Pattern $entry.Pattern -IgnoreCase $entry.IgnoreCase
            if ($null -ne $hitKind) {
                throw "[$Arch PE Gate FAIL] Raw-binary scan found forbidden $hitKind pattern '$($entry.Pattern)' in Release DLL."
            }
        }

        $maxBytes = if ($Arch -eq "x64") { 780 * 1024 } else { 640 * 1024 }
        if ($sizeBytes -gt $maxBytes) {
            throw "[$Arch PE Gate FAIL] Release DLL size ($sizeBytes bytes) exceeds ceiling ($maxBytes bytes)."
        }

        if ($Arch -eq "x86") {
            # 6. Tier-1 x86 .gfids gate: 4-slot CoreCLR __thiscall MASM thunks MUST appear in
            #    Guard CF Function Table so CFG-enabled WoW64 coreclr.dll accepts atomic vtable[0] CAS.
            foreach ($thunkName in @(
                "_SvClrCompileMethodThiscallSlot0X86",
                "_SvClrCompileMethodThiscallSlot1X86",
                "_SvClrCompileMethodThiscallSlot2X86",
                "_SvClrCompileMethodThiscallSlot3X86"
            )) {
                $thunkMatch = [regex]::Match(
                    $mapText,
                    "(?m)^\s*0001:[0-9A-Fa-f]+\s+$([regex]::Escape($thunkName))\s+([0-9A-Fa-f]{8,16})\b"
                )
                if (-not $thunkMatch.Success) {
                    throw "[$Arch PE Gate FAIL] $thunkName not found in Release MAP file."
                }
                $thunkVa = [System.Convert]::ToUInt64($thunkMatch.Groups[1].Value, 16)
                if (-not $gfidsSet.Contains($thunkVa)) {
                    throw ("[$Arch PE Gate FAIL] {0} (VA=0x{1:X8}) is missing from Guard CF Function Table (.gfids)." -f $thunkName, $thunkVa)
                }
            }
        }

        if ($Arch -eq "x64") {
            # 6. Tier-1 .gfids gate: SvInstrumentationCallbackStub MUST appear in Guard CF Function Table
            #    so ntoskrnl!NtSetInformationProcess(40) accepts it on CFG-enforced processes.
            $stubMapMatch = [regex]::Match(
                $mapText,
                '(?m)^\s*0001:[0-9A-Fa-f]+\s+SvInstrumentationCallbackStub\s+([0-9A-Fa-f]{8,16})\b'
            )
            if (-not $stubMapMatch.Success) {
                throw "[$Arch PE Gate FAIL] SvInstrumentationCallbackStub not found in Release MAP file."
            }
            $stubVa = [System.Convert]::ToUInt64($stubMapMatch.Groups[1].Value, 16)
            if (-not $gfidsSet.Contains($stubVa)) {
                throw ("[$Arch PE Gate FAIL] SvInstrumentationCallbackStub (VA=0x{0:X16}) is missing from Guard CF Function Table (.gfids)." -f $stubVa)
            }

            # 7. Tier-1 dumpbin /disasm gate: ZERO CFG indirect tail-calls (`jmp qword ptr [__guard_dispatch_icall_fptr]`)
            #    inside ANY HookNt* function so ProcessInstrumentationCallback always observes [orig_rsp] inside Sandvisor.Hook.
            $cfgDispatchVas = New-Object 'System.Collections.Generic.HashSet[UInt64]'
            foreach ($dispMatch in [regex]::Matches(
                $loadcfgText,
                '(?m)^\s*([0-9A-Fa-f]{8,16})\s+Guard (?:CF|XFG) address of dispatch(?:-table)?-function pointer\b'
            )) {
                $va = [System.Convert]::ToUInt64($dispMatch.Groups[1].Value, 16)
                if ($va -ne 0) {
                    [void]$cfgDispatchVas.Add($va)
                }
            }
            $cfgNopVas = New-Object 'System.Collections.Generic.HashSet[UInt64]'
            foreach ($nopMatch in [regex]::Matches(
                $mapText,
                '(?m)^\s*0001:[0-9A-Fa-f]+\s+_guard_(?:xfg_)?dispatch_icall_nop\s+([0-9A-Fa-f]{8,16})\b'
            )) {
                [void]$cfgNopVas.Add([System.Convert]::ToUInt64($nopMatch.Groups[1].Value, 16))
            }
            if ($cfgDispatchVas.Count -eq 0) {
                throw "[$Arch PE Gate FAIL] Could not resolve Guard CF dispatch-function pointer VA from loadconfig."
            }

            # Build sorted list of all section-0001 (.text) symbols from MAP to bound each HookNt* function.
            $codeSyms = New-Object 'System.Collections.Generic.List[PSObject]'
            foreach ($symMatch in [regex]::Matches(
                $mapText,
                '(?m)^\s*0001:[0-9A-Fa-f]+\s+(\S+)\s+([0-9A-Fa-f]{8,16})\b'
            )) {
                $codeSyms.Add([PSCustomObject]@{
                    Name = $symMatch.Groups[1].Value
                    Va   = [System.Convert]::ToUInt64($symMatch.Groups[2].Value, 16)
                })
            }
            $sortedSyms = @($codeSyms | Sort-Object Va -Unique)
            $hookNtRanges = New-Object 'System.Collections.Generic.List[PSObject]'
            for ($i = 0; $i -lt $sortedSyms.Count; $i++) {
                if ($sortedSyms[$i].Name -match '^HookNt[A-Za-z0-9_]+$') {
                    $startVa = $sortedSyms[$i].Va
                    $endVa = if (($i + 1) -lt $sortedSyms.Count) {
                        $sortedSyms[$i + 1].Va
                    } else {
                        $startVa + 0x4000UL
                    }
                    $hookNtRanges.Add([PSCustomObject]@{
                        Name    = $sortedSyms[$i].Name
                        StartVa = $startVa
                        EndVa   = $endVa
                    })
                }
            }
            if ($hookNtRanges.Count -eq 0) {
                throw "[$Arch PE Gate FAIL] No HookNt* symbols found in Release MAP file for tail-call audit."
            }

            if (-not (Test-Path $disasmOut)) {
                throw "[$Arch PE Gate FAIL] Expected dumpbin /disasm output not found at '$disasmOut'."
            }
            $violations = New-Object 'System.Collections.Generic.List[string]'
            $rangeIdx = 0
            $rangeCount = $hookNtRanges.Count
            $insRegex = [regex]'^\s*([0-9A-Fa-f]{8,16}):\s+[0-9A-Fa-f ]+\s+jmp\s+(.*)$'
            $ptrRegex = [regex]'qword ptr \[([0-9A-Fa-f]+)h\]'
            $directRegex = [regex]'^([0-9A-Fa-f]+)\b'

            $reader = [System.IO.StreamReader]::new($disasmOut)
            try {
                while ($null -ne ($line = $reader.ReadLine())) {
                    $m = $insRegex.Match($line)
                    if (-not $m.Success) {
                        continue
                    }
                    $insVa = [System.Convert]::ToUInt64($m.Groups[1].Value, 16)
                    while ($rangeIdx -lt $rangeCount -and $insVa -ge $hookNtRanges[$rangeIdx].EndVa) {
                        $rangeIdx++
                    }
                    if ($rangeIdx -ge $rangeCount) {
                        break
                    }
                    $curRange = $hookNtRanges[$rangeIdx]
                    if ($insVa -lt $curRange.StartVa) {
                        continue
                    }

                    $operand = $m.Groups[2].Value.Trim()
                    $isCfgTailCall = $false
                    if ($operand -match '__guard_(?:xfg_)?dispatch_icall') {
                        $isCfgTailCall = $true
                    } else {
                        $pm = $ptrRegex.Match($operand)
                        if ($pm.Success) {
                            $targetPtrVa = [System.Convert]::ToUInt64($pm.Groups[1].Value, 16)
                            if ($cfgDispatchVas.Contains($targetPtrVa)) {
                                $isCfgTailCall = $true
                            }
                        } else {
                            $dm = $directRegex.Match($operand)
                            if ($dm.Success) {
                                $targetCodeVa = [System.Convert]::ToUInt64($dm.Groups[1].Value, 16)
                                if ($cfgNopVas.Contains($targetCodeVa)) {
                                    $isCfgTailCall = $true
                                }
                            }
                        }
                    }

                    if ($isCfgTailCall) {
                        $violations.Add(("{0} @ 0x{1:X16}: {2}" -f $curRange.Name, $insVa, $line.Trim()))
                    }
                }
            } finally {
                $reader.Dispose()
            }

            if ($violations.Count -gt 0) {
                throw "[$Arch PE Gate FAIL] CFG indirect tail-call(s) detected inside HookNt* function(s):`n$($violations -join "`n")"
            }

            Write-Host ("    PASS [$Arch IC Gates]: .gfids(SvInstrumentationCallbackStub=0x{0:X16})=OK, HookNt* audited={1} (0 CFG indirect tail-calls)." -f $stubVa, $hookNtRanges.Count) -ForegroundColor Green
        }
    }

    Write-Host ("    PASS [$Arch]: size={0:N0} bytes ({1:N1} KiB), imports=[{2}], TLS=0, RWX=0, MAP/raw-binary gates verified." -f $sizeBytes, ($sizeBytes / 1024.0), ($importedDlls -join ", ")) -ForegroundColor Green
}

$vsPath = Find-VisualStudioPath
$vcVars64 = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
$vcVars32 = Join-Path $vsPath "VC\Auxiliary\Build\vcvars32.bat"

$ownSources = @(
    "sv_crt_runtime.c",
    "sv_seh.c",
    "sv_reentrancy.c",
    "sv_rate_limit.c",
    "sv_dup_merge.c",
    "sv_tlv_encoder.c",
    "sv_ring.c",
    "sv_caller.c",
    "sv_trampoline.c",
    "sv_module_hooks.c",
    "sv_hooks_process.c",
    "sv_hooks_file_reg.c",
    "sv_hooks_crypto_tls.c",
    "sv_hooks_network.c",
    "sv_hooks_evasion_unhook.c",
    "sv_hooks_script_com.c",
    "sv_hooks_go.c",
    "sv_syscall_ic.c",
    "sv_main.c"
)

$mpCount = [Math]::Max(1, [int][Math]::Ceiling([Environment]::ProcessorCount / 2))
$archJobs = New-Object 'System.Collections.Generic.List[PSCustomObject]'
$failedJobs = New-Object System.Collections.Generic.List[string]

Write-Host "==> Launching concurrent x64 & x86 MSVC builds ($Configuration, /MP$mpCount per arch)..." -ForegroundColor Cyan

try {
    foreach ($arch in @("x64", "x86")) {
    $vcVars = if ($arch -eq "x64") { $vcVars64 } else { $vcVars32 }
    $archObjDir = Join-Path $ObjRoot $arch
    New-Item -ItemType Directory -Force -Path $archObjDir | Out-Null

    $dllOut = Join-Path $OutDir "Sandvisor.Hook.$arch.dll"
    $pdbOut = Join-Path $OutDir "Sandvisor.Hook.$arch.pdb"
    $mapOut = Join-Path $archObjDir "Sandvisor.Hook.$arch.map"
    $dllPdb = Join-Path $archObjDir "vc140.pdb"
    $testPdb = Join-Path $archObjDir "tests.pdb"
    $defFile = Join-Path $SrcDir "ntdll_rt_$arch.def"
    $rtLib = Join-Path $archObjDir "ntdll_rt_$arch.lib"
    $chkstkLib = Join-Path $archObjDir "chkstk_$arch.lib"
    $asmFile = Join-Path $SrcDir "sv_rt_$arch.asm"
    $asmObj = Join-Path $archObjDir "sv_rt_$arch.obj"
    $zydisObj = Join-Path $archObjDir "Zydis.obj"

    $importsOut = Join-Path $ObjRoot ("dumpbin_imports_" + $arch + ".txt")
    $exportsOut = Join-Path $ObjRoot ("dumpbin_exports_" + $arch + ".txt")
    $headersOut = Join-Path $ObjRoot ("dumpbin_headers_" + $arch + ".txt")
    $loadcfgOut = Join-Path $ObjRoot ("dumpbin_loadconfig_" + $arch + ".txt")
    $disasmOut = Join-Path $ObjRoot ("dumpbin_disasm_" + $arch + ".txt")
    foreach ($staleDump in @($importsOut, $exportsOut, $headersOut, $loadcfgOut, $disasmOut)) {
        if (Test-Path -LiteralPath $staleDump) {
            Remove-Item -LiteralPath $staleDump -Force
        }
    }

    $cfgClFlags = if ($Configuration -eq "Release") { "/O2 /Gy /GL /DNDEBUG" } else { "/Od /Zi /FS /Fd`"$dllPdb`" /D_DEBUG" }
    $cfgCrtFlags = if ($Configuration -eq "Release") { "/O2 /Gy /DNDEBUG" } else { "/Od /Zi /FS /Fd`"$dllPdb`" /D_DEBUG" }
    $cfgZydisFlags = if ($Configuration -eq "Release") { "/O2 /Gy /Gw /GL /DNDEBUG" } else { "/Od /Gy /Gw /Zi /FS /Fd`"$dllPdb`" /D_DEBUG" }
    $cfgLinkFlags = if ($Configuration -eq "Release") { "/OPT:REF /OPT:ICF /LTCG" } else { "/OPT:REF" }

    $ehContCl = if ($arch -eq "x64") { "/guard:ehcont" } else { "" }
    $hookDefFile = Join-Path $SrcDir "sv_hook_$arch.def"
    $archLinkFlags = if ($arch -eq "x64") {
        "/HIGHENTROPYVA /GUARD:EHCONT /DEF:`"$hookDefFile`" /IGNORE:4070"
    } else {
        "/SAFESEH /DEF:`"$hookDefFile`" /IGNORE:4070"
    }
    $libMachine = if ($arch -eq "x64") { "X64" } else { "X86" }
    $asmCmd = if ($arch -eq "x64") {
        "ml64.exe /nologo /c /guard:ehcont /Fo`"$asmObj`" `"$asmFile`""
    } else {
        "ml.exe /nologo /c /safeseh /Fo`"$asmObj`" `"$asmFile`""
    }

    $lines = New-Object System.Collections.Generic.List[string]
    # 1. Generate minimal ntdll runtime import lib (__C_specific_handler / _except_handler4_common)
    #    and wrap chkstk.obj in a static archive so link.exe pulls it ONLY if a function frame >= 4 KiB
    #    actually references __chkstk / _alloca_probe (enforced zero in Release by the MAP gate).
    $lines.Add("lib.exe /NOLOGO /MACHINE:$libMachine /DEF:`"$defFile`" /OUT:`"$rtLib`"")
    $lines.Add("if errorlevel 1 exit /b 1")
    $lines.Add("lib.exe /NOLOGO /MACHINE:$libMachine /OUT:`"$chkstkLib`" `"%VCToolsInstallDir%lib\$arch\chkstk.obj`"")
    $lines.Add("if errorlevel 1 exit /b 1")

    # 2. Assemble MASM runtime stub (+ x64 Go register-ABI observer stub).
    $lines.Add($asmCmd)
    $lines.Add("if errorlevel 1 exit /b 1")
    $goAsmObj = $null
    if ($arch -eq "x64") {
        $goAsmFile = Join-Path $SrcDir "sv_go_x64.asm"
        $goAsmObj = Join-Path $archObjDir "sv_go_x64.obj"
        $lines.Add("ml64.exe /nologo /c /guard:ehcont /Fo`"$goAsmObj`" `"$goAsmFile`"")
        $lines.Add("if errorlevel 1 exit /b 1")
    }

    # 3. Compile unmodified amalgamated Zydis.c separately (NO ZYDIS_DISABLE_* macros; /OPT:REF dead-strips unused tables).
    $zydisSrc = Join-Path $ZydisDir "Zydis.c"
    $zydisHdr = Join-Path $ZydisDir "Zydis.h"
    $needZydis = $Clean -or (-not (Test-Path $zydisObj)) -or
        ($Configuration -eq "Debug" -and -not (Test-Path $dllPdb)) -or
        ((Get-Item $zydisObj).LastWriteTimeUtc -lt (Get-Item $zydisSrc).LastWriteTimeUtc) -or
        ((Get-Item $zydisObj).LastWriteTimeUtc -lt (Get-Item $zydisHdr).LastWriteTimeUtc)
    if ($needZydis) {
        $lines.Add("cl.exe /nologo /c /std:c17 /TC /W0 /Oi /GS /guard:cf $ehContCl $cfgZydisFlags /DZYAN_NO_LIBC /DZYCORE_STATIC_BUILD /DZYDIS_STATIC_BUILD /I`"$ZydisDir`" /Fo`"$zydisObj`" `"$zydisSrc`"")
        $lines.Add("if errorlevel 1 exit /b 1")
    }

    # 4. Compile all Sandvisor.Hook C17 sources with full strict /W4 /WX /analyze flags.
    $objList = New-Object System.Collections.Generic.List[string]
    $objList.Add("`"$asmObj`"")
    if ($null -ne $goAsmObj) {
        $objList.Add("`"$goAsmObj`"")
    }
    $objList.Add("`"$zydisObj`"")

    $batchSrcPaths = New-Object System.Collections.Generic.List[string]
    foreach ($src in $ownSources) {
        $srcPath = Join-Path $SrcDir $src
        $objPath = Join-Path $archObjDir ([System.IO.Path]::ChangeExtension($src, ".obj"))
        $objList.Add("`"$objPath`"")
        if ($src -eq "sv_crt_runtime.c") {
            # MSVC C2268: compiler-predefined helpers (__GSHandlerCheck, memset, memcpy, _except_handler4)
            # must be compiled without /GL when linking with /LTCG.
            $lines.Add("cl.exe /nologo /c /std:c17 /TC /W4 /WX /Oi /GS /guard:cf $ehContCl /Zc:preprocessor /Zc:inline /utf-8 /DWIN32_LEAN_AND_MEAN /DZYAN_NO_LIBC /DZYCORE_STATIC_BUILD /DZYDIS_STATIC_BUILD /external:anglebrackets /external:W0 /analyze /analyze:external- /analyze:autolog- $cfgCrtFlags /I`"$IncDir`" /I`"$SrcDir`" /Fo`"$objPath`" `"$srcPath`"")
            $lines.Add("if errorlevel 1 exit /b 1")
        } else {
            $batchSrcPaths.Add("`"$srcPath`"")
        }
    }

    if ($batchSrcPaths.Count -gt 0) {
        $joinedBatchSrcs = ($batchSrcPaths -join " ")
        $lines.Add("cl.exe /nologo /c /MP$mpCount /std:c17 /TC /W4 /WX /Oi /GS /guard:cf $ehContCl /Zc:preprocessor /Zc:inline /utf-8 /DWIN32_LEAN_AND_MEAN /DZYAN_NO_LIBC /DZYCORE_STATIC_BUILD /DZYDIS_STATIC_BUILD /external:anglebrackets /external:W0 /analyze /analyze:external- /analyze:autolog- $cfgClFlags /I`"$IncDir`" /I`"$SrcDir`" /Fo.\ $joinedBatchSrcs")
        $lines.Add("if errorlevel 1 exit /b 1")
    }

    # 5. Link zero-CRT DLL importing ONLY ntdll.dll (+ dependency-free chkstk.obj).
    # Strip host workspace paths and PDB strings in Release builds (/DEBUG:NONE); keep PDBs for Debug only.
    $joinedObjs = ($objList -join " ")
    if ($Configuration -eq "Release") {
        if (Test-Path $pdbOut) {
            Remove-Item -Force $pdbOut
        }
        $debugLinkFlags = "/DEBUG:NONE"
    } else {
        $debugLinkFlags = "/DEBUG:FULL /PDB:`"$pdbOut`""
    }
    $lines.Add("link.exe /NOLOGO /DLL /NODEFAULTLIB /ENTRY:SvDllEntry /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO /MAP:`"$mapOut`" $debugLinkFlags $archLinkFlags $cfgLinkFlags /OUT:`"$dllOut`" $joinedObjs `"$chkstkLib`" ntdll.lib `"$rtLib`"")
    $lines.Add("if errorlevel 1 exit /b 1")

    # 5b. Emit PE inspection dumps inside the same initialized vcvars environment (avoids a second vcvars startup).
    if (-not $SkipVerify) {
        $lines.Add("dumpbin /nologo /imports `"$dllOut`" > `"$importsOut`"")
        $lines.Add("if errorlevel 1 exit /b 1")
        $lines.Add("dumpbin /nologo /exports `"$dllOut`" > `"$exportsOut`"")
        $lines.Add("if errorlevel 1 exit /b 1")
        $lines.Add("dumpbin /nologo /headers `"$dllOut`" > `"$headersOut`"")
        $lines.Add("if errorlevel 1 exit /b 1")
        $lines.Add("dumpbin /nologo /loadconfig `"$dllOut`" > `"$loadcfgOut`"")
        $lines.Add("if errorlevel 1 exit /b 1")
        if ($arch -eq "x64" -and $Configuration -eq "Release") {
            $lines.Add("dumpbin /nologo /disasm `"$dllOut`" > `"$disasmOut`"")
            $lines.Add("if errorlevel 1 exit /b 1")
        }
    }

    # 6. Optional native verification targets (x64 & x86), mock OpenSSL/NSS DLLs, and injector (x64).
    if ($BuildTests) {
        $targetExe = Join-Path $OutDir "sv_poc_target_$arch.exe"
        $targetObj = Join-Path $archObjDir "sv_poc_target.obj"
        $opensslDll = Join-Path $OutDir "sv_test_openssl_$arch.dll"
        $opensslObj = Join-Path $archObjDir "sv_test_openssl.obj"
        $nssDll = Join-Path $OutDir "sv_test_nss_$arch.dll"
        $nssObj = Join-Path $archObjDir "sv_test_nss.obj"
        $optAExe = Join-Path $OutDir "sv_test_option_a_$arch.exe"
        $optAObj = Join-Path $archObjDir "sv_test_option_a.obj"
        $handlesExe = Join-Path $OutDir "sv_test_handles_tokens_$arch.exe"
        $handlesObj = Join-Path $archObjDir "sv_test_handles_tokens.obj"
        $testOpt = if ($Configuration -eq "Release") { "/O2 /DNDEBUG" } else { "/Od /Zi /FS /Fd`"$testPdb`" /D_DEBUG" }
        $testArchLink = if ($arch -eq "x64") { "/HIGHENTROPYVA /GUARD:EHCONT" } else { "/SAFESEH" }
        $optALibs = if ($arch -eq "x64") {
            "kernel32.lib user32.lib advapi32.lib ole32.lib oleaut32.lib mincore.lib"
        } else {
            "kernel32.lib user32.lib advapi32.lib ole32.lib oleaut32.lib"
        }

        $testSources = New-Object System.Collections.Generic.List[string]
        $testSources.Add("`"$TestsDir\sv_test_openssl.c`"")
        $testSources.Add("`"$TestsDir\sv_test_nss.c`"")
        $testSources.Add("`"$TestsDir\sv_poc_target.c`"")
        $testSources.Add("`"$TestsDir\sv_test_option_a.c`"")
        $testSources.Add("`"$TestsDir\sv_test_handles_tokens.c`"")
        if ($arch -eq "x64") {
            $testSources.Add("`"$TestsDir\sv_poc_injector.c`"")
        }

        $joinedTestSrcs = ($testSources -join " ")
        $lines.Add("cl.exe /nologo /c /MP$mpCount /std:c17 /TC /W4 /WX /GS /guard:cf $ehContCl /utf-8 /DWIN32_LEAN_AND_MEAN /external:anglebrackets /external:W0 $testOpt /I`"$IncDir`" /Fo.\ $joinedTestSrcs")
        $lines.Add("if errorlevel 1 exit /b 1")

        $lines.Add("link.exe /NOLOGO /DLL /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO /DEBUG:FULL $testArchLink /OUT:`"$opensslDll`" `"$opensslObj`" kernel32.lib")
        $lines.Add("if errorlevel 1 exit /b 1")

        $lines.Add("link.exe /NOLOGO /DLL /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO /DEBUG:FULL $testArchLink /OUT:`"$nssDll`" `"$nssObj`" kernel32.lib")
        $lines.Add("if errorlevel 1 exit /b 1")

        $lines.Add("link.exe /NOLOGO /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO /DEBUG:FULL $testArchLink /OUT:`"$targetExe`" `"$targetObj`" kernel32.lib user32.lib advapi32.lib")
        $lines.Add("if errorlevel 1 exit /b 1")

        $lines.Add("link.exe /NOLOGO /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO /DEBUG:FULL $testArchLink /OUT:`"$optAExe`" `"$optAObj`" $optALibs")
        $lines.Add("if errorlevel 1 exit /b 1")

        $lines.Add("link.exe /NOLOGO /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO /DEBUG:FULL $testArchLink /OUT:`"$handlesExe`" `"$handlesObj`" kernel32.lib user32.lib advapi32.lib")
        $lines.Add("if errorlevel 1 exit /b 1")

        if ($arch -eq "x64") {
            $injExe = Join-Path $OutDir "sv_poc_injector.exe"
            $injObj = Join-Path $archObjDir "sv_poc_injector.obj"
            $lines.Add("link.exe /NOLOGO /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /HIGHENTROPYVA /GUARD:EHCONT /INCREMENTAL:NO /DEBUG:FULL /OUT:`"$injExe`" `"$injObj`" kernel32.lib psapi.lib ntdll.lib mincore.lib")
            $lines.Add("if errorlevel 1 exit /b 1")
        }
    }

    $started = Start-VsDevCmdAsync `
        -VcVarsBat $vcVars `
        -WorkingDirectory $archObjDir `
        -BatchBody ($lines -join "`r`n") `
        -Label "hook-$arch-$Configuration"

        $archJobs.Add([PSCustomObject]@{
            Arch    = $arch
            Label   = $started.Label
            Process = $started.Process
            LogPath = $started.LogPath
            DllOut  = $dllOut
            MapOut  = $mapOut
        })
    }

    foreach ($job in $archJobs) {
        $job.Process.WaitForExit()
    }

    foreach ($job in $archJobs) {
        Write-Host "==> [$($job.Label)] Build output:" -ForegroundColor Cyan
        if (Test-Path -LiteralPath $job.LogPath -PathType Leaf) {
            Get-Content -LiteralPath $job.LogPath | ForEach-Object { Write-Host $_ }
        }
        $code = $job.Process.ExitCode
        if ($code -ne 0) {
            $failedJobs.Add("$($job.Label) (exit code $code)")
        }
    }
} finally {
    foreach ($job in $archJobs) {
        if ($null -ne $job.Process) {
            if (-not $job.Process.HasExited) {
                try { $job.Process.Kill($true) } catch {}
            }
            $job.Process.Dispose()
        }
    }
}

if ($failedJobs.Count -gt 0) {
    throw "MSVC build failed for: $($failedJobs -join ', ')."
}

if (-not $SkipVerify) {
    foreach ($job in $archJobs) {
        Verify-HookDllPe -DllPath $job.DllOut -MapPath $job.MapOut -Arch $job.Arch -BuildConfig $Configuration
    }
}

Write-Host "`nAll Sandvisor.Hook artifacts built and verified in: $OutDir" -ForegroundColor Green
