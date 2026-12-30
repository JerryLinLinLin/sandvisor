[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",

    [switch]$BuildTests,

    [switch]$LinkInstaller,

    [string]$PayloadSvlzPath = "",

    [string]$Version = "",

    [string]$NumericVersion = "",

    [string]$OutputPath = "",

    [switch]$Clean,

    [switch]$SkipVerify
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($LinkInstaller) {
    if ([string]::IsNullOrWhiteSpace($PayloadSvlzPath) -or
        [string]::IsNullOrWhiteSpace($Version) -or
        [string]::IsNullOrWhiteSpace($NumericVersion) -or
        [string]::IsNullOrWhiteSpace($OutputPath)) {
        throw "Parameters -PayloadSvlzPath, -Version, -NumericVersion, and -OutputPath are all required with -LinkInstaller."
    }
    if (-not (Test-Path -LiteralPath $PayloadSvlzPath -PathType Leaf)) {
        throw "Payload SVLZ file not found at '$PayloadSvlzPath'."
    }
}

$SfxRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$RepoRoot = (Resolve-Path (Join-Path $SfxRoot "..\..")).Path
$SrcDir = Join-Path $SfxRoot "src"
$IncDir = Join-Path $SfxRoot "include"
$LzmaDir = Join-Path $SfxRoot "third_party\lzma"
$ManifestDir = Join-Path $SfxRoot "manifests"
$TestsDir = Join-Path $SfxRoot "tests"
$OutDir = Join-Path $SfxRoot "out\$Configuration"
$ObjRoot = Join-Path $SfxRoot "out\obj\$Configuration"
$SfxObjDir = Join-Path $ObjRoot "sfx"
$ToolsObjDir = Join-Path $ObjRoot "tools"
$SetupIconPath = Join-Path $RepoRoot "src\Sandvisor.Setup\Assets\sandvisor.ico"

if (-not (Test-Path -LiteralPath $SetupIconPath -PathType Leaf)) {
    throw "Required Setup icon not found at '$SetupIconPath'."
}

if ($Clean -and (Test-Path -LiteralPath $ObjRoot)) {
    Remove-Item -LiteralPath $ObjRoot -Recurse -Force
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
New-Item -ItemType Directory -Force -Path $SfxObjDir | Out-Null
New-Item -ItemType Directory -Force -Path $ToolsObjDir | Out-Null

function Find-VisualStudioPath {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    if (-not (Test-Path -LiteralPath $vswhere)) {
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

function Invoke-VsDevCmd {
    param(
        [Parameter(Mandatory)]
        [string]$VcVarsBat,
        [Parameter(Mandatory)]
        [string]$WorkingDirectory,
        [Parameter(Mandatory)]
        [string]$BatchBody,
        [Parameter(Mandatory)]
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
    $psi.Arguments = "/s /c `"`"$tempCmd`" > `"$logPath`" 2>&1`""
    $psi.WorkingDirectory = $WorkingDirectory
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $proc = [System.Diagnostics.Process]::Start($psi)
    if ($null -eq $proc) {
        throw "Failed to launch cmd.exe for build step '$Label'."
    }
    $proc.WaitForExit()
    $exitCode = $proc.ExitCode
    $proc.Dispose()

    Write-Host "==> [$Label] Build output:" -ForegroundColor Cyan
    if (Test-Path -LiteralPath $logPath -PathType Leaf) {
        Get-Content -LiteralPath $logPath | ForEach-Object { Write-Host $_ }
    }
    if ($exitCode -ne 0) {
        throw "MSVC step '$Label' failed with exit code $exitCode."
    }
}

function Escape-RcPath {
    param([Parameter(Mandatory)][string]$Path)
    return $Path.Replace('\', '\\')
}

function Resolve-CleanProductVersion {
    param([Parameter(Mandatory)][string]$RawVersion)
    $clean = ($RawVersion.Trim() -replace '^[vV]', '')
    $plusIdx = $clean.IndexOf('+')
    if ($plusIdx -ge 0) {
        $clean = $clean.Substring(0, $plusIdx)
    }
    if ([string]::IsNullOrWhiteSpace($clean) -or $clean -match '["\\\r\n]') {
        throw "Invalid ProductVersion '$RawVersion' for PE version resource."
    }
    return $clean
}

function Write-SfxResourceScript {
    param(
        [Parameter(Mandatory)][string]$RcPath,
        [Parameter(Mandatory)][string]$ManifestPath,
        [Parameter(Mandatory)][string]$IconPath,
        [Parameter(Mandatory)][string]$PayloadSvlz,
        [Parameter(Mandatory)][string]$ProductVersion,
        [Parameter(Mandatory)][string]$FileVersionDot
    )

    $parts = $FileVersionDot.Split('.')
    if ($parts.Length -ne 4) {
        throw "NumericVersion '$FileVersionDot' must have 4 dot-separated segments (Major.Minor.Patch.Rev)."
    }
    $fileVerComma = "$($parts[0]),$($parts[1]),$($parts[2]),$($parts[3])"
    $escManifest = Escape-RcPath $ManifestPath
    $escIcon = Escape-RcPath $IconPath
    $escPayload = Escape-RcPath $PayloadSvlz

    # Exact VS_VERSION_INFO string table + VarFileInfo Translation (0x0409, 1200) required by
    # FileVersionInfo.GetVersionInfo() and Sandvisor.Core.Updates.UpdatePackageVerifier.
    $rcText = @"
#include <winver.h>

1 24 "$escManifest"
1 ICON "$escIcon"
101 RCDATA "$escPayload"

VS_VERSION_INFO VERSIONINFO
 FILEVERSION $fileVerComma
 PRODUCTVERSION $fileVerComma
 FILEFLAGSMASK 0x3fL
 FILEFLAGS 0x0L
 FILEOS 0x40004L
 FILETYPE 0x1L
 FILESUBTYPE 0x0L
BEGIN
    BLOCK "StringFileInfo"
    BEGIN
        BLOCK "040904b0"
        BEGIN
            VALUE "CompanyName", "Sandvisor\0"
            VALUE "FileDescription", "Sandvisor Installer\0"
            VALUE "FileVersion", "$FileVersionDot\0"
            VALUE "InternalName", "Sandvisor.Setup.dll\0"
            VALUE "OriginalFilename", "Sandvisor.Setup.dll\0"
            VALUE "ProductName", "Sandvisor\0"
            VALUE "ProductVersion", "$ProductVersion\0"
        END
    END
    BLOCK "VarFileInfo"
    BEGIN
        VALUE "Translation", 0x0409, 1200
    END
END
"@
    [System.IO.File]::WriteAllText($RcPath, $rcText, [System.Text.UTF8Encoding]::new($false))
}

function Verify-SfxExecutablePe {
    param(
        [Parameter(Mandatory)][string]$ExePath,
        [Parameter(Mandatory)][string]$ImportsOut,
        [Parameter(Mandatory)][string]$HeadersOut,
        [Parameter(Mandatory)][string]$LoadCfgOut,
        [Parameter(Mandatory)][string]$ExpectedProductVersion,
        [Parameter(Mandatory)][string]$ExpectedFileVersion,
        [Parameter(Mandatory)][string]$BuildConfig
    )

    Write-Host "==> [SFX PE Gate] Verifying $ExePath ..." -ForegroundColor Cyan

    foreach ($dumpFile in @($ImportsOut, $HeadersOut, $LoadCfgOut)) {
        if (-not (Test-Path -LiteralPath $dumpFile -PathType Leaf) -or (Get-Item -LiteralPath $dumpFile).Length -eq 0) {
            throw "[SFX PE Gate FAIL] Expected dumpbin output missing or empty: '$dumpFile'."
        }
    }

    $importsText = Get-Content -Raw -LiteralPath $ImportsOut
    $headersText = Get-Content -Raw -LiteralPath $HeadersOut
    $loadcfgText = Get-Content -Raw -LiteralPath $LoadCfgOut

    # 1. Strict zero-CRT import allowlist (OS DLLs only).
    $allowedDlls = @("kernel32.dll", "advapi32.dll", "bcrypt.dll", "user32.dll")
    $importedDlls = @([regex]::Matches($importsText, '(?m)^\s{4}([A-Za-z0-9_\-\.]+\.dll)\s*$') |
        ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() } |
        Select-Object -Unique)
    if ($importedDlls.Count -eq 0) {
        throw "[SFX PE Gate FAIL] No imported DLLs parsed from dumpbin /imports."
    }
    foreach ($dll in $importedDlls) {
        if ($allowedDlls -notcontains $dll) {
            throw "[SFX PE Gate FAIL] Disallowed DLL import '$dll' (allowed: $($allowedDlls -join ', '))."
        }
    }

    # 2. PE header exploit-mitigation characteristics.
    foreach ($req in @("Dynamic base", "High Entropy Virtual Addresses", "NX compatible", "Control Flow Guard", "CET compatible")) {
        if ($headersText -notmatch [regex]::Escape($req)) {
            throw "[SFX PE Gate FAIL] Missing required PE header characteristic: '$req'."
        }
    }

    # 3. Load Configuration checks (Security Cookie, CFG FID, EHCONT, and 0800 Dependent Load Flag).
    if ($loadcfgText -notmatch '([1-9A-Fa-f][0-9A-Fa-f]*)\s+Security Cookie') {
        throw "[SFX PE Gate FAIL] Missing non-zero Security Cookie in load config."
    }
    if ($loadcfgText -notmatch 'CF instrumented' -or $loadcfgText -notmatch 'FID table present') {
        throw "[SFX PE Gate FAIL] Missing CFG instrumentation / FID table in load config."
    }
    if ($loadcfgText -cnotmatch 'EH Continuation table present') {
        throw "[SFX PE Gate FAIL] Missing EH Continuation table present in load config."
    }
    if ($loadcfgText -notmatch '(?m)^\s*0800\s+Dependent Load Flag\s*$') {
        throw "[SFX PE Gate FAIL] Missing '0800 Dependent Load Flag' in dumpbin /loadconfig."
    }

    # 4. Binary PE structural checks: zero RWX/WX sections, zero Debug Directory in Release.
    $fs = [System.IO.File]::OpenRead($ExePath)
    try {
        $headerBuf = New-Object byte[] 65536
        $readLen = $fs.Read($headerBuf, 0, $headerBuf.Length)
        if ($readLen -lt 0x200) {
            throw "[SFX PE Gate FAIL] Executable header truncated."
        }
        $eLfanew = [System.BitConverter]::ToInt32($headerBuf, 0x3C)
        $peSig = [System.BitConverter]::ToUInt32($headerBuf, $eLfanew)
        if ($peSig -ne 0x00004550) {
            throw "[SFX PE Gate FAIL] Invalid PE signature."
        }
        $numSections = [System.BitConverter]::ToUInt16($headerBuf, $eLfanew + 6)
        $sizeOfOpt = [System.BitConverter]::ToUInt16($headerBuf, $eLfanew + 20)
        $optOff = $eLfanew + 24
        $optMagic = [System.BitConverter]::ToUInt16($headerBuf, $optOff)
        if ($optMagic -ne 0x020B) {
            throw "[SFX PE Gate FAIL] Expected PE32+ (x64) optional header."
        }
        # Ensure Release SFX contains zero CodeView / RSDS PDB debug directory entries
        # (non-PDB entries like 'dllchar' for /CETCOMPAT are expected).
        if ($BuildConfig -eq "Release" -and ($headersText -match '(?m)\bcv\b.*RSDS' -or $headersText -match '\.pdb')) {
            throw "[SFX PE Gate FAIL] Release SFX contains unexpected CodeView/RSDS PDB debug entry."
        }

        $secOff = $optOff + $sizeOfOpt
        for ($i = 0; $i -lt $numSections; $i++) {
            $entry = $secOff + ($i * 40)
            $chars = [System.BitConverter]::ToUInt32($headerBuf, $entry + 36)
            $isExec = ($chars -band 0x20000000) -ne 0
            $isWrite = ($chars -band 0x80000000) -ne 0
            if ($isExec -and $isWrite) {
                throw "[SFX PE Gate FAIL] Section #$i is simultaneously writable and executable (RWX/WX)."
            }
        }
    } finally {
        $fs.Dispose()
    }

    # 5. FileVersionInfo contract matching UpdatePackageVerifier.cs.
    $vi = [System.Diagnostics.FileVersionInfo]::GetVersionInfo($ExePath)
    if ($vi.ProductName -ne "Sandvisor") {
        throw "[SFX PE Gate FAIL] ProductName expected 'Sandvisor', got '$($vi.ProductName)'."
    }
    if ($vi.OriginalFilename -ne "Sandvisor.Setup.dll") {
        throw "[SFX PE Gate FAIL] OriginalFilename expected 'Sandvisor.Setup.dll', got '$($vi.OriginalFilename)'."
    }
    if ($vi.InternalName -ne "Sandvisor.Setup.dll") {
        throw "[SFX PE Gate FAIL] InternalName expected 'Sandvisor.Setup.dll', got '$($vi.InternalName)'."
    }
    if ($vi.ProductVersion -ne $ExpectedProductVersion) {
        throw "[SFX PE Gate FAIL] ProductVersion expected '$ExpectedProductVersion', got '$($vi.ProductVersion)'."
    }
    if ($vi.FileVersion -ne $ExpectedFileVersion) {
        throw "[SFX PE Gate FAIL] FileVersion expected '$ExpectedFileVersion', got '$($vi.FileVersion)'."
    }

    Write-Host "    [PASS] Imports=($($importedDlls -join ', ')) | CFG+CET+EHCONT+DepLoad=0x800 | ProductVersion=$($vi.ProductVersion)" -ForegroundColor Green
}

$vsPath = Find-VisualStudioPath
$vcVars64 = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path -LiteralPath $vcVars64)) {
    throw "vcvars64.bat not found at '$vcVars64'."
}

$mpCount = [Math]::Max(2, [Math]::Min(8, [Environment]::ProcessorCount))
$cfgClFlags = if ($Configuration -eq "Release") { "/O2 /Gy /GL /DNDEBUG" } else { "/Od /Zi /FS /Fd`"$SfxObjDir\vc140.pdb`" /D_DEBUG" }
$cfgCrtFlags = if ($Configuration -eq "Release") { "/O2 /Gy /DNDEBUG" } else { "/Od /Zi /FS /Fd`"$SfxObjDir\vc140.pdb`" /D_DEBUG" }
$cfgLzmaFlags = if ($Configuration -eq "Release") { "/O2 /Gy /Gw /GL /DNDEBUG" } else { "/Od /Gy /Gw /Zi /FS /Fd`"$SfxObjDir\vc140.pdb`" /D_DEBUG" }
$cfgLinkFlags = if ($Configuration -eq "Release") { "/OPT:REF /OPT:ICF /LTCG /DEBUG:NONE" } else { "/OPT:REF /DEBUG:FULL" }
$toolOptFlags = if ($Configuration -eq "Release") { "/O2 /DNDEBUG" } else { "/Od /Zi /FS /Fd`"$ToolsObjDir\tools.pdb`" /D_DEBUG" }

$chkstkLib = Join-Path $SfxObjDir "chkstk_x64.lib"
$asmObj = Join-Path $SfxObjDir "sv_sfx_rt_x64.obj"
$crtObj = Join-Path $SfxObjDir "sv_sfx_crt.obj"
$coreObj = Join-Path $SfxObjDir "sv_sfx_core.obj"
$mainObj = Join-Path $SfxObjDir "sv_sfx_main.obj"
$lzmaDecObj = Join-Path $SfxObjDir "LzmaDec.obj"
$lzma2DecObj = Join-Path $SfxObjDir "Lzma2Dec.obj"
$packerExe = Join-Path $OutDir "sv_sfx_pack.exe"

# Step 1: Build SFX objects (zero-CRT) and host sv_sfx_pack.exe unless all required LinkInstaller objs already exist.
$sfxBaseObjs = @($chkstkLib, $asmObj, $crtObj, $coreObj, $mainObj, $lzmaDecObj, $lzma2DecObj)
$needBaseBuild = $Clean -or (-not $LinkInstaller) -or (@($sfxBaseObjs | Where-Object { -not (Test-Path -LiteralPath $_) }).Count -gt 0)

if ($needBaseBuild) {
    $lines = New-Object System.Collections.Generic.List[string]

    # 1a. Wrap chkstk.obj into static lib for zero-CRT SFX link.
    $lines.Add("lib.exe /NOLOGO /MACHINE:X64 /OUT:`"$chkstkLib`" `"%VCToolsInstallDir%lib\x64\chkstk.obj`"")
    $lines.Add("if errorlevel 1 exit /b 1")

    # 1b. Assemble MASM x64 /GS + CFG NOP stubs.
    $lines.Add("ml64.exe /nologo /c /guard:ehcont /Fo`"$asmObj`" `"$SrcDir\sv_sfx_rt_x64.asm`"")
    $lines.Add("if errorlevel 1 exit /b 1")

    # 1c. Compile unmodified LZMA2 decoder subset (zero-CRT, /W0, /GS, CFG, EHCONT).
    $lines.Add("cl.exe /nologo /c /std:c17 /TC /W0 /Oi /GS /guard:cf /guard:ehcont $cfgLzmaFlags /I`"$LzmaDir`" /Fo`"$SfxObjDir\\`" `"$LzmaDir\LzmaDec.c`" `"$LzmaDir\Lzma2Dec.c`"")
    $lines.Add("if errorlevel 1 exit /b 1")

    # 1d. Compile sv_sfx_crt.c WITHOUT /GL to prevent MSVC C2268 on memset/memcpy/__GSHandlerCheck under /LTCG.
    $lines.Add("cl.exe /nologo /c /std:c17 /TC /W4 /WX /Oi /GS /guard:cf /guard:ehcont /Zc:preprocessor /Zc:inline /utf-8 /DWIN32_LEAN_AND_MEAN /external:anglebrackets /external:W0 /analyze /analyze:external- /analyze:autolog- $cfgCrtFlags /I`"$IncDir`" /Fo`"$crtObj`" `"$SrcDir\sv_sfx_crt.c`"")
    $lines.Add("if errorlevel 1 exit /b 1")

    # 1e. Compile zero-CRT SFX core and production entry point with strict /W4 /WX /analyze.
    $lines.Add("cl.exe /nologo /c /MP$mpCount /std:c17 /TC /W4 /WX /Oi /GS /guard:cf /guard:ehcont /Zc:preprocessor /Zc:inline /utf-8 /DWIN32_LEAN_AND_MEAN /external:anglebrackets /external:W0 /analyze /analyze:external- /analyze:autolog- $cfgClFlags /I`"$IncDir`" /I`"$LzmaDir`" /Fo`"$SfxObjDir\\`" `"$SrcDir\sv_sfx_core.c`" `"$SrcDir\sv_sfx_main.c`"")
    $lines.Add("if errorlevel 1 exit /b 1")

    # 1f. Compile host build-time packer (sv_sfx_pack.exe) + LZMA2 encoder subset (never shipped).
    $encSources = @(
        "7zStream.c", "Alloc.c", "CpuArch.c", "LzFind.c", "LzFindMt.c", "LzFindOpt.c",
        "LzmaDec.c", "Lzma2Dec.c", "LzmaEnc.c", "Lzma2Enc.c", "MtCoder.c", "MtDec.c", "Threads.c"
    )
    $encSrcArgs = ($encSources | ForEach-Object { "`"$LzmaDir\$_`"" }) -join " "
    $encObjArgs = ($encSources | ForEach-Object { "`"$ToolsObjDir\$([System.IO.Path]::ChangeExtension($_, '.obj'))`"" }) -join " "

    $lines.Add("cl.exe /nologo /c /MP$mpCount /std:c17 /TC /W0 /GS /guard:cf /guard:ehcont $toolOptFlags /I`"$LzmaDir`" /Fo`"$ToolsObjDir\\`" $encSrcArgs")
    $lines.Add("if errorlevel 1 exit /b 1")

    $coreCrtObj = Join-Path $ToolsObjDir "sv_sfx_core.obj"
    $packObj = Join-Path $ToolsObjDir "sv_sfx_pack.obj"
    $lines.Add("cl.exe /nologo /c /MP$mpCount /std:c17 /TC /W4 /WX /GS /guard:cf /guard:ehcont /Zc:preprocessor /Zc:inline /utf-8 /DWIN32_LEAN_AND_MEAN /external:anglebrackets /external:W0 /analyze /analyze:external- /analyze:autolog- $toolOptFlags /I`"$IncDir`" /I`"$LzmaDir`" /Fo`"$ToolsObjDir\\`" `"$SrcDir\sv_sfx_core.c`" `"$SrcDir\sv_sfx_pack.c`"")
    $lines.Add("if errorlevel 1 exit /b 1")

    $lines.Add("link.exe /NOLOGO /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /GUARD:EHCONT /CETCOMPAT /INCREMENTAL:NO /OPT:REF /OPT:ICF /OUT:`"$packerExe`" `"$packObj`" `"$coreCrtObj`" $encObjArgs kernel32.lib advapi32.lib bcrypt.lib user32.lib")
    $lines.Add("if errorlevel 1 exit /b 1")

    Invoke-VsDevCmd -VcVarsBat $vcVars64 -WorkingDirectory $SfxObjDir -BatchBody ($lines -join "`r`n") -Label "sfx-base-$Configuration"
}

function Invoke-LinkSfxExecutable {
    param(
        [Parameter(Mandatory)][string]$EntryObjPath,
        [Parameter(Mandatory)][string]$ManifestPath,
        [Parameter(Mandatory)][string]$PayloadSvlz,
        [Parameter(Mandatory)][string]$ProductVer,
        [Parameter(Mandatory)][string]$FileVerDot,
        [Parameter(Mandatory)][string]$TargetExePath,
        [Parameter(Mandatory)][string]$StepLabel,
        [bool]$RunPeGate = $true
    )

    $cleanProdVer = Resolve-CleanProductVersion $ProductVer
    $rcPath = Join-Path $SfxObjDir ("$StepLabel.rc")
    $resPath = Join-Path $SfxObjDir ("$StepLabel.res")
    $importsOut = Join-Path $ObjRoot ("dumpbin_imports_$StepLabel.txt")
    $headersOut = Join-Path $ObjRoot ("dumpbin_headers_$StepLabel.txt")
    $loadcfgOut = Join-Path $ObjRoot ("dumpbin_loadconfig_$StepLabel.txt")

    $TargetExePath = [System.IO.Path]::GetFullPath($TargetExePath, (Get-Location).ProviderPath)
    $targetDir = Split-Path -Path $TargetExePath -Parent
    if (-not [string]::IsNullOrWhiteSpace($targetDir)) {
        New-Item -ItemType Directory -Force -Path $targetDir | Out-Null
    }

    Write-SfxResourceScript `
        -RcPath $rcPath `
        -ManifestPath $ManifestPath `
        -IconPath $SetupIconPath `
        -PayloadSvlz $PayloadSvlz `
        -ProductVersion $cleanProdVer `
        -FileVersionDot $FileVerDot

    $linkLines = New-Object System.Collections.Generic.List[string]
    $linkLines.Add("rc.exe /nologo /fo `"$resPath`" `"$rcPath`"")
    $linkLines.Add("if errorlevel 1 exit /b 1")
    $linkLines.Add("link.exe /NOLOGO /NODEFAULTLIB /ENTRY:SvSfxEntry /SUBSYSTEM:WINDOWS /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /GUARD:EHCONT /CETCOMPAT /DEPENDENTLOADFLAG:0x800 /INCREMENTAL:NO $cfgLinkFlags /OUT:`"$TargetExePath`" `"$asmObj`" `"$crtObj`" `"$coreObj`" `"$EntryObjPath`" `"$lzmaDecObj`" `"$lzma2DecObj`" `"$resPath`" `"$chkstkLib`" kernel32.lib advapi32.lib bcrypt.lib user32.lib")
    $linkLines.Add("if errorlevel 1 exit /b 1")

    if ($RunPeGate -and -not $SkipVerify) {
        $linkLines.Add("dumpbin /nologo /imports `"$TargetExePath`" > `"$importsOut`"")
        $linkLines.Add("if errorlevel 1 exit /b 1")
        $linkLines.Add("dumpbin /nologo /headers `"$TargetExePath`" > `"$headersOut`"")
        $linkLines.Add("if errorlevel 1 exit /b 1")
        $linkLines.Add("dumpbin /nologo /loadconfig `"$TargetExePath`" > `"$loadcfgOut`"")
        $linkLines.Add("if errorlevel 1 exit /b 1")
    }

    Invoke-VsDevCmd -VcVarsBat $vcVars64 -WorkingDirectory $SfxObjDir -BatchBody ($linkLines -join "`r`n") -Label "sfx-link-$StepLabel"

    if ($RunPeGate -and -not $SkipVerify) {
        Verify-SfxExecutablePe `
            -ExePath $TargetExePath `
            -ImportsOut $importsOut `
            -HeadersOut $headersOut `
            -LoadCfgOut $loadcfgOut `
            -ExpectedProductVersion $cleanProdVer `
            -ExpectedFileVersion $FileVerDot `
            -BuildConfig $Configuration
    }
}

# Step 2: Optional -LinkInstaller mode (called by scripts/Build-Installer.ps1).
if ($LinkInstaller) {
    $prodManifest = Join-Path $ManifestDir "sfx.manifest"
    Invoke-LinkSfxExecutable `
        -EntryObjPath $mainObj `
        -ManifestPath $prodManifest `
        -PayloadSvlz (Resolve-Path -LiteralPath $PayloadSvlzPath).Path `
        -ProductVer $Version `
        -FileVerDot $NumericVersion `
        -TargetExePath $OutputPath `
        -StepLabel "installer" `
        -RunPeGate $true
}

# Step 3: Optional -BuildTests mode (builds sv_sfx_child_probe, sv_sfx_test_exec, sv_sfx_smoke, sv_sfx_tests).
if ($BuildTests) {
    $probeExe = Join-Path $OutDir "sv_sfx_child_probe.exe"
    $testsExe = Join-Path $OutDir "sv_sfx_tests.exe"
    $testMainObj = Join-Path $SfxObjDir "sv_sfx_test_main.obj"
    $coreCrtObj = Join-Path $ToolsObjDir "sv_sfx_core.obj"
    $lzmaDecCrtObj = Join-Path $ToolsObjDir "LzmaDec.obj"
    $lzma2DecCrtObj = Join-Path $ToolsObjDir "Lzma2Dec.obj"

    $tLines = New-Object System.Collections.Generic.List[string]
    # Test-only zero-CRT asInvoker entry point
    $tLines.Add("cl.exe /nologo /c /std:c17 /TC /W4 /WX /Oi /GS /guard:cf /guard:ehcont /Zc:preprocessor /Zc:inline /utf-8 /DWIN32_LEAN_AND_MEAN /external:anglebrackets /external:W0 /analyze /analyze:external- /analyze:autolog- $cfgClFlags /I`"$IncDir`" /Fo`"$testMainObj`" `"$TestsDir\sv_sfx_test_main.c`"")
    $tLines.Add("if errorlevel 1 exit /b 1")

    # Child probe and native test runner (CRT-linked)
    $tLines.Add("cl.exe /nologo /c /MP$mpCount /std:c17 /TC /W4 /WX /GS /guard:cf /guard:ehcont /utf-8 /DWIN32_LEAN_AND_MEAN /external:anglebrackets /external:W0 $toolOptFlags /I`"$IncDir`" /Fo`"$ToolsObjDir\\`" `"$TestsDir\sv_sfx_child_probe.c`" `"$TestsDir\sv_sfx_tests.c`"")
    $tLines.Add("if errorlevel 1 exit /b 1")

    $tLines.Add("link.exe /NOLOGO /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /GUARD:EHCONT /CETCOMPAT /INCREMENTAL:NO /OUT:`"$probeExe`" `"$ToolsObjDir\sv_sfx_child_probe.obj`" kernel32.lib")
    $tLines.Add("if errorlevel 1 exit /b 1")

    $tLines.Add("link.exe /NOLOGO /DYNAMICBASE /HIGHENTROPYVA /NXCOMPAT /GUARD:CF /GUARD:EHCONT /CETCOMPAT /INCREMENTAL:NO /OUT:`"$testsExe`" `"$ToolsObjDir\sv_sfx_tests.obj`" `"$coreCrtObj`" `"$lzmaDecCrtObj`" `"$lzma2DecCrtObj`" kernel32.lib advapi32.lib bcrypt.lib user32.lib")
    $tLines.Add("if errorlevel 1 exit /b 1")

    Invoke-VsDevCmd -VcVarsBat $vcVars64 -WorkingDirectory $ToolsObjDir -BatchBody ($tLines -join "`r`n") -Label "sfx-tests-$Configuration"

    # Pack synthetic test payload wrapping sv_sfx_child_probe.exe -> Sandvisor-Setup.exe + nested\hello.txt.
    $testPayloadDir = Join-Path $ObjRoot "test-payload"
    if (Test-Path -LiteralPath $testPayloadDir) {
        Remove-Item -LiteralPath $testPayloadDir -Recurse -Force
    }
    $nestedDir = Join-Path $testPayloadDir "nested"
    New-Item -ItemType Directory -Force -Path $nestedDir | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $nestedDir "hello.txt"), "sandvisor-sfx-test-sibling", [System.Text.UTF8Encoding]::new($false))

    $testSvlz = Join-Path $ObjRoot "test_payload.svlz"
    & $packerExe --payload-dir $testPayloadDir --setup-exe $probeExe --output $testSvlz --dict-mb 1
    if ($LASTEXITCODE -ne 0) {
        throw "sv_sfx_pack.exe failed while packing test payload (exit code $LASTEXITCODE)."
    }

    # 1. Test-only asInvoker SFX executable for live non-elevated & elevated process execution tests.
    $testExecExe = Join-Path $OutDir "sv_sfx_test_exec.exe"
    $asInvokerManifest = Join-Path $ManifestDir "sfx_test_asinvoker.manifest"
    Invoke-LinkSfxExecutable `
        -EntryObjPath $testMainObj `
        -ManifestPath $asInvokerManifest `
        -PayloadSvlz $testSvlz `
        -ProductVer "1.9.0-rc.1" `
        -FileVerDot "1.9.0.0" `
        -TargetExePath $testExecExe `
        -StepLabel "test-exec" `
        -RunPeGate $true

    # 2. Production-manifest (requireAdministrator) smoke SFX executable for dumpbin PE gate and
    #    managed UpdatePackageVerifier PE identity integration tests.
    $smokeExe = Join-Path $OutDir "sv_sfx_smoke.exe"
    $prodManifest = Join-Path $ManifestDir "sfx.manifest"
    Invoke-LinkSfxExecutable `
        -EntryObjPath $mainObj `
        -ManifestPath $prodManifest `
        -PayloadSvlz $testSvlz `
        -ProductVer "1.9.0-rc.1" `
        -FileVerDot "1.9.0.0" `
        -TargetExePath $smokeExe `
        -StepLabel "smoke" `
        -RunPeGate $true
}

Write-Host "`nAll Sandvisor.Sfx artifacts built cleanly in: $OutDir" -ForegroundColor Green
