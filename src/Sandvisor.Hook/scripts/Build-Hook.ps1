[CmdletBinding()]
param(
    [ValidateSet("Release", "Debug")]
    [string]$Configuration = "Release",

    [switch]$BuildTests,

    [switch]$Clean,

    [switch]$SkipVerify
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$HookRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SrcDir = Join-Path $HookRoot "src"
$IncDir = Join-Path $HookRoot "include"
$ZydisDir = Join-Path $HookRoot "third_party\zydis"
$TestsDir = Join-Path $HookRoot "tests"
$OutDir = Join-Path $HookRoot "out\$Configuration"
$ObjRoot = Join-Path $HookRoot "out\obj\$Configuration"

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

function Invoke-VsDevCmd {
    param(
        [string]$VcVarsBat,
        [string]$BatchBody,
        [string]$Label
    )

    $tempCmd = Join-Path $ObjRoot ("build_" + $Label + ".cmd")
    $content = "@echo off`r`n" +
        "call `"$VcVarsBat`" >nul`r`n" +
        "if errorlevel 1 exit /b 1`r`n" +
        $BatchBody + "`r`n"
    [System.IO.File]::WriteAllText($tempCmd, $content, [System.Text.Encoding]::ASCII)

    Write-Host "==> [$Label] Running MSVC build..." -ForegroundColor Cyan
    & cmd.exe /c "`"$tempCmd`""
    if ($LASTEXITCODE -ne 0) {
        throw "Build step '$Label' failed with exit code $LASTEXITCODE."
    }
}

function Verify-HookDllPe {
    param(
        [string]$VcVarsBat,
        [string]$DllPath,
        [ValidateSet("x64", "x86")]
        [string]$Arch,
        [ValidateSet("Release", "Debug")]
        [string]$BuildConfig
    )

    Write-Host "==> [PE Gate $Arch] Verifying $DllPath ..." -ForegroundColor Cyan
    $tempCmd = Join-Path $ObjRoot ("verify_" + $Arch + ".cmd")
    $importsOut = Join-Path $ObjRoot ("dumpbin_imports_" + $Arch + ".txt")
    $headersOut = Join-Path $ObjRoot ("dumpbin_headers_" + $Arch + ".txt")
    $loadcfgOut = Join-Path $ObjRoot ("dumpbin_loadconfig_" + $Arch + ".txt")

    $cmdBody = @"
@echo off
call "$VcVarsBat" >nul
if errorlevel 1 exit /b 1
dumpbin /nologo /imports "$DllPath" > "$importsOut"
if errorlevel 1 exit /b 1
dumpbin /nologo /headers "$DllPath" > "$headersOut"
if errorlevel 1 exit /b 1
dumpbin /nologo /loadconfig "$DllPath" > "$loadcfgOut"
if errorlevel 1 exit /b 1
"@
    [System.IO.File]::WriteAllText($tempCmd, $cmdBody, [System.Text.Encoding]::ASCII)
    & cmd.exe /c "`"$tempCmd`""
    if ($LASTEXITCODE -ne 0) {
        throw "dumpbin failed for $DllPath"
    }

    $importsText = Get-Content -Raw $importsOut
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
        if ($loadcfgText -notmatch 'EH Continuation table present' -or
            $loadcfgText -notmatch 'Guard EH Continuation Table') {
            throw "[$Arch PE Gate FAIL] Missing x64 Guard EH Continuation table in load config."
        }
    } else {
        if ($loadcfgText -notmatch 'Safe Exception Handler Table') {
            throw "[$Arch PE Gate FAIL] Missing x86 Safe Exception Handler Table in load config."
        }
    }

    # 4. In Release builds, verify zero RSDS / .pdb / Sandvisor PDB strings in PE headers.
    if ($BuildConfig -eq "Release") {
        $headersWithoutBanner = ($headersText -replace '(?m)^Dump of file .*$', '')
        if ($headersWithoutBanner -match '\bRSDS\b' -or
            $headersWithoutBanner -match '(?i)\.pdb\b' -or
            $headersWithoutBanner -match '(?i)Sandvisor') {
            throw "[$Arch PE Gate FAIL] Release DLL headers still contain RSDS or Sandvisor PDB debug strings."
        }
    }

    $sizeBytes = (Get-Item $DllPath).Length
    Write-Host ("    PASS [$Arch]: size={0:N0} bytes, imports=[{1}], headers/loadconfig verified." -f $sizeBytes, ($importedDlls -join ", ")) -ForegroundColor Green
}

$vsPath = Find-VisualStudioPath
$vcVars64 = Join-Path $vsPath "VC\Auxiliary\Build\vcvars64.bat"
$vcVars32 = Join-Path $vsPath "VC\Auxiliary\Build\vcvars32.bat"

$ownSources = @(
    "sv_crt_runtime.c",
    "sv_seh.c",
    "sv_reentrancy.c",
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
    "sv_main.c"
)

foreach ($arch in @("x64", "x86")) {
    $vcVars = if ($arch -eq "x64") { $vcVars64 } else { $vcVars32 }
    $archObjDir = Join-Path $ObjRoot $arch
    New-Item -ItemType Directory -Force -Path $archObjDir | Out-Null

    $dllOut = Join-Path $OutDir "Sandvisor.Hook.$arch.dll"
    $pdbOut = Join-Path $OutDir "Sandvisor.Hook.$arch.pdb"
    $defFile = Join-Path $SrcDir "ntdll_rt_$arch.def"
    $rtLib = Join-Path $archObjDir "ntdll_rt_$arch.lib"
    $asmFile = Join-Path $SrcDir "sv_rt_$arch.asm"
    $asmObj = Join-Path $archObjDir "sv_rt_$arch.obj"
    $zydisObj = Join-Path $archObjDir "Zydis.obj"

    $cfgClFlags = if ($Configuration -eq "Release") { "/O2 /Gy /GL /DNDEBUG" } else { "/Od /Zi /D_DEBUG" }
    $cfgZydisFlags = if ($Configuration -eq "Release") { "/O2 /Gy /Gw /GL /DNDEBUG" } else { "/Od /Gy /Gw /Zi /D_DEBUG" }
    $cfgLinkFlags = if ($Configuration -eq "Release") { "/OPT:REF /OPT:ICF /LTCG" } else { "/OPT:REF" }

    $ehContCl = if ($arch -eq "x64") { "/guard:ehcont" } else { "" }
    $archLinkFlags = if ($arch -eq "x64") {
        "/HIGHENTROPYVA /GUARD:EHCONT /EXPORT:SvHookInit"
    } else {
        "/SAFESEH /EXPORT:SvHookInit=_SvHookInit@4"
    }
    $libMachine = if ($arch -eq "x64") { "X64" } else { "X86" }
    $asmCmd = if ($arch -eq "x64") {
        "ml64.exe /nologo /c /Fo`"$asmObj`" `"$asmFile`""
    } else {
        "ml.exe /nologo /c /safeseh /Fo`"$asmObj`" `"$asmFile`""
    }

    $lines = New-Object System.Collections.Generic.List[string]
    # 1. Generate minimal ntdll runtime import lib (__C_specific_handler / _except_handler4_common).
    $lines.Add("lib.exe /NOLOGO /MACHINE:$libMachine /DEF:`"$defFile`" /OUT:`"$rtLib`"")
    $lines.Add("if errorlevel 1 exit /b 1")

    # 2. Assemble MASM runtime stub.
    $lines.Add($asmCmd)
    $lines.Add("if errorlevel 1 exit /b 1")

    # 3. Compile unmodified amalgamated Zydis.c separately (NO ZYDIS_DISABLE_* macros; /OPT:REF dead-strips unused tables).
    $zydisSrc = Join-Path $ZydisDir "Zydis.c"
    $zydisHdr = Join-Path $ZydisDir "Zydis.h"
    $needZydis = $Clean -or (-not (Test-Path $zydisObj)) -or
        ((Get-Item $zydisObj).LastWriteTimeUtc -lt (Get-Item $zydisSrc).LastWriteTimeUtc) -or
        ((Get-Item $zydisObj).LastWriteTimeUtc -lt (Get-Item $zydisHdr).LastWriteTimeUtc)
    if ($needZydis) {
        $lines.Add("cl.exe /nologo /c /std:c17 /TC /W0 /Oi /GS /guard:cf $ehContCl $cfgZydisFlags /DZYAN_NO_LIBC /DZYCORE_STATIC_BUILD /DZYDIS_STATIC_BUILD /I`"$ZydisDir`" /Fo`"$zydisObj`" `"$zydisSrc`"")
        $lines.Add("if errorlevel 1 exit /b 1")
    }

    # 4. Compile all Sandvisor.Hook C17 sources with full strict /W4 /WX /analyze flags.
    $objList = New-Object System.Collections.Generic.List[string]
    $objList.Add("`"$asmObj`"")
    $objList.Add("`"$zydisObj`"")

    foreach ($src in $ownSources) {
        $srcPath = Join-Path $SrcDir $src
        $objPath = Join-Path $archObjDir ([System.IO.Path]::ChangeExtension($src, ".obj"))
        $objList.Add("`"$objPath`"")
        # MSVC C2268: compiler-predefined helpers (__GSHandlerCheck, memset, memcpy, _except_handler4)
        # must be compiled without /GL when linking with /LTCG.
        $tuCfgFlags = if ($src -eq "sv_crt_runtime.c" -and $Configuration -eq "Release") {
            "/O2 /Gy /DNDEBUG"
        } else {
            $cfgClFlags
        }
        $lines.Add("cl.exe /nologo /c /std:c17 /TC /W4 /WX /Oi /GS /guard:cf $ehContCl /Zc:preprocessor /Zc:inline /utf-8 /DWIN32_LEAN_AND_MEAN /DZYAN_NO_LIBC /DZYCORE_STATIC_BUILD /DZYDIS_STATIC_BUILD /external:anglebrackets /external:W0 /analyze /analyze:external- $tuCfgFlags /I`"$IncDir`" /I`"$SrcDir`" /Fo`"$objPath`" `"$srcPath`"")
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
    $lines.Add("link.exe /NOLOGO /DLL /NODEFAULTLIB /ENTRY:SvDllEntry /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO $debugLinkFlags $archLinkFlags $cfgLinkFlags /OUT:`"$dllOut`" $joinedObjs `"%VCToolsInstallDir%lib\$arch\chkstk.obj`" ntdll.lib `"$rtLib`"")
    $lines.Add("if errorlevel 1 exit /b 1")

    # 6. Optional native verification targets (x64 & x86), mock OpenSSL/NSS DLLs, and injector (x64).
    if ($BuildTests) {
        $targetExe = Join-Path $OutDir "sv_poc_target_$arch.exe"
        $targetObj = Join-Path $archObjDir "sv_poc_target.obj"
        $opensslDll = Join-Path $OutDir "sv_test_openssl_$arch.dll"
        $opensslObj = Join-Path $archObjDir "sv_test_openssl.obj"
        $nssDll = Join-Path $OutDir "sv_test_nss_$arch.dll"
        $nssObj = Join-Path $archObjDir "sv_test_nss.obj"
        $testOpt = if ($Configuration -eq "Release") { "/O2 /DNDEBUG" } else { "/Od /Zi /D_DEBUG" }
        $testArchLink = if ($arch -eq "x64") { "/HIGHENTROPYVA /GUARD:EHCONT" } else { "/SAFESEH" }

        $lines.Add("cl.exe /nologo /c /std:c17 /TC /W4 /WX /GS /guard:cf $ehContCl /utf-8 /DWIN32_LEAN_AND_MEAN $testOpt /Fo`"$opensslObj`" `"$TestsDir\sv_test_openssl.c`"")
        $lines.Add("if errorlevel 1 exit /b 1")
        $lines.Add("link.exe /NOLOGO /DLL /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO /DEBUG:FULL $testArchLink /OUT:`"$opensslDll`" `"$opensslObj`" kernel32.lib")
        $lines.Add("if errorlevel 1 exit /b 1")

        $lines.Add("cl.exe /nologo /c /std:c17 /TC /W4 /WX /GS /guard:cf $ehContCl /utf-8 /DWIN32_LEAN_AND_MEAN $testOpt /Fo`"$nssObj`" `"$TestsDir\sv_test_nss.c`"")
        $lines.Add("if errorlevel 1 exit /b 1")
        $lines.Add("link.exe /NOLOGO /DLL /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO /DEBUG:FULL $testArchLink /OUT:`"$nssDll`" `"$nssObj`" kernel32.lib")
        $lines.Add("if errorlevel 1 exit /b 1")

        $lines.Add("cl.exe /nologo /c /std:c17 /TC /W4 /WX /GS /guard:cf $ehContCl /utf-8 /DWIN32_LEAN_AND_MEAN $testOpt /Fo`"$targetObj`" `"$TestsDir\sv_poc_target.c`"")
        $lines.Add("if errorlevel 1 exit /b 1")
        $lines.Add("link.exe /NOLOGO /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /INCREMENTAL:NO /DEBUG:FULL $testArchLink /OUT:`"$targetExe`" `"$targetObj`" kernel32.lib user32.lib advapi32.lib")
        $lines.Add("if errorlevel 1 exit /b 1")

        if ($arch -eq "x64") {
            $injExe = Join-Path $OutDir "sv_poc_injector.exe"
            $injObj = Join-Path $archObjDir "sv_poc_injector.obj"
            $lines.Add("cl.exe /nologo /c /std:c17 /TC /W4 /WX /GS /guard:cf /guard:ehcont /utf-8 /DWIN32_LEAN_AND_MEAN $testOpt /I`"$IncDir`" /Fo`"$injObj`" `"$TestsDir\sv_poc_injector.c`"")
            $lines.Add("if errorlevel 1 exit /b 1")
            $lines.Add("link.exe /NOLOGO /DYNAMICBASE /NXCOMPAT /GUARD:CF /CETCOMPAT /HIGHENTROPYVA /GUARD:EHCONT /INCREMENTAL:NO /DEBUG:FULL /OUT:`"$injExe`" `"$injObj`" kernel32.lib psapi.lib ntdll.lib mincore.lib")
            $lines.Add("if errorlevel 1 exit /b 1")
        }
    }

    Invoke-VsDevCmd -VcVarsBat $vcVars -BatchBody ($lines -join "`r`n") -Label "hook-$arch-$Configuration"

    if (-not $SkipVerify) {
        Verify-HookDllPe -VcVarsBat $vcVars -DllPath $dllOut -Arch $arch -BuildConfig $Configuration
    }
}

Write-Host "`nAll Sandvisor.Hook artifacts built and verified in: $OutDir" -ForegroundColor Green
