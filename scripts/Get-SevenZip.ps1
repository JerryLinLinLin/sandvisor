#Requires -Version 5.1
<#
.SYNOPSIS
    Downloads the official 7-Zip release and puts the verified 7z.dll into artifacts\vendor-cache.
.DESCRIPTION
    Sandvisor.Service uses 7z.dll to write password-protected artifact archives. Local builds, CI and
    Build-Installer.ps1 all get the file from this script. Nothing is installed on the machine.
    7z.dll ships only inside the 7-Zip installer, which the standalone 7zr.exe can unpack.
#>
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$releaseUrl = 'https://github.com/ip7z/7zip/releases/download/26.07'
$librarySha256 = 'aa5c209fe2eb088dc13532fa81b0c8e5d3837343a67688c9e5ff00b640e130d2'
$downloads = [ordered]@{
    '7zr.exe'        = '62eaefc9b69b9e9946438f552ba465521988c10611ed5e703e6bbb15747f2beb'
    '7z2607-x64.exe' = '8e060d5a418d7f546bfe731676c8eccf7955f529f17b15a33bf4059200c37e49'
}

$repoRoot = Split-Path -Path $PSScriptRoot -Parent
$cacheDir = Join-Path -Path $repoRoot -ChildPath 'artifacts\vendor-cache'
$libraryPath = Join-Path -Path $cacheDir -ChildPath '7z.dll'

function Test-Sha256([string]$Path, [string]$Expected) {
    return (Test-Path -LiteralPath $Path -PathType Leaf) -and
        ((Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash -eq $Expected)
}

if (Test-Sha256 -Path $libraryPath -Expected $librarySha256) {
    Write-Host "7z.dll is up to date: $libraryPath"
    return
}

New-Item -ItemType Directory -Path $cacheDir -Force | Out-Null
$workDir = Join-Path -Path $cacheDir -ChildPath ("7zip-" + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $workDir | Out-Null
$ProgressPreference = 'SilentlyContinue'

try {
    foreach ($fileName in $downloads.Keys) {
        $url = "$releaseUrl/$fileName"
        $filePath = Join-Path -Path $workDir -ChildPath $fileName
        for ($attempt = 1; ; $attempt++) {
            try {
                Write-Host "Downloading $url (attempt $attempt/3)..."
                Invoke-WebRequest -Uri $url -OutFile $filePath -UseBasicParsing
                break
            }
            catch {
                if ($attempt -ge 3) {
                    throw
                }
                Start-Sleep -Seconds (2 * $attempt)
            }
        }

        if (-not (Test-Sha256 -Path $filePath -Expected $downloads[$fileName])) {
            throw "SHA-256 verification failed for '$url'."
        }
    }

    & (Join-Path -Path $workDir -ChildPath '7zr.exe') e (Join-Path -Path $workDir -ChildPath '7z2607-x64.exe') "-o$workDir" '7z.dll' -y | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "7zr.exe could not unpack 7z.dll (exit code $LASTEXITCODE)."
    }

    $unpackedPath = Join-Path -Path $workDir -ChildPath '7z.dll'
    if (-not (Test-Sha256 -Path $unpackedPath -Expected $librarySha256)) {
        throw 'SHA-256 verification failed for the unpacked 7z.dll.'
    }

    Move-Item -LiteralPath $unpackedPath -Destination $libraryPath -Force
    Write-Host "7z.dll is ready: $libraryPath"
}
finally {
    Remove-Item -LiteralPath $workDir -Recurse -Force
}
