<#
.SYNOPSIS
    Builds, signs, registers, or unregisters the Sandvisor Windows 11 modern context menu sparse MSIX package.

.DESCRIPTION
    Manages the Sandvisor.ShellExt sparse MSIX identity package that registers the Native AOT
    IExplorerCommand COM server (CLSID 53414E44-5348-454C-4C00-000000000001) in Windows 11 File Explorer.

.EXAMPLE
    .\Register-SandvisorShellExt.ps1 -BuildMsix
    Packs and signs Sandvisor.ShellExt.msix using a local self-signed dev certificate (CN=Sandvisor Dev).

.EXAMPLE
    .\Register-SandvisorShellExt.ps1 -Register -BinDir ".\artifacts\installer-work\payload"
    Builds, signs, and registers the sparse package with ExternalLocation isolated to "<BinDir>\ShellExt".

.EXAMPLE
    .\Register-SandvisorShellExt.ps1 -Unregister
    Removes the registered Sandvisor.ShellExt sparse package for the current user.
#>
[CmdletBinding(DefaultParameterSetName = 'Register')]
param(
    [Parameter(ParameterSetName = 'Register', Mandatory = $true)]
    [switch]$Register,

    [Parameter(ParameterSetName = 'Unregister', Mandatory = $true)]
    [switch]$Unregister,

    [Parameter(ParameterSetName = 'BuildMsix', Mandatory = $true)]
    [switch]$BuildMsix,

    [Parameter(ParameterSetName = 'Register')]
    [string]$BinDir,

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'BuildMsix')]
    [string]$OutputMsixPath = (Join-Path -Path $PSScriptRoot -ChildPath 'Sandvisor.ShellExt.msix'),

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'BuildMsix')]
    [string]$CertPath,

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'BuildMsix')]
    [SecureString]$CertPassword,

    [Parameter(ParameterSetName = 'Register')]
    [Parameter(ParameterSetName = 'Unregister')]
    [switch]$RestartExplorer
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$PackageName = 'Sandvisor.ShellExt'
$PublisherSubject = 'CN=Sandvisor Dev'
$ManifestPath = Join-Path -Path $PSScriptRoot -ChildPath 'AppxManifest.xml'

function Find-WindowsSdkTool {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ToolName
    )

    $fromPath = Get-Command -Name $ToolName -ErrorAction SilentlyContinue
    if ($null -ne $fromPath) {
        return $fromPath.Source
    }

    $sdkBinRoots = @(
        (Join-Path -Path ${env:ProgramFiles(x86)} -ChildPath 'Windows Kits\10\bin'),
        (Join-Path -Path $env:ProgramFiles -ChildPath 'Windows Kits\10\bin')
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_) }

    $archOrder = @('x64', 'arm64', 'x86')
    foreach ($root in $sdkBinRoots) {
        $versionDirs = Get-ChildItem -LiteralPath $root -Directory |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Sort-Object -Property { [version]$_.Name } -Descending

        foreach ($versionDir in $versionDirs) {
            foreach ($arch in $archOrder) {
                $candidate = Join-Path -Path $versionDir.FullName -ChildPath (Join-Path -Path $arch -ChildPath $ToolName)
                if (Test-Path -LiteralPath $candidate) {
                    return $candidate
                }
            }
        }
    }

    throw "Unable to locate Windows SDK tool '$ToolName'. Install the Windows 10/11 SDK or add it to PATH."
}

function Get-OrCreateDevCertificate {
    $codeSigningOid = '1.3.6.1.5.5.7.3.3'
    $now = Get-Date

    $existing = Get-ChildItem -Path 'Cert:\CurrentUser\My' |
        Where-Object {
            $_.Subject -eq $PublisherSubject -and
            $_.HasPrivateKey -and
            $_.NotAfter -gt $now.AddDays(1) -and
            ($_.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq $codeSigningOid })
        } |
        Sort-Object -Property NotAfter -Descending |
        Select-Object -First 1

    if ($null -ne $existing) {
        Write-Host "Using existing local dev certificate: $($existing.Thumbprint) ($PublisherSubject)"
        $cert = $existing
    }
    else {
        Write-Host "Creating self-signed dev code-signing certificate for $PublisherSubject..."
        $cert = New-SelfSignedCertificate `
            -Type Custom `
            -Subject $PublisherSubject `
            -FriendlyName 'Sandvisor Dev Code Signing' `
            -KeyUsage DigitalSignature `
            -CertStoreLocation 'Cert:\CurrentUser\My' `
            -TextExtension @("2.5.29.37={text}$codeSigningOid", '2.5.29.19={text}') `
            -KeyExportPolicy Exportable `
            -NotAfter $now.AddYears(5)
        Write-Host "Created certificate: $($cert.Thumbprint)"
    }

    $trusted = Get-ChildItem -Path 'Cert:\CurrentUser\TrustedPeople' -ErrorAction SilentlyContinue |
        Where-Object { $_.Thumbprint -eq $cert.Thumbprint }

    if ($null -eq $trusted) {
        $tempCerPath = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath "sandvisor-dev-$($cert.Thumbprint).cer"
        try {
            Export-Certificate -Cert $cert -FilePath $tempCerPath -Force | Out-Null
            Import-Certificate -FilePath $tempCerPath -CertStoreLocation 'Cert:\CurrentUser\TrustedPeople' | Out-Null
            Write-Host "Imported public certificate into Cert:\CurrentUser\TrustedPeople."
        }
        finally {
            if (Test-Path -LiteralPath $tempCerPath) {
                Remove-Item -LiteralPath $tempCerPath -Force
            }
        }
    }

    return $cert
}

function Invoke-BuildAndSignMsix {
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetMsixPath,

        [string]$PfxPath,

        [SecureString]$PfxPassword
    )

    if (-not (Test-Path -LiteralPath $ManifestPath)) {
        throw "AppxManifest.xml not found at '$ManifestPath'."
    }

    $makeAppx = Find-WindowsSdkTool -ToolName 'makeappx.exe'
    $signTool = Find-WindowsSdkTool -ToolName 'signtool.exe'

    $fullOutputPath = [System.IO.Path]::GetFullPath($TargetMsixPath)
    $outputDir = [System.IO.Path]::GetDirectoryName($fullOutputPath)
    if ($outputDir -and -not (Test-Path -LiteralPath $outputDir)) {
        New-Item -ItemType Directory -Path $outputDir -Force | Out-Null
    }

    $stagingDir = Join-Path -Path ([System.IO.Path]::GetTempPath()) -ChildPath ("sandvisor-msix-" + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $stagingDir -Force | Out-Null

    $assetsSourceDir = Join-Path -Path $PSScriptRoot -ChildPath 'Assets'
    foreach ($assetName in @('StoreLogo.png', 'Square150x150Logo.png', 'Square44x44Logo.png')) {
        $assetPath = Join-Path -Path $assetsSourceDir -ChildPath $assetName
        if (-not (Test-Path -LiteralPath $assetPath -PathType Leaf)) {
            throw "Required sparse MSIX visual asset not found at '$assetPath'."
        }
    }

    $resolvedPfx = $null
    $devCert = $null
    $resolvedPublisher = $PublisherSubject

    if (-not [string]::IsNullOrWhiteSpace($PfxPath)) {
        $resolvedPfx = (Resolve-Path -LiteralPath $PfxPath).Path
        $pfxCerts = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        try {
            $keyFlags = [System.Security.Cryptography.X509Certificates.X509KeyStorageFlags]::DefaultKeySet
            if ($null -ne $PfxPassword) {
                $bstr = [IntPtr]::Zero
                try {
                    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword)
                    $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
                    $pfxCerts.Import($resolvedPfx, $plainPassword, $keyFlags)
                }
                finally {
                    if ($bstr -ne [IntPtr]::Zero) {
                        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                    }
                }
            }
            else {
                $pfxCerts.Import($resolvedPfx, [string]$null, $keyFlags)
            }

            $signerCert = $pfxCerts |
                Where-Object { $_.HasPrivateKey } |
                Select-Object -First 1
            if ($null -eq $signerCert -and $pfxCerts.Count -gt 0) {
                $signerCert = $pfxCerts[0]
            }

            if ($null -eq $signerCert -or [string]::IsNullOrWhiteSpace($signerCert.Subject)) {
                throw "Unable to read signer certificate Subject from PFX '$resolvedPfx'."
            }

            $resolvedPublisher = $signerCert.Subject
        }
        finally {
            foreach ($importedCert in $pfxCerts) {
                $importedCert.Dispose()
            }
        }
    }
    else {
        $devCert = Get-OrCreateDevCertificate
        $resolvedPublisher = $PublisherSubject
    }

    try {
        $stagedManifestPath = Join-Path -Path $stagingDir -ChildPath 'AppxManifest.xml'
        [xml]$manifestXml = Get-Content -LiteralPath $ManifestPath -Raw -Encoding UTF8
        $manifestXml.Package.Identity.SetAttribute('Publisher', $resolvedPublisher)

        $xmlSettings = New-Object System.Xml.XmlWriterSettings
        $xmlSettings.Encoding = New-Object System.Text.UTF8Encoding($false)
        $xmlSettings.Indent = $true
        $xmlWriter = [System.Xml.XmlWriter]::Create($stagedManifestPath, $xmlSettings)
        try {
            $manifestXml.Save($xmlWriter)
        }
        finally {
            $xmlWriter.Dispose()
        }

        $stagedAssetsDir = Join-Path -Path $stagingDir -ChildPath 'Assets'
        New-Item -ItemType Directory -Path $stagedAssetsDir -Force | Out-Null
        Copy-Item -Path (Join-Path -Path $assetsSourceDir -ChildPath '*.png') -Destination $stagedAssetsDir -Force

        # Sparse identity packages declare uap10:AllowExternalContent=true and isolate
        # Sandvisor.ShellExt.dll inside a dedicated ShellExt\ ExternalLocation subfolder so
        # Sandvisor.App.exe in the parent install directory never inherits sparse package identity.
        Write-Host "Packing sparse MSIX (Publisher=$resolvedPublisher) with makeappx.exe -> $fullOutputPath"
        & $makeAppx pack /o /nv /d $stagingDir /p $fullOutputPath
        if ($LASTEXITCODE -ne 0) {
            throw "makeappx.exe failed with exit code $LASTEXITCODE."
        }
    }
    finally {
        if (Test-Path -LiteralPath $stagingDir) {
            Remove-Item -LiteralPath $stagingDir -Recurse -Force
        }
    }

    if (-not [string]::IsNullOrWhiteSpace($resolvedPfx)) {
        $signArgs = @('sign', '/fd', 'SHA256', '/f', $resolvedPfx)
        $bstr = [IntPtr]::Zero

        try {
            if ($null -ne $PfxPassword) {
                $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($PfxPassword)
                $plainPassword = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
                $signArgs += @('/p', $plainPassword)
            }

            $signArgs += $fullOutputPath
            Write-Host "Signing MSIX with PFX certificate '$resolvedPfx'..."
            & $signTool @signArgs
            if ($LASTEXITCODE -ne 0) {
                throw "signtool.exe failed with exit code $LASTEXITCODE."
            }
        }
        finally {
            if ($bstr -ne [IntPtr]::Zero) {
                [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
            }
        }
    }
    else {
        Write-Host "Signing MSIX with local dev certificate $($devCert.Thumbprint)..."
        & $signTool sign /fd SHA256 /sha1 $devCert.Thumbprint $fullOutputPath
        if ($LASTEXITCODE -ne 0) {
            throw "signtool.exe failed with exit code $LASTEXITCODE."
        }
    }

    return $fullOutputPath
}

function Invoke-UnregisterPackage {
    $packages = @(Get-AppxPackage -Name $PackageName -ErrorAction SilentlyContinue)
    if ($packages.Count -eq 0) {
        Write-Host "Package '$PackageName' is not currently registered."
        return
    }

    foreach ($pkg in $packages) {
        Write-Host "Removing registered package: $($pkg.PackageFullName)"
        Remove-AppxPackage -Package $pkg.PackageFullName
    }
}

function Resolve-ExternalShellExtDir {
    param(
        [string]$RequestedBinDir
    )

    if (-not [string]::IsNullOrWhiteSpace($RequestedBinDir)) {
        if (-not (Test-Path -LiteralPath $RequestedBinDir -PathType Container)) {
            throw "BinDir '$RequestedBinDir' does not exist."
        }

        $resolved = (Resolve-Path -LiteralPath $RequestedBinDir).Path.TrimEnd('\', '/')
        $nestedShellExt = Join-Path -Path $resolved -ChildPath 'ShellExt'
        if (Test-Path -LiteralPath (Join-Path -Path $nestedShellExt -ChildPath 'Sandvisor.ShellExt.dll') -PathType Leaf) {
            $resolved = (Resolve-Path -LiteralPath $nestedShellExt).Path.TrimEnd('\', '/')
        }

        if (-not [System.IO.Path]::GetFileName($resolved).Equals('ShellExt', [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "ExternalLocation must be an isolated 'ShellExt' subfolder (e.g., '<InstallDir>\ShellExt') separate from Sandvisor.App.exe, got '$resolved'."
        }

        if (Test-Path -LiteralPath (Join-Path -Path $resolved -ChildPath 'Sandvisor.App.exe') -PathType Leaf) {
            throw "Refusing to register '$resolved' as ExternalLocation because Sandvisor.App.exe resides in the same folder. Place Sandvisor.ShellExt.dll in '<InstallDir>\ShellExt' while keeping Sandvisor.App.exe in '<InstallDir>'."
        }

        return $resolved
    }

    $repoRoot = Split-Path -Path (Split-Path -Path (Split-Path -Path $PSScriptRoot -Parent) -Parent) -Parent
    $defaultCandidates = @(
        (Join-Path -Path $repoRoot -ChildPath 'artifacts\installer-work\payload\ShellExt')
    )

    foreach ($candidate in $defaultCandidates) {
        if (Test-Path -LiteralPath (Join-Path -Path $candidate -ChildPath 'Sandvisor.ShellExt.dll') -PathType Leaf) {
            return (Resolve-Path -LiteralPath $candidate).Path.TrimEnd('\', '/')
        }
    }

    throw "Specify -BinDir pointing to a staged install root (containing 'ShellExt\Sandvisor.ShellExt.dll') or directly to its 'ShellExt' subfolder. Stage a local layout with: pwsh -File scripts\Build-Installer.ps1 -StageOnly"
}

switch ($PSCmdlet.ParameterSetName) {
    'BuildMsix' {
        $msixPath = Invoke-BuildAndSignMsix -TargetMsixPath $OutputMsixPath -PfxPath $CertPath -PfxPassword $CertPassword
        Write-Host "Successfully built and signed sparse MSIX package: $msixPath"
    }

    'Register' {
        $resolvedShellExtDir = Resolve-ExternalShellExtDir -RequestedBinDir $BinDir
        $shellExtDll = Join-Path -Path $resolvedShellExtDir -ChildPath 'Sandvisor.ShellExt.dll'
        if (-not (Test-Path -LiteralPath $shellExtDll -PathType Leaf)) {
            throw "Sandvisor.ShellExt.dll not found in '$resolvedShellExtDir'. Stage a local layout with: pwsh -File scripts\Build-Installer.ps1 -StageOnly"
        }

        $msixPath = Invoke-BuildAndSignMsix -TargetMsixPath $OutputMsixPath -PfxPath $CertPath -PfxPassword $CertPassword

        Invoke-UnregisterPackage

        Write-Host "Registering sparse package '$msixPath' with ExternalLocation '$resolvedShellExtDir'..."
        Add-AppxPackage -Path $msixPath -ExternalLocation $resolvedShellExtDir

        Write-Host "Successfully registered '$PackageName'."
        if ($RestartExplorer) {
            Write-Host 'Restarting File Explorer...'
            Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
            Start-Process explorer.exe
        }
        else {
            Write-Host 'Restart File Explorer (or pass -RestartExplorer) if the context menu does not appear immediately.'
        }
    }

    'Unregister' {
        Invoke-UnregisterPackage
        Write-Host "Unregistration complete for '$PackageName'."
        if ($RestartExplorer) {
            Write-Host 'Restarting File Explorer...'
            Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue
            Start-Process explorer.exe
        }
    }
}
