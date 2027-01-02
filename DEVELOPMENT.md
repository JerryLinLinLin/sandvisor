**English** | [简体中文](DEVELOPMENT.zh-CN.md)

# Development Guide

This guide covers setting up a local development environment, building Sandvisor from source, running tests, packaging installers, adding new UI languages, and publishing signed releases.

## Prerequisites

- Windows 11 x64 (22H2 or later)
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- Visual Studio 2022 or Build Tools with the **Desktop development with C++** workload (required for building the native C17 hook DLLs and their tests, Native AOT publishing, and installer packaging)
- Virtual Machine Platform or Hyper-V enabled (required only for privileged end-to-end VM tests)

## Building from Source

Build the full solution in Release mode:

```powershell
dotnet build Sandvisor.slnx -c Release
```

Warnings are treated as errors in CI. To match CI locally:

```powershell
dotnet build Sandvisor.slnx -c Release -p:TreatWarningsAsErrors=true
```

## Running Tests

### Standard Regression Suite (No Admin or Hyper-V Required)

Build the native C17 user-mode hook DLLs and test probes first so the live hook injection integration tests can run:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\src\Sandvisor.Hook\scripts\Build-Hook.ps1 -Configuration Release -BuildTests
```

Build the native installer wrapper and its test tools as well, because the installer tests run them:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\src\Sandvisor.Sfx\scripts\Build-Sfx.ps1 -Configuration Release -BuildTests
```

Download the 7-Zip library once. Exporting Artifacts needs it, and the next build copies it next to the service. The script checks the SHA-256 values and installs nothing:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Get-SevenZip.ps1
```

Then run the standard test suite. It covers disk storage, IPC, sandbox control, the CLI, `exec` and `cp`, GUI automation, and the Software Store. It also covers behavior storage, API tracing, behavior detection and scoring, updates, host security, localization, and the Avalonia UI:

```powershell
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --filter "Category!=PrivilegedHyperV"
```

### Privileged Virtualization Suite (Requires Admin + Hyper-V)

Runs live HCS virtual machine, HCN networking, and offline VHDX compaction tests from an elevated PowerShell prompt:

```powershell
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --filter "Category=PrivilegedHyperV"
```

## Packaging a Standalone Installer

Build all Native AOT binaries and bundle them into a standalone Windows x64 installer with SHA-256 checksums:

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\scripts\Build-Installer.ps1 -Version 1.0.0
```

`Build-Installer.ps1` publishes all host Native AOT binaries and the guest agent. `ShellExt/Sandvisor.ShellExt.dll` and `Assets/` go into a separate subfolder. The script also downloads the bundled WinFsp MSI, the VPN tunnel components (`wintun.dll`, `hev-socks5-tunnel.exe`), and the 7-Zip library (`7z.dll`), checks their SHA-256 values, and caches them in `artifacts/vendor-cache/`. It then packs the setup program and all payload files into one LZMA2 archive inside the native `Sandvisor.Sfx` wrapper. Local builds stay completely unsigned. To test the Windows 11 File Explorer context menu locally with a self-signed development certificate, run `src/Sandvisor.ShellExt/Package/Register-SandvisorShellExt.ps1`.

Outputs are written to `artifacts/installer/`:

- `Sandvisor-Setup-<version>-win-x64.exe`
- `SHA256SUMS.txt`

## Adding a New UI Language

Sandvisor loads UI translations from embedded JSON catalogs with automatic BCP-47 fallback to `en-US`:

1. Add matching `<bcp47>.json` translation files (for example `ja-JP.json` or `zh-TW.json`) alongside `en-US.json` in:
   - `src/Sandvisor.Core/Localization/Locales/` (also automatically linked into `Sandvisor.ShellExt`)
   - `src/Sandvisor.App/Localization/AppLocales/`
   - `src/Sandvisor.Setup/Localization/Locales/`
2. Add the language code, its display name, and its culture prefixes to `s_knownLanguageDescriptors` in `src/Sandvisor.Core/Localization/SandvisorLocalizer.cs`. If the language needs separate rules for different scripts (such as `zh-Hant`), also add prefix rules to `SetupLoc.s_knownRules` and `ShellExtLocalizer.s_knownRules`. Then add `<Resource Language="<bcp47>" />` under `<Resources>` in `src/Sandvisor.ShellExt/Package/AppxManifest.xml`.
3. Run the standard test suite. The localization parity test automatically verifies that every locale matches `en-US.json` in keys and format placeholders.

## Pull Request Workflow

See [CONTRIBUTING.md](CONTRIBUTING.md) for pull request rules, testing expectations, documentation synchronization guidelines, and the required AI Assistance Declaration.

## Release Tagging, Code Signing & Distribution

- **Local builds stay unsigned**: `Build-Installer.ps1` only produces unsigned installers for development and testing. CI uses its `-StageOnly`, `-StageSupportOnly`, `-BuildSetupOnly`, and `-PackOnly -UseStagedSetup` switches to keep build steps apart from signing steps.
- **Pre-release builds**: Pushing a SemVer pre-release tag such as `v1.6.0-rc.1` starts `.github/workflows/release.yml`. All signing runs in the protected `release-signing` GitHub Environment, and existing third-party signatures are kept. The workflow signs `Sandvisor.App.exe`, `Sandvisor.Service.exe`, `sandvisor.exe`, `ShellExt\Sandvisor.ShellExt.dll`, `e_sqlite3.dll`, and `7z.dll`. It also signs `Sandvisor.GuestAgent.exe`, `hev-socks5-tunnel.exe`, `Sandvisor.Hook.x64.dll`, and `Sandvisor.Hook.x86.dll` without a product description or web address. The host verifies these four signatures, and `PeAuthenticodeStripper` removes them in memory before the files enter a guest VM. After signing, the workflow checks the Authenticode SHA-256 value of `hev-socks5-tunnel.exe`, which does not include the signature itself, and then packs and signs `ShellExt\Sandvisor.ShellExt.msix`. It signs the inner setup program before packing and the final installer after packing. The result is published as a GitHub **Pre-release** and does not replace `Latest`.
- **Stable releases**: Pushing a stable tag such as `v1.6.0` runs the same verified signing pipeline and publishes the release as `Latest`.
- **Automatic update feeds**: After a signed GitHub Release is published, the `publish-update-manifest` job updates `updates/prerelease.json` on `gh-pages`. Stable tags also update `updates/stable.json`. The job runs one at a time and refuses to replace a version with an older one, by the SemVer 2.0.0 rules. If the notes of a published release are edited later, `.github/workflows/sync-release-notes.yml` copies the new text into the `releaseNotes` field of every channel file that still serves that version. For releases tagged before this workflow existed, start it manually with the `version` input.
- **Cloudflare R2 stable mirror (Microsoft Store CDN)**: This step runs only for published stable releases. `release.yml` calls `.github/workflows/sync-r2-release.yml` in the protected `release-cdn` GitHub Environment. The workflow checks the installer against `SHA256SUMS.txt` and uploads `v<version>/Sandvisor-Setup-<version>-win-x64.exe` to Cloudflare R2 (`https://dl.sandvisor.app`). An uploaded file is never overwritten, and `SHA256SUMS.txt` stays on GitHub Releases. The workflow then confirms that the public address returns `200 OK` without a redirect. It can also be started with `workflow_dispatch` to upload an already published stable tag without signing it again.
- **Automated WinGet publishing**: For published stable releases, `release.yml` calls `.github/workflows/publish-winget.yml` in the protected `winget-publish` GitHub Environment. The workflow uses a pinned, SHA-256-verified `komac` to create the updated manifests and submit them to `microsoft/winget-pkgs`. See [docs/winget/release-checklist.md](docs/winget/release-checklist.md).
- **Automated Microsoft Store submission**: This step starts after the R2 mirror returns `200 OK` for a stable release. `release.yml` calls `.github/workflows/publish-microsoft-store.yml` in the protected `store-publish` GitHub Environment. The workflow uses a pinned, Authenticode-verified `msstore-cli` and signs in through GitHub Actions OIDC, so no key is stored. It updates the `x64` EXE package URL and submits it to Microsoft Partner Center. See [docs/store/release-checklist.md](docs/store/release-checklist.md).
- **Daily Software Store catalog sync**: `.github/workflows/catalog-sync.yml` runs every day. It can also be started with `workflow_dispatch` and the optional `refresh_icons` and `strict_validation` inputs. It uses `scripts/Sync-SoftwareCatalog.ps1` and `scripts/sync_catalog_assets.py` to check all 257 selected WinGet IDs against Microsoft's signed `source2.msix`. Up to 10 packages may be missing from the source. They are left out of the published catalog, and the workflow shows a warning. More missing packages, or any missing package with `strict_validation`, stop the run. The workflow collects official descriptions and 64×64 PNG icons, verifies the icons with SHA-256, and publishes them to `catalog/v2/` on `gh-pages`. Icons of removed apps are deleted. For older clients, it also keeps `latestVersion` in `catalog/v1/manifest.json` up to date.
- **Manual release dispatch**: You can also start `.github/workflows/release.yml` on `main` with `workflow_dispatch` to produce a signed test artifact. With `sign=false`, the artifact is unsigned and cannot be published as a GitHub Release. If `ci-gate` has already passed for the target commit, the regression tests are not repeated.
