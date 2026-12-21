**English** | [简体中文](DEVELOPMENT.zh-CN.md)

# Development Guide

This guide covers setting up a local development environment, building Sandvisor from source, running tests, adding new UI languages, and submitting pull requests.

## Prerequisites

- Windows 11 x64 (22H2 or later)
- [.NET 10 SDK](https://dotnet.microsoft.com/download/dotnet/10.0)
- Visual Studio 2022 or Build Tools with the **Desktop development with C++** workload (required only for Native AOT publishing and installer packaging)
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

Runs integration tests across storage, IPC, guest control, SQLite behavior storage, auto-update verification, host security hardening, localization catalogs, and headless Avalonia UI workflows:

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

`Build-Installer.ps1` publishes all host Native AOT binaries (including `ShellExt/Sandvisor.ShellExt.dll` in an isolated sparse-package subfolder and `Assets/`) alongside the guest agent, and automatically fetches, SHA-256 verifies, and caches (`artifacts/vendor-cache/`) the bundled WinFsp MSI and VPN tunnel runtimes (`wintun.dll`, `hev-socks5-tunnel.exe`). Local builds stay completely unsigned. To test the Windows 11 File Explorer context menu locally with a self-signed development certificate, run `src/Sandvisor.ShellExt/Package/Register-SandvisorShellExt.ps1`.

Outputs are written to `artifacts/installer/`:

- `Sandvisor-Setup-<version>-win-x64.exe`
- `SHA256SUMS.txt`

## Adding a New UI Language

Sandvisor loads UI translations from embedded JSON catalogs with automatic BCP-47 fallback to `en-US`:

1. Add matching `<bcp47>.json` translation files (for example `ja-JP.json` or `zh-TW.json`) alongside `en-US.json` in:
   - `src/Sandvisor.Core/Localization/Locales/` (also automatically linked into `Sandvisor.ShellExt`)
   - `src/Sandvisor.App/Localization/AppLocales/`
   - `src/Sandvisor.Setup/Localization/Locales/`
2. Register the language descriptor (code, native display name, and culture prefixes) in `SandvisorLocalizer.s_knownLanguageDescriptors` (`src/Sandvisor.Core/Localization/SandvisorLocalizer.cs`), add matching custom BCP-47 prefix rules to `SetupLoc.s_knownRules` and `ShellExtLocalizer.s_knownRules` when script-specific routing is needed (such as `zh-Hant`), and add `<Resource Language="<bcp47>" />` under `<Resources>` in `src/Sandvisor.ShellExt/Package/AppxManifest.xml`.
3. Run the standard test suite. The localization parity test automatically verifies that every locale matches `en-US.json` in keys and format placeholders.

## Pull Request Workflow

See [CONTRIBUTING.md](CONTRIBUTING.md) for pull request rules, testing expectations, documentation synchronization guidelines, and the required AI Assistance Declaration.

## Release Tagging & Code Signing

- **Local builds stay unsigned**: `Build-Installer.ps1` only produces unsigned local installers for development and testing (its `-StageOnly` and `-PackOnly` switches are used by CI to separate build steps from signing).
- **Pre-release builds**: Pushing a SemVer pre-release tag such as `v1.3.0-rc.1` or `v1.3.0-beta.1` triggers `.github/workflows/release.yml`, signs all staged payload PE binaries (`Sandvisor.App.exe`, `Sandvisor.Service.exe`, `sandvisor-cli.exe`, `Sandvisor.ShellExt.dll`, `e_sqlite3.dll`, plus neutral-metadata signatures on `Sandvisor.GuestAgent.exe` and `hev-socks5-tunnel.exe`, which are verified on the host and stripped in memory via `PeAuthenticodeStripper` when injected into Guest VMs), verifies the post-sign `hev-socks5-tunnel.exe` Authenticode SHA-256 gate, dynamically packs and signs `Sandvisor.ShellExt.msix`, and signs the final installer via the protected `release-signing` GitHub Environment (keeping third-party vendor signatures intact), then publishes a GitHub **Pre-release** without replacing `Latest`.
- **Stable releases**: Pushing a stable tag such as `v1.3.0` runs the same verified signing pipeline and publishes the release as `Latest`.
- **Automatic update feeds**: After a signed GitHub Release is published, the serialized `publish-update-manifest` job updates `updates/prerelease.json` (and `updates/stable.json` for stable tags) on `gh-pages` using SemVer 2.0.0 monotonic version guards.
- **Cloudflare R2 stable mirror (Microsoft Store CDN)**: For published stable releases only, `release.yml` calls `.github/workflows/sync-r2-release.yml` under the protected `release-cdn` GitHub Environment to verify SHA-256 locally against `SHA256SUMS.txt`, upload only the immutable versioned installer (`v<version>/Sandvisor-Setup-<version>-win-x64.exe`) to Cloudflare R2 (`https://dl.sandvisor.app`, leaving `SHA256SUMS.txt` on GitHub Releases), and verify a direct HTTP `200 OK` response without redirects. The same workflow also supports `workflow_dispatch` to mirror an already-published stable GitHub Release tag without re-signing.
- **Manual dispatch**: You can also run the Release workflow manually via `workflow_dispatch` on `main` to produce a signed test artifact (or an unsigned artifact with `sign=false`, which cannot be published as a GitHub Release). If `ci-gate` has already passed for the target commit, redundant regression test runs are skipped automatically.
