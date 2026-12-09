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

Runs integration tests across storage, IPC, guest control, SQLite behavior storage, localization catalogs, and headless Avalonia UI workflows:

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

`Build-Installer.ps1` automatically fetches, SHA-256 verifies, and caches (`artifacts/vendor-cache/`) the bundled WinFsp MSI and VPN tunnel runtimes (`wintun.dll`, `hev-socks5-tunnel.exe`).

Outputs are written to `artifacts/installer/`:

- `Sandvisor-Setup-<version>-win-x64.exe`
- `SHA256SUMS.txt`

## Adding a New UI Language

Sandvisor loads UI translations from embedded JSON catalogs with automatic BCP-47 fallback to `en-US`:

1. Add matching `<bcp47>.json` translation files (for example `ja-JP.json` or `zh-TW.json`) alongside `en-US.json` in:
   - `src/Sandvisor.Core/Localization/Locales/` (also automatically linked into `Sandvisor.ShellExt`)
   - `src/Sandvisor.App/Localization/AppLocales/`
   - `src/Sandvisor.Setup/Localization/Locales/`
2. Register the language descriptor (code, native display name, and culture prefixes) in `SandvisorLocalizer.s_knownLanguageDescriptors` (`src/Sandvisor.Core/Localization/SandvisorLocalizer.cs`), and add matching custom BCP-47 prefix rules to `SetupLoc.s_knownRules` and `ShellExtLocalizer.s_knownRules` when script-specific routing is needed (such as `zh-Hant`).
3. Run the standard test suite. The localization parity test automatically verifies that every locale matches `en-US.json` in keys and format placeholders.

## Pull Request Workflow

1. Create a feature branch (or Git worktree) from `main`.
2. Make focused changes and verify the Release build and non-privileged test suite pass locally.
3. Keep `docs/` and `README*.md` synchronized across languages whenever updating documentation or user-facing behavior before release.
4. Open a pull request against `main` and complete the PR template, including the required **AI Assistance Declaration** (agent harness/tool and model used).
5. Ensure the required `ci-gate` workflow check passes before merging.

## Release Tagging

Pushing a SemVer tag matching `v*` (such as `v1.0.1` or `v1.1.0-beta.1`) triggers the Release GitHub Actions workflow. If `ci-gate` has already passed for the tagged commit, the workflow skips redundant test runs, builds `Sandvisor-Setup-<version>-win-x64.exe` and `SHA256SUMS.txt`, and publishes a GitHub Release automatically.
