# WinGet Publishing & Release Automation Checklist

This guide documents how **Sandvisor** is published and automatically updated in the official Windows Package Manager Community Repository (`microsoft/winget-pkgs`).

## 1. Package Identity & Manifest Contract

| Field | Value | Notes |
| --- | --- | --- |
| **PackageIdentifier** | `JerryLinLinLin.Sandvisor` | Aligned with ARP `Publisher` (`InstallerEngine.PublisherName`) and GitHub owner. |
| **Moniker** | `sandvisor` | Enables `winget install sandvisor` in addition to `winget install JerryLinLinLin.Sandvisor`. |
| **Manifest Schema** | `1.28.0` (multi-file) | `version`, `installer`, `defaultLocale` (`en-US`), plus `zh-CN`, `zh-TW`, and `ja-JP` locales. |
| **InstallerType / Scope** | `exe` / `machine` | `ElevationRequirement: elevationRequired`, `MinimumOSVersion: 10.0.22000.0`, `ProductCode: Sandvisor`. |
| **InstallerSwitches** | `Silent` / `SilentWithProgress`: `--silent --no-launch`<br>`InstallLocation`: `--dir "<INSTALLPATH>"`<br>`Repair`: `--silent --no-launch` | Fresh installs create shortcuts, context menu, and sign-in tray autostart; upgrades preserve user preferences. |
| **InstallerUrl Source** | GitHub Releases (`https://github.com/JerryLinLinLin/sandvisor/releases/download/v<ver>/Sandvisor-Setup-<ver>-win-x64.exe`) | Official domain matching `PackageUrl`, version-immutable, zero redirect restrictions in WinGet. |
| **Commands** | `sandvisor`, `sandvisor-cli` | Installed into machine `PATH` and `App Paths` (`sandvisor-cli` kept as compatibility alias). |
| **Exit Codes Reference** | `docs/store/installer-exit-codes.md` | Mapped via `ExpectedReturnCodes` (`2`, `3`, `4`, `5`, `6`, `3010`). |

## 2. One-Time Setup Requirements

1. **Microsoft Contributor License Agreement (CLA)**:
   - On the first pull request to `microsoft/winget-pkgs`, reply to `microsoft-github-policy-service` to complete the one-time Microsoft CLA for `JerryLinLinLin`.
2. **Fork `microsoft/winget-pkgs`**:
   - Maintain a fork at `JerryLinLinLin/winget-pkgs` (synced best-effort via `komac sync-fork` on each release; see Troubleshooting if upstream updated `.github/workflows/*`).
3. **Protected `winget-publish` GitHub Environment**:
   - In `JerryLinLinLin/sandvisor` → **Settings → Environments**, create **`winget-publish`**.
   - Restrict **Deployment branches and tags** to `main` and `v*` tags (matching `release-signing` and `release-cdn`).
   - Create a **Classic GitHub Personal Access Token** (`Settings → Developer settings → Personal access tokens → Tokens (classic)`) with **only** the `public_repo` scope (fine-grained PATs currently cannot open cross-repository fork PRs to `microsoft/winget-pkgs`; set an expiration and schedule rotation).
   - Store the token as environment secret **`WINGET_PAT`** inside `winget-publish`.

## 3. Automated Stable Release Publishing

- Every published stable release (`vX.Y.Z`, excluding `-rc.x` pre-releases) invokes `.github/workflows/publish-winget.yml` from `.github/workflows/release.yml` right after `build-and-release` signs and publishes the GitHub Release.
- If `WINGET_PAT` is not configured in `winget-publish`, the job logs a notice and exits cleanly without failing the release pipeline.
- Security & idempotency guarantees:
  - Downloads and SHA-256 verifies the published `Sandvisor-Setup-<ver>-win-x64.exe` against `SHA256SUMS.txt` and `build-and-release` output.
  - Downloads and SHA-256 verifies the pinned official `komac` Linux binary (`v2.17.2`) before execution.
  - Skips cleanly if `<version>` is already published in `microsoft/winget-pkgs` or already has an open PR.
  - Generates the updated multi-file manifests locally with `komac update --output ... --exit`, normalizes `InstallerType: exe` (working around Komac `v2.17.2`'s case-sensitive PE keyword check), verifies all 6 manifest files plus exact `InstallerSha256`, `InstallerUrl`, `ElevationRequirement`, `ProductCode`, and `MinimumOSVersion` invariants, attempts best-effort fork sync via `komac sync-fork`, submits via `komac submit --yes`, and runs best-effort `komac cleanup --only-merged --all`.
- **Manual Backfill / Dry Run (`workflow_dispatch`)**:
  - Run `.github/workflows/publish-winget.yml` manually on `main` with `tag: v<version>` (and optional `dry_run: true` to preview generated manifests without opening a PR).

## 4. Local Validation & Troubleshooting

- Validate a local manifest folder:
  ```powershell
  winget validate --manifest <path-to-manifest-folder> --verbose
  ```
- Test end-to-end inside Windows Sandbox using Microsoft's `Tools/SandboxTest.ps1`:
  ```powershell
  .\SandboxTest.ps1 -Manifest <path-to-manifest-folder> -Unattended 10
  ```
- **If validation flags `Binary-Validation-Error` or `Validation-Defender-Error`**:
  - Submit the signed `Sandvisor-Setup-<ver>-win-x64.exe` as a false positive at [Microsoft Defender Security Intelligence](https://www.microsoft.com/wdsi/filesubmission) referencing the `microsoft/winget-pkgs` PR URL. Once cleared, request a moderator to comment `@wingetbot run` on the PR.
- **If `komac sync-fork` warns or `komac submit` fails due to upstream `.github/workflows/*` changes**:
  - Keep `WINGET_PAT` restricted to `public_repo` only (do **not** grant Classic `workflow` scope). Click **Sync fork → Update branch** in the GitHub UI on `https://github.com/JerryLinLinLin/winget-pkgs`, then manually re-run `.github/workflows/publish-winget.yml` via `workflow_dispatch` with `tag: v<version>`.
