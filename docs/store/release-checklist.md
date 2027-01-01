# Microsoft Store Release & Submission Checklist (Win32 EXE / Policy 10.2.9)

## 1. One-Time Account & Identity Setup

1. Register a free Individual Developer account (\$0 registration fee) at [https://storedeveloper.microsoft.com](https://storedeveloper.microsoft.com) and complete identity verification in Microsoft Partner Center.
2. Record the exact **Publisher Display Name** assigned in Partner Center.
3. Align `InstallerEngine.PublisherName` in `src/Sandvisor.Setup/Engine/InstallerEngine.cs` with that exact Partner Center **Publisher Display Name** so ARP (`Add/Remove Programs`) metadata matches the Store listing verbatim.

## 2. Pre-Submission Verification (Before Every Store Release)

1. Verify both public repository documentation URLs on `main` return HTTP `200 OK`:
   - Privacy Policy: `https://github.com/JerryLinLinLin/sandvisor/blob/main/PRIVACY.md`
   - Installer Exit Codes (`genericDocUrl`): `https://github.com/JerryLinLinLin/sandvisor/blob/main/docs/store/installer-exit-codes.md`
2. Tag and publish a signed stable release (`vX.Y.Z`) through `.github/workflows/release.yml`:
   - Confirm the release signing job passed the all-PE `Valid` audit and the post-sign `hev-socks5-tunnel.exe` `CryptCATAdminCalcHashFromFileHandle2` SHA-256 gate.
   - Confirm the final asset `Sandvisor-Setup-<version>-win-x64.exe` and `SHA256SUMS.txt` are live on GitHub Releases.
3. Local clean-VM smoke test (Windows 11 x64):
   - Run `Sandvisor-Setup-<version>-win-x64.exe --store` (for `1.8.0` and earlier: `/S --no-autostart --no-desktop-shortcut`) and assert exit code `0`.
   - Verify `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Sandvisor` contains `DisplayName`, `DisplayVersion`, `Publisher`, `InstallLocation`, `DisplayIcon`, `UninstallString`, `QuietUninstallString`, `URLInfoAbout`, `HelpLink`, `InstallDate`, `EstimatedSize`, and `NoModify`.
   - Verify `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Sandvisor` is NOT set on fresh Store install, and toggling **Settings → General → Launch at sign-in** writes/removes it without UAC.
   - Run `"C:\Program Files\Sandvisor\Sandvisor-Setup.exe" --uninstall --silent`, assert the command blocks until complete, returns exit code `0`, leaves zero remnants in `C:\Program Files\Sandvisor`, `%LOCALAPPDATA%\Sandvisor`, `C:\ProgramData\Sandvisor` (when empty), `C:\Windows\Temp\Sandvisor-Setup-Lock`, and `PendingFileRenameOperations`.

## 3. Partner Center Package Configuration (First Manual Submission)

- **Package type**: Win32 EXE (Policy `10.2.9`)
- **Architecture**: `x64`
- **Silent install switches**: `--store` (the submission API accepts at most 40 characters, although the Partner Center web form accepts more)
  - Versions up to `1.8.0` do not know `--store` and exit with code `2`. Submit them with `/S --no-autostart --no-desktop-shortcut` (39 characters), which newer versions accept too. `--no-launch` can be left out, because a silent install starts the app only when `--update` is used.
  - Change the draft to `--store` only when the package is newer than `1.8.0`. The workflow stops if the draft combines `--store` with an older version.
- **Installer exit codes (`genericDocUrl`)**: `https://github.com/JerryLinLinLin/sandvisor/blob/main/docs/store/installer-exit-codes.md`
  - `0` → Success
  - `1` → Generic Error
  - `2` → Invalid Arguments
  - `3` → Unsupported Architecture / System Requirements
  - `4` → Installer Already Running (Retryable)
  - `5` → Downgrade Rejected
  - `6` → Disk Full
  - `3010` → Reboot Required
- **Privacy Policy URL**: `https://github.com/JerryLinLinLin/sandvisor/blob/main/PRIVACY.md`
- **Store Listings**: Copy localized titles, descriptions, and feature bullets from `docs/store/store-listings/{en-US,zh-CN,zh-TW,ja-JP}.md`.
- **Notes for Certification**: Paste `docs/store/certification-notes.md`.

## 4. Package Download URL Strategy (Cloudflare R2 Direct `200 OK`)

Microsoft Partner Center requires a direct `200 OK` HTTPS URL without HTTP `301`/`302` redirects (GitHub Releases' `302 Found` redirect is rejected by Partner Center).

1. **Automated Stable Release Mirror (`.github/workflows/release.yml` → `.github/workflows/sync-r2-release.yml`)**:
   - Every published stable release (`vX.Y.Z`, excluding pre-releases) automatically runs `publish-r2-mirror` inside the protected `release-cdn` GitHub Environment (`main` branch and `v*` tags only).
   - The workflow downloads the signed `Sandvisor-Setup-<version>-win-x64.exe` and `SHA256SUMS.txt` locally to verify SHA-256 integrity, enforces object immutability (`head-object` + atomic `--if-none-match "*"` refuses to overwrite an existing tag with different bytes), uploads only `v<version>/Sandvisor-Setup-<version>-win-x64.exe` to Cloudflare R2 with `Cache-Control: public, max-age=31536000, immutable, no-transform` (leaving `SHA256SUMS.txt` on GitHub Releases), and verifies a direct HTTP `200 OK` response with zero redirects on:
     `https://dl.sandvisor.app/v<version>/Sandvisor-Setup-<version>-win-x64.exe`
2. **Manual Backfill (`workflow_dispatch`)**:
   - To mirror an already-published stable GitHub Release (such as `v1.5.0`) without re-running code signing, run `.github/workflows/sync-r2-release.yml` manually on `main` with `tag: v<version>`.
3. **Protected `release-cdn` GitHub Environment Configuration**:
   - Secrets: `R2_ACCOUNT_ID`, `R2_ACCESS_KEY_ID`, `R2_SECRET_ACCESS_KEY` (scoped to `Object Read & Write` on `sandvisor-releases` only).
   - Variables: `R2_BUCKET_NAME` (`sandvisor-releases`), `R2_PUBLIC_BASE_URL` (`https://dl.sandvisor.app`).

## 5. Automated CI Submission (`.github/workflows/publish-microsoft-store.yml`)

After the first manual Partner Center submission passes certification, stable releases (`vX.Y.Z`) automatically submit updated Cloudflare R2 package URLs to Microsoft Partner Center via Microsoft's pinned official `msstore-cli` (`v0.4.5`) and keyless GitHub Actions OIDC (`--clientAssertion`).

1. **Automated Stable Release Flow (`.github/workflows/release.yml` → `publish-r2-mirror` → `publish-microsoft-store`)**:
   - Runs strictly for published stable tags (`is_prerelease != 'true'`) after `publish-r2-mirror` verifies the direct `200 OK` R2 installer URL (`outputs.synced == 'true'`).
   - Downloads and verifies pinned `MSStoreCLI-win-x64.zip` (`SHA-256` + Authenticode Microsoft Corporation signature check on all extracted PE binaries before first execution).
   - Authenticates to Partner Center with short-lived GitHub Actions OIDC assertions (`audience=api://AzureADTokenExchange`, zero stored Client Secrets).
   - Verifies no active submission is in progress, fetches the current Partner Center draft package JSON, updates only the `X64` `exe` entry's `PackageUrl` (preserving silent install switches, languages, `genericDocUrl`, and `ErrorDetails` exit-code mappings), stops with an error if the saved switches are longer than 40 characters, commits/updates the draft, and calls `msstore submission publish` without blocking CI on multi-hour certification.
   - If Partner Center already has an active submission in certification during an automated `release.yml` run (`skip_if_ongoing_submission: true`), the Microsoft Store job skips cleanly with a `::warning::` annotation and Job Summary re-run instructions instead of marking the entire release workflow failed. Manual `workflow_dispatch` runs remain fail-loud when a submission is still in progress (unless `dry_run: true`).
2. **Protected `store-publish` GitHub Environment Configuration** (`main` branch and `v*` tags only):
   - Secrets: `MS_STORE_TENANT_ID` (Entra Tenant GUID), `MS_STORE_CLIENT_ID` (Entra App Client GUID with `Manager (Windows)` role and GitHub OIDC Federated Credential bound to `store-publish`), `MS_STORE_SELLER_ID` (numeric Partner Center Seller ID).
   - Variables: `MS_STORE_PRODUCT_ID` (36-character Partner Center Product GUID from `/products/<GUID>/overview`, not the `XP...` public Store ID).
3. **Manual Verification & Recovery (`workflow_dispatch`)**:
   - **Dry run**: Run `.github/workflows/publish-microsoft-store.yml` on `main` with `tag: v<version>` and `dry_run: true` to verify GitHub Release + R2 SHA-256, OIDC auth, Partner Center status, and candidate payload JSON without modifying or submitting the draft.
   - **Interrupted draft recovery**: If a previous run updated the Partner Center draft to `v<version>` but failed before submission, re-run with `publish_existing_draft: true` to publish the ready draft without repeating the package update.
