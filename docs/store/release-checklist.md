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
   - Run `Sandvisor-Setup-<version>-win-x64.exe --silent --no-launch --no-autostart --no-desktop-shortcut` and assert exit code `0`.
   - Verify `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Sandvisor` contains `DisplayName`, `DisplayVersion`, `Publisher`, `InstallLocation`, `DisplayIcon`, `UninstallString`, `QuietUninstallString`, `URLInfoAbout`, `HelpLink`, `InstallDate`, `EstimatedSize`, and `NoModify`.
   - Verify `HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Sandvisor` is NOT set on fresh Store install, and toggling **Settings → General → Start in system tray at Windows sign-in** writes/removes it without UAC.
   - Run `"C:\Program Files\Sandvisor\Sandvisor-Setup.exe" --uninstall --silent`, assert the command blocks until complete, returns exit code `0`, leaves zero remnants in `C:\Program Files\Sandvisor`, `%LOCALAPPDATA%\Sandvisor`, `C:\ProgramData\Sandvisor` (when empty), `C:\Windows\Temp\Sandvisor-Setup-Lock`, and `PendingFileRenameOperations`.

## 3. Partner Center Package Configuration (First Manual Submission)

- **Package type**: Win32 EXE (Policy `10.2.9`)
- **Architecture**: `x64`
- **Silent install switches**: `--silent --no-launch --no-autostart --no-desktop-shortcut`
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

## 4. Package Download URL Strategy (Direct-First, Zero-Cost Default)

1. **Test GitHub Releases URL directly first**:
   `https://github.com/JerryLinLinLin/sandvisor/releases/download/v<version>/Sandvisor-Setup-<version>-win-x64.exe`
   - If Partner Center accepts the GitHub Releases URL directly (following its `302 Found` redirect to `release-assets.githubusercontent.com`), keep GitHub Releases as the sole package URL with zero extra hosting infrastructure or maintenance cost.
2. **Optional static `200 OK` fallback (only if Partner Center explicitly rejects `302 Found`)**:
   - Provision a free-tier Cloudflare R2 bucket behind a custom domain (zero egress fees) and upload the signed `Sandvisor-Setup-<version>-win-x64.exe` directly from `.github/workflows/release.yml` as an additional step, serving a direct `200 OK` static URL to Partner Center.

## 5. Post-First-Approval CI Automation Blueprint (`msstore` CLI)

Once the first manual Partner Center submission passes certification and the Store Product ID is active:

1. Create a Microsoft Entra ID service principal linked to Partner Center with Store Submission API access (Tenant ID, Client ID, Client Secret / federated credential, Seller ID) and store credentials in a protected GitHub Environment (`store-publish`).
2. Add an automated `publish-microsoft-store` job to `.github/workflows/release.yml` (stable tags only, `is_prerelease != 'true'`) using Microsoft's official `msstore` CLI (`microsoft/store-cli`):
   - `msstore reconfigure` with service principal credentials;
   - `msstore submission update` updating the `x64` package URL, version, and release notes;
   - `msstore submission publish` and `msstore submission poll` to track certification status automatically.
