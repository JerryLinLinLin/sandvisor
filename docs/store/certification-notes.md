# Notes for Microsoft Store Certification

Use the text below when completing the **Notes for certification** field in Microsoft Partner Center for Sandvisor (`Win32 EXE` / Policy `10.2.9`).

The text applies to versions later than `1.8.0`. For `1.8.0` and earlier, replace `--store` with `/S --no-autostart --no-desktop-shortcut`.

---

## Paste-Ready Certification Notes

**Product Overview**
Sandvisor is an open-source (Apache-2.0) Windows 11 x64 desktop application that runs untrusted files and applications inside hardware-isolated virtual machines built exclusively on inbox Windows virtualization APIs.

**Policy 10.2.4 — Windows Service Justification & Zero Host Kernel Drivers**
- Sandvisor installs a single privileged Windows service (`SandvisorService`, running as `LocalSystem`) strictly because Windows Host Compute Service (`computecore.dll`), Host Compute Network (`computenetwork.dll`), Virtual Disk (`virtdisk.dll`), and Windows Filtering Platform (`fwpuclnt.dll`) require elevated privileges to create isolated Hyper-V partitions, per-sandbox virtual networks, and firewall isolation rules.
- **Sandvisor installs ZERO custom host kernel-mode drivers (`.sys`).** All host virtualization and networking relies exclusively on Microsoft's built-in Windows components (similar to Docker Desktop and OpenVPN Connect already published in the Microsoft Store).
- All desktop UI (`Sandvisor.App.exe`) and seamless window hosts run unprivileged under the interactive user's standard token and communicate with `SandvisorService` over an ACL-hardened Named Pipe with caller SID verification and Authenticode publisher pinning.

**Policy 10.2.9 — Standalone Win32 Installer, Code Signing & Self-Update**
- `Sandvisor-Setup-<version>-win-x64.exe` and every PE binary inside its payload carry valid Authenticode digital signatures with RFC 3161 timestamps (third-party vendor binaries `wintun.dll` and `winfsp-*.msi` retain their original vendor signatures).
- Silent install switch: `--store` (same as `--silent --no-launch --no-autostart --no-desktop-shortcut`)
- Silent uninstall (`QuietUninstallString`): `"C:\Program Files\Sandvisor\Sandvisor-Setup.exe" --uninstall --silent`
  - Executes synchronously (returns exit code `0` only after `SandvisorService`, registry entries, shortcuts, `C:\Program Files\Sandvisor`, per-user `%LOCALAPPDATA%\Sandvisor` cache/logs, and empty `C:\ProgramData\Sandvisor` are completely removed; returns `3010` if a locked file required reboot-deferred cleanup).
- Sandvisor includes an opt-outable, Authenticode-verified in-app updater (including a non-blocking first-run onboarding update check and Settings -> Software Updates) in compliance with Policy `10.2.9` / `10.2.5`.
- The Windows 11 File Explorer sparse MSIX package files live in an isolated `ShellExt\` subfolder under `C:\Program Files\Sandvisor`.
- Public installer exit code documentation (`genericDocUrl`): `https://github.com/JerryLinLinLin/sandvisor/blob/main/docs/store/installer-exit-codes.md`
- Privacy Policy (`Policy 10.5.1`): `https://github.com/JerryLinLinLin/sandvisor/blob/main/PRIVACY.md` (zero usage telemetry, zero crash uploads, zero personal data collection).

**Testing Steps for Certification Reviewers**
1. **Silent Install & Launch (Windows 11 x64)**:
   - Install silently with `--store` (exits `0`).
   - Verify no auto-start entry is created on Store fresh install (`HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run\Sandvisor` is absent until the user enables it in Settings -> General).
   - Launch **Sandvisor** from the Start Menu.
   - If the test machine has Virtual Machine Platform enabled: the onboarding/main workspace opens cleanly; Settings -> General shows the per-user sign-in toggle and Settings -> About shows the Privacy Policy link and Licenses viewer.
   - If the test machine is Windows 11 without Virtual Machine Platform enabled: Sandvisor opens the guided environment setup screen cleanly without crashing or triggering PowerShell errors, and clicking **Skip** reaches the main workspace and Settings.
   - If the test machine is Windows 10: Sandvisor displays a dedicated "Windows 11 required" dialog cleanly without crashing or triggering PowerShell errors (and background `--tray` launches exit `0` immediately).
2. **Synchronous Silent Uninstall**:
   - Execute `QuietUninstallString` (`"C:\Program Files\Sandvisor\Sandvisor-Setup.exe" --uninstall --silent`).
   - Confirm the process blocks until complete, returns exit code `0`, removes `SandvisorService`, removes `C:\Program Files\Sandvisor`, removes Sandvisor's 3 HvSocket service GUIDs (without touching shared OS keys), removes `%LOCALAPPDATA%\Sandvisor`, and cleans up the empty `C:\ProgramData\Sandvisor` directory when no user sandboxes were created.
