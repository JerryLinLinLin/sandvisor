# Sandvisor Installer Command-Line Switches & Exit Codes

This document describes the supported silent command-line parameters and exit codes for the standalone Windows x64 installer (`Sandvisor-Setup-<version>-win-x64.exe`).

## Silent Command-Line Switches

| Switch | Description |
| --- | --- |
| `--silent`, `/S`, `/SILENT`, `/VERYSILENT` | Runs install, upgrade, or uninstall completely unattended without UI windows. |
| `--dir <path>` | Overrides the installation directory (default: `C:\Program Files\Sandvisor`). |
| `--no-launch` | Does not launch `Sandvisor.App.exe` after installation or upgrade completes. |
| `--no-autostart` | Skips registering the per-user `HKCU\...\Run\Sandvisor` sign-in entry on a fresh install. Existing installations preserve user preference. |
| `--no-desktop-shortcut` | Skips creating a Desktop shortcut (explicitly takes precedence on upgrades as well). |
| `--store` | Same as `--silent --no-launch --no-autostart --no-desktop-shortcut`. Used by the Microsoft Store package, because the Store submission API accepts at most 40 characters of installer parameters. Requires a version later than 1.8.0. |
| `--no-context-menu` | Skips registering the Windows 11 File Explorer context menu package. |
| `--uninstall` | Uninstalls Sandvisor. When run silently from inside the install directory, executes synchronously and returns only after removal finishes. |
| `--purge-data` | Used with `--uninstall`: deletes all local sandboxes, templates, base images, and configuration under `C:\ProgramData\Sandvisor`. |
| `--keep-data` | Used with `--uninstall`: preserves `C:\ProgramData\Sandvisor` even when no user-created sandboxes or images exist. Cannot be combined with `--purge-data`. |

Recommended silent install switches:

```text
--silent --no-launch --no-autostart --no-desktop-shortcut
```

Microsoft Store package (versions later than 1.8.0):

```text
--store
```

Registered `QuietUninstallString` in `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Sandvisor`:

```text
"C:\Program Files\Sandvisor\Sandvisor-Setup.exe" --uninstall --silent
```

## Installer Exit Codes

| Exit Code | Meaning | Microsoft Partner Center Handling |
| --- | --- | --- |
| `0` | Installation, upgrade, or synchronous uninstall completed cleanly with zero pending file renames. | Success |
| `1` | Generic runtime error (or installation error after automatic rollback completed). | Generic Error |
| `2` | Invalid or conflicting command-line arguments. | Invalid Arguments |
| `3` | Unsupported CPU architecture (non-x64) or required system prerequisites failed. | Unsupported Architecture / Prerequisite Failure |
| `4` | Another `Sandvisor-Setup.exe` instance is already running. | Installer Already Running (Retryable) |
| `5` | Rejected downgrade during `--update` invocation. | Downgrade Rejected |
| `6` | Insufficient free disk space on the target installation drive (less than 500 MB free). | Disk Full |
| `3010` | Operation completed, but one or more locked files were scheduled for removal on the next Windows restart. | Reboot Required |
