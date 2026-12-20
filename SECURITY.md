# Security Policy

## Supported Versions

Security fixes are released for the latest stable version of Sandvisor. Users on older releases should upgrade to the latest release.

| Version | Supported |
| :--- | :--- |
| Latest stable release (`1.3.x`) | Yes |
| Pre-releases (`-rc`, `-beta`, `-alpha`) | Best-effort (fixed in the next pre-release or stable release) |
| Older releases | No |

## Reporting a Vulnerability

Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.

Report vulnerabilities privately through [GitHub Private Vulnerability Reporting](https://github.com/JerryLinLinLin/sandvisor/security/advisories/new) (**Security → Advisories → Report a vulnerability**).

To help triage and fix the issue quickly, please include:

- The affected Sandvisor version and Windows 11 build number.
- The security boundary affected and estimated impact.
- Clear step-by-step reproduction instructions or a minimal proof of concept.
- Any suggested mitigation or fix, if known.

## Scope

### In Scope

- Guest-to-host isolation escapes, including shared folder path traversal or symlink escapes, HvSocket authentication or guest-to-host protocol parsing flaws, guest-triggered host resource exhaustion, clipboard or display redirection bugs, and host-side handling of untrusted guest telemetry or extracted artifacts.
- Host local privilege escalation from a non-elevated user account via the Sandvisor system service, installer, or data and update staging directory permissions (`C:\ProgramData\Sandvisor`, `C:\ProgramData\SandvisorUpdates`).
- Network isolation or VPN kill-switch bypasses that let sandbox traffic reach the host, local network, or unintended interfaces when restricted.
- Integrity, downgrade, or signature verification flaws in release packaging, automatic update feeds and staging, payload verification, or bundled vendor downloads.

### Out of Scope

- Code execution or privilege escalation contained entirely inside a running sandbox. Sandboxes are designed to execute untrusted user-mode applications and kernel-mode components within the guest OS.
- VM, hypervisor, or behavior-monitoring detection on its own without an isolation bypass or host impact.
- Attacks that already require Administrator or `SYSTEM` privileges on the host PC.
- Same-user code injection into an already-running signed Sandvisor desktop process. Processes under the same user account share a Windows security context, and Microsoft does not treat same-user process boundaries as a privilege boundary.
- Vulnerabilities in Microsoft Windows, Hyper-V, or the Remote Desktop Protocol itself. Please report those directly to the [Microsoft Security Response Center (MSRC)](https://msrc.microsoft.com).
- Denial-of-service confined to a single sandbox or issues on unsupported Windows versions.

## Response and Disclosure

- **Acknowledgement**: Reports are acknowledged on a best-effort basis within 72 hours.
- **Triage and Fix**: Investigation, severity assessment, and remediation are coordinated privately in the GitHub Security Advisory.
- **Coordinated Disclosure**: Advisories are published once a fixed release is available (typically within 90 days, or earlier for critical host-impacting flaws). With your permission, we will credit you in the advisory and release notes, and request a CVE identifier through GitHub when warranted.

## Verifying Official Releases

Official Sandvisor installers are published exclusively on [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases).

Starting with signed releases (`v1.2.3-rc.1` and later), official releases carry Authenticode digital signatures (`Open Source Developer Hai Lin`) with RFC 3161 timestamps across every shipped PE payload binary (`Sandvisor.App.exe`, `Sandvisor.Service.exe`, `sandvisor-cli.exe`, `Sandvisor.ShellExt.dll`, `e_sqlite3.dll`, `Sandvisor.GuestAgent.exe`, and `hev-socks5-tunnel.exe`) and the standalone installer (`Sandvisor-Setup-<version>-win-x64.exe`), alongside a matching `SHA256SUMS.txt` file; releases that include the Windows 11 sparse-package shell extension also sign `Sandvisor.ShellExt.msix`. Third-party vendor binaries (`wintun.dll`, `winfsp-*.msi`) retain their original vendor signatures. Before injecting `Sandvisor.GuestAgent.exe` or `hev-socks5-tunnel.exe` into an isolated guest VM, the host verifies their Authenticode signature and strips the Authenticode certificate table in memory so host signer metadata is not exposed inside untrusted sandboxes. Verify both the digital signature and the SHA-256 checksum before running a downloaded installer.
