# Sandvisor Privacy Policy

Effective date: December 2026

Sandvisor is an open-source, hardware-isolated Windows desktop sandbox application licensed under the Apache-2.0 License. Protecting your privacy is a core design principle. **Sandvisor does not collect, sell, rent, or transmit personal data, usage telemetry, crash reports, or sandbox contents to Sandvisor maintainers.** You can choose to connect your own AI models for live scoring or reports. In that case, Sandvisor sends structured behavior summaries directly from your PC to the endpoints you configured, with personal information removed. Section 3.6 describes this in full.

## 1. Zero Telemetry and Zero Data Collection

Sandvisor does **not** include analytics SDKs, crash-reporting services, advertising trackers, or account sign-in systems. Unless you explicitly configure your own external AI model endpoint (see Section 3.6), Sandvisor never uploads:

- Your name, email address, Windows account identity, or hardware identifiers.
- Files, installers, documents, or applications you run inside a sandbox.
- Behavior Inspector traces (process, file, registry, or network activity recorded inside a sandbox).
- Usage frequency, feature clicks, error logs, or diagnostic bundles.

Even when you configure external AI endpoints, Sandvisor never uploads raw sandbox files, memory dumps, TLS plaintext, clipboard contents, or host credentials.

## 2. Data Stored Locally on Your PC

All data created or processed by Sandvisor remains exclusively on your local machine:

| Location | Contents | Purpose |
| --- | --- | --- |
| `C:\ProgramData\Sandvisor` *(or your custom storage folder)* | Virtual hard disks (`.vhdx`), saved states (`.vmrs`), and configuration (`state.json`). The Activity Log database (`activity\activity.db`) and the Behavior Inspector databases. Programs captured from sandbox memory (`telemetry\memcaptures\`) and evidence that is kept when monitoring was tampered with (`ForensicHold\`). Icons of template apps (`cache\template-icons\`). Detection rule settings and imported rule packs (`detection\`). AI model profiles and access keys, encrypted with Windows DPAPI in one file per user (`credentials\<SID>.vault.bin`). Diagnostic logs for the whole PC (`logs\service.log`, `setup.log`, guest snapshots) | Runs isolated sandboxes and preserves persistent sandboxes, software templates, snapshots, forensic records, and local activity history. |
| `C:\ProgramData\SandvisorUpdates` | Temporarily staged, Authenticode-verified installer downloads | Applies user-confirmed in-app updates safely. |
| `%LOCALAPPDATA%\Sandvisor` | Diagnostic logs of your user account (`logs\tray.log`, `ui.log`, `rail-worker-*.log`, `cli.log`, `shellext.log`). Update check data (`Updates\updater-state.json`). Icons for notifications (`toast-icon.png`) and sandbox launches (`sandbox-icons\`). Icons and records of the app shortcuts you create (`AppShortcuts\`). Your network proxy choice (`network-proxy.json`). The Software Store catalog and its icons (`Cache\StoreCatalog\`). The read-only WinGet community index (`Cache\WingetIndex\index.db`) and downloaded WinGet package manifests (`Cache\WingetIndex\manifests\`, up to 256 YAML files, kept for 7 days) | Supports per-user desktop UI diagnostics, sandbox overview icons, notification rendering, update checks, and the template Software Store. |

When you click **Export diagnostics** in Settings or run `sandvisor diagnostics export`, Sandvisor creates a local `.zip` archive on your PC. User names, computer names, email addresses, and SIDs are replaced by temporary codes. Sandvisor never uploads that archive anywhere; you choose whether and where to share it.

## 3. Outbound Network Connections

Sandvisor is designed to run locally. The following outbound connections occur only for the specific features or user-initiated actions listed below and are disclosed here in full:

1. **Automatic update checks and background pre-downloads (enabled by default)**:
   - Signed official installations check for updates during the first setup and at regular intervals afterwards. They read public release manifests (`stable.json` or `prerelease.json`) from GitHub Pages (`https://jerrylinlinlin.github.io/sandvisor/updates/`). When a newer version is available, Sandvisor downloads the signed installer from GitHub Releases (`https://github.com/JerryLinLinLin/sandvisor/releases/`). If the manifest does not contain the release notes, Sandvisor reads them from the public GitHub API (`https://api.github.com/repos/JerryLinLinLin/sandvisor/releases/`).
   - These requests are standard HTTPS `GET` requests for public static files and send no user identifiers, machine IDs, or usage telemetry. As with any HTTPS request, GitHub's infrastructure receives your IP address and standard HTTP headers subject to [GitHub's Privacy Statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).
   - You can turn off automatic update checks and background pre-downloads at any time in **Settings → Software Updates**.
2. **Template Software Store and WinGet package index (on demand)**:
   - Sandvisor uses these connections only when you open **Templates → Software Store**, open the details of a package, search WinGet packages, check for template app updates, or install software into a template. All requests are read-only HTTPS requests to:
     - GitHub Pages (`https://jerrylinlinlin.github.io/sandvisor/catalog/v2/`) for the v2 curated catalog manifest and SHA-256-verified 64×64 PNG application icons.
     - Microsoft's WinGet CDN (`https://cdn.winget.microsoft.com/cache/`) for the public WinGet package index (`source2.msix`), which Microsoft signs with Authenticode. Redirects are accepted only to `cdn.winget.microsoft.com` and `winget.azureedge.net`. When you open the details of a package, Sandvisor also downloads its metadata and manifests (`packages/.../versionData.mszyml` and `manifests/...`) and verifies them with SHA-256.
     - A fixed list of Microsoft and GitHub hosts for the WinGet setup packages, which are needed when WinGet is prepared inside a template for the first time. The hosts are `aka.ms`, `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `cdn.winget.microsoft.com`, and `download.microsoft.com`. The packages are signed by Microsoft and must match a known SHA-256 value.
   - When you install or upgrade software in a template, WinGet runs inside the isolated maintenance VM with WinGet telemetry turned off. It downloads the packages you selected directly from the addresses of their publishers.
   - Host-side catalog and index requests fetch only public package metadata and signed Microsoft packages and send no personal data or usage telemetry. Microsoft's CDN is governed by the [Microsoft Privacy Statement](https://privacy.microsoft.com/privacystatement), and third-party package downloads are governed by their respective publishers.
3. **Fallback open-source component download during template creation**:
   - Official Sandvisor installers bundle the open-source WinFsp installer (`winfsp-2.2.26323.msi`) locally.
   - The local service downloads this file from GitHub Releases (`https://github.com/winfsp/winfsp/releases/`) only if the bundled copy is missing or fails SHA-256 verification while a software template is created. The downloaded file must match the same SHA-256 value.
4. **Windows digital signature verification**:
   - Sandvisor verifies Authenticode signatures on update packages, Microsoft WinGet packages, and local components. During this check, Windows may contact the CRL or OCSP server of the Certificate Authority, depending on your Windows system policy. These servers report whether a certificate has been revoked.
   - Signature checks of programs that run inside a sandbox take place offline on the host. They use only the trusted root certificates of your PC and its `LocalMachine\Disallowed` certificate store. They send no CRL or OCSP requests.
5. **User-initiated links and sandbox traffic**:
   - External links in onboarding, Settings, or the Software Store open in your default web browser. Examples are the Microsoft download page for the Windows 11 ISO, the GitHub repository, release notes, and this Privacy Policy. The details of a package can also link to its homepage, license, release notes, installer URL, or `winget-pkgs` manifest page.
   - Programs that you run inside a sandbox can create their own network traffic. This traffic follows the network isolation mode you select: **Offline**, **Internet only**, **VPN tunnel**, **Local network bridge**, or **Custom NAT**.
6. **Optional AI models that you configure (off by default)**:
   - Sandvisor calculates scores and writes report summaries offline with built-in rules. It makes no network calls to AI services unless you set up a remote or local model in **Settings → Behavior Analysis**, under **Live decision model** or **Report LLM**.
   - When you configure a remote Decision Model or Report LLM, the host service (`SandvisorService`) sends structured behavior summaries from your PC to the endpoint you chose. This happens during a sandbox session or at its end. **It also applies to sandboxes in Offline network isolation mode.** The sandbox itself stays offline, but the analysis runs on the host.
   - **What is sent to a configured Decision Model**:
     - **Balanced mode (default, Strict redaction off)**: Sends a structured summary of at most 7 KiB with two parts. The first part is written by the host. It contains rule identifiers, process tree identifiers, severities, ATT&CK technique IDs, counters, risk totals for each kind of behavior, and fixed labels for program types and abilities. It also contains the publisher names of digital signatures that the host verified as valid. The second part holds data from the sandbox and is limited to 4.5 KiB. It contains names of processes in the sandbox, parts of command lines, short pieces of evidence for matched rules, and external network, file, registry, and script activity. Personal information is removed from this data. Angle brackets and control characters are replaced so that the model can always tell this data from instructions. The following details are always removed before sending: host user names, Windows SIDs, host computer names, paths of shared host folders, API keys and tokens, email addresses, cloud metadata endpoints, and private LAN IP addresses.
     - **Strict redaction (optional toggle in Settings → Behavior Analysis)**: Sends only the part written by the host, limited to 4 KiB. Decision Models then receive no file names, file paths, command lines, domains, or evidence from the sandbox.
   - **What is sent to a configured Report LLM**:
     - **Balanced mode (default, Strict redaction off)**: Sends findings, scores, the moments at which the score changed, ATT&CK techniques, summaries of file analysis, and the status of digital signatures. It also sends details about processes and artifacts in the sandbox, with personal information removed. These details are paths inside the sandbox such as `C:\Users\SandvisorUser\...`, command lines shortened to 256 characters, details of findings, and external domains and IP addresses. The following details are always removed before sending: host user names, Windows SIDs, host computer names, paths of shared host folders, API keys and tokens, email addresses, and private LAN IP addresses, except for private addresses that the sandbox tried to reach and Sandvisor blocked.
     - **Strict redaction (optional toggle in Settings → Behavior Analysis)**: Also removes command lines, file paths, details of findings, and remote domains and IP addresses. An upgrade from an earlier version keeps your saved Strict redaction setting.
   - **Never sent to any AI endpoint**: The contents of programs or documents, memory dumps, decrypted TLS content, clipboard contents, or your Windows credentials and saved access keys. Data sent to any third-party AI provider you configure is governed by that provider's privacy policy.

## 4. Deleting Your Data

- **Uninstall**: Uninstalling Sandvisor removes the program files, the background service, registry entries, and all shortcuts, including the app shortcuts it created. It also removes `logs`, `Updates`, and `toast-icon.png` from `%LOCALAPPDATA%\Sandvisor`. Some files in that folder remain until you delete them: the cached Software Store and WinGet data, the cached icons of sandbox launches, and your network proxy choice (`network-proxy.json`). If no sandboxes, templates, or base images were created, silent uninstall also removes the empty `C:\ProgramData\Sandvisor` folder automatically.
- **Full data removal**: Select **Remove sandbox data and base images (C:\ProgramData\Sandvisor)** in the uninstaller (or run `Sandvisor-Setup.exe --uninstall --purge-data`) to remove all local virtual disks, behavior databases, and configuration data.

## 5. Contact

If you have questions about this Privacy Policy or Sandvisor's data handling, please open an issue on the official repository:

- GitHub Issues: [https://github.com/JerryLinLinLin/sandvisor/issues](https://github.com/JerryLinLinLin/sandvisor/issues)
- Source Code: [https://github.com/JerryLinLinLin/sandvisor](https://github.com/JerryLinLinLin/sandvisor)
