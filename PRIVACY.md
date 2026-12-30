# Sandvisor Privacy Policy

Effective date: December 2026

Sandvisor is an open-source, hardware-isolated Windows desktop sandbox application licensed under the Apache-2.0 License. Protecting your privacy is a core design principle: **Sandvisor does not collect, sell, rent, or transmit personal data, usage telemetry, crash reports, or sandbox contents to Sandvisor maintainers.** If you explicitly configure your own remote AI model endpoints for optional live scoring or report generation, Sandvisor sends only structured, redacted behavior summaries directly from the host to the endpoints you configured (disclosed in full in Section 3.6).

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
| `C:\ProgramData\Sandvisor` *(or your custom storage folder)* | Virtual hard disks (`.vhdx`), saved states (`.vmrs`), configuration (`state.json`), persistent Activity Log database (`activity\activity.db`), Behavior Inspector SQLite databases, reconstructed in-memory captures (`telemetry\memcaptures\`), tamper-triggered forensic hold archives (`ForensicHold\`), extracted template app icons (`cache\template-icons\`), and machine-wide diagnostic logs (`logs\service.log`, `setup.log`, guest snapshots) | Runs isolated sandboxes and preserves persistent sandboxes, software templates, snapshots, forensic records, and local activity history. |
| `C:\ProgramData\SandvisorUpdates` | Temporarily staged, Authenticode-verified installer downloads | Applies user-confirmed in-app updates safely. |
| `%LOCALAPPDATA%\Sandvisor` | Per-user diagnostic logs (`logs\tray.log`, `ui.log`, `rail-worker-*.log`, `cli.log`, `shellext.log`), update check metadata (`Updates\updater-state.json`), notification icon cache (`toast-icon.png`), cached sandbox launch icons (`sandbox-icons\`), Software Store catalog and verified icon caches (`Cache\StoreCatalog\`), and the read-only WinGet community index (`Cache\WingetIndex\index.db`) plus bounded on-demand cached WinGet package manifests (`Cache\WingetIndex\manifests\`, up to 256 YAML files, 7-day TTL) | Supports per-user desktop UI diagnostics, sandbox overview icons, notification rendering, update checks, and the template Software Store. |

When you click **Export diagnostics** in Settings (or run `sandvisor diagnostics export`), Sandvisor creates a local `.zip` archive on your PC with personal usernames, hostnames, emails, and SIDs replaced by ephemeral pseudonyms. Sandvisor never uploads that archive anywhere; you choose whether and where to share it.

## 3. Outbound Network Connections

Sandvisor is designed to run locally. The following outbound connections occur only for the specific features or user-initiated actions listed below and are disclosed here in full:

1. **Automatic update checks and background pre-downloads (enabled by default)**:
   - On signed official installations, Sandvisor checks for updates on first-run onboarding and periodically thereafter by fetching public static release manifests (`stable.json` or `prerelease.json`) from GitHub Pages (`https://jerrylinlinlin.github.io/sandvisor/updates/`). When a newer version is available, it downloads the signed installer from GitHub Releases (`https://github.com/JerryLinLinLin/sandvisor/releases/`).
   - These requests are standard HTTPS `GET` requests for public static files and send no user identifiers, machine IDs, or usage telemetry. As with any HTTPS request, GitHub's infrastructure receives your IP address and standard HTTP headers subject to [GitHub's Privacy Statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement).
   - You can turn off automatic update checks and background pre-downloads at any time in **Settings → Software Updates**.
2. **Template Software Store and WinGet package index (on demand)**:
   - Only when you open **Templates → Software Store**, open a package detail drawer, search WinGet packages, check for template app updates, or install software into a template does Sandvisor make read-only HTTPS requests to:
     - GitHub Pages (`https://jerrylinlinlin.github.io/sandvisor/catalog/v2/`) for the v2 curated catalog manifest and SHA-256-verified 64×64 PNG application icons.
     - Microsoft's WinGet CDN (`https://cdn.winget.microsoft.com/cache/`, with redirects restricted to `cdn.winget.microsoft.com` and `winget.azureedge.net`) for Microsoft's Authenticode-signed public WinGet package index (`source2.msix`) and, when opening a package detail drawer in the Software Store, on-demand SHA-256-verified package metadata and manifests (`packages/.../versionData.mszyml` and `manifests/...`).
     - Allowlisted Microsoft and GitHub release hosts (`aka.ms`, `github.com`, `objects.githubusercontent.com`, `release-assets.githubusercontent.com`, `cdn.winget.microsoft.com`, `download.microsoft.com`) to fetch SHA-256-pinned, Microsoft-signed WinGet bootstrap packages when preparing WinGet inside a template for the first time.
   - When you apply software installs or upgrades to a template, WinGet runs inside the isolated maintenance VM (with WinGet telemetry disabled) and downloads your selected third-party packages directly from their upstream software publisher download URLs.
   - Host-side catalog and index requests fetch only public package metadata and signed Microsoft packages and send no personal data or usage telemetry. Microsoft's CDN is governed by the [Microsoft Privacy Statement](https://privacy.microsoft.com/privacystatement), and third-party package downloads are governed by their respective publishers.
3. **Fallback open-source component download during template creation**:
   - Official Sandvisor installers bundle the open-source WinFsp installer (`winfsp-2.2.26323.msi`) locally.
   - Only if the bundled installer is missing or fails SHA-256 verification when creating a software template will the local service download that exact SHA-256-pinned file from GitHub Releases (`https://github.com/winfsp/winfsp/releases/`).
4. **Windows digital signature verification**:
   - When Sandvisor verifies Authenticode digital signatures on downloaded update packages, Microsoft WinGet packages, or local components, Windows CryptoAPI may contact the signing Certificate Authority's CRL or OCSP responder according to your Windows system policy.
   - Behavioral Authenticode verification of sandboxed executables runs exclusively on the host against local Windows trusted root stores and the host `LocalMachine\Disallowed` certificate store in offline mode (no outbound CRL/OCSP requests are issued per sandbox process).
5. **User-initiated links and sandbox traffic**:
   - Clicking external links in onboarding, Settings, or the Software Store package detail drawer (such as the official Microsoft Windows 11 ISO download page, the GitHub repository, release notes, this Privacy Policy, or a package's homepage, license, release notes, installer URL, or `winget-pkgs` manifest page) opens your default web browser to that URL.
   - Network traffic generated by programs you choose to run inside a sandbox follows the network isolation mode you select (**Offline**, **Internet only**, **VPN tunnel**, **Local network bridge**, or **Custom NAT**).
6. **Optional user-configured AI decision and analysis model endpoints (disabled by default; built-in offline baseline used unless configured)**:
   - Sandvisor ships with an offline deterministic scoring engine and offline summary generator and makes zero AI network calls unless you explicitly configure a remote or local model profile in **Settings → Behavior Detection → AI Models**.
   - When you configure a remote Decision Model or Analysis Model, the host service (`SandvisorService`) sends structured behavior summaries directly from your host PC to your chosen endpoint during or at the end of a sandbox session — **including for sandboxes running in Offline network isolation mode**, because the sandbox VM remains air-gapped while host-side analysis runs on the host.
   - **What is sent to a configured Decision Model**:
     - **Balanced mode (default, Strict redaction off)**: Sends a two-zone structured summary (capped at 7 KiB total): (1) a host-authored ground-truth zone containing rule identifiers, cluster IDs, severities, ATT&CK technique IDs, numeric counters, per-axis risk totals, CA-verified digital signature publisher names (only when cryptographically valid), and fixed classification/static-capability tags; plus (2) a bounded, redacted untrusted-context zone (capped at 4.5 KiB) containing redacted in-sandbox process names and command-line snippets, rule evidence snippets, and sanitized external network/file/registry/script activity, with angle brackets and control characters neutralized so guest data cannot escape the untrusted data block. Host usernames, Windows SIDs, host computer names, mapped host shared-folder prefixes, API keys/tokens, email addresses, cloud metadata endpoints, and private LAN IP addresses are always automatically stripped before transmission.
     - **Strict redaction (optional toggle in AI Models)**: Sends the host-authored ground-truth zone only (capped at 4 KiB). Zero in-sandbox filenames, file paths, command lines, domains, or evidence snippets are sent to Decision Models.
   - **What is sent to a configured Analysis Model**:
     - **Balanced mode (default, Strict redaction off)**: Sends structured findings, scores, turning-point slices, ATT&CK hits, static capability summaries, digital signature status, and redacted in-sandbox process/artifact context (in-sandbox paths such as `C:\Users\SandvisorUser\...`, single-line command lines truncated to 256 characters, finding details, and external domains/IPs) so reports remain accurate and actionable. Host usernames, Windows SIDs, host computer names, mapped host shared-folder prefixes, API keys/tokens, email addresses, and non-blocked private LAN IP addresses are always automatically stripped before transmission.
     - **Strict redaction (optional toggle in AI Models)**: Additionally hides in-sandbox command lines, file paths, finding details, and remote domains/IPs. Existing installations upgraded from earlier versions keep their previously saved Strict redaction preference unchanged.
   - **Never sent to any AI endpoint**: Raw executable/document bytes, memory dumps, decrypted TLS plaintext, clipboard contents, or your Windows credentials/vault secrets. Data sent to any third-party AI provider you configure is governed by that provider's privacy policy.

## 4. Deleting Your Data

- **Uninstall**: Uninstalling Sandvisor removes application binaries, the background service, registry entries, shortcuts, and per-user logs, update state, and notification icon files (`logs`, `Updates`, `toast-icon.png`) in `%LOCALAPPDATA%\Sandvisor`, while cached Software Store, WinGet index, and sandbox launch icon caches remain unless removed manually. If no sandboxes, templates, or base images were created, silent uninstall also removes the empty `C:\ProgramData\Sandvisor` folder automatically.
- **Full data removal**: Select **Remove sandbox data and base images (C:\ProgramData\Sandvisor)** in the uninstaller (or run `Sandvisor-Setup.exe --uninstall --purge-data`) to remove all local virtual disks, behavior databases, and configuration data.

## 5. Contact

If you have questions about this Privacy Policy or Sandvisor's data handling, please open an issue on the official repository:

- GitHub Issues: [https://github.com/JerryLinLinLin/sandvisor/issues](https://github.com/JerryLinLinLin/sandvisor/issues)
- Source Code: [https://github.com/JerryLinLinLin/sandvisor](https://github.com/JerryLinLinLin/sandvisor)
