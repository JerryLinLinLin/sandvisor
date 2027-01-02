**English** | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md)

<div align="center">

<img src="docs/images/logo.svg" width="104" height="104" alt="Sandvisor">

# Sandvisor

<p>
  A hardware-isolated Windows 11 desktop sandbox that launches in seconds, runs apps as native windows, and monitors behavior in real time.
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/JerryLinLinLin/sandvisor/ci.yml?label=CI" alt="CI"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><img src="https://img.shields.io/github/v/release/JerryLinLinLin/sandvisor?label=release&color=0066CC" alt="Latest Release"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/wiki"><img src="https://img.shields.io/badge/user%20guide-wiki-6F42C1" alt="User Guide"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-github-en-us-light.svg"><img src="docs/images/download-github-en-us-dark.svg" height="48" alt="Download from GitHub Releases"></picture></a>
  &nbsp;
  <a href="https://apps.microsoft.com/detail/xp8bgk9l2r99vn"><picture><source media="(prefers-color-scheme: dark)" srcset="https://get.microsoft.com/images/en-us%20light.svg"><img src="https://get.microsoft.com/images/en-us%20dark.svg" height="48" alt="Download from the Microsoft Store"></picture></a>
  &nbsp;
  <a href="https://github.com/JerryLinLinLin/sandvisor/wiki/Getting-Started#install-sandvisor"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-winget-en-us-light.svg"><img src="docs/images/download-winget-en-us-dark.svg" height="48" alt="Install with WinGet (Windows Package Manager)"></picture></a>
</p>

</div>

## Features

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-context-menu-dark.png">
        <img src="docs/images/feature-context-menu-light.png" alt="Windows 11 File Explorer multi-select Sandvisor context menu, per-item Launch Options dialog, and background launch progress notification">
      </picture>
      <p><strong>Right-Click Multi-Select &amp; Launch Options</strong></p>
      <p>Right-click single or multiple files and folders in Windows 11 File Explorer to run them in an auto-clean or persistent sandbox. In Launch Options, pick isolated copy to give the sandbox its own copy, or read-only sharing to share selected host files and folders directly. You can also enable read-write folder access or send items straight into an existing sandbox.</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-native-windows-dark.png">
        <img src="docs/images/feature-native-windows-light.png" alt="Sandboxed apps running side by side with a host desktop window on Windows 11 with color-coded isolation borders">
      </picture>
      <p><strong>Native Desktop Windows &amp; Multi-Instance Apps</strong></p>
      <p>Sandboxed apps open directly as native windows alongside your regular desktop software. Launch the same program in separate sandboxes to run multiple instances or accounts side by side with isolated data. An AI agent can operate a sandboxed app in the background while you keep working. It does not take your keyboard, mouse, or active window, and you can watch every step live.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="Sandvisor Quick Launch home screen alongside an isolated Windows 11 PowerShell window running a kernel driver with GPU acceleration">
      </picture>
      <p><strong>Full Windows OS, Hardware Isolation &amp; GPU Acceleration</strong></p>
      <p>Drop any app, installer, or folder to run inside a complete, hardware-isolated Windows 11 OS, including on Windows 11 Home PCs. Test both user-mode software and kernel-mode drivers without changing your host system. Background standby launches sandboxes in seconds, with auto-clean or persistent modes and opt-in isolated GPU acceleration.</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-monitor-dark.png">
        <img src="docs/images/feature-behavior-monitor-light.png" alt="Sandvisor Live Analysis page showing the safety score, behavior profile, score timeline, and MITRE ATT&amp;CK techniques of a running sandbox">
      </picture>
      <p><strong>Real-Time Threat Detection &amp; Behavior Monitoring</strong></p>
      <p>Watch what untrusted software does as it runs. Built-in detection rules map its behavior to MITRE ATT&amp;CK and keep a live safety score and verdict. For each finding, you can look up the related processes, file changes, registry edits, and network connections in searchable tables or a relationship graph. Optional deep API tracing adds decrypted content and programs found in memory. After shutdown, read the analysis report, review disk changes, and safely extract generated artifacts back to your PC.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-network-isolation-dark.png">
        <img src="docs/images/feature-network-isolation-light.png" alt="Sandvisor per-sandbox network isolation modes with VPN Tunnel connected to a host VPN adapter">
      </picture>
      <p><strong>Flexible Network, VPN &amp; Data Isolation</strong></p>
      <p>Choose Offline, Internet Only, VPN Tunnel, Local Network Bridge, or Custom NAT per sandbox. Route all traffic through any host VPN adapter with real-time switching and automatic kill-switch blocking on disconnect. Manage shared folders and temporary mounts live with instant unmounting while clipboard and monitoring rules stay isolated per sandbox.</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor reusable software templates and snapshot management">
      </picture>
      <p><strong>Customizable Templates, Software Store &amp; Apps Launcher</strong></p>
      <p>Import a Windows 11 ISO once to build reusable software templates sharing one base disk. Use the built-in Software Store to install and update apps via WinGet, or install any other app by hand in the template's desktop. Launch them with one click from the Apps page, or from Desktop and Start menu shortcuts that carry a Sandvisor mark. Each launch can use a temporary or persistent sandbox. You can save a snapshot or hibernate a sandbox at any time.</p>
    </td>
  </tr>
</table>

## Comparison

### Native windows with virtual machine isolation

| Feature | Sandvisor | Windows Sandbox | Sandboxie-Plus | App Sandbox | Virtual machines (VMware / VirtualBox / Hyper&#8209;V) |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Native app windows on your desktop | ✅ | ❌ | ✅ | ❌ | ⚠️[^vm-windows] |
| Hardware-level isolation | ✅ | ✅ | ❌ | ✅ | ✅ |
| Temporary sandbox ready in seconds | ✅ | ✅ | ✅ | ⚠️[^app-start] | ⚠️[^vm-start] |
| Several copies of an app, each with its own account | ✅ | ❌[^wsb-one] | ✅ | ✅ | ✅ |
| Drop or right-click a file to open it | ✅ | ⚠️[^wsb-open] | ✅ | ⚠️[^vm-open] | ⚠️[^vm-open] |
| Temporary and persistent sandboxes | ✅ | ⚠️[^wsb-keep] | ✅ | ⚠️[^vm-keep] | ⚠️[^vm-keep] |
| Works on Windows 11 Home | ✅ | ❌ | ✅ | ✅ | ⚠️[^vm-home] |
| Complete Windows 11 with kernel driver support | ✅ | ⚠️[^wsb-system] | ❌ | ✅ | ✅ |
| Isolated GPU acceleration with a choice of GPU | ✅ | ⚠️[^wsb-gpu] | ⚠️[^sbie-gpu] | ✅ | ⚠️[^vm-gpu] |
| Software templates with a built-in store | ✅ | ❌ | ⚠️[^sbie-template] | ⚠️[^vm-template] | ⚠️[^vm-template] |
| Snapshots and hibernation | ✅ | ❌ | ⚠️[^sbie-snapshot] | ⚠️[^app-start] | ✅ |
| Command line and AI agent control | ✅ | ⚠️[^wsb-cli] | ⚠️[^sbie-cli] | ✅ | ⚠️[^vm-cli] |
| Internet-only mode that protects your local network | ✅ | ❌ | ⚠️[^sbie-network] | ⚠️[^vm-network] | ⚠️[^vm-network] |
| VPN choice per sandbox with automatic cut-off | ✅ | ❌ | ⚠️[^sbie-network] | ⚠️[^vm-network] | ⚠️[^vm-network] |
| Behavior monitoring and safety score | ✅ | ❌ | ⚠️[^sbie-monitor] | ❌ | ❌ |
| Free and open source, also for business use | ✅ | ⚠️[^wsb-free] | ⚠️[^sbie-free] | ✅ | ⚠️[^vm-free] |

### Checking suspicious files

| Feature | Sandvisor | ANY.RUN (online service) | CAPE Sandbox (own server) |
| :--- | :---: | :---: | :---: |
| Private files without a paid plan | ✅ | ❌[^anyrun] | ✅ |
| Windows 11 without a paid plan | ✅ | ❌[^anyrun] | ✅ |
| No session time limit | ✅ | ❌[^anyrun] | ⚠️[^cape] |
| No server to set up | ✅ | ✅ | ❌[^cape] |
| Live threat detection and safety score | ✅ | ✅ | ⚠️[^cape] |
| App windows on your own desktop | ✅ | ❌ | ❌ |
| Keep the sandbox and continue later | ✅ | ❌[^anyrun] | ❌[^cape] |
| Free and open source, also for business use | ✅ | ❌[^anyrun] | ✅ |

Compared in December 2026, based on the documentation of each product.

## System Requirements

| Component | Requirement |
| :--- | :--- |
| Operating System | Windows 11 x64 (Build 22000 or later; Home, Pro, Enterprise, or Education). Sandvisor can enable Windows Virtual Machine Platform automatically after installation |
| Processor | 64-bit CPU with hardware virtualization (Intel VT-x or AMD-V) enabled in BIOS/UEFI |
| Memory | 8 GB RAM minimum (16 GB or more recommended) |
| Storage | SSD with at least 20 GB of free space |
| Windows 11 ISO | Official Windows 11 multi-edition ISO containing Pro, Enterprise, or Education (x64) for one-time initial setup, including on Windows 11 Home PCs (Home editions inside the ISO omit desktop window streaming components) |

## User Guide

The [User Guide](https://github.com/JerryLinLinLin/sandvisor/wiki) shows how to install Sandvisor and use each feature.

## CLI & AI Agent Skills

`sandvisor` is a command-line tool for scripts and AI agents. It manages sandboxes, snapshots, templates, base images, networking, and settings. It can launch template apps (`app`), run commands without a window (`exec`, `sandbox job`), and copy files in both directions (`cp`). It can also operate app windows and UAC prompts inside sandboxes (`gui`, `gui uac`), read behavior records, and export diagnostics. Every command supports `--json` output and fixed exit codes, and asks for UAC approval when it needs administrator rights. To install the built-in AI agent skill with one click, open **Settings → Integrations**:

```powershell
# Inspect service health and running sandboxes
sandvisor status --json

# Run a command headlessly inside an auto-cleaned ephemeral sandbox (no GUI/RDP required)
sandvisor exec --ephemeral --network air-gapped --json -- whoami /groups

# Start a sandbox in the background and automate GUI apps without stealing host focus or cursor
sandvisor sandbox start Dev-Box --background --json
sandvisor gui snapshot Dev-Box --annotate --screenshot .\ui.png --overwrite --json
sandvisor gui click Dev-Box --ref e12 --snapshot-id snap-1 --json

# Copy files into a sandbox and run an untrusted file with behavior monitoring
sandvisor run --mode ephemeral --network internet-only --monitoring C:\Downloads\sample.exe

# Query behavior telemetry or install the built-in AI agent skill into Claude Code, Antigravity, Gemini CLI, Codex, Copilot, etc.
sandvisor skill show
sandvisor skill install --detected
```

## Documentation

- [Architecture Specification](docs/architecture/README.md): Multi-chapter engineering reference covering virtualization isolation, storage layering, display streaming, opt-in deep API tracing, zero-trust forensics, and behavior detection.
- [Feature Overview](docs/feature-list.md): Complete feature catalog and end-to-end user workflows.
- [Development & Build Guide](DEVELOPMENT.md): Local setup, building from source, running tests, packaging installers, and adding UI languages.

## Contributing

Bug reports, feature proposals, translations, and pull requests are welcome. Read the [Contributing Guide](CONTRIBUTING.md) and [Development & Build Guide](DEVELOPMENT.md) before making changes.

## Code of Conduct

Participation in this project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

To report a security vulnerability privately, see the [Security Policy](SECURITY.md).

## Third-Party Licenses

Third-party open-source components and their license notices are listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

## License

Copyright © 2026 Hai Lin. Sandvisor is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for copyright and attribution details.

## Contributors

<a href="https://github.com/JerryLinLinLin/sandvisor/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=JerryLinLinLin/sandvisor" alt="Sandvisor contributors">
</a>

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)

[^vm-windows]: VirtualBox can show app windows on your desktop, but without colored frames. VMware removed this feature in version 17.6.
[^app-start]: [App Sandbox](https://github.com/jamesstringer90/appsandbox) has snapshots, but no hibernation. It starts up a complete Windows desktop each time.
[^vm-start]: Virtual machines start up a complete Windows, unless you resume a saved state.
[^wsb-one]: Windows Sandbox runs only one sandbox at a time.
[^wsb-open]: In Windows Sandbox, you copy the file in and open it yourself, or write a configuration file first.
[^vm-open]: In App Sandbox and other virtual machines, you copy the file in and open it yourself.
[^wsb-keep]: Windows Sandbox deletes everything when you close it. It has no persistent mode.
[^vm-keep]: App Sandbox and other virtual machines keep everything by default. To return to a clean state, you set up snapshots or similar options yourself.
[^vm-home]: Hyper-V needs Windows 11 Pro or higher. VMware and VirtualBox also run on Home.
[^wsb-system]: Windows Sandbox leaves out the Microsoft Store and optional Windows features. Drivers you install are gone after you close it.
[^wsb-gpu]: Windows Sandbox can only turn graphics acceleration on or off.
[^sbie-gpu]: In Sandboxie-Plus, programs run in your own Windows and use its GPU directly, without isolation.
[^vm-gpu]: Virtual machines give apps a virtual graphics card, which can use your GPU for 3D. Giving an app the GPU itself needs manual setup or is not possible.
[^sbie-template]: Sandboxie-Plus can reset a sandbox to a prepared snapshot, but it has no software store.
[^vm-template]: App Sandbox templates contain only Windows. In templates of other virtual machines, you install and update apps yourself. None of them has a software store.
[^sbie-snapshot]: Sandboxie-Plus can save the files of a sandbox, but not its running programs.
[^wsb-cli]: The Windows Sandbox command line needs Windows 11 24H2 or later and cannot return the output of a program.
[^sbie-cli]: The Sandboxie-Plus command line starts and stops programs. Its AI connection is made for troubleshooting.
[^vm-cli]: Each virtual machine product has its own commands. AI agents need extra tools to operate apps.
[^sbie-network]: Sandboxie-Plus filters connections on your PC's own network. Some programs can bypass the setting that binds them to a VPN adapter.
[^vm-network]: For App Sandbox and other virtual machines, you set up the network, VPN, and firewall rules yourself.
[^sbie-monitor]: Sandboxie-Plus lists raw access records in its Trace Log for troubleshooting. It has no safety score.
[^wsb-free]: Windows Sandbox is included in Windows 11 Pro and higher, but it is not open source.
[^sbie-free]: Sandboxie-Plus requires a paid certificate for business use. Some features also need a certificate.
[^vm-free]: VirtualBox is free and open source. VMware is free, but not open source. Hyper-V is part of Windows 11 Pro.
[^anyrun]: In the free plan of ANY.RUN, every analysis is public, Windows 11 is not available, and a session lasts up to 60 seconds. Business use needs a paid plan, where a session lasts up to 11 or 20 minutes.
[^cape]: You set up CAPE on a Linux server. Each analysis starts from the same snapshot and runs for a set time. The results appear afterwards.
