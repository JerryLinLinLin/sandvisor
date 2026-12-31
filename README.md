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
  <a href="#installation"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-winget-en-us-light.svg"><img src="docs/images/download-winget-en-us-dark.svg" height="48" alt="Install with WinGet (Windows Package Manager)"></picture></a>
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
      <p>Watch what untrusted software does as it runs. Built-in detection rules map its behavior to MITRE ATT&amp;CK and keep a live safety score and verdict. Everything stays offline unless you connect your own AI models. For each finding, you can look up the related processes, file changes, registry edits, and network connections in searchable tables or a relationship graph. Optional deep API tracing adds decrypted content and programs found in memory. After shutdown, read the analysis report, review disk changes, and safely extract generated artifacts back to your PC.</p>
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
      <p>Import a Windows 11 ISO once to build reusable software templates sharing one base disk. Use the built-in Software Store to install and update apps via WinGet. Launch them with one click from the Apps page, or from Desktop and Start menu shortcuts that carry a Sandvisor mark. Each launch can use a temporary or persistent sandbox. You can save a snapshot or hibernate a sandbox at any time.</p>
    </td>
  </tr>
</table>

## Comparison

| Feature | Sandvisor | Windows Sandbox | Sandboxie-Plus | Full VM (Hyper-V / VMware) |
| :--- | :---: | :---: | :---: | :---: |
| Hardware-level isolation & security | ✅ | ✅ | ❌ | ✅ |
| Full Windows OS & kernel-mode drivers | ✅ | ⚠️¹ | ❌ | ✅ |
| Works on Windows 11 Home | ✅ | ❌ | ✅ | ⚠️² |
| Launches in seconds | ✅ | ⚠️³ | ✅ | ❌ |
| Auto-clean ephemeral & persistent modes | ✅ | ⚠️⁴ | ✅ | ⚠️⁵ |
| One-click right-click & drag-and-drop launch | ✅ | ❌ | ✅ | ❌ |
| Native desktop windows with isolation borders | ✅ | ❌ | ✅ | ⚠️⁶ |
| Isolated GPU acceleration & multi-GPU selection | ✅ | ⚠️⁷ | ❌ | ⚠️⁸ |
| Real-time behavior monitoring, threat detection & safety score | ✅ | ❌ | ❌ | ❌ |
| Post-shutdown disk change review & safe artifact extraction | ✅ | ❌ | ⚠️⁹ | ❌ |
| Offline / Internet-only / Bridge / Custom networks | ✅ | ⚠️¹⁰ | ⚠️¹¹ | ✅ |
| Host VPN adapter routing & automatic kill switch | ✅ | ❌ | ⚠️¹² | ❌ |
| Per-sandbox shared folders, clipboard & live controls | ✅ | ⚠️¹³ | ⚠️¹⁴ | ⚠️¹⁵ |
| Reusable software templates & shared base OS | ✅ | ❌ | ❌ | ⚠️¹⁶ |
| Built-in Software Store & one-click template app updates | ✅ | ❌ | ❌ | ❌ |
| Disk snapshots & hibernation saved states | ✅ | ❌ | ❌ | ✅ |
| Scriptable CLI, headless runs & AI GUI automation | ✅ | ❌ | ⚠️¹⁷ | ⚠️¹⁸ |

¹ Windows Sandbox runs a stripped-down Windows image missing Microsoft Store and optional system components, and discards all installed drivers and OS changes once closed.<br>
² Hyper-V requires Windows 11 Pro or higher, while third-party hypervisors such as VMware run on Home.<br>
³ Windows Sandbox starts fresh each time, typically taking 5 to 15 seconds.<br>
⁴ Windows Sandbox only supports disposable sessions and discards all changes on close, with no persistent workspace mode.<br>
⁵ Full VMs keep state persistently by default; disposable auto-clean runs require creating and restoring snapshots manually.<br>
⁶ Full VMs open in a separate desktop window by default; individual app windows require extra guest tools and manual setup, without color-coded isolation borders.<br>
⁷ Windows Sandbox provides only a single default virtual graphics switch, without per-sandbox toggles or multi-GPU selection.<br>
⁸ Full VMs typically rely on emulated 3D graphics by default, while using your PC's dedicated GPU requires complex manual setup.<br>
⁹ Sandboxie-Plus lets you browse its sandbox folder and recover user files, without full-system disk change verification.<br>
¹⁰ Windows Sandbox only toggles networking on or off, without isolating your PC and local network while online.<br>
¹¹ Sandboxie-Plus filters connections with rules on your PC's existing network, without an isolated virtual network.<br>
¹² Sandboxie-Plus binds individual apps to a network adapter, which can be bypassed and lacks a system-wide disconnect kill switch.<br>
¹³ Windows Sandbox runs a single disposable session with basic clipboard on/off only (no one-way mode); runtime toggles (Windows 11 24H2+) cover only folder sharing and basic devices, with no live network, VPN, or monitoring controls.<br>
¹⁴ Sandboxie-Plus controls folder and clipboard access through rules on your host OS, without full peripheral and environment isolation.<br>
¹⁵ Full VMs support shared folders and clipboard, while changing network isolation, VPN routing, or device access typically requires manual reconfiguration or a restart.<br>
¹⁶ Full VMs support reusable templates, though base OS images must be prepared and maintained manually.<br>
¹⁷ Sandboxie-Plus provides basic command-line launch flags without headless VM execution, structured JSON output, or built-in GUI automation.<br>
¹⁸ Full VMs expose VM lifecycle commands, while headless execution, file transfer, and GUI or AI automation require third-party guest tooling and manual setup.

## System Requirements

| Component | Requirement |
| :--- | :--- |
| Operating System | Windows 11 x64 (Build 22000 or later; Home, Pro, Enterprise, or Education). Sandvisor can enable Windows Virtual Machine Platform automatically after installation |
| Processor | 64-bit CPU with hardware virtualization (Intel VT-x or AMD-V) enabled in BIOS/UEFI |
| Memory | 8 GB RAM minimum (16 GB or more recommended) |
| Storage | SSD with at least 20 GB of free space |
| Windows 11 ISO | Official Windows 11 multi-edition ISO containing Pro, Enterprise, or Education (x64) for one-time initial setup, including on Windows 11 Home PCs (Home editions inside the ISO omit desktop window streaming components) |

## Installation

Install Sandvisor with [WinGet](https://learn.microsoft.com/windows/package-manager/winget/), or download the standalone installer from [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest) or the [Microsoft Store](https://apps.microsoft.com/detail/xp8bgk9l2r99vn):

```powershell
winget install JerryLinLinLin.Sandvisor
```

Upgrade anytime with `winget upgrade JerryLinLinLin.Sandvisor`, or keep Sandvisor up to date via built-in auto-updates.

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

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)
