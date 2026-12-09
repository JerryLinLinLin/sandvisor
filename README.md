**English** | [简体中文](README.zh-CN.md) | [繁體中文](README.zh-TW.md)

<div align="center">

<img src="docs/images/logo.svg" width="104" height="104" alt="Sandvisor">

# Sandvisor

<p>
  A hardware-isolated Windows 11 desktop sandbox that launches in seconds, runs apps as native windows, and monitors behavior in real time.
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/JerryLinLinLin/sandvisor/ci.yml?label=CI" alt="CI"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><img src="https://img.shields.io/github/v/release/JerryLinLinLin/sandvisor?label=release&color=0066CC" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="#features">Features</a> |
  <a href="#comparison">Comparison</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#documentation">Documentation</a>
</p>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
  <img src="docs/images/hero-light.png" alt="Sandvisor main interface showing drag-and-drop sandbox launch, standby status, and active isolated sandboxes">
</picture>

</div>

## Features

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="Sandvisor drag-and-drop quick launch and native desktop window with colored isolation border">
      </picture>
      <p><strong>Complete Windows Environment &amp; Hardware Isolation</strong></p>
      <p>Drop any app, installer, archive, document, or folder into Sandvisor (or use the File Explorer right-click menu) to run it inside a complete, hardware-isolated Windows 11 environment without installing any driver on your PC. Each sandbox is a full Windows OS that supports both user-mode applications and kernel-mode components, so you can safely test installers, system services, and kernel drivers. Sandboxes start in seconds with low overhead, display apps and UAC prompts as native desktop windows with colored borders, and clean up automatically when closed.</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-monitor-dark.png">
        <img src="docs/images/feature-behavior-monitor-light.png" alt="Sandvisor real-time behavior monitor showing process tree, activity tables, and relationship graph">
      </picture>
      <p><strong>Real-Time Behavior Monitoring &amp; Artifact Extraction</strong></p>
      <p>Watch what untrusted software does as it runs. Inspect live process hierarchies, file changes, registry edits, and network connections in searchable tables or an interactive relationship graph. After shutdown, review disk changes and safely extract generated artifacts back to your PC.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-network-isolation-dark.png">
        <img src="docs/images/feature-network-isolation-light.png" alt="Sandvisor per-sandbox network isolation modes and live settings controls">
      </picture>
      <p><strong>Flexible Network, VPN &amp; Data Isolation</strong></p>
      <p>Choose Offline, Internet Only (blocks access to your PC and local network), Custom NAT rules, or Bridge for each sandbox. You can also pick a host VPN virtual adapter (WireGuard, Clash/Mihomo TUN, Tailscale, OpenVPN, or a corporate VPN) to route all sandbox traffic through it. Connect, switch, or disconnect the VPN in real time; if the VPN drops, sandbox traffic is blocked automatically. Shared folders, clipboard policies, border color, and monitoring stay independent per sandbox and update live without restarting.</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor reusable software templates and snapshot management">
      </picture>
      <p><strong>Highly Customizable Sandboxes, Snapshots &amp; Saved States</strong></p>
      <p>Import a Windows 11 ISO once to create reusable software templates that share one base disk and store only incremental changes. Each sandbox's network, devices, shared folders, CPU, and memory can be customized independently. Run disposable auto-clean sessions for quick checks, or keep persistent sandboxes with snapshots and saved hibernation states so you can roll back changes or resume work at any point.</p>
    </td>
  </tr>
</table>

## Comparison

| Feature | Sandvisor | Windows Sandbox | Sandboxie-Plus | Full VM (Hyper-V / VMware) |
| :--- | :---: | :---: | :---: | :---: |
| Hardware-level isolation & security | ✅ | ✅ | ❌ | ✅ |
| Full Windows OS & kernel-mode drivers | ✅ | ⚠️¹ | ❌ | ✅ |
| Launches in seconds | ✅ | ⚠️² | ✅ | ❌ |
| Native windows on your desktop | ✅ | ❌ | ✅ | ⚠️³ |
| Built-in behavior monitoring & trace graph | ✅ | ❌ | ❌ | ❌ |
| Offline / Internet-only / Custom network modes | ✅ | ⚠️⁴ | ⚠️⁵ | ✅ |
| Host VPN adapter routing & kill switch | ✅ | ❌ | ⚠️⁶ | ❌ |
| Customizable templates, snapshots & saved states | ✅ | ❌ | ⚠️⁷ | ⚠️⁸ |

¹ Windows Sandbox runs a minimal Windows image and discards state on reboot, so drivers or installers that require a restart cannot complete.<br>
² Windows Sandbox starts fresh each time, typically taking 5 to 15 seconds.<br>
³ Full VMs open in a separate desktop window by default; individual app windows require extra guest tools and manual setup.<br>
⁴ Windows Sandbox only toggles networking on or off, without blocking access to your PC or local network.<br>
⁵ Sandboxie-Plus filters connections with per-box firewall rules on your PC's existing network, without an isolated virtual network.<br>
⁶ Sandboxie-Plus binds boxes to a network adapter at the application level, which does not cover software that bypasses standard Windows network APIs.<br>
⁷ Sandboxie-Plus supports per-box settings and persistent boxes, without reusable OS templates, disk snapshots, or saved states.<br>
⁸ Full VMs support snapshots, saved states, and custom hardware, while reusable templates require manual base image setup and ongoing maintenance.

## System Requirements

| Component | Requirement |
| :--- | :--- |
| Operating System | Windows 11 x64 (22H2 or later; Home, Pro, Enterprise, or Education) with Virtual Machine Platform or Hyper-V enabled |
| Processor | 64-bit CPU with hardware virtualization (Intel VT-x or AMD-V) enabled in BIOS/UEFI |
| Memory | 8 GB RAM minimum (16 GB or more recommended) |
| Storage | SSD with at least 20 GB of free space |
| Windows 11 ISO | Official Windows 11 Pro, Enterprise, or Education x64 ISO for one-time initial setup (Home ISOs omit the desktop window streaming components) |

## Quick Start

1. Download the latest installer from [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest).
2. Run the installer (`Sandvisor-Setup-<version>-win-x64.exe`).
3. Follow the built-in onboarding guide to import a Windows 11 ISO and start using sandboxes.

## Documentation

- [Architecture Specification](docs/architecture.md): System design, virtualization isolation, storage layering, display streaming, and behavior monitoring internals.
- [Feature Overview](docs/feature-list.md): Complete feature catalog and end-to-end user workflows.
- [Development & Build Guide](DEVELOPMENT.md): Local setup, building from source, running tests, packaging installers, and adding UI languages.

## Contributing

Bug reports, feature proposals, and pull requests are welcome. Read the [Development & Build Guide](DEVELOPMENT.md) before making changes, and fill out [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) when opening a pull request, including the required declaration of any AI tools and models used.

## Code of Conduct

Participation in this project is governed by the [Code of Conduct](CODE_OF_CONDUCT.md).

## Third-Party Licenses

Third-party open-source components and their license notices are listed in [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt).

## License

Sandvisor is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for copyright and attribution details.

<!-- Uncomment after making the repository public:
## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)
-->
