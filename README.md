<div align="center">

<img src="docs/images/logo.svg" width="104" height="104" alt="Sandvisor">

<h1>Sandvisor</h1>

<p>
  Hardware-virtualized Windows 11 desktop sandboxing with warm standby, seamless native windows, and zero-injection kernel behavior inspection.
</p>

<p>
  <strong>English</strong> | <a href="README.zh-CN.md">简体中文</a> | <a href="README.zh-TW.md">繁體中文</a>
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml"><img src="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><img src="https://img.shields.io/github/v/release/JerryLinLinLin/sandvisor?label=release&color=0066CC" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <img src="https://img.shields.io/badge/runtime-.NET%2010%20Native%20AOT-512BD4" alt="Runtime: .NET 10 Native AOT">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="#features">Features</a> |
  <a href="#comparison">Comparison</a> |
  <a href="#quick-start">Quick Start</a> |
  <a href="#architecture">Architecture</a> |
  <a href="#build-from-source">Build from Source</a>
</p>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
  <img src="docs/images/hero-light.png" alt="Sandvisor main interface showing quick drop-to-sandbox launch, warm standby status, and active isolated sandboxes">
</picture>

</div>

## Features

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="Sandvisor Quick Launch drop well and seamless color-bordered window">
      </picture>
      <p><strong>Instant Hardware-Virtualized Sandboxing</strong></p>
      <p>Drag and drop any executable, installer, archive, document, or folder (or trigger it from the Windows 11 File Explorer context menu) into a Hyper-V HCS micro-VM. Warm Standby keeps a paused low-memory instance at 0% idle CPU for 1 to 2 second launches. Single files stream over <code>HvSocket</code> into an isolated per-sandbox <code>C:\SandvisorIncoming</code> inbox, while guest apps and UAC elevation prompts render on your desktop as color-bordered native RAIL windows.</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-process-tree-dark.png">
        <img src="docs/images/feature-process-tree-light.png" alt="Sandvisor zero-injection kernel behavior process tree">
      </picture>
      <p><strong>Zero-Injection Kernel Behavior Tree</strong></p>
      <p>Tracks complete process hierarchies via kernel-filtered ETW (<code>EnableTraceEx2</code>), Job Objects, and 64-bit <code>ProcessStartKey</code> without injecting DLLs into target processes. Automatically correlates cross-process remote thread injection, PPID spoofing, WMI, Windows Services, Scheduled Tasks, and Shell or MSIX activation, with native guest executable icons and collapsible descendant counts.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-graph-dark.png">
        <img src="docs/images/feature-behavior-graph-light.png" alt="Sandvisor interactive behavior topology graph and detail drawer">
      </picture>
      <p><strong>Interactive Behavior Graph &amp; Forensics</strong></p>
      <p>Maps live process, file, registry persistence, and DNS-resolved network relationships on a collision-aware graph canvas with smooth pan and zoom. Every sandbox writes to its own SQLite WAL telemetry database with configurable storage quotas, supports on-demand full-memory process dumps (<code>MiniDumpWriteDump</code>), and runs read-only sequential VHDX offline diffing with SHA-256 hashing and one-click ZIP artifact export.</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-multi-filter-dark.png">
        <img src="docs/images/feature-multi-filter-light.png" alt="Sandvisor multi-condition AND/OR column filtering in Behavior Inspector">
      </picture>
      <p><strong>Multi-Condition Column Filtering</strong></p>
      <p>Filters telemetry across all six Inspector tabs using column-header popups or a compact global <code>AND</code>/<code>OR</code> query builder with removable chips and presets. Queries execute directly against SQLite through compile-time allowlisted columns, fully parameterized bindings, and automatic byte-unit parsing (<code>KB</code>, <code>MB</code>, <code>GB</code>) across hundreds of thousands of events.</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-isolation-dark.png">
        <img src="docs/images/feature-isolation-light.png" alt="Sandvisor GPU-PV compute settings and 4-tier network isolation controls">
      </picture>
      <p><strong>GPU-PV Acceleration &amp; 4-Tier Network Isolation</strong></p>
      <p>Enables hardware GPU partitioning with H.264 AVC 444 encoding and automatic WARP software fallback. Four HCN and 4-layer kernel WFP modes cover Air-Gapped (no virtual NIC), Internet-Only (blocks host, private LAN, and cross-sandbox traffic before NAT), Custom NAT (allowlist and port mappings), and Transparent Bridge. Edit border color, monitoring, compatible NAT rules, and MountMgr-backed Plan 9 shares live on running ephemeral or persistent sandboxes, with independent clipboard and audio policies.</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor multi-layer VHDX software templates and snapshot management">
      </picture>
      <p><strong>Multi-Layer Software Templates &amp; Persistence</strong></p>
      <p>Imports an official Windows 11 ISO once to build an immutable read-only base VHDX, then layers thin copy-on-write software templates that consume only incremental disk space. Choose auto-clean ephemeral runs (deleted after three-signal process and window tracking confirms exit) or persistent workspaces with read-only snapshots, fast rollback, offline VHDX compaction, and <code>.vmrs</code> hibernation.</p>
    </td>
  </tr>
</table>

## Comparison

| Capability | Sandvisor | Windows Sandbox | Sandboxie-Plus | Hyper-V / VMware VM |
| :--- | :--- | :--- | :--- | :--- |
| Isolation boundary | Hyper-V HCS micro-VM (separate Windows kernel, zero host kernel drivers) | Hyper-V HCS micro-VM (separate Windows kernel) | Host kernel filter driver (`SbieDrv`), shared host kernel | Full hardware VM (separate guest OS and kernel) |
| Boot latency | 1 to 2 s via Warm Standby | 5 to 15 s cold boot | Instant (native host process) | 15 to 45 s cold boot |
| Seamless native windows | Yes (isolated RAIL worker over `HvSocket`, color border, UAC projection) | No (single nested desktop) | Yes (native host windows with border) | Nested desktop |
| Persistence & snapshots | Ephemeral auto-clean and persistent workspaces with snapshots, compaction, and `.vmrs` hibernation | Ephemeral only (state lost on close) | Ephemeral or persistent boxes (no disk snapshots) | Persistent with checkpoints or snapshots |
| Built-in kernel behavior inspector | Zero-injection kernel ETW, process tree, graph, SQLite multi-filter, offline VHDX diff, memory dump | None | Driver/API resource monitor | None (requires guest tools) |
| GPU-PV & network isolation | GPU-PV + 4-tier HCN/WFP isolation (Air-Gapped, Internet-Only, Custom NAT, Bridge) | vGPU + binary network on/off | Host GPU + per-box firewall rules | Manual vSwitch/NAT; manual GPU-PV setup |
| Reusable software templates | Multi-layer read-only VHDX templates sharing one base image | None (re-runs `.wsb` scripts each boot) | Shares host installs; no guest OS templates | Manual linked clones |

## System Requirements

| Component | Requirement |
| :--- | :--- |
| Host OS | Windows 11 x64 (22H2 or later; Home, Pro, Enterprise, or Education) with Virtual Machine Platform or Hyper-V enabled (on Windows 11 Home, `Sandvisor.Service` provisions the local VMMS certificate automatically) |
| Processor | x64 CPU with hardware virtualization (Intel VT-x or AMD-V) and SLAT enabled in BIOS/UEFI |
| Memory | 8 GB RAM minimum (16 GB or more recommended for Warm Standby and concurrent sandboxes) |
| Storage | SSD with at least 20 GB free space for the base image and incremental differencing disks |
| Base Image ISO | Official Windows 11 Pro, Enterprise, or Education x64 ISO for one-time provisioning (Home ISOs omit Remote Desktop Services needed for RAIL windows) |

## Quick Start

1. Download `Sandvisor-Setup-<version>-win-x64.exe` and `SHA256SUMS.txt` from [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest).
2. Run the standalone Native AOT installer. No host .NET runtime is needed; upgrades back up binaries before replacing files and launch the desktop UI de-elevated so File Explorer drag-and-drop works without UIPI blocking.
3. Complete the onboarding steps:
   - Import an official Windows 11 Pro, Enterprise, or Education x64 ISO so Sandvisor builds and locks the read-only base VHDX automatically.
   - Wait for the Warm Standby indicator in the sidebar footer to show Ready (paused at 0% idle CPU).
   - Drop any executable, installer, archive, document, or folder onto the Quick Launch drop well, or right-click it in File Explorer to run isolated.

## Architecture

All seven Sandvisor modules compile with `.NET 10 Native AOT` (`C# 14`, source-generated JSON, and `CsWin32` bindings) and install zero custom host kernel drivers. The standard-user `Avalonia 12` Fluent desktop interface (`Sandvisor.App`) and native CLI launcher (`sandvisor-cli.exe`) communicate with the `LocalSystem` control service (`Sandvisor.Service`) over a SID-verified Named Pipe, while each running sandbox renders its seamless windows inside a dedicated `--rail-worker` process.

Inside every HCS micro-VM, `Sandvisor.GuestAgent` multiplexes RDP RAIL display streams (`127.0.0.1:3389`), control commands, isolated file delivery, MountMgr-registered WinFsp Plan 9 shares, and kernel-filtered ETW telemetry batches over VMBus `HvSocket` (`AF_HYPERV`). Because `HvSocket` operates below TCP/IP, seamless windows, file transfers, and kernel telemetry continue working in completely Air-Gapped sandboxes with no virtual NIC.

| Reference | Scope |
| :--- | :--- |
| [docs/architecture.md](docs/architecture.md) | Full v1.0 specification covering HCS/HCN/WFP isolation, VHDX disk chains, `HvSocket` + RAIL display pipeline, kernel ETW telemetry, and all seven Native AOT modules |
| [docs/feature-list.md](docs/feature-list.md) | Complete 38-feature v1.0 catalog and seven end-to-end user workflows |
| [.claude/skills/sandvisor-upgrade-lifecycle/SKILL.md](.claude/skills/sandvisor-upgrade-lifecycle/SKILL.md) | Versioning rules, non-destructive `state.json` and SQLite schema migrations, parent VHDX immutability, and `GuestAgent` hot-update contract |

## Build from Source

Prerequisites: Windows 11 x64, .NET 10 SDK, PowerShell 7 (`pwsh`), and Visual Studio Build Tools with the **Desktop development with C++** workload (required by the Native AOT linker when building the installer).

```powershell
# Build all projects in Release configuration
dotnet build Sandvisor.slnx -c Release

# Run non-privileged integration and headless Avalonia UI tests
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --filter "Category!=PrivilegedHyperV"

# Package the standalone Native AOT installer and SHA256SUMS.txt
pwsh -File scripts/Build-Installer.ps1 -Version 1.0.0
```

The installer script writes `Sandvisor-Setup-1.0.0-win-x64.exe` and `SHA256SUMS.txt` to `artifacts/installer/`.

## Contributing & License

Contributions are welcome under the [Code of Conduct](CODE_OF_CONDUCT.md). Every pull request must fill out [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md), including the mandatory **AI Assistance Declaration** naming the agent harness or tool and exact model(s) used.

Sandvisor is licensed under the [Apache License 2.0](LICENSE).

<!-- Uncomment after making the repository public:
## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)
-->
