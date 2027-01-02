[English](README.md) | **简体中文** | [繁體中文](README.zh-TW.md) | [日本語](README.ja.md)

<div align="center">

<img src="docs/images/logo.svg" width="104" height="104" alt="Sandvisor">

# Sandvisor

<p>
  硬件隔离的 Windows 11 桌面沙盒，秒级启动，应用以原生窗口直接呈现在桌面，并内置实时行为监视。
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/JerryLinLinLin/sandvisor/ci.yml?label=CI" alt="CI"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><img src="https://img.shields.io/github/v/release/JerryLinLinLin/sandvisor?label=release&color=0066CC" alt="Latest Release"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/wiki#%E4%B8%AD%E6%96%87"><img src="https://img.shields.io/badge/user%20guide-wiki-6F42C1" alt="User Guide"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-github-zh-cn-light.svg"><img src="docs/images/download-github-zh-cn-dark.svg" height="48" alt="下载自 GitHub Releases"></picture></a>
  &nbsp;
  <a href="https://apps.microsoft.com/detail/xp8bgk9l2r99vn"><picture><source media="(prefers-color-scheme: dark)" srcset="https://get.microsoft.com/images/zh-cn%20light.svg"><img src="https://get.microsoft.com/images/zh-cn%20dark.svg" height="48" alt="从 Microsoft Store 下载"></picture></a>
  &nbsp;
  <a href="https://github.com/JerryLinLinLin/sandvisor/wiki/%E5%AE%89%E8%A3%85%E4%B8%8E%E9%A6%96%E6%AC%A1%E8%AE%BE%E7%BD%AE#%E5%AE%89%E8%A3%85-sandvisor"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-winget-zh-cn-light.svg"><img src="docs/images/download-winget-zh-cn-dark.svg" height="48" alt="通过 WinGet（Windows 程序包管理器）安装"></picture></a>
</p>

</div>

## 核心功能

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-context-menu-dark.png">
        <img src="docs/images/feature-context-menu-light.png" alt="Windows 11 文件资源管理器多选右键 Sandvisor 菜单、逐项启动选项弹窗与后台启动进度通知">
      </picture>
      <p><strong>右键多选与多种运行方式</strong></p>
      <p>在 Windows 11 文件资源管理器中单选或多选文件与文件夹，即可右键送入自动清理或保留数据的沙盒运行。在启动选项里可逐项选择隔离复制，向沙盒传入独立副本，或通过只读共享直接共享选定的本机文件与目录。也可以对指定目录开启读写共享，或将文件直接送入已有沙盒。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-native-windows-dark.png">
        <img src="docs/images/feature-native-windows-light.png" alt="沙盒应用以带彩色隔离边框的原生窗口直接运行在 Windows 11 本机桌面，与本机应用并排共存">
      </picture>
      <p><strong>原生桌面窗口与应用多开</strong></p>
      <p>沙盒内的应用直接以原生窗口运行在本机桌面上，与本机软件并排使用。在多个独立沙盒中同时运行同一款软件，即可实现应用多开与多账号并行，数据互不干扰。AI Agent 可以在后台操作沙盒内的应用，你可以继续正常工作。它不会占用你的键盘、鼠标和当前窗口，每一步操作你都能实时看到。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="Sandvisor 快速启动主界面与运行内核驱动和隔离显卡加速的独立 Windows 11 沙盒窗口">
      </picture>
      <p><strong>完整 Windows、硬件隔离与显卡加速</strong></p>
      <p>拖入任意程序、安装包或文件夹，即可在硬件隔离的完整 Windows 11 系统中运行，同时兼容 Windows 11 家庭版电脑。支持用户态软件与内核驱动测试而不影响本机；借助后台待命实现数秒启动，并可按需切换自动清理或保留数据，以及开启隔离 GPU 硬件加速。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-monitor-dark.png">
        <img src="docs/images/feature-behavior-monitor-light.png" alt="Sandvisor 实时分析页面：运行中沙盒的安全评分、行为画像、评分曲线与 MITRE ATT&amp;CK 技术">
      </picture>
      <p><strong>实时威胁检测与行为监视</strong></p>
      <p>实时追踪不可信软件在运行期间的操作。内置检测规则将行为对应到 MITRE ATT&amp;CK，并持续给出安全评分与结论。每条检测结果都可以在表格或关系图中查到相关的进程、文件改动、注册表修改与网络连接。按需开启深度 API 追踪后，还能查看解密后的内容和内存中的程序。沙盒关闭后可阅读分析报告、复查磁盘变更，并安全提取衍生物回本机。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-network-isolation-dark.png">
        <img src="docs/images/feature-network-isolation-light.png" alt="Sandvisor 单沙盒五种网络隔离模式与连接本机 VPN 网卡的 VPN 隧道设置">
      </picture>
      <p><strong>灵活的网络、VPN 与数据隔离</strong></p>
      <p>为每个沙盒独立配置断网、仅外网、VPN 隧道、局域网桥接或自定义 NAT。可以让全部流量只经过指定的本机 VPN 网卡，运行中可以更换，VPN 断开时沙盒自动断网。共享文件夹可以在运行中随时断开，剪贴板与行为监视也按沙盒分别设置。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor 可复用软件模板与快照管理">
      </picture>
      <p><strong>可定制模板、内置软件商店与应用启动台</strong></p>
      <p>只需导入一次 Windows 11 ISO，即可制作多个可重复使用的软件模板，它们共用同一个基础磁盘。内置软件商店通过 WinGet 一键安装和更新应用，商店里没有的软件也可以在模板桌面中手动安装。你可以从应用页启动这些应用，也可以使用带 Sandvisor 标志的桌面与开始菜单快捷方式。每次启动可以选择临时或持久化沙盒，并可随时保存快照或休眠。</p>
    </td>
  </tr>
</table>

## 方案对比

### 原生窗口体验，虚拟化隔离

| 功能特性 | Sandvisor | Windows Sandbox | Sandboxie-Plus | App Sandbox | 虚拟机（VMware / VirtualBox / Hyper&#8209;V） |
| :--- | :---: | :---: | :---: | :---: | :---: |
| 应用以原生窗口显示在本机桌面 | ✅ | ❌ | ✅ | ❌ | ⚠️[^vm-windows] |
| 硬件级隔离 | ✅ | ✅ | ❌ | ✅ | ✅ |
| 临时沙盒数秒启动 | ✅ | ✅ | ✅ | ⚠️[^app-start] | ⚠️[^vm-start] |
| 应用多开，每份使用独立账号 | ✅ | ❌[^wsb-one] | ✅ | ✅ | ✅ |
| 拖入或右键即可打开文件 | ✅ | ⚠️[^wsb-open] | ✅ | ⚠️[^vm-open] | ⚠️[^vm-open] |
| 可选自动清理或保留数据 | ✅ | ⚠️[^wsb-keep] | ✅ | ⚠️[^vm-keep] | ⚠️[^vm-keep] |
| 支持 Windows 11 家庭版 | ✅ | ❌ | ✅ | ✅ | ⚠️[^vm-home] |
| 完整 Windows 11，支持内核驱动 | ✅ | ⚠️[^wsb-system] | ❌ | ✅ | ✅ |
| 隔离的显卡加速，可选显卡 | ✅ | ⚠️[^wsb-gpu] | ⚠️[^sbie-gpu] | ✅ | ⚠️[^vm-gpu] |
| 软件模板与内置软件商店 | ✅ | ❌ | ⚠️[^sbie-template] | ⚠️[^vm-template] | ⚠️[^vm-template] |
| 快照与休眠 | ✅ | ❌ | ⚠️[^sbie-snapshot] | ⚠️[^app-start] | ✅ |
| 命令行与 AI Agent 操作 | ✅ | ⚠️[^wsb-cli] | ⚠️[^sbie-cli] | ✅ | ⚠️[^vm-cli] |
| 仅外网模式，保护本机局域网 | ✅ | ❌ | ⚠️[^sbie-network] | ⚠️[^vm-network] | ⚠️[^vm-network] |
| 每个沙盒自选 VPN，断开即断网 | ✅ | ❌ | ⚠️[^sbie-network] | ⚠️[^vm-network] | ⚠️[^vm-network] |
| 行为监视与安全评分 | ✅ | ❌ | ⚠️[^sbie-monitor] | ❌ | ❌ |
| 免费开源，可商用 | ✅ | ⚠️[^wsb-free] | ⚠️[^sbie-free] | ✅ | ⚠️[^vm-free] |

### 检查可疑文件

| 功能特性 | Sandvisor | ANY.RUN（在线服务） | CAPE Sandbox（自建服务器） |
| :--- | :---: | :---: | :---: |
| 无需付费版，文件也不公开 | ✅ | ❌[^anyrun] | ✅ |
| 无需付费版，也能用 Windows 11 | ✅ | ❌[^anyrun] | ✅ |
| 运行时间不受限制 | ✅ | ❌[^anyrun] | ⚠️[^cape] |
| 无需搭建服务器 | ✅ | ✅ | ❌[^cape] |
| 实时威胁检测与安全评分 | ✅ | ✅ | ⚠️[^cape] |
| 应用窗口直接显示在本机桌面 | ✅ | ❌ | ❌ |
| 保留沙盒，下次继续使用 | ✅ | ❌[^anyrun] | ❌[^cape] |
| 免费开源，可商用 | ✅ | ❌[^anyrun] | ✅ |

对比时间为 2026 年 12 月，依据各产品的官方文档。

## 系统要求

| 项目 | 要求 |
| :--- | :--- |
| 操作系统 | Windows 11 x64（版本 22000 及以上；家庭版、专业版、企业版、教育版均可）。安装后可在应用内一键启用 Windows 虚拟机平台，无需提前手动配置 |
| 处理器 | 支持硬件虚拟化（Intel VT-x 或 AMD-V）并在 BIOS/UEFI 中启用的 64 位处理器 |
| 内存 | 最低 8 GB（推荐 16 GB 及以上） |
| 存储空间 | 固态硬盘，至少预留 20 GB 可用空间 |
| Windows 11 ISO | 微软官方 Windows 11 多版本 x64 ISO（内含专业版、企业版或教育版），仅首次初始化需要。即使当前电脑为 Windows 11 家庭版，也请使用含专业版的官方多版本 ISO（家庭版镜像不包含桌面窗口串流所需组件） |

## 用户指南

安装步骤和各项功能的用法，请参阅 [用户指南](https://github.com/JerryLinLinLin/sandvisor/wiki#%E4%B8%AD%E6%96%87)。

## 命令行与 AI Agent Skills

`sandvisor` 是供脚本与 AI Agent 使用的命令行工具，可以管理沙盒、快照、模板、基础镜像、网络与设置。它可以启动模板中的应用（`app`），不打开窗口直接执行命令（`exec`、`sandbox job`），并双向复制文件（`cp`）。它还可以操作沙盒内的应用窗口与 UAC 提示（`gui`、`gui uac`），读取行为记录，并导出诊断信息。所有命令都支持 `--json` 输出与固定的退出码，需要管理员权限时会请求 UAC 授权。内置的 AI Agent 技能可以在 **设置 → 集成** 中一键安装：

```powershell
# 查看服务状态与运行中的沙盒
sandvisor status --json

# 在自动清理的临时沙盒中无界面直接执行命令（无需 GUI/RDP）
sandvisor exec --ephemeral --network air-gapped --json -- whoami /groups

# 在后台启动沙盒并操作其中的应用窗口（过程实时可见，不占用本机的当前窗口与鼠标）
sandvisor sandbox start Dev-Box --background --json
sandvisor gui snapshot Dev-Box --annotate --screenshot .\ui.png --overwrite --json
sandvisor gui click Dev-Box --ref e12 --snapshot-id snap-1 --json

# 在仅外网隔离的临时沙盒中运行文件并开启行为监控
sandvisor run --mode ephemeral --network internet-only --monitoring C:\Downloads\sample.exe

# 输出内置 AI Agent 技能文档，或一键安装到 Claude Code / Antigravity / Gemini CLI / Codex / Copilot 等环境
sandvisor skill show
sandvisor skill install --detected
```

## 相关文档

- [技术架构说明](docs/architecture/README.zh-CN.md)：多章节工程架构文档，涵盖虚拟化隔离、磁盘分层、窗口显示、可选深度 API 追踪、零信任取证与行为检测。
- [功能全景清单](docs/feature-list.zh-CN.md)：查看全部功能列表与典型使用场景。
- [开发与构建指南](DEVELOPMENT.zh-CN.md)：了解本地环境配置、从源码构建、运行测试、打包安装包及新增界面语言。

## 参与贡献

欢迎提交问题反馈、功能建议、界面翻译与 Pull Request。开始开发前请阅读 [贡献指南](CONTRIBUTING.md) 与 [开发与构建指南](DEVELOPMENT.zh-CN.md)。

## 行为准则

参与本项目请遵守 [行为准则](CODE_OF_CONDUCT.md)。

## 安全策略

如需私密报告安全漏洞，请参阅 [安全策略](SECURITY.md)。

## 第三方开源许可

本项目使用的第三方开源组件及其许可声明详见 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)。

## 开源协议

Copyright © 2026 Hai Lin。Sandvisor 基于 [Apache License 2.0](LICENSE) 协议开源。版权与归属说明请参阅 [NOTICE](NOTICE)。

## 贡献者

<a href="https://github.com/JerryLinLinLin/sandvisor/graphs/contributors">
  <img src="https://contrib.rocks/image?repo=JerryLinLinLin/sandvisor" alt="Sandvisor contributors">
</a>

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)

[^vm-windows]: VirtualBox 可以把应用窗口显示在本机桌面，但没有彩色边框。VMware 已在 17.6 版移除这项功能。
[^app-start]: [App Sandbox](https://github.com/jamesstringer90/appsandbox) 有快照，但没有休眠，每次都要完整启动 Windows 桌面。
[^vm-start]: 虚拟机需要完整启动 Windows，除非恢复之前保存的状态。
[^wsb-one]: Windows Sandbox 同一时间只能运行一个沙盒。
[^wsb-open]: 使用 Windows Sandbox 时，需要自己复制文件并打开，或者提前写好配置文件。
[^vm-open]: 使用 App Sandbox 和其他虚拟机时，需要自己复制文件并打开。
[^wsb-keep]: Windows Sandbox 关闭后，所有内容都会删除，没有保留数据的模式。
[^vm-keep]: App Sandbox 和其他虚拟机默认保留所有内容。想恢复到干净状态，需要自己设置快照或类似选项。
[^vm-home]: Hyper-V 需要 Windows 11 专业版或更高版本。VMware 和 VirtualBox 也能在家庭版上运行。
[^wsb-system]: Windows Sandbox 不含 Microsoft Store 和 Windows 可选功能。关闭后，已安装的驱动也会一并删除。
[^wsb-gpu]: Windows Sandbox 的显卡加速只能开启或关闭。
[^sbie-gpu]: Sandboxie-Plus 中的程序运行在本机 Windows 上，直接使用本机显卡，没有隔离。
[^vm-gpu]: 虚拟机为应用提供虚拟显卡，它可以借用本机显卡处理 3D 画面。想让应用直接使用本机显卡，需要手动设置，或者无法实现。
[^sbie-template]: Sandboxie-Plus 可以把沙盒恢复到准备好的快照，但没有软件商店。
[^vm-template]: App Sandbox 的模板只包含 Windows。其他虚拟机需要自己在模板中安装并更新应用。它们都没有软件商店。
[^sbie-snapshot]: Sandboxie-Plus 可以保存沙盒中的文件，但不能保存正在运行的程序。
[^wsb-cli]: Windows Sandbox 的命令行需要 Windows 11 24H2 或更高版本，并且无法返回程序的输出内容。
[^sbie-cli]: Sandboxie-Plus 的命令行用于启动和停止程序，AI 连接功能用于排查问题。
[^vm-cli]: 每款虚拟机的命令各不相同。AI Agent 需要额外工具才能操作应用。
[^sbie-network]: Sandboxie-Plus 在本机现有网络上过滤连接。部分程序可以绕过绑定 VPN 网卡的设置。
[^vm-network]: App Sandbox 和其他虚拟机的网络、VPN 和防火墙规则都需要自己设置。
[^sbie-monitor]: Sandboxie-Plus 的跟踪日志列出原始访问记录，用于排查问题，没有安全评分。
[^wsb-free]: Windows Sandbox 包含在 Windows 11 专业版及更高版本中，但不开源。
[^sbie-free]: Sandboxie-Plus 用于商业用途时，需要购买证书。部分功能也需要证书。
[^vm-free]: VirtualBox 免费开源。VMware 免费但不开源。Hyper-V 包含在 Windows 11 专业版中。
[^anyrun]: ANY.RUN 免费版的所有分析都会公开，不提供 Windows 11，每次最长运行 60 秒。商业用途需要付费版，付费版每次最长运行 11 或 20 分钟。
[^cape]: CAPE 需要自己在 Linux 服务器上搭建。每次分析都从同一个快照开始，按设定的时间运行，结束后才显示结果。
