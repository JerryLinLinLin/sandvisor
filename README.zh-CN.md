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
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-github-zh-cn-light.svg"><img src="docs/images/download-github-zh-cn-dark.svg" height="48" alt="下载自 GitHub Releases"></picture></a>
  &nbsp;
  <a href="https://apps.microsoft.com/detail/xp8bgk9l2r99vn"><picture><source media="(prefers-color-scheme: dark)" srcset="https://get.microsoft.com/images/zh-cn%20light.svg"><img src="https://get.microsoft.com/images/zh-cn%20dark.svg" height="48" alt="从 Microsoft Store 下载"></picture></a>
  &nbsp;
  <a href="#安装"><picture><source media="(prefers-color-scheme: dark)" srcset="docs/images/download-winget-zh-cn-light.svg"><img src="docs/images/download-winget-zh-cn-dark.svg" height="48" alt="通过 WinGet（Windows 程序包管理器）安装"></picture></a>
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
      <p>沙盒内的应用直接以原生窗口运行在本机桌面上，与本机软件并排使用。在多个独立沙盒中同时运行同一款软件，即可实现应用多开与多账号并行，数据互不干扰。当外部 AI Agent 在后台操控沙盒内的应用界面时，你可以继续在本机前台正常办公而不被抢占焦点或键鼠，同时实时看到沙盒窗口中的每一步操作。</p>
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
        <img src="docs/images/feature-behavior-monitor-light.png" alt="Sandvisor 实时行为监视界面：进程层级树、事件表格与交互式关系图谱">
      </picture>
      <p><strong>实时行为监视与衍生物提取</strong></p>
      <p>实时追踪不可信软件在运行期间的全部操作。通过可筛选表格与交互式关系图谱，直观查看进程层级、文件改动、注册表修改、网络连接，以及按需开启的深度 API 追踪（明文预览、内存载荷捕获与安全信号联动）；沙盒关闭后可复查磁盘变更，安全提取衍生物回本机。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-network-isolation-dark.png">
        <img src="docs/images/feature-network-isolation-light.png" alt="Sandvisor 单沙盒五种网络隔离模式与连接本机 VPN 网卡的 VPN 隧道设置">
      </picture>
      <p><strong>灵活的网络、VPN 与数据隔离</strong></p>
      <p>为每个沙盒独立配置断网、仅外网、VPN 隧道、局域网桥接或自定义 NAT。支持指定本机 VPN 虚拟网卡转发全量流量，运行中实时切换，断线自动阻断；共享目录与临时挂载支持运行中即时卸载，剪贴板与监视策略均按沙盒独立生效。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor 可复用软件模板与快照管理">
      </picture>
      <p><strong>可定制模板、内置软件商店与应用启动台</strong></p>
      <p>导入一次 Windows 11 ISO 即可基于同一基础磁盘构建可复用软件模板，通过内置软件商店借助 WinGet 一键安装、查看和更新应用，并在应用页或带 Sandvisor 角标的桌面与开始菜单快捷方式中一键以临时或永久沙盒启动，同时随时保存快照或休眠状态。</p>
    </td>
  </tr>
</table>

## 方案对比

| 功能特性 | Sandvisor | Windows Sandbox | Sandboxie-Plus | 传统虚拟机（Hyper-V / VMware） |
| :--- | :---: | :---: | :---: | :---: |
| 硬件级隔离与安全性 | ✅ | ✅ | ❌ | ✅ |
| 完整 Windows 环境与内核驱动支持 | ✅ | ⚠️¹ | ❌ | ✅ |
| 支持 Windows 11 家庭版 | ✅ | ❌ | ✅ | ⚠️² |
| 秒级启动 | ✅ | ⚠️³ | ✅ | ❌ |
| 用完自动清理与持久化工作区双模式 | ✅ | ⚠️⁴ | ✅ | ⚠️⁵ |
| 右键菜单与拖放一键启动 | ✅ | ❌ | ✅ | ❌ |
| 带隔离边框的原生桌面窗口 | ✅ | ❌ | ✅ | ⚠️⁶ |
| 隔离 GPU 硬件加速与多显卡选择 | ✅ | ⚠️⁷ | ❌ | ⚠️⁸ |
| 实时行为监视与交互式关系图谱 | ✅ | ❌ | ❌ | ❌ |
| 关机磁盘变更核验与安全衍生物提取 | ✅ | ❌ | ⚠️⁹ | ❌ |
| 断网 / 仅外网 / 局域网桥接 / 自定义网络 | ✅ | ⚠️¹⁰ | ⚠️¹¹ | ✅ |
| 指定本机 VPN 网卡转发与断线阻断 | ✅ | ❌ | ⚠️¹² | ❌ |
| 单沙盒共享目录、剪贴板与运行中实时调整 | ✅ | ⚠️¹³ | ⚠️¹⁴ | ⚠️¹⁵ |
| 可复用软件模板与共享基础系统 | ✅ | ❌ | ❌ | ⚠️¹⁶ |
| 模板内置软件商店与一键应用更新 | ✅ | ❌ | ❌ | ❌ |
| 磁盘快照与休眠状态保存 | ✅ | ❌ | ❌ | ✅ |
| 脚本化 CLI、无头执行与 AI 图形界面自动化 | ✅ | ❌ | ⚠️¹⁷ | ⚠️¹⁸ |

¹ Windows Sandbox 运行精简版系统镜像，缺少 Microsoft Store 与多项系统可选组件，且关闭后所有已安装的驱动与系统改动都会清空。<br>
² Hyper-V 仅支持 Windows 11 专业版及以上版本，VMware 等第三方虚拟机支持家庭版。<br>
³ Windows Sandbox 每次都需要全新冷启动，通常耗时 5 至 15 秒。<br>
⁴ Windows Sandbox 仅支持一次性运行，关闭后所有改动都会清空，无法长期保留工作区。<br>
⁵ 传统虚拟机默认长期保留数据，想要用完即清需要每次手动创建并恢复快照。<br>
⁶ 传统虚拟机默认在独立桌面窗口中运行，实现单应用原生窗口需要额外安装增强工具并手动配置，且不提供醒目的隔离色边框。<br>
⁷ Windows Sandbox 仅提供单一默认显卡开关，不支持按沙盒按需切换或选择多显卡设备。<br>
⁸ 传统虚拟机默认多采用模拟 3D 加速，调用本机独立显卡通常需要繁琐的手动配置。<br>
⁹ Sandboxie-Plus 支持查看沙盒目录并取回部分用户文件，但不提供完整的系统级磁盘变更核验。<br>
¹⁰ Windows Sandbox 只能整体开关网络，无法在允许上网的同时隔离本机与局域网。<br>
¹¹ Sandboxie-Plus 在本机现有网络上按规则过滤连接，不提供独立的隔离网络环境。<br>
¹² Sandboxie-Plus 仅在单个应用层面绑定网卡，绕过常规网络方式的程序仍可能泄露，且缺少整机级断线阻断。<br>
¹³ Windows Sandbox 仅支持单一临时会话且剪贴板仅能整体开关（无单向隔离）；运行中调整（仅限 Windows 11 24H2 及以上）也仅覆盖基础共享目录与音视频，不支持实时调整网络、VPN 与监控策略。<br>
¹⁴ Sandboxie-Plus 基于本机文件与访问规则控制目录和剪贴板，缺少完整的独立外设与环境隔离。<br>
¹⁵ 传统虚拟机支持共享目录与剪贴板，但切换网络隔离、VPN 转发或外设权限通常需要重新配置甚至重启。<br>
¹⁶ 传统虚拟机支持自建模板，但需要手动维护基础系统镜像并逐个管理更新。<br>
¹⁷ Sandboxie-Plus 仅提供基础命令行启动参数，不包含无头虚拟机命令执行、结构化 JSON 输出或内置图形界面自动化。<br>
¹⁸ 传统虚拟机提供基础生命周期管理命令，但无头脚本执行、双向文件传输以及图形界面或 AI 自动化需要借助第三方工具并手动配置。

## 系统要求

| 项目 | 要求 |
| :--- | :--- |
| 操作系统 | Windows 11 x64（版本 22000 及以上；家庭版、专业版、企业版、教育版均可）。安装后可在应用内一键启用 Windows 虚拟机平台，无需提前手动配置 |
| 处理器 | 支持硬件虚拟化（Intel VT-x 或 AMD-V）并在 BIOS/UEFI 中启用的 64 位处理器 |
| 内存 | 最低 8 GB（推荐 16 GB 及以上） |
| 存储空间 | 固态硬盘，至少预留 20 GB 可用空间 |
| Windows 11 ISO | 微软官方 Windows 11 多版本 x64 ISO（内含专业版、企业版或教育版），仅首次初始化需要。即使当前电脑为 Windows 11 家庭版，也请使用含专业版的官方多版本 ISO（家庭版镜像不包含桌面窗口串流所需组件） |

## 安装

使用 [WinGet](https://learn.microsoft.com/windows/package-manager/winget/) 一键安装 Sandvisor，或从 [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest) / [Microsoft Store](https://apps.microsoft.com/detail/xp8bgk9l2r99vn) 下载独立安装包：

```powershell
winget install JerryLinLinLin.Sandvisor
```

后续可通过 `winget upgrade JerryLinLinLin.Sandvisor` 升级，或使用应用内置自动更新保持最新版。

## 命令行与 AI Agent Skills

`sandvisor` 提供面向脚本与 AI Agent 的 Native AOT 命令行工具，覆盖沙盒、模板应用启动（`app`）、无界面命令执行（`exec`、`sandbox job`）、双向文件传输（`cp`）、多沙盒图形界面与客机 UAC 自动化（`gui`、`gui uac`）、快照、网络策略、行为遥测、模板、基础镜像、系统设置与诊断导出。全部命令支持结构化 `--json` 输出、标准退出码与 Windows UAC 权限对齐，也可以直接在桌面端 **设置 → 集成** 一键安装内置 AI Agent 技能：

```powershell
# 查看服务状态与运行中的沙盒
sandvisor status --json

# 在自动清理的临时沙盒中无界面直接执行命令（无需 GUI/RDP）
sandvisor exec --ephemeral --network air-gapped --json -- whoami /groups

# 在后台静默启动沙盒并自动化操作图形界面应用（原生无缝窗口实时可见，不抢占本机焦点与鼠标）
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

- [技术架构说明](docs/architecture/README.zh-CN.md)：多章节工程架构文档，涵盖虚拟化隔离、磁盘分层、窗口显示、可选深度 API 追踪与零信任取证。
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

## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)
