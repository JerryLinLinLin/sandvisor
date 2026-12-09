[English](README.md) | **简体中文** | [繁體中文](README.zh-TW.md)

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
  <a href="#核心功能">核心功能</a> |
  <a href="#方案对比">方案对比</a> |
  <a href="#快速开始">快速开始</a> |
  <a href="#相关文档">相关文档</a>
</p>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
  <img src="docs/images/hero-light.png" alt="Sandvisor 主界面：支持拖放文件在沙盒中运行，显示后台待命状态与运行中的隔离沙盒">
</picture>

</div>

## 核心功能

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="Sandvisor 拖放快速启动与带彩色隔离边框的原生桌面窗口">
      </picture>
      <p><strong>完整的 Windows 环境与硬件级隔离</strong></p>
      <p>将任意程序、安装包、压缩包、文档或文件夹拖入 Sandvisor（或通过文件资源管理器右键菜单打开），即可在独立的 Windows 11 硬件虚拟化环境中运行，无需在本机安装任何驱动。每个沙盒都是完整的 Windows 系统，同时支持用户态应用与内核态组件，可以安全测试安装包、系统服务与内核驱动。沙盒数秒即可启动且后台开销低，应用和 UAC 权限提示以带彩色边框的原生窗口直接呈现在桌面，关闭后自动清理全部改动。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-monitor-dark.png">
        <img src="docs/images/feature-behavior-monitor-light.png" alt="Sandvisor 实时行为监视界面：进程层级树、事件表格与交互式关系图谱">
      </picture>
      <p><strong>实时行为监视与衍生物提取</strong></p>
      <p>实时追踪不可信软件在运行过程中的各项操作。支持通过可筛选表格或交互式关系图谱查看进程层级、文件改动、注册表修改与网络连接；沙盒关闭后可复查全部磁盘变更，并将生成的衍生物安全提取回本机。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-network-isolation-dark.png">
        <img src="docs/images/feature-network-isolation-light.png" alt="Sandvisor 单沙盒网络隔离模式与实时设置面板">
      </picture>
      <p><strong>灵活的网络、VPN 与数据隔离</strong></p>
      <p>可为每个沙盒单独选择断网、仅外网（屏蔽本机与局域网访问）、自定义 NAT 规则或局域网桥接模式。你也可以指定本机的 VPN 虚拟网卡（如 WireGuard、Clash/Mihomo TUN、Tailscale、OpenVPN 或企业 VPN），让沙盒全部流量经由该 VPN 转发，支持运行中实时连接、切换或断开，并在 VPN 掉线时自动阻断流量。共享文件夹、剪贴板策略、窗口边框颜色与行为监视均独立可控，并可在运行中即时调整，无需重启沙盒。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor 可复用软件模板与快照管理">
      </picture>
      <p><strong>高度可定制，支持快照与状态保存</strong></p>
      <p>只需导入一次 Windows 11 ISO，即可基于同一份基础磁盘创建可复用的软件模板，仅保存增量改动。每个沙盒的网络、设备、共享文件夹及 CPU 与内存等算力配置均可独立定制。临时查验可使用关闭即自动清理的一次性沙盒，长期工作则可使用持久化沙盒，随时保存快照与休眠状态，一键回滚或从上次中断处继续工作。</p>
    </td>
  </tr>
</table>

## 方案对比

| 功能特性 | Sandvisor | Windows Sandbox | Sandboxie-Plus | 传统虚拟机（Hyper-V / VMware） |
| :--- | :---: | :---: | :---: | :---: |
| 硬件级隔离与安全性 | ✅ | ✅ | ❌ | ✅ |
| 完整 Windows 环境与内核驱动支持 | ✅ | ⚠️¹ | ❌ | ✅ |
| 秒级启动 | ✅ | ⚠️² | ✅ | ❌ |
| 原生窗口直接呈现在桌面 | ✅ | ❌ | ✅ | ⚠️³ |
| 内置行为监视与关系图谱 | ✅ | ❌ | ❌ | ❌ |
| 断网 / 仅外网 / 自定义网络隔离 | ✅ | ⚠️⁴ | ⚠️⁵ | ✅ |
| 指定本机 VPN 网卡转发与断线阻断 | ✅ | ❌ | ⚠️⁶ | ❌ |
| 高度可定制（模板、快照与状态保存） | ✅ | ❌ | ⚠️⁷ | ⚠️⁸ |

¹ Windows Sandbox 使用精简版系统镜像且重启即销毁状态，需要重启才能生效的驱动或安装程序无法完成。<br>
² Windows Sandbox 每次都需要重新启动系统，通常耗时 5 至 15 秒。<br>
³ 传统虚拟机默认在独立桌面窗口中运行，如需单应用原生窗口则需额外安装增强工具并手动配置。<br>
⁴ Windows Sandbox 仅支持开关网络，无法在允许访问互联网的同时屏蔽本机与局域网。<br>
⁵ Sandboxie-Plus 在本机网络上通过单盒防火墙规则过滤流量，不提供独立的虚拟网络。<br>
⁶ Sandboxie-Plus 仅在应用层将沙盒绑定到指定网卡，绕过常规系统网络接口的程序仍可能逃逸。<br>
⁷ Sandboxie-Plus 支持单盒配置与持久化沙盒，但不提供可复用的系统模板、磁盘快照与状态保存。<br>
⁸ 传统虚拟机支持快照、状态保存与自定义硬件配置，但可复用模板需要手动制作基础镜像并自行维护。

## 系统要求

| 项目 | 要求 |
| :--- | :--- |
| 操作系统 | Windows 11 x64（22H2 及以上；家庭版、专业版、企业版、教育版均可），并启用“虚拟机平台”或 Hyper-V |
| 处理器 | 支持硬件虚拟化（Intel VT-x 或 AMD-V）并在 BIOS/UEFI 中启用的 64 位处理器 |
| 内存 | 最低 8 GB（推荐 16 GB 及以上） |
| 存储空间 | 固态硬盘，至少预留 20 GB 可用空间 |
| Windows 11 ISO | 官方 Windows 11 专业版、企业版或教育版 x64 ISO，仅首次初始化需要（家庭版镜像不包含桌面窗口串流所需组件） |

## 快速开始

1. 前往 [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest) 下载最新版安装程序。
2. 运行安装程序（`Sandvisor-Setup-<version>-win-x64.exe`）。
3. 按照内置新手引导导入 Windows 11 ISO，即可开始使用沙盒。

## 相关文档

- [技术架构说明](docs/architecture.zh-CN.md)：了解系统设计、虚拟化隔离、磁盘分层、窗口显示与行为监视架构。
- [功能全景清单](docs/feature-list.zh-CN.md)：查看全部功能列表与典型使用场景。
- [开发与构建指南](DEVELOPMENT.zh-CN.md)：了解本地环境配置、从源码构建、运行测试、打包安装包及新增界面语言。

## 参与贡献

欢迎提交问题反馈、功能建议与 Pull Request。开始开发前请阅读 [开发与构建指南](DEVELOPMENT.zh-CN.md)；提交 Pull Request 时请按 [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md) 如实填写各项说明，包括必填的 AI 工具与模型使用声明。

## 行为准则

参与本项目请遵守 [行为准则](CODE_OF_CONDUCT.md)。

## 第三方开源许可

本项目使用的第三方开源组件及其许可声明详见 [THIRD-PARTY-NOTICES.txt](THIRD-PARTY-NOTICES.txt)。

## 开源协议

Sandvisor 基于 [Apache License 2.0](LICENSE) 协议开源。版权与归属说明请参阅 [NOTICE](NOTICE)。

<!-- 仓库公开后取消下方注释即可显示 Star History：
## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)
-->
