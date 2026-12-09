<div align="center">

<img src="docs/images/logo.svg" width="104" height="104" alt="Sandvisor">

<h1>Sandvisor</h1>

<p>
  基于硬件虚拟化的 Windows 11 桌面沙盒，具备热备秒级启动、无缝原生窗口与零注入内核行为检查器。
</p>

<p>
  <a href="README.md">English</a> | <strong>简体中文</strong> | <a href="README.zh-TW.md">繁體中文</a>
</p>

<p>
  <a href="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml"><img src="https://github.com/JerryLinLinLin/sandvisor/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/JerryLinLinLin/sandvisor/releases/latest"><img src="https://img.shields.io/github/v/release/JerryLinLinLin/sandvisor?label=release&color=0066CC" alt="Latest Release"></a>
  <img src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D4" alt="Platform: Windows 11 x64">
  <img src="https://img.shields.io/badge/runtime-.NET%2010%20Native%20AOT-512BD4" alt="Runtime: .NET 10 Native AOT">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-2E7D32" alt="License: Apache-2.0"></a>
</p>

<p>
  <a href="#核心特性">核心特性</a> |
  <a href="#方案对比">方案对比</a> |
  <a href="#快速开始">快速开始</a> |
  <a href="#技术架构">技术架构</a> |
  <a href="#从源码构建">从源码构建</a>
</p>

<br>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/hero-dark.png">
  <img src="docs/images/hero-light.png" alt="Sandvisor 主界面：左侧快速启动拖拽投放区、底部热备待机状态与活跃隔离沙盒列表">
</picture>

</div>

## 核心特性

<table>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-quick-launch-dark.png">
        <img src="docs/images/feature-quick-launch-light.png" alt="Sandvisor 快速启动拖拽投放区与彩色隔离边框原生窗口">
      </picture>
      <p><strong>即拖即用的硬件虚拟化沙盒</strong></p>
      <p>将任意可执行文件、安装包、压缩包、文档或文件夹拖入投放区（或通过 Windows 11 资源管理器右键菜单启动），即可送入独立的 Hyper-V HCS 微型虚拟机。热备池在后台以 0% 处理器占用维持暂停待机机，实现 1 至 2 秒快速启动。单文件经 <code>HvSocket</code> 投递至每沙盒专属的 <code>C:\SandvisorIncoming</code> 收件箱，客体软件与 UAC 提权弹窗直接以带彩色安全边框的原生 RAIL 窗口呈现在桌面上。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-process-tree-dark.png">
        <img src="docs/images/feature-process-tree-light.png" alt="Sandvisor 零注入内核行为进程树">
      </picture>
      <p><strong>零注入内核行为进程树</strong></p>
      <p>通过内核态 ETW 过滤（<code>EnableTraceEx2</code>）、作业对象与 64 位 <code>ProcessStartKey</code> 追踪完整进程树，不向目标进程注入任何 DLL，彻底避免 PID 复用导致的血缘错乱。引擎自动关联跨进程远线程注入、父进程伪造、WMI、Windows 服务、计划任务与 Shell 或 MSIX 激活，并展示客体进程原生图标与可折叠后代计数。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-behavior-graph-dark.png">
        <img src="docs/images/feature-behavior-graph-light.png" alt="Sandvisor 交互式行为图谱画布与侧边详情抽屉">
      </picture>
      <p><strong>交互式行为图谱与离线取证</strong></p>
      <p>在支持平滑缩放、平移与碰撞避让布局的画布上，实时查看进程、文件、注册表自启项与带域名解析的网络连接。每个沙盒写入独立的 SQLite WAL 遥测数据库并支持滚动容量配额，可按需导出在线进程完整内存转储（<code>MiniDumpWriteDump</code>），并通过只读顺序挂载的离线 VHDX 差分扫描计算 SHA-256 摘要并一键打包 ZIP 取证产物。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-multi-filter-dark.png">
        <img src="docs/images/feature-multi-filter-light.png" alt="Sandvisor 行为检查器多条件 AND/OR 列筛选">
      </picture>
      <p><strong>多条件列筛选引擎</strong></p>
      <p>行为检查器全部六个视图均支持点击表头弹出快速单列筛选，以及顶部全局 <code>AND</code>/<code>OR</code> 多条件组合筛选对话框，配合可移除筛选芯片与常用预设。查询经编译期列白名单与全量参数化绑定直接下推至 SQLite，支持 <code>KB</code>、<code>MB</code>、<code>GB</code> 体积单位解析，在数十万条遥测事件中保持流畅分页。</p>
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-isolation-dark.png">
        <img src="docs/images/feature-isolation-light.png" alt="Sandvisor GPU-PV 显卡加速与四级网络隔离设置">
      </picture>
      <p><strong>GPU-PV 显卡加速与四级网络隔离</strong></p>
      <p>支持显卡半虚拟化与 H.264 AVC 444 硬件编码，无物理 GPU 透传时自动回落至 WARP 软件渲染。内置四种 HCN 叠加四层内核 WFP 网络隔离模式：完全断网（无虚拟网卡）、仅公网安全（NAT 前阻断宿主机、私有局域网与沙盒互访）、受控 NAT（支持白名单与端口映射）及透明桥接。运行中的临时或持久化沙盒均支持热编辑边框色、监控开关、兼容 NAT 规则与 MountMgr 规范挂载的 Plan 9 共享目录，并独立控制剪贴板与音频策略。</p>
    </td>
    <td width="50%" valign="top">
      <picture>
        <source media="(prefers-color-scheme: dark)" srcset="docs/images/feature-templates-dark.png">
        <img src="docs/images/feature-templates-light.png" alt="Sandvisor 多层 VHDX 软件模板与快照管理">
      </picture>
      <p><strong>多层软件模板与持久化快照</strong></p>
      <p>导入一次官方 Windows 11 ISO 生成不可变只读基础母盘后，可基于写时复制差分磁盘派生多套只读软件模板，仅占用增量磁盘空间。按场景自由选择退出自动销毁的临时沙盒（由三信号进程与窗口监测自动收尾），或可保留状态、创建只读快照、秒级回滚、离线压缩与 <code>.vmrs</code> 休眠恢复的持久化工作区。</p>
    </td>
  </tr>
</table>

## 方案对比

| 能力维度 | Sandvisor | Windows Sandbox | Sandboxie-Plus | 传统 Hyper-V / VMware 虚拟机 |
| :--- | :--- | :--- | :--- | :--- |
| 隔离边界 | Hyper-V HCS 硬件虚拟机（独立客体内核，宿主机零内核驱动） | Hyper-V HCS 硬件虚拟机（独立客体内核） | 宿主机内核过滤驱动（`SbieDrv`），共享宿主机内核 | 完整硬件虚拟机（独立客体系统与内核） |
| 启动延迟 | 热备池 1 至 2 秒响应 | 每次冷启动约 5 至 15 秒 | 瞬时启动（宿主机原生进程） | 冷启动约 15 至 45 秒 |
| 无缝原生窗口 | 支持（独立 RAIL 进程经 `HvSocket` 投射、彩色边框、UAC 弹窗投射） | 不支持（嵌套整张桌面） | 支持（带边框的本机窗口） | 嵌套完整桌面 |
| 持久化与快照 | 同时支持退出清空的临时沙盒与带快照、离线压缩、`.vmrs` 休眠的持久化沙盒 | 仅临时模式（关闭即清空） | 支持临时或持久沙盒（无磁盘级快照） | 支持持久保存与检查点快照 |
| 内置内核行为检查器 | 零注入内核 ETW、进程树、行为图谱、SQLite 多条件筛选、离线 VHDX 差分、内存转储 | 无 | 基于驱动与 API 挂钩的资源监视 | 无（需客体内另装第三方工具） |
| GPU-PV 与网络隔离 | GPU-PV 加速 + 四级 HCN/WFP 隔离（断网、仅公网、受控 NAT、桥接） | vGPU + 仅网卡开/关（无内网阻断） | 直接使用本机 GPU + 按沙盒进程防火墙规则 | 需手动配置虚拟交换机与 NAT，Hyper-V GPU-PV 需手动脚本配置 |
| 可复用软件模板 | 多层只读 VHDX 模板共享同一母盘，仅占增量空间 | 无（每次启动重跑 `.wsb` 脚本） | 直接调用宿主机已装软件，无独立系统模板 | 需手动维护链接克隆或差分盘 |

## 系统要求

| 组件 | 要求 |
| :--- | :--- |
| 宿主机系统 | Windows 11 x64（22H2 及以上；Home、Pro、Enterprise 或 Education 均可），开启 Virtual Machine Platform 或 Hyper-V（Windows 11 Home 宿主机上 `Sandvisor.Service` 会自动签发本地 VMMS 服务证书） |
| 处理器 | 支持硬件虚拟化（Intel VT-x 或 AMD-V）与二级地址转换（SLAT）的 x64 处理器 |
| 内存 | 最低 8 GB（建议 16 GB 及以上，便于热备待机与多沙盒并发） |
| 存储空间 | 固态硬盘，至少预留 20 GB 可用空间用于基础母盘与增量差分磁盘 |
| 基础母盘 ISO | 官方 Windows 11 Pro、Enterprise 或 Education x64 ISO，仅首次初始化需要（Home 版客体镜像不含 RAIL 所需的远程桌面服务） |

## 快速开始

1. 前往 [GitHub Releases](https://github.com/JerryLinLinLin/sandvisor/releases/latest) 下载 `Sandvisor-Setup-<version>-win-x64.exe` 与 `SHA256SUMS.txt`。
2. 运行独立封装的 Native AOT 安装器。宿主机无需预装 .NET 运行时；原地升级前安装器会自动备份旧二进制，并在完成后以标准用户权限降权启动桌面主界面，避免 UIPI 拦截资源管理器拖放。
3. 按首次引导完成三步上手：
   - 导入一份官方 Windows 11 Pro、Enterprise 或 Education x64 ISO，Sandvisor 自动完成无人值守部署并封存只读基础母盘。
   - 等待左下角热备待机状态指示转为就绪（后台暂停运行，0% 处理器占用）。
   - 将任意程序、安装包、压缩包、文档或文件夹拖入主页投放区，或在资源管理器右键菜单中选择沙盒运行。

## 技术架构

Sandvisor 全部七个组件均基于 `.NET 10 Native AOT`（`C# 14`、`System.Text.Json` 源生成与 `CsWin32` 原生互操作）编译，不在宿主机安装任何自定义内核驱动。标准用户权限的 `Avalonia 12` Fluent 桌面界面（`Sandvisor.App`）与命令行启动器（`sandvisor-cli.exe`）经由 SID 校验的本地命名管道与 `LocalSystem` 后台服务（`Sandvisor.Service`）通信，每个运行中的沙盒在独立的 `--rail-worker` 工作进程中呈现无缝窗口。

在每个 HCS 微型虚拟机内部，`Sandvisor.GuestAgent` 通过 VMBus 上的 `HvSocket`（`AF_HYPERV`）复用承载 RDP RAIL 显示流（`127.0.0.1:3389`）、控制指令、独立收件箱文件投递、经 MountMgr 规范注册的 WinFsp Plan 9 目录共享以及内核态过滤后的 ETW 遥测批次。由于 `HvSocket` 完全不经过 TCP/IP 协议栈，即便在未分配虚拟网卡的完全断网沙盒中，无缝窗口、文件传输与行为观测依然全程可用。

| 参考文档 | 内容范围 |
| :--- | :--- |
| [docs/architecture.md](docs/architecture.md) | 完整 v1.0 技术架构规范，涵盖 HCS/HCN/WFP 隔离、VHDX 差分链、`HvSocket` 与 RAIL 显示管线、内核 ETW 遥测及七模块结构 |
| [docs/feature-list.md](docs/feature-list.md) | 完整 38 项 v1.0 产品功能清单与七个端到端典型用户故事 |
| [.claude/skills/sandvisor-upgrade-lifecycle/SKILL.md](.claude/skills/sandvisor-upgrade-lifecycle/SKILL.md) | 单一版本号规范、`state.json` 与 SQLite 非破坏性迁移、只读父盘保护与 `GuestAgent` 无感热更新契约 |

## 从源码构建

前置依赖：Windows 11 x64、.NET 10 SDK、PowerShell 7（`pwsh`），以及包含“使用 C++ 的桌面开发”工作负载的 Visual Studio Build Tools（打包 Native AOT 安装器时需要其本地链接器）。

```powershell
# 编译 Release 版本全部工程
dotnet build Sandvisor.slnx -c Release

# 运行非特权集成测试与 Avalonia 无头界面回归测试
dotnet test tests/Sandvisor.Tests/Sandvisor.Tests.csproj -c Release --filter "Category!=PrivilegedHyperV"

# 打包独立的 Native AOT 安装器与 SHA256SUMS.txt
pwsh -File scripts/Build-Installer.ps1 -Version 1.0.0
```

打包完成后，安装包与校验清单输出在 `artifacts/installer/` 目录下（`Sandvisor-Setup-1.0.0-win-x64.exe` 与 `SHA256SUMS.txt`）。

## 参与贡献与开源协议

欢迎遵循 [行为准则](CODE_OF_CONDUCT.md) 提交议题与代码。提交 Pull Request 时请完整填写 [.github/PULL_REQUEST_TEMPLATE.md](.github/PULL_REQUEST_TEMPLATE.md)，包括必填的 **AI Assistance Declaration（AI 辅助声明）**，明确标注所使用的 AI 代理工具及具体模型名称。

Sandvisor 采用 [Apache License 2.0](LICENSE) 协议开源。

<!-- 仓库公开后取消下方注释即可显示 Star History：
## Star History

[![Star History Chart](https://api.star-history.com/svg?repos=JerryLinLinLin/sandvisor&type=Date)](https://star-history.com/#JerryLinLinLin/sandvisor&Date)
-->
