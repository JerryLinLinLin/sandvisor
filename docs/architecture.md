# Sandvisor 技术架构规范

版本：1.0
目标平台：Windows 11（x64 与 ARM64）
技术栈：.NET 10 Native AOT、Avalonia 12、Windows HCS、Windows HCN、WFP、VHDX、RDP RAIL、Kernel ETW、SQLite WAL

## 1. 概述与设计目标

在日常使用电脑时，运行来源不明的安装包、审查第三方开源工程或隔离长期驻留后台的行业客户端，都存在宿主系统被污染与敏感凭据泄露的风险。现有的桌面隔离方案通常分为两类。第一类方案在宿主机内核中加载文件系统与注册表过滤驱动，拦截单个进程的系统调用并重定向写入路径。这类方案启动速度快，但内核驱动的长期维护与微软交叉签名成本高昂，也无法抵御利用操作系统内核漏洞发起的隔离逃逸。第二类方案由用户手动维护完整的桌面虚拟机。虚拟机具备硬件级别的隔离强度，但每次操作都要面对一块嵌套的客体桌面，文件传入与窗口管理繁琐，也缺乏针对可疑程序行为的实时取证视图。

Sandvisor 将硬件虚拟化的隔离边界、本地原生窗口交互习惯以及无侵入内核行为观测整合为一套桌面系统。用户在 Windows 资源管理器中右键点击程序、安装包、文档或文件夹，或者直接将其拖入主界面，即可在独立虚拟机中启动目标内容。运行中的客体应用通过远程应用本地集成协议，直接以独立的原生顶层窗口显示在宿主机桌面上，省去嵌套桌面的视觉干扰。客体内部同时运行零注入的内核事件采集管线，使宿主机能够在不向目标进程注入动态链接库的前提下，实时重建进程血缘、文件产物、注册表持久化项与网络连接。

Sandvisor 为每个沙盒提供临时与持久化两种生命周期策略。临时沙盒在目标程序及其全部派生子进程退出后自动关机，并物理删除本次运行生成的差分磁盘。持久化沙盒在程序关闭后完整落盘保留软件环境、配置变更与工作文件，支持随时恢复运行、创建只读快照与离线压缩空间。用户可以在 Windows 11 Fluent 桌面界面中统一管理基础镜像、软件模板、沙盒实例、行为检查器与系统活动日志。

整套架构确立五项工程原则。第一，宿主机不安装任何自定义内核驱动程序，虚拟化、网络过滤、虚拟磁盘、跨机通道与行为遥测全部调用 Windows 系统内置接口。第二，客体系统基于标准只读基础母盘叠加多层差分磁盘，不依赖微软未公开的内部容器实现，且已封存的父盘在升级周期内保持严格不可变。第三，显示管线以独立进程承载无缝应用窗口并支持用户账户控制提权弹窗投射，避免嵌套桌面与界面宿主遮挡。第四，行为观测完全在内核事件层与作业对象层完成，不修改目标进程内存空间，防止破坏程序兼容性或被样本绕过。第五，全部工程组件统一使用 .NET 10 Native AOT 编译，实现零运行时依赖部署与可回滚的原子升级。表 1 汇总了核心架构选型与依据。

表 1：Sandvisor 核心架构选型汇总

| 设计维度 | 选定方案 | 选型依据 |
| :--- | :--- | :--- |
| 隔离机制 | 硬件虚拟化（Hyper-V 架构） | 客体拥有独立内核与内存空间，免除宿主机内核驱动开发与签名 |
| 宿主机系统要求 | Windows 11 Home 或 Pro 及以上 | 仅依赖系统内置的 Virtual Machine Platform，不要求完整 Hyper-V 角色 |
| 客体镜像要求 | Windows 11 Pro 或 Enterprise | 无缝应用窗口依赖客体内置的远程桌面服务，Home 版不含该服务 |
| 磁盘存储模型 | 不可变只读母盘叠加多层 VHDX 差分盘 | 支持模板共享、毫秒级派生、关闭清理、持久化保留、快照与离线差分取证 |
| 窗口呈现方式 | 独立进程 RDP RAIL 无缝窗口（经 HvSocket） | 客体窗口与 UAC 提权对话框以原生顶层窗口融入桌面，离线状态保持可用 |
| 网络隔离机制 | HCN 虚拟交换机与四层内核 WFP 过滤 | 在 NAT 地址转换前阻断宿主机、私有局域网段与沙盒间横向通信 |
| 行为观测与取证 | 零注入内核态 ETW 过滤与分沙盒 SQLite WAL | 无需 DLL 注入即可追踪跨进程逃逸、重建血缘图谱并支持离线 VHDX 产物提取 |
| 右键菜单集成 | 传统 HKCU 级联菜单与 Windows 11 一级稀疏包 | 同时满足免签名零弹窗部署与原生 Windows 11 一级主菜单体验 |
| 开发与发布栈 | .NET 10 Native AOT 与 Avalonia 12 | 零运行时依赖，支持源生成原生互操作、Windows 11 Mica 与原子升级回滚 |

## 2. 虚拟化基础与系统整体架构

现代处理器内置硬件虚拟化扩展指令，允许虚拟机监控程序（Hypervisor）[^hypervisor] 运行在操作系统之下。Hypervisor 借助二级地址转换（SLAT）[^slat] 硬件单元，将物理内存划分为彼此不可见的独立地址空间。每个沙盒在专属内存中运行完整的客体 Windows 内核。即使沙盒中的程序取得客体管理员权限，也无法越界访问宿主机内存或宿主机内核对象。

Windows 11 为这套硬件虚拟化能力暴露了三层公开的用户态接口。最底层是 Windows Hypervisor Platform（WHP）[^whp]，它只提供虚拟处理器调度与内存页映射原语，若直接基于它开发，必须自行编写固件引导、中断控制器、虚拟存储与网卡模拟代码。最高层是 Hyper-V WMI 管理接口[^wmi]，它服务于传统 Hyper-V 管理器，限定宿主机为 Pro 及以上版本，并将配置以私有二进制格式固化在系统目录中。

中间层由主机计算系统接口（HCS）[^hcs] 与主机计算网络接口（HCN）[^hcn] 组成，微软的 WSL 2[^wsl2] 与 Windows Sandbox[^wsb] 均构建在此层之上。HCS 由系统库 `computecore.dll` 提供，通过无状态的 JSON 文档定义虚拟机的算力、内存、存储、显卡与通信设备。HCN 由 `computenetwork.dll` 提供，同样以 JSON 文档编排虚拟交换机、NAT 网关与网络端点。选择中间层后，Sandvisor 可以用可读配置驱动虚拟机全生命周期，并直接复用微软持续维护的虚拟化运行引擎。

HCS 与 HCN 在宿主机上仅需开启系统自带的虚拟机平台（Virtual Machine Platform）[^vmp] 可选功能。这项功能在 Windows 11 Home 版中默认可用，使宿主机不再受限于操作系统版本。在仅开启虚拟机平台而未安装完整 Hyper-V 角色的设备上，系统缺少本地虚拟化服务证书。`Sandvisor.Service` 在初始化阶段会自动检测并生成该证书，确保 Home 版宿主机正常引导虚拟机。

在权限模型上，调用 HCS、HCN 以及内核网络过滤接口需要系统管理员权限。在 Windows 11 22H2 及更高版本中，即便将普通用户加入本地 Hyper-V 管理员组，直接创建 HCN 网络端点依然会被拒绝。若由桌面界面直接发起这些操作，用户每次启动沙盒都会触发用户账户控制（UAC）[^uac] 弹窗。Sandvisor 因此将系统拆分为标准用户交互层与 LocalSystem 权限后台服务层。两层之间通过本地命名管道（Named Pipe）[^namedpipe] 通信。后台服务在受理每条请求前核验调用进程的安全标识符（SID）[^sid]，只响应当前授权登录用户的指令。

![图 1 Sandvisor 系统分层架构](assets/fig1-system-architecture.svg)

图 1 展示了 Sandvisor 从桌面入口到底层虚拟机的完整分层结构，六个编号模块的分工如下：

1. 资源管理器右键菜单包含传统当前用户级联菜单与 Windows 11 一级现代菜单扩展 `Sandvisor.ShellExt`。用户触发运行后，系统调用原生命令行启动器 `sandvisor-cli.exe`，把目标路径与沙盒模式经命名管道发往后台服务，随后在数十毫秒内退出，不阻塞资源管理器。
2. 桌面管理界面 `Sandvisor.App` 基于 Avalonia 12 开发，以普通用户权限运行，避免高权限窗口触发用户界面特权隔离而阻断拖拽。它整合快速启动投放区、沙盒实例详情、模板与母盘维护、活动日志以及行为检查器工作台，全部配置变更与取证查询均经命名管道与后台服务交互。
3. 特权控制面服务 `Sandvisor.Service` 采用 .NET 10 Native AOT 编译，以 LocalSystem 身份常驻系统后台。内部划分六个协作模块：行为遥测协调器与分沙盒 SQLite WAL 存储引擎负责落盘与配额清理；状态迁移与热更新模块负责版本演进和客体代理静默升级；生命周期与热备池引擎负责启停和待机调度；VHDX 磁盘链与离线差分模块负责虚拟磁盘派生、快照与只读取证；HCN 与 WFP 隔离模块负责四层网络边界控制；HvSocket 隧道与控制模块负责桥接 RDP 显示流、控制指令与内核遥测批次。
4. Windows 虚拟化平台层全部由宿主机内置组件构成，零自定义内核驱动。后台服务通过 `computecore.dll` 管理虚拟机算力与设备，通过 `virtdisk.dll` 操作 VHDX 差分盘，通过 `computenetwork.dll` 与 `fwpuclnt.dll` 下发虚拟交换机及内核包过滤规则，并通过 Hyper-V Hypervisor 与虚拟机总线（VMBus）[^vmbus] 建立跨机通道。
5. 沙盒虚拟机内部位于硬件虚拟化边界之下，运行精简配置的 Windows 11 Pro 客体系统，拥有独立的内核、注册表与磁盘视图。内部承载受作业对象与 Shell 追踪的目标应用、基于 WinFsp 与挂载管理器接入的虚拟共享卷、负责无缝画面与 UAC 投射的 `TermService`，以及内置内核 ETW 采集引擎的客体代理 `Sandvisor.GuestAgent`。
6. 无缝应用窗口层运行在宿主机用户空间的独立工作进程（`Sandvisor.App.exe --rail-worker`）中，与主界面进程隔离。工作进程通过 `Devolutions.MsRdpEx` 驱动 `mstscax.dll` 连接后台服务暴露的本机环回临时端口，将客体应用与提权弹窗直接渲染为宿主机桌面上的原生 Win32 顶层窗口，并绘制可定制的隔离色安全边框。

## 3. 存储架构、多层差分磁盘与不可变保护

一份完整的 Windows 11 系统镜像占用 10 GB 至 15 GB 磁盘空间。若每次创建沙盒都复制完整系统盘，磁盘空间会迅速耗尽，初始化耗时也会拉长至数分钟。为了兼顾毫秒级派生、预装软件共享、关闭清理、持久化留存与离线磁盘取证，Sandvisor 采用 Windows 原生虚拟硬盘格式 VHDX[^vhdx]，并基于写时复制（Copy-on-Write）[^cow] 原理设计多层差分磁盘链。

差分磁盘的工作方式类似多层叠加的透明图纸。最底层的基础母盘被锁定为只读，运行中的任何沙盒都无法修改母盘扇区。创建新沙盒时，后台服务调用 `virtdisk.dll` 在 20 毫秒内生成一块初始体积约 4 MB 的空白差分文件，并在文件头写入父磁盘链接。虚拟机运行时，所有新写入的文件、注册表改动和临时缓存全部落在顶层差分盘中。虚拟机读取数据时，存储驱动先查找顶层差分盘；若未命中，则沿着父磁盘链逐级向下读取，直至从母盘读出原始扇区。

微软内置的 Windows Sandbox 依赖动态基础镜像与未公开的容器重解析机制，仅支持 Windows Pro 及以上宿主机，且在系统大版本更新时容易导致外部工具失效。Sandvisor 全部基于公开存储接口构建标准基础母盘。首次初始化时，用户在引导向导中指定 Windows 11 Pro 或 Enterprise 官方 ISO 镜像，后台服务自动创建动态扩展 VHDX 磁盘并生成无人值守应答文件 `autounattend.xml`。该应答文件自动写入预设凭据、跳过初始体验向导、配置远程应用与显卡加速策略、关闭客体休眠并设定虚拟内存页面文件下限。临时安装虚拟机自动完成部署后，在收尾阶段注入 `Sandvisor.GuestAgent` 服务与 WinFsp 用户态文件系统框架，关机压缩后锁定为不可变基础母盘。

![图 2 VHDX 多层差分磁盘链与写时复制模型](assets/fig2-storage-layering.svg)

图 2 展示了 Sandvisor 的多层差分磁盘结构与写时复制数据路径，五个编号环节的机制如下：

1. 第 0 层基础母盘 `Base-Win11-Pro.vhdx` 保存纯净的客体操作系统、客体代理和远程应用基础策略，常见体积为 10 GB 至 15 GB。封存后，系统对其设置只读文件属性并纳入父盘依赖保护，禁止任何运行中进程或版本升级流程原地修改该文件，确保所有子盘链的扇区一致性。
2. 第 1 层软件模板由基础母盘派生，用于管理按场景预装的软件集合。用户在管理界面进入模板维护模式时，系统以可写模式挂载该模板盘并弹出维护会话，供用户安装浏览器、开发工具链或行业客户端。维护完毕关机后，后台先执行离线空间压缩，再重新将模板盘锁定为只读，如图中的 `Template-Clean.vhdx` 与 `Template-Dev.vhdx`。每个模板只保存相对母盘的增量扇区，通常占用 500 MB 至 3 GB。
3. 第 2 层左侧为临时沙盒差分盘，面向关闭后不留痕迹的一次性场景。触发临时运行时，后台基于选定模板派生一块全新可读写差分盘。运行期间下载的文件、日志与可疑修改全部隔离在该盘中。整棵目标进程树退出并关机后，后台物理删除该差分文件。
4. 第 2 层右侧为持久化沙盒差分盘，面向需要跨运行保留状态的工作区。应用退出后，虚拟机有序关机落盘，差分文件连同沙盒元数据完整保留。创建快照时，后台将当前活跃差分盘冻结为只读还原点 `Snapshot-N`，并在其上方派生新的可写层 `Active-Diff.vhdx`。需要回滚时，删除当前活跃层并基于目标还原点重新派生即可在数秒内复原。
5. 右侧面板描绘了写时复制的读写边界。读取操作自顶向下逐层检索活跃层、模板层与基础母盘，为客体呈现完整的系统盘视图；写入操作严格截留在最顶层的活跃差分盘中，无法穿透只读父盘。所有磁盘操作前，磁盘链管理器都会遍历父链接执行环路与完整性校验，阻断异常链路。关机状态下，用户还可以触发 `virtdisk.dll` 的离线压缩流程回收已删除文件占据的磁盘块。表 2 汇总了各层磁盘的权限与生命周期规范。

表 2：VHDX 多层差分磁盘规范

| 磁盘层级 | 典型文件命名 | 读写权限 | 初始与常见体积 | 生命周期与保护策略 |
| :--- | :--- | :--- | :--- | :--- |
| 第 0 层基础母盘 | Base-Win11-Pro.vhdx | 永久只读 | 10 GB 至 15 GB | 首次由 ISO 自动部署生成，升级周期内严格不可变，删除前校验子依赖 |
| 第 1 层软件模板 | Template-Dev.vhdx | 封存后只读 | 500 MB 至 3 GB | 维护关机后自动离线压缩并重新加只读锁，供多个沙盒零复制共享 |
| 第 2 层临时运行盘 | ephemeral-uuid.vhdx | 运行期可读写 | 初始约 4 MB | 目标进程树退出并关机后立即物理删除 |
| 第 2 层持久化运行盘 | sandbox-name-active.vhdx | 运行期可读写 | 初始约 4 MB | 跨运行保留，支持离线差分取证扫描与关机离线空间压缩 |
| 持久化快照层 | sandbox-name-snap-01.vhdx | 冻结后只读 | 随保存时刻变化 | 供秒级回滚使用，回滚或快照变更时同步失效旧的内存挂起文件 |

## 4. 无缝应用窗口、UAC 提权投射与零网络显示管线

为了让隔离软件自然融入日常多窗口桌面办公，Sandvisor 直接采用微软远程桌面协议（RDP）[^rdp] 的本地集成远程应用扩展（RAIL，协议代号 MS-RDPERP）[^rail] 与增强型图形管线扩展（MS-RDPEGFX）[^rdpegfx]。与传输整张桌面的传统远程桌面不同，RAIL 模式下客体端的远程桌面服务只追踪应用创建的顶层窗口，将窗口位置、尺寸、标题、图标与图像表面作为独立消息发送给宿主机。宿主机客户端收到指令后，直接在 Windows 11 桌面上创建对应的原生 Win32 顶层窗口，支持跨显示器拖拽、Alt+Tab 切换与独立任务栏分组。

在强隔离虚拟机中稳定运行 RAIL 显示管线，同时覆盖断网、提权弹窗与内存过量分配场景，需要协同解决五项底层工程问题。

第一项是无网络环境下的加密显示传输。常规 RDP 客户端经 TCP/IP 访问 3389 端口，但在完全断网沙盒中虚拟机没有任何虚拟网卡。Hyper-V 提供运行在 VMBus 之上的超虚拟机套接字（HvSocket，地址族 `AF_HYPERV`）[^hvsocket]，完全绕开网络协议栈。系统自带的 `mstscax.dll` 虽然支持直连属性，但直连路径会绕过标准加密流程，容易与客体远程桌面服务的 TLS 和 CredSSP 认证协商冲突。Sandvisor 因此建立双端环回隧道。在客体机内，`TermService` 监听本机环回地址 `127.0.0.1:3389`，即使零网卡状态下本地环回接口依然可用。`Sandvisor.GuestAgent` 监听专用 HvSocket 服务标识，在 HvSocket 与客体 `127.0.0.1:3389` 之间透传字节流。在宿主机侧，`Sandvisor.Service` 为每个运行中的沙盒在 `127.0.0.1` 上动态分配临时端口，校验发起连接的进程归属后将流量桥接进 HvSocket。宿主机的 RAIL 客户端以标准 TCP 连接本地环回端口，既保留完整的 TLS 加密与自动凭据握手，又能在断网沙盒中稳定输出画面。

第二项是独立进程隔离、多应用并发与安全边框贴合。桌面版 Windows 远程桌面服务限制单用户只能维持一条活跃会话，Sandvisor 复用 RAIL 原生的单会话多程序机制：每个运行中的沙盒保持一条持久连接，向同一沙盒追加启动新程序时直接复用现有连接，不会挤掉已有窗口。在宿主机侧，Sandvisor 为每个沙盒拉起独立的隐藏工作进程 `Sandvisor.App.exe --rail-worker` 托管 RDP ActiveX 控件，与管理界面主进程物理隔离。这种进程隔离避免了单次图形通道异常拖垮管理主界面，也消除了 Win32 宿主控件在 Avalonia 渲染树中的遮挡冲突。工作进程内置边框管理器，调用桌面窗口管理器（DWM）[^dwm] 的 `DwmGetWindowAttribute` 读取每个沙盒顶层窗口去除透明阴影后的真实外框坐标，并将自定义颜色的细边框窗口精准锚定在目标窗口正上方的 Z 序层级，配合标题栏沙盒名称前缀，帮助用户随时分辨窗口归属。

第三项是 UAC 提权弹窗的无缝投射与特权进程接管。默认情况下，当沙盒内的安装程序请求管理员权限时，Windows 会切换至独立的安全桌面弹出 `consent.exe` 授权框，这会立即导致 RAIL 会话画面黑屏或中断。Sandvisor 在构建基础母盘与每次会话启动前加固客体注册表时，统一将 `PromptOnSecureDesktop` 设为 `0`。提权确认框随后直接在交互式桌面渲染，通过同一条 RAIL 隧道投射到宿主机桌面上，并自动套用对应沙盒的隔离色安全边框。此外，非提权的会话启动器在调用 `ShellExecuteExW("runas")` 拉起高权限进程后，受权限边界限制无法直接将其加入本地作业对象。启动器此时通过本地控制通道发送 `AttachPid` 指令给运行在 Session 0 的 `LocalSystem` 客体代理，由代理将该提权进程纳入特权作业对象持续追踪。若 RAIL 会话非正常断开且超过 15 秒宽限期未重连，客体代理会自动清理孤立的特权进程树，防止后台遗留失控的高权限进程。

第四项是显卡半虚拟化（GPU-PV）[^gpupv] 加速。开启 GPU-PV 后，客体机挂载虚拟渲染设备（VRD）[^vrd]，将 Direct3D 渲染调用经 VMBus 转交宿主机物理显卡执行。由于 Windows 远程桌面会话默认优先使用纯 CPU 软件渲染器，母盘制作阶段会预置微软官方组策略，使远程会话优先枚举硬件图形适配器，并开启 H.264 AVC 444 硬件视频编码以提升文字锐度与帧率。当宿主机未启用 GPU-PV 或处于纯软件兼容模式时，系统平滑回落至内置的软件光栅化引擎（WARP）[^warp]。

第五项是内存过量分配下的客体虚拟内存提交下限。为了压低多个并发沙盒和后台待机实例的物理内存占用，Sandvisor 在 HCS 配置中启用了内存过量分配与冷页面回收提示。在物理工作集被积极压缩的条件下，若客体系统仅依赖自动托管的小尺寸页面文件，大型安装包或浏览器在申请虚拟内存提交额度时容易触发提交耗尽与进程崩溃。母盘构建脚本因此在关闭客体系统休眠的同时，显式将客体页面文件配置为 2048 MB 最小下限与 6144 MB 上限（`C:\pagefile.sys 2048 6144`）。这一固定下限在物理内存紧凑时为客体提供稳定的虚拟提交缓冲，显著降低了内存回收期间的异常闪退概率。

![图 3 零网络依赖的 HvSocket 隧道与 RAIL 无缝窗口管线](assets/fig3-rail-hvsocket-pipeline.svg)

图 3 展示了画面渲染、UAC 提权窗口与键鼠输入穿越硬件隔离边界的六个环节：

1. 沙盒内的应用程序及提权对话框调用标准 Win32 或 Direct3D 接口绘制画面。开启 GPU-PV 时图形指令由虚拟渲染设备交由宿主机物理显卡执行，未开启时回落至 WARP 软件光栅化。
2. 客体机内的 `TermService` 以 RAIL 与 Enhanced RemoteApp 模式运行，按单个顶层窗口粒度采集图像表面、窗口位置与 UAC 对话框，不传输客体桌面壁纸，并在客体本机环回地址 `127.0.0.1:3389` 监听标准的 TLS 与 CredSSP 连接。
3. 客体代理 `Sandvisor.GuestAgent` 作为原生系统服务驻留后台。其转发通道将 HvSocket 字节流与 `127.0.0.1:3389` 双向桥接；其控制通道负责文件接收、共享挂载、作业对象追踪、提权进程接管与内核遥测上报。
4. 宿主机上的 `Sandvisor.Service` 经由 VMBus 上的 `AF_HYPERV` 套接字对接客体代理，并在宿主机 `127.0.0.1` 开放随机临时端口，同时核验接入进程的身份，阻断本机其他未授权进程连接。
5. 独立的宿主机工作进程 `--rail-worker` 通过 `Devolutions.MsRdpEx`[^msrdpex] 的源生成 COM 绑定驱动 `mstscax.dll`，在隐藏宿主窗口中开启 `ITSRemoteProgram.RemoteProgramMode`。登录凭据经由 Windows 数据保护接口（DPAPI）[^dpapi] 加密保存并自动注入，跳过交互式登录画面，随后按配置绑定剪贴板、音频和外设通道并拉起目标程序。
6. 系统组件 `mstscax.dll` 直接在 Windows 11 桌面上呈现原生顶层应用窗口与 UAC 提权弹窗。边框管理器通过 DWM 读取精确窗口外框并贴合隔离色细边框，用户的键鼠输入沿原路径反向送回客体进程。表 3 汇总了客体母盘中预置的七项核心系统策略。

表 3：客体基础母盘远程应用、图形与内存策略配置

| 客体系统配置项 | 注册表路径或策略位置 | 设定值 | 工程作用 |
| :--- | :--- | :--- | :--- |
| 启用远程桌面监听 | Control\Terminal Server 下的 fDenyTSConnections | 0 | 允许客体环回端口接受 RDP 连接 |
| 开放动态 RemoteApp 启动 | Terminal Server\TSAppAllowList 下的 fDisabledAllowList | 1 | 允许直接启动动态程序路径，无需预填应用发布白名单 |
| 继承初始启动程序 | Terminal Server 策略下的 fInheritInitialProgram | 1 | 会话连通后直接启动目标程序，避免拉起客体桌面外壳 |
| 优先启用硬件图形适配器 | Terminal Services 策略下的 bEnumerateHWBeforeSW | 1 | 让 RAIL 会话优先使用 GPU-PV 虚拟渲染设备 |
| 启用高质量硬件视频编码 | Terminal Services 策略下的 AVC444ModePreferred 与 AVCHardwareEncodePreferred | 1 | 提升文字渲染清晰度并利用硬件编码器降低处理器占用 |
| 关闭安全桌面切换 | Policies\System 下的 PromptOnSecureDesktop | 0 | 使沙盒内 UAC 提权确认框在交互桌面渲染并经 RAIL 投射至宿主机 |
| 固定页面文件提交下限 | Memory Management 下的 PagingFiles（并禁用休眠） | C:\pagefile.sys 2048 6144 | 在 HCS 内存过量分配与冷页回收下防止虚拟提交耗尽导致的崩溃 |

## 5. 网络隔离策略、独立文件投递与 WinFsp 挂载

网络隔离与文件交互直接划定沙盒的数据外泄边界。Sandvisor 结合 HCN 虚拟交换机与内核级 Windows 过滤平台构建四级网络防护，同时针对宿主机文件传入与共享挂载设计了隔离收件箱与挂载管理器原生集成方案。

### 5.1 基于 HCN 与四层内核 WFP 的网络隔离

传统虚拟机在普通 NAT 模式下虽然具备上网能力，但沙盒依然可以访问宿主机本地监听端口以及同一局域网内的路由器、文件服务器与办公终端，存在横向渗透风险。

Sandvisor 同时利用 HCN 驱动的虚拟过滤平台（VFP）[^vfp] 与宿主机内核的 Windows 过滤平台（WFP）[^wfp]，不安装任何自定义网络驱动。后台服务在调用 `HcnCreateNetwork` 与 `HcnCreateEndpoint` 时部署虚拟交换机级访问控制列表（ACL）[^acl] 并禁止计算实例间互访；同时，网络隔离管理器在 WFP 动态会话中为每个运行中的沙盒注册四层精细过滤规则：`ALE_AUTH_RECV_ACCEPT_V4`、`INBOUND_TRANSPORT_V4`、`IPFORWARD_V4` 以及位于地址转换之前的 `INBOUND_IPPACKET_V4`。通过在 `INBOUND_IPPACKET_V4` 层前置拦截，数据包在进入宿主机 `ipnat.sys` 执行源地址转换之前就会被精确识别来源沙盒 IP。规则按严格优先级权重排列：最高权重放行必需的 DNS 与 DHCP 解析流量，次高权重放行用户显式配置的白名单目标，其余发往宿主机本地地址、私有局域网段、链路本地网段及同级沙盒网段的连接全部在内核层直接丢弃。由于使用 WFP 动态会话，一旦后台服务异常退出，内核会自动清理全部临时过滤规则，不会遗留网络阻断残留。

![图 4 HCN 四种网络隔离拓扑模式](assets/fig4-hcn-network-topology.svg)

图 4 对比了 Sandvisor 提供的四种网络隔离拓扑模式，其行为边界如下：

1. 完全断网模式（Air-Gapped）适用于恶意样本分析与离线文档审查。后台在生成 HCS 配置时完全移除 `NetworkAdapters` 字段，客体机内不存在虚拟网卡与 IP 协议栈。控制指令、文件传输、内核遥测与 RAIL 显示画面全部经由 VMBus 上的 HvSocket 通道运转，彻底切断网络外泄路径。
2. 仅公网安全模式（Internet-Only）是默认推荐配置，适用于日常软件试用与安全浏览。后台建立独立的 HCN NAT 虚拟网络，并叠加 VFP 与四层内核 WFP 阻断规则，拦截所有指向私有网段（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`169.254.0.0/16`）、宿主机自身地址与其他沙盒的横向流量。沙盒可正常访问外部互联网与域名解析，无法触及宿主机与内网设备。
3. 标准 NAT 与受控白名单模式面向开发调试场景。它在保留 NAT 网关与公网访问的基础上，允许用户在界面中显式放行宿主机代理端口或指定的内网测试服务，其余未授权私有地址保持拦截。
4. 透明桥接模式（Transparent 或 L2Bridge）将虚拟网卡接入绑定物理网卡的外部虚拟交换机，客体机直接从物理局域网获取独立二层 MAC 与局域网 IP。由于客体机与宿主机处于同一二层广播域，界面在切换时会给出明确风险提示，仅建议用于受信任的局域网联调。

由于当前 HCS 平台尚未支持在虚拟机运行期间动态增删虚拟网卡，完全断网模式与联网模式之间、以及 NAT 与透明桥接之间的切换需要在重启后生效；而在兼容的 NAT 模式下，切换仅公网安全与标准 NAT 模式或调整白名单规则，都会即时同步到内核 WFP 会话中，无需重启运行中的沙盒。

### 5.2 WinFsp 挂载管理器集成与每沙盒独立文件投递

当用户向沙盒拖入文件或映射宿主机目录时，客体机需要以最小暴露面读取内容。HCS 原生提供基于 HvSocket 传输的 Plan 9[^plan9] 文件共享服务端，它不开放网络共享端口，支持在宿主机侧施加只读锁定标志，在完全断网模式下依然工作稳定。

由于 Windows 客体系统不包含 Plan 9 客户端驱动，Sandvisor 在母盘内预装经过数字签名的开源用户态文件系统代理框架 WinFsp[^winfsp]，并在 `Sandvisor.GuestAgent` 中内置轻量级 Plan 9 客户端。在标准 WinFsp 集成中，若直接调用框架默认的目录挂载辅助流程，系统会创建指向底层设备路径 `\Device\Volume{...}\` 的 NTFS 连接点。当用户双击共享目录中的安装程序触发 UAC 提权时，Windows 应用程序信息服务（AppInfo）[^appinfo] 调用 `GetFinalPathNameByHandleW` 校验签名路径会因无法解析该设备连接点而报 `ERROR_PATH_NOT_FOUND`，导致提权安装失败。为了彻底解决这一平台交互缺陷，Sandvisor 绕过默认目录挂载辅助，在挂载 Plan 9 卷时直接通过控制码向 Windows 挂载管理器（MountMgr）[^mountmgr] 注册卷设备，获取标准的 `\??\Volume{GUID}\` 卷符号链接，启动 WinFsp 分发器后再调用 `SetVolumeMountPointW` 将该规范卷绑定到客体目录。经此改造，共享目录中的安装程序与可执行文件能够正常通过 AppInfo 路径核验并直接弹出提权窗口。

对于拖拽或右键传入的单个文件，为了防止不同沙盒通过共用宿主机临时目录发生跨沙盒文件泄露，Sandvisor 不设跨沙盒共用的中转路径。系统通过持久的 HvSocket 控制连接以 1 MB 分片将目标文件单次流式投递到该沙盒内部专属的隔离收件箱 `C:\SandvisorIncoming`，并执行唯一文件名分配。每个沙盒的收件箱完全位于自身的差分磁盘内，彼此物理隔离，临时沙盒退出时随差分盘一并销毁。当用户一次性拖入多个文件与文件夹的混合集合时，文件被投递到可配置的客体投递目录（默认公共下载或公共桌面目录），文件夹则按需以只读方式动态挂载为 Plan 9 共享卷，随后自动拉起客体资源管理器供用户浏览。剪贴板、音频、麦克风与打印机等外设重定向复用 RAIL 底层的 RDP 虚拟通道，按沙盒独立控制。表 4 汇总了文件投递与外设映射策略。

表 4：宿主机文件投递、共享与外设映射策略

| 共享与外设能力 | 底层实现机制 | 断网模式可用性 | 默认安全策略 |
| :--- | :--- | :--- | :--- |
| 单文件右键或拖拽传入 | HvSocket 1 MB 分片单次流式拷贝至客体独立 `C:\SandvisorIncoming` | 完全支持 | 严格按沙盒磁盘隔离，防止跨沙盒文件泄露与宿主源修改 |
| 文件夹共享与持久化映射 | HCS Plan 9 叠加 WinFsp 与 MountMgr 规范卷挂载 | 完全支持 | 传入目录默认只读防篡改，支持安全通过 UAC AppInfo 校验 |
| 剪贴板文本与文件同步 | RDP CLIPRDR 虚拟通道 | 完全支持 | 支持禁用、仅宿主向沙盒单向或双向同步 |
| 音频输出与麦克风输入 | RDP RDPSND 与 AUDIN 虚拟通道 | 完全支持 | 默认允许音频输出，默认禁用麦克风采集 |
| 打印机与串口等外设 | RDP RDPDR 设备重定向通道 | 完全支持 | 默认全部禁用，按需在沙盒设置中开启 |

## 6. 零注入内核行为遥测与取证子系统

在测试未知安装包或审查可疑脚本时，用户除了隔离破坏之外，还需要看清目标程序究竟创建了哪些子进程、释放了哪些文件、是否写入了开机自启注册表以及尝试连接了哪些外部域名。传统的行为监控工具常常采用向目标进程注入动态链接库并挂钩系统接口的做法，但注入技术极易触发软件反作弊或壳保护崩溃，也会被直接发起系统调用的恶意样本直接绕过。

Sandvisor 采用零注入的纯内核观测架构，在不修改目标进程地址空间的前提下，构建了从客体内核事件采集、无注入跨进程归因、宿主机持久化存储、离线磁盘取证到交互式行为检查器的完整数据管线。

![图 5 零注入内核行为遥测与离线取证管线](assets/fig5-behavior-telemetry-pipeline.svg)

图 5 描绘了行为遥测与离线取证子系统的六个核心阶段，数据流转过程如下：

1. 客体内核态事件过滤在 `Sandvisor.GuestAgent` 启动名为 `WinTaskMonTrace` 的 Windows 事件追踪（ETW）[^etw] 实时会话时生效。代理使用 `EnableTraceEx2` 传入第二版启用参数与 `EVENT_FILTER_TYPE_EVENT_ID` 白名单描述符，直接在操作系统内核态剔除无关事件，只将必需的事件编号送入用户态缓冲区。会话订阅五个核心内核提供者（`Microsoft-Windows-Kernel-Process`、`Kernel-File`、`Kernel-Registry`、`Kernel-Network` 与 `DNS-Client`）以及五个低频逃逸与外壳提供者（`WMI-Activity`、`Services`、`TaskScheduler`、`Shell-Core` 与 `AppModel-Runtime`）。
2. 血缘作用域与无注入关联引擎运行在客体代理内部。它以 Windows 作业对象（Job Object）[^jobobject] 的 `JOB_OBJECT_MSG_NEW_PROCESS` 通知为基准锁定目标进程树，同时使用 64 位进程启动键（`ProcessStartKey`）[^processstartkey] 唯一标识每个进程实例，彻底消除短周期进程退出后 PID 复用造成的父子血缘错乱。引擎为已退出的父进程保留 10 秒血缘宽限期，确保瞬时启动器退出后其派生的子进程仍能准确归属同一作用域。跨进程注入与系统服务脱离全部依赖内核事件关联完成，无需任何 DLL 注入。此外，采集器将处理后的事件写入有界环形缓冲，按需提取进程原生可执行图标（以 PNG 编码并限制单批提取量与缓存上限），并在用户请求时调用 `MiniDumpWriteDump`[^minidump] 生成目标进程的全内存转储经 HvSocket 传回宿主机。
3. 宿主机侧的行为遥测协调器通过 HvSocket 接收批量事件流，按沙盒标识写入独立的 SQLite WAL[^sqlitewal] 数据库（`<DataRoot>\telemetry\<sandboxId>.db`）。每个数据库启用预写日志模式、增量自动空间回收与内存临时表，内置 `meta`（含架构版本号）、`process_icons`、`processes`、`artifacts`、`file_events`、`registry_events`（带持久化自启标记）与 `network_events`（结合 DNS 事件完成域名回填）七张核心表。存储引擎执行可配置的滚动容量配额（默认 1024 MB，可在 64 MB 至 16384 MB 之间调整）：当数据库占用超过配额的 95% 时，自动按时间顺序裁剪最旧的 15% 明细记录并执行 `PRAGMA incremental_vacuum` 归还磁盘空间。宿主机同时提供参数化白名单查询构造器 `TelemetryFilterSqlBuilder`，在编译期固化每个页签允许查询的字段集合，未知字段默认闭锁返回空集，全部条件值严格通过参数绑定执行，防范查询注入并支持通配符转义与字节单位换算。
4. 离线 VHDX 差分引擎 `VhdxOfflineDiffer` 在沙盒运行结束后或用户手动触发扫描时，对沙盒产生的真实落盘文件进行二次核验，弥补内存瞬时事件可能错过的底层变更。为了防止同时挂载父模板盘与活跃差分盘引发 Windows 全局唯一标识分区表（GPT）[^gpt] 磁盘签名冲突，引擎严格以只读方式按顺序先后挂载父模板与活跃 VHDX，比对 `Users`、`ProgramData`、`Program Files`、`Windows\Temp` 与 `Windows\Tasks` 等关键目录。遍历每一级路径分量时，引擎都会严格阻断 NTFS 重解析点（Reparse Point）[^reparsepoint]，杜绝客体恶意构造符号链接逃逸读取宿主机文件。差分扫描为 64 MB 以内的产物计算 SHA-256[^sha256] 摘要（单次扫描上限 5000 条记录），并支持将选中文件安全打包导出为 ZIP 取证归档。
5. 宿主机桌面端的行为检查器工作台（Behavior Inspector）经由命名管道向后台分页拉取遥测与离线产物数据，提供行为图谱、进程树、文件产物、文件事件、注册表与网络六个专业视图。行为图谱采用类似威胁情报图谱的交互式画布（`BehaviorGraphCanvas`），内置椭圆碰撞推离物理引擎自动消解节点重叠，支持 0.35 倍至 2.2 倍平滑缩放、画布平移、世界坐标锁定点阵网格以及实体分类筛选芯片。进程树视图按真实父子血缘绘制垂直与折线引导线，展示提取自客体的进程原生图标、折叠后代计数徽章，以及直观标识越界逃逸手法的来源徽章。
6. 多条件筛选器与侧边取证抽屉贯通全部六个检查器页签。用户既可以点击任意表头打开单列筛选弹窗快速限定字段，也可以唤出全局多条件筛选对话框组合任意数量的 `AND` 与 `OR` 规则（支持等于、不等于、包含、不包含、开头匹配、大于、小于七种运算符与常用预设），筛选生效后在顶部以可移除芯片直观呈现。选中任意图谱节点、进程、文件产物或网络记录后，右侧独立抽屉同步展示完整命令行、SHA-256 哈希、注册表持久化路径、域名与端口详情，并支持一键触发在线进程全内存转储或离线产物 ZIP 导出。

为了在不注入代码的情况下识别典型的隐蔽执行与进程脱离手法，客体关联引擎综合比对事件头创建者、进程血缘与低频系统提供者。表 5 总结了各类跨进程脱离与激活信号的无注入归因规则。

表 5：零注入跨进程脱离与外壳激活归因规则

| 归因标识（Provenance） | 依赖的内核 ETW 信号源 | 无注入判定逻辑与防误报策略 |
| :--- | :--- | :--- |
| RemoteThread | Kernel-Process ThreadStart（事件 ID 3） | 作用域内进程向作用域外进程创建远线程时纳入监控，并对新创建直系子进程施加 500 毫秒启动期抑制以过滤正常初始化线程 |
| PpidSpoofed | Kernel-Process 进程启动事件头与负载 | 对比 ETW 事件头中的实际创建者 PID 与进程负载声明的父进程 PID，不一致且实际创建者在作用域内即标记父进程伪造 |
| Wmi | WMI-Activity（事件 ID 23）与 Kernel-Process | 关联作用域内进程发起的 WMI 进程创建请求，将 `WmiPrvSE.exe` 随后拉起的目标进程纳入血缘并标注来源 |
| Service | Services 提供者与 Kernel-Registry | 追踪作用域进程修改 `\Services\` 注册表项并触发服务启动的行为，自动排除早已运行超过 5 秒的既有 `svchost.exe` 实例 |
| ScheduledTask | TaskScheduler 提供者、文件与注册表事件 | 关联 `schtasks.exe`、`Windows\System32\Tasks` 文件写入及 `TaskCache\Tree` 注册表变更所触发的计划任务子进程 |
| ShellOpen / AppModel | Shell-Core 与 AppModel-Runtime | 结合目标路径与明确的 `PackageFullName` 精准追踪经由 Explorer 外壳动词和 MSIX[^msix] 打包应用激活的进程，避免引入全会话系统噪声 |

在宿主机查询层，为了在海量遥测明细中实现亚秒级过滤且杜绝动态拼接 SQL 带来的安全隐患，表 6 列出了参数化筛选引擎的约束机制。

表 6：参数化多条件筛选查询引擎安全与能力规范

| 机制维度 | 具体实现规则 | 工程目的 |
| :--- | :--- | :--- |
| 列名编译期白名单 | 每个检查器页签仅接受预定义字段集合，未知字段自动生成恒假条件 `1 = 0` | 防止恶意或异常字段名注入 SQL 语句，确保未知输入安全闭锁 |
| 全量参数化绑定 | 所有条件值统一转为 `SqliteParameter` 绑定参数，绝不拼接至查询字符串 | 消除 SQL 注入风险并提升 SQLite 查询计划缓存命中率 |
| 逻辑组合与运算符 | 支持全局 `AND` 与 `OR` 组合，覆盖精确、模糊、前缀与数值大小七类运算 | 满足安全分析人员对进程名、路径、字节大小与持久化标记的复合排查 |
| 域感知解析与转义 | 自动转义 `LIKE` 通配符（`\`），解析 `KB`/`MB`/`GB` 体积单位及布尔枚举值 | 让用户使用自然输入条件完成高准确度数据库端过滤 |

## 7. 进程生命周期、Shell 动词追踪与启动加速

日常桌面沙盒既要兼容绿色单文件程序、多进程安装包、压缩包、办公文档与现代 MSIX 应用，又必须准确识别退出时机并在数秒内完成启动响应。

### 7.1 三信号生命周期监测、Shell 动词启动与执行时序

许多 Windows 应用启动后会迅速派生多级子进程甚至交由系统外壳代理接管。安装器常先释放临时进程再自行退出，压缩包与文档通过资源管理器关联程序打开，MSIX 应用则由系统应用模型托管激活。若只监视首个拉起进程的退出码，往往会在程序界面刚呈现时就误判用户已关闭窗口。

Sandvisor 按目标文件类型实行精细路由。对于 `.exe` 与 `.com` 可执行程序，客体启动器以挂起状态调用 `CreateProcessExW`，通过 `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` 为其设置正常的 Explorer 父进程归属，先完成作业对象绑定与遥测作用域注册（`RegisterSuspended`），再恢复主线程运行，彻底消除进程启动初期的事件漏采窗口。对于 `.bat`、`.cmd`、`.msi` 与 `.ps1` 文件，启动器直接显式调用 `cmd.exe`、`msiexec.exe` 或 `powershell.exe` 托管运行。对于文件夹，启动器拉起独立进程实例 `explorer.exe /separate`。对于压缩包、MSIX 安装包、PDF 与办公文档等非可执行文件，启动器调用 `ShellExecuteExW` 执行系统外壳 `open` 动词（遇到 `ERROR_ELEVATION_REQUIRED` 时自动回退为 `runas` 提权动词），并依靠第 6 节所述的 `Shell-Core` 与 `AppModel-Runtime` 遥测关联将其纳入进程树。

在退出判定上，客体代理汇总三项实时信号：普通会话作业对象中的活跃进程计数、Session 0 特权作业对象中经 `AttachPid` 接管的提权进程计数，以及交互式窗口监视器统计的可见或最小化用户顶层窗口数（自动忽略任务栏与桌面外壳组件）。启动初期，代理对 Shell 与 MSIX 激活施加 10 秒激活宽限期，对 1.5 秒内快速退出的引导型可执行程序施加 5 秒启动宽限期；运行过程中，当所有可见用户窗口关闭且仅存无窗口后台残留进程时，代理在 6 秒静默宽限后平滑收尾，既避免安装器换壳误杀，也防止无界面常驻进程阻止临时沙盒回收。

```mermaid
%%{init: {'theme': 'neutral'}}%%
sequenceDiagram
    autonumber
    participant U as 用户与资源管理器
    participant C as sandvisor-cli / ShellExt
    participant S as Sandvisor.Service
    participant H as HCS / HCN / WFP / VirtDisk
    participant G as GuestAgent 与 TermService
    participant R as 独立 RAIL Worker 进程

    U->>C: 右键或拖拽目标文件与文件夹
    C->>S: Named Pipe IPC（附带路径与模式，校验 SID）
    S->>H: 认领热备实例或派生 VHDX 差分盘并下发 WFP 规则
    S->>G: 经 HvSocket 单次投递至独立收件箱或挂载 Plan 9
    R->>S: 连接 127.0.0.1 临时端口发起 RAIL 握手
    S-->>G: 经 HvSocket 透传标准 RDP/RAIL 流并回传 ETW 批次
    G-->>R: 在宿主机桌面呈现原生应用窗口、UAC 弹窗与安全边框
    Note over G: 三信号监测 Job Object、提权进程与交互窗口
    G->>S: 全部应用与进程树退出，通知进入排空阶段
    S->>H: 安全关机，离线差分落盘并删除或保留差分盘
```

图 6 展示了从触发启动到自动回收的完整时序，七个步骤分解如下：

1. 用户在资源管理器右键点击目标文件或文件夹，或者将其拖入 Sandvisor 主界面，由 `sandvisor-cli.exe`、现代菜单扩展 `Sandvisor.ShellExt` 或主界面发起请求。
2. 客户端将目标路径、生命周期与网络偏好封装为消息，经本地命名管道提交给 `Sandvisor.Service`，后台服务首先校验调用进程的 SID 合法性。
3. 后台服务按需调度虚拟化资源：临时模式优先从热备池认领匹配模板的待机机；持久化模式或未命中热备时，调用 `virtdisk.dll` 准备差分盘，下发 HCN 端点与四层内核 WFP 过滤规则，并通过 HCS 启动虚拟机。
4. 客体代理就绪后，后台服务通过 HvSocket 控制通道将单文件流式写入该沙盒专属的 `C:\SandvisorIncoming`，或经 Plan 9 与 MountMgr 将目录只读挂载入客体，并下发启动任务与遥测开关。
5. 宿主机拉起独立的 `--rail-worker` 工作进程连接后台服务暴露的本地环回临时端口，使用 DPAPI 解密的凭据完成自动握手与通道协商。
6. 后台服务将环回 TCP 流量经 HvSocket 透传至客体 `127.0.0.1:3389`，客体按文件类型挂起拉起可执行文件或调用 Shell 动词，同时通过同一通道将内核 ETW 遥测事件批量回传写入宿主机 SQLite WAL 数据库。
7. 应用窗口与 UAC 提权对话框以带隔离色边框的原生顶层窗口呈现在宿主机桌面上。当三信号监测确认全部应用与派生进程退出后，后台服务有序关机，按需执行离线 VHDX 差分扫描，最后物理删除临时差分盘或保留持久化差分盘。

### 7.2 启动延迟优化、热备池与休眠状态安全回退

冷启动一台完整的 Windows 11 虚拟机通常耗时 8 至 20 秒。HCS 提供了 `HcsSaveComputeSystem` 接口将虚拟机内存保存为休眠状态文件（`.vmrs`）以实现秒级恢复，但平台对此存在明确边界：一旦虚拟机挂载了 GPU-PV 显卡或 Plan 9 虚拟设备，HCS 就会拒绝执行内存挂起保存。

Sandvisor 采用双轨加速机制兼顾响应速度与高级设备能力。第一条轨道是后台热备池（Warm Standby Pool）。启用热备后，后台服务在空闲时预先引导一台基于默认模板的干净临时沙盒，完成后台客体代理版本校验与热更新后，开启 HCS 内存过量分配与冷页面回收提示，并将待机虚拟机暂停在零处理器占用的低功耗待命态，宿主机物理内存占用收敛至约 300 MB 至 500 MB。用户拖入或右键运行临时任务时，后台直接恢复并认领这台已就绪的待机机，注入文件并弹出 RAIL 窗口，响应时间缩短至 1 至 2 秒；热备被消耗后，后台再异步补充下一台。第二条轨道服务于未启用 GPU-PV 与 Plan 9 的轻量持久化沙盒，它们在退出时可将内存现场保存为 `.vmrs` 文件，下次直接恢复运行。

为了避免过期的休眠内存状态破坏系统一致性，Sandvisor 实现了严格的休眠状态失效与冷启动回退策略。当软件版本升级、用户创建或回滚磁盘快照、执行离线磁盘压缩、切换底层模板，或者为持久化沙盒新开启 GPU-PV 或 Plan 9 共享目录时，后台服务会自动清除并删除不再兼容的 `.vmrs` 文件，在下一次启动时安全回退至从完好的 `active.vhdx` 执行标准冷启动，确保用户数据完整无损。

```mermaid
%%{init: {'theme': 'neutral'}}%%
stateDiagram-v2
    [*] --> TemplateReady : 1. 母盘与只读软件模板就绪
    TemplateReady --> WarmStandby : 2. 后台预热、代理校验并暂停（0% CPU）
    TemplateReady --> ColdStarting : 2. 按需冷启动（持久化或指定模板）
    TemplateReady --> SavedState : 轻量持久化保存 .vmrs 内存现场
    SavedState --> Running : 兼容检查通过后秒级恢复
    SavedState --> ColdStarting : 升级、快照或设备变更失效后安全回退冷启动
    WarmStandby --> Running : 3. 认领恢复并注入任务（1 至 2 秒响应）
    ColdStarting --> Running : 客体启动完成并建立 RAIL 会话
    Running --> Draining : 4. 三信号监测到进程树与窗口全部退出
    Draining --> Destroyed : 5. 临时模式关机、按需取证并物理删除差分盘
    Draining --> Persisted : 5. 持久化模式关机落盘并保留差分盘
    Persisted --> ColdStarting : 下次运行重新挂载同一差分盘
    Destroyed --> [*]
```

图 7 描绘了沙盒实例的完整生命周期状态流转，五个编号阶段如下：

1. 模板就绪（TemplateReady）表示基础母盘与软件模板均已通过只读属性和父链完整性检查，具备派生实例的条件。
2. 实例准备阶段按场景分流为三条路径。热备池维护暂停态待机机（WarmStandby），用于高频临时任务的秒级认领；特定持久化沙盒或非常用模板进入标准冷启动（ColdStarting）；无 GPU-PV 与 Plan 9 设备的轻量持久化实例可从休眠状态（SavedState）恢复，若检测到升级、快照、压缩或设备拓扑变更导致 `.vmrs` 不兼容，系统自动丢弃旧休眠文件并平滑回退至冷启动。
3. 活跃运行（Running）期间，虚拟机与独立 RAIL Worker 维持单一会话，支持多应用窗口并发、UAC 提权投射、内核行为遥测采集，以及边框颜色、行为监控开关、兼容网络模式与 Plan 9 共享目录的运行期即时热更新。
4. 退出排空（Draining）在三信号监测确认所有应用窗口、普通作业对象与特权作业对象全部归零后进入。系统等待短暂宽限期以兼容程序自重启，随后执行有序关机并刷写虚拟磁盘缓存。
5. 终态处置按生命周期类型执行清理或留存。临时沙盒进入销毁态（Destroyed），删除差分盘、临时网络端点与 WFP 规则，并触发热备池异步补位；持久化沙盒进入保留态（Persisted），完整保留差分盘与行为数据库供下次续用。

### 7.3 传统级联与 Windows 11 一级右键菜单双轨集成

Sandvisor 同时提供两种 Windows 资源管理器右键菜单集成模式，并共用底层的命令行启动器与命名管道协议。第一种是免签名的传统当前用户级联菜单，安装与移除只操作 `HKCU\Software\Classes`，无需管理员弹窗，通过 `ExtendedSubCommandsKey` 引用统一的子命令组，在 Windows 11 的“显示更多选项”或 `Shift + F10` 菜单中即装即用。第二种是面向 Windows 11 原生体验的一级现代右键菜单扩展 `Sandvisor.ShellExt`，基于 .NET 10 Native AOT 实现原生 `IExplorerCommand` COM 接口，通过 MSIX 稀疏包注册，使 Sandvisor 入口直接显示在 Windows 11 主右键菜单顶层。

```mermaid
%%{init: {'theme': 'neutral'}}%%
flowchart LR
    A["1. 资源管理器选中目标<br/>文件 / 文件夹 / 目录空白处"] --> B["2. 一级 ShellExt 稀疏包<br/>或 HKCU 传统级联菜单"]
    B --> C1["3. 在临时沙盒中运行<br/>退出后自动清理"]
    B --> C2["3. 在持久化沙盒中运行<br/>保留数据至下次"]
    B --> C3["3. 选择模板或指定沙盒<br/>呼出 Fluent 配置界面"]
    C1 --> D["4. sandvisor-cli.exe<br/>Native AOT 轻量启动器"]
    C2 --> D
    C3 --> E["5. Sandvisor.App<br/>桌面管理与选择界面"]
    D --> F["5. Named Pipe IPC<br/>移交 Sandvisor.Service 执行"]
    E --> F
```

图 8 展示了右键菜单从触发到任务下发的五个步骤：

1. 用户在资源管理器中右键点击任意文件（`*`）、文件夹（`Directory`）或目录空白区域（`Directory\Background`）。
2. 资源管理器按当前系统安装状态加载 Windows 11 一级 `Sandvisor.ShellExt` 菜单项，或展开 `HKCU\Software\Classes` 下的传统级联子菜单。
3. 菜单呈现三项清晰入口：在临时沙盒中运行、在持久化沙盒中运行，以及选择指定模板或已有沙盒。
4. 直接运行项调用原生编译的 `sandvisor-cli.exe`，使用 `%1` 传递目标文件或文件夹路径，使用 `%V` 传递空白处对应的目录路径。
5. 命令行启动器在毫秒内通过命名管道将请求移交 `Sandvisor.Service` 并退出；若用户选择自定义配置，则唤醒 `Sandvisor.App` 确认参数后再提交后台服务。表 7 汇总了传统注册表级联菜单的键值定义。

表 7：传统级联右键菜单注册表结构（均位于 HKCU\Software\Classes 下）

| 注册表键路径 | 关键值名称 | 设定内容 | 说明 |
| :--- | :--- | :--- | :--- |
| `*\shell\Sandvisor` | MUIVerb 与 ExtendedSubCommandsKey | 菜单显示名与 `Sandvisor.ContextMenu` | 针对任意文件、安装包、压缩包与文档的右键入口 |
| `Directory\shell\Sandvisor` | MUIVerb 与 ExtendedSubCommandsKey | 菜单显示名与 `Sandvisor.ContextMenu` | 针对选中文件夹的右键入口 |
| `Directory\Background\shell\Sandvisor` | MUIVerb 与 ExtendedSubCommandsKey | 菜单显示名与 `Sandvisor.ContextMenu` | 针对文件夹空白处的右键入口，使用 `%V` 传参 |
| `Sandvisor.ContextMenu\shell\RunEphemeral\command` | (Default) | `sandvisor-cli.exe run --mode ephemeral "%1"` | 认领热备或新建临时差分盘运行并在退出后清理 |
| `Sandvisor.ContextMenu\shell\RunPersistent\command` | (Default) | `sandvisor-cli.exe run --mode persistent "%1"` | 使用默认或关联的持久化沙盒运行并保留状态 |
| `Sandvisor.ContextMenu\shell\RunCustom\command` | (Default) | `sandvisor-cli.exe choose "%1"` | 唤醒桌面界面让用户挑选模板、网络或已有沙盒 |

在跨系统执行边界上，绿色便携软件、独立安装包（`.exe`、`.msi`、`.msix`）、脚本、压缩包、文档与项目源码目录均可在沙盒中直接运行或通过 Shell 动词打开。若用户直接右键或拖入宿主机 `C:\Program Files` 下已经安装的大型商业软件主程序，由于客体拥有独立的注册表与系统组件目录，直接运行通常会缺少宿主机依赖库。桌面界面在检测到该路径模式时会给出清晰引导，建议用户将原始安装包送入软件模板或持久化沙盒内完成安装。

## 8. 软件工程架构、升级生命周期与 Fluent 桌面界面

### 8.1 .NET 10 Native AOT 七模块架构与垂直功能组织

Sandvisor 全部七个工程统一采用 C# 14 与 .NET 10 Native AOT[^nativeaot] 开发，不引入 C++ 混合构建，宿主机与客体机均无需预装 .NET 运行时。整套代码依托 `System.Text.Json` 编译期源生成完成 HCS、HCN、IPC 与状态持久化序列化，并借助 `[LibraryImport]` 与禁用运行时封送的 `CsWin32`[^cswin32] 直接绑定底层系统 DLL。

在代码组织方式上，核心项目按垂直业务域内聚划分。行为遥测、网络隔离、虚拟存储、编排引擎与远程窗口管线各自沿着 `Core/Telemetry`、`GuestAgent/Telemetry`、`Service/Telemetry`、`App/Inspector`、`App/Rail`、`Core/Networking`、`Core/Storage` 与 `Service/Orchestration` 等特性目录对齐，缩短跨层协议变更的修改半径，使同类数据结构、协议契约与业务协调保持单一归属。表 8 列出了七个 Native AOT 工程的形态、依赖与职责边界。

表 8：Sandvisor 七模块 Native AOT 工程结构

| 工程模块名称 | 进程形态与权限 | 主要技术组件 | 核心职责 |
| :--- | :--- | :--- | :--- |
| Sandvisor.Core | Native AOT 兼容类库 | CsWin32、System.Text.Json 源生成 | 封装 HCS、HCN、WFP、VirtDisk、HvSocket、配置模型与 `Core/Telemetry` 共享契约 |
| Sandvisor.Service | Windows 服务（LocalSystem） | Sandvisor.Core、Microsoft.Data.Sqlite | 编排 VM 生命周期、热备池、磁盘链、离线差分、WFP、状态迁移与 `Service/Telemetry` SQLite WAL |
| Sandvisor.GuestAgent | 客体 Windows 服务（LocalSystem） | Sandvisor.Core、CsWin32 | 运行于客体内部，处理 HvSocket 转发、MountMgr Plan 9、Job Object、UAC 接管、热更新与 `GuestAgent/Telemetry` 内核 ETW |
| Sandvisor.Cli | 控制台程序（标准用户） | Sandvisor.Core | 响应命令行与右键菜单触发，经命名管道快速投递任务指令 |
| Sandvisor.App | 桌面界面与独立 `--rail-worker`（标准用户） | Avalonia 12、CommunityToolkit.Mvvm、Devolutions.MsRdpEx | 提供 Fluent 桌面中心、`App/Inspector` 行为检查器、引导向导、托盘服务与隔离 RAIL 工作进程 |
| Sandvisor.Setup | 自包含安装与升级器（管理员） | Sandvisor.Core、CsWin32 | 校验 `manifest.sha256`、执行备份与原子升级回滚、注册服务与降权拉起桌面主程序 |
| Sandvisor.ShellExt | 原生 COM 扩展（标准用户） | Native AOT COM 导出 | 实现 `IExplorerCommand` 接口，以 MSIX 稀疏包形式集成 Windows 11 一级现代右键菜单 |

### 8.2 升级生命周期、版本化持久化与客体代理热更新

一款面向长期使用的桌面虚拟化产品，必须在版本迭代时保障既有基础母盘、软件模板、持久化沙盒与历史行为数据库平稳过渡，而不能要求用户重建环境。Sandvisor 围绕单一事实版本号、非破坏性迁移、父盘不可变与客体代理自动热更新设计了完整的升级生命周期。

版本号统一定义在仓库根目录 `Directory.Build.props` 中，作为全部七个工程的程序集版本、发布包清单与客体代理期望版本的单一事实来源。当用户运行 `Sandvisor.Setup` 执行就地升级时，安装引擎首先核对发布包内 `manifest.sha256` 的完整性，随后停止旧版后台服务并将现役二进制备份至 `.rollback-*` 目录。若替换文件或重启服务过程中发生任何异常，安装器立即从备份目录回滚全部二进制，防止系统陷入半损坏状态。升级成功后，尽管安装器自身运行在管理员权限下，它通过检索桌面外壳进程（Explorer）的主访问令牌，经 `OpenProcessToken`、`DuplicateTokenEx` 与 `CreateProcessWithTokenW` 以当前登录用户的标准权限拉起 `Sandvisor.App.exe`。这种降权启动确保了用户界面特权隔离（UIPI）[^uipi] 不会阻断标准权限资源管理器向 Sandvisor 主界面拖放文件。

在持久化数据演进方面，宿主机全局状态文件 `state.json` 显式携带整型 `SchemaVersion` 字段，每次落盘均采用写入 `.tmp` 临时文件、开启 `WriteThrough` 强制刷盘后再原子替换的方式，防止意外断电损坏配置。每个沙盒的 SQLite 遥测数据库同样在 `meta` 表记录 `schema_version`。每当新版服务加载旧版 `state.json` 或旧版遥测数据库时，迁移引擎都会在修改结构前自动创建带时间戳的预迁移备份文件，随后执行非破坏性的向前升级，保留用户已有的沙盒定义、模板映射与历史取证记录。与此同时，已封存的基础母盘与软件模板 VHDX 文件在升级全程保持严格只读不可变，既不原地改写也不要求重新下载 ISO 制作母盘。

客体代理 `Sandvisor.GuestAgent` 的更新采用基于版本号与 SHA-256 校验的 HvSocket 静默热更新机制，避免因升级客体代理而破坏母盘只读性。宿主机与客体建立控制通道后，首先执行带版本查询的心跳握手，将客体上报版本与宿主机内置期望版本比对。若客体代理落后，宿主机经 HvSocket 将新版原生二进制写入客体代理同级目录的 `.next` 暂存文件，并下发携带 SHA-256 摘要的 `UpgradeAgent` 指令。客体代理核对哈希无误后，先将新文件权限重置为继承目录标准 ACL，再通过 `MoveFileExW` 将运行中的旧可执行文件原子重命名为 `.prev` 并把 `.next` 提升为正式可执行文件，随后以脱离作业对象的独立子进程执行服务平滑重启；新版本启动后自动清理残留的 `.prev` 文件。对于临时沙盒，热备池会在后台预热阶段静默完成该热更新流程再暂停待机机，用户点击启动时完全感知不到额外延迟；对于持久化沙盒，首次启动更新后的新版本二进制会自然写入该沙盒的 `active.vhdx` 差分盘，后续运行永久生效。表 9 汇总了升级生命周期各层的保护与回退策略。

表 9：升级生命周期与数据兼容性保障策略

| 升级对象 | 版本标识与校验机制 | 保护与自动回退策略 |
| :--- | :--- | :--- |
| 宿主机二进制组件 | `Directory.Build.props` 单一版本号与 `manifest.sha256` | 升级前备份至 `.rollback-*`，异常自动回滚，结束后降权拉起主界面避开 UIPI |
| 全局状态 `state.json` | 整型 `SchemaVersion` 与 `WriteThrough` 原子替换 | 迁移前自动保留预迁移备份文件，非破坏性升级既有沙盒与模板记录 |
| 分沙盒行为数据库 | `meta` 表 `schema_version` 追踪 | 结构升级前自动备份数据库，保护历史行为取证记录不丢失 |
| 基础母盘与软件模板 | 文件系统只读锁与父链依赖检查 | 升级全程严格保持父盘 VHDX 不可变，无需重做母盘 |
| 客体代理 `GuestAgent` | 版本号比对与 SHA-256 校验 | HvSocket 流式写入 `.next` 原子切换，热备池后台无感升级，持久化首启落盘 |
| 休眠内存文件 `.vmrs` | 绑定升级版本、快照链与设备拓扑指纹 | 检测到版本升级、快照回滚、压缩或设备变更时自动清理并安全回退冷启动 |

### 8.3 Windows 11 Fluent 桌面界面与运行期热编辑架构

桌面管理界面 `Sandvisor.App` 基于 Avalonia 12 与 Windows 11 Fluent Design System[^fluent] 构建，主窗口启用原生 Mica[^mica] 背景材质并自动跟随系统明暗主题与强调色，在节能或远程场景下平滑回落为纯色表面。界面全程采用统一的开源 Lucide 细线条轮廓图标，不引入厚重填充块或装饰渐变。文案与资源覆盖完整的中英文双语（前端界面与核心库键位全部保持 100% 双向对等，后台服务支持按请求作用域动态切换本地化输出）。

为满足高频键鼠操作与精细排查的平衡，界面采用双层可折叠轨道布局。最左侧的主导航栏支持平滑动画折叠（展开宽 204 像素，折叠宽 58 像素），顶部聚焦面向日常用户的“快速启动”主页，下方依次排列沙盒实例、软件模板、基础镜像、行为检查器与活动日志五个专业视图，底端锚定通俗易懂的热备待机状态块与系统设置入口。进入“沙盒实例”视图后，左侧提供支持折叠与鼠标拖拽自由调节宽度的沙盒主列表轨道，右侧以六页签工作区呈现选中实例的状态概览（含实时资源指标、精简进程树与一键跳转行为检查器）、常规设置、网络隔离、共享目录与外设、计算配额以及快照管理。

沙盒编辑模型直接区分运行期热生效项与重启生效项。无论是运行中的持久化沙盒，还是正在执行的临时沙盒，用户均可在详情页即时修改隔离色边框、开关行为监控、切换兼容的 NAT 模式与网络白名单，以及在已挂载 Plan 9 设备的实例上动态增删共享目录，全部变更立即同步至客体、WFP 会话与 RAIL Worker 窗口。涉及底层虚拟硬件拓扑的处理器核心数、内存上限、GPU-PV 开关以及断网或桥接网卡切换，则在持久化沙盒上提示重启生效，并在运行中的临时沙盒上明确锁定，避免产生歧义预期。此外，桌面端内置首次运行引导向导（逐步检查宿主机虚拟化环境、导入 Windows ISO 与制作首块母盘）、常驻系统托盘快速入口，以及活动日志页的一键诊断归档导出（自动打包脱敏后的 `state-redacted.json`、宿主机环境摘要、系统时间线与近期运行日志）。

![图 9 Windows 11 Fluent 桌面主界面与独立无缝窗口协同布局](assets/fig8-fluent-ui-layout.svg)

图 9 展示了 Fluent 桌面主界面与独立 RAIL 工作进程窗口的协同结构，五个编号区域说明如下：

1. 可折叠左侧主导航栏将日常启动入口与进阶管理清晰分层。顶部高亮默认进入的“快速启动”视图，下方排列沙盒实例、软件模板、基础镜像、行为检查器与活动日志，底部固定显示待机沙盒就绪状态与系统设置入口。
2. 主界面中上方采用一体化的左右分栏快速启动编排区，左侧 56% 为内凹式虚线拖拽投放井。用户可将单个或多个文件、安装包、压缩包与文件夹直接拖入，也可通过底部图标按钮浏览文件、目录或按 `Ctrl + V` 粘贴剪贴板路径，触发单文件独立收件箱投递或目录只读挂载。
3. 编排区右侧 44% 紧邻目标与启动偏好面板，以直白的分段开关表达运行目标（新建沙盒或已有沙盒）、关闭后处理（自动清空或保留数据）、网络权限（断网、仅公网或自定义）以及软件环境模板选择。
4. 主界面下方以简洁的细分割线列表展示常用与正在运行的沙盒。运行中的条目实时呈现窗口数与运行期热编辑能力，并可直接跳转至行为检查器；每一行同时也是独立的拖放目标，可将新文件精准投递至对应沙盒。
5. 启动触发后，独立的 RAIL Worker 进程在宿主机桌面直接生成脱离主界面的原生应用窗口与 UAC 提权对话框。DWM 边框管理器为其包裹同色隔离边框与 Z 序贴合保护，三信号生命周期引擎监测到全部应用退出后自动执行清理或保存。

完整的产品功能矩阵与典型使用场景故事见独立文档 `docs/feature-list.md`。

## 9. 已知技术约束与平台边界应对

表 10 汇总了 Windows 虚拟化与桌面子系统的关键平台级技术约束，以及 Sandvisor v1.0 在架构层面落实的工程应对方案。

表 10：平台技术约束与架构应对措施

| 技术约束 | 影响范围 | Sandvisor v1.0 架构应对措施 |
| :--- | :--- | :--- |
| HCS 挂载 GPU-PV 或 Plan 9 时不支持内存挂起保存 | 启用显卡加速或实时共享目录的沙盒无法保存 `.vmrs` 状态 | 临时沙盒采用后台暂停态热备池实现 1 至 2 秒响应；轻量持久化沙盒保留休眠恢复，变更设备拓扑时自动失效旧 `.vmrs` 回退冷启动 |
| Windows 11 Home 客体机不含远程桌面服务端 | 无法用 Home 版 ISO 作为基础母盘支持 RAIL 无缝窗口 | 宿主机完整兼容 Home 与 Pro；首次运行引导与镜像导入向导校验 ISO 版本，要求使用 Pro、Enterprise 或 Education 版 |
| Windows 11 22H2 及以上版本调用 HCN 与 WFP 要求系统高权限 | 普通用户及 Hyper-V 管理员组直接调用网络接口会失败 | 拆分 LocalSystem 权限的 `Sandvisor.Service`，所有虚拟化与内核网络过滤请求经 SID 核验的命名管道代理执行 |
| Windows 11 Home 宿主机缺少 VMMS 本地服务证书 | 仅开启虚拟机平台时首次引导 HCS 虚拟机认证失败 | 后台服务初始化时自动检测并签发标准本地虚拟化服务证书，免除手工配置 |
| 管理员安装器直接拉起界面会触发 UIPI 拖放拦截 | 标准权限资源管理器无法向高权限桌面窗口拖拽文件 | `Sandvisor.Setup` 完成升级后复制 Explorer 主令牌降权拉起 `Sandvisor.App.exe`，保证拖拽交互畅通 |
| WinFsp 默认目录连接点导致 UAC AppInfo 路径校验失败 | 从 Plan 9 共享目录直接运行提权安装程序报路径未找到 | 绕过默认目录连接点辅助，直接向 Windows MountMgr 注册规范卷符号链接并通过 `SetVolumeMountPointW` 挂载 |
| HCS 内存过量分配下过小页面文件易触发虚拟提交耗尽 | 多实例或热备压低物理内存时大型应用容易崩溃 | 母盘构建阶段关闭客体休眠并显式固定 `C:\pagefile.sys` 为 2048 MB 下限与 6144 MB 上限 |
| 同时挂载父子 VHDX 触发 GPT 磁盘签名冲突与符号链接风险 | 离线磁盘比对可能引发卷冲突或被恶意链接诱导读取宿主机文件 | `VhdxOfflineDiffer` 严格以只读方式顺序先后挂载父盘与活跃盘，遍历每一级目录时彻底阻断 NTFS 重解析点 |
| HCS 仅支持 UEFI Class 3 且不支持运行期热插拔虚拟网卡 | 不支持旧版 Legacy BIOS 镜像，断网与联网切换需重启生效 | 统一采用 Gen 2 UEFI 镜像；在兼容 NAT 模式下通过内核 WFP 动态会话即时应用网络模式与白名单变更 |

## 术语注释

[^hypervisor]: Hypervisor（虚拟机监控程序）是运行在操作系统之下的底层虚拟化软件层。它接管物理处理器与内存调度，在同一台物理计算机上划分出彼此硬件隔离的多个虚拟运行环境。

[^slat]: SLAT（Second Level Address Translation，二级地址转换）是现代处理器提供的硬件内存虚拟化机制（Intel 称为 EPT，AMD 称为 NPT）。它将虚拟机内部物理地址映射到宿主机真实物理内存，防止虚拟机越界读写宿主机内存。

[^whp]: WHP（Windows Hypervisor Platform，Windows 虚拟机监控程序平台）是微软公开的最底层虚拟化用户态接口（`WinHvPlatform.dll`），仅提供虚拟处理器运行与内存页映射原语，不包含虚拟外设模拟。

[^wmi]: WMI（Windows Management Instrumentation）是 Windows 的系统管理框架，既用于传统 Hyper-V 管理器的底层控制，也常被脚本或程序用于跨进程触发目标启动。

[^hcs]: HCS（Host Compute System API，主机计算系统接口）是 Windows 10 1809 及以上版本提供的现代虚拟化编排 C 接口（`computecore.dll` 与 `computestorage.dll`），通过标准化 JSON 文档创建和管理虚拟机与容器。

[^hcn]: HCN（Host Compute Network API，主机计算网络接口）是与 HCS 配套的系统网络编排接口（`computenetwork.dll`），用于创建和管理虚拟交换机、NAT 网关、网络端点及访问控制规则。

[^wsl2]: WSL 2（Windows Subsystem for Linux 2）是微软官方的 Linux 子系统，底层通过 HCS 与 HCN 运行轻量级虚拟机实现与 Windows 的集成。

[^wsb]: Windows Sandbox（Windows 沙盒）是 Windows 10 与 Windows 11 Pro 及以上版本内置的一次性桌面隔离环境，同样基于 HCS 架构构建，但不支持持久化保留状态。

[^vmp]: Virtual Machine Platform（虚拟机平台）是 Windows 10 与 Windows 11 内置的可选系统功能，提供运行 HCS 虚拟机所需的核心虚拟化支撑，面向 Windows 11 Home 版本开放。

[^uac]: UAC（User Account Control，用户账户控制）是 Windows 的权限提升保护机制。普通权限程序请求管理员操作时，系统弹出确认框请求用户授权。

[^namedpipe]: Named Pipe（命名管道）是 Windows 提供的本机进程间通信机制，支持双向字节流传输，并允许服务端通过内核接口核验连接客户端的真实身份。

[^sid]: SID（Security Identifier，安全标识符）是 Windows 为每个用户账户、用户组和登录会话分配的唯一标识，用于权限校验与访问控制。

[^vmbus]: VMBus（虚拟机总线）是 Hyper-V 架构中宿主机与虚拟机之间的高速通信通道。虚拟磁盘、虚拟网卡、图形传输与 HvSocket 均运行在 VMBus 之上。

[^vhdx]: VHDX（Hyper-V Virtual Hard Disk v2）是微软虚拟硬盘格式，单盘上限 64 TB，具备日志保护，并原生支持父子结构的写时复制差分磁盘链。

[^cow]: Copy-on-Write（写时复制）是一种存储共享机制。多个实例共享同一份只读原始数据，仅当某个实例写入修改时，系统才将变更内容写入该实例专属的新数据块中。

[^rdp]: RDP（Remote Desktop Protocol，远程桌面协议）是微软制定的图形界面与外设远程传输协议，支持画面压缩、键鼠输入同步以及剪贴板、音频和设备重定向。

[^rail]: RAIL（Remote Applications Integrated Locally，本地集成远程应用，规范代号 MS-RDPERP）是 RDP 的扩展协议。它允许远程系统按单个应用程序窗口而非整张桌面的粒度投射界面，使远程软件融入本地桌面与任务栏。

[^rdpegfx]: MS-RDPEGFX（Remote Desktop Protocol Graphics Pipeline Extension）是现代 RDP 的图形管线扩展协议，支持按窗口合成图像表面以及基于 H.264 与 AVC 的硬件视频编码，提升文字清晰度与画面流畅度。

[^hvsocket]: HvSocket（Hyper-V Socket，套接字地址族 `AF_HYPERV`）是运行在 VMBus 之上的跨虚拟机流式套接字通信机制。它通过虚拟机 GUID 和服务 GUID 寻址，不依赖虚拟网卡或 TCP/IP 网络。

[^dwm]: DWM（Desktop Window Manager，桌面窗口管理器）是 Windows 的合成窗口管理器，负责汇总各应用程序窗口表面、管理阴影与边框尺寸并最终输出到显示器。

[^gpupv]: GPU-PV（GPU Paravirtualization，显卡半虚拟化）是 Windows WDDM 图形驱动模型提供的虚拟化能力，允许宿主机与多个虚拟机同时共享同一块物理显卡的渲染、计算与编解码硬件资源。

[^vrd]: VRD（Virtual Render Device，虚拟渲染设备）是启用 GPU-PV 后出现在客体 Windows 中的半虚拟化图形设备，负责将客体应用的图形调用转发给宿主机显卡驱动执行。

[^warp]: WARP（Windows Advanced Rasterization Platform）是 Windows 内置的纯 CPU Direct3D 软件光栅化引擎，在未开启显卡加速的虚拟化环境中提供稳定的图形兜底支持。

[^msrdpex]: Devolutions.MsRdpEx 是开源的微软远程桌面客户端扩展与托管封装库。它的 .NET 10 源生成 COM 模式允许在不依赖旧版 WinForms ActiveX 框架的前提下，以 Native AOT 方式直接驱动 `mstscax.dll`。

[^dpapi]: DPAPI（Data Protection API，Windows 数据保护接口）是操作系统内置的本地加解密接口，可将沙盒登录凭据绑定到当前宿主机用户账户加密保存，避免明文泄露。

[^vfp]: VFP（Virtual Filtering Platform，虚拟过滤平台）是运行在 Hyper-V 虚拟交换机内部的数据包过滤引擎，可在流量离开虚拟机网卡时直接执行防火墙规则与地址转换。

[^wfp]: WFP（Windows Filtering Platform，Windows 过滤平台）是 Windows 内置的宿主机内核网络过滤框架，支持在地址转换前后的多个协议栈层级按优先级拦截或放行网络包。

[^acl]: ACL（Access Control List，访问控制列表）是一组按优先级排列的放行或阻断规则，用于限定网络端点或文件对象允许访问的主体、地址与操作范围。

[^plan9]: Plan 9（9P 协议）是一种轻量级分布式文件系统共享协议。Windows HCS 原生内置基于 HvSocket 的 Plan 9 服务端，允许宿主机在不开放网络共享端口的情况下将目录安全暴露给虚拟机。

[^winfsp]: WinFsp（Windows File System Proxy）是经过正式代码签名的开源 Windows 用户态文件系统代理框架。它允许客体程序将远程或虚拟存储挂载为标准本地文件系统卷，避免自行开发与签名内核驱动。

[^appinfo]: AppInfo（Application Information Service，应用程序信息服务）是 Windows 负责处理 UAC 权限提升与核验目标程序签名路径的系统服务。

[^mountmgr]: MountMgr（Windows Mount Manager，挂载管理器）是 Windows 内核负责管理磁盘卷标识与规范卷符号链接（`\??\Volume{GUID}\`）的核心子系统。

[^etw]: ETW（Event Tracing for Windows，Windows 事件追踪）是操作系统内置的高性能内核与用户态追踪机制，支持直接在内核侧按事件编号过滤进程、文件、注册表与网络活动。

[^jobobject]: Job Object（作业对象）是 Windows 内核提供的进程容器机制。加入作业对象的进程所派生的全部子进程都会自动继承同一集合，便于精准监控整棵进程树的生命周期。

[^processstartkey]: ProcessStartKey（进程启动键，内核字段为 `ProcessSequenceNumber`）是 Windows 为每次进程创建分配的全局单调递增 64 位整数，用于在进程退出且 PID 被系统回收复用后依然精确区分不同进程实例。

[^minidump]: MiniDumpWriteDump 是 Windows 调试支持库（`dbghelp.dll`）提供的进程内存快照接口，支持按完整内存模式导出运行中进程的地址空间供离线逆向与取证分析。

[^sqlitewal]: SQLite WAL（Write-Ahead Logging，预写日志模式）是 SQLite 嵌入式数据库的并发写入机制，允许宿主机写入遥测事件流的同时支持桌面行为检查器并发分页读取，互不阻塞。

[^gpt]: GPT（GUID Partition Table，全局唯一标识分区表）是现代 UEFI 系统使用的磁盘分区结构。每个磁盘头包含唯一磁盘标识符，若同时挂载两块具有相同标识的父子虚拟磁盘会引发系统冲突。

[^reparsepoint]: Reparse Point（NTFS 重解析点）是 Windows 文件系统中用于实现符号链接、目录连接点与挂载点的扩展属性，离线扫描不可信磁盘时必须逐层阻断以防止路径穿越宿主机。

[^sha256]: SHA-256 是密码学安全散列算法，用于为离线提取的文件产物生成唯一指纹，并在软件升级与客体代理热更新阶段核验二进制完整性。

[^msix]: MSIX 是微软现代 Windows 应用打包格式，支持声明式系统扩展（如稀疏包注册 Windows 11 一级右键菜单）与清洁卸载。

[^nativeaot]: Native AOT（Ahead-of-Time Compilation，预先编译）是 .NET 平台的本机编译模式。它在构建阶段直接将 C# 代码编译为独立机器码程序，运行时无需即时编译也不依赖预装 .NET 运行时。

[^cswin32]: CsWin32 是微软官方维护的 C# 源生成器，依据 Windows SDK 元数据在编译期自动生成类型安全且兼容 Native AOT 的 Win32 原生函数绑定。

[^uipi]: UIPI（User Interface Privilege Isolation，用户界面特权隔离）是 Windows 安全边界机制，阻止低权限或标准权限进程（如普通桌面资源管理器）向高权限管理员窗口发送窗口消息或拖放数据。

[^fluent]: Fluent Design System 是微软为 Windows 11 制定的桌面设计规范，强调清晰的层级结构、自适应明暗主题以及一致的控件交互反馈。

[^mica]: Mica 是 Windows 11 桌面窗口管理器提供的动态材质效果，将桌面壁纸色彩柔和融入应用窗口背景层，在低图形开销下提供清晰的窗口层次。
