[English](03-rail-latency-standby-and-gpupv.md) | **简体中文** | [架构总览](README.zh-CN.md)

# 第三章：无缝 RAIL 窗口、首屏启动加速、后台预热与混合 GPU-PV

## 1. 不依赖网络的 RAIL 显示、协议加固与 DWM 安全边框

### 嵌套桌面与网络版 RDP 在日常隔离中的局限

传统桌面虚拟机将整套客机桌面渲染在单一视口内。该视口自带独立任务栏、开始菜单、桌面背景与窗口切换列表。用户在宿主机浏览器与沙盒文档之间切换时，需要在两套桌面之间反复跳转焦点。这种割裂会破坏多显示器布局与正常的 Alt+Tab 工作流。

微软在远程桌面协议（RDP）[^rdp]上提供的本地集成远程应用（RAIL）[^rail]扩展消除了嵌套桌面框。配合图形管线扩展（RDPEGFX）[^rdpegfx]，RAIL 逐个追踪客机顶层窗口。它随后在宿主机 Windows 11 桌面上生成对应的原生窗口。沙盒窗口可跨多块显示器自由拖动，参与宿主机 Alt+Tab 切换，并在宿主机任务栏中自然分组。

常规 RDP 依赖虚拟网卡上的 TCP/IP 协议栈。在断网沙盒与无网卡 VPN 隧道沙盒中，该依赖会失效。这两种模式都不挂载虚拟网卡，以消除二层与三层网络暴露面。显示传输因此必须在没有虚拟网卡的条件下稳定工作。

### 双环回 `SVA1` HvSocket RAIL 通道

Hyper-V 在 VMBus[^vmbus] 上提供 Hyper-V 套接字（HvSocket）[^hvsocket]。它可跨虚拟化边界建立字节流，无需网卡或虚拟交换机。在客机内部，Windows 远程桌面服务监听客机环回地址（`127.0.0.1:3389`）。即使虚拟机没有网卡，该监听依然有效，并以传输层安全（TLS）[^tls]加密保护凭据与画面帧。

Sandvisor 通过双环回桥接将宿主机与客机连接起来。在虚拟机内，沙盒代理的 HvSocket 监听仅接受父分区宿主机连接，并拒绝客机环回对端。每条显示流都先完成基于每次开机随机 256 位会话密钥的 `SVA1` 单往返双向 HMAC-SHA256[^hmac] 握手。只有双向认证通过后，代理才将字节转发至 `127.0.0.1:3389`。

在宿主机侧，特权后台服务为每个运行中的沙盒开放临时 `127.0.0.1` 环回监听端口，并与该 HvSocket 通道配对。因为宿主机上任意进程都能连接 `127.0.0.1`，桥接器在转发字节前会先认证每个入站套接字。它调用 `GetExtendedTcpTable` 查询内核 TCP 连接表，解析发起连接的客户端进程号（PID）。它同时核验进程创建时间戳，防止 PID 复用竞争。每次连接都会核对与沙盒所有者一致的安全标识符（SID）[^sid]。官方签名版本还会校验 Authenticode[^authenticode] 签名，只允许该沙盒专属的宿主机 RAIL 工作进程通行。

### 纯 Win32 零 Avalonia 无头 RAIL 工作进程

每个运行中的沙盒在宿主机用户空间都拥有独立的 RAIL 工作进程，与托盘宿主及管理窗口隔离。这些无头工作进程不加载任何跨平台 UI 框架或 Skia 图形库。进程内托管 Windows 远程桌面 ActiveX 控件（`mstscax.dll`）[^mstscax]。它驻留在未显示的原生 Win32 弹出窗口句柄（HWND）[^hwnd]中。桌面窗口管理器（DWM）[^dwm]的隐身属性会让该容器保持不可见。该隐藏容器锚定在主显示器原点 `(0, 0)` 且不激活。这让 `mstscax.dll` 能读取显示器尺寸与缩放，同时避免弹出可见外框。

组件对象模型（COM）[^com]回调与 ActiveX 事件要求单线程亲和。托管 `mstscax.dll` 因此需要 Win32 单线程套间（STA）[^sta]消息循环。Sandvisor 为每个工作进程运行专用的纯消息窗口（`HWND_MESSAGE`）STA 调度器。跨线程投递用原子标志合并唤醒消息，防止高频事件撑爆 Win32 消息队列。`mstscax.dll` 内部的同步 COM 调用会运行嵌套模态消息循环，可能提前吞掉唤醒通知。调度器因此持续排空队列直至完全为空，避免待办任务搁浅。关闭请求会把退出前清理推迟到可重入排空深度归零之后，再投递 `PostQuitMessage`。延迟清理可避免在活动 COM 回调或 WinEvent 窗口事件钩子内销毁 ActiveX 控件。

### Windows 11 RDP 关键协议级工程加固

在 Windows 11 上经离线 HvSocket 稳定驱动 `mstscax.dll`，需要落实五项协议控制。

第一，双端锁定纯 TCP 传输。Windows 11 远程桌面客户端默认会在 TCP 之外协商 UDP 传输扩展（RDPEUDP）[^rdpeudp]。在纯 TCP 语义的 HvSocket 通道上，UDP 探测会带来多余的连接停顿。恶意客机还可能发送未经请求的 `MULTITRANSPORT_REQUEST` 协议数据单元（PDU）[^pdu]。这会诱使 `mstscax.dll` 向宿主机环回发出 UDP 包。软件模板因此将客机远程桌面策略锁定为纯 TCP 传输。宿主机工作进程在 `mstscax.dll` 上同时禁用多传输协商与 UDP 传输。工作进程在连接前回读确认两项属性，只要未全部确认就拒绝连接。

第二，逐项禁用无关外设，同时保持基础设备重定向通道加载器完整。在 Windows 11 上启用全局 `DisableRdpdr` 开关会跳过内部设备重定向配置对象注册，使内部指针为空。动态虚拟通道加载器随后在加载 `RDPEGFX` 与 `RAIL` 前因空指针错误中止，破坏无缝窗口。Sandvisor 保留基础加载器，逐项关闭磁盘驱动器、智能卡、即插即用（PnP）[^pnp]设备与销售点（POS）设备。同时关闭的还有动态设备、动态驱动器与位置重定向。工作进程还会禁用服务端重定向 PDU 处理并回读确认。这项遇错拒绝保护可防止恶意客机诱导客户端离开环回转向宿主机网络。

第三，成对协商高 DPI 缩放并屏蔽服务端鼠标抢占。依据 RDP 核心协议规范，客户端须同时发送离散设备缩放因子（`100`、`140` 或 `180`）。否则 Windows 服务端会忽略连续桌面缩放设置。建立连接以及窗口跨不同每英寸点数（DPI）[^dpi]显示器移动时，工作进程读取真实显示器 DPI，并成对发送连续与离散缩放因子。工作进程同时指示 `mstscax.dll` 丢弃服务端发来的指针位置更新。沙盒内的程序化鼠标调用或 GUI 自动化因此无法移动宿主机物理光标。

第四，防止重连会话时出现首次打开 RDP 白屏。在刚重连的会话完成登录瞬间发送同步显示模式切换 PDU，可能触发客机远程桌面间接显示驱动（`RdpIdd.dll`）[^rdpidd]崩溃。崩溃会让无缝窗口卡在纯白画面。工作进程在连接时记录生效的桌面尺寸与缩放，几何未变时跳过冗余更新，并将尺寸与 DPI 变更防抖 250 毫秒。隐藏会话预热也会按匹配的宿主机虚拟桌面尺寸与 DPI 连接，重连出图时无需立即切换模式。

第五，在 Native AOT[^aot] 下从双侧加固单向剪贴板。在仅宿主机到沙盒模式下，客机远程桌面策略先在虚拟机内阻断沙盒向宿主机传出。宿主机侧 RAIL 工作进程在 `mstscax.dll` 开启手动剪贴板同步，并在连接前回读确认。若回读失败或所需 COM 接口缺失，工作进程采取遇错拒绝策略，停用剪贴板重定向。

### 加固的 DWM 安全边框与 UAC 弹窗投射

每个可见沙盒窗口都带有彩色安全边框与沙盒名称标签，方便用户一眼区分隔离应用与宿主机软件。标准 Win32 窗口矩形包含透明的 Windows 11 阴影边距。边框管理器查询 DWM 扩展外框边界，使边框紧贴可见窗口边缘且不留透明缝隙。

窗口叠放遵循 Win32 Z 序层级。Windows 将顶层窗口分为普通层与始终置顶层。固定置顶的边框会悬浮在无关的宿主机前台窗口上方。固定普通层的边框则会沉到置顶客机弹窗背后。Sandvisor 监听前台切换与桌面重排事件，实时追踪窗口层级变化。每条边框都紧贴目标沙盒窗口正上方并处于同一层级。

视觉边框同时落实防伪装规则与宿主机句柄上限。恶意客机软件可能创建无标题、无边框或屏幕外坐标的窗口来仿冒宿主机对话框。无论标题或样式如何，Sandvisor 都会为可见尺寸达到 24x24 设备无关像素（DIP）[^dip]的 RAIL 窗口绘制彩色边框。系统仅豁免不超过 48x48 DIP 的非激活型微小提示框，以及经协议认证且不可见的 Shell 图标句柄。窗口销毁时，边框管理器会立刻移除对应图标豁免，防止复用的 HWND 继承旧信任。Windows 默认限制每个宿主机进程最多持有 10,000 个 USER 句柄，恶意客机若批量创建隐藏窗口便可能耗尽配额。为防范耗尽，边框管理器仅在目标窗口可见时延迟创建覆层句柄。窗口隐藏或最小化时立即销毁覆层，并将单会话限制在 512 个追踪窗口与 128 个活跃覆层以内。

默认情况下，Windows 用户账户控制（UAC）[^uac]会切换到独立安全桌面，导致 RAIL 会话黑屏或断开。模板初始化将客机 UAC 配置在交互桌面显示，使 `consent.exe` 带着同色安全边框投射到宿主机桌面。用户批准提权后，沙盒代理将提权进程及其子进程加入特权 Windows 作业对象（Job Object）[^jobobject]。临时沙盒退出追踪因此完整覆盖普通与提权进程树。

![图 1 不依赖网络的双向认证 HvSocket 通道与 RAIL 无缝窗口管线](../assets/fig3-rail-hvsocket-pipeline-zh-CN.svg)

图 1 展示了画面渲染、提权弹窗与键鼠输入如何跨越硬件隔离边界：

1. 沙盒应用与提权弹窗通过 Windows 图形接口绘制。开启按需显卡半虚拟化（GPU-PV）[^gpupv]时由宿主机显卡渲染，否则由内置 WARP[^warp] CPU 软件光栅化器接管。
2. 客机远程桌面服务运行于 RAIL 与 RDPEGFX 模式。它捕获顶层窗口与交互式 UAC 弹窗，应用剪贴板策略，并在 `127.0.0.1:3389` 上以 TLS 监听。
3. 沙盒代理仅接受父分区宿主机的 HvSocket 连接并拒绝客机环回对端。完成 `SVA1` 双向 HMAC-SHA256 认证后转发至 3389 端口。
4. 宿主机后台服务开放与 HvSocket 配对的临时 `127.0.0.1` 环回桥接。转发前，它核验 `GetExtendedTcpTable` PID、创建时间、SID 与 Authenticode 签名。
5. 纯 Win32 RAIL 工作进程在 STA 循环上的隐身 HWND 中托管 `mstscax.dll`。它使用 Windows 数据保护接口（DPAPI）[^dpapi]凭据静默登录，锁定 TCP 传输，发送成对高 DPI 缩放并丢弃服务端鼠标抢占。
6. 原生窗口与 `consent.exe` UAC 弹窗携 DWM 对齐同层边框呈现在 Windows 11 桌面。键鼠输入沿同一认证通道回传。

表 1：软件模板内置客机基线策略

| 策略类别 | 配置方式 | 架构作用 |
| :--- | :--- | :--- |
| 远程桌面监听 | 启用客机环回监听（`127.0.0.1:3389`） | 无需虚拟网卡即可建立 TLS 加密的 RAIL 无缝显示会话 |
| 传输协议 | 客机纯 TCP 策略（`SelectTransport = 1`）配合宿主机禁 UDP | 消除 HvSocket 上的 RDPEUDP 停顿并阻止宿主机环回发出 UDP 包 |
| 动态 RemoteApp 启动 | 允许启动任意未列入清单的程序 | 运行任意可执行文件、安装包、文档与文件夹，无需静态白名单 |
| 硬件图形与视频编码 | 优先硬件渲染适配器与全色度 H.264 AVC 444[^avc444] | 开启 GPU-PV 时走物理显卡渲染并保持 RAIL 桌面文字锐利 |
| 提权弹窗桌面策略 | 在交互桌面呈现 UAC 弹窗 | 将 `consent.exe` 连同沙盒彩色边框投射至宿主机桌面 |
| 空会话保留策略 | 1 小时空会话与 RemoteApp 注销超时策略 | 在后台预热暂停期间保留已预热的 `WTSDisconnected` 会话 1 |
| 客机剪贴板策略 | 下发客机原生剪贴板方向策略 | 配合宿主机手动剪贴板同步回读，双层阻断沙盒向宿主机泄漏 |
| 客机分页与洁净策略 | 专用分页区间、关闭客机休眠、禁用系统与 Edge 自动更新 | 防止内存超配时虚拟内存耗尽，减少客机后台噪声 |

## 2. 三层首屏启动延迟优化与隐藏桌面会话预热

即使后台虚拟机已经启动，在 Windows 11 上拉起首个图形应用仍存在三笔延迟。第一笔来自宿主机界面的框架启动，加载跨平台 UI 与图形上下文会推迟 RDP 连接。第二笔来自等待客机 RDP 监听并构建首次用户配置，通常耗时数秒。其间需初始化 `UsrClass.dat`、Active Setup、AppReadiness 与内置 AppX[^appx]。第三笔来自交互式 Windows 终端服务（WTS）[^wts]登录。系统需依次启动 `userinit.exe`、`rdpinit.exe` 与 `rdpshell.exe` 后才绘制首窗。

### 第一层：宿主机工作进程、传输协议与并行启动准备

第一层从启动关键路径中移除宿主机侧串行等待与 UI 框架开销。无头无缝工作进程采用纯 Win32 实现，不加载 Avalonia 或 Skia，毫秒级即可发起 RDP 连接。双端锁定纯 TCP 传输则消除了 HvSocket 上的 UDP 回退超时。

宿主机后台服务还会重叠执行彼此独立的启动任务。隔离文件复制与客机 VPN 启动并发进行，客机 VPN 二进制也并行经 HvSocket 部署。若前台启动抵达时，后台预热池正在启动配置相同的虚拟机，无锁领养机制会接管该在途实例。领养在途实例省去了多余的暂停与恢复往返。

同一层还消减了多项微延迟。预热阶段提前落盘剪贴板策略，减少启动时的客机控制请求。显卡就绪轮询每 50 毫秒检测一次，尽快捕获驱动就绪。认领或启动时还会触发 15 秒补货冷却期，延迟后台新实例启动直至应用完成首帧绘制。延迟补货可防止后台新虚拟机开机时与首帧竞争固态硬盘带宽和处理器核心。

### 第二层：无套接字 RDP 探测、模板首次登录烘焙与客机后台加固

第二层在交互登录前压低客机侧等待并减少后台竞争。通过新建 TCP 探测连接检查 3389 端口会在客机远程桌面服务内引发无谓的 TLS 握手。沙盒代理改用 `GetExtendedTcpTable` 读取客机内核 TCP 监听表，无需打开任何套接字。它核对 3389 端口是否已在 IPv4（`0.0.0.0` 或 `127.0.0.1`）或双栈 IPv6 通配地址上监听。就绪判定还会等待 Windows 安装程序与首次开机体验（OOBE）[^oobe]在系统安装注册表状态中报告完成。这项等待可避免在系统配置单元尚未收尾时过早登录。

首次用户配置创建从日常启动前移到一次性模板构建。封存新第 1 层软件模板前，Sandvisor 会在模板虚拟机内执行一次尽力而为的隐藏完整桌面登录。Windows 11 借此生成 `UsrClass.dat` 并运行 Active Setup。同时完成 AppReadiness 与内置 AppX 应用注册。此后基于该只读模板派生的每台沙盒都能即刻使用就绪的用户配置。

为在启动阶段为应用留出处理器与磁盘带宽，Sandvisor 启用了[第二章](02-storage-templates-and-software-store.zh-CN.md)详述的两阶段客机后台加固与 Smart App Control 策略。默认情况下，模板抑制 Windows 与 Edge 后台更新、冗余计划任务、Smart App Control 评估检查与登录闪窗，新沙盒则默认动态关闭客机内 SmartScreen 与 Windows Defender 实时扫描，并可在新沙盒默认配置中随时重新开启。

### 第三层：隐藏桌面 `WTSDisconnected` RAIL 会话 1 预热

宿主机启动与配置烘焙解决后，预热实例剩余的最大耗时来自交互式 RDP 会话创建。该阶段会依次拉起 `userinit.exe`、`rdpinit.exe` 与 `rdpshell.exe`。在总内存不少于 12 GiB 的宿主机上，第三层将整段登录前移到空闲后台预热阶段。暂停预热虚拟机之前，服务先在客机内预热经过认证的 RAIL 会话 1。RemoteApp 外壳稳定后客户端正常断开，Windows 会将会话 1 保留在 `WTSDisconnected` 状态。模板内置的 1 小时空会话与 RemoteApp 注销策略可防止系统过早回收该会话。随后虚拟机暂停待命，不占用处理器或显存。

在宿主机后台运行 RDP 客户端必须满足两项要求：不打扰用户当前屏幕，并守住多用户隔离边界。Sandvisor 以双进程隐藏桌面架构同时满足这两项要求。

Windows 将交互用户会话归入窗口站（`WinSta0`），其下可并存多个拥有独立窗口树的隔离桌面对象。只有当前活动桌面会显示在物理屏幕上。服务先在默认交互桌面（`winsta0\default`）上以挂起状态拉起协调进程 P1，并将其加入关闭即终止作业对象。P1 测量真实虚拟桌面几何尺寸与显示器 DPI，使预热会话与后续 RAIL 客户端匹配，避免模式重置。随后 P1 在 `WinSta0` 上调用 `CreateDesktop` 创建私有隐藏桌面。创建时省略 `DESKTOP_SWITCHDESKTOP` 权限。因为预热进程无法切换活动桌面，用户屏幕不会出现弹窗或焦点丢失。

接着，P1 在该隐藏桌面上挂起拉起工作进程 P2，并为其绑定独立的关闭即终止作业对象。P1 通过认证管道向服务上报 P2 的进程号与创建时间戳。开放本地环回 RDP 隧道前，服务对 P2 执行八项内核校验。前四项核对进程存活、归属 P1 作业对象、创建时间戳以及父 PID 等于 P1。后四项核对交互 WTS 会话号、用户 SID、令牌提权级别以及规范 `Sandvisor.App.exe` 映像路径。服务在隧道注册期间保持 P2 进程句柄打开，借内核阻止 PID 复用，并只放行 P2。

多用户宿主机与并发启动要求明确的会话归属边界。预热阶段会话 1 已使用宿主机用户凭据认证，因此已预热虚拟机永久绑定至该用户 SID。当用户 B 的前台启动与针对用户 A 的后台预热同时操作同一台在途虚拟机时，可能触发竞态。若缺乏同步，用户 B 可能误领已载入用户 A 凭据的会话。Sandvisor 采用双侧 Dekker 内存屏障协议[^dekker]封堵这一竞态。接触 RDP 隧道前（A 侧），预热流程写入目标用户 SID、执行 StoreLoad 屏障并检查是否已被领养。前台路径（B 侧）通过原子比较交换认领槽位，再重读预热 SID。若发现其他用户的预热已开始，领养方立刻放弃。

一旦服务将 P2 加入白名单并恢复运行，就会把该虚拟机锁定为已向该用户 SID 暴露。若预热失败、超时或提前断开，服务采取遇错拒绝策略销毁该受污染虚拟机。已暴露实例绝不退回共享未预热待机池。

管理员模板操作进一步加强了令牌边界。在 Windows UAC 机制下，管理员登录同时持有两枚关联令牌：受限的中等完整性级别（IL）[^il]令牌与完整的高 IL 令牌。使用 `WTSQueryUserToken` 查询会话只会返回受限的中等 IL 令牌。若以中等 IL 运行模板预热助手，同桌面会话中的普通进程就可能篡改它。执行提权模板构建或维护预热时，服务经 `TokenLinkedToken` 解析完整关联令牌。P1 与 P2 因此全程运行于高 IL。

两项运行期微调让预热会话对配置变化保持透明。会话 1 在预热时按默认剪贴板策略启动 `rdpclip.exe`。若启动时改动了客机剪贴板策略且 `rdpclip.exe` 正在运行，沙盒代理会终止旧进程。它随后以客机普通用户令牌重启 `%SystemRoot%\System32\rdpclip.exe`。第二，后台预热持续追踪当前活动交互用户（排除系统服务账户），涵盖 Windows 快速用户切换。一旦该用户生效的模板、网络、显卡、处理器、内存或剪贴板配置变化，后台预热会自动对账。

![图 2 第三层隐藏桌面 RAIL 会话预热与 Dekker 领养屏障架构](../assets/fig3a-startup-latency-priming-zh-CN.svg)

图 2 逐步展示了第三层隐藏桌面 RAIL 会话预热的六个阶段：

1. 在内存不少于 12 GiB 的宿主机上，后台预热发布活动用户 SID，并完成 Dekker A 侧屏障检查。
2. 服务在 `winsta0\default` 上拉起 P1（提权模板走高 IL），读取显示几何并创建不可切换的隐藏桌面。
3. P1 在隐藏桌面上拉起 P2，服务核验八项内核条件、锁定 P2 句柄并仅将 P2 加入环回白名单。
4. 恢复 P2 即锁定暴露状态，P2 经 `SVA1` 静默登录客机 RAIL，完成会话 1 初始化且宿主机屏幕无异动。
5. 会话 1 稳态后 P2 断开进入 `WTSDisconnected` 并暂停待命，暴露后任何故障都会销毁该虚拟机。
6. 匹配用户经 Dekker B 侧认领槽位，仅在剪贴板策略变化时重启 `rdpclip.exe`，随后重连会话 1。

## 3. 零离线挂载混合 LUN 1 GPU-PV 硬件加速

### Windows 桌面 GPU-PV 的三项平台障碍

基于 WARP 的 CPU 软件光栅化足以流畅运行办公软件、终端与常规网页。三维 CAD 查看器、硬件加速浏览器与高清视频播放则明显受益于物理显卡。Windows 为此提供 GPU-PV，在客机内呈现虚拟渲染设备（VRD）[^vrd]（`vrd.inf`）。该虚拟适配器经 VMBus 将 Direct3D 与硬件视频编码转发至宿主机 NVIDIA、AMD 或 Intel 物理显卡。

在日常 Windows 11 宿主机上可靠运行 GPU-PV，需要解决三项平台约束。

第一，GPU-PV 客机无法使用通用显示驱动。客机图形运行时需要宿主机驱动存储库中完全匹配的驱动包及配套 `CopyToVm*` 系统库。将数 GB 宿主机驱动离线拷入每台沙盒系统 VHDX[^vhdx] 盘会拖慢启动并破坏父盘不可变性。改用 Plan 9[^plan9] 共享驱动则会引入用户态文件系统延迟，并在共享挂载完成前引发即插即用时序失败。

第二，Windows 虚拟磁盘驱动对叶盘 VHDX 文件施加独占锁。把同一份只读缓存 VHDX 挂给两台并发虚拟机就会触发共享冲突。

第三，建机时采用主机计算系统（HCS）[^hcs]默认模式分配 GPU-PV 会引发两类运行缺陷。默认模式会在客机驱动就位前过早枚举虚拟显卡。若宿主机存在虚拟显示器或远程桌面会话清除了主显示引用，它还会静默跳过非引导（非 POST）副卡。建机即挂载虚拟显卡也会让闲置的后台预热实例长期占用宿主机显存。

### 内容哈希 LUN 1 缓存、每虚拟机叶盘与延迟列表模式热插拔

共享宿主机显卡驱动栈会略微扩大宿主机内核驱动攻击面。GPU-PV 因此采用按需开启设计，在快速启动、设置与新建沙盒中默认关闭。开启后，Sandvisor 用零离线挂载混合方案化解全部三项约束。

驱动缓存按宿主机显卡驱动版本只构建一次。宿主机显卡发现流程枚举可分区显卡，并将 `GPUPARAV` 路径段落转为大写以满足 HCS 大小写敏感匹配。随后它解析显卡驱动仓闭包，涵盖主 INF[^inf]、扩展 INF、包含 INF 与厂商组件包。组件包包括 OpenGL、Vulkan 与 OpenCL 库。流程同时收集 `CopyToVm*` 条目，并排除受保护的 Visual C++ 运行库。

对排序后的依赖清单计算 SHA-256[^sha256]，可在串行挂载锁下生成按内容命名的不可变只读 NTFS 缓存 VHDX。构建期间写入全局唯一标识符分区表（GPT）[^gpt]的无盘符属性（`NO_DRIVE_LETTER`），防止资源管理器闪现盘符。同时为普通用户授予读取执行访问控制列表（ACL）[^acl]。授权还涵盖 AppContainer（`S-1-15-2-1`）与低权限 AppContainer（`S-1-15-2-2`）[^appcontainer]。这些权限让 Chromium 与 Edge 的显卡沙盒进程顺利加载驱动库。完成后，GPT 分区锁定无盘符与只读分区属性，宿主机 VHDX 文件则锁定 NTFS 只读文件属性。旧版驱动遗留的过期缓存会在服务启动时自动清理。

为消除并发沙盒的叶盘锁冲突，Sandvisor 从不把缓存父盘挂给虚拟机。每台开启显卡加速的沙盒都基于缓存父盘创建薄型临时写时复制（Copy-on-Write）[^cow]叶盘。该叶盘以只读方式挂至虚拟 SCSI[^scsi] 逻辑单元号（LUN）[^lun] 1。并发虚拟机完全共享底层缓存块而无锁冲突，叶盘在退出时自动删除。

客机启动后，沙盒代理定位 LUN 1 卷并调用 `SetVolumeMountPointW`。它将该卷绑定至 `C:\Windows\System32\HostDriverStore\`。该挂载原生运行在内核 NTFS 驱动中，不依赖 Plan 9 或 WinFsp[^winfsp]，且跨沙盒代理重启保持有效。随后代理将 `CopyToVm*` 增量写入 `System32` 与 32 位系统目录（`SysWOW64`）。写入使用普通可写文件，并跳过受保护的 Visual C++ 运行库。

虚拟显卡挂载等待驱动落盘后才执行。后台预热在暂停前只完成 LUN 1 挂载与驱动同步，将显卡热插拔延后至正式启动。暂停待机实例因此不占宿主机显存，也不占虚拟 GPU 分区。启动时，宿主机服务发起 `List` 模式 HCS 热插拔并传入规范大写 `GPUPARAV` 路径，避开默认模式缺陷。沙盒代理每 50 毫秒轮询一次 `vrd.inf` 的 PnP 状态，最长持续 6 秒。若出现偶发错误码 43 或 10，代理自动执行一次 PnP 禁用并重新启用恢复。若硬件启动仍失败，会话回退至 WARP 软件渲染并记录活动警告。

![图 3 零离线挂载混合 GPU-PV 架构与每虚拟机 LUN 1 驱动缓存](../assets/fig3b-gpupv-architecture-zh-CN.svg)

图 3 展示了 Sandvisor 混合 GPU-PV 管线的六个阶段：

1. 宿主机发现可分区显卡，将 `GPUPARAV` 路径规范为大写，并解析完整驱动仓闭包与 `CopyToVm*` 文件。
2. 在串行挂载锁下生成按 SHA-256 命名的缓存 VHDX 并授予 AppContainer 读执行 ACL。GPT 分区锁定无盘符与只读属性，宿主机文件锁定 NTFS 只读属性。
3. 每台启用 GPU-PV 的虚拟机将独立临时差分叶盘只读挂至 SCSI LUN 1，避免多机叶盘锁冲突。
4. 沙盒代理经 `SetVolumeMountPointW` 原生挂载 `HostDriverStore`（无 WinFsp）。随后增量同步 `CopyToVm*` 文件。
5. 后台预热在此不占显存地暂停，启动时触发 `List` 模式热插拔、50 毫秒 `vrd.inf` 轮询与错误码 43/10 恢复。
6. Direct3D 与 H.264 AVC 444 运行于宿主机显卡。异常时回退 WARP，启用期间阻止 `.vmrs` 休眠。

## 4. 电源感知后台预热、DPAPI 保护的 `.vmrs` 休眠与生命周期状态机

### 电源感知后台预热与有界恢复

后台预热需要在提速临时沙盒的同时兼顾笔记本续航，避免睡眠期间持续写入固态硬盘或在低内存下无限重试。Sandvisor 以异步 HCS 退出事件等待替代周期性健康定时器，使暂停待机实例不消耗轮询 CPU。

在 Windows 11 笔记本上，后台服务跟踪 Windows 现代待机（Modern Standby）[^modernstandby]挂起与唤醒通知。宿主机进入睡眠时，后台预热取消待执行重试并推迟在途准备，防止睡眠期写入磁盘。系统唤醒后经过短暂稳态延迟，再恢复预热池对账。

若因宿主机内存或磁盘压力导致预热失败，预热池清理局部产物并最多重试三次。重试采用 5 秒、15 秒与 45 秒的指数退避间隔。三次耗尽后停止重试，并在顶栏显示琥珀色状态提示。只要任意运行中沙盒退出并释放宿主机资源，池便自动触发恢复。

### 经 DPAPI 保护的持久化 `.vmrs` 内存休眠

对于持久化沙盒，将运行中的客机内存存入 Hyper-V 保存状态文件（`.vmrs`）能大幅缩短再次打开工作区的时间。HCS 无法序列化运行中的 GPU-PV 分区或实时 Plan 9 与 Virtual Plan 9 共享。Sandvisor 仅允许禁用 GPU-PV、未挂载实时 Plan 9 共享且无待生效硬件改动的持久化沙盒执行休眠。

保存状态遵循有序步骤，兼顾文件系统一致性与会话密钥安全。服务依次取消活跃无头命令、停止监控与 VPN 桥接、关闭客机 GUI 助手、刷新客机 NTFS 卷并关闭 RDP 隧道。清理旧版残留文件对后，HCS 将客机内存写入 `.vmrs`。因为 `SVA1` 认证依赖客机内存中留存的易失性 256 位开机会话密钥，宿主机在断电前先加密该密钥。服务通过禁用界面提示的本机范围 DPAPI 保护该密钥，并原子写入管理员专用沙盒目录下的 `.vmrs.key`。

恢复时，服务从 `.vmrs` 还原客机内存，解密 `.vmrs.key` 续接 `SVA1` 通道，并删除这对文件。保存的内存状态依赖稳定的虚拟化平台环境。一旦发生升级、快照、离线压缩、硬件改动或 Windows 更新不兼容，休眠状态即失效。系统会自动删除失效的 `.vmrs` 与 `.vmrs.key`。沙盒随后基于完好的持久化 VHDX 安全冷启动，不丢失任何工作区文件。

```mermaid
%%{init: {'theme': 'neutral'}}%%
stateDiagram-v2
    [*] --> TemplateReady : 1. 基础镜像与软件模板校验就绪
    TemplateReady --> StandbyPaused : 2. 电源感知后台预热暂停（0% CPU，0 显存）
    TemplateReady --> StandbyFailed : 三次指数退避（5s、15s、45s）耗尽
    StandbyFailed --> StandbyPaused : 沙盒退出释放资源后自动恢复
    TemplateReady --> FullStartup : 2. 持久化或自定义模板冷启动
    StandbyPaused --> Running : 3. 认领预热实例，按需瞬间热插拔 GPU-PV
    FullStartup --> Running : 开机引导 SVA1 密钥并接入 RAIL 或无头通道
    Running --> ShuttingDown : 4. 全部窗口、作业对象与无头任务结束
    Running --> Hibernated : 4. 显式休眠保存与 NTFS 刷盘（.vmrs 与 DPAPI .vmrs.key）
    Hibernated --> Running : 2. 恢复内存并还原 SVA1 会话密钥
    Hibernated --> FullStartup : 2. 升级、快照、GPU-PV、Plan 9 或改动时安全回退冷启
    ShuttingDown --> Destroyed : 5. 临时沙盒销毁 LUN 0 与 LUN 1 盘
    ShuttingDown --> Persisted : 5. 持久化沙盒删除 LUN 1，保留 LUN 0 盘
    Persisted --> FullStartup : 下次启动重新挂载持久化 VHDX
    Destroyed --> [*]
```

图 4 总结了从模板校验就绪到终态清理的完整沙盒生命周期状态机：

1. 模板就绪表示第 0 层基础镜像与第 1 层软件模板均通过兼容性、只读锁与父盘链校验。
2. 准备阶段按场景分流。临时默认启动认领暂停待机实例，支持 5 秒、15 秒、45 秒失败退避与退出后恢复。持久化或自定义模板走冷启动，已休眠的合规持久化沙盒优先从 `.vmrs` 与 `.vmrs.key` 恢复并在不兼容时回退冷启。
3. 运行中承载无缝 RAIL 窗口（已预热时重连会话 1）、按需延迟热插拔 GPU-PV、运行期配置调整、无头命令与 GUI 自动化。
4. 全部追踪窗口、普通与特权作业对象以及无头任务结束后触发自动关机。显式持久化休眠则与自动退出分离，仅在未启用 GPU-PV 与 Plan 9 时允许执行。休眠流程先刷新客机 NTFS 卷，再保存 `.vmrs` 与受 DPAPI 保护的 `.vmrs.key`。
5. 终态清理在临时沙盒退出时删除 LUN 0 与 LUN 1，并在先前重试耗尽时自动恢复后台预热。持久化沙盒退出时删除临时 LUN 1 显卡叶盘，保留 LUN 0 工作盘与遥测数据库。

上一章：[第二章：虚拟存储分层、不可变模板与无头软件管理](02-storage-templates-and-software-store.zh-CN.md) | 总览：[架构总览](README.zh-CN.md) | 下一章：[第四章：网络隔离、VPN 隧道与文件交换](04-networking-vpn-and-file-exchange.zh-CN.md)

## 术语注释

[^rdp]: RDP（远程桌面协议，Remote Desktop Protocol）是微软用于跨 Windows 会话传输显示画面、键鼠输入、剪贴板、音频与外设重定向的标准协议。

[^gpupv]: GPU-PV（显卡半虚拟化，GPU Paravirtualization）是 Windows 显示驱动架构提供的能力，允许宿主机与隔离虚拟机共享物理显卡执行 Direct3D 渲染与硬件视频编码。

[^rail]: RAIL（本地集成远程应用，Remote Applications Integrated Locally）是 RDP 的扩展协议，可将客机内每个顶层应用窗口单独投射到宿主机桌面，摆脱嵌套桌面视口。

[^rdpegfx]: RDPEGFX（远程桌面图形管线扩展，Remote Desktop Protocol Graphics Pipeline Extension）是现代 RDP 图形传输管线，支持逐窗口合成与全色度 H.264 AVC 444 编码。

[^vmbus]: VMBus 是 Windows Hypervisor 在宿主分区与客机虚拟机之间提供的高速合成通信总线。

[^hvsocket]: HvSocket（Hyper-V 套接字，Hyper-V Socket）是 Hyper-V 提供的跨分区流式套接字地址族，运行在 VMBus 之上，不依赖虚拟网卡。

[^tls]: TLS（传输层安全协议，Transport Layer Security）用于在客机环回监听层加密 RDP 登录凭据、会话协商与显示数据流。

[^hmac]: HMAC-SHA256 是带密钥的密码学消息认证码，用于 Sandvisor 的 `SVA1` 单往返双向认证握手，保护所有控制、VPN、RDP/RAIL 与 Virtual Plan 9 HvSocket 通道。

[^sid]: SID（安全标识符，Security Identifier）是 Windows 内核为每个用户账户、用户组与登录会话分配的唯一标识，用于归属与访问控制校验。

[^authenticode]: Authenticode 是微软的数字代码签名格式，用于离线核验 Windows 可执行文件与动态库的发布者身份与文件完整性。

[^mstscax]: `mstscax.dll` 是 Windows 内置的远程桌面 ActiveX 客户端引擎，由每个独立的 Sandvisor RAIL 工作进程托管。

[^hwnd]: HWND（窗口句柄，Window Handle）是 Windows 操作系统中标识桌面窗口或纯消息窗口的原生 Win32 句柄。

[^dwm]: DWM（桌面窗口管理器，Desktop Window Manager）是 Windows 桌面合成器，负责窗口边框、阴影、隐身属性与真实扩展外框边界查询。

[^sta]: STA（单线程套间，Single-Threaded Apartment）是 Windows COM 线程模型，要求 ActiveX 等组件在独占消息循环的单一线程上运行与接收回调。

[^com]: COM（组件对象模型，Component Object Model）是微软的二进制接口标准，Sandvisor 在 Native AOT 代码中借原生接口配置与控制 `mstscax.dll`。

[^rdpeudp]: RDPEUDP（远程桌面 UDP 传输扩展）是 RDP 的可选 UDP 传输层，Sandvisor 在纯 TCP 语义的 HvSocket 通道上从宿主机与客机两侧同时禁用该扩展。

[^pdu]: PDU（协议数据单元，Protocol Data Unit）是 RDP 客户端与服务端之间交换的结构化协议消息，如多传输协商、显示模式切换或服务端重定向请求。

[^pnp]: PnP（即插即用，Plug and Play）是 Windows 内核设备管理子系统，负责枚举物理与虚拟硬件、加载对应驱动并报告设备健康或错误码。

[^dpi]: DPI（每英寸点数，Dots Per Inch）衡量显示器像素密度，决定 Windows 屏幕缩放比例（如 100%、150% 或 200%）。

[^rdpidd]: `RdpIdd.dll` 是客机内部的 Windows 远程桌面间接显示驱动，负责为 RDP 与 RAIL 会话呈现虚拟显示输出。

[^aot]: Native AOT（提前编译，Ahead-of-Time Compilation）将 .NET 10 程序编译为独立原生机器码，无需运行时即时编译器或预装 .NET 运行库。

[^dip]: DIP（设备无关像素，Device-Independent Pixel）是按 DPI 归一化后的逻辑像素单位，在 96 DPI（100% 缩放）下等于一个物理像素。

[^uac]: UAC（用户账户控制，User Account Control）是 Windows 的提权确认机制，在授予管理员权限前弹出 `consent.exe` 审批对话框。

[^jobobject]: Windows 作业对象（Job Object）是用于归组进程及其所有派生子进程的内核容器，支持追踪进程树生命周期与确定性终止辅助进程树。

[^warp]: WARP（Windows 高级光栅化平台，Windows Advanced Rasterization Platform）是微软内置的 CPU Direct3D 软件光栅化器，在关闭或无法启用 GPU-PV 时提供回退渲染。

[^dpapi]: DPAPI（数据保护接口，Data Protection API）是 Windows 内置加密服务，Sandvisor 以本机范围保护模板凭据与休眠 `.vmrs.key` 会话密钥。

[^avc444]: H.264 AVC 444 是 RDPEGFX 中的全色度 4:4:4 视频编码模式，可完整保留像素级桌面文字色彩边缘清晰度。

[^appx]: AppX 是 Windows 11 系统内置现代打包应用格式，在用户首次交互登录时触发应用注册流程。

[^wts]: WTS（Windows 终端服务，Windows Terminal Services）是 Windows 会话管理子系统，追踪本地控制台、远程桌面、活动与 `WTSDisconnected` 状态的用户会话。

[^oobe]: OOBE（首次开机体验，Out-of-Box Experience）是 Windows 首次启动特化阶段，负责完成系统配置单元、本地账户与初始系统配置。

[^dekker]: Dekker 内存屏障协议是一种无锁双侧同步模式，利用原子写入、完整 StoreLoad 内存屏障与交叉重读，防止两个并发执行方同时漏看对方状态切换。

[^il]: 完整性级别（Integrity Level，IL）是 Windows 强制完整性控制赋予进程令牌的权限层级（如普通应用的中等 IL 与提权管理员的高 IL），用于阻止低权限进程篡改高权限进程。

[^vrd]: VRD（虚拟渲染设备，由 `vrd.inf` 安装）是 GPU-PV 在客机内呈现的半虚拟化显卡设备，负责将 Direct3D 与视频编码任务转发至宿主机物理显卡。

[^vhdx]: VHDX（虚拟硬盘 v2，Virtual Hard Disk v2）是微软原生虚拟磁盘格式，支持动态扩容与写时复制差分磁盘链。

[^plan9]: Plan 9（9P）是 HCS 在 HvSocket 之上暴露的虚拟文件系统协议，无需网络端口即可将宿主机目录共享至虚拟机。

[^hcs]: HCS（主机计算系统，Host Compute System）是微软面向现代桌面虚拟化的声明式 Windows API，负责虚拟机创建、暂停、恢复、热插拔与状态保存。

[^inf]: INF（安装信息文件，Setup Information File）是 Windows 驱动存储库中的标准安装清单，声明驱动二进制、扩展组件包与系统复制规则。

[^sha256]: SHA-256 是密码学哈希算法，用于按内容命名不可变显卡驱动缓存并校验二进制完整性。

[^gpt]: GPT（全局唯一标识符分区表，GUID Partition Table）是现代 UEFI 磁盘分区格式，支持无盘符（`NO_DRIVE_LETTER`）与只读等分区级属性。

[^appcontainer]: AppContainer（`S-1-15-2-1`）与低权限 AppContainer（`S-1-15-2-2`）是现代浏览器显卡沙盒进程使用的受限 Windows 安全身份。

[^acl]: ACL（访问控制列表，Access Control List）是定义哪些用户账户、系统服务或沙盒身份可读取、执行或写入文件与内核对象的有序权限规则。

[^cow]: 写时复制（Copy-on-Write，CoW）是虚拟存储分层机制，薄差分叶盘向下穿透读取只读父盘数据，新增写入仅保存在叶盘本地。

[^scsi]: SCSI（小型计算机系统接口，Small Computer System Interface）是二代 Hyper-V 与 HCS 虚拟机使用的虚拟存储控制器接口。

[^lun]: LUN（逻辑单元号，Logical Unit Number）用于标识虚拟 SCSI 控制器上的单个磁盘槽位；Sandvisor 将系统盘挂在 LUN 0，可选显卡驱动叶盘挂在 LUN 1。

[^winfsp]: WinFsp（Windows File System Proxy）是客机挂载 Plan 9 共享目录所需的用户态文件系统框架；Sandvisor 的 LUN 1 原生内核 NTFS 显卡驱动挂载不依赖该组件。

[^modernstandby]: 现代待机（Modern Standby）是现代 Windows 11 笔记本采用的低功耗连接睡眠模式，会向后台系统服务发送挂起与唤醒电源通知。
