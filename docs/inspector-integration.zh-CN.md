# Windows 检查器集成指南

[English](inspector-integration.md) · [服务与匹配器](behavior-detection.md) · [桌面端接口及示例](inspector-analysis.md) · [离线回放工具](../tools/Sandvisor.OpenRules/README.md)

先打开一个已启用行为监控的 Windows 沙盒，通过现有接口读取遥测摘要。旧版服务可能没有 `BehaviorRules`，管理员也可能没有启用时间线。此时进程树和事件列表仍应可用。本次提交提供后端和客户端库。桌面控件、模型运行时、抓包配置和外部规则需要单独接入。

参阅[界面参考](inspector-ui-reference.zh-CN.md)，了解 macOS 原型的九个视图及其在 Windows 端的接入方式。下载[原生视图和交互示例](inspector-ui-reference.zh-CN.html)后可在浏览器中离线查看。

## 沿着一条观测记录阅读代码

1. [客机采集器](../src/Sandvisor.GuestAgent/Telemetry/KernelTelemetryCollector.cs)分页发送操作和进程快照。进程启动键可以区分重复使用同一 PID 的进程。如果一页只包含部分进程，服务会用该页的版本号检查进程身份，等完整快照到达后再确认进度。二进制协议沿用原来的版本字段，完整快照标志为假时，旧版读者会忽略这个值。缺少版本的旧记录不能覆盖已知版本。
2. [宿主机服务](../src/Sandvisor.Service/Detection/OpenRuleRun.cs)将遥测转换成事件，再调用[匹配器](../src/Sandvisor.Matcher/OpenRules)。服务按组汇总命中，保留证据引用，并可按时间段记录活动。API 调用请求、客机报告和相近的内核事件含义不同。发出请求不能证明操作成功。显示关联前需要核对进程身份和生命周期。
3. 桌面端应当为每次运行、每段采集会话及所选模型创建独立的 [InspectorSession](../src/Sandvisor.Analysis/InspectorSession.cs)，在界面线程外按顺序处理轮询结果。先接入分组发现，再展示选中的进程、时间段和证据。[调用示例](inspector-analysis.md#bind-the-inspector)涵盖评分曲线和两种分析操作。匹配库与分析库使用可移植的 .NET 10，采集和存储由客机及授权服务负责。

## 功能开关和界面行为

| 功能 | 接入方式和显示要求 |
| --- | --- |
| 开放规则（引擎 A） | 开启监控后默认启用 233 条中的 219 条。[完整配置](inspector-analysis.md#start-a-monitored-run)增加 14 条提示类规则。文件读取、注册表值预览和写入长度仍依赖实际采集能力。 |
| API 监控 | 选择 hooks 规则包。分别检查客机能力、沙盒开关和[实际收到的事件](inspector-analysis.md#inspect-guest-api-evidence)。28 条请求规则和 43 条报告规则使两种配置的启用总数分别达到 290 和 304。仅加载规则不能证明探针工作正常。 |
| 评分曲线（引擎 B） | 先开启时间片，再选择[本地推理服务](inspector-analysis.md#connect-a-local-model)。默认关闭评分。分数越高，越值得复核。界面应区分证据不足、推理不可用和采集缺口。模型准确度需要另行验证。 |
| 分类雷达和 ATT&CK | 关闭评分时也可以使用基于规则证据的分类器。默认规则映射到 13 个候选技术编号，选用 hooks 后共 21 个。未知维度应留空，并可追溯到进程和时间段。 |
| 网络 | 套接字证据依赖时间片。用户提供可信的 Suricata 8、本地规则和获准分析的离线抓包文件。[无法归属的告警](inspector-analysis.md#inspect-a-selected-network-capture)留在抓包层。只有精确关联到保留套接字记录的告警才能补充分析。通用签名编号不能证明规则来源。 |
| AI 顾问 | 用户点击时冻结快照，分析程序可能的意图。最后一次轮询结束后另取快照，可选加入[文件证据](inspector-analysis.md#add-file-evidence-after-the-run)。分别列出事实、推测、其他可能解释及证据缺口。组件不会自动下载模型或规则。 |

## 开放规则的编写过程

三个规则包由三个独立作者分目录编写。作者收到的材料包括 Sandvisor 规则格式、各自规则族的公开兼容字段（编号、组、事件、严重性、默认开关）和行为要求。编写条件、阈值、标题和说明时，作者没有接触早期规则正文、外部签名集合或其他作者的草稿。复核使用合成事件和 Windows 策略模板。保留编号有助于既有配置、批注和测试继续引用相同行为。相同编号的匹配条件可能变化，运行记录应保留生效规则包的摘要。

| 规则族 | 范围 | 重点复核 |
| --- | --- | --- |
| [Community](../src/Sandvisor.Service/Detection/Rules/Sandvisor.Community.json) | 89 条，涉及进程、文件和策略 | 根据 WindowsBackup.admx 核对机器级备份配置。写入重定向路径不能证明策略生效。 |
| [System](../src/Sandvisor.Service/Detection/Rules/Sandvisor.System.json) | 123 条，涉及系统配置和持久化 | 写入任务管理器配置时先给出提示。只有用户级策略路径和限制值预览都符合要求才提高严重性。 |
| [Monitoring](../src/Sandvisor.Service/Detection/Rules/Sandvisor.Monitoring.json) | 21 条，涉及日志通道、任务文件和批量重命名 | 重复修改同一路径不能达到不同路径数量阈值。重叠的批量重命名证据在雷达上只计算一次。 |

可选 hooks 包以客机声明的 API 身份和报告编号为依据。新增检测时，先描述可观测行为，再对照采集端核实字段，独立编写条件并提供命中及相近但不应命中的样例。请勿向这些规则包导入或翻译外部签名。

## 验收步骤

1. 执行 [Windows 构建与发布检查](behavior-detection.md#release-checks)。用三个默认包回放[示例轨迹](../tools/Sandvisor.OpenRules/examples/reference.jsonl)，预期命中十次，第八行首次缺失必要字段，退出码为 3。第九行和第十行可以区分普通写入和限制性设置。
2. 检查[二进制传输回放](../tests/Sandvisor.Tests/Integration/InspectorRuleReachabilityTests.cs)、[数据库重开测试](../tests/Sandvisor.Tests/Integration/InspectorHookDatabaseTests.cs)和[离线扫描测试](../tests/Sandvisor.Tests/Integration/InspectorSuricataTests.cs)。回放只能证明给定证据可以到达检查器。实际传感器覆盖率和误报率需要另测。
3. 在隔离的 Windows x64 系统中使用无害程序，确认实际 API 事件、内核事件、重连、关机和重开摘要。核实注册表预览及路径形式。带数字编号的控制集可能无法命中 CurrentControlSet 条件，不能把所有编号都当作当前配置。
4. 启用新选项前备份配置，降级前恢复兼容版本。旧版仅使用 hooks 的检查点可能缺少已记录的进程身份，首次重连时可能重复计数。传输中断后应保留丢失标记，并独立核对最终证据。最高级别告警会优先传输。如果进程信息尚未到达，服务可以保存原始告警，但无法据此生成归属到具体进程的 API 检测结果。
