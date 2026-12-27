[English](inspector-ui-reference.md) · 简体中文 · [Windows 集成指南](inspector-integration.zh-CN.md)

# Windows 检查器界面参考

这份指南介绍 macOS 原型中已实现的九个视图，以及 Windows 端可以沿用的交互方式。集成代码提供后端和客户端库。Windows 开发者可以按现有界面调整布局、合并视图或分步实现。

[下载离线检查器](inspector-ui-reference.zh-CN.html)，用浏览器打开原始 HTML 文件。文件内有两个独立示例。

* 原生检查器包含 17 个由 SwiftUI 视图渲染的界面状态，尺寸为 1180 × 830。渲染工具使用一份模拟归档，覆盖 26.8 秒、18 个时间片。标识性文字已替换，部分不可用的集成项已省略。点击“标出链接”可查看各个跳转区域。标签和标记控件可切换画面，其他控件仅供展示。
* 交互示例重新绘制了另一段持续 12 秒、共 6 个时间片的运行过程。可以练习跨页定位，并对比助手在两个截止时刻的解读。两套示例中的观测、分数和解读均为模拟数据，不读取实时证据，也不调用模型。

## 追踪选中的时间片

1. 原生分析页默认定位到第 4.4 秒。P3 将脚本移入启动文件夹。Mac 在选中时刻的行为评分为 75，顶部绿色的 12 是引擎 B 在运行结束时的分数。
2. 点击 P3 记录。“事件”页显示引擎 B 的峰值 86 和第 3 个时间片的记录。同一时间片内 P2 的套接字活动属于另一个进程。右侧保存的解读覆盖整个运行过程。
3. 选择“时间线”，时间片仍为 3。返回“分析”并选择“最新”，Mac 累计行为评分最终为 43。打开“分析助手”比较峰值与最后的复核分数。仅凭分数变化无法解释意图。
4. 在 API 页对比“安全信号”和“采集质量”。回放中有回执，仍无法证明 ARM64 实时采集有效。在“网络”页展开抓包行，对比客户机流匹配与留存进程关联。示例中的告警名称、标识和哈希均为模拟值。

## 接入 Windows 客户端

| 数据流向 | 职责与接口 |
| --- | --- |
| 采集 → 服务 | 客户机上报观测，服务匹配开放规则并提供[授权摘要](../src/Sandvisor.Core/Models/TelemetryModels.cs)。界面读取 `BehaviorRules`、`GraphProcesses` 及相关记录。采集配置由服务控制。 |
| 摘要 → 分析 | 每个运行、采集会话和模型选择组合对应一个 [InspectorSession](../src/Sandvisor.Analysis/InspectorSession.cs)。在界面线程外按顺序提交非空窗口。等上一次 `UpdateAsync` 完成后再提交下一窗口。相邻窗口可以包含相同的时间片。刷新时替换已有的分组总数，累加会造成重复计数。 |
| 分析 → 界面 | 客户端为已接收的 `Window.Slices` 建立浏览索引。通过 [Snapshot()](../src/Sandvisor.Analysis/InspectorSnapshot.cs) 获取评分、雷达图和助手数据。服务窗口最多包含 48 个时间片，分析会话最多保留 256 个。标明缺失区间。旧服务不提供窗口时保留原有进程树。 |
| 导航 → 详情 | 保存来源视图、筛选条件、运行、采集会话、时间片序号、可选的进程匿名标识及信号引用。仅凭已验证的关联打开明细。信号引用、显示序号和操作序号用途不同。 |
| 结束 → 报告 | 最后一次轮询后重新生成快照。保留用户点击时的快照，丢弃其他运行或采集会话迟到的结果。客户端负责模型隔离、取消、报告保存和留存策略。 |

[C# 接入示例](inspector-analysis.md#bind-the-inspector)展示了轮询与快照调用。原型用于核对布局和跳转。Windows 界面的值应以本端接口为准。Mac 评分公式、归档格式、传感器标签和抓包程序均不在可移植客户端库中。

## Windows 现有界面的接入位置

1. 从 [InspectorViewModel.ApplySummaryAsync](../src/Sandvisor.App/Inspector/InspectorViewModel.cs) 开始。现有 `AreSummariesEquivalent` 未比较 `BehaviorRules` 和 `SocketEvidence`。可在提前返回前分发行为更新，也可扩展比较逻辑。测试时保持两次响应的 `LastSequence` 和操作计数不变，仅改变覆盖情况或套接字明细的可用性。状态标记应刷新一次，重复时间片应保持曲线不变。
2. 在视图模型中保存选择和评分状态，在 [InspectorView.axaml](../src/Sandvisor.App/Views/InspectorView.axaml) 绑定顶栏和页面。扩展[现有详情抽屉](../src/Sandvisor.App/Views/InspectorDetailDrawerView.axaml)以展示代表性证据、时间偏移和覆盖情况。通过视图模型的 `BuildPageQueryRequest` 传入正确的定位键。
3. 复用[进程键生成逻辑](../src/Sandvisor.App/Inspector/InspectorViewModel.ProcessTree.cs)以及[关系图和详情构建逻辑](../src/Sandvisor.App/Inspector/InspectorViewModel.GraphAndDetails.cs)。缺少进程启动键时，进程树可以使用包含时间的显示键。确认关联还需更强的身份依据。

## 从交互示例中的一条检测结果开始

在“分析”页选择第 8 秒的启动文件夹记录，检查“事件”页是否定位到进程 P2 的第 4 个时间片。返回后打开“分析助手”，比较第 8 秒的快照与第 12 秒的最终解读。第 8 秒到第 10 秒之间存在采集缺口。后续证据只能影响最终解读。

1. 在顶部保留运行选择、采集状态、规则命中数和引擎 B 的最新结果。如果最新时间片没有评分，另行标明上次评分时间。
2. 默认打开“分析”页。让用户可以从检测结果、曲线上的点、雷达图维度或候选技术追溯到相应证据，并能返回原来的位置。
3. 统一使用“事件”页查看详情。跨页时保留运行标识、采集会话、时间片、进程实例和证据引用。切换到新运行时清除旧选择。
4. 最后一次轮询完成后提供最终报告。模型解读和衍生物检查可以分别启用。每次解读都要说明当时有哪些证据可用。

## 九个视图

### 分析

哪些行为值得进一步检查？左栏显示行为评分环、两张六维雷达图和候选 ATT&CK[^attack] 技术。右栏显示阶梯式评分曲线、采集缺口和选中时间片的证据。选择雷达图上的维度即可查看证据来源。

明确标注分数的方向。原型的累计行为评分随风险上升而下降，引擎 B 的复核分数则随可疑程度上升而提高。Windows 端可直接绘制引擎 B 的分数。两者依据不同，不能用 100 减去其中一个分数来推算另一个。

相关接口见[InspectorSnapshot.Scores · PredictCategories()](../src/Sandvisor.Analysis/InspectorSnapshot.cs)。

| 界面控件 | Windows 数据来源 | 交互与限制 |
| --- | --- | --- |
| 评分环与曲线 | `Scores.Points` · `Latest` · `Peak` · `Gaps` | 第 4.4 秒，Mac 评分环显示 75，引擎 B 的复核分数达到峰值 86，第 26.8 秒回到 12。Windows 曲线按复核需求越高、分数越高的方向绘制。回看历史时保留最新值。 |
| 雷达图与技术 | `PredictCategories()` · `RunSummary.Axes` · `Slices` | 选择留存的历史（最多 256 个时间片）或单个时间片。跳过 `IsUnknown` 为真的维度。用 `Evidence` 中的 `SliceIndex` 和 `SignalReference` 回查证据。按 `BehaviorSignal.Techniques` 汇总候选技术。 |

[ScoringContracts.cs](../src/Sandvisor.Analysis/Scoring/ScoringContracts.cs)

### 关系图

哪个进程触发了这项活动？关系图把进程与观测到的活动连在一起。选择节点可以查看证据，在累计范围和单个时间片之间切换，也可以从详情跳转到事件页。

从现有进程树入手。结合运行标识、采集会话和进程启动键区分进程实例。各页沿用同一显示名称。父进程缺失或尚未确认时，保留未确定状态。

相关接口见[进程树 · BehaviorRules.Findings · 证据引用](inspector-analysis.md#bind-the-inspector)。

| 界面控件 | Windows 数据来源 | 交互与限制 |
| --- | --- | --- |
| 进程侧栏与连线 | `GraphProcesses` · `ProcessStartKey` · `ParentProcessStartKey` | 在同一次运行和采集会话中，按 `BootSeq` 和进程启动键匹配连线两端，再核对进程 ID。无法唯一确认的父进程保留为未解析。P3 仅用于显示。 |
| 图层与节点详情 | `GraphFiles` · `GraphRegistry` · `GraphNetwork` | 客户端负责布局和筛选。先核对节点对应的进程生命周期，再关联记录。信号中的匿名标识须有可验证的映射，才能与该进程关联。 |

[TelemetryModels.cs](../src/Sandvisor.Core/Models/TelemetryModels.cs)

### 时间线

活动发生在什么时候？各进程的活动显示在同一时间轴上。选定时间范围后，范围外的活动会淡化。进程筛选、逐片浏览和采集缺口标记有助于追溯分数变化。

把分数画在时间片的结束时刻，单条记录仍保留原始事件时间。采集缺口应当可见。活动条只表示观测范围，不能据此断定进程在整段时间内都处于运行状态。

相关接口见[BehaviorRules.Window · ObservationSlice.EndUtc](../src/Sandvisor.Analysis/ObservationSlice.cs)。

| 界面控件 | Windows 数据来源 | 交互与限制 |
| --- | --- | --- |
| 时间范围与进程泳道 | `ObservationSlice.Index` · `EndUtc` · `Partial` | 时间片以主机接收时间为界。根据带时间戳的记录绘制各进程活动。仅凭汇总计数无法还原连续的生命周期。 |
| 时间片说明 | `ScoringPoint.Weights` · `EvidenceLinks` · `ContextResetBeforeSlice` | 第 3 个时间片显示常规 9%、需复核 86%、证据不足 5%。只有 `FeatureFactors` 提供了贡献值时才展示。模型输入字节数是原型特有的统计。 |

[ObservationWindow.cs](../src/Sandvisor.Analysis/ObservationWindow.cs)

### 衍生物

磁盘上发生了什么变化？文件证据按请求、成功响应、其他结果和未确认结果分别统计。用户可以从保留的文件版本和相关进程返回对应时间片。

只允许提取已获授权的证据。区分路径匹配和已核实的文件版本。仅凭写入请求、成功返回或高熵都不能认定文件被加密。

相关接口见[衍生物关联 · AnalyzeArchiveAsync()](inspector-analysis.md#add-file-evidence-after-the-run)。

| 界面控件 | Windows 数据来源 | 交互与限制 |
| --- | --- | --- |
| 文件版本详情 | `TelemetryPageTab.Artifacts` · `BehaviorRuleFinding.ArtifactBinding` | Windows 衍生物行对应客户机路径。`ArtifactBinding` 描述匹配策略（`path` 或 `version`）。用记录自身的键定位，单独核实留存版本。 |
| 结束后比较 | `ExtractArtifactsRequest` · `ArtifactStreamAnalyzer.AnalyzeWithBaselineAsync` | 销毁前按授权路径提取。仅比较独立留存且已核实属于同一文件不同版本的数据流。采集不完整时在汇总指标中标记 `Partial`。文件原始内容不进入模型。 |

[ArtifactStreamAnalyzer.cs](../src/Sandvisor.Analysis/Advisor/ArtifactStreamAnalyzer.cs)

### API

探针实际观测到了什么？复核、API[^api] 调用和采集质量分别展示。通过进程筛选和时间片链接，用户可以区分调用记录、客机报告和内核观测。

分别显示探针支持情况、启用状态、实际收到的调用和采集损失。无法确定进程时仍保留计数。时间相近的内核事件可以佐证调用，但不能证明调用成功。

相关接口见[HookCoverage.Assess() · ObservationSlice.Hooks](inspector-analysis.md#inspect-guest-api-evidence)。

| 界面控件 | Windows 数据来源 | 交互与限制 |
| --- | --- | --- |
| 调用、报告与丢失 | `HookCoverage.Assess(window, supported, enabled)` · `ObservationSlice.Hooks` | 分别检查客户机能力、实际开关和回执。此处的 ARM64 回放说明计数非零也不能证明实时采集有效。客户机报告与调用请求应分开显示。 |
| 定位原始记录 | `TelemetryPageQueryRequest.LocateItemKey` · `EvidenceSequence` | `api.call` 在 `Api` 页用 `api:{EvidenceSequence}` 定位。`api.signal` 在 `HookSignal` 页用 `signal:{EvidenceSequence}` 定位。核对进程实例和时间。单独显示可选的 `NearbyEtw`。 |

[HookCoverage.cs](../src/Sandvisor.Analysis/HookCoverage.cs)

### 网络

能把这条流量归属到具体进程吗？侧栏按进程筛选实时套接字活动。网络页分别显示抓包状态、各条流的归属和检测引擎的结果。选择已关联的流可以打开对应时间片。

先展示套接字观测，再提供对已授权抓包文件的 Suricata 离线扫描。归属不明确的告警留在抓包层。只有精确匹配到完整时间片内保留的套接字记录，才可将结果加入分析助手的快照。

相关接口见[NetworkInspection.InspectAsync() · WithNetworkEvidence()](inspector-analysis.md#inspect-a-selected-network-capture)。

| 界面控件 | Windows 数据来源 | 交互与限制 |
| --- | --- | --- |
| 套接字列表 | `GraphNetwork` · `TelemetryPageTab.Network` · `SocketEvidenceQuery` | 用网络记录展示实时列表。`BehaviorRules.SocketEvidence` 提供状态。只有针对本次运行和采集会话的授权请求才可能在 `summary.SocketEvidence` 中返回连接明细。 |
| 抓包与告警 | `NetworkInspection.InspectAsync()` · `Correlation.Flows` · `WithNetworkEvidence(scan)` | 用单独提供的 Suricata 规则扫描获准的抓包文件。示例中 18 条流有 14 条匹配客户机证据，另有 2 条存在歧义、2 条归属未知。只有经过验证的信号才能加入新的助手快照。扫描不改变评分和雷达图。 |

[NetworkInspection.cs](../src/Sandvisor.Analysis/Suricata/NetworkInspection.cs)

### 分析助手

程序可能想做什么？用户可以在运行期间请求解读、查看引用的时间片，并在运行结束后单独请求最终解读。模型输出不可用时，仍有本地摘要可供查看。

推理开始前冻结快照。分别展示分析截止时间、观测事实、可能的意图、其他解释和证据缺口。最后一次轮询结束后保留先前的回答。仅在用户选择后自动进行最终分析。

相关接口见[Snapshot() · AnalyzeNowAsync() · AnalyzePostmortemAsync()](inspector-analysis.md#connect-a-local-model)。

| 界面控件 | Windows 数据来源 | 交互与限制 |
| --- | --- | --- |
| 立即分析 | `InspectorSession.Snapshot()` · `ThroughIndex` · `AnalyzeNowAsync()` | 点击时先冻结快照，再等待模型。显示截止时间片、意图推测、其他解释和证据引用。选择历史点不会把当前快照回退到当时。 |
| 自动复盘 | `AnalyzePostmortemAsync(metrics, token)` · `AnalyzeArchiveAsync()` | 最后一次轮询后重新获取快照，另存先前的回答。推理关闭、取消或不可用时，仍可浏览证据。 |

[AdvisorModels.cs](../src/Sandvisor.Analysis/Advisor/AdvisorModels.cs)

### 报告

运行结束后可以得出哪些结论？运行期间报告显示等待状态。结束后可查看关键指标、检测结果和摘要。从证据行可以返回相应时间片，从网络检测结果可以跳回网络页。

等待最后一次轮询完成。醒目标示采集不完整的情况。即使没有模型也应能查看摘要。扫描不完整时不能断言没有风险。

相关接口见[BehaviorRules · InspectorSnapshot.ThroughIndex](inspector-analysis.md#bind-the-inspector)。

| 界面控件 | Windows 数据来源 | 交互与限制 |
| --- | --- | --- |
| 摘要与覆盖情况 | `BehaviorRules.Status` · `Partial` · `Truncated` · `Scores.Overall.Assessment` | 显示留存范围、缺口和来源状态。本例有三次规则命中，界面共展示五条信号。候选技术按唯一标识另行计数。 |
| 主要发现 | `BehaviorRules.Findings` · `MemberIds` · `Occurrences` · `WitnessUtc` | 区分代表性证据与整组命中次数。报告布局、保存和历史导航由 Windows 客户端负责。说明可选抓包和文件证据的覆盖范围。 |

[InspectorSnapshot.cs](../src/Sandvisor.Analysis/InspectorSnapshot.cs)

### 事件

这项判断的依据是什么？事件浏览器包含摘要栏、可选的评分曲线、可搜索的时间片和事件详情。其他页面可以跳转到选中的时间片，并在条件允许时一并带入所选进程。

通过持久化的证据引用查看详情。时间线保留的时间片数量有限。若早期记录已过期，请明确说明。不能用相近的记录或重用同一进程编号的其他进程代替。

相关接口见[BehaviorRules.Window.Slices · BehaviorRules.Findings](behavior-detection.md#inspector-contract)。

| 界面控件 | Windows 数据来源 | 交互与限制 |
| --- | --- | --- |
| 记录与搜索 | `BehaviorRules.Window.Slices` · `BehaviorSignal.Reference` · `Actor` | 按运行、采集会话和时间片定位信号，另行筛选对应的明细记录。第 4.4 秒，P2 的连接和 P3 的文件重命名发生在同一时间片，归属不同。 |
| 证据与返回 | `BehaviorRuleFinding.Event` · `EvidenceSequence` · `ProcessStartKey` | 按事件类型和证据序号打开留存记录。先按系统启动序号和进程启动键定位启动记录，再核对进程 ID。返回时恢复原选择。记录过期后说明缺口。 |

[BehaviorRuleSummary.cs](../src/Sandvisor.Core/Models/BehaviorRuleSummary.cs)

## 建议的接入顺序

| 阶段 | 接入内容 | 验收方法 |
| --- | --- | --- |
| 1 | 顶部状态栏、分析和事件 | 选择一个可疑评分点，追溯到关联发现，再返回同次运行的同一时间片。连接不提供时间片的旧版服务时，原有进程树仍然可用。 |
| 2 | 关系图、时间线、衍生物、API 和网络 | 区分先后使用同一进程编号的两个进程。明确标示归属未知、预览缺失和采集缺口。证据不足时不显示进程关联。 |
| 3 | 分析助手和报告 | 请求分析，再等候一个时间片后结束运行。第一份解读保留原来的截止时间，最终解读可引用之后的证据。 |

可以沿用 Windows 现有的导航、进程树和详情面板。关系图布局、搜索、历史记录浏览和报告呈现由客户端实现。有关数据绑定，请参阅[检查器接口示例](inspector-analysis.md#bind-the-inspector)（英文）。

[^api]: API 指应用程序编程接口。这里展示的是客机探针记录的调用与报告。
[^attack]: MITRE ATT&CK 是描述攻击者常用战术和技术的知识库。候选映射说明当前证据与某项技术有关，不能单独证明恶意意图。
