using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.App.Localization;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// Tracks live search visibility across all Settings sections and rows using compiled
/// Native AOT bindings. Matches localized section titles, row labels, subtitles, and
/// cross-language aliases across space-separated query terms.
/// </summary>
public sealed partial class SettingsSearchFilter : ObservableObject
{
    private const int TotalSettingsRowCount = 51;

    // Both model rows lead to the same kind of setup, so a search for a provider or an API key shows both.
    private const string ModelSetupKeywords =
        "ai models llm endpoint api key provider openai gemini anthropic ollama dpapi lan 模型 配置 端点 密钥 端點 金鑰 モデル エンドポイント";

    // Section 1: General & Appearance
    [ObservableProperty] public partial bool ShowLanguage { get; set; } = true;
    [ObservableProperty] public partial bool ShowAppearance { get; set; } = true;
    [ObservableProperty] public partial bool ShowSidebarMica { get; set; } = true;
    [ObservableProperty] public partial bool ShowToastPosition { get; set; } = true;
    [ObservableProperty] public partial bool ShowAnimations { get; set; } = true;
    [ObservableProperty] public partial bool ShowAutoStart { get; set; } = true;
    [ObservableProperty] public partial bool ShowKeepWindowsInBackground { get; set; } = true;
    [ObservableProperty] public partial bool ShowNetworkProxy { get; set; } = true;
    [ObservableProperty] public partial bool ShowSectionGeneral { get; set; } = true;

    // Section 1B: Integrations
    [ObservableProperty] public partial bool ShowAgentSkills { get; set; } = true;
    [ObservableProperty] public partial bool ShowExplorerMenu { get; set; } = true;
    [ObservableProperty] public partial bool ShowSectionIntegrations { get; set; } = true;

    // Section 2: Sandbox Defaults
    [ObservableProperty] public partial bool ShowDefaultLifecycle { get; set; } = true;
    [ObservableProperty] public partial bool ShowDefaultNetwork { get; set; } = true;
    [ObservableProperty] public partial bool ShowDefaultTemplate { get; set; } = true;
    [ObservableProperty] public partial bool ShowDefaultDropLocation { get; set; } = true;
    [ObservableProperty] public partial bool ShowDefaultResources { get; set; } = true;
    [ObservableProperty] public partial bool ShowDefaultGpu { get; set; } = true;
    [ObservableProperty] public partial bool ShowDefaultClipboard { get; set; } = true;
    [ObservableProperty] public partial bool ShowDefaultBorderColor { get; set; } = true;
    [ObservableProperty] public partial bool ShowGracePeriod { get; set; } = true;
    [ObservableProperty] public partial bool ShowDefaultDisableWindowsSecurity { get; set; } = true;
    [ObservableProperty] public partial bool ShowSectionSandboxDefaults { get; set; } = true;

    // Section 2B: App Defaults
    [ObservableProperty] public partial bool ShowAppLaunchMode { get; set; } = true;
    [ObservableProperty] public partial bool ShowAppReclick { get; set; } = true;
    [ObservableProperty] public partial bool ShowAppIsolation { get; set; } = true;
    [ObservableProperty] public partial bool ShowAppMonitoring { get; set; } = true;
    [ObservableProperty] public partial bool ShowAppDesktopShortcut { get; set; } = true;
    [ObservableProperty] public partial bool ShowAppStartMenuShortcut { get; set; } = true;
    [ObservableProperty] public partial bool ShowSectionAppDefaults { get; set; } = true;

    // Section 3: Template Defaults
    [ObservableProperty] public partial bool ShowTemplateResources { get; set; } = true;
    [ObservableProperty] public partial bool ShowTemplateNetwork { get; set; } = true;
    [ObservableProperty] public partial bool ShowTemplateClipboard { get; set; } = true;
    [ObservableProperty] public partial bool ShowTemplateGuestUsername { get; set; } = true;
    [ObservableProperty] public partial bool ShowTemplateTrimBackgroundServices { get; set; } = true;
    [ObservableProperty] public partial bool ShowTemplateDisableSmartAppControl { get; set; } = true;
    [ObservableProperty] public partial bool ShowSectionTemplateDefaults { get; set; } = true;

    // Section 4: Behavior Analysis
    [ObservableProperty] public partial bool ShowBehaviorMonitoring { get; set; } = true;
    [ObservableProperty] public partial bool ShowApiHooking { get; set; } = true;
    [ObservableProperty] public partial bool ShowMaxTelemetryStorage { get; set; } = true;
    [ObservableProperty] public partial bool ShowMaxRetainedEphemeralTelemetry { get; set; } = true;
    [ObservableProperty] public partial bool ShowDetectionRules { get; set; } = true;
    [ObservableProperty] public partial bool ShowLiveDecisionModel { get; set; } = true;
    [ObservableProperty] public partial bool ShowAnalysisModel { get; set; } = true;
    [ObservableProperty] public partial bool ShowStrictRedaction { get; set; } = true;
    [ObservableProperty] public partial bool ShowSectionBehaviorAnalysis { get; set; } = true;

    // Section 5: Quick Launch & Storage
    [ObservableProperty] public partial bool ShowWarmStandby { get; set; } = true;
    [ObservableProperty] public partial bool ShowStorageLocation { get; set; } = true;
    [ObservableProperty] public partial bool ShowServiceStatus { get; set; } = true;
    [ObservableProperty] public partial bool ShowSectionSystem { get; set; } = true;

    // Section 6: Logging & Diagnostics
    [ObservableProperty] public partial bool ShowLogLevel { get; set; } = true;
    [ObservableProperty] public partial bool ShowMaxActivityStorage { get; set; } = true;
    [ObservableProperty] public partial bool ShowDiagnosticsBundle { get; set; } = true;
    [ObservableProperty] public partial bool ShowSectionDiagnostics { get; set; } = true;

    // Section 7: Software Updates
    [ObservableProperty] public partial bool ShowUpdateStatus { get; set; } = true;
    [ObservableProperty] public partial bool ShowUpdateChannel { get; set; } = true;
    [ObservableProperty] public partial bool ShowUpdateAutoCheck { get; set; } = true;
    [ObservableProperty] public partial bool ShowUpdateAutoDownload { get; set; } = true;
    [ObservableProperty] public partial bool ShowSectionUpdates { get; set; } = true;

    // Section 8: About
    [ObservableProperty] public partial bool ShowSectionAbout { get; set; } = true;

    // First-visible section flags (keeps top spacing crisp when earlier sections are filtered out)
    [ObservableProperty] public partial bool IsGeneralFirstVisible { get; set; } = true;
    [ObservableProperty] public partial bool IsIntegrationsFirstVisible { get; set; }
    [ObservableProperty] public partial bool IsSandboxDefaultsFirstVisible { get; set; }
    [ObservableProperty] public partial bool IsAppDefaultsFirstVisible { get; set; }
    [ObservableProperty] public partial bool IsTemplateDefaultsFirstVisible { get; set; }
    [ObservableProperty] public partial bool IsBehaviorAnalysisFirstVisible { get; set; }
    [ObservableProperty] public partial bool IsSystemFirstVisible { get; set; }
    [ObservableProperty] public partial bool IsDiagnosticsFirstVisible { get; set; }
    [ObservableProperty] public partial bool IsUpdatesFirstVisible { get; set; }
    [ObservableProperty] public partial bool IsAboutFirstVisible { get; set; }

    [ObservableProperty] public partial int MatchCount { get; set; } = TotalSettingsRowCount;
    [ObservableProperty] public partial string MatchSummaryText { get; set; } = string.Empty;
    [ObservableProperty] public partial bool HasNoMatches { get; set; }

    public void Apply(
        string? query,
        string dataRootPath,
        string versionDisplay,
        string? updateStatusTitle = null)
    {
        string trimmed = query?.Trim() ?? string.Empty;
        if (trimmed.Length == 0)
        {
            ShowAll();
            return;
        }

        string[] terms = trimmed.Split(' ', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        Loc loc = Loc.Instance;

        // Section 1: General & Appearance
        string secGeneral = $"{loc.SettingsSectionGeneral} general appearance 通用 外观";
        ShowLanguage = Matches(terms, secGeneral, loc.SettingsLanguage, "language locale english chinese 显示语言 中文 英文");
        ShowAppearance = Matches(terms, secGeneral, loc.SettingsAppearanceLabel, $"{loc.SettingsThemeSystem} {loc.SettingsThemeLight} {loc.SettingsThemeDark} theme light dark system 主题 浅色 深色 跟随系统");
        ShowSidebarMica = Matches(terms, secGeneral, loc.SettingsSidebarMicaLabel, "mica backdrop effect sidebar translucent 侧边栏 材质 半透明 側邊欄 サイドバー");
        ShowToastPosition = Matches(terms, secGeneral, loc.SettingsToastPositionLabel, $"{loc.SettingsToastPosBottomRight} {loc.SettingsToastPosTopRight} {loc.SettingsToastPosBottomLeft} {loc.SettingsToastPosTopLeft} toast notification position corner 通知 弹窗 位置");
        ShowAnimations = Matches(terms, secGeneral, loc.SettingsAnimationsLabel, $"{loc.TipSettingsAnimations} animation transition motion 界面动画 过渡");
        ShowAutoStart = Matches(terms, secGeneral, loc.SettingsAutoStartLabel, $"{loc.TipSettingsAutoStart} startup autostart auto-start auto start sign in login tray boot 开机 自启 启动 托盘 登录 スタートアップ 自動起動 サインイン");
        ShowKeepWindowsInBackground = Matches(terms, secGeneral, loc.SettingsKeepWindowsInBackgroundLabel, $"{loc.TipSettingsKeepWindowsInBackground} background focus steal foreground window automation 后台 焦点 抢焦 窗口 背景 焦點 視窗 バックグラウンド フォーカス 背面");
        ShowNetworkProxy = Matches(terms, secGeneral, loc.SettingsNetworkProxyLabel, $"{loc.TipSettingsNetworkProxy} {loc.SettingsNetworkProxySystem} {loc.SettingsNetworkProxyCustom} {loc.SettingsNetworkProxyDirect} network proxy http https socks5 system custom direct 代理 网络代理 跟随系统 自定义 直连 網路代理 自訂 ネットワーク プロキシ システム カスタム 直接");
        ShowSectionGeneral = ShowLanguage || ShowAppearance || ShowSidebarMica || ShowToastPosition || ShowAnimations || ShowAutoStart || ShowKeepWindowsInBackground || ShowNetworkProxy;

        // Section 1B: Integrations
        string secIntegrations = $"{loc.SettingsSectionIntegrations} integrations integration 集成 整合 連携";
        ShowAgentSkills = Matches(
            terms,
            secIntegrations,
            $"{loc.SettingsAgentSkillLabel} {loc.SettingsAgentSkillInstallTo} {loc.SettingsAgentSkillManage}",
            "ai agent skill skills manage harness claude cursor codex copilot antigravity gemini opencode devin windsurf openclaw cline kilocode kiro trae agents 技能 代理 管理 エージェント スキル");
        ShowExplorerMenu = Matches(terms, secIntegrations, loc.SettingsExplorerMenuLabel, $"{loc.TipSettingsContextMenu} explorer context menu right click shell 资源管理器 右键菜单 檔案總管 右鍵選單 エクスプローラー");
        ShowSectionIntegrations = ShowAgentSkills || ShowExplorerMenu;

        // Section 2: Sandbox Defaults
        string secSandbox = $"{loc.SettingsSectionSandboxDefaults} sandbox defaults 新沙盒 默认配置";
        ShowDefaultLifecycle = Matches(terms, secSandbox, loc.SettingsDefaultLifecycleLabel, $"{loc.HomePrefAutoClean} {loc.HomePrefKeepData} {loc.TipHomeLifecycle} lifecycle ephemeral disposable persistent auto clean keep data 关闭后 自动清理 保留数据 一次性 持久 自動清除 保留資料 自動消去 データ保持");
        ShowDefaultNetwork = Matches(terms, secSandbox, loc.SettingsDefaultNetworkLabel, $"{loc.HomePrefOffline} {loc.HomePrefInternetOnly} {loc.TipHomeNetwork} network offline internet nat vpn bridge 网络 断网 仅外网 自定义");
        ShowDefaultTemplate = Matches(terms, secSandbox, loc.SettingsDefaultTemplateLabel, "template software 软件模板 模板");
        ShowDefaultDropLocation = Matches(terms, secSandbox, loc.SettingsDefaultDropLocationLabel, $"{loc.TipSettingsDefaultDropLocation} {loc.SettingsDropLocationDownloads} {loc.SettingsDropLocationDesktop} drop location folder downloads desktop 文件放入 下载 桌面");
        ShowDefaultResources = Matches(terms, secSandbox, loc.SettingsDefaultResourcesLabel, "cpu memory ram cores resources 内存 核 资源");
        ShowDefaultGpu = Matches(terms, secSandbox, loc.SettingsDefaultGpuLabel, $"{loc.SettingsDefaultGpuTooltip} gpu graphics acceleration 显卡 加速");
        ShowDefaultClipboard = Matches(terms, secSandbox, loc.SettingsDefaultClipboardLabel, $"{loc.SandboxesClipboardDisabled} {loc.SandboxesClipboardHostToGuest} {loc.SandboxesClipboardBidirectional} clipboard copy paste 剪贴板");
        ShowDefaultBorderColor = Matches(terms, secSandbox, loc.SettingsDefaultBorderColorLabel, "border color accent window 窗口边框 颜色");
        ShowGracePeriod = Matches(terms, secSandbox, loc.SettingsGracePeriodLabel, $"{loc.TipSettingsGracePeriod} grace delay exit auto clean 延迟清理 关闭后");
        ShowDefaultDisableWindowsSecurity = Matches(
            terms,
            secSandbox,
            loc.SettingsDefaultDisableWindowsSecurityLabel,
            $"{loc.TipSettingsDefaultDisableWindowsSecurity} windows security defender smartscreen smart screen antivirus realtime protection 安全 防护 杀毒 实时保护 筛选 安全性 セキュリティ");
        ShowSectionSandboxDefaults = ShowDefaultLifecycle
            || ShowDefaultNetwork
            || ShowDefaultTemplate
            || ShowDefaultDropLocation
            || ShowDefaultResources
            || ShowDefaultGpu
            || ShowDefaultClipboard
            || ShowDefaultBorderColor
            || ShowGracePeriod
            || ShowDefaultDisableWindowsSecurity;

        // Section 2B: App Defaults
        string secApps = $"{loc.SettingsSectionAppDefaults} app defaults 应用 默认配置 應用程式 アプリ";
        ShowAppLaunchMode = Matches(
            terms,
            secApps,
            loc.SettingsAppRunModeLabel,
            $"{loc.AppsSettingsRunModeAsk} {loc.AppsSettingsRunModeTemp} {loc.AppsSettingsRunModePersist} {loc.TipSettingsAppRunMode} run mode ask temporary persistent sandbox 运行模式 每次询问 临时沙盒 永久沙盒");
        ShowAppReclick = Matches(
            terms,
            secApps,
            loc.AppsSettingsReclick,
            $"{loc.AppsSettingsReclickAsk} {loc.AppsSettingsReclickFocus} {loc.AppsSettingsReclickNewInstance} {loc.AppsSettingsReclickSameWindow} running again switch new instance 再次点击 切换 新实例");
        ShowAppIsolation = Matches(
            terms,
            secApps,
            loc.SettingsAppIsolationLabel,
            $"{loc.SettingsAppIsolationFollow} {loc.SettingsAppIsolationSeparate} {loc.TipSettingsAppIsolation} {loc.SettingsDefaultNetworkLabel} {loc.SettingsDefaultClipboardLabel} {loc.SettingsDefaultGpuLabel} {loc.SettingsDefaultBorderColorLabel} isolation separate network offline vpn bridge clipboard gpu graphics border color 隔离 单独 网络 断网 剪贴板 显卡 边框 颜色");
        ShowAppMonitoring = Matches(
            terms,
            secApps,
            loc.SettingsEnableBehaviorMonitoringLabel,
            $"{loc.TipSettingsAppMonitoring} behavior monitoring telemetry 行为监视 行为分析");
        ShowAppDesktopShortcut = Matches(terms, secApps, loc.AppsSettingsDesktopShortcut, $"{loc.TipSettingsAppDesktopShortcut} desktop shortcut 桌面 快捷方式");
        ShowAppStartMenuShortcut = Matches(terms, secApps, loc.SettingsAppStartMenuShortcutLabel, "start menu shortcut 开始菜单 快捷方式");
        ShowSectionAppDefaults = ShowAppLaunchMode
            || ShowAppReclick
            || ShowAppIsolation
            || ShowAppMonitoring
            || ShowAppDesktopShortcut
            || ShowAppStartMenuShortcut;

        // Section 3: Template Defaults
        string secTemplate = $"{loc.SettingsSectionTemplateDefaults} template defaults editor 模板编辑 软件模板 模板 範本 テンプレート";
        ShowTemplateResources = Matches(terms, secTemplate, loc.SettingsDefaultResourcesLabel, "cpu memory ram cores resources 内存 核 资源");
        ShowTemplateNetwork = Matches(terms, secTemplate, loc.SettingsDefaultNetworkLabel, $"{loc.HomePrefOffline} {loc.HomePrefInternetOnly} network offline internet nat vpn 网络 断网 仅外网 自定义");
        ShowTemplateClipboard = Matches(terms, secTemplate, loc.SettingsDefaultClipboardLabel, "clipboard copy paste 剪贴板");
        ShowTemplateGuestUsername = Matches(
            terms,
            secTemplate,
            loc.SettingsTemplateGuestUsernameLabel,
            $"{loc.TipSettingsTemplateGuestUsername} username user name account windows 用户名 账户 账号 使用者名稱 帳戶 ユーザー名 アカウント");
        ShowTemplateTrimBackgroundServices = Matches(
            terms,
            secTemplate,
            loc.SettingsTemplateTrimBackgroundServicesLabel,
            $"{loc.TipSettingsTemplateTrimBackgroundServices} background services scheduled tasks telemetry edge windows update onedrive widgets optimization 后台 服务 计划任务 遥测 精简 优化 自動更新 バックグラウンド");
        ShowTemplateDisableSmartAppControl = Matches(
            terms,
            secTemplate,
            loc.SettingsTemplateDisableSmartAppControlLabel,
            $"{loc.TipSettingsTemplateDisableSmartAppControl} smart app control sac evaluation code integrity performance 智能应用控制 评估 性能 スマート アプリ コントロール");
        ShowSectionTemplateDefaults = ShowTemplateResources
            || ShowTemplateNetwork
            || ShowTemplateClipboard
            || ShowTemplateGuestUsername
            || ShowTemplateTrimBackgroundServices
            || ShowTemplateDisableSmartAppControl;

        // Section 4: Behavior Analysis
        string secBehavior = $"{loc.SettingsSectionBehaviorAnalysis} behavior analysis inspector telemetry 行为监视 行为分析 行為監視 動作監視";
        ShowBehaviorMonitoring = Matches(terms, secBehavior, loc.SettingsEnableBehaviorMonitoringLabel, $"{loc.TipSettingsBehaviorMonitoring} monitoring process file registry network 进程 文件 注册表");
        ShowApiHooking = Matches(terms, secBehavior, loc.SettingsEnableApiHookingLabel, $"{loc.TipSettingsApiHooking} api deep tracing hook tls memory syscall payload 深度 追踪 追蹤 トレース");
        ShowMaxTelemetryStorage = Matches(terms, secBehavior, loc.SettingsMaxTelemetryStorageLabel, $"{loc.TipSettingsMaxTelemetryStorage} storage quota limit trace sqlite 容量 上限 记录");
        ShowMaxRetainedEphemeralTelemetry = Matches(
            terms,
            secBehavior,
            loc.SettingsMaxRetainedEphemeralTelemetryLabel,
            $"{loc.TipSettingsMaxRetainedEphemeralTelemetry} ephemeral history retention archive keep stopped auto clean 临时沙盒 历史 保留 上限 归档 暫存 履歴 保持");
        ShowDetectionRules = Matches(
            terms,
            secBehavior,
            $"{loc.SettingsDetectionRulesLabel} {loc.SettingsManageRulesButton}",
            $"{loc.TipSettingsDetectionRules} detection rules rule pack json custom threat 检测规则 规则包 规则 偵測規則 規則套件 検出ルール ルールパック");
        ShowLiveDecisionModel = Matches(
            terms,
            secBehavior,
            loc.SettingsLiveDecisionModelLabel,
            $"{loc.TipSettingsLiveDecisionModel} {loc.SettingsBuiltinOfflineModel} {loc.SettingsManageDecisionModelsTooltip} {ModelSetupKeywords} live decision model score scoring radar baseline offline 实时决策 决策模型 评分 雷达 离线 即時決策 決策模型 評分 雷達 リアルタイム 判定モデル スコア レーダー");
        ShowAnalysisModel = Matches(
            terms,
            secBehavior,
            loc.SettingsAnalysisModelLabel,
            $"{loc.TipSettingsAnalysisModel} {loc.SettingsBuiltinDeterministicModel} {loc.SettingsManageReportModelsTooltip} {ModelSetupKeywords} analysis model report summary 分析模型 报告 汇总 報告 彙總 分析モデル レポート 要約");
        ShowStrictRedaction = Matches(
            terms,
            secBehavior,
            loc.SettingsStrictRedactionLabel,
            $"{loc.TipSettingsStrictRedaction} ai model strict redaction 模型 脱敏 脫敏 モデル マスキング");
        ShowSectionBehaviorAnalysis = ShowBehaviorMonitoring
            || ShowApiHooking
            || ShowMaxTelemetryStorage
            || ShowMaxRetainedEphemeralTelemetry
            || ShowDetectionRules
            || ShowLiveDecisionModel
            || ShowAnalysisModel
            || ShowStrictRedaction;

        // Section 5: Quick Launch & Storage
        string secSystem = $"{loc.SettingsSectionSystem} quick launch storage system 快速启动 存储 系统";
        ShowWarmStandby = Matches(terms, secSystem, loc.SettingsWarmStandby, $"{loc.TipSettingsWarmStandby} warm standby quick launch background 后台快速启动 待命");
        ShowStorageLocation = Matches(terms, secSystem, loc.SettingsStorageLocationLabel, $"{dataRootPath} {loc.TipSettingsDataRoot} storage folder directory data root vhdx disk 存储位置 目录 磁盘");
        ShowServiceStatus = Matches(terms, secSystem, loc.SettingsServiceStatusLabel, $"{loc.SettingsServiceConnected} {loc.SettingsServiceDisconnected} service daemon status 后台服务 状态");
        ShowSectionSystem = ShowWarmStandby || ShowStorageLocation || ShowServiceStatus;

        // Section 6: Logging & Diagnostics
        string secDiag = $"{loc.SettingsSectionDiagnostics} logging diagnostics 日志 诊断";
        ShowLogLevel = Matches(terms, secDiag, loc.SettingsLogLevelLabel, $"{loc.TipSettingsLogLevel} {loc.SettingsLogLevelStandard} {loc.SettingsLogLevelDebug} log level debug standard 日志级别 标准 调试");
        ShowMaxActivityStorage = Matches(terms, secDiag, loc.SettingsMaxActivityStorageLabel, $"{loc.TipSettingsMaxActivityStorage} activity history retention storage limit size quota 活动记录 历史 容量 上限 留存 保留 アクティビティ 履歴 上限");
        ShowDiagnosticsBundle = Matches(terms, secDiag, loc.SettingsDiagnosticsBundleLabel, $"{loc.SettingsDiagnosticsBundleSub} {loc.SettingsExportDiagnosticsButton} diagnostics export zip bundle 诊断日志包 打包");
        ShowSectionDiagnostics = ShowLogLevel || ShowMaxActivityStorage || ShowDiagnosticsBundle;

        // Section 7: Software Updates
        string secUpdates = $"{loc.SettingsSectionUpdates} software updates update 自动更新 软件更新 更新 アップデート";
        ShowUpdateStatus = Matches(
            terms,
            secUpdates,
            $"{updateStatusTitle} {loc.UpdateCheckNow} {loc.UpdateDownloadAction} {loc.UpdateRestartAction}",
            $"{loc.UpdateReleaseNotes} check download restart status release notes 检查更新 下载 重启 更新日志");
        ShowUpdateChannel = Matches(
            terms,
            secUpdates,
            loc.UpdateChannelLabel,
            $"{loc.UpdateChannelStable} {loc.UpdateChannelPrerelease} {loc.UpdateChannelTip} channel stable prerelease pre-release rc beta preview 通道 稳定版 预发布版 预览 チャネル");
        ShowUpdateAutoCheck = Matches(
            terms,
            secUpdates,
            loc.UpdateAutoCheckLabel,
            "auto check automatic updates 自动检查 自动更新 自動確認");
        ShowUpdateAutoDownload = Matches(
            terms,
            secUpdates,
            loc.UpdateAutoDownloadLabel,
            $"{loc.UpdateAutoDownloadTip} pre-download predownload background metered download 后台预下载 预下载 计费 事前ダウンロード");
        ShowSectionUpdates = ShowUpdateStatus || ShowUpdateChannel || ShowUpdateAutoCheck || ShowUpdateAutoDownload;

        // Section 8: About
        string secAbout = $"{loc.SettingsSectionAbout} about 关于";
        ShowSectionAbout = Matches(
            terms,
            secAbout,
            $"{loc.AppTitle} {SettingsViewModel.AppAuthorDisplay} {SettingsViewModel.GitHubUsername}",
            $"{loc.SettingsAboutDescription} {loc.SettingsViewLicensesButton} {loc.SettingsPrivacyPolicyButton} {loc.SettingsPrivacyPolicyTooltip} {loc.SettingsAboutRepoTooltip} {versionDisplay} {SettingsViewModel.ProjectRepositoryUrl} {SettingsViewModel.PrivacyPolicyUrl} github license open source repository author privacy policy 版本 开源许可 仓库 作者 隐私政策 隱私權政策 プライバシーポリシー");

        int matches = 0;
        if (ShowLanguage) { matches++; }
        if (ShowAppearance) { matches++; }
        if (ShowSidebarMica) { matches++; }
        if (ShowToastPosition) { matches++; }
        if (ShowAnimations) { matches++; }
        if (ShowAutoStart) { matches++; }
        if (ShowKeepWindowsInBackground) { matches++; }
        if (ShowNetworkProxy) { matches++; }
        if (ShowAgentSkills) { matches++; }
        if (ShowExplorerMenu) { matches++; }
        if (ShowDefaultLifecycle) { matches++; }
        if (ShowDefaultNetwork) { matches++; }
        if (ShowDefaultTemplate) { matches++; }
        if (ShowDefaultDropLocation) { matches++; }
        if (ShowDefaultResources) { matches++; }
        if (ShowDefaultGpu) { matches++; }
        if (ShowDefaultClipboard) { matches++; }
        if (ShowDefaultBorderColor) { matches++; }
        if (ShowGracePeriod) { matches++; }
        if (ShowDefaultDisableWindowsSecurity) { matches++; }
        if (ShowAppLaunchMode) { matches++; }
        if (ShowAppReclick) { matches++; }
        if (ShowAppIsolation) { matches++; }
        if (ShowAppMonitoring) { matches++; }
        if (ShowAppDesktopShortcut) { matches++; }
        if (ShowAppStartMenuShortcut) { matches++; }
        if (ShowTemplateResources) { matches++; }
        if (ShowTemplateNetwork) { matches++; }
        if (ShowTemplateClipboard) { matches++; }
        if (ShowTemplateGuestUsername) { matches++; }
        if (ShowTemplateTrimBackgroundServices) { matches++; }
        if (ShowTemplateDisableSmartAppControl) { matches++; }
        if (ShowBehaviorMonitoring) { matches++; }
        if (ShowApiHooking) { matches++; }
        if (ShowMaxTelemetryStorage) { matches++; }
        if (ShowMaxRetainedEphemeralTelemetry) { matches++; }
        if (ShowDetectionRules) { matches++; }
        if (ShowLiveDecisionModel) { matches++; }
        if (ShowAnalysisModel) { matches++; }
        if (ShowStrictRedaction) { matches++; }
        if (ShowWarmStandby) { matches++; }
        if (ShowStorageLocation) { matches++; }
        if (ShowServiceStatus) { matches++; }
        if (ShowLogLevel) { matches++; }
        if (ShowMaxActivityStorage) { matches++; }
        if (ShowDiagnosticsBundle) { matches++; }
        if (ShowUpdateStatus) { matches++; }
        if (ShowUpdateChannel) { matches++; }
        if (ShowUpdateAutoCheck) { matches++; }
        if (ShowUpdateAutoDownload) { matches++; }
        if (ShowSectionAbout) { matches++; }

        MatchCount = matches;
        HasNoMatches = matches == 0;
        MatchSummaryText = matches == 1
            ? Loc.GetApp("Settings.SearchSingleResult")
            : Loc.FormatApp("Settings.SearchResultsFormat", matches);

        UpdateFirstVisibleSectionFlags();
    }

    private void ShowAll()
    {
        ShowLanguage = true;
        ShowAppearance = true;
        ShowSidebarMica = true;
        ShowToastPosition = true;
        ShowAnimations = true;
        ShowAutoStart = true;
        ShowKeepWindowsInBackground = true;
        ShowNetworkProxy = true;
        ShowSectionGeneral = true;

        ShowAgentSkills = true;
        ShowExplorerMenu = true;
        ShowSectionIntegrations = true;

        ShowDefaultLifecycle = true;
        ShowDefaultNetwork = true;
        ShowDefaultTemplate = true;
        ShowDefaultDropLocation = true;
        ShowDefaultResources = true;
        ShowDefaultGpu = true;
        ShowDefaultClipboard = true;
        ShowDefaultBorderColor = true;
        ShowGracePeriod = true;
        ShowDefaultDisableWindowsSecurity = true;
        ShowSectionSandboxDefaults = true;

        ShowAppLaunchMode = true;
        ShowAppReclick = true;
        ShowAppIsolation = true;
        ShowAppMonitoring = true;
        ShowAppDesktopShortcut = true;
        ShowAppStartMenuShortcut = true;
        ShowSectionAppDefaults = true;

        ShowTemplateResources = true;
        ShowTemplateNetwork = true;
        ShowTemplateClipboard = true;
        ShowTemplateGuestUsername = true;
        ShowTemplateTrimBackgroundServices = true;
        ShowTemplateDisableSmartAppControl = true;
        ShowSectionTemplateDefaults = true;

        ShowBehaviorMonitoring = true;
        ShowApiHooking = true;
        ShowMaxTelemetryStorage = true;
        ShowMaxRetainedEphemeralTelemetry = true;
        ShowDetectionRules = true;
        ShowLiveDecisionModel = true;
        ShowAnalysisModel = true;
        ShowStrictRedaction = true;
        ShowSectionBehaviorAnalysis = true;

        ShowWarmStandby = true;
        ShowStorageLocation = true;
        ShowServiceStatus = true;
        ShowSectionSystem = true;

        ShowLogLevel = true;
        ShowMaxActivityStorage = true;
        ShowDiagnosticsBundle = true;
        ShowSectionDiagnostics = true;

        ShowUpdateStatus = true;
        ShowUpdateChannel = true;
        ShowUpdateAutoCheck = true;
        ShowUpdateAutoDownload = true;
        ShowSectionUpdates = true;

        ShowSectionAbout = true;

        MatchCount = TotalSettingsRowCount;
        HasNoMatches = false;
        MatchSummaryText = string.Empty;

        UpdateFirstVisibleSectionFlags();
    }

    private void UpdateFirstVisibleSectionFlags()
    {
        bool seenFirst = false;

        IsGeneralFirstVisible = ClaimFirst(ShowSectionGeneral, ref seenFirst);
        IsIntegrationsFirstVisible = ClaimFirst(ShowSectionIntegrations, ref seenFirst);
        IsSandboxDefaultsFirstVisible = ClaimFirst(ShowSectionSandboxDefaults, ref seenFirst);
        IsAppDefaultsFirstVisible = ClaimFirst(ShowSectionAppDefaults, ref seenFirst);
        IsTemplateDefaultsFirstVisible = ClaimFirst(ShowSectionTemplateDefaults, ref seenFirst);
        IsBehaviorAnalysisFirstVisible = ClaimFirst(ShowSectionBehaviorAnalysis, ref seenFirst);
        IsSystemFirstVisible = ClaimFirst(ShowSectionSystem, ref seenFirst);
        IsDiagnosticsFirstVisible = ClaimFirst(ShowSectionDiagnostics, ref seenFirst);
        IsUpdatesFirstVisible = ClaimFirst(ShowSectionUpdates, ref seenFirst);
        IsAboutFirstVisible = ClaimFirst(ShowSectionAbout, ref seenFirst);
    }

    private static bool ClaimFirst(bool isVisible, ref bool seenFirst)
    {
        if (!isVisible || seenFirst)
        {
            return false;
        }

        seenFirst = true;
        return true;
    }

    private static bool Matches(string[] terms, string sectionText, string primaryText, string extraText)
    {
        for (int i = 0; i < terms.Length; i++)
        {
            string term = terms[i];
            bool hit = sectionText.Contains(term, StringComparison.OrdinalIgnoreCase)
                || primaryText.Contains(term, StringComparison.OrdinalIgnoreCase)
                || extraText.Contains(term, StringComparison.OrdinalIgnoreCase);
            if (!hit)
            {
                return false;
            }
        }

        return true;
    }
}
