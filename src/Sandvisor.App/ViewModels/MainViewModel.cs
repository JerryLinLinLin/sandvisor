using System.Collections.ObjectModel;
using System.Diagnostics;
using System.Reflection;
using Avalonia;
using Avalonia.Layout;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.App.Tray;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Skills;

namespace Sandvisor.App.ViewModels;

public sealed partial class MainViewModel : ObservableObject, IDisposable
{
    private const string LaunchToastGroup = "sandvisor-launch";
    private const string AgentToastGroup = "sandvisor-agent";

    private static readonly Lazy<string?> s_embeddedLicensesNotice = new(TryLoadThirdPartyLicensesText);

    private readonly ISandvisorBackendClient _backend;
    private readonly IRailSessionController _railController;
    private readonly INativeNotificationService? _nativeNotifications;
    private readonly IModernContextMenuService _contextMenuService;
    private readonly bool _ownsBackend;
    private readonly bool _ownsRailController;
    private readonly bool _ownsSoftwareCatalog;

    private SandvisorStateDocument? _lastState;
    private IReadOnlyList<RunningSandboxInfo> _lastRunning = [];
    private HostPrerequisiteReport? _lastHostPrerequisites;
    private HostRemediationProgress? _lastHostRemediationProgress;
    private readonly HashSet<string> _notifiedUnresponsiveSandboxIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, (string AccentHex, string Name)> _lastSyncedRailAppearance =
        new(StringComparer.OrdinalIgnoreCase);
    private NetworkProfileConfig? _customHomeNetworkConfig;
    private Action<NetworkProfileConfig>? _customNetworkApplyCallback;
    private IReadOnlyList<string> _pendingHostInstallAdditionalPaths = [];
    private string? _pendingHostInstallTargetSandboxId;
    private LifecycleMode? _pendingHostInstallLifecycleOverride;
    private FileDeliveryMode? _pendingHostInstallDeliveryOverride;
    private string? _activeLaunchOperationId;
    private string? _homeLaunchCardOwnerOperationId;
    private int _activeLaunchCount;
    private bool _allowHomeCopyProgressUpdates;
    private readonly ActivationPathBatcher<(ActivationBatchKind Kind, LifecycleMode? Lifecycle, FileDeliveryMode? Delivery)> _activationBatcher;
    private bool _homeDefaultsInitialized;
    private bool _isApplyingHomeSettingsFromState;
    private SandvisorGlobalSettings? _lastAppliedHomeSettings;
    private bool? _lastSyncedDefaultBehaviorMonitoring;
    private bool _onboardingDismissedThisSession;
    private bool _onboardingUpdateCheckCompletedThisSession;
    private bool _wasJustUpdatedThisSession;
    private bool _suppressNextInspectorSectionRefresh;
    private int _startupContextMenuCheckStarted;
    private Task _startupContextMenuCheckTask = Task.CompletedTask;
    private int _launchNotificationCounter;
    private int _busyDepth;
    private bool _hasLiveServiceConnection;
    private bool _disposed;

    public event Action? RequestBrowseInstallerFile;

    public event Action? RequestRestoreWindow;

    public event Action? BackgroundWorkStateChanged;

    public MainViewModel(
        ISandvisorBackendClient? backend = null,
        IRailSessionController? railController = null,
        INativeNotificationService? nativeNotifications = null,
        IModernContextMenuService? contextMenuService = null,
        IUpdateClientService? updateService = null,
        bool ownsUpdateService = false,
        IShellLanguagePreferenceService? shellLanguageService = null,
        SoftwareCatalogService? softwareCatalog = null,
        Func<AgentSkillEnvironment>? agentSkillEnvironmentFactory = null,
        SandboxLaunchIconCache? launchIconCache = null,
        AppShortcutService? appShortcutService = null,
        Action<HostProxySettingsSnapshot>? syncHostProxyMirror = null)
    {
        _ownsBackend = backend is null;
        _ownsRailController = railController is null;
        _ownsSoftwareCatalog = softwareCatalog is null;
        _backend = backend ?? new NamedPipeBackendClient();
        _railController = railController ?? new OutOfProcessRailController();
        _nativeNotifications = nativeNotifications;
        _contextMenuService = contextMenuService ?? new ModernContextMenuService();
        _activationBatcher = new ActivationPathBatcher<(ActivationBatchKind Kind, LifecycleMode? Lifecycle, FileDeliveryMode? Delivery)>(
            getDelayMs: () => ActivationBatchDelayMs,
            executeBatchAsync: (key, paths) => ExecuteActivationBatchCoreAsync(
                key.Kind,
                paths is List<string> list ? list : [.. paths],
                key.Lifecycle,
                key.Delivery,
                CancellationToken.None),
            shouldAbort: () => _disposed);

        HomeClipboardOptions =
        [
            new ClipboardOptionItem(ClipboardMode.Disabled),
            new ClipboardOptionItem(ClipboardMode.HostToGuestOnly),
            new ClipboardOptionItem(ClipboardMode.Bidirectional),
        ];

        HomeFileDeliveryOptions =
        [
            new HomeFileDeliveryOptionItem(FileDeliveryMode.Auto),
            new HomeFileDeliveryOptionItem(FileDeliveryMode.Copy),
            new HomeFileDeliveryOptionItem(FileDeliveryMode.MapReadOnly),
            new HomeFileDeliveryOptionItem(FileDeliveryMode.MapReadWrite),
        ];

        CurrentSection = NavigationSection.Home;
        IsSidebarExpanded = true;
        _isApplyingHomeSettingsFromState = true;
        try
        {
            TargetMode = HomeTargetMode.NewSandbox;
            SelectedHomeFileDeliveryMode = FileDeliveryMode.Auto;
            SelectedHomeFileDeliveryOption = HomeFileDeliveryOptions[0];
            SelectedLifecycleMode = LifecycleMode.Ephemeral;
            SelectedNetworkMode = NetworkIsolationMode.InternetOnly;
            SelectedHomeClipboardOption = HomeClipboardOptions[0];
            HomeBehaviorMonitoringEnabled = true;
            HomeGpuEnabled = false;
        }
        finally
        {
            _isApplyingHomeSettingsFromState = false;
        }

        IsServiceConnected = _backend.IsServiceConnected;
        _hasLiveServiceConnection = _backend.IsServiceConnected;
        WarmStandbyStatus = new WarmStandbyStatus(
            Enabled: true,
            Ready: false,
            TemplateId: null,
            TemplateName: null,
            ComputeSystemId: null,
            EstimatedMemoryMb: 0);

        var uiCallbacks = new ShellUiCallbacks(ShowToast, ShowErrorDialog, ShowDialog, CloseDialog);

        Sandboxes = new SandboxesViewModel(
            _backend,
            _railController,
            () => RefreshStateAsync(),
            AttachRailForLaunchedSandboxAsync,
            uiCallbacks,
            OpenNewSandboxWizard,
            OpenSandboxInInspector,
            RequestAdminViewAsync);

        Inspector = new InspectorViewModel(
            _backend,
            uiCallbacks,
            NavigateSettings,
            NavigateHome,
            OpenSandboxGeneralSettings,
            launchIconCache,
            role => OpenAiModelsModal(role, startAdding: false),
            () => RefreshStateAsync());

        Library = new LibraryViewModel(
            _backend,
            () => RefreshStateAsync(),
            AttachRailForLaunchedSandboxAsync,
            ResolveRedirectionSettings,
            uiCallbacks);

        SoftwareCatalog = softwareCatalog ?? new SoftwareCatalogService(_backend);
        AppShortcuts = appShortcutService ?? new AppShortcutService();
        Apps = new AppsViewModel(
            _backend,
            _railController,
            SoftwareCatalog,
            AppShortcuts,
            () => RefreshStateAsync(),
            AttachRailForLaunchedSandboxAsync,
            OpenCustomNetworkDialogAsync,
            uiCallbacks,
            new AppTemplateActions(
                Library.GetEditorState,
                OpenTemplateEditorDesktopAsync,
                (templateId, name) => Library.SealTemplateByIdAsync(templateId, name)),
            ApplySoftwareJob,
            templateId => OpenTemplateSoftwareModal(templateId, preferInventoryTab: false));
        Apps.PropertyChanged += OnAppsViewModelActivityChanged;
        TemplateSoftwareModal = new TemplateSoftwareModalViewModel(
            _backend,
            SoftwareCatalog,
            () => RefreshStateAsync(),
            templateId => Library.StartMaintenanceByIdAsync(templateId),
            templateId => Library.CloneTemplateByIdAsync(templateId),
            (templateId, name) => Library.SealTemplateByIdAsync(templateId, name),
            ApplySoftwareJob,
            uiCallbacks,
            CloseTemplateSoftwareModal);
        TemplateEditPathModal = new TemplateEditPathModalViewModel(
            templateId => OpenTemplateSoftwareModal(templateId, preferInventoryTab: false),
            templateId => Library.StartMaintenanceByIdAsync(templateId),
            CloseTemplateEditPathModal);
        Library.AttachSoftwareStoreHooks(
            SoftwareCatalog,
            (id, preferInv) => OpenTemplateEditEntry(id, preferInv),
            OpenTemplateEditorDesktopAsync);

        Func<AgentSkillEnvironment> resolvedSkillEnvFactory = agentSkillEnvironmentFactory
            ?? (static () => AgentSkillEnvironment.CreateDefault(SettingsViewModel.ResolveCurrentVersionNumber()));

        Settings = new SettingsViewModel(
            _backend,
            () => RefreshStateAsync(),
            uiCallbacks,
            _contextMenuService,
            shellLanguageService: shellLanguageService,
            agentSkillEnvironmentFactory: resolvedSkillEnvFactory,
            syncHostProxyMirror: syncHostProxyMirror);

        AgentSkillModal = new AgentSkillModalViewModel(
            resolvedSkillEnvFactory,
            uiCallbacks,
            () => Settings.RefreshAgentSkillSummaryAsync(),
            CloseAgentSkillModal);

        AiModelsModal = new AiModelsModalViewModel(
            _backend,
            uiCallbacks,
            () => Settings.ReloadAiModelProfilesAsync(),
            (role, profileId) => Settings.ActivateAiModelAsync(role, profileId),
            CloseAiModelsModal);

        RulePacksModal = new RulePacksModalViewModel(
            _backend,
            uiCallbacks,
            packs => Settings.ApplyDetectionRulePacks(packs),
            CloseRulePacksModal);

        UpdateModal = new UpdateModalViewModel(
            CloseUpdateModal,
            DownloadUpdateAsync,
            CancelUpdateDownloadAsync,
            SkipUpdateFromModalAsync,
            CheckForUpdatesAsync,
            ExecuteModalRestartToUpdateAsync,
            OpenUpdateReleaseNotes);

        Activity = new ActivityViewModel(
            _backend,
            uiCallbacks);

        CustomNetworkDialog = new CustomNetworkDialogViewModel(
            OnCustomNetworkDialogApplied,
            CloseCustomNetworkDialog,
            EnumerateHostPhysicalAdaptersSafeAsync,
            EnumerateHostVpnAdaptersSafeAsync);

        NewSandboxWizard = new NewSandboxWizardViewModel(
            CreateSandboxFromWizardAsync,
            CloseWizard,
            EnumerateHostPhysicalAdaptersSafeAsync,
            EnumerateHostVpnAdaptersSafeAsync);

        LaunchOptions = new LaunchOptionsViewModel(
            ExecuteLaunchOptionsResultAsync,
            CloseLaunchOptionsDialog,
            OpenCustomNetworkDialogAsync);

        Onboarding = new OnboardingViewModel(
            _backend,
            () => RefreshStateAsync(),
            CompleteOnboardingAsync,
            () => Settings.ToggleLightDarkTheme(),
            () => IsDarkTheme,
            uiCallbacks,
            DismissEnvironmentStepForSession,
            RefreshUpdateStatusForOnboardingAsync,
            CheckForOnboardingUpdateAsync,
            DownloadUpdateForOnboardingAsync,
            CancelUpdateDownloadAsync,
            ApplyOnboardingUpdateAndRestartAsync,
            AdvanceFromOnboardingUpdateCheck);

        _backend.ConnectionStateChanged += OnBackendConnectionStateChanged;
        _railController.WindowCountChanged += OnRailWindowCountChanged;
        _railController.SessionError += OnRailSessionError;
        _railController.SessionDisconnected += OnRailSessionDisconnected;
        SandvisorLocalizer.LanguageChanged += OnLanguageChanged;
        Settings.ThemeModeChanged += OnThemeModeChanged;
        Settings.ToastPositionChanged += OnToastPositionChanged;
        Settings.AnimationsChanged += OnAnimationsChanged;
        Settings.SidebarMicaChanged += OnSidebarMicaChanged;
        Settings.DebugLoggingChanged += OnDebugLoggingChanged;
        Settings.RequestOpenCustomNetworkDialog += OnSettingsRequestOpenCustomNetworkDialogAsync;
        Settings.RequestOpenTemplateCustomNetworkDialog += OnSettingsRequestOpenTemplateCustomNetworkDialogAsync;
        Settings.RequestOpenAppCustomNetworkDialog += OnSettingsRequestOpenAppCustomNetworkDialogAsync;
        Settings.RequestOpenLicensesDialog += OpenLicensesDialog;
        Settings.RequestOpenAgentSkillModal += OpenAgentSkillModal;
        Settings.RequestOpenAiModelsModal += OpenAiModelsModal;
        Settings.RequestOpenRulePacksModal += OpenRulePacksModal;
        Settings.DetectionAiPreferencesChanged += OnSettingsDetectionAiPreferencesChanged;
        Inspector.ReportAnalysisModelChanged += OnInspectorReportAnalysisModelChanged;
        Settings.SandboxDefaultsChanged += OnSettingsSandboxDefaultsChanged;
        Settings.SettingsPersisted += OnSettingsPersisted;
        Settings.SettingsReverted += OnSettingsReverted;
        Settings.RequestCheckForUpdates += CheckForUpdatesAsync;
        Settings.RequestDownloadUpdate += DownloadUpdateAsync;
        Settings.RequestCancelUpdateDownload += CancelUpdateDownloadAsync;
        Settings.RequestSkipUpdate += SkipUpdateVersionAsync;
        Settings.RequestRestartToUpdate += RequestRestartToUpdateAsync;
        Settings.RequestOpenUpdateReleaseNotes += OpenUpdateDetailsOrReleaseNotes;
        Settings.RequestOpenReleasesPage += OpenReleasesPage;
        Settings.RequestUpdatePreferencesChanged += UpdatePreferencesFromSettingsAsync;
        Library.ActivityStatusChanged += OnChildActivityStatusChanged;
        Sandboxes.ActivityStatusChanged += OnChildActivityStatusChanged;
        Sandboxes.SandboxDeletedWithKeepTelemetry += Inspector.MarkSandboxArchivedLocally;

        InitializeUpdateService(updateService, ownsUpdateService);
    }

    public SandboxesViewModel Sandboxes { get; }

    public AppsViewModel Apps { get; }

    public AppShortcutService AppShortcuts { get; }

    public InspectorViewModel Inspector { get; }

    public LibraryViewModel Library { get; }

    public SoftwareCatalogService SoftwareCatalog { get; }

    public TemplateSoftwareModalViewModel TemplateSoftwareModal { get; }

    [ObservableProperty]
    public partial bool IsTemplateSoftwareModalOpen { get; set; }

    public TemplateEditPathModalViewModel TemplateEditPathModal { get; }

    [ObservableProperty]
    public partial bool IsTemplateEditPathModalOpen { get; set; }

    private TemplateSoftwareJobState? _lastTemplateSoftwareJob;
    private IReadOnlyList<string> _lastEditingTemplateIds = [];

    public ActivityViewModel Activity { get; }

    public SettingsViewModel Settings { get; }

    public AgentSkillModalViewModel AgentSkillModal { get; }

    public AiModelsModalViewModel AiModelsModal { get; }

    public RulePacksModalViewModel RulePacksModal { get; }

    public UpdateModalViewModel UpdateModal { get; }

    public CustomNetworkDialogViewModel CustomNetworkDialog { get; }

    public NewSandboxWizardViewModel NewSandboxWizard { get; }

    public LaunchOptionsViewModel LaunchOptions { get; }

    public OnboardingViewModel Onboarding { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsWorkspaceVisible))]
    public partial bool IsOnboardingActive { get; set; }

    public bool IsWorkspaceVisible => !IsOnboardingActive;

    public ObservableCollection<TemplateOptionItem> TemplateOptions { get; } = [];

    public ObservableCollection<SandboxListItemViewModel> ExistingSandboxes { get; } = [];

    public ObservableCollection<HomeSandboxRowViewModel> HomeSandboxes { get; } = [];

    public ObservableCollection<HomeLaunchStepItem> HomeLaunchSteps { get; } = [];

    public ObservableCollection<NotificationToastItem> Notifications { get; } = [];

    public int HomeLaunchResetDelayMs { get; set; } = 380;

    public int ActivationBatchDelayMs { get; set; } = 180;

    internal TimeSpan LaunchReadinessTimeout { get; set; } = RailLaunchReadinessWaiter.DefaultReadinessTimeout;

    internal TimeSpan WindowlessProcessGrace { get; set; } = RailLaunchReadinessWaiter.DefaultWindowlessProcessGrace;

    internal TimeSpan LaunchReadinessPollInterval { get; set; } = RailLaunchReadinessWaiter.DefaultPollInterval;

    internal TimeSpan RailFocusSettleTimeout { get; set; } = RailLaunchReadinessWaiter.DefaultFocusSettleTimeout;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHomeLaunchingOverlayVisible))]
    [NotifyPropertyChangedFor(nameof(IsHomeIdle))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOutdatedComposerOverlay))]
    [NotifyPropertyChangedFor(nameof(IsHomeComposerEnabled))]
    [NotifyPropertyChangedFor(nameof(HomeComposerOpacity))]
    [NotifyPropertyChangedFor(nameof(CanCancelHomeLaunch))]
    [NotifyPropertyChangedFor(nameof(CanCancelStatusPopoverTask))]
    public partial bool IsHomeLaunching { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHomeLaunchingOverlayVisible))]
    [NotifyPropertyChangedFor(nameof(IsHomeIdle))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOutdatedComposerOverlay))]
    [NotifyPropertyChangedFor(nameof(IsHomeComposerEnabled))]
    [NotifyPropertyChangedFor(nameof(HomeComposerOpacity))]
    public partial bool IsHomeLaunchBackgrounded { get; set; }

    public bool IsHomeLaunchingOverlayVisible => IsHomeLaunching && !IsHomeLaunchBackgrounded;

    public bool IsHomeIdle => !IsHomeLaunchingOverlayVisible;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverActiveTaskSubtitle))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveTaskSubtitle))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveTaskTooltip))]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverActiveProgress))]
    [NotifyPropertyChangedFor(nameof(IsStatusPopoverActiveProgressIndeterminate))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveProgressPercent))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveProgressText))]
    public partial bool IsHomeCopyProgressActive { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HomeCopyProgressPercentText))]
    [NotifyPropertyChangedFor(nameof(IsStatusPopoverActiveProgressIndeterminate))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveProgressText))]
    public partial bool IsHomeCopyIndeterminate { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HomeCopyProgressPercentText))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveProgressPercent))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveProgressText))]
    public partial double HomeCopyProgressPercent { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverActiveTaskSubtitle))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveTaskSubtitle))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveTaskTooltip))]
    public partial string HomeCopyProgressSummaryText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverActiveTaskSubtitle))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveTaskSubtitle))]
    public partial string HomeCopyProgressCompactSummaryText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HomeCancelButtonText))]
    public partial bool IsCancellingHomeLaunch { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanCancelHomeLaunch))]
    [NotifyPropertyChangedFor(nameof(CanCancelStatusPopoverTask))]
    public partial bool HasCancellableLaunchOperation { get; set; }

    public bool CanCancelHomeLaunch => IsHomeLaunching && HasCancellableLaunchOperation;

    public string HomeCopyProgressPercentText => IsHomeCopyIndeterminate
        ? string.Empty
        : $"{(int)Math.Round(HomeCopyProgressPercent)}%";

    public string HomeCancelButtonText => IsCancellingHomeLaunch
        ? Loc.Instance.HomeLaunchCancelling
        : Loc.Instance.CommonCancel;

    public bool HasHomeSandboxes => HomeSandboxes.Count > 0;

    public bool HasNoHomeSandboxes => HomeSandboxes.Count == 0;

    public bool HasExistingSandboxes => ExistingSandboxes.Count > 0;

    public bool HasNoExistingSandboxes => ExistingSandboxes.Count == 0;

    public bool HasTemplateOptions => TemplateOptions.Count > 0;

    public bool HasNoTemplateOptions => TemplateOptions.Count == 0;

    // ---------- Primary Navigation & Shell Chrome ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHomeSelected))]
    [NotifyPropertyChangedFor(nameof(IsAppsSelected))]
    [NotifyPropertyChangedFor(nameof(IsSandboxesSelected))]
    [NotifyPropertyChangedFor(nameof(IsInspectorSelected))]
    [NotifyPropertyChangedFor(nameof(IsBaseImagesSelected))]
    [NotifyPropertyChangedFor(nameof(IsTemplatesSelected))]
    [NotifyPropertyChangedFor(nameof(IsActivitySelected))]
    [NotifyPropertyChangedFor(nameof(IsSettingsSelected))]
    [NotifyPropertyChangedFor(nameof(IsScrollableStageVisible))]
    [NotifyPropertyChangedFor(nameof(CurrentPageTitle))]
    public partial NavigationSection CurrentSection { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSidebarCollapsed))]
    [NotifyPropertyChangedFor(nameof(SidebarWidth))]
    public partial bool IsSidebarExpanded { get; set; }

    public bool IsSidebarCollapsed => !IsSidebarExpanded;

    public double SidebarWidth => IsSidebarExpanded ? 204.0 : 58.0;

    public bool IsHomeSelected => CurrentSection == NavigationSection.Home;

    public bool IsAppsSelected => CurrentSection == NavigationSection.Apps;

    public bool IsSandboxesSelected => CurrentSection == NavigationSection.Sandboxes;

    public bool IsInspectorSelected => CurrentSection == NavigationSection.Inspector;

    public bool IsBaseImagesSelected => CurrentSection == NavigationSection.BaseImages;

    public bool IsTemplatesSelected => CurrentSection == NavigationSection.Templates;

    public bool IsActivitySelected => CurrentSection == NavigationSection.Activity;

    public bool IsSettingsSelected => CurrentSection == NavigationSection.Settings;

    public bool IsScrollableStageVisible =>
        !IsAppsSelected && !IsSandboxesSelected && !IsInspectorSelected && !IsActivitySelected && !IsSettingsSelected;

    public bool EnableAnimations => Settings.EnableAnimations;

    public bool EnableSidebarMica => Settings.EnableSidebarMica;

    public HorizontalAlignment ToastHorizontalAlignment => Settings.SelectedToastPosition is "bottom-left" or "top-left"
        ? HorizontalAlignment.Left
        : HorizontalAlignment.Right;

    public VerticalAlignment ToastVerticalAlignment => Settings.SelectedToastPosition is "top-right" or "top-left"
        ? VerticalAlignment.Top
        : VerticalAlignment.Bottom;

    public Thickness ToastMargin => Settings.SelectedToastPosition switch
    {
        "top-right" => new Thickness(0, 58, 18, 0),
        "bottom-left" => new Thickness(20, 0, 0, 20),
        "top-left" => new Thickness(20, 58, 0, 0),
        _ => new Thickness(0, 0, 20, 20),
    };

    public string CurrentPageTitle => CurrentSection switch
    {
        NavigationSection.Apps => Loc.Instance.NavApps,
        NavigationSection.Sandboxes => Loc.Instance.NavSandboxes,
        NavigationSection.Inspector => Loc.Instance.NavInspector,
        NavigationSection.BaseImages => Loc.Instance.NavBaseImages,
        NavigationSection.Templates => Loc.Instance.NavTemplates,
        NavigationSection.Activity => Loc.Instance.NavActivity,
        NavigationSection.Settings => Loc.Instance.NavSettings,
        _ => Loc.Instance.NavHome,
    };

    public bool IsDarkTheme => Settings.IsDarkThemeEffective;

    public bool IsLightTheme => !IsDarkTheme;

    // ---------- Home Side-by-Side Quick Launch Composer ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTargetNew))]
    [NotifyPropertyChangedFor(nameof(IsTargetExisting))]
    [NotifyPropertyChangedFor(nameof(HomeDropHeading))]
    public partial HomeTargetMode TargetMode { get; set; }

    public bool IsTargetNew => TargetMode == HomeTargetMode.NewSandbox;

    public bool IsTargetExisting => TargetMode == HomeTargetMode.ExistingSandbox;

    public IReadOnlyList<HomeFileDeliveryOptionItem> HomeFileDeliveryOptions { get; }

    private bool _syncingHomeFileDeliveryOption;

    [ObservableProperty]
    public partial HomeFileDeliveryOptionItem? SelectedHomeFileDeliveryOption { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHomeDeliveryAuto))]
    [NotifyPropertyChangedFor(nameof(IsHomeDeliveryCopy))]
    [NotifyPropertyChangedFor(nameof(IsHomeDeliveryMapRo))]
    [NotifyPropertyChangedFor(nameof(IsHomeDeliveryMapRw))]
    public partial FileDeliveryMode SelectedHomeFileDeliveryMode { get; set; }

    public bool IsHomeDeliveryAuto => SelectedHomeFileDeliveryMode == FileDeliveryMode.Auto;

    public bool IsHomeDeliveryCopy => SelectedHomeFileDeliveryMode == FileDeliveryMode.Copy;

    public bool IsHomeDeliveryMapRo => SelectedHomeFileDeliveryMode == FileDeliveryMode.MapReadOnly;

    public bool IsHomeDeliveryMapRw => SelectedHomeFileDeliveryMode == FileDeliveryMode.MapReadWrite;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HomeDropHeading))]
    [NotifyPropertyChangedFor(nameof(HasSelectedExistingSummary))]
    [NotifyPropertyChangedFor(nameof(SelectedExistingSandboxSummary))]
    public partial SandboxListItemViewModel? SelectedExistingSandbox { get; set; }

    public string HomeDropHeading => IsTargetExisting && SelectedExistingSandbox is not null
        ? Loc.FormatApp("Home.DropIntoFormat", SelectedExistingSandbox.Name)
        : Loc.Instance.HomeDropTitle;

    public bool HasSelectedExistingSummary => SelectedExistingSandbox is not null;

    public string SelectedExistingSandboxSummary
    {
        get
        {
            if (SelectedExistingSandbox is null)
            {
                return string.Empty;
            }

            string lifecycle = SelectedExistingSandbox.LifecycleMode == LifecycleMode.Ephemeral
                ? Loc.Instance.HomePrefAutoClean
                : Loc.Instance.HomePrefKeepData;
            string network = FormatHomeNetworkName(SelectedExistingSandbox.Profile.Network?.Mode ?? NetworkIsolationMode.InternetOnly);
            string running = SelectedExistingSandbox.IsRestarting
                ? Loc.Instance.SandboxesStatusRestarting
                : SelectedExistingSandbox.IsRunning
                    ? Loc.Instance.HomeExistingRunning
                    : Loc.Instance.HomeExistingStopped;
            return Loc.FormatApp("Home.ExistingSummaryFormat", lifecycle, network, running);
        }
    }

    public string HomeCustomNetworkButtonLabel => SettingsViewModel.FormatCustomNetworkButtonLabel(
        IsNetworkCustom,
        SelectedNetworkMode,
        _customHomeNetworkConfig);

    public string? HomeCustomNetworkButtonTooltip => SettingsViewModel.FormatCustomNetworkButtonTooltip(
        IsNetworkCustom,
        SelectedNetworkMode,
        _customHomeNetworkConfig);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEphemeralMode))]
    [NotifyPropertyChangedFor(nameof(IsPersistentMode))]
    public partial LifecycleMode SelectedLifecycleMode { get; set; }

    public bool IsEphemeralMode => SelectedLifecycleMode == LifecycleMode.Ephemeral;

    public bool IsPersistentMode => SelectedLifecycleMode == LifecycleMode.Persistent;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNetworkOffline))]
    [NotifyPropertyChangedFor(nameof(IsNetworkInternetOnly))]
    [NotifyPropertyChangedFor(nameof(IsNetworkCustom))]
    [NotifyPropertyChangedFor(nameof(HomeCustomNetworkButtonLabel))]
    [NotifyPropertyChangedFor(nameof(HomeCustomNetworkButtonTooltip))]
    public partial NetworkIsolationMode SelectedNetworkMode { get; set; }

    public bool IsNetworkOffline => SelectedNetworkMode == NetworkIsolationMode.AirGapped;

    public bool IsNetworkInternetOnly => SelectedNetworkMode == NetworkIsolationMode.InternetOnly;

    public bool IsNetworkCustom => SelectedNetworkMode is NetworkIsolationMode.StandardNat
        or NetworkIsolationMode.Transparent
        or NetworkIsolationMode.VpnTunnel;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SelectedTemplateId))]
    public partial TemplateOptionItem? SelectedTemplateOption { get; set; }

    public string? SelectedTemplateId
    {
        get => SelectedTemplateOption?.TemplateId;
        set
        {
            if (string.IsNullOrWhiteSpace(value))
            {
                SelectedTemplateOption = TemplateOptions.Count > 0 ? TemplateOptions[0] : null;
                return;
            }

            for (int i = 0; i < TemplateOptions.Count; i++)
            {
                if (string.Equals(TemplateOptions[i].TemplateId, value, StringComparison.OrdinalIgnoreCase))
                {
                    SelectedTemplateOption = TemplateOptions[i];
                    return;
                }
            }
        }
    }

    public IReadOnlyList<ClipboardOptionItem> HomeClipboardOptions { get; }

    [ObservableProperty]
    public partial ClipboardOptionItem? SelectedHomeClipboardOption { get; set; }

    [ObservableProperty]
    public partial bool HomeBehaviorMonitoringEnabled { get; set; }

    private IReadOnlyList<HostGpuDeviceInfo> _lastHostGpus = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleHomeGpu))]
    [NotifyPropertyChangedFor(nameof(HomeGpuTooltip))]
    public partial bool HomeGpuEnabled { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleHomeGpu))]
    [NotifyPropertyChangedFor(nameof(HomeGpuTooltip))]
    public partial bool HasHostGpus { get; set; }

    public bool CanToggleHomeGpu => HasHostGpus || HomeGpuEnabled;

    public string HomeGpuTooltip => HasHostGpus
        ? Loc.Instance.TipSandboxesGpu
        : Loc.Instance.SandboxesGpuNoDeviceFound;

    // ---------- Modal Dialogs & New Sandbox Wizard ----------

    [ObservableProperty]
    public partial bool IsWizardOpen { get; set; }

    [ObservableProperty]
    public partial bool IsLaunchOptionsOpen { get; set; }

    [ObservableProperty]
    public partial bool IsCustomNetworkDialogOpen { get; set; }

    [ObservableProperty]
    public partial bool IsLicensesDialogOpen { get; set; }

    [ObservableProperty]
    public partial bool IsAgentSkillModalOpen { get; set; }

    [ObservableProperty]
    public partial bool IsAiModelsModalOpen { get; set; }

    [ObservableProperty]
    public partial bool IsRulePacksModalOpen { get; set; }

    [ObservableProperty]
    public partial bool IsUpdateModalOpen { get; set; }

    public string ThirdPartyLicensesText => s_embeddedLicensesNotice.Value ?? Loc.Instance.SettingsLicensesUnavailable;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasActiveDialog))]
    public partial ModalDialogViewModel? ActiveDialog { get; set; }

    public bool HasActiveDialog => ActiveDialog is not null;

    public bool HasBlockingOverlayOpen =>
        HasActiveDialog
        || IsStatusPopoverOpen
        || IsWizardOpen
        || IsLaunchOptionsOpen
        || IsTemplateEditPathModalOpen
        || IsTemplateSoftwareModalOpen
        || Apps.HasAnyModalOpen
        || IsCustomNetworkDialogOpen
        || IsLicensesDialogOpen
        || IsAgentSkillModalOpen
        || IsAiModelsModalOpen
        || IsRulePacksModalOpen
        || IsUpdateModalOpen
        || Library.IsCreateTemplateOpen
        || Library.IsImportIsoOpen;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasHostInstallWarning))]
    public partial string? PendingHostInstallWarningPath { get; set; }

    [ObservableProperty]
    public partial string? PendingHostInstallWarningMessage { get; set; }

    public bool HasHostInstallWarning => !string.IsNullOrWhiteSpace(PendingHostInstallWarningPath)
        && ActiveDialog is { Kind: ModalDialogKind.HostInstalledWarning };

    // ---------- Unified Live Sidebar Status Block (Positioned Above Settings) ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHostEnvironmentDegraded))]
    [NotifyPropertyChangedFor(nameof(IsHomeComposerLocked))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOutdatedComposerOverlay))]
    [NotifyPropertyChangedFor(nameof(IsHomeComposerEnabled))]
    [NotifyPropertyChangedFor(nameof(HomeComposerOpacity))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOverlayOutdatedIcon))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOverlayNoBaseImageIcon))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOverlayBuildingIcon))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOverlayNoTemplateIcon))]
    [NotifyPropertyChangedFor(nameof(HomeOutdatedOverlayTitle))]
    [NotifyPropertyChangedFor(nameof(HomeOutdatedOverlaySubtitle))]
    [NotifyPropertyChangedFor(nameof(HomeOutdatedOverlayActionText))]
    [NotifyPropertyChangedFor(nameof(HasWarmStandbyFailure))]
    [NotifyPropertyChangedFor(nameof(IsSidebarStatusBusy))]
    [NotifyPropertyChangedFor(nameof(HasSidebarJumpTarget))]
    [NotifyPropertyChangedFor(nameof(HasNoSidebarJumpTarget))]
    [NotifyPropertyChangedFor(nameof(IsStandbyDotOn))]
    [NotifyPropertyChangedFor(nameof(IsStandbyDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsStandbyDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsStandbyDotOff))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusIconOnly))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusIconDotOn))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusIconDotOff))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusBusyPill))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusWarnPill))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusOfflinePill))]
    [NotifyPropertyChangedFor(nameof(StandbyStatusText))]
    [NotifyPropertyChangedFor(nameof(StandbyTooltipText))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverQuickLaunchValue))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverServiceValue))]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverActiveTask))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveTaskTitle))]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverActiveProgress))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveProgressPercent))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveProgressText))]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverWarningCard))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverWarningMessage))]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverWarningJump))]
    public partial WarmStandbyStatus WarmStandbyStatus { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHostEnvironmentDegraded))]
    [NotifyPropertyChangedFor(nameof(IsHomeComposerLocked))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOutdatedComposerOverlay))]
    [NotifyPropertyChangedFor(nameof(IsHomeComposerEnabled))]
    [NotifyPropertyChangedFor(nameof(HomeComposerOpacity))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOverlayOutdatedIcon))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOverlayNoBaseImageIcon))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOverlayBuildingIcon))]
    [NotifyPropertyChangedFor(nameof(ShowHomeOverlayNoTemplateIcon))]
    [NotifyPropertyChangedFor(nameof(HomeOutdatedOverlayTitle))]
    [NotifyPropertyChangedFor(nameof(HomeOutdatedOverlaySubtitle))]
    [NotifyPropertyChangedFor(nameof(HomeOutdatedOverlayActionText))]
    [NotifyPropertyChangedFor(nameof(HasWarmStandbyFailure))]
    [NotifyPropertyChangedFor(nameof(IsSidebarStatusBusy))]
    [NotifyPropertyChangedFor(nameof(HasSidebarJumpTarget))]
    [NotifyPropertyChangedFor(nameof(HasNoSidebarJumpTarget))]
    [NotifyPropertyChangedFor(nameof(IsStandbyDotOn))]
    [NotifyPropertyChangedFor(nameof(IsStandbyDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsStandbyDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsStandbyDotOff))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusIconOnly))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusIconDotOn))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusIconDotOff))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusBusyPill))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusWarnPill))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusOfflinePill))]
    [NotifyPropertyChangedFor(nameof(StandbyStatusText))]
    [NotifyPropertyChangedFor(nameof(StandbyTooltipText))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverQuickLaunchValue))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverServiceValue))]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverActiveTask))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveTaskTitle))]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverActiveProgress))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveProgressPercent))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverActiveProgressText))]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverWarningCard))]
    [NotifyPropertyChangedFor(nameof(StatusPopoverWarningMessage))]
    [NotifyPropertyChangedFor(nameof(HasStatusPopoverWarningJump))]
    public partial bool IsServiceConnected { get; set; }

    [ObservableProperty]
    public partial bool IsStatusPopoverOpen { get; set; }

    [ObservableProperty]
    public partial bool IsHostEnvironmentReady { get; set; } = true;

    [ObservableProperty]
    public partial bool IsHostRebootPending { get; set; }

    [ObservableProperty]
    public partial bool IsHostRemediationInProgress { get; set; }

    public bool IsHostEnvironmentDegraded => IsServiceConnected && !IsHostEnvironmentReady;

    private bool HasBaseImageInstalled => _lastState is { BaseImages.Count: > 0 };

    public bool HasAnyCompatibleBaseImage => GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(_lastState);

    public bool HasOutdatedBaseImages
    {
        get
        {
            if (_lastState is null)
            {
                return false;
            }

            for (int i = 0; i < _lastState.BaseImages.Count; i++)
            {
                if (GuestEnvironmentCompatibility.IsBaseImageOutdated(_lastState.BaseImages[i]))
                {
                    return true;
                }
            }

            return false;
        }
    }

    public bool HasAllBaseImagesOutdated => _lastState is not null
        && HasOutdatedBaseImages
        && !HasAnyCompatibleBaseImage;

    public bool HasAllTemplatesOutdated =>
        GuestEnvironmentCompatibility.HasOutdatedTemplatesWithoutCompatible(_lastState);

    public bool HasAnyCompatibleSealedTemplate =>
        GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(_lastState);

    private enum TemplateLockReason
    {
        None,
        InstallingSoftware,
        Finalizing,
        Editing,
        NotFinalized,
    }

    /// <summary>
    /// Gets why the user has a template but none is ready to use. A software job or an edit unlocks its template until
    /// it is finalized again, so with a single template this must not read as "no template".
    /// </summary>
    private TemplateLockReason UnavailableTemplateReason
    {
        get
        {
            if (_lastState is null
                || HasAnyCompatibleSealedTemplate
                || !GuestEnvironmentCompatibility.HasAnyCompatibleTemplate(_lastState)
                || Library.IsTemplateBuilding)
            {
                return TemplateLockReason.None;
            }

            if (RunningSoftwareJob is not null || Apps.IsBackgroundAppInstallActive)
            {
                return TemplateLockReason.InstallingSoftware;
            }

            TemplateLockReason reason = TemplateLockReason.NotFinalized;
            for (int i = 0; i < _lastState.Templates.Count; i++)
            {
                switch (Library.GetEditorState(_lastState.Templates[i].Id))
                {
                    case TemplateEditorState.Locking:
                        return TemplateLockReason.Finalizing;
                    case TemplateEditorState.Opening:
                    case TemplateEditorState.DesktopOpen:
                    case TemplateEditorState.DesktopClosed:
                        reason = TemplateLockReason.Editing;
                        break;
                }
            }

            return reason;
        }
    }

    private bool IsOnlyTemplateUpdating => UnavailableTemplateReason == TemplateLockReason.InstallingSoftware;

    private TemplateSoftwareJobState? RunningSoftwareJob =>
        _lastTemplateSoftwareJob is { IsRunning: true } job ? job : null;

    /// <summary>
    /// Gets whether the Add App wizard installs in the background and the running job, if there is one, is its own.
    /// </summary>
    private bool IsWizardInstallInBackground =>
        Apps.IsBackgroundAppInstallActive
        && (RunningSoftwareJob is not { } job || Apps.IsInstallingInto(job.TemplateId));

    /// <summary>
    /// Gets what the running job does. There is no job yet while the wizard creates or copies a template.
    /// </summary>
    private string SoftwareInstallStage => RunningSoftwareJob is { } job
        ? SoftwareJobText.GetStage(job)
        : Loc.Instance.AppsWizardProgressTitle;

    public bool IsHomeComposerLockedOutdated => HasAllBaseImagesOutdated || HasAllTemplatesOutdated;

    public bool IsHomeComposerLocked => IsHostEnvironmentDegraded
        || (_lastState is not null
            && (HasAllBaseImagesOutdated
                || !HasBaseImageInstalled
                || HasAllTemplatesOutdated
                || !HasAnyCompatibleSealedTemplate));

    public bool ShowHomeOutdatedComposerOverlay => IsHomeIdle && IsHomeComposerLocked;

    public bool IsHomeComposerEnabled => !ShowHomeOutdatedComposerOverlay && !IsHomeLaunching;

    public double HomeComposerOpacity => ShowHomeOutdatedComposerOverlay
        ? 0.38
        : (IsHomeLaunching ? 0.52 : 1.0);

    public bool ShowHomeOverlayOutdatedIcon =>
        (IsHostEnvironmentDegraded && !IsHostRemediationInProgress)
        || (!IsHostEnvironmentDegraded
            && (HasAllBaseImagesOutdated || (HasAllTemplatesOutdated && !Library.IsTemplateBuilding)));

    public bool ShowHomeOverlayNoBaseImageIcon =>
        !IsHostEnvironmentDegraded
        && _lastState is not null
        && !HasBaseImageInstalled
        && !HasAllBaseImagesOutdated
        && !Library.IsBuilding;

    public bool ShowHomeOverlayBuildingIcon =>
        (IsHostEnvironmentDegraded && IsHostRemediationInProgress)
        || (!IsHostEnvironmentDegraded
            && _lastState is not null
            && !HasAllBaseImagesOutdated
            && ((!HasBaseImageInstalled && Library.IsBuilding)
                || (HasBaseImageInstalled && !HasAnyCompatibleSealedTemplate && Library.IsTemplateBuilding)
                || IsOnlyTemplateUpdating
                || UnavailableTemplateReason == TemplateLockReason.Finalizing));

    public bool ShowHomeOverlayNoTemplateIcon =>
        !IsHostEnvironmentDegraded
        && _lastState is not null
        && HasBaseImageInstalled
        && !HasAllBaseImagesOutdated
        && !HasAllTemplatesOutdated
        && !HasAnyCompatibleSealedTemplate
        && !Library.IsTemplateBuilding
        && !IsOnlyTemplateUpdating
        && UnavailableTemplateReason != TemplateLockReason.Finalizing;

    public string HomeOutdatedOverlayTitle => IsHostEnvironmentDegraded
        ? (IsHostRemediationInProgress
            ? Loc.Instance.HomeEnvConfiguringTitle
            : IsHostRebootPending
                ? Loc.Instance.HomeEnvRebootTitle
                : (_lastHostPrerequisites?.RequiresManualBiosAction == true
                    ? Loc.Instance.HomeEnvBiosTitle
                    : Loc.Instance.HomeEnvNotReadyTitle))
        : HasAllBaseImagesOutdated
            ? Loc.Instance.HomeOutdatedOverlayTitle
            : (_lastState is not null && !HasBaseImageInstalled && Library.IsBuilding)
                ? Loc.Instance.HomeBuildingBaseImageOverlayTitle
                : (_lastState is not null && !HasBaseImageInstalled)
                    ? Loc.Instance.HomeNoBaseImageOverlayTitle
                    : (Library.IsTemplateBuilding && !HasAnyCompatibleSealedTemplate)
                        ? Loc.Instance.HomeBuildingTemplateOverlayTitle
                        : HasAllTemplatesOutdated
                            ? Loc.Instance.HomeOutdatedTemplatesOverlayTitle
                            : UnavailableTemplateReason switch
                            {
                                TemplateLockReason.InstallingSoftware => SoftwareInstallStage,
                                TemplateLockReason.Finalizing => Loc.Instance.SidebarBusyFinalizingTemplate,
                                TemplateLockReason.Editing => Loc.Instance.SidebarBusyEditingTemplate,
                                TemplateLockReason.NotFinalized => Loc.Instance.HomeTemplateNotLockedOverlayTitle,
                                _ => Loc.Instance.HomeNoTemplateOverlayTitle,
                            };

    public string HomeOutdatedOverlaySubtitle => IsHostEnvironmentDegraded
        ? (IsHostRemediationInProgress
            ? Loc.Instance.HomeEnvConfiguringDesc
            : IsHostRebootPending
                ? Loc.Instance.HomeEnvRebootDesc
                : (_lastHostPrerequisites?.RequiresManualBiosAction == true
                    ? Loc.Instance.HomeEnvBiosDesc
                    : Loc.Instance.HomeEnvNotReadyDesc))
        : HasAllBaseImagesOutdated
            ? Loc.Instance.HomeOutdatedOverlayDesc
            : (_lastState is not null && !HasBaseImageInstalled && Library.IsBuilding)
                ? Loc.Instance.HomeBuildingBaseImageOverlayDesc
                : (_lastState is not null && !HasBaseImageInstalled)
                    ? Loc.Instance.HomeNoBaseImageOverlayDesc
                    : (Library.IsTemplateBuilding && !HasAnyCompatibleSealedTemplate)
                        ? Loc.Instance.HomeBuildingTemplateOverlayDesc
                        : HasAllTemplatesOutdated
                            ? Loc.Instance.HomeOutdatedTemplatesOverlayDesc
                            : IsOnlyTemplateUpdating
                                ? Loc.Instance.HomeSoftwareJobOverlayDesc
                                : UnavailableTemplateReason != TemplateLockReason.None
                                    ? Loc.Instance.HomeTemplateNotLockedOverlayDesc
                                    : Loc.Instance.HomeNoTemplateOverlayDesc;

    public string HomeOutdatedOverlayActionText => IsHostEnvironmentDegraded
        ? (IsHostRemediationInProgress
            ? Loc.Instance.HomeEnvConfiguringAction
            : IsHostRebootPending
                ? Loc.Instance.HomeEnvRebootAction
                : Loc.Instance.HomeEnvNotReadyAction)
        : HasAllBaseImagesOutdated
            ? Loc.Instance.HomeOutdatedOverlayAction
            : (_lastState is not null && !HasBaseImageInstalled && Library.IsBuilding)
                ? Loc.Instance.HomeBuildingBaseImageOverlayAction
                : (_lastState is not null && !HasBaseImageInstalled)
                    ? Loc.Instance.HomeNoBaseImageOverlayAction
                    : (Library.IsTemplateBuilding && !HasAnyCompatibleSealedTemplate)
                        ? Loc.Instance.HomeBuildingTemplateOverlayAction
                        : HasAllTemplatesOutdated
                            ? Loc.Instance.HomeOutdatedTemplatesOverlayAction
                            : IsOnlyTemplateUpdating
                                ? Loc.Instance.HomeSoftwareJobOverlayAction
                                : Loc.Instance.HomeNoTemplateOverlayAction;

    internal void CloseIdleBackendConnections()
    {
        if (_backend is NamedPipeBackendClient pipeClient)
        {
            pipeClient.CloseIdleConnections();
        }
    }

    private void CloseTransientPopovers()
    {
        IsStatusPopoverOpen = false;
        Apps.CloseHiddenAppsPopoverCommand.Execute(null);
    }

    partial void OnIsOnboardingActiveChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
        else
        {
            Onboarding.CancelBackgroundPolling();
        }
    }

    partial void OnIsWizardOpenChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
    }

    partial void OnIsLaunchOptionsOpenChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
    }

    partial void OnIsTemplateSoftwareModalOpenChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
        else
        {
            TemplateSoftwareModal.OnModalClosed();
        }
    }

    partial void OnIsTemplateEditPathModalOpenChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
        else
        {
            TemplateEditPathModal.OnModalClosed();
        }
    }

    public void OpenTemplateEditEntry(string templateId, bool preferInventoryTab = false)
    {
        if (!TryResolveTemplateLiveStatus(
            templateId,
            out SoftwareTemplateRecord? template,
            out int depCount,
            out bool maintOpen,
            out bool editorDesktopOpen))
        {
            return;
        }

        bool hasRunningJobForThis = _lastTemplateSoftwareJob is { IsRunning: true }
            && string.Equals(_lastTemplateSoftwareJob.TemplateId, template!.Id, StringComparison.OrdinalIgnoreCase);

        if (preferInventoryTab || depCount > 0 || hasRunningJobForThis)
        {
            OpenTemplateSoftwareModal(template!.Id, preferInventoryTab || depCount > 0);
            return;
        }

        IsTemplateSoftwareModalOpen = false;
        TemplateEditPathModal.OpenForTemplate(template!, maintOpen, editorDesktopOpen);
        IsTemplateEditPathModalOpen = true;
    }

    private async Task OpenTemplateEditorDesktopAsync(string templateId)
    {
        if (Library.GetEditorState(templateId) == TemplateEditorState.DesktopOpen
            && await _railController.FocusSandboxWindowsAsync($"maint-{templateId}"))
        {
            return;
        }

        await Library.StartMaintenanceByIdAsync(templateId);
    }

    public void CloseTemplateEditPathModal()
    {
        IsTemplateEditPathModalOpen = false;
    }

    public void OpenTemplateSoftwareModal(
        string templateId,
        bool preferInventoryTab = false,
        bool showCompletedJobSummary = false)
    {
        if (!TryResolveTemplateLiveStatus(
            templateId,
            out SoftwareTemplateRecord? template,
            out int depCount,
            out bool maintOpen,
            out bool editorDesktopOpen))
        {
            return;
        }

        IsTemplateEditPathModalOpen = false;
        TemplateSoftwareModal.OpenForTemplate(
            template!,
            _lastState!.Settings,
            depCount,
            maintOpen,
            _lastTemplateSoftwareJob,
            preferInventoryTab,
            showCompletedJobSummary,
            isEditorDesktopOpen: editorDesktopOpen);
        IsTemplateSoftwareModalOpen = true;
    }

    /// <summary>
    /// Shows a new job state on every page at once. The windows that follow a job poll it much more often than the whole
    /// state is refreshed, so without this the other pages would lag behind them.
    /// </summary>
    private void ApplySoftwareJob(TemplateSoftwareJobState latest)
    {
        TemplateSoftwareJobState job = KeepFinishedJob(latest)!;
        ReportFinishedSoftwareJob(job);
        _lastTemplateSoftwareJob = job;
        Apps.SyncTemplateSoftwareJob(job);
        if (IsTemplateSoftwareModalOpen)
        {
            TemplateSoftwareModal.SyncJob(job);
        }

        Library.SyncTemplateSoftwareJob(job);
    }

    /// <summary>
    /// Returns the finished state of the job if an answer that was on its way for longer still calls it running.
    /// </summary>
    private TemplateSoftwareJobState? KeepFinishedJob(TemplateSoftwareJobState? latest) =>
        latest is { IsRunning: true }
        && _lastTemplateSoftwareJob is { IsCompleted: true } finished
        && string.Equals(finished.OperationId, latest.OperationId, StringComparison.Ordinal)
            ? finished
            : latest;

    /// <summary>
    /// Tells the user that a job they watched in no window is done. The user stopped a canceled job, so it stays silent.
    /// </summary>
    private void ReportFinishedSoftwareJob(TemplateSoftwareJobState? job)
    {
        if (job is not { IsCompleted: true, CanViewDetails: true }
            || _lastTemplateSoftwareJob is not { IsRunning: true } previous
            || !string.Equals(previous.OperationId, job.OperationId, StringComparison.Ordinal)
            || !SoftwareJobText.IsWorthANotification(job)
            || Apps.IsShowingInstallOf(job.TemplateId)
            || (IsTemplateSoftwareModalOpen && TemplateSoftwareModal.IsShowingJobOf(job.TemplateId)))
        {
            return;
        }

        ShowToast(
            SoftwareJobText.GetResultTitle(job),
            SoftwareJobText.GetNotificationBody(job),
            job.Phase == TemplateSoftwareJobPhase.Completed ? ToastSeverity.Info : ToastSeverity.Warning);
    }

    public void CloseTemplateSoftwareModal()
    {
        IsTemplateSoftwareModalOpen = false;
    }

    private bool TryResolveTemplateLiveStatus(
        string templateId,
        out SoftwareTemplateRecord? template,
        out int dependentSandboxCount,
        out bool isMaintenanceOpen,
        out bool isEditorDesktopOpen)
    {
        template = null;
        dependentSandboxCount = 0;
        isMaintenanceOpen = false;
        isEditorDesktopOpen = false;

        if (_lastState is null || string.IsNullOrWhiteSpace(templateId))
        {
            return false;
        }

        for (int i = 0; i < _lastState.Templates.Count; i++)
        {
            if (string.Equals(_lastState.Templates[i].Id, templateId, StringComparison.OrdinalIgnoreCase))
            {
                template = _lastState.Templates[i];
                break;
            }
        }

        if (template is null || GuestEnvironmentCompatibility.IsTemplateOutdated(_lastState, template))
        {
            template = null;
            return false;
        }

        (dependentSandboxCount, isMaintenanceOpen) = TemplateSoftwareModalViewModel.ResolveTemplateRuntimeUsage(
            _lastState,
            _lastRunning,
            _lastEditingTemplateIds,
            template.Id);
        isEditorDesktopOpen = isMaintenanceOpen && _railController.GetTrackedWindowCount($"maint-{template.Id}") > 0;
        return true;
    }

    partial void OnIsCustomNetworkDialogOpenChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
    }

    partial void OnIsLicensesDialogOpenChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
    }

    partial void OnIsAgentSkillModalOpenChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
    }

    partial void OnIsAiModelsModalOpenChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
    }

    partial void OnIsRulePacksModalOpenChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
    }

    partial void OnIsUpdateModalOpenChanged(bool value)
    {
        if (value)
        {
            CloseTransientPopovers();
        }
        else
        {
            CancelUpdateModalNotesLoad();
        }
    }

    partial void OnCurrentSectionChanged(NavigationSection oldValue, NavigationSection newValue)
    {
        CloseTransientPopovers();

        if (oldValue == NavigationSection.Inspector && newValue != NavigationSection.Inspector)
        {
            Inspector.ReleaseTransientData();
        }
        else if (oldValue == NavigationSection.Activity && newValue != NavigationSection.Activity)
        {
            Activity.ReleaseViewItems();
        }

        if (newValue == NavigationSection.Activity)
        {
            _ = Activity.RefreshFromServiceAsync();
        }
        else if (newValue == NavigationSection.Inspector)
        {
            if (_suppressNextInspectorSectionRefresh)
            {
                _suppressNextInspectorSectionRefresh = false;
            }
            else
            {
                _ = Inspector.RefreshActiveViewAsync();
            }
        }
        else if (newValue == NavigationSection.Settings)
        {
            _ = Settings.RefreshAgentSkillSummaryAsync();
            _ = Settings.RefreshDetectionConfigSummaryAsync();
        }
    }

    // ---------- Public Operations ----------

    public async Task OnHiddenToTrayAsync()
    {
        if (_disposed || !HasAdminAccess)
        {
            return;
        }

        RunOnUiThread(() => HasAdminAccess = false);
        try
        {
            await _backend.RevokeAdminSessionAsync();
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Security", "Failed to revoke administrator session on hide to tray.", ex);
        }
    }

    [RelayCommand]
    private async Task RequestAdminViewAsync()
    {
        bool granted = await _backend.RequestAdminSessionAsync();
        if (granted)
        {
            await RefreshStateAsync();
        }
    }

    public Task RefreshStateAsync(CancellationToken cancellationToken = default)
    {
        return RefreshStateAsync(isBackgroundOnly: false, cancellationToken);
    }

    internal void HydrateFromCachedTraySnapshot(TrayUiStartupSnapshot snapshot)
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        if (_disposed)
        {
            return;
        }

        bool cachedConnected = snapshot.HasServiceSnapshot && snapshot.ServiceConnected;
        IReadOnlyList<HostGpuDeviceInfo>? cachedGpus = snapshot.CachedHostGpus;

        Settings.ApplyCachedStartupPreferences(
            snapshot.UiTheme,
            snapshot.UiLanguage,
            snapshot.EnableSidebarMica,
            snapshot.EnableAnimations,
            snapshot.CachedState,
            cachedConnected,
            cachedGpus);

        if (snapshot.HasServiceSnapshot)
        {
            IsServiceConnected = cachedConnected;
            IsHostEnvironmentReady = snapshot.HostEnvironmentReady;
            Sandboxes.IsHostEnvironmentReady = IsHostEnvironmentReady;
            if (snapshot.CachedStandbyStatus is not null)
            {
                WarmStandbyStatus = snapshot.CachedStandbyStatus;
            }
        }

        if (snapshot.CachedState is { } state)
        {
            _lastState = state;
            _lastRunning = snapshot.CachedRunningSandboxes ?? [];
            _lastHostGpus = cachedGpus ?? [];
            HasHostGpus = _lastHostGpus.Count > 0;

            _isApplyingHomeSettingsFromState = true;
            try
            {
                UpdateTemplateDropdown(state);
                RebuildHomeSandboxes(state, _lastRunning);
            }
            finally
            {
                _isApplyingHomeSettingsFromState = false;
            }

            Sandboxes.UpdateFromState(state, _lastRunning, _lastHostGpus);
            Library.UpdateFromState(state, _lastRunning, _railController.GetTrackedWindowCount, _lastEditingTemplateIds);
            Apps.UpdateFromState(state, _lastRunning, _lastHostGpus, IsHostEnvironmentReady);
            Inspector.UpdateSandboxes(state, _lastRunning);
            ApplyHomeSettingsFromStateCore(state.Settings, markInitialized: false);
        }

        Inspector.IsAnimationEnabled = Settings.EnableAnimations;
        Onboarding.NotifyThemeChanged();
        OnPropertyChanged(nameof(IsDarkTheme));
        OnPropertyChanged(nameof(IsLightTheme));
        OnPropertyChanged(nameof(EnableAnimations));
        OnPropertyChanged(nameof(EnableSidebarMica));
        OnPropertyChanged(nameof(ToastHorizontalAlignment));
        OnPropertyChanged(nameof(ToastVerticalAlignment));
        OnPropertyChanged(nameof(ToastMargin));
        NotifySidebarStatusChanged();
    }

    public async Task RefreshStateAsync(
        bool isBackgroundOnly,
        CancellationToken cancellationToken = default)
    {
        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
            cancellationToken);

        bool wasLiveConnected = _hasLiveServiceConnection;
        IsServiceConnected = _backend.IsServiceConnected;
        _hasLiveServiceConnection = IsServiceConnected;
        Settings.UpdateServiceConnection(IsServiceConnected);

        if (!response.Success)
        {
            if (IsServiceConnected || wasLiveConnected)
            {
                AppDiagnostics.Warning("StateRefresh", $"GetStatus failed: {response.ErrorMessage}");
                ShowToast(Loc.Instance.CommonError, response.ErrorMessage ?? Loc.Instance.CommonError, isError: true);
            }

            if (!IsServiceConnected)
            {
                HasAdminAccess = false;
                HasOtherUsersResources = false;
                _hasOtherUsersRunningSandboxes = false;
                _hasActiveTemplateMaintenance = false;
                _hasRestartingTemplateMaintenance = false;
                Sandboxes.ShowAdminViewButton = ShowAdminViewButton;
            }

            NotifySidebarStatusChanged();
            return;
        }

        HasAdminAccess = response.HasAdminAccess;
        HasOtherUsersResources = response.HasOtherUsersResources;
        _hasOtherUsersRunningSandboxes = response.HasOtherUsersRunningSandboxes;
        _hasActiveTemplateMaintenance = response.HasActiveTemplateMaintenance;
        _hasRestartingTemplateMaintenance = response.HasRestartingTemplateMaintenance;
        IsHostEnvironmentReady = response.IsHostEnvironmentReady;
        IsHostRebootPending = response.IsHostRebootPending;
        IsHostRemediationInProgress = response.IsHostRemediationInProgress;
        _lastHostPrerequisites = response.HostPrerequisites;
        _lastHostRemediationProgress = response.HostRemediationProgress;
        Sandboxes.IsHostEnvironmentReady = IsHostEnvironmentReady;
        Sandboxes.ShowAdminViewButton = ShowAdminViewButton;

        if (response.StandbyStatus is not null)
        {
            WarmStandbyStatus = response.StandbyStatus;
        }

        _lastRunning = response.RunningSandboxes ?? [];
        _lastEditingTemplateIds = response.EditingTemplateIds ?? [];
        NotifyUnresponsiveGuestAgents(_lastRunning);

        var activeIds = new HashSet<string>(_lastRunning.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            RunningSandboxInfo running = _lastRunning[i];
            activeIds.Add(running.SandboxId);
            SyncRunningRailAppearanceIfChanged(running);
        }

        PruneStoppedRailAppearance(activeIds);

        _ = _railController.ReconcileRunningSandboxesAsync(
            _lastRunning,
            includeMaintenance: HasAdminAccess,
            hasRestartingTemplateMaintenance: _hasRestartingTemplateMaintenance,
            hasActiveTemplateMaintenance: _hasActiveTemplateMaintenance);

        if (response.State is SandvisorStateDocument state)
        {
            _lastState = state;
            TemplateSoftwareJobState? softwareJob = KeepFinishedJob(response.TemplateSoftwareJob);
            _isApplyingHomeSettingsFromState = true;
            try
            {
                UpdateTemplateDropdown(state);
                RebuildHomeSandboxes(state, _lastRunning);
            }
            finally
            {
                _isApplyingHomeSettingsFromState = false;
            }

            _lastHostGpus = response.HostGpus ?? [];
            HasHostGpus = _lastHostGpus.Count > 0;
            Sandboxes.UpdateFromState(state, _lastRunning, _lastHostGpus);

            // The Apps page shows the same editor state as the Templates page, so the templates come first.
            Library.UpdateFromState(state, _lastRunning, _railController.GetTrackedWindowCount, _lastEditingTemplateIds);
            Apps.UpdateFromState(state, _lastRunning, _lastHostGpus, IsHostEnvironmentReady, softwareJob);
            Inspector.UpdateSandboxes(state, _lastRunning);
            Settings.UpdateFromState(state, IsServiceConnected, _lastHostGpus);
            SyncHomeSettingsFromState(state);
            bool debugEnabled = Settings.IsLogLevelDebug;
            AppDiagnostics.SetDebugEnabled(debugEnabled);
            _railController.SetDebugLoggingEnabled(debugEnabled);
            Inspector.IsAnimationEnabled = Settings.EnableAnimations;

            if (Interlocked.CompareExchange(ref _startupContextMenuCheckStarted, 1, 0) == 0)
            {
                _startupContextMenuCheckTask = Settings.RunStartupContextMenuSelfCheckAsync(
                    state.Settings.ModernContextMenuInstalled);
            }

            bool needsOnboardingBaseImage = state.BaseImages.Count == 0;
            bool needsOnboardingTemplate = HasAnyCompatibleBaseImage
                && !HasAnyCompatibleSealedTemplate
                && !HasAllTemplatesOutdated
                && response.TemplateSoftwareJob is not { IsRunning: true }
                && !_hasActiveTemplateMaintenance;
            bool hasActiveOnboardingBuild = response.BuildProgress is { IsCompleted: false }
                || response.TemplateBuildProgress is { IsCompleted: false };

            if (!IsOnboardingActive
                && IsServiceConnected
                && !_onboardingDismissedThisSession)
            {
                if (IsHostRemediationInProgress && _lastHostRemediationProgress is not { IsCompleted: true })
                {
                    bool isEnvOnly = state.Settings.OnboardingCompleted || HasAnyCompatibleSealedTemplate;
                    Onboarding.EnterEnvironmentSetup(
                        isEnvironmentOnlyMode: isEnvOnly,
                        report: _lastHostPrerequisites,
                        remediationProgress: _lastHostRemediationProgress,
                        isRemediationInProgress: true);
                    IsOnboardingActive = true;
                }
                else if (!state.Settings.OnboardingCompleted
                    && (needsOnboardingBaseImage || needsOnboardingTemplate))
                {
                    if (ShouldStartOnboardingUpdateCheck(hasActiveOnboardingBuild))
                    {
                        _onboardingUpdateCheckCompletedThisSession = true;
                        IsOnboardingActive = true;
                        Onboarding.EnterUpdateCheck(_updateState);
                    }
                    else if (!IsHostEnvironmentReady)
                    {
                        Onboarding.EnterEnvironmentSetup(
                            isEnvironmentOnlyMode: false,
                            report: _lastHostPrerequisites,
                            remediationProgress: _lastHostRemediationProgress,
                            isRemediationInProgress: false);
                        IsOnboardingActive = true;
                    }
                    else
                    {
                        Onboarding.EnterStandardOnboarding();
                        IsOnboardingActive = true;
                    }
                }
            }

            if (IsOnboardingActive)
            {
                Onboarding.SyncHostEnvironment(
                    _lastHostPrerequisites,
                    _lastHostRemediationProgress,
                    IsHostRemediationInProgress);
                Onboarding.SyncFromState(state, WarmStandbyStatus, response.BuildProgress, response.TemplateBuildProgress);
            }
            else
            {
                ReportFinishedSoftwareJob(softwareJob);
                _lastTemplateSoftwareJob = softwareJob;
                Library.SyncLiveBuildProgress(response.BuildProgress);
                Library.SyncExternalTemplateBuildProgress(response.TemplateBuildProgress, state);
                Library.SyncTemplateSoftwareJob(softwareJob);
                if (IsTemplateSoftwareModalOpen)
                {
                    bool editorDesktopOpen = TemplateSoftwareModal.CurrentTemplateId is string openTemplateId
                        && _railController.GetTrackedWindowCount($"maint-{openTemplateId}") > 0;
                    TemplateSoftwareModal.SyncFromState(
                        state,
                        _lastRunning,
                        _lastEditingTemplateIds,
                        softwareJob,
                        isEditorDesktopOpen: editorDesktopOpen);
                }

                if (IsTemplateEditPathModalOpen)
                {
                    bool editorDesktopOpen = TemplateEditPathModal.CurrentTemplateId is string editPathTemplateId
                        && _railController.GetTrackedWindowCount($"maint-{editPathTemplateId}") > 0;
                    TemplateEditPathModal.SyncFromState(
                        state,
                        _lastRunning,
                        _lastEditingTemplateIds,
                        softwareJob,
                        isEditorDesktopOpen: editorDesktopOpen);
                }
            }
        }

        NotifySidebarStatusChanged();
        if (isBackgroundOnly)
        {
            return;
        }

        if (IsActivitySelected)
        {
            await Activity.RefreshFromServiceAsync(cancellationToken);
        }

        if (IsSandboxesSelected && Sandboxes.IsTabNetwork && Sandboxes.NetworkEditor.IsVpnTunnelSelected)
        {
            await Sandboxes.RefreshHostVpnAdaptersAsync(cancellationToken);
        }

        if (IsInspectorSelected)
        {
            await Inspector.RefreshActiveViewAsync(cancellationToken);
        }
    }

    public void OpenSandboxById(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        Sandboxes.SelectSandboxById(sandboxId);
        CurrentSection = NavigationSection.Sandboxes;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _activationBatcher.Dispose();

        _backend.ConnectionStateChanged -= OnBackendConnectionStateChanged;
        _railController.WindowCountChanged -= OnRailWindowCountChanged;
        _railController.SessionError -= OnRailSessionError;
        _railController.SessionDisconnected -= OnRailSessionDisconnected;
        SandvisorLocalizer.LanguageChanged -= OnLanguageChanged;
        Settings.ThemeModeChanged -= OnThemeModeChanged;
        Settings.ToastPositionChanged -= OnToastPositionChanged;
        Settings.AnimationsChanged -= OnAnimationsChanged;
        Settings.SidebarMicaChanged -= OnSidebarMicaChanged;
        Settings.DebugLoggingChanged -= OnDebugLoggingChanged;
        Settings.RequestOpenCustomNetworkDialog -= OnSettingsRequestOpenCustomNetworkDialogAsync;
        Settings.RequestOpenTemplateCustomNetworkDialog -= OnSettingsRequestOpenTemplateCustomNetworkDialogAsync;
        Settings.RequestOpenAppCustomNetworkDialog -= OnSettingsRequestOpenAppCustomNetworkDialogAsync;
        Settings.RequestOpenLicensesDialog -= OpenLicensesDialog;
        Settings.RequestOpenAgentSkillModal -= OpenAgentSkillModal;
        Settings.RequestOpenAiModelsModal -= OpenAiModelsModal;
        Settings.RequestOpenRulePacksModal -= OpenRulePacksModal;
        Settings.DetectionAiPreferencesChanged -= OnSettingsDetectionAiPreferencesChanged;
        Inspector.ReportAnalysisModelChanged -= OnInspectorReportAnalysisModelChanged;
        Settings.SandboxDefaultsChanged -= OnSettingsSandboxDefaultsChanged;
        Settings.SettingsPersisted -= OnSettingsPersisted;
        Settings.SettingsReverted -= OnSettingsReverted;
        Settings.RequestCheckForUpdates -= CheckForUpdatesAsync;
        Settings.RequestDownloadUpdate -= DownloadUpdateAsync;
        Settings.RequestCancelUpdateDownload -= CancelUpdateDownloadAsync;
        Settings.RequestSkipUpdate -= SkipUpdateVersionAsync;
        Settings.RequestRestartToUpdate -= RequestRestartToUpdateAsync;
        Settings.RequestOpenUpdateReleaseNotes -= OpenUpdateDetailsOrReleaseNotes;
        Settings.RequestOpenReleasesPage -= OpenReleasesPage;
        Settings.RequestUpdatePreferencesChanged -= UpdatePreferencesFromSettingsAsync;
        Library.ActivityStatusChanged -= OnChildActivityStatusChanged;
        Sandboxes.ActivityStatusChanged -= OnChildActivityStatusChanged;
        Sandboxes.SandboxDeletedWithKeepTelemetry -= Inspector.MarkSandboxArchivedLocally;
        Apps.PropertyChanged -= OnAppsViewModelActivityChanged;

        DisposeUpdateService();

        Onboarding.Dispose();
        Apps.Dispose();
        Sandboxes.Dispose();
        Inspector.Dispose();
        Activity.Dispose();
        Settings.Dispose();
        AiModelsModal.Dispose();
        RulePacksModal.Dispose();
        Library.Dispose();
        TemplateSoftwareModal.Dispose();
        if (_ownsSoftwareCatalog)
        {
            SoftwareCatalog.Dispose();
        }
        LaunchOptions.Dispose();

        if (_ownsRailController)
        {
            _railController.Dispose();
        }

        if (_ownsBackend && _backend is IDisposable disposableBackend)
        {
            disposableBackend.Dispose();
        }
    }

    // ---------- Navigation & Chrome Commands ----------

    [RelayCommand]
    private void NavigateHome()
    {
        CurrentSection = NavigationSection.Home;
    }

    [RelayCommand]
    private void NavigateApps()
    {
        CurrentSection = NavigationSection.Apps;
    }

    [RelayCommand]
    private void NavigateSandboxes()
    {
        CurrentSection = NavigationSection.Sandboxes;
    }

    [RelayCommand]
    private void NavigateInspector()
    {
        if (CurrentSection == NavigationSection.Inspector)
        {
            if (Inspector.IsDetailMode)
            {
                Inspector.ReturnToOverviewCommand.Execute(null);
            }
            else
            {
                _ = Inspector.RefreshActiveViewAsync();
            }

            return;
        }

        CurrentSection = NavigationSection.Inspector;
    }

    private void OpenSandboxInInspector(string sandboxId)
    {
        Inspector.SelectSandboxById(sandboxId);

        if (CurrentSection != NavigationSection.Inspector)
        {
            _suppressNextInspectorSectionRefresh = true;
            CurrentSection = NavigationSection.Inspector;
            _suppressNextInspectorSectionRefresh = false;
        }
    }

    private void OpenSandboxGeneralSettings(string sandboxId)
    {
        Sandboxes.SelectSandboxGeneralTab(sandboxId);
        CurrentSection = NavigationSection.Sandboxes;
    }

    [RelayCommand]
    private void NavigateBaseImages()
    {
        CurrentSection = NavigationSection.BaseImages;
    }

    [RelayCommand]
    private void NavigateTemplates()
    {
        CurrentSection = NavigationSection.Templates;
    }

    [RelayCommand]
    private void NavigateActivity()
    {
        if (CurrentSection == NavigationSection.Activity)
        {
            _ = Activity.RefreshFromServiceAsync();
            return;
        }

        CurrentSection = NavigationSection.Activity;
    }

    [RelayCommand]
    private void NavigateSettings()
    {
        CurrentSection = NavigationSection.Settings;
    }

    [RelayCommand]
    private void ToggleSidebar()
    {
        IsSidebarExpanded = !IsSidebarExpanded;
    }

    [RelayCommand]
    private void ToggleTheme()
    {
        Settings.ToggleLightDarkTheme();
    }

    [RelayCommand]
    private void OpenNewSandboxWizard()
    {
        if (_lastState is not null && !GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(_lastState))
        {
            return;
        }

        IReadOnlyList<SoftwareTemplateRecord> templates = _lastState is not null
            ? GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(_lastState)
            : [];
        SandvisorGlobalSettings? settings = _lastState?.Settings;
        NetworkIsolationMode defaultNetworkMode = settings?.DefaultNetworkMode ?? NetworkIsolationMode.InternetOnly;
        NetworkProfileConfig initialNetwork = settings?.DefaultCustomNetworkProfile is { } customDefault
            && customDefault.Mode == defaultNetworkMode
            ? customDefault
            : new NetworkProfileConfig(defaultNetworkMode);

        NewSandboxWizard.Reset(
            templates,
            Sandboxes.Sandboxes.Count,
            settings?.DefaultTemplateId,
            settings?.DefaultLifecycleMode ?? LifecycleMode.Persistent,
            initialNetwork,
            settings?.DefaultBorderAccentHex,
            settings?.DefaultClipboardMode ?? ClipboardMode.Disabled,
            settings?.EnableBehaviorMonitoring ?? true,
            baseImages: _lastState?.BaseImages,
            hostGpus: _lastHostGpus);

        IsWizardOpen = true;
        _ = NewSandboxWizard.RefreshAdaptersAsync();
    }

    [RelayCommand]
    private void OpenLicensesDialog()
    {
        IsLicensesDialogOpen = true;
    }

    [RelayCommand]
    private void CloseLicensesDialog()
    {
        IsLicensesDialogOpen = false;
    }

    [RelayCommand]
    private void OpenAgentSkillModal()
    {
        if (IsAgentSkillModalOpen || AgentSkillModal.IsApplying || Settings.IsUpdatingAgentSkills)
        {
            return;
        }

        IsAgentSkillModalOpen = true;
        _ = AgentSkillModal.OpenAsync();
    }

    [RelayCommand]
    private void CloseAgentSkillModal()
    {
        IsAgentSkillModalOpen = false;
    }

    private void OpenAiModelsModal(Sandvisor.Core.Detection.ModelRoleKind role, bool startAdding)
    {
        if (IsAiModelsModalOpen)
        {
            return;
        }

        IsAiModelsModalOpen = true;
        _ = AiModelsModal.OpenAsync(role, startAdding);
    }

    [RelayCommand]
    private void CloseAiModelsModal()
    {
        IsAiModelsModalOpen = false;
    }

    [RelayCommand]
    private void OpenRulePacksModal()
    {
        if (IsRulePacksModalOpen)
        {
            return;
        }

        IsRulePacksModalOpen = true;
        _ = RulePacksModal.OpenAsync();
    }

    [RelayCommand]
    private void CloseRulePacksModal()
    {
        IsRulePacksModalOpen = false;
    }

    [RelayCommand]
    private async Task RefreshAsync()
    {
        await RefreshStateAsync();
    }

    [RelayCommand]
    private void DismissToast(NotificationToastItem? toast)
    {
        if (toast is not null)
        {
            Notifications.Remove(toast);
        }
    }

    // ---------- Core Launch, Wizard & Dialog Helpers ----------

    private async Task CreateSandboxFromWizardAsync(SandboxProfile profile, bool launchImmediately)
    {
        EnterBusy();
        try
        {
            IpcResponse saveResp = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.SaveSandbox, Profile: profile));

            if (!saveResp.Success)
            {
                AppDiagnostics.Warning("Wizard", $"SaveSandbox failed for '{profile.Name}': {saveResp.ErrorMessage}");
                ShowErrorDialog(saveResp.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            string createdId = saveResp.Sandbox?.Id ?? profile.Id;
            await RefreshStateAsync();
            Sandboxes.SelectSandboxById(createdId);
            CurrentSection = NavigationSection.Sandboxes;

            ShowToast(Loc.Instance.WizardTitle, Loc.FormatApp("Sandboxes.CreatedStatus", profile.Name));

            if (!saveResp.RequiresRestart && !string.IsNullOrWhiteSpace(saveResp.WarningMessage))
            {
                ShowToast(Loc.Instance.NetworkVpnWarningTitle, saveResp.WarningMessage, ToastSeverity.Warning);
            }

            if (launchImmediately)
            {
                await Sandboxes.LaunchSelectedCommand.ExecuteAsync(null);
            }
        }
        finally
        {
            ExitBusy();
        }
    }

    private async Task CompleteOnboardingAsync(bool skipped, NavigationSection targetSection)
    {
        await Settings.WaitForPendingSaveAsync();

        SandvisorGlobalSettings currentSettings = _lastState?.Settings
            ?? new SandvisorGlobalSettings(SandvisorConstants.DefaultDataRoot);
        if (!currentSettings.OnboardingCompleted)
        {
            SandvisorGlobalSettings updated = currentSettings with { OnboardingCompleted = true };
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.UpdateSettings, Settings: updated));

            if (!response.Success)
            {
                ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (response.State is SandvisorStateDocument updatedState)
            {
                _lastState = updatedState;
            }
        }

        _onboardingDismissedThisSession = true;
        IsOnboardingActive = false;
        CurrentSection = targetSection;
        _isApplyingHomeSettingsFromState = true;
        try
        {
            TargetMode = HomeTargetMode.NewSandbox;
        }
        finally
        {
            _isApplyingHomeSettingsFromState = false;
        }

        await RefreshStateAsync();

        if (!skipped)
        {
            ShowToast(Loc.Instance.OnboardingCompleteToastTitle, Loc.Instance.OnboardingCompleteToastBody);
        }
    }

    private static bool ContainsUpdateActivationFlag(IReadOnlyList<string> args)
    {
        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--open-updates", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--apply-update", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static bool ContainsSkipOnboardingActivationFlag(IReadOnlyList<string> args)
    {
        for (int i = 0; i < args.Count; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--choose", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--attach", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--run-ephemeral", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--run-persistent", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--map-ro", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "--copy-ephemeral", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, AppShortcutManifestStore.LaunchAppFlag, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private void CloseWizard()
    {
        IsWizardOpen = false;
    }

    private void ShowDialog(ModalDialogViewModel dialog)
    {
        RunOnUiThread(() =>
        {
            ActiveDialog = dialog;
            OnPropertyChanged(nameof(HasHostInstallWarning));
            RequestRestoreWindow?.Invoke();
        });
    }

    private void CloseDialog()
    {
        RunOnUiThread(() =>
        {
            ActiveDialog = null;
            OnPropertyChanged(nameof(HasHostInstallWarning));
        });
    }

    private void ShowErrorDialog(string message)
    {
        ShowDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Alert,
            title: Loc.Instance.DialogErrorTitle,
            message: message,
            primaryLabel: Loc.Instance.DialogOk,
            close: CloseDialog));
    }

    private void ShowToast(string title, string body)
    {
        ShowToast(title, body, ToastSeverity.Info);
    }

    private void ShowToast(string title, string body, bool isError)
    {
        ShowToast(title, body, isError ? ToastSeverity.Error : ToastSeverity.Info);
    }

    private void ShowToast(string title, string body, ToastSeverity severity)
    {
        RunOnUiThread(() =>
        {
            var toast = new NotificationToastItem(title, body, severity);
            Notifications.Add(toast);
            while (Notifications.Count > 4)
            {
                Notifications.RemoveAt(0);
            }

            _ = AutoDismissToastAsync(toast);
        });
    }

    private async Task AutoDismissToastAsync(NotificationToastItem toast)
    {
        await Task.Delay(toast.IsWarning ? 5000 : 3400);
        RunOnUiThread(() => Notifications.Remove(toast));
    }

    private static bool IsTemplateMaintenanceSession(RunningSandboxInfo launched)
    {
        return launched.IsTemplateMaintenance;
    }

    private DeviceRedirectionSettings ResolveRedirectionSettings(RunningSandboxInfo launched)
    {
        if (launched.EffectiveRedirection is not null)
        {
            return launched.EffectiveRedirection;
        }

        if (IsTemplateMaintenanceSession(launched))
        {
            ClipboardMode templateClipboard = _lastState?.Settings.TemplateClipboardMode
                ?? Settings.SelectedTemplateClipboard?.Value
                ?? ClipboardMode.Bidirectional;
            return new DeviceRedirectionSettings(Clipboard: templateClipboard);
        }

        ClipboardMode defaultClipboard = _lastState?.Settings.DefaultClipboardMode ?? ClipboardMode.Disabled;
        if (_lastState is not null)
        {
            for (int i = 0; i < _lastState.Sandboxes.Count; i++)
            {
                if (string.Equals(_lastState.Sandboxes[i].Id, launched.SandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    return _lastState.Sandboxes[i].Redirection ?? new DeviceRedirectionSettings(Clipboard: defaultClipboard);
                }
            }
        }

        return new DeviceRedirectionSettings(Clipboard: defaultClipboard);
    }

    private LifecycleMode ResolveLifecycleForSandbox(string sandboxId)
    {
        if (_lastState is not null)
        {
            for (int i = 0; i < _lastState.Sandboxes.Count; i++)
            {
                if (string.Equals(_lastState.Sandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    return _lastState.Sandboxes[i].LifecycleMode;
                }
            }
        }

        return SelectedLifecycleMode;
    }

    private NetworkIsolationMode ResolveNetworkModeForSandbox(string sandboxId)
    {
        if (SelectedExistingSandbox is not null
            && string.Equals(SelectedExistingSandbox.Id, sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            return SelectedExistingSandbox.Profile.Network?.Mode ?? NetworkIsolationMode.InternetOnly;
        }

        if (_lastState is not null)
        {
            for (int i = 0; i < _lastState.Sandboxes.Count; i++)
            {
                if (string.Equals(_lastState.Sandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    return _lastState.Sandboxes[i].Network?.Mode ?? NetworkIsolationMode.InternetOnly;
                }
            }
        }

        return NetworkIsolationMode.InternetOnly;
    }

    private void SyncRunningRailAppearanceIfChanged(RunningSandboxInfo running)
    {
        string accentHex = string.IsNullOrWhiteSpace(running.BorderAccentHex) ? "#0066CC" : running.BorderAccentHex.Trim();
        string name = running.Name ?? string.Empty;

        if (_lastSyncedRailAppearance.TryGetValue(running.SandboxId, out (string AccentHex, string Name) previous))
        {
            if (!string.Equals(previous.AccentHex, accentHex, StringComparison.OrdinalIgnoreCase)
                || !string.Equals(previous.Name, name, StringComparison.Ordinal))
            {
                _lastSyncedRailAppearance[running.SandboxId] = (accentHex, name);
                _railController.UpdateBorderColor(running.SandboxId, accentHex, name);
            }
        }
        else
        {
            _lastSyncedRailAppearance[running.SandboxId] = (accentHex, name);
        }
    }

    private void PruneStoppedRailAppearance(HashSet<string> activeIds)
    {
        if (_lastSyncedRailAppearance.Count == 0)
        {
            return;
        }

        List<string>? toRemove = null;
        foreach (string key in _lastSyncedRailAppearance.Keys)
        {
            if (!activeIds.Contains(key))
            {
                toRemove ??= [];
                toRemove.Add(key);
            }
        }

        if (toRemove is not null)
        {
            for (int i = 0; i < toRemove.Count; i++)
            {
                _lastSyncedRailAppearance.Remove(toRemove[i]);
            }
        }
    }

    private void NotifyUnresponsiveGuestAgents(IReadOnlyList<RunningSandboxInfo> runningSandboxes)
    {
        HashSet<string> activeUnresponsiveKeys = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.IsTemplateMaintenance
                || running.State == SandboxInstanceState.Restarting
                || running.AgentHealth == GuestAgentHealth.Healthy)
            {
                continue;
            }

            string key = $"{running.SandboxId}:{running.ComputeSystemId}";
            activeUnresponsiveKeys.Add(key);

            if (!_notifiedUnresponsiveSandboxIds.Add(key))
            {
                continue;
            }

            string title = Loc.FormatApp("Notify.AgentUnresponsiveTitle", running.Name);
            if (_nativeNotifications is { IsMainWindowFocused: false })
            {
                _nativeNotifications.Show(
                    title,
                    Loc.Instance.NotifyAgentUnresponsiveBody,
                    NativeNotificationSeverity.Warning,
                    sandboxIdToOpen: running.SandboxId,
                    tag: $"agent-{running.SandboxId}",
                    group: AgentToastGroup);
            }
            else
            {
                ShowToast(title, Loc.Instance.AgentUnresponsiveRowTooltip, ToastSeverity.Warning);
            }
        }

        if (_notifiedUnresponsiveSandboxIds.Count > 0)
        {
            _notifiedUnresponsiveSandboxIds.RemoveWhere(key => !activeUnresponsiveKeys.Contains(key));
        }
    }

    private void OnBackendConnectionStateChanged(bool connected)
    {
        RunOnUiThread(() =>
        {
            IsServiceConnected = connected;
            Settings.UpdateServiceConnection(connected);
            Activity.ResetServiceWatermark();
            NotifySidebarStatusChanged();
        });
    }

    private static string? TryLoadThirdPartyLicensesText()
    {
        Assembly assembly = typeof(MainViewModel).Assembly;
        using Stream? stream = assembly.GetManifestResourceStream("Sandvisor.App.THIRD-PARTY-NOTICES.txt");
        if (stream is not null)
        {
            using var reader = new StreamReader(stream);
            return reader.ReadToEnd().Trim();
        }

        string sidecarPath = Path.Combine(AppContext.BaseDirectory, "THIRD-PARTY-NOTICES.txt");
        if (File.Exists(sidecarPath))
        {
            try
            {
                return File.ReadAllText(sidecarPath).Trim();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                AppDiagnostics.Warning("About", $"Failed to read third-party notices from '{sidecarPath}'.", ex);
            }
        }

        return null;
    }

    private void OnThemeModeChanged()
    {
        RunOnUiThread(() =>
        {
            OnPropertyChanged(nameof(IsDarkTheme));
            OnPropertyChanged(nameof(IsLightTheme));
            Onboarding.NotifyThemeChanged();
        });
    }

    private void OnToastPositionChanged()
    {
        RunOnUiThread(() =>
        {
            OnPropertyChanged(nameof(ToastHorizontalAlignment));
            OnPropertyChanged(nameof(ToastVerticalAlignment));
            OnPropertyChanged(nameof(ToastMargin));
        });
    }

    private void OnAnimationsChanged()
    {
        RunOnUiThread(() =>
        {
            Inspector.IsAnimationEnabled = Settings.EnableAnimations;
            OnPropertyChanged(nameof(EnableAnimations));
        });
    }

    private void OnSidebarMicaChanged()
    {
        RunOnUiThread(() =>
        {
            OnPropertyChanged(nameof(EnableSidebarMica));
        });
    }

    private void OnDebugLoggingChanged(bool debugEnabled)
    {
        AppDiagnostics.SetDebugEnabled(debugEnabled);
        _railController.SetDebugLoggingEnabled(debugEnabled);
    }

    private void OnSettingsDetectionAiPreferencesChanged(
        Sandvisor.Core.Detection.UserAiPreferencesDto preferences,
        IReadOnlyList<Sandvisor.Core.Detection.ModelProfileSummaryDto> profiles)
    {
        Inspector.SyncAiModelOptionsFromSettings(preferences, profiles);
    }

    private void OnInspectorReportAnalysisModelChanged(string? profileId)
    {
        _ = Settings.ActivateAiModelAsync(Sandvisor.Core.Detection.ModelRoleKind.AnalysisLlm, profileId);
    }

    private void OnLanguageChanged()
    {
        RunOnUiThread(() =>
        {
            for (int i = 0; i < TemplateOptions.Count; i++)
            {
                TemplateOptions[i].RefreshLocalizedText();
            }

            for (int i = 0; i < HomeClipboardOptions.Count; i++)
            {
                HomeClipboardOptions[i].RefreshLocalizedText();
            }

            for (int i = 0; i < HomeFileDeliveryOptions.Count; i++)
            {
                HomeFileDeliveryOptions[i].RefreshLocalizedText();
            }

            for (int i = 0; i < ExistingSandboxes.Count; i++)
            {
                ExistingSandboxes[i].RefreshLocalizedText();
            }

            for (int i = 0; i < HomeSandboxes.Count; i++)
            {
                HomeSandboxes[i].RefreshLocalizedText();
            }

            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                HomeLaunchSteps[i].RefreshLocalizedText();
            }

            Sandboxes.RefreshLocalizedText();
            Inspector.RefreshLocalizedText();
            Library.RefreshLocalizedText();
            TemplateSoftwareModal.RefreshLocalizedText();
            TemplateEditPathModal.RefreshLocalizedText();
            Activity.RefreshLocalizedText();
            Settings.RefreshLocalizedText();
            AgentSkillModal.RefreshLocalization();
            AiModelsModal.RefreshLocalizedText();
            RulePacksModal.RefreshLocalizedText();
            UpdateModal.RefreshLocalizedText();
            CustomNetworkDialog.RefreshLocalizedText();
            NewSandboxWizard.RefreshLocalizedText();
            LaunchOptions.RefreshLocalizedText();
            Onboarding.RefreshLocalizedText();

            OnPropertyChanged(nameof(CurrentPageTitle));
            OnPropertyChanged(nameof(HomeDropHeading));
            OnPropertyChanged(nameof(HomeCustomNetworkButtonLabel));
            OnPropertyChanged(nameof(HomeCustomNetworkButtonTooltip));
            OnPropertyChanged(nameof(HomeGpuTooltip));
            OnPropertyChanged(nameof(HomeCancelButtonText));
            OnPropertyChanged(nameof(SelectedExistingSandboxSummary));
            OnPropertyChanged(nameof(ThirdPartyLicensesText));
            NotifySidebarStatusChanged(forceNotify: true);
        });
    }

    private static void RunOnUiThread(Action action)
    {
        if (Application.Current is null || Dispatcher.UIThread.CheckAccess())
        {
            action();
        }
        else
        {
            Dispatcher.UIThread.Post(action);
        }
    }

    private enum ActivationBatchKind
    {
        RunEphemeral,
        RunPersistent,
        RunMapReadOnly,
        RunCopyEphemeral,
        Choose,
    }
}
