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
    private readonly object _activationBatchSync = new();
    private PendingActivationBatch? _pendingActivationBatch;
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
        SandboxLaunchIconCache? launchIconCache = null)
    {
        _ownsBackend = backend is null;
        _ownsRailController = railController is null;
        _ownsSoftwareCatalog = softwareCatalog is null;
        _backend = backend ?? new NamedPipeBackendClient();
        _railController = railController ?? new OutOfProcessRailController();
        _nativeNotifications = nativeNotifications;
        _contextMenuService = contextMenuService ?? new ModernContextMenuService();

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

        Sandboxes = new SandboxesViewModel(
            _backend,
            _railController,
            () => RefreshStateAsync(),
            AttachRailForLaunchedSandboxAsync,
            ShowToast,
            ShowErrorDialog,
            ShowDialog,
            CloseDialog,
            OpenNewSandboxWizard,
            OpenSandboxInInspector,
            RequestAdminViewAsync);

        Inspector = new InspectorViewModel(
            _backend,
            ShowToast,
            ShowErrorDialog,
            NavigateSettings,
            NavigateHome,
            OpenSandboxGeneralSettings,
            launchIconCache);

        Library = new LibraryViewModel(
            _backend,
            () => RefreshStateAsync(),
            AttachRailForLaunchedSandboxAsync,
            ResolveRedirectionSettings,
            ShowToast,
            ShowErrorDialog,
            ShowDialog,
            CloseDialog);

        SoftwareCatalog = softwareCatalog ?? new SoftwareCatalogService(_backend);
        TemplateSoftwareModal = new TemplateSoftwareModalViewModel(
            _backend,
            SoftwareCatalog,
            () => RefreshStateAsync(),
            templateId => Library.StartMaintenanceByIdAsync(templateId),
            templateId => Library.CloneTemplateByIdAsync(templateId),
            (templateId, name) => Library.SealTemplateByIdAsync(templateId, name),
            ShowToast,
            ShowErrorDialog,
            CloseTemplateSoftwareModal);
        TemplateEditPathModal = new TemplateEditPathModalViewModel(
            templateId => OpenTemplateSoftwareModal(templateId, preferInventoryTab: false),
            templateId => Library.StartMaintenanceByIdAsync(templateId),
            CloseTemplateEditPathModal);
        Library.AttachSoftwareStoreHooks(SoftwareCatalog, (id, preferInv) => OpenTemplateEditEntry(id, preferInv));

        Func<AgentSkillEnvironment> resolvedSkillEnvFactory = agentSkillEnvironmentFactory
            ?? (static () => AgentSkillEnvironment.CreateDefault(SettingsViewModel.ResolveCurrentVersionNumber()));

        Settings = new SettingsViewModel(
            _backend,
            () => RefreshStateAsync(),
            ShowToast,
            ShowErrorDialog,
            _contextMenuService,
            shellLanguageService: shellLanguageService,
            agentSkillEnvironmentFactory: resolvedSkillEnvFactory);

        AgentSkillModal = new AgentSkillModalViewModel(
            resolvedSkillEnvFactory,
            ShowToast,
            ShowErrorDialog,
            () => Settings.RefreshAgentSkillSummaryAsync(),
            CloseAgentSkillModal);

        Activity = new ActivityViewModel(
            _backend,
            ShowToast);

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
            ShowToast,
            ShowErrorDialog,
            DismissEnvironmentStepForSession,
            ShowDialog,
            CloseDialog,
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
        Settings.RequestOpenLicensesDialog += OpenLicensesDialog;
        Settings.RequestOpenAgentSkillModal += OpenAgentSkillModal;
        Settings.SandboxDefaultsChanged += OnSettingsSandboxDefaultsChanged;
        Settings.SettingsPersisted += OnSettingsPersisted;
        Settings.SettingsReverted += OnSettingsReverted;
        Settings.RequestCheckForUpdates += CheckForUpdatesAsync;
        Settings.RequestDownloadUpdate += DownloadUpdateAsync;
        Settings.RequestCancelUpdateDownload += CancelUpdateDownloadAsync;
        Settings.RequestSkipUpdate += SkipUpdateVersionAsync;
        Settings.RequestRestartToUpdate += RequestRestartToUpdateAsync;
        Settings.RequestOpenUpdateReleaseNotes += OpenUpdateReleaseNotes;
        Settings.RequestOpenReleasesPage += OpenReleasesPage;
        Settings.RequestUpdatePreferencesChanged += UpdatePreferencesFromSettingsAsync;
        Library.ActivityStatusChanged += OnChildActivityStatusChanged;
        Sandboxes.ActivityStatusChanged += OnChildActivityStatusChanged;

        InitializeUpdateService(updateService, ownsUpdateService);
    }

    public SandboxesViewModel Sandboxes { get; }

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

    public ActivityViewModel Activity { get; }

    public SettingsViewModel Settings { get; }

    public AgentSkillModalViewModel AgentSkillModal { get; }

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

    public bool IsSandboxesSelected => CurrentSection == NavigationSection.Sandboxes;

    public bool IsInspectorSelected => CurrentSection == NavigationSection.Inspector;

    public bool IsBaseImagesSelected => CurrentSection == NavigationSection.BaseImages;

    public bool IsTemplatesSelected => CurrentSection == NavigationSection.Templates;

    public bool IsActivitySelected => CurrentSection == NavigationSection.Activity;

    public bool IsSettingsSelected => CurrentSection == NavigationSection.Settings;

    public bool IsScrollableStageVisible =>
        !IsSandboxesSelected && !IsInspectorSelected && !IsActivitySelected && !IsSettingsSelected;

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
            string running = SelectedExistingSandbox.IsRunning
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

    public string ThirdPartyLicensesText => s_embeddedLicensesNotice.Value ?? Loc.Instance.SettingsLicensesUnavailable;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasActiveDialog))]
    public partial ModalDialogViewModel? ActiveDialog { get; set; }

    public bool HasActiveDialog => ActiveDialog is not null;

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
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusUpdateReadyIcon))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusIconDotBlue))]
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
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusUpdateReadyIcon))]
    [NotifyPropertyChangedFor(nameof(IsTopBarStatusIconDotBlue))]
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
                || (HasBaseImageInstalled && !HasAnyCompatibleSealedTemplate && Library.IsTemplateBuilding)));

    public bool ShowHomeOverlayNoTemplateIcon =>
        !IsHostEnvironmentDegraded
        && _lastState is not null
        && HasBaseImageInstalled
        && !HasAllBaseImagesOutdated
        && !HasAllTemplatesOutdated
        && !HasAnyCompatibleSealedTemplate
        && !Library.IsTemplateBuilding;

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
                            : Loc.Instance.HomeNoTemplateOverlayTitle;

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
                            : Loc.Instance.HomeNoTemplateOverlayAction;

    public bool HasSidebarJumpTarget => IsHostEnvironmentDegraded
        || TryResolveActiveOperation(out _, out _, out _)
        || (IsServiceConnected
            && _lastState is not null
            && (!HasBaseImageInstalled
                || HasAllBaseImagesOutdated
                || HasAllTemplatesOutdated
                || !HasAnyCompatibleSealedTemplate));

    public bool HasNoSidebarJumpTarget => !HasSidebarJumpTarget;

    private int CountRunningUserSandboxes()
    {
        int count = 0;
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            if (_lastRunning[i].State != SandboxInstanceState.Maintenance)
            {
                count++;
            }
        }

        return count;
    }

    private bool TryResolveActiveOperation(
        out string title,
        out string subtitle,
        out NavigationSection target)
    {
        if (IsHostEnvironmentDegraded && IsHostRemediationInProgress)
        {
            title = Loc.Instance.StandbyEnvConfiguring;
            subtitle = Loc.Instance.EnvSetupTitle;
            target = NavigationSection.Home;
            return true;
        }

        if (IsHomeLaunching)
        {
            title = Loc.Instance.SidebarBusyLaunching;
            subtitle = Loc.Instance.NavHome;
            target = NavigationSection.Home;
            return true;
        }

        if (Library.TryGetActiveStatus(out title, out subtitle, out target))
        {
            return true;
        }

        if (Sandboxes.TryGetActiveStatus(out title, out subtitle))
        {
            target = NavigationSection.Sandboxes;
            return true;
        }

        title = string.Empty;
        subtitle = string.Empty;
        target = NavigationSection.Home;
        return false;
    }

    public bool HasWarmStandbyFailure =>
        IsServiceConnected
        && HasAnyCompatibleBaseImage
        && HasAnyCompatibleSealedTemplate
        && !HasAllTemplatesOutdated
        && WarmStandbyStatus is { Enabled: true, Ready: false, IsPreparing: false }
        && !string.IsNullOrWhiteSpace(WarmStandbyStatus.LastError);

    public bool IsSidebarStatusBusy
    {
        get
        {
            if (IsHostEnvironmentDegraded && IsHostRemediationInProgress)
            {
                return true;
            }

            if (TryResolveActiveOperation(out _, out _, out _))
            {
                return true;
            }

            return IsServiceConnected
                && IsHostEnvironmentReady
                && HasAnyCompatibleBaseImage
                && HasAnyCompatibleSealedTemplate
                && !HasAllTemplatesOutdated
                && WarmStandbyStatus is { Enabled: true, Ready: false, IsPreparing: true };
        }
    }

    public bool IsStandbyDotBlue => IsSidebarStatusBusy;

    public bool IsStandbyDotWarn => !IsSidebarStatusBusy
        && IsServiceConnected
        && (IsHostEnvironmentDegraded
            || (_lastState is not null
                && (!HasBaseImageInstalled
                    || HasAllBaseImagesOutdated
                    || HasAllTemplatesOutdated
                    || !HasAnyCompatibleSealedTemplate))
            || HasWarmStandbyFailure);

    public bool IsStandbyDotOn => !IsSidebarStatusBusy && !IsStandbyDotWarn && IsServiceConnected && WarmStandbyStatus is { Enabled: true, Ready: true };

    public bool IsStandbyDotOff => !IsSidebarStatusBusy && !IsStandbyDotWarn && !IsStandbyDotOn;

    public bool IsTopBarStatusIconOnly =>
        IsServiceConnected
        && !IsSidebarStatusBusy
        && !IsStandbyDotWarn
        && !IsManualUpdateDownloadOrVerify
        && !IsUpdateReadyToRestart;

    public bool IsTopBarStatusBusyPill =>
        IsServiceConnected
        && (IsSidebarStatusBusy || (!IsStandbyDotWarn && IsManualUpdateDownloadOrVerify));

    public bool IsTopBarStatusWarnPill => IsServiceConnected && !IsSidebarStatusBusy && IsStandbyDotWarn;

    public bool IsTopBarStatusOfflinePill => !IsServiceConnected;

    public string StatusPopoverQuickLaunchValue
    {
        get
        {
            if (!IsServiceConnected
                || IsHostEnvironmentDegraded
                || (_lastState is not null
                    && (!HasBaseImageInstalled
                        || HasAllBaseImagesOutdated
                        || HasAllTemplatesOutdated
                        || !HasAnyCompatibleSealedTemplate)))
            {
                return Loc.Instance.StatusPopoverUnavailable;
            }

            if (!WarmStandbyStatus.Enabled)
            {
                return Loc.Instance.StandbyDisabled;
            }

            if (TryResolveActiveOperation(out _, out _, out _))
            {
                return Loc.Instance.StatusPopoverPaused;
            }

            if (WarmStandbyStatus.Ready)
            {
                return Loc.Instance.StatusPopoverReady;
            }

            if (WarmStandbyStatus.IsPreparing)
            {
                return Loc.Instance.StandbyPreparing;
            }

            return !string.IsNullOrWhiteSpace(WarmStandbyStatus.LastError)
                ? Loc.Instance.StandbyFailedShort
                : Loc.Instance.StandbyStandingBy;
        }
    }

    public string StatusPopoverServiceValue
    {
        get
        {
            if (!IsServiceConnected)
            {
                return Loc.Instance.StandbyOffline;
            }

            int runningCount = CountRunningUserSandboxes();
            return runningCount > 0
                ? Loc.FormatApp("StatusPopover.ConnectedRunningFormat", runningCount)
                : Loc.Instance.SettingsServiceConnected;
        }
    }

    public bool HasStatusPopoverActiveTask => TryResolveActiveOperation(out _, out _, out _);

    public string StatusPopoverActiveTaskTitle => TryResolveActiveOperation(out string title, out _, out _)
        ? title
        : string.Empty;

    public bool HasStatusPopoverActiveTaskSubtitle =>
        IsHomeLaunching
        && IsHomeCopyProgressActive
        && (!string.IsNullOrWhiteSpace(HomeCopyProgressCompactSummaryText)
            || !string.IsNullOrWhiteSpace(HomeCopyProgressSummaryText));

    public string StatusPopoverActiveTaskSubtitle =>
        HasStatusPopoverActiveTaskSubtitle
            ? (!string.IsNullOrWhiteSpace(HomeCopyProgressCompactSummaryText)
                ? HomeCopyProgressCompactSummaryText
                : HomeCopyProgressSummaryText)
            : string.Empty;

    public string? StatusPopoverActiveTaskTooltip =>
        HasStatusPopoverActiveTaskSubtitle && !string.IsNullOrWhiteSpace(HomeCopyProgressSummaryText)
            ? HomeCopyProgressSummaryText
            : null;

    public bool HasStatusPopoverActiveProgress =>
        (IsHostEnvironmentDegraded && IsHostRemediationInProgress && _lastHostRemediationProgress is { IsRunning: true })
        || (IsHomeLaunching && IsHomeCopyProgressActive)
        || (!IsHomeLaunching && (Library.IsBuilding || Library.IsTemplateBuilding));

    public bool IsStatusPopoverActiveProgressIndeterminate =>
        !(IsHostEnvironmentDegraded && IsHostRemediationInProgress && _lastHostRemediationProgress is { IsRunning: true })
        && IsHomeLaunching && IsHomeCopyProgressActive && IsHomeCopyIndeterminate;

    public double StatusPopoverActiveProgressPercent =>
        IsHostEnvironmentDegraded && IsHostRemediationInProgress && _lastHostRemediationProgress is { IsRunning: true }
            ? Math.Clamp(_lastHostRemediationProgress.PercentComplete, 0, 100)
            : IsHomeLaunching
                ? (IsHomeCopyProgressActive ? HomeCopyProgressPercent : 0)
                : Library.IsBuilding
                    ? Library.BuildProgressPercent
                    : Library.IsTemplateBuilding
                        ? Library.TemplateBuildProgressPercent
                        : 0;

    public string StatusPopoverActiveProgressText => IsStatusPopoverActiveProgressIndeterminate
        ? string.Empty
        : $"{(int)Math.Round(StatusPopoverActiveProgressPercent)}%";

    public bool CanCancelStatusPopoverTask => IsHomeLaunching && HasCancellableLaunchOperation;

    public bool HasStatusPopoverWarningCard => !HasStatusPopoverActiveTask && (IsStandbyDotWarn || !IsServiceConnected);

    public string StatusPopoverWarningMessage => StandbyTooltipText;

    public bool HasStatusPopoverWarningJump => HasSidebarJumpTarget && !HasStatusPopoverActiveTask;

    public string StandbyStatusText
    {
        get
        {
            if (!IsServiceConnected)
            {
                return Loc.Instance.StandbyOffline;
            }

            if (IsHostEnvironmentDegraded)
            {
                if (IsHostRemediationInProgress)
                {
                    return Loc.Instance.StandbyEnvConfiguring;
                }

                return IsHostRebootPending
                    ? Loc.Instance.StandbyEnvRebootPending
                    : Loc.Instance.StandbyEnvNotReady;
            }

            if (TryResolveActiveOperation(out string activeTitle, out _, out _))
            {
                return activeTitle;
            }

            if (IsManualUpdateDownloadOrVerify && !IsStandbyDotWarn)
            {
                return IsUpdateVerifying
                    ? Loc.GetApp("Update.VerifyingPill")
                    : Loc.FormatApp("Update.DownloadingPillFormat", _updateState.ProgressPercent);
            }

            if (_lastState is not null && !HasBaseImageInstalled)
            {
                return Loc.Instance.StandbyNoBaseImage;
            }

            if (HasAllBaseImagesOutdated)
            {
                return Loc.Instance.StandbyBaseImageOutdated;
            }

            if (HasAllTemplatesOutdated)
            {
                return Loc.Instance.StandbyTemplatesOutdated;
            }

            if (_lastState is not null && !HasAnyCompatibleSealedTemplate)
            {
                return Loc.Instance.StandbyNoTemplates;
            }

            if (!WarmStandbyStatus.Enabled)
            {
                return Loc.Instance.StandbyDisabled;
            }

            if (WarmStandbyStatus.Ready)
            {
                return Loc.Instance.StandbyReady;
            }

            if (WarmStandbyStatus.IsPreparing)
            {
                return Loc.Instance.StandbyPreparing;
            }

            return !string.IsNullOrWhiteSpace(WarmStandbyStatus.LastError)
                ? Loc.Instance.StandbyFailed
                : Loc.Instance.StandbyStandingBy;
        }
    }

    public string StandbyTooltipText
    {
        get
        {
            if (!IsServiceConnected)
            {
                return Loc.Instance.StandbyOfflineTooltip;
            }

            if (IsHostEnvironmentDegraded)
            {
                if (IsHostRemediationInProgress)
                {
                    return Loc.Instance.StandbyEnvConfiguringTooltip;
                }

                return IsHostRebootPending
                    ? Loc.Instance.StandbyEnvRebootPendingTooltip
                    : Loc.Instance.StandbyEnvNotReadyTooltip;
            }

            if (TryResolveActiveOperation(out string activeTitle, out string activeSub, out _))
            {
                return string.IsNullOrWhiteSpace(activeSub) ? activeTitle : $"{activeTitle} ({activeSub})";
            }

            if (IsManualUpdateDownloadOrVerify && !IsStandbyDotWarn)
            {
                return Loc.FormatApp("Update.TooltipDownloadingFormat", PopoverUpdateVersionText, PopoverUpdateDownloadedText);
            }

            if (IsTopBarStatusUpdateReadyIcon)
            {
                return Loc.FormatApp("Update.TooltipReadyFormat", PopoverUpdateVersionText);
            }

            if (IsTopBarStatusIconDotBlue)
            {
                return Loc.FormatApp("Update.TooltipAvailableFormat", PopoverUpdateVersionText);
            }

            if (_lastState is not null && !HasBaseImageInstalled)
            {
                return Loc.Instance.StandbyNoBaseImage;
            }

            if (HasAllBaseImagesOutdated)
            {
                return Loc.Instance.StandbyBaseImageOutdatedTooltip;
            }

            if (HasAllTemplatesOutdated)
            {
                return Loc.Instance.StandbyTemplatesOutdatedTooltip;
            }

            if (_lastState is not null && !HasAnyCompatibleSealedTemplate)
            {
                return Loc.Instance.HomeNoTemplateOverlayDesc;
            }

            if (HasWarmStandbyFailure)
            {
                return Loc.Instance.StandbyFailedTooltip;
            }

            int runningCount = CountRunningUserSandboxes();
            string baseTooltip = !WarmStandbyStatus.Enabled
                ? Loc.Instance.StandbyDisabledTooltip
                : WarmStandbyStatus.Ready
                    ? Loc.Instance.StandbyReadyTooltip
                    : WarmStandbyStatus.IsPreparing
                        ? Loc.Instance.StandbyWarmingTooltip
                        : Loc.Instance.StandbyIdleTooltip;

            return runningCount > 0
                ? $"{baseTooltip} ({Loc.FormatApp("Standby.RunningCountFormat", runningCount)})"
                : baseTooltip;
        }
    }

    [RelayCommand]
    private void NavigateFromHomeOutdatedOverlay()
    {
        if (IsHostEnvironmentDegraded)
        {
            OpenEnvironmentSetup();
            return;
        }

        CurrentSection = HasAllBaseImagesOutdated || (_lastState is not null && !HasBaseImageInstalled)
            ? NavigationSection.BaseImages
            : NavigationSection.Templates;
    }

    [RelayCommand]
    private void OpenEnvironmentSetup()
    {
        IsStatusPopoverOpen = false;
        _onboardingDismissedThisSession = false;
        bool isEnvOnly = (_lastState?.Settings.OnboardingCompleted == true) || HasAnyCompatibleSealedTemplate;
        Onboarding.EnterEnvironmentSetup(
            isEnvironmentOnlyMode: isEnvOnly,
            report: _lastHostPrerequisites,
            remediationProgress: _lastHostRemediationProgress,
            isRemediationInProgress: IsHostRemediationInProgress);
        IsOnboardingActive = true;
    }

    private void DismissEnvironmentStepForSession()
    {
        _onboardingDismissedThisSession = true;
        IsOnboardingActive = false;
        CurrentSection = NavigationSection.Home;
    }

    [RelayCommand]
    private void ToggleStatusPopover()
    {
        IsStatusPopoverOpen = !IsStatusPopoverOpen;
    }

    [RelayCommand]
    private void CloseStatusPopover()
    {
        IsStatusPopoverOpen = false;
    }

    [RelayCommand]
    private void OpenActivityFromStatusPopover()
    {
        IsStatusPopoverOpen = false;
        CurrentSection = NavigationSection.Activity;
    }

    [RelayCommand]
    private void JumpToActiveSidebarOperation()
    {
        IsStatusPopoverOpen = false;

        if (IsHostEnvironmentDegraded)
        {
            OpenEnvironmentSetup();
            return;
        }

        if (TryResolveActiveOperation(out _, out _, out NavigationSection target))
        {
            if (target == NavigationSection.Home && IsHomeLaunching)
            {
                IsHomeLaunchBackgrounded = false;
            }

            CurrentSection = target;

            if (target == NavigationSection.Templates
                && !string.IsNullOrWhiteSpace(Library.ActiveSoftwareJobTemplateId))
            {
                OpenTemplateSoftwareModal(Library.ActiveSoftwareJobTemplateId, preferInventoryTab: false);
            }

            return;
        }

        if (IsServiceConnected && _lastState is not null)
        {
            if (!HasBaseImageInstalled || HasAllBaseImagesOutdated)
            {
                CurrentSection = NavigationSection.BaseImages;
            }
            else if (HasAllTemplatesOutdated || !HasAnyCompatibleSealedTemplate)
            {
                CurrentSection = NavigationSection.Templates;
            }
        }
    }

    [ObservableProperty]
    public partial bool IsBusy { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowAdminViewButton))]
    public partial bool HasAdminAccess { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowAdminViewButton))]
    public partial bool HasOtherUsersResources { get; set; }

    public bool ShowAdminViewButton => !HasAdminAccess && HasOtherUsersResources;

    partial void OnHasAdminAccessChanged(bool value)
    {
        Sandboxes.ShowAdminViewButton = ShowAdminViewButton;
        Activity.ClearServiceEntriesOnAccessChange();
    }

    partial void OnHasOtherUsersResourcesChanged(bool value)
    {
        Sandboxes.ShowAdminViewButton = ShowAdminViewButton;
    }

    public bool HasActiveBackgroundWork
    {
        get
        {
            if (_lastRunning.Count > 0
                || IsHomeLaunching
                || IsHostRemediationInProgress
                || Onboarding.IsRemediatingEnvironment
                || Onboarding.IsUpdateInProgress
                || Library.IsBuilding
                || Library.IsTemplateBuilding
                || Library.HasActiveSoftwareJob
                || Onboarding.IsBuilding
                || Onboarding.IsCreatingTemplate)
            {
                return true;
            }

            for (int i = 0; i < Sandboxes.Sandboxes.Count; i++)
            {
                if (Sandboxes.Sandboxes[i].IsBusy)
                {
                    return true;
                }
            }

            return false;
        }
    }

    internal void CloseIdleBackendConnections()
    {
        if (_backend is NamedPipeBackendClient pipeClient)
        {
            pipeClient.CloseIdleConnections();
        }
    }

    partial void OnIsOnboardingActiveChanged(bool value)
    {
        if (value)
        {
            IsStatusPopoverOpen = false;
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
            IsStatusPopoverOpen = false;
        }
    }

    partial void OnIsLaunchOptionsOpenChanged(bool value)
    {
        if (value)
        {
            IsStatusPopoverOpen = false;
        }
    }

    partial void OnIsTemplateSoftwareModalOpenChanged(bool value)
    {
        if (value)
        {
            IsStatusPopoverOpen = false;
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
            IsStatusPopoverOpen = false;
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
            template.Id);
        isEditorDesktopOpen = isMaintenanceOpen && _railController.GetTrackedWindowCount($"maint-{template.Id}") > 0;
        return true;
    }

    partial void OnIsCustomNetworkDialogOpenChanged(bool value)
    {
        if (value)
        {
            IsStatusPopoverOpen = false;
        }
    }

    partial void OnIsLicensesDialogOpenChanged(bool value)
    {
        if (value)
        {
            IsStatusPopoverOpen = false;
        }
    }

    partial void OnIsAgentSkillModalOpenChanged(bool value)
    {
        if (value)
        {
            IsStatusPopoverOpen = false;
        }
    }

    partial void OnCurrentSectionChanged(NavigationSection oldValue, NavigationSection newValue)
    {
        IsStatusPopoverOpen = false;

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
            Inspector.UpdateSandboxes(state, _lastRunning);
            Library.UpdateFromState(state, _lastRunning, _railController.GetTrackedWindowCount);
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
                Sandboxes.ShowAdminViewButton = ShowAdminViewButton;
            }

            NotifySidebarStatusChanged();
            return;
        }

        HasAdminAccess = response.HasAdminAccess;
        HasOtherUsersResources = response.HasOtherUsersResources;
        _hasOtherUsersRunningSandboxes = response.HasOtherUsersRunningSandboxes;
        _hasActiveTemplateMaintenance = response.HasActiveTemplateMaintenance;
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
        NotifyUnresponsiveGuestAgents(_lastRunning);

        var activeIds = new HashSet<string>(_lastRunning.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            RunningSandboxInfo running = _lastRunning[i];
            activeIds.Add(running.SandboxId);
            SyncRunningRailAppearanceIfChanged(running);
        }

        PruneStoppedRailAppearance(activeIds);

        _ = _railController.ReconcileRunningSandboxesAsync(activeIds, includeMaintenance: HasAdminAccess);

        if (response.State is SandvisorStateDocument state)
        {
            _lastState = state;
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
            Inspector.UpdateSandboxes(state, _lastRunning);
            Library.UpdateFromState(state, _lastRunning, _railController.GetTrackedWindowCount);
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
                && !HasAllTemplatesOutdated;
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
                _lastTemplateSoftwareJob = response.TemplateSoftwareJob;
                Library.SyncLiveBuildProgress(response.BuildProgress);
                Library.SyncExternalTemplateBuildProgress(response.TemplateBuildProgress, state);
                Library.SyncTemplateSoftwareJob(response.TemplateSoftwareJob);
                if (IsTemplateSoftwareModalOpen)
                {
                    bool editorDesktopOpen = TemplateSoftwareModal.CurrentTemplateId is string openTemplateId
                        && _railController.GetTrackedWindowCount($"maint-{openTemplateId}") > 0;
                    TemplateSoftwareModal.SyncFromState(
                        state,
                        _lastRunning,
                        response.TemplateSoftwareJob,
                        isEditorDesktopOpen: editorDesktopOpen);
                }

                if (IsTemplateEditPathModalOpen)
                {
                    bool editorDesktopOpen = TemplateEditPathModal.CurrentTemplateId is string editPathTemplateId
                        && _railController.GetTrackedWindowCount($"maint-{editPathTemplateId}") > 0;
                    TemplateEditPathModal.SyncFromState(
                        state,
                        _lastRunning,
                        response.TemplateSoftwareJob,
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

        if (IsSandboxesSelected && Sandboxes.SelectedSandboxItem is not null && Sandboxes.IsTabStatus)
        {
            await Sandboxes.RefreshSelectedTelemetryAsync(cancellationToken);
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

    public void NotifyStartupActivationArgs(IReadOnlyList<string> args)
    {
        if (ContainsSkipOnboardingActivationFlag(args))
        {
            _onboardingDismissedThisSession = true;
            IsOnboardingActive = false;
            return;
        }

        if (!IsOnboardingActive && ContainsUpdateActivationFlag(args))
        {
            _onboardingDismissedThisSession = true;
        }
    }

    public async Task HandleDroppedPathAsync(
        string path,
        string? targetSandboxId = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        await HandleDroppedPathsAsync([path], targetSandboxId, cancellationToken: cancellationToken);
    }

    internal const int MaxIntakePathCount = 64;
    private const int MaxIntakeScannedLines = 512;
    private const int MaxIntakeLineLength = 4096;

    internal static void ParseBoundedPathLines(string text, List<string> destination, HashSet<string>? seen = null)
    {
        int scannedLines = 0;
        foreach (ReadOnlySpan<char> rawLine in text.AsSpan().EnumerateLines())
        {
            if (++scannedLines > MaxIntakeScannedLines || destination.Count >= MaxIntakePathCount)
            {
                break;
            }

            ReadOnlySpan<char> trimmed = rawLine.Trim();
            if (trimmed.IsEmpty || trimmed.Length > MaxIntakeLineLength)
            {
                continue;
            }

            ReadOnlySpan<char> unquoted = trimmed.Trim('"').Trim();
            if (unquoted.IsEmpty)
            {
                continue;
            }

            string candidate = unquoted.ToString();
            if (seen is null || seen.Add(candidate))
            {
                destination.Add(candidate);
            }
        }
    }

    public async Task HandleDroppedPathsAsync(
        IReadOnlyList<string> paths,
        string? targetSandboxId = null,
        bool requireConfirmationDialog = false,
        CancellationToken cancellationToken = default)
    {
        await HandleDroppedPathsCoreAsync(
            paths,
            targetSandboxId,
            lifecycleOverride: null,
            deliveryModeOverride: null,
            requireConfirmationDialog,
            cancellationToken);
    }

    private async Task HandleDroppedPathsCoreAsync(
        IReadOnlyList<string> paths,
        string? targetSandboxId,
        LifecycleMode? lifecycleOverride,
        FileDeliveryMode? deliveryModeOverride,
        bool requireConfirmationDialog = false,
        CancellationToken cancellationToken = default)
    {
        if (paths is null || paths.Count == 0)
        {
            return;
        }

        bool isDirectRowDrop = !string.IsNullOrWhiteSpace(targetSandboxId);
        string? effectiveTargetId = targetSandboxId;
        if (string.IsNullOrWhiteSpace(effectiveTargetId)
            && !lifecycleOverride.HasValue
            && IsTargetExisting)
        {
            if (SelectedExistingSandbox is null)
            {
                ShowErrorDialog(Loc.Instance.HomeNoExistingSandboxes);
                return;
            }

            effectiveTargetId = SelectedExistingSandbox.Id;
        }

        // Direct row drops ALWAYS use safe Auto (never silently inheriting Home's Read-Write toggle).
        FileDeliveryMode effectiveDelivery = deliveryModeOverride
            ?? (isDirectRowDrop ? FileDeliveryMode.Auto : SelectedHomeFileDeliveryMode);

        List<string> normalizedPaths = new(paths.Count);
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        PathAnalysisResult? hostInstallWarning = null;

        for (int i = 0; i < paths.Count; i++)
        {
            string rawPath = paths[i];
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                continue;
            }

            PathAnalysisResult analysis;
            try
            {
                analysis = PathSafetyAnalyzer.Analyze(rawPath);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                AppDiagnostics.Warning("DropIntake", $"Rejected dropped path '{rawPath}': {ex.Message}", ex);
                if (_nativeNotifications is { IsMainWindowFocused: false })
                {
                    _nativeNotifications.Show(
                        Loc.Instance.NotifyFailedTitle,
                        ex.Message,
                        NativeNotificationSeverity.Error);
                }
                else
                {
                    ShowErrorDialog(ex.Message);
                }

                return;
            }

            if (seen.Add(analysis.NormalizedPath))
            {
                normalizedPaths.Add(analysis.NormalizedPath);
            }

            if (hostInstallWarning is null && analysis.RequiresHostInstallWarning)
            {
                hostInstallWarning = analysis;
            }
        }

        if (normalizedPaths.Count == 0)
        {
            return;
        }

        // Ironclad UI rule: Read-Write selected on Home ALWAYS opens LaunchOptionsDialog for explicit confirmation
        // and immediately resets Home's selector back to Auto so RW is strictly one-shot.
        // Clipboard pastes and plain-text drops ALSO open LaunchOptionsDialog so invisible or
        // guest-tainted clipboard content can never silently deliver host files into a sandbox.
        bool isOneShotReadWrite = !deliveryModeOverride.HasValue && effectiveDelivery == FileDeliveryMode.MapReadWrite;
        if (isOneShotReadWrite)
        {
            SelectedHomeFileDeliveryMode = FileDeliveryMode.Auto;
        }

        if (isOneShotReadWrite || requireConfirmationDialog)
        {
            OpenLaunchOptionsDialog(
                normalizedPaths,
                lifecycleOverride: lifecycleOverride,
                deliveryOverride: effectiveDelivery,
                initialExistingSandboxId: effectiveTargetId);
            return;
        }

        AppDiagnostics.Debug(
            "DropIntake",
            $"Accepted {normalizedPaths.Count} path(s) targetSandbox='{effectiveTargetId ?? "<new>"}' lifecycleOverride={lifecycleOverride?.ToString() ?? "<none>"} delivery={effectiveDelivery} hostInstallWarning={hostInstallWarning is not null}.");

        // Enforce F-05 host-installed warning for ALL entry points (Home drop well, Paste, Browse, Explorer context menu, AND existing sandbox rows).
        if (hostInstallWarning is not null)
        {
            PendingHostInstallWarningPath = normalizedPaths[0];
            PendingHostInstallWarningMessage = hostInstallWarning.WarningMessage;
            _pendingHostInstallAdditionalPaths = normalizedPaths.Count > 1
                ? normalizedPaths.GetRange(1, normalizedPaths.Count - 1)
                : [];
            _pendingHostInstallTargetSandboxId = effectiveTargetId;
            _pendingHostInstallLifecycleOverride = lifecycleOverride;
            _pendingHostInstallDeliveryOverride = effectiveDelivery;

            ShowDialog(new ModalDialogViewModel(
                kind: ModalDialogKind.HostInstalledWarning,
                title: Loc.Instance.DialogHostInstalledTitle,
                message: hostInstallWarning.WarningMessage ?? hostInstallWarning.NormalizedPath,
                primaryLabel: Loc.Instance.DialogHostInstalledUseInstaller,
                close: CloseDialog,
                isPrimaryDanger: false,
                secondaryLabel: Loc.Instance.DialogHostInstalledRunAnyway,
                cancelLabel: Loc.Instance.CommonCancel,
                onPrimaryAsync: () =>
                {
                    SwitchToPersistentInstaller();
                    return Task.CompletedTask;
                },
                onSecondaryAsync: ConfirmRunHostInstalledAsync,
                onCancel: ClearPendingHostInstallWarning));
            return;
        }

        await LaunchPathsCoreAsync(
            normalizedPaths,
            effectiveTargetId,
            forceHostInstalledRun: false,
            cancellationToken,
            lifecycleOverride: lifecycleOverride,
            deliveryMode: effectiveDelivery);
    }

    public async Task PastePathFromClipboardAsync(
        string? clipboardText,
        IReadOnlyList<string>? clipboardFiles = null,
        CancellationToken cancellationToken = default)
    {
        if (clipboardFiles is not null && clipboardFiles.Count > 0)
        {
            List<string> validFiles = [];
            for (int i = 0; i < clipboardFiles.Count && validFiles.Count < MaxIntakePathCount; i++)
            {
                if (!string.IsNullOrWhiteSpace(clipboardFiles[i]))
                {
                    validFiles.Add(clipboardFiles[i]);
                }
            }

            if (validFiles.Count > 0)
            {
                await HandleDroppedPathsAsync(
                    validFiles,
                    targetSandboxId: null,
                    requireConfirmationDialog: true,
                    cancellationToken: cancellationToken);
                return;
            }
        }

        if (!string.IsNullOrWhiteSpace(clipboardText))
        {
            List<string> parsedPaths = [];
            HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
            ParseBoundedPathLines(clipboardText, parsedPaths, seen);

            if (parsedPaths.Count > 0)
            {
                await HandleDroppedPathsAsync(
                    parsedPaths,
                    targetSandboxId: null,
                    requireConfirmationDialog: true,
                    cancellationToken: cancellationToken);
                return;
            }
        }

        ShowToast(Loc.Instance.HomePastePathTooltip, Loc.Instance.HomeClipboardEmpty, isError: true);
    }

    public async Task HandleStartupArgumentsAsync(
        IReadOnlyList<string> args,
        CancellationToken cancellationToken = default)
    {
        if (args.Count == 0)
        {
            return;
        }

        if (!TrayDaemonHost.TryExpandPathsFileArguments(args, out IReadOnlyList<string> expandedArgs, out string? pathsError))
        {
            ShowErrorDialog(pathsError ?? Loc.Instance.CommonError);
            return;
        }

        NotifyStartupActivationArgs(expandedArgs);

        for (int i = 0; i < expandedArgs.Count; i++)
        {
            if (string.Equals(expandedArgs[i], "--open-updates", StringComparison.OrdinalIgnoreCase))
            {
                await SyncInitialUpdateStatusAsync(cancellationToken);
                if (IsOnboardingActive)
                {
                    if (Onboarding.CurrentStep == OnboardingStep.UpdateCheck)
                    {
                        return;
                    }

                    if (Onboarding.IsBuilding || Onboarding.IsCreatingTemplate || Onboarding.IsRemediatingEnvironment)
                    {
                        return;
                    }

                    if (!Onboarding.IsEnvironmentOnlyMode
                        && Onboarding.CurrentStep != OnboardingStep.Ready
                        && _updateState.Phase is UpdatePhase.Available
                            or UpdatePhase.ReadyToRestart
                            or UpdatePhase.Downloading
                            or UpdatePhase.Verifying)
                    {
                        Onboarding.EnterUpdateCheck(_updateState);
                        return;
                    }

                    _onboardingDismissedThisSession = true;
                    IsOnboardingActive = false;
                }

                if (HasStatusPopoverUpdateCard)
                {
                    IsStatusPopoverOpen = true;
                }
                else
                {
                    if (Settings.HasSearchQuery)
                    {
                        Settings.ClearSearchCommand.Execute(null);
                    }

                    CurrentSection = NavigationSection.Settings;
                }

                return;
            }

            if (string.Equals(expandedArgs[i], "--apply-update", StringComparison.OrdinalIgnoreCase))
            {
                await SyncInitialUpdateStatusAsync(cancellationToken);
                if (IsOnboardingActive
                    && Onboarding.CurrentStep == OnboardingStep.UpdateCheck
                    && _updateState.Phase == UpdatePhase.ReadyToRestart)
                {
                    await Onboarding.StartOnboardingUpdateCommand.ExecuteAsync(null);
                    return;
                }

                await RequestRestartToUpdateAsync();
                return;
            }

            if (string.Equals(expandedArgs[i], "--choose", StringComparison.OrdinalIgnoreCase))
            {
                List<string> rawPaths = CollectChooseArguments(
                    expandedArgs,
                    ref i,
                    out LifecycleMode? chooseLifecycle,
                    out FileDeliveryMode? chooseDelivery);
                if (rawPaths.Count > 0)
                {
                    await EnqueueBatchedActivationAsync(
                        ActivationBatchKind.Choose,
                        rawPaths,
                        cancellationToken,
                        chooseLifecycle,
                        chooseDelivery);
                    return;
                }
            }

            if (string.Equals(expandedArgs[i], "--attach", StringComparison.OrdinalIgnoreCase) && i + 1 < expandedArgs.Count)
            {
                string sandboxId = expandedArgs[++i];
                await AttachToRunningSandboxAsync(sandboxId, cancellationToken);
                return;
            }

            if (string.Equals(expandedArgs[i], "--open-software-job", StringComparison.OrdinalIgnoreCase) && i + 1 < expandedArgs.Count)
            {
                string softwareJobTemplateId = expandedArgs[++i];
                CurrentSection = NavigationSection.Templates;
                OpenTemplateSoftwareModal(softwareJobTemplateId, preferInventoryTab: false, showCompletedJobSummary: true);
                return;
            }

            if (string.Equals(expandedArgs[i], "--maintenance-closed", StringComparison.OrdinalIgnoreCase) && i + 1 < expandedArgs.Count)
            {
                string maintenanceSandboxId = expandedArgs[++i];
                await HandleRailDisconnectedAsync(
                    maintenanceSandboxId,
                    disconnectReason: 1,
                    extendedDisconnectReason: 0,
                    fromBackgroundMaintenanceClose: true);
                return;
            }

            if (string.Equals(expandedArgs[i], "--run-ephemeral", StringComparison.OrdinalIgnoreCase))
            {
                List<string> rawPaths = CollectFollowingPaths(expandedArgs, ref i);
                if (rawPaths.Count > 0)
                {
                    await EnqueueBatchedActivationAsync(ActivationBatchKind.RunEphemeral, rawPaths, cancellationToken);
                    return;
                }
            }

            if (string.Equals(expandedArgs[i], "--run-persistent", StringComparison.OrdinalIgnoreCase))
            {
                List<string> rawPaths = CollectFollowingPaths(expandedArgs, ref i);
                if (rawPaths.Count > 0)
                {
                    await EnqueueBatchedActivationAsync(ActivationBatchKind.RunPersistent, rawPaths, cancellationToken);
                    return;
                }
            }

            if (string.Equals(expandedArgs[i], "--map-ro", StringComparison.OrdinalIgnoreCase))
            {
                List<string> rawPaths = CollectFollowingPaths(expandedArgs, ref i);
                if (rawPaths.Count > 0)
                {
                    await EnqueueBatchedActivationAsync(ActivationBatchKind.RunMapReadOnly, rawPaths, cancellationToken);
                    return;
                }
            }

            if (string.Equals(expandedArgs[i], "--copy-ephemeral", StringComparison.OrdinalIgnoreCase))
            {
                List<string> rawPaths = CollectFollowingPaths(expandedArgs, ref i);
                if (rawPaths.Count > 0)
                {
                    await EnqueueBatchedActivationAsync(ActivationBatchKind.RunCopyEphemeral, rawPaths, cancellationToken);
                    return;
                }
            }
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

        lock (_activationBatchSync)
        {
            _disposed = true;
            if (_pendingActivationBatch is { Sealed: false } pending)
            {
                pending.Sealed = true;
                pending.DelayCts.Cancel();
                pending.Completion.TrySetCanceled();
                _pendingActivationBatch = null;
            }
        }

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
        Settings.RequestOpenLicensesDialog -= OpenLicensesDialog;
        Settings.RequestOpenAgentSkillModal -= OpenAgentSkillModal;
        Settings.SandboxDefaultsChanged -= OnSettingsSandboxDefaultsChanged;
        Settings.SettingsPersisted -= OnSettingsPersisted;
        Settings.SettingsReverted -= OnSettingsReverted;
        Settings.RequestCheckForUpdates -= CheckForUpdatesAsync;
        Settings.RequestDownloadUpdate -= DownloadUpdateAsync;
        Settings.RequestCancelUpdateDownload -= CancelUpdateDownloadAsync;
        Settings.RequestSkipUpdate -= SkipUpdateVersionAsync;
        Settings.RequestRestartToUpdate -= RequestRestartToUpdateAsync;
        Settings.RequestOpenUpdateReleaseNotes -= OpenUpdateReleaseNotes;
        Settings.RequestOpenReleasesPage -= OpenReleasesPage;
        Settings.RequestUpdatePreferencesChanged -= UpdatePreferencesFromSettingsAsync;
        Library.ActivityStatusChanged -= OnChildActivityStatusChanged;
        Sandboxes.ActivityStatusChanged -= OnChildActivityStatusChanged;

        DisposeUpdateService();

        Onboarding.Dispose();
        Sandboxes.Dispose();
        Inspector.Dispose();
        Settings.Dispose();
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
    private void NavigateSandboxes()
    {
        CurrentSection = NavigationSection.Sandboxes;
        if (Sandboxes.SelectedSandboxItem is not null)
        {
            _ = Sandboxes.RefreshSelectedTelemetryAsync();
        }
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
        if (CurrentSection != NavigationSection.Inspector)
        {
            _suppressNextInspectorSectionRefresh = true;
            CurrentSection = NavigationSection.Inspector;
            _suppressNextInspectorSectionRefresh = false;
        }

        Inspector.SelectSandboxById(sandboxId);
    }

    private void OpenSandboxGeneralSettings(string sandboxId)
    {
        CurrentSection = NavigationSection.Sandboxes;
        Sandboxes.SelectSandboxGeneralTab(sandboxId);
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

    // ---------- Home Composer Commands ----------

    internal Task WaitForPendingHomePreferencesSaveAsync()
    {
        return Settings.WaitForPendingSaveAsync();
    }

    internal Task WaitForStartupContextMenuCheckAsync()
    {
        return _startupContextMenuCheckTask;
    }

    partial void OnTargetModeChanged(HomeTargetMode value)
    {
        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnSelectedExistingSandboxChanged(SandboxListItemViewModel? value)
    {
        if (!_isApplyingHomeSettingsFromState && IsTargetExisting)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnSelectedLifecycleModeChanged(LifecycleMode value)
    {
        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnSelectedNetworkModeChanged(NetworkIsolationMode value)
    {
        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnSelectedTemplateOptionChanged(TemplateOptionItem? value)
    {
        if (!_isApplyingHomeSettingsFromState && value is not null)
        {
            PersistHomePreferencesFromUserEdit(templateEdited: true);
        }
    }

    partial void OnSelectedHomeClipboardOptionChanged(ClipboardOptionItem? value)
    {
        if (!_isApplyingHomeSettingsFromState && value is not null)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnHomeGpuEnabledChanged(bool value)
    {
        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnSelectedHomeFileDeliveryOptionChanged(HomeFileDeliveryOptionItem? value)
    {
        if (_syncingHomeFileDeliveryOption || value is null)
        {
            return;
        }

        if (SelectedHomeFileDeliveryMode != value.Mode)
        {
            SelectedHomeFileDeliveryMode = value.Mode;
        }
    }

    partial void OnSelectedHomeFileDeliveryModeChanged(FileDeliveryMode value)
    {
        if (!_syncingHomeFileDeliveryOption && HomeFileDeliveryOptions is not null)
        {
            _syncingHomeFileDeliveryOption = true;
            try
            {
                for (int i = 0; i < HomeFileDeliveryOptions.Count; i++)
                {
                    if (HomeFileDeliveryOptions[i].Mode == value)
                    {
                        SelectedHomeFileDeliveryOption = HomeFileDeliveryOptions[i];
                        break;
                    }
                }
            }
            finally
            {
                _syncingHomeFileDeliveryOption = false;
            }
        }

        // MapReadWrite is strictly one-shot and never persisted into state.json.
        if (!_isApplyingHomeSettingsFromState && value != FileDeliveryMode.MapReadWrite)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    [RelayCommand]
    private void SetHomeDeliveryAuto() => SelectedHomeFileDeliveryMode = FileDeliveryMode.Auto;

    [RelayCommand]
    private void SetHomeDeliveryCopy() => SelectedHomeFileDeliveryMode = FileDeliveryMode.Copy;

    [RelayCommand]
    private void SetHomeDeliveryMapRo() => SelectedHomeFileDeliveryMode = FileDeliveryMode.MapReadOnly;

    [RelayCommand]
    private void SetHomeDeliveryMapRw() => SelectedHomeFileDeliveryMode = FileDeliveryMode.MapReadWrite;

    [RelayCommand]
    private void ContinueLaunchInBackground()
    {
        if (!IsHomeLaunching)
        {
            return;
        }

        IsHomeLaunchBackgrounded = true;
        NotifySidebarStatusChanged();
    }

    [RelayCommand]
    private async Task CancelHomeLaunchAsync()
    {
        string? opId = _activeLaunchOperationId;
        if (string.IsNullOrWhiteSpace(opId) || IsCancellingHomeLaunch)
        {
            return;
        }

        IsCancellingHomeLaunch = true;
        await CancelLaunchOperationByIdAsync(opId);
    }

    [RelayCommand]
    private Task CancelStatusPopoverTaskAsync() => CancelHomeLaunchAsync();

    public async Task CancelLaunchOperationByIdAsync(string operationId)
    {
        if (string.IsNullOrWhiteSpace(operationId))
        {
            return;
        }

        try
        {
            if (string.Equals(_activeLaunchOperationId, operationId, StringComparison.OrdinalIgnoreCase))
            {
                RunOnUiThread(() => IsCancellingHomeLaunch = true);
            }

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            _ = await _backend.CancelLaunchOperationAsync(operationId, cts.Token);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Launch", $"CancelLaunchOperation failed for '{operationId}': {ex.Message}", ex);
        }
    }

    [RelayCommand]
    private void SetTargetNew()
    {
        TargetMode = HomeTargetMode.NewSandbox;
    }

    [RelayCommand]
    private void SetTargetExisting()
    {
        if (!HasExistingSandboxes)
        {
            return;
        }

        bool prevApplying = _isApplyingHomeSettingsFromState;
        _isApplyingHomeSettingsFromState = true;
        try
        {
            if (SelectedExistingSandbox is null && ExistingSandboxes.Count > 0)
            {
                SelectedExistingSandbox = ExistingSandboxes[0];
            }

            TargetMode = HomeTargetMode.ExistingSandbox;
        }
        finally
        {
            _isApplyingHomeSettingsFromState = prevApplying;
        }

        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    [RelayCommand]
    private void SetLifecycleEphemeral()
    {
        SelectedLifecycleMode = LifecycleMode.Ephemeral;
    }

    [RelayCommand]
    private void SetLifecyclePersistent()
    {
        SelectedLifecycleMode = LifecycleMode.Persistent;
    }

    [RelayCommand]
    private void SetNetworkOffline()
    {
        SelectedNetworkMode = NetworkIsolationMode.AirGapped;
    }

    [RelayCommand]
    private void SetNetworkInternetOnly()
    {
        SelectedNetworkMode = NetworkIsolationMode.InternetOnly;
    }

    [RelayCommand]
    private async Task SetNetworkCustomAsync()
    {
        NetworkProfileConfig? initial = _customHomeNetworkConfig
            ?? (IsNetworkCustom ? new NetworkProfileConfig(SelectedNetworkMode) : null);
        await OpenCustomNetworkDialogAsync(initial, ApplyCustomHomeNetwork);
    }

    private Task OnSettingsRequestOpenCustomNetworkDialogAsync(NetworkProfileConfig? currentProfile)
    {
        return OpenCustomNetworkDialogAsync(currentProfile, Settings.ApplyDefaultCustomNetwork);
    }

    private Task OnSettingsRequestOpenTemplateCustomNetworkDialogAsync(NetworkProfileConfig? currentProfile)
    {
        return OpenCustomNetworkDialogAsync(currentProfile, Settings.ApplyTemplateCustomNetwork);
    }

    private async Task OpenCustomNetworkDialogAsync(
        NetworkProfileConfig? initialConfig,
        Action<NetworkProfileConfig> onApply)
    {
        IReadOnlyList<string> adapters = await EnumerateHostPhysicalAdaptersSafeAsync(CancellationToken.None);
        IReadOnlyList<HostVpnAdapterInfo> vpnAdapters = await EnumerateHostVpnAdaptersSafeAsync(CancellationToken.None);

        _customNetworkApplyCallback = onApply;
        CustomNetworkDialog.LoadFrom(initialConfig, adapters, vpnAdapters);
        IsCustomNetworkDialogOpen = true;
    }

    private async Task<IReadOnlyList<string>> EnumerateHostPhysicalAdaptersSafeAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse adapterResponse = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.EnumerateHostAdapters),
                cancellationToken);
            if (adapterResponse.Success && adapterResponse.HostNetworkAdapters is not null)
            {
                return adapterResponse.HostNetworkAdapters;
            }
        }
        catch (OperationCanceledException)
        {
            return [];
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Network", "Failed to enumerate host network adapters.", ex);
        }

        return [];
    }

    private async Task<IReadOnlyList<HostVpnAdapterInfo>> EnumerateHostVpnAdaptersSafeAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            return await _backend.EnumerateHostVpnAdaptersAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            return [];
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Network", "Failed to enumerate host VPN adapters.", ex);
            return [];
        }
    }

    private void OnCustomNetworkDialogApplied(NetworkProfileConfig config)
    {
        Action<NetworkProfileConfig>? callback = _customNetworkApplyCallback;
        _customNetworkApplyCallback = null;
        callback?.Invoke(config);
    }

    private void ApplyCustomHomeNetwork(NetworkProfileConfig config)
    {
        bool prevApplying = _isApplyingHomeSettingsFromState;
        _isApplyingHomeSettingsFromState = true;
        try
        {
            _customHomeNetworkConfig = config;
            SelectedNetworkMode = config.Mode;
        }
        finally
        {
            _isApplyingHomeSettingsFromState = prevApplying;
        }

        OnPropertyChanged(nameof(HomeCustomNetworkButtonLabel));
        OnPropertyChanged(nameof(HomeCustomNetworkButtonTooltip));
        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    private void CloseCustomNetworkDialog()
    {
        IsCustomNetworkDialogOpen = false;
    }

    [RelayCommand]
    private async Task ConfirmRunHostInstalledAsync()
    {
        string? pendingPath = PendingHostInstallWarningPath;
        IReadOnlyList<string> additionalPaths = _pendingHostInstallAdditionalPaths;
        string? targetSandboxId = _pendingHostInstallTargetSandboxId;
        LifecycleMode? lifecycleOverride = _pendingHostInstallLifecycleOverride;
        FileDeliveryMode? deliveryOverride = _pendingHostInstallDeliveryOverride;
        ClearPendingHostInstallWarning();
        CloseDialog();

        if (string.IsNullOrWhiteSpace(pendingPath))
        {
            return;
        }

        List<string> allPaths = new(1 + additionalPaths.Count) { pendingPath };
        for (int i = 0; i < additionalPaths.Count; i++)
        {
            allPaths.Add(additionalPaths[i]);
        }

        await LaunchPathsCoreAsync(
            allPaths,
            targetSandboxId,
            forceHostInstalledRun: true,
            CancellationToken.None,
            lifecycleOverride: lifecycleOverride,
            deliveryMode: deliveryOverride ?? FileDeliveryMode.Auto);
    }

    [RelayCommand]
    private void OpenSandboxRowInDetail(HomeSandboxRowViewModel? row)
    {
        if (row is null)
        {
            return;
        }

        Sandboxes.SelectSandboxById(row.SandboxId);
        CurrentSection = NavigationSection.Sandboxes;
    }

    [RelayCommand]
    private async Task LaunchSandboxRowAsync(HomeSandboxRowViewModel? row)
    {
        if (row is null || row.IsBusy || row.IsOutdated || row.IsHostEnvironmentBlocked || IsHostEnvironmentDegraded)
        {
            return;
        }

        EnterBusy();
        row.BusyAction = SandboxBusyAction.Starting;
        Sandboxes.SetSandboxBusy(row.SandboxId, SandboxBusyAction.Starting);
        try
        {
            DateTimeOffset launchStartedUtc = DateTimeOffset.UtcNow;
            var launchRequest = new LaunchSandboxRequest(
                TargetPath: null,
                Arguments: null,
                LifecycleMode: row.LifecycleMode,
                SandboxId: row.SandboxId,
                TemplateId: null,
                NetworkOverride: null);

            AppDiagnostics.Debug("Launch", $"Launching sandbox row '{row.SandboxId}' ({row.Name}).");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest));

            if (!response.Success || response.LaunchedSandbox is null)
            {
                AppDiagnostics.Warning("Launch", $"LaunchSandbox failed for '{row.SandboxId}': {response.ErrorMessage}");
                ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            RailLaunchReadinessResult attachResult = await AttachRailForLaunchedSandboxCoreAsync(
                response.LaunchedSandbox,
                ResolveRedirectionSettings(response.LaunchedSandbox),
                launchStartedUtc,
                CancellationToken.None);

            if (attachResult.IsReady)
            {
                ShowToast(response.LaunchedSandbox.Name, SandvisorLocalizer.Format("Home.LaunchedStatus", response.LaunchedSandbox.Name));
            }

            if (!string.IsNullOrWhiteSpace(response.WarningMessage))
            {
                ShowToast(Loc.Instance.NetworkVpnWarningTitle, response.WarningMessage, ToastSeverity.Warning);
            }

            await RefreshStateAsync();
        }
        finally
        {
            row.BusyAction = SandboxBusyAction.None;
            Sandboxes.SetSandboxBusy(row.SandboxId, SandboxBusyAction.None);
            ExitBusy();
        }
    }

    [RelayCommand]
    private async Task StopSandboxRowAsync(HomeSandboxRowViewModel? row)
    {
        if (row is null || row.IsBusy)
        {
            return;
        }

        EnterBusy();
        row.BusyAction = SandboxBusyAction.Stopping;
        Sandboxes.SetSandboxBusy(row.SandboxId, SandboxBusyAction.Stopping);
        try
        {
            AppDiagnostics.Info("SandboxStop", $"Stopping sandbox '{row.SandboxId}' ({row.Name}).");
            await _railController.DisconnectSandboxAsync(row.SandboxId);
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.StopSandbox, SandboxId: row.SandboxId));

            if (!response.Success)
            {
                AppDiagnostics.Warning("SandboxStop", $"StopSandbox failed for '{row.SandboxId}': {response.ErrorMessage}");
                ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            ShowToast(Loc.Instance.SandboxesStop, Loc.FormatApp("Sandboxes.StoppedStatus", row.Name));
            await RefreshStateAsync();
        }
        finally
        {
            row.BusyAction = SandboxBusyAction.None;
            Sandboxes.SetSandboxBusy(row.SandboxId, SandboxBusyAction.None);
            ExitBusy();
        }
    }

    [RelayCommand]
    private void RequestDeleteHomeSandbox(HomeSandboxRowViewModel? row)
    {
        if (row is null || row.IsBusy)
        {
            return;
        }

        Sandboxes.RequestDeleteSandboxById(row.SandboxId, row.Name);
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

    private async Task LaunchPathsCoreAsync(
        List<string> normalizedPaths,
        string? targetSandboxId,
        bool forceHostInstalledRun,
        CancellationToken cancellationToken,
        LifecycleMode? lifecycleOverride = null,
        FileDeliveryMode deliveryMode = FileDeliveryMode.Auto,
        IReadOnlyList<TargetDeliveryEntry>? targetDeliveries = null,
        bool allowRestartForPlan9 = false,
        bool discardSavedStateForPlan9 = false,
        string? templateIdOverride = null,
        NetworkIsolationMode? networkModeOverride = null,
        NetworkProfileConfig? customNetworkOverride = null)
    {
        if (normalizedPaths.Count == 0)
        {
            return;
        }

        if (IsHostEnvironmentDegraded)
        {
            OpenEnvironmentSetup();
            return;
        }

        bool hasTargetSandbox = !string.IsNullOrWhiteSpace(targetSandboxId);
        bool hasFilesToCopy = false;
        bool hasDirectoriesToShare = false;

        if (targetDeliveries is { Count: > 0 })
        {
            for (int i = 0; i < targetDeliveries.Count; i++)
            {
                bool isDir = Directory.Exists(targetDeliveries[i].HostPath);
                FileDeliveryMode itemMode = targetDeliveries[i].DeliveryMode == FileDeliveryMode.Auto
                    ? (isDir ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.Copy)
                    : targetDeliveries[i].DeliveryMode;
                if (itemMode == FileDeliveryMode.Copy)
                {
                    hasFilesToCopy = true;
                }
                else
                {
                    hasDirectoriesToShare = true;
                }
            }
        }
        else
        {
            for (int i = 0; i < normalizedPaths.Count; i++)
            {
                bool isDir = Directory.Exists(normalizedPaths[i]);
                FileDeliveryMode itemMode = deliveryMode == FileDeliveryMode.Auto
                    ? (isDir ? FileDeliveryMode.MapReadOnly : FileDeliveryMode.Copy)
                    : deliveryMode;
                if (itemMode == FileDeliveryMode.Copy)
                {
                    hasFilesToCopy = true;
                }
                else
                {
                    hasDirectoriesToShare = true;
                }
            }
        }

        NetworkIsolationMode effectiveNewNetworkMode = networkModeOverride ?? SelectedNetworkMode;
        bool isTargetAlreadyRunning = hasTargetSandbox && IsSandboxCurrentlyRunning(targetSandboxId!);
        bool isVpnNetwork = !isTargetAlreadyRunning
            && (hasTargetSandbox
                ? ResolveNetworkModeForSandbox(targetSandboxId!) == NetworkIsolationMode.VpnTunnel
                : effectiveNewNetworkMode == NetworkIsolationMode.VpnTunnel);

        string operationId = Guid.NewGuid().ToString("N");
        Interlocked.Increment(ref _activeLaunchCount);
        bool ownsHomeLaunchCard = Interlocked.CompareExchange(
            ref _homeLaunchCardOwnerOperationId,
            operationId,
            null) is null;
        if (ownsHomeLaunchCard)
        {
            _activeLaunchOperationId = operationId;
        }

        EnterBusy();
        if (hasTargetSandbox)
        {
            Sandboxes.SetSandboxBusy(targetSandboxId!, SandboxBusyAction.Starting);
        }

        if (ownsHomeLaunchCard)
        {
            BeginHomeLaunchProgress(hasFilesToCopy, isTargetAlreadyRunning, isCancellable: hasFilesToCopy);
        }
        string targetDisplayLabel = FormatLaunchTargetDisplayLabel(normalizedPaths);
        string launchToastTag = $"launch-{Interlocked.Increment(ref _launchNotificationCounter)}";
        using var launchProgressToast = new NativeLaunchProgressSession(
            _nativeNotifications,
            launchToastTag,
            LaunchToastGroup,
            targetDisplayLabel,
            hasFilesToCopy,
            isVpnNetwork,
            isTargetAlreadyRunning,
            cancelOperationId: hasFilesToCopy ? operationId : null);

        try
        {
            LifecycleMode lifecycle = lifecycleOverride
                ?? (hasTargetSandbox
                    ? ResolveLifecycleForSandbox(targetSandboxId!)
                    : SelectedLifecycleMode);

            bool effectiveIsCustomNet = effectiveNewNetworkMode is NetworkIsolationMode.StandardNat
                or NetworkIsolationMode.Transparent
                or NetworkIsolationMode.VpnTunnel;
            NetworkProfileConfig? customNet = !hasTargetSandbox && effectiveIsCustomNet
                ? (customNetworkOverride ?? _customHomeNetworkConfig ?? new NetworkProfileConfig(effectiveNewNetworkMode))
                : null;

            IReadOnlyList<string>? additionalTargetPaths = normalizedPaths.Count > 1
                ? normalizedPaths.Skip(1).ToList()
                : null;

            ClipboardMode? clipboardOverride = hasTargetSandbox
                ? null
                : SelectedHomeClipboardOption?.Value;
            bool? behaviorMonitoringOverride = hasTargetSandbox
                ? null
                : HomeBehaviorMonitoringEnabled;
            GpuMode? gpuModeOverride = hasTargetSandbox
                ? null
                : (HomeGpuEnabled ? GpuMode.Default : GpuMode.Disabled);

            var launchRequest = new LaunchSandboxRequest(
                TargetPath: normalizedPaths[0],
                Arguments: null,
                LifecycleMode: lifecycle,
                SandboxId: hasTargetSandbox ? targetSandboxId : null,
                TemplateId: hasTargetSandbox ? null : (templateIdOverride ?? SelectedTemplateId),
                NetworkOverride: hasTargetSandbox ? null : effectiveNewNetworkMode,
                ForceHostInstalledRun: forceHostInstalledRun,
                CustomNetworkProfile: customNet,
                AdditionalTargetPaths: additionalTargetPaths,
                ClipboardOverride: clipboardOverride,
                BehaviorMonitoringOverride: behaviorMonitoringOverride,
                GpuModeOverride: gpuModeOverride,
                DeliveryMode: deliveryMode,
                TargetEntries: targetDeliveries,
                RestartForPlan9IfNeeded: allowRestartForPlan9 || discardSavedStateForPlan9,
                OperationId: operationId);

            AppDiagnostics.Debug(
                "Launch",
                $"Launching {normalizedPaths.Count} path(s) target='{hasTargetSandbox}' sandboxId='{targetSandboxId ?? "<new>"}' lifecycle={lifecycle} delivery={deliveryMode}.");

            launchProgressToast.Start();

            DateTimeOffset launchStartedUtc = DateTimeOffset.UtcNow;
            IpcResponse response;
            // Poll launch phase AND live copy progress even when targeting an already-running sandbox!
            if (hasFilesToCopy || isVpnNetwork)
            {
                using var phaseCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                Task phaseMonitorTask = MonitorLaunchPhaseAsync(
                    operationId,
                    hasFilesToCopy,
                    isVpnNetwork,
                    ownsHomeLaunchCard,
                    launchProgressToast,
                    phaseCts.Token);
                try
                {
                    response = await _backend.SendAsync(
                        new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest),
                        cancellationToken);
                }
                finally
                {
                    await phaseCts.CancelAsync();
                    try
                    {
                        await phaseMonitorTask;
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }
            }
            else
            {
                response = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest),
                    cancellationToken);
            }

            if (!response.Success || response.LaunchedSandbox is null)
            {
                if (string.Equals(response.ErrorCode, IpcErrorCodes.OperationCanceled, StringComparison.OrdinalIgnoreCase))
                {
                    launchProgressToast.Cancel();
                    ShowToast(Loc.Instance.NotifyStartingTitle, Loc.Instance.HomeCopyCancelledToast);
                    return;
                }

                if (string.Equals(response.ErrorCode, IpcErrorCodes.Plan9RestartRequired, StringComparison.OrdinalIgnoreCase)
                    && hasTargetSandbox)
                {
                    launchProgressToast.Cancel();
                    ShowPlan9RestartChoiceDialog(
                        response.ErrorMessage ?? Loc.Instance.LaunchOptionsPlan9RestartNotice,
                        normalizedPaths,
                        targetSandboxId!,
                        forceHostInstalledRun,
                        lifecycleOverride,
                        deliveryMode,
                        targetDeliveries,
                        isSavedStateConflict: false);
                    return;
                }

                if (string.Equals(response.ErrorCode, IpcErrorCodes.SavedStateBlocksPlan9, StringComparison.OrdinalIgnoreCase)
                    && hasTargetSandbox)
                {
                    launchProgressToast.Cancel();
                    ShowPlan9RestartChoiceDialog(
                        response.ErrorMessage ?? Loc.Instance.LaunchOptionsSavedStateMapNotice,
                        normalizedPaths,
                        targetSandboxId!,
                        forceHostInstalledRun,
                        lifecycleOverride,
                        deliveryMode,
                        targetDeliveries,
                        isSavedStateConflict: true);
                    return;
                }

                string errorMessage = response.ErrorMessage ?? Loc.Instance.CommonError;
                AppDiagnostics.Warning("Launch", $"LaunchSandbox failed for '{normalizedPaths[0]}': {response.ErrorMessage}");
                if (_nativeNotifications is { IsMainWindowFocused: false })
                {
                    launchProgressToast.Fail(errorMessage);
                }
                else
                {
                    launchProgressToast.Cancel();
                    ShowErrorDialog(errorMessage);
                }

                return;
            }

            bool effectiveVpnNetwork = isVpnNetwork
                || (!isTargetAlreadyRunning && response.LaunchedSandbox.NetworkMode == NetworkIsolationMode.VpnTunnel);
            if (ownsHomeLaunchCard)
            {
                AdvanceHomeLaunchToAttaching(hasFilesToCopy, hasDirectoriesToShare, effectiveVpnNetwork);
            }

            launchProgressToast.AdvanceToLaunching();

            DeviceRedirectionSettings redirection = response.LaunchedSandbox.EffectiveRedirection
                ?? (!hasTargetSandbox && clipboardOverride.HasValue
                    ? new DeviceRedirectionSettings(Clipboard: clipboardOverride.Value)
                    : ResolveRedirectionSettings(response.LaunchedSandbox));

            bool wasMainWindowFocusedBeforeAttach = _nativeNotifications is { IsMainWindowFocused: true };
            RailLaunchReadinessResult attachResult = await AttachRailForLaunchedSandboxCoreAsync(
                response.LaunchedSandbox,
                redirection,
                launchStartedUtc,
                cancellationToken,
                launchProgressToast);

            if (attachResult.IsReady)
            {
                if (ownsHomeLaunchCard)
                {
                    CompleteHomeLaunchSteps();
                }

                bool isMainWindowFocusedNow = _nativeNotifications is not { IsMainWindowFocused: false };
                bool hasShownProgressToast = launchProgressToast.HasShownProgressToast;
                bool isThisSandboxFocused = false;
                if (!isMainWindowFocusedNow && !hasShownProgressToast && wasMainWindowFocusedBeforeAttach)
                {
                    isThisSandboxFocused = await RailLaunchReadinessWaiter.WaitForSandboxFocusSettleAsync(
                        _nativeNotifications,
                        response.LaunchedSandbox.SandboxId,
                        allowSettleDelay: attachResult.Kind == RailLaunchReadinessKind.WindowReady,
                        settleTimeout: RailFocusSettleTimeout,
                        cancellationToken: cancellationToken);
                    isMainWindowFocusedNow = _nativeNotifications is not { IsMainWindowFocused: false };
                    if (!isThisSandboxFocused && !isMainWindowFocusedNow)
                    {
                        isThisSandboxFocused = _nativeNotifications?.IsRailWindowFocusedForSandbox(
                            response.LaunchedSandbox.SandboxId) == true;
                    }
                }
                bool hasWarning = !string.IsNullOrWhiteSpace(response.WarningMessage);
                bool isForegroundLaunchTakenByRail = !hasShownProgressToast
                    && wasMainWindowFocusedBeforeAttach
                    && isThisSandboxFocused;

                if (isMainWindowFocusedNow || isForegroundLaunchTakenByRail)
                {
                    launchProgressToast.Cancel();
                    ShowToast(
                        response.LaunchedSandbox.Name,
                        SandvisorLocalizer.Format("Home.LaunchedStatus", response.LaunchedSandbox.Name));
                    if (hasWarning)
                    {
                        ShowToast(Loc.Instance.NetworkVpnWarningTitle, response.WarningMessage!, ToastSeverity.Warning);
                    }
                }
                else
                {
                    // Whenever a native progress toast was shown (or a foreground launch lost focus to another
                    // app/sandbox), transition it in-place to the standard short "Started in sandbox" toast.
                    launchProgressToast.Complete(
                        response.LaunchedSandbox.SandboxId,
                        response.WarningMessage);
                }

                if (ownsHomeLaunchCard
                    && isMainWindowFocusedNow
                    && HomeLaunchResetDelayMs > 0
                    && !cancellationToken.IsCancellationRequested)
                {
                    try
                    {
                        await Task.Delay(HomeLaunchResetDelayMs, cancellationToken);
                    }
                    catch (OperationCanceledException)
                    {
                    }
                }
            }

            if (!cancellationToken.IsCancellationRequested)
            {
                await RefreshStateAsync(cancellationToken);
            }
        }
        finally
        {
            if (string.Equals(_activeLaunchOperationId, operationId, StringComparison.Ordinal))
            {
                _activeLaunchOperationId = null;
            }

            Interlocked.Decrement(ref _activeLaunchCount);

            if (ownsHomeLaunchCard)
            {
                Interlocked.CompareExchange(ref _homeLaunchCardOwnerOperationId, null, operationId);
                EndHomeLaunchProgress();
            }

            if (hasTargetSandbox)
            {
                Sandboxes.SetSandboxBusy(targetSandboxId!, SandboxBusyAction.None);
            }

            ExitBusy();
        }
    }

    private void ShowPlan9RestartChoiceDialog(
        string message,
        List<string> normalizedPaths,
        string targetSandboxId,
        bool forceHostInstalledRun,
        LifecycleMode? lifecycleOverride,
        FileDeliveryMode deliveryMode,
        IReadOnlyList<TargetDeliveryEntry>? targetDeliveries,
        bool isSavedStateConflict)
    {
        ShowDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: isSavedStateConflict
                ? Loc.Instance.HomeSavedStatePlan9Title
                : Loc.Instance.HomePlan9RestartTitle,
            message: message,
            primaryLabel: isSavedStateConflict
                ? Loc.Instance.HomeSavedStatePlan9StartFreshAction
                : Loc.Instance.HomePlan9RestartAction,
            close: CloseDialog,
            isPrimaryDanger: true,
            secondaryLabel: Loc.Instance.HomePlan9SwitchToCopyAction,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: () => LaunchPathsCoreAsync(
                normalizedPaths,
                targetSandboxId,
                forceHostInstalledRun,
                CancellationToken.None,
                lifecycleOverride: lifecycleOverride,
                deliveryMode: deliveryMode,
                targetDeliveries: targetDeliveries,
                allowRestartForPlan9: !isSavedStateConflict,
                discardSavedStateForPlan9: isSavedStateConflict),
            onSecondaryAsync: () => LaunchPathsCoreAsync(
                normalizedPaths,
                targetSandboxId,
                forceHostInstalledRun,
                CancellationToken.None,
                lifecycleOverride: lifecycleOverride,
                deliveryMode: FileDeliveryMode.Copy,
                targetDeliveries: null)));
    }

    private void EnterBusy()
    {
        if (Interlocked.Increment(ref _busyDepth) == 1)
        {
            RunOnUiThread(() => IsBusy = true);
        }
    }

    private void ExitBusy()
    {
        if (Interlocked.Decrement(ref _busyDepth) <= 0)
        {
            Interlocked.Exchange(ref _busyDepth, 0);
            RunOnUiThread(() => IsBusy = false);
        }
    }

    private void BeginHomeLaunchProgress(
        bool hasFilesToCopy = false,
        bool isTargetAlreadyRunning = false,
        bool isCancellable = false)
    {
        RunOnUiThread(() =>
        {
            HomeLaunchSteps.Clear();
            if (isTargetAlreadyRunning && hasFilesToCopy)
            {
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepPreparing", isCompleted: true));
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepCopying", isCompleted: false));
            }
            else
            {
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepPreparing", isCompleted: false));
            }

            IsHomeLaunchBackgrounded = false;
            _allowHomeCopyProgressUpdates = hasFilesToCopy;
            ClearHomeCopyProgressOnUiThread(clearCancellable: false, closeCopyPhase: false);
            IsCancellingHomeLaunch = false;
            HasCancellableLaunchOperation = isCancellable;
            IsHomeLaunching = true;
            NotifySidebarStatusChanged();
        });
    }

    private void ClearHomeCopyProgress(bool clearCancellable = false, bool closeCopyPhase = false)
    {
        RunOnUiThread(() =>
        {
            ClearHomeCopyProgressOnUiThread(clearCancellable, closeCopyPhase);
        });
    }

    private void ClearHomeCopyProgressOnUiThread(bool clearCancellable, bool closeCopyPhase)
    {
        if (closeCopyPhase)
        {
            _allowHomeCopyProgressUpdates = false;
        }

        IsHomeCopyProgressActive = false;
        IsHomeCopyIndeterminate = false;
        HomeCopyProgressPercent = 0;
        HomeCopyProgressSummaryText = string.Empty;
        HomeCopyProgressCompactSummaryText = string.Empty;

        if (clearCancellable)
        {
            IsCancellingHomeLaunch = false;
            HasCancellableLaunchOperation = false;
        }
    }

    private void AdvanceHomeLaunchToCopying()
    {
        RunOnUiThread(() =>
        {
            if (!IsHomeLaunching)
            {
                return;
            }

            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                if (string.Equals(HomeLaunchSteps[i].MessageKey, "Home.LaunchStepCopying", StringComparison.Ordinal))
                {
                    return;
                }
            }

            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                HomeLaunchSteps[i].IsCompleted = true;
            }

            HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepCopying", isCompleted: false));
        });
    }

    private void AdvanceHomeLaunchToConfiguringVpn()
    {
        RunOnUiThread(() =>
        {
            if (!IsHomeLaunching)
            {
                return;
            }

            ClearHomeCopyProgressOnUiThread(clearCancellable: false, closeCopyPhase: false);

            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                if (string.Equals(HomeLaunchSteps[i].MessageKey, "Home.LaunchStepVpn", StringComparison.Ordinal))
                {
                    return;
                }
            }

            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                HomeLaunchSteps[i].IsCompleted = true;
            }

            HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepVpn", isCompleted: false));
        });
    }

    private void AdvanceHomeLaunchToAttaching(
        bool hasFilesToCopy = false,
        bool hasDirectoriesToShare = true,
        bool isVpnNetwork = false)
    {
        RunOnUiThread(() =>
        {
            ClearHomeCopyProgressOnUiThread(clearCancellable: true, closeCopyPhase: true);

            bool hasCopyStep = false;
            bool hasVpnStep = false;
            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                HomeLaunchSteps[i].IsCompleted = true;
                if (string.Equals(HomeLaunchSteps[i].MessageKey, "Home.LaunchStepCopying", StringComparison.Ordinal))
                {
                    hasCopyStep = true;
                }
                else if (string.Equals(HomeLaunchSteps[i].MessageKey, "Home.LaunchStepVpn", StringComparison.Ordinal))
                {
                    hasVpnStep = true;
                }
            }

            if (hasFilesToCopy && !hasCopyStep)
            {
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepCopying", isCompleted: true));
            }

            if (isVpnNetwork && !hasVpnStep)
            {
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepVpn", isCompleted: true));
            }

            if (hasDirectoriesToShare || !hasFilesToCopy)
            {
                HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepSharing", isCompleted: true));
            }

            HomeLaunchSteps.Add(new HomeLaunchStepItem("Home.LaunchStepLaunching", isCompleted: false));
        });
    }

    private bool IsSandboxCurrentlyRunning(string sandboxId)
    {
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            if (string.Equals(_lastRunning[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private async Task MonitorLaunchPhaseAsync(
        string operationId,
        bool hasFilesToCopy,
        bool isVpnNetwork,
        bool ownsHomeLaunchCard,
        NativeLaunchProgressSession launchProgressToast,
        CancellationToken cancellationToken)
    {
        long lastSampleTimestamp = 0;
        long lastSampleBytes = 0;
        bool hasCopySample = false;
        bool hadActiveCopyProgress = false;
        double? lastSpeedBps = null;

        try
        {
            while (!cancellationToken.IsCancellationRequested)
            {
                await Task.Delay(250, cancellationToken);
                IpcResponse status = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetStatus),
                    cancellationToken);

                if (!status.Success)
                {
                    continue;
                }

                CopyProgressInfo? matchedCopy = null;
                if (hasFilesToCopy && status.ActiveCopyOperations is { Count: > 0 } ops)
                {
                    for (int i = 0; i < ops.Count; i++)
                    {
                        if (string.Equals(ops[i].OperationId, operationId, StringComparison.OrdinalIgnoreCase)
                            && !ops[i].IsCompleted
                            && !ops[i].IsCanceled)
                        {
                            matchedCopy = ops[i];
                            break;
                        }
                    }
                }

                if (matchedCopy is not null)
                {
                    if (ownsHomeLaunchCard)
                    {
                        AdvanceHomeLaunchToCopying();
                    }

                    long now = Stopwatch.GetTimestamp();
                    if (!hasCopySample)
                    {
                        hasCopySample = true;
                        lastSampleTimestamp = now;
                        lastSampleBytes = matchedCopy.BytesCopied;
                        lastSpeedBps = null;
                    }
                    else
                    {
                        double elapsedSeconds = Stopwatch.GetElapsedTime(lastSampleTimestamp, now).TotalSeconds;
                        if (elapsedSeconds >= 0.4 && matchedCopy.BytesCopied > lastSampleBytes)
                        {
                            lastSpeedBps = (matchedCopy.BytesCopied - lastSampleBytes) / elapsedSeconds;
                            lastSampleTimestamp = now;
                            lastSampleBytes = matchedCopy.BytesCopied;
                        }
                        else if (elapsedSeconds >= 2.0 && matchedCopy.BytesCopied <= lastSampleBytes)
                        {
                            lastSpeedBps = null;
                        }
                    }

                    bool indeterminate = CopyProgressFormatter.IsIndeterminate(matchedCopy);
                    double percent = CopyProgressFormatter.ComputePercent(matchedCopy);
                    string summary = CopyProgressFormatter.FormatStatusSummary(matchedCopy, lastSpeedBps);
                    string compactSummary = CopyProgressFormatter.FormatCompactSummary(matchedCopy);

                    hadActiveCopyProgress = true;
                    if (ownsHomeLaunchCard)
                    {
                        RunOnUiThread(() =>
                        {
                            if (!IsHomeLaunching
                                || !_allowHomeCopyProgressUpdates
                                || cancellationToken.IsCancellationRequested)
                            {
                                return;
                            }

                            IsHomeCopyProgressActive = true;
                            IsHomeCopyIndeterminate = indeterminate;
                            HomeCopyProgressPercent = percent;
                            HomeCopyProgressSummaryText = summary;
                            HomeCopyProgressCompactSummaryText = compactSummary;
                        });
                    }

                    launchProgressToast.UpdateCopyProgress(percent, summary, indeterminate);
                    continue;
                }

                if (hadActiveCopyProgress)
                {
                    hadActiveCopyProgress = false;
                    hasCopySample = false;
                    lastSpeedBps = null;
                    if (ownsHomeLaunchCard)
                    {
                        ClearHomeCopyProgress(clearCancellable: false, closeCopyPhase: false);
                    }
                }

                if (string.IsNullOrWhiteSpace(status.ActiveLaunchPhase))
                {
                    continue;
                }

                if (hasFilesToCopy && string.Equals(status.ActiveLaunchPhase, "Copying", StringComparison.OrdinalIgnoreCase))
                {
                    if (ownsHomeLaunchCard)
                    {
                        AdvanceHomeLaunchToCopying();
                    }

                    launchProgressToast.AdvanceToCopying();
                }
                else if ((isVpnNetwork || Volatile.Read(ref _activeLaunchCount) <= 1)
                    && string.Equals(status.ActiveLaunchPhase, "ConfiguringVpn", StringComparison.OrdinalIgnoreCase))
                {
                    if (ownsHomeLaunchCard)
                    {
                        AdvanceHomeLaunchToConfiguringVpn();
                    }

                    launchProgressToast.AdvanceToConfiguringVpn();
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is IOException or InvalidOperationException or TimeoutException)
        {
            AppDiagnostics.Debug("Launch", $"Launch phase monitor stopped: {ex.Message}");
        }
    }

    private void CompleteHomeLaunchSteps()
    {
        RunOnUiThread(() =>
        {
            ClearHomeCopyProgressOnUiThread(clearCancellable: true, closeCopyPhase: true);
            for (int i = 0; i < HomeLaunchSteps.Count; i++)
            {
                HomeLaunchSteps[i].IsCompleted = true;
            }
        });
    }

    private void EndHomeLaunchProgress()
    {
        RunOnUiThread(() =>
        {
            IsHomeLaunching = false;
            IsHomeLaunchBackgrounded = false;
            ClearHomeCopyProgressOnUiThread(clearCancellable: true, closeCopyPhase: true);
            HomeLaunchSteps.Clear();
            NotifySidebarStatusChanged();
        });
    }

    private async Task AttachToRunningSandboxAsync(string sandboxId, CancellationToken cancellationToken)
    {
        await RefreshStateAsync(cancellationToken);

        RunningSandboxInfo? target = FindRunningSandboxById(sandboxId);
        if (target is null
            && IsServiceConnected
            && !HasAdminAccess
            && ((sandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase) && _hasActiveTemplateMaintenance)
                || _hasOtherUsersRunningSandboxes))
        {
            bool granted = await _backend.RequestAdminSessionAsync(cancellationToken);
            if (!granted)
            {
                ShowToast(
                    Loc.Instance.CommonError,
                    SandvisorLocalizer.Get("ServiceErr.ElevationRequired"),
                    ToastSeverity.Warning);
                return;
            }

            await RefreshStateAsync(cancellationToken);
            target = FindRunningSandboxById(sandboxId);
        }

        if (target is null)
        {
            ShowToast(
                Loc.Instance.CommonError,
                SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", sandboxId),
                ToastSeverity.Warning);
            return;
        }

        bool attached = await AttachRailForLaunchedSandboxAsync(
            target,
            ResolveRedirectionSettings(target),
            cancellationToken);
        if (attached)
        {
            ShowToast(target.Name, SandvisorLocalizer.Format("Home.LaunchedStatus", target.Name));
        }
    }

    private RunningSandboxInfo? FindRunningSandboxById(string sandboxId)
    {
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            if (string.Equals(_lastRunning[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return _lastRunning[i];
            }
        }

        return null;
    }

    private async Task<bool> AttachRailForLaunchedSandboxAsync(
        RunningSandboxInfo launched,
        DeviceRedirectionSettings redirection,
        CancellationToken cancellationToken)
    {
        RailLaunchReadinessResult result = await AttachRailForLaunchedSandboxCoreAsync(
            launched,
            redirection,
            DateTimeOffset.UtcNow,
            cancellationToken);
        return result.IsReady;
    }

    private async Task<RailLaunchReadinessResult> AttachRailForLaunchedSandboxCoreAsync(
        RunningSandboxInfo launched,
        DeviceRedirectionSettings redirection,
        DateTimeOffset launchStartedUtc,
        CancellationToken cancellationToken,
        NativeLaunchProgressSession? progressSession = null)
    {
        if (launched.LocalRdpTunnelPort <= 0)
        {
            return new RailLaunchReadinessResult(RailLaunchReadinessKind.WindowlessReady);
        }

        GuestLaunchDescriptor? cmd = launched.LaunchCommand;
        string connectTitleKey = launched.UseFullDesktopRdp
            ? "AppActivity.OpeningFullDesktop"
            : "AppActivity.ConnectingRail";

        Activity.RecordClientEvent(
            launched.UseFullDesktopRdp ? ActivityCategory.Template : ActivityCategory.Sandbox,
            ActivitySeverity.Info,
            Loc.FormatApp(connectTitleKey, launched.Name),
            detail: null,
            launched.SandboxId,
            titleKey: connectTitleKey,
            titleArgs: [launched.Name]);

        string sandboxId = launched.SandboxId;
        bool shouldWaitForReady = !launched.UseFullDesktopRdp && cmd is not null;

        using RailLaunchReadinessScope readinessScope = RailLaunchReadinessWaiter.Begin(
            _railController,
            sandboxId,
            shouldWaitForReady);

        try
        {
            int graceSeconds = Math.Clamp((int)Math.Round(Settings.ProcessExitGracePeriodSeconds), 10, 300);
            await _railController.ConnectAndLaunchAsync(
                launched,
                redirection,
                guestExecutablePath: cmd?.ExecutablePath,
                guestFilePath: cmd?.FilePath,
                guestWorkingDirectory: cmd?.WorkingDirectory,
                arguments: cmd?.Arguments,
                gracePeriodSeconds: graceSeconds,
                cancellationToken: cancellationToken);

            RailLaunchReadinessResult result = await readinessScope.WaitAsync(
                _backend,
                launchStartedUtc,
                LaunchReadinessTimeout,
                WindowlessProcessGrace,
                LaunchReadinessPollInterval,
                cancellationToken);

            if (result.Kind == RailLaunchReadinessKind.SessionFailed)
            {
                if (_nativeNotifications is { IsMainWindowFocused: false })
                {
                    if (progressSession is not null)
                    {
                        progressSession.Fail(result.ErrorMessage ?? Loc.Instance.CommonError);
                    }
                    else
                    {
                        _nativeNotifications.Show(
                            Loc.Instance.NotifyFailedTitle,
                            result.ErrorMessage ?? Loc.Instance.CommonError,
                            NativeNotificationSeverity.Error);
                    }
                }
                else
                {
                    progressSession?.Cancel();
                }
            }
            else if (result.Kind == RailLaunchReadinessKind.Disconnected)
            {
                progressSession?.Cancel();
            }

            return result;
        }
        catch (Exception ex) when (ex is InvalidOperationException
            or OperationCanceledException
            or IOException
            or UnauthorizedAccessException
            or System.Runtime.InteropServices.COMException)
        {
            AppDiagnostics.Error(
                "RailAttach",
                $"Failed to attach RAIL display session for sandbox='{launched.SandboxId}' ({launched.Name}).",
                ex);
            Activity.RecordClientEvent(
                ActivityCategory.Sandbox,
                ActivitySeverity.Error,
                Loc.FormatApp("AppActivity.DisplayConnectionFailed", launched.Name),
                ex.Message,
                launched.SandboxId,
                titleKey: "AppActivity.DisplayConnectionFailed",
                titleArgs: [launched.Name]);
            if (_nativeNotifications is { IsMainWindowFocused: false })
            {
                if (progressSession is not null)
                {
                    progressSession.Fail(ex.Message);
                }
                else
                {
                    _nativeNotifications.Show(
                        Loc.Instance.NotifyFailedTitle,
                        ex.Message,
                        NativeNotificationSeverity.Error);
                }
            }
            else
            {
                progressSession?.Cancel();
                ShowErrorDialog(ex.Message);
            }

            return new RailLaunchReadinessResult(RailLaunchReadinessKind.SessionFailed, ex.Message);
        }
    }

    private void PrepareChooseTargetDialog(
        List<string> rawPaths,
        LifecycleMode? lifecycleOverride = null,
        FileDeliveryMode? deliveryOverride = null)
    {
        if (rawPaths.Count == 0)
        {
            return;
        }

        List<string> normalizedPaths = new(rawPaths.Count);
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < rawPaths.Count; i++)
        {
            if (string.IsNullOrWhiteSpace(rawPaths[i]))
            {
                continue;
            }

            PathAnalysisResult analysis;
            try
            {
                analysis = PathSafetyAnalyzer.Analyze(rawPaths[i]);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                AppDiagnostics.Warning("DropIntake", $"Rejected choose-target path '{rawPaths[i]}': {ex.Message}", ex);
                ShowErrorDialog(ex.Message);
                return;
            }

            if (seen.Add(analysis.NormalizedPath))
            {
                normalizedPaths.Add(analysis.NormalizedPath);
            }
        }

        if (normalizedPaths.Count == 0)
        {
            return;
        }

        string? initialExistingId = !lifecycleOverride.HasValue && IsTargetExisting
            ? SelectedExistingSandbox?.Id
            : null;
        OpenLaunchOptionsDialog(
            normalizedPaths,
            lifecycleOverride: lifecycleOverride,
            deliveryOverride: deliveryOverride,
            initialExistingSandboxId: initialExistingId);
    }

    public void OpenLaunchOptionsDialog(
        IReadOnlyList<string> normalizedPaths,
        LifecycleMode? lifecycleOverride = null,
        FileDeliveryMode? deliveryOverride = null,
        string? initialExistingSandboxId = null)
    {
        if (normalizedPaths.Count == 0)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            LaunchOptions.Load(
                normalizedPaths: normalizedPaths,
                existingSandboxes: ExistingSandboxes,
                templates: TemplateOptions,
                defaultTemplateId: SelectedTemplateId,
                defaultLifecycle: lifecycleOverride ?? SelectedLifecycleMode,
                defaultNetworkMode: SelectedNetworkMode,
                defaultCustomNetwork: _customHomeNetworkConfig,
                initialDeliveryMode: deliveryOverride ?? SelectedHomeFileDeliveryMode,
                initialExistingSandboxId: initialExistingSandboxId,
                dataRootPath: _lastState?.Settings.DataRootPath);
            IsLaunchOptionsOpen = true;
            RequestRestoreWindow?.Invoke();
        });
    }

    private void CloseLaunchOptionsDialog()
    {
        IsLaunchOptionsOpen = false;
    }

    private async Task ExecuteLaunchOptionsResultAsync(LaunchOptionsResult result)
    {
        if (result.TargetDeliveries.Count == 0)
        {
            return;
        }

        List<string> paths = new(result.TargetDeliveries.Count);
        for (int i = 0; i < result.TargetDeliveries.Count; i++)
        {
            paths.Add(result.TargetDeliveries[i].HostPath);
        }

        await LaunchPathsCoreAsync(
            paths,
            result.TargetSandboxId,
            forceHostInstalledRun: result.ForceHostInstalledRun,
            CancellationToken.None,
            lifecycleOverride: result.TargetSandboxId is null ? result.LifecycleMode : null,
            deliveryMode: result.EffectiveDeliveryMode,
            targetDeliveries: result.TargetDeliveries,
            allowRestartForPlan9: result.AllowRestartForPlan9,
            discardSavedStateForPlan9: result.DiscardSavedStateForPlan9,
            templateIdOverride: result.TemplateId,
            networkModeOverride: result.NetworkMode,
            customNetworkOverride: result.CustomNetworkProfile);
    }

    private void SwitchToPersistentInstaller()
    {
        ClearPendingHostInstallWarning();
        bool prevApplying = _isApplyingHomeSettingsFromState;
        _isApplyingHomeSettingsFromState = true;
        try
        {
            TargetMode = HomeTargetMode.NewSandbox;
            SelectedLifecycleMode = LifecycleMode.Persistent;
        }
        finally
        {
            _isApplyingHomeSettingsFromState = prevApplying;
        }

        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }

        RequestBrowseInstallerFile?.Invoke();
    }

    private void ClearPendingHostInstallWarning()
    {
        PendingHostInstallWarningPath = null;
        PendingHostInstallWarningMessage = null;
        _pendingHostInstallAdditionalPaths = [];
        _pendingHostInstallTargetSandboxId = null;
        _pendingHostInstallLifecycleOverride = null;
        _pendingHostInstallDeliveryOverride = null;
        OnPropertyChanged(nameof(HasHostInstallWarning));
    }

    private async Task EnqueueBatchedActivationAsync(
        ActivationBatchKind kind,
        List<string> rawPaths,
        CancellationToken cancellationToken,
        LifecycleMode? chooseLifecycle = null,
        FileDeliveryMode? chooseDelivery = null)
    {
        if (rawPaths.Count == 0)
        {
            return;
        }

        if (ActivationBatchDelayMs <= 0)
        {
            await ExecuteActivationBatchCoreAsync(kind, rawPaths, chooseLifecycle, chooseDelivery, cancellationToken);
            return;
        }

        PendingActivationBatch batch;
        CancellationTokenSource delayCts;
        CancellationToken delayToken;
        PendingActivationBatch? previousToFlush = null;

        lock (_activationBatchSync)
        {
            if (_disposed)
            {
                return;
            }

            if (_pendingActivationBatch is { Sealed: false } existing)
            {
                if (existing.Kind == kind
                    && existing.ChooseLifecycle == chooseLifecycle
                    && existing.ChooseDelivery == chooseDelivery)
                {
                    batch = existing;
                    CancellationTokenSource oldCts = batch.DelayCts;
                    delayCts = new CancellationTokenSource();
                    delayToken = delayCts.Token;
                    batch.DelayCts = delayCts;
                    oldCts.Cancel();
                }
                else
                {
                    existing.Sealed = true;
                    existing.DelayCts.Cancel();
                    previousToFlush = existing;

                    delayCts = new CancellationTokenSource();
                    delayToken = delayCts.Token;
                    batch = new PendingActivationBatch
                    {
                        Kind = kind,
                        ChooseLifecycle = chooseLifecycle,
                        ChooseDelivery = chooseDelivery,
                        DelayCts = delayCts,
                    };
                    _pendingActivationBatch = batch;
                }
            }
            else
            {
                delayCts = new CancellationTokenSource();
                delayToken = delayCts.Token;
                batch = new PendingActivationBatch
                {
                    Kind = kind,
                    ChooseLifecycle = chooseLifecycle,
                    ChooseDelivery = chooseDelivery,
                    DelayCts = delayCts,
                };
                _pendingActivationBatch = batch;
            }

            for (int i = 0; i < rawPaths.Count; i++)
            {
                string candidate = rawPaths[i];
                if (!string.IsNullOrWhiteSpace(candidate) && batch.SeenPaths.Add(candidate))
                {
                    batch.Paths.Add(candidate);
                }
            }
        }

        if (previousToFlush is not null)
        {
            _ = ExecuteSealedBatchAsync(previousToFlush);
        }

        _ = FlushActivationBatchAfterDelayAsync(batch, delayCts, ActivationBatchDelayMs, delayToken);
        await batch.Completion.Task.WaitAsync(cancellationToken);
    }

    private async Task FlushActivationBatchAfterDelayAsync(
        PendingActivationBatch batch,
        CancellationTokenSource delayCts,
        int delayMs,
        CancellationToken delayToken)
    {
        bool shouldExecute = false;
        try
        {
            await Task.Delay(delayMs, delayToken);
            lock (_activationBatchSync)
            {
                if (!_disposed && !batch.Sealed && ReferenceEquals(batch.DelayCts, delayCts))
                {
                    batch.Sealed = true;
                    if (ReferenceEquals(_pendingActivationBatch, batch))
                    {
                        _pendingActivationBatch = null;
                    }

                    shouldExecute = true;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            lock (_activationBatchSync)
            {
                delayCts.Dispose();
            }
        }

        if (shouldExecute)
        {
            await ExecuteSealedBatchAsync(batch);
        }
    }

    private async Task ExecuteSealedBatchAsync(PendingActivationBatch batch)
    {
        try
        {
            await ExecuteActivationBatchCoreAsync(
                batch.Kind,
                batch.Paths,
                batch.ChooseLifecycle,
                batch.ChooseDelivery,
                CancellationToken.None);
            batch.Completion.TrySetResult();
        }
        catch (Exception ex)
        {
            batch.Completion.TrySetException(ex);
        }
    }

    private async Task ExecuteActivationBatchCoreAsync(
        ActivationBatchKind kind,
        List<string> rawPaths,
        LifecycleMode? chooseLifecycle,
        FileDeliveryMode? chooseDelivery,
        CancellationToken cancellationToken)
    {
        switch (kind)
        {
            case ActivationBatchKind.RunEphemeral:
                await HandleDroppedPathsCoreAsync(
                    rawPaths,
                    targetSandboxId: null,
                    lifecycleOverride: LifecycleMode.Ephemeral,
                    deliveryModeOverride: FileDeliveryMode.Auto,
                    cancellationToken: cancellationToken);
                break;

            case ActivationBatchKind.RunPersistent:
                await HandleDroppedPathsCoreAsync(
                    rawPaths,
                    targetSandboxId: null,
                    lifecycleOverride: LifecycleMode.Persistent,
                    deliveryModeOverride: FileDeliveryMode.Auto,
                    cancellationToken: cancellationToken);
                break;

            case ActivationBatchKind.RunMapReadOnly:
                await HandleDroppedPathsCoreAsync(
                    rawPaths,
                    targetSandboxId: null,
                    lifecycleOverride: LifecycleMode.Ephemeral,
                    deliveryModeOverride: FileDeliveryMode.MapReadOnly,
                    cancellationToken: cancellationToken);
                break;

            case ActivationBatchKind.RunCopyEphemeral:
                await HandleDroppedPathsCoreAsync(
                    rawPaths,
                    targetSandboxId: null,
                    lifecycleOverride: LifecycleMode.Ephemeral,
                    deliveryModeOverride: FileDeliveryMode.Copy,
                    cancellationToken: cancellationToken);
                break;

            case ActivationBatchKind.Choose:
                RunOnUiThread(() =>
                {
                    CurrentSection = NavigationSection.Home;
                    PrepareChooseTargetDialog(rawPaths, chooseLifecycle, chooseDelivery);
                });
                break;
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
                || string.Equals(arg, "--copy-ephemeral", StringComparison.OrdinalIgnoreCase))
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
        return launched.UseFullDesktopRdp
            || launched.State == SandboxInstanceState.Maintenance
            || !string.IsNullOrWhiteSpace(launched.MaintenanceTemplateId);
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

    private void PersistHomePreferencesFromUserEdit(bool templateEdited = false)
    {
        if (_disposed || _isApplyingHomeSettingsFromState)
        {
            return;
        }

        string homeTargetMode = TargetMode == HomeTargetMode.ExistingSandbox ? "existing" : "new";
        string? homeSelectedSandboxId = SelectedExistingSandbox?.Id;

        Settings.ApplyHomePreferences(
            SelectedLifecycleMode,
            SelectedNetworkMode,
            _customHomeNetworkConfig,
            SelectedTemplateId,
            homeTargetMode,
            homeSelectedSandboxId,
            persistToBackend: _lastState is not null,
            templateEdited: templateEdited,
            clipboardMode: SelectedHomeClipboardOption?.Value,
            gpuEnabled: HomeGpuEnabled,
            homeFileDeliveryMode: SelectedHomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
                ? null
                : SelectedHomeFileDeliveryMode);
    }

    private void SyncHomeSettingsFromState(SandvisorStateDocument state)
    {
        if (Settings.HasPendingSave)
        {
            return;
        }

        ApplyHomeSettingsFromStateCore(state.Settings, markInitialized: true);
    }

    private void ApplyHomeSettingsFromStateCore(SandvisorGlobalSettings incoming, bool markInitialized)
    {
        bool isInitialLoad = !_homeDefaultsInitialized;
        SandvisorGlobalSettings? previous = _lastAppliedHomeSettings;

        bool defaultsChanged = !markInitialized
            || isInitialLoad
            || previous is null
            || !AreHomeDefaultSettingsEquivalent(previous, incoming);
        bool targetChanged = !markInitialized
            || isInitialLoad
            || previous is null
            || !AreHomeTargetSettingsEquivalent(previous, incoming);

        if (!defaultsChanged && !targetChanged)
        {
            return;
        }

        if (markInitialized)
        {
            _homeDefaultsInitialized = true;
            _lastAppliedHomeSettings = incoming;
        }

        _isApplyingHomeSettingsFromState = true;
        try
        {
            if (defaultsChanged)
            {
                SelectedLifecycleMode = incoming.DefaultLifecycleMode;
                _customHomeNetworkConfig = incoming.DefaultCustomNetworkProfile;
                SelectedNetworkMode = incoming.DefaultNetworkMode;
                SelectedTemplateOption = FindHomeTemplateOption(incoming.DefaultTemplateId);
                SelectedHomeClipboardOption = FindHomeClipboardOption(incoming.DefaultClipboardMode);
                if (!markInitialized || isInitialLoad || _lastSyncedDefaultBehaviorMonitoring != incoming.EnableBehaviorMonitoring)
                {
                    HomeBehaviorMonitoringEnabled = incoming.EnableBehaviorMonitoring;
                    if (markInitialized)
                    {
                        _lastSyncedDefaultBehaviorMonitoring = incoming.EnableBehaviorMonitoring;
                    }
                }

                HomeGpuEnabled = incoming.DefaultGpuMode != GpuMode.Disabled;
            }

            if (targetChanged)
            {
                RestoreHomeTargetSelection(incoming.HomeTargetMode, incoming.HomeSelectedSandboxId);
                if (SelectedHomeFileDeliveryMode != FileDeliveryMode.MapReadWrite)
                {
                    SelectedHomeFileDeliveryMode = incoming.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
                        ? FileDeliveryMode.Auto
                        : incoming.HomeFileDeliveryMode;
                }
            }
        }
        finally
        {
            _isApplyingHomeSettingsFromState = false;
        }

        if (defaultsChanged)
        {
            OnPropertyChanged(nameof(HomeCustomNetworkButtonLabel));
            OnPropertyChanged(nameof(HomeCustomNetworkButtonTooltip));
        }
    }

    private void RestoreHomeTargetSelection(string? homeTargetMode, string? homeSelectedSandboxId)
    {
        SandboxListItemViewModel? matchedSandbox = FindExistingSandboxById(homeSelectedSandboxId);
        if (string.Equals(homeTargetMode, "existing", StringComparison.OrdinalIgnoreCase))
        {
            if (matchedSandbox is not null)
            {
                SelectedExistingSandbox = matchedSandbox;
                TargetMode = HomeTargetMode.ExistingSandbox;
            }
            else
            {
                TargetMode = HomeTargetMode.NewSandbox;
            }
        }
        else
        {
            TargetMode = HomeTargetMode.NewSandbox;
            if (matchedSandbox is not null)
            {
                SelectedExistingSandbox = matchedSandbox;
            }
        }
    }

    private SandboxListItemViewModel? FindExistingSandboxById(string? sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return null;
        }

        string trimmed = sandboxId.Trim();
        for (int i = 0; i < ExistingSandboxes.Count; i++)
        {
            if (string.Equals(ExistingSandboxes[i].Id, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return ExistingSandboxes[i];
            }
        }

        return null;
    }

    private TemplateOptionItem? FindHomeTemplateOption(string? templateId)
    {
        if (string.IsNullOrWhiteSpace(templateId))
        {
            return TemplateOptions.Count > 0 ? TemplateOptions[0] : null;
        }

        for (int i = 0; i < TemplateOptions.Count; i++)
        {
            if (string.Equals(TemplateOptions[i].TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return TemplateOptions[i];
            }
        }

        return TemplateOptions.Count > 0 ? TemplateOptions[0] : null;
    }

    private ClipboardOptionItem FindHomeClipboardOption(ClipboardMode mode)
    {
        for (int i = 0; i < HomeClipboardOptions.Count; i++)
        {
            if (HomeClipboardOptions[i].Value == mode)
            {
                return HomeClipboardOptions[i];
            }
        }

        return HomeClipboardOptions[0];
    }

    private static bool AreHomeDefaultSettingsEquivalent(
        SandvisorGlobalSettings left,
        SandvisorGlobalSettings right)
    {
        return left.DefaultLifecycleMode == right.DefaultLifecycleMode
            && left.DefaultNetworkMode == right.DefaultNetworkMode
            && left.DefaultClipboardMode == right.DefaultClipboardMode
            && left.EnableBehaviorMonitoring == right.EnableBehaviorMonitoring
            && left.DefaultGpuMode == right.DefaultGpuMode
            && string.Equals(left.DefaultTemplateId, right.DefaultTemplateId, StringComparison.OrdinalIgnoreCase)
            && SandboxesViewModel.AreNetworksEquivalent(left.DefaultCustomNetworkProfile, right.DefaultCustomNetworkProfile);
    }

    private static bool AreHomeTargetSettingsEquivalent(
        SandvisorGlobalSettings left,
        SandvisorGlobalSettings right)
    {
        return string.Equals(
                SettingsViewModel.NormalizeHomeTargetMode(left.HomeTargetMode),
                SettingsViewModel.NormalizeHomeTargetMode(right.HomeTargetMode),
                StringComparison.Ordinal)
            && string.Equals(
                SettingsViewModel.NormalizeOptionalId(left.HomeSelectedSandboxId),
                SettingsViewModel.NormalizeOptionalId(right.HomeSelectedSandboxId),
                StringComparison.OrdinalIgnoreCase)
            && left.HomeFileDeliveryMode == right.HomeFileDeliveryMode;
    }

    private void OnSettingsSandboxDefaultsChanged()
    {
        if (_disposed)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            if (_disposed)
            {
                return;
            }

            _isApplyingHomeSettingsFromState = true;
            try
            {
                SelectedLifecycleMode = Settings.DefaultLifecycleMode;
                _customHomeNetworkConfig = Settings.DefaultCustomNetworkProfile;
                SelectedNetworkMode = Settings.DefaultNetworkMode;
                SelectedTemplateOption = FindHomeTemplateOption(Settings.DefaultTemplateOption?.TemplateId);
                SelectedHomeClipboardOption = FindHomeClipboardOption(
                    Settings.SelectedDefaultClipboard?.Value ?? ClipboardMode.Disabled);
                if (_lastSyncedDefaultBehaviorMonitoring != Settings.EnableBehaviorMonitoring)
                {
                    HomeBehaviorMonitoringEnabled = Settings.EnableBehaviorMonitoring;
                    _lastSyncedDefaultBehaviorMonitoring = Settings.EnableBehaviorMonitoring;
                }

                HomeGpuEnabled = Settings.DefaultGpuEnabled;
            }
            finally
            {
                _isApplyingHomeSettingsFromState = false;
            }

            OnPropertyChanged(nameof(HomeCustomNetworkButtonLabel));
            OnPropertyChanged(nameof(HomeCustomNetworkButtonTooltip));
        });
    }

    private void OnSettingsPersisted(SandvisorGlobalSettings persisted)
    {
        _lastAppliedHomeSettings = persisted;
    }

    private void OnSettingsReverted(SandvisorGlobalSettings reverted)
    {
        if (_disposed)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            if (_disposed)
            {
                return;
            }

            _lastAppliedHomeSettings = reverted;
            _isApplyingHomeSettingsFromState = true;
            try
            {
                SelectedLifecycleMode = reverted.DefaultLifecycleMode;
                _customHomeNetworkConfig = reverted.DefaultCustomNetworkProfile;
                SelectedNetworkMode = reverted.DefaultNetworkMode;
                SelectedTemplateOption = FindHomeTemplateOption(reverted.DefaultTemplateId);
                SelectedHomeClipboardOption = FindHomeClipboardOption(reverted.DefaultClipboardMode);
                HomeBehaviorMonitoringEnabled = reverted.EnableBehaviorMonitoring;
                _lastSyncedDefaultBehaviorMonitoring = reverted.EnableBehaviorMonitoring;
                HomeGpuEnabled = reverted.DefaultGpuMode != GpuMode.Disabled;
                RestoreHomeTargetSelection(reverted.HomeTargetMode, reverted.HomeSelectedSandboxId);
                SelectedHomeFileDeliveryMode = reverted.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
                    ? FileDeliveryMode.Auto
                    : reverted.HomeFileDeliveryMode;
            }
            finally
            {
                _isApplyingHomeSettingsFromState = false;
            }

            OnPropertyChanged(nameof(HomeCustomNetworkButtonLabel));
            OnPropertyChanged(nameof(HomeCustomNetworkButtonTooltip));
        });
    }

    private void UpdateTemplateDropdown(SandvisorStateDocument state)
    {
        string? currentTemplateId = SelectedTemplateId;
        IReadOnlyList<SoftwareTemplateRecord> compatibleTemplates =
            GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(state);
        List<TemplateOptionItem> deduped = TemplateOptionItem.BuildDeduplicatedList(compatibleTemplates);

        bool changed = TemplateOptionItem.ReconcileInPlace(TemplateOptions, deduped);
        bool selectionValid = TemplateOptions.Count == 0
            ? SelectedTemplateOption is null
            : SelectedTemplateOption is not null;

        if (!changed && selectionValid)
        {
            return;
        }

        TemplateOptionItem? restored = TemplateOptions.Count > 0 ? TemplateOptions[0] : null;
        if (currentTemplateId is not null)
        {
            for (int i = 0; i < TemplateOptions.Count; i++)
            {
                if (string.Equals(TemplateOptions[i].TemplateId, currentTemplateId, StringComparison.OrdinalIgnoreCase))
                {
                    restored = TemplateOptions[i];
                    break;
                }
            }
        }

        if (!ReferenceEquals(SelectedTemplateOption, restored))
        {
            SelectedTemplateOption = restored;
        }

        OnPropertyChanged(nameof(HasTemplateOptions));
        OnPropertyChanged(nameof(HasNoTemplateOptions));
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
            if (running.State == SandboxInstanceState.Maintenance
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

    private static List<string> CollectFollowingPaths(IReadOnlyList<string> args, ref int index)
    {
        List<string> collected = [];
        while (index + 1 < args.Count && !args[index + 1].StartsWith("--", StringComparison.Ordinal))
        {
            string candidate = args[++index];
            if (!string.IsNullOrWhiteSpace(candidate))
            {
                collected.Add(candidate);
            }
        }

        return collected;
    }

    private static List<string> CollectChooseArguments(
        IReadOnlyList<string> args,
        ref int index,
        out LifecycleMode? lifecycleMode,
        out FileDeliveryMode? deliveryMode)
    {
        lifecycleMode = null;
        deliveryMode = null;
        List<string> collected = [];

        while (index + 1 < args.Count)
        {
            string next = args[index + 1];
            if (string.Equals(next, "--mode", StringComparison.OrdinalIgnoreCase) && index + 2 < args.Count)
            {
                index += 2;
                if (Enum.TryParse(args[index], ignoreCase: true, out LifecycleMode parsedMode)
                    && Enum.IsDefined(parsedMode))
                {
                    lifecycleMode = parsedMode;
                }

                continue;
            }

            if (string.Equals(next, "--delivery", StringComparison.OrdinalIgnoreCase) && index + 2 < args.Count)
            {
                index += 2;
                string rawDelivery = args[index].Trim().ToLowerInvariant();
                deliveryMode = rawDelivery switch
                {
                    "copy" => FileDeliveryMode.Copy,
                    "map-ro" or "mapreadonly" or "readonly" => FileDeliveryMode.MapReadOnly,
                    "map-rw" or "mapreadwrite" or "readwrite" => FileDeliveryMode.MapReadWrite,
                    "auto" => FileDeliveryMode.Auto,
                    _ => deliveryMode,
                };

                continue;
            }

            if (next.StartsWith("--", StringComparison.Ordinal))
            {
                break;
            }

            index++;
            if (!string.IsNullOrWhiteSpace(next))
            {
                collected.Add(next);
            }
        }

        return collected;
    }

    internal static string FormatLaunchTargetDisplayLabel(IReadOnlyList<string> normalizedPaths)
    {
        if (normalizedPaths.Count == 0)
        {
            return string.Empty;
        }

        string trimmedFirst = Path.TrimEndingDirectorySeparator(normalizedPaths[0]);
        string firstLeaf = Path.GetFileName(trimmedFirst);
        if (string.IsNullOrWhiteSpace(firstLeaf))
        {
            firstLeaf = normalizedPaths[0];
        }

        return normalizedPaths.Count == 1
            ? firstLeaf
            : Loc.FormatApp("Notify.MultiTargetFormat", firstLeaf, normalizedPaths.Count);
    }

    private void RebuildHomeSandboxes(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes)
    {
        Dictionary<string, SandboxProfile> profilesById = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            profilesById[state.Sandboxes[i].Id] = state.Sandboxes[i];
        }

        Dictionary<string, RunningSandboxInfo> runningById = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            runningById[runningSandboxes[i].SandboxId] = runningSandboxes[i];
        }

        // Reconcile ExistingSandboxes IN PLACE so open dropdowns never flicker on 4s polling.
        string? prevExistingId = SelectedExistingSandbox?.Id;
        List<(SandboxProfile Profile, bool IsRunning, bool IsTemporary, GuestAgentHealth AgentHealth, bool HasPlan9Device, bool HasActiveRwShare)> desiredExisting = [];
        HashSet<string> addedExistingIds = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.State == SandboxInstanceState.Maintenance
                || profilesById.ContainsKey(running.SandboxId))
            {
                continue;
            }

            SandboxProfile transient = SandboxesViewModel.CreateTransientDisplayProfile(running, state.Settings);
            bool isTransientOutdated = !string.IsNullOrWhiteSpace(transient.TemplateId)
                ? GuestEnvironmentCompatibility.IsSandboxOutdated(state, transient)
                : !GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(state);
            if (isTransientOutdated || !addedExistingIds.Add(running.SandboxId))
            {
                continue;
            }

            desiredExisting.Add((
                transient,
                true,
                true,
                running.AgentHealth,
                running.HasPlan9Device,
                SandboxesViewModel.HasActiveReadWriteShare(running)));
        }

        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile p = state.Sandboxes[i];
            if (GuestEnvironmentCompatibility.IsSandboxOutdated(state, p) || !addedExistingIds.Add(p.Id))
            {
                continue;
            }

            bool isRunning = runningById.TryGetValue(p.Id, out RunningSandboxInfo? runInfo);
            desiredExisting.Add((
                p,
                isRunning,
                false,
                isRunning && runInfo is not null ? runInfo.AgentHealth : GuestAgentHealth.Healthy,
                isRunning && runInfo is not null && runInfo.HasPlan9Device,
                isRunning && runInfo is not null && SandboxesViewModel.HasActiveReadWriteShare(runInfo)));
        }

        for (int i = ExistingSandboxes.Count - 1; i >= 0; i--)
        {
            if (!addedExistingIds.Contains(ExistingSandboxes[i].Id))
            {
                ExistingSandboxes.RemoveAt(i);
            }
        }

        SandboxListItemViewModel? restoredExisting = null;
        for (int i = 0; i < desiredExisting.Count; i++)
        {
            (SandboxProfile profile, bool isRunning, bool isTemp, GuestAgentHealth agentHealth, bool hasPlan9, bool hasRw) = desiredExisting[i];
            int existingIdx = FindExistingSandboxIndex(profile.Id);
            SandboxListItemViewModel item;

            if (existingIdx >= 0 && ExistingSandboxes[existingIdx].IsTemporaryEphemeral == isTemp)
            {
                item = ExistingSandboxes[existingIdx];
                item.Profile = profile;
                item.IsRunning = isRunning;
                item.HasPlan9Device = hasPlan9;
                item.HasActiveReadWriteShare = hasRw;
                item.AgentHealth = agentHealth;
                if (existingIdx != i)
                {
                    ExistingSandboxes.Move(existingIdx, i);
                }
            }
            else
            {
                if (existingIdx >= 0)
                {
                    ExistingSandboxes.RemoveAt(existingIdx);
                }

                item = new SandboxListItemViewModel(
                    profile,
                    isRunning,
                    isTemporaryEphemeral: isTemp,
                    hasPlan9Device: hasPlan9,
                    agentHealth: agentHealth,
                    hasActiveReadWriteShare: hasRw);
                ExistingSandboxes.Insert(i, item);
            }

            if (prevExistingId is not null
                && string.Equals(item.Id, prevExistingId, StringComparison.OrdinalIgnoreCase))
            {
                restoredExisting = item;
            }
        }

        SandboxListItemViewModel? nextExisting = restoredExisting ?? (ExistingSandboxes.Count > 0 ? ExistingSandboxes[0] : null);
        if (!ReferenceEquals(SelectedExistingSandbox, nextExisting))
        {
            SelectedExistingSandbox = nextExisting;
        }

        if (TargetMode == HomeTargetMode.ExistingSandbox && ExistingSandboxes.Count == 0)
        {
            TargetMode = HomeTargetMode.NewSandbox;
        }

        OnPropertyChanged(nameof(HasExistingSandboxes));
        OnPropertyChanged(nameof(HasNoExistingSandboxes));
        OnPropertyChanged(nameof(HomeDropHeading));
        OnPropertyChanged(nameof(HasSelectedExistingSummary));
        OnPropertyChanged(nameof(SelectedExistingSandboxSummary));

        // Reconcile flat HomeSandboxes list IN PLACE (running first, then pinned/persistent).
        List<(string Id, string Name, LifecycleMode Lifecycle, NetworkIsolationMode NetMode, bool IsRunning, int Windows, long? DiskBytes, string BorderHex, bool IsOutdated, GuestAgentHealth AgentHealth, bool HasRwShare)> desiredHome = [];
        HashSet<string> includedIds = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.State == SandboxInstanceState.Maintenance
                || !includedIds.Add(running.SandboxId))
            {
                continue;
            }

            profilesById.TryGetValue(running.SandboxId, out SandboxProfile? profile);
            NetworkIsolationMode netMode = profile?.Network?.Mode ?? running.NetworkMode;
            long? diskSize = profile?.FileSizeBytes ?? FileSizeHelper.TryReadFileSizeBytes(profile?.ActiveVhdxPath);
            int trackedWindows = _railController.GetTrackedWindowCount(running.SandboxId);
            int windowCount = Math.Max(running.ActiveWindowCount, trackedWindows);
            bool isOutdated = profile is not null
                ? GuestEnvironmentCompatibility.IsSandboxOutdated(state, profile)
                : !string.IsNullOrWhiteSpace(running.TemplateId)
                    ? GuestEnvironmentCompatibility.IsSandboxOutdated(
                        state,
                        SandboxesViewModel.CreateTransientDisplayProfile(running, state.Settings))
                    : !GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(state);

            desiredHome.Add((
                running.SandboxId,
                running.Name,
                running.LifecycleMode,
                netMode,
                true,
                windowCount,
                diskSize,
                running.BorderAccentHex,
                isOutdated,
                running.AgentHealth,
                SandboxesViewModel.HasActiveReadWriteShare(running)));
        }

        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile profile = state.Sandboxes[i];
            if (!profile.PinnedOnHome && profile.LifecycleMode != LifecycleMode.Persistent)
            {
                continue;
            }

            if (!includedIds.Add(profile.Id))
            {
                continue;
            }

            long? diskSize = profile.FileSizeBytes ?? FileSizeHelper.TryReadFileSizeBytes(profile.ActiveVhdxPath);
            bool isOutdated = GuestEnvironmentCompatibility.IsSandboxOutdated(state, profile);
            desiredHome.Add((
                profile.Id,
                profile.Name,
                profile.LifecycleMode,
                profile.Network?.Mode ?? NetworkIsolationMode.InternetOnly,
                false,
                0,
                diskSize,
                profile.BorderAccentHex,
                isOutdated,
                GuestAgentHealth.Healthy,
                false));
        }

        for (int i = HomeSandboxes.Count - 1; i >= 0; i--)
        {
            if (!includedIds.Contains(HomeSandboxes[i].SandboxId))
            {
                HomeSandboxes.RemoveAt(i);
            }
        }

        for (int i = 0; i < desiredHome.Count; i++)
        {
            var entry = desiredHome[i];
            SandboxBusyAction busyAction = Sandboxes.GetBusyAction(entry.Id);
            int existingIdx = FindHomeSandboxIndex(entry.Id);
            if (existingIdx >= 0)
            {
                HomeSandboxes[existingIdx].Update(
                    entry.Name,
                    entry.Lifecycle,
                    entry.NetMode,
                    entry.IsRunning,
                    entry.Windows,
                    entry.DiskBytes,
                    entry.BorderHex,
                    entry.IsOutdated,
                    entry.AgentHealth,
                    entry.HasRwShare);
                HomeSandboxes[existingIdx].BusyAction = busyAction;
                HomeSandboxes[existingIdx].IsHostEnvironmentBlocked = !IsHostEnvironmentReady;
                if (existingIdx != i)
                {
                    HomeSandboxes.Move(existingIdx, i);
                }
            }
            else
            {
                var created = new HomeSandboxRowViewModel(
                    entry.Id,
                    entry.Name,
                    entry.Lifecycle,
                    entry.NetMode,
                    entry.IsRunning,
                    entry.Windows,
                    entry.DiskBytes,
                    entry.BorderHex,
                    entry.IsOutdated,
                    entry.AgentHealth,
                    entry.HasRwShare)
                {
                    BusyAction = busyAction,
                    IsHostEnvironmentBlocked = !IsHostEnvironmentReady,
                };
                HomeSandboxes.Insert(i, created);
            }
        }

        OnPropertyChanged(nameof(HasHomeSandboxes));
        OnPropertyChanged(nameof(HasNoHomeSandboxes));
    }

    private int FindExistingSandboxIndex(string sandboxId)
    {
        for (int i = 0; i < ExistingSandboxes.Count; i++)
        {
            if (string.Equals(ExistingSandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private int FindHomeSandboxIndex(string sandboxId)
    {
        for (int i = 0; i < HomeSandboxes.Count; i++)
        {
            if (string.Equals(HomeSandboxes[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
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

    private void OnRailWindowCountChanged(string sandboxId, int count)
    {
        RunOnUiThread(() =>
        {
            const string maintPrefix = "maint-";
            if (sandboxId.StartsWith(maintPrefix, StringComparison.OrdinalIgnoreCase))
            {
                string templateId = sandboxId[maintPrefix.Length..];
                bool isOpen = count > 0;
                Library.UpdateTemplateEditorDesktopOpen(templateId, isOpen);
                TemplateSoftwareModal.UpdateEditorDesktopOpen(templateId, isOpen);
                TemplateEditPathModal.UpdateEditorDesktopOpen(templateId, isOpen);
                return;
            }

            for (int i = 0; i < HomeSandboxes.Count; i++)
            {
                if (string.Equals(HomeSandboxes[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    HomeSandboxes[i].ActiveWindowCount = count;
                    break;
                }
            }
        });
    }

    private void OnRailSessionError(string sandboxId, string message)
    {
        AppDiagnostics.Error("RailSession", $"Session error sandbox='{sandboxId}': {message}");
        RunOnUiThread(() =>
        {
            Activity.RecordClientEvent(
                ActivityCategory.Sandbox,
                ActivitySeverity.Error,
                Loc.FormatApp("AppActivity.SessionError", sandboxId),
                message,
                sandboxId,
                titleKey: "AppActivity.SessionError",
                titleArgs: [sandboxId]);
        });
        ShowToast(sandboxId, message, isError: true);
    }

    private void OnRailSessionDisconnected(string sandboxId, int disconnectReason, int extendedDisconnectReason)
    {
        RunOnUiThread(() =>
        {
            Activity.RecordClientEvent(
                ActivityCategory.Sandbox,
                ActivitySeverity.Info,
                Loc.FormatApp("AppActivity.DisplaySessionClosed", sandboxId),
                null,
                sandboxId,
                titleKey: "AppActivity.DisplaySessionClosed",
                titleArgs: [sandboxId]);
            _ = HandleRailDisconnectedAsync(sandboxId, disconnectReason, extendedDisconnectReason);
        });
    }

    private async Task HandleRailDisconnectedAsync(
        string sandboxId,
        int disconnectReason,
        int extendedDisconnectReason,
        bool fromBackgroundMaintenanceClose = false)
    {
        await RefreshStateAsync();

        bool stillRunning = false;
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            if (string.Equals(_lastRunning[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                stillRunning = true;
                break;
            }
        }

        // When the user closes a Template Maintenance full-desktop window while the maintenance VM is still running,
        // offer a clean one-click confirmation to seal and save the template immediately.
        const string maintPrefix = "maint-";
        if (sandboxId.StartsWith(maintPrefix, StringComparison.OrdinalIgnoreCase))
        {
            string templateId = sandboxId[maintPrefix.Length..];
            Library.UpdateTemplateEditorDesktopOpen(templateId, isEditorDesktopOpen: false);
            TemplateSoftwareModal.UpdateEditorDesktopOpen(templateId, isEditorDesktopOpen: false);
            TemplateEditPathModal.UpdateEditorDesktopOpen(templateId, isEditorDesktopOpen: false);

            string templateName = templateId;
            if (_lastState is not null)
            {
                for (int i = 0; i < _lastState.Templates.Count; i++)
                {
                    if (string.Equals(_lastState.Templates[i].Id, templateId, StringComparison.OrdinalIgnoreCase))
                    {
                        templateName = _lastState.Templates[i].Name;
                        break;
                    }
                }
            }

            bool maintStillRunning = stillRunning || (!HasAdminAccess && _hasActiveTemplateMaintenance);
            if (!fromBackgroundMaintenanceClose
                && maintStillRunning
                && RailSessionManager.IsUnexpectedDisconnectReason(disconnectReason, extendedDisconnectReason))
            {
                string message = SandvisorLocalizer.Format("RailErr.DisconnectedUnexpectedly", disconnectReason);
                AppDiagnostics.Warning(
                    "RailSession",
                    $"Unexpected disconnect while maintenance session='{sandboxId}' still running: reason={disconnectReason} extended={extendedDisconnectReason}.");
                Activity.RecordClientEvent(
                    ActivityCategory.Template,
                    ActivitySeverity.Error,
                    Loc.FormatApp("AppActivity.SessionError", templateName),
                    message,
                    templateId,
                    titleKey: "AppActivity.SessionError",
                    titleArgs: [templateName],
                    detailKey: "RailErr.DisconnectedUnexpectedly",
                    detailArgs: [disconnectReason.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
                ShowToast(templateName, message, isError: true);
                return;
            }

            // When --ui was woken from the tray host after a local maintenance window close, the freshly spawned
            // --ui process does not yet hold an admin lease (so GetStatus omits maint-* until UAC elevation runs on Seal).
            bool shouldPromptSeal = stillRunning || (fromBackgroundMaintenanceClose && !HasAdminAccess);
            if (shouldPromptSeal)
            {
                // Suppress "Seal now?" dialog while a headless software install job is active on this template.
                if (Library.HasActiveSoftwareJobForTemplate(templateId))
                {
                    ShowToast(
                        templateName,
                        Loc.Instance.SoftwareStoreRdpClosedWhileInstallingToast,
                        ToastSeverity.Info);
                    return;
                }

                ShowDialog(new ModalDialogViewModel(
                    kind: ModalDialogKind.Confirm,
                    title: Loc.Instance.DialogMaintenanceClosedTitle,
                    message: Loc.FormatApp("Dialog.MaintenanceClosedMessage", templateName),
                    primaryLabel: Loc.Instance.DialogMaintenanceSealNow,
                    close: CloseDialog,
                    isPrimaryDanger: false,
                    cancelLabel: Loc.Instance.DialogMaintenanceKeepRunning,
                    onPrimaryAsync: () => Library.SealTemplateByIdAsync(templateId, templateName)));
            }

            return;
        }

        if (stillRunning && RailSessionManager.IsUnexpectedDisconnectReason(disconnectReason, extendedDisconnectReason))
        {
            string message = SandvisorLocalizer.Format("RailErr.DisconnectedUnexpectedly", disconnectReason);
            AppDiagnostics.Warning(
                "RailSession",
                $"Unexpected disconnect while sandbox='{sandboxId}' still running: reason={disconnectReason} extended={extendedDisconnectReason}.");
            Activity.RecordClientEvent(
                ActivityCategory.Sandbox,
                ActivitySeverity.Error,
                Loc.FormatApp("AppActivity.SessionError", sandboxId),
                message,
                sandboxId,
                titleKey: "AppActivity.SessionError",
                titleArgs: [sandboxId],
                detailKey: "RailErr.DisconnectedUnexpectedly",
                detailArgs: [disconnectReason.ToString(System.Globalization.CultureInfo.InvariantCulture)]);
            ShowToast(sandboxId, message, isError: true);
        }
    }

    private static string FormatHomeNetworkName(NetworkIsolationMode mode)
    {
        return mode switch
        {
            NetworkIsolationMode.AirGapped => Loc.Instance.HomePrefOffline,
            NetworkIsolationMode.InternetOnly => Loc.Instance.HomePrefInternetOnly,
            NetworkIsolationMode.StandardNat => Loc.Instance.HomeCustomNetSummaryNat,
            NetworkIsolationMode.Transparent => Loc.Instance.HomeCustomNetSummaryBridge,
            NetworkIsolationMode.VpnTunnel => Loc.Instance.HomeCustomNetSummaryVpn,
            _ => Loc.Instance.HomePrefInternetOnly,
        };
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
            NotifySidebarStatusChanged();
        });
    }

    private void OnChildActivityStatusChanged()
    {
        RunOnUiThread(() =>
        {
            for (int i = 0; i < HomeSandboxes.Count; i++)
            {
                HomeSandboxes[i].BusyAction = Sandboxes.GetBusyAction(HomeSandboxes[i].SandboxId);
            }

            NotifySidebarStatusChanged();
        });
    }

    private void NotifySidebarStatusChanged()
    {
        BackgroundWorkStateChanged?.Invoke();
        OnPropertyChanged(nameof(IsHostEnvironmentDegraded));
        OnPropertyChanged(nameof(HasAnyCompatibleBaseImage));
        OnPropertyChanged(nameof(HasOutdatedBaseImages));
        OnPropertyChanged(nameof(HasAllBaseImagesOutdated));
        OnPropertyChanged(nameof(HasAllTemplatesOutdated));
        OnPropertyChanged(nameof(HasAnyCompatibleSealedTemplate));
        OnPropertyChanged(nameof(IsHomeComposerLockedOutdated));
        OnPropertyChanged(nameof(IsHomeComposerLocked));
        OnPropertyChanged(nameof(ShowHomeOutdatedComposerOverlay));
        OnPropertyChanged(nameof(IsHomeComposerEnabled));
        OnPropertyChanged(nameof(HomeComposerOpacity));
        OnPropertyChanged(nameof(ShowHomeOverlayOutdatedIcon));
        OnPropertyChanged(nameof(ShowHomeOverlayNoBaseImageIcon));
        OnPropertyChanged(nameof(ShowHomeOverlayBuildingIcon));
        OnPropertyChanged(nameof(ShowHomeOverlayNoTemplateIcon));
        OnPropertyChanged(nameof(HomeOutdatedOverlayTitle));
        OnPropertyChanged(nameof(HomeOutdatedOverlaySubtitle));
        OnPropertyChanged(nameof(HomeOutdatedOverlayActionText));
        OnPropertyChanged(nameof(HasWarmStandbyFailure));
        OnPropertyChanged(nameof(IsSidebarStatusBusy));
        OnPropertyChanged(nameof(HasSidebarJumpTarget));
        OnPropertyChanged(nameof(HasNoSidebarJumpTarget));
        OnPropertyChanged(nameof(IsStandbyDotOn));
        OnPropertyChanged(nameof(IsStandbyDotBlue));
        OnPropertyChanged(nameof(IsStandbyDotWarn));
        OnPropertyChanged(nameof(IsStandbyDotOff));
        OnPropertyChanged(nameof(IsTopBarStatusIconOnly));
        OnPropertyChanged(nameof(IsTopBarStatusBusyPill));
        OnPropertyChanged(nameof(IsTopBarStatusWarnPill));
        OnPropertyChanged(nameof(IsTopBarStatusOfflinePill));
        OnPropertyChanged(nameof(StandbyStatusText));
        OnPropertyChanged(nameof(StandbyTooltipText));
        OnPropertyChanged(nameof(StatusPopoverQuickLaunchValue));
        OnPropertyChanged(nameof(StatusPopoverServiceValue));
        OnPropertyChanged(nameof(HasStatusPopoverActiveTask));
        OnPropertyChanged(nameof(StatusPopoverActiveTaskTitle));
        OnPropertyChanged(nameof(HasStatusPopoverActiveTaskSubtitle));
        OnPropertyChanged(nameof(StatusPopoverActiveTaskSubtitle));
        OnPropertyChanged(nameof(StatusPopoverActiveTaskTooltip));
        OnPropertyChanged(nameof(HasStatusPopoverActiveProgress));
        OnPropertyChanged(nameof(IsStatusPopoverActiveProgressIndeterminate));
        OnPropertyChanged(nameof(StatusPopoverActiveProgressPercent));
        OnPropertyChanged(nameof(StatusPopoverActiveProgressText));
        OnPropertyChanged(nameof(CanCancelStatusPopoverTask));
        OnPropertyChanged(nameof(HasStatusPopoverWarningCard));
        OnPropertyChanged(nameof(StatusPopoverWarningMessage));
        OnPropertyChanged(nameof(HasStatusPopoverWarningJump));
        Settings.ApplyUpdateSnapshot(_updateState, HasUpdateTierBImpact);
        NotifyUpdatePropertiesChanged();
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

    private sealed class PendingActivationBatch
    {
        public required ActivationBatchKind Kind { get; init; }

        public LifecycleMode? ChooseLifecycle { get; init; }

        public FileDeliveryMode? ChooseDelivery { get; init; }

        public List<string> Paths { get; } = [];

        public HashSet<string> SeenPaths { get; } = new(StringComparer.OrdinalIgnoreCase);

        public required CancellationTokenSource DelayCts { get; set; }

        public TaskCompletionSource Completion { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool Sealed { get; set; }
    }

    private sealed class NativeLaunchProgressSession : IDisposable
    {
        private readonly INativeNotificationService? _notifications;
        private readonly string _tag;
        private readonly string _group;
        private readonly string _targetLabel;
        private readonly bool _hasFilesToCopy;
        private readonly bool _isTargetAlreadyRunning;
        private readonly string? _cancelOperationId;
        private readonly Lock _sync = new();

        private int _totalSteps;
        private int _highestStepIndex;
        private uint _sequenceNumber;
        private string? _currentStepKey;
        private bool _hasShownInitialToast;
        private bool _isFinalized;

        public NativeLaunchProgressSession(
            INativeNotificationService? notifications,
            string tag,
            string group,
            string targetLabel,
            bool hasFilesToCopy,
            bool isVpnNetwork,
            bool isTargetAlreadyRunning,
            string? cancelOperationId = null)
        {
            _notifications = notifications;
            _tag = tag;
            _group = group;
            _targetLabel = targetLabel;
            _hasFilesToCopy = hasFilesToCopy;
            _isTargetAlreadyRunning = isTargetAlreadyRunning;
            _cancelOperationId = cancelOperationId;
            _totalSteps = isTargetAlreadyRunning && hasFilesToCopy
                ? 2
                : 2 + (hasFilesToCopy ? 1 : 0) + (isVpnNetwork ? 1 : 0);
        }

        public bool HasShownProgressToast
        {
            get
            {
                lock (_sync)
                {
                    return _hasShownInitialToast;
                }
            }
        }

        public void Start()
        {
            if (_isTargetAlreadyRunning && _hasFilesToCopy)
            {
                AdvanceToStep("Home.LaunchStepCopying", stepIndex: 1, reserveFinalStep: true);
            }
            else
            {
                AdvanceToStep("Home.LaunchStepPreparing", stepIndex: 1, reserveFinalStep: true);
            }
        }

        public void AdvanceToCopying()
        {
            int stepIndex = _isTargetAlreadyRunning ? 1 : 2;
            AdvanceToStep("Home.LaunchStepCopying", stepIndex, reserveFinalStep: true);
        }

        public void UpdateCopyProgress(double percent, string statusSummary, bool isIndeterminate)
        {
            lock (_sync)
            {
                if (_notifications is null || _isFinalized)
                {
                    return;
                }

                double progressFraction = isIndeterminate ? 0.0 : Math.Clamp(0.20 + (percent / 100.0 * 0.65), 0.20, 0.85);
                string valueString = isIndeterminate ? string.Empty : $"{(int)Math.Round(percent)}%";

                if (!_hasShownInitialToast)
                {
                    if (_notifications.IsMainWindowFocused)
                    {
                        return;
                    }

                    _hasShownInitialToast = true;
                    _sequenceNumber = 1;
                    _notifications.ShowProgress(
                        _tag,
                        _group,
                        Loc.Instance.NotifyStartingTitle,
                        _targetLabel,
                        statusSummary,
                        progressFraction,
                        valueString,
                        isIndeterminate: isIndeterminate,
                        cancelActionLabel: !string.IsNullOrWhiteSpace(_cancelOperationId) ? Loc.Instance.CommonCancel : null,
                        cancelOperationId: _cancelOperationId);
                }
                else
                {
                    _sequenceNumber++;
                    _notifications.UpdateProgress(
                        _tag,
                        _group,
                        _sequenceNumber,
                        statusSummary,
                        progressFraction,
                        valueString,
                        isIndeterminate: isIndeterminate);
                }
            }
        }

        public void AdvanceToConfiguringVpn()
        {
            int stepIndex = 2 + (_hasFilesToCopy ? 1 : 0);
            AdvanceToStep("Home.LaunchStepVpn", stepIndex, reserveFinalStep: true);
        }

        public void AdvanceToLaunching()
        {
            lock (_sync)
            {
                AdvanceToStepLocked("Home.LaunchStepLaunching", _totalSteps, reserveFinalStep: false);
            }
        }

        public void Complete(string sandboxIdToOpen, string? warningMessage)
        {
            lock (_sync)
            {
                if (_notifications is null || _isFinalized)
                {
                    return;
                }

                _isFinalized = true;
                if (!string.IsNullOrWhiteSpace(warningMessage))
                {
                    _notifications.Show(
                        Loc.Instance.NotifyStartedTitle,
                        $"{_targetLabel} — {warningMessage}",
                        NativeNotificationSeverity.Warning,
                        sandboxIdToOpen: sandboxIdToOpen,
                        tag: _tag,
                        group: _group);
                }
                else
                {
                    _notifications.Show(
                        Loc.Instance.NotifyStartedTitle,
                        _targetLabel,
                        NativeNotificationSeverity.Info,
                        sandboxIdToOpen: sandboxIdToOpen,
                        tag: _tag,
                        group: _group);
                }
            }
        }

        public void Fail(string errorMessage)
        {
            lock (_sync)
            {
                if (_notifications is null || _isFinalized)
                {
                    return;
                }

                _isFinalized = true;
                _notifications.Show(
                    Loc.Instance.NotifyFailedTitle,
                    errorMessage,
                    NativeNotificationSeverity.Error,
                    tag: _tag,
                    group: _group);
            }
        }

        public void Cancel()
        {
            lock (_sync)
            {
                if (_notifications is null || _isFinalized)
                {
                    return;
                }

                _isFinalized = true;
                if (_hasShownInitialToast)
                {
                    _notifications.Remove(_tag, _group);
                }
            }
        }

        public void Dispose()
        {
            Cancel();
        }

        private void AdvanceToStep(string stepKey, int stepIndex, bool reserveFinalStep)
        {
            lock (_sync)
            {
                AdvanceToStepLocked(stepKey, stepIndex, reserveFinalStep);
            }
        }

        private void AdvanceToStepLocked(string stepKey, int stepIndex, bool reserveFinalStep)
        {
            if (_notifications is null || _isFinalized)
            {
                return;
            }

            if (string.Equals(_currentStepKey, stepKey, StringComparison.Ordinal))
            {
                return;
            }

            if (reserveFinalStep && stepIndex <= _highestStepIndex)
            {
                return;
            }

            int minimumTotal = reserveFinalStep ? stepIndex + 1 : stepIndex;
            if (_totalSteps < minimumTotal)
            {
                _totalSteps = minimumTotal;
            }

            if (stepIndex > _highestStepIndex)
            {
                _highestStepIndex = stepIndex;
            }

            _currentStepKey = stepKey;

            double progressValue = ComputeProgressFraction(stepIndex, _totalSteps);
            string valueString = $"{stepIndex}/{_totalSteps}";
            string statusText = Loc.GetApp(stepKey);

            if (!_hasShownInitialToast)
            {
                if (_notifications.IsMainWindowFocused)
                {
                    return;
                }

                _hasShownInitialToast = true;
                _sequenceNumber = 1;
                _notifications.ShowProgress(
                    _tag,
                    _group,
                    Loc.Instance.NotifyStartingTitle,
                    _targetLabel,
                    statusText,
                    progressValue,
                    valueString,
                    cancelActionLabel: !string.IsNullOrWhiteSpace(_cancelOperationId) ? Loc.Instance.CommonCancel : null,
                    cancelOperationId: _cancelOperationId);
            }
            else
            {
                _sequenceNumber++;
                _notifications.UpdateProgress(
                    _tag,
                    _group,
                    _sequenceNumber,
                    statusText,
                    progressValue,
                    valueString);
            }
        }

        private static double ComputeProgressFraction(int stepIndex, int totalSteps)
        {
            if (totalSteps <= 1)
            {
                return 0.85;
            }

            if (stepIndex >= totalSteps)
            {
                return 0.85;
            }

            return totalSteps switch
            {
                2 => 0.30,
                3 => stepIndex == 1 ? 0.20 : 0.55,
                4 => stepIndex switch
                {
                    1 => 0.15,
                    2 => 0.40,
                    _ => 0.65,
                },
                _ => Math.Clamp((double)stepIndex / (totalSteps + 0.5), 0.15, 0.85),
            };
        }
    }
}
