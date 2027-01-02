using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;

namespace Sandvisor.App.ViewModels;

public sealed record AppTemplateFilterOption(string? TemplateId, string DisplayName);

public sealed partial class CompatiblePersistentSandboxOption : ObservableObject
{
    public CompatiblePersistentSandboxOption(string sandboxId, string name, bool isRunning)
    {
        SandboxId = sandboxId;
        Name = name;
        IsRunning = isRunning;
    }

    public string SandboxId { get; }

    public string Name { get; }

    public bool IsRunning { get; }

    /// <summary>
    /// Gets whether this is the choice without a sandbox yet. The app gets a new one the first time it opens.
    /// </summary>
    public bool IsNewSandbox => SandboxId.Length == 0;

    public string DisplayLabel => IsNewSandbox
        ? Loc.Instance.TopbarNewSandbox
        : IsRunning
            ? $"{Name} ({Loc.Instance.SandboxesStatusRunning})"
            : Name;

    public void RefreshLocalizedText() => OnPropertyChanged(nameof(DisplayLabel));
}

public sealed record AppRunningInstanceOption(
    string SandboxId,
    string SandboxName,
    LifecycleMode LifecycleMode,
    string BorderAccentHex);

public sealed partial class HiddenAppItemViewModel : ObservableObject
{
    public HiddenAppItemViewModel(
        SandboxAppEntry sourceEntry,
        string displayName,
        string templateName,
        string? wingetId,
        string? iconKey,
        bool needsLightBackdrop)
    {
        SourceEntry = sourceEntry;
        Id = sourceEntry.Id;
        TemplateId = sourceEntry.TemplateId;
        DisplayName = displayName;
        TemplateName = templateName;
        WingetId = wingetId;
        IconKey = iconKey;
        NeedsLightBackdrop = needsLightBackdrop;
    }

    public string Id { get; }

    public string TemplateId { get; }

    public SandboxAppEntry SourceEntry { get; set; }

    public string? WingetId { get; set; }

    public string? IconKey { get; set; }

    [ObservableProperty]
    public partial string DisplayName { get; set; }

    [ObservableProperty]
    public partial string TemplateName { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowLightIconPlate))]
    [NotifyPropertyChangedFor(nameof(ShowBareIconBitmap))]
    public partial bool NeedsLightBackdrop { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasIconBitmap))]
    [NotifyPropertyChangedFor(nameof(HasNoIconBitmap))]
    [NotifyPropertyChangedFor(nameof(ShowLightIconPlate))]
    [NotifyPropertyChangedFor(nameof(ShowBareIconBitmap))]
    public partial Bitmap? IconBitmap { get; set; }

    public bool HasIconBitmap => IconBitmap is not null;

    public bool HasNoIconBitmap => IconBitmap is null;

    public bool ShowLightIconPlate => HasIconBitmap && NeedsLightBackdrop;

    public bool ShowBareIconBitmap => HasIconBitmap && !NeedsLightBackdrop;
}

public sealed partial class AppLauncherTileViewModel : ObservableObject
{
    public AppLauncherTileViewModel(
        string id,
        string displayName,
        string templateId,
        string templateName,
        string appKey,
        string? wingetId,
        string? iconKey,
        bool needsLightBackdrop,
        GuestAppLaunchTarget? launchTarget,
        bool isPersisted,
        AppLaunchModePreference launchMode,
        string? boundPersistentSandboxId,
        string? boundPersistentSandboxName,
        AppReclickPreference reclickMode,
        NetworkProfileConfig? network,
        bool enableBehaviorMonitoring,
        GpuSettings? gpu,
        ClipboardMode? clipboard,
        string? borderAccentHex,
        bool hasDesktopShortcut,
        bool hasStartMenuShortcut)
    {
        Id = id;
        DisplayName = displayName;
        TemplateId = templateId;
        TemplateName = templateName;
        AppKey = appKey;
        WingetId = wingetId;
        IconKey = iconKey;
        NeedsLightBackdrop = needsLightBackdrop;
        LaunchTarget = launchTarget;
        IsPersisted = isPersisted;
        LaunchMode = launchMode;
        BoundPersistentSandboxId = boundPersistentSandboxId;
        BoundPersistentSandboxName = boundPersistentSandboxName;
        ReclickMode = reclickMode;
        Network = network;
        EnableBehaviorMonitoring = enableBehaviorMonitoring;
        Gpu = gpu;
        Clipboard = clipboard;
        BorderAccentHex = borderAccentHex;
        HasDesktopShortcut = hasDesktopShortcut;
        HasStartMenuShortcut = hasStartMenuShortcut;
    }

    public string Id { get; set; }

    public string TemplateId { get; }

    public string AppKey { get; }

    public string? WingetId { get; set; }

    public string? IconKey { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowLightIconPlate))]
    [NotifyPropertyChangedFor(nameof(ShowBareIconBitmap))]
    public partial bool NeedsLightBackdrop { get; set; }

    public GuestAppLaunchTarget? LaunchTarget { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasRememberedChoice))]
    public partial bool IsPersisted { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TileTooltip))]
    public partial string DisplayName { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TileTooltip))]
    public partial string TemplateName { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasIconBitmap))]
    [NotifyPropertyChangedFor(nameof(HasNoIconBitmap))]
    [NotifyPropertyChangedFor(nameof(ShowLightIconPlate))]
    [NotifyPropertyChangedFor(nameof(ShowBareIconBitmap))]
    public partial Bitmap? IconBitmap { get; set; }

    public bool HasIconBitmap => IconBitmap is not null;

    public bool HasNoIconBitmap => IconBitmap is null;

    public bool ShowLightIconPlate => HasIconBitmap && NeedsLightBackdrop;

    public bool ShowBareIconBitmap => HasIconBitmap && !NeedsLightBackdrop;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasEphemeralCue))]
    [NotifyPropertyChangedFor(nameof(HasPersistentCue))]
    [NotifyPropertyChangedFor(nameof(HasAnyMicroCue))]
    [NotifyPropertyChangedFor(nameof(ShowMicroCueStrip))]
    [NotifyPropertyChangedFor(nameof(ShowTemplateSubtitleFallback))]
    [NotifyPropertyChangedFor(nameof(HasRememberedChoice))]
    [NotifyPropertyChangedFor(nameof(PersistentCueTooltip))]
    [NotifyPropertyChangedFor(nameof(TileTooltip))]
    public partial AppLaunchModePreference LaunchMode { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PersistentCueTooltip))]
    public partial string? BoundPersistentSandboxId { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PersistentCueTooltip))]
    public partial string? BoundPersistentSandboxName { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasRememberedChoice))]
    public partial AppReclickPreference ReclickMode { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasOfflineCue))]
    [NotifyPropertyChangedFor(nameof(HasVpnCue))]
    [NotifyPropertyChangedFor(nameof(HasAnyMicroCue))]
    [NotifyPropertyChangedFor(nameof(ShowMicroCueStrip))]
    [NotifyPropertyChangedFor(nameof(ShowTemplateSubtitleFallback))]
    [NotifyPropertyChangedFor(nameof(TileTooltip))]
    public partial NetworkProfileConfig? Network { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasMonitoringCue))]
    [NotifyPropertyChangedFor(nameof(HasAnyMicroCue))]
    [NotifyPropertyChangedFor(nameof(ShowMicroCueStrip))]
    [NotifyPropertyChangedFor(nameof(ShowTemplateSubtitleFallback))]
    public partial bool EnableBehaviorMonitoring { get; set; }

    [ObservableProperty]
    public partial GpuSettings? Gpu { get; set; }

    [ObservableProperty]
    public partial ClipboardMode? Clipboard { get; set; }

    [ObservableProperty]
    public partial string? BorderAccentHex { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasShortcutCue))]
    [NotifyPropertyChangedFor(nameof(HasAnyMicroCue))]
    [NotifyPropertyChangedFor(nameof(ShowMicroCueStrip))]
    [NotifyPropertyChangedFor(nameof(ShowTemplateSubtitleFallback))]
    [NotifyPropertyChangedFor(nameof(DesktopShortcutMenuLabel))]
    public partial bool HasDesktopShortcut { get; set; }

    [ObservableProperty]
    public partial bool HasStartMenuShortcut { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasRunningInstances))]
    [NotifyPropertyChangedFor(nameof(ShowRunningBadge))]
    [NotifyPropertyChangedFor(nameof(RunningBadgeText))]
    [NotifyPropertyChangedFor(nameof(RunningBadgeTooltip))]
    [NotifyPropertyChangedFor(nameof(StopAllMenuLabel))]
    [NotifyPropertyChangedFor(nameof(TileTooltip))]
    public partial int RunningCount { get; set; }

    public IReadOnlyList<AppRunningInstanceOption> RunningInstances { get; set; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IconOpacity))]
    public partial bool IsLaunching { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotInstalling))]
    [NotifyPropertyChangedFor(nameof(IsUnavailable))]
    [NotifyPropertyChangedFor(nameof(IsAvailable))]
    [NotifyPropertyChangedFor(nameof(IconOpacity))]
    [NotifyPropertyChangedFor(nameof(ShowRunningBadge))]
    [NotifyPropertyChangedFor(nameof(ShowMicroCueStrip))]
    [NotifyPropertyChangedFor(nameof(ShowTemplateSubtitleFallback))]
    [NotifyPropertyChangedFor(nameof(HasRememberedChoice))]
    [NotifyPropertyChangedFor(nameof(TileTooltip))]
    [NotifyPropertyChangedFor(nameof(ShowInstallSpinner))]
    public partial bool IsInstalling { get; set; }

    /// <summary>
    /// Gets or sets whether the app is installed already and only waits for the rest of the job.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowInstallSpinner))]
    public partial bool IsInstallDone { get; set; }

    [ObservableProperty]
    public partial bool CanCancelInstall { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TileTooltip))]
    public partial string InstallStatusText { get; set; } = string.Empty;

    /// <summary>
    /// Gets or sets why the app cannot be started right now. An app is only available while its template is locked.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsUnavailable))]
    [NotifyPropertyChangedFor(nameof(IsAvailable))]
    [NotifyPropertyChangedFor(nameof(UnavailableText))]
    [NotifyPropertyChangedFor(nameof(IconOpacity))]
    [NotifyPropertyChangedFor(nameof(ShowMicroCueStrip))]
    [NotifyPropertyChangedFor(nameof(ShowTemplateSubtitleFallback))]
    [NotifyPropertyChangedFor(nameof(TileTooltip))]
    public partial AppUnavailableReason UnavailableReason { get; set; }

    public bool IsUnavailable => !IsInstalling && UnavailableReason != AppUnavailableReason.None;

    public bool IsAvailable => !IsUnavailable;

    public string UnavailableText => UnavailableReason switch
    {
        AppUnavailableReason.TemplateBeingEdited => Loc.Instance.AppsUnavailableEditing,
        AppUnavailableReason.TemplateNotLocked => Loc.Instance.AppsUnavailableNotLocked,
        AppUnavailableReason.TemplateUpdating => Loc.Instance.AppsUnavailableUpdating,
        AppUnavailableReason.TemplateLocking => Loc.GetApp("SoftwareStore.StageLocking"),
        _ => string.Empty,
    };

    public bool IsNotInstalling => !IsInstalling;

    public bool ShowInstallSpinner => IsInstalling && !IsInstallDone;

    public double IconOpacity => IsLaunching || IsInstalling || IsUnavailable ? 0.45 : 1.0;

    public bool HasRunningInstances => RunningCount > 0;

    public bool ShowRunningBadge => !IsInstalling && HasRunningInstances;

    public string RunningBadgeText => RunningCount > 99 ? "99+" : RunningCount.ToString(System.Globalization.CultureInfo.InvariantCulture);

    public string RunningBadgeTooltip => Loc.FormatApp("Apps.RunningCountTooltipFormat", RunningCount);

    public bool HasEphemeralCue => LaunchMode == AppLaunchModePreference.Ephemeral;

    public bool HasPersistentCue => LaunchMode == AppLaunchModePreference.Persistent;

    public bool HasOfflineCue => Network?.Mode == NetworkIsolationMode.AirGapped;

    public bool HasVpnCue => Network?.Mode == NetworkIsolationMode.VpnTunnel;

    public bool HasMonitoringCue => EnableBehaviorMonitoring;

    public bool HasShortcutCue => HasDesktopShortcut;

    public bool HasAnyMicroCue => HasEphemeralCue || HasPersistentCue || HasOfflineCue || HasVpnCue || HasMonitoringCue || HasShortcutCue;

    public bool ShowMicroCueStrip => !IsInstalling && !IsUnavailable && HasAnyMicroCue;

    public bool ShowTemplateSubtitleFallback => !IsInstalling && !IsUnavailable && !HasAnyMicroCue;

    public bool HasRememberedChoice => IsPersisted && !IsInstalling && (LaunchMode != AppLaunchModePreference.Ask || ReclickMode != AppReclickPreference.Ask);

    public string PersistentCueTooltip => string.IsNullOrWhiteSpace(BoundPersistentSandboxName)
        ? Loc.Instance.AppsTipLifecyclePersistent
        : Loc.FormatApp("Apps.TipLifecyclePersistentFormat", BoundPersistentSandboxName);

    public string DesktopShortcutMenuLabel => HasDesktopShortcut
        ? Loc.Instance.AppsMenuRemoveDesktopShortcut
        : Loc.Instance.AppsMenuCreateDesktopShortcut;

    public string StopAllMenuLabel => Loc.FormatApp("Apps.MenuStopAllFormat", RunningCount);

    /// <summary>
    /// Gets whether a software job works on the template, so that a click shows its progress.
    /// </summary>
    public bool HasInstallProgress => IsInstalling
        || UnavailableReason is AppUnavailableReason.TemplateUpdating or AppUnavailableReason.TemplateLocking;

    public string TileTooltip => HasInstallProgress
        ? Loc.FormatApp("Apps.InstallingTileTooltipFormat", TemplateName)
        : IsUnavailable
            ? Loc.FormatApp("Apps.UnavailableTooltipFormat", TemplateName)
            : HasRunningInstances
                ? $"{DisplayName} ({TemplateName}, {RunningBadgeTooltip})"
                : $"{DisplayName} ({TemplateName})";

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(RunningBadgeTooltip));
        OnPropertyChanged(nameof(PersistentCueTooltip));
        OnPropertyChanged(nameof(DesktopShortcutMenuLabel));
        OnPropertyChanged(nameof(StopAllMenuLabel));
        OnPropertyChanged(nameof(UnavailableText));
        OnPropertyChanged(nameof(TileTooltip));
    }
}

/// <summary>
/// What the Apps page asks the Templates page to do, so both pages always show the same template state.
/// </summary>
/// <param name="GetEditorState">Returns whether the template's editor runs and its desktop window is open.</param>
/// <param name="OpenEditorDesktopAsync">Opens the template's Windows desktop, or brings it to the front.</param>
/// <param name="LockAsync">Locks the template with the given ID and name.</param>
public sealed record AppTemplateActions(
    Func<string, TemplateEditorState> GetEditorState,
    Func<string, Task> OpenEditorDesktopAsync,
    Func<string, string, Task> LockAsync);

public sealed partial class AppsViewModel : ObservableObject, IDisposable
{
    private static readonly string[] s_knownCliOnlyWingetIds =
    [
        "Git.Git",
        "Microsoft.Git",
        "Python.Python",
        "OpenJS.NodeJS",
        "Microsoft.DotNet",
        "Microsoft.VCRedist",
        "Rustlang.Rust",
        "GoLang.Go",
        "Kitware.CMake",
        "LLVM.LLVM",
        "GnuWin32.",
        "cURL.cURL",
        "jqlang.jq",
        "BurntSushi.ripgrep",
        "sharkdp.fd",
        "sharkdp.bat",
        "junegunn.fzf",
        "ajeetdsouza.zoxide",
        "Microsoft.PowerShell",
        "astral-sh.uv",
        "pnpm.pnpm",
        "Oven-sh.Bun",
    ];

    private static readonly string[] s_knownCliOnlyDisplayPrefixes =
    [
        "Python 3.",
        "Python Launcher",
        "Node.js",
        "Git",
        "Microsoft .NET ",
        "Microsoft Visual C++",
        "CMake",
        "LLVM",
        "Go Programming Language",
        "Rust ",
        "OpenSSL",
        "Windows Software Development Kit",
    ];

    private static readonly string[] s_borderPalette =
    [
        "#0066CC",
        "#16A34A",
        "#D97706",
        "#DC2626",
        "#7C3AED",
        "#0891B2",
    ];

    private readonly ISandvisorBackendClient _backend;
    private readonly IRailSessionController _railController;
    private readonly SoftwareCatalogService _catalog;
    private readonly AppShortcutService _shortcutService;
    private readonly Func<Task> _refreshStateAsync;
    private readonly Func<RunningSandboxInfo, DeviceRedirectionSettings, CancellationToken, Task<bool>> _attachRailAsync;
    private readonly Func<NetworkProfileConfig, Action<NetworkProfileConfig>, Task> _openCustomNetworkAsync;
    private readonly ShellUiCallbacks _ui;
    private readonly AppTemplateActions _templateActions;
    private readonly Action<TemplateSoftwareJobState> _publishSoftwareJob;
    private readonly Action<string>? _openTemplateSoftwareModal;

    private SandvisorStateDocument? _lastState;
    private IReadOnlyList<RunningSandboxInfo> _lastRunning = [];
    private IReadOnlyList<HostGpuDeviceInfo> _lastHostGpus = [];
    private TemplateSoftwareJobState? _activeTemplateSoftwareJob;
    private bool _installingIconsFetchQueued;
    private bool _disposed;

    public AppsViewModel(
        ISandvisorBackendClient backend,
        IRailSessionController railController,
        SoftwareCatalogService catalog,
        AppShortcutService shortcutService,
        Func<Task> refreshStateAsync,
        Func<RunningSandboxInfo, DeviceRedirectionSettings, CancellationToken, Task<bool>> attachRailAsync,
        Func<NetworkProfileConfig, Action<NetworkProfileConfig>, Task> openCustomNetworkAsync,
        ShellUiCallbacks ui,
        AppTemplateActions templateActions,
        Action<TemplateSoftwareJobState> publishSoftwareJob,
        Action<string>? openTemplateSoftwareModal = null)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(railController);
        ArgumentNullException.ThrowIfNull(catalog);
        ArgumentNullException.ThrowIfNull(shortcutService);
        ArgumentNullException.ThrowIfNull(refreshStateAsync);
        ArgumentNullException.ThrowIfNull(attachRailAsync);
        ArgumentNullException.ThrowIfNull(openCustomNetworkAsync);
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(templateActions);
        ArgumentNullException.ThrowIfNull(publishSoftwareJob);

        _backend = backend;
        _railController = railController;
        _catalog = catalog;
        _shortcutService = shortcutService;
        _refreshStateAsync = refreshStateAsync;
        _attachRailAsync = attachRailAsync;
        _openCustomNetworkAsync = openCustomNetworkAsync;
        _ui = ui;
        _templateActions = templateActions;
        _publishSoftwareJob = publishSoftwareJob;
        _openTemplateSoftwareModal = openTemplateSoftwareModal;

        SettingsClipboardOptions =
        [
            new ClipboardOptionItem(ClipboardMode.Disabled),
            new ClipboardOptionItem(ClipboardMode.HostToGuestOnly),
            new ClipboardOptionItem(ClipboardMode.Bidirectional),
        ];

        ResetBorderSwatches(s_borderPalette[0]);

        TemplateFilterOptions.Add(new AppTemplateFilterOption(null, Loc.Instance.AppsFilterAllTemplates));
        SelectedTemplateFilter = TemplateFilterOptions[0];

        TemplateBlockingDialog = new TemplateBlockingDialogViewModel(
            backend,
            refreshStateAsync,
            () => (_lastState, _lastRunning),
            ui.ShowToast,
            () => _blockingCurrentUserSidProvider is not null
                ? _blockingCurrentUserSidProvider()
                : TemplateBlockingDialogViewModel.CurrentUserSid);
        TemplateBlockingDialog.PropertyChanged += OnTemplateBlockingDialogPropertyChanged;

        WizardStore = new SoftwareStoreViewModel(
            catalog,
            SoftwareStoreUsage.AddApps,
            new SoftwareStoreActions(StartManualInstallAsync));
        WizardStore.SelectionChanged += NotifyWizardSelectionChanged;
        WizardResult = new SoftwareJobResultViewModel(
            RetryFailedAppsAsync,
            item => item.BindIcon(_catalog, FindTemplate(WizardResult?.Job?.TemplateId ?? _wizardJob?.TemplateId)));

        _catalog.IconsUpdated += OnCatalogIconsUpdated;
        SandvisorLocalizer.LanguageChanged += OnLanguageChanged;
    }

    public ObservableCollection<AppLauncherTileViewModel> AllApps { get; } = [];

    public ObservableCollection<AppLauncherTileViewModel> VisibleApps { get; } = [];

    /// <summary>
    /// Gets what the grid shows: the visible template tiles, then the visible apps.
    /// </summary>
    public ObservableCollection<object> GridItems { get; } = [];

    public ObservableCollection<HiddenAppItemViewModel> HiddenApps { get; } = [];

    public ObservableCollection<AppTemplateFilterOption> TemplateFilterOptions { get; } = [];

    public ObservableCollection<CompatiblePersistentSandboxOption> CompatibleSandboxes { get; } = [];

    /// <summary>
    /// Gets the choices in the app settings: a new sandbox, then <see cref="CompatibleSandboxes"/>.
    /// </summary>
    public ObservableCollection<CompatiblePersistentSandboxOption> SettingsSandboxOptions { get; } = [];

    public ObservableCollection<AppRunningInstanceOption> SettingsRunningInstances { get; } = [];

    public ObservableCollection<ColorSwatchItem> SettingsBorderSwatches { get; } = [];

    public IReadOnlyList<ClipboardOptionItem> SettingsClipboardOptions { get; }

    public TemplateBlockingDialogViewModel TemplateBlockingDialog { get; }

    public bool IsTemplateBlockingDialogOpen => TemplateBlockingDialog.IsOpen;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsFilterAllActive))]
    [NotifyPropertyChangedFor(nameof(IsFilterRunningActive))]
    public partial bool FilterRunningOnly { get; set; }

    public bool IsFilterAllActive => !FilterRunningOnly;

    public bool IsFilterRunningActive => FilterRunningOnly;

    [ObservableProperty]
    public partial string SearchText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial AppTemplateFilterOption? SelectedTemplateFilter { get; set; }

    [ObservableProperty]
    public partial bool ShowTemplateFilterDropdown { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowEmptyState))]
    [NotifyPropertyChangedFor(nameof(ShowAllHiddenEmptyState))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarFilters))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRow))]
    [NotifyPropertyChangedFor(nameof(ShowSearchEmptyState))]
    [NotifyPropertyChangedFor(nameof(ShowAppsGrid))]
    [NotifyPropertyChangedFor(nameof(FilterAllText))]
    public partial int TotalAppsCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasHiddenApps))]
    [NotifyPropertyChangedFor(nameof(ShowToolbarRow))]
    [NotifyPropertyChangedFor(nameof(ShowEmptyState))]
    [NotifyPropertyChangedFor(nameof(ShowAllHiddenEmptyState))]
    [NotifyPropertyChangedFor(nameof(HiddenAppsButtonTooltip))]
    [NotifyPropertyChangedFor(nameof(AllHiddenEmptyDesc))]
    [NotifyPropertyChangedFor(nameof(AllHiddenViewButtonText))]
    public partial int HiddenAppsCount { get; set; }

    [ObservableProperty]
    public partial bool IsHiddenAppsPopoverOpen { get; set; }

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RestoreHiddenAppCommand))]
    [NotifyCanExecuteChangedFor(nameof(RestoreAllHiddenAppsCommand))]
    public partial bool IsRestoringHiddenApps { get; set; }

    private bool CanRestoreHiddenApps() => !IsRestoringHiddenApps;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FilterRunningText))]
    public partial int RunningAppsCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSearchEmptyState))]
    [NotifyPropertyChangedFor(nameof(ShowAppsGrid))]
    public partial int VisibleAppsCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowEmptyState))]
    [NotifyPropertyChangedFor(nameof(ShowAllHiddenEmptyState))]
    public partial int TemplateTilesCount { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSearchEmptyState))]
    [NotifyPropertyChangedFor(nameof(ShowAppsGrid))]
    public partial int VisibleTemplateTilesCount { get; set; }

    public string FilterAllText => Loc.FormatApp("Apps.FilterAllFormat", TotalAppsCount);

    public string FilterRunningText => Loc.FormatApp("Apps.FilterRunningFormat", RunningAppsCount);

    public bool HasHiddenApps => HiddenAppsCount > 0;

    public bool ShowToolbarFilters => TotalAppsCount > 0;

    public bool ShowToolbarRow => ShowToolbarFilters || HasHiddenApps;

    public bool ShowEmptyState => TotalAppsCount == 0 && TemplateTilesCount == 0 && HiddenAppsCount == 0;

    public bool ShowAllHiddenEmptyState => TotalAppsCount == 0 && TemplateTilesCount == 0 && HiddenAppsCount > 0;

    public bool ShowSearchEmptyState => TotalAppsCount > 0 && !ShowAppsGrid;

    public bool ShowAppsGrid => VisibleAppsCount > 0 || VisibleTemplateTilesCount > 0;

    public string HiddenAppsButtonTooltip => Loc.FormatApp("Apps.HiddenButtonTooltipFormat", HiddenAppsCount);

    public string AllHiddenEmptyDesc => Loc.FormatApp("Apps.AllHiddenEmptyDescFormat", HiddenAppsCount);

    public string AllHiddenViewButtonText => Loc.FormatApp("Apps.AllHiddenViewButtonFormat", HiddenAppsCount);

    [ObservableProperty]
    public partial bool IsHostEnvironmentReady { get; set; } = true;

    public bool CanAddApps => IsHostEnvironmentReady && _lastState is { BaseImages.Count: > 0 };

    public string? AddAppsDisabledTooltip => CanAddApps ? null : Loc.Instance.AppsAddDisabledHint;

    // ---------- Modal 1: First-Launch Mode Prompt ----------

    [ObservableProperty]
    public partial bool IsFirstLaunchModalOpen { get; set; }

    [ObservableProperty]
    public partial AppLauncherTileViewModel? FirstLaunchTargetApp { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsFirstLaunchEphemeral))]
    [NotifyPropertyChangedFor(nameof(IsFirstLaunchPersistent))]
    [NotifyPropertyChangedFor(nameof(ShowFirstLaunchPersistentOptions))]
    public partial bool FirstLaunchUsePersistent { get; set; }

    public bool IsFirstLaunchEphemeral => !FirstLaunchUsePersistent;

    public bool IsFirstLaunchPersistent => FirstLaunchUsePersistent;

    public bool ShowFirstLaunchPersistentOptions => FirstLaunchUsePersistent;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsFirstLaunchNewPersistent))]
    [NotifyPropertyChangedFor(nameof(IsFirstLaunchExistingPersistent))]
    public partial bool FirstLaunchUseExistingSandbox { get; set; }

    public bool IsFirstLaunchNewPersistent => !FirstLaunchUseExistingSandbox;

    public bool IsFirstLaunchExistingPersistent => FirstLaunchUseExistingSandbox;

    [ObservableProperty]
    public partial string FirstLaunchNewSandboxName { get; set; } = string.Empty;

    [ObservableProperty]
    public partial CompatiblePersistentSandboxOption? FirstLaunchSelectedSandbox { get; set; }

    [ObservableProperty]
    public partial bool FirstLaunchRememberChoice { get; set; } = true;

    public bool HasCompatibleSandboxesForFirstLaunch => CompatibleSandboxes.Count > 0;

    public string? FirstLaunchExistingSandboxTooltip => HasCompatibleSandboxesForFirstLaunch
        ? null
        : Loc.Instance.AppsLaunchPromptNoCompatible;

    public string FirstLaunchSubtitle => FirstLaunchTargetApp is null
        ? string.Empty
        : Loc.FormatApp("Apps.LaunchPromptSubtitleFormat", FirstLaunchTargetApp.TemplateName);

    public string FirstLaunchCompatibleHint => FirstLaunchTargetApp is null
        ? string.Empty
        : Loc.FormatApp("Apps.LaunchPromptCompatibleHintFormat", FirstLaunchTargetApp.TemplateName);

    public string FirstLaunchPolicySummary => FirstLaunchTargetApp is null
        ? string.Empty
        : Loc.FormatApp(
            "Apps.LaunchPromptPolicySummaryFormat",
            FormatNetworkShortLabel(FirstLaunchTargetApp.Network),
            FirstLaunchTargetApp.EnableBehaviorMonitoring
                ? Loc.GetApp("Apps.MonitoringStateOn")
                : Loc.GetApp("Apps.MonitoringStateOff"));

    // ---------- Modal 2: Running Instance Re-Click Prompt ----------

    [ObservableProperty]
    public partial bool IsRunningChoiceModalOpen { get; set; }

    [ObservableProperty]
    public partial AppLauncherTileViewModel? RunningChoiceTargetApp { get; set; }

    [ObservableProperty]
    public partial bool RunningChoiceIsPersistentBound { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsRunningChoiceFocus))]
    [NotifyPropertyChangedFor(nameof(IsRunningChoiceNew))]
    [NotifyPropertyChangedFor(nameof(IsRunningChoiceSameWindow))]
    public partial AppReclickPreference RunningChoiceSelection { get; set; } = AppReclickPreference.LaunchNewInstance;

    public bool IsRunningChoiceFocus => RunningChoiceSelection == AppReclickPreference.FocusExisting;

    public bool IsRunningChoiceNew => RunningChoiceSelection == AppReclickPreference.LaunchNewInstance;

    public bool IsRunningChoiceSameWindow => RunningChoiceSelection == AppReclickPreference.OpenWindowInSameSandbox;

    [ObservableProperty]
    public partial bool RunningChoiceRemember { get; set; }

    public string RunningChoiceTitle => RunningChoiceTargetApp is null
        ? string.Empty
        : Loc.FormatApp("Apps.RunningTitleFormat", RunningChoiceTargetApp.DisplayName);

    public string RunningChoiceSubtitle => RunningChoiceTargetApp is null
        ? string.Empty
        : Loc.FormatApp("Apps.RunningSubtitleFormat", RunningChoiceTargetApp.RunningCount);

    public string RunningChoiceOpenNewDesc => RunningChoiceTargetApp is null
        ? string.Empty
        : Loc.FormatApp("Apps.RunningOpenNewDescFormat", RunningChoiceTargetApp.RunningCount + 1);

    public string RunningChoiceSwitchDesc => RunningChoiceTargetApp is { BoundPersistentSandboxName.Length: > 0 } && RunningChoiceIsPersistentBound
        ? Loc.FormatApp("Apps.RunningSwitchNamedDescFormat", RunningChoiceTargetApp.BoundPersistentSandboxName)
        : Loc.Instance.AppsRunningSwitchDesc;

    // ---------- Modal 3: Per-App Settings Modal ----------

    [ObservableProperty]
    public partial bool IsAppSettingsModalOpen { get; set; }

    [ObservableProperty]
    public partial AppLauncherTileViewModel? SettingsTargetApp { get; set; }

    [ObservableProperty]
    public partial string SettingsDisplayName { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSettingsModeAsk))]
    [NotifyPropertyChangedFor(nameof(IsSettingsModeTemp))]
    [NotifyPropertyChangedFor(nameof(IsSettingsModePersist))]
    [NotifyPropertyChangedFor(nameof(ShowSettingsBoundSandboxRow))]
    [NotifyPropertyChangedFor(nameof(SettingsReclickNewLabel))]
    public partial AppLaunchModePreference SettingsLaunchMode { get; set; }

    public bool IsSettingsModeAsk => SettingsLaunchMode == AppLaunchModePreference.Ask;

    public bool IsSettingsModeTemp => SettingsLaunchMode == AppLaunchModePreference.Ephemeral;

    public bool IsSettingsModePersist => SettingsLaunchMode == AppLaunchModePreference.Persistent;

    public bool ShowSettingsBoundSandboxRow => SettingsLaunchMode == AppLaunchModePreference.Persistent;

    public bool HasSettingsCompatibleSandboxes => CompatibleSandboxes.Count > 0;

    public bool ShowSettingsBoundSandboxAutoCreateHint => ShowSettingsBoundSandboxRow && !HasSettingsCompatibleSandboxes;

    public bool ShowSettingsBoundSandboxPicker => ShowSettingsBoundSandboxRow && HasSettingsCompatibleSandboxes;

    [ObservableProperty]
    public partial CompatiblePersistentSandboxOption? SettingsBoundSandbox { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSettingsReclickAsk))]
    [NotifyPropertyChangedFor(nameof(IsSettingsReclickFocus))]
    [NotifyPropertyChangedFor(nameof(IsSettingsReclickNew))]
    public partial AppReclickPreference SettingsReclickMode { get; set; }

    public bool IsSettingsReclickAsk => SettingsReclickMode == AppReclickPreference.Ask;

    public bool IsSettingsReclickFocus => SettingsReclickMode == AppReclickPreference.FocusExisting;

    public bool IsSettingsReclickNew => SettingsReclickMode is AppReclickPreference.LaunchNewInstance or AppReclickPreference.OpenWindowInSameSandbox;

    public string SettingsReclickNewLabel => SettingsLaunchMode == AppLaunchModePreference.Persistent
        ? Loc.Instance.AppsSettingsReclickSameWindow
        : Loc.Instance.AppsSettingsReclickNewInstance;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSettingsNetOffline))]
    [NotifyPropertyChangedFor(nameof(IsSettingsNetInternet))]
    [NotifyPropertyChangedFor(nameof(IsSettingsNetCustom))]
    public partial NetworkIsolationMode SettingsNetworkMode { get; set; } = NetworkIsolationMode.InternetOnly;

    public bool IsSettingsNetOffline => SettingsNetworkMode == NetworkIsolationMode.AirGapped;

    public bool IsSettingsNetInternet => SettingsNetworkMode == NetworkIsolationMode.InternetOnly;

    public bool IsSettingsNetCustom => SettingsNetworkMode is NetworkIsolationMode.StandardNat or NetworkIsolationMode.Transparent or NetworkIsolationMode.VpnTunnel;

    private NetworkProfileConfig? _settingsCustomNetwork;
    private NetworkProfileConfig? _settingsInitialNetwork;
    private bool _settingsInitialGpuEnabled;
    private ClipboardMode _settingsInitialClipboard;
    private string _settingsInitialBorderAccentHex = string.Empty;

    [ObservableProperty]
    public partial bool SettingsBehaviorMonitoring { get; set; }

    [ObservableProperty]
    public partial bool SettingsGpuEnabled { get; set; }

    public bool CanToggleSettingsGpu => _lastHostGpus.Count > 0;

    public string? SettingsGpuDisabledTooltip => CanToggleSettingsGpu
        ? null
        : Loc.Instance.SandboxesGpuNoDeviceFound;

    [ObservableProperty]
    public partial ClipboardOptionItem? SettingsSelectedClipboard { get; set; }

    [ObservableProperty]
    public partial string SettingsBorderAccentHex { get; set; } = "#0066CC";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSettingsShortcutPreview))]
    public partial bool SettingsDesktopShortcut { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowSettingsShortcutPreview))]
    public partial bool SettingsStartMenuShortcut { get; set; }

    public bool ShowSettingsShortcutPreview => SettingsDesktopShortcut || SettingsStartMenuShortcut;

    [ObservableProperty]
    public partial string SettingsShortcutPreviewName { get; set; } = string.Empty;

    public bool HasSettingsRunningInstances => SettingsRunningInstances.Count > 0;

    public string SettingsRunningHeader => Loc.FormatApp("Apps.SettingsRunningInstancesFormat", SettingsRunningInstances.Count);

    public bool HasAnyModalOpen => IsFirstLaunchModalOpen
        || IsRunningChoiceModalOpen
        || IsAppSettingsModalOpen
        || IsAddAppWizardOpen
        || IsManualInstallDialogOpen
        || IsNewAppsModalOpen;

    // ---------- Public State Synchronization ----------

    public void UpdateFromState(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> running,
        IReadOnlyList<HostGpuDeviceInfo> hostGpus,
        bool isHostEnvironmentReady,
        TemplateSoftwareJobState? activeTemplateSoftwareJob = null)
    {
        ArgumentNullException.ThrowIfNull(state);

        SyncWizardJob(activeTemplateSoftwareJob);
        SandvisorStateDocument? previousState = _lastState;
        _lastState = state;
        _lastRunning = running ?? [];
        _lastHostGpus = hostGpus ?? [];
        IsHostEnvironmentReady = isHostEnvironmentReady;

        _activeTemplateSoftwareJob = activeTemplateSoftwareJob is { IsRunning: true } j ? j : null;

        OnPropertyChanged(nameof(CanAddApps));
        OnPropertyChanged(nameof(AddAppsDisabledTooltip));
        OnPropertyChanged(nameof(CanToggleSettingsGpu));
        OnPropertyChanged(nameof(SettingsGpuDisabledTooltip));

        ReconcileAppsFromState(state, _lastRunning);
        AdoptRetryOfSoftwareWindow(activeTemplateSoftwareJob);
        RemoveShortcutsOfRemovedApps(previousState, state);
        ReportFinishedSoftwareChecks(previousState, state);

        if (TemplateBlockingDialog.IsOpen)
        {
            TemplateBlockingDialog.SyncLiveState(state, _lastRunning);
        }

        RefreshWizardTemplatesFromState(state);
    }

    public void SyncTemplateSoftwareJob(TemplateSoftwareJobState? job)
    {
        SyncWizardJob(job);
        TemplateSoftwareJobState? next = job is { IsRunning: true } j ? j : null;
        if (_activeTemplateSoftwareJob is null && next is null)
        {
            return;
        }

        _activeTemplateSoftwareJob = next;
        if (_lastState is not null)
        {
            ReconcileAppsFromState(_lastState, _lastRunning);
            RefreshWizardTemplatesFromState(_lastState);
        }
    }

    /// <summary>
    /// Returns whether the open wizard shows the progress of the job in the given template.
    /// </summary>
    public bool IsShowingInstallOf(string templateId) =>
        IsAddAppWizardOpen
        && WizardStep == 3
        && string.Equals(_wizardActiveSoftwareJobTemplateId, templateId, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Returns whether the wizard installs apps into the given template. Without a job yet, its chosen apps tell.
    /// </summary>
    public bool IsInstallingInto(string templateId) =>
        IsWizardInstallInFlight
        && (_wizardActiveSoftwareJobTemplateId is { } jobTemplateId
            ? string.Equals(jobTemplateId, templateId, StringComparison.OrdinalIgnoreCase)
            : _pendingAppRegistrations.ContainsKey(templateId));

    public void OpenActiveInstallProgress(string? templateId = null)
    {
        IsHiddenAppsPopoverOpen = false;
        if (string.IsNullOrWhiteSpace(templateId) ? IsWizardInstallInFlight : IsInstallingInto(templateId))
        {
            WizardStep = 3;
            IsAddAppWizardOpen = true;
            return;
        }

        string? jobTemplateId = !string.IsNullOrWhiteSpace(templateId)
            ? templateId
            : _activeTemplateSoftwareJob?.TemplateId;
        if (!string.IsNullOrWhiteSpace(jobTemplateId))
        {
            _openTemplateSoftwareModal?.Invoke(jobTemplateId);
        }
    }

    [RelayCommand]
    private void ViewInstallProgressForTile(AppLauncherTileViewModel? tile)
    {
        OpenActiveInstallProgress(tile?.TemplateId);
    }

    [RelayCommand]
    private async Task CancelInstallForTileAsync(AppLauncherTileViewModel? tile)
    {
        if (tile is null || !tile.IsInstalling)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(tile.TemplateId) ? IsWizardInstallInFlight : IsInstallingInto(tile.TemplateId))
        {
            await CancelAddAppWizardAsync();
            return;
        }

        if (!string.IsNullOrWhiteSpace(tile.TemplateId))
        {
            await StopSoftwareJobAsync(tile.TemplateId);
        }
    }

    public async Task HandleExternalAppLaunchAsync(string appId)
    {
        if (_disposed || string.IsNullOrWhiteSpace(appId))
        {
            return;
        }

        string trimmed = appId.Trim();
        AppLauncherTileViewModel? tile = FindTileById(trimmed);
        bool isStateFresh = false;
        if (tile is null)
        {
            SandvisorStateDocument? lastState = _lastState;
            await _refreshStateAsync();
            isStateFresh = !ReferenceEquals(lastState, _lastState);
            tile = FindTileById(trimmed);
        }

        if (tile is null
            && isStateFresh
            && !HasSavedApp(_lastState, trimmed)
            && _shortcutService.GetShortcutStatus(trimmed) is { HasDesktopShortcut: true } or { HasStartMenuShortcut: true }
            && TryRemoveShortcuts(trimmed))
        {
            // The app was removed while this window was closed, so its shortcut was still there.
            _ui.ShowInfoToast(Loc.GetApp("Apps.ToastShortcutRemoved"), Loc.GetApp("Apps.ToastShortcutRemovedBody"));
            return;
        }

        if (tile is null)
        {
            _ui.ShowToast(Loc.Instance.CommonError, SandvisorLocalizer.Format("ServiceErr.NotFound", trimmed), ToastSeverity.Error);
            return;
        }

        await ClickAppAsync(tile);
    }

    // ---------- Filter & Search Commands ----------

    [RelayCommand]
    private void SetFilterAll()
    {
        FilterRunningOnly = false;
        RebuildVisibleApps();
    }

    [RelayCommand]
    private void SetFilterRunning()
    {
        FilterRunningOnly = true;
        RebuildVisibleApps();
    }

    [RelayCommand]
    private void ClearFilters()
    {
        SearchText = string.Empty;
        FilterRunningOnly = false;
        if (TemplateFilterOptions.Count > 0)
        {
            SelectedTemplateFilter = TemplateFilterOptions[0];
        }

        RebuildVisibleApps();
    }

    partial void OnSearchTextChanged(string value) => RebuildVisibleApps();

    partial void OnSelectedTemplateFilterChanged(AppTemplateFilterOption? value) => RebuildVisibleApps();

    // ---------- Tile Interaction Commands ----------

    [RelayCommand]
    private async Task ClickAppAsync(AppLauncherTileViewModel? tile)
    {
        if (tile is null || tile.IsLaunching)
        {
            return;
        }

        if (tile.HasInstallProgress)
        {
            OpenActiveInstallProgress(tile.TemplateId);
            return;
        }

        if (tile.IsUnavailable)
        {
            _ui.ShowInfoToast(tile.DisplayName, tile.TileTooltip);
            return;
        }

        if (!IsHostEnvironmentReady)
        {
            _ui.ShowToast(Loc.Instance.CommonError, Loc.Instance.HomeEnvBlockedTooltip, ToastSeverity.Warning);
            return;
        }

        // Case 1: Already has >= 1 running instance.
        if (tile.RunningCount > 0)
        {
            switch (tile.ReclickMode)
            {
                case AppReclickPreference.FocusExisting:
                    await FocusRunningAppAsync(tile);
                    return;
                case AppReclickPreference.LaunchNewInstance:
                    await LaunchAppEphemeralAsync(tile);
                    return;
                case AppReclickPreference.OpenWindowInSameSandbox:
                    if (tile.RunningInstances.Count > 0)
                    {
                        await LaunchAppInExistingSandboxAsync(tile, tile.RunningInstances[0].SandboxId);
                        return;
                    }

                    break;
            }

            OpenRunningChoiceModal(tile);
            return;
        }

        // Case 2: Not running — honor remembered LaunchMode.
        if (tile.LaunchMode == AppLaunchModePreference.Ephemeral)
        {
            await LaunchAppEphemeralAsync(tile);
            return;
        }

        if (tile.LaunchMode == AppLaunchModePreference.Persistent)
        {
            if (string.IsNullOrWhiteSpace(tile.BoundPersistentSandboxId))
            {
                // Persistent mode was pre-configured (e.g. from Add App wizard or Settings) before a sandbox
                // was created -> automatically create and bind a persistent sandbox on first launch.
                RunningSandboxInfo? created = await LaunchAppNewPersistentAsync(tile, tile.DisplayName);
                if (created is not null)
                {
                    tile.BoundPersistentSandboxId = created.SandboxId;
                    tile.BoundPersistentSandboxName = created.Name;
                    _ = await PersistTilePreferencesAsync(tile);
                }

                return;
            }

            if (FindCompatiblePersistentSandbox(tile.TemplateId, tile.BoundPersistentSandboxId) is not null)
            {
                await LaunchAppInExistingSandboxAsync(tile, tile.BoundPersistentSandboxId);
                return;
            }

            // Previously bound persistent sandbox was deleted -> clear stale binding and prompt gently (pre-selecting Persistent).
            tile.LaunchMode = AppLaunchModePreference.Ask;
            tile.ReclickMode = tile.ReclickMode.AlignTo(tile.LaunchMode);
            tile.BoundPersistentSandboxId = null;
            tile.BoundPersistentSandboxName = null;
            _ = PersistTilePreferencesAsync(tile);
            _ui.ShowToast(
                Loc.GetApp("Apps.ToastBoundSandboxMissing"),
                Loc.GetApp("Apps.ToastBoundSandboxMissingBody"),
                ToastSeverity.Warning);
            OpenFirstLaunchModal(tile, defaultPersistent: true);
            return;
        }

        OpenFirstLaunchModal(tile);
    }

    [RelayCommand]
    private Task LaunchNewTemporaryInstanceAsync(AppLauncherTileViewModel? tile)
    {
        if (tile is null || tile.IsLaunching || tile.IsInstalling || tile.IsUnavailable)
        {
            return Task.CompletedTask;
        }

        if (!IsHostEnvironmentReady)
        {
            _ui.ShowToast(Loc.Instance.CommonError, Loc.Instance.HomeEnvBlockedTooltip, ToastSeverity.Warning);
            return Task.CompletedTask;
        }

        return LaunchAppEphemeralAsync(tile);
    }

    [RelayCommand]
    private Task SwitchToRunningWindowAsync(AppLauncherTileViewModel? tile)
    {
        return tile is null ? Task.CompletedTask : FocusRunningAppAsync(tile);
    }

    [RelayCommand]
    private async Task StopAllInstancesForAppAsync(AppLauncherTileViewModel? tile)
    {
        if (tile is null || tile.RunningInstances.Count == 0)
        {
            return;
        }

        IReadOnlyList<AppRunningInstanceOption> snapshot = tile.RunningInstances;
        for (int i = 0; i < snapshot.Count; i++)
        {
            await StopSingleInstanceCoreAsync(snapshot[i].SandboxId);
        }

        await _refreshStateAsync();
    }

    [RelayCommand]
    private async Task ToggleDesktopShortcutFromMenuAsync(AppLauncherTileViewModel? tile)
    {
        if (tile is null || tile.IsInstalling)
        {
            return;
        }

        bool nextDesktop = !tile.HasDesktopShortcut;
        if (!tile.IsPersisted && !await PersistTilePreferencesAsync(tile))
        {
            return;
        }

        AppShortcutStatus status = _shortcutService.ApplyShortcuts(
            tile.Id,
            tile.DisplayName,
            tile.IconBitmap,
            createDesktopShortcut: nextDesktop,
            createStartMenuShortcut: tile.HasStartMenuShortcut);
        tile.HasDesktopShortcut = status.HasDesktopShortcut;
        tile.HasStartMenuShortcut = status.HasStartMenuShortcut;
        _ui.ShowInfoToast(
            nextDesktop ? Loc.GetApp("Apps.ToastShortcutCreated") : Loc.GetApp("Apps.ToastShortcutRemoved"),
            tile.DisplayName);
    }

    [RelayCommand]
    private async Task DuplicateProfileAsync(AppLauncherTileViewModel? tile)
    {
        if (tile is null || tile.IsInstalling)
        {
            return;
        }

        // Persist the original auto-discovered tile first so duplicating does not shadow/hide the original.
        if (!tile.IsPersisted && !await PersistTilePreferencesAsync(tile))
        {
            return;
        }

        string copyName = AllocateDuplicateDisplayName(tile.DisplayName);
        var entry = new SandboxAppEntry(
            Id: string.Empty,
            OwnerSid: string.Empty,
            DisplayName: copyName,
            TemplateId: tile.TemplateId,
            AppKey: tile.AppKey,
            WingetId: tile.WingetId,
            IconKey: tile.IconKey,
            NeedsLightBackdrop: tile.NeedsLightBackdrop,
            LaunchTarget: tile.LaunchTarget,
            LaunchMode: AppDefaults.LaunchMode,
            BoundPersistentSandboxId: null,
            ReclickMode: AppDefaults.ReclickMode,
            Network: tile.Network,
            EnableBehaviorMonitoring: tile.EnableBehaviorMonitoring,
            Gpu: tile.Gpu,
            Clipboard: tile.Clipboard,
            BorderAccentHex: tile.BorderAccentHex,
            IsHidden: false);

        IpcResponse resp = await _backend.UpsertSandboxAppAsync(entry);
        if (!resp.Success)
        {
            _ui.ShowErrorDialog(resp.ErrorMessage ?? Loc.Instance.CommonError);
            return;
        }

        await _refreshStateAsync();
        _ui.ShowInfoToast(Loc.FormatApp("Apps.ToastDuplicatedFormat", copyName), tile.TemplateName);
    }

    [RelayCommand]
    private async Task ResetRememberedChoiceAsync(AppLauncherTileViewModel? tile)
    {
        if (tile is null || tile.IsInstalling)
        {
            return;
        }

        tile.LaunchMode = AppLaunchModePreference.Ask;
        tile.BoundPersistentSandboxId = null;
        tile.BoundPersistentSandboxName = null;
        tile.ReclickMode = AppReclickPreference.Ask;
        await PersistTilePreferencesAsync(tile);
        _ui.ShowInfoToast(Loc.FormatApp("Apps.ToastChoiceResetFormat", tile.DisplayName), string.Empty);
    }

    [RelayCommand]
    private async Task HideAppAsync(AppLauncherTileViewModel? tile)
    {
        if (tile is null || tile.IsInstalling)
        {
            return;
        }

        _shortcutService.RemoveShortcuts(tile.Id);
        tile.HasDesktopShortcut = false;
        tile.HasStartMenuShortcut = false;

        var hiddenEntry = BuildEntryFromTile(tile) with
        {
            Id = tile.IsPersisted ? tile.Id : string.Empty,
            IsHidden = true,
        };
        IpcResponse resp = await _backend.UpsertSandboxAppAsync(hiddenEntry);
        if (!resp.Success)
        {
            _ui.ShowErrorDialog(resp.ErrorMessage ?? Loc.Instance.CommonError);
            return;
        }

        IsAppSettingsModalOpen = false;
        await _refreshStateAsync();
        _ui.ShowInfoToast(
            Loc.FormatApp("Apps.ToastHiddenTitleFormat", tile.DisplayName),
            Loc.Instance.AppsToastHiddenBody);
    }

    [RelayCommand]
    private void ToggleHiddenAppsPopover()
    {
        if (!HasHiddenApps)
        {
            IsHiddenAppsPopoverOpen = false;
            return;
        }

        IsHiddenAppsPopoverOpen = !IsHiddenAppsPopoverOpen;
    }

    [RelayCommand]
    private void OpenHiddenAppsPopover()
    {
        if (HasHiddenApps)
        {
            IsHiddenAppsPopoverOpen = true;
        }
    }

    [RelayCommand]
    private void CloseHiddenAppsPopover()
    {
        IsHiddenAppsPopoverOpen = false;
    }

    [RelayCommand(CanExecute = nameof(CanRestoreHiddenApps))]
    private async Task RestoreHiddenAppAsync(HiddenAppItemViewModel? item)
    {
        if (item is null || IsRestoringHiddenApps)
        {
            return;
        }

        IsRestoringHiddenApps = true;
        try
        {
            IpcResponse resp = await _backend.UpsertSandboxAppAsync(item.SourceEntry with { IsHidden = false });
            if (!resp.Success)
            {
                _ui.ShowErrorDialog(resp.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            string restoredName = item.DisplayName;
            await _refreshStateAsync();
            if (HiddenAppsCount == 0)
            {
                IsHiddenAppsPopoverOpen = false;
            }

            _ui.ShowInfoToast(Loc.FormatApp("Apps.ToastRestoredTitleFormat", restoredName), string.Empty);
        }
        finally
        {
            IsRestoringHiddenApps = false;
        }
    }

    [RelayCommand(CanExecute = nameof(CanRestoreHiddenApps))]
    private async Task RestoreAllHiddenAppsAsync()
    {
        if (IsRestoringHiddenApps)
        {
            return;
        }

        if (HiddenApps.Count == 0)
        {
            IsHiddenAppsPopoverOpen = false;
            return;
        }

        IsRestoringHiddenApps = true;
        try
        {
            List<HiddenAppItemViewModel> snapshot = [.. HiddenApps];
            int restoredCount = 0;
            for (int i = 0; i < snapshot.Count; i++)
            {
                IpcResponse resp = await _backend.UpsertSandboxAppAsync(snapshot[i].SourceEntry with { IsHidden = false });
                if (!resp.Success)
                {
                    if (restoredCount > 0)
                    {
                        await _refreshStateAsync();
                    }

                    _ui.ShowErrorDialog(resp.ErrorMessage ?? Loc.Instance.CommonError);
                    return;
                }

                restoredCount++;
            }

            IsHiddenAppsPopoverOpen = false;
            await _refreshStateAsync();
            _ui.ShowInfoToast(Loc.FormatApp("Apps.ToastRestoredAllFormat", restoredCount), string.Empty);
        }
        finally
        {
            IsRestoringHiddenApps = false;
        }
    }

    // ---------- First-Launch Modal Commands ----------

    private void OpenFirstLaunchModal(AppLauncherTileViewModel tile, bool defaultPersistent = false)
    {
        IsHiddenAppsPopoverOpen = false;
        FirstLaunchTargetApp = tile;
        FirstLaunchUsePersistent = defaultPersistent;
        FirstLaunchUseExistingSandbox = false;
        FirstLaunchNewSandboxName = tile.DisplayName;
        FirstLaunchRememberChoice = true;
        PopulateCompatibleSandboxes(tile.TemplateId, preferredSandboxId: null);
        FirstLaunchSelectedSandbox = CompatibleSandboxes.Count > 0 ? CompatibleSandboxes[0] : null;
        OnPropertyChanged(nameof(HasCompatibleSandboxesForFirstLaunch));
        OnPropertyChanged(nameof(FirstLaunchSubtitle));
        OnPropertyChanged(nameof(FirstLaunchCompatibleHint));
        OnPropertyChanged(nameof(FirstLaunchPolicySummary));
        IsFirstLaunchModalOpen = true;
    }

    [RelayCommand]
    private void SelectFirstLaunchEphemeral() => FirstLaunchUsePersistent = false;

    [RelayCommand]
    private void SelectFirstLaunchPersistent() => FirstLaunchUsePersistent = true;

    [RelayCommand]
    private void SelectFirstLaunchNewPersistent() => FirstLaunchUseExistingSandbox = false;

    [RelayCommand]
    private void SelectFirstLaunchExistingPersistent()
    {
        if (CompatibleSandboxes.Count > 0)
        {
            FirstLaunchUseExistingSandbox = true;
        }
    }

    [RelayCommand]
    private void CancelFirstLaunchModal()
    {
        IsFirstLaunchModalOpen = false;
        FirstLaunchTargetApp = null;
    }

    [RelayCommand]
    private void OpenSettingsFromFirstLaunch()
    {
        AppLauncherTileViewModel? tile = FirstLaunchTargetApp;
        IsFirstLaunchModalOpen = false;
        if (tile is not null)
        {
            OpenAppSettings(tile);
        }
    }

    [RelayCommand]
    private async Task ConfirmFirstLaunchAsync()
    {
        AppLauncherTileViewModel? tile = FirstLaunchTargetApp;
        if (tile is null)
        {
            return;
        }

        bool usePersistent = FirstLaunchUsePersistent;
        bool useExisting = FirstLaunchUseExistingSandbox;
        string customName = string.IsNullOrWhiteSpace(FirstLaunchNewSandboxName)
            ? tile.DisplayName
            : FirstLaunchNewSandboxName.Trim();
        string? existingSandboxId = FirstLaunchSelectedSandbox?.SandboxId;
        bool remember = FirstLaunchRememberChoice;

        IsFirstLaunchModalOpen = false;

        if (!usePersistent)
        {
            if (remember)
            {
                tile.LaunchMode = AppLaunchModePreference.Ephemeral;
                tile.ReclickMode = tile.ReclickMode.AlignTo(tile.LaunchMode);
                tile.BoundPersistentSandboxId = null;
                tile.BoundPersistentSandboxName = null;
                await PersistTilePreferencesAsync(tile);
            }

            await LaunchAppEphemeralAsync(tile);
            return;
        }

        if (useExisting && !string.IsNullOrWhiteSpace(existingSandboxId))
        {
            if (remember)
            {
                tile.LaunchMode = AppLaunchModePreference.Persistent;
                tile.ReclickMode = tile.ReclickMode.AlignTo(tile.LaunchMode);
                tile.BoundPersistentSandboxId = existingSandboxId;
                tile.BoundPersistentSandboxName = FirstLaunchSelectedSandbox?.Name;
                await PersistTilePreferencesAsync(tile);
            }

            await LaunchAppInExistingSandboxAsync(tile, existingSandboxId);
            return;
        }

        // Create a brand-new persistent sandbox on first launch and optionally bind it.
        RunningSandboxInfo? launched = await LaunchAppNewPersistentAsync(tile, customName);
        if (launched is not null && remember)
        {
            tile.LaunchMode = AppLaunchModePreference.Persistent;
            tile.ReclickMode = tile.ReclickMode.AlignTo(tile.LaunchMode);
            tile.BoundPersistentSandboxId = launched.SandboxId;
            tile.BoundPersistentSandboxName = launched.Name;
            await PersistTilePreferencesAsync(tile);
        }
    }

    // ---------- Running Re-Click Modal Commands ----------

    private void OpenRunningChoiceModal(AppLauncherTileViewModel tile)
    {
        IsHiddenAppsPopoverOpen = false;
        RunningChoiceTargetApp = tile;
        bool isPersistentBound = tile.LaunchMode == AppLaunchModePreference.Persistent
            && tile.RunningInstances.Any(static i => i.LifecycleMode == LifecycleMode.Persistent);
        RunningChoiceIsPersistentBound = isPersistentBound;
        RunningChoiceSelection = isPersistentBound
            ? AppReclickPreference.FocusExisting
            : AppReclickPreference.LaunchNewInstance;
        RunningChoiceRemember = false;
        OnPropertyChanged(nameof(RunningChoiceTitle));
        OnPropertyChanged(nameof(RunningChoiceSubtitle));
        OnPropertyChanged(nameof(RunningChoiceOpenNewDesc));
        OnPropertyChanged(nameof(RunningChoiceSwitchDesc));
        IsRunningChoiceModalOpen = true;
    }

    [RelayCommand]
    private void SelectRunningChoiceFocus() => RunningChoiceSelection = AppReclickPreference.FocusExisting;

    [RelayCommand]
    private void SelectRunningChoiceNew() => RunningChoiceSelection = AppReclickPreference.LaunchNewInstance;

    [RelayCommand]
    private void SelectRunningChoiceSameWindow() => RunningChoiceSelection = AppReclickPreference.OpenWindowInSameSandbox;

    [RelayCommand]
    private void CancelRunningChoiceModal()
    {
        IsRunningChoiceModalOpen = false;
        RunningChoiceTargetApp = null;
    }

    [RelayCommand]
    private async Task LaunchSeparateTempFromRunningChoiceAsync()
    {
        AppLauncherTileViewModel? tile = RunningChoiceTargetApp;
        IsRunningChoiceModalOpen = false;
        if (tile is not null)
        {
            await LaunchAppEphemeralAsync(tile);
        }
    }

    [RelayCommand]
    private async Task ConfirmRunningChoiceAsync()
    {
        AppLauncherTileViewModel? tile = RunningChoiceTargetApp;
        if (tile is null)
        {
            return;
        }

        AppReclickPreference choice = RunningChoiceSelection;
        bool remember = RunningChoiceRemember;
        IsRunningChoiceModalOpen = false;

        if (remember)
        {
            tile.ReclickMode = choice;
            await PersistTilePreferencesAsync(tile);
        }

        switch (choice)
        {
            case AppReclickPreference.FocusExisting:
                await FocusRunningAppAsync(tile);
                break;
            case AppReclickPreference.OpenWindowInSameSandbox:
                if (tile.RunningInstances.Count > 0)
                {
                    await LaunchAppInExistingSandboxAsync(tile, tile.RunningInstances[0].SandboxId);
                }

                break;
            default:
                await LaunchAppEphemeralAsync(tile);
                break;
        }
    }

    // ---------- App Settings Modal Commands ----------

    [RelayCommand]
    private void OpenAppSettings(AppLauncherTileViewModel? tile)
    {
        if (tile is null || tile.IsInstalling)
        {
            return;
        }

        IsHiddenAppsPopoverOpen = false;

        SettingsTargetApp = tile;
        SettingsDisplayName = tile.DisplayName;
        SettingsLaunchMode = tile.LaunchMode;
        PopulateCompatibleSandboxes(tile.TemplateId, tile.BoundPersistentSandboxId);

        SettingsBoundSandbox = SettingsSandboxOptions.FirstOrDefault(
            s => string.Equals(s.SandboxId, tile.BoundPersistentSandboxId, StringComparison.OrdinalIgnoreCase))
            ?? SettingsSandboxOptions.FirstOrDefault();

        // A value that the app does not have comes from its own sandbox, or from the defaults while it has no sandbox.
        SandboxProfile? sandbox = string.IsNullOrWhiteSpace(tile.BoundPersistentSandboxId)
            ? null
            : FindCompatiblePersistentSandbox(tile.TemplateId, tile.BoundPersistentSandboxId);
        SettingsReclickMode = tile.ReclickMode;
        NetworkProfileConfig effectiveNetwork = tile.Network ?? sandbox?.Network ?? DefaultAppNetwork;
        _settingsCustomNetwork = tile.Network ?? KeepCustomNetwork(effectiveNetwork);
        _settingsInitialNetwork = _settingsCustomNetwork;
        SettingsNetworkMode = effectiveNetwork.Mode;
        SettingsBehaviorMonitoring = tile.EnableBehaviorMonitoring;
        bool effectiveGpuEnabled = ((tile.Gpu ?? sandbox?.Gpu)?.Mode ?? NewSandboxSettings?.DefaultGpuMode ?? GpuMode.Disabled) != GpuMode.Disabled;
        SettingsGpuEnabled = effectiveGpuEnabled;
        _settingsInitialGpuEnabled = effectiveGpuEnabled;
        _settingsInitialClipboard = tile.Clipboard ?? sandbox?.Redirection.Clipboard ?? DefaultAppClipboard;
        SettingsSelectedClipboard = SettingsClipboardOptions.FirstOrDefault(o => o.Value == _settingsInitialClipboard) ?? SettingsClipboardOptions[0];
        _settingsInitialBorderAccentHex = string.IsNullOrWhiteSpace(tile.BorderAccentHex)
            ? sandbox?.BorderAccentHex ?? NewSandboxSettings?.DefaultBorderAccentHex ?? "#0066CC"
            : tile.BorderAccentHex;
        SettingsBorderAccentHex = _settingsInitialBorderAccentHex;
        ResetBorderSwatches(SettingsBorderAccentHex);

        AppShortcutStatus shortcutStatus = _shortcutService.GetShortcutStatus(tile.Id);
        tile.HasDesktopShortcut = shortcutStatus.HasDesktopShortcut;
        tile.HasStartMenuShortcut = shortcutStatus.HasStartMenuShortcut;
        SettingsDesktopShortcut = shortcutStatus.HasDesktopShortcut;
        SettingsStartMenuShortcut = shortcutStatus.HasStartMenuShortcut;
        SettingsShortcutPreviewName = _shortcutService.PreviewDesktopShortcutFileName(tile.Id, tile.DisplayName);

        SettingsRunningInstances.Clear();
        for (int i = 0; i < tile.RunningInstances.Count; i++)
        {
            SettingsRunningInstances.Add(tile.RunningInstances[i]);
        }

        OnPropertyChanged(nameof(HasSettingsRunningInstances));
        OnPropertyChanged(nameof(SettingsRunningHeader));
        OnPropertyChanged(nameof(HasSettingsCompatibleSandboxes));
        OnPropertyChanged(nameof(ShowSettingsBoundSandboxAutoCreateHint));
        OnPropertyChanged(nameof(ShowSettingsBoundSandboxPicker));
        IsAppSettingsModalOpen = true;
    }

    partial void OnSettingsDisplayNameChanged(string value)
    {
        if (SettingsTargetApp is null)
        {
            return;
        }

        string effectiveName = string.IsNullOrWhiteSpace(value)
            ? SettingsTargetApp.DisplayName
            : value;
        SettingsShortcutPreviewName = _shortcutService.PreviewDesktopShortcutFileName(
            SettingsTargetApp.Id,
            effectiveName);
    }

    partial void OnSettingsLaunchModeChanged(AppLaunchModePreference value)
    {
        OnPropertyChanged(nameof(ShowSettingsBoundSandboxAutoCreateHint));
        OnPropertyChanged(nameof(ShowSettingsBoundSandboxPicker));
    }

    [RelayCommand]
    private void SetSettingsModeAsk()
    {
        SettingsLaunchMode = AppLaunchModePreference.Ask;
        SettingsReclickMode = SettingsReclickMode.AlignTo(SettingsLaunchMode);
    }

    [RelayCommand]
    private void SetSettingsModeTemp()
    {
        SettingsLaunchMode = AppLaunchModePreference.Ephemeral;
        SettingsReclickMode = SettingsReclickMode.AlignTo(SettingsLaunchMode);
    }

    [RelayCommand]
    private void SetSettingsModePersist()
    {
        SettingsLaunchMode = AppLaunchModePreference.Persistent;
        SettingsReclickMode = SettingsReclickMode.AlignTo(SettingsLaunchMode);
    }

    [RelayCommand]
    private void SetSettingsReclickAsk() => SettingsReclickMode = AppReclickPreference.Ask;

    [RelayCommand]
    private void SetSettingsReclickFocus() => SettingsReclickMode = AppReclickPreference.FocusExisting;

    [RelayCommand]
    private void SetSettingsReclickNew() => SettingsReclickMode = AppReclickPreference.LaunchNewInstance.AlignTo(SettingsLaunchMode);

    [RelayCommand]
    private void SetSettingsNetworkOffline()
    {
        SettingsNetworkMode = NetworkIsolationMode.AirGapped;
        _settingsCustomNetwork = new NetworkProfileConfig(NetworkIsolationMode.AirGapped);
    }

    [RelayCommand]
    private void SetSettingsNetworkInternet()
    {
        SettingsNetworkMode = NetworkIsolationMode.InternetOnly;
        _settingsCustomNetwork = new NetworkProfileConfig(NetworkIsolationMode.InternetOnly);
    }

    [RelayCommand]
    private async Task OpenSettingsCustomNetworkAsync()
    {
        NetworkProfileConfig seed = _settingsCustomNetwork
            ?? new NetworkProfileConfig(NetworkIsolationMode.StandardNat);
        await _openCustomNetworkAsync(seed, applied =>
        {
            _settingsCustomNetwork = applied;
            SettingsNetworkMode = applied.Mode;
        });
    }

    [RelayCommand]
    private void SelectSettingsBorderColor(ColorSwatchItem? swatch)
    {
        if (swatch is null)
        {
            return;
        }

        SettingsBorderAccentHex = swatch.Hex;
        SyncBorderSwatchSelection(swatch.Hex);
    }

    [RelayCommand]
    private async Task FocusInstanceFromSettingsAsync(AppRunningInstanceOption? instance)
    {
        if (instance is null)
        {
            return;
        }

        bool focused = await _railController.FocusSandboxWindowsAsync(instance.SandboxId);
        if (focused)
        {
            _ui.ShowInfoToast(Loc.FormatApp("Apps.ToastFocusedTitleFormat", instance.SandboxName), string.Empty);
        }
    }

    [RelayCommand]
    private async Task StopInstanceFromSettingsAsync(AppRunningInstanceOption? instance)
    {
        if (instance is null)
        {
            return;
        }

        await StopSingleInstanceCoreAsync(instance.SandboxId);
        SettingsRunningInstances.Remove(instance);
        OnPropertyChanged(nameof(HasSettingsRunningInstances));
        OnPropertyChanged(nameof(SettingsRunningHeader));
        await _refreshStateAsync();
    }

    [RelayCommand]
    private void CloseAppSettingsModal()
    {
        IsAppSettingsModalOpen = false;
        SettingsTargetApp = null;
    }

    [RelayCommand]
    private async Task SaveAppSettingsAsync()
    {
        AppLauncherTileViewModel? tile = SettingsTargetApp;
        if (tile is null)
        {
            return;
        }

        string trimmedName = string.IsNullOrWhiteSpace(SettingsDisplayName)
            ? tile.DisplayName
            : SettingsDisplayName.Trim();

        CompatiblePersistentSandboxOption? nextSandbox = SettingsLaunchMode == AppLaunchModePreference.Persistent
            && SettingsBoundSandbox is { IsNewSandbox: false } selected
                ? selected
                : null;
        string? nextBoundId = nextSandbox?.SandboxId;
        string? nextBoundName = nextSandbox?.Name;

        // The dialog shows the values of the app's own sandbox. While the app stays in it, the app only gets the values
        // that the user changed. In any other sandbox, the app gets everything that the dialog shows.
        bool keepSandboxValues = nextSandbox is not null
            && string.Equals(nextSandbox.SandboxId, tile.BoundPersistentSandboxId, StringComparison.OrdinalIgnoreCase);
        NetworkProfileConfig? nextNetwork = keepSandboxValues && tile.Network is null && ReferenceEquals(_settingsCustomNetwork, _settingsInitialNetwork)
            ? null
            : _settingsCustomNetwork ?? new NetworkProfileConfig(SettingsNetworkMode);
        GpuSettings? nextGpu = keepSandboxValues && tile.Gpu is null && SettingsGpuEnabled == _settingsInitialGpuEnabled
            ? null
            : new GpuSettings(SettingsGpuEnabled ? GpuMode.Default : GpuMode.Disabled);
        ClipboardMode? nextClipboard = keepSandboxValues && tile.Clipboard is null && SettingsSelectedClipboard?.Value == _settingsInitialClipboard
            ? null
            : SettingsSelectedClipboard?.Value;
        string? nextAccent = keepSandboxValues
            && string.IsNullOrWhiteSpace(tile.BorderAccentHex)
            && string.Equals(SettingsBorderAccentHex, _settingsInitialBorderAccentHex, StringComparison.OrdinalIgnoreCase)
                ? null
                : SettingsBorderAccentHex;

        // Persist candidate entry first; only mutate live tile state after backend acceptance.
        SandboxAppEntry candidate = BuildEntryFromTile(tile) with
        {
            Id = tile.IsPersisted ? tile.Id : string.Empty,
            DisplayName = trimmedName,
            LaunchMode = SettingsLaunchMode,
            BoundPersistentSandboxId = nextBoundId,
            ReclickMode = SettingsReclickMode,
            Network = nextNetwork,
            EnableBehaviorMonitoring = SettingsBehaviorMonitoring,
            Gpu = nextGpu,
            Clipboard = nextClipboard,
            BorderAccentHex = nextAccent,
        };

        IpcResponse resp = await _backend.UpsertSandboxAppAsync(candidate);
        if (!resp.Success)
        {
            _ui.ShowErrorDialog(resp.ErrorMessage ?? Loc.Instance.CommonError);
            return;
        }

        if (resp.AppEntry is { Id.Length: > 0 } persisted)
        {
            tile.Id = persisted.Id;
        }

        tile.IsPersisted = true;
        tile.DisplayName = trimmedName;
        tile.LaunchMode = SettingsLaunchMode;
        tile.BoundPersistentSandboxId = nextBoundId;
        tile.BoundPersistentSandboxName = nextBoundName;
        tile.ReclickMode = SettingsReclickMode;
        tile.Network = nextNetwork;
        tile.EnableBehaviorMonitoring = SettingsBehaviorMonitoring;
        tile.Gpu = nextGpu;
        tile.Clipboard = nextClipboard;
        tile.BorderAccentHex = nextAccent;

        AppShortcutStatus shortcutStatus = _shortcutService.ApplyShortcuts(
            tile.Id,
            tile.DisplayName,
            tile.IconBitmap,
            createDesktopShortcut: SettingsDesktopShortcut,
            createStartMenuShortcut: SettingsStartMenuShortcut);
        tile.HasDesktopShortcut = shortcutStatus.HasDesktopShortcut;
        tile.HasStartMenuShortcut = shortcutStatus.HasStartMenuShortcut;

        IsAppSettingsModalOpen = false;
        await _refreshStateAsync();
    }

    // ---------- Core Launch & Focus Plumbing ----------

    private async Task FocusRunningAppAsync(AppLauncherTileViewModel tile)
    {
        if (tile.RunningInstances.Count == 0)
        {
            return;
        }

        AppRunningInstanceOption target = tile.RunningInstances[0];
        bool focused = await _railController.FocusSandboxWindowsAsync(target.SandboxId);
        if (focused)
        {
            _ui.ShowInfoToast(Loc.FormatApp("Apps.ToastFocusedTitleFormat", tile.DisplayName), target.SandboxName);
        }
        else
        {
            // Fallback: re-attach RAIL to running sandbox (with LaunchCommand = null so we never spawn a 2nd app instance).
            RunningSandboxInfo? running = FindRunningSandbox(target.SandboxId);
            if (running is not null)
            {
                DeviceRedirectionSettings redirection = running.EffectiveRedirection
                    ?? new DeviceRedirectionSettings(Clipboard: tile.Clipboard ?? DefaultAppClipboard);
                await _attachRailAsync(running with { LaunchCommand = null }, redirection, CancellationToken.None);
                _ = await _railController.FocusSandboxWindowsAsync(target.SandboxId);
            }
        }
    }

    private Task<RunningSandboxInfo?> LaunchAppEphemeralAsync(AppLauncherTileViewModel tile)
    {
        return LaunchAppCoreAsync(
            tile,
            lifecycleMode: LifecycleMode.Ephemeral,
            existingSandboxId: null,
            customSandboxName: tile.DisplayName);
    }

    private Task<RunningSandboxInfo?> LaunchAppNewPersistentAsync(AppLauncherTileViewModel tile, string sandboxName)
    {
        return LaunchAppCoreAsync(
            tile,
            lifecycleMode: LifecycleMode.Persistent,
            existingSandboxId: null,
            customSandboxName: sandboxName);
    }

    private Task<RunningSandboxInfo?> LaunchAppInExistingSandboxAsync(AppLauncherTileViewModel tile, string sandboxId)
    {
        return LaunchAppCoreAsync(
            tile,
            lifecycleMode: LifecycleMode.Persistent,
            existingSandboxId: sandboxId,
            customSandboxName: null);
    }

    private async Task<RunningSandboxInfo?> LaunchAppCoreAsync(
        AppLauncherTileViewModel tile,
        LifecycleMode lifecycleMode,
        string? existingSandboxId,
        string? customSandboxName)
    {
        tile.IsLaunching = true;
        try
        {
            GuestLaunchDescriptor? guestLaunch = BuildGuestLaunchDescriptor(tile.LaunchTarget);
            NetworkProfileConfig? customNet = tile.Network is not null && tile.Network.Mode is not (NetworkIsolationMode.AirGapped or NetworkIsolationMode.InternetOnly)
                ? tile.Network
                : null;
            NetworkIsolationMode? networkOverride = tile.Network?.Mode;

            var launchRequest = new LaunchSandboxRequest(
                TargetPath: null,
                Arguments: null,
                LifecycleMode: lifecycleMode,
                SandboxId: existingSandboxId,
                TemplateId: string.IsNullOrWhiteSpace(existingSandboxId) ? tile.TemplateId : null,
                NetworkOverride: networkOverride,
                CustomNetworkProfile: customNet,
                ClipboardOverride: tile.Clipboard,
                BehaviorMonitoringOverride: tile.EnableBehaviorMonitoring,
                GpuModeOverride: tile.Gpu?.Mode,
                GpuDeviceInterfacePathOverride: tile.Gpu?.DeviceInterfacePath,
                AppId: tile.Id,
                GuestAppLaunch: guestLaunch,
                AppWingetId: tile.WingetId,
                AppDisplayName: tile.DisplayName,
                CustomSandboxName: customSandboxName,
                BorderAccentHexOverride: tile.BorderAccentHex);

            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest));

            if (!response.Success || response.LaunchedSandbox is null)
            {
                _ui.ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return null;
            }

            RunningSandboxInfo launched = response.LaunchedSandbox;
            DeviceRedirectionSettings redirection = launched.EffectiveRedirection
                ?? new DeviceRedirectionSettings(Clipboard: tile.Clipboard ?? DefaultAppClipboard);
            await _attachRailAsync(launched, redirection, CancellationToken.None);
            await _refreshStateAsync();
            _ui.ShowInfoToast(Loc.FormatApp("Apps.ToastLaunchedTitleFormat", tile.DisplayName), launched.Name);
            return launched;
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            _ui.ShowErrorDialog(ex.Message);
            return null;
        }
        finally
        {
            tile.IsLaunching = false;
        }
    }

    private async Task StopSingleInstanceCoreAsync(string sandboxId)
    {
        try
        {
            _ = await _backend.SendAsync(new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.StopSandbox,
                SandboxId: sandboxId));
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _ui.ShowErrorDialog(ex.Message);
        }
    }

    private async Task<bool> PersistTilePreferencesAsync(AppLauncherTileViewModel tile)
    {
        // Let the service allocate a globally unique per-user ID on first persistence so users on shared PCs never collide.
        SandboxAppEntry entry = BuildEntryFromTile(tile) with { Id = tile.IsPersisted ? tile.Id : string.Empty };
        IpcResponse resp = await _backend.UpsertSandboxAppAsync(entry);
        if (!resp.Success)
        {
            _ui.ShowErrorDialog(resp.ErrorMessage ?? Loc.Instance.CommonError);
            return false;
        }

        if (resp.AppEntry is { Id.Length: > 0 } persisted)
        {
            tile.Id = persisted.Id;
        }

        tile.IsPersisted = true;
        return true;
    }

    private static SandboxAppEntry BuildEntryFromTile(AppLauncherTileViewModel tile)
    {
        return new SandboxAppEntry(
            Id: tile.Id,
            OwnerSid: string.Empty,
            DisplayName: tile.DisplayName,
            TemplateId: tile.TemplateId,
            AppKey: tile.AppKey,
            WingetId: tile.WingetId,
            IconKey: tile.IconKey,
            NeedsLightBackdrop: tile.NeedsLightBackdrop,
            LaunchTarget: tile.LaunchTarget,
            LaunchMode: tile.LaunchMode,
            BoundPersistentSandboxId: tile.LaunchMode == AppLaunchModePreference.Persistent
                ? tile.BoundPersistentSandboxId
                : null,
            ReclickMode: tile.ReclickMode,
            Network: tile.Network,
            EnableBehaviorMonitoring: tile.EnableBehaviorMonitoring,
            Gpu: tile.Gpu,
            Clipboard: tile.Clipboard,
            BorderAccentHex: tile.BorderAccentHex,
            IsHidden: false);
    }

    // ---------- Reconciliation & Auto-Discovery ----------

    private void ReconcileAppsFromState(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> running)
    {
        var templatesById = new Dictionary<string, SoftwareTemplateRecord>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord tpl = state.Templates[i];
            if (!GuestEnvironmentCompatibility.IsTemplateOutdated(state, tpl))
            {
                templatesById[tpl.Id] = tpl;
                _catalog.EnsureTemplateIconsLoaded(tpl);
            }
        }

        var sandboxNamesById = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            sandboxNamesById[state.Sandboxes[i].Id] = state.Sandboxes[i].Name;
        }

        HashSet<string> reinstallingKeys = CollectInstallingAppKeys();
        var savedById = new Dictionary<string, SandboxAppEntry>(StringComparer.OrdinalIgnoreCase);
        if (state.Apps is { Count: > 0 })
        {
            for (int i = 0; i < state.Apps.Count; i++)
            {
                if (templatesById.ContainsKey(state.Apps[i].TemplateId))
                {
                    savedById[state.Apps[i].Id] = state.Apps[i];
                }
            }
        }

        // Build desired merged list of tiles.
        var desired = new List<(string Id, string DisplayName, string TemplateId, string TemplateName, string AppKey, string? WingetId, string? IconKey, bool NeedsLightBackdrop, GuestAppLaunchTarget? LaunchTarget, bool IsPersisted, AppLaunchModePreference LaunchMode, string? BoundSbId, string? BoundSbName, AppReclickPreference ReclickMode, NetworkProfileConfig? Network, bool Monitoring, GpuSettings? Gpu, ClipboardMode? Clipboard, string? BorderHex, bool IsInstalling, bool IsInstallDone, string InstallStatusText)>();
        var emittedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var emittedCompositeKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Emit visible persisted entries first (preserves duplicated profiles & renamed entries).
        if (state.Apps is { Count: > 0 })
        {
            for (int i = 0; i < state.Apps.Count; i++)
            {
                SandboxAppEntry saved = state.Apps[i];
                if (saved.IsHidden || !savedById.ContainsKey(saved.Id))
                {
                    continue;
                }

                if (reinstallingKeys.Contains(BuildTemplateAppCompositeKey(saved.TemplateId, saved.AppKey)))
                {
                    continue;
                }

                SoftwareTemplateRecord tpl = templatesById[saved.TemplateId];
                TemplateSoftwareEntry? matchedInv = FindInventoryMatch(tpl, saved.WingetId, saved.AppKey, saved.DisplayName);
                GuestAppLaunchTarget? effectiveTarget = saved.LaunchTarget ?? matchedInv?.LaunchTarget;
                string? effectiveIconKey = saved.IconKey ?? matchedInv?.IconKey;
                bool effectiveLightBackdrop = saved.NeedsLightBackdrop || (matchedInv?.NeedsLightBackdrop ?? false);
                string? boundSbName = !string.IsNullOrWhiteSpace(saved.BoundPersistentSandboxId)
                    && sandboxNamesById.TryGetValue(saved.BoundPersistentSandboxId, out string? foundSbName)
                    ? foundSbName
                    : null;

                if (emittedIds.Add(saved.Id))
                {
                    emittedCompositeKeys.Add(BuildTemplateAppCompositeKey(saved.TemplateId, saved.AppKey));
                    desired.Add((
                        saved.Id,
                        saved.DisplayName,
                        saved.TemplateId,
                        tpl.Name,
                        saved.AppKey,
                        saved.WingetId ?? matchedInv?.WingetId,
                        effectiveIconKey,
                        effectiveLightBackdrop,
                        effectiveTarget,
                        true,
                        saved.LaunchMode,
                        saved.BoundPersistentSandboxId,
                        boundSbName,
                        saved.ReclickMode,
                        saved.Network,
                        saved.EnableBehaviorMonitoring,
                        saved.Gpu,
                        saved.Clipboard,
                        saved.BorderAccentHex,
                        false,
                        false,
                        string.Empty));
                }
            }
        }

        // 2. Auto-discover launchable GUI apps. Apps that a check has just found wait for the user's choice first.
        AppDefaultSettings appDefaults = state.Settings.EffectiveAppDefaults;
        var newAppsByTemplate = new Dictionary<string, IReadOnlyList<TemplateSoftwareEntry>>(StringComparer.OrdinalIgnoreCase);
        for (int t = 0; t < state.Templates.Count; t++)
        {
            SoftwareTemplateRecord tpl = state.Templates[t];
            if (!templatesById.ContainsKey(tpl.Id)
                || tpl.SoftwareInventory is not { Count: > 0 } inventory
                || !ShouldListApps(tpl))
            {
                continue;
            }

            bool[] isSaved = SandboxAppIdentity.FindSavedApps(tpl.Id, inventory, state.Apps);
            List<TemplateSoftwareEntry> newApps = [];
            for (int j = 0; j < inventory.Count; j++)
            {
                TemplateSoftwareEntry entry = inventory[j];
                if (isSaved[j] || !ShouldExposeInAppsLauncher(entry))
                {
                    continue;
                }

                if (entry.IsNewlyFound == true)
                {
                    newApps.Add(entry);
                    continue;
                }

                string appKey = ResolveCanonicalAppKey(entry);
                string composite = BuildTemplateAppCompositeKey(tpl.Id, appKey);
                if (reinstallingKeys.Contains(composite))
                {
                    continue;
                }

                string autoId = SandboxAppIdentity.BuildAutoAppId(tpl.Id, appKey);
                if (!emittedIds.Add(autoId))
                {
                    continue;
                }

                emittedCompositeKeys.Add(composite);
                desired.Add((
                    autoId,
                    entry.DisplayName,
                    tpl.Id,
                    tpl.Name,
                    appKey,
                    entry.WingetId,
                    entry.IconKey,
                    entry.NeedsLightBackdrop,
                    entry.LaunchTarget,
                    false,
                    appDefaults.LaunchMode,
                    null,
                    null,
                    appDefaults.ReclickMode,
                    null,
                    appDefaults.EnableBehaviorMonitoring,
                    null,
                    null,
                    null,
                    false,
                    false,
                    string.Empty));
            }

            if (newApps.Count > 0)
            {
                newAppsByTemplate[tpl.Id] = newApps;
            }
        }

        _newAppsByTemplate = newAppsByTemplate;

        // 3. Emit live installing app tiles (from Apps Add App Wizard AND Templates Software Store jobs).
        AppendInstallingTiles(desired, emittedIds, emittedCompositeKeys);

        // Reconcile AllApps in-place (zero UI flicker on 4s polling).
        var existingById = new Dictionary<string, AppLauncherTileViewModel>(AllApps.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < AllApps.Count; i++)
        {
            existingById[AllApps[i].Id] = AllApps[i];
        }

        for (int i = AllApps.Count - 1; i >= 0; i--)
        {
            if (!emittedIds.Contains(AllApps[i].Id))
            {
                if (ReferenceEquals(AllApps[i], SettingsTargetApp))
                {
                    CloseAppSettingsModal();
                }

                AllApps.RemoveAt(i);
            }
        }

        int runningAppTiles = 0;
        var unavailableReasons = new Dictionary<string, AppUnavailableReason>(StringComparer.OrdinalIgnoreCase);
        foreach (SoftwareTemplateRecord tpl in templatesById.Values)
        {
            unavailableReasons[tpl.Id] = GetUnavailableReason(tpl);
        }

        var templateIdsWithApps = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < desired.Count; i++)
        {
            var d = desired[i];
            if (!string.IsNullOrWhiteSpace(d.TemplateId))
            {
                templateIdsWithApps.Add(d.TemplateId);
            }

            AppShortcutStatus shortcutStatus = d.IsInstalling
                ? new AppShortcutStatus(false, false, null, null, null)
                : _shortcutService.GetShortcutStatus(d.Id);
            List<AppRunningInstanceOption> runningForTile = d.IsInstalling
                ? []
                : CollectRunningInstancesForApp(running, d.Id, d.BoundSbId);
            if (runningForTile.Count > 0)
            {
                runningAppTiles++;
            }

            if (existingById.TryGetValue(d.Id, out AppLauncherTileViewModel? tile))
            {
                tile.DisplayName = d.DisplayName;
                tile.TemplateName = d.TemplateName;
                tile.WingetId = d.WingetId;
                tile.IconKey = d.IconKey;
                tile.NeedsLightBackdrop = d.NeedsLightBackdrop;
                tile.LaunchTarget = d.LaunchTarget;
                tile.IsPersisted = d.IsPersisted;
                tile.LaunchMode = d.LaunchMode;
                tile.BoundPersistentSandboxId = d.BoundSbId;
                tile.BoundPersistentSandboxName = d.BoundSbName;
                tile.ReclickMode = d.ReclickMode;
                tile.Network = d.Network;
                tile.EnableBehaviorMonitoring = d.Monitoring;
                tile.Gpu = d.Gpu;
                tile.Clipboard = d.Clipboard;
                tile.BorderAccentHex = d.BorderHex;
                tile.HasDesktopShortcut = shortcutStatus.HasDesktopShortcut;
                tile.HasStartMenuShortcut = shortcutStatus.HasStartMenuShortcut;
                tile.RunningInstances = runningForTile;
                tile.RunningCount = runningForTile.Count;
                tile.IsInstalling = d.IsInstalling;
                tile.InstallStatusText = d.InstallStatusText;
            }
            else
            {
                tile = new AppLauncherTileViewModel(
                    d.Id,
                    d.DisplayName,
                    d.TemplateId,
                    d.TemplateName,
                    d.AppKey,
                    d.WingetId,
                    d.IconKey,
                    d.NeedsLightBackdrop,
                    d.LaunchTarget,
                    d.IsPersisted,
                    d.LaunchMode,
                    d.BoundSbId,
                    d.BoundSbName,
                    d.ReclickMode,
                    d.Network,
                    d.Monitoring,
                    d.Gpu,
                    d.Clipboard,
                    d.BorderHex,
                    shortcutStatus.HasDesktopShortcut,
                    shortcutStatus.HasStartMenuShortcut)
                {
                    RunningInstances = runningForTile,
                    RunningCount = runningForTile.Count,
                    IsInstalling = d.IsInstalling,
                    InstallStatusText = d.InstallStatusText,
                };
                AllApps.Add(tile);
            }

            tile.IsInstallDone = d.IsInstallDone;
            tile.CanCancelInstall = d.IsInstalling && CanCancelInstallIn(d.TemplateId);
            tile.UnavailableReason = unavailableReasons.GetValueOrDefault(d.TemplateId);
            RefreshTileIconBitmap(tile);
        }

        ReconcileTemplateTiles(state, templatesById, templateIdsWithApps);
        TotalAppsCount = AllApps.Count;
        RunningAppsCount = runningAppTiles;
        if (TotalAppsCount == 0)
        {
            if (!string.IsNullOrEmpty(SearchText))
            {
                SearchText = string.Empty;
            }

            if (FilterRunningOnly)
            {
                FilterRunningOnly = false;
            }
        }

        ReconcileHiddenAppsFromState(state, templatesById, savedById);
        ReconcileTemplateFilterOptions(state.Templates, templateIdsWithApps);
        RebuildVisibleApps();
    }

    private void ReconcileHiddenAppsFromState(
        SandvisorStateDocument state,
        Dictionary<string, SoftwareTemplateRecord> templatesById,
        Dictionary<string, SandboxAppEntry> savedById)
    {
        var desiredHidden = new List<(SandboxAppEntry Entry, string TemplateName, string? WingetId, string? IconKey, bool NeedsLightBackdrop)>();
        var desiredHiddenIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        if (state.Apps is { Count: > 0 })
        {
            for (int i = 0; i < state.Apps.Count; i++)
            {
                SandboxAppEntry saved = state.Apps[i];
                if (!saved.IsHidden || !savedById.ContainsKey(saved.Id))
                {
                    continue;
                }

                if (!desiredHiddenIds.Add(saved.Id))
                {
                    continue;
                }

                SoftwareTemplateRecord tpl = templatesById[saved.TemplateId];
                TemplateSoftwareEntry? matchedInv = FindInventoryMatch(tpl, saved.WingetId, saved.AppKey, saved.DisplayName);
                string? effectiveIconKey = saved.IconKey ?? matchedInv?.IconKey;
                bool effectiveLightBackdrop = saved.NeedsLightBackdrop || (matchedInv?.NeedsLightBackdrop ?? false);

                desiredHidden.Add((
                    saved,
                    tpl.Name,
                    saved.WingetId ?? matchedInv?.WingetId,
                    effectiveIconKey,
                    effectiveLightBackdrop));
            }
        }

        var existingById = new Dictionary<string, HiddenAppItemViewModel>(HiddenApps.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < HiddenApps.Count; i++)
        {
            existingById[HiddenApps[i].Id] = HiddenApps[i];
        }

        for (int i = HiddenApps.Count - 1; i >= 0; i--)
        {
            if (!desiredHiddenIds.Contains(HiddenApps[i].Id))
            {
                HiddenApps.RemoveAt(i);
            }
        }

        for (int i = 0; i < desiredHidden.Count; i++)
        {
            var d = desiredHidden[i];
            if (existingById.TryGetValue(d.Entry.Id, out HiddenAppItemViewModel? item))
            {
                item.SourceEntry = d.Entry;
                item.DisplayName = d.Entry.DisplayName;
                item.TemplateName = d.TemplateName;
                item.WingetId = d.WingetId;
                item.IconKey = d.IconKey;
                item.NeedsLightBackdrop = d.NeedsLightBackdrop;
            }
            else
            {
                item = new HiddenAppItemViewModel(
                    d.Entry,
                    d.Entry.DisplayName,
                    d.TemplateName,
                    d.WingetId,
                    d.IconKey,
                    d.NeedsLightBackdrop);
                HiddenApps.Add(item);
            }

            RefreshHiddenItemIconBitmap(item);
        }

        HiddenAppsCount = HiddenApps.Count;
        if (HiddenAppsCount == 0 && IsHiddenAppsPopoverOpen)
        {
            IsHiddenAppsPopoverOpen = false;
        }
    }

    private void RefreshHiddenItemIconBitmap(HiddenAppItemViewModel item)
    {
        var probeEntry = new TemplateSoftwareEntry(
            DisplayName: item.DisplayName,
            WingetId: item.WingetId,
            IconKey: item.IconKey,
            NeedsLightBackdrop: item.NeedsLightBackdrop);
        Bitmap? icon = _catalog.TryGetTemplateEntryIcon(item.TemplateId, probeEntry, out bool needsLight);
        if (icon is not null)
        {
            item.IconBitmap = icon;
            item.NeedsLightBackdrop = needsLight;
        }
    }

    private void ReconcileTemplateFilterOptions(
        IReadOnlyList<SoftwareTemplateRecord> templates,
        HashSet<string> templateIdsWithApps)
    {
        string? prevSelectedId = SelectedTemplateFilter?.TemplateId;
        var desiredOptions = new List<AppTemplateFilterOption>
        {
            new(null, Loc.Instance.AppsFilterAllTemplates),
        };

        for (int i = 0; i < templates.Count; i++)
        {
            SoftwareTemplateRecord tpl = templates[i];
            if (templateIdsWithApps.Contains(tpl.Id))
            {
                desiredOptions.Add(new AppTemplateFilterOption(tpl.Id, tpl.Name));
            }
        }

        bool changed = desiredOptions.Count != TemplateFilterOptions.Count;
        if (!changed)
        {
            for (int i = 0; i < desiredOptions.Count; i++)
            {
                if (!string.Equals(desiredOptions[i].TemplateId, TemplateFilterOptions[i].TemplateId, StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(desiredOptions[i].DisplayName, TemplateFilterOptions[i].DisplayName, StringComparison.Ordinal))
                {
                    changed = true;
                    break;
                }
            }
        }

        if (changed)
        {
            TemplateFilterOptions.Clear();
            for (int i = 0; i < desiredOptions.Count; i++)
            {
                TemplateFilterOptions.Add(desiredOptions[i]);
            }

            SelectedTemplateFilter = TemplateFilterOptions.FirstOrDefault(
                o => string.Equals(o.TemplateId, prevSelectedId, StringComparison.OrdinalIgnoreCase))
                ?? TemplateFilterOptions[0];
        }

        ShowTemplateFilterDropdown = desiredOptions.Count > 2;
    }

    private void RebuildVisibleApps()
    {
        string query = SearchText?.Trim() ?? string.Empty;
        string? templateId = SelectedTemplateFilter?.TemplateId;

        var matching = new List<AppLauncherTileViewModel>(AllApps.Count);
        for (int i = 0; i < AllApps.Count; i++)
        {
            AppLauncherTileViewModel tile = AllApps[i];
            if (FilterRunningOnly && tile.RunningCount == 0)
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(templateId)
                && !string.Equals(tile.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (query.Length > 0
                && !tile.DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase)
                && !tile.TemplateName.Contains(query, StringComparison.OrdinalIgnoreCase)
                && (string.IsNullOrWhiteSpace(tile.WingetId) || !tile.WingetId.Contains(query, StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            matching.Add(tile);
        }

        List<TemplateStatusTileViewModel> matchingTiles = FilterRunningOnly
            ? []
            : [.. TemplateTiles.Where(tile => IsTemplateTileVisible(tile, templateId, query))];

        SyncInPlace(VisibleApps, matching);
        SyncInPlace(GridItems, [.. matchingTiles, .. matching]);
        VisibleAppsCount = matching.Count;
        VisibleTemplateTilesCount = matchingTiles.Count;
    }

    /// <summary>
    /// Makes <paramref name="target"/> equal to <paramref name="desired"/> without recreating the items that stay, so
    /// the grid does not flicker while the state is polled.
    /// </summary>
    private static void SyncInPlace<T>(ObservableCollection<T> target, IReadOnlyList<T> desired)
        where T : class
    {
        for (int i = target.Count - 1; i >= 0; i--)
        {
            if (!desired.Contains(target[i]))
            {
                target.RemoveAt(i);
            }
        }

        for (int i = 0; i < desired.Count; i++)
        {
            int currentIdx = target.IndexOf(desired[i]);
            if (currentIdx < 0)
            {
                target.Insert(i, desired[i]);
            }
            else if (currentIdx != i)
            {
                target.Move(currentIdx, i);
            }
        }
    }

    private void RefreshTileIconBitmap(AppLauncherTileViewModel tile)
    {
        if (tile.IsInstalling)
        {
            Bitmap? loaded = _catalog.TryGetLoadedStoreIcon(tile.IconKey);
            if (loaded is not null)
            {
                tile.IconBitmap = loaded;
            }
            else if (!_installingIconsFetchQueued && !string.IsNullOrWhiteSpace(tile.IconKey))
            {
                _installingIconsFetchQueued = true;
                if (Application.Current is null)
                {
                    _catalog.EnsureAllStoreIconsDownloaded(CuratedSoftwareCatalogDefaults.CategoryIds.All);
                }
                else
                {
                    Dispatcher.UIThread.Post(
                        () => _catalog.EnsureAllStoreIconsDownloaded(CuratedSoftwareCatalogDefaults.CategoryIds.All),
                        DispatcherPriority.Background);
                }
            }

            return;
        }

        var probeEntry = new TemplateSoftwareEntry(
            DisplayName: tile.DisplayName,
            WingetId: tile.WingetId,
            IconKey: tile.IconKey,
            NeedsLightBackdrop: tile.NeedsLightBackdrop);
        Bitmap? icon = _catalog.TryGetTemplateEntryIcon(tile.TemplateId, probeEntry, out bool needsLight);
        if (icon is not null)
        {
            tile.IconBitmap = icon;
            tile.NeedsLightBackdrop = needsLight;
        }
    }

    private void OnCatalogIconsUpdated()
    {
        if (_disposed)
        {
            return;
        }

        void RefreshOnUi()
        {
            for (int i = 0; i < AllApps.Count; i++)
            {
                RefreshTileIconBitmap(AllApps[i]);
            }

            for (int i = 0; i < HiddenApps.Count; i++)
            {
                RefreshHiddenItemIconBitmap(HiddenApps[i]);
            }

            for (int i = 0; i < NewApps.Count; i++)
            {
                RefreshNewAppIcon(NewApps[i]);
            }

            if (IsNewAppsModalOpen)
            {
                RefreshNewAppsPreviewIcon();
            }
            else if (WizardStep == 2)
            {
                RefreshWizardPreviewIcon();
            }

            WizardResult.RefreshIcons();
        }

        if (Application.Current is null || Dispatcher.UIThread.CheckAccess())
        {
            RefreshOnUi();
        }
        else
        {
            Dispatcher.UIThread.Post(RefreshOnUi);
        }
    }

    private void OnLanguageChanged()
    {
        if (_disposed)
        {
            return;
        }

        void RefreshText()
        {
            for (int i = 0; i < AllApps.Count; i++)
            {
                AllApps[i].RefreshLocalizedText();
            }

            if (TemplateFilterOptions.Count > 0 && TemplateFilterOptions[0].TemplateId is null)
            {
                bool wasAll = SelectedTemplateFilter?.TemplateId is null;
                TemplateFilterOptions[0] = new AppTemplateFilterOption(null, Loc.Instance.AppsFilterAllTemplates);
                if (wasAll)
                {
                    SelectedTemplateFilter = TemplateFilterOptions[0];
                }
            }

            for (int i = 0; i < SettingsSandboxOptions.Count; i++)
            {
                SettingsSandboxOptions[i].RefreshLocalizedText();
            }

            OnPropertyChanged(nameof(FilterAllText));
            OnPropertyChanged(nameof(FilterRunningText));
            OnPropertyChanged(nameof(HiddenAppsButtonTooltip));
            OnPropertyChanged(nameof(AllHiddenEmptyDesc));
            OnPropertyChanged(nameof(AllHiddenViewButtonText));
            OnPropertyChanged(nameof(AddAppsDisabledTooltip));
            OnPropertyChanged(nameof(FirstLaunchSubtitle));
            OnPropertyChanged(nameof(FirstLaunchCompatibleHint));
            OnPropertyChanged(nameof(FirstLaunchPolicySummary));
            OnPropertyChanged(nameof(FirstLaunchExistingSandboxTooltip));
            OnPropertyChanged(nameof(RunningChoiceTitle));
            OnPropertyChanged(nameof(RunningChoiceSubtitle));
            OnPropertyChanged(nameof(RunningChoiceOpenNewDesc));
            OnPropertyChanged(nameof(RunningChoiceSwitchDesc));
            OnPropertyChanged(nameof(SettingsRunningHeader));
            OnPropertyChanged(nameof(SettingsReclickNewLabel));
            OnPropertyChanged(nameof(SettingsGpuDisabledTooltip));
            for (int i = 0; i < SettingsClipboardOptions.Count; i++)
            {
                SettingsClipboardOptions[i].RefreshLocalizedText();
            }

            if (_lastState is not null)
            {
                ReconcileAppsFromState(_lastState, _lastRunning);
            }

            for (int i = 0; i < TemplateTiles.Count; i++)
            {
                TemplateTiles[i].RefreshLocalizedText();
            }

            RefreshWizardLocalizedText();
            RefreshManualInstallLocalizedText();
            RefreshNewAppsLocalizedText();
        }

        if (Application.Current is null || Dispatcher.UIThread.CheckAccess())
        {
            RefreshText();
        }
        else
        {
            Dispatcher.UIThread.Post(RefreshText);
        }
    }

    private void PopulateCompatibleSandboxes(string templateId, string? preferredSandboxId)
    {
        CompatibleSandboxes.Clear();
        SettingsSandboxOptions.Clear();
        SettingsSandboxOptions.Add(new CompatiblePersistentSandboxOption(string.Empty, string.Empty, isRunning: false));
        if (_lastState is null)
        {
            return;
        }

        var runningIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < _lastRunning.Count; i++)
        {
            runningIds.Add(_lastRunning[i].SandboxId);
        }

        for (int i = 0; i < _lastState.Sandboxes.Count; i++)
        {
            SandboxProfile sb = _lastState.Sandboxes[i];
            if (sb.LifecycleMode != LifecycleMode.Persistent
                || !string.Equals(sb.TemplateId, templateId, StringComparison.OrdinalIgnoreCase)
                || GuestEnvironmentCompatibility.IsSandboxOutdated(_lastState, sb))
            {
                continue;
            }

            var option = new CompatiblePersistentSandboxOption(sb.Id, sb.Name, runningIds.Contains(sb.Id));
            CompatibleSandboxes.Add(option);
            SettingsSandboxOptions.Add(option);
        }

        if (!string.IsNullOrWhiteSpace(preferredSandboxId))
        {
            CompatiblePersistentSandboxOption? match = CompatibleSandboxes.FirstOrDefault(
                s => string.Equals(s.SandboxId, preferredSandboxId, StringComparison.OrdinalIgnoreCase));
            if (match is not null)
            {
                FirstLaunchSelectedSandbox = match;
                SettingsBoundSandbox = match;
            }
        }

        OnPropertyChanged(nameof(HasCompatibleSandboxesForFirstLaunch));
        OnPropertyChanged(nameof(FirstLaunchExistingSandboxTooltip));
        OnPropertyChanged(nameof(HasSettingsCompatibleSandboxes));
        OnPropertyChanged(nameof(ShowSettingsBoundSandboxAutoCreateHint));
        OnPropertyChanged(nameof(ShowSettingsBoundSandboxPicker));
    }

    private SandboxProfile? FindCompatiblePersistentSandbox(string templateId, string sandboxId)
    {
        if (_lastState is null)
        {
            return null;
        }

        for (int i = 0; i < _lastState.Sandboxes.Count; i++)
        {
            SandboxProfile sb = _lastState.Sandboxes[i];
            if (string.Equals(sb.Id, sandboxId, StringComparison.OrdinalIgnoreCase)
                && sb.LifecycleMode == LifecycleMode.Persistent
                && string.Equals(sb.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return sb;
            }
        }

        return null;
    }

    private RunningSandboxInfo? FindRunningSandbox(string sandboxId)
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

    private AppLauncherTileViewModel? FindTileById(string appId)
    {
        for (int i = 0; i < AllApps.Count; i++)
        {
            if (string.Equals(AllApps[i].Id, appId, StringComparison.OrdinalIgnoreCase))
            {
                return AllApps[i];
            }
        }

        return null;
    }

    private string AllocateDuplicateDisplayName(string baseName)
    {
        for (int i = 2; i <= 99; i++)
        {
            string candidate = $"{baseName} #{i}";
            if (!AllApps.Any(a => string.Equals(a.DisplayName, candidate, StringComparison.OrdinalIgnoreCase)))
            {
                return candidate;
            }
        }

        return $"{baseName} ({Guid.NewGuid().ToString("N")[..4]})";
    }

    /// <summary>
    /// Fills the swatches for an app. Its color can come from the Settings page, which has other colors, and is then
    /// offered as an extra swatch.
    /// </summary>
    private void ResetBorderSwatches(string activeHex)
    {
        SettingsBorderSwatches.Clear();
        foreach (string hex in s_borderPalette)
        {
            SettingsBorderSwatches.Add(new ColorSwatchItem(hex));
        }

        if (!s_borderPalette.Contains(activeHex, StringComparer.OrdinalIgnoreCase))
        {
            SettingsBorderSwatches.Add(new ColorSwatchItem(activeHex));
        }

        SyncBorderSwatchSelection(activeHex);
    }

    private void SyncBorderSwatchSelection(string activeHex)
    {
        for (int i = 0; i < SettingsBorderSwatches.Count; i++)
        {
            SettingsBorderSwatches[i].IsSelected = string.Equals(
                SettingsBorderSwatches[i].Hex,
                activeHex,
                StringComparison.OrdinalIgnoreCase);
        }
    }

    private static List<AppRunningInstanceOption> CollectRunningInstancesForApp(
        IReadOnlyList<RunningSandboxInfo> running,
        string appId,
        string? boundPersistentSandboxId)
    {
        var list = new List<AppRunningInstanceOption>();
        for (int i = 0; i < running.Count; i++)
        {
            RunningSandboxInfo sb = running[i];
            if (sb.IsTemplateMaintenance)
            {
                continue;
            }

            bool matches = string.Equals(sb.LaunchedAppId, appId, StringComparison.OrdinalIgnoreCase)
                || (sb.ActiveAppIds is { Count: > 0 } activeIds
                    && activeIds.Any(id => string.Equals(id, appId, StringComparison.OrdinalIgnoreCase)))
                || (!string.IsNullOrWhiteSpace(boundPersistentSandboxId)
                    && string.Equals(sb.SandboxId, boundPersistentSandboxId, StringComparison.OrdinalIgnoreCase));

            if (matches)
            {
                list.Add(new AppRunningInstanceOption(sb.SandboxId, sb.Name, sb.LifecycleMode, sb.BorderAccentHex));
            }
        }

        return list;
    }

    internal static bool ShouldExposeInAppsLauncher(TemplateSoftwareEntry entry)
    {
        if (string.IsNullOrWhiteSpace(entry.DisplayName))
        {
            return false;
        }

        if (string.Equals(entry.Category, "builtin", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (entry.IsLaunchableGuiApp == true)
        {
            return true;
        }

        if (entry.IsLaunchableGuiApp == false && entry.LaunchTarget is null)
        {
            return false;
        }

        if (!string.IsNullOrWhiteSpace(entry.WingetId))
        {
            for (int i = 0; i < s_knownCliOnlyWingetIds.Length; i++)
            {
                if (entry.WingetId.StartsWith(s_knownCliOnlyWingetIds[i], StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }
        }

        for (int i = 0; i < s_knownCliOnlyDisplayPrefixes.Length; i++)
        {
            if (entry.DisplayName.StartsWith(s_knownCliOnlyDisplayPrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    internal static string ResolveCanonicalAppKey(TemplateSoftwareEntry entry)
    {
        return GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(entry.WingetId, entry.DisplayName);
    }

    private static string BuildTemplateAppCompositeKey(string templateId, string appKey) =>
        $"{templateId.Trim()}|{appKey.Trim()}";

    private static TemplateSoftwareEntry? FindInventoryMatch(
        SoftwareTemplateRecord template,
        string? wingetId,
        string appKey,
        string displayName)
    {
        if (template.SoftwareInventory is not { Count: > 0 } inventory)
        {
            return null;
        }

        int match = TemplateSoftwareMerger.FindAppEntry(inventory, wingetId, appKey, displayName);
        return match < 0 ? null : inventory[match];
    }

    public static GuestLaunchDescriptor? BuildGuestLaunchDescriptor(GuestAppLaunchTarget? target)
    {
        if (target is null || string.IsNullOrWhiteSpace(target.Target))
        {
            return null;
        }

        return target.Kind == GuestAppLaunchKind.Executable
            ? new GuestLaunchDescriptor(
                ExecutablePath: target.Target,
                WorkingDirectory: target.WorkingDirectory,
                Arguments: target.Arguments)
            : new GuestLaunchDescriptor(
                FilePath: target.Target,
                WorkingDirectory: target.WorkingDirectory,
                Arguments: target.Arguments);
    }

    private AppDefaultSettings AppDefaults => _lastState?.Settings.EffectiveAppDefaults ?? AppDefaultSettings.Factory;

    /// <summary>
    /// Gets the settings that the service uses for a new app sandbox where the app has no value of its own.
    /// </summary>
    private SandvisorGlobalSettings? NewSandboxSettings => _lastState?.Settings.WithAppIsolationApplied();

    private NetworkProfileConfig DefaultAppNetwork => NewSandboxSettings?.ResolveDefaultNetworkProfile()
        ?? new NetworkProfileConfig(NetworkIsolationMode.InternetOnly);

    private ClipboardMode DefaultAppClipboard => NewSandboxSettings?.DefaultClipboardMode ?? ClipboardMode.Disabled;

    /// <summary>
    /// Returns a network with its own rules or adapter, or null when the mode alone says everything.
    /// </summary>
    private static NetworkProfileConfig? KeepCustomNetwork(NetworkProfileConfig network) =>
        network.Mode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.InternetOnly ? null : network;

    private string FormatNetworkShortLabel(NetworkProfileConfig? appNetwork)
    {
        NetworkProfileConfig network = appNetwork ?? DefaultAppNetwork;
        return network.Mode switch
        {
            NetworkIsolationMode.AirGapped => Loc.Instance.HomePrefOffline,
            NetworkIsolationMode.InternetOnly => Loc.Instance.HomePrefInternetOnly,
            NetworkIsolationMode.VpnTunnel => !string.IsNullOrWhiteSpace(network.VpnAdapterName)
                ? $"VPN ({network.VpnAdapterName})"
                : "VPN",
            _ => Loc.Instance.HomePrefCustomNet,
        };
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        TemplateBlockingDialog.PropertyChanged -= OnTemplateBlockingDialogPropertyChanged;
        _catalog.IconsUpdated -= OnCatalogIconsUpdated;
        SandvisorLocalizer.LanguageChanged -= OnLanguageChanged;
        _manualPreparation?.Cancellation.Cancel();
        DisposeWizard();
    }

    private void OnTemplateBlockingDialogPropertyChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(TemplateBlockingDialogViewModel.IsOpen))
        {
            OnPropertyChanged(nameof(IsTemplateBlockingDialogOpen));
            if (!TemplateBlockingDialog.IsOpen
                && IsAddAppWizardOpen
                && WizardStep == 1
                && WizardTemplateOptions.Count == 0
                && !WizardCreateNewTemplate)
            {
                WizardCreateNewTemplate = true;
                RefreshWizardStoreTarget();
            }
        }
    }
}
