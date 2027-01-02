using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Reflection;
using System.Security;
using Avalonia;
using Avalonia.Styling;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Skills;

namespace Sandvisor.App.ViewModels;

public sealed partial class SettingsViewModel : ObservableObject, IDisposable
{
    public const string GitHubUsername = "JerryLinLinLin";
    public const string ProjectRepositoryUrl = "https://github.com/JerryLinLinLin/sandvisor";
    public const string PrivacyPolicyUrl = $"{ProjectRepositoryUrl}/blob/main/PRIVACY.md";
    public const string AppAuthorDisplay = $"by {GitHubUsername}";

    private const int SliderDebounceDelayMs = 350;
    private const string UnsignedLocalBuildErrorCode = "UnsignedLocalBuild";

    private readonly ISandvisorBackendClient _backend;
    private readonly Func<Task> _refreshStateAsync;
    private readonly Action<string, string> _showToast;
    private readonly Action<string> _showErrorDialog;
    private readonly IModernContextMenuService _contextMenuService;
    private readonly IShellLanguagePreferenceService _shellLanguageService;
    private readonly Action<HostProxySettingsSnapshot> _syncHostProxyMirror;
    private IAutoStartService _autoStartService;
    private readonly string _installDirectory;
    private readonly CoalescedAutoSaver _autoSaver;
    private readonly SemaphoreSlim _contextMenuLock = new(1, 1);
    private readonly Lock _adminFieldsSync = new();
    private readonly Lock _contextMenuSync = new();
    private readonly Lock _proxyCommitLock = new();
    private readonly HashSet<string> _userEditedAdminFields = new(StringComparer.Ordinal);

    private sealed record PendingHostProxyCommit(
        HostProxyMode Mode,
        string? CustomProxyUrl,
        bool UpdateCustomProxyUrl);

    private SandvisorGlobalSettings _loadedSettings = new(SandvisorConstants.DefaultDataRoot);
    private string _committedTemplateGuestUsername = SandvisorConstants.DefaultGuestUsername;
    private PendingHostProxyCommit? _pendingProxyCommit;
    private string _homeTargetMode = "new";
    private string? _homeSelectedSandboxId;
    private FileDeliveryMode _homeFileDeliveryMode = FileDeliveryMode.Auto;
    private Application? _subscribedApp;
    private Task _contextMenuOperationTask = Task.CompletedTask;
    private int _contextMenuOpActiveCount;
    private bool _contextMenuLockDisposed;
    private bool _userToggledContextMenu;
    private bool _isContextMenuAvailable;
    private bool _isContextMenuUpdating;
    private bool _hasSyncedSettings;
    private bool _suppressAutoSave;
    private bool _suppressContextMenuSideEffects;
    private bool _suppressAutoStartSideEffects;
    private volatile bool _disposed;

    public SettingsViewModel(
        ISandvisorBackendClient backend,
        Func<Task> refreshStateAsync,
        ShellUiCallbacks ui,
        IModernContextMenuService? contextMenuService = null,
        IAutoStartService? autoStartService = null,
        IShellLanguagePreferenceService? shellLanguageService = null,
        Func<AgentSkillEnvironment>? agentSkillEnvironmentFactory = null,
        Action<HostProxySettingsSnapshot>? syncHostProxyMirror = null)
    {
        ArgumentNullException.ThrowIfNull(ui);

        _backend = backend;
        _refreshStateAsync = refreshStateAsync;
        _showToast = ui.ShowInfoToast;
        _showErrorDialog = ui.ShowErrorDialog;
        _contextMenuService = contextMenuService ?? new ModernContextMenuService();
        _autoStartService = autoStartService ?? new AutoStartService();
        _shellLanguageService = shellLanguageService ?? ShellLanguagePreferenceService.NoOp;
        _syncHostProxyMirror = syncHostProxyMirror ?? (static _ => { });
        _installDirectory = AppContext.BaseDirectory;
        _autoSaver = new CoalescedAutoSaver(
            persistAsync: _ => PersistSettingsSnapshotAsync(),
            onError: ex =>
            {
                AppDiagnostics.Error("Settings", "Failed while saving global settings.", ex);
                _showErrorDialog(ex.Message);
            },
            getDebounceDelayMs: () => SliderDebounceDelayMs);
        SetAgentSkillEnvironmentFactory(agentSkillEnvironmentFactory);

        var languageOptions = new List<LanguageOptionItem>(SandvisorLocalizer.SupportedLanguages.Count + 1)
        {
            new LanguageOptionItem(SandvisorLocalizer.AutoLanguageCode),
        };
        for (int i = 0; i < SandvisorLocalizer.SupportedLanguages.Count; i++)
        {
            LanguageDescriptor descriptor = SandvisorLocalizer.SupportedLanguages[i];
            languageOptions.Add(new LanguageOptionItem(descriptor.Code, descriptor.NativeName));
        }

        LanguageOptions = languageOptions;

        ToastPositionOptions =
        [
            new ToastPositionOptionItem("bottom-right"),
            new ToastPositionOptionItem("top-right"),
            new ToastPositionOptionItem("bottom-left"),
            new ToastPositionOptionItem("top-left"),
        ];

        ClipboardOptions =
        [
            new ClipboardOptionItem(ClipboardMode.Disabled),
            new ClipboardOptionItem(ClipboardMode.HostToGuestOnly),
            new ClipboardOptionItem(ClipboardMode.Bidirectional),
        ];

        CpuOptions =
        [
            new CpuOptionItem(2),
            new CpuOptionItem(4),
            new CpuOptionItem(6),
            new CpuOptionItem(8),
        ];

        MemoryGbOptions =
        [
            new MemoryGbOptionItem(2),
            new MemoryGbOptionItem(4),
            new MemoryGbOptionItem(8),
            new MemoryGbOptionItem(16),
        ];

        TelemetryStorageQuotaOptions =
        [
            new StorageQuotaOptionItem(256),
            new StorageQuotaOptionItem(512),
            new StorageQuotaOptionItem(1024),
            new StorageQuotaOptionItem(2048),
            new StorageQuotaOptionItem(4096),
        ];

        EphemeralRetentionOptions =
        [
            new EphemeralRetentionOptionItem(0),
            new EphemeralRetentionOptionItem(20),
            new EphemeralRetentionOptionItem(50),
            new EphemeralRetentionOptionItem(100),
            new EphemeralRetentionOptionItem(SandvisorSettingsBounds.UnlimitedRetainedEphemeralTelemetryCount),
        ];

        ActivityStorageQuotaOptions =
        [
            new StorageQuotaOptionItem(128),
            new StorageQuotaOptionItem(256),
            new StorageQuotaOptionItem(512),
            new StorageQuotaOptionItem(1024),
            new StorageQuotaOptionItem(2048),
            new StorageQuotaOptionItem(4096),
        ];

        BorderColorSwatches = ColorSwatchItem.CreatePalette("#0066CC");
        AppVersionDisplay = ResolveAppVersionDisplay();

        _suppressAutoSave = true;
        try
        {
            DataRootPath = SandvisorConstants.DefaultDataRoot;
            SelectedThemeMode = AppThemeMode.System;
            SelectedToastPositionOption = ToastPositionOptions[0];
            EnableAnimations = true;
            EnableSidebarMica = true;
            KeepSandboxWindowsInBackground = false;
            SelectedLogLevel = "standard";
            EnableWarmStandby = true;
            DefaultNetworkMode = NetworkIsolationMode.InternetOnly;
            DefaultLifecycleMode = LifecycleMode.Ephemeral;
            DefaultDropLocation = "desktop";
            SelectedCpuOption = CpuOptions[1];
            DefaultProcessorCount = SelectedCpuOption.Value;
            SelectedMemoryGbOption = MemoryGbOptions[1];
            DefaultMemoryGb = SelectedMemoryGbOption.Value;
            DefaultGpuEnabled = false;
            SelectedDefaultClipboard = ClipboardOptions[0];
            DefaultBorderAccentHex = "#0066CC";
            ProcessExitGracePeriodSeconds = 30;
            DefaultDisableWindowsSecurity = true;
            ApplyAppDefaults(AppDefaultSettings.Factory);
            TemplateCpuOption = CpuOptions[1];
            TemplateMemoryGbOption = MemoryGbOptions[1];
            TemplateNetworkMode = NetworkIsolationMode.InternetOnly;
            SelectedTemplateClipboard = ClipboardOptions[2];
            TemplateTrimBackgroundServices = true;
            TemplateDisableSmartAppControl = true;
            EnableBehaviorMonitoring = true;
            EnableApiHooking = false;
            SelectedMaxTelemetryStorage = TelemetryStorageQuotaOptions[2];
            SelectedMaxRetainedEphemeralTelemetry = EphemeralRetentionOptions[2];
            SelectedMaxActivityStorage = ActivityStorageQuotaOptions[3];
            IsServiceConnected = backend.IsServiceConnected;
            SelectedLanguageOption = FindLanguageOption(SandvisorLocalizer.ConfiguredLanguage);

            RefreshContextMenuStateCore();
            RefreshAutoStartStateCore();
            InitializeDetectionDefaults();
        }
        finally
        {
            _suppressAutoSave = false;
        }

        if (Application.Current is Application app)
        {
            _subscribedApp = app;
            app.ActualThemeVariantChanged += OnApplicationActualThemeVariantChanged;
        }
    }

    public event Action? ThemeModeChanged;

    public event Action? ToastPositionChanged;

    public event Action? AnimationsChanged;

    public event Action? SidebarMicaChanged;

    public event Action<bool>? DebugLoggingChanged;

    public event Func<NetworkProfileConfig?, Task>? RequestOpenCustomNetworkDialog;

    public event Func<NetworkProfileConfig?, Task>? RequestOpenTemplateCustomNetworkDialog;

    public event Action? RequestOpenLicensesDialog;

    public event Action? SandboxDefaultsChanged;

    public event Action<SandvisorGlobalSettings>? SettingsPersisted;

    public event Action<SandvisorGlobalSettings>? SettingsReverted;

    public IReadOnlyList<LanguageOptionItem> LanguageOptions { get; }

    public IReadOnlyList<ToastPositionOptionItem> ToastPositionOptions { get; }

    public IReadOnlyList<ClipboardOptionItem> ClipboardOptions { get; }

    public IReadOnlyList<CpuOptionItem> CpuOptions { get; }

    public IReadOnlyList<MemoryGbOptionItem> MemoryGbOptions { get; }

    public IReadOnlyList<StorageQuotaOptionItem> TelemetryStorageQuotaOptions { get; }

    public IReadOnlyList<EphemeralRetentionOptionItem> EphemeralRetentionOptions { get; }

    public IReadOnlyList<StorageQuotaOptionItem> ActivityStorageQuotaOptions { get; }

    public IReadOnlyList<ColorSwatchItem> BorderColorSwatches { get; }

    public ObservableCollection<TemplateOptionItem> TemplateOptions { get; } = [];

    public string AppVersionDisplay { get; }

    public string AuthorDisplay => AppAuthorDisplay;

    public SettingsSearchFilter Search { get; } = new();

    internal Action<string>? OpenExternalUrlOverride { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSearchQuery))]
    public partial string SearchQuery { get; set; } = string.Empty;

    public bool HasSearchQuery => !string.IsNullOrWhiteSpace(SearchQuery);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsThemeSystem))]
    [NotifyPropertyChangedFor(nameof(IsThemeLight))]
    [NotifyPropertyChangedFor(nameof(IsThemeDark))]
    [NotifyPropertyChangedFor(nameof(IsDarkThemeEffective))]
    public partial AppThemeMode SelectedThemeMode { get; set; }

    public bool IsThemeSystem => SelectedThemeMode == AppThemeMode.System;

    public bool IsThemeLight => SelectedThemeMode == AppThemeMode.Light;

    public bool IsThemeDark => SelectedThemeMode == AppThemeMode.Dark;

    public bool IsDarkThemeEffective => SelectedThemeMode switch
    {
        AppThemeMode.Dark => true,
        AppThemeMode.Light => false,
        _ => Application.Current?.ActualThemeVariant == ThemeVariant.Dark,
    };

    [ObservableProperty]
    public partial LanguageOptionItem? SelectedLanguageOption { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SelectedToastPosition))]
    public partial ToastPositionOptionItem? SelectedToastPositionOption { get; set; }

    public string SelectedToastPosition => NormalizeToastPosition(SelectedToastPositionOption?.Value);

    [ObservableProperty]
    public partial bool EnableAnimations { get; set; }

    [ObservableProperty]
    public partial bool EnableSidebarMica { get; set; }

    [ObservableProperty]
    public partial bool EnableAutoStart { get; set; }

    [ObservableProperty]
    public partial bool KeepSandboxWindowsInBackground { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsHostProxySystem))]
    [NotifyPropertyChangedFor(nameof(IsHostProxyCustom))]
    [NotifyPropertyChangedFor(nameof(IsHostProxyDirect))]
    [NotifyPropertyChangedFor(nameof(IsCustomProxyDirty))]
    [NotifyPropertyChangedFor(nameof(CanSaveCustomHostProxy))]
    public partial HostProxyMode SelectedHostProxyMode { get; set; } = HostProxyMode.System;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsCustomProxyDirty))]
    [NotifyPropertyChangedFor(nameof(CanSaveCustomHostProxy))]
    public partial string HostCustomProxyUrl { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasHostProxyError))]
    public partial string HostProxyErrorMessage { get; set; } = string.Empty;

    public bool IsHostProxySystem => SelectedHostProxyMode == HostProxyMode.System;

    public bool IsHostProxyCustom => SelectedHostProxyMode == HostProxyMode.Custom;

    public bool IsHostProxyDirect => SelectedHostProxyMode == HostProxyMode.Direct;

    public bool HasHostProxyError => !string.IsNullOrWhiteSpace(HostProxyErrorMessage);

    public bool IsCustomProxyDirty =>
        SelectedHostProxyMode == HostProxyMode.Custom
        && (_loadedSettings.HostProxyMode != HostProxyMode.Custom
            || !HostProxyPolicy.AreSameProxyUrl(HostCustomProxyUrl, _loadedSettings.HostCustomProxyUrl));

    public bool CanSaveCustomHostProxy =>
        SelectedHostProxyMode == HostProxyMode.Custom
        && !string.IsNullOrWhiteSpace(HostCustomProxyUrl)
        && IsCustomProxyDirty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsLogLevelStandard))]
    [NotifyPropertyChangedFor(nameof(IsLogLevelDebug))]
    public partial string SelectedLogLevel { get; set; }

    public bool IsLogLevelStandard => !IsLogLevelDebug;

    public bool IsLogLevelDebug => string.Equals(SelectedLogLevel, "debug", StringComparison.OrdinalIgnoreCase);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanExportDiagnostics))]
    public partial bool IsExportingDiagnostics { get; set; }

    public bool CanExportDiagnostics => !IsExportingDiagnostics;

    [ObservableProperty]
    public partial bool EnableWarmStandby { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDefaultNetOffline))]
    [NotifyPropertyChangedFor(nameof(IsDefaultNetInternet))]
    [NotifyPropertyChangedFor(nameof(IsDefaultNetNat))]
    [NotifyPropertyChangedFor(nameof(DefaultCustomNetworkButtonLabel))]
    [NotifyPropertyChangedFor(nameof(DefaultCustomNetworkButtonTooltip))]
    public partial NetworkIsolationMode DefaultNetworkMode { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DefaultCustomNetworkButtonLabel))]
    [NotifyPropertyChangedFor(nameof(DefaultCustomNetworkButtonTooltip))]
    public partial NetworkProfileConfig? DefaultCustomNetworkProfile { get; set; }

    public bool IsDefaultNetOffline => DefaultNetworkMode == NetworkIsolationMode.AirGapped;

    public bool IsDefaultNetInternet => DefaultNetworkMode == NetworkIsolationMode.InternetOnly;

    public bool IsDefaultNetNat => DefaultNetworkMode is NetworkIsolationMode.StandardNat
        or NetworkIsolationMode.Transparent
        or NetworkIsolationMode.VpnTunnel;

    public string DefaultCustomNetworkButtonLabel => FormatCustomNetworkButtonLabel(
        IsDefaultNetNat,
        DefaultNetworkMode,
        DefaultCustomNetworkProfile);

    public string? DefaultCustomNetworkButtonTooltip => FormatCustomNetworkButtonTooltip(
        IsDefaultNetNat,
        DefaultNetworkMode,
        DefaultCustomNetworkProfile);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDefaultAutoClean))]
    [NotifyPropertyChangedFor(nameof(IsDefaultKeepData))]
    public partial LifecycleMode DefaultLifecycleMode { get; set; }

    public bool IsDefaultAutoClean => DefaultLifecycleMode == LifecycleMode.Ephemeral;

    public bool IsDefaultKeepData => DefaultLifecycleMode == LifecycleMode.Persistent;

    [ObservableProperty]
    public partial TemplateOptionItem? DefaultTemplateOption { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDropLocationDownloads))]
    [NotifyPropertyChangedFor(nameof(IsDropLocationDesktop))]
    public partial string DefaultDropLocation { get; set; }

    public bool IsDropLocationDownloads => string.Equals(DefaultDropLocation, "downloads", StringComparison.OrdinalIgnoreCase);

    public bool IsDropLocationDesktop => !IsDropLocationDownloads;

    [ObservableProperty]
    public partial CpuOptionItem? SelectedCpuOption { get; set; }

    [ObservableProperty]
    public partial int DefaultProcessorCount { get; set; }

    [ObservableProperty]
    public partial MemoryGbOptionItem? SelectedMemoryGbOption { get; set; }

    [ObservableProperty]
    public partial int DefaultMemoryGb { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleDefaultGpu))]
    [NotifyPropertyChangedFor(nameof(DefaultGpuToggleTooltip))]
    public partial bool DefaultGpuEnabled { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleDefaultGpu))]
    [NotifyPropertyChangedFor(nameof(DefaultGpuToggleTooltip))]
    [NotifyPropertyChangedFor(nameof(CanToggleAppGpu))]
    [NotifyPropertyChangedFor(nameof(AppGpuDisabledTooltip))]
    public partial bool HasHostGpus { get; set; }

    public bool CanToggleDefaultGpu => HasHostGpus || DefaultGpuEnabled;

    public string DefaultGpuToggleTooltip => HasHostGpus
        ? Loc.Instance.SettingsDefaultGpuTooltip
        : Loc.Instance.SandboxesGpuNoDeviceFound;

    [ObservableProperty]
    public partial ClipboardOptionItem? SelectedDefaultClipboard { get; set; }

    [ObservableProperty]
    public partial string DefaultBorderAccentHex { get; set; }

    [ObservableProperty]
    public partial bool DefaultDisableWindowsSecurity { get; set; }

    [ObservableProperty]
    public partial CpuOptionItem? TemplateCpuOption { get; set; }

    [ObservableProperty]
    public partial MemoryGbOptionItem? TemplateMemoryGbOption { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTemplateNetOffline))]
    [NotifyPropertyChangedFor(nameof(IsTemplateNetInternet))]
    [NotifyPropertyChangedFor(nameof(IsTemplateNetNat))]
    [NotifyPropertyChangedFor(nameof(TemplateCustomNetworkButtonLabel))]
    [NotifyPropertyChangedFor(nameof(TemplateCustomNetworkButtonTooltip))]
    public partial NetworkIsolationMode TemplateNetworkMode { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TemplateCustomNetworkButtonLabel))]
    [NotifyPropertyChangedFor(nameof(TemplateCustomNetworkButtonTooltip))]
    public partial NetworkProfileConfig? TemplateCustomNetworkProfile { get; set; }

    public bool IsTemplateNetOffline => TemplateNetworkMode == NetworkIsolationMode.AirGapped;

    public bool IsTemplateNetInternet => TemplateNetworkMode == NetworkIsolationMode.InternetOnly;

    public bool IsTemplateNetNat => TemplateNetworkMode is NetworkIsolationMode.StandardNat
        or NetworkIsolationMode.Transparent
        or NetworkIsolationMode.VpnTunnel;

    public string TemplateCustomNetworkButtonLabel => FormatCustomNetworkButtonLabel(
        IsTemplateNetNat,
        TemplateNetworkMode,
        TemplateCustomNetworkProfile);

    public string? TemplateCustomNetworkButtonTooltip => FormatCustomNetworkButtonTooltip(
        IsTemplateNetNat,
        TemplateNetworkMode,
        TemplateCustomNetworkProfile);

    [ObservableProperty]
    public partial ClipboardOptionItem? SelectedTemplateClipboard { get; set; }

    /// <summary>Username text as typed. It is saved only when the user applies it.</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTemplateGuestUsernameDirty))]
    public partial string TemplateGuestUsername { get; set; } = SandvisorConstants.DefaultGuestUsername;

    [ObservableProperty]
    public partial bool HasTemplateGuestUsernameError { get; set; }

    public bool IsTemplateGuestUsernameDirty => !string.Equals(
        TemplateGuestUsername?.Trim(),
        _loadedSettings.TemplateGuestUsername,
        StringComparison.Ordinal);

    [ObservableProperty]
    public partial bool TemplateTrimBackgroundServices { get; set; }

    [ObservableProperty]
    public partial bool TemplateDisableSmartAppControl { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleApiHooking))]
    [NotifyPropertyChangedFor(nameof(ApiHookingRowOpacity))]
    [NotifyPropertyChangedFor(nameof(ApiHookingToggleTooltip))]
    public partial bool EnableBehaviorMonitoring { get; set; }

    [ObservableProperty]
    public partial bool EnableApiHooking { get; set; }

    public bool CanToggleApiHooking => EnableBehaviorMonitoring;

    public double ApiHookingRowOpacity => EnableBehaviorMonitoring ? 1.0 : 0.46;

    public string? ApiHookingToggleTooltip => EnableBehaviorMonitoring
        ? null
        : Loc.Instance.TipSettingsApiHookingRequiresMonitoring;

    [ObservableProperty]
    public partial StorageQuotaOptionItem? SelectedMaxTelemetryStorage { get; set; }

    [ObservableProperty]
    public partial EphemeralRetentionOptionItem? SelectedMaxRetainedEphemeralTelemetry { get; set; }

    [ObservableProperty]
    public partial StorageQuotaOptionItem? SelectedMaxActivityStorage { get; set; }

    [ObservableProperty]
    public partial string DataRootPath { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(GracePeriodDisplay))]
    public partial double ProcessExitGracePeriodSeconds { get; set; }

    public string GracePeriodDisplay => FormatGracePeriodDisplay((int)Math.Round(ProcessExitGracePeriodSeconds));

    internal static string FormatGracePeriodDisplay(int totalSeconds)
    {
        int clamped = Math.Clamp(totalSeconds, 10, 300);
        if (clamped < 60)
        {
            return Loc.FormatApp("Settings.GracePeriodValueFormat", clamped);
        }

        int minutes = clamped / 60;
        int seconds = clamped % 60;
        return seconds == 0
            ? Loc.FormatApp("Settings.GracePeriodMinutesFormat", minutes)
            : Loc.FormatApp("Settings.GracePeriodMinutesSecondsFormat", minutes, seconds);
    }

    [ObservableProperty]
    public partial bool IsContextMenuInstalled { get; set; }

    public bool IsContextMenuAvailable
    {
        get => _isContextMenuAvailable;
        private set
        {
            if (SetProperty(ref _isContextMenuAvailable, value))
            {
                OnPropertyChanged(nameof(CanToggleContextMenu));
                OnPropertyChanged(nameof(ContextMenuDisabledTooltip));
            }
        }
    }

    public bool IsContextMenuUpdating
    {
        get => _isContextMenuUpdating;
        private set
        {
            if (SetProperty(ref _isContextMenuUpdating, value))
            {
                OnPropertyChanged(nameof(CanToggleContextMenu));
            }
        }
    }

    public bool CanToggleContextMenu => IsContextMenuAvailable && !IsContextMenuUpdating;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsServiceDisconnected))]
    [NotifyPropertyChangedFor(nameof(ServiceStatusText))]
    public partial bool IsServiceConnected { get; set; }

    public bool IsServiceDisconnected => !IsServiceConnected;

    public string ServiceStatusText => IsServiceConnected
        ? Loc.Instance.SettingsServiceConnected
        : Loc.Instance.SettingsServiceDisconnected;

    public string? ContextMenuDisabledTooltip => !IsContextMenuAvailable
        ? Loc.Instance.SettingsContextMenuUnavailable
        : null;

    internal bool HasSyncedSettings => _hasSyncedSettings;

    internal bool HasPendingSave => HasPendingAutoSave || HasPendingContextMenuOperation;

    private bool HasPendingAutoSave => _autoSaver.HasPending;

    private bool HasPendingContextMenuOperation
    {
        get
        {
            lock (_contextMenuSync)
            {
                return _contextMenuOpActiveCount > 0 || !_contextMenuOperationTask.IsCompleted;
            }
        }
    }

    public void UpdateFromState(
        SandvisorStateDocument state,
        bool isServiceConnected,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus = null)
    {
        IsServiceConnected = isServiceConnected;
        if (hostGpus is not null)
        {
            HasHostGpus = hostGpus.Count > 0;
        }

        _suppressAutoSave = true;
        try
        {
            if (!HasPendingContextMenuOperation)
            {
                RefreshContextMenuStateCore();
            }

            RefreshAutoStartStateCore();

            SyncTemplateOptions(state);

            // Stale-poll protection: never overwrite active user edits while a debounce timer,
            // context menu registration, or UpdateSettings IPC is in flight.
            if (HasPendingAutoSave || HasPendingContextMenuOperation)
            {
                return;
            }

            SandvisorGlobalSettings settings = state.Settings;
            if (_hasSyncedSettings && AreSettingsEquivalent(_loadedSettings, settings))
            {
                return;
            }

            bool preserveProxyDraft = IsCustomProxyDirty;
            bool preserveUsernameDraft = IsTemplateGuestUsernameDirty;
            _loadedSettings = settings;
            _hasSyncedSettings = true;
            _syncHostProxyMirror(new HostProxySettingsSnapshot(settings.HostProxyMode, settings.HostCustomProxyUrl));
            ApplyLoadedSettingsToProperties(
                settings,
                preserveProxyDraft: preserveProxyDraft,
                preserveUsernameDraft: preserveUsernameDraft);
        }
        finally
        {
            _suppressAutoSave = false;
        }
    }

    internal void ApplyCachedStartupPreferences(
        string? uiTheme,
        string? uiLanguage,
        bool? enableSidebarMica,
        bool? enableAnimations,
        SandvisorStateDocument? cachedState,
        bool isServiceConnected,
        IReadOnlyList<HostGpuDeviceInfo>? cachedHostGpus)
    {
        if (_disposed || _hasSyncedSettings)
        {
            return;
        }

        IsServiceConnected = isServiceConnected;
        if (cachedHostGpus is not null)
        {
            HasHostGpus = cachedHostGpus.Count > 0;
        }

        _suppressAutoSave = true;
        try
        {
            if (cachedState is not null)
            {
                SyncTemplateOptions(cachedState);
            }

            SandvisorGlobalSettings baseSettings = cachedState?.Settings ?? _loadedSettings;
            SandvisorGlobalSettings effectiveSettings = baseSettings with
            {
                UiTheme = !string.IsNullOrWhiteSpace(uiTheme)
                    ? SandvisorStateNormalizer.NormalizeUiTheme(uiTheme)
                    : baseSettings.UiTheme,
                UiLanguage = !string.IsNullOrWhiteSpace(uiLanguage)
                    ? SandvisorStateNormalizer.NormalizeUiLanguage(uiLanguage)
                    : baseSettings.UiLanguage,
                EnableSidebarMica = enableSidebarMica ?? baseSettings.EnableSidebarMica,
                EnableAnimations = enableAnimations ?? baseSettings.EnableAnimations,
            };

            // Seed _loadedSettings so any pre-live user edit or offline revert preserves cached settings,
            // while keeping _hasSyncedSettings = false until the live GetStatus handshake succeeds.
            _loadedSettings = effectiveSettings;
            ApplyLoadedSettingsToProperties(effectiveSettings, notifyPreferenceListeners: false);
        }
        finally
        {
            _suppressAutoSave = false;
        }
    }

    public void RefreshContextMenuState()
    {
        if (_disposed)
        {
            return;
        }

        bool available = TryCheckCanRegister();
        bool installed = TryReadIsInstalled();

        RunOnUiThread(() =>
        {
            if (_disposed)
            {
                return;
            }

            ApplyContextMenuState(available, installed);
        });
    }

    public void ApplyDefaultCustomNetwork(NetworkProfileConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            DefaultCustomNetworkProfile = config;
            DefaultNetworkMode = config.Mode;
        }
        finally
        {
            _suppressAutoSave = prevSuppress;
        }

        OnPropertyChanged(nameof(DefaultCustomNetworkButtonLabel));
        OnPropertyChanged(nameof(DefaultCustomNetworkButtonTooltip));
        if (!_suppressAutoSave)
        {
            SandboxDefaultsChanged?.Invoke();
        }

        TriggerAutoSave(debounce: false);
    }

    public void ApplyTemplateCustomNetwork(NetworkProfileConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);

        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            TemplateCustomNetworkProfile = config;
            TemplateNetworkMode = config.Mode;
        }
        finally
        {
            _suppressAutoSave = prevSuppress;
        }

        if (!_suppressAutoSave)
        {
            MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.TemplateCustomNetworkProfile));
            MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.TemplateNetworkMode));
        }

        OnPropertyChanged(nameof(TemplateCustomNetworkButtonLabel));
        OnPropertyChanged(nameof(TemplateCustomNetworkButtonTooltip));
        TriggerAutoSave(debounce: false);
    }

    internal void ApplyHomePreferences(
        LifecycleMode lifecycleMode,
        NetworkIsolationMode networkMode,
        NetworkProfileConfig? customNetworkProfile,
        string? templateId,
        string homeTargetMode,
        string? homeSelectedSandboxId,
        bool persistToBackend,
        bool templateEdited = false,
        ClipboardMode? clipboardMode = null,
        bool? gpuEnabled = null,
        FileDeliveryMode? homeFileDeliveryMode = null)
    {
        if (_disposed)
        {
            return;
        }

        string normalizedTarget = NormalizeHomeTargetMode(homeTargetMode);
        string? normalizedSandboxId = NormalizeOptionalId(homeSelectedSandboxId);

        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            DefaultLifecycleMode = lifecycleMode;
            DefaultCustomNetworkProfile = customNetworkProfile;
            DefaultNetworkMode = networkMode;
            if (templateEdited)
            {
                DefaultTemplateOption = FindTemplateOption(templateId);
            }

            if (clipboardMode.HasValue)
            {
                SelectedDefaultClipboard = FindClipboardOption(clipboardMode.Value);
            }

            if (gpuEnabled.HasValue)
            {
                DefaultGpuEnabled = gpuEnabled.Value;
            }

            if (homeFileDeliveryMode.HasValue)
            {
                _homeFileDeliveryMode = homeFileDeliveryMode.Value == FileDeliveryMode.MapReadWrite
                    ? FileDeliveryMode.Auto
                    : homeFileDeliveryMode.Value;
            }

            _homeTargetMode = normalizedTarget;
            _homeSelectedSandboxId = normalizedSandboxId;
        }
        finally
        {
            _suppressAutoSave = prevSuppress;
        }

        if (!_suppressAutoSave && templateEdited)
        {
            MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.DefaultTemplateId));
        }

        OnPropertyChanged(nameof(DefaultCustomNetworkButtonLabel));
        OnPropertyChanged(nameof(DefaultCustomNetworkButtonTooltip));

        if (persistToBackend && _hasSyncedSettings)
        {
            TriggerAutoSave(debounce: false);
        }
    }

    public void UpdateServiceConnection(bool connected)
    {
        IsServiceConnected = connected;
        OnPropertyChanged(nameof(CanClickSettingsDownloadButton));
    }

    public void ToggleLightDarkTheme()
    {
        SelectedThemeMode = IsDarkThemeEffective ? AppThemeMode.Light : AppThemeMode.Dark;
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(DefaultGpuToggleTooltip));
        OnPropertyChanged(nameof(ApiHookingToggleTooltip));
        for (int i = 0; i < LanguageOptions.Count; i++)
        {
            LanguageOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ToastPositionOptions.Count; i++)
        {
            ToastPositionOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ClipboardOptions.Count; i++)
        {
            ClipboardOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < CpuOptions.Count; i++)
        {
            CpuOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < MemoryGbOptions.Count; i++)
        {
            MemoryGbOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < TemplateOptions.Count; i++)
        {
            TemplateOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < EphemeralRetentionOptions.Count; i++)
        {
            EphemeralRetentionOptions[i].RefreshLocalizedText();
        }

        OnPropertyChanged(nameof(ContextMenuDisabledTooltip));
        OnPropertyChanged(nameof(GracePeriodDisplay));
        OnPropertyChanged(nameof(ServiceStatusText));
        OnPropertyChanged(nameof(DefaultCustomNetworkButtonLabel));
        OnPropertyChanged(nameof(DefaultCustomNetworkButtonTooltip));
        OnPropertyChanged(nameof(TemplateCustomNetworkButtonLabel));
        OnPropertyChanged(nameof(TemplateCustomNetworkButtonTooltip));
        RefreshAppDefaultsLocalizedText();
        RefreshUpdateLocalizedText();
        RefreshAgentSkillLocalizedText();
        RefreshDetectionLocalizedText();
        ApplySearchFilter();
    }

    public void Dispose()
    {
        if (_subscribedApp is not null)
        {
            _subscribedApp.ActualThemeVariantChanged -= OnApplicationActualThemeVariantChanged;
            _subscribedApp = null;
        }

        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _autoSaver.Dispose();

        bool disposeContextMenuLockNow = false;
        lock (_contextMenuSync)
        {
            if (_contextMenuOpActiveCount == 0 && !_contextMenuLockDisposed)
            {
                _contextMenuLockDisposed = true;
                disposeContextMenuLockNow = true;
            }
        }

        if (disposeContextMenuLockNow)
        {
            _contextMenuLock.Dispose();
        }
    }

    public async Task WaitForPendingSaveAsync()
    {
        while (true)
        {
            await _autoSaver.WaitForPendingSaveAsync();

            Task contextMenuTask;
            bool contextMenuActive;
            lock (_contextMenuSync)
            {
                contextMenuTask = _contextMenuOperationTask;
                contextMenuActive = _contextMenuOpActiveCount > 0;
            }

            if (contextMenuTask.IsCompleted && !contextMenuActive && !_autoSaver.HasPending)
            {
                return;
            }

            bool awaitedIncomplete = !contextMenuTask.IsCompleted;
            if (awaitedIncomplete)
            {
                await contextMenuTask;
            }
            else if (!_autoSaver.HasPending)
            {
                await Task.Yield();
            }
        }
    }

    internal async Task WaitForPendingContextMenuOperationAsync()
    {
        while (true)
        {
            Task contextMenuTask;
            lock (_contextMenuSync)
            {
                contextMenuTask = _contextMenuOperationTask;
                if (contextMenuTask.IsCompleted && _contextMenuOpActiveCount == 0)
                {
                    return;
                }
            }

            bool wasCompleted = contextMenuTask.IsCompleted;
            await contextMenuTask;
            if (wasCompleted)
            {
                await Task.Yield();
            }
        }
    }

    internal Task RunStartupContextMenuSelfCheckAsync(bool modernContextMenuEnabled)
    {
        Task task = RunStartupContextMenuSelfCheckCoreAsync(modernContextMenuEnabled);
        TrackContextMenuTask(task);
        return task;
    }

    internal void SetAutoStartServiceForTesting(IAutoStartService service)
    {
        ArgumentNullException.ThrowIfNull(service);
        _autoStartService = service;
        RefreshAutoStartStateCore();
    }

    private async Task RunStartupContextMenuSelfCheckCoreAsync(bool modernContextMenuEnabled)
    {
        if (_disposed || !ModernContextMenuRegistrar.IsSupportedOnCurrentOs)
        {
            return;
        }

        // Always best-effort clean up stale legacy classic HKCU entries on every launch.
        await Task.Run(ExecuteLegacyClassicCleanupSafe).ConfigureAwait(false);

        if (_disposed)
        {
            return;
        }

        bool canRegister = await Task.Run(TryCheckCanRegister).ConfigureAwait(false);
        if (_disposed || !canRegister || !modernContextMenuEnabled || Volatile.Read(ref _userToggledContextMenu))
        {
            return;
        }

        bool alreadyInstalled = await Task.Run(TryReadIsInstalled).ConfigureAwait(false);
        if (_disposed || alreadyInstalled || Volatile.Read(ref _userToggledContextMenu))
        {
            return;
        }

        if (!TryBeginContextMenuOperation())
        {
            return;
        }

        bool lockAcquired = false;
        bool attemptedInstall = false;
        try
        {
            await _contextMenuLock.WaitAsync().ConfigureAwait(false);
            lockAcquired = true;

            if (_disposed || Volatile.Read(ref _userToggledContextMenu))
            {
                return;
            }

            ContextMenuOperationResult result = await Task.Run(() =>
            {
                if (TryReadIsInstalled())
                {
                    return new ContextMenuOperationResult(Success: true);
                }

                attemptedInstall = true;
                return ExecuteContextMenuOperation(install: true);
            }).ConfigureAwait(false);

            if (attemptedInstall)
            {
                if (result.Success)
                {
                    AppDiagnostics.Info("ContextMenu", "Automatically registered Windows 11 Explorer context menu for current user.");
                }
                else
                {
                    AppDiagnostics.Warning(
                        "ContextMenu",
                        $"Automatic Windows 11 Explorer context menu registration failed: {result.ErrorMessage}");
                }
            }
        }
        finally
        {
            EndContextMenuOperation(lockAcquired);
        }

        if (!_disposed)
        {
            await InvokeOnUiThreadAsync(RefreshContextMenuStateCore).ConfigureAwait(false);
        }
    }

    partial void OnSelectedThemeModeChanged(AppThemeMode value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        App.ApplyThemeMode(value);
        OnPropertyChanged(nameof(IsDarkThemeEffective));
        ThemeModeChanged?.Invoke();
        TriggerAutoSave(debounce: false);
    }

    partial void OnSelectedLanguageOptionChanged(LanguageOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        SandvisorLocalizer.SetLanguage(value.Code);
        if (_hasSyncedSettings)
        {
            _shellLanguageService.SyncLanguage(value.Code);
        }

        TriggerAutoSave(debounce: false);
    }

    partial void OnSelectedToastPositionOptionChanged(ToastPositionOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        ToastPositionChanged?.Invoke();
        TriggerAutoSave(debounce: false);
    }

    partial void OnEnableAnimationsChanged(bool value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        AnimationsChanged?.Invoke();
        TriggerAutoSave(debounce: false);
    }

    partial void OnEnableSidebarMicaChanged(bool value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        SidebarMicaChanged?.Invoke();
        TriggerAutoSave(debounce: false);
    }

    partial void OnKeepSandboxWindowsInBackgroundChanged(bool value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        TriggerAutoSave(debounce: false);
    }

    partial void OnHostCustomProxyUrlChanged(string value)
    {
        if (!_suppressAutoSave)
        {
            HostProxyErrorMessage = string.Empty;
        }
    }

    partial void OnEnableAutoStartChanged(bool value)
    {
        if (_suppressAutoSave || _suppressAutoStartSideEffects || _disposed)
        {
            return;
        }

        try
        {
            _autoStartService.SetEnabled(value, _installDirectory);
            _showToast(
                Loc.Instance.SettingsTitle,
                value
                    ? Loc.Instance.SettingsAutoStartEnabledStatus
                    : Loc.Instance.SettingsAutoStartDisabledStatus);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException or ArgumentException)
        {
            AppDiagnostics.Warning("Settings", $"Failed to update sign-in auto-start setting: {ex.Message}");
            SetEnableAutoStartWithoutSideEffects(!value);
            _showErrorDialog(ex.Message);
        }
    }

    partial void OnSelectedLogLevelChanged(string value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        bool debugEnabled = DiagnosticLogPaths.IsDebugLogLevel(value);
        AppDiagnostics.SetDebugEnabled(debugEnabled);
        DebugLoggingChanged?.Invoke(debugEnabled);
        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.LogLevel));
        TriggerAutoSave(debounce: false);
    }

    partial void OnEnableWarmStandbyChanged(bool value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.EnableWarmStandby));
        TriggerAutoSave(debounce: false);
    }

    partial void OnDefaultLifecycleModeChanged(LifecycleMode value)
    {
        if (!_suppressAutoSave)
        {
            SandboxDefaultsChanged?.Invoke();
        }

        TriggerAutoSave(debounce: false);
    }

    partial void OnDefaultNetworkModeChanged(NetworkIsolationMode value)
    {
        if (!_suppressAutoSave)
        {
            SandboxDefaultsChanged?.Invoke();
        }

        TriggerAutoSave(debounce: false);
    }

    partial void OnDefaultTemplateOptionChanged(TemplateOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.DefaultTemplateId));
        SandboxDefaultsChanged?.Invoke();
        TriggerAutoSave(debounce: false);
    }

    partial void OnDefaultDropLocationChanged(string value)
    {
        TriggerAutoSave(debounce: false);
    }

    partial void OnSelectedCpuOptionChanged(CpuOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        if (DefaultProcessorCount != value.Value)
        {
            DefaultProcessorCount = value.Value;
        }
        else
        {
            TriggerAutoSave(debounce: false);
        }
    }

    partial void OnDefaultProcessorCountChanged(int value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        CpuOptionItem nearest = FindNearestCpuOption(value);
        if (!ReferenceEquals(SelectedCpuOption, nearest))
        {
            SelectedCpuOption = nearest;
        }

        TriggerAutoSave(debounce: false);
    }

    partial void OnSelectedMemoryGbOptionChanged(MemoryGbOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        if (DefaultMemoryGb != value.Value)
        {
            DefaultMemoryGb = value.Value;
        }
        else
        {
            TriggerAutoSave(debounce: false);
        }
    }

    partial void OnDefaultMemoryGbChanged(int value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        MemoryGbOptionItem nearest = FindNearestMemoryOption(value);
        if (!ReferenceEquals(SelectedMemoryGbOption, nearest))
        {
            SelectedMemoryGbOption = nearest;
        }

        TriggerAutoSave(debounce: false);
    }

    partial void OnDefaultGpuEnabledChanged(bool value)
    {
        if (!_suppressAutoSave)
        {
            SandboxDefaultsChanged?.Invoke();
        }

        TriggerAutoSave(debounce: false);
    }

    partial void OnSelectedDefaultClipboardChanged(ClipboardOptionItem? value)
    {
        if (value is null)
        {
            return;
        }

        if (!_suppressAutoSave)
        {
            SandboxDefaultsChanged?.Invoke();
        }

        TriggerAutoSave(debounce: false);
    }

    partial void OnDefaultBorderAccentHexChanged(string value)
    {
        TriggerAutoSave(debounce: false);
    }

    partial void OnDefaultDisableWindowsSecurityChanged(bool value)
    {
        TriggerAutoSave(debounce: false);
    }

    partial void OnTemplateCpuOptionChanged(CpuOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.TemplateProcessorCount));
        TriggerAutoSave(debounce: false);
    }

    partial void OnTemplateMemoryGbOptionChanged(MemoryGbOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.TemplateMemoryLimitMb));
        TriggerAutoSave(debounce: false);
    }

    partial void OnTemplateNetworkModeChanged(NetworkIsolationMode value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.TemplateNetworkMode));
        TriggerAutoSave(debounce: false);
    }

    partial void OnTemplateCustomNetworkProfileChanged(NetworkProfileConfig? value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.TemplateCustomNetworkProfile));
    }

    partial void OnSelectedTemplateClipboardChanged(ClipboardOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.TemplateClipboardMode));
        TriggerAutoSave(debounce: false);
    }

    partial void OnTemplateGuestUsernameChanged(string value)
    {
        HasTemplateGuestUsernameError = false;
    }

    partial void OnTemplateTrimBackgroundServicesChanged(bool value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.TemplateTrimBackgroundServices));
        TriggerAutoSave(debounce: false);
    }

    partial void OnTemplateDisableSmartAppControlChanged(bool value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.TemplateDisableSmartAppControl));
        TriggerAutoSave(debounce: false);
    }

    partial void OnEnableBehaviorMonitoringChanged(bool value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.EnableBehaviorMonitoring));
        if (!value && EnableApiHooking)
        {
            bool prevSuppress = _suppressAutoSave;
            _suppressAutoSave = true;
            try
            {
                EnableApiHooking = false;
            }
            finally
            {
                _suppressAutoSave = prevSuppress;
            }

            MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.EnableApiHooking));
        }

        SandboxDefaultsChanged?.Invoke();
        TriggerAutoSave(debounce: false);
    }

    partial void OnEnableApiHookingChanged(bool value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        if (value && !EnableBehaviorMonitoring)
        {
            bool prevSuppress = _suppressAutoSave;
            _suppressAutoSave = true;
            try
            {
                EnableApiHooking = false;
            }
            finally
            {
                _suppressAutoSave = prevSuppress;
            }

            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.EnableApiHooking));
        SandboxDefaultsChanged?.Invoke();
        TriggerAutoSave(debounce: false);
    }

    partial void OnSelectedMaxTelemetryStorageChanged(StorageQuotaOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.MaxTelemetryStorageMb));
        TriggerAutoSave(debounce: false);
    }

    partial void OnSelectedMaxRetainedEphemeralTelemetryChanged(EphemeralRetentionOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.MaxRetainedEphemeralTelemetryCount));
        TriggerAutoSave(debounce: false);
    }

    partial void OnSelectedMaxActivityStorageChanged(StorageQuotaOptionItem? value)
    {
        if (_suppressAutoSave || value is null)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.MaxActivityStorageMb));
        TriggerAutoSave(debounce: false);
    }

    partial void OnDataRootPathChanged(string value)
    {
        if (_suppressAutoSave)
        {
            return;
        }

        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.DataRootPath));
        TriggerAutoSave(debounce: false);
    }

    partial void OnProcessExitGracePeriodSecondsChanged(double value)
    {
        TriggerAutoSave(debounce: true);
    }

    partial void OnIsContextMenuInstalledChanged(bool value)
    {
        if (_suppressAutoSave || _suppressContextMenuSideEffects || _disposed)
        {
            return;
        }

        if (!IsContextMenuAvailable)
        {
            SetIsContextMenuInstalledWithoutSideEffects(!value);
            _showErrorDialog(Loc.Instance.SettingsContextMenuUnavailable);
            return;
        }

        Volatile.Write(ref _userToggledContextMenu, true);
        TrackContextMenuTask(ApplyContextMenuToggleAsync(value));
    }

    [RelayCommand]
    private void SetThemeSystem()
    {
        SelectedThemeMode = AppThemeMode.System;
    }

    [RelayCommand]
    private void SetThemeLight()
    {
        SelectedThemeMode = AppThemeMode.Light;
    }

    [RelayCommand]
    private void SetThemeDark()
    {
        SelectedThemeMode = AppThemeMode.Dark;
    }

    [RelayCommand]
    private void SetDefaultNetworkOffline()
    {
        DefaultNetworkMode = NetworkIsolationMode.AirGapped;
    }

    [RelayCommand]
    private void SetDefaultNetworkInternet()
    {
        DefaultNetworkMode = NetworkIsolationMode.InternetOnly;
    }

    [RelayCommand]
    private async Task SetDefaultNetworkCustomAsync()
    {
        if (RequestOpenCustomNetworkDialog is not null)
        {
            NetworkProfileConfig? initial = DefaultCustomNetworkProfile
                ?? (IsDefaultNetNat ? new NetworkProfileConfig(DefaultNetworkMode) : null);
            await RequestOpenCustomNetworkDialog.Invoke(initial);
        }
    }

    [RelayCommand]
    private void SetDefaultLifecycleEphemeral()
    {
        DefaultLifecycleMode = LifecycleMode.Ephemeral;
    }

    [RelayCommand]
    private void SetDefaultLifecyclePersistent()
    {
        DefaultLifecycleMode = LifecycleMode.Persistent;
    }

    [RelayCommand]
    private void SetTemplateNetworkOffline()
    {
        TemplateNetworkMode = NetworkIsolationMode.AirGapped;
    }

    [RelayCommand]
    private void SetTemplateNetworkInternet()
    {
        TemplateNetworkMode = NetworkIsolationMode.InternetOnly;
    }

    [RelayCommand]
    private async Task SetTemplateNetworkCustomAsync()
    {
        if (RequestOpenTemplateCustomNetworkDialog is not null)
        {
            NetworkProfileConfig? initial = TemplateCustomNetworkProfile
                ?? (IsTemplateNetNat ? new NetworkProfileConfig(TemplateNetworkMode) : null);
            await RequestOpenTemplateCustomNetworkDialog.Invoke(initial);
        }
    }

    [RelayCommand]
    private void SetDropLocationDownloads()
    {
        DefaultDropLocation = "downloads";
    }

    [RelayCommand]
    private void SetDropLocationDesktop()
    {
        DefaultDropLocation = "desktop";
    }

    [RelayCommand]
    private void SetLogLevelStandard()
    {
        SelectedLogLevel = "standard";
    }

    [RelayCommand]
    private void SetLogLevelDebug()
    {
        SelectedLogLevel = "debug";
    }

    [RelayCommand]
    private void SetHostProxySystem()
    {
        if (_disposed)
        {
            return;
        }

        HostProxyErrorMessage = string.Empty;
        SelectedHostProxyMode = HostProxyMode.System;
        HostCustomProxyUrl = _loadedSettings.HostCustomProxyUrl ?? string.Empty;
        CommitHostProxySetting(new PendingHostProxyCommit(HostProxyMode.System, CustomProxyUrl: null, UpdateCustomProxyUrl: false));
    }

    [RelayCommand]
    private void SetHostProxyDirect()
    {
        if (_disposed)
        {
            return;
        }

        HostProxyErrorMessage = string.Empty;
        SelectedHostProxyMode = HostProxyMode.Direct;
        HostCustomProxyUrl = _loadedSettings.HostCustomProxyUrl ?? string.Empty;
        CommitHostProxySetting(new PendingHostProxyCommit(HostProxyMode.Direct, CustomProxyUrl: null, UpdateCustomProxyUrl: false));
    }

    [RelayCommand]
    private void SetHostProxyCustom()
    {
        if (_disposed)
        {
            return;
        }

        HostProxyErrorMessage = string.Empty;
        SelectedHostProxyMode = HostProxyMode.Custom;

        // If a valid custom proxy URL is already persisted and matches the input, commit immediately;
        // otherwise keep Custom as a local draft until the user enters a URL and clicks Apply.
        if (!string.IsNullOrWhiteSpace(_loadedSettings.HostCustomProxyUrl)
            && HostProxyPolicy.AreSameProxyUrl(HostCustomProxyUrl, _loadedSettings.HostCustomProxyUrl))
        {
            CommitHostProxySetting(new PendingHostProxyCommit(HostProxyMode.Custom, CustomProxyUrl: null, UpdateCustomProxyUrl: false));
        }
    }

    [RelayCommand]
    private void SaveCustomHostProxy()
    {
        if (_disposed || SelectedHostProxyMode != HostProxyMode.Custom)
        {
            return;
        }

        if (!HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            HostCustomProxyUrl,
            allowPrivateLanProxy: true,
            out Uri? parsed,
            out _,
            out string? errorMessage)
            || parsed is null)
        {
            HostProxyErrorMessage = errorMessage ?? Loc.Instance.CommonError;
            return;
        }

        string normalized = HostProxyPolicy.NormalizeForStorage(parsed);
        HostProxyErrorMessage = string.Empty;
        HostCustomProxyUrl = normalized;
        CommitHostProxySetting(new PendingHostProxyCommit(HostProxyMode.Custom, normalized, UpdateCustomProxyUrl: true));
    }

    [RelayCommand]
    private void SaveTemplateGuestUsername()
    {
        if (_disposed)
        {
            return;
        }

        if (!GuestUsernamePolicy.TryNormalize(TemplateGuestUsername, out string username))
        {
            HasTemplateGuestUsernameError = true;
            return;
        }

        TemplateGuestUsername = username;
        _committedTemplateGuestUsername = username;
        MarkAdminFieldEdited(nameof(SandvisorGlobalSettings.TemplateGuestUsername));
        TriggerAutoSave(debounce: false);
    }

    private void CommitHostProxySetting(PendingHostProxyCommit commit)
    {
        lock (_proxyCommitLock)
        {
            _pendingProxyCommit = commit;
        }

        TriggerAutoSave(debounce: false);
    }

    [RelayCommand]
    private async Task ExportDiagnosticsAsync()
    {
        if (IsExportingDiagnostics)
        {
            return;
        }

        IsExportingDiagnostics = true;
        try
        {
            string desktopDir = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
            if (string.IsNullOrWhiteSpace(desktopDir))
            {
                desktopDir = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            }

            string targetPath = Path.Combine(
                desktopDir,
                $"Sandvisor-Diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.zip");

            AppDiagnostics.Info("DiagnosticsExport", $"Requesting diagnostic bundle export to '{targetPath}'.");
            AppDiagnostics.Flush();
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.ExportDiagnostics,
                    Path: targetPath));

            if (!response.Success)
            {
                bool elevationCancelled = string.Equals(
                    response.ErrorCode,
                    IpcErrorCodes.ElevationRequired,
                    StringComparison.OrdinalIgnoreCase);
                string fallbackReason = elevationCancelled
                    ? "ElevationCancelled"
                    : !_backend.IsServiceConnected
                        ? "ServiceUnreachable"
                        : $"ServiceExportFailed ({response.ErrorCode ?? "unknown"}: {response.ErrorMessage ?? "unavailable"})";

                AppDiagnostics.Warning(
                    "DiagnosticsExport",
                    $"Full service diagnostic export unavailable ({fallbackReason}); creating offline client diagnostic bundle.");

                string offlinePath = Path.Combine(
                    desktopDir,
                    $"Sandvisor-Diagnostics-Offline-{DateTime.Now:yyyyMMdd-HHmmss}.zip");

                try
                {
                    AppDiagnostics.Flush();
                    string savedOfflinePath = await HostDiagnosticsSnapshot.CreateOfflineDiagnosticBundleAsync(
                        offlinePath,
                        reason: fallbackReason,
                        callerAssembly: typeof(SettingsViewModel).Assembly,
                        clientDebugLoggingEnabled: AppDiagnostics.IsDebugEnabled,
                        warningSink: AppDiagnostics.Sink);
                    AppDiagnostics.Info("DiagnosticsExport", $"Offline diagnostic bundle exported to '{savedOfflinePath}'.");
                    _showToast(
                        Loc.Instance.SettingsExportDiagnosticsOfflineTitle,
                        Loc.FormatApp("Settings.ExportDiagnosticsOfflineSuccessFormat", savedOfflinePath));
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    AppDiagnostics.Error("DiagnosticsExport", $"Offline diagnostic bundle export also failed at '{offlinePath}'.", ex);
                    if (elevationCancelled)
                    {
                        _showToast(Loc.Instance.SettingsExportDiagnosticsTitle, Loc.Instance.CommonElevationCancelled);
                    }
                    else
                    {
                        _showErrorDialog(response.ErrorMessage ?? ex.Message);
                    }
                }

                return;
            }

            string savedPath = string.IsNullOrWhiteSpace(response.DiagnosticBundlePath)
                ? targetPath
                : response.DiagnosticBundlePath;
            await ClientDiagnosticBundleAppender.AppendClientDiagnosticsAsync(
                savedPath,
                redactionKeyBase64: response.DiagnosticRedactionKey);
            AppDiagnostics.Info("DiagnosticsExport", $"Diagnostic bundle exported with client diagnostics to '{savedPath}'.");
            _showToast(
                Loc.Instance.SettingsExportDiagnosticsTitle,
                Loc.FormatApp("Settings.ExportDiagnosticsSuccessFormat", savedPath));
        }
        finally
        {
            IsExportingDiagnostics = false;
        }
    }

    [RelayCommand]
    private void SelectBorderColor(ColorSwatchItem? swatch)
    {
        if (swatch is null)
        {
            return;
        }

        ApplyBorderAccentSelection(swatch.Hex);
    }

    [RelayCommand]
    private void ClearSearch()
    {
        SearchQuery = string.Empty;
    }

    [RelayCommand]
    private void OpenLicensesDialog()
    {
        RequestOpenLicensesDialog?.Invoke();
    }

    [RelayCommand]
    private void OpenProjectRepository()
    {
        OpenExternalUrl(ProjectRepositoryUrl, "project repository");
    }

    [RelayCommand]
    private void OpenPrivacyPolicy()
    {
        OpenExternalUrl(PrivacyPolicyUrl, "privacy policy");
    }

    private void OpenExternalUrl(string url, string description)
    {
        if (OpenExternalUrlOverride is { } opener)
        {
            opener(url);
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo(url)
            {
                UseShellExecute = true,
            });
        }
        catch (Win32Exception ex)
        {
            AppDiagnostics.Warning("Settings", $"Failed to open {description} URL: {ex.Message}");
        }
    }

    partial void OnSearchQueryChanged(string value)
    {
        ApplySearchFilter();
    }

    private void ApplySearchFilter()
    {
        Search.Apply(
            SearchQuery,
            DataRootPath,
            AppVersionDisplay,
            SettingsUpdatePrimaryTitle);
    }

    internal static AppThemeMode ParseThemeMode(string? value)
    {
        if (string.Equals(value, "light", StringComparison.OrdinalIgnoreCase))
        {
            return AppThemeMode.Light;
        }

        if (string.Equals(value, "dark", StringComparison.OrdinalIgnoreCase))
        {
            return AppThemeMode.Dark;
        }

        return AppThemeMode.System;
    }

    internal static string NormalizeDropLocation(string? value)
    {
        return string.Equals(value, "downloads", StringComparison.OrdinalIgnoreCase)
            ? "downloads"
            : "desktop";
    }

    internal static string NormalizeToastPosition(string? value)
    {
        if (string.Equals(value, "top-right", StringComparison.OrdinalIgnoreCase))
        {
            return "top-right";
        }

        if (string.Equals(value, "bottom-left", StringComparison.OrdinalIgnoreCase))
        {
            return "bottom-left";
        }

        if (string.Equals(value, "top-left", StringComparison.OrdinalIgnoreCase))
        {
            return "top-left";
        }

        return "bottom-right";
    }

    internal static string NormalizeLogLevel(string? value)
    {
        return string.Equals(value, "debug", StringComparison.OrdinalIgnoreCase)
            ? "debug"
            : "standard";
    }

    internal static string SerializeThemeMode(AppThemeMode mode)
    {
        return mode switch
        {
            AppThemeMode.Light => "light",
            AppThemeMode.Dark => "dark",
            _ => "system",
        };
    }

    internal static string FormatVersionDisplay(string? informationalVersion, Version? assemblyVersion)
    {
        if (!string.IsNullOrWhiteSpace(informationalVersion))
        {
            int plusIndex = informationalVersion.IndexOf('+');
            string clean = (plusIndex >= 0 ? informationalVersion[..plusIndex] : informationalVersion).Trim();
            if (clean.StartsWith('v') || clean.StartsWith('V'))
            {
                clean = clean[1..].TrimStart();
            }

            if (!string.IsNullOrWhiteSpace(clean))
            {
                return $"v{clean}";
            }
        }

        if (assemblyVersion is not null
            && (assemblyVersion.Major > 0 || assemblyVersion.Minor > 0 || assemblyVersion.Build > 0))
        {
            int major = Math.Max(0, assemblyVersion.Major);
            int minor = Math.Max(0, assemblyVersion.Minor);
            int build = Math.Max(0, assemblyVersion.Build);
            return $"v{major}.{minor}.{build}";
        }

        return "v1.0.0";
    }

    private void TriggerAutoSave(bool debounce)
    {
        if (_suppressAutoSave || _disposed)
        {
            return;
        }

        _autoSaver.Trigger(debounce);
    }

    private async Task PersistSettingsSnapshotAsync()
    {
        PendingHostProxyCommit? attemptedProxyCommit;
        lock (_proxyCommitLock)
        {
            attemptedProxyCommit = _pendingProxyCommit;
        }

        SandvisorGlobalSettings snapshot = BuildSettingsSnapshot(attemptedProxyCommit);
        if (AreSettingsEquivalent(snapshot, _loadedSettings))
        {
            ClearPendingProxyCommitIfUnchanged(attemptedProxyCommit);
            _autoSaver.TryRunIfIdle(ClearUserEditedAdminFields);
            return;
        }

        IpcResponse response;
        try
        {
            response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.UpdateSettings, Settings: snapshot));
        }
        catch (Exception)
        {
            ClearPendingProxyCommitIfUnchanged(attemptedProxyCommit);
            RunOnUiThread(RevertToLoadedSettings);
            throw;
        }

        if (!response.Success)
        {
            ClearPendingProxyCommitIfUnchanged(attemptedProxyCommit);

            if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
            {
                AppDiagnostics.Info("Settings", "UpdateSettings elevation prompt was cancelled; reverting settings.");
                RunOnUiThread(RevertToLoadedSettings);
                _showToast(Loc.Instance.SettingsTitle, Loc.Instance.CommonElevationCancelled);
                return;
            }

            AppDiagnostics.Warning("Settings", $"UpdateSettings IPC failed; reverting settings: {response.ErrorMessage}");
            RunOnUiThread(RevertToLoadedSettings);
            _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
            return;
        }

        SandvisorGlobalSettings effectiveSettings = response.State?.Settings ?? snapshot;
        _loadedSettings = effectiveSettings;
        _hasSyncedSettings = true;
        ClearPendingProxyCommitIfUnchanged(attemptedProxyCommit);
        _shellLanguageService.SyncLanguage(effectiveSettings.UiLanguage);
        _syncHostProxyMirror(new HostProxySettingsSnapshot(effectiveSettings.HostProxyMode, effectiveSettings.HostCustomProxyUrl));
        RunOnUiThread(() =>
        {
            if (_disposed)
            {
                return;
            }

            if (SelectedHostProxyMode != HostProxyMode.Custom)
            {
                HostCustomProxyUrl = effectiveSettings.HostCustomProxyUrl ?? string.Empty;
            }

            OnPropertyChanged(nameof(IsCustomProxyDirty));
            OnPropertyChanged(nameof(CanSaveCustomHostProxy));
            OnPropertyChanged(nameof(IsTemplateGuestUsernameDirty));
        });
        SettingsPersisted?.Invoke(effectiveSettings);

        // Refresh only when no newer user edit is already queued, keeping warm standby status fresh.
        if (_autoSaver.TryRunIfIdle(ClearUserEditedAdminFields))
        {
            await _refreshStateAsync();
        }
    }

    private void ClearPendingProxyCommitIfUnchanged(PendingHostProxyCommit? attempted)
    {
        if (attempted is null)
        {
            return;
        }

        lock (_proxyCommitLock)
        {
            if (Equals(_pendingProxyCommit, attempted))
            {
                _pendingProxyCommit = null;
            }
        }
    }

    private void RevertToLoadedSettings()
    {
        if (_disposed)
        {
            return;
        }

        _suppressAutoSave = true;
        try
        {
            ApplyLoadedSettingsToProperties(_loadedSettings, preserveProxyDraft: false);
        }
        finally
        {
            _suppressAutoSave = false;
        }

        SettingsReverted?.Invoke(_loadedSettings);
    }

    private void ApplyLoadedSettingsToProperties(
        SandvisorGlobalSettings settings,
        bool notifyPreferenceListeners = true,
        bool preserveProxyDraft = false,
        bool preserveUsernameDraft = false)
    {
        ClearUserEditedAdminFields();

        DataRootPath = string.IsNullOrWhiteSpace(settings.DataRootPath)
            ? SandvisorConstants.DefaultDataRoot
            : settings.DataRootPath;
        EnableWarmStandby = settings.EnableWarmStandby;
        DefaultCustomNetworkProfile = settings.DefaultCustomNetworkProfile;
        DefaultNetworkMode = settings.DefaultNetworkMode;
        DefaultLifecycleMode = settings.DefaultLifecycleMode;
        DefaultTemplateOption = FindTemplateOption(settings.DefaultTemplateId);
        DefaultDropLocation = NormalizeDropLocation(settings.DefaultDropLocation);
        _homeTargetMode = NormalizeHomeTargetMode(settings.HomeTargetMode);
        _homeSelectedSandboxId = NormalizeOptionalId(settings.HomeSelectedSandboxId);
        _homeFileDeliveryMode = settings.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
            ? FileDeliveryMode.Auto
            : settings.HomeFileDeliveryMode;

        CpuOptionItem cpuOption = FindNearestCpuOption(settings.DefaultProcessorCount);
        SelectedCpuOption = cpuOption;
        DefaultProcessorCount = cpuOption.Value;

        MemoryGbOptionItem memOption = FindNearestMemoryOption(Math.Max(2, settings.DefaultMemoryLimitMb / 1024));
        SelectedMemoryGbOption = memOption;
        DefaultMemoryGb = memOption.Value;

        DefaultGpuEnabled = settings.DefaultGpuMode != GpuMode.Disabled;
        SelectedDefaultClipboard = FindClipboardOption(settings.DefaultClipboardMode);
        ApplyBorderAccentSelection(string.IsNullOrWhiteSpace(settings.DefaultBorderAccentHex) ? "#0066CC" : settings.DefaultBorderAccentHex);
        ProcessExitGracePeriodSeconds = Math.Clamp(settings.ProcessExitGracePeriodSeconds, 10, 300);
        DefaultDisableWindowsSecurity = settings.DefaultDisableWindowsSecurity;
        ApplyAppDefaults(settings.EffectiveAppDefaults);

        TemplateCpuOption = FindNearestCpuOption(settings.TemplateProcessorCount);
        TemplateMemoryGbOption = FindNearestMemoryOption(Math.Max(2, settings.TemplateMemoryLimitMb / 1024));
        TemplateCustomNetworkProfile = settings.TemplateCustomNetworkProfile;
        TemplateNetworkMode = settings.TemplateNetworkMode;
        SelectedTemplateClipboard = FindClipboardOption(settings.TemplateClipboardMode);
        if (!preserveUsernameDraft)
        {
            TemplateGuestUsername = settings.TemplateGuestUsername;
            HasTemplateGuestUsernameError = false;
        }

        OnPropertyChanged(nameof(IsTemplateGuestUsernameDirty));
        TemplateTrimBackgroundServices = settings.TemplateTrimBackgroundServices;
        TemplateDisableSmartAppControl = settings.TemplateDisableSmartAppControl;

        AppThemeMode parsedTheme = ParseThemeMode(settings.UiTheme);
        SelectedThemeMode = parsedTheme;
        App.ApplyThemeMode(parsedTheme);

        SelectedToastPositionOption = FindToastPositionOption(settings.ToastPosition);
        EnableAnimations = settings.EnableAnimations;
        EnableSidebarMica = settings.EnableSidebarMica;
        KeepSandboxWindowsInBackground = settings.KeepSandboxWindowsInBackground;
        if (!preserveProxyDraft)
        {
            SelectedHostProxyMode = settings.HostProxyMode;
            HostCustomProxyUrl = settings.HostCustomProxyUrl ?? string.Empty;
            HostProxyErrorMessage = string.Empty;
        }

        OnPropertyChanged(nameof(IsCustomProxyDirty));
        OnPropertyChanged(nameof(CanSaveCustomHostProxy));
        EnableBehaviorMonitoring = settings.EnableBehaviorMonitoring;
        EnableApiHooking = settings.EnableBehaviorMonitoring && settings.EnableApiHooking;
        SelectedMaxTelemetryStorage = FindNearestStorageQuotaOption(TelemetryStorageQuotaOptions, settings.MaxTelemetryStorageMb);
        SelectedMaxRetainedEphemeralTelemetry = FindNearestEphemeralRetentionOption(settings.MaxRetainedEphemeralTelemetryCount);
        SelectedMaxActivityStorage = FindNearestStorageQuotaOption(ActivityStorageQuotaOptions, settings.MaxActivityStorageMb);

        string previousLogLevel = SelectedLogLevel;
        string normalizedLogLevel = NormalizeLogLevel(settings.LogLevel);
        SelectedLogLevel = normalizedLogLevel;
        bool debugEnabled = DiagnosticLogPaths.IsDebugLogLevel(normalizedLogLevel);
        if (_hasSyncedSettings
            || (notifyPreferenceListeners && !string.Equals(previousLogLevel, normalizedLogLevel, StringComparison.OrdinalIgnoreCase)))
        {
            AppDiagnostics.SetDebugEnabled(debugEnabled);
        }

        // Apply language before raising preference events so tray-host sync listeners
        // observe consistent language, theme, and debug state (never stale "auto").
        SandvisorLocalizer.SetLanguage(settings.UiLanguage);
        if (_hasSyncedSettings)
        {
            _shellLanguageService.SyncLanguage(settings.UiLanguage);
        }

        SelectedLanguageOption = FindLanguageOption(SandvisorLocalizer.ConfiguredLanguage);

        OnPropertyChanged(nameof(IsDarkThemeEffective));
        OnPropertyChanged(nameof(DefaultCustomNetworkButtonLabel));
        OnPropertyChanged(nameof(DefaultCustomNetworkButtonTooltip));
        OnPropertyChanged(nameof(TemplateCustomNetworkButtonLabel));
        OnPropertyChanged(nameof(TemplateCustomNetworkButtonTooltip));
        if (notifyPreferenceListeners)
        {
            ThemeModeChanged?.Invoke();
            ToastPositionChanged?.Invoke();
            AnimationsChanged?.Invoke();
            SidebarMicaChanged?.Invoke();
            DebugLoggingChanged?.Invoke(debugEnabled);
        }
    }

    private void MarkAdminFieldEdited(string fieldName)
    {
        lock (_adminFieldsSync)
        {
            _userEditedAdminFields.Add(fieldName);
        }
    }

    private void ClearUserEditedAdminFields()
    {
        lock (_adminFieldsSync)
        {
            _userEditedAdminFields.Clear();
        }
    }

    private SandvisorGlobalSettings BuildSettingsSnapshot(PendingHostProxyCommit? pendingProxyCommit = null)
    {
        HashSet<string> editedFields;
        lock (_adminFieldsSync)
        {
            editedFields = new HashSet<string>(_userEditedAdminFields, StringComparer.Ordinal);
        }

        HostProxyMode effectiveProxyMode = pendingProxyCommit is not null
            ? pendingProxyCommit.Mode
            : _loadedSettings.HostProxyMode;
        string? effectiveCustomProxyUrl = pendingProxyCommit is { UpdateCustomProxyUrl: true }
            ? pendingProxyCommit.CustomProxyUrl
            : _loadedSettings.HostCustomProxyUrl;

        string dataRoot = editedFields.Contains(nameof(SandvisorGlobalSettings.DataRootPath))
            ? (string.IsNullOrWhiteSpace(DataRootPath)
                ? SandvisorConstants.DefaultDataRoot
                : DataRootPath.Trim())
            : _loadedSettings.DataRootPath;

        string uiLanguage = SelectedLanguageOption?.Code ?? SandvisorLocalizer.AutoLanguageCode;
        string uiTheme = SerializeThemeMode(SelectedThemeMode);
        int cpuCores = SelectedCpuOption?.Value ?? DefaultProcessorCount;
        int memoryGb = SelectedMemoryGbOption?.Value ?? DefaultMemoryGb;
        int templateCpuCores = TemplateCpuOption?.Value ?? 4;
        int templateMemoryGb = TemplateMemoryGbOption?.Value ?? 4;

        return _loadedSettings with
        {
            DataRootPath = dataRoot,
            EnableWarmStandby = editedFields.Contains(nameof(SandvisorGlobalSettings.EnableWarmStandby))
                ? EnableWarmStandby
                : _loadedSettings.EnableWarmStandby,
            DefaultTemplateId = editedFields.Contains(nameof(SandvisorGlobalSettings.DefaultTemplateId))
                ? DefaultTemplateOption?.TemplateId
                : _loadedSettings.DefaultTemplateId,
            DefaultLifecycleMode = DefaultLifecycleMode,
            DefaultNetworkMode = DefaultNetworkMode,
            DefaultBorderAccentHex = string.IsNullOrWhiteSpace(DefaultBorderAccentHex) ? "#0066CC" : DefaultBorderAccentHex,
            ModernContextMenuInstalled = IsContextMenuAvailable
                ? IsContextMenuInstalled
                : _loadedSettings.ModernContextMenuInstalled,
            ProcessExitGracePeriodSeconds = Math.Clamp((int)Math.Round(ProcessExitGracePeriodSeconds), 10, 300),
            UiLanguage = uiLanguage,
            UiTheme = uiTheme,
            DefaultProcessorCount = Math.Clamp(cpuCores, SandvisorSettingsBounds.MinProcessorCount, Environment.ProcessorCount),
            DefaultMemoryLimitMb = Math.Clamp(memoryGb, 2, SandvisorSettingsBounds.MaxMemoryLimitMb / 1024) * 1024,
            DefaultGpuMode = DefaultGpuEnabled ? GpuMode.Default : GpuMode.Disabled,
            DefaultClipboardMode = SelectedDefaultClipboard?.Value ?? ClipboardMode.Disabled,
            DefaultDropLocation = NormalizeDropLocation(DefaultDropLocation),
            DefaultCustomNetworkProfile = DefaultCustomNetworkProfile,
            ToastPosition = SelectedToastPosition,
            LogLevel = editedFields.Contains(nameof(SandvisorGlobalSettings.LogLevel))
                ? NormalizeLogLevel(SelectedLogLevel)
                : _loadedSettings.LogLevel,
            EnableAnimations = EnableAnimations,
            TemplateProcessorCount = editedFields.Contains(nameof(SandvisorGlobalSettings.TemplateProcessorCount))
                ? Math.Clamp(templateCpuCores, SandvisorSettingsBounds.MinProcessorCount, Environment.ProcessorCount)
                : _loadedSettings.TemplateProcessorCount,
            TemplateMemoryLimitMb = editedFields.Contains(nameof(SandvisorGlobalSettings.TemplateMemoryLimitMb))
                ? Math.Clamp(templateMemoryGb, 2, SandvisorSettingsBounds.MaxMemoryLimitMb / 1024) * 1024
                : _loadedSettings.TemplateMemoryLimitMb,
            TemplateNetworkMode = editedFields.Contains(nameof(SandvisorGlobalSettings.TemplateNetworkMode))
                ? TemplateNetworkMode
                : _loadedSettings.TemplateNetworkMode,
            TemplateCustomNetworkProfile = editedFields.Contains(nameof(SandvisorGlobalSettings.TemplateCustomNetworkProfile))
                ? TemplateCustomNetworkProfile
                : _loadedSettings.TemplateCustomNetworkProfile,
            TemplateClipboardMode = editedFields.Contains(nameof(SandvisorGlobalSettings.TemplateClipboardMode))
                ? (SelectedTemplateClipboard?.Value ?? ClipboardMode.Bidirectional)
                : _loadedSettings.TemplateClipboardMode,
            TemplateGuestUsername = editedFields.Contains(nameof(SandvisorGlobalSettings.TemplateGuestUsername))
                ? _committedTemplateGuestUsername
                : _loadedSettings.TemplateGuestUsername,
            TemplateTrimBackgroundServices = editedFields.Contains(nameof(SandvisorGlobalSettings.TemplateTrimBackgroundServices))
                ? TemplateTrimBackgroundServices
                : _loadedSettings.TemplateTrimBackgroundServices,
            TemplateDisableSmartAppControl = editedFields.Contains(nameof(SandvisorGlobalSettings.TemplateDisableSmartAppControl))
                ? TemplateDisableSmartAppControl
                : _loadedSettings.TemplateDisableSmartAppControl,
            DefaultDisableWindowsSecurity = DefaultDisableWindowsSecurity,
            EnableBehaviorMonitoring = editedFields.Contains(nameof(SandvisorGlobalSettings.EnableBehaviorMonitoring))
                ? EnableBehaviorMonitoring
                : _loadedSettings.EnableBehaviorMonitoring,
            EnableApiHooking = editedFields.Contains(nameof(SandvisorGlobalSettings.EnableApiHooking))
                ? (EnableBehaviorMonitoring && EnableApiHooking)
                : (editedFields.Contains(nameof(SandvisorGlobalSettings.EnableBehaviorMonitoring)) && !EnableBehaviorMonitoring
                    ? false
                    : _loadedSettings.EnableApiHooking),
            MaxTelemetryStorageMb = editedFields.Contains(nameof(SandvisorGlobalSettings.MaxTelemetryStorageMb))
                ? (SelectedMaxTelemetryStorage?.ValueMb ?? 1024)
                : _loadedSettings.MaxTelemetryStorageMb,
            MaxRetainedEphemeralTelemetryCount = editedFields.Contains(nameof(SandvisorGlobalSettings.MaxRetainedEphemeralTelemetryCount))
                ? (SelectedMaxRetainedEphemeralTelemetry?.Value ?? SandvisorSettingsBounds.DefaultMaxRetainedEphemeralTelemetryCount)
                : _loadedSettings.MaxRetainedEphemeralTelemetryCount,
            MaxActivityStorageMb = editedFields.Contains(nameof(SandvisorGlobalSettings.MaxActivityStorageMb))
                ? (SelectedMaxActivityStorage?.ValueMb ?? 1024)
                : _loadedSettings.MaxActivityStorageMb,
            HomeTargetMode = _homeTargetMode,
            HomeSelectedSandboxId = _homeSelectedSandboxId,
            EnableSidebarMica = EnableSidebarMica,
            KeepSandboxWindowsInBackground = KeepSandboxWindowsInBackground,
            HomeFileDeliveryMode = _homeFileDeliveryMode,
            HostProxyMode = effectiveProxyMode,
            HostCustomProxyUrl = effectiveCustomProxyUrl,
            AppDefaults = BuildAppDefaults(),
        };
    }

    private static bool AreSettingsEquivalent(SandvisorGlobalSettings left, SandvisorGlobalSettings right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        return string.Equals(left.DataRootPath, right.DataRootPath, StringComparison.Ordinal)
            && left.EnableWarmStandby == right.EnableWarmStandby
            && string.Equals(left.DefaultTemplateId, right.DefaultTemplateId, StringComparison.OrdinalIgnoreCase)
            && left.DefaultLifecycleMode == right.DefaultLifecycleMode
            && left.DefaultNetworkMode == right.DefaultNetworkMode
            && string.Equals(left.DefaultBorderAccentHex, right.DefaultBorderAccentHex, StringComparison.OrdinalIgnoreCase)
            && left.ModernContextMenuInstalled == right.ModernContextMenuInstalled
            && left.ProcessExitGracePeriodSeconds == right.ProcessExitGracePeriodSeconds
            && string.Equals(left.UiLanguage, right.UiLanguage, StringComparison.OrdinalIgnoreCase)
            && string.Equals(left.UiTheme, right.UiTheme, StringComparison.OrdinalIgnoreCase)
            && left.DefaultProcessorCount == right.DefaultProcessorCount
            && left.DefaultMemoryLimitMb == right.DefaultMemoryLimitMb
            && left.DefaultGpuMode == right.DefaultGpuMode
            && left.DefaultClipboardMode == right.DefaultClipboardMode
            && string.Equals(left.DefaultDropLocation, right.DefaultDropLocation, StringComparison.OrdinalIgnoreCase)
            && left.OnboardingCompleted == right.OnboardingCompleted
            && SandboxesViewModel.AreNetworksEquivalent(left.DefaultCustomNetworkProfile, right.DefaultCustomNetworkProfile)
            && string.Equals(NormalizeToastPosition(left.ToastPosition), NormalizeToastPosition(right.ToastPosition), StringComparison.OrdinalIgnoreCase)
            && string.Equals(NormalizeLogLevel(left.LogLevel), NormalizeLogLevel(right.LogLevel), StringComparison.OrdinalIgnoreCase)
            && left.EnableAnimations == right.EnableAnimations
            && left.TemplateProcessorCount == right.TemplateProcessorCount
            && left.TemplateMemoryLimitMb == right.TemplateMemoryLimitMb
            && left.TemplateNetworkMode == right.TemplateNetworkMode
            && SandboxesViewModel.AreNetworksEquivalent(left.TemplateCustomNetworkProfile, right.TemplateCustomNetworkProfile)
            && left.TemplateClipboardMode == right.TemplateClipboardMode
            && string.Equals(left.TemplateGuestUsername, right.TemplateGuestUsername, StringComparison.Ordinal)
            && left.TemplateTrimBackgroundServices == right.TemplateTrimBackgroundServices
            && left.TemplateDisableSmartAppControl == right.TemplateDisableSmartAppControl
            && left.DefaultDisableWindowsSecurity == right.DefaultDisableWindowsSecurity
            && left.EnableBehaviorMonitoring == right.EnableBehaviorMonitoring
            && left.EnableApiHooking == right.EnableApiHooking
            && left.MaxTelemetryStorageMb == right.MaxTelemetryStorageMb
            && left.MaxRetainedEphemeralTelemetryCount == right.MaxRetainedEphemeralTelemetryCount
            && left.MaxActivityStorageMb == right.MaxActivityStorageMb
            && string.Equals(NormalizeHomeTargetMode(left.HomeTargetMode), NormalizeHomeTargetMode(right.HomeTargetMode), StringComparison.Ordinal)
            && string.Equals(NormalizeOptionalId(left.HomeSelectedSandboxId), NormalizeOptionalId(right.HomeSelectedSandboxId), StringComparison.OrdinalIgnoreCase)
            && left.EnableSidebarMica == right.EnableSidebarMica
            && left.KeepSandboxWindowsInBackground == right.KeepSandboxWindowsInBackground
            && left.HomeFileDeliveryMode == right.HomeFileDeliveryMode
            && left.HostProxyMode == right.HostProxyMode
            && HostProxyPolicy.AreSameProxyUrl(left.HostCustomProxyUrl, right.HostCustomProxyUrl)
            && left.AllowPrivateLanHostProxy == right.AllowPrivateLanHostProxy
            && SandvisorStateNormalizer.AreAppDefaultsEquivalent(left.AppDefaults, right.AppDefaults);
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

    private static Task InvokeOnUiThreadAsync(Action action)
    {
        if (Application.Current is null || Dispatcher.UIThread.CheckAccess())
        {
            action();
            return Task.CompletedTask;
        }

        return Dispatcher.UIThread.InvokeAsync(action).GetTask();
    }

    private void ApplyBorderAccentSelection(string hex)
    {
        DefaultBorderAccentHex = hex;
        for (int i = 0; i < BorderColorSwatches.Count; i++)
        {
            BorderColorSwatches[i].IsSelected = string.Equals(
                BorderColorSwatches[i].Hex,
                hex,
                StringComparison.OrdinalIgnoreCase);
        }
    }

    private CpuOptionItem FindNearestCpuOption(int target)
    {
        CpuOptionItem best = CpuOptions[0];
        int bestDiff = Math.Abs(best.Value - target);
        for (int i = 1; i < CpuOptions.Count; i++)
        {
            int diff = Math.Abs(CpuOptions[i].Value - target);
            if (diff < bestDiff)
            {
                best = CpuOptions[i];
                bestDiff = diff;
            }
        }

        return best;
    }

    private MemoryGbOptionItem FindNearestMemoryOption(int target)
    {
        MemoryGbOptionItem best = MemoryGbOptions[0];
        int bestDiff = Math.Abs(best.Value - target);
        for (int i = 1; i < MemoryGbOptions.Count; i++)
        {
            int diff = Math.Abs(MemoryGbOptions[i].Value - target);
            if (diff < bestDiff)
            {
                best = MemoryGbOptions[i];
                bestDiff = diff;
            }
        }

        return best;
    }

    private static StorageQuotaOptionItem FindNearestStorageQuotaOption(
        IReadOnlyList<StorageQuotaOptionItem> options,
        int targetMb)
    {
        int clamped = targetMb <= 0 ? 1024 : targetMb;
        StorageQuotaOptionItem best = options[0];
        int bestDiff = Math.Abs(best.ValueMb - clamped);
        for (int i = 1; i < options.Count; i++)
        {
            int diff = Math.Abs(options[i].ValueMb - clamped);
            if (diff < bestDiff)
            {
                best = options[i];
                bestDiff = diff;
            }
        }

        return best;
    }

    private EphemeralRetentionOptionItem FindNearestEphemeralRetentionOption(int targetCount)
    {
        if (targetCount < 0)
        {
            return EphemeralRetentionOptions[^1];
        }

        if (targetCount == 0)
        {
            return EphemeralRetentionOptions[0];
        }

        EphemeralRetentionOptionItem best = EphemeralRetentionOptions[1];
        int bestDiff = Math.Abs(best.Value - targetCount);
        for (int i = 2; i < EphemeralRetentionOptions.Count - 1; i++)
        {
            int diff = Math.Abs(EphemeralRetentionOptions[i].Value - targetCount);
            if (diff < bestDiff)
            {
                best = EphemeralRetentionOptions[i];
                bestDiff = diff;
            }
        }

        return best;
    }

    private ClipboardOptionItem FindClipboardOption(ClipboardMode mode)
    {
        for (int i = 0; i < ClipboardOptions.Count; i++)
        {
            if (ClipboardOptions[i].Value == mode)
            {
                return ClipboardOptions[i];
            }
        }

        return ClipboardOptions[0];
    }

    private void SyncTemplateOptions(SandvisorStateDocument state)
    {
        // The saved default stays listed while an edit or a software install unlocks it, so this row never shows
        // another template as the default.
        List<SoftwareTemplateRecord> templates =
        [
            .. state.Templates.Where(template =>
                (template.IsSealedReadOnly
                    || string.Equals(template.Id, state.Settings.DefaultTemplateId, StringComparison.OrdinalIgnoreCase))
                && !GuestEnvironmentCompatibility.IsTemplateOutdated(template, state.BaseImages)),
        ];
        List<TemplateOptionItem> desired = TemplateOptionItem.BuildDeduplicatedList(templates, sealedOnly: false);
        string? keepId = _hasSyncedSettings ? DefaultTemplateOption?.TemplateId : state.Settings.DefaultTemplateId;

        bool listChanged = TemplateOptionItem.ReconcileInPlace(TemplateOptions, desired);
        bool selectionValid = TemplateOptions.Count == 0
            ? DefaultTemplateOption is null
            : DefaultTemplateOption is not null
                && ContainsTemplateOption(TemplateOptions, DefaultTemplateOption);

        if (!listChanged && selectionValid)
        {
            return;
        }

        DefaultTemplateOption = FindTemplateOption(keepId);
    }

    private static bool ContainsTemplateOption(
        ObservableCollection<TemplateOptionItem> options,
        TemplateOptionItem candidate)
    {
        for (int i = 0; i < options.Count; i++)
        {
            if (ReferenceEquals(options[i], candidate))
            {
                return true;
            }
        }

        return false;
    }

    private TemplateOptionItem? FindTemplateOption(string? templateId)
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

    private void RefreshAutoStartStateCore()
    {
        if (_disposed)
        {
            return;
        }

        bool enabled;
        try
        {
            enabled = _autoStartService.IsEnabled();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            AppDiagnostics.Warning("Settings", "Failed to query sign-in auto-start state.", ex);
            enabled = false;
        }

        SetEnableAutoStartWithoutSideEffects(enabled);
    }

    private void SetEnableAutoStartWithoutSideEffects(bool value)
    {
        _suppressAutoStartSideEffects = true;
        try
        {
            EnableAutoStart = value;
        }
        finally
        {
            _suppressAutoStartSideEffects = false;
        }
    }

    private void RefreshContextMenuStateCore()
    {
        if (_disposed)
        {
            return;
        }

        ApplyContextMenuState(TryCheckCanRegister(), TryReadIsInstalled());
    }

    private void ApplyContextMenuState(bool available, bool installed)
    {
        IsContextMenuAvailable = available;
        SetIsContextMenuInstalledWithoutSideEffects(installed);
    }

    private void SetIsContextMenuInstalledWithoutSideEffects(bool value)
    {
        _suppressContextMenuSideEffects = true;
        try
        {
            IsContextMenuInstalled = value;
        }
        finally
        {
            _suppressContextMenuSideEffects = false;
        }
    }

    private bool TryCheckCanRegister()
    {
        try
        {
            return _contextMenuService.CanRegisterInDirectory(_installDirectory);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            AppDiagnostics.Warning("Settings", "Failed to check Explorer context menu availability.", ex);
            return false;
        }
    }

    private bool TryReadIsInstalled()
    {
        try
        {
            return _contextMenuService.IsInstalled(_installDirectory);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            AppDiagnostics.Warning("Settings", "Failed to query Explorer context menu registration state.", ex);
            return false;
        }
    }

    private void ExecuteLegacyClassicCleanupSafe()
    {
        try
        {
            _contextMenuService.RemoveLegacyClassicContextMenuKeys();
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            AppDiagnostics.Warning("Settings", "Failed to remove legacy classic Explorer context menu entries.", ex);
        }
    }

    private ContextMenuOperationResult ExecuteContextMenuOperation(bool install)
    {
        try
        {
            return install
                ? _contextMenuService.Install(_installDirectory)
                : _contextMenuService.Uninstall(allUsers: false);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException
            or SecurityException
            or IOException
            or ArgumentException
            or InvalidOperationException
            or Win32Exception)
        {
            return new ContextMenuOperationResult(Success: false, ErrorMessage: ex.Message);
        }
    }

    private async Task ApplyContextMenuToggleAsync(bool targetInstalled)
    {
        if (!TryBeginContextMenuOperation())
        {
            return;
        }

        bool succeeded = false;
        string? errorMessage = null;
        bool lockAcquired = false;
        try
        {
            await _contextMenuLock.WaitAsync().ConfigureAwait(false);
            lockAcquired = true;

            if (_disposed)
            {
                return;
            }

            ContextMenuOperationResult result = await Task.Run(() => ExecuteContextMenuOperation(targetInstalled))
                .ConfigureAwait(false);
            succeeded = result.Success;
            errorMessage = result.ErrorMessage;
        }
        finally
        {
            EndContextMenuOperation(lockAcquired);
        }

        if (_disposed)
        {
            return;
        }

        if (succeeded)
        {
            await InvokeOnUiThreadAsync(() =>
            {
                if (_disposed)
                {
                    return;
                }

                string statusMessage = targetInstalled
                    ? Loc.Instance.SettingsContextMenuEnabledStatus
                    : Loc.Instance.SettingsContextMenuDisabledStatus;
                _showToast(Loc.Instance.SettingsExplorerMenuLabel, statusMessage);
                TriggerAutoSave(debounce: false);
            }).ConfigureAwait(false);
        }
        else
        {
            AppDiagnostics.Warning(
                "Settings",
                $"Failed to {(targetInstalled ? "enable" : "disable")} Explorer context menu: {errorMessage}");

            await InvokeOnUiThreadAsync(() =>
            {
                if (_disposed)
                {
                    return;
                }

                SetIsContextMenuInstalledWithoutSideEffects(!targetInstalled);
                _showErrorDialog(FormatContextMenuErrorMessage(errorMessage));
            }).ConfigureAwait(false);
        }
    }

    private void TrackContextMenuTask(Task task)
    {
        lock (_contextMenuSync)
        {
            _contextMenuOperationTask = _contextMenuOperationTask.IsCompleted
                ? task
                : Task.WhenAll(_contextMenuOperationTask, task);
        }
    }

    private bool TryBeginContextMenuOperation()
    {
        lock (_contextMenuSync)
        {
            if (_disposed || _contextMenuLockDisposed)
            {
                return false;
            }

            _contextMenuOpActiveCount++;
        }

        RunOnUiThread(() => IsContextMenuUpdating = true);
        return true;
    }

    private void EndContextMenuOperation(bool releaseLock)
    {
        if (releaseLock)
        {
            _contextMenuLock.Release();
        }

        bool disposeLockNow = false;
        bool stillUpdating;
        lock (_contextMenuSync)
        {
            _contextMenuOpActiveCount = Math.Max(0, _contextMenuOpActiveCount - 1);
            stillUpdating = _contextMenuOpActiveCount > 0;
            if (!stillUpdating && _disposed && !_contextMenuLockDisposed)
            {
                _contextMenuLockDisposed = true;
                disposeLockNow = true;
            }
        }

        if (disposeLockNow)
        {
            _contextMenuLock.Dispose();
        }

        if (!stillUpdating && !_disposed)
        {
            RunOnUiThread(() => IsContextMenuUpdating = false);
        }
    }

    private static string FormatContextMenuErrorMessage(string? errorMessage)
    {
        if (string.IsNullOrWhiteSpace(errorMessage))
        {
            return Loc.Instance.SettingsContextMenuUpdateFailed;
        }

        if (string.Equals(errorMessage, UnsignedLocalBuildErrorCode, StringComparison.OrdinalIgnoreCase))
        {
            return Loc.Instance.SettingsContextMenuUnavailable;
        }

        return errorMessage;
    }

    private LanguageOptionItem FindLanguageOption(string code)
    {
        for (int i = 0; i < LanguageOptions.Count; i++)
        {
            if (string.Equals(LanguageOptions[i].Code, code, StringComparison.OrdinalIgnoreCase))
            {
                return LanguageOptions[i];
            }
        }

        return LanguageOptions[0];
    }

    private ToastPositionOptionItem FindToastPositionOption(string? value)
    {
        string normalized = NormalizeToastPosition(value);
        for (int i = 0; i < ToastPositionOptions.Count; i++)
        {
            if (string.Equals(ToastPositionOptions[i].Value, normalized, StringComparison.OrdinalIgnoreCase))
            {
                return ToastPositionOptions[i];
            }
        }

        return ToastPositionOptions[0];
    }

    private void OnApplicationActualThemeVariantChanged(object? sender, EventArgs e)
    {
        if (_disposed || SelectedThemeMode != AppThemeMode.System)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            if (_disposed || SelectedThemeMode != AppThemeMode.System)
            {
                return;
            }

            OnPropertyChanged(nameof(IsDarkThemeEffective));
            ThemeModeChanged?.Invoke();
        });
    }

    internal static string NormalizeHomeTargetMode(string? value)
    {
        return string.Equals(value, "existing", StringComparison.OrdinalIgnoreCase)
            ? "existing"
            : "new";
    }

    internal static string? NormalizeOptionalId(string? value)
    {
        return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
    }

    internal static string FormatCustomNetworkButtonLabel(
        bool isCustomActive,
        NetworkIsolationMode activeMode,
        NetworkProfileConfig? customProfile)
    {
        if (!isCustomActive)
        {
            return Loc.Instance.HomePrefCustomNet;
        }

        NetworkIsolationMode customMode = customProfile?.Mode ?? activeMode;
        return customMode switch
        {
            NetworkIsolationMode.Transparent => Loc.Instance.HomeCustomNetSummaryBridge,
            NetworkIsolationMode.VpnTunnel => Loc.Instance.HomeCustomNetShortVpn,
            _ => Loc.Instance.HomeCustomNetSummaryNat,
        };
    }

    internal static string? FormatCustomNetworkButtonTooltip(
        bool isCustomActive,
        NetworkIsolationMode activeMode,
        NetworkProfileConfig? customProfile)
    {
        if (!isCustomActive)
        {
            return null;
        }

        NetworkIsolationMode customMode = customProfile?.Mode ?? activeMode;
        switch (customMode)
        {
            case NetworkIsolationMode.VpnTunnel:
            {
                string title = Loc.Instance.NetworkModeVpnTunnelTitle;
                string? adapterName = customProfile?.VpnAdapterName;
                return !string.IsNullOrWhiteSpace(adapterName)
                    ? $"{title}: {adapterName.Trim()}"
                    : title;
            }
            case NetworkIsolationMode.Transparent:
            {
                string title = Loc.Instance.NetworkModeTransparentTitle;
                string? adapterName = customProfile?.ExternalAdapterName;
                return !string.IsNullOrWhiteSpace(adapterName)
                    ? $"{title}: {adapterName.Trim()}"
                    : title;
            }
            default:
                return Loc.Instance.NetworkModeStandardNatTitle;
        }
    }

    private static string ResolveAppVersionDisplay()
    {
        Assembly assembly = typeof(App).Assembly;
        string? informational = assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()
            ?.InformationalVersion;
        return FormatVersionDisplay(informational, assembly.GetName().Version);
    }
}
