using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;

namespace Sandvisor.App.ViewModels;

public sealed class StatusProcessTreeRowItem
{
    public StatusProcessTreeRowItem(TelemetryProcessRecord record, int depth, Bitmap? iconBitmap = null)
    {
        ProcessId = record.ProcessId;
        ParentProcessId = record.ParentProcessId;
        ImageName = record.ImageName;
        IsAlive = record.IsAlive;
        Depth = depth;
        IconBitmap = iconBitmap;
        CommandLineDisplay = NormalizeSingleLine(record.CommandLine);
    }

    public int ProcessId { get; }

    public int ParentProcessId { get; }

    public string ImageName { get; }

    public bool IsAlive { get; }

    public bool IsExited => !IsAlive;

    public int Depth { get; }

    public Bitmap? IconBitmap { get; }

    public bool HasIcon => IconBitmap is not null;

    public bool HasNoIcon => IconBitmap is null;

    public Thickness IndentMargin => new(Math.Min(Depth, 6) * 16.0, 0, 0, 0);

    public string PidText => $"PID {ProcessId}";

    public string CommandLineDisplay { get; }

    public bool HasCommandLine => !string.IsNullOrEmpty(CommandLineDisplay);

    private static string NormalizeSingleLine(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return string.Empty;
        }

        return value.Replace('\r', ' ').Replace('\n', ' ').Trim();
    }
}

public sealed partial class SandboxesViewModel : ObservableObject, IDisposable
{
    private const int DefaultAutoSaveDebounceDelayMs = 350;
    public const double DefaultSandboxListWidth = 252.0;
    public const double MinSandboxListWidth = 185.0;
    public const double MaxSandboxListWidth = 400.0;
    public const double CollapsedSandboxListWidth = 52.0;

    private readonly ISandvisorBackendClient _backend;
    private readonly IRailSessionController _railController;
    private readonly Func<Task> _refreshStateAsync;
    private readonly Func<RunningSandboxInfo, DeviceRedirectionSettings, CancellationToken, Task<bool>> _attachRailAsync;
    private readonly Action<string, string, ToastSeverity> _showToast;
    private readonly Action<string> _showErrorDialog;
    private readonly Action<ModalDialogViewModel> _showDialog;
    private readonly Action _closeDialog;
    private readonly Action _openNewSandboxWizard;
    private readonly Action<string> _openInInspector;
    private readonly Func<Task>? _requestAdminViewAsync;
    private readonly CoalescedAutoSaver _autoSaver;

    private SandboxProfile? _lastLoadedProfile;
    private TemplateOptionItem? _confirmedTemplateOption;
    private string _defaultBorderAccentHex = "#0066CC";
    private string? _dataRootPath;
    private bool _defaultBehaviorMonitoring = true;
    private bool _defaultApiHooking;
    private bool _loadingSelection;
    private bool _suppressAutoSave;
    private bool _adaptersLoaded;
    private bool _vpnAdaptersLoaded;
    private IReadOnlyList<string> _cachedPhysicalAdapters = [];
    private IReadOnlyList<HostVpnAdapterInfo> _cachedVpnAdapters = [];
    private volatile bool _disposed;
    private TelemetrySummaryResponse? _lastStatusSummary;
    private readonly ProcessIconCache _iconCache = new();
    private readonly DelayedSkeletonGate _statusTelemetrySkeletonGate;
    private readonly Dictionary<string, SandboxBusyAction> _busyBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RunningSandboxInfo> _runningById = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _statusTelemetryCts;
    private string? _loadedStatusSandboxId;
    private double _expandedSandboxListWidth = DefaultSandboxListWidth;

    public event Action? ActivityStatusChanged;

    public event Action<string>? SandboxDeletedWithKeepTelemetry;

    public SandboxesViewModel(
        ISandvisorBackendClient backend,
        IRailSessionController railController,
        Func<Task> refreshStateAsync,
        Func<RunningSandboxInfo, DeviceRedirectionSettings, CancellationToken, Task<bool>> attachRailAsync,
        ShellUiCallbacks ui,
        Action openNewSandboxWizard,
        Action<string> openInInspector,
        Func<Task>? requestAdminViewAsync = null)
    {
        ArgumentNullException.ThrowIfNull(ui);

        _backend = backend;
        _railController = railController;
        _refreshStateAsync = refreshStateAsync;
        _attachRailAsync = attachRailAsync;
        _showToast = ui.ShowToast;
        _showErrorDialog = ui.ShowErrorDialog;
        _showDialog = ui.ShowDialog;
        _closeDialog = ui.CloseDialog;
        _openNewSandboxWizard = openNewSandboxWizard;
        _openInInspector = openInInspector;
        _requestAdminViewAsync = requestAdminViewAsync;
        _statusTelemetrySkeletonGate = new DelayedSkeletonGate(NotifyStatusTelemetrySkeletonChanged);
        _autoSaver = new CoalescedAutoSaver(
            persistAsync: context => PersistSandboxSnapshotAsync(
                string.IsNullOrWhiteSpace(context) ? Loc.Instance.SandboxesApplyingSettings : context),
            onError: ex =>
            {
                AppDiagnostics.Error("Sandboxes", "Failed while saving sandbox profile changes.", ex);
                RunOnUiThread(() =>
                {
                    IsApplyingSettings = false;
                    ApplyingSettingsText = string.Empty;
                    ShowToast(Loc.Instance.DialogErrorTitle, ex.Message, ToastSeverity.Error);
                });
            },
            getDebounceDelayMs: () => AutoSaveDebounceDelayMs);

        NetworkEditor = new NetworkConfigEditorViewModel(
            includeBasicModes: true,
            refreshPhysicalAdaptersAsync: FetchHostPhysicalAdaptersAsync,
            refreshVpnAdaptersAsync: FetchHostVpnAdaptersAsync);
        NetworkEditor.ConfigurationChanged += OnNetworkEditorConfigurationChanged;

        _loadingSelection = true;
        try
        {
            SelectedDetailTab = SandboxDetailTab.Status;
            EditBorderAccentHex = "#0066CC";
            EditEnableBehaviorMonitoring = true;
            EditEnableApiHooking = false;
            EditProcessorCount = 4;
            EditMemoryLimitMb = 4096;
            EditAllowMemoryOvercommit = true;
            EditEnableColdDiscardHint = true;
            EditRedirectAudioOutput = true;
            ApplyingSettingsText = string.Empty;
            PendingRestartMessage = string.Empty;

            NewShareHostPath = string.Empty;
            NewShareGuestMountPath = string.Empty;
            NewShareReadOnly = true;
            NewShareUseSingleCopy = false;
            NewSnapshotName = string.Empty;

            ClipboardOptions =
            [
                new ClipboardOptionItem(ClipboardMode.Disabled),
                new ClipboardOptionItem(ClipboardMode.HostToGuestOnly),
                new ClipboardOptionItem(ClipboardMode.Bidirectional),
            ];

            ColorSwatches = ColorSwatchItem.CreatePalette(EditBorderAccentHex);
            EditSelectedClipboardMode = ClipboardOptions[0];
            GpuDeviceOptions.Add(HostGpuOptionItem.CreateAuto());
            EditSelectedGpuDevice = GpuDeviceOptions[0];
        }
        finally
        {
            _loadingSelection = false;
        }
    }

    public int AutoSaveDebounceDelayMs { get; set; } = DefaultAutoSaveDebounceDelayMs;

    public NetworkConfigEditorViewModel NetworkEditor { get; }

    public ObservableCollection<SandboxListItemViewModel> Sandboxes { get; } = [];

    public ObservableCollection<TemplateOptionItem> TemplateOptions { get; } = [];

    public ObservableCollection<HostGpuOptionItem> HostGpus { get; } = [];

    public ObservableCollection<HostGpuOptionItem> GpuDeviceOptions { get; } = [];

    public ObservableCollection<SharedFolderItemViewModel> EditSharedFolders { get; } = [];

    public ObservableCollection<SessionMountItemViewModel> ActiveSessionMounts { get; } = [];

    public bool HasActiveSessionMounts => ActiveSessionMounts.Count > 0;

    public bool HasNoActiveSessionMounts => ActiveSessionMounts.Count == 0;

    public bool ShowSessionMountsSection => IsSelectedSandboxRunning && !IsSelectedSandboxOutdated;

    public bool CanManageSessionMounts => ShowSessionMountsSection && !IsSelectedSandboxRestarting && !IsSelectedSandboxAgentUnresponsive;

    public double SessionMountsOpacity => (IsSelectedSandboxAgentUnresponsive || IsSelectedSandboxRestarting) ? 0.46 : 1.0;

    public ObservableCollection<SnapshotItemViewModel> EditSnapshots { get; } = [];

    public ObservableCollection<StatusProcessTreeRowItem> StatusProcessTree { get; } = [];

    public bool HasStatusProcessTree => StatusProcessTree.Count > 0;

    public bool HasNoStatusProcessTree => StatusProcessTree.Count == 0;

    public bool IsStatusTelemetryPending => _statusTelemetrySkeletonGate.IsPending;

    public bool ShowStatusTelemetrySkeleton => _statusTelemetrySkeletonGate.IsSkeletonVisible;

    public bool ShowStatusKpiValues => !IsStatusTelemetryPending;

    public bool ShowStatusProcessTreeList => HasStatusProcessTree && !ShowStatusTelemetrySkeleton;

    public bool ShowStatusProcessTreeEmpty => HasNoStatusProcessTree && !IsStatusTelemetryPending;

    internal void SetSkeletonTimingsForTesting(TimeSpan showDelay, TimeSpan minHoldDuration)
    {
        _statusTelemetrySkeletonGate.ShowDelay = showDelay;
        _statusTelemetrySkeletonGate.MinHoldDuration = minHoldDuration;
    }

    [ObservableProperty]
    public partial int StatusProcessCount { get; set; }

    [ObservableProperty]
    public partial int StatusFileCount { get; set; }

    [ObservableProperty]
    public partial int StatusRegistryCount { get; set; }

    [ObservableProperty]
    public partial int StatusNetworkCount { get; set; }

    public IReadOnlyList<ClipboardOptionItem> ClipboardOptions { get; }

    public IReadOnlyList<ColorSwatchItem> ColorSwatches { get; }

    // ---------- Master List Rail Collapse & Resize ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSandboxListExpanded))]
    [NotifyPropertyChangedFor(nameof(SandboxListWidth))]
    [NotifyPropertyChangedFor(nameof(SandboxListToggleTooltip))]
    public partial bool IsSandboxListCollapsed { get; set; }

    public bool IsSandboxListExpanded => !IsSandboxListCollapsed;

    public double SandboxListWidth => IsSandboxListCollapsed
        ? CollapsedSandboxListWidth
        : _expandedSandboxListWidth;

    public string SandboxListToggleTooltip => IsSandboxListCollapsed
        ? Loc.Instance.SandboxesExpandListTooltip
        : Loc.Instance.SandboxesCollapseListTooltip;

    public void ResizeSandboxList(double delta)
    {
        if (IsSandboxListCollapsed || double.IsNaN(delta) || double.IsInfinity(delta))
        {
            return;
        }

        double next = Math.Clamp(
            Math.Round(_expandedSandboxListWidth + delta, 1),
            MinSandboxListWidth,
            MaxSandboxListWidth);
        if (Math.Abs(next - _expandedSandboxListWidth) > 0.05)
        {
            _expandedSandboxListWidth = next;
            OnPropertyChanged(nameof(SandboxListWidth));
        }
    }

    public void ResetSandboxListWidth()
    {
        _expandedSandboxListWidth = DefaultSandboxListWidth;
        OnPropertyChanged(nameof(SandboxListWidth));
    }

    // ---------- Selection & Detail Tabs ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTabStatus))]
    [NotifyPropertyChangedFor(nameof(IsTabGeneral))]
    [NotifyPropertyChangedFor(nameof(IsTabNetwork))]
    [NotifyPropertyChangedFor(nameof(IsTabFolders))]
    [NotifyPropertyChangedFor(nameof(IsTabCompute))]
    [NotifyPropertyChangedFor(nameof(IsTabSnapshots))]
    public partial SandboxDetailTab SelectedDetailTab { get; set; }

    public bool IsTabStatus => SelectedDetailTab == SandboxDetailTab.Status;

    public bool IsTabGeneral => SelectedDetailTab == SandboxDetailTab.General;

    public bool IsTabNetwork => SelectedDetailTab == SandboxDetailTab.Network;

    public bool IsTabFolders => SelectedDetailTab == SandboxDetailTab.FoldersAndDevices;

    public bool IsTabCompute => SelectedDetailTab == SandboxDetailTab.Compute;

    public bool IsTabSnapshots => SelectedDetailTab == SandboxDetailTab.Snapshots;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanCreateNewSandbox))]
    [NotifyPropertyChangedFor(nameof(NewSandboxButtonTooltip))]
    [NotifyPropertyChangedFor(nameof(NewSandboxButtonDisabledTooltip))]
    public partial bool HasCompatibleSealedTemplates { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanCreateNewSandbox))]
    [NotifyPropertyChangedFor(nameof(NewSandboxButtonTooltip))]
    [NotifyPropertyChangedFor(nameof(NewSandboxButtonDisabledTooltip))]
    [NotifyPropertyChangedFor(nameof(CanLaunchSelected))]
    [NotifyPropertyChangedFor(nameof(CanCompactSelected))]
    [NotifyPropertyChangedFor(nameof(CanHibernateSelected))]
    [NotifyPropertyChangedFor(nameof(CanSnapshotSelected))]
    [NotifyPropertyChangedFor(nameof(CanRestartSelectedNow))]
    [NotifyPropertyChangedFor(nameof(LaunchTooltip))]
    public partial bool IsHostEnvironmentReady { get; set; } = true;

    [ObservableProperty]
    public partial bool ShowAdminViewButton { get; set; }

    public bool CanCreateNewSandbox => IsHostEnvironmentReady && HasCompatibleSealedTemplates;

    public string NewSandboxButtonTooltip => !IsHostEnvironmentReady
        ? Loc.Instance.HomeEnvBlockedTooltip
        : HasCompatibleSealedTemplates
            ? Loc.Instance.TopbarNewSandbox
            : Loc.Instance.SandboxesNewSandboxNoCompatibleTemplateTooltip;

    public string? NewSandboxButtonDisabledTooltip => !IsHostEnvironmentReady
        ? Loc.Instance.HomeEnvBlockedTooltip
        : HasCompatibleSealedTemplates
            ? null
            : Loc.Instance.SandboxesNewSandboxNoCompatibleTemplateTooltip;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelectedSandbox))]
    [NotifyPropertyChangedFor(nameof(HasNoSelectedSandbox))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxRunning))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxRestarting))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedRestartSpinIcon))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedStatusDot))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxPersistent))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxTemporary))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxOutdated))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxNotOutdated))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxBusy))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxNotBusy))]
    [NotifyPropertyChangedFor(nameof(IsSelectedDotOn))]
    [NotifyPropertyChangedFor(nameof(IsSelectedDotOff))]
    [NotifyPropertyChangedFor(nameof(IsSelectedDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsSelectedDotBlue))]
    [NotifyPropertyChangedFor(nameof(SelectedNameOpacity))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedStatusNormal))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedStatusRestarting))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedStatusWarn))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedOutdatedBanner))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedAgentUnresponsiveBanner))]
    [NotifyPropertyChangedFor(nameof(SelectedAgentUnresponsiveBannerDesc))]
    [NotifyPropertyChangedFor(nameof(ShowAgentRestartButton))]
    [NotifyPropertyChangedFor(nameof(ShowDeleteButtonForSelected))]
    [NotifyPropertyChangedFor(nameof(OutdatedWorkspaceOpacity))]
    [NotifyPropertyChangedFor(nameof(SelectedBusyStatusText))]
    [NotifyPropertyChangedFor(nameof(CanLaunchSelected))]
    [NotifyPropertyChangedFor(nameof(CanStopSelected))]
    [NotifyPropertyChangedFor(nameof(CanCompactSelected))]
    [NotifyPropertyChangedFor(nameof(CanHibernateSelected))]
    [NotifyPropertyChangedFor(nameof(CanSnapshotSelected))]
    [NotifyPropertyChangedFor(nameof(CanDeleteSelected))]
    [NotifyPropertyChangedFor(nameof(CanRenameSelected))]
    [NotifyPropertyChangedFor(nameof(CanRestartSelectedNow))]
    [NotifyPropertyChangedFor(nameof(CanEditSelectedTemplate))]
    [NotifyPropertyChangedFor(nameof(CanToggleBehaviorMonitoring))]
    [NotifyPropertyChangedFor(nameof(BehaviorMonitoringOpacity))]
    [NotifyPropertyChangedFor(nameof(BehaviorMonitoringTooltip))]
    [NotifyPropertyChangedFor(nameof(CanToggleApiHooking))]
    [NotifyPropertyChangedFor(nameof(ApiHookingOpacity))]
    [NotifyPropertyChangedFor(nameof(ApiHookingTooltip))]
    [NotifyPropertyChangedFor(nameof(CanEditLiveShares))]
    [NotifyPropertyChangedFor(nameof(SharedFoldersOpacity))]
    [NotifyPropertyChangedFor(nameof(SharedFoldersTooltip))]
    [NotifyPropertyChangedFor(nameof(TemplateSelectorTooltip))]
    [NotifyPropertyChangedFor(nameof(LaunchTooltip))]
    [NotifyPropertyChangedFor(nameof(StopTooltip))]
    [NotifyPropertyChangedFor(nameof(HibernateTooltip))]
    [NotifyPropertyChangedFor(nameof(SnapshotTooltip))]
    [NotifyPropertyChangedFor(nameof(CompactTooltip))]
    [NotifyPropertyChangedFor(nameof(SelectedStatusText))]
    public partial SandboxListItemViewModel? SelectedSandboxItem { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNotApplyingSettings))]
    [NotifyPropertyChangedFor(nameof(CanEditSelectedTemplate))]
    [NotifyPropertyChangedFor(nameof(CanRestartSelectedNow))]
    public partial bool IsApplyingSettings { get; set; }

    public bool IsNotApplyingSettings => !IsApplyingSettings;

    [ObservableProperty]
    public partial string ApplyingSettingsText { get; set; }

    [ObservableProperty]
    public partial bool HasPendingRestartNotice { get; set; }

    [ObservableProperty]
    public partial string PendingRestartMessage { get; set; }

    public bool CanRestartSelectedNow => IsHostEnvironmentReady
        && !IsSelectedSandboxOutdated
        && IsSelectedSandboxRunning
        && !IsSelectedSandboxRestarting
        && IsSelectedSandboxPersistent
        && EditLifecycleMode == LifecycleMode.Persistent
        && !IsSelectedSandboxBusy
        && !IsApplyingSettings;

    public bool CanEditSelectedTemplate => !IsSelectedSandboxOutdated
        && IsSelectedSandboxPersistent
        && !IsSelectedSandboxRunning
        && !HasSnapshots
        && !IsSelectedSandboxBusy
        && !IsApplyingSettings;

    public string TemplateSelectorTooltip => IsSelectedSandboxTemporary
        ? Loc.Instance.SandboxesTempPersistentOnlyTooltip
        : IsSelectedSandboxRunning
            ? Loc.Instance.SandboxesTemplateStopFirstTooltip
            : HasSnapshots
                ? Loc.Instance.SandboxesTemplateDeleteSnapshotsFirstTooltip
                : Loc.Instance.SandboxesTemplateTooltip;

    public bool CanEditPersistentOnlyFields => IsSelectedSandboxPersistent;

    public double PersistentOnlyOpacity => IsSelectedSandboxPersistent ? 1.0 : 0.46;

    public string? TemporaryPersistentOnlyTooltip => IsSelectedSandboxTemporary
        ? Loc.Instance.SandboxesTempPersistentOnlyTooltip
        : null;

    private NetworkIsolationMode EffectiveTemporaryNetworkMode =>
        SelectedSandboxItem?.Profile.Network?.Mode ?? NetworkEditor.SelectedMode;

    private bool IsTemporaryNatLiveFamily => IsSelectedSandboxTemporary
        && EffectiveTemporaryNetworkMode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat;

    private bool IsTemporaryVpnOrAirGappedLiveFamily => IsSelectedSandboxTemporary
        && EffectiveTemporaryNetworkMode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel;

    public bool CanEditTemporaryNetworkLive => !IsSelectedSandboxTemporary
        || IsTemporaryNatLiveFamily
        || IsTemporaryVpnOrAirGappedLiveFamily;

    public double NetworkTabOpacity => CanEditTemporaryNetworkLive ? 1.0 : 0.42;

    public bool CanEditTemporarySharesLive => !IsSelectedSandboxTemporary
        || SelectedSandboxItem is { IsRunning: true, HasPlan9Device: true };

    public double FoldersTabOpacity => CanEditTemporarySharesLive ? 1.0 : 0.42;

    public bool CanEditLiveShares => !IsSelectedSandboxOutdated
        && CanEditTemporarySharesLive
        && !IsSelectedSandboxRestarting
        && !IsSelectedSandboxAgentUnresponsive;

    public double SharedFoldersOpacity => (IsSelectedSandboxAgentUnresponsive || IsSelectedSandboxRestarting) && CanEditTemporarySharesLive
        ? 0.46
        : 1.0;

    public string? SharedFoldersTooltip => IsSelectedSandboxRestarting
        ? Loc.Instance.SandboxesStatusRestarting
        : IsSelectedSandboxAgentUnresponsive
            ? Loc.Instance.AgentUnavailableControlTooltip
            : null;

    public bool CanToggleBehaviorMonitoring => !IsSelectedSandboxOutdated
        && !IsSelectedSandboxRestarting
        && !IsSelectedSandboxAgentUnresponsive;

    public double BehaviorMonitoringOpacity => CanToggleBehaviorMonitoring ? 1.0 : 0.46;

    public string? BehaviorMonitoringTooltip => IsSelectedSandboxRestarting
        ? Loc.Instance.SandboxesStatusRestarting
        : IsSelectedSandboxAgentUnresponsive
            ? Loc.Instance.AgentUnavailableControlTooltip
            : null;

    public bool CanToggleApiHooking => CanToggleBehaviorMonitoring && EditEnableBehaviorMonitoring;

    public double ApiHookingOpacity => CanToggleApiHooking ? 1.0 : 0.46;

    public string? ApiHookingTooltip => IsSelectedSandboxRestarting
        ? Loc.Instance.SandboxesStatusRestarting
        : IsSelectedSandboxAgentUnresponsive
            ? Loc.Instance.AgentUnavailableControlTooltip
            : !EditEnableBehaviorMonitoring
                ? Loc.Instance.SandboxesApiHookingRequiresMonitoringTooltip
                : null;

    public bool CanUseSingleCopyShare => !IsSelectedSandboxTemporary;

    public string? TemporarySingleCopyTooltip => IsSelectedSandboxTemporary
        ? Loc.Instance.SandboxesTempSingleCopyTooltip
        : null;

    public double DeviceRedirectionOpacity => IsSelectedSandboxTemporary && CanEditTemporarySharesLive ? 0.46 : 1.0;

    public string? TemporaryDevicesTooltip => IsSelectedSandboxTemporary
        ? Loc.Instance.SandboxesTempDevicesTooltip
        : null;

    public double ComputeTabOpacity => IsSelectedSandboxTemporary ? 0.42 : 1.0;

    public bool ShowEmptySnapshotsHint => IsSelectedSandboxPersistent && HasNoSnapshots;

    public bool HasSelectedSandbox => SelectedSandboxItem is not null;

    public bool HasNoSelectedSandbox => SelectedSandboxItem is null;

    public bool IsSelectedSandboxRunning => SelectedSandboxItem is { IsRunning: true };

    public bool IsSelectedSandboxRestarting => SelectedSandboxItem is { IsRestarting: true };

    public bool ShowSelectedRestartSpinIcon => SelectedSandboxItem is { ShowRestartSpinIcon: true };

    public bool ShowSelectedStatusDot => SelectedSandboxItem is { ShowStatusDot: true };

    public bool IsSelectedSandboxPersistent => SelectedSandboxItem is { IsPersistentProfile: true };

    public bool IsSelectedSandboxTemporary => SelectedSandboxItem is { IsTemporaryEphemeral: true };

    public bool IsSelectedSandboxOutdated => SelectedSandboxItem is { IsOutdated: true };

    public bool IsSelectedSandboxNotOutdated => !IsSelectedSandboxOutdated;

    public bool IsSelectedSandboxAgentUnresponsive => SelectedSandboxItem is { IsAgentUnresponsive: true };

    public bool IsSelectedSandboxBusy => SelectedSandboxItem is { IsBusy: true };

    public bool IsSelectedSandboxNotBusy => !IsSelectedSandboxBusy;

    public bool IsSelectedDotOn => SelectedSandboxItem is { IsDotOn: true };

    public bool IsSelectedDotOff => SelectedSandboxItem is { IsDotOff: true };

    public bool IsSelectedDotWarn => SelectedSandboxItem is { IsDotWarn: true };

    public bool IsSelectedDotBlue => SelectedSandboxItem is { IsDotBlue: true };

    public double SelectedNameOpacity => IsSelectedSandboxOutdated ? 0.58 : 1.0;

    public bool ShowSelectedStatusNormal => IsSelectedSandboxNotBusy
        && !IsSelectedSandboxOutdated
        && !IsSelectedSandboxRestarting
        && !IsSelectedSandboxAgentUnresponsive;

    public bool ShowSelectedStatusRestarting => IsSelectedSandboxNotBusy
        && !IsSelectedSandboxOutdated
        && IsSelectedSandboxRestarting;

    public bool ShowSelectedStatusWarn => IsSelectedSandboxNotBusy
        && !IsSelectedSandboxRestarting
        && (IsSelectedSandboxOutdated || IsSelectedSandboxAgentUnresponsive);

    public bool ShowSelectedOutdatedBanner => HasSelectedSandbox && IsSelectedSandboxOutdated && IsSelectedSandboxNotBusy;

    public bool ShowSelectedAgentUnresponsiveBanner => HasSelectedSandbox
        && IsSelectedSandboxAgentUnresponsive
        && !IsSelectedSandboxRestarting
        && IsSelectedSandboxNotBusy;

    public bool ShowAgentRestartButton => IsSelectedSandboxPersistent
        && SelectedSandboxItem is { LifecycleMode: LifecycleMode.Persistent }
        && EditLifecycleMode == LifecycleMode.Persistent;

    public string SelectedAgentUnresponsiveBannerDesc => ShowAgentRestartButton
        ? Loc.Instance.AgentBannerPersistentDesc
        : Loc.Instance.AgentBannerTemporaryDesc;

    public bool ShowDeleteButtonForSelected => IsSelectedSandboxPersistent || IsSelectedSandboxOutdated;

    public double OutdatedWorkspaceOpacity => IsSelectedSandboxOutdated ? 0.44 : 1.0;

    public string SelectedBusyStatusText => SelectedSandboxItem?.BusyStatusText ?? string.Empty;

    public bool CanLaunch(SandboxListItemViewModel? item) => IsHostEnvironmentReady
        && item is
        {
            IsBusy: false,
            IsOutdated: false,
            IsRestarting: false,
            IsAgentUnresponsive: false,
        };

    public bool CanStop(SandboxListItemViewModel? item) => item is { IsRunning: true, IsBusy: false, IsOutdated: false };

    public bool CanCompact(SandboxListItemViewModel? item) => IsHostEnvironmentReady
        && item is
        {
            IsRunning: false,
            IsPersistentProfile: true,
            LifecycleMode: LifecycleMode.Persistent,
            IsBusy: false,
            IsOutdated: false,
        } && !string.IsNullOrWhiteSpace(item.Profile.ActiveVhdxPath);

    public bool CanHibernate(SandboxListItemViewModel? item) => IsHostEnvironmentReady
        && item is
        {
            IsRunning: true,
            IsPersistentProfile: true,
            LifecycleMode: LifecycleMode.Persistent,
            IsBusy: false,
            CanSaveState: true,
            IsOutdated: false,
            IsRestarting: false,
            IsAgentUnresponsive: false,
        };

    public bool CanSnapshot(SandboxListItemViewModel? item) => IsHostEnvironmentReady
        && item is
        {
            IsRunning: false,
            IsPersistentProfile: true,
            LifecycleMode: LifecycleMode.Persistent,
            IsBusy: false,
            IsOutdated: false,
        };

    public bool CanDelete(SandboxListItemViewModel? item) => item is { IsBusy: false }
        && (item.IsPersistentProfile || item.IsOutdated);

    public bool CanRename(SandboxListItemViewModel? item) => item is { IsBusy: false, IsOutdated: false, IsRestarting: false };

    public bool CanLaunchSelected => CanLaunch(SelectedSandboxItem);

    public bool CanStopSelected => CanStop(SelectedSandboxItem);

    public bool CanCompactSelected => CanCompact(SelectedSandboxItem);

    public bool CanHibernateSelected => CanHibernate(SelectedSandboxItem);

    public bool CanSnapshotSelected => CanSnapshot(SelectedSandboxItem);

    public bool CanDeleteSelected => CanDelete(SelectedSandboxItem);

    public bool CanRenameSelected => CanRename(SelectedSandboxItem);

    public string LaunchTooltip => !IsHostEnvironmentReady
        ? Loc.Instance.HomeEnvBlockedTooltip
        : IsSelectedSandboxOutdated
            ? Loc.Instance.SandboxesOutdatedActionBlockedTooltip
            : IsSelectedSandboxRestarting
                ? Loc.Instance.SandboxesStatusRestarting
                : IsSelectedSandboxAgentUnresponsive
                    ? Loc.Instance.AgentUnavailableControlTooltip
                    : Loc.Instance.SandboxesLaunchFocusTooltip;

    public string StopTooltip => IsSelectedSandboxOutdated
        ? Loc.Instance.SandboxesOutdatedActionBlockedTooltip
        : IsSelectedSandboxAgentUnresponsive
            ? Loc.Instance.AgentForceStopTooltip
            : Loc.Instance.SandboxesStop;

    public string HibernateTooltip => IsSelectedSandboxOutdated
        ? Loc.Instance.SandboxesOutdatedActionBlockedTooltip
        : IsSelectedSandboxRestarting
            ? Loc.Instance.SandboxesStatusRestarting
            : IsSelectedSandboxAgentUnresponsive
                ? Loc.Instance.AgentUnavailableControlTooltip
                : SelectedSandboxItem is
                {
                    IsRunning: true,
                    IsPersistentProfile: true,
                    LifecycleMode: LifecycleMode.Persistent,
                    CanSaveState: false,
                } item
                    ? item.HasGpuPv
                        ? Loc.Instance.SandboxesHibernateUnavailableGpuTooltip
                        : item.HasPendingHardwareRestart
                            ? Loc.Instance.SandboxesHibernateUnavailablePendingRestartTooltip
                            : item.HasPlan9Device
                                ? Loc.Instance.SandboxesHibernateUnavailableSharesTooltip
                                : Loc.Instance.SandboxesHibernateUnavailableTooltip
                    : Loc.Instance.SandboxesHibernateTooltip;

    public string SnapshotTooltip => IsSelectedSandboxOutdated
        ? Loc.Instance.SandboxesOutdatedActionBlockedTooltip
        : SelectedSandboxItem is { IsRunning: true }
            ? Loc.Instance.SandboxesSnapshotStopFirstTooltip
            : SelectedSandboxItem is { LifecycleMode: LifecycleMode.Ephemeral }
                ? Loc.Instance.SandboxesSnapshotPersistentOnlyTooltip
                : Loc.Instance.SandboxesCreateSnapshotTooltip;

    public string CompactTooltip => IsSelectedSandboxOutdated
        ? Loc.Instance.SandboxesOutdatedActionBlockedTooltip
        : SelectedSandboxItem is { IsRunning: true }
            ? Loc.Instance.SandboxesCompactStopFirstTooltip
            : SelectedSandboxItem is { IsPersistentProfile: true, LifecycleMode: LifecycleMode.Persistent }
                && string.IsNullOrWhiteSpace(SelectedSandboxItem.Profile.ActiveVhdxPath)
                ? Loc.Instance.SandboxesCompactNoDiskTooltip
                : Loc.Instance.SandboxesCompactTooltip;

    public string SelectedStatusText => SelectedSandboxItem?.StatusText ?? string.Empty;

    public SandboxBusyAction GetBusyAction(string sandboxId)
    {
        return _busyBySandboxId.TryGetValue(sandboxId, out SandboxBusyAction action)
            ? action
            : SandboxBusyAction.None;
    }

    public void SetSandboxBusy(string sandboxId, SandboxBusyAction action)
    {
        if (action == SandboxBusyAction.None)
        {
            _busyBySandboxId.Remove(sandboxId);
        }
        else
        {
            _busyBySandboxId[sandboxId] = action;
        }

        SandboxListItemViewModel? item = FindListItem(sandboxId);
        if (item is not null)
        {
            item.BusyAction = action;
        }

        if (SelectedSandboxItem is not null
            && string.Equals(SelectedSandboxItem.Id, sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            NotifySelectionRuntimeProperties();
        }

        ActivityStatusChanged?.Invoke();
    }

    public bool TryGetActiveStatus(out string title, out string subtitle)
    {
        foreach (KeyValuePair<string, SandboxBusyAction> entry in _busyBySandboxId)
        {
            if (entry.Value == SandboxBusyAction.None)
            {
                continue;
            }

            SandboxListItemViewModel? item = FindListItem(entry.Key);
            title = entry.Value switch
            {
                SandboxBusyAction.Starting => Loc.Instance.SidebarBusyStarting,
                SandboxBusyAction.Stopping => Loc.Instance.SidebarBusyClosing,
                SandboxBusyAction.SavingState => Loc.Instance.SidebarBusySaving,
                SandboxBusyAction.CreatingSnapshot => Loc.Instance.SidebarBusySnapshot,
                SandboxBusyAction.RestoringSnapshot => Loc.Instance.SidebarBusyRestoring,
                SandboxBusyAction.Compacting => Loc.Instance.SidebarBusyCompacting,
                SandboxBusyAction.Deleting => Loc.Instance.SidebarBusyDeleting,
                _ => string.Empty,
            };
            subtitle = item?.Name ?? entry.Key;
            return true;
        }

        title = string.Empty;
        subtitle = string.Empty;
        return false;
    }

    public bool HasSharedFolders => EditSharedFolders.Count > 0;

    public bool HasNoSharedFolders => EditSharedFolders.Count == 0;

    public bool HasSnapshots => EditSnapshots.Count > 0;

    public bool HasNoSnapshots => EditSnapshots.Count == 0;

    public bool HasHostGpus => HostGpus.Count > 0;

    public bool HasNoHostGpus => HostGpus.Count == 0;

    public bool HasSingleHostGpu => HostGpus.Count == 1;

    public bool HasMultipleHostGpus => HostGpus.Count > 1;

    public bool ShowSingleHostGpuName => HasSingleHostGpu && !string.IsNullOrWhiteSpace(SingleHostGpuName);

    public string SingleHostGpuName => HostGpus.Count == 1 ? HostGpus[0].Name : string.Empty;

    public bool CanToggleGpu => CanEditPersistentOnlyFields && (HasHostGpus || EditGpuEnabled);

    public string? GpuToggleTooltip => !CanEditPersistentOnlyFields
        ? TemporaryPersistentOnlyTooltip
        : !HasHostGpus
            ? Loc.Instance.SandboxesGpuNoDeviceFound
            : null;

    // ---------- General Tab Fields ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEditEphemeral))]
    [NotifyPropertyChangedFor(nameof(IsEditPersistent))]
    [NotifyPropertyChangedFor(nameof(CanRestartSelectedNow))]
    [NotifyPropertyChangedFor(nameof(ShowAgentRestartButton))]
    [NotifyPropertyChangedFor(nameof(SelectedAgentUnresponsiveBannerDesc))]
    public partial LifecycleMode EditLifecycleMode { get; set; }

    public bool IsEditEphemeral => EditLifecycleMode == LifecycleMode.Ephemeral;

    public bool IsEditPersistent => EditLifecycleMode == LifecycleMode.Persistent;

    [ObservableProperty]
    public partial TemplateOptionItem? EditSelectedTemplate { get; set; }

    [ObservableProperty]
    public partial string EditBorderAccentHex { get; set; }

    [ObservableProperty]
    public partial bool EditPinnedOnHome { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleApiHooking))]
    [NotifyPropertyChangedFor(nameof(ApiHookingOpacity))]
    [NotifyPropertyChangedFor(nameof(ApiHookingTooltip))]
    public partial bool EditEnableBehaviorMonitoring { get; set; }

    [ObservableProperty]
    public partial bool EditEnableApiHooking { get; set; }

    // ---------- Folders & Devices Tab Fields ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleNewShareReadOnly))]
    [NotifyPropertyChangedFor(nameof(SingleFileReadOnlyTooltip))]
    public partial string NewShareHostPath { get; set; }

    [ObservableProperty]
    public partial string NewShareGuestMountPath { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleNewShareReadOnly))]
    [NotifyPropertyChangedFor(nameof(SingleFileReadOnlyTooltip))]
    public partial bool NewShareIsFile { get; set; }

    [ObservableProperty]
    public partial bool NewShareReadOnly { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleNewShareReadOnly))]
    [NotifyPropertyChangedFor(nameof(SingleFileReadOnlyTooltip))]
    public partial bool NewShareUseSingleCopy { get; set; }

    public bool CanToggleNewShareReadOnly => !(NewShareIsFile && !NewShareUseSingleCopy);

    public string? SingleFileReadOnlyTooltip => NewShareIsFile && !NewShareUseSingleCopy
        ? Loc.Instance.SandboxesSingleFileReadOnlyHint
        : null;

    [ObservableProperty]
    public partial ClipboardOptionItem? EditSelectedClipboardMode { get; set; }

    [ObservableProperty]
    public partial bool EditRedirectAudioOutput { get; set; }

    [ObservableProperty]
    public partial bool EditRedirectMicrophone { get; set; }

    [ObservableProperty]
    public partial bool EditRedirectPrinters { get; set; }

    [ObservableProperty]
    public partial bool EditRedirectComPorts { get; set; }

    // ---------- Compute Tab Fields ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EditProcessorCountDisplay))]
    public partial double EditProcessorCount { get; set; }

    public string EditProcessorCountDisplay => Loc.FormatApp("Sandboxes.CpuCoresFormat", (int)Math.Round(EditProcessorCount));

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EditMemoryLimitDisplay))]
    public partial double EditMemoryLimitMb { get; set; }

    public string EditMemoryLimitDisplay => Loc.FormatApp("Sandboxes.MemoryGbFormat", EditMemoryLimitMb / 1024.0);

    [ObservableProperty]
    public partial bool EditAllowMemoryOvercommit { get; set; }

    [ObservableProperty]
    public partial bool EditEnableColdDiscardHint { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowGpuDevicePicker))]
    [NotifyPropertyChangedFor(nameof(CanToggleGpu))]
    [NotifyPropertyChangedFor(nameof(GpuToggleTooltip))]
    public partial bool EditGpuEnabled { get; set; }

    public bool ShowGpuDevicePicker =>
        EditGpuEnabled && (HasMultipleHostGpus || EditSelectedGpuDevice is { IsMissing: true });

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowGpuDevicePicker))]
    public partial HostGpuOptionItem? EditSelectedGpuDevice { get; set; }

    // ---------- Snapshots Tab Fields ----------

    [ObservableProperty]
    public partial string NewSnapshotName { get; set; }

    public string SnapshotNamePlaceholder => Loc.FormatApp(
        "Sandboxes.DefaultSnapshotNameFormat",
        DateTime.Now.ToString("yyyy-MM-dd HH:mm", CultureInfo.CurrentCulture));

    public void UpdateFromState(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        IReadOnlyList<HostGpuDeviceInfo> hostGpus)
    {
        _defaultBorderAccentHex = string.IsNullOrWhiteSpace(state.Settings.DefaultBorderAccentHex)
            ? "#0066CC"
            : state.Settings.DefaultBorderAccentHex;
        _dataRootPath = state.Settings.DataRootPath;
        _defaultBehaviorMonitoring = state.Settings.EnableBehaviorMonitoring;
        _defaultApiHooking = state.Settings.EnableBehaviorMonitoring && state.Settings.EnableApiHooking;

        _runningById.Clear();
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            _runningById[runningSandboxes[i].SandboxId] = runningSandboxes[i];
        }

        HasCompatibleSealedTemplates = GuestEnvironmentCompatibility.HasAnyCompatibleSealedTemplate(state);
        SyncTemplateOptionsInPlace(GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(state));
        SyncHostGpusInPlace(hostGpus);

        string? previousSelectedId = SelectedSandboxItem?.Id;

        // Reconcile Sandboxes list IN PLACE so background polling never resets selection or wipes edits.
        // Include BOTH persistent sandbox profiles AND active running ephemeral sandboxes so Home and
        // Sandboxes stay 100% synchronized.
        Dictionary<string, SandboxProfile> incomingById = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> temporaryIds = new(StringComparer.OrdinalIgnoreCase);

        bool selectedFinishedRestarting = false;
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            incomingById[state.Sandboxes[i].Id] = state.Sandboxes[i];
        }

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.IsTemplateMaintenance
                || incomingById.ContainsKey(running.SandboxId))
            {
                continue;
            }

            incomingById[running.SandboxId] = CreateTransientDisplayProfile(running, state.Settings);
            temporaryIds.Add(running.SandboxId);
        }

        for (int i = Sandboxes.Count - 1; i >= 0; i--)
        {
            if (!incomingById.ContainsKey(Sandboxes[i].Id))
            {
                Sandboxes.RemoveAt(i);
            }
        }

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (!temporaryIds.Contains(running.SandboxId))
            {
                continue;
            }

            SandboxProfile transientProfile = incomingById[running.SandboxId];
            SandboxBusyAction busyAction = GetBusyAction(running.SandboxId);
            bool isOutdated = !string.IsNullOrWhiteSpace(transientProfile.TemplateId)
                ? GuestEnvironmentCompatibility.IsSandboxOutdated(state, transientProfile)
                : !GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(state);
            bool hasRwShare = HasActiveReadWriteShare(running);
            bool isRestarting = running.State == SandboxInstanceState.Restarting;
            SandboxListItemViewModel? existingItem = FindListItem(running.SandboxId);
            if (existingItem is not null)
            {
                existingItem.Profile = transientProfile;
                existingItem.IsRunning = true;
                existingItem.IsRestarting = isRestarting;
                existingItem.CanSaveState = running.CanSaveState;
                existingItem.HasPlan9Device = running.HasPlan9Device;
                existingItem.HasGpuPv = running.HasGpuPv;
                existingItem.HasPendingHardwareRestart = running.HasPendingHardwareRestart;
                existingItem.IsOutdated = isOutdated;
                existingItem.AgentHealth = running.AgentHealth;
                existingItem.HasActiveReadWriteShare = hasRwShare;
                existingItem.BusyAction = busyAction;
            }
            else
            {
                var created = new SandboxListItemViewModel(
                    transientProfile,
                    isRunning: true,
                    isTemporaryEphemeral: true,
                    canSaveState: running.CanSaveState,
                    hasPlan9Device: running.HasPlan9Device,
                    isOutdated: isOutdated,
                    agentHealth: running.AgentHealth,
                    hasGpuPv: running.HasGpuPv,
                    hasPendingHardwareRestart: running.HasPendingHardwareRestart,
                    hasActiveReadWriteShare: hasRwShare,
                    isRestarting: isRestarting)
                {
                    BusyAction = busyAction,
                };
                Sandboxes.Insert(0, created);
            }
        }

        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile profile = state.Sandboxes[i];
            bool isRunning = _runningById.TryGetValue(profile.Id, out RunningSandboxInfo? runInfo);
            bool isRestarting = isRunning && runInfo?.State == SandboxInstanceState.Restarting;
            bool canSaveState = runInfo?.CanSaveState ?? false;
            bool hasPlan9Device = runInfo?.HasPlan9Device ?? false;
            bool hasGpuPv = runInfo?.HasGpuPv ?? false;
            bool hasPendingHardwareRestart = runInfo?.HasPendingHardwareRestart ?? false;
            bool hasRwShare = isRunning && runInfo is not null && HasActiveReadWriteShare(runInfo);
            GuestAgentHealth agentHealth = isRunning
                ? (runInfo?.AgentHealth ?? GuestAgentHealth.Healthy)
                : GuestAgentHealth.Healthy;
            bool isOutdated = GuestEnvironmentCompatibility.IsSandboxOutdated(state, profile);
            SandboxBusyAction busyAction = GetBusyAction(profile.Id);
            SandboxListItemViewModel? existingItem = FindListItem(profile.Id);
            if (existingItem is not null)
            {
                if (string.Equals(profile.Id, previousSelectedId, StringComparison.OrdinalIgnoreCase)
                    && existingItem.IsRestarting
                    && !isRestarting
                    && isRunning)
                {
                    selectedFinishedRestarting = true;
                }

                existingItem.Profile = profile;
                existingItem.IsRunning = isRunning;
                existingItem.IsRestarting = isRestarting;
                existingItem.CanSaveState = canSaveState;
                existingItem.HasPlan9Device = hasPlan9Device;
                existingItem.HasGpuPv = hasGpuPv;
                existingItem.HasPendingHardwareRestart = hasPendingHardwareRestart;
                existingItem.IsOutdated = isOutdated;
                existingItem.AgentHealth = agentHealth;
                existingItem.HasActiveReadWriteShare = hasRwShare;
                existingItem.BusyAction = busyAction;
            }
            else
            {
                var created = new SandboxListItemViewModel(
                    profile,
                    isRunning,
                    isTemporaryEphemeral: false,
                    canSaveState: canSaveState,
                    hasPlan9Device: hasPlan9Device,
                    isOutdated: isOutdated,
                    agentHealth: agentHealth,
                    hasGpuPv: hasGpuPv,
                    hasPendingHardwareRestart: hasPendingHardwareRestart,
                    hasActiveReadWriteShare: hasRwShare,
                    isRestarting: isRestarting)
                {
                    BusyAction = busyAction,
                };
                Sandboxes.Add(created);
            }
        }

        SandboxListItemViewModel? nextSelection = previousSelectedId is not null
            ? FindListItem(previousSelectedId)
            : null;
        nextSelection ??= Sandboxes.Count > 0 ? Sandboxes[0] : null;

        if (!ReferenceEquals(SelectedSandboxItem, nextSelection))
        {
            SelectedSandboxItem = nextSelection;
        }
        else if (nextSelection is not null)
        {
            // Selected sandbox stayed the same: ONLY reload the editor if no auto-save is pending
            // AND the persisted profile actually changed on the server (never overwrite active edits during 4s polling!).
            if (!HasPendingAutoSave && !AreProfilesEquivalent(_lastLoadedProfile, nextSelection.Profile))
            {
                LoadEditorFromProfile(nextSelection.Profile);
            }

            if ((!nextSelection.IsRunning || selectedFinishedRestarting) && HasPendingRestartNotice)
            {
                ClearPendingRestartNotice();
            }

            SyncActiveSessionMounts(nextSelection.Id);
            NotifySelectionRuntimeProperties();
        }
        else
        {
            _lastLoadedProfile = null;
            ActiveSessionMounts.Clear();
            ClearPendingRestartNotice();
            NotifySelectionRuntimeProperties();
        }
    }

    internal static SandboxProfile CreateTransientDisplayProfile(
        RunningSandboxInfo running,
        SandvisorGlobalSettings settings)
    {
        return new SandboxProfile(
            Id: running.SandboxId,
            Name: running.Name,
            TemplateId: !string.IsNullOrWhiteSpace(running.TemplateId)
                ? running.TemplateId
                : (settings.DefaultTemplateId ?? string.Empty),
            LifecycleMode: running.LifecycleMode,
            ActiveVhdxPath: string.Empty,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(
                ProcessorCount: Math.Clamp(settings.DefaultProcessorCount, SandvisorSettingsBounds.MinProcessorCount, Environment.ProcessorCount),
                MemoryLimitMb: Math.Clamp(settings.DefaultMemoryLimitMb, SandvisorSettingsBounds.MinSettingsMemoryLimitMb, SandvisorSettingsBounds.MaxMemoryLimitMb)),
            Gpu: new GpuSettings(running.HasGpuPv ? GpuMode.Default : GpuMode.Disabled),
            Network: running.EffectiveNetwork ?? new NetworkProfileConfig(running.NetworkMode),
            Redirection: running.EffectiveRedirection ?? new DeviceRedirectionSettings(Clipboard: settings.DefaultClipboardMode),
            SharedFolders: running.ActiveSharedFolders ?? [],
            Snapshots: [],
            BorderAccentHex: string.IsNullOrWhiteSpace(running.BorderAccentHex) ? "#0066CC" : running.BorderAccentHex,
            PinnedOnHome: false,
            CreatedAtUtc: running.StartedAtUtc,
            LastUsedAtUtc: running.StartedAtUtc,
            EnableBehaviorMonitoring: running.IsTelemetryEnabled,
            EnableApiHooking: running.IsApiHookingEnabled);
    }

    public void SelectSandboxById(string sandboxId)
    {
        SandboxListItemViewModel? match = FindListItem(sandboxId);
        if (match is not null)
        {
            SelectedSandboxItem = match;
        }
    }

    public void SelectSandboxGeneralTab(string sandboxId)
    {
        SelectSandboxById(sandboxId);
        SelectedDetailTab = SandboxDetailTab.General;
    }

    public async Task RefreshSelectedTelemetryAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed)
        {
            return;
        }

        string? sandboxId = SelectedSandboxItem?.Id;
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            CancelStatusTelemetryQuery();
            _loadedStatusSandboxId = null;
            _statusTelemetrySkeletonGate.Reset();
            ApplyStatusTelemetry(null);
            return;
        }

        CancellationTokenSource linkedCts = ReplaceStatusTelemetryCts(cancellationToken);
        CancellationToken ct = linkedCts.Token;
        bool isColdSandboxLoad = !string.Equals(_loadedStatusSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase);
        long skeletonToken = isColdSandboxLoad ? _statusTelemetrySkeletonGate.BeginLoad() : 0;
        bool allowMinHold = false;

        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetSandboxTelemetrySummary, SandboxId: sandboxId),
                ct);

            if (_disposed
                || ct.IsCancellationRequested
                || !ReferenceEquals(Volatile.Read(ref _statusTelemetryCts), linkedCts)
                || !string.Equals(SelectedSandboxItem?.Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            _loadedStatusSandboxId = sandboxId;
            allowMinHold = response.Success;
            ApplyStatusTelemetry(response.Success ? response.TelemetrySummary : null);
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            if (skeletonToken > 0)
            {
                _statusTelemetrySkeletonGate.EndLoad(skeletonToken, allowMinHold: allowMinHold);
            }

            ReleaseStatusTelemetryCts(linkedCts);
        }
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < Sandboxes.Count; i++)
        {
            Sandboxes[i].RefreshLocalizedText();
        }

        for (int i = 0; i < TemplateOptions.Count; i++)
        {
            TemplateOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < EditSharedFolders.Count; i++)
        {
            EditSharedFolders[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ActiveSessionMounts.Count; i++)
        {
            ActiveSessionMounts[i].RefreshLocalizedText();
        }

        for (int i = 0; i < EditSnapshots.Count; i++)
        {
            EditSnapshots[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ClipboardOptions.Count; i++)
        {
            ClipboardOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < GpuDeviceOptions.Count; i++)
        {
            GpuDeviceOptions[i].RefreshLocalizedText();
        }

        OnPropertyChanged(nameof(GpuToggleTooltip));

        NetworkEditor.RefreshLocalizedText();
        SyncNetworkEditorAvailability();

        OnPropertyChanged(nameof(SelectedStatusText));
        OnPropertyChanged(nameof(SelectedAgentUnresponsiveBannerDesc));
        OnPropertyChanged(nameof(BehaviorMonitoringTooltip));
        OnPropertyChanged(nameof(ApiHookingTooltip));
        OnPropertyChanged(nameof(SharedFoldersTooltip));
        OnPropertyChanged(nameof(NewSandboxButtonTooltip));
        OnPropertyChanged(nameof(NewSandboxButtonDisabledTooltip));
        OnPropertyChanged(nameof(LaunchTooltip));
        OnPropertyChanged(nameof(StopTooltip));
        OnPropertyChanged(nameof(HibernateTooltip));
        OnPropertyChanged(nameof(SnapshotTooltip));
        OnPropertyChanged(nameof(CompactTooltip));
        OnPropertyChanged(nameof(TemplateSelectorTooltip));
        OnPropertyChanged(nameof(SandboxListToggleTooltip));
        OnPropertyChanged(nameof(TemporaryPersistentOnlyTooltip));
        OnPropertyChanged(nameof(TemporarySingleCopyTooltip));
        OnPropertyChanged(nameof(SingleFileReadOnlyTooltip));
        OnPropertyChanged(nameof(TemporaryDevicesTooltip));
        OnPropertyChanged(nameof(EditProcessorCountDisplay));
        OnPropertyChanged(nameof(EditMemoryLimitDisplay));
        OnPropertyChanged(nameof(SnapshotNamePlaceholder));
    }

    public Task WaitForPendingSaveAsync() => _autoSaver.WaitForPendingSaveAsync();

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        CancelStatusTelemetryQuery();
        _statusTelemetrySkeletonGate.Dispose();
        _autoSaver.Dispose();
        NetworkEditor.ConfigurationChanged -= OnNetworkEditorConfigurationChanged;
        _iconCache.Dispose();
    }

    partial void OnSelectedSandboxItemChanged(SandboxListItemViewModel? value)
    {
        CancelPendingDebounce();
        CancelStatusTelemetryQuery();
        ClearPendingRestartNotice();
        _loadedStatusSandboxId = null;
        _statusTelemetrySkeletonGate.Reset();

        for (int i = 0; i < Sandboxes.Count; i++)
        {
            Sandboxes[i].IsSelected = ReferenceEquals(Sandboxes[i], value);
        }

        LoadEditorFromProfile(value?.Profile);
        SyncActiveSessionMounts(value?.Id);
        NotifySelectionRuntimeProperties();

        ApplyStatusTelemetry(null);
        if (value is not null)
        {
            _ = RefreshSelectedTelemetryAsync();
        }
    }

    partial void OnSelectedDetailTabChanged(SandboxDetailTab value)
    {
        if (value == SandboxDetailTab.Network)
        {
            if (!_adaptersLoaded)
            {
                _ = RefreshHostAdaptersAsync();
            }

            if (!_vpnAdaptersLoaded || NetworkEditor.IsVpnTunnelSelected)
            {
                _ = RefreshHostVpnAdaptersAsync();
            }
        }
        else if (value == SandboxDetailTab.Status && SelectedSandboxItem is not null)
        {
            _ = RefreshSelectedTelemetryAsync();
        }
        else if (value == SandboxDetailTab.Snapshots)
        {
            OnPropertyChanged(nameof(SnapshotNamePlaceholder));
        }
    }

    partial void OnEditLifecycleModeChanged(LifecycleMode value)
    {
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditSelectedTemplateChanged(TemplateOptionItem? oldValue, TemplateOptionItem? newValue)
    {
        if (_loadingSelection || _suppressAutoSave || newValue is null)
        {
            return;
        }

        if (!IsSelectedSandboxPersistent || IsSelectedSandboxOutdated || SelectedSandboxItem is null)
        {
            return;
        }

        string previousId = _confirmedTemplateOption?.TemplateId ?? oldValue?.TemplateId ?? SelectedSandboxItem.Profile.TemplateId;
        if (string.Equals(previousId, newValue.TemplateId ?? string.Empty, StringComparison.OrdinalIgnoreCase))
        {
            _confirmedTemplateOption = newValue;
            return;
        }

        TemplateOptionItem? revertTarget = _confirmedTemplateOption ?? oldValue ?? FindTemplateOption(SelectedSandboxItem.Profile.TemplateId);
        if (!CanEditSelectedTemplate)
        {
            RevertTemplateSelection(revertTarget);
            return;
        }

        string sandboxName = SelectedSandboxItem.Name;
        string newTemplateName = newValue.DisplayName;

        _showDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: Loc.Instance.DialogSwitchTemplateTitle,
            message: Loc.FormatApp("Dialog.SwitchTemplateMessage", sandboxName, newTemplateName),
            primaryLabel: Loc.Instance.DialogSwitchTemplateAction,
            close: _closeDialog,
            isPrimaryDanger: true,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: async () =>
            {
                _confirmedTemplateOption = newValue;
                TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingTemplate);
                await WaitForPendingSaveAsync();
            },
            onCancel: () => RevertTemplateSelection(revertTarget)));
    }

    partial void OnEditBorderAccentHexChanged(string value)
    {
        if (ColorSwatches is not null)
        {
            ColorSwatchItem.UpdateSelection(ColorSwatches, value);
        }

        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditPinnedOnHomeChanged(bool value)
    {
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditEnableBehaviorMonitoringChanged(bool value)
    {
        if (!value && EditEnableApiHooking && !_loadingSelection)
        {
            bool prevSuppress = _suppressAutoSave;
            _suppressAutoSave = true;
            try
            {
                EditEnableApiHooking = false;
            }
            finally
            {
                _suppressAutoSave = prevSuppress;
            }
        }

        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditEnableApiHookingChanged(bool value)
    {
        if (value && !EditEnableBehaviorMonitoring && !_loadingSelection)
        {
            bool prevSuppress = _suppressAutoSave;
            _suppressAutoSave = true;
            try
            {
                EditEnableApiHooking = false;
            }
            finally
            {
                _suppressAutoSave = prevSuppress;
            }

            return;
        }

        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditSelectedClipboardModeChanged(ClipboardOptionItem? value)
    {
        if (value is null)
        {
            return;
        }

        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditRedirectAudioOutputChanged(bool value)
    {
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditRedirectMicrophoneChanged(bool value)
    {
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditRedirectPrintersChanged(bool value)
    {
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditRedirectComPortsChanged(bool value)
    {
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditProcessorCountChanged(double value)
    {
        TriggerAutoSave(debounce: true, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditMemoryLimitMbChanged(double value)
    {
        TriggerAutoSave(debounce: true, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditAllowMemoryOvercommitChanged(bool value)
    {
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditEnableColdDiscardHintChanged(bool value)
    {
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditGpuEnabledChanged(bool value)
    {
        if (_loadingSelection || _suppressAutoSave)
        {
            return;
        }

        if (value && EditSelectedGpuDevice is null && GpuDeviceOptions.Count > 0)
        {
            _suppressAutoSave = true;
            try
            {
                EditSelectedGpuDevice = GpuDeviceOptions[0];
            }
            finally
            {
                _suppressAutoSave = false;
            }
        }

        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditSelectedGpuDeviceChanged(HostGpuOptionItem? value)
    {
        if (_loadingSelection || _suppressAutoSave || value is null || !EditGpuEnabled)
        {
            return;
        }

        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnNewShareHostPathChanged(string value)
    {
        string trimmed = value.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(trimmed))
        {
            NewShareIsFile = false;
            return;
        }

        string validatedPath;
        try
        {
            validatedPath = SafeHostFileAccess.ValidateCallerHostPathSyntax(trimmed);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            NewShareIsFile = false;
            return;
        }

        bool detectedFile = File.Exists(validatedPath) && !Directory.Exists(validatedPath);
        NewShareIsFile = detectedFile;
        if (detectedFile && !NewShareUseSingleCopy)
        {
            NewShareReadOnly = true;
        }

        string currentGuest = NewShareGuestMountPath.Trim();
        if (string.IsNullOrWhiteSpace(currentGuest)
            || currentGuest.StartsWith(SandvisorConstants.DefaultGuestSharesRoot + @"\", StringComparison.OrdinalIgnoreCase))
        {
            NewShareGuestMountPath = BuildDefaultGuestMountPath(validatedPath);
        }
    }

    partial void OnNewShareUseSingleCopyChanged(bool value)
    {
        if (NewShareIsFile && !value)
        {
            NewShareReadOnly = true;
        }
    }

    partial void OnNewShareReadOnlyChanged(bool value)
    {
        if (NewShareIsFile && !NewShareUseSingleCopy && !value)
        {
            NewShareReadOnly = true;
        }
    }

    // ---------- Tab & Mode Commands ----------

    [RelayCommand]
    private void ToggleSandboxList()
    {
        IsSandboxListCollapsed = !IsSandboxListCollapsed;
    }

    [RelayCommand]
    private void SelectSandbox(SandboxListItemViewModel? item)
    {
        if (item is not null)
        {
            SelectedSandboxItem = item;
        }
    }

    [RelayCommand]
    private void OpenNewSandboxWizard()
    {
        if (!CanCreateNewSandbox)
        {
            return;
        }

        _openNewSandboxWizard();
    }

    [RelayCommand]
    private async Task RequestAdminViewAsync()
    {
        if (_requestAdminViewAsync is not null)
        {
            await _requestAdminViewAsync();
        }
    }

    [RelayCommand]
    private void SelectTabStatus()
    {
        SelectedDetailTab = SandboxDetailTab.Status;
    }

    [RelayCommand]
    private void OpenSelectedInInspector()
    {
        OpenSandboxItemInInspector(SelectedSandboxItem);
    }

    public void OpenSandboxItemInInspector(SandboxListItemViewModel? item)
    {
        if (item is not null)
        {
            _openInInspector(item.Id);
        }
    }

    [RelayCommand]
    private void SelectTabGeneral()
    {
        SelectedDetailTab = SandboxDetailTab.General;
    }

    [RelayCommand]
    private void SelectTabNetwork()
    {
        SelectedDetailTab = SandboxDetailTab.Network;
    }

    [RelayCommand]
    private void SelectTabFolders()
    {
        SelectedDetailTab = SandboxDetailTab.FoldersAndDevices;
    }

    [RelayCommand]
    private void SelectTabCompute()
    {
        SelectedDetailTab = SandboxDetailTab.Compute;
    }

    [RelayCommand]
    private void SelectTabSnapshots()
    {
        SelectedDetailTab = SandboxDetailTab.Snapshots;
    }

    [RelayCommand]
    private void SetEditLifecycleEphemeral()
    {
        EditLifecycleMode = LifecycleMode.Ephemeral;
    }

    [RelayCommand]
    private void SetEditLifecyclePersistent()
    {
        EditLifecycleMode = LifecycleMode.Persistent;
    }

    [RelayCommand]
    private void SelectBorderSwatch(string? hex)
    {
        if (!string.IsNullOrWhiteSpace(hex))
        {
            EditBorderAccentHex = hex;
        }
    }

    // ---------- Network Adapters & Editor Coordination ----------

    public async Task RefreshHostAdaptersAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<string> adapters = await FetchHostPhysicalAdaptersAsync(cancellationToken);
        RunOnUiThread(() =>
        {
            if (!_disposed)
            {
                NetworkEditor.ReconcilePhysicalAdapters(adapters);
            }
        });
    }

    public async Task RefreshHostVpnAdaptersAsync(CancellationToken cancellationToken = default)
    {
        IReadOnlyList<HostVpnAdapterInfo> adapters = await FetchHostVpnAdaptersAsync(cancellationToken);
        RunOnUiThread(() =>
        {
            if (!_disposed)
            {
                NetworkEditor.ReconcileVpnAdapters(adapters);
                PersistAutoSelectedVpnAdapterIfNeeded();
            }
        });
    }

    private async Task<IReadOnlyList<string>> FetchHostPhysicalAdaptersAsync(CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.EnumerateHostAdapters),
                cancellationToken);

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"EnumerateHostAdapters failed: {response.ErrorMessage}");
                return _cachedPhysicalAdapters;
            }

            _adaptersLoaded = true;
            _cachedPhysicalAdapters = response.HostNetworkAdapters ?? [];
            return _cachedPhysicalAdapters;
        }
        catch (OperationCanceledException)
        {
            return _cachedPhysicalAdapters;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Sandboxes", "EnumerateHostAdapters failed.", ex);
            return _cachedPhysicalAdapters;
        }
    }

    private async Task<IReadOnlyList<HostVpnAdapterInfo>> FetchHostVpnAdaptersAsync(CancellationToken cancellationToken)
    {
        try
        {
            IReadOnlyList<HostVpnAdapterInfo> adapters = await _backend.EnumerateHostVpnAdaptersAsync(cancellationToken);
            _vpnAdaptersLoaded = true;
            _cachedVpnAdapters = adapters;
            return adapters;
        }
        catch (OperationCanceledException)
        {
            return _cachedVpnAdapters;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Sandboxes", "EnumerateHostVpnAdapters failed.", ex);
            return _cachedVpnAdapters;
        }
    }

    private void OnNetworkEditorConfigurationChanged()
    {
        if (_loadingSelection || _suppressAutoSave || _disposed || IsSelectedSandboxOutdated)
        {
            return;
        }

        SyncNetworkEditorAvailability();
        OnPropertyChanged(nameof(CanEditTemporaryNetworkLive));
        OnPropertyChanged(nameof(NetworkTabOpacity));
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingNetwork);
    }

    private void SyncNetworkEditorAvailability()
    {
        if (!IsSelectedSandboxTemporary)
        {
            NetworkEditor.SetModeAvailability(
                canSelectAirGapped: true,
                airGappedDisabledTooltip: null,
                canSelectInternetOnly: true,
                internetOnlyDisabledTooltip: null,
                canSelectVpnTunnel: true,
                vpnTunnelDisabledTooltip: null,
                canSelectTransparent: true,
                transparentDisabledTooltip: null,
                canSelectStandardNat: true,
                standardNatDisabledTooltip: null);
            NetworkEditor.SetPortForwardingEditable(canEdit: true);
            return;
        }

        bool isVpnFamily = IsTemporaryVpnOrAirGappedLiveFamily;
        bool isNatFamily = IsTemporaryNatLiveFamily;
        string disabledTooltip = isVpnFamily
            ? Loc.Instance.SandboxesTempVpnNetworkModeTooltip
            : Loc.Instance.SandboxesTempNetworkModeTooltip;

        NetworkEditor.SetModeAvailability(
            canSelectAirGapped: isVpnFamily,
            airGappedDisabledTooltip: disabledTooltip,
            canSelectInternetOnly: isNatFamily,
            internetOnlyDisabledTooltip: disabledTooltip,
            canSelectVpnTunnel: isVpnFamily,
            vpnTunnelDisabledTooltip: disabledTooltip,
            canSelectTransparent: false,
            transparentDisabledTooltip: disabledTooltip,
            canSelectStandardNat: isNatFamily,
            standardNatDisabledTooltip: disabledTooltip);

        NetworkEditor.SetPortForwardingEditable(
            canEdit: false,
            disabledTooltip: Loc.Instance.SandboxesTempPortForwardingTooltip);
    }

    // ---------- Shared Folders & Temporary Session Mounts ----------

    [RelayCommand]
    private void AddSharedFolder()
    {
        if (!CanEditLiveShares)
        {
            return;
        }

        string hostPath = NewShareHostPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(hostPath))
        {
            return;
        }

        string? validatedHostPath = null;
        try
        {
            validatedHostPath = SafeHostFileAccess.ValidateCallerHostPathSyntax(hostPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            // Skip File.Exists/Directory.Exists on invalid, UNC, device, or ADS paths so no outbound
            // SMB/NTLM probe occurs; HostPathMappingPolicy.Evaluate below returns the localized error.
        }

        bool isFile = validatedHostPath is not null
            && ((File.Exists(validatedHostPath) && !Directory.Exists(validatedHostPath)) || NewShareIsFile);
        bool useSingleCopy = IsSelectedSandboxTemporary ? false : NewShareUseSingleCopy;
        bool readOnly = isFile && !useSingleCopy ? true : NewShareReadOnly;

        FileDeliveryMode deliveryMode = useSingleCopy
            ? FileDeliveryMode.Copy
            : readOnly
                ? FileDeliveryMode.MapReadOnly
                : FileDeliveryMode.MapReadWrite;

        HostPathPolicyEvaluation evaluation = HostPathMappingPolicy.Evaluate(
            hostPath,
            isFile: isFile,
            deliveryMode,
            dataRootPath: _dataRootPath,
            callerUserProfilePath: Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        if (evaluation.IsBlocked)
        {
            ShowToast(
                Loc.Instance.LaunchOptionsSensitivePathBlockedTitle,
                evaluation.Message ?? Loc.Instance.CommonError,
                ToastSeverity.Error);
            return;
        }

        if (IsSelectedSandboxTemporary
            && !isFile
            && SelectedSandboxItem is not { HasPlan9Device: true })
        {
            ShowToast(
                Loc.Instance.DialogErrorTitle,
                SandvisorLocalizer.Format("ServiceErr.Plan9RestartRequired", SelectedSandboxItem?.Name ?? string.Empty),
                ToastSeverity.Warning);
            return;
        }

        string guestMount = string.IsNullOrWhiteSpace(NewShareGuestMountPath)
            ? BuildDefaultGuestMountPath(hostPath)
            : NewShareGuestMountPath.Trim();

        var rule = new SharedFolderRule(
            Id: Guid.NewGuid().ToString("N"),
            HostPath: hostPath,
            GuestMountPath: guestMount,
            ReadOnly: readOnly,
            UseSingleCopy: useSingleCopy,
            IsFile: isFile);

        EditSharedFolders.Add(new SharedFolderItemViewModel(rule));
        NewShareHostPath = string.Empty;
        NewShareGuestMountPath = string.Empty;
        NewShareIsFile = false;
        OnPropertyChanged(nameof(HasSharedFolders));
        OnPropertyChanged(nameof(HasNoSharedFolders));
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingShares);
    }

    [RelayCommand]
    private void RemoveSharedFolder(SharedFolderItemViewModel? item)
    {
        if (item is null || !CanEditLiveShares)
        {
            return;
        }

        EditSharedFolders.Remove(item);
        OnPropertyChanged(nameof(HasSharedFolders));
        OnPropertyChanged(nameof(HasNoSharedFolders));
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingShares);
    }

    [RelayCommand]
    private async Task UnmountSessionMountAsync(SessionMountItemViewModel? mount)
    {
        if (mount is null
            || mount.IsUnmounting
            || !CanManageSessionMounts
            || SelectedSandboxItem is null)
        {
            return;
        }

        if (mount.IsReadWrite && !mount.IsConfirmingRwUnmount)
        {
            mount.IsConfirmingRwUnmount = true;
            return;
        }

        string sandboxId = SelectedSandboxItem.Id;
        mount.IsConfirmingRwUnmount = false;
        mount.IsUnmounting = true;
        try
        {
            IpcResponse response = await _backend.UnmountSessionShareAsync(sandboxId, mount.ShareId);
            if (!response.Success)
            {
                mount.IsUnmounting = false;
                ShowToast(
                    Loc.Instance.DialogErrorTitle,
                    response.ErrorMessage ?? Loc.Instance.CommonError,
                    ToastSeverity.Error);
                return;
            }

            ActiveSessionMounts.Remove(mount);
            OnPropertyChanged(nameof(HasActiveSessionMounts));
            OnPropertyChanged(nameof(HasNoActiveSessionMounts));
            ShowToast(
                Loc.Instance.SandboxesSessionMountsSection,
                Loc.FormatApp("Sandboxes.SessionMountUnmountedToast", mount.DisplayName));
            await _refreshStateAsync();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            mount.IsUnmounting = false;
            ShowToast(Loc.Instance.DialogErrorTitle, ex.Message, ToastSeverity.Error);
        }
    }

    internal static bool HasActiveReadWriteShare(RunningSandboxInfo running)
    {
        if (running.ActiveSessionMounts is { Count: > 0 } sessionMounts)
        {
            for (int i = 0; i < sessionMounts.Count; i++)
            {
                if (!sessionMounts[i].ReadOnly)
                {
                    return true;
                }
            }
        }

        if (running.ActiveSharedFolders is { Count: > 0 } sharedFolders)
        {
            for (int i = 0; i < sharedFolders.Count; i++)
            {
                if (!sharedFolders[i].UseSingleCopy && !sharedFolders[i].ReadOnly)
                {
                    return true;
                }
            }
        }

        return false;
    }

    private void SyncActiveSessionMounts(string? sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId)
            || !_runningById.TryGetValue(sandboxId, out RunningSandboxInfo? runInfo)
            || runInfo.ActiveSessionMounts is not { Count: > 0 } incoming)
        {
            if (ActiveSessionMounts.Count > 0)
            {
                ActiveSessionMounts.Clear();
            }

            OnPropertyChanged(nameof(HasActiveSessionMounts));
            OnPropertyChanged(nameof(HasNoActiveSessionMounts));
            return;
        }

        HashSet<string> incomingIds = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < incoming.Count; i++)
        {
            incomingIds.Add(incoming[i].ShareId);
        }

        for (int i = ActiveSessionMounts.Count - 1; i >= 0; i--)
        {
            if (!incomingIds.Contains(ActiveSessionMounts[i].ShareId))
            {
                ActiveSessionMounts.RemoveAt(i);
            }
        }

        for (int i = 0; i < incoming.Count; i++)
        {
            SessionMountInfo info = incoming[i];
            int existingIdx = -1;
            for (int j = 0; j < ActiveSessionMounts.Count; j++)
            {
                if (string.Equals(ActiveSessionMounts[j].ShareId, info.ShareId, StringComparison.OrdinalIgnoreCase))
                {
                    existingIdx = j;
                    break;
                }
            }

            if (existingIdx < 0)
            {
                ActiveSessionMounts.Insert(i, new SessionMountItemViewModel(info));
            }
            else if (existingIdx != i)
            {
                ActiveSessionMounts.Move(existingIdx, i);
            }
        }

        OnPropertyChanged(nameof(HasActiveSessionMounts));
        OnPropertyChanged(nameof(HasNoActiveSessionMounts));
    }

    // ---------- Sandbox Lifecycle & Persistence ----------

    [RelayCommand]
    private async Task RestartSelectedNowAsync()
    {
        if (SelectedSandboxItem is null || IsSelectedSandboxOutdated || !CanRestartSelectedNow)
        {
            return;
        }

        string id = SelectedSandboxItem.Id;
        string name = SelectedSandboxItem.Name;
        ClearPendingRestartNotice();
        await RestartSandboxAsync(id, name);
    }

    [RelayCommand]
    private Task LaunchSelectedAsync()
    {
        return LaunchSandboxItemAsync(SelectedSandboxItem);
    }

    public async Task LaunchSandboxItemAsync(SandboxListItemViewModel? item)
    {
        if (item is null || !CanLaunch(item))
        {
            return;
        }

        SandboxProfile profile = item.Profile;
        SetSandboxBusy(profile.Id, SandboxBusyAction.Starting);
        try
        {
            var launchReq = new LaunchSandboxRequest(
                TargetPath: null,
                Arguments: null,
                LifecycleMode: profile.LifecycleMode,
                SandboxId: profile.Id,
                TemplateId: string.IsNullOrWhiteSpace(profile.TemplateId) ? null : profile.TemplateId,
                NetworkOverride: null);

            AppDiagnostics.Debug("Sandboxes", $"Launching sandbox '{profile.Id}' ({profile.Name}).");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchReq));

            if (!response.Success || response.LaunchedSandbox is null)
            {
                AppDiagnostics.Warning("Sandboxes", $"LaunchSandbox failed for '{profile.Id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            bool attached = await _attachRailAsync(
                response.LaunchedSandbox,
                response.LaunchedSandbox.EffectiveRedirection ?? profile.Redirection ?? new DeviceRedirectionSettings(),
                CancellationToken.None);

            if (attached)
            {
                ShowToast(response.LaunchedSandbox.Name, SandvisorLocalizer.Format("Home.LaunchedStatus", response.LaunchedSandbox.Name));
            }

            if (!string.IsNullOrWhiteSpace(response.WarningMessage))
            {
                ShowToast(Loc.Instance.NetworkVpnWarningTitle, response.WarningMessage, ToastSeverity.Warning);
            }

            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(profile.Id, SandboxBusyAction.None);
        }
    }

    [RelayCommand]
    private Task StopSelectedAsync()
    {
        return StopSandboxItemAsync(SelectedSandboxItem);
    }

    public async Task StopSandboxItemAsync(SandboxListItemViewModel? item)
    {
        if (item is null || !CanStop(item))
        {
            return;
        }

        string id = item.Id;
        string name = item.Name;

        SetSandboxBusy(id, SandboxBusyAction.Stopping);
        try
        {
            AppDiagnostics.Info("Sandboxes", $"Stopping sandbox '{id}' ({name}).");
            await _railController.DisconnectSandboxAsync(id);
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.StopSandbox, SandboxId: id));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"StopSandbox failed for '{id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (string.Equals(SelectedSandboxItem?.Id, id, StringComparison.OrdinalIgnoreCase))
            {
                ClearPendingRestartNotice();
            }

            ShowToast(Loc.Instance.SandboxesStop, Loc.FormatApp("Sandboxes.StoppedStatus", name));
            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(id, SandboxBusyAction.None);
        }
    }

    [RelayCommand]
    private Task HibernateSelectedAsync()
    {
        return HibernateSandboxItemAsync(SelectedSandboxItem);
    }

    public async Task HibernateSandboxItemAsync(SandboxListItemViewModel? item)
    {
        if (item is null || !CanHibernate(item))
        {
            return;
        }

        string id = item.Id;
        string name = item.Name;

        SetSandboxBusy(id, SandboxBusyAction.SavingState);
        try
        {
            AppDiagnostics.Info("Sandboxes", $"Hibernating sandbox '{id}' ({name}).");
            await _railController.DisconnectSandboxAsync(id);
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.SaveSandboxState, SandboxId: id));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"SaveSandboxState failed for '{id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (string.Equals(SelectedSandboxItem?.Id, id, StringComparison.OrdinalIgnoreCase))
            {
                ClearPendingRestartNotice();
            }

            ShowToast(name, Loc.FormatApp("Sandboxes.HibernatedStatus", name));
            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(id, SandboxBusyAction.None);
        }
    }

    [RelayCommand]
    private Task CreateSnapshotAsync()
    {
        return CreateSnapshotForSandboxItemAsync(SelectedSandboxItem, useSelectedDraftName: true);
    }

    public async Task CreateSnapshotForSandboxItemAsync(
        SandboxListItemViewModel? item,
        bool useSelectedDraftName = false)
    {
        if (item is null || !CanSnapshot(item))
        {
            return;
        }

        string sandboxId = item.Id;
        string? draftName = useSelectedDraftName ? NewSnapshotName : null;
        string snapshotName = string.IsNullOrWhiteSpace(draftName)
            ? Loc.FormatApp("Sandboxes.DefaultSnapshotNameFormat", DateTime.Now.ToString("yyyy-MM-dd HH:mm", CultureInfo.CurrentCulture))
            : draftName.Trim();

        SetSandboxBusy(sandboxId, SandboxBusyAction.CreatingSnapshot);
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.CreateSnapshot,
                    SandboxId: sandboxId,
                    Name: snapshotName));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"CreateSnapshot failed for '{sandboxId}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (useSelectedDraftName && string.Equals(SelectedSandboxItem?.Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                NewSnapshotName = string.Empty;
                OnPropertyChanged(nameof(SnapshotNamePlaceholder));
            }

            ShowToast(Loc.Instance.SandboxesSnapshot, Loc.FormatApp("Sandboxes.SnapshotCreatedStatus", snapshotName));
            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(sandboxId, SandboxBusyAction.None);
        }
    }

    [RelayCommand]
    private void RequestRestoreSnapshot(SnapshotItemViewModel? snapshot)
    {
        if (IsSelectedSandboxOutdated || !CanSnapshotSelected || SelectedSandboxItem is null || snapshot is null)
        {
            return;
        }

        string sandboxId = SelectedSandboxItem.Id;
        string sandboxName = SelectedSandboxItem.Name;

        _showDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: Loc.Instance.DialogRestoreSnapshotTitle,
            message: Loc.FormatApp("Dialog.RestoreSnapshotMessage", sandboxName, snapshot.Name),
            primaryLabel: Loc.Instance.DialogRestoreSnapshotAction,
            close: _closeDialog,
            isPrimaryDanger: false,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: () => RestoreSnapshotConfirmedAsync(sandboxId, snapshot)));
    }

    [RelayCommand]
    private void RequestDeleteSnapshot(SnapshotItemViewModel? snapshot)
    {
        if (IsSelectedSandboxOutdated || !CanSnapshotSelected || SelectedSandboxItem is null || snapshot is null)
        {
            return;
        }

        string sandboxId = SelectedSandboxItem.Id;
        string sandboxName = SelectedSandboxItem.Name;

        _showDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: Loc.Instance.DialogDeleteSnapshotTitle,
            message: Loc.FormatApp("Dialog.DeleteSnapshotMessage", snapshot.Name, sandboxName),
            primaryLabel: Loc.Instance.SandboxesDelete,
            close: _closeDialog,
            isPrimaryDanger: true,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: () => DeleteSnapshotConfirmedAsync(sandboxId, snapshot)));
    }

    [RelayCommand]
    private Task CompactSelectedAsync()
    {
        return CompactSandboxItemAsync(SelectedSandboxItem);
    }

    public async Task CompactSandboxItemAsync(SandboxListItemViewModel? item)
    {
        if (item is null || !CanCompact(item))
        {
            return;
        }

        string sandboxId = item.Id;
        SetSandboxBusy(sandboxId, SandboxBusyAction.Compacting);
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.CompactSandbox,
                    SandboxId: sandboxId));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"CompactSandbox failed for '{sandboxId}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            long savedMb = (response.CompactedSavedBytes ?? 0L) / (1024L * 1024L);
            ShowToast(Loc.Instance.SandboxesCompact, Loc.FormatApp("Sandboxes.CompactedStatus", savedMb));
            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(sandboxId, SandboxBusyAction.None);
        }
    }

    [RelayCommand]
    private void RequestDeleteSelected()
    {
        RequestDeleteSandboxItem(SelectedSandboxItem);
    }

    public void RequestDeleteSandboxItem(SandboxListItemViewModel? item)
    {
        if (item is null || !CanDelete(item))
        {
            return;
        }

        RequestDeleteSandboxById(item.Id, item.Name);
    }

    public void RequestDeleteSandboxById(string id, string name)
    {
        if (string.IsNullOrWhiteSpace(id) || GetBusyAction(id) != SandboxBusyAction.None)
        {
            return;
        }

        _showDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: Loc.Instance.DialogDeleteSandboxTitle,
            message: Loc.FormatApp("Dialog.DeleteSandboxMessage", name),
            primaryLabel: Loc.Instance.SandboxesDelete,
            close: _closeDialog,
            isPrimaryDanger: true,
            cancelLabel: Loc.Instance.CommonCancel,
            checkboxLabel: Loc.Instance.DialogDeleteSandboxKeepTelemetry,
            initialCheckboxChecked: false,
            onPrimaryWithCheckboxAsync: keepTelemetry => DeleteSelectedConfirmedAsync(id, name, keepTelemetry)));
    }

    private async Task RestartSandboxAsync(string sandboxId, string sandboxName)
    {
        SetSandboxBusy(sandboxId, SandboxBusyAction.Starting);
        try
        {
            AppDiagnostics.Info("Sandboxes", $"Restarting sandbox '{sandboxId}' ({sandboxName}).");
            await _railController.DisconnectSandboxAsync(sandboxId);
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.RestartSandbox, SandboxId: sandboxId));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"RestartSandbox failed for '{sandboxId}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            bool attached = true;
            if (response.LaunchedSandbox is not null)
            {
                DeviceRedirectionSettings redirection = response.LaunchedSandbox.EffectiveRedirection
                    ?? FindListItem(sandboxId)?.Profile.Redirection
                    ?? new DeviceRedirectionSettings();
                attached = await _attachRailAsync(response.LaunchedSandbox, redirection, CancellationToken.None);
            }

            ClearPendingRestartNotice();
            if (attached)
            {
                ShowToast(sandboxName, Loc.FormatApp("Sandboxes.RestartedStatus", sandboxName));
            }

            if (!string.IsNullOrWhiteSpace(response.WarningMessage))
            {
                ShowToast(Loc.Instance.NetworkVpnWarningTitle, response.WarningMessage, ToastSeverity.Warning);
            }

            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(sandboxId, SandboxBusyAction.None);
        }
    }

    private async Task RestoreSnapshotConfirmedAsync(string sandboxId, SnapshotItemViewModel snapshot)
    {
        if (FindListItem(sandboxId) is { IsOutdated: true })
        {
            return;
        }

        SetSandboxBusy(sandboxId, SandboxBusyAction.RestoringSnapshot);
        try
        {
            await _railController.DisconnectSandboxAsync(sandboxId);
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.RollbackSnapshot,
                    SandboxId: sandboxId,
                    SnapshotId: snapshot.Id));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"RollbackSnapshot failed for '{sandboxId}' snapshot='{snapshot.Id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            ShowToast(Loc.Instance.SandboxesRollback, Loc.FormatApp("Sandboxes.SnapshotRolledBackStatus", snapshot.Name));
            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(sandboxId, SandboxBusyAction.None);
        }
    }

    private async Task DeleteSnapshotConfirmedAsync(string sandboxId, SnapshotItemViewModel snapshot)
    {
        if (FindListItem(sandboxId) is { IsOutdated: true })
        {
            return;
        }

        SetSandboxBusy(sandboxId, SandboxBusyAction.Deleting);
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.DeleteSnapshot,
                    SandboxId: sandboxId,
                    SnapshotId: snapshot.Id));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"DeleteSnapshot failed for '{sandboxId}' snapshot='{snapshot.Id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            ShowToast(Loc.Instance.SandboxesDelete, Loc.FormatApp("Sandboxes.SnapshotDeletedStatus", snapshot.Name));
            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(sandboxId, SandboxBusyAction.None);
        }
    }

    private async Task DeleteSelectedConfirmedAsync(string id, string name, bool keepTelemetry = false)
    {
        SetSandboxBusy(id, SandboxBusyAction.Deleting);
        try
        {
            AppDiagnostics.Info("Sandboxes", $"Deleting sandbox '{id}' ({name}), keepTelemetry={keepTelemetry}.");
            await _railController.DisconnectSandboxAsync(id);
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.DeleteSandbox,
                    SandboxId: id,
                    KeepTelemetry: keepTelemetry ? true : null));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"DeleteSandbox failed for '{id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (string.Equals(SelectedSandboxItem?.Id, id, StringComparison.OrdinalIgnoreCase))
            {
                SelectedSandboxItem = null;
                _lastLoadedProfile = null;
                ClearPendingRestartNotice();
            }

            if (keepTelemetry)
            {
                SandboxDeletedWithKeepTelemetry?.Invoke(id);
            }

            ShowToast(Loc.Instance.SandboxesDelete, Loc.FormatApp("Sandboxes.DeletedStatus", name));
            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(id, SandboxBusyAction.None);
        }
    }

    private bool HasPendingAutoSave => _autoSaver.HasPending;

    private bool CanAutoSaveSelected => SelectedSandboxItem is { IsBusy: false, IsOutdated: false, IsRestarting: false } item
        && (item.IsPersistentProfile || item.IsRunning);

    private void TriggerAutoSave(bool debounce, string applyingMessage)
    {
        if (_loadingSelection
            || _suppressAutoSave
            || _disposed
            || IsSelectedSandboxOutdated
            || !CanAutoSaveSelected)
        {
            return;
        }

        _autoSaver.Trigger(debounce, applyingMessage);
    }

    private void CancelPendingDebounce() => _autoSaver.CancelPendingDebounce();

    public async Task<bool> RenameSelectedSandboxAsync(string newName)
    {
        SandboxListItemViewModel? selected = SelectedSandboxItem;
        if (selected is null || selected.IsBusy || selected.IsOutdated || selected.IsRestarting)
        {
            return false;
        }

        if (!ResourceNameValidator.TryNormalize(newName, out string trimmed))
        {
            return false;
        }

        if (string.Equals(trimmed, selected.Name, StringComparison.Ordinal))
        {
            return true;
        }

        string targetSandboxId = selected.Id;
        bool renamed = await _autoSaver.ExecuteSerializedAsync(async () =>
        {
            SandboxListItemViewModel? current = FindListItem(targetSandboxId);
            if (current is null || current.IsBusy || current.IsOutdated)
            {
                return false;
            }

            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.RenameSandbox,
                    SandboxId: targetSandboxId,
                    Name: trimmed));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"RenameSandbox failed for '{targetSandboxId}': {response.ErrorMessage}");
                RunOnUiThread(() => ShowToast(
                    Loc.Instance.DialogErrorTitle,
                    response.ErrorMessage ?? Loc.Instance.CommonError,
                    ToastSeverity.Error));
                return false;
            }

            SandboxProfile savedProfile = response.Sandbox ?? current.Profile with { Name = trimmed };
            if (_lastLoadedProfile is not null
                && string.Equals(_lastLoadedProfile.Id, savedProfile.Id, StringComparison.OrdinalIgnoreCase))
            {
                _lastLoadedProfile = _lastLoadedProfile with { Name = savedProfile.Name };
            }

            if (current.IsRunning)
            {
                _railController.UpdateBorderColor(savedProfile.Id, savedProfile.BorderAccentHex, savedProfile.Name);
            }

            RunOnUiThread(() =>
            {
                SandboxListItemViewModel? item = FindListItem(savedProfile.Id);
                if (item is not null)
                {
                    item.Profile = item.Profile with { Name = savedProfile.Name };
                }

                ShowToast(
                    savedProfile.Name,
                    Loc.FormatApp("Common.RenamedStatus", savedProfile.Name));
            });

            return true;
        }, disposedResult: false);

        if (renamed && !_disposed)
        {
            await _refreshStateAsync();
        }

        return renamed;
    }

    private async Task PersistSandboxSnapshotAsync(string applyingMessage)
    {
        SandboxListItemViewModel? selected = SelectedSandboxItem;
        if (selected is null
            || selected.IsBusy
            || selected.IsOutdated
            || selected.IsRestarting
            || (!selected.IsPersistentProfile && !selected.IsRunning))
        {
            return;
        }

        SandboxProfile updated = BuildEditedProfile(selected.Profile, selected.IsTemporaryEphemeral);
        if (AreProfilesEquivalent(updated, _lastLoadedProfile))
        {
            return;
        }

        RunOnUiThread(() =>
        {
            ApplyingSettingsText = applyingMessage;
            IsApplyingSettings = true;
        });

        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.SaveSandbox, Profile: updated));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Sandboxes", $"SaveSandbox failed for '{updated.Id}': {response.ErrorMessage}");
                RunOnUiThread(() =>
                {
                    RevertToLastLoadedProfile();
                    ShowToast(
                        Loc.Instance.DialogErrorTitle,
                        response.ErrorMessage ?? Loc.Instance.CommonError,
                        ToastSeverity.Error);
                });
                return;
            }

            _railController.UpdateBorderColor(updated.Id, updated.BorderAccentHex, updated.Name);
            SandboxProfile savedProfile = response.Sandbox ?? updated;
            _lastLoadedProfile = savedProfile;

            RunOnUiThread(() =>
            {
                if (SelectedSandboxItem is not null
                    && string.Equals(SelectedSandboxItem.Id, savedProfile.Id, StringComparison.OrdinalIgnoreCase))
                {
                    SelectedSandboxItem.Profile = savedProfile;
                    _confirmedTemplateOption = FindTemplateOption(savedProfile.TemplateId);
                }

                HandleAutoSaveFeedback(response, savedProfile.Name);
            });

            if (!_autoSaver.HasQueuedWork && !_disposed)
            {
                await _refreshStateAsync();
            }
        }
        finally
        {
            RunOnUiThread(() =>
            {
                IsApplyingSettings = false;
                ApplyingSettingsText = string.Empty;
            });
        }
    }

    private SandboxProfile BuildEditedProfile(SandboxProfile existing, bool isTemporaryEphemeral)
    {
        string borderHex = string.IsNullOrWhiteSpace(EditBorderAccentHex) ? "#0066CC" : EditBorderAccentHex.Trim();

        if (isTemporaryEphemeral)
        {
            NetworkProfileConfig existingNet = existing.Network ?? new NetworkProfileConfig(NetworkIsolationMode.InternetOnly);
            NetworkProfileConfig editedNet = NetworkEditor.BuildNetworkProfileConfig();
            NetworkProfileConfig nextNet = existingNet;
            if (existingNet.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat
                && editedNet.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat)
            {
                nextNet = existingNet with
                {
                    Mode = editedNet.Mode,
                    WhitelistRules = editedNet.Mode == NetworkIsolationMode.StandardNat
                        ? editedNet.WhitelistRules
                        : [],
                };
            }
            else if (existingNet.Mode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel
                && editedNet.Mode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel)
            {
                nextNet = existingNet with
                {
                    Mode = editedNet.Mode,
                    VpnAdapterId = editedNet.Mode == NetworkIsolationMode.VpnTunnel
                        ? editedNet.VpnAdapterId
                        : null,
                    VpnAdapterName = editedNet.Mode == NetworkIsolationMode.VpnTunnel
                        ? editedNet.VpnAdapterName
                        : null,
                };
            }

            IReadOnlyList<SharedFolderRule> nextShares = existing.SharedFolders;
            bool hasPlan9 = SelectedSandboxItem is { HasPlan9Device: true };
            List<SharedFolderRule> liveShares = new(EditSharedFolders.Count);
            for (int i = 0; i < EditSharedFolders.Count; i++)
            {
                SharedFolderRule r = EditSharedFolders[i].ToRule();
                if (r.IsFile)
                {
                    liveShares.Add(r with { ReadOnly = true, UseSingleCopy = false });
                }
                else if (hasPlan9)
                {
                    liveShares.Add(r with { UseSingleCopy = false });
                }
            }

            nextShares = liveShares;

            string resolvedTempName = _lastLoadedProfile is not null
                && string.Equals(_lastLoadedProfile.Id, existing.Id, StringComparison.OrdinalIgnoreCase)
                ? _lastLoadedProfile.Name
                : existing.Name;

            return existing with
            {
                Name = resolvedTempName,
                BorderAccentHex = borderHex,
                EnableBehaviorMonitoring = EditEnableBehaviorMonitoring,
                EnableApiHooking = EditEnableBehaviorMonitoring && EditEnableApiHooking,
                Network = nextNet,
                SharedFolders = nextShares,
            };
        }

        string trimmedName = _lastLoadedProfile is not null
            && string.Equals(_lastLoadedProfile.Id, existing.Id, StringComparison.OrdinalIgnoreCase)
            ? _lastLoadedProfile.Name
            : existing.Name;
        GpuSettings resolvedGpu;
        if (!EditGpuEnabled)
        {
            resolvedGpu = new GpuSettings(GpuMode.Disabled, DeviceInterfacePath: null);
        }
        else if (EditSelectedGpuDevice is { IsAuto: false } selectedGpu
            && !string.IsNullOrWhiteSpace(selectedGpu.DeviceInterfacePath))
        {
            resolvedGpu = new GpuSettings(GpuMode.SpecificDevice, selectedGpu.DeviceInterfacePath);
        }
        else if (HasSingleHostGpu
            && existing.Gpu.Mode == GpuMode.SpecificDevice
            && !string.IsNullOrWhiteSpace(existing.Gpu.DeviceInterfacePath)
            && GpuDeviceOptions.Any(opt => !opt.IsAuto && !opt.IsMissing && string.Equals(opt.DeviceInterfacePath, existing.Gpu.DeviceInterfacePath, StringComparison.OrdinalIgnoreCase)))
        {
            // Preserve existing SpecificDevice on 1-GPU hosts so unrelated edits do not trigger spurious restart notices.
            resolvedGpu = existing.Gpu;
        }
        else
        {
            resolvedGpu = new GpuSettings(GpuMode.Default, DeviceInterfacePath: null);
        }

        List<SharedFolderRule> shares = new(EditSharedFolders.Count);
        for (int i = 0; i < EditSharedFolders.Count; i++)
        {
            shares.Add(EditSharedFolders[i].ToRule());
        }

        return existing with
        {
            Name = trimmedName,
            TemplateId = EditSelectedTemplate?.TemplateId ?? string.Empty,
            LifecycleMode = EditLifecycleMode,
            Resources = new ResourceQuotaSettings(
                ProcessorCount: Math.Clamp((int)Math.Round(EditProcessorCount), SandvisorSettingsBounds.MinProcessorCount, 64),
                MemoryLimitMb: Math.Clamp((int)Math.Round(EditMemoryLimitMb), SandvisorSettingsBounds.MinSettingsMemoryLimitMb, SandvisorSettingsBounds.MaxMemoryLimitMb),
                AllowMemoryOvercommit: EditAllowMemoryOvercommit,
                EnableColdDiscardHint: EditEnableColdDiscardHint),
            Gpu = resolvedGpu,
            Network = NetworkEditor.BuildNetworkProfileConfig(),
            Redirection = new DeviceRedirectionSettings(
                Clipboard: EditSelectedClipboardMode?.Value ?? ClipboardMode.Disabled,
                RedirectAudioOutput: EditRedirectAudioOutput,
                RedirectMicrophone: EditRedirectMicrophone,
                RedirectPrinters: EditRedirectPrinters,
                RedirectComPorts: EditRedirectComPorts),
            SharedFolders = shares,
            BorderAccentHex = borderHex,
            PinnedOnHome = EditPinnedOnHome,
            EnableBehaviorMonitoring = EditEnableBehaviorMonitoring,
            EnableApiHooking = EditEnableBehaviorMonitoring && EditEnableApiHooking,
        };
    }

    private void HandleAutoSaveFeedback(IpcResponse response, string sandboxName)
    {
        if (response.RequiresRestart && !IsSelectedSandboxTemporary)
        {
            PendingRestartMessage = BuildRestartBannerMessage(response);
            HasPendingRestartNotice = true;
            OnPropertyChanged(nameof(CanRestartSelectedNow));

            if (response.LiveAppliedChanges is { Count: > 0 } liveWithRestart)
            {
                ShowToast(
                    Loc.Instance.SandboxesLiveAppliedTitle,
                    Loc.FormatApp("Sandboxes.LiveAppliedFormat", FormatLiveAppliedChanges(liveWithRestart)));
            }
            else
            {
                ShowToast(
                    Loc.Instance.SandboxesSavedNextBootTitle,
                    Loc.FormatApp("Sandboxes.SavedNextBootBody", sandboxName));
            }

            return;
        }

        if (!string.IsNullOrWhiteSpace(response.WarningMessage))
        {
            bool isNetworkWarning = response.LiveAppliedChanges is { Count: > 0 } applied
                && (applied.Contains("VpnTunnel", StringComparer.OrdinalIgnoreCase)
                    || (NetworkEditor.IsVpnTunnelSelected
                        && applied.Contains("NetworkAcl", StringComparer.OrdinalIgnoreCase)));
            ShowToast(
                isNetworkWarning ? Loc.Instance.NetworkVpnWarningTitle : sandboxName,
                response.WarningMessage,
                ToastSeverity.Warning);
            return;
        }

        if (response.LiveAppliedChanges is { Count: > 0 } liveChanges)
        {
            ShowToast(
                Loc.Instance.SandboxesLiveAppliedTitle,
                Loc.FormatApp("Sandboxes.LiveAppliedFormat", FormatLiveAppliedChanges(liveChanges)));
            return;
        }

        ShowToast(sandboxName, Loc.FormatApp("Sandboxes.SavedStatus", sandboxName));
    }

    private static string BuildRestartBannerMessage(IpcResponse response)
    {
        if (!string.IsNullOrWhiteSpace(response.WarningMessage))
        {
            return response.WarningMessage;
        }

        return Loc.Instance.SandboxesRestartRequiredBannerFallback;
    }

    private void ApplyStatusTelemetry(TelemetrySummaryResponse? summary)
    {
        if (InspectorViewModel.AreSummariesEquivalent(_lastStatusSummary, summary))
        {
            return;
        }

        _lastStatusSummary = summary;
        if (summary?.ProcessIconsBase64 is { Count: > 0 } icons)
        {
            _iconCache.IngestIcons(icons);
        }

        RunOnUiThread(() =>
        {
            if (summary is null)
            {
                StatusProcessCount = 0;
                StatusFileCount = 0;
                StatusRegistryCount = 0;
                StatusNetworkCount = 0;
                StatusProcessTree.Clear();
                OnPropertyChanged(nameof(HasStatusProcessTree));
                OnPropertyChanged(nameof(HasNoStatusProcessTree));
                OnPropertyChanged(nameof(ShowStatusProcessTreeList));
                OnPropertyChanged(nameof(ShowStatusProcessTreeEmpty));
                return;
            }

            StatusProcessCount = summary.ProcessCount;
            StatusFileCount = summary.FileCount;
            StatusRegistryCount = summary.RegistryCount;
            StatusNetworkCount = summary.NetworkCount;

            List<StatusProcessTreeRowItem> rows = BuildStatusProcessTreeRows(summary.GraphProcesses, _iconCache);
            StatusProcessTree.Clear();
            for (int i = 0; i < rows.Count; i++)
            {
                StatusProcessTree.Add(rows[i]);
            }

            OnPropertyChanged(nameof(HasStatusProcessTree));
            OnPropertyChanged(nameof(HasNoStatusProcessTree));
            OnPropertyChanged(nameof(ShowStatusProcessTreeList));
            OnPropertyChanged(nameof(ShowStatusProcessTreeEmpty));
        });
    }

    private void NotifyStatusTelemetrySkeletonChanged()
    {
        OnPropertyChanged(nameof(IsStatusTelemetryPending));
        OnPropertyChanged(nameof(ShowStatusTelemetrySkeleton));
        OnPropertyChanged(nameof(ShowStatusKpiValues));
        OnPropertyChanged(nameof(ShowStatusProcessTreeList));
        OnPropertyChanged(nameof(ShowStatusProcessTreeEmpty));
    }

    private CancellationTokenSource ReplaceStatusTelemetryCts(CancellationToken externalToken)
    {
        CancellationTokenSource next = CancellationTokenSource.CreateLinkedTokenSource(externalToken);
        CancellationTokenSource? previous = Interlocked.Exchange(ref _statusTelemetryCts, next);
        if (previous is not null)
        {
            previous.Cancel();
            previous.Dispose();
        }

        return next;
    }

    private void CancelStatusTelemetryQuery()
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _statusTelemetryCts, null);
        if (cts is not null)
        {
            cts.Cancel();
            cts.Dispose();
        }
    }

    private void ReleaseStatusTelemetryCts(CancellationTokenSource cts)
    {
        if (ReferenceEquals(Interlocked.CompareExchange(ref _statusTelemetryCts, null, cts), cts))
        {
            cts.Dispose();
        }
    }

    private static List<StatusProcessTreeRowItem> BuildStatusProcessTreeRows(
        IReadOnlyList<TelemetryProcessRecord> processes,
        ProcessIconCache iconCache)
    {
        if (processes.Count == 0)
        {
            return [];
        }

        Dictionary<int, TelemetryProcessRecord> byPid = new(processes.Count);
        Dictionary<int, List<TelemetryProcessRecord>> childrenByParent = [];

        for (int i = 0; i < processes.Count; i++)
        {
            byPid[processes[i].ProcessId] = processes[i];
        }

        List<TelemetryProcessRecord> roots = [];
        for (int i = 0; i < processes.Count; i++)
        {
            TelemetryProcessRecord p = processes[i];
            if (p.ParentProcessId > 0
                && p.ParentProcessId != p.ProcessId
                && byPid.ContainsKey(p.ParentProcessId))
            {
                if (!childrenByParent.TryGetValue(p.ParentProcessId, out List<TelemetryProcessRecord>? kids))
                {
                    kids = [];
                    childrenByParent[p.ParentProcessId] = kids;
                }

                kids.Add(p);
            }
            else
            {
                roots.Add(p);
            }
        }

        static int CompareOrder(TelemetryProcessRecord a, TelemetryProcessRecord b)
        {
            int rootCmp = b.IsTrackedRoot.CompareTo(a.IsTrackedRoot);
            if (rootCmp != 0)
            {
                return rootCmp;
            }

            int timeCmp = a.StartedAtUtc.CompareTo(b.StartedAtUtc);
            return timeCmp != 0 ? timeCmp : a.ProcessId.CompareTo(b.ProcessId);
        }

        roots.Sort(CompareOrder);
        foreach (List<TelemetryProcessRecord> kids in childrenByParent.Values)
        {
            kids.Sort(CompareOrder);
        }

        List<StatusProcessTreeRowItem> result = new(processes.Count);
        HashSet<int> visited = [];

        void Visit(TelemetryProcessRecord node, int depth)
        {
            if (!visited.Add(node.ProcessId))
            {
                return;
            }

            result.Add(new StatusProcessTreeRowItem(node, depth, iconCache.TryGet(node.ImagePath)));
            if (childrenByParent.TryGetValue(node.ProcessId, out List<TelemetryProcessRecord>? kids))
            {
                for (int i = 0; i < kids.Count; i++)
                {
                    Visit(kids[i], depth + 1);
                }
            }
        }

        for (int i = 0; i < roots.Count; i++)
        {
            Visit(roots[i], 0);
        }

        for (int i = 0; i < processes.Count; i++)
        {
            if (!visited.Contains(processes[i].ProcessId))
            {
                Visit(processes[i], 0);
            }
        }

        return result;
    }

    private void ClearPendingRestartNotice()
    {
        HasPendingRestartNotice = false;
        PendingRestartMessage = string.Empty;
        OnPropertyChanged(nameof(CanRestartSelectedNow));
    }

    private void RevertTemplateSelection(TemplateOptionItem? target)
    {
        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            EditSelectedTemplate = target;
            _confirmedTemplateOption = target;
        }
        finally
        {
            _suppressAutoSave = prevSuppress;
        }
    }

    private void RevertToLastLoadedProfile()
    {
        if (_disposed || _lastLoadedProfile is null)
        {
            return;
        }

        LoadEditorFromProfile(_lastLoadedProfile);
    }

    private void ShowToast(string title, string body, ToastSeverity severity = ToastSeverity.Info)
    {
        _showToast(title, body, severity);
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

    private static string FormatLiveAppliedChanges(IReadOnlyList<string> tokens)
    {
        string[] localized = new string[tokens.Count];
        for (int i = 0; i < tokens.Count; i++)
        {
            localized[i] = tokens[i].Trim() switch
            {
                "BorderAccent" => Loc.Instance.SandboxesLiveChangeBorderAccent,
                "NetworkAcl" => Loc.Instance.SandboxesLiveChangeNetworkAcl,
                "VpnTunnel" => Loc.Instance.SandboxesLiveChangeVpnTunnel,
                "SharedFolders" => Loc.Instance.SandboxesLiveChangeSharedFolders,
                "BehaviorMonitoring" => Loc.Instance.SandboxesLiveChangeBehaviorMonitoring,
                "ApiHooking" => Loc.Instance.SandboxesLiveChangeApiHooking,
                string other => other,
            };
        }

        return string.Join(", ", localized);
    }

    private void LoadEditorFromProfile(SandboxProfile? profile)
    {
        _lastLoadedProfile = profile;
        _loadingSelection = true;
        try
        {
            EditSharedFolders.Clear();
            EditSnapshots.Clear();

            if (profile is null)
            {
                EditLifecycleMode = LifecycleMode.Persistent;
                EditSelectedTemplate = TemplateOptions.Count > 0 ? TemplateOptions[0] : null;
                _confirmedTemplateOption = EditSelectedTemplate;
                EditBorderAccentHex = _defaultBorderAccentHex;
                EditPinnedOnHome = false;
                EditEnableBehaviorMonitoring = _defaultBehaviorMonitoring;
                EditEnableApiHooking = _defaultBehaviorMonitoring && _defaultApiHooking;
                EditProcessorCount = 4;
                EditMemoryLimitMb = 4096;
                EditAllowMemoryOvercommit = true;
                EditEnableColdDiscardHint = true;
                EditGpuEnabled = false;
                RebuildGpuDeviceOptions(savedSpecificPath: null);
                EditSelectedGpuDevice = GpuDeviceOptions.Count > 0 ? GpuDeviceOptions[0] : null;
                NetworkEditor.LoadFrom(null, _cachedPhysicalAdapters, _cachedVpnAdapters);
                EditSelectedClipboardMode = ClipboardOptions[1];
                EditRedirectAudioOutput = true;
                EditRedirectMicrophone = false;
                EditRedirectPrinters = false;
                EditRedirectComPorts = false;
            }
            else
            {
                ResourceQuotaSettings resources = profile.Resources ?? new ResourceQuotaSettings();
                GpuSettings gpu = profile.Gpu ?? new GpuSettings(GpuMode.Disabled);
                NetworkProfileConfig network = profile.Network ?? new NetworkProfileConfig(NetworkIsolationMode.InternetOnly);
                DeviceRedirectionSettings redirection = profile.Redirection ?? new DeviceRedirectionSettings();

                EditLifecycleMode = profile.LifecycleMode;
                EditSelectedTemplate = FindTemplateOption(profile.TemplateId);
                _confirmedTemplateOption = EditSelectedTemplate;
                EditBorderAccentHex = string.IsNullOrWhiteSpace(profile.BorderAccentHex)
                    ? _defaultBorderAccentHex
                    : profile.BorderAccentHex;
                EditPinnedOnHome = profile.PinnedOnHome;
                EditEnableBehaviorMonitoring = profile.EnableBehaviorMonitoring ?? _defaultBehaviorMonitoring;
                EditEnableApiHooking = EditEnableBehaviorMonitoring && (profile.EnableApiHooking ?? _defaultApiHooking);
                EditProcessorCount = resources.ProcessorCount;
                EditMemoryLimitMb = resources.MemoryLimitMb;
                EditAllowMemoryOvercommit = resources.AllowMemoryOvercommit;
                EditEnableColdDiscardHint = resources.EnableColdDiscardHint;
                EditGpuEnabled = gpu.Mode != GpuMode.Disabled;
                string? savedSpecificPath = gpu.Mode == GpuMode.SpecificDevice ? gpu.DeviceInterfacePath : null;
                RebuildGpuDeviceOptions(savedSpecificPath);
                EditSelectedGpuDevice = FindGpuDeviceOption(savedSpecificPath);
                NetworkEditor.LoadFrom(network, _cachedPhysicalAdapters, _cachedVpnAdapters);
                EditSelectedClipboardMode = FindClipboardOption(redirection.Clipboard);
                EditRedirectAudioOutput = redirection.RedirectAudioOutput;
                EditRedirectMicrophone = redirection.RedirectMicrophone;
                EditRedirectPrinters = redirection.RedirectPrinters;
                EditRedirectComPorts = redirection.RedirectComPorts;

                if (profile.SharedFolders is { Count: > 0 } sharedFolders)
                {
                    for (int i = 0; i < sharedFolders.Count; i++)
                    {
                        EditSharedFolders.Add(new SharedFolderItemViewModel(sharedFolders[i]));
                    }
                }

                if (profile.Snapshots is { Count: > 0 } snapshots)
                {
                    for (int i = 0; i < snapshots.Count; i++)
                    {
                        EditSnapshots.Add(new SnapshotItemViewModel(snapshots[i]));
                    }
                }
            }

            SyncNetworkEditorAvailability();

            OnPropertyChanged(nameof(HasSharedFolders));
            OnPropertyChanged(nameof(HasNoSharedFolders));
            OnPropertyChanged(nameof(HasSnapshots));
            OnPropertyChanged(nameof(HasNoSnapshots));
            OnPropertyChanged(nameof(ShowEmptySnapshotsHint));
            OnPropertyChanged(nameof(CanEditSelectedTemplate));
            OnPropertyChanged(nameof(TemplateSelectorTooltip));
        }
        finally
        {
            _loadingSelection = false;
        }

        if (profile?.Network?.Mode == NetworkIsolationMode.Transparent && !_adaptersLoaded)
        {
            _ = RefreshHostAdaptersAsync();
        }

        if (profile?.Network?.Mode == NetworkIsolationMode.VpnTunnel)
        {
            if (!_vpnAdaptersLoaded)
            {
                _ = RefreshHostVpnAdaptersAsync();
            }
            else
            {
                PersistAutoSelectedVpnAdapterIfNeeded();
            }
        }
    }

    private void PersistAutoSelectedVpnAdapterIfNeeded()
    {
        if (_disposed || _loadingSelection || _suppressAutoSave)
        {
            return;
        }

        if (SelectedSandboxItem is not { IsBusy: false, IsOutdated: false } item
            || (!item.IsPersistentProfile && !item.IsRunning))
        {
            return;
        }

        NetworkProfileConfig? savedNet = item.Profile.Network;
        if (savedNet?.Mode == NetworkIsolationMode.VpnTunnel
            && string.IsNullOrWhiteSpace(savedNet.VpnAdapterId)
            && string.IsNullOrWhiteSpace(savedNet.VpnAdapterName)
            && NetworkEditor.SelectedMode == NetworkIsolationMode.VpnTunnel
            && NetworkEditor.SelectedVpnAdapter is not null)
        {
            TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingNetwork);
        }
    }

    private void NotifySelectionRuntimeProperties()
    {
        SyncNetworkEditorAvailability();
        OnPropertyChanged(nameof(IsSelectedSandboxRunning));
        OnPropertyChanged(nameof(IsSelectedSandboxRestarting));
        OnPropertyChanged(nameof(ShowSelectedRestartSpinIcon));
        OnPropertyChanged(nameof(ShowSelectedStatusDot));
        OnPropertyChanged(nameof(IsSelectedSandboxPersistent));
        OnPropertyChanged(nameof(IsSelectedSandboxTemporary));
        OnPropertyChanged(nameof(IsSelectedSandboxOutdated));
        OnPropertyChanged(nameof(IsSelectedSandboxNotOutdated));
        OnPropertyChanged(nameof(IsSelectedSandboxAgentUnresponsive));
        OnPropertyChanged(nameof(IsSelectedSandboxBusy));
        OnPropertyChanged(nameof(IsSelectedSandboxNotBusy));
        OnPropertyChanged(nameof(IsSelectedDotOn));
        OnPropertyChanged(nameof(IsSelectedDotOff));
        OnPropertyChanged(nameof(IsSelectedDotWarn));
        OnPropertyChanged(nameof(IsSelectedDotBlue));
        OnPropertyChanged(nameof(SelectedNameOpacity));
        OnPropertyChanged(nameof(ShowSelectedStatusNormal));
        OnPropertyChanged(nameof(ShowSelectedStatusRestarting));
        OnPropertyChanged(nameof(ShowSelectedStatusWarn));
        OnPropertyChanged(nameof(ShowSelectedOutdatedBanner));
        OnPropertyChanged(nameof(ShowSelectedAgentUnresponsiveBanner));
        OnPropertyChanged(nameof(SelectedAgentUnresponsiveBannerDesc));
        OnPropertyChanged(nameof(ShowAgentRestartButton));
        OnPropertyChanged(nameof(ShowDeleteButtonForSelected));
        OnPropertyChanged(nameof(OutdatedWorkspaceOpacity));
        OnPropertyChanged(nameof(SelectedBusyStatusText));
        OnPropertyChanged(nameof(CanLaunchSelected));
        OnPropertyChanged(nameof(CanStopSelected));
        OnPropertyChanged(nameof(CanCompactSelected));
        OnPropertyChanged(nameof(CanHibernateSelected));
        OnPropertyChanged(nameof(CanSnapshotSelected));
        OnPropertyChanged(nameof(CanDeleteSelected));
        OnPropertyChanged(nameof(CanRenameSelected));
        OnPropertyChanged(nameof(CanRestartSelectedNow));
        OnPropertyChanged(nameof(CanEditSelectedTemplate));
        OnPropertyChanged(nameof(CanToggleBehaviorMonitoring));
        OnPropertyChanged(nameof(BehaviorMonitoringOpacity));
        OnPropertyChanged(nameof(BehaviorMonitoringTooltip));
        OnPropertyChanged(nameof(CanToggleApiHooking));
        OnPropertyChanged(nameof(ApiHookingOpacity));
        OnPropertyChanged(nameof(ApiHookingTooltip));
        OnPropertyChanged(nameof(CanEditLiveShares));
        OnPropertyChanged(nameof(SharedFoldersOpacity));
        OnPropertyChanged(nameof(SharedFoldersTooltip));
        OnPropertyChanged(nameof(TemplateSelectorTooltip));
        OnPropertyChanged(nameof(LaunchTooltip));
        OnPropertyChanged(nameof(StopTooltip));
        OnPropertyChanged(nameof(HibernateTooltip));
        OnPropertyChanged(nameof(SnapshotTooltip));
        OnPropertyChanged(nameof(CompactTooltip));
        OnPropertyChanged(nameof(SelectedStatusText));
        OnPropertyChanged(nameof(CanEditPersistentOnlyFields));
        OnPropertyChanged(nameof(CanToggleGpu));
        OnPropertyChanged(nameof(GpuToggleTooltip));
        OnPropertyChanged(nameof(ShowGpuDevicePicker));
        OnPropertyChanged(nameof(PersistentOnlyOpacity));
        OnPropertyChanged(nameof(TemporaryPersistentOnlyTooltip));
        OnPropertyChanged(nameof(CanEditTemporaryNetworkLive));
        OnPropertyChanged(nameof(NetworkTabOpacity));
        OnPropertyChanged(nameof(CanEditTemporarySharesLive));
        OnPropertyChanged(nameof(FoldersTabOpacity));
        OnPropertyChanged(nameof(CanUseSingleCopyShare));
        OnPropertyChanged(nameof(TemporarySingleCopyTooltip));
        OnPropertyChanged(nameof(DeviceRedirectionOpacity));
        OnPropertyChanged(nameof(TemporaryDevicesTooltip));
        OnPropertyChanged(nameof(ComputeTabOpacity));
        OnPropertyChanged(nameof(ShowEmptySnapshotsHint));
        OnPropertyChanged(nameof(ShowSessionMountsSection));
        OnPropertyChanged(nameof(CanManageSessionMounts));
        OnPropertyChanged(nameof(SessionMountsOpacity));
        OnPropertyChanged(nameof(HasActiveSessionMounts));
        OnPropertyChanged(nameof(HasNoActiveSessionMounts));
    }

    private void SyncTemplateOptionsInPlace(IReadOnlyList<SoftwareTemplateRecord> templates)
    {
        List<TemplateOptionItem> desired = TemplateOptionItem.BuildDeduplicatedList(templates);
        string? selectedId = EditSelectedTemplate?.TemplateId ?? SelectedSandboxItem?.Profile.TemplateId;

        if (!TemplateOptionItem.ReconcileInPlace(TemplateOptions, desired))
        {
            return;
        }

        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            EditSelectedTemplate = TemplateOptions.Count > 0
                ? FindTemplateOption(selectedId)
                : null;
            _confirmedTemplateOption = EditSelectedTemplate;
        }
        finally
        {
            _suppressAutoSave = prevSuppress;
        }
    }

    private void SyncHostGpusInPlace(IReadOnlyList<HostGpuDeviceInfo> hostGpus)
    {
        bool identical = HostGpus.Count == hostGpus.Count;
        if (identical)
        {
            for (int i = 0; i < hostGpus.Count; i++)
            {
                if (!string.Equals(HostGpus[i].DeviceInterfacePath, hostGpus[i].DeviceInterfacePath, StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(HostGpus[i].Name, hostGpus[i].Name, StringComparison.Ordinal))
                {
                    identical = false;
                    break;
                }
            }
        }

        if (identical)
        {
            return;
        }

        string? selectedPath = EditSelectedGpuDevice is { IsAuto: false } current ? current.DeviceInterfacePath : null;
        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            HostGpus.Clear();
            for (int i = 0; i < hostGpus.Count; i++)
            {
                HostGpus.Add(new HostGpuOptionItem(hostGpus[i].Name, hostGpus[i].DeviceInterfacePath));
            }

            RebuildGpuDeviceOptions(selectedPath);
            EditSelectedGpuDevice = FindGpuDeviceOption(selectedPath);
        }
        finally
        {
            _suppressAutoSave = prevSuppress;
        }

        OnPropertyChanged(nameof(HasHostGpus));
        OnPropertyChanged(nameof(HasNoHostGpus));
        OnPropertyChanged(nameof(HasSingleHostGpu));
        OnPropertyChanged(nameof(HasMultipleHostGpus));
        OnPropertyChanged(nameof(ShowSingleHostGpuName));
        OnPropertyChanged(nameof(SingleHostGpuName));
        OnPropertyChanged(nameof(ShowGpuDevicePicker));
        OnPropertyChanged(nameof(CanToggleGpu));
        OnPropertyChanged(nameof(GpuToggleTooltip));
    }

    private void RebuildGpuDeviceOptions(string? savedSpecificPath)
    {
        List<HostGpuOptionItem> desired = [HostGpuOptionItem.CreateAuto()];
        bool savedFound = false;

        for (int i = 0; i < HostGpus.Count; i++)
        {
            HostGpuOptionItem hostGpu = HostGpus[i];
            desired.Add(hostGpu);
            if (!string.IsNullOrWhiteSpace(savedSpecificPath)
                && string.Equals(hostGpu.DeviceInterfacePath, savedSpecificPath, StringComparison.OrdinalIgnoreCase))
            {
                savedFound = true;
            }
        }

        if (!string.IsNullOrWhiteSpace(savedSpecificPath) && !savedFound)
        {
            desired.Add(new HostGpuOptionItem(savedSpecificPath, savedSpecificPath, isAuto: false, isMissing: true));
        }

        bool identical = GpuDeviceOptions.Count == desired.Count;
        if (identical)
        {
            for (int i = 0; i < desired.Count; i++)
            {
                HostGpuOptionItem a = GpuDeviceOptions[i];
                HostGpuOptionItem b = desired[i];
                if (a.IsAuto != b.IsAuto
                    || a.IsMissing != b.IsMissing
                    || !string.Equals(a.DeviceInterfacePath, b.DeviceInterfacePath, StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(a.Name, b.Name, StringComparison.Ordinal))
                {
                    identical = false;
                    break;
                }
            }
        }

        if (identical)
        {
            return;
        }

        GpuDeviceOptions.Clear();
        for (int i = 0; i < desired.Count; i++)
        {
            GpuDeviceOptions.Add(desired[i]);
        }
    }

    private SandboxListItemViewModel? FindListItem(string sandboxId)
    {
        for (int i = 0; i < Sandboxes.Count; i++)
        {
            if (string.Equals(Sandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return Sandboxes[i];
            }
        }

        return null;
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

    private HostGpuOptionItem? FindGpuDeviceOption(string? interfacePath)
    {
        if (GpuDeviceOptions.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(interfacePath))
        {
            for (int i = 0; i < GpuDeviceOptions.Count; i++)
            {
                if (!GpuDeviceOptions[i].IsAuto
                    && string.Equals(GpuDeviceOptions[i].DeviceInterfacePath, interfacePath, StringComparison.OrdinalIgnoreCase))
                {
                    return GpuDeviceOptions[i];
                }
            }
        }

        return GpuDeviceOptions[0];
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

        return ClipboardOptions[1];
    }

    internal static string BuildDefaultGuestMountPath(string hostPath)
    {
        string trimmed = hostPath.Trim().TrimEnd('\\', '/');
        string folderName = Path.GetFileName(trimmed);
        if (string.IsNullOrWhiteSpace(folderName))
        {
            folderName = "Shared";
        }

        return $@"{SandvisorConstants.DefaultGuestSharesRoot}\{folderName}";
    }

    internal static bool AreProfilesEquivalent(SandboxProfile? left, SandboxProfile? right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is null || right is null)
        {
            return false;
        }

        return string.Equals(left.Id, right.Id, StringComparison.Ordinal)
            && string.Equals(left.Name, right.Name, StringComparison.Ordinal)
            && string.Equals(left.TemplateId, right.TemplateId, StringComparison.Ordinal)
            && left.LifecycleMode == right.LifecycleMode
            && string.Equals(left.ActiveVhdxPath, right.ActiveVhdxPath, StringComparison.Ordinal)
            && string.Equals(left.SavedStateFilePath, right.SavedStateFilePath, StringComparison.Ordinal)
            && Equals(left.Resources, right.Resources)
            && Equals(left.Gpu, right.Gpu)
            && Equals(left.Redirection, right.Redirection)
            && string.Equals(left.BorderAccentHex, right.BorderAccentHex, StringComparison.OrdinalIgnoreCase)
            && left.PinnedOnHome == right.PinnedOnHome
            && left.EnableBehaviorMonitoring == right.EnableBehaviorMonitoring
            && left.EnableApiHooking == right.EnableApiHooking
            && AreNetworksEquivalent(left.Network, right.Network)
            && SequenceEqualsSafe(left.SharedFolders, right.SharedFolders)
            && SequenceEqualsSafe(left.Snapshots, right.Snapshots);
    }

    internal static bool AreNetworksEquivalent(NetworkProfileConfig? left, NetworkProfileConfig? right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is null || right is null)
        {
            return false;
        }

        return left.Mode == right.Mode
            && string.Equals(left.ExternalAdapterName, right.ExternalAdapterName, StringComparison.Ordinal)
            && string.Equals(left.VpnAdapterId, right.VpnAdapterId, StringComparison.OrdinalIgnoreCase)
            && string.Equals(left.VpnAdapterName, right.VpnAdapterName, StringComparison.Ordinal)
            && SequenceEqualsSafe(left.WhitelistRules, right.WhitelistRules)
            && SequenceEqualsSafe(left.PortMappings, right.PortMappings);
    }

    private static bool SequenceEqualsSafe<T>(IReadOnlyList<T>? left, IReadOnlyList<T>? right)
    {
        int leftCount = left?.Count ?? 0;
        int rightCount = right?.Count ?? 0;
        if (leftCount != rightCount)
        {
            return false;
        }

        for (int i = 0; i < leftCount; i++)
        {
            if (!EqualityComparer<T>.Default.Equals(left![i], right![i]))
            {
                return false;
            }
        }

        return true;
    }
}
