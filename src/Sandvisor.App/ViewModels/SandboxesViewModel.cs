using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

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
    private readonly Action<string, string, bool> _showToast;
    private readonly Action<string> _showErrorDialog;
    private readonly Action<ModalDialogViewModel> _showDialog;
    private readonly Action _closeDialog;
    private readonly Action _openNewSandboxWizard;
    private readonly Action<string> _openInInspector;
    private readonly SemaphoreSlim _saveLock = new(1, 1);
    private readonly object _autoSaveSync = new();

    private SandboxProfile? _lastLoadedProfile;
    private TemplateOptionItem? _confirmedTemplateOption;
    private string _defaultBorderAccentHex = "#0066CC";
    private bool _defaultBehaviorMonitoring = true;
    private bool _loadingSelection;
    private bool _suppressAutoSave;
    private bool _adaptersLoaded;
    private bool _vpnAdaptersLoaded;
    private CancellationTokenSource? _debounceCts;
    private Task _debounceTask = Task.CompletedTask;
    private Task _saveLoopTask = Task.CompletedTask;
    private bool _saveLoopRunning;
    private bool _resaveRequested;
    private string? _pendingApplyingMessage;
    private bool _disposed;
    private TelemetrySummaryResponse? _lastStatusSummary;
    private readonly ProcessIconCache _iconCache = new();
    private readonly Dictionary<string, SandboxBusyAction> _busyBySandboxId = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, RunningSandboxInfo> _runningById = new(StringComparer.OrdinalIgnoreCase);
    private double _expandedSandboxListWidth = DefaultSandboxListWidth;

    public event Action? ActivityStatusChanged;

    public SandboxesViewModel(
        ISandvisorBackendClient backend,
        IRailSessionController railController,
        Func<Task> refreshStateAsync,
        Func<RunningSandboxInfo, DeviceRedirectionSettings, CancellationToken, Task<bool>> attachRailAsync,
        Action<string, string, bool> showToast,
        Action<string> showErrorDialog,
        Action<ModalDialogViewModel> showDialog,
        Action closeDialog,
        Action openNewSandboxWizard,
        Action<string> openInInspector)
    {
        _backend = backend;
        _railController = railController;
        _refreshStateAsync = refreshStateAsync;
        _attachRailAsync = attachRailAsync;
        _showToast = showToast;
        _showErrorDialog = showErrorDialog;
        _showDialog = showDialog;
        _closeDialog = closeDialog;
        _openNewSandboxWizard = openNewSandboxWizard;
        _openInInspector = openInInspector;

        _loadingSelection = true;
        try
        {
            SelectedDetailTab = SandboxDetailTab.Status;
            EditName = string.Empty;
            EditBorderAccentHex = "#0066CC";
            EditEnableBehaviorMonitoring = true;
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

            NewRuleDescription = string.Empty;
            NewRuleRemotePrefix = string.Empty;
            NewRuleRemotePorts = "443";
            NewPortProtocol = "TCP";
            NewInternalPortText = "8080";
            NewExternalPortText = "8080";

            ProtocolOptions =
            [
                new ProtocolOptionItem("TCP"),
                new ProtocolOptionItem("UDP"),
                new ProtocolOptionItem("ANY"),
            ];
            SelectedNewRuleProtocol = ProtocolOptions[0];

            ClipboardOptions =
            [
                new ClipboardOptionItem(ClipboardMode.Disabled),
                new ClipboardOptionItem(ClipboardMode.HostToGuestOnly),
                new ClipboardOptionItem(ClipboardMode.Bidirectional),
            ];

            GpuModeOptions =
            [
                new GpuModeOptionItem(GpuMode.Disabled),
                new GpuModeOptionItem(GpuMode.Default),
                new GpuModeOptionItem(GpuMode.SpecificDevice),
                new GpuModeOptionItem(GpuMode.MirrorAll),
            ];

            HostAdapters.Add(new AdapterOptionItem(null));
            EditSelectedAdapter = HostAdapters[0];

            ColorSwatches = ColorSwatchItem.CreatePalette(EditBorderAccentHex);
            EditSelectedClipboardMode = ClipboardOptions[0];
            EditSelectedGpuMode = GpuModeOptions[0];
            EditNetworkMode = NetworkIsolationMode.InternetOnly;
        }
        finally
        {
            _loadingSelection = false;
        }
    }

    public int AutoSaveDebounceDelayMs { get; set; } = DefaultAutoSaveDebounceDelayMs;

    public ObservableCollection<SandboxListItemViewModel> Sandboxes { get; } = [];

    public ObservableCollection<TemplateOptionItem> TemplateOptions { get; } = [];

    public ObservableCollection<HostGpuOptionItem> HostGpus { get; } = [];

    public ObservableCollection<AdapterOptionItem> HostAdapters { get; } = [];

    public ObservableCollection<VpnAdapterOptionItem> HostVpnAdapters { get; } = [];

    public bool HasHostVpnAdapters => HostVpnAdapters.Count > 0;

    public bool HasNoHostVpnAdapters => HostVpnAdapters.Count == 0;

    public ObservableCollection<WhitelistRuleItemViewModel> EditWhitelistRules { get; } = [];

    public ObservableCollection<PortMappingItemViewModel> EditPortMappings { get; } = [];

    public ObservableCollection<SharedFolderItemViewModel> EditSharedFolders { get; } = [];

    public ObservableCollection<SnapshotItemViewModel> EditSnapshots { get; } = [];

    public ObservableCollection<StatusProcessTreeRowItem> StatusProcessTree { get; } = [];

    public bool HasStatusProcessTree => StatusProcessTree.Count > 0;

    public bool HasNoStatusProcessTree => StatusProcessTree.Count == 0;

    [ObservableProperty]
    public partial int StatusProcessCount { get; set; }

    [ObservableProperty]
    public partial int StatusFileCount { get; set; }

    [ObservableProperty]
    public partial int StatusRegistryCount { get; set; }

    [ObservableProperty]
    public partial int StatusNetworkCount { get; set; }

    public IReadOnlyList<ClipboardOptionItem> ClipboardOptions { get; }

    public IReadOnlyList<GpuModeOptionItem> GpuModeOptions { get; }

    public IReadOnlyList<ColorSwatchItem> ColorSwatches { get; }

    public IReadOnlyList<ProtocolOptionItem> ProtocolOptions { get; }

    public IReadOnlyList<string> PortProtocolOptions { get; } = ["TCP", "UDP"];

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
    [NotifyPropertyChangedFor(nameof(HasSelectedSandbox))]
    [NotifyPropertyChangedFor(nameof(HasNoSelectedSandbox))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxRunning))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxPersistent))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxTemporary))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxBusy))]
    [NotifyPropertyChangedFor(nameof(IsSelectedSandboxNotBusy))]
    [NotifyPropertyChangedFor(nameof(IsSelectedDotOn))]
    [NotifyPropertyChangedFor(nameof(IsSelectedDotOff))]
    [NotifyPropertyChangedFor(nameof(IsSelectedDotBlue))]
    [NotifyPropertyChangedFor(nameof(SelectedBusyStatusText))]
    [NotifyPropertyChangedFor(nameof(CanLaunchSelected))]
    [NotifyPropertyChangedFor(nameof(CanStopSelected))]
    [NotifyPropertyChangedFor(nameof(CanCompactSelected))]
    [NotifyPropertyChangedFor(nameof(CanHibernateSelected))]
    [NotifyPropertyChangedFor(nameof(CanSnapshotSelected))]
    [NotifyPropertyChangedFor(nameof(CanDeleteSelected))]
    [NotifyPropertyChangedFor(nameof(CanRestartSelectedNow))]
    [NotifyPropertyChangedFor(nameof(CanEditSelectedTemplate))]
    [NotifyPropertyChangedFor(nameof(TemplateSelectorTooltip))]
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

    public bool CanRestartSelectedNow => IsSelectedSandboxRunning
        && IsSelectedSandboxPersistent
        && EditLifecycleMode == LifecycleMode.Persistent
        && !IsSelectedSandboxBusy
        && !IsApplyingSettings;

    public bool CanEditSelectedTemplate => IsSelectedSandboxPersistent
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

    private bool IsTemporaryNatLiveFamily => IsSelectedSandboxTemporary
        && EditNetworkMode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat;

    private bool IsTemporaryVpnOrAirGappedLiveFamily => IsSelectedSandboxTemporary
        && EditNetworkMode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel;

    public bool CanEditTemporaryNetworkLive => !IsSelectedSandboxTemporary
        || IsTemporaryNatLiveFamily
        || IsTemporaryVpnOrAirGappedLiveFamily;

    public double NetworkTabOpacity => CanEditTemporaryNetworkLive ? 1.0 : 0.42;

    public bool CanSelectNetAirGapped => !IsSelectedSandboxTemporary || IsTemporaryVpnOrAirGappedLiveFamily;

    public bool CanSelectNetInternetOnly => !IsSelectedSandboxTemporary || IsTemporaryNatLiveFamily;

    public bool CanSelectNetStandardNat => !IsSelectedSandboxTemporary || IsTemporaryNatLiveFamily;

    public bool CanSelectNetTransparent => !IsSelectedSandboxTemporary;

    public bool CanSelectNetVpnTunnel => !IsSelectedSandboxTemporary || IsTemporaryVpnOrAirGappedLiveFamily;

    public string? TemporaryNetworkModeTooltip => IsTemporaryVpnOrAirGappedLiveFamily
        ? Loc.Instance.SandboxesTempVpnNetworkModeTooltip
        : IsSelectedSandboxTemporary
            ? Loc.Instance.SandboxesTempNetworkModeTooltip
            : null;

    public string? NetAirGappedTooltip => CanSelectNetAirGapped ? null : TemporaryNetworkModeTooltip;

    public string? NetInternetOnlyTooltip => CanSelectNetInternetOnly ? null : TemporaryNetworkModeTooltip;

    public string? NetStandardNatTooltip => CanSelectNetStandardNat ? null : TemporaryNetworkModeTooltip;

    public string? NetTransparentTooltip => CanSelectNetTransparent ? null : TemporaryNetworkModeTooltip;

    public string? NetVpnTunnelTooltip => CanSelectNetVpnTunnel ? null : TemporaryNetworkModeTooltip;

    public bool CanEditPortForwarding => !IsSelectedSandboxTemporary;

    public double PortForwardingOpacity => IsSelectedSandboxTemporary && CanEditTemporaryNetworkLive ? 0.46 : 1.0;

    public string? TemporaryPortForwardingTooltip => IsSelectedSandboxTemporary
        ? Loc.Instance.SandboxesTempPortForwardingTooltip
        : null;

    public bool CanEditTemporarySharesLive => !IsSelectedSandboxTemporary
        || SelectedSandboxItem is { HasPlan9Device: true };

    public double FoldersTabOpacity => CanEditTemporarySharesLive ? 1.0 : 0.42;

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

    public bool IsSelectedSandboxPersistent => SelectedSandboxItem is { IsPersistentProfile: true };

    public bool IsSelectedSandboxTemporary => SelectedSandboxItem is { IsTemporaryEphemeral: true };

    public bool IsSelectedSandboxBusy => SelectedSandboxItem is { IsBusy: true };

    public bool IsSelectedSandboxNotBusy => !IsSelectedSandboxBusy;

    public bool IsSelectedDotOn => SelectedSandboxItem is { IsDotOn: true };

    public bool IsSelectedDotOff => SelectedSandboxItem is { IsDotOff: true };

    public bool IsSelectedDotBlue => SelectedSandboxItem is { IsDotBlue: true };

    public string SelectedBusyStatusText => SelectedSandboxItem?.BusyStatusText ?? string.Empty;

    public bool CanLaunchSelected => SelectedSandboxItem is { IsBusy: false };

    public bool CanStopSelected => SelectedSandboxItem is { IsRunning: true, IsBusy: false };

    public bool CanCompactSelected => SelectedSandboxItem is
    {
        IsRunning: false,
        IsPersistentProfile: true,
        LifecycleMode: LifecycleMode.Persistent,
        IsBusy: false,
    } && !string.IsNullOrWhiteSpace(SelectedSandboxItem.Profile.ActiveVhdxPath);

    public bool CanHibernateSelected => SelectedSandboxItem is
    {
        IsRunning: true,
        IsPersistentProfile: true,
        LifecycleMode: LifecycleMode.Persistent,
        IsBusy: false,
        CanSaveState: true,
    };

    public bool CanSnapshotSelected => SelectedSandboxItem is
    {
        IsRunning: false,
        IsPersistentProfile: true,
        LifecycleMode: LifecycleMode.Persistent,
        IsBusy: false,
    };

    public bool CanDeleteSelected => SelectedSandboxItem is { IsPersistentProfile: true, IsBusy: false };

    public string HibernateTooltip => SelectedSandboxItem is
    {
        IsRunning: true,
        IsPersistentProfile: true,
        LifecycleMode: LifecycleMode.Persistent,
        CanSaveState: false,
    }
        ? Loc.Instance.SandboxesHibernateUnavailableTooltip
        : Loc.Instance.SandboxesHibernateTooltip;

    public string SnapshotTooltip => SelectedSandboxItem is { IsRunning: true }
        ? Loc.Instance.SandboxesSnapshotStopFirstTooltip
        : SelectedSandboxItem is { LifecycleMode: LifecycleMode.Ephemeral }
            ? Loc.Instance.SandboxesSnapshotPersistentOnlyTooltip
            : Loc.Instance.SandboxesCreateSnapshotTooltip;

    public string CompactTooltip => SelectedSandboxItem is { IsRunning: true }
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

    public bool HasWhitelistRules => EditWhitelistRules.Count > 0;

    public bool HasNoWhitelistRules => EditWhitelistRules.Count == 0;

    public bool HasPortMappings => EditPortMappings.Count > 0;

    public bool HasNoPortMappings => EditPortMappings.Count == 0;

    public bool HasSharedFolders => EditSharedFolders.Count > 0;

    public bool HasNoSharedFolders => EditSharedFolders.Count == 0;

    public bool HasSnapshots => EditSnapshots.Count > 0;

    public bool HasNoSnapshots => EditSnapshots.Count == 0;

    public bool HasHostGpus => HostGpus.Count > 0;

    public bool HasNoHostGpus => HostGpus.Count == 0;

    // ---------- General Tab Fields ----------

    [ObservableProperty]
    public partial string EditName { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEditEphemeral))]
    [NotifyPropertyChangedFor(nameof(IsEditPersistent))]
    [NotifyPropertyChangedFor(nameof(CanRestartSelectedNow))]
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
    public partial bool EditEnableBehaviorMonitoring { get; set; }

    // ---------- Integrated Network Tab Fields ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEditNetAirGapped))]
    [NotifyPropertyChangedFor(nameof(IsEditNetInternetOnly))]
    [NotifyPropertyChangedFor(nameof(IsEditNetStandardNat))]
    [NotifyPropertyChangedFor(nameof(IsEditNetTransparent))]
    [NotifyPropertyChangedFor(nameof(IsEditNetVpnTunnel))]
    [NotifyPropertyChangedFor(nameof(ShowNatRulesSection))]
    public partial NetworkIsolationMode EditNetworkMode { get; set; }

    public bool IsEditNetAirGapped => EditNetworkMode == NetworkIsolationMode.AirGapped;

    public bool IsEditNetInternetOnly => EditNetworkMode == NetworkIsolationMode.InternetOnly;

    public bool IsEditNetStandardNat => EditNetworkMode == NetworkIsolationMode.StandardNat;

    public bool IsEditNetTransparent => EditNetworkMode == NetworkIsolationMode.Transparent;

    public bool IsEditNetVpnTunnel => EditNetworkMode == NetworkIsolationMode.VpnTunnel;

    public bool ShowNatRulesSection => EditNetworkMode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat;

    [ObservableProperty]
    public partial AdapterOptionItem? EditSelectedAdapter { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelectedVpnAdapter))]
    [NotifyPropertyChangedFor(nameof(IsSelectedVpnAdapterUp))]
    [NotifyPropertyChangedFor(nameof(IsSelectedVpnAdapterOffline))]
    [NotifyPropertyChangedFor(nameof(SelectedVpnAdapterStatusText))]
    public partial VpnAdapterOptionItem? EditSelectedVpnAdapter { get; set; }

    public bool HasSelectedVpnAdapter => EditSelectedVpnAdapter is not null;

    public bool IsSelectedVpnAdapterUp => EditSelectedVpnAdapter is { IsUp: true };

    public bool IsSelectedVpnAdapterOffline => EditSelectedVpnAdapter is { IsDisconnected: true };

    public string SelectedVpnAdapterStatusText => EditSelectedVpnAdapter?.StatusText ?? string.Empty;

    [ObservableProperty]
    public partial string NewRuleDescription { get; set; }

    [ObservableProperty]
    public partial string NewRuleRemotePrefix { get; set; }

    [ObservableProperty]
    public partial ProtocolOptionItem? SelectedNewRuleProtocol { get; set; }

    [ObservableProperty]
    public partial string NewRuleRemotePorts { get; set; }

    [ObservableProperty]
    public partial string NewPortProtocol { get; set; }

    [ObservableProperty]
    public partial string NewInternalPortText { get; set; }

    [ObservableProperty]
    public partial string NewExternalPortText { get; set; }

    // ---------- Folders & Devices Tab Fields ----------

    [ObservableProperty]
    public partial string NewShareHostPath { get; set; }

    [ObservableProperty]
    public partial string NewShareGuestMountPath { get; set; }

    [ObservableProperty]
    public partial bool NewShareReadOnly { get; set; }

    [ObservableProperty]
    public partial bool NewShareUseSingleCopy { get; set; }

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
    [NotifyPropertyChangedFor(nameof(IsSpecificGpuDeviceMode))]
    public partial bool EditGpuEnabled { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSpecificGpuDeviceMode))]
    public partial GpuModeOptionItem? EditSelectedGpuMode { get; set; }

    public bool IsSpecificGpuDeviceMode => EditGpuEnabled && EditSelectedGpuMode?.Value == GpuMode.SpecificDevice;

    [ObservableProperty]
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
        _defaultBehaviorMonitoring = state.Settings.EnableBehaviorMonitoring;

        _runningById.Clear();
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            _runningById[runningSandboxes[i].SandboxId] = runningSandboxes[i];
        }

        SyncTemplateOptionsInPlace(state.Templates);
        SyncHostGpusInPlace(hostGpus);

        string? previousSelectedId = SelectedSandboxItem?.Id;

        // Reconcile Sandboxes list IN PLACE so background polling never resets selection or wipes edits.
        // Include BOTH persistent sandbox profiles AND active running ephemeral sandboxes so Home and
        // Sandboxes stay 100% synchronized.
        Dictionary<string, SandboxProfile> incomingById = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> temporaryIds = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            incomingById[state.Sandboxes[i].Id] = state.Sandboxes[i];
        }

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.State == SandboxInstanceState.Maintenance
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
            SandboxListItemViewModel? existingItem = FindListItem(running.SandboxId);
            if (existingItem is not null)
            {
                existingItem.Profile = transientProfile;
                existingItem.IsRunning = true;
                existingItem.CanSaveState = running.CanSaveState;
                existingItem.HasPlan9Device = running.HasPlan9Device;
                existingItem.BusyAction = busyAction;
            }
            else
            {
                var created = new SandboxListItemViewModel(
                    transientProfile,
                    isRunning: true,
                    isTemporaryEphemeral: true,
                    canSaveState: running.CanSaveState,
                    hasPlan9Device: running.HasPlan9Device)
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
            bool canSaveState = runInfo?.CanSaveState ?? false;
            bool hasPlan9Device = runInfo?.HasPlan9Device ?? false;
            SandboxBusyAction busyAction = GetBusyAction(profile.Id);
            SandboxListItemViewModel? existingItem = FindListItem(profile.Id);
            if (existingItem is not null)
            {
                existingItem.Profile = profile;
                existingItem.IsRunning = isRunning;
                existingItem.CanSaveState = canSaveState;
                existingItem.HasPlan9Device = hasPlan9Device;
                existingItem.BusyAction = busyAction;
            }
            else
            {
                var created = new SandboxListItemViewModel(
                    profile,
                    isRunning,
                    isTemporaryEphemeral: false,
                    canSaveState: canSaveState,
                    hasPlan9Device: hasPlan9Device)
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

            if (!nextSelection.IsRunning && HasPendingRestartNotice)
            {
                ClearPendingRestartNotice();
            }

            NotifySelectionRuntimeProperties();
        }
        else
        {
            _lastLoadedProfile = null;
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
                ProcessorCount: Math.Clamp(settings.DefaultProcessorCount, 1, Environment.ProcessorCount),
                MemoryLimitMb: Math.Clamp(settings.DefaultMemoryLimitMb, 1024, 65536)),
            Gpu: new GpuSettings(settings.DefaultGpuMode, EnableHostDriverStore: settings.DefaultGpuMode != GpuMode.Disabled),
            Network: running.EffectiveNetwork ?? new NetworkProfileConfig(running.NetworkMode),
            Redirection: new DeviceRedirectionSettings(Clipboard: settings.DefaultClipboardMode),
            SharedFolders: running.ActiveSharedFolders ?? [],
            Snapshots: [],
            BorderAccentHex: string.IsNullOrWhiteSpace(running.BorderAccentHex) ? "#0066CC" : running.BorderAccentHex,
            PinnedOnHome: false,
            CreatedAtUtc: running.StartedAtUtc,
            LastUsedAtUtc: running.StartedAtUtc,
            EnableBehaviorMonitoring: running.IsTelemetryEnabled);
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
        string? sandboxId = SelectedSandboxItem?.Id;
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            ApplyStatusTelemetry(null);
            return;
        }

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetSandboxTelemetrySummary, SandboxId: sandboxId),
            cancellationToken);

        if (!string.Equals(SelectedSandboxItem?.Id, sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        ApplyStatusTelemetry(response.Success ? response.TelemetrySummary : null);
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

        for (int i = 0; i < HostAdapters.Count; i++)
        {
            HostAdapters[i].RefreshLocalizedText();
        }

        for (int i = 0; i < HostVpnAdapters.Count; i++)
        {
            HostVpnAdapters[i].RefreshLocalizedText();
        }

        for (int i = 0; i < EditSharedFolders.Count; i++)
        {
            EditSharedFolders[i].RefreshLocalizedText();
        }

        for (int i = 0; i < EditSnapshots.Count; i++)
        {
            EditSnapshots[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ClipboardOptions.Count; i++)
        {
            ClipboardOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < GpuModeOptions.Count; i++)
        {
            GpuModeOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ProtocolOptions.Count; i++)
        {
            ProtocolOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < EditWhitelistRules.Count; i++)
        {
            EditWhitelistRules[i].RefreshLocalizedText();
        }

        OnPropertyChanged(nameof(SelectedStatusText));
        OnPropertyChanged(nameof(HibernateTooltip));
        OnPropertyChanged(nameof(SnapshotTooltip));
        OnPropertyChanged(nameof(CompactTooltip));
        OnPropertyChanged(nameof(TemplateSelectorTooltip));
        OnPropertyChanged(nameof(SandboxListToggleTooltip));
        OnPropertyChanged(nameof(TemporaryPersistentOnlyTooltip));
        OnPropertyChanged(nameof(TemporaryNetworkModeTooltip));
        OnPropertyChanged(nameof(NetAirGappedTooltip));
        OnPropertyChanged(nameof(NetInternetOnlyTooltip));
        OnPropertyChanged(nameof(NetStandardNatTooltip));
        OnPropertyChanged(nameof(NetTransparentTooltip));
        OnPropertyChanged(nameof(NetVpnTunnelTooltip));
        OnPropertyChanged(nameof(SelectedVpnAdapterStatusText));
        OnPropertyChanged(nameof(TemporaryPortForwardingTooltip));
        OnPropertyChanged(nameof(TemporarySingleCopyTooltip));
        OnPropertyChanged(nameof(TemporaryDevicesTooltip));
        OnPropertyChanged(nameof(EditProcessorCountDisplay));
        OnPropertyChanged(nameof(EditMemoryLimitDisplay));
        OnPropertyChanged(nameof(SnapshotNamePlaceholder));
    }

    public async Task WaitForPendingSaveAsync()
    {
        while (true)
        {
            Task debounceTask;
            Task saveTask;
            lock (_autoSaveSync)
            {
                debounceTask = _debounceTask;
                saveTask = _saveLoopTask;
                if (debounceTask.IsCompleted
                    && saveTask.IsCompleted
                    && !_saveLoopRunning
                    && !_resaveRequested
                    && _debounceCts is null)
                {
                    return;
                }
            }

            await debounceTask;
            await saveTask;
        }
    }

    public void Dispose()
    {
        bool disposeLockNow;
        lock (_autoSaveSync)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            _debounceCts?.Cancel();
            _debounceCts?.Dispose();
            _debounceCts = null;
            _resaveRequested = false;
            disposeLockNow = !_saveLoopRunning;
        }

        if (disposeLockNow)
        {
            _saveLock.Dispose();
        }

        _iconCache.Dispose();
    }

    partial void OnSelectedSandboxItemChanged(SandboxListItemViewModel? value)
    {
        CancelPendingDebounce();
        ClearPendingRestartNotice();

        for (int i = 0; i < Sandboxes.Count; i++)
        {
            Sandboxes[i].IsSelected = ReferenceEquals(Sandboxes[i], value);
        }

        LoadEditorFromProfile(value?.Profile);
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

            if (!_vpnAdaptersLoaded || IsEditNetVpnTunnel)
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

    partial void OnEditNameChanged(string value)
    {
        TriggerAutoSave(debounce: true, Loc.Instance.SandboxesApplyingSettings);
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

        if (!IsSelectedSandboxPersistent || SelectedSandboxItem is null)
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
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditNetworkModeChanged(NetworkIsolationMode value)
    {
        if (value == NetworkIsolationMode.Transparent && !_adaptersLoaded)
        {
            _ = RefreshHostAdaptersAsync();
        }

        if (value == NetworkIsolationMode.VpnTunnel)
        {
            if (EditSelectedVpnAdapter is null && HostVpnAdapters.Count > 0)
            {
                bool prevSuppress = _suppressAutoSave;
                _suppressAutoSave = true;
                try
                {
                    EditSelectedVpnAdapter = VpnAdapterOptionItem.PickDefaultOption(HostVpnAdapters);
                }
                finally
                {
                    _suppressAutoSave = prevSuppress;
                }
            }

            if (!_vpnAdaptersLoaded)
            {
                _ = RefreshHostVpnAdaptersAsync();
            }
        }

        OnPropertyChanged(nameof(CanEditTemporaryNetworkLive));
        OnPropertyChanged(nameof(NetworkTabOpacity));
        OnPropertyChanged(nameof(CanSelectNetAirGapped));
        OnPropertyChanged(nameof(CanSelectNetInternetOnly));
        OnPropertyChanged(nameof(CanSelectNetStandardNat));
        OnPropertyChanged(nameof(CanSelectNetTransparent));
        OnPropertyChanged(nameof(CanSelectNetVpnTunnel));
        OnPropertyChanged(nameof(TemporaryNetworkModeTooltip));
        OnPropertyChanged(nameof(NetAirGappedTooltip));
        OnPropertyChanged(nameof(NetInternetOnlyTooltip));
        OnPropertyChanged(nameof(NetStandardNatTooltip));
        OnPropertyChanged(nameof(NetTransparentTooltip));
        OnPropertyChanged(nameof(NetVpnTunnelTooltip));
        OnPropertyChanged(nameof(PortForwardingOpacity));
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingNetwork);
    }

    partial void OnEditSelectedAdapterChanged(AdapterOptionItem? value)
    {
        if (value is null || EditNetworkMode != NetworkIsolationMode.Transparent)
        {
            return;
        }

        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingNetwork);
    }

    partial void OnEditSelectedVpnAdapterChanged(VpnAdapterOptionItem? value)
    {
        if (value is null || EditNetworkMode != NetworkIsolationMode.VpnTunnel)
        {
            return;
        }

        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingNetwork);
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

        _suppressAutoSave = true;
        try
        {
            if (value && (EditSelectedGpuMode is null || EditSelectedGpuMode.Value == GpuMode.Disabled))
            {
                EditSelectedGpuMode = GpuModeOptions[1];
            }
            else if (!value)
            {
                EditSelectedGpuMode = GpuModeOptions[0];
            }
        }
        finally
        {
            _suppressAutoSave = false;
        }

        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditSelectedGpuModeChanged(GpuModeOptionItem? value)
    {
        if (_loadingSelection || _suppressAutoSave || value is null)
        {
            return;
        }

        _suppressAutoSave = true;
        try
        {
            bool enabled = value.Value != GpuMode.Disabled;
            if (EditGpuEnabled != enabled)
            {
                EditGpuEnabled = enabled;
            }
        }
        finally
        {
            _suppressAutoSave = false;
        }

        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingSettings);
    }

    partial void OnEditSelectedGpuDeviceChanged(HostGpuOptionItem? value)
    {
        if (value is null || !IsSpecificGpuDeviceMode)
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
            return;
        }

        string currentGuest = NewShareGuestMountPath.Trim();
        if (string.IsNullOrWhiteSpace(currentGuest)
            || currentGuest.StartsWith(SandvisorConstants.DefaultGuestSharesRoot + @"\", StringComparison.OrdinalIgnoreCase))
        {
            NewShareGuestMountPath = BuildDefaultGuestMountPath(trimmed);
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
        _openNewSandboxWizard();
    }

    [RelayCommand]
    private void SelectTabStatus()
    {
        SelectedDetailTab = SandboxDetailTab.Status;
    }

    [RelayCommand]
    private void OpenSelectedInInspector()
    {
        if (SelectedSandboxItem is not null)
        {
            _openInInspector(SelectedSandboxItem.Id);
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
    private void SetEditNetworkMode(string? modeName)
    {
        if (!Enum.TryParse(modeName, ignoreCase: true, out NetworkIsolationMode mode))
        {
            return;
        }

        if (IsSelectedSandboxTemporary)
        {
            bool allowed = mode switch
            {
                NetworkIsolationMode.AirGapped => CanSelectNetAirGapped,
                NetworkIsolationMode.InternetOnly => CanSelectNetInternetOnly,
                NetworkIsolationMode.StandardNat => CanSelectNetStandardNat,
                NetworkIsolationMode.Transparent => CanSelectNetTransparent,
                NetworkIsolationMode.VpnTunnel => CanSelectNetVpnTunnel,
                _ => false,
            };

            if (!allowed)
            {
                return;
            }
        }

        EditNetworkMode = mode;
    }

    [RelayCommand]
    private void SelectBorderSwatch(string? hex)
    {
        if (!string.IsNullOrWhiteSpace(hex))
        {
            EditBorderAccentHex = hex;
        }
    }

    // ---------- Network Whitelist, Port Forwarding & Adapters ----------

    [RelayCommand]
    private async Task RefreshHostAdaptersAsync()
    {
        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.EnumerateHostAdapters));

        if (!response.Success)
        {
            AppDiagnostics.Warning("Sandboxes", $"EnumerateHostAdapters failed: {response.ErrorMessage}");
            return;
        }

        _adaptersLoaded = true;
        string? currentAdapter = EditSelectedAdapter?.AdapterName;

        HostAdapters.Clear();
        HostAdapters.Add(new AdapterOptionItem(null));
        AdapterOptionItem? restored = HostAdapters[0];

        if (response.HostNetworkAdapters is not null)
        {
            for (int i = 0; i < response.HostNetworkAdapters.Count; i++)
            {
                string adapter = response.HostNetworkAdapters[i];
                if (string.IsNullOrWhiteSpace(adapter))
                {
                    continue;
                }

                var option = new AdapterOptionItem(adapter);
                HostAdapters.Add(option);
                if (currentAdapter is not null
                    && string.Equals(adapter, currentAdapter, StringComparison.OrdinalIgnoreCase))
                {
                    restored = option;
                }
            }
        }

        if (currentAdapter is not null && ReferenceEquals(restored, HostAdapters[0]))
        {
            var customOption = new AdapterOptionItem(currentAdapter);
            HostAdapters.Add(customOption);
            restored = customOption;
        }

        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            EditSelectedAdapter = restored;
        }
        finally
        {
            _suppressAutoSave = prevSuppress;
        }
    }

    [RelayCommand]
    private Task RefreshHostVpnAdaptersAsync()
    {
        return RefreshHostVpnAdaptersAsync(CancellationToken.None);
    }

    public async Task RefreshHostVpnAdaptersAsync(CancellationToken cancellationToken)
    {
        IReadOnlyList<HostVpnAdapterInfo> adapters;
        try
        {
            adapters = await _backend.EnumerateHostVpnAdaptersAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Sandboxes", "EnumerateHostVpnAdapters failed.", ex);
            return;
        }

        _vpnAdaptersLoaded = true;
        RunOnUiThread(() => ApplyHostVpnAdaptersInPlace(adapters));
    }

    private void ApplyHostVpnAdaptersInPlace(IReadOnlyList<HostVpnAdapterInfo> adapters)
    {
        if (_disposed)
        {
            return;
        }

        NetworkProfileConfig? savedNet = SelectedSandboxItem?.Profile.Network;
        bool hadSelected = EditSelectedVpnAdapter is not null;
        string? preferredId = EditSelectedVpnAdapter?.Id ?? savedNet?.VpnAdapterId;
        string? preferredName = EditSelectedVpnAdapter?.Name ?? savedNet?.VpnAdapterName;
        bool shouldPreserve = EditNetworkMode == NetworkIsolationMode.VpnTunnel
            || savedNet is { Mode: NetworkIsolationMode.VpnTunnel };

        VpnAdapterOptionItem.ReconcileInPlace(
            HostVpnAdapters,
            adapters,
            preserveAdapterId: shouldPreserve ? preferredId : null,
            preserveAdapterName: shouldPreserve ? preferredName : null);

        VpnAdapterOptionItem? match = VpnAdapterOptionItem.FindMatching(HostVpnAdapters, preferredId, preferredName)
            ?? VpnAdapterOptionItem.PickDefaultOption(HostVpnAdapters);

        bool autoSelectNewDefault = !hadSelected
            && EditNetworkMode == NetworkIsolationMode.VpnTunnel
            && string.IsNullOrWhiteSpace(savedNet?.VpnAdapterId)
            && string.IsNullOrWhiteSpace(savedNet?.VpnAdapterName)
            && match is not null;

        if (!ReferenceEquals(EditSelectedVpnAdapter, match))
        {
            if (autoSelectNewDefault)
            {
                EditSelectedVpnAdapter = match;
            }
            else
            {
                bool prevSuppress = _suppressAutoSave;
                _suppressAutoSave = true;
                try
                {
                    EditSelectedVpnAdapter = match;
                }
                finally
                {
                    _suppressAutoSave = prevSuppress;
                }
            }
        }

        OnPropertyChanged(nameof(HasHostVpnAdapters));
        OnPropertyChanged(nameof(HasNoHostVpnAdapters));
        OnPropertyChanged(nameof(HasSelectedVpnAdapter));
        OnPropertyChanged(nameof(IsSelectedVpnAdapterUp));
        OnPropertyChanged(nameof(IsSelectedVpnAdapterOffline));
        OnPropertyChanged(nameof(SelectedVpnAdapterStatusText));
    }

    [RelayCommand]
    private void AddWhitelistRule()
    {
        if (IsSelectedSandboxTemporary && !CanEditTemporaryNetworkLive)
        {
            return;
        }

        string prefix = NewRuleRemotePrefix.Trim();
        if (string.IsNullOrWhiteSpace(prefix))
        {
            return;
        }

        string description = string.IsNullOrWhiteSpace(NewRuleDescription)
            ? prefix
            : NewRuleDescription.Trim();
        string protocol = string.IsNullOrWhiteSpace(SelectedNewRuleProtocol?.Value)
            ? "TCP"
            : SelectedNewRuleProtocol.Value.Trim();
        string ports = string.IsNullOrWhiteSpace(NewRuleRemotePorts) ? "*" : NewRuleRemotePorts.Trim();

        EditWhitelistRules.Add(new WhitelistRuleItemViewModel(new NetworkWhitelistRule(
            Id: Guid.NewGuid().ToString("N")[..10],
            Description: description,
            RemoteAddressPrefix: prefix,
            Protocol: protocol,
            RemotePorts: ports)));

        NewRuleDescription = string.Empty;
        NewRuleRemotePrefix = string.Empty;
        OnPropertyChanged(nameof(HasWhitelistRules));
        OnPropertyChanged(nameof(HasNoWhitelistRules));
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingNetwork);
    }

    [RelayCommand]
    private void RemoveWhitelistRule(WhitelistRuleItemViewModel? rule)
    {
        if (rule is null || (IsSelectedSandboxTemporary && !CanEditTemporaryNetworkLive))
        {
            return;
        }

        EditWhitelistRules.Remove(rule);
        OnPropertyChanged(nameof(HasWhitelistRules));
        OnPropertyChanged(nameof(HasNoWhitelistRules));
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingNetwork);
    }

    [RelayCommand]
    private void AddPortMapping()
    {
        if (IsSelectedSandboxTemporary)
        {
            return;
        }

        if (!int.TryParse(NewInternalPortText.Trim(), out int parsedInternal)
            || !int.TryParse(NewExternalPortText.Trim(), out int parsedExternal))
        {
            return;
        }

        ushort internalPort = (ushort)Math.Clamp(parsedInternal, 1, 65535);
        ushort externalPort = (ushort)Math.Clamp(parsedExternal, 1, 65535);
        string protocol = string.IsNullOrWhiteSpace(NewPortProtocol) ? "TCP" : NewPortProtocol.Trim();

        EditPortMappings.Add(new PortMappingItemViewModel(new PortMappingRule(protocol, internalPort, externalPort)));
        OnPropertyChanged(nameof(HasPortMappings));
        OnPropertyChanged(nameof(HasNoPortMappings));
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingNetwork);
    }

    [RelayCommand]
    private void RemovePortMapping(PortMappingItemViewModel? mapping)
    {
        if (mapping is null || IsSelectedSandboxTemporary)
        {
            return;
        }

        EditPortMappings.Remove(mapping);
        OnPropertyChanged(nameof(HasPortMappings));
        OnPropertyChanged(nameof(HasNoPortMappings));
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingNetwork);
    }

    // ---------- Shared Folders ----------

    [RelayCommand]
    private void AddSharedFolder()
    {
        if (IsSelectedSandboxTemporary && !CanEditTemporarySharesLive)
        {
            return;
        }

        string hostPath = NewShareHostPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(hostPath))
        {
            return;
        }

        string guestMount = string.IsNullOrWhiteSpace(NewShareGuestMountPath)
            ? BuildDefaultGuestMountPath(hostPath)
            : NewShareGuestMountPath.Trim();

        var rule = new SharedFolderRule(
            Id: Guid.NewGuid().ToString("N"),
            HostPath: hostPath,
            GuestMountPath: guestMount,
            ReadOnly: NewShareReadOnly,
            UseSingleCopy: IsSelectedSandboxTemporary ? false : NewShareUseSingleCopy);

        EditSharedFolders.Add(new SharedFolderItemViewModel(rule));
        NewShareHostPath = string.Empty;
        NewShareGuestMountPath = string.Empty;
        OnPropertyChanged(nameof(HasSharedFolders));
        OnPropertyChanged(nameof(HasNoSharedFolders));
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingShares);
    }

    [RelayCommand]
    private void RemoveSharedFolder(SharedFolderItemViewModel? item)
    {
        if (item is null || (IsSelectedSandboxTemporary && !CanEditTemporarySharesLive))
        {
            return;
        }

        EditSharedFolders.Remove(item);
        OnPropertyChanged(nameof(HasSharedFolders));
        OnPropertyChanged(nameof(HasNoSharedFolders));
        TriggerAutoSave(debounce: false, Loc.Instance.SandboxesApplyingShares);
    }

    // ---------- Sandbox Lifecycle & Persistence ----------

    [RelayCommand]
    private async Task RestartSelectedNowAsync()
    {
        if (SelectedSandboxItem is null || !CanRestartSelectedNow)
        {
            return;
        }

        string id = SelectedSandboxItem.Id;
        string name = SelectedSandboxItem.Name;
        ClearPendingRestartNotice();
        await RestartSandboxAsync(id, name);
    }

    [RelayCommand]
    private async Task LaunchSelectedAsync()
    {
        if (SelectedSandboxItem is null || SelectedSandboxItem.IsBusy)
        {
            return;
        }

        SandboxProfile profile = SelectedSandboxItem.Profile;
        SetSandboxBusy(profile.Id, SandboxBusyAction.Starting);
        try
        {
            var launchReq = new LaunchSandboxRequest(
                TargetPath: null,
                Arguments: null,
                LifecycleMode: profile.LifecycleMode,
                SandboxId: profile.Id,
                TemplateId: string.IsNullOrWhiteSpace(profile.TemplateId) ? null : profile.TemplateId,
                NetworkOverride: profile.Network?.Mode);

            AppDiagnostics.Debug("Sandboxes", $"Launching selected sandbox '{profile.Id}' ({profile.Name}).");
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
                profile.Redirection ?? new DeviceRedirectionSettings(),
                CancellationToken.None);

            if (attached)
            {
                ShowToast(response.LaunchedSandbox.Name, SandvisorLocalizer.Format("Home.LaunchedStatus", response.LaunchedSandbox.Name));
            }

            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(profile.Id, SandboxBusyAction.None);
        }
    }

    [RelayCommand]
    private async Task StopSelectedAsync()
    {
        if (SelectedSandboxItem is null || SelectedSandboxItem.IsBusy)
        {
            return;
        }

        string id = SelectedSandboxItem.Id;
        string name = SelectedSandboxItem.Name;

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

            ClearPendingRestartNotice();
            ShowToast(Loc.Instance.SandboxesStop, Loc.FormatApp("Sandboxes.StoppedStatus", name));
            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(id, SandboxBusyAction.None);
        }
    }

    [RelayCommand]
    private async Task HibernateSelectedAsync()
    {
        if (SelectedSandboxItem is null || !CanHibernateSelected)
        {
            return;
        }

        string id = SelectedSandboxItem.Id;
        string name = SelectedSandboxItem.Name;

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

            ClearPendingRestartNotice();
            ShowToast(name, Loc.FormatApp("Sandboxes.HibernatedStatus", name));
            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(id, SandboxBusyAction.None);
        }
    }

    [RelayCommand]
    private async Task CreateSnapshotAsync()
    {
        if (SelectedSandboxItem is null || !CanSnapshotSelected)
        {
            return;
        }

        string sandboxId = SelectedSandboxItem.Id;
        string snapshotName = string.IsNullOrWhiteSpace(NewSnapshotName)
            ? Loc.FormatApp("Sandboxes.DefaultSnapshotNameFormat", DateTime.Now.ToString("yyyy-MM-dd HH:mm", CultureInfo.CurrentCulture))
            : NewSnapshotName.Trim();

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

            NewSnapshotName = string.Empty;
            OnPropertyChanged(nameof(SnapshotNamePlaceholder));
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
        if (!CanSnapshotSelected || SelectedSandboxItem is null || snapshot is null)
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
        if (!CanSnapshotSelected || SelectedSandboxItem is null || snapshot is null)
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
    private async Task CompactSelectedAsync()
    {
        if (SelectedSandboxItem is null || !CanCompactSelected)
        {
            return;
        }

        string sandboxId = SelectedSandboxItem.Id;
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
        if (SelectedSandboxItem is null)
        {
            return;
        }

        string id = SelectedSandboxItem.Id;
        string name = SelectedSandboxItem.Name;

        _showDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: Loc.Instance.DialogDeleteSandboxTitle,
            message: Loc.FormatApp("Dialog.DeleteSandboxMessage", name),
            primaryLabel: Loc.Instance.SandboxesDelete,
            close: _closeDialog,
            isPrimaryDanger: true,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: () => DeleteSelectedConfirmedAsync(id, name)));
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
                DeviceRedirectionSettings redirection = FindListItem(sandboxId)?.Profile.Redirection
                    ?? new DeviceRedirectionSettings();
                attached = await _attachRailAsync(response.LaunchedSandbox, redirection, CancellationToken.None);
            }

            ClearPendingRestartNotice();
            if (attached)
            {
                ShowToast(sandboxName, Loc.FormatApp("Sandboxes.RestartedStatus", sandboxName));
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

    private async Task DeleteSelectedConfirmedAsync(string id, string name)
    {
        SetSandboxBusy(id, SandboxBusyAction.Deleting);
        try
        {
            AppDiagnostics.Info("Sandboxes", $"Deleting sandbox '{id}' ({name}).");
            await _railController.DisconnectSandboxAsync(id);
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DeleteSandbox, SandboxId: id));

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

            ShowToast(Loc.Instance.SandboxesDelete, Loc.FormatApp("Sandboxes.DeletedStatus", name));
            await _refreshStateAsync();
        }
        finally
        {
            SetSandboxBusy(id, SandboxBusyAction.None);
        }
    }

    private bool HasPendingAutoSave
    {
        get
        {
            lock (_autoSaveSync)
            {
                return _debounceCts is not null || _saveLoopRunning || _resaveRequested;
            }
        }
    }

    private bool CanAutoSaveSelected => SelectedSandboxItem is { IsBusy: false } item
        && (item.IsPersistentProfile || item.IsRunning);

    private void TriggerAutoSave(bool debounce, string applyingMessage)
    {
        if (_loadingSelection
            || _suppressAutoSave
            || _disposed
            || !CanAutoSaveSelected)
        {
            return;
        }

        lock (_autoSaveSync)
        {
            if (_disposed)
            {
                return;
            }

            _pendingApplyingMessage = applyingMessage;

            if (debounce && AutoSaveDebounceDelayMs > 0)
            {
                _debounceCts?.Cancel();
                _debounceCts?.Dispose();
                var cts = new CancellationTokenSource();
                _debounceCts = cts;
                _debounceTask = RunDebounceAsync(cts);
                return;
            }

            if (_debounceCts is not null)
            {
                _debounceCts.Cancel();
                _debounceCts.Dispose();
                _debounceCts = null;
            }

            EnqueueSaveLoopLocked();
        }
    }

    private void CancelPendingDebounce()
    {
        lock (_autoSaveSync)
        {
            if (_debounceCts is not null)
            {
                _debounceCts.Cancel();
                _debounceCts.Dispose();
                _debounceCts = null;
            }
        }
    }

    private void EnqueueSaveLoopLocked()
    {
        _resaveRequested = true;
        if (!_saveLoopRunning)
        {
            _saveLoopRunning = true;
            _saveLoopTask = RunCoalescedSaveLoopAsync();
        }
    }

    private async Task RunDebounceAsync(CancellationTokenSource cts)
    {
        try
        {
            await Task.Delay(AutoSaveDebounceDelayMs, cts.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        lock (_autoSaveSync)
        {
            if (!ReferenceEquals(_debounceCts, cts) || _disposed)
            {
                return;
            }

            _debounceCts = null;
            cts.Dispose();
            EnqueueSaveLoopLocked();
        }
    }

    private async Task RunCoalescedSaveLoopAsync()
    {
        await _saveLock.WaitAsync();
        bool shouldDisposeLock = false;
        try
        {
            while (true)
            {
                string applyingMessage;
                lock (_autoSaveSync)
                {
                    if (!_resaveRequested || _disposed)
                    {
                        _saveLoopRunning = false;
                        shouldDisposeLock = _disposed;
                        return;
                    }

                    _resaveRequested = false;
                    applyingMessage = string.IsNullOrWhiteSpace(_pendingApplyingMessage)
                        ? Loc.Instance.SandboxesApplyingSettings
                        : _pendingApplyingMessage;
                }

                await PersistSandboxSnapshotAsync(applyingMessage);
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Error("Sandboxes", "Failed while saving sandbox profile changes.", ex);
            lock (_autoSaveSync)
            {
                _saveLoopRunning = false;
                shouldDisposeLock = _disposed;
            }

            RunOnUiThread(() =>
            {
                IsApplyingSettings = false;
                ApplyingSettingsText = string.Empty;
                ShowToast(Loc.Instance.DialogErrorTitle, ex.Message, isError: true);
            });
        }
        finally
        {
            _saveLock.Release();
            if (shouldDisposeLock)
            {
                _saveLock.Dispose();
            }
        }
    }

    private async Task PersistSandboxSnapshotAsync(string applyingMessage)
    {
        SandboxListItemViewModel? selected = SelectedSandboxItem;
        if (selected is null || selected.IsBusy || (!selected.IsPersistentProfile && !selected.IsRunning))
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
                        isError: true);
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

            bool morePending;
            lock (_autoSaveSync)
            {
                morePending = _resaveRequested || _debounceCts is not null || _disposed;
            }

            if (!morePending)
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
            NetworkProfileConfig nextNet = existingNet;
            if (existingNet.Mode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat
                && EditNetworkMode is NetworkIsolationMode.InternetOnly or NetworkIsolationMode.StandardNat)
            {
                List<NetworkWhitelistRule> whitelist = new(EditWhitelistRules.Count);
                for (int i = 0; i < EditWhitelistRules.Count; i++)
                {
                    whitelist.Add(EditWhitelistRules[i].Rule);
                }

                nextNet = existingNet with
                {
                    Mode = EditNetworkMode,
                    WhitelistRules = whitelist,
                };
            }
            else if (existingNet.Mode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel
                && EditNetworkMode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel)
            {
                nextNet = existingNet with
                {
                    Mode = EditNetworkMode,
                    VpnAdapterId = EditNetworkMode == NetworkIsolationMode.VpnTunnel
                        ? EditSelectedVpnAdapter?.Id
                        : existingNet.VpnAdapterId,
                    VpnAdapterName = EditNetworkMode == NetworkIsolationMode.VpnTunnel
                        ? EditSelectedVpnAdapter?.Name
                        : existingNet.VpnAdapterName,
                };
            }

            IReadOnlyList<SharedFolderRule> nextShares = existing.SharedFolders;
            if (SelectedSandboxItem is { HasPlan9Device: true })
            {
                List<SharedFolderRule> liveShares = new(EditSharedFolders.Count);
                for (int i = 0; i < EditSharedFolders.Count; i++)
                {
                    SharedFolderRule r = EditSharedFolders[i].ToRule();
                    liveShares.Add(r with { UseSingleCopy = false });
                }

                nextShares = liveShares;
            }

            return existing with
            {
                BorderAccentHex = borderHex,
                EnableBehaviorMonitoring = EditEnableBehaviorMonitoring,
                Network = nextNet,
                SharedFolders = nextShares,
            };
        }

        string trimmedName = string.IsNullOrWhiteSpace(EditName) ? existing.Name : EditName.Trim();
        GpuMode gpuMode = EditGpuEnabled
            ? (EditSelectedGpuMode?.Value ?? GpuMode.Default)
            : GpuMode.Disabled;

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
                ProcessorCount: Math.Clamp((int)Math.Round(EditProcessorCount), 1, 64),
                MemoryLimitMb: Math.Clamp((int)Math.Round(EditMemoryLimitMb), 1024, 131072),
                AllowMemoryOvercommit: EditAllowMemoryOvercommit,
                EnableColdDiscardHint: EditEnableColdDiscardHint),
            Gpu = new GpuSettings(
                Mode: gpuMode,
                DeviceInterfacePath: gpuMode == GpuMode.SpecificDevice
                    ? EditSelectedGpuDevice?.DeviceInterfacePath
                    : null,
                EnableHostDriverStore: gpuMode != GpuMode.Disabled),
            Network = BuildEditedNetworkConfig(),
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
        });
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

    private void ShowToast(string title, string body, bool isError = false)
    {
        _showToast(title, body, isError);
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
                string other => other,
            };
        }

        return string.Join(", ", localized);
    }

    private NetworkProfileConfig BuildEditedNetworkConfig()
    {
        List<NetworkWhitelistRule> whitelist = new(EditWhitelistRules.Count);
        for (int i = 0; i < EditWhitelistRules.Count; i++)
        {
            whitelist.Add(EditWhitelistRules[i].Rule);
        }

        List<PortMappingRule> ports = new(EditPortMappings.Count);
        for (int i = 0; i < EditPortMappings.Count; i++)
        {
            ports.Add(EditPortMappings[i].Rule);
        }

        return new NetworkProfileConfig(
            Mode: EditNetworkMode,
            ExternalAdapterName: EditNetworkMode == NetworkIsolationMode.Transparent
                ? EditSelectedAdapter?.AdapterName
                : null,
            WhitelistRules: whitelist,
            PortMappings: ports,
            VpnAdapterId: EditNetworkMode == NetworkIsolationMode.VpnTunnel
                ? EditSelectedVpnAdapter?.Id
                : null,
            VpnAdapterName: EditNetworkMode == NetworkIsolationMode.VpnTunnel
                ? EditSelectedVpnAdapter?.Name
                : null);
    }

    private void LoadEditorFromProfile(SandboxProfile? profile)
    {
        _lastLoadedProfile = profile;
        _loadingSelection = true;
        try
        {
            EditWhitelistRules.Clear();
            EditPortMappings.Clear();
            EditSharedFolders.Clear();
            EditSnapshots.Clear();

            if (profile is null)
            {
                EditName = string.Empty;
                EditLifecycleMode = LifecycleMode.Persistent;
                EditSelectedTemplate = TemplateOptions.Count > 0 ? TemplateOptions[0] : null;
                _confirmedTemplateOption = EditSelectedTemplate;
                EditBorderAccentHex = _defaultBorderAccentHex;
                EditPinnedOnHome = false;
                EditEnableBehaviorMonitoring = _defaultBehaviorMonitoring;
                EditProcessorCount = 4;
                EditMemoryLimitMb = 4096;
                EditAllowMemoryOvercommit = true;
                EditEnableColdDiscardHint = true;
                EditGpuEnabled = false;
                EditSelectedGpuMode = GpuModeOptions[0];
                EditSelectedGpuDevice = HostGpus.Count > 0 ? HostGpus[0] : null;
                EditNetworkMode = NetworkIsolationMode.InternetOnly;
                EditSelectedAdapter = HostAdapters.Count > 0 ? HostAdapters[0] : null;
                EditSelectedVpnAdapter = VpnAdapterOptionItem.PickDefaultOption(HostVpnAdapters);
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

                EditName = profile.Name;
                EditLifecycleMode = profile.LifecycleMode;
                EditSelectedTemplate = FindTemplateOption(profile.TemplateId);
                _confirmedTemplateOption = EditSelectedTemplate;
                EditBorderAccentHex = string.IsNullOrWhiteSpace(profile.BorderAccentHex)
                    ? _defaultBorderAccentHex
                    : profile.BorderAccentHex;
                EditPinnedOnHome = profile.PinnedOnHome;
                EditEnableBehaviorMonitoring = profile.EnableBehaviorMonitoring ?? _defaultBehaviorMonitoring;
                EditProcessorCount = resources.ProcessorCount;
                EditMemoryLimitMb = resources.MemoryLimitMb;
                EditAllowMemoryOvercommit = resources.AllowMemoryOvercommit;
                EditEnableColdDiscardHint = resources.EnableColdDiscardHint;
                EditGpuEnabled = gpu.Mode != GpuMode.Disabled;
                EditSelectedGpuMode = FindGpuModeOption(gpu.Mode);
                EditSelectedGpuDevice = FindGpuDeviceOption(gpu.DeviceInterfacePath);
                EditNetworkMode = network.Mode;
                EditSelectedAdapter = FindOrAddAdapterOption(network.ExternalAdapterName);
                EditSelectedVpnAdapter = FindOrAddVpnAdapterOption(network.VpnAdapterId, network.VpnAdapterName);
                EditSelectedClipboardMode = FindClipboardOption(redirection.Clipboard);
                EditRedirectAudioOutput = redirection.RedirectAudioOutput;
                EditRedirectMicrophone = redirection.RedirectMicrophone;
                EditRedirectPrinters = redirection.RedirectPrinters;
                EditRedirectComPorts = redirection.RedirectComPorts;

                if (network.WhitelistRules is { Count: > 0 } whitelist)
                {
                    for (int i = 0; i < whitelist.Count; i++)
                    {
                        EditWhitelistRules.Add(new WhitelistRuleItemViewModel(whitelist[i]));
                    }
                }

                if (network.PortMappings is { Count: > 0 } ports)
                {
                    for (int i = 0; i < ports.Count; i++)
                    {
                        EditPortMappings.Add(new PortMappingItemViewModel(ports[i]));
                    }
                }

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

            OnPropertyChanged(nameof(HasWhitelistRules));
            OnPropertyChanged(nameof(HasNoWhitelistRules));
            OnPropertyChanged(nameof(HasPortMappings));
            OnPropertyChanged(nameof(HasNoPortMappings));
            OnPropertyChanged(nameof(HasSharedFolders));
            OnPropertyChanged(nameof(HasNoSharedFolders));
            OnPropertyChanged(nameof(HasSnapshots));
            OnPropertyChanged(nameof(HasNoSnapshots));
            OnPropertyChanged(nameof(ShowEmptySnapshotsHint));
            OnPropertyChanged(nameof(CanEditSelectedTemplate));
            OnPropertyChanged(nameof(TemplateSelectorTooltip));
            OnPropertyChanged(nameof(HasHostVpnAdapters));
            OnPropertyChanged(nameof(HasNoHostVpnAdapters));
            OnPropertyChanged(nameof(HasSelectedVpnAdapter));
            OnPropertyChanged(nameof(IsSelectedVpnAdapterUp));
            OnPropertyChanged(nameof(IsSelectedVpnAdapterOffline));
            OnPropertyChanged(nameof(SelectedVpnAdapterStatusText));
        }
        finally
        {
            _loadingSelection = false;
        }

        if (profile?.Network?.Mode == NetworkIsolationMode.VpnTunnel && !_vpnAdaptersLoaded)
        {
            _ = RefreshHostVpnAdaptersAsync();
        }
    }

    private void NotifySelectionRuntimeProperties()
    {
        OnPropertyChanged(nameof(IsSelectedSandboxRunning));
        OnPropertyChanged(nameof(IsSelectedSandboxPersistent));
        OnPropertyChanged(nameof(IsSelectedSandboxTemporary));
        OnPropertyChanged(nameof(IsSelectedSandboxBusy));
        OnPropertyChanged(nameof(IsSelectedSandboxNotBusy));
        OnPropertyChanged(nameof(IsSelectedDotOn));
        OnPropertyChanged(nameof(IsSelectedDotOff));
        OnPropertyChanged(nameof(IsSelectedDotBlue));
        OnPropertyChanged(nameof(SelectedBusyStatusText));
        OnPropertyChanged(nameof(CanLaunchSelected));
        OnPropertyChanged(nameof(CanStopSelected));
        OnPropertyChanged(nameof(CanCompactSelected));
        OnPropertyChanged(nameof(CanHibernateSelected));
        OnPropertyChanged(nameof(CanSnapshotSelected));
        OnPropertyChanged(nameof(CanDeleteSelected));
        OnPropertyChanged(nameof(CanRestartSelectedNow));
        OnPropertyChanged(nameof(CanEditSelectedTemplate));
        OnPropertyChanged(nameof(TemplateSelectorTooltip));
        OnPropertyChanged(nameof(HibernateTooltip));
        OnPropertyChanged(nameof(SnapshotTooltip));
        OnPropertyChanged(nameof(CompactTooltip));
        OnPropertyChanged(nameof(SelectedStatusText));
        OnPropertyChanged(nameof(CanEditPersistentOnlyFields));
        OnPropertyChanged(nameof(PersistentOnlyOpacity));
        OnPropertyChanged(nameof(TemporaryPersistentOnlyTooltip));
        OnPropertyChanged(nameof(CanEditTemporaryNetworkLive));
        OnPropertyChanged(nameof(NetworkTabOpacity));
        OnPropertyChanged(nameof(CanSelectNetAirGapped));
        OnPropertyChanged(nameof(CanSelectNetInternetOnly));
        OnPropertyChanged(nameof(CanSelectNetStandardNat));
        OnPropertyChanged(nameof(CanSelectNetTransparent));
        OnPropertyChanged(nameof(CanSelectNetVpnTunnel));
        OnPropertyChanged(nameof(TemporaryNetworkModeTooltip));
        OnPropertyChanged(nameof(NetAirGappedTooltip));
        OnPropertyChanged(nameof(NetInternetOnlyTooltip));
        OnPropertyChanged(nameof(NetStandardNatTooltip));
        OnPropertyChanged(nameof(NetTransparentTooltip));
        OnPropertyChanged(nameof(NetVpnTunnelTooltip));
        OnPropertyChanged(nameof(ShowNatRulesSection));
        OnPropertyChanged(nameof(CanEditPortForwarding));
        OnPropertyChanged(nameof(PortForwardingOpacity));
        OnPropertyChanged(nameof(TemporaryPortForwardingTooltip));
        OnPropertyChanged(nameof(CanEditTemporarySharesLive));
        OnPropertyChanged(nameof(FoldersTabOpacity));
        OnPropertyChanged(nameof(CanUseSingleCopyShare));
        OnPropertyChanged(nameof(TemporarySingleCopyTooltip));
        OnPropertyChanged(nameof(DeviceRedirectionOpacity));
        OnPropertyChanged(nameof(TemporaryDevicesTooltip));
        OnPropertyChanged(nameof(ComputeTabOpacity));
        OnPropertyChanged(nameof(ShowEmptySnapshotsHint));
    }

    private void SyncTemplateOptionsInPlace(IReadOnlyList<SoftwareTemplateRecord> templates)
    {
        List<TemplateOptionItem> desired = TemplateOptionItem.BuildDeduplicatedList(templates);
        string? selectedId = EditSelectedTemplate?.TemplateId;
        bool wasClean = EditSelectedTemplate?.IsCleanSystem == true;

        if (!TemplateOptionItem.ReconcileInPlace(TemplateOptions, desired))
        {
            return;
        }

        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            if (selectedId is not null)
            {
                EditSelectedTemplate = FindTemplateOption(selectedId);
            }
            else if (wasClean && TemplateOptions.Count > 0)
            {
                EditSelectedTemplate = TemplateOptions[0];
            }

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

        string? selectedPath = EditSelectedGpuDevice?.DeviceInterfacePath;
        bool prevSuppress = _suppressAutoSave;
        _suppressAutoSave = true;
        try
        {
            HostGpus.Clear();
            for (int i = 0; i < hostGpus.Count; i++)
            {
                HostGpus.Add(new HostGpuOptionItem(hostGpus[i].Name, hostGpus[i].DeviceInterfacePath));
            }

            EditSelectedGpuDevice = FindGpuDeviceOption(selectedPath);
        }
        finally
        {
            _suppressAutoSave = prevSuppress;
        }

        OnPropertyChanged(nameof(HasHostGpus));
        OnPropertyChanged(nameof(HasNoHostGpus));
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

    private AdapterOptionItem FindOrAddAdapterOption(string? adapterName)
    {
        if (string.IsNullOrWhiteSpace(adapterName))
        {
            return HostAdapters[0];
        }

        for (int i = 0; i < HostAdapters.Count; i++)
        {
            if (string.Equals(HostAdapters[i].AdapterName, adapterName, StringComparison.OrdinalIgnoreCase))
            {
                return HostAdapters[i];
            }
        }

        var added = new AdapterOptionItem(adapterName);
        HostAdapters.Add(added);
        return added;
    }

    private VpnAdapterOptionItem? FindOrAddVpnAdapterOption(string? adapterId, string? adapterName)
    {
        VpnAdapterOptionItem? match = VpnAdapterOptionItem.FindMatching(HostVpnAdapters, adapterId, adapterName);
        if (match is not null)
        {
            return match;
        }

        if (string.IsNullOrWhiteSpace(adapterId) && string.IsNullOrWhiteSpace(adapterName))
        {
            return VpnAdapterOptionItem.PickDefaultOption(HostVpnAdapters);
        }

        string fallbackId = !string.IsNullOrWhiteSpace(adapterId) ? adapterId.Trim() : adapterName!.Trim();
        string fallbackName = !string.IsNullOrWhiteSpace(adapterName) ? adapterName.Trim() : adapterId!.Trim();
        var placeholder = new VpnAdapterOptionItem(
            new HostVpnAdapterInfo(
                Id: fallbackId,
                Name: fallbackName,
                Description: string.Empty,
                IsUp: false,
                IsLikelyVpn: true,
                HasDefaultRoute: false),
            isMissing: true);
        HostVpnAdapters.Add(placeholder);
        return placeholder;
    }

    private GpuModeOptionItem FindGpuModeOption(GpuMode mode)
    {
        for (int i = 0; i < GpuModeOptions.Count; i++)
        {
            if (GpuModeOptions[i].Value == mode)
            {
                return GpuModeOptions[i];
            }
        }

        return GpuModeOptions[0];
    }

    private HostGpuOptionItem? FindGpuDeviceOption(string? interfacePath)
    {
        if (HostGpus.Count == 0)
        {
            return null;
        }

        if (!string.IsNullOrWhiteSpace(interfacePath))
        {
            for (int i = 0; i < HostGpus.Count; i++)
            {
                if (string.Equals(HostGpus[i].DeviceInterfacePath, interfacePath, StringComparison.OrdinalIgnoreCase))
                {
                    return HostGpus[i];
                }
            }
        }

        return HostGpus[0];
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
