using System.Collections.ObjectModel;
using System.Globalization;
using System.Text;
using Avalonia;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel : ObservableObject, IDisposable
{
    private sealed class TablePaginationState
    {
        public int Page { get; set; } = 1;

        public int EffectivePageSize { get; set; } = PageSize;

        public int TotalCount { get; set; }

        public int TotalPages { get; set; } = 1;

        public long? FirstSequence { get; set; }

        public long? LastSequence { get; set; }
    }

    public const int PageSize = 500;
    public const int ProcessTreePageSize = 500;
    private const int MaxProcessImagePathsCache = 4096;
    private const int MaxMissingIconPathsCache = 512;

    private readonly ISandvisorBackendClient _backend;
    private readonly Action<string, string, bool> _showToast;
    private readonly Action<string, string, ToastSeverity> _showToastWithSeverity;
    private readonly Action<string> _showErrorDialog;
    private readonly Action<ModalDialogViewModel> _showDialog;
    private readonly Action _closeDialog;
    private readonly Action? _openSettings;
    private readonly Action? _openHome;
    private readonly Action<string>? _openSelectedSandboxGeneral;
    private readonly Action<ModelRoleKind>? _openAiModelsModal;
    private readonly Func<Task>? _refreshHostStateAsync;
    private readonly ProcessIconCache _iconCache = new();
    private readonly Dictionary<int, string> _processImagePathsByPid = [];
    private readonly HashSet<string> _missingIconPaths = new(StringComparer.OrdinalIgnoreCase);

    private TelemetrySummaryResponse? _summary;
    private string? _lastSummaryEtag;
    private object? _selectedDetailSourceRecord;
    private string? _highlightedRowKey;
    private string? _loadedPageSandboxId;
    private TelemetryPageTab? _loadedPageTab;
    private long _loadedPageSequence = -1;
    private long _loadedProcessRevision = -1;
    private int _loadedSummaryTabCount;
    private bool _graphDirty;
    private bool _isTableAtTop = true;
    private bool _syncingListSelection;
    private bool _suppressSelectionFetch;
    private bool _suppressTableQuery;
    private bool _suppressTabSwitchQuery;
    private bool _preserveHighlightOnTabChange;
    private bool _processExplicitSort;
    private bool _isEndingWithoutScan;
    private bool _disposed;
    private int _inFlightLocateQueries;

    private CancellationTokenSource? _summaryQueryCts;
    private CancellationTokenSource? _pageQueryCts;
    private CancellationTokenSource? _searchDebounceCts;
    private CancellationTokenSource? _drawerEvidenceCts;
    private long _sessionGeneration;
    private string? _loadedEvidenceDetailKey;
    private Task _activePageQueryTask = Task.CompletedTask;

    private readonly Dictionary<TelemetryPageTab, TablePaginationState> _paginationByTab = new()
    {
        [TelemetryPageTab.ProcessTree] = new() { EffectivePageSize = ProcessTreePageSize },
        [TelemetryPageTab.Artifacts] = new() { EffectivePageSize = PageSize },
        [TelemetryPageTab.Files] = new() { EffectivePageSize = PageSize },
        [TelemetryPageTab.Registry] = new() { EffectivePageSize = PageSize },
        [TelemetryPageTab.Network] = new() { EffectivePageSize = PageSize },
        [TelemetryPageTab.Api] = new() { EffectivePageSize = PageSize },
        [TelemetryPageTab.SecuritySignals] = new() { EffectivePageSize = PageSize },
    };

    public InspectorViewModel(
        ISandvisorBackendClient backend,
        ShellUiCallbacks ui,
        Action? openSettings = null,
        Action? openHome = null,
        Action<string>? openSelectedSandboxGeneral = null,
        SandboxLaunchIconCache? launchIconCache = null,
        Action<ModelRoleKind>? openAiModelsModal = null,
        Func<Task>? refreshHostStateAsync = null)
    {
        ArgumentNullException.ThrowIfNull(ui);

        _backend = backend;
        _showToast = ui.ShowToastWithErrorFlag;
        _showToastWithSeverity = ui.ShowToast;
        _showErrorDialog = ui.ShowErrorDialog;
        _showDialog = ui.ShowDialog;
        _closeDialog = ui.CloseDialog;
        _openSettings = openSettings;
        _openHome = openHome;
        _openSelectedSandboxGeneral = openSelectedSandboxGeneral;
        _openAiModelsModal = openAiModelsModal;
        _refreshHostStateAsync = refreshHostStateAsync;
        _ownsLaunchIconCache = launchIconCache is null;
        _launchIconCache = launchIconCache ?? new SandboxLaunchIconCache();

        ProcessColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(84, 68, 0),
            new InspectorColumnSpec(400, 320, 2.8),
            new InspectorColumnSpec(96, 76, 0),
            new InspectorColumnSpec(132, 96, 0),
            new InspectorColumnSpec(90, 68, 0));

        ArtifactColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(195, 145, 1.6),
            new InspectorColumnSpec(250, 140, 1.8),
            new InspectorColumnSpec(155, 110, 1.1),
            new InspectorColumnSpec(98, 78, 0),
            new InspectorColumnSpec(76, 62, 0),
            new InspectorColumnSpec(102, 84, 0));

        FileColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(48, 40, 0),
            new InspectorColumnSpec(66, 56, 0),
            new InspectorColumnSpec(78, 68, 0),
            new InspectorColumnSpec(182, 120, 2.2),
            new InspectorColumnSpec(114, 90, 1.0),
            new InspectorColumnSpec(66, 58, 0),
            new InspectorColumnSpec(84, 78, 0));

        RegistryColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(48, 40, 0),
            new InspectorColumnSpec(66, 56, 0),
            new InspectorColumnSpec(92, 76, 0),
            new InspectorColumnSpec(212, 126, 2.2),
            new InspectorColumnSpec(116, 92, 1.0),
            new InspectorColumnSpec(84, 78, 0));

        NetworkColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(48, 40, 0),
            new InspectorColumnSpec(66, 56, 0),
            new InspectorColumnSpec(80, 68, 0),
            new InspectorColumnSpec(176, 118, 2.0),
            new InspectorColumnSpec(114, 90, 1.0),
            new InspectorColumnSpec(78, 66, 0),
            new InspectorColumnSpec(84, 78, 0));

        ApiColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(74, 58, 0),
            new InspectorColumnSpec(160, 110, 1.1),
            new InspectorColumnSpec(118, 92, 0),
            new InspectorColumnSpec(190, 120, 1.4),
            new InspectorColumnSpec(260, 140, 2.0),
            new InspectorColumnSpec(116, 86, 0));

        SignalColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(74, 58, 0),
            new InspectorColumnSpec(84, 68, 0),
            new InspectorColumnSpec(154, 110, 1.1),
            new InspectorColumnSpec(110, 84, 0),
            new InspectorColumnSpec(250, 140, 2.0),
            new InspectorColumnSpec(144, 100, 1.0),
            new InspectorColumnSpec(96, 76, 0));

        SelectedTab = InspectorTab.Signals;
        IsOverviewMode = true;
        OverviewSearchText = string.Empty;
        GraphModel = BehaviorGraphModel.Empty;
        GraphZoomScale = 1.0;
        ShowGraphProcesses = true;
        ShowGraphFiles = true;
        ShowGraphRegistry = true;
        ShowGraphNetwork = true;
        IsAnimationEnabled = true;
        IsMonitoringEnabled = true;

        ProcessSearchText = string.Empty;
        ArtifactSearchText = string.Empty;
        FileSearchText = string.Empty;
        RegistrySearchText = string.Empty;
        NetworkSearchText = string.Empty;
        ApiSearchText = string.Empty;
        SignalSearchText = string.Empty;
        JumpPageInputText = string.Empty;
        JumpSequenceInputText = string.Empty;

        ProcessSortColumn = ProcessSortColumn.StartedAt;
        ArtifactSortColumn = ArtifactSortColumn.Name;
        FileSortColumn = FileSortColumn.Sequence;
        RegistrySortColumn = RegistrySortColumn.Sequence;
        NetworkSortColumn = NetworkSortColumn.Sequence;
        ApiSortColumn = ApiSortColumn.Timestamp;
        SignalSortColumn = SignalSortColumn.Timestamp;

        ColumnFilterTitle = string.Empty;
        ColumnFilterValueText = string.Empty;
        ActiveApiCategoryKey = InspectorSignalTaxonomy.CategoryAll;
        for (int i = 0; i < InspectorSignalTaxonomy.StandardCategoryKeys.Count; i++)
        {
            string catKey = InspectorSignalTaxonomy.StandardCategoryKeys[i];
            ApiCategoryChips.Add(new InspectorApiCategoryChip(
                catKey,
                () => InspectorSignalTaxonomy.FormatStandardCategoryKeyLabel(catKey),
                isActive: string.Equals(catKey, InspectorSignalTaxonomy.CategoryAll, StringComparison.Ordinal)));
        }

        EventsSourceFilterOptions.Add(new UnifiedSourceFilterOption("all", () => Loc.Instance.InspectorSourceFilterAll));
        EventsSourceFilterOptions.Add(new UnifiedSourceFilterOption("etw", () => Loc.Instance.InspectorSourceFilterEtwOnly));
        EventsSourceFilterOptions.Add(new UnifiedSourceFilterOption("api", () => Loc.Instance.InspectorSourceFilterApiOnly));
        SelectedEventsSourceFilter = EventsSourceFilterOptions[0];

        AnalysisVerdictLabel = Loc.Instance.InspectorVerdictUnknown;
        ActiveDecisionModelDisplayName = Loc.Instance.SettingsBuiltinOfflineModel;

        InitializeSkeletonGates();
        InitializeOverviewFilterOptions();
        InitializeReportModelDefaults();
        InitializeFilteringMetadata();
    }

    internal TimeSpan SearchDebounceDelay { get; set; } = TimeSpan.FromMilliseconds(150);

    public Func<string, Task>? CopyTextToClipboardAsync { get; set; }

    public event Action<TelemetryPageTab, int>? ScrollToTableRowRequested;

    public event Action<TelemetryPageTab>? ScrollTableToTopRequested;

    public InspectorTableColumnWidths ProcessColumns { get; }

    public InspectorTableColumnWidths ArtifactColumns { get; }

    public InspectorTableColumnWidths FileColumns { get; }

    public InspectorTableColumnWidths RegistryColumns { get; }

    public InspectorTableColumnWidths NetworkColumns { get; }

    public InspectorTableColumnWidths ApiColumns { get; }

    public InspectorTableColumnWidths SignalColumns { get; }

    public ObservableCollection<InspectorSandboxOption> Sandboxes { get; } = [];

    public BulkObservableCollection<InspectorProcessRow> PagedProcesses { get; } = [];

    public BulkObservableCollection<InspectorArtifactRow> PagedArtifacts { get; } = [];

    public BulkObservableCollection<InspectorFileRow> PagedFiles { get; } = [];

    public BulkObservableCollection<InspectorRegistryRow> PagedRegistry { get; } = [];

    public BulkObservableCollection<InspectorNetworkRow> PagedNetwork { get; } = [];

    public BulkObservableCollection<InspectorApiRow> PagedApiEvents { get; } = [];

    public BulkObservableCollection<InspectorSignalRow> PagedSignals { get; } = [];

    public BulkObservableCollection<InspectorDetectionListRow> DetectionListRows { get; } = [];

    private readonly HashSet<string> _expandedDetectionFindingIds = new(StringComparer.Ordinal);

    [ObservableProperty]
    public partial InspectorDetectionListRow? SelectedDetectionListRow { get; set; }

    public bool HasDetectionListRows => DetectionListRows.Count > 0;

    public bool HasNoDetectionListRows => DetectionListRows.Count == 0;

    public ObservableCollection<InspectorApiCategoryChip> ApiCategoryChips { get; } = [];

    public ObservableCollection<UnifiedSourceFilterOption> EventsSourceFilterOptions { get; } = [];

    public BulkObservableCollection<InspectorDetailEvidenceItem> DrawerEvidenceItems { get; } = [];

    [ObservableProperty]
    public partial UnifiedSourceFilterOption? SelectedEventsSourceFilter { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasEventsProcessScope))]
    [NotifyPropertyChangedFor(nameof(ShowEventsProcessScopeChip))]
    [NotifyPropertyChangedFor(nameof(EventsProcessScopeChipText))]
    public partial int? EventsScopedProcessId { get; set; }

    [ObservableProperty]
    public partial ulong? EventsScopedProcessStartKey { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(EventsProcessScopeChipText))]
    public partial string? EventsScopedProcessName { get; set; }

    public bool HasEventsProcessScope => EventsScopedProcessId is > 0;

    public bool ShowEventsProcessScopeChip => HasEventsProcessScope && !IsTabProcessTree;

    public string EventsProcessScopeChipText => !string.IsNullOrWhiteSpace(EventsScopedProcessName) && EventsScopedProcessId is > 0
        ? string.Create(CultureInfo.InvariantCulture, $"{EventsScopedProcessName} ({EventsScopedProcessId.Value})")
        : EventsScopedProcessId is > 0
            ? string.Create(CultureInfo.InvariantCulture, $"PID {EventsScopedProcessId.Value}")
            : string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDrawerOverviewTab))]
    public partial bool IsDrawerRawRecordsTab { get; set; }

    public bool IsDrawerOverviewTab => !IsDrawerRawRecordsTab;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowDrawerEvidenceEmpty))]
    public partial bool IsLoadingDrawerEvidence { get; set; }

    public bool HasDrawerEvidenceItems => DrawerEvidenceItems.Count > 0;

    public bool ShowDrawerEvidenceEmpty => !IsLoadingDrawerEvidence && !IsDrawerEvidencePending && DrawerEvidenceItems.Count == 0;

    public bool ShowDrawerTabs => SelectedDetail is { HasRawRecordsTab: true };

    public string DrawerRawRecordsTabLabel => Loc.FormatApp(
        "Inspector.DrawerTabRawRecordsFormat",
        Math.Max(1, SelectedDetail?.LinkedRecordCount ?? 1));

    // Two-way ListBox.SelectedItem bindings for virtualized keyboard + mouse selection
    [ObservableProperty]
    public partial InspectorProcessRow? SelectedProcessRow { get; set; }

    [ObservableProperty]
    public partial InspectorArtifactRow? SelectedArtifactRow { get; set; }

    [ObservableProperty]
    public partial InspectorFileRow? SelectedFileRow { get; set; }

    [ObservableProperty]
    public partial InspectorRegistryRow? SelectedRegistryRow { get; set; }

    [ObservableProperty]
    public partial InspectorNetworkRow? SelectedNetworkRow { get; set; }

    [ObservableProperty]
    public partial InspectorApiRow? SelectedApiRow { get; set; }

    [ObservableProperty]
    public partial InspectorSignalRow? SelectedSignalRow { get; set; }

    [ObservableProperty]
    public partial string ActiveApiCategoryKey { get; set; }

    public Task WaitForPendingPageQueryAsync() => _activePageQueryTask;

    // ---------- Live-Tail Pause-on-Scroll ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowLiveTailJumpChip))]
    [NotifyPropertyChangedFor(nameof(LiveTailNewCountText))]
    public partial int PendingLiveTailNewCount { get; set; }

    public bool ShowLiveTailJumpChip => PendingLiveTailNewCount > 0 && IsTableTabActive;

    public string LiveTailNewCountText => Loc.FormatApp("Inspector.LiveTailNewEventsFormat", PendingLiveTailNewCount);

    public bool IsLiveTailPaused => IsTableTabActive && (!(_isTableAtTop && ActivePage == 1) || HasDetailDrawer);

    public void UpdateActiveTableScrollOffset(double verticalOffset)
    {
        bool atTop = verticalOffset <= 4.0;
        if (_isTableAtTop != atTop)
        {
            _isTableAtTop = atTop;
            OnPropertyChanged(nameof(IsLiveTailPaused));
        }
    }

    [RelayCommand]
    private void JumpToLatestEvents()
    {
        if (ActiveTableTab is not TelemetryPageTab tableTab)
        {
            return;
        }

        if (HasDetailDrawer)
        {
            CloseDetailDrawer();
        }

        PendingLiveTailNewCount = 0;
        _isTableAtTop = true;
        ResetPageForTab(tableTab);
        OnPropertyChanged(nameof(IsLiveTailPaused));
        ScrollTableToTopRequested?.Invoke(tableTab);
        _activePageQueryTask = LoadTabPageAsync(tableTab);
    }

    // ---------- Top Bar & Sandbox Selection ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelectedSandbox))]
    [NotifyPropertyChangedFor(nameof(ShowAgentTamperedBanner))]
    [NotifyPropertyChangedFor(nameof(ShowAgentUnresponsiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowMonitoringDisabledBanner))]
    [NotifyPropertyChangedFor(nameof(IsForensicHoldActive))]
    [NotifyPropertyChangedFor(nameof(ShowForensicHoldBanner))]
    [NotifyPropertyChangedFor(nameof(IsSelectedRunning))]
    [NotifyPropertyChangedFor(nameof(IsSelectedRestarting))]
    [NotifyPropertyChangedFor(nameof(IsSelectedArchived))]
    [NotifyPropertyChangedFor(nameof(IsSelectedHasDisk))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedStatusHistoryIcon))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedStatusDot))]
    [NotifyPropertyChangedFor(nameof(ShowSelectedStatusNormal))]
    [NotifyPropertyChangedFor(nameof(IsSelectedRunningHealthy))]
    [NotifyPropertyChangedFor(nameof(IsSelectedAgentUnresponsive))]
    [NotifyPropertyChangedFor(nameof(IsSelectedAgentTampered))]
    [NotifyPropertyChangedFor(nameof(IsSelectedAgentDegraded))]
    [NotifyPropertyChangedFor(nameof(IsSelectedStopped))]
    [NotifyPropertyChangedFor(nameof(SelectedStatusLabel))]
    [NotifyPropertyChangedFor(nameof(SelectedStatusTooltip))]
    [NotifyPropertyChangedFor(nameof(CanOpenSelectedSandboxSettings))]
    [NotifyPropertyChangedFor(nameof(ShowDeleteDetailTelemetryButton))]
    [NotifyPropertyChangedFor(nameof(DeleteDetailTelemetryTooltip))]
    [NotifyPropertyChangedFor(nameof(ShowRenameDetailArchivedButton))]
    [NotifyPropertyChangedFor(nameof(CanOfflineScan))]
    [NotifyPropertyChangedFor(nameof(CanRunOfflineScan))]
    [NotifyPropertyChangedFor(nameof(OfflineScanTooltip))]
    [NotifyPropertyChangedFor(nameof(ShowEndAnalysisAction))]
    [NotifyPropertyChangedFor(nameof(CanExecuteEndAnalysis))]
    [NotifyPropertyChangedFor(nameof(EndAnalysisTooltip))]
    [NotifyPropertyChangedFor(nameof(ShowOfflineScanAction))]
    [NotifyPropertyChangedFor(nameof(CanExtractAllArtifacts))]
    [NotifyPropertyChangedFor(nameof(ExportAllTooltip))]
    [NotifyPropertyChangedFor(nameof(CanDumpSelectedProcess))]
    [NotifyPropertyChangedFor(nameof(DumpMemoryTooltip))]
    [NotifyPropertyChangedFor(nameof(CanExtractSelectedArtifact))]
    [NotifyPropertyChangedFor(nameof(ExtractSingleArtifactTooltip))]
    [NotifyCanExecuteChangedFor(nameof(ExtractSingleArtifactRowCommand))]
    public partial InspectorSandboxOption? SelectedSandbox { get; set; }

    public bool HasSandboxes => Sandboxes.Count > 0;

    public bool HasNoSandboxes => Sandboxes.Count == 0;

    public bool HasSelectedSandbox => SelectedSandbox is not null;

    public bool IsSelectedRunning => _summary?.IsRunning ?? SelectedSandbox?.IsRunning ?? false;

    public bool IsSelectedRestarting => SelectedSandbox?.IsRestarting ?? false;

    public bool IsSelectedArchived => !IsSelectedRunning && (_summary?.IsArchived ?? SelectedSandbox?.IsArchived ?? false);

    public bool IsSelectedHasDisk => _summary?.HasDisk ?? SelectedSandbox?.HasDisk ?? !IsSelectedArchived;

    public bool ShowSelectedStatusHistoryIcon => HasSelectedSandbox && !IsSelectedRestarting && !IsSelectedRunning && IsSelectedArchived;

    public bool ShowSelectedStatusDot => !IsSelectedRestarting && !ShowSelectedStatusHistoryIcon;

    public bool ShowSelectedStatusNormal => !IsSelectedRestarting && !IsSelectedAgentDegraded;

    public bool CanOpenSelectedSandboxSettings => HasSelectedSandbox && !IsSelectedArchived;

    public bool ShowDeleteDetailTelemetryButton => HasSelectedSandbox && !IsSelectedRunning;

    public string DeleteDetailTelemetryTooltip => IsSelectedArchived
        ? Loc.Instance.InspectorDeleteRecordTooltip
        : Loc.Instance.InspectorClearRecordTooltip;

    public bool ShowRenameDetailArchivedButton => HasSelectedSandbox && IsSelectedArchived && !IsSelectedRunning && !IsRenamingDetailArchived;

    private GuestAgentHealth EffectiveAgentHealth
    {
        get
        {
            GuestAgentHealth summaryHealth = _summary?.AgentHealth ?? GuestAgentHealth.Healthy;
            GuestAgentHealth sandboxHealth = SelectedSandbox?.AgentHealth ?? GuestAgentHealth.Healthy;
            if (summaryHealth == GuestAgentHealth.Tampered || sandboxHealth == GuestAgentHealth.Tampered)
            {
                return GuestAgentHealth.Tampered;
            }

            if (summaryHealth == GuestAgentHealth.Unresponsive || sandboxHealth == GuestAgentHealth.Unresponsive)
            {
                return GuestAgentHealth.Unresponsive;
            }

            return GuestAgentHealth.Healthy;
        }
    }

    public bool IsSelectedAgentTampered => IsSelectedRunning && !IsSelectedRestarting && EffectiveAgentHealth == GuestAgentHealth.Tampered;

    public bool IsSelectedAgentUnresponsive => IsSelectedRunning && !IsSelectedRestarting && EffectiveAgentHealth == GuestAgentHealth.Unresponsive;

    public bool IsSelectedAgentDegraded => IsSelectedAgentUnresponsive || IsSelectedAgentTampered;

    public bool IsSelectedRunningHealthy => IsSelectedRunning && !IsSelectedRestarting && !IsSelectedAgentDegraded;

    public bool IsSelectedStopped => HasSelectedSandbox && !IsSelectedRunning;

    public string SelectedStatusLabel => IsSelectedRestarting
        ? Loc.Instance.SandboxesStatusRestarting
        : IsSelectedAgentTampered
            ? Loc.Instance.AgentTamperedShort
            : IsSelectedAgentUnresponsive
                ? Loc.Instance.AgentUnresponsiveShort
                : IsSelectedRunning
                    ? Loc.Instance.SandboxesStatusRunning
                    : IsSelectedArchived
                        ? Loc.Instance.InspectorStatusArchived
                        : Loc.Instance.SandboxesStatusSaved;

    public string? SelectedStatusTooltip
    {
        get
        {
            if (!IsSelectedArchived)
            {
                return null;
            }

            DateTimeOffset? ts = _summary?.ArchivedAtUtc ?? SelectedSandbox?.ArchivedAtUtc ?? SelectedSandbox?.LastEventUtc;
            return ts.HasValue
                ? ts.Value.ToLocalTime().ToString("yyyy-MM-dd HH:mm", CultureInfo.InvariantCulture)
                : Loc.Instance.InspectorStatusArchived;
        }
    }

    public bool CanOfflineScan => !IsSelectedArchived && (_summary?.CanOfflineScan ?? SelectedSandbox?.CanOfflineScan ?? false);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunOfflineScan))]
    [NotifyPropertyChangedFor(nameof(OfflineScanButtonLabel))]
    [NotifyPropertyChangedFor(nameof(ShowEndAnalysisAction))]
    [NotifyPropertyChangedFor(nameof(CanExecuteEndAnalysis))]
    [NotifyPropertyChangedFor(nameof(ShowPrimaryActionBusy))]
    [NotifyPropertyChangedFor(nameof(PrimaryActionBusyLabel))]
    [NotifyPropertyChangedFor(nameof(ShowOfflineScanAction))]
    public partial bool IsScanningOffline { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanRunOfflineScan))]
    [NotifyPropertyChangedFor(nameof(ShowEndAnalysisAction))]
    [NotifyPropertyChangedFor(nameof(CanExecuteEndAnalysis))]
    [NotifyPropertyChangedFor(nameof(ShowPrimaryActionBusy))]
    [NotifyPropertyChangedFor(nameof(PrimaryActionBusyLabel))]
    [NotifyPropertyChangedFor(nameof(ShowOfflineScanAction))]
    public partial bool IsEndingAnalysis { get; set; }

    [ObservableProperty]
    public partial bool IsEndAnalysisConfirmOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsEndAnalysisStopOnlySelected))]
    [NotifyPropertyChangedFor(nameof(IsEndAnalysisScanSelected))]
    private partial bool PrefersEndAnalysisStopOnly { get; set; }

    /// <summary>The service always scans a run under forensic hold when it ends, so skipping the scan is not a real choice there.</summary>
    public bool CanEndAnalysisWithoutScan => SelectedSandbox?.IsCurrentRunUnderForensicHold != true;

    public bool IsEndAnalysisStopOnlySelected => PrefersEndAnalysisStopOnly && CanEndAnalysisWithoutScan;

    public bool IsEndAnalysisScanSelected => !IsEndAnalysisStopOnlySelected;

    public string EndAnalysisStopOnlyDescription => !CanEndAnalysisWithoutScan
        ? Loc.Instance.InspectorEndAnalysisStopOnlyHoldDesc
        : SelectedSandbox?.LifecycleMode == LifecycleMode.Ephemeral
            ? Loc.Instance.InspectorEndAnalysisStopOnlyEphemeralDesc
            : Loc.Instance.InspectorEndAnalysisStopOnlyPersistentDesc;

    public bool ShowEndAnalysisAction => HasSelectedSandbox
        && IsSelectedRunning
        && !IsSelectedArchived
        && !IsEndingAnalysis
        && !IsScanningOffline;

    public bool CanExecuteEndAnalysis => ShowEndAnalysisAction && !IsSelectedRestarting;

    public string EndAnalysisTooltip => IsSelectedRestarting
        ? Loc.Instance.SandboxesStatusRestarting
        : Loc.Instance.InspectorEndAnalysisTooltip;

    public bool ShowPrimaryActionBusy => IsEndingAnalysis || IsScanningOffline;

    public string PrimaryActionBusyLabel => IsEndingAnalysis
        ? _isEndingWithoutScan
            ? Loc.Instance.SandboxesStatusStopping
            : Loc.Instance.InspectorEndingAnalysis
        : Loc.Instance.InspectorOfflineScanning;

    public bool ShowOfflineScanAction => !ShowEndAnalysisAction && !ShowPrimaryActionBusy;

    public bool CanRunOfflineScan => SelectedSandbox is not null
        && !IsSelectedRunning
        && !IsSelectedArchived
        && IsSelectedHasDisk
        && CanOfflineScan
        && !IsScanningOffline
        && !IsEndingAnalysis;

    public string OfflineScanButtonLabel => IsScanningOffline
        ? Loc.Instance.InspectorOfflineScanning
        : Loc.Instance.InspectorOfflineScan;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowDetailTopBarActionLabels))]
    public partial bool IsCompactDetailTopBar { get; set; }

    public bool ShowDetailTopBarActionLabels => !IsCompactDetailTopBar;

    public string OfflineScanTooltip => IsSelectedRunning
        ? Loc.Instance.InspectorOfflineScanStopFirstTooltip
        : IsSelectedArchived
            ? Loc.Instance.InspectorOfflineScanDiskDestroyedTooltip
            : !CanOfflineScan
                ? Loc.Instance.InspectorOfflineScanUnavailableTooltip
                : Loc.Instance.InspectorOfflineScanTooltip;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanExtractAllArtifacts))]
    [NotifyPropertyChangedFor(nameof(ExportAllTooltip))]
    public partial bool HasExtractableFiles { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanExtractAllArtifacts))]
    [NotifyPropertyChangedFor(nameof(CanExtractSelectedArtifact))]
    [NotifyPropertyChangedFor(nameof(CanExtractSelectedEditItems))]
    [NotifyCanExecuteChangedFor(nameof(ExtractSingleArtifactRowCommand))]
    [NotifyCanExecuteChangedFor(nameof(ExtractSingleOverviewArtifactsCommand))]
    public partial bool IsExtracting { get; set; }

    public bool CanExtractAllArtifacts => SelectedSandbox is not null
        && HasExtractableFiles
        && !IsExtracting
        && !IsSelectedRestarting
        && !IsSelectedAgentDegraded;

    public string ExportAllTooltip => IsSelectedRestarting
        ? Loc.Instance.SandboxesStatusRestarting
        : IsSelectedAgentDegraded
            ? Loc.Instance.AgentUnavailableControlTooltip
            : HasExtractableFiles
                ? (IsSelectedArchived && !IsSelectedHasDisk
                    ? Loc.Instance.InspectorExportMemoryCapturesTooltip
                    : Loc.Instance.InspectorExportAllTooltip)
                : (IsSelectedArchived && !IsSelectedHasDisk
                    ? Loc.Instance.InspectorNoExtractableDiskDestroyedTooltip
                    : Loc.Instance.InspectorNoExtractableArtifactsTooltip);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanDumpSelectedProcess))]
    public partial bool IsDumpingMemory { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsMonitoringDisabled))]
    [NotifyPropertyChangedFor(nameof(ShowMonitoringDisabledBanner))]
    [NotifyPropertyChangedFor(nameof(ShowAnalysisUnmonitored))]
    [NotifyPropertyChangedFor(nameof(ShowAnalysisWaitingData))]
    [NotifyPropertyChangedFor(nameof(ShowAnalysisLegacyUnscored))]
    [NotifyPropertyChangedFor(nameof(ShowAnalysisActive))]
    [NotifyPropertyChangedFor(nameof(ShowAnalysisSkeleton))]
    public partial bool IsMonitoringEnabled { get; set; }

    public bool IsMonitoringDisabled => !IsMonitoringEnabled;

    public bool IsForensicHoldActive => _summary?.IsForensicHoldActive ?? SelectedSandbox?.IsForensicHoldActive ?? false;

    public bool ShowForensicHoldBanner => HasSelectedSandbox && IsForensicHoldActive;

    public bool ShowAgentTamperedBanner => HasSelectedSandbox && IsSelectedAgentTampered;

    public bool ShowAgentUnresponsiveBanner => HasSelectedSandbox && IsSelectedAgentUnresponsive;

    public bool ShowMonitoringDisabledBanner => HasSelectedSandbox
        && !IsMonitoringEnabled
        && !ShowAgentTamperedBanner
        && !ShowAgentUnresponsiveBanner;

    // ---------- 10 Flattened Top-Level Tabs (Analysis / Report / Graph / Artifacts | ProcessTree / Files / Registry / Network / API / Detections) ----------

    public ObservableCollection<InspectorOverflowTabItem> OverflowTabs { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTabAnalysis))]
    [NotifyPropertyChangedFor(nameof(IsTabReport))]
    [NotifyPropertyChangedFor(nameof(IsTabGraph))]
    [NotifyPropertyChangedFor(nameof(IsGraphCanvasVisible))]
    [NotifyPropertyChangedFor(nameof(IsTabArtifacts))]
    [NotifyPropertyChangedFor(nameof(IsTabProcessTree))]
    [NotifyPropertyChangedFor(nameof(ShowEventsProcessScopeChip))]
    [NotifyPropertyChangedFor(nameof(IsTabFiles))]
    [NotifyPropertyChangedFor(nameof(IsTabRegistry))]
    [NotifyPropertyChangedFor(nameof(IsTabNetwork))]
    [NotifyPropertyChangedFor(nameof(IsTabApi))]
    [NotifyPropertyChangedFor(nameof(IsTabSignals))]
    [NotifyPropertyChangedFor(nameof(IsPromotedEventsTabActive))]
    [NotifyPropertyChangedFor(nameof(ActiveTableTab))]
    [NotifyPropertyChangedFor(nameof(IsTableTabActive))]
    [NotifyPropertyChangedFor(nameof(ShowTablePaginationBar))]
    [NotifyPropertyChangedFor(nameof(IsSequenceIndexedTableActive))]
    [NotifyPropertyChangedFor(nameof(ShowLiveTailJumpChip))]
    [NotifyPropertyChangedFor(nameof(IsLiveTailPaused))]
    [NotifyPropertyChangedFor(nameof(CanJumpToSelectedDetailTable))]
    [NotifyPropertyChangedFor(nameof(CanJumpToNonProcessDetailTable))]
    [NotifyPropertyChangedFor(nameof(ActivePage))]
    [NotifyPropertyChangedFor(nameof(ActiveTotalPages))]
    [NotifyPropertyChangedFor(nameof(ActiveTotalCount))]
    [NotifyPropertyChangedFor(nameof(ActivePageSummaryText))]
    [NotifyPropertyChangedFor(nameof(ActivePageIndicatorText))]
    [NotifyPropertyChangedFor(nameof(CanGoPreviousPage))]
    [NotifyPropertyChangedFor(nameof(CanGoNextPage))]
    [NotifyPropertyChangedFor(nameof(CanGoFirstPage))]
    [NotifyPropertyChangedFor(nameof(CanGoLastPage))]
    public partial InspectorTab SelectedTab { get; set; }

    public int DetectionBadgeCount => _analysisResponse?.Findings.Count(static f => f.Severity >= TelemetrySignalSeverity.Medium) ?? 0;

    public bool HasDetectionBadgeCount => DetectionBadgeCount > 0;

    public bool IsDetectionBadgeWarn => DetectionBadgeCount > 0
        && !(_analysisResponse?.Findings.Any(static f => f.Severity >= TelemetrySignalSeverity.High) ?? false);

    public string DetectionBadgeCountText => DetectionBadgeCount.ToString(CultureInfo.InvariantCulture);

    public bool IsTabAnalysis => SelectedTab == InspectorTab.Analysis;

    public bool IsTabReport => SelectedTab == InspectorTab.Report;

    public bool IsTabGraph => SelectedTab == InspectorTab.Graph;

    public bool IsTabArtifacts => SelectedTab == InspectorTab.Artifacts;

    public bool IsTabProcessTree => SelectedTab == InspectorTab.ProcessTree;

    public bool IsTabFiles => SelectedTab == InspectorTab.Files;

    public bool IsTabRegistry => SelectedTab == InspectorTab.Registry;

    public bool IsTabNetwork => SelectedTab == InspectorTab.Network;

    public bool IsTabApi => SelectedTab == InspectorTab.Api;

    public bool IsTabSignals => SelectedTab == InspectorTab.Signals;

    public bool IsPromotedEventsTabActive => SelectedTab is InspectorTab.ProcessTree
        or InspectorTab.Files
        or InspectorTab.Registry
        or InspectorTab.Network
        or InspectorTab.Api
        or InspectorTab.Signals;

    public TelemetryPageTab? ActiveTableTab => SelectedTab switch
    {
        InspectorTab.Artifacts => TelemetryPageTab.Artifacts,
        InspectorTab.ProcessTree => TelemetryPageTab.ProcessTree,
        InspectorTab.Files => TelemetryPageTab.Files,
        InspectorTab.Registry => TelemetryPageTab.Registry,
        InspectorTab.Network => TelemetryPageTab.Network,
        InspectorTab.Api => TelemetryPageTab.Api,
        InspectorTab.Signals => TelemetryPageTab.SecuritySignals,
        _ => null,
    };

    public bool IsTableTabActive => ActiveTableTab.HasValue;

    public bool ShowTablePaginationBar => ActiveTableTab switch
    {
        null => false,
        TelemetryPageTab.SecuritySignals => false,
        _ => true,
    };

    public bool IsSequenceIndexedTableActive => ActiveTableTab is TelemetryPageTab.Files
        or TelemetryPageTab.Registry
        or TelemetryPageTab.Network
        or TelemetryPageTab.Api;

    public static InspectorTab MapTableTabToInspectorTab(TelemetryPageTab tableTab) => tableTab switch
    {
        TelemetryPageTab.Artifacts => InspectorTab.Artifacts,
        TelemetryPageTab.ProcessTree => InspectorTab.ProcessTree,
        TelemetryPageTab.Files => InspectorTab.Files,
        TelemetryPageTab.Registry => InspectorTab.Registry,
        TelemetryPageTab.Network => InspectorTab.Network,
        TelemetryPageTab.Api => InspectorTab.Api,
        TelemetryPageTab.SecuritySignals => InspectorTab.Signals,
        _ => InspectorTab.ProcessTree,
    };

    // ---------- Graph Properties ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasGraphNodes))]
    [NotifyPropertyChangedFor(nameof(HasNoGraphNodes))]
    [NotifyPropertyChangedFor(nameof(ShowGraphSkeleton))]
    [NotifyPropertyChangedFor(nameof(ShowGraphEmptyState))]
    public partial BehaviorGraphModel GraphModel { get; set; }

    public bool HasGraphNodes => GraphModel.Nodes.Count > 0;

    public bool HasNoGraphNodes => GraphModel.Nodes.Count == 0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ZoomDisplayText))]
    public partial double GraphZoomScale { get; set; }

    public string ZoomDisplayText => $"{(int)Math.Round(GraphZoomScale * 100.0)}%";

    [ObservableProperty]
    public partial string? SelectedGraphNodeId { get; set; }

    [ObservableProperty]
    public partial bool ShowGraphProcesses { get; set; }

    [ObservableProperty]
    public partial bool ShowGraphFiles { get; set; }

    [ObservableProperty]
    public partial bool ShowGraphRegistry { get; set; }

    [ObservableProperty]
    public partial bool ShowGraphNetwork { get; set; }

    [ObservableProperty]
    public partial int GraphLayoutResetVersion { get; set; }

    [ObservableProperty]
    public partial bool IsAnimationEnabled { get; set; }

    // ---------- Search & Sort State (All 7 SQL Tables) ----------

    [ObservableProperty]
    public partial string ProcessSearchText { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsProcSortPid))]
    [NotifyPropertyChangedFor(nameof(IsProcSortName))]
    [NotifyPropertyChangedFor(nameof(IsProcSortParent))]
    [NotifyPropertyChangedFor(nameof(IsProcSortStatus))]
    [NotifyPropertyChangedFor(nameof(IsProcSortStarted))]
    [NotifyPropertyChangedFor(nameof(ProcHeaderPid))]
    [NotifyPropertyChangedFor(nameof(ProcHeaderName))]
    [NotifyPropertyChangedFor(nameof(ProcHeaderParent))]
    [NotifyPropertyChangedFor(nameof(ProcHeaderStatus))]
    [NotifyPropertyChangedFor(nameof(ProcHeaderStarted))]
    public partial ProcessSortColumn ProcessSortColumn { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ProcHeaderPid))]
    [NotifyPropertyChangedFor(nameof(ProcHeaderName))]
    [NotifyPropertyChangedFor(nameof(ProcHeaderParent))]
    [NotifyPropertyChangedFor(nameof(ProcHeaderStatus))]
    [NotifyPropertyChangedFor(nameof(ProcHeaderStarted))]
    public partial bool ProcessSortDescending { get; set; }

    public bool IsProcSortPid => _processExplicitSort && ProcessSortColumn == ProcessSortColumn.Pid;

    public bool IsProcSortName => _processExplicitSort && ProcessSortColumn == ProcessSortColumn.ImageName;

    public bool IsProcSortParent => _processExplicitSort && ProcessSortColumn == ProcessSortColumn.ParentPid;

    public bool IsProcSortStatus => _processExplicitSort && ProcessSortColumn == ProcessSortColumn.Status;

    public bool IsProcSortStarted => _processExplicitSort && ProcessSortColumn == ProcessSortColumn.StartedAt;

    public string ProcHeaderPid => FormatSortHeader(Loc.Instance.InspectorColPid, IsProcSortPid, ProcessSortDescending);

    public string ProcHeaderName => FormatSortHeader(Loc.Instance.InspectorColProcessName, IsProcSortName, ProcessSortDescending);

    public string ProcHeaderParent => FormatSortHeader(Loc.Instance.InspectorColParentPid, IsProcSortParent, ProcessSortDescending);

    public string ProcHeaderStatus => FormatSortHeader(Loc.Instance.InspectorColStatus, IsProcSortStatus, ProcessSortDescending);

    public string ProcHeaderStarted => FormatSortHeader(Loc.Instance.InspectorColStartedAt, IsProcSortStarted, ProcessSortDescending);

    public bool HasPagedProcesses => PagedProcesses.Count > 0;

    public bool HasNoPagedProcesses => PagedProcesses.Count == 0;

    [ObservableProperty]
    public partial string ArtifactSearchText { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsArtifactSortName))]
    [NotifyPropertyChangedFor(nameof(IsArtifactSortPath))]
    [NotifyPropertyChangedFor(nameof(IsArtifactSortProcess))]
    [NotifyPropertyChangedFor(nameof(IsArtifactSortSize))]
    [NotifyPropertyChangedFor(nameof(IsArtifactSortLastWrite))]
    [NotifyPropertyChangedFor(nameof(IsArtifactSortAction))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderName))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderPath))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderSize))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderLastWrite))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderAction))]
    public partial ArtifactSortColumn ArtifactSortColumn { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderName))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderPath))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderSize))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderLastWrite))]
    [NotifyPropertyChangedFor(nameof(ArtifactHeaderAction))]
    public partial bool ArtifactSortDescending { get; set; }

    public bool IsArtifactSortName => ArtifactSortColumn == ArtifactSortColumn.Name;

    public bool IsArtifactSortPath => ArtifactSortColumn == ArtifactSortColumn.Path;

    public bool IsArtifactSortProcess => ArtifactSortColumn == ArtifactSortColumn.Process;

    public bool IsArtifactSortSize => ArtifactSortColumn == ArtifactSortColumn.Size;

    public bool IsArtifactSortLastWrite => ArtifactSortColumn == ArtifactSortColumn.LastWrite;

    public bool IsArtifactSortAction => ArtifactSortColumn == ArtifactSortColumn.Action;

    public string ArtifactHeaderName => FormatSortHeader(Loc.Instance.InspectorColFileName, IsArtifactSortName, ArtifactSortDescending);

    public string ArtifactHeaderPath => FormatSortHeader(Loc.Instance.InspectorColPath, IsArtifactSortPath, ArtifactSortDescending);

    public string ArtifactHeaderProcess => FormatSortHeader(Loc.Instance.InspectorColSourceProcess, IsArtifactSortProcess, ArtifactSortDescending);

    public string ArtifactHeaderSize => FormatSortHeader(Loc.Instance.InspectorColSize, IsArtifactSortSize, ArtifactSortDescending);

    public string ArtifactHeaderLastWrite => FormatSortHeader(Loc.Instance.InspectorColLastWrite, IsArtifactSortLastWrite, ArtifactSortDescending);

    public string ArtifactHeaderAction => FormatSortHeader(Loc.Instance.InspectorColExtractAction, IsArtifactSortAction, ArtifactSortDescending);

    public bool HasPagedArtifacts => PagedArtifacts.Count > 0;

    public bool HasNoPagedArtifacts => PagedArtifacts.Count == 0;

    [ObservableProperty]
    public partial string FileSearchText { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsFileSortSeq))]
    [NotifyPropertyChangedFor(nameof(IsFileSortTime))]
    [NotifyPropertyChangedFor(nameof(IsFileSortAction))]
    [NotifyPropertyChangedFor(nameof(IsFileSortPath))]
    [NotifyPropertyChangedFor(nameof(IsFileSortProcess))]
    [NotifyPropertyChangedFor(nameof(IsFileSortSize))]
    [NotifyPropertyChangedFor(nameof(IsFileSortSource))]
    [NotifyPropertyChangedFor(nameof(FileHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(FileHeaderTime))]
    [NotifyPropertyChangedFor(nameof(FileHeaderAction))]
    [NotifyPropertyChangedFor(nameof(FileHeaderPath))]
    [NotifyPropertyChangedFor(nameof(FileHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(FileHeaderSize))]
    [NotifyPropertyChangedFor(nameof(FileHeaderSource))]
    public partial FileSortColumn FileSortColumn { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FileHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(FileHeaderTime))]
    [NotifyPropertyChangedFor(nameof(FileHeaderAction))]
    [NotifyPropertyChangedFor(nameof(FileHeaderPath))]
    [NotifyPropertyChangedFor(nameof(FileHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(FileHeaderSize))]
    [NotifyPropertyChangedFor(nameof(FileHeaderSource))]
    public partial bool FileSortDescending { get; set; }

    public bool IsFileSortSeq => FileSortColumn == FileSortColumn.Sequence;

    public bool IsFileSortTime => FileSortColumn == FileSortColumn.Timestamp;

    public bool IsFileSortAction => FileSortColumn == FileSortColumn.Action;

    public bool IsFileSortPath => FileSortColumn == FileSortColumn.Path;

    public bool IsFileSortProcess => FileSortColumn == FileSortColumn.Process;

    public bool IsFileSortSize => FileSortColumn == FileSortColumn.Size;

    public bool IsFileSortSource => FileSortColumn == FileSortColumn.Source;

    public string FileHeaderSeq => FormatSortHeader(Loc.Instance.InspectorColSeq, IsFileSortSeq, FileSortDescending);

    public string FileHeaderTime => FormatSortHeader(Loc.Instance.InspectorColTime, IsFileSortTime, FileSortDescending);

    public string FileHeaderAction => FormatSortHeader(Loc.Instance.InspectorColAction, IsFileSortAction, FileSortDescending);

    public string FileHeaderPath => FormatSortHeader(Loc.Instance.InspectorColPath, IsFileSortPath, FileSortDescending);

    public string FileHeaderProcess => FormatSortHeader(Loc.Instance.InspectorColSourceProcess, IsFileSortProcess, FileSortDescending);

    public string FileHeaderSize => FormatSortHeader(Loc.Instance.InspectorColSize, IsFileSortSize, FileSortDescending);

    public string FileHeaderSource => FormatSortHeader(Loc.Instance.InspectorColSource, IsFileSortSource, FileSortDescending);

    public bool HasPagedFiles => PagedFiles.Count > 0;

    public bool HasNoPagedFiles => PagedFiles.Count == 0;

    [ObservableProperty]
    public partial string RegistrySearchText { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsRegSortSeq))]
    [NotifyPropertyChangedFor(nameof(IsRegSortTime))]
    [NotifyPropertyChangedFor(nameof(IsRegSortAction))]
    [NotifyPropertyChangedFor(nameof(IsRegSortKey))]
    [NotifyPropertyChangedFor(nameof(IsRegSortProcess))]
    [NotifyPropertyChangedFor(nameof(IsRegSortSource))]
    [NotifyPropertyChangedFor(nameof(RegHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(RegHeaderTime))]
    [NotifyPropertyChangedFor(nameof(RegHeaderAction))]
    [NotifyPropertyChangedFor(nameof(RegHeaderKey))]
    [NotifyPropertyChangedFor(nameof(RegHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(RegHeaderSource))]
    public partial RegistrySortColumn RegistrySortColumn { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RegHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(RegHeaderTime))]
    [NotifyPropertyChangedFor(nameof(RegHeaderAction))]
    [NotifyPropertyChangedFor(nameof(RegHeaderKey))]
    [NotifyPropertyChangedFor(nameof(RegHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(RegHeaderSource))]
    public partial bool RegistrySortDescending { get; set; }

    public bool IsRegSortSeq => RegistrySortColumn == RegistrySortColumn.Sequence;

    public bool IsRegSortTime => RegistrySortColumn == RegistrySortColumn.Timestamp;

    public bool IsRegSortAction => RegistrySortColumn == RegistrySortColumn.Action;

    public bool IsRegSortKey => RegistrySortColumn == RegistrySortColumn.KeyPath;

    public bool IsRegSortProcess => RegistrySortColumn == RegistrySortColumn.Process;

    public bool IsRegSortSource => RegistrySortColumn == RegistrySortColumn.Source;

    public string RegHeaderSeq => FormatSortHeader(Loc.Instance.InspectorColSeq, IsRegSortSeq, RegistrySortDescending);

    public string RegHeaderTime => FormatSortHeader(Loc.Instance.InspectorColTime, IsRegSortTime, RegistrySortDescending);

    public string RegHeaderAction => FormatSortHeader(Loc.Instance.InspectorColAction, IsRegSortAction, RegistrySortDescending);

    public string RegHeaderKey => FormatSortHeader(Loc.Instance.InspectorColRegistryKey, IsRegSortKey, RegistrySortDescending);

    public string RegHeaderProcess => FormatSortHeader(Loc.Instance.InspectorColSourceProcess, IsRegSortProcess, RegistrySortDescending);

    public string RegHeaderSource => FormatSortHeader(Loc.Instance.InspectorColSource, IsRegSortSource, RegistrySortDescending);

    public bool HasPagedRegistry => PagedRegistry.Count > 0;

    public bool HasNoPagedRegistry => PagedRegistry.Count == 0;

    [ObservableProperty]
    public partial string NetworkSearchText { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNetSortSeq))]
    [NotifyPropertyChangedFor(nameof(IsNetSortTime))]
    [NotifyPropertyChangedFor(nameof(IsNetSortProtocol))]
    [NotifyPropertyChangedFor(nameof(IsNetSortDestination))]
    [NotifyPropertyChangedFor(nameof(IsNetSortProcess))]
    [NotifyPropertyChangedFor(nameof(IsNetSortStatus))]
    [NotifyPropertyChangedFor(nameof(IsNetSortSource))]
    [NotifyPropertyChangedFor(nameof(NetHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(NetHeaderTime))]
    [NotifyPropertyChangedFor(nameof(NetHeaderProtocol))]
    [NotifyPropertyChangedFor(nameof(NetHeaderDestination))]
    [NotifyPropertyChangedFor(nameof(NetHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(NetHeaderStatus))]
    [NotifyPropertyChangedFor(nameof(NetHeaderSource))]
    public partial NetworkSortColumn NetworkSortColumn { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NetHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(NetHeaderTime))]
    [NotifyPropertyChangedFor(nameof(NetHeaderProtocol))]
    [NotifyPropertyChangedFor(nameof(NetHeaderDestination))]
    [NotifyPropertyChangedFor(nameof(NetHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(NetHeaderStatus))]
    [NotifyPropertyChangedFor(nameof(NetHeaderSource))]
    public partial bool NetworkSortDescending { get; set; }

    public bool IsNetSortSeq => NetworkSortColumn == NetworkSortColumn.Sequence;

    public bool IsNetSortTime => NetworkSortColumn == NetworkSortColumn.Timestamp;

    public bool IsNetSortProtocol => NetworkSortColumn == NetworkSortColumn.Protocol;

    public bool IsNetSortDestination => NetworkSortColumn == NetworkSortColumn.Destination;

    public bool IsNetSortProcess => NetworkSortColumn == NetworkSortColumn.Process;

    public bool IsNetSortStatus => NetworkSortColumn == NetworkSortColumn.Status;

    public bool IsNetSortSource => NetworkSortColumn == NetworkSortColumn.Source;

    public string NetHeaderSeq => FormatSortHeader(Loc.Instance.InspectorColSeq, IsNetSortSeq, NetworkSortDescending);

    public string NetHeaderTime => FormatSortHeader(Loc.Instance.InspectorColTime, IsNetSortTime, NetworkSortDescending);

    public string NetHeaderProtocol => FormatSortHeader(Loc.Instance.InspectorColProtocol, IsNetSortProtocol, NetworkSortDescending);

    public string NetHeaderDestination => FormatSortHeader(Loc.Instance.InspectorColDestination, IsNetSortDestination, NetworkSortDescending);

    public string NetHeaderProcess => FormatSortHeader(Loc.Instance.InspectorColSourceProcess, IsNetSortProcess, NetworkSortDescending);

    public string NetHeaderStatus => FormatSortHeader(Loc.Instance.InspectorColStatus, IsNetSortStatus, NetworkSortDescending);

    public string NetHeaderSource => FormatSortHeader(Loc.Instance.InspectorColSource, IsNetSortSource, NetworkSortDescending);

    public bool HasPagedNetwork => PagedNetwork.Count > 0;

    public bool HasNoPagedNetwork => PagedNetwork.Count == 0;

    [ObservableProperty]
    public partial string ApiSearchText { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsApiSortTime))]
    [NotifyPropertyChangedFor(nameof(IsApiSortProcess))]
    [NotifyPropertyChangedFor(nameof(IsApiSortCategory))]
    [NotifyPropertyChangedFor(nameof(IsApiSortName))]
    [NotifyPropertyChangedFor(nameof(IsApiSortArguments))]
    [NotifyPropertyChangedFor(nameof(IsApiSortResult))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderTime))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderCategory))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderName))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderArguments))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderResult))]
    public partial ApiSortColumn ApiSortColumn { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ApiHeaderTime))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderCategory))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderName))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderArguments))]
    [NotifyPropertyChangedFor(nameof(ApiHeaderResult))]
    public partial bool ApiSortDescending { get; set; }

    public bool IsApiSortTime => ApiSortColumn == ApiSortColumn.Timestamp;

    public bool IsApiSortProcess => ApiSortColumn == ApiSortColumn.Process;

    public bool IsApiSortCategory => ApiSortColumn == ApiSortColumn.Category;

    public bool IsApiSortName => ApiSortColumn == ApiSortColumn.ApiName;

    public bool IsApiSortArguments => ApiSortColumn == ApiSortColumn.Arguments;

    public bool IsApiSortResult => ApiSortColumn == ApiSortColumn.Result;

    public string ApiHeaderTime => FormatSortHeader(Loc.Instance.InspectorColTime, IsApiSortTime, ApiSortDescending);

    public string ApiHeaderProcess => FormatSortHeader(Loc.Instance.InspectorColSourceProcess, IsApiSortProcess, ApiSortDescending);

    public string ApiHeaderCategory => FormatSortHeader(Loc.Instance.InspectorColApiCategory, IsApiSortCategory, ApiSortDescending);

    public string ApiHeaderName => FormatSortHeader(Loc.Instance.InspectorColApiName, IsApiSortName, ApiSortDescending);

    public string ApiHeaderArguments => FormatSortHeader(Loc.Instance.InspectorColApiArguments, IsApiSortArguments, ApiSortDescending);

    public string ApiHeaderResult => FormatSortHeader(Loc.Instance.InspectorColApiResult, IsApiSortResult, ApiSortDescending);

    public bool HasPagedApiEvents => PagedApiEvents.Count > 0;

    public bool HasNoPagedApiEvents => PagedApiEvents.Count == 0;

    [ObservableProperty]
    public partial string SignalSearchText { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSigSortTime))]
    [NotifyPropertyChangedFor(nameof(IsSigSortSeverity))]
    [NotifyPropertyChangedFor(nameof(IsSigSortCode))]
    [NotifyPropertyChangedFor(nameof(IsSigSortCategory))]
    [NotifyPropertyChangedFor(nameof(IsSigSortSummary))]
    [NotifyPropertyChangedFor(nameof(IsSigSortProcess))]
    [NotifyPropertyChangedFor(nameof(IsSigSortTrust))]
    [NotifyPropertyChangedFor(nameof(SigHeaderTime))]
    [NotifyPropertyChangedFor(nameof(SigHeaderSeverity))]
    [NotifyPropertyChangedFor(nameof(SigHeaderCode))]
    [NotifyPropertyChangedFor(nameof(SigHeaderCategory))]
    [NotifyPropertyChangedFor(nameof(SigHeaderSummary))]
    [NotifyPropertyChangedFor(nameof(SigHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(SigHeaderTrust))]
    public partial SignalSortColumn SignalSortColumn { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SigHeaderTime))]
    [NotifyPropertyChangedFor(nameof(SigHeaderSeverity))]
    [NotifyPropertyChangedFor(nameof(SigHeaderCode))]
    [NotifyPropertyChangedFor(nameof(SigHeaderCategory))]
    [NotifyPropertyChangedFor(nameof(SigHeaderSummary))]
    [NotifyPropertyChangedFor(nameof(SigHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(SigHeaderTrust))]
    public partial bool SignalSortDescending { get; set; }

    public bool IsSigSortTime => SignalSortColumn == SignalSortColumn.Timestamp;

    public bool IsSigSortSeverity => SignalSortColumn == SignalSortColumn.Severity;

    public bool IsSigSortCode => SignalSortColumn == SignalSortColumn.SignalCode;

    public bool IsSigSortCategory => SignalSortColumn == SignalSortColumn.Category;

    public bool IsSigSortSummary => SignalSortColumn == SignalSortColumn.Summary;

    public bool IsSigSortProcess => SignalSortColumn == SignalSortColumn.Process;

    public bool IsSigSortTrust => SignalSortColumn == SignalSortColumn.TrustLevel;

    public string SigHeaderTime => FormatSortHeader(Loc.Instance.InspectorColTime, IsSigSortTime, SignalSortDescending);

    public string SigHeaderSeverity => FormatSortHeader(Loc.Instance.InspectorColSignalSeverity, IsSigSortSeverity, SignalSortDescending);

    public string SigHeaderCode => FormatSortHeader(Loc.Instance.InspectorColSignalCode, IsSigSortCode, SignalSortDescending);

    public string SigHeaderCategory => FormatSortHeader(Loc.Instance.InspectorColSignalCategory, IsSigSortCategory, SignalSortDescending);

    public string SigHeaderSummary => FormatSortHeader(Loc.Instance.InspectorColSignalSummary, IsSigSortSummary, SignalSortDescending);

    public string SigHeaderProcess => FormatSortHeader(Loc.Instance.InspectorColSourceProcess, IsSigSortProcess, SignalSortDescending);

    public string SigHeaderTrust => FormatSortHeader(Loc.Instance.InspectorColSignalTrust, IsSigSortTrust, SignalSortDescending);

    public bool HasPagedSignals => PagedSignals.Count > 0;

    public bool HasNoPagedSignals => PagedSignals.Count == 0;

    // ---------- Active Table Pagination (Keyset + First/Last + Page Jump + Sequence Jump) ----------

    [ObservableProperty]
    public partial string JumpPageInputText { get; set; }

    [ObservableProperty]
    public partial string JumpSequenceInputText { get; set; }

    public int ActivePage => ActiveTableTab is TelemetryPageTab tab && _paginationByTab.TryGetValue(tab, out TablePaginationState? state)
        ? state.Page
        : 1;

    public int ActiveTotalPages => ActiveTableTab is TelemetryPageTab tab && _paginationByTab.TryGetValue(tab, out TablePaginationState? state)
        ? state.TotalPages
        : 1;

    public int ActiveTotalCount => ActiveTableTab is TelemetryPageTab tab && _paginationByTab.TryGetValue(tab, out TablePaginationState? state)
        ? state.TotalCount
        : 0;

    public string ActivePageSummaryText
    {
        get
        {
            int total = ActiveTotalCount;
            if (total <= 0)
            {
                return Loc.Instance.InspectorPageEmpty;
            }

            int effectivePageSize = ActiveTableTab is TelemetryPageTab tab && _paginationByTab.TryGetValue(tab, out TablePaginationState? state)
                ? Math.Max(1, state.EffectivePageSize)
                : PageSize;
            int start = ((ActivePage - 1) * effectivePageSize) + 1;
            int end = Math.Min(ActivePage * effectivePageSize, total);
            return Loc.FormatApp("Inspector.PageSummaryFormat", start, end, total);
        }
    }

    public string ActivePageIndicatorText => $"{ActivePage} / {ActiveTotalPages}";

    public bool CanGoPreviousPage => ActivePage > 1;

    public bool CanGoNextPage => ActivePage < ActiveTotalPages;

    public bool CanGoFirstPage => ActivePage > 1;

    public bool CanGoLastPage => ActivePage < ActiveTotalPages;

    // ---------- Right-Side 1/3 Detail Drawer ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDetailDrawer))]
    [NotifyPropertyChangedFor(nameof(IsLiveTailPaused))]
    [NotifyPropertyChangedFor(nameof(CanJumpToSelectedDetailTable))]
    [NotifyPropertyChangedFor(nameof(CanJumpToNonProcessDetailTable))]
    [NotifyPropertyChangedFor(nameof(CanDumpSelectedProcess))]
    [NotifyPropertyChangedFor(nameof(CanExtractSelectedArtifact))]
    [NotifyPropertyChangedFor(nameof(ShowDrawerTabs))]
    [NotifyPropertyChangedFor(nameof(DrawerRawRecordsTabLabel))]
    public partial InspectorDetailViewModel? SelectedDetail { get; set; }

    partial void OnSelectedDetailChanged(InspectorDetailViewModel? value)
    {
        if (value is not null)
        {
            CloseColumnFilterPopover();
        }

        CancelPendingDrawerEvidenceQuery();
        _drawerEvidenceSkeletonGate.Reset();
        _loadedEvidenceDetailKey = null;
        IsDrawerRawRecordsTab = false;
        IsLoadingDrawerEvidence = false;
        DrawerEvidenceItems.Clear();
        OnPropertyChanged(nameof(HasDrawerEvidenceItems));
        NotifyDrawerEvidenceSkeletonChanged();
    }

    partial void OnSelectedEventsSourceFilterChanged(UnifiedSourceFilterOption? value)
    {
        if (_suppressTableQuery || value is null)
        {
            return;
        }

        if (ActiveTableTab is TelemetryPageTab tab
            && tab is TelemetryPageTab.Files or TelemetryPageTab.Registry or TelemetryPageTab.Network)
        {
            ResetPageForTab(tab);
            _activePageQueryTask = LoadTabPageAsync(tab);
        }
    }

    partial void OnEventsScopedProcessIdChanged(int? value)
    {
        RebuildDetectionListRows();
    }

    [RelayCommand]
    private void ClearEventsProcessScope()
    {
        if (!HasEventsProcessScope)
        {
            return;
        }

        EventsScopedProcessId = null;
        EventsScopedProcessStartKey = null;
        EventsScopedProcessName = null;

        if (ActiveTableTab == TelemetryPageTab.SecuritySignals)
        {
            RebuildDetectionListRows();
            return;
        }

        if (ActiveTableTab is TelemetryPageTab tab
            && tab is TelemetryPageTab.Files or TelemetryPageTab.Registry or TelemetryPageTab.Network or TelemetryPageTab.Api)
        {
            ResetPageForTab(tab);
            _activePageQueryTask = LoadTabPageAsync(tab);
        }
    }

    [RelayCommand]
    private void SelectDrawerOverviewTab()
    {
        IsDrawerRawRecordsTab = false;
    }

    [RelayCommand]
    private async Task SelectDrawerRawRecordsTabAsync()
    {
        InspectorDetailViewModel? detail = SelectedDetail;
        if (detail is null || !detail.HasRawRecordsTab)
        {
            return;
        }

        IsDrawerRawRecordsTab = true;
        if (string.Equals(_loadedEvidenceDetailKey, detail.ItemKey, StringComparison.Ordinal))
        {
            return;
        }

        await LoadDrawerEvidenceForDetailAsync(detail);
    }

    private async Task LoadDrawerEvidenceForDetailAsync(InspectorDetailViewModel detail)
    {
        string? sandboxId = SelectedSandbox?.SandboxId;
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId) || detail.UnifiedSeq is not long uSeq)
        {
            return;
        }

        long sessionGen = Volatile.Read(ref _sessionGeneration);
        var cts = new CancellationTokenSource();
        ReplaceDrawerEvidenceCts(cts);
        CancellationToken ct = cts.Token;
        long gateToken = _drawerEvidenceSkeletonGate.BeginLoad();
        bool completedNormally = false;

        IsLoadingDrawerEvidence = true;
        DrawerEvidenceItems.Clear();
        OnPropertyChanged(nameof(HasDrawerEvidenceItems));
        NotifyDrawerEvidenceSkeletonChanged();

        try
        {
            IpcResponse response = await _backend.GetUnifiedBehaviorEvidenceAsync(
                new UnifiedBehaviorEvidenceRequest(
                    SandboxId: sandboxId,
                    UnifiedSeq: uSeq,
                    FallbackTable: detail.FallbackEvidenceTable,
                    FallbackSeq: detail.FallbackEvidenceSeq),
                ct);

            if (_disposed
                || ct.IsCancellationRequested
                || sessionGen != Volatile.Read(ref _sessionGeneration)
                || !ReferenceEquals(SelectedDetail, detail))
            {
                return;
            }

            completedNormally = true;
            RunOnUiThread(() =>
            {
                if (_disposed
                    || ct.IsCancellationRequested
                    || sessionGen != Volatile.Read(ref _sessionGeneration)
                    || !ReferenceEquals(SelectedDetail, detail))
                {
                    _drawerEvidenceSkeletonGate.EndLoad(gateToken, allowMinHold: false);
                    return;
                }

                if (response.Success)
                {
                    if (response.UnifiedBehaviorEvidence?.Records is { Count: > 0 } records)
                    {
                        var evidenceRows = new List<InspectorDetailEvidenceItem>(records.Count);
                        for (int i = 0; i < records.Count; i++)
                        {
                            UnifiedBehaviorEvidenceRef rec = records[i];
                            evidenceRows.Add(new InspectorDetailEvidenceItem(
                                SourceKind: rec.SourceKind,
                                SourceTable: rec.SourceTable,
                                SourceSeq: rec.SourceSeq,
                                TimestampUtc: rec.TimestampUtc,
                                Summary: rec.Summary,
                                Detail: rec.Detail));
                        }

                        DrawerEvidenceItems.ReplaceAll(evidenceRows);
                    }
                    else
                    {
                        DrawerEvidenceItems.Clear();
                    }

                    _loadedEvidenceDetailKey = detail.ItemKey;
                }
                else
                {
                    DrawerEvidenceItems.Clear();
                }

                IsLoadingDrawerEvidence = false;
                OnPropertyChanged(nameof(HasDrawerEvidenceItems));
                _drawerEvidenceSkeletonGate.EndLoad(gateToken, allowMinHold: true);
                NotifyDrawerEvidenceSkeletonChanged();
            });
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Inspector", $"GetUnifiedBehaviorEvidence failed for '{sandboxId}' seq={uSeq}.", ex);
        }
        finally
        {
            if (ReferenceEquals(_drawerEvidenceCts, cts) && ReferenceEquals(SelectedDetail, detail))
            {
                RunOnUiThread(() =>
                {
                    if (ReferenceEquals(_drawerEvidenceCts, cts) && ReferenceEquals(SelectedDetail, detail))
                    {
                        IsLoadingDrawerEvidence = false;
                    }
                });
            }

            if (!completedNormally)
            {
                _drawerEvidenceSkeletonGate.EndLoad(gateToken, allowMinHold: false);
            }
        }
    }

    private void CancelPendingDrawerEvidenceQuery() => ReplaceDrawerEvidenceCts(null);

    private void ReplaceDrawerEvidenceCts(CancellationTokenSource? next)
    {
        CancellationTokenSource? prev = Interlocked.Exchange(ref _drawerEvidenceCts, next);
        if (prev is not null)
        {
            try
            {
                prev.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            prev.Dispose();
        }
    }

    public bool HasDetailDrawer => SelectedDetail is not null;

    public bool CanJumpToSelectedDetailTable => IsTabGraph
        && SelectedDetail is { Kind: BehaviorGraphNodeKind.Process
            or BehaviorGraphNodeKind.File
            or BehaviorGraphNodeKind.Registry
            or BehaviorGraphNodeKind.Network };

    public bool CanJumpToNonProcessDetailTable => CanJumpToSelectedDetailTable
        && !(SelectedDetail?.CanViewProcessApiCalls ?? false);

    public bool CanDumpSelectedProcess => SelectedDetail is { CanDumpMemory: true }
        && IsSelectedRunning
        && !IsSelectedRestarting
        && !IsDumpingMemory
        && !IsSelectedAgentDegraded;

    public string? DumpMemoryTooltip => IsSelectedRestarting
        ? Loc.Instance.SandboxesStatusRestarting
        : IsSelectedAgentDegraded
            ? Loc.Instance.AgentUnavailableControlTooltip
            : null;

    public bool CanExtractSelectedArtifact => SelectedDetail is { CanExtractArtifact: true }
        && !IsExtracting
        && !IsSelectedRestarting
        && !IsSelectedAgentDegraded;

    public string? ExtractSingleArtifactTooltip => IsSelectedRestarting
        ? Loc.Instance.SandboxesStatusRestarting
        : IsSelectedAgentDegraded
            ? Loc.Instance.AgentUnavailableControlTooltip
            : null;

    // ---------- Public Synchronization & Entry Points ----------

    public void MarkSandboxArchivedLocally(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        InspectorSandboxOption? option = FindSandboxOption(sandboxId);
        if (option is null)
        {
            return;
        }

        option.IsRunning = false;
        option.IsRestarting = false;
        option.IsArchived = true;
        option.HasDisk = false;
        option.CanOfflineScan = false;
        option.ArchivedAtUtc = DateTimeOffset.UtcNow;

        if (SelectedSandbox is not null
            && string.Equals(SelectedSandbox.SandboxId, option.SandboxId, StringComparison.OrdinalIgnoreCase))
        {
            _loadedPageTab = null;
            _lastSummaryEtag = null;
            _loadedReportRevision = -1;
            if (_summary is not null
                && string.Equals(_summary.SandboxId, option.SandboxId, StringComparison.OrdinalIgnoreCase))
            {
                _summary = _summary with
                {
                    IsRunning = false,
                    IsArchived = true,
                    HasDisk = false,
                    CanOfflineScan = false,
                    ArchivedAtUtc = option.ArchivedAtUtc,
                };
            }
        }

        RebuildOverviewGroups();
        NotifySelectedSandboxRuntimeProperties();
        NotifyReportPropertiesChanged();
        NotifyOverviewEditStateChanged();
    }

    public void UpdateSandboxes(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes)
    {
        Dictionary<string, string> templateNamesById = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            templateNamesById[state.Templates[i].Id] = state.Templates[i].Name;
        }

        Dictionary<string, SandboxProfile> profilesById = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            profilesById[state.Sandboxes[i].Id] = state.Sandboxes[i];
        }

        List<(
            string Id,
            string Name,
            bool IsRunning,
            bool IsRestarting,
            bool CanOfflineScan,
            GuestAgentHealth AgentHealth,
            string TemplateName,
            string? LaunchTargetPath,
            bool LaunchTargetIsDirectory,
            DateTimeOffset LastUsedAtUtc,
            bool IsMonitoringEnabled,
            LifecycleMode LifecycleMode,
            bool IsUnderForensicHold)> desired = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo r = runningSandboxes[i];
            if (r.IsTemplateMaintenance || !seen.Add(r.SandboxId))
            {
                continue;
            }

            profilesById.TryGetValue(r.SandboxId, out SandboxProfile? profile);
            bool hasProfileDisk = profile is not null && !string.IsNullOrWhiteSpace(profile.ActiveVhdxPath);
            string templateId = r.TemplateId ?? profile?.TemplateId ?? string.Empty;
            string templateName = !string.IsNullOrWhiteSpace(templateId)
                && templateNamesById.TryGetValue(templateId, out string? resolvedTemplateName)
                    ? resolvedTemplateName
                    : string.Empty;
            string? launchTargetPath = !string.IsNullOrWhiteSpace(r.LaunchTargetPath)
                ? r.LaunchTargetPath
                : profile?.LaunchTargetPath;
            bool launchTargetIsDir = !string.IsNullOrWhiteSpace(r.LaunchTargetPath)
                ? r.LaunchTargetIsDirectory == true
                : profile?.LaunchTargetIsDirectory == true;
            DateTimeOffset lastUsed = profile is not null && profile.LastUsedAtUtc > r.StartedAtUtc
                ? profile.LastUsedAtUtc
                : r.StartedAtUtc;

            desired.Add((
                r.SandboxId,
                r.Name,
                true,
                r.State == SandboxInstanceState.Restarting,
                hasProfileDisk,
                r.AgentHealth,
                templateName,
                launchTargetPath,
                launchTargetIsDir,
                lastUsed,
                r.IsTelemetryEnabled,
                r.LifecycleMode,
                r.IsForensicHoldActive));
        }

        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile p = state.Sandboxes[i];
            if (!seen.Add(p.Id))
            {
                continue;
            }

            bool canScan = !string.IsNullOrWhiteSpace(p.ActiveVhdxPath);
            string templateName = !string.IsNullOrWhiteSpace(p.TemplateId)
                && templateNamesById.TryGetValue(p.TemplateId, out string? resolvedTemplateName)
                    ? resolvedTemplateName
                    : string.Empty;
            bool isMonitoringEnabled = p.EnableBehaviorMonitoring ?? state.Settings.EnableBehaviorMonitoring;

            desired.Add((
                p.Id,
                p.Name,
                false,
                false,
                canScan,
                GuestAgentHealth.Healthy,
                templateName,
                p.LaunchTargetPath,
                p.LaunchTargetIsDirectory == true,
                p.LastUsedAtUtc,
                isMonitoringEnabled,
                p.LifecycleMode,
                false));
        }

        string? previousSelectedId = SelectedSandbox?.SandboxId;
        bool selectedRunningStateChanged = false;
        HashSet<string> retainedIds = new(seen, StringComparer.OrdinalIgnoreCase);
        _suppressSelectionFetch = true;
        try
        {
            for (int i = Sandboxes.Count - 1; i >= 0; i--)
            {
                InspectorSandboxOption existing = Sandboxes[i];
                if (seen.Contains(existing.SandboxId))
                {
                    continue;
                }

                // Preserve archived history items across 4s GetStatus polls; ApplyOverviewResponse
                // reconciles their additions, renames, and deletions from GetTelemetryOverview.
                if (existing.IsArchived)
                {
                    retainedIds.Add(existing.SandboxId);
                    continue;
                }

                // When a running ephemeral sandbox stops, transition it directly to archived in place
                // so Overview never flickers and a user inspecting Detail isn't kicked back to Overview.
                if (existing.IsRunning && existing.LifecycleMode == LifecycleMode.Ephemeral)
                {
                    existing.IsRunning = false;
                    existing.IsRestarting = false;
                    existing.IsArchived = true;
                    existing.HasDisk = false;
                    existing.CanOfflineScan = false;
                    existing.ArchivedAtUtc = DateTimeOffset.UtcNow;
                    if (previousSelectedId is not null
                        && string.Equals(existing.SandboxId, previousSelectedId, StringComparison.OrdinalIgnoreCase))
                    {
                        selectedRunningStateChanged = true;
                    }

                    retainedIds.Add(existing.SandboxId);
                    continue;
                }

                Sandboxes.RemoveAt(i);
            }

            for (int i = 0; i < desired.Count; i++)
            {
                var entry = desired[i];
                int existingIdx = FindSandboxOptionIndex(entry.Id);
                InspectorSandboxOption item;
                if (existingIdx >= 0)
                {
                    item = Sandboxes[existingIdx];
                    bool isSelectedItem = previousSelectedId is not null
                        && string.Equals(item.SandboxId, previousSelectedId, StringComparison.OrdinalIgnoreCase);
                    if (isSelectedItem && item.IsRunning != entry.IsRunning)
                    {
                        selectedRunningStateChanged = true;
                    }

                    bool targetChanged = !string.Equals(
                        item.LaunchTargetPath ?? string.Empty,
                        entry.LaunchTargetPath ?? string.Empty,
                        StringComparison.OrdinalIgnoreCase);

                    item.Name = entry.Name;
                    item.IsRunning = entry.IsRunning;
                    item.IsRestarting = entry.IsRestarting;
                    item.IsArchived = false;
                    item.LifecycleMode = entry.LifecycleMode;
                    item.HasDisk = entry.IsRunning || entry.CanOfflineScan;
                    item.CanOfflineScan = entry.CanOfflineScan;
                    item.AgentHealth = entry.AgentHealth;
                    item.TemplateName = entry.TemplateName;
                    item.LaunchTargetPath = entry.LaunchTargetPath;
                    item.LaunchTargetIsDirectory = entry.LaunchTargetIsDirectory;
                    item.LastUsedAtUtc = entry.LastUsedAtUtc;
                    item.IsMonitoringEnabled = entry.IsMonitoringEnabled;
                    if (entry.IsRunning && item.IsSelectedForEdit)
                    {
                        item.IsSelectedForEdit = false;
                    }

                    if (existingIdx != i)
                    {
                        Sandboxes.Move(existingIdx, i);
                    }

                    if (targetChanged || item.LaunchIconBitmap is null)
                    {
                        RequestLaunchIconForOption(item);
                    }
                }
                else
                {
                    item = new InspectorSandboxOption(
                        entry.Id,
                        entry.Name,
                        entry.IsRunning,
                        entry.CanOfflineScan,
                        entry.AgentHealth,
                        entry.TemplateName,
                        entry.LaunchTargetPath,
                        entry.LaunchTargetIsDirectory,
                        entry.LastUsedAtUtc,
                        entry.IsMonitoringEnabled,
                        entry.IsRestarting,
                        isArchived: false,
                        lifecycleMode: entry.LifecycleMode,
                        hasDisk: entry.IsRunning || entry.CanOfflineScan);
                    Sandboxes.Insert(i, item);
                    RequestLaunchIconForOption(item);
                }

                item.IsCurrentRunUnderForensicHold = entry.IsUnderForensicHold;
            }

            bool selectedSandboxRemoved = previousSelectedId is not null && !retainedIds.Contains(previousSelectedId);
            InspectorSandboxOption? next = previousSelectedId is not null
                ? FindSandboxOption(previousSelectedId)
                : null;
            next ??= Sandboxes.Count > 0 ? Sandboxes[0] : null;

            if (!ReferenceEquals(SelectedSandbox, next))
            {
                SelectedSandbox = next;
            }
            else if (selectedRunningStateChanged)
            {
                _loadedPageTab = null;
                _lastSummaryEtag = null;
                _loadedReportRevision = -1;
                if (_summary is not null
                    && next is not null
                    && string.Equals(_summary.SandboxId, next.SandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    _summary = _summary with
                    {
                        IsRunning = next.IsRunning,
                        IsArchived = next.IsArchived,
                        HasDisk = next.HasDisk,
                        CanOfflineScan = next.CanOfflineScan,
                        ArchivedAtUtc = next.ArchivedAtUtc ?? _summary.ArchivedAtUtc,
                    };
                }
            }

            if (selectedSandboxRemoved)
            {
                ResetDetailOverlaysAndSelection();
                if (!IsOverviewMode)
                {
                    IsOverviewMode = true;
                }
            }
        }
        finally
        {
            _suppressSelectionFetch = false;
        }

        RebuildOverviewGroups();
        NotifySelectedSandboxRuntimeProperties();
        NotifyReportPropertiesChanged();
        if (IsOverviewEditMode && !HasAnyStoppedSandboxes)
        {
            ExitOverviewEditMode();
        }
        else
        {
            NotifyOverviewEditStateChanged();
        }

        ScheduleIconCachePruneIfNeeded(retainedIds);
    }

    public void SelectSandboxById(string sandboxId)
    {
        InspectorSandboxOption? match = FindSandboxOption(sandboxId);
        if (match is null)
        {
            return;
        }

        // Update SelectedSandbox and start RefreshTelemetryAsync (arming _summarySkeletonGate)
        // BEFORE switching out of Overview mode so Detail views never mount against a stale sandbox.
        _suppressSelectionFetch = true;
        try
        {
            if (!ReferenceEquals(SelectedSandbox, match))
            {
                SelectedSandbox = match;
            }
        }
        finally
        {
            _suppressSelectionFetch = false;
        }

        _ = RefreshTelemetryAsync();
        IsOverviewMode = false;
        _overviewSkeletonGate.Reset();
    }

    public async Task RefreshTelemetryAsync(CancellationToken cancellationToken = default)
    {
        if (_disposed)
        {
            return;
        }

        string? sandboxId = SelectedSandbox?.SandboxId;
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            ResetDetailSkeletonGates();
            ClearTelemetryViews();
            return;
        }

        long sessionGen = Volatile.Read(ref _sessionGeneration);
        CancellationTokenSource linkedCts = cancellationToken.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken)
            : new CancellationTokenSource();
        ReplaceSummaryQueryCts(linkedCts);
        CancellationToken ct = linkedCts.Token;

        bool isColdSummary = _summary is null
            || !string.Equals(_summary.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase);
        long? summaryGateToken = isColdSummary ? _summarySkeletonGate.BeginLoad() : null;
        bool completedNormally = false;

        try
        {
            IpcResponse response = await _backend.GetSandboxTelemetrySummaryAsync(
                sandboxId,
                ifNoneMatchEtag: _lastSummaryEtag,
                ct);

            if (_disposed
                || ct.IsCancellationRequested
                || sessionGen != Volatile.Read(ref _sessionGeneration)
                || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (response.Success && response.TelemetrySummary is TelemetrySummaryResponse summary)
            {
                if (!string.IsNullOrWhiteSpace(summary.Etag))
                {
                    _lastSummaryEtag = summary.Etag;
                }

                if (summary.NotModified)
                {
                    await EnsureActiveTabLoadedForCurrentSandboxAsync(sandboxId, ct);
                    completedNormally = true;
                    return;
                }

                await ApplySummaryAsync(summary, forcePageRefresh: false, ct);
                completedNormally = true;
            }
            else if (!response.Success)
            {
                AppDiagnostics.Debug("Inspector", $"GetSandboxTelemetrySummary failed for '{sandboxId}': {response.ErrorMessage}");
                if (string.Equals(response.ErrorCode, IpcErrorCodes.NotFound, StringComparison.OrdinalIgnoreCase)
                    && SelectedSandbox is { IsArchived: true } missingArchived
                    && string.Equals(missingArchived.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    _suppressSelectionFetch = true;
                    try
                    {
                        Sandboxes.Remove(missingArchived);
                        SelectedSandbox = Sandboxes.Count > 0 ? Sandboxes[0] : null;
                        ResetDetailOverlaysAndSelection();
                        ClearTelemetryViews();
                        if (!IsOverviewMode)
                        {
                            IsOverviewMode = true;
                        }
                    }
                    finally
                    {
                        _suppressSelectionFetch = false;
                    }

                    RebuildOverviewGroups();
                    NotifySelectedSandboxRuntimeProperties();
                    NotifyOverviewEditStateChanged();
                    return;
                }

                if (_summary is not null
                    && !string.Equals(_summary.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    ClearTelemetryViews();
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            if (summaryGateToken is long gateToken)
            {
                _summarySkeletonGate.EndLoad(gateToken, allowMinHold: completedNormally);
            }
        }
    }

    private void ReplaceSummaryQueryCts(CancellationTokenSource? next)
    {
        CancellationTokenSource? prev = Interlocked.Exchange(ref _summaryQueryCts, next);
        if (prev is not null)
        {
            try
            {
                prev.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            prev.Dispose();
        }
    }

    public void UpdateGraphZoom(double zoomScale)
    {
        GraphZoomScale = Math.Clamp(zoomScale, BehaviorGraphCanvas.MinZoom, BehaviorGraphCanvas.MaxZoom);
    }

    public void RefreshLocalizedText()
    {
        RefreshFilteringLocalizedText();
        RefreshAnalysisLocalizedText();
        RefreshReportLocalizedText();
        for (int i = 0; i < OverflowTabs.Count; i++)
        {
            OverflowTabs[i].RefreshLocalizedText();
        }

        for (int i = 0; i < PagedProcesses.Count; i++)
        {
            PagedProcesses[i].RefreshLocalizedText();
        }

        for (int i = 0; i < PagedArtifacts.Count; i++)
        {
            PagedArtifacts[i].RefreshLocalizedText();
        }

        for (int i = 0; i < PagedFiles.Count; i++)
        {
            PagedFiles[i].RefreshLocalizedText();
        }

        for (int i = 0; i < PagedRegistry.Count; i++)
        {
            PagedRegistry[i].RefreshLocalizedText();
        }

        for (int i = 0; i < PagedNetwork.Count; i++)
        {
            PagedNetwork[i].RefreshLocalizedText();
        }

        for (int i = 0; i < PagedApiEvents.Count; i++)
        {
            PagedApiEvents[i].RefreshLocalizedText();
        }

        for (int i = 0; i < PagedSignals.Count; i++)
        {
            PagedSignals[i].RefreshLocalizedText();
        }

        for (int i = 0; i < DetectionListRows.Count; i++)
        {
            DetectionListRows[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ApiCategoryChips.Count; i++)
        {
            ApiCategoryChips[i].RefreshLocalizedText();
        }

        for (int i = 0; i < EventsSourceFilterOptions.Count; i++)
        {
            EventsSourceFilterOptions[i].RefreshLocalizedText();
        }

        OnPropertyChanged(nameof(DrawerRawRecordsTabLabel));

        for (int i = 0; i < Sandboxes.Count; i++)
        {
            Sandboxes[i].RefreshLocalizedText();
        }

        NotifySelectedSandboxRuntimeProperties();
        RefreshOverviewLocalizedText();
        NotifyOverviewEditStateChanged();
        NotifyAllSortHeaders();
        NotifyPaginationChanged();
        OnPropertyChanged(nameof(LiveTailNewCountText));

        if (SelectedTab == InspectorTab.Graph)
        {
            RebuildGraphModel();
            _graphDirty = false;
        }
        else
        {
            _graphDirty = true;
        }

        RebuildSelectedDetailIfOpen();
    }

    /// <summary>
    /// Releases heavy transient telemetry rows, Analysis/Timeline/Report/Signals buffers, graph nodes,
    /// and decoded icon bitmaps when the user navigates away from the Inspector view while preserving
    /// lightweight selection, active tab, sort order, filter rules, and page numbers.
    /// </summary>
    public void ReleaseTransientData()
    {
        if (_disposed)
        {
            return;
        }

        Interlocked.Increment(ref _sessionGeneration);
        Interlocked.Increment(ref _overviewRequestVersion);
        _hasAttemptedOverviewLoad = false;
        ReplaceSummaryQueryCts(null);
        CancelPendingPageQuery();
        CancelPendingSearchDebounce();
        CancelPendingDrawerEvidenceQuery();
        CancelInlineRename();
        CancelDetailArchivedRename();
        CloseColumnFilterPopover();
        CloseGlobalFilterDialog();
        IsEndAnalysisConfirmOpen = false;
        DraftFilterRules.Clear();
        ActiveTabPresets.Clear();
        ColumnFilterEnumItems.Clear();
        SelectedDetail = null;
        _selectedDetailSourceRecord = null;
        SelectedGraphNodeId = null;
        _lastSummaryEtag = null;
        _lastOverviewEtag = null;
        _missingIconPaths.Clear();
        ResetAllSkeletonGates();
        ClearTelemetryViews();
        _iconCache.Clear();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Interlocked.Increment(ref _sessionGeneration);
        Interlocked.Increment(ref _overviewRequestVersion);
        ReplaceSummaryQueryCts(null);
        CancelPendingPageQuery();
        CancelPendingSearchDebounce();
        CancelPendingDrawerEvidenceQuery();
        CancelPendingAnalysisQuery();
        CancelPendingReportQuery();
        DisposeReportCooldownTimer();
        DisposeSkeletonGates();
        _iconCache.Dispose();
        if (_ownsLaunchIconCache)
        {
            for (int i = 0; i < Sandboxes.Count; i++)
            {
                Sandboxes[i].LaunchIconBitmap = null;
            }

            _launchIconCache.Dispose();
        }
    }

    // ---------- Partial Property Change Hooks ----------

    partial void OnSelectedSandboxChanged(InspectorSandboxOption? oldValue, InspectorSandboxOption? newValue)
    {
        if (!string.Equals(oldValue?.SandboxId, newValue?.SandboxId, StringComparison.OrdinalIgnoreCase))
        {
            Interlocked.Increment(ref _sessionGeneration);
            ReplaceSummaryQueryCts(null);
            CancelPendingPageQuery();
            CancelPendingSearchDebounce();
            ResetDetailSkeletonGates();
            foreach (TablePaginationState state in _paginationByTab.Values)
            {
                state.Page = 1;
                state.FirstSequence = null;
                state.LastSequence = null;
            }

            _lastSummaryEtag = null;
            _missingIconPaths.Clear();
            _highlightedRowKey = null;
            _selectedDetailSourceRecord = null;
            SelectedDetail = null;
            SelectedGraphNodeId = null;
            PendingLiveTailNewCount = 0;
            _isTableAtTop = true;
            IsMonitoringEnabled = newValue?.IsMonitoringEnabled ?? true;
            SetActiveApiCategorySilent(InspectorSignalTaxonomy.CategoryAll);
            EventsScopedProcessId = null;
            EventsScopedProcessStartKey = null;
            EventsScopedProcessName = null;
            if (EventsSourceFilterOptions.Count > 0)
            {
                _suppressTableQuery = true;
                try
                {
                    SelectedEventsSourceFilter = EventsSourceFilterOptions[0];
                }
                finally
                {
                    _suppressTableQuery = false;
                }
            }
            GraphZoomScale = 1.0;
            GraphLayoutResetVersion++;
            ResetProcessTreeCollapseState();
            CloseColumnFilterPopover();
            CloseGlobalFilterDialog();
            ClearTelemetryViews();

            // Entering or switching to a different sandbox instance resets to the first tab (Behavior Detections);
            // returning to the same instance preserves the user's last active tab.
            IsEndAnalysisConfirmOpen = false;
            bool wasAlreadyDefaultTab = SelectedTab == InspectorTab.Signals;
            _suppressTabSwitchQuery = true;
            try
            {
                SelectedTab = InspectorTab.Signals;
            }
            finally
            {
                _suppressTabSwitchQuery = false;
            }

            if (wasAlreadyDefaultTab)
            {
                SyncActiveTabFilterState();
                ResetTableScrollToTop(TelemetryPageTab.SecuritySignals);
            }
        }

        if (!_suppressSelectionFetch && !IsOverviewMode)
        {
            _ = RefreshTelemetryAsync();
        }
    }

    partial void OnSelectedTabChanged(InspectorTab oldValue, InspectorTab newValue)
    {
        // Auto-close shared 348px Detail Drawer on primary tab switch.
        SelectedDetail = null;
        _selectedDetailSourceRecord = null;
        SelectedGraphNodeId = null;
        PendingLiveTailNewCount = 0;
        _isTableAtTop = true;
        ClearTableRowSelectionsSilent();
        CloseColumnFilterPopover();
        CloseGlobalFilterDialog();

        if (_summary is not null
            && string.Equals(_summary.SandboxId, SelectedSandbox?.SandboxId, StringComparison.OrdinalIgnoreCase))
        {
            _summarySkeletonGate.Reset();
        }

        if (!ActiveTableTab.HasValue)
        {
            _tableSkeletonGate.Reset();
        }

        if (!_preserveHighlightOnTabChange)
        {
            _highlightedRowKey = null;
        }

        UpdateRowSelectionFlags();
        SyncActiveTabFilterState();

        if (ActiveTableTab is TelemetryPageTab activeTableTab)
        {
            ResetTableScrollToTop(activeTableTab);
        }

        if (_suppressTabSwitchQuery)
        {
            return;
        }

        switch (newValue)
        {
            case InspectorTab.Analysis:
                _ = LoadAnalysisAsync();
                break;

            case InspectorTab.Graph:
                if (_graphDirty)
                {
                    RebuildGraphModel();
                    _graphDirty = false;
                }

                break;

            case InspectorTab.Report:
                _ = LoadReportAsync();
                break;

            case InspectorTab.Artifacts:
            case InspectorTab.ProcessTree:
            case InspectorTab.Files:
            case InspectorTab.Registry:
            case InspectorTab.Network:
            case InspectorTab.Api:
            case InspectorTab.Signals:
                _activePageQueryTask = LoadActivePageAsync();
                break;
        }
    }

    partial void OnSelectedProcessRowChanged(InspectorProcessRow? value)
    {
        if (_syncingListSelection || value is null)
        {
            return;
        }

        SelectProcessRow(value);
    }

    partial void OnSelectedArtifactRowChanged(InspectorArtifactRow? value)
    {
        if (_syncingListSelection || value is null)
        {
            return;
        }

        SelectArtifactRow(value);
    }

    partial void OnSelectedFileRowChanged(InspectorFileRow? value)
    {
        if (_syncingListSelection || value is null)
        {
            return;
        }

        SelectFileRow(value);
    }

    partial void OnSelectedRegistryRowChanged(InspectorRegistryRow? value)
    {
        if (_syncingListSelection || value is null)
        {
            return;
        }

        SelectRegistryRow(value);
    }

    partial void OnSelectedNetworkRowChanged(InspectorNetworkRow? value)
    {
        if (_syncingListSelection || value is null)
        {
            return;
        }

        SelectNetworkRow(value);
    }

    partial void OnSelectedApiRowChanged(InspectorApiRow? value)
    {
        if (_syncingListSelection || value is null)
        {
            return;
        }

        SelectApiRow(value);
    }

    partial void OnSelectedSignalRowChanged(InspectorSignalRow? value)
    {
        if (_syncingListSelection || value is null)
        {
            return;
        }

        SelectSignalRow(value);
    }

    partial void OnSelectedDetectionListRowChanged(InspectorDetectionListRow? value)
    {
        if (_syncingListSelection || value is null)
        {
            return;
        }

        if (value.IsFindingParent && value.Finding is { } finding)
        {
            SetActiveHighlightedRow(value);
            OpenFindingDetail(finding);
            return;
        }

        if (value.IsFindingChildEvidence && value.Finding is { } parentFinding)
        {
            SetActiveHighlightedRow(value);
            OpenFindingDetail(parentFinding);
        }
    }

    [RelayCommand]
    private void ToggleDetectionRowExpand(InspectorDetectionListRow? row)
    {
        if (row is null)
        {
            return;
        }

        if (!row.IsFindingParent || row.Finding is null || !row.IsExpandable)
        {
            return;
        }

        if (!_expandedDetectionFindingIds.Add(row.Finding.FindingId))
        {
            _expandedDetectionFindingIds.Remove(row.Finding.FindingId);
        }

        RebuildDetectionListRows();
    }

    internal void RebuildDetectionListRows()
    {
        bool prevSyncing = _syncingListSelection;
        _syncingListSelection = true;
        try
        {
            string? activeKey = SelectedDetail?.ItemKey ?? _highlightedRowKey;
            string search = SignalSearchText?.Trim() ?? string.Empty;
            int? scopedPid = EventsScopedProcessId;
            TabFilterState? sigFilterState = _tabFilterStates.TryGetValue(TelemetryPageTab.SecuritySignals, out TabFilterState? sfs)
                ? sfs
                : null;
            bool hasSigFilters = sigFilterState is { Conditions.Count: > 0 };

            var rows = new List<InspectorDetectionListRow>(64);
            InspectorDetectionListRow? matchedSelected = null;

            IReadOnlyList<DetectionFindingDto>? findings = _analysisResponse?.Findings;
            if (findings is { Count: > 0 })
            {
                var ordered = new List<DetectionFindingDto>(findings.Count);
                for (int i = 0; i < findings.Count; i++)
                {
                    DetectionFindingDto f = findings[i];
                    if (scopedPid is > 0 && f.LeadPid != scopedPid.Value)
                    {
                        continue;
                    }

                    if (!string.IsNullOrEmpty(search) && !FindingMatchesSearch(f, search))
                    {
                        continue;
                    }

                    if (hasSigFilters && !FindingMatchesFilterState(f, sigFilterState!))
                    {
                        continue;
                    }

                    ordered.Add(f);
                }

                ordered.Sort(static (a, b) =>
                {
                    int sevCmp = b.Severity.CompareTo(a.Severity);
                    if (sevCmp != 0)
                    {
                        return sevCmp;
                    }

                    return b.LastUtc.CompareTo(a.LastUtc);
                });

                for (int i = 0; i < ordered.Count; i++)
                {
                    DetectionFindingDto f = ordered[i];
                    string packId = ResolveCanonicalPackId(f.RuleId, f.Layer, f.PackId);
                    bool isDanger = f.Severity >= TelemetrySignalSeverity.High;
                    bool isWarn = f.Severity == TelemetrySignalSeverity.Medium;

                    int evidenceCount = f.EvidenceSummaries?.Count ?? 0;
                    bool isExpandable = evidenceCount > 0;
                    bool isExpanded = isExpandable && _expandedDetectionFindingIds.Contains(f.FindingId);

                    string rowKey = $"finding:{f.FindingId}";
                    bool isSelected = matchedSelected is null && string.Equals(rowKey, activeKey, StringComparison.Ordinal);
                    Bitmap? procIcon = f.LeadPid > 0 ? _iconCache.TryGet(ResolveProcessImagePath(f.LeadPid)) : null;

                    var parentRow = new InspectorDetectionListRow(
                        kind: InspectorDetectionRowKind.FindingParent,
                        rowKey: rowKey,
                        finding: f,
                        primaryText: f.Title,
                        secondaryText: f.Detail,
                        processDisplay: FormatSourceProcess(f.LeadActor, f.LeadPid),
                        attckId: f.AttckIds is { Count: > 0 } ids ? ids[0] : string.Empty,
                        packId: packId,
                        timeDisplay: f.LastUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture),
                        isDanger: isDanger,
                        isWarn: isWarn,
                        isExpandable: isExpandable,
                        isExpanded: isExpanded,
                        childCount: evidenceCount,
                        iconBitmap: procIcon)
                    {
                        IsSelected = isSelected,
                    };

                    if (isSelected)
                    {
                        matchedSelected = parentRow;
                    }

                    rows.Add(parentRow);

                    if (!isExpanded || f.EvidenceSummaries is not { Count: > 0 } evList)
                    {
                        continue;
                    }

                    for (int e = 0; e < evList.Count; e++)
                    {
                        string evText = evList[e];
                        if (string.IsNullOrWhiteSpace(evText))
                        {
                            continue;
                        }

                        rows.Add(new InspectorDetectionListRow(
                            kind: InspectorDetectionRowKind.FindingChildEvidence,
                            rowKey: $"finding-ev:{f.FindingId}:{e}",
                            finding: f,
                            primaryText: evText));
                    }
                }
            }

            DetectionListRows.ReplaceAll(rows);
            SelectedDetectionListRow = matchedSelected;
            SyncActiveHighlightedRowAfterReplace(matchedSelected);
            OnPropertyChanged(nameof(HasDetectionListRows));
            OnPropertyChanged(nameof(HasNoDetectionListRows));
            OnPropertyChanged(nameof(ShowPagedSignalsList));
            OnPropertyChanged(nameof(ShowNoPagedSignals));
            OnPropertyChanged(nameof(ShowTablePaginationBar));
        }
        finally
        {
            _syncingListSelection = prevSyncing;
        }
    }

    private static bool FindingMatchesSearch(DetectionFindingDto f, string search)
    {
        if (f.Title.Contains(search, StringComparison.OrdinalIgnoreCase)
            || f.RuleId.Contains(search, StringComparison.OrdinalIgnoreCase)
            || (!string.IsNullOrWhiteSpace(f.Detail) && f.Detail.Contains(search, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrWhiteSpace(f.LeadActor) && f.LeadActor.Contains(search, StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrWhiteSpace(f.GroupTitle) && f.GroupTitle.Contains(search, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (f.AttckIds is { Count: > 0 } ids)
        {
            for (int i = 0; i < ids.Count; i++)
            {
                if (ids[i].Contains(search, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool FindingMatchesFilterState(DetectionFindingDto finding, TabFilterState state)
    {
        if (state.Conditions.Count == 0)
        {
            return true;
        }

        bool isOr = state.Logic == TelemetryFilterLogic.Or;
        for (int i = 0; i < state.Conditions.Count; i++)
        {
            bool matched = FindingMatchesFilterCondition(finding, state.Conditions[i]);
            if (isOr && matched)
            {
                return true;
            }

            if (!isOr && !matched)
            {
                return false;
            }
        }

        return !isOr;
    }

    private static bool FindingMatchesFilterCondition(DetectionFindingDto finding, TelemetryFilterCondition condition)
    {
        string field = condition.Field;
        string expected = condition.Value;
        TelemetryFilterOperator op = condition.Operator;

        if (string.Equals(field, "Severity", StringComparison.OrdinalIgnoreCase))
        {
            return MatchTextFilter(finding.Severity.ToString(), expected, op);
        }

        if (string.Equals(field, "TrustLevel", StringComparison.OrdinalIgnoreCase))
        {
            return MatchTextFilter(finding.TrustLevel.ToString(), expected, op);
        }

        if (string.Equals(field, "Pid", StringComparison.OrdinalIgnoreCase))
        {
            if (!long.TryParse(expected, NumberStyles.Integer, CultureInfo.InvariantCulture, out long num))
            {
                return false;
            }

            long actual = finding.LeadPid;
            return op switch
            {
                TelemetryFilterOperator.Equals => actual == num,
                TelemetryFilterOperator.NotEquals => actual != num,
                TelemetryFilterOperator.GreaterThan => actual > num,
                TelemetryFilterOperator.LessThan => actual < num,
                _ => false,
            };
        }

        if (string.Equals(field, "SignalCode", StringComparison.OrdinalIgnoreCase))
        {
            bool negative = op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains;
            if (negative)
            {
                return MatchTextFilter(finding.RuleId, expected, op)
                    && MatchTextFilter(finding.GroupKey ?? string.Empty, expected, op)
                    && MatchTextFilter(finding.Title, expected, op)
                    && MatchTextFilter(finding.GroupTitle ?? string.Empty, expected, op);
            }

            return MatchTextFilter(finding.RuleId, expected, op)
                || MatchTextFilter(finding.GroupKey ?? string.Empty, expected, op)
                || MatchTextFilter(finding.Title, expected, op)
                || MatchTextFilter(finding.GroupTitle ?? string.Empty, expected, op);
        }

        if (string.Equals(field, "Category", StringComparison.OrdinalIgnoreCase))
        {
            string packId = ResolveCanonicalPackId(finding.RuleId, finding.Layer, finding.PackId);
            string packLabel = FormatRulePackLabel(packId);
            bool negative = op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains;
            if (negative)
            {
                return MatchTextFilter(packId, expected, op)
                    && MatchTextFilter(packLabel, expected, op)
                    && MatchTextFilter(finding.Layer.ToString(), expected, op);
            }

            return MatchTextFilter(packId, expected, op)
                || MatchTextFilter(packLabel, expected, op)
                || MatchTextFilter(finding.Layer.ToString(), expected, op);
        }

        if (string.Equals(field, "Summary", StringComparison.OrdinalIgnoreCase))
        {
            bool negative = op is TelemetryFilterOperator.NotEquals or TelemetryFilterOperator.NotContains;
            if (negative)
            {
                return MatchTextFilter(finding.Title, expected, op)
                    && MatchTextFilter(finding.Detail ?? string.Empty, expected, op);
            }

            return MatchTextFilter(finding.Title, expected, op)
                || MatchTextFilter(finding.Detail ?? string.Empty, expected, op);
        }

        if (string.Equals(field, "Process", StringComparison.OrdinalIgnoreCase))
        {
            return MatchTextFilter(finding.LeadActor ?? string.Empty, expected, op);
        }

        return true;
    }

    private static bool MatchTextFilter(string actual, string expected, TelemetryFilterOperator op) =>
        op switch
        {
            TelemetryFilterOperator.Equals => string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase),
            TelemetryFilterOperator.NotEquals => !string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase),
            TelemetryFilterOperator.Contains => actual.Contains(expected, StringComparison.OrdinalIgnoreCase),
            TelemetryFilterOperator.NotContains => !actual.Contains(expected, StringComparison.OrdinalIgnoreCase),
            TelemetryFilterOperator.StartsWith => actual.StartsWith(expected, StringComparison.OrdinalIgnoreCase),
            _ => false,
        };

    partial void OnShowGraphProcessesChanged(bool value) => RebuildGraphModel();

    partial void OnShowGraphFilesChanged(bool value) => RebuildGraphModel();

    partial void OnShowGraphRegistryChanged(bool value) => RebuildGraphModel();

    partial void OnShowGraphNetworkChanged(bool value) => RebuildGraphModel();

    partial void OnProcessSearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(TelemetryPageTab.ProcessTree);
        ScheduleDebouncedPageQuery(TelemetryPageTab.ProcessTree);
    }

    partial void OnArtifactSearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(TelemetryPageTab.Artifacts);
        ScheduleDebouncedPageQuery(TelemetryPageTab.Artifacts);
    }

    partial void OnFileSearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(TelemetryPageTab.Files);
        ScheduleDebouncedPageQuery(TelemetryPageTab.Files);
    }

    partial void OnRegistrySearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(TelemetryPageTab.Registry);
        ScheduleDebouncedPageQuery(TelemetryPageTab.Registry);
    }

    partial void OnNetworkSearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(TelemetryPageTab.Network);
        ScheduleDebouncedPageQuery(TelemetryPageTab.Network);
    }

    partial void OnApiSearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(TelemetryPageTab.Api);
        ScheduleDebouncedPageQuery(TelemetryPageTab.Api);
    }

    partial void OnSignalSearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        RebuildDetectionListRows();
    }

    // ---------- 10 Flattened Top-Level Tab Commands ----------

    [RelayCommand]
    private void SelectTabAnalysis() => SelectedTab = InspectorTab.Analysis;

    [RelayCommand]
    private void SelectTabReport() => SelectedTab = InspectorTab.Report;

    [RelayCommand]
    private void SelectTabGraph() => SelectedTab = InspectorTab.Graph;

    [RelayCommand]
    private void SelectTabArtifacts() => NavigateToTableTab(TelemetryPageTab.Artifacts);

    [RelayCommand]
    private void SelectTabProcessTree() => NavigateToTableTab(TelemetryPageTab.ProcessTree);

    [RelayCommand]
    private void SelectTabFiles() => NavigateToTableTab(TelemetryPageTab.Files);

    [RelayCommand]
    private void SelectTabRegistry() => NavigateToTableTab(TelemetryPageTab.Registry);

    [RelayCommand]
    private void SelectTabNetwork() => NavigateToTableTab(TelemetryPageTab.Network);

    [RelayCommand]
    private void SelectTabApi() => NavigateToTableTab(TelemetryPageTab.Api);

    [RelayCommand]
    private void SelectTabSignals() => NavigateToTableTab(TelemetryPageTab.SecuritySignals);

    [RelayCommand]
    private void SelectInspectorTab(InspectorTab tab)
    {
        SelectedTab = tab;
    }

    private void NavigateToTableTab(TelemetryPageTab targetTableTab, bool triggerQuery = true)
    {
        InspectorTab targetInspectorTab = MapTableTabToInspectorTab(targetTableTab);
        bool changed = SelectedTab != targetInspectorTab;

        if (!changed)
        {
            if (triggerQuery)
            {
                SyncActiveTabFilterState();
                _activePageQueryTask = LoadTabPageAsync(targetTableTab);
            }

            return;
        }

        _suppressTabSwitchQuery = true;
        try
        {
            SelectedTab = targetInspectorTab;
        }
        finally
        {
            _suppressTabSwitchQuery = false;
        }

        SyncActiveTabFilterState();
        if (triggerQuery)
        {
            _activePageQueryTask = LoadTabPageAsync(targetTableTab);
        }
    }

    [RelayCommand]
    private void SelectApiCategoryChip(InspectorApiCategoryChip? chip)
    {
        if (chip is null)
        {
            return;
        }

        if (_tabFilterStates.TryGetValue(TelemetryPageTab.Api, out TabFilterState? apiFilterState)
            && apiFilterState.Conditions.RemoveAll(
                static c => string.Equals(c.Field, "Category", StringComparison.OrdinalIgnoreCase)) > 0)
        {
            SyncActiveTabFilterState();
        }

        SetActiveApiCategorySilent(chip.Key);
        ResetPageForTab(TelemetryPageTab.Api);
        if (ActiveTableTab == TelemetryPageTab.Api)
        {
            _activePageQueryTask = LoadTabPageAsync(TelemetryPageTab.Api);
        }
    }

    [RelayCommand]
    private void ViewTamperEventsFromBanner()
    {
        CloseDetailDrawer();
        CancelPendingSearchDebounce();
        _suppressTableQuery = true;
        try
        {
            SetTabFilterGroupSilent(
                TelemetryPageTab.Api,
                new TelemetryFilterGroup(
                    TelemetryFilterLogic.And,
                    [new TelemetryFilterCondition("Flagged", TelemetryFilterOperator.Equals, "true")]));
            EventsScopedProcessId = null;
            EventsScopedProcessStartKey = null;
            EventsScopedProcessName = null;
            ApiSearchText = string.Empty;
            SetActiveApiCategorySilent(InspectorSignalTaxonomy.CategorySystem);
            ResetPageForTab(TelemetryPageTab.Api);
        }
        finally
        {
            _suppressTableQuery = false;
        }

        NavigateToTableTab(TelemetryPageTab.Api, triggerQuery: true);
        SyncActiveTabFilterState();
    }

    [RelayCommand]
    private void ViewSelectedProcessApiCalls()
    {
        if (SelectedDetail?.TargetProcessId is not int pid || pid <= 0)
        {
            return;
        }

        NavigateToEventsWithProcessScope(
            TelemetryPageTab.Api,
            pid,
            SelectedDetail.TargetProcessStartKey,
            SelectedDetail.TargetProcessName,
            apiCategoryKey: InspectorSignalTaxonomy.CategoryAll,
            searchText: null);
    }

    [RelayCommand]
    private void LocateArtifactTriggeringApi()
    {
        if (SelectedDetail?.TargetProcessId is not int pid || pid <= 0)
        {
            return;
        }

        NavigateToEventsWithProcessScope(
            TelemetryPageTab.Api,
            pid,
            SelectedDetail.TargetProcessStartKey,
            SelectedDetail.TargetProcessName,
            apiCategoryKey: InspectorSignalTaxonomy.CategoryAll,
            searchText: null);
    }

    [RelayCommand]
    private async Task LocateSelectedProcessInTreeAsync()
    {
        string? sandboxId = SelectedSandbox?.SandboxId;
        InspectorDetailViewModel? detail = SelectedDetail;
        if (detail is null || string.IsNullOrWhiteSpace(sandboxId) || detail.TargetProcessId is not int pid || pid <= 0)
        {
            return;
        }

        string locateKey = _selectedDetailSourceRecord is TelemetryProcessRecord selectedProc
            ? GetProcessLocateKey(selectedProc)
            : (detail.TargetProcessStartKey != 0
                ? $"proc:k:{detail.TargetProcessStartKey.ToString(CultureInfo.InvariantCulture)}"
                : $"proc:{pid.ToString(CultureInfo.InvariantCulture)}");
        string highlightKey = _selectedDetailSourceRecord is TelemetryProcessRecord selectedProcForHighlight
            ? GetProcessItemKey(selectedProcForHighlight)
            : locateKey;

        CancelPendingSearchDebounce();
        _suppressTableQuery = true;
        try
        {
            ClearTabFilterStateSilent(TelemetryPageTab.ProcessTree);
            ProcessSearchText = string.Empty;
            ResetPageForTab(TelemetryPageTab.ProcessTree);
        }
        finally
        {
            _suppressTableQuery = false;
        }

        Interlocked.Increment(ref _inFlightLocateQueries);
        try
        {
            _highlightedRowKey = highlightKey;
            _preserveHighlightOnTabChange = true;
            try
            {
                NavigateToTableTab(TelemetryPageTab.ProcessTree, triggerQuery: false);
            }
            finally
            {
                _preserveHighlightOnTabChange = false;
            }

            Task queryTask = QueryPageCoreAsync(
                sandboxId,
                TelemetryPageTab.ProcessTree,
                pageOverride: 1,
                locateItemKey: locateKey,
                cursorSequence: null,
                cursorDirection: null,
                isBackgroundRefresh: false,
                CancellationToken.None);
            _activePageQueryTask = queryTask;
            await queryTask;
        }
        finally
        {
            Interlocked.Decrement(ref _inFlightLocateQueries);
        }
    }

    [RelayCommand]
    private void LocateSelectedProcessInGraph()
    {
        InspectorDetailViewModel? detail = SelectedDetail;
        if (detail is null || detail.TargetProcessId is not int pid || pid <= 0)
        {
            return;
        }

        int? expectedBootSeq = _selectedDetailSourceRecord is TelemetryProcessRecord srcProc
            ? Math.Max(1, srcProc.BootSeq)
            : null;
        TelemetryProcessRecord? targetProc = null;
        if (_summary?.GraphProcesses is { Count: > 0 } graphProcs)
        {
            for (int i = 0; i < graphProcs.Count; i++)
            {
                TelemetryProcessRecord candidate = graphProcs[i];
                if (expectedBootSeq.HasValue && Math.Max(1, candidate.BootSeq) != expectedBootSeq.Value)
                {
                    continue;
                }

                bool matches = detail.TargetProcessStartKey != 0 && candidate.ProcessStartKey != 0
                    ? candidate.ProcessStartKey == detail.TargetProcessStartKey
                    : candidate.ProcessId == pid;
                if (matches)
                {
                    targetProc = candidate;
                    break;
                }
            }
        }

        if (!ShowGraphProcesses)
        {
            ShowGraphProcesses = true;
        }

        SelectedTab = InspectorTab.Graph;
        SelectedDetail = null;
        _selectedDetailSourceRecord = null;
        if (targetProc is not null)
        {
            SelectedGraphNodeId = GetProcessItemKey(targetProc);
        }
    }

    public void ScopeEventsToProcess(
        TelemetryPageTab targetTab,
        int pid,
        ulong processStartKey,
        string? processName)
    {
        if (pid <= 0)
        {
            return;
        }

        NavigateToEventsWithProcessScope(
            targetTab,
            pid,
            processStartKey,
            processName,
            apiCategoryKey: InspectorSignalTaxonomy.CategoryAll,
            searchText: null);
    }

    private void NavigateToEventsWithProcessScope(
        TelemetryPageTab targetTab,
        int pid,
        ulong processStartKey,
        string? processName,
        string? apiCategoryKey,
        string? searchText)
    {
        CloseDetailDrawer();
        CancelPendingSearchDebounce();
        _suppressTableQuery = true;
        try
        {
            if (pid > 0)
            {
                EventsScopedProcessId = pid;
                EventsScopedProcessStartKey = processStartKey != 0 ? processStartKey : null;
                EventsScopedProcessName = processName;
            }
            else
            {
                EventsScopedProcessId = null;
                EventsScopedProcessStartKey = null;
                EventsScopedProcessName = null;
            }

            if (EventsSourceFilterOptions.Count > 0)
            {
                SelectedEventsSourceFilter = EventsSourceFilterOptions[0];
            }

            ClearTabFilterStateSilent(targetTab);
            ResetPageForTab(targetTab);

            switch (targetTab)
            {
                case TelemetryPageTab.Files:
                    FileSearchText = searchText ?? string.Empty;
                    break;

                case TelemetryPageTab.Registry:
                    RegistrySearchText = searchText ?? string.Empty;
                    break;

                case TelemetryPageTab.Network:
                    NetworkSearchText = searchText ?? string.Empty;
                    break;

                case TelemetryPageTab.Api:
                    SetActiveApiCategorySilent(apiCategoryKey ?? InspectorSignalTaxonomy.CategoryAll);
                    ApiSearchText = searchText ?? string.Empty;
                    break;

                case TelemetryPageTab.SecuritySignals:
                    SignalSearchText = searchText ?? string.Empty;
                    break;
            }
        }
        finally
        {
            _suppressTableQuery = false;
        }

        NavigateToTableTab(targetTab, triggerQuery: true);
    }

    private void SetActiveApiCategorySilent(string categoryKey)
    {
        string normalized = string.IsNullOrWhiteSpace(categoryKey)
            ? InspectorSignalTaxonomy.CategoryAll
            : categoryKey;
        ActiveApiCategoryKey = normalized;
        for (int i = 0; i < ApiCategoryChips.Count; i++)
        {
            ApiCategoryChips[i].IsActive = string.Equals(ApiCategoryChips[i].Key, normalized, StringComparison.OrdinalIgnoreCase);
        }
    }

    [RelayCommand]
    private void OpenSettings() => _openSettings?.Invoke();

    [RelayCommand]
    private void OpenSelectedSandboxSettings()
    {
        if (!CanOpenSelectedSandboxSettings)
        {
            return;
        }

        if (SelectedSandbox is not null && _openSelectedSandboxGeneral is not null)
        {
            _openSelectedSandboxGeneral(SelectedSandbox.SandboxId);
            return;
        }

        _openSettings?.Invoke();
    }

    [RelayCommand]
    private void OpenSelectedSandboxStatus() => OpenSelectedSandboxSettings();

    [RelayCommand]
    private void GoToHome() => _openHome?.Invoke();

    public InspectorTableColumnWidths? GetColumnWidths(TelemetryPageTab tab)
    {
        return tab switch
        {
            TelemetryPageTab.ProcessTree => ProcessColumns,
            TelemetryPageTab.Artifacts => ArtifactColumns,
            TelemetryPageTab.Files => FileColumns,
            TelemetryPageTab.Registry => RegistryColumns,
            TelemetryPageTab.Network => NetworkColumns,
            TelemetryPageTab.Api => ApiColumns,
            TelemetryPageTab.SecuritySignals => SignalColumns,
            _ => null,
        };
    }

    public void AutoFitTableColumns(TelemetryPageTab tab, double viewportWidth)
    {
        GetColumnWidths(tab)?.AutoFit(viewportWidth);
    }

    public void ResizeTableColumn(TelemetryPageTab tab, int columnIndex, double delta)
    {
        GetColumnWidths(tab)?.ResizeColumn(columnIndex, delta);
    }

    public void ResetTableColumns(TelemetryPageTab tab)
    {
        GetColumnWidths(tab)?.ResetToAutoFit();
    }

    [RelayCommand]
    private async Task ViewSelectedDetailInTableAsync()
    {
        string? sandboxId = SelectedSandbox?.SandboxId;
        InspectorDetailViewModel? detail = SelectedDetail;
        if (detail is null || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        TelemetryPageTab? targetTab = detail.Kind switch
        {
            BehaviorGraphNodeKind.Process => TelemetryPageTab.ProcessTree,
            BehaviorGraphNodeKind.File => TelemetryPageTab.Files,
            BehaviorGraphNodeKind.Registry => TelemetryPageTab.Registry,
            BehaviorGraphNodeKind.Network => TelemetryPageTab.Network,
            BehaviorGraphNodeKind.Api => TelemetryPageTab.Api,
            BehaviorGraphNodeKind.Signal => TelemetryPageTab.SecuritySignals,
            _ => null,
        };

        if (!targetTab.HasValue)
        {
            return;
        }

        string itemKey = detail.ItemKey;
        string locateKey = _selectedDetailSourceRecord is TelemetryProcessRecord selectedProc
            ? GetProcessLocateKey(selectedProc)
            : itemKey;
        CancelPendingSearchDebounce();

        _suppressTableQuery = true;
        try
        {
            ClearTabFilterStateSilent(targetTab.Value);
            EventsScopedProcessId = null;
            EventsScopedProcessStartKey = null;
            EventsScopedProcessName = null;
            if (EventsSourceFilterOptions.Count > 0)
            {
                SelectedEventsSourceFilter = EventsSourceFilterOptions[0];
            }

            ResetPageForTab(targetTab.Value);
            switch (targetTab.Value)
            {
                case TelemetryPageTab.ProcessTree:
                    ProcessSearchText = string.Empty;
                    break;

                case TelemetryPageTab.Files:
                    FileSearchText = string.Empty;
                    break;

                case TelemetryPageTab.Registry:
                    RegistrySearchText = string.Empty;
                    break;

                case TelemetryPageTab.Network:
                    NetworkSearchText = string.Empty;
                    break;

                case TelemetryPageTab.Api:
                    ApiSearchText = string.Empty;
                    SetActiveApiCategorySilent(InspectorSignalTaxonomy.CategoryAll);
                    break;

                case TelemetryPageTab.SecuritySignals:
                    SignalSearchText = string.Empty;
                    break;
            }
        }
        finally
        {
            _suppressTableQuery = false;
        }

        Interlocked.Increment(ref _inFlightLocateQueries);
        try
        {
            _highlightedRowKey = itemKey;
            _preserveHighlightOnTabChange = true;
            try
            {
                SelectedDetail = null;
                _selectedDetailSourceRecord = null;
                SelectedGraphNodeId = null;
                NavigateToTableTab(targetTab.Value, triggerQuery: false);
            }
            finally
            {
                _preserveHighlightOnTabChange = false;
            }

            Task queryTask = QueryPageCoreAsync(
                sandboxId,
                targetTab.Value,
                pageOverride: 1,
                locateItemKey: locateKey,
                cursorSequence: null,
                cursorDirection: null,
                isBackgroundRefresh: false,
                CancellationToken.None);
            _activePageQueryTask = queryTask;
            await queryTask;
        }
        finally
        {
            Interlocked.Decrement(ref _inFlightLocateQueries);
        }
    }

    // ---------- Graph Overlay Commands ----------

    [RelayCommand]
    private void ToggleGraphProcesses() => ShowGraphProcesses = !ShowGraphProcesses;

    [RelayCommand]
    private void ToggleGraphFiles() => ShowGraphFiles = !ShowGraphFiles;

    [RelayCommand]
    private void ToggleGraphRegistry() => ShowGraphRegistry = !ShowGraphRegistry;

    [RelayCommand]
    private void ToggleGraphNetwork() => ShowGraphNetwork = !ShowGraphNetwork;

    [RelayCommand]
    private void ResetGraphLayout()
    {
        GraphZoomScale = 1.0;
        GraphLayoutResetVersion++;
    }

    // ---------- Column Sort Commands (All 7 SQL Tables) ----------

    [RelayCommand]
    private void SortProcessesBy(string? columnName)
    {
        if (!Enum.TryParse(columnName, ignoreCase: true, out ProcessSortColumn column))
        {
            return;
        }

        if (_processExplicitSort && ProcessSortColumn == column)
        {
            ProcessSortDescending = !ProcessSortDescending;
        }
        else
        {
            _processExplicitSort = true;
            ProcessSortColumn = column;
            ProcessSortDescending = false;
        }

        ResetPageForTab(TelemetryPageTab.ProcessTree);
        NotifyProcessSortHeaders();
        _activePageQueryTask = LoadTabPageAsync(TelemetryPageTab.ProcessTree);
    }

    [RelayCommand]
    private void SortArtifactsBy(string? columnName)
    {
        if (!Enum.TryParse(columnName, ignoreCase: true, out ArtifactSortColumn column))
        {
            return;
        }

        if (ArtifactSortColumn == column)
        {
            ArtifactSortDescending = !ArtifactSortDescending;
        }
        else
        {
            ArtifactSortColumn = column;
            ArtifactSortDescending = false;
        }

        ResetPageForTab(TelemetryPageTab.Artifacts);
        _activePageQueryTask = LoadTabPageAsync(TelemetryPageTab.Artifacts);
    }

    [RelayCommand]
    private void SortFilesBy(string? columnName)
    {
        if (!Enum.TryParse(columnName, ignoreCase: true, out FileSortColumn column))
        {
            return;
        }

        if (FileSortColumn == column)
        {
            FileSortDescending = !FileSortDescending;
        }
        else
        {
            FileSortColumn = column;
            FileSortDescending = false;
        }

        ResetPageForTab(TelemetryPageTab.Files);
        _activePageQueryTask = LoadTabPageAsync(TelemetryPageTab.Files);
    }

    [RelayCommand]
    private void SortRegistryBy(string? columnName)
    {
        if (!Enum.TryParse(columnName, ignoreCase: true, out RegistrySortColumn column))
        {
            return;
        }

        if (RegistrySortColumn == column)
        {
            RegistrySortDescending = !RegistrySortDescending;
        }
        else
        {
            RegistrySortColumn = column;
            RegistrySortDescending = false;
        }

        ResetPageForTab(TelemetryPageTab.Registry);
        _activePageQueryTask = LoadTabPageAsync(TelemetryPageTab.Registry);
    }

    [RelayCommand]
    private void SortNetworkBy(string? columnName)
    {
        if (!Enum.TryParse(columnName, ignoreCase: true, out NetworkSortColumn column))
        {
            return;
        }

        if (NetworkSortColumn == column)
        {
            NetworkSortDescending = !NetworkSortDescending;
        }
        else
        {
            NetworkSortColumn = column;
            NetworkSortDescending = false;
        }

        ResetPageForTab(TelemetryPageTab.Network);
        _activePageQueryTask = LoadTabPageAsync(TelemetryPageTab.Network);
    }

    [RelayCommand]
    private void SortApiBy(string? columnName)
    {
        if (!Enum.TryParse(columnName, ignoreCase: true, out ApiSortColumn column))
        {
            return;
        }

        if (ApiSortColumn == column)
        {
            ApiSortDescending = !ApiSortDescending;
        }
        else
        {
            ApiSortColumn = column;
            ApiSortDescending = false;
        }

        ResetPageForTab(TelemetryPageTab.Api);
        _activePageQueryTask = LoadTabPageAsync(TelemetryPageTab.Api);
    }

    [RelayCommand]
    private void SortSignalsBy(string? columnName)
    {
        if (!Enum.TryParse(columnName, ignoreCase: true, out SignalSortColumn column))
        {
            return;
        }

        if (SignalSortColumn == column)
        {
            SignalSortDescending = !SignalSortDescending;
        }
        else
        {
            SignalSortColumn = column;
            SignalSortDescending = false;
        }

        ResetPageForTab(TelemetryPageTab.SecuritySignals);
        _activePageQueryTask = LoadTabPageAsync(TelemetryPageTab.SecuritySignals);
    }

    // ---------- Keyset + First/Last + Page Jump + Sequence Jump Pagination Commands ----------

    [RelayCommand]
    private void FirstPage()
    {
        if (ActiveTableTab is TelemetryPageTab tab
            && _paginationByTab.TryGetValue(tab, out TablePaginationState? state)
            && state.Page > 1)
        {
            state.Page = 1;
            PendingLiveTailNewCount = 0;
            ResetTableScrollToTop(tab);
            _activePageQueryTask = LoadTabPageAsync(tab);
        }
    }

    [RelayCommand]
    private void PreviousPage()
    {
        if (ActiveTableTab is TelemetryPageTab tab
            && _paginationByTab.TryGetValue(tab, out TablePaginationState? state)
            && state.Page > 1)
        {
            state.Page--;
            ResetTableScrollToTop(tab);
            long? cursorSeq = CanUseKeysetCursor(tab) ? state.FirstSequence : null;
            string? cursorDir = cursorSeq.HasValue ? TelemetryCursorDirections.Previous : null;
            _activePageQueryTask = LoadTabPageAsync(tab, cursorSequence: cursorSeq, cursorDirection: cursorDir);
        }
    }

    [RelayCommand]
    private void NextPage()
    {
        if (ActiveTableTab is TelemetryPageTab tab
            && _paginationByTab.TryGetValue(tab, out TablePaginationState? state)
            && state.Page < state.TotalPages)
        {
            state.Page++;
            ResetTableScrollToTop(tab);
            long? cursorSeq = CanUseKeysetCursor(tab) ? state.LastSequence : null;
            string? cursorDir = cursorSeq.HasValue ? TelemetryCursorDirections.Next : null;
            _activePageQueryTask = LoadTabPageAsync(tab, cursorSequence: cursorSeq, cursorDirection: cursorDir);
        }
    }

    [RelayCommand]
    private void LastPage()
    {
        if (ActiveTableTab is TelemetryPageTab tab
            && _paginationByTab.TryGetValue(tab, out TablePaginationState? state)
            && state.Page < state.TotalPages)
        {
            state.Page = state.TotalPages;
            ResetTableScrollToTop(tab);
            _activePageQueryTask = LoadTabPageAsync(tab);
        }
    }

    [RelayCommand]
    private void JumpToPage()
    {
        if (ActiveTableTab is not TelemetryPageTab tab
            || !_paginationByTab.TryGetValue(tab, out TablePaginationState? state)
            || !int.TryParse(JumpPageInputText?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int targetPage))
        {
            return;
        }

        int clamped = Math.Clamp(targetPage, 1, Math.Max(1, state.TotalPages));
        state.Page = clamped;
        JumpPageInputText = string.Empty;
        ResetTableScrollToTop(tab);
        _activePageQueryTask = LoadTabPageAsync(tab);
    }

    [RelayCommand]
    private async Task JumpToSequenceAsync()
    {
        string? sandboxId = SelectedSandbox?.SandboxId;
        if (string.IsNullOrWhiteSpace(sandboxId)
            || ActiveTableTab is not TelemetryPageTab tab
            || !long.TryParse(JumpSequenceInputText?.Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out long seq)
            || seq <= 0)
        {
            return;
        }

        string? prefix = tab switch
        {
            TelemetryPageTab.Files => "file",
            TelemetryPageTab.Registry => "reg",
            TelemetryPageTab.Network => "net",
            TelemetryPageTab.Api => "api",
            TelemetryPageTab.SecuritySignals => "sig",
            _ => null,
        };

        if (prefix is null)
        {
            return;
        }

        string locateKey = string.Create(CultureInfo.InvariantCulture, $"{prefix}:{seq}");
        JumpSequenceInputText = string.Empty;
        _highlightedRowKey = locateKey;

        Task task = QueryPageCoreAsync(
            sandboxId,
            tab,
            pageOverride: 1,
            locateItemKey: locateKey,
            cursorSequence: null,
            cursorDirection: null,
            isBackgroundRefresh: false,
            CancellationToken.None);
        _activePageQueryTask = task;
        await task;
    }

    private bool CanUseKeysetCursor(TelemetryPageTab tab)
    {
        return tab switch
        {
            TelemetryPageTab.Files => FileSortColumn == FileSortColumn.Sequence,
            TelemetryPageTab.Registry => RegistrySortColumn == RegistrySortColumn.Sequence,
            TelemetryPageTab.Network => NetworkSortColumn == NetworkSortColumn.Sequence,
            _ => false,
        };
    }

    // ---------- Row Selection & Detail Drawer Commands ----------

    [RelayCommand]
    private void SelectProcessRow(InspectorProcessRow? row)
    {
        if (row is null)
        {
            return;
        }

        _highlightedRowKey = row.NodeKey;
        OpenProcessDetail(row.Record, setGraphSelection: false);
    }

    [RelayCommand]
    private void SelectArtifactRow(InspectorArtifactRow? row)
    {
        if (row is null)
        {
            return;
        }

        _highlightedRowKey = row.ItemKey;
        OpenArtifactDetail(row.Item);
    }

    [RelayCommand]
    private void SelectFileRow(InspectorFileRow? row)
    {
        if (row is null)
        {
            return;
        }

        _highlightedRowKey = row.ItemKey;
        OpenFileDetail(row.Record, setGraphSelection: false, row.UnifiedRecord);
    }

    [RelayCommand]
    private void SelectRegistryRow(InspectorRegistryRow? row)
    {
        if (row is null)
        {
            return;
        }

        _highlightedRowKey = row.ItemKey;
        OpenRegistryDetail(row.Record, setGraphSelection: false, row.UnifiedRecord);
    }

    [RelayCommand]
    private void SelectNetworkRow(InspectorNetworkRow? row)
    {
        if (row is null)
        {
            return;
        }

        _highlightedRowKey = row.ItemKey;
        OpenNetworkDetail(row.Record, setGraphSelection: false, row.UnifiedRecord);
    }

    [RelayCommand]
    private void SelectApiRow(InspectorApiRow? row)
    {
        if (row is null)
        {
            return;
        }

        _highlightedRowKey = row.ItemKey;
        OpenApiDetail(row.Record, row.UnifiedRecord);
    }

    [RelayCommand]
    private void SelectSignalRow(InspectorSignalRow? row)
    {
        if (row is null)
        {
            return;
        }

        _highlightedRowKey = $"sig:{row.Sequence}";
        OpenSignalDetail(row.Record);
    }

    [RelayCommand]
    private void CloseDetailDrawer()
    {
        SelectedDetail = null;
        _selectedDetailSourceRecord = null;
        SelectedGraphNodeId = null;
        _highlightedRowKey = null;
        ClearTableRowSelectionsSilent();
        UpdateRowSelectionFlags();
    }

    private void ClearTableRowSelectionsSilent()
    {
        bool prev = _syncingListSelection;
        _syncingListSelection = true;
        try
        {
            SelectedProcessRow = null;
            SelectedArtifactRow = null;
            SelectedFileRow = null;
            SelectedRegistryRow = null;
            SelectedNetworkRow = null;
            SelectedApiRow = null;
            SelectedSignalRow = null;
            SelectedDetectionListRow = null;
        }
        finally
        {
            _syncingListSelection = prev;
        }
    }

    private void ResetTableScrollToTop(TelemetryPageTab tab)
    {
        _isTableAtTop = true;
        OnPropertyChanged(nameof(IsLiveTailPaused));
        ScrollTableToTopRequested?.Invoke(tab);
    }

    [RelayCommand]
    private Task CopySelectedDetailAsync()
    {
        if (SelectedDetail is null)
        {
            return Task.CompletedTask;
        }

        return CopyTextWithToastAsync(SelectedDetail.FormatForClipboard(), SelectedDetail.HeaderTitle);
    }

    public async Task CopyTextWithToastAsync(string? text, string? toastTitle = null)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        if (CopyTextToClipboardAsync is not null)
        {
            await CopyTextToClipboardAsync(text);
        }

        _showToast(toastTitle ?? Loc.Instance.NavInspector, Loc.Instance.InspectorDetailCopiedToast, false);
    }

    // ---------- Top-Bar & Drawer Forensic Action Commands ----------

    [RelayCommand]
    private async Task RefreshTelemetryActionAsync()
    {
        _lastSummaryEtag = null;
        _loadedPageTab = null;
        _loadedProcessRevision = -1;
        _loadedAnalysisRevision = -1;
        _loadedReportRevision = -1;
        PendingLiveTailNewCount = 0;
        await RefreshTelemetryAsync();
    }

    [RelayCommand]
    private void RequestEndAnalysis()
    {
        if (!CanExecuteEndAnalysis)
        {
            return;
        }

        PrefersEndAnalysisStopOnly = false;
        IsEndAnalysisConfirmOpen = true;
    }

    [RelayCommand]
    private void SelectEndAnalysisScan()
    {
        PrefersEndAnalysisStopOnly = false;
    }

    [RelayCommand]
    private void SelectEndAnalysisStopOnly()
    {
        PrefersEndAnalysisStopOnly = true;
    }

    [RelayCommand]
    private void CancelEndAnalysis()
    {
        IsEndAnalysisConfirmOpen = false;
    }

    [RelayCommand]
    private async Task ConfirmEndAnalysisAsync()
    {
        IsEndAnalysisConfirmOpen = false;
        if (SelectedSandbox is null || !ShowEndAnalysisAction || IsSelectedRestarting)
        {
            return;
        }

        string sandboxId = SelectedSandbox.SandboxId;
        string sandboxName = SelectedSandbox.Name;
        bool stopOnly = IsEndAnalysisStopOnlySelected;
        string command = stopOnly ? IpcCommands.StopSandbox : IpcCommands.EndSandboxAnalysis;
        _isEndingWithoutScan = stopOnly;
        IsEndingAnalysis = true;
        try
        {
            AppDiagnostics.Debug("Inspector", $"Ending analysis ({command}) for sandbox='{sandboxId}'.");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), command, SandboxId: sandboxId));

            if (SelectedSandbox is InspectorSandboxOption activeOption
                && string.Equals(activeOption.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                _lastSummaryEtag = null;
                _loadedPageTab = null;
                _loadedAnalysisRevision = -1;
                _loadedReportRevision = -1;
                if (response.TelemetrySummary is TelemetrySummaryResponse updatedSummary)
                {
                    activeOption.IsRunning = updatedSummary.IsRunning;
                    activeOption.IsArchived = updatedSummary.IsArchived;
                    activeOption.CanOfflineScan = updatedSummary.CanOfflineScan;
                    activeOption.HasDisk = updatedSummary.IsRunning || updatedSummary.CanOfflineScan;
                    NotifySelectedSandboxRuntimeProperties();
                    await ApplySummaryAsync(updatedSummary, forcePageRefresh: true, CancellationToken.None);
                }
                else
                {
                    await RefreshTelemetryAsync();
                }
            }

            if (_refreshHostStateAsync is not null)
            {
                try
                {
                    await _refreshHostStateAsync();
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    AppDiagnostics.Warning("Inspector", $"Host state refresh after {command} failed: {ex.Message}");
                }
            }

            if (!response.Success)
            {
                AppDiagnostics.Warning("Inspector", $"{command} failed for '{sandboxId}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            ShowResultToast(
                Loc.Instance.InspectorEndAnalysisButton,
                Loc.FormatApp(stopOnly ? "Sandboxes.StoppedStatus" : "Inspector.EndAnalysisCompletedToast", sandboxName),
                response.WarningMessage);
        }
        finally
        {
            IsEndingAnalysis = false;
        }
    }

    private void ShowResultToast(string title, string body, string? warning)
    {
        if (string.IsNullOrWhiteSpace(warning))
        {
            _showToastWithSeverity(title, body, ToastSeverity.Info);
            return;
        }

        _showToastWithSeverity(title, $"{body}\n{warning}", ToastSeverity.Warning);
    }

    [RelayCommand]
    private async Task OfflineScanAsync()
    {
        if (SelectedSandbox is null || !CanRunOfflineScan)
        {
            return;
        }

        string sandboxId = SelectedSandbox.SandboxId;
        string sandboxName = SelectedSandbox.Name;
        IsScanningOffline = true;
        try
        {
            AppDiagnostics.Debug("Inspector", $"Starting offline disk scan for sandbox='{sandboxId}'.");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.RunOfflineDiskScan, SandboxId: sandboxId));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Inspector", $"RunOfflineDiskScan failed for '{sandboxId}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                _lastSummaryEtag = null;
                _loadedPageTab = null;
                _loadedReportRevision = -1;
                if (response.TelemetrySummary is TelemetrySummaryResponse updatedSummary)
                {
                    await ApplySummaryAsync(updatedSummary, forcePageRefresh: true, CancellationToken.None);
                }
                else
                {
                    await RefreshTelemetryAsync();
                }
            }

            ShowResultToast(
                Loc.Instance.InspectorOfflineScan,
                Loc.FormatApp("Inspector.OfflineScanCompletedToast", sandboxName),
                response.WarningMessage);
        }
        finally
        {
            IsScanningOffline = false;
        }
    }

    [RelayCommand]
    private async Task ExtractAllArtifactsAsync()
    {
        if (SelectedSandbox is null || !CanExtractAllArtifacts)
        {
            return;
        }

        string sandboxId = SelectedSandbox.SandboxId;
        string targetPath = Path.Combine(
            ResolveDesktopDirectory(),
            $"Sandvisor-Artifacts-{SanitizeFileName(SelectedSandbox.Name)}-{DateTime.Now:yyyyMMdd-HHmmss}.zip");

        IsExtracting = true;
        try
        {
            var req = new ExtractArtifactsRequest(
                SandboxId: sandboxId,
                GuestPaths: null,
                OutputZipPath: targetPath);

            AppDiagnostics.Debug("Inspector", $"Extracting all artifacts for sandbox='{sandboxId}' to '{targetPath}'.");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.ExtractArtifacts, ExtractArtifacts: req));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Inspector", $"ExtractArtifacts (all) failed for '{sandboxId}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            string savedPath = string.IsNullOrWhiteSpace(response.ExtractedArtifactPath)
                ? targetPath
                : response.ExtractedArtifactPath;

            ShowResultToast(
                Loc.Instance.InspectorExportArtifactsTitle,
                Loc.FormatApp("Inspector.ArtifactsSavedFormat", savedPath, ArtifactArchiveFormat.Password),
                response.WarningMessage);
        }
        finally
        {
            IsExtracting = false;
        }
    }

    [RelayCommand]
    private async Task ExtractSingleArtifactAsync()
    {
        if (SelectedSandbox is null
            || SelectedDetail is null
            || !SelectedDetail.CanExtractArtifact
            || string.IsNullOrWhiteSpace(SelectedDetail.TargetGuestPath)
            || IsExtracting
            || IsSelectedRestarting
            || IsSelectedAgentDegraded)
        {
            return;
        }

        await ExtractGuestPathCoreAsync(SelectedDetail.TargetGuestPath);
    }

    private bool CanExecuteExtractSingleArtifactRow(InspectorArtifactRow? row)
    {
        return row is { CanExtract: true }
            && !string.IsNullOrWhiteSpace(row.Path)
            && !IsExtracting
            && !IsSelectedRestarting
            && !IsSelectedAgentDegraded
            && SelectedSandbox is not null;
    }

    [RelayCommand(CanExecute = nameof(CanExecuteExtractSingleArtifactRow))]
    private async Task ExtractSingleArtifactRowAsync(InspectorArtifactRow? row)
    {
        if (!CanExecuteExtractSingleArtifactRow(row))
        {
            return;
        }

        await ExtractGuestPathCoreAsync(row!.Path);
    }

    private async Task ExtractGuestPathCoreAsync(string guestPath)
    {
        if (SelectedSandbox is null || IsExtracting)
        {
            return;
        }

        string fileName = Path.GetFileName(guestPath);
        if (string.IsNullOrWhiteSpace(fileName))
        {
            fileName = "artifact";
        }

        string targetPath = Path.Combine(
            ResolveDesktopDirectory(),
            $"Sandvisor-Artifact-{SanitizeFileName(fileName)}-{DateTime.Now:yyyyMMdd-HHmmss}.zip");

        IsExtracting = true;
        try
        {
            var req = new ExtractArtifactsRequest(
                SandboxId: SelectedSandbox.SandboxId,
                GuestPaths: [guestPath],
                OutputZipPath: targetPath);

            AppDiagnostics.Debug("Inspector", $"Extracting artifact '{guestPath}' from sandbox='{SelectedSandbox.SandboxId}'.");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.ExtractArtifacts, ExtractArtifacts: req));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Inspector", $"ExtractArtifacts (single '{guestPath}') failed for '{SelectedSandbox.SandboxId}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            string savedPath = string.IsNullOrWhiteSpace(response.ExtractedArtifactPath)
                ? targetPath
                : response.ExtractedArtifactPath;

            ShowResultToast(
                Loc.Instance.InspectorExportArtifactsTitle,
                Loc.FormatApp("Inspector.ArtifactsSavedFormat", savedPath, ArtifactArchiveFormat.Password),
                response.WarningMessage);
        }
        finally
        {
            IsExtracting = false;
        }
    }

    [RelayCommand]
    private async Task DumpProcessMemoryAsync()
    {
        if (SelectedSandbox is null
            || SelectedDetail is null
            || !SelectedDetail.CanDumpMemory
            || !SelectedDetail.TargetProcessId.HasValue
            || !IsSelectedRunning
            || IsDumpingMemory
            || IsSelectedAgentDegraded)
        {
            return;
        }

        int pid = SelectedDetail.TargetProcessId.Value;
        string procName = string.IsNullOrWhiteSpace(SelectedDetail.TargetProcessName)
            ? $"pid-{pid}"
            : SelectedDetail.TargetProcessName;

        string targetPath = Path.Combine(
            ResolveDesktopDirectory(),
            $"Sandvisor-Dump-{SanitizeFileName(procName)}-PID{pid}-{DateTime.Now:yyyyMMdd-HHmmss}.dmp");

        IsDumpingMemory = true;
        try
        {
            var req = new DumpProcessMemoryRequest(
                SandboxId: SelectedSandbox.SandboxId,
                ProcessId: pid,
                OutputFilePath: targetPath);

            AppDiagnostics.Debug("Inspector", $"Dumping process memory pid={pid} in sandbox='{SelectedSandbox.SandboxId}' to '{targetPath}'.");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.DumpProcessMemory, DumpProcessMemory: req));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Inspector", $"DumpProcessMemory failed for '{SelectedSandbox.SandboxId}' pid={pid}: {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            string savedPath = string.IsNullOrWhiteSpace(response.MemoryDumpPath)
                ? targetPath
                : response.MemoryDumpPath;

            _showToast(
                Loc.Instance.InspectorDumpMemoryTitle,
                Loc.FormatApp("Inspector.ExportSavedFormat", savedPath),
                false);
        }
        finally
        {
            IsDumpingMemory = false;
        }
    }

    // ---------- Internal Telemetry Summary & Paginated SQL Querying ----------

    internal static bool AreSummariesEquivalent(TelemetrySummaryResponse? left, TelemetrySummaryResponse? right)
    {
        if (ReferenceEquals(left, right))
        {
            return true;
        }

        if (left is null || right is null)
        {
            return false;
        }

        if (!string.Equals(left.SandboxId, right.SandboxId, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(left.Etag, right.Etag, StringComparison.Ordinal)
            || left.IsRunning != right.IsRunning
            || left.IsArchived != right.IsArchived
            || left.HasDisk != right.HasDisk
            || left.AgentHealth != right.AgentHealth
            || left.IsMonitoringEnabled != right.IsMonitoringEnabled
            || left.IsForensicHoldActive != right.IsForensicHoldActive
            || !string.Equals(left.ForensicHoldReason, right.ForensicHoldReason, StringComparison.Ordinal)
            || left.SafetyScore != right.SafetyScore
            || !string.Equals(left.Verdict, right.Verdict, StringComparison.Ordinal)
            || left.DetectionAlertCount != right.DetectionAlertCount
            || left.HasCoverageGap != right.HasCoverageGap
            || left.AnalysisRevision != right.AnalysisRevision
            || left.ReportRevision != right.ReportRevision
            || left.ProcessRevision != right.ProcessRevision
            || left.CanOfflineScan != right.CanOfflineScan
            || left.HasOfflineScan != right.HasOfflineScan
            || left.LastOfflineScanUtc != right.LastOfflineScanUtc
            || left.LastSequence != right.LastSequence
            || left.ProcessCount != right.ProcessCount
            || left.ArtifactCount != right.ArtifactCount
            || left.FileCount != right.FileCount
            || left.RegistryCount != right.RegistryCount
            || left.NetworkCount != right.NetworkCount
            || left.ApiCount != right.ApiCount
            || left.SecuritySignalCount != right.SecuritySignalCount
            || left.HasExtractableArtifacts != right.HasExtractableArtifacts
            || left.GraphProcesses.Count != right.GraphProcesses.Count
            || (left.ProcessIconsBase64?.Count ?? 0) != (right.ProcessIconsBase64?.Count ?? 0))
        {
            return false;
        }

        for (int i = 0; i < left.GraphProcesses.Count; i++)
        {
            TelemetryProcessRecord lp = left.GraphProcesses[i];
            TelemetryProcessRecord rp = right.GraphProcesses[i];
            if (lp.ProcessId != rp.ProcessId
                || lp.ParentProcessId != rp.ParentProcessId
                || lp.ProcessStartKey != rp.ProcessStartKey
                || lp.StartedAtUtc != rp.StartedAtUtc
                || lp.IsAlive != rp.IsAlive
                || lp.ExitCode != rp.ExitCode
                || lp.ExitedAtUtc != rp.ExitedAtUtc
                || !string.Equals(lp.ImageName, rp.ImageName, StringComparison.Ordinal)
                || !string.Equals(lp.CreationMethod, rp.CreationMethod, StringComparison.Ordinal))
            {
                return false;
            }
        }

        return true;
    }

    private async Task EnsureActiveTabLoadedForCurrentSandboxAsync(string sandboxId, CancellationToken cancellationToken)
    {
        switch (SelectedTab)
        {
            case InspectorTab.Analysis:
                if (!string.Equals(_loadedAnalysisSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    await LoadAnalysisAsync(forceRefresh: false, externalToken: cancellationToken);
                }

                break;

            case InspectorTab.Report:
                if (!string.Equals(_loadedReportSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    await LoadReportAsync(forceRefresh: false, cancellationToken);
                }

                break;

            case InspectorTab.Artifacts:
            case InspectorTab.ProcessTree:
            case InspectorTab.Files:
            case InspectorTab.Registry:
            case InspectorTab.Network:
            case InspectorTab.Api:
            case InspectorTab.Signals:
                if (ActiveTableTab is TelemetryPageTab tableTab
                    && (!string.Equals(_loadedPageSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
                        || _loadedPageTab != tableTab))
                {
                    Task pageTask = LoadTabPageAsync(tableTab, isBackgroundRefresh: true, cancellationToken: cancellationToken);
                    _activePageQueryTask = pageTask;
                    await pageTask;
                }

                break;
        }
    }

    private async Task ApplySummaryAsync(
        TelemetrySummaryResponse summary,
        bool forcePageRefresh,
        CancellationToken cancellationToken)
    {
        bool sameSummary = AreSummariesEquivalent(_summary, summary);
        if (summary.ProcessIconsBase64 is { Count: > 0 } icons)
        {
            _iconCache.IngestIcons(icons);
        }

        bool summaryChanged = !sameSummary;
        _summary = summary;

        RunOnUiThread(() =>
        {
            MergeProcessImagePaths(summary.GraphProcessImagePathsByPid, summary.GraphProcesses);
            HasExtractableFiles = summary.HasExtractableArtifacts;
            IsMonitoringEnabled = summary.IsMonitoringEnabled;
            if (SelectedSandbox is not null
                && string.Equals(SelectedSandbox.SandboxId, summary.SandboxId, StringComparison.OrdinalIgnoreCase))
            {
                int? previousScore = SelectedSandbox.SafetyScore;
                bool previousMonitoring = SelectedSandbox.IsMonitoringEnabled;
                SelectedSandbox.IsMonitoringEnabled = summary.IsMonitoringEnabled;
                SelectedSandbox.SafetyScore = summary.SafetyScore;
                SelectedSandbox.Verdict = summary.Verdict;
                SelectedSandbox.DetectionAlertCount = summary.DetectionAlertCount;
                SelectedSandbox.IsForensicHoldActive = summary.IsForensicHoldActive;

                if (previousScore != summary.SafetyScore || previousMonitoring != summary.IsMonitoringEnabled)
                {
                    RebuildOverviewGroups();
                    NotifyOverviewEditStateChanged();
                }
            }

            NotifySelectedSandboxRuntimeProperties();
            NotifyAnalysisVisibilityChanged();
            NotifyReportPropertiesChanged();

            if (summaryChanged)
            {
                if (SelectedTab == InspectorTab.Graph)
                {
                    RebuildGraphModel();
                    _graphDirty = false;
                }
                else
                {
                    _graphDirty = true;
                }
            }
        });

        switch (SelectedTab)
        {
            case InspectorTab.Analysis:
                await LoadAnalysisAsync(forceRefresh: forcePageRefresh, externalToken: cancellationToken);
                break;

            case InspectorTab.Report:
                await LoadReportAsync(forceRefresh: forcePageRefresh, cancellationToken);
                break;

            case InspectorTab.Artifacts:
            case InspectorTab.ProcessTree:
            case InspectorTab.Files:
            case InspectorTab.Registry:
            case InspectorTab.Network:
            case InspectorTab.Api:
            case InspectorTab.Signals:
                await RefreshActiveTableAfterSummaryAsync(summary, summaryChanged, forcePageRefresh, cancellationToken);
                break;
        }

        // Eagerly keep Detection v4 findings fresh in memory for Graph, Process Tree, Events → Detections,
        // and Detail Drawers whenever AnalysisRevision advances (zero extra round-trips when unchanged).
        if (SelectedTab is not (InspectorTab.Analysis or InspectorTab.Report)
            && summary.IsMonitoringEnabled
            && (_analysisResponse is null
                || !string.Equals(_loadedAnalysisSandboxId, summary.SandboxId, StringComparison.OrdinalIgnoreCase)
                || (summary.AnalysisRevision > 0 && _loadedAnalysisRevision != summary.AnalysisRevision)))
        {
            _ = LoadAnalysisAsync(forceRefresh: false, isBackgroundPrefetch: true, externalToken: cancellationToken);
        }
    }

    private async Task RefreshActiveTableAfterSummaryAsync(
        TelemetrySummaryResponse summary,
        bool summaryChanged,
        bool forcePageRefresh,
        CancellationToken cancellationToken)
    {
        if (ActiveTableTab is not TelemetryPageTab tableTab)
        {
            return;
        }

        bool sameSandbox = string.Equals(_loadedPageSandboxId, summary.SandboxId, StringComparison.OrdinalIgnoreCase);
        bool sameTab = _loadedPageTab == tableTab;

        // Skip ProcessTree page reload when ProcessRevision and process count are unchanged.
        if (!forcePageRefresh
            && sameSandbox
            && sameTab
            && tableTab == TelemetryPageTab.ProcessTree
            && summary.ProcessRevision > 0
            && _loadedProcessRevision == summary.ProcessRevision
            && _loadedSummaryTabCount == summary.ProcessCount)
        {
            return;
        }

        if (!forcePageRefresh
            && !summaryChanged
            && sameSandbox
            && sameTab
            && _loadedPageSequence == summary.LastSequence)
        {
            return;
        }

        if (!forcePageRefresh && Volatile.Read(ref _inFlightLocateQueries) > 0)
        {
            return;
        }

        // Live-Tail Pause-on-Scroll applies to sequence-paginated streaming event logs (Files/Registry/Network/Api);
        // stateful snapshots (Artifacts/ProcessTree) and unified in-memory Detections (SecuritySignals) refresh in place.
        bool isStreamingEventTable = tableTab is TelemetryPageTab.Files
            or TelemetryPageTab.Registry
            or TelemetryPageTab.Network
            or TelemetryPageTab.Api;
        bool alreadyLoadedOnce = sameSandbox && sameTab && _loadedPageSequence >= 0;
        bool canAutoTailInPlace = forcePageRefresh
            || !alreadyLoadedOnce
            || !isStreamingEventTable
            || (ActivePage == 1
                && _isTableAtTop
                && !HasDetailDrawer
                && !IsFilterDialogOpen
                && !IsColumnFilterPopoverOpen);

        if (!canAutoTailInPlace)
        {
            int currentSummaryCount = GetSummaryCountForTab(summary, tableTab);
            int delta = currentSummaryCount - _loadedSummaryTabCount;
            if (delta <= 0 && summary.LastSequence > _loadedPageSequence)
            {
                delta = (int)Math.Min(int.MaxValue, summary.LastSequence - _loadedPageSequence);
            }

            if (delta > 0)
            {
                RunOnUiThread(() => PendingLiveTailNewCount = delta);
            }

            return;
        }

        Task pageTask = LoadTabPageAsync(tableTab, isBackgroundRefresh: !forcePageRefresh, cancellationToken: cancellationToken);
        _activePageQueryTask = pageTask;
        await pageTask;
    }

    private static int GetSummaryCountForTab(TelemetrySummaryResponse summary, TelemetryPageTab tab) => tab switch
    {
        TelemetryPageTab.ProcessTree => summary.ProcessCount,
        TelemetryPageTab.Artifacts => summary.ArtifactCount,
        TelemetryPageTab.Files => summary.FileCount,
        TelemetryPageTab.Registry => summary.RegistryCount,
        TelemetryPageTab.Network => summary.NetworkCount,
        TelemetryPageTab.Api => summary.ApiCount,
        TelemetryPageTab.SecuritySignals => summary.SecuritySignalCount,
        _ => 0,
    };

    private void ClearTelemetryViews()
    {
        _summary = null;
        _loadedPageSandboxId = null;
        _loadedPageTab = null;
        _loadedPageSequence = -1;
        _loadedProcessRevision = -1;
        _loadedSummaryTabCount = 0;
        _graphDirty = false;
        _processImagePathsByPid.Clear();
        ClearRawProcessPageCache();
        ClearAnalysisState();
        ClearReportState();

        RunOnUiThread(() =>
        {
            HasExtractableFiles = false;
            PendingLiveTailNewCount = 0;
            GraphModel = BehaviorGraphModel.Empty;
            _syncingListSelection = true;
            try
            {
                for (int i = 0; i < PagedProcesses.Count; i++)
                {
                    PagedProcesses[i].IconBitmap = null;
                }

                for (int i = 0; i < PagedApiEvents.Count; i++)
                {
                    PagedApiEvents[i].IconBitmap = null;
                }

                for (int i = 0; i < PagedSignals.Count; i++)
                {
                    PagedSignals[i].IconBitmap = null;
                }

                PagedProcesses.Clear();
                PagedArtifacts.Clear();
                PagedFiles.Clear();
                PagedRegistry.Clear();
                PagedNetwork.Clear();
                PagedApiEvents.Clear();
                PagedSignals.Clear();
                DetectionListRows.Clear();
                _expandedDetectionFindingIds.Clear();
                SetActiveHighlightedRow(null);
                SelectedProcessRow = null;
                SelectedArtifactRow = null;
                SelectedFileRow = null;
                SelectedRegistryRow = null;
                SelectedNetworkRow = null;
                SelectedApiRow = null;
                SelectedSignalRow = null;
                SelectedDetectionListRow = null;
            }
            finally
            {
                _syncingListSelection = false;
            }

            foreach (TablePaginationState state in _paginationByTab.Values)
            {
                state.TotalCount = 0;
                state.TotalPages = 1;
                state.FirstSequence = null;
                state.LastSequence = null;
            }

            NotifyTableEmptinessChanged();
            NotifyPaginationChanged();
            NotifyProcessTreeControlsChanged();
            NotifySelectedSandboxRuntimeProperties();
        });
    }

    private void ScheduleDebouncedPageQuery(TelemetryPageTab tab)
    {
        if (ActiveTableTab != tab || _disposed)
        {
            return;
        }

        CancelPendingSearchDebounce();
        if (SearchDebounceDelay <= TimeSpan.Zero)
        {
            _activePageQueryTask = LoadTabPageAsync(tab);
            return;
        }

        var cts = new CancellationTokenSource();
        _searchDebounceCts = cts;
        _activePageQueryTask = RunDebouncedPageQueryAsync(tab, cts);
    }

    private async Task RunDebouncedPageQueryAsync(TelemetryPageTab tab, CancellationTokenSource cts)
    {
        try
        {
            await Task.Delay(SearchDebounceDelay, cts.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (_disposed || cts.IsCancellationRequested || ActiveTableTab != tab)
        {
            return;
        }

        await LoadTabPageAsync(tab);
    }

    private Task LoadActivePageAsync(bool isBackgroundRefresh = false, CancellationToken cancellationToken = default)
    {
        return ActiveTableTab is TelemetryPageTab tab
            ? LoadTabPageAsync(tab, isBackgroundRefresh, cancellationToken: cancellationToken)
            : Task.CompletedTask;
    }

    private Task LoadTabPageAsync(
        TelemetryPageTab tab,
        bool isBackgroundRefresh = false,
        long? cursorSequence = null,
        string? cursorDirection = null,
        CancellationToken cancellationToken = default)
    {
        string? sandboxId = SelectedSandbox?.SandboxId;
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return Task.CompletedTask;
        }

        return QueryPageCoreAsync(
            sandboxId,
            tab,
            pageOverride: null,
            locateItemKey: null,
            cursorSequence: cursorSequence,
            cursorDirection: cursorDirection,
            isBackgroundRefresh: isBackgroundRefresh,
            cancellationToken);
    }

    private async Task QueryPageCoreAsync(
        string sandboxId,
        TelemetryPageTab tab,
        int? pageOverride,
        string? locateItemKey,
        long? cursorSequence,
        string? cursorDirection,
        bool isBackgroundRefresh,
        CancellationToken externalToken)
    {
        if (_disposed
            || (isBackgroundRefresh && Volatile.Read(ref _inFlightLocateQueries) > 0))
        {
            return;
        }

        long sessionGen = Volatile.Read(ref _sessionGeneration);
        var linkedCts = externalToken.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(externalToken)
            : new CancellationTokenSource();
        ReplacePendingPageQueryCts(linkedCts);
        CancellationToken ct = linkedCts.Token;

        bool isCold = !string.Equals(_loadedPageSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
            || _loadedPageTab != tab;
        bool shouldGate = isCold || !isBackgroundRefresh;
        long? gateToken = shouldGate ? _tableSkeletonGate.BeginLoad() : null;
        bool handedOffToUiEnd = false;

        try
        {
            if (tab == TelemetryPageTab.SecuritySignals)
            {
                bool analysisStale = _analysisResponse is null
                    || !string.Equals(_loadedAnalysisSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
                    || !string.Equals(_loadedAnalysisLanguage, Sandvisor.Core.Localization.SandvisorLocalizer.EffectiveLanguage, StringComparison.OrdinalIgnoreCase)
                    || (_summary is { AnalysisRevision: > 0 } && _loadedAnalysisRevision != _summary.AnalysisRevision);
                if (!isBackgroundRefresh || analysisStale)
                {
                    await LoadAnalysisAsync(
                        forceRefresh: !isBackgroundRefresh,
                        isBackgroundPrefetch: isBackgroundRefresh,
                        externalToken: ct);
                }

                if (_disposed
                    || ct.IsCancellationRequested
                    || sessionGen != Volatile.Read(ref _sessionGeneration)
                    || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
                    || ActiveTableTab != tab)
                {
                    return;
                }

                _loadedPageSandboxId = sandboxId;
                _loadedPageTab = tab;
                if (_summary is not null)
                {
                    _loadedPageSequence = _summary.LastSequence;
                    _loadedSummaryTabCount = _summary.SecuritySignalCount;
                }

                handedOffToUiEnd = true;
                RunOnUiThread(() =>
                {
                    if (_disposed
                        || ct.IsCancellationRequested
                        || sessionGen != Volatile.Read(ref _sessionGeneration)
                        || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
                        || ActiveTableTab != tab)
                    {
                        if (gateToken is long staleToken)
                        {
                            _tableSkeletonGate.EndLoad(staleToken, allowMinHold: false);
                        }

                        return;
                    }

                    PendingLiveTailNewCount = 0;
                    RebuildDetectionListRows();
                    if (gateToken is long t)
                    {
                        _tableSkeletonGate.EndLoad(t, allowMinHold: true);
                    }
                });
                return;
            }

            if (TryMapUnifiedDomain(tab, out UnifiedBehaviorDomain unifiedDomain))
            {
                handedOffToUiEnd = await QueryUnifiedBehaviorPageCoreAsync(
                    sandboxId,
                    tab,
                    unifiedDomain,
                    pageOverride,
                    locateItemKey,
                    cursorSequence,
                    cursorDirection,
                    sessionGen,
                    gateToken,
                    ct);
                return;
            }

            TelemetryPageQueryRequest query = BuildPageQueryRequest(
                sandboxId,
                tab,
                pageOverride,
                locateItemKey,
                cursorSequence,
                cursorDirection);

            IpcResponse response;
            try
            {
                response = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.QuerySandboxTelemetryPage,
                        SandboxId: sandboxId,
                        TelemetryPageQuery: query),
                    ct);
            }
            catch (OperationCanceledException)
            {
                return;
            }

            if (_disposed
                || ct.IsCancellationRequested
                || sessionGen != Volatile.Read(ref _sessionGeneration)
                || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
                || ActiveTableTab != tab)
            {
                return;
            }

            if (!response.Success || response.TelemetryPage is not TelemetryPageResponse page)
            {
                if (!response.Success)
                {
                    AppDiagnostics.Debug("Inspector", $"QuerySandboxTelemetryPage failed for '{sandboxId}' tab={tab}: {response.ErrorMessage}");
                }

                return;
            }

            if (page.ProcessIconsBase64 is { Count: > 0 } pageIcons)
            {
                _iconCache.IngestIcons(pageIcons);
            }

            _loadedPageSandboxId = sandboxId;
            _loadedPageTab = tab;
            _loadedPageSequence = page.LastSequence;
            if (tab == TelemetryPageTab.ProcessTree && _summary is not null)
            {
                _loadedProcessRevision = _summary.ProcessRevision;
            }

            if (_summary is not null)
            {
                _loadedSummaryTabCount = GetSummaryCountForTab(_summary, tab);
            }

            handedOffToUiEnd = true;
            RunOnUiThread(() =>
            {
                if (_disposed
                    || ct.IsCancellationRequested
                    || sessionGen != Volatile.Read(ref _sessionGeneration)
                    || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
                    || ActiveTableTab != tab)
                {
                    if (gateToken is long staleToken)
                    {
                        _tableSkeletonGate.EndLoad(staleToken, allowMinHold: false);
                    }

                    return;
                }

                PendingLiveTailNewCount = 0;
                MergeProcessImagePaths(page.ProcessImagePathsByPid, page.Processes);
                int? scrollIndex = ApplyPageResponseOnUiThread(tab, page, locateItemKey);
                if (gateToken is long t)
                {
                    _tableSkeletonGate.EndLoad(t, allowMinHold: true);
                }

                List<string>? missingIconPaths = CollectMissingIconPathsForPage(tab, page);

                if (!string.IsNullOrWhiteSpace(locateItemKey) && scrollIndex is int rowIdx)
                {
                    ScrollToTableRowRequested?.Invoke(tab, rowIdx);
                }

                if (missingIconPaths is { Count: > 0 })
                {
                    _ = FetchMissingProcessIconsAsync(sandboxId, missingIconPaths, ct);
                }
            });
        }
        finally
        {
            if (!handedOffToUiEnd && gateToken is long t)
            {
                _tableSkeletonGate.EndLoad(t, allowMinHold: false);
            }
        }
    }

    private List<string>? CollectMissingIconPathsForPage(TelemetryPageTab tab, TelemetryPageResponse page)
    {
        if (tab is not (TelemetryPageTab.ProcessTree or TelemetryPageTab.Api or TelemetryPageTab.SecuritySignals))
        {
            return null;
        }

        HashSet<string>? needed = null;

        void CheckPath(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            string trimmed = path.Trim();
            if (_iconCache.TryGet(trimmed) is null && !_missingIconPaths.Contains(trimmed))
            {
                needed ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (needed.Count < 64)
                {
                    needed.Add(trimmed);
                }
            }
        }

        if (tab == TelemetryPageTab.ProcessTree && page.Processes is not null)
        {
            for (int i = 0; i < page.Processes.Count; i++)
            {
                CheckPath(page.Processes[i].ImagePath);
            }
        }
        else if (tab == TelemetryPageTab.Api && page.ApiEvents is not null)
        {
            for (int i = 0; i < page.ApiEvents.Count; i++)
            {
                CheckPath(ResolveProcessImagePath(page.ApiEvents[i].ProcessId));
            }
        }
        else if (tab == TelemetryPageTab.SecuritySignals && page.SecuritySignals is not null)
        {
            for (int i = 0; i < page.SecuritySignals.Count; i++)
            {
                CheckPath(ResolveProcessImagePath(page.SecuritySignals[i].ProcessId));
            }
        }

        return needed is { Count: > 0 } ? [.. needed] : null;
    }

    private async Task FetchMissingProcessIconsAsync(
        string sandboxId,
        List<string> paths,
        CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse resp = await _backend.GetProcessIconsAsync(
                new GetProcessIconsRequest(sandboxId, paths),
                cancellationToken);

            if (_disposed
                || cancellationToken.IsCancellationRequested
                || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (resp.Success && resp.ProcessIcons?.ProcessIconsBase64 is { Count: > 0 } fetched)
            {
                _iconCache.IngestIcons(fetched);
                for (int i = 0; i < paths.Count; i++)
                {
                    if (_iconCache.TryGet(paths[i]) is null)
                    {
                        RememberMissingIconPath(paths[i]);
                    }
                }

                RunOnUiThread(() =>
                {
                    if (_disposed || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                    {
                        return;
                    }

                    for (int i = 0; i < PagedProcesses.Count; i++)
                    {
                        InspectorProcessRow r = PagedProcesses[i];
                        if (r.IconBitmap is null)
                        {
                            Bitmap? bmp = _iconCache.TryGet(r.Record.ImagePath);
                            if (bmp is not null)
                            {
                                r.IconBitmap = bmp;
                            }
                        }
                    }

                    for (int i = 0; i < PagedApiEvents.Count; i++)
                    {
                        InspectorApiRow r = PagedApiEvents[i];
                        if (r.IconBitmap is null)
                        {
                            Bitmap? bmp = _iconCache.TryGet(ResolveProcessImagePath(r.Record.ProcessId));
                            if (bmp is not null)
                            {
                                r.IconBitmap = bmp;
                            }
                        }
                    }

                    for (int i = 0; i < PagedSignals.Count; i++)
                    {
                        InspectorSignalRow r = PagedSignals[i];
                        if (r.IconBitmap is null)
                        {
                            Bitmap? bmp = _iconCache.TryGet(ResolveProcessImagePath(r.Record.ProcessId));
                            if (bmp is not null)
                            {
                                r.IconBitmap = bmp;
                            }
                        }
                    }
                });
            }
            else if (resp.Success)
            {
                for (int i = 0; i < paths.Count; i++)
                {
                    RememberMissingIconPath(paths[i]);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
    }

    private void RememberMissingIconPath(string path)
    {
        if (_missingIconPaths.Count >= MaxMissingIconPathsCache)
        {
            _missingIconPaths.Clear();
        }

        _missingIconPaths.Add(path);
    }

    private TelemetryPageQueryRequest BuildPageQueryRequest(
        string sandboxId,
        TelemetryPageTab tab,
        int? pageOverride,
        string? locateItemKey,
        long? cursorSequence,
        string? cursorDirection)
    {
        TelemetryFilterGroup? filterGroup = GetTabFilterGroup(tab);
        int requestedPage = Math.Max(
            1,
            pageOverride ?? (_paginationByTab.TryGetValue(tab, out TablePaginationState? pagination) ? pagination.Page : 1));

        // Routine queries pass IncludeIcons: false; missing icons are fetched on demand via GetProcessIconsAsync.
        return tab switch
        {
            TelemetryPageTab.ProcessTree => new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.ProcessTree,
                Page: requestedPage,
                PageSize: ProcessTreePageSize,
                SearchText: ProcessSearchText.Trim(),
                FilterKey: "All",
                SortColumn: _processExplicitSort ? ProcessSortColumn.ToString() : null,
                SortDescending: ProcessSortDescending,
                LocateItemKey: locateItemKey,
                IncludeIcons: false,
                FilterGroup: filterGroup),

            TelemetryPageTab.Artifacts => new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Artifacts,
                Page: requestedPage,
                PageSize: PageSize,
                SearchText: ArtifactSearchText.Trim(),
                FilterKey: "All",
                SortColumn: ArtifactSortColumn.ToString(),
                SortDescending: ArtifactSortDescending,
                LocateItemKey: locateItemKey,
                IncludeIcons: false,
                FilterGroup: filterGroup),

            TelemetryPageTab.Files => new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Files,
                Page: requestedPage,
                PageSize: PageSize,
                SearchText: FileSearchText.Trim(),
                FilterKey: "All",
                SortColumn: FileSortColumn.ToString(),
                SortDescending: FileSortDescending,
                LocateItemKey: locateItemKey,
                IncludeIcons: false,
                FilterGroup: filterGroup,
                CursorSequence: cursorSequence,
                CursorDirection: cursorDirection),

            TelemetryPageTab.Registry => new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Registry,
                Page: requestedPage,
                PageSize: PageSize,
                SearchText: RegistrySearchText.Trim(),
                FilterKey: "All",
                SortColumn: RegistrySortColumn.ToString(),
                SortDescending: RegistrySortDescending,
                LocateItemKey: locateItemKey,
                IncludeIcons: false,
                FilterGroup: filterGroup,
                CursorSequence: cursorSequence,
                CursorDirection: cursorDirection),

            TelemetryPageTab.Network => new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Network,
                Page: requestedPage,
                PageSize: PageSize,
                SearchText: NetworkSearchText.Trim(),
                FilterKey: "All",
                SortColumn: NetworkSortColumn.ToString(),
                SortDescending: NetworkSortDescending,
                LocateItemKey: locateItemKey,
                IncludeIcons: false,
                FilterGroup: filterGroup,
                CursorSequence: cursorSequence,
                CursorDirection: cursorDirection),

            TelemetryPageTab.SecuritySignals => new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.SecuritySignals,
                Page: requestedPage,
                PageSize: PageSize,
                SearchText: SignalSearchText.Trim(),
                FilterKey: "All",
                SortColumn: SignalSortColumn.ToString(),
                SortDescending: SignalSortDescending,
                LocateItemKey: locateItemKey,
                IncludeIcons: false,
                FilterGroup: filterGroup,
                CursorSequence: cursorSequence,
                CursorDirection: cursorDirection,
                ProcessId: EventsScopedProcessId ?? 0,
                ProcessStartKey: EventsScopedProcessStartKey ?? 0UL),

            _ => new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.Api,
                Page: requestedPage,
                PageSize: PageSize,
                SearchText: ApiSearchText.Trim(),
                FilterKey: BuildApiFilterKey(),
                SortColumn: ApiSortColumn.ToString(),
                SortDescending: ApiSortDescending,
                LocateItemKey: locateItemKey,
                IncludeIcons: false,
                FilterGroup: filterGroup,
                CursorSequence: cursorSequence,
                CursorDirection: cursorDirection,
                ProcessId: EventsScopedProcessId ?? 0,
                ProcessStartKey: EventsScopedProcessStartKey ?? 0UL),
        };
    }

    private string BuildApiFilterKey()
    {
        bool hasCategory = !string.IsNullOrWhiteSpace(ActiveApiCategoryKey)
            && !string.Equals(ActiveApiCategoryKey, InspectorSignalTaxonomy.CategoryAll, StringComparison.OrdinalIgnoreCase);

        return hasCategory ? ActiveApiCategoryKey : "All";
    }

    private int? ApplyPageResponseOnUiThread(
        TelemetryPageTab tab,
        TelemetryPageResponse page,
        string? locateItemKey)
    {
        string? activeSelectionKey = SelectedDetail?.ItemKey ?? _highlightedRowKey;
        int safeTotalPages = Math.Max(1, page.TotalPages);
        int safePage = Math.Clamp(page.Page, 1, safeTotalPages);
        int? locatedRowIndex = page.LocatedRowIndexOnPage;
        TablePaginationState? pagination = _paginationByTab.GetValueOrDefault(tab);
        if (pagination is not null)
        {
            pagination.TotalCount = page.TotalCount;
            pagination.TotalPages = safeTotalPages;
            pagination.Page = safePage;
            pagination.EffectivePageSize = page.PageSize > 0 ? page.PageSize : PageSize;
            pagination.FirstSequence = null;
            pagination.LastSequence = null;
        }

        _syncingListSelection = true;
        try
        {
            switch (tab)
            {
                case TelemetryPageTab.ProcessTree:
                {
                    locatedRowIndex = ApplyProcessTreePage(page.Processes ?? [], activeSelectionKey, locateItemKey)
                        ?? locatedRowIndex;
                    if (locatedRowIndex is int resolvedIdx && resolvedIdx >= 0 && resolvedIdx < PagedProcesses.Count)
                    {
                        _highlightedRowKey = PagedProcesses[resolvedIdx].NodeKey;
                        SetActiveHighlightedRow(PagedProcesses[resolvedIdx]);
                        SelectedProcessRow = PagedProcesses[resolvedIdx];
                    }
                    else
                    {
                        SelectedProcessRow = PagedProcesses.FirstOrDefault(static r => r.IsSelected);
                        SyncActiveHighlightedRowAfterReplace(SelectedProcessRow);
                    }

                    break;
                }

                case TelemetryPageTab.Artifacts:
                {
                    IReadOnlyList<TelemetryArtifactRecord> items = page.Artifacts ?? [];
                    var rows = new List<InspectorArtifactRow>(items.Count);
                    InspectorArtifactRow? selected = null;
                    for (int i = 0; i < items.Count; i++)
                    {
                        TelemetryArtifactRecord artifact = items[i];
                        bool isSelected = selected is null
                            && string.Equals(artifact.ItemKey, activeSelectionKey, StringComparison.Ordinal);
                        var row = new InspectorArtifactRow(artifact, sandboxHasDisk: IsSelectedHasDisk)
                        {
                            IsSelected = isSelected,
                            RuntimeUnavailableTooltip = ExtractSingleArtifactTooltip,
                        };
                        if (isSelected)
                        {
                            selected = row;
                        }

                        rows.Add(row);
                    }

                    PagedArtifacts.ReplaceAll(rows);
                    SelectedArtifactRow = selected;
                    SyncActiveHighlightedRowAfterReplace(selected);

                    if (SelectedDetail is not null
                        && SelectedDetail.ItemKey.StartsWith("artifact:", StringComparison.Ordinal)
                        && selected is null)
                    {
                        SelectedDetail = null;
                        _selectedDetailSourceRecord = null;
                        _highlightedRowKey = null;
                        SetActiveHighlightedRow(null);
                    }

                    OnPropertyChanged(nameof(HasPagedArtifacts));
                    OnPropertyChanged(nameof(HasNoPagedArtifacts));
                    OnPropertyChanged(nameof(ShowPagedArtifactsList));
                    OnPropertyChanged(nameof(ShowNoPagedArtifacts));
                    break;
                }

                case TelemetryPageTab.Files:
                {
                    IReadOnlyList<TelemetryFileEvent> items = page.Files ?? [];
                    var rows = new List<InspectorFileRow>(items.Count);
                    InspectorFileRow? selected = null;
                    long? targetSeq = TryParsePrefixedSequence(activeSelectionKey, "file:");
                    if (items.Count > 0 && pagination is not null)
                    {
                        pagination.FirstSequence = items[0].Sequence;
                        pagination.LastSequence = items[^1].Sequence;
                    }

                    for (int i = 0; i < items.Count; i++)
                    {
                        TelemetryFileEvent ev = items[i];
                        bool isSelected = selected is null && targetSeq.HasValue && ev.Sequence == targetSeq.Value;
                        var row = new InspectorFileRow(ev)
                        {
                            IsSelected = isSelected,
                        };
                        if (isSelected)
                        {
                            selected = row;
                        }

                        rows.Add(row);
                    }

                    PagedFiles.ReplaceAll(rows);
                    SelectedFileRow = selected;
                    SyncActiveHighlightedRowAfterReplace(selected);

                    OnPropertyChanged(nameof(HasPagedFiles));
                    OnPropertyChanged(nameof(HasNoPagedFiles));
                    OnPropertyChanged(nameof(ShowPagedFilesList));
                    OnPropertyChanged(nameof(ShowNoPagedFiles));
                    break;
                }

                case TelemetryPageTab.Registry:
                {
                    IReadOnlyList<TelemetryRegistryEvent> items = page.Registry ?? [];
                    var rows = new List<InspectorRegistryRow>(items.Count);
                    InspectorRegistryRow? selected = null;
                    long? targetSeq = TryParsePrefixedSequence(activeSelectionKey, "reg:");
                    if (items.Count > 0 && pagination is not null)
                    {
                        pagination.FirstSequence = items[0].Sequence;
                        pagination.LastSequence = items[^1].Sequence;
                    }

                    for (int i = 0; i < items.Count; i++)
                    {
                        TelemetryRegistryEvent ev = items[i];
                        bool isSelected = selected is null && targetSeq.HasValue && ev.Sequence == targetSeq.Value;
                        var row = new InspectorRegistryRow(ev)
                        {
                            IsSelected = isSelected,
                        };
                        if (isSelected)
                        {
                            selected = row;
                        }

                        rows.Add(row);
                    }

                    PagedRegistry.ReplaceAll(rows);
                    SelectedRegistryRow = selected;
                    SyncActiveHighlightedRowAfterReplace(selected);

                    OnPropertyChanged(nameof(HasPagedRegistry));
                    OnPropertyChanged(nameof(HasNoPagedRegistry));
                    OnPropertyChanged(nameof(ShowPagedRegistryList));
                    OnPropertyChanged(nameof(ShowNoPagedRegistry));
                    break;
                }

                case TelemetryPageTab.Network:
                {
                    IReadOnlyList<TelemetryNetworkEvent> items = page.Network ?? [];
                    var rows = new List<InspectorNetworkRow>(items.Count);
                    InspectorNetworkRow? selected = null;
                    long? targetSeq = TryParsePrefixedSequence(activeSelectionKey, "net:");
                    if (items.Count > 0 && pagination is not null)
                    {
                        pagination.FirstSequence = items[0].Sequence;
                        pagination.LastSequence = items[^1].Sequence;
                    }

                    for (int i = 0; i < items.Count; i++)
                    {
                        TelemetryNetworkEvent ev = items[i];
                        bool isSelected = selected is null && targetSeq.HasValue && ev.Sequence == targetSeq.Value;
                        var row = new InspectorNetworkRow(ev)
                        {
                            IsSelected = isSelected,
                        };
                        if (isSelected)
                        {
                            selected = row;
                        }

                        rows.Add(row);
                    }

                    PagedNetwork.ReplaceAll(rows);
                    SelectedNetworkRow = selected;
                    SyncActiveHighlightedRowAfterReplace(selected);

                    OnPropertyChanged(nameof(HasPagedNetwork));
                    OnPropertyChanged(nameof(HasNoPagedNetwork));
                    OnPropertyChanged(nameof(ShowPagedNetworkList));
                    OnPropertyChanged(nameof(ShowNoPagedNetwork));
                    break;
                }

                case TelemetryPageTab.Api:
                {
                    IReadOnlyList<TelemetryApiEvent> items = page.ApiEvents ?? [];
                    var rows = new List<InspectorApiRow>(items.Count);
                    InspectorApiRow? selected = null;
                    long? targetSeq = TryParsePrefixedSequence(activeSelectionKey, "api:");
                    if (items.Count > 0 && pagination is not null)
                    {
                        pagination.FirstSequence = items[0].Sequence;
                        pagination.LastSequence = items[^1].Sequence;
                    }

                    for (int i = 0; i < items.Count; i++)
                    {
                        TelemetryApiEvent ev = items[i];
                        string? procImagePath = ResolveProcessImagePath(ev.ProcessId);
                        Bitmap? icon = _iconCache.TryGet(procImagePath);
                        bool isSelected = selected is null && targetSeq.HasValue && ev.Sequence == targetSeq.Value;
                        var row = new InspectorApiRow(ev, icon)
                        {
                            IsSelected = isSelected,
                        };
                        if (isSelected)
                        {
                            selected = row;
                        }

                        rows.Add(row);
                    }

                    PagedApiEvents.ReplaceAll(rows);
                    SelectedApiRow = selected;
                    SyncActiveHighlightedRowAfterReplace(selected);

                    OnPropertyChanged(nameof(HasPagedApiEvents));
                    OnPropertyChanged(nameof(HasNoPagedApiEvents));
                    OnPropertyChanged(nameof(ShowPagedApiEventsList));
                    OnPropertyChanged(nameof(ShowNoPagedApiEvents));
                    break;
                }

                case TelemetryPageTab.SecuritySignals:
                {
                    IReadOnlyList<TelemetrySecuritySignal> items = page.SecuritySignals ?? [];
                    var rows = new List<InspectorSignalRow>(items.Count);
                    InspectorSignalRow? selected = null;
                    long? targetSeq = TryParsePrefixedSequence(activeSelectionKey, "sig:");
                    if (items.Count > 0 && pagination is not null)
                    {
                        pagination.FirstSequence = items[0].Sequence;
                        pagination.LastSequence = items[^1].Sequence;
                    }

                    for (int i = 0; i < items.Count; i++)
                    {
                        TelemetrySecuritySignal sig = items[i];
                        string? procImagePath = ResolveProcessImagePath(sig.ProcessId);
                        Bitmap? icon = _iconCache.TryGet(procImagePath);
                        bool isSelected = selected is null && targetSeq.HasValue && sig.Sequence == targetSeq.Value;
                        var row = new InspectorSignalRow(sig, icon)
                        {
                            IsSelected = isSelected,
                        };
                        if (isSelected)
                        {
                            selected = row;
                        }

                        rows.Add(row);
                    }

                    PagedSignals.ReplaceAll(rows);
                    SelectedSignalRow = selected;
                    SyncActiveHighlightedRowAfterReplace(selected);
                    RebuildDetectionListRows();

                    OnPropertyChanged(nameof(HasPagedSignals));
                    OnPropertyChanged(nameof(HasNoPagedSignals));
                    OnPropertyChanged(nameof(HasDetectionListRows));
                    OnPropertyChanged(nameof(HasNoDetectionListRows));
                    OnPropertyChanged(nameof(ShowPagedSignalsList));
                    OnPropertyChanged(nameof(ShowNoPagedSignals));
                    break;
                }
            }
        }
        finally
        {
            _syncingListSelection = false;
        }

        NotifyPaginationChanged();
        return locatedRowIndex;
    }

    private static bool TryMapUnifiedDomain(TelemetryPageTab tab, out UnifiedBehaviorDomain domain)
    {
        switch (tab)
        {
            case TelemetryPageTab.Files:
                domain = UnifiedBehaviorDomain.Files;
                return true;

            case TelemetryPageTab.Registry:
                domain = UnifiedBehaviorDomain.Registry;
                return true;

            case TelemetryPageTab.Network:
                domain = UnifiedBehaviorDomain.Network;
                return true;

            case TelemetryPageTab.Api:
                domain = UnifiedBehaviorDomain.Api;
                return true;

            default:
                domain = default;
                return false;
        }
    }

    private async Task<bool> QueryUnifiedBehaviorPageCoreAsync(
        string sandboxId,
        TelemetryPageTab tab,
        UnifiedBehaviorDomain domain,
        int? pageOverride,
        string? locateItemKey,
        long? cursorSequence,
        string? cursorDirection,
        long sessionGen,
        long? gateToken,
        CancellationToken ct)
    {
        int requestedPage = Math.Max(
            1,
            pageOverride ?? (_paginationByTab.TryGetValue(tab, out TablePaginationState? pagination) ? pagination.Page : 1));

        string searchText = tab switch
        {
            TelemetryPageTab.Files => FileSearchText.Trim(),
            TelemetryPageTab.Registry => RegistrySearchText.Trim(),
            TelemetryPageTab.Network => NetworkSearchText.Trim(),
            _ => ApiSearchText.Trim(),
        };

        string sortColumn = tab switch
        {
            TelemetryPageTab.Files => FileSortColumn.ToString(),
            TelemetryPageTab.Registry => RegistrySortColumn.ToString(),
            TelemetryPageTab.Network => NetworkSortColumn.ToString(),
            _ => ApiSortColumn.ToString(),
        };

        bool sortDesc = tab switch
        {
            TelemetryPageTab.Files => FileSortDescending,
            TelemetryPageTab.Registry => RegistrySortDescending,
            TelemetryPageTab.Network => NetworkSortDescending,
            _ => ApiSortDescending,
        };

        string? sourceFilter = tab is TelemetryPageTab.Files or TelemetryPageTab.Registry or TelemetryPageTab.Network
            ? (SelectedEventsSourceFilter?.Key ?? "all")
            : "all";

        string? subcategoryFilter = tab == TelemetryPageTab.Api
            && !string.IsNullOrWhiteSpace(ActiveApiCategoryKey)
            && !string.Equals(ActiveApiCategoryKey, InspectorSignalTaxonomy.CategoryAll, StringComparison.OrdinalIgnoreCase)
                ? ActiveApiCategoryKey.ToLowerInvariant()
                : null;

        var request = new UnifiedBehaviorPageRequest(
            SandboxId: sandboxId,
            Domain: domain,
            Page: requestedPage,
            PageSize: PageSize,
            SearchText: searchText.Length > 0 ? searchText : null,
            SourceFilter: sourceFilter,
            SubcategoryFilter: subcategoryFilter,
            ProcessId: EventsScopedProcessId,
            ProcessStartKey: EventsScopedProcessStartKey,
            FlaggedOnly: false,
            SortColumn: sortColumn,
            SortDescending: sortDesc,
            LocateItemKey: locateItemKey,
            CursorSequence: cursorSequence,
            CursorDirection: cursorDirection,
            FilterGroup: GetTabFilterGroup(tab));

        IpcResponse response;
        try
        {
            response = await _backend.QueryUnifiedBehaviorPageAsync(request, ct);
        }
        catch (OperationCanceledException)
        {
            return false;
        }

        if (_disposed
            || ct.IsCancellationRequested
            || sessionGen != Volatile.Read(ref _sessionGeneration)
            || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
            || ActiveTableTab != tab)
        {
            return false;
        }

        if (!response.Success || response.UnifiedBehaviorPage is not UnifiedBehaviorPageResponse page)
        {
            if (!response.Success)
            {
                AppDiagnostics.Debug("Inspector", $"QueryUnifiedBehaviorPage failed for '{sandboxId}' domain={domain}: {response.ErrorMessage}");
            }

            return false;
        }

        _loadedPageSandboxId = sandboxId;
        _loadedPageTab = tab;
        _loadedPageSequence = page.LastSequence;
        if (_summary is not null)
        {
            _loadedSummaryTabCount = GetSummaryCountForTab(_summary, tab);
        }

        RunOnUiThread(() =>
        {
            if (_disposed
                || ct.IsCancellationRequested
                || sessionGen != Volatile.Read(ref _sessionGeneration)
                || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
                || ActiveTableTab != tab)
            {
                if (gateToken is long staleToken)
                {
                    _tableSkeletonGate.EndLoad(staleToken, allowMinHold: false);
                }

                return;
            }

            PendingLiveTailNewCount = 0;
            MergeProcessImagePaths(page.ProcessImagePathsByPid, processes: null);
            int? scrollIndex = ApplyUnifiedPageResponseOnUiThread(tab, page);
            if (gateToken is long t)
            {
                _tableSkeletonGate.EndLoad(t, allowMinHold: true);
            }

            List<string>? missingIconPaths = tab == TelemetryPageTab.Api
                ? CollectMissingIconPathsForUnifiedApiPage(page)
                : null;

            if (!string.IsNullOrWhiteSpace(locateItemKey) && scrollIndex is int rowIdx)
            {
                ScrollToTableRowRequested?.Invoke(tab, rowIdx);
            }

            if (missingIconPaths is { Count: > 0 })
            {
                _ = FetchMissingProcessIconsAsync(sandboxId, missingIconPaths, ct);
            }
        });
        return true;
    }

    private int? ApplyUnifiedPageResponseOnUiThread(
        TelemetryPageTab tab,
        UnifiedBehaviorPageResponse page)
    {
        string? activeSelectionKey = SelectedDetail?.ItemKey ?? _highlightedRowKey;
        int safeTotalPages = Math.Max(1, page.TotalPages);
        int safePage = Math.Clamp(page.Page, 1, safeTotalPages);
        int? locatedRowIndex = page.LocatedRowIndexOnPage;
        TablePaginationState? pagination = _paginationByTab.GetValueOrDefault(tab);
        if (pagination is not null)
        {
            pagination.TotalCount = page.TotalCount;
            pagination.TotalPages = safeTotalPages;
            pagination.Page = safePage;
            pagination.EffectivePageSize = page.PageSize > 0 ? page.PageSize : PageSize;
            pagination.FirstSequence = null;
            pagination.LastSequence = null;
        }

        IReadOnlyList<UnifiedBehaviorEventDto> items = page.Items ?? [];
        if (items.Count > 0 && pagination is not null)
        {
            pagination.FirstSequence = items[0].UnifiedSeq;
            pagination.LastSequence = items[^1].UnifiedSeq;
        }

        _syncingListSelection = true;
        try
        {
            switch (tab)
            {
                case TelemetryPageTab.Files:
                {
                    var rows = new List<InspectorFileRow>(items.Count);
                    InspectorFileRow? selected = null;
                    long? targetFileSeq = TryParsePrefixedSequence(activeSelectionKey, "file:");
                    for (int i = 0; i < items.Count; i++)
                    {
                        var row = new InspectorFileRow(items[i]);
                        bool isSelected = selected is null
                            && (string.Equals(row.ItemKey, activeSelectionKey, StringComparison.Ordinal)
                                || (targetFileSeq.HasValue && row.Sequence == targetFileSeq.Value));
                        row.IsSelected = isSelected;
                        if (isSelected)
                        {
                            selected = row;
                        }

                        rows.Add(row);
                    }

                    PagedFiles.ReplaceAll(rows);
                    SelectedFileRow = selected;
                    SyncActiveHighlightedRowAfterReplace(selected);

                    OnPropertyChanged(nameof(HasPagedFiles));
                    OnPropertyChanged(nameof(HasNoPagedFiles));
                    OnPropertyChanged(nameof(ShowPagedFilesList));
                    OnPropertyChanged(nameof(ShowNoPagedFiles));
                    break;
                }

                case TelemetryPageTab.Registry:
                {
                    var rows = new List<InspectorRegistryRow>(items.Count);
                    InspectorRegistryRow? selected = null;
                    long? targetRegSeq = TryParsePrefixedSequence(activeSelectionKey, "reg:");
                    for (int i = 0; i < items.Count; i++)
                    {
                        var row = new InspectorRegistryRow(items[i]);
                        bool isSelected = selected is null
                            && (string.Equals(row.ItemKey, activeSelectionKey, StringComparison.Ordinal)
                                || (targetRegSeq.HasValue && row.Sequence == targetRegSeq.Value));
                        row.IsSelected = isSelected;
                        if (isSelected)
                        {
                            selected = row;
                        }

                        rows.Add(row);
                    }

                    PagedRegistry.ReplaceAll(rows);
                    SelectedRegistryRow = selected;
                    SyncActiveHighlightedRowAfterReplace(selected);

                    OnPropertyChanged(nameof(HasPagedRegistry));
                    OnPropertyChanged(nameof(HasNoPagedRegistry));
                    OnPropertyChanged(nameof(ShowPagedRegistryList));
                    OnPropertyChanged(nameof(ShowNoPagedRegistry));
                    break;
                }

                case TelemetryPageTab.Network:
                {
                    var rows = new List<InspectorNetworkRow>(items.Count);
                    InspectorNetworkRow? selected = null;
                    long? targetNetSeq = TryParsePrefixedSequence(activeSelectionKey, "net:");
                    for (int i = 0; i < items.Count; i++)
                    {
                        var row = new InspectorNetworkRow(items[i]);
                        bool isSelected = selected is null
                            && (string.Equals(row.ItemKey, activeSelectionKey, StringComparison.Ordinal)
                                || (targetNetSeq.HasValue && row.Sequence == targetNetSeq.Value));
                        row.IsSelected = isSelected;
                        if (isSelected)
                        {
                            selected = row;
                        }

                        rows.Add(row);
                    }

                    PagedNetwork.ReplaceAll(rows);
                    SelectedNetworkRow = selected;
                    SyncActiveHighlightedRowAfterReplace(selected);

                    OnPropertyChanged(nameof(HasPagedNetwork));
                    OnPropertyChanged(nameof(HasNoPagedNetwork));
                    OnPropertyChanged(nameof(ShowPagedNetworkList));
                    OnPropertyChanged(nameof(ShowNoPagedNetwork));
                    break;
                }

                case TelemetryPageTab.Api:
                {
                    var rows = new List<InspectorApiRow>(items.Count);
                    InspectorApiRow? selected = null;
                    long? targetApiSeq = TryParsePrefixedSequence(activeSelectionKey, "api:");
                    for (int i = 0; i < items.Count; i++)
                    {
                        UnifiedBehaviorEventDto ev = items[i];
                        Bitmap? icon = _iconCache.TryGet(ResolveProcessImagePath(ev.ProcessId));
                        var row = new InspectorApiRow(ev, icon);
                        bool isSelected = selected is null
                            && (string.Equals(row.ItemKey, activeSelectionKey, StringComparison.Ordinal)
                                || (targetApiSeq.HasValue && row.Sequence == targetApiSeq.Value));
                        row.IsSelected = isSelected;
                        if (isSelected)
                        {
                            selected = row;
                        }

                        rows.Add(row);
                    }

                    PagedApiEvents.ReplaceAll(rows);
                    SelectedApiRow = selected;
                    SyncActiveHighlightedRowAfterReplace(selected);

                    OnPropertyChanged(nameof(HasPagedApiEvents));
                    OnPropertyChanged(nameof(HasNoPagedApiEvents));
                    OnPropertyChanged(nameof(ShowPagedApiEventsList));
                    OnPropertyChanged(nameof(ShowNoPagedApiEvents));
                    break;
                }
            }
        }
        finally
        {
            _syncingListSelection = false;
        }

        NotifyPaginationChanged();
        return locatedRowIndex;
    }

    private List<string>? CollectMissingIconPathsForUnifiedApiPage(UnifiedBehaviorPageResponse page)
    {
        if (page.Items is not { Count: > 0 } items)
        {
            return null;
        }

        HashSet<string>? needed = null;
        for (int i = 0; i < items.Count; i++)
        {
            string? path = ResolveProcessImagePath(items[i].ProcessId);
            if (string.IsNullOrWhiteSpace(path))
            {
                continue;
            }

            string trimmed = path.Trim();
            if (_iconCache.TryGet(trimmed) is null && !_missingIconPaths.Contains(trimmed))
            {
                needed ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                if (needed.Count < 64)
                {
                    needed.Add(trimmed);
                }
            }
        }

        return needed is { Count: > 0 } ? [.. needed] : null;
    }

    private void ResetPageForTab(TelemetryPageTab tab)
    {
        if (_paginationByTab.TryGetValue(tab, out TablePaginationState? state))
        {
            state.Page = 1;
            state.FirstSequence = null;
            state.LastSequence = null;
        }
    }

    // ---------- Static Formatting Helpers ----------

    internal static string FormatSeverityLabel(TelemetrySignalSeverity severity) => severity switch
    {
        TelemetrySignalSeverity.Critical => Loc.Instance.InspectorSeverityCritical,
        TelemetrySignalSeverity.High => Loc.Instance.InspectorSeverityHigh,
        TelemetrySignalSeverity.Medium => Loc.Instance.InspectorSeverityMedium,
        TelemetrySignalSeverity.Low => Loc.Instance.InspectorSeverityLow,
        _ => Loc.Instance.InspectorSeverityInfo,
    };

    internal static string FormatCreationMethod(string? method)
    {
        if (string.IsNullOrWhiteSpace(method))
        {
            return string.Empty;
        }

        return method.Trim().ToUpperInvariant() switch
        {
            "REMOTETHREAD" => Loc.Instance.InspectorProvRemoteThread,
            "WMI" => Loc.Instance.InspectorProvWmi,
            "SERVICE" or "PERSISTENCESERVICE" => Loc.Instance.InspectorProvService,
            "SCHEDULEDTASK" or "PERSISTENCESCHEDULEDTASK" => Loc.Instance.InspectorProvScheduledTask,
            "PPIDSPOOFED" => Loc.Instance.InspectorProvPpidSpoofed,
            _ => string.Empty,
        };
    }

    internal static string FormatFileAction(string? action)
    {
        if (string.IsNullOrWhiteSpace(action))
        {
            return "—";
        }

        return action.Trim().ToUpperInvariant() switch
        {
            "CREATED" or "CREATE" => Loc.Instance.InspectorFileActionCreated,
            "MODIFIED" or "MODIFY" or "WRITE" => Loc.Instance.InspectorFileActionModified,
            "DELETED" or "DELETE" => Loc.Instance.InspectorFileActionDeleted,
            "RENAMED" or "RENAME" => Loc.Instance.InspectorFileActionRenamed,
            _ => action,
        };
    }

    internal static string FormatRegistryAction(string? action)
    {
        if (string.IsNullOrWhiteSpace(action))
        {
            return "—";
        }

        return action.Trim().ToUpperInvariant() switch
        {
            "SETVALUE" => Loc.Instance.InspectorRegActionSetValue,
            "CREATEKEY" => Loc.Instance.InspectorRegActionCreateKey,
            "DELETEVALUE" => Loc.Instance.InspectorRegActionDeleteValue,
            "DELETEKEY" => Loc.Instance.InspectorRegActionDeleteKey,
            "CREATED" or "CREATE" => Loc.Instance.InspectorFileActionCreated,
            "MODIFIED" or "MODIFY" => Loc.Instance.InspectorFileActionModified,
            "DELETED" or "DELETE" => Loc.Instance.InspectorFileActionDeleted,
            _ => action,
        };
    }

    internal static string FormatSourceProcess(
        string? processName,
        int processId,
        TelemetrySource source = TelemetrySource.LiveKernel)
    {
        if (processId <= 0
            && (source == TelemetrySource.DiskDiff || string.Equals(processName, "DiskDiff", StringComparison.OrdinalIgnoreCase))
            && (string.IsNullOrWhiteSpace(processName) || string.Equals(processName, "DiskDiff", StringComparison.OrdinalIgnoreCase)))
        {
            return Loc.Instance.InspectorFilterDiskScan;
        }

        if (!string.IsNullOrWhiteSpace(processName))
        {
            return processId > 0 ? $"{processName} ({processId})" : processName;
        }

        return processId > 0 ? $"PID {processId}" : "—";
    }

    internal static string FormatNetworkDestination(TelemetryNetworkEvent net)
    {
        string host = !string.IsNullOrWhiteSpace(net.DomainName)
            ? net.DomainName
            : net.RemoteEndpoint;
        return net.RemotePort > 0 ? $"{host}:{net.RemotePort}" : host;
    }

    internal static string FormatApiReturnStatus(string? returnStatus)
    {
        return string.IsNullOrWhiteSpace(returnStatus) ? "—" : returnStatus.Trim();
    }

    internal static bool IsApiFailedReturnStatus(string? returnStatus)
    {
        if (string.IsNullOrWhiteSpace(returnStatus))
        {
            return false;
        }

        string trimmed = returnStatus.Trim();
        if (string.Equals(trimmed, "0", StringComparison.Ordinal)
            || string.Equals(trimmed, "0x0", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "0x00000000", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "STATUS_SUCCESS", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "ERROR_SUCCESS", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "S_OK", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "OK", StringComparison.OrdinalIgnoreCase)
            || string.Equals(trimmed, "TRUE", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        if (trimmed.StartsWith("0x", StringComparison.OrdinalIgnoreCase)
            && uint.TryParse(trimmed.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint hexValue))
        {
            return (hexValue & 0x80000000u) != 0;
        }

        if (trimmed.StartsWith('-')
            && int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out int signedValue))
        {
            return signedValue < 0;
        }

        return trimmed.Contains("DENIED", StringComparison.OrdinalIgnoreCase)
            || trimmed.Contains("FAIL", StringComparison.OrdinalIgnoreCase)
            || trimmed.Contains("ERROR", StringComparison.OrdinalIgnoreCase)
            || trimmed.Contains("INVALID", StringComparison.OrdinalIgnoreCase);
    }

    internal static string FormatCallerTrustTier(uint callerTrustTier)
    {
        return callerTrustTier switch
        {
            0 => Loc.Instance.InspectorApiCallerTierSystem,
            1 => Loc.Instance.InspectorApiCallerTierApp,
            2 => Loc.Instance.InspectorApiCallerTierUnbacked,
            _ => string.Create(CultureInfo.InvariantCulture, $"Tier {callerTrustTier}"),
        };
    }

    internal static string FormatByteSize(long bytes)
    {
        if (bytes < 1024)
        {
            return $"{bytes} B";
        }

        double kb = bytes / 1024.0;
        if (kb < 1024.0)
        {
            return $"{kb:0.#} KB";
        }

        double mb = kb / 1024.0;
        if (mb < 1024.0)
        {
            return $"{mb:0.#} MB";
        }

        return $"{mb / 1024.0:0.##} GB";
    }

    private static string FormatSortHeader(string label, bool isActive, bool descending)
    {
        if (!isActive)
        {
            return label;
        }

        return descending ? $"{label} ↓" : $"{label} ↑";
    }

    private static string ResolveDesktopDirectory()
    {
        string desktopDir = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        if (!string.IsNullOrWhiteSpace(desktopDir))
        {
            return desktopDir;
        }

        return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    }

    private static string SanitizeFileName(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "sandbox";
        }

        char[] invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(raw.Length);
        for (int i = 0; i < raw.Length; i++)
        {
            char c = raw[i];
            if (c == ' ' || Array.IndexOf(invalid, c) >= 0)
            {
                sb.Append('-');
            }
            else
            {
                sb.Append(c);
            }
        }

        string cleaned = sb.ToString().Trim('-');
        return string.IsNullOrWhiteSpace(cleaned) ? "sandbox" : cleaned;
    }

    private void CancelPendingPageQuery()
    {
        ReplacePendingPageQueryCts(null);
    }

    private void ReplacePendingPageQueryCts(CancellationTokenSource? next)
    {
        CancellationTokenSource? cts = Interlocked.Exchange(ref _pageQueryCts, next);
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            cts.Dispose();
        }
    }

    private void CancelPendingSearchDebounce()
    {
        CancellationTokenSource? cts = _searchDebounceCts;
        _searchDebounceCts = null;
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            cts.Dispose();
        }
    }

    private int FindSandboxOptionIndex(string sandboxId)
    {
        for (int i = 0; i < Sandboxes.Count; i++)
        {
            if (string.Equals(Sandboxes[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private InspectorSandboxOption? FindSandboxOption(string sandboxId)
    {
        int idx = FindSandboxOptionIndex(sandboxId);
        return idx >= 0 ? Sandboxes[idx] : null;
    }

    private void NotifySelectedSandboxRuntimeProperties()
    {
        OnPropertyChanged(nameof(HasSandboxes));
        OnPropertyChanged(nameof(HasNoSandboxes));
        OnPropertyChanged(nameof(ShowOverviewSkeleton));
        OnPropertyChanged(nameof(ShowEmptySandboxesState));
        OnPropertyChanged(nameof(HasSelectedSandbox));
        OnPropertyChanged(nameof(IsForensicHoldActive));
        OnPropertyChanged(nameof(ShowForensicHoldBanner));
        OnPropertyChanged(nameof(ShowAgentTamperedBanner));
        OnPropertyChanged(nameof(ShowAgentUnresponsiveBanner));
        OnPropertyChanged(nameof(ShowMonitoringDisabledBanner));
        OnPropertyChanged(nameof(IsSelectedRunning));
        OnPropertyChanged(nameof(IsSelectedRestarting));
        OnPropertyChanged(nameof(IsSelectedArchived));
        OnPropertyChanged(nameof(IsSelectedHasDisk));
        OnPropertyChanged(nameof(ShowSelectedStatusHistoryIcon));
        OnPropertyChanged(nameof(ShowSelectedStatusDot));
        OnPropertyChanged(nameof(ShowSelectedStatusNormal));
        OnPropertyChanged(nameof(IsSelectedRunningHealthy));
        OnPropertyChanged(nameof(IsSelectedAgentUnresponsive));
        OnPropertyChanged(nameof(IsSelectedAgentTampered));
        OnPropertyChanged(nameof(IsSelectedAgentDegraded));
        OnPropertyChanged(nameof(IsSelectedStopped));
        OnPropertyChanged(nameof(SelectedStatusLabel));
        OnPropertyChanged(nameof(SelectedStatusTooltip));
        OnPropertyChanged(nameof(CanOpenSelectedSandboxSettings));
        OnPropertyChanged(nameof(ShowDeleteDetailTelemetryButton));
        OnPropertyChanged(nameof(DeleteDetailTelemetryTooltip));
        OnPropertyChanged(nameof(ShowRenameDetailArchivedButton));
        OnPropertyChanged(nameof(ShowDetailSandboxComboBox));
        OnPropertyChanged(nameof(CanOfflineScan));
        OnPropertyChanged(nameof(ShowEndAnalysisAction));
        OnPropertyChanged(nameof(CanExecuteEndAnalysis));
        OnPropertyChanged(nameof(EndAnalysisTooltip));
        OnPropertyChanged(nameof(CanEndAnalysisWithoutScan));
        OnPropertyChanged(nameof(IsEndAnalysisStopOnlySelected));
        OnPropertyChanged(nameof(IsEndAnalysisScanSelected));
        OnPropertyChanged(nameof(EndAnalysisStopOnlyDescription));
        OnPropertyChanged(nameof(ShowPrimaryActionBusy));
        OnPropertyChanged(nameof(PrimaryActionBusyLabel));
        OnPropertyChanged(nameof(ShowOfflineScanAction));
        OnPropertyChanged(nameof(CanRunOfflineScan));
        OnPropertyChanged(nameof(OfflineScanButtonLabel));
        OnPropertyChanged(nameof(OfflineScanTooltip));
        OnPropertyChanged(nameof(CanExtractAllArtifacts));
        OnPropertyChanged(nameof(ExportAllTooltip));
        OnPropertyChanged(nameof(CanDumpSelectedProcess));
        OnPropertyChanged(nameof(DumpMemoryTooltip));
        OnPropertyChanged(nameof(CanExtractSelectedArtifact));
        OnPropertyChanged(nameof(ExtractSingleArtifactTooltip));
        OnPropertyChanged(nameof(CanJumpToSelectedDetailTable));
        OnPropertyChanged(nameof(CanJumpToNonProcessDetailTable));
        string? runtimeUnavailableTooltip = ExtractSingleArtifactTooltip;
        for (int i = 0; i < PagedArtifacts.Count; i++)
        {
            PagedArtifacts[i].RuntimeUnavailableTooltip = runtimeUnavailableTooltip;
        }

        ExtractSingleArtifactRowCommand.NotifyCanExecuteChanged();
    }

    private void NotifyTableEmptinessChanged()
    {
        OnPropertyChanged(nameof(HasPagedProcesses));
        OnPropertyChanged(nameof(HasNoPagedProcesses));
        OnPropertyChanged(nameof(HasPagedArtifacts));
        OnPropertyChanged(nameof(HasNoPagedArtifacts));
        OnPropertyChanged(nameof(HasPagedFiles));
        OnPropertyChanged(nameof(HasNoPagedFiles));
        OnPropertyChanged(nameof(HasPagedRegistry));
        OnPropertyChanged(nameof(HasNoPagedRegistry));
        OnPropertyChanged(nameof(HasPagedNetwork));
        OnPropertyChanged(nameof(HasNoPagedNetwork));
        OnPropertyChanged(nameof(HasPagedApiEvents));
        OnPropertyChanged(nameof(HasNoPagedApiEvents));
        OnPropertyChanged(nameof(HasPagedSignals));
        OnPropertyChanged(nameof(HasNoPagedSignals));
        NotifyTableSkeletonChanged();
    }

    private void NotifyProcessSortHeaders()
    {
        OnPropertyChanged(nameof(IsProcSortPid));
        OnPropertyChanged(nameof(IsProcSortName));
        OnPropertyChanged(nameof(IsProcSortParent));
        OnPropertyChanged(nameof(IsProcSortStatus));
        OnPropertyChanged(nameof(IsProcSortStarted));
        OnPropertyChanged(nameof(ProcHeaderPid));
        OnPropertyChanged(nameof(ProcHeaderName));
        OnPropertyChanged(nameof(ProcHeaderParent));
        OnPropertyChanged(nameof(ProcHeaderStatus));
        OnPropertyChanged(nameof(ProcHeaderStarted));
    }

    private void NotifyAllSortHeaders()
    {
        NotifyProcessSortHeaders();
        OnPropertyChanged(nameof(ArtifactHeaderName));
        OnPropertyChanged(nameof(ArtifactHeaderPath));
        OnPropertyChanged(nameof(ArtifactHeaderProcess));
        OnPropertyChanged(nameof(ArtifactHeaderSize));
        OnPropertyChanged(nameof(ArtifactHeaderLastWrite));
        OnPropertyChanged(nameof(ArtifactHeaderAction));
        OnPropertyChanged(nameof(FileHeaderSeq));
        OnPropertyChanged(nameof(FileHeaderTime));
        OnPropertyChanged(nameof(FileHeaderAction));
        OnPropertyChanged(nameof(FileHeaderPath));
        OnPropertyChanged(nameof(FileHeaderProcess));
        OnPropertyChanged(nameof(FileHeaderSize));
        OnPropertyChanged(nameof(FileHeaderSource));
        OnPropertyChanged(nameof(RegHeaderSeq));
        OnPropertyChanged(nameof(RegHeaderTime));
        OnPropertyChanged(nameof(RegHeaderAction));
        OnPropertyChanged(nameof(RegHeaderKey));
        OnPropertyChanged(nameof(RegHeaderProcess));
        OnPropertyChanged(nameof(RegHeaderSource));
        OnPropertyChanged(nameof(NetHeaderSeq));
        OnPropertyChanged(nameof(NetHeaderTime));
        OnPropertyChanged(nameof(NetHeaderProtocol));
        OnPropertyChanged(nameof(NetHeaderDestination));
        OnPropertyChanged(nameof(NetHeaderProcess));
        OnPropertyChanged(nameof(NetHeaderStatus));
        OnPropertyChanged(nameof(NetHeaderSource));
        OnPropertyChanged(nameof(ApiHeaderTime));
        OnPropertyChanged(nameof(ApiHeaderProcess));
        OnPropertyChanged(nameof(ApiHeaderCategory));
        OnPropertyChanged(nameof(ApiHeaderName));
        OnPropertyChanged(nameof(ApiHeaderArguments));
        OnPropertyChanged(nameof(ApiHeaderResult));
        OnPropertyChanged(nameof(SigHeaderTime));
        OnPropertyChanged(nameof(SigHeaderSeverity));
        OnPropertyChanged(nameof(SigHeaderCode));
        OnPropertyChanged(nameof(SigHeaderCategory));
        OnPropertyChanged(nameof(SigHeaderSummary));
        OnPropertyChanged(nameof(SigHeaderProcess));
        OnPropertyChanged(nameof(SigHeaderTrust));
    }

    private void NotifyPaginationChanged()
    {
        OnPropertyChanged(nameof(ActivePage));
        OnPropertyChanged(nameof(ActiveTotalPages));
        OnPropertyChanged(nameof(ActiveTotalCount));
        OnPropertyChanged(nameof(ActivePageSummaryText));
        OnPropertyChanged(nameof(ActivePageIndicatorText));
        OnPropertyChanged(nameof(CanGoPreviousPage));
        OnPropertyChanged(nameof(CanGoNextPage));
        OnPropertyChanged(nameof(CanGoFirstPage));
        OnPropertyChanged(nameof(CanGoLastPage));
        OnPropertyChanged(nameof(IsLiveTailPaused));
        OnPropertyChanged(nameof(ShowTablePaginationBar));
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
}
