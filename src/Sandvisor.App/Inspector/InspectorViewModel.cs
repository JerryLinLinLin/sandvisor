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
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel : ObservableObject, IDisposable
{
    private sealed class TablePaginationState
    {
        public int Page { get; set; } = 1;

        public int TotalCount { get; set; }

        public int TotalPages { get; set; } = 1;
    }

    public const int PageSize = 50;
    public const int ProcessTreePageSize = 200;

    private readonly ISandvisorBackendClient _backend;
    private readonly Action<string, string, bool> _showToast;
    private readonly Action<string> _showErrorDialog;
    private readonly Action<ModalDialogViewModel> _showDialog;
    private readonly Action _closeDialog;
    private readonly Action? _openSettings;
    private readonly Action? _openHome;
    private readonly Action<string>? _openSelectedSandboxGeneral;
    private readonly ProcessIconCache _iconCache = new();
    private readonly Dictionary<int, string> _processImagePathsByPid = [];

    private TelemetrySummaryResponse? _summary;
    private object? _selectedDetailSourceRecord;
    private string? _highlightedRowKey;
    private string? _loadedPageSandboxId;
    private InspectorTab? _loadedPageTab;
    private long _loadedPageSequence = -1;
    private bool _graphDirty;
    private bool _suppressSelectionFetch;
    private bool _suppressTableQuery;
    private bool _suppressTabSwitchQuery;
    private bool _preserveHighlightOnTabChange;
    private bool _processExplicitSort;
    private bool _disposed;
    private int _inFlightLocateQueries;

    private CancellationTokenSource? _pageQueryCts;
    private CancellationTokenSource? _searchDebounceCts;
    private Task _activePageQueryTask = Task.CompletedTask;

    private readonly Dictionary<InspectorTab, TablePaginationState> _paginationByTab = new()
    {
        [InspectorTab.ProcessTree] = new(),
        [InspectorTab.Artifacts] = new(),
        [InspectorTab.Files] = new(),
        [InspectorTab.Registry] = new(),
        [InspectorTab.Network] = new(),
        [InspectorTab.Api] = new(),
    };

    public InspectorViewModel(
        ISandvisorBackendClient backend,
        ShellUiCallbacks ui,
        Action? openSettings = null,
        Action? openHome = null,
        Action<string>? openSelectedSandboxGeneral = null,
        SandboxLaunchIconCache? launchIconCache = null)
    {
        ArgumentNullException.ThrowIfNull(ui);

        _backend = backend;
        _showToast = ui.ShowToastWithErrorFlag;
        _showErrorDialog = ui.ShowErrorDialog;
        _showDialog = ui.ShowDialog;
        _closeDialog = ui.CloseDialog;
        _openSettings = openSettings;
        _openHome = openHome;
        _openSelectedSandboxGeneral = openSelectedSandboxGeneral;
        _ownsLaunchIconCache = launchIconCache is null;
        _launchIconCache = launchIconCache ?? new SandboxLaunchIconCache();

        ProcessColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(84, 68, 0),
            new InspectorColumnSpec(400, 340, 2.8),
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
            new InspectorColumnSpec(48, 38, 0),
            new InspectorColumnSpec(70, 58, 0),
            new InspectorColumnSpec(98, 82, 0),
            new InspectorColumnSpec(300, 150, 2.5),
            new InspectorColumnSpec(160, 110, 1.2),
            new InspectorColumnSpec(98, 78, 0));

        RegistryColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(54, 40, 0),
            new InspectorColumnSpec(74, 58, 0),
            new InspectorColumnSpec(114, 88, 0),
            new InspectorColumnSpec(330, 150, 2.4),
            new InspectorColumnSpec(160, 110, 1.1));

        NetworkColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(54, 40, 0),
            new InspectorColumnSpec(74, 58, 0),
            new InspectorColumnSpec(102, 84, 0),
            new InspectorColumnSpec(270, 140, 2.0),
            new InspectorColumnSpec(160, 110, 1.1),
            new InspectorColumnSpec(110, 86, 0));

        ApiColumns = new InspectorTableColumnWidths(
            new InspectorColumnSpec(74, 58, 0),
            new InspectorColumnSpec(160, 110, 1.1),
            new InspectorColumnSpec(118, 92, 0),
            new InspectorColumnSpec(190, 120, 1.4),
            new InspectorColumnSpec(260, 140, 2.0),
            new InspectorColumnSpec(116, 86, 0));

        SelectedTab = InspectorTab.Graph;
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

        ProcessSortColumn = ProcessSortColumn.StartedAt;
        ArtifactSortColumn = ArtifactSortColumn.Name;
        FileSortColumn = FileSortColumn.Sequence;
        RegistrySortColumn = RegistrySortColumn.Sequence;
        NetworkSortColumn = NetworkSortColumn.Sequence;
        ApiSortColumn = ApiSortColumn.Timestamp;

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

        InitializeFilteringMetadata();
    }

    internal TimeSpan SearchDebounceDelay { get; set; } = TimeSpan.FromMilliseconds(150);

    public Func<string, Task>? CopyTextToClipboardAsync { get; set; }

    public event Action<InspectorTab, int>? ScrollToTableRowRequested;

    public InspectorTableColumnWidths ProcessColumns { get; }

    public InspectorTableColumnWidths ArtifactColumns { get; }

    public InspectorTableColumnWidths FileColumns { get; }

    public InspectorTableColumnWidths RegistryColumns { get; }

    public InspectorTableColumnWidths NetworkColumns { get; }

    public InspectorTableColumnWidths ApiColumns { get; }

    public ObservableCollection<InspectorSandboxOption> Sandboxes { get; } = [];

    public ObservableCollection<InspectorProcessRow> PagedProcesses { get; } = [];

    public ObservableCollection<InspectorArtifactRow> PagedArtifacts { get; } = [];

    public ObservableCollection<InspectorFileRow> PagedFiles { get; } = [];

    public ObservableCollection<InspectorRegistryRow> PagedRegistry { get; } = [];

    public ObservableCollection<InspectorNetworkRow> PagedNetwork { get; } = [];

    public ObservableCollection<InspectorApiRow> PagedApiEvents { get; } = [];

    public ObservableCollection<InspectorApiCategoryChip> ApiCategoryChips { get; } = [];

    [ObservableProperty]
    public partial string ActiveApiCategoryKey { get; set; }

    [ObservableProperty]
    public partial bool IsApiFlaggedOnly { get; set; }

    [ObservableProperty]
    public partial bool IsProcessSignalsOnly { get; set; }

    public Task WaitForPendingPageQueryAsync() => _activePageQueryTask;

    // ---------- Top Bar & Sandbox Selection ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelectedSandbox))]
    [NotifyPropertyChangedFor(nameof(ShowAgentTamperedBanner))]
    [NotifyPropertyChangedFor(nameof(ShowAgentUnresponsiveBanner))]
    [NotifyPropertyChangedFor(nameof(ShowMonitoringDisabledBanner))]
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
    public partial bool IsScanningOffline { get; set; }

    public bool CanRunOfflineScan => SelectedSandbox is not null
        && !IsSelectedRunning
        && !IsSelectedArchived
        && IsSelectedHasDisk
        && CanOfflineScan
        && !IsScanningOffline;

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
    public partial bool IsMonitoringEnabled { get; set; }

    public bool IsMonitoringDisabled => !IsMonitoringEnabled;

    public bool ShowAgentTamperedBanner => HasSelectedSandbox && IsSelectedAgentTampered;

    public bool ShowAgentUnresponsiveBanner => HasSelectedSandbox && IsSelectedAgentUnresponsive;

    public bool ShowMonitoringDisabledBanner => HasSelectedSandbox
        && !IsMonitoringEnabled
        && !ShowAgentTamperedBanner
        && !ShowAgentUnresponsiveBanner;

    // ---------- 7 Tabs (EXACT Order: Graph, Process Tree, Artifacts, Files, Registry, Network, API) ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsTabGraph))]
    [NotifyPropertyChangedFor(nameof(IsGraphCanvasVisible))]
    [NotifyPropertyChangedFor(nameof(IsTabProcessTree))]
    [NotifyPropertyChangedFor(nameof(IsTabArtifacts))]
    [NotifyPropertyChangedFor(nameof(IsTabFiles))]
    [NotifyPropertyChangedFor(nameof(IsTabRegistry))]
    [NotifyPropertyChangedFor(nameof(IsTabNetwork))]
    [NotifyPropertyChangedFor(nameof(IsTabApi))]
    [NotifyPropertyChangedFor(nameof(IsTableTabActive))]
    [NotifyPropertyChangedFor(nameof(CanJumpToSelectedDetailTable))]
    [NotifyPropertyChangedFor(nameof(CanJumpToNonProcessDetailTable))]
    [NotifyPropertyChangedFor(nameof(ActivePage))]
    [NotifyPropertyChangedFor(nameof(ActiveTotalPages))]
    [NotifyPropertyChangedFor(nameof(ActiveTotalCount))]
    [NotifyPropertyChangedFor(nameof(ActivePageSummaryText))]
    [NotifyPropertyChangedFor(nameof(ActivePageIndicatorText))]
    [NotifyPropertyChangedFor(nameof(CanGoPreviousPage))]
    [NotifyPropertyChangedFor(nameof(CanGoNextPage))]
    public partial InspectorTab SelectedTab { get; set; }

    public bool IsTabGraph => SelectedTab == InspectorTab.Graph;

    public bool IsTabProcessTree => SelectedTab == InspectorTab.ProcessTree;

    public bool IsTabArtifacts => SelectedTab == InspectorTab.Artifacts;

    public bool IsTabFiles => SelectedTab == InspectorTab.Files;

    public bool IsTabRegistry => SelectedTab == InspectorTab.Registry;

    public bool IsTabNetwork => SelectedTab == InspectorTab.Network;

    public bool IsTabApi => SelectedTab == InspectorTab.Api;

    public bool IsTableTabActive => !IsTabGraph;

    // ---------- Graph Properties ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasGraphNodes))]
    [NotifyPropertyChangedFor(nameof(HasNoGraphNodes))]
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

    // ---------- Search & Sort State ----------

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
    [NotifyPropertyChangedFor(nameof(FileHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(FileHeaderTime))]
    [NotifyPropertyChangedFor(nameof(FileHeaderAction))]
    [NotifyPropertyChangedFor(nameof(FileHeaderPath))]
    [NotifyPropertyChangedFor(nameof(FileHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(FileHeaderSize))]
    public partial FileSortColumn FileSortColumn { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(FileHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(FileHeaderTime))]
    [NotifyPropertyChangedFor(nameof(FileHeaderAction))]
    [NotifyPropertyChangedFor(nameof(FileHeaderPath))]
    [NotifyPropertyChangedFor(nameof(FileHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(FileHeaderSize))]
    public partial bool FileSortDescending { get; set; }

    public bool IsFileSortSeq => FileSortColumn == FileSortColumn.Sequence;

    public bool IsFileSortTime => FileSortColumn == FileSortColumn.Timestamp;

    public bool IsFileSortAction => FileSortColumn == FileSortColumn.Action;

    public bool IsFileSortPath => FileSortColumn == FileSortColumn.Path;

    public bool IsFileSortProcess => FileSortColumn == FileSortColumn.Process;

    public bool IsFileSortSize => FileSortColumn == FileSortColumn.Size;

    public string FileHeaderSeq => FormatSortHeader(Loc.Instance.InspectorColSeq, IsFileSortSeq, FileSortDescending);

    public string FileHeaderTime => FormatSortHeader(Loc.Instance.InspectorColTime, IsFileSortTime, FileSortDescending);

    public string FileHeaderAction => FormatSortHeader(Loc.Instance.InspectorColAction, IsFileSortAction, FileSortDescending);

    public string FileHeaderPath => FormatSortHeader(Loc.Instance.InspectorColPath, IsFileSortPath, FileSortDescending);

    public string FileHeaderProcess => FormatSortHeader(Loc.Instance.InspectorColSourceProcess, IsFileSortProcess, FileSortDescending);

    public string FileHeaderSize => FormatSortHeader(Loc.Instance.InspectorColSize, IsFileSortSize, FileSortDescending);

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
    [NotifyPropertyChangedFor(nameof(RegHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(RegHeaderTime))]
    [NotifyPropertyChangedFor(nameof(RegHeaderAction))]
    [NotifyPropertyChangedFor(nameof(RegHeaderKey))]
    [NotifyPropertyChangedFor(nameof(RegHeaderProcess))]
    public partial RegistrySortColumn RegistrySortColumn { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(RegHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(RegHeaderTime))]
    [NotifyPropertyChangedFor(nameof(RegHeaderAction))]
    [NotifyPropertyChangedFor(nameof(RegHeaderKey))]
    [NotifyPropertyChangedFor(nameof(RegHeaderProcess))]
    public partial bool RegistrySortDescending { get; set; }

    public bool IsRegSortSeq => RegistrySortColumn == RegistrySortColumn.Sequence;

    public bool IsRegSortTime => RegistrySortColumn == RegistrySortColumn.Timestamp;

    public bool IsRegSortAction => RegistrySortColumn == RegistrySortColumn.Action;

    public bool IsRegSortKey => RegistrySortColumn == RegistrySortColumn.KeyPath;

    public bool IsRegSortProcess => RegistrySortColumn == RegistrySortColumn.Process;

    public string RegHeaderSeq => FormatSortHeader(Loc.Instance.InspectorColSeq, IsRegSortSeq, RegistrySortDescending);

    public string RegHeaderTime => FormatSortHeader(Loc.Instance.InspectorColTime, IsRegSortTime, RegistrySortDescending);

    public string RegHeaderAction => FormatSortHeader(Loc.Instance.InspectorColAction, IsRegSortAction, RegistrySortDescending);

    public string RegHeaderKey => FormatSortHeader(Loc.Instance.InspectorColRegistryKey, IsRegSortKey, RegistrySortDescending);

    public string RegHeaderProcess => FormatSortHeader(Loc.Instance.InspectorColSourceProcess, IsRegSortProcess, RegistrySortDescending);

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
    [NotifyPropertyChangedFor(nameof(NetHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(NetHeaderTime))]
    [NotifyPropertyChangedFor(nameof(NetHeaderProtocol))]
    [NotifyPropertyChangedFor(nameof(NetHeaderDestination))]
    [NotifyPropertyChangedFor(nameof(NetHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(NetHeaderStatus))]
    public partial NetworkSortColumn NetworkSortColumn { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(NetHeaderSeq))]
    [NotifyPropertyChangedFor(nameof(NetHeaderTime))]
    [NotifyPropertyChangedFor(nameof(NetHeaderProtocol))]
    [NotifyPropertyChangedFor(nameof(NetHeaderDestination))]
    [NotifyPropertyChangedFor(nameof(NetHeaderProcess))]
    [NotifyPropertyChangedFor(nameof(NetHeaderStatus))]
    public partial bool NetworkSortDescending { get; set; }

    public bool IsNetSortSeq => NetworkSortColumn == NetworkSortColumn.Sequence;

    public bool IsNetSortTime => NetworkSortColumn == NetworkSortColumn.Timestamp;

    public bool IsNetSortProtocol => NetworkSortColumn == NetworkSortColumn.Protocol;

    public bool IsNetSortDestination => NetworkSortColumn == NetworkSortColumn.Destination;

    public bool IsNetSortProcess => NetworkSortColumn == NetworkSortColumn.Process;

    public bool IsNetSortStatus => NetworkSortColumn == NetworkSortColumn.Status;

    public string NetHeaderSeq => FormatSortHeader(Loc.Instance.InspectorColSeq, IsNetSortSeq, NetworkSortDescending);

    public string NetHeaderTime => FormatSortHeader(Loc.Instance.InspectorColTime, IsNetSortTime, NetworkSortDescending);

    public string NetHeaderProtocol => FormatSortHeader(Loc.Instance.InspectorColProtocol, IsNetSortProtocol, NetworkSortDescending);

    public string NetHeaderDestination => FormatSortHeader(Loc.Instance.InspectorColDestination, IsNetSortDestination, NetworkSortDescending);

    public string NetHeaderProcess => FormatSortHeader(Loc.Instance.InspectorColSourceProcess, IsNetSortProcess, NetworkSortDescending);

    public string NetHeaderStatus => FormatSortHeader(Loc.Instance.InspectorColStatus, IsNetSortStatus, NetworkSortDescending);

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

    // ---------- Active Table Pagination ----------

    public int ActivePage => _paginationByTab.TryGetValue(SelectedTab, out TablePaginationState? state)
        ? state.Page
        : 1;

    public int ActiveTotalPages => _paginationByTab.TryGetValue(SelectedTab, out TablePaginationState? state)
        ? state.TotalPages
        : 1;

    public int ActiveTotalCount => _paginationByTab.TryGetValue(SelectedTab, out TablePaginationState? state)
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

            int effectivePageSize = SelectedTab == InspectorTab.ProcessTree ? ProcessTreePageSize : PageSize;
            int start = ((ActivePage - 1) * effectivePageSize) + 1;
            int end = Math.Min(ActivePage * effectivePageSize, total);
            return Loc.FormatApp("Inspector.PageSummaryFormat", start, end, total);
        }
    }

    public string ActivePageIndicatorText => $"{ActivePage} / {ActiveTotalPages}";

    public bool CanGoPreviousPage => ActivePage > 1;

    public bool CanGoNextPage => ActivePage < ActiveTotalPages;

    // ---------- Right-Side 1/3 Detail Drawer ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasDetailDrawer))]
    [NotifyPropertyChangedFor(nameof(CanJumpToSelectedDetailTable))]
    [NotifyPropertyChangedFor(nameof(CanJumpToNonProcessDetailTable))]
    [NotifyPropertyChangedFor(nameof(CanDumpSelectedProcess))]
    [NotifyPropertyChangedFor(nameof(CanExtractSelectedArtifact))]
    public partial InspectorDetailViewModel? SelectedDetail { get; set; }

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
        RebuildOverviewGroups();
        NotifySelectedSandboxRuntimeProperties();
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
            LifecycleMode LifecycleMode)> desired = [];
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
                r.LifecycleMode));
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
                p.LifecycleMode));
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

        IsOverviewMode = false;

        if (ReferenceEquals(SelectedSandbox, match))
        {
            _ = RefreshTelemetryAsync();
        }
        else
        {
            SelectedSandbox = match;
        }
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
            ClearTelemetryViews();
            return;
        }

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetSandboxTelemetrySummary, SandboxId: sandboxId),
            cancellationToken);

        if (_disposed || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (response.Success && response.TelemetrySummary is TelemetrySummaryResponse summary)
        {
            await ApplySummaryAsync(summary, forcePageRefresh: false, cancellationToken);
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

    public void UpdateGraphZoom(double zoomScale)
    {
        GraphZoomScale = Math.Clamp(zoomScale, BehaviorGraphCanvas.MinZoom, BehaviorGraphCanvas.MaxZoom);
    }

    public void RefreshLocalizedText()
    {
        RefreshFilteringLocalizedText();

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

        for (int i = 0; i < ApiCategoryChips.Count; i++)
        {
            ApiCategoryChips[i].RefreshLocalizedText();
        }

        for (int i = 0; i < Sandboxes.Count; i++)
        {
            Sandboxes[i].RefreshLocalizedText();
        }

        NotifySelectedSandboxRuntimeProperties();
        NotifyOverviewEditStateChanged();
        NotifyAllSortHeaders();
        NotifyPaginationChanged();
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
    /// Releases heavy transient telemetry rows, graph nodes, and decoded icon bitmaps when the user
    /// navigates away from the Inspector view while preserving lightweight selection, active tab,
    /// sort order, filter rules, and page numbers for instant reload upon return.
    /// </summary>
    public void ReleaseTransientData()
    {
        if (_disposed)
        {
            return;
        }

        CancelPendingPageQuery();
        CancelPendingSearchDebounce();
        CloseColumnFilterPopover();
        CloseGlobalFilterDialog();
        SelectedDetail = null;
        _selectedDetailSourceRecord = null;
        SelectedGraphNodeId = null;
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
        CancelPendingPageQuery();
        CancelPendingSearchDebounce();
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
            CancelPendingPageQuery();
            CancelPendingSearchDebounce();
            foreach (TablePaginationState state in _paginationByTab.Values)
            {
                state.Page = 1;
            }

            _highlightedRowKey = null;
            _selectedDetailSourceRecord = null;
            SelectedDetail = null;
            SelectedGraphNodeId = null;
            IsMonitoringEnabled = true;
            IsProcessSignalsOnly = false;
            IsApiFlaggedOnly = false;
            SetActiveApiCategorySilent(InspectorSignalTaxonomy.CategoryAll);
            GraphZoomScale = 1.0;
            GraphLayoutResetVersion++;
            ResetProcessTreeCollapseState();
            CloseColumnFilterPopover();
            CloseGlobalFilterDialog();
            ClearTelemetryViews();
        }

        if (!_suppressSelectionFetch && !IsOverviewMode)
        {
            _ = RefreshTelemetryAsync();
        }
    }

    partial void OnSelectedTabChanged(InspectorTab oldValue, InspectorTab newValue)
    {
        SelectedDetail = null;
        _selectedDetailSourceRecord = null;
        SelectedGraphNodeId = null;
        CloseColumnFilterPopover();
        CloseGlobalFilterDialog();

        if (!_preserveHighlightOnTabChange)
        {
            _highlightedRowKey = null;
        }

        UpdateRowSelectionFlags();
        SyncActiveTabFilterState();

        if (newValue == InspectorTab.Graph)
        {
            if (_graphDirty)
            {
                RebuildGraphModel();
                _graphDirty = false;
            }
        }
        else if (!_suppressTabSwitchQuery)
        {
            _activePageQueryTask = LoadActivePageAsync();
        }
    }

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

        ResetPageForTab(InspectorTab.ProcessTree);
        ScheduleDebouncedPageQuery(InspectorTab.ProcessTree);
    }

    partial void OnArtifactSearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(InspectorTab.Artifacts);
        ScheduleDebouncedPageQuery(InspectorTab.Artifacts);
    }

    partial void OnFileSearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(InspectorTab.Files);
        ScheduleDebouncedPageQuery(InspectorTab.Files);
    }

    partial void OnRegistrySearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(InspectorTab.Registry);
        ScheduleDebouncedPageQuery(InspectorTab.Registry);
    }

    partial void OnNetworkSearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(InspectorTab.Network);
        ScheduleDebouncedPageQuery(InspectorTab.Network);
    }

    partial void OnApiSearchTextChanged(string value)
    {
        if (_suppressTableQuery)
        {
            return;
        }

        ResetPageForTab(InspectorTab.Api);
        ScheduleDebouncedPageQuery(InspectorTab.Api);
    }

    // ---------- Tab Commands ----------

    [RelayCommand]
    private void SelectTabGraph() => SelectedTab = InspectorTab.Graph;

    [RelayCommand]
    private void SelectTabProcessTree() => SelectedTab = InspectorTab.ProcessTree;

    [RelayCommand]
    private void SelectTabArtifacts() => SelectedTab = InspectorTab.Artifacts;

    [RelayCommand]
    private void SelectTabFiles() => SelectedTab = InspectorTab.Files;

    [RelayCommand]
    private void SelectTabRegistry() => SelectedTab = InspectorTab.Registry;

    [RelayCommand]
    private void SelectTabNetwork() => SelectedTab = InspectorTab.Network;

    [RelayCommand]
    private void SelectTabApi() => SelectedTab = InspectorTab.Api;

    [RelayCommand]
    private void SelectApiCategoryChip(InspectorApiCategoryChip? chip)
    {
        if (chip is null)
        {
            return;
        }

        // Remove any Category conditions from FilterGroup so toolbar chip and FilterGroup
        // never combine into contradictory AND predicates (preserving Pid/Api/Caller filters).
        if (_tabFilterStates.TryGetValue(InspectorTab.Api, out TabFilterState? apiFilterState)
            && apiFilterState.Conditions.RemoveAll(
                static c => string.Equals(c.Field, "Category", StringComparison.OrdinalIgnoreCase)) > 0)
        {
            SyncActiveTabFilterState();
        }

        SetActiveApiCategorySilent(chip.Key);
        ResetPageForTab(InspectorTab.Api);
        if (SelectedTab == InspectorTab.Api)
        {
            _activePageQueryTask = LoadTabPageAsync(InspectorTab.Api);
        }
    }

    [RelayCommand]
    private void ToggleApiFlaggedOnly()
    {
        IsApiFlaggedOnly = !IsApiFlaggedOnly;
        ResetPageForTab(InspectorTab.Api);
        if (SelectedTab == InspectorTab.Api)
        {
            _activePageQueryTask = LoadTabPageAsync(InspectorTab.Api);
        }
    }

    [RelayCommand]
    private void ToggleProcessSignalsOnly()
    {
        IsProcessSignalsOnly = !IsProcessSignalsOnly;
        ResetPageForTab(InspectorTab.ProcessTree);
        NotifyProcessTreeControlsChanged();
        if (SelectedTab == InspectorTab.ProcessTree)
        {
            _activePageQueryTask = LoadTabPageAsync(InspectorTab.ProcessTree);
        }
    }

    [RelayCommand]
    private void ViewTamperEventsFromBanner()
    {
        CancelPendingSearchDebounce();
        _suppressTableQuery = true;
        try
        {
            ClearTabFilterStateSilent(InspectorTab.Api);
            ApiSearchText = string.Empty;
            SetActiveApiCategorySilent(InspectorSignalTaxonomy.CategorySystem);
            IsApiFlaggedOnly = true;
            ResetPageForTab(InspectorTab.Api);
        }
        finally
        {
            _suppressTableQuery = false;
        }

        if (SelectedTab == InspectorTab.Api)
        {
            SyncActiveTabFilterState();
            _activePageQueryTask = LoadTabPageAsync(InspectorTab.Api);
        }
        else
        {
            SelectedTab = InspectorTab.Api;
        }
    }

    [RelayCommand]
    private void ViewSelectedProcessApiCalls()
    {
        if (SelectedDetail?.TargetProcessId is not int pid || pid <= 0)
        {
            return;
        }

        NavigateToApiTabForProcess(pid, searchText: null);
    }

    [RelayCommand]
    private void JumpToSignalApi(InspectorDetailSignalItem? item)
    {
        if (item is null)
        {
            return;
        }

        int pid = item.Signal.ProcessId > 0
            ? item.Signal.ProcessId
            : (SelectedDetail?.TargetProcessId ?? 0);
        string? searchHint = InspectorSignalTaxonomy.ResolvePreferredApiSearchForSignal(item.Signal);
        NavigateToApiTabForProcess(pid, searchHint);
    }

    [RelayCommand]
    private void LocateArtifactTriggeringApi()
    {
        if (SelectedDetail?.TargetProcessId is not int pid || pid <= 0)
        {
            return;
        }

        NavigateToApiTabForProcess(pid, searchText: null);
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
            ClearTabFilterStateSilent(InspectorTab.ProcessTree);
            ProcessSearchText = string.Empty;
            IsProcessSignalsOnly = false;
            ResetPageForTab(InspectorTab.ProcessTree);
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
            _suppressTabSwitchQuery = true;
            try
            {
                if (SelectedTab == InspectorTab.ProcessTree)
                {
                    SyncActiveTabFilterState();
                }
                else
                {
                    SelectedTab = InspectorTab.ProcessTree;
                }
            }
            finally
            {
                _preserveHighlightOnTabChange = false;
                _suppressTabSwitchQuery = false;
            }

            Task queryTask = QueryPageCoreAsync(
                sandboxId,
                InspectorTab.ProcessTree,
                pageOverride: 1,
                locateItemKey: locateKey,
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
        if (targetProc is not null)
        {
            OpenProcessDetail(targetProc, setGraphSelection: true);
        }
    }

    private void NavigateToApiTabForProcess(int pid, string? searchText)
    {
        CancelPendingSearchDebounce();
        _suppressTableQuery = true;
        try
        {
            SetActiveApiCategorySilent(InspectorSignalTaxonomy.CategoryAll);
            IsApiFlaggedOnly = false;
            ApiSearchText = searchText ?? string.Empty;
            ResetPageForTab(InspectorTab.Api);

            if (pid > 0)
            {
                SetTabFilterGroupSilent(
                    InspectorTab.Api,
                    new TelemetryFilterGroup(
                        TelemetryFilterLogic.And,
                        [new TelemetryFilterCondition("Pid", TelemetryFilterOperator.Equals, pid.ToString(CultureInfo.InvariantCulture))]));
            }
            else
            {
                ClearTabFilterStateSilent(InspectorTab.Api);
            }
        }
        finally
        {
            _suppressTableQuery = false;
        }

        if (SelectedTab == InspectorTab.Api)
        {
            SyncActiveTabFilterState();
            _activePageQueryTask = LoadTabPageAsync(InspectorTab.Api);
        }
        else
        {
            SelectedTab = InspectorTab.Api;
        }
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

    public InspectorTableColumnWidths? GetColumnWidths(InspectorTab tab)
    {
        return tab switch
        {
            InspectorTab.ProcessTree => ProcessColumns,
            InspectorTab.Artifacts => ArtifactColumns,
            InspectorTab.Files => FileColumns,
            InspectorTab.Registry => RegistryColumns,
            InspectorTab.Network => NetworkColumns,
            InspectorTab.Api => ApiColumns,
            _ => null,
        };
    }

    public void AutoFitTableColumns(InspectorTab tab, double viewportWidth)
    {
        GetColumnWidths(tab)?.AutoFit(viewportWidth);
    }

    public void ResizeTableColumn(InspectorTab tab, int columnIndex, double delta)
    {
        GetColumnWidths(tab)?.ResizeColumn(columnIndex, delta);
    }

    public void ResetTableColumns(InspectorTab tab)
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

        InspectorTab? targetTab = detail.Kind switch
        {
            BehaviorGraphNodeKind.Process => InspectorTab.ProcessTree,
            BehaviorGraphNodeKind.File => InspectorTab.Files,
            BehaviorGraphNodeKind.Registry => InspectorTab.Registry,
            BehaviorGraphNodeKind.Network => InspectorTab.Network,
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
            ResetPageForTab(targetTab.Value);
            switch (targetTab.Value)
            {
                case InspectorTab.ProcessTree:
                    ProcessSearchText = string.Empty;
                    IsProcessSignalsOnly = false;
                    break;

                case InspectorTab.Files:
                    FileSearchText = string.Empty;
                    break;

                case InspectorTab.Registry:
                    RegistrySearchText = string.Empty;
                    break;

                case InspectorTab.Network:
                    NetworkSearchText = string.Empty;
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
            _suppressTabSwitchQuery = true;
            try
            {
                if (SelectedTab == targetTab.Value)
                {
                    SelectedDetail = null;
                    _selectedDetailSourceRecord = null;
                    SelectedGraphNodeId = null;
                    SyncActiveTabFilterState();
                }
                else
                {
                    SelectedTab = targetTab.Value;
                }
            }
            finally
            {
                _preserveHighlightOnTabChange = false;
                _suppressTabSwitchQuery = false;
            }

            Task queryTask = QueryPageCoreAsync(
                sandboxId,
                targetTab.Value,
                pageOverride: 1,
                locateItemKey: locateKey,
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

    // ---------- Column Sort Commands ----------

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

        ResetPageForTab(InspectorTab.ProcessTree);
        NotifyProcessSortHeaders();
        _activePageQueryTask = LoadTabPageAsync(InspectorTab.ProcessTree);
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

        ResetPageForTab(InspectorTab.Artifacts);
        _activePageQueryTask = LoadTabPageAsync(InspectorTab.Artifacts);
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

        ResetPageForTab(InspectorTab.Files);
        _activePageQueryTask = LoadTabPageAsync(InspectorTab.Files);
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

        ResetPageForTab(InspectorTab.Registry);
        _activePageQueryTask = LoadTabPageAsync(InspectorTab.Registry);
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

        ResetPageForTab(InspectorTab.Network);
        _activePageQueryTask = LoadTabPageAsync(InspectorTab.Network);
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

        ResetPageForTab(InspectorTab.Api);
        _activePageQueryTask = LoadTabPageAsync(InspectorTab.Api);
    }

    // ---------- Pagination Commands ----------

    [RelayCommand]
    private void PreviousPage()
    {
        if (_paginationByTab.TryGetValue(SelectedTab, out TablePaginationState? state)
            && state.Page > 1)
        {
            state.Page--;
            _activePageQueryTask = LoadTabPageAsync(SelectedTab);
        }
    }

    [RelayCommand]
    private void NextPage()
    {
        if (_paginationByTab.TryGetValue(SelectedTab, out TablePaginationState? state)
            && state.Page < state.TotalPages)
        {
            state.Page++;
            _activePageQueryTask = LoadTabPageAsync(SelectedTab);
        }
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

        _highlightedRowKey = $"file:{row.Sequence}";
        OpenFileDetail(row.Record, setGraphSelection: false);
    }

    [RelayCommand]
    private void SelectRegistryRow(InspectorRegistryRow? row)
    {
        if (row is null)
        {
            return;
        }

        _highlightedRowKey = $"reg:{row.Sequence}";
        OpenRegistryDetail(row.Record, setGraphSelection: false);
    }

    [RelayCommand]
    private void SelectNetworkRow(InspectorNetworkRow? row)
    {
        if (row is null)
        {
            return;
        }

        _highlightedRowKey = $"net:{row.Sequence}";
        OpenNetworkDetail(row.Record, setGraphSelection: false);
    }

    [RelayCommand]
    private void SelectApiRow(InspectorApiRow? row)
    {
        if (row is null)
        {
            return;
        }

        _highlightedRowKey = $"api:{row.Sequence}";
        OpenApiDetail(row.Record);
    }

    [RelayCommand]
    private void CloseDetailDrawer()
    {
        SelectedDetail = null;
        _selectedDetailSourceRecord = null;
        SelectedGraphNodeId = null;
        _highlightedRowKey = null;
        UpdateRowSelectionFlags();
    }

    [RelayCommand]
    private async Task CopySelectedDetailAsync()
    {
        if (SelectedDetail is null)
        {
            return;
        }

        string text = SelectedDetail.FormatForClipboard();
        if (string.IsNullOrWhiteSpace(text))
        {
            return;
        }

        if (CopyTextToClipboardAsync is not null)
        {
            await CopyTextToClipboardAsync(text);
        }

        _showToast(SelectedDetail.HeaderTitle, Loc.Instance.InspectorDetailCopiedToast, false);
    }

    // ---------- Top-Bar & Drawer Forensic Action Commands ----------

    [RelayCommand]
    private async Task RefreshTelemetryActionAsync()
    {
        _loadedPageTab = null;
        await RefreshTelemetryAsync();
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
                _loadedPageTab = null;
                if (response.TelemetrySummary is TelemetrySummaryResponse updatedSummary)
                {
                    await ApplySummaryAsync(updatedSummary, forcePageRefresh: true, CancellationToken.None);
                }
                else
                {
                    await RefreshTelemetryAsync();
                }
            }

            _showToast(
                Loc.Instance.InspectorOfflineScan,
                Loc.FormatApp("Inspector.OfflineScanCompletedToast", sandboxName),
                false);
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

            _showToast(
                Loc.Instance.InspectorExportArtifactsTitle,
                Loc.FormatApp("Inspector.ExportSavedFormat", savedPath),
                false);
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

            _showToast(
                Loc.Instance.InspectorExportArtifactsTitle,
                Loc.FormatApp("Inspector.ExportSavedFormat", savedPath),
                false);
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
            || left.IsRunning != right.IsRunning
            || left.IsArchived != right.IsArchived
            || left.HasDisk != right.HasDisk
            || left.AgentHealth != right.AgentHealth
            || left.IsMonitoringEnabled != right.IsMonitoringEnabled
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

    private async Task ApplySummaryAsync(
        TelemetrySummaryResponse summary,
        bool forcePageRefresh,
        CancellationToken cancellationToken)
    {
        bool sameSummary = AreSummariesEquivalent(_summary, summary);
        bool activeTableAlreadyLoaded = SelectedTab == InspectorTab.Graph
            || (!forcePageRefresh
                && sameSummary
                && _loadedPageTab == SelectedTab
                && string.Equals(_loadedPageSandboxId, summary.SandboxId, StringComparison.OrdinalIgnoreCase)
                && _loadedPageSequence == summary.LastSequence);

        if (sameSummary && activeTableAlreadyLoaded)
        {
            return;
        }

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
            NotifySelectedSandboxRuntimeProperties();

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

        if (SelectedTab != InspectorTab.Graph
            && (forcePageRefresh || Volatile.Read(ref _inFlightLocateQueries) == 0))
        {
            Task pageTask = LoadActivePageAsync(isBackgroundRefresh: !forcePageRefresh, cancellationToken);
            _activePageQueryTask = pageTask;
            await pageTask;
        }
    }

    private void ClearTelemetryViews()
    {
        _summary = null;
        _loadedPageSandboxId = null;
        _loadedPageTab = null;
        _loadedPageSequence = -1;
        _graphDirty = false;
        _processImagePathsByPid.Clear();
        ClearRawProcessPageCache();

        RunOnUiThread(() =>
        {
            HasExtractableFiles = false;
            GraphModel = BehaviorGraphModel.Empty;
            PagedProcesses.Clear();
            PagedArtifacts.Clear();
            PagedFiles.Clear();
            PagedRegistry.Clear();
            PagedNetwork.Clear();
            PagedApiEvents.Clear();
            foreach (TablePaginationState state in _paginationByTab.Values)
            {
                state.TotalCount = 0;
                state.TotalPages = 1;
            }

            NotifyTableEmptinessChanged();
            NotifyPaginationChanged();
            NotifyProcessTreeControlsChanged();
            NotifySelectedSandboxRuntimeProperties();
        });
    }

    private void ScheduleDebouncedPageQuery(InspectorTab tab)
    {
        if (SelectedTab != tab || _disposed)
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

    private async Task RunDebouncedPageQueryAsync(InspectorTab tab, CancellationTokenSource cts)
    {
        try
        {
            await Task.Delay(SearchDebounceDelay, cts.Token);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (_disposed || cts.IsCancellationRequested || SelectedTab != tab)
        {
            return;
        }

        await LoadTabPageAsync(tab);
    }

    private Task LoadActivePageAsync(bool isBackgroundRefresh = false, CancellationToken cancellationToken = default)
    {
        return LoadTabPageAsync(SelectedTab, isBackgroundRefresh, cancellationToken);
    }

    private Task LoadTabPageAsync(
        InspectorTab tab,
        bool isBackgroundRefresh = false,
        CancellationToken cancellationToken = default)
    {
        string? sandboxId = SelectedSandbox?.SandboxId;
        if (_disposed || tab == InspectorTab.Graph || string.IsNullOrWhiteSpace(sandboxId))
        {
            return Task.CompletedTask;
        }

        return QueryPageCoreAsync(
            sandboxId,
            tab,
            pageOverride: null,
            locateItemKey: null,
            isBackgroundRefresh: isBackgroundRefresh,
            cancellationToken);
    }

    private async Task QueryPageCoreAsync(
        string sandboxId,
        InspectorTab tab,
        int? pageOverride,
        string? locateItemKey,
        bool isBackgroundRefresh,
        CancellationToken externalToken)
    {
        if (_disposed
            || tab == InspectorTab.Graph
            || (isBackgroundRefresh && Volatile.Read(ref _inFlightLocateQueries) > 0))
        {
            return;
        }

        var linkedCts = externalToken.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(externalToken)
            : new CancellationTokenSource();
        ReplacePendingPageQueryCts(linkedCts);
        CancellationToken ct = linkedCts.Token;

        TelemetryPageQueryRequest query = BuildPageQueryRequest(sandboxId, tab, pageOverride, locateItemKey);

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
            || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
            || SelectedTab != tab)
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

        RunOnUiThread(() =>
        {
            if (_disposed
                || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
                || SelectedTab != tab)
            {
                return;
            }

            MergeProcessImagePaths(page.ProcessImagePathsByPid, page.Processes);
            int? scrollIndex = ApplyPageResponseOnUiThread(tab, page, locateItemKey);

            if (!string.IsNullOrWhiteSpace(locateItemKey) && scrollIndex is int rowIdx)
            {
                ScrollToTableRowRequested?.Invoke(tab, rowIdx);
            }
        });
    }

    private TelemetryPageQueryRequest BuildPageQueryRequest(
        string sandboxId,
        InspectorTab tab,
        int? pageOverride,
        string? locateItemKey)
    {
        TelemetryFilterGroup? filterGroup = GetTabFilterGroup(tab);
        int requestedPage = Math.Max(
            1,
            pageOverride ?? (_paginationByTab.TryGetValue(tab, out TablePaginationState? pagination) ? pagination.Page : 1));

        return tab switch
        {
            InspectorTab.ProcessTree => new TelemetryPageQueryRequest(
                SandboxId: sandboxId,
                Tab: TelemetryPageTab.ProcessTree,
                Page: requestedPage,
                PageSize: ProcessTreePageSize,
                SearchText: ProcessSearchText.Trim(),
                FilterKey: IsProcessSignalsOnly ? "WithSignals" : "All",
                SortColumn: _processExplicitSort ? ProcessSortColumn.ToString() : null,
                SortDescending: ProcessSortDescending,
                LocateItemKey: locateItemKey,
                IncludeIcons: true,
                FilterGroup: filterGroup),

            InspectorTab.Artifacts => new TelemetryPageQueryRequest(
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

            InspectorTab.Files => new TelemetryPageQueryRequest(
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
                FilterGroup: filterGroup),

            InspectorTab.Registry => new TelemetryPageQueryRequest(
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
                FilterGroup: filterGroup),

            InspectorTab.Network => new TelemetryPageQueryRequest(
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
                FilterGroup: filterGroup),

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
                IncludeIcons: true,
                FilterGroup: filterGroup),
        };
    }

    private string BuildApiFilterKey()
    {
        bool hasCategory = !string.IsNullOrWhiteSpace(ActiveApiCategoryKey)
            && !string.Equals(ActiveApiCategoryKey, InspectorSignalTaxonomy.CategoryAll, StringComparison.OrdinalIgnoreCase);

        if (IsApiFlaggedOnly)
        {
            return hasCategory ? $"Flagged:{ActiveApiCategoryKey}" : "Flagged";
        }

        return hasCategory ? ActiveApiCategoryKey : "All";
    }

    private int? ApplyPageResponseOnUiThread(
        InspectorTab tab,
        TelemetryPageResponse page,
        string? locateItemKey)
    {
        string? activeSelectionKey = SelectedDetail?.ItemKey ?? _highlightedRowKey;
        int safeTotalPages = Math.Max(1, page.TotalPages);
        int safePage = Math.Clamp(page.Page, 1, safeTotalPages);
        int? locatedRowIndex = page.LocatedRowIndexOnPage;
        if (_paginationByTab.TryGetValue(tab, out TablePaginationState? pagination))
        {
            pagination.TotalCount = page.TotalCount;
            pagination.TotalPages = safeTotalPages;
            pagination.Page = safePage;
        }

        switch (tab)
        {
            case InspectorTab.ProcessTree:
            {
                locatedRowIndex = ApplyProcessTreePage(page.Processes ?? [], activeSelectionKey, locateItemKey)
                    ?? locatedRowIndex;
                if (locatedRowIndex is int resolvedIdx && resolvedIdx >= 0 && resolvedIdx < PagedProcesses.Count)
                {
                    _highlightedRowKey = PagedProcesses[resolvedIdx].NodeKey;
                    PagedProcesses[resolvedIdx].IsSelected = true;
                }

                break;
            }

            case InspectorTab.Artifacts:
            {
                PagedArtifacts.Clear();
                IReadOnlyList<TelemetryArtifactRecord> items = page.Artifacts ?? [];
                for (int i = 0; i < items.Count; i++)
                {
                    TelemetryArtifactRecord artifact = items[i];
                    var row = new InspectorArtifactRow(artifact, sandboxHasDisk: IsSelectedHasDisk)
                    {
                        IsSelected = string.Equals(artifact.ItemKey, activeSelectionKey, StringComparison.Ordinal),
                        RuntimeUnavailableTooltip = ExtractSingleArtifactTooltip,
                    };
                    PagedArtifacts.Add(row);
                }

                if (SelectedDetail is not null
                    && SelectedDetail.ItemKey.StartsWith("artifact:", StringComparison.Ordinal)
                    && !PagedArtifacts.Any(r => string.Equals(r.ItemKey, SelectedDetail.ItemKey, StringComparison.Ordinal)))
                {
                    SelectedDetail = null;
                    _selectedDetailSourceRecord = null;
                    _highlightedRowKey = null;
                }

                OnPropertyChanged(nameof(HasPagedArtifacts));
                OnPropertyChanged(nameof(HasNoPagedArtifacts));
                break;
            }

            case InspectorTab.Files:
            {
                PagedFiles.Clear();
                IReadOnlyList<TelemetryFileEvent> items = page.Files ?? [];
                for (int i = 0; i < items.Count; i++)
                {
                    TelemetryFileEvent ev = items[i];
                    var row = new InspectorFileRow(ev)
                    {
                        IsSelected = string.Equals($"file:{ev.Sequence}", activeSelectionKey, StringComparison.Ordinal),
                    };
                    PagedFiles.Add(row);
                }

                OnPropertyChanged(nameof(HasPagedFiles));
                OnPropertyChanged(nameof(HasNoPagedFiles));
                break;
            }

            case InspectorTab.Registry:
            {
                PagedRegistry.Clear();
                IReadOnlyList<TelemetryRegistryEvent> items = page.Registry ?? [];
                for (int i = 0; i < items.Count; i++)
                {
                    TelemetryRegistryEvent ev = items[i];
                    var row = new InspectorRegistryRow(ev)
                    {
                        IsSelected = string.Equals($"reg:{ev.Sequence}", activeSelectionKey, StringComparison.Ordinal),
                    };
                    PagedRegistry.Add(row);
                }

                OnPropertyChanged(nameof(HasPagedRegistry));
                OnPropertyChanged(nameof(HasNoPagedRegistry));
                break;
            }

            case InspectorTab.Network:
            {
                PagedNetwork.Clear();
                IReadOnlyList<TelemetryNetworkEvent> items = page.Network ?? [];
                for (int i = 0; i < items.Count; i++)
                {
                    TelemetryNetworkEvent ev = items[i];
                    var row = new InspectorNetworkRow(ev)
                    {
                        IsSelected = string.Equals($"net:{ev.Sequence}", activeSelectionKey, StringComparison.Ordinal),
                    };
                    PagedNetwork.Add(row);
                }

                OnPropertyChanged(nameof(HasPagedNetwork));
                OnPropertyChanged(nameof(HasNoPagedNetwork));
                break;
            }

            case InspectorTab.Api:
            {
                PagedApiEvents.Clear();
                IReadOnlyList<TelemetryApiEvent> items = page.ApiEvents ?? [];
                for (int i = 0; i < items.Count; i++)
                {
                    TelemetryApiEvent ev = items[i];
                    string? procImagePath = ResolveProcessImagePath(ev.ProcessId);
                    Bitmap? icon = _iconCache.TryGet(procImagePath);
                    var row = new InspectorApiRow(ev, icon)
                    {
                        IsSelected = string.Equals($"api:{ev.Sequence}", activeSelectionKey, StringComparison.Ordinal),
                    };
                    PagedApiEvents.Add(row);
                }

                OnPropertyChanged(nameof(HasPagedApiEvents));
                OnPropertyChanged(nameof(HasNoPagedApiEvents));
                break;
            }
        }

        NotifyPaginationChanged();
        return locatedRowIndex;
    }

    private void ResetPageForTab(InspectorTab tab)
    {
        if (_paginationByTab.TryGetValue(tab, out TablePaginationState? state))
        {
            state.Page = 1;
        }
    }

    // ---------- Static Formatting Helpers ----------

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
        OnPropertyChanged(nameof(HasSelectedSandbox));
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
        OnPropertyChanged(nameof(RegHeaderSeq));
        OnPropertyChanged(nameof(RegHeaderTime));
        OnPropertyChanged(nameof(RegHeaderAction));
        OnPropertyChanged(nameof(RegHeaderKey));
        OnPropertyChanged(nameof(RegHeaderProcess));
        OnPropertyChanged(nameof(NetHeaderSeq));
        OnPropertyChanged(nameof(NetHeaderTime));
        OnPropertyChanged(nameof(NetHeaderProtocol));
        OnPropertyChanged(nameof(NetHeaderDestination));
        OnPropertyChanged(nameof(NetHeaderProcess));
        OnPropertyChanged(nameof(NetHeaderStatus));
        OnPropertyChanged(nameof(ApiHeaderTime));
        OnPropertyChanged(nameof(ApiHeaderProcess));
        OnPropertyChanged(nameof(ApiHeaderCategory));
        OnPropertyChanged(nameof(ApiHeaderName));
        OnPropertyChanged(nameof(ApiHeaderArguments));
        OnPropertyChanged(nameof(ApiHeaderResult));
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
