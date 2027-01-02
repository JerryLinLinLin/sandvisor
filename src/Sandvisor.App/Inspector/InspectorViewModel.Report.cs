using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel
{
    private const string BuiltInOfflineModelProfileId = "builtin-offline";
    private static readonly TimeSpan s_reportCooldownTickInterval = TimeSpan.FromSeconds(1);

    private DetectionReportResponse? _reportResponse;
    private string? _loadedReportSandboxId;
    private long _loadedReportRevision = -1;
    private bool _suppressReportModelSync;
    private bool _hasSyncedAiModelsFromSettings;
    private CancellationTokenSource? _reportQueryCts;
    private DispatcherTimer? _reportCooldownTimer;
    private readonly List<InspectorReportFindingRow> _allReportFindings = [];

    public event Action<string?>? ReportAnalysisModelChanged;

    public ObservableCollection<AiModelOptionItem> ReportAnalysisModels { get; } = [];

    public ObservableCollection<string> ReportSummaryParagraphs { get; } = [];

    public ObservableCollection<DetectionReportSectionDto> ReportSections { get; } = [];

    public ObservableCollection<string> ReportRecommendedActions { get; } = [];

    public BulkObservableCollection<InspectorReportFindingRow> FilteredReportFindings { get; } = [];

    public ObservableCollection<InspectorReportPackTabItem> ReportRulePackTabs { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowReportWaitingPersistent))]
    [NotifyPropertyChangedFor(nameof(ShowReportWaitingInterim))]
    [NotifyPropertyChangedFor(nameof(ShowReportReady))]
    [NotifyPropertyChangedFor(nameof(CanTriggerGenerateReport))]
    [NotifyPropertyChangedFor(nameof(ReportGenerateActionText))]
    public partial bool IsGeneratingReport { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanTriggerGenerateReport))]
    [NotifyPropertyChangedFor(nameof(ReportGenerateActionText))]
    public partial int ReportCooldownSeconds { get; set; }

    [ObservableProperty]
    public partial AiModelOptionItem? SelectedReportAnalysisModel { get; set; }

    [ObservableProperty]
    public partial string SelectedReportRulePackId { get; set; } = "all";

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsReportRuleFilterAll))]
    [NotifyPropertyChangedFor(nameof(IsReportRuleFilterSpecific))]
    [NotifyPropertyChangedFor(nameof(IsReportRuleFilterApiHook))]
    [NotifyPropertyChangedFor(nameof(IsReportRuleFilterGeneric))]
    [NotifyPropertyChangedFor(nameof(IsReportRuleFilterCustom))]
    public partial ReportRuleLayerFilter SelectedReportRuleFilter { get; set; }

    public bool HasReportRulePackTabs => ReportRulePackTabs.Count > 1;

    public bool IsReportRuleFilterAll => SelectedReportRuleFilter == ReportRuleLayerFilter.All;

    public bool IsReportRuleFilterSpecific => SelectedReportRuleFilter == ReportRuleLayerFilter.Specific;

    public bool IsReportRuleFilterApiHook => SelectedReportRuleFilter == ReportRuleLayerFilter.ApiHook;

    public bool IsReportRuleFilterGeneric => SelectedReportRuleFilter == ReportRuleLayerFilter.Generic;

    public bool IsReportRuleFilterCustom => SelectedReportRuleFilter == ReportRuleLayerFilter.Custom;

    public bool HasReadyReport => _reportResponse is { HasReport: true, LatestReport: not null };

    public bool ShowReportReady => HasSelectedSandbox && HasReadyReport && !ShowReportSkeleton;

    public bool ShowReportWaitingInterim => HasSelectedSandbox
        && !HasReadyReport
        && !IsReportPending
        && IsSelectedRunning
        && (_reportResponse?.CanGenerateInterim ?? false);

    public bool ShowReportWaitingPersistent => HasSelectedSandbox
        && !HasReadyReport
        && !IsReportPending
        && !ShowReportWaitingInterim;

    public bool CanTriggerGenerateReport => HasSelectedSandbox
        && !IsGeneratingReport
        && ReportCooldownSeconds <= 0
        && (HasReadyReport || !IsSelectedRunning || (_reportResponse?.CanGenerateInterim ?? false));

    public string ReportGenerateActionText => IsGeneratingReport
        ? Loc.Instance.InspectorReportGenerating
        : ReportCooldownSeconds > 0
            ? Loc.FormatApp("Inspector.ReportCooldownFormat", ReportCooldownSeconds)
            : Loc.Instance.InspectorReportGenerateInterimButton;

    public string ReportGeneratedAtText => _reportResponse?.LatestReport is { } rep
        ? rep.GeneratedUtc.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture)
        : string.Empty;

    public bool IsReportInterim => _reportResponse?.LatestReport?.IsInterim ?? false;

    public bool IsReportDeterministicFallback => _reportResponse?.LatestReport?.IsDeterministicFallback ?? false;

    public bool ShowReportStaleOfflineScanBanner => _reportResponse?.LatestReport?.IsStaleAfterOfflineScan ?? false;

    public string ReportModelBadgeText => _reportResponse?.LatestReport is { } rep
        ? (rep.IsDeterministicFallback || string.IsNullOrWhiteSpace(rep.ModelDisplayName)
            ? Loc.Instance.InspectorReportDeterministicFallbackBadge
            : rep.ModelDisplayName)
        : Loc.Instance.SettingsBuiltinDeterministicModel;

    // 4-Column Flat Hairline KPI Strip
    public string ReportKpiScoreValue => _reportResponse?.LatestReport is { } rep
        ? Math.Clamp(rep.FinalSafetyScore, 0, 100).ToString(CultureInfo.InvariantCulture)
        : "—";

    public string ReportKpiVerdictSubLabel => _reportResponse?.LatestReport is { } rep
        ? FormatDetectionVerdict(rep.Verdict)
        : string.Empty;

    public bool IsReportScoreGood => _reportResponse?.LatestReport is { FinalSafetyScore: >= 75 };

    public bool IsReportScoreWarn => _reportResponse?.LatestReport is { FinalSafetyScore: >= 40 and < 75 };

    public bool IsReportScoreDanger => _reportResponse?.LatestReport is { FinalSafetyScore: < 40 };

    public string ReportKpiScoreTooltip => _reportResponse?.LatestReport is { } rep
        ? Loc.FormatApp(
            "Inspector.ReportLowestScoreTooltipFormat",
            Math.Clamp(rep.LowestSafetyScore, 0, 100),
            FormatElapsedMmSs(rep.Kpi.LowestSafetyScoreElapsedSec))
        : Loc.Instance.InspectorReportTitleTip;

    public string ReportKpiFindingsValue => _reportResponse?.LatestReport is { } rep
        ? rep.Kpi.FindingCount.ToString(CultureInfo.InvariantCulture)
        : "0";

    public bool IsReportFindingsDanger => _reportResponse?.LatestReport is { Kpi.HighCriticalFindingCount: > 0 };

    public bool IsReportFindingsWarn => _reportResponse?.LatestReport is { Kpi: { HighCriticalFindingCount: 0, FindingCount: > 0 } };

    public string ReportKpiAttckValue => _reportResponse?.LatestReport is { } rep
        ? rep.Kpi.AttckTechniqueCount.ToString(CultureInfo.InvariantCulture)
        : "0";

    public string ReportKpiArtifactsValue => _reportResponse?.LatestReport is { } rep
        ? rep.Kpi.ArtifactCount.ToString(CultureInfo.InvariantCulture)
        : "0";

    public bool HasReportSections => ReportSections.Count > 0;

    public bool HasReportRecommendedActions => ReportRecommendedActions.Count > 0;

    public bool HasReportFindings => FilteredReportFindings.Count > 0;

    public bool HasAnyReportFindings => _allReportFindings.Count > 0;

    public string FilteredReportFindingsCountText => FilteredReportFindings.Count.ToString(CultureInfo.InvariantCulture);

    public void SyncAiModelOptionsFromSettings(
        UserAiPreferencesDto preferences,
        IReadOnlyList<ModelProfileSummaryDto> profiles)
    {
        ArgumentNullException.ThrowIfNull(preferences);
        ArgumentNullException.ThrowIfNull(profiles);
        if (_disposed)
        {
            return;
        }

        _hasSyncedAiModelsFromSettings = true;

        var desired = new List<AiModelOptionItem>
        {
            new(
                profileId: null,
                customDisplayName: null,
                role: ModelRoleKind.AnalysisLlm,
                isLocalTransport: true),
        };

        for (int i = 0; i < profiles.Count; i++)
        {
            ModelProfileSummaryDto dto = profiles[i];
            if (dto.IsBuiltIn || dto.Protocol == ModelProtocolKind.BuiltinOffline || dto.Role != ModelRoleKind.AnalysisLlm)
            {
                continue;
            }

            bool isLocal = AiModelsModalViewModel.IsLocalEndpoint(dto.BaseUrl, dto.Protocol);
            desired.Add(new AiModelOptionItem(
                profileId: dto.ProfileId,
                customDisplayName: dto.DisplayName,
                role: dto.Role,
                isLocalTransport: isLocal,
                endpointUrl: dto.BaseUrl));
        }

        RunOnUiThread(() =>
        {
            if (_disposed)
            {
                return;
            }

            _suppressReportModelSync = true;
            try
            {
                ReconcileReportModelOptionsInPlace(ReportAnalysisModels, desired);
                SelectedReportAnalysisModel = FindReportModelOption(preferences.ActiveAnalysisModelProfileId);
            }
            finally
            {
                _suppressReportModelSync = false;
            }
        });
    }

    private void InitializeReportModelDefaults()
    {
        _suppressReportModelSync = true;
        try
        {
            var builtin = new AiModelOptionItem(
                profileId: null,
                customDisplayName: null,
                role: ModelRoleKind.AnalysisLlm,
                isLocalTransport: true);
            ReportAnalysisModels.Add(builtin);
            SelectedReportAnalysisModel = builtin;
        }
        finally
        {
            _suppressReportModelSync = false;
        }
    }

    partial void OnReportCooldownSecondsChanged(int value)
    {
        if (value > 0 && !_disposed)
        {
            EnsureReportCooldownTimerRunning();
        }
        else
        {
            StopReportCooldownTimer();
        }
    }

    partial void OnSelectedReportAnalysisModelChanged(AiModelOptionItem? value)
    {
        if (_suppressReportModelSync || value is null || _disposed)
        {
            return;
        }

        ReportAnalysisModelChanged?.Invoke(value.ProfileId);
    }

    partial void OnSelectedReportRulePackIdChanged(string value)
    {
        for (int i = 0; i < ReportRulePackTabs.Count; i++)
        {
            ReportRulePackTabs[i].IsActive = string.Equals(ReportRulePackTabs[i].PackId, value, StringComparison.OrdinalIgnoreCase);
        }

        ApplyReportRuleFilter();
    }

    partial void OnSelectedReportRuleFilterChanged(ReportRuleLayerFilter value)
    {
        string mappedPack = value switch
        {
            ReportRuleLayerFilter.Specific => "kill-chains",
            ReportRuleLayerFilter.ApiHook => "api-hooks",
            ReportRuleLayerFilter.Generic => "windows-baseline",
            ReportRuleLayerFilter.Custom => "custom",
            _ => "all",
        };
        if (!string.Equals(SelectedReportRulePackId, mappedPack, StringComparison.OrdinalIgnoreCase))
        {
            SelectedReportRulePackId = mappedPack;
        }
        else
        {
            ApplyReportRuleFilter();
        }
    }

    [RelayCommand]
    private void SelectReportRulePack(string? packId)
    {
        SelectedReportRulePackId = string.IsNullOrWhiteSpace(packId) ? "all" : packId.Trim().ToLowerInvariant();
    }

    [RelayCommand]
    private void SetReportRuleFilter(string? filterName)
    {
        if (string.IsNullOrWhiteSpace(filterName))
        {
            SelectedReportRulePackId = "all";
            return;
        }

        string trimmed = filterName.Trim();
        if (string.Equals(trimmed, "All", StringComparison.OrdinalIgnoreCase))
        {
            SelectedReportRulePackId = "all";
            SelectedReportRuleFilter = ReportRuleLayerFilter.All;
            return;
        }

        if (trimmed.Contains('-', StringComparison.Ordinal)
            || string.Equals(trimmed, "custom", StringComparison.OrdinalIgnoreCase))
        {
            SelectedReportRulePackId = trimmed.ToLowerInvariant();
            return;
        }

        if (Enum.TryParse(trimmed, ignoreCase: true, out ReportRuleLayerFilter parsed))
        {
            SelectedReportRuleFilter = parsed;
        }
    }

    [RelayCommand]
    private void ViewLiveAnalysisFromReport()
    {
        SelectedTab = InspectorTab.Analysis;
    }

    [RelayCommand]
    private void OpenAiModelsFromReport()
    {
        if (_openAiModelsModal is not null)
        {
            _openAiModelsModal(ModelRoleKind.AnalysisLlm);
            return;
        }

        _openSettings?.Invoke();
    }

    [RelayCommand]
    private async Task GenerateReportAsync()
    {
        string? sandboxId = SelectedSandbox?.SandboxId;
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId) || !CanTriggerGenerateReport)
        {
            return;
        }

        long sessionGen = Volatile.Read(ref _sessionGeneration);
        long? gateToken = !HasReadyReport ? _reportSkeletonGate.BeginLoad() : null;
        bool handedOffToUiEnd = false;
        IsGeneratingReport = true;
        try
        {
            string? selectedModelProfileId = SelectedReportAnalysisModel is null
                ? null
                : SelectedReportAnalysisModel.IsBuiltIn
                    ? BuiltInOfflineModelProfileId
                    : SelectedReportAnalysisModel.ProfileId;

            var req = new DetectionReportRequest(
                SandboxId: sandboxId,
                ForceRefresh: true,
                LanguageCode: SandvisorLocalizer.EffectiveLanguage,
                ModelProfileId: selectedModelProfileId);

            IpcResponse response = await _backend.GenerateReportAsync(req);

            if (_disposed
                || sessionGen != Volatile.Read(ref _sessionGeneration)
                || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (!response.Success)
            {
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (response.DetectionReport is DetectionReportResponse report)
            {
                await LoadAnalysisAsync(forceRefresh: true, isBackgroundPrefetch: true);
                if (_disposed
                    || sessionGen != Volatile.Read(ref _sessionGeneration)
                    || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }

                _loadedReportSandboxId = sandboxId;
                _loadedReportRevision = report.ReportRevision;
                handedOffToUiEnd = true;
                RunOnUiThread(() =>
                {
                    if (_disposed
                        || sessionGen != Volatile.Read(ref _sessionGeneration)
                        || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                    {
                        if (gateToken is long staleToken)
                        {
                            _reportSkeletonGate.EndLoad(staleToken, allowMinHold: false);
                        }

                        return;
                    }

                    ApplyReportResponse(report);
                    if (gateToken is long t)
                    {
                        _reportSkeletonGate.EndLoad(t, allowMinHold: true);
                    }
                });
            }
            else
            {
                await LoadReportAsync(forceRefresh: true);
            }
        }
        finally
        {
            if (!_disposed
                && sessionGen == Volatile.Read(ref _sessionGeneration)
                && string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                RunOnUiThread(() => IsGeneratingReport = false);
            }

            if (!handedOffToUiEnd && gateToken is long t)
            {
                _reportSkeletonGate.EndLoad(t, allowMinHold: false);
            }
        }
    }

    [RelayCommand]
    private void OpenReportFindingDetail(InspectorReportFindingRow? row)
    {
        if (row is null)
        {
            return;
        }

        OpenFindingDetail(row.Finding);
    }

    private async Task LoadReportAsync(bool forceRefresh = false, CancellationToken externalToken = default)
    {
        string? sandboxId = SelectedSandbox?.SandboxId;
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        if (!_hasSyncedAiModelsFromSettings)
        {
            _ = EnsureReportModelOptionsLoadedAsync(externalToken);
        }

        long expectedRev = _summary?.ReportRevision ?? -1;
        if (!forceRefresh
            && !IsGeneratingReport
            && ReportCooldownSeconds <= 0
            && string.Equals(_loadedReportSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
            && _reportResponse is not null
            && expectedRev >= 0
            && _loadedReportRevision == expectedRev)
        {
            return;
        }

        long sessionGen = Volatile.Read(ref _sessionGeneration);
        CancellationTokenSource linkedCts = externalToken.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(externalToken)
            : new CancellationTokenSource();
        ReplaceReportQueryCts(linkedCts);
        CancellationToken ct = linkedCts.Token;

        bool isCold = _reportResponse is null
            || !string.Equals(_loadedReportSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase);
        long? gateToken = isCold ? _reportSkeletonGate.BeginLoad() : null;
        bool handedOffToUiEnd = false;

        try
        {
            // Ensure findings are loaded alongside the report so Report cards have full evidence.
            Task<IpcResponse> reportTask = _backend.GetDetectionReportAsync(
                new DetectionReportRequest(sandboxId, LanguageCode: SandvisorLocalizer.EffectiveLanguage),
                ct);
            bool analysisStale = _analysisResponse is null
                || !string.Equals(_loadedAnalysisSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
                || (_summary?.AnalysisRevision is >= 0 and var rev && _loadedAnalysisRevision != rev);
            Task? analysisTask = analysisStale
                ? LoadAnalysisAsync(forceRefresh: false, isBackgroundPrefetch: true, externalToken: ct)
                : null;

            if (analysisTask is not null)
            {
                await Task.WhenAll(reportTask, analysisTask);
            }

            IpcResponse response = await reportTask;
            if (_disposed
                || ct.IsCancellationRequested
                || sessionGen != Volatile.Read(ref _sessionGeneration)
                || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (response.Success && response.DetectionReport is DetectionReportResponse report)
            {
                _loadedReportSandboxId = sandboxId;
                _loadedReportRevision = report.ReportRevision;
                handedOffToUiEnd = true;
                RunOnUiThread(() =>
                {
                    if (_disposed
                        || ct.IsCancellationRequested
                        || sessionGen != Volatile.Read(ref _sessionGeneration)
                        || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
                    {
                        if (gateToken is long staleToken)
                        {
                            _reportSkeletonGate.EndLoad(staleToken, allowMinHold: false);
                        }

                        return;
                    }

                    ApplyReportResponse(report);
                    if (gateToken is long t)
                    {
                        _reportSkeletonGate.EndLoad(t, allowMinHold: true);
                    }
                });
            }
            else if (!response.Success)
            {
                AppDiagnostics.Debug("Inspector", $"GetDetectionReport failed for '{sandboxId}': {response.ErrorMessage}");
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Inspector", $"Failed to load detection report for '{sandboxId}': {ex.Message}");
        }
        finally
        {
            if (!handedOffToUiEnd && gateToken is long t)
            {
                _reportSkeletonGate.EndLoad(t, allowMinHold: false);
            }
        }
    }

    private async Task EnsureReportModelOptionsLoadedAsync(CancellationToken cancellationToken)
    {
        try
        {
            Task<IpcResponse> profilesTask = _backend.ListModelProfilesAsync(cancellationToken);
            Task<IpcResponse> prefsTask = _backend.GetUserAiPreferencesAsync(cancellationToken);
            await Task.WhenAll(profilesTask, prefsTask);

            if (_disposed)
            {
                return;
            }

            IReadOnlyList<ModelProfileSummaryDto> profiles = profilesTask.Result.Success
                && profilesTask.Result.ModelProfiles?.Profiles is not null
                    ? profilesTask.Result.ModelProfiles.Profiles
                    : [];
            UserAiPreferencesDto prefs = prefsTask.Result.Success && prefsTask.Result.UserAiPreferences is not null
                ? prefsTask.Result.UserAiPreferences
                : new UserAiPreferencesDto(null, null, StrictRedaction: false);
            SyncAiModelOptionsFromSettings(prefs, profiles);
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Inspector", $"Failed to load report analysis model options: {ex.Message}");
        }
    }

    private void ApplyReportResponse(DetectionReportResponse report)
    {
        _reportResponse = report;
        IsGeneratingReport = report.IsGenerationInProgress;
        ReportCooldownSeconds = Math.Max(0, report.CooldownRemainingSeconds);

        ReportSummaryParagraphs.Clear();
        ReportSections.Clear();
        ReportRecommendedActions.Clear();
        _allReportFindings.Clear();

        if (report.LatestReport is { } latest)
        {
            bool hasSections = latest.Sections is { Count: > 0 };
            if (hasSections)
            {
                if (!string.IsNullOrWhiteSpace(latest.ExecutiveSummary))
                {
                    ReportSummaryParagraphs.Add(latest.ExecutiveSummary);
                }
                else if (latest.SummaryParagraphs is { Count: > 0 }
                    && !string.IsNullOrWhiteSpace(latest.SummaryParagraphs[0]))
                {
                    ReportSummaryParagraphs.Add(latest.SummaryParagraphs[0]);
                }

                for (int i = 0; i < latest.Sections!.Count; i++)
                {
                    ReportSections.Add(latest.Sections[i]);
                }
            }
            else if (latest.SummaryParagraphs is { Count: > 0 })
            {
                for (int i = 0; i < latest.SummaryParagraphs.Count; i++)
                {
                    if (!string.IsNullOrWhiteSpace(latest.SummaryParagraphs[i]))
                    {
                        ReportSummaryParagraphs.Add(latest.SummaryParagraphs[i]);
                    }
                }
            }
            else if (!string.IsNullOrWhiteSpace(latest.ExecutiveSummary))
            {
                ReportSummaryParagraphs.Add(latest.ExecutiveSummary);
            }

            if (latest.RecommendedActions is not null)
            {
                for (int i = 0; i < latest.RecommendedActions.Count; i++)
                {
                    if (!string.IsNullOrWhiteSpace(latest.RecommendedActions[i]))
                    {
                        ReportRecommendedActions.Add(latest.RecommendedActions[i]);
                    }
                }
            }

            // Build finding cards from cached analysis findings (prioritizing cited findings first).
            PopulateReportFindingsFromAnalysis(latest);
        }

        ApplyReportRuleFilter();
        NotifyReportPropertiesChanged();
    }

    private void RebuildReportFindingsFromAnalysis()
    {
        if (_reportResponse is not { LatestReport: { } latest })
        {
            return;
        }

        _allReportFindings.Clear();
        PopulateReportFindingsFromAnalysis(latest);
        ApplyReportRuleFilter();
    }

    private void PopulateReportFindingsFromAnalysis(DetectionReportDto latest)
    {
        if (_analysisResponse?.Findings is not { Count: > 0 } findings)
        {
            return;
        }

        HashSet<string> cited = latest.CitedFindingIds is { Count: > 0 }
            ? new HashSet<string>(latest.CitedFindingIds, StringComparer.OrdinalIgnoreCase)
            : [];
        var ordered = new List<DetectionFindingDto>(findings);
        ordered.Sort((a, b) =>
        {
            int citeCmp = cited.Contains(b.FindingId).CompareTo(cited.Contains(a.FindingId));
            if (citeCmp != 0)
            {
                return citeCmp;
            }

            int sevCmp = b.Severity.CompareTo(a.Severity);
            return sevCmp != 0 ? sevCmp : b.Occurrences.CompareTo(a.Occurrences);
        });

        for (int i = 0; i < ordered.Count; i++)
        {
            _allReportFindings.Add(new InspectorReportFindingRow(ordered[i]));
        }

        RebuildReportRulePackTabs();
    }

    private void RebuildReportRulePackTabs()
    {
        HashSet<string> activePacks = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < _allReportFindings.Count; i++)
        {
            activePacks.Add(_allReportFindings[i].PackId);
        }

        if (!string.Equals(SelectedReportRulePackId, "all", StringComparison.OrdinalIgnoreCase)
            && !activePacks.Contains(SelectedReportRulePackId))
        {
            SelectedReportRulePackId = "all";
        }

        ReportRulePackTabs.Clear();
        if (activePacks.Count == 0)
        {
            OnPropertyChanged(nameof(HasReportRulePackTabs));
            return;
        }

        ReportRulePackTabs.Add(new InspectorReportPackTabItem(
            packId: "all",
            shortLabelFactory: static () => Loc.Instance.InspectorFilterAll,
            tooltipFactory: static () => Loc.Instance.InspectorFilterAll,
            isActive: string.Equals(SelectedReportRulePackId, "all", StringComparison.OrdinalIgnoreCase)));

        for (int i = 0; i < CanonicalRulePackOrder.Length; i++)
        {
            string packId = CanonicalRulePackOrder[i];
            if (!activePacks.Contains(packId))
            {
                continue;
            }

            string capturedPackId = packId;
            ReportRulePackTabs.Add(new InspectorReportPackTabItem(
                packId: capturedPackId,
                shortLabelFactory: () => FormatRulePackShortLabel(capturedPackId),
                tooltipFactory: () => FormatRulePackTooltip(capturedPackId),
                isActive: string.Equals(SelectedReportRulePackId, capturedPackId, StringComparison.OrdinalIgnoreCase)));
        }

        OnPropertyChanged(nameof(HasReportRulePackTabs));
    }

    private void ApplyReportRuleFilter()
    {
        string activePack = string.IsNullOrWhiteSpace(SelectedReportRulePackId) ? "all" : SelectedReportRulePackId;
        var filtered = new List<InspectorReportFindingRow>(_allReportFindings.Count);
        for (int i = 0; i < _allReportFindings.Count; i++)
        {
            InspectorReportFindingRow item = _allReportFindings[i];
            bool match = string.Equals(activePack, "all", StringComparison.OrdinalIgnoreCase)
                || string.Equals(item.PackId, activePack, StringComparison.OrdinalIgnoreCase);

            if (match)
            {
                filtered.Add(item);
            }
        }

        FilteredReportFindings.ReplaceAll(filtered);
        OnPropertyChanged(nameof(HasReportFindings));
        OnPropertyChanged(nameof(HasAnyReportFindings));
        OnPropertyChanged(nameof(FilteredReportFindingsCountText));
    }

    private void ClearReportState()
    {
        CancelPendingReportQuery();
        _reportSkeletonGate.Reset();
        _reportResponse = null;
        _loadedReportSandboxId = null;
        _loadedReportRevision = -1;
        _allReportFindings.Clear();

        RunOnUiThread(() =>
        {
            StopReportCooldownTimer();
            IsGeneratingReport = false;
            ReportCooldownSeconds = 0;
            SelectedReportRulePackId = "all";
            SelectedReportRuleFilter = ReportRuleLayerFilter.All;
            ReportRulePackTabs.Clear();
            ReportSummaryParagraphs.Clear();
            ReportSections.Clear();
            ReportRecommendedActions.Clear();
            FilteredReportFindings.Clear();
            NotifyReportPropertiesChanged();
        });
    }

    private void EnsureReportCooldownTimerRunning()
    {
        if (_disposed || Application.Current is null)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            if (_disposed || ReportCooldownSeconds <= 0)
            {
                return;
            }

            if (_reportCooldownTimer is null)
            {
                _reportCooldownTimer = new DispatcherTimer
                {
                    Interval = s_reportCooldownTickInterval,
                };
                _reportCooldownTimer.Tick += OnReportCooldownTimerTick;
            }

            if (!_reportCooldownTimer.IsEnabled)
            {
                _reportCooldownTimer.Start();
            }
        });
    }

    private void OnReportCooldownTimerTick(object? sender, EventArgs e)
    {
        if (_disposed)
        {
            StopReportCooldownTimer(detachHandler: true);
            return;
        }

        if (ReportCooldownSeconds > 0)
        {
            ReportCooldownSeconds--;
        }
        else
        {
            StopReportCooldownTimer();
        }
    }

    private void StopReportCooldownTimer(bool detachHandler = false)
    {
        void StopCore()
        {
            if (_reportCooldownTimer is null)
            {
                return;
            }

            _reportCooldownTimer.Stop();
            if (detachHandler)
            {
                _reportCooldownTimer.Tick -= OnReportCooldownTimerTick;
                _reportCooldownTimer = null;
            }
        }

        if (Application.Current is null || Dispatcher.UIThread.CheckAccess())
        {
            StopCore();
        }
        else
        {
            Dispatcher.UIThread.Post(StopCore);
        }
    }

    private void DisposeReportCooldownTimer()
    {
        StopReportCooldownTimer(detachHandler: true);
    }

    private void RefreshReportLocalizedText()
    {
        for (int i = 0; i < ReportAnalysisModels.Count; i++)
        {
            ReportAnalysisModels[i].RefreshLocalizedText();
        }

        for (int i = 0; i < _allReportFindings.Count; i++)
        {
            _allReportFindings[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ReportRulePackTabs.Count; i++)
        {
            ReportRulePackTabs[i].RefreshLocalizedText();
        }

        NotifyReportPropertiesChanged();
    }

    private void NotifyReportPropertiesChanged()
    {
        OnPropertyChanged(nameof(HasReadyReport));
        OnPropertyChanged(nameof(ShowReportReady));
        OnPropertyChanged(nameof(ShowReportSkeleton));
        OnPropertyChanged(nameof(ShowReportWaitingInterim));
        OnPropertyChanged(nameof(ShowReportWaitingPersistent));
        OnPropertyChanged(nameof(CanTriggerGenerateReport));
        OnPropertyChanged(nameof(ReportGenerateActionText));
        OnPropertyChanged(nameof(ReportGeneratedAtText));
        OnPropertyChanged(nameof(IsReportInterim));
        OnPropertyChanged(nameof(IsReportDeterministicFallback));
        OnPropertyChanged(nameof(ShowReportStaleOfflineScanBanner));
        OnPropertyChanged(nameof(ReportModelBadgeText));
        OnPropertyChanged(nameof(ReportKpiScoreValue));
        OnPropertyChanged(nameof(ReportKpiVerdictSubLabel));
        OnPropertyChanged(nameof(IsReportScoreGood));
        OnPropertyChanged(nameof(IsReportScoreWarn));
        OnPropertyChanged(nameof(IsReportScoreDanger));
        OnPropertyChanged(nameof(ReportKpiScoreTooltip));
        OnPropertyChanged(nameof(ReportKpiFindingsValue));
        OnPropertyChanged(nameof(IsReportFindingsDanger));
        OnPropertyChanged(nameof(IsReportFindingsWarn));
        OnPropertyChanged(nameof(ReportKpiAttckValue));
        OnPropertyChanged(nameof(ReportKpiArtifactsValue));
        OnPropertyChanged(nameof(HasReportSections));
        OnPropertyChanged(nameof(HasReportRecommendedActions));
        OnPropertyChanged(nameof(HasReportFindings));
        OnPropertyChanged(nameof(HasAnyReportFindings));
        OnPropertyChanged(nameof(HasReportRulePackTabs));
        OnPropertyChanged(nameof(FilteredReportFindingsCountText));
    }

    private void CancelPendingReportQuery()
    {
        ReplaceReportQueryCts(null);
    }

    private void ReplaceReportQueryCts(CancellationTokenSource? next)
    {
        CancellationTokenSource? prev = Interlocked.Exchange(ref _reportQueryCts, next);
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

    private static void ReconcileReportModelOptionsInPlace(
        ObservableCollection<AiModelOptionItem> target,
        List<AiModelOptionItem> desired)
    {
        for (int i = target.Count - 1; i >= 0; i--)
        {
            if (FindOptionIndex(desired, target[i].ProfileId) < 0)
            {
                target.RemoveAt(i);
            }
        }

        for (int i = 0; i < desired.Count; i++)
        {
            AiModelOptionItem wanted = desired[i];
            int existingIdx = FindOptionIndex(target, wanted.ProfileId);
            if (existingIdx < 0)
            {
                target.Insert(i, wanted);
            }
            else
            {
                AiModelOptionItem existing = target[existingIdx];
                existing.CustomDisplayName = wanted.CustomDisplayName;
                existing.IsLocalTransport = wanted.IsLocalTransport;
                existing.EndpointUrl = wanted.EndpointUrl;
                if (existingIdx != i && i < target.Count)
                {
                    target.Move(existingIdx, i);
                }
            }
        }
    }

    private static int FindOptionIndex(IReadOnlyList<AiModelOptionItem> list, string? profileId)
    {
        for (int i = 0; i < list.Count; i++)
        {
            if (string.Equals(list[i].ProfileId, profileId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private AiModelOptionItem? FindReportModelOption(string? profileId)
    {
        int idx = FindOptionIndex(ReportAnalysisModels, profileId);
        if (idx >= 0)
        {
            return ReportAnalysisModels[idx];
        }

        return ReportAnalysisModels.Count > 0 ? ReportAnalysisModels[0] : null;
    }
}
