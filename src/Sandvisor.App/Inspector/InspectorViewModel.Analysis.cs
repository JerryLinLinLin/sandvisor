using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel
{
    private DetectionAnalysisResponse? _analysisResponse;
    private string? _loadedAnalysisSandboxId;
    private string? _loadedAnalysisLanguage;
    private long _loadedAnalysisRevision = -1;
    private CancellationTokenSource? _analysisQueryCts;
    private readonly Dictionary<string, DetectionFindingDto> _analysisFindingsByRuleId = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DetectionFindingDto> _analysisFindingsById = new(StringComparer.OrdinalIgnoreCase);

    [ObservableProperty]
    public partial IReadOnlyList<InspectorRadarAxisPoint> BenignRadarAxes { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<InspectorRadarAxisPoint> MaliciousRadarAxes { get; set; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ActiveScorePointElapsedText))]
    [NotifyPropertyChangedFor(nameof(ActiveScorePointWallText))]
    [NotifyPropertyChangedFor(nameof(ActiveScorePointDeltaText))]
    [NotifyPropertyChangedFor(nameof(IsActiveScorePointHeavyDrop))]
    [NotifyPropertyChangedFor(nameof(CanStepPreviousScorePoint))]
    [NotifyPropertyChangedFor(nameof(CanStepNextScorePoint))]
    public partial IReadOnlyList<InspectorScorePoint> AnalysisScorePoints { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<InspectorCoverageGap> AnalysisCoverageGaps { get; set; } = [];

    public ObservableCollection<InspectorAnalysisDriverRow> SelectedPointDrivers { get; } = [];

    public ObservableCollection<InspectorAttckHitRow> AnalysisAttckHits { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowAnalysisUnmonitored))]
    [NotifyPropertyChangedFor(nameof(ShowAnalysisWaitingData))]
    [NotifyPropertyChangedFor(nameof(ShowAnalysisLegacyUnscored))]
    [NotifyPropertyChangedFor(nameof(ShowAnalysisActive))]
    public partial bool IsLoadingAnalysis { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(AnalysisScoreDisplayText))]
    public partial int? AnalysisCurrentScore { get; set; }

    [ObservableProperty]
    public partial string AnalysisVerdictLabel { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool AnalysisHasCoverageGap { get; set; }

    [ObservableProperty]
    public partial string AnalysisCoverageGapTooltip { get; set; } = string.Empty;

    [ObservableProperty]
    public partial double AnalysisDurationSeconds { get; set; } = 60.0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ActiveScorePointElapsedText))]
    [NotifyPropertyChangedFor(nameof(ActiveScorePointWallText))]
    [NotifyPropertyChangedFor(nameof(ActiveScorePointDeltaText))]
    [NotifyPropertyChangedFor(nameof(IsActiveScorePointHeavyDrop))]
    [NotifyPropertyChangedFor(nameof(CanStepPreviousScorePoint))]
    [NotifyPropertyChangedFor(nameof(CanStepNextScorePoint))]
    public partial int SelectedScorePointIndex { get; set; }

    [ObservableProperty]
    public partial string ActiveDecisionModelDisplayName { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsDecisionUsingOfflineBaseline { get; set; } = true;

    public bool HasAnalysisAttckHits => AnalysisAttckHits.Count > 0;

    public bool HasNoAnalysisAttckHits => AnalysisAttckHits.Count == 0;

    public bool HasSelectedPointDrivers => SelectedPointDrivers.Count > 0;

    public bool HasNoSelectedPointDrivers => SelectedPointDrivers.Count == 0;

    public string AnalysisScoreDisplayText => AnalysisCurrentScore.HasValue
        ? Math.Clamp(AnalysisCurrentScore.Value, 0, 100).ToString(CultureInfo.InvariantCulture)
        : "—";

    private bool HasAnyRawTelemetryEvents => _summary is not null
        && (_summary.ProcessCount > 0
            || _summary.FileCount > 0
            || _summary.RegistryCount > 0
            || _summary.NetworkCount > 0
            || _summary.ApiCount > 0
            || _summary.SecuritySignalCount > 0
            || _summary.ArtifactCount > 0);

    public bool ShowAnalysisUnmonitored => HasSelectedSandbox && !IsMonitoringEnabled;

    public bool ShowAnalysisLegacyUnscored => HasSelectedSandbox
        && IsMonitoringEnabled
        && ((_analysisResponse is { IsLegacyUnscored: true })
            || (_analysisResponse is not null
                && _analysisResponse.Slices.Count == 0
                && HasAnyRawTelemetryEvents
                && !IsSelectedRunning));

    public bool ShowAnalysisActive => HasSelectedSandbox
        && IsMonitoringEnabled
        && !ShowAnalysisSkeleton
        && !ShowAnalysisLegacyUnscored
        && _analysisResponse is { HasData: true }
        && (_analysisResponse.Slices.Count > 0 || _analysisResponse.CurrentSafetyScore.HasValue);

    public bool ShowAnalysisWaitingData => HasSelectedSandbox
        && IsMonitoringEnabled
        && !IsAnalysisPending
        && !ShowAnalysisLegacyUnscored
        && !ShowAnalysisActive;

    public string ActiveScorePointElapsedText
    {
        get
        {
            if (SelectedScorePointIndex < 0 || SelectedScorePointIndex >= AnalysisScorePoints.Count)
            {
                return "00:00";
            }

            return FormatElapsedMmSs(AnalysisScorePoints[SelectedScorePointIndex].ActiveElapsedSec);
        }
    }

    public string ActiveScorePointWallText
    {
        get
        {
            if (SelectedScorePointIndex < 0 || SelectedScorePointIndex >= AnalysisScorePoints.Count)
            {
                return string.Empty;
            }

            return AnalysisScorePoints[SelectedScorePointIndex].EndUtc.ToLocalTime().ToString("HH:mm:ss", CultureInfo.InvariantCulture);
        }
    }

    public string ActiveScorePointDeltaText
    {
        get
        {
            if (SelectedScorePointIndex < 0 || SelectedScorePointIndex >= AnalysisScorePoints.Count)
            {
                return string.Empty;
            }

            int delta = AnalysisScorePoints[SelectedScorePointIndex].SafetyDelta;
            if (delta == 0)
            {
                return "0";
            }

            return delta > 0
                ? string.Create(CultureInfo.InvariantCulture, $"+{delta}")
                : delta.ToString(CultureInfo.InvariantCulture);
        }
    }

    public bool IsActiveScorePointHeavyDrop =>
        SelectedScorePointIndex >= 0
        && SelectedScorePointIndex < AnalysisScorePoints.Count
        && AnalysisScorePoints[SelectedScorePointIndex].SafetyDelta <= -15;

    public bool CanStepPreviousScorePoint => SelectedScorePointIndex > 0 && AnalysisScorePoints.Count > 1;

    public bool CanStepNextScorePoint => SelectedScorePointIndex >= 0 && SelectedScorePointIndex < AnalysisScorePoints.Count - 1;

    partial void OnSelectedScorePointIndexChanged(int value)
    {
        RebuildSelectedSliceDrivers();
    }

    [RelayCommand]
    private void StepPreviousScorePoint()
    {
        if (CanStepPreviousScorePoint)
        {
            SelectedScorePointIndex--;
        }
    }

    [RelayCommand]
    private void StepNextScorePoint()
    {
        if (CanStepNextScorePoint)
        {
            SelectedScorePointIndex++;
        }
    }

    [RelayCommand]
    private void OpenAnalysisDriverDetail(InspectorAnalysisDriverRow? row)
    {
        if (row is null)
        {
            return;
        }

        OpenSliceDriverDetail(row.Driver, row.MatchedFinding);
    }

    [RelayCommand]
    private void OpenAttckHitDetail(InspectorAttckHitRow? row)
    {
        if (row is null)
        {
            return;
        }

        OpenAttckHitDetailCore(row.Hit);
    }

    [RelayCommand]
    private void ConfigureDecisionModel()
    {
        if (_openAiModelsModal is not null)
        {
            _openAiModelsModal();
            return;
        }

        _openSettings?.Invoke();
    }

    private async Task LoadAnalysisAsync(
        bool forceRefresh = false,
        bool isBackgroundPrefetch = false,
        CancellationToken externalToken = default)
    {
        string? sandboxId = SelectedSandbox?.SandboxId;
        if (_disposed || string.IsNullOrWhiteSpace(sandboxId))
        {
            return;
        }

        string activeLanguage = SandvisorLocalizer.EffectiveLanguage;
        long expectedRev = _summary?.AnalysisRevision ?? -1;
        if (!forceRefresh
            && string.Equals(_loadedAnalysisSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
            && string.Equals(_loadedAnalysisLanguage, activeLanguage, StringComparison.OrdinalIgnoreCase)
            && _analysisResponse is not null
            && expectedRev >= 0
            && _loadedAnalysisRevision == expectedRev)
        {
            return;
        }

        long sessionGen = Volatile.Read(ref _sessionGeneration);
        CancellationTokenSource linkedCts = externalToken.CanBeCanceled
            ? CancellationTokenSource.CreateLinkedTokenSource(externalToken)
            : new CancellationTokenSource();
        ReplaceAnalysisQueryCts(linkedCts);
        CancellationToken ct = linkedCts.Token;

        bool isCold = _analysisResponse is null
            || !string.Equals(_loadedAnalysisSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase);
        bool shouldGate = !isBackgroundPrefetch && isCold && IsMonitoringEnabled;
        long? gateToken = shouldGate ? _analysisSkeletonGate.BeginLoad() : null;
        bool handedOffToUiEnd = false;

        IsLoadingAnalysis = true;
        try
        {
            IpcResponse response = await _backend.GetDetectionAnalysisAsync(
                new DetectionAnalysisRequest(sandboxId, LanguageCode: activeLanguage),
                ct);

            if (_disposed
                || ct.IsCancellationRequested
                || sessionGen != Volatile.Read(ref _sessionGeneration)
                || !string.Equals(SelectedSandbox?.SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return;
            }

            if (response.Success && response.DetectionAnalysis is DetectionAnalysisResponse analysis)
            {
                _loadedAnalysisSandboxId = sandboxId;
                _loadedAnalysisLanguage = activeLanguage;
                _loadedAnalysisRevision = analysis.AnalysisRevision;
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
                            _analysisSkeletonGate.EndLoad(staleToken, allowMinHold: false);
                        }

                        return;
                    }

                    ApplyAnalysisResponse(analysis);
                    if (gateToken is long t)
                    {
                        _analysisSkeletonGate.EndLoad(t, allowMinHold: true);
                    }
                });
            }
            else if (!response.Success)
            {
                AppDiagnostics.Debug("Inspector", $"GetDetectionAnalysis failed for '{sandboxId}': {response.ErrorMessage}");
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            if (ReferenceEquals(_analysisQueryCts, linkedCts))
            {
                RunOnUiThread(() =>
                {
                    if (ReferenceEquals(_analysisQueryCts, linkedCts))
                    {
                        IsLoadingAnalysis = false;
                    }
                });
            }

            if (!handedOffToUiEnd && gateToken is long t)
            {
                _analysisSkeletonGate.EndLoad(t, allowMinHold: false);
            }
        }
    }

    private void ApplyAnalysisResponse(DetectionAnalysisResponse analysis)
    {
        _analysisResponse = analysis;

        _analysisFindingsByRuleId.Clear();
        _analysisFindingsById.Clear();
        if (analysis.Findings is not null)
        {
            for (int i = 0; i < analysis.Findings.Count; i++)
            {
                DetectionFindingDto f = analysis.Findings[i];
                _analysisFindingsById[f.FindingId] = f;
                _analysisFindingsByRuleId.TryAdd(f.RuleId, f);
            }
        }

        AnalysisCurrentScore = analysis.HasData ? analysis.CurrentSafetyScore : null;
        AnalysisVerdictLabel = FormatDetectionVerdict(analysis.HasData ? analysis.Verdict : DetectionVerdict.Unknown);
        AnalysisHasCoverageGap = analysis.HasCoverageGap;
        AnalysisCoverageGapTooltip = !string.IsNullOrWhiteSpace(analysis.CoverageGapReason)
            ? analysis.CoverageGapReason
            : Loc.Instance.InspectorReportTelemetryPartial;

        IsDecisionUsingOfflineBaseline = analysis.IsUsingOfflineBaseline;
        ActiveDecisionModelDisplayName = analysis.IsUsingOfflineBaseline || string.IsNullOrWhiteSpace(analysis.ActiveDecisionModelName)
            ? Loc.Instance.SettingsBuiltinOfflineModel
            : analysis.ActiveDecisionModelName;

        RebuildAnalysisRadars(analysis);
        RebuildAnalysisAttckHits(analysis);
        RebuildAnalysisScoreTimeline(analysis);
        NotifyAnalysisVisibilityChanged();

        if (_reportResponse is not null)
        {
            RebuildReportFindingsFromAnalysis();
        }

        if (SelectedDetail is not null)
        {
            if (_selectedDetailSourceRecord is DetectionFindingDto openFinding
                && _analysisFindingsById.TryGetValue(openFinding.FindingId, out DetectionFindingDto? refreshedFinding)
                && !ReferenceEquals(openFinding, refreshedFinding))
            {
                OpenFindingDetail(refreshedFinding);
            }
            else if (_selectedDetailSourceRecord is DetectionSliceDriverDto openDriver)
            {
                _analysisFindingsByRuleId.TryGetValue(openDriver.RuleId, out DetectionFindingDto? refreshedDriverFinding);
                if (refreshedDriverFinding is not null)
                {
                    OpenSliceDriverDetail(openDriver, refreshedDriverFinding);
                }
            }
            else if (_selectedDetailSourceRecord is DetectionAttckHitDto openAttck
                && analysis.AttckHits is { Count: > 0 } refreshedHits)
            {
                for (int i = 0; i < refreshedHits.Count; i++)
                {
                    if (string.Equals(refreshedHits[i].TechniqueId, openAttck.TechniqueId, StringComparison.OrdinalIgnoreCase))
                    {
                        OpenAttckHitDetailCore(refreshedHits[i]);
                        break;
                    }
                }
            }
        }
    }

    private void RebuildAnalysisRadars(DetectionAnalysisResponse analysis)
    {
        IReadOnlyList<DetectionRadarAxisDto> benignSource = analysis.BenignRadarAxes is { Count: >= 3 }
            ? analysis.BenignRadarAxes
            : BuildZeroAxes(DetectionRadarAxes.BenignKeys);
        var nextBenign = new List<InspectorRadarAxisPoint>(benignSource.Count);
        for (int i = 0; i < benignSource.Count; i++)
        {
            DetectionRadarAxisDto axis = benignSource[i];
            string label = FormatRadarAxisLabel(axis.AxisKey);
            int score = Math.Clamp(axis.Score, 0, 100);
            nextBenign.Add(new InspectorRadarAxisPoint(
                axis.AxisKey,
                label,
                score,
                string.Create(CultureInfo.InvariantCulture, $"{label}: {score}%"),
                axis.IsStrongFloorActive));
        }

        IReadOnlyList<DetectionRadarAxisDto> malSource = analysis.MaliciousRadarAxes is { Count: >= 3 }
            ? analysis.MaliciousRadarAxes
            : BuildZeroAxes(DetectionRadarAxes.MaliciousKeys);
        var nextMalicious = new List<InspectorRadarAxisPoint>(malSource.Count);
        for (int i = 0; i < malSource.Count; i++)
        {
            DetectionRadarAxisDto axis = malSource[i];
            string label = FormatRadarAxisLabel(axis.AxisKey);
            int score = Math.Clamp(axis.Score, 0, 100);
            nextMalicious.Add(new InspectorRadarAxisPoint(
                axis.AxisKey,
                label,
                score,
                string.Create(CultureInfo.InvariantCulture, $"{label}: {score}%"),
                axis.IsStrongFloorActive));
        }

        BenignRadarAxes = nextBenign;
        MaliciousRadarAxes = nextMalicious;
    }

    private void RebuildAnalysisAttckHits(DetectionAnalysisResponse analysis)
    {
        AnalysisAttckHits.Clear();
        if (analysis.AttckHits is not null)
        {
            for (int i = 0; i < analysis.AttckHits.Count; i++)
            {
                AnalysisAttckHits.Add(new InspectorAttckHitRow(analysis.AttckHits[i]));
            }
        }

        OnPropertyChanged(nameof(HasAnalysisAttckHits));
        OnPropertyChanged(nameof(HasNoAnalysisAttckHits));
    }

    private void RebuildAnalysisScoreTimeline(DetectionAnalysisResponse analysis)
    {
        int prevSelected = SelectedScorePointIndex;
        bool wasAtEnd = AnalysisScorePoints.Count == 0 || prevSelected >= AnalysisScorePoints.Count - 1;

        var nextPoints = new List<InspectorScorePoint>(analysis.Slices?.Count ?? 0);
        var nextGaps = new List<InspectorCoverageGap>();

        double maxSec = Math.Max(10.0, analysis.ActiveElapsedSec);
        if (analysis.Slices is { Count: > 0 } slices)
        {
            double prevElapsed = 0.0;
            for (int i = 0; i < slices.Count; i++)
            {
                DetectionSliceDto s = slices[i];
                double sec = Math.Max(0.0, s.ActiveElapsedSec);
                if (sec > maxSec)
                {
                    maxSec = sec;
                }

                nextPoints.Add(new InspectorScorePoint(
                    s.SliceIndex,
                    sec,
                    s.EndUtc,
                    Math.Clamp(s.SafetyScore, 0, 100),
                    s.SafetyDelta,
                    s.IsPartial,
                    s.GapReason,
                    s.Source));

                if (s.IsPartial)
                {
                    double startGap = Math.Max(0.0, i == 0 ? Math.Max(0.0, sec - 5.0) : prevElapsed);
                    string gapTip = !string.IsNullOrWhiteSpace(s.GapReason)
                        ? s.GapReason
                        : Loc.Instance.InspectorTimelineCoverageGap;
                    nextGaps.Add(new InspectorCoverageGap(startGap, Math.Max(startGap + 1.0, sec), gapTip));
                }

                prevElapsed = sec;
            }
        }

        AnalysisDurationSeconds = maxSec;
        AnalysisScorePoints = nextPoints;
        AnalysisCoverageGaps = nextGaps;

        if (AnalysisScorePoints.Count == 0)
        {
            SelectedScorePointIndex = -1;
        }
        else if (wasAtEnd || prevSelected < 0 || prevSelected >= AnalysisScorePoints.Count)
        {
            // Default to the latest point (or most significant drop if final slice has no drivers)
            int preferred = AnalysisScorePoints.Count - 1;
            for (int i = AnalysisScorePoints.Count - 1; i >= 0; i--)
            {
                if (analysis.Slices is not null && i < analysis.Slices.Count && analysis.Slices[i].Drivers is { Count: > 0 })
                {
                    preferred = i;
                    break;
                }
            }

            SelectedScorePointIndex = preferred;
        }

        RebuildSelectedSliceDrivers();
    }

    private void RebuildSelectedSliceDrivers()
    {
        SelectedPointDrivers.Clear();

        if (_analysisResponse?.Slices is { Count: > 0 } slices
            && SelectedScorePointIndex >= 0
            && SelectedScorePointIndex < slices.Count)
        {
            DetectionSliceDto slice = slices[SelectedScorePointIndex];
            if (slice.Drivers is { Count: > 0 } drivers)
            {
                for (int i = 0; i < drivers.Count; i++)
                {
                    DetectionSliceDriverDto d = drivers[i];
                    _analysisFindingsByRuleId.TryGetValue(d.RuleId, out DetectionFindingDto? matched);
                    SelectedPointDrivers.Add(new InspectorAnalysisDriverRow(d, matched));
                }
            }
        }

        OnPropertyChanged(nameof(HasSelectedPointDrivers));
        OnPropertyChanged(nameof(HasNoSelectedPointDrivers));
        OnPropertyChanged(nameof(ActiveScorePointElapsedText));
        OnPropertyChanged(nameof(ActiveScorePointWallText));
        OnPropertyChanged(nameof(ActiveScorePointDeltaText));
        OnPropertyChanged(nameof(IsActiveScorePointHeavyDrop));
        OnPropertyChanged(nameof(CanStepPreviousScorePoint));
        OnPropertyChanged(nameof(CanStepNextScorePoint));
    }

    private void ClearAnalysisState()
    {
        CancelPendingAnalysisQuery();
        _analysisSkeletonGate.Reset();
        _analysisResponse = null;
        _loadedAnalysisSandboxId = null;
        _loadedAnalysisLanguage = null;
        _loadedAnalysisRevision = -1;
        _analysisFindingsByRuleId.Clear();
        _analysisFindingsById.Clear();

        RunOnUiThread(() =>
        {
            IsLoadingAnalysis = false;
            AnalysisCurrentScore = null;
            AnalysisVerdictLabel = Loc.Instance.InspectorVerdictUnknown;
            AnalysisHasCoverageGap = false;
            AnalysisCoverageGapTooltip = string.Empty;
            AnalysisDurationSeconds = 60.0;
            SelectedScorePointIndex = -1;
            ActiveDecisionModelDisplayName = Loc.Instance.SettingsBuiltinOfflineModel;
            IsDecisionUsingOfflineBaseline = true;
            BenignRadarAxes = [];
            MaliciousRadarAxes = [];
            AnalysisScorePoints = [];
            AnalysisCoverageGaps = [];
            SelectedPointDrivers.Clear();
            AnalysisAttckHits.Clear();
            OnPropertyChanged(nameof(HasAnalysisAttckHits));
            OnPropertyChanged(nameof(HasNoAnalysisAttckHits));
            OnPropertyChanged(nameof(HasSelectedPointDrivers));
            OnPropertyChanged(nameof(HasNoSelectedPointDrivers));
            NotifyAnalysisVisibilityChanged();
        });
    }

    private void RefreshAnalysisLocalizedText()
    {
        if (_analysisResponse is not null)
        {
            ApplyAnalysisResponse(_analysisResponse);

            if (HasSelectedSandbox
                && IsMonitoringEnabled
                && !string.Equals(_loadedAnalysisLanguage, SandvisorLocalizer.EffectiveLanguage, StringComparison.OrdinalIgnoreCase))
            {
                _ = LoadAnalysisAsync(forceRefresh: true, isBackgroundPrefetch: true);
            }
        }
        else
        {
            AnalysisVerdictLabel = Loc.Instance.InspectorVerdictUnknown;
            ActiveDecisionModelDisplayName = Loc.Instance.SettingsBuiltinOfflineModel;
        }
    }

    private void NotifyAnalysisVisibilityChanged()
    {
        OnPropertyChanged(nameof(ShowAnalysisUnmonitored));
        OnPropertyChanged(nameof(ShowAnalysisWaitingData));
        OnPropertyChanged(nameof(ShowAnalysisLegacyUnscored));
        OnPropertyChanged(nameof(ShowAnalysisActive));
        OnPropertyChanged(nameof(ShowAnalysisSkeleton));
    }

    private void CancelPendingAnalysisQuery()
    {
        ReplaceAnalysisQueryCts(null);
    }

    private void ReplaceAnalysisQueryCts(CancellationTokenSource? next)
    {
        CancellationTokenSource? prev = Interlocked.Exchange(ref _analysisQueryCts, next);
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

    private static DetectionRadarAxisDto[] BuildZeroAxes(IReadOnlyList<string> keys)
    {
        var list = new DetectionRadarAxisDto[keys.Count];
        for (int i = 0; i < keys.Count; i++)
        {
            list[i] = new DetectionRadarAxisDto(keys[i], 0);
        }

        return list;
    }

    internal static string FormatRadarAxisLabel(string axisKey)
    {
        return axisKey.ToLowerInvariant() switch
        {
            DetectionRadarAxes.Installer => Loc.Instance.InspectorRadarInstaller,
            DetectionRadarAxes.Updater => Loc.Instance.InspectorRadarUpdater,
            DetectionRadarAxes.Browser => Loc.Instance.InspectorRadarBrowser,
            DetectionRadarAxes.Developer => Loc.Instance.InspectorRadarDeveloper,
            DetectionRadarAxes.Utility => Loc.Instance.InspectorRadarUtility,
            DetectionRadarAxes.Office => Loc.Instance.InspectorRadarOffice,
            DetectionRadarAxes.Stealer => Loc.Instance.InspectorRadarStealer,
            DetectionRadarAxes.Ransomware => Loc.Instance.InspectorRadarRansomware,
            DetectionRadarAxes.Backdoor => Loc.Instance.InspectorRadarBackdoor,
            DetectionRadarAxes.Miner => Loc.Instance.InspectorRadarMiner,
            DetectionRadarAxes.Worm => Loc.Instance.InspectorRadarWorm,
            DetectionRadarAxes.Loader => Loc.Instance.InspectorRadarLoader,
            _ => axisKey,
        };
    }

    internal static string FormatDetectionVerdict(DetectionVerdict verdict)
    {
        return verdict switch
        {
            DetectionVerdict.Safe => Loc.Instance.InspectorVerdictSafe,
            DetectionVerdict.Suspicious => Loc.Instance.InspectorVerdictSuspicious,
            DetectionVerdict.Malicious => Loc.Instance.InspectorVerdictMalicious,
            _ => Loc.Instance.InspectorVerdictUnknown,
        };
    }

    internal static string FormatRuleLayerLabel(AstaRuleLayer layer)
    {
        return layer switch
        {
            AstaRuleLayer.Specific => Loc.Instance.InspectorReportRuleLayerSpecific,
            AstaRuleLayer.ApiHook => Loc.Instance.InspectorReportRuleLayerApiHook,
            AstaRuleLayer.Custom => Loc.Instance.InspectorReportRuleLayerCustom,
            _ => Loc.Instance.InspectorReportRuleLayerGeneric,
        };
    }

    internal static string FormatElapsedMmSs(double totalSeconds)
    {
        int total = Math.Max(0, (int)Math.Round(totalSeconds));
        return string.Create(CultureInfo.InvariantCulture, $"{total / 60:00}:{total % 60:00}");
    }
}
