using System.Collections.ObjectModel;
using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed record InspectorBehaviorProbability(string Group, string Label, string Value);

public sealed partial class InspectorViewModel
{
    private DetectionAnalysisResponse? _analysisResponse;
    private string? _loadedAnalysisSandboxId;
    private long _loadedAnalysisRevision = -1;
    private CancellationTokenSource? _analysisQueryCts;
    private readonly Dictionary<string, DetectionFindingDto> _analysisFindingsByRuleId = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, DetectionFindingDto> _analysisFindingsById = new(StringComparer.OrdinalIgnoreCase);

    [ObservableProperty]
    public partial IReadOnlyList<InspectorRadarAxisPoint> BenignRadarAxes { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<InspectorRadarAxisPoint> MaliciousRadarAxes { get; set; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasLaunchEvidence))]
    public partial IReadOnlyList<InspectorDetailField> LaunchEvidenceFields { get; set; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasBehaviorEstimate))]
    public partial IReadOnlyList<InspectorDetailField> BehaviorModelFields { get; set; } = [];

    [ObservableProperty]
    public partial IReadOnlyList<InspectorBehaviorProbability> BehaviorProbabilities { get; set; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasModelHistory))]
    [NotifyPropertyChangedFor(nameof(CanStepPreviousModelPoint))]
    [NotifyPropertyChangedFor(nameof(CanStepNextModelPoint))]
    public partial IReadOnlyList<InspectorModelPoint> AnalysisModelPoints { get; set; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanStepPreviousModelPoint))]
    [NotifyPropertyChangedFor(nameof(CanStepNextModelPoint))]
    public partial int SelectedModelPointIndex { get; set; } = -1;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasAnalysisSource))]
    public partial string AnalysisCurrentSource { get; set; } = string.Empty;

    public bool HasAnalysisSource => AnalysisCurrentSource.Length > 0;

    [ObservableProperty]
    public partial string BehaviorEstimateOrigin { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasEstimateWarning))]
    public partial string BehaviorEstimateWarning { get; set; } = string.Empty;

    public bool HasEstimateWarning => BehaviorEstimateWarning.Length > 0;

    public bool HasModelHistory => AnalysisModelPoints.Count > 0;

    public bool CanStepPreviousModelPoint => SelectedModelPointIndex > 0;

    public bool CanStepNextModelPoint => SelectedModelPointIndex >= 0 && SelectedModelPointIndex < AnalysisModelPoints.Count - 1;

    [ObservableProperty]
    public partial string BehaviorEstimateTime { get; set; } = string.Empty;

    public bool HasLaunchEvidence => LaunchEvidenceFields.Count > 0;

    public bool HasBehaviorEstimate => BehaviorModelFields.Count > 0;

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

        long expectedRev = _summary?.AnalysisRevision ?? -1;
        if (!forceRefresh
            && string.Equals(_loadedAnalysisSandboxId, sandboxId, StringComparison.OrdinalIgnoreCase)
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
                new DetectionAnalysisRequest(sandboxId),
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
        AnalysisCurrentSource = (analysis.Slices.Count > 0 ? analysis.Slices[^1].Source : null) switch
        {
            "decision_model" => Loc.GetApp("Inspector.SourceModel"),
            "posterior_carry" => Loc.GetApp("Inspector.SourceHeld"),
            "stale_model" => Loc.GetApp("Inspector.SourceExpired"),
            "offline" => Loc.GetApp("Inspector.SourceRules"),
            _ => string.Empty,
        };
        AnalysisVerdictLabel = FormatDetectionVerdict(analysis.HasData ? analysis.Verdict : DetectionVerdict.Unknown);
        AnalysisHasCoverageGap = analysis.HasCoverageGap;
        AnalysisCoverageGapTooltip = !string.IsNullOrWhiteSpace(analysis.CoverageGapReason)
            ? analysis.CoverageGapReason
            : Loc.Instance.InspectorReportTelemetryPartial;

        IsDecisionUsingOfflineBaseline = analysis.IsUsingOfflineBaseline;
        ActiveDecisionModelDisplayName = analysis.IsUsingOfflineBaseline || string.IsNullOrWhiteSpace(analysis.ActiveDecisionModelName)
            ? Loc.Instance.SettingsBuiltinOfflineModel
            : analysis.ActiveDecisionModelName;

        RebuildAnalysisEvidence(analysis);
        RebuildAnalysisAttckHits(analysis);
        RebuildAnalysisScoreTimeline(analysis);
        NotifyAnalysisVisibilityChanged();
    }

    private void RebuildAnalysisRadars(DetectionAnalysisResponse analysis)
    {
        BenignRadarAxes = BuildRadar(analysis.BenignRadarAxes, DetectionRadarAxes.BenignKeys);
        MaliciousRadarAxes = BuildRadar(analysis.MaliciousRadarAxes, DetectionRadarAxes.MaliciousKeys);

        List<InspectorRadarAxisPoint> BuildRadar(IReadOnlyList<DetectionRadarAxisDto> axes, IReadOnlyList<string> keys)
        {
            List<InspectorRadarAxisPoint> points = [];
            string unknown = Loc.GetApp("Inspector.EvidenceUnknown");
            foreach (string key in keys)
            {
                string label = FormatRadarAxisLabel(key);
                DetectionRadarAxisDto? axis = axes.FirstOrDefault(item => item.AxisKey == key);
                if (axis is null)
                {
                    points.Add(new(key, label, 0, $"{label}   {unknown}"));
                    continue;
                }

                int score = Math.Clamp(axis.Score, 0, 100);
                string rule = axis.RuleScore is >= 0 and <= 100
                    ? axis.RuleScore.Value.ToString(CultureInfo.InvariantCulture)
                    : unknown;
                string model = axis.ModelProbability is >= 0 and <= 1
                    ? FormatProbability(axis.ModelProbability.Value)
                    : unknown;
                if (axis.ModelSliceIndex is int index && axis.ModelProbability is >= 0 and <= 1)
                {
                    DetectionSliceDto? source = analysis.Slices.FirstOrDefault(slice => slice.SliceIndex == index);
                    string time = source is null ? $"#{index}" : FormatElapsedMmSs(source.ActiveElapsedSec);
                    model = $"{model}  ({time})";
                }

                string tooltip = $"{label}\n{Loc.FormatApp("Inspector.RadarSources", score, rule, model)}";
                if (axis.IsStrongFloorActive)
                {
                    tooltip += $"\n{Loc.GetApp("Inspector.RadarFloor")}";
                }

                if (SelectedModelPointIndex >= 0 && SelectedModelPointIndex < AnalysisModelPoints.Count
                    && AnalysisModelPoints[SelectedModelPointIndex].SliceIndex != axis.ModelSliceIndex)
                {
                    InspectorModelPoint selected = AnalysisModelPoints[SelectedModelPointIndex];
                    string value = selected.Estimate.Probabilities.TryGetValue(key, out double probability)
                        ? FormatProbability(probability)
                        : unknown;
                    tooltip += "\n" + Loc.FormatApp("Inspector.RadarSelected", FormatElapsedMmSs(selected.ActiveElapsedSec), value);
                }

                if (axis.RuleIds is { Count: > 0 } ruleIds)
                {
                    const int MaxVisibleRules = 3;
                    string evidence = string.Join("\n", ruleIds
                        .Where(static id => !string.IsNullOrWhiteSpace(id) && id.Length <= 128 && !id.Any(char.IsControl))
                        .Distinct(StringComparer.OrdinalIgnoreCase)
                        .Take(MaxVisibleRules));
                    if (evidence.Length > 0)
                    {
                        tooltip += $"\n{Loc.GetApp("Inspector.RadarMatchedRules")}\n{evidence}";
                    }
                }

                points.Add(new(key, label, score, tooltip, axis.IsStrongFloorActive));
            }

            return points;
        }
    }

    private void RebuildAnalysisEvidence(DetectionAnalysisResponse analysis)
    {
        List<InspectorDetailField> launch = [];
        if (analysis.LaunchFile is { } file)
        {
            string image = file.ImageKind switch
            {
                LaunchImageKind.PeX86 => "PE x86",
                LaunchImageKind.PeX64 => "PE x64",
                LaunchImageKind.PeArm64 => "PE ARM64",
                LaunchImageKind.PeOther => Loc.GetApp("Inspector.LaunchOtherPe"),
                _ => Loc.GetApp("Inspector.EvidenceUnknown"),
            };
            string signature = file.Signature switch
            {
                LaunchSignature.ConfirmedUnsigned => Loc.GetApp("Inspector.LaunchUnsigned"),
                LaunchSignature.VerifiedOffline => Loc.GetApp("Inspector.LaunchVerifiedOffline"),
                LaunchSignature.Unverified => Loc.GetApp("Inspector.LaunchUnverified"),
                _ => Loc.GetApp("Inspector.EvidenceUnknown"),
            };
            launch.Add(new(Loc.GetApp("Inspector.LaunchFormat"), image));
            launch.Add(new(Loc.Instance.InspectorColSize, FormatByteSize(file.SizeBytes)));
            launch.Add(new(Loc.GetApp("Inspector.LaunchSignature"), signature));
            launch.Add(new(Loc.GetApp("Inspector.LaunchInstallerHint"),
                Loc.GetApp(file.InstallerNameHint ? "Inspector.LaunchHintYes" : "Inspector.LaunchHintNo")));
        }

        if (analysis.LaunchDecision is { } prediction)
        {
            launch.Add(new(Loc.GetApp("Inspector.FileModelSafety"), FormatModelSafety(prediction.SafetyScore)));
            launch.Add(new(Loc.GetApp("Inspector.ModelConfidence"), FormatProbability(prediction.Confidence)));
        }
        else if (launch.Count > 0)
        {
            launch.Add(new(Loc.GetApp("Inspector.FileModelSafety"), Loc.Instance.InspectorEvidenceUnavailable));
        }

        LaunchEvidenceFields = launch;

        // Follow the newest saved answer until the user selects an older one. Preserve
        // its slice identity if polling changes the start of the bounded history.
        int? selected = CanStepNextModelPoint ? AnalysisModelPoints[SelectedModelPointIndex].SliceIndex : null;
        List<InspectorModelPoint> points = [];
        int previousIndex = -1;
        for (int i = 0; i < analysis.Slices.Count; i++)
        {
            DetectionSliceDto slice = analysis.Slices[i];
            if (!JuliusEstimateFactory.IsPoint(slice))
            {
                continue;
            }

            double? delta = previousIndex >= 0
                ? JuliusEstimateFactory.ComparableDelta(analysis.Slices, previousIndex, i)
                : null;
            JuliusEstimateDto estimate = slice.ModelEstimate!;
            points.Add(new(slice.SliceIndex, slice.ActiveElapsedSec, estimate, delta,
                estimate.LimitedCoverage || HasPartialCoverage(slice), IsEvidenceInsufficient(estimate.Probabilities),
                JuliusEstimateFactory.PuaProbability(slice)));
            previousIndex = i;
        }

        AnalysisModelPoints = points;
        int index = selected.HasValue ? points.FindIndex(point => point.SliceIndex == selected) : -1;
        int next = index >= 0 ? index : points.Count - 1;
        if (next == SelectedModelPointIndex)
        {
            RebuildSelectedEstimate();
        }
        else
        {
            SelectedModelPointIndex = next;
        }
    }

    partial void OnSelectedModelPointIndexChanged(int value) => RebuildSelectedEstimate();

    [RelayCommand]
    private void StepPreviousModelPoint()
    {
        if (CanStepPreviousModelPoint)
        {
            SelectedModelPointIndex--;
        }
    }

    [RelayCommand]
    private void StepNextModelPoint()
    {
        if (CanStepNextModelPoint)
        {
            SelectedModelPointIndex++;
        }
    }

    private void RebuildSelectedEstimate()
    {
        if (_analysisResponse is not { } analysis)
        {
            return;
        }

        RebuildAnalysisRadars(analysis);
        BehaviorEstimateWarning = string.Empty;
        if (SelectedModelPointIndex >= 0 && SelectedModelPointIndex < AnalysisModelPoints.Count)
        {
            InspectorModelPoint point = AnalysisModelPoints[SelectedModelPointIndex];
            JuliusEstimateDto estimate = point.Estimate;
            BehaviorEstimateOrigin = Loc.GetApp(CanStepNextModelPoint ? "Inspector.EstimateSaved" : "Inspector.EstimateLatest");
            BehaviorEstimateTime = FormatElapsedMmSs(point.ActiveElapsedSec);
            string delta = point.SafetyDelta is double change
                ? change.ToString("+0.##;-0.##;0", CultureInfo.InvariantCulture)
                : "—";
            BehaviorModelFields =
            [
                new(Loc.GetApp("Inspector.EstimateAge"), FormatElapsedMmSs(analysis.ActiveElapsedSec - point.ActiveElapsedSec)),
                new(Loc.GetApp("Inspector.BehaviorModelSafety"), FormatModelSafety(estimate.Safety)),
                new(Loc.GetApp("Inspector.EstimateChange"), delta),
                new(Loc.GetApp("Inspector.ModelConfidence"), FormatProbability(estimate.Confidence)),
            ];
            BehaviorEstimateWarning = FormatEstimateWarning(point.IsPartial, point.InsufficientEvidence);
            BehaviorProbabilities = BuildProbabilities(estimate.Probabilities, point.PuaProbability);
            return;
        }

        // Older services expose live audit entries only. Never turn them into
        // historical points or resurrect a stale answer.
        DetectionSliceDto? lastSlice = analysis.Slices.Count > 0 ? analysis.Slices[^1] : null;
        DecisionAuditEntry? current = analysis.DecisionAudit?.MaxBy(static entry => entry.SliceIndex);
        DecisionAuditEntry? latest = current is { ModelSafety: not null, Source: not ("stale_model" or "offline") }
            && lastSlice?.Source is not ("stale_model" or "offline")
            ? analysis.DecisionAudit?.Where(static entry => entry is
                {
                    Answer: not null,
                    ModelSafety: >= 0 and <= 100,
                    Source: not ("posterior_carry" or "stale_model" or "offline"),
                }).MaxBy(static entry => entry.SliceIndex)
            : null;
        if (latest?.Answer is not { } answer)
        {
            BehaviorModelFields = [];
            BehaviorProbabilities = [];
            BehaviorEstimateTime = string.Empty;
            BehaviorEstimateOrigin = string.Empty;
            return;
        }

        DetectionSliceDto? source = analysis.Slices.FirstOrDefault(slice => slice.SliceIndex == latest.SliceIndex);
        bool held = current?.Source == "posterior_carry" || lastSlice?.Source == "posterior_carry"
            || latest.SliceIndex < current?.SliceIndex || latest.SliceIndex < lastSlice?.SliceIndex;
        BehaviorEstimateOrigin = Loc.GetApp(held ? "Inspector.EstimateAuditHeld" : "Inspector.EstimateAudit");
        BehaviorEstimateTime = source is null ? string.Empty : FormatElapsedMmSs(source.ActiveElapsedSec);
        string age = source is null ? Loc.GetApp("Inspector.EvidenceUnknown")
            : FormatElapsedMmSs(analysis.ActiveElapsedSec - source.ActiveElapsedSec);
        BehaviorModelFields =
        [
            new(Loc.GetApp("Inspector.EstimateAge"), age),
            new(Loc.GetApp("Inspector.BehaviorModelSafety"), FormatModelSafety(latest.ModelSafety)),
            new(Loc.GetApp("Inspector.ModelConfidence"), FormatProbability(latest.ModelConfidence)),
        ];
        BehaviorEstimateWarning = FormatEstimateWarning(
            analysis.HasCoverageGap || source is not null && HasPartialCoverage(source),
            IsEvidenceInsufficient(answer.BehaviorProbabilities));
        BehaviorProbabilities = BuildProbabilities(answer.BehaviorProbabilities, puaProbability: null);
    }

    private static bool HasPartialCoverage(DetectionSliceDto slice) =>
        slice.IsPartial || !string.IsNullOrWhiteSpace(slice.GapReason);

    private static bool? IsEvidenceInsufficient(IReadOnlyDictionary<string, double>? probabilities) =>
        probabilities?.TryGetValue(JuliusTaxonomy.InsufficientEvidence, out double probability) == true
            && probability is >= 0 and <= 1
                ? probability >= JuliusEstimateFactory.InsufficientThreshold
                : null;

    private static string FormatEstimateWarning(bool limited, bool? insufficient) =>
        (limited, insufficient) switch
        {
            (true, true) => Loc.GetApp("Inspector.EstimateLimitedAndInsufficient"),
            (true, null) => Loc.GetApp("Inspector.EstimateLimitedAndUnknown"),
            (true, false) => Loc.Instance.InspectorAnalysisPartialCoverage,
            (false, true) => Loc.GetApp("Inspector.EstimateInsufficientEvidence"),
            (false, null) => Loc.GetApp("Inspector.EstimateUnknownEvidence"),
            _ => string.Empty,
        };

    private static List<InspectorBehaviorProbability> BuildProbabilities(
        IReadOnlyDictionary<string, double>? probabilities, double? puaProbability)
    {
        string unknown = Loc.GetApp("Inspector.EvidenceUnknown");
        List<InspectorBehaviorProbability> rows = [];
        JuliusFacetGroup? previous = null;
        foreach (JuliusFacetQuestion question in JuliusTaxonomy.Questions.OrderBy(static item => item.Group))
        {
            if (!JuliusTaxonomy.IsSupported(question.AxisKey))
            {
                continue;
            }

            string? label = question.AxisKey switch
            {
                "storage_utility" => "Inspector.EstimateStorageUtility",
                "graphics_tool" => "Inspector.EstimateGraphicsTool",
                "uninstaller" => "Inspector.EstimateUninstaller",
                "surveillance" => "Inspector.EstimateSurveillance",
                "destructive" => "Inspector.EstimateDestructive",
                JuliusTaxonomy.Pua => "Inspector.EstimatePua",
                JuliusTaxonomy.InsufficientEvidence => "Inspector.EstimateInsufficientEvidence",
                _ => null, // The twelve original axes remain on the two radars.
            };
            if (label is null)
            {
                continue;
            }

            string group = previous == question.Group ? string.Empty : question.Group switch
            {
                JuliusFacetGroup.Role => Loc.GetApp("Inspector.EstimateRole"),
                JuliusFacetGroup.Harm => Loc.GetApp("Inspector.EstimateHarm"),
                JuliusFacetGroup.Nuisance => Loc.GetApp("Inspector.EstimateNuisance"),
                _ => Loc.GetApp("Inspector.EstimateSufficiency"),
            };
            double? valueToShow = question.AxisKey == JuliusTaxonomy.Pua
                ? puaProbability
                : probabilities?.TryGetValue(question.AxisKey, out double probability) == true ? probability : null;
            string value = valueToShow is >= 0 and <= 1 ? FormatProbability(valueToShow.Value) : unknown;
            rows.Add(new(group, Loc.GetApp(label), value));
            previous = question.Group;
        }

        return rows;
    }

    private static string FormatModelSafety(double? score) => score is >= 0 and <= 100
        ? score.Value.ToString("0.#", CultureInfo.InvariantCulture)
        : "—";

    private static string FormatProbability(double probability) => probability switch
    {
        > 0 and < 0.001 => "<0.1%",
        > 0.999 and < 1 => ">99.9%",
        >= 0 and <= 1 => probability.ToString("0.#%", CultureInfo.InvariantCulture),
        _ => "—",
    };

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
        _loadedAnalysisRevision = -1;
        _analysisFindingsByRuleId.Clear();
        _analysisFindingsById.Clear();

        RunOnUiThread(() =>
        {
            IsLoadingAnalysis = false;
            AnalysisCurrentScore = null;
            AnalysisCurrentSource = string.Empty;
            AnalysisVerdictLabel = Loc.Instance.InspectorVerdictUnknown;
            AnalysisHasCoverageGap = false;
            AnalysisCoverageGapTooltip = string.Empty;
            AnalysisDurationSeconds = 60.0;
            SelectedScorePointIndex = -1;
            ActiveDecisionModelDisplayName = Loc.Instance.SettingsBuiltinOfflineModel;
            IsDecisionUsingOfflineBaseline = true;
            BenignRadarAxes = [];
            MaliciousRadarAxes = [];
            LaunchEvidenceFields = [];
            BehaviorModelFields = [];
            BehaviorProbabilities = [];
            BehaviorEstimateTime = string.Empty;
            BehaviorEstimateOrigin = string.Empty;
            BehaviorEstimateWarning = string.Empty;
            AnalysisModelPoints = [];
            SelectedModelPointIndex = -1;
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
