using System.Globalization;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Detection;

/// <summary>
/// Coordinates independent provider estimates and Asta evidence for the session timeline.
/// The host timeline can display Asta policy. Only a validated provider response creates a Julius estimate.
/// Dispatch depends exclusively on observations, host time and the available budget.
/// </summary>
public static class JuliusScoringEngine
{
    public const int SafeThreshold = 75;
    public const int SuspiciousThreshold = 40;
    public const int HardCeilingKillChain = 30;
    public const int HardCeilingIrreversibleEvasion = 45;
    public const int StrongMaliciousAxisFloor = 70;
    public const int DefaultDecisionCallBudget = 24;
    public const int ReservedHighRiskBudget = 6;
    public const int MaxDecisionPromptUtf8Bytes = 4096;

    private const double Alpha = 0.20;
    private const double TrustMultiplierHostVerified = 1.25;
    private const double TrustMultiplierGuestReported = 1.00;
    private const double CrossProcessBeta = 0.85;
    private const int MaxMarginalCount = 256;
    private const double CustomRuleWeightCap = 25.0;
    private const double MaxEffectiveBurstDeltaSeconds = 15.0;
    private const double BurstHalfLifeSeconds = 60.0;
    private const double BenignDiscountRate = 0.20;
    private const double PosteriorDecayPerActiveSlice = 0.92;
    private const double RadarFusionWeight = 0.65;
    private const double MinDecisionIntervalSeconds = 10.0;
    private const double ActiveHeartbeatIntervalSeconds = 15.0;
    private const int MaxTrackedRadarRuleAxisKeys = 1024;
    private const double Ln4 = 1.3862943611198906;

    private const double ScoreWeightBenign = 98.0;
    private const double ScoreWeightLowRisk = 78.0;
    private const double ScoreWeightSuspicious = 45.0;
    private const double ScoreWeightMalicious = 5.0;

    public static DetectionVerdict ClassifyVerdict(int safetyScore)
    {
        if (safetyScore >= SafeThreshold)
        {
            return DetectionVerdict.Safe;
        }

        if (safetyScore >= SuspiciousThreshold)
        {
            return DetectionVerdict.Suspicious;
        }

        return DetectionVerdict.Malicious;
    }

    public static double GetBaseWeight(
        AstaRuleLayer layer,
        TelemetrySignalSeverity severity,
        TelemetryTrustLevel trustLevel)
    {
        if (severity == TelemetrySignalSeverity.Info)
        {
            return 0.0;
        }

        // Custom rules are strictly forced to GuestReported trust and capped below built-in specific rules.
        if (layer == AstaRuleLayer.Custom)
        {
            return severity switch
            {
                TelemetrySignalSeverity.Low => 10.0,
                TelemetrySignalSeverity.Medium => 15.0,
                TelemetrySignalSeverity.High => 18.0,
                TelemetrySignalSeverity.Critical => 20.0,
                _ => 0.0,
            };
        }

        if (trustLevel == TelemetryTrustLevel.HostVerified)
        {
            return severity switch
            {
                TelemetrySignalSeverity.Critical => 55.0,
                TelemetrySignalSeverity.High => 44.0,
                TelemetrySignalSeverity.Medium => 24.0,
                TelemetrySignalSeverity.Low => 12.0,
                _ => 0.0,
            };
        }

        return layer switch
        {
            AstaRuleLayer.Generic => severity switch
            {
                TelemetrySignalSeverity.Low => 8.0,
                TelemetrySignalSeverity.Medium => 11.0,
                TelemetrySignalSeverity.High => 14.0,
                TelemetrySignalSeverity.Critical => 14.0,
                _ => 0.0,
            },
            AstaRuleLayer.ApiHook => severity switch
            {
                TelemetrySignalSeverity.Low => 16.0,
                TelemetrySignalSeverity.Medium => 18.0,
                TelemetrySignalSeverity.High => 22.0,
                TelemetrySignalSeverity.Critical => 24.0,
                _ => 0.0,
            },
            AstaRuleLayer.Specific => severity switch
            {
                TelemetrySignalSeverity.Low => 14.0,
                TelemetrySignalSeverity.Medium => 30.0,
                TelemetrySignalSeverity.High => 36.0,
                TelemetrySignalSeverity.Critical => 44.0,
                _ => 0.0,
            },
            _ => 0.0,
        };
    }

    public static (double ModelScore, double Confidence) ComputeModelScoreAndConfidence(
        double benignProbability,
        double lowRiskProbability,
        double suspiciousProbability,
        double maliciousProbability)
    {
        double p0 = double.IsFinite(benignProbability) && benignProbability > 0.0 ? benignProbability : 0.0;
        double p1 = double.IsFinite(lowRiskProbability) && lowRiskProbability > 0.0 ? lowRiskProbability : 0.0;
        double p2 = double.IsFinite(suspiciousProbability) && suspiciousProbability > 0.0 ? suspiciousProbability : 0.0;
        double p3 = double.IsFinite(maliciousProbability) && maliciousProbability > 0.0 ? maliciousProbability : 0.0;

        double sum = p0 + p1 + p2 + p3;
        if (!double.IsFinite(sum) || sum <= 0.0)
        {
            return (ScoreWeightBenign, 0.0);
        }

        p0 /= sum;
        p1 /= sum;
        p2 /= sum;
        p3 /= sum;

        double score = (ScoreWeightBenign * p0)
            + (ScoreWeightLowRisk * p1)
            + (ScoreWeightSuspicious * p2)
            + (ScoreWeightMalicious * p3);

        // Keep the continuous estimate inside the model's ordinal median class.
        // A diffuse split between suspicious and malicious must not become a
        // malicious verdict unless the latter carries a majority of the mass.
        if (p3 > 0.5)
        {
            score = Math.Min(score, SuspiciousThreshold - 1);
        }
        else if (p3 + p2 > 0.5)
        {
            score = Math.Clamp(score, SuspiciousThreshold, SafeThreshold - 1);
        }
        else
        {
            score = Math.Max(score, SafeThreshold);
        }

        double entropy = 0.0;
        if (p0 > 0.0)
        {
            entropy -= p0 * Math.Log(p0);
        }

        if (p1 > 0.0)
        {
            entropy -= p1 * Math.Log(p1);
        }

        if (p2 > 0.0)
        {
            entropy -= p2 * Math.Log(p2);
        }

        if (p3 > 0.0)
        {
            entropy -= p3 * Math.Log(p3);
        }

        double confidence = Math.Clamp(1.0 - (entropy / Ln4), 0.0, 1.0);
        double safeScore = double.IsFinite(score) ? Math.Clamp(score, 0.0, 100.0) : ScoreWeightBenign;
        double safeConfidence = double.IsFinite(confidence) ? Math.Clamp(confidence, 0.0, 1.0) : 0.0;
        return (safeScore, safeConfidence);
    }

    internal static bool TryGetModelEstimate(JuliusModelAnswer answer, out double score, out double confidence)
    {
        score = confidence = 0;
        if (!Valid(answer.BenignProbability) || !Valid(answer.LowRiskProbability)
            || !Valid(answer.SuspiciousProbability) || !Valid(answer.MaliciousProbability)
            || Math.Abs(answer.BenignProbability + answer.LowRiskProbability
                + answer.SuspiciousProbability + answer.MaliciousProbability - 1.0) > 0.00021)
        {
            return false;
        }

        (score, confidence) = ComputeModelScoreAndConfidence(answer.BenignProbability, answer.LowRiskProbability,
            answer.SuspiciousProbability, answer.MaliciousProbability);
        return confidence > 0;

        static bool Valid(double probability) => double.IsFinite(probability) && probability is >= 0 and <= 1;
    }

    public static int ComputeFinalSessionScore(JuliusStateSnapshot state)
    {
        ArgumentNullException.ThrowIfNull(state);

        int score = Math.Clamp(state.LastSafetyScore, 0, state.HardCeiling);
        if (state.IrreversibleRedPeakHit)
        {
            score = Math.Min(score, SuspiciousThreshold - 1);
        }

        return Math.Clamp(score, 0, 100);
    }

    public static JuliusDecisionResult EvaluateSlice(
        JuliusStateSnapshot state,
        JuliusSliceInput input,
        JuliusModelAnswer? modelAnswer = null,
        int decisionCallBudget = DefaultDecisionCallBudget)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(input);

        var groupHitCounts = state.GroupHitCounts is not null
            ? new Dictionary<string, int>(state.GroupHitCounts, StringComparer.Ordinal)
            : new Dictionary<string, int>(StringComparer.Ordinal);
        var customWeightTotals = CreateFiniteNonNegativeMap(state.CustomGroupWeightTotals, StringComparer.Ordinal);
        var observedRadarBoosts = CreateFiniteNonNegativeMap(state.ObservedRadarRuleAxisBoosts, StringComparer.OrdinalIgnoreCase);
        var astaBenignRadar = CreateAxisScoreMap(DetectionRadarAxes.BenignKeys, state.AstaBenignRadar);
        var astaMaliciousRadar = CreateAxisScoreMap(DetectionRadarAxes.MaliciousKeys, state.AstaMaliciousRadar);
        var strongMaliciousAxes = new HashSet<string>(
            state.StrongMaliciousAxes ?? [],
            StringComparer.OrdinalIgnoreCase);

        double deltaPersist = 0.0;
        double deltaBurst = 0.0;
        int hardCeiling = Math.Clamp(state.HardCeiling, HardCeilingKillChain, 100);
        bool hasSpecificApiOrHostSusp = state.HasSpecificOrApiOrHostSuspiciousHit;

        var drivers = new List<DetectionSliceDriverDto>();

        IReadOnlyList<JuliusFindingInput> findings = input.Findings ?? [];
        for (int i = 0; i < findings.Count; i++)
        {
            JuliusFindingInput finding = findings[i];
            int addedCount = Math.Max(1, finding.Occurrences);

            // Enforce zero-trust boundary on Custom rules: always GuestReported, never below ceiling 45.
            TelemetryTrustLevel effectiveTrust = finding.Layer == AstaRuleLayer.Custom
                ? TelemetryTrustLevel.GuestReported
                : finding.TrustLevel;

            UpdateDeterministicRadarForFinding(
                finding,
                effectiveTrust,
                observedRadarBoosts,
                astaBenignRadar,
                astaMaliciousRadar,
                strongMaliciousAxes);

            double wBase = GetBaseWeight(finding.Layer, finding.Severity, effectiveTrust);
            // Catalog limits may reduce the layer default for an ambiguous observation.
            // They cannot raise a weight, override custom-rule policy or affect the model input.
            if (finding.Layer != AstaRuleLayer.Custom && finding.MaxBaseWeight is double limit && limit >= 0.0)
            {
                wBase = Math.Min(wBase, limit);
            }
            if (wBase <= 0.0)
            {
                continue;
            }

            if (finding.Layer is AstaRuleLayer.Specific or AstaRuleLayer.ApiHook
                || effectiveTrust == TelemetryTrustLevel.HostVerified)
            {
                hasSpecificApiOrHostSusp = true;
            }

            string groupCompositeKey = BuildGroupCompositeKey(finding.Layer, finding.GroupKey, finding.ExecutionTreeGroup);
            int nOld = groupHitCounts.GetValueOrDefault(groupCompositeKey, 0);
            int nNew = checked(nOld + addedCount);
            groupHitCounts[groupCompositeKey] = nNew;

            double gammaTrust = effectiveTrust == TelemetryTrustLevel.HostVerified
                ? TrustMultiplierHostVerified
                : TrustMultiplierGuestReported;
            double beta = finding.IsCrossProcess ? CrossProcessBeta : 1.00;

            int cOld = Math.Min(nOld, MaxMarginalCount);
            int cNew = Math.Min(nNew, MaxMarginalCount);
            double deltaW;
            if (nOld == 0)
            {
                deltaW = wBase * gammaTrust * beta * (1.0 + (Alpha * Math.Log(1.0 + cNew)));
            }
            else if (cNew > cOld)
            {
                deltaW = wBase * gammaTrust * beta * Alpha * (Math.Log(1.0 + cNew) - Math.Log(1.0 + cOld));
            }
            else
            {
                deltaW = 0.0;
            }

            if (finding.Layer == AstaRuleLayer.Custom && deltaW > 0.0)
            {
                double usedCustomWeight = customWeightTotals.GetValueOrDefault(groupCompositeKey, 0.0);
                double remainingHeadroom = Math.Max(0.0, CustomRuleWeightCap - usedCustomWeight);
                deltaW = Math.Min(deltaW, remainingHeadroom);
                customWeightTotals[groupCompositeKey] = usedCustomWeight + deltaW;
            }

            if (deltaW > 0.0)
            {
                if (finding.Layer == AstaRuleLayer.Generic && effectiveTrust != TelemetryTrustLevel.HostVerified)
                {
                    deltaPersist += deltaW * 0.5;
                    deltaBurst += deltaW * 0.5;
                }
                else
                {
                    deltaPersist += deltaW;
                }

                drivers.Add(new DetectionSliceDriverDto(
                    RuleId: finding.RuleId,
                    Layer: finding.Layer,
                    Severity: finding.Severity,
                    WeightDelta: Math.Round(deltaW, 2, MidpointRounding.AwayFromZero),
                    Title: finding.Title));
            }

            if (finding.Layer != AstaRuleLayer.Custom)
            {
                if (finding.IsIrreversibleCeiling30
                    || (effectiveTrust == TelemetryTrustLevel.HostVerified && finding.Severity == TelemetrySignalSeverity.Critical))
                {
                    hardCeiling = Math.Min(hardCeiling, HardCeilingKillChain);
                }
                else if (finding.IsIrreversibleCeiling45)
                {
                    hardCeiling = Math.Min(hardCeiling, HardCeilingIrreversibleEvasion);
                }
            }
            else if (finding.IsIrreversibleCeiling45)
            {
                hardCeiling = Math.Min(hardCeiling, HardCeilingIrreversibleEvasion);
            }
        }

        if (input.HasHostVerifiedTamper)
        {
            hasSpecificApiOrHostSusp = true;
            if (hardCeiling > HardCeilingKillChain)
            {
                hardCeiling = HardCeilingKillChain;
            }
        }

        // Step B: Anti-sleep dual-track risk evolution & one-time bounded benign discount.
        double activeDelta = SanitizeNonNegativeFinite(input.ActiveDeltaSeconds);
        double activeElapsedSec = SanitizeNonNegativeFinite(state.ActiveElapsedSec) + activeDelta;
        double dtEff = Math.Min(activeDelta, MaxEffectiveBurstDeltaSeconds);

        double rPersist = SanitizeNonNegativeFinite(state.PersistRisk) + deltaPersist;
        double rBurst = (SanitizeNonNegativeFinite(state.BurstRisk) * Math.Pow(2.0, -dtEff / BurstHalfLifeSeconds)) + deltaBurst;

        bool benignDiscountApplied = state.BenignDiscountApplied;
        if (!hasSpecificApiOrHostSusp && input.CumulativeBenignFeatureCount >= 2)
        {
            benignDiscountApplied = true;
        }

        double effectiveBenignDiscount = (!hasSpecificApiOrHostSusp && benignDiscountApplied)
            ? BenignDiscountRate
            : 0.0;

        int deterministicScore = AstaScorePolicy.OfflineSafety(rPersist, rBurst, effectiveBenignDiscount, hardCeiling);

        // Keep the last response for history. Only a short explicitly marked hold affects host policy.
        double? lastModelScore = state.LastModelScore is { } carriedScore && double.IsFinite(carriedScore)
            ? Math.Clamp(carriedScore, 0.0, 100.0)
            : null;
        double? lastModelConf = state.LastModelConf is { } carriedConf && double.IsFinite(carriedConf) && carriedConf > 0
            ? Math.Clamp(carriedConf, 0.0, 1.0)
            : null;
        int? lastModelSliceIndex = state.LastModelSliceIndex;
        int decisionCallsUsed = state.DecisionCallsUsed;
        double? lastDecisionRequestElapsedSec = state.LastDecisionRequestElapsedSec is { } carriedReqElapsed
            && double.IsFinite(carriedReqElapsed)
            && carriedReqElapsed >= 0.0
            ? carriedReqElapsed
            : null;

        double effectiveModelConfidence = 0.0;
        double? effectiveModelScore = null;
        string sourceTag = "offline";

        bool receivedAnswer = modelAnswer is not null;
        if (receivedAnswer)
        {
            lastDecisionRequestElapsedSec = activeElapsedSec;
            decisionCallsUsed = checked(decisionCallsUsed + 1);
        }

        // An empty or uniform response consumes a call, but supplies no evidence.
        if (modelAnswer is not null && TryGetModelEstimate(modelAnswer, out double score, out double confidence))
        {
            lastModelScore = score;
            lastModelConf = confidence;
            lastModelSliceIndex = input.SliceIndex;
            effectiveModelScore = lastModelScore;
            effectiveModelConfidence = lastModelConf.Value;
            sourceTag = "decision_model";
        }
        else
        {
            modelAnswer = null;
        }

        if (modelAnswer is null && lastModelScore.HasValue && lastModelConf.HasValue && lastModelSliceIndex.HasValue)
        {
            int distance = input.SliceIndex - lastModelSliceIndex.Value;
            if (!input.PriorEstimateExpired && CanHold(distance, input.IsFinalEvaluation))
            {
                effectiveModelConfidence = DecayedConfidence(lastModelConf.Value, distance);
                effectiveModelScore = lastModelScore.Value;
                sourceTag = "posterior_carry";
            }
            else
            {
                sourceTag = "stale_model";
            }
        }

        int finalSafetyScore = effectiveModelScore is double estimate
            ? AstaScorePolicy.ApplyCeiling(estimate, hardCeiling)
            : sourceTag == "stale_model" && lastModelScore is double unresolved
                ? AstaScorePolicy.WithUnresolvedConcern(deterministicScore, unresolved)
                : deterministicScore;

        int safetyDelta = finalSafetyScore - state.LastSafetyScore;

        // Dual radar fusion.
        (IReadOnlyList<DetectionRadarAxisDto> benignRadar, IReadOnlyList<DetectionRadarAxisDto> maliciousRadar) =
            FuseDualRadar(
                astaBenignRadar,
                astaMaliciousRadar,
                strongMaliciousAxes,
                state.CurrentBenignRadar,
                state.CurrentMaliciousRadar,
                modelAnswer,
                effectiveModelConfidence,
                lastModelSliceIndex);

        // A provisional model prediction cannot authorize a permanent verdict. Preserve
        // existing persisted decisions and the explicit destructive-evidence ceiling.
        bool irreversibleRedPeakHit = state.IrreversibleRedPeakHit || hardCeiling <= HardCeilingKillChain;

        int lowestSafetyScore = Math.Clamp(state.LowestSafetyScore, 0, 100);
        double lowestSafetyScoreElapsedSec = SanitizeNonNegativeFinite(state.LowestSafetyScoreElapsedSec);
        if (finalSafetyScore < lowestSafetyScore)
        {
            lowestSafetyScore = finalSafetyScore;
            lowestSafetyScoreElapsedSec = activeElapsedSec;
        }

        (bool shouldInvokeModel, string? triggerReason, bool isReservedTrigger) = EvaluateModelTrigger(
            receivedAnswer, decisionCallsUsed, decisionCallBudget, activeElapsedSec, lastDecisionRequestElapsedSec,
            input.IsActiveSlice, input.HasHostVerifiedTamper, input.SignalHighCriticalCount > 0,
            state.HasUsedFirstCriticalBypass, input.IsFinalEvaluation, input.HasNovelEvidence,
            input.SecondsSinceDispatch, state.Window?.FinalSpent == true);

        bool updatedHasUsedFirstCriticalBypass = state.HasUsedFirstCriticalBypass
            || (shouldInvokeModel && input.HasHostVerifiedTamper);
        if (shouldInvokeModel)
        {
            lastDecisionRequestElapsedSec = activeElapsedSec;
        }

        var updatedState = new JuliusStateSnapshot(
            BootSeq: state.BootSeq,
            ActiveElapsedSec: activeElapsedSec,
            PersistRisk: rPersist,
            BurstRisk: rBurst,
            HardCeiling: hardCeiling,
            BenignDiscountApplied: benignDiscountApplied,
            IrreversibleRedPeakHit: irreversibleRedPeakHit,
            LowestSafetyScore: lowestSafetyScore,
            LowestSafetyScoreElapsedSec: lowestSafetyScoreElapsedSec,
            LastModelScore: lastModelScore,
            LastModelConf: lastModelConf,
            LastModelSliceIndex: lastModelSliceIndex,
            LastDecisionRequestElapsedSec: lastDecisionRequestElapsedSec,
            DecisionCallsUsed: decisionCallsUsed,
            LastSafetyScore: finalSafetyScore,
            HasSpecificOrApiOrHostSuspiciousHit: hasSpecificApiOrHostSusp,
            GroupHitCounts: groupHitCounts,
            CustomGroupWeightTotals: customWeightTotals,
            AstaBenignRadar: astaBenignRadar,
            AstaMaliciousRadar: astaMaliciousRadar,
            StrongMaliciousAxes: [.. strongMaliciousAxes],
            CurrentBenignRadar: benignRadar,
            CurrentMaliciousRadar: maliciousRadar,
            HasUsedFirstCriticalBypass: updatedHasUsedFirstCriticalBypass,
            ObservedRadarRuleAxisBoosts: observedRadarBoosts,
            Window: state.Window,
            Checkpoint: state.Checkpoint);

        var sliceDto = new DetectionSliceDto(
            SliceIndex: input.SliceIndex,
            StartUtc: input.StartUtc,
            EndUtc: input.EndUtc,
            ActiveElapsedSec: Math.Round(activeElapsedSec, 2, MidpointRounding.AwayFromZero),
            SafetyScore: finalSafetyScore,
            SafetyDelta: safetyDelta,
            IsPartial: input.IsPartial,
            GapReason: input.GapReason,
            Source: sourceTag,
            Drivers: drivers.Count > 0 ? drivers : null);

        return new JuliusDecisionResult(
            State: updatedState,
            Slice: sliceDto,
            DeterministicScore: deterministicScore,
            ModelScore: effectiveModelScore,
            EffectiveModelConfidence: effectiveModelConfidence,
            EffectiveLambda: effectiveModelScore.HasValue ? 1.0 : 0.0,
            ShouldInvokeDecisionModel: shouldInvokeModel,
            ModelTriggerReason: triggerReason,
            IsReservedBudgetTrigger: isReservedTrigger,
            BenignRadarAxes: benignRadar,
            MaliciousRadarAxes: maliciousRadar);
    }

    /// <summary>
    /// Atomically backfills an asynchronous decision model response onto slice <paramref name="targetSliceIndex"/>
    /// and recomputes trailing unqueried slices <c>k+1..m</c> using posterior decay (<c>0.92^delta</c>),
    /// recalculating <c>SafetyScore</c>, <c>SafetyDelta</c>, lowest score, irreversible red-peak flag, and dual radar.
    /// </summary>
    public static JuliusBackfillResult ApplyAsyncModelBackfill(
        JuliusStateSnapshot currentState,
        int targetSliceIndex,
        JuliusModelAnswer modelAnswer,
        IReadOnlyList<JuliusBackfillSliceRecord> trailingSlices,
        int previousScoreBeforeTarget = 100,
        int? preTargetLowestSafetyScore = null,
        double? preTargetLowestElapsedSec = null,
        string? comparisonKey = null,
        bool limitedCoverage = false)
    {
        ArgumentNullException.ThrowIfNull(currentState);
        ArgumentNullException.ThrowIfNull(modelAnswer);
        ArgumentNullException.ThrowIfNull(trailingSlices);

        // A late response cannot supersede a newer observation or be applied to
        // only a suffix of an evicted window. Preserve the accepted state verbatim.
        if (targetSliceIndex < 0 || targetSliceIndex <= currentState.LastModelSliceIndex
            || trailingSlices.Count == 0 || trailingSlices[0].SliceIndex != targetSliceIndex)
        {
            return new JuliusBackfillResult(currentState, []);
        }

        if (!TryGetModelEstimate(modelAnswer, out double modelScore, out double modelConfidence))
        {
            return new JuliusBackfillResult(currentState, []);
        }

        var updatedSlices = new List<DetectionSliceDto>(trailingSlices.Count);
        int runningPrevScore = Math.Clamp(previousScoreBeforeTarget, 0, 100);
        int lowestScore;
        double lowestElapsed;
        if (preTargetLowestSafetyScore.HasValue)
        {
            lowestScore = Math.Clamp(preTargetLowestSafetyScore.Value, 0, 100);
            lowestElapsed = SanitizeNonNegativeFinite(preTargetLowestElapsedSec ?? 0.0);
        }
        else
        {
            lowestScore = Math.Clamp(currentState.LowestSafetyScore, 0, 100);
            lowestElapsed = SanitizeNonNegativeFinite(currentState.LowestSafetyScoreElapsedSec);
        }

        bool irreversibleRedPeakHit = currentState.IrreversibleRedPeakHit;
        int latestScore = currentState.LastSafetyScore;

        for (int i = 0; i < trailingSlices.Count; i++)
        {
            JuliusBackfillSliceRecord record = trailingSlices[i];
            int distance = record.SliceIndex - targetSliceIndex;
            bool fresh = distance == 0;
            bool held = CanHoldBackfill(trailingSlices[0], record);
            int fusedScore = fresh || held
                ? AstaScorePolicy.ApplyCeiling(modelScore, record.HardCeiling)
                : AstaScorePolicy.WithUnresolvedConcern(record.DeterministicScore, modelScore);

            if (record.HardCeiling <= HardCeilingKillChain)
            {
                irreversibleRedPeakHit = true;
            }

            if (record.IsFinalEvaluation)
            {
                JuliusStateSnapshot finalEvalState = currentState with
                {
                    HardCeiling = record.HardCeiling,
                    LastSafetyScore = fusedScore,
                    IrreversibleRedPeakHit = irreversibleRedPeakHit,
                };
                fusedScore = ComputeFinalSessionScore(finalEvalState);
            }

            int delta = fusedScore - runningPrevScore;
            runningPrevScore = fusedScore;
            latestScore = fusedScore;

            if (fusedScore < lowestScore)
            {
                lowestScore = fusedScore;
                lowestElapsed = SanitizeNonNegativeFinite(record.OriginalSlice.ActiveElapsedSec);
            }

            string source = fresh ? "decision_model" : held ? "posterior_carry" : "stale_model";
            updatedSlices.Add(record.OriginalSlice with
            {
                SafetyScore = fusedScore,
                SafetyDelta = delta,
                Source = source,
                // The score above includes policy. Only the requested slice received a
                // model answer, even if its effect carries into the following intervals.
                ModelEstimate = fresh && comparisonKey is not null
                    ? JuliusEstimateFactory.Create(modelAnswer, comparisonKey, limitedCoverage)
                    : null,
            });
        }

        JuliusBackfillSliceRecord latest = trailingSlices[^1];
        int age = latest.SliceIndex - targetSliceIndex;
        bool expired = age != 0 && !CanHoldBackfill(trailingSlices[0], latest);
        var astaBenign = CreateAxisScoreMap(DetectionRadarAxes.BenignKeys, currentState.AstaBenignRadar);
        var astaMalicious = CreateAxisScoreMap(DetectionRadarAxes.MaliciousKeys, currentState.AstaMaliciousRadar);
        var strongAxes = new HashSet<string>(currentState.StrongMaliciousAxes ?? [], StringComparer.OrdinalIgnoreCase);

        (IReadOnlyList<DetectionRadarAxisDto> benignRadar, IReadOnlyList<DetectionRadarAxisDto> maliciousRadar) =
            FuseDualRadar(
                astaBenign,
                astaMalicious,
                strongAxes,
                currentState.CurrentBenignRadar,
                currentState.CurrentMaliciousRadar,
                expired ? null : modelAnswer,
                expired ? 0 : DecayedConfidence(modelConfidence, age),
                targetSliceIndex);

        JuliusStateSnapshot updatedState = currentState with
        {
            LastModelScore = modelScore,
            LastModelConf = modelConfidence,
            LastModelSliceIndex = targetSliceIndex,
            LastSafetyScore = latestScore,
            LowestSafetyScore = lowestScore,
            LowestSafetyScoreElapsedSec = lowestElapsed,
            IrreversibleRedPeakHit = irreversibleRedPeakHit,
            CurrentBenignRadar = benignRadar,
            CurrentMaliciousRadar = maliciousRadar,
        };

        return new JuliusBackfillResult(updatedState, updatedSlices);
    }

    /// <summary>
    /// Independent model header. The service appends only normalized observations. Neither historical
    /// scores nor rule-derived values (including the benign count and signal severities) are evidence.
    /// </summary>
    public static string BuildZeroGuestStringDecisionInput(JuliusStateSnapshot state, JuliusSliceInput input)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(input);

        return string.Create(CultureInfo.InvariantCulture,
            $"SANDBOX_OBSERVATIONS_V2\nslice={input.SliceIndex} active_sec={SanitizeNonNegativeFinite(state.ActiveElapsedSec):F1} final={(input.IsFinalEvaluation ? 1 : 0)} partial={(input.IsPartial ? 1 : 0)} critical_gap={(input.IsCriticalPartial ? 1 : 0)} host_tamper={(input.HasHostVerifiedTamper ? 1 : 0)}\ncurrent_window_all_sources process_records={input.ProcessCount} file_changes={input.FileMutationCount} persistence_writes={input.RegistryPersistenceCount} net_allowed={input.NetworkExternalCount} net_blocked={input.BlockedNetworkCount}\n");
    }

    public const double EstimateLifetimeSeconds = 15.0;

    private static bool CanHoldBackfill(JuliusBackfillSliceRecord target, JuliusBackfillSliceRecord current) =>
        CanHold(current.SliceIndex - target.SliceIndex, current.IsFinalEvaluation)
        && (current.HostElapsedSeconds - target.HostElapsedSeconds is null or (>= 0 and < EstimateLifetimeSeconds));

    // Never extend a live estimate past two subsequent slices, even at high cadence.
    // A final window always needs its own answer.
    private static bool CanHold(int distance, bool final) => !final && distance is 1 or 2;

    public static double DecayedConfidence(double confidence, int subsequentSlices) =>
        confidence * Math.Pow(PosteriorDecayPerActiveSlice, Math.Max(0, subsequentSlices));

    private static (bool ShouldInvoke, string? Reason, bool IsReservedTrigger) EvaluateModelTrigger(
        bool answered,
        int callsUsed,
        int budget,
        double elapsed,
        double? lastRequest,
        bool active,
        bool hostTamper,
        bool sensorSignal,
        bool bypassUsed,
        bool final,
        bool? novel,
        double? secondsSinceDispatch,
        bool finalSpent)
    {
        if (answered || callsUsed >= budget || (final && finalSpent))
        {
            return (false, null, false);
        }

        if (final)
        {
            return (true, "final_evaluation", true);
        }

        // Even repeated host signals cannot spend the final slot.
        if (callsUsed >= budget - 1)
        {
            return (false, null, false);
        }

        double sinceRequest = secondsSinceDispatch
            ?? (lastRequest.HasValue ? elapsed - lastRequest.Value : double.PositiveInfinity);
        if (hostTamper && (!bypassUsed || sinceRequest >= MinDecisionIntervalSeconds))
        {
            return (true, "host_observation", true);
        }

        if (callsUsed >= Math.Max(1, budget - ReservedHighRiskBudget))
        {
            return (false, null, false);
        }

        if (sensorSignal && sinceRequest >= MinDecisionIntervalSeconds)
        {
            return (true, "sensor_observation", false);
        }

        // The standalone caller can omit novelty and retain the legacy cadence.
        // The service coalesces active repeats and sends new observations sooner.
        if (active && novel == true && sinceRequest >= MinDecisionIntervalSeconds)
        {
            return (true, "new_observation", false);
        }

        double heartbeat = novel == false ? 60.0 : ActiveHeartbeatIntervalSeconds;
        return active && sinceRequest >= heartbeat
            ? (true, "active_heartbeat", false)
            : (false, null, false);
    }

    private static void UpdateDeterministicRadarForFinding(
        JuliusFindingInput finding,
        TelemetryTrustLevel effectiveTrust,
        Dictionary<string, double> observedRadarBoosts,
        Dictionary<string, double> astaBenignRadar,
        Dictionary<string, double> astaMaliciousRadar,
        HashSet<string> strongMaliciousAxes)
    {
        string ruleToken = !string.IsNullOrWhiteSpace(finding.RuleId)
            ? finding.RuleId.Trim()
            : finding.GroupKey;

        if (finding.BenignAxes is { Count: > 0 })
        {
            double boost = finding.Severity == TelemetrySignalSeverity.Info ? 28.0 : 14.0;
            for (int i = 0; i < finding.BenignAxes.Count; i++)
            {
                string axis = finding.BenignAxes[i];
                if (!astaBenignRadar.TryGetValue(axis, out double current))
                {
                    continue;
                }

                double delta = RecordDeduplicatedRadarBoost(observedRadarBoosts, "B", ruleToken, axis, boost);
                if (delta > 0.0)
                {
                    astaBenignRadar[axis] = Math.Min(100.0, current + delta);
                }
            }
        }

        if (finding.MaliciousAxes is { Count: > 0 } && finding.Severity != TelemetrySignalSeverity.Info)
        {
            double boost = GetMaliciousAxisBoost(finding.Layer, finding.Severity, effectiveTrust);
            for (int i = 0; i < finding.MaliciousAxes.Count; i++)
            {
                string axis = finding.MaliciousAxes[i];
                if (!astaMaliciousRadar.TryGetValue(axis, out double current))
                {
                    continue;
                }

                double delta = RecordDeduplicatedRadarBoost(observedRadarBoosts, "M", ruleToken, axis, boost);
                double next = Math.Min(100.0, current + delta);
                if (finding.IsStrong && finding.Layer != AstaRuleLayer.Custom
                    && (finding.IsIrreversibleCeiling30 || effectiveTrust == TelemetryTrustLevel.HostVerified))
                {
                    strongMaliciousAxes.Add(axis);
                    next = Math.Max(next, StrongMaliciousAxisFloor);
                }

                astaMaliciousRadar[axis] = next;
            }
        }
    }

    private static double RecordDeduplicatedRadarBoost(
        Dictionary<string, double> observedRadarBoosts,
        string directionPrefix,
        string ruleToken,
        string axis,
        double candidateBoost)
    {
        double safeBoost = SanitizeNonNegativeFinite(candidateBoost);
        if (safeBoost <= 0.0)
        {
            return 0.0;
        }

        string key = string.Concat(directionPrefix, ":", ruleToken, "|", axis);
        if (observedRadarBoosts.TryGetValue(key, out double previousBoost))
        {
            if (safeBoost <= previousBoost)
            {
                return 0.0;
            }

            observedRadarBoosts[key] = safeBoost;
            return safeBoost - previousBoost;
        }

        if (observedRadarBoosts.Count >= MaxTrackedRadarRuleAxisKeys)
        {
            return 0.0;
        }

        observedRadarBoosts[key] = safeBoost;
        return safeBoost;
    }

    private static double GetMaliciousAxisBoost(
        AstaRuleLayer layer,
        TelemetrySignalSeverity severity,
        TelemetryTrustLevel trustLevel)
    {
        if (trustLevel == TelemetryTrustLevel.HostVerified && layer != AstaRuleLayer.Custom)
        {
            return severity >= TelemetrySignalSeverity.High ? 75.0 : 45.0;
        }

        return layer switch
        {
            AstaRuleLayer.Specific => severity >= TelemetrySignalSeverity.High ? 60.0 : 45.0,
            AstaRuleLayer.ApiHook => severity >= TelemetrySignalSeverity.High ? 45.0 : 32.0,
            AstaRuleLayer.Custom => 25.0,
            _ => severity >= TelemetrySignalSeverity.High ? 30.0 : 20.0,
        };
    }

    private static (IReadOnlyList<DetectionRadarAxisDto> Benign, IReadOnlyList<DetectionRadarAxisDto> Malicious) FuseDualRadar(
        Dictionary<string, double> astaBenignRadar,
        Dictionary<string, double> astaMaliciousRadar,
        HashSet<string> strongMaliciousAxes,
        IReadOnlyList<DetectionRadarAxisDto>? previousBenignRadar,
        IReadOnlyList<DetectionRadarAxisDto>? previousMaliciousRadar,
        JuliusModelAnswer? modelAnswer,
        double effectiveModelConfidence,
        int? modelSliceIndex)
    {
        double weight = double.IsFinite(effectiveModelConfidence)
            ? RadarFusionWeight * Math.Clamp(effectiveModelConfidence, 0.0, 1.0)
            : 0.0;
        return (
            BuildGroup(DetectionRadarAxes.BenignKeys, astaBenignRadar,
                previousBenignRadar, modelAnswer?.BenignAxisProbabilities, null),
            BuildGroup(DetectionRadarAxes.MaliciousKeys, astaMaliciousRadar,
                previousMaliciousRadar, modelAnswer?.MaliciousAxisProbabilities, strongMaliciousAxes));

        List<DetectionRadarAxisDto> BuildGroup(
            IReadOnlyList<string> keys,
            Dictionary<string, double> rules,
            IReadOnlyList<DetectionRadarAxisDto>? prior,
            IReadOnlyDictionary<string, double>? observed,
            HashSet<string>? strong)
        {
            var axes = new List<DetectionRadarAxisDto>(keys.Count);
            foreach (string key in keys)
            {
                double baseline = rules.GetValueOrDefault(key);
                bool floor = strong?.Contains(key) == true;
                double? probability = null;
                if (weight > 0 && modelSliceIndex is >= 0)
                {
                    if (observed is not null && observed.TryGetValue(key, out double value) && value is >= 0 and <= 1)
                    {
                        probability = value;
                    }
                    else if (modelAnswer is null && prior is not null)
                    {
                        // Carry only a known probability from the same accepted answer.
                        // A legacy fused value or a missing field in a fresh reply is not a probability.
                        foreach (DetectionRadarAxisDto previous in prior)
                        {
                            if (previous.AxisKey == key && previous.ModelSliceIndex == modelSliceIndex
                                && previous.ModelProbability is >= 0 and <= 1)
                            {
                                probability = previous.ModelProbability;
                                break;
                            }
                        }
                    }
                }

                double combined = probability is double q ? (1 - weight) * baseline + weight * 100 * q : baseline;
                int score = RoundScore(floor ? Math.Max(StrongMaliciousAxisFloor, combined) : combined);
                axes.Add(new DetectionRadarAxisDto(key, score, floor, RoundScore(baseline),
                    probability, probability.HasValue ? modelSliceIndex : null));
            }

            return axes;
        }

        static int RoundScore(double value) =>
            Math.Clamp((int)Math.Round(value, MidpointRounding.AwayFromZero), 0, 100);
    }

    private static double SanitizeNonNegativeFinite(double value) =>
        double.IsFinite(value) && value > 0.0 ? value : 0.0;

    private static Dictionary<string, double> CreateFiniteNonNegativeMap(
        IReadOnlyDictionary<string, double>? existing,
        StringComparer comparer)
    {
        var map = new Dictionary<string, double>(comparer);
        if (existing is null)
        {
            return map;
        }

        foreach ((string key, double value) in existing)
        {
            if (!string.IsNullOrEmpty(key) && double.IsFinite(value) && value > 0.0)
            {
                map[key] = value;
            }
        }

        return map;
    }

    private static Dictionary<string, double> CreateAxisScoreMap(
        IReadOnlyList<string> keys,
        IReadOnlyDictionary<string, double>? existing)
    {
        var map = new Dictionary<string, double>(keys.Count, StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < keys.Count; i++)
        {
            string key = keys[i];
            double value = existing is not null
                && existing.TryGetValue(key, out double score)
                && double.IsFinite(score)
                ? Math.Clamp(score, 0.0, 100.0)
                : 0.0;
            map[key] = value;
        }

        return map;
    }

    private static string BuildGroupCompositeKey(
        AstaRuleLayer layer,
        string groupKey,
        string executionTreeGroup) =>
        string.Concat(((int)layer).ToString(CultureInfo.InvariantCulture), ":", groupKey, "|", executionTreeGroup);
}
