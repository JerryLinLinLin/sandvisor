using System.Globalization;
using System.Text;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Detection;

/// <summary>
/// Non-monotonic <c>100 -&gt; 0</c> sandbox safety scoring engine and 12-axis dual-radar fusion
/// calculator (<c>Julius</c>). Implements dual-track anti-sleep risk accumulation
/// (<c>R_persist</c> + <c>R_burst</c>), session-cumulative marginal log increments, 2-tier
/// irreversible anti-whitewash ceilings (<c>30</c> / <c>45</c>), calibrated 4-class risk fusion
/// with normalized entropy confidence, posterior carry-forward, async slice backfill, reserved
/// decision-call budgeting, and zero-guest-string decision prompt assembly.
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
    public const double LowConfidencePrimaryAxisCap = 25.0;
    public const double CardinalityAxisThreshold = 15.0;
    public const double CardinalityBoostTwoAxes = 1.15;
    public const double CardinalityBoostThreePlusAxes = 1.25;
    public const double DecisionSlidingWindowSeconds = 600.0;
    private const int MaxProcessContextLinesInPrompt = 8;
    private const int MaxPublisherOrgChars = 64;

    private const double Alpha = 0.20;
    private const double TrustMultiplierHostVerified = 1.25;
    private const double TrustMultiplierGuestReported = 1.00;
    private const double CrossProcessBeta = 0.85;
    private const int MaxMarginalCount = 256;
    private const double CustomRuleWeightCap = 25.0;
    private const double MaxEffectiveBurstDeltaSeconds = 15.0;
    private const double BurstHalfLifeSeconds = 60.0;
    private const double BenignDiscountRate = 0.20;
    private const double RiskScaleDivisor = 65.0;
    private const double LambdaMaxZeroAstaSuspicious = 0.85;
    private const double LambdaMaxWithAstaSuspicious = 0.70;
    private const double CriticalPartialAttenuation = 0.30;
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
        if (sum <= 0.0)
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

        // Ordinal median-band protection: an ambiguous 4-class distribution may not drag the model
        // score into the Malicious zone (<= 39) unless p(malicious) strictly exceeds 50%.
        if (p3 <= 0.50 && score < SuspiciousThreshold)
        {
            score = SuspiciousThreshold;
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

    public static int CountCallsInSlidingWindow(
        IReadOnlyList<double>? recentDecisionCallElapsedSecs,
        double activeElapsedSec,
        int legacyDecisionCallsUsed)
    {
        if (recentDecisionCallElapsedSecs is null)
        {
            return Math.Max(0, legacyDecisionCallsUsed);
        }

        double safeNow = SanitizeNonNegativeFinite(activeElapsedSec);
        int count = 0;
        for (int i = 0; i < recentDecisionCallElapsedSecs.Count; i++)
        {
            double ts = recentDecisionCallElapsedSecs[i];
            if (double.IsFinite(ts)
                && ts >= 0.0
                && ts <= safeNow + 0.001
                && (safeNow - ts) <= DecisionSlidingWindowSeconds)
            {
                count++;
            }
        }

        return count;
    }

    public static List<double> AppendAndPruneSlidingWindowCall(
        IReadOnlyList<double>? existing,
        double activeElapsedSec,
        int maxTrackedCalls = DefaultDecisionCallBudget)
    {
        double safeNow = SanitizeNonNegativeFinite(activeElapsedSec);
        int cap = Math.Max(1, maxTrackedCalls);
        var updated = new List<double>(Math.Min(cap, (existing?.Count ?? 0) + 1));

        if (existing is not null)
        {
            for (int i = 0; i < existing.Count; i++)
            {
                double ts = existing[i];
                if (double.IsFinite(ts)
                    && ts >= 0.0
                    && ts <= safeNow + 0.001
                    && (safeNow - ts) <= DecisionSlidingWindowSeconds)
                {
                    updated.Add(ts);
                }
            }
        }

        updated.Add(safeNow);
        if (updated.Count > cap)
        {
            updated.RemoveRange(0, updated.Count - cap);
        }

        return updated;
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
        var lowConfidencePrimaryAxisRisk = CreateFiniteNonNegativeMap(state.LowConfidencePrimaryAxisRisk, StringComparer.OrdinalIgnoreCase);
        var primaryMaliciousAxisRisk = CreateFiniteNonNegativeMap(state.PrimaryMaliciousAxisRisk, StringComparer.OrdinalIgnoreCase);
        var astaBenignRadar = CreateAxisScoreMap(DetectionRadarAxes.BenignKeys, state.AstaBenignRadar);
        var astaMaliciousRadar = CreateAxisScoreMap(DetectionRadarAxes.MaliciousKeys, state.AstaMaliciousRadar);
        var strongMaliciousAxes = new HashSet<string>(
            state.StrongMaliciousAxes ?? [],
            StringComparer.OrdinalIgnoreCase);

        double deltaPersist = 0.0;
        double deltaBurst = 0.0;
        int hardCeiling = Math.Clamp(state.HardCeiling, HardCeilingKillChain, 100);
        bool hasSpecificApiOrHostSusp = state.HasSpecificOrApiOrHostSuspiciousHit;
        bool hasNewSuspiciousFinding = false;
        bool hasCriticalFinding = false;
        bool hasNewCriticalFinding = false;
        bool hasGenuineCeilingDrop = false;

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

            double wBase = finding.Severity == TelemetrySignalSeverity.Info
                ? 0.0
                : (finding.BaseWeight is { } explicitWeight && double.IsFinite(explicitWeight) && explicitWeight >= 0.0
                    ? (finding.Layer == AstaRuleLayer.Custom
                        ? Math.Min(explicitWeight, CustomRuleWeightCap)
                        : explicitWeight)
                    : GetBaseWeight(finding.Layer, finding.Severity, effectiveTrust));
            if (wBase <= 0.0)
            {
                continue;
            }

            hasNewSuspiciousFinding = true;
            if (finding.Layer is AstaRuleLayer.Specific or AstaRuleLayer.ApiHook
                || effectiveTrust == TelemetryTrustLevel.HostVerified)
            {
                hasSpecificApiOrHostSusp = true;
            }

            string groupCompositeKey = BuildGroupCompositeKey(finding.Layer, finding.GroupKey, finding.ExecutionTreeGroup);
            int nOld = groupHitCounts.GetValueOrDefault(groupCompositeKey, 0);
            int nNew = checked(nOld + addedCount);
            groupHitCounts[groupCompositeKey] = nNew;

            if (finding.Severity == TelemetrySignalSeverity.Critical)
            {
                hasCriticalFinding = true;
                if (nOld == 0)
                {
                    hasNewCriticalFinding = true;
                }
            }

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

            // Apply scoped Authenticode trust damping multiplier (strictly post-match, never > 1.0).
            if (deltaW > 0.0
                && finding.TrustDampingMultiplier is { } dampingMult
                && double.IsFinite(dampingMult)
                && dampingMult > 0.0
                && dampingMult < 1.0)
            {
                deltaW *= dampingMult;
            }

            // Primary-axis-only low-confidence risk cap (25.0) for Generic and non-strong ApiHook
            // findings so noisy single-axis generic bursts cannot push deterministic score into Malicious.
            // Specific chains, HostVerified signals, and truly strong ApiHook rules remain uncapped.
            string? explicitPrimaryMaliciousAxis = ResolveExplicitPrimaryMaliciousAxis(finding);
            bool isLowConfidenceCapped = effectiveTrust != TelemetryTrustLevel.HostVerified
                && (finding.Layer == AstaRuleLayer.Generic
                    || (finding.Layer == AstaRuleLayer.ApiHook && !finding.IsStrong));

            if (deltaW > 0.0 && isLowConfidenceCapped)
            {
                string lowConfCapKey = ResolveLowConfidenceCapKey(finding, explicitPrimaryMaliciousAxis);
                double usedOnAxis = lowConfidencePrimaryAxisRisk.GetValueOrDefault(lowConfCapKey, 0.0);
                double axisHeadroom = Math.Max(0.0, LowConfidencePrimaryAxisCap - usedOnAxis);
                deltaW = Math.Min(deltaW, axisHeadroom);
                lowConfidencePrimaryAxisRisk[lowConfCapKey] = usedOnAxis + deltaW;
            }

            if (deltaW > 0.0)
            {
                if (explicitPrimaryMaliciousAxis is not null)
                {
                    primaryMaliciousAxisRisk[explicitPrimaryMaliciousAxis] =
                        primaryMaliciousAxisRisk.GetValueOrDefault(explicitPrimaryMaliciousAxis, 0.0) + deltaW;
                }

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

            int previousCeiling = hardCeiling;
            if (finding.Layer != AstaRuleLayer.Custom)
            {
                if (finding.IsIrreversibleCeiling30)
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

            if (hardCeiling < previousCeiling)
            {
                hasGenuineCeilingDrop = true;
            }
        }

        if (input.HasHostVerifiedTamper)
        {
            hasSpecificApiOrHostSusp = true;
            if (hardCeiling > HardCeilingKillChain)
            {
                hardCeiling = HardCeilingKillChain;
                hasGenuineCeilingDrop = true;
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

        // Multi-axis cardinality boost computed fresh on rEff (NEVER mutating cumulative rPersist/rBurst).
        // Only primary malicious axes with independent accumulated risk >= 15.0 count so a single rule
        // with secondary axis contributions can never trigger multi-axis amplification.
        int activePrimaryMaliciousAxes = CountActivePrimaryMaliciousAxes(primaryMaliciousAxisRisk);
        double cardinalityBoost = activePrimaryMaliciousAxes >= 3
            ? CardinalityBoostThreePlusAxes
            : (activePrimaryMaliciousAxes >= 2 ? CardinalityBoostTwoAxes : 1.0);

        double rEff = cardinalityBoost * (1.0 - effectiveBenignDiscount) * (rPersist + rBurst);
        double rawDet = 100.0 * Math.Exp(-rEff / RiskScaleDivisor);
        int deterministicScore = Math.Clamp(
            (int)Math.Round(Math.Min(hardCeiling, rawDet), MidpointRounding.AwayFromZero),
            0,
            hardCeiling);

        // Step C: Calibrated 4-class fusion, posterior carry-forward, and 12-axis dual radar.
        double? lastModelScore = state.LastModelScore is { } carriedScore && double.IsFinite(carriedScore)
            ? Math.Clamp(carriedScore, 0.0, 100.0)
            : null;
        double? lastModelConf = state.LastModelConf is { } carriedConf && double.IsFinite(carriedConf)
            ? Math.Clamp(carriedConf, 0.0, 1.0)
            : null;
        int? lastModelSliceIndex = state.LastModelSliceIndex;
        int decisionCallsUsed = state.DecisionCallsUsed;
        IReadOnlyList<double>? recentDecisionCalls = state.RecentDecisionCallElapsedSecs;
        double? lastDecisionRequestElapsedSec = state.LastDecisionRequestElapsedSec is { } carriedReqElapsed
            && double.IsFinite(carriedReqElapsed)
            && carriedReqElapsed >= 0.0
            ? carriedReqElapsed
            : null;

        double effectiveModelConfidence = 0.0;
        double? effectiveModelScore = null;
        string sourceTag = "offline";

        if (modelAnswer is not null)
        {
            (double modelScore, double modelConfidence) = ComputeModelScoreAndConfidence(
                modelAnswer.BenignProbability,
                modelAnswer.LowRiskProbability,
                modelAnswer.SuspiciousProbability,
                modelAnswer.MaliciousProbability);

            lastModelScore = double.IsFinite(modelScore) ? Math.Clamp(modelScore, 0.0, 100.0) : 0.0;
            lastModelConf = double.IsFinite(modelConfidence) ? Math.Clamp(modelConfidence, 0.0, 1.0) : 0.0;
            lastModelSliceIndex = input.SliceIndex;
            lastDecisionRequestElapsedSec = activeElapsedSec;
            decisionCallsUsed = checked(decisionCallsUsed + 1);
            recentDecisionCalls = AppendAndPruneSlidingWindowCall(
                recentDecisionCalls,
                activeElapsedSec,
                Math.Max(ReservedHighRiskBudget, decisionCallBudget));

            effectiveModelScore = lastModelScore;
            effectiveModelConfidence = lastModelConf.Value;
            sourceTag = "decision_model";
        }
        else if (lastModelScore.HasValue && lastModelConf.HasValue && lastModelSliceIndex.HasValue)
        {
            // Never let a stale benign posterior carry-forward mask a newly arriving Specific/ApiHook
            // malicious slice (e.g., sleep-then-attack payload): drop to offline deterministic score so
            // verdictTransitioned fires and triggers an immediate fresh Decision Model evaluation.
            bool suppressStaleBenignCarry = lastModelScore.Value >= SafeThreshold
                && hasNewSuspiciousFinding
                && hasSpecificApiOrHostSusp
                && deterministicScore < SuspiciousThreshold;
            if (!suppressStaleBenignCarry)
            {
                int deltaActiveSlices = Math.Max(0, input.SliceIndex - lastModelSliceIndex.Value);
                double decayedConf = lastModelConf.Value * Math.Pow(PosteriorDecayPerActiveSlice, deltaActiveSlices);
                effectiveModelConfidence = double.IsFinite(decayedConf) ? Math.Clamp(decayedConf, 0.0, 1.0) : 0.0;
                effectiveModelScore = lastModelScore.Value;
                sourceTag = effectiveModelConfidence >= 0.05 ? "posterior_carry" : "offline";
            }
        }

        bool hasAnyAstaSuspicious = (rPersist + rBurst) > 0.0001 || hasSpecificApiOrHostSusp;
        double effectiveLambda = ComputeAdaptiveLambda(
            hasAnyAstaSuspicious,
            effectiveModelConfidence,
            input.IsCriticalPartial);

        // Anti-whitewash fusion cap: neither an external model nor carried posterior may lift a
        // confirmed multi-axis malicious session (Specific/ApiHook/HostVerified across >= 2 primary
        // malicious axes with deterministicScore < 40) back into Safe (>= 75).
        int effectiveFusionCeiling = ComputeEffectiveFusionCeiling(
            hardCeiling,
            hasSpecificApiOrHostSusp,
            activePrimaryMaliciousAxes,
            deterministicScore);

        int finalSafetyScore = effectiveModelScore.HasValue
            && double.IsFinite(effectiveModelScore.Value)
            && effectiveLambda > 0.0
            ? Math.Clamp(
                (int)Math.Round(
                    ((1.0 - effectiveLambda) * deterministicScore) + (effectiveLambda * effectiveModelScore.Value),
                    MidpointRounding.AwayFromZero),
                0,
                effectiveFusionCeiling)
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
                effectiveModelConfidence);

        bool irreversibleRedPeakHit = state.IrreversibleRedPeakHit
            || (finalSafetyScore < SuspiciousThreshold && hasSpecificApiOrHostSusp);

        int lowestSafetyScore = Math.Clamp(state.LowestSafetyScore, 0, 100);
        double lowestSafetyScoreElapsedSec = SanitizeNonNegativeFinite(state.LowestSafetyScoreElapsedSec);
        if (finalSafetyScore < lowestSafetyScore)
        {
            lowestSafetyScore = finalSafetyScore;
            lowestSafetyScoreElapsedSec = activeElapsedSec;
        }

        // Determine whether an async decision model call should be triggered for this slice.
        DetectionVerdict previousVerdict = ClassifyVerdict(state.LastSafetyScore);
        DetectionVerdict currentVerdict = ClassifyVerdict(finalSafetyScore);
        bool verdictTransitioned = currentVerdict != previousVerdict;

        int slidingWindowCallsUsed = CountCallsInSlidingWindow(
            recentDecisionCalls,
            activeElapsedSec,
            decisionCallsUsed);

        (bool shouldInvokeModel, string? triggerReason, bool isReservedTrigger) = EvaluateModelTrigger(
            modelAlreadyProvidedForSlice: modelAnswer is not null,
            decisionCallsUsed: slidingWindowCallsUsed,
            decisionCallBudget: Math.Max(ReservedHighRiskBudget, decisionCallBudget),
            activeElapsedSec: activeElapsedSec,
            lastDecisionRequestElapsedSec: lastDecisionRequestElapsedSec,
            isActiveSlice: input.IsActiveSlice,
            hasNewSuspiciousFinding: hasNewSuspiciousFinding,
            hasCriticalFinding: hasCriticalFinding,
            hasNewCriticalFinding: hasNewCriticalFinding,
            hasGenuineCeilingDrop: hasGenuineCeilingDrop,
            hasUsedFirstCriticalBypass: state.HasUsedFirstCriticalBypass,
            verdictTransitioned: verdictTransitioned,
            isFinalEvaluation: input.IsFinalEvaluation);

        bool updatedHasUsedFirstCriticalBypass = state.HasUsedFirstCriticalBypass
            || (hasCriticalFinding && (modelAnswer is not null || shouldInvokeModel));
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
            LowConfidencePrimaryAxisRisk: lowConfidencePrimaryAxisRisk,
            PrimaryMaliciousAxisRisk: primaryMaliciousAxisRisk,
            RecentDecisionCallElapsedSecs: recentDecisionCalls);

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
            EffectiveLambda: effectiveLambda,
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
        double? preTargetLowestElapsedSec = null)
    {
        ArgumentNullException.ThrowIfNull(currentState);
        ArgumentNullException.ThrowIfNull(modelAnswer);
        ArgumentNullException.ThrowIfNull(trailingSlices);

        (double rawModelScore, double rawModelConfidence) = ComputeModelScoreAndConfidence(
            modelAnswer.BenignProbability,
            modelAnswer.LowRiskProbability,
            modelAnswer.SuspiciousProbability,
            modelAnswer.MaliciousProbability);
        double modelScore = double.IsFinite(rawModelScore) ? Math.Clamp(rawModelScore, 0.0, 100.0) : 0.0;
        double modelConfidence = double.IsFinite(rawModelConfidence) ? Math.Clamp(rawModelConfidence, 0.0, 1.0) : 0.0;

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

        // When backfilling from Slice 0, recompute IrreversibleRedPeakHit strictly from the
        // backfilled slice sequence so Slice 0 timeline scores and session-level verdict stay consistent.
        bool irreversibleRedPeakHit = targetSliceIndex <= 0 ? false : currentState.IrreversibleRedPeakHit;
        int latestScore = currentState.LastSafetyScore;

        for (int i = 0; i < trailingSlices.Count; i++)
        {
            JuliusBackfillSliceRecord record = trailingSlices[i];
            int deltaSlices = Math.Max(0, record.SliceIndex - targetSliceIndex);
            double cEff = modelConfidence * Math.Pow(PosteriorDecayPerActiveSlice, deltaSlices);
            double lambda = ComputeAdaptiveLambda(record.HadAnyAstaSuspicious, cEff, record.IsCriticalPartial);
            int fusionCeiling = ComputeEffectiveFusionCeiling(
                record.HardCeiling,
                record.HadSpecificApiOrHostSuspicious,
                record.ActivePrimaryMaliciousAxes,
                record.DeterministicScore);

            int fusedScore = Math.Clamp(
                (int)Math.Round(
                    ((1.0 - lambda) * record.DeterministicScore) + (lambda * modelScore),
                    MidpointRounding.AwayFromZero),
                0,
                fusionCeiling);

            if (fusedScore < SuspiciousThreshold && record.HadSpecificApiOrHostSuspicious)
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

            string source = deltaSlices == 0 ? "decision_model" : "posterior_carry";
            updatedSlices.Add(record.OriginalSlice with
            {
                SafetyScore = fusedScore,
                SafetyDelta = delta,
                Source = source,
            });
        }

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
                modelAnswer,
                modelConfidence);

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
    /// Builds a compact (<c>&lt;= 4 KiB</c>) host-authored decision input containing strictly
    /// rule identifiers, layers, severities, ATT&amp;CK IDs, trust levels, and numeric counters.
    /// Zero raw guest strings (paths, command lines, domains, filenames, or custom titles) are ever emitted.
    /// </summary>
    public static string BuildZeroGuestStringDecisionInput(
        JuliusStateSnapshot state,
        JuliusSliceInput input,
        IReadOnlyList<JuliusFindingInput>? sessionFindings = null)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(input);

        var sb = new StringBuilder(1024);
        sb.AppendLine("SANDBOX_BEHAVIOR_STATE_V1");
        sb.AppendFormat(
            CultureInfo.InvariantCulture,
            "slice={0} active_sec={1:F1} ceiling={2} persist_risk={3:F1} burst_risk={4:F1} partial={5} crit_partial={6} host_tamper={7}",
            input.SliceIndex,
            SanitizeNonNegativeFinite(state.ActiveElapsedSec),
            state.HardCeiling,
            SanitizeNonNegativeFinite(state.PersistRisk),
            SanitizeNonNegativeFinite(state.BurstRisk),
            input.IsPartial ? 1 : 0,
            input.IsCriticalPartial ? 1 : 0,
            input.HasHostVerifiedTamper ? 1 : 0);
        sb.AppendLine();

        sb.AppendFormat(
            CultureInfo.InvariantCulture,
            "counts proc={0} file_mut={1} reg_persist={2} net_ext={3} net_blocked={4} api_susp={5} sig_high={6} benign_feat={7}",
            input.ProcessCount,
            input.FileMutationCount,
            input.RegistryPersistenceCount,
            input.NetworkExternalCount,
            input.BlockedNetworkCount,
            input.ApiSuspiciousCount,
            input.SignalHighCriticalCount,
            input.CumulativeBenignFeatureCount);
        sb.AppendLine();

        // Compact host-authored per-axis primary risk summary & active multi-axis cardinality.
        int activeAxes = CountActivePrimaryMaliciousAxes(state.PrimaryMaliciousAxisRisk);
        if (state.PrimaryMaliciousAxisRisk is { Count: > 0 } axisMap)
        {
            var axisLine = new StringBuilder(128);
            axisLine.AppendFormat(CultureInfo.InvariantCulture, "axes active={0}", activeAxes);
            for (int i = 0; i < DetectionRadarAxes.MaliciousKeys.Count; i++)
            {
                string axisKey = DetectionRadarAxes.MaliciousKeys[i];
                if (axisMap.TryGetValue(axisKey, out double risk) && double.IsFinite(risk) && risk > 0.05)
                {
                    axisLine.AppendFormat(CultureInfo.InvariantCulture, " {0}={1:F1}", axisKey, risk);
                }
            }

            sb.AppendLine(axisLine.ToString());
        }

        // Strict zero-attacker-text process trust context: ONLY CA-verified publisher org (when
        // signatureValid == true) and host-authored enums. ZERO guest basenames/paths/cmdlines.
        if (input.ProcessContexts is { Count: > 0 } procContexts)
        {
            int written = 0;
            bool headerWritten = false;
            for (int i = 0; i < procContexts.Count && written < MaxProcessContextLinesInPrompt; i++)
            {
                JuliusProcessContextSummary ctx = procContexts[i];
                string trustToken = SanitizeHostAuthoredToken(ctx.TrustTier, 24);
                string dirToken = SanitizeDirBucketToken(ctx.DirBucket);
                string markerToken = SanitizeHostAuthoredToken(ctx.Marker, 16);
                string orgToken = SanitizeVerifiedPublisherOrg(ctx.VerifiedPublisherOrg);
                string anomToken = SanitizeHostAuthoredToken(ctx.SignatureAnomalies, 96);

                if (trustToken.Length == 0)
                {
                    continue;
                }

                var ctxLine = new StringBuilder(128);
                ctxLine.AppendFormat(
                    CultureInfo.InvariantCulture,
                    "- trust={0} dir={1} marker={2} lolbin={3} mixed={4}",
                    trustToken,
                    dirToken,
                    markerToken.Length > 0 ? markerToken : "None",
                    ctx.IsLolBin ? 1 : 0,
                    ctx.IsMixedTrust ? 1 : 0);

                if (orgToken.Length > 0)
                {
                    ctxLine.Append(" org=").Append(orgToken);
                }

                if (anomToken.Length > 0)
                {
                    ctxLine.Append(" anom=").Append(anomToken);
                }

                ctxLine.Append('\n');
                if (Encoding.UTF8.GetByteCount(sb.ToString()) + Encoding.UTF8.GetByteCount(ctxLine.ToString()) > MaxDecisionPromptUtf8Bytes - 1024)
                {
                    break;
                }

                if (!headerWritten)
                {
                    sb.AppendLine("PROC_CTX:");
                    headerWritten = true;
                }

                sb.Append(ctxLine);
                written++;
            }
        }

        IReadOnlyList<JuliusFindingInput> rawFindings = sessionFindings is { Count: > 0 }
            ? sessionFindings
            : input.Findings ?? [];

        if (rawFindings.Count > 0)
        {
            var prioritized = new List<JuliusFindingInput>(rawFindings.Count);
            for (int i = 0; i < rawFindings.Count; i++)
            {
                JuliusFindingInput f = rawFindings[i];
                bool isZeroWeightZeroRadarInfo = f.Severity == TelemetrySignalSeverity.Info
                    && (f.BaseWeight is null or <= 0.0)
                    && (f.BenignAxes is null or { Count: 0 })
                    && (f.BenignContributions is null or { Count: 0 })
                    && (f.MaliciousAxes is null or { Count: 0 })
                    && (f.MaliciousContributions is null or { Count: 0 });
                if (!isZeroWeightZeroRadarInfo)
                {
                    prioritized.Add(f);
                }
            }

            prioritized.Sort(static (a, b) =>
            {
                int cmp = b.Severity.CompareTo(a.Severity);
                if (cmp != 0)
                {
                    return cmp;
                }

                TelemetryTrustLevel trustA = a.Layer == AstaRuleLayer.Custom ? TelemetryTrustLevel.GuestReported : a.TrustLevel;
                TelemetryTrustLevel trustB = b.Layer == AstaRuleLayer.Custom ? TelemetryTrustLevel.GuestReported : b.TrustLevel;
                cmp = trustA.CompareTo(trustB);
                if (cmp != 0)
                {
                    return cmp;
                }

                cmp = b.IsStrong.CompareTo(a.IsStrong);
                if (cmp != 0)
                {
                    return cmp;
                }

                cmp = Math.Max(1, b.Occurrences).CompareTo(Math.Max(1, a.Occurrences));
                return cmp != 0 ? cmp : string.CompareOrdinal(a.RuleId, b.RuleId);
            });

            if (prioritized.Count > 0)
            {
                sb.AppendLine("RULES:");
                for (int i = 0; i < prioritized.Count; i++)
                {
                    JuliusFindingInput f = prioritized[i];
                    string safeRuleToken = f.Layer == AstaRuleLayer.Custom
                        ? "custom.rule"
                        : SanitizeHostAuthoredToken(f.RuleId, maxLength: 64);
                    TelemetryTrustLevel effectiveTrust = f.Layer == AstaRuleLayer.Custom
                        ? TelemetryTrustLevel.GuestReported
                        : f.TrustLevel;

                    var line = new StringBuilder(128);
                    line.AppendFormat(
                        CultureInfo.InvariantCulture,
                        "- id={0} layer={1} sev={2} trust={3} count={4} strong={5} xproc={6}",
                        safeRuleToken,
                        f.Layer,
                        f.Severity,
                        effectiveTrust,
                        Math.Max(1, f.Occurrences),
                        f.IsStrong ? 1 : 0,
                        f.IsCrossProcess ? 1 : 0);

                    if (f.AttckIds is { Count: > 0 })
                    {
                        line.Append(" attck=");
                        int appended = 0;
                        for (int a = 0; a < f.AttckIds.Count && appended < 4; a++)
                        {
                            string token = SanitizeHostAuthoredToken(f.AttckIds[a], maxLength: 16);
                            if (token.Length > 0)
                            {
                                if (appended > 0)
                                {
                                    line.Append(',');
                                }

                                line.Append(token);
                                appended++;
                            }
                        }
                    }

                    line.Append('\n');
                    if (Encoding.UTF8.GetByteCount(sb.ToString()) + Encoding.UTF8.GetByteCount(line.ToString()) > MaxDecisionPromptUtf8Bytes - 32)
                    {
                        sb.AppendLine("...truncated");
                        break;
                    }

                    sb.Append(line);
                }
            }
        }

        string text = sb.ToString();
        if (Encoding.UTF8.GetByteCount(text) <= MaxDecisionPromptUtf8Bytes)
        {
            return text;
        }

        // Defensive UTF-8 byte truncation.
        while (text.Length > 0 && Encoding.UTF8.GetByteCount(text) > MaxDecisionPromptUtf8Bytes)
        {
            text = text[..Math.Max(0, text.Length - 64)];
        }

        return text;
    }

    private static double ComputeAdaptiveLambda(
        bool hasAnyAstaSuspicious,
        double effectiveModelConfidence,
        bool isCriticalPartial)
    {
        if (!double.IsFinite(effectiveModelConfidence) || effectiveModelConfidence <= 0.0)
        {
            return 0.0;
        }

        double lambdaMax = hasAnyAstaSuspicious
            ? LambdaMaxWithAstaSuspicious
            : LambdaMaxZeroAstaSuspicious;
        double partialMultiplier = isCriticalPartial ? (1.0 - CriticalPartialAttenuation) : 1.0;
        return Math.Clamp(lambdaMax * effectiveModelConfidence * partialMultiplier, 0.0, 1.0);
    }

    private static (bool ShouldInvoke, string? Reason, bool IsReservedTrigger) EvaluateModelTrigger(
        bool modelAlreadyProvidedForSlice,
        int decisionCallsUsed,
        int decisionCallBudget,
        double activeElapsedSec,
        double? lastDecisionRequestElapsedSec,
        bool isActiveSlice,
        bool hasNewSuspiciousFinding,
        bool hasCriticalFinding,
        bool hasNewCriticalFinding,
        bool hasGenuineCeilingDrop,
        bool hasUsedFirstCriticalBypass,
        bool verdictTransitioned,
        bool isFinalEvaluation)
    {
        if (modelAlreadyProvidedForSlice || decisionCallsUsed >= decisionCallBudget)
        {
            return (false, null, false);
        }

        double elapsedSinceLastCall = lastDecisionRequestElapsedSec.HasValue
            ? activeElapsedSec - lastDecisionRequestElapsedSec.Value
            : double.PositiveInfinity;

        int normalBudgetLimit = Math.Max(0, decisionCallBudget - ReservedHighRiskBudget);

        // Reserved high-priority triggers may use the final 6 reserved calls.
        if (isFinalEvaluation)
        {
            return (true, "final_evaluation", true);
        }

        // Bypass the 10 s throttle ONLY on a genuine ceiling drop or the first-ever critical finding;
        // subsequent critical slices obey MinDecisionIntervalSeconds so repeated critical hits
        // cannot exhaust the 24-call budget in 24 s and starve final_evaluation.
        bool bypassThrottle = hasGenuineCeilingDrop || (hasNewCriticalFinding && !hasUsedFirstCriticalBypass);
        if (bypassThrottle)
        {
            return (true, "critical_or_ceiling_transition", true);
        }

        if (hasCriticalFinding && elapsedSinceLastCall >= MinDecisionIntervalSeconds)
        {
            return (true, "critical_or_ceiling_transition", true);
        }

        if (verdictTransitioned && elapsedSinceLastCall >= MinDecisionIntervalSeconds)
        {
            return (true, "verdict_transition", true);
        }

        if (decisionCallsUsed >= normalBudgetLimit)
        {
            return (false, null, false);
        }

        if (hasNewSuspiciousFinding && elapsedSinceLastCall >= MinDecisionIntervalSeconds)
        {
            return (true, "new_suspicious_finding", false);
        }

        if (isActiveSlice && elapsedSinceLastCall >= ActiveHeartbeatIntervalSeconds)
        {
            return (true, "active_heartbeat", false);
        }

        return (false, null, false);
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

        if (finding.BenignContributions is { Count: > 0 })
        {
            double defaultBoost = finding.Severity == TelemetrySignalSeverity.Info ? 28.0 : 14.0;
            for (int i = 0; i < finding.BenignContributions.Count; i++)
            {
                JuliusAxisContribution contribution = finding.BenignContributions[i];
                if (!astaBenignRadar.TryGetValue(contribution.Axis, out double current))
                {
                    continue;
                }

                double boost = contribution.Points > 0 ? contribution.Points : defaultBoost;
                double delta = RecordDeduplicatedRadarBoost(observedRadarBoosts, "B", ruleToken, contribution.Axis, boost);
                if (delta > 0.0)
                {
                    astaBenignRadar[contribution.Axis] = Math.Min(100.0, current + delta);
                }
            }
        }
        else if (finding.BenignAxes is { Count: > 0 })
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

        if (finding.Severity != TelemetrySignalSeverity.Info)
        {
            if (finding.MaliciousContributions is { Count: > 0 })
            {
                double defaultBoost = GetMaliciousAxisBoost(finding.Layer, finding.Severity, effectiveTrust);
                for (int i = 0; i < finding.MaliciousContributions.Count; i++)
                {
                    JuliusAxisContribution contribution = finding.MaliciousContributions[i];
                    if (!astaMaliciousRadar.TryGetValue(contribution.Axis, out double current))
                    {
                        continue;
                    }

                    double boost = contribution.Points > 0 ? contribution.Points : defaultBoost;
                    double delta = RecordDeduplicatedRadarBoost(observedRadarBoosts, "M", ruleToken, contribution.Axis, boost);
                    double next = Math.Min(100.0, current + delta);
                    if (contribution.IsStrong && finding.Layer != AstaRuleLayer.Custom)
                    {
                        strongMaliciousAxes.Add(contribution.Axis);
                        next = Math.Max(next, StrongMaliciousAxisFloor);
                    }

                    astaMaliciousRadar[contribution.Axis] = next;
                }
            }
            else if (finding.MaliciousAxes is { Count: > 0 })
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
                    if (finding.IsStrong && finding.Layer != AstaRuleLayer.Custom)
                    {
                        strongMaliciousAxes.Add(axis);
                        next = Math.Max(next, StrongMaliciousAxisFloor);
                    }

                    astaMaliciousRadar[axis] = next;
                }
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
        double effectiveModelConfidence)
    {
        double safeConf = double.IsFinite(effectiveModelConfidence)
            ? Math.Clamp(effectiveModelConfidence, 0.0, 1.0)
            : 0.0;
        double lambdaR = Math.Clamp(RadarFusionWeight * safeConf, 0.0, 1.0);

        var prevBenignMap = ToAxisLookup(previousBenignRadar);
        var prevMaliciousMap = ToAxisLookup(previousMaliciousRadar);

        var benignResult = new List<DetectionRadarAxisDto>(DetectionRadarAxes.BenignKeys.Count);
        for (int i = 0; i < DetectionRadarAxes.BenignKeys.Count; i++)
        {
            string key = DetectionRadarAxes.BenignKeys[i];
            double rAsta = astaBenignRadar.GetValueOrDefault(key, 0.0);
            int fused;
            if (modelAnswer?.BenignAxisProbabilities is not null
                && modelAnswer.BenignAxisProbabilities.TryGetValue(key, out double qBenign))
            {
                double safeQBenign = double.IsFinite(qBenign) ? Math.Clamp(qBenign, 0.0, 1.0) : 0.0;
                double raw = ((1.0 - lambdaR) * rAsta) + (lambdaR * 100.0 * safeQBenign);
                fused = Math.Clamp((int)Math.Round(raw, MidpointRounding.AwayFromZero), 0, 100);
            }
            else if (prevBenignMap.TryGetValue(key, out int prevScore) && safeConf > 0.0)
            {
                fused = Math.Clamp(Math.Max(prevScore, (int)Math.Round(rAsta, MidpointRounding.AwayFromZero)), 0, 100);
            }
            else
            {
                fused = Math.Clamp((int)Math.Round(rAsta, MidpointRounding.AwayFromZero), 0, 100);
            }

            benignResult.Add(new DetectionRadarAxisDto(key, fused, IsStrongFloorActive: false));
        }

        var maliciousResult = new List<DetectionRadarAxisDto>(DetectionRadarAxes.MaliciousKeys.Count);
        for (int i = 0; i < DetectionRadarAxes.MaliciousKeys.Count; i++)
        {
            string key = DetectionRadarAxes.MaliciousKeys[i];
            double rAsta = astaMaliciousRadar.GetValueOrDefault(key, 0.0);
            bool hasStrongFloor = strongMaliciousAxes.Contains(key);
            double floor = hasStrongFloor ? StrongMaliciousAxisFloor : 0.0;

            int fused;
            if (modelAnswer?.MaliciousAxisProbabilities is not null
                && modelAnswer.MaliciousAxisProbabilities.TryGetValue(key, out double qMal))
            {
                double safeQMal = double.IsFinite(qMal) ? Math.Clamp(qMal, 0.0, 1.0) : 0.0;
                double blended = ((1.0 - lambdaR) * rAsta) + (lambdaR * 100.0 * safeQMal);
                fused = Math.Clamp((int)Math.Round(Math.Max(floor, blended), MidpointRounding.AwayFromZero), 0, 100);
            }
            else if (prevMaliciousMap.TryGetValue(key, out int prevScore) && safeConf > 0.0)
            {
                double baseline = Math.Max(floor, Math.Max(prevScore, rAsta));
                fused = Math.Clamp((int)Math.Round(baseline, MidpointRounding.AwayFromZero), 0, 100);
            }
            else
            {
                fused = Math.Clamp((int)Math.Round(Math.Max(floor, rAsta), MidpointRounding.AwayFromZero), 0, 100);
            }

            maliciousResult.Add(new DetectionRadarAxisDto(key, fused, IsStrongFloorActive: hasStrongFloor));
        }

        return (benignResult, maliciousResult);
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

    private static Dictionary<string, int> ToAxisLookup(IReadOnlyList<DetectionRadarAxisDto>? axes)
    {
        var map = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        if (axes is null)
        {
            return map;
        }

        for (int i = 0; i < axes.Count; i++)
        {
            map[axes[i].AxisKey] = axes[i].Score;
        }

        return map;
    }

    private static string BuildGroupCompositeKey(
        AstaRuleLayer layer,
        string groupKey,
        string executionTreeGroup) =>
        string.Concat(((int)layer).ToString(CultureInfo.InvariantCulture), ":", groupKey, "|", executionTreeGroup);

    private static int ComputeEffectiveFusionCeiling(
        int hardCeiling,
        bool hasSpecificApiOrHostSusp,
        int activePrimaryMaliciousAxes,
        int deterministicScore)
    {
        if (hasSpecificApiOrHostSusp
            && activePrimaryMaliciousAxes >= 2
            && deterministicScore < SuspiciousThreshold)
        {
            return Math.Min(hardCeiling, SafeThreshold - 1);
        }

        return hardCeiling;
    }

    private static string? ResolveExplicitPrimaryMaliciousAxis(JuliusFindingInput finding)
    {
        if (finding.MaliciousContributions is { Count: > 0 } contributions)
        {
            for (int i = 0; i < contributions.Count; i++)
            {
                if (contributions[i].IsPrimary && IsKnownMaliciousAxis(contributions[i].Axis))
                {
                    return contributions[i].Axis;
                }
            }

            // Secondary-only contributions MUST NOT count toward multi-axis primary cardinality boost.
            return null;
        }

        if (finding.MaliciousAxes is { Count: > 0 } axes)
        {
            for (int i = 0; i < axes.Count; i++)
            {
                if (IsKnownMaliciousAxis(axes[i]))
                {
                    return axes[i];
                }
            }
        }

        return null;
    }

    private static string ResolveLowConfidenceCapKey(JuliusFindingInput finding, string? explicitPrimaryAxis)
    {
        if (explicitPrimaryAxis is not null)
        {
            return explicitPrimaryAxis;
        }

        if (finding.MaliciousContributions is { Count: > 0 } contributions)
        {
            for (int i = 0; i < contributions.Count; i++)
            {
                if (IsKnownMaliciousAxis(contributions[i].Axis))
                {
                    return contributions[i].Axis;
                }
            }
        }

        return "_unassigned";
    }

    private static bool IsKnownMaliciousAxis(string? axis)
    {
        if (string.IsNullOrWhiteSpace(axis))
        {
            return false;
        }

        for (int i = 0; i < DetectionRadarAxes.MaliciousKeys.Count; i++)
        {
            if (string.Equals(DetectionRadarAxes.MaliciousKeys[i], axis, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static int CountActivePrimaryMaliciousAxes(IReadOnlyDictionary<string, double>? primaryAxisRisk)
    {
        if (primaryAxisRisk is null || primaryAxisRisk.Count == 0)
        {
            return 0;
        }

        int count = 0;
        for (int i = 0; i < DetectionRadarAxes.MaliciousKeys.Count; i++)
        {
            string axisKey = DetectionRadarAxes.MaliciousKeys[i];
            if (primaryAxisRisk.TryGetValue(axisKey, out double risk)
                && double.IsFinite(risk)
                && risk >= CardinalityAxisThreshold)
            {
                count++;
            }
        }

        return count;
    }

    private static string SanitizeDirBucketToken(string? raw)
    {
        return raw switch
        {
            "<SYS32>" or "<PROG_FILES>" or "<USER_TEMP>" or "<USER_APPDATA>" or "<USER_DOCS>" or "<SHARED>" or "<OTHER>" => raw,
            _ => "<OTHER>",
        };
    }

    private static string SanitizeVerifiedPublisherOrg(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        // Strict printable ASCII <= 64 chars, no newlines, quotes, equals, brackets, or angle delimiters.
        var sb = new StringBuilder(Math.Min(raw.Length, MaxPublisherOrgChars));
        bool lastWasSpace = true;
        for (int i = 0; i < raw.Length && sb.Length < MaxPublisherOrgChars; i++)
        {
            char c = raw[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '.' or ',' or '-' or '&' or '(' or ')')
            {
                sb.Append(c);
                lastWasSpace = false;
            }
            else if (c == ' ' && !lastWasSpace && sb.Length + 1 < MaxPublisherOrgChars)
            {
                sb.Append(' ');
                lastWasSpace = true;
            }
        }

        return sb.ToString().Trim();
    }

    private static string SanitizeHostAuthoredToken(string? raw, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return string.Empty;
        }

        var sb = new StringBuilder(Math.Min(raw.Length, maxLength));
        for (int i = 0; i < raw.Length && sb.Length < maxLength; i++)
        {
            char c = raw[i];
            if (char.IsAsciiLetterOrDigit(c) || c is '.' or '_' or '-' or ':' or ',')
            {
                sb.Append(c);
            }
        }

        return sb.ToString();
    }
}
