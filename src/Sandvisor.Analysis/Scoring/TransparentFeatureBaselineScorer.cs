namespace Sandvisor.Analysis;

/// <summary>
/// Opt-in runnable transparent deterministic experimental feature baseline.
/// Explicitly distinct from local ML (<see cref="ScoringBackendKind.ExperimentalFeatureBaseline"/>).
/// </summary>
public sealed class TransparentFeatureBaselineScorer : ILocalBehaviorScorer
{
    public const string DefaultPredictorId = "experimental-transparent-feature-baseline/v3";

    public string PredictorId => DefaultPredictorId;

    public ScoringBackendKind BackendKind => ScoringBackendKind.ExperimentalFeatureBaseline;

    public ValueTask<LocalModelWeightOutput?> ScoreAsync(
        TemporalScoringInput input,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(input);
        cancellationToken.ThrowIfCancellationRequested();

        TemporalSliceFeatures current = input.CurrentSlice;
        int currentOps = current.FileReads + current.FileWrites + current.Renames + current.RegistryChanges + current.Connections;

        int winStarts = 0;
        int winFileOps = 0;
        int winRenames = 0;
        int winReg = 0;
        int winNet = 0;
        int winSusp = 0;
        int currentSusp = 0;
        int currentGroundedSignals = 0;
        int currentGroundedInfo = 0;
        var suspActors = new HashSet<string>(StringComparer.Ordinal);
        var suspCodes = new HashSet<string>(StringComparer.Ordinal);
        var techniques = new HashSet<string>(StringComparer.Ordinal);

        for (int i = 0; i < input.ContiguousWindow.Count; i++)
        {
            TemporalSliceFeatures slice = input.ContiguousWindow[i];
            bool isCurrent = slice.Index == current.Index;
            winStarts += slice.ProcessStarts;
            winFileOps += slice.FileReads + slice.FileWrites + slice.Renames;
            winRenames += slice.Renames;
            winReg += slice.RegistryChanges;
            winNet += slice.Connections;

            for (int j = 0; j < slice.Signals.Count; j++)
            {
                BehaviorSignal sig = slice.Signals[j];
                if (!IsGroundedSignal(sig, slice.Hooks))
                {
                    continue;
                }

                if (isCurrent)
                {
                    currentGroundedSignals++;
                }

                if (sig.Suspicious)
                {
                    winSusp++;
                    if (isCurrent)
                    {
                        currentSusp++;
                    }

                    suspActors.Add(sig.Actor);
                    suspCodes.Add(sig.Code);
                    for (int k = 0; k < sig.Techniques.Count; k++)
                    {
                        techniques.Add(sig.Techniques[k]);
                    }
                }
                else if (isCurrent && sig.Kind != "api.call")
                {
                    currentGroundedInfo++;
                }
            }
        }

        int winOps = winFileOps + winReg + winNet;
        var factors = new List<FeatureFactor>(8);

        if (current.Hooks is { } hooks && currentOps == 0 && winSusp == 0
            && current.Signals.All(static signal => signal.Kind is "api.call" or "api.signal"))
        {
            // Informational hook observations alone cannot establish routine behavior.
            factors.Add(new FeatureFactor("guest_hooks_without_independent_activity", hooks.Activities.Count, 0.85));
            return ValueTask.FromResult<LocalModelWeightOutput?>(Normalize(0.10, 0.05, 0.85, factors));
        }

        if (currentOps == 0 && currentGroundedSignals == 0 && winSusp == 0)
        {
            double insuff = current.ProcessStarts > 0 || winOps > 0 ? 0.68 : 0.85;
            double susp = current.Partial ? 0.12 : 0.05;
            factors.Add(new FeatureFactor("no_operation_or_signal_evidence", current.ProcessStarts, insuff));
            return ValueTask.FromResult<LocalModelWeightOutput?>(Normalize(Math.Max(0.0, 1.0 - insuff - susp), susp, insuff, factors));
        }

        if (current.Partial && currentSusp == 0)
        {
            factors.Add(new FeatureFactor("partial_slice_without_suspicious_signals", 1.0, 0.60));
            return ValueTask.FromResult<LocalModelWeightOutput?>(Normalize(0.24, 0.14, 0.62, factors));
        }

        double suspPot = 0.08;
        double routPot = 0.60;
        double insuffPot = 0.20;

        if (currentSusp > 0)
        {
            double boost = Math.Min(1.60, 0.70 + (0.35 * Math.Log2(1.0 + currentSusp)));
            suspPot += boost;
            routPot *= 0.35;
            factors.Add(new FeatureFactor("current_suspicious_signals", currentSusp, boost));
        }
        else if (winSusp > 0)
        {
            double carry = Math.Min(0.55, 0.25 + (0.15 * Math.Log2(1.0 + winSusp)));
            suspPot += carry;
            routPot *= 0.70;
            factors.Add(new FeatureFactor("recent_window_suspicious_signals", winSusp, carry));
        }

        if (techniques.Count > 0)
        {
            double techBoost = Math.Min(0.85, 0.28 * techniques.Count);
            suspPot += techBoost;
            factors.Add(new FeatureFactor("distinct_attack_techniques", techniques.Count, techBoost));
        }

        if (suspCodes.Count >= 2)
        {
            double multiRule = Math.Min(0.45, 0.15 * (suspCodes.Count - 1));
            suspPot += multiRule;
            factors.Add(new FeatureFactor("corroborated_suspicious_rules", suspCodes.Count, multiRule));
        }

        if (suspActors.Count >= 2)
        {
            double multiActor = Math.Min(0.30, 0.15 * (suspActors.Count - 1));
            suspPot += multiActor;
            factors.Add(new FeatureFactor("multi_actor_suspicious_activity", suspActors.Count, multiActor));
        }

        if (currentGroundedInfo > 0 && currentSusp == 0)
        {
            double infoUnc = Math.Min(0.45, 0.18 * Math.Log2(1.0 + currentGroundedInfo));
            insuffPot += infoUnc;
            suspPot += Math.Min(0.16, 0.06 * currentGroundedInfo);
            factors.Add(new FeatureFactor("informational_signals_only", currentGroundedInfo, infoUnc));
        }

        int domains = (winFileOps > 0 ? 1 : 0) + (winReg > 0 ? 1 : 0) + (winNet > 0 ? 1 : 0);
        if (winStarts > 0 && domains >= 2 && (currentSusp > 0 || winRenames > 0))
        {
            double crossDomain = 0.18 * domains;
            suspPot += crossDomain;
            factors.Add(new FeatureFactor("multi_domain_activity", domains, crossDomain));
        }

        if (current.FileWrites > 0 && current.Renames >= 3)
        {
            double churn = Math.Min(0.45, 0.15 * Math.Log2(1.0 + current.Renames));
            suspPot += churn;
            factors.Add(new FeatureFactor("write_rename_churn", current.Renames, churn));
        }

        if (currentOps > 0 && currentSusp == 0 && winSusp == 0 && techniques.Count == 0)
        {
            double benign = Math.Min(0.75, 0.25 + (0.12 * Math.Log2(1.0 + currentOps)));
            routPot += benign;
            factors.Add(new FeatureFactor("routine_operation_deltas", currentOps, benign));
        }

        if (input.HasPartialSliceInWindow)
        {
            insuffPot += 0.30;
            factors.Add(new FeatureFactor("partial_coverage_in_window", 1.0, 0.30));
        }

        if (input.ContextResetBeforeCurrentSlice)
        {
            insuffPot += 0.18;
            factors.Add(new FeatureFactor("context_reset_boundary", 1.0, 0.18));
        }

        return ValueTask.FromResult<LocalModelWeightOutput?>(Normalize(routPot, suspPot, insuffPot, factors));
    }

    private static bool IsGroundedSignal(BehaviorSignal signal, HookSummary? hooks)
    {
        if (signal.Kind is not ("api.call" or "api.signal")
            && !signal.Code.StartsWith("Hook.", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return hooks is not null
            && BehaviorRuleCatalog.TryGetRule(signal.Code, out ApprovedRuleDefinition? rule)
            && rule is { ExpectedKind: "api.signal" or "api.call" }
            && rule.SupportsHook(signal, hooks)
            && !signal.Techniques.Any(id => !rule.ConservativeTechniques.Contains(id, StringComparer.Ordinal));
    }

    private static LocalModelWeightOutput Normalize(double routPot, double suspPot, double insuffPot, List<FeatureFactor> factors)
    {
        double sum = routPot + suspPot + insuffPot;
        double routine = routPot / sum;
        double suspicious = suspPot / sum;
        return new LocalModelWeightOutput(routine, suspicious, Math.Max(0.0, 1.0 - routine - suspicious), factors);
    }
}
