using System.Globalization;
using System.Text;

namespace Sandvisor.Analysis;

/// <summary>
/// Client-side adapter for a host-owned local model. The callback applies the model's chat template
/// and returns A/B/C weights in order. The host owns inference deadlines and runtime cleanup.
/// </summary>
public sealed class LocalChoiceScorer : ILocalBehaviorScorer
{
    public const int MaxPromptBytes = 4096;
    private const int ChatFrameReserveBytes = 256;
    private const int MaxBodyBytes = MaxPromptBytes - ChatFrameReserveBytes;
    public const int PromptVersion = 2;
    // Preserve the original eight-row text exactly for observations without a hook breakdown.
    private const int MaxHookRows = 6;
    private const int MaxRows = 8;
    private const int MaxHintsPerRow = 3;
    private readonly Func<string, CancellationToken, ValueTask<BehaviorScoreWeights?>> _predict;

    public LocalChoiceScorer(string predictorId, Func<string, CancellationToken, ValueTask<BehaviorScoreWeights?>> predict)
    {
        if (!AdvisorValidation.IsSafeOpaqueAlias(predictorId))
        {
            throw new ArgumentException("Use a short local model alias.", nameof(predictorId));
        }
        ArgumentNullException.ThrowIfNull(predict);
        PredictorId = predictorId;
        _predict = predict;
    }

    public string PredictorId { get; }
    public ScoringBackendKind BackendKind => ScoringBackendKind.LocalModel;

    public async ValueTask<LocalModelWeightOutput?> ScoreAsync(
        TemporalScoringInput input, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (FormatPrompt(input) is not { } prompt)
        {
            return null;
        }
        BehaviorScoreWeights? result = await _predict(prompt, cancellationToken).ConfigureAwait(false);
        cancellationToken.ThrowIfCancellationRequested();
        return result is { } weights && BehaviorScoreWeights.IsValid(weights.Routine, weights.Suspicious, weights.Insufficient)
            ? new(weights.Routine, weights.Suspicious, weights.Insufficient) : null;
    }

    /// <summary>Bounded ASCII, with no guest-supplied strings or identifiers. Returns null for invalid input.</summary>
    public static string? FormatPrompt(TemporalScoringInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        if (input.ContractVersion != ExperimentalScoringOptions.CurrentContractVersion ||
            input.ContiguousWindow is not { Count: >= 1 and <= 32 } window ||
            input.CurrentSlice?.Index != input.CurrentSliceIndex || input.CurrentSliceIndex < window.Count ||
            input.Run == input.Epoch ||
            (input.ContextResetBeforeCurrentSlice && window.Count != 1))
        {
            return null;
        }

        int hookRows = window.TakeLast(MaxRows).Count(static row => row?.Hooks is not null);
        int omitted = Math.Max(0, window.Count - (hookRows > 3 ? MaxHookRows : MaxRows));
        var text = new StringBuilder(1024);
        text.Append("Sandbox observations, oldest first. Delta is time since the previous observation (ms), ? if unknown.\n");
        text.Append(CultureInfo.InvariantCulture, $"Earlier rows omitted: {omitted}. ");
        text.Append(input.ContextResetBeforeCurrentSlice ? "Context reset.\n" : "No context reset.\n");
        if (hookRows != 0)
        {
            text.Append("Guest hooks v2. Calls indicate attempts. Returns and signals cannot prove effects or intent. ");
            text.Append("ETW pairs overlap observations and add no events. H columns give classified calls, ");
            text.Append("success, failure, unknown return, unbacked caller, ETW pairs, signals, unclassified calls, ");
            text.Append("unattributed calls, unattributed signals, partial, leading categories=calls/signals.\n");
        }
        text.Append("delta starts reads writes renames registry_changes connections api_calls partial network_alerts | selected rule hints");
        bool partial = false;
        for (int i = 0; i < window.Count; i++)
        {
            TemporalSliceFeatures row = window[i];
            if (row is null || row.Index != input.CurrentSliceIndex - (window.Count - 1 - i) ||
                row.DeltaMillisecondsFromPrevious < 0 || !SliceInputValidator.IsValidSlice(Observation(row)))
            {
                return null;
            }
            partial |= row.Partial || row.Hooks?.Partial == true;
            if (i >= omitted)
            {
                AppendRow(text, row);
            }
        }

        // A deserialized request can contain two independently supplied copies of the latest row.
        if (!ReferenceEquals(input.CurrentSlice, window[^1]) &&
            (input.CurrentSlice.DeltaMillisecondsFromPrevious != window[^1].DeltaMillisecondsFromPrevious ||
             !SliceInputValidator.IsValidSlice(Observation(input.CurrentSlice)) ||
             !SliceInputValidator.AreSlicesEquivalent(Observation(input.CurrentSlice), Observation(window[^1]))))
        {
            return null;
        }
        if (partial || input.HasPartialSliceInWindow)
        {
            text.Append("\nEvidence loss in this window. Missing activity may be unobserved.");
        }
        text.Append("\n\nQuestion: How should the latest row be assessed in context? ");
        text.Append("Alerts alone do not prove intent. Choose C when evidence is missing or inconclusive.");
        text.Append("\n\nOptions:\nA) Routine behavior\nB) Suspicious behavior\nC) Insufficient evidence");
        return text.Length <= (hookRows == 0 ? MaxPromptBytes : MaxBodyBytes) ? text.ToString() : null;

        ObservationSlice Observation(TemporalSliceFeatures row) =>
            new(input.Run, input.Epoch, row.Index, input.CurrentEndUtc, row.Partial, row.ProcessStarts,
                row.FileReads, row.FileWrites, row.Renames, row.RegistryChanges, row.Connections, row.Signals)
            { ApiCalls = row.ApiCalls, Hooks = row.Hooks };
    }

    private static void AppendRow(StringBuilder text, TemporalSliceFeatures row)
    {
        long alerts = 0;
        var hints = new List<string>(MaxHintsPerRow);
        // Prefer reviewed reports over generic launch hints. A forged rule label, an API
        // attempt or a report for another actor cannot supply a description.
        if (row.Hooks is { } summary)
        {
            for (int pass = 0; pass < 2 && hints.Count < MaxHintsPerRow; pass++)
            {
                bool wantSuspicious = pass == 0;
                foreach (BehaviorSignal signal in row.Signals)
                {
                    if (signal.Kind == "api.signal" && signal.Suspicious == wantSuspicious
                        && BehaviorRuleCatalog.TryGetRule(signal.Code, out var rule) && rule is not null
                        && (rule.ReportHint ?? Hint(rule.RuleId)) is { } hint
                        && rule.SupportsHook(signal, summary) && !hints.Contains(hint))
                    {
                        hints.Add(hint);
                        if (hints.Count == MaxHintsPerRow)
                        {
                            break;
                        }
                    }
                }
            }
        }
        foreach (BehaviorSignal signal in row.Signals)
        {
            if (signal.Kind == "network.alert" && (NetworkValidation.IsValidSuricataAlertId(signal.Code) ||
                (signal.Code.StartsWith("ET", StringComparison.OrdinalIgnoreCase) && AdvisorValidation.IsEtRuleCode(signal.Code))))
            {
                alerts += signal.Count;
            }
            if (signal.Kind != "api.signal" && hints.Count < MaxHintsPerRow && BehaviorRuleCatalog.TryGetRule(signal.Code, out var rule) &&
                rule is not null && string.Equals(rule.ExpectedKind, signal.Kind, StringComparison.OrdinalIgnoreCase)
                && Hint(rule.RuleId) is { } hint && !hints.Contains(hint))
            {
                hints.Add(hint);
            }
        }

        string delta = row.DeltaMillisecondsFromPrevious == 0 ? "?" :
            row.DeltaMillisecondsFromPrevious.ToString(CultureInfo.InvariantCulture);
        text.Append(CultureInfo.InvariantCulture, $"\n{delta} {row.ProcessStarts} {row.FileReads} {row.FileWrites} {row.Renames}");
        text.Append(CultureInfo.InvariantCulture, $" {row.RegistryChanges} {row.Connections} {row.ApiCalls} {(row.Partial ? 1 : 0)} {alerts}");
        if (hints.Count > 0)
        {
            text.Append(" | ").AppendJoin(", ", hints);
        }
        if (row.Hooks is { } hooks)
        {
            HookFeatures h = HookFeatures.From(hooks);
            text.Append(CultureInfo.InvariantCulture, $" | H {h.Calls} {h.Succeeded} {h.Failed} {h.Unknown} {h.UnbackedCaller}");
            text.Append(CultureInfo.InvariantCulture, $" {h.Pairs} {h.Signals} {h.Unclassified} {h.Unattributed}");
            text.Append(CultureInfo.InvariantCulture, $" {h.UnattributedSignals} {(h.Partial ? 1 : 0)}");
            if (h.Categories.Length != 0)
            {
                text.Append(' ').Append(h.Categories);
            }
        }
    }

    private static string? Hint(string id) => id switch
    {
        "Behmon.A.discovery.inventory" => "inventory queries",
        "Behmon.A.credentialstore.read" => "credential store read request",
        "Behmon.A.accounthive.write" => "account hive write request",
        "Behmon.A.moduleinjection.launch" => "module loading utility launch",
        "Behmon.B.startupscript.staged" => "script staged for logon",
        "Behmon.B.startupscript.renamed" => "script rename in Startup",
        "Behmon.B.security.logging-off" => "security logging disable request",
        "Behmon.B.security.integrity-off" or "Behmon.B.security.blocklist-off" => "security control disable request",
        "Behmon.B.authentication.packages" or "Behmon.B.authentication.providers"
            or "Behmon.B.authentication.extensions" or "Behmon.B.authentication.registration" => "authentication package registration",
        "Behmon.B.logon.shell-policy" or "Behmon.B.logon.extensions"
            or "Behmon.B.logon.notify" or "Behmon.B.logon.terminal" => "logon configuration write",
        "Behmon.C.etwlog.remove" or "Behmon.C.sysmonlog.remove" => "monitoring log removal request",
        "Behmon.C.etwsettings.disable" or "Behmon.C.etwsettings.key-removed"
            or "Behmon.C.sysmonsettings.disable" or "Behmon.C.sysmonsettings.key-removed" => "monitoring configuration disable request",
        "Behmon.C.taskfiles.write" => "task file write",
        "Behmon.C.renameburst.documents" or "Behmon.C.renameburst.distinct" => "document rename burst",
        "Hook.UnhookProtectText" or "Hook.HookTamperedOrUnhooked"
            or "Hook.HookRingTampered" => "guest reports hook integrity change",
        "Hook.EtwSessionTamper" => "guest reports ETW session change",
        "Hook.CredentialDump" => "guest reports credential access pattern",
        "Hook.ProcessGhosting" or "Hook.ProcessHerpaderping" => "guest reports image staging anomaly",
        "Hook.KeyloggerOrHook" => "guest reports input hook registration",
        "Hook.AgentOpenProcessTamperAttempt" or "Hook.AgentTerminateProcessAttempt" => "guest reports sensor process tamper attempt",
        "Hook.CallStackSpoofedSyscall" or "Hook.InstrumentationCallbackTampered" => "guest reports syscall instrumentation anomaly",
        _ => null,
    };
}
