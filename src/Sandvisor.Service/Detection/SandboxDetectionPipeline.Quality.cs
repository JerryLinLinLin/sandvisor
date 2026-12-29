using System.Text;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service.Detection;

// One delivery owns its result. An outstanding task from another boot or delivery
// cannot populate the new file, even if the bytes or the sandbox ID are identical.
internal sealed class LaunchAssessment(LaunchFileEvidence file)
{
    private LaunchDecisionEvidence? _result;
    private string? _series;

    public LaunchFileEvidence File { get; } = file;
    private int _started;

    public bool Started => Volatile.Read(ref _started) != 0;
    public bool TryStart() => Interlocked.CompareExchange(ref _started, 1, 0) == 0;
    public LaunchDecisionEvidence? Result => Volatile.Read(ref _result);
    public void Complete(LaunchDecisionEvidence result, string? series = null)
    {
        _series = series;
        Volatile.Write(ref _result, result);
    }

    internal LaunchDecisionEvidence? ForSeries(string? series) =>
        Result is { } result && series is not null && series == _series ? result : null;
}

internal sealed partial class SandboxDetectionPipeline
{
    // Boot copies precede session registration. Only the telemetry cursor can distinguish
    // a cold boot from a saved-state resume, which retains the previous boot sequence.
    private LaunchAssessment? _launchAssessment;
    private volatile BoundLaunch? _boundLaunch;
    private DecisionEvidence.LaunchObservation? _launchObservation;
    private (Guid Previous, CopiedInBaselineFile File)? _pendingLaunch;

    internal void RecordLaunchDelivery(Guid target, int bootSeq, Guid current, CopiedInBaselineFile file)
    {
        ClearLaunchFile();
        if (target != Guid.Empty && target == file.LaunchRuntimeVmId
            && file.LaunchDeliveredUtc != default && file.LaunchEvidence is { } evidence
            && file.SizeBytes >= 0 && file.SizeBytes == evidence.SizeBytes
            && file.Sha256 is { Length: 64 } sha256 && sha256.All(char.IsAsciiHexDigit)
            && string.Equals(sha256, evidence.Sha256, StringComparison.OrdinalIgnoreCase)
            && DecisionEvidence.LaunchObservation.IsDeliveryPath(file.GuestPath))
        {
            _pendingLaunch = (current, file);
            BindLaunchFile(bootSeq, current);
        }
    }

    internal void ClearLaunchFile()
    {
        _boundLaunch = null;
        _pendingLaunch = null;
        _launchBootSeq = 0;
        _launchAssessment = null;
        _launchObservation = null;
    }

    private void BindLaunchFile(int bootSeq, Guid runtimeVmId)
    {
        if (_pendingLaunch is { } pending)
        {
            if (runtimeVmId == pending.File.LaunchRuntimeVmId)
            {
                _pendingLaunch = null;
                _launchBootSeq = bootSeq;
                _launchAssessment = new LaunchAssessment(pending.File.LaunchEvidence!);
                _launchObservation = new DecisionEvidence.LaunchObservation(pending.File,
                    bootSeq == _bootSeq ? _evidence : null);
            }
            else if (runtimeVmId != pending.Previous)
            {
                // A different VM won the launch, so discard the uncommitted delivery.
                ClearLaunchFile();
            }
        }
        else if (_launchObservation is { } observation
            && (_launchBootSeq != bootSeq || runtimeVmId != observation.RuntimeVmId))
        {
            ClearLaunchFile();
        }

        if (_launchBootSeq == _bootSeq)
        {
            _launchObservation?.BindReplayFloor(_evidence);
        }
    }

    private void ObserveLaunchConsumption(GuestTelemetryBatch batch)
    {
        if (_launchBootSeq == _bootSeq && _launchObservation is { } observation)
        {
            observation.Observe(batch, _evidence);
            if (!observation.EligibleForProfile || _launchAssessment is not { } assessment)
            {
                _boundLaunch = null;
            }
            else if (_boundLaunch?.Consumer != observation.Consumption)
            {
                _boundLaunch = new(_bootSeq, assessment, observation.Consumption);
            }
        }
    }

    internal DetectionAnalysisResponse AttachLiveEvidence(DetectionAnalysisResponse response)
    {
        if (response.BootSeq != _bootSeq || !string.Equals(response.SandboxId, _sandboxId, StringComparison.OrdinalIgnoreCase))
        {
            return response;
        }

        return response with
        {
            DecisionAudit = _decisionAudit.ToArray(),
            LaunchFile = _launchBootSeq == response.BootSeq ? _launchAssessment?.File : null,
            LaunchDecision = _launchBootSeq == response.BootSeq ? _launchAssessment?.Result : null,
            LaunchConsumption = _launchBootSeq == response.BootSeq ? _launchObservation?.Consumption : null,
        };
    }

    private string BuildDecisionInput(JuliusStateSnapshot state, JuliusSliceInput input,
        InstallerObservations? installer, out bool limitedCoverage)
    {
        string header = JuliusScoringEngine.BuildZeroGuestStringDecisionInput(state, input);
        DecisionEvidence.LaunchObservation? observation = _launchBootSeq == state.BootSeq ? _launchObservation : null;
        string launch = observation?.Describe() ?? "launch_context=unknown\n";
        LaunchFileEvidence? deliveryOnly = null;
        if (observation is not null && _launchAssessment is { } assessment)
        {
            if (observation.Consumption.State is LaunchConsumptionState.Read or LaunchConsumptionState.ImageStart)
            {
                launch += ModelProtocolClients.DescribeLaunch(assessment.File);
            }
            else if (observation.Consumption.State == LaunchConsumptionState.Incomplete)
            {
                deliveryOnly = assessment.File;
            }
        }

        if (installer is not null)
        {
            header += installer.Describe();
        }

        return ComposeDecisionInput(header, launch, _evidence, out limitedCoverage, deliveryOnly);
    }

    internal static string ComposeDecisionInput(
        string header, string launch, DecisionEvidence evidence, out bool limitedCoverage,
        LaunchFileEvidence? deliveryOnly = null)
    {
        int remaining = JuliusScoringEngine.MaxDecisionPromptUtf8Bytes - Encoding.UTF8.GetByteCount(header);
        string? detailedLaunch = null;
        if (deliveryOnly is not null)
        {
            // The receipt survives a gap in guest telemetry. Reserve only the host copy
            // summary. Guest container hints and script terms require observed access.
            launch += "delivery_only consumer=unknown. Do not infer execution or trust from this copy.\n";
            if (deliveryOnly.StaticEvidence is { Header: LaunchHeaderKind.Pe, Script: null })
            {
                detailedLaunch = launch + ModelProtocolClients.DescribeLaunch(deliveryOnly with { Container = null });
            }

            launch += ModelProtocolClients.DescribeLaunch(deliveryOnly with { Container = null, StaticEvidence = null });
        }

        // Launch evidence is optional. Retain the observed effects and explicit
        // loss markers even if a later launch format grows beyond its allowance.
        bool omittedLaunch = Encoding.UTF8.GetByteCount(launch) > remaining - 1024;
        if (omittedLaunch)
        {
            launch = "launch_context=omitted_capacity\n";
        }

        string observations = evidence.Render(remaining - Encoding.UTF8.GetByteCount(launch), out bool limitedEvidence);
        if (!omittedLaunch && detailedLaunch is not null
            && Encoding.UTF8.GetByteCount(detailedLaunch) <= remaining - Encoding.UTF8.GetByteCount(observations))
        {
            launch = detailedLaunch;
        }

        limitedCoverage = omittedLaunch || limitedEvidence;
        return string.Concat(header, launch, observations);
    }

    // The Community and System packs can be enabled independently. Only combine
    // their two known equivalent predicates when both matched the very same event.
    private static string? RegistryPrimaryId(string ruleId) => ruleId switch
    {
        "Behmon.B.execution.debugger" => "Behmon.A.imagedebugger.write",
        "Behmon.B.remote.restriction" => "Behmon.A.remotedesktop.connections",
        "Behmon.A.imagedebugger.write" or "Behmon.A.remotedesktop.connections" => ruleId,
        _ => null,
    };

    private static Dictionary<int, string?>? RegistryAliases(IReadOnlyList<OpenMatch> matches)
    {
        Dictionary<(int Pid, long Sequence, string Id), int>? first = null;
        Dictionary<int, string?>? aliases = null;
        for (int i = 0; i < matches.Count; i++)
        {
            OpenMatch hit = matches[i];
            if (hit.Event != "registry.set" || hit.Layer != Sandvisor.Matcher.OpenRules.AstaRuleLayer.Generic
                || hit.Sequence <= 0 || hit.Severity != "info" || RegistryPrimaryId(hit.RuleId) is not { } id)
            {
                continue;
            }

            first ??= [];
            var key = (hit.ProcessId, hit.Sequence, id);
            if (first.TryAdd(key, i))
            {
                continue;
            }

            int previous = first[key];
            if (hit.RuleId == matches[previous].RuleId)
            {
                continue;
            }

            int primary = hit.RuleId == id ? i : previous;
            int alias = primary == i ? previous : i;
            aliases ??= [];
            aliases[primary] = matches[alias].RuleId;
            aliases[alias] = null;
        }

        return aliases;
    }

    // Two built-in rules reporting the same terminal observation in the same behavior
    // family are not independent witnesses. Keep both findings, score the strongest
    // one. Do not collapse custom rules, host evidence, different actors or sequences.
    private readonly record struct Witness(string Event, long Sequence, int Pid, string Tree, string Axis);

    private void AddScoredMatch(OpenMatch match, JuliusFindingInput item, Dictionary<Witness, int> witnesses)
    {
        if (match.Sequence <= 0 || match.IsHostVerified || match.Layer == Sandvisor.Matcher.OpenRules.AstaRuleLayer.Custom
            || item.Severity == TelemetrySignalSeverity.Info || item.MaliciousAxes is not { Count: 1 })
        {
            _pendingSliceFindings.Add(item);
            return;
        }

        var key = new Witness(match.Event, match.Sequence, match.ProcessId, item.ExecutionTreeGroup, item.MaliciousAxes[0]);
        if (witnesses.TryAdd(key, _pendingSliceFindings.Count))
        {
            _pendingSliceFindings.Add(item);
            return;
        }

        int index = witnesses[key];
        JuliusFindingInput prior = _pendingSliceFindings[index];
        if (Rank(item) > Rank(prior))
        {
            _pendingSliceFindings[index] = item;
        }

        static double Rank(JuliusFindingInput finding) =>
            (finding.IsIrreversibleCeiling30 ? 200 : finding.IsIrreversibleCeiling45 ? 100 : 0)
            + Math.Min(finding.MaxBaseWeight ?? double.MaxValue,
                JuliusScoringEngine.GetBaseWeight(finding.Layer, finding.Severity, finding.TrustLevel));
    }
}
