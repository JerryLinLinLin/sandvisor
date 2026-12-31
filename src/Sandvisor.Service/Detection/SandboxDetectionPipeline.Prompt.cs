using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using CoreAstaRuleLayer = Sandvisor.Core.Detection.AstaRuleLayer;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Keeps, for each finding of the session, the evidence that the decision model is shown.
/// </summary>
internal sealed partial class SandboxDetectionPipeline
{
    private const int MaxSessionProfileFindings = 64;

    /// <summary>One entry per profile rule and process tree, because several profiles can share one finding.</summary>
    private readonly Dictionary<(string RuleId, string TreeGroup), JuliusFindingInput> _sessionProfileFindings = [];

    /// <summary>
    /// Records a finding for the decision prompt. All rules of a group share one finding, so weaker evidence, or
    /// the same evidence from a more trusted program, never hides what is already there.
    /// </summary>
    private void TrackSessionFinding(
        string findingId,
        JuliusFindingInput finding,
        int occurrences,
        int processId = 0,
        ulong processStartKey = 0)
    {
        JuliusFindingInput current = finding with
        {
            Occurrences = occurrences,
            Actor = processId > 0 ? ResolveFindingActor(processId, processStartKey) : null,
        };

        if (JuliusScoringEngine.IsProfileFinding(finding))
        {
            (string, string) key = (finding.RuleId, finding.ExecutionTreeGroup);
            if (IsNewProfileFinding(finding) || _sessionProfileFindings.ContainsKey(key))
            {
                _sessionProfileFindings[key] = current;
            }

            return;
        }

        if (_sessionJuliusFindings.TryGetValue(findingId, out JuliusFindingInput? existing))
        {
            int cmp = JuliusScoringEngine.CompareEvidence(existing, current);
            if (cmp > 0 || (cmp == 0 && GetActorDoubt(existing) > GetActorDoubt(current)))
            {
                current = existing with { Occurrences = occurrences };
            }
        }

        _sessionJuliusFindings[findingId] = current;
    }

    /// <summary>Returns whether this session has room for the profile and has not seen it in this process tree.</summary>
    private bool IsNewProfileFinding(JuliusFindingInput finding) =>
        _sessionProfileFindings.Count < MaxSessionProfileFindings
        && !_sessionProfileFindings.ContainsKey((finding.RuleId, finding.ExecutionTreeGroup));

    private static int GetActorDoubt(JuliusFindingInput finding) =>
        finding.IsUntrustedOrLolBinActor || finding.IsMixedTrustActor
            ? 2
            : (finding.IsSignedCleanActor ? 0 : 1);

    private List<JuliusFindingInput> BuildPromptFindings()
    {
        var findings = new List<JuliusFindingInput>(_sessionJuliusFindings.Count + _sessionProfileFindings.Count);
        foreach (JuliusFindingInput finding in _sessionJuliusFindings.Values)
        {
            // A verdict often arrives after the hit, and a process can lose its trust later.
            findings.Add(finding.Actor is { } actor
                ? finding with { Actor = ResolveFindingActor(actor.ProcessId, actor.ProcessStartKey, actor) }
                : finding);
        }

        findings.AddRange(_sessionProfileFindings.Values);
        foreach (DetectionFindingDto dto in _sessionFindings.Values)
        {
            if (dto.Layer != CoreAstaRuleLayer.Custom
                && dto.RuleId.StartsWith(ActorExemption.FindingRuleIdPrefix, StringComparison.Ordinal))
            {
                findings.Add(new JuliusFindingInput(
                    dto.RuleId,
                    dto.GroupKey,
                    dto.ExecutionTreeGroup,
                    dto.Layer,
                    dto.Severity,
                    dto.TrustLevel,
                    dto.Occurrences,
                    Title: dto.Title,
                    RuleRole: JuliusScoringEngine.ExplainedRuleRole,
                    Actor: dto.LeadPid > 0 ? ResolveFindingActor(dto.LeadPid, 0) : null));
            }
        }

        return findings;
    }

    /// <summary>
    /// Without a start key the process ID may have been reused, so nothing is claimed about its signature. A
    /// process that is no longer tracked keeps its last known tier but not the standing of a clean signed program.
    /// </summary>
    private JuliusFindingActor ResolveFindingActor(
        int processId,
        ulong processStartKey,
        JuliusFindingActor? lastKnown = null)
    {
        ProcessTrustSnapshot? trust = processStartKey != 0
            ? _processTrustTable.TryGetProcessTrust(processId, processStartKey)
            : null;
        if (trust is null)
        {
            return lastKnown is null
                ? new JuliusFindingActor(processId, processStartKey, nameof(ImageSignatureTrustTier.Unknown))
                : lastKnown with { IsSignedCleanActor = false };
        }

        return new JuliusFindingActor(
            processId,
            processStartKey,
            trust.TrustTier.ToString(),
            trust.IsSystemPathUnverified,
            IsSignedCleanActor(trust),
            MapChainTrust(trust.ChainTrust));
    }

    private static JuliusChainTrust MapChainTrust(ProcessChainTrust chainTrust) => chainTrust switch
    {
        ProcessChainTrust.Clean => JuliusChainTrust.Clean,
        ProcessChainTrust.UntrustedAncestor => JuliusChainTrust.UntrustedAncestor,
        _ => JuliusChainTrust.Unknown,
    };

    /// <summary>The processes behind the findings that prove the most, strongest first.</summary>
    private List<ProcessTrustSnapshot> GetFindingActorSnapshots(int maxCount)
    {
        var findings = new List<JuliusFindingInput>(_sessionJuliusFindings.Values);
        findings.Sort(static (a, b) => JuliusScoringEngine.CompareEvidence(b, a));

        var snapshots = new List<ProcessTrustSnapshot>(maxCount);
        var seen = new HashSet<(int, ulong)>();
        for (int i = 0; i < findings.Count && snapshots.Count < maxCount; i++)
        {
            if (findings[i].Actor is { ProcessStartKey: not 0ul } actor
                && seen.Add((actor.ProcessId, actor.ProcessStartKey))
                && _processTrustTable.TryGetProcessTrust(actor.ProcessId, actor.ProcessStartKey) is { } trust)
            {
                snapshots.Add(trust);
            }
        }

        return snapshots;
    }
}
