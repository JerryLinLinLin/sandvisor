using System.Globalization;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Matcher.OpenRules;
using CoreAstaRuleLayer = Sandvisor.Core.Detection.AstaRuleLayer;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Applies the built-in actor exemptions. Decided before a match touches process trees, stored findings, or
/// process trust, so that an explained match cannot leave a trace in any of them.
/// </summary>
internal sealed partial class SandboxDetectionPipeline
{
    private const int MaxInspectedAncestors = 64;

    private readonly ActorExemptionSet _exemptions;

    private enum ActorStanding : byte
    {
        Rejected,
        Pending,
        Accepted,
    }

    private MatchDisposition ResolveExemption(OpenMatch match, OpenEvent trigger)
    {
        IReadOnlyList<ActorExemption> exemptions = _exemptions.ForRule(match.RuleId);
        MatchDisposition? wait = null;
        for (int i = 0; i < exemptions.Count; i++)
        {
            ActorExemption exemption = exemptions[i];
            if (!exemption.MatchesBehavior(trigger))
            {
                continue;
            }

            switch (ResolveStanding(exemption, trigger))
            {
                case ActorStanding.Accepted:
                    return new MatchDisposition(MatchDispositionKind.Explain, exemption);
                case ActorStanding.Pending:
                    // Matches that wait together get one answer, so each target needs its own. A program that acts on
                    // itself or its child waits as long as a signature check may take. Reporting it too early would
                    // withdraw its trust, and everything it does next would become a finding of its own.
                    wait ??= new MatchDisposition(
                        MatchDispositionKind.Wait,
                        WaitSubject: exemption.Scope == ActorExemptionScope.OwnChild
                            ? string.Create(CultureInfo.InvariantCulture, $"{exemption.Id}/{trigger.TargetProcessId}")
                            : exemption.Id,
                        WaitLimit: exemption.Scope == ActorExemptionScope.Action
                            ? IdentityHoldWindow
                            : ProcessTrustTable.VerdictWaitLimit);
                    break;
            }
        }

        return wait ?? new MatchDisposition(MatchDispositionKind.Report);
    }

    /// <summary>
    /// Whether a rule that is otherwise reported at once, whoever caused it, has an exemption for programs that act
    /// on themselves.
    /// </summary>
    private bool HasSelfExemption(string ruleId)
    {
        IReadOnlyList<ActorExemption> exemptions = _exemptions.ForRule(ruleId);
        for (int i = 0; i < exemptions.Count; i++)
        {
            if (exemptions[i].Scope != ActorExemptionScope.Action)
            {
                return true;
            }
        }

        return false;
    }

    private ActorStanding ResolveStanding(ActorExemption exemption, OpenEvent trigger)
    {
        if (exemption.Scope != ActorExemptionScope.Action && !trigger.IsCallerInModule)
        {
            // Code without a file was put there by someone, and no signature covers it.
            return ActorStanding.Rejected;
        }

        ActorStanding actor = ResolveActorStanding(exemption, trigger);
        if (actor == ActorStanding.Rejected || exemption.Scope != ActorExemptionScope.OwnChild)
        {
            return actor;
        }

        ActorStanding target = ResolveOwnChildStanding(exemption, trigger);
        return target == ActorStanding.Accepted ? actor : target;
    }

    /// <summary>
    /// Whether the target is a process that the actor created from its own program file and that nobody else changed.
    /// The same file alone proves nothing: malware hides in copies of itself. So the target must pass every check
    /// that the actor has to pass, and a program header in memory that differs from the file rules it out.
    /// </summary>
    private ActorStanding ResolveOwnChildStanding(ActorExemption exemption, OpenEvent trigger)
    {
        if (trigger.TargetProcessId <= 4)
        {
            return ActorStanding.Rejected;
        }

        if (TryGetStartedTarget(trigger) is not { IsStartPending: false } target)
        {
            return ActorStanding.Pending;
        }

        return target.ParentProcessId == trigger.ProcessId
            && target.ParentProcessStartKey == trigger.ProcessStartKey
            && _processTrustTable.TryGetProcessTrust(trigger.ProcessId, trigger.ProcessStartKey) is { } actor
            && IsSameProgram(target, actor)
                ? ResolveOwnStanding(target, exemption.AcceptsActor)
                : ActorStanding.Rejected;
    }

    /// <summary>
    /// Judges a process that acts on itself or on its own child, without its ancestors. It also has to answer for
    /// every library it loaded from outside the folders of Windows and installed programs.
    /// </summary>
    /// <remarks>
    /// A library that is reported after a match was accepted does not reopen that match. What the program had done
    /// by then was its own doing, and the library counts for everything it does from then on.
    /// </remarks>
    private static ActorStanding ResolveOwnStanding(ProcessTrustSnapshot process, Func<VerifiedActor, bool> isAccepted)
    {
        if (IsExemptionVoid(process) || process.ForeignModuleCheck == ProcessTrustTable.ModuleCheck.Failed)
        {
            return ActorStanding.Rejected;
        }

        if (process.IsVerdictPending)
        {
            return ActorStanding.Pending;
        }

        if (!isAccepted(Describe(process)))
        {
            return ActorStanding.Rejected;
        }

        return process.ForeignModuleCheck == ProcessTrustTable.ModuleCheck.Pending
            ? ActorStanding.Pending
            : ActorStanding.Accepted;
    }

    private static bool IsSameProgram(ProcessTrustSnapshot first, ProcessTrustSnapshot second) =>
        TrustDampingPolicy.NormalizePath(first.ImagePath) == TrustDampingPolicy.NormalizePath(second.ImagePath);

    private bool CanPrepareOwnChild(string? imageName) =>
        _exemptions.All.Any(exemption => exemption.Scope == ActorExemptionScope.OwnChild && exemption.CanBeActor(imageName));

    /// <summary>
    /// Remembers both sides of a match that was reported although it could have been a program preparing its own
    /// child. What they did with the program's data must be judged by who they are, not by their name and folder.
    /// </summary>
    private void QuestionParticipants(string ruleId, OpenEvent trigger)
    {
        if (!_exemptions.ForRule(ruleId).Any(static exemption => exemption.Scope == ActorExemptionScope.OwnChild))
        {
            return;
        }

        foreach (ProcessTrustSnapshot? process in
            new[] { _processTrustTable.TryGetProcessTrust(trigger.ProcessId, trigger.ProcessStartKey), TryGetStartedTarget(trigger) })
        {
            if (process is not null && CanPrepareOwnChild(Path.GetFileName(process.ImagePath)))
            {
                _questionedProcesses[process.ProcessStartKey] = process.ProcessId;
            }
        }
    }

    private ActorStanding ResolveQuestionedProcess(int pid, ulong startKey)
    {
        ProcessTrustSnapshot? process = _processTrustTable.TryGetProcessTrust(pid, startKey);
        return process is not null && process.ProcessStartKey == startKey
            ? ResolveOwnStanding(process, actor => _exemptions.All.Any(
                exemption => exemption.Scope == ActorExemptionScope.OwnChild && exemption.AcceptsActor(actor)))
            : ActorStanding.Rejected;
    }

    /// <summary>
    /// The process that the event acts on, or null while nothing has been reported about it. An older process can
    /// have had the same ID.
    /// </summary>
    private ProcessTrustSnapshot? TryGetStartedTarget(OpenEvent trigger) =>
        trigger.TargetProcessId > 4
            && _processTrustTable.TryGetProcessTrust(trigger.TargetProcessId, processStartKey: 0ul) is { ImagePath: not null } target
            && target.ProcessStartKey > trigger.ProcessStartKey
                ? target
                : null;

    private static VerifiedActor Describe(ProcessTrustSnapshot process) => new(
        Path.GetFileName(process.ImagePath) ?? string.Empty,
        process.OriginalFileName,
        process.SignatureValid ? MapSignerTier(process.TrustTier) : ActorSignerTier.None,
        process.VerifiedPublisherOrg);

    private ActorStanding ResolveActorStanding(ActorExemption exemption, OpenEvent trigger)
    {
        if (trigger.ProcessStartKey == 0ul || DetectionEventAdapter.IsSyntheticStartKey(trigger.ProcessStartKey))
        {
            return ActorStanding.Rejected;
        }

        ProcessTrustSnapshot? trust = _processTrustTable.TryGetProcessTrust(trigger.ProcessId, trigger.ProcessStartKey);
        if (trust is null || trust.ProcessStartKey != trigger.ProcessStartKey)
        {
            // Not this process, or not recorded yet. The reported name can only rule the program out.
            return exemption.CanBeActor(trigger.Fields.GetValueOrDefault("process"))
                ? ActorStanding.Pending
                : ActorStanding.Rejected;
        }

        string imageName = Path.GetFileName(trust.ImagePath) ?? string.Empty;
        if (!exemption.CanBeActor(imageName) || IsExemptionVoid(trust))
        {
            return ActorStanding.Rejected;
        }

        if (trust.IsVerdictPending || trust.IsStartPending)
        {
            return ActorStanding.Pending;
        }

        (bool isAncestorCheckRunning, bool hasUnfitAncestor) = InspectAncestors(trust);
        if (hasUnfitAncestor || !exemption.AcceptsActor(Describe(trust)))
        {
            return ActorStanding.Rejected;
        }

        // The program that started this one is often checked a moment later. Accepting before that would excuse
        // what an unsigned program is about to be blamed for.
        if (isAncestorCheckRunning && trust.ChainTrust == ProcessChainTrust.Unknown)
        {
            return ActorStanding.Pending;
        }

        return exemption.Scope == ActorExemptionScope.Action
            ? ActorStanding.Accepted
            : ResolveOwnStanding(trust, exemption.AcceptsActor);
    }

    /// <summary>
    /// Looks at everything that led to a process: the program that really created it and, where they differ, the
    /// parent it is attached to in the process tree. An ancestor is unfit when it did something serious, is
    /// controlled by another program, or could not be checked in the time that a check normally takes. A plain write
    /// into an ancestor does not count, because tools read the desktop's icons that way. It does count when the
    /// ancestor is an earlier process of the same program.
    /// </summary>
    /// <remarks>
    /// Script hosts and WMI are accepted on purpose. Developer tools open browsers that way, and refusing them gains
    /// little: malware gets a lookup by a real browser that is still shown but not scored, while downloads, written
    /// files, and hidden browser windows are reported as before.
    /// </remarks>
    private (bool IsCheckRunning, bool HasUnfitAncestor) InspectAncestors(ProcessTrustSnapshot process)
    {
        bool isCheckRunning = false;
        var seen = new HashSet<(int Pid, ulong Key)> { (process.ProcessId, process.ProcessStartKey) };
        var remaining = new Queue<ProcessTrustSnapshot>([process]);
        while (remaining.TryDequeue(out ProcessTrustSnapshot? link))
        {
            Visit(link.ParentProcessId, link.ParentProcessStartKey);
            if (_adapter.TryGetTrackedParent(link.ProcessId, link.ProcessStartKey) is { } attached)
            {
                Visit(attached.Pid, attached.Key);
            }

            if (remaining.Any(ancestor =>
                ancestor.HasHighSeverityCrossTacticEvidence
                || ancestor.IsControlledByOther
                || ancestor.IsVerdictMissing
                || (ancestor.IsInjectedByOther && IsSameProgram(ancestor, process))))
            {
                return (isCheckRunning, HasUnfitAncestor: true);
            }
        }

        return (isCheckRunning, HasUnfitAncestor: false);

        void Visit(int pid, ulong startKey)
        {
            if (pid > 4
                && seen.Count <= MaxInspectedAncestors
                && _processTrustTable.TryGetProcessTrust(pid, startKey) is { } ancestor
                && seen.Add((ancestor.ProcessId, ancestor.ProcessStartKey)))
            {
                isCheckRunning |= ancestor.IsVerdictPending || ancestor.IsStartPending;
                remaining.Enqueue(ancestor);
            }
        }
    }

    /// <summary>
    /// A signature says who built the file. It says nothing about the process once foreign code was loaded into
    /// it, once it did something serious, or when it only carries out what an untrusted program asked for.
    /// A browser outside its install folder is refused as well: a library that was planted next to it is often
    /// judged too late or not at all. A library planted in the install folder itself is a known limit.
    /// </summary>
    private static bool IsExemptionVoid(ProcessTrustSnapshot trust) =>
        trust.IsLolBin
        || trust.IsMixedTrustLineage
        || trust.IsInjectedByOther
        || DetectionEventAdapter.IsBrowserOutsideInstallFolder(trust)
        || trust.HasOwnInstallerPlugin
        || trust.DampingRevoked
        || trust.HasHighSeverityCrossTacticEvidence
        || trust.Anomalies != HostAuthenticodeAnomalies.None
        || trust.LiveHeaderState == GuestImageHeaderMatchState.ToctouMismatch
        || trust.ChainTrust == ProcessChainTrust.UntrustedAncestor;

    private static ActorSignerTier MapSignerTier(ImageSignatureTrustTier tier) => tier switch
    {
        ImageSignatureTrustTier.MicrosoftApp => ActorSignerTier.MicrosoftApp,
        ImageSignatureTrustTier.TrustedVendor => ActorSignerTier.TrustedVendor,
        _ => ActorSignerTier.None,
    };

    /// <summary>
    /// Shows an explained match as an informational finding of its own. It is kept out of the scoring inputs,
    /// benign features, process rollups, and trust evidence.
    /// </summary>
    private void ReportExplainedMatch(
        OpenMatch match,
        ActorExemption exemption,
        Dictionary<(bool IsSignal, long Sequence), OpenEvent>? batchEventsBySeq,
        MatchReportSink sink,
        ulong processStartKey)
    {
        ProcessTreeResolution tree = _adapter.ResolveTreeGroup(
            match.ProcessId,
            processStartKey,
            match.TrustLevel,
            isSuspiciousOrMalicious: false,
            isUnbackedApiCaller: false,
            eventTimestampUtc: match.TimestampUtc);
        List<string> evidence = [$"{match.RuleId}: {match.Hit.Title}"];
        if (ResolveEvidenceSnippetsForMatch(match, tree.ResolvedStartKey, batchEventsBySeq, batchZeroSeqEvents: null) is { } snippets)
        {
            evidence.AddRange(snippets);
        }

        LocalizedRuleText text = exemption.GetText(RuleLocalizationCatalog.DefaultLocale);
        const CoreAstaRuleLayer Layer = CoreAstaRuleLayer.Generic;
        string findingId = BuildFindingId(_bootSeq, Layer, exemption.FindingRuleId, tree.ExecutionTreeGroup);
        sink.UpdatedFindingsById[findingId] = MergeFinding(
            findingId,
            Layer,
            exemption.FindingRuleId,
            exemption.FindingRuleId,
            tree.ExecutionTreeGroup,
            TelemetrySignalSeverity.Info,
            TelemetryTrustLevel.GuestReported,
            text.Title,
            text.Description,
            attckIds: [],
            match.TimestampUtc,
            tree.LeadActor,
            match.ProcessId,
            isStrong: false,
            evidenceSummaries: evidence,
            groupTitle: text.GroupTitle,
            benignContext: text.BenignContext,
            packId: match.CatalogEntry.PackId);
    }
}
