using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Trust of the processes that led to a process. Evaluated on demand, because the verdict on a parent often
/// arrives after its child has started, and only ever used to withhold a discount.
/// </summary>
internal sealed partial class ProcessTrustTable
{
    /// <summary>
    /// Far beyond any real process tree. A longer chain is treated as untrusted, so that a program cannot shake
    /// off its ancestry by starting itself often enough.
    /// </summary>
    private const int MaxChainLinks = 64;

    private enum ChainLinkTrust : byte
    {
        Acceptable,
        Undetermined,
        Untrusted,
    }

    /// <summary>
    /// Returns the weakest link among the ancestors of <paramref name="process"/>. Follows both the process that
    /// really created it and the parent it declares: the first defeats parent spoofing, the second survives
    /// elevation, where a Windows service creates the process on behalf of the program that asked for it.
    /// A Windows shell or service launcher is where a chain normally ends. Its own parents are still followed as
    /// far as they are known, because a program can start one and run its own code in it.
    /// </summary>
    /// <param name="process">The process whose ancestors are evaluated.</param>
    /// <param name="writerResults">See <see cref="HasUntrustedModuleLocked"/>. <see langword="null"/> leaves dropped modules out.</param>
    private ProcessChainTrust GetChainTrustLocked(
        ProcessTrustRecord process,
        Dictionary<ProcessTrustRecord, bool>? writerResults)
    {
        List<ProcessTrustRecord> links = [process];
        bool isComplete = true;

        for (int i = 0; i < links.Count; i++)
        {
            ProcessTrustRecord link = links[i];
            bool isLauncher = i > 0 && IsWindowsLauncherLocked(link);
            if (i > 0)
            {
                // What a launcher starts says nothing about it any more once another program controls it.
                ChainLinkTrust trust = isLauncher && !IsInjectedByOtherLocked(link, onlyIfControlled: true, writerResults)
                    ? ChainLinkTrust.Acceptable
                    : GetChainLinkTrustLocked(link, writerResults);
                if (trust == ChainLinkTrust.Untrusted || links.Count > MaxChainLinks)
                {
                    return ProcessChainTrust.UntrustedAncestor;
                }

                isComplete &= trust == ChainLinkTrust.Acceptable;
            }

            // A parent that only the process itself names can make a chain untrusted, but never clean.
            isComplete &= isLauncher || link.HasStartRecord;
            isComplete &= AddParentLinkLocked(
                links,
                link,
                isLauncher,
                link.ParentProcessId,
                link.ParentProcessStartKey);
            if (link.DeclaredParentProcessId != 0)
            {
                isComplete &= AddParentLinkLocked(
                    links,
                    link,
                    isLauncher,
                    link.DeclaredParentProcessId,
                    link.DeclaredParentProcessStartKey);
            }
        }

        return isComplete ? ProcessChainTrust.Clean : ProcessChainTrust.Unknown;
    }

    /// <summary>
    /// Returns <see langword="false"/> when the parent, or that it started first, is not known. A launcher may
    /// have an unknown parent: Windows starts it from processes that the guest does not report.
    /// </summary>
    private bool AddParentLinkLocked(
        List<ProcessTrustRecord> links,
        ProcessTrustRecord child,
        bool isChildLauncher,
        int parentProcessId,
        ulong parentProcessStartKey)
    {
        if (parentProcessId is > 0 and <= 4)
        {
            return true;
        }

        ProcessTrustRecord? parent = FindParentLocked(child, parentProcessId, parentProcessStartKey);
        if (parent is null)
        {
            return isChildLauncher;
        }

        bool isOrderKnown = parent.ProcessStartKey != 0ul && child.ProcessStartKey != 0ul;
        if (isChildLauncher && !isOrderKnown && parentProcessStartKey == 0ul)
        {
            // The process that started the launcher is usually long gone and its ID reused. Everything the user
            // starts descends from the launcher, so a mere ID match must not blame the later process for it.
            return false;
        }

        if (!links.Contains(parent))
        {
            links.Add(parent);
        }

        // Without both start keys the two could name each other as parent, and the walk would end nowhere.
        return isOrderKnown || IsWindowsLauncherLocked(parent);
    }

    private ChainLinkTrust GetChainLinkTrustLocked(
        ProcessTrustRecord link,
        Dictionary<ProcessTrustRecord, bool>? writerResults)
    {
        if (link.IsMixedTrustLineage
            || IsInjectedByOtherLocked(link, onlyIfControlled: true, writerResults)
            || (writerResults is not null && HasUntrustedModuleLocked(link, writerResults)))
        {
            return ChainLinkTrust.Untrusted;
        }

        bool isShippedFile = IsInShippedProgramFolder(link.NormalizedImagePath)
            && !IsWrittenSystemFileLocked(link.NormalizedImagePath!);
        if (isShippedFile && IsUnsignedInShippedFolder(link))
        {
            // A verified script host or shell says nothing about the script it runs.
            return IsWriteHistoryComplete && !link.IsLolBin ? ChainLinkTrust.Acceptable : ChainLinkTrust.Undetermined;
        }

        if (IsConfirmedUntrustedTier(link))
        {
            return ChainLinkTrust.Untrusted;
        }

        // A program that kept the guest from checking it (padded beyond the limit, or moved away while running)
        // must not do better than one that was checked and found unsigned.
        if (link is { HasIncompleteVerdict: true, HasGuestVerdict: true } && !isShippedFile)
        {
            return ChainLinkTrust.Untrusted;
        }

        return link is { SignatureValid: true, IsLolBin: false } ? ChainLinkTrust.Acceptable : ChainLinkTrust.Undetermined;
    }

    /// <summary>
    /// Resolves a parent by its start key. Without one (the creator is reported by process ID only) the process
    /// that last had this ID before the child started is meant, never a later one that reused the ID.
    /// </summary>
    private ProcessTrustRecord? FindParentLocked(ProcessTrustRecord child, int parentProcessId, ulong parentProcessStartKey)
    {
        if (parentProcessId <= 0)
        {
            return null;
        }

        if (parentProcessStartKey != 0ul)
        {
            var key = new ProcessKey(parentProcessId, parentProcessStartKey);
            return StartedBefore(key, child) ? _byProcessKey.GetValueOrDefault(key) : null;
        }

        if (!_latestKeyByPid.TryGetValue(parentProcessId, out ProcessKey latest))
        {
            return null;
        }

        if (StartedBefore(latest, child))
        {
            return _byProcessKey.GetValueOrDefault(latest);
        }

        ProcessTrustRecord? newestEarlier = null;
        foreach ((ProcessKey key, ProcessTrustRecord candidate) in _byProcessKey)
        {
            if (key.ProcessId == parentProcessId
                && StartedBefore(key, child)
                && (newestEarlier is null || key.ProcessStartKey > newestEarlier.ProcessStartKey))
            {
                newestEarlier = candidate;
            }
        }

        return newestEarlier;
    }

    /// <summary>Start keys grow with every process the guest starts; zero means the guest did not report one.</summary>
    private static bool StartedBefore(ProcessKey candidate, ProcessTrustRecord child) =>
        candidate.ProcessStartKey == 0ul
        || child.ProcessStartKey == 0ul
        || candidate.ProcessStartKey < child.ProcessStartKey;
}
