using System.Diagnostics;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Remembers which processes changed the code or threads of another one. A signature describes the file, so it no
/// longer describes a process that runs someone else's code.
/// </summary>
internal sealed partial class ProcessTrustTable
{
    /// <summary>
    /// Only the process's own parent is harmless, and it can be stored twice: with and without its start key. A
    /// third source therefore settles the question. Counted separately for sources that took control, because that
    /// question is asked on its own.
    /// </summary>
    private const int MaxInjectionSourcesPerKind = 3;

    private const int MaxRecentInjections = 256;

    /// <summary>How long the start of a process can be reported after what others did to it.</summary>
    private static readonly TimeSpan s_lateStartWindow = TimeSpan.FromSeconds(5);

    /// <summary>
    /// <paramref name="TakesControl"/> is <see langword="false"/> for a plain write. Tools write to other programs to
    /// exchange data with them, for example to read the icons of the desktop, and nothing runs because of that.
    /// </summary>
    internal readonly record struct InjectionSource(int ProcessId, ulong ProcessStartKey, bool TakesControl);

    private readonly record struct RecentInjection(int TargetProcessId, InjectionSource Source);

    /// <summary>Changes whose target was named by process ID only, with the time each was last seen.</summary>
    private readonly OrderedDictionary<RecentInjection, long> _recentInjections = [];

    /// <summary>
    /// Records that one process wrote to, or took over a thread of, another. The source is stored and judged later,
    /// because this is often known before the start of the changed process was reported. Without a start key the
    /// target can be a process that is still known under this ID or one that is about to be reported, so both get it.
    /// </summary>
    public void RecordInjection(
        int sourceProcessId,
        ulong sourceStartKey,
        int targetProcessId,
        ulong targetStartKey,
        bool takesControl)
    {
        if (sourceProcessId <= 0 || targetProcessId <= 4 || sourceProcessId == targetProcessId)
        {
            return;
        }

        var source = new InjectionSource(sourceProcessId, sourceStartKey, takesControl);
        lock (_lock)
        {
            AddInjectionSource(
                TryFindRecordLocked(targetProcessId, targetStartKey) ?? GetOrCreateRecordLocked(targetProcessId, targetStartKey),
                source);
            if (targetStartKey != 0ul)
            {
                return;
            }

            var injection = new RecentInjection(targetProcessId, source);
            if (!_recentInjections.Remove(injection) && _recentInjections.Count >= MaxRecentInjections)
            {
                _recentInjections.RemoveAt(0);
            }

            _recentInjections.Add(injection, _timestampProvider());
        }
    }

    private static void AddInjectionSource(ProcessTrustRecord target, InjectionSource source)
    {
        target.InjectionSources ??= [];
        if (!target.InjectionSources.Contains(source)
            && target.InjectionSources.Count(known => known.TakesControl == source.TakesControl) < MaxInjectionSourcesPerKind)
        {
            target.InjectionSources.Add(source);
        }
    }

    /// <summary>Gives a process that was just reported what others did to its ID shortly before.</summary>
    private void AddRecentInjectionsLocked(ProcessTrustRecord started)
    {
        long now = _timestampProvider();
        while (_recentInjections.Count > 0
            && Stopwatch.GetElapsedTime(_recentInjections.GetAt(0).Value, now) >= s_lateStartWindow)
        {
            _recentInjections.RemoveAt(0);
        }

        foreach (RecentInjection injection in _recentInjections.Keys)
        {
            if (injection.TargetProcessId == started.ProcessId)
            {
                AddInjectionSource(started, injection.Source);
            }
        }
    }

    /// <summary>
    /// A program that prepares a process it created from its own file adds nothing foreign, and neither does the
    /// launcher of the same product. If that program was itself taken over, the new process is judged by its
    /// ancestors. A parent that only the process itself names, and the kernel did not confirm in time, does not count.
    /// </summary>
    /// <param name="process">The process that was changed.</param>
    /// <param name="onlyIfControlled">Leaves out sources that only wrote to the process.</param>
    /// <param name="writerResults">See <see cref="HasUntrustedModuleLocked"/>. <see langword="null"/> leaves dropped modules out.</param>
    private bool IsInjectedByOtherLocked(
        ProcessTrustRecord process,
        bool onlyIfControlled,
        Dictionary<ProcessTrustRecord, bool>? writerResults)
    {
        List<InjectionSource>? sources = onlyIfControlled
            ? process.InjectionSources?.FindAll(static source => source.TakesControl)
            : process.InjectionSources;
        if (sources is not { Count: > 0 } || process.NormalizedImagePath is null || IsStartPendingLocked(process))
        {
            return false;
        }

        ProcessTrustRecord? parent = FindParentLocked(process, process.ParentProcessId, process.ParentProcessStartKey);
        if (parent is null
            || !process.HasStartRecord
            || (parent.NormalizedImagePath != process.NormalizedImagePath
                && !IsProductLauncherLocked(parent, process, writerResults)))
        {
            return true;
        }

        return sources.Exists(source => source.ProcessId != parent.ProcessId
            || (source.ProcessStartKey != 0ul
                && parent.ProcessStartKey != 0ul
                && source.ProcessStartKey != parent.ProcessStartKey));
    }

    /// <summary>
    /// Whether a program is the small launcher of a browser, such as the one behind a web app shortcut. It starts
    /// the browser so early that the hook can take what Windows writes into a new process for its work. Both files
    /// must come from the same publisher, and the launcher must be in the folder of the browser or above it within
    /// the browser's install folder. Until both signatures and the launcher's libraries are checked, only a folder
    /// that needs administrator rights is good enough. A launcher that runs someone else's code is refused.
    /// </summary>
    private bool IsProductLauncherLocked(
        ProcessTrustRecord launcher,
        ProcessTrustRecord process,
        Dictionary<ProcessTrustRecord, bool>? writerResults)
    {
        string launcherFolder = GetFolder(launcher.NormalizedImagePath);
        ModuleCheck moduleCheck = GetForeignModuleCheckLocked(launcher);
        if (launcherFolder.Length == 0
            || (launcherFolder != GetFolder(process.NormalizedImagePath)
                && !DetectionEventAdapter.IsFolderOfBrowserInstall(launcherFolder, process.NormalizedImagePath!))
            || launcher.IsLolBin
            || launcher.InjectionSources is { Count: > 0 }
            || launcher.IsMixedTrustLineage
            || launcher.HasPendingSideloadProneUnsignedModule
            || moduleCheck == ModuleCheck.Failed
            || (writerResults is not null && HasUntrustedModuleLocked(launcher, writerResults)))
        {
            return false;
        }

        if (launcher.SignatureValid && process.SignatureValid)
        {
            return launcher.VerifiedPublisherOrg is not null
                && string.Equals(launcher.VerifiedPublisherOrg, process.VerifiedPublisherOrg, StringComparison.OrdinalIgnoreCase)
                && (moduleCheck == ModuleCheck.Passed || TrustDampingPolicy.IsInProgramFiles(launcherFolder));
        }

        return TrustDampingPolicy.IsInProgramFiles(launcherFolder)
            && (launcher.SignatureValid || IsVerdictPendingLocked(launcher))
            && (process.SignatureValid || IsVerdictPendingLocked(process));

        static string GetFolder(string? normalizedPath) =>
            normalizedPath is null ? string.Empty : normalizedPath[..(normalizedPath.LastIndexOf('\\') + 1)];
    }
}
