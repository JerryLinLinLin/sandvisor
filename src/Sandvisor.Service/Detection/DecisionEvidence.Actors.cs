using System.Globalization;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    private readonly record struct ProcessProfile(
        int Pid, ulong Key, int ParentPid, ulong ParentKey, DateTimeOffset Start, string ImageClass, bool TrackedRoot,
        string ImageHint, Guid ImageDirectory, RoleSamples Samples);

    private readonly HookProcessLifetimes _lifetimes = new(MaxActors);
    private readonly Dictionary<(int Pid, ulong Start), int> _actors = [];
    private readonly Dictionary<int, ProcessProfile> _processes = [];
    private int _nextActor;

    private int Actor(int pid, ulong start, DateTimeOffset at)
    {
        if (!_lifetimes.IsCompatible(pid, start, at))
        {
            return 0;
        }

        if (!_actors.TryGetValue((pid, start), out int actor))
        {
            if (_nextActor >= MaxActors)
            {
                _trimmed = true;
                return 0;
            }

            actor = ++_nextActor;
            _actors.Add((pid, start), actor);
        }

        return actor;
    }

    private void ObserveProcesses(IReadOnlyList<TelemetryProcessRecord> processes)
    {
        if (processes.Count == 0)
        {
            return;
        }

        // Snapshots may repeat or present a child before its parent. Load all
        // lifetimes before interpreting a parent key or any PID-only target.
        foreach (TelemetryProcessRecord process in processes)
        {
            _lifetimes.Observe(process);
        }

        _trimmed |= _lifetimes.Incomplete;
        HashSet<int>? changed = null;
        foreach (TelemetryProcessRecord process in processes)
        {
            if (process.Source != TelemetrySource.LiveKernel)
            {
                continue;
            }

            int actor = Actor(process.ProcessId, process.ProcessStartKey, process.StartedAtUtc);
            if (actor == 0)
            {
                continue;
            }

            bool known = _processes.TryGetValue(actor, out ProcessProfile prior);
            var profile = new ProcessProfile(process.ProcessId, process.ProcessStartKey, process.ParentProcessId,
                process.ParentProcessStartKey, process.StartedAtUtc, Target(process.ImagePath), process.IsTrackedRoot,
                ImageHint(process), ImageDirectory(process.ImagePath), known ? prior.Samples : new RoleSamples());
            if (known && prior == profile)
            {
                continue;
            }

            _processes[actor] = profile;
            (changed ??= []).Add(actor);
        }

        // Even an exit-only update can invalidate an earlier parent or interaction.
        IndexRelevance();
        if (changed is null)
        {
            return;
        }

        foreach (int actor in changed)
        {
            ProcessProfile profile = _processes[actor];
            int parent = ParentActor(profile);
            RememberImageHint(profile, parent);
            string lineage = parent == 0 ? "parent=?" : string.Create(CultureInfo.InvariantCulture, $"parent=p{parent}");
            Add(new(actor, "process", profile.ImageClass, profile.TrackedRoot ? lineage + " tracked-root" : lineage),
                profile.Start);
        }
    }

    private string DescribeTarget(TelemetryApiEvent api, int actor, int pid, string relative, bool succeeded,
        out int targetActor)
    {
        targetActor = 0;
        // The relative PID remains useful for a failed attempt, independently of
        // whether either endpoint has a unique lifetime at the reported time.
        if (actor == 0 || !_lifetimes.TryResolve(api.ProcessId, api.TimestampUtc, out ulong start)
            || start != api.ProcessStartKey || !_processes.TryGetValue(actor, out ProcessProfile caller)
            || !_lifetimes.TryResolve(pid, api.TimestampUtc, out ulong targetStart)
            || (pid != api.ProcessId && targetStart == start)
            || !_actors.TryGetValue((pid, targetStart), out int target)
            || !_processes.TryGetValue(target, out ProcessProfile destination)
            || !UniqueOwner(caller) || !UniqueOwner(destination))
        {
            return relative + " generation=?";
        }

        targetActor = target;
        if (succeeded && actor != target)
        {
            ObserveInteraction(actor, target, api.TimestampUtc);
            ObserveChildCall(actor, destination, api);
        }

        string relation = target == actor ? "self"
            : ParentActor(destination) == actor ? "child"
            : ParentActor(caller) == target ? "parent"
            : "unknown";
        string timing = destination.Start < caller.Start ? "earlier"
            : destination.Start > caller.Start ? "later" : "same-time";
        string role = destination.TrackedRoot ? "tracked-root" : "process";
        return string.Create(CultureInfo.InvariantCulture,
            $"{relative} generation=p{target} role={role} image={destination.ImageClass} relation={relation} start-vs-actor={timing}");
    }
}
