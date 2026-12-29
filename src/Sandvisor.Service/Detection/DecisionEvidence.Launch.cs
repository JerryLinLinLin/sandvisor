using System.Globalization;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    // One live delivery. Never checkpoint the path, process key or cross-boot association.
    // A read can be an application, helper, preview or scanner. It cannot establish user
    // intent, execution of a script, successful parsing or the identity of executed bytes.
    internal sealed class LaunchObservation
    {
        private readonly string _path;
        private readonly string _sha256;
        private readonly DateTimeOffset _delivered;
        private long _sequenceFloor;
        private DecisionEvidence? _boundEvidence;
        private DateTimeOffset _firstObservation;
        private (int Pid, DateTimeOffset Start)? _provisionalRoot;

        public LaunchObservation(CopiedInBaselineFile file, DecisionEvidence? prior)
        {
            RuntimeVmId = file.LaunchRuntimeVmId;
            _path = file.GuestPath;
            _sha256 = file.Sha256!;
            _delivered = file.LaunchDeliveredUtc;
            if (prior is not null)
            {
                BindReplayFloor(prior);
                // A running VM can stream a mutation while the host finishes inspection
                // and configures monitoring, before the accepted launch is published.
                if (prior._launchMutations.GetValueOrDefault(Fingerprint(_path)) >= _delivered)
                {
                    Consumption = new(LaunchConsumptionState.Changed);
                }
                else if (prior._lastLaunchUncertainty != default
                    && prior._lastLaunchUncertainty >= file.LaunchStartedHostUtc)
                {
                    Consumption = new(LaunchConsumptionState.Incomplete);
                }
            }
        }

        public Guid RuntimeVmId { get; }
        public LaunchConsumptionEvidence Consumption { get; private set; } = new(LaunchConsumptionState.Unobserved);

        // A delivery may have arrived before the pipeline restored its checkpoint.
        // Bind once per hydrated evidence instance, never advance the boundary on
        // repeated EnsureHydrated calls as live pages arrive.
        public void BindReplayFloor(DecisionEvidence evidence)
        {
            if (!ReferenceEquals(_boundEvidence, evidence))
            {
                _provisionalRoot = null;
                _boundEvidence = evidence;
                _sequenceFloor = Math.Max(evidence._fileSequences.Highest,
                    Math.Max(evidence._restoredLaunchFloor, evidence._guestSequence));
            }
        }

        // The trusted planner emits fully qualified DOS paths. Never expand relative paths,
        // follow links, or use host file APIs to resolve a guest-supplied name.
        public static bool IsDeliveryPath(string path) =>
            path is { Length: > 3 and <= MaxPathChars } && char.IsAsciiLetter(path[0])
            && path[1] == ':' && path[2] == '\\' && !path.EndsWith('\\')
            && !path.AsSpan(3).ContainsAny(':', '/', '\0')
            && !path.Contains(@"\\", StringComparison.Ordinal)
            && !path.Contains(@"\.\", StringComparison.Ordinal)
            && !path.Contains(@"\..\", StringComparison.Ordinal);

        public void Observe(GuestTelemetryBatch batch, DecisionEvidence evidence)
        {
            if (Consumption.State is LaunchConsumptionState.Changed or LaunchConsumptionState.Ambiguous)
            {
                return;
            }

            LaunchConsumptionEvidence previous = Consumption;
            var pending = _provisionalRoot;
            _provisionalRoot = null;
            if (evidence.LaunchCoverageGap
                || (Consumption.Actor is int prior
                    && (!evidence._processes.TryGetValue(prior, out ProcessProfile profile)
                        || !evidence.Resolves(profile, _firstObservation))))
            {
                Consumption = new(LaunchConsumptionState.Incomplete);
            }
            else if (pending is not null)
            {
                Consumption = new(LaunchConsumptionState.Unobserved);
            }

            // Even on or after a gap, a known mutation revokes the delivery context.
            // Only an exact provisional-root promotion can reestablish an actor.
            ObserveAccesses(batch, evidence, pending);

            if (previous != Consumption)
            {
                evidence.NoveltyRevision++;
            }
        }

        // The file model describes only the delivered object. An image path alone is not proof of identity.
        internal bool EligibleForProfile => Consumption is { Actor: int actor, State: LaunchConsumptionState.Read
                or LaunchConsumptionState.ImageStart }
            && _boundEvidence is { } evidence && evidence._processes.TryGetValue(actor, out ProcessProfile process)
            && evidence.Resolves(process, _firstObservation)
            && (Consumption.HashMatched || (Consumption.State == LaunchConsumptionState.ImageStart
                && process.TrackedRoot && Consumption.StartedBeforeDelivery == false));

        public string Describe()
        {
            if (Consumption.Actor is not int actor)
            {
                return $"launch_access={Consumption.State} execution_identity=unconfirmed\n";
            }

            string timing = Consumption.StartedBeforeDelivery switch
            {
                true => "existing",
                false => "new",
                null => "unknown",
            };
            string digest = Consumption.HashMatched ? "matched" : "unknown";
            string role = "";
            if (_boundEvidence is { } evidence && evidence._processes.TryGetValue(actor, out ProcessProfile process)
                && evidence.Resolves(process, _firstObservation))
            {
                string tracked = process.TrackedRoot ? "yes" : "no";
                role = $" guest_tracked_root={tracked} unverified_image_hint={process.ImageHint}";
            }

            return string.Create(CultureInfo.InvariantCulture,
                $"launch_access={Consumption.State} guest_actor=p{actor} at_delivery={timing} guest_digest={digest}{role} execution_identity=unconfirmed\n");
        }

        private void ObserveAccesses(GuestTelemetryBatch batch, DecisionEvidence evidence,
            (int Pid, DateTimeOffset Start)? pending)
        {
            foreach (TelemetryFileEvent file in batch.Files ?? [])
            {
                if (file.Source != TelemetrySource.LiveKernel || file.TimestampUtc < _delivered
                    || (!Matches(file.Path) && !Matches(file.OldPath)))
                {
                    continue;
                }

                string? action = DetectionEventAdapter.MapFileActionToEventName(file.Action);
                if (action is "file.create" or "file.write" or "file.delete" or "file.rename"
                    || (file.Sha256 is { } reported && !string.Equals(reported, _sha256, StringComparison.OrdinalIgnoreCase)))
                {
                    // A replacement, including either endpoint of a rename, revokes the
                    // association for this entire delivery even if the path is reused.
                    Consumption = new(LaunchConsumptionState.Changed);
                    return;
                }

                // Kernel read size is the I/O length, never the file's total length.
                if (action == "file.read" && Matches(file.Path) && file.SizeBytes > 0
                    && file.TimestampUtc > _delivered && file.Sequence > _sequenceFloor)
                {
                    ObserveActor(evidence, file.ProcessId, file.ProcessStartKey, file.TimestampUtc,
                        LaunchConsumptionState.Read, file.Sha256 is not null);
                }
            }

            if (Consumption.State == LaunchConsumptionState.Incomplete)
            {
                return;
            }

            foreach (TelemetryProcessRecord process in batch.Processes ?? [])
            {
                if (process.Source == TelemetrySource.LiveKernel && process.StartedAtUtc > _delivered
                    && Matches(process.ImagePath))
                {
                    // Headless launches can publish the tracked root before its ETW key.
                    // Keep exactly one unresolved marker. Never bind a read or host copy
                    // to the PID, or recover an unrelated missing generation.
                    if (process is { IsTrackedRoot: true, ProcessId: > 0, ProcessStartKey: 0,
                        IsAlive: true, ExitedAtUtc: null })
                    {
                        var marker = (process.ProcessId, process.StartedAtUtc);
                        if (pending is { } prior && prior != marker)
                        {
                            Consumption = new(LaunchConsumptionState.Incomplete);
                            return;
                        }

                        pending = marker;
                        continue;
                    }

                    ObserveActor(evidence, process.ProcessId, process.ProcessStartKey, process.StartedAtUtc,
                        LaunchConsumptionState.ImageStart, hashMatched: false);
                }
            }

            if (pending is not { } root)
            {
                return;
            }

            if (Consumption.State == LaunchConsumptionState.Unobserved)
            {
                // Unrelated pages and repeated provisional snapshots may precede promotion.
                // A different record for that PID ends the wait, even on another path.
                if (batch.Processes?.Any(p => p.ProcessId == root.Pid
                    && (p.ProcessStartKey != 0 || p.StartedAtUtc != root.Start || !p.IsTrackedRoot
                        || !p.IsAlive || p.ExitedAtUtc is not null || !Matches(p.ImagePath))) != true)
                {
                    _provisionalRoot = root;
                }

                Consumption = new(LaunchConsumptionState.Incomplete);
            }
            else if (Consumption.Actor is int actor && !ConfirmsRoot(batch, evidence, root, actor))
            {
                Consumption = new(LaunchConsumptionState.Incomplete);
            }
        }

        private bool ConfirmsRoot(GuestTelemetryBatch batch, DecisionEvidence evidence,
            (int Pid, DateTimeOffset Start) root, int actor)
        {
            if (Consumption.State != LaunchConsumptionState.ImageStart
                || !evidence._processes.TryGetValue(actor, out ProcessProfile profile)
                || profile.Pid != root.Pid || !profile.TrackedRoot || !evidence.Resolves(profile, root.Start))
            {
                return false;
            }

            return batch.Processes?.Any(p => p.Source == TelemetrySource.LiveKernel
                && p.ProcessId == root.Pid && p.ProcessStartKey == profile.Key && p.StartedAtUtc == profile.Start
                && HookProcessLifetimes.ReplacesProvisionalRoot(p, root.Start) && Matches(p.ImagePath)) == true;
        }

        private bool Matches(string? path) => string.Equals(path, _path, StringComparison.OrdinalIgnoreCase);

        private void ObserveActor(DecisionEvidence evidence, int pid, ulong key, DateTimeOffset at,
            LaunchConsumptionState access, bool hashMatched)
        {
            if (Consumption.State is LaunchConsumptionState.Incomplete or LaunchConsumptionState.Ambiguous)
            {
                return;
            }

            if (!evidence._actors.TryGetValue((pid, key), out int actor)
                || !evidence._processes.TryGetValue(actor, out ProcessProfile process)
                || !evidence.Resolves(process, at))
            {
                Consumption = new(LaunchConsumptionState.Incomplete);
                return;
            }

            if (Consumption.Actor is int earlier && earlier != actor)
            {
                Consumption = new(LaunchConsumptionState.Ambiguous);
                return;
            }

            if (Consumption.Actor is null || at < _firstObservation)
            {
                _firstObservation = at;
            }

            bool? existing = process.Start == _delivered ? null : process.Start < _delivered;
            LaunchConsumptionState state = Consumption.State == LaunchConsumptionState.ImageStart
                ? Consumption.State : access;
            Consumption = new(state, actor, existing, Consumption.HashMatched || hashMatched);
        }
    }

    private readonly Dictionary<Guid, DateTimeOffset> _launchMutations = [];
    private long _restoredLaunchFloor;
    private DateTimeOffset _lastLaunchUncertainty;

    private bool LaunchCoverageGap { get; set; }

    private void RememberLaunchMutation(Guid path, DateTimeOffset at)
    {
        if (path == Guid.Empty)
        {
            return;
        }

        if (_launchMutations.Count == MaxPaths && !_launchMutations.ContainsKey(path))
        {
            _launchMutations.Clear();
            _lastLaunchUncertainty = DateTimeOffset.UtcNow;
        }

        if (at > _launchMutations.GetValueOrDefault(path))
        {
            _launchMutations[path] = at;
        }
    }
}
