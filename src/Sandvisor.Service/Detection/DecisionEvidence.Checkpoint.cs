using Sandvisor.Core.Detection;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    private const int CheckpointVersion = 2;
    private readonly Dictionary<string, uint> _checkpointIds = new(StringComparer.Ordinal);
    private bool _resumed;
    private long _guestSequence;

    internal long GuestSequence => _guestSequence;

    // Bounded, in the same transaction as the scored slice. Do not persist
    // transient file/actor references or unreviewed guest-supplied text.
    internal ObservationCheckpoint CaptureCheckpoint() =>
        new(CheckpointVersion, LastBatch, LastActor, _agent,
            [_fileSequences.Capture(), _registrySequences.Capture(), _networkSequences.Capture(), _apiSequences.Capture()],
            [
                _reads, _browserStoreReads, _creates, _writes, _renames, _deletes, _userDataChanges,
                _startupChanges, _changedNew, _changedAfterRead, _changedUnknown, _persistenceWrites,
                _publicNetwork, _publicSent, _privateNetwork, _blocked, _apiRecords, _possiblePairs,
                _truncatedHooks, _replayed, _loss ? 1 : 0, _uncertainOrder ? 1 : 0, _episodesTrimmed ? 1 : 0,
                _observations, _repeats, _backgroundRows, _backgroundRuns, _unknownRows,
                _samePathWrites, _samePathRenames, _samePathDeletes, _otherPathWrites,
                _crossBatchChanges, _historyTrimmed ? 1 : 0,
            ],
            CaptureEpisodes(),
            [.. _hookCounts.Select(pair => pair.Value.Capture(_checkpointIds.GetValueOrDefault(pair.Key)))],
            (int)_scriptTerms,
            _guestSequence,
            Workflows: new(_binaryWrites, _uninstallWrites, _autorunWrites, _serviceWrites, _taskWrites,
                _winlogonWrites, _binaryCreates, _binaryRenames, _userDataDestinations, _otherDestinations,
                _origins.Evictions, _observedSend, HasStoreOrder, HasGeneralOrder, _timingConflict));

    internal void RestoreCheckpoint(ObservationCheckpoint? state, bool resumed, long cursor = 0)
    {
        if (!resumed)
        {
            return;
        }

        _resumed = true;
        ClearFileHistory();
        ResetConsequences();
        _origins.Clear();
        _restoredLaunchFloor = Math.Max(0, cursor);
        _trimmed = true;
        if (state is not
            {
                Actor: >= 0 and <= MaxActors, Batch: >= 0,
                Episodes.Count: <= MaxSamples, Streams.Count: 4, Hooks.Count: <= 128,
            }
            || state is not ({ Version: 1, Totals.Count: 28 } or { Version: CheckpointVersion, Totals.Count: 34 })
            || !state.Streams.All(SequenceWindow.Valid)
            || state.Totals.Any(static n => n is < 0 or > long.MaxValue / 2)
            || (state.EpochDigest is { } digest && (digest.Length != 64 || !digest.All(char.IsAsciiHexDigitUpper))))
        {
            _loss = true;
            return;
        }

        _agent = state.EpochDigest;
        _fileSequences.Restore(state.Streams[0]);
        _registrySequences.Restore(state.Streams[1]);
        _networkSequences.Restore(state.Streams[2]);
        _apiSequences.Restore(state.Streams[3]);
        IReadOnlyList<long> c = state.Totals;
        _reads = c[0];
        _browserStoreReads = c[1];
        _creates = c[2];
        _writes = c[3];
        _renames = c[4];
        _deletes = c[5];
        _userDataChanges = c[6];
        _startupChanges = c[7];
        _changedNew = c[8];
        _changedAfterRead = c[9];
        _changedUnknown = c[10];
        _persistenceWrites = c[11];
        _publicNetwork = c[12];
        _publicSent = c[13];
        _privateNetwork = c[14];
        _blocked = c[15];
        _apiRecords = c[16];
        _possiblePairs = c[17];
        _truncatedHooks = c[18];
        _replayed = c[19];
        _guestSequence = Math.Max(0, state.GuestSequence ?? 0);
        // Earlier writers could commit repeated observations without updated counters.
        // Keep reporting loss when a legacy or interrupted checkpoint trails the cursor.
        _loss = c[20] != 0 || cursor > _guestSequence;
        _uncertainOrder = c[21] != 0;
        _episodesTrimmed = c[22] != 0;
        _observations = c[23];
        _repeats = c[24];
        _backgroundRows = c[25];
        _backgroundRuns = c[26];
        _unknownRows = c[27];
        // Version 1 has no actor-specific history. Never infer it from path-only totals.
        if (state.Version == CheckpointVersion)
        {
            if (c[28] + c[31] > _writes || c[29] > _renames || c[30] > _deletes
                || c[32] > (decimal)c[28] + c[29] + c[30] + c[31] || c[33] > 1)
            {
                _loss = true;
            }
            else
            {
                _samePathWrites = c[28];
                _samePathRenames = c[29];
                _samePathDeletes = c[30];
                _otherPathWrites = c[31];
                _crossBatchChanges = c[32];
                _historyTrimmed = c[33] != 0;
            }
        }

        RestoreScriptTerms(state.ScriptTerms);
        ResumeCounters(state.Actor, state.Batch);
        RestoreEpisodes(state.Episodes);
        foreach (HookCountCheckpoint hook in state.Hooks)
        {
            string? symbol = hook.Id == 0 ? "other" : HookApiObservation.SymbolFor(hook.Id);
            if (symbol is null || HookCounts.Restore(hook) is not { } counts || !_hookCounts.TryAdd(symbol, counts))
            {
                _loss = true;
                continue;
            }

            _checkpointIds[symbol] = hook.Id;
        }

        if (state.Version == CheckpointVersion && state.Workflows is { } workflows)
        {
            RestoreWorkflows(workflows);
        }

        _priorDestinationsUnknown = _userDataDestinations + _otherDestinations < _otherPathWrites;
    }
}
