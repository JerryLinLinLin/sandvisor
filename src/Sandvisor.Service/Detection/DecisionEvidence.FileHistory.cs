using System.Globalization;
using System.Text;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    [Flags]
    private enum FileEffects
    {
        None = 0,
        Write = 1,
        Rename = 2,
        Delete = 4,
        WriteElsewhere = 8,
        WriteThenDelete = 16,
    }

    private readonly record struct FileRead(
        int Actor, int Batch, long Sequence, DateTimeOffset At, DateTimeOffset? WrittenAt = null,
        DateTimeOffset? DllReadAt = null);

    private readonly record struct OtherWrite(
        Guid Original, Guid Destination, FileRead Read, long Sequence, DateTimeOffset At);

    private const long FileHistoryTicks = 5 * TimeSpan.TicksPerSecond;
    private const int MaxFileHistoryChars = 400;
    private readonly Dictionary<Guid, FileRead> _documentReads = [];
    private readonly Dictionary<int, Guid> _lastDocumentRead = [];
    private readonly Dictionary<Guid, FileEffects> _readPathEffects = [];
    private readonly Dictionary<Guid, bool> _readPathChanges = [];
    private bool _readPathCoverageIncomplete;
    // At most one pending destination per resolved actor, bounded by MaxActors.
    private readonly Dictionary<int, OtherWrite> _pendingWrites = [];
    private readonly Dictionary<Guid, int> _destinationOwners = [];
    private int? _singleFileActor;
    private DateTimeOffset _latestFileLink;
    private long _writesAfterDllRead;
    private long _renamesBack;
    private long _originalDeletes;
    private long _samePathWrites;
    private long _samePathRenames;
    private long _samePathDeletes;
    private long _otherPathWrites;
    private long _userDataDestinations;
    private long _otherDestinations;
    private bool _priorDestinationsUnknown;
    private long _crossBatchChanges;
    private bool _historyTrimmed;
    private bool _pathSampleFull;
    private int _historyOverflowBatch;

    // Match normalized path text only. No file IDs, content, aliases or host path resolution.
    private static Guid HistoryPath(string? raw, Guid digest)
    {
        string? validated = ValidatedDrivePath(raw, MaxPathChars);
        return validated is null ? Guid.Empty : ReferenceEquals(raw, validated) ? digest : Fingerprint(validated);
    }

    private static bool IsSharePath(string? path) =>
        path is { Length: > 2 and <= MaxPathChars } && path.StartsWith(@"\\", StringComparison.Ordinal)
        && path[2] is not ('?' or '.');

    private void ClearFileHistory()
    {
        _documentReads.Clear();
        _lastDocumentRead.Clear();
        _pendingWrites.Clear();
        _destinationOwners.Clear();
        _readPathCoverageIncomplete = true;
    }

    // Independent of the short same-actor links. Once a kernel mutation touches a
    // read path, no subsequent read can erase it, even across process generations.
    private void MarkReadPathChanged(Guid path)
    {
        if (_readPathChanges.ContainsKey(path))
        {
            _readPathChanges[path] = true;
        }
    }

    private void InvalidateDestination(Guid path)
    {
        if (_destinationOwners.Remove(path, out int owner))
        {
            _pendingWrites.Remove(owner);
        }
    }

    private void RememberPendingWrite(int actor, OtherWrite write)
    {
        _pendingWrites[actor] = write;
        _destinationOwners[write.Destination] = actor;
    }

    // Only the caller's next mutation can complete its sequence. Additional measured
    // chunks to the same destination advance time without extending the read window.
    private void ObserveNextMutation(int actor, TelemetryFileEvent file, string action, Guid path, Guid source)
    {
        bool pending = _pendingWrites.Remove(actor, out OtherWrite other);
        if (pending)
        {
            _destinationOwners.Remove(other.Destination);
        }

        // Another caller touching either end of this mutation invalidates ownership there.
        InvalidateDestination(path);
        if (source != path)
        {
            InvalidateDestination(source);
        }

        if (!pending || file.Sequence <= other.Sequence || file.TimestampUtc <= other.At
            || file.TimestampUtc.UtcTicks - other.Read.At.UtcTicks > FileHistoryTicks
            || !_documentReads.TryGetValue(other.Original, out FileRead current) || current != other.Read
            || !_processes.TryGetValue(actor, out ProcessProfile process)
            || !Resolves(process, current.At) || !Resolves(process, other.At) || !Resolves(process, file.TimestampUtc))
        {
            return;
        }

        if (action == "write" && path == other.Destination && file.SizeBytes >= 0)
        {
            // The first write was measured. A subsequent zero-byte notification
            // at that same destination cannot create or extend the five-second link.
            RememberPendingWrite(actor, other with { Sequence = file.Sequence, At = file.TimestampUtc });
        }
        else if (action == "rename" && source == other.Destination && path == other.Original)
        {
            RecordFileActor(actor, file.TimestampUtc);
            _renamesBack++;
        }
        else if (action == "delete" && path == other.Original)
        {
            RecordFileActor(actor, file.TimestampUtc);
            _originalDeletes++;
        }
    }

    // Each link already requires one resolved caller. Only attribute the aggregate
    // when all its links share that generation, including links across pages.
    private void RecordFileActor(int actor, DateTimeOffset at)
    {
        _singleFileActor ??= actor;
        if (_singleFileActor != actor)
        {
            _singleFileActor = 0;
        }

        if (at > _latestFileLink)
        {
            _latestFileLink = at;
        }
    }

    private void RememberReadPathEffect(Guid path, FileEffects effect)
    {
        // Count distinct linked read paths separately from links. Repeated saves to the
        // same path do not imply a wider impact. Never join events from this table.
        if (!_readPathEffects.TryGetValue(path, out FileEffects previous) && _readPathEffects.Count == MaxPaths)
        {
            _pathSampleFull = true;
            _historyTrimmed = true;
            return;
        }

        _readPathEffects[path] = previous | effect;
    }

    // A path-only prior-read can belong to another actor. For this narrower count,
    // require a positive read and an independently resolved generation at both times.
    private void ObserveFileHistory(int actor, TelemetryFileEvent file, string action, string target,
        Guid path, Guid source, string origin)
    {
        if (_historyOverflowBatch == _batch)
        {
            return;
        }

        if (action is "create" or "write" or "delete" or "rename")
        {
            MarkReadPathChanged(path);
            if (source != path)
            {
                MarkReadPathChanged(source);
            }
        }

        if (IsSharePath(file.Path) || action == "rename" && IsSharePath(file.OldPath))
        {
            // A share is outside this drive-only comparison. A move across the
            // boundary can still invalidate its local endpoint.
            _lastDocumentRead.Remove(actor);
            if (action == "rename")
            {
                _documentReads.Remove(path);
                _documentReads.Remove(source);
            }

            if (action is not ("read" or "read-request"))
            {
                // A share operation cannot complete a drive-only sequence. Cancel
                // its caller and any staged destination touched by a cross-boundary move.
                if (_pendingWrites.Remove(actor, out OtherWrite priorWrite))
                {
                    _destinationOwners.Remove(priorWrite.Destination);
                }
                InvalidateDestination(path);
                InvalidateDestination(source);
            }

            return;
        }

        if (path == Guid.Empty || source == Guid.Empty || file.Action is not
            ("Read" or "ReadRequested" or "Created" or "Modified" or "Renamed" or "Deleted"))
        {
            _historyTrimmed |= _documentReads.Count > 0 || target == "user-data";
            ClearFileHistory();
            return;
        }

        bool resolved = _processes.TryGetValue(actor, out ProcessProfile process)
            && Resolves(process, file.TimestampUtc);
        if (action is "read" or "read-request")
        {
            bool hadRead = _lastDocumentRead.Remove(actor, out Guid document);
            if (action != "read" || file.SizeBytes <= 0 || !resolved)
            {
                return;
            }

            if (target != "user-data")
            {
                // Keep only an ordered observation across measured DLL reads.
                // It must never contribute to the direct other-path write totals.
                if (hadRead && file.Path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase)
                    && _documentReads.TryGetValue(document, out FileRead pendingRead)
                    && pendingRead.Actor == actor && file.TimestampUtc > (pendingRead.DllReadAt ?? pendingRead.At)
                    && file.TimestampUtc.UtcTicks - pendingRead.At.UtcTicks < FileHistoryTicks)
                {
                    _documentReads[document] = pendingRead with { DllReadAt = file.TimestampUtc };
                    _lastDocumentRead[actor] = document;
                }

                return;
            }

            if (_documentReads.Count == MaxPaths && !_documentReads.ContainsKey(path))
            {
                // Reclaim expired entries before dropping an active burst.
                foreach ((Guid key, FileRead candidate) in _documentReads)
                {
                    if (file.TimestampUtc.UtcTicks - candidate.At.UtcTicks > FileHistoryTicks)
                    {
                        _documentReads.Remove(key);
                    }
                }

                if (_documentReads.Count == MaxPaths)
                {
                    // A later write in this burst could match a displaced source.
                    // Avoid relabeling it as an unrelated path after a partial reset.
                    _historyOverflowBatch = _batch;
                    _historyTrimmed = true;
                    ClearFileHistory();
                    return;
                }
            }

            _documentReads[path] = new(actor, _batch, file.Sequence, file.TimestampUtc);
            _lastDocumentRead[actor] = path;
            if (_readPathChanges.Count < MaxPaths)
            {
                _readPathChanges.TryAdd(path, false);
            }
            else if (!_readPathChanges.ContainsKey(path))
            {
                _readPathCoverageIncomplete = true;
            }
            return;
        }

        ObserveNextMutation(actor, file, action, path, source);

        // Overwrite dispositions can produce a zero-byte Modified before the first
        // measured write. It cannot confirm a write or consume this actor's read.
        // A different generation touching the same path still breaks the link.
        if (resolved && action == "write" && file.SizeBytes == 0)
        {
            if (_documentReads.TryGetValue(source, out FileRead previous) && previous.Actor != actor)
            {
                _documentReads.Remove(source);
            }

            return;
        }

        // Any actor can replace a path. A rename invalidates both names and never
        // transfers a read to its destination. A create can precede a separate write.
        bool samePath = _documentReads.Remove(source, out FileRead read);
        if (source != path)
        {
            _documentReads.Remove(path);
        }

        if (action == "create")
        {
            return;
        }

        bool pending = _lastDocumentRead.Remove(actor, out Guid prior);
        if (!resolved || action == "write" && file.SizeBytes <= 0 || action == "rename" && source == path)
        {
            return;
        }

        // Prefer a matching read even with interleaved paths. For another path use
        // only the actor's most recent read and its next change, never a whole fan-out.
        if (!samePath && (action != "write" || origin == "prior-read" || !pending || prior == path
            || !_documentReads.TryGetValue(prior, out read)))
        {
            return;
        }

        if (read.Actor != actor || read.Sequence >= file.Sequence || !Resolves(process, read.At)
            || file.TimestampUtc.UtcTicks - read.At.UtcTicks is <= 0 or > FileHistoryTicks
            || read.WrittenAt is { } written && (file.TimestampUtc <= written || !Resolves(process, written))
            || !samePath && read.DllReadAt is { } dllRead && (file.TimestampUtc <= dllRead || !Resolves(process, dllRead)))
        {
            return;
        }

        RecordFileActor(actor, file.TimestampUtc);
        if (!samePath)
        {
            RememberPendingWrite(actor, new(prior, path, read, file.Sequence, file.TimestampUtc));
            if (read.DllReadAt.HasValue)
            {
                _writesAfterDllRead++;
                return;
            }

            _otherPathWrites++;
            // Count the first matched write only. A cache write may follow a
            // document read just as closely as a write to another document.
            if (target == "user-data")
            {
                _userDataDestinations++;
            }
            else
            {
                _otherDestinations++;
            }

            RememberReadPathEffect(prior, FileEffects.WriteElsewhere);
        }
        else if (action == "write")
        {
            // Multiple write chunks count once per read. A later removal must
            // still follow the last write and stay within the original 5s.
            _documentReads[source] = read with { WrittenAt = file.TimestampUtc };
            if (read.WrittenAt.HasValue)
            {
                return;
            }

            _samePathWrites++;
            RememberReadPathEffect(source, FileEffects.Write);
        }
        else if (action == "rename")
        {
            _samePathRenames++;
            RememberReadPathEffect(source, FileEffects.Rename);
        }
        else
        {
            _samePathDeletes++;
            RememberReadPathEffect(source, read.WrittenAt.HasValue
                ? FileEffects.Delete | FileEffects.WriteThenDelete : FileEffects.Delete);
        }

        if (read.Batch < _batch)
        {
            _crossBatchChanges++;
        }
    }

    private void AppendReadPathEffects(StringBuilder output, int limit)
    {
        if (_readPathEffects.Count == 0)
        {
            return;
        }

        // Checkpoint totals cannot establish whether read paths from two
        // different service runs overlap. Scope this sample to the live run.
        output.Append(_resumed ? ". Since resume, " : ". ");
        output.Append("distinct linked read paths");
        if (_pathSampleFull)
        {
            output.Append(" sampled");
        }

        int written = 0;
        int renamed = 0;
        int deleted = 0;
        int writtenThenDeleted = 0;
        int elsewhere = 0;
        foreach (FileEffects effects in _readPathEffects.Values)
        {
            written += (effects & FileEffects.Write) != 0 ? 1 : 0;
            renamed += (effects & FileEffects.Rename) != 0 ? 1 : 0;
            deleted += (effects & FileEffects.Delete) != 0 ? 1 : 0;
            writtenThenDeleted += (effects & FileEffects.WriteThenDelete) != 0 ? 1 : 0;
            elsewhere += (effects & FileEffects.WriteElsewhere) != 0 ? 1 : 0;
        }

        output.Append(CultureInfo.InvariantCulture, $"={_readPathEffects.Count}");
        int summaryEnd = output.Length;
        output.Append(CultureInfo.InvariantCulture, $" written={written} renamed={renamed} deleted={deleted}");
        output.Append(CultureInfo.InvariantCulture,
            $" write-then-delete={writtenThenDeleted} write-elsewhere={elsewhere}");
        if (output.Length > limit)
        {
            output.Length = summaryEnd;
        }
    }

    private void AppendFileHistory(StringBuilder output, int remaining = int.MaxValue)
    {
        if (_samePathWrites == 0 && _samePathRenames == 0 && _samePathDeletes == 0 && _otherPathWrites == 0
            && _writesAfterDllRead == 0 && !_historyTrimmed)
        {
            return;
        }

        const string Caveat = ". Copy and original state unknown.\n";
        remaining = Math.Min(remaining, MaxFileHistoryChars);
        int start = output.Length;
        // A later snapshot can disclose an earlier exit or another lifetime for this PID.
        if (!HasCoverageLoss && _singleFileActor is > 0 and int actor
            && _processes.TryGetValue(actor, out ProcessProfile profile) && Resolves(profile, _latestFileLink)
            && !_processes.Values.Any(other => other.Pid == profile.Pid && other.Key != profile.Key))
        {
            // An alias adds information only if another actor can appear in this history.
            if (_nextActor == 1)
            {
                output.Append("Kernel user-data read (same actor, 5s) ");
            }
            else
            {
                output.Append(CultureInfo.InvariantCulture, $"Kernel user-data read links (p{actor}, 5s) ");
            }
        }
        else
        {
            output.Append("Kernel user-data read links (");
            output.Append(!_resumed && _singleFileActor == 0 ? "5s per actor, mixed) " : "5s per actor) ");
        }
        output.Append(CultureInfo.InvariantCulture,
            $"same-path(write/rename/delete)={_samePathWrites}/{_samePathRenames}/{_samePathDeletes}");
        output.Append(CultureInfo.InvariantCulture,
            $" other-path writes={_otherPathWrites} across-batches={_crossBatchChanges}");
        if (_historyTrimmed || _loss || _resumed || _uncertainOrder)
        {
            output.Append(" partial");
            if (_loss)
            {
                output.Append(" gap");
            }
            if (_uncertainOrder)
            {
                output.Append(" order");
            }
            if (_historyOverflowBatch > 0 || _pathSampleFull)
            {
                output.Append(" capacity");
            }
            if (_resumed)
            {
                output.Append(" resumed");
            }
        }

        int limit = start + remaining - Caveat.Length;
        int totalsEnd = output.Length;
        if (_userDataDestinations > 0 || _otherDestinations > 0)
        {
            output.Append(CultureInfo.InvariantCulture,
                $". other-path writes(user-data/other)={_userDataDestinations}/{_otherDestinations}");
            if (_priorDestinationsUnknown)
            {
                output.Append(" partial");
            }
        }
        else if (_priorDestinationsUnknown && _otherPathWrites > 0)
        {
            output.Append(". destinations unknown");
        }

        if (output.Length > limit)
        {
            output.Length = totalsEnd;
        }

        if (_writesAfterDllRead > 0 || _renamesBack > 0 || _originalDeletes > 0)
        {
            int beforeOrder = output.Length;
            output.Append(_resumed ? ". Since resume, " : ". ");
            if (_writesAfterDllRead > 0)
            {
                output.Append(CultureInfo.InvariantCulture, $"DLL read then other-path write={_writesAfterDllRead}");
            }
            if (_renamesBack > 0 || _originalDeletes > 0)
            {
                if (_writesAfterDllRead > 0)
                {
                    output.Append(". ");
                }
                output.Append(CultureInfo.InvariantCulture,
                    $"Other write then rename onto read path/delete read path={_renamesBack}/{_originalDeletes}");
            }
            if (output.Length > limit)
            {
                output.Length = beforeOrder;
            }
        }

        int beforePaths = output.Length;
        AppendReadPathEffects(output, limit);
        if (output.Length > limit)
        {
            output.Length = beforePaths;
        }

        if (!HasCoverageLoss && !_readPathCoverageIncomplete && _origins.Evictions == 0
            && _readPathChanges.Count > 0)
        {
            int beforeChanges = output.Length;
            int withoutChange = _readPathChanges.Values.Count(static changed => !changed);
            output.Append(CultureInfo.InvariantCulture,
                $". Read paths, no later change seen (any actor)={withoutChange}/{_readPathChanges.Count}");
            if (output.Length > limit)
            {
                output.Length = beforeChanges;
            }
        }

        output.Append(Caveat);
        if (output.Length - start > remaining)
        {
            output.Length = start;
        }
    }
}
