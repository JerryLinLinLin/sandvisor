using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.Json.Serialization.Metadata;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Follows a sandbox across reboots and hibernation. The guest inspects each program once and does not report it
/// again after a resume, but the service can have been restarted in between. So the table is stored with the
/// telemetry when the sandbox hibernates, and read back when the same boot continues.
/// </summary>
internal sealed partial class ProcessTrustTable
{
    /// <summary>
    /// The first <paramref name="TrackedProcessCount"/> processes were in the table. The others had already been
    /// evicted and are only needed as writers of files, which refer to processes by their position in the list.
    /// </summary>
    internal sealed record SavedState(
        int BootSeq,
        string? AgentInstanceId,
        bool HasUnseenFileWrites,
        bool HasUnseenPluginWrites,
        bool HasEarlierRun,
        int TrackedProcessCount,
        List<ProcessTrustRecord> Processes,
        List<SavedFileWrites> SystemFiles,
        List<SavedFileWrites> PluginFiles);

    internal sealed record SavedFileWrites(string Path, List<int> Writers, bool HasUnidentifiedWriter);

    /// <summary>
    /// Every member is always written and must be there when reading. A missing one would otherwise silently take
    /// its default value, which for most of them means "nothing suspicious".
    /// </summary>
    private static readonly JsonTypeInfo<SavedState> s_savedStateTypeInfo =
        (JsonTypeInfo<SavedState>)new JsonSerializerOptions(ProcessTrustStateJsonContext.Default.Options)
        {
            TypeInfoResolver = ProcessTrustStateJsonContext.Default.WithAddedModifier(static type =>
            {
                foreach (JsonPropertyInfo property in type.Properties)
                {
                    property.IsRequired = property.Set is not null;
                }
            }),
        }.GetTypeInfo(typeof(SavedState));

    private int _bootSeq;
    private string? _agentInstanceId;

    /// <summary>
    /// Returns the state to store for the time the sandbox hibernates, or <see langword="null"/> when the guest
    /// has not reported since the service started. What was stored before is still current then.
    /// </summary>
    public string? SerializeState()
    {
        lock (_lock)
        {
            if (_bootSeq == 0)
            {
                return null;
            }

            List<ProcessTrustRecord> processes = [.. _byProcessKey.Values];
            var positions = new Dictionary<ProcessTrustRecord, int>(processes.Count);
            for (int i = 0; i < processes.Count; i++)
            {
                positions.Add(processes[i], i);
            }

            var state = new SavedState(
                _bootSeq,
                _agentInstanceId,
                _hasUnseenFileWrites,
                _hasUnseenPluginWrites,
                _hasEarlierRun,
                TrackedProcessCount: processes.Count,
                processes,
                SaveWrites(_writtenSystemFiles),
                SaveWrites(_writtenPluginFiles));
            return JsonSerializer.Serialize(state, s_savedStateTypeInfo);

            List<SavedFileWrites> SaveWrites(Dictionary<string, FileWriteEvidence> writes)
            {
                var saved = new List<SavedFileWrites>(writes.Count);
                foreach ((string path, FileWriteEvidence evidence) in writes)
                {
                    saved.Add(new SavedFileWrites(
                        path,
                        evidence.Writers.ConvertAll(GetPosition),
                        evidence.HasUnidentifiedWriter));
                }

                return saved;
            }

            int GetPosition(ProcessTrustRecord writer)
            {
                if (!positions.TryGetValue(writer, out int position))
                {
                    position = processes.Count;
                    processes.Add(writer);
                    positions.Add(writer, position);
                }

                return position;
            }
        }
    }

    public bool IsFollowing(int bootSeq)
    {
        lock (_lock)
        {
            return _bootSeq == bootSeq;
        }
    }

    /// <summary>
    /// Prepares the table for the first guest batch it receives from a boot. <paramref name="savedState"/> is
    /// only used when it belongs to this boot. Without it, whatever ran before this moment went unseen, and files
    /// can also have been moved into place while Windows started.
    /// </summary>
    public void StartFollowing(int bootSeq, bool isResuming, string? savedState)
    {
        SavedState? saved = TryReadState(savedState);
        lock (_lock)
        {
            if (_bootSeq != 0)
            {
                ClearBootStateLocked();
            }

            _bootSeq = bootSeq;
            if (saved?.BootSeq == bootSeq)
            {
                RestoreLocked(saved);
            }
            else
            {
                _hasEarlierRun |= isResuming || bootSeq > 1;
            }
        }
    }

    /// <summary>
    /// Remembers which instance of the guest agent reports. One that was restarted during the session did not see
    /// the files written while it was down.
    /// </summary>
    public void RecordAgentInstance(string? agentInstanceId)
    {
        if (string.IsNullOrWhiteSpace(agentInstanceId))
        {
            return;
        }

        lock (_lock)
        {
            _hasUnseenFileWrites |= _agentInstanceId is not null
                && !string.Equals(_agentInstanceId, agentInstanceId, StringComparison.Ordinal);
            _agentInstanceId = agentInstanceId;
        }
    }

    /// <summary>Returns the state only when it is intact as a whole. Part of the evidence is worse than none.</summary>
    private static SavedState? TryReadState(string? savedState)
    {
        if (savedState is null)
        {
            return null;
        }

        try
        {
            SavedState? state = JsonSerializer.Deserialize(savedState, s_savedStateTypeInfo);
            return state is not null
                && state.TrackedProcessCount >= 0
                && state.TrackedProcessCount <= state.Processes.Count
                && state.Processes.TrueForAll(static process => process is not null)
                && state.SystemFiles.TrueForAll(HasKnownWriters)
                && state.PluginFiles.TrueForAll(HasKnownWriters)
                ? state
                : null;

            bool HasKnownWriters(SavedFileWrites? file) =>
                file is not null && file.Writers.TrueForAll(writer => writer >= 0 && writer < state!.Processes.Count);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private void RestoreLocked(SavedState saved)
    {
        long now = _timestampProvider();
        for (int i = 0; i < saved.Processes.Count; i++)
        {
            ProcessTrustRecord process = saved.Processes[i];
            process.FirstSeenTimestamp = now;
            process.ForeignModules?.ForEach(module => module.LoadedTimestamp = now);
            if (i < saved.TrackedProcessCount)
            {
                _byProcessKey[new ProcessKey(process.ProcessId, process.ProcessStartKey)] = process;
            }
        }

        RebuildProcessIdIndexLocked();
        _agentInstanceId = saved.AgentInstanceId;
        _hasUnseenFileWrites |= saved.HasUnseenFileWrites;
        _hasUnseenPluginWrites |= saved.HasUnseenPluginWrites;
        _hasEarlierRun |= saved.HasEarlierRun;
        _hasUnseenFileWrites |= !TryRestoreWrites(_writtenSystemFiles, MaxWrittenSystemFiles, saved.SystemFiles);
        _hasUnseenPluginWrites |= !TryRestoreWrites(_writtenPluginFiles, MaxWrittenPluginFiles, saved.PluginFiles);

        bool TryRestoreWrites(Dictionary<string, FileWriteEvidence> writes, int capacity, List<SavedFileWrites> files)
        {
            bool isComplete = true;
            foreach (SavedFileWrites file in files)
            {
                foreach (int writer in file.Writers)
                {
                    isComplete &= TryAddEvidence(writes, capacity, file.Path, saved.Processes[writer]);
                }

                if (file.HasUnidentifiedWriter)
                {
                    isComplete &= TryAddEvidence(writes, capacity, file.Path, writer: null);
                }
            }

            return isComplete;
        }
    }

    /// <summary>Forgets everything that only holds for one boot.</summary>
    private void ClearBootStateLocked()
    {
        _byProcessKey.Clear();
        _latestKeyByPid.Clear();
        _recentSystemModules.Clear();
        _recentInjections.Clear();
        _writtenPluginFiles.Clear();
        _hasUnseenPluginWrites = false;
        _agentInstanceId = null;
    }
}

[JsonSourceGenerationOptions(IncludeFields = true, RespectNullableAnnotations = true)]
[JsonSerializable(typeof(ProcessTrustTable.SavedState))]
internal sealed partial class ProcessTrustStateJsonContext : JsonSerializerContext;
