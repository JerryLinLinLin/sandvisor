using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Data.Sqlite;
using Sandvisor.Core.Models;
using Sandvisor.Service.Detection;
using StartMarkers = Sandvisor.Matcher.OpenRules.OpenRuleSession.StartMarker[][];

namespace Sandvisor.Service.Orchestration;

[JsonSerializable(typeof(RuleCheckpoint))]
[JsonSerializable(typeof(StartMarkers), TypeInfoPropertyName = "Starts")]
internal sealed partial class RuleStorageJson : JsonSerializerContext;

internal sealed partial class SandboxTelemetryDatabase
{
    private const string OpenStartKey = "open_rule_starts_v1";
    private const string OpenRuleKey = "open_rule_summary_v1";
    private readonly DetectionProfile? _rules;
    private OpenRuleRun? _ruleRun;
    private bool _rulesUnavailable;
    private bool _clearedRuleCheckpoint;

    // One bounded summary in the existing per-sandbox metadata table. A stale
    // selection or VM must never supply the current sandbox's findings.
    private RuleCheckpoint? ReadCheckpointLocked(SqliteTransaction? transaction)
    {
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = "SELECT value FROM meta WHERE key = $key AND length(value) <= 2097152";
        cmd.Parameters.AddWithValue("$key", OpenRuleKey);
        if (cmd.ExecuteScalar() is not string text)
        {
            return null;
        }
        var record = JsonSerializer.Deserialize(text, RuleStorageJson.Default.RuleCheckpoint);
        if (record is not { View: { Status: "active", Findings.Length: <= OpenRuleRun.MaxGroups, Sources.Length: <= 4 } }
            || record.Vm != _lastRuntimeVmId || record.Agent != _lastAgentInstanceId
            || record.CaptureFileReads != _rules!.CaptureFileReads || record.View.Sources.Length != _rules.Sources.Count)
        {
            return null;
        }
        for (int i = 0; i < record.View.Sources.Length; i++)
        {
            var source = _rules.Sources[i];
            if (record.View.Sources[i] is not { } saved || saved.Id != source.Id || saved.Digest != source.Rules.Sha256)
            {
                return null;
            }
        }
        if (_rules.CaptureBehaviorSlices && record.View.Window is { } window &&
            (!window.IsValid() || window.Slices.Any(static slice => slice.Signals.Count > 16)))
        {
            throw new JsonException("Invalid Inspector checkpoint.");
        }
        var seen = new HashSet<(string Source, bool Grouped, string Group)>();
        foreach (var item in record.View.Findings)
        {
            if (item is not { Source.Length: > 0 and <= 64, Group.Length: > 0 and <= 64,
                    Title.Length: > 0 and <= 160, Event.Length: > 0 and <= 64, Occurrences: > 0,
                    MemberIds.Length: > 0 and <= OpenRuleRun.MaxMembers,
                    Severity: "info" or "suspicious" or "malicious" }
                || item.MemberIds.Any(static id => id is not { Length: > 0 and <= 64 })
                || !seen.Add((item.Source, item.Grouped, item.Group))
                || !record.View.Sources.Any(source => source.Id == item.Source)
                || item.FirstUtc > item.WitnessUtc || item.WitnessUtc > item.LastUtc
                || item.GuestSequence < 0 || item.ProcessId < 0
                || (item.Event is "api.call" or "api.signal"
                    && (item.GuestSequence == 0 || item.ProcessId <= 4 || item.ProcessStartKey is 0 or > long.MaxValue))
                || (item.NearbyEtw is { } nearby && (item.Event != "api.call" || nearby.EvidenceSequence <= 0
                    || nearby.EvidenceSequence == item.EvidenceSequence
                    || nearby.Event is not ("file.delete" or "file.rename" or "network.observe"
                        or "registry.set" or "registry.delete" or "registry.createKey" or "registry.deleteKey")
                    || nearby.OffsetTicks is < -HookCoincidence.Radius or > HookCoincidence.Radius))
                || item.RepeatedInfoCount < 0 || item.RepeatedInfoCount >= item.Occurrences
                || item.ArtifactBinding is not (null or "path" or "version")
                || (item.GuestSequence == 0 ? item.EvidenceSequence.HasValue : item.EvidenceSequence is not > 0))
            {
                throw new JsonException();
            }
        }
        // Keep findings and counters after a restart or a change of display
        // preference. Never reconstruct a live repeat window from a saved hint.
        var view = record.View with
        {
            MarkRepeatedInfo = _rules.MarkRepeatedInfo,
            Window = _rules.CaptureBehaviorSlices ? record.View.Window : null,
            Findings = OpenRuleRun.OrderFindings(
                record.View.Findings.Select(static item => item with { LatestInfoRepeat = null })),
        };
        return record with { View = view };
    }

    // Stored separately so a file burst does not rewrite every known process.
    private StartMarkers? ReadStartsLocked(SqliteTransaction transaction)
    {
        using var cmd = _connection.CreateCommand();
        cmd.Transaction = transaction;
        cmd.CommandText = "SELECT value FROM meta WHERE key = $key AND length(value) <= 6291456";
        cmd.Parameters.AddWithValue("$key", OpenStartKey);
        return cmd.ExecuteScalar() is string text ? JsonSerializer.Deserialize(text, RuleStorageJson.Default.Starts) : null;
    }

    private BehaviorRuleSummary? ReadOpenRulesLocked()
    {
        if (_rules is null)
        {
            return null;
        }
        if (!_rules.Invalid && !_rulesUnavailable)
        {
            if (_rules.Sources.Count == 0)
            {
                return new("off", false, false, [], []);
            }
            if (_ruleRun is not null && _ruleRun.Vm == _lastRuntimeVmId && _ruleRun.Agent == _lastAgentInstanceId)
            {
                return _ruleRun.Snapshot();
            }
            try
            {
                return ReadCheckpointLocked(null)?.View ?? _rules.EmptySummary();
            }
            catch (JsonException)
            {
                _rulesUnavailable = true;
            }
        }
        return new("unavailable", true, false, [], []);
    }

    private void MatchOpenRulesLocked(SqliteTransaction tx, GuestTelemetryBatch batch, long previous,
        IReadOnlyDictionary<long, long>? evidence, long previousSignalSequence,
        IReadOnlyDictionary<long, long>? signalEvidence)
    {
        if (_rules is null || _rulesUnavailable)
        {
            return;
        }
        if (_rules.Invalid || _rules.Sources.Count == 0)
        {
            // A later re-enable must not inherit findings across a disabled interval.
            if (!_clearedRuleCheckpoint)
            {
                UpsertMetaLocked(tx, OpenRuleKey, null);
                UpsertMetaLocked(tx, OpenStartKey, null);
                _clearedRuleCheckpoint = true;
            }
            return;
        }

        try
        {
            if (_ruleRun is null || _ruleRun.Vm != _lastRuntimeVmId || _ruleRun.Agent != _lastAgentInstanceId)
            {
                var saved = ReadCheckpointLocked(tx);
                _ruleRun = new(_rules, _lastRuntimeVmId, _lastAgentInstanceId, saved,
                    saved is null ? null : ReadStartsLocked(tx), previous);
            }
            bool clipped = !FitsEvidencePage(batch);
            if (clipped)
            {
                batch = batch with
                {
                    Processes = (batch.Processes ?? []).Take(MaxBatchProcesses).ToArray(),
                    Files = (batch.Files ?? []).Take(MaxBatchFileEvents).ToArray(),
                    Registry = (batch.Registry ?? []).Take(MaxBatchRegistryEvents).ToArray(),
                    Network = (batch.Network ?? []).Take(MaxBatchNetworkEvents).ToArray(),
                    ApiEvents = batch.ApiEvents?.Take(MaxBatchApiEvents).ToArray(),
                    SecuritySignals = batch.SecuritySignals?.Take(MaxBatchSecuritySignals).ToArray(),
                };
            }
            if (_ruleRun.Observe(batch, previous, clipped, evidence, previousSignalSequence, signalEvidence))
            {
                var snapshot = new RuleCheckpoint(_lastRuntimeVmId, _lastAgentInstanceId,
                    _rules.CaptureFileReads, _ruleRun.Snapshot());
                if (_ruleRun.StartsChanged)
                {
                    UpsertMetaLocked(tx, OpenStartKey,
                        JsonSerializer.Serialize(_ruleRun.CaptureStarts(), RuleStorageJson.Default.Starts));
                }
                UpsertMetaLocked(tx, OpenRuleKey, JsonSerializer.Serialize(snapshot, RuleStorageJson.Default.RuleCheckpoint));
            }
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or ArgumentException or InvalidOperationException or OverflowException)
        {
            // A malformed rule projection must not roll back valid telemetry.
            _ruleRun = null;
            _rulesUnavailable = true;
            UpsertMetaLocked(tx, OpenRuleKey, null);
        }
    }
}
