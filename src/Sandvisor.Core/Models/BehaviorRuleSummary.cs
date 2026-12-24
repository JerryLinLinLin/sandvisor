using System.Text.Json.Serialization;

namespace Sandvisor.Core.Models;

/// <summary>Bounded snapshot for the latest monitored guest and rule selection.</summary>
public sealed record BehaviorRuleSummary(
    string Status, bool Partial, bool Truncated, BehaviorRuleSource[] Sources, BehaviorRuleFinding[] Findings)
{
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public bool MarkRepeatedInfo { get; init; }
}

public sealed record BehaviorRuleSource(string Id, string Digest, int Enabled, int Conditional, string Status);

/// <summary>Only authored labels and evidence references. The operation sequence is guest-local.</summary>
public sealed record BehaviorRuleFinding(
    string Source, string Group, string Title, string Severity, string[] MemberIds, int Occurrences,
    DateTimeOffset FirstUtc, DateTimeOffset LastUtc, string Event, int ProcessId, ulong ProcessStartKey, long GuestSequence)
{
    // Process starts use the PID and start key instead of an operation row.
    public long? EvidenceSequence { get; init; }
    public bool Grouped { get; init; }
    public DateTimeOffset WitnessUtc { get; init; }

    /// <summary>File evidence for the retained witness. A path alone cannot establish version identity.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? ArtifactBinding { get; init; }

    /// <summary>Subset of Occurrences observed as repeats while the option was enabled.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingDefault)]
    public int RepeatedInfoCount { get; init; }

    /// <summary>Presentation hint for the latest occurrence. A change of actor or target clears it.</summary>
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? LatestInfoRepeat { get; init; }
}
