namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Why a rule session gave up state that a later record could still have needed. Diagnostic only:
/// every cause marks the batch as partial in the same way.
/// </summary>
[Flags]
public enum OpenGapCauses
{
    None = 0,

    /// <summary>The caller reported lost records for a category that the rules read.</summary>
    LostTelemetry = 1 << 0,

    /// <summary>A record failed validation and was not evaluated.</summary>
    InvalidRecord = 1 << 1,

    /// <summary>Two snapshots of one process disagree, or a record names no process.</summary>
    ProcessIdentity = 1 << 2,

    /// <summary>A record lies outside the known lifetime of its process.</summary>
    ProcessLifetime = 1 << 3,

    /// <summary>Records arrived too far out of time order.</summary>
    ClockRollback = 1 << 4,

    /// <summary>Too many open time windows of count and lead rules.</summary>
    WindowLimit = 1 << 5,

    /// <summary>Too many processes to remember.</summary>
    ProcessLimit = 1 << 6,

    /// <summary>Too many open partial matches of one sequence rule.</summary>
    SequenceLimit = 1 << 7,

    /// <summary>Too many candidate records of one activity rule.</summary>
    ActivityLimit = 1 << 8,

    /// <summary>Process graph rules had to stop.</summary>
    ProcessGraphLimit = 1 << 9,

    /// <summary>Too many processes with file activity.</summary>
    FileRateLimit = 1 << 10,

    /// <summary>A join needed more search steps than one record may use.</summary>
    SearchLimit = 1 << 11,

    /// <summary>The guest declined API records under load that no built-in rule reads, but an imported rule may.</summary>
    DeclinedTelemetry = 1 << 12,

    /// <summary>A pattern needed more time than one text may take.</summary>
    PatternTimeLimit = 1 << 13,
}
