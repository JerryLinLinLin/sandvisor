using System.Text.Json.Serialization;

namespace Sandvisor.GuestAgent.Services;

internal static class RailTrackerActions
{
    public const string PreLaunch = "pre-launch";
    public const string Start = "start";
    public const string Register = "register";
    public const string RegisterSuspended = "register-suspended";
    public const string Update = "update";
    public const string AttachPid = "attach-pid";
    public const string Exited = "exited";
    public const string OsShutdown = "os-shutdown";
    public const string Diagnostic = "diagnostic";
}

internal sealed record RailTrackerMessage(
    string Action,
    string SessionId,
    int ProcessId = 0,
    int ActiveProcessCount = 0,
    int GracePeriodSeconds = 30,
    string? TargetPath = null,
    bool TerminateOrphanedElevated = false,
    string? DiagnosticLevel = null,
    string? DiagnosticMessage = null,
    bool ProcessIsSuspended = false);

internal sealed record RailTrackerAck(
    bool Success,
    string? ErrorMessage = null,
    int Session0ActiveProcessCount = 0,
    bool AutomationKeepAlive = false);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
[JsonSerializable(typeof(RailTrackerMessage))]
[JsonSerializable(typeof(RailTrackerAck))]
internal sealed partial class RailTrackerJsonContext : JsonSerializerContext;
