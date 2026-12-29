using System.Text.Json.Serialization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Rail;

public static class RailWorkerCommandKinds
{
    public const string Init = "Init";
    public const string Launch = "Launch";
    public const string UpdateBorder = "UpdateBorder";
    public const string FocusWindows = "FocusWindows";
    public const string SetLogLevel = "SetLogLevel";
    public const string Disconnect = "Disconnect";
}

public static class RailWorkerEventKinds
{
    public const string CommandResult = "CommandResult";
    public const string WindowCountChanged = "WindowCountChanged";
    public const string SessionError = "SessionError";
    public const string SessionDisconnected = "SessionDisconnected";
}

public sealed record RailWorkerCommand(
    string CommandId,
    string Kind,
    RunningSandboxInfo? Sandbox = null,
    DeviceRedirectionSettings? Redirection = null,
    GuestLaunchDescriptor? Launch = null,
    string? BorderAccentHex = null,
    string? SandboxLabel = null,
    int GracePeriodSeconds = 30,
    string? UiLanguage = null,
    bool? DebugLoggingEnabled = null,
    bool StartInBackground = false);

public sealed record RailWorkerEvent(
    string Kind,
    string SandboxId,
    string? CommandId = null,
    bool Success = true,
    string? ErrorMessage = null,
    int WindowCount = 0,
    int? DisconnectReason = null,
    int? ExtendedDisconnectReason = null);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(RailWorkerCommand))]
[JsonSerializable(typeof(RailWorkerEvent))]
[JsonSerializable(typeof(RunningSandboxInfo))]
[JsonSerializable(typeof(DeviceRedirectionSettings))]
[JsonSerializable(typeof(GuestLaunchDescriptor))]
public sealed partial class RailWorkerJsonContext : JsonSerializerContext;
