using System.Text.Json.Serialization;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Gui;

internal sealed record GuiHelperRequest(
    string RequestId,
    GuiCommandRequest Command,
    int SessionId = 0,
    string SessionType = GuiSessionTypes.None,
    bool ElevatedHelper = false,
    string? ExpectedDesktopName = null);

internal sealed record GuiHelperResponse(
    string RequestId,
    bool Success,
    GuiCommandResponse? Result = null,
    string? ErrorCode = null,
    string? ErrorMessage = null,
    bool DesktopMismatchWinlogon = false);

[JsonSourceGenerationOptions(
    PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
    DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    UseStringEnumConverter = true)]
[JsonSerializable(typeof(GuiHelperRequest))]
[JsonSerializable(typeof(GuiHelperResponse))]
[JsonSerializable(typeof(GuiCommandRequest))]
[JsonSerializable(typeof(GuiCommandResponse))]
[JsonSerializable(typeof(GuiRect))]
[JsonSerializable(typeof(GuiPoint))]
[JsonSerializable(typeof(GuiWindowInfo))]
[JsonSerializable(typeof(IReadOnlyList<GuiWindowInfo>))]
[JsonSerializable(typeof(GuiElementNode))]
[JsonSerializable(typeof(IReadOnlyList<GuiElementNode>))]
[JsonSerializable(typeof(GuiScreenshotInfo))]
[JsonSerializable(typeof(GuiUacPromptInfo))]
internal sealed partial class GuiHelperJsonContext : JsonSerializerContext;
