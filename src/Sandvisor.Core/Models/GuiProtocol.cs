namespace Sandvisor.Core.Models;

public static class GuiActions
{
    public const string Status = "status";
    public const string Windows = "windows";
    public const string Window = "window";
    public const string Launch = "launch";
    public const string Snapshot = "snapshot";
    public const string Screenshot = "screenshot";
    public const string Click = "click";
    public const string Drag = "drag";
    public const string Scroll = "scroll";
    public const string Type = "type";
    public const string Key = "key";
    public const string Wait = "wait";
    public const string WaitProbe = "wait-probe";
    public const string Uac = "uac";
}

public static class GuiUacOperations
{
    public const string Status = "status";
    public const string Approve = "approve";
    public const string Deny = "deny";
}

public static class GuiUacPromptKinds
{
    public const string Consent = "consent";
    public const string Credentials = "credentials";
    public const string Unknown = "unknown";
}

public static class GuiWindowOperations
{
    public const string Focus = "focus";
    public const string Move = "move";
    public const string Resize = "resize";
    public const string Minimize = "minimize";
    public const string Maximize = "maximize";
    public const string Restore = "restore";
    public const string Close = "close";
}

public static class GuiInputMethods
{
    public const string Auto = "auto";
    public const string Uia = "uia";
    public const string Input = "input";
    public const string Unicode = "unicode";
    public const string Paste = "paste";
}

public static class GuiMouseButtons
{
    public const string Left = "left";
    public const string Right = "right";
    public const string Middle = "middle";
}

public static class GuiImageFormats
{
    public const string Png = "png";
    public const string Jpeg = "jpeg";
}

public static class GuiSessionTypes
{
    public const string None = "none";
    public const string Rail = "rail";
    public const string Desktop = "desktop";
    public const string Console = "console";
}

public readonly record struct GuiRect(
    int X,
    int Y,
    int Width,
    int Height);

public readonly record struct GuiPoint(
    int X,
    int Y);

public sealed record GuiWindowInfo(
    long Hwnd,
    int Pid,
    string ProcessName,
    string Title,
    string ClassName,
    GuiRect Rect,
    bool Minimized,
    bool Foreground,
    int ZIndex,
    long OwnerHwnd = 0);

public sealed record GuiElementNode(
    string Ref,
    string ControlType,
    string? Name,
    string? AutomationId,
    string? ClassName,
    GuiRect Rect,
    bool Enabled,
    bool Focusable,
    string? Value = null,
    string? ToggleState = null,
    bool? IsSelected = null,
    string? ExpandCollapseState = null,
    IReadOnlyList<string>? Patterns = null,
    long Hwnd = 0,
    IReadOnlyList<GuiElementNode>? Children = null);

public sealed record GuiScreenshotInfo(
    string Format,
    int ImageWidth,
    int ImageHeight,
    int SourceWidth,
    int SourceHeight,
    int OriginX,
    int OriginY,
    double DpiScale,
    int ByteLength,
    string? DataBase64 = null,
    string? SavedPath = null,
    string? CaptureMethod = null,
    GuiRect? CaptureRect = null);

public sealed record GuiUacPromptInfo(
    bool Active,
    string? DesktopName = null,
    long Hwnd = 0,
    int Pid = 0,
    string? Title = null,
    string? PromptKind = null,
    string? Message = null,
    string? ProgramName = null,
    string? Publisher = null,
    string? ApproveButtonLabel = null,
    string? DenyButtonLabel = null,
    bool CanApprove = false,
    bool CanDeny = false,
    bool RequiresCredentials = false,
    bool? Dismissed = null);

public sealed record GuiCommandRequest(
    string SandboxId,
    string Action,
    bool IncludeAllWindows = false,
    string? WindowOperation = null,
    long? Hwnd = null,
    int? X = null,
    int? Y = null,
    int? Width = null,
    int? Height = null,
    int? ToX = null,
    int? ToY = null,
    int? DurationMs = null,
    int? Delta = null,
    bool Horizontal = false,
    string? Button = null,
    bool DoubleClick = false,
    string? Method = null,
    string? ElementRef = null,
    string? SnapshotId = null,
    string? Text = null,
    bool Clear = false,
    bool PressEnter = false,
    string? KeyCombo = null,
    int? MaxDepth = null,
    int? MaxNodes = null,
    bool IncludeScreenshot = false,
    bool Annotate = false,
    bool WindowUnion = false,
    GuiRect? Rect = null,
    int? MaxWidth = null,
    string? ImageFormat = null,
    int? JpegQuality = null,
    string? ExecutablePath = null,
    string? FilePath = null,
    string? Arguments = null,
    string? WorkingDirectory = null,
    bool Elevated = false,
    bool AllowClipboardSync = false,
    string? WaitWindowTitle = null,
    string? WaitElementName = null,
    string? WaitAutomationId = null,
    int? TimeoutSeconds = null,
    int? LeaseTtlSeconds = null,
    ClipboardMode? EffectiveClipboardMode = null,
    IReadOnlyList<string>? ExcludedGuestPrefixes = null,
    string? GuestProfilePath = null,
    string? UacOperation = null);

public sealed record GuiCommandResponse(
    string SandboxId,
    string SandboxName,
    string Action,
    string SessionState = "none",
    int? SessionId = null,
    string SessionType = GuiSessionTypes.None,
    bool ElevatedHelper = false,
    string? DesktopName = null,
    double DpiScale = 1.0,
    GuiRect? VirtualScreen = null,
    GuiWindowInfo? ForegroundWindow = null,
    IReadOnlyList<GuiWindowInfo>? Windows = null,
    string? SnapshotId = null,
    IReadOnlyList<GuiElementNode>? Elements = null,
    int ElementCount = 0,
    bool Truncated = false,
    string? TruncateReason = null,
    GuiScreenshotInfo? Screenshot = null,
    int? LaunchedPid = null,
    string? ResolvedGuestPath = null,
    bool? Matched = null,
    GuiWindowInfo? MatchedWindow = null,
    GuiElementNode? MatchedElement = null,
    string? UsedMethod = null,
    GuiPoint? ResolvedPoint = null,
    long DurationMs = 0,
    IReadOnlyList<string>? Warnings = null,
    bool? UacPromptActive = null,
    GuiUacPromptInfo? UacPrompt = null);
