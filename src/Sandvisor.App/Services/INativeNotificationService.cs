namespace Sandvisor.App.Services;

public enum NativeNotificationSeverity
{
    Info = 0,
    Warning = 1,
    Error = 2,
}

public interface INativeNotificationService
{
    bool IsMainWindowFocused { get; }

    bool IsRailWindowFocusedForSandbox(string sandboxId);

    void Show(
        string title,
        string message,
        NativeNotificationSeverity severity = NativeNotificationSeverity.Info,
        string? sandboxIdToOpen = null,
        string? tag = null,
        string? group = null);

    void ShowProgress(
        string tag,
        string group,
        string title,
        string targetLabel,
        string statusText,
        double progressValue,
        string? valueStringOverride = null,
        bool isIndeterminate = false,
        string? sandboxIdToOpen = null,
        string? cancelActionLabel = null,
        string? cancelOperationId = null);

    void UpdateProgress(
        string tag,
        string group,
        uint sequenceNumber,
        string statusText,
        double progressValue,
        string? valueStringOverride = null,
        bool isIndeterminate = false);

    void Remove(string tag, string group);
}
