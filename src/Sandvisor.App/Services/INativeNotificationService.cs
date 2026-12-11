namespace Sandvisor.App.Services;

public enum NativeNotificationSeverity
{
    Info = 0,
    Warning = 1,
    Error = 2,
}

public interface INativeNotificationService
{
    bool IsMainWindowVisibleToUser { get; }

    void Show(
        string title,
        string message,
        NativeNotificationSeverity severity = NativeNotificationSeverity.Info,
        string? sandboxIdToOpen = null);
}
