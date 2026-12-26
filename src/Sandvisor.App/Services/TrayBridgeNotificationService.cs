using Sandvisor.App.Interop;
using Sandvisor.App.Tray;

namespace Sandvisor.App.Services;

/// <summary>
/// UI-side notification proxy forwarding native toast commands over <see cref="TrayHostBridgeClient"/>
/// to the resident Win32 <see cref="TrayDaemonHost"/>. Lives under <c>Services/</c> so <c>Tray/</c>
/// remains strictly zero-Avalonia.
/// </summary>
internal sealed class TrayBridgeNotificationService(
    Func<bool> isMainWindowFocused,
    TrayHostBridgeClient bridgeClient,
    TrayBridgeRailController bridgeRail)
    : INativeNotificationService
{
    public bool IsMainWindowFocused => isMainWindowFocused();

    public bool IsRailWindowFocusedForSandbox(string sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return false;
        }

        nint foregroundHwnd = User32.GetForegroundWindow();
        if (foregroundHwnd == nint.Zero)
        {
            return false;
        }

        _ = User32.GetWindowThreadProcessId(foregroundHwnd, out uint processId);
        return processId > 0 && bridgeRail.IsWorkerProcessForSandbox(sandboxId, unchecked((int)processId));
    }

    public void Show(
        string title,
        string message,
        NativeNotificationSeverity severity = NativeNotificationSeverity.Info,
        string? sandboxIdToOpen = null,
        string? tag = null,
        string? group = null)
    {
        if (!bridgeClient.IsConnected)
        {
            return;
        }

        _ = bridgeClient.SendRequestAsync(new TrayBridgeRequest(
            RequestId: Guid.NewGuid().ToString("N"),
            Command: TrayBridgeCommands.ShowNotification,
            NotificationTitle: title,
            NotificationMessage: message,
            NotificationSeverity: (int)severity,
            NotificationSandboxId: string.IsNullOrWhiteSpace(sandboxIdToOpen) ? null : sandboxIdToOpen,
            NotificationTag: tag,
            NotificationGroup: group));
    }

    public void ShowProgress(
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
        string? cancelOperationId = null)
    {
        if (!bridgeClient.IsConnected)
        {
            return;
        }

        _ = bridgeClient.SendRequestAsync(new TrayBridgeRequest(
            RequestId: Guid.NewGuid().ToString("N"),
            Command: TrayBridgeCommands.ShowProgressNotification,
            NotificationTag: tag,
            NotificationGroup: group,
            NotificationTitle: title,
            NotificationTargetLabel: targetLabel,
            NotificationStatusText: statusText,
            NotificationProgressValue: progressValue,
            NotificationValueStringOverride: valueStringOverride,
            NotificationIsIndeterminate: isIndeterminate,
            NotificationSandboxId: string.IsNullOrWhiteSpace(sandboxIdToOpen) ? null : sandboxIdToOpen,
            NotificationCancelLabel: cancelActionLabel,
            NotificationCancelOperationId: cancelOperationId));
    }

    public void UpdateProgress(
        string tag,
        string group,
        uint sequenceNumber,
        string statusText,
        double progressValue,
        string? valueStringOverride = null,
        bool isIndeterminate = false)
    {
        if (!bridgeClient.IsConnected)
        {
            return;
        }

        _ = bridgeClient.SendRequestAsync(new TrayBridgeRequest(
            RequestId: Guid.NewGuid().ToString("N"),
            Command: TrayBridgeCommands.UpdateProgressNotification,
            NotificationTag: tag,
            NotificationGroup: group,
            NotificationSequenceNumber: sequenceNumber,
            NotificationStatusText: statusText,
            NotificationProgressValue: progressValue,
            NotificationValueStringOverride: valueStringOverride,
            NotificationIsIndeterminate: isIndeterminate));
    }

    public void Remove(string tag, string group)
    {
        if (!bridgeClient.IsConnected)
        {
            return;
        }

        _ = bridgeClient.SendRequestAsync(new TrayBridgeRequest(
            RequestId: Guid.NewGuid().ToString("N"),
            Command: TrayBridgeCommands.RemoveNotification,
            NotificationTag: tag,
            NotificationGroup: group));
    }
}
