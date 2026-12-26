using System.ComponentModel;
using System.IO.Pipes;
using System.Security.Principal;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.GuestAgent.Services;

namespace Sandvisor.GuestAgent.Gui;

internal sealed record GuiLaunchOptions(
    string? ExecutablePath,
    string? FilePath,
    string? WorkingDirectory,
    string? Arguments,
    string ResultPipeName,
    string? RailTrackerPipeName = null,
    bool Elevated = false);

/// <summary>
/// One-shot Session N launcher (<c>--gui-launch</c>) invoked by Session 0 outside the GUI helper
/// job object for shell/file/folder/MSIX/UWP/elevation targets so launched applications remain
/// independently tracked in Session 0's business job object.
/// </summary>
internal static class GuestGuiLauncherHost
{
    private const int PipeConnectTimeoutMs = 5000;
    private const int ErrorElevationRequired = 740;

    public static async Task<int> RunAsync(
        GuiLaunchOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);
        _ = GuestGuiWindowManager.EnsurePerMonitorV2DpiAwareness();

        GuiHelperResponse response;
        try
        {
            if (string.IsNullOrWhiteSpace(options.ExecutablePath) && string.IsNullOrWhiteSpace(options.FilePath))
            {
                response = new GuiHelperResponse(
                    RequestId: "launch",
                    Success: false,
                    ErrorCode: IpcErrorCodes.InvalidArgument,
                    ErrorMessage: "Either --exe or --file must be specified.");
            }
            else
            {
                string resolvedTarget = !string.IsNullOrWhiteSpace(options.ExecutablePath)
                    ? options.ExecutablePath.Trim()
                    : options.FilePath!.Trim();
                bool attachedWhileSuspended = false;

                // Pass tracker: null so the launched app is NEVER assigned to a throwaway root Job Object
                // (which would block Session 0 from assigning it to its business _jobTracker under Windows
                // nested job rules). Disable explorer parent spoofing for --elevated so High-IL token is preserved,
                // and disable interactive UAC modal prompts so non-elevated launches fail fast cleanly.
                using GuestProcessLaunchResult launch = GuestProcessStarter.LaunchTarget(
                    tracker: null,
                    options.ExecutablePath,
                    options.FilePath,
                    options.WorkingDirectory,
                    options.Arguments,
                    forceSeparateExplorer: true,
                    onProcessCreatedSuspended: !string.IsNullOrWhiteSpace(options.RailTrackerPipeName)
                        ? pid =>
                        {
                            attachedWhileSuspended = TryNotifyRailTrackerAttachPidSync(
                                options.RailTrackerPipeName,
                                pid,
                                resolvedTarget,
                                processIsSuspended: true);
                        }
                        : null,
                    spoofExplorerParent: !options.Elevated,
                    allowInteractiveUacPrompt: false);

                int launchedPid = launch.ProcessId;

                if (!attachedWhileSuspended
                    && launchedPid > 0
                    && !string.IsNullOrWhiteSpace(options.RailTrackerPipeName))
                {
                    await TryNotifyRailTrackerAttachPidAsync(
                        options.RailTrackerPipeName,
                        launchedPid,
                        resolvedTarget,
                        processIsSuspended: false,
                        cancellationToken).ConfigureAwait(false);
                }

                response = new GuiHelperResponse(
                    RequestId: "launch",
                    Success: true,
                    Result: new GuiCommandResponse(
                        SandboxId: string.Empty,
                        SandboxName: string.Empty,
                        Action: GuiActions.Launch,
                        SessionState: "active",
                        LaunchedPid: launchedPid > 0 ? launchedPid : null,
                        ResolvedGuestPath: resolvedTarget));
            }
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorElevationRequired)
        {
            response = new GuiHelperResponse(
                RequestId: "launch",
                Success: false,
                ErrorCode: IpcErrorCodes.GuestElevationRequired,
                ErrorMessage: "Launch target requires elevation; re-run 'gui launch' with --elevated.");
        }
        catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
        {
            response = new GuiHelperResponse(
                RequestId: "launch",
                Success: false,
                ErrorCode: IpcErrorCodes.InternalError,
                ErrorMessage: ex.Message);
        }

        if (!string.IsNullOrWhiteSpace(options.ResultPipeName))
        {
            try
            {
                await using var pipe = new NamedPipeClientStream(
                    ".",
                    options.ResultPipeName,
                    PipeDirection.InOut,
                    PipeOptions.Asynchronous,
                    TokenImpersonationLevel.Identification);
                await pipe.ConnectAsync(PipeConnectTimeoutMs, cancellationToken).ConfigureAwait(false);
                await IpcFraming.SendAsync(
                    pipe,
                    response,
                    GuiHelperJsonContext.Default.GuiHelperResponse,
                    cancellationToken).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
            {
                return 1;
            }
        }

        return response.Success ? 0 : 1;
    }

    private static bool TryNotifyRailTrackerAttachPidSync(
        string pipeName,
        int launchedPid,
        string targetPath,
        bool processIsSuspended)
    {
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));
            return TryNotifyRailTrackerAttachPidAsync(
                    pipeName,
                    launchedPid,
                    targetPath,
                    processIsSuspended,
                    cts.Token)
                .GetAwaiter()
                .GetResult();
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
        {
            return false;
        }
    }

    private static async Task<bool> TryNotifyRailTrackerAttachPidAsync(
        string pipeName,
        int launchedPid,
        string targetPath,
        bool processIsSuspended,
        CancellationToken cancellationToken)
    {
        try
        {
            await using var pipe = new NamedPipeClientStream(
                ".",
                pipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);
            await pipe.ConnectAsync(2500, cancellationToken).ConfigureAwait(false);
            await IpcFraming.SendAsync(
                pipe,
                new RailTrackerMessage(
                    Action: RailTrackerActions.AttachPid,
                    SessionId: $"gui-launch-{Guid.NewGuid():N}",
                    ProcessId: launchedPid,
                    ActiveProcessCount: 1,
                    GracePeriodSeconds: 30,
                    TargetPath: targetPath,
                    ProcessIsSuspended: processIsSuspended),
                RailTrackerJsonContext.Default.RailTrackerMessage,
                cancellationToken).ConfigureAwait(false);
            RailTrackerAck? ack = await IpcFraming.ReceiveAsync(
                pipe,
                RailTrackerJsonContext.Default.RailTrackerAck,
                cancellationToken).ConfigureAwait(false);
            return ack?.Success == true;
        }
        catch (Exception ex) when (ex is IOException or TimeoutException or OperationCanceledException)
        {
            // Session 0 also attaches the PID directly upon receiving the result pipe response.
            return false;
        }
    }
}
