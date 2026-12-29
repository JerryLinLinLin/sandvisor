using System.ComponentModel;
using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.GuestAgent.Gui;

internal sealed record GuiHelperOptions(
    string PipeName,
    int ParentProcessId = 0);

/// <summary>
/// Interactive Session N worker host (<c>--gui-helper</c>) that executes UIA traversal,
/// screenshot capture, window management, and input synthesis on the target session desktop.
/// </summary>
internal static class GuestGuiHelperHost
{
    private const int PipeConnectTimeoutMs = 8000;

    public static async Task<int> RunAsync(
        GuiHelperOptions options,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(options);

        // Must be the first Win32 call because GuestAgent omits an embedded RT_MANIFEST.
        _ = GuestGuiWindowManager.EnsurePerMonitorV2DpiAwareness();

        if (string.IsNullOrWhiteSpace(options.PipeName))
        {
            return 2;
        }

        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task? parentWatcherTask = StartParentWatcherIfConfigured(options.ParentProcessId, linkedCts);

        try
        {
            await using var pipe = new NamedPipeClientStream(
                ".",
                options.PipeName,
                PipeDirection.InOut,
                PipeOptions.Asynchronous,
                TokenImpersonationLevel.Identification);

            await pipe.ConnectAsync(PipeConnectTimeoutMs, linkedCts.Token).ConfigureAwait(false);

            using var uiaEngine = new GuestGuiUiaEngine();

            while (!linkedCts.Token.IsCancellationRequested && pipe.IsConnected)
            {
                GuiHelperRequest? request;
                try
                {
                    request = await IpcFraming.ReceiveAsync(
                        pipe,
                        GuiHelperJsonContext.Default.GuiHelperRequest,
                        linkedCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (IOException)
                {
                    break;
                }

                if (request is null)
                {
                    break;
                }

                GuiHelperResponse response = ExecuteRequest(request, uiaEngine, linkedCts.Token);

                try
                {
                    await IpcFraming.SendAsync(
                        pipe,
                        response,
                        GuiHelperJsonContext.Default.GuiHelperResponse,
                        linkedCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                    break;
                }
                catch (IOException)
                {
                    break;
                }
            }

            return 0;
        }
        catch (OperationCanceledException)
        {
            return 0;
        }
        catch (TimeoutException)
        {
            return 1;
        }
        catch (IOException)
        {
            return 1;
        }
        finally
        {
            await linkedCts.CancelAsync().ConfigureAwait(false);
            if (parentWatcherTask is not null)
            {
                try
                {
                    await parentWatcherTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
                catch (Win32Exception)
                {
                }
            }
        }
    }

    internal static GuiHelperResponse ExecuteRequest(
        GuiHelperRequest helperRequest,
        GuestGuiUiaEngine uiaEngine,
        CancellationToken cancellationToken)
    {
        var sw = Stopwatch.StartNew();
        GuiCommandRequest cmd = helperRequest.Command;
        string action = cmd.Action?.Trim().ToLowerInvariant() ?? string.Empty;

        try
        {
            bool isDefaultDesktop = GuestGuiWindowManager.CheckInputDesktopIsDefault(out string desktopName);

            if (action == GuiActions.Status)
            {
                GuiRect virtualScreen = GuestGuiWindowManager.GetVirtualScreenRect();
                double dpiScale = GuestGuiWindowManager.GetDpiScale();
                GuiWindowInfo? fg = isDefaultDesktop ? GuestGuiWindowManager.GetForegroundWindowInfo() : null;

                return new GuiHelperResponse(
                    helperRequest.RequestId,
                    Success: true,
                    Result: new GuiCommandResponse(
                        SandboxId: cmd.SandboxId,
                        SandboxName: string.Empty,
                        Action: action,
                        SessionState: isDefaultDesktop ? "active" : "locked",
                        SessionId: helperRequest.SessionId,
                        SessionType: helperRequest.SessionType,
                        ElevatedHelper: helperRequest.ElevatedHelper,
                        DesktopName: desktopName,
                        DpiScale: dpiScale,
                        VirtualScreen: virtualScreen,
                        ForegroundWindow: fg,
                        DurationMs: sw.ElapsedMilliseconds));
            }

            if (!isDefaultDesktop)
            {
                return new GuiHelperResponse(
                    helperRequest.RequestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.DesktopLocked,
                    ErrorMessage: $"Interactive input desktop is '{desktopName}' (lock screen or UAC secure desktop). "
                        + "Dismiss the secure desktop or unlock the session before automating GUI actions.");
            }

            return action switch
            {
                GuiActions.Windows => HandleWindows(helperRequest, sw),
                GuiActions.Window => HandleWindowOperation(helperRequest, sw),
                GuiActions.Snapshot => HandleSnapshot(helperRequest, uiaEngine, sw, cancellationToken),
                GuiActions.Screenshot => HandleScreenshot(helperRequest, uiaEngine, sw, cancellationToken),
                GuiActions.Click => HandleClick(helperRequest, uiaEngine, sw, cancellationToken),
                GuiActions.Drag => HandleDrag(helperRequest, sw),
                GuiActions.Scroll => HandleScroll(helperRequest, uiaEngine, sw, cancellationToken),
                GuiActions.Type => HandleType(helperRequest, uiaEngine, sw, cancellationToken),
                GuiActions.Key => HandleKey(helperRequest, sw),
                GuiActions.WaitProbe => HandleWaitProbe(helperRequest, uiaEngine, sw, cancellationToken),
                _ => new GuiHelperResponse(
                    helperRequest.RequestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.InvalidArgument,
                    ErrorMessage: $"Unsupported GUI action '{action}'."),
            };
        }
        catch (ClipboardPolicyConflictException ex)
        {
            return new GuiHelperResponse(
                helperRequest.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.ClipboardPolicyConflict,
                ErrorMessage: ex.Message);
        }
        catch (ArgumentException ex)
        {
            return new GuiHelperResponse(
                helperRequest.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: ex.Message);
        }
        catch (Exception ex) when (ex is InvalidOperationException
            or Win32Exception
            or TimeoutException
            or COMException
            or OverflowException)
        {
            return new GuiHelperResponse(
                helperRequest.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InternalError,
                ErrorMessage: ex.Message);
        }
    }

    private static GuiHelperResponse HandleWindows(GuiHelperRequest req, Stopwatch sw)
    {
        IReadOnlyList<GuiWindowInfo> windows = GuestGuiWindowManager.EnumerateWindows(req.Command.IncludeAllWindows);
        GuiWindowInfo? fg = GuestGuiWindowManager.GetForegroundWindowInfo();
        GuiRect virtualScreen = GuestGuiWindowManager.GetVirtualScreenRect();
        double dpiScale = GuestGuiWindowManager.GetDpiScale();

        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: req.Command.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.Windows,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: req.ElevatedHelper,
                DesktopName: "Default",
                DpiScale: dpiScale,
                VirtualScreen: virtualScreen,
                ForegroundWindow: fg,
                Windows: windows,
                DurationMs: sw.ElapsedMilliseconds));
    }

    private static GuiHelperResponse HandleWindowOperation(GuiHelperRequest req, Stopwatch sw)
    {
        GuiCommandRequest cmd = req.Command;
        if (string.IsNullOrWhiteSpace(cmd.WindowOperation))
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "WindowOperation is required for 'gui window'.");
        }

        nint targetHwnd;
        if (cmd.Hwnd is long raw && raw != 0)
        {
            targetHwnd = (nint)raw;
        }
        else
        {
            targetHwnd = (nint)(GuestGuiWindowManager.GetForegroundWindowInfo()?.Hwnd ?? 0);
            bool isDestructiveClose = string.Equals(
                cmd.WindowOperation.Trim(),
                GuiWindowOperations.Close,
                StringComparison.OrdinalIgnoreCase);
            if (targetHwnd == nint.Zero && !isDestructiveClose)
            {
                targetHwnd = GuestGuiWindowManager.ResolveTopmostVisibleAppWindowHandle();
            }
        }

        if (targetHwnd == nint.Zero || !GuestGuiWindowManager.IsValidWindow(targetHwnd))
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.NotFound,
                ErrorMessage: "No valid target window found. Specify --hwnd or open an application window first.");
        }

        (bool ok, string? errorCode, string? errorMessage) = GuestGuiWindowManager.ExecuteWindowOperation(
            cmd with { Hwnd = targetHwnd.ToInt64() });
        if (!ok)
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: errorCode ?? IpcErrorCodes.InternalError,
                ErrorMessage: errorMessage ?? "Window operation failed.");
        }

        GuiWindowInfo? fg = GuestGuiWindowManager.GetForegroundWindowInfo();
        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: cmd.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.Window,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: req.ElevatedHelper,
                DesktopName: "Default",
                DpiScale: GuestGuiWindowManager.GetDpiScale(targetHwnd),
                VirtualScreen: GuestGuiWindowManager.GetVirtualScreenRect(),
                ForegroundWindow: fg,
                DurationMs: sw.ElapsedMilliseconds));
    }

    private static GuiHelperResponse HandleSnapshot(
        GuiHelperRequest req,
        GuestGuiUiaEngine uiaEngine,
        Stopwatch sw,
        CancellationToken cancellationToken)
    {
        GuiCommandRequest cmd = req.Command;
        UiaSnapshotResult snapshot = uiaEngine.TakeSnapshot(cmd.Hwnd, cmd.MaxDepth, cmd.MaxNodes, cancellationToken);
        var warnings = new List<string>(snapshot.Warnings);
        GuiScreenshotInfo? screenshotInfo = null;

        if (cmd.IncludeScreenshot)
        {
            GuiCaptureResult capture = GuestGuiCaptureEngine.Capture(
                cmd,
                annotationElements: cmd.Annotate ? snapshot.Elements : null);
            screenshotInfo = capture.Screenshot;
            warnings.AddRange(capture.Warnings);
        }

        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: cmd.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.Snapshot,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: req.ElevatedHelper,
                DesktopName: "Default",
                DpiScale: GuestGuiWindowManager.GetDpiScale(cmd.Hwnd is long h ? (nint)h : nint.Zero),
                VirtualScreen: GuestGuiWindowManager.GetVirtualScreenRect(),
                ForegroundWindow: GuestGuiWindowManager.GetForegroundWindowInfo(),
                SnapshotId: snapshot.SnapshotId,
                Elements: snapshot.Elements,
                ElementCount: snapshot.ElementCount,
                Truncated: snapshot.Truncated,
                TruncateReason: snapshot.TruncateReason,
                Screenshot: screenshotInfo,
                DurationMs: sw.ElapsedMilliseconds,
                Warnings: warnings.Count > 0 ? warnings : null));
    }

    private static GuiHelperResponse HandleScreenshot(
        GuiHelperRequest req,
        GuestGuiUiaEngine uiaEngine,
        Stopwatch sw,
        CancellationToken cancellationToken)
    {
        GuiCommandRequest cmd = req.Command;
        string? snapshotId = null;
        IReadOnlyList<GuiElementNode>? annotationElements = null;
        var warnings = new List<string>();

        if (cmd.Annotate)
        {
            UiaSnapshotResult snap = uiaEngine.TakeSnapshot(
                cmd.Hwnd,
                cmd.MaxDepth ?? 4,
                cmd.MaxNodes ?? 120,
                cancellationToken);
            snapshotId = snap.SnapshotId;
            annotationElements = snap.Elements;
            warnings.AddRange(snap.Warnings);
        }

        GuiCaptureResult capture = GuestGuiCaptureEngine.Capture(cmd, annotationElements);
        warnings.AddRange(capture.Warnings);

        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: cmd.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.Screenshot,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: req.ElevatedHelper,
                DesktopName: "Default",
                DpiScale: capture.Screenshot.DpiScale,
                VirtualScreen: GuestGuiWindowManager.GetVirtualScreenRect(),
                ForegroundWindow: GuestGuiWindowManager.GetForegroundWindowInfo(),
                SnapshotId: snapshotId,
                Screenshot: capture.Screenshot,
                DurationMs: sw.ElapsedMilliseconds,
                Warnings: warnings.Count > 0 ? warnings : null));
    }

    private static GuiHelperResponse HandleClick(
        GuiHelperRequest req,
        GuestGuiUiaEngine uiaEngine,
        Stopwatch sw,
        CancellationToken cancellationToken)
    {
        GuiCommandRequest cmd = req.Command;
        string button = string.IsNullOrWhiteSpace(cmd.Button) ? GuiMouseButtons.Left : cmd.Button.Trim();
        string method = string.IsNullOrWhiteSpace(cmd.Method) ? GuiInputMethods.Auto : cmd.Method.Trim();

        if (!string.IsNullOrWhiteSpace(cmd.ElementRef))
        {
            UiaActionOutcome outcome = uiaEngine.ExecuteElementClick(
                cmd.SnapshotId,
                cmd.ElementRef,
                button,
                cmd.DoubleClick,
                method,
                cancellationToken);

            if (!outcome.Success)
            {
                return new GuiHelperResponse(req.RequestId, Success: false, ErrorCode: outcome.ErrorCode, ErrorMessage: outcome.ErrorMessage);
            }

            string usedMethod = outcome.UsedMethod ?? "uia";
            if (outcome.FallbackToInput)
            {
                if (outcome.ResolvedPoint is not GuiPoint pt)
                {
                    return new GuiHelperResponse(
                        req.RequestId,
                        Success: false,
                        ErrorCode: IpcErrorCodes.InternalError,
                        ErrorMessage: "Element click fallback could not determine target coordinates.");
                }

                if (outcome.RootHwnd != 0 && !GuestGuiWindowManager.TryBringWindowToForeground((nint)outcome.RootHwnd))
                {
                    return new GuiHelperResponse(
                        req.RequestId,
                        Success: false,
                        ErrorCode: IpcErrorCodes.FocusFailed,
                        ErrorMessage: $"Unable to bring target window 0x{outcome.RootHwnd:X} to foreground before clicking.");
                }

                Thread.Sleep(30);
                GuestGuiInputEngine.Click(pt.X, pt.Y, button, cmd.DoubleClick);
                usedMethod = "input";
            }

            return new GuiHelperResponse(
                req.RequestId,
                Success: true,
                Result: new GuiCommandResponse(
                    SandboxId: cmd.SandboxId,
                    SandboxName: string.Empty,
                    Action: GuiActions.Click,
                    SessionState: "active",
                    SessionId: req.SessionId,
                    SessionType: req.SessionType,
                    ElevatedHelper: req.ElevatedHelper,
                    UsedMethod: usedMethod,
                    ResolvedPoint: outcome.ResolvedPoint,
                    DurationMs: sw.ElapsedMilliseconds));
        }

        if (string.Equals(method, GuiInputMethods.Uia, StringComparison.OrdinalIgnoreCase))
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "'gui click --method uia' requires --ref <element-ref>.");
        }

        if (cmd.X is not int x || cmd.Y is not int y)
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "Specify either --ref <element-ref> or --x <int> --y <int> for 'gui click'.");
        }

        if (cmd.Hwnd is long targetHwnd && targetHwnd != 0)
        {
            if (!GuestGuiWindowManager.TryBringWindowToForeground((nint)targetHwnd))
            {
                return new GuiHelperResponse(
                    req.RequestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.FocusFailed,
                    ErrorMessage: $"Unable to bring window 0x{targetHwnd:X} to foreground before clicking.");
            }

            Thread.Sleep(30);
        }

        GuestGuiInputEngine.Click(x, y, button, cmd.DoubleClick);
        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: cmd.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.Click,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: req.ElevatedHelper,
                UsedMethod: "input",
                ResolvedPoint: new GuiPoint(x, y),
                DurationMs: sw.ElapsedMilliseconds));
    }

    private static GuiHelperResponse HandleDrag(GuiHelperRequest req, Stopwatch sw)
    {
        GuiCommandRequest cmd = req.Command;
        if (cmd.X is not int fromX || cmd.Y is not int fromY || cmd.ToX is not int toX || cmd.ToY is not int toY)
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "'gui drag' requires --from-x, --from-y, --to-x, and --to-y.");
        }

        if (cmd.Hwnd is long targetHwnd && targetHwnd != 0)
        {
            if (!GuestGuiWindowManager.TryBringWindowToForeground((nint)targetHwnd))
            {
                return new GuiHelperResponse(
                    req.RequestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.FocusFailed,
                    ErrorMessage: $"Unable to bring window 0x{targetHwnd:X} to foreground before dragging.");
            }

            Thread.Sleep(30);
        }

        string button = string.IsNullOrWhiteSpace(cmd.Button) ? GuiMouseButtons.Left : cmd.Button.Trim();
        int durationMs = cmd.DurationMs ?? 300;
        GuestGuiInputEngine.Drag(fromX, fromY, toX, toY, button, durationMs);

        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: cmd.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.Drag,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: req.ElevatedHelper,
                UsedMethod: "input",
                ResolvedPoint: new GuiPoint(toX, toY),
                DurationMs: sw.ElapsedMilliseconds));
    }

    private static GuiHelperResponse HandleScroll(
        GuiHelperRequest req,
        GuestGuiUiaEngine uiaEngine,
        Stopwatch sw,
        CancellationToken cancellationToken)
    {
        GuiCommandRequest cmd = req.Command;
        int delta = cmd.Delta ?? 0;
        if (delta == 0)
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "'gui scroll' requires a non-zero --delta value.");
        }

        string method = string.IsNullOrWhiteSpace(cmd.Method) ? GuiInputMethods.Auto : cmd.Method.Trim();

        if (!string.IsNullOrWhiteSpace(cmd.ElementRef))
        {
            UiaActionOutcome outcome = uiaEngine.ExecuteElementScroll(
                cmd.SnapshotId,
                cmd.ElementRef,
                delta,
                cmd.Horizontal,
                method,
                cancellationToken);

            if (!outcome.Success)
            {
                return new GuiHelperResponse(req.RequestId, Success: false, ErrorCode: outcome.ErrorCode, ErrorMessage: outcome.ErrorMessage);
            }

            string usedMethod = outcome.UsedMethod ?? "uia-scroll";
            if (outcome.FallbackToInput)
            {
                if (outcome.RootHwnd != 0)
                {
                    _ = GuestGuiWindowManager.TryBringWindowToForeground((nint)outcome.RootHwnd);
                    Thread.Sleep(25);
                }

                GuestGuiInputEngine.Scroll(outcome.ResolvedPoint?.X, outcome.ResolvedPoint?.Y, delta, cmd.Horizontal);
                usedMethod = "input";
            }

            return new GuiHelperResponse(
                req.RequestId,
                Success: true,
                Result: new GuiCommandResponse(
                    SandboxId: cmd.SandboxId,
                    SandboxName: string.Empty,
                    Action: GuiActions.Scroll,
                    SessionState: "active",
                    SessionId: req.SessionId,
                    SessionType: req.SessionType,
                    ElevatedHelper: req.ElevatedHelper,
                    UsedMethod: usedMethod,
                    ResolvedPoint: outcome.ResolvedPoint,
                    DurationMs: sw.ElapsedMilliseconds));
        }

        if (string.Equals(method, GuiInputMethods.Uia, StringComparison.OrdinalIgnoreCase))
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "'gui scroll --method uia' requires --ref <element-ref>.");
        }

        if (cmd.Hwnd is long targetHwnd && targetHwnd != 0)
        {
            _ = GuestGuiWindowManager.TryBringWindowToForeground((nint)targetHwnd);
            Thread.Sleep(25);
        }

        GuestGuiInputEngine.Scroll(cmd.X, cmd.Y, delta, cmd.Horizontal);
        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: cmd.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.Scroll,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: req.ElevatedHelper,
                UsedMethod: "input",
                ResolvedPoint: cmd.X is int sx && cmd.Y is int sy ? new GuiPoint(sx, sy) : null,
                DurationMs: sw.ElapsedMilliseconds));
    }

    private static GuiHelperResponse HandleType(
        GuiHelperRequest req,
        GuestGuiUiaEngine uiaEngine,
        Stopwatch sw,
        CancellationToken cancellationToken)
    {
        GuiCommandRequest cmd = req.Command;
        if (cmd.Text is null)
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "Text content is required for 'gui type'.");
        }

        string method = string.IsNullOrWhiteSpace(cmd.Method)
            ? GuiInputMethods.Auto
            : cmd.Method.Trim().ToLowerInvariant();

        if (method is not (GuiInputMethods.Auto or GuiInputMethods.Uia or GuiInputMethods.Unicode or GuiInputMethods.Paste))
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: $"Unsupported type method '{method}'. Expected auto, uia, unicode, or paste.");
        }

        if (!string.IsNullOrWhiteSpace(cmd.ElementRef))
        {
            UiaActionOutcome outcome = uiaEngine.ExecuteElementType(
                cmd.SnapshotId,
                cmd.ElementRef,
                cmd.Text,
                cmd.Clear,
                method,
                needFocus: cmd.PressEnter,
                cancellationToken);

            if (!outcome.Success)
            {
                return new GuiHelperResponse(req.RequestId, Success: false, ErrorCode: outcome.ErrorCode, ErrorMessage: outcome.ErrorMessage);
            }

            string usedMethod = outcome.UsedMethod ?? "uia-value";
            if (!outcome.FallbackToInput)
            {
                if (cmd.PressEnter)
                {
                    if (outcome.RootHwnd != 0)
                    {
                        _ = GuestGuiWindowManager.TryBringWindowToForeground((nint)outcome.RootHwnd);
                        Thread.Sleep(25);
                    }

                    GuestGuiInputEngine.SendKeyCombo("enter");
                }
            }
            else
            {
                if (outcome.RootHwnd != 0 && !GuestGuiWindowManager.TryBringWindowToForeground((nint)outcome.RootHwnd))
                {
                    return new GuiHelperResponse(
                        req.RequestId,
                        Success: false,
                        ErrorCode: IpcErrorCodes.FocusFailed,
                        ErrorMessage: $"Unable to bring target window 0x{outcome.RootHwnd:X} to foreground before typing.");
                }

                Thread.Sleep(30);
                if (outcome.ResolvedPoint is GuiPoint pt)
                {
                    GuestGuiInputEngine.Click(pt.X, pt.Y, GuiMouseButtons.Left, doubleClick: false);
                    Thread.Sleep(25);
                }

                if (method == GuiInputMethods.Paste)
                {
                    GuestGuiInputEngine.TypeViaClipboardPaste(
                        cmd.Text,
                        cmd.Clear,
                        cmd.PressEnter,
                        cmd.EffectiveClipboardMode,
                        cmd.AllowClipboardSync);
                    usedMethod = "paste";
                }
                else
                {
                    GuestGuiInputEngine.TypeUnicodeText(cmd.Text, cmd.Clear, cmd.PressEnter);
                    usedMethod = "unicode";
                }
            }

            return new GuiHelperResponse(
                req.RequestId,
                Success: true,
                Result: new GuiCommandResponse(
                    SandboxId: cmd.SandboxId,
                    SandboxName: string.Empty,
                    Action: GuiActions.Type,
                    SessionState: "active",
                    SessionId: req.SessionId,
                    SessionType: req.SessionType,
                    ElevatedHelper: req.ElevatedHelper,
                    UsedMethod: usedMethod,
                    ResolvedPoint: outcome.ResolvedPoint,
                    DurationMs: sw.ElapsedMilliseconds));
        }

        if (method == GuiInputMethods.Uia)
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "'gui type --method uia' requires --ref <element-ref>.");
        }

        if (cmd.Hwnd is long targetHwnd && targetHwnd != 0)
        {
            if (!GuestGuiWindowManager.TryBringWindowToForeground((nint)targetHwnd))
            {
                return new GuiHelperResponse(
                    req.RequestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.FocusFailed,
                    ErrorMessage: $"Unable to bring window 0x{targetHwnd:X} to foreground before typing.");
            }

            Thread.Sleep(30);
        }
        else if (GuestGuiWindowManager.IsRawForegroundIgnoredShellOrRailMarker())
        {
            nint fallbackHwnd = GuestGuiWindowManager.ResolveTopmostVisibleAppWindowHandle();
            if (fallbackHwnd == nint.Zero || !GuestGuiWindowManager.TryBringWindowToForeground(fallbackHwnd))
            {
                return new GuiHelperResponse(
                    req.RequestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.FocusFailed,
                    ErrorMessage: "No active application window is focused for typing (foreground is a hidden RAIL/shell window). Specify --hwnd or open an application window first.");
            }

            Thread.Sleep(30);
        }

        string appliedMethod;
        if (method == GuiInputMethods.Paste)
        {
            GuestGuiInputEngine.TypeViaClipboardPaste(
                cmd.Text,
                cmd.Clear,
                cmd.PressEnter,
                cmd.EffectiveClipboardMode,
                cmd.AllowClipboardSync);
            appliedMethod = "paste";
        }
        else
        {
            GuestGuiInputEngine.TypeUnicodeText(cmd.Text, cmd.Clear, cmd.PressEnter);
            appliedMethod = "unicode";
        }

        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: cmd.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.Type,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: req.ElevatedHelper,
                UsedMethod: appliedMethod,
                DurationMs: sw.ElapsedMilliseconds));
    }

    private static GuiHelperResponse HandleKey(GuiHelperRequest req, Stopwatch sw)
    {
        GuiCommandRequest cmd = req.Command;
        if (string.IsNullOrWhiteSpace(cmd.KeyCombo))
        {
            return new GuiHelperResponse(
                req.RequestId,
                Success: false,
                ErrorCode: IpcErrorCodes.InvalidArgument,
                ErrorMessage: "Key combination is required for 'gui key'.");
        }

        if (cmd.Hwnd is long targetHwnd && targetHwnd != 0)
        {
            if (!GuestGuiWindowManager.TryBringWindowToForeground((nint)targetHwnd))
            {
                return new GuiHelperResponse(
                    req.RequestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.FocusFailed,
                    ErrorMessage: $"Unable to bring window 0x{targetHwnd:X} to foreground before sending keys.");
            }

            Thread.Sleep(30);
        }
        else if (GuestGuiWindowManager.IsRawForegroundIgnoredShellOrRailMarker())
        {
            nint fallbackHwnd = GuestGuiWindowManager.ResolveTopmostVisibleAppWindowHandle();
            if (fallbackHwnd == nint.Zero || !GuestGuiWindowManager.TryBringWindowToForeground(fallbackHwnd))
            {
                return new GuiHelperResponse(
                    req.RequestId,
                    Success: false,
                    ErrorCode: IpcErrorCodes.FocusFailed,
                    ErrorMessage: "No active application window is focused for key input (foreground is a hidden RAIL/shell window). Specify --hwnd or open an application window first.");
            }

            Thread.Sleep(30);
        }

        GuestGuiInputEngine.SendKeyCombo(cmd.KeyCombo);
        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: cmd.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.Key,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: req.ElevatedHelper,
                UsedMethod: "input",
                DurationMs: sw.ElapsedMilliseconds));
    }

    private static GuiHelperResponse HandleWaitProbe(
        GuiHelperRequest req,
        GuestGuiUiaEngine uiaEngine,
        Stopwatch sw,
        CancellationToken cancellationToken)
    {
        UiaWaitProbeResult probe = uiaEngine.ProbeWait(req.Command, cancellationToken);
        return new GuiHelperResponse(
            req.RequestId,
            Success: true,
            Result: new GuiCommandResponse(
                SandboxId: req.Command.SandboxId,
                SandboxName: string.Empty,
                Action: GuiActions.WaitProbe,
                SessionState: "active",
                SessionId: req.SessionId,
                SessionType: req.SessionType,
                ElevatedHelper: req.ElevatedHelper,
                Matched: probe.Matched,
                MatchedWindow: probe.MatchedWindow,
                MatchedElement: probe.MatchedElement,
                DurationMs: sw.ElapsedMilliseconds));
    }

    private static Task? StartParentWatcherIfConfigured(int parentPid, CancellationTokenSource linkedCts)
    {
        if (parentPid <= 0)
        {
            return null;
        }

        return Task.Run(
            async () =>
            {
                try
                {
                    using Process parent = Process.GetProcessById(parentPid);
                    await parent.WaitForExitAsync(linkedCts.Token).ConfigureAwait(false);
                    await linkedCts.CancelAsync().ConfigureAwait(false);
                }
                catch (ArgumentException)
                {
                    await linkedCts.CancelAsync().ConfigureAwait(false);
                }
                catch (InvalidOperationException)
                {
                    await linkedCts.CancelAsync().ConfigureAwait(false);
                }
                catch (Win32Exception)
                {
                    // Non-SYSTEM helper cannot always open LocalSystem parent handle;
                    // rely on named-pipe EOF and Session 0 KILL_ON_JOB_CLOSE supervision.
                }
                catch (OperationCanceledException)
                {
                }
            },
            CancellationToken.None);
    }
}
