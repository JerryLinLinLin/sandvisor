using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Infrastructure;

internal sealed record CliErrorPayload(
    string Code,
    int ExitCode,
    string Message,
    string? Hint = null,
    bool Retryable = false,
    bool RequiresElevation = false,
    string? Command = null);

internal sealed class CliException : Exception
{
    public CliException(CliErrorPayload error, Exception? innerException = null)
        : base(error.Message, innerException)
    {
        Error = error;
    }

    public CliErrorPayload Error { get; }

    public static CliException Usage(string message, string? hint = null, string? command = null) =>
        new(new CliErrorPayload(
            Code: "UsageError",
            ExitCode: CliExitCodes.UsageError,
            Message: message,
            Hint: hint,
            Command: command));

    public static CliException ConfirmationRequired(string actionDescription, string? command = null) =>
        new(new CliErrorPayload(
            Code: "ConfirmationRequired",
            ExitCode: CliExitCodes.UsageError,
            Message: $"Confirmation required before {actionDescription}.",
            Hint: "Re-run with --yes to confirm this action in non-interactive mode.",
            Command: command));

    public static CliException NotFound(string message, string? hint = null, string? command = null) =>
        new(new CliErrorPayload(
            Code: IpcErrorCodes.NotFound,
            ExitCode: CliExitCodes.NotFound,
            Message: message,
            Hint: hint,
            Command: command));

    public static CliException PreconditionFailed(
        string code,
        string message,
        string? hint = null,
        string? command = null) =>
        new(new CliErrorPayload(
            Code: code,
            ExitCode: CliExitCodes.PreconditionFailed,
            Message: message,
            Hint: hint,
            Command: command));

    public static CliException ServiceUnavailable(string message, string? hint = null, string? command = null) =>
        new(new CliErrorPayload(
            Code: "ServiceUnavailable",
            ExitCode: CliExitCodes.ServiceUnavailable,
            Message: message,
            Hint: hint,
            Retryable: true,
            Command: command));

    public static CliException ElevationRequired(
        string? detail = null,
        bool cancelledByUser = false,
        bool localOnly = false,
        string? command = null)
    {
        if (cancelledByUser)
        {
            return new CliException(new CliErrorPayload(
                Code: "ElevationCancelled",
                ExitCode: CliExitCodes.AccessDenied,
                Message: "Administrator privileges required. Elevation was cancelled by the user.",
                Hint: "Approve the Windows UAC prompt or re-run from an elevated Administrator terminal.",
                Retryable: false,
                RequiresElevation: true,
                Command: command));
        }

        if (localOnly)
        {
            string msg = string.IsNullOrWhiteSpace(detail)
                ? "Administrator privileges required. Re-run this command from an elevated Administrator terminal."
                : $"Administrator privileges required. {detail}";
            return new CliException(new CliErrorPayload(
                Code: "LocalElevationRequired",
                ExitCode: CliExitCodes.AccessDenied,
                Message: msg,
                Hint: "Open an elevated PowerShell or Windows Terminal (Run as Administrator) and re-run this command.",
                Retryable: false,
                RequiresElevation: true,
                Command: command));
        }

        string message = string.IsNullOrWhiteSpace(detail)
            ? "Administrator privileges required. Re-run this command from an elevated terminal (Run as Administrator)."
            : $"Administrator privileges required. Re-run this command from an elevated terminal (Run as Administrator). ({detail})";
        return new CliException(new CliErrorPayload(
            Code: IpcErrorCodes.ElevationRequired,
            ExitCode: CliExitCodes.AccessDenied,
            Message: message,
            Hint: "Re-run from an elevated Administrator terminal, or pass --elevate to request an interactive Windows UAC prompt.",
            Retryable: false,
            RequiresElevation: true,
            Command: command));
    }

    public static CliException AccessDenied(string code, string message, string? hint = null, string? command = null) =>
        new(new CliErrorPayload(
            Code: code,
            ExitCode: CliExitCodes.AccessDenied,
            Message: message,
            Hint: hint,
            Command: command));

    public static CliException Timeout(string message, string? hint = null, string? command = null) =>
        new(new CliErrorPayload(
            Code: "Timeout",
            ExitCode: CliExitCodes.Timeout,
            Message: message,
            Hint: hint ?? "Retry with a larger --timeout <seconds> value.",
            Retryable: true,
            Command: command));

    public static CliException Canceled(string message = "Operation was canceled.", string? command = null) =>
        new(new CliErrorPayload(
            Code: IpcErrorCodes.OperationCanceled,
            ExitCode: CliExitCodes.Canceled,
            Message: message,
            Command: command));

    public static CliException General(string code, string message, string? hint = null, string? command = null) =>
        new(new CliErrorPayload(
            Code: code,
            ExitCode: CliExitCodes.GeneralError,
            Message: message,
            Hint: hint,
            Command: command));

    public static CliException FromIpcResponse(
        IpcResponse response,
        string fallbackMessage,
        string? command = null)
    {
        ArgumentNullException.ThrowIfNull(response);

        string? code = response.ErrorCode;
        string rawMessage = string.IsNullOrWhiteSpace(response.ErrorMessage)
            ? fallbackMessage
            : response.ErrorMessage.Trim();

        if (string.Equals(code, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
        {
            return ElevationRequired(response.ErrorMessage, command: command);
        }

        if (string.Equals(code, IpcErrorCodes.GuestElevationRequired, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.GuestElevationRequired,
                rawMessage,
                hint: "Re-run 'sandvisor gui launch' with --elevated to launch an elevated process inside the sandbox.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.UnauthorizedClient, StringComparison.OrdinalIgnoreCase))
        {
            string msg = string.IsNullOrWhiteSpace(response.ErrorMessage)
                ? "Unauthorized client. Access to Sandvisor service was denied."
                : $"Unauthorized client: {rawMessage}";
            return AccessDenied(
                IpcErrorCodes.UnauthorizedClient,
                msg,
                hint: "Ensure sandvisor.exe matches the installed Sandvisor.Service.exe version and Authenticode signature.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.AccessDenied, StringComparison.OrdinalIgnoreCase))
        {
            string msg = string.IsNullOrWhiteSpace(response.ErrorMessage)
                ? "Access denied. You do not have permission to perform this operation."
                : $"Access denied: {rawMessage}";
            return AccessDenied(IpcErrorCodes.AccessDenied, msg, command: command);
        }

        if (string.Equals(code, IpcErrorCodes.NotFound, StringComparison.OrdinalIgnoreCase))
        {
            return NotFound(rawMessage, command: command);
        }

        if (string.Equals(code, IpcErrorCodes.InvalidArgument, StringComparison.OrdinalIgnoreCase))
        {
            return Usage(rawMessage, command: command);
        }

        if (string.Equals(code, IpcErrorCodes.OperationCanceled, StringComparison.OrdinalIgnoreCase))
        {
            return Canceled(rawMessage, command: command);
        }

        if (string.Equals(code, IpcErrorCodes.Timeout, StringComparison.OrdinalIgnoreCase))
        {
            return Timeout(rawMessage, command: command);
        }

        if (string.Equals(code, IpcErrorCodes.SandboxRestarting, StringComparison.OrdinalIgnoreCase))
        {
            return new CliException(new CliErrorPayload(
                Code: IpcErrorCodes.SandboxRestarting,
                ExitCode: CliExitCodes.PreconditionFailed,
                Message: rawMessage,
                Hint: "Wait a few seconds for the sandbox to finish restarting and retry.",
                Retryable: true,
                Command: command));
        }

        if (string.Equals(code, IpcErrorCodes.Plan9RestartRequired, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.Plan9RestartRequired,
                rawMessage,
                hint: "Re-run with --restart-for-plan9 to restart the persistent sandbox with shared-folder support, or use --delivery copy.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.SavedStateBlocksPlan9, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.SavedStateBlocksPlan9,
                rawMessage,
                hint: "Re-run with --restart-for-plan9 to discard saved memory state and cold-boot with shared-folder support, or use --delivery copy.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.HostEnvironmentNotReady, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.HostEnvironmentNotReady,
                rawMessage,
                hint: "Run 'sandvisor host doctor' to inspect missing prerequisites, or 'sandvisor host remediate' to enable virtualization features.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.SensitivePathBlocked, StringComparison.OrdinalIgnoreCase))
        {
            string blockedHint = !string.IsNullOrWhiteSpace(command)
                && command.Contains("cp", StringComparison.OrdinalIgnoreCase)
                ? "Choose a non-system local host directory such as a workspace folder, Desktop, or a temporary directory."
                : "Choose a non-system path or use --delivery map-ro / --delivery copy.";
            return PreconditionFailed(
                IpcErrorCodes.SensitivePathBlocked,
                rawMessage,
                hint: blockedHint,
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.SingleFileReadWriteUnsupported, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.SingleFileReadWriteUnsupported,
                rawMessage,
                hint: "Single files cannot be mapped read-write. Use --delivery copy or --delivery map-ro, or map the containing folder.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.GuiSessionNotActive, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.GuiSessionNotActive,
                rawMessage,
                hint: "Open an application window in Sandvisor or attach the sandbox (`sandvisor sandbox attach <id>`) so an interactive GUI session is active.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.ClipboardPolicyConflict, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.ClipboardPolicyConflict,
                rawMessage,
                hint: "Use default Unicode typing (`gui type`) without `--method paste`, switch clipboard mode away from bidirectional, or pass `--allow-clipboard-sync` explicitly.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.StaleElementRef, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.StaleElementRef,
                rawMessage,
                hint: "Run 'sandvisor gui snapshot <sandbox> --json' to obtain fresh element refs and snapshotId.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.GuiHelperUnavailable, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.GuiHelperUnavailable,
                rawMessage,
                hint: "Retry the GUI command; if the interactive session closed, verify 'sandvisor gui status <sandbox> --json'.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.FocusFailed, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.FocusFailed,
                rawMessage,
                hint: "Ensure the target window is open and not minimized (`sandvisor gui window restore <sandbox> --hwnd <id>`).",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.DesktopLocked, StringComparison.OrdinalIgnoreCase))
        {
            return PreconditionFailed(
                IpcErrorCodes.DesktopLocked,
                rawMessage,
                hint: "If a guest UAC prompt is active, inspect or respond with 'sandvisor gui uac status <sandbox>' and 'sandvisor gui uac approve|deny <sandbox>'; otherwise unlock the sandbox desktop.",
                command: command);
        }

        if (string.Equals(code, IpcErrorCodes.PreconditionFailed, StringComparison.OrdinalIgnoreCase)
            || string.Equals(code, IpcErrorCodes.Conflict, StringComparison.OrdinalIgnoreCase))
        {
            string? hint = null;
            if (string.Equals(code, IpcErrorCodes.PreconditionFailed, StringComparison.OrdinalIgnoreCase)
                && rawMessage.Contains("not currently running", StringComparison.OrdinalIgnoreCase)
                && !string.IsNullOrWhiteSpace(command)
                && (command.Contains("exec", StringComparison.OrdinalIgnoreCase)
                    || command.Contains("cp", StringComparison.OrdinalIgnoreCase)
                    || command.Contains("gui", StringComparison.OrdinalIgnoreCase)))
            {
                hint = command.Contains("gui", StringComparison.OrdinalIgnoreCase)
                    ? "Start and attach the sandbox first with 'sandvisor sandbox start <id>' or 'sandvisor run'."
                    : "Start the sandbox first with 'sandvisor sandbox start <id> --no-attach', or pass --start.";
            }

            return PreconditionFailed(code!, rawMessage, hint: hint, command: command);
        }

        return General(code ?? "ServiceError", rawMessage, command: command);
    }
}
