using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;

namespace Sandvisor.Cli.Infrastructure;

internal static partial class DesktopAppActivator
{
    private const int AppActivationConnectTimeoutMs = 1500;
    private const string CliLogCategory = "Sandvisor.Cli";

    public static async Task<(bool Success, string? ErrorMessage)> LaunchOrActivateAsync(
        string[] arguments,
        CliRuntimeEnvironment env,
        RollingDiagnosticLogger? logger,
        CancellationToken cancellationToken)
    {
        if (env.DesktopActivator is not null)
        {
            return await env.DesktopActivator(arguments, cancellationToken).ConfigureAwait(false);
        }

        if (await TryForwardToRunningAppAsync(arguments, logger, cancellationToken).ConfigureAwait(false))
        {
            logger?.Debug(CliLogCategory, "Forwarded activation arguments to existing Sandvisor.App instance.");
            return (true, null);
        }

        string? appPath = FindSiblingDesktopAppPath();
        if (appPath is null)
        {
            string message = "Sandvisor.App.exe not found next to sandvisor.exe.";
            logger?.Warning(CliLogCategory, $"{message} (dir='{AppContext.BaseDirectory}').");
            return (false, message);
        }

        string[] startArgs = PrepareProcessStartArguments(arguments);
        bool backgroundActivation = IsBackgroundActivation(arguments);

        logger?.Debug(CliLogCategory, $"Starting desktop app '{appPath}' with {startArgs.Length} argument(s) (background={backgroundActivation}).");
        try
        {
            if (!backgroundActivation)
            {
                _ = ForegroundWindowHelper.TryAllowAnySetForegroundWindow();
            }

            StartDetachedProcessWithoutInheritedHandles(appPath, startArgs);
            return (true, null);
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            logger?.Warning(CliLogCategory, $"Failed to start desktop app '{appPath}'.", ex);
            return (false, $"Failed to start Sandvisor.App.exe: {ex.Message}");
        }
    }

    /// <summary>
    /// Spawns a detached GUI process with <c>bInheritHandles = false</c> so redirected CLI
    /// stdout/stderr pipes are never inherited by long-lived <c>Sandvisor.App.exe</c> or its
    /// child RAIL workers (which would otherwise keep caller pipe reads blocked until app exit).
    /// </summary>
    internal static unsafe int StartDetachedProcessWithoutInheritedHandles(
        string applicationPath,
        IReadOnlyList<string> arguments)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(applicationPath);
        ArgumentNullException.ThrowIfNull(arguments);

        string commandLine = BuildWindowsCommandLine(applicationPath, arguments);
        char[] commandLineBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(commandLineBuffer);
        string? workingDirectory = Path.GetDirectoryName(applicationPath);

        StartupInfoW startupInfo = default;
        startupInfo.Cb = (uint)sizeof(StartupInfoW);

        ProcessInformation processInfo;
        fixed (char* commandLinePtr = commandLineBuffer)
        {
            if (!CreateProcessW(
                    applicationPath,
                    commandLinePtr,
                    nint.Zero,
                    nint.Zero,
                    inheritHandles: false,
                    creationFlags: 0u,
                    nint.Zero,
                    string.IsNullOrWhiteSpace(workingDirectory) ? null : workingDirectory,
                    ref startupInfo,
                    out processInfo))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"CreateProcessW failed for '{applicationPath}' (Win32 error {error}).");
            }
        }

        if (processInfo.ThreadHandle != nint.Zero)
        {
            _ = CloseHandle(processInfo.ThreadHandle);
        }

        if (processInfo.ProcessHandle != nint.Zero)
        {
            _ = CloseHandle(processInfo.ProcessHandle);
        }

        return checked((int)processInfo.ProcessId);
    }

    internal static string BuildWindowsCommandLine(string applicationPath, IReadOnlyList<string> arguments)
    {
        var sb = new StringBuilder();
        AppendQuotedWindowsArgument(sb, applicationPath);
        for (int i = 0; i < arguments.Count; i++)
        {
            sb.Append(' ');
            AppendQuotedWindowsArgument(sb, arguments[i]);
        }

        return sb.ToString();
    }

    private static void AppendQuotedWindowsArgument(StringBuilder sb, string argument)
    {
        if (argument.Length == 0)
        {
            sb.Append("\"\"");
            return;
        }

        bool needsQuotes = false;
        for (int i = 0; i < argument.Length; i++)
        {
            char c = argument[i];
            if (char.IsWhiteSpace(c) || c == '"')
            {
                needsQuotes = true;
                break;
            }
        }

        if (!needsQuotes)
        {
            sb.Append(argument);
            return;
        }

        sb.Append('"');
        int pendingBackslashes = 0;
        for (int i = 0; i < argument.Length; i++)
        {
            char c = argument[i];
            if (c == '\\')
            {
                pendingBackslashes++;
            }
            else if (c == '"')
            {
                sb.Append('\\', (pendingBackslashes * 2) + 1);
                sb.Append('"');
                pendingBackslashes = 0;
            }
            else
            {
                if (pendingBackslashes > 0)
                {
                    sb.Append('\\', pendingBackslashes);
                    pendingBackslashes = 0;
                }

                sb.Append(c);
            }
        }

        if (pendingBackslashes > 0)
        {
            sb.Append('\\', pendingBackslashes * 2);
        }

        sb.Append('"');
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct StartupInfoW
    {
        public uint Cb;
        public nint Reserved;
        public nint Desktop;
        public nint Title;
        public uint X;
        public uint Y;
        public uint XSize;
        public uint YSize;
        public uint XCountChars;
        public uint YCountChars;
        public uint FillAttribute;
        public uint Flags;
        public ushort ShowWindow;
        public ushort Reserved2;
        public nint Reserved2Ptr;
        public nint StdInput;
        public nint StdOutput;
        public nint StdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public nint ProcessHandle;
        public nint ThreadHandle;
        public uint ProcessId;
        public uint ThreadId;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "CreateProcessW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool CreateProcessW(
        string? lpApplicationName,
        char* lpCommandLine,
        nint lpProcessAttributes,
        nint lpThreadAttributes,
        [MarshalAs(UnmanagedType.Bool)] bool inheritHandles,
        uint creationFlags,
        nint lpEnvironment,
        string? lpCurrentDirectory,
        ref StartupInfoW lpStartupInfo,
        out ProcessInformation lpProcessInformation);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseHandle(nint handle);

    public static string[] BuildChooseActivationArgs(
        IReadOnlyList<string> fullPaths,
        LifecycleMode? mode,
        FileDeliveryMode? deliveryMode)
    {
        var args = new List<string>(fullPaths.Count + 5) { "--choose" };
        if (mode.HasValue)
        {
            args.Add("--mode");
            args.Add(mode.Value == LifecycleMode.Persistent ? "persistent" : "ephemeral");
        }

        if (deliveryMode.HasValue && deliveryMode.Value != FileDeliveryMode.Auto)
        {
            args.Add("--delivery");
            args.Add(FormatDeliveryModeCliValue(deliveryMode.Value));
        }

        for (int i = 0; i < fullPaths.Count; i++)
        {
            args.Add(fullPaths[i]);
        }

        return [.. args];
    }

    public static string FormatDeliveryModeCliValue(FileDeliveryMode mode) => mode switch
    {
        FileDeliveryMode.Copy => "copy",
        FileDeliveryMode.MapReadOnly => "map-ro",
        FileDeliveryMode.MapReadWrite => "map-rw",
        _ => "auto",
    };

    private static string[] PrepareProcessStartArguments(string[] arguments)
    {
        if (arguments.Length <= 32)
        {
            int totalLength = 0;
            for (int i = 0; i < arguments.Length; i++)
            {
                totalLength += arguments[i].Length + 3;
            }

            if (totalLength <= 24_000)
            {
                return arguments;
            }
        }

        var flagArgs = new List<string>();
        var pathArgs = new List<string>();
        for (int i = 0; i < arguments.Length; i++)
        {
            string arg = arguments[i];
            if (arg.StartsWith("--", StringComparison.Ordinal))
            {
                flagArgs.Add(arg);
                if (arg is "--mode" or "--delivery" or "--attach" && i + 1 < arguments.Length)
                {
                    flagArgs.Add(arguments[++i]);
                }
            }
            else
            {
                pathArgs.Add(arg);
            }
        }

        if (pathArgs.Count == 0)
        {
            return arguments;
        }

        string pathsFile = PathsFileHelper.WritePathsFile(pathArgs);
        flagArgs.Add("--paths-file");
        flagArgs.Add(pathsFile);
        return [.. flagArgs];
    }

    private static async Task<bool> TryForwardToRunningAppAsync(
        string[] arguments,
        RollingDiagnosticLogger? logger,
        CancellationToken cancellationToken)
    {
        string currentUserSid;
        try
        {
            currentUserSid = ProcessTokenHelper.GetCurrentUserSid();
        }
        catch (Win32Exception ex)
        {
            logger?.Warning(CliLogCategory, "Unable to query current user SID for app activation pipe.", ex);
            return false;
        }

        string activationPipeName = $"{SandvisorConstants.AppActivationPipePrefix}{currentUserSid}";
        using var timeoutCts = new CancellationTokenSource(AppActivationConnectTimeoutMs);
        using var linkedCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token);

        await using var pipe = new NamedPipeClientStream(
            ".",
            activationPipeName,
            PipeDirection.InOut,
            PipeOptions.Asynchronous,
            TokenImpersonationLevel.Identification);

        try
        {
            await pipe.ConnectAsync(AppActivationConnectTimeoutMs, linkedCts.Token).ConfigureAwait(false);
            PipeSecurityHelper.VerifyServerPipeOwnedByCurrentUser(pipe, activationPipeName, currentUserSid);
            if (!IsBackgroundActivation(arguments))
            {
                _ = ForegroundWindowHelper.TryAllowSetForegroundWindowForPipeServer(pipe.SafePipeHandle);
            }

            await IpcFraming.SendAsync(
                pipe,
                new AppActivationMessage(arguments),
                SandvisorIpcJsonContext.Default.AppActivationMessage,
                linkedCts.Token).ConfigureAwait(false);
            await pipe.FlushAsync(linkedCts.Token).ConfigureAwait(false);
            pipe.WaitForPipeDrain();
            return true;
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        catch (TimeoutException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
        catch (UnauthorizedAccessException ex)
        {
            logger?.Warning(CliLogCategory, $"Access denied connecting to activation pipe '{activationPipeName}'.", ex);
            return false;
        }
    }

    internal static bool IsBackgroundActivation(IReadOnlyList<string> arguments)
    {
        for (int i = 0; i < arguments.Count; i++)
        {
            if (string.Equals(arguments[i], "--background", StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static string? FindSiblingDesktopAppPath()
    {
        string candidate = Path.Combine(AppContext.BaseDirectory, "Sandvisor.App.exe");
        return File.Exists(candidate) ? candidate : null;
    }
}
