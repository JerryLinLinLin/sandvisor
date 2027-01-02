using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup.Engine;

internal static class ServiceControlManager
{
    public const string SandvisorServiceName = "SandvisorService";
    public const string SandvisorServiceDisplayName = "Sandvisor Virtualization Control Service";
    public const string SandvisorServiceDescription =
        "Manages lightweight Hyper-V sandboxes, VHDX storage, HCN networking, and RAIL application streaming for Sandvisor.";

    private const uint FailureResetPeriodSeconds = 86400;
    private const uint RestartDelayFirstMs = 2000;
    private const uint RestartDelaySecondMs = 5000;
    private const uint RestartDelayThirdMs = 10000;

    /// <summary>
    /// How long the service gets to stop. It has to be longer than the service itself allows for its clean-up, which
    /// includes shutting down Windows in the persistent sandboxes.
    /// </summary>
    public static readonly TimeSpan ServiceStopTimeout = TimeSpan.FromSeconds(45);

    private static readonly TimeSpan s_processExitMinTimeout = TimeSpan.FromSeconds(5);

    public static bool ServiceExists(string serviceName = SandvisorServiceName)
    {
        nint scmRaw = Advapi32.OpenSCManagerW(null, null, Advapi32.SC_MANAGER_CONNECT);
        if (scmRaw == nint.Zero)
        {
            return false;
        }

        using var scmHandle = new SafeServiceHandle(scmRaw);
        nint serviceRaw = Advapi32.OpenServiceW(scmHandle.DangerousGetHandle(), serviceName, Advapi32.SERVICE_QUERY_STATUS);
        if (serviceRaw == nint.Zero)
        {
            return false;
        }

        using var serviceHandle = new SafeServiceHandle(serviceRaw);
        return true;
    }

    public static bool IsServiceRunning(string serviceName = SandvisorServiceName)
    {
        using SafeServiceHandle? scmHandle = TryOpenReadOnlyScManager();
        return scmHandle is not null
            && TryQueryServiceStatus(scmHandle.DangerousGetHandle(), serviceName, out uint state)
            && state == Advapi32.SERVICE_RUNNING;
    }

    public static bool IsServiceActive(string serviceName = SandvisorServiceName)
    {
        using SafeServiceHandle? scmHandle = TryOpenReadOnlyScManager();
        return scmHandle is not null
            && TryQueryServiceStatus(scmHandle.DangerousGetHandle(), serviceName, out uint state)
            && state is Advapi32.SERVICE_RUNNING or Advapi32.SERVICE_START_PENDING or Advapi32.SERVICE_STOP_PENDING;
    }

    public static SafeServiceHandle? TryOpenReadOnlyScManager()
    {
        nint scmRaw = Advapi32.OpenSCManagerW(null, null, Advapi32.SC_MANAGER_CONNECT);
        return scmRaw == nint.Zero ? null : new SafeServiceHandle(scmRaw);
    }

    public static bool TryQueryServiceStatus(nint scmHandle, string serviceName, out uint currentState)
    {
        currentState = 0;
        if (scmHandle == nint.Zero)
        {
            return false;
        }

        nint serviceRaw = Advapi32.OpenServiceW(scmHandle, serviceName, Advapi32.SERVICE_QUERY_STATUS);
        if (serviceRaw == nint.Zero)
        {
            return false;
        }

        using var serviceHandle = new SafeServiceHandle(serviceRaw);
        if (!TryQueryStatus(serviceHandle.DangerousGetHandle(), out Advapi32.SERVICE_STATUS_PROCESS status))
        {
            return false;
        }

        currentState = status.dwCurrentState;
        return true;
    }

    public static bool TryQueryServiceStartType(nint scmHandle, string serviceName, out uint startType)
    {
        startType = 0;
        if (scmHandle == nint.Zero)
        {
            return false;
        }

        nint serviceRaw = Advapi32.OpenServiceW(scmHandle, serviceName, Advapi32.SERVICE_QUERY_CONFIG);
        if (serviceRaw == nint.Zero)
        {
            return false;
        }

        using var serviceHandle = new SafeServiceHandle(serviceRaw);
        return TryQueryServiceConfig(serviceHandle.DangerousGetHandle(), out startType, out _);
    }

    public static bool TryQueryExistingServiceConfig(
        out uint startType,
        out string? binaryPathName,
        string serviceName = SandvisorServiceName)
    {
        startType = 0;
        binaryPathName = null;

        using SafeServiceHandle? scmHandle = TryOpenReadOnlyScManager();
        if (scmHandle is null)
        {
            return false;
        }

        nint serviceRaw = Advapi32.OpenServiceW(
            scmHandle.DangerousGetHandle(),
            serviceName,
            Advapi32.SERVICE_QUERY_CONFIG);
        if (serviceRaw == nint.Zero)
        {
            return false;
        }

        using var serviceHandle = new SafeServiceHandle(serviceRaw);
        return TryQueryServiceConfig(serviceHandle.DangerousGetHandle(), out startType, out binaryPathName);
    }

    internal static string ExtractServiceArguments(string? existingBinaryPathName)
    {
        if (string.IsNullOrWhiteSpace(existingBinaryPathName))
        {
            return string.Empty;
        }

        ReadOnlySpan<char> trimmed = existingBinaryPathName.AsSpan().Trim();
        if (trimmed.IsEmpty)
        {
            return string.Empty;
        }

        if (trimmed[0] == '"')
        {
            int closingQuote = trimmed[1..].IndexOf('"');
            if (closingQuote < 0)
            {
                return string.Empty;
            }

            return trimmed[(closingQuote + 2)..].Trim().ToString();
        }

        // Unquoted SCM paths may include spaces (e.g., C:\Program Files\...\Sandvisor.Service.exe --arg).
        // Match the executable boundary before any trailing arguments.
        int searchStart = 0;
        while (searchStart < trimmed.Length)
        {
            int exeIndex = trimmed[searchStart..].IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
            if (exeIndex < 0)
            {
                break;
            }

            int afterExe = searchStart + exeIndex + 4;
            if (afterExe == trimmed.Length)
            {
                return string.Empty;
            }

            if (char.IsWhiteSpace(trimmed[afterExe]))
            {
                return trimmed[afterExe..].Trim().ToString();
            }

            searchStart = afterExe;
        }

        int firstSpace = trimmed.IndexOf(' ');
        return firstSpace < 0 ? string.Empty : trimmed[(firstSpace + 1)..].Trim().ToString();
    }

    public static async Task InstallOrUpdateServiceAsync(
        string binaryPath,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(binaryPath);

        string fullBinaryPath = Path.GetFullPath(binaryPath);
        string quotedBinaryPath = $"\"{fullBinaryPath}\"";

        using SafeServiceHandle scmHandle = OpenScManager(Advapi32.SC_MANAGER_ALL_ACCESS);

        using SafeServiceHandle serviceHandle = await CreateOrOpenServiceAsync(
            scmHandle.DangerousGetHandle(),
            quotedBinaryPath,
            cancellationToken).ConfigureAwait(false);

        ConfigureDescription(serviceHandle.DangerousGetHandle(), SandvisorServiceDescription);
        ConfigureFailureActions(serviceHandle.DangerousGetHandle());
        ConfigurePreshutdownTimeout(serviceHandle.DangerousGetHandle());
    }

    public static async Task StartServiceAsync(
        TimeSpan timeout,
        string serviceName = SandvisorServiceName,
        CancellationToken cancellationToken = default)
    {
        using SafeServiceHandle scmHandle = OpenScManager(Advapi32.SC_MANAGER_CONNECT);
        nint serviceRaw = Advapi32.OpenServiceW(
            scmHandle.DangerousGetHandle(),
            serviceName,
            Advapi32.SERVICE_START | Advapi32.SERVICE_QUERY_STATUS);

        if (serviceRaw == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"Failed to open Windows service '{serviceName}' to start (Win32 error {error}).");
        }

        using var serviceHandle = new SafeServiceHandle(serviceRaw);

        if (TryQueryStatus(serviceHandle.DangerousGetHandle(), out Advapi32.SERVICE_STATUS_PROCESS initialStatus)
            && initialStatus.dwCurrentState == Advapi32.SERVICE_RUNNING)
        {
            return;
        }

        if (Advapi32.StartServiceW(serviceHandle.DangerousGetHandle(), 0, nint.Zero) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error != Advapi32.ERROR_SERVICE_ALREADY_RUNNING)
            {
                throw new Win32Exception(error, $"Failed to start Windows service '{serviceName}' (Win32 error {error}).");
            }
        }

        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < timeout)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!TryQueryStatus(serviceHandle.DangerousGetHandle(), out Advapi32.SERVICE_STATUS_PROCESS status))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(error, $"Failed to query status for Windows service '{serviceName}' (Win32 error {error}).");
            }

            if (status.dwCurrentState == Advapi32.SERVICE_RUNNING)
            {
                return;
            }

            if (status.dwCurrentState == Advapi32.SERVICE_STOPPED)
            {
                throw new InvalidOperationException(
                    $"Windows service '{serviceName}' stopped unexpectedly during startup "
                    + $"(Win32ExitCode={status.dwWin32ExitCode}, ServiceExitCode={status.dwServiceSpecificExitCode}).");
            }

            await Task.Delay(250, cancellationToken).ConfigureAwait(false);
        }

        throw new TimeoutException(
            $"Timed out waiting {(int)timeout.TotalSeconds}s for Windows service '{serviceName}' to reach SERVICE_RUNNING.");
    }

    public static async Task StopServiceAsync(
        TimeSpan timeout,
        string serviceName = SandvisorServiceName,
        CancellationToken cancellationToken = default)
    {
        using SafeServiceHandle scmHandle = OpenScManager(Advapi32.SC_MANAGER_CONNECT);
        nint serviceRaw = Advapi32.OpenServiceW(
            scmHandle.DangerousGetHandle(),
            serviceName,
            Advapi32.SERVICE_STOP | Advapi32.SERVICE_QUERY_STATUS);

        if (serviceRaw == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error == Advapi32.ERROR_SERVICE_DOES_NOT_EXIST)
            {
                return;
            }

            throw new Win32Exception(error, $"Failed to open Windows service '{serviceName}' to stop (Win32 error {error}).");
        }

        using var serviceHandle = new SafeServiceHandle(serviceRaw);

        if (!TryQueryStatus(serviceHandle.DangerousGetHandle(), out Advapi32.SERVICE_STATUS_PROCESS status))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"Failed to query status for Windows service '{serviceName}' (Win32 error {error}).");
        }

        if (status.dwCurrentState == Advapi32.SERVICE_STOPPED)
        {
            return;
        }

        uint processId = status.dwProcessId;
        using SafeProcessHandle? process = TryOpenProcess(processId);
        if (status.dwCurrentState != Advapi32.SERVICE_STOP_PENDING)
        {
            if (Advapi32.ControlService(serviceHandle.DangerousGetHandle(), Advapi32.SERVICE_CONTROL_STOP, out _) == 0)
            {
                // A service that has just stopped by itself can still have its process, which the code below waits for.
                int error = Marshal.GetLastPInvokeError();
                if (error != Advapi32.ERROR_SERVICE_NOT_ACTIVE)
                {
                    throw new Win32Exception(error, $"Failed to send stop control to Windows service '{serviceName}' (Win32 error {error}).");
                }
            }
        }

        var stopwatch = Stopwatch.StartNew();
        while (stopwatch.Elapsed < timeout)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (!TryQueryStatus(serviceHandle.DangerousGetHandle(), out status))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(error, $"Failed to query stop progress for Windows service '{serviceName}' (Win32 error {error}).");
            }

            if (status.dwCurrentState == Advapi32.SERVICE_STOPPED)
            {
                if (process is not null)
                {
                    await EnsureProcessExitedAsync(process, processId, timeout - stopwatch.Elapsed, cancellationToken)
                        .ConfigureAwait(false);
                }

                return;
            }

            await Task.Delay(250, cancellationToken).ConfigureAwait(false);
        }

        // Last resort: terminate hung service process if SCM stop timed out
        if (status.dwProcessId > 0)
        {
            TryTerminateProcess((int)status.dwProcessId);
            var killWatch = Stopwatch.StartNew();
            while (killWatch.Elapsed < TimeSpan.FromSeconds(5))
            {
                if (TryQueryStatus(serviceHandle.DangerousGetHandle(), out Advapi32.SERVICE_STATUS_PROCESS afterKill)
                    && afterKill.dwCurrentState == Advapi32.SERVICE_STOPPED)
                {
                    return;
                }

                await Task.Delay(200, cancellationToken).ConfigureAwait(false);
            }
        }

        throw new TimeoutException(
            $"Timed out waiting {(int)timeout.TotalSeconds}s for Windows service '{serviceName}' to stop.");
    }

    public static async Task DeleteServiceAsync(
        TimeSpan stopTimeout,
        string serviceName = SandvisorServiceName,
        CancellationToken cancellationToken = default)
    {
        await StopServiceAsync(stopTimeout, serviceName, cancellationToken).ConfigureAwait(false);

        using SafeServiceHandle scmHandle = OpenScManager(Advapi32.SC_MANAGER_CONNECT);
        nint serviceRaw = Advapi32.OpenServiceW(
            scmHandle.DangerousGetHandle(),
            serviceName,
            Advapi32.DELETE | Advapi32.SERVICE_QUERY_STATUS);

        if (serviceRaw == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error == Advapi32.ERROR_SERVICE_DOES_NOT_EXIST)
            {
                return;
            }

            throw new Win32Exception(error, $"Failed to open Windows service '{serviceName}' for deletion (Win32 error {error}).");
        }

        using var serviceHandle = new SafeServiceHandle(serviceRaw);
        if (Advapi32.DeleteService(serviceHandle.DangerousGetHandle()) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error != Advapi32.ERROR_SERVICE_MARKED_FOR_DELETE)
            {
                throw new Win32Exception(error, $"Failed to delete Windows service '{serviceName}' (Win32 error {error}).");
            }
        }
    }

    private static SafeServiceHandle OpenScManager(uint desiredAccess)
    {
        nint scmRaw = Advapi32.OpenSCManagerW(null, null, desiredAccess);
        if (scmRaw == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"Failed to open Windows Service Control Manager (Win32 error {error}).");
        }

        return new SafeServiceHandle(scmRaw);
    }

    private static async Task<SafeServiceHandle> CreateOrOpenServiceAsync(
        nint scmHandle,
        string quotedBinaryPath,
        CancellationToken cancellationToken)
    {
        uint targetStartType = Advapi32.SERVICE_AUTO_START;
        string effectiveBinaryPath = quotedBinaryPath;

        nint existingRaw = Advapi32.OpenServiceW(scmHandle, SandvisorServiceName, Advapi32.SERVICE_ALL_ACCESS);
        if (existingRaw != nint.Zero)
        {
            var existingHandle = new SafeServiceHandle(existingRaw);
            if (TryQueryServiceConfig(
                    existingHandle.DangerousGetHandle(),
                    out uint existingStartType,
                    out string? existingBinaryPathName))
            {
                if (existingStartType != Advapi32.SERVICE_DISABLED)
                {
                    targetStartType = existingStartType;
                }

                string preservedArgs = ExtractServiceArguments(existingBinaryPathName);
                if (!string.IsNullOrEmpty(preservedArgs))
                {
                    effectiveBinaryPath = $"{quotedBinaryPath} {preservedArgs}";
                }
            }

            if (Advapi32.ChangeServiceConfigW(
                existingHandle.DangerousGetHandle(),
                Advapi32.SERVICE_WIN32_OWN_PROCESS,
                targetStartType,
                Advapi32.SERVICE_ERROR_NORMAL,
                effectiveBinaryPath,
                null,
                nint.Zero,
                null,
                null,
                null,
                SandvisorServiceDisplayName) == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                existingHandle.Dispose();
                if (error != Advapi32.ERROR_SERVICE_MARKED_FOR_DELETE)
                {
                    throw new Win32Exception(error, $"Failed to update Windows service '{SandvisorServiceName}' (Win32 error {error}).");
                }
            }
            else
            {
                return existingHandle;
            }
        }

        // Wait briefly if a previous uninstall recently marked the service for deletion
        var stopwatch = Stopwatch.StartNew();
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            nint createdRaw = Advapi32.CreateServiceW(
                scmHandle,
                SandvisorServiceName,
                SandvisorServiceDisplayName,
                Advapi32.SERVICE_ALL_ACCESS,
                Advapi32.SERVICE_WIN32_OWN_PROCESS,
                targetStartType,
                Advapi32.SERVICE_ERROR_NORMAL,
                effectiveBinaryPath,
                null,
                nint.Zero,
                null,
                null,
                null);

            if (createdRaw != nint.Zero)
            {
                return new SafeServiceHandle(createdRaw);
            }

            int error = Marshal.GetLastPInvokeError();
            if (error == Advapi32.ERROR_SERVICE_MARKED_FOR_DELETE && stopwatch.Elapsed < TimeSpan.FromSeconds(5))
            {
                await Task.Delay(250, cancellationToken).ConfigureAwait(false);
                continue;
            }

            if (error == Advapi32.ERROR_SERVICE_EXISTS)
            {
                nint retryOpen = Advapi32.OpenServiceW(scmHandle, SandvisorServiceName, Advapi32.SERVICE_ALL_ACCESS);
                if (retryOpen != nint.Zero)
                {
                    return new SafeServiceHandle(retryOpen);
                }
            }

            throw new Win32Exception(error, $"Failed to register Windows service '{SandvisorServiceName}' (Win32 error {error}).");
        }
    }

    private static unsafe void ConfigureDescription(nint serviceHandle, string description)
    {
        fixed (char* descriptionPtr = description)
        {
            var info = new Advapi32.SERVICE_DESCRIPTIONW
            {
                lpDescription = descriptionPtr,
            };

            if (Advapi32.ChangeServiceConfig2W(serviceHandle, Advapi32.SERVICE_CONFIG_DESCRIPTION, (nint)(&info)) == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(error, $"Failed to set Windows service description (Win32 error {error}).");
            }
        }
    }

    private static unsafe void ConfigureFailureActions(nint serviceHandle)
    {
        Advapi32.SC_ACTION* actions = stackalloc Advapi32.SC_ACTION[3];
        actions[0] = new Advapi32.SC_ACTION { Type = Advapi32.SC_ACTION_RESTART, Delay = RestartDelayFirstMs };
        actions[1] = new Advapi32.SC_ACTION { Type = Advapi32.SC_ACTION_RESTART, Delay = RestartDelaySecondMs };
        actions[2] = new Advapi32.SC_ACTION { Type = Advapi32.SC_ACTION_RESTART, Delay = RestartDelayThirdMs };

        var failureActions = new Advapi32.SERVICE_FAILURE_ACTIONSW
        {
            dwResetPeriod = FailureResetPeriodSeconds,
            lpRebootMsg = null,
            lpCommand = null,
            cActions = 3,
            lpsaActions = actions,
        };

        if (Advapi32.ChangeServiceConfig2W(
            serviceHandle,
            Advapi32.SERVICE_CONFIG_FAILURE_ACTIONS,
            (nint)(&failureActions)) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"Failed to configure Windows service recovery actions (Win32 error {error}).");
        }

        var flag = new Advapi32.SERVICE_FAILURE_ACTIONS_FLAG
        {
            fFailureActionsOnNonCrashFailures = 1,
        };

        _ = Advapi32.ChangeServiceConfig2W(
            serviceHandle,
            Advapi32.SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            (nint)(&flag));
    }

    private static unsafe void ConfigurePreshutdownTimeout(nint serviceHandle)
    {
        var info = new Advapi32.SERVICE_PRESHUTDOWN_INFO
        {
            dwPreshutdownTimeout = (uint)ServiceStopTimeout.TotalMilliseconds,
        };

        if (Advapi32.ChangeServiceConfig2W(
            serviceHandle,
            Advapi32.SERVICE_CONFIG_PRESHUTDOWN_INFO,
            (nint)(&info)) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            SetupDiagnosticLog.Warning(
                $"Could not set how long Windows waits for the service when the PC shuts down (Win32 error {error}).");
        }
    }

    private static unsafe bool TryQueryServiceConfig(
        nint serviceHandle,
        out uint startType,
        out string? binaryPathName)
    {
        startType = 0;
        binaryPathName = null;

        const int StackUlongCount = 128;
        const uint StackBufferBytes = StackUlongCount * sizeof(ulong);
        const uint MaxConfigBufferBytes = 65536;

        ulong* stackBuffer = stackalloc ulong[StackUlongCount];
        if (Advapi32.QueryServiceConfigW(
                serviceHandle,
                (byte*)stackBuffer,
                StackBufferBytes,
                out uint bytesNeeded) != 0)
        {
            Advapi32.QUERY_SERVICE_CONFIGW* configPtr = (Advapi32.QUERY_SERVICE_CONFIGW*)stackBuffer;
            startType = configPtr->dwStartType;
            binaryPathName = configPtr->lpBinaryPathName != nint.Zero
                ? Marshal.PtrToStringUni(configPtr->lpBinaryPathName)
                : null;
            return true;
        }

        int error = Marshal.GetLastPInvokeError();
        if (error != Advapi32.ERROR_INSUFFICIENT_BUFFER
            || bytesNeeded < (uint)sizeof(Advapi32.QUERY_SERVICE_CONFIGW)
            || bytesNeeded > MaxConfigBufferBytes)
        {
            return false;
        }

        byte[] heapBuffer = new byte[bytesNeeded];
        fixed (byte* heapPtr = heapBuffer)
        {
            if (Advapi32.QueryServiceConfigW(
                    serviceHandle,
                    heapPtr,
                    (uint)heapBuffer.Length,
                    out _) == 0)
            {
                return false;
            }

            Advapi32.QUERY_SERVICE_CONFIGW config = Unsafe.ReadUnaligned<Advapi32.QUERY_SERVICE_CONFIGW>(heapPtr);
            startType = config.dwStartType;
            binaryPathName = config.lpBinaryPathName != nint.Zero
                ? Marshal.PtrToStringUni(config.lpBinaryPathName)
                : null;
            return true;
        }
    }

    private static unsafe bool TryQueryStatus(nint serviceHandle, out Advapi32.SERVICE_STATUS_PROCESS status)
    {
        return Advapi32.QueryServiceStatusEx(
            serviceHandle,
            Advapi32.SC_STATUS_PROCESS_INFO,
            out status,
            (uint)sizeof(Advapi32.SERVICE_STATUS_PROCESS),
            out _) != 0;
    }

    private static SafeProcessHandle? TryOpenProcess(uint processId)
    {
        if (processId == 0)
        {
            return null;
        }

        nint rawHandle = Kernel32.OpenProcess(Kernel32.SYNCHRONIZE, 0, processId);
        if (rawHandle == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            SetupDiagnosticLog.Warning($"Could not open service process {processId} to wait for its end (Win32 error {error}).");
            return null;
        }

        return new SafeProcessHandle(rawHandle, ownsHandle: true);
    }

    /// <summary>
    /// Waits for a service process to end, and ends it when it takes too long. It can go on after it has reported that
    /// the service stopped. It then locks its files, and works on the same sandboxes as the next service.
    /// </summary>
    internal static async Task EnsureProcessExitedAsync(
        SafeProcessHandle process,
        uint processId,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        TimeSpan exitTimeout = timeout > s_processExitMinTimeout ? timeout : s_processExitMinTimeout;
        if (await WaitForProcessExitAsync(process, exitTimeout, cancellationToken).ConfigureAwait(false))
        {
            return;
        }

        // The open handle keeps Windows from giving the process ID to another process.
        SetupDiagnosticLog.Warning($"Service process {processId} did not end after the service stopped. Ending it.");
        TryTerminateProcess((int)processId);
        if (!await WaitForProcessExitAsync(process, s_processExitMinTimeout, cancellationToken).ConfigureAwait(false))
        {
            // A process that was ended and still exists hangs inside Windows. It runs none of its own code any more.
            SetupDiagnosticLog.Warning($"Windows has not released service process {processId} yet.");
        }
    }

    private static async Task<bool> WaitForProcessExitAsync(
        SafeProcessHandle process,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        while (Kernel32.WaitForSingleObject(process.DangerousGetHandle(), 0) != Kernel32.WAIT_OBJECT_0)
        {
            if (stopwatch.Elapsed >= timeout)
            {
                return false;
            }

            await Task.Delay(100, cancellationToken).ConfigureAwait(false);
        }

        return true;
    }

    private static void TryTerminateProcess(int processId)
    {
        try
        {
            using Process process = Process.GetProcessById(processId);
            if (!process.HasExited)
            {
                process.Kill(entireProcessTree: true);
            }
        }
        catch (ArgumentException)
        {
            // Process already exited.
        }
        catch (InvalidOperationException)
        {
            // Process already exited.
        }
        catch (Win32Exception)
        {
            // Process handle inaccessible or terminating.
        }
    }
}
