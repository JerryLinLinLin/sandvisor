using System.ComponentModel;
using System.Globalization;
using System.Runtime.InteropServices;
using Sandvisor.Core.Interop;
using Sandvisor.Setup.Engine;

namespace Sandvisor.Setup.Interop;

internal static unsafe partial class Rstrtmgr
{
    public const uint ERROR_SUCCESS = 0;
    public const uint ERROR_MORE_DATA = 234;

    public const int CCH_RM_SESSION_KEY = 32;
    public const int CCH_RM_MAX_APP_NAME = 255;
    public const int CCH_RM_MAX_SVC_NAME = 63;

    public const uint RmUnknownApp = 0;
    public const uint RmMainWindow = 1;
    public const uint RmOtherWindow = 2;
    public const uint RmService = 3;
    public const uint RmExplorer = 4;
    public const uint RmConsole = 5;
    public const uint RmCritical = 1000;

    [StructLayout(LayoutKind.Sequential)]
    public struct RM_UNIQUE_PROCESS
    {
        public uint dwProcessId;
        public Kernel32.FILETIME ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct RM_PROCESS_INFO
    {
        public RM_UNIQUE_PROCESS Process;
        public fixed char strAppName[CCH_RM_MAX_APP_NAME + 1];
        public fixed char strServiceShortName[CCH_RM_MAX_SVC_NAME + 1];
        public uint ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;
        public int bRestartable;
    }

    [LibraryImport("rstrtmgr.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint RmStartSession(
        out uint pSessionHandle,
        uint dwSessionFlags,
        char* strSessionKey);

    [LibraryImport("rstrtmgr.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint RmRegisterResources(
        uint dwSessionHandle,
        uint nFiles,
        char** rgsFileNames,
        uint nApplications,
        RM_UNIQUE_PROCESS* rgApplications,
        uint nServices,
        char** rgsServiceNames);

    [LibraryImport("rstrtmgr.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint RmGetList(
        uint dwSessionHandle,
        out uint pnProcInfoNeeded,
        ref uint pnProcInfo,
        RM_PROCESS_INFO* rgAffectedApps,
        out uint lpdwRebootReasons);

    [LibraryImport("rstrtmgr.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    public static partial uint RmEndSession(uint dwSessionHandle);
}

internal static class ShellExtensionLockReleaser
{
    private enum ProcessInspectionResult
    {
        AlreadyExited,
        VerifiedDllHost,
        OtherProcess,
    }

    private const string DllHostImageName = "dllhost.exe";
    private const uint TerminateWaitTimeoutMilliseconds = 3000;
    private const int MaxGetListAttempts = 4;

    public static unsafe void ReleaseDllHostLocksBestEffort(string shellExtDllPath)
    {
        if (string.IsNullOrWhiteSpace(shellExtDllPath))
        {
            return;
        }

        string fullPath;
        try
        {
            fullPath = Path.GetFullPath(shellExtDllPath.Trim().Trim('"'));
            if (!File.Exists(fullPath))
            {
                return;
            }
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return;
        }

        uint sessionHandle = 0;
        bool sessionStarted = false;

        try
        {
            char* sessionKey = stackalloc char[Rstrtmgr.CCH_RM_SESSION_KEY + 1];
            uint startResult = Rstrtmgr.RmStartSession(out sessionHandle, dwSessionFlags: 0u, sessionKey);
            if (startResult != Rstrtmgr.ERROR_SUCCESS)
            {
                SetupDiagnosticLog.Warning(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Restart Manager RmStartSession failed with error {startResult} while inspecting locks on '{fullPath}'."));
                return;
            }

            sessionStarted = true;

            fixed (char* pathPtr = fullPath)
            {
                char* filePtr = pathPtr;
                uint registerResult = Rstrtmgr.RmRegisterResources(
                    sessionHandle,
                    nFiles: 1u,
                    &filePtr,
                    nApplications: 0u,
                    rgApplications: null,
                    nServices: 0u,
                    rgsServiceNames: null);

                if (registerResult != Rstrtmgr.ERROR_SUCCESS)
                {
                    SetupDiagnosticLog.Warning(string.Create(
                        CultureInfo.InvariantCulture,
                        $"Restart Manager RmRegisterResources failed with error {registerResult} for '{fullPath}'."));
                    return;
                }
            }

            if (!TryQueryAffectedProcesses(
                    sessionHandle,
                    out Rstrtmgr.RM_PROCESS_INFO[] affectedApps,
                    out uint affectedCount))
            {
                return;
            }

            if (affectedCount == 0)
            {
                return;
            }

            var dllHostTargets = new List<Rstrtmgr.RM_UNIQUE_PROCESS>((int)affectedCount);

            fixed (Rstrtmgr.RM_PROCESS_INFO* appsPtr = affectedApps)
            {
                for (uint i = 0; i < affectedCount; i++)
                {
                    Rstrtmgr.RM_PROCESS_INFO* entry = &appsPtr[i];
                    ProcessInspectionResult inspection = InspectLockingProcess(entry, out string? detectedName);
                    if (inspection == ProcessInspectionResult.VerifiedDllHost)
                    {
                        dllHostTargets.Add(entry->Process);
                    }
                    else if (inspection == ProcessInspectionResult.OtherProcess)
                    {
                        SetupDiagnosticLog.Info(string.Create(
                            CultureInfo.InvariantCulture,
                            $"Leaving non-COM-surrogate process PID {entry->Process.dwProcessId} ('{detectedName ?? "unknown"}', type={entry->ApplicationType}) untouched while releasing locks on '{fullPath}'."));
                    }
                }
            }

            if (dllHostTargets.Count == 0)
            {
                return;
            }

            // Never call RmShutdown on a file-registered session: a concurrent non-dllhost process
            // (such as explorer.exe) could map the DLL after RmGetList and get forcibly shut down.
            // TerminateDllHostProcesses re-verifies PID, ProcessStartTime, and image name per target.
            TerminateDllHostProcesses(dllHostTargets, fullPath);
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or Win32Exception or IOException)
        {
            SetupDiagnosticLog.Warning($"Best-effort dllhost.exe lock release failed for '{fullPath}'.", ex);
        }
        finally
        {
            if (sessionStarted)
            {
                _ = Rstrtmgr.RmEndSession(sessionHandle);
            }
        }
    }

    private static unsafe bool TryQueryAffectedProcesses(
        uint sessionHandle,
        out Rstrtmgr.RM_PROCESS_INFO[] affectedApps,
        out uint affectedCount)
    {
        affectedApps = [];
        affectedCount = 0;

        uint procInfoNeeded = 0;
        uint procInfoCount = 0;
        uint listResult = Rstrtmgr.RmGetList(
            sessionHandle,
            out procInfoNeeded,
            ref procInfoCount,
            rgAffectedApps: null,
            out _);

        if (listResult == Rstrtmgr.ERROR_SUCCESS)
        {
            return true;
        }

        if (listResult != Rstrtmgr.ERROR_MORE_DATA || procInfoNeeded == 0)
        {
            SetupDiagnosticLog.Warning(string.Create(
                CultureInfo.InvariantCulture,
                $"Restart Manager RmGetList size query returned error {listResult}."));
            return false;
        }

        for (int attempt = 0; attempt < MaxGetListAttempts; attempt++)
        {
            uint capacity = procInfoNeeded;
            var buffer = new Rstrtmgr.RM_PROCESS_INFO[capacity];
            uint returnedCount = capacity;

            fixed (Rstrtmgr.RM_PROCESS_INFO* bufferPtr = buffer)
            {
                listResult = Rstrtmgr.RmGetList(
                    sessionHandle,
                    out procInfoNeeded,
                    ref returnedCount,
                    bufferPtr,
                    out _);
            }

            if (listResult == Rstrtmgr.ERROR_SUCCESS)
            {
                affectedApps = buffer;
                affectedCount = returnedCount;
                return true;
            }

            if (listResult != Rstrtmgr.ERROR_MORE_DATA || procInfoNeeded == 0)
            {
                SetupDiagnosticLog.Warning(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Restart Manager RmGetList returned error {listResult}."));
                return false;
            }
        }

        return false;
    }

    private static unsafe ProcessInspectionResult InspectLockingProcess(
        Rstrtmgr.RM_PROCESS_INFO* entry,
        out string? detectedName)
    {
        uint pid = entry->Process.dwProcessId;
        string appName = ReadNullTerminatedString(entry->strAppName, Rstrtmgr.CCH_RM_MAX_APP_NAME + 1);
        detectedName = appName;

        if (pid == 0 || pid == (uint)Environment.ProcessId)
        {
            return ProcessInspectionResult.OtherProcess;
        }

        if (entry->ApplicationType is Rstrtmgr.RmExplorer
            or Rstrtmgr.RmCritical
            or Rstrtmgr.RmService)
        {
            return ProcessInspectionResult.OtherProcess;
        }

        nint rawHandle = Kernel32.OpenProcess(Kernel32.PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if (rawHandle == nint.Zero)
        {
            int openError = Marshal.GetLastPInvokeError();
            return openError == Kernel32.ERROR_INVALID_PARAMETER
                ? ProcessInspectionResult.AlreadyExited
                : ProcessInspectionResult.OtherProcess;
        }

        using var processHandle = new SafeKernelHandle(rawHandle, ownsHandle: true);

        if (Kernel32.GetProcessTimes(
                processHandle.DangerousGetHandle(),
                out Kernel32.FILETIME creationTime,
                out _,
                out _,
                out _) == 0)
        {
            return ProcessInspectionResult.OtherProcess;
        }

        if (!AreFileTimesEqual(creationTime, entry->Process.ProcessStartTime))
        {
            return ProcessInspectionResult.AlreadyExited;
        }

        string? imagePath = TryQueryProcessImagePath(processHandle.DangerousGetHandle());
        if (!string.IsNullOrEmpty(imagePath))
        {
            string imageFileName = Path.GetFileName(imagePath);
            detectedName = imageFileName;
            return string.Equals(imageFileName, DllHostImageName, StringComparison.OrdinalIgnoreCase)
                ? ProcessInspectionResult.VerifiedDllHost
                : ProcessInspectionResult.OtherProcess;
        }

        return string.Equals(appName, DllHostImageName, StringComparison.OrdinalIgnoreCase)
            ? ProcessInspectionResult.VerifiedDllHost
            : ProcessInspectionResult.OtherProcess;
    }

    private static void TerminateDllHostProcesses(
        List<Rstrtmgr.RM_UNIQUE_PROCESS> targets,
        string fullPath)
    {
        const uint AccessMask = Kernel32.PROCESS_TERMINATE
            | Kernel32.SYNCHRONIZE
            | Kernel32.PROCESS_QUERY_LIMITED_INFORMATION;

        int terminatedCount = 0;

        for (int i = 0; i < targets.Count; i++)
        {
            Rstrtmgr.RM_UNIQUE_PROCESS target = targets[i];
            nint rawHandle = Kernel32.OpenProcess(AccessMask, 0, target.dwProcessId);
            if (rawHandle == nint.Zero)
            {
                continue;
            }

            using var processHandle = new SafeKernelHandle(rawHandle, ownsHandle: true);
            nint handle = processHandle.DangerousGetHandle();

            if (Kernel32.GetProcessTimes(
                    handle,
                    out Kernel32.FILETIME creationTime,
                    out _,
                    out _,
                    out _) == 0
                || !AreFileTimesEqual(creationTime, target.ProcessStartTime))
            {
                continue;
            }

            string? imagePath = TryQueryProcessImagePath(handle);
            if (string.IsNullOrEmpty(imagePath)
                || !string.Equals(Path.GetFileName(imagePath), DllHostImageName, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            if (Kernel32.TerminateProcess(handle, uExitCode: 1u) != 0)
            {
                terminatedCount++;
                _ = Kernel32.WaitForSingleObject(handle, TerminateWaitTimeoutMilliseconds);
            }
        }

        if (terminatedCount > 0)
        {
            SetupDiagnosticLog.Info(string.Create(
                CultureInfo.InvariantCulture,
                $"Terminated {terminatedCount} dllhost.exe COM surrogate process(es) to unlock '{fullPath}'."));
        }
    }

    private static unsafe string? TryQueryProcessImagePath(nint processHandle)
    {
        int capacity = 512;
        while (capacity <= 32_768)
        {
            char[] buffer = new char[capacity];
            uint length = (uint)buffer.Length;
            fixed (char* bufferPtr = buffer)
            {
                if (Kernel32.QueryFullProcessImageNameW(processHandle, 0u, bufferPtr, ref length) != 0)
                {
                    return length > 0 ? new string(buffer, 0, (int)length) : null;
                }
            }

            if (Marshal.GetLastPInvokeError() != Kernel32.ERROR_INSUFFICIENT_BUFFER)
            {
                return null;
            }

            capacity *= 2;
        }

        return null;
    }

    private static unsafe string ReadNullTerminatedString(char* buffer, int maxLength)
    {
        int length = 0;
        while (length < maxLength && buffer[length] != '\0')
        {
            length++;
        }

        return length == 0 ? string.Empty : new string(buffer, 0, length);
    }

    private static bool AreFileTimesEqual(Kernel32.FILETIME left, Kernel32.FILETIME right)
    {
        return left.dwLowDateTime == right.dwLowDateTime
            && left.dwHighDateTime == right.dwHighDateTime;
    }
}
