using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Interop;

/// <summary>
/// Safe handle wrapper for Windows Service Control Manager (<c>SC_HANDLE</c>) objects.
/// </summary>
public sealed class SafeScmHandle : SafeHandleZeroOrMinusOneIsInvalid
{
    public SafeScmHandle()
        : base(ownsHandle: true)
    {
    }

    public SafeScmHandle(nint existingHandle)
        : base(ownsHandle: true)
    {
        SetHandle(existingHandle);
    }

    protected override bool ReleaseHandle()
    {
        return Advapi32ServiceConfig.CloseServiceHandleNative(handle) != 0;
    }
}

/// <summary>
/// Source-generated AOT-safe Win32 interop for querying and reconfiguring Windows services
/// via Service Control Manager and initiating planned graceful system restarts with explicit
/// <c>SeShutdownPrivilege</c> acquisition.
/// </summary>
public static partial class Advapi32ServiceConfig
{
    public const uint ServiceAutoStart = 0x00000002u;
    public const uint ServiceDemandStart = 0x00000003u;
    public const uint ServiceDisabled = 0x00000004u;
    public const uint ServiceNoChange = 0xFFFFFFFFu;

    public const uint ServiceStopped = 0x00000001u;
    public const uint ServiceStartPending = 0x00000002u;
    public const uint ServiceStopPending = 0x00000003u;
    public const uint ServiceRunning = 0x00000004u;

    public const int ErrorNotAllAssigned = 1300;

    private const uint ScManagerConnect = 0x0001u;
    private const uint ServiceQueryConfig = 0x0001u;
    private const uint ServiceChangeConfig = 0x0002u;
    private const uint ServiceQueryStatus = 0x0004u;
    private const uint ServiceStart = 0x0010u;
    private const int ScStatusProcessInfo = 0;
    private const int ErrorInsufficientBuffer = 122;
    private const int ErrorServiceAlreadyRunning = 1056;

    private const uint TokenQuery = 0x0008u;
    private const uint TokenAdjustPrivileges = 0x0020u;
    private const uint SePrivilegeDisabled = 0x00000000u;
    private const uint SePrivilegeEnabled = 0x00000002u;
    private const string SeShutdownPrivilegeName = "SeShutdownPrivilege";

    private const uint ShtdnReasonMajorOperatingSystem = 0x00020000u;
    private const uint ShtdnReasonMinorReconfig = 0x00000004u;
    private const uint ShtdnReasonFlagPlanned = 0x80000000u;

    [StructLayout(LayoutKind.Sequential)]
    private struct ServiceStatusProcess
    {
        public uint ServiceType;
        public uint CurrentState;
        public uint ControlsAccepted;
        public uint Win32ExitCode;
        public uint ServiceSpecificExitCode;
        public uint CheckPoint;
        public uint WaitHint;
        public uint ProcessId;
        public uint ServiceFlags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct QueryServiceConfigWStruct
    {
        public uint ServiceType;
        public uint StartType;
        public uint ErrorControl;
        public nint BinaryPathName;
        public nint LoadOrderGroup;
        public uint TagId;
        public nint Dependencies;
        public nint ServiceStartName;
        public nint DisplayName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LuidAndAttributes
    {
        public Luid Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public LuidAndAttributes Privilege;
    }

    public static SafeScmHandle? TryOpenReadOnlyScManager()
    {
        nint rawScm = OpenSCManagerW(null, null, ScManagerConnect);
        return rawScm == nint.Zero ? null : new SafeScmHandle(rawScm);
    }

    public static bool TryQueryServiceStatus(string serviceName, out uint currentState)
    {
        using SafeScmHandle? scmHandle = TryOpenReadOnlyScManager();
        if (scmHandle is null)
        {
            currentState = 0;
            return false;
        }

        return TryQueryServiceStatus(scmHandle.DangerousGetHandle(), serviceName, out currentState);
    }

    public static unsafe bool TryQueryServiceStatus(nint scmHandle, string serviceName, out uint currentState)
    {
        currentState = 0;
        if (scmHandle == nint.Zero || string.IsNullOrWhiteSpace(serviceName))
        {
            return false;
        }

        nint serviceRaw = OpenServiceW(scmHandle, serviceName, ServiceQueryStatus);
        if (serviceRaw == nint.Zero)
        {
            return false;
        }

        using var serviceHandle = new SafeScmHandle(serviceRaw);
        ServiceStatusProcess status = default;
        if (QueryServiceStatusEx(
                serviceHandle.DangerousGetHandle(),
                ScStatusProcessInfo,
                &status,
                (uint)sizeof(ServiceStatusProcess),
                out _) == 0)
        {
            return false;
        }

        currentState = status.CurrentState;
        return true;
    }

    public static bool TryQueryServiceStartType(string serviceName, out uint startType)
    {
        using SafeScmHandle? scmHandle = TryOpenReadOnlyScManager();
        if (scmHandle is null)
        {
            startType = 0;
            return false;
        }

        return TryQueryServiceStartType(scmHandle.DangerousGetHandle(), serviceName, out startType);
    }

    public static unsafe bool TryQueryServiceStartType(nint scmHandle, string serviceName, out uint startType)
    {
        startType = 0;
        if (scmHandle == nint.Zero || string.IsNullOrWhiteSpace(serviceName))
        {
            return false;
        }

        nint serviceRaw = OpenServiceW(scmHandle, serviceName, ServiceQueryConfig);
        if (serviceRaw == nint.Zero)
        {
            return false;
        }

        using var serviceHandle = new SafeScmHandle(serviceRaw);
        const int StackUlongCount = 128;
        const uint StackBufferBytes = StackUlongCount * sizeof(ulong);
        const uint MaxConfigBufferBytes = 65536;

        ulong* stackBuffer = stackalloc ulong[StackUlongCount];
        if (QueryServiceConfigW(
                serviceHandle.DangerousGetHandle(),
                (byte*)stackBuffer,
                StackBufferBytes,
                out uint bytesNeeded) != 0)
        {
            QueryServiceConfigWStruct* configPtr = (QueryServiceConfigWStruct*)stackBuffer;
            startType = configPtr->StartType;
            return true;
        }

        int error = Marshal.GetLastPInvokeError();
        if (error != ErrorInsufficientBuffer
            || bytesNeeded < (uint)sizeof(QueryServiceConfigWStruct)
            || bytesNeeded > MaxConfigBufferBytes)
        {
            return false;
        }

        byte[] heapBuffer = new byte[bytesNeeded];
        fixed (byte* heapPtr = heapBuffer)
        {
            if (QueryServiceConfigW(
                    serviceHandle.DangerousGetHandle(),
                    heapPtr,
                    (uint)heapBuffer.Length,
                    out _) == 0)
            {
                return false;
            }

            QueryServiceConfigWStruct config = Unsafe.ReadUnaligned<QueryServiceConfigWStruct>(heapPtr);
            startType = config.StartType;
            return true;
        }
    }

    public static void SetServiceStartType(string serviceName, uint startType)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(serviceName);

        nint scmRaw = OpenSCManagerW(null, null, ScManagerConnect);
        if (scmRaw == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"Failed to open Windows Service Control Manager (Win32 error {error}).");
        }

        using var scmHandle = new SafeScmHandle(scmRaw);
        nint serviceRaw = OpenServiceW(
            scmHandle.DangerousGetHandle(),
            serviceName,
            ServiceChangeConfig | ServiceQueryConfig);
        if (serviceRaw == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"Failed to open Windows service '{serviceName}' (Win32 error {error}).");
        }

        using var serviceHandle = new SafeScmHandle(serviceRaw);
        if (ChangeServiceConfigW(
                serviceHandle.DangerousGetHandle(),
                ServiceNoChange,
                startType,
                ServiceNoChange,
                lpBinaryPathName: null,
                lpLoadOrderGroup: null,
                lpdwTagId: nint.Zero,
                lpDependencies: null,
                lpServiceStartName: null,
                lpPassword: null,
                lpDisplayName: null) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"Failed to update startup type for Windows service '{serviceName}' (Win32 error {error}).");
        }
    }

    /// <summary>
    /// Best-effort starts a Windows service via <c>StartServiceW</c> and briefly waits for a pending
    /// transition to <c>SERVICE_RUNNING</c>. Returns <see langword="true"/> when the service is already
    /// running or start was accepted by Service Control Manager.
    /// </summary>
    public static unsafe bool TryStartServiceBestEffort(string serviceName)
    {
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return false;
        }

        nint scmRaw = OpenSCManagerW(null, null, ScManagerConnect);
        if (scmRaw == nint.Zero)
        {
            return false;
        }

        using var scmHandle = new SafeScmHandle(scmRaw);
        nint serviceRaw = OpenServiceW(
            scmHandle.DangerousGetHandle(),
            serviceName,
            ServiceStart | ServiceQueryStatus);
        if (serviceRaw == nint.Zero)
        {
            return false;
        }

        using var serviceHandle = new SafeScmHandle(serviceRaw);
        if (StartServiceW(serviceHandle.DangerousGetHandle(), dwNumServiceArgs: 0, lpServiceArgVectors: nint.Zero) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error != ErrorServiceAlreadyRunning)
            {
                return false;
            }

            return true;
        }

        // Wait briefly for StartPending -> Running so an immediate re-evaluation observes the running service.
        for (int attempt = 0; attempt < 20; attempt++)
        {
            ServiceStatusProcess status = default;
            if (QueryServiceStatusEx(
                    serviceHandle.DangerousGetHandle(),
                    ScStatusProcessInfo,
                    &status,
                    (uint)sizeof(ServiceStatusProcess),
                    out _) == 0)
            {
                break;
            }

            if (status.CurrentState == ServiceRunning)
            {
                return true;
            }

            if (status.CurrentState != ServiceStartPending)
            {
                break;
            }

            Thread.Sleep(100);
        }

        return true;
    }

    /// <summary>
    /// Initiates a planned graceful system restart (<c>bForceAppsClosed = 0</c>, <c>bRebootAfterShutdown = 1</c>)
    /// after acquiring <c>SeShutdownPrivilege</c> on the current process token, and revokes the privilege
    /// in a <see langword="finally"/> block.
    /// </summary>
    public static unsafe void InitiatePlannedSystemRestart(string? message = null)
    {
        if (OpenProcessToken(
                GetCurrentProcess(),
                TokenAdjustPrivileges | TokenQuery,
                out nint rawToken) == 0
            || rawToken == nint.Zero)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"Failed to open current process token for restart privilege (Win32 error {error}).");
        }

        using var tokenHandle = new SafeKernelHandle(rawToken, ownsHandle: true);
        if (LookupPrivilegeValueW(null, SeShutdownPrivilegeName, out Luid shutdownLuid) == 0)
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(error, $"Failed to look up SeShutdownPrivilege (Win32 error {error}).");
        }

        var enableState = new TokenPrivileges
        {
            PrivilegeCount = 1,
            Privilege = new LuidAndAttributes
            {
                Luid = shutdownLuid,
                Attributes = SePrivilegeEnabled,
            },
        };

        int adjustOk = AdjustTokenPrivileges(
            tokenHandle.DangerousGetHandle(),
            disableAllPrivileges: 0,
            &enableState,
            bufferLength: 0,
            previousState: null,
            returnLength: null);
        int adjustError = Marshal.GetLastPInvokeError();
        if (adjustOk == 0 || adjustError != 0)
        {
            int effectiveError = adjustError != 0 ? adjustError : ErrorNotAllAssigned;
            throw new Win32Exception(
                effectiveError,
                $"Failed to enable SeShutdownPrivilege (Win32 error {effectiveError}).");
        }

        try
        {
            uint reason = ShtdnReasonMajorOperatingSystem | ShtdnReasonMinorReconfig | ShtdnReasonFlagPlanned;
            int shutdownOk = InitiateSystemShutdownExW(
                lpMachineName: null,
                lpMessage: message,
                dwTimeout: 0,
                bForceAppsClosed: 0,
                bRebootAfterShutdown: 1,
                dwReason: reason);
            if (shutdownOk == 0)
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(error, $"Failed to initiate planned system restart (Win32 error {error}).");
            }
        }
        finally
        {
            var disableState = new TokenPrivileges
            {
                PrivilegeCount = 1,
                Privilege = new LuidAndAttributes
                {
                    Luid = shutdownLuid,
                    Attributes = SePrivilegeDisabled,
                },
            };

            _ = AdjustTokenPrivileges(
                tokenHandle.DangerousGetHandle(),
                disableAllPrivileges: 0,
                &disableState,
                bufferLength: 0,
                previousState: null,
                returnLength: null);
        }
    }

    internal static int CloseServiceHandleNative(nint handle) => CloseServiceHandle(handle);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint OpenSCManagerW(
        string? lpMachineName,
        string? lpDatabaseName,
        uint dwDesiredAccess);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint OpenServiceW(
        nint hSCManager,
        string lpServiceName,
        uint dwDesiredAccess);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int QueryServiceStatusEx(
        nint hService,
        int infoLevel,
        ServiceStatusProcess* lpBuffer,
        uint cbBufSize,
        out uint pcbBytesNeeded);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int QueryServiceConfigW(
        nint hService,
        byte* lpServiceConfig,
        uint cbBufSize,
        out uint pcbBytesNeeded);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int ChangeServiceConfigW(
        nint hService,
        uint dwServiceType,
        uint dwStartType,
        uint dwErrorControl,
        string? lpBinaryPathName,
        string? lpLoadOrderGroup,
        nint lpdwTagId,
        string? lpDependencies,
        string? lpServiceStartName,
        string? lpPassword,
        string? lpDisplayName);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int StartServiceW(
        nint hService,
        uint dwNumServiceArgs,
        nint lpServiceArgVectors);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int CloseServiceHandle(nint hSCObject);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int OpenProcessToken(
        nint processHandle,
        uint desiredAccess,
        out nint tokenHandle);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int LookupPrivilegeValueW(
        string? lpSystemName,
        string lpName,
        out Luid lpLuid);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static unsafe partial int AdjustTokenPrivileges(
        nint tokenHandle,
        int disableAllPrivileges,
        TokenPrivileges* newState,
        uint bufferLength,
        TokenPrivileges* previousState,
        uint* returnLength);

    [LibraryImport("advapi32.dll", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int InitiateSystemShutdownExW(
        string? lpMachineName,
        string? lpMessage,
        uint dwTimeout,
        int bForceAppsClosed,
        int bRebootAfterShutdown,
        uint dwReason);

    [LibraryImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetCurrentProcess();
}
