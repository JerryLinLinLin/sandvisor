using System.Globalization;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;

namespace Sandvisor.Service.Orchestration;

internal static partial class HostEnvironmentService
{
    private const uint ProcessQueryLimitedInformation = 0x1000u;
    private const uint TokenQuery = 0x0008u;

    private static readonly byte[] s_builtinAdministratorsSidBytes = CreateBuiltinAdministratorsSidBytes();

    public static bool IsRunningElevated()
    {
        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        var principal = new WindowsPrincipal(identity);
        return principal.IsInRole(WindowsBuiltInRole.Administrator);
    }

    public static void EnsureHostVirtualizationPrerequisites(ILogger logger)
    {
        try
        {
            VmmsCertificateResult certResult = VmmsCertificate.EnsureCertificateExists();
            LogVmmsCertificateReady(logger, certResult.Thumbprint, certResult.WasCreated, certResult.KeyAccessGranted);
        }
        catch (CryptographicException ex)
        {
            LogPrerequisiteWarning(logger, "VmmsCertificate", ex);
        }
        catch (UnauthorizedAccessException ex)
        {
            LogPrerequisiteWarning(logger, "VmmsCertificate", ex);
        }

        try
        {
            HvSocket.RegisterGuestCommunicationService(
                SandvisorConstants.ControlChannelServiceId,
                "Sandvisor Guest Control Channel");
            HvSocket.RegisterGuestCommunicationService(
                SandvisorConstants.RdpTunnelServiceId,
                "Sandvisor Guest RDP RAIL Tunnel");
            HvSocket.RegisterGuestCommunicationService(
                SandvisorConstants.Plan9ServiceId,
                "Sandvisor HCS Plan 9 File Share");
            HvSocket.RegisterGuestCommunicationService(
                SandvisorConstants.VpnTunnelServiceId,
                "Sandvisor Guest VPN Tunnel");
        }
        catch (UnauthorizedAccessException ex)
        {
            LogPrerequisiteWarning(logger, "HvSocketRegistration", ex);
        }
    }

    public static IReadOnlyList<string> EnumerateHostPhysicalAdapters()
    {
        return Sandvisor.Core.Networking.HcnNetworkManager.EnumerateHostNetworkAdapters();
    }

    public static bool IsCallerAuthorizedForSession(CallerIdentityInfo caller, string sessionOwnerSid)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (string.IsNullOrWhiteSpace(sessionOwnerSid))
        {
            return true;
        }

        if (string.Equals(sessionOwnerSid, caller.Sid, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (TryParseSecurityIdentifier(caller.Sid, out SecurityIdentifier? callerSid)
            && callerSid is not null
            && (callerSid.IsWellKnown(WellKnownSidType.LocalSystemSid)
                || callerSid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)))
        {
            return true;
        }

        return caller.ProcessId > 0 && IsProcessTokenAdministrator(caller.ProcessId);
    }

    public static void EnforceCallerAuthorizedForSession(CallerIdentityInfo caller, ActiveSandboxSession session)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(session);

        if (!IsCallerAuthorizedForSession(caller, session.OwnerSid))
        {
            throw new UnauthorizedAccessException(
                $"Sandbox '{session.SandboxId}' is owned by a different user SID.");
        }
    }

    public static async Task CleanupOrphanedResourcesAsync(
        HcsComputeManager hcsComputeManager,
        HcnNetworkManager hcnNetworkManager,
        VhdxManager vhdxManager,
        SandvisorConfigStore configStore,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        try
        {
            IReadOnlyList<HcsComputeSystemSummary> orphans = await hcsComputeManager
                .EnumerateSandvisorVmsAsync(cancellationToken)
                .ConfigureAwait(false);

            for (int i = 0; i < orphans.Count; i++)
            {
                HcsComputeSystemSummary orphan = orphans[i];
                if (string.IsNullOrWhiteSpace(orphan.Id))
                {
                    continue;
                }

                try
                {
                    using SafeHcsSystemHandle handle = hcsComputeManager.OpenVm(orphan.Id);
                    await hcsComputeManager
                        .TerminateVmAsync(handle, orphan.Id, cancellationToken)
                        .ConfigureAwait(false);
                    LogOrphanVmTerminated(logger, orphan.Id);
                }
                catch (HcsOperationException ex)
                {
                    LogOrphanCleanupWarning(logger, orphan.Id, ex);
                }
            }
        }
        catch (HcsOperationException ex)
        {
            LogOrphanCleanupWarning(logger, "EnumerateSandvisorVms", ex);
        }

        try
        {
            await hcnNetworkManager
                .CleanupAllSandvisorNetworksAsync(cancellationToken)
                .ConfigureAwait(false);
        }
        catch (HcnOperationException ex)
        {
            LogOrphanCleanupWarning(logger, "CleanupAllSandvisorNetworks", ex);
        }

        if (Directory.Exists(configStore.EphemeralDirectory))
        {
            try
            {
                foreach (string vhdxFile in Directory.EnumerateFiles(configStore.EphemeralDirectory, "*.vhdx"))
                {
                    TryDeleteDiskBestEffort(vhdxManager, vhdxFile, logger);
                }

                foreach (string vmgsFile in Directory.EnumerateFiles(configStore.EphemeralDirectory, "*.vmgs"))
                {
                    TryDeleteFileBestEffort(vmgsFile, logger);
                }
            }
            catch (IOException ex)
            {
                LogOrphanCleanupWarning(logger, configStore.EphemeralDirectory, ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                LogOrphanCleanupWarning(logger, configStore.EphemeralDirectory, ex);
            }
        }

        if (Directory.Exists(configStore.CacheDirectory))
        {
            try
            {
                string[] provisioningDirectoryPatterns =
                [
                    $"{TemplateProvisioningService.ProvisioningWorkDirPrefix}*",
                    "sandvisor-provision-*",
                    "build-*",
                ];

                for (int i = 0; i < provisioningDirectoryPatterns.Length; i++)
                {
                    foreach (string dir in Directory.EnumerateDirectories(
                        configStore.CacheDirectory,
                        provisioningDirectoryPatterns[i]))
                    {
                        TryDeleteDirectoryBestEffort(dir, logger);
                    }
                }

                string[] provisioningVmgsPatterns =
                [
                    $"{TemplateProvisioningService.ProvisioningWorkDirPrefix}*.vmgs",
                    "sandvisor-provision-*.vmgs",
                    "provision-*.vmgs",
                ];

                for (int i = 0; i < provisioningVmgsPatterns.Length; i++)
                {
                    foreach (string vmgsFile in Directory.EnumerateFiles(
                        configStore.CacheDirectory,
                        provisioningVmgsPatterns[i]))
                    {
                        TryDeleteFileBestEffort(vmgsFile, logger);
                    }
                }
            }
            catch (IOException ex)
            {
                LogOrphanCleanupWarning(logger, configStore.CacheDirectory, ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                LogOrphanCleanupWarning(logger, configStore.CacheDirectory, ex);
            }
        }
    }

    public static void TryGrantParentChainAccess(
        VhdxManager vhdxManager,
        string leafVhdxPath,
        ILogger? logger = null)
    {
        try
        {
            IReadOnlyList<string> chain = vhdxManager.ResolveParentChain(leafVhdxPath);
            for (int i = 1; i < chain.Count; i++)
            {
                ComputeCore.GrantVmGroupAccess(chain[i]);
            }
        }
        catch (HcsOperationException ex)
        {
            if (logger is not null)
            {
                LogDiskAclGrantWarning(logger, leafVhdxPath, ex);
            }
        }
        catch (IOException ex)
        {
            if (logger is not null)
            {
                LogDiskAclGrantWarning(logger, leafVhdxPath, ex);
            }
        }
    }

    public static void TryGrantVmGroupAccess(string vhdxPath, ILogger? logger = null)
    {
        try
        {
            ComputeCore.GrantVmGroupAccess(vhdxPath);
        }
        catch (HcsOperationException ex)
        {
            if (logger is not null)
            {
                LogDiskAclGrantDebug(logger, vhdxPath, ex);
            }
        }
    }

    public static void TryDeleteDiskBestEffort(
        VhdxManager vhdxManager,
        string vhdxPath,
        ILogger? logger = null)
    {
        if (string.IsNullOrWhiteSpace(vhdxPath))
        {
            return;
        }

        const int MaxAttempts = 20;
        const int RetryDelayMs = 100;

        for (int attempt = 0; attempt < MaxAttempts; attempt++)
        {
            try
            {
                vhdxManager.DeleteEphemeralDisk(vhdxPath);
                return;
            }
            catch (IOException) when (attempt + 1 < MaxAttempts)
            {
                Thread.Sleep(RetryDelayMs);
            }
            catch (UnauthorizedAccessException) when (attempt + 1 < MaxAttempts)
            {
                Thread.Sleep(RetryDelayMs);
            }
            catch (IOException ex)
            {
                if (logger is not null)
                {
                    LogBestEffortCleanupWarning(logger, vhdxPath, ex);
                }

                return;
            }
            catch (UnauthorizedAccessException ex)
            {
                if (logger is not null)
                {
                    LogBestEffortCleanupWarning(logger, vhdxPath, ex);
                }

                return;
            }
        }
    }

    public static void TryDeleteFileBestEffort(string filePath, ILogger? logger = null)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return;
        }

        try
        {
            if (File.Exists(filePath))
            {
                File.Delete(filePath);
            }
        }
        catch (IOException ex)
        {
            if (logger is not null)
            {
                LogBestEffortCleanupWarning(logger, filePath, ex);
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            if (logger is not null)
            {
                LogBestEffortCleanupWarning(logger, filePath, ex);
            }
        }
    }

    public static void TryDeleteDirectoryBestEffort(string directoryPath, ILogger? logger = null)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return;
        }

        try
        {
            if (Directory.Exists(directoryPath))
            {
                Directory.Delete(directoryPath, recursive: true);
            }
        }
        catch (IOException ex)
        {
            if (logger is not null)
            {
                LogBestEffortCleanupWarning(logger, directoryPath, ex);
            }
        }
        catch (UnauthorizedAccessException ex)
        {
            if (logger is not null)
            {
                LogBestEffortCleanupWarning(logger, directoryPath, ex);
            }
        }
    }

    public static long TryGetFileSizeBytes(string? filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            return -1;
        }

        try
        {
            var info = new FileInfo(filePath);
            return info.Exists ? info.Length : -1;
        }
        catch (IOException)
        {
            return -1;
        }
        catch (UnauthorizedAccessException)
        {
            return -1;
        }
    }

    public static string FormatFileSizeForTrace(string? filePath)
    {
        long bytes = TryGetFileSizeBytes(filePath);
        if (bytes < 0)
        {
            return "n/a";
        }

        if (bytes >= 1024L * 1024L * 1024L)
        {
            double gb = bytes / (1024.0 * 1024.0 * 1024.0);
            return string.Create(CultureInfo.InvariantCulture, $"{gb:F2} GB ({bytes} B)");
        }

        if (bytes >= 1024L * 1024L)
        {
            double mb = bytes / (1024.0 * 1024.0);
            return string.Create(CultureInfo.InvariantCulture, $"{mb:F1} MB ({bytes} B)");
        }

        if (bytes >= 1024L)
        {
            double kb = bytes / 1024.0;
            return string.Create(CultureInfo.InvariantCulture, $"{kb:F1} KB ({bytes} B)");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes} B");
    }

    private static bool TryParseSecurityIdentifier(string? rawSid, out SecurityIdentifier? sid)
    {
        if (string.IsNullOrWhiteSpace(rawSid))
        {
            sid = null;
            return false;
        }

        try
        {
            sid = new SecurityIdentifier(rawSid.Trim());
            return true;
        }
        catch (ArgumentException)
        {
            sid = null;
            return false;
        }
    }

    private static unsafe bool IsProcessTokenAdministrator(int processId)
    {
        using SafeKernelHandle processHandle = OpenProcess(
            ProcessQueryLimitedInformation,
            false,
            (uint)processId);
        if (processHandle.IsInvalid)
        {
            return false;
        }

        if (!OpenProcessToken(processHandle, TokenQuery, out SafeKernelHandle tokenHandle))
        {
            return false;
        }

        using (tokenHandle)
        {
            if (tokenHandle.IsInvalid)
            {
                return false;
            }

            fixed (byte* sidPtr = s_builtinAdministratorsSidBytes)
            {
                return CheckTokenMembership(tokenHandle, (nint)sidPtr, out bool isMember) && isMember;
            }
        }
    }

    private static byte[] CreateBuiltinAdministratorsSidBytes()
    {
        var adminSid = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        byte[] bytes = new byte[adminSid.BinaryLength];
        adminSid.GetBinaryForm(bytes, 0);
        return bytes;
    }

    [LibraryImport("kernel32.dll", EntryPoint = "OpenProcess", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial SafeKernelHandle OpenProcess(
        uint dwDesiredAccess,
        [MarshalAs(UnmanagedType.Bool)] bool bInheritHandle,
        uint dwProcessId);

    [LibraryImport("advapi32.dll", EntryPoint = "OpenProcessToken", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenProcessToken(
        SafeKernelHandle processHandle,
        uint desiredAccess,
        out SafeKernelHandle tokenHandle);

    [LibraryImport("advapi32.dll", EntryPoint = "CheckTokenMembership", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CheckTokenMembership(
        SafeKernelHandle tokenHandle,
        nint sidToCheck,
        [MarshalAs(UnmanagedType.Bool)] out bool isMember);

    [LoggerMessage(
        EventId = 2003,
        Level = LogLevel.Information,
        Message = "VMMS certificate verified (thumbprint={Thumbprint}, created={WasCreated}, keyAccessGranted={KeyAccessGranted}).")]
    private static partial void LogVmmsCertificateReady(
        ILogger logger,
        string thumbprint,
        bool wasCreated,
        bool keyAccessGranted);

    [LoggerMessage(
        EventId = 2004,
        Level = LogLevel.Warning,
        Message = "Host virtualization prerequisite '{Prerequisite}' encountered a warning.")]
    private static partial void LogPrerequisiteWarning(ILogger logger, string prerequisite, Exception exception);

    [LoggerMessage(
        EventId = 2016,
        Level = LogLevel.Information,
        Message = "Terminated orphaned Sandvisor compute system '{ComputeSystemId}' during startup reconciliation.")]
    private static partial void LogOrphanVmTerminated(ILogger logger, string computeSystemId);

    [LoggerMessage(
        EventId = 2017,
        Level = LogLevel.Warning,
        Message = "Orphaned resource cleanup encountered a warning for '{Resource}'.")]
    private static partial void LogOrphanCleanupWarning(ILogger logger, string resource, Exception exception);

    [LoggerMessage(
        EventId = 2018,
        Level = LogLevel.Warning,
        Message = "Best-effort VM group ACL grant for VHDX parent chain '{VhdxPath}' failed.")]
    private static partial void LogDiskAclGrantWarning(ILogger logger, string vhdxPath, Exception exception);

    [LoggerMessage(
        EventId = 2019,
        Level = LogLevel.Debug,
        Message = "Best-effort VM group ACL grant for '{VhdxPath}' skipped or unavailable.")]
    private static partial void LogDiskAclGrantDebug(ILogger logger, string vhdxPath, Exception exception);

    [LoggerMessage(
        EventId = 2020,
        Level = LogLevel.Warning,
        Message = "Best-effort cleanup failed for path '{Path}'.")]
    private static partial void LogBestEffortCleanupWarning(ILogger logger, string path, Exception exception);
}
