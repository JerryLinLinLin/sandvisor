using System.ComponentModel;
using System.Globalization;
using System.Security.Cryptography;
using System.Security.Principal;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging;
using Microsoft.Win32;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;

namespace Sandvisor.Service.Orchestration;

internal static partial class HostEnvironmentService
{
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
        catch (Win32Exception ex)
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
                SandvisorConstants.VirtualPlan9ServiceId,
                "Sandvisor Virtual Read-Only Plan 9 Share");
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
        return Sandvisor.Core.Networking.HostNetworkTopologyDiscovery.EnumerateHostNetworkAdapters();
    }

    public static bool IsOwnedByCaller(string? resourceOwnerSid, string? callerSid)
    {
        return !string.IsNullOrWhiteSpace(resourceOwnerSid)
            && !string.IsNullOrWhiteSpace(callerSid)
            && string.Equals(resourceOwnerSid.Trim(), callerSid.Trim(), StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsCallerAuthorizedForResource(
        CallerIdentityInfo caller,
        string? resourceOwnerSid,
        bool isEffectiveAdmin)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (isEffectiveAdmin || caller.IsElevatedAdmin)
        {
            return true;
        }

        return IsOwnedByCaller(resourceOwnerSid, caller.Sid);
    }

    public static bool IsCallerAuthorizedForSession(
        CallerIdentityInfo caller,
        ActiveSandboxSession session,
        bool isEffectiveAdmin = false)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(session);

        if (session.IsTemplateMaintenance)
        {
            return isEffectiveAdmin || caller.IsElevatedAdmin;
        }

        return IsCallerAuthorizedForResource(caller, session.OwnerSid, isEffectiveAdmin);
    }

    public static void EnforceCallerAuthorizedForSession(
        CallerIdentityInfo caller,
        ActiveSandboxSession session,
        bool isEffectiveAdmin = false)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(session);

        if (!IsCallerAuthorizedForSession(caller, session, isEffectiveAdmin))
        {
            throw new UnauthorizedAccessException(
                session.IsTemplateMaintenance
                    ? $"Template maintenance session '{session.SandboxId}' requires administrator privileges."
                    : $"Sandbox '{session.SandboxId}' is owned by a different user SID.");
        }
    }

    public static string ResolveCallerDefaultExportDirectory(CallerIdentityInfo caller)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string? desktop = ProcessTokenHelper.TryResolveCallerDesktopDirectory(caller);
        if (!string.IsNullOrWhiteSpace(desktop)
            && ProcessTokenHelper.RunAsCaller(caller, () => Directory.Exists(desktop)))
        {
            return desktop;
        }

        string? profileDirectory = TryResolveCallerProfileDirectory(caller.Sid);
        if (!string.IsNullOrWhiteSpace(profileDirectory))
        {
            string profileDesktop = Path.Combine(profileDirectory, "Desktop");
            if (ProcessTokenHelper.RunAsCaller(caller, () => Directory.Exists(profileDesktop)))
            {
                return profileDesktop;
            }

            string profileTemp = Path.Combine(profileDirectory, "AppData", "Local", "Temp");
            if (ProcessTokenHelper.RunAsCaller(caller, () => Directory.Exists(profileTemp)))
            {
                return profileTemp;
            }
        }

        throw new ArgumentException(
            "Unable to resolve a default export directory for the calling user. Specify an explicit output path.");
    }

    private static string? TryResolveCallerProfileDirectory(string? callerSid)
    {
        if (string.IsNullOrWhiteSpace(callerSid))
        {
            return null;
        }

        string normalizedSid;
        try
        {
            normalizedSid = new SecurityIdentifier(callerSid.Trim()).Value;
        }
        catch (ArgumentException)
        {
            return null;
        }

        try
        {
            using RegistryKey? profileKey = Registry.LocalMachine.OpenSubKey(
                $@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{normalizedSid}",
                writable: false);
            if (profileKey?.GetValue("ProfileImagePath") is not string rawProfilePath
                || string.IsNullOrWhiteSpace(rawProfilePath))
            {
                return null;
            }

            string expanded = Environment.ExpandEnvironmentVariables(rawProfilePath.Trim());
            return SafeHostFileAccess.ValidateCallerHostPathSyntax(expanded);
        }
        catch (ArgumentException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }
        catch (UnauthorizedAccessException)
        {
            return null;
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
                catch (Exception ex) when (ex is HcsOperationException
                    or DllNotFoundException
                    or EntryPointNotFoundException
                    or BadImageFormatException)
                {
                    LogOrphanCleanupWarning(logger, orphan.Id, ex);
                }
            }
        }
        catch (Exception ex) when (ex is HcsOperationException
            or DllNotFoundException
            or EntryPointNotFoundException
            or BadImageFormatException)
        {
            LogOrphanCleanupWarning(logger, "EnumerateSandvisorVms", ex);
        }

        try
        {
            await hcnNetworkManager
                .CleanupAllSandvisorNetworksAsync(cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is HcnOperationException
            or DllNotFoundException
            or EntryPointNotFoundException
            or BadImageFormatException)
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
                    "gpu-cache-work-*",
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

                PruneStaleGpuDriverCachesBestEffort(configStore.CacheDirectory, vhdxManager, logger);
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

        await SweepOrphanedTelemetryDatabasesBestEffortAsync(configStore, logger, cancellationToken)
            .ConfigureAwait(false);
    }

    internal static async Task SweepOrphanedTelemetryDatabasesBestEffortAsync(
        SandvisorConfigStore configStore,
        ILogger logger,
        CancellationToken cancellationToken)
    {
        string telemetryDir = Path.Combine(configStore.DataRootPath, "telemetry");
        if (!Directory.Exists(telemetryDir))
        {
            return;
        }

        HashSet<string>? knownSanitizedIds = null;
        try
        {
            SandvisorStateDocument state = await configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            if (!configStore.RecoveredFromCorruptState)
            {
                knownSanitizedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < state.Sandboxes.Count; i++)
                {
                    knownSanitizedIds.Add(SandboxTelemetryDatabase.SanitizeId(state.Sandboxes[i].Id));
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or OperationCanceledException)
        {
            LogOrphanCleanupWarning(logger, telemetryDir, ex);
        }

        try
        {
            var archivedSanitizedIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (string filePath in Directory.EnumerateFiles(telemetryDir, "*.db", SearchOption.TopDirectoryOnly))
            {
                string sanitizedId = Path.GetFileNameWithoutExtension(filePath);
                if (string.IsNullOrWhiteSpace(sanitizedId)
                    || sanitizedId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                if (sanitizedId.StartsWith("eph-", StringComparison.OrdinalIgnoreCase)
                    || (knownSanitizedIds is not null && knownSanitizedIds.Contains(sanitizedId))
                    || TryProbeIsArchivedTelemetryDatabase(filePath))
                {
                    archivedSanitizedIds.Add(sanitizedId);
                }
            }

            foreach (string filePath in Directory.EnumerateFiles(telemetryDir, "*.db.corrupt-*", SearchOption.TopDirectoryOnly))
            {
                string fileName = Path.GetFileName(filePath);
                int dbMarkerIndex = fileName.IndexOf(".db", StringComparison.OrdinalIgnoreCase);
                if (dbMarkerIndex <= 0)
                {
                    continue;
                }

                string sanitizedId = fileName[..dbMarkerIndex];
                if (sanitizedId.StartsWith("eph-", StringComparison.OrdinalIgnoreCase))
                {
                    archivedSanitizedIds.Add(sanitizedId);
                }
            }

            foreach (string filePath in Directory.EnumerateFiles(telemetryDir, "*", SearchOption.TopDirectoryOnly))
            {
                string fileName = Path.GetFileName(filePath);
                int dbMarkerIndex = fileName.IndexOf(".db", StringComparison.OrdinalIgnoreCase);
                if (dbMarkerIndex <= 0)
                {
                    continue;
                }

                string sanitizedId = fileName[..dbMarkerIndex];
                string remainder = fileName[(dbMarkerIndex + 3)..];
                bool isTelemetryDbArtifact = remainder.Length == 0
                    || string.Equals(remainder, "-wal", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(remainder, "-shm", StringComparison.OrdinalIgnoreCase)
                    || remainder.StartsWith(".corrupt-", StringComparison.OrdinalIgnoreCase)
                    || remainder.StartsWith(".bak-", StringComparison.OrdinalIgnoreCase);
                if (!isTelemetryDbArtifact)
                {
                    continue;
                }

                // Template-maintenance sessions never produce user-retained history.
                if (sanitizedId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase))
                {
                    TryDeleteFileBestEffort(filePath, logger);
                    continue;
                }

                // Retain ephemeral history DBs (eph-*) across restarts; crash-recovery reconciliation
                // marks any unclosed ephemeral DB as archived and enforces the retention quota.
                if (sanitizedId.StartsWith("eph-", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                // Only sweep persistent orphan DBs when state.json loaded cleanly (no corruption recovery),
                // preserving existing persistent sandboxes AND deleted persistent sandboxes explicitly
                // archived with is_archived=1.
                if (knownSanitizedIds is not null
                    && !knownSanitizedIds.Contains(sanitizedId)
                    && !archivedSanitizedIds.Contains(sanitizedId))
                {
                    TryDeleteFileBestEffort(filePath, logger);
                }
            }

            string memCapturesRoot = Path.Combine(telemetryDir, "memcaptures");
            if (Directory.Exists(memCapturesRoot)
                && (File.GetAttributes(memCapturesRoot) & FileAttributes.ReparsePoint) == 0)
            {
                foreach (string captureDir in Directory.EnumerateDirectories(memCapturesRoot, "*", SearchOption.TopDirectoryOnly))
                {
                    string dirName = Path.GetFileName(captureDir);
                    if (string.IsNullOrWhiteSpace(dirName))
                    {
                        continue;
                    }

                    if (dirName.StartsWith("maint-", StringComparison.OrdinalIgnoreCase)
                        || (knownSanitizedIds is not null
                            && !knownSanitizedIds.Contains(dirName)
                            && !archivedSanitizedIds.Contains(dirName)))
                    {
                        TryDeleteDirectoryBestEffort(captureDir, logger);
                    }
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogOrphanCleanupWarning(logger, telemetryDir, ex);
        }
    }

    private static ReadOnlySpan<byte> SqliteHeaderMagic => "SQLite format 3\0"u8;

    private static bool TryProbeIsArchivedTelemetryDatabase(string dbPath)
    {
        try
        {
            var fi = new FileInfo(dbPath);
            if (!fi.Exists || fi.Length < 16 || (fi.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            if (HasReparsePointIfExists(dbPath + "-wal") || HasReparsePointIfExists(dbPath + "-shm"))
            {
                return false;
            }

            // Confirm the file actually starts with the SQLite 3 header before treating errors as fail-safe preserve.
            Span<byte> header = stackalloc byte[16];
            using (var fs = new FileStream(dbPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
            {
                if (fs.Read(header) < 16 || !header.SequenceEqual(SqliteHeaderMagic))
                {
                    return false;
                }
            }

            SqliteDatabaseSupport.EnsureSqliteInitialized();
            if (SqliteDatabaseSupport.TryProbeFutureSchemaVersion(
                dbPath,
                SandboxTelemetryDatabase.CurrentSchemaVersionNumber,
                out _))
            {
                return true;
            }

            bool hasWal = File.Exists(dbPath + "-wal");
            if (!hasWal && TryQueryArchivedFlag(dbPath, SqliteOpenMode.ReadOnly, out bool readOnlyArchived))
            {
                return readOnlyArchived;
            }

            // If a WAL sidecar exists (or ReadOnly failed WAL crash recovery), probe in ReadWrite mode
            // after confirming non-future schema & zero reparse points so WAL recovery can complete.
            if (TryQueryArchivedFlag(dbPath, SqliteOpenMode.ReadWrite, out bool readWriteArchived))
            {
                return readWriteArchived;
            }

            // Fail-safe preserve on inconclusive SQLite/I/O probe errors for valid SQLite files.
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static bool TryQueryArchivedFlag(string dbPath, SqliteOpenMode mode, out bool isArchived)
    {
        isArchived = false;
        try
        {
            var csb = new SqliteConnectionStringBuilder
            {
                DataSource = dbPath,
                Mode = mode,
                Cache = SqliteCacheMode.Default,
                Pooling = false,
            };
            using var conn = new SqliteConnection(csb.ToString());
            conn.Open();
            using SqliteCommand cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT value FROM meta WHERE key = 'is_archived' LIMIT 1;";
            object? scalar = cmd.ExecuteScalar();
            isArchived = scalar is string raw
                && (string.Equals(raw, "1", StringComparison.Ordinal)
                    || string.Equals(raw, "true", StringComparison.OrdinalIgnoreCase));
            return true;
        }
        catch (SqliteException)
        {
            return false;
        }
    }

    private static bool HasReparsePointIfExists(string path)
    {
        try
        {
            if (!File.Exists(path))
            {
                return false;
            }

            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static void PruneStaleGpuDriverCachesBestEffort(
        string cacheDirectory,
        VhdxManager vhdxManager,
        ILogger logger)
    {
        try
        {
            foreach (string tmpFile in Directory.EnumerateFiles(
                cacheDirectory,
                $"{GpuDriverCacheManager.CacheFilePrefix}*.tmp"))
            {
                TryDeleteDiskBestEffort(vhdxManager, tmpFile, logger);
            }

            // Compute active hashes for current host partitionable GPUs (each single GPU + all GPUs)
            // so caches matching the live host driver remain intact while stale post-update caches are pruned.
            var activeFileNames = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            IReadOnlyList<HostGpuDeviceInfo> hostGpus = GpuDiscovery.EnumeratePartitionableGpus();
            for (int i = 0; i < hostGpus.Count; i++)
            {
                string? hash = GpuDriverCacheManager.ComputeDriverClosureHash(
                    [hostGpus[i]],
                    out _,
                    out _,
                    out _);
                if (!string.IsNullOrWhiteSpace(hash))
                {
                    activeFileNames.Add($"{GpuDriverCacheManager.CacheFilePrefix}{hash}.vhdx");
                }
            }

            foreach (string cacheVhdx in Directory.EnumerateFiles(
                cacheDirectory,
                $"{GpuDriverCacheManager.CacheFilePrefix}*.vhdx"))
            {
                string fileName = Path.GetFileName(cacheVhdx);
                if (!activeFileNames.Contains(fileName))
                {
                    TryDeleteDiskBestEffort(vhdxManager, cacheVhdx, logger);
                }
            }
        }
        catch (Exception ex) when (ex is IOException
            or UnauthorizedAccessException
            or DllNotFoundException
            or EntryPointNotFoundException
            or BadImageFormatException)
        {
            LogOrphanCleanupWarning(logger, cacheDirectory, ex);
        }
    }

    public static void TryGrantParentChainAccess(
        VhdxManager vhdxManager,
        string leafVhdxPath,
        ILogger? logger = null)
    {
        try
        {
            string? directParent = vhdxManager.GetParentPath(leafVhdxPath);
            if (string.IsNullOrWhiteSpace(directParent))
            {
                return;
            }

            TryGrantParentVhdxAndAncestorsAccess(vhdxManager, directParent, logger);
        }
        catch (Exception ex) when (ex is HcsOperationException
            or IOException
            or DllNotFoundException
            or EntryPointNotFoundException
            or BadImageFormatException)
        {
            if (logger is not null)
            {
                LogDiskAclGrantWarning(logger, leafVhdxPath, ex);
            }
        }
    }

    public static void TryGrantParentVhdxAndAncestorsAccess(
        VhdxManager vhdxManager,
        string parentVhdxPath,
        ILogger? logger = null)
    {
        if (string.IsNullOrWhiteSpace(parentVhdxPath))
        {
            return;
        }

        try
        {
            // Always grant root-to-child without caching by LastWriteTimeUtc: DirectoryAclHelper
            // subtree hardening (EnsureDirectoryStructure, when the service starts or the data folder
            // changes) strips explicit S-1-5-83-0 ACEs without modifying file timestamps.
            string normalizedParent = Path.GetFullPath(parentVhdxPath);
            IReadOnlyList<string> chain = vhdxManager.ResolveParentChain(normalizedParent);
            for (int i = chain.Count - 1; i >= 0; i--)
            {
                ComputeCore.GrantVmGroupAccess(chain[i]);
            }
        }
        catch (Exception ex) when (ex is HcsOperationException
            or IOException
            or UnauthorizedAccessException
            or DllNotFoundException
            or EntryPointNotFoundException
            or BadImageFormatException)
        {
            if (logger is not null)
            {
                LogDiskAclGrantWarning(logger, parentVhdxPath, ex);
            }
        }
    }

    public static void TryGrantVmGroupAccess(string vhdxPath, ILogger? logger = null)
    {
        try
        {
            ComputeCore.GrantVmGroupAccess(vhdxPath);
        }
        catch (Exception ex) when (ex is HcsOperationException
            or DllNotFoundException
            or EntryPointNotFoundException
            or BadImageFormatException)
        {
            if (logger is not null)
            {
                LogDiskAclGrantDebug(logger, vhdxPath, ex);
            }
        }
    }

    /// <summary>
    /// Tells whether a program or a virtual machine has the file open. A file that cannot be checked counts as free.
    /// </summary>
    internal static bool IsFileInUse(string filePath)
    {
        const int SharingViolationHResult = unchecked((int)0x80070020);
        try
        {
            using var probe = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.None);
            return false;
        }
        catch (IOException ex)
        {
            return ex.HResult == SharingViolationHResult;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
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

    public static string GetSavedStateSessionKeyPath(string savedStateFilePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(savedStateFilePath);
        return savedStateFilePath + ".key";
    }

    public static void TryDeleteSavedStateBestEffort(string? savedStateFilePath, ILogger? logger = null)
    {
        if (string.IsNullOrWhiteSpace(savedStateFilePath))
        {
            return;
        }

        TryDeleteFileBestEffort(savedStateFilePath, logger);
        TryDeleteFileBestEffort(GetSavedStateSessionKeyPath(savedStateFilePath), logger);
    }

    public static void SaveProtectedSavedStateKeyBestEffort(
        string savedStateFilePath,
        byte[]? sessionKey,
        ILogger? logger = null)
    {
        if (string.IsNullOrWhiteSpace(savedStateFilePath))
        {
            return;
        }

        string keyPath = GetSavedStateSessionKeyPath(savedStateFilePath);
        if (sessionKey is null || sessionKey.Length != Sandvisor.Core.Protocols.HvSocketChannelAuth.SessionKeyBytes)
        {
            TryDeleteFileBestEffort(keyPath, logger);
            return;
        }

        try
        {
            string protectedBase64 = DpapiProtector.ProtectString(
                Convert.ToBase64String(sessionKey),
                localMachineScope: true);
            string tempPath = keyPath + $".{Guid.NewGuid():N}.tmp";
            File.WriteAllText(tempPath, protectedBase64);
            File.Move(tempPath, keyPath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
        {
            if (logger is not null)
            {
                LogBestEffortCleanupWarning(logger, keyPath, ex);
            }
        }
    }

    public static byte[]? TryLoadProtectedSavedStateKey(string? savedStateFilePath)
    {
        if (string.IsNullOrWhiteSpace(savedStateFilePath))
        {
            return null;
        }

        string keyPath = GetSavedStateSessionKeyPath(savedStateFilePath);
        if (!File.Exists(keyPath))
        {
            return null;
        }

        try
        {
            string protectedBase64 = File.ReadAllText(keyPath).Trim();
            if (string.IsNullOrEmpty(protectedBase64))
            {
                return null;
            }

            string rawKeyBase64 = DpapiProtector.UnprotectString(protectedBase64);
            byte[] keyBytes = Convert.FromBase64String(rawKeyBase64);
            return keyBytes.Length == Sandvisor.Core.Protocols.HvSocketChannelAuth.SessionKeyBytes
                ? keyBytes
                : null;
        }
        catch (Exception ex) when (ex is IOException
            or UnauthorizedAccessException
            or FormatException
            or System.ComponentModel.Win32Exception)
        {
            return null;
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
        catch (ArgumentException)
        {
            return -1;
        }
        catch (NotSupportedException)
        {
            return -1;
        }
    }

    public static string FormatByteSize(long bytes)
    {
        if (bytes < 0)
        {
            bytes = 0;
        }

        if (bytes >= 1024L * 1024L * 1024L)
        {
            double gb = bytes / (1024.0 * 1024.0 * 1024.0);
            return string.Create(CultureInfo.InvariantCulture, $"{gb:F2} GB");
        }

        if (bytes >= 1024L * 1024L)
        {
            double mb = bytes / (1024.0 * 1024.0);
            return string.Create(CultureInfo.InvariantCulture, $"{mb:F1} MB");
        }

        if (bytes >= 1024L)
        {
            double kb = bytes / 1024.0;
            return string.Create(CultureInfo.InvariantCulture, $"{kb:F1} KB");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes} B");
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
