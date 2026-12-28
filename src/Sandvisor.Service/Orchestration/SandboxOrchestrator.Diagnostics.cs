using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text.Json;
using System.Text;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Diagnostics;

namespace Sandvisor.Service.Orchestration;

public sealed partial class SandboxOrchestrator
{
    private async Task<IpcResponse> HandleExportDiagnosticsAsync(
        string requestId,
        string? requestedPath,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        string outputZipPath;
        bool writeAsCaller;
        try
        {
            (outputZipPath, writeAsCaller) = ResolveDiagnosticsOutputPath(
                _configStore.DataRootPath,
                requestedPath,
                caller);
        }
        catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<RunningSandboxInfo> runningSandboxes = _runtimeCoordinator.GetRunningSandboxesSnapshotForCaller(
            caller,
            isAdmin: true,
            out _);
        WarmStandbyStatus standbyStatus = await _warmStandbyPool.GetStatusAsync(cancellationToken).ConfigureAwait(false);
        IReadOnlyList<ActivityLogEntry> activityEntries = _activityLog.GetRecentForDiagnostics(
            maxEntries: 2_000,
            out long totalActivityEntryCount,
            out long activityDatabaseSizeBytes);
        SandvisorStateDocument redactedState = CreateRedactedStateDocument(state);

        // Best-effort snapshot of live GuestAgent diagnostics for every running sandbox before zipping logs/.
        await _runtimeCoordinator
            .TryCollectAndPersistRunningGuestDiagnosticsAsync(cancellationToken)
            .ConfigureAwait(false);

        _onBeforeDiagnosticsExport?.Invoke();

        var redactor = new DiagnosticRedactor();
        string environmentSummary = await BuildEnvironmentSummaryAsync(
            state,
            runningSandboxes,
            standbyStatus,
            activityEntries.Count,
            totalActivityEntryCount,
            activityDatabaseSizeBytes,
            cancellationToken).ConfigureAwait(false);
        string eventLogSummary = await WindowsEventLogCollector
            .CollectSummaryAsync(cancellationToken: cancellationToken)
            .ConfigureAwait(false);

        int exportedLogFiles = 0;
        string stagingDir = DirectoryAclHelper.CreateSecureAdminTempDirectory("sandvisor-diag");
        string stagedZipPath = Path.Combine(stagingDir, "diagnostics.zip");
        try
        {
            await using (var zipFileStream = new FileStream(
                stagedZipPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: DiagnosticCopyBufferSizeBytes))
            using (var archive = new ZipArchive(
                zipFileStream,
                ZipArchiveMode.Create,
                leaveOpen: false,
                entryNameEncoding: Encoding.UTF8))
            {
                await redactor.WriteRedactedTextEntryAsync(
                    archive,
                    "environment.txt",
                    environmentSummary,
                    cancellationToken).ConfigureAwait(false);

                string redactedStateJson = JsonSerializer.Serialize(
                    redactedState,
                    SandvisorStateJsonContext.Default.SandvisorStateDocument);
                await redactor.WriteRedactedTextEntryAsync(
                    archive,
                    "state-redacted.json",
                    redactedStateJson,
                    cancellationToken).ConfigureAwait(false);

                await redactor.WriteRedactedTextEntryAsync(
                    archive,
                    "activity-timeline.txt",
                    BuildActivityTimelineText(activityEntries),
                    cancellationToken).ConfigureAwait(false);

                string timelineJson = JsonSerializer.Serialize(
                    activityEntries,
                    SandvisorStateJsonContext.Default.IReadOnlyListActivityLogEntry);
                await redactor.WriteRedactedTextEntryAsync(
                    archive,
                    "activity-timeline.json",
                    timelineJson,
                    cancellationToken).ConfigureAwait(false);

                await redactor.WriteRedactedTextEntryAsync(
                    archive,
                    "event-logs.txt",
                    eventLogSummary,
                    cancellationToken).ConfigureAwait(false);

                exportedLogFiles = await AppendRecentLogFilesAsync(archive, redactor, cancellationToken)
                    .ConfigureAwait(false);

                await DiagnosticRedactor.EnsureRedactionNoticeEntryAsync(archive, cancellationToken)
                    .ConfigureAwait(false);
            }

            try
            {
                if (writeAsCaller)
                {
                    await using FileStream destinationStream = SafeHostFileAccess.OpenFileStreamAsCaller(
                        caller,
                        outputZipPath,
                        FileMode.Create,
                        FileAccess.Write,
                        FileShare.None,
                        bufferSize: DiagnosticCopyBufferSizeBytes,
                        options: FileOptions.Asynchronous,
                        createParentDirectory: true);

                    await using var stagedReadStream = new FileStream(
                        stagedZipPath,
                        FileMode.Open,
                        FileAccess.Read,
                        FileShare.Read,
                        bufferSize: DiagnosticCopyBufferSizeBytes,
                        FileOptions.Asynchronous | FileOptions.SequentialScan);

                    await stagedReadStream
                        .CopyToAsync(destinationStream, DiagnosticCopyBufferSizeBytes, cancellationToken)
                        .ConfigureAwait(false);
                    await destinationStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                }
                else
                {
                    string? parentDirectory = Path.GetDirectoryName(outputZipPath);
                    if (!string.IsNullOrWhiteSpace(parentDirectory))
                    {
                        Directory.CreateDirectory(parentDirectory);
                    }

                    File.Move(stagedZipPath, outputZipPath, overwrite: true);
                }
            }
            catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }
        }
        finally
        {
            HostEnvironmentService.TryDeleteDirectoryBestEffort(stagingDir, _logger);
        }

        LogDiagnosticsExported(_logger, outputZipPath, exportedLogFiles, runningSandboxes.Count);

        _activityLog.RecordDebug(
            ActivityCategory.System,
            "Diagnostic bundle exported",
            Path.GetFileName(outputZipPath),
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"bundlePath={outputZipPath}\nbundleSize={HostEnvironmentService.FormatFileSizeForTrace(outputZipPath)}\nactivityEntries={activityEntries.Count}\nrunningSandboxes={runningSandboxes.Count}"),
            ownerSid: caller.Sid);

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            DiagnosticBundlePath: outputZipPath,
            DiagnosticRedactionKey: redactor.KeyBase64);
    }

    private async Task<string> BuildEnvironmentSummaryAsync(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        WarmStandbyStatus standbyStatus,
        int exportedActivityEntryCount,
        long totalActivityEntryCount,
        long activityDatabaseSizeBytes,
        CancellationToken cancellationToken)
    {
        string sandvisorVersion = HostDiagnosticsSnapshot.GetInformationalVersion(typeof(SandboxOrchestrator).Assembly);
        GCMemoryInfo gcMemory = GC.GetGCMemoryInfo();
        long totalRamBytes = gcMemory.TotalAvailableMemoryBytes;
        double totalRamGb = totalRamBytes / (1024.0 * 1024.0 * 1024.0);
        bool isElevated = HostEnvironmentService.IsRunningElevated();

        var sb = new StringBuilder(2048);
        sb.AppendLine("Sandvisor Diagnostic Environment Summary");
        sb.AppendLine("========================================");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ExportedAtUtc: {DateTimeOffset.UtcNow:O}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"SandvisorVersion: {sandvisorVersion}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSVersion: {Environment.OSVersion}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSDetail: {HostDiagnosticsSnapshot.ReadWindowsOsSummary()}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSDescription: {RuntimeInformation.OSDescription}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"OSArchitecture: {RuntimeInformation.OSArchitecture}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ProcessorCount: {Environment.ProcessorCount}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"TotalAvailableMemoryBytes: {totalRamBytes} ({totalRamGb:F2} GB)"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"IsElevated: {isElevated}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DataRootPath: {_configStore.DataRootPath}"));
        sb.AppendLine();
        sb.AppendLine("Host Services");
        sb.AppendLine("-------------");
        sb.AppendLine(HostDiagnosticsSnapshot.FormatHostServicesSummary());
        sb.AppendLine();
        sb.AppendLine("Disk Space");
        sb.AppendLine("----------");
        sb.AppendLine(HostDiagnosticsSnapshot.FormatDriveSpaceSummary([Environment.SystemDirectory, _configStore.DataRootPath]));
        sb.AppendLine();
        sb.AppendLine("Settings");
        sb.AppendLine("--------");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"LogLevel: {state.Settings.LogLevel} (DebugActive={_activityLog.IsDebugEnabled})"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ToastPosition: {state.Settings.ToastPosition}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"EnableAnimations: {state.Settings.EnableAnimations}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"UiLanguage: {state.Settings.UiLanguage}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"UiTheme: {state.Settings.UiTheme}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DefaultLifecycleMode: {state.Settings.DefaultLifecycleMode}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DefaultNetworkMode: {state.Settings.DefaultNetworkMode}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DefaultGpuMode: {state.Settings.DefaultGpuMode}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"DefaultDropLocation: {state.Settings.DefaultDropLocation}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"EnableBehaviorMonitoring: {state.Settings.EnableBehaviorMonitoring}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"EnableApiHooking: {state.Settings.EnableApiHooking}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"MaxTelemetryStorageMb: {state.Settings.MaxTelemetryStorageMb}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"MaxRetainedEphemeralTelemetryCount: {state.Settings.MaxRetainedEphemeralTelemetryCount}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"MaxActivityStorageMb: {state.Settings.MaxActivityStorageMb}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ModernContextMenuInstalled: {state.Settings.ModernContextMenuInstalled}"));
        sb.AppendLine();
        sb.AppendLine("Runtime State");
        sb.AppendLine("-------------");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"BaseImageCount: {state.BaseImages.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"TemplateCount: {state.Templates.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"SandboxProfileCount: {state.Sandboxes.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"RunningSandboxCount: {runningSandboxes.Count}"));
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"ActivityEntryCount: {totalActivityEntryCount} (Exported={exportedActivityEntryCount}, DbBytes={activityDatabaseSizeBytes})"));
        sb.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"WarmStandby: Enabled={standbyStatus.Enabled}, Ready={standbyStatus.Ready}, TemplateId={standbyStatus.TemplateId ?? "none"}, TemplateName={standbyStatus.TemplateName ?? "none"}, ComputeSystemId={standbyStatus.ComputeSystemId ?? "none"}, EstimatedMemoryMb={standbyStatus.EstimatedMemoryMb}"));

        AppendHostPrerequisitesSummary(sb);
        AppendGpuAndCacheSummary(sb);
        AppendStagedUpdatesSummary(sb);

        if (isElevated)
        {
            await AppendVirtualizationStateSummaryAsync(sb, cancellationToken).ConfigureAwait(false);
        }

        if (runningSandboxes.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine("Running Sandboxes");
            sb.AppendLine("-----------------");
            for (int i = 0; i < runningSandboxes.Count; i++)
            {
                RunningSandboxInfo info = runningSandboxes[i];
                sb.AppendLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"- {info.SandboxId} | vmId={info.ComputeSystemId} | state={info.State} | agentHealth={info.AgentHealth} | mode={info.LifecycleMode} | network={info.NetworkMode} | hasGpuPv={info.HasGpuPv} | templateId={info.TemplateId ?? "none"} | rdpPort={info.LocalRdpTunnelPort} | canSaveState={info.CanSaveState}"));
            }
        }

        return sb.ToString();
    }

    private void AppendGpuAndCacheSummary(StringBuilder sb)
    {
        sb.AppendLine();
        sb.AppendLine("Host GPUs & Driver Cache");
        sb.AppendLine("------------------------");
        try
        {
            IReadOnlyList<HostGpuDeviceInfo> gpus = GetCachedHostGpusBestEffort();
            if (gpus.Count == 0)
            {
                sb.AppendLine("(no partitionable GPUs detected)");
            }
            else
            {
                for (int i = 0; i < gpus.Count; i++)
                {
                    HostGpuDeviceInfo gpu = gpus[i];
                    int folderCount = gpu.DriverStoreFolderPaths?.Count
                        ?? (string.IsNullOrWhiteSpace(gpu.DriverStoreFolderPath) ? 0 : 1);
                    sb.AppendLine(string.Create(
                        CultureInfo.InvariantCulture,
                        $"- {gpu.Name} | instanceId={gpu.DeviceInstanceId ?? "none"} | driverFolders={folderCount}"));
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"(GPU enumeration unavailable: {ex.GetType().Name}: {ex.Message})");
        }

        try
        {
            if (Directory.Exists(_configStore.CacheDirectory))
            {
                string[] cacheFiles = Directory.GetFiles(
                    _configStore.CacheDirectory,
                    $"{GpuDriverCacheManager.CacheFilePrefix}*.vhdx",
                    SearchOption.TopDirectoryOnly);
                sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"CachedGpuDriverVhdxCount: {cacheFiles.Length}"));
                for (int i = 0; i < cacheFiles.Length && i < 8; i++)
                {
                    var fi = new FileInfo(cacheFiles[i]);
                    sb.AppendLine(string.Create(
                        CultureInfo.InvariantCulture,
                        $"  - {fi.Name} ({fi.Length / (1024.0 * 1024.0):F1} MB, utc={fi.LastWriteTimeUtc:O})"));
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"(GPU cache scan failed: {ex.Message})");
        }
    }

    private IReadOnlyList<HostGpuDeviceInfo> GetCachedHostGpusBestEffort()
    {
        long nowMs = Environment.TickCount64;
        lock (_gpuCacheLock)
        {
            if (_cachedHostGpus is not null && nowMs < _gpuCacheExpiresAtMs)
            {
                return _cachedHostGpus;
            }
        }

        IReadOnlyList<HostGpuDeviceInfo> discovered;
        try
        {
            discovered = GpuDiscovery.EnumeratePartitionableGpus();
        }
        catch (Exception ex) when (ex is DllNotFoundException or EntryPointNotFoundException or BadImageFormatException)
        {
            discovered = [];
        }

        lock (_gpuCacheLock)
        {
            _cachedHostGpus = discovered;
            _gpuCacheExpiresAtMs = Environment.TickCount64 + (long)s_gpuCacheTtl.TotalMilliseconds;
        }

        return discovered;
    }

    private static void AppendStagedUpdatesSummary(StringBuilder sb)
    {
        sb.AppendLine();
        sb.AppendLine("Staged Updates");
        sb.AppendLine("--------------");
        string stagingRoot = SandvisorConstants.DefaultUpdatesStagingRoot;
        try
        {
            if (!Directory.Exists(stagingRoot))
            {
                sb.AppendLine("(no staged updates directory)");
                return;
            }

            string[] dirs = Directory.GetDirectories(stagingRoot);
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"StagingRoot: {stagingRoot} (subdirectories={dirs.Length})"));
            for (int i = 0; i < dirs.Length && i < 8; i++)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"  - {Path.GetFileName(dirs[i])}");
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"(staged updates scan unavailable: {ex.Message})");
        }
    }

    private void AppendHostPrerequisitesSummary(StringBuilder sb)
    {
        sb.AppendLine();
        sb.AppendLine("Host Prerequisites");
        sb.AppendLine("------------------");
        HostPrerequisiteReport? report = GetCurrentHostPrerequisitesSnapshot();
        if (report is null)
        {
            sb.AppendLine("(not evaluated)");
            return;
        }

        sb.AppendLine(string.Create(
            CultureInfo.InvariantCulture,
            $"IsRuntimeReady: {report.IsRuntimeReady}, IsOsSupported: {report.IsOsSupported}, IsRebootPending: {report.IsRebootPending}, CanAutoRemediate: {report.CanAutoRemediate}, OS: {report.OsDisplayName ?? "unknown"} (Build {report.OsBuildNumber})"));
        for (int i = 0; i < report.Items.Count; i++)
        {
            HostPrerequisiteItem item = report.Items[i];
            sb.AppendLine(string.Create(
                CultureInfo.InvariantCulture,
                $"- {item.Id}: {item.Status} ({item.Severity}, {item.Reason}, remediation={item.RemediationKind})"));
        }
    }

    private async Task AppendVirtualizationStateSummaryAsync(StringBuilder sb, CancellationToken cancellationToken)
    {
        sb.AppendLine();
        sb.AppendLine("Active HCS Sandvisor VMs");
        sb.AppendLine("------------------------");
        if (!IsHostEnvironmentReady)
        {
            sb.AppendLine("(skipped - host virtualization environment is not ready)");
            sb.AppendLine();
            sb.AppendLine("Host HCN Networks");
            sb.AppendLine("-----------------");
            sb.AppendLine("(skipped - host virtualization environment is not ready)");
            return;
        }

        try
        {
            IReadOnlyList<HcsComputeSystemSummary> vms = await _hcsComputeManager
                .EnumerateSandvisorVmsAsync(cancellationToken)
                .ConfigureAwait(false);
            if (vms.Count == 0)
            {
                sb.AppendLine("(none)");
            }
            else
            {
                for (int i = 0; i < vms.Count && i < 20; i++)
                {
                    HcsComputeSystemSummary vm = vms[i];
                    sb.AppendLine(string.Create(
                        CultureInfo.InvariantCulture,
                        $"- {vm.Id} | state={vm.State} | runtimeId={vm.RuntimeId:D}"));
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            sb.AppendLine(CultureInfo.InvariantCulture, $"(HCS enumeration unavailable: {ex.Message})");
        }

        sb.AppendLine();
        sb.AppendLine("Host HCN Networks");
        sb.AppendLine("-----------------");
        IReadOnlyList<string> networks = _hcnNetworkManager.EnumerateNetworkSummariesBestEffort();
        if (networks.Count == 0)
        {
            sb.AppendLine("(none)");
        }
        else
        {
            for (int i = 0; i < networks.Count && i < 20; i++)
            {
                sb.AppendLine(CultureInfo.InvariantCulture, $"- {networks[i]}");
            }
        }
    }

    private async Task<int> AppendRecentLogFilesAsync(
        ZipArchive archive,
        DiagnosticRedactor redactor,
        CancellationToken cancellationToken)
    {
        string logsDirectory = DiagnosticLogPaths.GetServiceLogsDirectory(_configStore.DataRootPath);
        string defaultLogsDirectory = DiagnosticLogPaths.GetServiceLogsDirectory(SandvisorConstants.DefaultDataRoot);
        bool scanDefaultSetupLogs = !string.Equals(
            NormalizeDirectoryForCompare(logsDirectory),
            NormalizeDirectoryForCompare(defaultLogsDirectory),
            StringComparison.OrdinalIgnoreCase);

        var candidates = new List<DiagnosticLogFileCandidate>();
        var entryNameByPath = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        if (Directory.Exists(logsDirectory))
        {
            try
            {
                var enumerationOptions = new EnumerationOptions
                {
                    RecurseSubdirectories = true,
                    IgnoreInaccessible = true,
                };

                foreach (string filePath in Directory.EnumerateFiles(logsDirectory, "*", enumerationOptions))
                {
                    string extension = Path.GetExtension(filePath);
                    if (!string.Equals(extension, ".log", StringComparison.OrdinalIgnoreCase)
                        && !string.Equals(extension, ".txt", StringComparison.OrdinalIgnoreCase))
                    {
                        continue;
                    }

                    if (HostDiagnosticsSnapshot.IsFileReparsePoint(filePath))
                    {
                        continue;
                    }

                    try
                    {
                        DateTime lastWriteUtc = File.GetLastWriteTimeUtc(filePath);
                        candidates.Add(new DiagnosticLogFileCandidate(filePath, lastWriteUtc));
                        string relativePath = Path.GetRelativePath(logsDirectory, filePath).Replace('\\', '/');
                        entryNameByPath[filePath] = $"logs/{relativePath}";
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                }
            }
            catch (IOException ex)
            {
                LogDiagnosticsLogScanWarning(_logger, logsDirectory, ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                LogDiagnosticsLogScanWarning(_logger, logsDirectory, ex);
            }
        }

        // Sandvisor.Setup always writes to C:\ProgramData\Sandvisor\logs\setup*.log even when DataRootPath is customized.
        if (scanDefaultSetupLogs && Directory.Exists(defaultLogsDirectory) && !DirectoryAclHelper.IsDirectoryReparsePoint(defaultLogsDirectory))
        {
            try
            {
                foreach (string setupPath in Directory.EnumerateFiles(defaultLogsDirectory, "setup*.log", SearchOption.TopDirectoryOnly))
                {
                    if (HostDiagnosticsSnapshot.IsFileReparsePoint(setupPath))
                    {
                        continue;
                    }

                    try
                    {
                        DateTime lastWriteUtc = File.GetLastWriteTimeUtc(setupPath);
                        candidates.Add(new DiagnosticLogFileCandidate(setupPath, lastWriteUtc));
                        entryNameByPath[setupPath] = $"logs/setup-default/{Path.GetFileName(setupPath)}";
                    }
                    catch (IOException)
                    {
                    }
                    catch (UnauthorizedAccessException)
                    {
                    }
                }
            }
            catch (IOException ex)
            {
                LogDiagnosticsLogScanWarning(_logger, defaultLogsDirectory, ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                LogDiagnosticsLogScanWarning(_logger, defaultLogsDirectory, ex);
            }
        }

        if (candidates.Count == 0)
        {
            return 0;
        }

        List<DiagnosticLogFileCandidate> selected = HostDiagnosticsSnapshot.SelectLogsWithPrefixQuotas(
            candidates,
            s_serviceLogQuotas,
            MaxDiagnosticLogFiles);

        int copiedFiles = 0;
        for (int i = 0; i < selected.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string sourcePath = selected[i].FullPath;
            string entryName = entryNameByPath[sourcePath];

            try
            {
                await using var sourceStream = new FileStream(
                    sourcePath,
                    FileMode.Open,
                    FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete,
                    bufferSize: DiagnosticCopyBufferSizeBytes,
                    FileOptions.Asynchronous | FileOptions.SequentialScan);

                ZipArchiveEntry entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
                await using Stream entryStream = entry.Open();
                await redactor.CopyRedactedLogTailAsync(
                    sourceStream,
                    entryStream,
                    MaxDiagnosticLogFileBytes,
                    cancellationToken).ConfigureAwait(false);

                copiedFiles++;
            }
            catch (IOException ex)
            {
                LogDiagnosticsLogFileSkipped(_logger, sourcePath, ex);
            }
            catch (UnauthorizedAccessException ex)
            {
                LogDiagnosticsLogFileSkipped(_logger, sourcePath, ex);
            }
        }

        return copiedFiles;
    }

    private static (string OutputPath, bool WriteAsCaller) ResolveDiagnosticsOutputPath(
        string dataRootPath,
        string? requestedPath,
        CallerIdentityInfo caller)
    {
        string defaultFileName = string.Create(
            CultureInfo.InvariantCulture,
            $"Sandvisor-Diagnostics-{DateTime.Now:yyyyMMdd-HHmmss}.zip");

        return ServiceRequestHelpers.ResolveCallerExportOutputPath(
            dataRootPath,
            DiagnosticsDirectoryName,
            defaultFileName,
            expectedExtension: ".zip",
            requestedPath,
            caller);
    }

    private static SandvisorStateDocument CreateRedactedStateDocument(SandvisorStateDocument state)
    {
        List<BaseImageRecord> redactedBaseImages = new(state.BaseImages.Count);
        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            redactedBaseImages.Add(state.BaseImages[i] with
            {
                ProtectedPasswordBase64 = RedactedSecretPlaceholder,
            });
        }

        List<SoftwareTemplateRecord> redactedTemplates = new(state.Templates.Count);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord template = state.Templates[i];
            redactedTemplates.Add(string.IsNullOrEmpty(template.ProtectedPasswordBase64)
                ? template
                : template with { ProtectedPasswordBase64 = RedactedSecretPlaceholder });
        }

        return state with
        {
            BaseImages = redactedBaseImages,
            Templates = redactedTemplates,
            UserSettings = null,
        };
    }

    private static string BuildActivityTimelineText(IReadOnlyList<ActivityLogEntry> entries)
    {
        var sb = new StringBuilder(entries.Count * 160 + 128);
        sb.AppendLine("Sandvisor Activity Timeline");
        sb.AppendLine("===========================");
        sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"EntryCount: {entries.Count}"));
        sb.AppendLine();

        for (int i = 0; i < entries.Count; i++)
        {
            ActivityLogEntry entry = entries[i];
            sb.AppendLine(string.Create(
                CultureInfo.InvariantCulture,
                $"[{entry.TimestampUtc:O}] #{entry.Id} [{entry.Severity}] [{entry.Category}] target={entry.TargetId ?? "-"} inProgress={entry.IsInProgress}"));
            sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"  Title: {entry.Title}"));

            if (!string.IsNullOrWhiteSpace(entry.Detail))
            {
                sb.AppendLine(string.Create(CultureInfo.InvariantCulture, $"  Detail: {entry.Detail}"));
            }

            if (!string.IsNullOrWhiteSpace(entry.DiagnosticTrace))
            {
                sb.AppendLine("  DiagnosticTrace:");
                string[] traceLines = entry.DiagnosticTrace.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n');
                for (int lineIndex = 0; lineIndex < traceLines.Length; lineIndex++)
                {
                    sb.Append("    ");
                    sb.AppendLine(traceLines[lineIndex]);
                }
            }

            sb.AppendLine();
        }

        return sb.ToString();
    }

    [LoggerMessage(
        EventId = 2041,
        Level = LogLevel.Debug,
        Message = "Exported diagnostics bundle '{BundlePath}' (logFiles={LogFileCount}, runningSandboxes={RunningSandboxCount}).")]
    private static partial void LogDiagnosticsExported(
        ILogger logger,
        string bundlePath,
        int logFileCount,
        int runningSandboxCount);

    [LoggerMessage(
        EventId = 2042,
        Level = LogLevel.Warning,
        Message = "Failed to enumerate logs directory '{LogsDirectory}' while exporting diagnostics.")]
    private static partial void LogDiagnosticsLogScanWarning(
        ILogger logger,
        string logsDirectory,
        Exception exception);

    [LoggerMessage(
        EventId = 2043,
        Level = LogLevel.Warning,
        Message = "Skipped unreadable log file '{LogFilePath}' while exporting diagnostics.")]
    private static partial void LogDiagnosticsLogFileSkipped(
        ILogger logger,
        string logFilePath,
        Exception exception);
}
