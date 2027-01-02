using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text.Json;
using System.Text;
using Microsoft.Data.Sqlite;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Storage;
using Sandvisor.Service.Detection;
using Sandvisor.Service.Diagnostics;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxTelemetryCoordinator
{
    private sealed class ReadOnlyVhdxVolumeAdapter(
        ReadOnlyVhdxVolumeMount mount,
        NtfsVolumeReader reader) : IOfflineVolumeMount
    {
        public string VolumeRootPath => mount.VolumeRootPath;

        public Stream OpenRead(string fullPath) => reader.OpenRead(fullPath);

        public void Dispose()
        {
            reader.Dispose();
            mount.Dispose();
        }
    }

    public async Task<IpcResponse> HandleRunOfflineDiskScanAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo? caller,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = sandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        using IDisposable sandboxLock = await _runtime.AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
                && runningSession is not null)
            {
                if (caller is not null && !IsAuthorizedForSession(caller, runningSession))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (runningSession.State == SandboxInstanceState.Restarting)
                {
                    return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxMustStopForOfflineScan", runningSession.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument stateDoc = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = ServiceRequestHelpers.FindSandbox(stateDoc, trimmedId);
            if (profile is null)
            {
                if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
                {
                    if (caller is not null && !IsAuthorizedForSandbox(caller, dbOwnerSid))
                    {
                        return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                    }

                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.OfflineScanDiskDestroyed"),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (caller is not null && !IsAuthorizedForSandbox(caller, profile.OwnerSid))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (string.IsNullOrWhiteSpace(profile.ActiveVhdxPath)
                || !ResourceIdValidator.IsPathWithinDirectory(profile.ActiveVhdxPath, _configStore.DataRootPath)
                || !File.Exists(profile.ActiveVhdxPath))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", profile.ActiveVhdxPath ?? string.Empty));
            }

            SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(stateDoc, profile.TemplateId);
            if (template is not null
                && !string.IsNullOrWhiteSpace(template.VhdxPath)
                && !ResourceIdValidator.IsPathWithinDirectory(template.VhdxPath, _configStore.DataRootPath))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateDiskMissing", template.VhdxPath));
            }

            BaseImageRecord? baseImage = template is not null
                ? ServiceRequestHelpers.FindBaseImage(stateDoc, template.BaseImageId)
                : null;
            IReadOnlyList<string> exclusionPrefixes =
                GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                    template,
                    baseImage,
                    profile.HookStagingDirectory);

            Dictionary<string, CopiedInBaselineEntry>? copiedInBaseline = null;
            if (TryExecuteWithDatabase(
                profile.Id,
                profile.Name,
                createIfMissing: false,
                preOpenGuard: null,
                db => db.GetCopiedInBaselineFiles(),
                out Dictionary<string, CopiedInBaselineEntry> loadedCopiedBaseline,
                ownerSid: profile.OwnerSid)
                && loadedCopiedBaseline.Count > 0)
            {
                copiedInBaseline = loadedCopiedBaseline;
            }

            OfflineDiffResult diff = await _offlineDiffer.ScanVhdxDiffAsync(
                profile.ActiveVhdxPath,
                template?.VhdxPath,
                profile.CreatedAtUtc,
                exclusionPrefixes,
                copiedInBaselineFiles: copiedInBaseline,
                includeRegistryDiff: true,
                offlineSignatureInspector: InspectOfflineDiskFileSignature,
                offlineStaticInspector: InspectOfflineDiskFileStaticCapabilities,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            DateTimeOffset scannedAtUtc = DateTimeOffset.UtcNow;
            FlushHostFeedSynchronously(profile.Id);

            // Use a transient pipeline on stopped sandboxes so offline disk scans never leak _pipelines entries.
            SandboxDetectionPipeline pipeline = CreateTransientPipeline(profile.Id, profile.Name, profile.OwnerSid);
            AsyncDecisionDispatchPlan? finalDecisionPlan = null;

            lock (GetIngestLock(profile.Id))
            {
                _ = TryExecuteWithDatabase(
                    profile.Id,
                    profile.Name,
                    createIfMissing: true,
                    preOpenGuard: null,
                    db =>
                    {
                        db.MergeOfflineArtifacts(profile.Name, diff, scannedAtUtc, profile.OwnerSid);
                        pipeline.EnsureHydrated(db);
                        RecordOfflineStaticProfiles(pipeline, diff);
                        DetectionBatchOutput detectionOutput = pipeline.EvaluateOfflineDiff(
                            diff,
                            scannedAtUtc,
                            isFinalEvaluation: true);
                        pipeline.PersistBatchOutput(db, detectionOutput);
                        _ = db.MarkReportsStaleAfterOfflineScan();
                        if (detectionOutput.AsyncDecisionPlan is not null
                            && pipeline.TryReserveDecisionDispatch(detectionOutput.AsyncDecisionPlan, out JuliusStateSnapshot? dispatchState))
                        {
                            db.SaveDetectionSessionState(dispatchState!);
                            finalDecisionPlan = detectionOutput.AsyncDecisionPlan;
                        }

                        return true;
                    },
                    out _,
                    ownerSid: profile.OwnerSid);
            }

            if (finalDecisionPlan is not null)
            {
                await ExecuteReservedFinalDecisionAndBackfillAsync(
                    profile.Id,
                    profile.Name,
                    profile.OwnerSid,
                    pipeline,
                    finalDecisionPlan,
                    cancellationToken).ConfigureAwait(false);
            }

            LogOfflineDiskScanCompleted(_logger, profile.Id, profile.ActiveVhdxPath, diff.Files.Count);
            string? unreadFilesWarning = ReportUnreadFiles(profile.Id, diff);

            bool isMonitoringEnabled = profile.EnableBehaviorMonitoring ?? stateDoc.Settings.EnableBehaviorMonitoring;
            long memBytes = ComputeSandboxMemoryCapturesBytes(profile.Id);
            bool hasDb = TryExecuteWithDatabase(
                profile.Id,
                profile.Name,
                createIfMissing: false,
                preOpenGuard: null,
                db => (
                    Snapshot: db.BuildSnapshot(
                        profile.Name,
                        isRunning: false,
                        isMonitoringEnabled: isMonitoringEnabled,
                        canOfflineScan: true,
                        afterSequence: null),
                    Summary: db.GetSummary(
                        profile.Name,
                        isRunning: false,
                        isMonitoringEnabled: isMonitoringEnabled,
                        canOfflineScan: true,
                        lifecycleModeOverride: profile.LifecycleMode,
                        extraStorageBytes: memBytes)),
                out (SandboxTelemetrySnapshot Snapshot, TelemetrySummaryResponse Summary) postScan,
                ownerSid: profile.OwnerSid);

            SandboxTelemetrySnapshot snapshot = hasDb
                ? postScan.Snapshot
                : new SandboxTelemetrySnapshot(
                    SandboxId: profile.Id,
                    SandboxName: profile.Name,
                    IsRunning: false,
                    CanOfflineScan: true,
                    HasOfflineScan: true,
                    LastOfflineScanUtc: DateTimeOffset.UtcNow,
                    Processes: [],
                    Files: [],
                    Registry: [],
                    Network: [],
                    LastSequence: 0,
                    OfflineArtifacts: [],
                    ProcessIconsBase64: null,
                    DatabaseSizeBytes: 0,
                    IsMonitoringEnabled: isMonitoringEnabled);

            TelemetrySummaryResponse summary = hasDb
                ? postScan.Summary
                : new TelemetrySummaryResponse(
                    SandboxId: profile.Id,
                    SandboxName: profile.Name,
                    IsRunning: false,
                    IsMonitoringEnabled: isMonitoringEnabled,
                    CanOfflineScan: true,
                    HasOfflineScan: true,
                    LastOfflineScanUtc: DateTimeOffset.UtcNow,
                    LastSequence: 0,
                    DatabaseSizeBytes: 0,
                    ProcessCount: 0,
                    ArtifactCount: 0,
                    FileCount: 0,
                    RegistryCount: 0,
                    NetworkCount: 0,
                    HasExtractableArtifacts: false,
                    GraphProcesses: [],
                    GraphFiles: [],
                    GraphRegistry: [],
                    GraphNetwork: []);

            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Success,
                SandvisorLocalizer.Format("Activity.OfflineScanCompleted", profile.Name),
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"{diff.Files.Count} file artifacts"),
                profile.Id,
                titleKey: "Activity.OfflineScanCompleted",
                titleArgs: [profile.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={profile.Id}\nvhdx={profile.ActiveVhdxPath}\nfileArtifacts={diff.Files.Count}\nunreadFiles={diff.UnreadableFileCount}"),
                ownerSid: profile.OwnerSid);

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                Telemetry: snapshot,
                TelemetrySummary: summary,
                WarningMessage: unreadFilesWarning);
        }
    }

    /// <summary>
    /// Runs offline VHDX forensic diff on a freshly stopped running session BEFORE ephemeral disk deletion
    /// and BEFORE stop/archive final report generation, so both Ephemeral and Persistent sandboxes receive
    /// full offline disk artifacts and static profiles in their final report when ending analysis.
    /// </summary>
    /// <returns>A warning for the user when some files could not be read; otherwise null.</returns>
    public async Task<string?> RunOfflineDiskScanForTeardownSessionAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (string.IsNullOrWhiteSpace(session.VhdxPath)
            || !ResourceIdValidator.IsPathWithinDirectory(session.VhdxPath, _configStore.DataRootPath)
            || !File.Exists(session.VhdxPath))
        {
            return null;
        }

        string? templateVhdxPath = session.Template?.VhdxPath;
        if (!string.IsNullOrWhiteSpace(templateVhdxPath)
            && !ResourceIdValidator.IsPathWithinDirectory(templateVhdxPath, _configStore.DataRootPath))
        {
            templateVhdxPath = null;
        }

        string? hookStagingDirectory = session.HookStagingDirectory;
        if (string.IsNullOrWhiteSpace(hookStagingDirectory) && session.LifecycleMode == LifecycleMode.Persistent)
        {
            SandboxProfile? persistedProfile = await _configStore
                .GetSandboxAsync(session.SandboxId, cancellationToken)
                .ConfigureAwait(false);
            hookStagingDirectory = persistedProfile?.HookStagingDirectory;
        }

        IReadOnlyList<string> exclusionPrefixes =
            GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                session.Template,
                session.BaseImage,
                hookStagingDirectory);

        Dictionary<string, CopiedInBaselineEntry>? copiedInBaseline = null;
        if (TryExecuteWithDatabase(
            session.SandboxId,
            session.Name,
            createIfMissing: false,
            preOpenGuard: null,
            db => db.GetCopiedInBaselineFiles(),
            out Dictionary<string, CopiedInBaselineEntry> loadedCopiedBaseline,
            ownerSid: session.OwnerSid)
            && loadedCopiedBaseline.Count > 0)
        {
            copiedInBaseline = loadedCopiedBaseline;
        }

        OfflineDiffResult diff = await _offlineDiffer.ScanVhdxDiffAsync(
            session.VhdxPath,
            templateVhdxPath,
            session.StartedAtUtc,
            exclusionPrefixes,
            copiedInBaselineFiles: copiedInBaseline,
            includeRegistryDiff: true,
            offlineSignatureInspector: InspectOfflineDiskFileSignature,
            offlineStaticInspector: InspectOfflineDiskFileStaticCapabilities,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        DateTimeOffset scannedAtUtc = DateTimeOffset.UtcNow;
        FlushHostFeedSynchronously(session.SandboxId);

        SandboxDetectionPipeline pipeline = GetOrCreatePipeline(session.SandboxId, session.Name, session.OwnerSid);

        lock (GetIngestLock(session.SandboxId))
        {
            _ = TryExecuteWithDatabase(
                session.SandboxId,
                session.Name,
                createIfMissing: true,
                preOpenGuard: null,
                db =>
                {
                    db.MergeOfflineArtifacts(session.Name, diff, scannedAtUtc, session.OwnerSid);
                    pipeline.EnsureHydrated(db);
                    RecordOfflineStaticProfiles(pipeline, diff);
                    DetectionBatchOutput detectionOutput = pipeline.EvaluateOfflineDiff(
                        diff,
                        scannedAtUtc,
                        isFinalEvaluation: false);
                    pipeline.PersistBatchOutput(db, detectionOutput);
                    return true;
                },
                out _,
                ownerSid: session.OwnerSid);
        }

        LogOfflineDiskScanCompleted(_logger, session.SandboxId, session.VhdxPath, diff.Files.Count);
        string? unreadFilesWarning = ReportUnreadFiles(session.SandboxId, diff);

        _activityLog?.Record(
            ActivityCategory.Sandbox,
            ActivitySeverity.Success,
            SandvisorLocalizer.Format("Activity.OfflineScanCompleted", session.Name),
            string.Create(
                CultureInfo.InvariantCulture,
                $"{diff.Files.Count} file artifacts"),
            session.SandboxId,
            titleKey: "Activity.OfflineScanCompleted",
            titleArgs: [session.Name],
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"sandboxId={session.SandboxId}\nvhdx={session.VhdxPath}\nfileArtifacts={diff.Files.Count}\nunreadFiles={diff.UnreadableFileCount}\ntrigger=EndSandboxAnalysis"),
            ownerSid: session.OwnerSid);

        return unreadFilesWarning;
    }

    private string? ReportUnreadFiles(string sandboxId, OfflineDiffResult diff)
    {
        if (diff.UnreadableFileCount == 0)
        {
            return null;
        }

        LogOfflineDiskFilesUnread(_logger, sandboxId, diff.UnreadableFileCount, diff.FirstReadError);
        return SandvisorLocalizer.Format("ServiceWarn.OfflineScanFilesUnread", diff.UnreadableFileCount);
    }

    public async Task<IpcResponse> HandleExtractArtifactsAsync(
        string requestId,
        ExtractArtifactsRequest? extractRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (extractRequest is null || string.IsNullOrWhiteSpace(extractRequest.SandboxId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = extractRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        using IDisposable sandboxLock = await _runtime.AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            bool isRunning = _runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
                && runningSession is not null;
            SandboxProfile? profile = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);

            if (runningSession is not null)
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (runningSession.State == SandboxInstanceState.Restarting)
                {
                    return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
                }

                if (runningSession.AgentHealth != GuestAgentHealth.Healthy)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", runningSession.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }
            }
            else if (profile is not null)
            {
                if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }
            }
            else if (TryGetDatabaseOwnerSid(trimmedId, out string? dbOwnerSid))
            {
                if (!IsAuthorizedForSandbox(caller, dbOwnerSid))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }
            }

            string? knownName = runningSession?.Name ?? profile?.Name;
            bool hasDiskBacking = isRunning
                || (!string.IsNullOrWhiteSpace(profile?.ActiveVhdxPath) && File.Exists(profile.ActiveVhdxPath));
            bool hasDb = TryExecuteWithDatabase(
                trimmedId,
                knownName,
                createIfMissing: false,
                preOpenGuard: null,
                db => (
                    SandboxName: db.SandboxName,
                    Paths: ResolveArtifactGuestPaths(extractRequest.GuestPaths, db, hasDiskBacking)),
                out (string SandboxName, List<string> Paths) dbArtifactInfo,
                ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid,
                requireWrite: false);

            if (!isRunning && profile is null && !hasDb)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            string sandboxName = knownName
                ?? (hasDb ? dbArtifactInfo.SandboxName : null)
                ?? trimmedId;

            List<string> requestedGuestPaths = hasDb
                ? dbArtifactInfo.Paths
                : ResolveArtifactGuestPaths(extractRequest.GuestPaths, db: null, hasDiskBacking);
            if (requestedGuestPaths.Count == 0)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.NoExtractableArtifacts"),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            string outputZipPath;
            bool writeAsCaller;
            try
            {
                (outputZipPath, writeAsCaller) = ResolveArtifactZipOutputPath(
                    _configStore.DataRootPath,
                    sandboxName,
                    extractRequest.OutputZipPath,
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

            if (!EncryptedZipWriter.IsAvailable)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.ExportComponentMissing", EncryptedZipWriter.LibraryFileName),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            // Holds the finished, encrypted ZIP only. The artifacts may be live malware, so their plain content
            // never touches the host disk.
            string stagingDir = DirectoryAclHelper.CreateSecureAdminTempDirectory("sandvisor-artifacts");
            var archive = new ArtifactExportArchive(
                trimmedId,
                sandboxName,
                MaxArtifactFileBytes,
                MaxArtifactBatchBytes,
                onReadFailed: (path, ex) => LogArtifactExtractionSkipped(_logger, trimmedId, path, ex));
            IOfflineVolumeMount? mountedVolume = null;

            try
            {
                List<string> guestOnlyPaths = AddHostMemoryCaptures(archive, trimmedId, requestedGuestPaths);
                if (guestOnlyPaths.Count > 0)
                {
                    if (isRunning)
                    {
                        AddRunningGuestFiles(archive, runningSession!.RuntimeVmId, guestOnlyPaths, cancellationToken);
                    }
                    else if (string.IsNullOrWhiteSpace(profile?.ActiveVhdxPath)
                        || !ResourceIdValidator.IsPathWithinDirectory(profile.ActiveVhdxPath, _configStore.DataRootPath)
                        || !File.Exists(profile.ActiveVhdxPath))
                    {
                        foreach (string guestPath in guestOnlyPaths)
                        {
                            archive.Skip(guestPath, "Offline disk unavailable");
                        }
                    }
                    else
                    {
                        mountedVolume = await _openOfflineVolumeAsync(profile.ActiveVhdxPath, cancellationToken)
                            .ConfigureAwait(false);
                        AddOfflineGuestFiles(archive, mountedVolume, guestOnlyPaths);
                    }
                }

                string stagedZipPath = Path.Combine(stagingDir, "artifacts.zip");
                if (archive.CandidateCount > 0)
                {
                    // 7-Zip pulls the data through blocking callbacks, so it gets a thread of its own.
                    await Task.Factory.StartNew(
                        () => WriteArtifactArchive(archive, stagedZipPath, cancellationToken),
                        CancellationToken.None,
                        TaskCreationOptions.LongRunning | TaskCreationOptions.DenyChildAttach,
                        TaskScheduler.Default).ConfigureAwait(false);
                }

                if (archive.CompleteFileCount == 0)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get(archive.MayBeBlockedByHostSecurity
                            ? "ServiceErr.ArtifactsBlockedByHostSecurity"
                            : "ServiceErr.NoExtractableArtifacts"),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                try
                {
                    if (writeAsCaller)
                    {
                        GuestControlClient.EnsureHostFreeSpaceReserve(outputZipPath, MinHostFreeDiskReserveBytes);
                        await using FileStream destinationStream = SafeHostFileAccess.OpenFileStreamAsCaller(
                            caller,
                            outputZipPath,
                            FileMode.Create,
                            FileAccess.Write,
                            FileShare.None,
                            bufferSize: CopyBufferSizeBytes,
                            options: FileOptions.Asynchronous,
                            createParentDirectory: true);

                        await using var stagedReadStream = new FileStream(
                            stagedZipPath,
                            FileMode.Open,
                            FileAccess.Read,
                            FileShare.Read,
                            bufferSize: CopyBufferSizeBytes,
                            FileOptions.Asynchronous | FileOptions.SequentialScan);

                        byte[] copyBuf = new byte[CopyBufferSizeBytes];
                        long copiedSinceCheck = 0;
                        while (true)
                        {
                            int read = await stagedReadStream.ReadAsync(copyBuf, cancellationToken).ConfigureAwait(false);
                            if (read <= 0)
                            {
                                break;
                            }

                            copiedSinceCheck += read;
                            if (copiedSinceCheck >= FreeSpaceCheckIntervalBytes)
                            {
                                GuestControlClient.EnsureHostFreeSpaceReserve(outputZipPath, MinHostFreeDiskReserveBytes);
                                copiedSinceCheck = 0;
                            }

                            await destinationStream.WriteAsync(copyBuf.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                        }

                        await destinationStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        GuestControlClient.EnsureHostFreeSpaceReserve(outputZipPath, MinHostFreeDiskReserveBytes);
                        string? parentDir = Path.GetDirectoryName(outputZipPath);
                        if (!string.IsNullOrWhiteSpace(parentDir))
                        {
                            Directory.CreateDirectory(parentDir);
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
                mountedVolume?.Dispose();
                HostEnvironmentService.TryDeleteDirectoryBestEffort(stagingDir);
            }

            _activityLog?.Record(
                ActivityCategory.Sandbox,
                ActivitySeverity.Success,
                SandvisorLocalizer.Format("Activity.ArtifactsExtracted", sandboxName),
                Path.GetFileName(outputZipPath),
                trimmedId,
                titleKey: "Activity.ArtifactsExtracted",
                titleArgs: [sandboxName],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={trimmedId}\nzipPath={outputZipPath}\nartifactCount={archive.CompleteFileCount}\nskippedCount={archive.SkippedCount}"),
                ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid);

            LogArtifactsExtracted(_logger, trimmedId, archive.CompleteFileCount, archive.SkippedCount, outputZipPath);
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                ExtractedArtifactPath: outputZipPath,
                WarningMessage: archive.MayBeBlockedByHostSecurity
                    ? SandvisorLocalizer.Get("ServiceWarn.ArtifactsPartlyBlocked")
                    : null);
        }
    }

    public async Task<IpcResponse> HandleDumpProcessMemoryAsync(
        string requestId,
        DumpProcessMemoryRequest? dumpRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (dumpRequest is null
            || string.IsNullOrWhiteSpace(dumpRequest.SandboxId)
            || dumpRequest.ProcessId <= 0)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        string trimmedId = dumpRequest.SandboxId.Trim();
        if (!ResourceIdValidator.IsValidId(trimmedId))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, trimmedId);
        }

        if (!_runtime.TryGetRunningSession(trimmedId, out ActiveSandboxSession? runningSession)
            || runningSession is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", trimmedId),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        if (!IsAuthorizedForSession(caller, runningSession))
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        if (runningSession.State == SandboxInstanceState.Restarting)
        {
            return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
        }

        if (runningSession.AgentHealth != GuestAgentHealth.Healthy)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", runningSession.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        string outputPath;
        bool writeAsCaller;
        try
        {
            (outputPath, writeAsCaller) = ResolveMemoryDumpOutputPath(
                _configStore.DataRootPath,
                runningSession.Name,
                dumpRequest.ProcessId,
                dumpRequest.OutputFilePath,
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

        string guestDumpPath;
        if (writeAsCaller)
        {
            FileStream destinationStream;
            try
            {
                destinationStream = SafeHostFileAccess.OpenFileStreamAsCaller(
                    caller,
                    outputPath,
                    FileMode.Create,
                    FileAccess.Write,
                    FileShare.None,
                    bufferSize: CopyBufferSizeBytes,
                    options: FileOptions.Asynchronous,
                    createParentDirectory: true);
            }
            catch (Exception ex) when (ex is ArgumentException or UnauthorizedAccessException)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }

            bool dumpCompleted = false;
            try
            {
                await using (destinationStream.ConfigureAwait(false))
                {
                    GuestControlClient.EnsureHostFreeSpaceReserve(outputPath, MinHostFreeDiskReserveBytes);

                    guestDumpPath = await _guestControlClient
                        .DumpProcessMemoryAsync(runningSession.RuntimeVmId, dumpRequest.ProcessId, cancellationToken)
                        .ConfigureAwait(false);

                    await _guestControlClient
                        .ReadFileToStreamAsync(
                            runningSession.RuntimeVmId,
                            guestDumpPath,
                            destinationStream,
                            deleteAfterRead: true,
                            maxBytes: MaxMemoryDumpBytes,
                            overallTimeout: s_memoryDumpTransferTimeout,
                            onPeriodicFreeSpaceCheck: () => GuestControlClient.EnsureHostFreeSpaceReserve(outputPath, MinHostFreeDiskReserveBytes),
                            cancellationToken: cancellationToken)
                        .ConfigureAwait(false);

                    dumpCompleted = true;
                }
            }
            finally
            {
                if (!dumpCompleted)
                {
                    TryDeleteCallerFileBestEffort(caller, outputPath);
                }
            }
        }
        else
        {
            guestDumpPath = await _guestControlClient
                .DumpProcessMemoryAsync(runningSession.RuntimeVmId, dumpRequest.ProcessId, cancellationToken)
                .ConfigureAwait(false);

            await _guestControlClient
                .ReadFileAsync(
                    runningSession.RuntimeVmId,
                    guestDumpPath,
                    outputPath,
                    deleteAfterRead: true,
                    maxBytes: MaxMemoryDumpBytes,
                    overallTimeout: s_memoryDumpTransferTimeout,
                    cancellationToken: cancellationToken)
                .ConfigureAwait(false);
        }

        string pidText = dumpRequest.ProcessId.ToString(CultureInfo.InvariantCulture);
        _activityLog?.Record(
            ActivityCategory.Sandbox,
            ActivitySeverity.Success,
            SandvisorLocalizer.Format("Activity.MemoryDumped", pidText),
            Path.GetFileName(outputPath),
            trimmedId,
            titleKey: "Activity.MemoryDumped",
            titleArgs: [pidText],
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"sandboxId={trimmedId}\npid={dumpRequest.ProcessId}\nguestDumpPath={guestDumpPath}\nhostDumpPath={outputPath}\nsize={HostEnvironmentService.FormatFileSizeForTrace(outputPath)}"),
            ownerSid: runningSession.OwnerSid);

        LogMemoryDumpExtracted(_logger, trimmedId, dumpRequest.ProcessId, outputPath);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            MemoryDumpPath: outputPath);
    }

    private static List<string> ResolveArtifactGuestPaths(
        IReadOnlyList<string>? explicitGuestPaths,
        SandboxTelemetryDatabase? db,
        bool hasDiskBacking = true)
    {
        List<string> paths = [];
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        int maxCandidates = MaxArtifactExtractCount + 1;

        if (explicitGuestPaths is { Count: > 0 })
        {
            for (int i = 0; i < explicitGuestPaths.Count && paths.Count < maxCandidates; i++)
            {
                string? raw = explicitGuestPaths[i];
                if (string.IsNullOrWhiteSpace(raw))
                {
                    continue;
                }

                string cleaned = raw.Trim().Trim('"');
                if (cleaned.Length > 0 && seen.Add(cleaned))
                {
                    paths.Add(cleaned);
                }
            }

            return paths;
        }

        if (db is null)
        {
            return paths;
        }

        List<string> dbPaths = db.GetExtractableArtifactPaths(maxCandidates, hasDiskBacking);
        for (int i = 0; i < dbPaths.Count && paths.Count < maxCandidates; i++)
        {
            string cleaned = dbPaths[i].Trim();
            if (cleaned.Length > 0 && seen.Add(cleaned))
            {
                paths.Add(cleaned);
            }
        }

        return paths;
    }

    internal static string? TryMapGuestPathIntoVolume(string volumeRootPath, string guestPath)
    {
        if (string.IsNullOrWhiteSpace(volumeRootPath) || string.IsNullOrWhiteSpace(guestPath))
        {
            return null;
        }

        string normalizedGuest = guestPath.Trim().Trim('"').Replace('/', '\\');
        for (int i = 0; i < normalizedGuest.Length; i++)
        {
            if (normalizedGuest[i] < 0x20)
            {
                return null;
            }
        }

        if (normalizedGuest.Length >= 2 && normalizedGuest[1] == ':')
        {
            normalizedGuest = normalizedGuest[2..];
        }

        normalizedGuest = normalizedGuest.TrimStart('\\');
        if (string.IsNullOrWhiteSpace(normalizedGuest))
        {
            return null;
        }

        string[] segments = normalizedGuest.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length == 0)
        {
            return null;
        }

        for (int i = 0; i < segments.Length; i++)
        {
            if (string.Equals(segments[i], "..", StringComparison.Ordinal)
                || string.Equals(segments[i], ".", StringComparison.Ordinal)
                || segments[i].Contains(':', StringComparison.Ordinal))
            {
                return null;
            }
        }

        string normalizedFullRoot = Path.GetFullPath(volumeRootPath);
        string fullRoot = Path.EndsInDirectorySeparator(normalizedFullRoot)
            ? normalizedFullRoot
            : normalizedFullRoot + Path.DirectorySeparatorChar;
        string combined = Path.Combine(fullRoot, normalizedGuest);
        string fullCombined = Path.GetFullPath(combined);

        return fullCombined.StartsWith(fullRoot, StringComparison.OrdinalIgnoreCase)
            ? fullCombined
            : null;
    }

    /// <summary>
    /// Adds the requested memory captures from the host and returns the paths that belong to the guest. Paths in
    /// the service's own data folder never reach the guest client or the offline volume.
    /// </summary>
    private List<string> AddHostMemoryCaptures(
        ArtifactExportArchive archive,
        string sandboxId,
        List<string> requestedPaths)
    {
        string dataRootPath = Path.GetFullPath(_configStore.DataRootPath);
        string telemetryDirPath = Path.Combine(dataRootPath, "telemetry");
        string allMemoryCapturesRoot = Path.Combine(telemetryDirPath, MemoryCapturesDirectoryName);
        string captureDir = GetSandboxMemoryCapturesDirectoryPath(sandboxId);
        ConvertLegacyMemoryCapturesLocked(sandboxId);

        List<string> guestPaths = [];
        foreach (string path in requestedPaths)
        {
            if (!ResourceIdValidator.IsPathWithinDirectory(path, captureDir))
            {
                if (ResourceIdValidator.IsPathWithinDirectory(path, dataRootPath)
                    || ResourceIdValidator.IsPathWithinDirectory(path, allMemoryCapturesRoot))
                {
                    archive.Skip(path, "Blocked host data path");
                }
                else
                {
                    guestPaths.Add(path);
                }

                continue;
            }

            try
            {
                if (!TryValidateHostMemoryCaptureFile(
                    telemetryDirPath,
                    allMemoryCapturesRoot,
                    captureDir,
                    path,
                    out string? verifiedHostPath,
                    out string? rejectionReason,
                    out bool isMissing))
                {
                    archive.Skip(path, rejectionReason!, mayBeBlockedByHostSecurity: isMissing);
                    continue;
                }

                var file = new FileInfo(verifiedHostPath!);
                AddArtifactWithinItemLimit(
                    archive,
                    path,
                    Math.Max(0, file.Length - MemoryCaptureFile.HeaderBytes),
                    file.LastWriteTimeUtc,
                    limit => new MemoryStream(MemoryCaptureFile.Read(verifiedHostPath!, limit), writable: false));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                LogArtifactExtractionSkipped(_logger, sandboxId, path, ex);
                archive.Skip(path, ex.Message);
            }
        }

        return guestPaths;
    }

    private void AddRunningGuestFiles(
        ArtifactExportArchive archive,
        Guid runtimeVmId,
        List<string> guestPaths,
        CancellationToken cancellationToken)
    {
        foreach (string guestPath in guestPaths)
        {
            AddArtifactWithinItemLimit(
                archive,
                guestPath,
                sizeHint: 0,
                DateTimeOffset.UtcNow,
                limit => GuestFileReadStream.Open(
                    (destination, transferToken) => _guestControlClient.ReadFileToStreamAsync(
                        runtimeVmId,
                        guestPath,
                        destination,
                        maxBytes: limit,
                        cancellationToken: transferToken),
                    cancellationToken));
        }
    }

    private void AddOfflineGuestFiles(
        ArtifactExportArchive archive,
        IOfflineVolumeMount mountedVolume,
        List<string> guestPaths)
    {
        string normalizedVolumeRoot = Path.GetFullPath(mountedVolume.VolumeRootPath);
        string fullVolumeRoot = Path.EndsInDirectorySeparator(normalizedVolumeRoot)
            ? normalizedVolumeRoot
            : normalizedVolumeRoot + Path.DirectorySeparatorChar;

        foreach (string guestPath in guestPaths)
        {
            try
            {
                string? sourcePath = TryMapGuestPathIntoVolume(fullVolumeRoot, guestPath);
                if (string.IsNullOrWhiteSpace(sourcePath))
                {
                    archive.Skip(guestPath, "Not found on offline disk");
                    continue;
                }

                if (VhdxOfflineDiffer.ContainsReparsePointInRelativePath(fullVolumeRoot, sourcePath[fullVolumeRoot.Length..]))
                {
                    archive.Skip(guestPath, "Blocked reparse point");
                    continue;
                }

                var file = new FileInfo(sourcePath);
                if (!file.Exists)
                {
                    archive.Skip(guestPath, "Not found on offline disk");
                    continue;
                }

                AddArtifactWithinItemLimit(
                    archive,
                    guestPath,
                    file.Length,
                    file.LastWriteTimeUtc,
                    limit => OpenOfflineGuestFile(mountedVolume, sourcePath, limit));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
            {
                archive.Skip(guestPath, ex.Message);
            }
        }
    }

    private static Stream OpenOfflineGuestFile(IOfflineVolumeMount volume, string path, long maxBytes)
    {
        Stream stream = volume.OpenRead(path);
        if (stream.Length > maxBytes)
        {
            long length = stream.Length;
            stream.Dispose();
            throw new IOException($"The file ({length} bytes) exceeds the maximum allowed extraction limit ({maxBytes} bytes).");
        }

        return stream;
    }

    private static void AddArtifactWithinItemLimit(
        ArtifactExportArchive archive,
        string guestPath,
        long sizeHint,
        DateTimeOffset timestampUtc,
        Func<long, Stream> open)
    {
        if (archive.CandidateCount >= MaxArtifactExtractCount)
        {
            archive.Skip(guestPath, "Exceeded artifact item limit");
            return;
        }

        archive.Add(guestPath, sizeHint, timestampUtc, open);
    }

    private static void WriteArtifactArchive(
        ArtifactExportArchive archive,
        string zipPath,
        CancellationToken cancellationToken)
    {
        GuestControlClient.EnsureHostFreeSpaceReserve(zipPath, MinHostFreeDiskReserveBytes);
        using var output = new FileStream(
            zipPath,
            FileMode.CreateNew,
            FileAccess.ReadWrite,
            FileShare.None,
            bufferSize: CopyBufferSizeBytes);
        long writtenSinceSpaceCheck = 0;
        archive.Write(
            output,
            onWriting: count =>
            {
                writtenSinceSpaceCheck += count;
                if (writtenSinceSpaceCheck >= FreeSpaceCheckIntervalBytes)
                {
                    GuestControlClient.EnsureHostFreeSpaceReserve(zipPath, MinHostFreeDiskReserveBytes);
                    writtenSinceSpaceCheck = 0;
                }
            },
            cancellationToken);
    }

    internal static async Task<IOfflineVolumeMount> AttachVhdxReadOnlyAsync(
        string vhdxPath,
        CancellationToken cancellationToken)
    {
        ReadOnlyVhdxVolumeMount mount = await ReadOnlyVhdxVolumeMount
            .AttachAsync(vhdxPath, cancellationToken)
            .ConfigureAwait(false);
        return new ReadOnlyVhdxVolumeAdapter(mount, new NtfsVolumeReader(mount.VolumeRootPath));
    }

    private static (string OutputPath, bool WriteAsCaller) ResolveArtifactZipOutputPath(
        string dataRootPath,
        string sandboxName,
        string? requestedPath,
        CallerIdentityInfo caller)
    {
        string safeName = SanitizeFileName(sandboxName);
        string defaultFileName = string.Create(
            CultureInfo.InvariantCulture,
            $"Sandvisor-Artifacts-{safeName}-{DateTime.Now:yyyyMMdd-HHmmss}.zip");

        return ServiceRequestHelpers.ResolveCallerExportOutputPath(
            dataRootPath,
            ArtifactsDirectoryName,
            defaultFileName,
            expectedExtension: ".zip",
            requestedPath,
            caller);
    }

    private static (string OutputPath, bool WriteAsCaller) ResolveMemoryDumpOutputPath(
        string dataRootPath,
        string sandboxName,
        int processId,
        string? requestedPath,
        CallerIdentityInfo caller)
    {
        string safeName = SanitizeFileName(sandboxName);
        string defaultFileName = string.Create(
            CultureInfo.InvariantCulture,
            $"Sandvisor-Dump-{safeName}-PID{processId}-{DateTime.Now:yyyyMMdd-HHmmss}.dmp");

        return ServiceRequestHelpers.ResolveCallerExportOutputPath(
            dataRootPath,
            DumpsDirectoryName,
            defaultFileName,
            expectedExtension: ".dmp",
            requestedPath,
            caller);
    }

    private static void TryDeleteCallerFileBestEffort(CallerIdentityInfo caller, string filePath)
    {
        try
        {
            ProcessTokenHelper.RunAsCaller(caller, () =>
            {
                if (File.Exists(filePath))
                {
                    File.Delete(filePath);
                }
            });
        }
        catch (IOException)
        {
            // Best-effort cleanup.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup.
        }
    }

    internal static string SanitizeFileName(string rawName)
    {
        if (string.IsNullOrWhiteSpace(rawName))
        {
            return "sandbox";
        }

        char[] invalid = Path.GetInvalidFileNameChars();
        var sb = new StringBuilder(rawName.Length);
        for (int i = 0; i < rawName.Length; i++)
        {
            char c = rawName[i];
            if (Array.IndexOf(invalid, c) >= 0 || c is ' ' or '/' or '\\')
            {
                sb.Append('_');
            }
            else
            {
                sb.Append(c);
            }
        }

        string sanitized = sb.ToString().Trim('_');
        return sanitized.Length > 0 ? sanitized : "sandbox";
    }

    [LoggerMessage(
        EventId = 2322,
        Level = LogLevel.Warning,
        Message = "Skipped extracting artifact '{GuestPath}' from sandbox {SandboxId}.")]
    private static partial void LogArtifactExtractionSkipped(
        ILogger logger,
        string sandboxId,
        string guestPath,
        Exception exception);

    [LoggerMessage(
        EventId = 2323,
        Level = LogLevel.Debug,
        Message = "Extracted {ArtifactCount} artifact(s) ({SkippedCount} skipped) from sandbox {SandboxId} to '{OutputZipPath}'.")]
    private static partial void LogArtifactsExtracted(
        ILogger logger,
        string sandboxId,
        int artifactCount,
        int skippedCount,
        string outputZipPath);

    [LoggerMessage(
        EventId = 2324,
        Level = LogLevel.Debug,
        Message = "Completed offline VHDX diff scan for sandbox {SandboxId} ('{VhdxPath}'): {FileCount} file artifact(s).")]
    private static partial void LogOfflineDiskScanCompleted(
        ILogger logger,
        string sandboxId,
        string vhdxPath,
        int fileCount);

    [LoggerMessage(
        EventId = 2329,
        Level = LogLevel.Warning,
        Message = "The offline disk scan of sandbox {SandboxId} could not read {UnreadFileCount} file(s). First error: {FirstReadError}")]
    private static partial void LogOfflineDiskFilesUnread(
        ILogger logger,
        string sandboxId,
        int unreadFileCount,
        string? firstReadError);

    [LoggerMessage(
        EventId = 2325,
        Level = LogLevel.Debug,
        Message = "Extracted process memory dump for sandbox {SandboxId} PID {ProcessId} to '{OutputPath}'.")]
    private static partial void LogMemoryDumpExtracted(
        ILogger logger,
        string sandboxId,
        int processId,
        string outputPath);
}
