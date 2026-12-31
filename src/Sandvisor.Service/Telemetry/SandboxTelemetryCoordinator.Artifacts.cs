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
    private sealed class ReadOnlyVhdxVolumeAdapter(ReadOnlyVhdxVolumeMount mount) : IOfflineVolumeMount
    {
        public string VolumeRootPath => mount.VolumeRootPath;

        public void Dispose() => mount.Dispose();
    }

    private sealed record StagedArtifact(
        string OriginalGuestPath,
        string StagedHostPath,
        string LeafFileName,
        long SizeBytes,
        string Sha256,
        DateTimeOffset TimestampUtc);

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
                    $"sandboxId={profile.Id}\nvhdx={profile.ActiveVhdxPath}\nfileArtifacts={diff.Files.Count}"),
                ownerSid: profile.OwnerSid);

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                Telemetry: snapshot,
                TelemetrySummary: summary);
        }
    }

    /// <summary>
    /// Runs offline VHDX forensic diff on a freshly stopped running session BEFORE ephemeral disk deletion
    /// and BEFORE stop/archive final report generation, so both Ephemeral and Persistent sandboxes receive
    /// full offline disk artifacts and static profiles in their final report when ending analysis.
    /// </summary>
    public async Task RunOfflineDiskScanForTeardownSessionAsync(
        ActiveSandboxSession session,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(session);

        if (string.IsNullOrWhiteSpace(session.VhdxPath)
            || !ResourceIdValidator.IsPathWithinDirectory(session.VhdxPath, _configStore.DataRootPath)
            || !File.Exists(session.VhdxPath))
        {
            return;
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
                $"sandboxId={session.SandboxId}\nvhdx={session.VhdxPath}\nfileArtifacts={diff.Files.Count}\ntrigger=EndSandboxAnalysis"),
            ownerSid: session.OwnerSid);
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

            string stagingDir = DirectoryAclHelper.CreateSecureAdminTempDirectory("sandvisor-artifacts");

            List<StagedArtifact> stagedArtifacts = [];
            List<string> skippedEntries = [];
            int omittedSkippedCount = 0;

            void RecordSkippedEntry(string entry)
            {
                if (skippedEntries.Count < MaxManifestSkippedEntries)
                {
                    skippedEntries.Add(entry);
                }
                else
                {
                    omittedSkippedCount++;
                }
            }

            try
            {
                long remainingBatchBytes = MaxArtifactBatchBytes;
                string dataRootPath = Path.GetFullPath(_configStore.DataRootPath);
                string telemetryDirPath = Path.Combine(dataRootPath, "telemetry");
                string allMemoryCapturesRoot = Path.Combine(telemetryDirPath, MemoryCapturesDirectoryName);
                string captureDir = GetSandboxMemoryCapturesDirectoryPath(trimmedId);

                List<(int Index, string GuestPath)> guestOnlyPaths = [];

                // Classify and handle host-staged memcaptures/ directly on the host (for BOTH running
                // and stopped sandboxes) and NEVER forward any _dataRootPath / memcaptures path to
                // the guest control client or offline VHDX volume mapper.
                for (int i = 0; i < requestedGuestPaths.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string candidatePath = requestedGuestPaths[i];

                    if (ResourceIdValidator.IsPathWithinDirectory(candidatePath, captureDir))
                    {
                        if (stagedArtifacts.Count >= MaxArtifactExtractCount)
                        {
                            RecordSkippedEntry($"{candidatePath} (Exceeded artifact item limit)");
                            continue;
                        }

                        if (remainingBatchBytes <= 0)
                        {
                            RecordSkippedEntry($"{candidatePath} (Exceeded artifact batch size limit)");
                            continue;
                        }

                        try
                        {
                            if (!TryValidateHostMemoryCaptureFile(
                                telemetryDirPath,
                                allMemoryCapturesRoot,
                                captureDir,
                                candidatePath,
                                out string? verifiedHostPath,
                                out string? rejectionReason))
                            {
                                RecordSkippedEntry($"{candidatePath} ({rejectionReason})");
                                continue;
                            }

                            string stagedFile = Path.Combine(stagingDir, $"item-{i:D4}.bin");
                            DateTime lastWriteUtc = File.GetLastWriteTimeUtc(verifiedHostPath!);
                            long perFileLimit = Math.Min(MaxArtifactFileBytes, remainingBatchBytes);
                            await CopyFileAsync(verifiedHostPath!, stagedFile, perFileLimit, cancellationToken)
                                .ConfigureAwait(false);

                            StagedArtifact artifact = await BuildStagedArtifactMetadataAsync(
                                candidatePath,
                                stagedFile,
                                new DateTimeOffset(DateTime.SpecifyKind(lastWriteUtc, DateTimeKind.Utc)),
                                cancellationToken).ConfigureAwait(false);
                            long chargedBytes = Math.Max(MinArtifactBudgetChargeBytes, artifact.SizeBytes);
                            remainingBatchBytes = Math.Max(0L, remainingBatchBytes - chargedBytes);
                            stagedArtifacts.Add(artifact);
                        }
                        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                        {
                            throw;
                        }
                        catch (Exception ex) when (ex is IOException
                            or UnauthorizedAccessException
                            or ArgumentException
                            or NotSupportedException
                            or PathTooLongException)
                        {
                            LogArtifactExtractionSkipped(_logger, trimmedId, candidatePath, ex);
                            RecordSkippedEntry($"{candidatePath} ({ex.Message})");
                        }

                        continue;
                    }

                    if (ResourceIdValidator.IsPathWithinDirectory(candidatePath, dataRootPath)
                        || ResourceIdValidator.IsPathWithinDirectory(candidatePath, allMemoryCapturesRoot))
                    {
                        RecordSkippedEntry($"{candidatePath} (Blocked host data path)");
                        continue;
                    }

                    guestOnlyPaths.Add((i, candidatePath));
                }

                if (guestOnlyPaths.Count > 0)
                {
                    if (isRunning)
                    {
                        for (int idx = 0; idx < guestOnlyPaths.Count; idx++)
                        {
                            cancellationToken.ThrowIfCancellationRequested();
                            (int i, string guestPath) = guestOnlyPaths[idx];
                            if (stagedArtifacts.Count >= MaxArtifactExtractCount)
                            {
                                RecordSkippedEntry($"{guestPath} (Exceeded artifact item limit)");
                                continue;
                            }

                            if (remainingBatchBytes <= 0)
                            {
                                RecordSkippedEntry($"{guestPath} (Exceeded artifact batch size limit)");
                                continue;
                            }

                            string stagedFile = Path.Combine(stagingDir, $"item-{i:D4}.bin");

                            try
                            {
                                long perFileLimit = Math.Min(MaxArtifactFileBytes, remainingBatchBytes);
                                await _guestControlClient
                                    .ReadFileAsync(
                                        runningSession!.RuntimeVmId,
                                        guestPath,
                                        stagedFile,
                                        maxBytes: perFileLimit,
                                        cancellationToken: cancellationToken)
                                    .ConfigureAwait(false);

                                StagedArtifact artifact = await BuildStagedArtifactMetadataAsync(
                                    guestPath,
                                    stagedFile,
                                    DateTimeOffset.UtcNow,
                                    cancellationToken).ConfigureAwait(false);
                                long chargedBytes = Math.Max(MinArtifactBudgetChargeBytes, artifact.SizeBytes);
                                remainingBatchBytes = Math.Max(0L, remainingBatchBytes - chargedBytes);
                                stagedArtifacts.Add(artifact);
                            }
                            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                            {
                                throw;
                            }
                            catch (Exception ex) when (ex is IOException
                                or InvalidDataException
                                or TimeoutException
                                or InvalidOperationException
                                or UnauthorizedAccessException
                                or ArgumentException
                                or NotSupportedException
                                or PathTooLongException)
                            {
                                LogArtifactExtractionSkipped(_logger, trimmedId, guestPath, ex);
                                RecordSkippedEntry($"{guestPath} ({ex.Message})");
                            }
                        }
                    }
                    else
                    {
                        string activeVhdxPath = profile?.ActiveVhdxPath ?? string.Empty;
                        if (string.IsNullOrWhiteSpace(activeVhdxPath)
                            || !ResourceIdValidator.IsPathWithinDirectory(activeVhdxPath, _configStore.DataRootPath)
                            || !File.Exists(activeVhdxPath))
                        {
                            if (stagedArtifacts.Count == 0)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.NoExtractableArtifacts"),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }

                            for (int idx = 0; idx < guestOnlyPaths.Count; idx++)
                            {
                                RecordSkippedEntry($"{guestOnlyPaths[idx].GuestPath} (Offline disk unavailable)");
                            }
                        }
                        else
                        {
                            using IOfflineVolumeMount mountedVolume = await _openOfflineVolumeAsync(activeVhdxPath, cancellationToken)
                                .ConfigureAwait(false);

                            string normalizedVolumeRoot = Path.GetFullPath(mountedVolume.VolumeRootPath);
                            string fullVolumeRoot = Path.EndsInDirectorySeparator(normalizedVolumeRoot)
                                ? normalizedVolumeRoot
                                : normalizedVolumeRoot + Path.DirectorySeparatorChar;

                            for (int idx = 0; idx < guestOnlyPaths.Count; idx++)
                            {
                                cancellationToken.ThrowIfCancellationRequested();
                                (int i, string guestPath) = guestOnlyPaths[idx];
                                if (stagedArtifacts.Count >= MaxArtifactExtractCount)
                                {
                                    RecordSkippedEntry($"{guestPath} (Exceeded artifact item limit)");
                                    continue;
                                }

                                try
                                {
                                    string? resolvedSourcePath = TryMapGuestPathIntoVolume(fullVolumeRoot, guestPath);
                                    if (string.IsNullOrWhiteSpace(resolvedSourcePath))
                                    {
                                        RecordSkippedEntry($"{guestPath} (Not found on offline disk)");
                                        continue;
                                    }

                                    string relativeTargetPath = resolvedSourcePath[fullVolumeRoot.Length..];
                                    if (VhdxOfflineDiffer.ContainsReparsePointInRelativePath(fullVolumeRoot, relativeTargetPath))
                                    {
                                        RecordSkippedEntry($"{guestPath} (Blocked reparse point)");
                                        continue;
                                    }

                                    if (!File.Exists(resolvedSourcePath))
                                    {
                                        RecordSkippedEntry($"{guestPath} (Not found on offline disk)");
                                        continue;
                                    }

                                    if (remainingBatchBytes <= 0)
                                    {
                                        RecordSkippedEntry($"{guestPath} (Exceeded artifact batch size limit)");
                                        continue;
                                    }

                                    string stagedFile = Path.Combine(stagingDir, $"item-{i:D4}.bin");
                                    DateTime lastWriteUtc = File.GetLastWriteTimeUtc(resolvedSourcePath);
                                    long perFileLimit = Math.Min(MaxArtifactFileBytes, remainingBatchBytes);
                                    await CopyFileAsync(resolvedSourcePath, stagedFile, perFileLimit, cancellationToken)
                                        .ConfigureAwait(false);

                                    StagedArtifact artifact = await BuildStagedArtifactMetadataAsync(
                                        guestPath,
                                        stagedFile,
                                        new DateTimeOffset(DateTime.SpecifyKind(lastWriteUtc, DateTimeKind.Utc)),
                                        cancellationToken).ConfigureAwait(false);
                                    long chargedBytes = Math.Max(MinArtifactBudgetChargeBytes, artifact.SizeBytes);
                                    remainingBatchBytes = Math.Max(0L, remainingBatchBytes - chargedBytes);
                                    stagedArtifacts.Add(artifact);
                                }
                                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                                {
                                    throw;
                                }
                                catch (Exception ex) when (ex is IOException
                                    or UnauthorizedAccessException
                                    or ArgumentException
                                    or NotSupportedException
                                    or PathTooLongException)
                                {
                                    LogArtifactExtractionSkipped(_logger, trimmedId, guestPath, ex);
                                    RecordSkippedEntry($"{guestPath} ({ex.Message})");
                                }
                            }
                        }
                    }
                }

                if (stagedArtifacts.Count == 0)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.NoExtractableArtifacts"));
                }

                string stagedZipPath = Path.Combine(stagingDir, "artifacts.zip");
                await PackageArtifactsZipAsync(
                    stagedZipPath,
                    trimmedId,
                    sandboxName,
                    stagedArtifacts,
                    skippedEntries,
                    omittedSkippedCount,
                    cancellationToken).ConfigureAwait(false);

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
                    $"sandboxId={trimmedId}\nzipPath={outputZipPath}\nartifactCount={stagedArtifacts.Count}\nskippedCount={skippedEntries.Count}"),
                ownerSid: runningSession?.OwnerSid ?? profile?.OwnerSid);

            LogArtifactsExtracted(_logger, trimmedId, stagedArtifacts.Count, skippedEntries.Count, outputZipPath);
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                ExtractedArtifactPath: outputZipPath);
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

    private static async Task CopyFileAsync(
        string sourcePath,
        string destinationPath,
        long maxBytes,
        CancellationToken cancellationToken)
    {
        GuestControlClient.EnsureHostFreeSpaceReserve(destinationPath, MinHostFreeDiskReserveBytes);

        var sourceInfo = new FileInfo(sourcePath);
        if (sourceInfo.Length > maxBytes)
        {
            throw new IOException(
                $"File '{sourcePath}' ({sourceInfo.Length} bytes) exceeds the maximum allowed extraction limit ({maxBytes} bytes).");
        }

        await using var sourceStream = new FileStream(
            sourcePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: CopyBufferSizeBytes,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        await using var destStream = new FileStream(
            destinationPath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: CopyBufferSizeBytes,
            FileOptions.Asynchronous);

        byte[] buffer = new byte[CopyBufferSizeBytes];
        long totalCopied = 0;
        long copiedSinceSpaceCheck = 0;
        while (true)
        {
            int bytesRead = await sourceStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
            if (bytesRead <= 0)
            {
                break;
            }

            totalCopied += bytesRead;
            if (totalCopied > maxBytes)
            {
                throw new IOException(
                    $"File '{sourcePath}' exceeded the maximum allowed extraction limit ({maxBytes} bytes) during copy.");
            }

            copiedSinceSpaceCheck += bytesRead;
            if (copiedSinceSpaceCheck >= FreeSpaceCheckIntervalBytes)
            {
                GuestControlClient.EnsureHostFreeSpaceReserve(destinationPath, MinHostFreeDiskReserveBytes);
                copiedSinceSpaceCheck = 0;
            }

            await destStream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
        }

        await destStream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    private static async Task<StagedArtifact> BuildStagedArtifactMetadataAsync(
        string originalGuestPath,
        string stagedHostPath,
        DateTimeOffset timestampUtc,
        CancellationToken cancellationToken)
    {
        var fileInfo = new FileInfo(stagedHostPath);
        await using var stream = new FileStream(
            stagedHostPath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.Read,
            bufferSize: CopyBufferSizeBytes,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        string sha256 = Convert.ToHexStringLower(hash);
        string leafName = Path.GetFileName(originalGuestPath.Replace('/', '\\'));
        if (string.IsNullOrWhiteSpace(leafName))
        {
            leafName = "artifact.bin";
        }

        return new StagedArtifact(
            OriginalGuestPath: originalGuestPath,
            StagedHostPath: stagedHostPath,
            LeafFileName: leafName,
            SizeBytes: fileInfo.Length,
            Sha256: sha256,
            TimestampUtc: timestampUtc);
    }

    private static async Task PackageArtifactsZipAsync(
        string outputZipPath,
        string sandboxId,
        string sandboxName,
        List<StagedArtifact> artifacts,
        List<string> skippedEntries,
        int omittedSkippedCount,
        CancellationToken cancellationToken)
    {
        string? parentDir = Path.GetDirectoryName(outputZipPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        string tempZipPath = outputZipPath + string.Create(CultureInfo.InvariantCulture, $".{Guid.NewGuid():N}.tmp");
        GuestControlClient.EnsureHostFreeSpaceReserve(tempZipPath, MinHostFreeDiskReserveBytes);

        try
        {
            var entryNames = new string[artifacts.Count];
            long zippedBytesSinceSpaceCheck = 0;

            await using (var zipStream = new FileStream(
                tempZipPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: CopyBufferSizeBytes))
            using (var archive = new ZipArchive(
                zipStream,
                ZipArchiveMode.Create,
                leaveOpen: false,
                entryNameEncoding: Encoding.UTF8))
            {
                byte[] copyBuffer = new byte[CopyBufferSizeBytes];
                for (int i = 0; i < artifacts.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    StagedArtifact artifact = artifacts[i];
                    int index = i + 1;
                    string safeLeaf = SanitizeFileName(artifact.LeafFileName);
                    string entryName = string.Create(CultureInfo.InvariantCulture, $"files/{index:D3}_{safeLeaf}.artifact");
                    entryNames[i] = entryName;

                    ZipArchiveEntry fileEntry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
                    await using (Stream entryStream = fileEntry.Open())
                    await using (var sourceStream = new FileStream(
                        artifact.StagedHostPath,
                        FileMode.Open,
                        FileAccess.Read,
                        FileShare.Read,
                        bufferSize: CopyBufferSizeBytes,
                        FileOptions.Asynchronous | FileOptions.SequentialScan))
                    {
                        while (true)
                        {
                            int read = await sourceStream.ReadAsync(copyBuffer, cancellationToken).ConfigureAwait(false);
                            if (read <= 0)
                            {
                                break;
                            }

                            zippedBytesSinceSpaceCheck += read;
                            if (zippedBytesSinceSpaceCheck >= FreeSpaceCheckIntervalBytes)
                            {
                                GuestControlClient.EnsureHostFreeSpaceReserve(tempZipPath, MinHostFreeDiskReserveBytes);
                                zippedBytesSinceSpaceCheck = 0;
                            }

                            await entryStream.WriteAsync(copyBuffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
                        }
                    }
                }

                // Stream manifest.txt directly into the ZIP entry (never materializing a giant StringBuilder)
                // and neutralize CR/LF/ANSI/bidi characters on guest-controlled strings to prevent line forging.
                ZipArchiveEntry manifestEntry = archive.CreateEntry("manifest.txt", CompressionLevel.Optimal);
                await using Stream manifestStream = manifestEntry.Open();
                await using var manifestWriter = new StreamWriter(manifestStream, s_utf8NoBom, bufferSize: 16384, leaveOpen: false);

                await manifestWriter.WriteLineAsync("Sandvisor Extracted Artifacts Manifest").ConfigureAwait(false);
                await manifestWriter.WriteLineAsync("======================================").ConfigureAwait(false);
                await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"SandboxId: {DiagnosticExceptionFormatter.SanitizeInlineText(sandboxId)}")).ConfigureAwait(false);
                await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"SandboxName: {DiagnosticExceptionFormatter.SanitizeInlineText(sandboxName)}")).ConfigureAwait(false);
                await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"ExportedAtUtc: {DateTimeOffset.UtcNow:O}")).ConfigureAwait(false);
                await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"ExtractedCount: {artifacts.Count}")).ConfigureAwait(false);
                await manifestWriter.WriteLineAsync("Note: Files are stored with a .artifact suffix to prevent accidental host execution.").ConfigureAwait(false);
                await manifestWriter.WriteLineAsync().ConfigureAwait(false);

                for (int i = 0; i < artifacts.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    StagedArtifact artifact = artifacts[i];
                    int index = i + 1;
                    await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"[{index:D3}] {DiagnosticExceptionFormatter.SanitizeInlineText(entryNames[i])}")).ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"  OriginalGuestPath: {DiagnosticExceptionFormatter.SanitizeInlineText(artifact.OriginalGuestPath)}")).ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"  SizeBytes: {artifact.SizeBytes}")).ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"  Sha256: {DiagnosticExceptionFormatter.SanitizeInlineText(artifact.Sha256)}")).ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync(string.Create(CultureInfo.InvariantCulture, $"  TimestampUtc: {artifact.TimestampUtc:O}")).ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync().ConfigureAwait(false);
                }

                if (skippedEntries.Count > 0 || omittedSkippedCount > 0)
                {
                    await manifestWriter.WriteLineAsync("Skipped Paths").ConfigureAwait(false);
                    await manifestWriter.WriteLineAsync("-------------").ConfigureAwait(false);
                    for (int i = 0; i < skippedEntries.Count; i++)
                    {
                        await manifestWriter.WriteLineAsync($"- {DiagnosticExceptionFormatter.SanitizeInlineText(skippedEntries[i])}").ConfigureAwait(false);
                    }

                    if (omittedSkippedCount > 0)
                    {
                        await manifestWriter.WriteLineAsync(
                            string.Create(CultureInfo.InvariantCulture, $"... and {omittedSkippedCount} additional skipped path(s) omitted.")).ConfigureAwait(false);
                    }
                }

                await manifestWriter.FlushAsync(cancellationToken).ConfigureAwait(false);
            }

            File.Move(tempZipPath, outputZipPath, overwrite: true);
        }
        catch
        {
            HostEnvironmentService.TryDeleteFileBestEffort(tempZipPath);
            throw;
        }
    }

    private static async Task<IOfflineVolumeMount> AttachVhdxReadOnlyAsync(
        string vhdxPath,
        CancellationToken cancellationToken)
    {
        ReadOnlyVhdxVolumeMount mount = await ReadOnlyVhdxVolumeMount
            .AttachAsync(vhdxPath, cancellationToken)
            .ConfigureAwait(false);
        return new ReadOnlyVhdxVolumeAdapter(mount);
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

    private static string SanitizeFileName(string rawName)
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
        EventId = 2325,
        Level = LogLevel.Debug,
        Message = "Extracted process memory dump for sandbox {SandboxId} PID {ProcessId} to '{OutputPath}'.")]
    private static partial void LogMemoryDumpExtracted(
        ILogger logger,
        string sandboxId,
        int processId,
        string outputPath);
}
