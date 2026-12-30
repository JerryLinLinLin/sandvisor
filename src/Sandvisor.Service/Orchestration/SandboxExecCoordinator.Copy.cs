using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading.Channels;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Core.Storage;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxExecCoordinator
{
    public async Task<IpcResponse> HandleCopySandboxFilesAsync(
        string requestId,
        CopySandboxFilesRequest? copyReq,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (copyReq is null
            || string.IsNullOrWhiteSpace(copyReq.SandboxId)
            || string.IsNullOrWhiteSpace(copyReq.Direction)
            || string.IsNullOrWhiteSpace(copyReq.SourcePath)
            || string.IsNullOrWhiteSpace(copyReq.DestinationPath))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string direction = copyReq.Direction.Trim().ToLowerInvariant();
        if (direction is not (CopyDirections.ToSandbox or CopyDirections.FromSandbox))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Unsupported copy direction '{copyReq.Direction}'.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        (ActiveSandboxSession? session, IpcResponse? sessionErr) = await TryResolveAuthorizedRunningSessionAsync(
            requestId,
            copyReq.SandboxId.Trim(),
            caller,
            cancellationToken).ConfigureAwait(false);
        if (sessionErr is not null || session is null)
        {
            return sessionErr!;
        }

        IpcResponse? channelErr = await EnsureAuthenticatedExecChannelAsync(
            requestId,
            session,
            requireSessionKey: true,
            cancellationToken).ConfigureAwait(false);
        if (channelErr is not null)
        {
            return channelErr;
        }

        if (!session.TryAcquireExecScope(cancellationToken, out SessionExecScope? execScope) || execScope is null)
        {
            if (session.State == SandboxInstanceState.Restarting
                || session.ExecCancelReason == SandboxExecCancelReason.GuestRebooting)
            {
                return ServiceRequestHelpers.SandboxRestartingResponse(requestId, session.Name);
            }

            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        using (execScope)
        {
            SafeKernelHandle? callerPrimaryToken = null;
            _ = ProcessTokenHelper.TryOpenVerifiedCallerPrimaryToken(caller, out callerPrimaryToken);

            try
            {
                string? callerUserProfile = ProcessTokenHelper.TryResolveCallerUserProfileDirectory(caller);
                IReadOnlyList<string> excludedPrefixes = GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(
                    session.Template,
                    session.BaseImage,
                    session.HookStagingDirectory);

                return direction == CopyDirections.ToSandbox
                    ? await CopyHostToSandboxAsync(
                        requestId,
                        session,
                        copyReq,
                        caller,
                        callerPrimaryToken,
                        callerUserProfile,
                        excludedPrefixes,
                        execScope.Token).ConfigureAwait(false)
                    : await CopySandboxToHostAsync(
                        requestId,
                        session,
                        copyReq,
                        caller,
                        callerPrimaryToken,
                        callerUserProfile,
                        excludedPrefixes,
                        execScope.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (execScope.Token.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
            {
                return session.ExecCancelReason == SandboxExecCancelReason.GuestRebooting
                    || session.State == SandboxInstanceState.Restarting
                    ? ServiceRequestHelpers.SandboxRestartingResponse(requestId, session.Name)
                    : new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", session.Name),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
            }
            catch (GuestControlErrorException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: ex.ErrorCode ?? IpcErrorCodes.PreconditionFailed);
            }
            catch (HostWriteDestinationExistsException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyDestinationExists", ex.DestinationPath),
                    ErrorCode: IpcErrorCodes.Conflict);
            }
            catch (UnauthorizedAccessException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }
            catch (FileNotFoundException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.NotFound);
            }
            catch (DirectoryNotFoundException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.NotFound);
            }
            catch (ArgumentException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }
            finally
            {
                callerPrimaryToken?.Dispose();
            }
        }
    }

    private async Task<IpcResponse> CopyHostToSandboxAsync(
        string requestId,
        ActiveSandboxSession session,
        CopySandboxFilesRequest copyReq,
        CallerIdentityInfo caller,
        SafeKernelHandle? callerPrimaryToken,
        string? callerUserProfile,
        IReadOnlyList<string> excludedPrefixes,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        int effectiveMaxMb = Math.Clamp(copyReq.MaxTotalMb > 0 ? copyReq.MaxTotalMb : 256, 1, MaxCopyMbLimit);
        long maxTotalBytes = (long)effectiveMaxMb * 1024L * 1024L;
        string normalizedHostSource = SafeHostFileAccess.ValidateCallerHostPathSyntax(copyReq.SourcePath);

        if (!SafeHostFileAccess.TryInspectLocalPathNoReparseAsCaller(
                caller,
                normalizedHostSource,
                out bool hostExists,
                out bool hostIsDirectory,
                out bool hostIsReparsePoint,
                out string? canonicalHostSource,
                out int win32Err,
                callerPrimaryToken))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Could not access host source '{normalizedHostSource}' (Win32 error {win32Err}).",
                ErrorCode: win32Err == 5 ? IpcErrorCodes.AccessDenied : IpcErrorCodes.PreconditionFailed);
        }

        if (!hostExists)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TargetNotFound", normalizedHostSource),
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (hostIsReparsePoint)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Host path '{normalizedHostSource}' is a symbolic link or junction and cannot be copied.",
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        string effectiveHostSource = canonicalHostSource ?? normalizedHostSource;
        HostPathPolicyEvaluation sourcePolicy = HostPathMappingPolicy.Evaluate(
            effectiveHostSource,
            isFile: !hostIsDirectory,
            FileDeliveryMode.Copy,
            _configStore.DataRootPath,
            callerUserProfilePath: callerUserProfile);
        if (sourcePolicy.IsBlocked)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: sourcePolicy.Message ?? $"Host path '{effectiveHostSource}' is blocked.",
                ErrorCode: sourcePolicy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked);
        }

        string defaultGuestBaseDir = ResolveDefaultGuestBaseDirectory(session);
        if (!TryResolveCanonicalGuestPath(
                copyReq.DestinationPath,
                defaultGuestBaseDir,
                excludedPrefixes,
                out string expectedGuestDest,
                out string? guestDestErrorCode,
                out string? guestDestError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: guestDestError ?? SandvisorLocalizer.Format("ServiceErr.CopyGuestPathBlocked", copyReq.DestinationPath),
                ErrorCode: guestDestErrorCode ?? IpcErrorCodes.InvalidArgument);
        }

        GuestControlResponse inspectResp = await _guestControlClient.InspectGuestPathAsync(
            session.RuntimeVmId,
            expectedGuestDest,
            enumerateChildren: false,
            maxDepth: 1,
            maxEntries: 1,
            excludedPrefixes,
            cancellationToken).ConfigureAwait(false);
        if (!inspectResp.Success || inspectResp.PathInspect is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: inspectResp.ErrorMessage ?? SandvisorLocalizer.Format("ServiceErr.CopyGuestPathBlocked", copyReq.DestinationPath),
                ErrorCode: GuestControlClient.SanitizeGuestErrorCode(inspectResp.ErrorCode, IpcErrorCodes.AccessDenied));
        }

        GuestPathInspectResult guestDestInspect = inspectResp.PathInspect;
        if (!MatchesExpectedGuestPath(guestDestInspect.ResolvedPath, expectedGuestDest))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Sandbox returned an unexpected destination path for '{expectedGuestDest}'.",
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        if (guestDestInspect.Exists && guestDestInspect.IsReparsePoint)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Sandbox destination '{expectedGuestDest}' is a symbolic link or reparse point.",
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        long? guestFreeBytes = await _guestControlClient
            .TryGetGuestVolumeFreeBytesAsync(session.RuntimeVmId, expectedGuestDest, cancellationToken)
            .ConfigureAwait(false);

        if (!hostIsDirectory)
        {
            // Single-file Host -> Sandbox upload.
            (SafeFileHandle hostHandle, string pinnedFinalPath, long fileLength, DateTime lastWriteUtc, _, _) =
                SafeHostFileAccess.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(caller, effectiveHostSource, callerPrimaryToken);

            await using var hostFileStream = new FileStream(hostHandle, FileAccess.Read, bufferSize: 65536, isAsync: hostHandle.IsAsync);
            HostPathPolicyEvaluation pinnedPolicy = HostPathMappingPolicy.Evaluate(
                pinnedFinalPath,
                isFile: true,
                FileDeliveryMode.Copy,
                _configStore.DataRootPath,
                callerUserProfilePath: callerUserProfile);
            if (pinnedPolicy.IsBlocked)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: pinnedPolicy.Message ?? $"Host path '{pinnedFinalPath}' is blocked.",
                    ErrorCode: pinnedPolicy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked);
            }

            if (fileLength > maxTotalBytes)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.CopyLimitExceeded",
                        pinnedFinalPath,
                        effectiveMaxMb),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            string finalGuestDest = guestDestInspect.Exists && guestDestInspect.IsDirectory
                ? Path.Combine(expectedGuestDest, Path.GetFileName(pinnedFinalPath))
                : expectedGuestDest;

            if (guestDestInspect.Exists && !guestDestInspect.IsDirectory && !copyReq.Overwrite)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyDestinationExists", finalGuestDest),
                    ErrorCode: IpcErrorCodes.Conflict);
            }

            if (guestFreeBytes.HasValue && fileLength + GuestFreeSpaceReserveBytes > guestFreeBytes.Value)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.CopyInsufficientGuestSpace",
                        session.Name,
                        Path.GetFileName(pinnedFinalPath),
                        FormatHumanBytes(fileLength + GuestFreeSpaceReserveBytes),
                        FormatHumanBytes(guestFreeBytes.Value)),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            PeStaticInspectionResult? singlePreInspection =
                GuestControlClient.TryInspectPinnedStreamBestEffort(hostFileStream);
            StaticCapabilityProfile? singleStaticProfile =
                GuestControlClient.TryAnalyzePinnedStreamStaticBestEffort(
                    hostFileStream,
                    finalGuestDest,
                    StaticArtifactSourceKind.RuntimeCopied,
                    allowTier2: false);

            await using Stream guestStream = await _guestControlClient
                .OpenAuthenticatedControlStreamAsync(session.RuntimeVmId, cancellationToken)
                .ConfigureAwait(false);

            (string writtenGuestPath, long bytesWritten, string sha256) = await _guestControlClient
                .SendPinnedFileOverStreamWithGuardsAsync(
                    guestStream,
                    hostFileStream,
                    finalGuestDest,
                    failIfExists: !copyReq.Overwrite,
                    grantUserAccess: true,
                    excludedPrefixes,
                    lastWriteUtc.Ticks,
                    maxBytes: maxTotalBytes,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

            _telemetryCoordinator.RecordCopiedInFiles(
                session.SandboxId,
                session.Name,
                session.OwnerSid,
                [new CopiedInBaselineFile(writtenGuestPath, bytesWritten, lastWriteUtc, sha256)]);
            if (singlePreInspection is { IsPe: true } || singleStaticProfile is not null)
            {
                StaticCapabilityProfile? boundSingleStatic = singleStaticProfile is not null
                    ? singleStaticProfile with { GuestPathOrArtifactRef = writtenGuestPath }
                    : null;
                _telemetryCoordinator.RecordPreVerifiedLaunchFiles(
                    session.SandboxId,
                    [new PreVerifiedLaunchFileInput(
                        writtenGuestPath,
                        bytesWritten,
                        singlePreInspection ?? GuestControlClient.CreateNonPeInspectionResult(bytesWritten),
                        IsWritableCopy: true,
                        StaticProfile: boundSingleStatic)]);
            }

            session.RecordDeliveredDropPath(writtenGuestPath);

            long elapsedMs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                CopySandboxFiles: new CopySandboxFilesResponse(
                    SandboxId: session.SandboxId,
                    SandboxName: session.Name,
                    Direction: CopyDirections.ToSandbox,
                    SourcePath: pinnedFinalPath,
                    DestinationPath: writtenGuestPath,
                    IsDirectory: false,
                    FilesCopied: 1,
                    DirectoriesCreated: 0,
                    BytesTransferred: bytesWritten,
                    SkippedReparsePoints: 0,
                    Sha256: sha256,
                    DurationMs: elapsedMs));
        }

        // Directory Host -> Sandbox upload.
        if (guestDestInspect.Exists && !guestDestInspect.IsDirectory)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyTypeMismatch", expectedGuestDest),
                ErrorCode: IpcErrorCodes.Conflict);
        }

        (SafeFileHandle rootDirHandle, string pinnedHostDir) = SafeHostFileAccess.OpenDirectoryHandleLockedNoReparseAsCaller(
            caller,
            effectiveHostSource,
            requireWriteAccess: false,
            callerPrimaryToken);

        using (rootDirHandle)
        {
            HostPathPolicyEvaluation dirPolicy = HostPathMappingPolicy.Evaluate(
                pinnedHostDir,
                isFile: false,
                FileDeliveryMode.Copy,
                _configStore.DataRootPath,
                callerUserProfilePath: callerUserProfile);
            if (dirPolicy.IsBlocked)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: dirPolicy.Message ?? $"Host directory '{pinnedHostDir}' is blocked.",
                    ErrorCode: dirPolicy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked);
            }

            (List<string> relativeDirs, List<(string HostPath, string RelativePath, long SizeBytes)> files, int skippedReparse, long plannedTotalBytes) =
                EnumerateHostDirectorySafeAsCaller(caller, callerPrimaryToken, pinnedHostDir);

            if (plannedTotalBytes > maxTotalBytes)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.CopyLimitExceeded",
                        pinnedHostDir,
                        effectiveMaxMb),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (guestFreeBytes.HasValue && plannedTotalBytes + GuestFreeSpaceReserveBytes > guestFreeBytes.Value)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format(
                        "ServiceErr.CopyInsufficientGuestSpace",
                        session.Name,
                        Path.GetFileName(pinnedHostDir),
                        FormatHumanBytes(plannedTotalBytes + GuestFreeSpaceReserveBytes),
                        FormatHumanBytes(guestFreeBytes.Value)),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            bool createdGuestRoot = !guestDestInspect.Exists;
            string guestRootPath = expectedGuestDest;
            int filesCopied = 0;
            long bytesTransferred = 0;
            var baselineFiles = new List<CopiedInBaselineFile>(files.Count);
            var preVerifiedFiles = new List<PreVerifiedLaunchFileInput>();
            var asyncSiblingStaticCandidates = new List<(string HostPath, string GuestPath)>();
            long remainingPreVerifyHashBudget = PeStaticInspector.DefaultSandboxHashBudgetBytes;
            var warnings = new List<string>();
            if (skippedReparse > 0)
            {
                warnings.Add(string.Create(CultureInfo.InvariantCulture, $"Skipped {skippedReparse} symbolic link/reparse point item(s) on the host."));
            }

            try
            {
                await using Stream guestStream = await _guestControlClient
                    .OpenAuthenticatedControlStreamAsync(session.RuntimeVmId, cancellationToken)
                    .ConfigureAwait(false);

                // Prepare root and relative subdirectories in batches (without altering existing dir ACLs).
                int dirOffset = 0;
                do
                {
                    List<string>? batch = null;
                    if (relativeDirs.Count > 0)
                    {
                        int count = Math.Min(MaxPrepareDirectoryBatch, relativeDirs.Count - dirOffset);
                        batch = relativeDirs.GetRange(dirOffset, count);
                        dirOffset += count;
                    }

                    var prepReq = new GuestControlRequest(
                        RequestId: Guid.NewGuid().ToString("N"),
                        Command: GuestControlCommands.PrepareDirectoryCopy,
                        DestinationPath: guestRootPath,
                        GrantUserAccess: true,
                        SkipAclUpdate: false,
                        RelativeDirectories: batch,
                        RejectReparsePoints: true,
                        ExcludedGuestPrefixes: excludedPrefixes);

                    using var prepTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    prepTimeoutCts.CancelAfter(s_prepareDirectoryTimeout);

                    GuestControlResponse? prepResp;
                    try
                    {
                        await IpcFraming.SendAsync(
                            guestStream,
                            prepReq,
                            SandvisorIpcJsonContext.Default.GuestControlRequest,
                            prepTimeoutCts.Token).ConfigureAwait(false);

                        prepResp = await GuestControlClient.ReceiveGuestResponseAsync(
                            guestStream,
                            prepTimeoutCts.Token,
                            GuestControlCommands.PrepareDirectoryCopy).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
                    {
                        throw new TimeoutException(
                            $"Timed out preparing sandbox directory '{guestRootPath}'.",
                            ex);
                    }

                    if (prepResp is null || !prepResp.Success)
                    {
                        throw new GuestControlErrorException(
                            GuestControlClient.SanitizeGuestErrorCode(prepResp?.ErrorCode, IpcErrorCodes.PreconditionFailed),
                            prepResp?.ErrorMessage ?? $"Failed to prepare sandbox directory '{guestRootPath}'.");
                    }

                    if (!string.IsNullOrWhiteSpace(prepResp.ResolvedGuestPath)
                        && !MatchesExpectedGuestPath(prepResp.ResolvedGuestPath, guestRootPath))
                    {
                        throw new UnauthorizedAccessException(
                            $"Sandbox returned an unexpected directory path for '{guestRootPath}'.");
                    }
                }
                while (dirOffset < relativeDirs.Count);

                for (int i = 0; i < files.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    (string hostFilePath, string relPath, _) = files[i];
                    (SafeFileHandle fHandle, string fFinalPath, long fLength, DateTime fLastWriteUtc, _, _) =
                        SafeHostFileAccess.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(caller, hostFilePath, callerPrimaryToken);

                    await using var fStream = new FileStream(fHandle, FileAccess.Read, bufferSize: 65536, isAsync: fHandle.IsAsync);

                    if (!HostPathMappingPolicy.IsSameOrDescendant(fFinalPath, pinnedHostDir))
                    {
                        throw new UnauthorizedAccessException(
                            $"Host file '{hostFilePath}' resolved outside source directory '{pinnedHostDir}'.");
                    }

                    HostPathPolicyEvaluation childPolicy = HostPathMappingPolicy.Evaluate(
                        fFinalPath,
                        isFile: true,
                        FileDeliveryMode.Copy,
                        _configStore.DataRootPath,
                        callerUserProfilePath: callerUserProfile);
                    if (childPolicy.IsBlocked)
                    {
                        throw new GuestControlErrorException(
                            childPolicy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked,
                            childPolicy.Message ?? $"Host path '{fFinalPath}' is blocked.");
                    }

                    long remainingBudget = maxTotalBytes - bytesTransferred;
                    if (fLength > remainingBudget)
                    {
                        throw new GuestControlErrorException(
                            IpcErrorCodes.PreconditionFailed,
                            SandvisorLocalizer.Format("ServiceErr.CopyLimitExceeded", pinnedHostDir, effectiveMaxMb));
                    }

                    string guestFilePath = Path.Combine(guestRootPath, relPath);
                    PeStaticInspectionResult? filePreInspection =
                        GuestControlClient.TryInspectPinnedStreamBestEffort(fStream, ref remainingPreVerifyHashBudget);

                    (string writtenPath, long writtenBytes, string fileSha256) = await _guestControlClient
                        .SendPinnedFileOverStreamWithGuardsAsync(
                            guestStream,
                            fStream,
                            guestFilePath,
                            failIfExists: !copyReq.Overwrite,
                            grantUserAccess: true,
                            excludedPrefixes,
                            fLastWriteUtc.Ticks,
                            maxBytes: remainingBudget,
                            cancellationToken: cancellationToken).ConfigureAwait(false);

                    filesCopied++;
                    bytesTransferred += writtenBytes;
                    baselineFiles.Add(new CopiedInBaselineFile(writtenPath, writtenBytes, fLastWriteUtc, fileSha256));
                    if (filePreInspection is { IsPe: true })
                    {
                        preVerifiedFiles.Add(new PreVerifiedLaunchFileInput(
                            writtenPath,
                            writtenBytes,
                            filePreInspection,
                            IsWritableCopy: true));
                    }

                    if (asyncSiblingStaticCandidates.Count < GuestControlClient.MaxAsyncSiblingStaticFiles
                        && (filePreInspection is { IsPe: true }
                            || GuestControlClient.IsStaticInspectableExtension(Path.GetExtension(writtenPath))))
                    {
                        asyncSiblingStaticCandidates.Add((fFinalPath, writtenPath));
                    }
                }
            }
            catch
            {
                // Never delete a pre-existing guest directory on error; only clean up a root created by this cp operation.
                if (createdGuestRoot)
                {
                    try
                    {
                        _ = await _guestControlClient.SendRequestAsync(
                            session.RuntimeVmId,
                            new GuestControlRequest(
                                RequestId: Guid.NewGuid().ToString("N"),
                                Command: GuestControlCommands.CleanupPartialPath,
                                DestinationPath: guestRootPath),
                            TimeSpan.FromSeconds(10),
                            CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception)
                    {
                    }
                }

                throw;
            }

            if (baselineFiles.Count > 0)
            {
                _telemetryCoordinator.RecordCopiedInFiles(
                    session.SandboxId,
                    session.Name,
                    session.OwnerSid,
                    baselineFiles);
            }

            if (preVerifiedFiles.Count > 0)
            {
                _telemetryCoordinator.RecordPreVerifiedLaunchFiles(
                    session.SandboxId,
                    preVerifiedFiles);
            }

            if (asyncSiblingStaticCandidates.Count > 0)
            {
                GuestControlClient.DispatchAsyncSiblingStaticAnalysis(
                    caller,
                    pinnedHostDir,
                    asyncSiblingStaticCandidates,
                    StaticArtifactSourceKind.RuntimeCopied,
                    staticProfile => _telemetryCoordinator.RecordStaticCapabilityProfile(
                        session.SandboxId,
                        staticProfile,
                        session.Name,
                        session.OwnerSid));
            }

            session.RecordDeliveredDropPath(guestRootPath);

            long elapsedMs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                CopySandboxFiles: new CopySandboxFilesResponse(
                    SandboxId: session.SandboxId,
                    SandboxName: session.Name,
                    Direction: CopyDirections.ToSandbox,
                    SourcePath: pinnedHostDir,
                    DestinationPath: guestRootPath,
                    IsDirectory: true,
                    FilesCopied: filesCopied,
                    DirectoriesCreated: (createdGuestRoot ? 1 : 0) + relativeDirs.Count,
                    BytesTransferred: bytesTransferred,
                    SkippedReparsePoints: skippedReparse,
                    Sha256: null,
                    DurationMs: elapsedMs,
                    Warnings: warnings.Count > 0 ? warnings : null));
        }
    }

    private async Task<IpcResponse> CopySandboxToHostAsync(
        string requestId,
        ActiveSandboxSession session,
        CopySandboxFilesRequest copyReq,
        CallerIdentityInfo caller,
        SafeKernelHandle? callerPrimaryToken,
        string? callerUserProfile,
        IReadOnlyList<string> excludedPrefixes,
        CancellationToken cancellationToken)
    {
        long startedAt = Stopwatch.GetTimestamp();
        int effectiveMaxMb = Math.Clamp(copyReq.MaxTotalMb > 0 ? copyReq.MaxTotalMb : 256, 1, MaxCopyMbLimit);
        long maxTotalBytes = (long)effectiveMaxMb * 1024L * 1024L;

        string normalizedHostDest = SafeHostFileAccess.ValidateCallerHostPathSyntax(copyReq.DestinationPath);
        string defaultGuestBaseDir = ResolveDefaultGuestBaseDirectory(session);
        if (!TryResolveCanonicalGuestPath(
                copyReq.SourcePath,
                defaultGuestBaseDir,
                excludedPrefixes,
                out string expectedGuestSource,
                out string? guestSourceErrorCode,
                out string? guestSourceError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: guestSourceError ?? SandvisorLocalizer.Format("ServiceErr.CopyGuestPathBlocked", copyReq.SourcePath),
                ErrorCode: guestSourceErrorCode ?? IpcErrorCodes.InvalidArgument);
        }

        GuestControlResponse inspectResp = await _guestControlClient.InspectGuestPathAsync(
            session.RuntimeVmId,
            expectedGuestSource,
            enumerateChildren: true,
            maxDepth: MaxCopyDepth,
            maxEntries: MaxCopyEntries,
            excludedPrefixes,
            cancellationToken).ConfigureAwait(false);

        if (!inspectResp.Success || inspectResp.PathInspect is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: inspectResp.ErrorMessage ?? SandvisorLocalizer.Format("ServiceErr.CopyGuestPathBlocked", copyReq.SourcePath),
                ErrorCode: GuestControlClient.SanitizeGuestErrorCode(inspectResp.ErrorCode, IpcErrorCodes.AccessDenied));
        }

        GuestPathInspectResult guestSource = inspectResp.PathInspect;
        if (!MatchesExpectedGuestPath(guestSource.ResolvedPath, expectedGuestSource))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Sandbox returned an unexpected source path for '{expectedGuestSource}'.",
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        if (!guestSource.Exists)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Sandbox path '{expectedGuestSource}' was not found.",
                ErrorCode: IpcErrorCodes.NotFound);
        }

        if (guestSource.IsReparsePoint)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Sandbox path '{expectedGuestSource}' is a symbolic link or reparse point and cannot be copied.",
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        if (!SafeHostFileAccess.TryInspectLocalPathNoReparseAsCaller(
                caller,
                normalizedHostDest,
                out bool hostDestExists,
                out bool hostDestIsDir,
                out bool hostDestIsReparse,
                out string? canonicalHostDest,
                out int hostErr,
                callerPrimaryToken))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Could not inspect host destination '{normalizedHostDest}' (Win32 error {hostErr}).",
                ErrorCode: hostErr == 5 ? IpcErrorCodes.AccessDenied : IpcErrorCodes.PreconditionFailed);
        }

        if (hostDestExists && hostDestIsReparse)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Host destination '{normalizedHostDest}' is a symbolic link or junction, which is not permitted.",
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        void ValidateHostWritePolicy(string canonicalTargetPath)
        {
            HostPathPolicyEvaluation eval = HostPathMappingPolicy.EvaluateHostWriteDestination(
                canonicalTargetPath,
                _configStore.DataRootPath,
                callerUserProfilePath: callerUserProfile);
            if (eval.IsBlocked)
            {
                throw new GuestControlErrorException(
                    eval.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked,
                    eval.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedHostWrite", canonicalTargetPath));
            }
        }

        if (!guestSource.IsDirectory)
        {
            if (guestSource.FileSizeBytes < 0)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: $"Sandbox reported an invalid negative file size for '{expectedGuestSource}'.",
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (guestSource.FileSizeBytes > maxTotalBytes)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyLimitExceeded", expectedGuestSource, effectiveMaxMb),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            string targetHostFile;
            if (hostDestExists && hostDestIsDir)
            {
                string leafFileName = Path.GetFileName(expectedGuestSource);
                ValidateSafeSinglePathSegment(leafFileName, expectedGuestSource);
                targetHostFile = Path.Combine(canonicalHostDest ?? normalizedHostDest, leafFileName);
            }
            else
            {
                targetHostFile = normalizedHostDest;
            }

            ValidateHostWritePolicy(targetHostFile);
            long singleFileRequiredBytes = guestSource.FileSizeBytes > long.MaxValue - HostFreeSpaceReserveBytes
                ? long.MaxValue
                : guestSource.FileSizeBytes + HostFreeSpaceReserveBytes;
            EnsureHostFreeSpace(targetHostFile, singleFileRequiredBytes, expectedGuestSource);

            await using SafeCallerWriteFileSession writeSession = SafeHostFileAccess.OpenFileForWriteNoReparseAsCaller(
                caller,
                targetHostFile,
                copyReq.Overwrite,
                ValidateHostWritePolicy,
                callerPrimaryToken);

            await using Stream guestStream = await _guestControlClient
                .OpenAuthenticatedControlStreamAsync(session.RuntimeVmId, cancellationToken)
                .ConfigureAwait(false);

            (long bytesRead, string sha256) = await _guestControlClient.ReadGuestFileOverStreamWithGuardsAsync(
                guestStream,
                expectedGuestSource,
                writeSession.Stream,
                maxTotalBytes,
                excludedPrefixes,
                onPeriodicFreeSpaceCheck: () => EnsureHostFreeSpace(targetHostFile, HostFreeSpaceReserveBytes, expectedGuestSource),
                cancellationToken: cancellationToken).ConfigureAwait(false);

            await writeSession.CommitAsync(lastWriteTimeUtc: null, cancellationToken).ConfigureAwait(false);

            long elapsedMs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                CopySandboxFiles: new CopySandboxFilesResponse(
                    SandboxId: session.SandboxId,
                    SandboxName: session.Name,
                    Direction: CopyDirections.FromSandbox,
                    SourcePath: expectedGuestSource,
                    DestinationPath: writeSession.FinalDestinationPath,
                    IsDirectory: false,
                    FilesCopied: 1,
                    DirectoriesCreated: writeSession.DirectoriesCreated,
                    BytesTransferred: bytesRead,
                    SkippedReparsePoints: 0,
                    Sha256: sha256,
                    DurationMs: elapsedMs));
        }

        // Directory Sandbox -> Host download.
        if (hostDestExists && !hostDestIsDir)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyTypeMismatch", normalizedHostDest),
                ErrorCode: IpcErrorCodes.Conflict);
        }

        ValidateHostWritePolicy(normalizedHostDest);

        IReadOnlyList<GuestPathInspectEntry> entries = guestSource.Entries ?? [];
        if (entries.Count > MaxCopyEntries)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Sandbox directory '{expectedGuestSource}' exceeds maximum copy item limit ({MaxCopyEntries} entries).",
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }

        string[] validatedRelPaths = new string[entries.Count];
        var seenNormalizedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var plannedRelativeDirectories = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long estimatedTotalBytes = 0;
        for (int i = 0; i < entries.Count; i++)
        {
            GuestPathInspectEntry entry = entries[i];
            string safeRel = ValidateRelativeEntryPath(entry.RelativePath);
            if (!seenNormalizedPaths.Add(safeRel))
            {
                throw new UnauthorizedAccessException($"Guest directory listing contains duplicate entry '{FormatPathForError(entry.RelativePath)}'.");
            }

            validatedRelPaths[i] = safeRel;

            // Track every unique directory (and intermediate parent directory) this copy would create
            // so 10,000 entries at depth 64 cannot amplify into ~640,000 host directories.
            if (!TryRecordPlannedDirectories(safeRel, entry.IsDirectory, plannedRelativeDirectories, MaxCopyEntries))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: $"Sandbox directory '{expectedGuestSource}' exceeds maximum created directory limit ({MaxCopyEntries} directories).",
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (!entry.IsDirectory)
            {
                if (entry.SizeBytes < 0)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: $"Sandbox reported an invalid negative file size for '{FormatPathForError(entry.RelativePath)}'.",
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                if (entry.SizeBytes > maxTotalBytes - estimatedTotalBytes)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyLimitExceeded", expectedGuestSource, effectiveMaxMb),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                estimatedTotalBytes += entry.SizeBytes;
            }
        }

        long dirRequiredBytes = estimatedTotalBytes > long.MaxValue - HostFreeSpaceReserveBytes
            ? long.MaxValue
            : estimatedTotalBytes + HostFreeSpaceReserveBytes;
        EnsureHostFreeSpace(normalizedHostDest, dirRequiredBytes, expectedGuestSource);

        string canonicalDestRoot = SafeHostFileAccess.EnsureDirectoryPathNoReparseAsCaller(
            caller,
            normalizedHostDest,
            out int totalDirsCreated,
            callerPrimaryToken,
            ValidateHostWritePolicy);
        ValidateHostWritePolicy(canonicalDestRoot);

        void ValidateContainedHostWriteTarget(string canonicalCandidate)
        {
            if (!HostPathMappingPolicy.IsSameOrDescendant(canonicalCandidate, canonicalDestRoot))
            {
                throw new UnauthorizedAccessException(
                    $"Host destination path '{canonicalCandidate}' escaped target root '{canonicalDestRoot}'.");
            }

            ValidateHostWritePolicy(canonicalCandidate);
        }

        var warnings = new List<string>();
        if (guestSource.SkippedReparsePoints > 0)
        {
            warnings.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"Skipped {guestSource.SkippedReparsePoints} symbolic link/reparse point item(s) inside the sandbox."));
        }

        if (guestSource.Truncated)
        {
            warnings.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"Directory listing reached safety cap (depth {MaxCopyDepth} or {MaxCopyEntries} items); some entries were omitted."));
        }

        int filesCopied = 0;
        long bytesTransferred = 0;
        long bytesSinceFreeSpaceCheck = 0;

        using var dirTransferCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        dirTransferCts.CancelAfter(s_directoryDownloadOverallTimeout);
        CancellationToken transferToken = dirTransferCts.Token;

        try
        {
            await using Stream guestDirStream = await _guestControlClient
                .OpenAuthenticatedControlStreamAsync(session.RuntimeVmId, transferToken)
                .ConfigureAwait(false);

            for (int i = 0; i < entries.Count; i++)
            {
                transferToken.ThrowIfCancellationRequested();
                GuestPathInspectEntry entry = entries[i];
                string safeRel = validatedRelPaths[i];
                string hostEntryPath = Path.GetFullPath(Path.Combine(canonicalDestRoot, safeRel));
                if (!HostPathMappingPolicy.IsSameOrDescendant(hostEntryPath, canonicalDestRoot))
                {
                    throw new UnauthorizedAccessException($"Guest entry '{entry.RelativePath}' escapes host destination directory.");
                }

                if (entry.IsDirectory)
                {
                    string createdDir = SafeHostFileAccess.EnsureDirectoryPathNoReparseAsCaller(
                        caller,
                        hostEntryPath,
                        out int createdCount,
                        callerPrimaryToken,
                        ValidateContainedHostWriteTarget);
                    ValidateContainedHostWriteTarget(createdDir);
                    totalDirsCreated += createdCount;
                    if (totalDirsCreated > MaxCopyEntries + 1)
                    {
                        throw new GuestControlErrorException(
                            IpcErrorCodes.PreconditionFailed,
                            $"Sandbox directory '{expectedGuestSource}' exceeded maximum created directory limit ({MaxCopyEntries}).");
                    }

                    continue;
                }

                long remainingBudget = maxTotalBytes - bytesTransferred;
                if (remainingBudget < 0)
                {
                    throw new GuestControlErrorException(
                        IpcErrorCodes.PreconditionFailed,
                        SandvisorLocalizer.Format("ServiceErr.CopyLimitExceeded", expectedGuestSource, effectiveMaxMb));
                }

                await using SafeCallerWriteFileSession fileSession = SafeHostFileAccess.OpenFileForWriteNoReparseAsCaller(
                    caller,
                    hostEntryPath,
                    copyReq.Overwrite,
                    ValidateContainedHostWriteTarget,
                    callerPrimaryToken);
                totalDirsCreated += fileSession.DirectoriesCreated;
                if (totalDirsCreated > MaxCopyEntries + 1)
                {
                    throw new GuestControlErrorException(
                        IpcErrorCodes.PreconditionFailed,
                        $"Sandbox directory '{expectedGuestSource}' exceeded maximum created directory limit ({MaxCopyEntries}).");
                }

                string guestEntryPath = Path.Combine(expectedGuestSource, safeRel);
                (long readBytes, _) = await _guestControlClient.ReadGuestFileOverStreamWithGuardsAsync(
                    guestDirStream,
                    guestEntryPath,
                    fileSession.Stream,
                    remainingBudget,
                    excludedPrefixes,
                    onPeriodicFreeSpaceCheck: () =>
                    {
                        EnsureHostFreeSpace(canonicalDestRoot, HostFreeSpaceReserveBytes, expectedGuestSource);
                        bytesSinceFreeSpaceCheck = 0;
                    },
                    overallTimeout: s_directoryDownloadOverallTimeout,
                    cancellationToken: transferToken).ConfigureAwait(false);

                DateTime? lastWriteUtc = entry.LastWriteTimeUtcTicks > 0
                    ? new DateTime(Math.Clamp(entry.LastWriteTimeUtcTicks, DateTime.MinValue.Ticks, DateTime.MaxValue.Ticks), DateTimeKind.Utc)
                    : null;
                await fileSession.CommitAsync(lastWriteUtc, transferToken).ConfigureAwait(false);

                filesCopied++;
                bytesTransferred += readBytes;
                bytesSinceFreeSpaceCheck += readBytes;
                if (bytesSinceFreeSpaceCheck >= DirectoryFreeSpaceCheckIntervalBytes)
                {
                    EnsureHostFreeSpace(canonicalDestRoot, HostFreeSpaceReserveBytes, expectedGuestSource);
                    bytesSinceFreeSpaceCheck = 0;
                }
            }
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"Timed out copying directory '{expectedGuestSource}' from sandbox.",
                ex);
        }

        long dirElapsedMs = (long)Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            CopySandboxFiles: new CopySandboxFilesResponse(
                SandboxId: session.SandboxId,
                SandboxName: session.Name,
                Direction: CopyDirections.FromSandbox,
                SourcePath: expectedGuestSource,
                DestinationPath: canonicalDestRoot,
                IsDirectory: true,
                FilesCopied: filesCopied,
                DirectoriesCreated: totalDirsCreated,
                BytesTransferred: bytesTransferred,
                SkippedReparsePoints: guestSource.SkippedReparsePoints,
                Sha256: null,
                DurationMs: dirElapsedMs,
                Warnings: warnings.Count > 0 ? warnings : null));
    }

    private static (List<string> RelativeDirs, List<(string HostPath, string RelativePath, long SizeBytes)> Files, int SkippedReparse, long TotalBytes)
        EnumerateHostDirectorySafeAsCaller(
            CallerIdentityInfo caller,
            SafeKernelHandle? callerPrimaryToken,
            string pinnedHostRootDir)
    {
        return ProcessTokenHelper.RunWithCallerToken(caller, callerPrimaryToken, () =>
        {
            var relDirs = new List<string>();
            var files = new List<(string HostPath, string RelativePath, long SizeBytes)>();
            int skippedReparse = 0;
            long totalBytes = 0;
            int totalEntries = 0;

            var queue = new Queue<(string FullDir, string RelDir, int Depth)>();
            queue.Enqueue((pinnedHostRootDir, string.Empty, 0));

            var options = new EnumerationOptions
            {
                AttributesToSkip = 0,
                IgnoreInaccessible = false,
                RecurseSubdirectories = false,
                ReturnSpecialDirectories = false,
            };

            while (queue.Count > 0)
            {
                (string currentDir, string relDir, int depth) = queue.Dequeue();
                var dirInfo = new DirectoryInfo(currentDir);
                foreach (FileSystemInfo child in dirInfo.EnumerateFileSystemInfos("*", options))
                {
                    if ((child.Attributes & FileAttributes.ReparsePoint) != 0)
                    {
                        bool inspected = SafeHostFileAccess.TryInspectLocalPathNoReparse(
                            child.FullName,
                            out _,
                            out _,
                            out bool isForbiddenReparse,
                            out _,
                            out _);
                        if (!inspected || isForbiddenReparse)
                        {
                            skippedReparse++;
                            continue;
                        }
                    }

                    totalEntries++;
                    if (totalEntries > MaxCopyEntries)
                    {
                        throw new InvalidOperationException(
                            $"Host directory '{pinnedHostRootDir}' exceeds maximum copy item limit ({MaxCopyEntries} entries).");
                    }

                    string childRel = string.IsNullOrEmpty(relDir)
                        ? child.Name
                        : Path.Combine(relDir, child.Name);

                    if ((child.Attributes & FileAttributes.Directory) != 0)
                    {
                        if (depth + 1 >= MaxCopyDepth)
                        {
                            throw new InvalidOperationException(
                                $"Host directory '{pinnedHostRootDir}' exceeds maximum directory nesting depth ({MaxCopyDepth}).");
                        }

                        relDirs.Add(childRel);
                        queue.Enqueue((child.FullName, childRel, depth + 1));
                    }
                    else
                    {
                        long len = child is FileInfo fi ? fi.Length : 0L;
                        totalBytes = checked(totalBytes + len);
                        files.Add((child.FullName, childRel, len));
                    }
                }
            }

            return (relDirs, files, skippedReparse, totalBytes);
        });
    }

    private static string ResolveDefaultGuestBaseDirectory(ActiveSandboxSession session)
    {
        if (!string.IsNullOrWhiteSpace(session.GuestUserProfilePath))
        {
            return session.GuestUserProfilePath;
        }

        string effectiveUser = string.IsNullOrWhiteSpace(session.GuestUsername)
            ? SandvisorConstants.DefaultGuestUsername
            : session.GuestUsername.Trim();
        return $@"C:\Users\{effectiveUser}";
    }

    internal static bool TryResolveCanonicalGuestPath(
        string? rawPath,
        string? defaultBaseDirectory,
        IReadOnlyList<string>? excludedPrefixes,
        out string resolvedPath,
        out string? errorCode,
        out string? errorMessage)
    {
        resolvedPath = string.Empty;
        errorCode = null;
        errorMessage = null;

        if (string.IsNullOrWhiteSpace(rawPath))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Sandbox path cannot be empty.";
            return false;
        }

        string trimmed = rawPath.Trim().Trim('"').Trim();
        if (trimmed.Length == 0
            || trimmed.Contains('\0', StringComparison.Ordinal)
            || trimmed.StartsWith(@"\\", StringComparison.Ordinal)
            || trimmed.StartsWith("//", StringComparison.Ordinal)
            || trimmed.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = $"Sandbox path '{rawPath}' must be a local drive path; UNC and Win32 device paths are not permitted.";
            return false;
        }

        bool isDriveRooted = trimmed.Length >= 3
            && char.IsAsciiLetter(trimmed[0])
            && trimmed[1] == ':'
            && (trimmed[2] == '\\' || trimmed[2] == '/');

        if (trimmed.Length >= 2 && char.IsAsciiLetter(trimmed[0]) && trimmed[1] == ':' && !isDriveRooted)
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = $"Sandbox path '{rawPath}' must include a directory separator after the drive letter.";
            return false;
        }

        if (isDriveRooted)
        {
            if (trimmed.AsSpan(2).Contains(':'))
            {
                errorCode = IpcErrorCodes.InvalidArgument;
                errorMessage = $"Sandbox path '{rawPath}' contains an invalid colon or NTFS alternate data stream syntax.";
                return false;
            }
        }
        else
        {
            if (trimmed.Contains(':', StringComparison.Ordinal))
            {
                errorCode = IpcErrorCodes.InvalidArgument;
                errorMessage = $"Sandbox path '{rawPath}' contains an invalid colon or NTFS alternate data stream syntax.";
                return false;
            }

            if (trimmed.StartsWith('\\') || trimmed.StartsWith('/'))
            {
                errorCode = IpcErrorCodes.InvalidArgument;
                errorMessage = $"Sandbox path '{rawPath}' must be either a drive-letter absolute path or a relative path.";
                return false;
            }

            if (string.IsNullOrWhiteSpace(defaultBaseDirectory))
            {
                errorCode = IpcErrorCodes.InvalidArgument;
                errorMessage = $"Cannot resolve relative sandbox path '{rawPath}' because the guest user profile directory is unavailable.";
                return false;
            }

            trimmed = Path.Combine(defaultBaseDirectory, trimmed);
        }

        try
        {
            string fullPath = Path.GetFullPath(trimmed);
            if (fullPath.Length < 3
                || !char.IsAsciiLetter(fullPath[0])
                || fullPath[1] != ':'
                || fullPath[2] != '\\'
                || fullPath.AsSpan(2).Contains(':'))
            {
                errorCode = IpcErrorCodes.InvalidArgument;
                errorMessage = $"Sandbox path '{rawPath}' did not normalize to a valid local drive path.";
                return false;
            }

            resolvedPath = TrimNonRootSeparator(fullPath);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = $"Sandbox path '{rawPath}' is invalid: {ex.Message}";
            return false;
        }

        if (excludedPrefixes is { Count: > 0 })
        {
            for (int i = 0; i < excludedPrefixes.Count; i++)
            {
                string rawPrefix = excludedPrefixes[i];
                if (string.IsNullOrWhiteSpace(rawPrefix))
                {
                    continue;
                }

                string normalizedPrefix = TrimNonRootSeparator(
                    Path.GetFullPath(rawPrefix.Trim().Replace('/', '\\')));
                if (HostPathMappingPolicy.IsSameOrDescendant(resolvedPath, normalizedPrefix))
                {
                    errorCode = IpcErrorCodes.AccessDenied;
                    errorMessage = $"Sandbox path '{resolvedPath}' points to a protected sandbox component directory and is not permitted.";
                    return false;
                }
            }
        }

        return true;
    }

    private static bool MatchesExpectedGuestPath(string? guestReportedPath, string expectedCanonicalPath)
    {
        if (string.IsNullOrWhiteSpace(guestReportedPath))
        {
            return false;
        }

        string normalizedGuest = TrimNonRootSeparator(guestReportedPath.Trim().Replace('/', '\\'));
        string normalizedExpected = TrimNonRootSeparator(expectedCanonicalPath.Trim().Replace('/', '\\'));
        return string.Equals(normalizedGuest, normalizedExpected, StringComparison.OrdinalIgnoreCase);
    }

    private static string TrimNonRootSeparator(string fullPath)
    {
        return fullPath.Length > 3
            ? Path.TrimEndingDirectorySeparator(fullPath)
            : fullPath;
    }

    internal static string ValidateRelativeEntryPath(string relativePath)
    {
        if (string.IsNullOrWhiteSpace(relativePath))
        {
            throw new UnauthorizedAccessException("Guest directory entry path cannot be empty.");
        }

        if (relativePath.Length > MaxRelativeEntryPathChars)
        {
            throw new UnauthorizedAccessException(
                $"Guest directory entry '{FormatPathForError(relativePath)}' exceeds maximum allowed path length ({MaxRelativeEntryPathChars} characters).");
        }

        string normalized = relativePath.Replace('/', '\\');
        if (normalized.Length == 0
            || normalized[0] == '\\'
            || Path.IsPathRooted(normalized)
            || normalized.Contains(':', StringComparison.Ordinal)
            || normalized.Contains('\0', StringComparison.Ordinal))
        {
            throw new UnauthorizedAccessException($"Guest directory entry '{FormatPathForError(relativePath)}' is invalid.");
        }

        string[] parts = normalized.Split('\\', MaxCopyDepth + 2, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length == 0 || parts.Length > MaxCopyDepth)
        {
            throw new UnauthorizedAccessException(
                $"Guest directory entry '{FormatPathForError(relativePath)}' exceeds allowed depth ({MaxCopyDepth}).");
        }

        string safePreview = FormatPathForError(relativePath);
        for (int i = 0; i < parts.Length; i++)
        {
            ValidateSafeSinglePathSegment(parts[i], safePreview);
        }

        return string.Join('\\', parts);
    }

    internal static bool TryRecordPlannedDirectories(
        string normalizedRelativePath,
        bool isDirectory,
        HashSet<string> plannedDirectories,
        int maxDirectories)
    {
        string? dirPath = isDirectory
            ? normalizedRelativePath
            : Path.GetDirectoryName(normalizedRelativePath);

        while (!string.IsNullOrEmpty(dirPath))
        {
            if (!plannedDirectories.Add(dirPath))
            {
                // All ancestor prefixes of an already-recorded directory are already recorded.
                break;
            }

            if (plannedDirectories.Count > maxDirectories)
            {
                return false;
            }

            dirPath = Path.GetDirectoryName(dirPath);
        }

        return true;
    }

    private static string FormatPathForError(string path)
    {
        const int MaxPreviewChars = 128;
        if (string.IsNullOrEmpty(path))
        {
            return string.Empty;
        }

        string snippet = path.Length <= MaxPreviewChars
            ? path
            : string.Concat(path.AsSpan(0, MaxPreviewChars), "...[truncated]");
        return DiagnosticExceptionFormatter.SanitizeInlineText(snippet);
    }

    internal static void ValidateSafeSinglePathSegment(string segment, string originalPathForError)
    {
        if (string.IsNullOrWhiteSpace(segment) || segment is "." or "..")
        {
            throw new UnauthorizedAccessException($"Guest path '{originalPathForError}' contains an invalid or traversal path segment.");
        }

        if (segment[^1] is ' ' or '.')
        {
            throw new UnauthorizedAccessException($"Guest path '{originalPathForError}' contains a trailing space or dot.");
        }

        for (int i = 0; i < segment.Length; i++)
        {
            char c = segment[i];
            if (c < 0x20 || c is '<' or '>' or '"' or '|' or '?' or '*' or ':' or '/' or '\\')
            {
                throw new UnauthorizedAccessException($"Guest path '{originalPathForError}' contains an invalid Win32 filename character.");
            }
        }

        int dotIndex = segment.IndexOf('.');
        ReadOnlySpan<char> stem = (dotIndex >= 0 ? segment.AsSpan(0, dotIndex) : segment.AsSpan()).TrimEnd(' ');
        if (IsDosReservedDeviceName(stem))
        {
            throw new UnauthorizedAccessException($"Guest path '{originalPathForError}' uses a reserved Windows device name.");
        }
    }

    private static bool IsDosReservedDeviceName(ReadOnlySpan<char> stem)
    {
        if (stem.Length == 3)
        {
            return stem.Equals("CON", StringComparison.OrdinalIgnoreCase)
                || stem.Equals("PRN", StringComparison.OrdinalIgnoreCase)
                || stem.Equals("AUX", StringComparison.OrdinalIgnoreCase)
                || stem.Equals("NUL", StringComparison.OrdinalIgnoreCase);
        }

        if (stem.Length == 4
            && stem[3] is >= '1' and <= '9'
            && (stem[..3].Equals("COM", StringComparison.OrdinalIgnoreCase)
                || stem[..3].Equals("LPT", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        return false;
    }

    private static void EnsureHostFreeSpace(string hostDestinationPath, long requiredBytes, string itemName)
    {
        try
        {
            string? root = Path.GetPathRoot(Path.GetFullPath(hostDestinationPath));
            if (string.IsNullOrWhiteSpace(root))
            {
                return;
            }

            var drive = new DriveInfo(root);
            if (drive.IsReady && drive.AvailableFreeSpace < requiredBytes)
            {
                throw new GuestControlErrorException(
                    IpcErrorCodes.PreconditionFailed,
                    SandvisorLocalizer.Format(
                        "ServiceErr.CopyInsufficientHostSpace",
                        itemName,
                        FormatHumanBytes(requiredBytes),
                        FormatHumanBytes(drive.AvailableFreeSpace)));
            }
        }
        catch (Exception ex) when (ex is ArgumentException or DriveNotFoundException or UnauthorizedAccessException)
        {
        }
    }

    private static string FormatHumanBytes(long bytes)
    {
        if (bytes >= 1024L * 1024 * 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024 * 1024):F1} GB");
        }

        if (bytes >= 1024L * 1024)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024):F1} MB");
        }

        if (bytes >= 1024L)
        {
            return string.Create(CultureInfo.InvariantCulture, $"{bytes / 1024.0:F1} KB");
        }

        return string.Create(CultureInfo.InvariantCulture, $"{bytes} B");
    }
}
