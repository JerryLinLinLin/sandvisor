using System.Collections.Concurrent;
using System.Diagnostics;
using System.Globalization;
using System.Net.Sockets;
using System.Security;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Extensions.Logging;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Core.Storage;
using Sandvisor.Core.Virtualization;
using Sandvisor.Service.Diagnostics;
using Sandvisor.Service.Networking;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class SandboxRuntimeCoordinator
{
    private const int MaxMappedDirectoryStaticScanDepth = 2;

    private Action<string, IReadOnlyList<PreVerifiedLaunchFileInput>>? _onPreVerifiedLaunchFilesRecorded;
    private Action<string, StaticCapabilityProfile, string?, string?>? _onStaticCapabilityProfileRecorded;
    private Action<string, IReadOnlyList<string>?>? _onMappedHostPathPrefixesUpdated;
    private Func<Stream, OfflineDiskSignatureSnapshot?>? _offlineDiskSignatureInspector;
    private Func<string, Stream, StaticCapabilityProfile?>? _offlineDiskStaticInspector;

    internal Func<string, Stream, StaticCapabilityProfile?>? OfflineDiskStaticInspector => _offlineDiskStaticInspector;

    internal void AttachTelemetryPreVerifiedLaunchFilesHook(
        Action<string, IReadOnlyList<PreVerifiedLaunchFileInput>> onPreVerifiedLaunchFilesRecorded)
    {
        ArgumentNullException.ThrowIfNull(onPreVerifiedLaunchFilesRecorded);
        _onPreVerifiedLaunchFilesRecorded = onPreVerifiedLaunchFilesRecorded;
    }

    internal void AttachTelemetryStaticCapabilityProfileHook(
        Action<string, StaticCapabilityProfile, string?, string?> onStaticCapabilityProfileRecorded)
    {
        ArgumentNullException.ThrowIfNull(onStaticCapabilityProfileRecorded);
        _onStaticCapabilityProfileRecorded = onStaticCapabilityProfileRecorded;
    }

    internal void AttachTelemetryMappedHostPathPrefixesHook(
        Action<string, IReadOnlyList<string>?> onMappedHostPathPrefixesUpdated)
    {
        ArgumentNullException.ThrowIfNull(onMappedHostPathPrefixesUpdated);
        _onMappedHostPathPrefixesUpdated = onMappedHostPathPrefixesUpdated;
    }

    internal void AttachOfflineDiskSignatureInspector(
        Func<Stream, OfflineDiskSignatureSnapshot?> inspector)
    {
        ArgumentNullException.ThrowIfNull(inspector);
        _offlineDiskSignatureInspector = inspector;
    }

    internal void AttachOfflineDiskStaticInspector(
        Func<string, Stream, StaticCapabilityProfile?> inspector)
    {
        ArgumentNullException.ThrowIfNull(inspector);
        _offlineDiskStaticInspector = inspector;
    }

    private void InvokeTelemetryPreVerifiedLaunchFilesBestEffort(
        string sandboxId,
        IReadOnlyList<PreVerifiedLaunchFileInput> files)
    {
        if (files is null or { Count: 0 })
        {
            return;
        }

        try
        {
            _onPreVerifiedLaunchFilesRecorded?.Invoke(sandboxId, files);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "pre-verified-launch-files", ex);
        }
    }

    private void InvokeTelemetryStaticCapabilityProfileBestEffort(
        string sandboxId,
        StaticCapabilityProfile profile,
        string? sandboxName = null,
        string? ownerSid = null)
    {
        if (profile is null)
        {
            return;
        }

        try
        {
            _onStaticCapabilityProfileRecorded?.Invoke(sandboxId, profile, sandboxName, ownerSid);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, sandboxId, "static-capability-profile", ex);
        }
    }

    private void SyncSessionMappedHostPathPrefixesBestEffort(ActiveSandboxSession session)
    {
        Action<string, IReadOnlyList<string>?>? hook = _onMappedHostPathPrefixesUpdated;
        if (hook is null || session.IsTemplateMaintenance)
        {
            return;
        }

        try
        {
            var prefixes = new List<string>();
            void AddPrefix(string? rawPath)
            {
                if (string.IsNullOrWhiteSpace(rawPath))
                {
                    return;
                }

                if (!prefixes.Contains(rawPath, StringComparer.OrdinalIgnoreCase))
                {
                    prefixes.Add(rawPath);
                }
            }

            RunningSandboxInfo runningInfo = session.ToRunningInfo();
            if (runningInfo.ActiveSharedFolders is { Count: > 0 } activeFolders)
            {
                for (int i = 0; i < activeFolders.Count; i++)
                {
                    AddPrefix(activeFolders[i].HostPath);
                }
            }

            if (runningInfo.ActiveSessionMounts is { Count: > 0 } activeMounts)
            {
                for (int i = 0; i < activeMounts.Count; i++)
                {
                    AddPrefix(activeMounts[i].HostPath);
                }
            }

            IReadOnlyList<ActiveVirtualPlan9Mount> virtualMounts = session.GetVirtualPlan9MountsSnapshot();
            for (int i = 0; i < virtualMounts.Count; i++)
            {
                AddPrefix(virtualMounts[i].HostPath);
                AddPrefix(virtualMounts[i].ConfiguredHostPath);
            }

            hook(session.SandboxId, prefixes.Count > 0 ? prefixes : null);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogTelemetryLifecycleHookWarning(_logger, session.SandboxId, "mapped-host-path-prefixes", ex);
        }
    }

    private void DispatchAsyncPlan9DirectoryStaticScanBestEffort(
        string sandboxId,
        string sandboxName,
        string? ownerSid,
        CallerIdentityInfo caller,
        List<(string HostDirPath, string GuestMountPoint)> mountedDirectories)
    {
        if (_onStaticCapabilityProfileRecorded is null
            || mountedDirectories is null or { Count: 0 })
        {
            return;
        }

        SafeKernelHandle? bgCallerToken = null;
        if (ProcessTokenHelper.TryOpenVerifiedCallerPrimaryToken(caller, out SafeKernelHandle openedToken)
            && !openedToken.IsInvalid)
        {
            bgCallerToken = openedToken;
        }
        else
        {
            openedToken.Dispose();
            if (caller.RunImpersonated is not null)
            {
                return;
            }
        }

        var dirSnapshot = new List<(string HostDirPath, string GuestMountPoint)>(mountedDirectories.Count);
        for (int i = 0; i < mountedDirectories.Count; i++)
        {
            dirSnapshot.Add(mountedDirectories[i]);
        }

        _ = Task.Run(
            () =>
            {
                using (bgCallerToken)
                {
                    int inspectedCount = 0;
                    int enumeratedDirs = 0;
                    int enumeratedEntries = 0;
                    const int MaxEnumeratedDirectories = 128;
                    const int MaxEnumeratedEntries = 4_096;
                    var enumOptions = new EnumerationOptions
                    {
                        AttributesToSkip = FileAttributes.ReparsePoint,
                        IgnoreInaccessible = true,
                        RecurseSubdirectories = false,
                    };

                    for (int d = 0; d < dirSnapshot.Count && inspectedCount < GuestControlClient.MaxAsyncSiblingStaticFiles && enumeratedDirs < MaxEnumeratedDirectories && enumeratedEntries < MaxEnumeratedEntries; d++)
                    {
                        if (!_runningSessions.ContainsKey(sandboxId))
                        {
                            break;
                        }

                        (string hostDirPath, string guestMountPoint) = dirSnapshot[d];
                        try
                        {
                            (SafeFileHandle rootDirHandle, string canonicalRoot) =
                                SafeHostFileAccess.OpenDirectoryHandleLockedNoReparseAsCaller(
                                    caller,
                                    hostDirPath,
                                    requireWriteAccess: false,
                                    callerPrimaryToken: bgCallerToken);
                            using (rootDirHandle)
                            {
                                var stack = new Stack<(string FullDir, string RelDir, int Depth)>();
                                stack.Push((canonicalRoot, string.Empty, 0));

                                while (stack.Count > 0
                                    && inspectedCount < GuestControlClient.MaxAsyncSiblingStaticFiles
                                    && enumeratedDirs < MaxEnumeratedDirectories
                                    && enumeratedEntries < MaxEnumeratedEntries)
                                {
                                    if (!_runningSessions.ContainsKey(sandboxId))
                                    {
                                        break;
                                    }

                                    enumeratedDirs++;
                                    (string currentDir, string currentRel, int depth) = stack.Pop();
                                    int remainingEntries = MaxEnumeratedEntries - enumeratedEntries;
                                    (List<string> childDirs, List<string> childFiles, int seenEntries) = ProcessTokenHelper.RunWithCallerToken(
                                        caller,
                                        bgCallerToken,
                                        () =>
                                        {
                                            var dirs = new List<string>();
                                            var files = new List<string>();
                                            int seen = 0;
                                            try
                                            {
                                                foreach (string file in Directory.EnumerateFiles(currentDir, "*", enumOptions))
                                                {
                                                    if (++seen > remainingEntries)
                                                    {
                                                        break;
                                                    }

                                                    if (GuestControlClient.IsStaticInspectableExtension(Path.GetExtension(file)))
                                                    {
                                                        files.Add(file);
                                                    }
                                                }

                                                if (depth < MaxMappedDirectoryStaticScanDepth && seen < remainingEntries)
                                                {
                                                    foreach (string subDir in Directory.EnumerateDirectories(currentDir, "*", enumOptions))
                                                    {
                                                        if (++seen > remainingEntries || dirs.Count >= MaxEnumeratedDirectories)
                                                        {
                                                            break;
                                                        }

                                                        dirs.Add(subDir);
                                                    }
                                                }
                                            }
                                            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
                                            {
                                            }

                                            return (dirs, files, seen);
                                        });
                                    enumeratedEntries += seenEntries;

                                    for (int f = 0; f < childFiles.Count && inspectedCount < GuestControlClient.MaxAsyncSiblingStaticFiles; f++)
                                    {
                                        if (!_runningSessions.ContainsKey(sandboxId))
                                        {
                                            break;
                                        }

                                        string hostFile = childFiles[f];
                                        string fileName = Path.GetFileName(hostFile);
                                        string relPath = string.IsNullOrEmpty(currentRel)
                                            ? fileName
                                            : Path.Combine(currentRel, fileName);
                                        string guestFilePath = Path.Combine(guestMountPoint, relPath);

                                        try
                                        {
                                            (SafeFileHandle fileHandle, string finalFilePath, long fileLen, _, _, _) =
                                                SafeHostFileAccess.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(
                                                    caller,
                                                    hostFile,
                                                    bgCallerToken);
                                            using (fileHandle)
                                            {
                                                if (!HostPathMappingPolicy.IsSameOrDescendant(finalFilePath, canonicalRoot))
                                                {
                                                    continue;
                                                }

                                                StaticCapabilityProfile staticProfile = StaticIntentAnalyzer.Shared.AnalyzeHandle(
                                                    fileHandle,
                                                    guestFilePath,
                                                    StaticArtifactSourceKind.PreLaunchMapped,
                                                    knownLength: fileLen,
                                                    allowTier2: false);
                                                inspectedCount++;
                                                if (_runningSessions.ContainsKey(sandboxId)
                                                    && (staticProfile.FormatKind != StaticArtifactFormatKind.Unknown
                                                        || staticProfile.CapabilityBits != StaticCapabilityBits.None
                                                        || staticProfile.StructuralFlags != StaticStructuralAnomalies.None
                                                        || staticProfile.Capabilities.Count > 0))
                                                {
                                                    InvokeTelemetryStaticCapabilityProfileBestEffort(
                                                        sandboxId,
                                                        staticProfile,
                                                        sandboxName,
                                                        ownerSid);
                                                }
                                            }
                                        }
                                        catch (Exception ex) when (ex is IOException
                                            or UnauthorizedAccessException
                                            or System.ComponentModel.Win32Exception
                                            or ArgumentException
                                            or NotSupportedException
                                            or PathTooLongException
                                            or InvalidDataException
                                            or ObjectDisposedException)
                                        {
                                        }
                                    }

                                    if (depth < MaxMappedDirectoryStaticScanDepth)
                                    {
                                        for (int s = 0; s < childDirs.Count; s++)
                                        {
                                            string dirName = Path.GetFileName(Path.TrimEndingDirectorySeparator(childDirs[s]));
                                            if (string.IsNullOrEmpty(dirName))
                                            {
                                                continue;
                                            }

                                            string relSub = string.IsNullOrEmpty(currentRel)
                                                ? dirName
                                                : Path.Combine(currentRel, dirName);
                                            stack.Push((childDirs[s], relSub, depth + 1));
                                        }
                                    }
                                }
                            }
                        }
                        catch (Exception ex) when (ex is IOException
                            or UnauthorizedAccessException
                            or System.ComponentModel.Win32Exception
                            or ArgumentException
                            or NotSupportedException
                            or PathTooLongException)
                        {
                        }
                    }
                }
            },
            CancellationToken.None);
    }

    internal sealed class TrackedCopyOperation
    {
        private readonly Lock _lock = new();
        private string _sandboxId;
        private int _filesCompleted;
        private int _totalFiles;
        private long _bytesCopied;
        private long _totalBytes;
        private bool _isTransferActive;
        private bool _hasProgress;
        private bool _isCompleted;
        private bool _isCanceled;
        private string? _errorMessage;

        public TrackedCopyOperation(
            string operationId,
            string sandboxId,
            string ownerSid,
            string targetName,
            CancellationTokenSource cts)
        {
            OperationId = operationId;
            _sandboxId = sandboxId;
            OwnerSid = ownerSid;
            TargetName = targetName;
            Cts = cts;
        }

        public string OperationId { get; }

        public string SandboxId
        {
            get
            {
                lock (_lock)
                {
                    return _sandboxId;
                }
            }
            set
            {
                lock (_lock)
                {
                    _sandboxId = value;
                }
            }
        }

        public string OwnerSid { get; }

        public string TargetName { get; }

        public CancellationTokenSource Cts { get; }

        public void BeginTransfer()
        {
            lock (_lock)
            {
                _hasProgress = false;
                _isTransferActive = true;
            }
        }

        public void EndTransfer()
        {
            lock (_lock)
            {
                _isTransferActive = false;
                _hasProgress = false;
            }
        }

        public void UpdateProgress(int filesCompleted, int totalFiles, long bytesCopied, long totalBytes)
        {
            lock (_lock)
            {
                _filesCompleted = filesCompleted;
                _totalFiles = totalFiles;
                _bytesCopied = bytesCopied;
                _totalBytes = totalBytes;
                _hasProgress = true;
            }
        }

        public void MarkCanceled()
        {
            lock (_lock)
            {
                _isCanceled = true;
                _isTransferActive = false;
            }
        }

        public void MarkCompleted(string? errorMessage = null)
        {
            lock (_lock)
            {
                _isCompleted = true;
                _isTransferActive = false;
                _errorMessage = errorMessage;
            }
        }

        public bool TryGetActiveInfo(out CopyProgressInfo? info)
        {
            lock (_lock)
            {
                if (!_isTransferActive || !_hasProgress || _isCompleted || _isCanceled)
                {
                    info = null;
                    return false;
                }

                info = new CopyProgressInfo(
                    OperationId: OperationId,
                    SandboxId: _sandboxId,
                    TargetName: TargetName,
                    FilesCompleted: _filesCompleted,
                    TotalFiles: _totalFiles,
                    BytesCopied: _bytesCopied,
                    TotalBytes: _totalBytes,
                    IsCompleted: _isCompleted,
                    IsCanceled: _isCanceled,
                    ErrorMessage: _errorMessage);
                return true;
            }
        }
    }

    private struct TrackedCopyTransferScope : IDisposable
    {
        private SandboxRuntimeCoordinator? _coordinator;
        private TrackedCopyOperation? _operation;

        public TrackedCopyTransferScope(SandboxRuntimeCoordinator coordinator, TrackedCopyOperation? operation)
        {
            _coordinator = coordinator;
            _operation = operation;
            Interlocked.Increment(ref coordinator._activeCopyCount);
            operation?.BeginTransfer();
        }

        public void Dispose()
        {
            SandboxRuntimeCoordinator? coordinator = Interlocked.Exchange(ref _coordinator, null);
            if (coordinator is null)
            {
                return;
            }

            TrackedCopyOperation? operation = Interlocked.Exchange(ref _operation, null);
            operation?.EndTransfer();
            Interlocked.Decrement(ref coordinator._activeCopyCount);
        }
    }

    public IReadOnlyList<CopyProgressInfo>? GetActiveCopyOperationsForCaller(
        CallerIdentityInfo caller,
        bool isAdmin)
    {
        if (_activeCopyOperations.IsEmpty)
        {
            return null;
        }

        List<CopyProgressInfo>? results = null;
        foreach (TrackedCopyOperation op in _activeCopyOperations.Values)
        {
            if ((isAdmin || HostEnvironmentService.IsOwnedByCaller(op.OwnerSid, caller.Sid))
                && op.TryGetActiveInfo(out CopyProgressInfo? activeInfo)
                && activeInfo is not null)
            {
                results ??= [];
                results.Add(activeInfo);
            }
        }

        return results;
    }

    public Task<IpcResponse> HandleCancelLaunchOperationAsync(
        string requestId,
        string? operationId,
        CallerIdentityInfo caller)
    {
        if (string.IsNullOrWhiteSpace(operationId))
        {
            return Task.FromResult(new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload")));
        }

        string trimmedId = operationId.Trim();
        TrackedCopyOperation? op = null;
        string scopedKey = BuildOperationTrackingKey(caller.Sid, trimmedId);
        if (!_activeCopyOperations.TryGetValue(scopedKey, out op))
        {
            if (IsEffectiveAdmin(caller))
            {
                foreach (TrackedCopyOperation candidate in _activeCopyOperations.Values)
                {
                    if (string.Equals(candidate.OperationId, trimmedId, StringComparison.OrdinalIgnoreCase))
                    {
                        op = candidate;
                        break;
                    }
                }
            }

            if (op is null)
            {
                return Task.FromResult(new IpcResponse(requestId, Success: true));
            }
        }

        if (!IsAuthorizedForSandbox(caller, op.OwnerSid))
        {
            return Task.FromResult(ServiceRequestHelpers.ElevationRequiredResponse(requestId));
        }

        op.MarkCanceled();
        try
        {
            op.Cts.Cancel();
        }
        catch (ObjectDisposedException)
        {
            // Operation already finished and cleaned up its CTS.
        }

        return Task.FromResult(new IpcResponse(requestId, Success: true));
    }

    public async Task<IpcResponse> HandleLaunchSandboxAsync(
        string requestId,
        LaunchSandboxRequest? launchRequest,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        if (launchRequest is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"));
        }

        if (!string.IsNullOrWhiteSpace(launchRequest.SandboxId)
            && !ResourceIdValidator.IsValidId(launchRequest.SandboxId.Trim()))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, launchRequest.SandboxId.Trim());
        }

        if (!string.IsNullOrWhiteSpace(launchRequest.TemplateId)
            && !ResourceIdValidator.IsValidId(launchRequest.TemplateId.Trim()))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, launchRequest.TemplateId.Trim());
        }

        if (!string.IsNullOrWhiteSpace(launchRequest.AppId)
            && !ResourceIdValidator.IsValidId(launchRequest.AppId.Trim()))
        {
            return ServiceRequestHelpers.InvalidResourceIdResponse(requestId, launchRequest.AppId.Trim());
        }

        if (!string.IsNullOrWhiteSpace(launchRequest.CustomSandboxName)
            && !ResourceNameValidator.TryNormalize(launchRequest.CustomSandboxName, out _))
        {
            return ServiceRequestHelpers.InvalidResourceNameResponse(requestId);
        }

        if (!string.IsNullOrWhiteSpace(launchRequest.AppDisplayName)
            && !ResourceNameValidator.TryNormalize(launchRequest.AppDisplayName, out _))
        {
            return ServiceRequestHelpers.InvalidResourceNameResponse(requestId);
        }

        if (!string.IsNullOrWhiteSpace(launchRequest.AppWingetId)
            && !Sandvisor.Core.Software.WingetIdValidator.TryNormalize(launchRequest.AppWingetId, out _))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "Invalid AppWingetId format.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (launchRequest.GuestAppLaunch is not null
            && !GuestAppLaunchTargetValidator.TrySanitizeLaunchDescriptor(
                launchRequest.GuestAppLaunch,
                out _,
                out string? guestLaunchError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: guestLaunchError ?? "Invalid GuestAppLaunch descriptor.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (launchRequest.CustomNetworkProfile is not null
            && !NetworkProfilePolicyValidator.TryValidateNetworkProfile(launchRequest.CustomNetworkProfile, out string? launchNetworkError))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: launchNetworkError ?? "Invalid network profile configuration.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        List<(string Path, FileDeliveryMode RequestedMode)> requestedTargets;
        try
        {
            requestedTargets = SandboxDeliveryPlanner.CollectRequestedTargets(launchRequest);
        }
        catch (ArgumentOutOfRangeException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }
        catch (ArgumentException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        string? callerUserProfile = ProcessTokenHelper.TryResolveCallerUserProfileDirectory(caller);
        List<ResolvedTargetItem> resolvedTargets = new(requestedTargets.Count);
        List<string> normalizedTargetPaths = new(requestedTargets.Count);

        for (int i = 0; i < requestedTargets.Count; i++)
        {
            (string targetPath, FileDeliveryMode requestedMode) = requestedTargets[i];
            bool isFile;
            bool isDirectory;
            try
            {
                (isFile, isDirectory) = ProcessTokenHelper.RunAsCaller(
                    caller,
                    () => (File.Exists(targetPath), Directory.Exists(targetPath)));
            }
            catch (UnauthorizedAccessException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }

            if (!isFile && !isDirectory)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TargetNotFound", targetPath),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            FileDeliveryMode effectiveMode = HostPathMappingPolicy.ResolveEffectiveMode(requestedMode, isFile: !isDirectory);
            HostPathPolicyEvaluation policy = HostPathMappingPolicy.Evaluate(
                targetPath,
                isFile: !isDirectory,
                effectiveMode,
                dataRootPath: _configStore.DataRootPath,
                callerUserProfilePath: callerUserProfile);
            if (policy.IsBlocked)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: policy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", targetPath),
                    ErrorCode: policy.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked);
            }

            if (!launchRequest.ForceHostInstalledRun)
            {
                PathAnalysisResult analysis = PathSafetyAnalyzer.Analyze(targetPath);
                if (analysis.RequiresHostInstallWarning)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: analysis.WarningMessage
                            ?? "Target executable resides in a host installation directory.");
                }
            }

            resolvedTargets.Add(new ResolvedTargetItem(targetPath, isDirectory, effectiveMode));
            normalizedTargetPaths.Add(targetPath);
        }

        using var operationCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        string? operationTrackingKey = null;
        TrackedCopyOperation? trackedCopyOp = null;
        if (SandboxDeliveryPlanner.HasAnyCopyTarget(resolvedTargets))
        {
            string targetLabel = resolvedTargets.Count == 1
                ? Path.GetFileName(Path.TrimEndingDirectorySeparator(resolvedTargets[0].HostPath))
                : string.Create(CultureInfo.InvariantCulture, $"{resolvedTargets.Count} items");
            if (string.IsNullOrWhiteSpace(targetLabel))
            {
                targetLabel = resolvedTargets[0].HostPath;
            }

            (operationTrackingKey, trackedCopyOp) = RegisterTrackedCopyOperation(
                requestedOperationId: launchRequest.OperationId,
                sandboxId: launchRequest.SandboxId?.Trim() ?? string.Empty,
                ownerSid: caller.Sid,
                targetName: targetLabel,
                cts: operationCts);
        }

        // Existing sandbox path: serialize with lock order templateLock -> sandboxLock.
        IpcResponse response;
        try
        {
            if (!string.IsNullOrWhiteSpace(launchRequest.SandboxId))
            {
                string targetSandboxId = launchRequest.SandboxId.Trim();
                response = await LaunchExistingSandboxAsync(
                    requestId,
                    launchRequest with { SandboxId = targetSandboxId },
                    targetSandboxId,
                    resolvedTargets,
                    normalizedTargetPaths,
                    trackedCopyOp,
                    caller,
                    operationCts.Token).ConfigureAwait(false);
            }
            else
            {
                response = await LaunchNewSandboxAsync(
                    requestId,
                    launchRequest,
                    resolvedTargets,
                    normalizedTargetPaths,
                    trackedCopyOp,
                    caller,
                    operationCts.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException) when (operationCts.IsCancellationRequested && !cancellationToken.IsCancellationRequested)
        {
            trackedCopyOp?.MarkCanceled();
            string sandboxLabel = launchRequest.SandboxId?.Trim() ?? "sandbox";
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.CopyCanceled", sandboxLabel),
                ErrorCode: IpcErrorCodes.OperationCanceled);
        }
        finally
        {
            if (trackedCopyOp is not null && operationTrackingKey is not null)
            {
                CompleteAndUnregisterTrackedCopyOperation(operationTrackingKey, trackedCopyOp);
            }
        }

        if (response is { Success: true, LaunchedSandbox: RunningSandboxInfo launched })
        {
            string launchedOwnerSid = _runningSessions.TryGetValue(launched.SandboxId, out ActiveSandboxSession? launchedSession)
                && !string.IsNullOrWhiteSpace(launchedSession.OwnerSid)
                ? launchedSession.OwnerSid
                : caller.Sid;
            string? vpnWarning = _vpnManager.EvaluateAndLogAvailabilityWarning(
                launched.SandboxId,
                launched.Name,
                launched.EffectiveNetwork,
                ownerSid: launchedOwnerSid);
            if (!string.IsNullOrWhiteSpace(vpnWarning))
            {
                response = response with
                {
                    WarningMessage = CombineWarningMessages(response.WarningMessage, vpnWarning),
                };
            }
        }

        return response;
    }

    public async Task<IpcResponse> HandleStopSandboxAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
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

        using IDisposable sandboxLock = await AcquireSandboxLockWithRebootDrainAsync(
            trimmedId,
            caller,
            cancellationToken,
            canCancelReboot: session => !(session.IsTemplateMaintenance
                && !string.IsNullOrWhiteSpace(session.MaintenanceTemplateId)
                && _hasActiveSoftwareJobForTemplate?.Invoke(session.MaintenanceTemplateId) == true))
            .ConfigureAwait(false);
        {
            if (_runningSessions.TryGetValue(trimmedId, out ActiveSandboxSession? runningSession))
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (runningSession.IsTemplateMaintenance
                    && !string.IsNullOrWhiteSpace(runningSession.MaintenanceTemplateId)
                    && _hasActiveSoftwareJobForTemplate?.Invoke(runningSession.MaintenanceTemplateId) == true)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", runningSession.Name),
                        ErrorCode: IpcErrorCodes.Conflict);
                }
            }

            if (runningSession is null)
            {
                SandboxProfile? persisted = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);
                if (persisted is not null && !IsAuthorizedForSandbox(caller, persisted.OwnerSid))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }
            }

            // Once an in-flight reboot has been drained via MarkExternalStopRequested(), complete terminal
            // teardown even if the caller's token was canceled mid-drain so no zombie Restarting session remains.
            CancellationToken teardownToken = runningSession is { IsExternalStopRequested: true }
                ? CancellationToken.None
                : cancellationToken;
            await StopSandboxLockedAsync(trimmedId, caller, teardownToken).ConfigureAwait(false);
            return new IpcResponse(requestId, Success: true);
        }
    }

    public async Task<IpcResponse> HandleEndSandboxAnalysisAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
        Func<ActiveSandboxSession, CancellationToken, Task<string?>> runPreTeardownOfflineScanAsync,
        Func<string, string, CallerIdentityInfo, CancellationToken, Task<IpcResponse>> runStoppedOfflineScanFallbackAsync,
        Func<string, string, CallerIdentityInfo, CancellationToken, Task<IpcResponse>> buildStoppedSummaryResponseAsync,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(runPreTeardownOfflineScanAsync);
        ArgumentNullException.ThrowIfNull(runStoppedOfflineScanFallbackAsync);
        ArgumentNullException.ThrowIfNull(buildStoppedSummaryResponseAsync);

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

        bool wasRunning = false;
        Exception? offlineScanError = null;
        string? offlineScanWarning = null;

        using (IDisposable sandboxLock = await AcquireSandboxLockWithRebootDrainAsync(
            trimmedId,
            caller,
            cancellationToken,
            canCancelReboot: static session => !session.IsTemplateMaintenance)
            .ConfigureAwait(false))
        {
            if (_runningSessions.TryGetValue(trimmedId, out ActiveSandboxSession? runningSession))
            {
                if (!IsAuthorizedForSession(caller, runningSession))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }

                if (runningSession.IsTemplateMaintenance)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestartMaintenance"),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                wasRunning = true;
                bool skipCustomScan = runningSession.IsForensicHoldActive;

                // Complete terminal teardown even if caller cancels mid-drain so no zombie session remains.
                CancellationToken teardownToken = runningSession.IsExternalStopRequested
                    ? CancellationToken.None
                    : cancellationToken;

                await StopSandboxLockedAsync(
                    trimmedId,
                    caller,
                    teardownToken,
                    beforeStoppedTelemetryFinalizationAsync: skipCustomScan
                        ? null
                        : async (stoppedSession, ct) =>
                        {
                            try
                            {
                                offlineScanWarning = await runPreTeardownOfflineScanAsync(stoppedSession, ct).ConfigureAwait(false);
                            }
                            catch (Exception ex) when (ex is not OutOfMemoryException)
                            {
                                offlineScanError = ex;
                                LogShutdownCleanupError(_logger, stoppedSession.SandboxId, ex);
                            }
                        }).ConfigureAwait(false);
            }
            else
            {
                SandboxProfile? persisted = await _configStore.GetSandboxAsync(trimmedId, cancellationToken).ConfigureAwait(false);
                if (persisted is not null && !IsAuthorizedForSandbox(caller, persisted.OwnerSid))
                {
                    return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                }
            }
        }

        if (!wasRunning)
        {
            return await runStoppedOfflineScanFallbackAsync(requestId, trimmedId, caller, cancellationToken).ConfigureAwait(false);
        }

        IpcResponse summaryResp = await buildStoppedSummaryResponseAsync(requestId, trimmedId, caller, cancellationToken).ConfigureAwait(false);
        if (offlineScanError is not null)
        {
            return new IpcResponse(
                RequestId: requestId,
                Success: false,
                ErrorMessage: offlineScanError.Message,
                TelemetrySummary: summaryResp.TelemetrySummary);
        }

        return summaryResp.Success
            ? summaryResp with { WarningMessage = offlineScanWarning }
            : new IpcResponse(requestId, Success: true, WarningMessage: offlineScanWarning);
    }

    public async Task<IpcResponse> HandleRestartSandboxAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken,
        bool startInBackground = false)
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

        // Maintain global lock order: templateLock BEFORE sandboxLock.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            SandvisorStateDocument peekState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? peekProfile = ServiceRequestHelpers.FindSandbox(peekState, trimmedId);
            string? lockedTemplateId = peekProfile is not null && !string.IsNullOrWhiteSpace(peekProfile.TemplateId)
                ? peekProfile.TemplateId
                : null;

            IDisposable? templateLock = lockedTemplateId is not null
                ? await AcquireTemplateLockAsync(lockedTemplateId, cancellationToken).ConfigureAwait(false)
                : null;
            try
            {
                using IDisposable sandboxLock = await AcquireSandboxLockAsync(trimmedId, cancellationToken)
                    .ConfigureAwait(false);
                {
                    if (_runningSessions.TryGetValue(trimmedId, out ActiveSandboxSession? runningSession))
                    {
                        if (!IsAuthorizedForSession(caller, runningSession))
                        {
                            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                        }

                        if (runningSession.State == SandboxInstanceState.Restarting)
                        {
                            return ServiceRequestHelpers.SandboxRestartingResponse(requestId, runningSession.Name);
                        }

                        if (runningSession.IsTemplateMaintenance)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestartMaintenance"),
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        if (runningSession.LifecycleMode == LifecycleMode.Ephemeral)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestartEphemeral"),
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }
                    }

                    SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SandboxProfile? profile = ServiceRequestHelpers.FindSandbox(state, trimmedId);
                    if (profile is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    if (!IsAuthorizedForSandbox(caller, profile.OwnerSid))
                    {
                        return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                    }

                    if (!string.Equals(profile.TemplateId, lockedTemplateId, StringComparison.OrdinalIgnoreCase)
                        && !string.IsNullOrWhiteSpace(profile.TemplateId))
                    {
                        continue;
                    }

                    if (profile.LifecycleMode != LifecycleMode.Persistent)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxPersistentOnly"),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(state, profile.TemplateId);
                    if (template is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", profile.TemplateId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    BaseImageRecord? baseImage = ServiceRequestHelpers.FindBaseImage(state, template.BaseImageId);
                    if (baseImage is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", template.BaseImageId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    if (GuestEnvironmentCompatibility.IsSandboxOutdated(state, profile))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", profile.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (_hasActiveSoftwareJobForTemplate?.Invoke(template.Id) == true)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                            ErrorCode: IpcErrorCodes.Conflict);
                    }

                    if (IsTemplateInMaintenance(template.Id))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateInMaintenance", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (runningSession is not null)
                    {
                        await StopSandboxLockedAsync(trimmedId, caller, cancellationToken).ConfigureAwait(false);
                    }

                    if (string.IsNullOrWhiteSpace(profile.ActiveVhdxPath)
                        || !ResourceIdValidator.IsPathWithinDirectory(profile.ActiveVhdxPath, _configStore.DataRootPath)
                        || !File.Exists(profile.ActiveVhdxPath))
                    {
                        try
                        {
                            GuestControlClient.EnsureHostFreeSpaceReserve(
                                _configStore.DataRootPath,
                                GuestControlClient.MinHostFreeDiskReserveBytes);
                        }
                        catch (IOException ex)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: ex.Message,
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        string activePath = Path.Combine(_configStore.SandboxesDirectory, profile.Id, "active.vhdx");
                        _vhdxManager.CreateDifferencingVhdx(activePath, template.VhdxPath);
                        profile = await _configStore.UpdateSandboxAsync(
                            profile.Id,
                            p => p with { ActiveVhdxPath = activePath },
                            cancellationToken).ConfigureAwait(false);
                    }

                    profile = await _configStore.UpdateSandboxAsync(
                        profile.Id,
                        p => p with { LastUsedAtUtc = DateTimeOffset.UtcNow },
                        cancellationToken).ConfigureAwait(false);

                    // Release templateLock before long VM boot so other sandboxes on this template are not blocked.
                    if (templateLock is not null)
                    {
                        templateLock.Dispose();
                        templateLock = null;
                    }

                    SandvisorGlobalSettings restartCallerSettings = state.GetEffectiveSettingsForUser(caller.Sid);
                    string guestDropFolder = SandboxDeliveryPlanner.ResolveGuestDropFolder(
                        restartCallerSettings.DefaultDropLocation,
                        GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage));

                    ActiveSandboxSession restartedSession;
                    GuestLaunchDescriptor launchDescriptor;
                    string? restartGpuWarning;
                    try
                    {
                        (restartedSession, launchDescriptor, restartGpuWarning, _) = await BootNewSessionAsync(
                            profile: profile,
                            template: template,
                            baseImage: baseImage,
                            targetPaths: [],
                            arguments: null,
                            guestDropFolder: guestDropFolder,
                            caller: caller,
                            isTemplateMaintenance: false,
                            maintenanceTemplateId: null,
                            standbyVm: null,
                            defaultBehaviorMonitoring: state.Settings.EnableBehaviorMonitoring,
                            defaultApiHooking: state.Settings.EnableApiHooking,
                            disableWindowsSecurity: restartCallerSettings.DefaultDisableWindowsSecurity,
                            keepWindowsInBackground: restartCallerSettings.KeepSandboxWindowsInBackground,
                            startInBackground: startInBackground,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                    catch (SandboxAdmissionException ex)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: ex.Message,
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    string? restartVpnWarning = _vpnManager.EvaluateAndLogAvailabilityWarning(
                        restartedSession.SandboxId,
                        restartedSession.Name,
                        restartedSession.EffectiveNetwork,
                        ownerSid: restartedSession.OwnerSid);

                    SandvisorStateDocument updatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SandboxProfile latestProfile = updatedState.Sandboxes.FirstOrDefault(
                        s => string.Equals(s.Id, profile.Id, StringComparison.OrdinalIgnoreCase)) ?? profile;
                    return new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        State: updatedState,
                        LaunchedSandbox: restartedSession.ToRunningInfo(launchDescriptor),
                        Sandbox: latestProfile,
                        WarningMessage: CombineWarningMessages(restartGpuWarning, restartVpnWarning));
                }
            }
            finally
            {
                templateLock?.Dispose();
            }
        }

        return new IpcResponse(
            requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId));
    }

    public async Task<IpcResponse> HandleSaveSandboxStateAsync(
        string requestId,
        string? sandboxId,
        CallerIdentityInfo caller,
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

        using IDisposable sandboxLock = await AcquireSandboxLockAsync(trimmedId, cancellationToken)
            .ConfigureAwait(false);
        {
            if (!_runningSessions.TryGetValue(trimmedId, out ActiveSandboxSession? session))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", trimmedId),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (!IsAuthorizedForSession(caller, session))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            if (session.State == SandboxInstanceState.Restarting)
            {
                return ServiceRequestHelpers.SandboxRestartingResponse(requestId, session.Name);
            }

            if (session.AgentHealth != GuestAgentHealth.Healthy)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (session.LifecycleMode != LifecycleMode.Persistent || session.IsTemplateMaintenance)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxPersistentOnly"),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? profile = ServiceRequestHelpers.FindSandbox(state, trimmedId);
            if (profile is null)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", trimmedId),
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            if (GuestEnvironmentCompatibility.IsSandboxOutdated(state, profile))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", profile.Name),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            if (profile.LifecycleMode != LifecycleMode.Persistent)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxPersistentOnly"),
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            IReadOnlyList<HcsPlan9Share> extraShares = session.GetExtraPlan9SharesSnapshot();
            if (session.HasGpuPv || profile.Gpu.Mode != GpuMode.Disabled)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStateGpu"));
            }

            if (session.HasPendingHardwareRestart)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStatePendingRestart"));
            }

            if (!session.CanSaveVmState
                || session.HasPlan9Device
                || !HcsComputeManager.CanSaveVmState(
                    profile,
                    extraShares,
                    hasActiveVirtualPlan9Mounts: session.GetVirtualPlan9MountsSnapshot().Count > 0))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStatePlan9"));
            }

            long requiredSaveSpaceBytes =
                ((long)Math.Clamp(
                    profile.Resources.MemoryLimitMb,
                    SandboxStorageCoordinator.MinSandboxMemoryMb,
                    SandboxStorageCoordinator.MaxSandboxMemoryMb) * 1024L * 1024L)
                + GuestControlClient.MinHostFreeDiskReserveBytes;
            try
            {
                GuestControlClient.EnsureHostFreeSpaceReserve(_configStore.DataRootPath, requiredSaveSpaceBytes);
            }
            catch (IOException ex)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.PreconditionFailed);
            }

            bool removed = false;
            bool teardownStarted = false;
            bool isVmLeftOver = false;
            string saveStateFilePath = Path.Combine(_configStore.SandboxesDirectory, profile.Id, "saved-state.vmrs");

            await session.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (!_runningSessions.ContainsKey(trimmedId))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotRunning", trimmedId));
                }

                // Re-check under SessionLock in case a temporary T2 file mount was attached concurrently.
                if (!session.CanSaveVmState
                    || session.HasPlan9Device
                    || session.GetVirtualPlan9MountsSnapshot().Count > 0)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotSaveStatePlan9"));
                }

                if (session.AgentHealth != GuestAgentHealth.Healthy)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name));
                }

                teardownStarted = true;
                session.State = SandboxInstanceState.Draining;
                session.CancelExecLifetime();
                await StopWatcherBestEffortAsync(session, calledFromWatcher: false).ConfigureAwait(false);
                await SessionVpnManager.DisposeBridgeBestEffortAsync(session).ConfigureAwait(false);
                if (session.EffectiveNetwork.Mode == NetworkIsolationMode.VpnTunnel
                    && session.RuntimeVmId != Guid.Empty)
                {
                    await _vpnManager.TryDisableGuestTunnelBestEffortAsync(session.RuntimeVmId).ConfigureAwait(false);
                }

                if (session.RuntimeVmId != Guid.Empty)
                {
                    _ = await _guestControlClient
                        .TryPrepareGuestForSaveStateAsync(session.RuntimeVmId, TimeSpan.FromSeconds(2), cancellationToken)
                        .ConfigureAwait(false);
                    _ = await _guestControlClient
                        .TryFlushVolumesAsync(session.RuntimeVmId, TimeSpan.FromSeconds(2), cancellationToken)
                        .ConfigureAwait(false);
                }

                await DisposeVirtualPlan9ServerBestEffortAsync(session).ConfigureAwait(false);
                await DisposeRdpTunnelBestEffortAsync(session).ConfigureAwait(false);

                // Delete any stale .vmrs and sibling .key files before saving new state.
                HostEnvironmentService.TryDeleteSavedStateBestEffort(saveStateFilePath, _logger);

                byte[]? savedSessionKey = _guestControlClient.TryGetVmSessionKey(session.RuntimeVmId);

                // Flush buffered Asta markers, pending findings, the current active-time slice, and process trust
                // before the .vmrs hibernation save so no detection state is lost across save/resume. This is the
                // last step, because a telemetry poll that began earlier can still deliver a batch until now.
                InvokeFlushDetectionStateForSaveStateBestEffort(session.SandboxId);

                await _hcsComputeManager.SaveVmStateAsync(
                    session.SystemHandle,
                    session.ComputeSystemId,
                    saveStateFilePath,
                    profile,
                    cancellationToken).ConfigureAwait(false);

                HostEnvironmentService.SaveProtectedSavedStateKeyBestEffort(saveStateFilePath, savedSessionKey, _logger);
                _guestControlClient.UnregisterVmSessionKey(session.RuntimeVmId);

                // Ending the machine can take a while, and without this the next save would delete the state.
                SandboxProfile updatedProfile = await _configStore.UpdateSandboxAsync(
                    profile.Id,
                    p => p with
                    {
                        SavedStateFilePath = saveStateFilePath,
                        LastUsedAtUtc = DateTimeOffset.UtcNow,
                    },
                    CancellationToken.None).ConfigureAwait(false);

                // HcsSaveComputeSystem(ToFile) persists the .vmrs file while leaving the compute
                // system alive in Paused state, holding exclusive locks on active.vhdx and
                // active.vmgs. Terminate it explicitly before closing the handle so subsequent
                // restore, cold-boot, or delete operations can open those files cleanly.
                try
                {
                    await _hcsComputeManager
                        .TerminateVmAsync(session.SystemHandle, session.ComputeSystemId, CancellationToken.None)
                        .ConfigureAwait(false);
                }
                catch (HcsOperationException ex)
                {
                    // The state is saved, so this is no reason to fail and delete it.
                    isVmLeftOver = true;
                    LogVmDidNotEnd(_logger, session.ComputeSystemId, session.SandboxId, ex);
                }

                await CloseVmHandleAsync(session.SystemHandle, session.SandboxId).ConfigureAwait(false);

                if (session.NetworkEndpoint is not null)
                {
                    await DeleteEndpointBestEffortAsync(session.NetworkEndpoint.EndpointId).ConfigureAwait(false);
                }

                session.State = SandboxInstanceState.SavedState;
                if (isVmLeftOver)
                {
                    FollowLeftoverVm(LeftoverVm.FromSession(session));
                }

                removed = _runningSessions.TryRemove(trimmedId, out _);

                SandvisorStateDocument updatedState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                return new IpcResponse(
                    RequestId: requestId,
                    Success: true,
                    State: updatedState,
                    Sandbox: updatedProfile);
            }
            catch (Exception ex)
            {
                LogSaveStateFailed(_logger, trimmedId, saveStateFilePath, ex);
                // Avoid leaving a dead Draining zombie session after watcher/tunnel teardown or VM pause.
                if (teardownStarted && !removed)
                {
                    removed = _runningSessions.TryRemove(trimmedId, out _);
                    HostEnvironmentService.TryDeleteSavedStateBestEffort(saveStateFilePath, _logger);
                    await DisposeVirtualPlan9ServerBestEffortAsync(session).ConfigureAwait(false);
                    await SessionVpnManager.DisposeBridgeBestEffortAsync(session).ConfigureAwait(false);
                    await DisposeRdpTunnelBestEffortAsync(session).ConfigureAwait(false);

                    try
                    {
                        await ShutdownOrTerminateVmAsync(
                            session.SystemHandle,
                            session.ComputeSystemId,
                            session.RuntimeVmId,
                            gracefulGuestShutdown: false).ConfigureAwait(false);
                    }
                    catch (HcsOperationException terminateException)
                    {
                        isVmLeftOver = true;
                        LogVmDidNotEnd(_logger, session.ComputeSystemId, session.SandboxId, terminateException);
                        FollowLeftoverVm(LeftoverVm.FromSession(session));
                    }
                    finally
                    {
                        _guestControlClient.UnregisterVmSessionKey(session.RuntimeVmId);
                        await CloseVmHandleAsync(session.SystemHandle, session.SandboxId).ConfigureAwait(false);

                        if (!string.IsNullOrWhiteSpace(session.GpuDriverDiffVhdxPath))
                        {
                            HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, session.GpuDriverDiffVhdxPath, _logger);
                        }

                        if (session.NetworkEndpoint is not null)
                        {
                            await DeleteEndpointBestEffortAsync(session.NetworkEndpoint.EndpointId).ConfigureAwait(false);
                        }
                    }

                    if (session.LifecycleMode == LifecycleMode.Persistent && !session.IsTemplateMaintenance)
                    {
                        await InvokeTelemetrySandboxStoppedBestEffortAsync(session.SandboxId).ConfigureAwait(false);
                    }

                    session.State = SandboxInstanceState.Faulted;
                }

                throw;
            }
            finally
            {
                session.SessionLock.Release();
                if (removed)
                {
                    if (!isVmLeftOver)
                    {
                        ReleaseVmAdmission(trimmedId);
                    }

                    session.CancelExecLifetime();
                    session.DisposePlan9AuthorizerTokens();
                    session.WatcherCts.Dispose();
                    session.SessionLock.Dispose();
                }
            }
        }
    }

    private async Task<IpcResponse> LaunchExistingSandboxAsync(
        string requestId,
        LaunchSandboxRequest launchRequest,
        string targetSandboxId,
        IReadOnlyList<ResolvedTargetItem> resolvedTargets,
        IReadOnlyList<string> normalizedTargetPaths,
        TrackedCopyOperation? trackedCopyOp,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        bool needsHcsPlan9 = SandboxDeliveryPlanner.HasAnyDirectoryMapTarget(resolvedTargets);

        // Fast path: reuse an already-running session without acquiring templateLock.
        if (_runningSessions.ContainsKey(targetSandboxId))
        {
            using IDisposable fastSandboxLock = await AcquireSandboxLockAsync(targetSandboxId, cancellationToken)
                .ConfigureAwait(false);
            {
                if (_runningSessions.TryGetValue(targetSandboxId, out ActiveSandboxSession? existingSession))
                {
                    if (!IsAuthorizedForSession(caller, existingSession))
                    {
                        return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                    }

                    if (existingSession.State == SandboxInstanceState.Restarting)
                    {
                        return ServiceRequestHelpers.SandboxRestartingResponse(requestId, existingSession.Name);
                    }

                    SandvisorStateDocument fastState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SandboxProfile? fastPersisted = ServiceRequestHelpers.FindSandbox(fastState, targetSandboxId);
                    if (fastPersisted is not null
                        && GuestEnvironmentCompatibility.IsSandboxOutdated(fastState, fastPersisted))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", fastPersisted.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (HasConflictingNetworkOverrideForRunningSession(existingSession, launchRequest, fastState.GetEffectiveSettingsForUser(caller.Sid), out string? conflictError))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: conflictError,
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (needsHcsPlan9 && !existingSession.HasPlan9Device)
                    {
                        if (existingSession.LifecycleMode != LifecycleMode.Persistent || existingSession.IsTemplateMaintenance)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestartEphemeral"),
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        if (!launchRequest.RestartForPlan9IfNeeded)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.Plan9RestartRequired", existingSession.Name),
                                ErrorCode: IpcErrorCodes.Plan9RestartRequired);
                        }

                        // Stop the running session under fastSandboxLock, then release fastSandboxLock
                        // before falling through to templateLock -> sandboxLock cold boot.
                        await StopSandboxLockedAsync(targetSandboxId, caller, cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        RunningSandboxInfo reused = await LaunchInsideExistingSessionAsync(
                            existingSession,
                            resolvedTargets,
                            normalizedTargetPaths,
                            launchRequest.Arguments,
                            trackedCopyOp,
                            caller,
                            launchRequest.StartInBackground,
                            launchRequest.AppId,
                            launchRequest.GuestAppLaunch,
                            launchRequest.AppWingetId,
                            launchRequest.AppDisplayName,
                            cancellationToken).ConfigureAwait(false);

                        return new IpcResponse(
                            RequestId: requestId,
                            Success: true,
                            LaunchedSandbox: reused);
                    }
                }
            }
        }

        // Maintain global lock order: templateLock BEFORE sandboxLock.
        for (int attempt = 0; attempt < 3; attempt++)
        {
            SandvisorStateDocument peekState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
            SandboxProfile? peekProfile = ServiceRequestHelpers.FindSandbox(peekState, targetSandboxId);
            string? lockedTemplateId = peekProfile is not null && !string.IsNullOrWhiteSpace(peekProfile.TemplateId)
                ? peekProfile.TemplateId
                : null;

            IDisposable? templateLock = lockedTemplateId is not null
                ? await AcquireTemplateLockAsync(lockedTemplateId, cancellationToken).ConfigureAwait(false)
                : null;
            try
            {
                using IDisposable sandboxLock = await AcquireSandboxLockAsync(targetSandboxId, cancellationToken)
                    .ConfigureAwait(false);
                {
                    if (_runningSessions.TryGetValue(targetSandboxId, out ActiveSandboxSession? existingSession))
                    {
                        if (!IsAuthorizedForSession(caller, existingSession))
                        {
                            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                        }

                        if (existingSession.State == SandboxInstanceState.Restarting)
                        {
                            return ServiceRequestHelpers.SandboxRestartingResponse(requestId, existingSession.Name);
                        }

                        if (launchRequest.NetworkOverride.HasValue || launchRequest.CustomNetworkProfile is not null)
                        {
                            SandvisorStateDocument runningNetState = await _configStore
                                .GetStateAsync(cancellationToken)
                                .ConfigureAwait(false);
                            if (HasConflictingNetworkOverrideForRunningSession(
                                existingSession,
                                launchRequest,
                                runningNetState.GetEffectiveSettingsForUser(caller.Sid),
                                out string? lockedConflictError))
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: lockedConflictError,
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }
                        }

                        if (needsHcsPlan9 && !existingSession.HasPlan9Device)
                        {
                            if (existingSession.LifecycleMode != LifecycleMode.Persistent || existingSession.IsTemplateMaintenance)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Get("ServiceErr.SandboxCannotRestartEphemeral"),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }

                            if (!launchRequest.RestartForPlan9IfNeeded)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.Plan9RestartRequired", existingSession.Name),
                                    ErrorCode: IpcErrorCodes.Plan9RestartRequired);
                            }

                            await StopSandboxLockedAsync(targetSandboxId, caller, cancellationToken).ConfigureAwait(false);
                        }
                        else
                        {
                            if (templateLock is not null)
                            {
                                templateLock.Dispose();
                                templateLock = null;
                            }

                            RunningSandboxInfo reused = await LaunchInsideExistingSessionAsync(
                                existingSession,
                                resolvedTargets,
                                normalizedTargetPaths,
                                launchRequest.Arguments,
                                trackedCopyOp,
                                caller,
                                launchRequest.StartInBackground,
                                launchRequest.AppId,
                                launchRequest.GuestAppLaunch,
                                launchRequest.AppWingetId,
                                launchRequest.AppDisplayName,
                                cancellationToken).ConfigureAwait(false);

                            return new IpcResponse(
                                RequestId: requestId,
                                Success: true,
                                LaunchedSandbox: reused);
                        }
                    }

                    SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SandboxProfile? persisted = ServiceRequestHelpers.FindSandbox(state, targetSandboxId);
                    if (persisted is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", targetSandboxId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    if (!IsAuthorizedForSandbox(caller, persisted.OwnerSid))
                    {
                        return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
                    }

                    if (!string.Equals(persisted.TemplateId, lockedTemplateId, StringComparison.OrdinalIgnoreCase)
                        && !string.IsNullOrWhiteSpace(persisted.TemplateId))
                    {
                        continue;
                    }

                    SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(state, persisted.TemplateId);
                    if (template is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", persisted.TemplateId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    BaseImageRecord? baseImage = ServiceRequestHelpers.FindBaseImage(state, template.BaseImageId);
                    if (baseImage is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", template.BaseImageId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    if (GuestEnvironmentCompatibility.IsSandboxOutdated(state, persisted))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxOutdated", persisted.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (_hasActiveSoftwareJobForTemplate?.Invoke(template.Id) == true)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                            ErrorCode: IpcErrorCodes.Conflict);
                    }

                    if (IsTemplateInMaintenance(template.Id))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateInMaintenance", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (string.IsNullOrWhiteSpace(persisted.ActiveVhdxPath)
                        || !ResourceIdValidator.IsPathWithinDirectory(persisted.ActiveVhdxPath, _configStore.DataRootPath)
                        || !File.Exists(persisted.ActiveVhdxPath))
                    {
                        try
                        {
                            GuestControlClient.EnsureHostFreeSpaceReserve(
                                _configStore.DataRootPath,
                                GuestControlClient.MinHostFreeDiskReserveBytes);
                        }
                        catch (IOException ex)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: ex.Message,
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        string activePath = Path.Combine(_configStore.SandboxesDirectory, persisted.Id, "active.vhdx");
                        _vhdxManager.CreateDifferencingVhdx(activePath, template.VhdxPath);
                        persisted = await _configStore.UpdateSandboxAsync(
                            persisted.Id,
                            p => p with { ActiveVhdxPath = activePath },
                            cancellationToken).ConfigureAwait(false);
                    }

                    SandboxProfile effectiveProfile = (launchRequest.CustomNetworkProfile is not null || launchRequest.NetworkOverride.HasValue)
                        ? persisted with
                        {
                            Network = ResolveExistingSandboxNetworkOverride(persisted.Network, launchRequest, state.GetEffectiveSettingsForUser(caller.Sid)),
                        }
                        : persisted;

                    if (launchRequest.BehaviorMonitoringOverride.HasValue)
                    {
                        effectiveProfile = effectiveProfile with
                        {
                            EnableBehaviorMonitoring = launchRequest.BehaviorMonitoringOverride.Value,
                        };
                    }

                    if (launchRequest.ApiHookingOverride.HasValue)
                    {
                        bool effectiveMonitoring = effectiveProfile.EnableBehaviorMonitoring
                            ?? state.Settings.EnableBehaviorMonitoring;
                        effectiveProfile = effectiveProfile with
                        {
                            EnableApiHooking = effectiveMonitoring && launchRequest.ApiHookingOverride.Value,
                        };
                    }

                    if (!string.IsNullOrWhiteSpace(launchRequest.BorderAccentHexOverride))
                    {
                        effectiveProfile = effectiveProfile with
                        {
                            BorderAccentHex = SandvisorStateNormalizer.NormalizeBorderAccentHex(launchRequest.BorderAccentHexOverride),
                        };
                    }

                    if (!string.IsNullOrWhiteSpace(launchRequest.AppId))
                    {
                        effectiveProfile = effectiveProfile with
                        {
                            LaunchedAppId = launchRequest.AppId.Trim(),
                        };
                    }

                    bool allowSavedStateRestore = AreNetworkConfigsEqual(
                        persisted.Network,
                        effectiveProfile.Network);

                    bool hasValidSavedState = allowSavedStateRestore
                        && persisted.LifecycleMode == LifecycleMode.Persistent
                        && !string.IsNullOrWhiteSpace(persisted.SavedStateFilePath)
                        && File.Exists(persisted.SavedStateFilePath)
                        && effectiveProfile.Gpu.Mode == GpuMode.Disabled
                        && HcsComputeManager.CanSaveVmState(effectiveProfile);

                    if (hasValidSavedState && needsHcsPlan9)
                    {
                        if (!launchRequest.RestartForPlan9IfNeeded)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SavedStateBlocksPlan9", persisted.Name),
                                ErrorCode: IpcErrorCodes.SavedStateBlocksPlan9);
                        }

                        allowSavedStateRestore = false;
                    }

                    (string? launchTargetPath, bool? launchTargetIsDirectory) = SandboxDeliveryPlanner.ResolvePrimaryLaunchTarget(
                        resolvedTargets,
                        normalizedTargetPaths,
                        persisted.LaunchTargetPath,
                        persisted.LaunchTargetIsDirectory);

                    await _configStore.UpdateSandboxAsync(
                        persisted.Id,
                        p => p with
                        {
                            LastUsedAtUtc = DateTimeOffset.UtcNow,
                            LaunchTargetPath = string.IsNullOrWhiteSpace(p.LaunchTargetPath)
                                ? launchTargetPath
                                : p.LaunchTargetPath,
                            LaunchTargetIsDirectory = string.IsNullOrWhiteSpace(p.LaunchTargetPath)
                                ? launchTargetIsDirectory
                                : p.LaunchTargetIsDirectory,
                        },
                        cancellationToken).ConfigureAwait(false);

                    if (string.IsNullOrWhiteSpace(effectiveProfile.LaunchTargetPath) && launchTargetPath is not null)
                    {
                        effectiveProfile = effectiveProfile with
                        {
                            LaunchTargetPath = launchTargetPath,
                            LaunchTargetIsDirectory = launchTargetIsDirectory,
                        };
                    }

                    // Release templateLock before VM boot while retaining sandboxLock.
                    if (templateLock is not null)
                    {
                        templateLock.Dispose();
                        templateLock = null;
                    }

                    SandvisorGlobalSettings existingCallerSettings = state.GetEffectiveSettingsForUser(caller.Sid);
                    string guestDropFolder = SandboxDeliveryPlanner.ResolveGuestDropFolder(
                        existingCallerSettings.DefaultDropLocation,
                        GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage));

                    return await BootNewSessionWithActivityAsync(
                        requestId: requestId,
                        effectiveProfile: effectiveProfile,
                        template: template,
                        baseImage: baseImage,
                        resolvedTargets: resolvedTargets,
                        normalizedTargetPaths: normalizedTargetPaths,
                        arguments: launchRequest.Arguments,
                        guestDropFolder: guestDropFolder,
                        trackedCopyOp: trackedCopyOp,
                        caller: caller,
                        claimedStandby: null,
                        defaultBehaviorMonitoring: state.Settings.EnableBehaviorMonitoring,
                        defaultApiHooking: state.Settings.EnableBehaviorMonitoring && state.Settings.EnableApiHooking,
                        allowSavedStateRestore: allowSavedStateRestore,
                        disableWindowsSecurity: existingCallerSettings.DefaultDisableWindowsSecurity,
                        keepWindowsInBackground: existingCallerSettings.KeepSandboxWindowsInBackground,
                        startInBackground: launchRequest.StartInBackground,
                        guestAppLaunch: launchRequest.GuestAppLaunch,
                        appId: launchRequest.AppId,
                        appWingetId: launchRequest.AppWingetId,
                        appDisplayName: launchRequest.AppDisplayName,
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                }
            }
            finally
            {
                templateLock?.Dispose();
            }
        }

        return new IpcResponse(
            requestId,
            Success: false,
            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.SandboxNotFound", targetSandboxId));
    }

    private async Task<IpcResponse> LaunchNewSandboxAsync(
        string requestId,
        LaunchSandboxRequest launchRequest,
        IReadOnlyList<ResolvedTargetItem> resolvedTargets,
        IReadOnlyList<string> normalizedTargetPaths,
        TrackedCopyOperation? trackedCopyOp,
        CallerIdentityInfo caller,
        CancellationToken cancellationToken)
    {
        SandboxProfile? effectiveProfile = null;
        SoftwareTemplateRecord? resolvedTemplate = null;
        BaseImageRecord? baseImage = null;
        string? guestDropFolder = null;
        ActiveVmHandle? claimedStandby = null;
        IDisposable? newSandboxLock = null;
        string? trackedEphemeralTemplateId = null;
        bool defaultBehaviorMonitoring = Volatile.Read(ref _defaultBehaviorMonitoringEnabled);
        bool defaultApiHooking = Volatile.Read(ref _defaultApiHookingEnabled);
        bool defaultDisableWindowsSecurity = false;
        bool defaultKeepWindowsInBackground = false;
        bool allowStandbyAttempt = true;

        try
        {
            for (int attempt = 0; attempt < 4; attempt++)
            {
                SandvisorStateDocument peekState = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                SoftwareTemplateRecord? peekTemplate = ServiceRequestHelpers.ResolveTemplate(peekState, launchRequest.TemplateId, caller.Sid);
                if (peekTemplate is null)
                {
                    return ServiceRequestHelpers.TemplateNotResolvedResponse(
                        requestId,
                        peekState,
                        launchRequest.TemplateId,
                        _hasActiveSoftwareJobForTemplate);
                }

                WarmStandbyPool.StandbyReservation pendingReservation = default;
                using (await AcquireTemplateLockAsync(peekTemplate.Id, cancellationToken).ConfigureAwait(false))
                {
                    SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
                    SoftwareTemplateRecord? template = ServiceRequestHelpers.FindTemplate(state, peekTemplate.Id);
                    if (template is null)
                    {
                        continue;
                    }

                    resolvedTemplate = template;
                    baseImage = ServiceRequestHelpers.FindBaseImage(state, template.BaseImageId);
                    if (baseImage is null)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", template.BaseImageId),
                            ErrorCode: IpcErrorCodes.NotFound);
                    }

                    if (GuestEnvironmentCompatibility.IsTemplateOutdated(state, template))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (_hasActiveSoftwareJobForTemplate?.Invoke(template.Id) == true)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", template.Name),
                            ErrorCode: IpcErrorCodes.Conflict);
                    }

                    if (IsTemplateInMaintenance(template.Id))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateInMaintenance", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    if (!template.IsSealedReadOnly)
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFinalized", template.Name),
                            ErrorCode: IpcErrorCodes.PreconditionFailed);
                    }

                    SandvisorGlobalSettings callerSettings = state.GetEffectiveSettingsForUser(caller.Sid);
                    if (!string.IsNullOrWhiteSpace(launchRequest.AppId))
                    {
                        callerSettings = callerSettings.WithAppIsolationApplied();
                    }

                    guestDropFolder = SandboxDeliveryPlanner.ResolveGuestDropFolder(
                        callerSettings.DefaultDropLocation,
                        GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage));
                    bool effectiveBehaviorMonitoring = launchRequest.BehaviorMonitoringOverride
                        ?? state.Settings.EnableBehaviorMonitoring;
                    defaultBehaviorMonitoring = effectiveBehaviorMonitoring;
                    bool effectiveApiHooking = effectiveBehaviorMonitoring
                        && (launchRequest.ApiHookingOverride ?? state.Settings.EnableApiHooking);
                    defaultApiHooking = effectiveApiHooking;
                    defaultDisableWindowsSecurity = callerSettings.DefaultDisableWindowsSecurity;
                    defaultKeepWindowsInBackground = callerSettings.KeepSandboxWindowsInBackground;
                    ClipboardMode effectiveClipboard = launchRequest.ClipboardOverride
                        ?? callerSettings.DefaultClipboardMode;
                    GpuMode effectiveGpuMode = launchRequest.GpuModeOverride
                        ?? callerSettings.DefaultGpuMode;
                    string? effectiveGpuDevicePath = effectiveGpuMode == GpuMode.SpecificDevice
                        && !string.IsNullOrWhiteSpace(launchRequest.GpuDeviceInterfacePathOverride)
                        ? launchRequest.GpuDeviceInterfacePathOverride.Trim()
                        : null;
                    var effectiveGpuSettings = new GpuSettings(effectiveGpuMode, effectiveGpuDevicePath);

                    if (launchRequest.LifecycleMode == LifecycleMode.Persistent)
                    {
                        var candidatePersistentResources = new ResourceQuotaSettings(
                            ProcessorCount: Math.Clamp(callerSettings.DefaultProcessorCount, 1, Environment.ProcessorCount),
                            MemoryLimitMb: Math.Clamp(callerSettings.DefaultMemoryLimitMb, 1024, 65536),
                            AllowMemoryOvercommit: true,
                            EnableColdDiscardHint: true);
                        if (!CanReserveVmAdmission(
                            caller.Sid,
                            IsEffectiveAdmin(caller),
                            isTemplateMaintenance: false,
                            candidatePersistentResources,
                            out string? persistentAdmissionError))
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: persistentAdmissionError ?? "Sandbox launch rejected by host resource admission policy.",
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        if (!IsEffectiveAdmin(caller))
                        {
                            int callerSandboxCount = 0;
                            for (int i = 0; i < state.Sandboxes.Count; i++)
                            {
                                if (string.Equals(state.Sandboxes[i].OwnerSid, caller.Sid, StringComparison.OrdinalIgnoreCase))
                                {
                                    callerSandboxCount++;
                                }
                            }

                            if (callerSandboxCount >= SandboxStorageCoordinator.MaxSandboxesPerNonAdminUser)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: string.Create(
                                        CultureInfo.InvariantCulture,
                                        $"Maximum sandbox profile limit ({SandboxStorageCoordinator.MaxSandboxesPerNonAdminUser}) reached for this user."),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }
                        }

                        try
                        {
                            GuestControlClient.EnsureHostFreeSpaceReserve(
                                _configStore.DataRootPath,
                                GuestControlClient.MinHostFreeDiskReserveBytes);
                        }
                        catch (IOException ex)
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: ex.Message,
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        // Acquire sandboxLock BEFORE persisting the new sandbox profile and BEFORE releasing
                        // templateLock (preserving strict global lock order: templateLock -> sandboxLock)
                        // so concurrent DeleteSandbox / Compact / Launch cannot race the new disk mid-boot.
                        string newSandboxId = $"sbx-{Guid.NewGuid().ToString("N")[..12]}";
                        newSandboxLock = await AcquireSandboxLockAsync(newSandboxId, cancellationToken)
                            .ConfigureAwait(false);

                        SandboxProfile persisted = await CreateAutoPersistentSandboxAsync(
                            newSandboxId,
                            callerSettings,
                            template,
                            normalizedTargetPaths,
                            resolvedTargets,
                            launchRequest.NetworkOverride,
                            launchRequest.CustomNetworkProfile,
                            effectiveClipboard,
                            effectiveBehaviorMonitoring,
                            effectiveApiHooking,
                            effectiveGpuSettings,
                            caller.Sid,
                            launchRequest.CustomSandboxName ?? launchRequest.AppDisplayName,
                            launchRequest.BorderAccentHexOverride,
                            launchRequest.AppId,
                            cancellationToken).ConfigureAwait(false);

                        effectiveProfile = launchRequest.CustomNetworkProfile is not null
                            ? persisted with { Network = launchRequest.CustomNetworkProfile }
                            : launchRequest.NetworkOverride.HasValue
                                ? persisted with
                                {
                                    Network = ApplyNetworkModeOverride(persisted.Network, launchRequest.NetworkOverride.Value, callerSettings),
                                }
                                : persisted;

                        await _configStore.UpdateSandboxAsync(
                            persisted.Id,
                            p => p with { LastUsedAtUtc = DateTimeOffset.UtcNow },
                            cancellationToken).ConfigureAwait(false);
                    }
                    else
                    {
                        NetworkProfileConfig effectiveNetworkConfig = ResolveEffectiveLaunchNetworkConfig(
                            launchRequest,
                            callerSettings);
                        NetworkIsolationMode effectiveNetworkMode = effectiveNetworkConfig.Mode;
                        int desiredProcessorCount = Math.Clamp(callerSettings.DefaultProcessorCount, 1, Environment.ProcessorCount);
                        int desiredMemoryLimitMb = Math.Clamp(callerSettings.DefaultMemoryLimitMb, 1024, 65536);

                        var candidateEphemeralResources = new ResourceQuotaSettings(
                            ProcessorCount: desiredProcessorCount,
                            MemoryLimitMb: desiredMemoryLimitMb,
                            AllowMemoryOvercommit: true,
                            EnableColdDiscardHint: true);
                        if (!CanReserveVmAdmission(
                            caller.Sid,
                            IsEffectiveAdmin(caller),
                            isTemplateMaintenance: false,
                            candidateEphemeralResources,
                            out string? ephemeralAdmissionError))
                        {
                            return new IpcResponse(
                                requestId,
                                Success: false,
                                ErrorMessage: ephemeralAdmissionError ?? "Sandbox launch rejected by host resource admission policy.",
                                ErrorCode: IpcErrorCodes.PreconditionFailed);
                        }

                        bool networkSupportsStandby = effectiveNetworkMode is NetworkIsolationMode.AirGapped
                            or NetworkIsolationMode.InternetOnly
                            or NetworkIsolationMode.VpnTunnel
                            || (effectiveNetworkMode == NetworkIsolationMode.StandardNat
                                && (effectiveNetworkConfig.WhitelistRules is null || effectiveNetworkConfig.WhitelistRules.Count == 0)
                                && (effectiveNetworkConfig.PortMappings is null || effectiveNetworkConfig.PortMappings.Count == 0));

                        bool canUseStandby = allowStandbyAttempt
                            && networkSupportsStandby
                            && effectiveGpuMode != GpuMode.SpecificDevice
                            && string.IsNullOrWhiteSpace(effectiveGpuDevicePath);

                        // Feature F-06: Atomically reserve a ready Warm Standby VM or adopt an in-flight
                        // replenish under templateLock, then complete Resume/Adoption AFTER releasing templateLock
                        // so concurrent operations on the same template are never stalled across VM boot.
                        pendingReservation = canUseStandby
                            ? await _warmStandbyPool
                                .TryReserveStandbyAsync(
                                    template.Id,
                                    effectiveNetworkMode,
                                    effectiveGpuMode,
                                    desiredProcessorCount,
                                    desiredMemoryLimitMb,
                                    callerSid: caller.Sid,
                                    cancellationToken: cancellationToken)
                                .ConfigureAwait(false)
                            : default;

                        string ephemeralSandboxId = $"eph-{Guid.NewGuid().ToString("N")[..10]}";
                        string ephemeralVhdxPath = Path.Combine(_configStore.EphemeralDirectory, $"{ephemeralSandboxId}.vhdx");

                        if (!pendingReservation.HasReservation)
                        {
                            try
                            {
                                GuestControlClient.EnsureHostFreeSpaceReserve(
                                    _configStore.DataRootPath,
                                    GuestControlClient.MinHostFreeDiskReserveBytes);
                            }
                            catch (IOException ex)
                            {
                                return new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: ex.Message,
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }

                            _vhdxManager.CreateDifferencingVhdx(ephemeralVhdxPath, template.VhdxPath);
                            _inFlightEphemeralLaunchesByTemplate.AddOrUpdate(template.Id, 1, static (_, c) => c + 1);
                            trackedEphemeralTemplateId = template.Id;
                        }

                        (string? ephemeralLaunchTargetPath, bool? ephemeralLaunchTargetIsDirectory) =
                            SandboxDeliveryPlanner.ResolvePrimaryLaunchTarget(resolvedTargets, normalizedTargetPaths, null, null);
                        string ephemeralDisplayName = !string.IsNullOrWhiteSpace(launchRequest.CustomSandboxName)
                            ? launchRequest.CustomSandboxName.Trim()
                            : !string.IsNullOrWhiteSpace(launchRequest.AppDisplayName)
                                ? launchRequest.AppDisplayName.Trim()
                                : SandboxDeliveryPlanner.DeriveDisplayName(normalizedTargetPaths, template.Name);
                        string ephemeralBorderAccent = !string.IsNullOrWhiteSpace(launchRequest.BorderAccentHexOverride)
                            ? SandvisorStateNormalizer.NormalizeBorderAccentHex(launchRequest.BorderAccentHexOverride)
                            : callerSettings.DefaultBorderAccentHex;
                        DateTimeOffset now = DateTimeOffset.UtcNow;
                        effectiveProfile = new SandboxProfile(
                            Id: ephemeralSandboxId,
                            Name: ephemeralDisplayName,
                            TemplateId: template.Id,
                            LifecycleMode: LifecycleMode.Ephemeral,
                            ActiveVhdxPath: ephemeralVhdxPath,
                            SavedStateFilePath: null,
                            Resources: new ResourceQuotaSettings(
                                ProcessorCount: desiredProcessorCount,
                                MemoryLimitMb: desiredMemoryLimitMb,
                                AllowMemoryOvercommit: true,
                                EnableColdDiscardHint: true),
                            Gpu: effectiveGpuSettings,
                            Network: effectiveNetworkConfig,
                            Redirection: new DeviceRedirectionSettings(Clipboard: effectiveClipboard),
                            SharedFolders: [],
                            Snapshots: [],
                            BorderAccentHex: ephemeralBorderAccent,
                            PinnedOnHome: false,
                            CreatedAtUtc: now,
                            LastUsedAtUtc: now,
                            EnableBehaviorMonitoring: effectiveBehaviorMonitoring,
                            OwnerSid: caller.Sid,
                            LaunchTargetPath: ephemeralLaunchTargetPath,
                            LaunchTargetIsDirectory: ephemeralLaunchTargetIsDirectory,
                            EnableApiHooking: effectiveApiHooking,
                            LaunchedAppId: string.IsNullOrWhiteSpace(launchRequest.AppId) ? null : launchRequest.AppId.Trim());
                    }

                    if (!pendingReservation.HasReservation)
                    {
                        break;
                    }
                }

                if (pendingReservation.HasReservation)
                {
                    ActiveVmHandle? resolvedHandle = await _warmStandbyPool
                        .CompleteReservationAsync(pendingReservation, cancellationToken)
                        .ConfigureAwait(false);

                    if (resolvedHandle is null)
                    {
                        // Standby resume failed or in-flight adoption fell back (e.g., GPU degraded or invalidated):
                        // re-acquire templateLock on the next iteration and cold-boot cleanly.
                        allowStandbyAttempt = false;
                        effectiveProfile = null;
                        resolvedTemplate = null;
                        baseImage = null;
                        guestDropFolder = null;
                        continue;
                    }

                    // Re-verify the template remained sealed and not in maintenance across the unlocked wait.
                    IpcResponse? validationError = null;
                    try
                    {
                        using (await AcquireTemplateLockAsync(peekTemplate.Id, cancellationToken).ConfigureAwait(false))
                        {
                            SandvisorStateDocument recheckState = await _configStore
                                .GetStateAsync(cancellationToken)
                                .ConfigureAwait(false);
                            SoftwareTemplateRecord? recheckedTemplate = ServiceRequestHelpers.FindTemplate(recheckState, peekTemplate.Id);
                            BaseImageRecord? recheckedBase = recheckedTemplate is not null
                                ? ServiceRequestHelpers.FindBaseImage(recheckState, recheckedTemplate.BaseImageId)
                                : null;

                            if (recheckedTemplate is null)
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", peekTemplate.Id),
                                    ErrorCode: IpcErrorCodes.NotFound);
                            }
                            else if (recheckedBase is null)
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.BaseImageNotFound", recheckedTemplate.BaseImageId),
                                    ErrorCode: IpcErrorCodes.NotFound);
                            }
                            else if (GuestEnvironmentCompatibility.IsTemplateOutdated(recheckState, recheckedTemplate))
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateOutdated", recheckedTemplate.Name),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }
                            else if (_hasActiveSoftwareJobForTemplate?.Invoke(recheckedTemplate.Id) == true)
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateSoftwareJobBlockingAction", recheckedTemplate.Name),
                                    ErrorCode: IpcErrorCodes.Conflict);
                            }
                            else if (IsTemplateInMaintenance(recheckedTemplate.Id))
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateInMaintenance", recheckedTemplate.Name),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }
                            else if (!recheckedTemplate.IsSealedReadOnly)
                            {
                                validationError = new IpcResponse(
                                    requestId,
                                    Success: false,
                                    ErrorMessage: SandvisorLocalizer.Format("ServiceErr.TemplateNotFinalized", recheckedTemplate.Name),
                                    ErrorCode: IpcErrorCodes.PreconditionFailed);
                            }
                            else
                            {
                                resolvedTemplate = recheckedTemplate;
                                baseImage = recheckedBase;
                                claimedStandby = resolvedHandle;
                                _inFlightEphemeralLaunchesByTemplate.AddOrUpdate(recheckedTemplate.Id, 1, static (_, c) => c + 1);
                                trackedEphemeralTemplateId = recheckedTemplate.Id;
                                effectiveProfile = effectiveProfile! with
                                {
                                    ActiveVhdxPath = resolvedHandle.EphemeralVhdxPath,
                                };
                            }
                        }
                    }
                    catch
                    {
                        await _warmStandbyPool.TeardownClaimedHandleAsync(resolvedHandle).ConfigureAwait(false);
                        throw;
                    }

                    if (validationError is not null)
                    {
                        await _warmStandbyPool.TeardownClaimedHandleAsync(resolvedHandle).ConfigureAwait(false);
                        return validationError;
                    }

                    break;
                }
            }

            if (effectiveProfile is null || resolvedTemplate is null || baseImage is null || guestDropFolder is null)
            {
                bool hasExplicitTemplate = !string.IsNullOrWhiteSpace(launchRequest.TemplateId);
                string errorMessage = hasExplicitTemplate
                    ? SandvisorLocalizer.Format("ServiceErr.TemplateNotFound", launchRequest.TemplateId!)
                    : SandvisorLocalizer.Get("ServiceErr.NoCompatibleTemplate");
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: errorMessage,
                    ErrorCode: hasExplicitTemplate ? IpcErrorCodes.NotFound : IpcErrorCodes.PreconditionFailed);
            }

            if (trackedCopyOp is not null)
            {
                trackedCopyOp.SandboxId = effectiveProfile.Id;
            }

            try
            {
                return await BootNewSessionWithActivityAsync(
                    requestId: requestId,
                    effectiveProfile: effectiveProfile,
                    template: resolvedTemplate,
                    baseImage: baseImage,
                    resolvedTargets: resolvedTargets,
                    normalizedTargetPaths: normalizedTargetPaths,
                    arguments: launchRequest.Arguments,
                    guestDropFolder: guestDropFolder,
                    trackedCopyOp: trackedCopyOp,
                    caller: caller,
                    claimedStandby: claimedStandby,
                    defaultBehaviorMonitoring: defaultBehaviorMonitoring,
                    defaultApiHooking: defaultApiHooking,
                    disableWindowsSecurity: defaultDisableWindowsSecurity,
                    keepWindowsInBackground: defaultKeepWindowsInBackground,
                    startInBackground: launchRequest.StartInBackground,
                    guestAppLaunch: launchRequest.GuestAppLaunch,
                    appId: launchRequest.AppId,
                    appWingetId: launchRequest.AppWingetId,
                    appDisplayName: launchRequest.AppDisplayName,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }
            catch (AppNotFoundInSandboxException) when (newSandboxLock is not null)
            {
                // The template cannot be changed while a saved sandbox uses it, so an empty one left behind here
                // would stop the user from installing the app again.
                await DeleteNewSandboxBestEffortAsync(effectiveProfile).ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            if (trackedEphemeralTemplateId is not null)
            {
                _inFlightEphemeralLaunchesByTemplate.AddOrUpdate(
                    trackedEphemeralTemplateId,
                    0,
                    static (_, c) => Math.Max(0, c - 1));
            }

            newSandboxLock?.Dispose();
        }
    }

    private async Task<IpcResponse> BootNewSessionWithActivityAsync(
        string requestId,
        SandboxProfile effectiveProfile,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        IReadOnlyList<ResolvedTargetItem> resolvedTargets,
        IReadOnlyList<string> normalizedTargetPaths,
        string? arguments,
        string guestDropFolder,
        TrackedCopyOperation? trackedCopyOp,
        CallerIdentityInfo caller,
        ActiveVmHandle? claimedStandby,
        bool defaultBehaviorMonitoring,
        bool defaultApiHooking = false,
        bool allowSavedStateRestore = true,
        bool disableWindowsSecurity = false,
        bool keepWindowsInBackground = false,
        bool startInBackground = false,
        GuestLaunchDescriptor? guestAppLaunch = null,
        string? appId = null,
        string? appWingetId = null,
        string? appDisplayName = null,
        CancellationToken cancellationToken = default)
    {
        string lifecycleKey = ActivityLogStore.GetLifecycleKey(effectiveProfile.LifecycleMode);
        string networkKey = ActivityLogStore.GetNetworkKey(effectiveProfile.Network.Mode);
        string localizedLifecycle = SandvisorLocalizer.Get(lifecycleKey);
        string localizedNetwork = SandvisorLocalizer.Get(networkKey);

        string startDetailKey = claimedStandby is not null
            ? "Activity.SandboxStartingWarm"
            : "Activity.SandboxStartingCold";
        IReadOnlyList<string> startDetailArgs = claimedStandby is not null
            ? [networkKey]
            : [lifecycleKey, networkKey];
        string startDetail = claimedStandby is not null
            ? SandvisorLocalizer.Format("Activity.SandboxStartingWarm", localizedNetwork)
            : SandvisorLocalizer.Format("Activity.SandboxStartingCold", localizedLifecycle, localizedNetwork);

        string bootPath = claimedStandby is not null ? "WarmStandby" : "ColdBoot";
        string? sandboxOwnerSid = !string.IsNullOrWhiteSpace(effectiveProfile.OwnerSid)
            ? effectiveProfile.OwnerSid
            : caller.Sid;
        long launchOpId = _activityLog?.StartOperation(
            ActivityCategory.Sandbox,
            SandvisorLocalizer.Format("Activity.SandboxStarting", effectiveProfile.Name),
            startDetail,
            effectiveProfile.Id,
            titleKey: "Activity.SandboxStarting",
            titleArgs: [effectiveProfile.Name],
            detailKey: startDetailKey,
            detailArgs: startDetailArgs,
            diagnosticTrace: string.Create(
                CultureInfo.InvariantCulture,
                $"sandboxId={effectiveProfile.Id}\ntemplateId={effectiveProfile.TemplateId}\nmode={effectiveProfile.LifecycleMode}\nnetwork={effectiveProfile.Network.Mode}\nbootPath={bootPath}\ncpu={effectiveProfile.Resources.ProcessorCount}\nmemoryMb={effectiveProfile.Resources.MemoryLimitMb}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(effectiveProfile.ActiveVhdxPath)}"),
            ownerSid: sandboxOwnerSid) ?? 0;

        try
        {
            (ActiveSandboxSession launchedSession, GuestLaunchDescriptor launchDescriptor, string? gpuWarning, string? appLookupError) = await BootNewSessionAsync(
                profile: effectiveProfile,
                template: template,
                baseImage: baseImage,
                targetPaths: normalizedTargetPaths,
                arguments: arguments,
                guestDropFolder: guestDropFolder,
                caller: caller,
                isTemplateMaintenance: false,
                maintenanceTemplateId: null,
                standbyVm: claimedStandby,
                defaultBehaviorMonitoring: defaultBehaviorMonitoring,
                defaultApiHooking: defaultApiHooking,
                allowSavedStateRestore: allowSavedStateRestore,
                resolvedTargets: resolvedTargets,
                trackedCopyOp: trackedCopyOp,
                disableWindowsSecurity: disableWindowsSecurity,
                keepWindowsInBackground: keepWindowsInBackground,
                startInBackground: startInBackground,
                guestAppLaunch: guestAppLaunch,
                appId: appId,
                appWingetId: appWingetId,
                appDisplayName: appDisplayName,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            string runningLifecycleKey = ActivityLogStore.GetLifecycleKey(launchedSession.LifecycleMode);
            string runningNetworkKey = ActivityLogStore.GetNetworkKey(launchedSession.EffectiveNetwork.Mode);
            _activityLog?.CompleteOperation(
                launchOpId,
                ActivitySeverity.Success,
                SandvisorLocalizer.Format("Activity.SandboxRunning", launchedSession.Name),
                SandvisorLocalizer.Format(
                    "Activity.SandboxRunningDetail",
                    SandvisorLocalizer.Get(runningLifecycleKey),
                    SandvisorLocalizer.Get(runningNetworkKey)),
                titleKey: "Activity.SandboxRunning",
                titleArgs: [launchedSession.Name],
                detailKey: "Activity.SandboxRunningDetail",
                detailArgs: [runningLifecycleKey, runningNetworkKey],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={launchedSession.ComputeSystemId}\nruntimeVmId={launchedSession.RuntimeVmId:D}\nsandboxId={launchedSession.SandboxId}\ntemplateId={launchedSession.TemplateId}\nmode={launchedSession.LifecycleMode}\nnetwork={launchedSession.EffectiveNetwork.Mode}\nbootPath={bootPath}\ngpu={launchedSession.HasGpuPv}\nrdpPort={launchedSession.RdpTunnel.LocalPort}\nplan9={launchedSession.HasPlan9Device}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(launchedSession.VhdxPath)}"));

            if (appLookupError is not null)
            {
                return new IpcResponse(requestId, Success: false, ErrorMessage: appLookupError);
            }

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                LaunchedSandbox: launchedSession.ToRunningInfo(launchDescriptor),
                WarningMessage: gpuWarning);
        }
        catch (SandboxAdmissionException ex)
        {
            LogSandboxLaunchFailed(_logger, effectiveProfile.Id, effectiveProfile.Name, bootPath, ex);
            _activityLog?.CompleteOperation(
                launchOpId,
                ActivitySeverity.Error,
                SandvisorLocalizer.Format("Activity.SandboxStartFailed", effectiveProfile.Name),
                ex.Message,
                titleKey: "Activity.SandboxStartFailed",
                titleArgs: [effectiveProfile.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={effectiveProfile.Id}\ntemplateId={effectiveProfile.TemplateId}\nmode={effectiveProfile.LifecycleMode}\nnetwork={effectiveProfile.Network.Mode}\nbootPath={bootPath}\nerror=SandboxAdmissionException: {ex.Message}"));
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.PreconditionFailed);
        }
        catch (Exception ex)
        {
            LogSandboxLaunchFailed(_logger, effectiveProfile.Id, effectiveProfile.Name, bootPath, ex);
            _activityLog?.CompleteOperation(
                launchOpId,
                ActivitySeverity.Error,
                SandvisorLocalizer.Format("Activity.SandboxStartFailed", effectiveProfile.Name),
                ex.Message,
                titleKey: "Activity.SandboxStartFailed",
                titleArgs: [effectiveProfile.Name],
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"sandboxId={effectiveProfile.Id}\ntemplateId={effectiveProfile.TemplateId}\nmode={effectiveProfile.LifecycleMode}\nnetwork={effectiveProfile.Network.Mode}\nbootPath={bootPath}\ndiskSize={HostEnvironmentService.FormatFileSizeForTrace(effectiveProfile.ActiveVhdxPath)}\nvhdx={effectiveProfile.ActiveVhdxPath}\nerror={ex.GetType().Name}: {ex.Message}"));
            throw;
        }
    }

    private async Task<(ActiveSandboxSession Session, GuestLaunchDescriptor LaunchDescriptor, string? WarningMessage, string? AppLookupError)> BootNewSessionAsync(
        SandboxProfile profile,
        SoftwareTemplateRecord template,
        BaseImageRecord baseImage,
        IReadOnlyList<string> targetPaths,
        string? arguments,
        string guestDropFolder,
        CallerIdentityInfo caller,
        bool isTemplateMaintenance,
        string? maintenanceTemplateId,
        ActiveVmHandle? standbyVm,
        bool? defaultBehaviorMonitoring = null,
        bool? defaultApiHooking = null,
        bool allowSavedStateRestore = true,
        IReadOnlyList<ResolvedTargetItem>? resolvedTargets = null,
        TrackedCopyOperation? trackedCopyOp = null,
        bool stopOnReset = true,
        bool disableWindowsSecurity = false,
        bool keepWindowsInBackground = false,
        bool startInBackground = false,
        GuestLaunchDescriptor? guestAppLaunch = null,
        string? appId = null,
        string? appWingetId = null,
        string? appDisplayName = null,
        CancellationToken cancellationToken = default)
    {
        bool fromStandby = standbyVm is not null;
        IReadOnlyList<HostGpuDeviceInfo>? discoveredHostGpus = !fromStandby && profile.Gpu.Mode != GpuMode.Disabled
            ? GpuDiscovery.EnumeratePartitionableGpus()
            : null;
        (GpuSettings effectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? effectiveHostGpus, bool gpuRequested) = fromStandby
            ? (standbyVm!.HasGpuPv ? profile.Gpu : new GpuSettings(GpuMode.Disabled), standbyVm!.HasGpuPv ? standbyVm.TargetHostGpus : null, standbyVm!.HasGpuPv)
            : ResolveEffectiveGpuSettings(profile.Gpu, discoveredHostGpus);
        SandboxProfile effectiveProfile = ReferenceEquals(effectiveGpu, profile.Gpu)
            ? profile
            : profile with { Gpu = effectiveGpu };
        string? gpuWarningMessage = null;
        string? appLookupError = null;

        if (!fromStandby && profile.Gpu.Mode != GpuMode.Disabled && !gpuRequested)
        {
            LogColdBootGpuDegraded(_logger, profile.Id, profile.Gpu.Mode);
        }

        bool restoringSavedState = allowSavedStateRestore
            && !fromStandby
            && profile.LifecycleMode == LifecycleMode.Persistent
            && !string.IsNullOrWhiteSpace(profile.SavedStateFilePath)
            && File.Exists(profile.SavedStateFilePath)
            && profile.Gpu.Mode == GpuMode.Disabled
            && HcsComputeManager.CanSaveVmState(effectiveProfile);

        Guid vmGuid = fromStandby ? standbyVm!.RuntimeVmId : Guid.NewGuid();
        string computeSystemId = fromStandby ? standbyVm!.ComputeSystemId : vmGuid.ToString("D");
        string vhdxPath = fromStandby ? standbyVm!.EphemeralVhdxPath : profile.ActiveVhdxPath;
        string vmgsPath = fromStandby
            ? standbyVm!.VmgsPath
            : Path.ChangeExtension(vhdxPath, ".vmgs");

        HcnEndpointAllocation? endpoint = fromStandby ? standbyVm!.NetworkEndpoint : null;
        SafeHcsSystemHandle? systemHandle = fromStandby ? standbyVm!.SystemHandle : null;
        string? gpuDriverDiffVhdxPath = fromStandby ? standbyVm!.GpuDriverDiffVhdxPath : null;
        LoopbackHvSocketTunnel? rdpTunnel = null;
        HostVpnTunnelBridge? vpnTunnelBridge = null;
        VirtualReadOnlyPlan9Server? virtualPlan9Server = null;
        ActiveSandboxSession? session = null;
        var bootPlan9AuthorizerTokens = new Dictionary<string, CachedPlan9AuthorizerToken>(StringComparer.OrdinalIgnoreCase);

        void CacheBootPlan9AuthorizerToken(string sid, SafeKernelHandle restrictedToken, string? profilePath)
        {
            if (bootPlan9AuthorizerTokens.TryGetValue(sid, out CachedPlan9AuthorizerToken? existingToken))
            {
                existingToken.Dispose();
            }

            bootPlan9AuthorizerTokens[sid] = new CachedPlan9AuthorizerToken(restrictedToken, profilePath);
        }
        long bootStartTimestamp = Stopwatch.GetTimestamp();
        double gpuBringUpMs = 0;
        double fileCopyMs = 0;
        bool guestAgentReached = fromStandby && standbyVm!.GuestAgentReady;
        bool committed = false;
        bool admissionReserved = false;
        using IDisposable foregroundColdBootLease = _warmStandbyPool.BeginForegroundColdBoot();

        try
        {
            string admissionOwnerSid = !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid;
            if (!TryReserveVmAdmission(
                    profile.Id,
                    admissionOwnerSid,
                    IsEffectiveAdmin(caller),
                    isTemplateMaintenance,
                    profile.Resources,
                    out string? admissionError))
            {
                throw new SandboxAdmissionException(
                    admissionError ?? "Sandbox launch rejected by host resource admission policy.");
            }

            admissionReserved = true;

            List<PlannedShareMount> plannedMounts = [];
            List<PlannedSingleCopyFile> plannedCopies = [];
            List<PlannedDirectoryCopy> plannedDirectoryCopies = [];
            List<PlannedVirtualFileMount> plannedVirtualMounts = [];
            GuestLaunchDescriptor launchDescriptor = guestAppLaunch is not null
                && (!string.IsNullOrWhiteSpace(guestAppLaunch.ExecutablePath)
                    || !string.IsNullOrWhiteSpace(guestAppLaunch.FilePath))
                ? guestAppLaunch
                : SandboxDeliveryPlanner.PlanDeliveryAndLaunch(
                    profile: profile,
                    targetPaths: targetPaths,
                    arguments: arguments,
                    guestDropFolder: guestDropFolder,
                    fromStandby: fromStandby,
                    restoringSavedState: restoringSavedState,
                    plannedMounts: plannedMounts,
                    plannedCopies: plannedCopies,
                    plannedDirectoryCopies: plannedDirectoryCopies,
                    plannedVirtualMounts: plannedVirtualMounts,
                    resolvedTargets: resolvedTargets,
                    caller: caller);

            // Defensively clear any stale .vmrs file when skipping saved-state restore (e.g., GPU or network changed),
            // running AFTER PlanDeliveryAndLaunch so rejected directory drops never discard a valid saved state.
            if (!fromStandby
                && !restoringSavedState
                && profile.LifecycleMode == LifecycleMode.Persistent
                && !string.IsNullOrWhiteSpace(profile.SavedStateFilePath))
            {
                HostEnvironmentService.TryDeleteSavedStateBestEffort(profile.SavedStateFilePath, _logger);
                try
                {
                    await _configStore.UpdateSandboxAsync(
                        profile.Id,
                        p => p with { SavedStateFilePath = null },
                        cancellationToken).ConfigureAwait(false);
                }
                catch (KeyNotFoundException)
                {
                    // Sandbox profile may have been deleted concurrently.
                }

                profile = profile with { SavedStateFilePath = null };
                effectiveProfile = effectiveProfile with { SavedStateFilePath = null };
            }

            GpuDriverCacheArtifact? gpuDriverCache = null;
            if (!fromStandby && gpuRequested && effectiveHostGpus is { Count: > 0 })
            {
                try
                {
                    gpuDriverCache = await _gpuDriverCacheManager
                        .EnsureDriverCacheVhdxAsync(effectiveHostGpus, cancellationToken)
                        .ConfigureAwait(false);

                    if (gpuDriverCache is not null)
                    {
                        gpuDriverDiffVhdxPath = _gpuDriverCacheManager.CreateSessionAttachmentVhdx(
                            gpuDriverCache.VhdxPath,
                            _configStore.EphemeralDirectory,
                            vmGuid);
                        HostEnvironmentService.TryGrantParentVhdxAndAncestorsAccess(_vhdxManager, gpuDriverCache.VhdxPath, _logger);
                    }
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogGpuCacheBuildFailed(_logger, profile.Id, ex);
                    if (!string.IsNullOrWhiteSpace(gpuDriverDiffVhdxPath))
                    {
                        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, gpuDriverDiffVhdxPath, _logger);
                        gpuDriverDiffVhdxPath = null;
                    }

                    gpuDriverCache = null;
                }

                if (gpuDriverCache is null)
                {
                    gpuRequested = false;
                    effectiveGpu = new GpuSettings(GpuMode.Disabled);
                    effectiveHostGpus = null;
                    effectiveProfile = profile with { Gpu = effectiveGpu };
                    gpuWarningMessage = SandvisorLocalizer.Get("ServiceWarn.GpuFallbackSoftware");
                    LogColdBootGpuDegraded(_logger, profile.Id, profile.Gpu.Mode);
                }
            }

            LogSandboxBootPlan(
                _logger,
                profile.Id,
                computeSystemId,
                fromStandby,
                restoringSavedState,
                profile.Network.Mode,
                effectiveGpu.Mode,
                gpuRequested,
                plannedMounts.Count,
                plannedCopies.Count);

            if (fromStandby)
            {
                if (standbyVm!.GuestSessionKey is not null)
                {
                    _guestControlClient.RegisterVmSessionKey(vmGuid, standbyVm.GuestSessionKey);
                }

                for (int i = 0; i < plannedMounts.Count; i++)
                {
                    HcsPlan9Share lockedShare = await AddUserPlan9ShareWithCallerLockAsync(
                        systemHandle!,
                        computeSystemId,
                        plannedMounts[i].Share,
                        caller,
                        cancellationToken,
                        CacheBootPlan9AuthorizerToken).ConfigureAwait(false);
                    plannedMounts[i] = plannedMounts[i] with { Share = lockedShare };
                }
            }
            else
            {
                HostEnvironmentService.TryGrantParentChainAccess(_vhdxManager, vhdxPath);

                if (profile.Network.Mode is not (NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel))
                {
                    endpoint = await _hcnNetworkManager
                        .CreateEndpointAsync(profile.Id, profile.Network, cancellationToken)
                        .ConfigureAwait(false);
                }

                // Attach user-supplied Plan 9 shares at runtime with caller token + locked directory handle
                // so Windows HCS enforces UseShareRootIdentity. When any user Plan 9 mount is planned on cold boot,
                // attach a read-only seed share at VM creation so the virtual Plan 9 device exists without exposing
                // user paths under SYSTEM identity; when no Plan 9 shares are planned, Devices.Plan9 stays null so
                // CanSaveVmState remains true.
                SandboxProfile bootProfile = effectiveProfile with { SharedFolders = [] };
                IReadOnlyList<HcsPlan9Share>? bootSeedShares = plannedMounts.Count > 0
                    ? [EnsureColdBootPlan9SeedShare()]
                    : null;

                if (restoringSavedState)
                {
                    // A state that cannot be restored is deleted below. A disk in use says nothing about the state.
                    await EnsureSandboxDiskIsFreeAsync(profile, cancellationToken).ConfigureAwait(false);

                    string staleSavedStatePath = profile.SavedStateFilePath!;
                    try
                    {
                        systemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
                            computeSystemId: computeSystemId,
                            profile: bootProfile,
                            vhdxPath: vhdxPath,
                            vmgsPath: vmgsPath,
                            guestOwnerSid: caller.Sid,
                            endpointId: endpoint?.EndpointId,
                            plan9Shares: bootSeedShares,
                            gpuDriverCacheVhdxPath: null,
                            restoreSaveStatePath: staleSavedStatePath,
                            templateSystemId: null,
                            stopOnReset: stopOnReset,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                    catch (Exception restoreEx) when (restoreEx is not OutOfMemoryException
                        && !(restoreEx is OperationCanceledException && cancellationToken.IsCancellationRequested))
                    {
                        LogSavedStateRestoreFallback(_logger, profile.Id, computeSystemId, staleSavedStatePath, restoreEx);

                        if (systemHandle is not null)
                        {
                            try
                            {
                                if (!systemHandle.IsClosed && !systemHandle.IsInvalid)
                                {
                                    await _hcsComputeManager
                                        .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                                        .ConfigureAwait(false);
                                }
                            }
                            catch (HcsOperationException)
                            {
                                // Best-effort cleanup of partial VM handle from failed restore.
                            }
                            finally
                            {
                                systemHandle.Dispose();
                                systemHandle = null;
                            }
                        }

                        if (endpoint is not null)
                        {
                            await DeleteEndpointBestEffortAsync(endpoint.EndpointId).ConfigureAwait(false);
                            endpoint = null;
                        }

                        HostEnvironmentService.TryDeleteSavedStateBestEffort(staleSavedStatePath, _logger);
                        try
                        {
                            await _configStore.UpdateSandboxAsync(
                                profile.Id,
                                p => p with { SavedStateFilePath = null },
                                cancellationToken).ConfigureAwait(false);
                        }
                        catch (KeyNotFoundException)
                        {
                            // Sandbox profile may have been deleted concurrently.
                        }

                        _activityLog?.Record(
                            ActivityCategory.Sandbox,
                            ActivitySeverity.Warning,
                            SandvisorLocalizer.Format("Activity.SavedStateRestoreFallback", profile.Name),
                            SandvisorLocalizer.Get("Activity.SavedStateRestoreFallbackDetail"),
                            profile.Id,
                            titleKey: "Activity.SavedStateRestoreFallback",
                            titleArgs: [profile.Name],
                            detailKey: "Activity.SavedStateRestoreFallbackDetail",
                            diagnosticTrace: string.Create(
                                CultureInfo.InvariantCulture,
                                $"sandboxId={profile.Id}\nfailedVmId={computeSystemId}\nsavedStatePath={staleSavedStatePath}\nerror={restoreEx.GetType().Name}: {restoreEx.Message}"),
                            ownerSid: !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid);

                        restoringSavedState = false;
                        profile = profile with { SavedStateFilePath = null };
                        effectiveProfile = effectiveProfile with { SavedStateFilePath = null };
                        bootProfile = effectiveProfile with { SharedFolders = [] };

                        // The machine that could not be restored may not have ended, and then still holds the disk.
                        await EnsureSandboxDiskIsFreeAsync(profile, cancellationToken).ConfigureAwait(false);

                        vmGuid = Guid.NewGuid();
                        computeSystemId = vmGuid.ToString("D");

                        if (profile.Network.Mode is not (NetworkIsolationMode.AirGapped or NetworkIsolationMode.VpnTunnel))
                        {
                            endpoint = await _hcnNetworkManager
                                .CreateEndpointAsync(profile.Id, profile.Network, cancellationToken)
                                .ConfigureAwait(false);
                        }

                        systemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
                            computeSystemId: computeSystemId,
                            profile: bootProfile,
                            vhdxPath: vhdxPath,
                            vmgsPath: vmgsPath,
                            guestOwnerSid: caller.Sid,
                            endpointId: endpoint?.EndpointId,
                            plan9Shares: bootSeedShares,
                            gpuDriverCacheVhdxPath: gpuDriverDiffVhdxPath,
                            restoreSaveStatePath: null,
                            templateSystemId: null,
                            stopOnReset: stopOnReset,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                }
                else
                {
                    // A virtual machine that never ended can hold the disk, also after a restart of the service.
                    bool isDiskInUse = profile.LifecycleMode == LifecycleMode.Persistent
                        && !isTemplateMaintenance
                        && HostEnvironmentService.IsFileInUse(vhdxPath);
                    try
                    {
                        systemHandle = await _hcsComputeManager.CreateAndStartVmAsync(
                            computeSystemId: computeSystemId,
                            profile: bootProfile,
                            vhdxPath: vhdxPath,
                            vmgsPath: vmgsPath,
                            guestOwnerSid: caller.Sid,
                            endpointId: endpoint?.EndpointId,
                            plan9Shares: bootSeedShares,
                            gpuDriverCacheVhdxPath: gpuDriverDiffVhdxPath,
                            restoreSaveStatePath: null,
                            templateSystemId: null,
                            stopOnReset: stopOnReset,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }
                    catch (HcsOperationException ex) when (isDiskInUse)
                    {
                        throw new IOException(SandvisorLocalizer.Format("ServiceErr.SandboxDiskInUse", profile.Name), ex);
                    }
                }

                for (int i = 0; i < plannedMounts.Count; i++)
                {
                    HcsPlan9Share lockedShare = await AddUserPlan9ShareWithCallerLockAsync(
                        systemHandle,
                        computeSystemId,
                        plannedMounts[i].Share,
                        caller,
                        cancellationToken,
                        CacheBootPlan9AuthorizerToken).ConfigureAwait(false);
                    plannedMounts[i] = plannedMounts[i] with { Share = lockedShare };
                }

                HcsSystemProperties props = await _hcsComputeManager
                    .QueryPropertiesAsync(systemHandle, cancellationToken: cancellationToken)
                    .ConfigureAwait(false);
                if (props.RuntimeId != Guid.Empty)
                {
                    vmGuid = props.RuntimeId;
                }

                if (restoringSavedState && !string.IsNullOrWhiteSpace(profile.SavedStateFilePath))
                {
                    byte[]? restoredSessionKey = HostEnvironmentService.TryLoadProtectedSavedStateKey(
                        profile.SavedStateFilePath);
                    if (restoredSessionKey is not null)
                    {
                        _guestControlClient.RegisterVmSessionKey(vmGuid, restoredSessionKey);
                    }

                    HostEnvironmentService.TryDeleteSavedStateBestEffort(profile.SavedStateFilePath, _logger);
                    await _configStore.UpdateSandboxAsync(
                        profile.Id,
                        p => p with { SavedStateFilePath = null },
                        cancellationToken).ConfigureAwait(false);
                }
            }

            // Start host loopback-to-HvSocket RDP RAIL tunnel restricted to caller SID plus
            // verified Sandvisor.App.exe worker (--rail-worker), and mutually authenticated to
            // GuestRdpBridge with K_vm. Only allow raw caller.ProcessId in non-service test harnesses.
            int[]? allowedPids = caller.ProcessId > 0
                && !AdminSessionLeaseManager.IsSandvisorServiceBinary(_serviceImagePath)
                ? [caller.ProcessId]
                : null;
            Guid capturedVmGuid = vmGuid;
            rdpTunnel = LoopbackHvSocketTunnel.CreateForHvSocket(
                vmGuid,
                SandvisorConstants.RdpTunnelServiceId,
                allowedProcessIds: allowedPids,
                authorizedUserSid: caller.Sid,
                allowSameUserSid: false,
                peerProcessValidator: IsAuthorizedRdpTunnelPeerProcess,
                sessionKeyProvider: () => _guestControlClient.TryGetVmSessionKey(capturedVmGuid),
                authChannel: HvSocketAuthChannel.Rdp,
                diagnosticSink: new LoggerDiagnosticSinkAdapter(_logger));
            _ = rdpTunnel.Start();

            if (!fromStandby || !standbyVm!.GuestAgentReady)
            {
                using var bootExitCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                Task<string?> bootExitTask = _hcsComputeManager.WaitForExitAsync(
                    systemHandle!,
                    computeSystemId: null,
                    cancellationToken: bootExitCts.Token);

                bool ready;
                try
                {
                    ready = await _guestControlClient
                        .WaitForGuestAgentReadyAsync(vmGuid, s_guestBootReadyTimeout, bootExitTask, cancellationToken)
                        .ConfigureAwait(false);
                }
                finally
                {
                    await bootExitCts.CancelAsync().ConfigureAwait(false);
                    try
                    {
                        _ = await bootExitTask.ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        // Expected after GuestAgent becomes ready.
                    }
                    catch (HcsOperationException)
                    {
                        // VM may have already exited.
                    }
                }

                if (!ready)
                {
                    throw new TimeoutException(
                        $"Timed out waiting for Sandvisor.GuestAgent inside VM '{vmGuid}' to respond over HvSocket.");
                }

                guestAgentReached = true;
            }

            // Auto-upgrade older GuestAgent binaries over HvSocket before mounting Plan 9 shares.
            // Claimed warm standby VMs already verified/upgraded GuestAgent during pre-boot.
            string? initialAgentInstanceId;
            string? reportedGuestUserProfilePath;
            IReadOnlyList<string>? guestInstalledLanguages;
            string? guestDefaultKeyboardLayout;
            bool guestAgentUpToDate;
            bool supportsTelemetryStream = false;
            if (fromStandby
                && standbyVm!.GuestAgentUpToDate
                && !string.IsNullOrWhiteSpace(standbyVm.GuestAgentInstanceId))
            {
                initialAgentInstanceId = standbyVm.GuestAgentInstanceId;
                reportedGuestUserProfilePath = standbyVm.GuestUserProfilePath;
                guestInstalledLanguages = standbyVm.GuestInstalledLanguages;
                guestDefaultKeyboardLayout = standbyVm.GuestDefaultKeyboardLayout;
                guestAgentUpToDate = true;
                GuestAgentIdentity standbyIdentity = await _guestControlClient
                    .PingIdentityAsync(vmGuid, cancellationToken)
                    .ConfigureAwait(false);
                if (standbyIdentity.Ready)
                {
                    supportsTelemetryStream = standbyIdentity.SupportsTelemetryStream;
                    guestInstalledLanguages = standbyIdentity.GuestInstalledLanguages ?? guestInstalledLanguages;
                    guestDefaultKeyboardLayout = standbyIdentity.GuestDefaultKeyboardLayout ?? guestDefaultKeyboardLayout;
                }
            }
            else
            {
                // Bootstrap K_vm before guest hot-upgrade so newer GuestAgents enforcing a strict
                // pre-bootstrap allowlist authenticate ReceiveFile/UpgradeAgent; legacy pre-bootstrap
                // GuestAgents return null here and get bootstrapped after upgrading below.
                if (!_guestControlClient.HasVmSessionKey(vmGuid))
                {
                    _ = await _guestControlClient
                        .TryBootstrapSessionKeyAsync(vmGuid, cancellationToken)
                        .ConfigureAwait(false);
                }

                string? upgradeActivityOwnerSid = isTemplateMaintenance
                    ? null
                    : (!string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid);
                GuestAgentUpgradeResult upgradeResult = await _guestControlClient
                    .TryEnsureGuestAgentUpToDateAsync(
                        vmGuid,
                        template,
                        baseImage,
                        _activityLog,
                        profile.Id,
                        _logger,
                        ownerSid: upgradeActivityOwnerSid,
                        cancellationToken: cancellationToken)
                    .ConfigureAwait(false);

                initialAgentInstanceId = upgradeResult.AgentInstanceId;
                reportedGuestUserProfilePath = upgradeResult.GuestUserProfilePath;
                guestInstalledLanguages = upgradeResult.GuestInstalledLanguages;
                guestDefaultKeyboardLayout = upgradeResult.GuestDefaultKeyboardLayout;
                guestAgentUpToDate = upgradeResult.UpToDate;
                supportsTelemetryStream = upgradeResult.SupportsTelemetryStream;
                if (!guestAgentUpToDate)
                {
                    GuestAgentIdentity fallbackIdentity = await _guestControlClient
                        .PingIdentityAsync(vmGuid, cancellationToken)
                        .ConfigureAwait(false);

                    if (!fallbackIdentity.Ready)
                    {
                        throw new InvalidOperationException(
                            $"Sandbox '{profile.Name}' (VM '{computeSystemId}') lost SandvisorGuestAgent responsiveness after an incomplete guest helper upgrade attempt.");
                    }

                    initialAgentInstanceId = fallbackIdentity.AgentInstanceId ?? initialAgentInstanceId;
                    reportedGuestUserProfilePath = !string.IsNullOrWhiteSpace(fallbackIdentity.GuestUserProfilePath)
                        ? fallbackIdentity.GuestUserProfilePath
                        : reportedGuestUserProfilePath;
                    guestInstalledLanguages = fallbackIdentity.GuestInstalledLanguages ?? guestInstalledLanguages;
                    guestDefaultKeyboardLayout = fallbackIdentity.GuestDefaultKeyboardLayout ?? guestDefaultKeyboardLayout;
                    supportsTelemetryStream = fallbackIdentity.SupportsTelemetryStream;
                    guestAgentUpToDate = await _guestControlClient
                        .IsIdentityUpToDateAsync(fallbackIdentity, cancellationToken)
                        .ConfigureAwait(false);

                    if (!guestAgentUpToDate)
                    {
                        LogGuestAgentUpgradeIncomplete(_logger, profile.Id, vmGuid, GuestControlClient.ExpectedGuestAgentVersion);
                        _activityLog?.Record(
                            ActivityCategory.System,
                            ActivitySeverity.Warning,
                            $"Guest helper update skipped ({profile.Name})",
                            $"Continuing with existing guest helper (target v{GuestControlClient.ExpectedGuestAgentVersion}).",
                            profile.Id,
                            diagnosticTrace: string.Create(
                                CultureInfo.InvariantCulture,
                                $"sandboxId={profile.Id}\nruntimeVmId={vmGuid:D}\ntemplateId={template.Id}\nbaseImageId={baseImage.Id}\nexpectedVersion={GuestControlClient.ExpectedGuestAgentVersion}"),
                            ownerSid: upgradeActivityOwnerSid);
                    }
                }
            }

            // Rebase drop-folder deliveries when an existing persistent sandbox or edited template
            // already has a disambiguated Windows profile root (for example C:\Users\admin.DESKTOP-XXXX).
            string resolvedGuestUsername = GuestEnvironmentLayout.ResolveGuestUsername(template, baseImage);
            string? validatedGuestUserProfilePath = SandboxDeliveryPlanner.TryValidateGuestUserProfilePath(
                reportedGuestUserProfilePath,
                resolvedGuestUsername);
            if (!string.IsNullOrWhiteSpace(reportedGuestUserProfilePath) && validatedGuestUserProfilePath is null)
            {
                LogRejectedGuestProfilePath(_logger, profile.Id, vmGuid, reportedGuestUserProfilePath);
            }
            else if (!string.IsNullOrWhiteSpace(validatedGuestUserProfilePath))
            {
                string defaultProfileRoot = $@"C:\Users\{SandboxDeliveryPlanner.NormalizeGuestUsername(resolvedGuestUsername)}";
                if (!string.Equals(validatedGuestUserProfilePath, defaultProfileRoot, StringComparison.OrdinalIgnoreCase))
                {
                    string rebasedDropFolder = SandboxDeliveryPlanner.TryRebasePathUnderPrefix(
                        guestDropFolder,
                        defaultProfileRoot,
                        validatedGuestUserProfilePath);
                    if (!string.Equals(rebasedDropFolder, guestDropFolder, StringComparison.OrdinalIgnoreCase))
                    {
                        launchDescriptor = SandboxDeliveryPlanner.RebasePlannedDeliveryAndLaunch(
                            guestDropFolder,
                            rebasedDropFolder,
                            plannedMounts,
                            plannedCopies,
                            plannedDirectoryCopies,
                            plannedVirtualMounts,
                            launchDescriptor);
                        guestDropFolder = rebasedDropFolder;
                    }
                }
            }

            // Bootstrap a per-boot 256-bit K_vm before mounting shares, launching user processes,
            // starting VPN, or returning the RDP tunnel port to Sandvisor.App.
            if (!_guestControlClient.HasVmSessionKey(vmGuid))
            {
                _ = await _guestControlClient
                    .TryBootstrapSessionKeyAsync(vmGuid, cancellationToken)
                    .ConfigureAwait(false);
            }

            // Prepare native kernel NTFS HostDriverStore + CopyToVm files before hot-plugging GPU-PV,
            // and before enabling ETW telemetry or returning LaunchedSandbox for RDP RAIL logon.
            bool hasGpuPv = false;
            if (gpuRequested)
            {
                long gpuPhaseStart = Stopwatch.GetTimestamp();
                HcsGpuConfiguration? gpuConfiguration = HcsComputeManager.BuildGpuConfiguration(
                    effectiveProfile.Gpu,
                    effectiveHostGpus);
                string? expectedDriverHash = fromStandby ? standbyVm!.GpuDriverCacheHash : gpuDriverCache?.Hash;

                if (!guestAgentUpToDate || gpuConfiguration is null || string.IsNullOrWhiteSpace(expectedDriverHash))
                {
                    gpuWarningMessage = CombineWarningMessages(
                        gpuWarningMessage,
                        SandvisorLocalizer.Get("ServiceWarn.GpuFallbackSoftware"));
                    LogColdBootGpuDegraded(_logger, profile.Id, profile.Gpu.Mode);
                }
                else
                {
                    try
                    {
                        bool driversPrepared = fromStandby && standbyVm!.HasGpuPv;
                        if (!driversPrepared)
                        {
                            GuestControlResponse prepResp = await _guestControlClient
                                .PrepareGpuDriversAsync(vmGuid, expectedDriverHash, cancellationToken)
                                .ConfigureAwait(false);

                            if (!prepResp.Success)
                            {
                                throw new InvalidOperationException(
                                    prepResp.ErrorMessage ?? "GuestAgent failed to mount GPU driver cache volume.");
                            }
                        }

                        await _hcsComputeManager.UpdateGpuRuntimeAsync(
                            systemHandle!,
                            gpuConfiguration,
                            computeSystemId,
                            cancellationToken).ConfigureAwait(false);
                        hasGpuPv = true;

                        GuestControlResponse verifyResp = await _guestControlClient
                            .VerifyGpuReadyAsync(vmGuid, cancellationToken)
                            .ConfigureAwait(false);
                        if (verifyResp.Success && verifyResp.GpuReady == true)
                        {
                            LogGpuPvVerified(_logger, profile.Id, computeSystemId, verifyResp.GpuStatusDetail ?? "OK");
                        }
                        else
                        {
                            LogGpuPvVerifyIncomplete(
                                _logger,
                                profile.Id,
                                computeSystemId,
                                verifyResp.GpuStatusDetail ?? verifyResp.ErrorMessage ?? "vrd.inf not ready");
                        }
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogGpuBringUpDegraded(_logger, profile.Id, computeSystemId, ex);
                        gpuWarningMessage = CombineWarningMessages(
                            gpuWarningMessage,
                            SandvisorLocalizer.Get("ServiceWarn.GpuFallbackSoftware"));
                        _activityLog?.Record(
                            ActivityCategory.Sandbox,
                            ActivitySeverity.Warning,
                            SandvisorLocalizer.Format("Activity.GpuDegraded", profile.Name),
                            SandvisorLocalizer.Get("ServiceWarn.GpuFallbackSoftware"),
                            profile.Id,
                            titleKey: "Activity.GpuDegraded",
                            titleArgs: [profile.Name],
                            detailKey: "ServiceWarn.GpuFallbackSoftware",
                            diagnosticTrace: string.Create(
                                CultureInfo.InvariantCulture,
                                $"sandboxId={profile.Id}\nvmId={computeSystemId}\nerror={ex.GetType().Name}: {ex.Message}"),
                            ownerSid: !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid);
                    }
                }

                gpuBringUpMs = Stopwatch.GetElapsedTime(gpuPhaseStart).TotalMilliseconds;
            }
            else if (!fromStandby
                && profile.LifecycleMode == LifecycleMode.Persistent
                && guestAgentUpToDate)
            {
                try
                {
                    _ = await _guestControlClient
                        .CleanupGpuDriversAsync(vmGuid, cancellationToken)
                        .ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    LogGpuCleanupBestEffortWarning(_logger, profile.Id, ex);
                }
            }

            // Mount user/incoming Plan 9 shares inside guest via GuestAgent + WinFsp.
            List<ActivePlan9Mount> activeProfileMounts = [];
            List<HcsPlan9Share> trackedExtraShares = [];
            for (int i = 0; i < plannedMounts.Count; i++)
            {
                PlannedShareMount mount = plannedMounts[i];
                await _guestControlClient.MountPlan9ShareAsync(
                    vmGuid,
                    mount.Share.AccessName,
                    mount.GuestMountPoint,
                    mount.ReadOnly,
                    mount.Share.Port,
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                if (mount.IsExtraShare)
                {
                    trackedExtraShares.Add(mount.Share);
                }
                else
                {
                    activeProfileMounts.Add(new ActivePlan9Mount(
                        RuleId: mount.RuleId ?? mount.Share.Name,
                        HostPath: mount.Share.Path,
                        GuestMountPoint: mount.GuestMountPoint,
                        ReadOnly: mount.ReadOnly,
                        Share: mount.Share,
                        ConfiguredHostPath: mount.ConfiguredHostPath ?? mount.Share.Path,
                        MountedAtUtc: DateTimeOffset.UtcNow,
                        AuthorizerSid: caller.Sid));
                }
            }

            // Mount T2 authenticated virtual read-only single/multi-file shares.
            List<ActiveVirtualPlan9Mount> activeVirtualMounts = [];
            List<PreVerifiedLaunchFileInput> preVerifiedLaunchFiles = [];
            List<(string ShareAccessName, string ShareId, string GuestPath)>? asyncVirtualStaticTargets = null;
            string? aggregatedShareName = null;
            string? aggregatedGuestMountPoint = null;
            if (plannedVirtualMounts.Count > 0)
            {
                if (!_guestControlClient.HasVmSessionKey(vmGuid))
                {
                    throw new InvalidOperationException(
                        "GuestAgent does not have an active authenticated session key required for read-only file mapping.");
                }

                Guid virtualVmGuid = vmGuid;
                virtualPlan9Server = new VirtualReadOnlyPlan9Server(
                    virtualVmGuid,
                    () => _guestControlClient.TryGetVmSessionKey(virtualVmGuid),
                    _logger);
                virtualPlan9Server.Start();

                string? callerProfileForVirtual = ProcessTokenHelper.TryResolveCallerUserProfileDirectory(caller);
                var mountedVirtualShares = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                for (int i = 0; i < plannedVirtualMounts.Count; i++)
                {
                    PlannedVirtualFileMount vmMount = plannedVirtualMounts[i];
                    string guestVirtualFilePath = Path.Combine(vmMount.GuestMountPoint, vmMount.VirtualFileName);
                    bool analyzeSync = !isTemplateMaintenance && i == 0;
                    (SafeFileHandle pinnedHandle, string finalPath, long len, DateTime writeUtc, DateTime createUtc, DateTime accessUtc) =
                        SafeHostFileAccess.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(caller, vmMount.HostFilePath);

                    bool handleOwnershipTransferred = false;
                    try
                    {
                        HostPathPolicyEvaluation virtualPolicy = HostPathMappingPolicy.Evaluate(
                            finalPath,
                            isFile: true,
                            FileDeliveryMode.MapReadOnly,
                            dataRootPath: _configStore.DataRootPath,
                            callerUserProfilePath: callerProfileForVirtual);
                        if (virtualPolicy.IsBlocked)
                        {
                            throw new UnauthorizedAccessException(
                                virtualPolicy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", finalPath));
                        }

                        virtualPlan9Server.AddOrAppendFile(
                            vmMount.ShareAccessName,
                            vmMount.ShareId,
                            vmMount.VirtualFileName,
                            finalPath,
                            pinnedHandle,
                            len,
                            createUtc,
                            writeUtc,
                            accessUtc,
                            guestPath: guestVirtualFilePath,
                            analyzeStaticSynchronously: analyzeSync);
                        handleOwnershipTransferred = true;

                        if (!isTemplateMaintenance)
                        {
                            bool hasPe = virtualPlan9Server.TryGetPreInspection(
                                vmMount.ShareAccessName,
                                vmMount.ShareId,
                                out PeStaticInspectionResult? preInspection,
                                out long inspectedLen)
                                && preInspection is { IsPe: true };
                            StaticCapabilityProfile? staticProfile = null;
                            long staticLen = len;
                            bool hasStatic = false;
                            if (analyzeSync)
                            {
                                hasStatic = virtualPlan9Server.TryGetStaticProfile(
                                    vmMount.ShareAccessName,
                                    vmMount.ShareId,
                                    out staticProfile,
                                    out staticLen)
                                    && staticProfile is not null;
                            }
                            else
                            {
                                asyncVirtualStaticTargets ??= [];
                                if (asyncVirtualStaticTargets.Count < GuestControlClient.MaxAsyncSiblingStaticFiles)
                                {
                                    asyncVirtualStaticTargets.Add((vmMount.ShareAccessName, vmMount.ShareId, guestVirtualFilePath));
                                }
                            }

                            if (hasPe || hasStatic)
                            {
                                long effectiveLen = hasPe ? inspectedLen : staticLen;
                                preVerifiedLaunchFiles.Add(new PreVerifiedLaunchFileInput(
                                    GuestPath: guestVirtualFilePath,
                                    FileSizeBytes: effectiveLen,
                                    Inspection: hasPe
                                        ? preInspection!
                                        : GuestControlClient.CreateNonPeInspectionResult(effectiveLen),
                                    IsWritableCopy: false,
                                    StaticProfile: hasStatic ? staticProfile : null));
                            }
                        }
                    }
                    finally
                    {
                        if (!handleOwnershipTransferred)
                        {
                            pinnedHandle.Dispose();
                        }
                    }

                    if (mountedVirtualShares.Add(vmMount.ShareAccessName))
                    {
                        await _guestControlClient.MountPlan9ShareAsync(
                            vmGuid,
                            vmMount.ShareAccessName,
                            vmMount.GuestMountPoint,
                            readOnly: true,
                            SandvisorConstants.VirtualPlan9Port,
                            useVirtualPlan9Auth: true,
                            cancellationToken: cancellationToken).ConfigureAwait(false);
                    }

                    if (!vmMount.IsProfileRule
                        && string.Equals(vmMount.ShareAccessName, SandboxDeliveryPlanner.AggregatedMappedFilesShareAccessName, StringComparison.OrdinalIgnoreCase))
                    {
                        aggregatedShareName = vmMount.ShareAccessName;
                        aggregatedGuestMountPoint = vmMount.GuestMountPoint;
                    }

                    activeVirtualMounts.Add(new ActiveVirtualPlan9Mount(
                        ShareId: vmMount.ShareId,
                        ShareAccessName: vmMount.ShareAccessName,
                        VirtualFileName: vmMount.VirtualFileName,
                        HostPath: finalPath,
                        GuestMountPoint: vmMount.GuestMountPoint,
                        IsProfileRule: vmMount.IsProfileRule,
                        MountedAtUtc: DateTimeOffset.UtcNow,
                        ConfiguredHostPath: vmMount.ConfiguredHostPath ?? vmMount.HostFilePath));
                }
            }

            // Configure GuestAgent lineage-scoped ETW telemetry, opt-in API hooking, and debug logging before file copy + VPN setup.
            bool fallbackMonitoring = defaultBehaviorMonitoring ?? Volatile.Read(ref _defaultBehaviorMonitoringEnabled);
            bool initialTelemetryEnabled = !isTemplateMaintenance && (profile.EnableBehaviorMonitoring ?? fallbackMonitoring);
            bool fallbackApiHooking = defaultApiHooking ?? Volatile.Read(ref _defaultApiHookingEnabled);
            bool initialApiHookingEnabled = !isTemplateMaintenance
                && initialTelemetryEnabled
                && (profile.EnableApiHooking ?? fallbackApiHooking);
            bool trackInteractiveShellChildren = !isTemplateMaintenance
                && (profile.LifecycleMode == LifecycleMode.Persistent
                    || SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren(targetPaths, launchDescriptor));
            List<string>? watchPaths = isTemplateMaintenance
                ? null
                : SandboxDeliveryPlanner.BuildWatchLaunchPaths(
                    launchDescriptor,
                    plannedCopies,
                    plannedMounts,
                    guestDropFolder,
                    plannedDirectoryCopies,
                    plannedVirtualMounts);

            string? hookStagingDirectory = string.IsNullOrWhiteSpace(profile.HookStagingDirectory)
                ? null
                : profile.HookStagingDirectory.Trim();

            IReadOnlyList<string>? watchPersistentPaths = null;
            IReadOnlyList<string>? watchServiceNames = null;
            IReadOnlyList<string>? watchScheduledTaskNames = null;
            if (!isTemplateMaintenance && profile.LifecycleMode == LifecycleMode.Persistent)
            {
                PersistentTelemetryWatchSeed? seed = _tryGetPersistentWatchlistSeed?.Invoke(profile.Id);
                if (seed is not null)
                {
                    if (seed.WatchLaunchPaths.Count > 0)
                    {
                        watchPersistentPaths = seed.WatchLaunchPaths;
                    }

                    if (seed.WatchServiceNames.Count > 0)
                    {
                        watchServiceNames = seed.WatchServiceNames;
                    }

                    if (seed.WatchScheduledTaskNames.Count > 0)
                    {
                        watchScheduledTaskNames = seed.WatchScheduledTaskNames;
                    }
                }
            }

            if (initialApiHookingEnabled)
            {
                if (!guestAgentUpToDate)
                {
                    LogHookBinaryDeploySkippedOutdatedAgent(_logger, profile.Id, "startup");
                    initialApiHookingEnabled = false;
                }
                else
                {
                    hookStagingDirectory = await ResolveOrAssignHookStagingDirectoryAsync(
                        profile,
                        session: null,
                        cancellationToken).ConfigureAwait(false);
                    if (profile.LifecycleMode == LifecycleMode.Persistent
                        && !string.Equals(profile.HookStagingDirectory, hookStagingDirectory, StringComparison.Ordinal))
                    {
                        profile = profile with { HookStagingDirectory = hookStagingDirectory };
                    }

                    await _guestControlClient.DeployHookBinariesBestEffortAsync(
                            vmGuid,
                            profile.Id,
                            hookStagingDirectory,
                            cancellationToken)
                        .ConfigureAwait(false);
                }
            }

            _ = await _guestControlClient.ConfigureTelemetryAsync(
                vmGuid,
                telemetryEnabled: initialTelemetryEnabled,
                trackInteractiveShellChildren: trackInteractiveShellChildren,
                watchLaunchPaths: watchPaths is { Count: > 0 } ? watchPaths : null,
                debugLoggingEnabled: IsDebugLoggingEnabled,
                enableApiHooking: initialApiHookingEnabled,
                watchServiceNames: watchServiceNames,
                watchScheduledTaskNames: watchScheduledTaskNames,
                watchPersistentPaths: watchPersistentPaths,
                resetTelemetry: fromStandby ? true : null,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            // Enforce guest-side native Windows 11 SCClipLevel policy for HostToGuestOnly clipboard isolation.
            // Claimed warm standby VMs already applied the active user's DefaultClipboardMode during pre-boot,
            // so skip this RPC whenever standby's configured state already matches the launch's policy; always
            // apply on cold boots and Persistent sandboxes so edited templates remain consistent.
            bool restrictGuestToHostClipboard = effectiveProfile.Redirection.Clipboard == ClipboardMode.HostToGuestOnly;
            if (!(fromStandby && standbyVm!.ConfiguredClipboardRestricted == restrictGuestToHostClipboard))
            {
                bool clipboardConfigured = await _guestControlClient.ConfigureClipboardPolicyAsync(
                    vmGuid,
                    restrictGuestToHostClipboard: restrictGuestToHostClipboard,
                    cancellationToken).ConfigureAwait(false);
                if (!clipboardConfigured && restrictGuestToHostClipboard)
                {
                    LogGuestClipboardPolicyWarning(_logger, profile.Id, vmGuid);
                }
            }

            // Apply dynamic in-sandbox Windows Security policy (SmartScreen + Defender real-time protection).
            // Strictly skipped for Template Maintenance sessions so disabled security policies are never baked
            // into sealed template VHDXs.
            if (!isTemplateMaintenance)
            {
                if (fromStandby && standbyVm!.ConfiguredWindowsSecurityDisabled == disableWindowsSecurity)
                {
                    if (disableWindowsSecurity
                        && standbyVm.ConfiguredWindowsSecurityTamperProtectionActive == true)
                    {
                        LogGuestWindowsSecurityTamperProtectionWarning(_logger, profile.Id, vmGuid);
                    }
                }
                else
                {
                    GuestWindowsSecurityPolicyResult winSecResult = await _guestControlClient
                        .ConfigureWindowsSecurityPolicyAsync(
                            vmGuid,
                            disableWindowsSecurity: disableWindowsSecurity,
                            cancellationToken)
                        .ConfigureAwait(false);
                    if (!winSecResult.Success && disableWindowsSecurity)
                    {
                        LogGuestWindowsSecurityPolicyWarning(_logger, profile.Id, vmGuid);
                    }
                    else if (winSecResult.Success
                        && disableWindowsSecurity
                        && winSecResult.TamperProtectionActive == true)
                    {
                        LogGuestWindowsSecurityTamperProtectionWarning(_logger, profile.Id, vmGuid);
                    }
                }
            }

            if (!isTemplateMaintenance
                && guestAppLaunch is null
                && targetPaths.Count == 0
                && (!string.IsNullOrWhiteSpace(appWingetId) || !string.IsNullOrWhiteSpace(appDisplayName)))
            {
                // Only cache discovered launch targets into host state.json from a brand-new clean
                // ephemeral boot of a sealed template (never from persistent or reused sandboxes).
                bool allowCacheToState = profile.LifecycleMode == LifecycleMode.Ephemeral && template.IsSealedReadOnly;
                try
                {
                    launchDescriptor = await ResolveGuestAppLaunchDescriptorAsync(
                        vmGuid,
                        profile.Name,
                        template,
                        baseImage,
                        resolvedGuestUsername,
                        GuestEnvironmentLayout.ResolveProtectedPasswordBase64(template, baseImage),
                        appId,
                        appWingetId,
                        appDisplayName,
                        caller.Sid,
                        allowCacheToState,
                        cancellationToken).ConfigureAwait(false);
                }
                catch (InvalidOperationException ex) when (restoringSavedState)
                {
                    // The saved state is deleted by now, so ending the sandbox here would lose the user's open work.
                    appLookupError = ex.Message;
                }
            }

            string? callerProfileForCopy = ProcessTokenHelper.TryResolveCallerUserProfileDirectory(caller);
            List<CopiedInBaselineFile> copiedBaselineFiles = [];

            async Task DeliverPlannedCopiesAsync(CancellationToken phaseToken)
            {
                long copyPhaseStart = Stopwatch.GetTimestamp();
                try
                {
                    string copyOwnerSid = !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid;
                    await DeliverCopyBatchAsync(
                        runtimeVmId: vmGuid,
                        sandboxDisplayName: profile.Name,
                        looseCopies: plannedCopies,
                        directoryCopies: plannedDirectoryCopies,
                        caller: caller,
                        callerUserProfilePath: callerProfileForCopy,
                        copiedBaselineFiles: copiedBaselineFiles,
                        trackedCopyOp: trackedCopyOp,
                        onDestinationDelivered: null,
                        preVerifiedLaunchFiles: isTemplateMaintenance ? null : preVerifiedLaunchFiles,
                        cancellationToken: phaseToken,
                        sandboxId: isTemplateMaintenance ? null : profile.Id,
                        ownerSid: copyOwnerSid).ConfigureAwait(false);
                }
                finally
                {
                    fileCopyMs = Stopwatch.GetElapsedTime(copyPhaseStart).TotalMilliseconds;
                }
            }

            Task<HostVpnTunnelBridge> ConfigureAndStartVpnAsync(CancellationToken phaseToken)
            {
                bool vpnPrewarmed = fromStandby && standbyVm!.VpnTunnelPrewarmed;
                return _vpnManager.ConfigureAndStartForBootAsync(
                    vmGuid,
                    profile.Id,
                    profile.Network,
                    template,
                    baseImage,
                    vpnPrewarmed,
                    phaseToken);
            }

            bool hasCopies = plannedCopies.Count > 0 || plannedDirectoryCopies.Count > 0;
            bool useVpnTunnel = profile.Network.Mode == NetworkIsolationMode.VpnTunnel;
            if (hasCopies && useVpnTunnel)
            {
                // Run single-copy file transfers and VPN tunnel configuration in parallel over independent HvSocket connections.
                using var parallelPhaseCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

                async Task RunCopiesAsync()
                {
                    try
                    {
                        await DeliverPlannedCopiesAsync(parallelPhaseCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        await parallelPhaseCts.CancelAsync().ConfigureAwait(false);
                        throw;
                    }
                }

                async Task<HostVpnTunnelBridge> RunVpnAsync()
                {
                    try
                    {
                        return await ConfigureAndStartVpnAsync(parallelPhaseCts.Token).ConfigureAwait(false);
                    }
                    catch
                    {
                        await parallelPhaseCts.CancelAsync().ConfigureAwait(false);
                        throw;
                    }
                }

                Task copyTask = RunCopiesAsync();
                Task<HostVpnTunnelBridge> vpnTask = RunVpnAsync();
                try
                {
                    await Task.WhenAll(copyTask, vpnTask).ConfigureAwait(false);
                    vpnTunnelBridge = await vpnTask.ConfigureAwait(false);
                }
                finally
                {
                    if (vpnTunnelBridge is null && vpnTask.IsCompletedSuccessfully)
                    {
                        vpnTunnelBridge = await vpnTask.ConfigureAwait(false);
                    }
                }
            }
            else if (hasCopies)
            {
                await DeliverPlannedCopiesAsync(cancellationToken).ConfigureAwait(false);
            }
            else if (useVpnTunnel)
            {
                vpnTunnelBridge = await ConfigureAndStartVpnAsync(cancellationToken).ConfigureAwait(false);
            }

            if (copiedBaselineFiles.Count > 0 && !isTemplateMaintenance)
            {
                string ownerSidForTelemetry = !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid;
                InvokeTelemetryCopiedInFilesBestEffort(profile.Id, profile.Name, ownerSidForTelemetry, copiedBaselineFiles);
            }

            if (preVerifiedLaunchFiles.Count > 0 && !isTemplateMaintenance)
            {
                InvokeTelemetryPreVerifiedLaunchFilesBestEffort(profile.Id, preVerifiedLaunchFiles);
            }

            // P0-1: Interactive GUI apps are NOT spawned in Session 0!
            // Instead, return LaunchCommand on RunningSandboxInfo so Sandvisor.App launches them
            // inside the interactive RDP RAIL session via ITSRemoteProgram3.ServerStartProgram ->
            // <randomized guest agent> --rail-exec ...
            bool hasPlan9Device = fromStandby || plannedMounts.Count > 0;
            bool canSaveVmState = !isTemplateMaintenance
                && profile.LifecycleMode == LifecycleMode.Persistent
                && !hasPlan9Device
                && !hasGpuPv
                && profile.Gpu.Mode == GpuMode.Disabled
                && HcsComputeManager.CanSaveVmState(profile, trackedExtraShares, hasActiveVirtualPlan9Mounts: false);

            (string? sessionLaunchTargetPath, bool? sessionLaunchTargetIsDirectory) = SandboxDeliveryPlanner.ResolvePrimaryLaunchTarget(
                resolvedTargets,
                targetPaths,
                effectiveProfile.LaunchTargetPath,
                effectiveProfile.LaunchTargetIsDirectory);

            session = new ActiveSandboxSession(
                sandboxId: profile.Id,
                computeSystemId: computeSystemId,
                runtimeVmId: vmGuid,
                name: profile.Name,
                templateId: profile.TemplateId,
                lifecycleMode: profile.LifecycleMode,
                vhdxPath: vhdxPath,
                vmgsPath: vmgsPath,
                systemHandle: systemHandle!,
                rdpTunnel: rdpTunnel,
                networkEndpoint: endpoint,
                effectiveNetwork: profile.Network,
                borderAccentHex: profile.BorderAccentHex,
                guestUsername: resolvedGuestUsername,
                protectedPasswordBase64: GuestEnvironmentLayout.ResolveProtectedPasswordBase64(template, baseImage),
                ownerSid: !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid,
                isTemplateMaintenance: isTemplateMaintenance,
                maintenanceTemplateId: maintenanceTemplateId,
                hasPlan9Device: hasPlan9Device,
                canSaveVmState: canSaveVmState,
                initialProfileMounts: activeProfileMounts,
                initialExtraShares: trackedExtraShares,
                initialState: isTemplateMaintenance
                    ? SandboxInstanceState.Maintenance
                    : SandboxInstanceState.Running,
                startedAtUtc: DateTimeOffset.UtcNow,
                initialLaunchCommand: launchDescriptor,
                guestAgentExecutablePath: GuestEnvironmentLayout.ResolveGuestAgentExecutablePath(template, baseImage),
                hasGpuPv: hasGpuPv,
                initialTelemetryEnabled: initialTelemetryEnabled,
                vpnTunnelBridge: vpnTunnelBridge,
                guestRailTrackerPipeName: GuestEnvironmentLayout.ResolveGuestRailTrackerPipeName(template, baseImage),
                baseImage: baseImage,
                template: template,
                gpuDriverDiffVhdxPath: gpuDriverDiffVhdxPath,
                guestUserProfilePath: validatedGuestUserProfilePath,
                effectiveRedirection: effectiveProfile.Redirection,
                launchTargetPath: sessionLaunchTargetPath,
                launchTargetIsDirectory: sessionLaunchTargetIsDirectory,
                initialApiHookingEnabled: initialApiHookingEnabled,
                supportsTelemetryStream: supportsTelemetryStream,
                isResumingSavedState: restoringSavedState,
                effectiveResources: effectiveProfile.Resources,
                effectiveGpu: effectiveGpu,
                rdpAuthorizedUserSid: caller.Sid,
                initialPlan9AuthorizerTokens: bootPlan9AuthorizerTokens,
                guestInstalledLanguages: guestInstalledLanguages,
                guestDefaultKeyboardLayout: guestDefaultKeyboardLayout,
                initialAlwaysKeepInBackground: keepWindowsInBackground,
                initialFocusGateLeaseExpiryTickCount64: startInBackground
                    ? unchecked(Environment.TickCount64 + (FocusGateSharedSection.DefaultLeaseSeconds * 1000L))
                    : 0L,
                launchedAppId: !string.IsNullOrWhiteSpace(appId) ? appId : effectiveProfile.LaunchedAppId);

            session.LastKnownAgentInstanceId = initialAgentInstanceId;
            session.TrackInteractiveShellChildren = trackInteractiveShellChildren;
            session.VirtualPlan9Server = virtualPlan9Server;
            session.IsGuestAgentUpToDate = guestAgentUpToDate;
            session.HookStagingDirectory = hookStagingDirectory;
            if (!isTemplateMaintenance)
            {
                session.BaselineGuestNetworkSequence = _getMaxGuestNetworkSequence?.Invoke(profile.Id) ?? 0L;
                session.BaselineHealthMetricId = _getMaxHealthMetricId?.Invoke(profile.Id) ?? 0L;
            }
            if (!string.IsNullOrWhiteSpace(aggregatedShareName) && !string.IsNullOrWhiteSpace(aggregatedGuestMountPoint))
            {
                session.SetAggregatedMappedFilesMount(aggregatedShareName, aggregatedGuestMountPoint);
            }

            for (int i = 0; i < activeVirtualMounts.Count; i++)
            {
                session.AddVirtualPlan9Mount(activeVirtualMounts[i]);
            }

            if (watchPaths is { Count: > 0 })
            {
                session.RecordWatchLaunchPaths(watchPaths);
            }

            if (watchServiceNames is { Count: > 0 }
                || watchScheduledTaskNames is { Count: > 0 }
                || watchPersistentPaths is { Count: > 0 })
            {
                session.RecordWatchPersistenceTargets(watchServiceNames, watchScheduledTaskNames, watchPersistentPaths);
            }

            if (!_runningSessions.TryAdd(profile.Id, session))
            {
                session.DisposeFocusGateSection();
                throw new InvalidOperationException($"Sandbox '{profile.Id}' is already running.");
            }

            for (int i = 0; i < plannedMounts.Count; i++)
            {
                if (plannedMounts[i].IsExtraShare)
                {
                    PlannedShareMount extraMount = plannedMounts[i];
                    session.RecordExtraPlan9Mount(new ActivePlan9Mount(
                        RuleId: extraMount.RuleId ?? extraMount.Share.Name,
                        HostPath: extraMount.Share.Path,
                        GuestMountPoint: extraMount.GuestMountPoint,
                        ReadOnly: extraMount.ReadOnly,
                        Share: extraMount.Share,
                        ConfiguredHostPath: extraMount.ConfiguredHostPath ?? extraMount.Share.Path,
                        MountedAtUtc: DateTimeOffset.UtcNow,
                        AuthorizerSid: caller.Sid));
                }
            }

            for (int i = 0; i < plannedCopies.Count; i++)
            {
                session.RecordDeliveredDropPath(plannedCopies[i].GuestDestinationPath);
            }

            for (int i = 0; i < plannedDirectoryCopies.Count; i++)
            {
                session.RecordDeliveredDropPath(plannedDirectoryCopies[i].GuestDestinationRoot);
            }

            SyncSessionMappedHostPathPrefixesBestEffort(session);

            if (!isTemplateMaintenance
                && virtualPlan9Server is not null
                && asyncVirtualStaticTargets is { Count: > 0 })
            {
                VirtualReadOnlyPlan9Server capturedServer = virtualPlan9Server;
                string capturedSandboxId = session.SandboxId;
                string capturedSandboxName = session.Name;
                string capturedOwnerSid = !string.IsNullOrWhiteSpace(session.OwnerSid) ? session.OwnerSid : caller.Sid;
                List<(string ShareAccessName, string ShareId, string GuestPath)> capturedTargets = asyncVirtualStaticTargets;

                _ = Task.Run(
                    () =>
                    {
                        for (int t = 0; t < capturedTargets.Count; t++)
                        {
                            if (!_runningSessions.ContainsKey(capturedSandboxId))
                            {
                                break;
                            }

                            try
                            {
                                (string shareAccess, string shareId, string targetGuestPath) = capturedTargets[t];
                                StaticCapabilityProfile? siblingProfile = capturedServer.AnalyzeEntryStaticCapabilities(
                                    shareAccess,
                                    shareId,
                                    targetGuestPath,
                                    allowTier2: false);
                                if (siblingProfile is not null && _runningSessions.ContainsKey(capturedSandboxId))
                                {
                                    InvokeTelemetryStaticCapabilityProfileBestEffort(
                                        capturedSandboxId,
                                        siblingProfile,
                                        capturedSandboxName,
                                        capturedOwnerSid);
                                }
                            }
                            catch (Exception ex) when (ex is ObjectDisposedException or IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception)
                            {
                                break;
                            }
                        }
                    },
                    CancellationToken.None);
            }

            if (!isTemplateMaintenance && plannedMounts.Count > 0)
            {
                var mappedDirs = new List<(string HostDirPath, string GuestMountPoint)>(plannedMounts.Count);
                for (int i = 0; i < plannedMounts.Count; i++)
                {
                    mappedDirs.Add((plannedMounts[i].Share.Path, plannedMounts[i].GuestMountPoint));
                }

                DispatchAsyncPlan9DirectoryStaticScanBestEffort(
                    session.SandboxId,
                    session.Name,
                    session.OwnerSid,
                    caller,
                    mappedDirs);
            }

            session.WatcherTask = Task.Run(() => WatchSessionLifecycleAsync(session), CancellationToken.None);
            committed = true;

            if (!isTemplateMaintenance)
            {
                // Refresh cooldown AFTER launch commits (before foregroundColdBootLease disposes) so
                // background Warm Standby replenishment never contends with client RAIL logon and first paint.
                _warmStandbyPool.RefreshPostLaunchCooldown();
            }

            double totalServiceMs = Stopwatch.GetElapsedTime(bootStartTimestamp).TotalMilliseconds;
            bool standbySessionPrimed = fromStandby && !string.IsNullOrWhiteSpace(standbyVm!.PrimedByUserSid);
            LogSandboxStarted(
                _logger,
                session.SandboxId,
                session.ComputeSystemId,
                session.LifecycleMode,
                fromStandby,
                session.RdpTunnel.LocalPort);
            if (_logger.IsEnabled(LogLevel.Information))
            {
                long totalServiceRoundedMs = (long)Math.Round(totalServiceMs);
                long gpuRoundedMs = (long)Math.Round(gpuBringUpMs);
                long copyRoundedMs = (long)Math.Round(fileCopyMs);
                LogSandboxStartupTiming(
                    _logger,
                    session.SandboxId,
                    fromStandby,
                    standbySessionPrimed,
                    totalServiceRoundedMs,
                    gpuRoundedMs,
                    copyRoundedMs);
            }

            return (session, launchDescriptor, gpuWarningMessage, appLookupError);
        }
        finally
        {
            if (!committed)
            {
                session?.DisposeFocusGateSection();

                if (guestAgentReached
                    && vmGuid != Guid.Empty
                    && systemHandle is not null
                    && !systemHandle.IsClosed
                    && !systemHandle.IsInvalid)
                {
                    try
                    {
                        await TryCollectAndPersistGuestDiagnosticsAsync(
                            profile.Id,
                            vmGuid,
                            forcePersist: true,
                            reason: "launch-failure",
                            CancellationToken.None).ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, profile.Id, ex);
                    }
                }

                if (virtualPlan9Server is not null)
                {
                    try
                    {
                        await virtualPlan9Server.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, profile.Id, ex);
                    }
                }

                if (vpnTunnelBridge is not null)
                {
                    try
                    {
                        await vpnTunnelBridge.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, profile.Id, ex);
                    }
                }

                if (rdpTunnel is not null)
                {
                    try
                    {
                        await rdpTunnel.DisposeAsync().ConfigureAwait(false);
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        LogShutdownCleanupError(_logger, profile.Id, ex);
                    }
                }

                _guestControlClient.UnregisterVmSessionKey(vmGuid);

                if (systemHandle is not null)
                {
                    try
                    {
                        if (!systemHandle.IsClosed && !systemHandle.IsInvalid)
                        {
                            await _hcsComputeManager
                                .TerminateVmAsync(systemHandle, computeSystemId, CancellationToken.None)
                                .ConfigureAwait(false);
                        }
                    }
                    catch (HcsOperationException ex)
                    {
                        LogLaunchRollbackTerminateWarning(_logger, profile.Id, computeSystemId, ex);
                    }
                    finally
                    {
                        await CloseVmHandleAsync(systemHandle, profile.Id).ConfigureAwait(false);
                    }
                }

                // A machine that could not start is ended where it was created, and there is no handle for it here.
                bool isVmLeftOver = _hcsComputeManager.HasVmTimedOut(computeSystemId)
                    && (!_hcsComputeManager.WaitForLeftoverVmAsync(computeSystemId).IsCompleted
                        || HostEnvironmentService.IsFileInUse(vhdxPath));

                if (endpoint is not null)
                {
                    await DeleteEndpointBestEffortAsync(endpoint.EndpointId).ConfigureAwait(false);
                }

                void DeleteTemporaryDisks()
                {
                    if (profile.LifecycleMode == LifecycleMode.Ephemeral)
                    {
                        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, vhdxPath, _logger);
                        HostEnvironmentService.TryDeleteFileBestEffort(vmgsPath, _logger);
                    }
                }

                if (isVmLeftOver)
                {
                    FollowLeftoverVm(
                        new LeftoverVm(
                            profile.Id,
                            profile.Name,
                            computeSystemId,
                            vhdxPath,
                            gpuDriverDiffVhdxPath,
                            isTemplateMaintenance,
                            !string.IsNullOrWhiteSpace(profile.OwnerSid) ? profile.OwnerSid : caller.Sid),
                        () =>
                        {
                            DeleteTemporaryDisks();
                            return Task.CompletedTask;
                        });
                }
                else
                {
                    if (admissionReserved)
                    {
                        ReleaseVmAdmission(profile.Id);
                    }

                    DeleteTemporaryDisks();
                    if (!string.IsNullOrWhiteSpace(gpuDriverDiffVhdxPath))
                    {
                        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, gpuDriverDiffVhdxPath, _logger);
                    }
                }

                foreach (CachedPlan9AuthorizerToken token in bootPlan9AuthorizerTokens.Values)
                {
                    token.Dispose();
                }

                bootPlan9AuthorizerTokens.Clear();
            }
        }
    }

    private async Task<RunningSandboxInfo> LaunchInsideExistingSessionAsync(
        ActiveSandboxSession session,
        IReadOnlyList<ResolvedTargetItem> resolvedTargets,
        IReadOnlyList<string> targetPaths,
        string? arguments,
        TrackedCopyOperation? trackedCopyOp,
        CallerIdentityInfo caller,
        bool startInBackground = false,
        string? appId = null,
        GuestLaunchDescriptor? guestAppLaunch = null,
        string? appWingetId = null,
        string? appDisplayName = null,
        CancellationToken cancellationToken = default)
    {
        HostEnvironmentService.EnforceCallerAuthorizedForSession(caller, session, IsEffectiveAdmin(caller));

        await session.SessionLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (session.State is not (SandboxInstanceState.Running or SandboxInstanceState.Maintenance))
            {
                throw new InvalidOperationException(
                    $"Sandbox '{session.SandboxId}' is in state '{session.State}' and cannot accept new launches.");
            }

            if (startInBackground)
            {
                session.RefreshFocusGateLease(TimeSpan.FromSeconds(FocusGateSharedSection.DefaultLeaseSeconds));
            }

            if (session.AgentHealth != GuestAgentHealth.Healthy)
            {
                throw new InvalidOperationException(
                    SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", session.Name));
            }

            if (caller.ProcessId > 0
                && !AdminSessionLeaseManager.IsSandvisorServiceBinary(_serviceImagePath))
            {
                session.RdpTunnel.AllowProcessId(caller.ProcessId);
            }

            if (trackedCopyOp is not null)
            {
                trackedCopyOp.SandboxId = session.SandboxId;
            }

            List<string> newWatchPaths = [];
            var seenWatchPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            List<CopiedInBaselineFile> copiedBaselineFiles = [];
            List<PreVerifiedLaunchFileInput> preVerifiedLaunchFiles = [];
            string? callerProfile = ProcessTokenHelper.TryResolveCallerUserProfileDirectory(caller);

            GuestLaunchDescriptor launchDescriptor;
            if (resolvedTargets.Count > 0)
            {
                SandvisorStateDocument currentState = await _configStore
                    .GetStateAsync(cancellationToken)
                    .ConfigureAwait(false);
                SandvisorGlobalSettings settings = currentState.GetEffectiveSettingsForUser(caller.Sid);
                string guestDropFolder = SandboxDeliveryPlanner.ResolveGuestDropFolder(
                    settings.DefaultDropLocation,
                    session.GuestUsername,
                    session.GuestUserProfilePath);
                HashSet<string> usedEntryNames = SandboxDeliveryPlanner.CreateSeededDropEntryNames(
                    session.GetOccupiedGuestMountPointsSnapshot(),
                    session.GetDeliveredDropPathsSnapshot(),
                    guestDropFolder);

                if (resolvedTargets.Count == 1)
                {
                    ResolvedTargetItem item = resolvedTargets[0];
                    if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
                    {
                        string uniqueFileName = SandboxDeliveryPlanner.AllocateUniqueDropEntryName(
                            item.HostPath,
                            isDirectory: false,
                            usedEntryNames);
                        string destination = Path.Combine(guestDropFolder, uniqueFileName);
                        await DeliverCopyBatchAsync(
                            runtimeVmId: session.RuntimeVmId,
                            sandboxDisplayName: session.Name,
                            looseCopies: [new PlannedSingleCopyFile(item.HostPath, destination)],
                            directoryCopies: [],
                            caller: caller,
                            callerUserProfilePath: callerProfile,
                            copiedBaselineFiles: copiedBaselineFiles,
                            trackedCopyOp: trackedCopyOp,
                            onDestinationDelivered: deliveredPath =>
                            {
                                session.RecordDeliveredDropPath(deliveredPath);
                                SandboxDeliveryPlanner.TryAddWatchPath(newWatchPaths, seenWatchPaths, deliveredPath);
                            },
                            preVerifiedLaunchFiles: session.IsTemplateMaintenance ? null : preVerifiedLaunchFiles,
                            cancellationToken: cancellationToken,
                            sandboxId: session.IsTemplateMaintenance ? null : session.SandboxId,
                            ownerSid: session.OwnerSid).ConfigureAwait(false);

                        launchDescriptor = SandboxDeliveryPlanner.BuildGuestLaunchDescriptor(
                            item.HostPath,
                            isDirectory: false,
                            guestDropFolder,
                            arguments,
                            guestFileNameOverride: uniqueFileName);
                    }
                    else if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.MapReadOnly)
                    {
                        string shortId = Guid.NewGuid().ToString("N")[..8];
                        string shareId = $"vmap-{shortId}";
                        string shareAccessName = $"vfile-{shortId}";
                        string virtualFileName = Path.GetFileName(item.HostPath);
                        string guestMountPoint = $@"{SandvisorConstants.DefaultGuestSharesRoot}\Mapped\{shortId}";

                        ActiveVirtualPlan9Mount mountedVirtual = await MountVirtualPlan9FileOnSessionAsync(
                            session,
                            shareId,
                            shareAccessName,
                            virtualFileName,
                            item.HostPath,
                            guestMountPoint,
                            isProfileRule: false,
                            shareAlreadyMountedInGuest: false,
                            caller,
                            cancellationToken).ConfigureAwait(false);

                        if (!session.IsTemplateMaintenance && session.VirtualPlan9Server is not null)
                        {
                            string guestVirtualPath = Path.Combine(mountedVirtual.GuestMountPoint, mountedVirtual.VirtualFileName);
                            bool hasPe = session.VirtualPlan9Server.TryGetPreInspection(
                                mountedVirtual.ShareAccessName,
                                mountedVirtual.ShareId,
                                out PeStaticInspectionResult? preInspection,
                                out long inspectedLen)
                                && preInspection is { IsPe: true };
                            bool hasStatic = session.VirtualPlan9Server.TryGetStaticProfile(
                                mountedVirtual.ShareAccessName,
                                mountedVirtual.ShareId,
                                out StaticCapabilityProfile? staticProfile,
                                out long staticLen)
                                && staticProfile is not null;

                            if (hasPe || hasStatic)
                            {
                                long effectiveLen = hasPe ? inspectedLen : staticLen;
                                StaticCapabilityProfile? boundStatic = hasStatic
                                    ? staticProfile! with { GuestPathOrArtifactRef = guestVirtualPath }
                                    : null;
                                preVerifiedLaunchFiles.Add(new PreVerifiedLaunchFileInput(
                                    GuestPath: guestVirtualPath,
                                    FileSizeBytes: effectiveLen,
                                    Inspection: hasPe
                                        ? preInspection!
                                        : GuestControlClient.CreateNonPeInspectionResult(effectiveLen),
                                    IsWritableCopy: false,
                                    StaticProfile: boundStatic));
                            }
                        }

                        SyncSessionMappedHostPathPrefixesBestEffort(session);

                        SandboxDeliveryPlanner.TryAddWatchPath(newWatchPaths, seenWatchPaths, guestMountPoint);
                        launchDescriptor = SandboxDeliveryPlanner.BuildGuestLaunchDescriptor(
                            item.HostPath,
                            isDirectory: false,
                            guestMountPoint,
                            arguments,
                            guestFileNameOverride: virtualFileName);
                    }
                    else if (item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
                    {
                        string uniqueFolderName = SandboxDeliveryPlanner.AllocateUniqueDropEntryName(
                            item.HostPath,
                            isDirectory: true,
                            usedEntryNames);
                        string destRoot = Path.Combine(guestDropFolder, uniqueFolderName);
                        await DeliverCopyBatchAsync(
                            runtimeVmId: session.RuntimeVmId,
                            sandboxDisplayName: session.Name,
                            looseCopies: [],
                            directoryCopies: [new PlannedDirectoryCopy(item.HostPath, destRoot)],
                            caller: caller,
                            callerUserProfilePath: callerProfile,
                            copiedBaselineFiles: copiedBaselineFiles,
                            trackedCopyOp: trackedCopyOp,
                            onDestinationDelivered: deliveredPath =>
                            {
                                session.RecordDeliveredDropPath(deliveredPath);
                                SandboxDeliveryPlanner.TryAddWatchPath(newWatchPaths, seenWatchPaths, deliveredPath);
                            },
                            preVerifiedLaunchFiles: session.IsTemplateMaintenance ? null : preVerifiedLaunchFiles,
                            cancellationToken: cancellationToken,
                            sandboxId: session.IsTemplateMaintenance ? null : session.SandboxId,
                            ownerSid: session.OwnerSid).ConfigureAwait(false);

                        launchDescriptor = SandboxDeliveryPlanner.CreateFolderExplorerLaunchDescriptor(destRoot);
                    }
                    else if (item.IsDirectory && item.EffectiveMode is FileDeliveryMode.MapReadOnly or FileDeliveryMode.MapReadWrite)
                    {
                        if (!session.HasPlan9Device)
                        {
                            throw new InvalidOperationException(
                                SandvisorLocalizer.Format("ServiceErr.Plan9RestartRequired", session.Name));
                        }

                        bool isReadOnly = item.EffectiveMode == FileDeliveryMode.MapReadOnly;
                        if (TryFindMatchingDynamicFolderMount(session, item.HostPath, isReadOnly, out ActivePlan9Mount? existingFolderMount))
                        {
                            launchDescriptor = SandboxDeliveryPlanner.BuildGuestLaunchDescriptor(
                                item.HostPath,
                                isDirectory: true,
                                existingFolderMount!.GuestMountPoint,
                                arguments);
                        }
                        else
                        {
                            if (session.GetExtraPlan9MountsSnapshot().Count >= MaxDynamicSessionPlan9Mounts)
                            {
                                throw new InvalidOperationException(string.Create(
                                    CultureInfo.InvariantCulture,
                                    $"Maximum dynamic folder share limit ({MaxDynamicSessionPlan9Mounts}) reached for sandbox '{session.Name}'."));
                            }

                            string uniqueFolderName = SandboxDeliveryPlanner.AllocateUniqueDropEntryName(
                                item.HostPath,
                                isDirectory: true,
                                usedEntryNames);
                            string mountPoint = Path.Combine(guestDropFolder, uniqueFolderName);
                            int mountIndex = session.AllocateDynamicMountIndex();
                            string accessName = string.Create(CultureInfo.InvariantCulture, $"Incoming{mountIndex}");
                            HcsPlan9ShareFlags shareFlags = isReadOnly
                                ? HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths
                                : HcsPlan9ShareFlags.AllowSubPaths;

                            var share = new HcsPlan9Share(
                                Name: $"incoming-{Guid.NewGuid().ToString("N")[..8]}",
                                AccessName: accessName,
                                Path: item.HostPath,
                                Port: SandvisorConstants.Plan9Port,
                                Flags: (int)shareFlags);

                            HcsPlan9Share lockedShare = await AddUserPlan9ShareWithCallerLockAsync(
                                session.SystemHandle,
                                session.ComputeSystemId,
                                share,
                                caller,
                                cancellationToken,
                                session.CachePlan9AuthorizerToken).ConfigureAwait(false);
                            session.RecordExtraPlan9Share(lockedShare);

                            try
                            {
                                await _guestControlClient.MountPlan9ShareAsync(
                                    session.RuntimeVmId,
                                    lockedShare.AccessName,
                                    mountPoint,
                                    readOnly: isReadOnly,
                                    SandvisorConstants.Plan9Port,
                                    cancellationToken: cancellationToken).ConfigureAwait(false);
                            }
                            catch
                            {
                                session.RemoveExtraPlan9Share(lockedShare.Name);
                                try
                                {
                                    await _hcsComputeManager.RemovePlan9ShareRuntimeAsync(
                                        session.SystemHandle,
                                        lockedShare,
                                        session.ComputeSystemId,
                                        CancellationToken.None).ConfigureAwait(false);
                                }
                                catch
                                {
                                    // Best-effort rollback of unmounted HCS share.
                                }

                                throw;
                            }
                            session.RecordExtraPlan9Mount(new ActivePlan9Mount(
                                RuleId: lockedShare.Name,
                                HostPath: lockedShare.Path,
                                GuestMountPoint: mountPoint,
                                ReadOnly: isReadOnly,
                                Share: lockedShare,
                                ConfiguredHostPath: item.HostPath,
                                MountedAtUtc: DateTimeOffset.UtcNow,
                                AuthorizerSid: caller.Sid));
                            SyncSessionMappedHostPathPrefixesBestEffort(session);
                            if (!session.IsTemplateMaintenance)
                            {
                                DispatchAsyncPlan9DirectoryStaticScanBestEffort(
                                    session.SandboxId,
                                    session.Name,
                                    session.OwnerSid,
                                    caller,
                                    [(lockedShare.Path, mountPoint)]);
                            }

                            SandboxDeliveryPlanner.TryAddWatchPath(newWatchPaths, seenWatchPaths, mountPoint);

                            launchDescriptor = SandboxDeliveryPlanner.BuildGuestLaunchDescriptor(item.HostPath, isDirectory: true, mountPoint, arguments);
                        }
                    }
                    else
                    {
                        throw new InvalidOperationException(
                            SandvisorLocalizer.Get("ServiceErr.SingleFileReadWriteUnsupported"));
                    }
                }
                else
                {
                    if (!session.HasPlan9Device && SandboxDeliveryPlanner.HasAnyDirectoryMapTarget(resolvedTargets))
                    {
                        throw new InvalidOperationException(
                            SandvisorLocalizer.Format("ServiceErr.Plan9RestartRequired", session.Name));
                    }

                    List<PlannedSingleCopyFile> runningLooseCopies = [];
                    List<PlannedDirectoryCopy> runningDirectoryCopies = [];

                    for (int i = 0; i < resolvedTargets.Count; i++)
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        ResolvedTargetItem item = resolvedTargets[i];

                        if (item.IsDirectory && item.EffectiveMode is FileDeliveryMode.MapReadOnly or FileDeliveryMode.MapReadWrite)
                        {
                            bool isReadOnly = item.EffectiveMode == FileDeliveryMode.MapReadOnly;
                            if (TryFindMatchingDynamicFolderMount(session, item.HostPath, isReadOnly, out _))
                            {
                                continue;
                            }

                            if (session.GetExtraPlan9MountsSnapshot().Count >= MaxDynamicSessionPlan9Mounts)
                            {
                                throw new InvalidOperationException(string.Create(
                                    CultureInfo.InvariantCulture,
                                    $"Maximum dynamic folder share limit ({MaxDynamicSessionPlan9Mounts}) reached for sandbox '{session.Name}'."));
                            }

                            string uniqueFolderName = SandboxDeliveryPlanner.AllocateUniqueDropEntryName(
                                item.HostPath,
                                isDirectory: true,
                                usedEntryNames);
                            string mountPoint = Path.Combine(guestDropFolder, uniqueFolderName);
                            int mountIndex = session.AllocateDynamicMountIndex();
                            string accessName = string.Create(CultureInfo.InvariantCulture, $"DropDir{mountIndex}");
                            HcsPlan9ShareFlags shareFlags = isReadOnly
                                ? HcsPlan9ShareFlags.ReadOnly | HcsPlan9ShareFlags.AllowSubPaths
                                : HcsPlan9ShareFlags.AllowSubPaths;

                            var share = new HcsPlan9Share(
                                Name: $"drop-{Guid.NewGuid().ToString("N")[..8]}",
                                AccessName: accessName,
                                Path: item.HostPath,
                                Port: SandvisorConstants.Plan9Port,
                                Flags: (int)shareFlags);

                            HcsPlan9Share lockedShare = await AddUserPlan9ShareWithCallerLockAsync(
                                session.SystemHandle,
                                session.ComputeSystemId,
                                share,
                                caller,
                                cancellationToken,
                                session.CachePlan9AuthorizerToken).ConfigureAwait(false);
                            session.RecordExtraPlan9Share(lockedShare);

                            try
                            {
                                await _guestControlClient.MountPlan9ShareAsync(
                                    session.RuntimeVmId,
                                    lockedShare.AccessName,
                                    mountPoint,
                                    readOnly: isReadOnly,
                                    SandvisorConstants.Plan9Port,
                                    cancellationToken: cancellationToken).ConfigureAwait(false);
                            }
                            catch
                            {
                                session.RemoveExtraPlan9Share(lockedShare.Name);
                                try
                                {
                                    await _hcsComputeManager.RemovePlan9ShareRuntimeAsync(
                                        session.SystemHandle,
                                        lockedShare,
                                        session.ComputeSystemId,
                                        CancellationToken.None).ConfigureAwait(false);
                                }
                                catch
                                {
                                    // Best-effort rollback of unmounted HCS share.
                                }

                                throw;
                            }
                            session.RecordExtraPlan9Mount(new ActivePlan9Mount(
                                RuleId: lockedShare.Name,
                                HostPath: lockedShare.Path,
                                GuestMountPoint: mountPoint,
                                ReadOnly: isReadOnly,
                                Share: lockedShare,
                                ConfiguredHostPath: item.HostPath,
                                MountedAtUtc: DateTimeOffset.UtcNow,
                                AuthorizerSid: caller.Sid));
                            SyncSessionMappedHostPathPrefixesBestEffort(session);
                            if (!session.IsTemplateMaintenance)
                            {
                                DispatchAsyncPlan9DirectoryStaticScanBestEffort(
                                    session.SandboxId,
                                    session.Name,
                                    session.OwnerSid,
                                    caller,
                                    [(lockedShare.Path, mountPoint)]);
                            }

                            SandboxDeliveryPlanner.TryAddWatchPath(newWatchPaths, seenWatchPaths, mountPoint);
                        }
                        else if (item.IsDirectory && item.EffectiveMode == FileDeliveryMode.Copy)
                        {
                            string uniqueFolderName = SandboxDeliveryPlanner.AllocateUniqueDropEntryName(
                                item.HostPath,
                                isDirectory: true,
                                usedEntryNames);
                            string destRoot = Path.Combine(guestDropFolder, uniqueFolderName);
                            runningDirectoryCopies.Add(new PlannedDirectoryCopy(item.HostPath, destRoot));
                        }
                        else if (!item.IsDirectory && item.EffectiveMode == FileDeliveryMode.MapReadOnly)
                        {
                            bool alreadyMounted = session.TryGetAggregatedMappedFilesMount(
                                out string aggShareName,
                                out string aggMountPoint);
                            if (!alreadyMounted)
                            {
                                aggShareName = SandboxDeliveryPlanner.AggregatedMappedFilesShareAccessName;
                                string uniqueAggFolder = SandboxDeliveryPlanner.AllocateUniqueDropEntryName(
                                    SandboxDeliveryPlanner.AggregatedMappedFilesFolderName,
                                    isDirectory: true,
                                    usedEntryNames);
                                aggMountPoint = Path.Combine(guestDropFolder, uniqueAggFolder);
                            }

                            HashSet<string> usedVirtualNames = session.VirtualPlan9Server?.GetEntryNamesSnapshot(aggShareName)
                                ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                            string uniqueVirtualFile = SandboxDeliveryPlanner.AllocateUniqueDropEntryName(
                                item.HostPath,
                                isDirectory: false,
                                usedVirtualNames);
                            string shareId = $"vmap-{Guid.NewGuid().ToString("N")[..8]}";

                            ActiveVirtualPlan9Mount mountedAgg = await MountVirtualPlan9FileOnSessionAsync(
                                session,
                                shareId,
                                aggShareName,
                                uniqueVirtualFile,
                                item.HostPath,
                                aggMountPoint,
                                isProfileRule: false,
                                shareAlreadyMountedInGuest: alreadyMounted,
                                caller,
                                cancellationToken).ConfigureAwait(false);

                            if (!session.IsTemplateMaintenance && session.VirtualPlan9Server is not null)
                            {
                                string guestAggPath = Path.Combine(mountedAgg.GuestMountPoint, mountedAgg.VirtualFileName);
                                bool hasPe = session.VirtualPlan9Server.TryGetPreInspection(
                                    mountedAgg.ShareAccessName,
                                    mountedAgg.ShareId,
                                    out PeStaticInspectionResult? preInspection,
                                    out long inspectedLen)
                                    && preInspection is { IsPe: true };
                                bool hasStatic = session.VirtualPlan9Server.TryGetStaticProfile(
                                    mountedAgg.ShareAccessName,
                                    mountedAgg.ShareId,
                                    out StaticCapabilityProfile? staticProfile,
                                    out long staticLen)
                                    && staticProfile is not null;

                                if (hasPe || hasStatic)
                                {
                                    long effectiveLen = hasPe ? inspectedLen : staticLen;
                                    StaticCapabilityProfile? boundStatic = hasStatic
                                        ? staticProfile! with { GuestPathOrArtifactRef = guestAggPath }
                                        : null;
                                    preVerifiedLaunchFiles.Add(new PreVerifiedLaunchFileInput(
                                        GuestPath: guestAggPath,
                                        FileSizeBytes: effectiveLen,
                                        Inspection: hasPe
                                            ? preInspection!
                                            : GuestControlClient.CreateNonPeInspectionResult(effectiveLen),
                                        IsWritableCopy: false,
                                        StaticProfile: boundStatic));
                                }
                            }

                            if (!alreadyMounted)
                            {
                                session.SetAggregatedMappedFilesMount(aggShareName, aggMountPoint);
                            }

                            SyncSessionMappedHostPathPrefixesBestEffort(session);
                            SandboxDeliveryPlanner.TryAddWatchPath(newWatchPaths, seenWatchPaths, aggMountPoint);
                        }
                        else
                        {
                            string uniqueFileName = SandboxDeliveryPlanner.AllocateUniqueDropEntryName(
                                item.HostPath,
                                isDirectory: false,
                                usedEntryNames);
                            string destination = Path.Combine(guestDropFolder, uniqueFileName);
                            runningLooseCopies.Add(new PlannedSingleCopyFile(item.HostPath, destination));
                        }
                    }

                    if (runningLooseCopies.Count > 0 || runningDirectoryCopies.Count > 0)
                    {
                        await DeliverCopyBatchAsync(
                            runtimeVmId: session.RuntimeVmId,
                            sandboxDisplayName: session.Name,
                            looseCopies: runningLooseCopies,
                            directoryCopies: runningDirectoryCopies,
                            caller: caller,
                            callerUserProfilePath: callerProfile,
                            copiedBaselineFiles: copiedBaselineFiles,
                            trackedCopyOp: trackedCopyOp,
                            onDestinationDelivered: deliveredPath =>
                            {
                                session.RecordDeliveredDropPath(deliveredPath);
                                SandboxDeliveryPlanner.TryAddWatchPath(newWatchPaths, seenWatchPaths, deliveredPath);
                            },
                            preVerifiedLaunchFiles: session.IsTemplateMaintenance ? null : preVerifiedLaunchFiles,
                            cancellationToken: cancellationToken,
                            sandboxId: session.IsTemplateMaintenance ? null : session.SandboxId,
                            ownerSid: session.OwnerSid).ConfigureAwait(false);
                    }

                    launchDescriptor = SandboxDeliveryPlanner.CreateFolderExplorerLaunchDescriptor(guestDropFolder);
                }
            }
            else if (guestAppLaunch is not null
                && (!string.IsNullOrWhiteSpace(guestAppLaunch.ExecutablePath)
                    || !string.IsNullOrWhiteSpace(guestAppLaunch.FilePath)))
            {
                launchDescriptor = guestAppLaunch;
            }
            else if (!string.IsNullOrWhiteSpace(appWingetId) || !string.IsNullOrWhiteSpace(appDisplayName))
            {
                // Never persist guest-resolved LaunchTarget back into host state.json from an already-running sandbox.
                launchDescriptor = await ResolveGuestAppLaunchDescriptorAsync(
                    session.RuntimeVmId,
                    session.Name,
                    session.Template,
                    session.BaseImage,
                    session.GuestUsername,
                    session.ProtectedPasswordBase64,
                    appId,
                    appWingetId,
                    appDisplayName,
                    caller.Sid,
                    allowCacheToState: false,
                    cancellationToken).ConfigureAwait(false);
            }
            else
            {
                launchDescriptor = SandboxDeliveryPlanner.CreateDefaultExplorerLaunchDescriptor();
            }

            if (copiedBaselineFiles.Count > 0 && !session.IsTemplateMaintenance)
            {
                InvokeTelemetryCopiedInFilesBestEffort(
                    session.SandboxId,
                    session.Name,
                    session.OwnerSid,
                    copiedBaselineFiles);
            }

            if (preVerifiedLaunchFiles.Count > 0 && !session.IsTemplateMaintenance)
            {
                InvokeTelemetryPreVerifiedLaunchFilesBestEffort(session.SandboxId, preVerifiedLaunchFiles);
            }

            if (!session.IsTemplateMaintenance)
            {
                SandboxDeliveryPlanner.TryAddWatchPath(newWatchPaths, seenWatchPaths, launchDescriptor.ExecutablePath, excludeExplorer: true);
                SandboxDeliveryPlanner.TryAddWatchPath(newWatchPaths, seenWatchPaths, launchDescriptor.FilePath);

                bool trackInteractiveShellChildren = session.TrackInteractiveShellChildren
                    || SandboxDeliveryPlanner.ShouldTrackInteractiveShellChildren(targetPaths, launchDescriptor);
                session.TrackInteractiveShellChildren = trackInteractiveShellChildren;
                if (newWatchPaths.Count > 0)
                {
                    session.RecordWatchLaunchPaths(newWatchPaths);
                }

                _ = await _guestControlClient.ConfigureTelemetryAsync(
                    session.RuntimeVmId,
                    telemetryEnabled: null,
                    trackInteractiveShellChildren: trackInteractiveShellChildren,
                    watchLaunchPaths: newWatchPaths.Count > 0 ? newWatchPaths : null,
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }

            session.LastLaunchCommand = launchDescriptor;
            session.RecordActiveAppId(appId);

            (string? reusedLaunchPath, bool? reusedLaunchIsDirectory) = SandboxDeliveryPlanner.ResolvePrimaryLaunchTarget(
                resolvedTargets,
                targetPaths,
                session.LaunchTargetPath,
                session.LaunchTargetIsDirectory);
            if (reusedLaunchPath is not null)
            {
                session.TrySetLaunchTargetIfUnset(reusedLaunchPath, reusedLaunchIsDirectory == true);
            }

            if (session.LifecycleMode == LifecycleMode.Persistent && !session.IsTemplateMaintenance)
            {
                await _configStore.UpdateSandboxAsync(
                    session.SandboxId,
                    p => p with
                    {
                        LastUsedAtUtc = DateTimeOffset.UtcNow,
                        LaunchTargetPath = string.IsNullOrWhiteSpace(p.LaunchTargetPath)
                            ? reusedLaunchPath
                            : p.LaunchTargetPath,
                        LaunchTargetIsDirectory = string.IsNullOrWhiteSpace(p.LaunchTargetPath)
                            ? reusedLaunchIsDirectory
                            : p.LaunchTargetIsDirectory,
                    },
                    cancellationToken).ConfigureAwait(false);
            }

            _activityLog?.RecordDebug(
                ActivityCategory.Sandbox,
                $"Reused running sandbox {session.Name}",
                string.Create(CultureInfo.InvariantCulture, $"{targetPaths.Count} target(s)"),
                session.SandboxId,
                diagnosticTrace: string.Create(
                    CultureInfo.InvariantCulture,
                    $"vmId={session.ComputeSystemId}\nsandboxId={session.SandboxId}\ntemplateId={session.TemplateId}\nmode={session.LifecycleMode}\nnetwork={session.EffectiveNetwork.Mode}\ntargetCount={targetPaths.Count}\nplan9={session.HasPlan9Device}"),
                ownerSid: session.IsTemplateMaintenance ? null : session.OwnerSid);

            LogSessionReused(_logger, session.SandboxId, session.ComputeSystemId, targetPaths.Count);
            return session.ToRunningInfo(launchDescriptor);
        }
        finally
        {
            session.SessionLock.Release();
        }
    }

    private static bool TryFindMatchingDynamicFolderMount(
        ActiveSandboxSession session,
        string hostPath,
        bool isReadOnly,
        out ActivePlan9Mount? matchedMount)
    {
        string normalizedTarget = Path.TrimEndingDirectorySeparator(Path.GetFullPath(hostPath));
        IReadOnlyList<ActivePlan9Mount> existingMounts = session.GetExtraPlan9MountsSnapshot();
        for (int i = 0; i < existingMounts.Count; i++)
        {
            ActivePlan9Mount candidate = existingMounts[i];
            if (candidate.ReadOnly != isReadOnly)
            {
                continue;
            }

            string candidateRawPath = candidate.ConfiguredHostPath ?? candidate.HostPath;
            if (string.IsNullOrWhiteSpace(candidateRawPath))
            {
                continue;
            }

            string normalizedCandidate;
            try
            {
                normalizedCandidate = Path.TrimEndingDirectorySeparator(Path.GetFullPath(candidateRawPath));
            }
            catch (ArgumentException)
            {
                continue;
            }

            if (string.Equals(normalizedCandidate, normalizedTarget, StringComparison.OrdinalIgnoreCase))
            {
                matchedMount = candidate;
                return true;
            }
        }

        matchedMount = null;
        return false;
    }

    private static bool HasConflictingNetworkOverrideForRunningSession(
        ActiveSandboxSession runningSession,
        LaunchSandboxRequest launchRequest,
        SandvisorGlobalSettings settings,
        out string? errorMessage)
    {
        errorMessage = null;
        if (!launchRequest.NetworkOverride.HasValue && launchRequest.CustomNetworkProfile is null)
        {
            return false;
        }

        if (launchRequest.CustomNetworkProfile is null
            && launchRequest.NetworkOverride == runningSession.EffectiveNetwork.Mode)
        {
            return false;
        }

        NetworkProfileConfig requestedNetwork = ResolveExistingSandboxNetworkOverride(
            runningSession.EffectiveNetwork,
            launchRequest,
            settings);
        if (AreNetworkConfigsEqual(runningSession.EffectiveNetwork, requestedNetwork))
        {
            return false;
        }

        errorMessage = string.Create(
            CultureInfo.InvariantCulture,
            $"Sandbox '{runningSession.Name}' is already running with network mode '{runningSession.EffectiveNetwork.Mode}' and cannot apply conflicting network override '{requestedNetwork.Mode}' during launch. Use 'network set' for compatible live network changes or stop the sandbox first.");
        return true;
    }

    private static NetworkProfileConfig ResolveExistingSandboxNetworkOverride(
        NetworkProfileConfig baseNetwork,
        LaunchSandboxRequest launchRequest,
        SandvisorGlobalSettings settings)
    {
        if (launchRequest.CustomNetworkProfile is not null)
        {
            NetworkProfileConfig custom = launchRequest.CustomNetworkProfile;
            return custom with
            {
                ExternalAdapterName = string.IsNullOrWhiteSpace(custom.ExternalAdapterName)
                    ? baseNetwork.ExternalAdapterName
                    : custom.ExternalAdapterName,
                WhitelistRules = custom.WhitelistRules ?? baseNetwork.WhitelistRules,
                PortMappings = custom.PortMappings ?? baseNetwork.PortMappings,
                VpnAdapterId = string.IsNullOrWhiteSpace(custom.VpnAdapterId)
                    ? baseNetwork.VpnAdapterId
                    : custom.VpnAdapterId,
                VpnAdapterName = string.IsNullOrWhiteSpace(custom.VpnAdapterName)
                    ? baseNetwork.VpnAdapterName
                    : custom.VpnAdapterName,
            };
        }

        if (launchRequest.NetworkOverride.HasValue)
        {
            return ApplyNetworkModeOverride(baseNetwork, launchRequest.NetworkOverride.Value, settings);
        }

        return baseNetwork;
    }

    private async Task<SandboxProfile> CreateAutoPersistentSandboxAsync(
        string sandboxId,
        SandvisorGlobalSettings ownerSettings,
        SoftwareTemplateRecord template,
        IReadOnlyList<string> targetPaths,
        IReadOnlyList<ResolvedTargetItem>? resolvedTargets,
        NetworkIsolationMode? networkOverride,
        NetworkProfileConfig? customNetworkProfile,
        ClipboardMode effectiveClipboard,
        bool effectiveBehaviorMonitoring,
        bool effectiveApiHooking,
        GpuSettings effectiveGpuSettings,
        string ownerSid,
        string? customDisplayName = null,
        string? borderAccentHexOverride = null,
        string? launchedAppId = null,
        CancellationToken cancellationToken = default)
    {
        string activeVhdxPath = Path.Combine(_configStore.SandboxesDirectory, sandboxId, "active.vhdx");
        _vhdxManager.CreateDifferencingVhdx(activeVhdxPath, template.VhdxPath);

        (string? launchTargetPath, bool? launchTargetIsDirectory) = SandboxDeliveryPlanner.ResolvePrimaryLaunchTarget(
            resolvedTargets,
            targetPaths,
            null,
            null);
        string resolvedName = !string.IsNullOrWhiteSpace(customDisplayName)
            ? customDisplayName.Trim()
            : SandboxDeliveryPlanner.DeriveDisplayName(targetPaths, template.Name);
        string resolvedAccent = !string.IsNullOrWhiteSpace(borderAccentHexOverride)
            ? SandvisorStateNormalizer.NormalizeBorderAccentHex(borderAccentHexOverride)
            : ownerSettings.DefaultBorderAccentHex;
        DateTimeOffset now = DateTimeOffset.UtcNow;
        var profile = new SandboxProfile(
            Id: sandboxId,
            Name: resolvedName,
            TemplateId: template.Id,
            LifecycleMode: LifecycleMode.Persistent,
            ActiveVhdxPath: activeVhdxPath,
            SavedStateFilePath: null,
            Resources: new ResourceQuotaSettings(
                ProcessorCount: Math.Clamp(ownerSettings.DefaultProcessorCount, 1, Environment.ProcessorCount),
                MemoryLimitMb: Math.Clamp(ownerSettings.DefaultMemoryLimitMb, 1024, 65536),
                AllowMemoryOvercommit: true,
                EnableColdDiscardHint: true),
            Gpu: effectiveGpuSettings,
            Network: customNetworkProfile ?? ResolveDefaultNetworkConfig(networkOverride, ownerSettings),
            Redirection: new DeviceRedirectionSettings(Clipboard: effectiveClipboard),
            SharedFolders: [],
            Snapshots: [],
            BorderAccentHex: resolvedAccent,
            PinnedOnHome: false,
            CreatedAtUtc: now,
            LastUsedAtUtc: now,
            EnableBehaviorMonitoring: effectiveBehaviorMonitoring,
            OwnerSid: ownerSid,
            LaunchTargetPath: launchTargetPath,
            LaunchTargetIsDirectory: launchTargetIsDirectory,
            EnableApiHooking: effectiveApiHooking,
            LaunchedAppId: string.IsNullOrWhiteSpace(launchedAppId) ? null : launchedAppId.Trim());

        return await _configStore.UpsertSandboxAsync(profile, cancellationToken).ConfigureAwait(false);
    }

    private async Task DeleteNewSandboxBestEffortAsync(SandboxProfile profile)
    {
        HostEnvironmentService.TryDeleteDiskBestEffort(_vhdxManager, profile.ActiveVhdxPath, _logger);
        if (File.Exists(profile.ActiveVhdxPath))
        {
            // The sandbox stays in the list, so the user can still delete it.
            return;
        }

        HostEnvironmentService.TryDeleteDirectoryBestEffort(
            Path.Combine(_configStore.SandboxesDirectory, profile.Id),
            _logger);
        try
        {
            _ = await _configStore.DeleteSandboxAsync(profile.Id, CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            LogNewSandboxCleanupWarning(_logger, profile.Id, ex);
        }

        InvokeTelemetryCleanupBestEffort(profile.Id);
    }

    private async Task<GuestLaunchDescriptor> ResolveGuestAppLaunchDescriptorAsync(
        Guid runtimeVmId,
        string sandboxName,
        SoftwareTemplateRecord? template,
        BaseImageRecord? baseImage,
        string guestUsername,
        string? protectedPasswordBase64,
        string? appId,
        string? appWingetId,
        string? appDisplayName,
        string callerSid,
        bool allowCacheToState,
        CancellationToken cancellationToken)
    {
        ResolveGuestAppLaunchResult? resolved;
        try
        {
            string? plainPassword = string.IsNullOrWhiteSpace(protectedPasswordBase64)
                ? null
                : BaseImageBuilder.UnprotectPassword(protectedPasswordBase64);
            IReadOnlyList<string>? excludedPrefixes = template is not null && baseImage is not null
                ? GuestEnvironmentLayoutGenerator.GetGuestInfrastructureExclusionPrefixes(template, baseImage)
                : null;

            resolved = await _guestControlClient
                .ResolveAppLaunchTargetAsync(
                    runtimeVmId,
                    new ResolveGuestAppLaunchRequest(
                        GuestUsername: guestUsername,
                        GuestPassword: plainPassword,
                        WingetId: appWingetId,
                        DisplayName: appDisplayName,
                        ExcludedGuestPrefixes: excludedPrefixes),
                    cancellationToken)
                .ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new InvalidOperationException(
                SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", sandboxName),
                ex);
        }

        if (resolved is null)
        {
            throw new InvalidOperationException(
                SandvisorLocalizer.Format("ServiceErr.GuestAgentUnresponsive", sandboxName));
        }

        if (resolved is not { Found: true, LaunchTarget: { } rawTarget }
            || !GuestAppLaunchTargetValidator.TrySanitize(rawTarget, out GuestAppLaunchTarget? launchTarget, out _)
            || launchTarget is null)
        {
            throw new AppNotFoundInSandboxException(SandvisorLocalizer.Format(
                "ServiceErr.AppNotFoundInSandbox",
                string.IsNullOrWhiteSpace(appDisplayName) ? appWingetId ?? string.Empty : appDisplayName.Trim()));
        }

        // Cache the validated launch target onto any saved app entry ONLY from a clean ephemeral boot.
        if (allowCacheToState && !string.IsNullOrWhiteSpace(appId) && !string.IsNullOrWhiteSpace(callerSid))
        {
            await TryCacheResolvedAppLaunchTargetBestEffortAsync(appId.Trim(), callerSid, launchTarget, cancellationToken)
                .ConfigureAwait(false);
        }

        return launchTarget.Kind == GuestAppLaunchKind.Executable
            ? new GuestLaunchDescriptor(
                ExecutablePath: launchTarget.Target,
                WorkingDirectory: launchTarget.WorkingDirectory,
                Arguments: launchTarget.Arguments)
            : new GuestLaunchDescriptor(
                FilePath: launchTarget.Target,
                WorkingDirectory: launchTarget.WorkingDirectory,
                Arguments: launchTarget.Arguments);
    }

    private async Task TryCacheResolvedAppLaunchTargetBestEffortAsync(
        string appId,
        string ownerSid,
        GuestAppLaunchTarget launchTarget,
        CancellationToken cancellationToken)
    {
        try
        {
            await _configStore.MutateAppStateAsync(
                state =>
                {
                    if (state.Apps is not { Count: > 0 })
                    {
                        return (null, false);
                    }

                    List<SandboxAppEntry> apps = [.. state.Apps];
                    for (int i = 0; i < apps.Count; i++)
                    {
                        SandboxAppEntry entry = apps[i];
                        if (string.Equals(entry.Id, appId, StringComparison.OrdinalIgnoreCase)
                            && HostEnvironmentService.IsOwnedByCaller(entry.OwnerSid, ownerSid)
                            && entry.LaunchTarget is null)
                        {
                            apps[i] = entry with { LaunchTarget = launchTarget, UpdatedAtUtc = DateTimeOffset.UtcNow };
                            return (state with { Apps = apps }, true);
                        }
                    }

                    return (null, false);
                },
                cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
        }
    }

    private static NetworkProfileConfig ResolveEffectiveLaunchNetworkConfig(
        LaunchSandboxRequest launchRequest,
        SandvisorGlobalSettings settings)
    {
        if (launchRequest.CustomNetworkProfile is not null)
        {
            return launchRequest.CustomNetworkProfile;
        }

        return ResolveDefaultNetworkConfig(launchRequest.NetworkOverride, settings);
    }

    private static NetworkProfileConfig ResolveDefaultNetworkConfig(
        NetworkIsolationMode? modeOverride,
        SandvisorGlobalSettings settings)
    {
        NetworkIsolationMode mode = modeOverride ?? settings.DefaultNetworkMode;
        if (settings.DefaultCustomNetworkProfile is not null && settings.DefaultCustomNetworkProfile.Mode == mode)
        {
            return settings.DefaultCustomNetworkProfile;
        }

        return new NetworkProfileConfig(mode);
    }

    private static NetworkProfileConfig ApplyNetworkModeOverride(
        NetworkProfileConfig existing,
        NetworkIsolationMode modeOverride,
        SandvisorGlobalSettings settings)
    {
        NetworkProfileConfig updated = existing with { Mode = modeOverride };
        if (modeOverride == NetworkIsolationMode.VpnTunnel
            && string.IsNullOrWhiteSpace(updated.VpnAdapterId)
            && string.IsNullOrWhiteSpace(updated.VpnAdapterName)
            && settings.DefaultCustomNetworkProfile?.Mode == NetworkIsolationMode.VpnTunnel)
        {
            updated = updated with
            {
                VpnAdapterId = settings.DefaultCustomNetworkProfile.VpnAdapterId,
                VpnAdapterName = settings.DefaultCustomNetworkProfile.VpnAdapterName,
            };
        }

        return updated;
    }

    internal static (GpuSettings EffectiveGpu, IReadOnlyList<HostGpuDeviceInfo>? HostGpus, bool HasGpuPv) ResolveEffectiveGpuSettings(
        GpuSettings requestedGpu,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus)
    {
        ArgumentNullException.ThrowIfNull(requestedGpu);

        if (requestedGpu.Mode == GpuMode.Disabled)
        {
            return (requestedGpu, null, false);
        }

        // Hardware boundary: when no matching partitionable host GPU is available (CPU-only host,
        // nested VM, or unplugged SpecificDevice), degrade cleanly to software rendering.
        if (hostGpus is null or { Count: 0 })
        {
            return (new GpuSettings(GpuMode.Disabled), null, false);
        }

        IReadOnlyList<HostGpuDeviceInfo> targetGpus = HcsComputeManager.ResolveTargetHostGpus(requestedGpu, hostGpus);
        if (targetGpus.Count == 0 || HcsComputeManager.BuildGpuConfiguration(requestedGpu, targetGpus) is null)
        {
            return (new GpuSettings(GpuMode.Disabled), null, false);
        }

        return (requestedGpu, targetGpus, true);
    }

    private static string BuildOperationTrackingKey(string ownerSid, string operationId)
    {
        return $"{ownerSid}|{operationId}";
    }

    private static string NormalizeClientOperationId(string? rawOperationId)
    {
        if (string.IsNullOrWhiteSpace(rawOperationId))
        {
            return $"op-{Guid.NewGuid():N}";
        }

        string trimmed = rawOperationId.Trim();
        if (trimmed.Length > 64)
        {
            return $"op-{Guid.NewGuid():N}";
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            char c = trimmed[i];
            if (!char.IsAsciiLetterOrDigit(c) && c is not ('-' or '_'))
            {
                return $"op-{Guid.NewGuid():N}";
            }
        }

        return trimmed;
    }

    internal (string TrackingKey, TrackedCopyOperation Operation) RegisterTrackedCopyOperation(
        string? requestedOperationId,
        string sandboxId,
        string ownerSid,
        string targetName,
        CancellationTokenSource cts)
    {
        string operationId = NormalizeClientOperationId(requestedOperationId);
        string trackingKey = BuildOperationTrackingKey(ownerSid, operationId);
        var operation = new TrackedCopyOperation(
            operationId: operationId,
            sandboxId: sandboxId,
            ownerSid: ownerSid,
            targetName: targetName,
            cts: cts);

        if (!_activeCopyOperations.TryAdd(trackingKey, operation))
        {
            operationId = $"op-{Guid.NewGuid():N}";
            trackingKey = BuildOperationTrackingKey(ownerSid, operationId);
            operation = new TrackedCopyOperation(
                operationId: operationId,
                sandboxId: sandboxId,
                ownerSid: ownerSid,
                targetName: targetName,
                cts: cts);
            _activeCopyOperations.TryAdd(trackingKey, operation);
        }

        return (trackingKey, operation);
    }

    internal void CompleteAndUnregisterTrackedCopyOperation(string trackingKey, TrackedCopyOperation operation)
    {
        operation.MarkCompleted();
        _activeCopyOperations.TryRemove(new KeyValuePair<string, TrackedCopyOperation>(trackingKey, operation));
    }

    private TrackedCopyTransferScope BeginTrackedCopyTransfer(TrackedCopyOperation? trackedCopyOp) =>
        new(this, trackedCopyOp);

    internal async Task DeliverCopyBatchAsync(
        Guid runtimeVmId,
        string sandboxDisplayName,
        IReadOnlyList<PlannedSingleCopyFile> looseCopies,
        IReadOnlyList<PlannedDirectoryCopy> directoryCopies,
        CallerIdentityInfo caller,
        string? callerUserProfilePath,
        List<CopiedInBaselineFile> copiedBaselineFiles,
        TrackedCopyOperation? trackedCopyOp,
        Action<string>? onDestinationDelivered,
        List<PreVerifiedLaunchFileInput>? preVerifiedLaunchFiles = null,
        string? sandboxId = null,
        string? ownerSid = null,
        CancellationToken cancellationToken = default)
    {
        if (looseCopies.Count == 0 && directoryCopies.Count == 0)
        {
            return;
        }

        using TrackedCopyTransferScope _ = BeginTrackedCopyTransfer(trackedCopyOp);

        int completedFiles = 0;
        long copiedBytes = 0;
        bool enableAsyncStaticSiblings = preVerifiedLaunchFiles is not null
            && !string.IsNullOrWhiteSpace(sandboxId)
            && _onStaticCapabilityProfileRecorded is not null;

        if (looseCopies.Count > 0)
        {
            int totalLooseFiles = looseCopies.Count;
            long[]? estimatedSizes = null;
            long knownLooseTotalBytes = 0;

            if (trackedCopyOp is not null)
            {
                (estimatedSizes, knownLooseTotalBytes) = EstimateLooseFileSizesAsCaller(looseCopies, caller);
                trackedCopyOp.UpdateProgress(0, totalLooseFiles, 0, knownLooseTotalBytes);
            }

            List<(string HostPath, string GuestPath)>? asyncLooseSiblings = enableAsyncStaticSiblings ? [] : null;

            for (int i = 0; i < looseCopies.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();

                PlannedSingleCopyFile copy = looseCopies[i];
                long estimatedSize = estimatedSizes is not null ? estimatedSizes[i] : 0;
                long actualWrittenBytes = estimatedSize;
                int filesDoneBeforeCurrent = completedFiles;
                long bytesDoneBeforeCurrent = copiedBytes;
                bool analyzeSync = i == 0;

                await _guestControlClient.SendFileAsync(
                    runtimeVmId,
                    copy.HostFilePath,
                    copy.GuestDestinationPath,
                    caller: caller,
                    dataRootPath: _configStore.DataRootPath,
                    onFileCopied: baseline =>
                    {
                        copiedBaselineFiles.Add(baseline);
                        actualWrittenBytes = baseline.SizeBytes;
                    },
                    onProgress: trackedCopyOp is null
                        ? null
                        : (fileBytesCopied, fileTotalBytes) =>
                        {
                            long currentBytesCopied = bytesDoneBeforeCurrent + fileBytesCopied;
                            long currentTotalBytes = Math.Max(
                                knownLooseTotalBytes - estimatedSize + fileTotalBytes,
                                currentBytesCopied);
                            trackedCopyOp.UpdateProgress(
                                filesDoneBeforeCurrent,
                                totalLooseFiles,
                                currentBytesCopied,
                                currentTotalBytes);
                        },
                    onPreVerifiedFile: preVerifiedLaunchFiles is null ? null : preVerifiedLaunchFiles.Add,
                    cancellationToken: cancellationToken,
                    staticSourceKind: StaticArtifactSourceKind.PreLaunchCopied,
                    analyzeStaticSynchronously: analyzeSync).ConfigureAwait(false);

                if (!analyzeSync
                    && asyncLooseSiblings is not null
                    && asyncLooseSiblings.Count < GuestControlClient.MaxAsyncSiblingStaticFiles)
                {
                    asyncLooseSiblings.Add((copy.HostFilePath, copy.GuestDestinationPath));
                }

                completedFiles++;
                copiedBytes = bytesDoneBeforeCurrent + actualWrittenBytes;
                knownLooseTotalBytes = Math.Max(
                    knownLooseTotalBytes - estimatedSize + actualWrittenBytes,
                    copiedBytes);
                trackedCopyOp?.UpdateProgress(
                    completedFiles,
                    totalLooseFiles,
                    copiedBytes,
                    knownLooseTotalBytes);
                onDestinationDelivered?.Invoke(copy.GuestDestinationPath);
            }

            if (enableAsyncStaticSiblings && asyncLooseSiblings is { Count: > 0 })
            {
                string capturedSandboxId = sandboxId!;
                GuestControlClient.DispatchAsyncSiblingStaticAnalysis(
                    caller,
                    canonicalRootDir: null,
                    asyncLooseSiblings,
                    StaticArtifactSourceKind.PreLaunchCopied,
                    staticProfile => InvokeTelemetryStaticCapabilityProfileBestEffort(
                        capturedSandboxId,
                        staticProfile,
                        sandboxDisplayName,
                        ownerSid));
            }
        }

        for (int i = 0; i < directoryCopies.Count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();

            PlannedDirectoryCopy dirCopy = directoryCopies[i];
            int filesDoneBeforeDir = completedFiles;
            long bytesDoneBeforeDir = copiedBytes;
            int dirFilesDone = 0;
            long dirBytesDone = 0;
            Action<StaticCapabilityProfile>? onDirSiblingStatic = enableAsyncStaticSiblings
                ? staticProfile => InvokeTelemetryStaticCapabilityProfileBestEffort(
                    sandboxId!,
                    staticProfile,
                    sandboxDisplayName,
                    ownerSid)
                : null;

            await _guestControlClient.SendDirectoryAsync(
                runtimeVmId,
                dirCopy.HostDirectoryPath,
                dirCopy.GuestDestinationRoot,
                sandboxDisplayName,
                caller,
                dataRootPath: _configStore.DataRootPath,
                callerUserProfilePath: callerUserProfilePath,
                onProgress: (filesDone, filesTotal, bytesDone, bytesTotal) =>
                {
                    dirFilesDone = filesDone;
                    dirBytesDone = bytesDone;
                    trackedCopyOp?.UpdateProgress(
                        filesDoneBeforeDir + filesDone,
                        filesDoneBeforeDir + filesTotal,
                        bytesDoneBeforeDir + bytesDone,
                        bytesDoneBeforeDir + bytesTotal);
                },
                onFileCopied: baseline => copiedBaselineFiles.Add(baseline),
                onPreVerifiedFile: preVerifiedLaunchFiles is null ? null : preVerifiedLaunchFiles.Add,
                cancellationToken: cancellationToken,
                onAsyncSiblingStaticProfile: onDirSiblingStatic,
                staticSourceKind: StaticArtifactSourceKind.PreLaunchCopied).ConfigureAwait(false);

            completedFiles = filesDoneBeforeDir + dirFilesDone;
            copiedBytes = bytesDoneBeforeDir + dirBytesDone;
            onDestinationDelivered?.Invoke(dirCopy.GuestDestinationRoot);
        }
    }

    private static (long[] Sizes, long TotalBytes) EstimateLooseFileSizesAsCaller(
        IReadOnlyList<PlannedSingleCopyFile> looseCopies,
        CallerIdentityInfo caller)
    {
        long[] sizes = new long[looseCopies.Count];
        long totalBytes = ProcessTokenHelper.RunAsCaller(caller, () =>
        {
            long sum = 0;
            for (int i = 0; i < looseCopies.Count; i++)
            {
                try
                {
                    var info = new FileInfo(looseCopies[i].HostFilePath);
                    if (info.Exists && !info.Attributes.HasFlag(FileAttributes.ReparsePoint))
                    {
                        long len = Math.Max(0, info.Length);
                        sizes[i] = len;
                        sum += len;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or SecurityException or ArgumentException)
                {
                    // Best-effort progress estimate only; SendFileAsync enforces pinned non-reparse open and policy.
                }
            }

            return sum;
        });

        return (sizes, totalBytes);
    }
}
