using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.Shell;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Core.Storage;
using Sandvisor.Service.Diagnostics;

namespace Sandvisor.Service.Orchestration;

internal sealed partial class GuestControlClient
{
    internal const int MaxAsyncSiblingStaticFiles = 63;

    public async Task SendFileAsync(
        Guid runtimeVmId,
        string hostFilePath,
        string guestDestinationPath,
        bool grantUserAccess = true,
        CallerIdentityInfo? caller = null,
        string? dataRootPath = null,
        Action<CopiedInBaselineFile>? onFileCopied = null,
        Action<long, long>? onProgress = null,
        Action<PreVerifiedLaunchFileInput>? onPreVerifiedFile = null,
        StaticArtifactSourceKind staticSourceKind = StaticArtifactSourceKind.PreLaunchCopied,
        bool analyzeStaticSynchronously = true,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestDestinationPath);

        long fileLength;
        DateTime lastWriteTimeUtc;
        FileStream fileStream;
        if (caller is not null)
        {
            (SafeFileHandle pinnedHandle, string finalPath, long len, DateTime writeUtc, _, _) =
                SafeHostFileAccess.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(caller, hostFilePath);
            fileLength = len;
            lastWriteTimeUtc = writeUtc;
            try
            {
                // Re-evaluate HostPathMappingPolicy against canonical finalPath to defeat ancestor NTFS junctions/symlinks.
                string? callerProfile = ProcessTokenHelper.TryResolveCallerUserProfileDirectory(caller);
                HostPathPolicyEvaluation finalPolicy = HostPathMappingPolicy.Evaluate(
                    finalPath,
                    isFile: true,
                    FileDeliveryMode.Copy,
                    dataRootPath: dataRootPath,
                    callerUserProfilePath: callerProfile);
                if (finalPolicy.IsBlocked)
                {
                    throw new UnauthorizedAccessException(
                        finalPolicy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", finalPath));
                }

                fileStream = new FileStream(pinnedHandle, FileAccess.Read, FileTransferChunkBytes, isAsync: false);
            }
            catch
            {
                pinnedHandle.Dispose();
                throw;
            }
        }
        else
        {
            fileStream = new FileStream(
                hostFilePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: FileTransferChunkBytes,
                FileOptions.Asynchronous | FileOptions.SequentialScan);
            fileLength = fileStream.Length;
            lastWriteTimeUtc = File.GetLastWriteTimeUtc(hostFilePath);
        }

        long bytesCopied = 0;
        string sha256Hex;
        PeStaticInspectionResult? preInspection = null;
        StaticCapabilityProfile? staticProfile = null;
        await using (fileStream)
        {
            if (onPreVerifiedFile is not null)
            {
                preInspection = TryInspectPinnedStreamBestEffort(fileStream);
                if (analyzeStaticSynchronously)
                {
                    staticProfile = TryAnalyzePinnedStreamStaticBestEffort(
                        fileStream,
                        guestDestinationPath,
                        staticSourceKind,
                        allowTier2: false);
                }
            }

            onProgress?.Invoke(0, fileLength);
            sha256Hex = await SendFileFromStreamAsync(
                runtimeVmId,
                fileStream,
                guestDestinationPath,
                grantUserAccess,
                lastWriteTimeUtcTicks: lastWriteTimeUtc > DateTime.UnixEpoch ? lastWriteTimeUtc.Ticks : null,
                onBytesWritten: chunkBytes =>
                {
                    bytesCopied += chunkBytes;
                    onProgress?.Invoke(bytesCopied, Math.Max(fileLength, bytesCopied));
                },
                cancellationToken: cancellationToken).ConfigureAwait(false);
        }

        onProgress?.Invoke(bytesCopied, bytesCopied);
        onFileCopied?.Invoke(new CopiedInBaselineFile(guestDestinationPath, bytesCopied, lastWriteTimeUtc, sha256Hex));
        if (onPreVerifiedFile is not null && (preInspection is { IsPe: true } || staticProfile is not null))
        {
            onPreVerifiedFile(new PreVerifiedLaunchFileInput(
                guestDestinationPath,
                bytesCopied,
                preInspection ?? CreateNonPeInspectionResult(bytesCopied),
                IsWritableCopy: true,
                StaticProfile: staticProfile));
        }
    }

    public async Task<string> SendFileFromStreamAsync(
        Guid runtimeVmId,
        Stream sourceStream,
        string guestDestinationPath,
        bool grantUserAccess = true,
        long? lastWriteTimeUtcTicks = null,
        bool skipFlush = false,
        bool skipAclUpdate = false,
        Action<int>? onBytesWritten = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sourceStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestDestinationPath);

        long startedAt = Stopwatch.GetTimestamp();
        long totalLength = 0;

        try
        {
            // Stream all chunks over ONE persistent HvSocket connection to avoid per-chunk handshakes.
            await using Stream stream = await ConnectControlStreamAsync(
                runtimeVmId,
                cancellationToken).ConfigureAwait(false);

            (long writtenLength, string sha256Hex) = await SendFileOverControlStreamAsync(
                stream,
                sourceStream,
                guestDestinationPath,
                grantUserAccess,
                lastWriteTimeUtcTicks,
                skipFlush,
                skipAclUpdate,
                onBytesWritten: onBytesWritten,
                cancellationToken).ConfigureAwait(false);
            totalLength = writtenLength;

            if (_logger.IsEnabled(LogLevel.Debug))
            {
                double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
                LogSendFileCompleted(_logger, runtimeVmId, guestDestinationPath, totalLength, elapsedMs);
            }

            return sha256Hex;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException && !(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
        {
            LogSendFileFailed(_logger, runtimeVmId, guestDestinationPath, totalLength, ex);
            throw;
        }
    }

    public async Task<long?> TryGetGuestVolumeFreeBytesAsync(
        Guid runtimeVmId,
        string guestPath,
        CancellationToken cancellationToken = default)
    {
        try
        {
            GuestControlResponse response = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.GetVolumeFreeBytes,
                    DestinationPath: guestPath),
                s_pingTimeout,
                cancellationToken).ConfigureAwait(false);

            return response.Success ? response.FreeBytes : null;
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or SocketException or IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    public async Task TryCleanupPartialGuestPathBestEffortAsync(
        Guid runtimeVmId,
        string guestPath)
    {
        if (string.IsNullOrWhiteSpace(guestPath))
        {
            return;
        }

        try
        {
            _ = await SendRequestAsync(
                runtimeVmId,
                new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.CleanupPartialPath,
                    DestinationPath: guestPath),
                s_defaultRequestTimeout,
                CancellationToken.None).ConfigureAwait(false);
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException or SocketException or IOException or UnauthorizedAccessException)
        {
            // Best-effort partial cleanup after canceled/failed directory copy.
        }
    }

    public async Task SendDirectoryAsync(
        Guid runtimeVmId,
        string hostDirectoryPath,
        string guestDestinationRoot,
        string sandboxDisplayName,
        CallerIdentityInfo caller,
        string? dataRootPath = null,
        string? callerUserProfilePath = null,
        Action<int, int, long, long>? onProgress = null,
        Action<CopiedInBaselineFile>? onFileCopied = null,
        Action<PreVerifiedLaunchFileInput>? onPreVerifiedFile = null,
        Action<StaticCapabilityProfile>? onAsyncSiblingStaticProfile = null,
        StaticArtifactSourceKind staticSourceKind = StaticArtifactSourceKind.PreLaunchCopied,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(hostDirectoryPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestDestinationRoot);
        ArgumentNullException.ThrowIfNull(caller);

        SafeKernelHandle? callerToken = null;
        bool hasCallerToken = ProcessTokenHelper.TryOpenVerifiedCallerPrimaryToken(caller, out SafeKernelHandle openedToken);
        if (hasCallerToken && !openedToken.IsInvalid)
        {
            callerToken = openedToken;
        }
        else
        {
            openedToken.Dispose();
            if (caller.RunImpersonated is not null)
            {
                throw new UnauthorizedAccessException(
                    "Unable to verify caller identity token for recursive host directory copy.");
            }
        }

        using (callerToken)
        {
            (SafeFileHandle rootDirHandle, string finalRootPath) =
                SafeHostFileAccess.OpenDirectoryHandleLockedNoReparseAsCaller(
                    caller,
                    hostDirectoryPath,
                    requireWriteAccess: false,
                    callerPrimaryToken: callerToken);

            using (rootDirHandle)
            {
                HostPathPolicyEvaluation rootPolicy = HostPathMappingPolicy.Evaluate(
                    finalRootPath,
                    isFile: false,
                    FileDeliveryMode.Copy,
                    dataRootPath: dataRootPath,
                    callerUserProfilePath: callerUserProfilePath);
                if (rootPolicy.IsBlocked)
                {
                    throw new UnauthorizedAccessException(
                        rootPolicy.Message ?? SandvisorLocalizer.Format("ServiceErr.PathBlockedSystem", finalRootPath));
                }

                List<string> relativeDirs = [];
                List<(string HostPath, string RelativePath, long Length)> filesToCopy = [];
                long totalBytes = 0;

                EnumerateDirectoryTreeForCopy(
                    caller,
                    callerToken,
                    finalRootPath,
                    relativeDirs,
                    filesToCopy,
                    out totalBytes,
                    cancellationToken);

                int totalFiles = filesToCopy.Count;
                onProgress?.Invoke(0, totalFiles, 0, totalBytes);

                long? guestFreeBytes = await TryGetGuestVolumeFreeBytesAsync(
                    runtimeVmId,
                    guestDestinationRoot,
                    cancellationToken).ConfigureAwait(false);
                long requiredBytes = totalBytes + GuestCopyFreeSpaceSafetyMarginBytes;
                if (guestFreeBytes.HasValue && guestFreeBytes.Value < requiredBytes)
                {
                    string folderLabel = Path.GetFileName(Path.TrimEndingDirectorySeparator(finalRootPath));
                    if (string.IsNullOrWhiteSpace(folderLabel))
                    {
                        folderLabel = finalRootPath;
                    }

                    throw new IOException(SandvisorLocalizer.Format(
                        "ServiceErr.CopyInsufficientGuestSpace",
                        sandboxDisplayName,
                        folderLabel,
                        FormatByteCountForError(requiredBytes),
                        FormatByteCountForError(guestFreeBytes.Value)));
                }

                bool startedGuestWrites = false;
                try
                {
                    await using Stream stream = await ConnectControlStreamAsync(
                        runtimeVmId,
                        cancellationToken).ConfigureAwait(false);

                    // Prepare root folder + single inherited user ACL + all nested/empty directories.
                    bool streamingSupported = await TryPrepareDirectoryTreeOverStreamAsync(
                        stream,
                        guestDestinationRoot,
                        relativeDirs,
                        cancellationToken).ConfigureAwait(false);
                    startedGuestWrites = true;

                    long bytesCopied = 0;
                    int filesCompleted = 0;
                    long lastProgressTick = Environment.TickCount64;
                    long remainingPreVerifyHashBudget = PeStaticInspector.DefaultSandboxHashBudgetBytes;
                    List<(string HostPath, string GuestPath)>? asyncSiblingCandidates =
                        onAsyncSiblingStaticProfile is not null ? [] : null;

                    for (int i = 0; i < filesToCopy.Count; i++)
                    {
                        cancellationToken.ThrowIfCancellationRequested();

                        (string hostFilePath, string relFilePath, _) = filesToCopy[i];
                        string guestFilePath = Path.Combine(guestDestinationRoot, relFilePath);

                        (SafeFileHandle pinnedHandle, string finalFilePath, long liveLength, DateTime lastWriteUtc, _, _) =
                            SafeHostFileAccess.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(
                                caller,
                                hostFilePath,
                                callerToken);

                        using (pinnedHandle)
                        {
                            if (!HostPathMappingPolicy.IsSameOrDescendant(finalFilePath, finalRootPath))
                            {
                                throw new UnauthorizedAccessException(
                                    $"File '{hostFilePath}' resolved outside source directory '{finalRootPath}'.");
                            }

                            await using var fileStream = new FileStream(
                                pinnedHandle,
                                FileAccess.Read,
                                FileTransferChunkBytes,
                                isAsync: false);

                            PeStaticInspectionResult? preInspection = onPreVerifiedFile is not null
                                ? TryInspectPinnedStreamBestEffort(fileStream, ref remainingPreVerifyHashBudget)
                                : null;

                            (long written, string sha256Hex) = await SendFileOverControlStreamAsync(
                                stream,
                                fileStream,
                                guestFilePath,
                                grantUserAccess: !streamingSupported,
                                lastWriteTimeUtcTicks: lastWriteUtc > DateTime.UnixEpoch ? lastWriteUtc.Ticks : null,
                                skipFlush: streamingSupported,
                                skipAclUpdate: streamingSupported,
                                onBytesWritten: chunkBytes =>
                                {
                                    bytesCopied += chunkBytes;
                                    long now = Environment.TickCount64;
                                    if (now - lastProgressTick >= 150)
                                    {
                                        lastProgressTick = now;
                                        onProgress?.Invoke(filesCompleted, totalFiles, bytesCopied, Math.Max(totalBytes, bytesCopied));
                                    }
                                },
                                cancellationToken: cancellationToken).ConfigureAwait(false);

                            filesCompleted++;
                            onFileCopied?.Invoke(new CopiedInBaselineFile(guestFilePath, written, lastWriteUtc, sha256Hex));
                            if (onPreVerifiedFile is not null && preInspection is { IsPe: true })
                            {
                                onPreVerifiedFile(new PreVerifiedLaunchFileInput(
                                    guestFilePath,
                                    written,
                                    preInspection,
                                    IsWritableCopy: true));
                            }

                            if (asyncSiblingCandidates is not null
                                && asyncSiblingCandidates.Count < MaxAsyncSiblingStaticFiles
                                && (preInspection is { IsPe: true }
                                    || IsStaticInspectableExtension(Path.GetExtension(guestFilePath))))
                            {
                                asyncSiblingCandidates.Add((finalFilePath, guestFilePath));
                            }

                            onProgress?.Invoke(filesCompleted, totalFiles, bytesCopied, Math.Max(totalBytes, bytesCopied));
                        }
                    }

                    onProgress?.Invoke(filesCompleted, totalFiles, bytesCopied, Math.Max(totalBytes, bytesCopied));

                    if (onAsyncSiblingStaticProfile is not null && asyncSiblingCandidates is { Count: > 0 })
                    {
                        DispatchAsyncSiblingStaticAnalysis(
                            caller,
                            finalRootPath,
                            asyncSiblingCandidates,
                            staticSourceKind,
                            onAsyncSiblingStaticProfile);
                    }
                }
                catch
                {
                    if (startedGuestWrites)
                    {
                        await TryCleanupPartialGuestPathBestEffortAsync(runtimeVmId, guestDestinationRoot)
                            .ConfigureAwait(false);
                    }

                    throw;
                }
            }
        }
    }

    private static void EnumerateDirectoryTreeForCopy(
        CallerIdentityInfo caller,
        SafeKernelHandle? callerToken,
        string canonicalRoot,
        List<string> relativeDirectories,
        List<(string HostPath, string RelativePath, long Length)> files,
        out long totalBytes,
        CancellationToken cancellationToken)
    {
        long accumulatedBytes = 0;
        var enumOptions = new EnumerationOptions
        {
            AttributesToSkip = FileAttributes.ReparsePoint,
            IgnoreInaccessible = false,
            RecurseSubdirectories = false,
        };

        var stack = new Stack<(string FullDir, string RelDir, int Depth)>();
        stack.Push((canonicalRoot, string.Empty, 0));

        while (stack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            (string currentDir, string currentRel, int depth) = stack.Pop();

            (List<string> childDirs, List<(string Path, long Length)> childFiles) = ProcessTokenHelper.RunWithCallerToken(
                caller,
                callerToken,
                () =>
                {
                    var dirs = new List<string>();
                    var fList = new List<(string, long)>();

                    foreach (string subDir in Directory.EnumerateDirectories(currentDir, "*", enumOptions))
                    {
                        dirs.Add(subDir);
                    }

                    foreach (string file in Directory.EnumerateFiles(currentDir, "*", enumOptions))
                    {
                        var fi = new FileInfo(file);
                        fList.Add((file, Math.Max(0L, fi.Length)));
                    }

                    return (dirs, fList);
                });

            for (int i = 0; i < childFiles.Count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string fileName = Path.GetFileName(childFiles[i].Path);
                string relFile = string.IsNullOrEmpty(currentRel)
                    ? fileName
                    : Path.Combine(currentRel, fileName);
                files.Add((childFiles[i].Path, relFile, childFiles[i].Length));
                accumulatedBytes += childFiles[i].Length;
            }

            if (depth < MaxDirectoryCopyDepth)
            {
                for (int i = 0; i < childDirs.Count; i++)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string dirName = Path.GetFileName(Path.TrimEndingDirectorySeparator(childDirs[i]));
                    if (string.IsNullOrEmpty(dirName))
                    {
                        continue;
                    }

                    string relSub = string.IsNullOrEmpty(currentRel)
                        ? dirName
                        : Path.Combine(currentRel, dirName);
                    relativeDirectories.Add(relSub);
                    stack.Push((childDirs[i], relSub, depth + 1));
                }
            }
        }

        totalBytes = accumulatedBytes;
    }

    private static async Task<bool> TryPrepareDirectoryTreeOverStreamAsync(
        Stream stream,
        string guestDestinationRoot,
        List<string> relativeDirectories,
        CancellationToken cancellationToken)
    {
        int total = relativeDirectories.Count;
        int offset = 0;

        do
        {
            int count = Math.Min(MaxPrepareDirectoryBatchSize, total - offset);
            IReadOnlyList<string>? batch = count > 0
                ? relativeDirectories.GetRange(offset, count)
                : null;

            var request = new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.PrepareDirectoryCopy,
                DestinationPath: guestDestinationRoot,
                GrantUserAccess: true,
                RelativeDirectories: batch);

            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(s_defaultRequestTimeout);

            await IpcFraming.SendAsync(
                stream,
                request,
                SandvisorIpcJsonContext.Default.GuestControlRequest,
                timeoutCts.Token).ConfigureAwait(false);

            GuestControlResponse? response = await ReceiveGuestResponseAsync(
                stream,
                timeoutCts.Token,
                request.Command).ConfigureAwait(false);

            if (response is null)
            {
                throw new IOException("GuestAgent closed control channel during PrepareDirectoryCopy.");
            }

            if (!response.Success)
            {
                if (offset == 0
                    && response.ErrorMessage is not null
                    && response.ErrorMessage.Contains("Unsupported guest control command", StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }

                throw new IOException(
                    $"GuestAgent failed to prepare directory '{guestDestinationRoot}': {response.ErrorMessage}");
            }

            offset += count;
        }
        while (offset < total);

        return true;
    }

    private static async Task<(long BytesWritten, string Sha256Hex)> SendFileOverControlStreamAsync(
        Stream stream,
        Stream sourceStream,
        string guestDestinationPath,
        bool grantUserAccess,
        long? lastWriteTimeUtcTicks,
        bool skipFlush,
        bool skipAclUpdate,
        Action<int>? onBytesWritten,
        CancellationToken cancellationToken)
    {
        long totalLength = sourceStream.Length;
        byte[] buffer = new byte[Math.Min(FileTransferChunkBytes, (int)Math.Max(1L, totalLength))];
        long offset = 0;
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        do
        {
            int bytesRead = await sourceStream
                .ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken)
                .ConfigureAwait(false);

            if (bytesRead > 0)
            {
                sha256.AppendData(buffer, 0, bytesRead);
            }

            bool isFinal = offset + bytesRead >= totalLength || bytesRead == 0;
            string payloadBase64 = bytesRead > 0
                ? Convert.ToBase64String(buffer, 0, bytesRead)
                : string.Empty;

            var chunkRequest = new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.ReceiveFile,
                DestinationPath: guestDestinationPath,
                ContentBase64: payloadBase64,
                IsFinalChunk: isFinal,
                FileOffset: offset,
                GrantUserAccess: grantUserAccess,
                LastWriteTimeUtcTicks: isFinal ? lastWriteTimeUtcTicks : null,
                SkipFlush: skipFlush,
                SkipAclUpdate: skipAclUpdate);

            using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

            await IpcFraming.SendAsync(
                stream,
                chunkRequest,
                SandvisorIpcJsonContext.Default.GuestControlRequest,
                chunkTimeoutCts.Token).ConfigureAwait(false);

            GuestControlResponse? response = await ReceiveGuestResponseAsync(
                stream,
                chunkTimeoutCts.Token,
                GuestControlCommands.ReceiveFile).ConfigureAwait(false);

            if (response is null || !response.Success)
            {
                throw new IOException(
                    $"GuestAgent failed to receive file chunk for '{guestDestinationPath}' at offset {offset}: {response?.ErrorMessage ?? "Connection closed."}");
            }

            offset += bytesRead;
            if (bytesRead > 0)
            {
                onBytesWritten?.Invoke(bytesRead);
            }

            if (isFinal)
            {
                break;
            }
        }
        while (offset < totalLength);

        return (offset, Convert.ToHexStringLower(sha256.GetHashAndReset()));
    }

    private static string FormatByteCountForError(long bytes)
    {
        if (bytes >= 1024L * 1024L * 1024L)
        {
            return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024.0 * 1024.0):F2} GB");
        }

        if (bytes >= 1024L * 1024L)
        {
            return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{bytes / (1024.0 * 1024.0):F1} MB");
        }

        if (bytes >= 1024L)
        {
            return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{bytes / 1024.0:F1} KB");
        }

        return string.Create(System.Globalization.CultureInfo.InvariantCulture, $"{bytes} B");
    }

    public async Task ReadFileAsync(
        Guid runtimeVmId,
        string guestFilePath,
        string hostDestinationPath,
        bool deleteAfterRead = false,
        long? maxBytes = null,
        TimeSpan? overallTimeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(guestFilePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(hostDestinationPath);

        string fullDestinationPath = Path.GetFullPath(hostDestinationPath);
        EnsureHostFreeSpaceReserve(fullDestinationPath, MinHostFreeDiskReserveBytes);

        string? parentDirectory = Path.GetDirectoryName(fullDestinationPath);
        if (!string.IsNullOrWhiteSpace(parentDirectory))
        {
            Directory.CreateDirectory(parentDirectory);
        }

        string tempPath = fullDestinationPath + $".{Guid.NewGuid():N}.tmp";

        try
        {
            await using (var fileStream = new FileStream(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: FileTransferChunkBytes,
                FileOptions.Asynchronous))
            {
                await ReadFileToStreamAsync(
                    runtimeVmId,
                    guestFilePath,
                    fileStream,
                    deleteAfterRead,
                    maxBytes,
                    overallTimeout,
                    onPeriodicFreeSpaceCheck: () => EnsureHostFreeSpaceReserve(fullDestinationPath, MinHostFreeDiskReserveBytes),
                    cancellationToken: cancellationToken).ConfigureAwait(false);
            }

            File.Move(tempPath, fullDestinationPath, overwrite: true);
        }
        catch
        {
            HostEnvironmentService.TryDeleteFileBestEffort(tempPath);
            throw;
        }
    }

    public async Task ReadFileToStreamAsync(
        Guid runtimeVmId,
        string guestFilePath,
        Stream destinationStream,
        bool deleteAfterRead = false,
        long? maxBytes = null,
        TimeSpan? overallTimeout = null,
        Action? onPeriodicFreeSpaceCheck = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(guestFilePath);
        ArgumentNullException.ThrowIfNull(destinationStream);

        long effectiveMaxBytes = maxBytes ?? DefaultMaxReadFileBytes;
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(effectiveMaxBytes, nameof(maxBytes));

        TimeSpan effectiveOverallTimeout = overallTimeout ?? s_defaultReadFileOverallTimeout;
        using var overallCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        overallCts.CancelAfter(effectiveOverallTimeout);

        long startedAt = Stopwatch.GetTimestamp();
        long totalReadBytes = 0;

        try
        {
            await using Stream stream = await ConnectControlStreamAsync(
                runtimeVmId,
                overallCts.Token).ConfigureAwait(false);

            long offset = 0;
            long nextFreeSpaceCheckAt = FreeSpaceCheckIntervalBytes;

            while (true)
            {
                overallCts.Token.ThrowIfCancellationRequested();

                int requestedChunkBytes = (int)Math.Min(FileTransferChunkBytes, effectiveMaxBytes - offset + 1);
                var chunkRequest = new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.ReadFile,
                    FilePath: guestFilePath,
                    FileOffset: offset,
                    MaxChunkBytes: Math.Max(1, Math.Min(FileTransferChunkBytes, requestedChunkBytes)),
                    DeleteAfterRead: deleteAfterRead);

                using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(overallCts.Token);
                chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

                await IpcFraming.SendAsync(
                    stream,
                    chunkRequest,
                    SandvisorIpcJsonContext.Default.GuestControlRequest,
                    chunkTimeoutCts.Token).ConfigureAwait(false);

                GuestControlResponse? response = await ReceiveGuestResponseAsync(
                    stream,
                    chunkTimeoutCts.Token,
                    GuestControlCommands.ReadFile).ConfigureAwait(false);

                if (response is null || !response.Success)
                {
                    throw new IOException(
                        $"GuestAgent failed to read guest file '{guestFilePath}' at offset {offset}: {response?.ErrorMessage ?? "Connection closed."}");
                }

                byte[] chunk = DecodeValidatedReadChunk(response.ContentBase64, guestFilePath);

                // A file that reports its size is rejected before any data is passed on. The guest is not trusted,
                // so the received bytes are counted as well.
                if (response.TotalFileBytes > effectiveMaxBytes || offset + chunk.Length > effectiveMaxBytes)
                {
                    throw new IOException(
                        $"Guest file '{guestFilePath}' exceeded the maximum allowed transfer limit ({effectiveMaxBytes} bytes).");
                }

                if (chunk.Length > 0)
                {
                    if (onPeriodicFreeSpaceCheck is not null && offset + chunk.Length >= nextFreeSpaceCheckAt)
                    {
                        onPeriodicFreeSpaceCheck();
                        nextFreeSpaceCheckAt = offset + chunk.Length + FreeSpaceCheckIntervalBytes;
                    }

                    await destinationStream.WriteAsync(chunk, overallCts.Token).ConfigureAwait(false);
                    offset += chunk.Length;
                }

                if (response.IsEndOfFile == true
                    || chunk.Length == 0
                    || (response.TotalFileBytes.HasValue && offset >= response.TotalFileBytes.Value))
                {
                    break;
                }
            }

            totalReadBytes = offset;
            await destinationStream.FlushAsync(overallCts.Token).ConfigureAwait(false);

            if (_logger.IsEnabled(LogLevel.Debug))
            {
                double elapsedMs = Stopwatch.GetElapsedTime(startedAt).TotalMilliseconds;
                LogReadFileCompleted(_logger, runtimeVmId, guestFilePath, totalReadBytes, elapsedMs);
            }
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            LogReadFileFailed(_logger, runtimeVmId, guestFilePath, ex);
            throw new TimeoutException(
                $"Reading guest file '{guestFilePath}' timed out after {effectiveOverallTimeout.TotalSeconds:F1}s.",
                ex);
        }
        catch (Exception ex)
        {
            if (!(ex is OperationCanceledException && cancellationToken.IsCancellationRequested))
            {
                LogReadFileFailed(_logger, runtimeVmId, guestFilePath, ex);
            }

            throw;
        }
    }

    internal static byte[] DecodeValidatedReadChunk(string? contentBase64, string guestFilePath)
    {
        if (string.IsNullOrEmpty(contentBase64))
        {
            return [];
        }

        int maxBase64Length = ((FileTransferChunkBytes + 2) / 3) * 4 + 16;
        if (contentBase64.Length > maxBase64Length)
        {
            throw new InvalidDataException(
                $"GuestAgent returned an oversized read chunk ({contentBase64.Length} Base64 chars) for '{guestFilePath}'.");
        }

        byte[] chunk;
        try
        {
            chunk = Convert.FromBase64String(contentBase64);
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException(
                $"GuestAgent returned malformed Base64 file data for '{guestFilePath}'.",
                ex);
        }

        if (chunk.Length > FileTransferChunkBytes)
        {
            throw new InvalidDataException(
                $"GuestAgent returned an oversized read chunk ({chunk.Length} bytes > {FileTransferChunkBytes}) for '{guestFilePath}'.");
        }

        return chunk;
    }

    internal static PeStaticInspectionResult CreateNonPeInspectionResult(long fileLength) =>
        new(
            IsPe: false,
            HasEmbeddedSignature: false,
            FileSizeBytes: Math.Max(0L, fileLength),
            BytesHashed: 0,
            HeaderIdentity: default,
            Flags: PeStaticAnomalies.NotPe,
            AuthentihashSha256Hex: null,
            CertBlobSha256Hex: null,
            EmbeddedPkcs7Der: null,
            VersionProfile: new PeStaticVersionProfile());

    internal static bool IsStaticInspectableExtension(string? extension)
    {
        if (string.IsNullOrEmpty(extension))
        {
            return false;
        }

        return extension.Equals(".exe", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".dll", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".sys", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".scr", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".cpl", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".ocx", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".com", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".drv", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".efi", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".msi", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".msp", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".mst", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".ps1", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".psm1", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".psd1", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".bat", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".cmd", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".vbs", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".vbe", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".js", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".jse", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".hta", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".wsf", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".wsh", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".doc", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".docm", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".docx", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".xls", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".xlsm", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".xlsx", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".ppt", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".pptm", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".pptx", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".rtf", StringComparison.OrdinalIgnoreCase)
            || extension.Equals(".pdf", StringComparison.OrdinalIgnoreCase);
    }

    internal static StaticCapabilityProfile? TryAnalyzePinnedStreamStaticBestEffort(
        Stream pinnedStream,
        string guestPath,
        StaticArtifactSourceKind sourceKind,
        bool allowTier2 = false)
    {
        if (pinnedStream is null || !pinnedStream.CanRead || !pinnedStream.CanSeek)
        {
            return null;
        }

        long originalPosition = pinnedStream.Position;
        try
        {
            StaticCapabilityProfile profile = StaticIntentAnalyzer.Shared.AnalyzeStream(
                pinnedStream,
                guestPath,
                sourceKind,
                allowTier2);
            return IsMeaningfulStaticProfile(profile) ? profile : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException or InvalidDataException)
        {
            return null;
        }
        finally
        {
            try
            {
                if (pinnedStream.CanSeek)
                {
                    pinnedStream.Position = originalPosition;
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
            }
        }
    }

    internal static void DispatchAsyncSiblingStaticAnalysis(
        CallerIdentityInfo caller,
        string? canonicalRootDir,
        IReadOnlyList<(string HostPath, string GuestPath)> candidates,
        StaticArtifactSourceKind sourceKind,
        Action<StaticCapabilityProfile> onProfileAnalyzed)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(onProfileAnalyzed);
        if (candidates is null or { Count: 0 })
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

        int limit = Math.Min(candidates.Count, MaxAsyncSiblingStaticFiles);
        var snapshot = new List<(string HostPath, string GuestPath)>(limit);
        for (int i = 0; i < limit; i++)
        {
            snapshot.Add(candidates[i]);
        }

        _ = Task.Run(
            () =>
            {
                using (bgCallerToken)
                {
                    for (int i = 0; i < snapshot.Count; i++)
                    {
                        (string hostPath, string guestPath) = snapshot[i];
                        try
                        {
                            (SafeFileHandle handle, string finalPath, long len, _, _, _) =
                                SafeHostFileAccess.OpenPinnedReadOnlyFileHandleNoReparseAsCaller(
                                    caller,
                                    hostPath,
                                    bgCallerToken);
                            using (handle)
                            {
                                if (!string.IsNullOrEmpty(canonicalRootDir)
                                    && !HostPathMappingPolicy.IsSameOrDescendant(finalPath, canonicalRootDir))
                                {
                                    continue;
                                }

                                StaticCapabilityProfile profile = StaticIntentAnalyzer.Shared.AnalyzeHandle(
                                    handle,
                                    guestPath,
                                    sourceKind,
                                    knownLength: len,
                                    allowTier2: false);
                                if (IsMeaningfulStaticProfile(profile))
                                {
                                    onProfileAnalyzed(profile);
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
                            // Best-effort background static enrichment for sibling files.
                        }
                    }
                }
            },
            CancellationToken.None);
    }

    private static bool IsMeaningfulStaticProfile(StaticCapabilityProfile profile) =>
        profile.FormatKind != StaticArtifactFormatKind.Unknown
        || profile.CapabilityBits != StaticCapabilityBits.None
        || profile.StructuralFlags != StaticStructuralAnomalies.None
        || profile.Capabilities.Count > 0;

    internal static PeStaticInspectionResult? TryInspectPinnedStreamBestEffort(Stream pinnedStream)
    {
        long budget = PeStaticInspector.MaxFileHashBytes;
        return TryInspectPinnedStreamBestEffort(pinnedStream, ref budget);
    }

    internal static PeStaticInspectionResult? TryInspectPinnedStreamBestEffort(
        Stream pinnedStream,
        ref long remainingHashBudgetBytes)
    {
        if (pinnedStream is null || !pinnedStream.CanRead || !pinnedStream.CanSeek)
        {
            return null;
        }

        long originalPosition = pinnedStream.Position;
        try
        {
            PeStaticInspectionResult inspected = PeStaticInspector.InspectStream(
                pinnedStream,
                ref remainingHashBudgetBytes,
                yieldEvery1MiB: false);
            return inspected.IsPe ? inspected : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            return null;
        }
        finally
        {
            try
            {
                if (pinnedStream.CanSeek)
                {
                    pinnedStream.Position = originalPosition;
                }
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
            }
        }
    }

    internal static void EnsureHostFreeSpaceReserve(string destinationPath, long minimumReserveBytes)
    {
        try
        {
            string? root = Path.GetPathRoot(Path.GetFullPath(destinationPath));
            if (string.IsNullOrWhiteSpace(root))
            {
                return;
            }

            var drive = new DriveInfo(root);
            if (drive.IsReady && drive.AvailableFreeSpace < minimumReserveBytes)
            {
                throw new IOException(
                    $"Insufficient free disk space on host drive '{drive.Name}' (available {drive.AvailableFreeSpace} bytes, required reserve {minimumReserveBytes} bytes).");
            }
        }
        catch (Exception ex) when (ex is ArgumentException or DriveNotFoundException or UnauthorizedAccessException)
        {
            // Non-drive paths (e.g., UNC) or transient drive-info error: proceed without blocking.
        }
    }

    public async Task<(string ResolvedGuestPath, long BytesWritten, string Sha256Hex)> SendPinnedFileOverStreamWithGuardsAsync(
        Stream controlStream,
        FileStream sourceStream,
        string guestDestinationPath,
        bool failIfExists,
        bool grantUserAccess,
        IReadOnlyList<string>? excludedGuestPrefixes,
        long? lastWriteTimeUtcTicks,
        long? maxBytes = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(controlStream);
        ArgumentNullException.ThrowIfNull(sourceStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestDestinationPath);

        byte[] buffer = new byte[FileTransferChunkBytes];
        long offset = 0;
        string resolvedPath = guestDestinationPath;
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        while (true)
        {
            int read = await sourceStream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);

            if (maxBytes.HasValue && offset + read > maxBytes.Value)
            {
                throw new GuestControlErrorException(
                    IpcErrorCodes.PreconditionFailed,
                    $"Transfer size for '{guestDestinationPath}' exceeded the maximum allowed limit ({maxBytes.Value} bytes).");
            }

            if (read > 0)
            {
                sha256.AppendData(buffer, 0, read);
            }

            bool isFinal = read == 0
                || (sourceStream.CanSeek ? offset + read >= sourceStream.Length : read < buffer.Length);
            string base64 = read > 0 ? Convert.ToBase64String(buffer, 0, read) : string.Empty;

            var chunkReq = new GuestControlRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: GuestControlCommands.ReceiveFile,
                DestinationPath: guestDestinationPath,
                ContentBase64: base64,
                IsFinalChunk: isFinal,
                FileOffset: offset,
                GrantUserAccess: grantUserAccess,
                LastWriteTimeUtcTicks: lastWriteTimeUtcTicks,
                SkipFlush: !isFinal,
                SkipAclUpdate: !grantUserAccess,
                RejectReparsePoints: true,
                FailIfExists: offset == 0 && failIfExists,
                ExcludedGuestPrefixes: excludedGuestPrefixes);

            using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

            GuestControlResponse? response;
            try
            {
                await IpcFraming.SendAsync(
                    controlStream,
                    chunkReq,
                    SandvisorIpcJsonContext.Default.GuestControlRequest,
                    chunkTimeoutCts.Token).ConfigureAwait(false);

                response = await ReceiveGuestResponseAsync(
                    controlStream,
                    chunkTimeoutCts.Token,
                    GuestControlCommands.ReceiveFile).ConfigureAwait(false);
            }
            catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
            {
                throw new TimeoutException(
                    $"Timed out writing '{guestDestinationPath}' to GuestAgent.",
                    ex);
            }

            if (response is null)
            {
                throw new IOException($"GuestAgent closed control channel while writing '{guestDestinationPath}'.");
            }

            if (!response.Success)
            {
                throw new GuestControlErrorException(
                    response.ErrorCode,
                    response.ErrorMessage ?? $"GuestAgent failed to write '{guestDestinationPath}'.");
            }

            if (!string.IsNullOrWhiteSpace(response.ResolvedGuestPath)
                && !string.Equals(
                    Path.TrimEndingDirectorySeparator(response.ResolvedGuestPath.Trim()),
                    Path.TrimEndingDirectorySeparator(guestDestinationPath.Trim()),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException(
                    $"GuestAgent reported an unexpected written path '{response.ResolvedGuestPath}' for destination '{guestDestinationPath}'.");
            }

            offset += read;
            if (isFinal)
            {
                break;
            }
        }

        string hashHex = Convert.ToHexStringLower(sha256.GetHashAndReset());
        return (resolvedPath, offset, hashHex);
    }

    public async Task<(long BytesRead, string Sha256Hex)> ReadGuestFileOverStreamWithGuardsAsync(
        Stream controlStream,
        string guestFilePath,
        Stream destinationStream,
        long maxBytes,
        IReadOnlyList<string>? excludedGuestPrefixes,
        Action? onPeriodicFreeSpaceCheck = null,
        TimeSpan? overallTimeout = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(controlStream);
        ArgumentException.ThrowIfNullOrWhiteSpace(guestFilePath);
        ArgumentNullException.ThrowIfNull(destinationStream);
        ArgumentOutOfRangeException.ThrowIfNegative(maxBytes);

        TimeSpan effectiveOverallTimeout = overallTimeout ?? s_defaultGuardedReadOverallTimeout;
        using var overallCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        overallCts.CancelAfter(effectiveOverallTimeout);

        long offset = 0;
        long nextFreeSpaceCheckAt = FreeSpaceCheckIntervalBytes;
        using var sha256 = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);

        try
        {
            while (true)
            {
                overallCts.Token.ThrowIfCancellationRequested();

                int requestedChunk = (int)Math.Min(FileTransferChunkBytes, Math.Max(1L, maxBytes - offset + 1));
                var chunkReq = new GuestControlRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: GuestControlCommands.ReadFile,
                    FilePath: guestFilePath,
                    FileOffset: offset,
                    MaxChunkBytes: Math.Min(FileTransferChunkBytes, requestedChunk),
                    RejectReparsePoints: true,
                    ExcludedGuestPrefixes: excludedGuestPrefixes);

                using var chunkTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(overallCts.Token);
                chunkTimeoutCts.CancelAfter(s_defaultRequestTimeout);

                await IpcFraming.SendAsync(
                    controlStream,
                    chunkReq,
                    SandvisorIpcJsonContext.Default.GuestControlRequest,
                    chunkTimeoutCts.Token).ConfigureAwait(false);

                GuestControlResponse? response = await ReceiveGuestResponseAsync(
                    controlStream,
                    chunkTimeoutCts.Token,
                    GuestControlCommands.ReadFile).ConfigureAwait(false);

                if (response is null)
                {
                    throw new IOException($"GuestAgent closed control channel while reading '{guestFilePath}'.");
                }

                if (!response.Success)
                {
                    throw new GuestControlErrorException(
                        response.ErrorCode,
                        response.ErrorMessage ?? $"GuestAgent failed to read '{guestFilePath}'.");
                }

                byte[] chunk = DecodeValidatedReadChunk(response.ContentBase64, guestFilePath);
                if (chunk.Length > 0)
                {
                    if (offset + chunk.Length > maxBytes)
                    {
                        throw new GuestControlErrorException(
                            IpcErrorCodes.PreconditionFailed,
                            $"Transfer size exceeded maximum allowed limit ({maxBytes} bytes).");
                    }

                    if (onPeriodicFreeSpaceCheck is not null && offset + chunk.Length >= nextFreeSpaceCheckAt)
                    {
                        onPeriodicFreeSpaceCheck();
                        nextFreeSpaceCheckAt = offset + chunk.Length + FreeSpaceCheckIntervalBytes;
                    }

                    sha256.AppendData(chunk);
                    await destinationStream.WriteAsync(chunk, overallCts.Token).ConfigureAwait(false);
                    offset += chunk.Length;
                }

                if (response.IsEndOfFile == true
                    || chunk.Length == 0
                    || (response.TotalFileBytes.HasValue && offset >= response.TotalFileBytes.Value))
                {
                    break;
                }
            }

            await destinationStream.FlushAsync(overallCts.Token).ConfigureAwait(false);
            string hashHex = Convert.ToHexStringLower(sha256.GetHashAndReset());
            return (offset, hashHex);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException(
                $"Reading guest file '{guestFilePath}' timed out after {effectiveOverallTimeout.TotalSeconds:F1}s.",
                ex);
        }
    }

    [LoggerMessage(
        EventId = 2119,
        Level = LogLevel.Debug,
        Message = "Sent file to VM {VmGuid} at '{GuestDestinationPath}' ({TotalBytes} bytes) in {ElapsedMs:F0} ms.")]
    private static partial void LogSendFileCompleted(
        ILogger logger,
        Guid vmGuid,
        string guestDestinationPath,
        long totalBytes,
        double elapsedMs);

    [LoggerMessage(
        EventId = 2120,
        Level = LogLevel.Warning,
        Message = "Failed to send file to VM {VmGuid} at '{GuestDestinationPath}' ({TotalBytes} bytes).")]
    private static partial void LogSendFileFailed(
        ILogger logger,
        Guid vmGuid,
        string guestDestinationPath,
        long totalBytes,
        Exception exception);

    [LoggerMessage(
        EventId = 2121,
        Level = LogLevel.Debug,
        Message = "Read file from VM {VmGuid} at '{GuestFilePath}' ({TotalBytes} bytes) in {ElapsedMs:F0} ms.")]
    private static partial void LogReadFileCompleted(
        ILogger logger,
        Guid vmGuid,
        string guestFilePath,
        long totalBytes,
        double elapsedMs);

    [LoggerMessage(
        EventId = 2122,
        Level = LogLevel.Warning,
        Message = "Failed to read file from VM {VmGuid} at '{GuestFilePath}'.")]
    private static partial void LogReadFileFailed(
        ILogger logger,
        Guid vmGuid,
        string guestFilePath,
        Exception exception);
}
