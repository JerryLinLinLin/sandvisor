using System.Security;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Handles guest-side file transfer, directory staging, partial-transfer cleanup, SHA-256 verification,
/// path inspection, volume free-space queries, and ACL/temp-dump deletion validation.
/// </summary>
internal sealed class GuestFileTransferHandler
{
    private const int MaxReadFileChunkBytes = 1024 * 1024;
    private static readonly SecurityIdentifier s_builtinUsersSid = new(
        WellKnownSidType.BuiltinUsersSid,
        domainSid: null);

    private readonly GuestPathInspector _pathInspector;
    private readonly Func<bool> _isGuestServiceRuntime;
    private readonly Func<string?> _resolveGuestUserProfilePath;
    private readonly Func<string, string, GuestControlResponse?> _tryCreateProfileInitFailure;

    public GuestFileTransferHandler(
        GuestPathInspector pathInspector,
        Func<bool> isGuestServiceRuntime,
        Func<string?> resolveGuestUserProfilePath,
        Func<string, string, GuestControlResponse?> tryCreateProfileInitFailure)
    {
        ArgumentNullException.ThrowIfNull(pathInspector);
        ArgumentNullException.ThrowIfNull(isGuestServiceRuntime);
        ArgumentNullException.ThrowIfNull(resolveGuestUserProfilePath);
        ArgumentNullException.ThrowIfNull(tryCreateProfileInitFailure);

        _pathInspector = pathInspector;
        _isGuestServiceRuntime = isGuestServiceRuntime;
        _resolveGuestUserProfilePath = resolveGuestUserProfilePath;
        _tryCreateProfileInitFailure = tryCreateProfileInitFailure;
    }

    internal static bool IsAllowedTempDumpDeletionPath(string fullPath)
    {
        if (string.IsNullOrWhiteSpace(fullPath))
        {
            return false;
        }

        string normalizedPath;
        try
        {
            normalizedPath = Path.GetFullPath(fullPath);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
        catch (PathTooLongException)
        {
            return false;
        }

        if (!normalizedPath.EndsWith(".dmp", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Reject NTFS Alternate Data Streams (e.g., "file.txt:stream.dmp").
        if (normalizedPath.IndexOf(':', 2) >= 0)
        {
            return false;
        }

        if (IsPathWithinDirectory(normalizedPath, Path.GetTempPath()))
        {
            return true;
        }

        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string windowsTempDir = string.IsNullOrWhiteSpace(windowsDir)
            ? @"C:\Windows\Temp"
            : Path.Combine(windowsDir, "Temp");

        return IsPathWithinDirectory(normalizedPath, windowsTempDir);
    }

    public async Task<GuestControlResponse> HandleReceiveFileAsync(
        GuestControlRequest request,
        Dictionary<string, FileStream>? openReceiveStreams,
        Dictionary<string, SafeGuestWriteFileSession>? openHardenedReceiveSessions,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.DestinationPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "DestinationPath is required for ReceiveFile.");
        }

        if (request.FileOffset < 0)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "FileOffset cannot be negative.");
        }

        string destinationPath = Path.GetFullPath(request.DestinationPath.Trim().Trim('"'));
        if (_tryCreateProfileInitFailure(request.RequestId, destinationPath) is GuestControlResponse profileError)
        {
            return profileError;
        }

        bool useHardenedWrite = request.RejectReparsePoints || request.FailIfExists;
        if (useHardenedWrite
            && !_pathInspector.TryValidateAndResolvePath(
                request.DestinationPath,
                _resolveGuestUserProfilePath(),
                request.ExcludedGuestPrefixes,
                out destinationPath,
                out string? pathErrCode,
                out string? pathErrMsg))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: pathErrMsg ?? "Invalid sandbox destination path.",
                ErrorCode: pathErrCode ?? IpcErrorCodes.InvalidArgument);
        }

        byte[] payload = string.IsNullOrEmpty(request.ContentBase64)
            ? []
            : Convert.FromBase64String(request.ContentBase64);
        string? launchDigest = null;
        long? launchLength = null;
        DateTimeOffset? launchCompletedUtc = null;

        try
        {
            if (useHardenedWrite)
            {
                if (openHardenedReceiveSessions is not null)
                {
                    string streamKey = destinationPath;
                    SafeGuestWriteFileSession? writeSession = null;
                    if (openHardenedReceiveSessions.TryGetValue(streamKey, out SafeGuestWriteFileSession? existingSession))
                    {
                        if (request.FileOffset == 0)
                        {
                            openHardenedReceiveSessions.Remove(streamKey);
                            await existingSession.DisposeAsync().ConfigureAwait(false);
                        }
                        else
                        {
                            writeSession = existingSession;
                        }
                    }

                    if (writeSession is null)
                    {
                        writeSession = _pathInspector.OpenFileForWriteSessionNoReparse(
                            destinationPath,
                            request.FailIfExists,
                            request.GrantUserAccess && !request.SkipAclUpdate,
                            request.ExcludedGuestPrefixes);
                        openHardenedReceiveSessions[streamKey] = writeSession;
                    }

                    destinationPath = writeSession.FinalDestinationPath;

                    try
                    {
                        if (writeSession.Stream.Position != request.FileOffset)
                        {
                            writeSession.Stream.Seek(request.FileOffset, SeekOrigin.Begin);
                        }

                        if (payload.Length > 0)
                        {
                            await writeSession.Stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                        }

                        if (request.IsFinalChunk)
                        {
                            openHardenedReceiveSessions.Remove(streamKey);
                            await writeSession.CommitAsync(
                                request.SkipFlush,
                                request.LastWriteTimeUtcTicks,
                                cancellationToken).ConfigureAwait(false);
                        }
                    }
                    catch
                    {
                        openHardenedReceiveSessions.Remove(streamKey);
                        await writeSession.DisposeAsync().ConfigureAwait(false);
                        throw;
                    }
                }
                else
                {
                    await using SafeGuestWriteFileSession writeSession = _pathInspector.OpenFileForWriteSessionNoReparse(
                        destinationPath,
                        request.FailIfExists,
                        request.GrantUserAccess && !request.SkipAclUpdate,
                        request.ExcludedGuestPrefixes);
                    destinationPath = writeSession.FinalDestinationPath;
                    if (request.FileOffset > 0)
                    {
                        writeSession.Stream.Seek(request.FileOffset, SeekOrigin.Begin);
                    }

                    if (payload.Length > 0)
                    {
                        await writeSession.Stream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                    }

                    await writeSession.CommitAsync(
                        request.SkipFlush,
                        request.LastWriteTimeUtcTicks,
                        cancellationToken).ConfigureAwait(false);
                }
            }
            else if (openReceiveStreams is not null)
            {
                string streamKey = destinationPath;
                FileStream? fileStream = null;
                if (openReceiveStreams.TryGetValue(streamKey, out FileStream? existingStream))
                {
                    if (request.FileOffset == 0)
                    {
                        openReceiveStreams.Remove(streamKey);
                        await existingStream.DisposeAsync().ConfigureAwait(false);
                    }
                    else
                    {
                        fileStream = existingStream;
                    }
                }

                if (fileStream is null)
                {
                    string? parentDir = Path.GetDirectoryName(destinationPath);
                    if (!string.IsNullOrEmpty(parentDir))
                    {
                        EnsureParentDirectory(parentDir, request.GrantUserAccess && !request.SkipAclUpdate);
                    }

                    fileStream = GuestLaunchWriteStream.Open(destinationPath, request);

                    openReceiveStreams[streamKey] = fileStream;
                }

                try
                {
                    if (fileStream.Position != request.FileOffset)
                    {
                        fileStream.Seek(request.FileOffset, SeekOrigin.Begin);
                    }

                    if (payload.Length > 0)
                    {
                        await fileStream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                    }

                    GuestLaunchWriteStream? launch = fileStream as GuestLaunchWriteStream;
                    launch?.RecordChunk(request, payload);
                    if (request.IsFinalChunk)
                    {
                        await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                        if (!request.SkipFlush)
                        {
                            fileStream.Flush(flushToDisk: true);
                        }

                        if (launch is not null && launch.Complete() is { } digest)
                        {
                            // Same clock as the guest kernel events. The exclusive handle
                            // still prevents readers or writers from racing this boundary.
                            launchDigest = digest;
                            launchLength = launch.Position;
                            launchCompletedUtc = DateTimeOffset.UtcNow;
                        }

                        openReceiveStreams.Remove(streamKey);
                        await fileStream.DisposeAsync().ConfigureAwait(false);
                        if (request.GrantUserAccess && !request.SkipAclUpdate)
                        {
                            TryGrantInteractiveUsersFileAccess(destinationPath);
                        }

                        if (request.LastWriteTimeUtcTicks is long ticks && ticks > 0)
                        {
                            TrySetLastWriteTimeUtcBestEffort(destinationPath, ticks);
                        }
                    }
                }
                catch
                {
                    openReceiveStreams.Remove(streamKey);
                    await fileStream.DisposeAsync().ConfigureAwait(false);
                    throw;
                }
            }
            else
            {
                string? parentDir = Path.GetDirectoryName(destinationPath);
                if (!string.IsNullOrEmpty(parentDir))
                {
                    EnsureParentDirectory(parentDir, request.GrantUserAccess && !request.SkipAclUpdate);
                }

                FileMode fileMode = request.FileOffset == 0 ? FileMode.Create : FileMode.OpenOrCreate;
                await using (var fileStream = new FileStream(
                    destinationPath,
                    fileMode,
                    FileAccess.Write,
                    FileShare.Read,
                    bufferSize: 65536,
                    FileOptions.Asynchronous))
                {
                    if (request.FileOffset > 0)
                    {
                        fileStream.Seek(request.FileOffset, SeekOrigin.Begin);
                    }

                    if (payload.Length > 0)
                    {
                        await fileStream.WriteAsync(payload, cancellationToken).ConfigureAwait(false);
                    }

                    await fileStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                    if (request.IsFinalChunk && !request.SkipFlush)
                    {
                        fileStream.Flush(flushToDisk: true);
                    }
                }

                if (request.IsFinalChunk)
                {
                    if (request.GrantUserAccess && !request.SkipAclUpdate)
                    {
                        TryGrantInteractiveUsersFileAccess(destinationPath);
                    }

                    if (request.LastWriteTimeUtcTicks is long ticks && ticks > 0)
                    {
                        TrySetLastWriteTimeUtcBestEffort(destinationPath, ticks);
                    }
                }
            }
        }
        catch (GuestPathConflictException ex)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.Conflict);
        }
        catch (UnauthorizedAccessException ex) when (useHardenedWrite)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        // Inspect only an entire single-chunk copy, after the write succeeded. Never
        // reopen the destination, which a guest program may already have replaced.
        LaunchContainerEvidence? container = null;
        if (launchDigest is not null && request.InspectLaunchContainer == true
            && request.IsFinalChunk && request.FileOffset == 0
            && payload.Length <= LaunchContainerEvidence.MaxInputBytes)
        {
            cancellationToken.ThrowIfCancellationRequested();
            container = GuestLaunchContainerInspector.Inspect(payload);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: destinationPath,
            TotalFileBytes: launchLength,
            FileSha256: launchDigest,
            LaunchContainer: container,
            LaunchCompletedUtc: launchCompletedUtc);
    }

    public GuestControlResponse HandlePrepareDirectoryCopy(GuestControlRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.DestinationPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "DestinationPath is required for PrepareDirectoryCopy.");
        }

        string rootPath = Path.GetFullPath(request.DestinationPath.Trim().Trim('"'));
        if (_tryCreateProfileInitFailure(request.RequestId, rootPath) is GuestControlResponse profileError)
        {
            return profileError;
        }

        if (request.RejectReparsePoints)
        {
            try
            {
                rootPath = _pathInspector.EnsureDirectoryChainNoReparse(
                    rootPath,
                    request.GrantUserAccess && !request.SkipAclUpdate,
                    request.ExcludedGuestPrefixes,
                    out _);
            }
            catch (GuestPathConflictException ex)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.Conflict);
            }
            catch (UnauthorizedAccessException ex)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }
        }
        else
        {
            EnsureParentDirectory(rootPath, request.GrantUserAccess);
            if (request.GrantUserAccess)
            {
                TryGrantInteractiveUsersDirectoryAccess(rootPath);
            }
        }

        if (request.RelativeDirectories is { Count: > 0 } relDirs)
        {
            for (int i = 0; i < relDirs.Count; i++)
            {
                string rawRel = relDirs[i];
                if (string.IsNullOrWhiteSpace(rawRel))
                {
                    continue;
                }

                string trimmedRel = rawRel.Trim().TrimStart('\\', '/');
                if (trimmedRel.Length == 0 || Path.IsPathRooted(trimmedRel))
                {
                    return new GuestControlResponse(
                        request.RequestId,
                        Success: false,
                        ErrorMessage: $"Relative directory '{rawRel}' is invalid.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                string combined = Path.GetFullPath(Path.Combine(rootPath, trimmedRel));
                if (!IsPathWithinDirectory(combined, rootPath))
                {
                    return new GuestControlResponse(
                        request.RequestId,
                        Success: false,
                        ErrorMessage: $"Relative directory '{rawRel}' escapes destination root.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                if (request.RejectReparsePoints)
                {
                    try
                    {
                        _ = _pathInspector.EnsureDirectoryChainNoReparse(
                            combined,
                            request.GrantUserAccess && !request.SkipAclUpdate,
                            request.ExcludedGuestPrefixes,
                            out _);
                    }
                    catch (GuestPathConflictException ex)
                    {
                        return new GuestControlResponse(
                            request.RequestId,
                            Success: false,
                            ErrorMessage: ex.Message,
                            ErrorCode: IpcErrorCodes.Conflict);
                    }
                    catch (UnauthorizedAccessException ex)
                    {
                        return new GuestControlResponse(
                            request.RequestId,
                            Success: false,
                            ErrorMessage: ex.Message,
                            ErrorCode: IpcErrorCodes.AccessDenied);
                    }
                }
                else
                {
                    Directory.CreateDirectory(combined);
                }
            }
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: rootPath);
    }

    public static GuestControlResponse HandleGetVolumeFreeBytes(GuestControlRequest request)
    {
        string target = string.IsNullOrWhiteSpace(request.DestinationPath)
            ? @"C:\"
            : Path.GetFullPath(request.DestinationPath.Trim().Trim('"'));

        string? root = Path.GetPathRoot(target);
        if (string.IsNullOrWhiteSpace(root))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Could not resolve drive root for '{target}'.");
        }

        var driveInfo = new DriveInfo(root);
        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: root,
            FreeBytes: driveInfo.AvailableFreeSpace);
    }

    public async Task<GuestControlResponse> HandleCleanupPartialPathAsync(
        GuestControlRequest request,
        Dictionary<string, FileStream>? openReceiveStreams,
        Dictionary<string, SafeGuestWriteFileSession>? openHardenedReceiveSessions)
    {
        if (string.IsNullOrWhiteSpace(request.DestinationPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "DestinationPath is required for CleanupPartialPath.");
        }

        string rawTrimmed = request.DestinationPath.Trim().Trim('"');
        if (rawTrimmed.StartsWith(@"\\", StringComparison.Ordinal)
            || rawTrimmed.Length < 3
            || !char.IsAsciiLetter(rawTrimmed[0])
            || rawTrimmed[1] != ':'
            || (rawTrimmed[2] != '\\' && rawTrimmed[2] != '/'))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Path '{rawTrimmed}' is not a valid local path for partial copy cleanup.");
        }

        string targetPath = Path.GetFullPath(rawTrimmed).TrimEnd('\\');
        if (!IsSafeCleanupTarget(targetPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Path '{targetPath}' is not eligible for partial copy cleanup.");
        }

        if (openReceiveStreams is not null && openReceiveStreams.Count > 0)
        {
            List<string>? toClose = null;
            foreach (string openPath in openReceiveStreams.Keys)
            {
                if (string.Equals(openPath, targetPath, StringComparison.OrdinalIgnoreCase)
                    || IsPathWithinDirectory(openPath, targetPath))
                {
                    toClose ??= [];
                    toClose.Add(openPath);
                }
            }

            if (toClose is not null)
            {
                for (int i = 0; i < toClose.Count; i++)
                {
                    string key = toClose[i];
                    if (openReceiveStreams.Remove(key, out FileStream? stream))
                    {
                        await stream.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }
        }

        if (openHardenedReceiveSessions is not null && openHardenedReceiveSessions.Count > 0)
        {
            List<string>? hardenedToClose = null;
            foreach (KeyValuePair<string, SafeGuestWriteFileSession> pair in openHardenedReceiveSessions)
            {
                string destPath = pair.Value.FinalDestinationPath;
                if (string.Equals(pair.Key, targetPath, StringComparison.OrdinalIgnoreCase)
                    || IsPathWithinDirectory(pair.Key, targetPath)
                    || string.Equals(destPath, targetPath, StringComparison.OrdinalIgnoreCase)
                    || IsPathWithinDirectory(destPath, targetPath))
                {
                    hardenedToClose ??= [];
                    hardenedToClose.Add(pair.Key);
                }
            }

            if (hardenedToClose is not null)
            {
                for (int i = 0; i < hardenedToClose.Count; i++)
                {
                    string key = hardenedToClose[i];
                    if (openHardenedReceiveSessions.Remove(key, out SafeGuestWriteFileSession? session))
                    {
                        await session.DisposeAsync().ConfigureAwait(false);
                    }
                }
            }
        }

        if (!Directory.Exists(targetPath) && !File.Exists(targetPath))
        {
            return new GuestControlResponse(
                RequestId: request.RequestId,
                Success: true,
                ResolvedGuestPath: targetPath);
        }

        // Open with FILE_FLAG_OPEN_REPARSE_POINT and resolve canonical final path to defeat both
        // leaf reparse points and ancestor NTFS junctions redirecting deletion outside guest drop roots.
        if (!SafeHostFileAccess.TryInspectLocalPathNoReparse(
                targetPath,
                out bool targetExists,
                out bool isDirectoryTarget,
                out bool isReparsePoint,
                out string? canonicalTargetPath,
                out int win32Err))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Could not inspect '{targetPath}' for cleanup (Win32 error {win32Err}).");
        }

        if (!targetExists)
        {
            return new GuestControlResponse(
                RequestId: request.RequestId,
                Success: true,
                ResolvedGuestPath: targetPath);
        }

        if (isReparsePoint)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Refusing to delete reparse point '{targetPath}'.");
        }

        if (string.IsNullOrWhiteSpace(canonicalTargetPath) || !IsSafeCleanupTarget(canonicalTargetPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: $"Canonical path '{canonicalTargetPath}' is outside allowed partial copy cleanup roots.");
        }

        if (isDirectoryTarget)
        {
            Directory.Delete(canonicalTargetPath, recursive: true);
        }
        else
        {
            File.Delete(canonicalTargetPath);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: canonicalTargetPath);
    }

    private static bool IsSafeCleanupTarget(string normalizedPath)
    {
        if (string.IsNullOrWhiteSpace(normalizedPath)
            || normalizedPath.StartsWith(@"\\", StringComparison.Ordinal)
            || normalizedPath.Length < 4
            || !char.IsAsciiLetter(normalizedPath[0])
            || normalizedPath[1] != ':'
            || normalizedPath[2] != '\\'
            || normalizedPath.IndexOf(':', 2) >= 0)
        {
            return false;
        }

        string trimmed = normalizedPath.TrimEnd('\\');

        // Strict allowlist of Sandvisor guest drop & temporary roots (never deleting the roots themselves):
        // 1. C:\Shared\<child...>
        if (IsStrictDescendantOf(trimmed, SandvisorConstants.DefaultGuestSharesRoot))
        {
            return true;
        }

        // 2. %SystemRoot%\Temp\<child...>
        string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (!string.IsNullOrEmpty(windowsDir)
            && IsStrictDescendantOf(trimmed, Path.Combine(windowsDir, "Temp")))
        {
            return true;
        }

        // 3. Process temp directory (%TEMP%\<child...>)
        string processTemp = Path.GetFullPath(Path.GetTempPath()).TrimEnd('\\');
        if (!string.IsNullOrEmpty(processTemp) && IsStrictDescendantOf(trimmed, processTemp))
        {
            return true;
        }

        // 4. <SystemDrive>\Users\<user>\{Desktop,Downloads,SandvisorDrop}\<child...>
        string? systemRoot = !string.IsNullOrEmpty(windowsDir) ? Path.GetPathRoot(windowsDir) : @"C:\";
        if (!string.IsNullOrEmpty(systemRoot)
            && trimmed.StartsWith(systemRoot, StringComparison.OrdinalIgnoreCase))
        {
            string relative = trimmed[systemRoot.Length..];
            string[] segments = relative.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            if (segments.Length >= 4
                && string.Equals(segments[0], "Users", StringComparison.OrdinalIgnoreCase)
                && (string.Equals(segments[2], "Desktop", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(segments[2], "Downloads", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(segments[2], "SandvisorDrop", StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsStrictDescendantOf(string candidateTrimmed, string allowedRoot)
    {
        if (string.IsNullOrWhiteSpace(allowedRoot))
        {
            return false;
        }

        string rootTrimmed = Path.GetFullPath(allowedRoot).TrimEnd('\\');
        return candidateTrimmed.Length > rootTrimmed.Length + 1
            && candidateTrimmed.StartsWith(rootTrimmed, StringComparison.OrdinalIgnoreCase)
            && candidateTrimmed[rootTrimmed.Length] == '\\';
    }

    private static void TrySetLastWriteTimeUtcBestEffort(string filePath, long utcTicks)
    {
        try
        {
            File.SetLastWriteTimeUtc(filePath, new DateTime(utcTicks, DateTimeKind.Utc));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentOutOfRangeException)
        {
            // Best-effort timestamp alignment for copied-in baseline matching.
        }
    }

    private static void EnsureParentDirectory(string parentDir, bool grantUserAccess)
    {
        if (Directory.Exists(parentDir))
        {
            return;
        }

        if (!grantUserAccess)
        {
            Directory.CreateDirectory(parentDir);
            return;
        }

        EnsureParentDirectoryWithUserAccess(parentDir);
    }

    private static void EnsureParentDirectoryWithUserAccess(string parentDir)
    {
        if (Directory.Exists(parentDir))
        {
            return;
        }

        var directoriesToCreate = new Stack<string>();
        string? cursor = parentDir;
        while (!string.IsNullOrEmpty(cursor) && !Directory.Exists(cursor))
        {
            directoriesToCreate.Push(cursor);
            string? next = Path.GetDirectoryName(cursor);
            if (string.Equals(next, cursor, StringComparison.OrdinalIgnoreCase))
            {
                break;
            }

            cursor = next;
        }

        while (directoriesToCreate.Count > 0)
        {
            string segment = directoriesToCreate.Pop();
            Directory.CreateDirectory(segment);
            TryGrantInteractiveUsersDirectoryAccess(segment);
        }
    }

    private static void TryGrantInteractiveUsersDirectoryAccess(string directoryPath)
    {
        try
        {
            var directoryInfo = new DirectoryInfo(directoryPath);
            DirectorySecurity security = directoryInfo.GetAccessControl();
            security.AddAccessRule(
                new FileSystemAccessRule(
                    s_builtinUsersSid,
                    FileSystemRights.Modify,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None,
                    AccessControlType.Allow));
            directoryInfo.SetAccessControl(security);
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort ACL sync for newly created drop directories.
        }
        catch (IOException)
        {
            // Best-effort ACL sync for newly created drop directories.
        }
        catch (IdentityNotMappedException)
        {
            // Best-effort ACL sync for newly created drop directories.
        }
        catch (PlatformNotSupportedException)
        {
            // Best-effort ACL sync for newly created drop directories.
        }
    }

    private static void TryGrantInteractiveUsersFileAccess(string filePath)
    {
        try
        {
            var fileInfo = new FileInfo(filePath);
            FileSecurity security = fileInfo.GetAccessControl();
            security.AddAccessRule(
                new FileSystemAccessRule(
                    s_builtinUsersSid,
                    FileSystemRights.Modify,
                    AccessControlType.Allow));
            fileInfo.SetAccessControl(security);
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort ACL sync for received files.
        }
        catch (IOException)
        {
            // Best-effort ACL sync for received files.
        }
        catch (IdentityNotMappedException)
        {
            // Best-effort ACL sync for received files.
        }
        catch (PlatformNotSupportedException)
        {
            // Best-effort ACL sync for received files.
        }
    }

    public GuestControlResponse HandleInspectPath(GuestControlRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.FilePath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "FilePath is required for InspectPath.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        string? defaultBase = _resolveGuestUserProfilePath();
        if (string.IsNullOrWhiteSpace(defaultBase) && !_isGuestServiceRuntime())
        {
            defaultBase = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        }

        try
        {
            GuestPathInspectResult result = _pathInspector.InspectPath(
                request.FilePath,
                defaultBase,
                request.EnumerateChildren,
                request.MaxInspectDepth,
                request.MaxInspectEntries,
                request.ExcludedGuestPrefixes);

            return new GuestControlResponse(
                RequestId: request.RequestId,
                Success: true,
                ResolvedGuestPath: result.ResolvedPath,
                PathInspect: result);
        }
        catch (UnauthorizedAccessException ex)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.AccessDenied);
        }
        catch (ArgumentException ex)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: ex.Message,
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }
    }

    public async Task<GuestControlResponse> HandleReadFileAsync(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.FilePath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "FilePath is required for ReadFile.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (request.FileOffset < 0)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "FileOffset cannot be negative.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        int requestedChunk = request.MaxChunkBytes is > 0 ? request.MaxChunkBytes.Value : MaxReadFileChunkBytes;
        int chunkSize = Math.Min(requestedChunk, MaxReadFileChunkBytes);

        string resolvedPath;
        long totalFileBytes;
        string contentBase64;
        bool isEndOfFile;

        if (request.RejectReparsePoints)
        {
            try
            {
                (Microsoft.Win32.SafeHandles.SafeFileHandle readHandle, string canonicalPath, long fileLen) =
                    _pathInspector.OpenFileForReadNoReparse(request.FilePath, request.ExcludedGuestPrefixes);
                resolvedPath = canonicalPath;

                await using var fileStream = new FileStream(
                    readHandle,
                    FileAccess.Read,
                    bufferSize: Math.Min(chunkSize, 65536),
                    isAsync: true);

                totalFileBytes = fileLen;
                if (request.FileOffset >= totalFileBytes)
                {
                    contentBase64 = string.Empty;
                    isEndOfFile = true;
                }
                else
                {
                    fileStream.Seek(request.FileOffset, SeekOrigin.Begin);
                    int bytesToRead = (int)Math.Min(chunkSize, totalFileBytes - request.FileOffset);
                    byte[] buffer = new byte[bytesToRead];

                    int totalRead = 0;
                    bool reachedStreamEnd = false;
                    while (totalRead < bytesToRead)
                    {
                        int read = await fileStream.ReadAsync(
                            buffer.AsMemory(totalRead, bytesToRead - totalRead),
                            cancellationToken).ConfigureAwait(false);
                        if (read == 0)
                        {
                            reachedStreamEnd = true;
                            break;
                        }

                        totalRead += read;
                    }

                    contentBase64 = totalRead > 0 ? Convert.ToBase64String(buffer, 0, totalRead) : string.Empty;
                    isEndOfFile = reachedStreamEnd || request.FileOffset + totalRead >= totalFileBytes;
                }
            }
            catch (FileNotFoundException ex)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.NotFound);
            }
            catch (DirectoryNotFoundException ex)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.NotFound);
            }
            catch (UnauthorizedAccessException ex)
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: ex.Message,
                    ErrorCode: IpcErrorCodes.AccessDenied);
            }
        }
        else
        {
            resolvedPath = Path.GetFullPath(request.FilePath.Trim().Trim('"'));
            if (!File.Exists(resolvedPath))
            {
                return new GuestControlResponse(
                    request.RequestId,
                    Success: false,
                    ErrorMessage: $"File not found: '{resolvedPath}'.",
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            await using var fileStream = new FileStream(
                resolvedPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: Math.Min(chunkSize, 65536),
                FileOptions.Asynchronous);

            totalFileBytes = fileStream.Length;
            if (request.FileOffset >= totalFileBytes)
            {
                contentBase64 = string.Empty;
                isEndOfFile = true;
            }
            else
            {
                fileStream.Seek(request.FileOffset, SeekOrigin.Begin);
                int bytesToRead = (int)Math.Min(chunkSize, totalFileBytes - request.FileOffset);
                byte[] buffer = new byte[bytesToRead];

                int totalRead = 0;
                bool reachedStreamEnd = false;
                while (totalRead < bytesToRead)
                {
                    int read = await fileStream.ReadAsync(
                        buffer.AsMemory(totalRead, bytesToRead - totalRead),
                        cancellationToken).ConfigureAwait(false);
                    if (read == 0)
                    {
                        reachedStreamEnd = true;
                        break;
                    }

                    totalRead += read;
                }

                contentBase64 = totalRead > 0 ? Convert.ToBase64String(buffer, 0, totalRead) : string.Empty;
                isEndOfFile = reachedStreamEnd || request.FileOffset + totalRead >= totalFileBytes;
            }
        }

        if (isEndOfFile && request.DeleteAfterRead && IsAllowedTempDumpDeletionPath(resolvedPath))
        {
            TryDeleteFileBestEffort(resolvedPath);
        }

        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: resolvedPath,
            ContentBase64: contentBase64,
            TotalFileBytes: totalFileBytes,
            IsEndOfFile: isEndOfFile);
    }

    internal static bool IsPathWithinDirectory(string normalizedFilePath, string directoryPath)
    {
        if (string.IsNullOrWhiteSpace(directoryPath))
        {
            return false;
        }

        string normalizedDir = Path.GetFullPath(directoryPath);
        if (!normalizedDir.EndsWith(Path.DirectorySeparatorChar)
            && !normalizedDir.EndsWith(Path.AltDirectorySeparatorChar))
        {
            normalizedDir += Path.DirectorySeparatorChar;
        }

        return normalizedFilePath.StartsWith(normalizedDir, StringComparison.OrdinalIgnoreCase)
            && normalizedFilePath.Length > normalizedDir.Length;
    }

    public static async Task<GuestControlResponse> HandleCheckFileSha256Async(
        GuestControlRequest request,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(request.DestinationPath))
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "DestinationPath is required for CheckFileSha256.");
        }

        string resolvedPath = Path.GetFullPath(request.DestinationPath.Trim().Trim('"'));
        if (resolvedPath.IndexOf(':', 2) >= 0)
        {
            return new GuestControlResponse(
                request.RequestId,
                Success: false,
                ErrorMessage: "Alternate data streams are not permitted.");
        }

        if (!File.Exists(resolvedPath))
        {
            return new GuestControlResponse(
                RequestId: request.RequestId,
                Success: true,
                ResolvedGuestPath: resolvedPath,
                FileSha256: null,
                FileExists: false);
        }

        string sha256 = await ComputeFileSha256HexAsync(resolvedPath, cancellationToken).ConfigureAwait(false);
        return new GuestControlResponse(
            RequestId: request.RequestId,
            Success: true,
            ResolvedGuestPath: resolvedPath,
            FileSha256: sha256,
            FileExists: true);
    }

    internal static async Task<string> ComputeFileSha256HexAsync(string filePath, CancellationToken cancellationToken)
    {
        await using var stream = new FileStream(
            filePath,
            FileMode.Open,
            FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 65536,
            FileOptions.Asynchronous | FileOptions.SequentialScan);

        byte[] hash = await SHA256.HashDataAsync(stream, cancellationToken).ConfigureAwait(false);
        return Convert.ToHexStringLower(hash);
    }

    internal static void TryDeleteFileBestEffort(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !File.Exists(filePath))
        {
            return;
        }

        try
        {
            File.Delete(filePath);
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
}
