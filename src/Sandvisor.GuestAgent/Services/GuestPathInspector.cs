using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Services;

internal sealed class GuestPathConflictException : IOException
{
    public GuestPathConflictException(string path, string message)
        : base(message)
    {
        Path = path;
    }

    public string Path { get; }
}

internal sealed class SafeGuestWriteFileSession : IAsyncDisposable
{
    private readonly GuestPathInspector _inspector;
    private readonly SafeFileHandle _tempHandle;
    private readonly FileStream _stream;
    private readonly bool _failIfExists;
    private readonly bool _grantUserAccess;
    private readonly IReadOnlyList<string>? _hostExcludedPrefixes;
    private bool _committed;
    private bool _disposed;

    internal SafeGuestWriteFileSession(
        GuestPathInspector inspector,
        SafeFileHandle tempHandle,
        FileStream stream,
        string finalDestinationPath,
        bool failIfExists,
        bool grantUserAccess,
        IReadOnlyList<string>? hostExcludedPrefixes)
    {
        _inspector = inspector;
        _tempHandle = tempHandle;
        _stream = stream;
        FinalDestinationPath = finalDestinationPath;
        _failIfExists = failIfExists;
        _grantUserAccess = grantUserAccess;
        _hostExcludedPrefixes = hostExcludedPrefixes;
    }

    public FileStream Stream => _stream;

    public string FinalDestinationPath { get; }

    public async Task CommitAsync(bool skipFlush, long? lastWriteTimeUtcTicks, CancellationToken cancellationToken)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_committed)
        {
            return;
        }

        await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        if (!skipFlush)
        {
            _stream.Flush(flushToDisk: true);
        }

        // Apply ACL and timestamp directly onto the pinned temp handle BEFORE atomic rename commit
        // so GuestAgent (LocalSystem) never performs post-commit path-based file operations.
        if (_grantUserAccess)
        {
            GuestPathInspector.TryGrantUsersFileModifyByHandleBestEffort(_tempHandle);
        }

        if (lastWriteTimeUtcTicks is long ticks && ticks > 0)
        {
            try
            {
                File.SetLastWriteTimeUtc(_tempHandle, new DateTime(ticks, DateTimeKind.Utc));
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentOutOfRangeException)
            {
            }
        }

        _inspector.CommitTempGuestWriteFile(_tempHandle, FinalDestinationPath, _failIfExists, _hostExcludedPrefixes);
        _committed = true;

        await _stream.DisposeAsync().ConfigureAwait(false);
        _disposed = true;
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        if (!_committed)
        {
            GuestPathInspector.TryMarkHandleDeleteOnClose(_tempHandle);
        }

        await _stream.DisposeAsync().ConfigureAwait(false);
    }
}

internal sealed class GuestPathInspector
{
    private const int DefaultMaxDepth = 64;
    private const int DefaultMaxEntries = 10_000;
    private const int HardMaxEntries = 10_000;

    private static readonly SecurityIdentifier s_builtinUsersSid = new(
        WellKnownSidType.BuiltinUsersSid,
        domainSid: null);

    private readonly string? _agentDirectory;
    private readonly string? _vpnDirectory;
    private readonly Lock _dynamicExcludedLock = new();
    private string[] _dynamicExcludedDirectories = [];

    public GuestPathInspector(
        string? guestAgentExecutablePath = null,
        string? guestVpnExecutablePath = null)
    {
        string? effectiveAgentExe = !string.IsNullOrWhiteSpace(guestAgentExecutablePath)
            ? guestAgentExecutablePath
            : Environment.ProcessPath;
        _agentDirectory = TryGetNormalizedDirectory(effectiveAgentExe, isFilePath: true);
        _vpnDirectory = TryGetNormalizedDirectory(guestVpnExecutablePath, isFilePath: true);
    }

    public void AddExcludedInfrastructureDirectory(string? directoryPath)
    {
        string? normalized = TryGetNormalizedDirectory(directoryPath, isFilePath: false);
        if (string.IsNullOrWhiteSpace(normalized) || normalized.Length <= 3)
        {
            return;
        }

        lock (_dynamicExcludedLock)
        {
            string[] current = _dynamicExcludedDirectories;
            for (int i = 0; i < current.Length; i++)
            {
                if (string.Equals(current[i], normalized, StringComparison.OrdinalIgnoreCase))
                {
                    return;
                }
            }

            string[] updated = new string[current.Length + 1];
            Array.Copy(current, updated, current.Length);
            updated[current.Length] = normalized;
            Volatile.Write(ref _dynamicExcludedDirectories, updated);
        }
    }

    public bool TryValidateAndResolvePath(
        string? rawPath,
        string? defaultBaseDirectory,
        IReadOnlyList<string>? hostExcludedPrefixes,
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
            // Reject drive-relative syntax like "C:foo" to avoid ambiguous process-global working directory resolution.
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = $"Sandbox path '{rawPath}' must include a directory separator after the drive letter (for example, C:\\Users\\admin).";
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

        if (IsExcludedInfrastructurePath(resolvedPath, hostExcludedPrefixes))
        {
            errorCode = IpcErrorCodes.AccessDenied;
            errorMessage = $"Sandbox path '{resolvedPath}' points to a protected sandbox component directory and is not permitted.";
            return false;
        }

        return true;
    }

    public bool IsExcludedInfrastructurePath(
        string normalizedPath,
        IReadOnlyList<string>? hostExcludedPrefixes)
    {
        if (string.IsNullOrWhiteSpace(normalizedPath))
        {
            return false;
        }

        string candidate = TrimNonRootSeparator(normalizedPath);

        if (!string.IsNullOrEmpty(_agentDirectory) && IsSameOrDescendant(candidate, _agentDirectory))
        {
            return true;
        }

        if (!string.IsNullOrEmpty(_vpnDirectory) && IsSameOrDescendant(candidate, _vpnDirectory))
        {
            return true;
        }

        string[] dynamicExcluded = Volatile.Read(ref _dynamicExcludedDirectories);
        for (int i = 0; i < dynamicExcluded.Length; i++)
        {
            if (IsSameOrDescendant(candidate, dynamicExcluded[i]))
            {
                return true;
            }
        }

        if (hostExcludedPrefixes is null || hostExcludedPrefixes.Count == 0)
        {
            return false;
        }

        string candidateVolumeRelative = ToRelativeVolumePath(candidate);
        for (int i = 0; i < hostExcludedPrefixes.Count; i++)
        {
            string rawPrefix = hostExcludedPrefixes[i];
            if (string.IsNullOrWhiteSpace(rawPrefix))
            {
                continue;
            }

            string trimmedPrefix = rawPrefix.Trim().Trim('"').Replace('/', '\\').TrimEnd('\\');
            if (trimmedPrefix.Length == 0)
            {
                continue;
            }

            if (trimmedPrefix.Length >= 3
                && char.IsAsciiLetter(trimmedPrefix[0])
                && trimmedPrefix[1] == ':'
                && trimmedPrefix[2] == '\\')
            {
                if (IsSameOrDescendant(candidate, trimmedPrefix))
                {
                    return true;
                }
            }
            else
            {
                string relPrefix = trimmedPrefix.TrimStart('\\');
                if (relPrefix.Length > 0 && IsSameOrDescendantRelative(candidateVolumeRelative, relPrefix))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public GuestPathInspectResult InspectPath(
        string rawPath,
        string? defaultBaseDirectory,
        bool enumerateChildren,
        int maxDepth,
        int maxEntries,
        IReadOnlyList<string>? hostExcludedPrefixes)
    {
        if (!TryValidateAndResolvePath(
                rawPath,
                defaultBaseDirectory,
                hostExcludedPrefixes,
                out string resolvedPath,
                out _,
                out string? errorMessage))
        {
            throw new UnauthorizedAccessException(errorMessage ?? $"Sandbox path '{rawPath}' is not allowed.");
        }

        int effectiveMaxDepth = Math.Clamp(maxDepth > 0 ? maxDepth : DefaultMaxDepth, 1, DefaultMaxDepth);
        int effectiveMaxEntries = Math.Clamp(maxEntries > 0 ? maxEntries : DefaultMaxEntries, 1, HardMaxEntries);

        using SafeFileHandle handle = OpenNoReparseMetadataHandle(resolvedPath, out int openError);
        if (handle.IsInvalid)
        {
            if (openError is GuestSystemNative.ErrorFileNotFound or GuestSystemNative.ErrorPathNotFound)
            {
                return new GuestPathInspectResult(
                    Exists: false,
                    IsDirectory: false,
                    IsReparsePoint: false,
                    ResolvedPath: resolvedPath);
            }

            throw CreateOpenException(resolvedPath, openError);
        }

        if (!GuestSystemNative.GetFileInformationByHandle(handle, out GuestSystemNative.ByHandleFileInformation info))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(err, $"GetFileInformationByHandle failed for '{resolvedPath}' (Win32 error {err}).");
        }

        bool isDirectory = (info.FileAttributes & GuestSystemNative.FileAttributeDirectory) != 0;
        if (IsForbiddenReparsePoint(handle, resolvedPath))
        {
            return new GuestPathInspectResult(
                Exists: true,
                IsDirectory: isDirectory,
                IsReparsePoint: true,
                ResolvedPath: resolvedPath);
        }

        string canonicalPath = TrimNonRootSeparator(ResolveFinalPathByHandle(handle));
        if (IsExcludedInfrastructurePath(canonicalPath, hostExcludedPrefixes))
        {
            throw new UnauthorizedAccessException(
                $"Sandbox path '{resolvedPath}' resolves to a protected sandbox component location.");
        }

        if (!isDirectory)
        {
            long fileSize = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
            return new GuestPathInspectResult(
                Exists: true,
                IsDirectory: false,
                IsReparsePoint: false,
                ResolvedPath: canonicalPath,
                FileSizeBytes: fileSize);
        }

        if (!enumerateChildren)
        {
            return new GuestPathInspectResult(
                Exists: true,
                IsDirectory: true,
                IsReparsePoint: false,
                ResolvedPath: canonicalPath);
        }

        var entries = new List<GuestPathInspectEntry>();
        int skippedReparsePoints = 0;
        bool truncated = false;
        var queue = new Queue<(string FullDir, string RelDir, int Depth)>();
        queue.Enqueue((canonicalPath, string.Empty, 0));

        var enumOptions = new EnumerationOptions
        {
            AttributesToSkip = 0,
            IgnoreInaccessible = false,
            RecurseSubdirectories = false,
            ReturnSpecialDirectories = false,
        };

        while (queue.Count > 0)
        {
            (string currentDir, string relDir, int depth) = queue.Dequeue();
            var dirInfo = new DirectoryInfo(ToWin32Path(currentDir));
            IEnumerable<FileSystemInfo> children;
            try
            {
                children = dirInfo.EnumerateFileSystemInfos("*", enumOptions);
            }
            catch (UnauthorizedAccessException)
            {
                continue;
            }
            catch (DirectoryNotFoundException)
            {
                continue;
            }

            foreach (FileSystemInfo child in children)
            {
                string childFull = TrimNonRootSeparator(StripExtendedPrefix(child.FullName));
                if (IsExcludedInfrastructurePath(childFull, hostExcludedPrefixes))
                {
                    continue;
                }

                if ((child.Attributes & FileAttributes.ReparsePoint) != 0
                    && IsPathForbiddenReparsePoint(childFull))
                {
                    skippedReparsePoints++;
                    continue;
                }

                bool childIsDir = (child.Attributes & FileAttributes.Directory) != 0;
                string childRel = string.IsNullOrEmpty(relDir)
                    ? child.Name
                    : Path.Combine(relDir, child.Name);

                if (entries.Count >= effectiveMaxEntries)
                {
                    truncated = true;
                    break;
                }

                if (childIsDir)
                {
                    entries.Add(new GuestPathInspectEntry(
                        RelativePath: childRel,
                        IsDirectory: true,
                        SizeBytes: 0,
                        LastWriteTimeUtcTicks: child.LastWriteTimeUtc.Ticks));

                    if (depth + 1 < effectiveMaxDepth)
                    {
                        queue.Enqueue((childFull, childRel, depth + 1));
                    }
                    else
                    {
                        truncated = true;
                    }
                }
                else
                {
                    long size = child is FileInfo fi ? fi.Length : 0L;
                    entries.Add(new GuestPathInspectEntry(
                        RelativePath: childRel,
                        IsDirectory: false,
                        SizeBytes: size,
                        LastWriteTimeUtcTicks: child.LastWriteTimeUtc.Ticks));
                }
            }

            if (truncated)
            {
                break;
            }
        }

        return new GuestPathInspectResult(
            Exists: true,
            IsDirectory: true,
            IsReparsePoint: false,
            ResolvedPath: canonicalPath,
            FileSizeBytes: 0,
            SkippedReparsePoints: skippedReparsePoints,
            Truncated: truncated,
            Entries: entries);
    }

    public unsafe (SafeFileHandle Handle, string CanonicalPath, long FileLength) OpenFileForReadNoReparse(
        string rawPath,
        IReadOnlyList<string>? hostExcludedPrefixes)
    {
        if (!TryValidateAndResolvePath(
                rawPath,
                defaultBaseDirectory: null,
                hostExcludedPrefixes,
                out string resolvedPath,
                out _,
                out string? errorMessage))
        {
            throw new UnauthorizedAccessException(errorMessage ?? $"Sandbox path '{rawPath}' is not allowed.");
        }

        const uint ShareAll = GuestSystemNative.FileShareRead
            | GuestSystemNative.FileShareWrite
            | GuestSystemNative.FileShareDelete;

        SafeFileHandle handle = GuestSystemNative.CreateFileSafeHandleW(
            ToWin32Path(resolvedPath),
            GuestSystemNative.GenericRead,
            ShareAll,
            securityAttributes: null,
            GuestSystemNative.OpenExisting,
            GuestSystemNative.FileAttributeNormal
                | GuestSystemNative.FileFlagOpenReparsePoint
                | GuestSystemNative.FileFlagOverlapped,
            nint.Zero);

        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            handle.Dispose();
            throw CreateOpenException(resolvedPath, error);
        }

        try
        {
            uint fileType = GuestSystemNative.GetFileType(handle);
            if (fileType != GuestSystemNative.FileTypeDisk)
            {
                throw new UnauthorizedAccessException(
                    $"Sandbox path '{resolvedPath}' does not refer to a regular disk file.");
            }

            bool needsHydrationReopen = NeedsFilterHydrationReopen(handle, resolvedPath);

            if (!GuestSystemNative.GetFileInformationByHandle(handle, out GuestSystemNative.ByHandleFileInformation info))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"GetFileInformationByHandle failed for '{resolvedPath}' (Win32 error {error}).");
            }

            if ((info.FileAttributes & GuestSystemNative.FileAttributeDirectory) != 0)
            {
                throw new IOException($"Sandbox path '{resolvedPath}' is a directory, not a file.");
            }

            string canonicalPath = TrimNonRootSeparator(ResolveFinalPathByHandle(handle));
            if (IsExcludedInfrastructurePath(canonicalPath, hostExcludedPrefixes))
            {
                throw new UnauthorizedAccessException(
                    $"Sandbox path '{resolvedPath}' resolves to a protected sandbox component location.");
            }

            if (needsHydrationReopen)
            {
                SafeFileHandle hydratedHandle = GuestSystemNative.CreateFileSafeHandleW(
                    ToWin32Path(canonicalPath),
                    GuestSystemNative.GenericRead,
                    ShareAll,
                    securityAttributes: null,
                    GuestSystemNative.OpenExisting,
                    GuestSystemNative.FileAttributeNormal | GuestSystemNative.FileFlagOverlapped,
                    nint.Zero);
                if (hydratedHandle.IsInvalid)
                {
                    int hydrateError = Marshal.GetLastPInvokeError();
                    hydratedHandle.Dispose();
                    throw CreateOpenException(canonicalPath, hydrateError);
                }

                try
                {
                    if (GuestSystemNative.GetFileType(hydratedHandle) != GuestSystemNative.FileTypeDisk)
                    {
                        throw new UnauthorizedAccessException(
                            $"Sandbox path '{canonicalPath}' does not refer to a regular disk file.");
                    }

                    if (!GuestSystemNative.GetFileInformationByHandle(hydratedHandle, out GuestSystemNative.ByHandleFileInformation hydratedInfo))
                    {
                        int hErr = Marshal.GetLastPInvokeError();
                        throw new Win32Exception(
                            hErr,
                            $"GetFileInformationByHandle failed for hydrated '{canonicalPath}' (Win32 error {hErr}).");
                    }

                    if ((hydratedInfo.FileAttributes & GuestSystemNative.FileAttributeDirectory) != 0
                        || !HasSameFileIdentity(info, hydratedInfo))
                    {
                        throw new UnauthorizedAccessException(
                            $"Sandbox file '{canonicalPath}' changed identity during hydration reopen.");
                    }

                    string hydratedCanonical = TrimNonRootSeparator(ResolveFinalPathByHandle(hydratedHandle));
                    if (IsExcludedInfrastructurePath(hydratedCanonical, hostExcludedPrefixes))
                    {
                        throw new UnauthorizedAccessException(
                            $"Sandbox path '{resolvedPath}' resolves to a protected sandbox component location.");
                    }

                    handle.Dispose();
                    handle = hydratedHandle;
                    info = hydratedInfo;
                    canonicalPath = hydratedCanonical;
                }
                catch
                {
                    hydratedHandle.Dispose();
                    throw;
                }
            }

            long length = ((long)info.FileSizeHigh << 32) | info.FileSizeLow;
            return (handle, canonicalPath, length);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    public unsafe SafeGuestWriteFileSession OpenFileForWriteSessionNoReparse(
        string rawPath,
        bool failIfExists,
        bool grantUserAccess,
        IReadOnlyList<string>? hostExcludedPrefixes)
    {
        if (!TryValidateAndResolvePath(
                rawPath,
                defaultBaseDirectory: null,
                hostExcludedPrefixes,
                out string resolvedPath,
                out _,
                out string? errorMessage))
        {
            throw new UnauthorizedAccessException(errorMessage ?? $"Sandbox path '{rawPath}' is not allowed.");
        }

        string? parentDir = Path.GetDirectoryName(resolvedPath);
        string fileName = Path.GetFileName(resolvedPath);
        if (string.IsNullOrWhiteSpace(parentDir) || string.IsNullOrWhiteSpace(fileName))
        {
            throw new ArgumentException($"Sandbox destination path '{rawPath}' must include a directory and file name.", nameof(rawPath));
        }

        // Keep the entire verified parent directory chain pinned (without FILE_SHARE_DELETE) across sibling temp creation.
        (string canonicalParent, List<SafeFileHandle> pinnedParents) = EnsureDirectoryChainNoReparsePinned(
            parentDir,
            grantUserAccess,
            hostExcludedPrefixes,
            out _);

        SafeFileHandle? tempHandle = null;
        string canonicalDest;
        try
        {
            canonicalDest = Path.Combine(canonicalParent, fileName);
            if (IsExcludedInfrastructurePath(canonicalDest, hostExcludedPrefixes))
            {
                throw new UnauthorizedAccessException(
                    $"Sandbox destination '{canonicalDest}' points to a protected sandbox component location.");
            }

            ValidateExistingGuestDestinationForWrite(canonicalDest, failIfExists, hostExcludedPrefixes);

            string tempFileName = $".tmp-{Guid.NewGuid().ToString("N")[..12]}.part";
            string tempFilePath = Path.Combine(canonicalParent, tempFileName);

            tempHandle = GuestSystemNative.CreateFileSafeHandleW(
                ToWin32Path(tempFilePath),
                GuestSystemNative.GenericWrite
                    | GuestSystemNative.DeleteAccess
                    | GuestSystemNative.ReadControl
                    | GuestSystemNative.WriteDac,
                0u,
                securityAttributes: null,
                GuestSystemNative.CreateNew,
                GuestSystemNative.FileAttributeNormal
                    | GuestSystemNative.FileFlagOpenReparsePoint
                    | GuestSystemNative.FileFlagOverlapped,
                nint.Zero);

            if (tempHandle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                tempHandle.Dispose();
                tempHandle = null;
                throw CreateOpenException(tempFilePath, error);
            }

            uint fileType = GuestSystemNative.GetFileType(tempHandle);
            if (fileType != GuestSystemNative.FileTypeDisk)
            {
                throw new UnauthorizedAccessException(
                    $"Temporary sandbox destination '{tempFilePath}' does not refer to a regular disk file.");
            }

            if (IsForbiddenReparsePoint(tempHandle, tempFilePath))
            {
                throw new UnauthorizedAccessException(
                    $"Temporary sandbox destination '{tempFilePath}' resolved to a symbolic link or reparse point.");
            }

            string resolvedTempPath = TrimNonRootSeparator(ResolveFinalPathByHandle(tempHandle));
            string? resolvedTempParent = Path.GetDirectoryName(resolvedTempPath);
            if (string.IsNullOrEmpty(resolvedTempParent)
                || !string.Equals(
                    resolvedTempParent.TrimEnd('\\'),
                    canonicalParent.TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase)
                || IsExcludedInfrastructurePath(resolvedTempPath, hostExcludedPrefixes))
            {
                throw new UnauthorizedAccessException(
                    $"Temporary sandbox destination '{tempFilePath}' resolved outside '{canonicalParent}'.");
            }
        }
        catch
        {
            if (tempHandle is not null)
            {
                TryMarkHandleDeleteOnClose(tempHandle);
                tempHandle.Dispose();
            }

            throw;
        }
        finally
        {
            for (int i = pinnedParents.Count - 1; i >= 0; i--)
            {
                pinnedParents[i].Dispose();
            }
        }

        try
        {
            var stream = new FileStream(tempHandle, FileAccess.Write, bufferSize: 65536, isAsync: true);
            return new SafeGuestWriteFileSession(
                this,
                tempHandle,
                stream,
                canonicalDest,
                failIfExists,
                grantUserAccess,
                hostExcludedPrefixes);
        }
        catch
        {
            TryMarkHandleDeleteOnClose(tempHandle);
            tempHandle.Dispose();
            throw;
        }
    }

    internal unsafe void CommitTempGuestWriteFile(
        SafeFileHandle tempHandle,
        string canonicalDestinationPath,
        bool failIfExists,
        IReadOnlyList<string>? hostExcludedPrefixes)
    {
        string? parentDir = Path.GetDirectoryName(canonicalDestinationPath);
        if (string.IsNullOrWhiteSpace(parentDir))
        {
            throw new UnauthorizedAccessException($"Invalid sandbox destination '{canonicalDestinationPath}'.");
        }

        // Re-verify parent chain without FILE_SHARE_DELETE and destination before atomic rename commit.
        (string verifiedParent, List<SafeFileHandle> pinnedParents) = EnsureDirectoryChainNoReparsePinned(
            parentDir,
            grantUserAccessOnNewDirs: false,
            hostExcludedPrefixes,
            out _);

        try
        {
            if (!string.Equals(
                    verifiedParent.TrimEnd('\\'),
                    parentDir.TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException(
                    $"Sandbox destination parent '{parentDir}' changed before commit.");
            }

            ValidateExistingGuestDestinationForWrite(canonicalDestinationPath, failIfExists, hostExcludedPrefixes);

            string win32Target = ToWin32Path(canonicalDestinationPath);
            int nameByteLength = checked(win32Target.Length * sizeof(char));
            int headerSize = Marshal.OffsetOf<GuestSystemNative.FileRenameInfoLayout>(
                nameof(GuestSystemNative.FileRenameInfoLayout.FirstChar)).ToInt32();
            int totalBytes = checked(headerSize + nameByteLength + sizeof(char));
            byte[] buffer = new byte[totalBytes];

            fixed (byte* bufferPtr = buffer)
            {
                GuestSystemNative.FileRenameInfoLayout* info = (GuestSystemNative.FileRenameInfoLayout*)bufferPtr;
                info->ReplaceIfExists = failIfExists ? 0u : 1u;
                info->RootDirectory = nint.Zero;
                info->FileNameLength = (uint)nameByteLength;
                char* destChars = (char*)(bufferPtr + headerSize);
                win32Target.AsSpan().CopyTo(new Span<char>(destChars, win32Target.Length));
                destChars[win32Target.Length] = '\0';

                if (!GuestSystemNative.SetFileInformationByHandle(
                        tempHandle,
                        GuestSystemNative.FileRenameInfoClass,
                        bufferPtr,
                        (uint)totalBytes))
                {
                    int error = Marshal.GetLastPInvokeError();
                    if (failIfExists && error is GuestSystemNative.ErrorFileExists or GuestSystemNative.ErrorAlreadyExists)
                    {
                        throw new GuestPathConflictException(
                            canonicalDestinationPath,
                            $"Sandbox destination '{canonicalDestinationPath}' already exists.");
                    }

                    throw new Win32Exception(
                        error,
                        $"Failed to finalize sandbox file '{canonicalDestinationPath}' (Win32 error {error}).");
                }
            }
        }
        finally
        {
            for (int i = pinnedParents.Count - 1; i >= 0; i--)
            {
                pinnedParents[i].Dispose();
            }
        }
    }

    internal static unsafe void TryMarkHandleDeleteOnClose(SafeFileHandle handle)
    {
        if (handle.IsInvalid || handle.IsClosed)
        {
            return;
        }

        byte deleteFlag = 1;
        _ = GuestSystemNative.SetFileInformationByHandle(
            handle,
            GuestSystemNative.FileDispositionInfoClass,
            &deleteFlag,
            sizeof(byte));
    }

    private void ValidateExistingGuestDestinationForWrite(
        string canonicalDest,
        bool failIfExists,
        IReadOnlyList<string>? hostExcludedPrefixes)
    {
        if (IsExcludedInfrastructurePath(canonicalDest, hostExcludedPrefixes))
        {
            throw new UnauthorizedAccessException(
                $"Sandbox destination '{canonicalDest}' points to a protected sandbox component location.");
        }

        using SafeFileHandle existing = OpenNoReparseMetadataHandle(canonicalDest, out int existingErr);
        if (!existing.IsInvalid)
        {
            if (IsForbiddenReparsePoint(existing, canonicalDest))
            {
                throw new UnauthorizedAccessException(
                    $"Sandbox destination '{canonicalDest}' is a symbolic link or reparse point and cannot be overwritten.");
            }

            if (GuestSystemNative.GetFileInformationByHandle(existing, out GuestSystemNative.ByHandleFileInformation existingInfo)
                && (existingInfo.FileAttributes & GuestSystemNative.FileAttributeDirectory) != 0)
            {
                throw new GuestPathConflictException(
                    canonicalDest,
                    $"Sandbox destination '{canonicalDest}' already exists as a directory.");
            }

            if (failIfExists)
            {
                throw new GuestPathConflictException(
                    canonicalDest,
                    $"Sandbox destination '{canonicalDest}' already exists.");
            }
        }
        else if (existingErr is not (GuestSystemNative.ErrorFileNotFound or GuestSystemNative.ErrorPathNotFound))
        {
            throw CreateOpenException(canonicalDest, existingErr);
        }
    }

    public string EnsureDirectoryChainNoReparse(
        string directoryPath,
        bool grantUserAccessOnNewDirs,
        IReadOnlyList<string>? hostExcludedPrefixes,
        out int directoriesCreated)
    {
        (string finalPath, List<SafeFileHandle> pinnedHandles) = EnsureDirectoryChainNoReparsePinned(
            directoryPath,
            grantUserAccessOnNewDirs,
            hostExcludedPrefixes,
            out directoriesCreated);

        for (int i = pinnedHandles.Count - 1; i >= 0; i--)
        {
            pinnedHandles[i].Dispose();
        }

        return finalPath;
    }

    private (string CanonicalPath, List<SafeFileHandle> PinnedHandles) EnsureDirectoryChainNoReparsePinned(
        string directoryPath,
        bool grantUserAccessOnNewDirs,
        IReadOnlyList<string>? hostExcludedPrefixes,
        out int directoriesCreated)
    {
        directoriesCreated = 0;
        if (!TryValidateAndResolvePath(
                directoryPath,
                defaultBaseDirectory: null,
                hostExcludedPrefixes,
                out string resolvedPath,
                out _,
                out string? errorMessage))
        {
            throw new UnauthorizedAccessException(errorMessage ?? $"Sandbox directory '{directoryPath}' is not allowed.");
        }

        string? root = Path.GetPathRoot(resolvedPath);
        if (string.IsNullOrEmpty(root))
        {
            throw new ArgumentException($"Sandbox directory '{directoryPath}' has no drive root.", nameof(directoryPath));
        }

        string normalizedRoot = root.EndsWith('\\') ? root : root + @"\";
        string trimmed = resolvedPath.TrimEnd('\\');
        var pinnedHandles = new List<SafeFileHandle>();

        try
        {
            SafeFileHandle rootHandle = OpenPinnedDirectorySegmentNoReparse(normalizedRoot, out int rootErr);
            if (rootHandle.IsInvalid)
            {
                rootHandle.Dispose();
                throw CreateOpenException(normalizedRoot, rootErr);
            }

            pinnedHandles.Add(rootHandle);
            string previousFinalPath = TrimNonRootSeparator(ResolveFinalPathByHandle(rootHandle));
            if (trimmed.Length <= normalizedRoot.Length)
            {
                return (previousFinalPath, pinnedHandles);
            }

            string relative = trimmed[normalizedRoot.Length..];
            string[] segments = relative.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            string current = normalizedRoot.TrimEnd('\\');

            foreach (string segment in segments)
            {
                current = current + @"\" + segment;
                if (IsExcludedInfrastructurePath(current, hostExcludedPrefixes)
                    || IsExcludedInfrastructurePath(Path.Combine(previousFinalPath, segment), hostExcludedPrefixes))
                {
                    throw new UnauthorizedAccessException(
                        $"Sandbox path '{current}' points to a protected sandbox component location.");
                }

                bool createdNow = false;
                SafeFileHandle segHandle = OpenPinnedDirectorySegmentNoReparse(current, out int openErr);
                if (segHandle.IsInvalid)
                {
                    segHandle.Dispose();
                    if (openErr is GuestSystemNative.ErrorFileNotFound or GuestSystemNative.ErrorPathNotFound)
                    {
                        createdNow = GuestSystemNative.CreateDirectoryW(ToWin32Path(current), nint.Zero);
                        if (createdNow)
                        {
                            directoriesCreated++;
                        }
                        else
                        {
                            int createErr = Marshal.GetLastPInvokeError();
                            if (createErr != GuestSystemNative.ErrorAlreadyExists)
                            {
                                throw CreateOpenException(current, createErr);
                            }
                        }

                        segHandle = OpenPinnedDirectorySegmentNoReparse(current, out openErr);
                        if (segHandle.IsInvalid)
                        {
                            segHandle.Dispose();
                            throw CreateOpenException(current, openErr);
                        }
                    }
                    else
                    {
                        throw CreateOpenException(current, openErr);
                    }
                }

                pinnedHandles.Add(segHandle);

                if (IsForbiddenReparsePoint(segHandle, current))
                {
                    throw new UnauthorizedAccessException(
                        $"Sandbox path '{current}' is a symbolic link or junction, which is not permitted.");
                }

                if (!GuestSystemNative.GetFileInformationByHandle(segHandle, out GuestSystemNative.ByHandleFileInformation info))
                {
                    int err = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(err, $"GetFileInformationByHandle failed for '{current}' (Win32 error {err}).");
                }

                if ((info.FileAttributes & GuestSystemNative.FileAttributeDirectory) == 0)
                {
                    throw new GuestPathConflictException(
                        current,
                        $"Sandbox path '{current}' already exists as a file, not a directory.");
                }

                string segFinal = TrimNonRootSeparator(ResolveFinalPathByHandle(segHandle));
                string? segParent = Path.GetDirectoryName(segFinal);
                if (string.IsNullOrEmpty(segParent)
                    || !string.Equals(
                        segParent.TrimEnd('\\'),
                        previousFinalPath.TrimEnd('\\'),
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException(
                        $"Sandbox path '{current}' resolved outside its verified parent directory '{previousFinalPath}'.");
                }

                if (IsExcludedInfrastructurePath(segFinal, hostExcludedPrefixes))
                {
                    throw new UnauthorizedAccessException(
                        $"Sandbox path '{current}' resolved to a protected sandbox component location.");
                }

                // Grant BUILTIN\Users Modify ONLY after verifying the created directory handle is non-reparse and unescaped.
                if (createdNow && grantUserAccessOnNewDirs)
                {
                    TryGrantUsersModifyBestEffort(segFinal);
                }

                previousFinalPath = segFinal;
            }

            return (previousFinalPath, pinnedHandles);
        }
        catch
        {
            for (int i = pinnedHandles.Count - 1; i >= 0; i--)
            {
                pinnedHandles[i].Dispose();
            }

            throw;
        }
    }

    public string ValidateExistingDirectoryNoReparse(
        string resolvedPath,
        IReadOnlyList<string>? hostExcludedPrefixes)
    {
        if (IsExcludedInfrastructurePath(resolvedPath, hostExcludedPrefixes))
        {
            throw new UnauthorizedAccessException(
                $"Working directory '{resolvedPath}' points to a protected sandbox component location.");
        }

        using SafeFileHandle handle = OpenNoReparseMetadataHandle(resolvedPath, out int openError);
        if (handle.IsInvalid)
        {
            throw CreateOpenException(resolvedPath, openError);
        }

        if (IsForbiddenReparsePoint(handle, resolvedPath))
        {
            throw new UnauthorizedAccessException(
                $"Working directory '{resolvedPath}' is a symbolic link or unsupported reparse point.");
        }

        if (!GuestSystemNative.GetFileInformationByHandle(handle, out GuestSystemNative.ByHandleFileInformation info))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(err, $"GetFileInformationByHandle failed for '{resolvedPath}' (Win32 error {err}).");
        }

        if ((info.FileAttributes & GuestSystemNative.FileAttributeDirectory) == 0)
        {
            throw new DirectoryNotFoundException($"Working directory '{resolvedPath}' is not a directory.");
        }

        string canonical = TrimNonRootSeparator(ResolveFinalPathByHandle(handle));
        if (IsExcludedInfrastructurePath(canonical, hostExcludedPrefixes))
        {
            throw new UnauthorizedAccessException(
                $"Working directory '{resolvedPath}' resolves to a protected sandbox component location.");
        }

        return canonical;
    }

    public unsafe void EnsureFilePathNotExcludedCanonical(
        string fullFilePath,
        IReadOnlyList<string>? hostExcludedPrefixes)
    {
        if (IsExcludedInfrastructurePath(fullFilePath, hostExcludedPrefixes))
        {
            throw new UnauthorizedAccessException(
                $"Executable path '{fullFilePath}' points to a protected sandbox component location.");
        }

        // Open following reparse points so GetFinalPathNameByHandleW resolves symlink/junction targets to their true canonical path.
        using SafeFileHandle targetHandle = GuestSystemNative.CreateFileSafeHandleW(
            ToWin32Path(fullFilePath),
            GuestSystemNative.FileReadAttributes,
            GuestSystemNative.FileShareRead | GuestSystemNative.FileShareWrite | GuestSystemNative.FileShareDelete,
            securityAttributes: null,
            GuestSystemNative.OpenExisting,
            GuestSystemNative.FileFlagBackupSemantics,
            nint.Zero);

        if (targetHandle.IsInvalid)
        {
            int openError = Marshal.GetLastPInvokeError();
            if (openError is GuestSystemNative.ErrorFileNotFound or GuestSystemNative.ErrorPathNotFound)
            {
                return;
            }

            // Windows 11 App Execution Aliases (IO_REPARSE_TAG_APPEXECLINK) return ERROR_CANT_ACCESS_FILE (1920)
            // when opened without FILE_FLAG_OPEN_REPARSE_POINT; allow only if the link itself is not in an excluded path.
            if (openError == GuestSystemNative.ErrorCantAccessFile)
            {
                using SafeFileHandle linkHandle = OpenNoReparseMetadataHandle(fullFilePath, out _);
                if (!linkHandle.IsInvalid)
                {
                    string linkCanonical = TrimNonRootSeparator(ResolveFinalPathByHandle(linkHandle));
                    if (IsExcludedInfrastructurePath(linkCanonical, hostExcludedPrefixes))
                    {
                        throw new UnauthorizedAccessException(
                            $"Executable path '{fullFilePath}' resolves to a protected sandbox component location.");
                    }

                    return;
                }
            }

            throw CreateOpenException(fullFilePath, openError);
        }

        string canonical = TrimNonRootSeparator(ResolveFinalPathByHandle(targetHandle));
        if (IsExcludedInfrastructurePath(canonical, hostExcludedPrefixes))
        {
            throw new UnauthorizedAccessException(
                $"Executable path '{fullFilePath}' resolves to a protected sandbox component location.");
        }
    }

    private static unsafe SafeFileHandle OpenPinnedDirectorySegmentNoReparse(string fullPath, out int win32Error)
    {
        // Omit FILE_SHARE_DELETE so an existing directory cannot be deleted/renamed into a junction while pinned.
        SafeFileHandle handle = GuestSystemNative.CreateFileSafeHandleW(
            ToWin32Path(fullPath),
            GuestSystemNative.FileReadAttributes,
            GuestSystemNative.FileShareRead | GuestSystemNative.FileShareWrite,
            securityAttributes: null,
            GuestSystemNative.OpenExisting,
            GuestSystemNative.FileFlagBackupSemantics | GuestSystemNative.FileFlagOpenReparsePoint,
            nint.Zero);

        win32Error = handle.IsInvalid ? Marshal.GetLastPInvokeError() : 0;
        return handle;
    }

    private static bool HasSameFileIdentity(
        in GuestSystemNative.ByHandleFileInformation left,
        in GuestSystemNative.ByHandleFileInformation right)
    {
        return left.VolumeSerialNumber == right.VolumeSerialNumber
            && left.FileIndexHigh == right.FileIndexHigh
            && left.FileIndexLow == right.FileIndexLow;
    }

    private static unsafe bool NeedsFilterHydrationReopen(SafeFileHandle handle, string displayPath)
    {
        GuestSystemNative.FileAttributeTagInfo tagInfo = default;
        if (!GuestSystemNative.GetFileInformationByHandleEx(
                handle,
                GuestSystemNative.FileAttributeTagInfoClass,
                &tagInfo,
                (uint)sizeof(GuestSystemNative.FileAttributeTagInfo)))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"GetFileInformationByHandleEx(FileAttributeTagInfo) failed for '{displayPath}' (Win32 error {error}).");
        }

        if ((tagInfo.FileAttributes & GuestSystemNative.FileAttributeReparsePoint) == 0)
        {
            return false;
        }

        if (IsSafeNonRedirectingFilterReparseTag(tagInfo.ReparseTag))
        {
            return true;
        }

        throw new UnauthorizedAccessException(
            $"Sandbox path '{displayPath}' is a symbolic link, junction, or unsupported reparse point (0x{tagInfo.ReparseTag:X8}).");
    }

    private static unsafe SafeFileHandle OpenNoReparseMetadataHandle(string fullPath, out int win32Error)
    {
        SafeFileHandle handle = GuestSystemNative.CreateFileSafeHandleW(
            ToWin32Path(fullPath),
            GuestSystemNative.FileReadAttributes,
            GuestSystemNative.FileShareRead | GuestSystemNative.FileShareWrite | GuestSystemNative.FileShareDelete,
            securityAttributes: null,
            GuestSystemNative.OpenExisting,
            GuestSystemNative.FileFlagBackupSemantics | GuestSystemNative.FileFlagOpenReparsePoint,
            nint.Zero);

        win32Error = handle.IsInvalid ? Marshal.GetLastPInvokeError() : 0;
        return handle;
    }

    private static bool IsPathForbiddenReparsePoint(string fullPath)
    {
        using SafeFileHandle handle = OpenNoReparseMetadataHandle(fullPath, out _);
        if (handle.IsInvalid)
        {
            return true;
        }

        return IsForbiddenReparsePoint(handle, fullPath);
    }

    private static unsafe bool IsForbiddenReparsePoint(SafeFileHandle handle, string displayPath)
    {
        GuestSystemNative.FileAttributeTagInfo tagInfo = default;
        if (!GuestSystemNative.GetFileInformationByHandleEx(
                handle,
                GuestSystemNative.FileAttributeTagInfoClass,
                &tagInfo,
                (uint)sizeof(GuestSystemNative.FileAttributeTagInfo)))
        {
            int err = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                err,
                $"GetFileInformationByHandleEx(FileAttributeTagInfo) failed for '{displayPath}' (Win32 error {err}).");
        }

        if ((tagInfo.FileAttributes & GuestSystemNative.FileAttributeReparsePoint) == 0)
        {
            return false;
        }

        return !IsSafeNonRedirectingFilterReparseTag(tagInfo.ReparseTag);
    }

    private static bool IsSafeNonRedirectingFilterReparseTag(uint reparseTag)
    {
        if ((reparseTag & GuestSystemNative.ReparseTagNameSurrogateBit) != 0)
        {
            return false;
        }

        return reparseTag is GuestSystemNative.IoReparseTagWof or GuestSystemNative.IoReparseTagDedup
            || (reparseTag & GuestSystemNative.IoReparseTagCloudMask) == GuestSystemNative.IoReparseTagCloudBase;
    }

    private static unsafe string ResolveFinalPathByHandle(SafeFileHandle handle)
    {
        uint capacity = 512;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            char[] buffer = new char[capacity];
            fixed (char* ptr = buffer)
            {
                uint result = GuestSystemNative.GetFinalPathNameByHandleW(
                    handle,
                    ptr,
                    capacity,
                    GuestSystemNative.VolumeNameDos);

                if (result == 0)
                {
                    int err = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(err, $"GetFinalPathNameByHandleW failed (Win32 error {err}).");
                }

                if (result < capacity)
                {
                    string raw = new(buffer, 0, (int)result);
                    if (raw.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
                    {
                        throw new UnauthorizedAccessException("Path resolved to a UNC location, which is not permitted.");
                    }

                    return StripExtendedPrefix(raw);
                }

                if (result > 32768)
                {
                    throw new PathTooLongException("Resolved final path exceeded maximum supported length.");
                }

                capacity = result + 1;
            }
        }

        throw new IOException("GetFinalPathNameByHandleW did not stabilize within retry limit.");
    }

    private static Exception CreateOpenException(string fullPath, int win32Error)
    {
        return win32Error switch
        {
            GuestSystemNative.ErrorFileNotFound => new FileNotFoundException($"Sandbox path '{fullPath}' was not found.", fullPath),
            GuestSystemNative.ErrorPathNotFound => new DirectoryNotFoundException($"Sandbox path '{fullPath}' was not found."),
            GuestSystemNative.ErrorAccessDenied => new UnauthorizedAccessException($"Access to sandbox path '{fullPath}' was denied."),
            _ => new Win32Exception(win32Error, $"Could not open sandbox path '{fullPath}' (Win32 error {win32Error})."),
        };
    }

    internal static unsafe void TryGrantUsersFileModifyByHandleBestEffort(SafeFileHandle fileHandle)
    {
        if (fileHandle.IsInvalid || fileHandle.IsClosed)
        {
            return;
        }

        nint sdPtr = nint.Zero;
        try
        {
            uint getErr = GuestSystemNative.GetSecurityInfo(
                fileHandle,
                GuestSystemNative.SeFileObject,
                GuestSystemNative.DaclSecurityInformation,
                ppsidOwner: nint.Zero,
                ppsidGroup: nint.Zero,
                ppDacl: nint.Zero,
                ppSacl: nint.Zero,
                out sdPtr);
            if (getErr != 0 || sdPtr == nint.Zero)
            {
                return;
            }

            uint sdLength = GuestSystemNative.GetSecurityDescriptorLength(sdPtr);
            if (sdLength == 0 || sdLength > 1024 * 1024)
            {
                return;
            }

            byte[] sdBytes = new byte[sdLength];
            Marshal.Copy(sdPtr, sdBytes, 0, (int)sdLength);

            var csd = new CommonSecurityDescriptor(isContainer: false, isDS: false, sdBytes, 0);
            csd.DiscretionaryAcl ??= new DiscretionaryAcl(isContainer: false, isDS: false, capacity: 4);
            csd.DiscretionaryAcl.AddAccess(
                AccessControlType.Allow,
                s_builtinUsersSid,
                unchecked((int)FileSystemRights.Modify),
                InheritanceFlags.None,
                PropagationFlags.None);

            byte[] daclBytes = new byte[csd.DiscretionaryAcl.BinaryLength];
            csd.DiscretionaryAcl.GetBinaryForm(daclBytes, 0);
            fixed (byte* daclPtr = daclBytes)
            {
                _ = GuestSystemNative.SetSecurityInfo(
                    fileHandle,
                    GuestSystemNative.SeFileObject,
                    GuestSystemNative.DaclSecurityInformation,
                    psidOwner: nint.Zero,
                    psidGroup: nint.Zero,
                    pDacl: daclPtr,
                    pSacl: nint.Zero);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or IdentityNotMappedException or PlatformNotSupportedException or SystemException)
        {
            // Best-effort handle-based ACL alignment before atomic commit.
        }
        finally
        {
            if (sdPtr != nint.Zero)
            {
                _ = GuestSystemNative.LocalFree(sdPtr);
            }
        }
    }

    private static void TryGrantUsersModifyBestEffort(string directoryPath)
    {
        try
        {
            var dirInfo = new DirectoryInfo(directoryPath);
            DirectorySecurity security = dirInfo.GetAccessControl();
            security.AddAccessRule(new FileSystemAccessRule(
                s_builtinUsersSid,
                FileSystemRights.Modify,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None,
                AccessControlType.Allow));
            dirInfo.SetAccessControl(security);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or IdentityNotMappedException or PlatformNotSupportedException)
        {
            // Best-effort ACL alignment for newly created guest directories.
        }
    }

    private static string? TryGetNormalizedDirectory(string? path, bool isFilePath)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        try
        {
            string full = Path.GetFullPath(path.Trim().Trim('"'));
            string? dir = isFilePath ? Path.GetDirectoryName(full) : full;
            return string.IsNullOrWhiteSpace(dir) ? null : TrimNonRootSeparator(dir);
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return null;
        }
    }

    private static string ToRelativeVolumePath(string normalizedDrivePath)
    {
        if (normalizedDrivePath.Length >= 3
            && char.IsAsciiLetter(normalizedDrivePath[0])
            && normalizedDrivePath[1] == ':'
            && normalizedDrivePath[2] == '\\')
        {
            return normalizedDrivePath[3..].TrimEnd('\\');
        }

        return normalizedDrivePath.TrimStart('\\').TrimEnd('\\');
    }

    private static bool IsSameOrDescendant(string candidate, string root)
    {
        string normCandidate = TrimNonRootSeparator(candidate);
        string normRoot = TrimNonRootSeparator(root);
        if (string.Equals(normCandidate, normRoot, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (normRoot.EndsWith('\\'))
        {
            return normCandidate.StartsWith(normRoot, StringComparison.OrdinalIgnoreCase);
        }

        return normCandidate.Length > normRoot.Length
            && normCandidate.StartsWith(normRoot, StringComparison.OrdinalIgnoreCase)
            && normCandidate[normRoot.Length] == '\\';
    }

    private static bool IsSameOrDescendantRelative(string candidateRel, string prefixRel)
    {
        if (string.Equals(candidateRel, prefixRel, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return candidateRel.Length > prefixRel.Length
            && candidateRel.StartsWith(prefixRel, StringComparison.OrdinalIgnoreCase)
            && candidateRel[prefixRel.Length] == '\\';
    }

    private static string StripExtendedPrefix(string path)
    {
        const string Prefix = @"\\?\";
        if (path.StartsWith(Prefix, StringComparison.Ordinal)
            && path.Length >= Prefix.Length + 3
            && char.IsAsciiLetter(path[Prefix.Length])
            && path[Prefix.Length + 1] == ':'
            && path[Prefix.Length + 2] == '\\')
        {
            return path[Prefix.Length..];
        }

        return path;
    }

    private static string ToWin32Path(string fullPath)
    {
        if (fullPath.Length >= 248 && !fullPath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return @"\\?\" + fullPath;
        }

        return fullPath;
    }

    private static string TrimNonRootSeparator(string path)
    {
        string normalized = path.Replace('/', '\\');
        if (normalized.Length == 3 && char.IsAsciiLetter(normalized[0]) && normalized[1] == ':' && normalized[2] == '\\')
        {
            return normalized;
        }

        normalized = normalized.TrimEnd('\\');
        if (normalized.Length == 2 && char.IsAsciiLetter(normalized[0]) && normalized[1] == ':')
        {
            return normalized + @"\";
        }

        return normalized;
    }
}
