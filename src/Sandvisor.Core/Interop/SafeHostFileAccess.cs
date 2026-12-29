using System.ComponentModel;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace Sandvisor.Core.Interop;

public sealed class HostWriteDestinationExistsException : IOException
{
    public HostWriteDestinationExistsException(string path)
        : base($"Host destination path '{path}' already exists.")
    {
        DestinationPath = path;
    }

    public string DestinationPath { get; }
}

public sealed class HostWriteDestinationIsDirectoryException : IOException
{
    public HostWriteDestinationIsDirectoryException(string path)
        : base($"Host destination path '{path}' is an existing directory, not a file.")
    {
        DestinationPath = path;
    }

    public string DestinationPath { get; }
}

public sealed class SafeCallerWriteFileSession : IAsyncDisposable, IDisposable
{
    private readonly CallerIdentityInfo _caller;
    private readonly SafeKernelHandle? _callerPrimaryToken;
    private readonly SafeFileHandle _tempHandle;
    private readonly FileStream _stream;
    private readonly bool _overwrite;
    private bool _committed;
    private bool _disposed;

    internal SafeCallerWriteFileSession(
        CallerIdentityInfo caller,
        SafeKernelHandle? callerPrimaryToken,
        SafeFileHandle tempHandle,
        FileStream stream,
        string finalDestinationPath,
        int directoriesCreated,
        bool overwrite)
    {
        _caller = caller;
        _callerPrimaryToken = callerPrimaryToken;
        _tempHandle = tempHandle;
        _stream = stream;
        FinalDestinationPath = finalDestinationPath;
        DirectoriesCreated = directoriesCreated;
        _overwrite = overwrite;
    }

    public FileStream Stream => _stream;

    public string FinalDestinationPath { get; }

    public int DirectoriesCreated { get; }

    public async ValueTask CommitAsync(DateTime? lastWriteTimeUtc = null, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (_committed)
        {
            return;
        }

        await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        if (lastWriteTimeUtc is DateTime timestamp && timestamp > DateTime.UnixEpoch)
        {
            try
            {
                File.SetLastWriteTimeUtc(_tempHandle, timestamp);
            }
            catch (IOException)
            {
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        SafeHostFileAccess.CommitTempWriteFileAsCaller(
            _caller,
            _callerPrimaryToken,
            _tempHandle,
            FinalDestinationPath,
            _overwrite);

        _committed = true;
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            if (!_committed && !_tempHandle.IsInvalid && !_tempHandle.IsClosed)
            {
                SafeHostFileAccess.TryMarkHandleDeleteOnClose(_tempHandle);
            }
        }
        finally
        {
            _stream.Dispose();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            if (!_committed && !_tempHandle.IsInvalid && !_tempHandle.IsClosed)
            {
                SafeHostFileAccess.TryMarkHandleDeleteOnClose(_tempHandle);
            }
        }
        finally
        {
            await _stream.DisposeAsync().ConfigureAwait(false);
        }
    }
}

public static class SafeHostFileAccess
{
    private const int DefaultBufferSize = 65536;

    public static string ValidateCallerHostPathSyntax(string rawPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(rawPath);

        string trimmed = rawPath.Trim();
        for (int i = 0; i < trimmed.Length; i++)
        {
            if (trimmed[i] < 0x20)
            {
                throw new ArgumentException("Host path contains an invalid control character.", nameof(rawPath));
            }
        }

        if (trimmed.StartsWith(@"\\", StringComparison.Ordinal)
            || trimmed.StartsWith("//", StringComparison.Ordinal)
            || trimmed.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            throw new ArgumentException(
                $"Host path '{rawPath}' must be a local drive path; UNC and Win32 device paths are not permitted.",
                nameof(rawPath));
        }

        if (trimmed.Length < 3
            || !char.IsAsciiLetter(trimmed[0])
            || trimmed[1] != ':'
            || (trimmed[2] != '\\' && trimmed[2] != '/'))
        {
            throw new ArgumentException(
                $"Host path '{rawPath}' must be an absolute local drive-letter path (for example, C:\\Folder\\File).",
                nameof(rawPath));
        }

        if (trimmed.AsSpan(2).Contains(':'))
        {
            throw new ArgumentException(
                $"Host path '{rawPath}' contains an invalid colon or NTFS alternate data stream syntax.",
                nameof(rawPath));
        }

        string fullPath = Path.GetFullPath(trimmed);
        if (fullPath.Length < 3
            || !char.IsAsciiLetter(fullPath[0])
            || fullPath[1] != ':'
            || fullPath[2] != '\\')
        {
            throw new ArgumentException(
                $"Host path '{rawPath}' did not normalize to an absolute local drive path.",
                nameof(rawPath));
        }

        return fullPath;
    }

    public static FileStream OpenFileStreamAsCaller(
        CallerIdentityInfo caller,
        string hostPath,
        FileMode mode,
        FileAccess access,
        FileShare share,
        int bufferSize = DefaultBufferSize,
        FileOptions options = FileOptions.Asynchronous,
        bool createParentDirectory = false)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(bufferSize);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);

        SafeFileHandle handle = ProcessTokenHelper.RunAsCaller(caller, () =>
        {
            if (createParentDirectory)
            {
                string? parentDirectory = Path.GetDirectoryName(fullPath);
                if (!string.IsNullOrEmpty(parentDirectory))
                {
                    Directory.CreateDirectory(parentDirectory);
                }
            }

            return File.OpenHandle(fullPath, mode, access, share, options);
        });

        try
        {
            return new FileStream(
                handle,
                access,
                bufferSize,
                isAsync: (options & FileOptions.Asynchronous) != 0);
        }
        catch
        {
            handle.Dispose();
            throw;
        }
    }

    public static (SafeFileHandle Handle, string FinalPath, long FileLength) OpenFileHandleExclusiveWriteLockedNoReparseAsCaller(
        CallerIdentityInfo caller,
        string hostPath)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);

        return ProcessTokenHelper.RunAsCaller(caller, () =>
        {
            SafeFileHandle handle = Kernel32.CreateFileW(
                fullPath,
                Kernel32.GenericRead,
                Kernel32.FileShareRead,
                nint.Zero,
                Kernel32.OpenExisting,
                Kernel32.FileAttributeNormal | Kernel32.FileFlagOpenReparsePoint,
                nint.Zero);

            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw CreateOpenPathException(fullPath, isDirectory: false, error);
            }

            try
            {
                uint fileType = Kernel32.GetFileType(handle);
                if (fileType != Kernel32.FileTypeDisk)
                {
                    throw new UnauthorizedAccessException(
                        $"Host path '{fullPath}' does not refer to a regular disk file.");
                }

                if (!Kernel32.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                }

                if ((fileInfo.dwFileAttributes & Kernel32.FileAttributeDirectory) != 0)
                {
                    throw new UnauthorizedAccessException($"Host path '{fullPath}' is a directory, not a file.");
                }

                if ((fileInfo.dwFileAttributes & Kernel32.FileAttributeReparsePoint) != 0)
                {
                    throw new UnauthorizedAccessException(
                        $"Host path '{fullPath}' is a reparse point or symbolic link, which is not permitted.");
                }

                string finalPath = ResolveFinalPathByHandle(handle);
                if (!string.Equals(finalPath, fullPath, StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException(
                        $"Host path '{fullPath}' resolved through a link or junction to '{finalPath}', which is not permitted.");
                }

                long length = ((long)fileInfo.nFileSizeHigh << 32) | fileInfo.nFileSizeLow;
                return (handle, finalPath, length);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        });
    }

    public static (SafeFileHandle Handle, string FinalPath) OpenPathHandleLockedForReadAsCaller(
        CallerIdentityInfo caller,
        string hostPath,
        bool isDirectory)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);

        return ProcessTokenHelper.RunAsCaller(caller, () =>
        {
            uint flagsAndAttributes = isDirectory
                ? Kernel32.FileFlagBackupSemantics
                : Kernel32.FileAttributeNormal;

            SafeFileHandle handle = Kernel32.CreateFileW(
                fullPath,
                Kernel32.GenericRead,
                Kernel32.FileShareRead | Kernel32.FileShareWrite,
                nint.Zero,
                Kernel32.OpenExisting,
                flagsAndAttributes,
                nint.Zero);

            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw CreateOpenPathException(fullPath, isDirectory, error);
            }

            try
            {
                if (!Kernel32.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                }

                bool handleIsDirectory = (fileInfo.dwFileAttributes & Kernel32.FileAttributeDirectory) != 0;
                if (isDirectory && !handleIsDirectory)
                {
                    throw new DirectoryNotFoundException($"Host path '{fullPath}' is not a directory.");
                }

                if (!isDirectory && handleIsDirectory)
                {
                    throw new FileNotFoundException($"Host path '{fullPath}' is a directory, not a file.", fullPath);
                }

                string finalPath = ResolveFinalPathByHandle(handle);
                return (handle, finalPath);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        });
    }

    public static (SafeFileHandle Handle, string FinalPath, long FileLength, DateTime LastWriteTimeUtc, DateTime CreationTimeUtc, DateTime LastAccessTimeUtc)
        OpenPinnedReadOnlyFileHandleNoReparseAsCaller(
            CallerIdentityInfo caller,
            string hostPath,
            SafeKernelHandle? callerPrimaryToken = null,
            bool lockForInspection = false)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);

        return ProcessTokenHelper.RunWithCallerToken(caller, callerPrimaryToken, () =>
        {
            // A pin alone allows content changes between streaming and signature inspection.
            // Keep ordinary copies and mapped files compatible with an open writer.
            uint share = lockForInspection
                ? Kernel32.FileShareRead
                : Kernel32.FileShareRead | Kernel32.FileShareWrite | Kernel32.FileShareDelete;

            SafeFileHandle handle = Kernel32.CreateFileW(
                fullPath,
                Kernel32.GenericRead,
                share,
                nint.Zero,
                Kernel32.OpenExisting,
                Kernel32.FileAttributeNormal | Kernel32.FileFlagOpenReparsePoint,
                nint.Zero);

            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw CreateOpenPathException(fullPath, isDirectory: false, error);
            }

            try
            {
                ReopenHydratedHandleVerified(
                    ref handle,
                    fullPath,
                    isDirectory: false,
                    Kernel32.GenericRead,
                    share,
                    Kernel32.FileAttributeNormal);

                uint fileType = Kernel32.GetFileType(handle);
                if (fileType != Kernel32.FileTypeDisk)
                {
                    throw new UnauthorizedAccessException(
                        $"Host path '{fullPath}' does not refer to a regular disk file.");
                }

                if (!Kernel32.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                }

                if ((fileInfo.dwFileAttributes & Kernel32.FileAttributeDirectory) != 0)
                {
                    throw new FileNotFoundException($"Host path '{fullPath}' is a directory, not a file.", fullPath);
                }

                string finalPath = ResolveFinalPathByHandle(handle);
                long length = ((long)fileInfo.nFileSizeHigh << 32) | fileInfo.nFileSizeLow;
                DateTime lastWriteUtc = FileTimeToDateTimeUtc(fileInfo.ftLastWriteTime);
                DateTime creationUtc = FileTimeToDateTimeUtc(fileInfo.ftCreationTime);
                DateTime lastAccessUtc = FileTimeToDateTimeUtc(fileInfo.ftLastAccessTime);
                return (handle, finalPath, length, lastWriteUtc, creationUtc, lastAccessUtc);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        });
    }

    public static (SafeFileHandle Handle, string FinalPath) OpenDirectoryHandleLockedNoReparseAsCaller(
        CallerIdentityInfo caller,
        string hostPath,
        bool requireWriteAccess,
        SafeKernelHandle? callerPrimaryToken = null)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);

        return ProcessTokenHelper.RunWithCallerToken(caller, callerPrimaryToken, () =>
        {
            uint desiredAccess = requireWriteAccess
                ? Kernel32.FileListDirectory
                    | Kernel32.FileAddFile
                    | Kernel32.FileAddSubdirectory
                    | Kernel32.FileReadAttributes
                    | Kernel32.Synchronize
                : Kernel32.GenericRead;

            const uint ShareReadWrite = Kernel32.FileShareRead | Kernel32.FileShareWrite;

            SafeFileHandle handle = Kernel32.CreateFileW(
                fullPath,
                desiredAccess,
                ShareReadWrite,
                nint.Zero,
                Kernel32.OpenExisting,
                Kernel32.FileFlagBackupSemantics | Kernel32.FileFlagOpenReparsePoint,
                nint.Zero);

            if (handle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                handle.Dispose();
                throw CreateOpenPathException(fullPath, isDirectory: true, error);
            }

            try
            {
                ReopenHydratedHandleVerified(
                    ref handle,
                    fullPath,
                    isDirectory: true,
                    desiredAccess,
                    ShareReadWrite,
                    Kernel32.FileFlagBackupSemantics);

                if (!Kernel32.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
                }

                if ((fileInfo.dwFileAttributes & Kernel32.FileAttributeDirectory) == 0)
                {
                    throw new DirectoryNotFoundException($"Host path '{fullPath}' is not a directory.");
                }

                string finalPath = ResolveFinalPathByHandle(handle);
                return (handle, finalPath);
            }
            catch
            {
                handle.Dispose();
                throw;
            }
        });
    }

    public static string GetHandleOwnerSid(SafeFileHandle handle)
    {
        ArgumentNullException.ThrowIfNull(handle);

        uint result = Advapi32.GetSecurityInfo(
            handle,
            Advapi32.SeFileObject,
            Advapi32.OwnerSecurityInformation,
            out nint ownerSidPtr,
            out _,
            out _,
            out _,
            out nint securityDescriptorPtr);

        if (result != 0)
        {
            throw new Win32Exception(
                unchecked((int)result),
                $"GetSecurityInfo failed with Win32 error {result}.");
        }

        try
        {
            if (ownerSidPtr == nint.Zero)
            {
                throw new InvalidOperationException("Security descriptor did not contain an owner SID.");
            }

            if (!Advapi32.ConvertSidToStringSidW(ownerSidPtr, out nint stringSidPtr))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(error, $"ConvertSidToStringSidW failed with Win32 error {error}.");
            }

            try
            {
                string? sid = Marshal.PtrToStringUni(stringSidPtr);
                if (string.IsNullOrEmpty(sid))
                {
                    throw new InvalidOperationException("ConvertSidToStringSidW returned an empty SID string.");
                }

                return sid;
            }
            finally
            {
                if (stringSidPtr != nint.Zero)
                {
                    _ = Kernel32.LocalFree(stringSidPtr);
                }
            }
        }
        finally
        {
            if (securityDescriptorPtr != nint.Zero)
            {
                _ = Kernel32.LocalFree(securityDescriptorPtr);
            }
        }
    }

    public static bool TryInspectLocalPathNoReparseAsCaller(
        CallerIdentityInfo caller,
        string hostPath,
        out bool exists,
        out bool isDirectory,
        out bool isReparsePoint,
        out string? canonicalFinalPath,
        out int win32Error,
        SafeKernelHandle? callerPrimaryToken = null)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostPath);
        bool localExists = false;
        bool localIsDirectory = false;
        bool localIsReparsePoint = false;
        string? localFinalPath = null;
        int localWin32Error = 0;

        bool result = ProcessTokenHelper.RunWithCallerToken(caller, callerPrimaryToken, () =>
            TryInspectLocalPathNoReparse(
                fullPath,
                out localExists,
                out localIsDirectory,
                out localIsReparsePoint,
                out localFinalPath,
                out localWin32Error));

        exists = localExists;
        isDirectory = localIsDirectory;
        isReparsePoint = localIsReparsePoint;
        canonicalFinalPath = localFinalPath;
        win32Error = localWin32Error;
        return result;
    }

    public static string EnsureDirectoryPathNoReparseAsCaller(
        CallerIdentityInfo caller,
        string hostDirectoryPath,
        out int directoriesCreated,
        SafeKernelHandle? callerPrimaryToken = null,
        Action<string>? validateCanonicalTarget = null)
    {
        ArgumentNullException.ThrowIfNull(caller);

        string fullPath = ValidateCallerHostPathSyntax(hostDirectoryPath);
        int createdCount = 0;

        string finalDirectory = ProcessTokenHelper.RunWithCallerToken(caller, callerPrimaryToken, () =>
            EnsureDirectoryChainNoReparseCore(fullPath, out createdCount, validateCanonicalTarget));

        directoriesCreated = createdCount;
        return finalDirectory;
    }

    public static string WriteLocalFileAtomicallyNoReparse(
        string hostFilePath,
        ReadOnlySpan<byte> content,
        bool overwrite,
        Action<string> validateCanonicalDestination)
    {
        ArgumentNullException.ThrowIfNull(validateCanonicalDestination);

        string fullPath = ValidateCallerHostPathSyntax(hostFilePath);
        string? parentPath = Path.GetDirectoryName(fullPath);
        string fileName = Path.GetFileName(fullPath);
        if (string.IsNullOrWhiteSpace(parentPath) || string.IsNullOrWhiteSpace(fileName))
        {
            throw new ArgumentException(
                $"Host destination path '{hostFilePath}' must include both a directory and a file name.",
                nameof(hostFilePath));
        }

        // Pin the entire parent directory chain (including drive root / subst resolution) without
        // FILE_SHARE_DELETE across temp creation, write, destination validation, and atomic rename.
        (string finalParentDir, List<SafeFileHandle> pinnedParents) = EnsureDirectoryChainNoReparsePinnedCore(
            parentPath,
            out _,
            projectedParent => validateCanonicalDestination(Path.Combine(projectedParent, fileName)));

        try
        {
            string canonicalDestPath = Path.Combine(finalParentDir, fileName);
            validateCanonicalDestination(canonicalDestPath);
            ValidateExistingDestinationForWrite(canonicalDestPath, overwrite);

            SafeFileHandle tempHandle = CreateVerifiedTempWriteHandle(
                finalParentDir,
                ".sandvisor-shot-",
                overlapped: false);

            bool committed = false;
            try
            {
                using var stream = new FileStream(tempHandle, FileAccess.Write, DefaultBufferSize, isAsync: false);
                try
                {
                    stream.Write(content);
                    stream.Flush(flushToDisk: true);

                    ValidateExistingDestinationForWrite(canonicalDestPath, overwrite);
                    RenameTempHandleAtomically(
                        tempHandle,
                        canonicalDestPath,
                        overwrite,
                        inspectDirectoryOnFailure: true);

                    committed = true;
                    return canonicalDestPath;
                }
                finally
                {
                    if (!committed)
                    {
                        TryMarkHandleDeleteOnClose(tempHandle);
                    }
                }
            }
            catch
            {
                if (!committed && !tempHandle.IsClosed)
                {
                    TryMarkHandleDeleteOnClose(tempHandle);
                    tempHandle.Dispose();
                }

                throw;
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

    public static SafeCallerWriteFileSession OpenFileForWriteNoReparseAsCaller(
        CallerIdentityInfo caller,
        string hostFilePath,
        bool overwrite,
        Action<string> validateCanonicalDestination,
        SafeKernelHandle? callerPrimaryToken = null)
    {
        ArgumentNullException.ThrowIfNull(caller);
        ArgumentNullException.ThrowIfNull(validateCanonicalDestination);

        string fullPath = ValidateCallerHostPathSyntax(hostFilePath);
        string? parentPath = Path.GetDirectoryName(fullPath);
        string fileName = Path.GetFileName(fullPath);
        if (string.IsNullOrWhiteSpace(parentPath) || string.IsNullOrWhiteSpace(fileName))
        {
            throw new ArgumentException(
                $"Host destination path '{hostFilePath}' must include both a directory and a file name.",
                nameof(hostFilePath));
        }

        int directoriesCreated = 0;
        string canonicalDestPath = string.Empty;

        SafeFileHandle tempHandle = ProcessTokenHelper.RunWithCallerToken(caller, callerPrimaryToken, () =>
        {
            (string finalParentDir, List<SafeFileHandle> pinnedParents) = EnsureDirectoryChainNoReparsePinnedCore(
                parentPath,
                out directoriesCreated,
                projectedParent => validateCanonicalDestination(Path.Combine(projectedParent, fileName)));

            try
            {
                canonicalDestPath = Path.Combine(finalParentDir, fileName);
                validateCanonicalDestination(canonicalDestPath);
                ValidateExistingDestinationForWrite(canonicalDestPath, overwrite);

                return CreateVerifiedTempWriteHandle(
                    finalParentDir,
                    ".sandvisor-cp-",
                    overlapped: true);
            }
            finally
            {
                for (int i = pinnedParents.Count - 1; i >= 0; i--)
                {
                    pinnedParents[i].Dispose();
                }
            }
        });

        try
        {
            var stream = new FileStream(tempHandle, FileAccess.Write, DefaultBufferSize, isAsync: true);
            return new SafeCallerWriteFileSession(
                caller,
                callerPrimaryToken,
                tempHandle,
                stream,
                canonicalDestPath,
                directoriesCreated,
                overwrite);
        }
        catch
        {
            TryMarkHandleDeleteOnClose(tempHandle);
            tempHandle.Dispose();
            throw;
        }
    }

    public static bool TryInspectLocalPathNoReparse(
        string fullPath,
        out bool exists,
        out bool isDirectory,
        out bool isReparsePoint,
        out string? canonicalFinalPath,
        out int win32Error)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(fullPath);

        exists = false;
        isDirectory = false;
        isReparsePoint = false;
        canonicalFinalPath = null;
        win32Error = 0;

        using SafeFileHandle handle = Kernel32.CreateFileW(
            fullPath,
            Kernel32.FileReadAttributes,
            Kernel32.FileShareRead | Kernel32.FileShareWrite | Kernel32.FileShareDelete,
            nint.Zero,
            Kernel32.OpenExisting,
            Kernel32.FileFlagBackupSemantics | Kernel32.FileFlagOpenReparsePoint,
            nint.Zero);

        if (handle.IsInvalid)
        {
            win32Error = Marshal.GetLastPInvokeError();
            if (win32Error is 2 or 3)
            {
                exists = false;
                win32Error = 0;
                return true;
            }

            return false;
        }

        exists = true;
        if (!Kernel32.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION info))
        {
            win32Error = Marshal.GetLastPInvokeError();
            return false;
        }

        isDirectory = (info.dwFileAttributes & Kernel32.FileAttributeDirectory) != 0;
        if ((info.dwFileAttributes & Kernel32.FileAttributeReparsePoint) != 0)
        {
            isReparsePoint = IsForbiddenReparseTagHandle(handle);
        }
        else
        {
            isReparsePoint = false;
        }

        if (!isReparsePoint)
        {
            canonicalFinalPath = ResolveFinalPathByHandle(handle).TrimEnd('\\');
        }

        return true;
    }

    internal static void CommitTempWriteFileAsCaller(
        CallerIdentityInfo caller,
        SafeKernelHandle? callerPrimaryToken,
        SafeFileHandle tempHandle,
        string canonicalDestinationPath,
        bool overwrite)
    {
        ProcessTokenHelper.RunWithCallerToken(caller, callerPrimaryToken, () =>
        {
            string? parentDir = Path.GetDirectoryName(canonicalDestinationPath);
            if (string.IsNullOrWhiteSpace(parentDir))
            {
                throw new UnauthorizedAccessException($"Invalid host destination '{canonicalDestinationPath}'.");
            }

            // Re-verify and pin the entire parent directory chain (without FILE_SHARE_DELETE) across atomic rename commit.
            (string verifiedParent, List<SafeFileHandle> pinnedParents) = EnsureDirectoryChainNoReparsePinnedCore(
                parentDir,
                out _,
                validateCanonicalTarget: null);

            try
            {
                if (!string.Equals(
                        verifiedParent.TrimEnd('\\'),
                        parentDir.TrimEnd('\\'),
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException(
                        $"Host destination parent '{parentDir}' changed before commit.");
                }

                ValidateExistingDestinationForWrite(canonicalDestinationPath, overwrite);
                RenameTempHandleAtomically(
                    tempHandle,
                    canonicalDestinationPath,
                    overwrite,
                    inspectDirectoryOnFailure: false);
            }
            finally
            {
                for (int i = pinnedParents.Count - 1; i >= 0; i--)
                {
                    pinnedParents[i].Dispose();
                }
            }

            return true;
        });
    }

    internal static unsafe void TryMarkHandleDeleteOnClose(SafeFileHandle handle)
    {
        if (handle.IsInvalid || handle.IsClosed)
        {
            return;
        }

        byte deleteFlag = 1;
        _ = Kernel32.SetFileInformationByHandle(
            handle,
            Kernel32.FileDispositionInfoClass,
            &deleteFlag,
            sizeof(byte));
    }

    internal static unsafe bool NeedsFilterHydrationReopen(SafeFileHandle handle, string fullPath)
    {
        FILE_ATTRIBUTE_TAG_INFO tagInfo = default;
        if (!Kernel32.GetFileInformationByHandleEx(
                handle,
                Kernel32.FileAttributeTagInfoClass,
                &tagInfo,
                (uint)sizeof(FILE_ATTRIBUTE_TAG_INFO)))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"GetFileInformationByHandleEx(FileAttributeTagInfo) failed for '{fullPath}' with Win32 error {error}.");
        }

        if ((tagInfo.FileAttributes & Kernel32.FileAttributeReparsePoint) == 0)
        {
            return false;
        }

        if (IsSafeNonRedirectingFilterReparseTag(tagInfo.ReparseTag))
        {
            return true;
        }

        throw new UnauthorizedAccessException(
            $"Host path '{fullPath}' is a symbolic link, junction, or unsupported reparse point (0x{tagInfo.ReparseTag:X8}).");
    }

    internal static unsafe void EnsureNoForbiddenReparseTag(SafeFileHandle handle, string fullPath)
    {
        FILE_ATTRIBUTE_TAG_INFO tagInfo = default;
        if (!Kernel32.GetFileInformationByHandleEx(
                handle,
                Kernel32.FileAttributeTagInfoClass,
                &tagInfo,
                (uint)sizeof(FILE_ATTRIBUTE_TAG_INFO)))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"GetFileInformationByHandleEx(FileAttributeTagInfo) failed for '{fullPath}' with Win32 error {error}.");
        }

        if ((tagInfo.FileAttributes & Kernel32.FileAttributeReparsePoint) != 0
            && !IsSafeNonRedirectingFilterReparseTag(tagInfo.ReparseTag))
        {
            throw new UnauthorizedAccessException(
                $"Host path '{fullPath}' is a symbolic link, junction, or unsupported reparse point (0x{tagInfo.ReparseTag:X8}).");
        }
    }

    internal static bool IsSafeNonRedirectingFilterReparseTag(uint reparseTag)
    {
        if ((reparseTag & Kernel32.ReparseTagNameSurrogateBit) != 0)
        {
            return false;
        }

        return reparseTag is Kernel32.IoReparseTagWof or Kernel32.IoReparseTagDedup
            || (reparseTag & Kernel32.IoReparseTagCloudMask) == Kernel32.IoReparseTagCloudBase;
    }

    internal static unsafe string ResolveFinalPathByHandle(SafeFileHandle handle)
    {
        uint capacity = 512;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            char[] buffer = new char[capacity];
            fixed (char* bufferPtr = buffer)
            {
                uint result = Kernel32.GetFinalPathNameByHandleW(
                    handle,
                    bufferPtr,
                    capacity,
                    Kernel32.VolumeNameDos);

                if (result == 0)
                {
                    int error = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        error,
                        $"GetFinalPathNameByHandleW failed with Win32 error {error}.");
                }

                if (result < capacity)
                {
                    return NormalizeFinalDosPath(new string(buffer, 0, (int)result));
                }

                if (result > 32768)
                {
                    throw new PathTooLongException(
                        $"Resolved final path length ({result} characters) exceeded maximum supported length.");
                }

                capacity = result + 1;
            }
        }

        throw new IOException("GetFinalPathNameByHandleW did not stabilize within retry limit.");
    }

    private static void ReopenHydratedHandleVerified(
        ref SafeFileHandle handle,
        string fullPath,
        bool isDirectory,
        uint desiredAccess,
        uint shareMode,
        uint hydratedFlags)
    {
        if (!NeedsFilterHydrationReopen(handle, fullPath))
        {
            return;
        }

        if (!Kernel32.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION initialInfo))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
        }

        // Keep the initial FILE_FLAG_OPEN_REPARSE_POINT handle open across reopen and verify
        // identical volume serial + file index so a swapped symlink/junction cannot escape detection.
        SafeFileHandle hydratedHandle = Kernel32.CreateFileW(
            fullPath,
            desiredAccess,
            shareMode,
            nint.Zero,
            Kernel32.OpenExisting,
            hydratedFlags,
            nint.Zero);

        if (hydratedHandle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            hydratedHandle.Dispose();
            throw CreateOpenPathException(fullPath, isDirectory, error);
        }

        try
        {
            EnsureNoForbiddenReparseTag(hydratedHandle, fullPath);
            if (!Kernel32.GetFileInformationByHandle(hydratedHandle, out BY_HANDLE_FILE_INFORMATION hydratedInfo))
            {
                int error = Marshal.GetLastPInvokeError();
                throw new Win32Exception(
                    error,
                    $"GetFileInformationByHandle failed for '{fullPath}' with Win32 error {error}.");
            }

            if (!HasSameFileIdentity(initialInfo, hydratedInfo))
            {
                throw new UnauthorizedAccessException(
                    $"Host {(isDirectory ? "directory" : "file")} '{fullPath}' changed identity during hydration reopen.");
            }
        }
        catch
        {
            hydratedHandle.Dispose();
            throw;
        }

        handle.Dispose();
        handle = hydratedHandle;
    }

    private static SafeFileHandle CreateVerifiedTempWriteHandle(
        string finalParentDir,
        string tempPrefix,
        bool overlapped)
    {
        string tempFilePath = Path.Combine(finalParentDir, $"{tempPrefix}{Guid.NewGuid():N}.tmp");
        uint flagsAndAttributes = Kernel32.FileAttributeNormal
            | Kernel32.FileFlagOpenReparsePoint
            | (overlapped ? Kernel32.FileFlagOverlapped : 0u);

        SafeFileHandle handle = Kernel32.CreateFileW(
            ToWin32Path(tempFilePath),
            Kernel32.GenericWrite | Kernel32.DeleteAccess,
            dwShareMode: 0u,
            nint.Zero,
            Kernel32.CreateNew,
            flagsAndAttributes,
            nint.Zero);

        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            handle.Dispose();
            throw CreateOpenPathException(tempFilePath, isDirectory: false, error);
        }

        try
        {
            uint fileType = Kernel32.GetFileType(handle);
            if (fileType != Kernel32.FileTypeDisk)
            {
                throw new UnauthorizedAccessException(
                    $"Temporary host path '{tempFilePath}' does not refer to a regular disk file.");
            }

            EnsureNoForbiddenReparseTag(handle, tempFilePath);
            string resolvedTempPath = ResolveFinalPathByHandle(handle);
            string? resolvedTempParent = Path.GetDirectoryName(resolvedTempPath);
            if (string.IsNullOrEmpty(resolvedTempParent)
                || !string.Equals(
                    resolvedTempParent.TrimEnd('\\'),
                    finalParentDir.TrimEnd('\\'),
                    StringComparison.OrdinalIgnoreCase))
            {
                throw new UnauthorizedAccessException(
                    $"Temporary host path '{tempFilePath}' resolved outside '{finalParentDir}'.");
            }

            return handle;
        }
        catch
        {
            TryMarkHandleDeleteOnClose(handle);
            handle.Dispose();
            throw;
        }
    }

    private static unsafe void RenameTempHandleAtomically(
        SafeFileHandle tempHandle,
        string canonicalDestinationPath,
        bool overwrite,
        bool inspectDirectoryOnFailure)
    {
        string win32Target = ToWin32Path(canonicalDestinationPath);
        int nameByteLength = checked(win32Target.Length * sizeof(char));
        int headerSize = Marshal.OffsetOf<FILE_RENAME_INFO_LAYOUT>(nameof(FILE_RENAME_INFO_LAYOUT.FirstChar)).ToInt32();
        int totalBytes = checked(headerSize + nameByteLength + sizeof(char));
        byte[] buffer = new byte[totalBytes];

        fixed (byte* bufferPtr = buffer)
        {
            FILE_RENAME_INFO_LAYOUT* info = (FILE_RENAME_INFO_LAYOUT*)bufferPtr;
            info->ReplaceIfExists = overwrite ? 1u : 0u;
            info->RootDirectory = nint.Zero;
            info->FileNameLength = (uint)nameByteLength;
            char* destChars = (char*)(bufferPtr + headerSize);
            win32Target.AsSpan().CopyTo(new Span<char>(destChars, win32Target.Length));
            destChars[win32Target.Length] = '\0';

            if (!Kernel32.SetFileInformationByHandle(
                    tempHandle,
                    Kernel32.FileRenameInfoClass,
                    bufferPtr,
                    (uint)totalBytes))
            {
                int error = Marshal.GetLastPInvokeError();
                if (error is Kernel32.ErrorFileExists or Kernel32.ErrorAlreadyExists)
                {
                    throw new HostWriteDestinationExistsException(canonicalDestinationPath);
                }

                if (inspectDirectoryOnFailure
                    && TryInspectLocalPathNoReparse(
                        canonicalDestinationPath,
                        out bool destExists,
                        out bool destIsDir,
                        out _,
                        out _,
                        out _)
                    && destExists
                    && destIsDir)
                {
                    throw new HostWriteDestinationIsDirectoryException(canonicalDestinationPath);
                }

                throw new Win32Exception(
                    error,
                    $"Failed to finalize host file '{canonicalDestinationPath}' (Win32 error {error}).");
            }
        }
    }

    private static string EnsureDirectoryChainNoReparseCore(
        string fullPath,
        out int directoriesCreated,
        Action<string>? validateCanonicalTarget = null)
    {
        (string finalPath, List<SafeFileHandle> pinnedHandles) = EnsureDirectoryChainNoReparsePinnedCore(
            fullPath,
            out directoriesCreated,
            validateCanonicalTarget);

        for (int i = pinnedHandles.Count - 1; i >= 0; i--)
        {
            pinnedHandles[i].Dispose();
        }

        return finalPath;
    }

    private static (string CanonicalPath, List<SafeFileHandle> PinnedHandles) EnsureDirectoryChainNoReparsePinnedCore(
        string fullPath,
        out int directoriesCreated,
        Action<string>? validateCanonicalTarget)
    {
        directoriesCreated = 0;
        string? root = Path.GetPathRoot(fullPath);
        if (string.IsNullOrEmpty(root))
        {
            throw new ArgumentException($"Host directory path '{fullPath}' has no drive root.", nameof(fullPath));
        }

        string normalizedRoot = root.EndsWith('\\') ? root : root + @"\";
        string trimmed = fullPath.TrimEnd('\\');

        var pinnedHandles = new List<SafeFileHandle>();
        try
        {
            // Verify and resolve drive root first (catches subst drive redirections before any directory creation).
            SafeFileHandle rootHandle = Kernel32.CreateFileW(
                normalizedRoot,
                Kernel32.FileReadAttributes,
                Kernel32.FileShareRead | Kernel32.FileShareWrite,
                nint.Zero,
                Kernel32.OpenExisting,
                Kernel32.FileFlagBackupSemantics | Kernel32.FileFlagOpenReparsePoint,
                nint.Zero);
            if (rootHandle.IsInvalid)
            {
                int error = Marshal.GetLastPInvokeError();
                rootHandle.Dispose();
                throw CreateOpenPathException(normalizedRoot, isDirectory: true, error);
            }

            pinnedHandles.Add(rootHandle);
            string resolvedRoot = ResolveFinalPathByHandle(rootHandle);
            string resolvedRootTrimmed = resolvedRoot.Length > 3 ? resolvedRoot.TrimEnd('\\') : resolvedRoot;

            if (trimmed.Length <= normalizedRoot.Length)
            {
                validateCanonicalTarget?.Invoke(resolvedRootTrimmed);
                return (resolvedRootTrimmed, pinnedHandles);
            }

            string relative = trimmed[normalizedRoot.Length..];
            string projectedTarget = Path.Combine(resolvedRootTrimmed, relative);
            validateCanonicalTarget?.Invoke(projectedTarget);

            string[] segments = relative.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            string current = normalizedRoot.TrimEnd('\\');
            string previousFinalPath = resolvedRootTrimmed;

            foreach (string segment in segments)
            {
                current = current + @"\" + segment;
                string win32Current = ToWin32Path(current);
                bool openedExisting = TryOpenDirectorySegmentNoReparse(win32Current, current, out SafeFileHandle? segHandle, out int openError);
                if (!openedExisting)
                {
                    if (openError is Kernel32.ErrorFileNotFound or Kernel32.ErrorPathNotFound)
                    {
                        validateCanonicalTarget?.Invoke(Path.Combine(previousFinalPath, segment));
                        if (Kernel32.CreateDirectoryW(win32Current, nint.Zero))
                        {
                            directoriesCreated++;
                        }
                        else
                        {
                            int createError = Marshal.GetLastPInvokeError();
                            if (createError != Kernel32.ErrorAlreadyExists)
                            {
                                throw CreateOpenPathException(current, isDirectory: true, createError);
                            }
                        }

                        if (!TryOpenDirectorySegmentNoReparse(win32Current, current, out segHandle, out openError))
                        {
                            throw CreateOpenPathException(current, isDirectory: true, openError);
                        }
                    }
                    else
                    {
                        throw CreateOpenPathException(current, isDirectory: true, openError);
                    }
                }

                pinnedHandles.Add(segHandle!);
                EnsureNoForbiddenReparseTag(segHandle!, current);
                if (!Kernel32.GetFileInformationByHandle(segHandle!, out BY_HANDLE_FILE_INFORMATION info))
                {
                    int infoError = Marshal.GetLastPInvokeError();
                    throw new Win32Exception(
                        infoError,
                        $"GetFileInformationByHandle failed for '{current}' with Win32 error {infoError}.");
                }

                if ((info.dwFileAttributes & Kernel32.FileAttributeDirectory) == 0)
                {
                    throw new IOException($"Host path '{current}' already exists as a file, not a directory.");
                }

                string segFinal = ResolveFinalPathByHandle(segHandle!).TrimEnd('\\');
                string? segParent = Path.GetDirectoryName(segFinal);
                if (string.IsNullOrEmpty(segParent)
                    || !string.Equals(
                        segParent.TrimEnd('\\'),
                        previousFinalPath.TrimEnd('\\'),
                        StringComparison.OrdinalIgnoreCase))
                {
                    throw new UnauthorizedAccessException(
                        $"Host path '{current}' resolved outside its verified parent directory '{previousFinalPath}'.");
                }

                previousFinalPath = segFinal;
            }

            validateCanonicalTarget?.Invoke(previousFinalPath);
            return (previousFinalPath.TrimEnd('\\'), pinnedHandles);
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

    private static bool TryOpenDirectorySegmentNoReparse(
        string win32Path,
        string displayPath,
        out SafeFileHandle? handle,
        out int win32Error)
    {
        // Omit FILE_SHARE_DELETE so verified parent segments cannot be unlinked/replaced with a junction while pinned.
        SafeFileHandle candidate = Kernel32.CreateFileW(
            win32Path,
            Kernel32.FileReadAttributes,
            Kernel32.FileShareRead | Kernel32.FileShareWrite,
            nint.Zero,
            Kernel32.OpenExisting,
            Kernel32.FileFlagBackupSemantics | Kernel32.FileFlagOpenReparsePoint,
            nint.Zero);

        if (candidate.IsInvalid)
        {
            win32Error = Marshal.GetLastPInvokeError();
            candidate.Dispose();
            handle = null;
            return false;
        }

        _ = displayPath;
        win32Error = 0;
        handle = candidate;
        return true;
    }

    private static void ValidateExistingDestinationForWrite(string canonicalDestPath, bool overwrite)
    {
        using SafeFileHandle existing = Kernel32.CreateFileW(
            ToWin32Path(canonicalDestPath),
            Kernel32.FileReadAttributes,
            Kernel32.FileShareRead | Kernel32.FileShareWrite | Kernel32.FileShareDelete,
            nint.Zero,
            Kernel32.OpenExisting,
            Kernel32.FileFlagBackupSemantics | Kernel32.FileFlagOpenReparsePoint,
            nint.Zero);

        if (existing.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            if (error is Kernel32.ErrorFileNotFound or Kernel32.ErrorPathNotFound)
            {
                return;
            }

            throw CreateOpenPathException(canonicalDestPath, isDirectory: false, error);
        }

        EnsureNoForbiddenReparseTag(existing, canonicalDestPath);
        if (!Kernel32.GetFileInformationByHandle(existing, out BY_HANDLE_FILE_INFORMATION info))
        {
            int error = Marshal.GetLastPInvokeError();
            throw new Win32Exception(
                error,
                $"GetFileInformationByHandle failed for '{canonicalDestPath}' with Win32 error {error}.");
        }

        if ((info.dwFileAttributes & Kernel32.FileAttributeDirectory) != 0)
        {
            throw new HostWriteDestinationIsDirectoryException(canonicalDestPath);
        }

        if (!overwrite)
        {
            throw new HostWriteDestinationExistsException(canonicalDestPath);
        }
    }

    private static string ToWin32Path(string fullPath)
    {
        if (fullPath.Length >= 248 && !fullPath.StartsWith(@"\\?\", StringComparison.Ordinal))
        {
            return @"\\?\" + fullPath;
        }

        return fullPath;
    }

    private static unsafe bool IsForbiddenReparseTagHandle(SafeFileHandle handle)
    {
        FILE_ATTRIBUTE_TAG_INFO tagInfo = default;
        if (!Kernel32.GetFileInformationByHandleEx(
                handle,
                Kernel32.FileAttributeTagInfoClass,
                &tagInfo,
                (uint)sizeof(FILE_ATTRIBUTE_TAG_INFO)))
        {
            return true;
        }

        if ((tagInfo.FileAttributes & Kernel32.FileAttributeReparsePoint) == 0)
        {
            return false;
        }

        return !IsSafeNonRedirectingFilterReparseTag(tagInfo.ReparseTag);
    }

    private static bool HasSameFileIdentity(
        in BY_HANDLE_FILE_INFORMATION left,
        in BY_HANDLE_FILE_INFORMATION right)
    {
        return left.dwVolumeSerialNumber == right.dwVolumeSerialNumber
            && left.nFileIndexHigh == right.nFileIndexHigh
            && left.nFileIndexLow == right.nFileIndexLow;
    }

    private static DateTime FileTimeToDateTimeUtc(FILETIME ft)
    {
        long raw = ((long)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        if (raw <= 0)
        {
            return DateTime.UnixEpoch;
        }

        try
        {
            return DateTime.FromFileTimeUtc(raw);
        }
        catch (ArgumentOutOfRangeException)
        {
            return DateTime.UnixEpoch;
        }
    }

    private static Exception CreateOpenPathException(string fullPath, bool isDirectory, int win32Error)
    {
        return win32Error switch
        {
            Kernel32.ErrorFileNotFound => isDirectory
                ? new DirectoryNotFoundException($"Host directory '{fullPath}' was not found.")
                : new FileNotFoundException($"Host file '{fullPath}' was not found.", fullPath),
            Kernel32.ErrorPathNotFound => new DirectoryNotFoundException(
                $"Host path '{fullPath}' was not found."),
            Kernel32.ErrorAccessDenied => new UnauthorizedAccessException(
                $"Access to host path '{fullPath}' was denied for the calling user."),
            _ => new Win32Exception(
                win32Error,
                $"CreateFileW failed for '{fullPath}' with Win32 error {win32Error}."),
        };
    }

    private static string NormalizeFinalDosPath(string rawFinalPath)
    {
        const string ExtendedPrefix = @"\\?\";
        const string ExtendedUncPrefix = @"\\?\UNC\";

        if (rawFinalPath.StartsWith(ExtendedUncPrefix, StringComparison.OrdinalIgnoreCase))
        {
            throw new UnauthorizedAccessException(
                "Host path resolved to a UNC network location, which is not permitted.");
        }

        if (rawFinalPath.StartsWith(ExtendedPrefix, StringComparison.Ordinal)
            && rawFinalPath.Length >= ExtendedPrefix.Length + 3
            && char.IsAsciiLetter(rawFinalPath[ExtendedPrefix.Length])
            && rawFinalPath[ExtendedPrefix.Length + 1] == ':'
            && rawFinalPath[ExtendedPrefix.Length + 2] == '\\')
        {
            return rawFinalPath[ExtendedPrefix.Length..];
        }

        return rawFinalPath;
    }
}
