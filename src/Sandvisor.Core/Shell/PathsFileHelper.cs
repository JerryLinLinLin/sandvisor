using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;

namespace Sandvisor.Core.Shell;

public static class PathsFileHelper
{
    public const int MaxPathsFileBytes = 2 * 1024 * 1024;
    public const int MaxPathsCount = 4096;

    private const string BuiltinAdministratorsSid = "S-1-5-32-544";

    public static string GetAllowedTempDirectory()
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            throw new InvalidOperationException("Could not resolve LocalApplicationData folder.");
        }

        return Path.GetFullPath(Path.Combine(localAppData, "Sandvisor", "temp"));
    }

    public static string WritePathsFile(
        IReadOnlyList<string> paths,
        string? allowedTempRootOverride = null)
    {
        ArgumentNullException.ThrowIfNull(paths);
        if (paths.Count == 0)
        {
            throw new ArgumentException("At least one path is required.", nameof(paths));
        }

        if (paths.Count > MaxPathsCount)
        {
            throw new ArgumentException($"Path list exceeds maximum limit of {MaxPathsCount} items.", nameof(paths));
        }

        string tempDir = ResolveAndValidateTempDirectory(allowedTempRootOverride, createIfMissing: true);
        string filePath = Path.Combine(tempDir, $"paths-{Guid.NewGuid():N}.txt");

        var sb = new StringBuilder(paths.Count * 64);
        for (int i = 0; i < paths.Count; i++)
        {
            string line = paths[i]?.Trim() ?? string.Empty;
            if (line.Length == 0 || line.Contains('\r', StringComparison.Ordinal) || line.Contains('\n', StringComparison.Ordinal))
            {
                continue;
            }

            sb.AppendLine(line);
        }

        byte[] utf8 = Encoding.UTF8.GetBytes(sb.ToString());
        if (utf8.Length > MaxPathsFileBytes)
        {
            throw new InvalidOperationException(
                $"Paths payload ({utf8.Length} bytes) exceeds maximum limit of {MaxPathsFileBytes} bytes.");
        }

        using var stream = new FileStream(
            filePath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 4096,
            FileOptions.None);
        stream.Write(utf8, 0, utf8.Length);
        stream.Flush();
        return filePath;
    }

    public static IReadOnlyList<string> ReadAndConsumePathsFile(
        string filePath,
        string? allowedTempRootOverride = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(filePath);

        string logicalRoot = (string.IsNullOrWhiteSpace(allowedTempRootOverride)
            ? GetAllowedTempDirectory()
            : Path.GetFullPath(allowedTempRootOverride)).TrimEnd('\\');
        string allowedRoot = ResolveAndValidateTempDirectory(allowedTempRootOverride, createIfMissing: false);
        string fullPath = PipeSecurityHelper.ValidateCallerHostPathSyntax(filePath);

        if (!IsStrictChildFile(fullPath, allowedRoot) && !IsStrictChildFile(fullPath, logicalRoot))
        {
            throw new UnauthorizedAccessException(
                $"Paths file '{fullPath}' must reside directly inside '{allowedRoot}'.");
        }

        // Open WITHOUT FileFlagDeleteOnClose so an unvalidated file is never deleted before
        // final-path + owner-SID + reparse verification succeeds.
        SafeFileHandle handle = PipeSecurityNative.CreateFileW(
            fullPath,
            PipeSecurityNative.GenericRead | PipeSecurityNative.DeleteAccess,
            PipeSecurityNative.FileShareRead,
            nint.Zero,
            PipeSecurityNative.OpenExisting,
            PipeSecurityNative.FileAttributeNormal | PipeSecurityNative.FileFlagOpenReparsePoint,
            nint.Zero);

        if (handle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            handle.Dispose();
            throw MapWin32OpenError(fullPath, error);
        }

        using (handle)
        {
            uint fileType = PipeSecurityNative.GetFileType(handle);
            if (fileType != PipeSecurityNative.FileTypeDisk)
            {
                throw new UnauthorizedAccessException($"Paths file '{fullPath}' is not a regular disk file.");
            }

            if (!PipeSecurityNative.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
            {
                int error = Marshal.GetLastPInvokeError();
                throw MapWin32OpenError(fullPath, error);
            }

            if ((fileInfo.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) != 0)
            {
                throw new UnauthorizedAccessException($"Paths file '{fullPath}' is a directory.");
            }

            if ((fileInfo.dwFileAttributes & PipeSecurityNative.FileAttributeReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException($"Paths file '{fullPath}' is a reparse point, which is not permitted.");
            }

            string finalPath = PipeSecurityHelper.ResolveFinalPathByHandle(handle);
            if (!IsStrictChildFile(finalPath, allowedRoot))
            {
                throw new UnauthorizedAccessException(
                    $"Paths file resolved outside the allowed temporary directory ('{finalPath}').");
            }

            string currentUserSid = PipeSecurityHelper.GetCurrentUserSid();
            string ownerSid = PipeSecurityHelper.GetHandleOwnerSid(handle);
            if (!IsTrustedPathsFileOwnerSid(ownerSid, currentUserSid))
            {
                throw new UnauthorizedAccessException(
                    $"Paths file owner SID '{ownerSid}' is not trusted for current user SID '{currentUserSid}'.");
            }

            long fileLength = ((long)fileInfo.nFileSizeHigh << 32) | fileInfo.nFileSizeLow;
            if (fileLength > MaxPathsFileBytes)
            {
                throw new InvalidDataException(
                    $"Paths file size ({fileLength} bytes) exceeds maximum limit of {MaxPathsFileBytes} bytes.");
            }

            // All security checks passed: mark handle-bound delete-on-close via FileDispositionInfo (class 4).
            TryMarkDeleteOnClose(handle);

            var results = new List<string>();
            using var stream = new FileStream(handle, FileAccess.Read, bufferSize: 4096, isAsync: false);
            using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true, bufferSize: 4096, leaveOpen: true);

            while (reader.ReadLine() is { } rawLine)
            {
                string trimmed = rawLine.Trim();
                if (trimmed.Length == 0)
                {
                    continue;
                }

                results.Add(trimmed);
                if (results.Count > MaxPathsCount)
                {
                    throw new InvalidDataException(
                        $"Paths file contains more than the maximum allowed {MaxPathsCount} paths.");
                }
            }

            return results;
        }
    }

    internal static bool IsTrustedPathsFileOwnerSid(string? ownerSid, string currentUserSid)
    {
        if (string.IsNullOrWhiteSpace(ownerSid) || string.IsNullOrWhiteSpace(currentUserSid))
        {
            return false;
        }

        // Elevated Administrator tokens (including the Built-in Administrator account on CI runners
        // and UAC-elevated Explorer/CLI callers) stamp BUILTIN\Administrators (S-1-5-32-544) as the
        // default TokenOwner on newly created files while TokenUser remains the user's SID.
        // Standard users cannot assign S-1-5-32-544 ownership without SeRestorePrivilege.
        return string.Equals(ownerSid, currentUserSid, StringComparison.OrdinalIgnoreCase)
            || string.Equals(ownerSid, BuiltinAdministratorsSid, StringComparison.OrdinalIgnoreCase);
    }

    private static unsafe void TryMarkDeleteOnClose(SafeFileHandle handle)
    {
        const int FileDispositionInfo = 4;
        byte deleteFile = 1;
        _ = PipeSecurityNative.SetFileInformationByHandle(handle, FileDispositionInfo, &deleteFile, sizeof(byte));
    }

    private static Exception MapWin32OpenError(string filePath, int win32Error)
    {
        return win32Error switch
        {
            2 or 3 => new FileNotFoundException($"Paths file '{filePath}' was not found.", filePath),
            5 => new UnauthorizedAccessException($"Access denied opening paths file '{filePath}'."),
            _ => new IOException($"Could not open paths file '{filePath}' (Win32 error {win32Error}).", new Win32Exception(win32Error)),
        };
    }

    private static string ResolveAndValidateTempDirectory(string? allowedTempRootOverride, bool createIfMissing)
    {
        string rawRoot = string.IsNullOrWhiteSpace(allowedTempRootOverride)
            ? GetAllowedTempDirectory()
            : Path.GetFullPath(allowedTempRootOverride);

        if (createIfMissing)
        {
            Directory.CreateDirectory(rawRoot);
        }

        SafeFileHandle dirHandle = PipeSecurityNative.CreateFileW(
            rawRoot,
            PipeSecurityNative.FileReadAttributes,
            PipeSecurityNative.FileShareRead | PipeSecurityNative.FileShareWrite | PipeSecurityNative.FileShareDelete,
            nint.Zero,
            PipeSecurityNative.OpenExisting,
            PipeSecurityNative.FileFlagBackupSemantics | PipeSecurityNative.FileFlagOpenReparsePoint,
            nint.Zero);

        if (dirHandle.IsInvalid)
        {
            int error = Marshal.GetLastPInvokeError();
            dirHandle.Dispose();
            throw new DirectoryNotFoundException($"Allowed paths temp directory '{rawRoot}' does not exist (Win32 error {error}).");
        }

        using (dirHandle)
        {
            if (!PipeSecurityNative.GetFileInformationByHandle(dirHandle, out BY_HANDLE_FILE_INFORMATION dirInfo))
            {
                int error = Marshal.GetLastPInvokeError();
                throw MapWin32OpenError(rawRoot, error);
            }

            if ((dirInfo.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) == 0)
            {
                throw new UnauthorizedAccessException($"Allowed temp path '{rawRoot}' is not a directory.");
            }

            if ((dirInfo.dwFileAttributes & PipeSecurityNative.FileAttributeReparsePoint) != 0)
            {
                throw new UnauthorizedAccessException($"Allowed temp directory '{rawRoot}' must not be a reparse point.");
            }

            return PipeSecurityHelper.ResolveFinalPathByHandle(dirHandle).TrimEnd('\\');
        }
    }

    private static bool IsStrictChildFile(string filePath, string canonicalRoot)
    {
        string normalizedRoot = canonicalRoot.TrimEnd('\\');
        string? parent = Path.GetDirectoryName(filePath);
        return !string.IsNullOrEmpty(parent)
            && string.Equals(parent.TrimEnd('\\'), normalizedRoot, StringComparison.OrdinalIgnoreCase);
    }
}
