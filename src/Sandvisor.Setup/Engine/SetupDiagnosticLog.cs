using System.Globalization;
using System.Text;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.Setup.Engine;

/// <summary>
/// Self-contained rolling diagnostic log for <c>Sandvisor.Setup</c>.
/// Writes strictly under <c>C:\ProgramData\Sandvisor\logs\setup.log</c> (2 MB cap),
/// refuses to follow reparse points/junctions, and closes handles immediately after
/// each write so uninstall data-purge never hits file locks.
/// </summary>
internal static class SetupDiagnosticLog
{
    private const long MaxFileBytes = 2L * 1024 * 1024;
    private const int MaxRetainedFiles = 5;
    private const string LogsDirectoryName = "logs";
    private const string FilePrefix = "setup";

    private static readonly Lock s_writeLock = new();
    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);
    private static readonly string s_dataRoot = SandvisorConstants.DefaultDataRoot;
    private static readonly string s_logsDirectory = Path.Combine(s_dataRoot, LogsDirectoryName);
    private static readonly string s_activeLogPath = Path.Combine(s_logsDirectory, $"{FilePrefix}.log");
    private static int s_writesSuppressed;

    public static string LogFilePath => s_activeLogPath;

    public static bool IsWritesSuppressed => Volatile.Read(ref s_writesSuppressed) != 0;

    /// <summary>
    /// Permanently latches log suppression for the rest of this process after waiting for any in-flight write,
    /// preventing post-uninstall writes from recreating <c>C:\ProgramData\Sandvisor\logs\setup.log</c>.
    /// </summary>
    public static void SuppressWrites()
    {
        lock (s_writeLock)
        {
            Volatile.Write(ref s_writesSuppressed, 1);
        }
    }

    internal static void ResetSuppressionForTesting()
    {
        lock (s_writeLock)
        {
            Volatile.Write(ref s_writesSuppressed, 0);
        }
    }

    internal static void WriteForTesting(string testDataRoot, string message)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(testDataRoot);
        string logsDirectory = Path.Combine(testDataRoot, LogsDirectoryName);
        string activeLogPath = Path.Combine(logsDirectory, $"{FilePrefix}.log");
        WriteToPaths(testDataRoot, logsDirectory, activeLogPath, "INF", message, exception: null, enforceAdminOwner: false);
    }

    public static void Info(string message)
    {
        Write("INF", message, exception: null);
    }

    public static void Warning(string message, Exception? exception = null)
    {
        Write("WRN", message, exception);
    }

    public static void Error(string message, Exception? exception = null)
    {
        Write("ERR", message, exception);
    }

    private static void Write(string levelTag, string message, Exception? exception)
    {
        WriteToPaths(
            s_dataRoot,
            s_logsDirectory,
            s_activeLogPath,
            levelTag,
            message,
            exception,
            enforceAdminOwner: true);
    }

    private static void WriteToPaths(
        string dataRoot,
        string logsDirectory,
        string activeLogPath,
        string levelTag,
        string message,
        Exception? exception,
        bool enforceAdminOwner)
    {
        if (Volatile.Read(ref s_writesSuppressed) != 0)
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(message) && exception is null)
        {
            return;
        }

        string entry = FormatEntry(levelTag, message, exception);
        byte[] entryBytes = s_utf8NoBom.GetBytes(entry + Environment.NewLine);

        lock (s_writeLock)
        {
            if (Volatile.Read(ref s_writesSuppressed) != 0)
            {
                return;
            }

            try
            {
                if (!IsLogPathSafeLocked(dataRoot, logsDirectory, activeLogPath, enforceAdminOwner))
                {
                    return;
                }

                if (!Directory.Exists(dataRoot)
                    && enforceAdminOwner
                    && ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
                {
                    _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
                        dataRoot,
                        quarantineUntrustedExisting: false,
                        takeOwnershipIfExistingRealDirectory: false);
                }

                Directory.CreateDirectory(logsDirectory);

                if (DirectoryAclHelper.IsDirectoryReparsePoint(logsDirectory)
                    || IsFileReparsePoint(activeLogPath))
                {
                    return;
                }

                RotateIfNeededLocked(logsDirectory, activeLogPath, entryBytes.Length);

                if (IsFileReparsePoint(activeLogPath))
                {
                    return;
                }

                using var stream = new FileStream(
                    activeLogPath,
                    FileMode.Append,
                    FileAccess.Write,
                    FileShare.ReadWrite | FileShare.Delete,
                    bufferSize: 4096,
                    FileOptions.None);
                stream.Write(entryBytes, 0, entryBytes.Length);
                stream.Flush();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                // Swallow I/O errors cleanly when running unprivileged or before ProgramData\Sandvisor exists.
            }
        }
    }

    private static bool IsLogPathSafeLocked(
        string dataRoot,
        string logsDirectory,
        string activeLogPath,
        bool enforceAdminOwner)
    {
        if (DirectoryAclHelper.IsDirectoryReparsePoint(dataRoot)
            || DirectoryAclHelper.IsDirectoryReparsePoint(logsDirectory)
            || IsFileReparsePoint(activeLogPath))
        {
            return false;
        }

        if (enforceAdminOwner
            && Directory.Exists(dataRoot)
            && ProcessTokenHelper.IsCurrentProcessElevatedAdmin()
            && !DirectoryAclHelper.IsOwnedByAdminOrSystem(dataRoot))
        {
            return false;
        }

        return true;
    }

    private static bool IsFileReparsePoint(string path)
    {
        if (!File.Exists(path))
        {
            return false;
        }

        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return true;
        }
    }

    private static void RotateIfNeededLocked(string logsDirectory, string activeLogPath, int incomingBytes)
    {
        if (!File.Exists(activeLogPath))
        {
            return;
        }

        long currentLength;
        try
        {
            currentLength = new FileInfo(activeLogPath).Length;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return;
        }

        if (currentLength <= 0 || currentLength + incomingBytes <= MaxFileBytes)
        {
            return;
        }

        string stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
        string archivePath = Path.Combine(logsDirectory, $"{FilePrefix}-{stamp}.log");

        try
        {
            File.Move(activeLogPath, archivePath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            try
            {
                using var truncate = new FileStream(
                    activeLogPath,
                    FileMode.Truncate,
                    FileAccess.Write,
                    FileShare.ReadWrite | FileShare.Delete);
            }
            catch (Exception truncateEx) when (truncateEx is IOException or UnauthorizedAccessException)
            {
            }
        }

        PruneArchivedFilesLocked(logsDirectory);
    }

    private static void PruneArchivedFilesLocked(string logsDirectory)
    {
        try
        {
            string[] files = Directory.GetFiles(logsDirectory, $"{FilePrefix}*.log", SearchOption.TopDirectoryOnly);
            if (files.Length <= MaxRetainedFiles)
            {
                return;
            }

            var candidates = new List<(string Path, DateTime LastWriteUtc)>(files.Length);
            for (int i = 0; i < files.Length; i++)
            {
                try
                {
                    candidates.Add((files[i], File.GetLastWriteTimeUtc(files[i])));
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }

            candidates.Sort(static (left, right) => right.LastWriteUtc.CompareTo(left.LastWriteUtc));
            for (int i = MaxRetainedFiles; i < candidates.Count; i++)
            {
                try
                {
                    File.Delete(candidates[i].Path);
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                }
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
        }
    }

    private static string FormatEntry(string levelTag, string message, Exception? exception)
    {
        string timestamp = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        var sb = new StringBuilder(256);
        sb.Append(timestamp);
        sb.Append(" [");
        sb.Append(levelTag);
        sb.Append("] [pid=");
        sb.Append(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
        sb.Append("] [Sandvisor.Setup] ");

        bool hasMessage = !string.IsNullOrWhiteSpace(message);
        if (hasMessage)
        {
            sb.Append(DiagnosticExceptionFormatter.SanitizeInlineText(message));
        }

        if (exception is not null)
        {
            DiagnosticExceptionFormatter.AppendException(sb, exception, includeLeadingSeparator: hasMessage);
        }

        return sb.ToString();
    }
}
