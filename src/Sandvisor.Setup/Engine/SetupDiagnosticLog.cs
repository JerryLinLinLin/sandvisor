using System.Globalization;
using System.Text;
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

    public static string LogFilePath => s_activeLogPath;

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
        if (string.IsNullOrWhiteSpace(message) && exception is null)
        {
            return;
        }

        string entry = FormatEntry(levelTag, message, exception);
        byte[] entryBytes = s_utf8NoBom.GetBytes(entry + Environment.NewLine);

        lock (s_writeLock)
        {
            try
            {
                if (!IsLogPathSafeLocked())
                {
                    return;
                }

                if (!Directory.Exists(s_dataRoot)
                    && PipeSecurityHelper.IsCurrentProcessElevatedAdmin())
                {
                    _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
                        s_dataRoot,
                        quarantineUntrustedExisting: false,
                        takeOwnershipIfExistingRealDirectory: false);
                }

                Directory.CreateDirectory(s_logsDirectory);

                if (DirectoryAclHelper.IsDirectoryReparsePoint(s_logsDirectory)
                    || IsFileReparsePoint(s_activeLogPath))
                {
                    return;
                }

                RotateIfNeededLocked(entryBytes.Length);

                if (IsFileReparsePoint(s_activeLogPath))
                {
                    return;
                }

                using var stream = new FileStream(
                    s_activeLogPath,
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

    private static bool IsLogPathSafeLocked()
    {
        if (DirectoryAclHelper.IsDirectoryReparsePoint(s_dataRoot)
            || DirectoryAclHelper.IsDirectoryReparsePoint(s_logsDirectory)
            || IsFileReparsePoint(s_activeLogPath))
        {
            return false;
        }

        if (Directory.Exists(s_dataRoot)
            && PipeSecurityHelper.IsCurrentProcessElevatedAdmin()
            && !DirectoryAclHelper.IsOwnedByAdminOrSystem(s_dataRoot))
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

    private static void RotateIfNeededLocked(int incomingBytes)
    {
        if (!File.Exists(s_activeLogPath))
        {
            return;
        }

        long currentLength;
        try
        {
            currentLength = new FileInfo(s_activeLogPath).Length;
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
        string archivePath = Path.Combine(s_logsDirectory, $"{FilePrefix}-{stamp}.log");

        try
        {
            File.Move(s_activeLogPath, archivePath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            try
            {
                using var truncate = new FileStream(
                    s_activeLogPath,
                    FileMode.Truncate,
                    FileAccess.Write,
                    FileShare.ReadWrite | FileShare.Delete);
            }
            catch (Exception truncateEx) when (truncateEx is IOException or UnauthorizedAccessException)
            {
            }
        }

        PruneArchivedFilesLocked();
    }

    private static void PruneArchivedFilesLocked()
    {
        try
        {
            string[] files = Directory.GetFiles(s_logsDirectory, $"{FilePrefix}*.log", SearchOption.TopDirectoryOnly);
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

        if (!string.IsNullOrWhiteSpace(message))
        {
            sb.Append(SanitizeInlineText(message));
        }

        if (exception is not null)
        {
            if (!string.IsNullOrWhiteSpace(message))
            {
                sb.Append(" | ");
            }

            sb.Append(exception.GetType().FullName);
            sb.Append(": ");
            sb.Append(SanitizeInlineText(exception.Message));
            sb.Append(" (HResult=0x");
            sb.Append(exception.HResult.ToString("X8", CultureInfo.InvariantCulture));
            sb.Append(')');

            if (!string.IsNullOrWhiteSpace(exception.StackTrace))
            {
                sb.AppendLine();
                sb.Append(exception.StackTrace);
            }
        }

        return sb.ToString();
    }

    private static string SanitizeInlineText(string text)
    {
        return text.Replace("\r\n", "\\n", StringComparison.Ordinal)
            .Replace('\r', ' ')
            .Replace('\n', ' ')
            .Trim();
    }
}
