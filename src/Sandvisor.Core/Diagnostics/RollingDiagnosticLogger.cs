using System.Globalization;
using System.Text;

namespace Sandvisor.Core.Diagnostics;

public enum DiagnosticLogSeverity
{
    Debug = 0,
    Info = 1,
    Warning = 2,
    Error = 3,
    Critical = 4,
}

/// <summary>
/// Thread-safe, Native AOT-compatible size-capped rolling file logger shared across
/// Sandvisor host processes. In Standard mode only Warning/Error/Critical events are
/// written; in Debug mode full Debug/Info diagnostics are also persisted without
/// polluting the interactive Activity timeline.
/// </summary>
public sealed class RollingDiagnosticLogger : IDisposable
{
    public const long DefaultMaxFileBytes = 5L * 1024 * 1024;
    public const int DefaultMaxRetainedFiles = 8;

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly Lock _writeLock = new();
    private readonly string _logDirectory;
    private readonly string _filePrefix;
    private readonly long _maxFileBytes;
    private readonly int _maxRetainedFiles;

    private StreamWriter? _writer;
    private long _currentFileBytes;
    private bool _debugEnabled;
    private bool _disposed;

    public RollingDiagnosticLogger(
        string logDirectory,
        string filePrefix,
        bool debugEnabled = false,
        long maxFileBytes = DefaultMaxFileBytes,
        int maxRetainedFiles = DefaultMaxRetainedFiles)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(logDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(filePrefix);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxFileBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxRetainedFiles);

        _logDirectory = logDirectory.Trim();
        _filePrefix = DiagnosticLogPaths.SanitizeFileToken(filePrefix, "sandvisor");
        _maxFileBytes = maxFileBytes;
        _maxRetainedFiles = maxRetainedFiles;
        _debugEnabled = debugEnabled;
        ActiveLogPath = Path.Combine(_logDirectory, $"{_filePrefix}.log");
    }

    public string LogDirectory => _logDirectory;

    public string FilePrefix => _filePrefix;

    public string ActiveLogPath { get; }

    public bool IsDebugEnabled => Volatile.Read(ref _debugEnabled);

    public void SetDebugEnabled(bool enabled)
    {
        Volatile.Write(ref _debugEnabled, enabled);
    }

    public bool IsEnabled(DiagnosticLogSeverity severity)
    {
        if (Volatile.Read(ref _disposed))
        {
            return false;
        }

        return severity >= DiagnosticLogSeverity.Warning || Volatile.Read(ref _debugEnabled);
    }

    public void Debug(string category, string message)
    {
        Write(DiagnosticLogSeverity.Debug, category, message);
    }

    public void Info(string category, string message)
    {
        Write(DiagnosticLogSeverity.Info, category, message);
    }

    public void Warning(string category, string message, Exception? exception = null)
    {
        Write(DiagnosticLogSeverity.Warning, category, message, exception);
    }

    public void Error(string category, string message, Exception? exception = null)
    {
        Write(DiagnosticLogSeverity.Error, category, message, exception);
    }

    public void Critical(string category, string message, Exception? exception = null)
    {
        Write(DiagnosticLogSeverity.Critical, category, message, exception);
    }

    public void Write(
        DiagnosticLogSeverity severity,
        string category,
        string message,
        Exception? exception = null)
    {
        if (!IsEnabled(severity))
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(message) && exception is null)
        {
            return;
        }

        string formattedLine = FormatEntry(severity, category, message, exception);

        lock (_writeLock)
        {
            if (_disposed)
            {
                return;
            }

            try
            {
                EnsureWriterLocked();
                if (_writer is null)
                {
                    return;
                }

                int byteCount = s_utf8NoBom.GetByteCount(formattedLine) + Environment.NewLine.Length;
                if (_currentFileBytes > 0 && _currentFileBytes + byteCount > _maxFileBytes)
                {
                    RotateActiveFileLocked();
                    EnsureWriterLocked();
                    if (_writer is null)
                    {
                        return;
                    }
                }

                _writer.WriteLine(formattedLine);
                _writer.Flush();
                _currentFileBytes += byteCount;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
            {
                CloseWriterLocked();
            }
        }
    }

    public static void PrunePrefixFiles(string logDirectory, string filePrefix, int maxFilesToKeep)
    {
        if (string.IsNullOrWhiteSpace(logDirectory)
            || string.IsNullOrWhiteSpace(filePrefix)
            || maxFilesToKeep <= 0
            || !Directory.Exists(logDirectory))
        {
            return;
        }

        string normalizedPrefix = DiagnosticLogPaths.SanitizeFileToken(filePrefix, "sandvisor");
        try
        {
            string[] files = Directory.GetFiles(logDirectory, $"{normalizedPrefix}*.log", SearchOption.TopDirectoryOnly);
            if (files.Length <= maxFilesToKeep)
            {
                return;
            }

            List<(string Path, DateTime LastWriteUtc)> candidates = new(files.Length);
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
            for (int i = maxFilesToKeep; i < candidates.Count; i++)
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

    public void Dispose()
    {
        lock (_writeLock)
        {
            if (_disposed)
            {
                return;
            }

            _disposed = true;
            CloseWriterLocked();
        }
    }

    private void EnsureWriterLocked()
    {
        if (_writer is not null)
        {
            return;
        }

        Directory.CreateDirectory(_logDirectory);
        var stream = new FileStream(
            ActiveLogPath,
            FileMode.Append,
            FileAccess.Write,
            FileShare.ReadWrite | FileShare.Delete,
            bufferSize: 4096,
            FileOptions.None);
        _currentFileBytes = stream.Length;
        _writer = new StreamWriter(stream, s_utf8NoBom, bufferSize: 4096, leaveOpen: false);
    }

    private void RotateActiveFileLocked()
    {
        CloseWriterLocked();

        if (!File.Exists(ActiveLogPath))
        {
            _currentFileBytes = 0;
            return;
        }

        string stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
        string archivePath = Path.Combine(_logDirectory, $"{_filePrefix}-{stamp}.log");
        try
        {
            File.Move(ActiveLogPath, archivePath, overwrite: true);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // If another handle prevents rename, truncate in place on next open if possible.
            try
            {
                using var truncate = new FileStream(
                    ActiveLogPath,
                    FileMode.Truncate,
                    FileAccess.Write,
                    FileShare.ReadWrite | FileShare.Delete);
            }
            catch (Exception truncateEx) when (truncateEx is IOException or UnauthorizedAccessException)
            {
            }
        }

        _currentFileBytes = 0;
        PrunePrefixFiles(_logDirectory, _filePrefix, _maxRetainedFiles);
    }

    private void CloseWriterLocked()
    {
        if (_writer is not null)
        {
            try
            {
                _writer.Dispose();
            }
            catch (IOException)
            {
            }

            _writer = null;
        }
    }

    private static string FormatEntry(
        DiagnosticLogSeverity severity,
        string category,
        string message,
        Exception? exception)
    {
        string levelTag = severity switch
        {
            DiagnosticLogSeverity.Debug => "DBG",
            DiagnosticLogSeverity.Info => "INF",
            DiagnosticLogSeverity.Warning => "WRN",
            DiagnosticLogSeverity.Error => "ERR",
            DiagnosticLogSeverity.Critical => "CRT",
            _ => "INF",
        };

        string cleanCategory = string.IsNullOrWhiteSpace(category) ? "General" : category.Trim();
        string timestamp = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
        int pid = Environment.ProcessId;
        int tid = Environment.CurrentManagedThreadId;

        var sb = new StringBuilder(256);
        sb.Append(timestamp);
        sb.Append(" [");
        sb.Append(levelTag);
        sb.Append("] [pid=");
        sb.Append(pid.ToString(CultureInfo.InvariantCulture));
        sb.Append(" tid=");
        sb.Append(tid.ToString(CultureInfo.InvariantCulture));
        sb.Append("] [");
        sb.Append(cleanCategory);
        sb.Append("] ");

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
