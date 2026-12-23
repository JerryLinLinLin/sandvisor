using System.ComponentModel;
using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;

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
/// Sandvisor host processes. In Standard mode low-frequency <see cref="DiagnosticLogSeverity.Info"/>
/// lifecycle milestones plus all Warning/Error/Critical events are persisted; in Debug mode
/// full Debug diagnostics are also recorded without polluting the interactive Activity timeline.
/// </summary>
public sealed class RollingDiagnosticLogger : IDiagnosticSink, IDisposable
{
    private readonly record struct DeduplicationKey(
        DiagnosticLogSeverity Severity,
        string Category,
        string Message,
        string? ExceptionType,
        int ExceptionHResult);

    public const long DefaultMaxFileBytes = 5L * 1024 * 1024;
    public const int DefaultMaxRetainedFiles = 8;
    public static readonly TimeSpan DefaultDeduplicationWindow = TimeSpan.FromSeconds(5);

    private const int MaxSuppressedBeforeCheckpoint = 1000;
    private const int MaxMessageChars = 16_384;
    private const int MaxExceptionChars = 16_384;
    private const uint FileWriteData = 0x00000002u;
    private const uint FileAppendData = 0x00000004u;
    private const uint OpenAlways = 4u;

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly Lock _writeLock = new();
    private readonly string _logDirectory;
    private readonly string _filePrefix;
    private readonly long _maxFileBytes;
    private readonly int _maxRetainedFiles;
    private readonly TimeSpan _deduplicationWindow;

    private StreamWriter? _writer;
    private long _currentFileBytes;
    private DeduplicationKey? _lastKey;
    private DateTimeOffset _lastWindowStartUtc;
    private DateTimeOffset _lastEntryUtc;
    private int _suppressedDuplicates;
    private bool _debugEnabled;
    private bool _disposed;

    public RollingDiagnosticLogger(
        string logDirectory,
        string filePrefix,
        bool debugEnabled = false,
        long maxFileBytes = DefaultMaxFileBytes,
        int maxRetainedFiles = DefaultMaxRetainedFiles,
        TimeSpan? deduplicationWindow = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(logDirectory);
        ArgumentException.ThrowIfNullOrWhiteSpace(filePrefix);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxFileBytes);
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxRetainedFiles);

        _logDirectory = logDirectory.Trim();
        _filePrefix = DiagnosticLogPaths.SanitizeFileToken(filePrefix, "sandvisor");
        _maxFileBytes = maxFileBytes;
        _maxRetainedFiles = maxRetainedFiles;
        _deduplicationWindow = deduplicationWindow ?? DefaultDeduplicationWindow;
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

        return severity >= DiagnosticLogSeverity.Info || Volatile.Read(ref _debugEnabled);
    }

    public void Debug(string category, string message)
    {
        Write(DiagnosticLogSeverity.Debug, category, message);
    }

    public void Debug(
        string category,
        [InterpolatedStringHandlerArgument("")] ref DiagnosticLogInterpolatedStringHandler message)
    {
        if (message.IsEnabled)
        {
            Write(DiagnosticLogSeverity.Debug, category, message.ToStringAndClear());
        }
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

        string cleanCategory = string.IsNullOrWhiteSpace(category) ? "General" : category.Trim();
        string normalizedMessage = string.IsNullOrWhiteSpace(message)
            ? string.Empty
            : TruncateBounded(message, MaxMessageChars);
        DateTimeOffset nowUtc = DateTimeOffset.UtcNow;

        var dedupKey = new DeduplicationKey(
            severity,
            cleanCategory,
            normalizedMessage,
            exception?.GetType().FullName,
            exception?.HResult ?? 0);

        string? formattedLine = null;

        lock (_writeLock)
        {
            if (_disposed)
            {
                return;
            }

            if (_deduplicationWindow > TimeSpan.Zero
                && severity != DiagnosticLogSeverity.Critical
                && _lastKey.HasValue
                && _lastKey.Value.Equals(dedupKey)
                && (nowUtc - _lastWindowStartUtc) <= _deduplicationWindow)
            {
                _suppressedDuplicates++;
                _lastEntryUtc = nowUtc;

                if (_suppressedDuplicates >= MaxSuppressedBeforeCheckpoint)
                {
                    FlushSuppressedSummaryLocked(nowUtc);
                    _lastWindowStartUtc = nowUtc;
                }

                return;
            }

            if (_suppressedDuplicates > 0)
            {
                FlushSuppressedSummaryLocked(nowUtc);
            }

            _lastKey = dedupKey;
            _lastWindowStartUtc = nowUtc;
            _lastEntryUtc = nowUtc;

            formattedLine ??= FormatEntry(nowUtc, severity, cleanCategory, normalizedMessage, exception);
            WriteFormattedLineLocked(formattedLine);
        }
    }

    public void Flush()
    {
        lock (_writeLock)
        {
            if (_disposed)
            {
                return;
            }

            if (_suppressedDuplicates > 0)
            {
                FlushSuppressedSummaryLocked(DateTimeOffset.UtcNow);
            }

            FlushWriterLocked();
        }
    }

    public static void PrunePrefixFiles(string logDirectory, string filePrefix, int maxFilesToKeep)
    {
        if (string.IsNullOrWhiteSpace(logDirectory)
            || string.IsNullOrWhiteSpace(filePrefix)
            || maxFilesToKeep <= 0
            || !Directory.Exists(logDirectory)
            || !IsLogTailSafe(logDirectory, filePath: null))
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
                    if ((File.GetAttributes(files[i]) & FileAttributes.ReparsePoint) != 0)
                    {
                        continue;
                    }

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
                    if (!IsLogTailSafe(logDirectory, candidates[i].Path))
                    {
                        continue;
                    }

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

            if (_suppressedDuplicates > 0)
            {
                FlushSuppressedSummaryLocked(DateTimeOffset.UtcNow);
            }

            _disposed = true;
            CloseWriterLocked();
        }
    }

    private void FlushSuppressedSummaryLocked(DateTimeOffset nowUtc)
    {
        int count = _suppressedDuplicates;
        if (count <= 0 || !_lastKey.HasValue)
        {
            _suppressedDuplicates = 0;
            return;
        }

        DeduplicationKey key = _lastKey.Value;
        _suppressedDuplicates = 0;

        string summaryMessage = string.Create(
            CultureInfo.InvariantCulture,
            $"[suppressed {count} duplicate {(count == 1 ? "entry" : "entries")} between {_lastWindowStartUtc:HH:mm:ss.fff}Z and {_lastEntryUtc:HH:mm:ss.fff}Z] {DiagnosticExceptionFormatter.TruncateSingleLine(key.Message, 160)}");
        string summaryLine = FormatEntry(nowUtc, key.Severity, key.Category, summaryMessage, exception: null);
        WriteFormattedLineLocked(summaryLine);
    }

    private void WriteFormattedLineLocked(string formattedLine)
    {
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
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException or Win32Exception)
        {
            CloseWriterLocked();
        }
    }

    private void FlushWriterLocked()
    {
        if (_writer is null)
        {
            return;
        }

        try
        {
            _writer.Flush();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ObjectDisposedException)
        {
            CloseWriterLocked();
        }
    }

    private void EnsureWriterLocked()
    {
        if (_writer is not null)
        {
            return;
        }

        if (!IsLogTailSafe(_logDirectory, ActiveLogPath))
        {
            return;
        }

        Directory.CreateDirectory(_logDirectory);
        if (!IsLogTailSafe(_logDirectory, ActiveLogPath))
        {
            return;
        }

        string? resolvedLogDir = TryResolveVerifiedLogDirectory(_logDirectory);
        if (string.IsNullOrEmpty(resolvedLogDir))
        {
            return;
        }

        SafeFileHandle? fileHandle = OpenVerifiedLogFileHandle(
            ActiveLogPath,
            resolvedLogDir,
            desiredAccess: FileAppendData | PipeSecurityNative.FileReadAttributes | PipeSecurityNative.Synchronize,
            creationDisposition: OpenAlways,
            out long fileLength);
        if (fileHandle is null)
        {
            return;
        }

        try
        {
            var stream = new FileStream(fileHandle, FileAccess.Write, bufferSize: 4096, isAsync: false);
            _currentFileBytes = fileLength;
            _writer = new StreamWriter(stream, s_utf8NoBom, bufferSize: 4096, leaveOpen: false);
        }
        catch
        {
            fileHandle.Dispose();
            throw;
        }
    }

    private void RotateActiveFileLocked()
    {
        CloseWriterLocked();

        if (!IsLogTailSafe(_logDirectory, ActiveLogPath) || !File.Exists(ActiveLogPath))
        {
            _currentFileBytes = 0;
            return;
        }

        string stamp = DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fff", CultureInfo.InvariantCulture);
        string archivePath = Path.Combine(_logDirectory, $"{_filePrefix}-{stamp}.log");
        bool moved = false;

        if (IsLogTailSafe(_logDirectory, archivePath))
        {
            try
            {
                File.Move(ActiveLogPath, archivePath, overwrite: true);
                moved = true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }

        if (!moved)
        {
            // If another handle prevents rename, truncate in place ONLY after verifying the opened
            // non-reparse handle resolves inside our verified log directory.
            try
            {
                string? resolvedLogDir = TryResolveVerifiedLogDirectory(_logDirectory);
                if (!string.IsNullOrEmpty(resolvedLogDir))
                {
                    SafeFileHandle? truncateHandle = OpenVerifiedLogFileHandle(
                        ActiveLogPath,
                        resolvedLogDir,
                        desiredAccess: FileWriteData | PipeSecurityNative.FileReadAttributes | PipeSecurityNative.Synchronize,
                        creationDisposition: PipeSecurityNative.OpenExisting,
                        out _);
                    if (truncateHandle is not null)
                    {
                        using (truncateHandle)
                        using (var truncate = new FileStream(truncateHandle, FileAccess.Write, bufferSize: 4096, isAsync: false))
                        {
                            truncate.SetLength(0);
                        }
                    }
                }
            }
            catch (Exception truncateEx) when (truncateEx is IOException or UnauthorizedAccessException or Win32Exception)
            {
            }
        }

        _currentFileBytes = 0;
        PrunePrefixFiles(_logDirectory, _filePrefix, _maxRetainedFiles);
    }

    internal static bool IsLogTailSafe(string logDirectory, string? filePath)
    {
        try
        {
            string fullDir = Path.GetFullPath(logDirectory).TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (Directory.Exists(fullDir) && (File.GetAttributes(fullDir) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            // Check Sandvisor's own immediate parent segment (e.g. ...\Sandvisor\logs) without
            // flagging user-customized symlinked %LOCALAPPDATA% or %TEMP% roots.
            string? parentDir = Path.GetDirectoryName(fullDir);
            if (!string.IsNullOrEmpty(parentDir)
                && string.Equals(Path.GetFileName(parentDir), "Sandvisor", StringComparison.OrdinalIgnoreCase)
                && Directory.Exists(parentDir)
                && (File.GetAttributes(parentDir) & FileAttributes.ReparsePoint) != 0)
            {
                return false;
            }

            if (!string.IsNullOrWhiteSpace(filePath) && Path.Exists(filePath))
            {
                FileAttributes fileAttrs = File.GetAttributes(filePath);
                if ((fileAttrs & (FileAttributes.ReparsePoint | FileAttributes.Directory)) != 0)
                {
                    return false;
                }
            }

            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    internal static string? TryResolveVerifiedLogDirectory(string logDirectory)
    {
        using SafeFileHandle dirHandle = PipeSecurityNative.CreateFileW(
            logDirectory,
            PipeSecurityNative.FileReadAttributes,
            PipeSecurityNative.FileShareRead | PipeSecurityNative.FileShareWrite | PipeSecurityNative.FileShareDelete,
            nint.Zero,
            PipeSecurityNative.OpenExisting,
            PipeSecurityNative.FileFlagBackupSemantics | PipeSecurityNative.FileFlagOpenReparsePoint,
            nint.Zero);

        if (dirHandle.IsInvalid)
        {
            return null;
        }

        if (!PipeSecurityNative.GetFileInformationByHandle(dirHandle, out BY_HANDLE_FILE_INFORMATION dirInfo))
        {
            return null;
        }

        if ((dirInfo.dwFileAttributes & PipeSecurityNative.FileAttributeReparsePoint) != 0
            || (dirInfo.dwFileAttributes & PipeSecurityNative.FileAttributeDirectory) == 0)
        {
            return null;
        }

        try
        {
            return PipeSecurityHelper.ResolveFinalPathByHandle(dirHandle)
                .TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception)
        {
            return null;
        }
    }

    internal static SafeFileHandle? OpenVerifiedLogFileHandle(
        string filePath,
        string resolvedLogDir,
        uint desiredAccess,
        uint creationDisposition,
        out long fileLength)
    {
        fileLength = 0;
        SafeFileHandle handle = PipeSecurityNative.CreateFileW(
            filePath,
            desiredAccess,
            PipeSecurityNative.FileShareRead | PipeSecurityNative.FileShareWrite | PipeSecurityNative.FileShareDelete,
            nint.Zero,
            creationDisposition,
            PipeSecurityNative.FileAttributeNormal | PipeSecurityNative.FileFlagOpenReparsePoint,
            nint.Zero);

        if (handle.IsInvalid)
        {
            handle.Dispose();
            return null;
        }

        try
        {
            if (PipeSecurityNative.GetFileType(handle) != PipeSecurityNative.FileTypeDisk)
            {
                handle.Dispose();
                return null;
            }

            if (!PipeSecurityNative.GetFileInformationByHandle(handle, out BY_HANDLE_FILE_INFORMATION fileInfo))
            {
                handle.Dispose();
                return null;
            }

            if ((fileInfo.dwFileAttributes & (PipeSecurityNative.FileAttributeReparsePoint | PipeSecurityNative.FileAttributeDirectory)) != 0)
            {
                handle.Dispose();
                return null;
            }

            string resolvedFile = PipeSecurityHelper.ResolveFinalPathByHandle(handle);
            string? resolvedParent = Path.GetDirectoryName(resolvedFile)
                ?.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            if (string.IsNullOrEmpty(resolvedParent)
                || !string.Equals(resolvedParent, resolvedLogDir, StringComparison.OrdinalIgnoreCase))
            {
                handle.Dispose();
                return null;
            }

            fileLength = ((long)fileInfo.nFileSizeHigh << 32) | fileInfo.nFileSizeLow;
            return handle;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception)
        {
            handle.Dispose();
            return null;
        }
    }

    private static string TruncateBounded(string text, int maxChars)
    {
        if (text.Length <= maxChars)
        {
            return text;
        }

        return string.Concat(text.AsSpan(0, maxChars), "...[truncated]");
    }

    private void CloseWriterLocked()
    {
        if (_writer is not null)
        {
            try
            {
                _writer.Flush();
                _writer.Dispose();
            }
            catch (Exception ex) when (ex is IOException or ObjectDisposedException)
            {
            }

            _writer = null;
        }
    }

    private static string FormatEntry(
        DateTimeOffset timestampUtc,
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

        string timestamp = timestampUtc.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);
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
        sb.Append(category);
        sb.Append("] ");

        bool hasMessage = !string.IsNullOrWhiteSpace(message);
        if (hasMessage)
        {
            sb.Append(DiagnosticExceptionFormatter.SanitizeInlineText(message));
        }

        if (exception is not null)
        {
            int startLength = sb.Length;
            DiagnosticExceptionFormatter.AppendException(sb, exception, includeLeadingSeparator: hasMessage);
            if (sb.Length - startLength > MaxExceptionChars)
            {
                sb.Length = startLength + MaxExceptionChars;
                sb.Append("...[truncated]");
            }
        }

        return sb.ToString();
    }
}
