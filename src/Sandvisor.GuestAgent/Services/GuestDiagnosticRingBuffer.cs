using System.Collections.Concurrent;
using System.Globalization;
using System.Text;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Thread-safe bounded in-memory diagnostic ring buffer for <c>Sandvisor.GuestAgent</c>.
/// Preserves the first <see cref="PinnedStartupCapacity"/> boot/initialization entries
/// permanently alongside a rolling tail of <see cref="DefaultCapacity"/> entries so
/// long sessions or Debug mode verbosity never evict boot, GPU-PV, ETW, or Plan 9 startup logs.
/// Captures <see cref="LogLevel.Information"/> and above by default, and also captures
/// <see cref="LogLevel.Debug"/>/<see cref="LogLevel.Trace"/> when debug logging is toggled on.
/// </summary>
public sealed class GuestDiagnosticRingBuffer : ILoggerProvider
{
    private sealed class RingBufferLogger(string categoryName, GuestDiagnosticRingBuffer buffer) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => buffer.IsLevelEnabled(logLevel);

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!buffer.IsLevelEnabled(logLevel))
            {
                return;
            }

            ArgumentNullException.ThrowIfNull(formatter);
            string message = formatter(state, exception);
            if (string.IsNullOrWhiteSpace(message) && exception is null)
            {
                return;
            }

            buffer.Append(logLevel, categoryName, message, exception);
        }
    }

    public const int DefaultCapacity = 1500;
    public const int DefaultPinnedStartupCapacity = 64;
    public const int DefaultRailExecTailBytes = 65536;
    private const int MaxEntryChars = 6144;

    private readonly Lock _bufferLock = new();
    private readonly List<string> _pinnedStartupEntries;
    private readonly int _pinnedStartupCapacity;
    private readonly string[] _entries;
    private readonly ConcurrentDictionary<string, RingBufferLogger> _loggers = new(StringComparer.Ordinal);

    private long _totalAppended;
    private int _writeIndex;
    private int _count;
    private bool _debugEnabled;
    private int _disposed;

    public GuestDiagnosticRingBuffer(
        int capacity = DefaultCapacity,
        bool debugEnabled = false,
        int pinnedStartupCapacity = DefaultPinnedStartupCapacity)
    {
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(capacity);
        ArgumentOutOfRangeException.ThrowIfNegative(pinnedStartupCapacity);

        _entries = new string[capacity];
        _pinnedStartupCapacity = Math.Min(pinnedStartupCapacity, capacity);
        _pinnedStartupEntries = new List<string>(_pinnedStartupCapacity);
        _debugEnabled = debugEnabled;
    }

    public bool IsDebugEnabled => Volatile.Read(ref _debugEnabled);

    public int Capacity => _entries.Length;

    public int PinnedStartupCapacity => _pinnedStartupCapacity;

    public void SetDebugEnabled(bool enabled)
    {
        Volatile.Write(ref _debugEnabled, enabled);
    }

    public bool IsLevelEnabled(LogLevel logLevel)
    {
        if (Volatile.Read(ref _disposed) != 0 || logLevel == LogLevel.None)
        {
            return false;
        }

        return logLevel >= LogLevel.Information || Volatile.Read(ref _debugEnabled);
    }

    public void Append(
        LogLevel logLevel,
        string category,
        string message,
        Exception? exception = null)
    {
        if (!IsLevelEnabled(logLevel))
        {
            return;
        }

        if (string.IsNullOrWhiteSpace(message) && exception is null)
        {
            return;
        }

        string formatted = FormatEntry(logLevel, category, message, exception);

        lock (_bufferLock)
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                return;
            }

            if (_pinnedStartupEntries.Count < _pinnedStartupCapacity)
            {
                _pinnedStartupEntries.Add(formatted);
            }
            else
            {
                _entries[_writeIndex] = formatted;
                _writeIndex = (_writeIndex + 1) % _entries.Length;
                if (_count < _entries.Length)
                {
                    _count++;
                }
            }

            _totalAppended++;
        }
    }

    public void GetSplitSnapshot(
        out IReadOnlyList<string> pinnedStartupEntries,
        out IReadOnlyList<string> rollingTailEntries,
        out long evictedCount)
    {
        lock (_bufferLock)
        {
            pinnedStartupEntries = _pinnedStartupEntries.Count > 0 ? [.. _pinnedStartupEntries] : [];
            if (_count == 0)
            {
                rollingTailEntries = [];
                evictedCount = 0;
                return;
            }

            var tail = new List<string>(_count);
            int startIndex = _count < _entries.Length ? 0 : _writeIndex;
            for (int i = 0; i < _count; i++)
            {
                tail.Add(_entries[(startIndex + i) % _entries.Length]);
            }

            rollingTailEntries = tail;
            long retained = _pinnedStartupEntries.Count + _count;
            evictedCount = Math.Max(0L, _totalAppended - retained);
        }
    }

    public IReadOnlyList<string> GetSnapshot()
    {
        GetSplitSnapshot(out IReadOnlyList<string> pinned, out IReadOnlyList<string> tail, out _);
        if (pinned.Count == 0)
        {
            return tail;
        }

        if (tail.Count == 0)
        {
            return pinned;
        }

        var combined = new List<string>(pinned.Count + tail.Count);
        combined.AddRange(pinned);
        combined.AddRange(tail);
        return combined;
    }

    public ILogger CreateLogger(string categoryName)
    {
        string normalized = string.IsNullOrWhiteSpace(categoryName) ? "General" : categoryName.Trim();
        return _loggers.GetOrAdd(
            normalized,
            static (name, owner) => new RingBufferLogger(name, owner),
            this);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _loggers.Clear();
    }

    public static string ReadRailExecLogTail(
        int maxBytes = DefaultRailExecTailBytes,
        IReadOnlyList<string>? extraCandidatePaths = null)
    {
        if (maxBytes <= 0)
        {
            return string.Empty;
        }

        List<(string Path, DateTime LastWriteUtc)> existingFiles = DiscoverRailExecLogFiles(extraCandidatePaths);
        if (existingFiles.Count == 0)
        {
            return string.Empty;
        }

        existingFiles.Sort(static (left, right) => right.LastWriteUtc.CompareTo(left.LastWriteUtc));

        var sb = new StringBuilder();
        int remainingBytes = maxBytes;

        for (int i = 0; i < existingFiles.Count && remainingBytes > 0; i++)
        {
            string path = existingFiles[i].Path;
            string? tail = TryReadFileTail(path, remainingBytes, out int bytesRead);
            if (string.IsNullOrWhiteSpace(tail))
            {
                continue;
            }

            if (sb.Length > 0)
            {
                sb.AppendLine();
            }

            sb.Append("--- ");
            sb.Append(path);
            sb.AppendLine(" ---");
            sb.AppendLine(tail.TrimEnd());
            remainingBytes = Math.Max(0, remainingBytes - Math.Max(1, bytesRead));
        }

        return sb.ToString().TrimEnd();
    }

    private static List<(string Path, DateTime LastWriteUtc)> DiscoverRailExecLogFiles(
        IReadOnlyList<string>? extraCandidatePaths)
    {
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var discovered = new List<(string Path, DateTime LastWriteUtc)>();

        void TryAddCandidate(string? candidatePath)
        {
            if (string.IsNullOrWhiteSpace(candidatePath))
            {
                return;
            }

            string fullPath;
            try
            {
                fullPath = Path.GetFullPath(candidatePath.Trim());
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                return;
            }

            if (!seen.Add(fullPath))
            {
                return;
            }

            try
            {
                if (File.Exists(fullPath))
                {
                    discovered.Add((fullPath, File.GetLastWriteTimeUtc(fullPath)));
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
            }
        }

        if (extraCandidatePaths is { Count: > 0 })
        {
            for (int i = 0; i < extraCandidatePaths.Count; i++)
            {
                TryAddCandidate(extraCandidatePaths[i]);
            }
        }

        return discovered;
    }

    private static string? TryReadFileTail(string path, int maxBytes, out int bytesRead)
    {
        bytesRead = 0;
        try
        {
            using var stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 4096,
                FileOptions.SequentialScan);

            long fileLength = stream.Length;
            if (fileLength <= 0)
            {
                return null;
            }

            bool truncated = fileLength > maxBytes;
            int toRead = (int)Math.Min(fileLength, maxBytes);
            if (truncated)
            {
                stream.Seek(fileLength - toRead, SeekOrigin.Begin);
            }

            byte[] buffer = new byte[toRead];
            int totalRead = 0;
            while (totalRead < toRead)
            {
                int read = stream.Read(buffer, totalRead, toRead - totalRead);
                if (read <= 0)
                {
                    break;
                }

                totalRead += read;
            }

            bytesRead = totalRead;
            if (totalRead == 0)
            {
                return null;
            }

            string text = Encoding.UTF8.GetString(buffer, 0, totalRead);
            if (truncated)
            {
                int firstNewLine = text.IndexOf('\n');
                if (firstNewLine >= 0 && firstNewLine + 1 < text.Length)
                {
                    text = text[(firstNewLine + 1)..];
                }

                text = "[... truncated older rail-exec log entries ...]" + Environment.NewLine + text;
            }

            return text;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return null;
        }
    }

    private static string FormatEntry(
        LogLevel logLevel,
        string category,
        string message,
        Exception? exception)
    {
        string levelTag = logLevel switch
        {
            LogLevel.Trace or LogLevel.Debug => "DBG",
            LogLevel.Information => "INF",
            LogLevel.Warning => "WRN",
            LogLevel.Error => "ERR",
            LogLevel.Critical => "CRT",
            _ => "INF",
        };

        string cleanCategory = string.IsNullOrWhiteSpace(category) ? "General" : category.Trim();
        string timestamp = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ss.fffZ", CultureInfo.InvariantCulture);

        var sb = new StringBuilder(200);
        sb.Append(timestamp);
        sb.Append(" [");
        sb.Append(levelTag);
        sb.Append("] [");
        sb.Append(cleanCategory);
        sb.Append("] ");

        bool hasMessage = !string.IsNullOrWhiteSpace(message);
        if (hasMessage)
        {
            sb.Append(DiagnosticExceptionFormatter.SanitizeInlineText(message));
        }

        if (exception is not null)
        {
            DiagnosticExceptionFormatter.AppendException(sb, exception, includeLeadingSeparator: hasMessage);
        }

        string formatted = sb.ToString();
        if (formatted.Length > MaxEntryChars)
        {
            formatted = formatted[..MaxEntryChars] + " [...entry truncated]";
        }

        return formatted;
    }
}
