using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.Service.Diagnostics;

/// <summary>
/// <see cref="ILoggerProvider"/> bridging <see cref="ILogger"/> writes from
/// <c>Sandvisor.Service</c> into a dynamic, size-capped <see cref="RollingDiagnosticLogger"/>
/// under <c>&lt;DataRootPath&gt;\logs\service.log</c>.
/// </summary>
public sealed class RollingFileLoggerProvider : ILoggerProvider
{
    private sealed class RollingFileLogger(string categoryName, RollingDiagnosticLogger sink) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state)
            where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel)
        {
            return TryMapSeverity(logLevel, out DiagnosticLogSeverity severity)
                && sink.IsEnabled(severity);
        }

        public void Log<TState>(
            LogLevel logLevel,
            EventId eventId,
            TState state,
            Exception? exception,
            Func<TState, Exception?, string> formatter)
        {
            if (!TryMapSeverity(logLevel, out DiagnosticLogSeverity severity)
                || !sink.IsEnabled(severity))
            {
                return;
            }

            ArgumentNullException.ThrowIfNull(formatter);
            string message = formatter(state, exception);
            if (string.IsNullOrWhiteSpace(message) && exception is null)
            {
                return;
            }

            sink.Write(severity, categoryName, message, exception);
        }
    }

    private readonly RollingDiagnosticLogger _diagnosticLogger;
    private readonly ConcurrentDictionary<string, RollingFileLogger> _loggers = new(StringComparer.Ordinal);
    private int _disposed;

    public RollingFileLoggerProvider(string dataRootPath, bool debugEnabled = false)
    {
        _diagnosticLogger = new RollingDiagnosticLogger(
            DiagnosticLogPaths.GetServiceLogsDirectory(dataRootPath),
            "service",
            debugEnabled: debugEnabled);
    }

    public bool IsDebugEnabled => _diagnosticLogger.IsDebugEnabled;

    public string ActiveLogPath => _diagnosticLogger.ActiveLogPath;

    public string LogDirectory => _diagnosticLogger.LogDirectory;

    public void SetDebugEnabled(bool enabled)
    {
        _diagnosticLogger.SetDebugEnabled(enabled);
    }

    public ILogger CreateLogger(string categoryName)
    {
        string normalizedCategory = string.IsNullOrWhiteSpace(categoryName) ? "General" : categoryName.Trim();
        return _loggers.GetOrAdd(
            normalizedCategory,
            static (name, sink) => new RollingFileLogger(name, sink),
            _diagnosticLogger);
    }

    public void RecordUnhandledError(
        string category,
        string message,
        Exception? exception = null,
        bool isCritical = true)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        _diagnosticLogger.Write(
            isCritical ? DiagnosticLogSeverity.Critical : DiagnosticLogSeverity.Error,
            category,
            message,
            exception);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        _loggers.Clear();
        _diagnosticLogger.Dispose();
    }

    private static bool TryMapSeverity(LogLevel logLevel, out DiagnosticLogSeverity severity)
    {
        switch (logLevel)
        {
            case LogLevel.Trace:
            case LogLevel.Debug:
                severity = DiagnosticLogSeverity.Debug;
                return true;
            case LogLevel.Information:
                severity = DiagnosticLogSeverity.Info;
                return true;
            case LogLevel.Warning:
                severity = DiagnosticLogSeverity.Warning;
                return true;
            case LogLevel.Error:
                severity = DiagnosticLogSeverity.Error;
                return true;
            case LogLevel.Critical:
                severity = DiagnosticLogSeverity.Critical;
                return true;
            default:
                severity = DiagnosticLogSeverity.Info;
                return false;
        }
    }
}
