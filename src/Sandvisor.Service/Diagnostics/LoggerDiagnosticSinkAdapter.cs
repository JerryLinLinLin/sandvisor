using Microsoft.Extensions.Logging;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.Service.Diagnostics;

/// <summary>
/// Lightweight adapter bridging <see cref="IDiagnosticSink"/> calls from zero-dependency
/// <c>Sandvisor.Core</c> components into <see cref="ILogger"/> / <see cref="ILoggerFactory"/>.
/// </summary>
public sealed class LoggerDiagnosticSinkAdapter : IDiagnosticSink
{
    private readonly ILoggerFactory? _loggerFactory;
    private readonly ILogger? _fallbackLogger;

    public LoggerDiagnosticSinkAdapter(ILoggerFactory loggerFactory)
    {
        ArgumentNullException.ThrowIfNull(loggerFactory);
        _loggerFactory = loggerFactory;
    }

    public LoggerDiagnosticSinkAdapter(ILogger logger)
    {
        ArgumentNullException.ThrowIfNull(logger);
        _fallbackLogger = logger;
    }

    public bool IsEnabled(DiagnosticLogSeverity severity)
    {
        ILogger logger = _fallbackLogger ?? _loggerFactory!.CreateLogger("Sandvisor.Core");
        return logger.IsEnabled(MapSeverity(severity));
    }

    public void Write(
        DiagnosticLogSeverity severity,
        string category,
        string message,
        Exception? exception = null)
    {
        LogLevel level = MapSeverity(severity);
        string effectiveCategory = string.IsNullOrWhiteSpace(category) ? "Sandvisor.Core" : $"Sandvisor.Core.{category.Trim()}";
        ILogger logger = _loggerFactory is not null
            ? _loggerFactory.CreateLogger(effectiveCategory)
            : _fallbackLogger!;
        if (!logger.IsEnabled(level))
        {
            return;
        }

        logger.Log(
            level,
            eventId: default,
            state: message,
            exception: exception,
            formatter: static (msg, _) => msg);
    }

    private static LogLevel MapSeverity(DiagnosticLogSeverity severity) => severity switch
    {
        DiagnosticLogSeverity.Debug => LogLevel.Debug,
        DiagnosticLogSeverity.Info => LogLevel.Information,
        DiagnosticLogSeverity.Warning => LogLevel.Warning,
        DiagnosticLogSeverity.Error => LogLevel.Error,
        DiagnosticLogSeverity.Critical => LogLevel.Critical,
        _ => LogLevel.Information,
    };
}
