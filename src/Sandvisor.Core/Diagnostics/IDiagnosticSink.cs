namespace Sandvisor.Core.Diagnostics;

/// <summary>
/// Zero-dependency diagnostic sink interface for <c>Sandvisor.Core</c> components,
/// avoiding NuGet logging dependencies in lean Native AOT executables (<c>Sandvisor.Cli</c>,
/// <c>Sandvisor.Setup</c>) while bridging cleanly to <c>ILogger</c> and <see cref="RollingDiagnosticLogger"/>.
/// </summary>
public interface IDiagnosticSink
{
    bool IsEnabled(DiagnosticLogSeverity severity);

    void Write(
        DiagnosticLogSeverity severity,
        string category,
        string message,
        Exception? exception = null);

    void LogDebug(string category, string message)
    {
        if (IsEnabled(DiagnosticLogSeverity.Debug))
        {
            Write(DiagnosticLogSeverity.Debug, category, message);
        }
    }

    void LogInfo(string category, string message)
    {
        if (IsEnabled(DiagnosticLogSeverity.Info))
        {
            Write(DiagnosticLogSeverity.Info, category, message);
        }
    }

    void LogWarning(string category, string message, Exception? exception = null)
    {
        if (IsEnabled(DiagnosticLogSeverity.Warning))
        {
            Write(DiagnosticLogSeverity.Warning, category, message, exception);
        }
    }

    void LogError(string category, string message, Exception? exception = null)
    {
        if (IsEnabled(DiagnosticLogSeverity.Error))
        {
            Write(DiagnosticLogSeverity.Error, category, message, exception);
        }
    }

    void LogCritical(string category, string message, Exception? exception = null)
    {
        if (IsEnabled(DiagnosticLogSeverity.Critical))
        {
            Write(DiagnosticLogSeverity.Critical, category, message, exception);
        }
    }
}
