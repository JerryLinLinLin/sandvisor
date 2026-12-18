using System.Globalization;
using System.Text;
using Avalonia.Logging;
using Avalonia.Threading;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.App.Services;

/// <summary>
/// Avalonia-specific diagnostic hooks for the on-demand <c>--ui</c> process and RAIL worker.
/// Kept strictly separate from <see cref="AppDiagnostics"/> so the thin Win32 tray host never
/// loads Avalonia assemblies.
/// </summary>
internal static class AvaloniaDiagnosticsBridge
{
    private sealed class AvaloniaLogSinkAdapter : ILogSink
    {
        [ThreadStatic]
        private static bool t_inLogCall;

        public bool IsEnabled(LogEventLevel level, string area)
        {
            if (t_inLogCall)
            {
                return false;
            }

            if (level >= LogEventLevel.Warning)
            {
                return true;
            }

            return AppDiagnostics.IsDebugEnabled && level >= LogEventLevel.Debug;
        }

        public void Log(LogEventLevel level, string area, object? source, string messageTemplate)
        {
            LogCore(level, area, source, messageTemplate, null);
        }

        public void Log(
            LogEventLevel level,
            string area,
            object? source,
            string messageTemplate,
            params object?[] propertyValues)
        {
            LogCore(level, area, source, messageTemplate, propertyValues);
        }

        private static void LogCore(
            LogEventLevel level,
            string area,
            object? source,
            string messageTemplate,
            object?[]? propertyValues)
        {
            if (t_inLogCall)
            {
                return;
            }

            t_inLogCall = true;
            try
            {
                string formatted = FormatAvaloniaMessage(area, source, messageTemplate, propertyValues);
                switch (level)
                {
                    case LogEventLevel.Fatal:
                        AppDiagnostics.Critical("Avalonia", formatted);
                        break;
                    case LogEventLevel.Error:
                        AppDiagnostics.Error("Avalonia", formatted);
                        break;
                    case LogEventLevel.Warning:
                        AppDiagnostics.Warning("Avalonia", formatted);
                        break;
                    case LogEventLevel.Information:
                        AppDiagnostics.Info("Avalonia", formatted);
                        break;
                    default:
                        AppDiagnostics.Debug("Avalonia", formatted);
                        break;
                }
            }
            finally
            {
                t_inLogCall = false;
            }
        }
    }

    private static int s_attached;

    public static void AttachForUiProcess()
    {
        if (Interlocked.Exchange(ref s_attached, 1) != 0)
        {
            return;
        }

        Logger.Sink = new AvaloniaLogSinkAdapter();
        Dispatcher.UIThread.UnhandledException += OnUiThreadUnhandledException;
    }

    public static void DetachForUiProcess()
    {
        if (Interlocked.Exchange(ref s_attached, 0) == 0)
        {
            return;
        }

        Dispatcher.UIThread.UnhandledException -= OnUiThreadUnhandledException;
    }

    public static void AttachDispatcherUnhandledHandler(RollingDiagnosticLogger workerLogger)
    {
        ArgumentNullException.ThrowIfNull(workerLogger);

        Dispatcher.UIThread.UnhandledException += (_, args) =>
        {
            workerLogger.Critical(
                "WorkerUiThreadUnhandledException",
                $"Unhandled Avalonia UI thread exception in RAIL worker (handled={args.Handled}).",
                args.Exception);
            workerLogger.Flush();
        };
    }

    private static void OnUiThreadUnhandledException(object sender, DispatcherUnhandledExceptionEventArgs e)
    {
        AppDiagnostics.Critical(
            "UiThreadUnhandledException",
            $"Unhandled Avalonia UI thread exception (handled={e.Handled}).",
            e.Exception);
        AppDiagnostics.Flush();
    }

    private static string FormatAvaloniaMessage(
        string area,
        object? source,
        string messageTemplate,
        object?[]? propertyValues)
    {
        var sb = new StringBuilder(160);
        if (!string.IsNullOrWhiteSpace(area))
        {
            sb.Append('[');
            sb.Append(area);
            sb.Append("] ");
        }

        if (source is not null)
        {
            sb.Append(source.GetType().Name);
            sb.Append(": ");
        }

        sb.Append(messageTemplate ?? string.Empty);

        if (propertyValues is { Length: > 0 })
        {
            sb.Append(" | values=[");
            for (int i = 0; i < propertyValues.Length; i++)
            {
                if (i > 0)
                {
                    sb.Append(", ");
                }

                object? val = propertyValues[i];
                sb.Append(val switch
                {
                    null => "null",
                    IFormattable formattable => formattable.ToString(null, CultureInfo.InvariantCulture),
                    _ => val.ToString(),
                });
            }

            sb.Append(']');
        }

        return DiagnosticExceptionFormatter.TruncateSingleLine(sb.ToString(), 1024);
    }
}
