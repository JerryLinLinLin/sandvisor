using Sandvisor.Core.Diagnostics;

namespace Sandvisor.App.Services;

/// <summary>
/// Process-wide diagnostic logger coordinator for the interactive <c>Sandvisor.App</c> UI process.
/// Persists to <c>%LocalAppData%\Sandvisor\logs\app.log</c> using <see cref="RollingDiagnosticLogger"/>
/// without polluting the user-facing Activity timeline.
/// </summary>
public static class AppDiagnostics
{
    private const string LogPrefix = "app";

    private static readonly Lock s_sync = new();
    private static RollingDiagnosticLogger? s_logger;
    private static bool s_debugEnabled;
    private static bool s_handlersAttached;

    public static bool IsDebugEnabled
    {
        get
        {
            lock (s_sync)
            {
                return s_logger?.IsDebugEnabled ?? s_debugEnabled;
            }
        }
    }

    public static void Initialize(bool debugEnabled = false)
    {
        lock (s_sync)
        {
            if (debugEnabled)
            {
                s_debugEnabled = true;
            }

            if (s_logger is not null)
            {
                s_logger.SetDebugEnabled(s_debugEnabled);
                return;
            }

            string logsDirectory = DiagnosticLogPaths.GetUserLogsDirectory();
            RollingDiagnosticLogger.PrunePrefixFiles(logsDirectory, LogPrefix, RollingDiagnosticLogger.DefaultMaxRetainedFiles);
            s_logger = new RollingDiagnosticLogger(logsDirectory, LogPrefix, s_debugEnabled);
        }
    }

    public static void SetDebugEnabled(bool enabled)
    {
        RollingDiagnosticLogger? logger;
        bool changed;
        lock (s_sync)
        {
            changed = s_debugEnabled != enabled;
            s_debugEnabled = enabled;
            logger = s_logger;
            logger?.SetDebugEnabled(enabled);
        }

        if (changed && logger is not null)
        {
            logger.Info("Diagnostics", $"Client debug logging {(enabled ? "enabled" : "disabled")}.");
        }
    }

    public static void AttachGlobalExceptionHandlers()
    {
        lock (s_sync)
        {
            if (s_handlersAttached)
            {
                return;
            }

            s_handlersAttached = true;
            AppDomain.CurrentDomain.UnhandledException += OnUnhandledException;
            TaskScheduler.UnobservedTaskException += OnUnobservedTaskException;
        }
    }

    public static void Debug(string category, string message)
    {
        GetLogger()?.Debug(category, message);
    }

    public static void Info(string category, string message)
    {
        GetLogger()?.Info(category, message);
    }

    public static void Warning(string category, string message, Exception? exception = null)
    {
        GetLogger()?.Warning(category, message, exception);
    }

    public static void Error(string category, string message, Exception? exception = null)
    {
        GetLogger()?.Error(category, message, exception);
    }

    public static void Critical(string category, string message, Exception? exception = null)
    {
        GetLogger()?.Critical(category, message, exception);
    }

    public static void Shutdown()
    {
        RollingDiagnosticLogger? loggerToDispose;
        lock (s_sync)
        {
            if (s_handlersAttached)
            {
                AppDomain.CurrentDomain.UnhandledException -= OnUnhandledException;
                TaskScheduler.UnobservedTaskException -= OnUnobservedTaskException;
                s_handlersAttached = false;
            }

            loggerToDispose = s_logger;
            s_logger = null;
        }

        loggerToDispose?.Info("Shutdown", "Sandvisor.App shutting down.");
        loggerToDispose?.Dispose();
    }

    private static RollingDiagnosticLogger? GetLogger()
    {
        lock (s_sync)
        {
            return s_logger;
        }
    }

    private static void OnUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        RollingDiagnosticLogger? logger = GetLogger();
        if (logger is null)
        {
            return;
        }

        var ex = e.ExceptionObject as Exception;
        string message = ex is null
            ? $"Unhandled non-CLS exception (isTerminating={e.IsTerminating}): {e.ExceptionObject}"
            : $"Unhandled AppDomain exception (isTerminating={e.IsTerminating}).";

        if (e.IsTerminating)
        {
            logger.Critical("UnhandledException", message, ex);
        }
        else
        {
            logger.Error("UnhandledException", message, ex);
        }
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        GetLogger()?.Error("TaskScheduler", "Unobserved task exception.", e.Exception);
    }
}
