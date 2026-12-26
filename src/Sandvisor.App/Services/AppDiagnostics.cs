using System.Globalization;
using System.Runtime.CompilerServices;
using System.Text;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Services;

/// <summary>
/// Zero-allocation interpolated string handler for <see cref="AppDiagnostics.Debug(string, ref AppDebugInterpolatedStringHandler)"/>.
/// Short-circuits immediately when Debug mode is off so disabled hot-path debug calls
/// (such as IPC polling) perform zero string formatting and zero heap allocations.
/// </summary>
[InterpolatedStringHandler]
public ref struct AppDebugInterpolatedStringHandler
{
    private StringBuilder? _builder;

    public AppDebugInterpolatedStringHandler(
        int literalLength,
        int formattedCount,
        out bool shouldAppend)
    {
        if (!AppDiagnostics.IsDebugEnabled)
        {
            _builder = null;
            shouldAppend = false;
            return;
        }

        _builder = new StringBuilder(literalLength + (formattedCount * 16));
        shouldAppend = true;
    }

    public readonly bool IsEnabled => _builder is not null;

    public void AppendLiteral(string value)
    {
        _builder?.Append(value);
    }

    public void AppendFormatted<T>(T value)
    {
        if (_builder is null || value is null)
        {
            return;
        }

        if (value is IFormattable formattable)
        {
            _builder.Append(formattable.ToString(null, CultureInfo.InvariantCulture));
        }
        else
        {
            _builder.Append(value.ToString());
        }
    }

    public void AppendFormatted<T>(T value, string? format)
    {
        if (_builder is null || value is null)
        {
            return;
        }

        if (value is IFormattable formattable)
        {
            _builder.Append(formattable.ToString(format, CultureInfo.InvariantCulture));
        }
        else
        {
            _builder.Append(value.ToString());
        }
    }

    public void AppendFormatted(string? value)
    {
        if (_builder is not null && value is not null)
        {
            _builder.Append(value);
        }
    }

    public void AppendFormatted(ReadOnlySpan<char> value)
    {
        _builder?.Append(value);
    }

    public readonly string ToStringAndClear()
    {
        return _builder?.ToString() ?? string.Empty;
    }
}

/// <summary>
/// Process-wide diagnostic logger coordinator for <c>Sandvisor.App</c> processes
/// (pure BCL + <c>Sandvisor.Core</c>; intentionally references zero Avalonia types so
/// the thin Win32 tray host stays free of Avalonia/Skia/ANGLE assemblies).
/// Persists to <c>%LocalAppData%\Sandvisor\logs\&lt;prefix&gt;.log</c> (<c>tray.log</c> or <c>ui.log</c>).
/// </summary>
public static class AppDiagnostics
{
    private sealed class AppDiagnosticsSinkAdapter : IDiagnosticSink
    {
        public bool IsEnabled(DiagnosticLogSeverity severity)
        {
            RollingDiagnosticLogger? logger = Volatile.Read(ref s_logger);
            return logger is not null && logger.IsEnabled(severity);
        }

        public void Write(
            DiagnosticLogSeverity severity,
            string category,
            string message,
            Exception? exception = null)
        {
            Volatile.Read(ref s_logger)?.Write(severity, category, message, exception);
        }
    }

    private const string DefaultLogPrefix = "app";

    private static readonly Lock s_sync = new();
    private static RollingDiagnosticLogger? s_logger;
    private static bool s_debugEnabled;
    private static bool s_handlersAttached;

    public static IDiagnosticSink Sink { get; } = new AppDiagnosticsSinkAdapter();

    public static bool IsDebugEnabled
    {
        get
        {
            RollingDiagnosticLogger? logger = Volatile.Read(ref s_logger);
            return logger is not null ? logger.IsDebugEnabled : Volatile.Read(ref s_debugEnabled);
        }
    }

    public static void Initialize(bool debugEnabled = false, string filePrefix = DefaultLogPrefix)
    {
        string normalizedPrefix = string.IsNullOrWhiteSpace(filePrefix)
            ? DefaultLogPrefix
            : DiagnosticLogPaths.SanitizeFileToken(filePrefix, DefaultLogPrefix);

        lock (s_sync)
        {
            if (debugEnabled)
            {
                Volatile.Write(ref s_debugEnabled, true);
            }

            RollingDiagnosticLogger? existing = Volatile.Read(ref s_logger);
            if (existing is not null)
            {
                existing.SetDebugEnabled(Volatile.Read(ref s_debugEnabled));
                return;
            }

            string? logsDirectory = ResolveSafeAppLogsDirectory();
            if (string.IsNullOrWhiteSpace(logsDirectory))
            {
                return;
            }

            RollingDiagnosticLogger.PrunePrefixFiles(
                logsDirectory,
                normalizedPrefix,
                RollingDiagnosticLogger.DefaultMaxRetainedFiles);
            var created = new RollingDiagnosticLogger(
                logsDirectory,
                normalizedPrefix,
                Volatile.Read(ref s_debugEnabled));
            Volatile.Write(ref s_logger, created);
        }
    }

    private static string? ResolveSafeAppLogsDirectory()
    {
        if (!ProcessTokenHelper.IsCurrentProcessElevatedAdmin())
        {
            return DiagnosticLogPaths.GetUserLogsDirectory();
        }

        // Never write elevated process logs into user-writable %LocalAppData%\Sandvisor\logs.
        string dataRoot = SandvisorConstants.DefaultDataRoot;
        string serviceLogsDir = Path.Combine(dataRoot, "logs");
        if (Directory.Exists(serviceLogsDir)
            && !DirectoryAclHelper.IsDirectoryReparsePoint(dataRoot)
            && !DirectoryAclHelper.IsDirectoryReparsePoint(serviceLogsDir)
            && DirectoryAclHelper.IsOwnedByAdminOrSystem(dataRoot)
            && DirectoryAclHelper.IsOwnedByAdminOrSystem(serviceLogsDir))
        {
            return serviceLogsDir;
        }

        return null;
    }

    public static void SetDebugEnabled(bool enabled)
    {
        RollingDiagnosticLogger? logger;
        bool changed;
        lock (s_sync)
        {
            changed = Volatile.Read(ref s_debugEnabled) != enabled;
            Volatile.Write(ref s_debugEnabled, enabled);
            logger = Volatile.Read(ref s_logger);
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
        if (!IsDebugEnabled)
        {
            return;
        }

        Volatile.Read(ref s_logger)?.Debug(category, message);
    }

    public static void Debug(string category, ref AppDebugInterpolatedStringHandler message)
    {
        if (message.IsEnabled)
        {
            Volatile.Read(ref s_logger)?.Debug(category, message.ToStringAndClear());
        }
    }

    public static void Info(string category, string message)
    {
        Volatile.Read(ref s_logger)?.Info(category, message);
    }

    public static void Warning(string category, string message, Exception? exception = null)
    {
        Volatile.Read(ref s_logger)?.Warning(category, message, exception);
    }

    public static void Error(string category, string message, Exception? exception = null)
    {
        Volatile.Read(ref s_logger)?.Error(category, message, exception);
    }

    public static void Critical(string category, string message, Exception? exception = null)
    {
        Volatile.Read(ref s_logger)?.Critical(category, message, exception);
    }

    public static void Flush()
    {
        Volatile.Read(ref s_logger)?.Flush();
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

            loggerToDispose = Volatile.Read(ref s_logger);
            Volatile.Write(ref s_logger, null);
        }

        loggerToDispose?.Info("Shutdown", "Sandvisor.App process shutting down.");
        loggerToDispose?.Dispose();
    }

    private static void OnUnhandledException(object sender, UnhandledExceptionEventArgs e)
    {
        RollingDiagnosticLogger? logger = Volatile.Read(ref s_logger);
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

        logger.Flush();
    }

    private static void OnUnobservedTaskException(object? sender, UnobservedTaskExceptionEventArgs e)
    {
        Volatile.Read(ref s_logger)?.Error("TaskScheduler", "Unobserved task exception.", e.Exception);
    }
}
