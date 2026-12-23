using System.Globalization;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Sandvisor.Cli.Commands;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.Cli;

internal static class Program
{
    private const string CliLogCategory = "Sandvisor.Cli";

    private static readonly string[] s_topLevelCommands =
    [
        "status",
        "version",
        "run",
        "exec",
        "cp",
        "gui",
        "choose",
        "launch",
        "sandbox",
        "snapshot",
        "network",
        "telemetry",
        "template",
        "image",
        "host",
        "settings",
        "activity",
        "diagnostics",
        "update",
        "menu",
        "skill",
        "skills",
        "help",
        "stop",
        "save-state",
        "restart",
        "export-diagnostics",
        "install-menu",
        "uninstall-menu",
    ];

    public static async Task<int> Main(string[] args)
    {
        ProcessHardening.HardenDllSearchOrder();

        // Guard UTF-8 console encoding because Setup invokes sandvisor-cli with no attached console window.
        try
        {
            Console.OutputEncoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        }
        catch (IOException)
        {
        }

        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler cancelHandler = (_, eventArgs) =>
        {
            eventArgs.Cancel = true;
            cts.Cancel();
        };

        Console.CancelKeyPress += cancelHandler;
        try
        {
            return await RunAsync(args, new CliRuntimeEnvironment(), cts.Token).ConfigureAwait(false);
        }
        finally
        {
            Console.CancelKeyPress -= cancelHandler;
        }
    }

    internal static Task<int> RunAsync(
        string[] args,
        string pipeName = SandvisorConstants.PipeName,
        TextWriter? outputWriter = null,
        TextWriter? errorWriter = null)
    {
        var env = new CliRuntimeEnvironment(
            pipeName: pipeName,
            stdout: outputWriter,
            stderr: errorWriter);
        return RunAsync(args, env, CancellationToken.None);
    }

    internal static async Task<int> RunAsync(
        string[] args,
        CliRuntimeEnvironment env,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(args);
        ArgumentNullException.ThrowIfNull(env);

        // Hidden internal helper used by UAC elevation bootstrapper (never shown in --help).
        // Branch BEFORE opening any file logger so elevated UAC helpers never touch user-writable log directories.
        if (args.Length > 0 && string.Equals(args[0], "--grant-admin-session", StringComparison.Ordinal))
        {
            return await HandleGrantAdminSessionAsync(args[1..], env, logger: null, cancellationToken).ConfigureAwait(false);
        }

        using RollingDiagnosticLogger? logger = CreateCliLoggerOrNull(env);

        CliGlobalOptions globals;
        string[] remaining;
        try
        {
            (globals, remaining) = CliArgumentParser.ExtractGlobalOptions(args, env);
        }
        catch (CliException ex)
        {
            bool wantsJson = false;
            for (int i = 0; i < args.Length; i++)
            {
                if (string.Equals(args[i], "--", StringComparison.Ordinal))
                {
                    break;
                }

                if (string.Equals(args[i], "--json", StringComparison.OrdinalIgnoreCase))
                {
                    wantsJson = true;
                    break;
                }
            }
            var fallbackGlobals = new CliGlobalOptions(
                OutputMode: wantsJson ? CliOutputMode.Json : CliOutputMode.Human,
                NoColor: true,
                ElevationPolicy: CliElevationPolicy.NoElevate,
                NonInteractive: true,
                HelpRequested: false,
                VersionRequested: false,
                TimeoutOverride: null);
            var fallbackWriter = new CliOutputWriter(env, fallbackGlobals);
            fallbackWriter.WriteError(ex.Error);
            return ex.Error.ExitCode;
        }

        var output = new CliOutputWriter(env, globals);
        await using var ipc = new CliIpcClient(env, globals, output, logger);
        var ctx = new CliContext(env, globals, output, ipc, logger);

        if (globals.VersionRequested)
        {
            if (remaining.Length == 0)
            {
                return await VersionCommand.ExecuteAsync([], ctx, cancellationToken).ConfigureAwait(false);
            }

            if (remaining.Length == 1
                && string.Equals(remaining[0], "--check-service", StringComparison.OrdinalIgnoreCase))
            {
                return await VersionCommand.ExecuteAsync(remaining, ctx, cancellationToken).ConfigureAwait(false);
            }

            if (string.Equals(remaining[0], "version", StringComparison.OrdinalIgnoreCase))
            {
                return await VersionCommand.ExecuteAsync(remaining[1..], ctx, cancellationToken).ConfigureAwait(false);
            }

            var verUsageErr = CliException.Usage(
                "Option '--version' (-V) cannot be combined with other commands.",
                hint: "Run 'sandvisor-cli --version [--check-service]' by itself.").Error;
            output.WriteError(verUsageErr);
            return verUsageErr.ExitCode;
        }

        if (remaining.Length == 0)
        {
            return HelpCommand.PrintHelp(env.Stdout);
        }

        string command = remaining[0].Trim().ToLowerInvariant();
        string[] subArgs = remaining.Length > 1 ? remaining[1..] : [];

        if (string.Equals(command, "help", StringComparison.Ordinal))
        {
            string? topic = subArgs.Length > 0 ? subArgs[0] : null;
            return HelpCommand.PrintHelp(env.Stdout, topic);
        }

        if (globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(env.Stdout, command);
        }

        logger?.Debug(
            CliLogCategory,
            string.Create(CultureInfo.InvariantCulture, $"Invoking CLI command '{command}' (argCount={subArgs.Length}, mode={globals.OutputMode})."));

        try
        {
            int exitCode = command switch
            {
                "version" => await VersionCommand.ExecuteAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "status" => await StatusCommand.ExecuteAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "run" => await RunCommand.ExecuteRunAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "exec" => await ExecCommand.ExecuteAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "cp" => await CpCommand.ExecuteAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "gui" => await GuiCommand.ExecuteAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "choose" => await RunCommand.ExecuteChooseAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "launch" => await RunCommand.ExecuteLaunchGroupAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "sandbox" => await SandboxCommand.ExecuteAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "stop" => await SandboxCommand.ExecuteStopAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "save-state" => await SandboxCommand.ExecuteSaveStateAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "restart" => await SandboxCommand.ExecuteRestartAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "snapshot" => await SnapshotCommand.ExecuteAsync(subArgs, ctx, cancellationToken).ConfigureAwait(false),
                "network" => await NetworkCommand.ExecuteAsync(ctx, subArgs, cancellationToken).ConfigureAwait(false),
                "telemetry" => await TelemetryCommand.ExecuteAsync(ctx, subArgs, cancellationToken).ConfigureAwait(false),
                "template" => await TemplateCommand.ExecuteAsync(ctx, subArgs, cancellationToken).ConfigureAwait(false),
                "image" => await ImageCommand.ExecuteAsync(ctx, subArgs, cancellationToken).ConfigureAwait(false),
                "host" => await HostCommand.ExecuteAsync(ctx, subArgs, cancellationToken).ConfigureAwait(false),
                "settings" => await SettingsCommand.ExecuteAsync(ctx, subArgs, cancellationToken).ConfigureAwait(false),
                "activity" => await ActivityCommand.ExecuteAsync(ctx, subArgs, cancellationToken).ConfigureAwait(false),
                "diagnostics" => await DiagnosticsCommand.ExecuteGroupAsync(ctx, subArgs, cancellationToken).ConfigureAwait(false),
                "export-diagnostics" => await DiagnosticsCommand.ExecuteExportAsync(ctx, subArgs, cancellationToken).ConfigureAwait(false),
                "update" => await UpdateCommand.ExecuteAsync(ctx, subArgs, cancellationToken).ConfigureAwait(false),
                "menu" => MenuCommand.ExecuteGroup(ctx, subArgs),
                "install-menu" => MenuCommand.ExecuteInstall(ctx, subArgs),
                "uninstall-menu" => MenuCommand.ExecuteUninstall(ctx, subArgs),
                "skill" or "skills" => SkillCommand.Execute(ctx, subArgs),
                _ => throw UnknownTopLevelCommand(command),
            };

            logger?.Debug(
                CliLogCategory,
                string.Create(CultureInfo.InvariantCulture, $"CLI command '{command}' completed with exit code {exitCode}."));
            return exitCode;
        }
        catch (CliException ex)
        {
            logger?.Warning(
                CliLogCategory,
                $"CLI command '{command}' failed (code={ex.Error.Code}, exit={ex.Error.ExitCode}): {ex.Error.Message}");
            output.WriteError(ex.Error);
            return ex.Error.ExitCode;
        }
        catch (OperationCanceledException)
        {
            var err = CliException.Canceled("Command cancelled by user.", command: command).Error;
            output.WriteError(err);
            return err.ExitCode;
        }
        catch (UnauthorizedAccessException ex)
        {
            logger?.Warning(CliLogCategory, $"CLI command '{command}' denied access.", ex);
            var err = CliException.AccessDenied(
                IpcErrorCodes.AccessDenied,
                $"Access denied: {ex.Message}",
                command: command).Error;
            output.WriteError(err);
            return err.ExitCode;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            logger?.Error(CliLogCategory, $"CLI command '{command}' failed with unhandled exception.", ex);
            var err = CliException.General(
                "UnhandledError",
                $"Sandvisor CLI error: {ex.Message}",
                command: command).Error;
            output.WriteError(err);
            return err.ExitCode;
        }
    }

    private static RollingDiagnosticLogger? CreateCliLoggerOrNull(CliRuntimeEnvironment env)
    {
        if (PipeSecurityHelper.IsCurrentProcessElevatedAdmin())
        {
            // Never write elevated CLI logs into user-writable %LocalAppData%\Sandvisor\logs,
            // and never touch host C:\ProgramData during in-process test runs.
            if (env.HasInjectedTextStdout || env.HasInjectedTextStderr)
            {
                return null;
            }

            string dataRoot = SandvisorConstants.DefaultDataRoot;
            string serviceLogsDir = Path.Combine(dataRoot, "logs");
            if (Directory.Exists(serviceLogsDir)
                && !DirectoryAclHelper.IsDirectoryReparsePoint(dataRoot)
                && !DirectoryAclHelper.IsDirectoryReparsePoint(serviceLogsDir)
                && DirectoryAclHelper.IsOwnedByAdminOrSystem(dataRoot)
                && DirectoryAclHelper.IsOwnedByAdminOrSystem(serviceLogsDir))
            {
                return new RollingDiagnosticLogger(
                    serviceLogsDir,
                    "cli",
                    debugEnabled: TryReadDebugEnabledFromConfig());
            }

            return null;
        }

        return new RollingDiagnosticLogger(
            DiagnosticLogPaths.GetUserLogsDirectory(),
            "cli",
            debugEnabled: TryReadDebugEnabledFromConfig());
    }

    private static async Task<int> HandleGrantAdminSessionAsync(
        string[] args,
        CliRuntimeEnvironment env,
        RollingDiagnosticLogger? logger,
        CancellationToken cancellationToken)
    {
        if (args.Length != 1
            || !int.TryParse(args[0].Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out int targetPid)
            || targetPid <= 0)
        {
            logger?.Warning(CliLogCategory, "CLI '--grant-admin-session' invoked with invalid target process ID.");
            await env.Stderr.WriteLineAsync("Invalid target process ID for --grant-admin-session.").ConfigureAwait(false);
            return CliExitCodes.UsageError;
        }

        var globals = new CliGlobalOptions(
            OutputMode: CliOutputMode.Human,
            NoColor: true,
            ElevationPolicy: CliElevationPolicy.NoElevate,
            NonInteractive: true,
            HelpRequested: false,
            VersionRequested: false,
            TimeoutOverride: null);
        var output = new CliOutputWriter(env, globals);
        await using var ipc = new CliIpcClient(env, globals, output, logger);

        try
        {
            // Use TokenImpersonationLevel.Identification so an elevated UAC helper never exposes
            // an impersonable administrator token on the named pipe.
            IpcResponse response = await ipc.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommandNames.GrantAdminSession,
                    TargetProcessId: targetPid),
                "--grant-admin-session",
                cancellationToken,
                allowUacRetry: false,
                impersonationLevel: TokenImpersonationLevel.Identification).ConfigureAwait(false);

            if (!response.Success)
            {
                CliException failure = CliException.FromIpcResponse(
                    response,
                    "Failed to grant administrator session.",
                    "--grant-admin-session",
                    alwaysAccessDenied: true);
                logger?.Warning(CliLogCategory, $"GrantAdminSession for PID {targetPid} failed: {failure.Error.Message}");
                await env.Stderr.WriteLineAsync(failure.Error.Message).ConfigureAwait(false);
                return CliExitCodes.AccessDenied;
            }

            return CliExitCodes.Success;
        }
        catch (CliException ex)
        {
            logger?.Warning(CliLogCategory, $"GrantAdminSession for PID {targetPid} failed: {ex.Error.Message}");
            await env.Stderr.WriteLineAsync(ex.Error.Message).ConfigureAwait(false);
            return CliExitCodes.AccessDenied;
        }
    }

    private static CliException UnknownTopLevelCommand(string command)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(command, s_topLevelCommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor-cli {suggestion}'? Run 'sandvisor-cli --help' to see all commands."
            : "Run 'sandvisor-cli --help' to see all available commands.";
        return CliException.Usage($"Unknown command '{command}'.", hint: hint);
    }

    private static bool TryReadDebugEnabledFromConfig()
    {
        string statePath = Path.Combine(SandvisorConstants.DefaultDataRoot, SandvisorConfigStore.StateFileName);

        try
        {
            if (!File.Exists(statePath))
            {
                return false;
            }

            using var stream = new FileStream(
                statePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete);
            using JsonDocument document = JsonDocument.Parse(stream);
            if (document.RootElement.ValueKind == JsonValueKind.Object
                && document.RootElement.TryGetProperty("settings", out JsonElement settingsElement)
                && settingsElement.ValueKind == JsonValueKind.Object
                && settingsElement.TryGetProperty("logLevel", out JsonElement logLevelElement)
                && logLevelElement.ValueKind == JsonValueKind.String)
            {
                return DiagnosticLogPaths.IsDebugLogLevel(logLevelElement.GetString());
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            // state.json is locked to SYSTEM + Administrators; non-elevated CLI silently defaults to standard logging.
        }

        return false;
    }
}
