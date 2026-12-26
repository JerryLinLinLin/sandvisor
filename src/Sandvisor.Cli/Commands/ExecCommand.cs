using System.Buffers;
using System.Globalization;
using System.Text;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.Cli.Commands;

internal static class ExecCommand
{
    private sealed record ParsedExecInvocation(
        bool Ephemeral,
        bool Keep,
        bool AutoStart,
        bool Detach,
        bool Elevated,
        bool StdinEnabled,
        string? Shell,
        string? WorkDir,
        IReadOnlyList<string> EnvVars,
        int MaxOutputKb,
        string OutputEncoding,
        int? ExecTimeoutSeconds,
        string? SandboxSelector,
        string[] CommandArgs,
        string? TemplateArg,
        string? NetworkArg,
        IReadOnlyList<string> EphemeralTargetSpecs,
        bool? MonitoringOverride,
        bool? ApiHookOverride);

    private const int DefaultForegroundTimeoutSeconds = 120;
    private const int DefaultForegroundMaxOutputKb = 1024;
    private const int DefaultDetachedMaxOutputKb = 512;
    private const int MinOutputKb = 1;
    private const int MaxOutputKb = 8192;
    private const int StdinChunkBytes = 32 * 1024;

    private static readonly TimeSpan s_launchTimeout = TimeSpan.FromMinutes(15);
    private static readonly UTF8Encoding s_utf8Replace = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false);

    private static readonly CliOptionSpec[] s_execOptions =
    [
        new("shell", ShortName: "s", ExpectsValue: true),
        new("workdir", ShortName: "w", ExpectsValue: true),
        new("env", ShortName: "e", ExpectsValue: true, Repeatable: true),
        new("elevated"),
        new("stdin"),
        new("no-stdin"),
        new("max-output-kb", ExpectsValue: true),
        new("output-encoding", ExpectsValue: true),
        new("start"),
        new("detach"),
        new("ephemeral"),
        new("template", ExpectsValue: true),
        new("network", ExpectsValue: true),
        new("target", ExpectsValue: true, Repeatable: true),
        new("monitoring"),
        new("no-monitoring"),
        new("api-hook"),
        new("no-api-hook"),
        new("keep"),
    ];

    private static readonly HashSet<string> s_valueExpectingExecOptions =
        CliArgumentParser.BuildValueExpectingOptionSet(s_execOptions);

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken,
        string commandName = "exec")
    {
        ParsedExecInvocation invocation = ParseAndValidateInvocation(ctx, args, commandName);
        var warnings = new List<string>();
        (string sandboxId, string sandboxName, bool sandboxStarted) = await ResolveTargetSandboxAsync(
            ctx,
            invocation,
            warnings,
            commandName,
            cancellationToken).ConfigureAwait(false);
        bool? sandboxKept = invocation.Ephemeral ? invocation.Keep : null;

        try
        {
            var execRequest = new ExecCommandRequest(
                SandboxId: sandboxId,
                CommandArgs: invocation.CommandArgs,
                Shell: invocation.Shell,
                WorkingDirectory: invocation.WorkDir,
                EnvironmentVariables: invocation.EnvVars.Count > 0 ? invocation.EnvVars : null,
                Elevated: invocation.Elevated,
                StdinEnabled: invocation.StdinEnabled,
                TimeoutSeconds: invocation.ExecTimeoutSeconds,
                MaxOutputKb: invocation.MaxOutputKb,
                Detach: invocation.Detach);

            await using CliExecStreamConnection stream = await ctx.Ipc.OpenExecStreamAsync(
                new IpcRequest(
                    RequestId: Guid.NewGuid().ToString("N"),
                    Command: IpcCommandNames.ExecCommand,
                    ExecCommand: execRequest),
                commandName,
                cancellationToken).ConfigureAwait(false);

            if (stream.Sandbox is not null && !string.IsNullOrWhiteSpace(stream.Sandbox.Name))
            {
                sandboxName = stream.Sandbox.Name;
            }

            ExecStreamFrame? startedFrame = await stream.ReceiveFrameAsync(cancellationToken).ConfigureAwait(false);
            if (startedFrame is null)
            {
                throw CliException.ServiceUnavailable(
                    "Sandvisor service closed exec stream before sending start metadata.",
                    command: commandName);
            }

            if (string.Equals(startedFrame.Type, ExecStreamFrameTypes.Error, StringComparison.OrdinalIgnoreCase))
            {
                throw MapStreamError(startedFrame, commandName);
            }

            string executionId = startedFrame.ExecutionId ?? string.Empty;
            int guestPid = startedFrame.GuestPid ?? 0;
            string resolvedWorkDir = startedFrame.WorkingDirectory ?? string.Empty;
            string userContext = startedFrame.UserContext ?? (invocation.Elevated ? "elevated" : "standard");
            DateTimeOffset startedAtUtc = startedFrame.StartedAtUtc ?? DateTimeOffset.UtcNow;

            if (invocation.Detach)
            {
                return WriteDetachedResult(
                    ctx,
                    commandName,
                    sandboxId,
                    sandboxName,
                    sandboxStarted,
                    sandboxKept,
                    executionId,
                    guestPid,
                    startedAtUtc,
                    resolvedWorkDir,
                    userContext,
                    invocation.OutputEncoding,
                    warnings);
            }

            return await RunForegroundStreamAsync(
                ctx,
                stream,
                invocation,
                commandName,
                sandboxId,
                sandboxName,
                sandboxStarted,
                sandboxKept,
                executionId,
                guestPid,
                startedAtUtc,
                resolvedWorkDir,
                userContext,
                warnings,
                cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (invocation.Ephemeral && !invocation.Keep)
            {
                try
                {
                    _ = await ctx.Ipc.SendAsync(
                        new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.StopSandbox, SandboxId: sandboxId),
                        commandName,
                        CancellationToken.None,
                        defaultTimeout: TimeSpan.FromSeconds(30),
                        allowUacRetry: false,
                        ignoreGlobalTimeoutOverride: true).ConfigureAwait(false);
                }
                catch (Exception)
                {
                }
            }
        }
    }

    private static ParsedExecInvocation ParseAndValidateInvocation(
        CliContext ctx,
        string[] args,
        string commandName)
    {
        (string[] optionAndTargetArgs, string[]? postDashCommandArgs) = SplitAtFirstDoubleDash(args);
        ParsedCommandArgs parsed = CliArgumentParser.Parse(optionAndTargetArgs, s_execOptions, commandName);

        bool ephemeral = parsed.HasFlag("ephemeral");
        bool keep = parsed.HasFlag("keep");
        bool autoStart = parsed.HasFlag("start");
        bool detach = parsed.HasFlag("detach");
        bool elevated = parsed.HasFlag("elevated");
        bool? explicitStdin = parsed.GetMutuallyExclusiveBool("stdin", "no-stdin", commandName);
        bool? monitoringOverride = parsed.GetMutuallyExclusiveBool("monitoring", "no-monitoring", commandName);
        bool? apiHookOverride = parsed.GetMutuallyExclusiveBool("api-hook", "no-api-hook", commandName);

        string? shell = parsed.GetValue("shell")?.Trim().ToLowerInvariant();
        if (shell is not null && shell is not (ExecShellModes.Cmd or ExecShellModes.PowerShell or ExecShellModes.Pwsh))
        {
            throw CliException.Usage(
                $"Invalid value '{parsed.GetValue("shell")}' for '--shell'. Expected: cmd, powershell, pwsh.",
                command: commandName);
        }

        string? workdir = parsed.GetValue("workdir");
        IReadOnlyList<string> envVars = parsed.GetValues("env");
        for (int i = 0; i < envVars.Count; i++)
        {
            int eq = envVars[i].IndexOf('=');
            if (eq <= 0)
            {
                throw CliException.Usage(
                    $"Invalid '--env' entry '{envVars[i]}'. Expected KEY=VALUE.",
                    command: commandName);
            }
        }

        int defaultMaxKb = detach ? DefaultDetachedMaxOutputKb : DefaultForegroundMaxOutputKb;
        int maxOutputKb = parsed.GetInt("max-output-kb", MinOutputKb, MaxOutputKb, commandName) ?? defaultMaxKb;

        bool hasOutputEncoding = parsed.HasOption("output-encoding");
        string outputEncoding = hasOutputEncoding
            ? parsed.GetValue("output-encoding")!.Trim().ToLowerInvariant()
            : "utf8";
        if (outputEncoding is not ("utf8" or "base64"))
        {
            throw CliException.Usage(
                $"Invalid value '{parsed.GetValue("output-encoding")}' for '--output-encoding'. Expected: utf8, base64.",
                command: commandName);
        }

        if (hasOutputEncoding && !ctx.Output.IsJson)
        {
            throw CliException.Usage(
                "Option '--output-encoding' is only valid together with '--json'.",
                hint: "In human terminal mode, stdout and stderr are streamed as raw bytes directly.",
                command: commandName);
        }

        if (detach && explicitStdin == true)
        {
            throw CliException.Usage(
                "Options '--detach' and '--stdin' cannot be used together.",
                command: commandName);
        }

        if (detach && hasOutputEncoding)
        {
            throw CliException.Usage(
                "Options '--detach' and '--output-encoding' cannot be used together.",
                hint: "Pass '--output-encoding' when retrieving output with 'sandvisor sandbox job status' or 'sandvisor sandbox job wait'.",
                command: commandName);
        }

        string? templateArg = parsed.GetValue("template");
        string? networkArg = parsed.GetValue("network");
        IReadOnlyList<string> ephemeralTargetSpecs = parsed.GetValues("target");

        bool hasEphemeralOnlyFlags = !string.IsNullOrWhiteSpace(templateArg)
            || !string.IsNullOrWhiteSpace(networkArg)
            || ephemeralTargetSpecs.Count > 0
            || monitoringOverride.HasValue
            || apiHookOverride.HasValue
            || keep;

        if (!ephemeral && hasEphemeralOnlyFlags)
        {
            throw CliException.Usage(
                "Options --template, --network, --target, --monitoring/--no-monitoring, --api-hook/--no-api-hook, and --keep can only be used together with '--ephemeral'.",
                hint: "For advanced launch options, use 'sandvisor run --no-attach ...' followed by 'sandvisor exec <sandbox-id> -- <command>'.",
                command: commandName);
        }

        if (ephemeral && autoStart)
        {
            throw CliException.Usage(
                "Options '--ephemeral' and '--start' cannot be used together.",
                command: commandName);
        }

        if (ephemeral && detach && !keep)
        {
            throw CliException.Usage(
                "Option '--detach' with '--ephemeral' requires '--keep' so the ephemeral sandbox is not destroyed immediately.",
                hint: "Add --keep and stop the sandbox later with 'sandvisor sandbox stop <id>'.",
                command: commandName);
        }

        (string? sandboxSelector, string[] commandArgs) = ExtractSelectorAndCommandArgs(
            parsed.Positionals,
            postDashCommandArgs,
            ephemeral,
            commandName);

        if (commandArgs.Length == 0 || string.IsNullOrWhiteSpace(commandArgs[0]))
        {
            throw CliException.Usage(
                "Missing guest command to execute.",
                hint: "Pass the command after '--', for example: sandvisor exec <sandbox> -- whoami",
                command: commandName);
        }

        if (shell == ExecShellModes.Cmd)
        {
            string joinedCmd = string.Join(' ', commandArgs);
            if (joinedCmd.Contains('\r', StringComparison.Ordinal) || joinedCmd.Contains('\n', StringComparison.Ordinal))
            {
                throw CliException.Usage(
                    "--shell cmd does not support multiline scripts.",
                    hint: "Use --shell powershell or copy a .cmd/.ps1 script with 'sandvisor cp' and execute it.",
                    command: commandName);
            }
        }

        int? execTimeoutSeconds = detach
            ? (ctx.Globals.TimeoutOverride.HasValue ? (int)Math.Ceiling(ctx.Globals.TimeoutOverride.Value.TotalSeconds) : null)
            : (ctx.Globals.TimeoutOverride.HasValue ? (int)Math.Ceiling(ctx.Globals.TimeoutOverride.Value.TotalSeconds) : DefaultForegroundTimeoutSeconds);

        bool stdinEnabled = !detach && (explicitStdin ?? ctx.Env.IsInputRedirected);

        return new ParsedExecInvocation(
            Ephemeral: ephemeral,
            Keep: keep,
            AutoStart: autoStart,
            Detach: detach,
            Elevated: elevated,
            StdinEnabled: stdinEnabled,
            Shell: shell,
            WorkDir: workdir,
            EnvVars: envVars,
            MaxOutputKb: maxOutputKb,
            OutputEncoding: outputEncoding,
            ExecTimeoutSeconds: execTimeoutSeconds,
            SandboxSelector: sandboxSelector,
            CommandArgs: commandArgs,
            TemplateArg: templateArg,
            NetworkArg: networkArg,
            EphemeralTargetSpecs: ephemeralTargetSpecs,
            MonitoringOverride: monitoringOverride,
            ApiHookOverride: apiHookOverride);
    }

    private static (string? SandboxSelector, string[] CommandArgs) ExtractSelectorAndCommandArgs(
        IReadOnlyList<string> positionals,
        string[]? postDashCommandArgs,
        bool ephemeral,
        string commandName)
    {
        if (ephemeral)
        {
            if (postDashCommandArgs is not null)
            {
                if (positionals.Count > 0)
                {
                    throw CliException.Usage(
                        $"Unexpected positional argument '{positionals[0]}' when using '--ephemeral'.",
                        hint: "Usage: sandvisor exec --ephemeral [options] -- <command> [args...]",
                        command: commandName);
                }

                return (null, postDashCommandArgs);
            }

            return (null, [.. positionals]);
        }

        if (postDashCommandArgs is not null)
        {
            if (positionals.Count == 0)
            {
                throw CliException.Usage(
                    "Missing <sandbox-id-or-name> before '--'.",
                    hint: "Usage: sandvisor exec <sandbox-id-or-name> [options] -- <command> [args...]",
                    command: commandName);
            }

            if (positionals.Count > 1)
            {
                throw CliException.Usage(
                    $"Unexpected positional argument '{positionals[1]}' before '--'.",
                    hint: "Place all guest command arguments after '--'.",
                    command: commandName);
            }

            return (positionals[0].Trim(), postDashCommandArgs);
        }

        if (positionals.Count < 2)
        {
            throw CliException.Usage(
                "Usage: sandvisor exec <sandbox-id-or-name> [options] -- <command> [args...]",
                hint: "Or use '--ephemeral' for a one-shot clean sandbox.",
                command: commandName);
        }

        return (positionals[0].Trim(), [.. positionals.Skip(1)]);
    }

    private static async Task<(string SandboxId, string SandboxName, bool SandboxStarted)> ResolveTargetSandboxAsync(
        CliContext ctx,
        ParsedExecInvocation invocation,
        List<string> warnings,
        string commandName,
        CancellationToken cancellationToken)
    {
        if (invocation.Ephemeral)
        {
            (string sandboxId, string sandboxName, string? launchWarn) = await LaunchEphemeralForExecAsync(
                invocation.TemplateArg,
                invocation.NetworkArg,
                invocation.EphemeralTargetSpecs,
                invocation.MonitoringOverride,
                invocation.ApiHookOverride,
                ctx,
                commandName,
                cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(launchWarn))
            {
                warnings.Add(launchWarn);
            }

            return (sandboxId, sandboxName, true);
        }

        if (invocation.AutoStart)
        {
            (string sandboxId, string sandboxName, bool sandboxStarted, string? startWarn) =
                await ResolveAndEnsureRunningAsync(
                    invocation.SandboxSelector!,
                    ctx,
                    commandName,
                    cancellationToken).ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(startWarn))
            {
                warnings.Add(startWarn);
            }

            return (sandboxId, sandboxName, sandboxStarted);
        }

        string directId = await ResourceResolver
            .ResolveSandboxIdForDirectCommandAsync(invocation.SandboxSelector!, ctx.Ipc, commandName, cancellationToken)
            .ConfigureAwait(false);
        return (directId, directId, false);
    }

    private static int WriteDetachedResult(
        CliContext ctx,
        string commandName,
        string sandboxId,
        string sandboxName,
        bool sandboxStarted,
        bool? sandboxKept,
        string executionId,
        int guestPid,
        DateTimeOffset startedAtUtc,
        string resolvedWorkDir,
        string userContext,
        string outputEncoding,
        List<string> warnings)
    {
        var detachDto = new CliExecResultDto(
            SandboxId: sandboxId,
            SandboxName: sandboxName,
            SandboxStarted: sandboxStarted,
            SandboxKept: sandboxKept,
            ExecutionId: executionId,
            Status: ExecJobStatuses.Running,
            GuestPid: guestPid,
            ExitCode: null,
            TimedOut: false,
            Canceled: false,
            StartedAtUtc: startedAtUtc,
            CompletedAtUtc: null,
            DurationMs: 0,
            WorkingDirectory: resolvedWorkDir,
            UserContext: userContext,
            OutputEncoding: outputEncoding,
            Stdout: null,
            Stderr: null,
            StdoutBytes: 0,
            StderrBytes: 0,
            StdoutTruncated: false,
            StderrTruncated: false);

        return ctx.Output.WriteResult(
            commandName,
            detachDto,
            CliJsonContext.Default.CliExecResultDto,
            writeHuman: () => CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
            [
                ("Execution ID", executionId),
                ("Sandbox ID", sandboxId),
                ("Guest PID", guestPid.ToString(CultureInfo.InvariantCulture)),
                ("Status", ExecJobStatuses.Running),
                ("Working Directory", resolvedWorkDir),
                ("User Context", userContext),
            ]),
            writeQuiet: () => ctx.Output.Stdout.WriteLine(CliTextFormatter.SanitizeDisplay(executionId)),
            warnings: warnings);
    }

    private static async Task<int> RunForegroundStreamAsync(
        CliContext ctx,
        CliExecStreamConnection stream,
        ParsedExecInvocation invocation,
        string commandName,
        string sandboxId,
        string sandboxName,
        bool sandboxStarted,
        bool? sandboxKept,
        string executionId,
        int guestPid,
        DateTimeOffset startedAtUtc,
        string resolvedWorkDir,
        string userContext,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        using var stdinPumpCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        Task? stdinPumpTask = invocation.StdinEnabled
            ? Task.Run(() => PumpHostStdinAsync(ctx.Env, stream, stdinPumpCts.Token), CancellationToken.None)
            : null;

        using CancellationTokenRegistration cancelReg = cancellationToken.Register(() =>
        {
            _ = TrySendCancelFrameAsync(stream);
        });

        int maxCaptureBytes = invocation.MaxOutputKb * 1024;
        using var jsonStdoutBuffer = ctx.Output.IsJson ? new MemoryStream() : null;
        using var jsonStderrBuffer = ctx.Output.IsJson ? new MemoryStream() : null;
        long observedStdoutBytes = 0;
        long observedStderrBytes = 0;
        bool stdoutTruncated = false;
        bool stderrTruncated = false;

        Stream? humanStdoutRaw = !ctx.Output.IsJson ? ResolveRawOutputStream(ctx.Env, isStderr: false) : null;
        Stream? humanStderrRaw = !ctx.Output.IsJson ? ResolveRawOutputStream(ctx.Env, isStderr: true) : null;

        ExecStreamFrame? exitedFrame = null;

        try
        {
            while (true)
            {
                ExecStreamFrame? frame = await stream.ReceiveFrameAsync(cancellationToken).ConfigureAwait(false);
                if (frame is null)
                {
                    break;
                }

                if (string.Equals(frame.Type, ExecStreamFrameTypes.Stdout, StringComparison.OrdinalIgnoreCase))
                {
                    byte[] bytes = DecodeFrameBytes(frame.DataBase64);
                    if (bytes.Length > 0)
                    {
                        observedStdoutBytes += bytes.Length;
                        if (ctx.Output.IsJson)
                        {
                            AppendBounded(jsonStdoutBuffer!, bytes, maxCaptureBytes, ref stdoutTruncated);
                        }
                        else
                        {
                            await WriteHumanOutputChunkAsync(bytes, humanStdoutRaw, ctx.Env.Stdout, cancellationToken).ConfigureAwait(false);
                        }
                    }

                    continue;
                }

                if (string.Equals(frame.Type, ExecStreamFrameTypes.Stderr, StringComparison.OrdinalIgnoreCase))
                {
                    byte[] bytes = DecodeFrameBytes(frame.DataBase64);
                    if (bytes.Length > 0)
                    {
                        observedStderrBytes += bytes.Length;
                        if (ctx.Output.IsJson)
                        {
                            AppendBounded(jsonStderrBuffer!, bytes, maxCaptureBytes, ref stderrTruncated);
                        }
                        else
                        {
                            await WriteHumanOutputChunkAsync(bytes, humanStderrRaw, ctx.Env.Stderr, cancellationToken).ConfigureAwait(false);
                        }
                    }

                    continue;
                }

                if (string.Equals(frame.Type, ExecStreamFrameTypes.Exited, StringComparison.OrdinalIgnoreCase))
                {
                    exitedFrame = frame;
                    break;
                }

                if (string.Equals(frame.Type, ExecStreamFrameTypes.Error, StringComparison.OrdinalIgnoreCase))
                {
                    throw MapStreamError(frame, commandName);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            await TrySendCancelFrameAsync(stream).ConfigureAwait(false);
            throw CliException.Canceled("Command cancelled by user.", command: commandName);
        }
        finally
        {
            await stdinPumpCts.CancelAsync().ConfigureAwait(false);
            if (humanStdoutRaw is not null)
            {
                await humanStdoutRaw.FlushAsync(CancellationToken.None).ConfigureAwait(false);
            }

            if (humanStderrRaw is not null)
            {
                await humanStderrRaw.FlushAsync(CancellationToken.None).ConfigureAwait(false);
            }
        }

        _ = stdinPumpTask;

        if (exitedFrame is null)
        {
            throw CliException.ServiceUnavailable(
                "Exec stream terminated unexpectedly before command completion.",
                command: commandName);
        }

        if (exitedFrame.Warnings is { Count: > 0 })
        {
            warnings.AddRange(exitedFrame.Warnings);
        }

        if (stdoutTruncated)
        {
            warnings.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"stdout exceeded --max-output-kb ({invocation.MaxOutputKb} KB) and was truncated in JSON output (total {observedStdoutBytes} bytes)."));
        }

        if (stderrTruncated)
        {
            warnings.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"stderr exceeded --max-output-kb ({invocation.MaxOutputKb} KB) and was truncated in JSON output (total {observedStderrBytes} bytes)."));
        }

        bool timedOut = exitedFrame.TimedOut;
        bool canceled = exitedFrame.Canceled;
        int? guestExitCode = exitedFrame.ExitCode;
        DateTimeOffset completedAtUtc = exitedFrame.CompletedAtUtc ?? DateTimeOffset.UtcNow;
        long durationMs = exitedFrame.DurationMs ?? Math.Max(0L, (long)(completedAtUtc - startedAtUtc).TotalMilliseconds);
        string status = exitedFrame.Status
            ?? (timedOut ? ExecJobStatuses.TimedOut : canceled ? ExecJobStatuses.Canceled : ExecJobStatuses.Completed);

        if (ctx.Output.IsJson)
        {
            if (canceled && !timedOut)
            {
                throw CliException.Canceled("Command execution was canceled.", command: commandName);
            }

            string encodedStdout = EncodeCapturedBytes(jsonStdoutBuffer!, invocation.OutputEncoding);
            string encodedStderr = EncodeCapturedBytes(jsonStderrBuffer!, invocation.OutputEncoding);

            var dto = new CliExecResultDto(
                SandboxId: sandboxId,
                SandboxName: sandboxName,
                SandboxStarted: sandboxStarted,
                SandboxKept: sandboxKept,
                ExecutionId: executionId,
                Status: status,
                GuestPid: guestPid,
                ExitCode: timedOut ? null : guestExitCode,
                TimedOut: timedOut,
                Canceled: canceled,
                StartedAtUtc: startedAtUtc,
                CompletedAtUtc: completedAtUtc,
                DurationMs: durationMs,
                WorkingDirectory: resolvedWorkDir,
                UserContext: userContext,
                OutputEncoding: invocation.OutputEncoding,
                Stdout: encodedStdout,
                Stderr: encodedStderr,
                StdoutBytes: exitedFrame.StdoutBytes ?? observedStdoutBytes,
                StderrBytes: exitedFrame.StderrBytes ?? observedStderrBytes,
                StdoutTruncated: stdoutTruncated,
                StderrTruncated: stderrTruncated);

            ctx.Output.WriteJsonSuccess(commandName, dto, CliJsonContext.Default.CliExecResultDto, warnings);
            return timedOut ? CliExitCodes.Timeout : CliExitCodes.Success;
        }

        // Human mode: stdout/stderr already streamed raw; emit warnings to stderr unless -q.
        if (!ctx.Output.IsQuiet)
        {
            if (timedOut)
            {
                ctx.Output.Stderr.WriteLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Command timed out after {invocation.ExecTimeoutSeconds}s and was terminated."));
            }

            ctx.Output.WriteWarnings(warnings);
        }

        if (timedOut)
        {
            return CliExitCodes.Timeout;
        }

        if (canceled)
        {
            return CliExitCodes.Canceled;
        }

        return guestExitCode ?? CliExitCodes.GeneralError;
    }

    internal static async Task<(string SandboxId, string SandboxName, bool Started, string? Warning)> ResolveAndEnsureRunningAsync(
        string sandboxSelector,
        CliContext ctx,
        string commandName,
        CancellationToken cancellationToken)
    {
        (string sandboxId, _, SandboxProfile? profile, RunningSandboxInfo? running) =
            await ResourceResolver.ResolveSandboxDetailsWithElevationAsync(
                sandboxSelector,
                ctx.Ipc,
                commandName,
                cancellationToken).ConfigureAwait(false);

        if (running is not null)
        {
            return (running.SandboxId, running.Name, false, null);
        }

        if (profile is null)
        {
            throw CliException.NotFound($"Sandbox '{sandboxSelector}' was not found.", command: commandName);
        }

        var launchReq = new LaunchSandboxRequest(
            TargetPath: null,
            Arguments: null,
            LifecycleMode: LifecycleMode.Persistent,
            SandboxId: profile.Id);

        IpcResponse startResp = await ctx.Ipc.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.LaunchSandbox, Launch: launchReq),
            commandName,
            cancellationToken,
            defaultTimeout: s_launchTimeout,
            ignoreGlobalTimeoutOverride: true).ConfigureAwait(false);

        if (!startResp.Success || startResp.LaunchedSandbox is null)
        {
            throw CliException.FromIpcResponse(startResp, $"Failed to start sandbox '{profile.Name}'.", commandName);
        }

        return (startResp.LaunchedSandbox.SandboxId, startResp.LaunchedSandbox.Name, true, startResp.WarningMessage);
    }

    internal static string EncodeCapturedBytes(byte[] bytes, string encoding)
    {
        if (bytes.Length == 0)
        {
            return string.Empty;
        }

        return string.Equals(encoding, "base64", StringComparison.OrdinalIgnoreCase)
            ? Convert.ToBase64String(bytes)
            : s_utf8Replace.GetString(bytes);
    }

    private static string EncodeCapturedBytes(MemoryStream stream, string encoding)
    {
        if (stream.Length == 0)
        {
            return string.Empty;
        }

        return string.Equals(encoding, "base64", StringComparison.OrdinalIgnoreCase)
            ? Convert.ToBase64String(stream.GetBuffer(), 0, (int)stream.Length)
            : s_utf8Replace.GetString(stream.GetBuffer(), 0, (int)stream.Length);
    }

    private static async Task<(string SandboxId, string SandboxName, string? Warning)> LaunchEphemeralForExecAsync(
        string? templateArg,
        string? networkArg,
        IReadOnlyList<string> targetSpecs,
        bool? monitoringOverride,
        bool? apiHookOverride,
        CliContext ctx,
        string commandName,
        CancellationToken cancellationToken)
    {
        string? resolvedTemplateId = null;
        if (!string.IsNullOrWhiteSpace(templateArg))
        {
            resolvedTemplateId = await ResourceResolver
                .ResolveTemplateIdForDirectCommandAsync(templateArg, ctx.Ipc, commandName, cancellationToken)
                .ConfigureAwait(false);
        }

        NetworkIsolationMode? networkOverride = !string.IsNullOrWhiteSpace(networkArg)
            ? CliValueParsers.ParseNetworkMode(networkArg, commandName)
            : null;

        List<TargetDeliveryEntry>? targets = null;
        if (targetSpecs.Count > 0)
        {
            targets = new List<TargetDeliveryEntry>(targetSpecs.Count);
            for (int i = 0; i < targetSpecs.Count; i++)
            {
                TargetDeliveryEntry entry = RunCommand.ParsePerItemTargetSpec(targetSpecs[i], ctx.Env.CurrentDirectory, commandName);
                bool isFile = File.Exists(entry.HostPath) && !Directory.Exists(entry.HostPath);
                bool isDir = Directory.Exists(entry.HostPath);
                if (isFile || isDir)
                {
                    FileDeliveryMode effective = HostPathMappingPolicy.ResolveEffectiveMode(entry.DeliveryMode, isFile);
                    HostPathPolicyEvaluation eval = HostPathMappingPolicy.Evaluate(
                        entry.HostPath,
                        isFile,
                        effective,
                        callerUserProfilePath: ctx.Env.UserProfileDirectory);
                    if (eval.IsBlocked)
                    {
                        throw CliException.PreconditionFailed(
                            eval.ErrorCode ?? IpcErrorCodes.SensitivePathBlocked,
                            eval.Message ?? $"Path '{entry.HostPath}' is blocked.",
                            command: commandName);
                    }

                    if (eval.RequiresExplicitConfirmation)
                    {
                        throw CliException.PreconditionFailed(
                            "DriveRootReadWriteConfirmationRequired",
                            eval.Message ?? $"Mapping drive root '{entry.HostPath}' read-write requires explicit confirmation.",
                            hint: "Run 'sandvisor run --mode ephemeral --no-attach --target map-rw:<drive-root> --confirm-drive-root-rw' first, then 'sandvisor exec <sandbox-id> -- <command>'.",
                            command: commandName);
                    }
                }

                targets.Add(entry);
            }
        }

        string operationId = Guid.NewGuid().ToString("N");
        var launchReq = new LaunchSandboxRequest(
            TargetPath: null,
            Arguments: null,
            LifecycleMode: LifecycleMode.Ephemeral,
            TemplateId: resolvedTemplateId,
            NetworkOverride: networkOverride,
            BehaviorMonitoringOverride: monitoringOverride,
            ApiHookingOverride: apiHookOverride,
            TargetEntries: targets,
            OperationId: operationId);

        IpcResponse resp;
        try
        {
            resp = await ctx.Ipc.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommandNames.LaunchSandbox, Launch: launchReq),
                commandName,
                cancellationToken,
                defaultTimeout: s_launchTimeout,
                ignoreGlobalTimeoutOverride: true).ConfigureAwait(false);
        }
        catch (CliException ex) when (ex.Error.ExitCode == CliExitCodes.Canceled)
        {
            await ctx.Ipc.TryCancelLaunchOperationBestEffortAsync(operationId).ConfigureAwait(false);
            throw;
        }

        if (!resp.Success || resp.LaunchedSandbox is null)
        {
            throw CliException.FromIpcResponse(resp, "Failed to start ephemeral sandbox.", commandName);
        }

        return (resp.LaunchedSandbox.SandboxId, resp.LaunchedSandbox.Name, resp.WarningMessage);
    }

    private static (string[] PreDash, string[]? PostDash) SplitAtFirstDoubleDash(string[] args)
    {
        bool nextIsOptionValue = false;
        for (int i = 0; i < args.Length; i++)
        {
            string token = args[i];
            if (nextIsOptionValue)
            {
                nextIsOptionValue = false;
                continue;
            }

            if (string.Equals(token, "--", StringComparison.Ordinal))
            {
                return (args[..i], args[(i + 1)..]);
            }

            if (s_valueExpectingExecOptions.Contains(token))
            {
                nextIsOptionValue = true;
            }
        }

        return (args, null);
    }

    private static Stream? ResolveRawOutputStream(CliRuntimeEnvironment env, bool isStderr)
    {
        if (isStderr)
        {
            if (env.RawStderr is not null)
            {
                return env.RawStderr;
            }

            return env.HasInjectedTextStderr ? null : Console.OpenStandardError();
        }

        if (env.RawStdout is not null)
        {
            return env.RawStdout;
        }

        return env.HasInjectedTextStdout ? null : Console.OpenStandardOutput();
    }

    private static async Task WriteHumanOutputChunkAsync(
        byte[] bytes,
        Stream? rawStream,
        TextWriter textWriter,
        CancellationToken cancellationToken)
    {
        if (rawStream is not null)
        {
            await rawStream.WriteAsync(bytes, cancellationToken).ConfigureAwait(false);
            await rawStream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        else
        {
            await textWriter.WriteAsync(s_utf8Replace.GetString(bytes)).ConfigureAwait(false);
            await textWriter.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    private static async Task PumpHostStdinAsync(
        CliRuntimeEnvironment env,
        CliExecStreamConnection connection,
        CancellationToken cancellationToken)
    {
        try
        {
            if (env.RawStdin is not null || !env.HasInjectedTextStdin)
            {
                Stream source = env.RawStdin ?? Console.OpenStandardInput();
                byte[] buffer = ArrayPool<byte>.Shared.Rent(StdinChunkBytes);
                try
                {
                    while (!cancellationToken.IsCancellationRequested)
                    {
                        int read = await source.ReadAsync(buffer.AsMemory(0, StdinChunkBytes), cancellationToken).ConfigureAwait(false);
                        if (read <= 0)
                        {
                            break;
                        }

                        await connection.SendFrameAsync(
                            new ExecStreamFrame(ExecStreamFrameTypes.Stdin, DataBase64: Convert.ToBase64String(buffer, 0, read)),
                            cancellationToken).ConfigureAwait(false);
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(buffer);
                }
            }
            else
            {
                char[] charBuf = new char[4096];
                while (!cancellationToken.IsCancellationRequested)
                {
                    int read = await env.Stdin.ReadAsync(charBuf.AsMemory(), cancellationToken).ConfigureAwait(false);
                    if (read <= 0)
                    {
                        break;
                    }

                    byte[] bytes = Encoding.UTF8.GetBytes(charBuf, 0, read);
                    if (bytes.Length > 0)
                    {
                        await connection.SendFrameAsync(
                            new ExecStreamFrame(ExecStreamFrameTypes.Stdin, DataBase64: Convert.ToBase64String(bytes)),
                            cancellationToken).ConfigureAwait(false);
                    }
                }
            }

            if (!cancellationToken.IsCancellationRequested)
            {
                await connection.SendFrameAsync(new ExecStreamFrame(ExecStreamFrameTypes.StdinEof), cancellationToken).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception)
        {
        }
    }

    private static async Task TrySendCancelFrameAsync(CliExecStreamConnection connection)
    {
        try
        {
            using var cancelTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(1));
            await connection.SendFrameAsync(new ExecStreamFrame(ExecStreamFrameTypes.Cancel), cancelTimeout.Token).ConfigureAwait(false);
        }
        catch (Exception)
        {
        }
    }

    private static void AppendBounded(MemoryStream target, byte[] chunk, int maxBytes, ref bool truncated)
    {
        int remaining = maxBytes - (int)target.Length;
        if (remaining > 0)
        {
            int toWrite = Math.Min(remaining, chunk.Length);
            target.Write(chunk, 0, toWrite);
            if (toWrite < chunk.Length)
            {
                truncated = true;
            }
        }
        else
        {
            truncated = true;
        }
    }

    private static byte[] DecodeFrameBytes(string? base64)
    {
        if (string.IsNullOrEmpty(base64))
        {
            return [];
        }

        try
        {
            return Convert.FromBase64String(base64);
        }
        catch (FormatException)
        {
            return [];
        }
    }

    private static CliException MapStreamError(ExecStreamFrame frame, string commandName)
    {
        var synthetic = new IpcResponse(
            RequestId: string.Empty,
            Success: false,
            ErrorMessage: frame.ErrorMessage ?? "Command execution failed inside sandbox.",
            ErrorCode: frame.ErrorCode);
        return CliException.FromIpcResponse(synthetic, "Command execution failed inside sandbox.", commandName);
    }
}
