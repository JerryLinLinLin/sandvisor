using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class DiagnosticsCommand
{
    private const string CliLogCategory = "Sandvisor.Cli";

    public static async Task<int> ExecuteGroupAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "diagnostics");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        if (string.Equals(sub, "export", StringComparison.Ordinal))
        {
            return await ExecuteExportAsync(ctx, args[1..], cancellationToken).ConfigureAwait(false);
        }

        throw CliException.Usage(
            $"Unknown 'diagnostics' subcommand '{sub}'. Valid subcommand: export.",
            command: "diagnostics");
    }

    public static async Task<int> ExecuteExportAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "diagnostics");
        }

        CliOptionSpec[] specs =
        [
            new("output", ShortName: "o", ExpectsValue: true),
            new("offline"),
            new("no-fallback"),
        ];

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "diagnostics export");
        if (parsed.Positionals.Count > 1)
        {
            throw CliException.Usage(
                "Usage: sandvisor-cli diagnostics export [output-path] [-o|--output <path>] [--offline] [--no-fallback]",
                command: "diagnostics export");
        }

        string? optionOutput = parsed.GetValue("output");
        string? positionalOutput = parsed.Positionals.Count == 1 ? parsed.Positionals[0] : null;
        if (!string.IsNullOrWhiteSpace(optionOutput) && !string.IsNullOrWhiteSpace(positionalOutput))
        {
            throw CliException.Usage(
                "Specify either a positional [output-path] or -o|--output <path>, not both.",
                command: "diagnostics export");
        }

        bool offlineOnly = parsed.HasFlag("offline");
        bool noFallback = parsed.HasFlag("no-fallback");
        if (offlineOnly && noFallback)
        {
            throw CliException.Usage(
                "Options '--offline' and '--no-fallback' cannot be used together.",
                command: "diagnostics export");
        }

        string? rawRequestedPath = optionOutput ?? positionalOutput;
        string? normalizedRequestedPath = !string.IsNullOrWhiteSpace(rawRequestedPath)
            ? CliPathHelper.NormalizeLocalHostPath(rawRequestedPath, ctx.Env.CurrentDirectory, "--output", "diagnostics export")
            : null;
        bool requestedEndsWithSeparator = !string.IsNullOrWhiteSpace(rawRequestedPath)
            && (rawRequestedPath.Trim().Trim('"').EndsWith(Path.DirectorySeparatorChar)
                || rawRequestedPath.Trim().Trim('"').EndsWith(Path.AltDirectorySeparatorChar));

        string defaultDesktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        if (string.IsNullOrWhiteSpace(defaultDesktop))
        {
            defaultDesktop = ctx.Env.UserProfileDirectory;
        }

        string timestamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        string resolvedFullPath = ResolveDiagnosticsTargetZipPath(
            normalizedRequestedPath,
            requestedEndsWithSeparator,
            defaultDesktop,
            $"Sandvisor-Diagnostics-{timestamp}.zip");

        ctx.Logger?.Info(CliLogCategory, $"Exporting diagnostic bundle to '{resolvedFullPath}' (offlineOnly={offlineOnly}).");
        ctx.Logger?.Flush();

        string? fallbackReason = null;
        if (offlineOnly)
        {
            fallbackReason = "RequestedOffline";
        }
        else
        {
            try
            {
                IpcResponse response = await ctx.Ipc.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommandNames.ExportDiagnostics,
                        Path: resolvedFullPath),
                    "diagnostics export",
                    cancellationToken,
                    defaultTimeout: TimeSpan.FromMinutes(3)).ConfigureAwait(false);

                if (response.Success)
                {
                    string savedPath = string.IsNullOrWhiteSpace(response.DiagnosticBundlePath)
                        ? resolvedFullPath
                        : response.DiagnosticBundlePath;
                    ctx.Logger?.Flush();
                    await HostDiagnosticsSnapshot.AppendClientDiagnosticsToZipAsync(
                        savedPath,
                        redactionKeyBase64: response.DiagnosticRedactionKey,
                        clientDebugLoggingEnabled: ctx.Logger?.IsDebugEnabled == true,
                        warningSink: ctx.Logger,
                        cancellationToken: cancellationToken).ConfigureAwait(false);

                    ctx.Logger?.Info(CliLogCategory, $"Diagnostic bundle exported to '{savedPath}'.");
                    var onlineDto = new CliDiagnosticsExportDto(savedPath, Mode: "online");

                    if (ctx.Output.IsJson)
                    {
                        ctx.Output.WriteJsonSuccess("diagnostics export", onlineDto, CliJsonContext.Default.CliDiagnosticsExportDto);
                        return CliExitCodes.Success;
                    }

                    if (ctx.Output.IsQuiet)
                    {
                        ctx.Output.Stdout.WriteLine(savedPath);
                        return CliExitCodes.Success;
                    }

                    ctx.Output.Stdout.WriteLine($"Diagnostic bundle saved to: {savedPath}");
                    return CliExitCodes.Success;
                }

                // Never mask security/path/signature denials as an offline fallback.
                if (string.Equals(response.ErrorCode, IpcErrorCodes.AccessDenied, StringComparison.OrdinalIgnoreCase)
                    || string.Equals(response.ErrorCode, IpcErrorCodes.UnauthorizedClient, StringComparison.OrdinalIgnoreCase))
                {
                    throw CliException.FromIpcResponse(response, "Diagnostic export access denied.", "diagnostics export");
                }

                if (noFallback)
                {
                    throw CliException.FromIpcResponse(response, "Failed to export online diagnostics.", "diagnostics export");
                }

                if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
                {
                    fallbackReason = "ElevationRequired";
                    ctx.Output.WriteDiagnosticNotice(
                        "Note: Full service and guest diagnostics require an elevated terminal (Run as Administrator). Falling back to offline client diagnostics.");
                }
                else
                {
                    fallbackReason = $"ServiceExportFailed ({response.ErrorCode ?? "unknown"}: {response.ErrorMessage ?? "unavailable"})";
                    ctx.Output.WriteDiagnosticNotice(
                        $"Note: Service diagnostic export failed ({response.ErrorMessage ?? "unavailable"}). Falling back to offline client diagnostics.");
                }
            }
            catch (CliException ex) when (string.Equals(ex.Error.Code, "ElevationCancelled", StringComparison.OrdinalIgnoreCase)
                || string.Equals(ex.Error.Code, IpcErrorCodes.AccessDenied, StringComparison.OrdinalIgnoreCase)
                || string.Equals(ex.Error.Code, IpcErrorCodes.UnauthorizedClient, StringComparison.OrdinalIgnoreCase)
                || ex.Error.ExitCode == CliExitCodes.Canceled)
            {
                throw;
            }
            catch (CliException ex) when (ex.Error.ExitCode is CliExitCodes.ServiceUnavailable or CliExitCodes.Timeout)
            {
                if (noFallback)
                {
                    throw;
                }

                fallbackReason = $"ServiceUnreachable ({ex.Error.Code})";
                ctx.Output.WriteDiagnosticNotice(
                    "Note: Sandvisor.Service is unreachable. Falling back to offline client diagnostics.");
            }
        }

        string offlinePath = ResolveDiagnosticsTargetZipPath(
            normalizedRequestedPath,
            requestedEndsWithSeparator,
            defaultDesktop,
            $"Sandvisor-Diagnostics-Offline-{timestamp}.zip");
        if (!string.IsNullOrWhiteSpace(normalizedRequestedPath)
            && string.Equals(Path.GetExtension(offlinePath), ".zip", StringComparison.OrdinalIgnoreCase)
            && !Path.GetFileName(offlinePath).Contains("Offline", StringComparison.OrdinalIgnoreCase))
        {
            string? dir = Path.GetDirectoryName(offlinePath);
            string stem = Path.GetFileNameWithoutExtension(offlinePath);
            offlinePath = string.IsNullOrWhiteSpace(dir)
                ? $"{stem}-Offline.zip"
                : Path.Combine(dir, $"{stem}-Offline.zip");
        }

        // Refuse reparse points/junctions in the offline output target chain before creating the archive.
        CliPathHelper.EnsureNoReparsePointInPathChain(offlinePath, "diagnostics export");

        ctx.Logger?.Flush();
        string savedOfflinePath = await HostDiagnosticsSnapshot.CreateOfflineDiagnosticBundleAsync(
            offlinePath,
            reason: fallbackReason ?? "OfflineFallback",
            callerAssembly: typeof(Program).Assembly,
            clientDebugLoggingEnabled: ctx.Logger?.IsDebugEnabled == true,
            warningSink: ctx.Logger,
            cancellationToken: cancellationToken).ConfigureAwait(false);

        ctx.Logger?.Info(CliLogCategory, $"Offline client diagnostic bundle exported to '{savedOfflinePath}'.");
        var offlineDto = new CliDiagnosticsExportDto(savedOfflinePath, Mode: "offline", FallbackReason: fallbackReason);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("diagnostics export", offlineDto, CliJsonContext.Default.CliDiagnosticsExportDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(savedOfflinePath);
            return CliExitCodes.Success;
        }

        ctx.Output.Stdout.WriteLine($"Offline client diagnostic bundle saved to: {savedOfflinePath}");
        return CliExitCodes.Success;
    }

    private static string ResolveDiagnosticsTargetZipPath(
        string? normalizedRequestedPath,
        bool requestedEndsWithSeparator,
        string fallbackDir,
        string defaultFileName)
    {
        if (string.IsNullOrWhiteSpace(normalizedRequestedPath))
        {
            return Path.Combine(fallbackDir, defaultFileName);
        }

        string fullPath = PipeSecurityHelper.ValidateCallerHostPathSyntax(normalizedRequestedPath);
        bool lacksZipExtension = !string.Equals(
            Path.GetExtension(fullPath),
            ".zip",
            StringComparison.OrdinalIgnoreCase);

        return Directory.Exists(fullPath) || requestedEndsWithSeparator || lacksZipExtension
            ? Path.Combine(fullPath, defaultFileName)
            : fullPath;
    }
}
