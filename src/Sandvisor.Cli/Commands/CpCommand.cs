using System.Globalization;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Models;

namespace Sandvisor.Cli.Commands;

internal static class CpCommand
{
    private const int DefaultMaxMb = 256;
    private const int MinMaxMb = 1;
    private const int MaxAllowedMb = 2048;

    private static readonly TimeSpan s_defaultCopyTimeout = TimeSpan.FromMinutes(10);

    private static readonly CliOptionSpec[] s_cpOptions =
    [
        new("overwrite"),
        new("max-mb", ExpectsValue: true),
        new("start"),
    ];

    private readonly record struct CopyEndpoint(bool IsSandbox, string? SandboxSelector, string Path);

    public static async Task<int> ExecuteAsync(
        string[] args,
        CliContext ctx,
        CancellationToken cancellationToken,
        string commandName = "cp")
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, s_cpOptions, commandName);
        if (parsed.Positionals.Count != 2)
        {
            throw CliException.Usage(
                "Usage: sandvisor-cli cp <source> <destination> [--overwrite] [--max-mb <mb>] [--start]",
                hint: "Specify one local host path and one sandbox endpoint (<sandbox-id-or-name>:<guest-path>).",
                command: commandName);
        }

        bool overwrite = parsed.HasFlag("overwrite");
        bool autoStart = parsed.HasFlag("start");
        int maxMb = parsed.GetInt("max-mb", MinMaxMb, MaxAllowedMb, commandName) ?? DefaultMaxMb;

        CopyEndpoint source = ParseCopyEndpoint(parsed.Positionals[0], ctx.Env.CurrentDirectory, "source", commandName);
        CopyEndpoint destination = ParseCopyEndpoint(parsed.Positionals[1], ctx.Env.CurrentDirectory, "destination", commandName);

        if (source.IsSandbox == destination.IsSandbox)
        {
            if (source.IsSandbox)
            {
                throw CliException.Usage(
                    "Direct sandbox-to-sandbox copy is not supported.",
                    hint: "Copy from the source sandbox to a local host path first, then copy to the target sandbox.",
                    command: commandName);
            }

            throw CliException.Usage(
                "One of <source> or <destination> must specify a sandbox as <sandbox-id-or-name>:<guest-path>.",
                hint: "If your sandbox has a single-letter custom name, specify its canonical ID (for example, sbx-...:C:\\Users\\admin\\file.txt).",
                command: commandName);
        }

        string direction = destination.IsSandbox ? CopyDirections.ToSandbox : CopyDirections.FromSandbox;
        string sandboxSelector = destination.IsSandbox ? destination.SandboxSelector! : source.SandboxSelector!;
        string sourcePath = source.Path;
        string destPath = destination.Path;

        string sandboxId;
        bool sandboxStarted = false;
        var warnings = new List<string>();

        if (autoStart)
        {
            (sandboxId, _, sandboxStarted, string? startWarn) = await ExecCommand
                .ResolveAndEnsureRunningAsync(sandboxSelector, ctx, commandName, cancellationToken)
                .ConfigureAwait(false);
            if (!string.IsNullOrWhiteSpace(startWarn))
            {
                warnings.Add(startWarn);
            }
        }
        else
        {
            sandboxId = await ResourceResolver
                .ResolveSandboxIdForDirectCommandAsync(sandboxSelector, ctx.Ipc, commandName, cancellationToken)
                .ConfigureAwait(false);
        }

        var copyRequest = new CopySandboxFilesRequest(
            SandboxId: sandboxId,
            Direction: direction,
            SourcePath: sourcePath,
            DestinationPath: destPath,
            Overwrite: overwrite,
            MaxTotalMb: maxMb);

        IpcResponse response = await ctx.Ipc.SendAsync(
            new IpcRequest(
                RequestId: Guid.NewGuid().ToString("N"),
                Command: IpcCommandNames.CopySandboxFiles,
                CopySandboxFiles: copyRequest),
            commandName,
            cancellationToken,
            defaultTimeout: s_defaultCopyTimeout).ConfigureAwait(false);

        if (!response.Success || response.CopySandboxFiles is null)
        {
            throw CliException.FromIpcResponse(response, "File copy operation failed.", commandName);
        }

        CopySandboxFilesResponse copyResult = response.CopySandboxFiles;
        if (copyResult.Warnings is { Count: > 0 })
        {
            warnings.AddRange(copyResult.Warnings);
        }

        var dto = new CliCopyResultDto(
            SandboxId: copyResult.SandboxId,
            SandboxName: copyResult.SandboxName,
            Direction: copyResult.Direction,
            SourcePath: copyResult.SourcePath,
            DestinationPath: copyResult.DestinationPath,
            IsDirectory: copyResult.IsDirectory,
            FilesCopied: copyResult.FilesCopied,
            DirectoriesCreated: copyResult.DirectoriesCreated,
            BytesTransferred: copyResult.BytesTransferred,
            SkippedReparsePoints: copyResult.SkippedReparsePoints,
            Sha256: copyResult.Sha256,
            DurationMs: copyResult.DurationMs,
            SandboxStarted: sandboxStarted);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess(commandName, dto, CliJsonContext.Default.CliCopyResultDto, warnings);
            return CliExitCodes.Success;
        }

        ctx.Output.WriteWarnings(warnings);
        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(dto.DestinationPath);
            return CliExitCodes.Success;
        }

        var rows = new List<(string Key, string Value)>
        {
            ("Sandbox ID", dto.SandboxId),
            ("Sandbox Name", dto.SandboxName),
            ("Direction", dto.Direction),
            ("Source", dto.SourcePath),
            ("Destination", dto.DestinationPath),
            ("Kind", dto.IsDirectory ? "directory" : "file"),
            ("Files Copied", dto.FilesCopied.ToString(CultureInfo.InvariantCulture)),
            ("Directories Created", dto.DirectoriesCreated.ToString(CultureInfo.InvariantCulture)),
            ("Transferred", CliTextFormatter.FormatBytes(dto.BytesTransferred)),
            ("Duration", string.Create(CultureInfo.InvariantCulture, $"{dto.DurationMs} ms")),
        };

        if (!string.IsNullOrWhiteSpace(dto.Sha256))
        {
            rows.Add(("SHA-256", dto.Sha256));
        }

        if (dto.SkippedReparsePoints > 0)
        {
            rows.Add(("Skipped Reparse Points", dto.SkippedReparsePoints.ToString(CultureInfo.InvariantCulture)));
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout, rows);
        return CliExitCodes.Success;
    }

    private static CopyEndpoint ParseCopyEndpoint(
        string rawInput,
        string currentDirectory,
        string roleLabel,
        string commandName)
    {
        if (string.IsNullOrWhiteSpace(rawInput))
        {
            throw CliException.Usage($"Empty {roleLabel} path.", command: commandName);
        }

        string trimmed = rawInput.Trim();
        int firstColon = trimmed.IndexOf(':');

        // Windows drive letter path (e.g., C:\temp\file.txt or D:/out).
        if (firstColon == 1 && char.IsAsciiLetter(trimmed[0]))
        {
            string normalizedHost = CliPathHelper.NormalizeLocalHostPath(trimmed, currentDirectory, roleLabel, commandName);
            return new CopyEndpoint(IsSandbox: false, SandboxSelector: null, Path: normalizedHost);
        }

        if (firstColon == 0)
        {
            throw CliException.Usage(
                $"Missing sandbox ID or name before ':' in {roleLabel} '{rawInput}'.",
                hint: "Format sandbox endpoints as <sandbox-id-or-name>:<guest-path>.",
                command: commandName);
        }

        if (firstColon > 1)
        {
            string selector = trimmed[..firstColon].Trim();
            string guestPath = trimmed[(firstColon + 1)..].Trim();
            if (string.IsNullOrWhiteSpace(selector) || string.IsNullOrWhiteSpace(guestPath))
            {
                throw CliException.Usage(
                    $"Invalid sandbox endpoint '{rawInput}'. Expected <sandbox-id-or-name>:<guest-path>.",
                    command: commandName);
            }

            return new CopyEndpoint(IsSandbox: true, SandboxSelector: selector, Path: guestPath);
        }

        // No colon -> relative local host path.
        string fullHost = CliPathHelper.NormalizeLocalHostPath(trimmed, currentDirectory, roleLabel, commandName);
        return new CopyEndpoint(IsSandbox: false, SandboxSelector: null, Path: fullHost);
    }
}
