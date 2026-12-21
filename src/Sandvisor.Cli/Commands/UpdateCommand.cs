using System.Globalization;
using System.Text.Json;
using Microsoft.Win32;
using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;
using Sandvisor.Core.Updates;
using Sandvisor.Core.Versioning;

namespace Sandvisor.Cli.Commands;

internal static class UpdateCommand
{
    private const string UninstallRegistryPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Sandvisor";
    private static readonly string[] s_subcommands = ["status", "check"];

    public static async Task<int> ExecuteAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "update");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        string[] rest = args[1..];

        return sub switch
        {
            "status" => HandleStatus(ctx, rest),
            "check" => await HandleCheckAsync(ctx, rest, cancellationToken).ConfigureAwait(false),
            _ => throw UnknownSubcommand(sub),
        };
    }

    private static int HandleStatus(CliContext ctx, string[] args)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "update status");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "update status");
        }

        string rawVersion = ctx.Env.GetCliVersion();
        SemVer2 currentSemVer = ParseSemVerLenientOrZero(rawVersion);
        string normalizedVersion = currentSemVer.NormalizedString;
        UpdaterLocalState state = ReadPersistedUpdaterStateNoReparse(ctx.Env);
        UpdateChannel channel = ResolveEffectiveChannel(state, currentSemVer);

        bool isSigned = ctx.Env.IsSignedProductionBuild();
        bool devUnsignedAllowed = !isSigned
            && string.Equals(ctx.Env.GetEnvironmentVariable(UpdateCoordinator.DevAllowUnsignedEnvVar), "1", StringComparison.Ordinal);
        bool isSupportedInstall = isSigned
            ? IsRunningFromRegisteredInstallDirectory(Environment.ProcessPath ?? string.Empty)
            : devUnsignedAllowed;

        bool stagedReady = IsStagedPackageReady(state, currentSemVer);
        string? stagedVersion = stagedReady ? state.StagedVersion : null;
        string? stagedPath = stagedReady ? state.StagedInstallerPath : null;

        var dto = new CliUpdateStatusDto(
            CurrentVersion: normalizedVersion,
            Channel: channel,
            IsSupportedInstall: isSupportedInstall,
            AutoCheckEnabled: state.AutoCheckEnabled,
            AutoDownloadEnabled: state.AutoDownloadEnabled,
            LastCheckedUtc: state.LastCheckedUtc,
            StagedVersion: stagedVersion,
            StagedInstallerPath: stagedPath,
            StagedReady: stagedReady);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("update status", dto, CliJsonContext.Default.CliUpdateStatusDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(stagedReady ? stagedVersion! : normalizedVersion);
            return CliExitCodes.Success;
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
        [
            ("Current Version", dto.CurrentVersion),
            ("Channel", dto.Channel.ToString().ToLowerInvariant()),
            ("Supported Install", dto.IsSupportedInstall ? "yes" : "no"),
            ("Auto Check", dto.AutoCheckEnabled ? "enabled" : "disabled"),
            ("Auto Download", dto.AutoDownloadEnabled ? "enabled" : "disabled"),
            ("Last Checked", CliTextFormatter.FormatTimestamp(dto.LastCheckedUtc)),
            ("Staged Update", dto.StagedReady ? $"{dto.StagedVersion} ({dto.StagedInstallerPath})" : "none"),
        ]);
        return CliExitCodes.Success;
    }

    private static async Task<int> HandleCheckAsync(
        CliContext ctx,
        string[] args,
        CancellationToken cancellationToken)
    {
        CliOptionSpec[] specs = [new("channel", ExpectsValue: true)];
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "update check");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "update check");
        }

        string rawVersion = ctx.Env.GetCliVersion();
        SemVer2 currentSemVer = ParseSemVerLenientOrZero(rawVersion);
        string normalizedVersion = currentSemVer.NormalizedString;
        UpdaterLocalState state = ReadPersistedUpdaterStateNoReparse(ctx.Env);

        UpdateChannel channel;
        string? rawChannel = parsed.GetValue("channel");
        if (!string.IsNullOrWhiteSpace(rawChannel))
        {
            channel = rawChannel.Trim().ToLowerInvariant() switch
            {
                "stable" => UpdateChannel.Stable,
                "prerelease" or "pre-release" or "beta" or "rc" => UpdateChannel.Prerelease,
                _ => throw CliException.Usage(
                    $"Invalid --channel value '{rawChannel}'. Valid channels: stable, prerelease.",
                    command: "update check"),
            };
        }
        else
        {
            channel = ResolveEffectiveChannel(state, currentSemVer);
        }

        bool isSigned = ctx.Env.IsSignedProductionBuild();
        bool devUnsignedAllowed = !isSigned
            && string.Equals(ctx.Env.GetEnvironmentVariable(UpdateCoordinator.DevAllowUnsignedEnvVar), "1", StringComparison.Ordinal);

        UpdateFeedClient feedClient = devUnsignedAllowed
            ? new UpdateFeedClient(
                feedBaseUrl: ctx.Env.GetEnvironmentVariable(UpdateCoordinator.DevFeedBaseUrlEnvVar),
                downloadBaseUrl: ctx.Env.GetEnvironmentVariable(UpdateCoordinator.DevDownloadBaseUrlEnvVar),
                allowInsecureLoopbackForTesting: true)
            : new UpdateFeedClient();

        FeedFetchResult fetchResult;
        try
        {
            using var timeoutCts = ctx.Globals.TimeoutOverride.HasValue
                ? new CancellationTokenSource(ctx.Globals.TimeoutOverride.Value)
                : null;
            using var linkedCts = timeoutCts is not null
                ? CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, timeoutCts.Token)
                : null;
            CancellationToken effectiveCt = linkedCts?.Token ?? cancellationToken;

            // Always pass previousETag: null so CLI receives the full manifest rather than 304 NotModified.
            fetchResult = await feedClient.FetchManifestAsync(channel, previousETag: null, effectiveCt)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw CliException.Canceled("Update check cancelled by user.", command: "update check");
        }
        catch (Exception ex) when (ex is OperationCanceledException or TimeoutException)
        {
            throw CliException.Timeout($"Update manifest check timed out: {ex.Message}", command: "update check");
        }
        catch (Exception ex) when (ex is HttpRequestException or InvalidDataException or InvalidOperationException)
        {
            throw CliException.General(
                "UpdateCheckFailed",
                $"Failed to check for updates on channel '{channel.ToString().ToLowerInvariant()}': {ex.Message}",
                hint: "Check your internet connection or proxy settings and retry.",
                command: "update check");
        }

        UpdateManifest manifest = fetchResult.Manifest
            ?? throw CliException.General("UpdateCheckFailed", "Update feed returned an empty manifest.", command: "update check");

        SemVer2 latestSemVer = ParseSemVerLenientOrZero(manifest.Version);
        int currentBuild = Environment.OSVersion.Version.Build;
        bool blockedByWinBuild = manifest.MinWindowsBuild > 0 && currentBuild < manifest.MinWindowsBuild;

        string statusText;
        if (latestSemVer <= currentSemVer)
        {
            statusText = channel == UpdateChannel.Stable && currentSemVer.IsPrerelease
                ? "channel-ahead-of-stable"
                : "up-to-date";
        }
        else if (blockedByWinBuild)
        {
            statusText = "blocked-by-min-windows-build";
        }
        else
        {
            statusText = "available";
        }

        var dto = new CliUpdateCheckDto(
            CurrentVersion: normalizedVersion,
            Channel: channel,
            Status: statusText,
            LatestVersion: latestSemVer.NormalizedString,
            IsPrerelease: latestSemVer.IsPrerelease,
            MinWindowsBuild: manifest.MinWindowsBuild,
            CurrentWindowsBuild: currentBuild,
            BlockedByMinWindowsBuild: blockedByWinBuild,
            MinimumSupportedBaseImageFormatVersion: manifest.MinimumSupportedBaseImageFormatVersion,
            MinimumSupportedTemplateEnvironmentVersion: manifest.MinimumSupportedTemplateEnvironmentVersion,
            AssetSizeBytes: manifest.Asset.SizeBytes,
            AssetFileName: manifest.Asset.FileName,
            AssetSha256: manifest.Asset.Sha256,
            PublishedAtUtc: manifest.PublishedAtUtc);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("update check", dto, CliJsonContext.Default.CliUpdateCheckDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(statusText == "available" ? dto.LatestVersion! : dto.Status);
            return CliExitCodes.Success;
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
        [
            ("Status", dto.Status),
            ("Current Version", dto.CurrentVersion),
            ("Channel", dto.Channel.ToString().ToLowerInvariant()),
            ("Latest Version", dto.LatestVersion ?? "-"),
            ("Published", CliTextFormatter.FormatTimestamp(dto.PublishedAtUtc)),
            ("Installer Size", CliTextFormatter.FormatBytes(dto.AssetSizeBytes)),
            ("Min Windows Build", dto.MinWindowsBuild?.ToString(CultureInfo.InvariantCulture) ?? "-"),
        ]);
        return CliExitCodes.Success;
    }

    private static UpdaterLocalState ReadPersistedUpdaterStateNoReparse(CliRuntimeEnvironment env)
    {
        string cacheDir = ResolveUpdaterCacheDirectory(env);
        string statePath = Path.GetFullPath(Path.Combine(cacheDir, "updater-state.json"));

        try
        {
            if (!PipeSecurityHelper.TryInspectLocalPathNoReparse(
                statePath,
                out bool exists,
                out bool isDirectory,
                out bool isReparsePoint,
                out string? canonicalFinalPath,
                out _)
                || !exists
                || isDirectory
                || isReparsePoint
                || (!string.IsNullOrWhiteSpace(canonicalFinalPath)
                    && !string.Equals(canonicalFinalPath, statePath, StringComparison.OrdinalIgnoreCase)))
            {
                return new UpdaterLocalState();
            }

            byte[] bytes = File.ReadAllBytes(statePath);
            return JsonSerializer.Deserialize(bytes, SandvisorUpdateJsonContext.Default.UpdaterLocalState)
                ?? new UpdaterLocalState();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            return new UpdaterLocalState();
        }
    }

    private static bool IsStagedPackageReady(UpdaterLocalState state, SemVer2 currentSemVer)
    {
        if (string.IsNullOrWhiteSpace(state.StagedVersion)
            || string.IsNullOrWhiteSpace(state.StagedInstallerPath)
            || !SemVer2.TryParseLenient(state.StagedVersion, out SemVer2 stagedVer)
            || stagedVer <= currentSemVer)
        {
            return false;
        }

        string stagingRoot = Path.TrimEndingDirectorySeparator(Path.GetFullPath(SandvisorConstants.DefaultUpdatesStagingRoot));
        string candidate;
        try
        {
            candidate = Path.GetFullPath(state.StagedInstallerPath.Trim());
        }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }

        if (!HostPathMappingPolicy.IsSameOrDescendant(candidate, stagingRoot))
        {
            return false;
        }

        return PipeSecurityHelper.TryInspectLocalPathNoReparse(
            candidate,
            out bool exists,
            out bool isDirectory,
            out bool isReparsePoint,
            out string? canonicalFinalPath,
            out _)
            && exists
            && !isDirectory
            && !isReparsePoint
            && (string.IsNullOrWhiteSpace(canonicalFinalPath)
                || (string.Equals(canonicalFinalPath, candidate, StringComparison.OrdinalIgnoreCase)
                    && HostPathMappingPolicy.IsSameOrDescendant(canonicalFinalPath, stagingRoot)));
    }

    private static string ResolveUpdaterCacheDirectory(CliRuntimeEnvironment env)
    {
        if (!string.IsNullOrWhiteSpace(env.UpdaterLocalCacheDirectory))
        {
            return Path.GetFullPath(env.UpdaterLocalCacheDirectory);
        }

        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (string.IsNullOrWhiteSpace(localAppData))
        {
            localAppData = Path.GetTempPath();
        }

        return Path.Combine(localAppData, "Sandvisor", "Updates");
    }

    private static UpdateChannel ResolveEffectiveChannel(UpdaterLocalState state, SemVer2 currentSemVer)
    {
        if (state.Channel.HasValue)
        {
            return state.Channel.Value;
        }

        if (currentSemVer.IsPrerelease)
        {
            return UpdateChannel.Prerelease;
        }

        // Mirror UpdateCoordinator (PR #47): preserve Pre-release channel across upgrades from a pre-release build/stage.
        bool upgradedFromPrereleaseVersion = !string.IsNullOrWhiteSpace(state.LastRunningVersion)
            && SemVer2.TryParseLenient(state.LastRunningVersion, out SemVer2 prevVer)
            && prevVer.IsPrerelease
            && currentSemVer >= prevVer;
        bool upgradedFromPrereleaseStage = state.StagedChannel == UpdateChannel.Prerelease
            && !string.IsNullOrWhiteSpace(state.StagedVersion)
            && SemVer2.TryParseLenient(state.StagedVersion, out SemVer2 stagedVer)
            && stagedVer <= currentSemVer;

        return upgradedFromPrereleaseVersion || upgradedFromPrereleaseStage
            ? UpdateChannel.Prerelease
            : UpdateChannel.Stable;
    }

    private static SemVer2 ParseSemVerLenientOrZero(string raw)
    {
        string trimmed = raw.Trim();
        if (trimmed.StartsWith('v') || trimmed.StartsWith('V'))
        {
            trimmed = trimmed[1..].TrimStart();
        }

        int plus = trimmed.IndexOf('+');
        if (plus >= 0)
        {
            trimmed = trimmed[..plus];
        }

        return SemVer2.TryParseLenient(trimmed, out SemVer2 parsed) ? parsed : default;
    }

    private static bool IsRunningFromRegisteredInstallDirectory(string executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return false;
        }

        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(UninstallRegistryPath, writable: false);
            string? installLocation = key?.GetValue("InstallLocation") as string;
            if (string.IsNullOrWhiteSpace(installLocation))
            {
                return false;
            }

            string normalizedInstall = Path.GetFullPath(installLocation.Trim()).TrimEnd('\\', '/') + Path.DirectorySeparatorChar;
            string normalizedExe = Path.GetFullPath(executablePath);
            return normalizedExe.StartsWith(normalizedInstall, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is System.Security.SecurityException or UnauthorizedAccessException or IOException or ArgumentException or NotSupportedException or PathTooLongException)
        {
            return false;
        }
    }

    private static CliException UnknownSubcommand(string sub)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(sub, s_subcommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor-cli update {suggestion}'? Valid subcommands: {string.Join(", ", s_subcommands)}."
            : $"Valid subcommands: {string.Join(", ", s_subcommands)}.";
        return CliException.Usage($"Unknown 'update' subcommand '{sub}'.", hint: hint, command: "update");
    }
}
