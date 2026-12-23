using Sandvisor.Cli.Infrastructure;
using Sandvisor.Core.Shell;

namespace Sandvisor.Cli.Commands;

internal static class MenuCommand
{
    private const string CliLogCategory = "Sandvisor.Cli";
    private static readonly string[] s_subcommands = ["status", "install", "uninstall"];

    public static int ExecuteGroup(CliContext ctx, ReadOnlySpan<string> args)
    {
        if (args.Length == 0 || ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "menu");
        }

        string sub = args[0].Trim().ToLowerInvariant();
        ReadOnlySpan<string> rest = args[1..];

        return sub switch
        {
            "status" => ExecuteStatus(ctx, rest),
            "install" => ExecuteInstall(ctx, rest),
            "uninstall" => ExecuteUninstall(ctx, rest),
            _ => throw UnknownSubcommand(sub),
        };
    }

    public static int ExecuteStatus(CliContext ctx, ReadOnlySpan<string> args)
    {
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "menu status");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "menu status");
        }

        string installDir = Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory);
        bool supported = ModernContextMenuRegistrar.IsSupportedOnCurrentOs;
        bool canRegister = ModernContextMenuRegistrar.CanRegisterInDirectory(installDir);
        var registrar = new ModernContextMenuRegistrar();
        bool installed = registrar.IsInstalledForDirectory(installDir);

        var dto = new CliMenuStatusDto(
            SupportedOnCurrentOs: supported,
            CanRegisterInInstallDir: canRegister,
            IsInstalled: installed,
            InstallDirectory: installDir);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("menu status", dto, CliJsonContext.Default.CliMenuStatusDto);
            return CliExitCodes.Success;
        }

        if (ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(installed ? "installed" : "not-installed");
            return CliExitCodes.Success;
        }

        CliTextFormatter.WriteKeyValues(ctx.Output.Stdout,
        [
            ("Windows 11 Supported", supported ? "yes" : "no"),
            ("Package Ready", canRegister ? "yes" : "no"),
            ("Installed", installed ? "yes" : "no"),
            ("Install Directory", installDir),
        ]);
        return CliExitCodes.Success;
    }

    public static int ExecuteInstall(CliContext ctx, ReadOnlySpan<string> args)
    {
        if (ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "menu");
        }

        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, [], "menu install");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage($"Unexpected positional argument '{parsed.Positionals[0]}'.", command: "menu install");
        }

        string installDir = AppContext.BaseDirectory;
        ModernContextMenuRegistrar.RemoveLegacyClassicContextMenuKeys();

        if (!ModernContextMenuRegistrar.CanRegisterInDirectory(installDir))
        {
            const string SkipMessage =
                "Skipping Windows 11 modern context menu registration (unsigned local build or Sandvisor.ShellExt.msix not present).";
            ctx.Logger?.Info(CliLogCategory, $"{SkipMessage} (dir='{installDir}').");

            var skipDto = new CliMenuActionDto("install", AllUsers: false, Skipped: true, Message: SkipMessage);
            if (ctx.Output.IsJson)
            {
                ctx.Output.WriteJsonSuccess("menu install", skipDto, CliJsonContext.Default.CliMenuActionDto);
                return CliExitCodes.Success;
            }

            if (!ctx.Output.IsQuiet)
            {
                ctx.Output.Stdout.WriteLine(SkipMessage);
            }

            return CliExitCodes.Success;
        }

        var registrar = new ModernContextMenuRegistrar();
        (bool success, string? errorMessage) = registrar.Install(installDir);
        if (!success)
        {
            string detail = string.IsNullOrWhiteSpace(errorMessage)
                ? "Failed to register Windows 11 modern context menu package."
                : errorMessage;
            ctx.Logger?.Warning(CliLogCategory, $"Modern context menu installation failed (dir='{installDir}'): {detail}");
            throw CliException.General(
                "ContextMenuInstallFailed",
                $"Failed to install Windows 11 modern context menu: {detail}",
                command: "menu install");
        }

        const string SuccessMessage = "Windows 11 modern Sandvisor context menu installed.";
        ctx.Logger?.Info(CliLogCategory, $"Installed Windows 11 modern context menu package from '{installDir}'.");
        var dto = new CliMenuActionDto("install", AllUsers: false, Skipped: false, Message: SuccessMessage);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("menu install", dto, CliJsonContext.Default.CliMenuActionDto);
            return CliExitCodes.Success;
        }

        if (!ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(SuccessMessage);
        }

        return CliExitCodes.Success;
    }

    public static int ExecuteUninstall(CliContext ctx, ReadOnlySpan<string> args)
    {
        if (ctx.Globals.HelpRequested)
        {
            return HelpCommand.PrintHelp(ctx.Output.Stdout, "menu");
        }

        CliOptionSpec[] specs = [new("all-users")];
        ParsedCommandArgs parsed = CliArgumentParser.Parse(args, specs, "menu uninstall");
        if (parsed.Positionals.Count > 0)
        {
            throw CliException.Usage(
                $"Unrecognized argument '{parsed.Positionals[0]}'. Usage: sandvisor-cli menu uninstall [--all-users]",
                command: "menu uninstall");
        }

        bool allUsers = parsed.HasFlag("all-users");
        if (allUsers && !ctx.Env.IsElevatedAdmin)
        {
            throw CliException.ElevationRequired(
                detail: "Uninstalling the Windows 11 context menu for --all-users requires an elevated Administrator terminal.",
                localOnly: true,
                command: "menu uninstall");
        }

        var registrar = new ModernContextMenuRegistrar();
        (bool success, string? errorMessage) = registrar.Uninstall(allUsers);
        if (!success)
        {
            string detail = string.IsNullOrWhiteSpace(errorMessage)
                ? "Failed to remove Windows 11 modern context menu package."
                : errorMessage;
            ctx.Logger?.Warning(CliLogCategory, $"Modern context menu uninstallation failed (allUsers={allUsers}): {detail}");
            throw CliException.General(
                "ContextMenuUninstallFailed",
                $"Failed to uninstall Windows 11 modern context menu: {detail}",
                command: "menu uninstall");
        }

        string msg = allUsers
            ? "Windows 11 modern Sandvisor context menu removed for all users."
            : "Windows 11 modern Sandvisor context menu removed.";
        ctx.Logger?.Info(CliLogCategory, $"Uninstalled Windows 11 modern context menu package (allUsers={allUsers}).");
        var dto = new CliMenuActionDto("uninstall", AllUsers: allUsers, Skipped: false, Message: msg);

        if (ctx.Output.IsJson)
        {
            ctx.Output.WriteJsonSuccess("menu uninstall", dto, CliJsonContext.Default.CliMenuActionDto);
            return CliExitCodes.Success;
        }

        if (!ctx.Output.IsQuiet)
        {
            ctx.Output.Stdout.WriteLine(msg);
        }

        return CliExitCodes.Success;
    }

    private static CliException UnknownSubcommand(string sub)
    {
        string? suggestion = CliArgumentParser.SuggestClosest(sub, s_subcommands);
        string hint = suggestion is not null
            ? $"Did you mean 'sandvisor-cli menu {suggestion}'? Valid subcommands: {string.Join(", ", s_subcommands)}."
            : $"Valid subcommands: {string.Join(", ", s_subcommands)}.";
        return CliException.Usage($"Unknown 'menu' subcommand '{sub}'.", hint: hint, command: "menu");
    }
}
