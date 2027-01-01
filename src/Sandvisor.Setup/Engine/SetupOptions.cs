using System.Globalization;

namespace Sandvisor.Setup.Engine;

internal sealed record SetupOptions(
    bool Silent,
    bool Uninstall,
    bool IsUninstallWorker,
    bool AutoConfirmUninstall,
    bool NoLaunch,
    bool PurgeData,
    string? InstallDirOverride,
    string? PayloadDirectory,
    string? UninstallTargetDir,
    int WaitForPid,
    string? InitialLanguage,
    string? InitialTheme,
    bool Update = false,
    bool RelaunchUi = false,
    bool RelaunchTray = false,
    bool NoAutoStart = false,
    bool NoDesktopShortcut = false,
    bool NoContextMenu = false,
    bool KeepData = false,
    bool ParentWaits = false,
    bool SfxStaged = false)
{
    public static SetupOptions Parse(string[] args)
    {
        bool silent = false;
        bool uninstall = false;
        bool isUninstallWorker = false;
        bool autoConfirmUninstall = false;
        bool noLaunch = false;
        bool purgeData = false;
        bool update = false;
        bool relaunchUi = false;
        bool relaunchTray = false;
        bool noAutoStart = false;
        bool noDesktopShortcut = false;
        bool noContextMenu = false;
        bool keepData = false;
        bool parentWaits = false;
        bool sfxStaged = false;
        string? installDirOverride = null;
        string? payloadDirectory = null;
        string? uninstallTargetDir = null;
        int waitForPid = 0;
        string? initialLanguage = null;
        string? initialTheme = null;

        for (int i = 0; i < args.Length; i++)
        {
            string arg = args[i];
            if (string.Equals(arg, "--silent", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "/S", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "/SILENT", StringComparison.OrdinalIgnoreCase)
                || string.Equals(arg, "/VERYSILENT", StringComparison.OrdinalIgnoreCase))
            {
                silent = true;
                continue;
            }

            // The Microsoft Store submission API accepts at most 40 characters of installer parameters, so the
            // Store package uses this switch for --silent --no-launch --no-autostart --no-desktop-shortcut.
            if (string.Equals(arg, "--store", StringComparison.OrdinalIgnoreCase))
            {
                silent = true;
                noLaunch = true;
                noAutoStart = true;
                noDesktopShortcut = true;
                continue;
            }

            if (string.Equals(arg, "--no-autostart", StringComparison.OrdinalIgnoreCase))
            {
                noAutoStart = true;
                continue;
            }

            if (string.Equals(arg, "--no-desktop-shortcut", StringComparison.OrdinalIgnoreCase))
            {
                noDesktopShortcut = true;
                continue;
            }

            if (string.Equals(arg, "--no-context-menu", StringComparison.OrdinalIgnoreCase))
            {
                noContextMenu = true;
                continue;
            }

            if (string.Equals(arg, "--keep-data", StringComparison.OrdinalIgnoreCase))
            {
                keepData = true;
                continue;
            }

            if (string.Equals(arg, "--parent-waits", StringComparison.OrdinalIgnoreCase))
            {
                parentWaits = true;
                continue;
            }

            if (string.Equals(arg, "--sfx-staged", StringComparison.OrdinalIgnoreCase))
            {
                sfxStaged = true;
                continue;
            }

            if (string.Equals(arg, "--update", StringComparison.OrdinalIgnoreCase))
            {
                update = true;
                continue;
            }

            if (string.Equals(arg, "--relaunch-ui", StringComparison.OrdinalIgnoreCase))
            {
                relaunchUi = true;
                continue;
            }

            if (string.Equals(arg, "--relaunch-tray", StringComparison.OrdinalIgnoreCase))
            {
                relaunchTray = true;
                continue;
            }

            if (string.Equals(arg, "--uninstall", StringComparison.OrdinalIgnoreCase))
            {
                uninstall = true;
                continue;
            }

            if (string.Equals(arg, "--auto-confirm", StringComparison.OrdinalIgnoreCase))
            {
                autoConfirmUninstall = true;
                continue;
            }

            if (string.Equals(arg, "--no-launch", StringComparison.OrdinalIgnoreCase))
            {
                noLaunch = true;
                continue;
            }

            if (string.Equals(arg, "--purge-data", StringComparison.OrdinalIgnoreCase))
            {
                purgeData = true;
                continue;
            }

            if (TryReadValueOption(args, ref i, "--dir", out string? dirValue))
            {
                installDirOverride = NormalizeOptionPath(dirValue, "--dir");
                continue;
            }

            if (TryReadValueOption(args, ref i, "--payload", out string? payloadValue))
            {
                payloadDirectory = NormalizeOptionPath(payloadValue, "--payload");
                continue;
            }

            if (TryReadValueOption(args, ref i, "--uninstall-worker", out string? workerDirValue))
            {
                isUninstallWorker = true;
                uninstall = true;
                uninstallTargetDir = NormalizeOptionPath(workerDirValue, "--uninstall-worker");
                continue;
            }

            if (TryReadValueOption(args, ref i, "--wait-pid", out string? pidValue))
            {
                if (!int.TryParse(pidValue, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedPid)
                    || parsedPid <= 0)
                {
                    throw new ArgumentException($"Option '--wait-pid' requires a positive integer value (got '{pidValue}').");
                }

                waitForPid = parsedPid;
                continue;
            }

            if (TryReadValueOption(args, ref i, "--lang", out string? langValue))
            {
                initialLanguage = langValue;
                continue;
            }

            if (TryReadValueOption(args, ref i, "--theme", out string? themeValue))
            {
                initialTheme = themeValue;
                continue;
            }

            throw new ArgumentException($"Unknown command-line argument '{arg}'.");
        }

        if (purgeData && keepData)
        {
            throw new ArgumentException("Options '--purge-data' and '--keep-data' cannot be combined.");
        }

        if (update && payloadDirectory is not null)
        {
            throw new ArgumentException("Option '--payload' cannot be combined with '--update'.");
        }

        if (sfxStaged && payloadDirectory is not null)
        {
            throw new ArgumentException("Option '--payload' cannot be combined with '--sfx-staged'.");
        }

        if (uninstall && installDirOverride is not null)
        {
            throw new ArgumentException("Option '--dir' cannot be combined with '--uninstall' or '--uninstall-worker'.");
        }

        return new SetupOptions(
            Silent: silent,
            Uninstall: uninstall,
            IsUninstallWorker: isUninstallWorker,
            AutoConfirmUninstall: autoConfirmUninstall,
            NoLaunch: noLaunch,
            PurgeData: purgeData,
            InstallDirOverride: installDirOverride,
            PayloadDirectory: payloadDirectory,
            UninstallTargetDir: uninstallTargetDir,
            WaitForPid: waitForPid,
            InitialLanguage: initialLanguage,
            InitialTheme: initialTheme,
            Update: update,
            RelaunchUi: relaunchUi,
            RelaunchTray: relaunchTray,
            NoAutoStart: noAutoStart,
            NoDesktopShortcut: noDesktopShortcut,
            NoContextMenu: noContextMenu,
            KeepData: keepData,
            ParentWaits: parentWaits,
            SfxStaged: sfxStaged);
    }

    private static bool TryReadValueOption(string[] args, ref int index, string optionName, out string? value)
    {
        string arg = args[index];
        if (string.Equals(arg, optionName, StringComparison.OrdinalIgnoreCase))
        {
            if (index + 1 >= args.Length || string.IsNullOrWhiteSpace(args[index + 1]))
            {
                throw new ArgumentException($"Option '{optionName}' requires a value.");
            }

            value = args[++index].Trim().Trim('"');
            return true;
        }

        string prefix = $"{optionName}=";
        if (arg.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            string rawValue = arg[prefix.Length..].Trim().Trim('"');
            if (string.IsNullOrWhiteSpace(rawValue))
            {
                throw new ArgumentException($"Option '{prefix}' requires a non-empty value.");
            }

            value = rawValue;
            return true;
        }

        value = null;
        return false;
    }

    private static string NormalizeOptionPath(string? rawValue, string optionName)
    {
        if (string.IsNullOrWhiteSpace(rawValue))
        {
            throw new ArgumentException($"Option '{optionName}' requires a valid path.");
        }

        return Path.GetFullPath(rawValue.Trim().Trim('"'));
    }
}
