using System.Globalization;
using Microsoft.Win32;
using Sandvisor.Core.Localization;

namespace Sandvisor.Core.Shell;

public sealed class ClassicContextMenuRegistrar
{
    public const string DefaultClassesRootSubKeyPath = @"Software\Classes";

    private const string MuiVerbValueName = "MUIVerb";
    private const string IconValueName = "Icon";
    private const string ExtendedSubCommandsKeyValueName = "ExtendedSubCommandsKey";
    private const string CommandFlagsValueName = "CommandFlags";
    private const int SeparatorBeforeFlag = 0x20;

    private const string FileEntryRelativePath = @"*\shell\Sandvisor";
    private const string DirectoryEntryRelativePath = @"Directory\shell\Sandvisor";
    private const string DirectoryBackgroundEntryRelativePath = @"Directory\Background\shell\Sandvisor";

    private const string ContextMenuStoreKeyName = "Sandvisor.ContextMenu";
    private const string BackgroundContextMenuStoreKeyName = "Sandvisor.ContextMenu.Background";

    private const string DesktopAppExecutableName = "Sandvisor.App.exe";
    private const string CliExecutableName = "sandvisor-cli.exe";

    private const string RunEphemeralVerbKey = "01_RunEphemeral";
    private const string RunPersistentVerbKey = "02_RunPersistent";
    private const string ChooseProfileVerbKey = "03_ChooseProfile";

    private readonly RegistryKey _rootHive;
    private readonly string _classesBasePath;

    public ClassicContextMenuRegistrar()
        : this(Registry.CurrentUser, DefaultClassesRootSubKeyPath)
    {
    }

    public ClassicContextMenuRegistrar(string classesBasePath)
        : this(Registry.CurrentUser, classesBasePath)
    {
    }

    public ClassicContextMenuRegistrar(RegistryKey rootHive, string classesBasePath)
    {
        ArgumentNullException.ThrowIfNull(rootHive);
        ArgumentException.ThrowIfNullOrWhiteSpace(classesBasePath);

        _rootHive = rootHive;
        _classesBasePath = classesBasePath.Trim('\\');
    }

    public string ClassesBasePath => _classesBasePath;

    public void Install(string launcherExecutablePath, string? iconPath = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(launcherExecutablePath);

        string normalizedLauncherPath = Path.GetFullPath(launcherExecutablePath.Trim().Trim('"'));
        bool useCliSubcommands = IsCliExecutable(normalizedLauncherPath);
        if (useCliSubcommands)
        {
            // Prefer a sibling WinExe Sandvisor.App.exe when present on disk so File Explorer
            // invokes the GUI host directly with zero console window flash.
            string? directory = Path.GetDirectoryName(normalizedLauncherPath);
            if (!string.IsNullOrEmpty(directory))
            {
                string siblingAppPath = Path.Combine(directory, DesktopAppExecutableName);
                if (File.Exists(siblingAppPath))
                {
                    normalizedLauncherPath = siblingAppPath;
                    useCliSubcommands = false;
                }
            }
        }

        string resolvedIconValue = FormatIconValue(iconPath, normalizedLauncherPath);

        WriteRootMenuEntry(FileEntryRelativePath, resolvedIconValue, ContextMenuStoreKeyName);
        WriteRootMenuEntry(DirectoryEntryRelativePath, resolvedIconValue, ContextMenuStoreKeyName);
        WriteRootMenuEntry(
            DirectoryBackgroundEntryRelativePath,
            resolvedIconValue,
            BackgroundContextMenuStoreKeyName);

        WriteSubCommandStore(
            ContextMenuStoreKeyName,
            normalizedLauncherPath,
            resolvedIconValue,
            "%1",
            useCliSubcommands);
        WriteSubCommandStore(
            BackgroundContextMenuStoreKeyName,
            normalizedLauncherPath,
            resolvedIconValue,
            "%V",
            useCliSubcommands);
    }

    public void Uninstall()
    {
        DeleteSubKeyTreeIfExists(FileEntryRelativePath);
        DeleteSubKeyTreeIfExists(DirectoryEntryRelativePath);
        DeleteSubKeyTreeIfExists(DirectoryBackgroundEntryRelativePath);
        DeleteSubKeyTreeIfExists(ContextMenuStoreKeyName);
        DeleteSubKeyTreeIfExists(BackgroundContextMenuStoreKeyName);
    }

    public bool IsInstalled()
    {
        return HasExpectedRootEntry(FileEntryRelativePath, ContextMenuStoreKeyName)
            && HasExpectedRootEntry(DirectoryEntryRelativePath, ContextMenuStoreKeyName)
            && HasExpectedRootEntry(DirectoryBackgroundEntryRelativePath, BackgroundContextMenuStoreKeyName)
            && HasCompleteSubCommandStore(ContextMenuStoreKeyName)
            && HasCompleteSubCommandStore(BackgroundContextMenuStoreKeyName);
    }

    private static string FormatIconValue(string? iconPath, string fallbackExecutablePath)
    {
        if (string.IsNullOrWhiteSpace(iconPath))
        {
            return $"{fallbackExecutablePath},0";
        }

        string trimmed = iconPath.Trim().Trim('"');
        int commaIndex = trimmed.LastIndexOf(',');
        if (commaIndex > 0 &&
            int.TryParse(
                trimmed[(commaIndex + 1)..],
                NumberStyles.Integer,
                CultureInfo.InvariantCulture,
                out int iconIndex))
        {
            string normalizedIconTarget = Path.GetFullPath(trimmed[..commaIndex]);
            return $"{normalizedIconTarget},{iconIndex.ToString(CultureInfo.InvariantCulture)}";
        }

        return $"{Path.GetFullPath(trimmed)},0";
    }

    private string CombineSubKeyPath(string relativePath)
    {
        return $"{_classesBasePath}\\{relativePath}";
    }

    private void WriteRootMenuEntry(
        string entryRelativePath,
        string iconValue,
        string subCommandsStoreKeyName)
    {
        using RegistryKey key = _rootHive.CreateSubKey(CombineSubKeyPath(entryRelativePath), writable: true);
        key.SetValue(MuiVerbValueName, SandvisorLocalizer.Get("ContextMenu.RootTitle"), RegistryValueKind.String);
        key.SetValue(IconValueName, iconValue, RegistryValueKind.String);
        key.SetValue(ExtendedSubCommandsKeyValueName, subCommandsStoreKeyName, RegistryValueKind.String);
    }

    private static bool IsCliExecutable(string executablePath)
    {
        string fileName = Path.GetFileName(executablePath);
        return string.Equals(fileName, CliExecutableName, StringComparison.OrdinalIgnoreCase);
    }

    private void WriteSubCommandStore(
        string storeKeyName,
        string launcherExecutablePath,
        string iconValue,
        string targetPlaceholder,
        bool useCliSubcommands)
    {
        string ephemeralCommand = useCliSubcommands
            ? $"\"{launcherExecutablePath}\" run --mode ephemeral \"{targetPlaceholder}\""
            : $"\"{launcherExecutablePath}\" --run-ephemeral \"{targetPlaceholder}\"";

        string persistentCommand = useCliSubcommands
            ? $"\"{launcherExecutablePath}\" run --mode persistent \"{targetPlaceholder}\""
            : $"\"{launcherExecutablePath}\" --run-persistent \"{targetPlaceholder}\"";

        string chooseCommand = useCliSubcommands
            ? $"\"{launcherExecutablePath}\" choose \"{targetPlaceholder}\""
            : $"\"{launcherExecutablePath}\" --choose \"{targetPlaceholder}\"";

        WriteSubCommandVerb(
            storeKeyName,
            RunEphemeralVerbKey,
            SandvisorLocalizer.Get("ContextMenu.RunEphemeral"),
            iconValue,
            ephemeralCommand,
            commandFlags: null);

        WriteSubCommandVerb(
            storeKeyName,
            RunPersistentVerbKey,
            SandvisorLocalizer.Get("ContextMenu.RunPersistent"),
            iconValue,
            persistentCommand,
            commandFlags: null);

        WriteSubCommandVerb(
            storeKeyName,
            ChooseProfileVerbKey,
            SandvisorLocalizer.Get("ContextMenu.ChooseProfile"),
            iconValue,
            chooseCommand,
            commandFlags: SeparatorBeforeFlag);
    }

    private void WriteSubCommandVerb(
        string storeKeyName,
        string verbKeyName,
        string label,
        string iconValue,
        string commandLine,
        int? commandFlags)
    {
        string verbRelativePath = $"{storeKeyName}\\shell\\{verbKeyName}";
        using RegistryKey verbKey = _rootHive.CreateSubKey(CombineSubKeyPath(verbRelativePath), writable: true);
        verbKey.SetValue(MuiVerbValueName, label, RegistryValueKind.String);
        verbKey.SetValue(IconValueName, iconValue, RegistryValueKind.String);

        if (commandFlags.HasValue)
        {
            verbKey.SetValue(CommandFlagsValueName, commandFlags.Value, RegistryValueKind.DWord);
        }
        else
        {
            verbKey.DeleteValue(CommandFlagsValueName, throwOnMissingValue: false);
        }

        using RegistryKey commandKey = verbKey.CreateSubKey("command", writable: true);
        commandKey.SetValue(string.Empty, commandLine, RegistryValueKind.String);
    }

    private void DeleteSubKeyTreeIfExists(string relativePath)
    {
        _rootHive.DeleteSubKeyTree(CombineSubKeyPath(relativePath), throwOnMissingSubKey: false);
    }

    private bool HasExpectedRootEntry(string entryRelativePath, string expectedStoreKeyName)
    {
        using RegistryKey? key = _rootHive.OpenSubKey(CombineSubKeyPath(entryRelativePath), writable: false);
        if (key is null)
        {
            return false;
        }

        string? actualStoreKey = key.GetValue(ExtendedSubCommandsKeyValueName) as string;
        return string.Equals(actualStoreKey, expectedStoreKeyName, StringComparison.OrdinalIgnoreCase);
    }

    private bool HasCompleteSubCommandStore(string storeKeyName)
    {
        return HasVerbCommand(storeKeyName, RunEphemeralVerbKey)
            && HasVerbCommand(storeKeyName, RunPersistentVerbKey)
            && HasVerbCommand(storeKeyName, ChooseProfileVerbKey);
    }

    private bool HasVerbCommand(string storeKeyName, string verbKeyName)
    {
        string commandRelativePath = $"{storeKeyName}\\shell\\{verbKeyName}\\command";
        using RegistryKey? commandKey = _rootHive.OpenSubKey(CombineSubKeyPath(commandRelativePath), writable: false);
        string? commandValue = commandKey?.GetValue(string.Empty) as string;
        return !string.IsNullOrWhiteSpace(commandValue);
    }
}
