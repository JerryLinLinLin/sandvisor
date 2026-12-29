using Sandvisor.Core.Shell;

namespace Sandvisor.Setup.Engine;

internal static class ShortcutHelper
{
    private const string StartMenuFolderName = "Sandvisor";
    private const string ShortcutFileName = "Sandvisor.lnk";

    public static bool DoesDesktopShortcutExist()
    {
        string publicDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
        if (!string.IsNullOrWhiteSpace(publicDesktop) && File.Exists(Path.Combine(publicDesktop, ShortcutFileName)))
        {
            return true;
        }

        string userDesktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        return !string.IsNullOrWhiteSpace(userDesktop) && File.Exists(Path.Combine(userDesktop, ShortcutFileName));
    }

    public static void CreateShortcuts(string installDir, bool createStartMenu = true, bool createDesktop = true)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDir);

        string targetExe = Path.Combine(installDir, "Sandvisor.App.exe");
        string iconPath = Path.Combine(installDir, "Sandvisor-Setup.exe");
        if (!File.Exists(iconPath))
        {
            iconPath = targetExe;
        }

        if (createStartMenu)
        {
            string startMenuFolder = GetStartMenuFolderPath();
            Directory.CreateDirectory(startMenuFolder);
            CreateShortcut(
                shortcutPath: Path.Combine(startMenuFolder, ShortcutFileName),
                targetPath: targetExe,
                workingDirectory: installDir,
                description: "Sandvisor",
                iconLocation: iconPath,
                iconIndex: 0,
                appUserModelId: WindowsToastIdentity.DesktopAppUserModelId,
                toastActivatorClsid: WindowsToastIdentity.ToastActivatorClsid);
        }

        if (createDesktop)
        {
            string publicDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
            if (!string.IsNullOrWhiteSpace(publicDesktop) && Directory.Exists(publicDesktop))
            {
                CreateShortcut(
                    shortcutPath: Path.Combine(publicDesktop, ShortcutFileName),
                    targetPath: targetExe,
                    workingDirectory: installDir,
                    description: "Sandvisor",
                    iconLocation: iconPath,
                    iconIndex: 0,
                    appUserModelId: WindowsToastIdentity.DesktopAppUserModelId);
            }
        }
    }

    public static void RemoveShortcuts()
    {
        string startMenuFolder = GetStartMenuFolderPath();
        TryDeleteDirectory(startMenuFolder);

        string publicDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
        if (!string.IsNullOrWhiteSpace(publicDesktop))
        {
            TryDeleteFile(Path.Combine(publicDesktop, ShortcutFileName));
        }

        string userDesktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        if (!string.IsNullOrWhiteSpace(userDesktop))
        {
            TryDeleteFile(Path.Combine(userDesktop, ShortcutFileName));
        }
    }

    public static void CreateShortcut(
        string shortcutPath,
        string targetPath,
        string workingDirectory,
        string description,
        string? iconLocation = null,
        int iconIndex = 0,
        string? appUserModelId = null,
        Guid? toastActivatorClsid = null)
    {
        ShellShortcutWriter.CreateShortcut(
            shortcutPath: shortcutPath,
            targetPath: targetPath,
            arguments: null,
            workingDirectory: workingDirectory,
            description: description,
            iconLocation: iconLocation,
            iconIndex: iconIndex,
            appUserModelId: appUserModelId,
            toastActivatorClsid: toastActivatorClsid);
    }

    private static string GetStartMenuFolderPath()
    {
        string commonPrograms = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
        return Path.Combine(commonPrograms, StartMenuFolderName);
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (IOException)
        {
            // Ignore locked or already deleted shortcuts.
        }
        catch (UnauthorizedAccessException)
        {
            // Ignore inaccessible shortcut paths.
        }
    }

    private static void TryDeleteDirectory(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch (IOException)
        {
            // Ignore locked directory entries.
        }
        catch (UnauthorizedAccessException)
        {
            // Ignore inaccessible directory entries.
        }
    }
}
