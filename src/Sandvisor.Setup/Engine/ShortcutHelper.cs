using System.Runtime.InteropServices;
using System.Runtime.InteropServices.Marshalling;
using Sandvisor.Setup.Interop;

namespace Sandvisor.Setup.Engine;

internal static class ShortcutHelper
{
    private const string StartMenuFolderName = "Sandvisor";
    private const string ShortcutFileName = "Sandvisor.lnk";

    private static readonly StrategyBasedComWrappers s_comWrappers = new();

    public static void CreateShortcuts(string installDir)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(installDir);

        string targetExe = Path.Combine(installDir, "Sandvisor.App.exe");
        string iconPath = Path.Combine(installDir, "Sandvisor-Setup.exe");
        if (!File.Exists(iconPath))
        {
            iconPath = targetExe;
        }

        string startMenuFolder = GetStartMenuFolderPath();
        Directory.CreateDirectory(startMenuFolder);
        CreateShortcut(
            shortcutPath: Path.Combine(startMenuFolder, ShortcutFileName),
            targetPath: targetExe,
            workingDirectory: installDir,
            description: "Sandvisor",
            iconLocation: iconPath,
            iconIndex: 0);

        string publicDesktop = Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory);
        if (!string.IsNullOrWhiteSpace(publicDesktop) && Directory.Exists(publicDesktop))
        {
            CreateShortcut(
                shortcutPath: Path.Combine(publicDesktop, ShortcutFileName),
                targetPath: targetExe,
                workingDirectory: installDir,
                description: "Sandvisor",
                iconLocation: iconPath,
                iconIndex: 0);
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
        int iconIndex = 0)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shortcutPath);
        ArgumentException.ThrowIfNullOrWhiteSpace(targetPath);

        string? parentDir = Path.GetDirectoryName(shortcutPath);
        if (!string.IsNullOrWhiteSpace(parentDir))
        {
            Directory.CreateDirectory(parentDir);
        }

        int initHr = Ole32.CoInitializeEx(nint.Zero, Ole32.COINIT_APARTMENTTHREADED);
        bool shouldUninitialize = initHr is Ole32.S_OK or Ole32.S_FALSE;
        if (!shouldUninitialize && initHr != Ole32.RPC_E_CHANGED_MODE)
        {
            Marshal.ThrowExceptionForHR(initHr);
        }

        nint shellLinkPtr = nint.Zero;
        try
        {
            int createHr = Ole32.CoCreateInstance(
                in Ole32.CLSID_ShellLink,
                nint.Zero,
                Ole32.CLSCTX_INPROC_SERVER,
                in Ole32.IID_IShellLinkW,
                out shellLinkPtr);

            if (createHr < 0 || shellLinkPtr == nint.Zero)
            {
                Marshal.ThrowExceptionForHR(createHr);
            }

            object comObject = s_comWrappers.GetOrCreateObjectForComInstance(
                shellLinkPtr,
                CreateObjectFlags.UniqueInstance);

            var shellLink = (IShellLinkW)comObject;
            ThrowIfFailed(shellLink.SetPath(targetPath));

            if (!string.IsNullOrWhiteSpace(workingDirectory))
            {
                ThrowIfFailed(shellLink.SetWorkingDirectory(workingDirectory));
            }

            if (!string.IsNullOrWhiteSpace(description))
            {
                ThrowIfFailed(shellLink.SetDescription(description));
            }

            if (!string.IsNullOrWhiteSpace(iconLocation))
            {
                ThrowIfFailed(shellLink.SetIconLocation(iconLocation, iconIndex));
            }

            var persistFile = (IPersistFile)comObject;
            ThrowIfFailed(persistFile.Save(shortcutPath, 1));
        }
        finally
        {
            if (shellLinkPtr != nint.Zero)
            {
                Marshal.Release(shellLinkPtr);
            }

            if (shouldUninitialize)
            {
                Ole32.CoUninitialize();
            }
        }
    }

    private static string GetStartMenuFolderPath()
    {
        string commonPrograms = Environment.GetFolderPath(Environment.SpecialFolder.CommonPrograms);
        return Path.Combine(commonPrograms, StartMenuFolderName);
    }

    private static void ThrowIfFailed(int hr)
    {
        if (hr < 0)
        {
            Marshal.ThrowExceptionForHR(hr);
        }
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
