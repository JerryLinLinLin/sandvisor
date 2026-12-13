using System.Security;
using Microsoft.Win32;

namespace Sandvisor.Core.Shell;

/// <summary>
/// Shared Windows 11 AppUserModelID and COM toast activator registration for Sandvisor's
/// native unpackaged Win32 notifications.
/// </summary>
public static class WindowsToastIdentity
{
    public const string DesktopAppUserModelId = "Sandvisor.DesktopApp";
    public const string DisplayName = "Sandvisor";
    public const string ToastActivatorClsidString = "53414E44-544F-4153-5400-000000000001";
    public const string ToastActivatorClsidBraced = "{" + ToastActivatorClsidString + "}";
    public const string ToastActivatedArgument = "--toast-activated";
    public const string IconBackgroundColorTransparent = "00000000";
    public const string DefaultClassesBasePath = @"Software\Classes";

    public static readonly Guid ToastActivatorClsid = new(ToastActivatorClsidString);

    public static string BuildAppUserModelIdSubKeyPath(string classesBasePath = DefaultClassesBasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(classesBasePath);
        return $@"{classesBasePath.Trim('\\')}\AppUserModelId\{DesktopAppUserModelId}";
    }

    public static string BuildActivatorClsidSubKeyPath(string classesBasePath = DefaultClassesBasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(classesBasePath);
        return $@"{classesBasePath.Trim('\\')}\CLSID\{ToastActivatorClsidBraced}";
    }

    public static string BuildLocalServerCommand(string executablePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        string fullPath = Path.GetFullPath(executablePath.Trim().Trim('"'));
        return $"\"{fullPath}\" {ToastActivatedArgument}";
    }

    public static string? ResolveToastIconPath(string? executablePath)
    {
        if (string.IsNullOrWhiteSpace(executablePath))
        {
            return null;
        }

        string? installDir = Path.GetDirectoryName(executablePath.Trim().Trim('"'));
        if (string.IsNullOrWhiteSpace(installDir))
        {
            return null;
        }

        string square44 = Path.Combine(installDir, "Assets", "Square44x44Logo.png");
        if (File.Exists(square44))
        {
            return square44;
        }

        string square150 = Path.Combine(installDir, "Assets", "Square150x150Logo.png");
        if (File.Exists(square150))
        {
            return square150;
        }

        return null;
    }

    public static void Register(
        string executablePath,
        string? iconPath = null,
        RegistryKey? rootHive = null,
        string classesBasePath = DefaultClassesBasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(classesBasePath);

        RegistryKey targetHive = rootHive ?? Registry.CurrentUser;
        string appIdSubKeyPath = BuildAppUserModelIdSubKeyPath(classesBasePath);
        string activatorSubKeyPath = BuildActivatorClsidSubKeyPath(classesBasePath);

        using (RegistryKey appIdKey = targetHive.CreateSubKey(appIdSubKeyPath, writable: true))
        {
            appIdKey.SetValue("DisplayName", DisplayName, RegistryValueKind.String);
            appIdKey.SetValue("IconBackgroundColor", IconBackgroundColorTransparent, RegistryValueKind.String);
            appIdKey.SetValue("CustomActivator", ToastActivatorClsidBraced, RegistryValueKind.String);

            string? resolvedIcon = !string.IsNullOrWhiteSpace(iconPath)
                ? iconPath
                : ResolveToastIconPath(executablePath);

            if (!string.IsNullOrWhiteSpace(resolvedIcon))
            {
                appIdKey.SetValue("IconUri", resolvedIcon, RegistryValueKind.String);
            }
        }

        using RegistryKey localServerKey = targetHive.CreateSubKey(
            $@"{activatorSubKeyPath}\LocalServer32",
            writable: true);
        localServerKey.SetValue(string.Empty, BuildLocalServerCommand(executablePath), RegistryValueKind.String);
    }

    public static bool IsRegisteredForExecutable(
        string executablePath,
        RegistryKey rootHive,
        string classesBasePath = DefaultClassesBasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(executablePath);
        ArgumentException.ThrowIfNullOrWhiteSpace(classesBasePath);
        ArgumentNullException.ThrowIfNull(rootHive);

        string expectedCommand = BuildLocalServerCommand(executablePath);

        try
        {
            using RegistryKey? appIdKey = rootHive.OpenSubKey(
                BuildAppUserModelIdSubKeyPath(classesBasePath),
                writable: false);
            if (appIdKey is null)
            {
                return false;
            }

            if (!string.Equals(appIdKey.GetValue("DisplayName") as string, DisplayName, StringComparison.Ordinal)
                || !string.Equals(appIdKey.GetValue("CustomActivator") as string, ToastActivatorClsidBraced, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            string? iconUri = appIdKey.GetValue("IconUri") as string;
            if (string.IsNullOrWhiteSpace(iconUri) || !File.Exists(iconUri))
            {
                return false;
            }

            using RegistryKey? localServerKey = rootHive.OpenSubKey(
                $@"{BuildActivatorClsidSubKeyPath(classesBasePath)}\LocalServer32",
                writable: false);
            string? registeredCommand = localServerKey?.GetValue(string.Empty) as string;
            return string.Equals(registeredCommand, expectedCommand, StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return false;
        }
    }

    public static void Unregister(
        RegistryKey? rootHive = null,
        string classesBasePath = DefaultClassesBasePath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(classesBasePath);

        RegistryKey targetHive = rootHive ?? Registry.CurrentUser;
        targetHive.DeleteSubKeyTree(BuildAppUserModelIdSubKeyPath(classesBasePath), throwOnMissingSubKey: false);
        targetHive.DeleteSubKeyTree(BuildActivatorClsidSubKeyPath(classesBasePath), throwOnMissingSubKey: false);
    }

    public static void UnregisterLoadedUsers()
    {
        TryUnregister(Registry.CurrentUser, DefaultClassesBasePath);

        try
        {
            string[] userHiveNames = Registry.Users.GetSubKeyNames();
            for (int i = 0; i < userHiveNames.Length; i++)
            {
                string hiveName = userHiveNames[i];
                if (!hiveName.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                TryUnregister(Registry.Users, hiveName);
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Best-effort cleanup across loaded user hives.
        }
    }

    public static void UnregisterMachineAndLoadedUsers()
    {
        TryUnregister(Registry.LocalMachine, DefaultClassesBasePath);
        UnregisterLoadedUsers();
    }

    private static void TryUnregister(RegistryKey rootHive, string classesBasePath)
    {
        try
        {
            Unregister(rootHive, classesBasePath);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Ignore inaccessible hives during best-effort cleanup.
        }
    }
}
