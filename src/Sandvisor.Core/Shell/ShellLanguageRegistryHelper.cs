using System.Security;
using Microsoft.Win32;
using Sandvisor.Core.Localization;

namespace Sandvisor.Core.Shell;

/// <summary>
/// Persists the user's configured Sandvisor UI language under
/// <c>HKCU\Software\Sandvisor\UiLanguage</c> (<c>REG_SZ</c>) so the out-of-process Windows 11
/// File Explorer context menu extension (<c>Sandvisor.ShellExt.dll</c>) can read it in real time
/// without IPC or access to the admin-only <c>state.json</c> file.
/// </summary>
public static class ShellLanguageRegistryHelper
{
    public const string RegistryPath = @"Software\Sandvisor";
    public const string ValueName = "UiLanguage";

    private static readonly string[] s_skippedSystemUserSids =
    [
        "S-1-5-18",
        "S-1-5-19",
        "S-1-5-20",
    ];

    public static string? TryReadConfiguredLanguage(
        RegistryKey? rootHive = null,
        string keyPath = RegistryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPath);

        RegistryKey targetHive = rootHive ?? Registry.CurrentUser;
        string normalizedPath = keyPath.Trim('\\');
        try
        {
            using RegistryKey? key = targetHive.OpenSubKey(normalizedPath, writable: false);
            if (key is null)
            {
                return null;
            }

            object? rawValue = key.GetValue(
                ValueName,
                defaultValue: null,
                RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (rawValue is not string stringValue
                || key.GetValueKind(ValueName) != RegistryValueKind.String)
            {
                return null;
            }

            return stringValue;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return null;
        }
    }

    public static void WriteConfiguredLanguage(
        string? languageCode,
        RegistryKey? rootHive = null,
        string keyPath = RegistryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPath);

        string normalizedLanguage = SandvisorLocalizer.NormalizeConfiguredLanguage(languageCode);
        RegistryKey targetHive = rootHive ?? Registry.CurrentUser;
        string normalizedPath = keyPath.Trim('\\');

        try
        {
            using (RegistryKey? readKey = targetHive.OpenSubKey(normalizedPath, writable: false))
            {
                if (readKey is not null)
                {
                    object? existing = readKey.GetValue(
                        ValueName,
                        defaultValue: null,
                        RegistryValueOptions.DoNotExpandEnvironmentNames);
                    if (existing is string existingString
                        && readKey.GetValueKind(ValueName) == RegistryValueKind.String
                        && string.Equals(existingString, normalizedLanguage, StringComparison.Ordinal))
                    {
                        return;
                    }
                }
            }

            using RegistryKey? writeKey = targetHive.CreateSubKey(normalizedPath, writable: true);
            writeKey?.SetValue(ValueName, normalizedLanguage, RegistryValueKind.String);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Best-effort per-user mirror: never break UI, tray, or installer flows on locked hives.
        }
    }

    public static void Remove(
        RegistryKey? rootHive = null,
        string keyPath = RegistryPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(keyPath);

        RegistryKey targetHive = rootHive ?? Registry.CurrentUser;
        string normalizedPath = keyPath.Trim('\\');

        bool shouldDeleteEmptyKey = false;
        using (RegistryKey? key = targetHive.OpenSubKey(normalizedPath, writable: true))
        {
            if (key is null)
            {
                return;
            }

            key.DeleteValue(ValueName, throwOnMissingValue: false);
            shouldDeleteEmptyKey = key.ValueCount == 0 && key.SubKeyCount == 0;
        }

        if (shouldDeleteEmptyKey)
        {
            try
            {
                targetHive.DeleteSubKey(normalizedPath, throwOnMissingSubKey: false);
            }
            catch (InvalidOperationException)
            {
                // A subkey was added concurrently; preserve the non-empty parent key.
            }
        }
    }

    public static void RemoveFromCurrentAndLoadedUsers(bool includeCurrentUser = true)
    {
        if (includeCurrentUser)
        {
            TryRemoveBestEffort(Registry.CurrentUser, RegistryPath);
        }

        try
        {
            string[] userHiveNames = Registry.Users.GetSubKeyNames();
            for (int i = 0; i < userHiveNames.Length; i++)
            {
                string hiveName = userHiveNames[i];
                if (ShouldSkipUserHive(hiveName))
                {
                    continue;
                }

                TryRemoveBestEffort(Registry.Users, $@"{hiveName}\{RegistryPath}");
            }
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            // Best-effort cleanup across loaded user hives.
        }
    }

    private static bool ShouldSkipUserHive(string hiveName)
    {
        if (string.IsNullOrWhiteSpace(hiveName)
            || hiveName.StartsWith(".DEFAULT", StringComparison.OrdinalIgnoreCase)
            || hiveName.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        for (int i = 0; i < s_skippedSystemUserSids.Length; i++)
        {
            if (string.Equals(hiveName, s_skippedSystemUserSids[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    private static void TryRemoveBestEffort(RegistryKey rootHive, string keyPath)
    {
        try
        {
            Remove(rootHive, keyPath);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException or InvalidOperationException)
        {
            // Ignore inaccessible hives during best-effort cleanup.
        }
    }
}
