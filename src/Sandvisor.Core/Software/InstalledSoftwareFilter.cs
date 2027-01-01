using System.Globalization;

namespace Sandvisor.Core.Software;

/// <summary>
/// Rules that decide which uninstall records and WinGet packages count as user software in a template.
/// Shared by the in-guest scan and the host's read-only template disk scan so both apply the same filters.
/// </summary>
public static class InstalledSoftwareFilter
{
    public const string UninstallSubKeyPath = @"Microsoft\Windows\CurrentVersion\Uninstall";

    private static readonly string[] s_ignoredPublisherTokens =
    [
        "WinFsp",
    ];

    private static readonly string[] s_ignoredNamePrefixes =
    [
        "Microsoft Edge Update",
        "Microsoft Edge WebView2",
        "Google Update",
        "Mozilla Maintenance Service",
        "Microsoft Update Health Tools",
        "Update for Windows",
        "WinFsp",
        "Microsoft .Net Native ",
        "Microsoft Visual C++ 2015 UWP",
        "Microsoft.UI.Xaml.",
        "WindowsAppRuntime.",
        "Microsoft.WindowsAppRuntime.",
        "Microsoft.VCLibs.",
    ];

    private static readonly string[] s_ignoredExactDisplayNames =
    [
        "App Installer",
    ];

    private static readonly string[] s_ignoredWingetIds =
    [
        "WinFsp.WinFsp",
        "Microsoft.AppInstaller",
        "Microsoft.EdgeWebView2Runtime",
        "Microsoft.Services.Store.Engagement",
    ];

    private static readonly string[] s_ignoredWingetIdPrefixes =
    [
        "Microsoft.VCLibs.",
        "Microsoft.UI.Xaml.",
        "Microsoft.WindowsAppRuntime.",
        "Microsoft.DotNet.Native.",
        "Microsoft.NET.Native.",
        "Microsoft.DirectX.",
    ];

    // Windows 11 inbox preinstalled apps shown under the collapsible "Windows built-in apps"
    // disclosure rather than the user-installed list (note Microsoft.WindowsTerminal is
    // intentionally excluded here because it is a curated Store app users manage/update directly).
    private static readonly string[] s_builtInWingetIds =
    [
        "Microsoft.Edge",
        "Microsoft.Teams",
        "Microsoft.Outlook",
        "Microsoft.365Copilot",
        "Microsoft.WindowsNotepad",
        "Microsoft.Paint",
        "Microsoft.WindowsCalculator",
        "Microsoft.WindowsCamera",
        "Microsoft.ScreenSketch",
        "Microsoft.WindowsAlarms",
        "Microsoft.WindowsSoundRecorder",
        "Microsoft.WindowsFeedbackHub",
        "Microsoft.GetHelp",
        "Microsoft.Getstarted",
        "Microsoft.YourPhone",
        "Microsoft.Todos",
        "Microsoft.BingNews",
        "Microsoft.BingWeather",
        "Microsoft.ZuneMusic",
        "Microsoft.ZuneVideo",
        "Microsoft.GamingApp",
        "Microsoft.Clipchamp",
        "Microsoft.Whiteboard",
        "Microsoft.PowerAutomateDesktop",
        "Microsoft.People",
        "Microsoft.WindowsStore",
        "Microsoft.QuickAssist",
    ];

    private static readonly string[] s_builtInWingetIdPrefixes =
    [
        "Microsoft.Xbox",
    ];

    private static readonly string[] s_builtInDisplayNames =
    [
        "Microsoft Edge",
        "Windows Notepad",
        "Paint",
        "Microsoft Teams",
        "Outlook for Windows",
        "Microsoft 365 Copilot",
    ];

    /// <summary>
    /// True for guest infrastructure, runtimes, and updaters that are never shown as installed software.
    /// <paramref name="expandedDisplayIcon"/> and <paramref name="expandedInstallLocation"/> must already have
    /// their environment variables expanded against the guest, never against the calling process.
    /// </summary>
    public static bool IsIgnoredInfrastructurePackage(
        string displayName,
        string? wingetId,
        string? publisher,
        string? expandedDisplayIcon,
        string? expandedInstallLocation,
        IReadOnlyList<string>? excludedPrefixes)
    {
        if (!string.IsNullOrWhiteSpace(wingetId))
        {
            string trimmedId = wingetId.Trim();
            for (int i = 0; i < s_ignoredWingetIds.Length; i++)
            {
                if (trimmedId.Equals(s_ignoredWingetIds[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            for (int i = 0; i < s_ignoredWingetIdPrefixes.Length; i++)
            {
                if (trimmedId.StartsWith(s_ignoredWingetIdPrefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        for (int i = 0; i < s_ignoredExactDisplayNames.Length; i++)
        {
            if (displayName.Equals(s_ignoredExactDisplayNames[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        for (int i = 0; i < s_ignoredNamePrefixes.Length; i++)
        {
            if (displayName.StartsWith(s_ignoredNamePrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (!string.IsNullOrWhiteSpace(publisher))
        {
            for (int i = 0; i < s_ignoredPublisherTokens.Length; i++)
            {
                if (publisher.Contains(s_ignoredPublisherTokens[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        if (excludedPrefixes is { Count: > 0 })
        {
            for (int i = 0; i < excludedPrefixes.Count; i++)
            {
                string prefix = excludedPrefixes[i];
                if (string.IsNullOrWhiteSpace(prefix))
                {
                    continue;
                }

                if ((!string.IsNullOrEmpty(expandedDisplayIcon) && expandedDisplayIcon.Contains(prefix, StringComparison.OrdinalIgnoreCase))
                    || (!string.IsNullOrEmpty(expandedInstallLocation) && expandedInstallLocation.Contains(prefix, StringComparison.OrdinalIgnoreCase)))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static bool IsBuiltInWindowsApp(string displayName, string? wingetId)
    {
        if (!string.IsNullOrWhiteSpace(wingetId))
        {
            string trimmedId = wingetId.Trim();
            for (int i = 0; i < s_builtInWingetIds.Length; i++)
            {
                if (trimmedId.Equals(s_builtInWingetIds[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            for (int i = 0; i < s_builtInWingetIdPrefixes.Length; i++)
            {
                if (trimmedId.StartsWith(s_builtInWingetIdPrefixes[i], StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        for (int i = 0; i < s_builtInDisplayNames.Length; i++)
        {
            if (displayName.Equals(s_builtInDisplayNames[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Splits an expanded <c>DisplayIcon</c> value such as <c>"C:\App\app.exe",-101</c> into path and icon index.
    /// </summary>
    public static bool TryParseDisplayIcon(string expanded, out string? resolvedPath, out int iconIndex)
    {
        ArgumentNullException.ThrowIfNull(expanded);

        resolvedPath = null;
        iconIndex = 0;

        int lastComma = expanded.LastIndexOf(',');
        string pathPart = expanded;
        if (lastComma > 0)
        {
            string indexCandidate = expanded[(lastComma + 1)..].Trim().Trim('"');
            if (int.TryParse(indexCandidate, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedIdx))
            {
                iconIndex = parsedIdx;
                pathPart = expanded[..lastComma];
            }
        }

        pathPart = pathPart.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(pathPart))
        {
            return false;
        }

        resolvedPath = pathPart;
        return true;
    }
}
