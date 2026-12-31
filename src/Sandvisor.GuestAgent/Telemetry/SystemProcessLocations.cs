using System.IO.Enumeration;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// The Windows processes that are left out of tracking and hooking, and the exact folders each one runs from. A
/// name alone proves nothing: any program can call itself <c>svchost.exe</c>, and some folders below the Windows
/// directory, such as <c>Temp</c> and <c>Tasks</c>, can be written by ordinary users.
/// </summary>
internal static class SystemProcessLocations
{
    private static readonly string s_windows = ResolveRoot(Environment.SpecialFolder.Windows, @"C:\Windows");
    private static readonly string s_programFiles = ResolveRoot(Environment.SpecialFolder.ProgramFiles, @"C:\Program Files");
    private static readonly string s_programData = ResolveRoot(Environment.SpecialFolder.CommonApplicationData, @"C:\ProgramData");

    // Windows starts these before any service or user program, so no service start or remote thread makes one of
    // them part of a tracked program.
    private static readonly HashSet<string> s_coreProcesses = new(StringComparer.OrdinalIgnoreCase)
    {
        "System",
        "Registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
    };

    private static readonly Dictionary<string, string[]> s_foldersByName = BuildFoldersByName();

    public static bool IsSystemProcessName(string name) => s_foldersByName.ContainsKey(name);

    public static bool IsCoreProcessName(string name) => s_coreProcesses.Contains(name);

    /// <summary>
    /// Whether <paramref name="fullPath"/>, a normalized local path, is where Windows keeps the process of that name.
    /// </summary>
    public static bool IsExpectedPath(string fullPath)
    {
        if (!s_foldersByName.TryGetValue(Path.GetFileName(fullPath), out string[]? folders)
            || Path.GetDirectoryName(fullPath) is not { } folder)
        {
            return false;
        }

        foreach (string expected in folders)
        {
            if (IsSameFolder(folder, expected))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>Compares folder by folder, so that a <c>*</c> never reaches into a deeper one.</summary>
    private static bool IsSameFolder(string folder, string expected)
    {
        if (!expected.Contains('*', StringComparison.Ordinal))
        {
            return string.Equals(folder, expected, StringComparison.OrdinalIgnoreCase);
        }

        string[] actualParts = folder.Split('\\');
        string[] expectedParts = expected.Split('\\');
        if (actualParts.Length != expectedParts.Length)
        {
            return false;
        }

        for (int i = 0; i < expectedParts.Length; i++)
        {
            if (!FileSystemName.MatchesSimpleExpression(expectedParts[i], actualParts[i], ignoreCase: true))
            {
                return false;
            }
        }

        return true;
    }

    private static string ResolveRoot(Environment.SpecialFolder folder, string fallback)
    {
        string path = Environment.GetFolderPath(folder);
        return string.IsNullOrWhiteSpace(path) ? fallback : path.TrimEnd('\\');
    }

    private static Dictionary<string, string[]> BuildFoldersByName()
    {
        string system32 = $@"{s_windows}\System32";
        string sysWow64 = $@"{s_windows}\SysWOW64";
        string systemApps = $@"{s_windows}\SystemApps";
        string windowsApps = $@"{s_programFiles}\WindowsApps";
        const string ClientCbs = "MicrosoftWindows.Client.CBS_cw5n1h2txyewy";
        const string ClientCbsPackage = "MicrosoftWindows.Client.CBS_*_cw5n1h2txyewy";
        const string WebExperiencePackage = "MicrosoftWindows.Client.WebExperience_*_cw5n1h2txyewy";
        const string WidgetsRuntimePackage = "Microsoft.WidgetsPlatformRuntime_*_8wekyb3d8bbwe";
        var folders = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase);

        // No image file.
        Add([], "System", "Registry");

        // Sandvisor's own tunnel. The folder it was installed to is registered when it starts.
        Add([], "hev-socks5-tunnel.exe");

        Add(
            [system32],
            "smss.exe",
            "csrss.exe",
            "wininit.exe",
            "winlogon.exe",
            "services.exe",
            "lsass.exe",
            "SecurityHealthService.exe",
            "sppsvc.exe",
            "audiodg.exe",
            "spoolsv.exe",
            "dasHost.exe",
            "SgrmBroker.exe",
            "tzsync.exe",
            "OOBEFodSetup.exe",
            "rgnupdt.exe",
            "rdpclip.exe",
            "rdpinit.exe",
            "rdpshell.exe",
            "rdptray.exe",
            "LogonUI.exe",
            "RuntimeBroker.exe",
            "ShellHost.exe",
            "ShellAppRuntime.exe",
            "ApplicationFrameHost.exe",
            "UsoClient.exe",
            "CompatTelRunner.exe",
            "DeviceCensus.exe",
            "conhost.exe",
            "sihost.exe",
            "taskhostw.exe",
            "dwm.exe",
            "fontdrvhost.exe",
            "consent.exe",
            "dxgiadaptercache.exe",
            "WUDFHost.exe",
            "smartscreen.exe");

        Add(
            [system32, sysWow64],
            "WerFault.exe",
            "backgroundTaskHost.exe",
            "BackgroundTransferHost.exe",
            "TSTheme.exe",
            "OpenWith.exe",
            "SearchIndexer.exe",
            "SearchProtocolHost.exe",
            "SearchFilterHost.exe",
            "svchost.exe",
            "dllhost.exe",
            "ctfmon.exe");

        Add([$@"{system32}\wbem", $@"{sysWow64}\wbem"], "WMIADAP.exe", "WmiPrvSE.exe");
        Add([$@"{system32}\oobe"], "UserOOBEBroker.exe");
        Add([s_windows, sysWow64], "explorer.exe");
        Add([$@"{s_windows}\servicing"], "TrustedInstaller.exe");
        Add([$@"{s_windows}\WinSxS\*_microsoft-windows-servicingstack_*"], "TiWorker.exe");
        Add(
            [system32, $@"{s_windows}\UUS\amd64", $@"{s_windows}\UUS\Packages\*\amd64"],
            "MoUsoCoreWorker.exe");

        Add([$@"{systemApps}\ShellExperienceHost_cw5n1h2txyewy"], "ShellExperienceHost.exe");
        Add(
            [$@"{systemApps}\Microsoft.Windows.StartMenuExperienceHost_cw5n1h2txyewy"],
            "StartMenuExperienceHost.exe");
        Add([$@"{systemApps}\Microsoft.LockApp_cw5n1h2txyewy"], "LockApp.exe");
        Add([$@"{systemApps}\Microsoft.Windows.Search_cw5n1h2txyewy"], "SearchApp.exe");
        Add(
            [$@"{systemApps}\{ClientCbs}", $@"{windowsApps}\{ClientCbsPackage}"],
            "SearchHost.exe",
            "TextInputHost.exe",
            "CrossDeviceResume.exe");
        Add(
            [$@"{systemApps}\{ClientCbs}\SoftLandingTask", $@"{windowsApps}\{ClientCbsPackage}\SoftLandingTask"],
            "SoftLandingTask.exe");
        Add([$@"{windowsApps}\{WebExperiencePackage}\Dashboard"], "Widgets.exe");
        Add(
            [
                $@"{windowsApps}\{WebExperiencePackage}\Dashboard",
                $@"{windowsApps}\{WidgetsRuntimePackage}\WidgetService",
            ],
            "WidgetService.exe");

        Add(
            [
                $@"{s_programFiles}\Windows Defender",
                $@"{s_programData}\Microsoft\Windows Defender\Platform\*",
            ],
            "MsMpEng.exe",
            "MpDefenderCoreService.exe",
            "NisSrv.exe");

        return folders;

        void Add(string[] expected, params ReadOnlySpan<string> names)
        {
            foreach (string name in names)
            {
                folders.Add(name, expected);
            }
        }
    }
}
