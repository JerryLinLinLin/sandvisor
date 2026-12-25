using System.Globalization;

namespace Sandvisor.Core.Storage;

public readonly record struct GuestRegistryDwordPolicy(
    string SubKeyPath,
    string ValueName,
    int Value);

/// <summary>
/// Declarative catalog of Windows 11, Microsoft Edge, WebView2, and background
/// telemetry/update suppressions shared by template provisioning and GuestAgent
/// startup hardening. Every key and value follows official Windows ADMX /
/// Microsoft Edge policy schemas and contains zero product-identifying tokens.
/// </summary>
public static class GuestBackgroundOptimizationPolicy
{
    public const int CurrentBaselineRevision = 5;
    public const string BaselineRevisionValueName = "BaselineRevision";
    public const string EdgeUpdateFirewallRuleNamePrefix = "Block Browser Auto-Update";

    public const string SystemPoliciesSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    public const string TerminalServicesPoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    public const string TerminalServerControlSubKey = @"SYSTEM\CurrentControlSet\Control\Terminal Server";
    public const string RunSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    public const string RunOnceSubKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
    public const string Wow64RunSubKey = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    public const string Wow64RunOnceSubKey = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";
    public const string UserRunSubKey = @"Software\Microsoft\Windows\CurrentVersion\Run";
    public const string UserRunOnceSubKey = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    public const string ServicesSubKeyPrefix = @"SYSTEM\CurrentControlSet\Services\";
    public const string AutoLoggerSubKeyPrefix = @"SYSTEM\CurrentControlSet\Control\WMI\Autologger\";
    public const string TaskCacheTreeSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree";

    private const string WindowsUpdatePoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    private const string WindowsUpdateAuPoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
    private const string DeliveryOptimizationPoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization";
    private const string WindowsStorePoliciesSubKey = @"SOFTWARE\Policies\Microsoft\WindowsStore";
    private const string OneDrivePoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Windows\OneDrive";
    private const string DataCollectionPoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Windows\DataCollection";
    private const string SqmClientPoliciesSubKey = @"SOFTWARE\Policies\Microsoft\SQMClient\Windows";
    private const string AppCompatPoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Windows\AppCompat";
    private const string WerPoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting";
    private const string PcHealthErrorReportingPoliciesSubKey = @"SOFTWARE\Policies\Microsoft\PCHealth\ErrorReporting";
    private const string OobePoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Windows\OOBE";
    private const string CloudContentPoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Windows\CloudContent";
    private const string DshPoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Dsh";
    private const string EdgePoliciesSubKey = @"SOFTWARE\Policies\Microsoft\Edge";
    private const string EdgeUpdatePoliciesSubKey = @"SOFTWARE\Policies\Microsoft\EdgeUpdate";

    private const string UserCloudContentPoliciesSubKey = @"Software\Policies\Microsoft\Windows\CloudContent";
    private const string UserContentDeliveryManagerSubKey = @"Software\Microsoft\Windows\CurrentVersion\ContentDeliveryManager";
    private const string UserPersonalDataExportSubKey =
        @"Software\Microsoft\Windows\CurrentVersion\CloudExperienceHost\Intent\PersonalDataExport";
    private const string UserProfileEngagementSubKey = @"Software\Microsoft\Windows\CurrentVersion\UserProfileEngagement";

    private static readonly GuestRegistryDwordPolicy[] s_machinePolicyDwords =
    [
        // Session UX & RAIL compatibility
        new(SystemPoliciesSubKey, "PromptOnSecureDesktop", 0),
        new(SystemPoliciesSubKey, "EnableFirstLogonAnimation", 0),
        new(SystemPoliciesSubKey, "DisableAutomaticRestartSignOn", 1),
        new(TerminalServicesPoliciesSubKey, "fEnableTimeZoneRedirection", 0),
        new(TerminalServicesPoliciesSubKey, "SelectTransport", 1),
        new(TerminalServicesPoliciesSubKey, "RemoteAppLogoffTimeLimit", 3_600_000),
        new(TerminalServerControlSubKey, "RemoteAppEmptySessionDisconnectTimeoutBeforeFirstAppLaunch", 3_600),
        new(OobePoliciesSubKey, "DisablePrivacyExperience", 1),

        // Windows Update, Delivery Optimization (Simple mode = 99), Store auto-updates & OneDrive
        new(WindowsUpdateAuPoliciesSubKey, "NoAutoUpdate", 1),
        new(WindowsUpdatePoliciesSubKey, "ExcludeWUDriversInQualityUpdate", 1),
        new(WindowsUpdatePoliciesSubKey, "ManagePreviewBuildsPolicyValue", 0),
        new(DeliveryOptimizationPoliciesSubKey, "DODownloadMode", 99),
        new(WindowsStorePoliciesSubKey, "AutoDownload", 2),
        new(OneDrivePoliciesSubKey, "DisableFileSyncNGSC", 1),

        // Windows diagnostic data, CEIP, inventory collector, WER, cloud content & Widgets
        new(DataCollectionPoliciesSubKey, "AllowTelemetry", 0),
        new(DataCollectionPoliciesSubKey, "DoNotShowFeedbackNotifications", 1),
        new(DataCollectionPoliciesSubKey, "DisableOneSettingsDownloads", 1),
        new(DataCollectionPoliciesSubKey, "LimitDiagnosticLogCollection", 1),
        new(DataCollectionPoliciesSubKey, "LimitDumpCollection", 1),
        new(SqmClientPoliciesSubKey, "CEIPEnable", 0),
        new(AppCompatPoliciesSubKey, "DisableInventory", 1),
        new(WerPoliciesSubKey, "Disabled", 1),
        new(WerPoliciesSubKey, "LoggingDisabled", 1),
        new(PcHealthErrorReportingPoliciesSubKey, "DoReport", 0),
        new(CloudContentPoliciesSubKey, "DisableWindowsConsumerFeatures", 1),
        new(CloudContentPoliciesSubKey, "DisableSoftLanding", 1),
        new(CloudContentPoliciesSubKey, "DisableCloudOptimizedContent", 1),
        new(CloudContentPoliciesSubKey, "DisableGetStarted", 1),
        new(DshPoliciesSubKey, "AllowNewsAndInterests", 0),

        // Microsoft Edge browser policies (honored on Workgroup Windows 11 Pro/Enterprise)
        new(EdgePoliciesSubKey, "HideFirstRunExperience", 1),
        new(EdgePoliciesSubKey, "StartupBoostEnabled", 0),
        new(EdgePoliciesSubKey, "BackgroundModeEnabled", 0),
        new(EdgePoliciesSubKey, "ComponentUpdatesEnabled", 0),
        new(EdgePoliciesSubKey, "ExperimentationAndConfigurationServiceControl", 0),
        new(EdgePoliciesSubKey, "EdgeAssetDeliveryServiceEnabled", 0),
        new(EdgePoliciesSubKey, "LaunchEdgeOnWindowsStartupEnabled", 0),
        new(EdgePoliciesSubKey, "DiagnosticData", 0),
        new(EdgePoliciesSubKey, "PersonalizationReportingEnabled", 0),
        new(EdgePoliciesSubKey, "UserFeedbackAllowed", 0),
        new(EdgePoliciesSubKey, "ShowRecommendationsEnabled", 0),
        new(EdgePoliciesSubKey, "SpotlightExperiencesAndRecommendationsEnabled", 0),
        new(EdgePoliciesSubKey, "NewTabPageContentEnabled", 0),
        new(EdgePoliciesSubKey, "HubsSidebarEnabled", 0),
        new(EdgePoliciesSubKey, "StandaloneHubsSidebarEnabled", 0),
        new(EdgePoliciesSubKey, "Microsoft365CopilotChatIconEnabled", 0),
        new(EdgePoliciesSubKey, "EdgeShoppingAssistantEnabled", 0),

        // Microsoft Edge Update policies (defense-in-depth alongside task/service/firewall controls)
        new(EdgeUpdatePoliciesSubKey, "AutoUpdateCheckPeriodMinutes", 0),
        new(EdgeUpdatePoliciesSubKey, "UpdaterExperimentationAndConfigurationServiceControl", 0),
        new(EdgeUpdatePoliciesSubKey, "UpdateDefault", 0),
        new(EdgeUpdatePoliciesSubKey, "Update{56EB18F8-B008-4CBD-B6D2-8C97FE7E9062}", 0),
        new(EdgeUpdatePoliciesSubKey, "Update{F3017226-FE2A-4295-8BDF-00C3A9A7E4C5}", 0),
        new(EdgeUpdatePoliciesSubKey, "Update{C50565E9-CCCF-44B4-BA15-5AC5C6569197}", 0),
        new(EdgeUpdatePoliciesSubKey, "Install{C50565E9-CCCF-44B4-BA15-5AC5C6569197}", 0),
    ];

    private static readonly GuestRegistryDwordPolicy[] s_userProfilePolicyDwords =
    [
        // CloudContent user-scoped policies
        new(UserCloudContentPoliciesSubKey, "DisableTailoredExperiencesWithDiagnosticData", 1),
        new(UserCloudContentPoliciesSubKey, "DisableWindowsSpotlightFeatures", 1),

        // ContentDeliveryManager (enforced on Windows 11 Pro/Home where machine CloudContent is Enterprise-only)
        new(UserContentDeliveryManagerSubKey, "ContentDeliveryAllowed", 0),
        new(UserContentDeliveryManagerSubKey, "SilentInstalledAppsEnabled", 0),
        new(UserContentDeliveryManagerSubKey, "PreInstalledAppsEnabled", 0),
        new(UserContentDeliveryManagerSubKey, "OemPreInstalledAppsEnabled", 0),
        new(UserContentDeliveryManagerSubKey, "SystemPaneSuggestionsEnabled", 0),
        new(UserContentDeliveryManagerSubKey, "SubscribedContent-338388Enabled", 0),
        new(UserContentDeliveryManagerSubKey, "SubscribedContent-338389Enabled", 0),
        new(UserContentDeliveryManagerSubKey, "SubscribedContent-338393Enabled", 0),
        new(UserContentDeliveryManagerSubKey, "SubscribedContent-353694Enabled", 0),
        new(UserContentDeliveryManagerSubKey, "SubscribedContent-353696Enabled", 0),

        // Suppress China PIPL personal-data-export OOBE prompt (ms-cxh://NTHPDE checks PDEShown < 2
        // and resets values > 2 back to 0) and post-logon SCOOBE engagement prompts.
        new(UserPersonalDataExportSubKey, "PDEShown", 2),
        new(UserProfileEngagementSubKey, "ScoobeSystemSettingEnabled", 0),
    ];

    private static readonly string[] s_disabledStandardServices =
    [
        "tzautoupdate",
        "wuauserv",
        "UsoSvc",
        "edgeupdate",
        "edgeupdatem",
        "MicrosoftEdgeElevationService",
        "SysMain",
        "WSearch",
        "DiagTrack",
        "WerSvc",
        "InventorySvc",
        "dmwappushservice",
        "DPS",
        "WdiServiceHost",
        "WdiSystemHost",
        "diagsvc",
        "CDPSvc",
        "MapsBroker",
        "wisvc",
        "PushToInstall",
        "RetailDemo",
        "defragsvc",
        "TrkWks",
    ];

    // Services that must remain demand-start (Manual) rather than Disabled (Start=4).
    // DoSvc is paired with DODownloadMode=99 (HTTP-only, zero P2P peering) so it stays stopped
    // at idle while allowing AppXDeploymentServer StagePackageAsync(https://...) and WinGet MSIX
    // installs/upgrades to succeed instead of failing with 0x80070422.
    private static readonly string[] s_restoredManualServices =
    [
        "DoSvc",
    ];

    private static readonly string[] s_disabledPerUserTemplateServices =
    [
        "CDPUserSvc",
        "BcastDVRUserService",
        "OneSyncSvc",
        "PimIndexMaintenanceSvc",
    ];

    private static readonly string[] s_disabledAutoLoggers =
    [
        "AutoLogger-Diagtrack-Listener",
        "DiagLog",
        "ReadyBoot",
        "CloudExperienceHostOOBE",
        "WiFiSession",
        "Cellcore",
        "WDIContextLog",
    ];

    private static readonly string[] s_preOobeScheduledTasks =
    [
        @"\Microsoft\Windows\Registry\rgnupdt-run",
        @"\Microsoft\Windows\Registry\rgnupdt-cleanup",
        @"\Microsoft\Windows\Time Zone\SynchronizeTimeZone",
        @"\Microsoft\Windows\Time Synchronization\SynchronizeTime",
        @"\Microsoft\Windows\Time Synchronization\ForceSynchronizeTime",
        @"\Microsoft\Windows\Device Information\Device",
        @"\Microsoft\Windows\Device Information\Device User",
        @"\Microsoft\Windows\Defrag\ScheduledDefrag",
        @"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
        @"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser Exp",
        @"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
        @"\Microsoft\Windows\DiskCleanup\SilentCleanup",
        @"\Microsoft\Windows\Servicing\StartComponentCleanup",
        @"\Microsoft\Windows\WindowsUpdate\Scheduled Start",
        @"\Microsoft\Windows\InstallService\ScanForUpdates",
        @"\Microsoft\Windows\InstallService\ScanForUpdatesAsUser",
        @"\Microsoft\Windows\Windows Error Reporting\QueueReporting",
    ];

    private static readonly string[] s_disabledScheduledTasks =
    [
        // Console registry updater (CUI rgnupdt.exe), time sync & device info
        @"\Microsoft\Windows\Registry\rgnupdt-run",
        @"\Microsoft\Windows\Registry\rgnupdt-cleanup",
        @"\Microsoft\Windows\Time Zone\SynchronizeTimeZone",
        @"\Microsoft\Windows\Time Synchronization\SynchronizeTime",
        @"\Microsoft\Windows\Time Synchronization\ForceSynchronizeTime",
        @"\Microsoft\Windows\Device Information\Device",
        @"\Microsoft\Windows\Device Information\Device User",

        // Application Experience, CEIP, SQM, Feedback, Flighting, Sustainability & WER
        @"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser",
        @"\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser Exp",
        @"\Microsoft\Windows\Application Experience\ProgramDataUpdater",
        @"\Microsoft\Windows\Application Experience\MareBackup",
        @"\Microsoft\Windows\Application Experience\PcaPatchDbTask",
        @"\Microsoft\Windows\Application Experience\SdbinstMergeDbTask",
        @"\Microsoft\Windows\Application Experience\StartupAppTask",
        @"\Microsoft\Windows\Customer Experience Improvement Program\Consolidator",
        @"\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip",
        @"\Microsoft\Windows\Autochk\Proxy",
        @"\Microsoft\Windows\PI\Sqm-Tasks",
        @"\Microsoft\Windows\Feedback\Siuf\DmClient",
        @"\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload",
        @"\Microsoft\Windows\Flighting\FeatureConfig\BootstrapUsageDataReporting",
        @"\Microsoft\Windows\Flighting\FeatureConfig\GovernedFeatureUsageProcessing",
        @"\Microsoft\Windows\Flighting\FeatureConfig\ReconcileConfigs",
        @"\Microsoft\Windows\Flighting\FeatureConfig\ReconcileFeatures",
        @"\Microsoft\Windows\Flighting\FeatureConfig\SafeguardsReconciliation",
        @"\Microsoft\Windows\Flighting\FeatureConfig\UsageDataFlushing",
        @"\Microsoft\Windows\Flighting\FeatureConfig\UsageDataReceiver",
        @"\Microsoft\Windows\Flighting\FeatureConfig\UsageDataReporting",
        @"\Microsoft\Windows\Flighting\OneSettings\RefreshCache",
        @"\Microsoft\Windows\Sustainability\SustainabilityTelemetry",
        @"\Microsoft\Windows\Sustainability\PowerGridForecastTask",
        @"\Microsoft\Windows\Windows Error Reporting\QueueReporting",
        @"\Microsoft\Windows\PerformanceTrace\ShowFeedbackToast",

        // Windows Update, Store auto-update & Servicing
        @"\Microsoft\Windows\WindowsUpdate\Scheduled Start",
        @"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan",
        @"\Microsoft\Windows\UpdateOrchestrator\Schedule Scan Static Task",
        @"\Microsoft\Windows\UpdateOrchestrator\Refresh Settings",
        @"\Microsoft\Windows\UpdateOrchestrator\Report policies",
        @"\Microsoft\Windows\InstallService\ScanForUpdates",
        @"\Microsoft\Windows\InstallService\ScanForUpdatesAsUser",
        @"\Microsoft\Windows\InstallService\WakeUpAndScanForUpdates",
        @"\Microsoft\Windows\InstallService\WakeUpAndContinueUpdates",
        @"\Microsoft\Windows\InstallService\RestoreDevice",
        @"\Microsoft\Windows\AppxDeploymentClient\AppInstallerUpdater",
        @"\Microsoft\Windows\LanguageComponentsInstaller\ReconcileLanguageResources",
        @"\Microsoft\Windows\Servicing\StartComponentCleanup",
        @"\Microsoft\Windows\Servicing\OOBEFodSetup",

        // Disk, diagnostics, benchmarks, maps, cloud backup & unused features (VDI baseline)
        @"\Microsoft\Windows\Defrag\ScheduledDefrag",
        @"\Microsoft\Windows\DiskCleanup\SilentCleanup",
        @"\Microsoft\Windows\Diagnosis\RecommendedTroubleshootingScanner",
        @"\Microsoft\Windows\Diagnosis\Scheduled",
        @"\Microsoft\Windows\Diagnosis\UnexpectedCodepath",
        @"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector",
        @"\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticResolver",
        @"\Microsoft\Windows\DiskFootprint\Diagnostics",
        @"\Microsoft\Windows\Maintenance\WinSAT",
        @"\Microsoft\Windows\Power Efficiency Diagnostics\AnalyzeSystem",
        @"\Microsoft\Windows\MemoryDiagnostic\ProcessMemoryDiagnosticEvents",
        @"\Microsoft\Windows\MemoryDiagnostic\RunFullMemoryDiagnostic",
        @"\Microsoft\Windows\MemoryDiagnostic\AutomaticOfflineMemoryDiagnostic",
        @"\Microsoft\Windows\SystemRestore\SR",
        @"\Microsoft\Windows\Registry\RegIdleBackup",
        @"\Microsoft\Windows\Maps\MapsUpdateTask",
        @"\Microsoft\Windows\Maps\MapsToastTask",
        @"\Microsoft\Windows\Shell\FamilySafetyMonitor",
        @"\Microsoft\Windows\Shell\FamilySafetyRefreshTask",
        @"\Microsoft\Windows\Shell\IndexerAutomaticMaintenance",
        @"\Microsoft\Windows\Shell\ThemesSyncedImageDownload",
        @"\Microsoft\Windows\CloudExperienceHost\CreateObjectTask",
        @"\Microsoft\Windows\CloudRestore\Backup",
        @"\Microsoft\Windows\CloudRestore\Restore",
        @"\Microsoft\Windows\AppListBackup\BackupNonMaintenance",
        @"\Microsoft\Windows\FileHistory\File History (maintenance mode)",
        @"\Microsoft\Windows\Speech\SpeechModelDownloadTask",
        @"\Microsoft\XblGameSave\XblGameSaveTask",
    ];

    private static readonly string[] s_disabledScheduledTaskRootPrefixes =
    [
        "MicrosoftEdgeUpdateTask",
        "MicrosoftEdgeUpdateBrowserReplacementTask",
        "OneDrive Reporting Task",
        "OneDrive Standalone Update Task",
        "OneDrive Per-Machine Standalone Update Task",
    ];

    private static readonly string[] s_blockedRunValueTokens =
    [
        "MicrosoftEdgeAutoLaunch",
        "msedge.exe",
        @"Microsoft\Edge",
        "MicrosoftEdgeUpdate",
        "OneDriveSetup",
        "OneDrive.exe",
        "tzsync",
        "rgnupdt",
    ];

    private static readonly string[] s_edgeUpdateBinaryFileNames =
    [
        "MicrosoftEdgeUpdate.exe",
        "MicrosoftEdgeUpdateCore.exe",
    ];

    public static IReadOnlyList<GuestRegistryDwordPolicy> MachinePolicyDwords => s_machinePolicyDwords;

    public static IReadOnlyList<GuestRegistryDwordPolicy> UserProfilePolicyDwords => s_userProfilePolicyDwords;

    public static IReadOnlyList<string> DisabledStandardServices => s_disabledStandardServices;

    public static IReadOnlyList<string> RestoredManualServices => s_restoredManualServices;

    public static IReadOnlyList<string> DisabledPerUserTemplateServices => s_disabledPerUserTemplateServices;

    public static IReadOnlyList<string> DisabledAutoLoggers => s_disabledAutoLoggers;

    public static IReadOnlyList<string> PreOobeScheduledTasks => s_preOobeScheduledTasks;

    public static IReadOnlyList<string> DisabledScheduledTasks => s_disabledScheduledTasks;

    public static IReadOnlyList<string> DisabledScheduledTaskRootPrefixes => s_disabledScheduledTaskRootPrefixes;

    public static IReadOnlyList<string> BlockedRunValueTokens => s_blockedRunValueTokens;

    public static IReadOnlyList<string> EdgeUpdateBinaryFileNames => s_edgeUpdateBinaryFileNames;

    public static bool IsBlockedRunEntry(string? valueName, string? valueData)
    {
        for (int i = 0; i < s_blockedRunValueTokens.Length; i++)
        {
            string token = s_blockedRunValueTokens[i];
            if ((!string.IsNullOrEmpty(valueName)
                    && valueName.Contains(token, StringComparison.OrdinalIgnoreCase))
                || (!string.IsNullOrEmpty(valueData)
                    && valueData.Contains(token, StringComparison.OrdinalIgnoreCase)))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsBlockedRootScheduledTask(string? rootTaskName)
    {
        if (string.IsNullOrWhiteSpace(rootTaskName))
        {
            return false;
        }

        ReadOnlySpan<char> trimmed = rootTaskName.AsSpan().Trim().TrimStart('\\');
        if (trimmed.IsEmpty || trimmed.Contains('\\'))
        {
            return false;
        }

        for (int i = 0; i < s_disabledScheduledTaskRootPrefixes.Length; i++)
        {
            if (trimmed.StartsWith(s_disabledScheduledTaskRootPrefixes[i], StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static void AppendProvisioningCommands(ICollection<string> lines)
    {
        ArgumentNullException.ThrowIfNull(lines);

        for (int i = 0; i < s_machinePolicyDwords.Length; i++)
        {
            GuestRegistryDwordPolicy policy = s_machinePolicyDwords[i];
            lines.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"reg.exe add \"HKLM\\{policy.SubKeyPath}\" /v {policy.ValueName} /t REG_DWORD /d {policy.Value} /f >nul 2>&1"));
        }

        for (int i = 0; i < s_disabledStandardServices.Length; i++)
        {
            string serviceName = s_disabledStandardServices[i];
            lines.Add($"sc.exe config {serviceName} start= disabled >nul 2>&1");
        }

        for (int i = 0; i < s_disabledPerUserTemplateServices.Length; i++)
        {
            string serviceName = s_disabledPerUserTemplateServices[i];
            string key = $@"HKLM\{ServicesSubKeyPrefix}{serviceName}";
            lines.Add(
                $"reg.exe query \"{key}\" >nul 2>&1 && (reg.exe add \"{key}\" /v Start /t REG_DWORD /d 4 /f >nul 2>&1 & reg.exe add \"{key}\" /v UserServiceFlags /t REG_DWORD /d 0 /f >nul 2>&1)");
        }

        for (int i = 0; i < s_disabledAutoLoggers.Length; i++)
        {
            string loggerName = s_disabledAutoLoggers[i];
            string key = $@"HKLM\{AutoLoggerSubKeyPrefix}{loggerName}";
            lines.Add(
                $"reg.exe query \"{key}\" >nul 2>&1 && reg.exe add \"{key}\" /v Start /t REG_DWORD /d 0 /f >nul 2>&1");
        }

        for (int i = 0; i < s_preOobeScheduledTasks.Length; i++)
        {
            lines.Add($"schtasks.exe /Change /TN \"{s_preOobeScheduledTasks[i]}\" /DISABLE >nul 2>&1");
        }
    }

    public static void AppendDefaultUserHiveCommands(ICollection<string> lines, string loadedHiveRoot)
    {
        ArgumentNullException.ThrowIfNull(lines);
        ArgumentException.ThrowIfNullOrWhiteSpace(loadedHiveRoot);

        string trimmedRoot = loadedHiveRoot.Trim().TrimEnd('\\');
        lines.Add($"reg.exe delete \"{trimmedRoot}\\{UserRunSubKey}\" /v OneDriveSetup /f >nul 2>&1");
        lines.Add($"reg.exe delete \"{trimmedRoot}\\{UserRunOnceSubKey}\" /va /f >nul 2>&1");

        for (int i = 0; i < s_userProfilePolicyDwords.Length; i++)
        {
            GuestRegistryDwordPolicy policy = s_userProfilePolicyDwords[i];
            lines.Add(string.Create(
                CultureInfo.InvariantCulture,
                $"reg.exe add \"{trimmedRoot}\\{policy.SubKeyPath}\" /v {policy.ValueName} /t REG_DWORD /d {policy.Value} /f >nul 2>&1"));
        }
    }
}
