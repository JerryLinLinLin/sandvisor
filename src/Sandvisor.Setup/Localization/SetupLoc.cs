using System.Collections.Frozen;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Text.Json.Serialization;
using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Setup.Engine;

namespace Sandvisor.Setup.Localization;

public sealed record SetupLanguageOption(string Code, string DisplayName);

/// <summary>
/// Native AOT-safe multi-locale string provider for Sandvisor Setup, loaded dynamically
/// from embedded JSON locale files with BCP-47 culture resolution and per-key fallback.
/// </summary>
public sealed partial class SetupLoc : ObservableObject
{
    [JsonSourceGenerationOptions]
    [JsonSerializable(typeof(Dictionary<string, string>))]
    private sealed partial class SetupLocaleJsonContext : JsonSerializerContext;

    public const string AutoLanguageCode = SandvisorLocalizer.AutoLanguageCode;
    public const string EnglishLanguageCode = SandvisorLocalizer.EnglishLanguageCode;
    public const string SimplifiedChineseLanguageCode = SandvisorLocalizer.SimplifiedChineseLanguageCode;
    public const string TraditionalChineseLanguageCode = SandvisorLocalizer.TraditionalChineseLanguageCode;
    public const string JapaneseLanguageCode = SandvisorLocalizer.JapaneseLanguageCode;

    private static readonly FrozenDictionary<string, FrozenDictionary<string, string>> s_catalogs =
        LoadEmbeddedLocales();
    private static readonly ReadOnlyCollection<LanguageDescriptor> s_supportedDescriptors =
        BuildSupportedDescriptors(s_catalogs);
    private static readonly ReadOnlyCollection<SetupLanguageOption> s_supportedLanguages =
        BuildSupportedLanguages(s_supportedDescriptors);
    private static readonly ReadOnlyCollection<string> s_supportedLanguageCodes =
        BuildSupportedLanguageCodes(s_supportedDescriptors);

    private string _currentLanguageCode;

    public SetupLoc(string? initialLanguage = null)
    {
        _currentLanguageCode = ResolveEffectiveLanguage(initialLanguage);
    }

    public static IReadOnlyList<SetupLanguageOption> SupportedLanguages => s_supportedLanguages;

    public static IReadOnlyList<string> SupportedLanguageCodes => s_supportedLanguageCodes;

    public string CurrentLanguageCode => _currentLanguageCode;

    public string WindowTitle => Get("Window.Title");

    public string ProductName => InstallerEngine.ProductName;

    public string LanguageMenuTooltip => Get("Tooltip.LanguageSwitch");

    public string ThemeSwitchTooltip => Get("Tooltip.ThemeSwitch");

    public string CloseTooltip => Get("Tooltip.Close");

    public string BrowseFolderTooltip => Get("Tooltip.BrowseFolder");

    public string InstallLocationLabel => Get("Ready.InstallLocation");

    public string OptionContextMenu => Get("Ready.OptionContextMenu");

    public string OptionShortcuts => Get("Ready.OptionShortcuts");

    public string ActionInstall => Get("Action.Install");

    public string ActionUpgrade => Get("Action.Upgrade");

    public string ActionRepair => Get("Action.Repair");

    public string ActionReinstall => Get("Action.Reinstall");

    public string ActionUninstall => Get("Action.Uninstall");

    public string ActionBack => Get("Action.Back");

    public string ActionCancel => Get("Action.Cancel");

    public string ActionLaunch => Get("Action.Launch");

    public string ActionDone => Get("Action.Done");

    public string ActionClose => Get("Action.Close");

    public string ActionTryAgain => Get("Action.TryAgain");

    public string ActionDetails => Get("Action.Details");

    public string ActionRecheck => Get("Action.Recheck");

    public string CopyCommandTooltip => Get("Tooltip.CopyCommand");

    public string CopiedCommandTooltip => Get("Tooltip.CopiedCommand");

    public string PrerequisitesModalTitle => Get("Prerequisites.ModalTitle");

    public string PrerequisitesRequiredSection => Get("Prerequisites.RequiredSection");

    public string PrerequisitesRecommendedSection => Get("Prerequisites.RecommendedSection");

    public string InstallBlockedTooltip => Get("Ready.InstallBlockedTooltip");

    public string UninstallTitle => Get("Uninstall.Title");

    public string UninstallDescription => Get("Uninstall.Description");

    public string OptionPurgeData => Get("Uninstall.OptionPurgeData");

    public string OptionPurgeDataHint => Get("Uninstall.OptionPurgeDataHint");

    public string ProgressInstallingTitle => Get("Progress.InstallingTitle");

    public string ProgressUpgradingTitle => Get("Progress.UpgradingTitle");

    public string ProgressRepairingTitle => Get("Progress.RepairingTitle");

    public string ProgressReinstallingTitle => Get("Progress.ReinstallingTitle");

    public string ProgressUninstallingTitle => Get("Progress.UninstallingTitle");

    public string CompleteInstalledTitle => Get("Complete.InstalledTitle");

    public string CompleteRemovedTitle => Get("Complete.RemovedTitle");

    public string ErrorInstallTitle => Get("Error.InstallTitle");

    public string ErrorUninstallTitle => Get("Error.UninstallTitle");

    public string ErrorPayloadUnavailable => Get("Error.PayloadUnavailable");

    public string RollbackSucceededNote => Get("Error.RollbackSucceededNote");

    public string RollbackPartialNote => Get("Error.RollbackPartialNote");

    public string UpdateViewLog => Get("Update.ViewLog");

    public string UpdateRelaunchPrevious => Get("Update.RelaunchPrevious");

    public void SetLanguage(string? languageCode)
    {
        string resolved = ResolveEffectiveLanguage(languageCode);
        if (string.Equals(_currentLanguageCode, resolved, StringComparison.Ordinal))
        {
            return;
        }

        _currentLanguageCode = resolved;
        OnPropertyChanged(string.Empty);
    }

    public string Get(string key)
    {
        return GetForLanguage(_currentLanguageCode, key);
    }

    public string FormatInstalledVersion(string? installedVersion, string targetVersion)
    {
        if (string.IsNullOrWhiteSpace(installedVersion))
        {
            return $"v{targetVersion}";
        }

        bool sameVersion = InstallerEngine.CompareVersions(installedVersion, targetVersion) == 0;
        if (sameVersion)
        {
            return Format("Version.InstalledSameFormat", targetVersion);
        }

        return Format("Version.InstalledUpgradeFormat", installedVersion, targetVersion);
    }

    internal string FormatPrerequisiteSummary(HostPrerequisiteReport report)
    {
        if (!report.CanInstallGui)
        {
            int guiBlockerCount = 0;
            for (int i = 0; i < report.Items.Count; i++)
            {
                HostPrerequisiteItem item = report.Items[i];
                if (item.Status != PrerequisiteStatus.Passed
                    && (item.Severity == PrerequisiteSeverity.InstallBlocker || item.Id == PrerequisiteCheckId.WindowsVersion))
                {
                    guiBlockerCount++;
                }
            }

            return guiBlockerCount <= 1
                ? Get("Prerequisites.SummaryFailedSingle")
                : Format("Prerequisites.SummaryFailedFormat", guiBlockerCount);
        }

        if (report.HasRuntimeRequiredIssues)
        {
            if (report.IsRebootPending)
            {
                return Get("Prerequisites.SummaryRebootAfterInstall");
            }

            if (report.CanAutoRemediate)
            {
                return Get("Prerequisites.SummarySetupAfterInstall");
            }

            for (int i = 0; i < report.Items.Count; i++)
            {
                HostPrerequisiteItem item = report.Items[i];
                if (item.Severity == PrerequisiteSeverity.RuntimeRequired
                    && item.Status != PrerequisiteStatus.Passed
                    && item.RemediationKind == PrerequisiteRemediationKind.ManualBios)
                {
                    return Get("Prerequisites.SummaryManualBiosAfterInstall");
                }
            }

            return Get("Prerequisites.SummaryRuntimeSetupNeeded");
        }

        if (report.HasWarnings)
        {
            return report.WarningCount == 1
                ? Get("Prerequisites.SummaryWarningSingle")
                : Format("Prerequisites.SummaryWarningFormat", report.WarningCount);
        }

        return Get("Prerequisites.SummaryAllMet");
    }

    internal string FormatPrerequisiteTitle(HostPrerequisiteItem item)
    {
        return item.Id switch
        {
            PrerequisiteCheckId.WindowsVersion => Get("Prereq.Title.WindowsVersion"),
            PrerequisiteCheckId.HardwareVirtualization => Get("Prereq.Title.HardwareVirtualization"),
            PrerequisiteCheckId.VirtualMachinePlatform => Get("Prereq.Title.VirtualMachinePlatform"),
            PrerequisiteCheckId.VirtualNetworking => Get("Prereq.Title.VirtualNetworking"),
            PrerequisiteCheckId.WindowsComponents => Get("Prereq.Title.WindowsComponents"),
            PrerequisiteCheckId.InstallDriveSpace => Get("Prereq.Title.InstallDriveSpace"),
            PrerequisiteCheckId.SandboxStorageSpace => Get("Prereq.Title.SandboxStorageSpace"),
            PrerequisiteCheckId.NatAndFirewall => Get("Prereq.Title.NatAndFirewall"),
            PrerequisiteCheckId.SystemMemory => Get("Prereq.Title.SystemMemory"),
            PrerequisiteCheckId.GpuAcceleration => Get("Prereq.Title.GpuAcceleration"),
            _ => item.Title,
        };
    }

    internal string FormatPrerequisiteDetail(HostPrerequisiteItem item)
    {
        string driveLabel = item.DriveLabel ?? string.Empty;
        string measuredSize = PrerequisiteChecker.FormatBytes(item.MeasuredBytes);

        return item.Reason switch
        {
            PrerequisiteReason.Passed => item.Id switch
            {
                PrerequisiteCheckId.WindowsVersion => Format("Prereq.Detail.Passed.WindowsVersion", item.OsBuildNumber),
                PrerequisiteCheckId.HardwareVirtualization => Get("Prereq.Detail.Passed.HardwareVirtualization"),
                PrerequisiteCheckId.VirtualMachinePlatform => Get("Prereq.Detail.Passed.VirtualMachinePlatform"),
                PrerequisiteCheckId.VirtualNetworking => Get("Prereq.Detail.Passed.VirtualNetworking"),
                PrerequisiteCheckId.WindowsComponents => Get("Prereq.Detail.Passed.WindowsComponents"),
                PrerequisiteCheckId.InstallDriveSpace => Format("Prereq.Detail.Passed.InstallDriveSpace", driveLabel, measuredSize),
                PrerequisiteCheckId.SandboxStorageSpace => Format("Prereq.Detail.Passed.SandboxStorageSpace", driveLabel, measuredSize),
                PrerequisiteCheckId.NatAndFirewall => Get("Prereq.Detail.Passed.NatAndFirewall"),
                PrerequisiteCheckId.SystemMemory => Format("Prereq.Detail.Passed.SystemMemory", measuredSize),
                PrerequisiteCheckId.GpuAcceleration => item.DeviceCount == 1
                    ? Get("Prereq.Detail.Passed.GpuAccelerationSingle")
                    : Format("Prereq.Detail.Passed.GpuAccelerationPlural", item.DeviceCount),
                _ => item.Detail,
            },
            PrerequisiteReason.WindowsUnsupportedArchitecture => Format(
                "Prereq.Detail.WindowsUnsupportedArchitecture",
                item.DetectedArchitecture ?? string.Empty),
            PrerequisiteReason.WindowsBuildTooOld => Format("Prereq.Detail.WindowsBuildTooOld", item.OsBuildNumber),
            PrerequisiteReason.VirtualizationUnsupportedArchitecture => Get("Prereq.Detail.VirtualizationUnsupportedArchitecture"),
            PrerequisiteReason.VirtualizationDriverNotRunning => Get("Prereq.Detail.VirtualizationDriverNotRunning"),
            PrerequisiteReason.HypervisorNotRunning => Get("Prereq.Detail.HypervisorNotRunning"),
            PrerequisiteReason.NestedVirtualizationUnavailable => Get("Prereq.Detail.NestedVirtualizationUnavailable"),
            PrerequisiteReason.BiosVirtualizationDisabled => Get("Prereq.Detail.BiosVirtualizationDisabled"),
            PrerequisiteReason.SlatNotSupported => Get("Prereq.Detail.SlatNotSupported"),
            PrerequisiteReason.VirtualMachinePlatformMissing => Get("Prereq.Detail.VirtualMachinePlatformMissing"),
            PrerequisiteReason.VirtualMachinePlatformRebootPending => Get("Prereq.Detail.VirtualMachinePlatformRebootPending"),
            PrerequisiteReason.VmComputeDisabled => Get("Prereq.Detail.VmComputeDisabled"),
            PrerequisiteReason.HvSocketControlNotRunning => Get("Prereq.Detail.HvSocketControlNotRunning"),
            PrerequisiteReason.VirtualNetworkingMissing => Get("Prereq.Detail.VirtualNetworkingMissing"),
            PrerequisiteReason.HnsDisabled => Get("Prereq.Detail.HnsDisabled"),
            PrerequisiteReason.WindowsComponentsMissing => Format(
                "Prereq.Detail.WindowsComponentsMissing",
                item.MissingComponents ?? string.Empty),
            PrerequisiteReason.InstallDriveUnavailable => Get("Prereq.Detail.InstallDriveUnavailable"),
            PrerequisiteReason.InstallDriveLowSpace => Format("Prereq.Detail.InstallDriveLowSpace", driveLabel, measuredSize),
            PrerequisiteReason.SandboxStorageUnavailable => Get("Prereq.Detail.SandboxStorageUnavailable"),
            PrerequisiteReason.SandboxStorageLowSpace => Format("Prereq.Detail.SandboxStorageLowSpace", driveLabel, measuredSize),
            PrerequisiteReason.NatFirewallBfeDisabled => Get("Prereq.Detail.NatFirewallBfeDisabled"),
            PrerequisiteReason.NatFirewallSharedAccessDisabled => Get("Prereq.Detail.NatFirewallSharedAccessDisabled"),
            PrerequisiteReason.NatFirewallComponentsMissing => Get("Prereq.Detail.NatFirewallComponentsMissing"),
            PrerequisiteReason.SystemMemoryUnknown => Get("Prereq.Detail.SystemMemoryUnknown"),
            PrerequisiteReason.SystemMemoryLow => Format("Prereq.Detail.SystemMemoryLow", measuredSize),
            PrerequisiteReason.GpuAccelerationUnavailable => Get("Prereq.Detail.GpuAccelerationUnavailable"),
            _ => item.Detail,
        };
    }

    internal string FormatStep(SetupStep step)
    {
        return step switch
        {
            SetupStep.ValidatingPayload => Get("Step.ValidatingPayload"),
            SetupStep.ExtractingFiles => Get("Step.ExtractingFiles"),
            SetupStep.VerifyingIntegrity => Get("Step.VerifyingIntegrity"),
            SetupStep.StoppingProcesses => Get("Step.StoppingProcesses"),
            SetupStep.StoppingActiveSandboxes => Get("Step.StoppingActiveSandboxes"),
            SetupStep.StoppingService => Get("Step.StoppingService"),
            SetupStep.BackingUpPrevious => Get("Step.BackingUpPrevious"),
            SetupStep.DeployingFiles => Get("Step.DeployingFiles"),
            SetupStep.RegisteringService => Get("Step.RegisteringService"),
            SetupStep.StartingService => Get("Step.StartingService"),
            SetupStep.ConfiguringSystem => Get("Step.ConfiguringSystem"),
            SetupStep.CreatingShortcuts => Get("Step.CreatingShortcuts"),
            SetupStep.RegisteringContextMenu => Get("Step.RegisteringContextMenu"),
            SetupStep.RollingBack => Get("Step.RollingBack"),
            SetupStep.RemovingService => Get("Step.RemovingService"),
            SetupStep.RemovingContextMenu => Get("Step.RemovingContextMenu"),
            SetupStep.RemovingShortcuts => Get("Step.RemovingShortcuts"),
            SetupStep.RemovingRegistry => Get("Step.RemovingRegistry"),
            SetupStep.RemovingFiles => Get("Step.RemovingFiles"),
            SetupStep.RemovingData => Get("Step.RemovingData"),
            SetupStep.Completed => Get("Step.Completed"),
            _ => string.Empty,
        };
    }

    private string Format(string key, params object[] args)
    {
        return string.Format(CultureInfo.CurrentCulture, Get(key), args);
    }

    private static string GetForLanguage(string languageCode, string key) =>
        SandvisorLocalizer.LookupFromCatalogs(
            s_catalogs,
            languageCode,
            key,
            s_supportedDescriptors,
            EnglishLanguageCode);

    internal static string ResolveEffectiveLanguage(string? requestedLanguage)
    {
        string? cultureName = string.IsNullOrWhiteSpace(requestedLanguage)
            || string.Equals(requestedLanguage.Trim(), AutoLanguageCode, StringComparison.OrdinalIgnoreCase)
            ? CultureInfo.CurrentUICulture.Name
            : requestedLanguage;

        return SandvisorLocalizer.ResolveLanguageCode(
            cultureName,
            s_supportedDescriptors,
            EnglishLanguageCode);
    }

    private static FrozenDictionary<string, FrozenDictionary<string, string>> LoadEmbeddedLocales()
    {
        FrozenDictionary<string, FrozenDictionary<string, string>> catalogs =
            LocaleCatalogLoader.LoadEmbeddedJsonLocales(
                typeof(SetupLoc).Assembly,
                "Locales",
                SetupLocaleJsonContext.Default.DictionaryStringString);

        if (!catalogs.ContainsKey(EnglishLanguageCode))
        {
            throw new InvalidOperationException(
                $"Embedded Setup locale resource '{EnglishLanguageCode}.json' was not found.");
        }

        return catalogs;
    }

    private static ReadOnlyCollection<LanguageDescriptor> BuildSupportedDescriptors(
        FrozenDictionary<string, FrozenDictionary<string, string>> catalogs)
    {
        var descriptors = new List<LanguageDescriptor>(catalogs.Count);
        var added = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        IReadOnlyList<LanguageDescriptor> known = SandvisorLocalizer.SupportedLanguages;
        for (int i = 0; i < known.Count; i++)
        {
            LanguageDescriptor descriptor = known[i];
            if (catalogs.ContainsKey(descriptor.Code) && added.Add(descriptor.Code))
            {
                descriptors.Add(descriptor);
            }
        }

        var extraCodes = new List<string>();
        foreach (string code in catalogs.Keys)
        {
            if (added.Add(code))
            {
                extraCodes.Add(code);
            }
        }

        extraCodes.Sort(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < extraCodes.Count; i++)
        {
            string code = extraCodes[i];
            descriptors.Add(new LanguageDescriptor(code, ResolveNativeName(code), [], EnglishLanguageCode));
        }

        return descriptors.AsReadOnly();
    }

    private static ReadOnlyCollection<SetupLanguageOption> BuildSupportedLanguages(
        ReadOnlyCollection<LanguageDescriptor> descriptors)
    {
        var options = new List<SetupLanguageOption>(descriptors.Count);
        for (int i = 0; i < descriptors.Count; i++)
        {
            options.Add(new SetupLanguageOption(descriptors[i].Code, descriptors[i].NativeName));
        }

        return options.AsReadOnly();
    }

    private static ReadOnlyCollection<string> BuildSupportedLanguageCodes(
        ReadOnlyCollection<LanguageDescriptor> descriptors)
    {
        var codes = new List<string>(descriptors.Count);
        for (int i = 0; i < descriptors.Count; i++)
        {
            codes.Add(descriptors[i].Code);
        }

        return codes.AsReadOnly();
    }

    private static string ResolveNativeName(string languageCode)
    {
        try
        {
            string nativeName = CultureInfo.GetCultureInfo(languageCode).NativeName;
            return string.IsNullOrWhiteSpace(nativeName) ? languageCode : nativeName;
        }
        catch (CultureNotFoundException)
        {
            return languageCode;
        }
    }
}
