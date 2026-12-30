using System.ComponentModel;
using System.Diagnostics;
using System.Security;
using System.Security.Cryptography;
using Microsoft.Win32;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Storage;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Applies and maintains Windows 11 / Microsoft Edge background update and telemetry
/// suppressions inside the guest VM.
/// Phase 1 (<see cref="ApplyFastSynchronousHardeningBestEffort"/>) runs purely in-process
/// with zero child processes and read-only-first check-before-write so service startup and
/// GuestAgent hot-upgrades remain sub-second.
/// Phase 2 (<see cref="RunDeferredBaselinePassBestEffort"/>) executes one-time EdgeUpdate
/// firewall rules and bounded-parallel scheduled-task disabling, either during template
/// provisioning (<c>--init-policy</c>) before sealing or asynchronously on legacy v2 VMs.
/// </summary>
internal static class GuestBackgroundHardening
{
    internal readonly record struct WindowsSecurityPolicyApplyResult(
        bool Modified,
        bool TamperProtectionActive);

    private const uint HelperProcessTimeoutMs = 5_000u;
    private const uint DefenderPreferenceTimeoutMs = 15_000u;
    private const uint HelperProcessWaitSliceMs = 100u;
    private const int MaxScheduledTaskWorkers = 4;
    private const string ProfileListSubKey = @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    private const string ScheduleServiceName = "Schedule";
    private const string FirewallServiceName = "MpsSvc";
    private const string SeBackupPrivilegeName = "SeBackupPrivilege";
    private const string SeRestorePrivilegeName = "SeRestorePrivilege";
    private const string ShellAppRuntimeProcessName = "ShellAppRuntime";

    private static readonly Lock s_offlineHiveLock = new();

    internal static bool ApplyFastSynchronousHardeningBestEffort(
        string? serviceName,
        string? guestUsername)
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        string effectiveServiceName = string.IsNullOrWhiteSpace(serviceName)
            ? SandvisorConstants.GuestAgentServiceName
            : serviceName.Trim();
        string effectiveUsername = string.IsNullOrWhiteSpace(guestUsername)
            ? SandvisorConstants.DefaultGuestUsername
            : guestUsername.Trim();

        using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using RegistryKey hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);

        bool trimBackgroundServices = ReadBackgroundTrimEnabled(hklm, effectiveServiceName);

        // Fast path (runs on every boot): check-before-write HKLM policies, existing service/AutoLogger
        // keys, HKLM/WOW6432Node autorun entries, and any currently loaded guest user hive.
        _ = ApplyMachineHiveHardening(hklm, trimBackgroundServices);

        string? guestUserSid = GuestProfileInitializer.TryLookupLocalUserSid(
            effectiveUsername,
            out string? resolvedSid,
            out _)
            ? resolvedSid
            : null;
        bool guestHiveWasLoaded = TryApplyLoadedUserHiveHardening(hku, guestUserSid, trimBackgroundServices);

        if (ReadBaselineRevision(hklm, effectiveServiceName) >= GuestBackgroundOptimizationPolicy.CurrentBaselineRevision)
        {
            return false;
        }

        // In-process zero-child-process baseline steps run synchronously before profile creation
        // and ETW startup: immediately stop/disable noisy services via SCM (when trimming is enabled)
        // and migrate offline user hives.
        if (trimBackgroundServices)
        {
            StopAndDisableStandardServicesBestEffort();
        }

        string? guestProfileRoot = ResolveProfilePath(hklm, guestUserSid);
        MigrateOfflineUserHivesBestEffort(
            hklm,
            hku,
            guestUserSid,
            guestProfileRoot,
            guestHiveWasLoaded,
            trimBackgroundServices);

        return true;
    }

    internal static void RunDeferredBaselinePassBestEffort(
        string? serviceName,
        string? guestUsername,
        KernelTelemetryCollector? telemetryCollector,
        CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows() || cancellationToken.IsCancellationRequested)
        {
            return;
        }

        string effectiveServiceName = string.IsNullOrWhiteSpace(serviceName)
            ? SandvisorConstants.GuestAgentServiceName
            : serviceName.Trim();
        string effectiveUsername = string.IsNullOrWhiteSpace(guestUsername)
            ? SandvisorConstants.DefaultGuestUsername
            : guestUsername.Trim();

        try
        {
            using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            if (ReadBaselineRevision(hklm, effectiveServiceName) >= GuestBackgroundOptimizationPolicy.CurrentBaselineRevision)
            {
                return;
            }

            bool trimBackgroundServices = ReadBackgroundTrimEnabled(hklm, effectiveServiceName);

            string? guestUserSid = GuestProfileInitializer.TryLookupLocalUserSid(
                effectiveUsername,
                out string? resolvedSid,
                out _)
                ? resolvedSid
                : null;
            string? guestProfileRoot = ResolveProfilePath(hklm, guestUserSid);

            // Prioritize EdgeUpdate outbound firewall rules first (~0.4s) when background trimming is enabled.
            bool firewallCompleted = !trimBackgroundServices
                || ApplyEdgeUpdateFirewallRulesBestEffort(
                    hklm,
                    guestProfileRoot,
                    telemetryCollector,
                    cancellationToken);
            if (cancellationToken.IsCancellationRequested)
            {
                return;
            }

            bool tasksCompleted = DisablePresentScheduledTasksBestEffort(
                hklm,
                telemetryCollector,
                trimBackgroundServices,
                cancellationToken);
            if (cancellationToken.IsCancellationRequested)
            {
                return;
            }

            if (tasksCompleted && firewallCompleted)
            {
                WriteBaselineRevision(
                    hklm,
                    effectiveServiceName,
                    GuestBackgroundOptimizationPolicy.CurrentBaselineRevision);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected when the GuestAgent service stops or restarts during upgrade.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort deferred baseline hardening.
        }
        catch (SecurityException)
        {
            // Best-effort deferred baseline hardening.
        }
        catch (IOException)
        {
            // Best-effort deferred baseline hardening.
        }
    }

    internal static void RunOneShotTemplateBaselineBestEffort(
        string? serviceName,
        string? guestUsername)
    {
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(serviceName))
        {
            return;
        }

        try
        {
            using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            if (!IsRegisteredServiceForExecutable(hklm, serviceName, Environment.ProcessPath))
            {
                return;
            }
        }
        catch (UnauthorizedAccessException)
        {
            return;
        }
        catch (SecurityException)
        {
            return;
        }
        catch (IOException)
        {
            return;
        }

        if (ApplyFastSynchronousHardeningBestEffort(serviceName, guestUsername))
        {
            RunDeferredBaselinePassBestEffort(
                serviceName,
                guestUsername,
                telemetryCollector: null,
                CancellationToken.None);
        }
    }

    internal static bool IsRegisteredServiceForExecutable(
        RegistryKey machineHive,
        string? serviceName,
        string? currentExecutablePath)
    {
        ArgumentNullException.ThrowIfNull(machineHive);

        if (string.IsNullOrWhiteSpace(serviceName) || string.IsNullOrWhiteSpace(currentExecutablePath))
        {
            return false;
        }

        string normalizedCurrentExe;
        try
        {
            normalizedCurrentExe = Path.GetFullPath(currentExecutablePath.Trim().Trim('"'));
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
        catch (PathTooLongException)
        {
            return false;
        }

        try
        {
            using RegistryKey? serviceKey = machineHive.OpenSubKey(
                GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + serviceName.Trim(),
                writable: false);
            if (serviceKey?.GetValue("ImagePath") is not string rawImagePath
                || string.IsNullOrWhiteSpace(rawImagePath))
            {
                return false;
            }

            string expandedImagePath = Environment.ExpandEnvironmentVariables(rawImagePath.Trim());
            string extractedExePath = ExtractExecutablePathFromImagePath(expandedImagePath);
            if (string.IsNullOrWhiteSpace(extractedExePath))
            {
                return false;
            }

            string normalizedRegisteredExe = Path.GetFullPath(extractedExePath);
            return string.Equals(normalizedRegisteredExe, normalizedCurrentExe, StringComparison.OrdinalIgnoreCase);
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (NotSupportedException)
        {
            return false;
        }
        catch (PathTooLongException)
        {
            return false;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static string ExtractExecutablePathFromImagePath(string imagePath)
    {
        string trimmed = imagePath.Trim();
        if (trimmed.StartsWith('"'))
        {
            int closingQuote = trimmed.IndexOf('"', 1);
            return closingQuote > 1 ? trimmed[1..closingQuote] : string.Empty;
        }

        int exeIndex = trimmed.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIndex >= 0)
        {
            return trimmed[..(exeIndex + 4)];
        }

        int firstSpace = trimmed.IndexOf(' ');
        return firstSpace > 0 ? trimmed[..firstSpace] : trimmed;
    }

    internal static bool ReadBackgroundTrimEnabled(RegistryKey machineHive, string? serviceName)
    {
        ArgumentNullException.ThrowIfNull(machineHive);

        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return true;
        }

        try
        {
            string parametersSubKey = $@"{GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix}{serviceName.Trim()}\Parameters";
            using RegistryKey? key = machineHive.OpenSubKey(parametersSubKey, writable: false);
            return key?.GetValue(GuestBackgroundOptimizationPolicy.BackgroundTrimEnabledValueName) is not int flag
                || flag != 0;
        }
        catch (UnauthorizedAccessException)
        {
            return true;
        }
        catch (SecurityException)
        {
            return true;
        }
        catch (IOException)
        {
            return true;
        }
    }

    internal static bool ApplyMachineHiveHardening(
        RegistryKey machineHive,
        bool trimBackgroundServices = true)
    {
        ArgumentNullException.ThrowIfNull(machineHive);

        bool modified = false;

        IReadOnlyList<GuestRegistryDwordPolicy> machinePolicies = trimBackgroundServices
            ? GuestBackgroundOptimizationPolicy.MachinePolicyDwords
            : GuestBackgroundOptimizationPolicy.CoreSessionMachinePolicyDwords;
        for (int i = 0; i < machinePolicies.Count; i++)
        {
            GuestRegistryDwordPolicy policy = machinePolicies[i];
            if (EnsureRegistryDwordBestEffort(machineHive, policy.SubKeyPath, policy.ValueName, policy.Value))
            {
                modified = true;
            }
        }

        if (trimBackgroundServices)
        {
            IReadOnlyList<string> standardServices = GuestBackgroundOptimizationPolicy.DisabledStandardServices;
            for (int i = 0; i < standardServices.Count; i++)
            {
                string serviceSubKey = GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + standardServices[i];
                if (UpdateExistingRegistryDwordBestEffort(machineHive, serviceSubKey, "Start", 4))
                {
                    modified = true;
                }
            }
        }

        IReadOnlyList<string> restoredManualServices = GuestBackgroundOptimizationPolicy.RestoredManualServices;
        for (int i = 0; i < restoredManualServices.Count; i++)
        {
            string serviceSubKey = GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + restoredManualServices[i];
            if (RestoreDisabledServiceToManualBestEffort(machineHive, serviceSubKey))
            {
                modified = true;
            }
        }

        if (trimBackgroundServices)
        {
            IReadOnlyList<string> perUserServices = GuestBackgroundOptimizationPolicy.DisabledPerUserTemplateServices;
            for (int i = 0; i < perUserServices.Count; i++)
            {
                string serviceSubKey = GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + perUserServices[i];
                if (UpdateExistingRegistryDwordBestEffort(machineHive, serviceSubKey, "Start", 4))
                {
                    modified = true;
                }

                if (UpdateExistingRegistryDwordBestEffort(machineHive, serviceSubKey, "UserServiceFlags", 0))
                {
                    modified = true;
                }
            }

            IReadOnlyList<string> autoLoggers = GuestBackgroundOptimizationPolicy.DisabledAutoLoggers;
            for (int i = 0; i < autoLoggers.Count; i++)
            {
                string loggerSubKey = GuestBackgroundOptimizationPolicy.AutoLoggerSubKeyPrefix + autoLoggers[i];
                if (UpdateExistingRegistryDwordBestEffort(machineHive, loggerSubKey, "Start", 0))
                {
                    modified = true;
                }
            }
        }

        if (RemoveBlockedRunValuesBestEffort(machineHive, GuestBackgroundOptimizationPolicy.RunSubKey, trimBackgroundServices))
        {
            modified = true;
        }

        if (RemoveBlockedRunValuesBestEffort(machineHive, GuestBackgroundOptimizationPolicy.RunOnceSubKey, trimBackgroundServices))
        {
            modified = true;
        }

        if (RemoveBlockedRunValuesBestEffort(machineHive, GuestBackgroundOptimizationPolicy.Wow64RunSubKey, trimBackgroundServices))
        {
            modified = true;
        }

        if (RemoveBlockedRunValuesBestEffort(machineHive, GuestBackgroundOptimizationPolicy.Wow64RunOnceSubKey, trimBackgroundServices))
        {
            modified = true;
        }

        return modified;
    }

    internal static bool ApplyUserHiveHardening(
        RegistryKey userHive,
        bool trimBackgroundServices = true) =>
        ApplyUserHiveHardening(userHive, trimBackgroundServices, out _);

    internal static bool ApplyUserHiveHardening(
        RegistryKey userHive,
        bool trimBackgroundServices,
        out bool railSnapOverlaysModified)
    {
        ArgumentNullException.ThrowIfNull(userHive);

        bool modified = false;
        railSnapOverlaysModified = false;

        IReadOnlyList<GuestRegistryDwordPolicy> userPolicies = trimBackgroundServices
            ? GuestBackgroundOptimizationPolicy.UserProfilePolicyDwords
            : GuestBackgroundOptimizationPolicy.CoreSessionUserPolicyDwords;
        for (int i = 0; i < userPolicies.Count; i++)
        {
            GuestRegistryDwordPolicy policy = userPolicies[i];
            if (EnsureRegistryDwordBestEffort(userHive, policy.SubKeyPath, policy.ValueName, policy.Value))
            {
                modified = true;
                if (IsRailSnapOverlayPolicy(policy))
                {
                    railSnapOverlaysModified = true;
                }
            }
        }

        if (RemoveBlockedRunValuesBestEffort(userHive, GuestBackgroundOptimizationPolicy.UserRunSubKey, trimBackgroundServices))
        {
            modified = true;
        }

        if (RemoveBlockedRunValuesBestEffort(userHive, GuestBackgroundOptimizationPolicy.UserRunOnceSubKey, trimBackgroundServices))
        {
            modified = true;
        }

        return modified;
    }

    private static bool IsRailSnapOverlayPolicy(GuestRegistryDwordPolicy policy)
    {
        IReadOnlyList<GuestRegistryDwordPolicy> snapPolicies =
            GuestBackgroundOptimizationPolicy.RailSnapOverlayUserPolicyDwords;
        for (int i = 0; i < snapPolicies.Count; i++)
        {
            if (string.Equals(policy.SubKeyPath, snapPolicies[i].SubKeyPath, StringComparison.OrdinalIgnoreCase)
                && string.Equals(policy.ValueName, snapPolicies[i].ValueName, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    internal static bool IsTamperProtectionActive(RegistryKey machineHive)
    {
        ArgumentNullException.ThrowIfNull(machineHive);

        try
        {
            using RegistryKey? key = machineHive.OpenSubKey(
                GuestBackgroundOptimizationPolicy.DefenderFeaturesSubKey,
                writable: false);
            return key?.GetValue(GuestBackgroundOptimizationPolicy.TamperProtectionValueName) is int value
                && (value & 1) != 0;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    internal static WindowsSecurityPolicyApplyResult ApplyWindowsSecurityPolicyToHives(
        RegistryKey machineHive,
        RegistryKey? userHive,
        bool disableWindowsSecurity)
    {
        ArgumentNullException.ThrowIfNull(machineHive);

        bool tamperProtectionActive = IsTamperProtectionActive(machineHive);
        bool modified = false;

        IReadOnlyList<GuestRegistryDwordPolicy> machinePolicies =
            GuestBackgroundOptimizationPolicy.WindowsSecurityDisableMachineDwords;

        if (disableWindowsSecurity)
        {
            for (int i = 0; i < machinePolicies.Count; i++)
            {
                GuestRegistryDwordPolicy policy = machinePolicies[i];
                if (EnsureRegistryDwordBestEffort(machineHive, policy.SubKeyPath, policy.ValueName, policy.Value))
                {
                    modified = true;
                }
            }

            if (EnsureRegistryStringBestEffort(
                machineHive,
                GuestBackgroundOptimizationPolicy.ExplorerSubKey,
                GuestBackgroundOptimizationPolicy.ExplorerSmartScreenEnabledValueName,
                GuestBackgroundOptimizationPolicy.ExplorerSmartScreenOffValue))
            {
                modified = true;
            }

            if (userHive is not null
                && ApplyWindowsSecurityUserHivePolicy(userHive, disableWindowsSecurity: true))
            {
                modified = true;
            }
        }
        else
        {
            for (int i = 0; i < machinePolicies.Count; i++)
            {
                GuestRegistryDwordPolicy policy = machinePolicies[i];
                if (DeleteRegistryValueBestEffort(machineHive, policy.SubKeyPath, policy.ValueName))
                {
                    modified = true;
                }
            }

            if (RestoreExplorerSmartScreenIfOffBestEffort(machineHive))
            {
                modified = true;
            }

            if (userHive is not null
                && ApplyWindowsSecurityUserHivePolicy(userHive, disableWindowsSecurity: false))
            {
                modified = true;
            }
        }

        return new WindowsSecurityPolicyApplyResult(modified, tamperProtectionActive);
    }

    internal static bool ApplyWindowsSecurityUserHivePolicy(
        RegistryKey userHive,
        bool disableWindowsSecurity)
    {
        ArgumentNullException.ThrowIfNull(userHive);

        if (disableWindowsSecurity)
        {
            return EnsureRegistryDwordBestEffort(
                userHive,
                GuestBackgroundOptimizationPolicy.UserAppHostSubKey,
                GuestBackgroundOptimizationPolicy.AppHostEnableWebContentEvaluationValueName,
                0);
        }

        try
        {
            using (RegistryKey? readKey = userHive.OpenSubKey(
                GuestBackgroundOptimizationPolicy.UserAppHostSubKey,
                writable: false))
            {
                if (readKey is null
                    || readKey.GetValue(GuestBackgroundOptimizationPolicy.AppHostEnableWebContentEvaluationValueName) is not int current
                    || current != 0)
                {
                    return false;
                }
            }

            return EnsureRegistryDwordBestEffort(
                userHive,
                GuestBackgroundOptimizationPolicy.UserAppHostSubKey,
                GuestBackgroundOptimizationPolicy.AppHostEnableWebContentEvaluationValueName,
                1);
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    internal static WindowsSecurityPolicyApplyResult ApplyWindowsSecurityPolicyLiveBestEffort(
        string? guestUsername,
        bool disableWindowsSecurity,
        KernelTelemetryCollector? telemetryCollector,
        CancellationToken cancellationToken)
    {
        if (!OperatingSystem.IsWindows())
        {
            return new WindowsSecurityPolicyApplyResult(Modified: false, TamperProtectionActive: false);
        }

        string effectiveUsername = string.IsNullOrWhiteSpace(guestUsername)
            ? SandvisorConstants.DefaultGuestUsername
            : guestUsername.Trim();

        using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using RegistryKey hku = RegistryKey.OpenBaseKey(RegistryHive.Users, RegistryView.Registry64);

        string? guestUserSid = GuestProfileInitializer.TryLookupLocalUserSid(
            effectiveUsername,
            out string? resolvedSid,
            out _)
            ? resolvedSid
            : null;

        WindowsSecurityPolicyApplyResult result;
        bool userHiveUpdated = false;
        if (!string.IsNullOrWhiteSpace(guestUserSid))
        {
            try
            {
                using RegistryKey? loadedUserHive = hku.OpenSubKey(guestUserSid, writable: true);
                if (loadedUserHive is not null)
                {
                    result = ApplyWindowsSecurityPolicyToHives(hklm, loadedUserHive, disableWindowsSecurity);
                    userHiveUpdated = true;
                }
                else
                {
                    result = ApplyWindowsSecurityPolicyToHives(hklm, userHive: null, disableWindowsSecurity);
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                result = ApplyWindowsSecurityPolicyToHives(hklm, userHive: null, disableWindowsSecurity);
            }
        }
        else
        {
            result = ApplyWindowsSecurityPolicyToHives(hklm, userHive: null, disableWindowsSecurity);
        }

        if (!userHiveUpdated)
        {
            bool backupEnabled = GuestTokenHelpers.TryEnablePrivilege(SeBackupPrivilegeName);
            bool restoreEnabled = GuestTokenHelpers.TryEnablePrivilege(SeRestorePrivilegeName);
            if (backupEnabled && restoreEnabled)
            {
                string? guestProfileRoot = ResolveProfilePath(hklm, guestUserSid);
                if (!string.IsNullOrWhiteSpace(guestProfileRoot))
                {
                    if (ApplyWindowsSecurityToOfflineUserHiveBestEffort(
                        hku,
                        Path.Combine(guestProfileRoot, "NTUSER.DAT"),
                        disableWindowsSecurity,
                        fallbackLoadedUserSid: guestUserSid))
                    {
                        result = result with { Modified = true };
                    }
                }
                else
                {
                    string? defaultProfileRoot = ResolveDefaultProfilePath(hklm);
                    if (!string.IsNullOrWhiteSpace(defaultProfileRoot)
                        && ApplyWindowsSecurityToOfflineUserHiveBestEffort(
                            hku,
                            Path.Combine(defaultProfileRoot, "NTUSER.DAT"),
                            disableWindowsSecurity,
                            fallbackLoadedUserSid: null))
                    {
                        result = result with { Modified = true };
                    }
                }
            }
        }

        bool localPreferenceDrifted = !result.TamperProtectionActive
            && HasDefenderRealtimePreferenceDrift(hklm, disableWindowsSecurity);

        if ((result.Modified || localPreferenceDrifted)
            && !result.TamperProtectionActive
            && !cancellationToken.IsCancellationRequested)
        {
            TrySyncDefenderRealtimePreferenceBestEffort(
                disableWindowsSecurity,
                telemetryCollector,
                cancellationToken);
        }

        return result;
    }

    internal static bool HasDefenderRealtimePreferenceDrift(
        RegistryKey machineHive,
        bool disableWindowsSecurity)
    {
        ArgumentNullException.ThrowIfNull(machineHive);

        ReadOnlySpan<string> trackedValues =
        [
            "DisableRealtimeMonitoring",
            "DisableBehaviorMonitoring",
            "DisableIOAVProtection",
            "DisableScriptScanning",
        ];

        try
        {
            using RegistryKey? localRtp = machineHive.OpenSubKey(
                GuestBackgroundOptimizationPolicy.DefenderLocalRealTimeSubKey,
                writable: false);
            if (localRtp is null)
            {
                // Fresh default state has no local disable overrides: drifted only if disabling was requested.
                return disableWindowsSecurity;
            }

            int desiredValue = disableWindowsSecurity ? 1 : 0;
            for (int i = 0; i < trackedValues.Length; i++)
            {
                int currentValue = localRtp.GetValue(trackedValues[i]) is int val ? val : 0;
                if (currentValue != desiredValue)
                {
                    return true;
                }
            }

            return false;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
            return false;
        }
    }

    internal static IReadOnlyList<string> DiscoverPresentTargetScheduledTasks(
        RegistryKey machineHive,
        out bool treeReadable,
        bool trimBackgroundServices = true)
    {
        ArgumentNullException.ThrowIfNull(machineHive);

        treeReadable = false;
        List<string> discovered = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        try
        {
            using RegistryKey? treeKey = machineHive.OpenSubKey(
                GuestBackgroundOptimizationPolicy.TaskCacheTreeSubKey,
                writable: false);
            if (treeKey is null)
            {
                return discovered;
            }

            treeReadable = true;

            if (trimBackgroundServices)
            {
                // Prioritize dynamic root updater tasks (MicrosoftEdgeUpdateTask*, OneDrive*) ahead of
                // static Windows tasks so browser/OneDrive auto-updaters are disabled first.
                string[] rootSubKeys = treeKey.GetSubKeyNames();
                for (int i = 0; i < rootSubKeys.Length; i++)
                {
                    string rootName = rootSubKeys[i];
                    if (!GuestBackgroundOptimizationPolicy.IsBlockedRootScheduledTask(rootName)
                        || ContainsUnsafeCommandLineChars(rootName))
                    {
                        continue;
                    }

                    if (HasTaskCacheEntry(treeKey, rootName))
                    {
                        string normalizedTaskPath = "\\" + rootName;
                        if (seen.Add(normalizedTaskPath))
                        {
                            discovered.Add(normalizedTaskPath);
                        }
                    }
                }
            }

            IReadOnlyList<string> exactTasks = trimBackgroundServices
                ? GuestBackgroundOptimizationPolicy.DisabledScheduledTasks
                : GuestBackgroundOptimizationPolicy.CoreSessionScheduledTasks;
            for (int i = 0; i < exactTasks.Count; i++)
            {
                string taskPath = exactTasks[i];
                string relativePath = taskPath.TrimStart('\\');
                if (string.IsNullOrWhiteSpace(relativePath))
                {
                    continue;
                }

                if (HasTaskCacheEntry(treeKey, relativePath) && seen.Add(taskPath))
                {
                    discovered.Add(taskPath);
                }
            }
        }
        catch (UnauthorizedAccessException)
        {
            treeReadable = false;
        }
        catch (SecurityException)
        {
            treeReadable = false;
        }
        catch (IOException)
        {
            treeReadable = false;
        }

        return discovered;
    }

    internal static IReadOnlyList<string> DiscoverEdgeUpdateBinaries(IReadOnlyList<string> searchRoots)
    {
        ArgumentNullException.ThrowIfNull(searchRoots);

        List<string> results = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        IReadOnlyList<string> fileNames = GuestBackgroundOptimizationPolicy.EdgeUpdateBinaryFileNames;

        void ProbeDirectory(string directoryPath)
        {
            for (int i = 0; i < fileNames.Count; i++)
            {
                string candidate = Path.Combine(directoryPath, fileNames[i]);
                if (!ContainsUnsafeCommandLineChars(candidate)
                    && File.Exists(candidate)
                    && seen.Add(candidate))
                {
                    results.Add(candidate);
                }
            }
        }

        for (int i = 0; i < searchRoots.Count; i++)
        {
            string rawRoot = searchRoots[i];
            if (string.IsNullOrWhiteSpace(rawRoot))
            {
                continue;
            }

            string fullRoot;
            try
            {
                fullRoot = Path.GetFullPath(rawRoot.Trim());
            }
            catch (ArgumentException)
            {
                continue;
            }
            catch (NotSupportedException)
            {
                continue;
            }
            catch (PathTooLongException)
            {
                continue;
            }

            if (!Directory.Exists(fullRoot))
            {
                continue;
            }

            ProbeDirectory(fullRoot);

            try
            {
                foreach (string subDir in Directory.EnumerateDirectories(fullRoot))
                {
                    ProbeDirectory(subDir);
                }
            }
            catch (UnauthorizedAccessException)
            {
                // Best-effort EdgeUpdate subfolder discovery.
            }
            catch (IOException)
            {
                // Best-effort EdgeUpdate subfolder discovery.
            }
        }

        return results;
    }

    internal static int ReadBaselineRevision(RegistryKey machineHive, string? serviceName)
    {
        ArgumentNullException.ThrowIfNull(machineHive);

        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return 0;
        }

        try
        {
            string parametersSubKey = $@"{GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix}{serviceName.Trim()}\Parameters";
            using RegistryKey? key = machineHive.OpenSubKey(parametersSubKey, writable: false);
            return key?.GetValue(GuestBackgroundOptimizationPolicy.BaselineRevisionValueName) is int rev
                ? rev
                : 0;
        }
        catch (UnauthorizedAccessException)
        {
            return 0;
        }
        catch (SecurityException)
        {
            return 0;
        }
        catch (IOException)
        {
            return 0;
        }
    }

    internal static void WriteBaselineRevision(RegistryKey machineHive, string? serviceName, int revision)
    {
        ArgumentNullException.ThrowIfNull(machineHive);

        if (string.IsNullOrWhiteSpace(serviceName))
        {
            return;
        }

        string trimmedService = serviceName.Trim();
        try
        {
            // Never create a synthetic service key; only stamp an existing registered service.
            using RegistryKey? serviceKey = machineHive.OpenSubKey(
                GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + trimmedService,
                writable: false);
            if (serviceKey is null)
            {
                return;
            }

            string parametersSubKey = $@"{GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix}{trimmedService}\Parameters";
            _ = EnsureRegistryDwordBestEffort(
                machineHive,
                parametersSubKey,
                GuestBackgroundOptimizationPolicy.BaselineRevisionValueName,
                revision);
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort baseline stamp.
        }
        catch (SecurityException)
        {
            // Best-effort baseline stamp.
        }
        catch (IOException)
        {
            // Best-effort baseline stamp.
        }
    }

    internal static bool EnsureRegistryDwordBestEffort(
        RegistryKey rootHive,
        string subKeyPath,
        string valueName,
        int desiredValue)
    {
        try
        {
            using (RegistryKey? existingKey = rootHive.OpenSubKey(subKeyPath, writable: false))
            {
                if (existingKey is not null
                    && existingKey.GetValue(valueName) is int current
                    && current == desiredValue)
                {
                    return false;
                }
            }

            using RegistryKey? key = rootHive.CreateSubKey(subKeyPath, writable: true);
            if (key is null)
            {
                return false;
            }

            if (key.GetValue(valueName) is int rechecked && rechecked == desiredValue)
            {
                return false;
            }

            key.SetValue(valueName, desiredValue, RegistryValueKind.DWord);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    internal static bool RestoreDisabledServiceToManualBestEffort(
        RegistryKey rootHive,
        string subKeyPath)
    {
        try
        {
            using (RegistryKey? existingKey = rootHive.OpenSubKey(subKeyPath, writable: false))
            {
                if (existingKey is null
                    || existingKey.GetValue("Start") is not int current
                    || current != 4)
                {
                    return false;
                }
            }

            using RegistryKey? writableKey = rootHive.OpenSubKey(subKeyPath, writable: true);
            if (writableKey is null)
            {
                return false;
            }

            writableKey.SetValue("Start", 3, RegistryValueKind.DWord);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    /// <summary>
    /// Ensures Delivery Optimization (<c>DoSvc</c>) is configured for Manual (demand-start)
    /// operation so <c>AppXDeploymentServer</c> (<c>StagePackageAsync(https://...)</c>) and
    /// WinGet MSIX installs/upgrades do not fail with <c>0x80070422</c>.
    /// Returns <see langword="true"/> when SCM still caches <c>DoSvc</c> as Disabled in the
    /// current boot session and a single VM reboot is required for the restored registry setting
    /// to take effect.
    /// </summary>
    internal static bool EnsureDeliveryOptimizationEnabledForAppX()
    {
        if (!OperatingSystem.IsWindows())
        {
            return false;
        }

        const string DoSvcName = "DoSvc";
        try
        {
            using RegistryKey hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            _ = RestoreDisabledServiceToManualBestEffort(
                hklm,
                GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + DoSvcName);
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
        {
        }

        if (!GuestSystemNative.TryQueryServiceStartType(DoSvcName, out uint scmStartType)
            || scmStartType != GuestSystemNative.ServiceDisabled)
        {
            return false;
        }

        // Attempt live SCM update first; on Windows 11 DoSvc is protected against ChangeServiceConfig
        // even for LocalSystem, so re-query SCM and signal a one-time VM reboot if still Disabled.
        TrySetServiceStartTypeInScm(DoSvcName, GuestSystemNative.ServiceDemandStart);
        return GuestSystemNative.TryQueryServiceStartType(DoSvcName, out uint refreshedStartType)
            && refreshedStartType == GuestSystemNative.ServiceDisabled;
    }

    private static void TrySetServiceStartTypeInScm(string serviceName, uint startType)
    {
        using SafeScHandle scManager = GuestSystemNative.OpenSCManagerW(
            machineName: null,
            databaseName: null,
            GuestSystemNative.ScManagerConnect);
        if (scManager.IsInvalid)
        {
            return;
        }

        using SafeScHandle serviceHandle = GuestSystemNative.OpenServiceW(
            scManager,
            serviceName,
            GuestSystemNative.ServiceChangeConfig);
        if (serviceHandle.IsInvalid)
        {
            return;
        }

        _ = GuestSystemNative.ChangeServiceConfigW(
            serviceHandle,
            GuestSystemNative.ServiceNoChange,
            startType,
            GuestSystemNative.ServiceNoChange,
            binaryPathName: null,
            loadOrderGroup: null,
            tagId: nint.Zero,
            dependencies: null,
            serviceStartName: null,
            password: null,
            displayName: null);
    }

    internal static bool UpdateExistingRegistryDwordBestEffort(
        RegistryKey rootHive,
        string subKeyPath,
        string valueName,
        int desiredValue)
    {
        try
        {
            using (RegistryKey? existingKey = rootHive.OpenSubKey(subKeyPath, writable: false))
            {
                if (existingKey is null)
                {
                    return false;
                }

                if (existingKey.GetValue(valueName) is int current && current == desiredValue)
                {
                    return false;
                }
            }

            using RegistryKey? writableKey = rootHive.OpenSubKey(subKeyPath, writable: true);
            if (writableKey is null)
            {
                return false;
            }

            writableKey.SetValue(valueName, desiredValue, RegistryValueKind.DWord);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    internal static bool EnsureRegistryStringBestEffort(
        RegistryKey rootHive,
        string subKeyPath,
        string valueName,
        string desiredValue)
    {
        try
        {
            using (RegistryKey? existingKey = rootHive.OpenSubKey(subKeyPath, writable: false))
            {
                if (existingKey is not null
                    && existingKey.GetValue(valueName) is string current
                    && string.Equals(current, desiredValue, StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            using RegistryKey? key = rootHive.CreateSubKey(subKeyPath, writable: true);
            if (key is null)
            {
                return false;
            }

            if (key.GetValue(valueName) is string rechecked
                && string.Equals(rechecked, desiredValue, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            key.SetValue(valueName, desiredValue, RegistryValueKind.String);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    internal static bool DeleteRegistryValueBestEffort(
        RegistryKey rootHive,
        string subKeyPath,
        string valueName)
    {
        try
        {
            using (RegistryKey? existingKey = rootHive.OpenSubKey(subKeyPath, writable: false))
            {
                if (existingKey is null || existingKey.GetValue(valueName) is null)
                {
                    return false;
                }
            }

            using RegistryKey? writableKey = rootHive.OpenSubKey(subKeyPath, writable: true);
            if (writableKey is null || writableKey.GetValue(valueName) is null)
            {
                return false;
            }

            writableKey.DeleteValue(valueName, throwOnMissingValue: false);
            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static bool RestoreExplorerSmartScreenIfOffBestEffort(RegistryKey machineHive)
    {
        try
        {
            using (RegistryKey? existingKey = machineHive.OpenSubKey(
                GuestBackgroundOptimizationPolicy.ExplorerSubKey,
                writable: false))
            {
                if (existingKey is null
                    || existingKey.GetValue(GuestBackgroundOptimizationPolicy.ExplorerSmartScreenEnabledValueName) is not string current
                    || !string.Equals(
                        current,
                        GuestBackgroundOptimizationPolicy.ExplorerSmartScreenOffValue,
                        StringComparison.OrdinalIgnoreCase))
                {
                    return false;
                }
            }

            return EnsureRegistryStringBestEffort(
                machineHive,
                GuestBackgroundOptimizationPolicy.ExplorerSubKey,
                GuestBackgroundOptimizationPolicy.ExplorerSmartScreenEnabledValueName,
                GuestBackgroundOptimizationPolicy.ExplorerSmartScreenWarnValue);
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    internal static bool RemoveBlockedRunValuesBestEffort(
        RegistryKey rootHive,
        string subKeyPath,
        bool includeBackgroundTrim = true)
    {
        try
        {
            List<string>? toDelete = null;
            using (RegistryKey? readKey = rootHive.OpenSubKey(subKeyPath, writable: false))
            {
                if (readKey is null)
                {
                    return false;
                }

                string[] valueNames = readKey.GetValueNames();
                for (int i = 0; i < valueNames.Length; i++)
                {
                    string valueName = valueNames[i];
                    if (MatchesBlockedRunValue(readKey, valueName, includeBackgroundTrim))
                    {
                        toDelete ??= [];
                        toDelete.Add(valueName);
                    }
                }
            }

            if (toDelete is null || toDelete.Count == 0)
            {
                return false;
            }

            using RegistryKey? writeKey = rootHive.OpenSubKey(subKeyPath, writable: true);
            if (writeKey is null)
            {
                return false;
            }

            bool deletedAny = false;
            for (int i = 0; i < toDelete.Count; i++)
            {
                writeKey.DeleteValue(toDelete[i], throwOnMissingValue: false);
                deletedAny = true;
            }

            return deletedAny;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static bool MatchesBlockedRunValue(
        RegistryKey key,
        string valueName,
        bool includeBackgroundTrim)
    {
        if (GuestBackgroundOptimizationPolicy.IsBlockedRunEntry(valueName, valueData: null, includeBackgroundTrim))
        {
            return true;
        }

        object? rawValue = key.GetValue(
            valueName,
            defaultValue: null,
            RegistryValueOptions.DoNotExpandEnvironmentNames);

        if (rawValue is string stringValue)
        {
            return GuestBackgroundOptimizationPolicy.IsBlockedRunEntry(valueName: null, stringValue, includeBackgroundTrim);
        }

        if (rawValue is string[] multiStringValue)
        {
            for (int i = 0; i < multiStringValue.Length; i++)
            {
                if (GuestBackgroundOptimizationPolicy.IsBlockedRunEntry(valueName: null, multiStringValue[i], includeBackgroundTrim))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HasTaskCacheEntry(RegistryKey treeKey, string relativePath)
    {
        try
        {
            using RegistryKey? taskKey = treeKey.OpenSubKey(relativePath, writable: false);
            return taskKey?.GetValue("Id") is string id && !string.IsNullOrWhiteSpace(id);
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static bool TryApplyLoadedUserHiveHardening(
        RegistryKey hku,
        string? userSid,
        bool trimBackgroundServices)
    {
        if (string.IsNullOrWhiteSpace(userSid))
        {
            return false;
        }

        try
        {
            using RegistryKey? loadedUserHive = hku.OpenSubKey(userSid, writable: true);
            if (loadedUserHive is null)
            {
                return false;
            }

            if (ApplyUserHiveHardening(loadedUserHive, trimBackgroundServices, out bool railSnapOverlaysModified)
                && railSnapOverlaysModified)
            {
                loadedUserHive.Flush();
                RestartInteractiveShellAppRuntimeBestEffort();
            }

            return true;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static void RestartInteractiveShellAppRuntimeBestEffort()
    {
        // ShellAppRuntime.exe caches Explorer\Advanced Snap flags on process startup and ignores
        // live registry writes or WM_SETTINGCHANGE broadcasts. On one-time upgrades of an already
        // logged-in session (such as resumed hibernated .vmrs sandboxes), terminating the interactive
        // ShellAppRuntime.exe lets Windows respawn it cleanly with EnableSnapBar=0 without closing
        // any user application windows.
        Process[] processes;
        try
        {
            processes = Process.GetProcessesByName(ShellAppRuntimeProcessName);
        }
        catch (InvalidOperationException)
        {
            return;
        }
        catch (Win32Exception)
        {
            return;
        }

        for (int i = 0; i < processes.Length; i++)
        {
            using Process process = processes[i];
            try
            {
                if (process.SessionId > 0)
                {
                    process.Kill(entireProcessTree: false);
                }
            }
            catch (Win32Exception)
            {
                // Best-effort shell runtime refresh.
            }
            catch (InvalidOperationException)
            {
                // Process already exited.
            }
            catch (NotSupportedException)
            {
                // Best-effort shell runtime refresh.
            }
        }
    }

    private static void MigrateOfflineUserHivesBestEffort(
        RegistryKey hklm,
        RegistryKey hku,
        string? guestUserSid,
        string? guestProfileRoot,
        bool guestHiveAlreadyLoaded,
        bool trimBackgroundServices)
    {
        bool backupEnabled = GuestTokenHelpers.TryEnablePrivilege(SeBackupPrivilegeName);
        bool restoreEnabled = GuestTokenHelpers.TryEnablePrivilege(SeRestorePrivilegeName);
        if (!backupEnabled || !restoreEnabled)
        {
            return;
        }

        string? defaultProfileRoot = ResolveDefaultProfilePath(hklm);
        if (!string.IsNullOrWhiteSpace(defaultProfileRoot))
        {
            HardenOfflineNtUserDatBestEffort(
                hku,
                Path.Combine(defaultProfileRoot, "NTUSER.DAT"),
                trimBackgroundServices);
        }

        if (!guestHiveAlreadyLoaded && !string.IsNullOrWhiteSpace(guestProfileRoot))
        {
            HardenOfflineNtUserDatBestEffort(
                hku,
                Path.Combine(guestProfileRoot, "NTUSER.DAT"),
                trimBackgroundServices,
                fallbackLoadedUserSid: guestUserSid);
        }
    }

    private static void HardenOfflineNtUserDatBestEffort(
        RegistryKey hku,
        string ntUserDatPath,
        bool trimBackgroundServices,
        string? fallbackLoadedUserSid = null)
    {
        if (string.IsNullOrWhiteSpace(ntUserDatPath) || !File.Exists(ntUserDatPath))
        {
            return;
        }

        lock (s_offlineHiveLock)
        {
            string tempHiveName = $"UserCfg_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6))}";
            int loadStatus = GuestSystemNative.RegLoadKeyW(GuestSystemNative.s_hkeyUsers, tempHiveName, ntUserDatPath);
            if (loadStatus != 0)
            {
                if (loadStatus == GuestSystemNative.ErrorSharingViolation
                    && !string.IsNullOrWhiteSpace(fallbackLoadedUserSid))
                {
                    // Profile hive was loaded concurrently by an interactive logon; apply directly in-place.
                    _ = TryApplyLoadedUserHiveHardening(hku, fallbackLoadedUserSid, trimBackgroundServices);
                }

                return;
            }

            try
            {
                using RegistryKey? loadedHive = hku.OpenSubKey(tempHiveName, writable: true);
                if (loadedHive is not null && ApplyUserHiveHardening(loadedHive, trimBackgroundServices))
                {
                    loadedHive.Flush();
                }
            }
            catch (UnauthorizedAccessException)
            {
                // Best-effort offline user hive hardening.
            }
            catch (SecurityException)
            {
                // Best-effort offline user hive hardening.
            }
            catch (IOException)
            {
                // Best-effort offline user hive hardening.
            }
            finally
            {
                _ = GuestSystemNative.RegUnLoadKeyW(GuestSystemNative.s_hkeyUsers, tempHiveName);
            }
        }
    }

    private static bool ApplyWindowsSecurityToOfflineUserHiveBestEffort(
        RegistryKey hku,
        string ntUserDatPath,
        bool disableWindowsSecurity,
        string? fallbackLoadedUserSid)
    {
        if (string.IsNullOrWhiteSpace(ntUserDatPath) || !File.Exists(ntUserDatPath))
        {
            return false;
        }

        lock (s_offlineHiveLock)
        {
            string tempHiveName = $"UserSec_{Convert.ToHexStringLower(RandomNumberGenerator.GetBytes(6))}";
            int loadStatus = GuestSystemNative.RegLoadKeyW(GuestSystemNative.s_hkeyUsers, tempHiveName, ntUserDatPath);
            if (loadStatus != 0)
            {
                if (loadStatus == GuestSystemNative.ErrorSharingViolation
                    && !string.IsNullOrWhiteSpace(fallbackLoadedUserSid))
                {
                    try
                    {
                        using RegistryKey? loadedUserHive = hku.OpenSubKey(fallbackLoadedUserSid, writable: true);
                        return loadedUserHive is not null
                            && ApplyWindowsSecurityUserHivePolicy(loadedUserHive, disableWindowsSecurity);
                    }
                    catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
                    {
                        return false;
                    }
                }

                return false;
            }

            try
            {
                using RegistryKey? loadedHive = hku.OpenSubKey(tempHiveName, writable: true);
                if (loadedHive is not null && ApplyWindowsSecurityUserHivePolicy(loadedHive, disableWindowsSecurity))
                {
                    loadedHive.Flush();
                    return true;
                }

                return false;
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or SecurityException or IOException)
            {
                return false;
            }
            finally
            {
                _ = GuestSystemNative.RegUnLoadKeyW(GuestSystemNative.s_hkeyUsers, tempHiveName);
            }
        }
    }

    private static void TrySyncDefenderRealtimePreferenceBestEffort(
        bool disableWindowsSecurity,
        KernelTelemetryCollector? telemetryCollector,
        CancellationToken cancellationToken)
    {
        string powershellPath = Path.Combine(
            Environment.SystemDirectory,
            "WindowsPowerShell",
            "v1.0",
            "powershell.exe");
        if (!File.Exists(powershellPath))
        {
            return;
        }

        string psBool = disableWindowsSecurity ? "$true" : "$false";
        string command =
            $"Set-MpPreference -DisableRealtimeMonitoring {psBool} -DisableBehaviorMonitoring {psBool} -DisableIOAVProtection {psBool} -DisableScriptScanning {psBool}";
        string commandLine =
            $"\"{powershellPath}\" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command \"{command}\"";

        _ = TryRunHiddenSystemTool(
            powershellPath,
            commandLine,
            telemetryCollector,
            cancellationToken,
            out _,
            timeoutMs: DefenderPreferenceTimeoutMs);
    }

    private static string? ResolveDefaultProfilePath(RegistryKey hklm)
    {
        try
        {
            using RegistryKey? profileList = hklm.OpenSubKey(ProfileListSubKey, writable: false);
            if (profileList?.GetValue("Default") is string rawDefault
                && !string.IsNullOrWhiteSpace(rawDefault))
            {
                return Environment.ExpandEnvironmentVariables(rawDefault.Trim());
            }
        }
        catch (UnauthorizedAccessException)
        {
            // Fall back to system drive default profile path.
        }
        catch (SecurityException)
        {
            // Fall back to system drive default profile path.
        }
        catch (IOException)
        {
            // Fall back to system drive default profile path.
        }

        string? systemDrive = Path.GetPathRoot(Environment.SystemDirectory);
        return string.IsNullOrWhiteSpace(systemDrive)
            ? null
            : Path.Combine(systemDrive, "Users", "Default");
    }

    private static string? ResolveProfilePath(RegistryKey hklm, string? userSid)
    {
        if (string.IsNullOrWhiteSpace(userSid))
        {
            return null;
        }

        try
        {
            using RegistryKey? profileKey = hklm.OpenSubKey(
                $@"{ProfileListSubKey}\{userSid}",
                writable: false);
            if (profileKey?.GetValue("ProfileImagePath") is string rawPath
                && !string.IsNullOrWhiteSpace(rawPath))
            {
                return Environment.ExpandEnvironmentVariables(rawPath.Trim());
            }
        }
        catch (UnauthorizedAccessException)
        {
            return null;
        }
        catch (SecurityException)
        {
            return null;
        }
        catch (IOException)
        {
            return null;
        }

        return null;
    }

    private static void StopAndDisableStandardServicesBestEffort()
    {
        using SafeScHandle scManager = GuestSystemNative.OpenSCManagerW(
            machineName: null,
            databaseName: null,
            GuestSystemNative.ScManagerConnect);
        if (scManager.IsInvalid)
        {
            return;
        }

        IReadOnlyList<string> services = GuestBackgroundOptimizationPolicy.DisabledStandardServices;
        for (int i = 0; i < services.Count; i++)
        {
            string serviceName = services[i];
            using SafeScHandle serviceHandle = GuestSystemNative.OpenServiceW(
                scManager,
                serviceName,
                GuestSystemNative.ServiceChangeConfig
                    | GuestSystemNative.ServiceQueryStatus
                    | GuestSystemNative.ServiceStop);

            if (serviceHandle.IsInvalid)
            {
                continue;
            }

            _ = GuestSystemNative.ChangeServiceConfigW(
                serviceHandle,
                GuestSystemNative.ServiceNoChange,
                GuestSystemNative.ServiceDisabled,
                GuestSystemNative.ServiceNoChange,
                binaryPathName: null,
                loadOrderGroup: null,
                tagId: nint.Zero,
                dependencies: null,
                serviceStartName: null,
                password: null,
                displayName: null);

            if (GuestSystemNative.QueryServiceStatus(serviceHandle, out GuestSystemNative.ServiceStatus status)
                && status.CurrentState is GuestSystemNative.ServiceRunning or GuestSystemNative.ServiceStartPending)
            {
                _ = GuestSystemNative.ControlService(
                    serviceHandle,
                    GuestSystemNative.ServiceControlStop,
                    out _);
            }
        }
    }

    private static bool IsServiceRunning(string serviceName)
    {
        using SafeScHandle scManager = GuestSystemNative.OpenSCManagerW(
            machineName: null,
            databaseName: null,
            GuestSystemNative.ScManagerConnect);
        if (scManager.IsInvalid)
        {
            return false;
        }

        using SafeScHandle serviceHandle = GuestSystemNative.OpenServiceW(
            scManager,
            serviceName,
            GuestSystemNative.ServiceQueryStatus);
        if (serviceHandle.IsInvalid)
        {
            return false;
        }

        return GuestSystemNative.QueryServiceStatus(serviceHandle, out GuestSystemNative.ServiceStatus status)
            && status.CurrentState == GuestSystemNative.ServiceRunning;
    }

    private static bool IsServiceMissingOrDisabled(RegistryKey hklm, string serviceName)
    {
        try
        {
            using RegistryKey? serviceKey = hklm.OpenSubKey(
                GuestBackgroundOptimizationPolicy.ServicesSubKeyPrefix + serviceName,
                writable: false);
            if (serviceKey is null)
            {
                return true;
            }

            return serviceKey.GetValue("Start") is int startType && startType == 4;
        }
        catch (UnauthorizedAccessException)
        {
            return false;
        }
        catch (SecurityException)
        {
            return false;
        }
        catch (IOException)
        {
            return false;
        }
    }

    private static bool DisablePresentScheduledTasksBestEffort(
        RegistryKey hklm,
        KernelTelemetryCollector? telemetryCollector,
        bool trimBackgroundServices,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return false;
        }

        if (!IsServiceRunning(ScheduleServiceName))
        {
            return IsServiceMissingOrDisabled(hklm, ScheduleServiceName);
        }

        string schtasksPath = Path.Combine(Environment.SystemDirectory, "schtasks.exe");
        if (!File.Exists(schtasksPath))
        {
            return true;
        }

        IReadOnlyList<string> presentTasks = DiscoverPresentTargetScheduledTasks(
            hklm,
            out bool treeReadable,
            trimBackgroundServices);
        if (!treeReadable)
        {
            return false;
        }

        if (presentTasks.Count == 0)
        {
            return true;
        }

        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = MaxScheduledTaskWorkers,
            CancellationToken = cancellationToken,
        };

        try
        {
            Parallel.ForEach(
                presentTasks,
                parallelOptions,
                taskPath =>
                {
                    if (cancellationToken.IsCancellationRequested || ContainsUnsafeCommandLineChars(taskPath))
                    {
                        return;
                    }

                    _ = TryRunHiddenSystemTool(
                        schtasksPath,
                        $"\"{schtasksPath}\" /Change /TN \"{taskPath}\" /DISABLE",
                        telemetryCollector,
                        cancellationToken,
                        out _);
                });
        }
        catch (OperationCanceledException)
        {
            return false;
        }

        return !cancellationToken.IsCancellationRequested;
    }

    private static bool ApplyEdgeUpdateFirewallRulesBestEffort(
        RegistryKey hklm,
        string? guestProfileRoot,
        KernelTelemetryCollector? telemetryCollector,
        CancellationToken cancellationToken)
    {
        if (cancellationToken.IsCancellationRequested)
        {
            return false;
        }

        if (!IsServiceRunning(FirewallServiceName))
        {
            return IsServiceMissingOrDisabled(hklm, FirewallServiceName);
        }

        string netshPath = Path.Combine(Environment.SystemDirectory, "netsh.exe");
        if (!File.Exists(netshPath))
        {
            return true;
        }

        List<string> searchRoots = [];
        string programFilesX86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
        if (!string.IsNullOrWhiteSpace(programFilesX86))
        {
            searchRoots.Add(Path.Combine(programFilesX86, "Microsoft", "EdgeUpdate"));
        }

        if (!string.IsNullOrWhiteSpace(guestProfileRoot))
        {
            searchRoots.Add(Path.Combine(guestProfileRoot, "AppData", "Local", "Microsoft", "EdgeUpdate"));
        }

        IReadOnlyList<string> binaries = DiscoverEdgeUpdateBinaries(searchRoots);
        if (binaries.Count == 0)
        {
            return true;
        }

        string ruleName = GuestBackgroundOptimizationPolicy.EdgeUpdateFirewallRuleNamePrefix;
        _ = TryRunHiddenSystemTool(
            netshPath,
            $"\"{netshPath}\" advfirewall firewall delete rule name=\"{ruleName}\"",
            telemetryCollector,
            cancellationToken,
            out _);

        if (cancellationToken.IsCancellationRequested)
        {
            return false;
        }

        bool allAdded = true;
        for (int i = 0; i < binaries.Count; i++)
        {
            if (cancellationToken.IsCancellationRequested)
            {
                return false;
            }

            string binaryPath = binaries[i];
            bool ok = TryRunHiddenSystemTool(
                netshPath,
                $"\"{netshPath}\" advfirewall firewall add rule name=\"{ruleName}\" dir=out action=block program=\"{binaryPath}\" enable=yes",
                telemetryCollector,
                cancellationToken,
                out uint exitCode);
            if (!ok || exitCode != 0)
            {
                allAdded = false;
            }
        }

        return allAdded && !cancellationToken.IsCancellationRequested;
    }

    private static unsafe bool TryRunHiddenSystemTool(
        string executablePath,
        string commandLine,
        KernelTelemetryCollector? telemetryCollector,
        CancellationToken cancellationToken,
        out uint exitCode,
        uint timeoutMs = HelperProcessTimeoutMs)
    {
        exitCode = uint.MaxValue;
        if (cancellationToken.IsCancellationRequested)
        {
            return false;
        }

        char[] commandLineBuffer = new char[commandLine.Length + 1];
        commandLine.CopyTo(commandLineBuffer);

        GuestSystemNative.StartupInfoW startupInfo = default;
        startupInfo.Cb = (uint)sizeof(GuestSystemNative.StartupInfoW);
        startupInfo.Flags = GuestSystemNative.StartfUseShowWindow;
        startupInfo.ShowWindow = GuestSystemNative.SwHide;

        fixed (char* commandLinePtr = commandLineBuffer)
        {
            if (!GuestSystemNative.CreateProcessW(
                    applicationName: executablePath,
                    commandLine: commandLinePtr,
                    processAttributes: nint.Zero,
                    threadAttributes: nint.Zero,
                    inheritHandles: false,
                    creationFlags: GuestSystemNative.CreateNoWindow | GuestSystemNative.CreateSuspended,
                    environment: nint.Zero,
                    currentDirectory: Environment.SystemDirectory,
                    ref startupInfo,
                    out GuestSystemNative.ProcessInformation processInfo))
            {
                return false;
            }

            int childPid = unchecked((int)processInfo.ProcessId);
            using var processHandle = new SafeKernelHandle(processInfo.ProcessHandle, ownsHandle: true);
            using var threadHandle = new SafeKernelHandle(processInfo.ThreadHandle, ownsHandle: true);

            // Register excluded infra PID BEFORE resuming the initial thread so PowerShell 4104,
            // ProcessStart, and Bulk ETW callbacks never observe or speculatively track this helper.
            telemetryCollector?.AddExcludedInfraPid(childPid);

            try
            {
                if (GuestSystemNative.ResumeThread(threadHandle) == uint.MaxValue)
                {
                    _ = GuestSystemNative.TerminateProcess(processHandle, 1u);
                    return false;
                }

                long startTimestamp = Stopwatch.GetTimestamp();
                while (true)
                {
                    uint waitResult = GuestSystemNative.WaitForSingleObject(processHandle, HelperProcessWaitSliceMs);
                    if (waitResult == GuestSystemNative.WaitObject0)
                    {
                        return GuestSystemNative.GetExitCodeProcess(processHandle, out exitCode);
                    }

                    if (waitResult != GuestSystemNative.WaitTimeout
                        || cancellationToken.IsCancellationRequested
                        || Stopwatch.GetElapsedTime(startTimestamp).TotalMilliseconds >= timeoutMs)
                    {
                        _ = GuestSystemNative.TerminateProcess(processHandle, 1u);
                        return false;
                    }
                }
            }
            finally
            {
                telemetryCollector?.RemoveExcludedInfraPid(childPid);
            }
        }
    }

    private static bool ContainsUnsafeCommandLineChars(string text)
    {
        for (int i = 0; i < text.Length; i++)
        {
            char c = text[i];
            if (c is '"' or '\r' or '\n' or '\0')
            {
                return true;
            }
        }

        return false;
    }
}
