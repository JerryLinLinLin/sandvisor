using System.Globalization;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.Setup.Engine;

internal static class PrerequisiteChecker
{
    public const int ExitCodeUnsupportedArchitecture = 3;
    public const int ExitCodeLowInstallDiskSpace = 6;

    public static HostPrerequisiteReport Evaluate(
        string? installDirectory = null,
        IHostPrerequisiteProbe? probe = null)
    {
        string targetDir = string.IsNullOrWhiteSpace(installDirectory)
            ? InstallerEngine.DefaultInstallDirectory
            : installDirectory;

        HostPrerequisiteReport report = HostPrerequisiteEvaluator.Evaluate(
            dataRootPath: SandvisorConstants.DefaultDataRoot,
            installDirectory: targetDir,
            includeInstallDriveCheck: true,
            probe: probe);

        for (int i = 0; i < report.Items.Count; i++)
        {
            HostPrerequisiteItem item = report.Items[i];
            if (item.Status == PrerequisiteStatus.Passed)
            {
                continue;
            }

            if (item.Severity == PrerequisiteSeverity.InstallBlocker)
            {
                SetupDiagnosticLog.Error(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Prerequisite blocker [{item.Id}/{item.Reason}]: {item.Title} - {item.Detail}"));
            }
            else
            {
                SetupDiagnosticLog.Warning(string.Create(
                    CultureInfo.InvariantCulture,
                    $"Prerequisite notice [{item.Severity}/{item.Id}/{item.Reason}]: {item.Title} - {item.Detail}"));
            }
        }

        return report;
    }

    public static IReadOnlyList<HostPrerequisiteItem> GetRequiredChecks(HostPrerequisiteReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        var required = new List<HostPrerequisiteItem>(report.Items.Count);
        for (int i = 0; i < report.Items.Count; i++)
        {
            HostPrerequisiteItem item = report.Items[i];
            if (item.Severity is PrerequisiteSeverity.InstallBlocker or PrerequisiteSeverity.RuntimeRequired)
            {
                required.Add(item);
            }
        }

        return required;
    }

    public static IReadOnlyList<HostPrerequisiteItem> GetRecommendedChecks(HostPrerequisiteReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        var recommended = new List<HostPrerequisiteItem>(report.Items.Count);
        for (int i = 0; i < report.Items.Count; i++)
        {
            HostPrerequisiteItem item = report.Items[i];
            if (item.Severity == PrerequisiteSeverity.Recommended)
            {
                recommended.Add(item);
            }
        }

        return recommended;
    }

    public static int ResolveSilentBlockerExitCode(HostPrerequisiteReport report)
    {
        ArgumentNullException.ThrowIfNull(report);

        if (report.CanInstallSilent)
        {
            return 0;
        }

        bool hasDiskSpaceBlocker = false;
        for (int i = 0; i < report.Items.Count; i++)
        {
            HostPrerequisiteItem item = report.Items[i];
            if (item.Severity != PrerequisiteSeverity.InstallBlocker || item.Status == PrerequisiteStatus.Passed)
            {
                continue;
            }

            if (item.Reason is PrerequisiteReason.WindowsUnsupportedArchitecture
                or PrerequisiteReason.VirtualizationUnsupportedArchitecture)
            {
                return ExitCodeUnsupportedArchitecture;
            }

            if (item.Reason is PrerequisiteReason.InstallDriveLowSpace
                or PrerequisiteReason.InstallDriveUnavailable)
            {
                hasDiskSpaceBlocker = true;
            }
        }

        return hasDiskSpaceBlocker ? ExitCodeLowInstallDiskSpace : ExitCodeUnsupportedArchitecture;
    }

    public static string FormatBytes(ulong bytes) => HostPrerequisiteEvaluator.FormatBytes(bytes);
}
