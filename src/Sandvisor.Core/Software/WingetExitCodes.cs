using Sandvisor.Core.Models;

namespace Sandvisor.Core.Software;

/// <summary>
/// Canonical WinGet CLI / Windows Installer exit code classification and user-facing localization keys.
/// </summary>
public static class WingetExitCodes
{
    public const int Success = 0;
    public const int RebootRequired = 3010;
    public const int RebootInitiated = 1641;
    public const int InstallAlreadyRunning = 1618;

    public const int ShellExecInstallFailed = unchecked((int)0x8A150006);
    public const int DownloadFailed = unchecked((int)0x8A150008);
    public const int SourceDataMissing = unchecked((int)0x8A15000F);
    public const int InstallerHashMismatch = unchecked((int)0x8A150011);
    public const int NoApplicationsFound = unchecked((int)0x8A150014);
    public const int UpdateNotApplicable = unchecked((int)0x8A15002B);
    public const int UpgradeVersionNotNewer = unchecked((int)0x8A15004F);
    public const int PackageAlreadyInstalled = unchecked((int)0x8A150061);
    public const int ServiceDisabled = unchecked((int)0x80070422);

    public static bool IsRebootCode(int exitCode)
    {
        return exitCode is RebootRequired or RebootInitiated;
    }

    public static bool IsSuccessForOperation(int exitCode, TemplateSoftwareOperationKind kind, out bool alreadyUpToDate, out bool requiresReboot)
    {
        alreadyUpToDate = false;
        requiresReboot = false;

        if (exitCode == Success)
        {
            return true;
        }

        if (IsRebootCode(exitCode))
        {
            requiresReboot = true;
            return true;
        }

        if (kind == TemplateSoftwareOperationKind.Upgrade
            && exitCode is UpdateNotApplicable or UpgradeVersionNotNewer or PackageAlreadyInstalled)
        {
            alreadyUpToDate = true;
            return true;
        }

        if (kind == TemplateSoftwareOperationKind.Install
            && exitCode is PackageAlreadyInstalled or UpdateNotApplicable or UpgradeVersionNotNewer)
        {
            alreadyUpToDate = true;
            return true;
        }

        if (kind == TemplateSoftwareOperationKind.Uninstall
            && exitCode == NoApplicationsFound)
        {
            alreadyUpToDate = true;
            return true;
        }

        return false;
    }

    public static string MapErrorLocalizationKey(int exitCode, bool timedOut = false)
    {
        if (timedOut)
        {
            return "SoftwareErr.TimeoutOrInteractive";
        }

        return exitCode switch
        {
            DownloadFailed => "SoftwareErr.DownloadFailed",
            InstallerHashMismatch => "SoftwareErr.HashMismatch",
            NoApplicationsFound => "SoftwareErr.PackageNotFound",
            ShellExecInstallFailed => "SoftwareErr.InstallerRequiresDesktop",
            InstallAlreadyRunning => "SoftwareErr.InstallerBusy",
            SourceDataMissing => "SoftwareErr.SourceUnavailable",
            ServiceDisabled => "SoftwareErr.ServiceDisabled",
            _ => "SoftwareErr.InstallFailedGeneric",
        };
    }
}
