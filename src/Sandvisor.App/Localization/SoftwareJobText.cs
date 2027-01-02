using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Localization;

/// <summary>
/// The one source of what the app says about a software job, so every page, window and notification names the same stage.
/// Free of Avalonia because the tray host shows the same results.
/// </summary>
internal static class SoftwareJobText
{
    /// <summary>
    /// Returns what the job is doing right now.
    /// </summary>
    public static string GetStage(TemplateSoftwareJobState job)
    {
        return job.Phase switch
        {
            TemplateSoftwareJobPhase.RunningQueue => GetQueueStage(job),
            TemplateSoftwareJobPhase.StoppingQueue => AppStrings.Get("SoftwareStore.StageStopping"),
            TemplateSoftwareJobPhase.RebootingGuest => AppStrings.Get("SoftwareStore.StageRestarting"),
            TemplateSoftwareJobPhase.ScanningInventory => AppStrings.Get("SoftwareStore.StageScanning"),
            TemplateSoftwareJobPhase.FinalizingTemplate => AppStrings.Get("SoftwareStore.StageLocking"),
            _ => AppStrings.Get("SoftwareStore.StagePreparing"),
        };
    }

    /// <summary>
    /// Returns when the template can be used again. Empty while the user keeps it unlocked, because the steps say that.
    /// </summary>
    public static string GetStageDetail(TemplateSoftwareJobState job)
    {
        return job.Phase == TemplateSoftwareJobPhase.FinalizingTemplate
            ? AppStrings.Get("SoftwareStore.StageLockingDetail")
            : job.AutoSeal
                ? AppStrings.Get("SoftwareStore.AutoSealLabel")
                : string.Empty;
    }

    public static string GetResultTitle(TemplateSoftwareJobState job)
    {
        int installed = job.Items.Count(static item => item.IsInstalled);
        int failed = job.Items.Count(static item => item.Status == TemplateSoftwareJobItemStatus.Failed);
        if (job.Phase == TemplateSoftwareJobPhase.Canceled)
        {
            return Pick(job, "SoftwareStore.ResultInstallCanceledTitle", "SoftwareStore.ResultUpdateCanceledTitle");
        }

        if (job.Phase == TemplateSoftwareJobPhase.Failed || (failed > 0 && installed == 0))
        {
            return Pick(job, "SoftwareStore.ResultInstallFailedTitle", "SoftwareStore.ResultUpdateFailedTitle");
        }

        if (job.Items.Count == 0)
        {
            // Another user's job comes without its apps, and the user can remove all apps before the first one starts.
            return AppStrings.Get("SoftwareStore.ResultEndedTitle");
        }

        return failed > 0
            ? AppStrings.Format(
                job.IsUpdateOnly ? "SoftwareStore.ResultUpdatePartialFormat" : "SoftwareStore.ResultInstallPartialFormat",
                installed,
                failed)
            : Pick(job, "SoftwareStore.ResultInstalledTitle", "SoftwareStore.ResultUpdatedTitle");
    }

    /// <summary>
    /// Returns whether the template can be used now, after the error of the job if it has one.
    /// </summary>
    public static string GetResultDetail(TemplateSoftwareJobState job)
    {
        int installed = job.Items.Count(static item => item.IsInstalled);
        string availability = !job.AutoSealed
            ? AppStrings.Get("SoftwareStore.ResultNotLocked")
            : job.Phase == TemplateSoftwareJobPhase.Completed && !job.IsUpdateOnly && installed > 0
                ? AppStrings.Format("SoftwareStore.ResultReadyFormat", installed)
                : AppStrings.Get("SoftwareStore.ResultLocked");
        return string.IsNullOrWhiteSpace(job.ErrorMessage) ? availability : $"{job.ErrorMessage}\n{availability}";
    }

    /// <summary>
    /// Returns whether the user has to hear about the end of the job. Whoever stopped it knows, unless something went wrong
    /// after that, such as locking the template.
    /// </summary>
    public static bool IsWorthANotification(TemplateSoftwareJobState job) =>
        job.Phase != TemplateSoftwareJobPhase.Canceled || !string.IsNullOrWhiteSpace(job.ErrorMessage);

    /// <summary>
    /// Returns the text of a notification, which has no list of apps and so has to name the failed ones.
    /// </summary>
    public static string GetNotificationBody(TemplateSoftwareJobState job)
    {
        string body = AppStrings.Format("SoftwareStore.ToastBodyFormat", job.TemplateName, GetResultDetail(job));
        string[] failedApps =
        [
            .. job.Items
                .Where(static item => item.Status == TemplateSoftwareJobItemStatus.Failed)
                .Select(static item => item.DisplayName),
        ];
        return failedApps.Length == 0
            ? body
            : $"{SandvisorLocalizer.Format("Activity.SoftwareJobFailedAppsDetail", string.Join(", ", failedApps))}\n{body}";
    }

    /// <summary>
    /// Returns the position in the steps prepare, install, and scan and lock.
    /// </summary>
    public static int GetStepIndex(TemplateSoftwareJobState job)
    {
        return job.Phase switch
        {
            TemplateSoftwareJobPhase.Idle or TemplateSoftwareJobPhase.PreparingVm or TemplateSoftwareJobPhase.PreparingWinGet => 0,
            TemplateSoftwareJobPhase.RunningQueue or TemplateSoftwareJobPhase.StoppingQueue => 1,
            TemplateSoftwareJobPhase.RebootingGuest when !job.WinGetReady => 0,
            TemplateSoftwareJobPhase.RebootingGuest when job.Items.Any(static item => item.IsPending) => 1,
            _ => 2,
        };
    }

    private static string GetQueueStage(TemplateSoftwareJobState job)
    {
        // Another user's job comes without its apps.
        if (job.Items.Count == 0)
        {
            return AppStrings.Get("SoftwareStore.StageInstalling");
        }

        int position = Math.Min(job.Items.Count(static item => !item.IsPending) + 1, job.Items.Count);
        return AppStrings.Format(
            job.IsUpdateOnly ? "SoftwareStore.StageUpdatingFormat" : "SoftwareStore.StageInstallingFormat",
            position,
            job.Items.Count);
    }

    private static string Pick(TemplateSoftwareJobState job, string installKey, string updateKey) =>
        AppStrings.Get(job.IsUpdateOnly ? updateKey : installKey);
}
