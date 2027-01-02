using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// One step in the checklist of an installation, in the software window and in the Add App wizard.
/// </summary>
public sealed partial class InstallStepItem : ObservableObject
{
    public InstallStepItem(string labelKey)
    {
        LabelKey = labelKey;
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(Label))]
    public partial string LabelKey { get; set; }

    public string Label => Loc.GetApp(LabelKey);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPending))]
    public partial bool IsCompleted { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsPending))]
    public partial bool IsActive { get; set; }

    public bool IsPending => !IsCompleted && !IsActive;

    public void RefreshLocalizedText() => OnPropertyChanged(nameof(Label));

    /// <summary>
    /// Returns the label of the last step of a software job, which depends on whether the template gets locked.
    /// </summary>
    public static string GetFinalizeLabelKey(TemplateSoftwareJobState? job) =>
        job is { AutoSeal: false } ? "SoftwareStore.StepScanOnly" : "Apps.WizardProgressStepFinalize";

    /// <summary>
    /// Marks the step at <paramref name="activeIndex"/> as running and every step before it as done.
    /// </summary>
    public static void SetActive(IReadOnlyList<InstallStepItem> steps, int activeIndex)
    {
        for (int i = 0; i < steps.Count; i++)
        {
            steps[i].IsCompleted = i < activeIndex;
            steps[i].IsActive = i == activeIndex;
        }
    }
}
