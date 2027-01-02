using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// The result of a finished software job, app by app. The software window and the Add App wizard show the same one.
/// </summary>
public sealed partial class SoftwareJobResultViewModel : ObservableObject
{
    private readonly Func<IReadOnlyList<TemplateSoftwareOperationRequest>, Task> _retryAsync;
    private readonly Action<SoftwareQueueItemViewModel> _bindIcon;
    private string? _shownOperationId;

    /// <param name="retryAsync">Installs the given failed apps again.</param>
    /// <param name="bindIcon">Gives an app in the list its icon.</param>
    public SoftwareJobResultViewModel(
        Func<IReadOnlyList<TemplateSoftwareOperationRequest>, Task> retryAsync,
        Action<SoftwareQueueItemViewModel> bindIcon)
    {
        _retryAsync = retryAsync;
        _bindIcon = bindIcon;
    }

    public ObservableCollection<SoftwareQueueItemViewModel> Items { get; } = [];

    /// <summary>
    /// Gets the shown job, or null while there is no result to show.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasResult))]
    [NotifyPropertyChangedFor(nameof(Title))]
    [NotifyPropertyChangedFor(nameof(Detail))]
    [NotifyPropertyChangedFor(nameof(IsSuccess))]
    [NotifyPropertyChangedFor(nameof(ShowRetryAll))]
    [NotifyPropertyChangedFor(nameof(RetryAllText))]
    public partial TemplateSoftwareJobState? Job { get; private set; }

    /// <summary>
    /// Gets or sets whether failed apps can be installed again from here.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRetryAll))]
    public partial bool IsRetryAllowed { get; set; } = true;

    /// <summary>
    /// Gets or sets the job that installs failed apps of this result again. Its result is added to this one.
    /// </summary>
    public string? RetryOperationId { get; set; }

    public bool HasResult => Job is not null;

    public string Title => Job is { } job ? SoftwareJobText.GetResultTitle(job) : string.Empty;

    public string Detail => Job is { } job ? SoftwareJobText.GetResultDetail(job) : string.Empty;

    public bool IsSuccess => Job?.Phase == TemplateSoftwareJobPhase.Completed;

    public bool ShowRetryAll => IsRetryAllowed && Items.Count(static item => item.IsFailed) > 1;

    public string RetryAllText => Loc.FormatApp("SoftwareStore.RetryFailedFormat", Items.Count(static item => item.IsFailed));

    public void Show(TemplateSoftwareJobState job)
    {
        if (string.Equals(job.OperationId, _shownOperationId, StringComparison.Ordinal))
        {
            return;
        }

        _shownOperationId = job.OperationId;
        TemplateSoftwareJobState merged = Job is { } previous && string.Equals(job.OperationId, RetryOperationId, StringComparison.Ordinal)
            ? MergeRetry(previous, job)
            : job;
        Items.Clear();
        for (int i = 0; i < merged.Items.Count; i++)
        {
            var item = new SoftwareQueueItemViewModel(merged.Items[i]);
            _bindIcon(item);
            Items.Add(item);
        }

        Job = merged;
    }

    public void Clear()
    {
        _shownOperationId = null;
        RetryOperationId = null;
        Items.Clear();
        Job = null;
    }

    public void RefreshIcons()
    {
        for (int i = 0; i < Items.Count; i++)
        {
            _bindIcon(Items[i]);
        }
    }

    public void RefreshLocalizedText()
    {
        if (Job is not { } job)
        {
            return;
        }

        for (int i = 0; i < Items.Count; i++)
        {
            Items[i].Update(job.Items[i]);
        }

        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(Detail));
        OnPropertyChanged(nameof(RetryAllText));
    }

    [RelayCommand]
    private Task RetryAsync(SoftwareQueueItemViewModel? item) =>
        item is { IsFailed: true } ? _retryAsync([item.ToOperation()]) : Task.CompletedTask;

    [RelayCommand]
    private Task RetryAllAsync() =>
        _retryAsync([.. Items.Where(static item => item.IsFailed).Select(static item => item.ToOperation())]);

    /// <summary>
    /// A retry is a job of its own that only knows the apps it installs again. The user still sees one installation, so
    /// its apps replace their earlier result and the other apps stay in the list.
    /// </summary>
    private static TemplateSoftwareJobState MergeRetry(TemplateSoftwareJobState previous, TemplateSoftwareJobState job)
    {
        List<TemplateSoftwareJobItemState> items = [.. previous.Items];
        for (int i = 0; i < job.Items.Count; i++)
        {
            string wingetId = job.Items[i].WingetId;
            int index = items.FindIndex(item => string.Equals(item.WingetId, wingetId, StringComparison.OrdinalIgnoreCase));
            if (index >= 0)
            {
                items[index] = job.Items[i];
            }
            else
            {
                items.Add(job.Items[i]);
            }
        }

        bool hasFailed = items.Any(static item => item.Status == TemplateSoftwareJobItemStatus.Failed);
        bool isPartial = hasFailed
            && items.Any(static item => item.IsInstalled)
            && job.Phase is TemplateSoftwareJobPhase.Completed or TemplateSoftwareJobPhase.Failed;
        return job with
        {
            Items = items,
            Phase = isPartial ? TemplateSoftwareJobPhase.CompletedWithErrors : job.Phase,
        };
    }
}
