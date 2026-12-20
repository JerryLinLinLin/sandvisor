using CommunityToolkit.Mvvm.ComponentModel;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Setup.Localization;

namespace Sandvisor.Setup.ViewModels;

public sealed partial class PrerequisiteItemViewModel : ObservableObject
{
    private readonly SetupLoc _loc;
    private HostPrerequisiteItem _item;
    private int _copyGeneration;

    internal PrerequisiteItemViewModel(HostPrerequisiteItem item, SetupLoc loc)
    {
        _item = item;
        _loc = loc;
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CopyTooltip))]
    public partial bool IsCopied { get; set; }

    public string Title => _loc.FormatPrerequisiteTitle(_item);

    public string Detail => _loc.FormatPrerequisiteDetail(_item);

    public string? RemediationCommand => _item.RemediationCommand;

    public bool HasRemediationCommand => !string.IsNullOrWhiteSpace(_item.RemediationCommand);

    public bool IsPassed => _item.Status == PrerequisiteStatus.Passed;

    public bool IsFailed => _item.Status == PrerequisiteStatus.Failed
        && (_item.Severity == PrerequisiteSeverity.InstallBlocker || _item.Id == PrerequisiteCheckId.WindowsVersion);

    public bool IsWarning => _item.Status == PrerequisiteStatus.Warning
        || (_item.Status == PrerequisiteStatus.Failed && !IsFailed);

    public string CopyTooltip => IsCopied ? _loc.CopiedCommandTooltip : _loc.CopyCommandTooltip;

    internal void Update(HostPrerequisiteItem item)
    {
        _item = item;
        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(Detail));
        OnPropertyChanged(nameof(RemediationCommand));
        OnPropertyChanged(nameof(HasRemediationCommand));
        OnPropertyChanged(nameof(IsPassed));
        OnPropertyChanged(nameof(IsWarning));
        OnPropertyChanged(nameof(IsFailed));
    }

    public void RefreshLocalization()
    {
        OnPropertyChanged(nameof(Title));
        OnPropertyChanged(nameof(Detail));
        OnPropertyChanged(nameof(CopyTooltip));
    }

    public async Task MarkCopiedAsync()
    {
        int generation = ++_copyGeneration;
        IsCopied = true;
        await Task.Delay(1500).ConfigureAwait(true);
        if (_copyGeneration == generation)
        {
            IsCopied = false;
        }
    }
}
