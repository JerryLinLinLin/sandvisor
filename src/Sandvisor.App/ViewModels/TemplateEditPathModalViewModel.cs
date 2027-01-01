using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.ViewModels;

public sealed partial class TemplateEditPathModalViewModel : ObservableObject
{
    private readonly Action<string> _openSoftwareStore;
    private readonly Func<string, Task> _openEditorDesktopAsync;
    private readonly Action _closeModal;

    private SoftwareTemplateRecord? _template;
    private bool _isChoosing;

    public TemplateEditPathModalViewModel(
        Action<string> openSoftwareStore,
        Func<string, Task> openEditorDesktopAsync,
        Action closeModal)
    {
        ArgumentNullException.ThrowIfNull(openSoftwareStore);
        ArgumentNullException.ThrowIfNull(openEditorDesktopAsync);
        ArgumentNullException.ThrowIfNull(closeModal);

        _openSoftwareStore = openSoftwareStore;
        _openEditorDesktopAsync = openEditorDesktopAsync;
        _closeModal = closeModal;
    }

    public string? CurrentTemplateId => _template?.Id;

    [ObservableProperty]
    public partial string TemplateName { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    public partial bool IsDraftTemplate { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDotOn))]
    [NotifyPropertyChangedFor(nameof(IsDotWarn))]
    [NotifyPropertyChangedFor(nameof(IsDotBlue))]
    [NotifyPropertyChangedFor(nameof(IsPulsing))]
    [NotifyPropertyChangedFor(nameof(ShowDesktopRunningMeta))]
    [NotifyPropertyChangedFor(nameof(ShowDesktopIdleMeta))]
    [NotifyPropertyChangedFor(nameof(DesktopMetaText))]
    public partial bool IsMaintenanceOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(DesktopMetaText))]
    public partial bool IsEditorDesktopOpen { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(StoreMetaText))]
    public partial int InstalledUserAppCount { get; set; }

    public bool IsDotBlue => IsMaintenanceOpen;

    public bool IsDotWarn => !IsDotBlue && IsDraftTemplate;

    public bool IsDotOn => !IsDotBlue && !IsDotWarn;

    public bool IsPulsing => IsMaintenanceOpen;

    public bool ShowDesktopRunningMeta => IsMaintenanceOpen;

    public bool ShowDesktopIdleMeta => !IsMaintenanceOpen;

    public string StoreMetaText => InstalledUserAppCount switch
    {
        <= 0 => Loc.Instance.TemplateEditPathStoreEmptyMeta,
        1 => Loc.Instance.TemplateEditPathStoreInstalledSingle,
        _ => Loc.FormatApp("TemplateEditPath.StoreInstalledCountFormat", InstalledUserAppCount),
    };

    public string DesktopMetaText => IsMaintenanceOpen
        ? (IsEditorDesktopOpen
            ? Loc.Instance.TemplateEditPathDesktopActiveMeta
            : Loc.Instance.TemplateEditPathDesktopBackgroundMeta)
        : Loc.Instance.TemplateEditPathDesktopIdleMeta;

    public void OpenForTemplate(
        SoftwareTemplateRecord template,
        bool isMaintenanceOpen,
        bool isEditorDesktopOpen)
    {
        ArgumentNullException.ThrowIfNull(template);

        _template = template;
        _isChoosing = false;
        TemplateName = template.Name;
        IsDraftTemplate = !template.IsSealedReadOnly;
        IsMaintenanceOpen = isMaintenanceOpen;
        IsEditorDesktopOpen = isMaintenanceOpen && isEditorDesktopOpen;
        InstalledUserAppCount = TemplateSoftwareModalViewModel.CountUserInstalledApps(template);
    }

    public void SyncFromState(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        IReadOnlyList<string> editingTemplateIds,
        TemplateSoftwareJobState? latestJob,
        bool? isEditorDesktopOpen = null)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(runningSandboxes);

        if (_template is null)
        {
            return;
        }

        SoftwareTemplateRecord? updated = null;
        for (int i = 0; i < state.Templates.Count; i++)
        {
            if (string.Equals(state.Templates[i].Id, _template.Id, StringComparison.OrdinalIgnoreCase))
            {
                updated = state.Templates[i];
                break;
            }
        }

        if (updated is null || GuestEnvironmentCompatibility.IsTemplateOutdated(state, updated))
        {
            _closeModal();
            return;
        }

        (int dependentSandboxCount, bool maintOpen) = TemplateSoftwareModalViewModel.ResolveTemplateRuntimeUsage(
            state,
            runningSandboxes,
            editingTemplateIds,
            updated.Id);
        if (dependentSandboxCount > 0)
        {
            // Template became read-only because a persisted or transient sandbox now depends on it; dismiss path selector.
            _closeModal();
            return;
        }

        if (latestJob is { IsRunning: true }
            && string.Equals(latestJob.TemplateId, updated.Id, StringComparison.OrdinalIgnoreCase))
        {
            _closeModal();
            return;
        }

        _template = updated;
        TemplateName = updated.Name;
        IsDraftTemplate = !updated.IsSealedReadOnly;
        IsMaintenanceOpen = maintOpen;
        IsEditorDesktopOpen = maintOpen && (isEditorDesktopOpen ?? IsEditorDesktopOpen);
        InstalledUserAppCount = TemplateSoftwareModalViewModel.CountUserInstalledApps(updated);
    }

    public void UpdateEditorDesktopOpen(string templateId, bool isEditorDesktopOpen)
    {
        if (_template is null || !string.Equals(_template.Id, templateId, StringComparison.OrdinalIgnoreCase))
        {
            return;
        }

        if (isEditorDesktopOpen && !IsMaintenanceOpen)
        {
            IsMaintenanceOpen = true;
        }

        IsEditorDesktopOpen = IsMaintenanceOpen && isEditorDesktopOpen;
    }

    public void OnModalClosed()
    {
        _template = null;
        _isChoosing = false;
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(StoreMetaText));
        OnPropertyChanged(nameof(DesktopMetaText));
    }

    [RelayCommand]
    private void ChooseSoftwareStore()
    {
        if (_isChoosing || _template is null)
        {
            return;
        }

        _isChoosing = true;
        string templateId = _template.Id;
        try
        {
            _closeModal();
        }
        finally
        {
            _isChoosing = false;
        }

        _openSoftwareStore(templateId);
    }

    [RelayCommand(AllowConcurrentExecutions = true)]
    private async Task ChooseEditorDesktopAsync()
    {
        if (_isChoosing || _template is null)
        {
            return;
        }

        _isChoosing = true;
        string templateId = _template.Id;
        try
        {
            _closeModal();
        }
        finally
        {
            _isChoosing = false;
        }

        await _openEditorDesktopAsync(templateId);
    }

    [RelayCommand]
    private void Close()
    {
        _closeModal();
    }
}
