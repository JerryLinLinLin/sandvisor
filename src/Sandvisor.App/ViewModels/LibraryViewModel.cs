using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class LibraryViewModel : ObservableObject, IDisposable
{
    private readonly ISandvisorBackendClient _backend;
    private readonly Func<Task> _refreshStateAsync;
    private readonly Func<RunningSandboxInfo, DeviceRedirectionSettings, CancellationToken, Task<bool>> _attachRailAsync;
    private readonly Func<RunningSandboxInfo, DeviceRedirectionSettings> _resolveRedirection;
    private readonly Action<string, string, ToastSeverity> _showToast;
    private readonly Action<string> _showErrorDialog;
    private readonly Action<ModalDialogViewModel> _showDialog;
    private readonly Action _closeDialog;

    private CancellationTokenSource? _buildPollCts;
    private BuildProgressInfo? _lastBuildProgress;
    private SandvisorStateDocument? _lastState;

    public LibraryViewModel(
        ISandvisorBackendClient backend,
        Func<Task> refreshStateAsync,
        Func<RunningSandboxInfo, DeviceRedirectionSettings, CancellationToken, Task<bool>> attachRailAsync,
        Func<RunningSandboxInfo, DeviceRedirectionSettings> resolveRedirection,
        Action<string, string, ToastSeverity> showToast,
        Action<string> showErrorDialog,
        Action<ModalDialogViewModel> showDialog,
        Action closeDialog)
    {
        _backend = backend;
        _refreshStateAsync = refreshStateAsync;
        _attachRailAsync = attachRailAsync;
        _resolveRedirection = resolveRedirection;
        _showToast = showToast;
        _showErrorDialog = showErrorDialog;
        _showDialog = showDialog;
        _closeDialog = closeDialog;

        NewTemplateName = string.Empty;
        NewTemplateDescription = string.Empty;
        IsoPath = string.Empty;
        NewImageName = string.Empty;
        BuildProgressStage = string.Empty;
    }

    public event Action? ActivityStatusChanged;

    public ObservableCollection<TemplateItemViewModel> Templates { get; } = [];

    public ObservableCollection<BaseImageItemViewModel> BaseImages { get; } = [];

    public ObservableCollection<BaseImageItemViewModel> CompatibleBaseImages { get; } = [];

    public ObservableCollection<IsoEditionItemViewModel> IsoEditions { get; } = [];

    public ObservableCollection<OnboardingBuildStepItem> BuildSteps { get; } = [];

    public bool HasBuildSteps => BuildSteps.Count > 0;

    public bool HasTemplates => Templates.Count > 0;

    public bool HasNoTemplates => Templates.Count == 0;

    public bool HasBaseImages => BaseImages.Count > 0;

    public bool HasNoBaseImages => BaseImages.Count == 0;

    public bool HasCompatibleBaseImages => CompatibleBaseImages.Count > 0;

    public bool HasNoCompatibleBaseImages => CompatibleBaseImages.Count == 0;

    public bool CanCreateTemplate => HasCompatibleBaseImages;

    public string? NewTemplateButtonTooltip => HasCompatibleBaseImages
        ? null
        : Loc.Instance.LibraryNewTemplateNoCompatibleImageTooltip;

    public bool HasEditions => IsoEditions.Count > 0;

    public string NewTemplateNamePlaceholder => Loc.FormatApp("Library.DefaultTemplateNameFormat", Templates.Count + 1);

    public string NewImageNamePlaceholder => ResolveDefaultBaseImageName(IsoEditions, BaseImages);

    internal static string ResolveDefaultBaseImageName(
        IEnumerable<IsoEditionItemViewModel> editions,
        IEnumerable<BaseImageItemViewModel> existingImages)
    {
        List<string> existingNames = [];
        foreach (BaseImageItemViewModel image in existingImages)
        {
            if (!string.IsNullOrWhiteSpace(image.Name))
            {
                existingNames.Add(image.Name.Trim());
            }
        }

        return ResolveDefaultBaseImageName(editions, existingNames);
    }

    internal static string ResolveDefaultBaseImageName(
        IEnumerable<IsoEditionItemViewModel> editions,
        IEnumerable<string> existingImageNames)
    {
        bool hasWindows11 = false;
        bool hasWindows10 = false;
        foreach (IsoEditionItemViewModel edition in editions)
        {
            if (edition.ImageName.Contains("Windows 11", StringComparison.OrdinalIgnoreCase))
            {
                hasWindows11 = true;
                break;
            }

            if (edition.ImageName.Contains("Windows 10", StringComparison.OrdinalIgnoreCase))
            {
                hasWindows10 = true;
            }
        }

        string baseName = hasWindows11
            ? "Windows 11"
            : hasWindows10
                ? "Windows 10"
                : "Windows 11";

        HashSet<string> usedNames = new(StringComparer.OrdinalIgnoreCase);
        foreach (string existingName in existingImageNames)
        {
            if (!string.IsNullOrWhiteSpace(existingName))
            {
                usedNames.Add(existingName.Trim());
            }
        }

        if (!usedNames.Contains(baseName))
        {
            return baseName;
        }

        for (int suffix = 2; suffix < 1000; suffix++)
        {
            string candidate = $"{baseName} ({suffix})";
            if (!usedNames.Contains(candidate))
            {
                return candidate;
            }
        }

        return baseName;
    }

    // ---------- Software Template Creation ----------

    [ObservableProperty]
    public partial bool IsCreateTemplateOpen { get; set; }

    [ObservableProperty]
    public partial string NewTemplateName { get; set; }

    [ObservableProperty]
    public partial string NewTemplateDescription { get; set; }

    [ObservableProperty]
    public partial BaseImageItemViewModel? SelectedBaseImageForTemplate { get; set; }

    // ---------- Base OS Image Inspection & Build ----------

    [ObservableProperty]
    public partial bool IsImportIsoOpen { get; set; }

    [ObservableProperty]
    public partial string IsoPath { get; set; }

    [ObservableProperty]
    public partial string NewImageName { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInspectIso))]
    public partial bool IsInspecting { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasBuildProgress))]
    [NotifyPropertyChangedFor(nameof(CanInspectIso))]
    public partial bool IsBuilding { get; set; }

    public bool CanInspectIso => !IsInspecting && !IsBuilding;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasBuildProgress))]
    public partial string BuildProgressStage { get; set; }

    [ObservableProperty]
    public partial int BuildProgressPercent { get; set; }

    public bool HasBuildProgress => IsBuilding || !string.IsNullOrWhiteSpace(BuildProgressStage);

    public void UpdateFromState(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes)
    {
        _lastState = state;

        Dictionary<string, int> dependentTemplateCounts = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            string baseId = state.Templates[i].BaseImageId;
            dependentTemplateCounts[baseId] = dependentTemplateCounts.TryGetValue(baseId, out int count) ? count + 1 : 1;
        }

        Dictionary<string, string> sandboxTemplateById = new(StringComparer.OrdinalIgnoreCase);
        Dictionary<string, int> dependentSandboxesByTemplate = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile sb = state.Sandboxes[i];
            sandboxTemplateById[sb.Id] = sb.TemplateId;
            if (!string.IsNullOrWhiteSpace(sb.TemplateId))
            {
                dependentSandboxesByTemplate[sb.TemplateId] = dependentSandboxesByTemplate.TryGetValue(sb.TemplateId, out int dep)
                    ? dep + 1
                    : 1;
            }
        }

        Dictionary<string, int> runningCountByTemplate = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> maintenanceTemplateIds = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.State == SandboxInstanceState.Maintenance)
            {
                string? maintTemplateId = !string.IsNullOrWhiteSpace(running.MaintenanceTemplateId)
                    ? running.MaintenanceTemplateId
                    : running.SandboxId.StartsWith("maint-", StringComparison.OrdinalIgnoreCase)
                        ? running.SandboxId["maint-".Length..]
                        : null;
                if (!string.IsNullOrWhiteSpace(maintTemplateId))
                {
                    maintenanceTemplateIds.Add(maintTemplateId);
                }

                continue;
            }

            if (sandboxTemplateById.TryGetValue(running.SandboxId, out string? tplId)
                && !string.IsNullOrWhiteSpace(tplId))
            {
                runningCountByTemplate[tplId] = runningCountByTemplate.TryGetValue(tplId, out int c) ? c + 1 : 1;
            }
            else if (!string.IsNullOrWhiteSpace(running.TemplateId))
            {
                string transientTplId = running.TemplateId;
                dependentSandboxesByTemplate[transientTplId] = dependentSandboxesByTemplate.TryGetValue(transientTplId, out int dep)
                    ? dep + 1
                    : 1;
                runningCountByTemplate[transientTplId] = runningCountByTemplate.TryGetValue(transientTplId, out int c)
                    ? c + 1
                    : 1;
            }
        }

        Dictionary<string, int> runningCountByBaseImage = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord tpl = state.Templates[i];
            if (string.IsNullOrWhiteSpace(tpl.BaseImageId))
            {
                continue;
            }

            runningCountByTemplate.TryGetValue(tpl.Id, out int tplRunning);
            int maintRunning = maintenanceTemplateIds.Contains(tpl.Id) ? 1 : 0;
            int totalRunning = tplRunning + maintRunning;
            if (totalRunning > 0)
            {
                runningCountByBaseImage[tpl.BaseImageId] = runningCountByBaseImage.TryGetValue(tpl.BaseImageId, out int existing)
                    ? existing + totalRunning
                    : totalRunning;
            }
        }

        string? previousBaseImageId = SelectedBaseImageForTemplate?.Id;
        Dictionary<string, string> baseImageNames = new(StringComparer.OrdinalIgnoreCase);
        HashSet<string> incomingBaseImageIds = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            BaseImageRecord record = state.BaseImages[i];
            baseImageNames[record.Id] = record.Name;
            incomingBaseImageIds.Add(record.Id);
        }

        // Reconcile BaseImages IN PLACE so dropdowns stay stable during 4s polling.
        for (int i = BaseImages.Count - 1; i >= 0; i--)
        {
            if (!incomingBaseImageIds.Contains(BaseImages[i].Id))
            {
                BaseImages.RemoveAt(i);
            }
        }

        for (int i = 0; i < state.BaseImages.Count; i++)
        {
            BaseImageRecord record = state.BaseImages[i];
            dependentTemplateCounts.TryGetValue(record.Id, out int depCount);
            runningCountByBaseImage.TryGetValue(record.Id, out int runningDepCount);

            int existingIdx = FindBaseImageIndex(record.Id);
            if (existingIdx >= 0)
            {
                BaseImages[existingIdx].Update(record, depCount, runningDepCount);
                if (existingIdx != i)
                {
                    BaseImages.Move(existingIdx, i);
                }
            }
            else
            {
                BaseImages.Insert(i, new BaseImageItemViewModel(record, depCount, runningDepCount));
            }
        }

        // Reconcile CompatibleBaseImages IN PLACE for the Create Template dropdown.
        List<BaseImageItemViewModel> desiredCompatible = [];
        HashSet<string> desiredCompatibleIds = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < BaseImages.Count; i++)
        {
            if (!BaseImages[i].IsOutdated)
            {
                desiredCompatible.Add(BaseImages[i]);
                desiredCompatibleIds.Add(BaseImages[i].Id);
            }
        }

        for (int i = CompatibleBaseImages.Count - 1; i >= 0; i--)
        {
            if (!desiredCompatibleIds.Contains(CompatibleBaseImages[i].Id))
            {
                CompatibleBaseImages.RemoveAt(i);
            }
        }

        BaseImageItemViewModel? restoredBase = null;
        for (int i = 0; i < desiredCompatible.Count; i++)
        {
            BaseImageItemViewModel wanted = desiredCompatible[i];
            int existingCompatIdx = FindBaseImageIndex(CompatibleBaseImages, wanted.Id);
            if (existingCompatIdx >= 0)
            {
                if (!ReferenceEquals(CompatibleBaseImages[existingCompatIdx], wanted))
                {
                    CompatibleBaseImages[existingCompatIdx] = wanted;
                }

                if (existingCompatIdx != i)
                {
                    CompatibleBaseImages.Move(existingCompatIdx, i);
                }
            }
            else
            {
                CompatibleBaseImages.Insert(i, wanted);
            }

            if (previousBaseImageId is not null
                && string.Equals(wanted.Id, previousBaseImageId, StringComparison.OrdinalIgnoreCase))
            {
                restoredBase = wanted;
            }
        }

        BaseImageItemViewModel? nextBaseSelection = restoredBase ?? (CompatibleBaseImages.Count > 0 ? CompatibleBaseImages[0] : null);
        if (!ReferenceEquals(SelectedBaseImageForTemplate, nextBaseSelection))
        {
            SelectedBaseImageForTemplate = nextBaseSelection;
        }

        // Reconcile Templates IN PLACE.
        HashSet<string> incomingTemplateIds = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            incomingTemplateIds.Add(state.Templates[i].Id);
        }

        for (int i = Templates.Count - 1; i >= 0; i--)
        {
            if (!incomingTemplateIds.Contains(Templates[i].Id))
            {
                Templates.RemoveAt(i);
            }
        }

        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord tpl = state.Templates[i];
            baseImageNames.TryGetValue(tpl.BaseImageId, out string? baseName);
            runningCountByTemplate.TryGetValue(tpl.Id, out int runningCount);
            dependentSandboxesByTemplate.TryGetValue(tpl.Id, out int dependentCount);
            bool isMaintOpen = maintenanceTemplateIds.Contains(tpl.Id);
            bool isOutdated = GuestEnvironmentCompatibility.IsTemplateOutdated(tpl, state.BaseImages);

            int existingIdx = FindTemplateIndex(tpl.Id);
            if (existingIdx >= 0)
            {
                Templates[existingIdx].Update(tpl, baseName, runningCount, dependentCount, isMaintOpen, isOutdated);
                if (existingIdx != i)
                {
                    Templates.Move(existingIdx, i);
                }
            }
            else
            {
                Templates.Insert(i, new TemplateItemViewModel(tpl, baseName, runningCount, dependentCount, isMaintOpen, isOutdated));
            }
        }

        OnPropertyChanged(nameof(HasTemplates));
        OnPropertyChanged(nameof(HasNoTemplates));
        OnPropertyChanged(nameof(HasBaseImages));
        OnPropertyChanged(nameof(HasNoBaseImages));
        OnPropertyChanged(nameof(HasCompatibleBaseImages));
        OnPropertyChanged(nameof(HasNoCompatibleBaseImages));
        OnPropertyChanged(nameof(CanCreateTemplate));
        OnPropertyChanged(nameof(NewTemplateButtonTooltip));
        OnPropertyChanged(nameof(NewTemplateNamePlaceholder));
        OnPropertyChanged(nameof(NewImageNamePlaceholder));
        ActivityStatusChanged?.Invoke();
    }

    public void SyncLiveBuildProgress(BuildProgressInfo? progress)
    {
        if (progress is not null && !progress.IsCompleted)
        {
            if (!IsBuilding)
            {
                IsBuilding = true;
            }

            ApplyBuildProgress(progress);
            ActivityStatusChanged?.Invoke();
        }
        else if (_buildPollCts is null
            && (IsBuilding || !string.IsNullOrWhiteSpace(BuildProgressStage) || BuildSteps.Count > 0))
        {
            IsBuilding = false;
            BuildProgressStage = string.Empty;
            BuildSteps.Clear();
            OnPropertyChanged(nameof(HasBuildSteps));
            ActivityStatusChanged?.Invoke();
        }
    }

    public bool TryGetActiveStatus(out string title, out string subtitle, out NavigationSection targetSection)
    {
        if (IsBuilding)
        {
            title = Loc.Instance.SidebarBusyBuildingImage;
            subtitle = $"{BuildProgressPercent}%";
            targetSection = NavigationSection.BaseImages;
            return true;
        }

        for (int i = 0; i < BaseImages.Count; i++)
        {
            if (BaseImages[i].IsDeleting)
            {
                title = Loc.Instance.SidebarBusyDeletingImage;
                subtitle = BaseImages[i].Name;
                targetSection = NavigationSection.BaseImages;
                return true;
            }
        }

        for (int i = 0; i < Templates.Count; i++)
        {
            TemplateItemViewModel tpl = Templates[i];
            if (tpl.BusyAction == TemplateBusyAction.Finalizing)
            {
                title = Loc.Instance.SidebarBusyFinalizingTemplate;
                subtitle = tpl.Name;
                targetSection = NavigationSection.Templates;
                return true;
            }

            if (tpl.BusyAction == TemplateBusyAction.OpeningEditor)
            {
                title = Loc.Instance.SidebarBusyOpeningTemplate;
                subtitle = tpl.Name;
                targetSection = NavigationSection.Templates;
                return true;
            }

            if (tpl.BusyAction == TemplateBusyAction.Cloning)
            {
                title = Loc.Instance.SidebarBusyCloningTemplate;
                subtitle = tpl.Name;
                targetSection = NavigationSection.Templates;
                return true;
            }

            if (tpl.BusyAction == TemplateBusyAction.Deleting)
            {
                title = Loc.Instance.SidebarBusyDeletingTemplate;
                subtitle = tpl.Name;
                targetSection = NavigationSection.Templates;
                return true;
            }

            if (tpl.IsMaintenanceOpen)
            {
                title = Loc.Instance.SidebarBusyEditingTemplate;
                subtitle = tpl.Name;
                targetSection = NavigationSection.Templates;
                return true;
            }
        }

        title = string.Empty;
        subtitle = string.Empty;
        targetSection = NavigationSection.Home;
        return false;
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < Templates.Count; i++)
        {
            Templates[i].RefreshLocalizedText();
        }

        for (int i = 0; i < BaseImages.Count; i++)
        {
            BaseImages[i].RefreshLocalizedText();
        }

        for (int i = 0; i < IsoEditions.Count; i++)
        {
            IsoEditions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < BuildSteps.Count; i++)
        {
            BuildSteps[i].RefreshLocalizedText();
        }

        if (_lastBuildProgress is not null && IsBuilding)
        {
            BuildProgressStage = SandvisorLocalizer.FormatOrFallback(
                _lastBuildProgress.StageKey,
                _lastBuildProgress.StageArgs,
                _lastBuildProgress.Stage);
        }

        OnPropertyChanged(nameof(NewTemplateButtonTooltip));
        OnPropertyChanged(nameof(NewTemplateNamePlaceholder));
        OnPropertyChanged(nameof(NewImageNamePlaceholder));
    }

    public void Dispose()
    {
        _buildPollCts?.Cancel();
        _buildPollCts?.Dispose();
        _buildPollCts = null;
    }

    // ---------- Tab Commands ----------

    // ---------- Template Commands ----------

    [RelayCommand]
    private void ToggleCreateTemplatePanel()
    {
        if (!IsCreateTemplateOpen && !CanCreateTemplate)
        {
            return;
        }

        IsCreateTemplateOpen = !IsCreateTemplateOpen;
        if (IsCreateTemplateOpen)
        {
            OnPropertyChanged(nameof(NewTemplateNamePlaceholder));
        }
    }

    [RelayCommand]
    private void CloseCreateTemplatePanel()
    {
        IsCreateTemplateOpen = false;
    }

    [RelayCommand]
    private async Task CreateTemplateAsync()
    {
        if (SelectedBaseImageForTemplate is null || SelectedBaseImageForTemplate.IsOutdated)
        {
            _showErrorDialog(Loc.Instance.LibraryBaseImageRequired);
            return;
        }

        string name = string.IsNullOrWhiteSpace(NewTemplateName)
            ? Loc.FormatApp("Library.DefaultTemplateNameFormat", Templates.Count + 1)
            : NewTemplateName.Trim();

        var createReq = new CreateTemplateRequest(
            Name: name,
            Description: NewTemplateDescription.Trim(),
            BaseImageId: SelectedBaseImageForTemplate.Id);

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.CreateTemplate, CreateTemplate: createReq));

        if (!response.Success)
        {
            AppDiagnostics.Warning("Library", $"CreateTemplate failed for '{name}': {response.ErrorMessage}");
            _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
            return;
        }

        NewTemplateName = string.Empty;
        NewTemplateDescription = string.Empty;
        IsCreateTemplateOpen = false;
        ShowToast(Loc.Instance.LibraryNewTemplate, Loc.FormatApp("Library.CreatedTemplateStatus", name));
        await _refreshStateAsync();
    }

    [RelayCommand]
    private async Task StartMaintenanceAsync(TemplateItemViewModel? template)
    {
        if (template is null || !template.CanEdit)
        {
            return;
        }

        template.BusyAction = TemplateBusyAction.OpeningEditor;
        ActivityStatusChanged?.Invoke();
        try
        {
            AppDiagnostics.Debug("Library", $"Starting maintenance editor for template='{template.Id}' ({template.Name}).");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.StartTemplateMaintenance,
                    TemplateId: template.Id));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Library", $"StartTemplateMaintenance failed for '{template.Id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            bool attached = true;
            if (response.LaunchedSandbox is not null)
            {
                attached = await _attachRailAsync(
                    response.LaunchedSandbox,
                    _resolveRedirection(response.LaunchedSandbox),
                    CancellationToken.None);
            }

            if (attached)
            {
                ShowToast(template.Name, Loc.FormatApp("Library.MaintenanceStartedStatus", template.Name));
            }

            if (!string.IsNullOrWhiteSpace(response.WarningMessage))
            {
                ShowToast(Loc.Instance.NetworkVpnWarningTitle, response.WarningMessage, ToastSeverity.Warning);
            }

            await _refreshStateAsync();
        }
        finally
        {
            template.BusyAction = TemplateBusyAction.None;
            ActivityStatusChanged?.Invoke();
        }
    }

    [RelayCommand]
    private async Task CloneTemplateAsync(TemplateItemViewModel? template)
    {
        if (template is null || !template.CanClone)
        {
            return;
        }

        template.BusyAction = TemplateBusyAction.Cloning;
        ActivityStatusChanged?.Invoke();
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.CloneTemplate,
                    TemplateId: template.Id));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Library", $"CloneTemplate failed for '{template.Id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            string clonedName = response.Template?.Name ?? template.Name;
            ShowToast(clonedName, Loc.FormatApp("Library.ClonedTemplateStatus", clonedName));
            await _refreshStateAsync();
        }
        finally
        {
            template.BusyAction = TemplateBusyAction.None;
            ActivityStatusChanged?.Invoke();
        }
    }

    public async Task SealTemplateByIdAsync(string templateId, string? fallbackName = null)
    {
        int idx = FindTemplateIndex(templateId);
        if (idx >= 0)
        {
            await SealTemplateAsync(Templates[idx]);
            return;
        }

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.SealTemplate,
                TemplateId: templateId));

        if (!response.Success)
        {
            AppDiagnostics.Warning("Library", $"SealTemplate failed for '{templateId}': {response.ErrorMessage}");
            _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
            return;
        }

        string displayName = string.IsNullOrWhiteSpace(fallbackName) ? templateId : fallbackName;
        ShowToast(displayName, Loc.FormatApp("Library.SealedTemplateStatus", displayName));
        await _refreshStateAsync();
    }

    [RelayCommand]
    private async Task SealTemplateAsync(TemplateItemViewModel? template)
    {
        if (template is null || !template.CanSeal)
        {
            return;
        }

        template.BusyAction = TemplateBusyAction.Finalizing;
        ActivityStatusChanged?.Invoke();
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.SealTemplate,
                    TemplateId: template.Id));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Library", $"SealTemplate failed for '{template.Id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            ShowToast(template.Name, Loc.FormatApp("Library.SealedTemplateStatus", template.Name));
            await _refreshStateAsync();
        }
        finally
        {
            template.BusyAction = TemplateBusyAction.None;
            ActivityStatusChanged?.Invoke();
        }
    }

    [RelayCommand]
    private void RequestDeleteTemplate(TemplateItemViewModel? template)
    {
        if (template is null || !template.CanDelete)
        {
            return;
        }

        string message;
        if (template.IsOutdated && _lastState is not null)
        {
            IReadOnlyList<SandboxProfile> dependentSandboxes =
                GuestEnvironmentCompatibility.GetDependentSandboxesForTemplate(_lastState, template.Id);
            message = dependentSandboxes.Count > 0
                ? Loc.FormatApp(
                    "Dialog.DeleteOutdatedTemplateCascadeMessage",
                    template.Name,
                    dependentSandboxes.Count,
                    FormatSandboxNameList(dependentSandboxes))
                : Loc.FormatApp("Dialog.DeleteTemplateMessage", template.Name);
        }
        else
        {
            message = Loc.FormatApp("Dialog.DeleteTemplateMessage", template.Name);
        }

        _showDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: Loc.Instance.DialogDeleteTemplateTitle,
            message: message,
            primaryLabel: Loc.Instance.SandboxesDelete,
            close: _closeDialog,
            isPrimaryDanger: true,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: () => DeleteTemplateConfirmedAsync(template)));
    }

    // ---------- Base OS Image Commands ----------

    [RelayCommand]
    private void ToggleImportIsoPanel()
    {
        IsImportIsoOpen = !IsImportIsoOpen;
    }

    [RelayCommand]
    private void CloseImportIsoPanel()
    {
        IsImportIsoOpen = false;
    }

    [RelayCommand]
    private async Task InspectIsoAsync()
    {
        if (IsInspecting || IsBuilding)
        {
            return;
        }

        string path = IsoPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(path))
        {
            return;
        }

        IsInspecting = true;
        try
        {
            AppDiagnostics.Debug("Library", $"Inspecting ISO '{path}'.");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.InspectIso, Path: path));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Library", $"InspectIso failed for '{path}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            IsoEditions.Clear();
            if (response.IsoEditions is not null)
            {
                for (int i = 0; i < response.IsoEditions.Count; i++)
                {
                    IsoEditionInfo info = response.IsoEditions[i];
                    if (!info.IsSupportedForRail)
                    {
                        continue;
                    }

                    IsoEditions.Add(new IsoEditionItemViewModel(info));
                }
            }

            OnPropertyChanged(nameof(HasEditions));
            OnPropertyChanged(nameof(NewImageNamePlaceholder));
            if (IsoEditions.Count == 0)
            {
                _showErrorDialog(Loc.Instance.LibraryIsoNoSupportedEditions);
                return;
            }

            NewImageName = string.Empty;
            ShowToast(
                Loc.Instance.LibraryIsoInspectedTitle,
                Loc.FormatApp("Library.IsoInspectedBody", IsoEditions.Count));
        }
        finally
        {
            IsInspecting = false;
        }
    }

    [RelayCommand]
    private async Task BuildEditionAsync(IsoEditionItemViewModel? edition)
    {
        if (IsBuilding)
        {
            return;
        }

        if (edition is null || !edition.IsSupportedForRail)
        {
            _showErrorDialog(Loc.Instance.LibraryEditionRequired);
            return;
        }

        string isoPath = IsoPath.Trim().Trim('"');
        if (string.IsNullOrWhiteSpace(isoPath))
        {
            return;
        }

        string name = string.IsNullOrWhiteSpace(NewImageName)
            ? NewImageNamePlaceholder
            : NewImageName.Trim();

        BuildProgressPercent = 0;
        BuildProgressStage = Loc.Instance.LibraryBuildProgressTitle;
        IsBuilding = true;
        ActivityStatusChanged?.Invoke();

        var request = new BuildBaseImageRequest(
            IsoPath: isoPath,
            ImageIndex: edition.ImageIndex,
            Name: name,
            CreateDefaultTemplate: false);

        AppDiagnostics.Debug("Library", $"Starting base image build '{name}' from '{isoPath}' index={edition.ImageIndex}.");
        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.BuildBaseImage, BuildBaseImage: request));

        if (!response.Success)
        {
            AppDiagnostics.Warning("Library", $"BuildBaseImage failed for '{name}': {response.ErrorMessage}");
            IsBuilding = false;
            BuildProgressStage = string.Empty;
            ActivityStatusChanged?.Invoke();
            _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
            return;
        }

        // Close the Import ISO modal cleanly as soon as the backend accepts the build,
        // revealing the live build progress card on the Base Images view.
        IsImportIsoOpen = false;
        NewImageName = string.Empty;
        IsoEditions.Clear();
        OnPropertyChanged(nameof(HasEditions));
        OnPropertyChanged(nameof(NewImageNamePlaceholder));

        if (response.BuildProgress is BuildProgressInfo progress)
        {
            ApplyBuildProgress(progress);
            if (!progress.IsCompleted)
            {
                await PollBuildProgressAsync(progress.OperationId);
                return;
            }
        }

        IsBuilding = false;
        BuildProgressPercent = 100;
        BuildProgressStage = string.Empty;
        BuildSteps.Clear();
        OnPropertyChanged(nameof(HasBuildSteps));
        ActivityStatusChanged?.Invoke();
        ShowToast(name, Loc.Instance.LibraryBuildCompleted);
        await _refreshStateAsync();
    }

    [RelayCommand]
    private void RequestDeleteBaseImage(BaseImageItemViewModel? image)
    {
        if (image is null || !image.CanDelete)
        {
            return;
        }

        string message;
        if (image.IsOutdated)
        {
            IReadOnlyList<SoftwareTemplateRecord> dependentTemplates = _lastState is not null
                ? GuestEnvironmentCompatibility.GetDependentTemplatesForBaseImage(_lastState, image.Id)
                : [];
            IReadOnlyList<SandboxProfile> dependentSandboxes = _lastState is not null
                ? GuestEnvironmentCompatibility.GetDependentSandboxesForBaseImage(_lastState, image.Id)
                : [];

            if (dependentTemplates.Count > 0 && dependentSandboxes.Count > 0)
            {
                message = Loc.FormatApp(
                    "Dialog.DeleteOutdatedBaseImageCascadeBothMessage",
                    image.Name,
                    dependentTemplates.Count,
                    FormatTemplateNameList(dependentTemplates),
                    dependentSandboxes.Count,
                    FormatSandboxNameList(dependentSandboxes));
            }
            else if (dependentTemplates.Count > 0)
            {
                message = Loc.FormatApp(
                    "Dialog.DeleteOutdatedBaseImageCascadeTemplatesMessage",
                    image.Name,
                    dependentTemplates.Count,
                    FormatTemplateNameList(dependentTemplates));
            }
            else
            {
                message = Loc.FormatApp("Dialog.DeleteOutdatedBaseImageMessage", image.Name);
            }
        }
        else
        {
            message = Loc.FormatApp("Dialog.DeleteBaseImageMessage", image.Name);
        }

        _showDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: Loc.Instance.DialogDeleteBaseImageTitle,
            message: message,
            primaryLabel: Loc.Instance.SandboxesDelete,
            close: _closeDialog,
            isPrimaryDanger: true,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: () => DeleteBaseImageConfirmedAsync(image)));
    }

    private async Task DeleteTemplateConfirmedAsync(TemplateItemViewModel template)
    {
        template.BusyAction = TemplateBusyAction.Deleting;
        ActivityStatusChanged?.Invoke();
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.DeleteTemplate,
                    TemplateId: template.Id));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Library", $"DeleteTemplate failed for '{template.Id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            ShowToast(Loc.Instance.SandboxesDelete, Loc.FormatApp("Library.DeletedTemplateStatus", template.Name));
            await _refreshStateAsync();
        }
        finally
        {
            template.BusyAction = TemplateBusyAction.None;
            ActivityStatusChanged?.Invoke();
        }
    }

    private async Task DeleteBaseImageConfirmedAsync(BaseImageItemViewModel image)
    {
        image.IsDeleting = true;
        ActivityStatusChanged?.Invoke();
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.DeleteBaseImage,
                    BaseImageId: image.Id));

            if (!response.Success)
            {
                AppDiagnostics.Warning("Library", $"DeleteBaseImage failed for '{image.Id}': {response.ErrorMessage}");
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            ShowToast(Loc.Instance.SandboxesDelete, Loc.FormatApp("Library.DeletedBaseImageStatus", image.Name));
            await _refreshStateAsync();
        }
        finally
        {
            image.IsDeleting = false;
            ActivityStatusChanged?.Invoke();
        }
    }

    private async Task PollBuildProgressAsync(string operationId)
    {
        var cts = new CancellationTokenSource();
        _buildPollCts?.Cancel();
        _buildPollCts?.Dispose();
        _buildPollCts = cts;
        CancellationToken ct = cts.Token;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(1000, ct);
                IpcResponse pollResponse = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetBuildProgress, Name: operationId),
                    ct);

                if (!pollResponse.Success)
                {
                    AppDiagnostics.Warning("Library", $"GetBuildProgress failed for op='{operationId}': {pollResponse.ErrorMessage}");
                    _showErrorDialog(pollResponse.ErrorMessage ?? Loc.Instance.CommonError);
                    break;
                }

                if (pollResponse.BuildProgress is BuildProgressInfo progress)
                {
                    ApplyBuildProgress(progress);
                    if (progress.IsCompleted)
                    {
                        if (!string.IsNullOrWhiteSpace(progress.ErrorMessage))
                        {
                            AppDiagnostics.Error("Library", $"Base image build op='{operationId}' failed: {progress.ErrorMessage}");
                            _showErrorDialog(progress.ErrorMessage);
                        }
                        else
                        {
                            AppDiagnostics.Debug("Library", $"Base image build op='{operationId}' completed.");
                            ShowToast(Loc.Instance.LibraryTabBaseImages, Loc.Instance.LibraryBuildCompleted);
                            await _refreshStateAsync();
                        }

                        break;
                    }
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        finally
        {
            if (ReferenceEquals(_buildPollCts, cts))
            {
                _buildPollCts = null;
            }

            cts.Dispose();
            IsBuilding = false;
            BuildProgressStage = string.Empty;
            BuildSteps.Clear();
            OnPropertyChanged(nameof(HasBuildSteps));
            ActivityStatusChanged?.Invoke();
        }
    }

    private void ApplyBuildProgress(BuildProgressInfo progress)
    {
        _lastBuildProgress = progress;
        BuildProgressStage = SandvisorLocalizer.FormatOrFallback(
            progress.StageKey,
            progress.StageArgs,
            progress.Stage);
        BuildProgressPercent = Math.Clamp(progress.PercentComplete, 0, 100);

        List<(string? Key, IReadOnlyList<string>? Args, string Fallback, bool Completed)> desired = [];
        if (progress.CompletedSteps is { Count: > 0 })
        {
            for (int i = 0; i < progress.CompletedSteps.Count; i++)
            {
                BuildStepProgress step = progress.CompletedSteps[i];
                desired.Add((step.StepKey, step.Args, step.Label, true));
            }
        }

        if (!progress.IsCompleted && (!string.IsNullOrWhiteSpace(progress.StageKey) || !string.IsNullOrWhiteSpace(progress.Stage)))
        {
            desired.Add((progress.StageKey, progress.StageArgs, progress.Stage, false));
        }

        while (BuildSteps.Count > desired.Count)
        {
            BuildSteps.RemoveAt(BuildSteps.Count - 1);
        }

        for (int i = 0; i < desired.Count; i++)
        {
            var entry = desired[i];
            if (i < BuildSteps.Count)
            {
                BuildSteps[i].Update(entry.Key, entry.Args, entry.Fallback, entry.Completed);
            }
            else
            {
                BuildSteps.Add(new OnboardingBuildStepItem(entry.Key, entry.Args, entry.Fallback, entry.Completed));
            }
        }

        OnPropertyChanged(nameof(HasBuildSteps));
        ActivityStatusChanged?.Invoke();
    }

    private void ShowToast(string title, string body, ToastSeverity severity = ToastSeverity.Info)
    {
        _showToast(title, body, severity);
    }

    private int FindBaseImageIndex(string id)
    {
        return FindBaseImageIndex(BaseImages, id);
    }

    private static int FindBaseImageIndex(ObservableCollection<BaseImageItemViewModel> list, string id)
    {
        for (int i = 0; i < list.Count; i++)
        {
            if (string.Equals(list[i].Id, id, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static string FormatTemplateNameList(IReadOnlyList<SoftwareTemplateRecord> templates)
    {
        const int MaxListed = 5;
        int take = Math.Min(templates.Count, MaxListed);
        string[] names = new string[take];
        for (int i = 0; i < take; i++)
        {
            SoftwareTemplateRecord tpl = templates[i];
            names[i] = TemplateOptionItem.IsCleanSystemTemplate(tpl)
                ? Loc.Instance.HomeEnvCleanSystem
                : tpl.Name;
        }

        string joined = string.Join(", ", names);
        return templates.Count > MaxListed
            ? $"{joined} (+{templates.Count - MaxListed})"
            : joined;
    }

    private static string FormatSandboxNameList(IReadOnlyList<SandboxProfile> sandboxes)
    {
        const int MaxListed = 5;
        int take = Math.Min(sandboxes.Count, MaxListed);
        string[] names = new string[take];
        for (int i = 0; i < take; i++)
        {
            names[i] = sandboxes[i].Name;
        }

        string joined = string.Join(", ", names);
        return sandboxes.Count > MaxListed
            ? $"{joined} (+{sandboxes.Count - MaxListed})"
            : joined;
    }

    private int FindTemplateIndex(string id)
    {
        for (int i = 0; i < Templates.Count; i++)
        {
            if (string.Equals(Templates[i].Id, id, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }
}
