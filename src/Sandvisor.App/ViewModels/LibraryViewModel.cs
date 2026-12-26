using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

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
    private string? _activeBuildOperationId;
    private string? _completedBuildOperationId;
    private bool _buildPollInitiatedByBuild;
    private bool _isStartingBuild;
    private CancellationTokenSource? _templateBuildPollCts;
    private BuildProgressInfo? _lastTemplateBuildProgress;
    private string? _activeTemplateBuildOperationId;
    private string? _activeTemplateBuildName;
    private string? _completedTemplateBuildOperationId;
    private bool _templateBuildPollInitiatedByCreate;
    private bool _openStoreAfterActiveTemplateBuild;
    private SandvisorStateDocument? _lastState;
    private SoftwareCatalogService? _softwareCatalog;
    private Action<string, bool>? _openSoftwareStoreForTemplate;
    private TemplateSoftwareJobState? _activeSoftwareJob;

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
        TemplateBuildTargetName = string.Empty;
        TemplateBuildProgressStage = string.Empty;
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

    public ObservableCollection<OnboardingBuildStepItem> TemplateBuildSteps { get; } = [];

    public TimeSpan BaseImageBuildPollInterval { get; set; } = TimeSpan.FromMilliseconds(1000);

    public TimeSpan TemplateBuildPollInterval { get; set; } = TimeSpan.FromMilliseconds(1000);

    public bool HasBuildSteps => BuildSteps.Count > 0;

    public bool HasTemplateBuildSteps => TemplateBuildSteps.Count > 0;

    public bool HasTemplates => Templates.Count > 0;

    public bool HasNoTemplates => Templates.Count == 0;

    public bool HasCompatibleTemplates
    {
        get
        {
            for (int i = 0; i < Templates.Count; i++)
            {
                if (!Templates[i].IsOutdated)
                {
                    return true;
                }
            }

            return false;
        }
    }

    public bool HasBaseImages => BaseImages.Count > 0;

    public bool HasNoBaseImages => BaseImages.Count == 0;

    public bool HasCompatibleBaseImages => CompatibleBaseImages.Count > 0;

    public bool HasNoCompatibleBaseImages => CompatibleBaseImages.Count == 0;

    public bool CanCreateTemplate => HasCompatibleBaseImages && !IsTemplateBuilding;

    public bool IsNewTemplatePrimaryCta => HasCompatibleBaseImages && !HasCompatibleTemplates && !IsTemplateBuilding;

    public bool IsNewTemplateSecondaryCta => !IsNewTemplatePrimaryCta;

    public string? NewTemplateButtonTooltip => !HasCompatibleBaseImages
        ? Loc.Instance.LibraryNewTemplateNoCompatibleImageTooltip
        : IsTemplateBuilding
            ? Loc.Instance.LibraryNewTemplateBuildInProgressTooltip
            : null;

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

    [ObservableProperty]
    public partial bool OpenStoreAfterCreateTemplate { get; set; }

    public string? ActiveSoftwareJobTemplateId =>
        _activeSoftwareJob is { IsRunning: true } ? _activeSoftwareJob.TemplateId : null;

    public bool HasActiveSoftwareJob => _activeSoftwareJob is { IsRunning: true };

    public bool HasActiveSoftwareJobForTemplate(string? templateId) =>
        _activeSoftwareJob is { IsRunning: true }
        && !string.IsNullOrWhiteSpace(templateId)
        && string.Equals(_activeSoftwareJob.TemplateId, templateId.Trim(), StringComparison.OrdinalIgnoreCase);

    internal void AttachSoftwareStoreHooks(
        SoftwareCatalogService catalog,
        Action<string, bool> openSoftwareStoreForTemplate)
    {
        if (_softwareCatalog is not null)
        {
            _softwareCatalog.IconsUpdated -= OnCatalogIconsUpdated;
        }

        _softwareCatalog = catalog;
        _openSoftwareStoreForTemplate = openSoftwareStoreForTemplate;
        _softwareCatalog.IconsUpdated += OnCatalogIconsUpdated;
        RefreshAllTemplateSoftwareIcons();
    }

    public void SyncTemplateSoftwareJob(TemplateSoftwareJobState? job)
    {
        _activeSoftwareJob = job is { IsRunning: true } ? job : null;
        for (int i = 0; i < Templates.Count; i++)
        {
            ApplySoftwareJobToTemplateItem(Templates[i]);
        }

        ActivityStatusChanged?.Invoke();
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasTemplateBuildProgress))]
    [NotifyPropertyChangedFor(nameof(CanCreateTemplate))]
    [NotifyPropertyChangedFor(nameof(IsNewTemplatePrimaryCta))]
    [NotifyPropertyChangedFor(nameof(IsNewTemplateSecondaryCta))]
    [NotifyPropertyChangedFor(nameof(NewTemplateButtonTooltip))]
    [NotifyPropertyChangedFor(nameof(CanCancelTemplateBuild))]
    [NotifyPropertyChangedFor(nameof(TemplateBuildProgressTitle))]
    public partial bool IsTemplateBuilding { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanCancelTemplateBuild))]
    [NotifyPropertyChangedFor(nameof(TemplateBuildCancelButtonText))]
    public partial bool IsCancelingTemplateBuild { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(TemplateBuildProgressTitle))]
    public partial string TemplateBuildTargetName { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasTemplateBuildProgress))]
    public partial string TemplateBuildProgressStage { get; set; }

    [ObservableProperty]
    public partial int TemplateBuildProgressPercent { get; set; }

    public bool HasTemplateBuildProgress => IsTemplateBuilding || !string.IsNullOrWhiteSpace(TemplateBuildProgressStage);

    public bool CanCancelTemplateBuild => IsTemplateBuilding && !IsCancelingTemplateBuild;

    public string TemplateBuildCancelButtonText => IsCancelingTemplateBuild
        ? Loc.Instance.LibraryTemplateBuildCanceling
        : Loc.Instance.CommonCancel;

    public string TemplateBuildProgressTitle => !string.IsNullOrWhiteSpace(TemplateBuildTargetName)
        ? Loc.FormatApp("Library.TemplateBuildProgressTitleFormat", TemplateBuildTargetName)
        : Loc.Instance.LibraryTemplateBuildProgressTitleFallback;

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
        IReadOnlyList<RunningSandboxInfo> runningSandboxes,
        Func<string, int>? getTrackedWindowCount = null)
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
            bool isEditorDesktopOpen = isMaintOpen
                && getTrackedWindowCount is not null
                && getTrackedWindowCount($"maint-{tpl.Id}") > 0;
            bool isOutdated = GuestEnvironmentCompatibility.IsTemplateOutdated(tpl, state.BaseImages);

            int existingIdx = FindTemplateIndex(tpl.Id);
            TemplateItemViewModel item;
            if (existingIdx >= 0)
            {
                item = Templates[existingIdx];
                item.Update(tpl, baseName, runningCount, dependentCount, isMaintOpen, isOutdated, isEditorDesktopOpen);
                if (existingIdx != i)
                {
                    Templates.Move(existingIdx, i);
                }
            }
            else
            {
                item = new TemplateItemViewModel(tpl, baseName, runningCount, dependentCount, isMaintOpen, isOutdated, isEditorDesktopOpen);
                Templates.Insert(i, item);
            }

            _softwareCatalog?.EnsureTemplateIconsLoaded(tpl);
            item.RefreshSoftwareIcons(_softwareCatalog);
            ApplySoftwareJobToTemplateItem(item);
        }

        OnPropertyChanged(nameof(HasTemplates));
        OnPropertyChanged(nameof(HasNoTemplates));
        OnPropertyChanged(nameof(HasCompatibleTemplates));
        OnPropertyChanged(nameof(HasBaseImages));
        OnPropertyChanged(nameof(HasNoBaseImages));
        OnPropertyChanged(nameof(HasCompatibleBaseImages));
        OnPropertyChanged(nameof(HasNoCompatibleBaseImages));
        OnPropertyChanged(nameof(CanCreateTemplate));
        OnPropertyChanged(nameof(IsNewTemplatePrimaryCta));
        OnPropertyChanged(nameof(IsNewTemplateSecondaryCta));
        OnPropertyChanged(nameof(NewTemplateButtonTooltip));
        OnPropertyChanged(nameof(NewTemplateNamePlaceholder));
        OnPropertyChanged(nameof(NewImageNamePlaceholder));
        ActivityStatusChanged?.Invoke();
    }

    public void UpdateTemplateEditorDesktopOpen(string templateId, bool isEditorDesktopOpen)
    {
        if (string.IsNullOrWhiteSpace(templateId))
        {
            return;
        }

        int idx = FindTemplateIndex(templateId);
        if (idx >= 0)
        {
            TemplateItemViewModel item = Templates[idx];
            if (isEditorDesktopOpen && !item.IsMaintenanceOpen)
            {
                item.IsMaintenanceOpen = true;
            }

            item.IsEditorDesktopOpen = isEditorDesktopOpen;
        }
    }

    public void SyncExternalTemplateBuildProgress(
        BuildProgressInfo? progress,
        SandvisorStateDocument? latestState = null)
    {
        if (latestState is not null)
        {
            _lastState = latestState;
        }

        if (progress is not null && !progress.IsCompleted)
        {
            if (string.Equals(_completedTemplateBuildOperationId, progress.OperationId, StringComparison.Ordinal))
            {
                _completedTemplateBuildOperationId = null;
            }

            bool isSameOperationPolling = _templateBuildPollCts is not null
                && string.Equals(_activeTemplateBuildOperationId, progress.OperationId, StringComparison.Ordinal);

            string targetName = !string.IsNullOrWhiteSpace(progress.TargetName)
                ? progress.TargetName
                : (!string.IsNullOrWhiteSpace(_activeTemplateBuildName)
                    ? _activeTemplateBuildName
                    : TemplateBuildTargetName);

            _activeTemplateBuildOperationId = progress.OperationId;
            _activeTemplateBuildName = targetName;
            TemplateBuildTargetName = targetName;

            if (!IsTemplateBuilding)
            {
                IsCancelingTemplateBuild = false;
                IsTemplateBuilding = true;
            }

            ApplyTemplateBuildProgress(progress, latestState);

            if (!isSameOperationPolling)
            {
                _ = PollTemplateBuildProgressAsync(progress.OperationId, targetName, initiatedByCreate: false);
            }

            return;
        }

        if (progress is { IsCompleted: true })
        {
            CancelTemplateBuildPolling();

            if (IsTemplateBuilding)
            {
                string fallbackName = !string.IsNullOrWhiteSpace(progress.TargetName)
                    ? progress.TargetName
                    : (!string.IsNullOrWhiteSpace(_activeTemplateBuildName)
                        ? _activeTemplateBuildName
                        : TemplateBuildTargetName);

                _ = HandleTemplateBuildCompletedAsync(
                    progress,
                    fallbackName,
                    latestState,
                    createdTemplate: null,
                    wasUserCanceled: false,
                    shouldRefreshState: latestState is null);
            }
            else if (HasTemplateBuildProgress || TemplateBuildSteps.Count > 0)
            {
                ClearTemplateBuildProgress();
            }

            return;
        }

        // progress is null: clear when we are not actively polling a build started by CreateTemplateAsync.
        if (_templateBuildPollCts is null || !_templateBuildPollInitiatedByCreate)
        {
            CancelTemplateBuildPolling();
            if (IsTemplateBuilding || !string.IsNullOrWhiteSpace(TemplateBuildProgressStage) || TemplateBuildSteps.Count > 0)
            {
                ClearTemplateBuildProgress();
            }
        }
    }

    public void ApplyTemplateBuildProgress(BuildProgressInfo? progress, SandvisorStateDocument? latestState = null)
    {
        if (latestState is not null)
        {
            _lastState = latestState;
        }

        if (progress is null)
        {
            ClearTemplateBuildProgress();
            return;
        }

        _lastTemplateBuildProgress = progress;
        _activeTemplateBuildOperationId = progress.OperationId;
        if (!string.IsNullOrWhiteSpace(progress.TargetName))
        {
            _activeTemplateBuildName = progress.TargetName;
            TemplateBuildTargetName = progress.TargetName;
        }

        TemplateBuildProgressStage = SandvisorLocalizer.FormatOrFallback(
            progress.StageKey,
            progress.StageArgs,
            progress.Stage);
        TemplateBuildProgressPercent = Math.Clamp(progress.PercentComplete, 0, 100);

        List<(string? Key, IReadOnlyList<string>? Args, string Fallback, bool Completed)> desired = [];
        HashSet<string> completedKeys = new(StringComparer.OrdinalIgnoreCase);

        if (progress.CompletedSteps is { Count: > 0 } completedSteps)
        {
            for (int i = 0; i < completedSteps.Count; i++)
            {
                BuildStepProgress step = completedSteps[i];
                if (!string.IsNullOrWhiteSpace(step.StepKey))
                {
                    completedKeys.Add(step.StepKey);
                }

                desired.Add((step.StepKey, step.Args, step.Label, true));
            }
        }

        if (!progress.IsCompleted
            && (!string.IsNullOrWhiteSpace(progress.StageKey) || !string.IsNullOrWhiteSpace(progress.Stage)))
        {
            bool alreadyCompleted = !string.IsNullOrWhiteSpace(progress.StageKey)
                && completedKeys.Contains(progress.StageKey);
            if (!alreadyCompleted)
            {
                desired.Add((progress.StageKey, progress.StageArgs, progress.Stage, false));
            }
        }

        while (TemplateBuildSteps.Count > desired.Count)
        {
            TemplateBuildSteps.RemoveAt(TemplateBuildSteps.Count - 1);
        }

        for (int i = 0; i < desired.Count; i++)
        {
            (string? key, IReadOnlyList<string>? args, string fallback, bool completed) = desired[i];
            if (i < TemplateBuildSteps.Count)
            {
                TemplateBuildSteps[i].Update(key, args, fallback, completed);
            }
            else
            {
                TemplateBuildSteps.Add(new OnboardingBuildStepItem(key, args, fallback, completed));
            }
        }

        OnPropertyChanged(nameof(HasTemplateBuildSteps));
        OnPropertyChanged(nameof(TemplateBuildProgressTitle));
        ActivityStatusChanged?.Invoke();
    }

    public void SyncLiveBuildProgress(BuildProgressInfo? progress)
    {
        if (progress is not null && !progress.IsCompleted)
        {
            if (string.Equals(_completedBuildOperationId, progress.OperationId, StringComparison.Ordinal))
            {
                _completedBuildOperationId = null;
            }

            bool isSameOperationPolling = _buildPollCts is not null
                && string.Equals(_activeBuildOperationId, progress.OperationId, StringComparison.Ordinal);

            _activeBuildOperationId = progress.OperationId;
            if (!IsBuilding)
            {
                IsBuilding = true;
            }

            ApplyBuildProgress(progress);

            if (!isSameOperationPolling)
            {
                _ = PollBuildProgressAsync(progress.OperationId, initiatedByBuild: false);
            }

            return;
        }

        if (progress is { IsCompleted: true })
        {
            if (_isStartingBuild)
            {
                return;
            }

            bool isStaleOtherOperation = !string.IsNullOrWhiteSpace(_activeBuildOperationId)
                && !string.IsNullOrWhiteSpace(progress.OperationId)
                && !string.Equals(_activeBuildOperationId, progress.OperationId, StringComparison.Ordinal);
            if (isStaleOtherOperation)
            {
                return;
            }

            CancelBuildPolling();

            if (IsBuilding)
            {
                _ = HandleBuildCompletedAsync(progress, shouldRefreshState: false);
            }
            else if (HasBuildProgress || BuildSteps.Count > 0)
            {
                ClearBuildProgress();
            }

            return;
        }

        // progress is null: clear when we are not actively starting or polling a build started by BuildEditionAsync.
        if (!_isStartingBuild && (_buildPollCts is null || !_buildPollInitiatedByBuild))
        {
            CancelBuildPolling();
            if (IsBuilding || !string.IsNullOrWhiteSpace(BuildProgressStage) || BuildSteps.Count > 0)
            {
                ClearBuildProgress();
            }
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

        if (IsTemplateBuilding)
        {
            title = Loc.Instance.SidebarBusyCreatingTemplate;
            subtitle = !string.IsNullOrWhiteSpace(TemplateBuildTargetName)
                ? $"{TemplateBuildTargetName}, {TemplateBuildProgressPercent}%"
                : $"{TemplateBuildProgressPercent}%";
            targetSection = NavigationSection.Templates;
            return true;
        }

        if (_activeSoftwareJob is { IsRunning: true } swJob)
        {
            title = Loc.Instance.SidebarBusyInstallingSoftware;
            int done = 0;
            for (int i = 0; i < swJob.Items.Count; i++)
            {
                if (swJob.Items[i].Status is TemplateSoftwareJobItemStatus.Succeeded
                    or TemplateSoftwareJobItemStatus.AlreadyUpToDate
                    or TemplateSoftwareJobItemStatus.Failed
                    or TemplateSoftwareJobItemStatus.Canceled)
                {
                    done++;
                }
            }

            subtitle = swJob.Items.Count > 0
                ? $"{swJob.TemplateName} ({done}/{swJob.Items.Count})"
                : swJob.TemplateName;
            targetSection = NavigationSection.Templates;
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

        for (int i = 0; i < TemplateBuildSteps.Count; i++)
        {
            TemplateBuildSteps[i].RefreshLocalizedText();
        }

        if (_lastBuildProgress is not null && IsBuilding)
        {
            BuildProgressStage = SandvisorLocalizer.FormatOrFallback(
                _lastBuildProgress.StageKey,
                _lastBuildProgress.StageArgs,
                _lastBuildProgress.Stage);
        }

        if (_lastTemplateBuildProgress is not null && IsTemplateBuilding)
        {
            TemplateBuildProgressStage = SandvisorLocalizer.FormatOrFallback(
                _lastTemplateBuildProgress.StageKey,
                _lastTemplateBuildProgress.StageArgs,
                _lastTemplateBuildProgress.Stage);
        }

        OnPropertyChanged(nameof(TemplateBuildProgressTitle));
        OnPropertyChanged(nameof(TemplateBuildCancelButtonText));
        OnPropertyChanged(nameof(NewTemplateButtonTooltip));
        OnPropertyChanged(nameof(NewTemplateNamePlaceholder));
        OnPropertyChanged(nameof(NewImageNamePlaceholder));
    }

    public void Dispose()
    {
        if (_softwareCatalog is not null)
        {
            _softwareCatalog.IconsUpdated -= OnCatalogIconsUpdated;
        }

        CancelBuildPolling();
        CancelTemplateBuildPolling();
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
            OpenStoreAfterCreateTemplate = false;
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
        if (IsTemplateBuilding)
        {
            return;
        }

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
            if (IsElevationRequired(response))
            {
                AppDiagnostics.Info("Library", $"CreateTemplate elevation prompt was cancelled for '{name}'.");
                ShowToast(Loc.Instance.LibraryTabTemplates, Loc.Instance.CommonElevationCancelled);
                return;
            }

            AppDiagnostics.Warning("Library", $"CreateTemplate failed for '{name}': {response.ErrorMessage}");
            _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
            return;
        }

        bool shouldOpenStoreAfterCreate = OpenStoreAfterCreateTemplate;
        NewTemplateName = string.Empty;
        NewTemplateDescription = string.Empty;
        OpenStoreAfterCreateTemplate = false;
        IsCreateTemplateOpen = false;
        _openStoreAfterActiveTemplateBuild = shouldOpenStoreAfterCreate;

        if (response.TemplateBuildProgress is BuildProgressInfo progress)
        {
            string targetName = !string.IsNullOrWhiteSpace(progress.TargetName) ? progress.TargetName : name;
            if (string.Equals(_completedTemplateBuildOperationId, progress.OperationId, StringComparison.Ordinal))
            {
                _completedTemplateBuildOperationId = null;
            }

            _activeTemplateBuildOperationId = progress.OperationId;
            _activeTemplateBuildName = targetName;
            TemplateBuildTargetName = targetName;
            IsCancelingTemplateBuild = false;

            if (!progress.IsCompleted)
            {
                IsTemplateBuilding = true;
                ApplyTemplateBuildProgress(progress, response.State);
                _ = PollTemplateBuildProgressAsync(progress.OperationId, targetName, initiatedByCreate: true);
                return;
            }

            await HandleTemplateBuildCompletedAsync(
                progress,
                targetName,
                response.State,
                response.Template,
                wasUserCanceled: false,
                shouldRefreshState: true);
            return;
        }

        string createdName = response.Template?.Name ?? name;
        ShowToast(Loc.Instance.LibraryTabTemplates, Loc.FormatApp("Library.TemplateBuildReadyDraftToastFormat", createdName));
        await _refreshStateAsync();
        if (shouldOpenStoreAfterCreate && response.Template is not null)
        {
            _openStoreAfterActiveTemplateBuild = false;
            _openSoftwareStoreForTemplate?.Invoke(response.Template.Id, false);
        }
    }

    [RelayCommand]
    private async Task CancelTemplateBuildAsync()
    {
        if (!CanCancelTemplateBuild)
        {
            return;
        }

        IsCancelingTemplateBuild = true;
        try
        {
            string? operationId = _activeTemplateBuildOperationId ?? _lastTemplateBuildProgress?.OperationId;
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.CancelTemplateBuild,
                    Name: operationId));

            if (!response.Success)
            {
                IsCancelingTemplateBuild = false;
                if (IsElevationRequired(response))
                {
                    AppDiagnostics.Info("Library", $"CancelTemplateBuild elevation prompt was cancelled for op='{operationId}'.");
                    ShowToast(Loc.Instance.LibraryTabTemplates, Loc.Instance.CommonElevationCancelled);
                    return;
                }

                AppDiagnostics.Warning("Library", $"CancelTemplateBuild failed for op='{operationId}': {response.ErrorMessage}");
                ShowToast(
                    Loc.Instance.LibraryTabTemplates,
                    response.ErrorMessage ?? Loc.Instance.CommonError,
                    ToastSeverity.Error);
                return;
            }

            if (response.TemplateBuildProgress is BuildProgressInfo progress)
            {
                if (progress.IsCompleted)
                {
                    CancelTemplateBuildPolling();
                    string fallbackName = !string.IsNullOrWhiteSpace(progress.TargetName)
                        ? progress.TargetName
                        : (_activeTemplateBuildName ?? TemplateBuildTargetName);
                    await HandleTemplateBuildCompletedAsync(
                        progress,
                        fallbackName,
                        response.State,
                        response.Template,
                        wasUserCanceled: true,
                        shouldRefreshState: true);
                }
                else
                {
                    ApplyTemplateBuildProgress(progress, response.State);
                }
            }
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Library", $"CancelTemplateBuild error: {ex.Message}", ex);
            IsCancelingTemplateBuild = false;
            ShowToast(Loc.Instance.LibraryTabTemplates, ex.Message, ToastSeverity.Error);
        }
    }

    [RelayCommand]
    private void OpenSoftwareStore(TemplateItemViewModel? template)
    {
        if (template is null || !template.CanOpenSoftwareModal)
        {
            return;
        }

        if (_openSoftwareStoreForTemplate is not null)
        {
            _openSoftwareStoreForTemplate(template.Id, template.DependentSandboxCount > 0);
            return;
        }

        if (template.CanEdit)
        {
            _ = StartMaintenanceAsync(template);
        }
    }

    public async Task StartMaintenanceByIdAsync(string templateId)
    {
        int idx = FindTemplateIndex(templateId);
        if (idx >= 0)
        {
            await StartMaintenanceAsync(Templates[idx]);
        }
    }

    public async Task<SoftwareTemplateRecord?> CloneTemplateByIdAsync(string templateId)
    {
        int idx = FindTemplateIndex(templateId);
        if (idx < 0)
        {
            return null;
        }

        TemplateItemViewModel template = Templates[idx];
        if (!template.CanClone)
        {
            return null;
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
                if (IsElevationRequired(response))
                {
                    ShowToast(template.Name, Loc.Instance.CommonElevationCancelled);
                    return null;
                }

                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return null;
            }

            string clonedName = response.Template?.Name ?? template.Name;
            ShowToast(clonedName, Loc.FormatApp("Library.ClonedTemplateStatus", clonedName));
            await _refreshStateAsync();
            return response.Template;
        }
        finally
        {
            template.BusyAction = TemplateBusyAction.None;
            ActivityStatusChanged?.Invoke();
        }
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
                if (IsElevationRequired(response))
                {
                    AppDiagnostics.Info("Library", $"StartTemplateMaintenance elevation prompt was cancelled for '{template.Id}'.");
                    ShowToast(template.Name, Loc.Instance.CommonElevationCancelled);
                    return;
                }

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
                if (IsElevationRequired(response))
                {
                    AppDiagnostics.Info("Library", $"CloneTemplate elevation prompt was cancelled for '{template.Id}'.");
                    ShowToast(template.Name, Loc.Instance.CommonElevationCancelled);
                    return;
                }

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
            if (IsElevationRequired(response))
            {
                AppDiagnostics.Info("Library", $"SealTemplate elevation prompt was cancelled for '{templateId}'.");
                string cancelledTitle = string.IsNullOrWhiteSpace(fallbackName)
                    ? Loc.Instance.LibraryTabTemplates
                    : fallbackName;
                ShowToast(cancelledTitle, Loc.Instance.CommonElevationCancelled);
                return;
            }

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
                if (IsElevationRequired(response))
                {
                    AppDiagnostics.Info("Library", $"SealTemplate elevation prompt was cancelled for '{template.Id}'.");
                    ShowToast(template.Name, Loc.Instance.CommonElevationCancelled);
                    return;
                }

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
                if (IsElevationRequired(response))
                {
                    AppDiagnostics.Info("Library", $"InspectIso elevation prompt was cancelled for '{path}'.");
                    ShowToast(Loc.Instance.LibraryTabBaseImages, Loc.Instance.CommonElevationCancelled);
                    return;
                }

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
        _isStartingBuild = true;
        IsBuilding = true;
        ActivityStatusChanged?.Invoke();

        var request = new BuildBaseImageRequest(
            IsoPath: isoPath,
            ImageIndex: edition.ImageIndex,
            Name: name);

        AppDiagnostics.Debug("Library", $"Starting base image build '{name}' from '{isoPath}' index={edition.ImageIndex}.");
        IpcResponse response;
        try
        {
            response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.BuildBaseImage, BuildBaseImage: request));
        }
        finally
        {
            _isStartingBuild = false;
        }

        if (!response.Success)
        {
            IsBuilding = false;
            BuildProgressStage = string.Empty;
            ActivityStatusChanged?.Invoke();
            if (IsElevationRequired(response))
            {
                AppDiagnostics.Info("Library", $"BuildBaseImage elevation prompt was cancelled for '{name}'.");
                ShowToast(Loc.Instance.LibraryTabBaseImages, Loc.Instance.CommonElevationCancelled);
                return;
            }

            AppDiagnostics.Warning("Library", $"BuildBaseImage failed for '{name}': {response.ErrorMessage}");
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
            if (string.Equals(_completedBuildOperationId, progress.OperationId, StringComparison.Ordinal))
            {
                _completedBuildOperationId = null;
            }

            _activeBuildOperationId = progress.OperationId;
            if (!progress.IsCompleted)
            {
                IsBuilding = true;
                ApplyBuildProgress(progress);
                await PollBuildProgressAsync(progress.OperationId, initiatedByBuild: true);
                return;
            }

            ApplyBuildProgress(progress);
            await HandleBuildCompletedAsync(progress, shouldRefreshState: true);
            return;
        }

        ClearBuildProgress();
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
                if (IsElevationRequired(response))
                {
                    AppDiagnostics.Info("Library", $"DeleteTemplate elevation prompt was cancelled for '{template.Id}'.");
                    ShowToast(template.Name, Loc.Instance.CommonElevationCancelled);
                    return;
                }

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
                if (IsElevationRequired(response))
                {
                    AppDiagnostics.Info("Library", $"DeleteBaseImage elevation prompt was cancelled for '{image.Id}'.");
                    ShowToast(image.Name, Loc.Instance.CommonElevationCancelled);
                    return;
                }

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

    private async Task PollBuildProgressAsync(string operationId, bool initiatedByBuild)
    {
        var cts = new CancellationTokenSource();
        CancelBuildPolling();
        _buildPollCts = cts;
        _buildPollInitiatedByBuild = initiatedByBuild;
        CancellationToken ct = cts.Token;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(BaseImageBuildPollInterval, ct);
                IpcResponse pollResponse = await _backend.SendAsync(
                    new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.GetBuildProgress, Name: operationId),
                    ct);

                if (!pollResponse.Success)
                {
                    AppDiagnostics.Warning("Library", $"GetBuildProgress failed for op='{operationId}': {pollResponse.ErrorMessage}");
                    ClearBuildProgress();
                    _showErrorDialog(pollResponse.ErrorMessage ?? Loc.Instance.CommonError);
                    break;
                }

                if (pollResponse.BuildProgress is BuildProgressInfo progress)
                {
                    if (progress.IsCompleted)
                    {
                        await HandleBuildCompletedAsync(progress, shouldRefreshState: true);
                        break;
                    }

                    ApplyBuildProgress(progress);
                }
                else
                {
                    ClearBuildProgress();
                    await _refreshStateAsync();
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Library", $"PollBuildProgressAsync failed for op='{operationId}': {ex.Message}", ex);
            if (!ct.IsCancellationRequested)
            {
                ClearBuildProgress();
                ShowToast(Loc.Instance.LibraryTabBaseImages, ex.Message, ToastSeverity.Error);
            }
        }
        finally
        {
            if (ReferenceEquals(_buildPollCts, cts))
            {
                _buildPollCts = null;
                _buildPollInitiatedByBuild = false;
            }

            cts.Dispose();
        }
    }

    private async Task HandleBuildCompletedAsync(BuildProgressInfo progress, bool shouldRefreshState)
    {
        if (!string.IsNullOrWhiteSpace(_activeBuildOperationId)
            && !string.IsNullOrWhiteSpace(progress.OperationId)
            && !string.Equals(_activeBuildOperationId, progress.OperationId, StringComparison.Ordinal))
        {
            return;
        }

        bool alreadyHandled = !string.IsNullOrWhiteSpace(progress.OperationId)
            && string.Equals(_completedBuildOperationId, progress.OperationId, StringComparison.Ordinal);
        if (!string.IsNullOrWhiteSpace(progress.OperationId))
        {
            _completedBuildOperationId = progress.OperationId;
        }

        ClearBuildProgress();

        if (alreadyHandled)
        {
            return;
        }

        if (!string.IsNullOrWhiteSpace(progress.ErrorMessage))
        {
            AppDiagnostics.Error("Library", $"Base image build op='{progress.OperationId}' failed: {progress.ErrorMessage}");
            _showErrorDialog(progress.ErrorMessage);
        }
        else
        {
            AppDiagnostics.Debug("Library", $"Base image build op='{progress.OperationId}' completed.");
            ShowToast(Loc.Instance.LibraryTabBaseImages, Loc.Instance.LibraryBuildCompleted);
        }

        if (shouldRefreshState)
        {
            await _refreshStateAsync();
        }
    }

    private void ClearBuildProgress()
    {
        _lastBuildProgress = null;
        _activeBuildOperationId = null;
        IsBuilding = false;
        BuildProgressStage = string.Empty;
        BuildProgressPercent = 0;
        BuildSteps.Clear();
        OnPropertyChanged(nameof(HasBuildSteps));
        ActivityStatusChanged?.Invoke();
    }

    private void CancelBuildPolling()
    {
        CancellationTokenSource? cts = _buildPollCts;
        _buildPollCts = null;
        _buildPollInitiatedByBuild = false;
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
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
        HashSet<string> completedKeys = new(StringComparer.OrdinalIgnoreCase);

        if (progress.CompletedSteps is { Count: > 0 })
        {
            for (int i = 0; i < progress.CompletedSteps.Count; i++)
            {
                BuildStepProgress step = progress.CompletedSteps[i];
                if (!string.IsNullOrWhiteSpace(step.StepKey))
                {
                    completedKeys.Add(step.StepKey);
                }

                desired.Add((step.StepKey, step.Args, step.Label, true));
            }
        }

        if (!progress.IsCompleted && (!string.IsNullOrWhiteSpace(progress.StageKey) || !string.IsNullOrWhiteSpace(progress.Stage)))
        {
            bool alreadyCompleted = !string.IsNullOrWhiteSpace(progress.StageKey)
                && completedKeys.Contains(progress.StageKey);
            if (!alreadyCompleted)
            {
                desired.Add((progress.StageKey, progress.StageArgs, progress.Stage, false));
            }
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

    private async Task PollTemplateBuildProgressAsync(
        string operationId,
        string fallbackTargetName,
        bool initiatedByCreate)
    {
        var cts = new CancellationTokenSource();
        CancelTemplateBuildPolling();
        _templateBuildPollCts = cts;
        _templateBuildPollInitiatedByCreate = initiatedByCreate;
        CancellationToken ct = cts.Token;

        try
        {
            while (!ct.IsCancellationRequested)
            {
                await Task.Delay(TemplateBuildPollInterval, ct);
                IpcResponse pollResponse = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.GetTemplateBuildProgress,
                        Name: operationId),
                    ct);

                if (!pollResponse.Success)
                {
                    AppDiagnostics.Warning("Library", $"GetTemplateBuildProgress failed for op='{operationId}': {pollResponse.ErrorMessage}");
                    ClearTemplateBuildProgress();
                    ShowToast(
                        Loc.Instance.LibraryTabTemplates,
                        pollResponse.ErrorMessage ?? Loc.Instance.CommonError,
                        ToastSeverity.Error);
                    break;
                }

                if (pollResponse.TemplateBuildProgress is BuildProgressInfo progress)
                {
                    if (progress.IsCompleted)
                    {
                        await HandleTemplateBuildCompletedAsync(
                            progress,
                            fallbackTargetName,
                            pollResponse.State,
                            pollResponse.Template,
                            wasUserCanceled: false,
                            shouldRefreshState: true);
                        break;
                    }

                    ApplyTemplateBuildProgress(progress, pollResponse.State);
                }
                else
                {
                    ClearTemplateBuildProgress();
                    await _refreshStateAsync();
                    break;
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Library", $"PollTemplateBuildProgressAsync failed for op='{operationId}': {ex.Message}", ex);
            if (!ct.IsCancellationRequested)
            {
                ClearTemplateBuildProgress();
                ShowToast(Loc.Instance.LibraryTabTemplates, ex.Message, ToastSeverity.Error);
            }
        }
        finally
        {
            if (ReferenceEquals(_templateBuildPollCts, cts))
            {
                _templateBuildPollCts = null;
                _templateBuildPollInitiatedByCreate = false;
            }

            cts.Dispose();
        }
    }

    private async Task HandleTemplateBuildCompletedAsync(
        BuildProgressInfo progress,
        string fallbackTargetName,
        SandvisorStateDocument? latestState,
        SoftwareTemplateRecord? createdTemplate,
        bool wasUserCanceled = false,
        bool shouldRefreshState = true)
    {
        bool alreadyHandled = !string.IsNullOrWhiteSpace(progress.OperationId)
            && string.Equals(_completedTemplateBuildOperationId, progress.OperationId, StringComparison.Ordinal);
        if (!string.IsNullOrWhiteSpace(progress.OperationId))
        {
            _completedTemplateBuildOperationId = progress.OperationId;
        }

        bool isCanceled = wasUserCanceled
            || IsCancelingTemplateBuild
            || string.Equals(progress.StageKey, "BuildStep.TemplateCanceled", StringComparison.OrdinalIgnoreCase)
            || string.Equals(progress.StageKey, "BuildStep.Canceled", StringComparison.OrdinalIgnoreCase);

        string displayName = createdTemplate?.Name
            ?? (!string.IsNullOrWhiteSpace(progress.TargetName) ? progress.TargetName : fallbackTargetName);

        bool shouldOpenStoreOnSuccess = _openStoreAfterActiveTemplateBuild;
        ClearTemplateBuildProgress();

        if (alreadyHandled)
        {
            return;
        }

        if (isCanceled)
        {
            AppDiagnostics.Info("Library", $"Template build op='{progress.OperationId}' canceled.");
            ShowToast(Loc.Instance.LibraryTabTemplates, Loc.Instance.LibraryTemplateBuildCanceledToast);
            if (shouldRefreshState)
            {
                await _refreshStateAsync();
            }

            return;
        }

        bool isFailedStage = string.Equals(progress.StageKey, "BuildStep.TemplateFailed", StringComparison.OrdinalIgnoreCase)
            || string.Equals(progress.StageKey, "BuildStep.Failed", StringComparison.OrdinalIgnoreCase);

        if (!string.IsNullOrWhiteSpace(progress.ErrorMessage) || isFailedStage)
        {
            string errorText = !string.IsNullOrWhiteSpace(progress.ErrorMessage)
                ? progress.ErrorMessage
                : SandvisorLocalizer.FormatOrFallback(progress.StageKey, progress.StageArgs, progress.Stage);
            if (string.IsNullOrWhiteSpace(errorText))
            {
                errorText = Loc.Instance.CommonError;
            }

            AppDiagnostics.Error("Library", $"Template build op='{progress.OperationId}' failed: {errorText}");
            string toastTitle = !string.IsNullOrWhiteSpace(displayName)
                ? displayName
                : Loc.Instance.LibraryTabTemplates;
            ShowToast(toastTitle, errorText, ToastSeverity.Error);
            if (shouldRefreshState)
            {
                await _refreshStateAsync();
            }

            return;
        }

        AppDiagnostics.Debug("Library", $"Template build op='{progress.OperationId}' completed for '{displayName}'.");
        string toastBody = !string.IsNullOrWhiteSpace(displayName)
            ? Loc.FormatApp("Library.TemplateBuildReadyDraftToastFormat", displayName)
            : Loc.Instance.LibraryTemplateBuildReadyFallback;
        ShowToast(Loc.Instance.LibraryTabTemplates, toastBody);

        if (latestState is not null)
        {
            _lastState = latestState;
        }

        if (shouldRefreshState)
        {
            await _refreshStateAsync();
        }

        if (shouldOpenStoreOnSuccess)
        {
            string? targetId = createdTemplate?.Id;
            if (string.IsNullOrWhiteSpace(targetId) && _lastState is not null)
            {
                for (int i = _lastState.Templates.Count - 1; i >= 0; i--)
                {
                    if (string.Equals(_lastState.Templates[i].Name, displayName, StringComparison.Ordinal))
                    {
                        targetId = _lastState.Templates[i].Id;
                        break;
                    }
                }
            }

            if (!string.IsNullOrWhiteSpace(targetId))
            {
                _openSoftwareStoreForTemplate?.Invoke(targetId, false);
            }
        }
    }

    private void OnCatalogIconsUpdated()
    {
        RefreshAllTemplateSoftwareIcons();
    }

    private void RefreshAllTemplateSoftwareIcons()
    {
        for (int i = 0; i < Templates.Count; i++)
        {
            Templates[i].RefreshSoftwareIcons(_softwareCatalog);
        }
    }

    private void ApplySoftwareJobToTemplateItem(TemplateItemViewModel item)
    {
        if (_activeSoftwareJob is { IsRunning: true } job
            && string.Equals(job.TemplateId, item.Id, StringComparison.OrdinalIgnoreCase))
        {
            int done = 0;
            for (int i = 0; i < job.Items.Count; i++)
            {
                if (job.Items[i].Status is TemplateSoftwareJobItemStatus.Succeeded
                    or TemplateSoftwareJobItemStatus.AlreadyUpToDate
                    or TemplateSoftwareJobItemStatus.Failed
                    or TemplateSoftwareJobItemStatus.Canceled)
                {
                    done++;
                }
            }

            item.HasActiveSoftwareJob = true;
            item.ActiveSoftwareJobSummary = job.Items.Count > 0
                ? Loc.FormatApp("SoftwareStore.RowInstallingProgressFormat", done, job.Items.Count)
                : Loc.Instance.SoftwareStoreInstallingStatus;
        }
        else
        {
            item.HasActiveSoftwareJob = false;
            item.ActiveSoftwareJobSummary = null;
        }
    }

    private void ClearTemplateBuildProgress()
    {
        _openStoreAfterActiveTemplateBuild = false;
        _lastTemplateBuildProgress = null;
        _activeTemplateBuildOperationId = null;
        _activeTemplateBuildName = null;
        IsCancelingTemplateBuild = false;
        IsTemplateBuilding = false;
        TemplateBuildTargetName = string.Empty;
        TemplateBuildProgressStage = string.Empty;
        TemplateBuildProgressPercent = 0;
        TemplateBuildSteps.Clear();
        OnPropertyChanged(nameof(HasTemplateBuildSteps));
        OnPropertyChanged(nameof(TemplateBuildProgressTitle));
        ActivityStatusChanged?.Invoke();
    }

    private void CancelTemplateBuildPolling()
    {
        CancellationTokenSource? cts = _templateBuildPollCts;
        _templateBuildPollCts = null;
        _templateBuildPollInitiatedByCreate = false;
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }
        }
    }

    public async Task<bool> RenameTemplateAsync(TemplateItemViewModel? template, string newName)
    {
        if (template is null || !template.CanRename)
        {
            return false;
        }

        if (!ResourceNameValidator.TryNormalize(newName, out string trimmed))
        {
            return false;
        }

        if (string.Equals(trimmed, template.Name, StringComparison.Ordinal))
        {
            return true;
        }

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.RenameTemplate,
                TemplateId: template.Id,
                Name: trimmed));

        if (!response.Success)
        {
            if (IsElevationRequired(response))
            {
                AppDiagnostics.Info("Library", $"RenameTemplate elevation prompt was cancelled for '{template.Id}'.");
                ShowToast(template.Name, Loc.Instance.CommonElevationCancelled);
                return false;
            }

            AppDiagnostics.Warning("Library", $"RenameTemplate failed for '{template.Id}': {response.ErrorMessage}");
            ShowToast(
                Loc.Instance.DialogErrorTitle,
                response.ErrorMessage ?? Loc.Instance.CommonError,
                ToastSeverity.Error);
            return false;
        }

        SoftwareTemplateRecord updated = response.Template ?? template.Record with { Name = trimmed };
        template.Record = updated;
        ShowToast(updated.Name, Loc.FormatApp("Common.RenamedStatus", updated.Name));
        await _refreshStateAsync();
        return true;
    }

    public async Task<bool> RenameBaseImageAsync(BaseImageItemViewModel? baseImage, string newName)
    {
        if (baseImage is null || !baseImage.CanRename)
        {
            return false;
        }

        if (!ResourceNameValidator.TryNormalize(newName, out string trimmed))
        {
            return false;
        }

        if (string.Equals(trimmed, baseImage.Name, StringComparison.Ordinal))
        {
            return true;
        }

        IpcResponse response = await _backend.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.RenameBaseImage,
                BaseImageId: baseImage.Id,
                Name: trimmed));

        if (!response.Success)
        {
            if (IsElevationRequired(response))
            {
                AppDiagnostics.Info("Library", $"RenameBaseImage elevation prompt was cancelled for '{baseImage.Id}'.");
                ShowToast(baseImage.Name, Loc.Instance.CommonElevationCancelled);
                return false;
            }

            AppDiagnostics.Warning("Library", $"RenameBaseImage failed for '{baseImage.Id}': {response.ErrorMessage}");
            ShowToast(
                Loc.Instance.DialogErrorTitle,
                response.ErrorMessage ?? Loc.Instance.CommonError,
                ToastSeverity.Error);
            return false;
        }

        BaseImageRecord updated = response.BaseImage ?? baseImage.Record with { Name = trimmed };
        baseImage.Record = updated;
        ShowToast(updated.Name, Loc.FormatApp("Common.RenamedStatus", updated.Name));
        await _refreshStateAsync();
        return true;
    }

    private void ShowToast(string title, string body, ToastSeverity severity = ToastSeverity.Info)
    {
        _showToast(title, body, severity);
    }

    private static bool IsElevationRequired(IpcResponse response)
    {
        return string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase);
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
            names[i] = templates[i].Name;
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
