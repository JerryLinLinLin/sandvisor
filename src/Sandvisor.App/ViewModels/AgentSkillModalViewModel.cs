using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Skills;

namespace Sandvisor.App.ViewModels;

public sealed partial class InstalledHarnessBadgeItem : ObservableObject
{
    public InstalledHarnessBadgeItem(
        string harnessId,
        string displayName,
        string status,
        string? installedVersion,
        string currentVersion)
    {
        HarnessId = harnessId;
        DisplayName = displayName;
        Status = status;
        InstalledVersion = installedVersion;
        CurrentVersion = currentVersion;
        HasAttention = string.Equals(status, "outdated", StringComparison.OrdinalIgnoreCase)
            || string.Equals(status, "modified", StringComparison.OrdinalIgnoreCase);
        RefreshLocalization();
    }

    public string HarnessId { get; }

    public string DisplayName { get; }

    public string Status { get; }

    public string? InstalledVersion { get; }

    public string CurrentVersion { get; }

    public bool HasAttention { get; }

    [ObservableProperty]
    public partial string TooltipText { get; set; } = string.Empty;

    public void RefreshLocalization()
    {
        if (string.Equals(Status, "outdated", StringComparison.OrdinalIgnoreCase))
        {
            TooltipText = $"{DisplayName} (v{InstalledVersion ?? "?"} \u2192 v{CurrentVersion})";
            return;
        }

        if (string.Equals(Status, "modified", StringComparison.OrdinalIgnoreCase))
        {
            TooltipText = $"{DisplayName} ({Loc.Instance.AgentSkillStatusModified})";
            return;
        }

        TooltipText = $"{DisplayName} (v{InstalledVersion ?? CurrentVersion})";
    }
}

public sealed partial class AgentSkillHarnessItemViewModel : ObservableObject
{
    public AgentSkillHarnessItemViewModel(
        HarnessSkillStatus status,
        bool isSelected)
    {
        Harness = status.Harness;
        HarnessId = status.Harness.Id;
        DisplayName = status.Harness.DisplayName;
        TargetDirectory = status.TargetDirectory;
        DisplayPath = status.DisplayPath;
        IsDetected = status.HarnessDetected;
        Status = status.Status;
        InstalledVersion = status.InstalledVersion;
        CurrentVersion = status.CurrentVersion;
        SharedWithHarnesses = status.SharedWithHarnesses ?? [];
        IsSelected = isSelected;
        RefreshLocalizedFields();
    }

    public HarnessDefinition Harness { get; }

    public string HarnessId { get; }

    public string DisplayName { get; }

    public string TargetDirectory { get; }

    public string DisplayPath { get; }

    public bool IsDetected { get; }

    public string Status { get; }

    public string? InstalledVersion { get; }

    public string CurrentVersion { get; }

    public IReadOnlyList<string> SharedWithHarnesses { get; }

    public bool HasSharedTarget => SharedWithHarnesses.Count > 0;

    public bool IsInstalledLike => Status is "installed" or "outdated" or "modified";

    public bool IsInstalled => string.Equals(Status, "installed", StringComparison.OrdinalIgnoreCase);

    public bool IsOutdated => string.Equals(Status, "outdated", StringComparison.OrdinalIgnoreCase);

    public bool IsModified => string.Equals(Status, "modified", StringComparison.OrdinalIgnoreCase);

    public bool IsUnmanaged => string.Equals(Status, "unmanaged", StringComparison.OrdinalIgnoreCase);

    public bool IsInaccessible => string.Equals(Status, "inaccessible", StringComparison.OrdinalIgnoreCase);

    public bool IsNotInstalled => string.Equals(Status, "not-installed", StringComparison.OrdinalIgnoreCase);

    public bool CanToggle => !IsInaccessible;

    public bool HasInfoTip => !string.IsNullOrEmpty(InfoTipText);

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSharedHighlighted))]
    [NotifyPropertyChangedFor(nameof(ShowSharedAgentsBadge))]
    public partial bool IsSelected { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsSharedHighlighted))]
    [NotifyPropertyChangedFor(nameof(ShowSharedAgentsBadge))]
    public partial bool IsProjectScope { get; set; }

    [ObservableProperty]
    public partial bool IsForceOverwriteArmed { get; set; }

    [ObservableProperty]
    public partial bool ShowStatusIndicator { get; set; }

    [ObservableProperty]
    public partial bool HasStatusDot { get; set; }

    [ObservableProperty]
    public partial bool IsDotOn { get; set; }

    [ObservableProperty]
    public partial bool IsDotWarn { get; set; }

    [ObservableProperty]
    public partial bool IsDotDanger { get; set; }

    [ObservableProperty]
    public partial string StatusText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsInstalledStatusText { get; set; }

    [ObservableProperty]
    public partial bool IsWarningStatusText { get; set; }

    [ObservableProperty]
    public partial bool IsDangerStatusText { get; set; }

    [ObservableProperty]
    public partial bool ShowPendingTag { get; set; }

    [ObservableProperty]
    public partial string PendingTagText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial bool IsPendingInstall { get; set; }

    [ObservableProperty]
    public partial bool IsPendingRemove { get; set; }

    [ObservableProperty]
    public partial bool IsPendingOverwrite { get; set; }

    [ObservableProperty]
    public partial string PathTooltipText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasInfoTip))]
    public partial string? InfoTipText { get; set; }

    public bool IsSharedHighlighted => IsProjectScope && HasSharedTarget && IsSelected;

    public bool ShowSharedAgentsBadge => IsSharedHighlighted
        && !string.Equals(HarnessId, HarnessRegistry.UniversalHarnessId, StringComparison.OrdinalIgnoreCase);

    public bool MatchesQuery(string query)
    {
        if (string.IsNullOrWhiteSpace(query))
        {
            return true;
        }

        if (DisplayName.Contains(query, StringComparison.OrdinalIgnoreCase)
            || HarnessId.Contains(query, StringComparison.OrdinalIgnoreCase)
            || DisplayPath.Contains(query, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        for (int i = 0; i < Harness.Aliases.Count; i++)
        {
            if (Harness.Aliases[i].Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        for (int i = 0; i < Harness.SearchKeywords.Count; i++)
        {
            if (Harness.SearchKeywords[i].Contains(query, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public void RefreshLocalizedFields()
    {
        Loc loc = Loc.Instance;
        PathTooltipText = Loc.FormatApp("AgentSkill.RowPathTooltipFormat", DisplayPath);
        InfoTipText = HarnessId switch
        {
            HarnessRegistry.DevinHarnessId => loc.AgentSkillDevinTip,
            HarnessRegistry.UniversalHarnessId => loc.AgentSkillUniversalTip,
            _ => null,
        };
        UpdateStatusPresentation();
    }

    partial void OnIsSelectedChanged(bool value)
    {
        UpdateStatusPresentation();
    }

    partial void OnIsForceOverwriteArmedChanged(bool value)
    {
        UpdateStatusPresentation();
    }

    private void UpdateStatusPresentation()
    {
        Loc loc = Loc.Instance;

        ShowStatusIndicator = false;
        HasStatusDot = false;
        IsDotOn = false;
        IsDotWarn = false;
        IsDotDanger = false;
        StatusText = string.Empty;
        IsInstalledStatusText = false;
        IsWarningStatusText = false;
        IsDangerStatusText = false;

        ShowPendingTag = false;
        PendingTagText = string.Empty;
        IsPendingInstall = false;
        IsPendingRemove = false;
        IsPendingOverwrite = false;

        if (IsInaccessible)
        {
            ShowStatusIndicator = true;
            HasStatusDot = true;
            IsDotDanger = true;
            IsDangerStatusText = true;
            StatusText = loc.AgentSkillStatusInaccessible;
            return;
        }

        if (IsNotInstalled)
        {
            if (IsSelected)
            {
                ShowPendingTag = true;
                IsPendingInstall = true;
                PendingTagText = loc.AgentSkillPendingInstallTag;
            }

            return;
        }

        if (IsInstalledLike && !IsSelected)
        {
            ShowPendingTag = true;
            IsPendingRemove = true;
            PendingTagText = loc.AgentSkillPendingRemoveTag;
            return;
        }

        if ((IsModified || IsUnmanaged) && IsSelected && IsForceOverwriteArmed)
        {
            ShowPendingTag = true;
            IsPendingOverwrite = true;
            PendingTagText = loc.AgentSkillPendingOverwriteTag;
            return;
        }

        ShowStatusIndicator = true;
        HasStatusDot = true;
        if (IsInstalled)
        {
            IsDotOn = true;
            IsInstalledStatusText = true;
            StatusText = $"v{InstalledVersion ?? CurrentVersion}";
        }
        else if (IsOutdated)
        {
            IsDotWarn = true;
            IsWarningStatusText = true;
            StatusText = $"v{InstalledVersion ?? "?"} \u2192 v{CurrentVersion}";
        }
        else if (IsModified)
        {
            IsDotWarn = true;
            IsWarningStatusText = true;
            StatusText = loc.AgentSkillStatusModified;
        }
        else if (IsUnmanaged)
        {
            IsDotWarn = true;
            IsWarningStatusText = true;
            StatusText = loc.AgentSkillStatusUnmanaged;
        }
    }
}

public sealed partial class AgentSkillModalViewModel : ObservableObject
{
    private readonly Func<AgentSkillEnvironment> _environmentFactory;
    private readonly Action<string, string> _showToast;
    private readonly Action<string> _showErrorDialog;
    private readonly Func<Task> _onAppliedAsync;
    private readonly Action _closeModal;

    private readonly List<AgentSkillHarnessItemViewModel> _allItems = [];
    private int _inspectGeneration;

    public AgentSkillModalViewModel(
        Func<AgentSkillEnvironment> environmentFactory,
        ShellUiCallbacks ui,
        Func<Task> onAppliedAsync,
        Action closeModal)
    {
        ArgumentNullException.ThrowIfNull(ui);

        _environmentFactory = environmentFactory;
        _showToast = ui.ShowInfoToast;
        _showErrorDialog = ui.ShowErrorDialog;
        _onAppliedAsync = onAppliedAsync;
        _closeModal = closeModal;
    }

    public ObservableCollection<AgentSkillHarnessItemViewModel> DetectedItems { get; } = [];

    public ObservableCollection<AgentSkillHarnessItemViewModel> OtherItems { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsGlobalScope))]
    [NotifyPropertyChangedFor(nameof(IsProjectScope))]
    [NotifyPropertyChangedFor(nameof(CanApply))]
    public partial SkillInstallScope SelectedScope { get; set; } = SkillInstallScope.Global;

    public bool IsGlobalScope => SelectedScope == SkillInstallScope.Global;

    public bool IsProjectScope => SelectedScope == SkillInstallScope.Project;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasProjectDirectory))]
    [NotifyPropertyChangedFor(nameof(ProjectDirectoryDisplay))]
    [NotifyPropertyChangedFor(nameof(CanApply))]
    public partial string ProjectDirectory { get; set; } = string.Empty;

    public bool HasProjectDirectory => !string.IsNullOrWhiteSpace(ProjectDirectory);

    public string ProjectDirectoryDisplay => HasProjectDirectory
        ? ProjectDirectory
        : Loc.Instance.AgentSkillProjectFolderPlaceholder;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSearchQuery))]
    public partial string SearchQuery { get; set; } = string.Empty;

    public bool HasSearchQuery => !string.IsNullOrWhiteSpace(SearchQuery);

    [ObservableProperty]
    public partial bool ShowUndetected { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanApply))]
    public partial bool ForceOverwriteModified { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInteract))]
    [NotifyPropertyChangedFor(nameof(CanApply))]
    public partial bool IsLoading { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInteract))]
    [NotifyPropertyChangedFor(nameof(CanApply))]
    public partial bool IsApplying { get; set; }

    public bool CanInteract => !IsLoading && !IsApplying;

    [ObservableProperty]
    public partial bool HasDetectedItems { get; set; }

    [ObservableProperty]
    public partial bool HasOtherItems { get; set; }

    [ObservableProperty]
    public partial bool ShowOtherToggle { get; set; }

    [ObservableProperty]
    public partial bool ShowOtherSectionHeader { get; set; }

    [ObservableProperty]
    public partial bool IsOtherListVisible { get; set; }

    [ObservableProperty]
    public partial bool ShowZeroDetectedInfoTip { get; set; }

    [ObservableProperty]
    public partial bool HasNoSearchMatches { get; set; }

    [ObservableProperty]
    public partial bool ShowForceOverwriteOption { get; set; }

    [ObservableProperty]
    public partial bool HasDetectedForQuickSelect { get; set; }

    [ObservableProperty]
    public partial string DetectedHeaderText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string OtherHeaderText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string OtherToggleText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string SelectDetectedText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string DeltaSummaryText { get; set; } = string.Empty;

    [ObservableProperty]
    public partial string PrimaryActionText { get; set; } = string.Empty;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanApply))]
    public partial bool HasPendingChanges { get; set; }

    public bool CanApply => CanInteract
        && HasPendingChanges
        && (IsGlobalScope || HasProjectDirectory);

    public async Task OpenAsync()
    {
        if (IsApplying)
        {
            return;
        }

        SearchQuery = string.Empty;
        ShowUndetected = false;
        ForceOverwriteModified = false;
        SelectedScope = SkillInstallScope.Global;
        await InspectTargetsAsync();
    }

    public async Task SetProjectDirectoryAsync(string rawFolderPath)
    {
        AgentSkillEnvironment env = _environmentFactory();
        try
        {
            string validated = SkillPathSecurity.ValidateSafeProjectDirectory(
                rawFolderPath,
                Environment.CurrentDirectory,
                env.UserProfileDirectory);
            ProjectDirectory = validated;
            ForceOverwriteModified = false;
            ShowUndetected = false;
            if (SelectedScope == SkillInstallScope.Project)
            {
                await InspectTargetsAsync();
            }
        }
        catch (SkillOperationException ex)
        {
            _showToast(Loc.Instance.AgentSkillInvalidProjectDirTitle, ex.Message);
        }
    }

    public void RefreshLocalization()
    {
        for (int i = 0; i < _allItems.Count; i++)
        {
            _allItems[i].RefreshLocalizedFields();
        }

        OnPropertyChanged(nameof(ProjectDirectoryDisplay));
        RebuildVisibleGroups();
        RecomputeDelta();
    }

    [RelayCommand]
    private async Task SetGlobalScopeAsync()
    {
        if (SelectedScope == SkillInstallScope.Global)
        {
            return;
        }

        SelectedScope = SkillInstallScope.Global;
        ShowUndetected = false;
        ForceOverwriteModified = false;
        await InspectTargetsAsync();
    }

    [RelayCommand]
    private async Task SetProjectScopeAsync()
    {
        if (SelectedScope == SkillInstallScope.Project)
        {
            return;
        }

        SelectedScope = SkillInstallScope.Project;
        ShowUndetected = false;
        ForceOverwriteModified = false;
        await InspectTargetsAsync();
    }

    [RelayCommand]
    private void ClearSearch()
    {
        SearchQuery = string.Empty;
    }

    [RelayCommand]
    private void ToggleShowUndetected()
    {
        ShowUndetected = !ShowUndetected;
        RebuildVisibleGroups();
    }

    [RelayCommand]
    private void SelectDetected()
    {
        if (!CanInteract)
        {
            return;
        }

        for (int i = 0; i < _allItems.Count; i++)
        {
            AgentSkillHarnessItemViewModel item = _allItems[i];
            if (item.IsDetected && item.CanToggle)
            {
                SetSelectionWithSharedSync(item, isSelected: true);
            }
        }

        RecomputeDelta();
    }

    [RelayCommand]
    private void ToggleHarness(AgentSkillHarnessItemViewModel? item)
    {
        if (item is null || !CanInteract || !item.CanToggle)
        {
            return;
        }

        SetSelectionWithSharedSync(item, !item.IsSelected);
        RecomputeDelta();
    }

    [RelayCommand]
    private void ToggleForceOverwrite()
    {
        if (!CanInteract)
        {
            return;
        }

        ForceOverwriteModified = !ForceOverwriteModified;
    }

    [RelayCommand]
    private void Cancel()
    {
        if (IsApplying)
        {
            return;
        }

        _closeModal();
    }

    [RelayCommand]
    private async Task ApplyAsync()
    {
        if (!CanApply)
        {
            return;
        }

        SkillInstallScope scope = SelectedScope;
        string? projectRoot = scope == SkillInstallScope.Project ? ProjectDirectory : null;
        bool force = ForceOverwriteModified && ShowForceOverwriteOption;
        AgentSkillEnvironment env = _environmentFactory();
        EmbeddedSkillPackage skill = SkillCatalog.GetSkill(null, env.SkillVersion);

        var installHarnesses = new List<HarnessDefinition>();
        var uninstallHarnesses = new List<HarnessDefinition>();
        var seenInstallPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenUninstallPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < _allItems.Count; i++)
        {
            AgentSkillHarnessItemViewModel item = _allItems[i];
            if (!item.CanToggle)
            {
                continue;
            }

            if (item.IsSelected)
            {
                bool shouldWrite = item.IsNotInstalled
                    || item.IsOutdated
                    || ((item.IsModified || item.IsUnmanaged) && force);
                if (shouldWrite)
                {
                    installHarnesses.Add(item.Harness);
                    seenInstallPaths.Add(item.TargetDirectory);
                }
            }
            else if (item.IsInstalledLike)
            {
                uninstallHarnesses.Add(item.Harness);
                seenUninstallPaths.Add(item.TargetDirectory);
            }
        }

        if (seenInstallPaths.Count == 0 && seenUninstallPaths.Count == 0)
        {
            _closeModal();
            return;
        }

        IsApplying = true;
        try
        {
            IReadOnlyList<SkillInstallTarget> installTargets = installHarnesses.Count > 0
                ? SkillInstaller.DeduplicateTargets(installHarnesses, scope, env, projectRoot, skill.Name)
                : [];
            IReadOnlyList<SkillInstallTarget> uninstallTargets = uninstallHarnesses.Count > 0
                ? SkillInstaller.DeduplicateTargets(uninstallHarnesses, scope, env, projectRoot, skill.Name)
                : [];

            (int added, int updated, int removed, List<string> touchedNames, string? firstError) = await Task.Run(() =>
            {
                int addCount = 0;
                int updateCount = 0;
                int removeCount = 0;
                var names = new List<string>();
                string? errorMessage = null;

                for (int i = 0; i < installTargets.Count; i++)
                {
                    SkillInstallTarget target = installTargets[i];
                    try
                    {
                        SkillOperationResult result = SkillInstaller.InstallToTarget(
                            target,
                            skill,
                            force: force,
                            dryRun: false,
                            writeManifest: true);

                        if (string.Equals(result.Action, "installed", StringComparison.OrdinalIgnoreCase))
                        {
                            addCount++;
                            AddTargetDisplayName(names, target);
                        }
                        else if (result.Action is "updated" or "overwritten")
                        {
                            updateCount++;
                            AddTargetDisplayName(names, target);
                        }
                    }
                    catch (Exception ex) when (ex is SkillOperationException or IOException or UnauthorizedAccessException)
                    {
                        AppDiagnostics.Warning("AgentSkill", $"Failed to install skill into '{target.TargetDirectory}': {ex.Message}");
                        errorMessage ??= ex.Message;
                    }
                }

                for (int i = 0; i < uninstallTargets.Count; i++)
                {
                    SkillInstallTarget target = uninstallTargets[i];
                    try
                    {
                        SkillOperationResult result = SkillInstaller.UninstallFromTarget(
                            target,
                            skill,
                            force: false,
                            dryRun: false);
                        if (string.Equals(result.Action, "removed", StringComparison.OrdinalIgnoreCase))
                        {
                            removeCount++;
                            AddTargetDisplayName(names, target);
                        }
                    }
                    catch (Exception ex) when (ex is SkillOperationException or IOException or UnauthorizedAccessException)
                    {
                        AppDiagnostics.Warning("AgentSkill", $"Failed to uninstall skill from '{target.TargetDirectory}': {ex.Message}");
                        errorMessage ??= ex.Message;
                    }
                }

                return (addCount, updateCount, removeCount, names, errorMessage);
            });

            await _onAppliedAsync();

            if (!string.IsNullOrWhiteSpace(firstError))
            {
                await InspectTargetsAsync();
                _showErrorDialog(firstError);
                return;
            }

            _closeModal();

            int totalTouched = added + updated + removed;
            if (totalTouched > 0)
            {
                string summary = FormatDeltaParts(added, updated, removed);
                string namePreview = FormatTargetNamesPreview(touchedNames);
                string body = string.IsNullOrEmpty(namePreview)
                    ? summary
                    : Loc.FormatApp("AgentSkill.ToastAppliedFormat", summary, namePreview);
                _showToast(Loc.Instance.AgentSkillToastTitle, body);
            }
        }
        finally
        {
            IsApplying = false;
        }
    }

    partial void OnSearchQueryChanged(string value)
    {
        RebuildVisibleGroups();
    }

    partial void OnForceOverwriteModifiedChanged(bool value)
    {
        SyncForceOverwriteToItems();
        RecomputeDelta();
    }

    private void SyncForceOverwriteToItems()
    {
        bool armed = ForceOverwriteModified;
        for (int i = 0; i < _allItems.Count; i++)
        {
            _allItems[i].IsForceOverwriteArmed = armed;
        }
    }

    private async Task InspectTargetsAsync()
    {
        int generation = Interlocked.Increment(ref _inspectGeneration);
        SkillInstallScope scope = SelectedScope;
        string? projectRoot = scope == SkillInstallScope.Project && HasProjectDirectory
            ? ProjectDirectory
            : null;
        AgentSkillEnvironment env = _environmentFactory();

        IsLoading = true;
        try
        {
            IReadOnlyList<HarnessSkillStatus> statuses;
            if (scope == SkillInstallScope.Project && string.IsNullOrWhiteSpace(projectRoot))
            {
                // No project folder chosen yet: display all 14 harnesses cleanly as uninstalled preview paths.
                EmbeddedSkillPackage skill = SkillCatalog.GetSkill(null, env.SkillVersion);
                IReadOnlyList<HarnessDefinition> all = HarnessRegistry.All;
                var relToHarnesses = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                for (int i = 0; i < all.Count; i++)
                {
                    string rel = all[i].ProjectSkillsRelativePath;
                    if (!relToHarnesses.TryGetValue(rel, out List<string>? list))
                    {
                        list = [];
                        relToHarnesses[rel] = list;
                    }

                    list.Add(all[i].Id);
                }

                var placeholder = new List<HarnessSkillStatus>(all.Count);
                for (int i = 0; i < all.Count; i++)
                {
                    HarnessDefinition h = all[i];
                    List<string> sharers = relToHarnesses[h.ProjectSkillsRelativePath];
                    IReadOnlyList<string>? sharedWith = sharers.Count > 1
                        ? [.. sharers.Where(id => !string.Equals(id, h.Id, StringComparison.OrdinalIgnoreCase))]
                        : null;
                    placeholder.Add(new HarnessSkillStatus(
                        Harness: h,
                        Scope: SkillInstallScope.Project,
                        TargetDirectory: h.ProjectSkillsRelativePath,
                        DisplayPath: HarnessRegistry.GetDisplayTargetPath(h, SkillInstallScope.Project, skill.Name),
                        HarnessDetected: false,
                        Status: "not-installed",
                        InstalledVersion: null,
                        CurrentVersion: skill.Version,
                        SharedWithHarnesses: sharedWith));
                }

                statuses = placeholder;
            }
            else
            {
                statuses = await Task.Run(() =>
                {
                    EmbeddedSkillPackage skill = SkillCatalog.GetSkill(null, env.SkillVersion);
                    return SkillInstaller.InspectAllTargets(scope, env, projectRoot, skill);
                });
            }

            if (generation != _inspectGeneration)
            {
                return;
            }

            _allItems.Clear();
            int detectedCount = 0;
            for (int i = 0; i < statuses.Count; i++)
            {
                HarnessSkillStatus st = statuses[i];
                bool initiallySelected = st.Status is "installed" or "outdated" or "modified";
                var item = new AgentSkillHarnessItemViewModel(st, initiallySelected)
                {
                    IsProjectScope = scope == SkillInstallScope.Project,
                    IsForceOverwriteArmed = ForceOverwriteModified,
                };
                if (item.IsDetected)
                {
                    detectedCount++;
                }

                _allItems.Add(item);
            }

            HasDetectedForQuickSelect = detectedCount > 0;
            SelectDetectedText = Loc.FormatApp("AgentSkill.SelectDetectedFormat", detectedCount);

            RebuildVisibleGroups();
            RecomputeDelta();
        }
        finally
        {
            if (generation == _inspectGeneration)
            {
                IsLoading = false;
            }
        }
    }

    private void SetSelectionWithSharedSync(AgentSkillHarnessItemViewModel item, bool isSelected)
    {
        if (SelectedScope == SkillInstallScope.Project && item.HasSharedTarget)
        {
            for (int i = 0; i < _allItems.Count; i++)
            {
                AgentSkillHarnessItemViewModel sibling = _allItems[i];
                if (sibling.CanToggle
                    && string.Equals(sibling.TargetDirectory, item.TargetDirectory, StringComparison.OrdinalIgnoreCase))
                {
                    sibling.IsSelected = isSelected;
                }
            }
        }
        else
        {
            item.IsSelected = isSelected;
        }
    }

    private void RebuildVisibleGroups()
    {
        string trimmed = SearchQuery.Trim();
        var detectedMatches = new List<AgentSkillHarnessItemViewModel>();
        var otherMatches = new List<AgentSkillHarnessItemViewModel>();
        int totalDetected = 0;

        for (int i = 0; i < _allItems.Count; i++)
        {
            AgentSkillHarnessItemViewModel item = _allItems[i];
            if (item.IsDetected)
            {
                totalDetected++;
            }

            if (!item.MatchesQuery(trimmed))
            {
                continue;
            }

            if (item.IsDetected || item.IsInstalledLike || item.IsUnmanaged)
            {
                detectedMatches.Add(item);
            }
            else
            {
                otherMatches.Add(item);
            }
        }

        ReplaceCollection(DetectedItems, detectedMatches);
        ReplaceCollection(OtherItems, otherMatches);

        HasDetectedItems = detectedMatches.Count > 0;
        HasOtherItems = otherMatches.Count > 0;
        HasNoSearchMatches = detectedMatches.Count == 0 && otherMatches.Count == 0;
        HasDetectedForQuickSelect = totalDetected > 0;
        SelectDetectedText = Loc.FormatApp("AgentSkill.SelectDetectedFormat", totalDetected);

        bool hasQuery = trimmed.Length > 0;
        bool otherExpanded = ShowUndetected || hasQuery || !HasDetectedItems;
        ShowOtherToggle = HasOtherItems && HasDetectedItems && !hasQuery;
        ShowOtherSectionHeader = HasOtherItems && (!HasDetectedItems || hasQuery);
        IsOtherListVisible = HasOtherItems && otherExpanded;
        ShowZeroDetectedInfoTip = totalDetected == 0 && !hasQuery && !HasDetectedItems;

        DetectedHeaderText = Loc.FormatApp("AgentSkill.GroupDetectedFormat", detectedMatches.Count);
        OtherHeaderText = !HasDetectedItems
            ? Loc.FormatApp("AgentSkill.GroupAllFormat", otherMatches.Count)
            : Loc.FormatApp("AgentSkill.GroupOtherFormat", otherMatches.Count);
        OtherToggleText = otherExpanded
            ? Loc.Instance.AgentSkillHideUndetected
            : Loc.FormatApp("AgentSkill.ShowUndetectedFormat", otherMatches.Count);
    }

    private void RecomputeDelta()
    {
        int add = 0;
        int update = 0;
        int remove = 0;
        bool needsForce = false;
        var seenPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < _allItems.Count; i++)
        {
            AgentSkillHarnessItemViewModel item = _allItems[i];
            if (!item.CanToggle)
            {
                continue;
            }

            if (item.IsSelected && (item.IsModified || item.IsUnmanaged))
            {
                needsForce = true;
            }

            if (!seenPaths.Add(item.TargetDirectory))
            {
                continue;
            }

            if (item.IsSelected)
            {
                if (item.IsNotInstalled)
                {
                    add++;
                }
                else if (item.IsOutdated)
                {
                    update++;
                }
                else if ((item.IsModified || item.IsUnmanaged) && ForceOverwriteModified)
                {
                    update++;
                }
            }
            else if (item.IsInstalledLike)
            {
                remove++;
            }
        }

        ShowForceOverwriteOption = needsForce;
        if (!needsForce && ForceOverwriteModified)
        {
            ForceOverwriteModified = false;
            return;
        }

        HasPendingChanges = (add + update + remove) > 0;
        DeltaSummaryText = FormatDeltaParts(add, update, remove);
        PrimaryActionText = add > 0 && update == 0 && remove == 0
            ? Loc.FormatApp("AgentSkill.InstallCountButtonFormat", add)
            : Loc.Instance.AgentSkillApplyButton;
    }

    private static string FormatDeltaParts(int add, int update, int remove)
    {
        var parts = new List<string>(3);
        if (add > 0)
        {
            parts.Add(Loc.FormatApp("AgentSkill.DeltaInstallFormat", add));
        }

        if (update > 0)
        {
            parts.Add(Loc.FormatApp("AgentSkill.DeltaUpdateFormat", update));
        }

        if (remove > 0)
        {
            parts.Add(Loc.FormatApp("AgentSkill.DeltaRemoveFormat", remove));
        }

        return parts.Count == 0
            ? Loc.Instance.AgentSkillDeltaNone
            : string.Join(Loc.Instance.SettingsAgentSkillSummarySeparator, parts);
    }

    private static void AddTargetDisplayName(List<string> names, SkillInstallTarget target)
    {
        if (target.Harnesses.Count == 0)
        {
            return;
        }

        string primaryId = target.Harnesses[0];
        for (int i = 0; i < HarnessRegistry.All.Count; i++)
        {
            if (string.Equals(HarnessRegistry.All[i].Id, primaryId, StringComparison.OrdinalIgnoreCase))
            {
                names.Add(HarnessRegistry.All[i].DisplayName);
                return;
            }
        }

        names.Add(primaryId);
    }

    private static string FormatTargetNamesPreview(List<string> names)
    {
        if (names.Count == 0)
        {
            return string.Empty;
        }

        string sep = Loc.Instance.SettingsAgentSkillSummarySeparator;
        if (names.Count <= 3)
        {
            return string.Join(sep, names);
        }

        return $"{string.Join(sep, names.Take(3))} +{names.Count - 3}";
    }

    private static void ReplaceCollection(
        ObservableCollection<AgentSkillHarnessItemViewModel> target,
        List<AgentSkillHarnessItemViewModel> source)
    {
        target.Clear();
        for (int i = 0; i < source.Count; i++)
        {
            target.Add(source[i]);
        }
    }
}
