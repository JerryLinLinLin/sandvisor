using System.Collections.ObjectModel;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Skills;

namespace Sandvisor.App.ViewModels;

public sealed partial class SettingsViewModel
{
    private const int MaxVisibleInstalledAgentBadges = 4;

    private Func<AgentSkillEnvironment> _agentSkillEnvironmentFactory = static () =>
        AgentSkillEnvironment.CreateDefault(ResolveCurrentVersionNumber());
    private int _agentSkillRefreshGeneration;
    private int _agentSkillInstalledCount;
    private int _agentSkillOutdatedCount;
    private int _agentSkillModifiedCount;

    public event Action? RequestOpenAgentSkillModal;

    public ObservableCollection<InstalledHarnessBadgeItem> InstalledAgentBadges { get; } = [];

    [ObservableProperty]
    public partial bool HasInstalledAgentBadges { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasExtraInstalledAgentBadges))]
    [NotifyPropertyChangedFor(nameof(ExtraInstalledAgentBadgesText))]
    public partial int ExtraInstalledAgentBadgeCount { get; set; }

    public bool HasExtraInstalledAgentBadges => ExtraInstalledAgentBadgeCount > 0;

    public string ExtraInstalledAgentBadgesText => $"+{ExtraInstalledAgentBadgeCount}";

    [ObservableProperty]
    public partial bool IsAgentSkillDotOn { get; set; }

    [ObservableProperty]
    public partial bool IsAgentSkillDotWarn { get; set; }

    [ObservableProperty]
    public partial bool IsAgentSkillDotOff { get; set; } = true;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanOperateAgentSkills))]
    public partial bool IsUpdatingAgentSkills { get; set; }

    public bool CanOperateAgentSkills => !IsUpdatingAgentSkills;

    public bool HasOutdatedAgentSkills => _agentSkillOutdatedCount > 0;

    public string AgentSkillUpdateAllText => Loc.FormatApp("Settings.AgentSkillUpdateAllFormat", _agentSkillOutdatedCount);

    public string AgentSkillSummaryText => FormatAgentSkillSummary(
        _agentSkillInstalledCount,
        _agentSkillOutdatedCount,
        _agentSkillModifiedCount);

    internal void SetAgentSkillEnvironmentFactory(Func<AgentSkillEnvironment>? factory)
    {
        _agentSkillEnvironmentFactory = factory
            ?? (static () => AgentSkillEnvironment.CreateDefault(ResolveCurrentVersionNumber()));
    }

    public async Task RefreshAgentSkillSummaryAsync()
    {
        if (_disposed)
        {
            return;
        }

        int generation = Interlocked.Increment(ref _agentSkillRefreshGeneration);
        AgentSkillEnvironment env = _agentSkillEnvironmentFactory();

        IReadOnlyList<HarnessSkillStatus> statuses;
        try
        {
            statuses = await Task.Run(() =>
            {
                EmbeddedSkillPackage skill = SkillCatalog.GetSkill(null, env.SkillVersion);
                return SkillInstaller.InspectAllTargets(SkillInstallScope.Global, env, projectRoot: null, skill);
            });
        }
        catch (Exception ex) when (ex is SkillOperationException or IOException or UnauthorizedAccessException)
        {
            AppDiagnostics.Warning("AgentSkill", $"Failed to inspect global AI agent skills: {ex.Message}");
            return;
        }

        if (_disposed || generation != _agentSkillRefreshGeneration)
        {
            return;
        }

        void ApplySummaryOnUi()
        {
            if (_disposed || generation != _agentSkillRefreshGeneration)
            {
                return;
            }

            var badges = new List<InstalledHarnessBadgeItem>();
            int installed = 0;
            int outdated = 0;
            int modified = 0;

            for (int i = 0; i < statuses.Count; i++)
            {
                HarnessSkillStatus st = statuses[i];
                if (st.Status is "installed" or "outdated" or "modified")
                {
                    installed++;
                    badges.Add(new InstalledHarnessBadgeItem(st.Harness.Id, st.Harness.DisplayName));
                    if (string.Equals(st.Status, "outdated", StringComparison.OrdinalIgnoreCase))
                    {
                        outdated++;
                    }
                    else if (string.Equals(st.Status, "modified", StringComparison.OrdinalIgnoreCase))
                    {
                        modified++;
                    }
                }
            }

            _agentSkillInstalledCount = installed;
            _agentSkillOutdatedCount = outdated;
            _agentSkillModifiedCount = modified;

            InstalledAgentBadges.Clear();
            int visibleCount = Math.Min(badges.Count, MaxVisibleInstalledAgentBadges);
            for (int i = 0; i < visibleCount; i++)
            {
                InstalledAgentBadges.Add(badges[i]);
            }

            HasInstalledAgentBadges = visibleCount > 0;
            ExtraInstalledAgentBadgeCount = Math.Max(0, badges.Count - MaxVisibleInstalledAgentBadges);
            IsAgentSkillDotWarn = outdated > 0 || modified > 0;
            IsAgentSkillDotOn = installed > 0 && !IsAgentSkillDotWarn;
            IsAgentSkillDotOff = installed == 0;

            NotifyAgentSkillLocalizedProperties();
            if (HasSearchQuery)
            {
                ApplySearchFilter();
            }
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            ApplySummaryOnUi();
        }
        else
        {
            await Dispatcher.UIThread.InvokeAsync(ApplySummaryOnUi);
        }
    }

    internal void RefreshAgentSkillLocalizedText()
    {
        NotifyAgentSkillLocalizedProperties();
    }

    [RelayCommand]
    private void OpenAgentSkillModal()
    {
        if (!CanOperateAgentSkills)
        {
            return;
        }

        RequestOpenAgentSkillModal?.Invoke();
    }

    [RelayCommand]
    private async Task UpdateAllAgentSkillsAsync()
    {
        if (!CanOperateAgentSkills || _agentSkillOutdatedCount <= 0)
        {
            return;
        }

        IsUpdatingAgentSkills = true;
        try
        {
            AgentSkillEnvironment env = _agentSkillEnvironmentFactory();
            (List<string> updatedNames, string version, string? firstError) = await Task.Run(() =>
            {
                EmbeddedSkillPackage skill = SkillCatalog.GetSkill(null, env.SkillVersion);
                IReadOnlyList<HarnessSkillStatus> statuses = SkillInstaller.InspectAllTargets(
                    SkillInstallScope.Global,
                    env,
                    projectRoot: null,
                    skill);

                var outdatedHarnesses = new List<HarnessDefinition>();
                for (int i = 0; i < statuses.Count; i++)
                {
                    if (string.Equals(statuses[i].Status, "outdated", StringComparison.OrdinalIgnoreCase))
                    {
                        outdatedHarnesses.Add(statuses[i].Harness);
                    }
                }

                if (outdatedHarnesses.Count == 0)
                {
                    return (new List<string>(), skill.Version, (string?)null);
                }

                IReadOnlyList<SkillInstallTarget> targets = SkillInstaller.DeduplicateTargets(
                    outdatedHarnesses,
                    SkillInstallScope.Global,
                    env,
                    projectRoot: null,
                    skill.Name);

                var names = new List<string>();
                string? errorMessage = null;
                for (int i = 0; i < targets.Count; i++)
                {
                    try
                    {
                        SkillOperationResult res = SkillInstaller.InstallToTarget(
                            targets[i],
                            skill,
                            force: false,
                            dryRun: false,
                            writeManifest: true);
                        if (string.Equals(res.Action, "updated", StringComparison.OrdinalIgnoreCase) && targets[i].Harnesses.Count > 0)
                        {
                            string id = targets[i].Harnesses[0];
                            HarnessDefinition? def = HarnessRegistry.All.FirstOrDefault(
                                h => string.Equals(h.Id, id, StringComparison.OrdinalIgnoreCase));
                            names.Add(def?.DisplayName ?? id);
                        }
                    }
                    catch (Exception ex) when (ex is SkillOperationException or IOException or UnauthorizedAccessException)
                    {
                        AppDiagnostics.Warning("AgentSkill", $"Failed to update skill at '{targets[i].TargetDirectory}': {ex.Message}");
                        errorMessage ??= ex.Message;
                    }
                }

                return (names, skill.Version, errorMessage);
            });

            await RefreshAgentSkillSummaryAsync();

            if (!string.IsNullOrWhiteSpace(firstError))
            {
                _showErrorDialog(firstError);
                return;
            }

            if (updatedNames.Count > 0)
            {
                string sep = Loc.Instance.SettingsAgentSkillSummarySeparator;
                string preview = updatedNames.Count <= 3
                    ? string.Join(sep, updatedNames)
                    : $"{string.Join(sep, updatedNames.Take(3))} +{updatedNames.Count - 3}";
                _showToast(
                    Loc.Instance.AgentSkillToastTitle,
                    Loc.FormatApp("AgentSkill.ToastUpdatedAllFormat", preview, version));
            }
        }
        finally
        {
            IsUpdatingAgentSkills = false;
        }
    }

    private void NotifyAgentSkillLocalizedProperties()
    {
        OnPropertyChanged(nameof(HasOutdatedAgentSkills));
        OnPropertyChanged(nameof(AgentSkillUpdateAllText));
        OnPropertyChanged(nameof(AgentSkillSummaryText));
    }

    private static string FormatAgentSkillSummary(int installed, int outdated, int modified)
    {
        if (installed <= 0)
        {
            return Loc.Instance.SettingsAgentSkillSummaryNone;
        }

        var parts = new List<string>(3)
        {
            installed == 1
                ? Loc.Instance.SettingsAgentSkillSummaryInstalledOne
                : Loc.FormatApp("Settings.AgentSkillSummaryInstalledFormat", installed),
        };

        if (outdated > 0)
        {
            parts.Add(outdated == 1
                ? Loc.Instance.SettingsAgentSkillSummaryUpdateOne
                : Loc.FormatApp("Settings.AgentSkillSummaryUpdatesFormat", outdated));
        }

        if (modified > 0)
        {
            parts.Add(Loc.FormatApp("Settings.AgentSkillSummaryModifiedFormat", modified));
        }

        return string.Join(Loc.Instance.SettingsAgentSkillSummarySeparator, parts);
    }
}
