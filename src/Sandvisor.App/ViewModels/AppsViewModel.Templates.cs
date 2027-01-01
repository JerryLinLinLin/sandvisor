using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Models;
using Sandvisor.Core.Software;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// Template tiles on the Apps page, and the apps that stay visible but cannot start while their template is unlocked.
/// </summary>
public sealed partial class AppsViewModel
{
    private readonly HashSet<string> _checkingTemplateIds = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _templatesWithUninstalledSoftware = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, IReadOnlyList<TemplateSoftwareEntry>> _newAppsByTemplate = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, TemplateEditorState> _lastEditorStates = new(StringComparer.OrdinalIgnoreCase);

    public ObservableCollection<TemplateStatusTileViewModel> TemplateTiles { get; } = [];

    /// <summary>
    /// Updates the page when an editor desktop opens, closes, or starts to lock between two state refreshes.
    /// </summary>
    public void RefreshTemplateEditorStates()
    {
        if (_lastState is null
            || _lastState.Templates.All(template =>
                _lastEditorStates.GetValueOrDefault(template.Id) == _templateActions.GetEditorState(template.Id)))
        {
            return;
        }

        ReconcileAppsFromState(_lastState, _lastRunning);
    }

    private bool IsJobTarget(string templateId) =>
        _activeTemplateSoftwareJob is { IsRunning: true } job
        && string.Equals(job.TemplateId, templateId, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// A template that was never locked and never edited by hand, such as a fresh copy, has no apps to offer yet.
    /// </summary>
    private bool ShouldListApps(SoftwareTemplateRecord template) =>
        template.IsSealedReadOnly
        || template.NeedsSoftwareCheck == true
        || IsJobTarget(template.Id)
        || _templateActions.GetEditorState(template.Id) != TemplateEditorState.None;

    private AppUnavailableReason GetUnavailableReason(SoftwareTemplateRecord template)
    {
        if (IsJobTarget(template.Id))
        {
            return AppUnavailableReason.TemplateUpdating;
        }

        return _templateActions.GetEditorState(template.Id) switch
        {
            TemplateEditorState.Opening or TemplateEditorState.DesktopOpen => AppUnavailableReason.TemplateBeingEdited,
            TemplateEditorState.DesktopClosed or TemplateEditorState.Locking => AppUnavailableReason.TemplateNotLocked,
            _ => template.IsSealedReadOnly ? AppUnavailableReason.None : AppUnavailableReason.TemplateNotLocked,
        };
    }

    /// <summary>
    /// Returns the apps that the running software job installs. They show as installing tiles and not as normal apps.
    /// </summary>
    private HashSet<string> CollectInstallingAppKeys()
    {
        var keys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (_activeTemplateSoftwareJob is not { IsRunning: true } job)
        {
            return keys;
        }

        for (int i = 0; i < job.Items.Count; i++)
        {
            TemplateSoftwareJobItemState item = job.Items[i];
            if (item.Kind == TemplateSoftwareOperationKind.Install
                && item.Status is not TemplateSoftwareJobItemStatus.Failed and not TemplateSoftwareJobItemStatus.Canceled)
            {
                keys.Add(BuildTemplateAppCompositeKey(
                    job.TemplateId,
                    GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(item.WingetId, item.DisplayName)));
            }
        }

        return keys;
    }

    /// <summary>
    /// Returns, for each inventory entry, whether the user already has it on the Apps page or hid it.
    /// </summary>
    private static bool[] FindSavedApps(
        string templateId,
        IReadOnlyList<TemplateSoftwareEntry> inventory,
        IReadOnlyList<SandboxAppEntry>? savedApps)
    {
        List<SandboxAppEntry> saved = savedApps is null
            ? []
            : [.. savedApps.Where(app => string.Equals(app.TemplateId, templateId, StringComparison.OrdinalIgnoreCase))];
        var savedKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < saved.Count; i++)
        {
            savedKeys.Add(saved[i].AppKey);
            if (!string.IsNullOrWhiteSpace(saved[i].WingetId))
            {
                savedKeys.Add(GuestAppLaunchTargetValidator.ResolveCanonicalAppKey(saved[i].WingetId, saved[i].DisplayName));
            }
        }

        int[] matches = TemplateSoftwareMerger.MatchSameApps(
            ToIdentities(inventory),
            [.. saved.Select(static app => new SoftwareIdentity(app.WingetId, app.DisplayName))]);
        bool[] isSaved = new bool[inventory.Count];
        for (int i = 0; i < inventory.Count; i++)
        {
            isSaved[i] = matches[i] >= 0 || savedKeys.Contains(ResolveCanonicalAppKey(inventory[i]));
        }

        return isSaved;
    }

    private static SoftwareIdentity[] ToIdentities(IReadOnlyList<TemplateSoftwareEntry> inventory) =>
        [.. inventory.Select(static entry => new SoftwareIdentity(entry.WingetId, entry.DisplayName))];

    private void ReconcileTemplateTiles(
        SandvisorStateDocument state,
        Dictionary<string, SoftwareTemplateRecord> compatibleTemplates,
        HashSet<string> templateIdsWithApps)
    {
        var desired = new List<TemplateStatusTileViewModel>();
        if (_manualPreparation is { } preparation)
        {
            desired.Add(new TemplateStatusTileViewModel(
                key: "preparing",
                templateId: string.Empty,
                preparation.TemplateName,
                preparation.IsClone ? TemplateStatusKind.Cloning : TemplateStatusKind.Creating,
                newAppsCount: 0));
        }

        var editorStates = new Dictionary<string, TemplateEditorState>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Templates.Count; i++)
        {
            SoftwareTemplateRecord template = state.Templates[i];
            TemplateEditorState editor = _templateActions.GetEditorState(template.Id);
            editorStates[template.Id] = editor;
            int newAppsCount = _newAppsByTemplate.TryGetValue(template.Id, out IReadOnlyList<TemplateSoftwareEntry>? newApps)
                ? newApps.Count
                : 0;
            if (compatibleTemplates.ContainsKey(template.Id)
                && ResolveTemplateStatus(template, editor, templateIdsWithApps.Contains(template.Id), newAppsCount) is { } kind)
            {
                desired.Add(new TemplateStatusTileViewModel(template.Id, template.Id, template.Name, kind, newAppsCount));
                templateIdsWithApps.Add(template.Id);
            }
        }

        _lastEditorStates = editorStates;
        for (int i = 0; i < desired.Count; i++)
        {
            TemplateStatusTileViewModel next = desired[i];
            TemplateStatusTileViewModel? existing = TemplateTiles.FirstOrDefault(
                tile => string.Equals(tile.Key, next.Key, StringComparison.OrdinalIgnoreCase));
            if (existing is not null)
            {
                existing.TemplateName = next.TemplateName;
                existing.NewAppsCount = next.NewAppsCount;
                existing.Kind = next.Kind;
                desired[i] = existing;
            }
        }

        SyncInPlace(TemplateTiles, desired);
        TemplateTilesCount = TemplateTiles.Count;
        CloseNewAppsIfHandled();
    }

    private TemplateStatusKind? ResolveTemplateStatus(
        SoftwareTemplateRecord template,
        TemplateEditorState editor,
        bool hasApps,
        int newAppsCount)
    {
        if (IsJobTarget(template.Id))
        {
            return null;
        }

        switch (editor)
        {
            case TemplateEditorState.Locking:
                return TemplateStatusKind.Locking;
            case TemplateEditorState.Opening:
                return TemplateStatusKind.Opening;
            case TemplateEditorState.DesktopOpen:
                return TemplateStatusKind.Editing;
            case TemplateEditorState.DesktopClosed:
                return TemplateStatusKind.NotLocked;
        }

        if (!template.IsSealedReadOnly)
        {
            return hasApps || template.NeedsSoftwareCheck == true ? TemplateStatusKind.NotLocked : null;
        }

        if (template.NeedsSoftwareCheck == true)
        {
            return _checkingTemplateIds.Contains(template.Id) ? TemplateStatusKind.Checking : TemplateStatusKind.CheckFailed;
        }

        return newAppsCount > 0 ? TemplateStatusKind.NewApps : null;
    }

    private static bool IsTemplateTileVisible(TemplateStatusTileViewModel tile, string? templateFilterId, string query) =>
        (string.IsNullOrWhiteSpace(templateFilterId)
            || string.Equals(tile.TemplateId, templateFilterId, StringComparison.OrdinalIgnoreCase))
        && (query.Length == 0
            || tile.TemplateName.Contains(query, StringComparison.OrdinalIgnoreCase));

    /// <summary>
    /// Deletes the desktop and Start menu shortcuts of apps that went away with their software or template.
    /// An answer from the service that is older than the last one can miss a new app, so the software must be gone too.
    /// </summary>
    private void RemoveShortcutsOfRemovedApps(SandvisorStateDocument? previous, SandvisorStateDocument current)
    {
        if (previous?.Apps is not { Count: > 0 } previousApps)
        {
            return;
        }

        for (int i = 0; i < previousApps.Count; i++)
        {
            SandboxAppEntry app = previousApps[i];
            if (HasSavedApp(current, app.Id))
            {
                continue;
            }

            SoftwareTemplateRecord? template = current.Templates.FirstOrDefault(
                candidate => string.Equals(candidate.Id, app.TemplateId, StringComparison.OrdinalIgnoreCase));
            if (TemplateSoftwareMerger.FindAppEntryByKey(template?.SoftwareInventory ?? [], app.WingetId, app.AppKey) >= 0)
            {
                continue;
            }

            _ = TryRemoveShortcuts(app.Id);
        }
    }

    private bool TryRemoveShortcuts(string appId)
    {
        try
        {
            _shortcutService.RemoveShortcuts(appId);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            AppDiagnostics.Warning("AppShortcuts", $"Failed to delete the shortcuts of '{appId}'.", ex);
            return false;
        }
    }

    private static bool HasSavedApp(SandvisorStateDocument? state, string appId) =>
        state?.Apps?.Any(app => string.Equals(app.Id, appId, StringComparison.OrdinalIgnoreCase)) == true;

    /// <summary>
    /// Tells the user what the check after an edit found. A failed check says nothing here, because its tile does.
    /// An edit that removed software says nothing either, because the apps just disappear.
    /// </summary>
    private void ReportFinishedSoftwareChecks(SandvisorStateDocument? previous, SandvisorStateDocument current)
    {
        if (previous is null)
        {
            return;
        }

        for (int i = 0; i < current.Templates.Count; i++)
        {
            SoftwareTemplateRecord template = current.Templates[i];
            SoftwareTemplateRecord? before = previous.Templates.FirstOrDefault(
                candidate => string.Equals(candidate.Id, template.Id, StringComparison.OrdinalIgnoreCase));
            if (before?.NeedsSoftwareCheck != true)
            {
                continue;
            }

            // The software can already be gone from the list before the template is locked.
            if (!IsAllSoftwareKept(before, template))
            {
                _ = _templatesWithUninstalledSoftware.Add(template.Id);
            }

            if (template.NeedsSoftwareCheck == true || !template.IsSealedReadOnly)
            {
                continue;
            }

            bool hasUninstalledSoftware = _templatesWithUninstalledSoftware.Remove(template.Id);
            if (_newAppsByTemplate.TryGetValue(template.Id, out IReadOnlyList<TemplateSoftwareEntry>? newApps))
            {
                _ui.ShowInfoToast(
                    Loc.FormatApp("Apps.NewAppsFoundFormat", newApps.Count),
                    Loc.FormatApp("Apps.ToastNewAppsBodyFormat", template.Name));
            }
            else if (!hasUninstalledSoftware && HasNoNewSoftware(before, template, current.Apps))
            {
                _ui.ShowInfoToast(Loc.Instance.AppsToastNoNewApps, template.Name);
            }
        }
    }

    private static bool IsAllSoftwareKept(SoftwareTemplateRecord before, SoftwareTemplateRecord after) =>
        Array.TrueForAll(
            TemplateSoftwareMerger.MatchSameApps(
                ToIdentities(before.SoftwareInventory ?? []),
                ToIdentities(after.SoftwareInventory ?? [])),
            static match => match >= 0);

    private static bool HasNoNewSoftware(
        SoftwareTemplateRecord before,
        SoftwareTemplateRecord after,
        IReadOnlyList<SandboxAppEntry>? savedApps)
    {
        IReadOnlyList<TemplateSoftwareEntry> inventory = after.SoftwareInventory ?? [];
        bool[] isSaved = FindSavedApps(after.Id, inventory, savedApps);
        int[] matches = TemplateSoftwareMerger.MatchSameApps(ToIdentities(inventory), ToIdentities(before.SoftwareInventory ?? []));
        for (int i = 0; i < inventory.Count; i++)
        {
            // Software without anything to open, such as a command-line tool, is new but gets no tile.
            if (matches[i] < 0 || (inventory[i].IsNewlyFound == true && !isSaved[i]))
            {
                return false;
            }
        }

        return true;
    }

    [RelayCommand(AllowConcurrentExecutions = true)]
    private async Task ClickTemplateTileAsync(TemplateStatusTileViewModel? tile)
    {
        if (tile is null)
        {
            return;
        }

        switch (tile.Kind)
        {
            case TemplateStatusKind.Creating:
            case TemplateStatusKind.Cloning:
                IsManualInstallDialogOpen = true;
                break;
            case TemplateStatusKind.Editing:
                await _templateActions.OpenEditorDesktopAsync(tile.TemplateId);
                break;
            case TemplateStatusKind.NotLocked:
                _ui.ShowDialog(new ModalDialogViewModel(
                    kind: ModalDialogKind.Confirm,
                    title: Loc.FormatApp("Apps.NotLockedTitleFormat", tile.TemplateName),
                    message: Loc.Instance.AppsNotLockedMessage,
                    primaryLabel: Loc.Instance.DialogMaintenanceSealNow,
                    close: _ui.CloseDialog,
                    secondaryLabel: Loc.Instance.LibraryTemplateContinueEditButton,
                    cancelLabel: Loc.Instance.CommonCancel,
                    onPrimaryAsync: () => _templateActions.LockAsync(tile.TemplateId, tile.TemplateName),
                    onSecondaryAsync: () => _templateActions.OpenEditorDesktopAsync(tile.TemplateId)));
                break;
            case TemplateStatusKind.CheckFailed:
                await RetrySoftwareCheckAsync(tile.TemplateId, tile.TemplateName);
                break;
            case TemplateStatusKind.NewApps:
                OpenNewApps(tile.TemplateId, tile.TemplateName);
                break;
        }
    }

    private async Task RetrySoftwareCheckAsync(string templateId, string templateName)
    {
        if (!_checkingTemplateIds.Add(templateId))
        {
            return;
        }

        RefreshAppsFromLastState();
        try
        {
            IpcResponse response = await _backend.SendAsync(new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.RefreshTemplateSoftwareInventory,
                TemplateId: templateId));
            if (!response.Success)
            {
                _ui.ShowToast(templateName, response.ErrorMessage ?? Loc.Instance.CommonError, ToastSeverity.Warning);
                return;
            }

            await _refreshStateAsync();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _ui.ShowToast(templateName, ex.Message, ToastSeverity.Warning);
        }
        finally
        {
            _ = _checkingTemplateIds.Remove(templateId);
            RefreshAppsFromLastState();
        }
    }

    private void RefreshAppsFromLastState()
    {
        if (!_disposed && _lastState is not null)
        {
            ReconcileAppsFromState(_lastState, _lastRunning);
        }
    }
}
