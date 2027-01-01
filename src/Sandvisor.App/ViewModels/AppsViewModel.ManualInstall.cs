using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// The way out of the store for software it does not have: the user opens the template's Windows desktop and runs the
/// installer there. Locking the template afterwards finds what was installed.
/// </summary>
public sealed partial class AppsViewModel
{
    /// <param name="TemplateName">The template the software ends up in.</param>
    /// <param name="TemplateId">The existing template to edit or to clone. Null for a new template.</param>
    /// <param name="CloneSourceName">The name of the template to clone. Null when nothing is cloned.</param>
    /// <param name="BaseImageId">The base image of a new template.</param>
    private sealed record ManualInstallTarget(
        string TemplateName,
        string? TemplateId = null,
        string? CloneSourceName = null,
        string? BaseImageId = null);

    private sealed record ManualPreparation(string TemplateName, bool IsClone, CancellationTokenSource Cancellation);

    private ManualInstallTarget? _manualTarget;
    private ManualPreparation? _manualPreparation;

    [ObservableProperty]
    public partial bool IsManualInstallDialogOpen { get; set; }

    /// <summary>
    /// Gets or sets how many store apps were picked before the user chose to install by hand.
    /// </summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasManualSelectionNote))]
    [NotifyPropertyChangedFor(nameof(ManualSelectionNote))]
    public partial int ManualIgnoredSelectionCount { get; set; }

    /// <summary>
    /// Gets or sets whether the template has apps that stop working during the edit.
    /// </summary>
    [ObservableProperty]
    public partial bool ShowManualAppsPausedNote { get; set; }

    public bool ShowManualNotes => !IsManualPreparing && (ShowManualAppsPausedNote || HasManualSelectionNote);

    public bool HasManualSelectionNote => ManualIgnoredSelectionCount > 0;

    public string ManualSelectionNote => Loc.FormatApp("Apps.ManualSelectionNoteFormat", ManualIgnoredSelectionCount);

    public string ManualTemplateName => _manualTarget?.TemplateName ?? string.Empty;

    public string ManualTargetText => _manualTarget switch
    {
        { CloneSourceName: { } source } => Loc.FormatApp("Apps.ManualTargetCloneFormat", source),
        { TemplateId: null } => Loc.Instance.AppsManualTargetNew,
        _ => Loc.Instance.AppsManualTargetExisting,
    };

    /// <summary>
    /// Gets whether the new or cloned template is being made. The desktop opens by itself afterwards.
    /// </summary>
    public bool IsManualPreparing => _manualPreparation is not null;

    public string ManualPreparingText => _manualPreparation is { IsClone: true }
        ? Loc.Instance.AppsManualPreparingClone
        : Loc.Instance.AppsManualPreparingCreate;

    private bool CanStartManualInstall() => _manualPreparation is null
        && (WizardCreateNewTemplate
            ? WizardSelectedBaseImage is not null
            : WizardSelectedTemplate is { IsInstallingAppendable: false });

    private Task StartManualInstallAsync()
    {
        if (!CanStartManualInstall() || _lastState is null)
        {
            return Task.CompletedTask;
        }

        if (WizardCreateNewTemplate)
        {
            string name = WizardNewTemplateName.Trim();
            OpenManualInstallDialog(new ManualInstallTarget(
                name.Length > 0 ? name : Loc.FormatApp("Library.DefaultTemplateNameFormat", _lastState.Templates.Count + 1),
                BaseImageId: WizardSelectedBaseImage!.BaseImageId));
            return Task.CompletedTask;
        }

        WizardTemplateOption template = WizardSelectedTemplate!;
        var editInPlace = new ManualInstallTarget(template.Name, template.TemplateId);
        if (!OpenManualBlockingDialog(editInPlace))
        {
            OpenManualInstallDialog(editInPlace);
        }

        return Task.CompletedTask;
    }

    /// <summary>
    /// Asks what to do when sandboxes use the template that should be edited. Returns false when there are none.
    /// </summary>
    private bool OpenManualBlockingDialog(ManualInstallTarget editInPlace)
    {
        IReadOnlyList<TemplateBlockingSandboxItem> blockers = TemplateBlockingDialogViewModel.CollectBlockingSandboxes(
            _lastState!,
            _lastRunning,
            editInPlace.TemplateId!,
            _blockingCurrentUserSidProvider?.Invoke());
        if (blockers.Count == 0)
        {
            return false;
        }

        string defaultCloneName = BuildDefaultCloneTemplateName(editInPlace.TemplateName, []);
        TemplateBlockingDialog.Open(
            templateId: editInPlace.TemplateId!,
            templateName: editInPlace.TemplateName,
            defaultCloneName: defaultCloneName,
            blockingSandboxes: blockers,
            onResolvedAsync: resolution =>
            {
                OpenManualInstallDialog(resolution.CloneTemplate
                    ? editInPlace with
                    {
                        TemplateName = resolution.CloneTemplateName ?? defaultCloneName,
                        CloneSourceName = editInPlace.TemplateName,
                    }
                    : editInPlace);
                return Task.CompletedTask;
            });
        return true;
    }

    private void OpenManualInstallDialog(ManualInstallTarget target)
    {
        _manualTarget = target;
        ManualIgnoredSelectionCount = WizardStore.SelectedCount;
        ShowManualAppsPausedNote = target is { TemplateId: not null, CloneSourceName: null }
            && AllApps.Any(tile => string.Equals(tile.TemplateId, target.TemplateId, StringComparison.OrdinalIgnoreCase));
        NotifyManualInstallChanged();
        IsManualInstallDialogOpen = true;
    }

    [RelayCommand]
    private async Task ConfirmManualInstallAsync()
    {
        if (_manualTarget is not { } target || _manualPreparation is not null)
        {
            return;
        }

        if (target is { TemplateId: { } templateId, CloneSourceName: null })
        {
            IsManualInstallDialogOpen = false;

            // One of the template's apps may have been started while this dialog was open.
            if (OpenManualBlockingDialog(target))
            {
                return;
            }

            IsAddAppWizardOpen = false;
            await _templateActions.OpenEditorDesktopAsync(templateId);
            return;
        }

        IsAddAppWizardOpen = false;
        await PrepareTemplateAndOpenDesktopAsync(target);
    }

    private async Task PrepareTemplateAndOpenDesktopAsync(ManualInstallTarget target)
    {
        using var cancellation = new CancellationTokenSource();
        CancellationToken ct = cancellation.Token;
        var preparation = new ManualPreparation(target.TemplateName, target.CloneSourceName is not null, cancellation);
        _manualPreparation = preparation;
        NotifyManualPreparationChanged();
        try
        {
            IpcResponse response = preparation.IsClone
                ? await SendCloneTemplateAsync(target.TemplateId!, target.TemplateName, ct)
                : await SendCreateTemplateAsync(target.TemplateName, target.BaseImageId!, ct);
            if (!response.Success)
            {
                EndManualPreparation(preparation);
                if (string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase))
                {
                    _ui.ShowInfoToast(target.TemplateName, Loc.Instance.CommonElevationCancelled);
                }
                else
                {
                    _ui.ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                }

                return;
            }

            string? templateId = preparation.IsClone
                ? response.Template?.Id
                : await WaitForTemplateBuildCompletionAsync(response.Template?.Id, ct);
            await _refreshStateAsync();
            ct.ThrowIfCancellationRequested();
            EndManualPreparation(preparation);
            if (!string.IsNullOrWhiteSpace(templateId))
            {
                await _templateActions.OpenEditorDesktopAsync(templateId);
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
            // The user changed their mind. A template that is already there stays.
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            EndManualPreparation(preparation);
            _ui.ShowErrorDialog(ex.Message);
        }
        finally
        {
            EndManualPreparation(preparation);
        }
    }

    private void EndManualPreparation(ManualPreparation preparation)
    {
        if (!ReferenceEquals(_manualPreparation, preparation))
        {
            return;
        }

        _manualPreparation = null;
        IsManualInstallDialogOpen = false;
        NotifyManualPreparationChanged();
    }

    /// <summary>
    /// Leaves the dialog. Before the work starts this goes back to the store. Afterwards the work goes on in the
    /// background, where the Apps page shows it.
    /// </summary>
    [RelayCommand]
    private void CloseManualInstallDialog() => IsManualInstallDialogOpen = false;

    [RelayCommand]
    private async Task CancelManualInstallAsync()
    {
        if (_manualPreparation is not { } preparation)
        {
            IsManualInstallDialogOpen = false;
            return;
        }

        preparation.Cancellation.Cancel();
        EndManualPreparation(preparation);
        if (preparation.IsClone)
        {
            return;
        }

        try
        {
            _ = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.CancelTemplateBuild));
            await _refreshStateAsync();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Apps", $"Canceling the template build failed: {ex.Message}", ex);
        }
    }

    private Task<IpcResponse> SendCreateTemplateAsync(string name, string baseImageId, CancellationToken ct) =>
        _backend.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.CreateTemplate,
                CreateTemplate: new CreateTemplateRequest(
                    Name: name,
                    Description: string.Empty,
                    BaseImageId: baseImageId)),
            ct);

    private Task<IpcResponse> SendCloneTemplateAsync(string sourceTemplateId, string name, CancellationToken ct) =>
        _backend.SendAsync(
            new IpcRequest(
                Guid.NewGuid().ToString("N"),
                IpcCommands.CloneTemplate,
                TemplateId: sourceTemplateId,
                Name: name),
            ct);

    private void NotifyManualPreparationChanged()
    {
        NotifyManualInstallChanged();
        WizardStore.CanOpenDesktop = CanStartManualInstall();
        RefreshAppsFromLastState();
    }

    private void NotifyManualInstallChanged()
    {
        OnPropertyChanged(nameof(ManualTemplateName));
        OnPropertyChanged(nameof(ManualTargetText));
        OnPropertyChanged(nameof(IsManualPreparing));
        OnPropertyChanged(nameof(ShowManualNotes));
        OnPropertyChanged(nameof(ManualPreparingText));
    }

    private void RefreshManualInstallLocalizedText()
    {
        NotifyManualInstallChanged();
        OnPropertyChanged(nameof(ManualSelectionNote));
    }
}
