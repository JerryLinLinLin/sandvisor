using System.Globalization;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.ViewModels;

public sealed partial class InspectorViewModel
{
    private string? _lastSelectionAnchorId;

    public event Action<InspectorSandboxOption>? InlineRenameStarted;

    public event Action? DetailInlineRenameStarted;

    // ---------- Overview Scheme A Edit Mode ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanEnterOverviewEditMode))]
    [NotifyPropertyChangedFor(nameof(OverviewEditButtonTooltip))]
    [NotifyPropertyChangedFor(nameof(ShowOverviewEditEnterButton))]
    [NotifyPropertyChangedFor(nameof(ShowOverviewEditHeaderControls))]
    [NotifyPropertyChangedFor(nameof(ShowOverviewEditActionBar))]
    public partial bool IsOverviewEditMode { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasActiveInlineRename))]
    public partial InspectorSandboxOption? RenamingOption { get; set; }

    public bool HasActiveInlineRename => RenamingOption is not null;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanExtractSelectedEditItems))]
    [NotifyPropertyChangedFor(nameof(CanExportSelectedEditReports))]
    [NotifyPropertyChangedFor(nameof(CanRenameSingleSelectedEditItem))]
    [NotifyPropertyChangedFor(nameof(CanDeleteSelectedEditItems))]
    [NotifyCanExecuteChangedFor(nameof(ExtractSingleOverviewArtifactsCommand))]
    [NotifyCanExecuteChangedFor(nameof(ExportSingleOverviewReportCommand))]
    public partial bool IsBusyHistoryAction { get; set; }

    public bool ShowOverviewEditEnterButton => !IsOverviewEditMode;

    public bool CanEnterOverviewEditMode => !IsOverviewEditMode
        && OverviewStatusFilter != InspectorOverviewStatusFilter.Running
        && HasVisibleStoppedOverviewSandboxes;

    public string? OverviewEditButtonTooltip => CanEnterOverviewEditMode
        ? null
        : Loc.Instance.InspectorOverviewEditDisabledTooltip;

    public bool ShowOverviewEditHeaderControls => IsOverviewEditMode;

    public int SelectedEditCount
    {
        get
        {
            int count = 0;
            for (int i = 0; i < Sandboxes.Count; i++)
            {
                if (!Sandboxes[i].IsRunning && Sandboxes[i].IsSelectedForEdit)
                {
                    count++;
                }
            }

            return count;
        }
    }

    public bool HasSelectedEditItems => SelectedEditCount > 0;

    public bool ShowOverviewEditActionBar => IsOverviewEditMode && HasSelectedEditItems;

    public bool AreAllStoppedSelected
    {
        get
        {
            bool hasStopped = false;
            for (int i = 0; i < OverviewSandboxes.Count; i++)
            {
                InspectorSandboxOption item = OverviewSandboxes[i];
                if (item.IsRunning)
                {
                    continue;
                }

                hasStopped = true;
                if (!item.IsSelectedForEdit)
                {
                    return false;
                }
            }

            return hasStopped;
        }
    }

    public string SelectAllEditButtonText => AreAllStoppedSelected
        ? Loc.Instance.InspectorEditDeselectAll
        : Loc.Instance.InspectorEditSelectAll;

    public string SelectedEditCountText => Loc.FormatApp("Inspector.EditSelectedCountFormat", SelectedEditCount);

    public string SelectedEditSizeText
    {
        get
        {
            long bytes = SumSelectedEditStorageBytes();
            return bytes > 0 ? FormatByteSize(bytes) : string.Empty;
        }
    }

    public bool HasSelectedEditSize => SumSelectedEditStorageBytes() > 0;

    public bool CanExtractSelectedEditItems => !IsBusyHistoryAction
        && !IsExtracting
        && CountSelectedExtractableItems() > 0;

    public string ExtractSelectedEditTooltip => CountSelectedExtractableItems() > 0
        ? Loc.Instance.InspectorExtractSelectedTooltip
        : Loc.Instance.InspectorNoExtractableArtifactsTooltip;

    public bool CanExportSelectedEditReports => !IsBusyHistoryAction && HasSelectedEditItems;

    public bool CanRenameSingleSelectedEditItem => !IsBusyHistoryAction
        && TryGetSingleSelectedArchivedOption() is not null;

    public bool CanDeleteSelectedEditItems => !IsBusyHistoryAction && HasSelectedEditItems;

    // ---------- Level 2 Detail Inline Rename (Archived Records) ----------

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowRenameDetailArchivedButton))]
    [NotifyPropertyChangedFor(nameof(ShowDetailSandboxComboBox))]
    public partial bool IsRenamingDetailArchived { get; set; }

    [ObservableProperty]
    public partial string DetailRenameDraftText { get; set; } = string.Empty;

    public bool ShowDetailSandboxComboBox => !IsRenamingDetailArchived;

    // ---------- Overview Edit Mode Commands ----------

    [RelayCommand]
    private void EnterOverviewEditMode()
    {
        if (!CanEnterOverviewEditMode)
        {
            return;
        }

        CancelInlineRename();
        ClearAllEditSelectionsCore();
        _lastSelectionAnchorId = null;
        IsOverviewEditMode = true;
        NotifyOverviewEditStateChanged();
    }

    [RelayCommand]
    private void ExitOverviewEditMode()
    {
        CancelInlineRename();
        ClearAllEditSelectionsCore();
        _lastSelectionAnchorId = null;
        if (IsOverviewEditMode)
        {
            IsOverviewEditMode = false;
        }

        NotifyOverviewEditStateChanged();
    }

    [RelayCommand]
    private void ToggleSelectAllStopped()
    {
        if (!IsOverviewEditMode || !HasVisibleStoppedOverviewSandboxes)
        {
            return;
        }

        bool selectAll = !AreAllStoppedSelected;
        string? lastStoppedId = null;
        for (int i = 0; i < OverviewSandboxes.Count; i++)
        {
            InspectorSandboxOption item = OverviewSandboxes[i];
            if (item.IsRunning)
            {
                continue;
            }

            item.IsSelectedForEdit = selectAll;
            lastStoppedId = item.SandboxId;
        }

        _lastSelectionAnchorId = selectAll ? lastStoppedId : null;
        NotifyOverviewEditStateChanged();
    }

    [RelayCommand]
    private void ClearOverviewSelection()
    {
        ClearAllEditSelectionsCore();
        _lastSelectionAnchorId = null;
        NotifyOverviewEditStateChanged();
    }

    public void HandleSpecimenActivated(InspectorSandboxOption option, bool isShiftHeld)
    {
        ArgumentNullException.ThrowIfNull(option);
        if (option.IsRenaming)
        {
            return;
        }

        if (!IsOverviewEditMode)
        {
            OpenSandboxDetail(option);
            return;
        }

        if (option.IsRunning)
        {
            return;
        }

        ToggleStoppedItemSelection(option, isShiftHeld);
    }

    public void ToggleStoppedItemSelection(InspectorSandboxOption option, bool isShiftHeld)
    {
        ArgumentNullException.ThrowIfNull(option);
        if (option.IsRunning)
        {
            return;
        }

        if (isShiftHeld && !string.IsNullOrWhiteSpace(_lastSelectionAnchorId))
        {
            int anchorIdx = -1;
            int clickedIdx = -1;
            for (int i = 0; i < OverviewSandboxes.Count; i++)
            {
                InspectorSandboxOption candidate = OverviewSandboxes[i];
                if (candidate.IsRunning)
                {
                    continue;
                }

                if (string.Equals(candidate.SandboxId, _lastSelectionAnchorId, StringComparison.OrdinalIgnoreCase))
                {
                    anchorIdx = i;
                }

                if (ReferenceEquals(candidate, option)
                    || string.Equals(candidate.SandboxId, option.SandboxId, StringComparison.OrdinalIgnoreCase))
                {
                    clickedIdx = i;
                }
            }

            if (anchorIdx >= 0 && clickedIdx >= 0)
            {
                int start = Math.Min(anchorIdx, clickedIdx);
                int end = Math.Max(anchorIdx, clickedIdx);
                for (int i = start; i <= end; i++)
                {
                    if (!OverviewSandboxes[i].IsRunning)
                    {
                        OverviewSandboxes[i].IsSelectedForEdit = true;
                    }
                }

                _lastSelectionAnchorId = option.SandboxId;
                NotifyOverviewEditStateChanged();
                return;
            }
        }

        option.IsSelectedForEdit = !option.IsSelectedForEdit;
        _lastSelectionAnchorId = option.SandboxId;
        NotifyOverviewEditStateChanged();
    }

    // ---------- Inline Rename (Overview & Level 2 Detail) ----------

    [RelayCommand]
    private void BeginInlineRename(InspectorSandboxOption? option)
    {
        InspectorSandboxOption? target = option ?? TryGetSingleSelectedArchivedOption();
        if (target is null
            || !target.CanRenameArchived
            || IsBusyHistoryAction
            || !OverviewSandboxes.Contains(target))
        {
            return;
        }

        CancelInlineRename();
        target.RenameDraftText = target.Name;
        target.IsRenaming = true;
        RenamingOption = target;
        InlineRenameStarted?.Invoke(target);
    }

    [RelayCommand]
    private void CancelInlineRename()
    {
        if (RenamingOption is null)
        {
            return;
        }

        InspectorSandboxOption current = RenamingOption;
        RenamingOption = null;
        current.IsRenaming = false;
        current.RenameDraftText = current.Name;
    }

    public async Task<bool> CommitInlineRenameAsync(InspectorSandboxOption? option = null)
    {
        InspectorSandboxOption? target = option ?? RenamingOption;
        if (target is null || !target.IsRenaming)
        {
            return false;
        }

        string draft = target.RenameDraftText ?? string.Empty;
        if (!ResourceNameValidator.TryNormalize(draft, out string normalized))
        {
            CancelInlineRename();
            _showToast(Loc.Instance.DialogErrorTitle, Loc.Instance.CommonRenameEmptyError, true);
            return false;
        }

        if (string.Equals(normalized, target.Name, StringComparison.Ordinal))
        {
            CancelInlineRename();
            return true;
        }

        RenamingOption = null;
        target.IsRenaming = false;
        return await RenameArchivedTelemetryCoreAsync(target, normalized);
    }

    [RelayCommand]
    private void BeginDetailArchivedRename()
    {
        if (SelectedSandbox is null || !SelectedSandbox.CanRenameArchived || IsBusyHistoryAction)
        {
            return;
        }

        DetailRenameDraftText = SelectedSandbox.Name;
        IsRenamingDetailArchived = true;
        DetailInlineRenameStarted?.Invoke();
    }

    [RelayCommand]
    private void CancelDetailArchivedRename()
    {
        if (!IsRenamingDetailArchived)
        {
            return;
        }

        IsRenamingDetailArchived = false;
        DetailRenameDraftText = SelectedSandbox?.Name ?? string.Empty;
    }

    [RelayCommand]
    private async Task CommitDetailArchivedRenameAsync()
    {
        if (!IsRenamingDetailArchived || SelectedSandbox is null)
        {
            return;
        }

        InspectorSandboxOption target = SelectedSandbox;
        string draft = DetailRenameDraftText ?? string.Empty;
        IsRenamingDetailArchived = false;

        if (!ResourceNameValidator.TryNormalize(draft, out string normalized))
        {
            _showToast(Loc.Instance.DialogErrorTitle, Loc.Instance.CommonRenameEmptyError, true);
            return;
        }

        if (string.Equals(normalized, target.Name, StringComparison.Ordinal))
        {
            return;
        }

        await RenameArchivedTelemetryCoreAsync(target, normalized);
    }

    private async Task<bool> RenameArchivedTelemetryCoreAsync(InspectorSandboxOption target, string newName)
    {
        IsBusyHistoryAction = true;
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.RenameSandboxTelemetry,
                    SandboxId: target.SandboxId,
                    RenameTelemetry: new RenameTelemetryRequest(target.SandboxId, newName)));

            if (!response.Success)
            {
                _showToast(Loc.Instance.DialogErrorTitle, response.ErrorMessage ?? Loc.Instance.CommonError, true);
                return false;
            }

            target.Name = newName;
            target.RenameDraftText = newName;
            _showToast(newName, Loc.FormatApp("Common.RenamedStatus", newName), false);
            return true;
        }
        finally
        {
            IsBusyHistoryAction = false;
        }
    }

    // ---------- Delete / Clear Telemetry Confirmation & Execution ----------

    [RelayCommand]
    private void RequestDeleteSelectedOverview()
    {
        List<InspectorSandboxOption> targets = CollectSelectedStoppedOptions();
        if (targets.Count == 0 || IsBusyHistoryAction)
        {
            return;
        }

        RequestDeleteTelemetryCore(targets);
    }

    [RelayCommand]
    private void RequestDeleteSingleOverview(InspectorSandboxOption? option)
    {
        if (option is null || option.IsRunning || IsBusyHistoryAction)
        {
            return;
        }

        RequestDeleteTelemetryCore([option]);
    }

    [RelayCommand]
    private void RequestDeleteSelectedDetailTelemetry()
    {
        if (SelectedSandbox is null || IsSelectedRunning || IsBusyHistoryAction)
        {
            return;
        }

        RequestDeleteTelemetryCore([SelectedSandbox]);
    }

    private void RequestDeleteTelemetryCore(List<InspectorSandboxOption> targets)
    {
        if (targets.Count == 0)
        {
            return;
        }

        int archivedCount = 0;
        int persistentCount = 0;
        long totalBytes = 0;
        for (int i = 0; i < targets.Count; i++)
        {
            if (targets[i].IsArchived)
            {
                archivedCount++;
            }
            else
            {
                persistentCount++;
            }

            totalBytes += Math.Max(0L, targets[i].StorageSizeBytes);
        }

        string sizeDisplay = totalBytes > 0 ? FormatByteSize(totalBytes) : string.Empty;
        string title;
        string message;
        string primaryLabel;

        if (archivedCount > 0 && persistentCount == 0)
        {
            title = Loc.Instance.InspectorDeleteConfirmTitle;
            primaryLabel = Loc.Instance.SandboxesDelete;
            message = targets.Count == 1
                ? (!string.IsNullOrEmpty(sizeDisplay)
                    ? Loc.FormatApp("Inspector.DeleteArchivedSingleSizeMessage", targets[0].Name, sizeDisplay)
                    : Loc.FormatApp("Inspector.DeleteArchivedSingleMessage", targets[0].Name))
                : (!string.IsNullOrEmpty(sizeDisplay)
                    ? Loc.FormatApp("Inspector.DeleteArchivedMultiSizeMessage", archivedCount, sizeDisplay)
                    : Loc.FormatApp("Inspector.DeleteArchivedMultiMessage", archivedCount));
        }
        else if (persistentCount > 0 && archivedCount == 0)
        {
            title = Loc.Instance.InspectorClearConfirmTitle;
            primaryLabel = Loc.Instance.InspectorClearRecordAction;
            message = targets.Count == 1
                ? (!string.IsNullOrEmpty(sizeDisplay)
                    ? Loc.FormatApp("Inspector.ClearPersistentSingleSizeMessage", targets[0].Name, sizeDisplay)
                    : Loc.FormatApp("Inspector.ClearPersistentSingleMessage", targets[0].Name))
                : (!string.IsNullOrEmpty(sizeDisplay)
                    ? Loc.FormatApp("Inspector.ClearPersistentMultiSizeMessage", persistentCount, sizeDisplay)
                    : Loc.FormatApp("Inspector.ClearPersistentMultiMessage", persistentCount));
        }
        else
        {
            title = Loc.Instance.InspectorDeleteConfirmTitle;
            primaryLabel = Loc.Instance.SandboxesDelete;
            message = !string.IsNullOrEmpty(sizeDisplay)
                ? Loc.FormatApp("Inspector.DeleteMixedSizeMessage", archivedCount, persistentCount, sizeDisplay)
                : Loc.FormatApp("Inspector.DeleteMixedMessage", archivedCount, persistentCount);
        }

        _showDialog(new ModalDialogViewModel(
            kind: ModalDialogKind.Confirm,
            title: title,
            message: message,
            primaryLabel: primaryLabel,
            close: _closeDialog,
            isPrimaryDanger: true,
            cancelLabel: Loc.Instance.CommonCancel,
            onPrimaryAsync: () => ExecuteDeleteTelemetryConfirmedAsync(targets)));
    }

    private async Task ExecuteDeleteTelemetryConfirmedAsync(List<InspectorSandboxOption> targets)
    {
        if (targets.Count == 0 || IsBusyHistoryAction)
        {
            return;
        }

        var ids = new List<string>(targets.Count);
        for (int i = 0; i < targets.Count; i++)
        {
            ids.Add(targets[i].SandboxId);
        }

        CancelInlineRename();
        CancelDetailArchivedRename();
        IsBusyHistoryAction = true;
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.DeleteSandboxTelemetry,
                    DeleteTelemetry: new DeleteTelemetryRequest(ids)));

            if (!response.Success)
            {
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            DeleteTelemetryResult? result = response.DeleteTelemetryResult;
            var deletedSet = new HashSet<string>(result?.DeletedSandboxIds ?? [], StringComparer.OrdinalIgnoreCase);
            var clearedSet = new HashSet<string>(result?.ClearedSandboxIds ?? [], StringComparer.OrdinalIgnoreCase);

            string? currentSelectedId = SelectedSandbox?.SandboxId;
            bool selectedWasDeleted = currentSelectedId is not null && deletedSet.Contains(currentSelectedId);
            bool selectedWasCleared = currentSelectedId is not null && clearedSet.Contains(currentSelectedId);

            _suppressSelectionFetch = true;
            try
            {
                for (int i = Sandboxes.Count - 1; i >= 0; i--)
                {
                    InspectorSandboxOption opt = Sandboxes[i];
                    if (deletedSet.Contains(opt.SandboxId))
                    {
                        opt.IsSelectedForEdit = false;
                        Sandboxes.RemoveAt(i);
                    }
                    else if (clearedSet.Contains(opt.SandboxId))
                    {
                        opt.IsSelectedForEdit = false;
                        opt.ProcessCount = 0;
                        opt.ExtractableArtifactCount = 0;
                        opt.PersistenceCount = 0;
                        opt.BlockedNetworkCount = 0;
                        opt.StorageSizeBytes = 0;
                        opt.LastEventUtc = null;
                        opt.SafetyScore = null;
                        opt.Verdict = null;
                        opt.DetectionAlertCount = 0;
                        opt.IsForensicHoldActive = false;
                    }
                }

                if (selectedWasDeleted)
                {
                    _lastSummaryEtag = null;
                    SelectedSandbox = Sandboxes.Count > 0 ? Sandboxes[0] : null;
                    ResetDetailOverlaysAndSelection();
                    ClearTelemetryViews();
                    if (!IsOverviewMode)
                    {
                        IsOverviewMode = true;
                    }
                }
                else if (selectedWasCleared)
                {
                    _lastSummaryEtag = null;
                    ResetDetailOverlaysAndSelection();
                    ClearTelemetryViews();
                }
            }
            finally
            {
                _suppressSelectionFetch = false;
            }

            RebuildOverviewGroups();
            if (IsOverviewEditMode && !HasAnyStoppedSandboxes)
            {
                ExitOverviewEditMode();
            }
            else
            {
                NotifyOverviewEditStateChanged();
            }

            NotifySelectedSandboxRuntimeProperties();

            int totalMutated = deletedSet.Count + clearedSet.Count;
            if (totalMutated > 0)
            {
                long freedBytes = result?.FreedBytes ?? 0;
                string body = freedBytes > 0
                    ? Loc.FormatApp("Inspector.DeleteCompletedWithSizeToast", totalMutated, FormatByteSize(freedBytes))
                    : Loc.FormatApp("Inspector.DeleteCompletedToast", totalMutated);
                _showToast(Loc.Instance.NavInspector, body, false);
            }

            await RefreshOverviewCoreAsync();
        }
        finally
        {
            IsBusyHistoryAction = false;
        }
    }

    // ---------- Overview & Detail Artifact Extraction + Behavior Report Export ----------

    [RelayCommand]
    private async Task ExtractSelectedOverviewArtifactsAsync()
    {
        List<InspectorSandboxOption> selected = CollectSelectedStoppedOptions();
        var extractable = new List<InspectorSandboxOption>();
        for (int i = 0; i < selected.Count; i++)
        {
            if (selected[i].ExtractableArtifactCount > 0)
            {
                extractable.Add(selected[i]);
            }
        }

        if (extractable.Count == 0 || IsExtracting || IsBusyHistoryAction)
        {
            return;
        }

        await ExtractArtifactsForOptionsCoreAsync(extractable);
    }

    private bool CanExecuteExtractSingleOverviewArtifacts(InspectorSandboxOption? option) =>
        option is { CanExtractOverviewArtifacts: true }
        && !IsExtracting
        && !IsBusyHistoryAction;

    [RelayCommand(CanExecute = nameof(CanExecuteExtractSingleOverviewArtifacts))]
    private async Task ExtractSingleOverviewArtifactsAsync(InspectorSandboxOption? option)
    {
        if (!CanExecuteExtractSingleOverviewArtifacts(option))
        {
            return;
        }

        await ExtractArtifactsForOptionsCoreAsync([option!]);
    }

    private async Task ExtractArtifactsForOptionsCoreAsync(List<InspectorSandboxOption> targets)
    {
        IsExtracting = true;
        try
        {
            string desktopDir = ResolveDesktopDirectory();
            string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
            int succeeded = 0;
            string? lastPath = null;
            string? lastError = null;
            string? lastWarning = null;

            for (int i = 0; i < targets.Count; i++)
            {
                InspectorSandboxOption option = targets[i];
                string suffix = targets.Count > 1 ? $"-{i + 1:D2}" : string.Empty;
                string targetPath = Path.Combine(
                    desktopDir,
                    $"Sandvisor-Artifacts-{SanitizeFileName(option.Name)}-{stamp}{suffix}.zip");

                IpcResponse response = await _backend.SendAsync(
                    new IpcRequest(
                        Guid.NewGuid().ToString("N"),
                        IpcCommands.ExtractArtifacts,
                        ExtractArtifacts: new ExtractArtifactsRequest(option.SandboxId, null, targetPath)));

                if (response.Success)
                {
                    succeeded++;
                    lastPath = string.IsNullOrWhiteSpace(response.ExtractedArtifactPath)
                        ? targetPath
                        : response.ExtractedArtifactPath;
                    lastWarning = response.WarningMessage ?? lastWarning;
                }
                else
                {
                    lastError = response.ErrorMessage;
                }
            }

            if (succeeded == 0)
            {
                _showErrorDialog(lastError ?? Loc.Instance.CommonError);
            }
            else if (succeeded == 1 && !string.IsNullOrWhiteSpace(lastPath))
            {
                ShowResultToast(
                    Loc.Instance.InspectorExportArtifactsTitle,
                    Loc.FormatApp("Inspector.ArtifactsSavedFormat", lastPath, ArtifactArchiveFormat.Password),
                    lastWarning);
            }
            else
            {
                ShowResultToast(
                    Loc.Instance.InspectorExportArtifactsTitle,
                    Loc.FormatApp("Inspector.BatchExtractSavedFormat", succeeded, desktopDir, ArtifactArchiveFormat.Password),
                    lastWarning);
            }
        }
        finally
        {
            IsExtracting = false;
        }
    }

    [RelayCommand]
    private async Task ExportSelectedOverviewReportsAsync()
    {
        List<InspectorSandboxOption> selected = CollectSelectedStoppedOptions();
        if (selected.Count == 0 || IsBusyHistoryAction)
        {
            return;
        }

        await ExportBehaviorReportsCoreAsync(selected);
    }

    private bool CanExecuteExportSingleOverviewReport(InspectorSandboxOption? option) =>
        option is not null && !IsBusyHistoryAction;

    [RelayCommand(CanExecute = nameof(CanExecuteExportSingleOverviewReport))]
    private async Task ExportSingleOverviewReportAsync(InspectorSandboxOption? option)
    {
        if (!CanExecuteExportSingleOverviewReport(option))
        {
            return;
        }

        await ExportBehaviorReportsCoreAsync([option!]);
    }

    [RelayCommand]
    private async Task ExportSelectedDetailReportAsync()
    {
        if (SelectedSandbox is null || IsBusyHistoryAction)
        {
            return;
        }

        await ExportBehaviorReportsCoreAsync([SelectedSandbox]);
    }

    private async Task ExportBehaviorReportsCoreAsync(List<InspectorSandboxOption> targets)
    {
        if (targets.Count == 0)
        {
            return;
        }

        var ids = new List<string>(targets.Count);
        for (int i = 0; i < targets.Count; i++)
        {
            ids.Add(targets[i].SandboxId);
        }

        string format = targets.Count == 1 ? "html" : "zip";
        string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture);
        string desktopDir = ResolveDesktopDirectory();
        string targetPath = targets.Count == 1
            ? Path.Combine(desktopDir, $"Sandvisor-Report-{SanitizeFileName(targets[0].Name)}-{stamp}.html")
            : Path.Combine(desktopDir, $"Sandvisor-Reports-{stamp}.zip");

        IsBusyHistoryAction = true;
        try
        {
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(
                    Guid.NewGuid().ToString("N"),
                    IpcCommands.ExportBehaviorReport,
                    ExportBehaviorReport: new ExportBehaviorReportRequest(
                        SandboxIds: ids,
                        OutputPath: targetPath,
                        Format: format)));

            if (!response.Success)
            {
                _showErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            string savedPath = string.IsNullOrWhiteSpace(response.ExportedReportPath)
                ? targetPath
                : response.ExportedReportPath;

            _showToast(
                Loc.Instance.InspectorExportReportTitle,
                Loc.FormatApp("Inspector.ExportSavedFormat", savedPath),
                false);
        }
        finally
        {
            IsBusyHistoryAction = false;
        }
    }

    // ---------- Helpers ----------

    private void ClearAllEditSelectionsCore()
    {
        for (int i = 0; i < Sandboxes.Count; i++)
        {
            Sandboxes[i].IsSelectedForEdit = false;
        }
    }

    private List<InspectorSandboxOption> CollectSelectedStoppedOptions()
    {
        var result = new List<InspectorSandboxOption>();
        for (int i = 0; i < Sandboxes.Count; i++)
        {
            if (!Sandboxes[i].IsRunning && Sandboxes[i].IsSelectedForEdit)
            {
                result.Add(Sandboxes[i]);
            }
        }

        return result;
    }

    private InspectorSandboxOption? TryGetSingleSelectedArchivedOption()
    {
        InspectorSandboxOption? found = null;
        for (int i = 0; i < Sandboxes.Count; i++)
        {
            InspectorSandboxOption item = Sandboxes[i];
            if (item.IsRunning || !item.IsSelectedForEdit)
            {
                continue;
            }

            if (found is not null)
            {
                return null;
            }

            found = item;
        }

        return found is { CanRenameArchived: true } && OverviewSandboxes.Contains(found)
            ? found
            : null;
    }

    private int CountSelectedExtractableItems()
    {
        int count = 0;
        for (int i = 0; i < Sandboxes.Count; i++)
        {
            InspectorSandboxOption item = Sandboxes[i];
            if (!item.IsRunning && item.IsSelectedForEdit && item.ExtractableArtifactCount > 0)
            {
                count++;
            }
        }

        return count;
    }

    private long SumSelectedEditStorageBytes()
    {
        long total = 0;
        for (int i = 0; i < Sandboxes.Count; i++)
        {
            InspectorSandboxOption item = Sandboxes[i];
            if (!item.IsRunning && item.IsSelectedForEdit && item.StorageSizeBytes > 0)
            {
                total += item.StorageSizeBytes;
            }
        }

        return total;
    }

    private void NotifyOverviewEditStateChanged()
    {
        OnPropertyChanged(nameof(HasAnyStoppedSandboxes));
        OnPropertyChanged(nameof(HasVisibleStoppedOverviewSandboxes));
        OnPropertyChanged(nameof(CanEnterOverviewEditMode));
        OnPropertyChanged(nameof(OverviewEditButtonTooltip));
        OnPropertyChanged(nameof(ShowOverviewEditEnterButton));
        OnPropertyChanged(nameof(ShowOverviewEditHeaderControls));
        OnPropertyChanged(nameof(SelectedEditCount));
        OnPropertyChanged(nameof(HasSelectedEditItems));
        OnPropertyChanged(nameof(ShowOverviewEditActionBar));
        OnPropertyChanged(nameof(AreAllStoppedSelected));
        OnPropertyChanged(nameof(SelectAllEditButtonText));
        OnPropertyChanged(nameof(SelectedEditCountText));
        OnPropertyChanged(nameof(SelectedEditSizeText));
        OnPropertyChanged(nameof(HasSelectedEditSize));
        OnPropertyChanged(nameof(CanExtractSelectedEditItems));
        OnPropertyChanged(nameof(ExtractSelectedEditTooltip));
        OnPropertyChanged(nameof(CanExportSelectedEditReports));
        OnPropertyChanged(nameof(CanRenameSingleSelectedEditItem));
        OnPropertyChanged(nameof(CanDeleteSelectedEditItems));
    }
}
