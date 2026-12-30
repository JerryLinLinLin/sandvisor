using System.Collections.ObjectModel;
using System.Globalization;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.ViewModels;

public sealed partial class RulePackRowViewModel : ObservableObject
{
    private readonly Func<RulePackRowViewModel, bool, Task> _onToggledAsync;
    private string? _cachedPreviewJson;
    private bool _suppressToggleCallback;

    public RulePackRowViewModel(
        RulePackInfo info,
        Func<RulePackRowViewModel, bool, Task> onToggledAsync)
    {
        Info = info;
        _cachedPreviewJson = string.IsNullOrWhiteSpace(info.PreviewJson) ? null : info.PreviewJson;
        _onToggledAsync = onToggledAsync;
        _suppressToggleCallback = true;
        try
        {
            IsEnabled = info.IsEnabled;
        }
        finally
        {
            _suppressToggleCallback = false;
        }
    }

    public RulePackInfo Info { get; private set; }

    public string PackId => Info.PackId;

    public AstaRuleLayer Layer => Info.Layer;

    public bool IsBuiltIn => Info.IsBuiltIn;

    public bool IsCustom => !Info.IsBuiltIn;

    public IconKind Icon => ResolvePackIcon(Info);

    public string DisplayName => ResolveLocalizedPackName(Info);

    public string InfoTooltip => ResolveLocalizedPackTooltip(Info);

    public int ActiveRuleCount => IsEnabled ? Info.RuleCount : 0;

    public int TotalRuleCount => Info.RuleCount;

    public string RuleCountText => string.Create(
        CultureInfo.InvariantCulture,
        $"{ActiveRuleCount}/{TotalRuleCount}");

    public string CountTooltip => Info.GraphRuleCount > 0
        ? Loc.FormatApp("RulePacks.CountWithGraphTooltipFormat", ActiveRuleCount, TotalRuleCount, Info.GraphRuleCount)
        : Loc.FormatApp("RulePacks.CountTooltipFormat", ActiveRuleCount, TotalRuleCount);

    public bool HasLoadedPreviewJson => !string.IsNullOrWhiteSpace(_cachedPreviewJson ?? Info.PreviewJson);

    public string PreviewJsonText
    {
        get
        {
            string? preview = _cachedPreviewJson ?? Info.PreviewJson;
            return string.IsNullOrWhiteSpace(preview)
                ? Loc.Instance.RulePacksJsonPreviewUnavailable
                : preview;
        }
    }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsDisabled))]
    [NotifyPropertyChangedFor(nameof(ActiveRuleCount))]
    [NotifyPropertyChangedFor(nameof(RuleCountText))]
    [NotifyPropertyChangedFor(nameof(CountTooltip))]
    public partial bool IsEnabled { get; set; }

    public bool IsDisabled => !IsEnabled;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInteract))]
    public partial bool IsBusy { get; set; }

    public bool CanInteract => !IsBusy;

    public void UpdateInfo(RulePackInfo updated)
    {
        Info = updated;
        if (!string.IsNullOrWhiteSpace(updated.PreviewJson))
        {
            _cachedPreviewJson = updated.PreviewJson;
        }

        SetEnabledWithoutCallback(updated.IsEnabled);
        OnPropertyChanged(nameof(Icon));
        OnPropertyChanged(nameof(DisplayName));
        OnPropertyChanged(nameof(InfoTooltip));
        OnPropertyChanged(nameof(ActiveRuleCount));
        OnPropertyChanged(nameof(TotalRuleCount));
        OnPropertyChanged(nameof(RuleCountText));
        OnPropertyChanged(nameof(CountTooltip));
        OnPropertyChanged(nameof(HasLoadedPreviewJson));
        OnPropertyChanged(nameof(PreviewJsonText));
    }

    public void SetPreviewJson(string? previewJson)
    {
        _cachedPreviewJson = string.IsNullOrWhiteSpace(previewJson) ? null : previewJson;
        OnPropertyChanged(nameof(HasLoadedPreviewJson));
        OnPropertyChanged(nameof(PreviewJsonText));
    }

    public void SetEnabledWithoutCallback(bool enabled)
    {
        _suppressToggleCallback = true;
        try
        {
            IsEnabled = enabled;
        }
        finally
        {
            _suppressToggleCallback = false;
        }
    }

    public void RefreshLocalizedText()
    {
        OnPropertyChanged(nameof(DisplayName));
        OnPropertyChanged(nameof(InfoTooltip));
        OnPropertyChanged(nameof(CountTooltip));
        OnPropertyChanged(nameof(PreviewJsonText));
    }

    partial void OnIsEnabledChanged(bool value)
    {
        if (_suppressToggleCallback)
        {
            return;
        }

        _ = _onToggledAsync(this, value);
    }

    internal static IconKind ResolvePackIcon(RulePackInfo info)
    {
        if (!info.IsBuiltIn)
        {
            return IconKind.FileText;
        }

        return info.PackId.ToLowerInvariant() switch
        {
            "benign-profiles" => IconKind.Package,
            "windows-baseline" => IconKind.Shield,
            "threat-behaviors" => IconKind.Activity,
            "api-hooks" => IconKind.Code,
            "kill-chains" => IconKind.Zap,
            "host-integrity" => IconKind.Lock,
            _ => info.Layer switch
            {
                AstaRuleLayer.ApiHook => IconKind.Code,
                AstaRuleLayer.Specific => IconKind.Zap,
                AstaRuleLayer.Custom => IconKind.FileText,
                _ => IconKind.Shield,
            },
        };
    }

    internal static string ResolveLocalizedPackName(RulePackInfo info)
    {
        if (!info.IsBuiltIn)
        {
            return info.Name;
        }

        return info.PackId.ToLowerInvariant() switch
        {
            "benign-profiles" => Loc.Instance.RulePacksPackBenignProfilesName,
            "windows-baseline" => Loc.Instance.RulePacksPackWindowsBaselineName,
            "threat-behaviors" => Loc.Instance.RulePacksPackThreatBehaviorsName,
            "api-hooks" => Loc.Instance.RulePacksPackApiHooksName,
            "kill-chains" => Loc.Instance.RulePacksPackKillChainsName,
            "host-integrity" => Loc.Instance.RulePacksPackHostIntegrityName,
            _ => info.Name,
        };
    }

    internal static string ResolveLocalizedPackTooltip(RulePackInfo info)
    {
        if (!info.IsBuiltIn)
        {
            return !string.IsNullOrWhiteSpace(info.Description)
                ? info.Description
                : Loc.Instance.RulePacksPackCustomDefaultTip;
        }

        return info.PackId.ToLowerInvariant() switch
        {
            "benign-profiles" => Loc.Instance.RulePacksPackBenignProfilesTip,
            "windows-baseline" => Loc.Instance.RulePacksPackWindowsBaselineTip,
            "threat-behaviors" => Loc.Instance.RulePacksPackThreatBehaviorsTip,
            "api-hooks" => Loc.Instance.RulePacksPackApiHooksTip,
            "kill-chains" => Loc.Instance.RulePacksPackKillChainsTip,
            "host-integrity" => Loc.Instance.RulePacksPackHostIntegrityTip,
            _ => !string.IsNullOrWhiteSpace(info.Description) ? info.Description : info.Name,
        };
    }
}

public sealed partial class RulePacksModalViewModel : ObservableObject, IDisposable
{
    private readonly ISandvisorBackendClient _backend;
    private readonly ShellUiCallbacks _ui;
    private readonly Action<IReadOnlyList<RulePackInfo>> _onSynced;
    private readonly Action _closeModal;

    private int _maxCustomPacks = 4;
    private int _loadGeneration;
    private int _previewLoadGeneration;
    private CancellationTokenSource? _previewLoadCts;
    private bool _disposed;

    public RulePacksModalViewModel(
        ISandvisorBackendClient backend,
        ShellUiCallbacks ui,
        Action<IReadOnlyList<RulePackInfo>> onSynced,
        Action closeModal)
    {
        ArgumentNullException.ThrowIfNull(backend);
        ArgumentNullException.ThrowIfNull(ui);
        ArgumentNullException.ThrowIfNull(onSynced);
        ArgumentNullException.ThrowIfNull(closeModal);

        _backend = backend;
        _ui = ui;
        _onSynced = onSynced;
        _closeModal = closeModal;
    }

    public ObservableCollection<RulePackRowViewModel> RulePacks { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(ShowEmptyState))]
    [NotifyPropertyChangedFor(nameof(CanImportCustomPack))]
    [NotifyPropertyChangedFor(nameof(ImportButtonTooltip))]
    public partial bool IsLoading { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanInteract))]
    [NotifyPropertyChangedFor(nameof(CanImportCustomPack))]
    [NotifyPropertyChangedFor(nameof(ImportButtonTooltip))]
    public partial bool IsMutating { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsInspectingRulePack))]
    [NotifyPropertyChangedFor(nameof(IsShowingRulePackList))]
    [NotifyPropertyChangedFor(nameof(ModalHeaderTitle))]
    [NotifyPropertyChangedFor(nameof(InspectingPreviewJson))]
    public partial RulePackRowViewModel? InspectingRulePack { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(InspectingPreviewJson))]
    public partial bool IsLoadingPreview { get; set; }

    public bool IsInspectingRulePack => InspectingRulePack is not null;

    public bool IsShowingRulePackList => InspectingRulePack is null;

    public bool CanInteract => !IsMutating;

    public bool ShowEmptyState => !IsLoading && RulePacks.Count == 0;

    public string ModalHeaderTitle => InspectingRulePack is { } pack
        ? pack.DisplayName
        : Loc.Instance.RulePacksModalTitle;

    public string InspectingPreviewJson => IsLoadingPreview
        ? Loc.Instance.RulePacksLoadingPreview
        : (InspectingRulePack?.PreviewJsonText ?? Loc.Instance.RulePacksJsonPreviewUnavailable);

    public int CustomPackCount
    {
        get
        {
            int count = 0;
            for (int i = 0; i < RulePacks.Count; i++)
            {
                if (RulePacks[i].IsCustom)
                {
                    count++;
                }
            }

            return count;
        }
    }

    public bool CanImportCustomPack => !IsLoading && !IsMutating && CustomPackCount < _maxCustomPacks;

    public string? ImportButtonTooltip => CustomPackCount >= _maxCustomPacks
        ? Loc.FormatApp("RulePacks.ImportQuotaReachedTooltipFormat", _maxCustomPacks)
        : null;

    public async Task OpenAsync()
    {
        if (_disposed)
        {
            return;
        }

        CancelPendingPreviewLoad();
        IsLoadingPreview = false;
        InspectingRulePack = null;
        await ReloadFromServiceAsync();
    }

    public async Task ReloadFromServiceAsync()
    {
        if (_disposed)
        {
            return;
        }

        int generation = Interlocked.Increment(ref _loadGeneration);
        IsLoading = true;
        try
        {
            IpcResponse response = await _backend.ListRulePacksAsync();
            if (_disposed || generation != _loadGeneration)
            {
                return;
            }

            if (response.Success && response.RulePacks is { } packsResp)
            {
                _maxCustomPacks = Math.Max(1, packsResp.MaxCustomPacks);
                ApplyLoadedPacks(packsResp.Packs);
                _onSynced(packsResp.Packs);
            }
            else
            {
                ApplyLoadedPacks([]);
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("RulePacks", $"Failed to load detection rule packs: {ex.Message}");
        }
        finally
        {
            if (generation == _loadGeneration)
            {
                IsLoading = false;
            }
        }
    }

    public async Task ImportCustomRulePackFromFileAsync(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath) || !CanImportCustomPack)
        {
            return;
        }

        IsMutating = true;
        try
        {
            IpcResponse response = await _backend.ImportCustomRulePackAsync(
                new ImportCustomRulePackRequest(filePath.Trim()));

            if (!response.Success)
            {
                if (IsElevationCancelled(response))
                {
                    _ui.ShowToast(Loc.Instance.RulePacksModalTitle, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    return;
                }

                _ui.ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            string importedName = response.RulePack?.Name ?? Path.GetFileName(filePath);
            await ReloadFromServiceAsync();
            _ui.ShowInfoToast(
                Loc.Instance.RulePacksModalTitle,
                Loc.FormatApp("RulePacks.ToastImportedFormat", importedName));
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("RulePacks", $"Failed to import custom rule pack '{filePath}': {ex.Message}");
            if (!_disposed)
            {
                _ui.ShowErrorDialog(ex.Message);
            }
        }
        finally
        {
            IsMutating = false;
        }
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < RulePacks.Count; i++)
        {
            RulePacks[i].RefreshLocalizedText();
        }

        OnPropertyChanged(nameof(ModalHeaderTitle));
        OnPropertyChanged(nameof(InspectingPreviewJson));
        OnPropertyChanged(nameof(ImportButtonTooltip));
    }

    public void Dispose()
    {
        _disposed = true;
        CancelPendingPreviewLoad();
    }

    private void CancelPendingPreviewLoad()
    {
        Interlocked.Increment(ref _previewLoadGeneration);
        CancellationTokenSource? cts = Interlocked.Exchange(ref _previewLoadCts, null);
        if (cts is not null)
        {
            try
            {
                cts.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            cts.Dispose();
        }
    }

    // ---------- Commands ----------

    [RelayCommand]
    private void Close()
    {
        if (!CanInteract)
        {
            return;
        }

        CancelPendingPreviewLoad();
        IsLoadingPreview = false;
        InspectingRulePack = null;
        _closeModal();
    }

    [RelayCommand(AllowConcurrentExecutions = true)]
    private async Task InspectRulePackAsync(RulePackRowViewModel? pack)
    {
        if (pack is null || _disposed)
        {
            return;
        }

        InspectingRulePack = pack;
        if (pack.HasLoadedPreviewJson)
        {
            CancelPendingPreviewLoad();
            IsLoadingPreview = false;
            OnPropertyChanged(nameof(InspectingPreviewJson));
            return;
        }

        CancelPendingPreviewLoad();
        int generation = Volatile.Read(ref _previewLoadGeneration);
        var cts = new CancellationTokenSource();
        CancellationTokenSource? prior = Interlocked.Exchange(ref _previewLoadCts, cts);
        if (prior is not null)
        {
            try
            {
                prior.Cancel();
            }
            catch (ObjectDisposedException)
            {
            }

            prior.Dispose();
        }

        CancellationToken ct = cts.Token;
        IsLoadingPreview = true;
        try
        {
            IpcResponse response = await _backend.GetRulePackPreviewAsync(pack.PackId, ct);
            if (_disposed
                || ct.IsCancellationRequested
                || generation != Volatile.Read(ref _previewLoadGeneration)
                || !ReferenceEquals(InspectingRulePack, pack))
            {
                return;
            }

            if (response.Success
                && response.RulePackPreview is { } preview
                && !string.IsNullOrWhiteSpace(preview.PreviewJson))
            {
                pack.SetPreviewJson(preview.PreviewJson);
            }
            else if (!response.Success)
            {
                AppDiagnostics.Debug("RulePacks", $"GetRulePackPreview failed for '{pack.PackId}': {response.ErrorMessage}");
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("RulePacks", $"Failed to fetch rule pack preview for '{pack.PackId}': {ex.Message}");
        }
        finally
        {
            if (Interlocked.CompareExchange(ref _previewLoadCts, null, cts) == cts)
            {
                cts.Dispose();
            }

            if (!_disposed && generation == Volatile.Read(ref _previewLoadGeneration))
            {
                IsLoadingPreview = false;
                OnPropertyChanged(nameof(InspectingPreviewJson));
            }
        }
    }

    [RelayCommand]
    private void CloseRulePackInspector()
    {
        CancelPendingPreviewLoad();
        IsLoadingPreview = false;
        InspectingRulePack = null;
    }

    [RelayCommand]
    private async Task DeleteRulePackAsync(RulePackRowViewModel? pack)
    {
        if (pack is null || !pack.IsCustom || !CanInteract)
        {
            return;
        }

        pack.IsBusy = true;
        IsMutating = true;
        try
        {
            IpcResponse response = await _backend.DeleteCustomRulePackAsync(
                new DeleteCustomRulePackRequest(pack.PackId));

            if (!response.Success)
            {
                if (IsElevationCancelled(response))
                {
                    _ui.ShowToast(Loc.Instance.RulePacksModalTitle, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    return;
                }

                _ui.ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (ReferenceEquals(InspectingRulePack, pack))
            {
                InspectingRulePack = null;
            }

            string deletedName = pack.DisplayName;
            await ReloadFromServiceAsync();
            _ui.ShowInfoToast(
                Loc.Instance.RulePacksModalTitle,
                Loc.FormatApp("RulePacks.ToastDeletedFormat", deletedName));
        }
        finally
        {
            pack.IsBusy = false;
            IsMutating = false;
        }
    }

    private async Task OnRowToggledAsync(RulePackRowViewModel row, bool desiredEnabled)
    {
        if (_disposed)
        {
            return;
        }

        if (!CanInteract)
        {
            row.SetEnabledWithoutCallback(!desiredEnabled);
            return;
        }

        row.IsBusy = true;
        IsMutating = true;
        try
        {
            IpcResponse response = await _backend.ToggleRulePackAsync(
                new ToggleRulePackRequest(row.PackId, desiredEnabled));

            if (!response.Success)
            {
                row.SetEnabledWithoutCallback(!desiredEnabled);
                if (IsElevationCancelled(response))
                {
                    _ui.ShowToast(Loc.Instance.RulePacksModalTitle, Loc.Instance.CommonElevationCancelled, ToastSeverity.Info);
                    return;
                }

                _ui.ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            if (response.RulePack is { } updatedPack)
            {
                row.UpdateInfo(updatedPack);
            }
            else
            {
                row.UpdateInfo(row.Info with { IsEnabled = desiredEnabled });
            }

            NotifyCurrentPacksSynced();
            _ui.ShowInfoToast(
                Loc.Instance.RulePacksModalTitle,
                Loc.FormatApp(
                    desiredEnabled ? "RulePacks.ToastEnabledFormat" : "RulePacks.ToastDisabledFormat",
                    row.DisplayName));
        }
        catch (OperationCanceledException)
        {
            row.SetEnabledWithoutCallback(!desiredEnabled);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            row.SetEnabledWithoutCallback(!desiredEnabled);
            AppDiagnostics.Warning("RulePacks", $"Failed to toggle rule pack '{row.PackId}': {ex.Message}");
            if (!_disposed)
            {
                _ui.ShowErrorDialog(ex.Message);
            }
        }
        finally
        {
            row.IsBusy = false;
            IsMutating = false;
        }
    }

    private void NotifyCurrentPacksSynced()
    {
        var snapshot = new List<RulePackInfo>(RulePacks.Count);
        for (int i = 0; i < RulePacks.Count; i++)
        {
            snapshot.Add(RulePacks[i].Info);
        }

        _onSynced(snapshot);
    }

    private void ApplyLoadedPacks(IReadOnlyList<RulePackInfo> packs)
    {
        void ApplyOnUi()
        {
            string? inspectingId = InspectingRulePack?.PackId;
            Dictionary<string, string>? cachedPreviews = null;
            for (int i = 0; i < RulePacks.Count; i++)
            {
                if (RulePacks[i].HasLoadedPreviewJson)
                {
                    cachedPreviews ??= new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
                    cachedPreviews[RulePacks[i].PackId] = RulePacks[i].PreviewJsonText;
                }
            }

            RulePacks.Clear();
            RulePackRowViewModel? reselected = null;

            for (int i = 0; i < packs.Count; i++)
            {
                var row = new RulePackRowViewModel(packs[i], OnRowToggledAsync);
                if (!row.HasLoadedPreviewJson
                    && cachedPreviews is not null
                    && cachedPreviews.TryGetValue(row.PackId, out string? existingPreview))
                {
                    row.SetPreviewJson(existingPreview);
                }

                RulePacks.Add(row);
                if (!string.IsNullOrWhiteSpace(inspectingId)
                    && string.Equals(row.PackId, inspectingId, StringComparison.OrdinalIgnoreCase))
                {
                    reselected = row;
                }
            }

            if (inspectingId is not null)
            {
                InspectingRulePack = reselected;
            }

            OnPropertyChanged(nameof(ShowEmptyState));
            OnPropertyChanged(nameof(CustomPackCount));
            OnPropertyChanged(nameof(CanImportCustomPack));
            OnPropertyChanged(nameof(ImportButtonTooltip));
        }

        if (Dispatcher.UIThread.CheckAccess())
        {
            ApplyOnUi();
        }
        else
        {
            Dispatcher.UIThread.Post(ApplyOnUi);
        }
    }

    private static bool IsElevationCancelled(IpcResponse response)
    {
        return string.Equals(response.ErrorCode, IpcErrorCodes.ElevationRequired, StringComparison.OrdinalIgnoreCase);
    }
}
