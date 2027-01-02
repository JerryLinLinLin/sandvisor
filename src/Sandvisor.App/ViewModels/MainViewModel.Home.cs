using System.Collections.ObjectModel;
using System.Diagnostics;
using Avalonia;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Rail;
using Sandvisor.App.Services;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Shell;

namespace Sandvisor.App.ViewModels;

public sealed partial class MainViewModel
{
    // ---------- Home Composer Commands ----------

    internal Task WaitForPendingHomePreferencesSaveAsync()
    {
        return Settings.WaitForPendingSaveAsync();
    }

    internal Task WaitForStartupContextMenuCheckAsync()
    {
        return _startupContextMenuCheckTask;
    }

    partial void OnTargetModeChanged(HomeTargetMode value)
    {
        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnSelectedExistingSandboxChanged(SandboxListItemViewModel? value)
    {
        if (!_isApplyingHomeSettingsFromState && IsTargetExisting)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnSelectedLifecycleModeChanged(LifecycleMode value)
    {
        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnSelectedNetworkModeChanged(NetworkIsolationMode value)
    {
        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnSelectedTemplateOptionChanged(TemplateOptionItem? value)
    {
        if (!_isApplyingHomeSettingsFromState && value is not null)
        {
            PersistHomePreferencesFromUserEdit(templateEdited: true);
        }
    }

    partial void OnSelectedHomeClipboardOptionChanged(ClipboardOptionItem? value)
    {
        if (!_isApplyingHomeSettingsFromState && value is not null)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnHomeGpuEnabledChanged(bool value)
    {
        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    partial void OnSelectedHomeFileDeliveryOptionChanged(HomeFileDeliveryOptionItem? value)
    {
        if (_syncingHomeFileDeliveryOption || value is null)
        {
            return;
        }

        if (SelectedHomeFileDeliveryMode != value.Mode)
        {
            SelectedHomeFileDeliveryMode = value.Mode;
        }
    }

    partial void OnSelectedHomeFileDeliveryModeChanged(FileDeliveryMode value)
    {
        if (!_syncingHomeFileDeliveryOption && HomeFileDeliveryOptions is not null)
        {
            _syncingHomeFileDeliveryOption = true;
            try
            {
                for (int i = 0; i < HomeFileDeliveryOptions.Count; i++)
                {
                    if (HomeFileDeliveryOptions[i].Mode == value)
                    {
                        SelectedHomeFileDeliveryOption = HomeFileDeliveryOptions[i];
                        break;
                    }
                }
            }
            finally
            {
                _syncingHomeFileDeliveryOption = false;
            }
        }

        // MapReadWrite is strictly one-shot and never persisted into state.json.
        if (!_isApplyingHomeSettingsFromState && value != FileDeliveryMode.MapReadWrite)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    [RelayCommand]
    private void SetHomeDeliveryAuto() => SelectedHomeFileDeliveryMode = FileDeliveryMode.Auto;

    [RelayCommand]
    private void SetHomeDeliveryCopy() => SelectedHomeFileDeliveryMode = FileDeliveryMode.Copy;

    [RelayCommand]
    private void SetHomeDeliveryMapRo() => SelectedHomeFileDeliveryMode = FileDeliveryMode.MapReadOnly;

    [RelayCommand]
    private void SetHomeDeliveryMapRw() => SelectedHomeFileDeliveryMode = FileDeliveryMode.MapReadWrite;

    [RelayCommand]
    private void SetTargetNew()
    {
        TargetMode = HomeTargetMode.NewSandbox;
    }

    [RelayCommand]
    private void SetTargetExisting()
    {
        if (!HasExistingSandboxes)
        {
            return;
        }

        bool prevApplying = _isApplyingHomeSettingsFromState;
        _isApplyingHomeSettingsFromState = true;
        try
        {
            if (SelectedExistingSandbox is null && ExistingSandboxes.Count > 0)
            {
                SelectedExistingSandbox = ExistingSandboxes[0];
            }

            TargetMode = HomeTargetMode.ExistingSandbox;
        }
        finally
        {
            _isApplyingHomeSettingsFromState = prevApplying;
        }

        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    [RelayCommand]
    private void SetLifecycleEphemeral()
    {
        SelectedLifecycleMode = LifecycleMode.Ephemeral;
    }

    [RelayCommand]
    private void SetLifecyclePersistent()
    {
        SelectedLifecycleMode = LifecycleMode.Persistent;
    }

    [RelayCommand]
    private void SetNetworkOffline()
    {
        SelectedNetworkMode = NetworkIsolationMode.AirGapped;
    }

    [RelayCommand]
    private void SetNetworkInternetOnly()
    {
        SelectedNetworkMode = NetworkIsolationMode.InternetOnly;
    }

    [RelayCommand]
    private async Task SetNetworkCustomAsync()
    {
        NetworkProfileConfig? initial = _customHomeNetworkConfig
            ?? (IsNetworkCustom ? new NetworkProfileConfig(SelectedNetworkMode) : null);
        await OpenCustomNetworkDialogAsync(initial, ApplyCustomHomeNetwork);
    }

    private Task OnSettingsRequestOpenCustomNetworkDialogAsync(NetworkProfileConfig? currentProfile)
    {
        return OpenCustomNetworkDialogAsync(currentProfile, Settings.ApplyDefaultCustomNetwork);
    }

    private Task OnSettingsRequestOpenTemplateCustomNetworkDialogAsync(NetworkProfileConfig? currentProfile)
    {
        return OpenCustomNetworkDialogAsync(currentProfile, Settings.ApplyTemplateCustomNetwork);
    }

    private Task OnSettingsRequestOpenAppCustomNetworkDialogAsync(NetworkProfileConfig? currentProfile)
    {
        return OpenCustomNetworkDialogAsync(currentProfile, Settings.ApplyAppCustomNetwork);
    }

    private async Task OpenCustomNetworkDialogAsync(
        NetworkProfileConfig? initialConfig,
        Action<NetworkProfileConfig> onApply)
    {
        IReadOnlyList<string> adapters = await EnumerateHostPhysicalAdaptersSafeAsync(CancellationToken.None);
        IReadOnlyList<HostVpnAdapterInfo> vpnAdapters = await EnumerateHostVpnAdaptersSafeAsync(CancellationToken.None);

        _customNetworkApplyCallback = onApply;
        CustomNetworkDialog.LoadFrom(initialConfig, adapters, vpnAdapters);
        IsCustomNetworkDialogOpen = true;
    }

    private async Task<IReadOnlyList<string>> EnumerateHostPhysicalAdaptersSafeAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            IpcResponse adapterResponse = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.EnumerateHostAdapters),
                cancellationToken);
            if (adapterResponse.Success && adapterResponse.HostNetworkAdapters is not null)
            {
                return adapterResponse.HostNetworkAdapters;
            }
        }
        catch (OperationCanceledException)
        {
            return [];
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Network", "Failed to enumerate host network adapters.", ex);
        }

        return [];
    }

    private async Task<IReadOnlyList<HostVpnAdapterInfo>> EnumerateHostVpnAdaptersSafeAsync(
        CancellationToken cancellationToken)
    {
        try
        {
            return await _backend.EnumerateHostVpnAdaptersAsync(cancellationToken);
        }
        catch (OperationCanceledException)
        {
            return [];
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Network", "Failed to enumerate host VPN adapters.", ex);
            return [];
        }
    }

    private void OnCustomNetworkDialogApplied(NetworkProfileConfig config)
    {
        Action<NetworkProfileConfig>? callback = _customNetworkApplyCallback;
        _customNetworkApplyCallback = null;
        callback?.Invoke(config);
    }

    private void ApplyCustomHomeNetwork(NetworkProfileConfig config)
    {
        bool prevApplying = _isApplyingHomeSettingsFromState;
        _isApplyingHomeSettingsFromState = true;
        try
        {
            _customHomeNetworkConfig = config;
            SelectedNetworkMode = config.Mode;
        }
        finally
        {
            _isApplyingHomeSettingsFromState = prevApplying;
        }

        OnPropertyChanged(nameof(HomeCustomNetworkButtonLabel));
        OnPropertyChanged(nameof(HomeCustomNetworkButtonTooltip));
        if (!_isApplyingHomeSettingsFromState)
        {
            PersistHomePreferencesFromUserEdit();
        }
    }

    private void CloseCustomNetworkDialog()
    {
        IsCustomNetworkDialogOpen = false;
    }

    [RelayCommand]
    private void OpenSandboxRowInDetail(HomeSandboxRowViewModel? row)
    {
        if (row is null)
        {
            return;
        }

        Sandboxes.SelectSandboxById(row.SandboxId);
        CurrentSection = NavigationSection.Sandboxes;
    }

    [RelayCommand]
    private void OpenHomeSandboxInInspector(HomeSandboxRowViewModel? row)
    {
        if (row is null)
        {
            return;
        }

        OpenSandboxInInspector(row.SandboxId);
    }

    [RelayCommand]
    private async Task LaunchSandboxRowAsync(HomeSandboxRowViewModel? row)
    {
        if (row is null
            || row.IsBusy
            || row.IsOutdated
            || row.IsRestarting
            || row.IsHostEnvironmentBlocked
            || IsHostEnvironmentDegraded)
        {
            return;
        }

        EnterBusy();
        row.BusyAction = SandboxBusyAction.Starting;
        Sandboxes.SetSandboxBusy(row.SandboxId, SandboxBusyAction.Starting);
        try
        {
            DateTimeOffset launchStartedUtc = DateTimeOffset.UtcNow;
            var launchRequest = new LaunchSandboxRequest(
                TargetPath: null,
                Arguments: null,
                LifecycleMode: row.LifecycleMode,
                SandboxId: row.SandboxId,
                TemplateId: null,
                NetworkOverride: null);

            AppDiagnostics.Debug("Launch", $"Launching sandbox row '{row.SandboxId}' ({row.Name}).");
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.LaunchSandbox, Launch: launchRequest));

            if (!response.Success || response.LaunchedSandbox is null)
            {
                AppDiagnostics.Warning("Launch", $"LaunchSandbox failed for '{row.SandboxId}': {response.ErrorMessage}");
                ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            RailLaunchReadinessResult attachResult = await AttachRailForLaunchedSandboxCoreAsync(
                response.LaunchedSandbox,
                ResolveRedirectionSettings(response.LaunchedSandbox),
                launchStartedUtc,
                CancellationToken.None);

            if (attachResult.IsReady)
            {
                ShowToast(response.LaunchedSandbox.Name, SandvisorLocalizer.Format("Home.LaunchedStatus", response.LaunchedSandbox.Name));
            }

            if (!string.IsNullOrWhiteSpace(response.WarningMessage))
            {
                ShowToast(Loc.Instance.NetworkVpnWarningTitle, response.WarningMessage, ToastSeverity.Warning);
            }

            await RefreshStateAsync();
        }
        finally
        {
            row.BusyAction = SandboxBusyAction.None;
            Sandboxes.SetSandboxBusy(row.SandboxId, SandboxBusyAction.None);
            ExitBusy();
        }
    }

    [RelayCommand]
    private async Task StopSandboxRowAsync(HomeSandboxRowViewModel? row)
    {
        if (row is null || row.IsBusy || !row.IsRunning || row.IsOutdated)
        {
            return;
        }

        EnterBusy();
        row.BusyAction = SandboxBusyAction.Stopping;
        Sandboxes.SetSandboxBusy(row.SandboxId, SandboxBusyAction.Stopping);
        try
        {
            AppDiagnostics.Info("SandboxStop", $"Stopping sandbox '{row.SandboxId}' ({row.Name}).");
            await _railController.DisconnectSandboxAsync(row.SandboxId);
            IpcResponse response = await _backend.SendAsync(
                new IpcRequest(Guid.NewGuid().ToString("N"), IpcCommands.StopSandbox, SandboxId: row.SandboxId));

            if (!response.Success)
            {
                AppDiagnostics.Warning("SandboxStop", $"StopSandbox failed for '{row.SandboxId}': {response.ErrorMessage}");
                ShowErrorDialog(response.ErrorMessage ?? Loc.Instance.CommonError);
                return;
            }

            ShowToast(Loc.Instance.SandboxesStop, Loc.FormatApp("Sandboxes.StoppedStatus", row.Name));
            await RefreshStateAsync();
        }
        finally
        {
            row.BusyAction = SandboxBusyAction.None;
            Sandboxes.SetSandboxBusy(row.SandboxId, SandboxBusyAction.None);
            ExitBusy();
        }
    }

    [RelayCommand]
    private void RequestDeleteHomeSandbox(HomeSandboxRowViewModel? row)
    {
        if (row is null || row.IsBusy || !row.CanShowDeleteOnHome)
        {
            return;
        }

        Sandboxes.RequestDeleteSandboxById(row.SandboxId, row.Name);
    }

    private void PersistHomePreferencesFromUserEdit(bool templateEdited = false)
    {
        if (_disposed || _isApplyingHomeSettingsFromState)
        {
            return;
        }

        string homeTargetMode = TargetMode == HomeTargetMode.ExistingSandbox ? "existing" : "new";
        string? homeSelectedSandboxId = SelectedExistingSandbox?.Id;

        Settings.ApplyHomePreferences(
            SelectedLifecycleMode,
            SelectedNetworkMode,
            _customHomeNetworkConfig,
            SelectedTemplateId,
            homeTargetMode,
            homeSelectedSandboxId,
            persistToBackend: _lastState is not null,
            templateEdited: templateEdited,
            clipboardMode: SelectedHomeClipboardOption?.Value,
            gpuEnabled: HomeGpuEnabled,
            homeFileDeliveryMode: SelectedHomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
                ? null
                : SelectedHomeFileDeliveryMode);
    }

    private void SyncHomeSettingsFromState(SandvisorStateDocument state)
    {
        if (Settings.HasPendingSave)
        {
            return;
        }

        ApplyHomeSettingsFromStateCore(state.Settings, markInitialized: true);
    }

    private void ApplyHomeSettingsFromStateCore(SandvisorGlobalSettings incoming, bool markInitialized)
    {
        bool isInitialLoad = !_homeDefaultsInitialized;
        SandvisorGlobalSettings? previous = _lastAppliedHomeSettings;

        bool defaultsChanged = !markInitialized
            || isInitialLoad
            || previous is null
            || !AreHomeDefaultSettingsEquivalent(previous, incoming);
        bool targetChanged = !markInitialized
            || isInitialLoad
            || previous is null
            || !AreHomeTargetSettingsEquivalent(previous, incoming);

        if (!defaultsChanged && !targetChanged)
        {
            return;
        }

        if (markInitialized)
        {
            _homeDefaultsInitialized = true;
            _lastAppliedHomeSettings = incoming;
        }

        _isApplyingHomeSettingsFromState = true;
        try
        {
            if (defaultsChanged)
            {
                SelectedLifecycleMode = incoming.DefaultLifecycleMode;
                _customHomeNetworkConfig = incoming.DefaultCustomNetworkProfile;
                SelectedNetworkMode = incoming.DefaultNetworkMode;
                SelectedTemplateOption = FindHomeTemplateOption(incoming.DefaultTemplateId);
                SelectedHomeClipboardOption = FindHomeClipboardOption(incoming.DefaultClipboardMode);
                if (!markInitialized || isInitialLoad || _lastSyncedDefaultBehaviorMonitoring != incoming.EnableBehaviorMonitoring)
                {
                    HomeBehaviorMonitoringEnabled = incoming.EnableBehaviorMonitoring;
                    if (markInitialized)
                    {
                        _lastSyncedDefaultBehaviorMonitoring = incoming.EnableBehaviorMonitoring;
                    }
                }

                HomeGpuEnabled = incoming.DefaultGpuMode != GpuMode.Disabled;
            }

            if (targetChanged)
            {
                RestoreHomeTargetSelection(incoming.HomeTargetMode, incoming.HomeSelectedSandboxId);
                if (SelectedHomeFileDeliveryMode != FileDeliveryMode.MapReadWrite)
                {
                    SelectedHomeFileDeliveryMode = incoming.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
                        ? FileDeliveryMode.Auto
                        : incoming.HomeFileDeliveryMode;
                }
            }
        }
        finally
        {
            _isApplyingHomeSettingsFromState = false;
        }

        if (defaultsChanged)
        {
            OnPropertyChanged(nameof(HomeCustomNetworkButtonLabel));
            OnPropertyChanged(nameof(HomeCustomNetworkButtonTooltip));
        }
    }

    private void RestoreHomeTargetSelection(string? homeTargetMode, string? homeSelectedSandboxId)
    {
        SandboxListItemViewModel? matchedSandbox = FindExistingSandboxById(homeSelectedSandboxId);
        if (string.Equals(homeTargetMode, "existing", StringComparison.OrdinalIgnoreCase))
        {
            if (matchedSandbox is not null)
            {
                SelectedExistingSandbox = matchedSandbox;
                TargetMode = HomeTargetMode.ExistingSandbox;
            }
            else
            {
                TargetMode = HomeTargetMode.NewSandbox;
            }
        }
        else
        {
            TargetMode = HomeTargetMode.NewSandbox;
            if (matchedSandbox is not null)
            {
                SelectedExistingSandbox = matchedSandbox;
            }
        }
    }

    private SandboxListItemViewModel? FindExistingSandboxById(string? sandboxId)
    {
        if (string.IsNullOrWhiteSpace(sandboxId))
        {
            return null;
        }

        string trimmed = sandboxId.Trim();
        for (int i = 0; i < ExistingSandboxes.Count; i++)
        {
            if (string.Equals(ExistingSandboxes[i].Id, trimmed, StringComparison.OrdinalIgnoreCase))
            {
                return ExistingSandboxes[i];
            }
        }

        return null;
    }

    private TemplateOptionItem? FindHomeTemplateOption(string? templateId)
    {
        if (string.IsNullOrWhiteSpace(templateId))
        {
            return TemplateOptions.Count > 0 ? TemplateOptions[0] : null;
        }

        for (int i = 0; i < TemplateOptions.Count; i++)
        {
            if (string.Equals(TemplateOptions[i].TemplateId, templateId, StringComparison.OrdinalIgnoreCase))
            {
                return TemplateOptions[i];
            }
        }

        return TemplateOptions.Count > 0 ? TemplateOptions[0] : null;
    }

    private ClipboardOptionItem FindHomeClipboardOption(ClipboardMode mode)
    {
        for (int i = 0; i < HomeClipboardOptions.Count; i++)
        {
            if (HomeClipboardOptions[i].Value == mode)
            {
                return HomeClipboardOptions[i];
            }
        }

        return HomeClipboardOptions[0];
    }

    private static bool AreHomeDefaultSettingsEquivalent(
        SandvisorGlobalSettings left,
        SandvisorGlobalSettings right)
    {
        return left.DefaultLifecycleMode == right.DefaultLifecycleMode
            && left.DefaultNetworkMode == right.DefaultNetworkMode
            && left.DefaultClipboardMode == right.DefaultClipboardMode
            && left.EnableBehaviorMonitoring == right.EnableBehaviorMonitoring
            && left.DefaultGpuMode == right.DefaultGpuMode
            && string.Equals(left.DefaultTemplateId, right.DefaultTemplateId, StringComparison.OrdinalIgnoreCase)
            && SandboxesViewModel.AreNetworksEquivalent(left.DefaultCustomNetworkProfile, right.DefaultCustomNetworkProfile);
    }

    private static bool AreHomeTargetSettingsEquivalent(
        SandvisorGlobalSettings left,
        SandvisorGlobalSettings right)
    {
        return string.Equals(
                SettingsViewModel.NormalizeHomeTargetMode(left.HomeTargetMode),
                SettingsViewModel.NormalizeHomeTargetMode(right.HomeTargetMode),
                StringComparison.Ordinal)
            && string.Equals(
                SettingsViewModel.NormalizeOptionalId(left.HomeSelectedSandboxId),
                SettingsViewModel.NormalizeOptionalId(right.HomeSelectedSandboxId),
                StringComparison.OrdinalIgnoreCase)
            && left.HomeFileDeliveryMode == right.HomeFileDeliveryMode;
    }

    private void OnSettingsSandboxDefaultsChanged()
    {
        if (_disposed)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            if (_disposed)
            {
                return;
            }

            _isApplyingHomeSettingsFromState = true;
            try
            {
                SelectedLifecycleMode = Settings.DefaultLifecycleMode;
                _customHomeNetworkConfig = Settings.DefaultCustomNetworkProfile;
                SelectedNetworkMode = Settings.DefaultNetworkMode;
                SelectedTemplateOption = FindHomeTemplateOption(Settings.DefaultTemplateOption?.TemplateId);
                SelectedHomeClipboardOption = FindHomeClipboardOption(
                    Settings.SelectedDefaultClipboard?.Value ?? ClipboardMode.Disabled);
                if (_lastSyncedDefaultBehaviorMonitoring != Settings.EnableBehaviorMonitoring)
                {
                    HomeBehaviorMonitoringEnabled = Settings.EnableBehaviorMonitoring;
                    _lastSyncedDefaultBehaviorMonitoring = Settings.EnableBehaviorMonitoring;
                }

                HomeGpuEnabled = Settings.DefaultGpuEnabled;
            }
            finally
            {
                _isApplyingHomeSettingsFromState = false;
            }

            OnPropertyChanged(nameof(HomeCustomNetworkButtonLabel));
            OnPropertyChanged(nameof(HomeCustomNetworkButtonTooltip));
        });
    }

    private void OnSettingsPersisted(SandvisorGlobalSettings persisted)
    {
        _lastAppliedHomeSettings = persisted;
    }

    private void OnSettingsReverted(SandvisorGlobalSettings reverted)
    {
        if (_disposed)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            if (_disposed)
            {
                return;
            }

            _lastAppliedHomeSettings = reverted;
            _isApplyingHomeSettingsFromState = true;
            try
            {
                SelectedLifecycleMode = reverted.DefaultLifecycleMode;
                _customHomeNetworkConfig = reverted.DefaultCustomNetworkProfile;
                SelectedNetworkMode = reverted.DefaultNetworkMode;
                SelectedTemplateOption = FindHomeTemplateOption(reverted.DefaultTemplateId);
                SelectedHomeClipboardOption = FindHomeClipboardOption(reverted.DefaultClipboardMode);
                HomeBehaviorMonitoringEnabled = reverted.EnableBehaviorMonitoring;
                _lastSyncedDefaultBehaviorMonitoring = reverted.EnableBehaviorMonitoring;
                HomeGpuEnabled = reverted.DefaultGpuMode != GpuMode.Disabled;
                RestoreHomeTargetSelection(reverted.HomeTargetMode, reverted.HomeSelectedSandboxId);
                SelectedHomeFileDeliveryMode = reverted.HomeFileDeliveryMode == FileDeliveryMode.MapReadWrite
                    ? FileDeliveryMode.Auto
                    : reverted.HomeFileDeliveryMode;
            }
            finally
            {
                _isApplyingHomeSettingsFromState = false;
            }

            OnPropertyChanged(nameof(HomeCustomNetworkButtonLabel));
            OnPropertyChanged(nameof(HomeCustomNetworkButtonTooltip));
        });
    }

    private void UpdateTemplateDropdown(SandvisorStateDocument state)
    {
        string? currentTemplateId = SelectedTemplateId;
        IReadOnlyList<SoftwareTemplateRecord> compatibleTemplates =
            GuestEnvironmentCompatibility.GetCompatibleSealedTemplates(state);
        List<TemplateOptionItem> deduped = TemplateOptionItem.BuildDeduplicatedList(compatibleTemplates);

        bool changed = TemplateOptionItem.ReconcileInPlace(TemplateOptions, deduped);
        bool selectionValid = TemplateOptions.Count == 0
            ? SelectedTemplateOption is null
            : SelectedTemplateOption is not null;

        if (!changed && selectionValid)
        {
            return;
        }

        // The saved default goes first: it drops out of the list while software installs into it, and must be selected
        // again when it returns. A choice made on Home is saved as the default, so it is not lost here.
        string? savedTemplateId = Settings.HasPendingSave ? null : state.Settings.DefaultTemplateId;
        TemplateOptionItem? restored =
            TemplateOptions.FirstOrDefault(option => string.Equals(option.TemplateId, savedTemplateId, StringComparison.OrdinalIgnoreCase))
            ?? FindHomeTemplateOption(currentTemplateId);

        if (!ReferenceEquals(SelectedTemplateOption, restored))
        {
            SelectedTemplateOption = restored;
        }

        OnPropertyChanged(nameof(HasTemplateOptions));
        OnPropertyChanged(nameof(HasNoTemplateOptions));
    }

    private void RebuildHomeSandboxes(
        SandvisorStateDocument state,
        IReadOnlyList<RunningSandboxInfo> runningSandboxes)
    {
        Dictionary<string, SandboxProfile> profilesById = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            profilesById[state.Sandboxes[i].Id] = state.Sandboxes[i];
        }

        Dictionary<string, RunningSandboxInfo> runningById = new(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            runningById[runningSandboxes[i].SandboxId] = runningSandboxes[i];
        }

        // Reconcile ExistingSandboxes IN PLACE so open dropdowns never flicker on 4s polling.
        string? prevExistingId = SelectedExistingSandbox?.Id;
        List<(SandboxProfile Profile, bool IsRunning, bool IsRestarting, bool IsTemporary, GuestAgentHealth AgentHealth, bool HasPlan9Device, bool HasActiveRwShare)> desiredExisting = [];
        HashSet<string> addedExistingIds = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.IsTemplateMaintenance
                || profilesById.ContainsKey(running.SandboxId))
            {
                continue;
            }

            SandboxProfile transient = SandboxesViewModel.CreateTransientDisplayProfile(running, state.Settings);
            bool isTransientOutdated = !string.IsNullOrWhiteSpace(transient.TemplateId)
                ? GuestEnvironmentCompatibility.IsSandboxOutdated(state, transient)
                : !GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(state);
            if (isTransientOutdated || !addedExistingIds.Add(running.SandboxId))
            {
                continue;
            }

            desiredExisting.Add((
                transient,
                true,
                running.State == SandboxInstanceState.Restarting,
                true,
                running.AgentHealth,
                running.HasPlan9Device,
                SandboxesViewModel.HasActiveReadWriteShare(running)));
        }

        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile p = state.Sandboxes[i];
            if (GuestEnvironmentCompatibility.IsSandboxOutdated(state, p) || !addedExistingIds.Add(p.Id))
            {
                continue;
            }

            bool isRunning = runningById.TryGetValue(p.Id, out RunningSandboxInfo? runInfo);
            desiredExisting.Add((
                p,
                isRunning,
                isRunning && runInfo?.State == SandboxInstanceState.Restarting,
                false,
                isRunning && runInfo is not null ? runInfo.AgentHealth : GuestAgentHealth.Healthy,
                isRunning && runInfo is not null && runInfo.HasPlan9Device,
                isRunning && runInfo is not null && SandboxesViewModel.HasActiveReadWriteShare(runInfo)));
        }

        for (int i = ExistingSandboxes.Count - 1; i >= 0; i--)
        {
            if (!addedExistingIds.Contains(ExistingSandboxes[i].Id))
            {
                ExistingSandboxes.RemoveAt(i);
            }
        }

        SandboxListItemViewModel? restoredExisting = null;
        for (int i = 0; i < desiredExisting.Count; i++)
        {
            (SandboxProfile profile, bool isRunning, bool isRestarting, bool isTemp, GuestAgentHealth agentHealth, bool hasPlan9, bool hasRw) = desiredExisting[i];
            int existingIdx = FindExistingSandboxIndex(profile.Id);
            SandboxListItemViewModel item;

            if (existingIdx >= 0 && ExistingSandboxes[existingIdx].IsTemporaryEphemeral == isTemp)
            {
                item = ExistingSandboxes[existingIdx];
                item.Profile = profile;
                item.IsRunning = isRunning;
                item.IsRestarting = isRestarting;
                item.HasPlan9Device = hasPlan9;
                item.HasActiveReadWriteShare = hasRw;
                item.AgentHealth = agentHealth;
                if (existingIdx != i)
                {
                    ExistingSandboxes.Move(existingIdx, i);
                }
            }
            else
            {
                if (existingIdx >= 0)
                {
                    ExistingSandboxes.RemoveAt(existingIdx);
                }

                item = new SandboxListItemViewModel(
                    profile,
                    isRunning,
                    isTemporaryEphemeral: isTemp,
                    hasPlan9Device: hasPlan9,
                    agentHealth: agentHealth,
                    hasActiveReadWriteShare: hasRw,
                    isRestarting: isRestarting);
                ExistingSandboxes.Insert(i, item);
            }

            if (prevExistingId is not null
                && string.Equals(item.Id, prevExistingId, StringComparison.OrdinalIgnoreCase))
            {
                restoredExisting = item;
            }
        }

        SandboxListItemViewModel? nextExisting = restoredExisting ?? (ExistingSandboxes.Count > 0 ? ExistingSandboxes[0] : null);
        if (!ReferenceEquals(SelectedExistingSandbox, nextExisting))
        {
            SelectedExistingSandbox = nextExisting;
        }

        if (TargetMode == HomeTargetMode.ExistingSandbox && ExistingSandboxes.Count == 0)
        {
            TargetMode = HomeTargetMode.NewSandbox;
        }

        OnPropertyChanged(nameof(HasExistingSandboxes));
        OnPropertyChanged(nameof(HasNoExistingSandboxes));
        OnPropertyChanged(nameof(HomeDropHeading));
        OnPropertyChanged(nameof(HasSelectedExistingSummary));
        OnPropertyChanged(nameof(SelectedExistingSandboxSummary));

        // Reconcile flat HomeSandboxes list IN PLACE (running first, then pinned/persistent).
        List<(string Id, string Name, LifecycleMode Lifecycle, NetworkIsolationMode NetMode, bool IsRunning, bool IsRestarting, int Windows, long? DiskBytes, string BorderHex, bool IsOutdated, GuestAgentHealth AgentHealth, bool HasRwShare, bool IsSavedProfile)> desiredHome = [];
        HashSet<string> includedIds = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < runningSandboxes.Count; i++)
        {
            RunningSandboxInfo running = runningSandboxes[i];
            if (running.IsTemplateMaintenance
                || !includedIds.Add(running.SandboxId))
            {
                continue;
            }

            profilesById.TryGetValue(running.SandboxId, out SandboxProfile? profile);
            NetworkIsolationMode netMode = profile?.Network?.Mode ?? running.NetworkMode;
            long? diskSize = profile?.FileSizeBytes ?? FileSizeHelper.TryReadFileSizeBytes(profile?.ActiveVhdxPath);
            int trackedWindows = _railController.GetTrackedWindowCount(running.SandboxId);
            int windowCount = Math.Max(running.ActiveWindowCount, trackedWindows);
            bool isOutdated = profile is not null
                ? GuestEnvironmentCompatibility.IsSandboxOutdated(state, profile)
                : !string.IsNullOrWhiteSpace(running.TemplateId)
                    ? GuestEnvironmentCompatibility.IsSandboxOutdated(
                        state,
                        SandboxesViewModel.CreateTransientDisplayProfile(running, state.Settings))
                    : !GuestEnvironmentCompatibility.HasAnyCompatibleBaseImage(state);

            desiredHome.Add((
                running.SandboxId,
                running.Name,
                running.LifecycleMode,
                netMode,
                true,
                running.State == SandboxInstanceState.Restarting,
                windowCount,
                diskSize,
                running.BorderAccentHex,
                isOutdated,
                running.AgentHealth,
                SandboxesViewModel.HasActiveReadWriteShare(running),
                profile is not null));
        }

        for (int i = 0; i < state.Sandboxes.Count; i++)
        {
            SandboxProfile profile = state.Sandboxes[i];
            if (!profile.PinnedOnHome && profile.LifecycleMode != LifecycleMode.Persistent)
            {
                continue;
            }

            if (!includedIds.Add(profile.Id))
            {
                continue;
            }

            long? diskSize = profile.FileSizeBytes ?? FileSizeHelper.TryReadFileSizeBytes(profile.ActiveVhdxPath);
            bool isOutdated = GuestEnvironmentCompatibility.IsSandboxOutdated(state, profile);
            desiredHome.Add((
                profile.Id,
                profile.Name,
                profile.LifecycleMode,
                profile.Network?.Mode ?? NetworkIsolationMode.InternetOnly,
                false,
                false,
                0,
                diskSize,
                profile.BorderAccentHex,
                isOutdated,
                GuestAgentHealth.Healthy,
                false,
                true));
        }

        for (int i = HomeSandboxes.Count - 1; i >= 0; i--)
        {
            if (!includedIds.Contains(HomeSandboxes[i].SandboxId))
            {
                HomeSandboxes.RemoveAt(i);
            }
        }

        for (int i = 0; i < desiredHome.Count; i++)
        {
            var entry = desiredHome[i];
            SandboxBusyAction busyAction = Sandboxes.GetBusyAction(entry.Id);
            int existingIdx = FindHomeSandboxIndex(entry.Id);
            if (existingIdx >= 0)
            {
                HomeSandboxes[existingIdx].Update(
                    entry.Name,
                    entry.Lifecycle,
                    entry.NetMode,
                    entry.IsRunning,
                    entry.Windows,
                    entry.DiskBytes,
                    entry.BorderHex,
                    entry.IsOutdated,
                    entry.AgentHealth,
                    entry.HasRwShare,
                    entry.IsRestarting,
                    entry.IsSavedProfile);
                HomeSandboxes[existingIdx].BusyAction = busyAction;
                HomeSandboxes[existingIdx].IsHostEnvironmentBlocked = !IsHostEnvironmentReady;
                if (existingIdx != i)
                {
                    HomeSandboxes.Move(existingIdx, i);
                }
            }
            else
            {
                var created = new HomeSandboxRowViewModel(
                    entry.Id,
                    entry.Name,
                    entry.Lifecycle,
                    entry.NetMode,
                    entry.IsRunning,
                    entry.Windows,
                    entry.DiskBytes,
                    entry.BorderHex,
                    entry.IsOutdated,
                    entry.AgentHealth,
                    entry.HasRwShare,
                    entry.IsRestarting,
                    entry.IsSavedProfile)
                {
                    BusyAction = busyAction,
                    IsHostEnvironmentBlocked = !IsHostEnvironmentReady,
                };
                HomeSandboxes.Insert(i, created);
            }
        }

        OnPropertyChanged(nameof(HasHomeSandboxes));
        OnPropertyChanged(nameof(HasNoHomeSandboxes));
    }

    private int FindExistingSandboxIndex(string sandboxId)
    {
        for (int i = 0; i < ExistingSandboxes.Count; i++)
        {
            if (string.Equals(ExistingSandboxes[i].Id, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private int FindHomeSandboxIndex(string sandboxId)
    {
        for (int i = 0; i < HomeSandboxes.Count; i++)
        {
            if (string.Equals(HomeSandboxes[i].SandboxId, sandboxId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static string FormatHomeNetworkName(NetworkIsolationMode mode)
    {
        return mode switch
        {
            NetworkIsolationMode.AirGapped => Loc.Instance.HomePrefOffline,
            NetworkIsolationMode.InternetOnly => Loc.Instance.HomePrefInternetOnly,
            NetworkIsolationMode.StandardNat => Loc.Instance.HomeCustomNetSummaryNat,
            NetworkIsolationMode.Transparent => Loc.Instance.HomeCustomNetSummaryBridge,
            NetworkIsolationMode.VpnTunnel => Loc.Instance.HomeCustomNetSummaryVpn,
            _ => Loc.Instance.HomePrefInternetOnly,
        };
    }
}
