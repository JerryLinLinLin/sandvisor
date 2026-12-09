using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public enum WizardHardwareProfile
{
    Lightweight = 0,
    Balanced = 1,
    Performance = 2,
}

public readonly record struct WizardHardwareSpec(int ProcessorCount, int MemoryGb, GpuMode GpuMode);

public sealed partial class NewSandboxWizardViewModel : ObservableObject
{
    private readonly Func<SandboxProfile, bool, Task> _onSubmitAsync;
    private readonly Action _onClose;
    private readonly Func<CancellationToken, Task<IReadOnlyList<HostVpnAdapterInfo>>>? _refreshVpnAdaptersAsync;
    private int _defaultSandboxSequenceNumber = 1;
    private bool _defaultBehaviorMonitoring = true;
    private string? _defaultVpnAdapterId;
    private string? _defaultVpnAdapterName;

    public NewSandboxWizardViewModel(
        Func<SandboxProfile, bool, Task> onSubmitAsync,
        Action onClose,
        Func<CancellationToken, Task<IReadOnlyList<HostVpnAdapterInfo>>>? refreshVpnAdaptersAsync = null)
    {
        _onSubmitAsync = onSubmitAsync;
        _onClose = onClose;
        _refreshVpnAdaptersAsync = refreshVpnAdaptersAsync;

        (LightweightSpec, BalancedSpec, PerformanceSpec) = ComputeDynamicProfiles(
            Environment.ProcessorCount,
            ResolveHostMemoryGb());

        ClipboardOptions =
        [
            new ClipboardOptionItem(ClipboardMode.Disabled),
            new ClipboardOptionItem(ClipboardMode.HostToGuestOnly),
            new ClipboardOptionItem(ClipboardMode.Bidirectional),
        ];

        Name = string.Empty;
        SelectedBorderHex = "#0066CC";
        ColorSwatches = ColorSwatchItem.CreatePalette(SelectedBorderHex);
        CurrentStep = 1;
        LifecycleMode = LifecycleMode.Persistent;
        NetworkMode = NetworkIsolationMode.InternetOnly;
        SelectedClipboard = ClipboardOptions[0];
        SelectedHardwareProfile = WizardHardwareProfile.Balanced;
    }

    public WizardHardwareSpec LightweightSpec { get; }

    public WizardHardwareSpec BalancedSpec { get; }

    public WizardHardwareSpec PerformanceSpec { get; }

    public string LightweightSpecText => Loc.FormatApp(
        "Wizard.ProfileSpecFormat",
        LightweightSpec.ProcessorCount,
        LightweightSpec.MemoryGb);

    public string BalancedSpecText => Loc.FormatApp(
        "Wizard.ProfileSpecFormat",
        BalancedSpec.ProcessorCount,
        BalancedSpec.MemoryGb);

    public string PerformanceSpecText => Loc.FormatApp(
        "Wizard.ProfileSpecFormat",
        PerformanceSpec.ProcessorCount,
        PerformanceSpec.MemoryGb);

    public ObservableCollection<TemplateOptionItem> TemplateOptions { get; } = [];

    public ObservableCollection<VpnAdapterOptionItem> HostVpnAdapters { get; } = [];

    public bool HasHostVpnAdapters => HostVpnAdapters.Count > 0;

    public bool HasNoHostVpnAdapters => HostVpnAdapters.Count == 0;

    public IReadOnlyList<ClipboardOptionItem> ClipboardOptions { get; }

    public IReadOnlyList<ColorSwatchItem> ColorSwatches { get; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsStep1))]
    [NotifyPropertyChangedFor(nameof(IsStep2))]
    [NotifyPropertyChangedFor(nameof(IsStep3))]
    [NotifyPropertyChangedFor(nameof(CanGoBack))]
    [NotifyPropertyChangedFor(nameof(IsNotFinalStep))]
    public partial int CurrentStep { get; set; }

    public bool IsStep1 => CurrentStep == 1;

    public bool IsStep2 => CurrentStep == 2;

    public bool IsStep3 => CurrentStep == 3;

    public bool CanGoBack => CurrentStep > 1;

    public bool IsNotFinalStep => CurrentStep < 3;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SummaryName))]
    [NotifyPropertyChangedFor(nameof(SummaryText))]
    public partial string Name { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAutoClean))]
    [NotifyPropertyChangedFor(nameof(IsKeepData))]
    [NotifyPropertyChangedFor(nameof(SummaryLifecycle))]
    [NotifyPropertyChangedFor(nameof(SummaryText))]
    public partial LifecycleMode LifecycleMode { get; set; }

    public bool IsAutoClean => LifecycleMode == LifecycleMode.Ephemeral;

    public bool IsKeepData => LifecycleMode == LifecycleMode.Persistent;

    [ObservableProperty]
    public partial TemplateOptionItem? SelectedTemplate { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNetOffline))]
    [NotifyPropertyChangedFor(nameof(IsNetInternet))]
    [NotifyPropertyChangedFor(nameof(IsNetNat))]
    [NotifyPropertyChangedFor(nameof(IsNetBridge))]
    [NotifyPropertyChangedFor(nameof(IsNetVpn))]
    [NotifyPropertyChangedFor(nameof(SummaryNetwork))]
    [NotifyPropertyChangedFor(nameof(SummaryText))]
    public partial NetworkIsolationMode NetworkMode { get; set; }

    public bool IsNetOffline => NetworkMode == NetworkIsolationMode.AirGapped;

    public bool IsNetInternet => NetworkMode == NetworkIsolationMode.InternetOnly;

    public bool IsNetNat => NetworkMode == NetworkIsolationMode.StandardNat;

    public bool IsNetBridge => NetworkMode == NetworkIsolationMode.Transparent;

    public bool IsNetVpn => NetworkMode == NetworkIsolationMode.VpnTunnel;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasSelectedVpnAdapter))]
    [NotifyPropertyChangedFor(nameof(IsSelectedVpnAdapterUp))]
    [NotifyPropertyChangedFor(nameof(IsSelectedVpnAdapterOffline))]
    [NotifyPropertyChangedFor(nameof(SelectedVpnAdapterStatusText))]
    public partial VpnAdapterOptionItem? SelectedVpnAdapter { get; set; }

    public bool HasSelectedVpnAdapter => SelectedVpnAdapter is not null;

    public bool IsSelectedVpnAdapterUp => SelectedVpnAdapter is { IsUp: true };

    public bool IsSelectedVpnAdapterOffline => SelectedVpnAdapter is { IsDisconnected: true };

    public string SelectedVpnAdapterStatusText => SelectedVpnAdapter?.StatusText ?? string.Empty;

    [ObservableProperty]
    public partial ClipboardOptionItem? SelectedClipboard { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsLightweightProfile))]
    [NotifyPropertyChangedFor(nameof(IsBalancedProfile))]
    [NotifyPropertyChangedFor(nameof(IsPerformanceProfile))]
    [NotifyPropertyChangedFor(nameof(SelectedSpec))]
    [NotifyPropertyChangedFor(nameof(SummaryResources))]
    [NotifyPropertyChangedFor(nameof(SummaryText))]
    public partial WizardHardwareProfile SelectedHardwareProfile { get; set; }

    public bool IsLightweightProfile => SelectedHardwareProfile == WizardHardwareProfile.Lightweight;

    public bool IsBalancedProfile => SelectedHardwareProfile == WizardHardwareProfile.Balanced;

    public bool IsPerformanceProfile => SelectedHardwareProfile == WizardHardwareProfile.Performance;

    public WizardHardwareSpec SelectedSpec => SelectedHardwareProfile switch
    {
        WizardHardwareProfile.Lightweight => LightweightSpec,
        WizardHardwareProfile.Performance => PerformanceSpec,
        _ => BalancedSpec,
    };

    [ObservableProperty]
    public partial string SelectedBorderHex { get; set; }

    [ObservableProperty]
    public partial bool IsSubmitting { get; set; }

    public string DefaultNamePlaceholder => $"{Loc.Instance.SandboxesNewDefaultName} {_defaultSandboxSequenceNumber}";

    public string SummaryName => string.IsNullOrWhiteSpace(Name)
        ? DefaultNamePlaceholder
        : Name.Trim();

    public string SummaryLifecycle => LifecycleMode == LifecycleMode.Ephemeral
        ? Loc.Instance.WizardAutoCleanTitle
        : Loc.Instance.WizardKeepDataTitle;

    public string SummaryNetwork => SandboxListItemViewModel.FormatShortNetworkMode(NetworkMode);

    public string SummaryResources => Loc.FormatApp(
        "Wizard.SummaryResourcesFormat",
        SelectedSpec.ProcessorCount,
        SelectedSpec.MemoryGb);

    public string SummaryText => Loc.FormatApp(
        "Wizard.SummaryFormat",
        SummaryName,
        SummaryLifecycle,
        SummaryNetwork,
        SelectedSpec.ProcessorCount,
        SelectedSpec.MemoryGb);

    public void Reset(
        IReadOnlyList<SoftwareTemplateRecord> templates,
        int existingSandboxCount,
        string? defaultTemplateId,
        LifecycleMode defaultLifecycleMode,
        NetworkIsolationMode defaultNetworkMode,
        string? defaultBorderHex,
        ClipboardMode defaultClipboardMode = ClipboardMode.Disabled,
        bool defaultBehaviorMonitoring = true,
        IReadOnlyList<HostVpnAdapterInfo>? hostVpnAdapters = null,
        string? defaultVpnAdapterId = null,
        string? defaultVpnAdapterName = null)
    {
        CurrentStep = 1;
        _defaultSandboxSequenceNumber = Math.Max(1, existingSandboxCount + 1);
        _defaultBehaviorMonitoring = defaultBehaviorMonitoring;
        _defaultVpnAdapterId = defaultVpnAdapterId;
        _defaultVpnAdapterName = defaultVpnAdapterName;
        Name = string.Empty;
        OnPropertyChanged(nameof(DefaultNamePlaceholder));
        LifecycleMode = defaultLifecycleMode == LifecycleMode.Ephemeral
            ? LifecycleMode.Persistent
            : defaultLifecycleMode;
        NetworkMode = defaultNetworkMode;
        SelectedClipboard = FindClipboardOption(defaultClipboardMode);
        SelectedHardwareProfile = WizardHardwareProfile.Balanced;
        SelectedBorderHex = string.IsNullOrWhiteSpace(defaultBorderHex) ? "#0066CC" : defaultBorderHex;
        ColorSwatchItem.UpdateSelection(ColorSwatches, SelectedBorderHex);

        TemplateOptions.Clear();
        List<TemplateOptionItem> deduped = TemplateOptionItem.BuildDeduplicatedList(templates);
        TemplateOptionItem? match = null;
        for (int i = 0; i < deduped.Count; i++)
        {
            TemplateOptions.Add(deduped[i]);
            if (!string.IsNullOrWhiteSpace(defaultTemplateId)
                && string.Equals(deduped[i].TemplateId, defaultTemplateId, StringComparison.OrdinalIgnoreCase))
            {
                match = deduped[i];
            }
        }

        SelectedTemplate = match ?? (TemplateOptions.Count > 0 ? TemplateOptions[0] : null);
        ApplyVpnAdapters(hostVpnAdapters ?? [], _defaultVpnAdapterId, _defaultVpnAdapterName);
        NotifySummaryChanged();
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < TemplateOptions.Count; i++)
        {
            TemplateOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ClipboardOptions.Count; i++)
        {
            ClipboardOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < HostVpnAdapters.Count; i++)
        {
            HostVpnAdapters[i].RefreshLocalizedText();
        }

        OnPropertyChanged(nameof(SelectedVpnAdapterStatusText));
        OnPropertyChanged(nameof(LightweightSpecText));
        OnPropertyChanged(nameof(BalancedSpecText));
        OnPropertyChanged(nameof(PerformanceSpecText));
        OnPropertyChanged(nameof(DefaultNamePlaceholder));
        NotifySummaryChanged();
    }

    public static (WizardHardwareSpec Lightweight, WizardHardwareSpec Balanced, WizardHardwareSpec Performance) ComputeDynamicProfiles(
        int hostCores,
        double hostRamGb)
    {
        int safeCores = Math.Max(2, hostCores);
        double safeRamGb = hostRamGb > 0 ? hostRamGb : 16.0;
        int roundedHostRamGb = (int)Math.Round(safeRamGb, MidpointRounding.AwayFromZero);

        int lightCores = Math.Clamp(safeCores / 4, 2, 4);
        int lightRamGb = Math.Clamp(RoundEven(safeRamGb * 0.125), 2, 4);

        int balCores = Math.Clamp(safeCores / 2, 4, 8);
        int balRamGb = Math.Clamp(RoundEven(safeRamGb * 0.25), 4, 8);

        int perfMaxCores = Math.Max(balCores, Math.Min(16, safeCores - 2));
        int perfCores = Math.Clamp((int)Math.Round(safeCores * 0.75, MidpointRounding.AwayFromZero), balCores, perfMaxCores);

        int perfMaxRamGb = Math.Max(balRamGb, Math.Min(16, roundedHostRamGb - 4));
        int perfRamGb = Math.Clamp(RoundEven(safeRamGb * 0.50), balRamGb, perfMaxRamGb);

        return (
            new WizardHardwareSpec(lightCores, lightRamGb, GpuMode.Default),
            new WizardHardwareSpec(balCores, balRamGb, GpuMode.Default),
            new WizardHardwareSpec(perfCores, perfRamGb, GpuMode.Default));
    }

    partial void OnSelectedBorderHexChanged(string value)
    {
        if (ColorSwatches is not null)
        {
            ColorSwatchItem.UpdateSelection(ColorSwatches, value);
        }
    }

    [RelayCommand]
    private void SelectAutoClean()
    {
        LifecycleMode = LifecycleMode.Ephemeral;
    }

    [RelayCommand]
    private void SelectKeepData()
    {
        LifecycleMode = LifecycleMode.Persistent;
    }

    [RelayCommand]
    private void SelectNetworkMode(string? modeName)
    {
        if (Enum.TryParse(modeName, ignoreCase: true, out NetworkIsolationMode mode))
        {
            NetworkMode = mode;
            if (mode == NetworkIsolationMode.VpnTunnel
                && HostVpnAdapters.Count == 0
                && _refreshVpnAdaptersAsync is not null)
            {
                _ = RefreshVpnAdaptersAsync();
            }
        }
    }

    [RelayCommand]
    private async Task RefreshVpnAdaptersAsync()
    {
        if (_refreshVpnAdaptersAsync is null)
        {
            return;
        }

        try
        {
            IReadOnlyList<HostVpnAdapterInfo> adapters = await _refreshVpnAdaptersAsync(CancellationToken.None);
            string? preferredId = SelectedVpnAdapter?.Id ?? _defaultVpnAdapterId;
            string? preferredName = SelectedVpnAdapter?.Name ?? _defaultVpnAdapterName;
            ApplyVpnAdapters(adapters, preferredId, preferredName);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Wizard", "Failed to enumerate host VPN adapters in new sandbox wizard.", ex);
        }
    }

    [RelayCommand]
    private void SelectLightweightProfile()
    {
        SelectedHardwareProfile = WizardHardwareProfile.Lightweight;
    }

    [RelayCommand]
    private void SelectBalancedProfile()
    {
        SelectedHardwareProfile = WizardHardwareProfile.Balanced;
    }

    [RelayCommand]
    private void SelectPerformanceProfile()
    {
        SelectedHardwareProfile = WizardHardwareProfile.Performance;
    }

    [RelayCommand]
    private void SelectBorderSwatch(string? hex)
    {
        if (!string.IsNullOrWhiteSpace(hex))
        {
            SelectedBorderHex = hex;
        }
    }

    [RelayCommand]
    private void NextStep()
    {
        if (CurrentStep < 3)
        {
            CurrentStep++;
        }
    }

    [RelayCommand]
    private void PreviousStep()
    {
        if (CurrentStep > 1)
        {
            CurrentStep--;
        }
    }

    [RelayCommand]
    private void Cancel()
    {
        _onClose();
    }

    [RelayCommand]
    private async Task CreateOnlyAsync()
    {
        await SubmitAsync(launchImmediately: false);
    }

    [RelayCommand]
    private async Task CreateAndLaunchAsync()
    {
        await SubmitAsync(launchImmediately: true);
    }

    private async Task SubmitAsync(bool launchImmediately)
    {
        if (IsSubmitting)
        {
            return;
        }

        IsSubmitting = true;
        try
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            string name = SummaryName;
            WizardHardwareSpec spec = SelectedSpec;

            var profile = new SandboxProfile(
                Id: Guid.NewGuid().ToString("N")[..12],
                Name: name,
                TemplateId: SelectedTemplate?.TemplateId ?? string.Empty,
                LifecycleMode: LifecycleMode,
                ActiveVhdxPath: string.Empty,
                SavedStateFilePath: null,
                Resources: new ResourceQuotaSettings(
                    ProcessorCount: spec.ProcessorCount,
                    MemoryLimitMb: spec.MemoryGb * 1024,
                    AllowMemoryOvercommit: true,
                    EnableColdDiscardHint: true),
                Gpu: new GpuSettings(
                    Mode: spec.GpuMode,
                    DeviceInterfacePath: null,
                    EnableHostDriverStore: spec.GpuMode != GpuMode.Disabled),
                Network: new NetworkProfileConfig(
                    Mode: NetworkMode,
                    VpnAdapterId: NetworkMode == NetworkIsolationMode.VpnTunnel ? SelectedVpnAdapter?.Id : null,
                    VpnAdapterName: NetworkMode == NetworkIsolationMode.VpnTunnel ? SelectedVpnAdapter?.Name : null),
                Redirection: new DeviceRedirectionSettings(
                    Clipboard: SelectedClipboard?.Value ?? ClipboardMode.Disabled,
                    RedirectAudioOutput: true,
                    RedirectMicrophone: false,
                    RedirectPrinters: false,
                    RedirectComPorts: false),
                SharedFolders: [],
                Snapshots: [],
                BorderAccentHex: string.IsNullOrWhiteSpace(SelectedBorderHex) ? "#0066CC" : SelectedBorderHex,
                PinnedOnHome: true,
                CreatedAtUtc: now,
                LastUsedAtUtc: now,
                EnableBehaviorMonitoring: _defaultBehaviorMonitoring);

            _onClose();
            await _onSubmitAsync(profile, launchImmediately);
        }
        finally
        {
            IsSubmitting = false;
        }
    }

    private void ApplyVpnAdapters(
        IReadOnlyList<HostVpnAdapterInfo> adapters,
        string? preferredId,
        string? preferredName)
    {
        VpnAdapterOptionItem.ReconcileInPlace(
            HostVpnAdapters,
            adapters,
            preserveAdapterId: _defaultVpnAdapterId,
            preserveAdapterName: _defaultVpnAdapterName);

        VpnAdapterOptionItem? match = VpnAdapterOptionItem.FindMatching(HostVpnAdapters, preferredId, preferredName)
            ?? VpnAdapterOptionItem.PickDefaultOption(HostVpnAdapters);
        if (!ReferenceEquals(SelectedVpnAdapter, match))
        {
            SelectedVpnAdapter = match;
        }

        OnPropertyChanged(nameof(HasHostVpnAdapters));
        OnPropertyChanged(nameof(HasNoHostVpnAdapters));
        OnPropertyChanged(nameof(HasSelectedVpnAdapter));
        OnPropertyChanged(nameof(IsSelectedVpnAdapterUp));
        OnPropertyChanged(nameof(IsSelectedVpnAdapterOffline));
        OnPropertyChanged(nameof(SelectedVpnAdapterStatusText));
    }

    private ClipboardOptionItem FindClipboardOption(ClipboardMode mode)
    {
        for (int i = 0; i < ClipboardOptions.Count; i++)
        {
            if (ClipboardOptions[i].Value == mode)
            {
                return ClipboardOptions[i];
            }
        }

        return ClipboardOptions[0];
    }

    private void NotifySummaryChanged()
    {
        OnPropertyChanged(nameof(SummaryName));
        OnPropertyChanged(nameof(SummaryLifecycle));
        OnPropertyChanged(nameof(SummaryNetwork));
        OnPropertyChanged(nameof(SummaryResources));
        OnPropertyChanged(nameof(SummaryText));
    }

    private static double ResolveHostMemoryGb()
    {
        long totalBytes = GC.GetGCMemoryInfo().TotalAvailableMemoryBytes;
        if (totalBytes <= 0)
        {
            return 16.0;
        }

        double rawGb = totalBytes / (1024.0 * 1024.0 * 1024.0);
        return Math.Max(4.0, Math.Round(rawGb, MidpointRounding.AwayFromZero));
    }

    private static int RoundEven(double value)
    {
        return Math.Max(2, (int)(Math.Round(value / 2.0, MidpointRounding.AwayFromZero) * 2));
    }
}
