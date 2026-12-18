using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public enum WizardHardwareProfile
{
    Lightweight = 0,
    Balanced = 1,
    Performance = 2,
}

public readonly record struct WizardHardwareSpec(int ProcessorCount, int MemoryGb);

public sealed partial class NewSandboxWizardViewModel : ObservableObject
{
    private readonly Func<SandboxProfile, bool, Task> _onSubmitAsync;
    private readonly Action _onClose;
    private int _defaultSandboxSequenceNumber = 1;
    private bool _defaultBehaviorMonitoring = true;

    public NewSandboxWizardViewModel(
        Func<SandboxProfile, bool, Task> onSubmitAsync,
        Action onClose,
        Func<CancellationToken, Task<IReadOnlyList<string>>>? refreshPhysicalAdaptersAsync = null,
        Func<CancellationToken, Task<IReadOnlyList<HostVpnAdapterInfo>>>? refreshVpnAdaptersAsync = null)
    {
        _onSubmitAsync = onSubmitAsync;
        _onClose = onClose;

        NetworkEditor = new NetworkConfigEditorViewModel(
            includeBasicModes: true,
            refreshPhysicalAdaptersAsync: refreshPhysicalAdaptersAsync,
            refreshVpnAdaptersAsync: refreshVpnAdaptersAsync);
        NetworkEditor.ConfigurationChanged += OnNetworkEditorConfigurationChanged;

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
        SelectedClipboard = ClipboardOptions[0];
        SelectedHardwareProfile = WizardHardwareProfile.Balanced;
    }

    public NetworkConfigEditorViewModel NetworkEditor { get; }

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
    [NotifyPropertyChangedFor(nameof(SummaryResources))]
    [NotifyPropertyChangedFor(nameof(CanToggleGpu))]
    [NotifyPropertyChangedFor(nameof(GpuToggleTooltip))]
    public partial bool EnableGpu { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(CanToggleGpu))]
    [NotifyPropertyChangedFor(nameof(GpuToggleTooltip))]
    public partial bool HasHostGpus { get; set; }

    public bool CanToggleGpu => HasHostGpus || EnableGpu;

    public string GpuToggleTooltip => HasHostGpus
        ? Loc.Instance.TipSandboxesGpu
        : Loc.Instance.SandboxesGpuNoDeviceFound;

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

    public string SummaryNetwork => SandboxListItemViewModel.FormatShortNetworkMode(NetworkEditor.SelectedMode);

    public string SummaryResources => Loc.FormatApp(
        EnableGpu ? "Wizard.SummaryResourcesGpuFormat" : "Wizard.SummaryResourcesFormat",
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
        NetworkProfileConfig? defaultNetworkProfile,
        string? defaultBorderHex,
        ClipboardMode defaultClipboardMode = ClipboardMode.Disabled,
        bool defaultBehaviorMonitoring = true,
        IReadOnlyList<string>? hostPhysicalAdapters = null,
        IReadOnlyList<HostVpnAdapterInfo>? hostVpnAdapters = null,
        IReadOnlyList<BaseImageRecord>? baseImages = null,
        IReadOnlyList<HostGpuDeviceInfo>? hostGpus = null)
    {
        CurrentStep = 1;
        _defaultSandboxSequenceNumber = Math.Max(1, existingSandboxCount + 1);
        _defaultBehaviorMonitoring = defaultBehaviorMonitoring;
        Name = string.Empty;
        OnPropertyChanged(nameof(DefaultNamePlaceholder));
        LifecycleMode = defaultLifecycleMode == LifecycleMode.Ephemeral
            ? LifecycleMode.Persistent
            : defaultLifecycleMode;
        SelectedClipboard = FindClipboardOption(defaultClipboardMode);
        SelectedHardwareProfile = WizardHardwareProfile.Balanced;
        HasHostGpus = hostGpus is { Count: > 0 };
        EnableGpu = false;
        SelectedBorderHex = string.IsNullOrWhiteSpace(defaultBorderHex) ? "#0066CC" : defaultBorderHex;
        ColorSwatchItem.UpdateSelection(ColorSwatches, SelectedBorderHex);

        IReadOnlyList<SoftwareTemplateRecord> compatibleTemplates = templates;
        if (baseImages is not null)
        {
            List<SoftwareTemplateRecord> filtered = [];
            for (int i = 0; i < templates.Count; i++)
            {
                if (!GuestEnvironmentCompatibility.IsTemplateOutdated(templates[i], baseImages))
                {
                    filtered.Add(templates[i]);
                }
            }

            compatibleTemplates = filtered;
        }

        TemplateOptions.Clear();
        List<TemplateOptionItem> deduped = TemplateOptionItem.BuildDeduplicatedList(compatibleTemplates);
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
        NetworkEditor.LoadFrom(
            defaultNetworkProfile,
            hostPhysicalAdapters ?? [],
            hostVpnAdapters ?? []);
        NotifySummaryChanged();
    }

    public async Task RefreshAdaptersAsync()
    {
        await Task.WhenAll(
            NetworkEditor.RefreshPhysicalAdaptersCommand.ExecuteAsync(null),
            NetworkEditor.RefreshVpnAdaptersCommand.ExecuteAsync(null));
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

        NetworkEditor.RefreshLocalizedText();

        OnPropertyChanged(nameof(LightweightSpecText));
        OnPropertyChanged(nameof(BalancedSpecText));
        OnPropertyChanged(nameof(PerformanceSpecText));
        OnPropertyChanged(nameof(DefaultNamePlaceholder));
        OnPropertyChanged(nameof(GpuToggleTooltip));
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
            new WizardHardwareSpec(lightCores, lightRamGb),
            new WizardHardwareSpec(balCores, balRamGb),
            new WizardHardwareSpec(perfCores, perfRamGb));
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
                    Mode: EnableGpu ? GpuMode.Default : GpuMode.Disabled,
                    DeviceInterfacePath: null),
                Network: NetworkEditor.BuildNetworkProfileConfig(),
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

    private void OnNetworkEditorConfigurationChanged()
    {
        OnPropertyChanged(nameof(SummaryNetwork));
        OnPropertyChanged(nameof(SummaryText));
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
