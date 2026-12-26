using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Threading;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;

namespace Sandvisor.App.ViewModels;

public sealed partial class NetworkConfigEditorViewModel : ObservableObject
{
    public event Action? ConfigurationChanged;

    private readonly Func<CancellationToken, Task<IReadOnlyList<string>>>? _refreshPhysicalAdaptersAsync;
    private readonly Func<CancellationToken, Task<IReadOnlyList<HostVpnAdapterInfo>>>? _refreshVpnAdaptersAsync;

    private bool _suppressNotifications;
    private bool _physicalAdaptersLoaded;
    private bool _vpnAdaptersLoaded;
    private string? _savedExternalAdapterName;
    private string? _savedVpnAdapterId;
    private string? _savedVpnAdapterName;

    public NetworkConfigEditorViewModel(
        bool includeBasicModes,
        Func<CancellationToken, Task<IReadOnlyList<string>>>? refreshPhysicalAdaptersAsync = null,
        Func<CancellationToken, Task<IReadOnlyList<HostVpnAdapterInfo>>>? refreshVpnAdaptersAsync = null)
    {
        IncludeBasicModes = includeBasicModes;
        _refreshPhysicalAdaptersAsync = refreshPhysicalAdaptersAsync;
        _refreshVpnAdaptersAsync = refreshVpnAdaptersAsync;

        ProtocolOptions =
        [
            new ProtocolOptionItem("TCP"),
            new ProtocolOptionItem("UDP"),
            new ProtocolOptionItem("ANY"),
        ];

        PortProtocolOptions = ["TCP", "UDP"];

        _suppressNotifications = true;
        try
        {
            HostAdapters.Add(new AdapterOptionItem(null));
            SelectedPhysicalAdapter = HostAdapters[0];
            SelectedMode = includeBasicModes
                ? NetworkIsolationMode.InternetOnly
                : NetworkIsolationMode.VpnTunnel;

            NewRuleDescription = string.Empty;
            NewRuleRemotePrefix = string.Empty;
            SelectedNewRuleProtocol = ProtocolOptions[0];
            NewRuleRemotePorts = "443";

            NewPortProtocol = "TCP";
            NewInternalPortText = "8080";
            NewExternalPortText = "8080";

            CanSelectAirGapped = true;
            CanSelectInternetOnly = true;
            CanSelectVpnTunnel = true;
            CanSelectTransparent = true;
            CanSelectStandardNat = true;
            CanEditPortForwarding = true;
        }
        finally
        {
            _suppressNotifications = false;
        }
    }

    public bool IncludeBasicModes { get; }

    public ObservableCollection<AdapterOptionItem> HostAdapters { get; } = [];

    public ObservableCollection<VpnAdapterOptionItem> HostVpnAdapters { get; } = [];

    public ObservableCollection<WhitelistRuleItemViewModel> WhitelistRules { get; } = [];

    public ObservableCollection<PortMappingItemViewModel> PortMappings { get; } = [];

    public IReadOnlyList<ProtocolOptionItem> ProtocolOptions { get; }

    public IReadOnlyList<string> PortProtocolOptions { get; }

    public bool HasHostVpnAdapters => HostVpnAdapters.Count > 0;

    public bool HasNoHostVpnAdapters => HostVpnAdapters.Count == 0;

    public bool HasWhitelistRules => WhitelistRules.Count > 0;

    public bool HasNoWhitelistRules => WhitelistRules.Count == 0;

    public bool HasPortMappings => PortMappings.Count > 0;

    public bool HasNoPortMappings => PortMappings.Count == 0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsAirGappedSelected))]
    [NotifyPropertyChangedFor(nameof(IsInternetOnlySelected))]
    [NotifyPropertyChangedFor(nameof(IsVpnTunnelSelected))]
    [NotifyPropertyChangedFor(nameof(IsTransparentSelected))]
    [NotifyPropertyChangedFor(nameof(IsStandardNatSelected))]
    public partial NetworkIsolationMode SelectedMode { get; set; }

    public bool IsAirGappedSelected => SelectedMode == NetworkIsolationMode.AirGapped;

    public bool IsInternetOnlySelected => SelectedMode == NetworkIsolationMode.InternetOnly;

    public bool IsVpnTunnelSelected => SelectedMode == NetworkIsolationMode.VpnTunnel;

    public bool IsTransparentSelected => SelectedMode == NetworkIsolationMode.Transparent;

    public bool IsStandardNatSelected => SelectedMode == NetworkIsolationMode.StandardNat;

    [ObservableProperty]
    public partial AdapterOptionItem? SelectedPhysicalAdapter { get; set; }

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
    public partial string NewRuleDescription { get; set; }

    [ObservableProperty]
    public partial string NewRuleRemotePrefix { get; set; }

    [ObservableProperty]
    public partial ProtocolOptionItem? SelectedNewRuleProtocol { get; set; }

    [ObservableProperty]
    public partial string NewRuleRemotePorts { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(HasWhitelistValidationError))]
    public partial string? WhitelistValidationError { get; set; }

    public bool HasWhitelistValidationError => !string.IsNullOrWhiteSpace(WhitelistValidationError);

    partial void OnNewRuleRemotePrefixChanged(string value) => WhitelistValidationError = null;

    partial void OnSelectedNewRuleProtocolChanged(ProtocolOptionItem? value) => WhitelistValidationError = null;

    partial void OnNewRuleRemotePortsChanged(string value) => WhitelistValidationError = null;

    [ObservableProperty]
    public partial string NewPortProtocol { get; set; }

    [ObservableProperty]
    public partial string NewInternalPortText { get; set; }

    [ObservableProperty]
    public partial string NewExternalPortText { get; set; }

    [ObservableProperty]
    public partial bool CanSelectAirGapped { get; set; }

    [ObservableProperty]
    public partial string? AirGappedDisabledTooltip { get; set; }

    [ObservableProperty]
    public partial bool CanSelectInternetOnly { get; set; }

    [ObservableProperty]
    public partial string? InternetOnlyDisabledTooltip { get; set; }

    [ObservableProperty]
    public partial bool CanSelectVpnTunnel { get; set; }

    [ObservableProperty]
    public partial string? VpnTunnelDisabledTooltip { get; set; }

    [ObservableProperty]
    public partial bool CanSelectTransparent { get; set; }

    [ObservableProperty]
    public partial string? TransparentDisabledTooltip { get; set; }

    [ObservableProperty]
    public partial bool CanSelectStandardNat { get; set; }

    [ObservableProperty]
    public partial string? StandardNatDisabledTooltip { get; set; }

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(PortForwardingOpacity))]
    public partial bool CanEditPortForwarding { get; set; }

    public double PortForwardingOpacity => CanEditPortForwarding ? 1.0 : 0.46;

    [ObservableProperty]
    public partial string? PortForwardingDisabledTooltip { get; set; }

    public void LoadFrom(
        NetworkProfileConfig? profile,
        IReadOnlyList<string> physicalAdapters,
        IReadOnlyList<HostVpnAdapterInfo> vpnAdapters)
    {
        ArgumentNullException.ThrowIfNull(physicalAdapters);
        ArgumentNullException.ThrowIfNull(vpnAdapters);

        bool previousSuppress = _suppressNotifications;
        _suppressNotifications = true;
        try
        {
            NetworkIsolationMode targetMode = IncludeBasicModes
                ? profile?.Mode ?? NetworkIsolationMode.InternetOnly
                : profile?.Mode switch
                {
                    NetworkIsolationMode.VpnTunnel => NetworkIsolationMode.VpnTunnel,
                    NetworkIsolationMode.Transparent => NetworkIsolationMode.Transparent,
                    NetworkIsolationMode.StandardNat => NetworkIsolationMode.StandardNat,
                    _ => NetworkIsolationMode.VpnTunnel,
                };

            SelectedMode = targetMode;
            _savedExternalAdapterName = profile?.ExternalAdapterName;
            _savedVpnAdapterId = profile?.VpnAdapterId;
            _savedVpnAdapterName = profile?.VpnAdapterName;

            if (physicalAdapters.Count > 0)
            {
                _physicalAdaptersLoaded = true;
            }

            if (vpnAdapters.Count > 0)
            {
                _vpnAdaptersLoaded = true;
            }

            ReconcilePhysicalAdaptersCore(physicalAdapters, preferredAdapterName: _savedExternalAdapterName);
            ReconcileVpnAdaptersCore(
                vpnAdapters,
                preferredId: _savedVpnAdapterId,
                preferredName: _savedVpnAdapterName);

            WhitelistRules.Clear();
            if (profile?.WhitelistRules is { Count: > 0 } rules)
            {
                for (int i = 0; i < rules.Count; i++)
                {
                    WhitelistRules.Add(new WhitelistRuleItemViewModel(rules[i]));
                }
            }

            PortMappings.Clear();
            if (profile?.PortMappings is { Count: > 0 } mappings)
            {
                for (int i = 0; i < mappings.Count; i++)
                {
                    PortMappings.Add(new PortMappingItemViewModel(mappings[i]));
                }
            }

            NewRuleDescription = string.Empty;
            NewRuleRemotePrefix = string.Empty;
            SelectedNewRuleProtocol = ProtocolOptions[0];
            NewRuleRemotePorts = "443";
            WhitelistValidationError = null;
            NewPortProtocol = "TCP";
            NewInternalPortText = "8080";
            NewExternalPortText = "8080";

            NotifyCollectionCountsChanged();
            NotifyVpnStatusChanged();
        }
        finally
        {
            _suppressNotifications = previousSuppress;
        }
    }

    public NetworkProfileConfig BuildNetworkProfileConfig()
    {
        return SelectedMode switch
        {
            NetworkIsolationMode.AirGapped => new NetworkProfileConfig(Mode: NetworkIsolationMode.AirGapped),
            NetworkIsolationMode.InternetOnly => new NetworkProfileConfig(Mode: NetworkIsolationMode.InternetOnly),
            NetworkIsolationMode.VpnTunnel => new NetworkProfileConfig(
                Mode: NetworkIsolationMode.VpnTunnel,
                VpnAdapterId: SelectedVpnAdapter?.Id,
                VpnAdapterName: SelectedVpnAdapter?.Name),
            NetworkIsolationMode.Transparent => new NetworkProfileConfig(
                Mode: NetworkIsolationMode.Transparent,
                ExternalAdapterName: string.IsNullOrWhiteSpace(SelectedPhysicalAdapter?.AdapterName)
                    ? null
                    : SelectedPhysicalAdapter.AdapterName),
            NetworkIsolationMode.StandardNat => new NetworkProfileConfig(
                Mode: NetworkIsolationMode.StandardNat,
                WhitelistRules: BuildWhitelistRuleList(),
                PortMappings: BuildPortMappingList()),
            _ => new NetworkProfileConfig(Mode: NetworkIsolationMode.InternetOnly),
        };
    }

    public void ReconcilePhysicalAdapters(IReadOnlyList<string> adapters)
    {
        ArgumentNullException.ThrowIfNull(adapters);

        _physicalAdaptersLoaded = true;
        bool previousSuppress = _suppressNotifications;
        _suppressNotifications = true;
        try
        {
            string? preferred = SelectedPhysicalAdapter?.AdapterName ?? _savedExternalAdapterName;
            ReconcilePhysicalAdaptersCore(adapters, preferred);
        }
        finally
        {
            _suppressNotifications = previousSuppress;
        }
    }

    public void ReconcileVpnAdapters(IReadOnlyList<HostVpnAdapterInfo> adapters)
    {
        ArgumentNullException.ThrowIfNull(adapters);

        _vpnAdaptersLoaded = true;
        bool previousSuppress = _suppressNotifications;
        _suppressNotifications = true;
        try
        {
            string? preferredId = SelectedVpnAdapter?.Id ?? _savedVpnAdapterId;
            string? preferredName = SelectedVpnAdapter?.Name ?? _savedVpnAdapterName;
            ReconcileVpnAdaptersCore(adapters, preferredId, preferredName);
            NotifyVpnStatusChanged();
        }
        finally
        {
            _suppressNotifications = previousSuppress;
        }
    }

    public void SetModeAvailability(
        bool canSelectAirGapped,
        string? airGappedDisabledTooltip,
        bool canSelectInternetOnly,
        string? internetOnlyDisabledTooltip,
        bool canSelectVpnTunnel,
        string? vpnTunnelDisabledTooltip,
        bool canSelectTransparent,
        string? transparentDisabledTooltip,
        bool canSelectStandardNat,
        string? standardNatDisabledTooltip)
    {
        CanSelectAirGapped = canSelectAirGapped;
        AirGappedDisabledTooltip = canSelectAirGapped ? null : airGappedDisabledTooltip;
        CanSelectInternetOnly = canSelectInternetOnly;
        InternetOnlyDisabledTooltip = canSelectInternetOnly ? null : internetOnlyDisabledTooltip;
        CanSelectVpnTunnel = canSelectVpnTunnel;
        VpnTunnelDisabledTooltip = canSelectVpnTunnel ? null : vpnTunnelDisabledTooltip;
        CanSelectTransparent = canSelectTransparent;
        TransparentDisabledTooltip = canSelectTransparent ? null : transparentDisabledTooltip;
        CanSelectStandardNat = canSelectStandardNat;
        StandardNatDisabledTooltip = canSelectStandardNat ? null : standardNatDisabledTooltip;
    }

    public void SetPortForwardingEditable(bool canEdit, string? disabledTooltip = null)
    {
        CanEditPortForwarding = canEdit;
        PortForwardingDisabledTooltip = canEdit ? null : disabledTooltip;
    }

    public void RefreshLocalizedText()
    {
        for (int i = 0; i < HostAdapters.Count; i++)
        {
            HostAdapters[i].RefreshLocalizedText();
        }

        for (int i = 0; i < HostVpnAdapters.Count; i++)
        {
            HostVpnAdapters[i].RefreshLocalizedText();
        }

        for (int i = 0; i < ProtocolOptions.Count; i++)
        {
            ProtocolOptions[i].RefreshLocalizedText();
        }

        for (int i = 0; i < WhitelistRules.Count; i++)
        {
            WhitelistRules[i].RefreshLocalizedText();
        }

        if (HasWhitelistValidationError)
        {
            WhitelistValidationError = Loc.Instance.NetworkInvalidWhitelistRule;
        }

        OnPropertyChanged(nameof(SelectedVpnAdapterStatusText));
    }

    partial void OnSelectedModeChanged(NetworkIsolationMode value)
    {
        if (_suppressNotifications)
        {
            return;
        }

        if (value == NetworkIsolationMode.Transparent
            && !_physicalAdaptersLoaded
            && _refreshPhysicalAdaptersAsync is not null)
        {
            _ = RefreshPhysicalAdaptersAsync();
        }

        if (value == NetworkIsolationMode.VpnTunnel)
        {
            if (SelectedVpnAdapter is null && HostVpnAdapters.Count > 0)
            {
                bool previousSuppress = _suppressNotifications;
                _suppressNotifications = true;
                try
                {
                    SelectedVpnAdapter = VpnAdapterOptionItem.PickDefaultOption(HostVpnAdapters);
                }
                finally
                {
                    _suppressNotifications = previousSuppress;
                }
            }

            if ((!_vpnAdaptersLoaded || HostVpnAdapters.Count == 0)
                && _refreshVpnAdaptersAsync is not null)
            {
                _ = RefreshVpnAdaptersAsync();
            }
        }

        ConfigurationChanged?.Invoke();
    }

    partial void OnSelectedPhysicalAdapterChanged(AdapterOptionItem? value)
    {
        if (_suppressNotifications || value is null || SelectedMode != NetworkIsolationMode.Transparent)
        {
            return;
        }

        ConfigurationChanged?.Invoke();
    }

    partial void OnSelectedVpnAdapterChanged(VpnAdapterOptionItem? value)
    {
        if (_suppressNotifications || value is null || SelectedMode != NetworkIsolationMode.VpnTunnel)
        {
            return;
        }

        ConfigurationChanged?.Invoke();
    }

    [RelayCommand]
    private void SelectMode(string? modeName)
    {
        if (!Enum.TryParse(modeName, ignoreCase: true, out NetworkIsolationMode mode))
        {
            return;
        }

        if (!IncludeBasicModes && mode is NetworkIsolationMode.AirGapped or NetworkIsolationMode.InternetOnly)
        {
            return;
        }

        if (!IsModeSelectable(mode))
        {
            return;
        }

        SelectedMode = mode;
    }

    [RelayCommand]
    private async Task RefreshPhysicalAdaptersAsync()
    {
        if (_refreshPhysicalAdaptersAsync is null)
        {
            return;
        }

        IReadOnlyList<string> adapters;
        try
        {
            adapters = await _refreshPhysicalAdaptersAsync(CancellationToken.None);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Network", "Failed to enumerate host physical network adapters.", ex);
            return;
        }

        RunOnUiThread(() => ReconcilePhysicalAdapters(adapters));
    }

    [RelayCommand]
    private async Task RefreshVpnAdaptersAsync()
    {
        if (_refreshVpnAdaptersAsync is null)
        {
            return;
        }

        IReadOnlyList<HostVpnAdapterInfo> adapters;
        try
        {
            adapters = await _refreshVpnAdaptersAsync(CancellationToken.None);
        }
        catch (OperationCanceledException)
        {
            return;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Network", "Failed to enumerate host VPN adapters.", ex);
            return;
        }

        RunOnUiThread(() =>
        {
            bool hadSelected = SelectedVpnAdapter is not null;
            ReconcileVpnAdapters(adapters);

            if (!hadSelected
                && SelectedMode == NetworkIsolationMode.VpnTunnel
                && string.IsNullOrWhiteSpace(_savedVpnAdapterId)
                && string.IsNullOrWhiteSpace(_savedVpnAdapterName)
                && SelectedVpnAdapter is not null)
            {
                ConfigurationChanged?.Invoke();
            }
        });
    }

    [RelayCommand]
    private void AddWhitelistRule()
    {
        string prefix = NewRuleRemotePrefix.Trim();
        if (string.IsNullOrWhiteSpace(prefix))
        {
            return;
        }

        string description = string.IsNullOrWhiteSpace(NewRuleDescription)
            ? prefix
            : NewRuleDescription.Trim();
        string protocol = string.IsNullOrWhiteSpace(SelectedNewRuleProtocol?.Value)
            ? "TCP"
            : SelectedNewRuleProtocol.Value.Trim();
        string ports = string.IsNullOrWhiteSpace(NewRuleRemotePorts)
            ? "*"
            : NewRuleRemotePorts.Trim();

        if (!NetworkProfilePolicyValidator.TryValidateWhitelistRule(prefix, protocol, ports, out _))
        {
            WhitelistValidationError = Loc.Instance.NetworkInvalidWhitelistRule;
            return;
        }

        var candidateRule = new NetworkWhitelistRule(
            Id: Guid.NewGuid().ToString("N")[..10],
            Description: description,
            RemoteAddressPrefix: prefix,
            Protocol: protocol,
            RemotePorts: ports);

        List<NetworkWhitelistRule> candidateRules = BuildWhitelistRuleList();
        candidateRules.Add(candidateRule);
        var candidateProfile = new NetworkProfileConfig(
            Mode: NetworkIsolationMode.StandardNat,
            WhitelistRules: candidateRules,
            PortMappings: BuildPortMappingList());
        if (!NetworkProfilePolicyValidator.TryValidateNetworkProfile(candidateProfile, out _))
        {
            WhitelistValidationError = Loc.Instance.NetworkInvalidWhitelistRule;
            return;
        }

        WhitelistValidationError = null;
        WhitelistRules.Add(new WhitelistRuleItemViewModel(candidateRule));

        NewRuleDescription = string.Empty;
        NewRuleRemotePrefix = string.Empty;
        OnPropertyChanged(nameof(HasWhitelistRules));
        OnPropertyChanged(nameof(HasNoWhitelistRules));
        ConfigurationChanged?.Invoke();
    }

    [RelayCommand]
    private void RemoveWhitelistRule(WhitelistRuleItemViewModel? rule)
    {
        if (rule is null)
        {
            return;
        }

        if (WhitelistRules.Remove(rule))
        {
            OnPropertyChanged(nameof(HasWhitelistRules));
            OnPropertyChanged(nameof(HasNoWhitelistRules));
            ConfigurationChanged?.Invoke();
        }
    }

    [RelayCommand]
    private void AddPortMapping()
    {
        if (!CanEditPortForwarding)
        {
            return;
        }

        if (!int.TryParse(NewInternalPortText.Trim(), out int parsedInternal)
            || !int.TryParse(NewExternalPortText.Trim(), out int parsedExternal))
        {
            return;
        }

        ushort internalPort = (ushort)Math.Clamp(parsedInternal, 1, 65535);
        ushort externalPort = (ushort)Math.Clamp(parsedExternal, 1, 65535);
        string protocol = string.IsNullOrWhiteSpace(NewPortProtocol) ? "TCP" : NewPortProtocol.Trim();

        PortMappings.Add(new PortMappingItemViewModel(new PortMappingRule(protocol, internalPort, externalPort)));
        OnPropertyChanged(nameof(HasPortMappings));
        OnPropertyChanged(nameof(HasNoPortMappings));
        ConfigurationChanged?.Invoke();
    }

    [RelayCommand]
    private void RemovePortMapping(PortMappingItemViewModel? mapping)
    {
        if (!CanEditPortForwarding || mapping is null)
        {
            return;
        }

        if (PortMappings.Remove(mapping))
        {
            OnPropertyChanged(nameof(HasPortMappings));
            OnPropertyChanged(nameof(HasNoPortMappings));
            ConfigurationChanged?.Invoke();
        }
    }

    private bool IsModeSelectable(NetworkIsolationMode mode)
    {
        return mode switch
        {
            NetworkIsolationMode.AirGapped => CanSelectAirGapped,
            NetworkIsolationMode.InternetOnly => CanSelectInternetOnly,
            NetworkIsolationMode.VpnTunnel => CanSelectVpnTunnel,
            NetworkIsolationMode.Transparent => CanSelectTransparent,
            NetworkIsolationMode.StandardNat => CanSelectStandardNat,
            _ => false,
        };
    }

    private void ReconcilePhysicalAdaptersCore(
        IReadOnlyList<string> discovered,
        string? preferredAdapterName)
    {
        List<string?> desired = new(discovered.Count + 2) { null };
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < discovered.Count; i++)
        {
            string candidate = discovered[i]?.Trim() ?? string.Empty;
            if (string.IsNullOrWhiteSpace(candidate) || !seen.Add(candidate))
            {
                continue;
            }

            desired.Add(candidate);
        }

        string? normalizedPreferred = string.IsNullOrWhiteSpace(preferredAdapterName)
            ? null
            : preferredAdapterName.Trim();
        if (normalizedPreferred is not null && seen.Add(normalizedPreferred))
        {
            desired.Add(normalizedPreferred);
        }

        for (int i = HostAdapters.Count - 1; i >= 0; i--)
        {
            if (FindDesiredAdapterIndex(desired, HostAdapters[i].AdapterName) < 0)
            {
                HostAdapters.RemoveAt(i);
            }
        }

        for (int i = 0; i < desired.Count; i++)
        {
            string? wanted = desired[i];
            int existingIdx = FindHostAdapterIndex(HostAdapters, wanted);
            if (existingIdx < 0)
            {
                HostAdapters.Insert(i, new AdapterOptionItem(wanted));
            }
            else if (existingIdx != i && i < HostAdapters.Count)
            {
                HostAdapters.Move(existingIdx, i);
            }
        }

        AdapterOptionItem? match = FindMatchingPhysicalAdapter(normalizedPreferred)
            ?? (HostAdapters.Count > 0 ? HostAdapters[0] : null);
        if (!ReferenceEquals(SelectedPhysicalAdapter, match))
        {
            SelectedPhysicalAdapter = match;
        }
    }

    private void ReconcileVpnAdaptersCore(
        IReadOnlyList<HostVpnAdapterInfo> discovered,
        string? preferredId,
        string? preferredName)
    {
        bool shouldPreserve = SelectedMode == NetworkIsolationMode.VpnTunnel
            || !string.IsNullOrWhiteSpace(_savedVpnAdapterId)
            || !string.IsNullOrWhiteSpace(_savedVpnAdapterName);

        VpnAdapterOptionItem.ReconcileInPlace(
            HostVpnAdapters,
            discovered,
            preserveAdapterId: shouldPreserve ? preferredId : null,
            preserveAdapterName: shouldPreserve ? preferredName : null);

        VpnAdapterOptionItem? match = VpnAdapterOptionItem.FindMatching(HostVpnAdapters, preferredId, preferredName)
            ?? VpnAdapterOptionItem.PickDefaultOption(HostVpnAdapters);
        if (!ReferenceEquals(SelectedVpnAdapter, match))
        {
            SelectedVpnAdapter = match;
        }
    }

    private AdapterOptionItem? FindMatchingPhysicalAdapter(string? adapterName)
    {
        if (string.IsNullOrWhiteSpace(adapterName))
        {
            return HostAdapters.Count > 0 ? HostAdapters[0] : null;
        }

        for (int i = 0; i < HostAdapters.Count; i++)
        {
            if (string.Equals(HostAdapters[i].AdapterName, adapterName, StringComparison.OrdinalIgnoreCase))
            {
                return HostAdapters[i];
            }
        }

        return null;
    }

    private List<NetworkWhitelistRule> BuildWhitelistRuleList()
    {
        List<NetworkWhitelistRule> list = new(WhitelistRules.Count);
        for (int i = 0; i < WhitelistRules.Count; i++)
        {
            list.Add(WhitelistRules[i].Rule);
        }

        return list;
    }

    private List<PortMappingRule> BuildPortMappingList()
    {
        List<PortMappingRule> list = new(PortMappings.Count);
        for (int i = 0; i < PortMappings.Count; i++)
        {
            list.Add(PortMappings[i].Rule);
        }

        return list;
    }

    private void NotifyCollectionCountsChanged()
    {
        OnPropertyChanged(nameof(HasWhitelistRules));
        OnPropertyChanged(nameof(HasNoWhitelistRules));
        OnPropertyChanged(nameof(HasPortMappings));
        OnPropertyChanged(nameof(HasNoPortMappings));
    }

    private void NotifyVpnStatusChanged()
    {
        OnPropertyChanged(nameof(HasHostVpnAdapters));
        OnPropertyChanged(nameof(HasNoHostVpnAdapters));
        OnPropertyChanged(nameof(HasSelectedVpnAdapter));
        OnPropertyChanged(nameof(IsSelectedVpnAdapterUp));
        OnPropertyChanged(nameof(IsSelectedVpnAdapterOffline));
        OnPropertyChanged(nameof(SelectedVpnAdapterStatusText));
    }

    private static int FindDesiredAdapterIndex(List<string?> desired, string? adapterName)
    {
        for (int i = 0; i < desired.Count; i++)
        {
            if (adapterName is null && desired[i] is null)
            {
                return i;
            }

            if (adapterName is not null
                && desired[i] is not null
                && string.Equals(desired[i], adapterName, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static int FindHostAdapterIndex(ObservableCollection<AdapterOptionItem> target, string? adapterName)
    {
        for (int i = 0; i < target.Count; i++)
        {
            if (adapterName is null && target[i].AdapterName is null)
            {
                return i;
            }

            if (adapterName is not null
                && target[i].AdapterName is not null
                && string.Equals(target[i].AdapterName, adapterName, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static void RunOnUiThread(Action action)
    {
        if (Application.Current is null || Dispatcher.UIThread.CheckAccess())
        {
            action();
        }
        else
        {
            Dispatcher.UIThread.Post(action);
        }
    }
}
