using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class CustomNetworkDialogViewModel : ObservableObject
{
    private readonly Action<NetworkProfileConfig> _onApply;
    private readonly Action _onClose;
    private readonly Func<CancellationToken, Task<IReadOnlyList<HostVpnAdapterInfo>>>? _refreshVpnAdaptersAsync;
    private string? _savedVpnAdapterId;
    private string? _savedVpnAdapterName;

    public CustomNetworkDialogViewModel(
        Action<NetworkProfileConfig> onApply,
        Action onClose,
        Func<CancellationToken, Task<IReadOnlyList<HostVpnAdapterInfo>>>? refreshVpnAdaptersAsync = null)
    {
        _onApply = onApply;
        _onClose = onClose;
        _refreshVpnAdaptersAsync = refreshVpnAdaptersAsync;

        SelectedMode = NetworkIsolationMode.StandardNat;
        WhitelistPrefixText = string.Empty;
        WhitelistPortsText = string.Empty;
    }

    public ObservableCollection<AdapterOptionItem> HostAdapters { get; } = [];

    public ObservableCollection<VpnAdapterOptionItem> HostVpnAdapters { get; } = [];

    public bool HasHostVpnAdapters => HostVpnAdapters.Count > 0;

    public bool HasNoHostVpnAdapters => HostVpnAdapters.Count == 0;

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNatSelected))]
    [NotifyPropertyChangedFor(nameof(IsBridgeSelected))]
    [NotifyPropertyChangedFor(nameof(IsVpnSelected))]
    public partial NetworkIsolationMode SelectedMode { get; set; }

    public bool IsNatSelected => SelectedMode == NetworkIsolationMode.StandardNat;

    public bool IsBridgeSelected => SelectedMode == NetworkIsolationMode.Transparent;

    public bool IsVpnSelected => SelectedMode == NetworkIsolationMode.VpnTunnel;

    [ObservableProperty]
    public partial AdapterOptionItem? SelectedAdapter { get; set; }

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
    public partial string WhitelistPrefixText { get; set; }

    [ObservableProperty]
    public partial string WhitelistPortsText { get; set; }

    public void LoadFrom(
        NetworkProfileConfig? existing,
        IReadOnlyList<string> physicalAdapters,
        IReadOnlyList<HostVpnAdapterInfo>? vpnAdapters = null)
    {
        SelectedMode = existing?.Mode switch
        {
            NetworkIsolationMode.Transparent => NetworkIsolationMode.Transparent,
            NetworkIsolationMode.VpnTunnel => NetworkIsolationMode.VpnTunnel,
            _ => NetworkIsolationMode.StandardNat,
        };

        HostAdapters.Clear();
        HostAdapters.Add(new AdapterOptionItem(null));
        for (int i = 0; i < physicalAdapters.Count; i++)
        {
            if (!string.IsNullOrWhiteSpace(physicalAdapters[i]))
            {
                HostAdapters.Add(new AdapterOptionItem(physicalAdapters[i]));
            }
        }

        string? preferredAdapter = existing?.ExternalAdapterName;
        SelectedAdapter = FindAdapter(preferredAdapter) ?? HostAdapters[0];

        _savedVpnAdapterId = existing?.VpnAdapterId;
        _savedVpnAdapterName = existing?.VpnAdapterName;
        ApplyVpnAdapters(vpnAdapters ?? [], _savedVpnAdapterId, _savedVpnAdapterName);

        if (existing?.WhitelistRules is { Count: > 0 } rules)
        {
            WhitelistPrefixText = rules[0].RemoteAddressPrefix;
            WhitelistPortsText = rules[0].RemotePorts;
        }
        else
        {
            WhitelistPrefixText = string.Empty;
            WhitelistPortsText = string.Empty;
        }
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

        OnPropertyChanged(nameof(SelectedVpnAdapterStatusText));
    }

    [RelayCommand]
    private void SelectNat()
    {
        SelectedMode = NetworkIsolationMode.StandardNat;
    }

    [RelayCommand]
    private void SelectBridge()
    {
        SelectedMode = NetworkIsolationMode.Transparent;
    }

    [RelayCommand]
    private void SelectVpn()
    {
        SelectedMode = NetworkIsolationMode.VpnTunnel;
        if (HostVpnAdapters.Count == 0 && _refreshVpnAdaptersAsync is not null)
        {
            _ = RefreshVpnAdaptersAsync();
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
            string? preferredId = SelectedVpnAdapter?.Id ?? _savedVpnAdapterId;
            string? preferredName = SelectedVpnAdapter?.Name ?? _savedVpnAdapterName;
            ApplyVpnAdapters(adapters, preferredId, preferredName);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("Network", "Failed to refresh host VPN adapters in custom network dialog.", ex);
        }
    }

    [RelayCommand]
    private void Cancel()
    {
        _onClose();
    }

    [RelayCommand]
    private void Apply()
    {
        List<NetworkWhitelistRule> rules = [];
        if (SelectedMode == NetworkIsolationMode.StandardNat
            && !string.IsNullOrWhiteSpace(WhitelistPrefixText))
        {
            string prefix = WhitelistPrefixText.Trim();
            string ports = string.IsNullOrWhiteSpace(WhitelistPortsText)
                ? "*"
                : WhitelistPortsText.Trim();
            rules.Add(new NetworkWhitelistRule(
                Id: Guid.NewGuid().ToString("N")[..8],
                Description: Loc.Instance.HomeCustomNetDefaultRuleDesc,
                RemoteAddressPrefix: prefix,
                Protocol: "ANY",
                RemotePorts: ports));
        }

        string? adapterName = SelectedMode == NetworkIsolationMode.Transparent
            && !string.IsNullOrWhiteSpace(SelectedAdapter?.AdapterName)
            ? SelectedAdapter.AdapterName
            : null;

        string? vpnAdapterId = SelectedMode == NetworkIsolationMode.VpnTunnel
            ? SelectedVpnAdapter?.Id
            : null;
        string? vpnAdapterName = SelectedMode == NetworkIsolationMode.VpnTunnel
            ? SelectedVpnAdapter?.Name
            : null;

        var config = new NetworkProfileConfig(
            Mode: SelectedMode,
            ExternalAdapterName: adapterName,
            WhitelistRules: rules,
            VpnAdapterId: vpnAdapterId,
            VpnAdapterName: vpnAdapterName);

        _onClose();
        _onApply(config);
    }

    private void ApplyVpnAdapters(
        IReadOnlyList<HostVpnAdapterInfo> adapters,
        string? preferredId,
        string? preferredName)
    {
        VpnAdapterOptionItem.ReconcileInPlace(
            HostVpnAdapters,
            adapters,
            preserveAdapterId: _savedVpnAdapterId,
            preserveAdapterName: _savedVpnAdapterName);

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

    private AdapterOptionItem? FindAdapter(string? name)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            return null;
        }

        for (int i = 0; i < HostAdapters.Count; i++)
        {
            if (string.Equals(HostAdapters[i].AdapterName, name, StringComparison.OrdinalIgnoreCase))
            {
                return HostAdapters[i];
            }
        }

        return null;
    }
}
