using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class CustomNetworkDialogViewModel : ObservableObject
{
    private readonly Action<NetworkProfileConfig> _onApply;
    private readonly Action _onClose;

    public CustomNetworkDialogViewModel(
        Action<NetworkProfileConfig> onApply,
        Action onClose)
    {
        _onApply = onApply;
        _onClose = onClose;

        SelectedMode = NetworkIsolationMode.StandardNat;
        WhitelistPrefixText = string.Empty;
        WhitelistPortsText = string.Empty;
    }

    public ObservableCollection<AdapterOptionItem> HostAdapters { get; } = [];

    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(IsNatSelected))]
    [NotifyPropertyChangedFor(nameof(IsBridgeSelected))]
    public partial NetworkIsolationMode SelectedMode { get; set; }

    public bool IsNatSelected => SelectedMode == NetworkIsolationMode.StandardNat;

    public bool IsBridgeSelected => SelectedMode == NetworkIsolationMode.Transparent;

    [ObservableProperty]
    public partial AdapterOptionItem? SelectedAdapter { get; set; }

    [ObservableProperty]
    public partial string WhitelistPrefixText { get; set; }

    [ObservableProperty]
    public partial string WhitelistPortsText { get; set; }

    public void LoadFrom(NetworkProfileConfig? existing, IReadOnlyList<string> physicalAdapters)
    {
        SelectedMode = existing?.Mode == NetworkIsolationMode.Transparent
            ? NetworkIsolationMode.Transparent
            : NetworkIsolationMode.StandardNat;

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

        var config = new NetworkProfileConfig(
            Mode: SelectedMode,
            ExternalAdapterName: adapterName,
            WhitelistRules: rules);

        _onClose();
        _onApply(config);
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
