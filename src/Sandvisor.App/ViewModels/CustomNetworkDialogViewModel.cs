using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

public sealed partial class CustomNetworkDialogViewModel : ObservableObject
{
    private readonly Action<NetworkProfileConfig> _onApply;
    private readonly Action _onClose;

    public CustomNetworkDialogViewModel(
        Action<NetworkProfileConfig> onApply,
        Action onClose,
        Func<CancellationToken, Task<IReadOnlyList<string>>>? refreshPhysicalAdaptersAsync = null,
        Func<CancellationToken, Task<IReadOnlyList<HostVpnAdapterInfo>>>? refreshVpnAdaptersAsync = null)
    {
        _onApply = onApply;
        _onClose = onClose;

        NetworkEditor = new NetworkConfigEditorViewModel(
            includeBasicModes: false,
            refreshPhysicalAdaptersAsync: refreshPhysicalAdaptersAsync,
            refreshVpnAdaptersAsync: refreshVpnAdaptersAsync);
    }

    public NetworkConfigEditorViewModel NetworkEditor { get; }

    public void LoadFrom(
        NetworkProfileConfig? existing,
        IReadOnlyList<string> physicalAdapters,
        IReadOnlyList<HostVpnAdapterInfo>? vpnAdapters = null)
    {
        NetworkEditor.LoadFrom(existing, physicalAdapters, vpnAdapters ?? []);
    }

    public void RefreshLocalizedText()
    {
        NetworkEditor.RefreshLocalizedText();
    }

    [RelayCommand]
    private void Cancel()
    {
        _onClose();
    }

    [RelayCommand]
    private void Apply()
    {
        NetworkProfileConfig config = NetworkEditor.BuildNetworkProfileConfig();
        _onClose();
        _onApply(config);
    }
}
