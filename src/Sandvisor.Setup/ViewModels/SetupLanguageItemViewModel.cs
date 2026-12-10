using CommunityToolkit.Mvvm.ComponentModel;

namespace Sandvisor.Setup.ViewModels;

public sealed partial class SetupLanguageItemViewModel : ObservableObject
{
    public SetupLanguageItemViewModel(string code, string displayName, bool isSelected)
    {
        Code = code;
        DisplayName = displayName;
        IsSelected = isSelected;
    }

    public string Code { get; }

    public string DisplayName { get; }

    [ObservableProperty]
    public partial bool IsSelected { get; set; }
}
