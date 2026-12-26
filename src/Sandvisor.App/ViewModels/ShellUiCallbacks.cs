namespace Sandvisor.App.ViewModels;

/// <summary>
/// Concrete shell UI callback bundle passed from <see cref="MainViewModel"/> to child ViewModels
/// so sub-VM constructors avoid repeating toast and modal dialog delegates.
/// </summary>
public sealed record ShellUiCallbacks(
    Action<string, string, ToastSeverity> ShowToast,
    Action<string> ShowErrorDialog,
    Action<ModalDialogViewModel> ShowDialog,
    Action CloseDialog)
{
    public void ShowInfoToast(string title, string body) => ShowToast(title, body, ToastSeverity.Info);

    public void ShowToastWithErrorFlag(string title, string body, bool isError) =>
        ShowToast(title, body, isError ? ToastSeverity.Error : ToastSeverity.Info);
}
