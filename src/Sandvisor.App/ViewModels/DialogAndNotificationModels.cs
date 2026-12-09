using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Sandvisor.App.ViewModels;

public sealed class NotificationToastItem
{
    public NotificationToastItem(string title, string body, bool isError = false)
    {
        Id = Guid.NewGuid().ToString("N");
        Title = title;
        Body = body;
        IsError = isError;
    }

    public string Id { get; }

    public string Title { get; }

    public string Body { get; }

    public bool IsError { get; }

    public bool IsInfo => !IsError;
}

public enum ModalDialogKind
{
    Alert = 0,
    Confirm = 1,
    HostInstalledWarning = 2,
    RestartRequired = 3,
    PendingChooseTarget = 4,
}

public sealed partial class ModalDialogViewModel : ObservableObject
{
    private readonly Func<Task>? _onPrimaryAsync;
    private readonly Func<Task>? _onSecondaryAsync;
    private readonly Action? _onCancel;
    private readonly Action _close;

    public ModalDialogViewModel(
        ModalDialogKind kind,
        string title,
        string message,
        string primaryLabel,
        Action close,
        bool isPrimaryDanger = false,
        string? secondaryLabel = null,
        string? cancelLabel = null,
        Func<Task>? onPrimaryAsync = null,
        Func<Task>? onSecondaryAsync = null,
        Action? onCancel = null)
    {
        Kind = kind;
        Title = title;
        Message = message;
        PrimaryLabel = primaryLabel;
        IsPrimaryDanger = isPrimaryDanger;
        SecondaryLabel = secondaryLabel;
        CancelLabel = cancelLabel;
        _onPrimaryAsync = onPrimaryAsync;
        _onSecondaryAsync = onSecondaryAsync;
        _onCancel = onCancel;
        _close = close;
    }

    public ModalDialogKind Kind { get; }

    public string Title { get; }

    public string Message { get; }

    public string PrimaryLabel { get; }

    public bool IsPrimaryDanger { get; }

    public bool IsPrimaryNormal => !IsPrimaryDanger;

    public string? SecondaryLabel { get; }

    public bool HasSecondary => !string.IsNullOrWhiteSpace(SecondaryLabel);

    public string? CancelLabel { get; }

    public bool HasCancel => !string.IsNullOrWhiteSpace(CancelLabel);

    [RelayCommand]
    private async Task ExecutePrimaryAsync()
    {
        _close();
        if (_onPrimaryAsync is not null)
        {
            await _onPrimaryAsync();
        }
    }

    [RelayCommand]
    private async Task ExecuteSecondaryAsync()
    {
        _close();
        if (_onSecondaryAsync is not null)
        {
            await _onSecondaryAsync();
        }
    }

    [RelayCommand]
    private void ExecuteCancel()
    {
        _close();
        _onCancel?.Invoke();
    }
}
