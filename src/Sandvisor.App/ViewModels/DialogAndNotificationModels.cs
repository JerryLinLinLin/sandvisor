using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace Sandvisor.App.ViewModels;

public enum ToastSeverity
{
    Info = 0,
    Warning = 1,
    Error = 2,
}

public sealed class NotificationToastItem
{
    public NotificationToastItem(string title, string body, bool isError = false)
        : this(title, body, isError ? ToastSeverity.Error : ToastSeverity.Info)
    {
    }

    public NotificationToastItem(string title, string body, ToastSeverity severity)
    {
        Id = Guid.NewGuid().ToString("N");
        Title = title;
        Body = body;
        Severity = severity;
    }

    public string Id { get; }

    public string Title { get; }

    public string Body { get; }

    public ToastSeverity Severity { get; }

    public bool IsError => Severity == ToastSeverity.Error;

    public bool IsWarning => Severity == ToastSeverity.Warning;

    public bool IsInfo => Severity == ToastSeverity.Info;
}

public enum ModalDialogKind
{
    Alert = 0,
    Confirm = 1,
    HostInstalledWarning = 2,
    RestartRequired = 3,
    PendingChooseTarget = 4,
}

public sealed record DialogStep(int Number, string Text);

public sealed partial class ModalDialogViewModel : ObservableObject
{
    private readonly Func<Task>? _onPrimaryAsync;
    private readonly Func<bool, Task>? _onPrimaryWithCheckboxAsync;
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
        Action? onCancel = null,
        string? checkboxLabel = null,
        bool initialCheckboxChecked = false,
        Func<bool, Task>? onPrimaryWithCheckboxAsync = null,
        IReadOnlyList<string>? steps = null)
    {
        Kind = kind;
        Title = title;
        Message = message;
        PrimaryLabel = primaryLabel;
        IsPrimaryDanger = isPrimaryDanger;
        SecondaryLabel = secondaryLabel;
        CancelLabel = cancelLabel;
        CheckboxLabel = checkboxLabel;
        IsCheckboxChecked = initialCheckboxChecked;
        Steps = [.. (steps ?? []).Select(static (text, index) => new DialogStep(index + 1, text))];
        _onPrimaryAsync = onPrimaryAsync;
        _onPrimaryWithCheckboxAsync = onPrimaryWithCheckboxAsync;
        _onSecondaryAsync = onSecondaryAsync;
        _onCancel = onCancel;
        _close = close;
    }

    public ModalDialogKind Kind { get; }

    public string Title { get; }

    public string Message { get; }

    public bool HasMessage => !string.IsNullOrWhiteSpace(Message);

    public IReadOnlyList<DialogStep> Steps { get; }

    public bool HasSteps => Steps.Count > 0;

    public string PrimaryLabel { get; }

    public bool IsPrimaryDanger { get; }

    public bool IsPrimaryNormal => !IsPrimaryDanger;

    public string? SecondaryLabel { get; }

    public bool HasSecondary => !string.IsNullOrWhiteSpace(SecondaryLabel);

    public string? CancelLabel { get; }

    public bool HasCancel => !string.IsNullOrWhiteSpace(CancelLabel);

    public string? CheckboxLabel { get; }

    public bool HasCheckbox => !string.IsNullOrWhiteSpace(CheckboxLabel);

    [ObservableProperty]
    public partial bool IsCheckboxChecked { get; set; }

    [RelayCommand]
    private async Task ExecutePrimaryAsync()
    {
        bool checkboxChecked = IsCheckboxChecked;
        _close();
        if (_onPrimaryWithCheckboxAsync is not null)
        {
            await _onPrimaryWithCheckboxAsync(checkboxChecked);
        }
        else if (_onPrimaryAsync is not null)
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
