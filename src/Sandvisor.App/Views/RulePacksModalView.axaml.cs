using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Sandvisor.App.Localization;
using Sandvisor.App.Services;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class RulePacksModalView : UserControl
{
    public RulePacksModalView()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        Dispatcher.UIThread.Post(
            () => RulePacksModalCard.Focus(NavigationMethod.Pointer),
            DispatcherPriority.Loaded);
    }

    private async void OnImportCustomRulePackClick(object? sender, RoutedEventArgs e)
    {
        try
        {
            if (DataContext is not RulePacksModalViewModel vm || !vm.CanImportCustomPack)
            {
                return;
            }

            TopLevel? topLevel = TopLevel.GetTopLevel(this);
            if (topLevel?.StorageProvider is null)
            {
                return;
            }

            IReadOnlyList<IStorageFile> files = await topLevel.StorageProvider.OpenFilePickerAsync(
                new FilePickerOpenOptions
                {
                    Title = Loc.Instance.RulePacksImportFilePickerTitle,
                    AllowMultiple = false,
                    FileTypeFilter =
                    [
                        new FilePickerFileType(Loc.Instance.RulePacksImportJsonFileType)
                        {
                            Patterns = ["*.json"],
                        },
                        FilePickerFileTypes.All,
                    ],
                });

            if (files.Count > 0)
            {
                string? localPath = files[0].TryGetLocalPath();
                if (!string.IsNullOrWhiteSpace(localPath))
                {
                    await vm.ImportCustomRulePackFromFileAsync(localPath);
                }
            }
        }
        catch (OperationCanceledException)
        {
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            AppDiagnostics.Warning("RulePacks", $"Failed to import custom rule pack from file picker: {ex.Message}");
        }
    }
}
