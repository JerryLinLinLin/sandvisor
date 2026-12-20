using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class SandboxesView : UserControl
{
    public SandboxesView()
    {
        InitializeComponent();
    }

    private void OnSandboxListResizeStarted(object? sender, VectorEventArgs e)
    {
        SandboxListRail.Classes.Add("Resizing");
        e.Handled = true;
    }

    private void OnSandboxListResizeDelta(object? sender, VectorEventArgs e)
    {
        if (DataContext is SandboxesViewModel vm)
        {
            vm.ResizeSandboxList(e.Vector.X);
            e.Handled = true;
        }
    }

    private void OnSandboxListResizeCompleted(object? sender, VectorEventArgs e)
    {
        SandboxListRail.Classes.Remove("Resizing");
        e.Handled = true;
    }

    private void OnSandboxListResizeCaptureLost(object? sender, PointerCaptureLostEventArgs e)
    {
        SandboxListRail.Classes.Remove("Resizing");
    }

    private void OnSandboxListResizeDoubleTapped(object? sender, TappedEventArgs e)
    {
        SandboxListRail.Classes.Remove("Resizing");
        if (DataContext is SandboxesViewModel vm)
        {
            vm.ResetSandboxListWidth();
            e.Handled = true;
        }
    }

    private async void OnBrowseShareFolderClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not SandboxesViewModel vm)
        {
            return;
        }

        TopLevel? topLevel = TopLevel.GetTopLevel(this);
        if (topLevel?.StorageProvider is null)
        {
            return;
        }

        IReadOnlyList<IStorageFolder> folders = await topLevel.StorageProvider.OpenFolderPickerAsync(
            new FolderPickerOpenOptions
            {
                Title = Loc.Instance.SandboxesBrowseFolderTooltip,
                AllowMultiple = false,
            });

        if (folders.Count > 0)
        {
            string? localPath = folders[0].TryGetLocalPath();
            if (!string.IsNullOrWhiteSpace(localPath))
            {
                vm.NewShareIsFile = false;
                vm.NewShareHostPath = localPath;
            }
        }
    }

    private async void OnBrowseShareFileClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not SandboxesViewModel vm)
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
                Title = Loc.Instance.SandboxesBrowseFileTooltip,
                AllowMultiple = false,
            });

        if (files.Count > 0)
        {
            string? localPath = files[0].TryGetLocalPath();
            if (!string.IsNullOrWhiteSpace(localPath))
            {
                vm.NewShareIsFile = true;
                if (!vm.NewShareUseSingleCopy)
                {
                    vm.NewShareReadOnly = true;
                }

                vm.NewShareHostPath = localPath;
            }
        }
    }
}
