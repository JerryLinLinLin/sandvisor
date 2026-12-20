using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Input.Platform;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class HomeView : UserControl
{
    private MainViewModel? _subscribedViewModel;

    public HomeView()
    {
        InitializeComponent();

        HeroDropZone.AddHandler(DragDrop.DragEnterEvent, OnHeroDragOver);
        HeroDropZone.AddHandler(DragDrop.DragOverEvent, OnHeroDragOver);
        HeroDropZone.AddHandler(DragDrop.DragLeaveEvent, OnHeroDragLeave);
        HeroDropZone.AddHandler(DragDrop.DropEvent, OnHeroDrop);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);

        if (_subscribedViewModel is not null)
        {
            _subscribedViewModel.RequestBrowseInstallerFile -= OnRequestBrowseInstallerFile;
            _subscribedViewModel = null;
        }

        if (DataContext is MainViewModel vm)
        {
            _subscribedViewModel = vm;
            _subscribedViewModel.RequestBrowseInstallerFile += OnRequestBrowseInstallerFile;
        }
    }

    public async Task HandlePasteFromClipboardAsync()
    {
        if (DataContext is not MainViewModel vm
            || vm.IsHomeLaunching
            || vm.ShowHomeOutdatedComposerOverlay)
        {
            return;
        }

        TopLevel? topLevel = TopLevel.GetTopLevel(this);
        if (topLevel?.Clipboard is null)
        {
            return;
        }

        List<string> filePaths = [];
        IStorageItem[]? clipboardFiles = await topLevel.Clipboard.TryGetFilesAsync();
        if (clipboardFiles is not null)
        {
            for (int i = 0; i < clipboardFiles.Length; i++)
            {
                string? localPath = clipboardFiles[i].TryGetLocalPath();
                if (!string.IsNullOrWhiteSpace(localPath))
                {
                    filePaths.Add(localPath);
                }
            }
        }

        string? clipboardText = filePaths.Count == 0
            ? await topLevel.Clipboard.TryGetTextAsync()
            : null;

        await vm.PastePathFromClipboardAsync(clipboardText, filePaths);
    }

    private void OnRequestBrowseInstallerFile()
    {
        _ = BrowseFileCoreAsync(installersOnly: true, targetSandboxId: null);
    }

    private async void OnHeroDropZonePointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (FindAncestorButton(e.Source as Control) is not null)
        {
            return;
        }

        await BrowseFileCoreAsync(installersOnly: false, targetSandboxId: null);
    }

    private async void OnBrowseFileClick(object? sender, RoutedEventArgs e)
    {
        e.Handled = true;
        await BrowseFileCoreAsync(installersOnly: false, targetSandboxId: null);
    }

    private async void OnOpenFileInSandboxClick(object? sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (sender is Button { Tag: HomeSandboxRowViewModel row }
            && DataContext is MainViewModel vm
            && vm.IsHostEnvironmentReady
            && !row.IsBusy
            && !row.IsOutdated
            && !row.IsAgentUnresponsive
            && !row.IsHostEnvironmentBlocked)
        {
            await BrowseFileCoreAsync(installersOnly: false, targetSandboxId: row.SandboxId);
        }
    }

    private async Task BrowseFileCoreAsync(bool installersOnly, string? targetSandboxId)
    {
        if (DataContext is not MainViewModel vm
            || vm.IsHomeLaunching
            || (string.IsNullOrWhiteSpace(targetSandboxId) && vm.ShowHomeOutdatedComposerOverlay))
        {
            return;
        }

        TopLevel? topLevel = TopLevel.GetTopLevel(this);
        if (topLevel?.StorageProvider is null)
        {
            return;
        }

        IReadOnlyList<FilePickerFileType>? filters = installersOnly
            ? [
                new FilePickerFileType(Loc.Instance.PathActionInstaller)
                {
                    Patterns = ["*.exe", "*.msi", "*.msix", "*.msixbundle"],
                },
                FilePickerFileTypes.All,
            ]
            : null;

        IReadOnlyList<IStorageFile> files = await topLevel.StorageProvider.OpenFilePickerAsync(
            new FilePickerOpenOptions
            {
                Title = Loc.Instance.HomeBrowseFileTooltip,
                AllowMultiple = !installersOnly,
                FileTypeFilter = filters,
            });

        if (files.Count > 0)
        {
            List<string> localPaths = new(files.Count);
            for (int i = 0; i < files.Count; i++)
            {
                string? localPath = files[i].TryGetLocalPath();
                if (!string.IsNullOrWhiteSpace(localPath))
                {
                    localPaths.Add(localPath);
                }
            }

            if (localPaths.Count > 0)
            {
                await vm.HandleDroppedPathsAsync(localPaths, targetSandboxId);
            }
        }
    }

    private async void OnBrowseFolderClick(object? sender, RoutedEventArgs e)
    {
        e.Handled = true;
        if (DataContext is not MainViewModel vm
            || vm.IsHomeLaunching
            || vm.ShowHomeOutdatedComposerOverlay)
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
                Title = Loc.Instance.HomeBrowseFolderTooltip,
                AllowMultiple = true,
            });

        if (folders.Count > 0)
        {
            List<string> localPaths = new(folders.Count);
            for (int i = 0; i < folders.Count; i++)
            {
                string? localPath = folders[i].TryGetLocalPath();
                if (!string.IsNullOrWhiteSpace(localPath))
                {
                    localPaths.Add(localPath);
                }
            }

            if (localPaths.Count > 0)
            {
                await vm.HandleDroppedPathsAsync(localPaths);
            }
        }
    }

    private async void OnPastePathClick(object? sender, RoutedEventArgs e)
    {
        e.Handled = true;
        await HandlePasteFromClipboardAsync();
    }

    private void OnHeroDragOver(object? sender, DragEventArgs e)
    {
        if (DataContext is MainViewModel vm
            && !vm.IsHomeLaunching
            && !vm.ShowHomeOutdatedComposerOverlay
            && HasSupportedDropPayload(e.DataTransfer))
        {
            e.DragEffects = DragDropEffects.Copy;
            HeroDropZone.Classes.Set("DragOver", true);
        }
        else
        {
            HeroDropZone.Classes.Set("DragOver", false);
            e.DragEffects = DragDropEffects.None;
        }

        e.Handled = true;
    }

    private void OnHeroDragLeave(object? sender, DragEventArgs e)
    {
        HeroDropZone.Classes.Set("DragOver", false);
    }

    private async void OnHeroDrop(object? sender, DragEventArgs e)
    {
        HeroDropZone.Classes.Set("DragOver", false);
        e.Handled = true;

        if (DataContext is not MainViewModel vm
            || vm.IsHomeLaunching
            || vm.ShowHomeOutdatedComposerOverlay)
        {
            return;
        }

        List<string> droppedPaths = ExtractLocalPaths(e.DataTransfer);
        if (droppedPaths.Count > 0)
        {
            (TopLevel.GetTopLevel(this) as Window)?.Activate();
            await vm.HandleDroppedPathsAsync(droppedPaths);
        }
    }

    private void OnSandboxRowAttached(object? sender, VisualTreeAttachmentEventArgs e)
    {
        if (sender is Border row)
        {
            row.AddHandler(DragDrop.DragEnterEvent, OnSandboxRowDragOver);
            row.AddHandler(DragDrop.DragOverEvent, OnSandboxRowDragOver);
            row.AddHandler(DragDrop.DragLeaveEvent, OnSandboxRowDragLeave);
            row.AddHandler(DragDrop.DropEvent, OnSandboxRowDrop);
        }
    }

    private void OnSandboxRowDetached(object? sender, VisualTreeAttachmentEventArgs e)
    {
        if (sender is Border row)
        {
            row.RemoveHandler(DragDrop.DragEnterEvent, OnSandboxRowDragOver);
            row.RemoveHandler(DragDrop.DragOverEvent, OnSandboxRowDragOver);
            row.RemoveHandler(DragDrop.DragLeaveEvent, OnSandboxRowDragLeave);
            row.RemoveHandler(DragDrop.DropEvent, OnSandboxRowDrop);
        }
    }

    private void OnSandboxRowDragOver(object? sender, DragEventArgs e)
    {
        if (sender is Border { DataContext: HomeSandboxRowViewModel rowVm }
            && DataContext is MainViewModel vm
            && vm.IsHostEnvironmentReady
            && !rowVm.IsBusy
            && !rowVm.IsOutdated
            && !rowVm.IsAgentUnresponsive
            && !rowVm.IsHostEnvironmentBlocked
            && !vm.IsHomeLaunching
            && HasSupportedDropPayload(e.DataTransfer))
        {
            e.DragEffects = DragDropEffects.Copy;
            rowVm.IsDragOver = true;
        }
        else
        {
            if (sender is Border { DataContext: HomeSandboxRowViewModel blockedRow })
            {
                blockedRow.IsDragOver = false;
            }

            e.DragEffects = DragDropEffects.None;
        }

        e.Handled = true;
    }

    private void OnSandboxRowDragLeave(object? sender, DragEventArgs e)
    {
        if (sender is Border { DataContext: HomeSandboxRowViewModel rowVm })
        {
            rowVm.IsDragOver = false;
        }
    }

    private async void OnSandboxRowDrop(object? sender, DragEventArgs e)
    {
        e.Handled = true;
        if (sender is not Border { DataContext: HomeSandboxRowViewModel rowVm })
        {
            return;
        }

        rowVm.IsDragOver = false;

        if (DataContext is not MainViewModel vm
            || !vm.IsHostEnvironmentReady
            || rowVm.IsBusy
            || rowVm.IsOutdated
            || rowVm.IsAgentUnresponsive
            || rowVm.IsHostEnvironmentBlocked
            || vm.IsHomeLaunching)
        {
            return;
        }

        List<string> droppedPaths = ExtractLocalPaths(e.DataTransfer);
        if (droppedPaths.Count > 0)
        {
            (TopLevel.GetTopLevel(this) as Window)?.Activate();
            await vm.HandleDroppedPathsAsync(droppedPaths, rowVm.SandboxId);
        }
    }

    private void OnSandboxRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (FindAncestorButton(e.Source as Control) is not null)
        {
            return;
        }

        if (sender is Border { DataContext: HomeSandboxRowViewModel rowVm } && DataContext is MainViewModel vm)
        {
            vm.OpenSandboxRowInDetailCommand.Execute(rowVm);
        }
    }

    private static Button? FindAncestorButton(Control? control)
    {
        Control? current = control;
        while (current is not null)
        {
            if (current is Button button)
            {
                return button;
            }

            current = current.Parent as Control;
        }

        return null;
    }

    private static bool HasSupportedDropPayload(IDataTransfer dataTransfer)
    {
        return dataTransfer.Contains(DataFormat.File) || dataTransfer.Contains(DataFormat.Text);
    }

    private static List<string> ExtractLocalPaths(IDataTransfer dataTransfer)
    {
        List<string> results = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);

        IStorageItem[]? files = dataTransfer.TryGetFiles();
        if (files is not null)
        {
            for (int i = 0; i < files.Length; i++)
            {
                string? localPath = files[i].TryGetLocalPath();
                if (!string.IsNullOrWhiteSpace(localPath) && seen.Add(localPath))
                {
                    results.Add(localPath);
                }
            }
        }

        if (results.Count > 0)
        {
            return results;
        }

        string? text = dataTransfer.TryGetText();
        if (!string.IsNullOrWhiteSpace(text))
        {
            string[] lines = text.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries);
            for (int i = 0; i < lines.Length; i++)
            {
                string candidate = lines[i].Trim().Trim('"');
                if (!string.IsNullOrWhiteSpace(candidate) && seen.Add(candidate))
                {
                    results.Add(candidate);
                }
            }
        }

        return results;
    }
}
