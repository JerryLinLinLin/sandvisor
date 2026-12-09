using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class OnboardingView : UserControl
{
    public OnboardingView()
    {
        InitializeComponent();

        IsoDropBox.AddHandler(DragDrop.DragEnterEvent, OnIsoDragOver);
        IsoDropBox.AddHandler(DragDrop.DragOverEvent, OnIsoDragOver);
        IsoDropBox.AddHandler(DragDrop.DragLeaveEvent, OnIsoDragLeave);
        IsoDropBox.AddHandler(DragDrop.DropEvent, OnIsoDrop);
    }

    private async void OnIsoDropBoxPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (FindAncestorButton(e.Source as Control) is not null)
        {
            return;
        }

        await BrowseIsoCoreAsync();
    }

    private async void OnBrowseIsoClick(object? sender, RoutedEventArgs e)
    {
        e.Handled = true;
        await BrowseIsoCoreAsync();
    }

    private async Task BrowseIsoCoreAsync()
    {
        if (DataContext is not OnboardingViewModel vm || vm.IsInspecting)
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
                Title = Loc.Instance.BaseImagesSelectIso,
                AllowMultiple = false,
                FileTypeFilter =
                [
                    new FilePickerFileType(Loc.Instance.LibraryIsoFileTypeFilter)
                    {
                        Patterns = ["*.iso"],
                    },
                    FilePickerFileTypes.All,
                ],
            });

        if (files.Count > 0)
        {
            string? localPath = files[0].TryGetLocalPath();
            if (!string.IsNullOrWhiteSpace(localPath))
            {
                await vm.InspectIsoAsync(localPath);
            }
        }
    }

    private void OnIsoDragOver(object? sender, DragEventArgs e)
    {
        if (HasSupportedDropPayload(e.DataTransfer))
        {
            e.DragEffects = DragDropEffects.Copy;
            IsoDropBox.Classes.Set("DragOver", true);
        }
        else
        {
            e.DragEffects = DragDropEffects.None;
        }

        e.Handled = true;
    }

    private void OnIsoDragLeave(object? sender, DragEventArgs e)
    {
        IsoDropBox.Classes.Set("DragOver", false);
    }

    private async void OnIsoDrop(object? sender, DragEventArgs e)
    {
        IsoDropBox.Classes.Set("DragOver", false);
        e.Handled = true;

        if (DataContext is not OnboardingViewModel vm)
        {
            return;
        }

        string? droppedPath = ExtractFirstLocalPath(e.DataTransfer);
        if (!string.IsNullOrWhiteSpace(droppedPath))
        {
            await vm.InspectIsoAsync(droppedPath);
        }
    }

    private void OnEditionRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Border { DataContext: IsoEditionItemViewModel edition }
            && DataContext is OnboardingViewModel vm
            && edition.IsSupportedForRail)
        {
            vm.SelectEditionCommand.Execute(edition);
        }
    }

    private void OnTopBarPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (FindAncestorButton(e.Source as Control) is not null)
        {
            return;
        }

        if (TopLevel.GetTopLevel(this) is Window window)
        {
            window.BeginMoveDrag(e);
        }
    }

    private void OnTopBarDoubleTapped(object? sender, TappedEventArgs e)
    {
        if (FindAncestorButton(e.Source as Control) is not null)
        {
            return;
        }

        ToggleWindowMaximize();
    }

    private void OnMinimizeClick(object? sender, RoutedEventArgs e)
    {
        if (TopLevel.GetTopLevel(this) is Window window)
        {
            window.WindowState = WindowState.Minimized;
        }
    }

    private void OnMaximizeClick(object? sender, RoutedEventArgs e)
    {
        ToggleWindowMaximize();
    }

    private void OnCloseClick(object? sender, RoutedEventArgs e)
    {
        if (TopLevel.GetTopLevel(this) is Window window)
        {
            window.Close();
        }
    }

    private void ToggleWindowMaximize()
    {
        if (TopLevel.GetTopLevel(this) is Window window)
        {
            window.WindowState = window.WindowState == WindowState.Maximized
                ? WindowState.Normal
                : WindowState.Maximized;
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

    private static string? ExtractFirstLocalPath(IDataTransfer dataTransfer)
    {
        IStorageItem[]? files = dataTransfer.TryGetFiles();
        if (files is not null)
        {
            for (int i = 0; i < files.Length; i++)
            {
                string? localPath = files[i].TryGetLocalPath();
                if (!string.IsNullOrWhiteSpace(localPath))
                {
                    return localPath;
                }
            }
        }

        string? text = dataTransfer.TryGetText();
        if (!string.IsNullOrWhiteSpace(text))
        {
            string firstLine = text
                .Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries)[0]
                .Trim()
                .Trim('"');

            if (!string.IsNullOrWhiteSpace(firstLine))
            {
                return firstLine;
            }
        }

        return null;
    }
}
