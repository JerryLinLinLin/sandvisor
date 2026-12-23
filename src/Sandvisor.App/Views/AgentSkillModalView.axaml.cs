using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class AgentSkillModalView : UserControl
{
    public AgentSkillModalView()
    {
        InitializeComponent();
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        // Move focus off background controls (such as the "Install to…" trigger button) without showing a keyboard focus ring.
        Dispatcher.UIThread.Post(
            () => AgentSkillModalCard.Focus(NavigationMethod.Pointer),
            DispatcherPriority.Loaded);
    }

    private void OnHarnessRowPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (e.Handled || !e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        if (sender is Border { DataContext: AgentSkillHarnessItemViewModel item } rowBorder
            && DataContext is AgentSkillModalViewModel vm)
        {
            if (item.CanToggle)
            {
                rowBorder.Focus(NavigationMethod.Pointer);
            }

            vm.ToggleHarnessCommand.Execute(item);
            e.Handled = true;
        }
    }

    private void OnHarnessRowKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Handled || (e.Key != Key.Space && e.Key != Key.Enter))
        {
            return;
        }

        if (sender is Border { DataContext: AgentSkillHarnessItemViewModel item }
            && DataContext is AgentSkillModalViewModel vm)
        {
            vm.ToggleHarnessCommand.Execute(item);
            e.Handled = true;
        }
    }

    private void OnInfoTipPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        // Prevent clicking an InfoTip icon from toggling the parent harness row.
        e.Handled = true;
    }

    private async void OnBrowseProjectFolderClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not AgentSkillModalViewModel vm || !vm.CanInteract)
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
                Title = Loc.Instance.AgentSkillBrowseFolderTitle,
                AllowMultiple = false,
            });

        if (folders.Count > 0)
        {
            string? localPath = folders[0].TryGetLocalPath();
            if (!string.IsNullOrWhiteSpace(localPath))
            {
                await vm.SetProjectDirectoryAsync(localPath);
            }
        }
    }
}
