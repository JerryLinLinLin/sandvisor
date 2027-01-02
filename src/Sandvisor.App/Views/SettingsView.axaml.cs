using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Detection;

namespace Sandvisor.App.Views;

public sealed partial class SettingsView : UserControl
{
    private SettingsViewModel? _subscribedViewModel;

    public SettingsView()
    {
        InitializeComponent();
    }

    internal void FocusSearchBox()
    {
        SettingsSearchTextBox.Focus();
        SettingsSearchTextBox.SelectAll();
    }

    internal void ResetScrollPosition()
    {
        SettingsScrollViewer.Offset = Vector.Zero;
    }

    protected override void OnAttachedToVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnAttachedToVisualTree(e);
        SyncViewModelSubscription(DataContext as SettingsViewModel);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        SyncViewModelSubscription(null);
        base.OnDetachedFromVisualTree(e);
    }

    protected override void OnDataContextChanged(EventArgs e)
    {
        base.OnDataContextChanged(e);
        SyncViewModelSubscription(DataContext as SettingsViewModel);
    }

    private void SyncViewModelSubscription(SettingsViewModel? viewModel)
    {
        if (ReferenceEquals(_subscribedViewModel, viewModel))
        {
            return;
        }

        if (_subscribedViewModel is not null)
        {
            _subscribedViewModel.PropertyChanged -= OnViewModelPropertyChanged;
        }

        _subscribedViewModel = viewModel;

        if (_subscribedViewModel is not null)
        {
            _subscribedViewModel.PropertyChanged += OnViewModelPropertyChanged;
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (string.Equals(e.PropertyName, nameof(SettingsViewModel.SearchQuery), StringComparison.Ordinal))
        {
            SettingsScrollViewer.Offset = Vector.Zero;
        }
    }

    private void OnAiModelPickerAddClick(object? sender, RoutedEventArgs e)
    {
        // The scroll bar buttons of the list are Buttons too, and their clicks also bubble up to the ComboBox.
        if (e.Source is not Button source
            || !source.Classes.Contains("AiModelPickerAdd")
            || sender is not ComboBox { Tag: ModelRoleKind role } picker
            || DataContext is not SettingsViewModel viewModel)
        {
            return;
        }

        picker.IsDropDownOpen = false;
        viewModel.AddAiModelCommand.Execute(role);
        e.Handled = true;
    }

    private async void OnBrowseDataRootClick(object? sender, RoutedEventArgs e)
    {
        if (DataContext is not SettingsViewModel vm)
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
                Title = Loc.Instance.SettingsStorageLocationLabel,
                AllowMultiple = false,
            });

        if (folders.Count > 0)
        {
            string? localPath = folders[0].TryGetLocalPath();
            if (!string.IsNullOrWhiteSpace(localPath))
            {
                vm.DataRootPath = localPath;
            }
        }
    }

    private void OnNetworkProxyUrlKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter
            && DataContext is SettingsViewModel vm
            && vm.CanSaveCustomHostProxy)
        {
            vm.SaveCustomHostProxyCommand.Execute(null);
            e.Handled = true;
        }
    }

    private void OnTemplateGuestUsernameKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter
            && DataContext is SettingsViewModel { IsTemplateGuestUsernameDirty: true } vm)
        {
            vm.SaveTemplateGuestUsernameCommand.Execute(null);
            e.Handled = true;
        }
    }
}
