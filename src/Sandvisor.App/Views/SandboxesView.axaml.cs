using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class SandboxesView : UserControl
{
    private const double NarrowHeaderActionsCollapseThreshold = 420.0;

    private readonly EntranceTransitionRunner _tabTransitionRunner = new();
    private SandboxesViewModel? _wiredViewModel;

    public SandboxesView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        SelectedSandboxHeaderTitle.PropertyChanged += OnHeaderTitlePropertyChanged;
        SelectedSandboxHeaderGrid.SizeChanged += OnHeaderGridSizeChanged;
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _tabTransitionRunner.Cancel();
        UnwireViewModel();
        base.OnDetachedFromVisualTree(e);
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        UnwireViewModel();

        if (DataContext is SandboxesViewModel vm)
        {
            _wiredViewModel = vm;
            vm.PropertyChanged += OnViewModelPropertyChanged;
        }
    }

    private void UnwireViewModel()
    {
        if (_wiredViewModel is not null)
        {
            _wiredViewModel.PropertyChanged -= OnViewModelPropertyChanged;
            _wiredViewModel = null;
        }
    }

    private void OnViewModelPropertyChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (_wiredViewModel is not SandboxesViewModel vm)
        {
            return;
        }

        if (e.PropertyName == nameof(SandboxesViewModel.SelectedDetailTab) && IsEffectivelyVisible)
        {
            Control activePanel = vm.SelectedDetailTab switch
            {
                SandboxDetailTab.Status => TabStatusPanel,
                SandboxDetailTab.General => TabGeneralPanel,
                SandboxDetailTab.Network => TabNetworkPanel,
                SandboxDetailTab.FoldersAndDevices => TabFoldersPanel,
                SandboxDetailTab.Compute => TabComputePanel,
                SandboxDetailTab.Snapshots => TabSnapshotsPanel,
                _ => TabStatusPanel,
            };

            _tabTransitionRunner.Run(activePanel, EntranceTransitionKind.PrimaryTabReveal);
        }
    }

    private void OnHeaderTitlePropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs e)
    {
        if (e.Property == InlineEditableTitle.IsEditingProperty)
        {
            UpdateHeaderEditingLayout();
        }
    }

    private void OnHeaderGridSizeChanged(object? sender, SizeChangedEventArgs e)
    {
        if (SelectedSandboxHeaderTitle.IsEditing)
        {
            UpdateHeaderEditingLayout();
        }
    }

    private void UpdateHeaderEditingLayout()
    {
        bool isEditing = SelectedSandboxHeaderTitle.IsEditing;
        SelectedSandboxHeaderStatusPanel.IsVisible = !isEditing;

        double headerWidth = SelectedSandboxHeaderGrid.Bounds.Width;
        bool collapseActions = isEditing && headerWidth is > 0.0 and < NarrowHeaderActionsCollapseThreshold;
        SelectedSandboxHeaderActions.IsVisible = !collapseActions;
    }

    private void OnSandboxTitleRenameRequested(object? sender, InlineRenameRequestedEventArgs e)
    {
        if (DataContext is SandboxesViewModel vm)
        {
            e.CommitTask = vm.RenameSelectedSandboxAsync(e.NewText);
        }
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
