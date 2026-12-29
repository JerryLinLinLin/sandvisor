using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class SandboxesView : UserControl
{
    private const double NarrowHeaderActionsCollapseThreshold = 420.0;

    private readonly EntranceTransitionRunner _tabTransitionRunner = new();
    private readonly ContextMenuSession _contextMenuSession;
    private SandboxesViewModel? _wiredViewModel;

    public SandboxesView()
    {
        InitializeComponent();
        _contextMenuSession = new ContextMenuSession(this);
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

    private void OnSandboxItemContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (sender is not Button { DataContext: SandboxListItemViewModel item } button
            || DataContext is not SandboxesViewModel vm)
        {
            return;
        }

        string? pendingRenameSandboxId = null;
        var items = new List<object>(11)
        {
            ContextMenuFactory.CreateItem(
                item.IsRunning ? Loc.Instance.SandboxesLaunchFocusTooltip : Loc.Instance.SandboxesLaunch,
                IconKind.Play,
                () => _ = vm.LaunchSandboxItemAsync(item),
                isEnabled: vm.CanLaunch(item)),
        };

        if (item.IsRunning)
        {
            items.Add(ContextMenuFactory.CreateItem(
                item.IsAgentUnresponsive ? Loc.Instance.AgentForceStopTooltip : Loc.Instance.SandboxesStop,
                IconKind.Stop,
                () => _ = vm.StopSandboxItemAsync(item),
                isDanger: item.IsAgentUnresponsive,
                isEnabled: vm.CanStop(item)));
        }

        if (item.IsPersistentProfile && item.IsRunning)
        {
            items.Add(ContextMenuFactory.CreateItem(
                Loc.Instance.SandboxesHibernateTooltip,
                IconKind.Moon,
                () => _ = vm.HibernateSandboxItemAsync(item),
                isEnabled: vm.CanHibernate(item)));
        }

        ContextMenuFactory.AddSeparatorIfNeeded(items);

        if (item.IsPersistentProfile)
        {
            items.Add(ContextMenuFactory.CreateItem(
                Loc.Instance.SandboxesCreateSnapshotTooltip,
                IconKind.Clock,
                () => _ = vm.CreateSnapshotForSandboxItemAsync(item, useSelectedDraftName: false),
                isEnabled: vm.CanSnapshot(item)));
            items.Add(ContextMenuFactory.CreateItem(
                Loc.Instance.SandboxesCompactTooltip,
                IconKind.Archive,
                () => _ = vm.CompactSandboxItemAsync(item),
                isEnabled: vm.CanCompact(item)));
        }

        items.Add(ContextMenuFactory.CreateItem(
            Loc.Instance.SandboxesMenuOpenInInspector,
            IconKind.Activity,
            () => vm.OpenSandboxItemInInspector(item)));

        items.Add(ContextMenuFactory.CreateItem(
            Loc.Instance.InspectorMenuRename,
            IconKind.Edit,
            () =>
            {
                if (!vm.CanRename(item))
                {
                    return;
                }

                vm.SelectSandboxCommand.Execute(item);
                pendingRenameSandboxId = item.Id;
            },
            isEnabled: vm.CanRename(item)));

        if (item.IsPersistentProfile || item.IsOutdated)
        {
            ContextMenuFactory.AddSeparatorIfNeeded(items);
            items.Add(ContextMenuFactory.CreateItem(
                Loc.Instance.SandboxesDelete,
                IconKind.Trash,
                () => vm.RequestDeleteSandboxItem(item),
                isDanger: true,
                isEnabled: vm.CanDelete(item)));
        }

        _contextMenuSession.Show(
            button,
            e,
            items,
            onClosed: () =>
            {
                if (string.IsNullOrEmpty(pendingRenameSandboxId))
                {
                    return;
                }

                string targetId = pendingRenameSandboxId;
                pendingRenameSandboxId = null;
                Dispatcher.UIThread.Post(
                    () =>
                    {
                        if (string.Equals(SelectedSandboxHeaderTitle.EntityKey as string, targetId, StringComparison.OrdinalIgnoreCase)
                            && SelectedSandboxHeaderTitle.IsAttachedToVisualTree()
                            && SelectedSandboxHeaderTitle.IsEffectivelyVisible
                            && SelectedSandboxHeaderTitle.IsEditable
                            && !SelectedSandboxHeaderTitle.IsEditing)
                        {
                            SandboxDetailScrollViewer.Offset = new Vector(SandboxDetailScrollViewer.Offset.X, 0);
                            SelectedSandboxHeaderTitle.BringIntoView();
                            SelectedSandboxHeaderTitle.BeginEdit();
                        }
                    },
                    DispatcherPriority.Input);
            });
    }

    private void OnSnapshotRowContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (ContextMenuFactory.IsInsideTextBox(e.Source))
        {
            return;
        }

        if (sender is not Border { DataContext: SnapshotItemViewModel snapshot } rowBorder
            || DataContext is not SandboxesViewModel vm)
        {
            return;
        }

        var items = new List<object>(3)
        {
            ContextMenuFactory.CreateItem(
                Loc.Instance.SandboxesRestoreSnapshotTooltip,
                IconKind.Restore,
                () => vm.RequestRestoreSnapshotCommand.Execute(snapshot),
                isEnabled: vm.CanSnapshotSelected),
        };
        ContextMenuFactory.AddSeparatorIfNeeded(items);
        items.Add(ContextMenuFactory.CreateItem(
            Loc.Instance.SandboxesDeleteSnapshotTooltip,
            IconKind.Trash,
            () => vm.RequestDeleteSnapshotCommand.Execute(snapshot),
            isDanger: true,
            isEnabled: vm.CanSnapshotSelected));

        _contextMenuSession.Show(rowBorder, e, items);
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
