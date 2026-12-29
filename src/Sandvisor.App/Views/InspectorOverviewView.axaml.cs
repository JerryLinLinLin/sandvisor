using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;

namespace Sandvisor.App.Views;

public sealed partial class InspectorOverviewView : UserControl
{
    private InspectorViewModel? _wiredViewModel;
    private bool _lastPressHadShift;
    private bool _suppressNextStoppedSpecimenClick;

    private ContextMenu? _stoppedContextMenu;
    private MenuItem? _menuOpenItem;
    private MenuItem? _menuExtractItem;
    private MenuItem? _menuExportReportItem;
    private MenuItem? _menuRenameItem;
    private MenuItem? _menuDeleteItem;
    private InspectorSandboxOption? _contextMenuTargetOption;

    internal ContextMenu? StoppedContextMenuForTesting => _stoppedContextMenu;

    public InspectorOverviewView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
        AddHandler(PointerPressedEvent, OnOverviewTunnelPointerPressed, RoutingStrategies.Tunnel);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        CloseAndReleaseContextMenu();
        if (_wiredViewModel is not null)
        {
            _wiredViewModel.InlineRenameStarted -= OnInlineRenameStarted;
            _wiredViewModel = null;
        }

        base.OnDetachedFromVisualTree(e);
    }

    private void OnDataContextChanged(object? sender, EventArgs e)
    {
        if (_wiredViewModel is not null)
        {
            _wiredViewModel.InlineRenameStarted -= OnInlineRenameStarted;
            _wiredViewModel = null;
        }

        if (DataContext is InspectorViewModel vm)
        {
            _wiredViewModel = vm;
            vm.InlineRenameStarted += OnInlineRenameStarted;
        }
    }

    private void OnOverviewTunnelPointerPressed(object? sender, PointerPressedEventArgs e)
    {
        if (!e.GetCurrentPoint(this).Properties.IsLeftButtonPressed)
        {
            return;
        }

        Button? stoppedSpecimenButton = e.Source is Visual sourceVisual
            ? sourceVisual.FindAncestorOfType<Button>(includeSelf: true)
            : null;
        bool isStoppedSpecimen = stoppedSpecimenButton is not null
            && stoppedSpecimenButton.Classes.Contains("OverviewSpecimen")
            && stoppedSpecimenButton.Classes.Contains("Stopped");

        if (!isStoppedSpecimen)
        {
            _lastPressHadShift = false;
            _suppressNextStoppedSpecimenClick = false;
            return;
        }

        // If an inline rename TextBox is active and the user clicks outside it on a stopped card to commit,
        // suppress the ensuing Button.Click so blurring to commit never also opens Detail or toggles selection.
        if (_wiredViewModel is { HasActiveInlineRename: true })
        {
            bool insideRenameBox = e.Source is Visual visual
                && visual.FindAncestorOfType<TextBox>(includeSelf: true) is { } tb
                && tb.Classes.Contains("SpecimenInlineRename");
            _suppressNextStoppedSpecimenClick = !insideRenameBox;
            _lastPressHadShift = false;
        }
        else
        {
            _suppressNextStoppedSpecimenClick = false;
            _lastPressHadShift = e.KeyModifiers.HasFlag(KeyModifiers.Shift);
        }
    }

    private void OnStoppedSpecimenClick(object? sender, RoutedEventArgs e)
    {
        if (_suppressNextStoppedSpecimenClick)
        {
            _suppressNextStoppedSpecimenClick = false;
            _lastPressHadShift = false;
            return;
        }

        if (sender is Button { DataContext: InspectorSandboxOption option }
            && DataContext is InspectorViewModel vm)
        {
            bool shiftHeld = _lastPressHadShift;
            _lastPressHadShift = false;
            vm.HandleStoppedSpecimenActivated(option, shiftHeld);
        }
    }

    private void OnStoppedSpecimenContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (sender is not Button { DataContext: InspectorSandboxOption option } button
            || DataContext is not InspectorViewModel)
        {
            return;
        }

        EnsureStoppedContextMenu();
        _contextMenuTargetOption = option;

        Loc loc = Loc.Instance;
        _menuOpenItem!.Header = loc.InspectorMenuOpen;
        _menuExtractItem!.Header = loc.InspectorMenuExtractArtifacts;
        _menuExtractItem.IsEnabled = option.HasExtractableArtifacts;
        _menuExportReportItem!.Header = loc.InspectorExportReportButton;
        _menuRenameItem!.Header = loc.InspectorMenuRename;
        _menuRenameItem.IsVisible = option.CanRenameArchived;
        _menuDeleteItem!.Header = option.DeleteMenuLabel;

        _stoppedContextMenu!.Open(button);
        e.Handled = true;
    }

    private void EnsureStoppedContextMenu()
    {
        if (_stoppedContextMenu is not null)
        {
            return;
        }

        _menuOpenItem = new MenuItem();
        _menuOpenItem.Click += (_, _) =>
        {
            if (_contextMenuTargetOption is { } target && DataContext is InspectorViewModel vm)
            {
                vm.OpenSandboxDetailCommand.Execute(target);
            }
        };

        _menuExtractItem = new MenuItem();
        _menuExtractItem.Click += (_, _) =>
        {
            if (_contextMenuTargetOption is { } target && DataContext is InspectorViewModel vm)
            {
                vm.ExtractSingleOverviewArtifactsCommand.Execute(target);
            }
        };

        _menuExportReportItem = new MenuItem();
        _menuExportReportItem.Click += (_, _) =>
        {
            if (_contextMenuTargetOption is { } target && DataContext is InspectorViewModel vm)
            {
                vm.ExportSingleOverviewReportCommand.Execute(target);
            }
        };

        _menuRenameItem = new MenuItem();
        _menuRenameItem.Click += (_, _) =>
        {
            if (_contextMenuTargetOption is { } target && DataContext is InspectorViewModel vm)
            {
                vm.BeginInlineRenameCommand.Execute(target);
            }
        };

        _menuDeleteItem = new MenuItem();
        _menuDeleteItem.Classes.Add("DangerMenuItem");
        _menuDeleteItem.Click += (_, _) =>
        {
            if (_contextMenuTargetOption is { } target && DataContext is InspectorViewModel vm)
            {
                vm.RequestDeleteSingleOverviewCommand.Execute(target);
            }
        };

        _stoppedContextMenu = new ContextMenu
        {
            ItemsSource = new object[]
            {
                _menuOpenItem,
                _menuExtractItem,
                _menuExportReportItem,
                _menuRenameItem,
                new Separator(),
                _menuDeleteItem,
            },
        };
        _stoppedContextMenu.Closed += OnStoppedContextMenuClosed;
    }

    private void OnStoppedContextMenuClosed(object? sender, RoutedEventArgs e)
    {
        _contextMenuTargetOption = null;
    }

    private void CloseAndReleaseContextMenu()
    {
        if (_stoppedContextMenu is not null)
        {
            _stoppedContextMenu.Closed -= OnStoppedContextMenuClosed;
            _stoppedContextMenu.Close();
            _stoppedContextMenu = null;
        }

        _menuOpenItem = null;
        _menuExtractItem = null;
        _menuExportReportItem = null;
        _menuRenameItem = null;
        _menuDeleteItem = null;
        _contextMenuTargetOption = null;
    }

    private void OnInlineRenameStarted(InspectorSandboxOption option)
    {
        Dispatcher.UIThread.Post(() =>
        {
            if (!this.IsAttachedToVisualTree())
            {
                return;
            }

            foreach (TextBox textBox in OverviewStoppedItemsControl.GetVisualDescendants().OfType<TextBox>())
            {
                if (ReferenceEquals(textBox.DataContext, option) && textBox.IsVisible)
                {
                    textBox.Focus();
                    textBox.SelectAll();
                    break;
                }
            }
        }, DispatcherPriority.Input);
    }

    private async void OnInlineRenameKeyDown(object? sender, KeyEventArgs e)
    {
        if (DataContext is not InspectorViewModel vm
            || sender is not TextBox { DataContext: InspectorSandboxOption option })
        {
            return;
        }

        if (e.Key == Key.Enter)
        {
            e.Handled = true;
            await vm.CommitInlineRenameAsync(option);
        }
        else if (e.Key == Key.Escape)
        {
            e.Handled = true;
            vm.CancelInlineRenameCommand.Execute(null);
        }
    }

    private async void OnInlineRenameLostFocus(object? sender, RoutedEventArgs e)
    {
        if (DataContext is InspectorViewModel vm
            && sender is TextBox { DataContext: InspectorSandboxOption option }
            && option.IsRenaming)
        {
            await vm.CommitInlineRenameAsync(option);
        }
    }
}
