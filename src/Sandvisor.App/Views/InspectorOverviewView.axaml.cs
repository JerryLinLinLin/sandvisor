using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class InspectorOverviewView : UserControl
{
    private readonly ContextMenuSession _contextMenuSession;
    private InspectorViewModel? _wiredViewModel;
    private bool _lastPressHadShift;
    private bool _suppressNextStoppedSpecimenClick;

    internal ContextMenu? ActiveContextMenuForTesting => _contextMenuSession.ActiveMenu;

    public InspectorOverviewView()
    {
        InitializeComponent();
        _contextMenuSession = new ContextMenuSession(this);
        DataContextChanged += OnDataContextChanged;
        AddHandler(PointerPressedEvent, OnOverviewTunnelPointerPressed, RoutingStrategies.Tunnel);
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _contextMenuSession.Close();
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

    private void OnSpecimenContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (ContextMenuFactory.IsInsideTextBox(e.Source))
        {
            return;
        }

        if (sender is not Button { DataContext: InspectorSandboxOption option } button
            || DataContext is not InspectorViewModel vm)
        {
            return;
        }

        if (option.IsRenaming)
        {
            e.Handled = true;
            return;
        }

        if (option.IsRunning && vm.IsOverviewEditMode)
        {
            e.Handled = true;
            return;
        }

        var items = new List<object>(6)
        {
            ContextMenuFactory.CreateItem(
                Loc.Instance.InspectorMenuOpen,
                IconKind.ExternalLink,
                () => vm.OpenSandboxDetailCommand.Execute(option)),
            ContextMenuFactory.CreateItem(
                Loc.Instance.InspectorMenuExtractArtifacts,
                IconKind.Download,
                () => vm.ExtractSingleOverviewArtifactsCommand.Execute(option),
                isEnabled: vm.ExtractSingleOverviewArtifactsCommand.CanExecute(option)),
            ContextMenuFactory.CreateItem(
                Loc.Instance.InspectorExportReportButton,
                IconKind.FileText,
                () => vm.ExportSingleOverviewReportCommand.Execute(option),
                isEnabled: vm.ExportSingleOverviewReportCommand.CanExecute(option)),
        };

        if (!option.IsRunning)
        {
            if (option.CanRenameArchived)
            {
                items.Add(ContextMenuFactory.CreateItem(
                    Loc.Instance.InspectorMenuRename,
                    IconKind.Edit,
                    () => vm.BeginInlineRenameCommand.Execute(option),
                    isEnabled: !vm.IsBusyHistoryAction));
            }

            ContextMenuFactory.AddSeparatorIfNeeded(items);
            items.Add(ContextMenuFactory.CreateItem(
                option.DeleteMenuLabel,
                IconKind.Trash,
                () => vm.RequestDeleteSingleOverviewCommand.Execute(option),
                isDanger: true,
                isEnabled: !vm.IsBusyHistoryAction));
        }

        _contextMenuSession.Show(button, e, items);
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
