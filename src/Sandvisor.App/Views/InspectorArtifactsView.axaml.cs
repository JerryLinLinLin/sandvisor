using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;
using Sandvisor.App.Controls;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.Core.Models;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class InspectorArtifactsView : UserControl
{
    private readonly InspectorTableScrollSync _scrollSync;
    private readonly ContextMenuSession _contextMenuSession;

    public InspectorArtifactsView()
    {
        InitializeComponent();
        _contextMenuSession = new ContextMenuSession(this);
        _scrollSync = new InspectorTableScrollSync(
            this,
            ArtifactTableHost,
            ArtifactHeaderScroller,
            ArtifactItemsList,
            TelemetryPageTab.Artifacts);
        ArtifactItemsList.ContextRequested += OnArtifactListContextRequested;
        ArtifactItemsList.AddHandler(InputElement.PointerPressedEvent, OnArtifactPointerPressedTunnel, RoutingStrategies.Tunnel);
    }

    private static void OnArtifactPointerPressedTunnel(object? sender, PointerPressedEventArgs e)
    {
        if (e.GetCurrentPoint(null).Properties.IsRightButtonPressed)
        {
            // Prevent Avalonia ListBox from selecting the row on right-click (which would open
            // the workspace-dimming floating detail sheet behind the context menu).
            e.Handled = true;
        }
    }

    public void ScrollToRow(int rowIndexOnPage)
    {
        _scrollSync.ScrollToRow(rowIndexOnPage);
    }

    public void ScrollToTop()
    {
        _scrollSync.ScrollToTop();
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        _contextMenuSession.Close();
        _scrollSync.Detach();
        base.OnDetachedFromVisualTree(e);
    }

    private void OnArtifactListContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (DataContext is not InspectorViewModel vm || e.Source is not Visual sourceVisual)
        {
            return;
        }

        ListBoxItem? rowContainer = sourceVisual.FindAncestorOfType<ListBoxItem>(includeSelf: true);
        if (rowContainer is not { DataContext: InspectorArtifactRow row })
        {
            return;
        }

        // Do not mutate ArtifactItemsList.SelectedItem on right-click; mutating selection opens
        // the workspace-dimming floating detail overlay behind the open context menu.

        var items = new List<object>(4)
        {
            ContextMenuFactory.CreateItem(
                Loc.Instance.InspectorMenuExtractArtifact,
                IconKind.Download,
                () => vm.ExtractSingleArtifactRowCommand.Execute(row),
                isEnabled: vm.ExtractSingleArtifactRowCommand.CanExecute(row)),
        };

        ContextMenuFactory.AddSeparatorIfNeeded(items);
        items.Add(ContextMenuFactory.CreateItem(
            Loc.Instance.InspectorMenuCopyPath,
            IconKind.Copy,
            () => _ = vm.CopyTextWithToastAsync(row.Path, row.FileName),
            isEnabled: !string.IsNullOrWhiteSpace(row.Path)));

        if (!string.IsNullOrWhiteSpace(row.Sha256))
        {
            items.Add(ContextMenuFactory.CreateItem(
                Loc.Instance.InspectorMenuCopySha256,
                IconKind.Shield,
                () => _ = vm.CopyTextWithToastAsync(row.Sha256, row.FileName)));
        }

        _contextMenuSession.Show(rowContainer, e, items);
    }
}
