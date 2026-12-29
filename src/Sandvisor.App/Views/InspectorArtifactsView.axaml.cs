using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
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

        ArtifactItemsList.SelectedItem = row;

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
