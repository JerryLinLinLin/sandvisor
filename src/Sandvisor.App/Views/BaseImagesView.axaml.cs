using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class BaseImagesView : UserControl
{
    private readonly ContextMenuSession _contextMenuSession;

    public BaseImagesView()
    {
        InitializeComponent();
        _contextMenuSession = new ContextMenuSession(this);
    }

    private void OnBaseImageRowContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (ContextMenuFactory.IsInsideTextBox(e.Source))
        {
            return;
        }

        if (sender is not Border { DataContext: BaseImageItemViewModel item } rowBorder
            || DataContext is not LibraryViewModel vm)
        {
            return;
        }

        if (ContextMenuFactory.IsRowInlineRenameActive(rowBorder))
        {
            e.Handled = true;
            return;
        }

        bool shouldBeginRename = false;
        var items = new List<object>(3)
        {
            ContextMenuFactory.CreateItem(
                Loc.Instance.InspectorMenuRename,
                IconKind.Edit,
                () => shouldBeginRename = true,
                isEnabled: item.CanRename),
        };
        ContextMenuFactory.AddSeparatorIfNeeded(items);
        items.Add(ContextMenuFactory.CreateItem(
            Loc.Instance.SandboxesDelete,
            IconKind.Trash,
            () => vm.RequestDeleteBaseImageCommand.Execute(item),
            isDanger: true,
            isEnabled: item.CanDelete));

        _contextMenuSession.Show(
            rowBorder,
            e,
            items,
            onClosed: () =>
            {
                if (!shouldBeginRename)
                {
                    return;
                }

                shouldBeginRename = false;
                Dispatcher.UIThread.Post(
                    () =>
                    {
                        if (!rowBorder.IsAttachedToVisualTree() || !rowBorder.IsEffectivelyVisible)
                        {
                            return;
                        }

                        InlineEditableTitle? title = rowBorder
                            .GetVisualDescendants()
                            .OfType<InlineEditableTitle>()
                            .FirstOrDefault();
                        if (title is { IsEditable: true, IsEditing: false }
                            && title.IsAttachedToVisualTree()
                            && title.IsEffectivelyVisible)
                        {
                            title.BeginEdit();
                        }
                    },
                    DispatcherPriority.Input);
            });
    }

    private void OnBaseImageRenameRequested(object? sender, InlineRenameRequestedEventArgs e)
    {
        if (sender is InlineEditableTitle { DataContext: BaseImageItemViewModel item }
            && DataContext is LibraryViewModel vm)
        {
            e.CommitTask = vm.RenameBaseImageAsync(item, e.NewText);
        }
    }
}
