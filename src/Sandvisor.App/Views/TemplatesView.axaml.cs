using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Threading;
using Avalonia.VisualTree;
using Sandvisor.App.Localization;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class TemplatesView : UserControl
{
    private readonly ContextMenuSession _contextMenuSession;

    public TemplatesView()
    {
        InitializeComponent();
        _contextMenuSession = new ContextMenuSession(this);
    }

    private void OnTemplateRowContextRequested(object? sender, ContextRequestedEventArgs e)
    {
        if (ContextMenuFactory.IsInsideTextBox(e.Source))
        {
            return;
        }

        if (sender is not Border { DataContext: TemplateItemViewModel item } rowBorder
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
        var items = new List<object>(6);

        if (item.CanSeal)
        {
            items.Add(ContextMenuFactory.CreateItem(
                Loc.Instance.LibraryTemplateFinalizeButton,
                IconKind.Check,
                () => vm.SealTemplateCommand.Execute(item)));
        }

        items.Add(ContextMenuFactory.CreateItem(
            Loc.Instance.LibraryMenuManageSoftware,
            IconKind.Package,
            () => vm.OpenSoftwareStoreCommand.Execute(item),
            isEnabled: item.CanOpenSoftwareModal));

        items.Add(ContextMenuFactory.CreateItem(
            Loc.Instance.LibraryCloneTooltip,
            IconKind.Copy,
            () => vm.CloneTemplateCommand.Execute(item),
            isEnabled: item.CanClone));

        items.Add(ContextMenuFactory.CreateItem(
            Loc.Instance.InspectorMenuRename,
            IconKind.Edit,
            () => shouldBeginRename = true,
            isEnabled: item.CanRename));

        ContextMenuFactory.AddSeparatorIfNeeded(items);
        items.Add(ContextMenuFactory.CreateItem(
            Loc.Instance.SandboxesDelete,
            IconKind.Trash,
            () => vm.RequestDeleteTemplateCommand.Execute(item),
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

    private void OnTemplateRenameRequested(object? sender, InlineRenameRequestedEventArgs e)
    {
        if (sender is InlineEditableTitle { DataContext: TemplateItemViewModel item }
            && DataContext is LibraryViewModel vm)
        {
            e.CommitTask = vm.RenameTemplateAsync(item, e.NewText);
        }
    }
}
