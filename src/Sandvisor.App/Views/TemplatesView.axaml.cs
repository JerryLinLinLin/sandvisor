using Avalonia.Controls;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class TemplatesView : UserControl
{
    public TemplatesView()
    {
        InitializeComponent();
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
