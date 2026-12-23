using Avalonia.Controls;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class BaseImagesView : UserControl
{
    public BaseImagesView()
    {
        InitializeComponent();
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
