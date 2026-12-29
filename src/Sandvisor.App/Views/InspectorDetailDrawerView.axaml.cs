using System.ComponentModel;
using Avalonia;
using Avalonia.Controls;
using Sandvisor.App.ViewModels;
using Sandvisor.UI.Controls;

namespace Sandvisor.App.Views;

public sealed partial class InspectorDetailDrawerView : UserControl
{
    private readonly EntranceTransitionRunner _tabTransitionRunner = new();
    private InspectorViewModel? _wiredViewModel;

    public InspectorDetailDrawerView()
    {
        InitializeComponent();
        DataContextChanged += OnDataContextChanged;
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

        if (DataContext is InspectorViewModel vm)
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
        if (_wiredViewModel is not { HasDetailDrawer: true } vm)
        {
            return;
        }

        if (e.PropertyName == nameof(InspectorViewModel.IsDrawerRawRecordsTab))
        {
            if (vm.IsDrawerRawRecordsTab)
            {
                if (DrawerEvidenceListBox.Scroll is ScrollViewer rawScroller)
                {
                    rawScroller.Offset = Vector.Zero;
                }
            }
            else
            {
                DrawerScrollViewer.Offset = Vector.Zero;
            }

            Control activePanel = vm.IsDrawerRawRecordsTab ? DrawerRawRecordsPanel : DrawerOverviewPanel;
            _tabTransitionRunner.Run(activePanel, EntranceTransitionKind.SubTabFade, () => vm.IsAnimationEnabled);
        }
    }
}
