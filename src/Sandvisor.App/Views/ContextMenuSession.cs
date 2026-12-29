using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.VisualTree;

namespace Sandvisor.App.Views;

/// <summary>
/// Manages the lifecycle of a dynamically opened <see cref="ContextMenu"/> for an owning
/// control, closing it cleanly on detach or ancestor hide and releasing retained item
/// references idempotently on close.
/// </summary>
internal sealed class ContextMenuSession
{
    private readonly Control _owner;
    private ContextMenu? _activeMenu;
    private Action? _activeCleanup;

    public ContextMenuSession(Control owner)
    {
        _owner = owner;
        _owner.DetachedFromVisualTree += (_, _) => Close();
    }

    internal ContextMenu? ActiveMenu => _activeMenu;

    public void Close()
    {
        ContextMenu? active = _activeMenu;
        Action? cleanup = _activeCleanup;
        _activeMenu = null;
        _activeCleanup = null;

        if (active is not null)
        {
            active.Close();
        }

        cleanup?.Invoke();
    }

    public void Show(
        Control anchor,
        ContextRequestedEventArgs e,
        List<object> items,
        Action? onClosed = null)
    {
        Close();
        ContextMenuFactory.TrimTrailingSeparators(items);
        if (items.Count == 0)
        {
            return;
        }

        bool hasPointer = e.TryGetPosition(anchor, out _);
        PlacementMode placement = hasPointer ? PlacementMode.Pointer : PlacementMode.BottomEdgeAlignedLeft;
        e.Handled = true;
        OpenCore(anchor, items, placement, onClosed);
    }

    public void ShowAtPointer(
        Control anchor,
        List<object> items,
        Action? onClosed = null)
    {
        Close();
        ContextMenuFactory.TrimTrailingSeparators(items);
        if (items.Count == 0)
        {
            return;
        }

        OpenCore(anchor, items, PlacementMode.Pointer, onClosed);
    }

    private void OpenCore(
        Control anchor,
        List<object> items,
        PlacementMode placement,
        Action? onClosed)
    {
        // Guard against any re-entrant Show() triggered by a prior menu's onClosed callback.
        if (_activeMenu is not null || _activeCleanup is not null)
        {
            Close();
        }

        var menu = new ContextMenu
        {
            ItemsSource = items,
            Placement = placement,
        };

        List<Visual> watchedAncestors = [];
        HashSet<Visual> seenAncestors = [];
        void OnAncestorPropertyChanged(object? sender, AvaloniaPropertyChangedEventArgs args)
        {
            if (args.Property == Visual.IsVisibleProperty && sender is Visual { IsVisible: false })
            {
                Close();
            }
        }

        void OnAnchorDetached(object? sender, VisualTreeAttachmentEventArgs args)
        {
            Close();
        }

        void WatchAncestors(Visual start)
        {
            foreach (Visual visual in start.GetSelfAndVisualAncestors())
            {
                if (seenAncestors.Add(visual))
                {
                    visual.PropertyChanged += OnAncestorPropertyChanged;
                    watchedAncestors.Add(visual);
                }
            }
        }

        WatchAncestors(anchor);
        WatchAncestors(_owner);
        anchor.DetachedFromVisualTree += OnAnchorDetached;

        bool cleanedUp = false;
        EventHandler<RoutedEventArgs>? closedHandler = null;

        void Cleanup(bool invokeOnClosed)
        {
            if (cleanedUp)
            {
                return;
            }

            cleanedUp = true;
            if (closedHandler is not null)
            {
                menu.Closed -= closedHandler;
            }

            anchor.DetachedFromVisualTree -= OnAnchorDetached;
            for (int i = 0; i < watchedAncestors.Count; i++)
            {
                watchedAncestors[i].PropertyChanged -= OnAncestorPropertyChanged;
            }

            watchedAncestors.Clear();
            seenAncestors.Clear();
            menu.ItemsSource = null;

            if (ReferenceEquals(_activeMenu, menu))
            {
                _activeMenu = null;
                _activeCleanup = null;
            }

            if (invokeOnClosed)
            {
                onClosed?.Invoke();
            }
        }

        closedHandler = (_, _) => Cleanup(invokeOnClosed: true);
        menu.Closed += closedHandler;

        _activeMenu = menu;
        _activeCleanup = () => Cleanup(invokeOnClosed: false);

        try
        {
            menu.Open(anchor);
        }
        catch
        {
            Cleanup(invokeOnClosed: false);
            throw;
        }

        if (!menu.IsOpen)
        {
            Cleanup(invokeOnClosed: false);
        }
    }
}
