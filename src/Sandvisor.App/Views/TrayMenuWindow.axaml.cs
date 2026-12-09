using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Interactivity;
using Avalonia.Platform;
using Avalonia.Threading;
using Sandvisor.App.Services;

namespace Sandvisor.App.Views;

public sealed partial class TrayMenuWindow : Window
{
    private const double ShadowPaddingBottom = 16.0;
    private const double ShadowPaddingHorizontal = 12.0;
    private const double TrayGapLogical = 6.0;

    private int _anchorX;
    private int _anchorY;

    public event Action? OpenRequested;

    public event Action? ExitRequested;

    public bool AllowClose { get; set; }

    public TrayMenuWindow()
    {
        InitializeComponent();
        Deactivated += OnWindowDeactivated;
        Closing += OnWindowClosing;
        KeyDown += OnWindowKeyDown;
    }

    public void ShowAt(int screenX, int screenY)
    {
        _anchorX = screenX;
        _anchorY = screenY;

        PositionNearAnchor(screenX, screenY);
        Show();
        PositionNearAnchor(screenX, screenY);

        IPlatformHandle? platformHandle = TryGetPlatformHandle();
        if (platformHandle is not null)
        {
            Win32TrayIcon.TrySetForegroundWindow(platformHandle.Handle);
        }

        Activate();

        // Re-align after initial layout settles (for example after a live EN/ZH width change).
        Dispatcher.UIThread.Post(() =>
        {
            if (IsVisible)
            {
                PositionNearAnchor(_anchorX, _anchorY);
            }
        }, DispatcherPriority.Loaded);
    }

    private void PositionNearAnchor(int screenX, int screenY)
    {
        Screen? targetScreen = FindScreenContaining(screenX, screenY) ?? Screens.Primary;
        double scaling = targetScreen?.Scaling is > 0 ? targetScreen.Scaling : (RenderScaling > 0 ? RenderScaling : 1.0);

        Size logicalSize = Bounds.Width > 0 && Bounds.Height > 0
            ? Bounds.Size
            : MeasureLogicalSize();

        int physW = Math.Max(1, (int)Math.Ceiling(logicalSize.Width * scaling));
        int physH = Math.Max(1, (int)Math.Ceiling(logicalSize.Height * scaling));
        int shadowBottom = (int)Math.Round(ShadowPaddingBottom * scaling);
        int shadowHorizontal = (int)Math.Round(ShadowPaddingHorizontal * scaling);
        int trayGap = (int)Math.Round(TrayGapLogical * scaling);

        int x = screenX - (physW / 2);
        int y = screenY - physH + shadowBottom - trayGap;

        if (targetScreen is not null)
        {
            PixelRect work = targetScreen.WorkingArea;

            // If cursor is near the top taskbar, drop the menu cleanly below the cursor.
            if (y + shadowHorizontal < work.Y)
            {
                y = screenY + trayGap;
            }

            int minX = work.X - shadowHorizontal;
            int maxX = Math.Max(minX, work.Right - physW + shadowHorizontal);
            int minY = work.Y - shadowHorizontal;
            int maxY = Math.Max(minY, work.Bottom - physH + shadowBottom);

            x = Math.Clamp(x, minX, maxX);
            y = Math.Clamp(y, minY, maxY);
        }

        Position = new PixelPoint(x, y);
    }

    private Size MeasureLogicalSize()
    {
        Measure(Size.Infinity);
        Size desired = DesiredSize;
        if (desired.Width > 0 && desired.Height > 0)
        {
            return desired;
        }

        return new Size(192, 108);
    }

    private Screen? FindScreenContaining(int screenX, int screenY)
    {
        IReadOnlyList<Screen> all = Screens.All;
        for (int i = 0; i < all.Count; i++)
        {
            PixelRect bounds = all[i].Bounds;
            if (screenX >= bounds.X && screenX < bounds.Right
                && screenY >= bounds.Y && screenY < bounds.Bottom)
            {
                return all[i];
            }
        }

        return null;
    }

    private void OnOpenClick(object? sender, RoutedEventArgs e)
    {
        Hide();
        OpenRequested?.Invoke();
    }

    private void OnExitClick(object? sender, RoutedEventArgs e)
    {
        Hide();
        ExitRequested?.Invoke();
    }

    private void OnWindowDeactivated(object? sender, EventArgs e)
    {
        if (IsVisible)
        {
            Hide();
        }
    }

    private void OnWindowKeyDown(object? sender, KeyEventArgs e)
    {
        if (e.Key == Key.Escape)
        {
            e.Handled = true;
            Hide();
        }
    }

    private void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (!AllowClose
            && e.CloseReason is not WindowCloseReason.ApplicationShutdown
            && e.CloseReason is not WindowCloseReason.OSShutdown)
        {
            e.Cancel = true;
            Hide();
        }
    }
}
