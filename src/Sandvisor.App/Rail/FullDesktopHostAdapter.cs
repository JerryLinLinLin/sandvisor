using System.Globalization;
using System.Runtime.InteropServices;
using Avalonia.Controls;
using Avalonia.Threading;
using Devolutions.MsRdpEx.Avalonia;
using MSTSCLib;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Rail;

internal interface IFullDesktopHost : IDisposable
{
    void UpdateTitle(string sandboxName);

    void OnLoginCompleted();
}

/// <summary>
/// Isolated Avalonia Full-Desktop window host, instantiated exclusively when
/// <see cref="RunningSandboxInfo.UseFullDesktopRdp"/> is <see langword="true"/> so headless
/// RAIL sessions never allocate or touch Avalonia / Skia types.
/// </summary>
internal sealed class FullDesktopHostAdapter : IFullDesktopHost
{
    private readonly RunningSandboxInfo _sandbox;
    private readonly DeviceRedirectionSettings _redirection;
    private readonly string _password;
    private readonly RollingDiagnosticLogger? _diagnosticLogger;
    private readonly Action<IMsRdpClient10, bool> _onClientConfigured;
    private readonly Action _onLoginCompleted;
    private readonly Action<Exception> _onError;
    private readonly Action _onWindowClosed;
    private readonly Action _onViewDisconnected;
    private readonly Func<bool> _isSessionActive;

    private Window? _desktopHostWindow;
    private RdpClientView? _rdpView;
    private DispatcherTimer? _desktopResizeDebounceTimer;
    private VirtualDesktopSize? _appliedDesktopSize;
    private uint _appliedDesktopScalePercent;
    private bool _disposed;

    public FullDesktopHostAdapter(
        RunningSandboxInfo sandbox,
        DeviceRedirectionSettings redirection,
        string password,
        RollingDiagnosticLogger? diagnosticLogger,
        Action<IMsRdpClient10, bool> onClientConfigured,
        Action onLoginCompleted,
        Action<Exception> onError,
        Action onWindowClosed,
        Action onViewDisconnected,
        Func<bool> isSessionActive)
    {
        _sandbox = sandbox;
        _redirection = redirection;
        _password = password;
        _diagnosticLogger = diagnosticLogger;
        _onClientConfigured = onClientConfigured;
        _onLoginCompleted = onLoginCompleted;
        _onError = onError;
        _onWindowClosed = onWindowClosed;
        _onViewDisconnected = onViewDisconnected;
        _isSessionActive = isSessionActive;

        _rdpView = new RdpClientView
        {
            DisplayMode = RdpDisplayMode.FitToWindow,
        };
        _rdpView.ClientReady += OnClientReady;
        _rdpView.LoginCompleted += OnViewLoginCompleted;
        _rdpView.Disconnected += OnViewDisconnected;

        _desktopHostWindow = new Window
        {
            Width = 1280,
            Height = 800,
            MinWidth = 840,
            MinHeight = 540,
            WindowStartupLocation = WindowStartupLocation.CenterScreen,
            ShowInTaskbar = true,
            CanResize = true,
            Content = _rdpView,
            Title = $"Sandvisor — {_sandbox.Name}",
        };

        try
        {
            using Stream iconStream = Avalonia.Platform.AssetLoader.Open(new Uri("avares://Sandvisor.App/Assets/sandvisor.ico"));
            _desktopHostWindow.Icon = new WindowIcon(iconStream);
        }
        catch (Exception ex) when (ex is IOException or FileNotFoundException or InvalidOperationException)
        {
            _diagnosticLogger?.Debug("RailSession", $"Failed to load full-desktop window icon: {ex.Message}");
        }

        _desktopHostWindow.Resized += OnDesktopWindowResized;
        _desktopHostWindow.ScalingChanged += OnDesktopWindowScalingChanged;
        _desktopHostWindow.Closed += OnDesktopWindowClosed;
        _desktopHostWindow.Show();
        _diagnosticLogger?.Info("RailSession", $"Opened full-desktop template editor window for sandbox='{_sandbox.SandboxId}'.");
    }

    public void UpdateTitle(string sandboxName)
    {
        if (!_disposed && _desktopHostWindow is not null)
        {
            _desktopHostWindow.Title = $"Sandvisor — {sandboxName}";
        }
    }

    public void OnLoginCompleted()
    {
        if (_disposed || _rdpView is null)
        {
            return;
        }

        // Avoid sending a redundant synchronous DisplayControl mode-set PDU right during
        // OnLoginCompleted when the window size and DPI already match initial Connect()
        // parameters; doing so on a freshly reconnected session can crash guest RdpIdd.dll.
        VirtualDesktopSize currentSize = QueryDesktopWindowSize();
        uint currentScale = QueryFullDesktopWindowScalePercent();
        if (_appliedDesktopSize != currentSize || _appliedDesktopScalePercent != currentScale)
        {
            ScheduleDesktopDisplaySettingsUpdate();
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        StopDesktopDisplayDebounceTimer();

        if (_desktopHostWindow is not null)
        {
            _desktopHostWindow.Resized -= OnDesktopWindowResized;
            _desktopHostWindow.ScalingChanged -= OnDesktopWindowScalingChanged;
            _desktopHostWindow.Closed -= OnDesktopWindowClosed;
        }

        if (_rdpView is not null)
        {
            _rdpView.ClientReady -= OnClientReady;
            _rdpView.LoginCompleted -= OnViewLoginCompleted;
            _rdpView.Disconnected -= OnViewDisconnected;
            try
            {
                if (_rdpView.IsConnectionActive)
                {
                    _rdpView.Disconnect();
                }
            }
            catch (InvalidOperationException ex)
            {
                _diagnosticLogger?.Debug("RailSession", $"RdpClientView.Disconnect ignored on dispose: {ex.Message}");
            }

            _rdpView.Dispose();
            _rdpView = null;
        }

        _desktopHostWindow?.Close();
        _desktopHostWindow = null;
    }

    private void OnClientReady(object? sender, EventArgs e)
    {
        if (_rdpView is null || _disposed)
        {
            return;
        }

        try
        {
            VirtualDesktopSize desktopSize = QueryDesktopWindowSize();
            uint scalePercent = QueryFullDesktopWindowScalePercent();
            uint deviceScalePercent = RailSessionManager.ResolveDeviceScaleFactorPercent(scalePercent);

            IMsRdpClient10 client = _rdpView.GetClient<IMsRdpClient10>();
            bool manualClipboardSync = RailSessionManager.ConfigureClientSettings(
                client,
                _sandbox,
                _redirection,
                _password,
                desktopSize,
                scalePercent,
                _diagnosticLogger);

            _onClientConfigured(client, manualClipboardSync);
            _appliedDesktopSize = desktopSize;
            _appliedDesktopScalePercent = scalePercent;

            _diagnosticLogger?.Info(
                "RailSession",
                string.Create(
                    CultureInfo.InvariantCulture,
                    $"Connecting full-desktop RDP session sandbox='{_sandbox.SandboxId}' port={_sandbox.LocalRdpTunnelPort} desktop={desktopSize.Width}x{desktopSize.Height} scale={scalePercent}% deviceScale={deviceScalePercent}%."));

            _rdpView.ConnectConfigured(false);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            _diagnosticLogger?.Error(
                "RailSession",
                $"Full-desktop OnClientReady failed for sandbox='{_sandbox.SandboxId}'.",
                ex);
            _onError(ex);
        }
    }

    private void OnViewLoginCompleted(object? sender, EventArgs e)
    {
        if (!_disposed)
        {
            _onLoginCompleted();
        }
    }

    private void OnDesktopWindowResized(object? sender, WindowResizedEventArgs e)
    {
        ScheduleDesktopDisplaySettingsUpdate();
    }

    private void OnDesktopWindowScalingChanged(object? sender, EventArgs e)
    {
        ScheduleDesktopDisplaySettingsUpdate();
    }

    private void OnDesktopWindowClosed(object? sender, EventArgs e)
    {
        if (_disposed)
        {
            return;
        }

        StopDesktopDisplayDebounceTimer();
        if (_desktopHostWindow is not null)
        {
            _desktopHostWindow.Resized -= OnDesktopWindowResized;
            _desktopHostWindow.ScalingChanged -= OnDesktopWindowScalingChanged;
            _desktopHostWindow.Closed -= OnDesktopWindowClosed;
            _desktopHostWindow = null;
        }

        _onWindowClosed();
    }

    private void OnViewDisconnected(object? sender, EventArgs e)
    {
        if (!_disposed)
        {
            _onViewDisconnected();
        }
    }

    private VirtualDesktopSize QueryDesktopWindowSize()
    {
        if (_desktopHostWindow is null)
        {
            return new VirtualDesktopSize(1280, 800);
        }

        double scaling = _desktopHostWindow.RenderScaling > 0 ? _desktopHostWindow.RenderScaling : 1.0;
        int pxWidth = (int)Math.Round(_desktopHostWindow.ClientSize.Width * scaling);
        int pxHeight = (int)Math.Round(_desktopHostWindow.ClientSize.Height * scaling);
        if (pxWidth < 640 || pxHeight < 480)
        {
            pxWidth = (int)Math.Round(1280 * scaling);
            pxHeight = (int)Math.Round(800 * scaling);
        }

        return new VirtualDesktopSize(
            Math.Clamp(pxWidth, 640, RailSessionManager.MaxDesktopDimension) & ~1,
            Math.Clamp(pxHeight, 480, RailSessionManager.MaxDesktopDimension) & ~1);
    }

    private uint QueryFullDesktopWindowScalePercent()
    {
        if (_desktopHostWindow is not null)
        {
            nint hwnd = _desktopHostWindow.TryGetPlatformHandle()?.Handle ?? nint.Zero;
            if (hwnd != nint.Zero)
            {
                nint monitor = RailSessionManager.MonitorFromWindow(hwnd, RailSessionManager.MonitorDefaultToNearest);
                if (RailSessionManager.TryQueryMonitorScaleFactorPercent(monitor, out uint monitorScale))
                {
                    return monitorScale;
                }
            }

            if (_desktopHostWindow.RenderScaling > 0)
            {
                return RailSessionManager.NormalizeDesktopScaleFactorPercent(
                    (uint)Math.Round(_desktopHostWindow.RenderScaling * 100.0));
            }
        }

        return RailSessionManager.QueryDesktopScaleFactorPercent();
    }

    private void ApplyFullDesktopDisplaySettings()
    {
        if (_rdpView is null)
        {
            return;
        }

        VirtualDesktopSize desktopSize = QueryDesktopWindowSize();
        uint scalePercent = QueryFullDesktopWindowScalePercent();
        if (_appliedDesktopSize == desktopSize && _appliedDesktopScalePercent == scalePercent)
        {
            return;
        }

        uint deviceScalePercent = RailSessionManager.ResolveDeviceScaleFactorPercent(scalePercent);
        uint physicalWidthMm = RailSessionManager.ComputePhysicalDimensionMillimeters(desktopSize.Width, scalePercent);
        uint physicalHeightMm = RailSessionManager.ComputePhysicalDimensionMillimeters(desktopSize.Height, scalePercent);

        if (_rdpView.TryUpdateSessionDisplaySettings(
            (uint)desktopSize.Width,
            (uint)desktopSize.Height,
            physicalWidthMm,
            physicalHeightMm,
            0u,
            scalePercent,
            deviceScalePercent))
        {
            _appliedDesktopSize = desktopSize;
            _appliedDesktopScalePercent = scalePercent;
        }
    }

    private void ScheduleDesktopDisplaySettingsUpdate()
    {
        if (!_isSessionActive() || _disposed || _rdpView is null)
        {
            return;
        }

        if (_desktopResizeDebounceTimer is null)
        {
            _desktopResizeDebounceTimer = new DispatcherTimer
            {
                Interval = TimeSpan.FromMilliseconds(250),
            };
            _desktopResizeDebounceTimer.Tick += OnDesktopDisplayDebounceTick;
        }

        _desktopResizeDebounceTimer.Stop();
        _desktopResizeDebounceTimer.Start();
    }

    private void OnDesktopDisplayDebounceTick(object? sender, EventArgs e)
    {
        _desktopResizeDebounceTimer?.Stop();
        if (_disposed || !_isSessionActive() || _rdpView is null)
        {
            return;
        }

        try
        {
            ApplyFullDesktopDisplaySettings();
        }
        catch (Exception ex) when (ex is COMException or InvalidOperationException)
        {
            _diagnosticLogger?.Debug("RailSession", $"Debounced TryUpdateSessionDisplaySettings skipped: {ex.Message}");
        }
    }

    private void StopDesktopDisplayDebounceTimer()
    {
        if (_desktopResizeDebounceTimer is null)
        {
            return;
        }

        _desktopResizeDebounceTimer.Stop();
        _desktopResizeDebounceTimer.Tick -= OnDesktopDisplayDebounceTick;
        _desktopResizeDebounceTimer = null;
    }
}
