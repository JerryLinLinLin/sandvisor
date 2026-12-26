using System.Collections.Concurrent;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using MSTSCLib;
using Sandvisor.App.Interop;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.App.Rail;

/// <summary>
/// Host-enforced one-way clipboard synchronizer for <see cref="ClipboardMode.HostToGuestOnly"/>.
/// Pairs with <c>ManualClipboardSyncEnabled = true</c> on <c>mstscax</c> so automatic bidirectional
/// synchronization is disabled at the RDP client layer: guest-to-host clipboard data is never pulled,
/// while host clipboard updates are pushed one-way to the guest via
/// <see cref="IMsRdpClipboard.SyncLocalClipboardToRemoteSession"/> on the STA UI thread.
/// </summary>
internal sealed partial class HostToGuestClipboardSync : IDisposable
{
    private const uint WmClipboardUpdate = 0x031D;
    private static readonly nint s_hwndMessage = new(-3);
    private static readonly string s_syncClassName = "SandvisorClipboardSyncClass";
    private static readonly ConcurrentDictionary<nint, HostToGuestClipboardSync> s_instancesByHwnd = new();
    private static readonly int[] s_initialSyncRetryDelaysMs = [250, 750, 1500, 3000];
    private static int s_classRegistered;

    private readonly Func<IMsRdpClipboard?> _clipboardProvider;
    private readonly IRailStaDispatcher _staDispatcher;
    private readonly RollingDiagnosticLogger? _diagnosticLogger;
    private readonly CancellationTokenSource _disposeCts = new();

    private nint _listenerHwnd;
    private int _syncPending;
    private bool _syncInProgress;
    private volatile bool _disposed;

    public HostToGuestClipboardSync(
        Func<IMsRdpClipboard?> clipboardProvider,
        IRailStaDispatcher staDispatcher,
        RollingDiagnosticLogger? diagnosticLogger)
    {
        _clipboardProvider = clipboardProvider;
        _staDispatcher = staDispatcher;
        _diagnosticLogger = diagnosticLogger;

        EnsureClassRegistered();
        _listenerHwnd = User32.CreateWindowExW(
            0,
            s_syncClassName,
            string.Empty,
            0,
            0,
            0,
            0,
            0,
            s_hwndMessage,
            nint.Zero,
            DwmAndShellNative.GetModuleHandleW(null),
            nint.Zero);

        if (_listenerHwnd != nint.Zero)
        {
            s_instancesByHwnd[_listenerHwnd] = this;
            _ = AddClipboardFormatListener(_listenerHwnd);
        }
    }

    public void StartInitialSyncWithRetries()
    {
        if (_disposed)
        {
            return;
        }

        if (TrySyncLocalToRemoteOnUiThread())
        {
            return;
        }

        CancellationToken ct = _disposeCts.Token;
        _ = Task.Run(async () =>
        {
            try
            {
                for (int i = 0; i < s_initialSyncRetryDelaysMs.Length; i++)
                {
                    await Task.Delay(s_initialSyncRetryDelaysMs[i], ct).ConfigureAwait(false);
                    if (_disposed || ct.IsCancellationRequested)
                    {
                        return;
                    }

                    bool synced = await _staDispatcher.InvokeAsync(TrySyncLocalToRemoteOnUiThread).ConfigureAwait(false);
                    if (synced)
                    {
                        return;
                    }
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (ObjectDisposedException)
            {
            }
        }, CancellationToken.None);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            _disposeCts.Cancel();
        }
        catch (ObjectDisposedException)
        {
        }

        if (_listenerHwnd != nint.Zero)
        {
            s_instancesByHwnd.TryRemove(_listenerHwnd, out _);
            _ = RemoveClipboardFormatListener(_listenerHwnd);
            _ = User32.DestroyWindow(_listenerHwnd);
            _listenerHwnd = nint.Zero;
        }

        _disposeCts.Dispose();
    }

    private void NotifyHostClipboardChanged()
    {
        if (_disposed)
        {
            return;
        }

        // Coalesce burst updates and marshal COM access safely onto the STA thread
        // (never invoke COM methods re-entrantly inside WndProc).
        if (Interlocked.Exchange(ref _syncPending, 1) == 0)
        {
            _staDispatcher.Post(DrainPendingSyncOnUiThread);
        }
    }

    private void DrainPendingSyncOnUiThread()
    {
        if (_disposed)
        {
            return;
        }

        // Reset BEFORE invoking SyncLocalClipboardToRemoteSession so a host clipboard update
        // arriving mid-sync can re-arm _syncPending and schedule a follow-up push.
        Interlocked.Exchange(ref _syncPending, 0);
        _ = TrySyncLocalToRemoteOnUiThread();
    }

    private bool TrySyncLocalToRemoteOnUiThread()
    {
        if (_disposed || _syncInProgress)
        {
            return false;
        }

        _syncInProgress = true;
        try
        {
            IMsRdpClipboard? clipboard = _clipboardProvider();
            if (clipboard is null || !clipboard.CanSyncLocalClipboardToRemoteSession())
            {
                return false;
            }

            // Strictly one-way host -> guest push; never call SyncRemoteClipboardToLocalSession().
            clipboard.SyncLocalClipboardToRemoteSession();
            return true;
        }
        catch (Exception ex) when (ex is COMException
            or InvalidOperationException
            or InvalidCastException
            or NotImplementedException
            or NotSupportedException)
        {
            _diagnosticLogger?.Debug(
                "RailClipboard",
                $"SyncLocalClipboardToRemoteSession skipped while cliprdr channel settles ({ex.GetType().Name}): {ex.Message}");
            return false;
        }
        finally
        {
            _syncInProgress = false;
        }
    }

    private static void EnsureClassRegistered()
    {
        if (Interlocked.Exchange(ref s_classRegistered, 1) != 0)
        {
            return;
        }

        unsafe
        {
            fixed (char* classNamePtr = s_syncClassName)
            {
                var wc = new WndClassExW
                {
                    Size = (uint)sizeof(WndClassExW),
                    WndProc = &GuardWndProc,
                    Instance = DwmAndShellNative.GetModuleHandleW(null),
                    ClassName = classNamePtr,
                };
                User32.RegisterClassExW(in wc);
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint GuardWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        try
        {
            if (msg == WmClipboardUpdate)
            {
                if (s_instancesByHwnd.TryGetValue(hwnd, out HostToGuestClipboardSync? instance))
                {
                    instance.NotifyHostClipboardChanged();
                }

                return nint.Zero;
            }
        }
        catch
        {
            // Never allow managed exceptions to cross an [UnmanagedCallersOnly] Win32 callback boundary.
        }

        return User32.DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AddClipboardFormatListener(nint hwnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool RemoveClipboardFormatListener(nint hwnd);
}
