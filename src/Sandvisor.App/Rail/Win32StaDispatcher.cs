using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Sandvisor.App.Rail;

/// <summary>
/// Minimal STA-thread marshalling contract used by <see cref="RailSessionManager"/> and
/// <see cref="RailWorkerHost"/> so headless RAIL workers run on a pure Win32 message loop
/// without initializing Avalonia, while Full-Desktop workers keep using Avalonia's dispatcher.
/// </summary>
internal interface IRailStaDispatcher
{
    bool CheckAccess();

    void Post(Action action);

    Task InvokeAsync(Action action);

    Task<T> InvokeAsync<T>(Func<T> func);

    void RequestShutdown(int exitCode, Action? onBeforeQuit = null);
}

/// <summary>
/// Pure Win32, zero-Avalonia STA message-pump dispatcher backed by an <c>HWND_MESSAGE</c>
/// window. Coalesces cross-thread wakeups to prevent Windows message-queue overflow, guards
/// against nested COM modal loop re-entrancy inside <c>mstscax</c>, executes pre-quit STA
/// teardown strictly at nesting depth 0 before <c>PostQuitMessage</c>, and cancels any
/// remaining pending <see cref="InvokeAsync"/> callers deterministically on shutdown.
/// </summary>
internal sealed partial class Win32StaDispatcher : IRailStaDispatcher, IDisposable
{
    private readonly record struct WorkItem(Action Execute, Action? Cancel);

    private const uint WmAppWork = 0x8001u;
    private const uint WmAppQuit = 0x8002u;
    private const int ErrorClassAlreadyExists = 1410;
    private const string ControlWindowClassName = "SandvisorRailStaCtrlClass";

    private static readonly nint s_hwndMessage = new(-3);
    private static readonly ConcurrentDictionary<nint, Win32StaDispatcher> s_instancesByHwnd = new();

    private readonly int _staThreadId;
    private readonly ConcurrentQueue<WorkItem> _queue = new();

    private nint _ctrlHwnd;
    private int _wakePosted;
    private int _stopped;
    private int _quitRequested;
    private int _quitExitCode;
    private Action? _onBeforeQuit;
    private bool _isDraining;
    private bool _quitPending;
    private int _disposed;

    public Win32StaDispatcher()
    {
        _staThreadId = Environment.CurrentManagedThreadId;
        EnsureWindowClassRegistered();

        nint hwnd = CreateWindowExW(
            0u,
            ControlWindowClassName,
            string.Empty,
            0u,
            0,
            0,
            0,
            0,
            s_hwndMessage,
            nint.Zero,
            GetModuleHandleW(null),
            nint.Zero);

        if (hwnd == nint.Zero)
        {
            throw new Win32Exception(
                Marshal.GetLastWin32Error(),
                "Failed to create Win32 STA dispatcher control window.");
        }

        _ctrlHwnd = hwnd;
        s_instancesByHwnd[hwnd] = this;
    }

    public bool CheckAccess() => Environment.CurrentManagedThreadId == _staThreadId;

    public void Post(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);
        EnqueueWorkItem(new WorkItem(action, Cancel: null));
    }

    public Task InvokeAsync(Action action)
    {
        ArgumentNullException.ThrowIfNull(action);

        if (Volatile.Read(ref _stopped) != 0)
        {
            return Task.FromCanceled(new CancellationToken(canceled: true));
        }

        var tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        EnqueueWorkItem(new WorkItem(
            Execute: () =>
            {
                try
                {
                    action();
                    tcs.TrySetResult();
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    tcs.TrySetException(ex);
                }
            },
            Cancel: () => tcs.TrySetCanceled()));
        return tcs.Task;
    }

    public Task<T> InvokeAsync<T>(Func<T> func)
    {
        ArgumentNullException.ThrowIfNull(func);

        if (Volatile.Read(ref _stopped) != 0)
        {
            return Task.FromCanceled<T>(new CancellationToken(canceled: true));
        }

        var tcs = new TaskCompletionSource<T>(TaskCreationOptions.RunContinuationsAsynchronously);
        EnqueueWorkItem(new WorkItem(
            Execute: () =>
            {
                try
                {
                    T result = func();
                    tcs.TrySetResult(result);
                }
                catch (Exception ex) when (ex is not OutOfMemoryException)
                {
                    tcs.TrySetException(ex);
                }
            },
            Cancel: () => tcs.TrySetCanceled()));
        return tcs.Task;
    }

    public void RequestShutdown(int exitCode, Action? onBeforeQuit = null)
    {
        if (Interlocked.Exchange(ref _quitRequested, 1) != 0)
        {
            return;
        }

        Volatile.Write(ref _quitExitCode, exitCode);
        _onBeforeQuit = onBeforeQuit;
        Interlocked.MemoryBarrier();

        if (CheckAccess() && _isDraining)
        {
            _quitPending = true;
            return;
        }

        // Always post WmAppQuit asynchronously rather than executing teardown synchronously on
        // CheckAccess() && !_isDraining, because the STA call stack may be inside a mstscax COM
        // callback (e.g., OnDisconnected) or WinEvent hook where tearing down the ActiveX host
        // and calling PostQuitMessage re-entrantly would corrupt cleanup order.
        nint hwnd = Volatile.Read(ref _ctrlHwnd);
        if (hwnd != nint.Zero && PostMessageW(hwnd, WmAppQuit, nuint.Zero, nint.Zero))
        {
            return;
        }

        if (CheckAccess())
        {
            ExecuteQuitOnStaThread();
        }
    }

    public int Run()
    {
        if (!CheckAccess())
        {
            throw new InvalidOperationException("Win32StaDispatcher.Run must be called on its owning STA thread.");
        }

        try
        {
            // Drain any items enqueued before Run() started.
            if (!_queue.IsEmpty)
            {
                DrainQueue();
            }

            while (GetMessageW(out Win32Msg msg, nint.Zero, 0u, 0u) > 0)
            {
                _ = TranslateMessage(in msg);
                _ = DispatchMessageW(in msg);
            }

            return Volatile.Read(ref _quitExitCode);
        }
        finally
        {
            Volatile.Write(ref _stopped, 1);
            Interlocked.MemoryBarrier();
            CancelRemainingQueuedItems();
        }
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        Volatile.Write(ref _stopped, 1);
        Interlocked.MemoryBarrier();
        CancelRemainingQueuedItems();

        nint hwnd = Interlocked.Exchange(ref _ctrlHwnd, nint.Zero);
        if (hwnd != nint.Zero)
        {
            s_instancesByHwnd.TryRemove(hwnd, out _);
            if (IsWindow(hwnd))
            {
                _ = DestroyWindow(hwnd);
            }
        }
    }

    private void EnqueueWorkItem(WorkItem item)
    {
        if (Volatile.Read(ref _stopped) != 0)
        {
            item.Cancel?.Invoke();
            return;
        }

        _queue.Enqueue(item);
        Interlocked.MemoryBarrier();

        if (Volatile.Read(ref _stopped) != 0)
        {
            CancelRemainingQueuedItems();
            return;
        }

        PostWakeIfNeeded();
    }

    private void PostWakeIfNeeded()
    {
        nint hwnd = Volatile.Read(ref _ctrlHwnd);
        if (hwnd == nint.Zero || Volatile.Read(ref _stopped) != 0)
        {
            return;
        }

        if (Interlocked.Exchange(ref _wakePosted, 1) == 0)
        {
            if (!PostMessageW(hwnd, WmAppWork, nuint.Zero, nint.Zero))
            {
                Volatile.Write(ref _wakePosted, 0);
            }
        }
    }

    private void DrainQueue()
    {
        if (_isDraining)
        {
            return;
        }

        _isDraining = true;
        try
        {
            while (Volatile.Read(ref _stopped) == 0)
            {
                Volatile.Write(ref _wakePosted, 0);
                Interlocked.MemoryBarrier();

                bool dequeuedAny = false;
                while (Volatile.Read(ref _stopped) == 0 && _queue.TryDequeue(out WorkItem item))
                {
                    dequeuedAny = true;
                    if (_quitPending)
                    {
                        item.Cancel?.Invoke();
                        continue;
                    }

                    try
                    {
                        item.Execute();
                    }
                    catch (Exception ex) when (ex is not OutOfMemoryException)
                    {
                        // Never allow an uncaught exception from a fire-and-forget Post(Action)
                        // to abort queue draining, strand queued InvokeAsync callers, or bypass _quitPending.
                    }
                }

                if (_quitPending || Volatile.Read(ref _stopped) != 0)
                {
                    break;
                }

                // Loop once more after executing items so any WmAppWork swallowed inside a nested
                // COM modal loop cannot leave _wakePosted stuck at 1 while items await delivery.
                if (!dequeuedAny && _queue.IsEmpty)
                {
                    break;
                }
            }
        }
        finally
        {
            _isDraining = false;

            if (_quitPending && Volatile.Read(ref _stopped) == 0)
            {
                ExecuteQuitOnStaThread();
            }
            else if (!_queue.IsEmpty && Volatile.Read(ref _stopped) == 0)
            {
                PostWakeIfNeeded();
            }
        }
    }

    private void ExecuteQuitOnStaThread()
    {
        if (Interlocked.Exchange(ref _stopped, 1) != 0)
        {
            return;
        }

        Interlocked.MemoryBarrier();
        _quitPending = false;
        CancelRemainingQueuedItems();

        Action? beforeQuit = Interlocked.Exchange(ref _onBeforeQuit, null);
        try
        {
            beforeQuit?.Invoke();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // Ensure PostQuitMessage always executes so the worker exits cleanly.
        }

        CancelRemainingQueuedItems();
        PostQuitMessage(Volatile.Read(ref _quitExitCode));
    }

    private void CancelRemainingQueuedItems()
    {
        while (_queue.TryDequeue(out WorkItem pending))
        {
            pending.Cancel?.Invoke();
        }
    }

    private static unsafe void EnsureWindowClassRegistered()
    {
        fixed (char* classNamePtr = ControlWindowClassName)
        {
            var wc = new WndClassExW
            {
                Size = (uint)sizeof(WndClassExW),
                WndProc = &ControlWndProc,
                Instance = GetModuleHandleW(null),
                ClassName = classNamePtr,
            };

            ushort atom = RegisterClassExW(in wc);
            if (atom == 0)
            {
                int err = Marshal.GetLastWin32Error();
                if (err != ErrorClassAlreadyExists)
                {
                    throw new Win32Exception(err, "Failed to register SandvisorRailStaCtrlClass.");
                }
            }
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint ControlWndProc(nint hwnd, uint msg, nuint wParam, nint lParam)
    {
        try
        {
            if (s_instancesByHwnd.TryGetValue(hwnd, out Win32StaDispatcher? dispatcher))
            {
                if (msg == WmAppWork)
                {
                    dispatcher.DrainQueue();
                    return nint.Zero;
                }

                if (msg == WmAppQuit)
                {
                    if (dispatcher._isDraining)
                    {
                        dispatcher._quitPending = true;
                    }
                    else
                    {
                        dispatcher.ExecuteQuitOnStaThread();
                    }

                    return nint.Zero;
                }
            }
        }
        catch
        {
            // Never allow managed exceptions to cross an [UnmanagedCallersOnly] Win32 callback boundary.
        }

        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Win32Msg
    {
        public nint Hwnd;
        public uint Message;
        public nuint WParam;
        public nint LParam;
        public uint Time;
        public Win32Point Pt;
        public uint LPrivate;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct WndClassExW
    {
        public uint Size;
        public uint Style;
        public delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nint> WndProc;
        public int ClassExtra;
        public int WindowExtra;
        public nint Instance;
        public nint Icon;
        public nint Cursor;
        public nint Background;
        public char* MenuName;
        public char* ClassName;
        public nint IconSmall;
    }

    [LibraryImport("user32.dll", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint CreateWindowExW(
        uint dwExStyle,
        string lpClassName,
        string lpWindowName,
        uint dwStyle,
        int x,
        int y,
        int nWidth,
        int nHeight,
        nint hWndParent,
        nint hMenu,
        nint hInstance,
        nint lpParam);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial ushort RegisterClassExW(in WndClassExW lpwcx);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DefWindowProcW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyWindow(nint hWnd);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsWindow(nint hWnd);

    [LibraryImport("user32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PostMessageW(nint hWnd, uint msg, nuint wParam, nint lParam);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial int GetMessageW(out Win32Msg lpMsg, nint hWnd, uint wMsgFilterMin, uint wMsgFilterMax);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool TranslateMessage(in Win32Msg lpMsg);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint DispatchMessageW(in Win32Msg lpMsg);

    [LibraryImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial void PostQuitMessage(int nExitCode);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial nint GetModuleHandleW(string? lpModuleName);
}
