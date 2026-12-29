using System.Diagnostics;
using Avalonia;
using Avalonia.Threading;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// Anti-flash async loading gate for skeleton placeholders.
/// Suppresses false empty states immediately while pending (<see cref="IsPending"/>),
/// reveals skeleton placeholders only when a load exceeds <see cref="ShowDelay"/> (default 120ms),
/// keeps an already-shown skeleton steady for at least <see cref="MinHoldDuration"/> (default 180ms)
/// to avoid single-frame flicker, and marshals state changes FIFO on the Avalonia UI thread.
/// </summary>
public sealed class DelayedSkeletonGate : IDisposable
{
    public static readonly TimeSpan DefaultShowDelay = TimeSpan.FromMilliseconds(120);
    public static readonly TimeSpan DefaultMinHoldDuration = TimeSpan.FromMilliseconds(180);

    private readonly Action _onStateChanged;
    private long _nextToken;
    private long _activeToken;
    private long _skeletonShownAtTicks;
    private CancellationTokenSource? _delayCts;
    private CancellationTokenSource? _holdCts;
    private bool _isPending;
    private bool _isSkeletonVisible;
    private bool _disposed;

    public DelayedSkeletonGate(
        Action onStateChanged,
        TimeSpan? showDelay = null,
        TimeSpan? minHoldDuration = null)
    {
        ArgumentNullException.ThrowIfNull(onStateChanged);

        _onStateChanged = onStateChanged;
        ShowDelay = showDelay ?? DefaultShowDelay;
        MinHoldDuration = minHoldDuration ?? DefaultMinHoldDuration;
    }

    public TimeSpan ShowDelay { get; set; }

    public TimeSpan MinHoldDuration { get; set; }

    public bool IsPending => _isPending;

    public bool IsSkeletonVisible => _isSkeletonVisible;

    /// <summary>
    /// Marks a cold/user-triggered async load as started and returns a monotonic token for <see cref="EndLoad"/>.
    /// If a skeleton is already visible from a superseded load, keeps it visible seamlessly without blinking.
    /// </summary>
    public long BeginLoad()
    {
        if (_disposed)
        {
            return 0;
        }

        long token = Interlocked.Increment(ref _nextToken);
        RunOnUiThread(() => BeginLoadCore(token));
        return token;
    }

    /// <summary>
    /// Completes the load identified by <paramref name="token"/>. Stale, superseded, or post-reset tokens are ignored.
    /// Pass <paramref name="allowMinHold"/> = <c>false</c> on cancellation, error, or navigation mismatch.
    /// </summary>
    public void EndLoad(long token, bool allowMinHold = true)
    {
        if (_disposed || token <= 0)
        {
            return;
        }

        RunOnUiThread(() => EndLoadCore(token, allowMinHold));
    }

    /// <summary>
    /// Immediately cancels all timers, invalidates all in-flight tokens, and clears both loading flags.
    /// </summary>
    public void Reset()
    {
        Interlocked.Increment(ref _nextToken);
        if (_disposed)
        {
            return;
        }

        RunOnUiThread(ResetCore);
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        Interlocked.Increment(ref _nextToken);
        CancelDelayTimer();
        CancelHoldTimer();
        _activeToken = 0;
        _isPending = false;
        _isSkeletonVisible = false;
    }

    private void BeginLoadCore(long token)
    {
        if (_disposed || token < Volatile.Read(ref _nextToken))
        {
            return;
        }

        CancelDelayTimer();
        CancelHoldTimer();
        _activeToken = token;

        bool changed = false;
        if (!_isPending)
        {
            _isPending = true;
            changed = true;
        }

        if (_isSkeletonVisible)
        {
            // Keep an already-visible skeleton steady across overlapping loads (zero blink).
            if (changed)
            {
                _onStateChanged();
            }

            return;
        }

        if (ShowDelay <= TimeSpan.Zero)
        {
            _isSkeletonVisible = true;
            _skeletonShownAtTicks = Stopwatch.GetTimestamp();
            _onStateChanged();
            return;
        }

        if (changed)
        {
            _onStateChanged();
        }

        var cts = new CancellationTokenSource();
        _delayCts = cts;
        _ = RunShowDelayAsync(token, ShowDelay, cts);
    }

    private void EndLoadCore(long token, bool allowMinHold)
    {
        if (_disposed || token != _activeToken)
        {
            return;
        }

        CancelDelayTimer();

        if (!_isSkeletonVisible)
        {
            _activeToken = 0;
            if (_isPending)
            {
                _isPending = false;
                _onStateChanged();
            }

            return;
        }

        TimeSpan remainingHold = TimeSpan.Zero;
        if (allowMinHold && MinHoldDuration > TimeSpan.Zero && _skeletonShownAtTicks > 0)
        {
            TimeSpan elapsed = Stopwatch.GetElapsedTime(_skeletonShownAtTicks);
            if (elapsed < MinHoldDuration)
            {
                remainingHold = MinHoldDuration - elapsed;
            }
        }

        if (remainingHold <= TimeSpan.Zero)
        {
            _activeToken = 0;
            CancelHoldTimer();
            bool changed = _isPending || _isSkeletonVisible;
            _isPending = false;
            _isSkeletonVisible = false;
            if (changed)
            {
                _onStateChanged();
            }

            return;
        }

        CancelHoldTimer();
        var holdCts = new CancellationTokenSource();
        _holdCts = holdCts;
        _ = RunMinHoldReleaseAsync(token, remainingHold, holdCts);
    }

    private void ResetCore()
    {
        if (_disposed)
        {
            return;
        }

        CancelDelayTimer();
        CancelHoldTimer();
        _activeToken = 0;
        bool changed = _isPending || _isSkeletonVisible;
        _isPending = false;
        _isSkeletonVisible = false;
        if (changed)
        {
            _onStateChanged();
        }
    }

    private async Task RunShowDelayAsync(long token, TimeSpan delay, CancellationTokenSource cts)
    {
        try
        {
            await Task.Delay(delay, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (_disposed || cts.IsCancellationRequested)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            if (_disposed || cts.IsCancellationRequested || token != _activeToken || !_isPending)
            {
                return;
            }

            if (ReferenceEquals(_delayCts, cts))
            {
                _delayCts = null;
                cts.Dispose();
            }

            if (!_isSkeletonVisible)
            {
                _isSkeletonVisible = true;
                _skeletonShownAtTicks = Stopwatch.GetTimestamp();
                _onStateChanged();
            }
        });
    }

    private async Task RunMinHoldReleaseAsync(long token, TimeSpan holdDuration, CancellationTokenSource cts)
    {
        try
        {
            await Task.Delay(holdDuration, cts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            return;
        }

        if (_disposed || cts.IsCancellationRequested)
        {
            return;
        }

        RunOnUiThread(() =>
        {
            if (_disposed || cts.IsCancellationRequested || token != _activeToken)
            {
                return;
            }

            if (ReferenceEquals(_holdCts, cts))
            {
                _holdCts = null;
                cts.Dispose();
            }

            _activeToken = 0;
            bool changed = _isPending || _isSkeletonVisible;
            _isPending = false;
            _isSkeletonVisible = false;
            if (changed)
            {
                _onStateChanged();
            }
        });
    }

    private void CancelDelayTimer()
    {
        CancellationTokenSource? cts = _delayCts;
        _delayCts = null;
        if (cts is not null)
        {
            cts.Cancel();
            cts.Dispose();
        }
    }

    private void CancelHoldTimer()
    {
        CancellationTokenSource? cts = _holdCts;
        _holdCts = null;
        if (cts is not null)
        {
            cts.Cancel();
            cts.Dispose();
        }
    }

    private static void RunOnUiThread(Action action)
    {
        if (Application.Current is null || Dispatcher.UIThread.CheckAccess())
        {
            action();
            return;
        }

        Dispatcher.UIThread.Post(action, DispatcherPriority.Normal);
    }
}
