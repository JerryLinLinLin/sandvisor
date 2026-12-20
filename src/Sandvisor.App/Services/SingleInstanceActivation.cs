using System.ComponentModel;
using System.IO.Pipes;
using System.Security.Principal;
using System.Text.Json;
using Sandvisor.App.Tray;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.App.Services;

/// <summary>
/// Per-user SID-authenticated Named Pipe listener and forwarder for single-instance
/// <c>Sandvisor.App</c> activation (<c>--attach</c>, <c>--choose</c>, or window focus).
/// </summary>
public sealed class SingleInstanceActivationServer : IDisposable
{
    private const int ForwardConnectTimeoutMs = 1500;

    private readonly string _pipeName;
    private readonly SecurityIdentifier _currentUserSid;
    private readonly CancellationTokenSource _cts = new();
    private readonly object _handlerSync = new();
    private readonly Queue<IReadOnlyList<string>> _bufferedActivations = new();
    private readonly Task _listenTask;
    private Action<IReadOnlyList<string>>? _activationHandler;
    private bool _disposed;

    public event Action<IReadOnlyList<string>>? ActivationReceived
    {
        add
        {
            if (value is not null)
            {
                AttachHandler(value);
            }
        }
        remove
        {
            if (value is not null)
            {
                DetachHandler(value);
            }
        }
    }

    public SingleInstanceActivationServer(string pipeName, SecurityIdentifier currentUserSid)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(pipeName);
        ArgumentNullException.ThrowIfNull(currentUserSid);

        _pipeName = pipeName;
        _currentUserSid = currentUserSid;
        _listenTask = Task.Run(() => ListenLoopAsync(_cts.Token));
    }

    public void AttachHandler(Action<IReadOnlyList<string>> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);

        List<IReadOnlyList<string>>? pending = null;
        lock (_handlerSync)
        {
            _activationHandler += handler;
            if (_bufferedActivations.Count > 0)
            {
                pending = new List<IReadOnlyList<string>>(_bufferedActivations.Count);
                while (_bufferedActivations.Count > 0)
                {
                    pending.Add(_bufferedActivations.Dequeue());
                }
            }
        }

        if (pending is not null)
        {
            for (int i = 0; i < pending.Count; i++)
            {
                handler(pending[i]);
            }
        }
    }

    public void DetachHandler(Action<IReadOnlyList<string>> handler)
    {
        ArgumentNullException.ThrowIfNull(handler);
        lock (_handlerSync)
        {
            _activationHandler -= handler;
        }
    }

    public static string BuildPerUserPipeName(string currentUserSid)
    {
        return $"{SandvisorConstants.AppActivationPipePrefix}{currentUserSid}";
    }

    public static bool TryForwardToExistingInstance(string pipeName, IReadOnlyList<string> args)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(
                ".",
                pipeName,
                PipeDirection.InOut,
                PipeOptions.None,
                TokenImpersonationLevel.Identification);

            pipe.Connect(ForwardConnectTimeoutMs);
            if (!TrayDaemonHost.IsPureTrayFlagOnly(args))
            {
                _ = ForegroundWindowHelper.TryAllowSetForegroundWindowForPipeServer(pipe.SafePipeHandle);
            }

            var payload = new AppActivationMessage(args);
            IpcFraming.SendAsync(
                pipe,
                payload,
                SandvisorIpcJsonContext.Default.AppActivationMessage,
                CancellationToken.None).AsTask().GetAwaiter().GetResult();
            pipe.Flush();
            pipe.WaitForPipeDrain();
            return true;
        }
        catch (Exception ex) when (ex is TimeoutException or IOException or UnauthorizedAccessException)
        {
            return false;
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _cts.Cancel();
        try
        {
            _listenTask.Wait(TimeSpan.FromMilliseconds(500));
        }
        catch (AggregateException)
        {
        }

        _cts.Dispose();
    }

    private async Task ListenLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            NamedPipeServerStream? serverPipe = null;
            try
            {
                serverPipe = PipeSecurityHelper.CreateAuthenticatedServerPipe(
                    _pipeName,
                    _currentUserSid,
                    maxNumberOfServerInstances: 4);
                await serverPipe.WaitForConnectionAsync(cancellationToken).ConfigureAwait(false);

                _ = PipeSecurityHelper.VerifyClientCaller(serverPipe, _currentUserSid);
                AppActivationMessage? message = await IpcFraming.ReceiveAsync(
                    serverPipe,
                    SandvisorIpcJsonContext.Default.AppActivationMessage,
                    cancellationToken).ConfigureAwait(false);

                if (message is not null)
                {
                    DispatchOrBufferActivation(message.Arguments ?? []);
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Win32Exception or JsonException or InvalidDataException)
            {
                // Ignore malformed or rejected client connection and continue listening.
            }
            finally
            {
                if (serverPipe is not null)
                {
                    await serverPipe.DisposeAsync().ConfigureAwait(false);
                }
            }
        }
    }

    private void DispatchOrBufferActivation(IReadOnlyList<string> arguments)
    {
        Action<IReadOnlyList<string>>? handler;
        lock (_handlerSync)
        {
            handler = _activationHandler;
            if (handler is null)
            {
                _bufferedActivations.Enqueue(arguments);
                return;
            }
        }

        handler(arguments);
    }
}
