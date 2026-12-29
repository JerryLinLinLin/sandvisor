using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using System.Text;
using Sandvisor.Core.Protocols;
using Sandvisor.GuestAgent.WinFsp;

namespace Sandvisor.Tests.Helpers;

internal sealed class LoopbackTcpEchoServer : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private readonly ConcurrentDictionary<long, Task> _clientTasks = new();
    private readonly Task _acceptLoop;
    private long _nextClientId;

    public LoopbackTcpEchoServer()
    {
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(() => AcceptLoopAsync(_cts.Token), CancellationToken.None);
    }

    public int Port { get; }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync().ConfigureAwait(false);
        _listener.Stop();

        try
        {
            await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // Best-effort wait on loopback echo accept loop exit.
        }

        Task[] pendingClients = [.. _clientTasks.Values];
        if (pendingClients.Length > 0)
        {
            try
            {
                await Task.WhenAll(pendingClients).WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                // Best-effort wait on loopback echo client handlers.
            }
        }

        _listener.Dispose();
        _cts.Dispose();
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }

            long clientId = Interlocked.Increment(ref _nextClientId);
            Task clientTask = Task.Run(
                () => EchoClientAsync(clientId, client, cancellationToken),
                CancellationToken.None);

            if (!clientTask.IsCompleted)
            {
                _clientTasks[clientId] = clientTask;
                if (clientTask.IsCompleted)
                {
                    _clientTasks.TryRemove(clientId, out _);
                }
            }
        }
    }

    private async Task EchoClientAsync(long clientId, TcpClient client, CancellationToken cancellationToken)
    {
        try
        {
            using (client)
            {
                client.NoDelay = true;
                NetworkStream stream = client.GetStream();
                byte[] buffer = new byte[16_384];
                while (true)
                {
                    int bytesRead = await stream.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
                    if (bytesRead == 0)
                    {
                        break;
                    }

                    await stream.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
                }

                client.Client.Shutdown(SocketShutdown.Send);
            }
        }
        catch (OperationCanceledException)
        {
            // Expected during teardown.
        }
        catch (IOException)
        {
            // Client disconnected or reset.
        }
        catch (SocketException)
        {
            // Client disconnected or reset.
        }
        catch (ObjectDisposedException)
        {
            // Disposed during shutdown.
        }
        finally
        {
            _clientTasks.TryRemove(clientId, out _);
        }
    }
}

internal sealed class LoopbackUdpEchoServer : IAsyncDisposable
{
    private readonly UdpClient _udpClient;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _receiveLoop;

    public LoopbackUdpEchoServer()
    {
        _udpClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        Port = ((IPEndPoint)_udpClient.Client.LocalEndPoint!).Port;
        _receiveLoop = Task.Run(() => ReceiveLoopAsync(_cts.Token), CancellationToken.None);
    }

    public int Port { get; }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync().ConfigureAwait(false);
        _udpClient.Dispose();

        try
        {
            await _receiveLoop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // Best-effort wait on UDP echo loop exit.
        }

        _cts.Dispose();
    }

    private async Task ReceiveLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult received = await _udpClient
                    .ReceiveAsync(cancellationToken)
                    .ConfigureAwait(false);

                _ = await _udpClient
                    .SendAsync(received.Buffer, received.RemoteEndPoint, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
            }
        }
    }
}

internal sealed class LoopbackDnsStubServer : IAsyncDisposable
{
    private readonly UdpClient _udpClient;
    private readonly CancellationTokenSource _cts = new();
    private readonly TaskCompletionSource<byte[]> _firstQueryTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
    private readonly Task _receiveLoop;

    public LoopbackDnsStubServer()
    {
        _udpClient = new UdpClient(new IPEndPoint(IPAddress.Loopback, 0));
        Port = ((IPEndPoint)_udpClient.Client.LocalEndPoint!).Port;
        _receiveLoop = Task.Run(() => ReceiveLoopAsync(_cts.Token), CancellationToken.None);
    }

    public int Port { get; }

    public Task<byte[]> FirstQueryReceived => _firstQueryTcs.Task;

    public static byte[] BuildExpectedResponse(ReadOnlySpan<byte> query)
    {
        byte[] response = new byte[query.Length + 16];
        query.CopyTo(response);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(2, 2), 0x8180);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(6, 2), 1);

        int answerOffset = query.Length;
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset, 2), 0xC00C);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset + 2, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset + 4, 2), 1);
        BinaryPrimitives.WriteUInt32BigEndian(response.AsSpan(answerOffset + 6, 4), 60u);
        BinaryPrimitives.WriteUInt16BigEndian(response.AsSpan(answerOffset + 10, 2), 4);
        response[answerOffset + 12] = 93;
        response[answerOffset + 13] = 184;
        response[answerOffset + 14] = 216;
        response[answerOffset + 15] = 34;
        return response;
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync().ConfigureAwait(false);
        _udpClient.Dispose();

        try
        {
            await _receiveLoop.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
            // Best-effort wait on DNS stub loop exit.
        }

        _cts.Dispose();
    }

    private async Task ReceiveLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            try
            {
                UdpReceiveResult received = await _udpClient
                    .ReceiveAsync(cancellationToken)
                    .ConfigureAwait(false);

                byte[] query = received.Buffer;
                _ = _firstQueryTcs.TrySetResult(query);

                byte[] response = BuildExpectedResponse(query);
                _ = await _udpClient
                    .SendAsync(response, received.RemoteEndPoint, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    break;
                }
            }
        }
    }
}

internal sealed class LoopbackPlan9Session : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _serverCts;
    private readonly Task _serverTask;
    private readonly TcpClient _clientTcp;

    private LoopbackPlan9Session(
        TcpListener listener,
        CancellationTokenSource serverCts,
        Task serverTask,
        TcpClient clientTcp,
        Plan9Client client)
    {
        _listener = listener;
        _serverCts = serverCts;
        _serverTask = serverTask;
        _clientTcp = clientTcp;
        Client = client;
    }

    public Plan9Client Client { get; }

    public static async Task<LoopbackPlan9Session> StartAsync(
        string rootDirectory,
        bool readOnly,
        string? expectedShareName,
        CancellationToken cancellationToken)
    {
        var server = new Plan9LocalServer(rootDirectory, readOnly, expectedShareName);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serverCts = new CancellationTokenSource();

        Task serverTask = Task.Run(
            async () =>
            {
                try
                {
                    using TcpClient accepted = await listener.AcceptTcpClientAsync(serverCts.Token)
                        .ConfigureAwait(false);
                    accepted.NoDelay = true;
                    using NetworkStream serverStream = accepted.GetStream();
                    await server.ServeAsync(serverStream, serverCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
                catch (IOException)
                {
                }
                catch (SocketException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
            },
            CancellationToken.None);

        var clientTcp = new TcpClient { NoDelay = true };
        try
        {
            await clientTcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken).ConfigureAwait(false);
            var client = new Plan9Client(clientTcp.GetStream(), leaveOpen: false);
            return new LoopbackPlan9Session(listener, serverCts, serverTask, clientTcp, client);
        }
        catch
        {
            clientTcp.Dispose();
            await serverCts.CancelAsync().ConfigureAwait(false);
            listener.Stop();
            listener.Dispose();
            serverCts.Dispose();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await Client.DisposeAsync().ConfigureAwait(false);
        _clientTcp.Dispose();
        await _serverCts.CancelAsync().ConfigureAwait(false);
        _listener.Stop();

        try
        {
            await _serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
        }

        _listener.Dispose();
        _serverCts.Dispose();
    }
}

internal sealed class LoopbackPlan9HostSession : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _serverCts;
    private readonly Task _serverTask;
    private readonly TcpClient _clientTcp;

    private LoopbackPlan9HostSession(
        TcpListener listener,
        CancellationTokenSource serverCts,
        Task serverTask,
        TcpClient clientTcp,
        Plan9WinFspHost host)
    {
        _listener = listener;
        _serverCts = serverCts;
        _serverTask = serverTask;
        _clientTcp = clientTcp;
        Host = host;
    }

    public Plan9WinFspHost Host { get; }

    public static async Task<LoopbackPlan9HostSession> StartAsync(
        string rootDirectory,
        string shareAccessName,
        string mountPoint,
        bool readOnly,
        CancellationToken cancellationToken)
    {
        var server = new Plan9LocalServer(rootDirectory, readOnly, shareAccessName);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();

        int port = ((IPEndPoint)listener.LocalEndpoint).Port;
        var serverCts = new CancellationTokenSource();

        Task serverTask = Task.Run(
            async () =>
            {
                try
                {
                    using TcpClient accepted = await listener.AcceptTcpClientAsync(serverCts.Token)
                        .ConfigureAwait(false);
                    accepted.NoDelay = true;
                    using NetworkStream serverStream = accepted.GetStream();
                    await server.ServeAsync(serverStream, serverCts.Token).ConfigureAwait(false);
                }
                catch (OperationCanceledException)
                {
                }
                catch (IOException)
                {
                }
                catch (SocketException)
                {
                }
                catch (ObjectDisposedException)
                {
                }
            },
            CancellationToken.None);

        var clientTcp = new TcpClient { NoDelay = true };
        try
        {
            await clientTcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken).ConfigureAwait(false);
            Plan9WinFspHost host = await Plan9WinFspHost.ConnectAsync(
                clientTcp.GetStream(),
                shareAccessName,
                mountPoint,
                readOnly,
                leaveStreamOpen: false,
                cancellationToken: cancellationToken).ConfigureAwait(false);

            return new LoopbackPlan9HostSession(listener, serverCts, serverTask, clientTcp, host);
        }
        catch
        {
            clientTcp.Dispose();
            await serverCts.CancelAsync().ConfigureAwait(false);
            listener.Stop();
            listener.Dispose();
            serverCts.Dispose();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await Host.DisposeAsync().ConfigureAwait(false);
        _clientTcp.Dispose();
        await _serverCts.CancelAsync().ConfigureAwait(false);
        _listener.Stop();

        try
        {
            await _serverTask.WaitAsync(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
        }
        catch (TimeoutException)
        {
        }

        _listener.Dispose();
        _serverCts.Dispose();
    }
}

internal sealed class LoopbackHttpFileServer : IAsyncDisposable
{
    private readonly ConcurrentDictionary<string, (byte[] Body, string ContentType, string? ETag)> _routes;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _cts = new();
    private Task? _acceptLoop;

    public LoopbackHttpFileServer(Dictionary<string, (byte[] Body, string ContentType, string? ETag)> routes)
    {
        _routes = new ConcurrentDictionary<string, (byte[] Body, string ContentType, string? ETag)>(routes, StringComparer.OrdinalIgnoreCase);
        _listener = new TcpListener(IPAddress.Loopback, 0);
    }

    public string BaseUrl { get; private set; } = string.Empty;

    public Func<string, CancellationToken, Task>? OnRequestAsync { get; set; }

    public void SetRoute(string path, (byte[] Body, string ContentType, string? ETag) route) => _routes[path] = route;

    public void Start()
    {
        _listener.Start();
        int port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        BaseUrl = $"http://127.0.0.1:{port}/";
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    public async ValueTask DisposeAsync()
    {
        await _cts.CancelAsync();
        _listener.Stop();
        if (_acceptLoop is not null)
        {
            try
            {
                await _acceptLoop;
            }
            catch (Exception)
            {
            }
        }

        _cts.Dispose();
    }

    private async Task AcceptLoopAsync()
    {
        while (!_cts.IsCancellationRequested)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync(_cts.Token);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (SocketException)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }

            _ = HandleClientAsync(client);
        }
    }

    private async Task HandleClientAsync(TcpClient client)
    {
        using (client)
        using (NetworkStream stream = client.GetStream())
        using (var reader = new StreamReader(stream, Encoding.ASCII, leaveOpen: true))
        {
            string? requestLine = await reader.ReadLineAsync();
            if (string.IsNullOrWhiteSpace(requestLine))
            {
                return;
            }

            string[] parts = requestLine.Split(' ');
            string path = parts.Length >= 2 ? parts[1] : "/";
            string? ifNoneMatch = null;
            while (true)
            {
                string? header = await reader.ReadLineAsync();
                if (string.IsNullOrEmpty(header))
                {
                    break;
                }

                if (header.StartsWith("If-None-Match:", StringComparison.OrdinalIgnoreCase))
                {
                    ifNoneMatch = header["If-None-Match:".Length..].Trim();
                }
            }

            Func<string, CancellationToken, Task>? onRequestAsync = OnRequestAsync;
            if (onRequestAsync is not null)
            {
                try
                {
                    await onRequestAsync(path, _cts.Token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }
            }

            if (!_routes.TryGetValue(path, out (byte[] Body, string ContentType, string? ETag) route))
            {
                byte[] notFound = Encoding.ASCII.GetBytes("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                await stream.WriteAsync(notFound);
                return;
            }

            if (!string.IsNullOrEmpty(route.ETag)
                && !string.IsNullOrEmpty(ifNoneMatch)
                && string.Equals(ifNoneMatch, route.ETag, StringComparison.Ordinal))
            {
                string headerText = $"HTTP/1.1 304 Not Modified\r\nETag: {route.ETag}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                await stream.WriteAsync(Encoding.ASCII.GetBytes(headerText));
                return;
            }

            var sb = new StringBuilder();
            sb.Append("HTTP/1.1 200 OK\r\n");
            sb.Append(CultureInfo.InvariantCulture, $"Content-Type: {route.ContentType}\r\n");
            if (!string.IsNullOrEmpty(route.ETag))
            {
                sb.Append(CultureInfo.InvariantCulture, $"ETag: {route.ETag}\r\n");
            }

            sb.Append(CultureInfo.InvariantCulture, $"Content-Length: {route.Body.Length}\r\n");
            sb.Append("Connection: close\r\n\r\n");
            await stream.WriteAsync(Encoding.ASCII.GetBytes(sb.ToString()));
            await stream.WriteAsync(route.Body);
        }
    }
}
