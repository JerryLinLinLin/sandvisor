using System.IO.Pipelines;
using System.Runtime.ExceptionServices;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Turns a guest file transfer, which pushes data, into a stream that the ZIP writer can read from, so the file
/// never has to be staged on the host disk. At most about 1 MiB is buffered in memory.
/// </summary>
internal sealed class GuestFileReadStream : Stream
{
    private const int PauseTransferBytes = 1024 * 1024;
    private const int ResumeTransferBytes = PauseTransferBytes / 2;

    private readonly CancellationTokenSource _transferCts;
    private readonly Pipe _pipe = new(new PipeOptions(
        pauseWriterThreshold: PauseTransferBytes,
        resumeWriterThreshold: ResumeTransferBytes,
        useSynchronizationContext: false));
    private readonly Stream _reader;
    private readonly Task _transferTask;
    private ExceptionDispatchInfo? _transferFailure;
    private bool _isDisposed;

    private GuestFileReadStream(
        Func<Stream, CancellationToken, Task> transferAsync,
        CancellationToken cancellationToken)
    {
        _transferCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _reader = _pipe.Reader.AsStream(leaveOpen: true);
        _transferTask = Task.Run(() => RunTransferAsync(transferAsync), CancellationToken.None);
    }

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>
    /// Starts the transfer and waits until the first data, the end of the file or an error arrives, so a file
    /// that cannot be read at all fails here. Blocks; call it from a dedicated thread.
    /// </summary>
    public static GuestFileReadStream Open(
        Func<Stream, CancellationToken, Task> transferAsync,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(transferAsync);

        var stream = new GuestFileReadStream(transferAsync, cancellationToken);
        try
        {
            ReadResult first = stream._pipe.Reader.ReadAsync(CancellationToken.None).AsTask().GetAwaiter().GetResult();
            stream._pipe.Reader.AdvanceTo(first.Buffer.Start);
            if (first.Buffer.IsEmpty)
            {
                stream._transferFailure?.Throw();
            }

            return stream;
        }
        catch
        {
            stream.Dispose();
            throw;
        }
    }

    public override int Read(Span<byte> buffer)
    {
        int read = _reader.Read(buffer);
        if (read == 0 && !buffer.IsEmpty)
        {
            _transferFailure?.Throw();
        }

        return read;
    }

    public override int Read(byte[] buffer, int offset, int count) => Read(buffer.AsSpan(offset, count));

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        if (disposing && !_isDisposed)
        {
            _isDisposed = true;

            // The reader may stop early (disk full, cancellation) while the transfer waits for space in the pipe.
            _transferCts.Cancel();
            _reader.Dispose();
            _pipe.Reader.Complete();
            _transferTask.GetAwaiter().GetResult();
            _transferCts.Dispose();
        }

        base.Dispose(disposing);
    }

    private async Task RunTransferAsync(Func<Stream, CancellationToken, Task> transferAsync)
    {
        try
        {
            await transferAsync(_pipe.Writer.AsStream(leaveOpen: true), _transferCts.Token).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            // Reported after the data that did arrive. A pipe that completes with an error drops that data.
            _transferFailure = ExceptionDispatchInfo.Capture(ex);
        }

        await _pipe.Writer.CompleteAsync().ConfigureAwait(false);
    }
}
