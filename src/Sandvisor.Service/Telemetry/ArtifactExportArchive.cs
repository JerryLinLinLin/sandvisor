using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Collects the files of one artifact export and streams them into a password-protected ZIP. Sources are opened
/// one at a time while the archive is written; their plain content stays in memory.
/// </summary>
internal sealed class ArtifactExportArchive(
    string sandboxId,
    string sandboxName,
    long maxFileBytes,
    long maxTotalBytes,
    Action<string, Exception> onReadFailed)
{
    private const long MinBudgetChargeBytes = 4L * 1024L;
    private const int MaxManifestSkippedEntries = 200;
    private const int ErrorVirusInfected = unchecked((int)0x800700E1);
    private const int ErrorVirusDeleted = unchecked((int)0x800700E2);

    private static readonly UTF8Encoding s_utf8NoBom = new(encoderShouldEmitUTF8Identifier: false);

    private readonly List<Candidate> _candidates = [];
    private readonly List<ExportedFile> _exportedFiles = [];
    private readonly List<string> _skippedEntries = [];
    private int _omittedSkippedCount;
    private long _remainingBytes = maxTotalBytes;

    /// <summary>Files that will be tried when the archive is written.</summary>
    public int CandidateCount => _candidates.Count;

    /// <summary>Files stored with their full content.</summary>
    public int CompleteFileCount { get; private set; }

    public int SkippedCount => _skippedEntries.Count + _omittedSkippedCount;

    /// <summary>At least one file is missing or unreadable in a way that points to host security software.</summary>
    public bool MayBeBlockedByHostSecurity { get; private set; }

    /// <param name="guestPath">Path shown in the manifest.</param>
    /// <param name="sizeHint">Expected size, or 0 when unknown.</param>
    /// <param name="timestampUtc">Time of the file.</param>
    /// <param name="open">Opens the content. The argument is the largest size that is still allowed.</param>
    public void Add(string guestPath, long sizeHint, DateTimeOffset timestampUtc, Func<long, Stream> open)
    {
        string leafName = Path.GetFileName(guestPath.Replace('/', '\\'));
        if (string.IsNullOrWhiteSpace(leafName))
        {
            leafName = "artifact.bin";
        }

        string entryName = string.Create(
            CultureInfo.InvariantCulture,
            $"files/{_candidates.Count + 1:D3}_{SandboxTelemetryCoordinator.SanitizeFileName(leafName)}.artifact");
        _candidates.Add(new Candidate(_candidates.Count + 1, entryName, guestPath, sizeHint, timestampUtc, open));
    }

    public void Skip(string guestPath, string reason, bool mayBeBlockedByHostSecurity = false)
    {
        MayBeBlockedByHostSecurity |= mayBeBlockedByHostSecurity;
        if (_skippedEntries.Count < MaxManifestSkippedEntries)
        {
            _skippedEntries.Add($"{guestPath} ({reason})");
        }
        else
        {
            _omittedSkippedCount++;
        }
    }

    /// <summary>Writes the archive. Blocks until it is complete; call it from a dedicated thread.</summary>
    public void Write(Stream output, Action<int> onWriting, CancellationToken cancellationToken)
    {
        List<EncryptedZipEntry> entries = new(_candidates.Count + 1);
        foreach (Candidate candidate in _candidates)
        {
            entries.Add(new EncryptedZipEntry(
                candidate.EntryName,
                candidate.SizeHint,
                candidate.TimestampUtc,
                () => OpenCandidate(candidate)));
        }

        // Last on purpose: it lists the hashes and read errors that are only known after the files were streamed.
        entries.Add(new EncryptedZipEntry("manifest.txt", 0, DateTimeOffset.UtcNow, CreateManifest));
        EncryptedZipWriter.Write(output, ArtifactArchiveFormat.Password, entries, onWriting, cancellationToken);
    }

    /// <summary>Errors of a single source. They leave the file out and do not stop the export.</summary>
    private static bool IsSourceFailure(Exception exception) => exception is IOException
        or InvalidDataException
        or TimeoutException
        or InvalidOperationException
        or UnauthorizedAccessException
        or ArgumentException
        or NotSupportedException;

    private SourceStream? OpenCandidate(Candidate candidate)
    {
        if (_remainingBytes <= 0)
        {
            Skip(candidate.GuestPath, "Exceeded artifact batch size limit");
            return null;
        }

        long limit = Math.Min(maxFileBytes, _remainingBytes);
        try
        {
            return new SourceStream(candidate.Open(limit), limit, source => FinishCandidate(candidate, source));
        }
        catch (Exception ex) when (IsSourceFailure(ex))
        {
            RecordReadFailure(candidate.GuestPath, ex);
            return null;
        }
    }

    private void FinishCandidate(Candidate candidate, SourceStream source)
    {
        _remainingBytes = Math.Max(0L, _remainingBytes - Math.Max(MinBudgetChargeBytes, source.BytesRead));
        if (source.Failure is null)
        {
            CompleteFileCount++;
        }
        else
        {
            RecordReadFailure(candidate.GuestPath, source.Failure);
        }

        _exportedFiles.Add(new ExportedFile(candidate, source.BytesRead, source.GetSha256Hex(), source.Failure?.Message));
    }

    private void RecordReadFailure(string guestPath, Exception exception)
    {
        onReadFailed(guestPath, exception);
        Skip(
            guestPath,
            exception.Message,
            mayBeBlockedByHostSecurity: exception.HResult is ErrorVirusInfected or ErrorVirusDeleted);
    }

    private MemoryStream CreateManifest()
    {
        var content = new MemoryStream();
        using (var writer = new StreamWriter(content, s_utf8NoBom, bufferSize: 16384, leaveOpen: true))
        {
            // Guest-controlled text is sanitized so it cannot forge manifest lines.
            writer.WriteLine("Sandvisor Extracted Artifacts Manifest");
            writer.WriteLine("======================================");
            writer.WriteLine($"SandboxId: {DiagnosticExceptionFormatter.SanitizeInlineText(sandboxId)}");
            writer.WriteLine($"SandboxName: {DiagnosticExceptionFormatter.SanitizeInlineText(sandboxName)}");
            writer.WriteLine(string.Create(CultureInfo.InvariantCulture, $"ExportedAtUtc: {DateTimeOffset.UtcNow:O}"));
            writer.WriteLine(string.Create(CultureInfo.InvariantCulture, $"ExtractedCount: {CompleteFileCount}"));
            writer.WriteLine("Note: Files may contain live malware. They are stored with a .artifact suffix to prevent accidental host execution.");
            writer.WriteLine();

            foreach (ExportedFile file in _exportedFiles)
            {
                writer.WriteLine(string.Create(
                    CultureInfo.InvariantCulture,
                    $"[{file.Source.Index:D3}] {DiagnosticExceptionFormatter.SanitizeInlineText(file.Source.EntryName)}"));
                writer.WriteLine($"  OriginalGuestPath: {DiagnosticExceptionFormatter.SanitizeInlineText(file.Source.GuestPath)}");
                writer.WriteLine(string.Create(CultureInfo.InvariantCulture, $"  SizeBytes: {file.SizeBytes}"));
                writer.WriteLine($"  Sha256: {file.Sha256}");
                writer.WriteLine(string.Create(CultureInfo.InvariantCulture, $"  TimestampUtc: {file.Source.TimestampUtc:O}"));
                if (file.ReadError is not null)
                {
                    writer.WriteLine($"  Status: INCOMPLETE ({DiagnosticExceptionFormatter.SanitizeInlineText(file.ReadError)})");
                }

                writer.WriteLine();
            }

            if (_skippedEntries.Count > 0)
            {
                writer.WriteLine("Skipped Paths");
                writer.WriteLine("-------------");
                foreach (string entry in _skippedEntries)
                {
                    writer.WriteLine($"- {DiagnosticExceptionFormatter.SanitizeInlineText(entry)}");
                }

                if (_omittedSkippedCount > 0)
                {
                    writer.WriteLine(string.Create(
                        CultureInfo.InvariantCulture,
                        $"... and {_omittedSkippedCount} additional skipped path(s) omitted."));
                }
            }
        }

        content.Position = 0;
        return content;
    }

    private sealed record Candidate(
        int Index,
        string EntryName,
        string GuestPath,
        long SizeHint,
        DateTimeOffset TimestampUtc,
        Func<long, Stream> Open);

    private sealed record ExportedFile(Candidate Source, long SizeBytes, string Sha256, string? ReadError);

    /// <summary>
    /// Hashes and counts what the ZIP writer reads. A source that fails midway ends early, because an error
    /// returned to 7-Zip would abort the whole archive.
    /// </summary>
    private sealed class SourceStream(Stream inner, long maxBytes, Action<SourceStream> onFinished) : Stream
    {
        private readonly IncrementalHash _hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        private bool _hasEnded;
        private bool _isDisposed;

        public long BytesRead { get; private set; }

        public Exception? Failure { get; private set; }

        public override bool CanRead => true;

        public override bool CanSeek => false;

        public override bool CanWrite => false;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public string GetSha256Hex() => Convert.ToHexStringLower(_hash.GetCurrentHash());

        public override int Read(Span<byte> buffer)
        {
            if (_hasEnded || buffer.IsEmpty)
            {
                return 0;
            }

            int read;
            try
            {
                read = inner.Read(buffer);
                if (BytesRead + read > maxBytes)
                {
                    throw new IOException($"The file exceeds the maximum allowed extraction limit ({maxBytes} bytes).");
                }
            }
            catch (Exception ex) when (IsSourceFailure(ex))
            {
                Failure = ex;
                read = 0;
            }

            _hasEnded = read == 0;
            BytesRead += read;
            _hash.AppendData(buffer[..read]);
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
                inner.Dispose();
                onFinished(this);
                _hash.Dispose();
            }

            base.Dispose(disposing);
        }
    }
}
