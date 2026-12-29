using System.Security.Cryptography;
using Sandvisor.Core.Models;

namespace Sandvisor.GuestAgent.Services;

// Scoped to the existing connection's open stream dictionary. No global hash
// state, reread by path, or buffering of a whole file. Abort/disconnect releases
// the incremental digest with the same stream as normal completion.
internal sealed class GuestLaunchWriteStream : FileStream
{
    private IncrementalHash? _hash;
    private long _written;
    private bool _invalid;

    private GuestLaunchWriteStream(string path)
        : base(path, FileMode.Create, FileAccess.Write, FileShare.None, 65536, FileOptions.Asynchronous)
    {
    }

    internal static FileStream Open(string path, GuestControlRequest request)
    {
        if (request.VerifyLaunchDelivery == true && request.FileOffset == 0)
        {
            const int SharingViolation = unchecked((int)0x80070020);
            try
            {
                return new GuestLaunchWriteStream(path);
            }
            catch (IOException ex) when (ex.HResult == SharingViolation)
            {
                // An existing reader can permit the ordinary write but preclude
                // a trustworthy completion boundary. Omit the receipt in that case.
            }
        }

        FileMode mode = request.FileOffset == 0 ? FileMode.Create : FileMode.OpenOrCreate;
        return new FileStream(path, mode, FileAccess.Write, FileShare.Read, 65536, FileOptions.Asynchronous);
    }

    internal void RecordChunk(GuestControlRequest request, ReadOnlySpan<byte> payload)
    {
        if (_invalid || request.VerifyLaunchDelivery != true || request.FileOffset != _written
            || Position != _written + payload.Length)
        {
            _invalid = true;
            return;
        }

        try
        {
            _hash ??= IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            _hash.AppendData(payload);
            _written += payload.Length;
        }
        catch (CryptographicException)
        {
            _invalid = true;
        }
    }

    internal string? Complete()
    {
        if (_invalid || _hash is null || _written != Length)
        {
            return null;
        }

        try
        {
            return Convert.ToHexStringLower(_hash.GetHashAndReset());
        }
        catch (CryptographicException)
        {
            return null;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _hash?.Dispose();
            _hash = null;
        }

        base.Dispose(disposing);
    }
}
