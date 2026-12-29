using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

// Only an authorized, write-locked source gets a receipt. Every chunk must be
// acknowledged for this request and destination. Never use the guest reply to
// select a new path, and never recover a failed receipt from a later success.
internal sealed class LaunchTransferReceipt
{
    private readonly string _destination;
    private readonly long _length;
    private long _offset;
    private bool _rejected;

    internal LaunchTransferReceipt(string source, string destination, long length)
    {
        _destination = destination;
        _length = length;
        Container = LaunchContainerInspection.ForPath(source, length);
    }

    internal LaunchContainerInspection? Container { get; }
    internal bool Confirmed { get; private set; }
    internal DateTimeOffset GuestCompletedUtc { get; private set; }

    internal void Accept(GuestControlRequest request, int bytesRead, GuestControlResponse response, string? hostDigest)
    {
        if (_rejected || Confirmed || request.VerifyLaunchDelivery != true
            || !response.Success || string.IsNullOrEmpty(request.RequestId)
            || response.RequestId != request.RequestId || request.FileOffset != _offset
            || !string.Equals(request.DestinationPath, _destination, StringComparison.OrdinalIgnoreCase)
            || !string.Equals(response.ResolvedGuestPath, _destination, StringComparison.OrdinalIgnoreCase)
            || bytesRead < 0 || bytesRead > _length - _offset
            || request.IsFinalChunk != (_offset + bytesRead == _length)
            || (request.IsFinalChunk && (response.TotalFileBytes != _length
                || response.LaunchCompletedUtc.GetValueOrDefault() == default
                || hostDigest is not { Length: 64 }
                || !string.Equals(response.FileSha256, hostDigest, StringComparison.OrdinalIgnoreCase)))
            || (!request.IsFinalChunk && (response.LaunchCompletedUtc is not null
                || response.FileSha256 is not null || response.TotalFileBytes is not null)))
        {
            _rejected = true;
            Confirmed = false;
            GuestCompletedUtc = default;
            return;
        }

        _offset += bytesRead;
        Confirmed = request.IsFinalChunk;
        GuestCompletedUtc = response.LaunchCompletedUtc.GetValueOrDefault();
        if (Confirmed && request.InspectLaunchContainer == true && hostDigest is not null)
        {
            Container?.Accept(request.RequestId, hostDigest, response);
        }
    }
}
