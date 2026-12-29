using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

/// <summary>
/// One authorized launch copy. The host selects candidates by extension only.
/// No guest-supplied paths, member names or document contents enter detection.
/// </summary>
internal sealed class LaunchContainerInspection
{
    private readonly long _length;
    private readonly bool _expectsOffice;

    private LaunchContainerInspection(long length, bool expectsOffice)
    {
        _length = length;
        _expectsOffice = expectsOffice;
        Result = new LaunchContainerEvidence(
            LaunchContainerKind.Unknown,
            length > LaunchContainerEvidence.MaxInputBytes
                ? LaunchContainerStatus.LimitExceeded
                : LaunchContainerStatus.Unavailable);
    }

    internal LaunchContainerEvidence Result { get; private set; }

    internal static LaunchContainerInspection? ForPath(string path, long length) =>
        LaunchHeaderInspection.SuffixFor(path) switch
        {
            LaunchSuffixHint.OfficeOpenXml or LaunchSuffixHint.OfficeMacroEnabled =>
                new LaunchContainerInspection(length, expectsOffice: true),
            LaunchSuffixHint.Zip or LaunchSuffixHint.Pdf => new LaunchContainerInspection(length, expectsOffice: false),
            _ => null,
        };

    internal bool ShouldInspect(long offset, int bytesRead, bool isFinal) =>
        isFinal && offset == 0 && bytesRead == _length && bytesRead <= LaunchContainerEvidence.MaxInputBytes;

    internal void Accept(string requestId, string sha256, GuestControlResponse response)
    {
        // Bind the reply to this transfer, never to a subsequent read of the destination.
        // A compromised guest can still fabricate these observations.
        if (!response.Success || response.RequestId != requestId || response.TotalFileBytes != _length
            || response.FileSha256 != sha256 || response.LaunchContainer is not { } evidence
            || _length > LaunchContainerEvidence.MaxInputBytes || !IsConsistent(evidence))
        {
            return;
        }

        Result = _expectsOffice && evidence is { Kind: LaunchContainerKind.Zip, Status: LaunchContainerStatus.MetadataOnly }
            ? new LaunchContainerEvidence(LaunchContainerKind.Zip, LaunchContainerStatus.MissingMetadata)
            : evidence;
    }

    private static bool IsConsistent(LaunchContainerEvidence evidence)
    {
        if (evidence.Status == LaunchContainerStatus.MetadataOnly
            && evidence.Kind is LaunchContainerKind.Zip or LaunchContainerKind.OfficeOpenXml)
        {
            return evidence is
            {
                EntryCount: >= 0 and <= LaunchContainerEvidence.MaxEntries,
                HasNestedArchive: not null,
                HasMacroProject: not null,
                HasEncryptedEntry: not null,
            }
                && (evidence.EntryCount != 0 || evidence is
                    { HasNestedArchive: false, HasMacroProject: false, HasEncryptedEntry: false })
                && (evidence.Kind != LaunchContainerKind.OfficeOpenXml || evidence.EntryCount >= 2);
        }

        return evidence is { EntryCount: null, HasNestedArchive: null, HasMacroProject: null, HasEncryptedEntry: null }
            && evidence.Kind switch
            {
                LaunchContainerKind.Unknown => evidence.Status is LaunchContainerStatus.Unsupported
                    or LaunchContainerStatus.MissingMetadata,
                LaunchContainerKind.Pdf => evidence.Status is LaunchContainerStatus.MetadataOnly
                    or LaunchContainerStatus.MissingMetadata or LaunchContainerStatus.Malformed,
                LaunchContainerKind.Zip => evidence.Status is LaunchContainerStatus.LimitExceeded
                    or LaunchContainerStatus.Unsupported or LaunchContainerStatus.MissingMetadata
                    or LaunchContainerStatus.Malformed,
                _ => false,
            };
    }
}
