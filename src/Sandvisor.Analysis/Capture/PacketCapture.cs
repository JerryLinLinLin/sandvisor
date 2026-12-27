using System.Globalization;

namespace Sandvisor.Analysis;

[Flags]
public enum CaptureIssues
{
    None = 0,
    Unsupported = 1,
    Malformed = 2,
    Truncated = 4,
    ReportedLoss = 8,
    LimitExceeded = 16,
    Fragmented = 32,
}

public enum CaptureDirection
{
    Unknown,
    Inbound,
    Outbound,
}

/// <summary>Sha256 is available only for a fully consumed stream. A missing loss report is not proof of zero loss.</summary>
public sealed class PacketCapture
{
    internal PacketCapture(Guid run, Guid epoch, string? sha256, IReadOnlyList<CapturedPacket> packets,
        int totalPackets, CaptureIssues issues)
    {
        Run = run;
        Epoch = epoch;
        Sha256 = sha256;
        Packets = packets;
        TotalPackets = totalPackets;
        Issues = issues;
    }

    public Guid Run { get; }
    public Guid Epoch { get; }
    public string? Sha256 { get; }
    public IReadOnlyList<CapturedPacket> Packets { get; }
    public int TotalPackets { get; }
    public CaptureIssues Issues { get; }
    public int SkippedPackets => TotalPackets - Packets.Count;
    public bool Partial => Issues != CaptureIssues.None || Sha256 is null || Packets.Count == 0;

    /// <summary>Bind only a fully decoded capture to the expected scope. A parser cannot attest to recorder
    /// health. Pass sourceComplete only when independently verified. Otherwise links remain disabled.</summary>
    public NetworkCaptureBatch? Bind(NetworkCorrelationScope scope, bool sourceComplete,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(scope);
        if (Partial || Sha256 is null || Run != scope.Run || Epoch != scope.Epoch ||
            !string.Equals(Sha256, scope.CaptureSha256, StringComparison.Ordinal))
        {
            return null;
        }

        var packets = new CapturedFlowPacket[Packets.Count];
        for (int index = 0; index < packets.Length; index++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            CapturedPacket packet = Packets[index];
            packets[index] = new CapturedFlowPacket(
                packet.Protocol == "TCP" ? NetworkTransport.Tcp : NetworkTransport.Udp,
                packet.SourceAddress, packet.SourcePort, packet.DestinationAddress, packet.DestinationPort,
                packet.InterfaceId.ToString(CultureInfo.InvariantCulture),
                (packet.TimestampUtc - DateTimeOffset.UnixEpoch).Ticks / TimeSpan.TicksPerMicrosecond);
        }

        return new NetworkCaptureBatch(Run, Epoch, Sha256, sourceComplete, DroppedPackets: 0,
            TruncatedPackets: 0, FragmentedPackets: 0, ClockGapDetected: false, Array.AsReadOnly(packets));
    }
}
