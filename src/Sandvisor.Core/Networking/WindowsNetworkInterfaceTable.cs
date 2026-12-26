using System.Runtime.InteropServices;

namespace Sandvisor.Core.Networking;

internal readonly record struct WindowsNetworkInterfaceMetadata(
    Guid InterfaceGuid,
    string Alias,
    uint Type,
    uint TunnelType,
    uint PhysicalMediumType,
    uint AccessType,
    bool HardwareInterface,
    bool FilterInterface,
    bool ConnectorPresent,
    uint OperStatus)
{
    internal const uint IfTypeEthernetCsmacd = 6u;
    internal const uint NetIfAccessPointToPoint = 3u;
    internal const uint NdisPhysicalMediumBluetooth = 10u;
    internal const uint TunnelType6to4 = 11u;
    internal const uint TunnelTypeIsatap = 13u;
    internal const uint TunnelTypeTeredo = 14u;
    internal const uint TunnelTypeIpHttps = 15u;
    internal const uint IfOperStatusUp = 1u;

    internal bool IsPhysicalBridgeCandidate =>
        !FilterInterface && HardwareInterface && ConnectorPresent;

    internal bool IsExcludedForVpnDiscovery
    {
        get
        {
            if (FilterInterface)
            {
                return true;
            }

            if (PhysicalMediumType == NdisPhysicalMediumBluetooth)
            {
                return true;
            }

            if (TunnelType is TunnelType6to4 or TunnelTypeIsatap or TunnelTypeTeredo or TunnelTypeIpHttps)
            {
                return true;
            }

            // WAN Miniport (IP / IPv6 / Network Monitor) expose Ethernet + PointToPoint + !HardwareInterface.
            if (Type == IfTypeEthernetCsmacd
                && AccessType == NetIfAccessPointToPoint
                && !HardwareInterface)
            {
                return true;
            }

            // Idle Windows hidden RAS/WAN Miniports (e.g., "Local Area Connection* 1", "本地连接* 1",
            // "區域連線* 1", "ローカル エリア接続* 1") stay excluded while active RAS VPNs (OperStatus == Up)
            // and offline Wintun/OpenVPN/WireGuard adapters remain visible.
            if (!HardwareInterface
                && OperStatus != IfOperStatusUp
                && AccessType == NetIfAccessPointToPoint
                && WindowsNetworkInterfaceTable.ContainsHiddenMiniportStarNumber(Alias))
            {
                return true;
            }

            return false;
        }
    }
}

internal static unsafe partial class WindowsNetworkInterfaceTable
{
    private const int MibIfTableNormalWithoutStatistics = 2;
    private const byte HardwareInterfaceFlag = 0x01;
    private const byte FilterInterfaceFlag = 0x02;
    private const byte ConnectorPresentFlag = 0x04;
    private const int AliasMaxChars = 257;
    private const int TableEntriesOffset = 8;

    [StructLayout(LayoutKind.Explicit, Size = 1352)]
    internal struct MibIfRow2
    {
        [FieldOffset(12)]
        public Guid InterfaceGuid;

        [FieldOffset(28)]
        public fixed char Alias[AliasMaxChars];

        [FieldOffset(1128)]
        public uint Type;

        [FieldOffset(1132)]
        public uint TunnelType;

        [FieldOffset(1140)]
        public uint PhysicalMediumType;

        [FieldOffset(1144)]
        public uint AccessType;

        [FieldOffset(1152)]
        public byte InterfaceAndOperStatusFlags;

        [FieldOffset(1156)]
        public uint OperStatus;
    }

    static WindowsNetworkInterfaceTable()
    {
        if (sizeof(MibIfRow2) != 1352)
        {
            throw new InvalidOperationException(
                $"MibIfRow2 native struct size mismatch: {sizeof(MibIfRow2)} != 1352.");
        }
    }

    internal static int NativeRowSize => sizeof(MibIfRow2);

    internal static Dictionary<Guid, WindowsNetworkInterfaceMetadata> TryQueryByGuid()
    {
        var map = new Dictionary<Guid, WindowsNetworkInterfaceMetadata>();
        if (!OperatingSystem.IsWindows())
        {
            return map;
        }

        uint status = GetIfTable2Ex(MibIfTableNormalWithoutStatistics, out nint tablePtr);
        if (status != 0 || tablePtr == nint.Zero)
        {
            return map;
        }

        try
        {
            uint count = *(uint*)tablePtr;
            if (count == 0)
            {
                return map;
            }

            var rows = (MibIfRow2*)((byte*)tablePtr + TableEntriesOffset);
            for (uint i = 0; i < count; i++)
            {
                MibIfRow2* row = rows + i;
                Guid guid = row->InterfaceGuid;
                if (guid == Guid.Empty)
                {
                    continue;
                }

                string alias = ReadNullTerminated(row->Alias, AliasMaxChars);
                byte flags = row->InterfaceAndOperStatusFlags;
                map[guid] = new WindowsNetworkInterfaceMetadata(
                    InterfaceGuid: guid,
                    Alias: alias,
                    Type: row->Type,
                    TunnelType: row->TunnelType,
                    PhysicalMediumType: row->PhysicalMediumType,
                    AccessType: row->AccessType,
                    HardwareInterface: (flags & HardwareInterfaceFlag) != 0,
                    FilterInterface: (flags & FilterInterfaceFlag) != 0,
                    ConnectorPresent: (flags & ConnectorPresentFlag) != 0,
                    OperStatus: row->OperStatus);
            }
        }
        finally
        {
            FreeMibTable(tablePtr);
        }

        return map;
    }

    internal static bool TryParseNetworkInterfaceGuid(string? interfaceId, out Guid guid)
    {
        if (string.IsNullOrWhiteSpace(interfaceId))
        {
            guid = Guid.Empty;
            return false;
        }

        return Guid.TryParse(interfaceId.AsSpan().Trim(), out guid);
    }

    internal static bool ContainsHiddenMiniportStarNumber(string? alias)
    {
        if (string.IsNullOrWhiteSpace(alias))
        {
            return false;
        }

        ReadOnlySpan<char> trimmed = alias.AsSpan().Trim();
        int starIndex = trimmed.LastIndexOf('*');
        if (starIndex < 0 || starIndex + 1 >= trimmed.Length)
        {
            return false;
        }

        ReadOnlySpan<char> tail = trimmed[(starIndex + 1)..].TrimStart();
        if (tail.IsEmpty)
        {
            return false;
        }

        for (int i = 0; i < tail.Length; i++)
        {
            if (!char.IsAsciiDigit(tail[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static string ReadNullTerminated(char* buffer, int maxChars)
    {
        int length = 0;
        while (length < maxChars && buffer[length] != '\0')
        {
            length++;
        }

        return length > 0 ? new string(buffer, 0, length).Trim() : string.Empty;
    }

    [LibraryImport("iphlpapi.dll", EntryPoint = "GetIfTable2Ex")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static partial uint GetIfTable2Ex(int level, out nint table);

    [LibraryImport("iphlpapi.dll", EntryPoint = "FreeMibTable")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial void FreeMibTable(nint memory);
}
