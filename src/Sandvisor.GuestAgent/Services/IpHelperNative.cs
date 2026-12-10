using System.Runtime.InteropServices;

namespace Sandvisor.GuestAgent.Services;

internal static unsafe partial class IpHelperNative
{
    [StructLayout(LayoutKind.Explicit, Size = 28)]
    internal struct SockaddrInet
    {
        [FieldOffset(0)]
        public ushort Family;

        [FieldOffset(2)]
        public ushort Port;

        // 4-byte aligned member matching SOCKADDR_IN.sin_addr / SOCKADDR_IN6.sin6_flowinfo
        // so alignof(SockaddrInet) == 4 and sizeof(IpAddressPrefix) == 32 on x64.
        [FieldOffset(4)]
        public uint FlowInfoOrIpv4Address;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct IpAddressPrefix
    {
        public SockaddrInet Prefix;
        public byte PrefixLength;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct MibIpForwardRow2
    {
        public ulong InterfaceLuid;
        public uint InterfaceIndex;
        public IpAddressPrefix DestinationPrefix;
        public SockaddrInet NextHop;
        public byte SitePrefixLength;
        public uint ValidLifetime;
        public uint PreferredLifetime;
        public uint Metric;
        public int Protocol;
        public byte Loopback;
        public byte AutoconfigureAddress;
        public byte Publish;
        public byte Immortal;
        public uint Age;
        public int Origin;
    }

    [StructLayout(LayoutKind.Sequential)]
    internal struct DnsInterfaceSettings
    {
        public uint Version;
        public ulong Flags;
        public nint Domain;
        public nint NameServer;
        public nint SearchList;
        public uint RegistrationEnabled;
        public uint RegisterAdapterName;
        public uint EnableLLMNR;
        public uint QueryAdapterName;
        public nint ProfileNameServer;
    }

    private const string IpHelperDll = "iphlpapi.dll";

    internal const uint NoError = 0u;
    internal const uint ErrorObjectAlreadyExists = 5010u;
    internal const ushort AfInet = 2;
    internal const ushort AfInet6 = 23;
    internal const int MibIpProtoNetMgmt = 3;
    internal const uint DnsInterfaceSettingsVersion1 = 1u;
    internal const ulong DnsSettingIpv6 = 0x0001UL;
    internal const ulong DnsSettingNameServer = 0x0002UL;

    static IpHelperNative()
    {
        if (sizeof(SockaddrInet) != 28)
        {
            throw new InvalidOperationException($"SockaddrInet size mismatch: {sizeof(SockaddrInet)} != 28.");
        }

        if (sizeof(IpAddressPrefix) != 32)
        {
            throw new InvalidOperationException($"IpAddressPrefix size mismatch: {sizeof(IpAddressPrefix)} != 32.");
        }

        if (sizeof(MibIpForwardRow2) != 104)
        {
            throw new InvalidOperationException($"MibIpForwardRow2 size mismatch: {sizeof(MibIpForwardRow2)} != 104.");
        }

        if (sizeof(nint) == 8 && sizeof(DnsInterfaceSettings) != 64)
        {
            throw new InvalidOperationException($"DnsInterfaceSettings size mismatch: {sizeof(DnsInterfaceSettings)} != 64.");
        }
    }

    internal static int SockaddrInetSize => Marshal.SizeOf<SockaddrInet>();

    internal static int IpAddressPrefixSize => Marshal.SizeOf<IpAddressPrefix>();

    internal static int MibIpForwardRow2Size => Marshal.SizeOf<MibIpForwardRow2>();

    internal static int DnsInterfaceSettingsSize => Marshal.SizeOf<DnsInterfaceSettings>();

    [LibraryImport(IpHelperDll, EntryPoint = "ConvertInterfaceIndexToLuid")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint ConvertInterfaceIndexToLuid(
        uint interfaceIndex,
        out ulong interfaceLuid);

    [LibraryImport(IpHelperDll, EntryPoint = "ConvertInterfaceLuidToGuid")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint ConvertInterfaceLuidToGuid(
        in ulong interfaceLuid,
        out Guid interfaceGuid);

    [LibraryImport(IpHelperDll, EntryPoint = "InitializeIpForwardEntry")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial void InitializeIpForwardEntry(out MibIpForwardRow2 row);

    [LibraryImport(IpHelperDll, EntryPoint = "CreateIpForwardEntry2")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint CreateIpForwardEntry2(in MibIpForwardRow2 row);

    [LibraryImport(IpHelperDll, EntryPoint = "SetIpForwardEntry2")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint SetIpForwardEntry2(in MibIpForwardRow2 row);

    [LibraryImport(IpHelperDll, EntryPoint = "SetInterfaceDnsSettings")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint SetInterfaceDnsSettings(
        Guid interfaceGuid,
        in DnsInterfaceSettings settings);

    [LibraryImport(IpHelperDll, EntryPoint = "GetInterfaceDnsSettings")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial uint GetInterfaceDnsSettings(
        Guid interfaceGuid,
        ref DnsInterfaceSettings settings);

    [LibraryImport(IpHelperDll, EntryPoint = "FreeInterfaceDnsSettings")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial void FreeInterfaceDnsSettings(ref DnsInterfaceSettings settings);

    internal static bool TryResolveInterfaceLuidAndGuid(
        uint interfaceIndex,
        out ulong interfaceLuid,
        out Guid interfaceGuid,
        out uint errorCode)
    {
        interfaceLuid = 0;
        interfaceGuid = Guid.Empty;

        errorCode = ConvertInterfaceIndexToLuid(interfaceIndex, out interfaceLuid);
        if (errorCode != NoError)
        {
            return false;
        }

        errorCode = ConvertInterfaceLuidToGuid(in interfaceLuid, out interfaceGuid);
        return errorCode == NoError;
    }

    internal static bool TryGetInterfaceDnsNameServers(
        Guid interfaceGuid,
        bool ipv6,
        out string? nameServers,
        out uint errorCode)
    {
        nameServers = null;

        var settings = new DnsInterfaceSettings
        {
            Version = DnsInterfaceSettingsVersion1,
            Flags = ipv6 ? DnsSettingIpv6 : 0UL,
        };

        errorCode = GetInterfaceDnsSettings(interfaceGuid, ref settings);
        if (errorCode != NoError)
        {
            return false;
        }

        try
        {
            nameServers = settings.NameServer == nint.Zero
                ? null
                : Marshal.PtrToStringUni(settings.NameServer);
            return true;
        }
        finally
        {
            FreeInterfaceDnsSettings(ref settings);
        }
    }

    internal static uint SetInterfaceStaticNameServers(
        Guid interfaceGuid,
        string nameServers,
        bool ipv6)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(nameServers);

        fixed (char* serverPtr = nameServers)
        {
            var settings = new DnsInterfaceSettings
            {
                Version = DnsInterfaceSettingsVersion1,
                Flags = ipv6
                    ? DnsSettingIpv6 | DnsSettingNameServer
                    : DnsSettingNameServer,
                NameServer = (nint)serverPtr,
            };

            return SetInterfaceDnsSettings(interfaceGuid, in settings);
        }
    }

    internal static uint UpsertActiveDefaultRoute(
        ulong interfaceLuid,
        uint interfaceIndex,
        ushort addressFamily,
        uint metric,
        out uint createError,
        out uint setError)
    {
        InitializeIpForwardEntry(out MibIpForwardRow2 row);
        row.InterfaceLuid = interfaceLuid;
        row.InterfaceIndex = interfaceIndex;
        row.DestinationPrefix = default;
        row.DestinationPrefix.Prefix.Family = addressFamily;
        row.DestinationPrefix.PrefixLength = 0;
        row.NextHop = default;
        row.NextHop.Family = addressFamily;
        row.Metric = metric;
        row.Protocol = MibIpProtoNetMgmt;
        row.Immortal = 0;

        createError = CreateIpForwardEntry2(in row);
        if (createError == NoError)
        {
            setError = NoError;
            return NoError;
        }

        if (createError == ErrorObjectAlreadyExists)
        {
            setError = SetIpForwardEntry2(in row);
            return setError;
        }

        setError = createError;
        return createError;
    }
}
