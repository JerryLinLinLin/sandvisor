using System.Diagnostics.CodeAnalysis;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.GuestAgent.Services;

/// <summary>
/// Holds the per-boot 256-bit HvSocket session key (<c>K_vm</c>) bootstrapped by the host
/// before interactive userland starts. In guest Windows Service mode, mirrors the key into a
/// <c>LocalSystem</c>-only <c>REG_OPTION_VOLATILE</c> registry key so GuestAgent restarts and
/// hot-updates seamlessly retain authenticated-only mode with zero disk writes.
/// </summary>
public sealed class GuestSessionKeyStore
{
    private const string RuntimeSubKeyName = "RuntimeState";
    private const string SessionKeyValueName = "SessionKey";
    private const string SystemOnlySddl = "D:P(A;;KA;;;SY)";

    private readonly Lock _sync = new();
    private readonly string _volatileSubKeyPath;
    private readonly bool _enableVolatileRegistryPersistence;
    private readonly bool _requireAuthenticatedChannelsForVpnAndRdp;
    private byte[]? _sessionKey;

    public GuestSessionKeyStore(
        string? serviceName = null,
        bool enableVolatileRegistryPersistence = false,
        bool requireAuthenticatedChannelsForVpnAndRdp = false)
    {
        string effectiveServiceName = string.IsNullOrWhiteSpace(serviceName)
            ? SandvisorConstants.GuestAgentServiceName
            : serviceName.Trim();
        _volatileSubKeyPath = $@"SYSTEM\CurrentControlSet\Services\{effectiveServiceName}\{RuntimeSubKeyName}";
        _enableVolatileRegistryPersistence = enableVolatileRegistryPersistence && OperatingSystem.IsWindows();
        _requireAuthenticatedChannelsForVpnAndRdp = requireAuthenticatedChannelsForVpnAndRdp;

        if (_enableVolatileRegistryPersistence)
        {
            byte[]? restored = TryReadVolatileKey(_volatileSubKeyPath);
            if (restored is { Length: HvSocketChannelAuth.SessionKeyBytes })
            {
                _sessionKey = restored;
            }
        }
    }

    public bool IsInitialized
    {
        get
        {
            lock (_sync)
            {
                return _sessionKey is not null;
            }
        }
    }

    public bool RequireAuthenticatedChannelsForVpnAndRdp => _requireAuthenticatedChannelsForVpnAndRdp;

    public bool TryGetKey([NotNullWhen(true)] out byte[]? key)
    {
        lock (_sync)
        {
            key = _sessionKey;
            return key is not null;
        }
    }

    public bool TryInitializeKey(ReadOnlySpan<byte> keyBytes)
    {
        if (keyBytes.Length != HvSocketChannelAuth.SessionKeyBytes)
        {
            throw new ArgumentException(
                $"Session key must be exactly {HvSocketChannelAuth.SessionKeyBytes} bytes.",
                nameof(keyBytes));
        }

        lock (_sync)
        {
            if (_sessionKey is not null)
            {
                return false;
            }

            byte[] copy = keyBytes.ToArray();
            if (_enableVolatileRegistryPersistence)
            {
                TryPersistVolatileKey(_volatileSubKeyPath, copy);
            }

            _sessionKey = copy;
            return true;
        }
    }

    private static unsafe byte[]? TryReadVolatileKey(string subKeyPath)
    {
        int openResult = GuestSystemNative.RegOpenKeyExW(
            GuestSystemNative.s_hkeyLocalMachine,
            subKeyPath,
            ulOptions: 0,
            GuestSystemNative.KeyQueryValue | GuestSystemNative.KeyWow6464Key,
            out nint keyHandle);

        if (openResult != 0 || keyHandle == nint.Zero)
        {
            return null;
        }

        try
        {
            byte[] buffer = new byte[HvSocketChannelAuth.SessionKeyBytes];
            uint size = (uint)buffer.Length;
            fixed (byte* bufferPtr = buffer)
            {
                int queryResult = GuestSystemNative.RegQueryValueExW(
                    keyHandle,
                    SessionKeyValueName,
                    nint.Zero,
                    out uint valueType,
                    bufferPtr,
                    ref size);

                if (queryResult != 0
                    || valueType != GuestSystemNative.RegBinary
                    || size != HvSocketChannelAuth.SessionKeyBytes)
                {
                    return null;
                }

                return buffer;
            }
        }
        finally
        {
            _ = GuestSystemNative.RegCloseKey(keyHandle);
        }
    }

    private static unsafe void TryPersistVolatileKey(string subKeyPath, byte[] keyBytes)
    {
        if (!GuestSystemNative.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                SystemOnlySddl,
                GuestSystemNative.SddlRevision1,
                out nint securityDescriptor,
                out _))
        {
            return;
        }

        try
        {
            var attributes = new GuestSystemNative.SecurityAttributes
            {
                Length = (uint)sizeof(GuestSystemNative.SecurityAttributes),
                SecurityDescriptor = securityDescriptor,
                InheritHandle = 0,
            };

            int createResult = GuestSystemNative.RegCreateKeyExW(
                GuestSystemNative.s_hkeyLocalMachine,
                subKeyPath,
                reserved: 0,
                lpClass: null,
                GuestSystemNative.RegOptionVolatile,
                GuestSystemNative.KeySetValue | GuestSystemNative.KeyQueryValue | GuestSystemNative.KeyWow6464Key,
                &attributes,
                out nint keyHandle,
                out _);

            if (createResult != 0 || keyHandle == nint.Zero)
            {
                return;
            }

            try
            {
                fixed (byte* keyPtr = keyBytes)
                {
                    _ = GuestSystemNative.RegSetValueExW(
                        keyHandle,
                        SessionKeyValueName,
                        reserved: 0,
                        GuestSystemNative.RegBinary,
                        keyPtr,
                        (uint)keyBytes.Length);
                }
            }
            finally
            {
                _ = GuestSystemNative.RegCloseKey(keyHandle);
            }
        }
        finally
        {
            if (securityDescriptor != nint.Zero)
            {
                _ = GuestSystemNative.LocalFree(securityDescriptor);
            }
        }
    }
}
