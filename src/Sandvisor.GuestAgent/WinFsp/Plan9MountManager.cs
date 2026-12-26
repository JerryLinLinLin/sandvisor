using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using Microsoft.Extensions.Logging;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;

namespace Sandvisor.GuestAgent.WinFsp;

public sealed class Plan9MountManager : IAsyncDisposable
{
    private readonly Func<uint, CancellationToken, Task<Stream>> _transportFactory;
    private readonly bool _startWinFspDispatcher;
    private readonly ILoggerFactory? _loggerFactory;
    private readonly SemaphoreSlim _mountLock = new(1, 1);
    private readonly Dictionary<string, Plan9MountEntry> _mountsByShareName = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, Plan9MountEntry> _mountsByMountPoint = new(StringComparer.OrdinalIgnoreCase);

    private int _activeMountCount;
    private int _disposed;

    public Plan9MountManager(
        Func<uint, CancellationToken, Task<Stream>>? transportFactory = null,
        bool startWinFspDispatcher = true,
        ILoggerFactory? loggerFactory = null)
    {
        _transportFactory = transportFactory ?? ConnectDefaultHvSocketAsync;
        _startWinFspDispatcher = startWinFspDispatcher;
        _loggerFactory = loggerFactory;
    }

    public int ActiveMountCount => Volatile.Read(ref _activeMountCount);

    public async Task<Plan9MountEntry> MountAsync(
        string shareAccessName,
        string mountPoint,
        bool readOnly,
        uint plan9Port = SandvisorConstants.Plan9Port,
        ReadOnlyMemory<byte>? virtualPlan9SessionKey = null,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(shareAccessName);
        ArgumentException.ThrowIfNullOrWhiteSpace(mountPoint);

        string normalizedMountPoint = Plan9WinFspHost.NormalizeMountPoint(mountPoint);
        uint resolvedPort = plan9Port == 0 ? SandvisorConstants.Plan9Port : plan9Port;

        await _mountLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

            if (_mountsByMountPoint.TryGetValue(normalizedMountPoint, out Plan9MountEntry? occupyingMount)
                && !string.Equals(occupyingMount.ShareAccessName, shareAccessName, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidOperationException(
                    $"Mount point '{normalizedMountPoint}' is already occupied by share '{occupyingMount.ShareAccessName}'.");
            }

            if (_mountsByShareName.TryGetValue(shareAccessName, out Plan9MountEntry? existingMount))
            {
                await UnmountLockedAsync(existingMount).ConfigureAwait(false);
            }

            Stream transport = await _transportFactory(resolvedPort, cancellationToken).ConfigureAwait(false);
            Plan9WinFspHost? host = null;
            try
            {
                if (virtualPlan9SessionKey is { IsEmpty: false } sessionKey)
                {
                    await HvSocketChannelAuth.AuthenticateClientAsync(
                        transport,
                        sessionKey,
                        HvSocketAuthChannel.VirtualPlan9,
                        cancellationToken: cancellationToken).ConfigureAwait(false);
                }

                host = await Plan9WinFspHost.ConnectAsync(
                    transport,
                    shareAccessName,
                    normalizedMountPoint,
                    readOnly,
                    leaveStreamOpen: false,
                    logger: _loggerFactory?.CreateLogger<Plan9WinFspHost>(),
                    cancellationToken: cancellationToken).ConfigureAwait(false);

                if (_startWinFspDispatcher)
                {
                    host.StartMount();
                }

                var entry = new Plan9MountEntry(
                    shareAccessName,
                    normalizedMountPoint,
                    readOnly,
                    resolvedPort,
                    host);

                _mountsByShareName[shareAccessName] = entry;
                _mountsByMountPoint[normalizedMountPoint] = entry;
                Volatile.Write(ref _activeMountCount, _mountsByShareName.Count);
                return entry;
            }
            catch
            {
                if (host is not null)
                {
                    await host.DisposeAsync().ConfigureAwait(false);
                }
                else
                {
                    await transport.DisposeAsync().ConfigureAwait(false);
                }

                throw;
            }
        }
        finally
        {
            _mountLock.Release();
        }
    }

    public async Task<bool> UnmountAsync(string shareNameOrMountPoint, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(shareNameOrMountPoint);

        await _mountLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (!_mountsByShareName.TryGetValue(shareNameOrMountPoint, out Plan9MountEntry? entry))
            {
                string normalized = Plan9WinFspHost.NormalizeMountPoint(shareNameOrMountPoint);
                if (!_mountsByMountPoint.TryGetValue(normalized, out entry))
                {
                    return false;
                }
            }

            await UnmountLockedAsync(entry).ConfigureAwait(false);
            return true;
        }
        finally
        {
            _mountLock.Release();
        }
    }

    public string BuildDiagnosticSummary()
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return "Disposed";
        }

        if (!_mountLock.Wait(250))
        {
            return string.Create(
                System.Globalization.CultureInfo.InvariantCulture,
                $"ActiveMounts={ActiveMountCount} (lock busy)");
        }

        try
        {
            if (_mountsByShareName.Count == 0)
            {
                return "ActiveMounts=0";
            }

            var sb = new StringBuilder(256);
            sb.Append(System.Globalization.CultureInfo.InvariantCulture, $"ActiveMounts={_mountsByShareName.Count}");
            foreach (Plan9MountEntry entry in _mountsByShareName.Values)
            {
                sb.AppendLine();
                sb.Append(System.Globalization.CultureInfo.InvariantCulture, $"  - share='{entry.ShareAccessName}' mount='{entry.MountPoint}' readOnly={entry.ReadOnly} port={entry.Plan9Port} openHandles={entry.Host.OpenHandleCount}");
            }

            return sb.ToString();
        }
        finally
        {
            _mountLock.Release();
        }
    }

    public async Task<IReadOnlyList<Plan9MountEntry>> GetActiveMountsAsync(
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);

        await _mountLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            return [.. _mountsByShareName.Values];
        }
        finally
        {
            _mountLock.Release();
        }
    }

    public async Task FlushAllAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        IReadOnlyList<Plan9MountEntry> snapshot = await GetActiveMountsAsync(cancellationToken).ConfigureAwait(false);
        for (int i = 0; i < snapshot.Count; i++)
        {
            await snapshot[i].Host.FlushAllOpenFilesAsync(cancellationToken).ConfigureAwait(false);
        }
    }

    public async Task UnmountAllAsync(CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        await _mountLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            Plan9MountEntry[] snapshot = [.. _mountsByShareName.Values];
            for (int i = 0; i < snapshot.Length; i++)
            {
                await UnmountLockedAsync(snapshot[i]).ConfigureAwait(false);
            }
        }
        finally
        {
            _mountLock.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        await _mountLock.WaitAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            Plan9MountEntry[] snapshot = [.. _mountsByShareName.Values];
            for (int i = 0; i < snapshot.Length; i++)
            {
                await UnmountLockedAsync(snapshot[i]).ConfigureAwait(false);
            }
        }
        finally
        {
            _mountLock.Release();
            _mountLock.Dispose();
        }
    }

    private static async Task<Stream> ConnectDefaultHvSocketAsync(uint plan9Port, CancellationToken cancellationToken)
    {
        Guid serviceId = SandvisorConstants.PortToHvSocketServiceId(plan9Port);
        return await HvSocketClient.ConnectAsync(HvSocket.HvGuidParent, serviceId, cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task UnmountLockedAsync(Plan9MountEntry entry)
    {
        _mountsByShareName.Remove(entry.ShareAccessName);
        _mountsByMountPoint.Remove(entry.MountPoint);
        Volatile.Write(ref _activeMountCount, _mountsByShareName.Count);
        await entry.Host.DisposeAsync().ConfigureAwait(false);
    }
}

internal static partial class Plan9WinFspHostLog
{
    [LoggerMessage(
        EventId = 1001,
        Level = LogLevel.Information,
        Message = "Mounted Plan 9 share '{ShareAccessName}' at '{MountPoint}' (ReadOnly={ReadOnly}).")]
    internal static partial void ShareMounted(ILogger logger, string shareAccessName, string mountPoint, bool readOnly);

    [LoggerMessage(
        EventId = 1002,
        Level = LogLevel.Information,
        Message = "Unmounted Plan 9 share '{ShareAccessName}' from '{MountPoint}'.")]
    internal static partial void ShareUnmounted(ILogger logger, string shareAccessName, string mountPoint);

    [LoggerMessage(
        EventId = 1003,
        Level = LogLevel.Warning,
        Message = "Unexpected Plan 9 / WinFsp transport error on share '{ShareAccessName}' ('{MountPoint}').")]
    internal static partial void TransportOperationError(
        ILogger logger,
        string shareAccessName,
        string mountPoint,
        Exception exception);
}

internal static partial class Plan9SecurityNative
{
    [LibraryImport(
        "advapi32.dll",
        EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        StringMarshalling = StringMarshalling.Utf16,
        SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool ConvertStringSecurityDescriptorToSecurityDescriptorW(
        string stringSecurityDescriptor,
        uint stringSecurityDescriptorRevision,
        out nint securityDescriptor,
        out uint securityDescriptorSize);

    [LibraryImport("kernel32.dll", EntryPoint = "LocalFree", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial nint LocalFree(nint memoryHandle);
}

internal static partial class MountMgrNative
{
    public const string MountPointManagerDevicePath = @"\\.\MountPointManager";
    public const uint GenericRead = 0x80000000u;
    public const uint GenericWrite = 0x40000000u;
    public const uint FileShareRead = 0x00000001u;
    public const uint FileShareWrite = 0x00000002u;
    public const uint OpenExisting = 3u;
    public const int ErrorMoreData = 234;
    public const int MountMgrMountPointSize = 24;
    public const uint MaxQueryPointsBufferBytes = 1024u * 1024u;

    public const uint IoctlMountMgrQueryPoints = 0x006D0008u;
    public const uint IoctlMountMgrVolumeArrivalNotification = 0x006D402Cu;
    public const uint IoctlMountMgrQueryAutoMount = 0x006D003Cu;
    public const uint IoctlMountMgrSetAutoMount = 0x006DC040u;

    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    internal static partial SafeKernelHandle CreateFileW(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        nint securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        nint templateFile);

    [LibraryImport("kernel32.dll", EntryPoint = "DeviceIoControl", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DeviceIoControl(
        SafeKernelHandle deviceHandle,
        uint ioControlCode,
        nint inBuffer,
        uint inBufferSize,
        nint outBuffer,
        uint outBufferSize,
        out uint bytesReturned,
        nint overlapped);

    [LibraryImport("kernel32.dll", EntryPoint = "SetVolumeMountPointW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool SetVolumeMountPointW(
        string volumeMountPoint,
        string volumeName);

    [LibraryImport("kernel32.dll", EntryPoint = "DeleteVolumeMountPointW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool DeleteVolumeMountPointW(
        string volumeMountPoint);
}
