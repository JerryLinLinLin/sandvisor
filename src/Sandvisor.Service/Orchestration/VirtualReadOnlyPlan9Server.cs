using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Win32.SafeHandles;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Core.StaticAnalysis;

namespace Sandvisor.Service.Orchestration;

internal sealed record DetachedVirtualPlan9Entry(
    string ShareAccessName,
    string EntryId,
    string VirtualFileName,
    string HostPath,
    SafeFileHandle Handle,
    long InitialLength,
    DateTime CreationTimeUtc,
    DateTime LastWriteTimeUtc,
    DateTime LastAccessTimeUtc,
    PeStaticInspectionResult? PreInspection = null,
    StaticCapabilityProfile? StaticProfile = null);

/// <summary>
/// Per-VM authenticated, strictly read-only 9P2000.L virtual file server for host-to-sandbox
/// single-file and multi-file mapping without exposing parent directories or sibling filenames.
/// </summary>
internal sealed partial class VirtualReadOnlyPlan9Server : IAsyncDisposable
{
    private sealed class PinnedVirtualFileEntry
    {
        private readonly Lock _handleLock = new();
        private bool _disposed;
        private StaticCapabilityProfile? _staticProfile;

        public PinnedVirtualFileEntry(
            string entryId,
            string virtualFileName,
            string hostPath,
            SafeFileHandle handle,
            ulong qidPath,
            long initialLength,
            DateTime creationTimeUtc,
            DateTime lastWriteTimeUtc,
            DateTime lastAccessTimeUtc,
            PeStaticInspectionResult? preInspection,
            StaticCapabilityProfile? staticProfile)
        {
            EntryId = entryId;
            VirtualFileName = virtualFileName;
            HostPath = hostPath;
            Handle = handle;
            QidPath = qidPath;
            _cachedLength = Math.Max(0L, initialLength);
            CreationTimeUtc = creationTimeUtc;
            LastWriteTimeUtc = lastWriteTimeUtc;
            LastAccessTimeUtc = lastAccessTimeUtc;
            PreInspection = preInspection;
            _staticProfile = staticProfile;
        }

        private long _cachedLength;

        public string EntryId { get; }

        public string VirtualFileName { get; }

        public string HostPath { get; }

        public SafeFileHandle Handle { get; }

        public ulong QidPath { get; }

        public DateTime CreationTimeUtc { get; }

        public DateTime LastWriteTimeUtc { get; }

        public DateTime LastAccessTimeUtc { get; }

        public PeStaticInspectionResult? PreInspection { get; }

        public StaticCapabilityProfile? StaticProfile => Volatile.Read(ref _staticProfile);

        public P9Qid Qid => new(P9QidType.File, Version: 0, Path: QidPath);

        public bool IsDisposed
        {
            get
            {
                lock (_handleLock)
                {
                    return _disposed;
                }
            }
        }

        public StaticCapabilityProfile? TryAnalyzeStaticCapabilities(string guestPath, bool allowTier2 = false)
        {
            StaticCapabilityProfile? existing = Volatile.Read(ref _staticProfile);
            if (existing is not null)
            {
                return existing;
            }

            lock (_handleLock)
            {
                if (_staticProfile is not null)
                {
                    return _staticProfile;
                }

                if (_disposed || Handle.IsInvalid || Handle.IsClosed)
                {
                    return null;
                }

                try
                {
                    long length = _cachedLength;
                    try
                    {
                        length = RandomAccess.GetLength(Handle);
                        _cachedLength = length;
                    }
                    catch (IOException)
                    {
                    }

                    StaticCapabilityProfile profile = StaticIntentAnalyzer.Shared.AnalyzeHandle(
                        Handle,
                        guestPath,
                        StaticArtifactSourceKind.PreLaunchMapped,
                        knownLength: length,
                        allowTier2: allowTier2);
                    if (IsMeaningfulStaticProfile(profile))
                    {
                        Volatile.Write(ref _staticProfile, profile);
                        return profile;
                    }

                    return null;
                }
                catch (Exception ex) when (ex is IOException
                    or UnauthorizedAccessException
                    or ObjectDisposedException
                    or InvalidDataException)
                {
                    return null;
                }
            }
        }

        public bool TryGetLength(out long length)
        {
            lock (_handleLock)
            {
                if (_disposed || Handle.IsInvalid || Handle.IsClosed)
                {
                    length = 0;
                    return false;
                }

                try
                {
                    length = RandomAccess.GetLength(Handle);
                    _cachedLength = length;
                    return true;
                }
                catch (IOException)
                {
                    length = _cachedLength;
                    return true;
                }
                catch (ObjectDisposedException)
                {
                    length = 0;
                    return false;
                }
            }
        }

        public bool TryReadAt(long offset, Span<byte> destination, out int bytesRead)
        {
            lock (_handleLock)
            {
                if (_disposed || Handle.IsInvalid || Handle.IsClosed)
                {
                    bytesRead = 0;
                    return false;
                }

                try
                {
                    bytesRead = RandomAccess.Read(Handle, destination, offset);
                    return true;
                }
                catch (ObjectDisposedException)
                {
                    bytesRead = 0;
                    return false;
                }
            }
        }

        public void DisposeHandle()
        {
            lock (_handleLock)
            {
                if (_disposed)
                {
                    return;
                }

                _disposed = true;
                Handle.Dispose();
            }
        }
    }

    private sealed class VirtualShareTable
    {
        public VirtualShareTable(string accessName, ulong rootQidPath)
        {
            AccessName = accessName;
            RootQidPath = rootQidPath;
            UpdatedAtUtc = DateTime.UtcNow;
        }

        public string AccessName { get; }

        public ulong RootQidPath { get; }

        public uint RootVersion { get; set; }

        public DateTime UpdatedAtUtc { get; set; }

        public Dictionary<string, PinnedVirtualFileEntry> EntriesByName { get; } =
            new(StringComparer.OrdinalIgnoreCase);

        public P9Qid RootQid => new(P9QidType.Dir, RootVersion, RootQidPath);
    }

    private sealed class BoundFid
    {
        public BoundFid(VirtualShareTable share, PinnedVirtualFileEntry? file)
        {
            Share = share;
            File = file;
        }

        public VirtualShareTable Share { get; }

        public PinnedVirtualFileEntry? File { get; }

        public bool IsRoot => File is null;
    }

    private const int MaxConcurrentConnections = 32;
    private const int MaxFidsPerConnection = 1024;
    private const uint MinMSize = 4096;
    private const uint MaxMSize = 1024 * 1024;
    private const uint ReadReplyHeaderOverhead = Plan9Protocol.HeaderSize + sizeof(uint);
    private const uint ReaddirReplyHeaderOverhead = Plan9Protocol.HeaderSize + sizeof(uint);
    private const uint StatFsType9P = 0x01021997u;

    private readonly Guid _runtimeVmId;
    private readonly Func<byte[]?> _sessionKeyProvider;
    private readonly ILogger _logger;
    private readonly Func<CancellationToken, Task<Stream?>>? _customAcceptAsync;
    private readonly Action? _customStop;
    private readonly Lock _sharesLock = new();
    private readonly Dictionary<string, VirtualShareTable> _shares = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<long, Task> _activeClientTasks = new();
    private readonly SemaphoreSlim _connectionSlots = new(MaxConcurrentConnections, MaxConcurrentConnections);
    private readonly CancellationTokenSource _shutdownCts = new();

    private HvSocketListener? _hvSocketListener;
    private TcpListener? _tcpListener;
    private Task? _acceptLoopTask;
    private ulong _nextQidPath = 1;
    private long _nextClientId;
    private int _started;
    private int _disposed;

    public VirtualReadOnlyPlan9Server(
        Guid runtimeVmId,
        Func<byte[]?> sessionKeyProvider,
        ILogger? logger = null)
    {
        if (runtimeVmId == Guid.Empty)
        {
            throw new ArgumentException("Runtime VM ID must be non-empty.", nameof(runtimeVmId));
        }

        ArgumentNullException.ThrowIfNull(sessionKeyProvider);

        _runtimeVmId = runtimeVmId;
        _sessionKeyProvider = sessionKeyProvider;
        _logger = logger ?? NullLogger.Instance;
    }

    private VirtualReadOnlyPlan9Server(
        Guid runtimeVmId,
        Func<byte[]?> sessionKeyProvider,
        TcpListener? tcpListener,
        Func<CancellationToken, Task<Stream?>>? customAcceptAsync,
        Action? customStop,
        ILogger? logger)
    {
        ArgumentNullException.ThrowIfNull(sessionKeyProvider);

        _runtimeVmId = runtimeVmId;
        _sessionKeyProvider = sessionKeyProvider;
        _tcpListener = tcpListener;
        _customAcceptAsync = customAcceptAsync;
        _customStop = customStop;
        _logger = logger ?? NullLogger.Instance;
    }

    public int? LocalListenPort { get; private set; }

    public int ShareCount
    {
        get
        {
            lock (_sharesLock)
            {
                return _shares.Count;
            }
        }
    }

    public static VirtualReadOnlyPlan9Server CreateForTcpLoopback(
        Func<byte[]?> sessionKeyProvider,
        int listenPort = 0,
        ILogger? logger = null)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(listenPort);
        ArgumentOutOfRangeException.ThrowIfGreaterThan(listenPort, ushort.MaxValue);

        var listener = new TcpListener(IPAddress.Loopback, listenPort);
        return new VirtualReadOnlyPlan9Server(
            Guid.Empty,
            sessionKeyProvider,
            tcpListener: listener,
            customAcceptAsync: null,
            customStop: null,
            logger: logger);
    }

    public static VirtualReadOnlyPlan9Server CreateForCustomAccept(
        Func<CancellationToken, Task<Stream?>> acceptStreamAsync,
        Func<byte[]?> sessionKeyProvider,
        Action? onStop = null,
        ILogger? logger = null)
    {
        ArgumentNullException.ThrowIfNull(acceptStreamAsync);
        return new VirtualReadOnlyPlan9Server(
            Guid.Empty,
            sessionKeyProvider,
            tcpListener: null,
            customAcceptAsync: acceptStreamAsync,
            customStop: onStop,
            logger: logger);
    }

    public void Start()
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (Interlocked.CompareExchange(ref _started, 1, 0) != 0)
        {
            return;
        }

        try
        {
            if (_tcpListener is not null)
            {
                _tcpListener.Start();
                if (_tcpListener.LocalEndpoint is IPEndPoint ep)
                {
                    LocalListenPort = ep.Port;
                }
            }
            else if (_customAcceptAsync is null)
            {
                _hvSocketListener = new HvSocketListener(
                    _runtimeVmId,
                    SandvisorConstants.VirtualPlan9ServiceId,
                    rejectLoopbackPeers: true);
            }

            _acceptLoopTask = Task.Run(() => AcceptLoopAsync(_shutdownCts.Token), CancellationToken.None);
        }
        catch
        {
            _hvSocketListener?.Dispose();
            _hvSocketListener = null;
            Volatile.Write(ref _started, 0);
            throw;
        }
    }

    public void AddOrAppendFile(
        string shareAccessName,
        string entryId,
        string virtualFileName,
        string hostPath,
        SafeFileHandle pinnedHandle,
        long initialLength,
        DateTime creationTimeUtc,
        DateTime lastWriteTimeUtc,
        DateTime lastAccessTimeUtc,
        PeStaticInspectionResult? preInspection = null,
        string? guestPath = null,
        StaticCapabilityProfile? staticProfile = null,
        bool analyzeStaticSynchronously = true)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        ArgumentException.ThrowIfNullOrWhiteSpace(shareAccessName);
        ArgumentException.ThrowIfNullOrWhiteSpace(entryId);
        ArgumentException.ThrowIfNullOrWhiteSpace(virtualFileName);
        ArgumentNullException.ThrowIfNull(pinnedHandle);

        string normalizedShare = NormalizeShareName(shareAccessName);
        string trimmedFileName = virtualFileName.Trim();
        if (trimmedFileName.Contains('\\', StringComparison.Ordinal)
            || trimmedFileName.Contains('/', StringComparison.Ordinal)
            || trimmedFileName is "." or "..")
        {
            throw new ArgumentException($"Virtual file name '{virtualFileName}' must be a single filename.", nameof(virtualFileName));
        }

        // Pre-inspect PE static layout & Authenticode directly through the already caller-impersonated
        // pinned non-reparse SafeFileHandle (4 KB fast-path for unsigned/non-PE files; zero raw host opens).
        PeStaticInspectionResult? effectivePreInspection = preInspection;
        if (effectivePreInspection is null && !pinnedHandle.IsInvalid && !pinnedHandle.IsClosed)
        {
            PeStaticInspectionResult inspected = PeStaticInspector.InspectHandle(pinnedHandle, initialLength);
            if (inspected.IsPe)
            {
                effectivePreInspection = inspected;
            }
        }

        // Synchronous Tier-1 static intent inspection for both PEs and non-PEs (scripts, LNK, MSI,
        // Office, PDF) strictly when analyzeStaticSynchronously is true (primary launch target).
        StaticCapabilityProfile? effectiveStaticProfile = staticProfile;
        if (effectiveStaticProfile is null
            && analyzeStaticSynchronously
            && !pinnedHandle.IsInvalid
            && !pinnedHandle.IsClosed)
        {
            string effectiveGuestPath = !string.IsNullOrWhiteSpace(guestPath)
                ? guestPath.Trim()
                : trimmedFileName;
            try
            {
                StaticCapabilityProfile inspectedStatic = StaticIntentAnalyzer.Shared.AnalyzeHandle(
                    pinnedHandle,
                    effectiveGuestPath,
                    StaticArtifactSourceKind.PreLaunchMapped,
                    knownLength: initialLength,
                    allowTier2: false);
                if (IsMeaningfulStaticProfile(inspectedStatic))
                {
                    effectiveStaticProfile = inspectedStatic;
                }
            }
            catch (Exception ex) when (ex is IOException
                or UnauthorizedAccessException
                or ObjectDisposedException
                or InvalidDataException)
            {
                // Keep Plan 9 file mount resilient if static analysis cannot parse a malformed file.
            }
        }

        PinnedVirtualFileEntry? displaced = null;
        lock (_sharesLock)
        {
            if (!_shares.TryGetValue(normalizedShare, out VirtualShareTable? share))
            {
                share = new VirtualShareTable(normalizedShare, ++_nextQidPath);
                _shares[normalizedShare] = share;
            }

            if (share.EntriesByName.TryGetValue(trimmedFileName, out PinnedVirtualFileEntry? existing))
            {
                displaced = existing;
            }

            var entry = new PinnedVirtualFileEntry(
                entryId: entryId,
                virtualFileName: trimmedFileName,
                hostPath: hostPath,
                handle: pinnedHandle,
                qidPath: ++_nextQidPath,
                initialLength: initialLength,
                creationTimeUtc: creationTimeUtc,
                lastWriteTimeUtc: lastWriteTimeUtc,
                lastAccessTimeUtc: lastAccessTimeUtc,
                preInspection: effectivePreInspection,
                staticProfile: effectiveStaticProfile);

            share.EntriesByName[trimmedFileName] = entry;
            share.RootVersion++;
            share.UpdatedAtUtc = DateTime.UtcNow;
        }

        displaced?.DisposeHandle();
    }

    internal bool TryGetPreInspection(
        string shareAccessName,
        string entryId,
        out PeStaticInspectionResult? preInspection,
        out long fileLength)
    {
        preInspection = null;
        fileLength = 0;
        if (string.IsNullOrWhiteSpace(shareAccessName) || string.IsNullOrWhiteSpace(entryId))
        {
            return false;
        }

        string normalizedShare = NormalizeShareName(shareAccessName);
        lock (_sharesLock)
        {
            if (!_shares.TryGetValue(normalizedShare, out VirtualShareTable? share))
            {
                return false;
            }

            foreach (PinnedVirtualFileEntry entry in share.EntriesByName.Values)
            {
                if (string.Equals(entry.EntryId, entryId, StringComparison.OrdinalIgnoreCase))
                {
                    if (entry.PreInspection is null)
                    {
                        return false;
                    }

                    preInspection = entry.PreInspection;
                    fileLength = entry.TryGetLength(out long len) ? len : entry.PreInspection.FileSizeBytes;
                    return true;
                }
            }
        }

        return false;
    }

    internal bool TryGetStaticProfile(
        string shareAccessName,
        string entryId,
        out StaticCapabilityProfile? staticProfile,
        out long fileLength)
    {
        staticProfile = null;
        fileLength = 0;
        if (string.IsNullOrWhiteSpace(shareAccessName) || string.IsNullOrWhiteSpace(entryId))
        {
            return false;
        }

        string normalizedShare = NormalizeShareName(shareAccessName);
        lock (_sharesLock)
        {
            if (!_shares.TryGetValue(normalizedShare, out VirtualShareTable? share))
            {
                return false;
            }

            foreach (PinnedVirtualFileEntry entry in share.EntriesByName.Values)
            {
                if (string.Equals(entry.EntryId, entryId, StringComparison.OrdinalIgnoreCase))
                {
                    StaticCapabilityProfile? profile = entry.StaticProfile;
                    if (profile is null)
                    {
                        return false;
                    }

                    staticProfile = profile;
                    fileLength = entry.TryGetLength(out long len) ? len : profile.FileSizeBytes;
                    return true;
                }
            }
        }

        return false;
    }

    internal StaticCapabilityProfile? AnalyzeEntryStaticCapabilities(
        string shareAccessName,
        string entryId,
        string guestPath,
        bool allowTier2 = false)
    {
        if (Volatile.Read(ref _disposed) != 0
            || string.IsNullOrWhiteSpace(shareAccessName)
            || string.IsNullOrWhiteSpace(entryId))
        {
            return null;
        }

        string normalizedShare = NormalizeShareName(shareAccessName);
        PinnedVirtualFileEntry? target = null;
        lock (_sharesLock)
        {
            if (_shares.TryGetValue(normalizedShare, out VirtualShareTable? share))
            {
                foreach (PinnedVirtualFileEntry entry in share.EntriesByName.Values)
                {
                    if (string.Equals(entry.EntryId, entryId, StringComparison.OrdinalIgnoreCase))
                    {
                        target = entry;
                        break;
                    }
                }
            }
        }

        if (target is null)
        {
            return null;
        }

        string effectiveGuestPath = !string.IsNullOrWhiteSpace(guestPath)
            ? guestPath.Trim()
            : target.VirtualFileName;
        return target.TryAnalyzeStaticCapabilities(effectiveGuestPath, allowTier2);
    }

    private static bool IsMeaningfulStaticProfile(StaticCapabilityProfile profile) =>
        profile.FormatKind != StaticArtifactFormatKind.Unknown
        || profile.CapabilityBits != StaticCapabilityBits.None
        || profile.StructuralFlags != StaticStructuralAnomalies.None
        || profile.Capabilities.Count > 0;

    public void AddDetachedEntry(DetachedVirtualPlan9Entry entry)
    {
        ArgumentNullException.ThrowIfNull(entry);
        AddOrAppendFile(
            entry.ShareAccessName,
            entry.EntryId,
            entry.VirtualFileName,
            entry.HostPath,
            entry.Handle,
            entry.InitialLength,
            entry.CreationTimeUtc,
            entry.LastWriteTimeUtc,
            entry.LastAccessTimeUtc,
            entry.PreInspection,
            staticProfile: entry.StaticProfile,
            analyzeStaticSynchronously: entry.StaticProfile is null);
    }

    /// <summary>
    /// Stops accepting connections, waits for all active 9P client tasks to drain completely so no
    /// concurrent reader touches any <see cref="SafeFileHandle"/>, and transfers ownership of all
    /// pinned read-only handles to the caller without disposing them (used across guest OS reboots).
    /// </summary>
    public async Task<List<DetachedVirtualPlan9Entry>> DetachAllEntriesAndDisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return [];
        }

        await StopListenersAndDrainClientsAsync().ConfigureAwait(false);

        List<DetachedVirtualPlan9Entry> detached = [];
        try
        {
            lock (_sharesLock)
            {
                foreach (VirtualShareTable share in _shares.Values)
                {
                    foreach (PinnedVirtualFileEntry entry in share.EntriesByName.Values)
                    {
                        if (!entry.IsDisposed && !entry.Handle.IsInvalid && !entry.Handle.IsClosed)
                        {
                            long currentLength = entry.TryGetLength(out long len) ? len : 0L;
                            detached.Add(new DetachedVirtualPlan9Entry(
                                ShareAccessName: share.AccessName,
                                EntryId: entry.EntryId,
                                VirtualFileName: entry.VirtualFileName,
                                HostPath: entry.HostPath,
                                Handle: entry.Handle,
                                InitialLength: currentLength,
                                CreationTimeUtc: entry.CreationTimeUtc,
                                LastWriteTimeUtc: entry.LastWriteTimeUtc,
                                LastAccessTimeUtc: entry.LastAccessTimeUtc,
                                PreInspection: entry.PreInspection,
                                StaticProfile: entry.StaticProfile));
                        }
                    }

                    share.EntriesByName.Clear();
                }

                _shares.Clear();
            }
        }
        finally
        {
            _connectionSlots.Dispose();
            _shutdownCts.Dispose();
        }

        return detached;
    }

    public bool RemoveEntry(string shareAccessName, string entryId, out bool shareIsNowEmpty)
    {
        shareIsNowEmpty = false;
        if (string.IsNullOrWhiteSpace(shareAccessName) || string.IsNullOrWhiteSpace(entryId))
        {
            return false;
        }

        string normalizedShare = NormalizeShareName(shareAccessName);
        PinnedVirtualFileEntry? removed = null;

        lock (_sharesLock)
        {
            if (!_shares.TryGetValue(normalizedShare, out VirtualShareTable? share))
            {
                return false;
            }

            string? keyToRemove = null;
            foreach (KeyValuePair<string, PinnedVirtualFileEntry> kvp in share.EntriesByName)
            {
                if (string.Equals(kvp.Value.EntryId, entryId, StringComparison.OrdinalIgnoreCase))
                {
                    keyToRemove = kvp.Key;
                    removed = kvp.Value;
                    break;
                }
            }

            if (keyToRemove is null)
            {
                return false;
            }

            share.EntriesByName.Remove(keyToRemove);
            share.RootVersion++;
            share.UpdatedAtUtc = DateTime.UtcNow;

            if (share.EntriesByName.Count == 0)
            {
                _shares.Remove(normalizedShare);
                shareIsNowEmpty = true;
            }
        }

        removed?.DisposeHandle();
        return true;
    }

    public bool RemoveShare(string shareAccessName)
    {
        if (string.IsNullOrWhiteSpace(shareAccessName))
        {
            return false;
        }

        string normalizedShare = NormalizeShareName(shareAccessName);
        List<PinnedVirtualFileEntry>? entriesToDispose = null;

        lock (_sharesLock)
        {
            if (!_shares.Remove(normalizedShare, out VirtualShareTable? share))
            {
                return false;
            }

            entriesToDispose = [.. share.EntriesByName.Values];
            share.EntriesByName.Clear();
        }

        for (int i = 0; i < entriesToDispose.Count; i++)
        {
            entriesToDispose[i].DisposeHandle();
        }

        return true;
    }

    public HashSet<string> GetEntryNamesSnapshot(string shareAccessName)
    {
        var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(shareAccessName))
        {
            return names;
        }

        string normalizedShare = NormalizeShareName(shareAccessName);
        lock (_sharesLock)
        {
            if (_shares.TryGetValue(normalizedShare, out VirtualShareTable? share))
            {
                foreach (string name in share.EntriesByName.Keys)
                {
                    names.Add(name);
                }
            }
        }

        return names;
    }

    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        try
        {
            await StopListenersAndDrainClientsAsync().ConfigureAwait(false);
        }
        finally
        {
            List<PinnedVirtualFileEntry> allEntries = [];
            lock (_sharesLock)
            {
                foreach (VirtualShareTable share in _shares.Values)
                {
                    allEntries.AddRange(share.EntriesByName.Values);
                    share.EntriesByName.Clear();
                }

                _shares.Clear();
            }

            for (int i = 0; i < allEntries.Count; i++)
            {
                allEntries[i].DisposeHandle();
            }

            _connectionSlots.Dispose();
            _shutdownCts.Dispose();
        }
    }

    private async Task StopListenersAndDrainClientsAsync()
    {
        await _shutdownCts.CancelAsync().ConfigureAwait(false);

        try
        {
            _hvSocketListener?.Dispose();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogClientDisconnected(_logger, _runtimeVmId, ex);
        }

        _hvSocketListener = null;

        if (_tcpListener is not null)
        {
            try
            {
                _tcpListener.Stop();
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                // Ignore stop errors during teardown.
            }

            _tcpListener.Dispose();
            _tcpListener = null;
        }

        try
        {
            _customStop?.Invoke();
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            LogClientDisconnected(_logger, _runtimeVmId, ex);
        }

        if (_acceptLoopTask is not null)
        {
            try
            {
                await _acceptLoopTask.ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                // Expected during shutdown.
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogClientDisconnected(_logger, _runtimeVmId, ex);
            }
        }

        Task[] clients = [.. _activeClientTasks.Values];
        if (clients.Length > 0)
        {
            try
            {
                await Task.WhenAll(clients).ConfigureAwait(false);
            }
            catch (Exception ex) when (ex is not OutOfMemoryException)
            {
                LogClientDisconnected(_logger, _runtimeVmId, ex);
            }
        }
    }

    private async Task AcceptLoopAsync(CancellationToken cancellationToken)
    {
        while (!cancellationToken.IsCancellationRequested)
        {
            Stream? stream = null;
            TcpClient? tcpClient = null;
            try
            {
                if (_hvSocketListener is not null)
                {
                    stream = await _hvSocketListener.AcceptAsync(cancellationToken).ConfigureAwait(false);
                }
                else if (_tcpListener is not null)
                {
                    tcpClient = await _tcpListener.AcceptTcpClientAsync(cancellationToken).ConfigureAwait(false);
                    stream = tcpClient.GetStream();
                }
                else if (_customAcceptAsync is not null)
                {
                    stream = await _customAcceptAsync(cancellationToken).ConfigureAwait(false);
                    if (stream is null)
                    {
                        break;
                    }
                }
                else
                {
                    break;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (ObjectDisposedException)
            {
                break;
            }
            catch (SocketException) when (cancellationToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex) when (ex is IOException or SocketException)
            {
                LogAcceptError(_logger, _runtimeVmId, ex);
                continue;
            }

            if (stream is null)
            {
                tcpClient?.Dispose();
                continue;
            }

            if (!_connectionSlots.Wait(0, CancellationToken.None))
            {
                await DisposeAcceptedClientBestEffortAsync(stream, tcpClient).ConfigureAwait(false);
                continue;
            }

            long clientId = Interlocked.Increment(ref _nextClientId);
            Stream acceptedStream = stream;
            TcpClient? acceptedTcp = tcpClient;

            Task clientTask = Task.Run(
                async () =>
                {
                    try
                    {
                        await ServeClientAsync(acceptedStream, cancellationToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        await DisposeAcceptedClientBestEffortAsync(acceptedStream, acceptedTcp).ConfigureAwait(false);
                        _connectionSlots.Release();
                    }
                },
                CancellationToken.None);

            _activeClientTasks[clientId] = clientTask;
            _ = clientTask.ContinueWith(
                completedTask =>
                {
                    _ = completedTask;
                    _ = _activeClientTasks.TryRemove(clientId, out _);
                },
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default);
        }
    }

    private async Task ServeClientAsync(Stream stream, CancellationToken cancellationToken)
    {
        try
        {
            if (_runtimeVmId != Guid.Empty
                && stream is HvSocketStream hvStream
                && hvStream.RemoteVmId != _runtimeVmId)
            {
                LogPeerVmMismatch(_logger, _runtimeVmId, hvStream.RemoteVmId);
                return;
            }

            byte[]? sessionKey = _sessionKeyProvider();
            if (sessionKey is null || sessionKey.Length != HvSocketChannelAuth.SessionKeyBytes)
            {
                return;
            }

            bool authenticated = await HvSocketChannelAuth.AuthenticateServerAsync(
                stream,
                sessionKey,
                HvSocketAuthChannel.VirtualPlan9,
                cancellationToken: cancellationToken).ConfigureAwait(false);
            if (!authenticated)
            {
                return;
            }

            uint negotiatedMSize = Plan9Protocol.DefaultMSize;
            var fids = new Dictionary<uint, BoundFid>();
            byte[] headerBuf = new byte[sizeof(uint)];

            while (!cancellationToken.IsCancellationRequested)
            {
                if (!await TryReadExactAsync(stream, headerBuf, cancellationToken).ConfigureAwait(false))
                {
                    break;
                }

                uint frameSize = BinaryPrimitives.ReadUInt32LittleEndian(headerBuf);
                uint maxAllowedFrame = Math.Max(negotiatedMSize, MaxMSize);
                if (frameSize < Plan9Protocol.HeaderSize || frameSize > maxAllowedFrame)
                {
                    break;
                }

                byte[] frameBuffer = ArrayPool<byte>.Shared.Rent((int)frameSize);
                try
                {
                    headerBuf.CopyTo(frameBuffer, 0);
                    int remaining = (int)frameSize - sizeof(uint);
                    if (!await TryReadExactAsync(stream, frameBuffer.AsMemory(sizeof(uint), remaining), cancellationToken)
                            .ConfigureAwait(false))
                    {
                        break;
                    }

                    if (!Plan9Protocol.IsRequestMessageType(frameBuffer[sizeof(uint)]))
                    {
                        throw new InvalidDataException(
                            $"Guest sent non-request 9P message type 0x{frameBuffer[sizeof(uint)]:X2} to host Plan 9 server.");
                    }

                    P9Message request = Plan9Protocol.Decode(frameBuffer.AsSpan(0, (int)frameSize));
                    byte[]? rentedReadBuffer = null;
                    try
                    {
                        P9Message response = DispatchMessage(request, ref negotiatedMSize, fids, out rentedReadBuffer);
                        await SendResponseAsync(stream, response, cancellationToken).ConfigureAwait(false);
                    }
                    finally
                    {
                        if (rentedReadBuffer is not null)
                        {
                            ArrayPool<byte>.Shared.Return(rentedReadBuffer);
                        }
                    }
                }
                finally
                {
                    ArrayPool<byte>.Shared.Return(frameBuffer);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            // Expected on shutdown.
        }
        catch (Exception ex) when (ex is IOException or SocketException or InvalidDataException or OverflowException or ObjectDisposedException)
        {
            LogClientDisconnected(_logger, _runtimeVmId, ex);
        }
    }

    private P9Message DispatchMessage(
        P9Message request,
        ref uint negotiatedMSize,
        Dictionary<uint, BoundFid> fids,
        out byte[]? rentedReadBuffer)
    {
        rentedReadBuffer = null;
        return request switch
        {
            TversionMessage m => HandleVersion(m, ref negotiatedMSize, fids),
            TattachMessage m => HandleAttach(m, fids),
            TwalkMessage m => HandleWalk(m, fids),
            TgetattrMessage m => HandleGetAttr(m, fids),
            TlopenMessage m => HandleOpen(m, negotiatedMSize, fids),
            TreadMessage m => HandleRead(m, negotiatedMSize, fids, out rentedReadBuffer),
            TreaddirMessage m => HandleReadDir(m, negotiatedMSize, fids),
            TclunkMessage m => HandleClunk(m, fids),
            TstatfsMessage m => HandleStatFs(m, fids),
            TfsyncMessage m => new RfsyncMessage(m.Tag),
            TflushMessage m => new RflushMessage(m.Tag),
            TlcreateMessage or TmkdirMessage or TwriteMessage or TsetattrMessage or TrenameatMessage or TunlinkatMessage =>
                new RlerrorMessage(request.Tag, P9Errno.EROFS),
            _ => new RlerrorMessage(request.Tag, P9Errno.EOPNOTSUPP),
        };
    }

    private static RversionMessage HandleVersion(
        TversionMessage msg,
        ref uint negotiatedMSize,
        Dictionary<uint, BoundFid> fids)
    {
        fids.Clear();
        if (!string.Equals(msg.Version, Plan9Protocol.ProtocolVersion, StringComparison.Ordinal))
        {
            return new RversionMessage(msg.Tag, MinMSize, "unknown");
        }

        negotiatedMSize = Math.Clamp(msg.MSize, MinMSize, MaxMSize);
        return new RversionMessage(msg.Tag, negotiatedMSize, Plan9Protocol.ProtocolVersion);
    }

    private P9Message HandleAttach(TattachMessage msg, Dictionary<uint, BoundFid> fids)
    {
        if (fids.Count >= MaxFidsPerConnection && !fids.ContainsKey(msg.Fid))
        {
            return new RlerrorMessage(msg.Tag, P9Errno.ENOMEM);
        }

        string shareName = NormalizeShareName(msg.Aname);
        lock (_sharesLock)
        {
            if (!_shares.TryGetValue(shareName, out VirtualShareTable? share))
            {
                return new RlerrorMessage(msg.Tag, P9Errno.ENOENT);
            }

            fids[msg.Fid] = new BoundFid(share, file: null);
            return new RattachMessage(msg.Tag, share.RootQid);
        }
    }

    private P9Message HandleWalk(TwalkMessage msg, Dictionary<uint, BoundFid> fids)
    {
        if (!fids.TryGetValue(msg.Fid, out BoundFid? current))
        {
            return new RlerrorMessage(msg.Tag, P9Errno.EBADF);
        }

        if (msg.Names.Count > Plan9Protocol.MaxWalkElements)
        {
            return new RlerrorMessage(msg.Tag, P9Errno.EINVAL);
        }

        if (msg.NewFid != msg.Fid && fids.Count >= MaxFidsPerConnection && !fids.ContainsKey(msg.NewFid))
        {
            return new RlerrorMessage(msg.Tag, P9Errno.ENOMEM);
        }

        if (msg.Names.Count == 0)
        {
            fids[msg.NewFid] = new BoundFid(current.Share, current.File);
            return new RwalkMessage(msg.Tag, []);
        }

        var qids = new List<P9Qid>(msg.Names.Count);
        VirtualShareTable share = current.Share;
        PinnedVirtualFileEntry? cursorFile = current.File;

        lock (_sharesLock)
        {
            if (!_shares.TryGetValue(share.AccessName, out VirtualShareTable? currentShare)
                || !ReferenceEquals(currentShare, share))
            {
                return new RlerrorMessage(msg.Tag, P9Errno.ENOENT);
            }

            for (int i = 0; i < msg.Names.Count; i++)
            {
                string segment = msg.Names[i];
                if (string.Equals(segment, ".", StringComparison.Ordinal))
                {
                    qids.Add(cursorFile is null ? share.RootQid : cursorFile.Qid);
                    continue;
                }

                if (string.Equals(segment, "..", StringComparison.Ordinal))
                {
                    cursorFile = null;
                    qids.Add(share.RootQid);
                    continue;
                }

                if (cursorFile is not null)
                {
                    // Cannot descend into a regular file.
                    if (i == 0)
                    {
                        return new RlerrorMessage(msg.Tag, P9Errno.ENOTDIR);
                    }

                    break;
                }

                if (!share.EntriesByName.TryGetValue(segment, out PinnedVirtualFileEntry? matched)
                    || matched.IsDisposed)
                {
                    if (i == 0)
                    {
                        return new RlerrorMessage(msg.Tag, P9Errno.ENOENT);
                    }

                    break;
                }

                cursorFile = matched;
                qids.Add(matched.Qid);
            }
        }

        if (qids.Count == msg.Names.Count)
        {
            fids[msg.NewFid] = new BoundFid(share, cursorFile);
        }

        return new RwalkMessage(msg.Tag, qids);
    }

    private P9Message HandleGetAttr(TgetattrMessage msg, Dictionary<uint, BoundFid> fids)
    {
        if (!fids.TryGetValue(msg.Fid, out BoundFid? bound))
        {
            return new RlerrorMessage(msg.Tag, P9Errno.EBADF);
        }

        if (bound.IsRoot)
        {
            P9Qid rootQid;
            DateTime updatedUtc;
            lock (_sharesLock)
            {
                if (!_shares.TryGetValue(bound.Share.AccessName, out VirtualShareTable? currentShare)
                    || !ReferenceEquals(currentShare, bound.Share))
                {
                    return new RlerrorMessage(msg.Tag, P9Errno.ENOENT);
                }

                rootQid = bound.Share.RootQid;
                updatedUtc = bound.Share.UpdatedAtUtc;
            }

            (ulong sec, ulong nsec) = ToUnixSecondsAndNanos(updatedUtc);
            var attr = new P9StatAttr(
                Valid: P9GetattrMask.Basic,
                Qid: rootQid,
                Mode: P9FileMode.Directory | P9FileMode.ReadOnlyDirectoryPermissions,
                Uid: 0,
                Gid: 0,
                Nlink: 2,
                Rdev: 0,
                Size: 0,
                BlkSize: 4096,
                Blocks: 0,
                AtimeSec: sec,
                AtimeNsec: nsec,
                MtimeSec: sec,
                MtimeNsec: nsec,
                CtimeSec: sec,
                CtimeNsec: nsec,
                BtimeSec: sec,
                BtimeNsec: nsec);
            return new RgetattrMessage(msg.Tag, attr);
        }

        PinnedVirtualFileEntry file = bound.File!;
        if (!file.TryGetLength(out long fileLength))
        {
            return new RlerrorMessage(msg.Tag, P9Errno.ENOENT);
        }

        (ulong aSec, ulong aNsec) = ToUnixSecondsAndNanos(file.LastAccessTimeUtc);
        (ulong mSec, ulong mNsec) = ToUnixSecondsAndNanos(file.LastWriteTimeUtc);
        (ulong bSec, ulong bNsec) = ToUnixSecondsAndNanos(file.CreationTimeUtc);
        ulong sizeU64 = (ulong)Math.Max(0L, fileLength);
        ulong blocks = (sizeU64 + 511ul) / 512ul;

        var fileAttr = new P9StatAttr(
            Valid: P9GetattrMask.Basic | P9GetattrMask.Btime,
            Qid: file.Qid,
            Mode: P9FileMode.RegularFile | P9FileMode.ReadOnlyFilePermissions,
            Uid: 0,
            Gid: 0,
            Nlink: 1,
            Rdev: 0,
            Size: sizeU64,
            BlkSize: 4096,
            Blocks: blocks,
            AtimeSec: aSec,
            AtimeNsec: aNsec,
            MtimeSec: mSec,
            MtimeNsec: mNsec,
            CtimeSec: mSec,
            CtimeNsec: mNsec,
            BtimeSec: bSec,
            BtimeNsec: bNsec);

        return new RgetattrMessage(msg.Tag, fileAttr);
    }

    private P9Message HandleOpen(TlopenMessage msg, uint negotiatedMSize, Dictionary<uint, BoundFid> fids)
    {
        if (!fids.TryGetValue(msg.Fid, out BoundFid? bound))
        {
            return new RlerrorMessage(msg.Tag, P9Errno.EBADF);
        }

        const uint WriteFlags = P9OpenFlags.O_CREAT | P9OpenFlags.O_TRUNC | P9OpenFlags.O_APPEND;
        if ((msg.Flags & P9OpenFlags.O_ACCMODE) != P9OpenFlags.O_RDONLY
            || (msg.Flags & WriteFlags) != 0)
        {
            return new RlerrorMessage(msg.Tag, P9Errno.EROFS);
        }

        uint ioUnit = negotiatedMSize > ReadReplyHeaderOverhead + 16
            ? negotiatedMSize - ReadReplyHeaderOverhead
            : 4096u;

        if (bound.IsRoot)
        {
            lock (_sharesLock)
            {
                if (!_shares.TryGetValue(bound.Share.AccessName, out VirtualShareTable? currentShare)
                    || !ReferenceEquals(currentShare, bound.Share))
                {
                    return new RlerrorMessage(msg.Tag, P9Errno.ENOENT);
                }

                return new RlopenMessage(msg.Tag, bound.Share.RootQid, ioUnit);
            }
        }

        if (bound.File!.IsDisposed)
        {
            return new RlerrorMessage(msg.Tag, P9Errno.ENOENT);
        }

        return new RlopenMessage(msg.Tag, bound.File.Qid, ioUnit);
    }

    private static P9Message HandleRead(
        TreadMessage msg,
        uint negotiatedMSize,
        Dictionary<uint, BoundFid> fids,
        out byte[]? rentedReadBuffer)
    {
        rentedReadBuffer = null;
        if (!fids.TryGetValue(msg.Fid, out BoundFid? bound))
        {
            return new RlerrorMessage(msg.Tag, P9Errno.EBADF);
        }

        if (bound.IsRoot)
        {
            return new RlerrorMessage(msg.Tag, P9Errno.EISDIR);
        }

        if (!bound.File!.TryGetLength(out long fileLength))
        {
            return new RlerrorMessage(msg.Tag, P9Errno.ENOENT);
        }

        if (fileLength <= 0 || msg.Offset > long.MaxValue || (long)msg.Offset >= fileLength)
        {
            return new RreadMessage(msg.Tag, ReadOnlyMemory<byte>.Empty);
        }

        uint maxPayload = negotiatedMSize > ReadReplyHeaderOverhead
            ? negotiatedMSize - ReadReplyHeaderOverhead
            : 0u;
        long remainingBytes = fileLength - (long)msg.Offset;
        int toRead = (int)Math.Min(Math.Min((long)msg.Count, maxPayload), remainingBytes);
        if (toRead <= 0)
        {
            return new RreadMessage(msg.Tag, ReadOnlyMemory<byte>.Empty);
        }

        byte[] buffer = ArrayPool<byte>.Shared.Rent(toRead);
        try
        {
            if (!bound.File.TryReadAt((long)msg.Offset, buffer.AsSpan(0, toRead), out int bytesRead))
            {
                ArrayPool<byte>.Shared.Return(buffer);
                return new RlerrorMessage(msg.Tag, P9Errno.ENOENT);
            }

            if (bytesRead <= 0)
            {
                ArrayPool<byte>.Shared.Return(buffer);
                return new RreadMessage(msg.Tag, ReadOnlyMemory<byte>.Empty);
            }

            rentedReadBuffer = buffer;
            return new RreadMessage(msg.Tag, buffer.AsMemory(0, bytesRead));
        }
        catch (IOException ex)
        {
            ArrayPool<byte>.Shared.Return(buffer);
            return new RlerrorMessage(msg.Tag, P9Errno.FromException(ex));
        }
        catch (UnauthorizedAccessException)
        {
            ArrayPool<byte>.Shared.Return(buffer);
            return new RlerrorMessage(msg.Tag, P9Errno.EACCES);
        }
        catch
        {
            ArrayPool<byte>.Shared.Return(buffer);
            throw;
        }
    }

    private P9Message HandleReadDir(TreaddirMessage msg, uint negotiatedMSize, Dictionary<uint, BoundFid> fids)
    {
        if (!fids.TryGetValue(msg.Fid, out BoundFid? bound))
        {
            return new RlerrorMessage(msg.Tag, P9Errno.EBADF);
        }

        if (!bound.IsRoot)
        {
            return new RlerrorMessage(msg.Tag, P9Errno.ENOTDIR);
        }

        List<PinnedVirtualFileEntry> snapshot;
        lock (_sharesLock)
        {
            if (!_shares.TryGetValue(bound.Share.AccessName, out VirtualShareTable? currentShare)
                || !ReferenceEquals(currentShare, bound.Share))
            {
                return new RlerrorMessage(msg.Tag, P9Errno.ENOENT);
            }

            snapshot = [.. bound.Share.EntriesByName.Values];
        }

        snapshot.Sort(static (a, b) => a.QidPath.CompareTo(b.QidPath));

        uint maxPayload = negotiatedMSize > ReaddirReplyHeaderOverhead
            ? negotiatedMSize - ReaddirReplyHeaderOverhead
            : 0u;
        uint budget = Math.Min(msg.Count, maxPayload);

        var resultEntries = new List<P9DirEntry>();
        uint usedBytes = 0;

        for (int i = 0; i < snapshot.Count; i++)
        {
            PinnedVirtualFileEntry item = snapshot[i];
            ulong entryOffset = item.QidPath;
            if (entryOffset <= msg.Offset)
            {
                continue;
            }

            if (item.IsDisposed)
            {
                continue;
            }

            var dirEntry = new P9DirEntry(
                Qid: item.Qid,
                Offset: entryOffset,
                Type: P9DirEntryType.Reg,
                Name: item.VirtualFileName);
            uint entrySize = (uint)Plan9Protocol.GetDirEntryEncodedSize(dirEntry);
            if (usedBytes + entrySize > budget)
            {
                break;
            }

            resultEntries.Add(dirEntry);
            usedBytes += entrySize;
        }

        return new RreaddirMessage(msg.Tag, resultEntries);
    }

    private static RclunkMessage HandleClunk(TclunkMessage msg, Dictionary<uint, BoundFid> fids)
    {
        fids.Remove(msg.Fid);
        return new RclunkMessage(msg.Tag);
    }

    private P9Message HandleStatFs(TstatfsMessage msg, Dictionary<uint, BoundFid> fids)
    {
        if (!fids.TryGetValue(msg.Fid, out BoundFid? bound))
        {
            return new RlerrorMessage(msg.Tag, P9Errno.EBADF);
        }

        ulong totalBytes = 0;
        ulong fileCount = 0;
        lock (_sharesLock)
        {
            if (_shares.TryGetValue(bound.Share.AccessName, out VirtualShareTable? share))
            {
                fileCount = (ulong)share.EntriesByName.Count;
                foreach (PinnedVirtualFileEntry entry in share.EntriesByName.Values)
                {
                    if (entry.TryGetLength(out long len) && len > 0)
                    {
                        totalBytes += (ulong)len;
                    }
                }
            }
        }

        const uint BlockSize = 4096u;
        ulong blocks = Math.Max(1ul, (totalBytes + BlockSize - 1ul) / BlockSize);
        var statFs = new P9StatFs(
            Type: StatFsType9P,
            BlockSize: BlockSize,
            Blocks: blocks,
            BlocksFree: 0,
            BlocksAvailable: 0,
            Files: fileCount + 1ul,
            FilesFree: 0,
            FsId: bound.Share.RootQidPath,
            NameLen: 255u);

        return new RstatfsMessage(msg.Tag, statFs);
    }

    private static async Task SendResponseAsync(
        Stream stream,
        P9Message response,
        CancellationToken cancellationToken)
    {
        int size = Plan9Protocol.CalculateEncodedSize(response);
        byte[] buffer = ArrayPool<byte>.Shared.Rent(size);
        try
        {
            int written = Plan9Protocol.Encode(response, buffer.AsSpan(0, size));
            await stream.WriteAsync(buffer.AsMemory(0, written), cancellationToken).ConfigureAwait(false);
            await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    private static async Task<bool> TryReadExactAsync(
        Stream stream,
        Memory<byte> destination,
        CancellationToken cancellationToken)
    {
        int offset = 0;
        while (offset < destination.Length)
        {
            int read = await stream.ReadAsync(destination[offset..], cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                return false;
            }

            offset += read;
        }

        return true;
    }

    private static async Task DisposeAcceptedClientBestEffortAsync(Stream stream, TcpClient? tcpClient)
    {
        try
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
        catch (IOException)
        {
            // Ignore stream close errors.
        }
        catch (ObjectDisposedException)
        {
            // Ignore stream close errors.
        }

        tcpClient?.Dispose();
    }

    private static string NormalizeShareName(string shareName)
    {
        return shareName.Trim().TrimStart('/', '\\');
    }

    private static (ulong Seconds, ulong Nanoseconds) ToUnixSecondsAndNanos(DateTime utcTime)
    {
        DateTime utc = utcTime.Kind == DateTimeKind.Utc ? utcTime : utcTime.ToUniversalTime();
        if (utc <= DateTime.UnixEpoch)
        {
            return (0ul, 0ul);
        }

        long ticksSinceEpoch = utc.Ticks - DateTime.UnixEpoch.Ticks;
        ulong sec = (ulong)(ticksSinceEpoch / TimeSpan.TicksPerSecond);
        ulong remTicks = (ulong)(ticksSinceEpoch % TimeSpan.TicksPerSecond);
        return (sec, remTicks * 100ul);
    }

    [LoggerMessage(
        EventId = 2501,
        Level = LogLevel.Warning,
        Message = "Virtual read-only Plan 9 server accept failed for VM {RuntimeVmId}.")]
    private static partial void LogAcceptError(ILogger logger, Guid runtimeVmId, Exception exception);

    [LoggerMessage(
        EventId = 2502,
        Level = LogLevel.Warning,
        Message = "Rejected Virtual Plan 9 connection from unexpected peer VM {PeerVmId} (expected {ExpectedVmId}).")]
    private static partial void LogPeerVmMismatch(ILogger logger, Guid expectedVmId, Guid peerVmId);

    [LoggerMessage(
        EventId = 2503,
        Level = LogLevel.Debug,
        Message = "Virtual read-only Plan 9 client disconnected for VM {RuntimeVmId}.")]
    private static partial void LogClientDisconnected(ILogger logger, Guid runtimeVmId, Exception exception);
}
