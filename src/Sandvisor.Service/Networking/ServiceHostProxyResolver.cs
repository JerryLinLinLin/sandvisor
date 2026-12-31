using System.Collections.Concurrent;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Core.Networking;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Detection;

namespace Sandvisor.Service.Networking;

internal sealed record ServiceResolvedHostProxy(
    Uri? ProxyUri,
    bool AllowPrivateLanProxy)
{
    public static ServiceResolvedHostProxy Direct { get; } = new(null, false);
}

/// <summary>
/// Resolves effective per-SID host outbound proxies inside <c>Sandvisor.Service</c>
/// (<c>LocalSystem</c>) from <c>state.json</c> (<c>UserSettings[ownerSid]</c>) and read-only
/// <c>HKEY_USERS\&lt;ownerSid&gt;\...\Internet Settings</c> (plus machine policy/environment
/// provenance), while performing serialized one-time migration of legacy per-SID
/// <c>ModelVaultStore</c> <c>ModelProxyUrl</c> entries.
/// </summary>
internal sealed partial class ServiceHostProxyResolver : IDisposable
{
    private readonly SandvisorConfigStore _configStore;
    private readonly Func<string?, WindowsSystemProxyConfig> _systemProxyReader;
    private readonly ILogger _logger;
    private readonly ConcurrentDictionary<string, byte> _migratedLegacyProxySids = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, SemaphoreSlim> _migrationGates = new(StringComparer.OrdinalIgnoreCase);

    private ModelVaultStore? _modelVaultStore;
    private int _disposed;

    public ServiceHostProxyResolver(
        SandvisorConfigStore configStore,
        ILogger? logger = null,
        Func<string?, WindowsSystemProxyConfig>? systemProxyReader = null)
    {
        ArgumentNullException.ThrowIfNull(configStore);

        _configStore = configStore;
        _logger = logger ?? NullLogger.Instance;
        _systemProxyReader = systemProxyReader ?? WindowsUserProxyReader.ReadForUserSid;
    }

    public void AttachModelVaultStore(ModelVaultStore modelVaultStore)
    {
        ArgumentNullException.ThrowIfNull(modelVaultStore);
        Volatile.Write(ref _modelVaultStore, modelVaultStore);
    }

    public async Task EnsureLegacyProxyMigratedAsync(
        string? rawSid,
        CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _disposed) != 0)
        {
            return;
        }

        string? normalizedSid = SandvisorStateNormalizer.TryNormalizeUserSid(rawSid);
        if (string.IsNullOrWhiteSpace(normalizedSid))
        {
            return;
        }

        if (_migratedLegacyProxySids.ContainsKey(normalizedSid))
        {
            return;
        }

        ModelVaultStore? vaultStore = Volatile.Read(ref _modelVaultStore);
        if (vaultStore is null)
        {
            return;
        }

        SemaphoreSlim gate = _migrationGates.GetOrAdd(normalizedSid, static _ => new SemaphoreSlim(1, 1));
        bool acquired = false;
        try
        {
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            acquired = true;
            if (Volatile.Read(ref _disposed) != 0 || _migratedLegacyProxySids.ContainsKey(normalizedSid))
            {
                return;
            }

            if (!vaultStore.TryPeekLegacyProxy(
                normalizedSid,
                out bool vaultExists,
                out string? legacyProxyUrl,
                out bool legacyAllowPrivateLan))
            {
                // Transient read error: do not mark completed so a subsequent call retries.
                return;
            }

            if (!vaultExists || string.IsNullOrWhiteSpace(legacyProxyUrl))
            {
                _migratedLegacyProxySids[normalizedSid] = 0;
                return;
            }

            if (!HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
                legacyProxyUrl,
                allowPrivateLanProxy: true,
                out Uri? normalizedUri,
                out _,
                out string? validationError)
                || normalizedUri is null)
            {
                LogDiscardingInvalidLegacyProxy(_logger, normalizedSid, validationError ?? "Invalid legacy proxy URL.");
                if (vaultStore.TryClearLegacyProxy(normalizedSid))
                {
                    _migratedLegacyProxySids[normalizedSid] = 0;
                }

                return;
            }

            bool effectiveAllowPrivateLan = legacyAllowPrivateLan
                && HostProxyPolicy.RequiresAdminAuthorization(normalizedUri);
            if (HostProxyPolicy.IsLiteralPrivateLanProxy(normalizedUri) && !effectiveAllowPrivateLan)
            {
                LogDiscardingInvalidLegacyProxy(
                    _logger,
                    normalizedSid,
                    "Legacy private LAN proxy lacked administrator authorization.");
                if (vaultStore.TryClearLegacyProxy(normalizedSid))
                {
                    _migratedLegacyProxySids[normalizedSid] = 0;
                }

                return;
            }

            string normalizedStorageUrl = HostProxyPolicy.NormalizeForStorage(normalizedUri);
            bool migratedToState = await _configStore
                .TryMigrateUserHostProxyAsync(
                    normalizedSid,
                    HostProxyMode.Custom,
                    normalizedStorageUrl,
                    effectiveAllowPrivateLan,
                    cancellationToken)
                .ConfigureAwait(false);

            if (vaultStore.TryClearLegacyProxy(normalizedSid))
            {
                _migratedLegacyProxySids[normalizedSid] = 0;
                if (migratedToState)
                {
                    LogMigratedLegacyModelProxy(_logger, normalizedSid);
                }
            }
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (ObjectDisposedException) when (Volatile.Read(ref _disposed) != 0)
        {
            // Resolver is shutting down concurrently.
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            LogLegacyProxyMigrationFailed(_logger, normalizedSid, ex.Message);
        }
        finally
        {
            if (acquired)
            {
                try
                {
                    gate.Release();
                }
                catch (ObjectDisposedException)
                {
                    // Resolver disposed while migration was unwinding.
                }
            }
        }
    }

    public async Task<ServiceResolvedHostProxy> ResolveForUserAsync(
        string? ownerSid,
        Uri targetUri,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(targetUri);

        if (HostProxyPolicy.IsLoopbackTarget(targetUri))
        {
            return ServiceResolvedHostProxy.Direct;
        }

        await EnsureLegacyProxyMigratedAsync(ownerSid, cancellationToken).ConfigureAwait(false);

        SandvisorStateDocument state = await _configStore.GetStateAsync(cancellationToken).ConfigureAwait(false);
        SandvisorGlobalSettings effective = state.GetEffectiveSettingsForUser(ownerSid);

        switch (effective.HostProxyMode)
        {
            case HostProxyMode.Direct:
                return ServiceResolvedHostProxy.Direct;

            case HostProxyMode.Custom:
                if (string.IsNullOrWhiteSpace(effective.HostCustomProxyUrl))
                {
                    return ServiceResolvedHostProxy.Direct;
                }

                Uri? customProxy = HostProxyPolicy.ValidateCustomProxyUri(
                    effective.HostCustomProxyUrl,
                    allowPrivateLanProxy: effective.AllowPrivateLanHostProxy);
                return customProxy is null
                    ? ServiceResolvedHostProxy.Direct
                    : new ServiceResolvedHostProxy(customProxy, effective.AllowPrivateLanHostProxy);

            case HostProxyMode.System:
            default:
            {
                WindowsSystemProxyConfig sysConfig = _systemProxyReader(ownerSid);
                WindowsResolvedProxy resolved = WindowsUserProxyReader.ResolveProxyForTarget(
                    sysConfig,
                    targetUri,
                    allowPacEvaluation: false);

                if (string.IsNullOrWhiteSpace(resolved.RawProxy))
                {
                    return ServiceResolvedHostProxy.Direct;
                }

                if (!HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
                    resolved.RawProxy,
                    allowPrivateLanProxy: resolved.IsMachineAdminConfigured,
                    out Uri? parsedProxy,
                    out bool requiresPrivateLanAuth,
                    out string? errorMessage)
                    || parsedProxy is null)
                {
                    // Fail closed when the configured Windows system proxy is invalid or blocked
                    // instead of silently bypassing to direct.
                    throw new InvalidOperationException(
                        requiresPrivateLanAuth
                            ? "Windows system proxy points to a private LAN address, which requires administrator authorization in Settings > Network proxy (Custom)."
                            : errorMessage ?? "Windows system proxy configuration is invalid.");
                }

                return new ServiceResolvedHostProxy(parsedProxy, resolved.IsMachineAdminConfigured);
            }
        }
    }

    public async Task<ServiceResolvedHostProxy> ResolveForModelProfileAsync(
        string? ownerSid,
        ModelProfileRecord profile,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(profile);

        if (profile.Protocol == ModelProtocolKind.BuiltinOffline)
        {
            return ServiceResolvedHostProxy.Direct;
        }

        // Classify the model endpoint BEFORE consulting host proxy settings so LoopbackLocal,
        // PrivateLanGateway, and plaintext HTTP models never fail or route through a proxy.
        (Uri endpointUri, _) = ModelProtocolClients.ResolveEndpointUri(profile, out ModelEndpointClass endpointClass);
        bool isHttps = string.Equals(endpointUri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        if (endpointClass != ModelEndpointClass.CloudPublic || !isHttps)
        {
            return ServiceResolvedHostProxy.Direct;
        }

        return await ResolveForUserAsync(ownerSid, endpointUri, cancellationToken).ConfigureAwait(false);
    }

    public void Dispose()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }

        foreach (SemaphoreSlim gate in _migrationGates.Values)
        {
            gate.Dispose();
        }

        _migrationGates.Clear();
    }

    [LoggerMessage(
        EventId = 2951,
        Level = LogLevel.Information,
        Message = "Migrated legacy per-user AI model proxy into host proxy settings for user {UserSid}.")]
    private static partial void LogMigratedLegacyModelProxy(ILogger logger, string userSid);

    [LoggerMessage(
        EventId = 2952,
        Level = LogLevel.Warning,
        Message = "Cleared unsupported legacy AI model proxy for user {UserSid}: {Reason}")]
    private static partial void LogDiscardingInvalidLegacyProxy(ILogger logger, string userSid, string reason);

    [LoggerMessage(
        EventId = 2953,
        Level = LogLevel.Warning,
        Message = "Deferred legacy AI model proxy migration for user {UserSid}: {Reason}")]
    private static partial void LogLegacyProxyMigrationFailed(ILogger logger, string userSid, string reason);
}
