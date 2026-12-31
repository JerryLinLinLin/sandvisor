using System.Collections.Concurrent;
using System.Net;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Models;

namespace Sandvisor.Core.Networking;

/// <summary>
/// Per-operation <see cref="IWebProxy"/> for user-context Sandvisor HTTP clients
/// (<c>UpdateFeedClient</c>, <c>CatalogFeedClient</c>, <c>WingetIndexReader</c>).
/// Snapshots the user's configured <see cref="HostProxyMode"/> once per client instance,
/// evaluates live Windows <c>HKCU</c> proxy settings (including <c>socks=</c> and bounded WinHTTP
/// PAC resolution) in <see cref="HostProxyMode.System"/> mode, always bypasses loopback targets,
/// and never uses ambient/NTLM credentials.
/// </summary>
public sealed class SandvisorHostWebProxy : IWebProxy
{
    private const int MaxCachedPacEntries = 64;

    private readonly record struct PacCacheKey(string PacUrl, string Scheme, string Host, int Port);

    private readonly HostProxySettingsSnapshot _settings;
    private readonly Uri? _validatedCustomProxyUri;
    private readonly Func<WindowsSystemProxyConfig> _systemConfigReader;
    private readonly Func<string, Uri, WinHttpPacLookupResult>? _pacEvaluatorOverride;
    private readonly ConcurrentDictionary<PacCacheKey, WinHttpPacLookupResult> _pacCache = new();

    public SandvisorHostWebProxy(
        HostProxySettingsSnapshot settings,
        Func<WindowsSystemProxyConfig>? systemConfigReader = null,
        Func<string, Uri, WinHttpPacLookupResult>? pacEvaluatorOverride = null)
    {
        ArgumentNullException.ThrowIfNull(settings);

        _settings = HostProxyLocalStore.NormalizeSnapshot(settings);
        _systemConfigReader = systemConfigReader ?? WindowsUserProxyReader.ReadCurrentUser;
        _pacEvaluatorOverride = pacEvaluatorOverride;

        if (_settings.Mode == HostProxyMode.Custom
            && !string.IsNullOrWhiteSpace(_settings.CustomProxyUrl)
            && HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
                _settings.CustomProxyUrl,
                allowPrivateLanProxy: true,
                out Uri? parsed,
                out _,
                out _))
        {
            _validatedCustomProxyUri = parsed;
        }
    }

    public ICredentials? Credentials
    {
        get => null;
        set { }
    }

    public static void ConfigureUserProxy(
        SocketsHttpHandler handler,
        Func<HostProxySettingsSnapshot>? proxySettingsProvider = null,
        Func<WindowsSystemProxyConfig>? systemConfigReader = null,
        Func<string, Uri, WinHttpPacLookupResult>? pacEvaluatorOverride = null)
    {
        ArgumentNullException.ThrowIfNull(handler);

        HostProxySettingsSnapshot snapshot = proxySettingsProvider is not null
            ? (proxySettingsProvider() ?? HostProxySettingsSnapshot.SystemDefault)
            : HostProxyLocalStore.ReadCurrent();

        handler.DefaultProxyCredentials = null;
        handler.Credentials = null;
        handler.PreAuthenticate = false;

        if (snapshot.Mode == HostProxyMode.Direct)
        {
            handler.UseProxy = false;
            handler.Proxy = null;
            return;
        }

        handler.UseProxy = true;
        handler.Proxy = new SandvisorHostWebProxy(snapshot, systemConfigReader, pacEvaluatorOverride);
    }

    public bool IsBypassed(Uri host)
    {
        ArgumentNullException.ThrowIfNull(host);

        if (_settings.Mode == HostProxyMode.Direct)
        {
            return true;
        }

        if (HostProxyPolicy.IsLoopbackTarget(host))
        {
            return true;
        }

        if (_settings.Mode == HostProxyMode.Custom)
        {
            return _validatedCustomProxyUri is null;
        }

        // Defer full registry/override/PAC evaluation to GetProxy so SocketsHttpHandler resolves once.
        return false;
    }

    public Uri? GetProxy(Uri destination)
    {
        ArgumentNullException.ThrowIfNull(destination);

        if (_settings.Mode == HostProxyMode.Direct || HostProxyPolicy.IsLoopbackTarget(destination))
        {
            return null;
        }

        if (_settings.Mode == HostProxyMode.Custom)
        {
            return _validatedCustomProxyUri;
        }

        WindowsSystemProxyConfig sysConfig = _systemConfigReader();
        WindowsResolvedProxy resolved = WindowsUserProxyReader.ResolveProxyForTarget(
            sysConfig,
            destination,
            allowPacEvaluation: true,
            pacEvaluatorOverride: EvaluatePacCached);

        if (string.IsNullOrWhiteSpace(resolved.RawProxy))
        {
            return null;
        }

        return HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
            resolved.RawProxy,
            allowPrivateLanProxy: true,
            out Uri? validated,
            out _,
            out _)
            ? validated
            : null;
    }

    private WinHttpPacLookupResult EvaluatePacCached(string pacUrl, Uri targetUri)
    {
        var key = new PacCacheKey(
            pacUrl,
            targetUri.Scheme.ToLowerInvariant(),
            targetUri.DnsSafeHost.ToLowerInvariant(),
            targetUri.Port);

        if (_pacCache.TryGetValue(key, out WinHttpPacLookupResult? cached))
        {
            return cached;
        }

        WinHttpPacLookupResult result = _pacEvaluatorOverride is not null
            ? _pacEvaluatorOverride(pacUrl, targetUri)
            : WinHttpPacResolver.Resolve(pacUrl, targetUri);

        if (_pacCache.Count < MaxCachedPacEntries)
        {
            _pacCache.TryAdd(key, result);
        }

        return result;
    }
}
