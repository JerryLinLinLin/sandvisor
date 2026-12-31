using System.Globalization;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Sandvisor.Core.Networking;

namespace Sandvisor.Core.Interop;

public sealed record WinHttpPacLookupResult(
    bool Succeeded,
    Uri? ProxyUri,
    bool IsExplicitDirect);

/// <summary>
/// Bounded, Native-AOT-safe out-of-process PAC (<c>AutoConfigURL</c>) evaluator using Windows
/// WinHTTP async proxy resolver APIs (<c>WinHttpOpen(WINHTTP_FLAG_ASYNC)</c> +
/// <c>WinHttpCreateProxyResolver</c> + <c>WinHttpGetProxyForUrlEx</c> +
/// <c>WinHttpGetProxyResult</c>). Strictly for interactive desktop user processes — never called
/// from <c>Sandvisor.Service</c> (<c>LocalSystem</c>), never triggers WPAD auto-detection, and
/// never sends ambient logon credentials.
/// </summary>
internal static unsafe partial class WinHttpPacResolver
{
    private const uint WinHttpAccessTypeNoProxy = 0x00000001u;
    private const uint WinHttpFlagAsync = 0x10000000u;
    private const uint WinHttpAutoProxyConfigUrl = 0x00000002u;
    private const uint WinHttpCallbackStatusHandleClosing = 0x00000800u;
    private const uint WinHttpCallbackStatusRequestError = 0x00200000u;
    private const uint WinHttpCallbackStatusGetProxyForUrlComplete = 0x01000000u;
    private const uint WinHttpCallbackNotificationMask =
        WinHttpCallbackStatusGetProxyForUrlComplete
        | WinHttpCallbackStatusRequestError
        | WinHttpCallbackStatusHandleClosing;

    private const int InternetSchemeHttp = 1;
    private const int InternetSchemeHttps = 2;
    private const int InternetSchemeSocks = 4;

    private const uint ErrorSuccess = 0u;
    private const uint ErrorIoPending = 997u;
    private static readonly nint s_invalidStatusCallback = new(-1);
    private static readonly TimeSpan s_defaultTimeout = TimeSpan.FromMilliseconds(3500);
    private static readonly TimeSpan s_handleCloseWaitTimeout = TimeSpan.FromSeconds(5);

    [StructLayout(LayoutKind.Sequential)]
    private struct WINHTTP_AUTOPROXY_OPTIONS
    {
        public uint dwFlags;
        public uint dwAutoDetectFlags;
        public nint lpszAutoConfigUrl;
        public nint lpvReserved;
        public uint dwReserved;
        public int fAutoLogonIfChallenged;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINHTTP_PROXY_RESULT_ENTRY
    {
        public int fProxy;
        public int fBypass;
        public int ProxyScheme;
        public nint pwszProxy;
        public ushort ProxyPort;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINHTTP_PROXY_RESULT
    {
        public uint cEntries;
        public WINHTTP_PROXY_RESULT_ENTRY* pEntries;
    }

    private sealed class AsyncResolverContext : IDisposable
    {
        private readonly ManualResetEventSlim _completed = new(initialState: false);
        private readonly ManualResetEventSlim _handleClosed = new(initialState: false);
        private int _status; // 0 = pending, 1 = complete, -1 = error

        public bool Succeeded => Volatile.Read(ref _status) == 1;

        public void SignalComplete()
        {
            Interlocked.CompareExchange(ref _status, 1, 0);
            _completed.Set();
        }

        public void SignalError()
        {
            Interlocked.CompareExchange(ref _status, -1, 0);
            _completed.Set();
        }

        public void SignalHandleClosed()
        {
            _handleClosed.Set();
        }

        public bool WaitForCompletion(TimeSpan timeout) => _completed.Wait(timeout);

        public bool WaitForHandleClose(TimeSpan timeout) => _handleClosed.Wait(timeout);

        public void Dispose()
        {
            _completed.Dispose();
            _handleClosed.Dispose();
        }
    }

    public static WinHttpPacLookupResult Resolve(
        string autoConfigUrl,
        Uri targetUri,
        TimeSpan? timeout = null)
    {
        ArgumentNullException.ThrowIfNull(targetUri);

        if (!TryValidateAutoConfigUrl(autoConfigUrl, out string normalizedPacUrl))
        {
            return new WinHttpPacLookupResult(Succeeded: false, ProxyUri: null, IsExplicitDirect: false);
        }

        TimeSpan effectiveTimeout = timeout ?? s_defaultTimeout;
        nint hSession = nint.Zero;
        nint hResolver = nint.Zero;
        GCHandle contextHandle = default;
        bool callbackRegistered = false;
        bool handleClosingExpected = false;
        bool canDisposeContext = true;

        var context = new AsyncResolverContext();
        try
        {
            fixed (char* userAgentPtr = "Sandvisor/1.0")
            {
                hSession = WinHttpOpen(
                    userAgentPtr,
                    WinHttpAccessTypeNoProxy,
                    null,
                    null,
                    WinHttpFlagAsync);
            }

            if (hSession == nint.Zero)
            {
                return new WinHttpPacLookupResult(Succeeded: false, ProxyUri: null, IsExplicitDirect: false);
            }

            uint createErr = WinHttpCreateProxyResolver(hSession, &hResolver);
            if (createErr != ErrorSuccess || hResolver == nint.Zero)
            {
                return new WinHttpPacLookupResult(Succeeded: false, ProxyUri: null, IsExplicitDirect: false);
            }

            delegate* unmanaged[Stdcall]<nint, nuint, uint, void*, uint, void> callbackPtr = &OnWinHttpStatusCallback;
            nint prevCallback = WinHttpSetStatusCallback(
                hResolver,
                callbackPtr,
                WinHttpCallbackNotificationMask,
                0);
            if (prevCallback == s_invalidStatusCallback)
            {
                return new WinHttpPacLookupResult(Succeeded: false, ProxyUri: null, IsExplicitDirect: false);
            }

            callbackRegistered = true;
            contextHandle = GCHandle.Alloc(context);
            nuint contextToken = (nuint)(nint)GCHandle.ToIntPtr(contextHandle);

            uint callErr;
            fixed (char* targetUrlPtr = targetUri.AbsoluteUri)
            fixed (char* pacUrlPtr = normalizedPacUrl)
            {
                var options = new WINHTTP_AUTOPROXY_OPTIONS
                {
                    dwFlags = WinHttpAutoProxyConfigUrl,
                    dwAutoDetectFlags = 0u,
                    lpszAutoConfigUrl = (nint)pacUrlPtr,
                    lpvReserved = nint.Zero,
                    dwReserved = 0u,
                    fAutoLogonIfChallenged = 0, // Never send ambient credentials.
                };

                callErr = WinHttpGetProxyForUrlEx(
                    hResolver,
                    targetUrlPtr,
                    &options,
                    contextToken);
            }

            if (callErr != ErrorIoPending && callErr != ErrorSuccess)
            {
                return new WinHttpPacLookupResult(Succeeded: false, ProxyUri: null, IsExplicitDirect: false);
            }

            handleClosingExpected = true;
            if (callErr == ErrorIoPending && !context.WaitForCompletion(effectiveTimeout))
            {
                return new WinHttpPacLookupResult(Succeeded: false, ProxyUri: null, IsExplicitDirect: false);
            }

            if (callErr == ErrorIoPending && !context.Succeeded)
            {
                return new WinHttpPacLookupResult(Succeeded: false, ProxyUri: null, IsExplicitDirect: false);
            }

            WINHTTP_PROXY_RESULT result = default;
            uint resultErr = WinHttpGetProxyResult(hResolver, &result);
            if (resultErr != ErrorSuccess)
            {
                return new WinHttpPacLookupResult(Succeeded: false, ProxyUri: null, IsExplicitDirect: false);
            }

            try
            {
                return ParseProxyResult(result);
            }
            finally
            {
                WinHttpFreeProxyResult(&result);
            }
        }
        finally
        {
            if (hResolver != nint.Zero)
            {
                _ = WinHttpCloseHandle(hResolver);
                if (callbackRegistered && handleClosingExpected)
                {
                    // Wait for WinHTTP to deliver WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING before
                    // freeing the GCHandle passed as dwContext so no callback touches a freed handle.
                    canDisposeContext = context.WaitForHandleClose(s_handleCloseWaitTimeout);
                }
            }

            if (hSession != nint.Zero)
            {
                _ = WinHttpCloseHandle(hSession);
            }

            if (canDisposeContext)
            {
                if (contextHandle.IsAllocated)
                {
                    contextHandle.Free();
                }

                context.Dispose();
            }
        }
    }

    internal static bool TryValidateAutoConfigUrl(string? rawUrl, out string normalizedUrl)
    {
        normalizedUrl = string.Empty;
        if (string.IsNullOrWhiteSpace(rawUrl))
        {
            return false;
        }

        string trimmed = rawUrl.Trim();
        if (trimmed.Length > 2048 || trimmed.Contains('@', StringComparison.Ordinal))
        {
            return false;
        }

        for (int i = 0; i < trimmed.Length; i++)
        {
            if (char.IsControl(trimmed[i]) || char.IsWhiteSpace(trimmed[i]))
            {
                return false;
            }
        }

        if (!Uri.TryCreate(trimmed, UriKind.Absolute, out Uri? parsed))
        {
            return false;
        }

        if (!string.IsNullOrEmpty(parsed.UserInfo))
        {
            return false;
        }

        bool isHttpOrHttps = string.Equals(parsed.Scheme, Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase)
            || string.Equals(parsed.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
        if (!isHttpOrHttps)
        {
            return false;
        }

        normalizedUrl = parsed.AbsoluteUri;
        return true;
    }

    private static WinHttpPacLookupResult ParseProxyResult(WINHTTP_PROXY_RESULT result)
    {
        if (result.cEntries == 0 || result.pEntries == null)
        {
            return new WinHttpPacLookupResult(Succeeded: true, ProxyUri: null, IsExplicitDirect: true);
        }

        bool sawDirect = false;
        int entryCount = (int)Math.Min(result.cEntries, 32u);
        for (int i = 0; i < entryCount; i++)
        {
            WINHTTP_PROXY_RESULT_ENTRY entry = result.pEntries[i];
            if (entry.fProxy == 0)
            {
                sawDirect = true;
                continue;
            }

            if (entry.pwszProxy == nint.Zero)
            {
                continue;
            }

            string? host = Marshal.PtrToStringUni(entry.pwszProxy);
            if (string.IsNullOrWhiteSpace(host))
            {
                continue;
            }

            string trimmedHost = host.Trim();
            string? scheme = entry.ProxyScheme switch
            {
                InternetSchemeHttp => "http",
                InternetSchemeHttps => "https",
                InternetSchemeSocks => "socks5",
                _ => null,
            };

            if (scheme is null)
            {
                continue;
            }

            int port = entry.ProxyPort > 0
                ? entry.ProxyPort
                : scheme switch
                {
                    "https" => 443,
                    "socks5" => 1080,
                    _ => 80,
                };

            string formattedHost = trimmedHost.Contains(':', StringComparison.Ordinal) && !trimmedHost.StartsWith('[')
                ? $"[{trimmedHost}]"
                : trimmedHost;
            string candidate = string.Create(CultureInfo.InvariantCulture, $"{scheme}://{formattedHost}:{port}");
            if (HostProxyPolicy.TryNormalizeAndValidateCustomProxyUrl(
                candidate,
                allowPrivateLanProxy: true,
                out Uri? validated,
                out _,
                out _)
                && validated is not null)
            {
                return new WinHttpPacLookupResult(Succeeded: true, ProxyUri: validated, IsExplicitDirect: false);
            }
        }

        return new WinHttpPacLookupResult(Succeeded: true, ProxyUri: null, IsExplicitDirect: sawDirect);
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static void OnWinHttpStatusCallback(
        nint hInternet,
        nuint dwContext,
        uint dwInternetStatus,
        void* lpvStatusInformation,
        uint dwStatusInformationLength)
    {
        if (dwContext == 0)
        {
            return;
        }

        try
        {
            GCHandle handle = GCHandle.FromIntPtr((nint)dwContext);
            if (handle.Target is not AsyncResolverContext ctx)
            {
                return;
            }

            if (dwInternetStatus == WinHttpCallbackStatusGetProxyForUrlComplete)
            {
                ctx.SignalComplete();
            }
            else if (dwInternetStatus == WinHttpCallbackStatusRequestError)
            {
                ctx.SignalError();
            }
            else if (dwInternetStatus == WinHttpCallbackStatusHandleClosing)
            {
                ctx.SignalHandleClosed();
            }
        }
#pragma warning disable CA1031 // UnmanagedCallersOnly WinHTTP callbacks must never unwind managed exceptions across native frames.
        catch (Exception)
        {
            // Never let managed exceptions unwind across an [UnmanagedCallersOnly] WinHTTP callback.
        }
#pragma warning restore CA1031
    }

    [LibraryImport("winhttp.dll", SetLastError = true)]
    private static partial nint WinHttpOpen(
        char* pszAgentW,
        uint dwAccessType,
        char* pszProxyW,
        char* pszProxyBypassW,
        uint dwFlags);

    [LibraryImport("winhttp.dll")]
    private static partial uint WinHttpCreateProxyResolver(
        nint hSession,
        nint* phResolver);

    [LibraryImport("winhttp.dll")]
    private static partial nint WinHttpSetStatusCallback(
        nint hInternet,
        delegate* unmanaged[Stdcall]<nint, nuint, uint, void*, uint, void> lpfnInternetCallback,
        uint dwNotificationFlags,
        nuint dwReserved);

    [LibraryImport("winhttp.dll")]
    private static partial uint WinHttpGetProxyForUrlEx(
        nint hResolver,
        char* pcwszUrl,
        WINHTTP_AUTOPROXY_OPTIONS* pAutoProxyOptions,
        nuint pContext);

    [LibraryImport("winhttp.dll")]
    private static partial uint WinHttpGetProxyResult(
        nint hResolver,
        WINHTTP_PROXY_RESULT* pProxyResult);

    [LibraryImport("winhttp.dll")]
    private static partial void WinHttpFreeProxyResult(
        WINHTTP_PROXY_RESULT* pProxyResult);

    [LibraryImport("winhttp.dll", SetLastError = true)]
    private static partial int WinHttpCloseHandle(nint hInternet);
}
