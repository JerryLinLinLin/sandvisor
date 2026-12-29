using System.Buffers;
using System.Collections.Concurrent;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Diagnostics;
using Sandvisor.Core.Interop;
using Sandvisor.Core.Localization;
using Sandvisor.Core.Models;
using Sandvisor.Core.Protocols;
using Sandvisor.Service.Orchestration;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Per-SID DPAPI-encrypted model credential and AI preference vault backed by
/// <c>&lt;DataRoot&gt;\credentials\&lt;normalizedSid&gt;.vault.bin</c> using
/// <see cref="DpapiProtector"/> with <c>localMachineScope: false</c> (<c>LocalSystem</c>
/// <c>CurrentUser</c> master key) and SID-bound SHA-256 additional entropy.
/// Strictly enforces lazy directory creation, per-SID isolation (zero cross-SID fallback),
/// administrator authorization for private LAN gateways/proxies, and per-SID connection test
/// rate limiting (1 concurrent, 10 requests/minute sliding window).
/// </summary>
internal sealed partial class ModelVaultStore
{
    public const string BuiltInOfflineProfileId = "builtin-offline";

    private const int CurrentVaultSchemaVersion = 1;
    private const string CredentialsDirectoryName = "credentials";
    private const string VaultFileExtension = ".vault.bin";
    private const string EntropyDomainPrefix = "Sandvisor.ModelVault.v1|";
    private const int MaxProfilesPerSid = 32;
    private const int MaxVaultFileBytes = 2 * 1024 * 1024;
    private const int MaxDisplayNameChars = 120;
    private const int MaxApiKeyChars = 1024;
    private const int MaxTestRequestsPerWindow = 10;

    private static readonly TimeSpan s_testRateLimitWindow = TimeSpan.FromMinutes(1);

    private sealed class SidTestRateLimitState
    {
        public SemaphoreSlim ConcurrencyGate { get; } = new(1, 1);

        public Lock WindowLock { get; } = new();

        public Queue<long> RequestTimestamps { get; } = new();
    }

    private readonly string _dataRootPath;
    private readonly string _credentialsDirectory;
    private readonly ModelProtocolClients _protocolClients;
    private readonly ILogger _logger;
    private readonly Func<long> _timestampProvider;
    private readonly ConcurrentDictionary<string, Lock> _sidLocks = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, SidTestRateLimitState> _testRateLimits =
        new(StringComparer.OrdinalIgnoreCase);

    public ModelVaultStore(
        string dataRootPath,
        ModelProtocolClients? protocolClients = null,
        ILogger? logger = null,
        Func<long>? timestampProvider = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(dataRootPath);

        _dataRootPath = Path.GetFullPath(dataRootPath);
        _credentialsDirectory = Path.Combine(_dataRootPath, CredentialsDirectoryName);
        _protocolClients = protocolClients ?? new ModelProtocolClients();
        _logger = logger ?? NullLogger.Instance;
        _timestampProvider = timestampProvider ?? Stopwatch.GetTimestamp;
    }

    public string CredentialsDirectory => _credentialsDirectory;

    public static ModelProfileSummaryDto CreateBuiltInOfflineSummary() =>
        new(
            ProfileId: BuiltInOfflineProfileId,
            DisplayName: "Built-in Offline Baseline",
            Role: ModelRoleKind.LiveDecision,
            Protocol: ModelProtocolKind.BuiltinOffline,
            BaseUrl: "builtin://offline",
            ModelId: BuiltInOfflineProfileId,
            HasApiKey: false,
            MaskedApiKey: null,
            AllowPrivateLanGateway: false,
            TimeoutSeconds: 0,
            MaxTokens: 0,
            IsBuiltIn: true,
            UpdatedUtc: null);

    public IpcResponse HandleListModelProfiles(string requestId, CallerIdentityInfo caller)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (!TryValidateCallerSid(caller.Sid, out string normalizedSid))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        ListModelProfilesResponse response = ListModelProfiles(normalizedSid);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            ModelProfiles: response);
    }

    public IpcResponse HandleGetUserAiPreferences(string requestId, CallerIdentityInfo caller)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (!TryValidateCallerSid(caller.Sid, out string normalizedSid))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        UserAiPreferences prefs = GetUserAiPreferences(normalizedSid);
        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            UserAiPreferences: prefs.ToDto());
    }

    public IpcResponse HandleSaveModelProfile(
        string requestId,
        SaveModelProfileRequest? request,
        CallerIdentityInfo caller,
        bool isAdmin)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (request is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (!TryValidateCallerSid(caller.Sid, out string normalizedSid))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        try
        {
            if (TryValidateProfileRequest(
                request,
                isAdmin,
                out string displayName,
                out Uri normalizedUri,
                out string validatedModelId,
                out string? errorCode,
                out string? errorMessage) == false)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: errorMessage ?? "Invalid model profile configuration.",
                    ErrorCode: errorCode ?? IpcErrorCodes.InvalidArgument);
            }

            string profileId;
            if (string.IsNullOrWhiteSpace(request.ProfileId))
            {
                profileId = "model-" + Guid.NewGuid().ToString("N")[..12];
            }
            else
            {
                profileId = request.ProfileId.Trim();
                if (string.Equals(profileId, BuiltInOfflineProfileId, StringComparison.OrdinalIgnoreCase))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: "The built-in offline baseline profile cannot be modified.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }

                if (!ResourceIdValidator.IsValidId(profileId))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: "Model profile identifier contains invalid characters.",
                        ErrorCode: IpcErrorCodes.InvalidArgument);
                }
            }

            int clampedTimeout = request.TimeoutSeconds > 0
                ? Math.Clamp(request.TimeoutSeconds, 3, 180)
                : 0;
            int clampedMaxTokens = request.MaxTokens > 0
                ? Math.Clamp(request.MaxTokens, 256, 8192)
                : 0;

            ModelProfileSummaryDto savedSummary;
            Lock sidLock = GetSidLock(normalizedSid);
            lock (sidLock)
            {
                ModelCredentialVaultDocument doc = LoadVaultDocumentLocked(normalizedSid);
                var profiles = new List<ModelProfileRecord>(doc.Profiles);
                int existingIndex = FindProfileIndex(profiles, profileId);

                if (existingIndex < 0 && profiles.Count >= MaxProfilesPerSid)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: string.Create(
                            CultureInfo.InvariantCulture,
                            $"Cannot store more than {MaxProfilesPerSid} model profiles per user."),
                        ErrorCode: IpcErrorCodes.PreconditionFailed);
                }

                string? resolvedApiKey;
                if (request.ClearApiKey)
                {
                    resolvedApiKey = null;
                }
                else if (!string.IsNullOrWhiteSpace(request.ApiKey))
                {
                    string trimmedKey = request.ApiKey.Trim();
                    if (trimmedKey.Length > MaxApiKeyChars || ContainsControlChar(trimmedKey))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: "API key exceeds maximum length or contains invalid control characters.",
                            ErrorCode: IpcErrorCodes.InvalidArgument);
                    }

                    resolvedApiKey = trimmedKey;
                }
                else if (existingIndex >= 0)
                {
                    ModelProfileRecord existingProfile = profiles[existingIndex];
                    if (!string.IsNullOrWhiteSpace(existingProfile.ApiKey)
                        && (!Uri.TryCreate(existingProfile.BaseUrl, UriKind.Absolute, out Uri? existingUri)
                            || !AreSameOrigin(existingUri, normalizedUri)))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: "Changing the endpoint origin of a saved profile requires re-entering the API key or clearing it.",
                            ErrorCode: IpcErrorCodes.InvalidArgument);
                    }

                    resolvedApiKey = existingProfile.ApiKey;
                }
                else
                {
                    resolvedApiKey = null;
                }

                var updatedRecord = new ModelProfileRecord(
                    ProfileId: profileId,
                    DisplayName: displayName,
                    Role: request.Role,
                    Protocol: request.Protocol,
                    BaseUrl: normalizedUri.AbsoluteUri.TrimEnd('/'),
                    ModelId: validatedModelId,
                    ApiKey: resolvedApiKey,
                    AllowPrivateLanGateway: request.AllowPrivateLanGateway,
                    TimeoutSeconds: clampedTimeout,
                    MaxTokens: clampedMaxTokens,
                    UpdatedUtc: DateTimeOffset.UtcNow);

                if (existingIndex >= 0)
                {
                    profiles[existingIndex] = updatedRecord;
                }
                else
                {
                    profiles.Add(updatedRecord);
                }

                UserAiPreferences updatedPrefs = ReconcilePreferencesAfterProfileChange(doc.Preferences, profiles);
                SaveVaultDocumentLocked(
                    normalizedSid,
                    new ModelCredentialVaultDocument(CurrentVaultSchemaVersion, updatedPrefs, profiles));

                savedSummary = updatedRecord.ToSummary(isBuiltIn: false);
            }

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                ModelProfile: savedSummary,
                ModelProfiles: ListModelProfiles(normalizedSid));
        }
        catch (UnauthorizedAccessException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message),
                ErrorCode: IpcErrorCodes.AccessDenied);
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException or IOException or Win32Exception)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }
    }

    public IpcResponse HandleDeleteModelProfile(
        string requestId,
        DeleteModelProfileRequest? request,
        CallerIdentityInfo caller)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (request is null || string.IsNullOrWhiteSpace(request.ProfileId))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (!TryValidateCallerSid(caller.Sid, out string normalizedSid))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        string profileId = request.ProfileId.Trim();
        if (string.Equals(profileId, BuiltInOfflineProfileId, StringComparison.OrdinalIgnoreCase))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "The built-in offline baseline profile cannot be deleted.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        Lock sidLock = GetSidLock(normalizedSid);
        lock (sidLock)
        {
            ModelCredentialVaultDocument doc = LoadVaultDocumentLocked(normalizedSid);
            var profiles = new List<ModelProfileRecord>(doc.Profiles);
            int index = FindProfileIndex(profiles, profileId);
            if (index < 0)
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: $"Model profile '{profileId}' was not found.",
                    ErrorCode: IpcErrorCodes.NotFound);
            }

            profiles.RemoveAt(index);
            UserAiPreferences updatedPrefs = ReconcilePreferencesAfterProfileChange(doc.Preferences, profiles);
            SaveVaultDocumentLocked(
                normalizedSid,
                new ModelCredentialVaultDocument(CurrentVaultSchemaVersion, updatedPrefs, profiles));
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            ModelProfiles: ListModelProfiles(normalizedSid),
            UserAiPreferences: GetUserAiPreferences(normalizedSid).ToDto());
    }

    public IpcResponse HandleSaveUserAiPreferences(
        string requestId,
        SaveUserAiPreferencesRequest? request,
        CallerIdentityInfo caller,
        bool isAdmin)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (request is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (!TryValidateCallerSid(caller.Sid, out string normalizedSid))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        UserAiPreferences savedPreferences;
        Lock sidLock = GetSidLock(normalizedSid);
        lock (sidLock)
        {
            ModelCredentialVaultDocument doc = LoadVaultDocumentLocked(normalizedSid);

            string? normalizedProxyUrl = null;
            bool allowPrivateLanProxy = false;
            if (!string.IsNullOrWhiteSpace(request.ModelProxyUrl))
            {
                // Preserve an already-authorized private-LAN proxy across unrelated preference
                // updates (e.g., switching active models or toggling StrictRedaction) once the
                // admin lease has expired, while strictly requiring admin for any new/changed proxy.
                bool proxyUnchanged = !string.IsNullOrWhiteSpace(doc.Preferences.ModelProxyUrl)
                    && AreSameProxyUrl(doc.Preferences.ModelProxyUrl, request.ModelProxyUrl);
                bool canUsePrivateLanProxy = isAdmin
                    || (proxyUnchanged && doc.Preferences.AllowPrivateLanProxy);

                if (!TryValidateProxyForPrivilege(
                    request.ModelProxyUrl,
                    canUsePrivateLanProxy,
                    out Uri? parsedProxy,
                    out string? proxyErrorCode,
                    out string? proxyErrorMessage))
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: proxyErrorMessage ?? "Invalid proxy URL.",
                        ErrorCode: proxyErrorCode ?? IpcErrorCodes.InvalidArgument);
                }

                normalizedProxyUrl = parsedProxy?.AbsoluteUri.TrimEnd('/');
                allowPrivateLanProxy = ShouldGrantPrivateLanProxyFlag(parsedProxy, canUsePrivateLanProxy);
            }

            string? decisionId = NormalizeOptionalId(request.ActiveDecisionModelProfileId);
            if (string.IsNullOrEmpty(decisionId)
                || string.Equals(decisionId, BuiltInOfflineProfileId, StringComparison.OrdinalIgnoreCase))
            {
                decisionId = BuiltInOfflineProfileId;
            }
            else
            {
                ModelProfileRecord? decisionProfile = FindProfile(doc.Profiles, decisionId);
                if (decisionProfile is null || decisionProfile.Role != ModelRoleKind.LiveDecision)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: $"Decision model profile '{decisionId}' was not found for this user.",
                        ErrorCode: IpcErrorCodes.NotFound);
                }

                decisionId = decisionProfile.ProfileId;
            }

            string? analysisId = NormalizeOptionalId(request.ActiveAnalysisModelProfileId);
            if (string.IsNullOrEmpty(analysisId)
                || string.Equals(analysisId, BuiltInOfflineProfileId, StringComparison.OrdinalIgnoreCase))
            {
                analysisId = null;
            }
            else
            {
                ModelProfileRecord? analysisProfile = FindProfile(doc.Profiles, analysisId);
                if (analysisProfile is null || analysisProfile.Role != ModelRoleKind.AnalysisLlm)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: $"Analysis model profile '{analysisId}' was not found for this user.",
                        ErrorCode: IpcErrorCodes.NotFound);
                }

                analysisId = analysisProfile.ProfileId;
            }

            savedPreferences = new UserAiPreferences(
                ActiveDecisionModelProfileId: decisionId,
                ActiveAnalysisModelProfileId: analysisId,
                StrictRedaction: request.StrictRedaction,
                ModelProxyUrl: normalizedProxyUrl,
                AllowPrivateLanProxy: allowPrivateLanProxy);

            SaveVaultDocumentLocked(
                normalizedSid,
                new ModelCredentialVaultDocument(CurrentVaultSchemaVersion, savedPreferences, doc.Profiles));
        }

        return new IpcResponse(
            RequestId: requestId,
            Success: true,
            UserAiPreferences: savedPreferences.ToDto());
    }

    public async Task<IpcResponse> HandleTestModelConnectionAsync(
        string requestId,
        TestModelConnectionRequest? request,
        CallerIdentityInfo caller,
        bool isAdmin,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(caller);

        if (request is null)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.MissingPayload"),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        if (!TryValidateCallerSid(caller.Sid, out string normalizedSid))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: SandvisorLocalizer.Get("ServiceErr.AccessDenied"),
                ErrorCode: IpcErrorCodes.AccessDenied);
        }

        if (!string.IsNullOrWhiteSpace(request.ProfileId)
            && string.Equals(request.ProfileId.Trim(), BuiltInOfflineProfileId, StringComparison.OrdinalIgnoreCase))
        {
            var offlineResult = new TestModelConnectionResponse(
                Success: true,
                LatencyMs: 0,
                DiagnosticMessage: "Built-in offline scoring baseline is ready.",
                HttpStatusCode: null,
                ResolvedEndpoint: "builtin://offline");
            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                ModelConnectionTest: offlineResult);
        }

        if (!string.IsNullOrWhiteSpace(request.ApiKey))
        {
            string trimmedKey = request.ApiKey.Trim();
            if (trimmedKey.Length > MaxApiKeyChars || ContainsControlChar(trimmedKey))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: "API key exceeds maximum length or contains invalid control characters.",
                    ErrorCode: IpcErrorCodes.InvalidArgument);
            }
        }

        ModelProfileRecord? resolvedProfile;
        UserAiPreferences userPrefs;
        Lock sidLock = GetSidLock(normalizedSid);
        lock (sidLock)
        {
            ModelCredentialVaultDocument doc = LoadVaultDocumentLocked(normalizedSid);
            userPrefs = doc.Preferences;

            if (!string.IsNullOrWhiteSpace(request.ProfileId))
            {
                string targetId = request.ProfileId.Trim();
                ModelProfileRecord? stored = FindProfile(doc.Profiles, targetId);
                if (stored is null)
                {
                    return new IpcResponse(
                        requestId,
                        Success: false,
                        ErrorMessage: $"Model profile '{targetId}' was not found.",
                        ErrorCode: IpcErrorCodes.NotFound);
                }

                string effectiveBaseUrl = string.IsNullOrWhiteSpace(request.BaseUrl)
                    ? stored.BaseUrl
                    : request.BaseUrl.Trim();
                string effectiveModelId = string.IsNullOrWhiteSpace(request.ModelId)
                    ? stored.ModelId
                    : request.ModelId.Trim();
                bool usingStoredApiKey = string.IsNullOrWhiteSpace(request.ApiKey)
                    && !string.IsNullOrWhiteSpace(stored.ApiKey);

                // Prevent using TestModelConnection as a stored DPAPI key exfiltration oracle:
                // require an explicit API key whenever overriding the origin or proxy on a stored profile.
                if (usingStoredApiKey)
                {
                    if (!Uri.TryCreate(stored.BaseUrl, UriKind.Absolute, out Uri? storedUri)
                        || !Uri.TryCreate(effectiveBaseUrl, UriKind.Absolute, out Uri? effectiveUri)
                        || !AreSameOrigin(storedUri, effectiveUri))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: "An explicit API key is required when testing a saved profile against a different endpoint origin.",
                            ErrorCode: IpcErrorCodes.InvalidArgument);
                    }

                    if (!string.IsNullOrWhiteSpace(request.ProxyUrlOverride)
                        && !AreSameProxyUrl(userPrefs.ModelProxyUrl, request.ProxyUrlOverride))
                    {
                        return new IpcResponse(
                            requestId,
                            Success: false,
                            ErrorMessage: "An explicit API key is required when overriding the proxy URL for a saved profile.",
                            ErrorCode: IpcErrorCodes.InvalidArgument);
                    }
                }

                string? effectiveApiKey = !string.IsNullOrWhiteSpace(request.ApiKey)
                    ? request.ApiKey.Trim()
                    : stored.ApiKey;
                bool effectiveLan = request.AllowPrivateLanGateway || stored.AllowPrivateLanGateway;
                ModelProtocolKind effectiveProtocol = request.Protocol != ModelProtocolKind.BuiltinOffline
                    ? request.Protocol
                    : stored.Protocol;
                ModelRoleKind effectiveRole = request.Protocol != ModelProtocolKind.BuiltinOffline
                    ? request.Role
                    : stored.Role;

                resolvedProfile = stored with
                {
                    Role = effectiveRole,
                    Protocol = effectiveProtocol,
                    BaseUrl = effectiveBaseUrl,
                    ModelId = effectiveModelId,
                    ApiKey = effectiveApiKey,
                    AllowPrivateLanGateway = effectiveLan,
                };
            }
            else
            {
                if (request.Protocol == ModelProtocolKind.BuiltinOffline)
                {
                    var offlineResult = new TestModelConnectionResponse(
                        Success: true,
                        LatencyMs: 0,
                        DiagnosticMessage: "Built-in offline scoring baseline is ready.",
                        HttpStatusCode: null,
                        ResolvedEndpoint: "builtin://offline");
                    return new IpcResponse(
                        RequestId: requestId,
                        Success: true,
                        ModelConnectionTest: offlineResult);
                }

                resolvedProfile = new ModelProfileRecord(
                    ProfileId: "transient-test",
                    DisplayName: "Connection Test",
                    Role: request.Role,
                    Protocol: request.Protocol,
                    BaseUrl: request.BaseUrl?.Trim() ?? string.Empty,
                    ModelId: request.ModelId?.Trim() ?? string.Empty,
                    ApiKey: string.IsNullOrWhiteSpace(request.ApiKey) ? null : request.ApiKey.Trim(),
                    AllowPrivateLanGateway: request.AllowPrivateLanGateway);
            }
        }

        // Enforce administrator privilege for PrivateLanGateway endpoint or proxy BEFORE consuming rate limit.
        if (resolvedProfile.AllowPrivateLanGateway && !isAdmin)
        {
            return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
        }

        if (!IsRoleProtocolCompatible(resolvedProfile.Role, resolvedProfile.Protocol))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: $"Protocol '{resolvedProfile.Protocol}' is not valid for role '{resolvedProfile.Role}'.",
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        try
        {
            _ = HardenedModelHttpHandler.ValidateModelId(resolvedProfile.ModelId);
            HardenedModelHttpHandler.ValidateAndClassifyBaseUrl(
                resolvedProfile.BaseUrl,
                allowPrivateLanGateway: resolvedProfile.AllowPrivateLanGateway,
                out Uri normalizedUri,
                out ModelEndpointClass endpointClass);

            if (endpointClass == ModelEndpointClass.PrivateLanGateway && !isAdmin)
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            resolvedProfile = resolvedProfile with { BaseUrl = normalizedUri.AbsoluteUri.TrimEnd('/') };
        }
        catch (InvalidOperationException ex)
        {
            // Distinguish Private LAN authorization requirement from forbidden IP/scheme errors.
            if (!isAdmin && IsPrivateLanEndpointWithoutFlag(resolvedProfile.BaseUrl))
            {
                return ServiceRequestHelpers.ElevationRequiredResponse(requestId);
            }

            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }
        catch (ArgumentException ex)
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message),
                ErrorCode: IpcErrorCodes.InvalidArgument);
        }

        bool hasProxyOverride = !string.IsNullOrWhiteSpace(request.ProxyUrlOverride);
        string? rawProxy = hasProxyOverride
            ? request.ProxyUrlOverride!.Trim()
            : userPrefs.ModelProxyUrl;
        bool canUsePrivateLanProxy = hasProxyOverride
            ? isAdmin
            : (isAdmin || userPrefs.AllowPrivateLanProxy);
        string? effectiveProxy = null;
        bool effectiveAllowPrivateLanProxy = false;
        if (!string.IsNullOrWhiteSpace(rawProxy))
        {
            if (!TryValidateProxyForPrivilege(
                rawProxy,
                canUsePrivateLanProxy,
                out Uri? parsedProxy,
                out string? proxyErrorCode,
                out string? proxyErrorMessage))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: proxyErrorMessage ?? "Invalid model proxy URL.",
                    ErrorCode: proxyErrorCode ?? IpcErrorCodes.InvalidArgument);
            }

            effectiveProxy = parsedProxy?.AbsoluteUri.TrimEnd('/');
            effectiveAllowPrivateLanProxy = ShouldGrantPrivateLanProxyFlag(parsedProxy, canUsePrivateLanProxy);
        }

        SidTestRateLimitState rateState = _testRateLimits.GetOrAdd(normalizedSid, static _ => new SidTestRateLimitState());
        if (!rateState.ConcurrencyGate.Wait(0, cancellationToken))
        {
            return new IpcResponse(
                requestId,
                Success: false,
                ErrorMessage: "Another model connection test is already running for this user.",
                ErrorCode: IpcErrorCodes.Conflict);
        }

        try
        {
            if (!TryConsumeRateLimitToken(rateState))
            {
                return new IpcResponse(
                    requestId,
                    Success: false,
                    ErrorMessage: "Model connection test rate limit exceeded (maximum 10 tests per minute).",
                    ErrorCode: IpcErrorCodes.Conflict);
            }

            TestModelConnectionResponse testResult = await ExecuteWithZeroedKeyBufferAsync(
                resolvedProfile,
                (profileWithKey, ct) => _protocolClients.TestConnectionAsync(
                    profileWithKey,
                    effectiveProxy,
                    effectiveAllowPrivateLanProxy,
                    ct),
                cancellationToken).ConfigureAwait(false);

            return new IpcResponse(
                RequestId: requestId,
                Success: true,
                ModelConnectionTest: testResult);
        }
        finally
        {
            rateState.ConcurrencyGate.Release();
        }
    }

    public ListModelProfilesResponse ListModelProfiles(string ownerSid)
    {
        var summaries = new List<ModelProfileSummaryDto>
        {
            CreateBuiltInOfflineSummary(),
        };

        if (!TryValidateCallerSid(ownerSid, out string normalizedSid))
        {
            return new ListModelProfilesResponse(summaries);
        }

        Lock sidLock = GetSidLock(normalizedSid);
        lock (sidLock)
        {
            ModelCredentialVaultDocument doc = LoadVaultDocumentLocked(normalizedSid);
            for (int i = 0; i < doc.Profiles.Count; i++)
            {
                summaries.Add(doc.Profiles[i].ToSummary(isBuiltIn: false));
            }
        }

        return new ListModelProfilesResponse(summaries);
    }

    public UserAiPreferences GetUserAiPreferences(string? ownerSid)
    {
        if (!TryValidateCallerSid(ownerSid, out string normalizedSid))
        {
            return DefaultPreferences();
        }

        Lock sidLock = GetSidLock(normalizedSid);
        lock (sidLock)
        {
            return LoadVaultDocumentLocked(normalizedSid).Preferences;
        }
    }

    /// <summary>
    /// Resolves the active live decision profile metadata (without returning plaintext API keys)
    /// exclusively from <paramref name="ownerSid"/>'s vault. Zero cross-SID fallback.
    /// </summary>
    public (ModelProfileSummaryDto? ActiveProfile, UserAiPreferences Preferences) GetActiveDecisionMetadata(
        string? ownerSid)
    {
        if (!TryValidateCallerSid(ownerSid, out string normalizedSid))
        {
            return (null, DefaultPreferences());
        }

        Lock sidLock = GetSidLock(normalizedSid);
        lock (sidLock)
        {
            ModelCredentialVaultDocument doc = LoadVaultDocumentLocked(normalizedSid);
            string? activeId = doc.Preferences.ActiveDecisionModelProfileId;
            if (string.IsNullOrWhiteSpace(activeId)
                || string.Equals(activeId, BuiltInOfflineProfileId, StringComparison.OrdinalIgnoreCase))
            {
                return (null, doc.Preferences);
            }

            ModelProfileRecord? profile = FindProfile(doc.Profiles, activeId);
            if (profile is null || profile.Role != ModelRoleKind.LiveDecision)
            {
                return (null, doc.Preferences);
            }

            return (profile.ToSummary(isBuiltIn: false), doc.Preferences);
        }
    }

    /// <summary>
    /// Invokes a caller-supplied async delegate with the decrypted active decision profile from
    /// <paramref name="ownerSid"/>'s vault only (zero cross-SID fallback), zeroing decrypted key
    /// bytes in <c>finally</c>.
    /// </summary>
    public async Task<TResult> ExecuteWithOwnerDecisionProfileAsync<TResult>(
        string? ownerSid,
        Func<ModelProfileRecord?, UserAiPreferences, CancellationToken, Task<TResult>> action,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(action);

        if (!TryValidateCallerSid(ownerSid, out string normalizedSid))
        {
            return await action(null, DefaultPreferences(), cancellationToken).ConfigureAwait(false);
        }

        ModelProfileRecord? profile = null;
        UserAiPreferences prefs;
        Lock sidLock = GetSidLock(normalizedSid);
        lock (sidLock)
        {
            ModelCredentialVaultDocument doc = LoadVaultDocumentLocked(normalizedSid);
            prefs = doc.Preferences;
            string? activeId = prefs.ActiveDecisionModelProfileId;
            if (!string.IsNullOrWhiteSpace(activeId)
                && !string.Equals(activeId, BuiltInOfflineProfileId, StringComparison.OrdinalIgnoreCase))
            {
                ModelProfileRecord? candidate = FindProfile(doc.Profiles, activeId);
                if (candidate is not null && candidate.Role == ModelRoleKind.LiveDecision)
                {
                    profile = candidate;
                }
            }
        }

        if (profile is null)
        {
            return await action(null, prefs, cancellationToken).ConfigureAwait(false);
        }

        return await ExecuteWithZeroedKeyBufferAsync(
            profile,
            (resolved, ct) => action(resolved, prefs, ct),
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Invokes a caller-supplied async delegate with the decrypted analysis profile from
    /// <paramref name="ownerSid"/>'s vault only (zero cross-SID fallback), zeroing decrypted key
    /// bytes in <c>finally</c>.
    /// </summary>
    public async Task<TResult> ExecuteWithOwnerAnalysisProfileAsync<TResult>(
        string? ownerSid,
        string? profileIdOverride,
        Func<ModelProfileRecord?, UserAiPreferences, CancellationToken, Task<TResult>> action,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(action);

        if (!TryValidateCallerSid(ownerSid, out string normalizedSid))
        {
            return await action(null, DefaultPreferences(), cancellationToken).ConfigureAwait(false);
        }

        ModelProfileRecord? profile = null;
        UserAiPreferences prefs;
        Lock sidLock = GetSidLock(normalizedSid);
        lock (sidLock)
        {
            ModelCredentialVaultDocument doc = LoadVaultDocumentLocked(normalizedSid);
            prefs = doc.Preferences;

            string? trimmedOverride = string.IsNullOrWhiteSpace(profileIdOverride)
                ? null
                : profileIdOverride.Trim();

            if (string.Equals(trimmedOverride, BuiltInOfflineProfileId, StringComparison.OrdinalIgnoreCase))
            {
                // Explicit built-in offline override forces deterministic offline reporting
                // without falling back to the user's saved ActiveAnalysisModelProfileId.
                profile = null;
            }
            else
            {
                string? targetId = trimmedOverride ?? prefs.ActiveAnalysisModelProfileId;
                if (!string.IsNullOrWhiteSpace(targetId)
                    && !string.Equals(targetId, BuiltInOfflineProfileId, StringComparison.OrdinalIgnoreCase))
                {
                    ModelProfileRecord? candidate = FindProfile(doc.Profiles, targetId);
                    if (candidate is not null && candidate.Role == ModelRoleKind.AnalysisLlm)
                    {
                        profile = candidate;
                    }
                }
            }
        }

        if (profile is null)
        {
            return await action(null, prefs, cancellationToken).ConfigureAwait(false);
        }

        return await ExecuteWithZeroedKeyBufferAsync(
            profile,
            (resolved, ct) => action(resolved, prefs, ct),
            cancellationToken).ConfigureAwait(false);
    }

    private static async Task<TResult> ExecuteWithZeroedKeyBufferAsync<TResult>(
        ModelProfileRecord profile,
        Func<ModelProfileRecord, CancellationToken, Task<TResult>> action,
        CancellationToken cancellationToken)
    {
        byte[]? keyBytes = !string.IsNullOrEmpty(profile.ApiKey)
            ? Encoding.UTF8.GetBytes(profile.ApiKey)
            : null;
        try
        {
            ModelProfileRecord transient = keyBytes is { Length: > 0 }
                ? profile with { ApiKey = Encoding.UTF8.GetString(keyBytes) }
                : profile with { ApiKey = null };
            return await action(transient, cancellationToken).ConfigureAwait(false);
        }
        finally
        {
            if (keyBytes is not null)
            {
                CryptographicOperations.ZeroMemory(keyBytes);
            }
        }
    }

    private ModelCredentialVaultDocument LoadVaultDocumentLocked(string normalizedSid)
    {
        // Strictly read-only: NEVER create <DataRoot>\credentials\ during read!
        if (!Directory.Exists(_credentialsDirectory)
            || DirectoryAclHelper.IsDirectoryReparsePoint(_credentialsDirectory))
        {
            return DefaultVaultDocument();
        }

        string vaultPath = ResolveVaultPath(normalizedSid);
        if (!File.Exists(vaultPath))
        {
            return DefaultVaultDocument();
        }

        FileAttributes attrs = File.GetAttributes(vaultPath);
        if ((attrs & FileAttributes.ReparsePoint) != 0)
        {
            LogVaultRejectedReparsePoint(_logger, normalizedSid);
            return DefaultVaultDocument();
        }

        var fileInfo = new FileInfo(vaultPath);
        if (fileInfo.Length is <= 0 or > MaxVaultFileBytes)
        {
            LogVaultInvalidLength(_logger, normalizedSid, fileInfo.Length);
            return DefaultVaultDocument();
        }

        byte[] ciphertext = File.ReadAllBytes(vaultPath);
        byte[] entropy = DeriveSidEntropy(normalizedSid);
        byte[]? plaintext = null;
        try
        {
            plaintext = DpapiProtector.UnprotectBytes(ciphertext, entropy, localMachineScope: false);
            if (plaintext.Length == 0)
            {
                return DefaultVaultDocument();
            }

            ModelCredentialVaultDocument? doc = JsonSerializer.Deserialize(
                plaintext,
                DetectionJsonContext.Default.ModelCredentialVaultDocument);
            if (doc is null)
            {
                return DefaultVaultDocument();
            }

            UserAiPreferences prefs = doc.Preferences ?? DefaultPreferences();
            IReadOnlyList<ModelProfileRecord> profiles = doc.Profiles ?? [];
            return new ModelCredentialVaultDocument(
                doc.SchemaVersion <= 0 ? CurrentVaultSchemaVersion : doc.SchemaVersion,
                prefs,
                profiles);
        }
        catch (Exception ex) when (ex is Win32Exception or JsonException or ArgumentException or InvalidDataException)
        {
            LogVaultDecryptFailed(_logger, normalizedSid, ex);
            return DefaultVaultDocument();
        }
        finally
        {
            if (plaintext is not null)
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }

            CryptographicOperations.ZeroMemory(entropy);
        }
    }

    private void SaveVaultDocumentLocked(string normalizedSid, ModelCredentialVaultDocument document)
    {
        // Lazy directory creation ONLY on first write, locked to SYSTEM + Administrators.
        _ = DirectoryAclHelper.EnsureAdminOnlyDirectoryAtomically(
            _credentialsDirectory,
            quarantineUntrustedExisting: true,
            takeOwnershipIfExistingRealDirectory: false);

        string vaultPath = ResolveVaultPath(normalizedSid);
        using var plaintextWriter = new ZeroingPooledBufferWriter(initialCapacity: 4096, maxBytes: MaxVaultFileBytes);
        byte[] entropy = DeriveSidEntropy(normalizedSid);
        byte[]? ciphertext = null;

        try
        {
            using (var jsonWriter = new Utf8JsonWriter((IBufferWriter<byte>)plaintextWriter))
            {
                JsonSerializer.Serialize(
                    jsonWriter,
                    document,
                    DetectionJsonContext.Default.ModelCredentialVaultDocument);
                jsonWriter.Flush();
            }

            ciphertext = DpapiProtector.ProtectBytes(plaintextWriter.WrittenSpan, entropy, localMachineScope: false);
            _ = SafeHostFileAccess.WriteLocalFileAtomicallyNoReparse(
                vaultPath,
                ciphertext,
                overwrite: true,
                canonicalDest =>
                {
                    if (!ResourceIdValidator.IsPathWithinDirectory(canonicalDest, _credentialsDirectory))
                    {
                        throw new UnauthorizedAccessException(
                            "Model vault write target escaped the credentials directory.");
                    }
                });
        }
        finally
        {
            CryptographicOperations.ZeroMemory(entropy);
            if (ciphertext is not null)
            {
                CryptographicOperations.ZeroMemory(ciphertext);
            }
        }
    }

    private sealed class ZeroingPooledBufferWriter : IBufferWriter<byte>, IDisposable
    {
        private readonly int _maxBytes;
        private byte[] _buffer;
        private int _index;

        public ZeroingPooledBufferWriter(int initialCapacity, int maxBytes)
        {
            _maxBytes = maxBytes;
            _buffer = ArrayPool<byte>.Shared.Rent(Math.Min(Math.Max(initialCapacity, 256), maxBytes));
        }

        public ReadOnlySpan<byte> WrittenSpan => _buffer.AsSpan(0, _index);

        public void Advance(int count)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(count);

            long nextIndex = (long)_index + count;
            if (nextIndex > _buffer.Length)
            {
                throw new InvalidOperationException("Cannot advance past the end of the vault buffer.");
            }

            if (nextIndex > _maxBytes)
            {
                throw new InvalidDataException($"Model vault document exceeds maximum size ({_maxBytes} bytes).");
            }

            _index = (int)nextIndex;
        }

        public Memory<byte> GetMemory(int sizeHint = 0)
        {
            EnsureCapacity(sizeHint);
            int available = Math.Min(_buffer.Length, _maxBytes) - _index;
            return _buffer.AsMemory(_index, available);
        }

        public Span<byte> GetSpan(int sizeHint = 0)
        {
            EnsureCapacity(sizeHint);
            int available = Math.Min(_buffer.Length, _maxBytes) - _index;
            return _buffer.AsSpan(_index, available);
        }

        private void EnsureCapacity(int sizeHint)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(sizeHint);

            int required = sizeHint == 0 ? 1 : sizeHint;
            int maxRemaining = _maxBytes - _index;
            if (required > maxRemaining)
            {
                throw new InvalidDataException($"Model vault document exceeds maximum size ({_maxBytes} bytes).");
            }

            int available = Math.Min(_buffer.Length, _maxBytes) - _index;
            if (available >= required)
            {
                return;
            }

            long doubled = (long)_buffer.Length * 2L;
            long neededTotal = (long)_index + required;
            int nextSize = (int)Math.Min(Math.Max(doubled, neededTotal), _maxBytes);
            byte[] next = ArrayPool<byte>.Shared.Rent(nextSize);
            _buffer.AsSpan(0, _index).CopyTo(next);
            CryptographicOperations.ZeroMemory(_buffer);
            ArrayPool<byte>.Shared.Return(_buffer);
            _buffer = next;
        }

        public void Dispose()
        {
            byte[] toReturn = _buffer;
            _buffer = [];
            _index = 0;
            if (toReturn.Length > 0)
            {
                CryptographicOperations.ZeroMemory(toReturn);
                ArrayPool<byte>.Shared.Return(toReturn);
            }
        }
    }

    private string ResolveVaultPath(string normalizedSid)
    {
        string candidate = Path.Combine(_credentialsDirectory, normalizedSid + VaultFileExtension);
        if (!ResourceIdValidator.IsPathWithinDirectory(candidate, _credentialsDirectory))
        {
            throw new UnauthorizedAccessException("Resolved model vault path escapes the credentials directory.");
        }

        return candidate;
    }

    private Lock GetSidLock(string normalizedSid) =>
        _sidLocks.GetOrAdd(normalizedSid, static _ => new Lock());

    private bool TryConsumeRateLimitToken(SidTestRateLimitState rateState)
    {
        long now = _timestampProvider();
        lock (rateState.WindowLock)
        {
            while (rateState.RequestTimestamps.Count > 0)
            {
                long oldest = rateState.RequestTimestamps.Peek();
                if (Stopwatch.GetElapsedTime(oldest, now) >= s_testRateLimitWindow)
                {
                    _ = rateState.RequestTimestamps.Dequeue();
                }
                else
                {
                    break;
                }
            }

            if (rateState.RequestTimestamps.Count >= MaxTestRequestsPerWindow)
            {
                return false;
            }

            rateState.RequestTimestamps.Enqueue(now);
            return true;
        }
    }

    private static bool TryValidateProfileRequest(
        SaveModelProfileRequest request,
        bool isAdmin,
        out string displayName,
        out Uri normalizedUri,
        out string validatedModelId,
        out string? errorCode,
        out string? errorMessage)
    {
        displayName = string.Empty;
        normalizedUri = null!;
        validatedModelId = string.Empty;
        errorCode = null;
        errorMessage = null;

        if (string.IsNullOrWhiteSpace(request.DisplayName))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Model display name is required.";
            return false;
        }

        string trimmedName = request.DisplayName.Trim();
        if (trimmedName.Length > MaxDisplayNameChars || ContainsControlChar(trimmedName))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = $"Model display name must be 1..{MaxDisplayNameChars} printable characters.";
            return false;
        }

        if (request.Protocol == ModelProtocolKind.BuiltinOffline)
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = "Built-in offline protocol cannot be saved as a custom remote profile.";
            return false;
        }

        if (!IsRoleProtocolCompatible(request.Role, request.Protocol))
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = $"Protocol '{request.Protocol}' is not compatible with role '{request.Role}'.";
            return false;
        }

        if (request.AllowPrivateLanGateway && !isAdmin)
        {
            errorCode = IpcErrorCodes.ElevationRequired;
            errorMessage = SandvisorLocalizer.Get("ServiceErr.ElevationRequired");
            return false;
        }

        try
        {
            validatedModelId = HardenedModelHttpHandler.ValidateModelId(request.ModelId);
        }
        catch (ArgumentException ex)
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = ex.Message;
            return false;
        }

        try
        {
            HardenedModelHttpHandler.ValidateAndClassifyBaseUrl(
                request.BaseUrl,
                request.AllowPrivateLanGateway,
                out normalizedUri,
                out ModelEndpointClass endpointClass);

            if (endpointClass == ModelEndpointClass.PrivateLanGateway && !isAdmin)
            {
                errorCode = IpcErrorCodes.ElevationRequired;
                errorMessage = SandvisorLocalizer.Get("ServiceErr.ElevationRequired");
                return false;
            }
        }
        catch (InvalidOperationException ex)
        {
            if (!isAdmin && IsPrivateLanEndpointWithoutFlag(request.BaseUrl))
            {
                errorCode = IpcErrorCodes.ElevationRequired;
                errorMessage = SandvisorLocalizer.Get("ServiceErr.ElevationRequired");
                return false;
            }

            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message);
            return false;
        }
        catch (ArgumentException ex)
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message);
            return false;
        }

        displayName = trimmedName;
        return true;
    }

    private static bool TryValidateProxyForPrivilege(
        string rawProxyUrl,
        bool isAdmin,
        out Uri? parsedProxy,
        out string? errorCode,
        out string? errorMessage)
    {
        parsedProxy = null;
        errorCode = null;
        errorMessage = null;

        try
        {
            parsedProxy = HardenedModelHttpHandler.ValidateProxyUri(rawProxyUrl, allowPrivateLanGateway: isAdmin);
            return true;
        }
        catch (InvalidOperationException ex)
        {
            if (!isAdmin)
            {
                try
                {
                    _ = HardenedModelHttpHandler.ValidateProxyUri(rawProxyUrl, allowPrivateLanGateway: true);
                    errorCode = IpcErrorCodes.ElevationRequired;
                    errorMessage = SandvisorLocalizer.Get("ServiceErr.ElevationRequired");
                    return false;
                }
                catch (Exception)
                {
                    // Fall through to InvalidArgument below.
                }
            }

            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message);
            return false;
        }
        catch (ArgumentException ex)
        {
            errorCode = IpcErrorCodes.InvalidArgument;
            errorMessage = DiagnosticRedactor.SanitizeModelErrorMessage(ex.Message);
            return false;
        }
    }

    private static bool IsPrivateLanEndpointWithoutFlag(string? baseUrl)
    {
        if (string.IsNullOrWhiteSpace(baseUrl))
        {
            return false;
        }

        try
        {
            HardenedModelHttpHandler.ValidateAndClassifyBaseUrl(
                baseUrl,
                allowPrivateLanGateway: true,
                out _,
                out ModelEndpointClass endpointClass);
            return endpointClass == ModelEndpointClass.PrivateLanGateway;
        }
        catch (Exception ex) when (ex is ArgumentException or InvalidOperationException)
        {
            return false;
        }
    }

    private static bool IsRoleProtocolCompatible(ModelRoleKind role, ModelProtocolKind protocol)
    {
        return role switch
        {
            ModelRoleKind.LiveDecision => protocol is ModelProtocolKind.GeminiDecisions
                or ModelProtocolKind.OpenAiDecisions
                or ModelProtocolKind.JevDecisions,
            ModelRoleKind.AnalysisLlm => protocol is ModelProtocolKind.OpenAiChat
                or ModelProtocolKind.OpenAiResponses
                or ModelProtocolKind.AnthropicMessages
                or ModelProtocolKind.GeminiGenerate,
            _ => false,
        };
    }

    private static bool TryValidateCallerSid(string? rawSid, out string normalizedSid)
    {
        string? normalized = SandvisorStateNormalizer.TryNormalizeUserSid(rawSid);
        if (string.IsNullOrWhiteSpace(normalized))
        {
            normalizedSid = string.Empty;
            return false;
        }

        normalizedSid = normalized;
        return true;
    }

    private static byte[] DeriveSidEntropy(string normalizedSid) =>
        SHA256.HashData(Encoding.UTF8.GetBytes(EntropyDomainPrefix + normalizedSid));

    private static UserAiPreferences DefaultPreferences() =>
        new(
            ActiveDecisionModelProfileId: BuiltInOfflineProfileId,
            ActiveAnalysisModelProfileId: null,
            StrictRedaction: false,
            ModelProxyUrl: null,
            AllowPrivateLanProxy: false);

    private static bool AreSameOrigin(Uri a, Uri b) =>
        Uri.Compare(a, b, UriComponents.SchemeAndServer, UriFormat.Unescaped, StringComparison.OrdinalIgnoreCase) == 0;

    private static bool AreSameProxyUrl(string? storedProxyUrl, string overrideProxyUrl)
    {
        if (string.IsNullOrWhiteSpace(storedProxyUrl))
        {
            return false;
        }

        if (!Uri.TryCreate(storedProxyUrl.Trim(), UriKind.Absolute, out Uri? storedUri)
            || !Uri.TryCreate(overrideProxyUrl.Trim(), UriKind.Absolute, out Uri? overrideUri))
        {
            return false;
        }

        return string.Equals(
            storedUri.AbsoluteUri.TrimEnd('/'),
            overrideUri.AbsoluteUri.TrimEnd('/'),
            StringComparison.OrdinalIgnoreCase);
    }

    private static bool ShouldGrantPrivateLanProxyFlag(Uri? parsedProxy, bool canAuthorizePrivateLan)
    {
        if (!canAuthorizePrivateLan || parsedProxy is null)
        {
            return false;
        }

        string host = parsedProxy.DnsSafeHost;
        if (IPAddress.TryParse(host, out IPAddress? literal))
        {
            return HardenedModelHttpHandler.IsPrivateLanIp(literal);
        }

        bool isLoopbackHost = string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
            || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
        return !isLoopbackHost;
    }

    private static ModelCredentialVaultDocument DefaultVaultDocument() =>
        new(CurrentVaultSchemaVersion, DefaultPreferences(), []);

    private static UserAiPreferences ReconcilePreferencesAfterProfileChange(
        UserAiPreferences current,
        IReadOnlyList<ModelProfileRecord> profiles)
    {
        string? decisionId = current.ActiveDecisionModelProfileId;
        if (!string.IsNullOrWhiteSpace(decisionId)
            && !string.Equals(decisionId, BuiltInOfflineProfileId, StringComparison.OrdinalIgnoreCase))
        {
            ModelProfileRecord? found = FindProfile(profiles, decisionId);
            if (found is null || found.Role != ModelRoleKind.LiveDecision)
            {
                decisionId = BuiltInOfflineProfileId;
            }
        }

        string? analysisId = current.ActiveAnalysisModelProfileId;
        if (!string.IsNullOrWhiteSpace(analysisId))
        {
            ModelProfileRecord? found = FindProfile(profiles, analysisId);
            if (found is null || found.Role != ModelRoleKind.AnalysisLlm)
            {
                analysisId = null;
            }
        }

        return current with
        {
            ActiveDecisionModelProfileId = decisionId ?? BuiltInOfflineProfileId,
            ActiveAnalysisModelProfileId = analysisId,
        };
    }

    private static int FindProfileIndex(IReadOnlyList<ModelProfileRecord> profiles, string profileId)
    {
        for (int i = 0; i < profiles.Count; i++)
        {
            if (string.Equals(profiles[i].ProfileId, profileId, StringComparison.OrdinalIgnoreCase))
            {
                return i;
            }
        }

        return -1;
    }

    private static ModelProfileRecord? FindProfile(IReadOnlyList<ModelProfileRecord> profiles, string profileId)
    {
        int index = FindProfileIndex(profiles, profileId);
        return index >= 0 ? profiles[index] : null;
    }

    private static string? NormalizeOptionalId(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();

    private static bool ContainsControlChar(string value)
    {
        for (int i = 0; i < value.Length; i++)
        {
            if (char.IsControl(value[i]))
            {
                return true;
            }
        }

        return false;
    }

    [LoggerMessage(
        EventId = 2601,
        Level = LogLevel.Warning,
        Message = "Rejected model credential vault for SID {UserSid} because target path is a reparse point.")]
    private static partial void LogVaultRejectedReparsePoint(ILogger logger, string userSid);

    [LoggerMessage(
        EventId = 2602,
        Level = LogLevel.Warning,
        Message = "Rejected model credential vault for SID {UserSid} due to invalid file length ({FileLength} bytes).")]
    private static partial void LogVaultInvalidLength(ILogger logger, string userSid, long fileLength);

    [LoggerMessage(
        EventId = 2603,
        Level = LogLevel.Warning,
        Message = "Failed to decrypt or parse model credential vault for SID {UserSid}; falling back to default offline preferences.")]
    private static partial void LogVaultDecryptFailed(ILogger logger, string userSid, Exception exception);
}
