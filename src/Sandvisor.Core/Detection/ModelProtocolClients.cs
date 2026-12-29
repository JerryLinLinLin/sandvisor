using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization.Metadata;
using Sandvisor.Core.Diagnostics;

namespace Sandvisor.Core.Detection;

/// <summary>
/// Unified thin Native AOT BCL <see cref="HttpClient"/> protocol gateway supporting all 7 remote
/// decision and analysis LLM protocols (<c>gemini-decisions</c>, <c>openai-decisions</c>,
/// <c>jev-decisions</c>, <c>openai-chat</c>, <c>openai-responses</c>, <c>anthropic-messages</c>,
/// <c>gemini-generate</c>) over <see cref="HardenedModelHttpHandler"/> with zero third-party SDKs.
/// </summary>
public sealed class ModelProtocolClients
{
    public const string AnthropicVersionHeader = "2023-06-01";
    public const string DefaultOpenAiDecisionsCacheKey = "sandvisor-julius-" + JuliusTaxonomy.Version;
    public const int DefaultDecisionTimeoutSeconds = 12;
    public const int DefaultAnalysisTimeoutSeconds = 90;
    public const int DefaultAnalysisMaxTokens = 2048;

    private static readonly IReadOnlyDictionary<string, string> s_launchCriteria =
        new Dictionary<string, string>(4, StringComparer.Ordinal)
        {
            ["benign"] = "The coarse file metadata is consistent with an ordinary file.",
            ["low_risk"] = "The metadata is inconclusive, with no specific indication of elevated risk.",
            ["suspicious"] = "A specific inconsistency in the available metadata warrants caution.",
            ["malicious"] = "The metadata itself gives compelling evidence of a harmful file. Uncertainty alone is insufficient.",
        };

    private static readonly IReadOnlyList<OpenAiDecisionChoiceSpec> s_openAiLaunchChoices =
        s_launchCriteria.Select(static pair => new OpenAiDecisionChoiceSpec(pair.Key, pair.Value)).ToArray();

    private static readonly IReadOnlyDictionary<string, string> s_riskLevelCriteria =
        new Dictionary<string, string>(4, StringComparer.Ordinal)
        {
            ["benign"] = "Ordinary Windows or application activity, including routine file operations.",
            ["low_risk"] = "Ambiguous or dual-use activity without a concrete abuse indicator. "
                + "This includes installation, backup, settings sync and managed configuration.",
            ["suspicious"] = "A specific anomalous effect or coherent sequence that a routine workflow does not adequately explain.",
            ["malicious"] = "Compelling evidence of harm such as destructive loss, theft or hostile process takeover.",
        };

    private static readonly IReadOnlyList<OpenAiDecisionChoiceSpec> s_openAiRiskLevelChoices =
        s_riskLevelCriteria.Select(static pair => new OpenAiDecisionChoiceSpec(pair.Key, pair.Value)).ToArray();

    private const string LaunchQuestion =
        "Estimate file risk from the supplied coarse metadata alone. No behavior has been observed. "
        + "This is weak evidence. Unknown reputation, an unsigned file or an unverified name hint alone do not establish abuse. "
        + "Do not infer execution, intent, publisher reputation or trust from a file signature.";

    private const string RiskQuestion =
        "Classify observed behavior so far. Check whether the evidence distinguishes abuse from an ordinary workflow. "
        + "Use low_risk for uncertainty alone. Distinguish attempts from effects. A failed call does not establish its requested change. "
        + "Totals, samples and recent rows overlap. Never construct a sequence from totals or combine unrelated actors. "
        + "Writing to other paths after reads does not show loss of the originals. Encryption alone can be backup. "
        + "Unprotecting application settings and sending bytes does not establish access to credentials or what was sent. "
        + "Setup can deploy many files, start helpers and change policies. An API name or count alone proves no abuse. "
        + "Suspicion can rest on a coherent sequence by one caller even if the exact target or payload is unknown. "
        + "Examples include successful memory writes followed by thread redirection, credential-store reads followed "
        + "by decryption and transfer, and a document handler spawning a child that sets autorun. "
        + "Do not infer a shared target. Separate evidence of harm such as damage to existing data still counts "
        + "under incomplete attribution, ordinary setup or signed delivery. "
        + "Judge PUA separately.";

    private readonly Func<HardenedModelHttpOptions, HttpMessageHandler>? _handlerFactoryOverride;
    private readonly Func<string, CancellationToken, Task<IPAddress[]>>? _dnsResolverOverride;

    public ModelProtocolClients(
        Func<HardenedModelHttpOptions, HttpMessageHandler>? handlerFactoryOverride = null,
        Func<string, CancellationToken, Task<IPAddress[]>>? dnsResolverOverride = null)
    {
        _handlerFactoryOverride = handlerFactoryOverride;
        _dnsResolverOverride = dnsResolverOverride;
    }

    public static (Uri EndpointUri, bool UseOpenAiDecisionsFormat) ResolveEndpointUri(
        ModelProfileRecord profile,
        out ModelEndpointClass endpointClass)
    {
        ArgumentNullException.ThrowIfNull(profile);

        HardenedModelHttpHandler.ValidateAndClassifyBaseUrl(
            profile.BaseUrl,
            profile.AllowPrivateLanGateway,
            out Uri baseUri,
            out endpointClass);

        string baseText = baseUri.AbsoluteUri.TrimEnd('/');
        string path = baseUri.AbsolutePath.TrimEnd('/');

        switch (profile.Protocol)
        {
            case ModelProtocolKind.GeminiDecisions:
            {
                if (path.EndsWith("/decisions", StringComparison.OrdinalIgnoreCase))
                {
                    return (baseUri, false);
                }

                string suffix = path.EndsWith("/v1beta", StringComparison.OrdinalIgnoreCase)
                    ? "/decisions"
                    : "/v1beta/decisions";
                return (new Uri(baseText + suffix, UriKind.Absolute), false);
            }

            case ModelProtocolKind.OpenAiDecisions:
            {
                if (path.EndsWith("/decisions", StringComparison.OrdinalIgnoreCase))
                {
                    return (baseUri, true);
                }

                string suffix = path.EndsWith("/v1", StringComparison.OrdinalIgnoreCase)
                    ? "/decisions"
                    : "/v1/decisions";
                return (new Uri(baseText + suffix, UriKind.Absolute), true);
            }

            case ModelProtocolKind.JevDecisions:
            {
                if (path.EndsWith("/v1/decisions", StringComparison.OrdinalIgnoreCase)
                    || path.EndsWith("/decisions", StringComparison.OrdinalIgnoreCase))
                {
                    return (baseUri, true);
                }

                if (path.EndsWith("/v1/systemone", StringComparison.OrdinalIgnoreCase)
                    || path.EndsWith("/systemone", StringComparison.OrdinalIgnoreCase))
                {
                    return (baseUri, false);
                }

                string suffix = path.EndsWith("/v1", StringComparison.OrdinalIgnoreCase)
                    ? "/systemone"
                    : "/v1/systemone";
                return (new Uri(baseText + suffix, UriKind.Absolute), false);
            }

            case ModelProtocolKind.OpenAiChat:
            {
                if (path.EndsWith("/chat/completions", StringComparison.OrdinalIgnoreCase))
                {
                    return (baseUri, false);
                }

                return (new Uri(baseText + "/chat/completions", UriKind.Absolute), false);
            }

            case ModelProtocolKind.OpenAiResponses:
            {
                if (path.EndsWith("/responses", StringComparison.OrdinalIgnoreCase))
                {
                    return (baseUri, false);
                }

                return (new Uri(baseText + "/responses", UriKind.Absolute), false);
            }

            case ModelProtocolKind.AnthropicMessages:
            {
                if (path.EndsWith("/messages", StringComparison.OrdinalIgnoreCase))
                {
                    return (baseUri, false);
                }

                return (new Uri(baseText + "/messages", UriKind.Absolute), false);
            }

            case ModelProtocolKind.GeminiGenerate:
            {
                string modelId = HardenedModelHttpHandler.ValidateModelId(profile.ModelId);
                if (path.Contains(":generateContent", StringComparison.OrdinalIgnoreCase))
                {
                    return (baseUri, false);
                }

                string escapedModel = Uri.EscapeDataString(modelId);
                return (new Uri($"{baseText}/models/{escapedModel}:generateContent", UriKind.Absolute), false);
            }

            default:
                throw new InvalidOperationException($"Protocol '{profile.Protocol}' does not have a remote HTTP endpoint.");
        }
    }

    public Task<JuliusModelAnswer> QueryDecisionAsync(
        ModelProfileRecord profile,
        string decisionInputPrompt,
        string? proxyUrl = null,
        bool allowPrivateLanProxy = false,
        CancellationToken cancellationToken = default) =>
        QueryDecisionCoreAsync(profile, decisionInputPrompt, proxyUrl, allowPrivateLanProxy, true, cancellationToken);

    public async Task<LaunchDecisionEvidence> QueryLaunchAsync(
        ModelProfileRecord profile,
        LaunchFileEvidence file,
        string? proxyUrl = null,
        bool allowPrivateLanProxy = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(file);
        string prompt = "STATIC_METADATA_ONLY\nNo execution observed. Estimate risk from this limited file context. "
            + "A name hint is untrusted. Unknown or missing offline signature verification alone is not suspicious. "
            + "Do not infer unobserved actions or give signed files an exemption.\n" + DescribeLaunch(file);
        if (file.StaticEvidence is not null)
        {
            prompt += "FILE_PROFILE_V1\nUse only these metadata. Application purpose may be unknown.\n";
        }

        JuliusModelAnswer answer = await QueryDecisionCoreAsync(
            profile, prompt, proxyUrl, allowPrivateLanProxy, false, cancellationToken,
            requestFileRoles: file.StaticEvidence is not null).ConfigureAwait(false);
        if (!JuliusScoringEngine.TryGetModelEstimate(answer, out double score, out double confidence))
        {
            throw new InvalidDataException("No usable metadata estimate.");
        }

        return new LaunchDecisionEvidence(score, confidence, file.StaticEvidence is not null
            ? LaunchProfile.ReadRoles(answer.BehaviorProbabilities) : null);
    }

    public static string DescribeLaunch(LaunchFileEvidence file)
    {
        ArgumentNullException.ThrowIfNull(file);
        string size = file.SizeBytes switch
        {
            < 1024 * 1024 => "small",
            < 32 * 1024 * 1024 => "medium",
            _ => "large",
        };
        string context = string.Create(CultureInfo.InvariantCulture,
            $"host_copy kind={file.ImageKind} signature={file.Signature} size={size} installer_name_hint={(file.InstallerNameHint ? 1 : 0)} execution_identity=unconfirmed reputation=unknown\n");
        if (file.StaticEvidence is { } metadata)
        {
            context += string.Create(CultureInfo.InvariantCulture,
                $"host_static suffix_hint={metadata.Suffix} header_hint={metadata.Header} scope={metadata.Status}");
            if (metadata is { Status: LaunchInspectionStatus.SectionTable, Pe: { } pe })
            {
                context += string.Create(CultureInfo.InvariantCulture,
                    $" declared_sections={pe.Sections} executable={pe.ExecutableSections} writable_executable={pe.WritableExecutableSections} dll_flag={Flag(pe.Dll)} clr_directory={Flag(pe.ClrDirectoryDeclared)} entry_in_executable_section={Flag(pe.EntryInExecutableSection)}");
            }
            else if (metadata is { Status: LaunchInspectionStatus.Lexical, Script: { } terms })
            {
                context += string.Create(CultureInfo.InvariantCulture,
                    $" literal_terms_only content_read={Flag(terms.ContentRead)} content_write={Flag(terms.ContentWrite)} web_request={Flag(terms.WebRequest)} process_start={Flag(terms.ProcessStart)} archive={Flag(terms.Archive)}");
            }

            context += " (weak file hints, no actions established)\n";
        }

        if (file.Container is not { } container)
        {
            return context;
        }

        // Directory markers describe the guest's inspection of the copy. They
        // do not imply that a nested document opened or that a macro ran.
        string entries = container.EntryCount is >= 0 and <= LaunchContainerEvidence.MaxEntries
            ? container.EntryCount.Value.ToString(CultureInfo.InvariantCulture)
            : "?";
        return context + string.Create(CultureInfo.InvariantCulture,
            $"guest_metadata_unverified kind={container.Kind} status={container.Status} entries={entries} nested_hint={Flag(container.HasNestedArchive)} macro_project_hint={Flag(container.HasMacroProject)} encryption_flag={Flag(container.HasEncryptedEntry)}\n");

        static string Flag(bool? value) => value switch { true => "1", false => "0", null => "?" };
    }

    private async Task<JuliusModelAnswer> QueryDecisionCoreAsync(
        ModelProfileRecord profile,
        string decisionInputPrompt,
        string? proxyUrl,
        bool allowPrivateLanProxy,
        bool includeBehavior,
        CancellationToken cancellationToken,
        bool requestFileRoles = false)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentException.ThrowIfNullOrWhiteSpace(decisionInputPrompt);

        if (profile.Protocol is not (ModelProtocolKind.GeminiDecisions
            or ModelProtocolKind.OpenAiDecisions
            or ModelProtocolKind.JevDecisions))
        {
            throw new ArgumentException(
                $"Protocol '{profile.Protocol}' is not a live decision protocol.",
                nameof(profile));
        }

        string modelId = HardenedModelHttpHandler.ValidateModelId(profile.ModelId);
        (Uri endpointUri, bool useOpenAiDecisions) = ResolveEndpointUri(profile, out ModelEndpointClass endpointClass);
        Uri? explicitProxy = HardenedModelHttpHandler.ValidateProxyUri(proxyUrl, allowPrivateLanProxy);

        TimeSpan timeout = TimeSpan.FromSeconds(
            profile.TimeoutSeconds > 0
                ? Math.Clamp(profile.TimeoutSeconds, 3, 60)
                : DefaultDecisionTimeoutSeconds);

        using HttpClient client = CreateHttpClient(
            endpointUri,
            endpointClass,
            profile.AllowPrivateLanGateway,
            explicitProxy,
            allowPrivateLanProxy);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        try
        {
            using HttpRequestMessage request = BuildDecisionRequest(
                profile,
                modelId,
                endpointUri,
                useOpenAiDecisions,
                decisionInputPrompt,
                includeAllRadarQuestions: includeBehavior, metadataOnly: !includeBehavior, requestFileRoles: requestFileRoles);

            using HttpResponseMessage response = await client.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                timeoutCts.Token).ConfigureAwait(false);

            byte[] responseBytes = await HardenedModelHttpHandler.ReadBoundedBytesAsync(
                response.Content,
                HardenedModelHttpHandler.DefaultJuliusMaxResponseBytes,
                timeoutCts.Token).ConfigureAwait(false);

            EnsureSuccessOrThrowSanitized(response.StatusCode, responseBytes, profile.Protocol, profile.ApiKey);
            return ParseDecisionResponse(responseBytes, !includeBehavior);
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw CreateSanitizedTimeoutException(profile.Protocol, timeout, ex);
        }
    }

    public async Task<string> GenerateAnalysisJsonAsync(
        ModelProfileRecord profile,
        string systemPrompt,
        string userPrompt,
        JsonElement responseJsonSchema,
        string? proxyUrl = null,
        bool allowPrivateLanProxy = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(profile);
        ArgumentException.ThrowIfNullOrWhiteSpace(systemPrompt);
        ArgumentException.ThrowIfNullOrWhiteSpace(userPrompt);

        if (profile.Protocol is not (ModelProtocolKind.OpenAiChat
            or ModelProtocolKind.OpenAiResponses
            or ModelProtocolKind.AnthropicMessages
            or ModelProtocolKind.GeminiGenerate))
        {
            throw new ArgumentException(
                $"Protocol '{profile.Protocol}' is not an analysis LLM protocol.",
                nameof(profile));
        }

        string modelId = HardenedModelHttpHandler.ValidateModelId(profile.ModelId);
        (Uri endpointUri, _) = ResolveEndpointUri(profile, out ModelEndpointClass endpointClass);
        Uri? explicitProxy = HardenedModelHttpHandler.ValidateProxyUri(proxyUrl, allowPrivateLanProxy);

        int maxTokens = profile.MaxTokens > 0
            ? Math.Clamp(profile.MaxTokens, 256, 8192)
            : DefaultAnalysisMaxTokens;

        TimeSpan timeout = TimeSpan.FromSeconds(
            profile.TimeoutSeconds > 0
                ? Math.Clamp(profile.TimeoutSeconds, 10, 180)
                : DefaultAnalysisTimeoutSeconds);

        using HttpClient client = CreateHttpClient(
            endpointUri,
            endpointClass,
            profile.AllowPrivateLanGateway,
            explicitProxy,
            allowPrivateLanProxy);
        using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        try
        {
            return profile.Protocol switch
            {
                ModelProtocolKind.OpenAiChat => await SendOpenAiChatAsync(
                    client,
                    profile,
                    modelId,
                    endpointUri,
                    systemPrompt,
                    userPrompt,
                    responseJsonSchema,
                    maxTokens,
                    timeoutCts.Token).ConfigureAwait(false),

                ModelProtocolKind.OpenAiResponses => await SendOpenAiResponsesAsync(
                    client,
                    profile,
                    modelId,
                    endpointUri,
                    systemPrompt,
                    userPrompt,
                    responseJsonSchema,
                    maxTokens,
                    timeoutCts.Token).ConfigureAwait(false),

                ModelProtocolKind.AnthropicMessages => await SendAnthropicMessagesAsync(
                    client,
                    profile,
                    modelId,
                    endpointUri,
                    systemPrompt,
                    userPrompt,
                    responseJsonSchema,
                    maxTokens,
                    timeoutCts.Token).ConfigureAwait(false),

                ModelProtocolKind.GeminiGenerate => await SendGeminiGenerateAsync(
                    client,
                    profile,
                    endpointUri,
                    systemPrompt,
                    userPrompt,
                    responseJsonSchema,
                    maxTokens,
                    timeoutCts.Token).ConfigureAwait(false),

                _ => throw new InvalidOperationException($"Unsupported analysis protocol '{profile.Protocol}'."),
            };
        }
        catch (OperationCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            throw CreateSanitizedTimeoutException(profile.Protocol, timeout, ex);
        }
    }

    public async Task<TestModelConnectionResponse> TestConnectionAsync(
        ModelProfileRecord profile,
        string? proxyUrl = null,
        bool allowPrivateLanProxy = false,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(profile);

        if (profile.Protocol == ModelProtocolKind.BuiltinOffline)
        {
            return new TestModelConnectionResponse(
                Success: true,
                LatencyMs: 0,
                DiagnosticMessage: "Built-in offline scoring baseline is ready.",
                HttpStatusCode: null,
                ResolvedEndpoint: "builtin://offline");
        }

        var stopwatch = Stopwatch.StartNew();
        Uri? endpointUri = null;
        TimeSpan timeout = TimeSpan.FromSeconds(
            profile.TimeoutSeconds > 0
                ? Math.Clamp(profile.TimeoutSeconds, 3, 30)
                : 15);
        try
        {
            string modelId = HardenedModelHttpHandler.ValidateModelId(profile.ModelId);
            (endpointUri, bool useOpenAiDecisions) = ResolveEndpointUri(profile, out ModelEndpointClass endpointClass);
            Uri? explicitProxy = HardenedModelHttpHandler.ValidateProxyUri(proxyUrl, allowPrivateLanProxy);

            using HttpClient client = CreateHttpClient(
                endpointUri,
                endpointClass,
                profile.AllowPrivateLanGateway,
                explicitProxy,
                allowPrivateLanProxy);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(timeout);

            if (profile.Protocol is ModelProtocolKind.GeminiDecisions
                or ModelProtocolKind.OpenAiDecisions
                or ModelProtocolKind.JevDecisions)
            {
                using HttpRequestMessage request = BuildDecisionRequest(
                    profile,
                    modelId,
                    endpointUri,
                    useOpenAiDecisions,
                    "Connectivity probe: benign sandbox baseline with zero findings.",
                    includeAllRadarQuestions: false);

                using HttpResponseMessage response = await client.SendAsync(
                    request,
                    HttpCompletionOption.ResponseHeadersRead,
                    timeoutCts.Token).ConfigureAwait(false);

                byte[] responseBytes = await HardenedModelHttpHandler.ReadBoundedBytesAsync(
                    response.Content,
                    HardenedModelHttpHandler.DefaultJuliusMaxResponseBytes,
                    timeoutCts.Token).ConfigureAwait(false);

                if (!response.IsSuccessStatusCode)
                {
                    string err = ExtractSanitizedErrorText(response.StatusCode, responseBytes, profile.ApiKey);
                    return new TestModelConnectionResponse(
                        Success: false,
                        LatencyMs: (int)stopwatch.ElapsedMilliseconds,
                        DiagnosticMessage: err,
                        HttpStatusCode: (int)response.StatusCode,
                        ResolvedEndpoint: endpointUri.AbsoluteUri);
                }

                _ = ParseDecisionResponse(responseBytes);
                return new TestModelConnectionResponse(
                    Success: true,
                    LatencyMs: (int)stopwatch.ElapsedMilliseconds,
                    DiagnosticMessage: "Decision endpoint responded with valid structured probabilities.",
                    HttpStatusCode: (int)response.StatusCode,
                    ResolvedEndpoint: endpointUri.AbsoluteUri);
            }

            using JsonDocument probeSchemaDoc = JsonDocument.Parse(
                """{"type":"object","additionalProperties":false,"properties":{"ok":{"type":"boolean"}},"required":["ok"]}""");
            string content = profile.Protocol switch
            {
                ModelProtocolKind.OpenAiChat => await SendOpenAiChatAsync(
                    client,
                    profile,
                    modelId,
                    endpointUri,
                    "Return strict JSON only.",
                    "Respond with {\"ok\":true}.",
                    probeSchemaDoc.RootElement,
                    maxTokens: 32,
                    timeoutCts.Token).ConfigureAwait(false),

                ModelProtocolKind.OpenAiResponses => await SendOpenAiResponsesAsync(
                    client,
                    profile,
                    modelId,
                    endpointUri,
                    "Return strict JSON only.",
                    "Respond with {\"ok\":true}.",
                    probeSchemaDoc.RootElement,
                    maxTokens: 32,
                    timeoutCts.Token).ConfigureAwait(false),

                ModelProtocolKind.AnthropicMessages => await SendAnthropicMessagesAsync(
                    client,
                    profile,
                    modelId,
                    endpointUri,
                    "Return strict JSON only.",
                    "Respond with {\"ok\":true}.",
                    probeSchemaDoc.RootElement,
                    maxTokens: 32,
                    timeoutCts.Token).ConfigureAwait(false),

                ModelProtocolKind.GeminiGenerate => await SendGeminiGenerateAsync(
                    client,
                    profile,
                    endpointUri,
                    "Return strict JSON only.",
                    "Respond with {\"ok\":true}.",
                    probeSchemaDoc.RootElement,
                    maxTokens: 32,
                    timeoutCts.Token).ConfigureAwait(false),

                _ => throw new InvalidOperationException($"Unsupported protocol '{profile.Protocol}'."),
            };

            if (string.IsNullOrWhiteSpace(content))
            {
                return new TestModelConnectionResponse(
                    Success: false,
                    LatencyMs: (int)stopwatch.ElapsedMilliseconds,
                    DiagnosticMessage: "Endpoint returned an empty model response.",
                    HttpStatusCode: (int)HttpStatusCode.OK,
                    ResolvedEndpoint: endpointUri.AbsoluteUri);
            }

            return new TestModelConnectionResponse(
                Success: true,
                LatencyMs: (int)stopwatch.ElapsedMilliseconds,
                DiagnosticMessage: "Analysis endpoint responded successfully.",
                HttpStatusCode: (int)HttpStatusCode.OK,
                ResolvedEndpoint: endpointUri.AbsoluteUri);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (OperationCanceledException)
        {
            return new TestModelConnectionResponse(
                Success: false,
                LatencyMs: (int)stopwatch.ElapsedMilliseconds,
                DiagnosticMessage: string.Create(
                    CultureInfo.InvariantCulture,
                    $"Model endpoint request timed out after {(int)Math.Ceiling(timeout.TotalSeconds)}s."),
                HttpStatusCode: null,
                ResolvedEndpoint: endpointUri?.AbsoluteUri);
        }
        catch (HttpRequestException ex)
        {
            return new TestModelConnectionResponse(
                Success: false,
                LatencyMs: (int)stopwatch.ElapsedMilliseconds,
                DiagnosticMessage: DiagnosticRedactor.SanitizeModelErrorMessage(ScrubActiveApiKey(ex.Message, profile.ApiKey)),
                HttpStatusCode: ex.StatusCode.HasValue ? (int)ex.StatusCode.Value : null,
                ResolvedEndpoint: endpointUri?.AbsoluteUri);
        }
        catch (Exception ex) when (ex is ArgumentException
            or InvalidOperationException
            or InvalidDataException
            or JsonException)
        {
            return new TestModelConnectionResponse(
                Success: false,
                LatencyMs: (int)stopwatch.ElapsedMilliseconds,
                DiagnosticMessage: DiagnosticRedactor.SanitizeModelErrorMessage(ScrubActiveApiKey(ex.Message, profile.ApiKey)),
                HttpStatusCode: null,
                ResolvedEndpoint: endpointUri?.AbsoluteUri);
        }
    }

    private HttpClient CreateHttpClient(
        Uri endpointUri,
        ModelEndpointClass endpointClass,
        bool allowPrivateLanGateway,
        Uri? explicitProxyUri,
        bool allowPrivateLanProxy)
    {
        var options = new HardenedModelHttpOptions(
            BaseUri: endpointUri,
            EndpointClass: endpointClass,
            AllowPrivateLanGateway: allowPrivateLanGateway,
            ExplicitProxyUri: explicitProxyUri,
            DnsResolverOverride: _dnsResolverOverride,
            AllowPrivateLanProxy: allowPrivateLanProxy);

        if (_handlerFactoryOverride is not null)
        {
            HttpMessageHandler customHandler = _handlerFactoryOverride(options);
            var customClient = new HttpClient(customHandler, disposeHandler: true)
            {
                Timeout = Timeout.InfiniteTimeSpan,
            };
            customClient.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("Sandvisor", "1.0"));
            return customClient;
        }

        return HardenedModelHttpHandler.CreateClient(options, Timeout.InfiniteTimeSpan);
    }

    internal static HttpRequestMessage BuildDecisionRequest(
        ModelProfileRecord profile,
        string modelId,
        Uri endpointUri,
        bool useOpenAiDecisions,
        string inputPrompt,
        bool includeAllRadarQuestions,
        bool metadataOnly = false,
        bool requestFileRoles = false)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, endpointUri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

        bool roles = metadataOnly && requestFileRoles;
        if (profile.Protocol == ModelProtocolKind.GeminiDecisions)
        {
            ApplyHeaderIfNotEmpty(request, "x-goog-api-key", profile.ApiKey);
            var questions = BuildDecisionQuestionMap(includeAllRadarQuestions, metadataOnly, roles);
            var payload = new GeminiDecisionsRequestWire(modelId, inputPrompt, questions);
            request.Content = SerializeJsonContent(payload, DetectionWireJsonContext.Default.GeminiDecisionsRequestWire);
            return request;
        }

        ApplyBearerAuthIfNotEmpty(request, profile.ApiKey);

        if (useOpenAiDecisions)
        {
            var questions = BuildOpenAiDecisionQuestionList(includeAllRadarQuestions, metadataOnly, roles);
            var payload = new OpenAiDecisionsRequestWire(
                modelId,
                inputPrompt,
                roles ? "sandvisor-launch-v2" : metadataOnly ? "sandvisor-launch-v1" : DefaultOpenAiDecisionsCacheKey,
                questions);
            request.Content = SerializeJsonContent(payload, DetectionWireJsonContext.Default.OpenAiDecisionsRequestWire);
            return request;
        }

        // Native JEV /v1/systemone uses "state" + object-map "questions" with "noul"/"choice".
        var systemOneQuestions = BuildDecisionQuestionMap(includeAllRadarQuestions, metadataOnly, roles);
        var systemOnePayload = new JevSystemOneRequestWire(modelId, inputPrompt, systemOneQuestions);
        request.Content = SerializeJsonContent(systemOnePayload, DetectionWireJsonContext.Default.JevSystemOneRequestWire);
        return request;
    }

    private static Dictionary<string, DecisionQuestionSpec> BuildDecisionQuestionMap(
        bool includeAllRadarQuestions, bool metadataOnly, bool roles)
    {
        var map = new Dictionary<string, DecisionQuestionSpec>(
            includeAllRadarQuestions ? 1 + JuliusTaxonomy.SupportedQuestions.Count : 1, StringComparer.Ordinal)
        {
            ["risk_level"] = new DecisionQuestionSpec(
                Type: "choice",
                Instructions: metadataOnly ? LaunchQuestion : RiskQuestion,
                Criteria: metadataOnly ? s_launchCriteria : s_riskLevelCriteria),
        };

        if (roles)
        {
            foreach (LaunchProfile.RoleQuestion question in LaunchProfile.Questions)
            {
                map.Add(question.Key, new DecisionQuestionSpec(Type: "noul", Instructions: question.Question));
            }
        }

        if (!includeAllRadarQuestions)
        {
            return map;
        }

        foreach (JuliusFacetQuestion question in JuliusTaxonomy.SupportedQuestions)
        {
            map.Add(question.QuestionKey, new DecisionQuestionSpec(Type: "noul", Instructions: question.Prompt));
        }

        return map;
    }

    private static List<OpenAiDecisionQuestionSpec> BuildOpenAiDecisionQuestionList(
        bool includeAllRadarQuestions, bool metadataOnly, bool roles)
    {
        var list = new List<OpenAiDecisionQuestionSpec>(
            includeAllRadarQuestions ? 1 + JuliusTaxonomy.SupportedQuestions.Count : 1)
        {
            new(
                Name: "risk_level",
                Type: "choice",
                Instructions: metadataOnly ? LaunchQuestion : RiskQuestion,
                Choices: metadataOnly ? s_openAiLaunchChoices : s_openAiRiskLevelChoices),
        };

        if (roles)
        {
            foreach (LaunchProfile.RoleQuestion question in LaunchProfile.Questions)
            {
                list.Add(new OpenAiDecisionQuestionSpec(
                    Name: question.Key, Type: "predicate", Instructions: question.Question));
            }
        }

        if (!includeAllRadarQuestions)
        {
            return list;
        }

        foreach (JuliusFacetQuestion question in JuliusTaxonomy.SupportedQuestions)
        {
            list.Add(new OpenAiDecisionQuestionSpec(
                Name: question.QuestionKey, Type: "predicate", Instructions: question.Prompt));
        }

        return list;
    }

    private static async Task<string> SendOpenAiChatAsync(
        HttpClient client,
        ModelProfileRecord profile,
        string modelId,
        Uri endpointUri,
        string systemPrompt,
        string userPrompt,
        JsonElement responseJsonSchema,
        int maxTokens,
        CancellationToken cancellationToken)
    {
        bool preferMaxCompletionTokens = ShouldPreferMaxCompletionTokens(endpointUri, modelId);
        bool useJsonSchemaFormat = true;

        (HttpStatusCode status, byte[] bytes) = await PostOpenAiChatOnceAsync(
            client,
            profile.ApiKey,
            modelId,
            endpointUri,
            systemPrompt,
            userPrompt,
            responseJsonSchema,
            maxTokens,
            useMaxCompletionTokens: preferMaxCompletionTokens,
            useJsonSchemaFormat: useJsonSchemaFormat,
            cancellationToken).ConfigureAwait(false);

        if (status == HttpStatusCode.BadRequest)
        {
            string rawError = Encoding.UTF8.GetString(bytes);
            bool mentionsTokenParam = rawError.Contains("max_completion_tokens", StringComparison.OrdinalIgnoreCase)
                || rawError.Contains("max_tokens", StringComparison.OrdinalIgnoreCase)
                || rawError.Contains("temperature", StringComparison.OrdinalIgnoreCase);
            bool mentionsSchemaFormat = rawError.Contains("json_schema", StringComparison.OrdinalIgnoreCase)
                || rawError.Contains("response_format", StringComparison.OrdinalIgnoreCase);
            if (mentionsTokenParam || mentionsSchemaFormat)
            {
                bool retryMaxCompletion = mentionsTokenParam ? !preferMaxCompletionTokens : preferMaxCompletionTokens;
                bool retryJsonSchema = mentionsSchemaFormat ? false : useJsonSchemaFormat;
                (status, bytes) = await PostOpenAiChatOnceAsync(
                    client,
                    profile.ApiKey,
                    modelId,
                    endpointUri,
                    systemPrompt,
                    userPrompt,
                    responseJsonSchema,
                    maxTokens,
                    useMaxCompletionTokens: retryMaxCompletion,
                    useJsonSchemaFormat: retryJsonSchema,
                    cancellationToken).ConfigureAwait(false);
            }
        }

        EnsureSuccessOrThrowSanitized(status, bytes, ModelProtocolKind.OpenAiChat, profile.ApiKey);
        return ExtractOpenAiChatContent(bytes);
    }

    private static async Task<(HttpStatusCode Status, byte[] Bytes)> PostOpenAiChatOnceAsync(
        HttpClient client,
        string? apiKey,
        string modelId,
        Uri endpointUri,
        string systemPrompt,
        string userPrompt,
        JsonElement responseJsonSchema,
        int maxTokens,
        bool useMaxCompletionTokens,
        bool useJsonSchemaFormat,
        CancellationToken cancellationToken)
    {
        var messages = new OpenAiChatMessageWire[]
        {
            new("system", systemPrompt),
            new("user", userPrompt),
        };

        OpenAiResponseFormatWire responseFormat = useJsonSchemaFormat
            ? new OpenAiResponseFormatWire(
                Type: "json_schema",
                JsonSchema: new OpenAiJsonSchemaSpecWire(
                    Name: "sandvisor_behavior_report",
                    Strict: true,
                    Schema: responseJsonSchema))
            : new OpenAiResponseFormatWire(Type: "json_object");

        var payload = useMaxCompletionTokens
            ? new OpenAiChatRequestWire(
                Model: modelId,
                Messages: messages,
                MaxTokens: null,
                MaxCompletionTokens: maxTokens,
                Temperature: null,
                ResponseFormat: responseFormat)
            : new OpenAiChatRequestWire(
                Model: modelId,
                Messages: messages,
                MaxTokens: maxTokens,
                MaxCompletionTokens: null,
                Temperature: 0.2,
                ResponseFormat: responseFormat);

        using var request = new HttpRequestMessage(HttpMethod.Post, endpointUri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        ApplyBearerAuthIfNotEmpty(request, apiKey);
        request.Content = SerializeJsonContent(payload, DetectionWireJsonContext.Default.OpenAiChatRequestWire);

        using HttpResponseMessage response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);

        byte[] bytes = await HardenedModelHttpHandler.ReadBoundedBytesAsync(
            response.Content,
            HardenedModelHttpHandler.DefaultNeroMaxResponseBytes,
            cancellationToken).ConfigureAwait(false);

        return (response.StatusCode, bytes);
    }

    private static async Task<string> SendOpenAiResponsesAsync(
        HttpClient client,
        ModelProfileRecord profile,
        string modelId,
        Uri endpointUri,
        string systemPrompt,
        string userPrompt,
        JsonElement responseJsonSchema,
        int maxTokens,
        CancellationToken cancellationToken)
    {
        var payload = new OpenAiResponsesRequestWire(
            Model: modelId,
            Instructions: systemPrompt,
            Input: userPrompt,
            MaxOutputTokens: maxTokens,
            Text: new OpenAiResponsesTextConfigWire(
                new OpenAiResponsesFormatSpecWire(
                    Type: "json_schema",
                    Name: "sandvisor_behavior_report",
                    Strict: true,
                    Schema: responseJsonSchema)));

        using var request = new HttpRequestMessage(HttpMethod.Post, endpointUri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        ApplyBearerAuthIfNotEmpty(request, profile.ApiKey);
        request.Content = SerializeJsonContent(payload, DetectionWireJsonContext.Default.OpenAiResponsesRequestWire);

        using HttpResponseMessage response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);

        byte[] bytes = await HardenedModelHttpHandler.ReadBoundedBytesAsync(
            response.Content,
            HardenedModelHttpHandler.DefaultNeroMaxResponseBytes,
            cancellationToken).ConfigureAwait(false);

        EnsureSuccessOrThrowSanitized(response.StatusCode, bytes, ModelProtocolKind.OpenAiResponses, profile.ApiKey);
        return ExtractOpenAiResponsesContent(bytes);
    }

    private static async Task<string> SendAnthropicMessagesAsync(
        HttpClient client,
        ModelProfileRecord profile,
        string modelId,
        Uri endpointUri,
        string systemPrompt,
        string userPrompt,
        JsonElement responseJsonSchema,
        int maxTokens,
        CancellationToken cancellationToken)
    {
        (HttpStatusCode status, byte[] bytes) = await PostAnthropicMessagesOnceAsync(
            client,
            profile.ApiKey,
            modelId,
            endpointUri,
            systemPrompt,
            userPrompt,
            responseJsonSchema,
            maxTokens,
            useToolUseFallback: false,
            cancellationToken).ConfigureAwait(false);

        if (status == HttpStatusCode.BadRequest)
        {
            string rawError = Encoding.UTF8.GetString(bytes);
            if (rawError.Contains("output_config", StringComparison.OrdinalIgnoreCase))
            {
                (status, bytes) = await PostAnthropicMessagesOnceAsync(
                    client,
                    profile.ApiKey,
                    modelId,
                    endpointUri,
                    systemPrompt,
                    userPrompt,
                    responseJsonSchema,
                    maxTokens,
                    useToolUseFallback: true,
                    cancellationToken).ConfigureAwait(false);
            }
        }

        EnsureSuccessOrThrowSanitized(status, bytes, ModelProtocolKind.AnthropicMessages, profile.ApiKey);
        return ExtractAnthropicContent(bytes);
    }

    private static async Task<(HttpStatusCode Status, byte[] Bytes)> PostAnthropicMessagesOnceAsync(
        HttpClient client,
        string? apiKey,
        string modelId,
        Uri endpointUri,
        string systemPrompt,
        string userPrompt,
        JsonElement responseJsonSchema,
        int maxTokens,
        bool useToolUseFallback,
        CancellationToken cancellationToken)
    {
        const string ToolName = "submit_behavior_report";
        var messages = new AnthropicMessageWire[] { new("user", userPrompt) };

        var payload = useToolUseFallback
            ? new AnthropicMessagesRequestWire(
                Model: modelId,
                MaxTokens: maxTokens,
                System: systemPrompt,
                Messages: messages,
                OutputConfig: null,
                Tools:
                [
                    new AnthropicToolWire(
                        Name: ToolName,
                        Description: "Submit the structured sandbox behavior analysis report.",
                        InputSchema: responseJsonSchema),
                ],
                ToolChoice: new AnthropicToolChoiceWire(Type: "tool", Name: ToolName))
            : new AnthropicMessagesRequestWire(
                Model: modelId,
                MaxTokens: maxTokens,
                System: systemPrompt,
                Messages: messages,
                OutputConfig: new AnthropicOutputConfigWire(
                    new AnthropicOutputFormatWire(Type: "json_schema", Schema: responseJsonSchema)));

        using var request = new HttpRequestMessage(HttpMethod.Post, endpointUri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        ApplyHeaderIfNotEmpty(request, "x-api-key", apiKey);
        request.Headers.TryAddWithoutValidation("anthropic-version", AnthropicVersionHeader);
        request.Content = SerializeJsonContent(payload, DetectionWireJsonContext.Default.AnthropicMessagesRequestWire);

        using HttpResponseMessage response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);

        byte[] bytes = await HardenedModelHttpHandler.ReadBoundedBytesAsync(
            response.Content,
            HardenedModelHttpHandler.DefaultNeroMaxResponseBytes,
            cancellationToken).ConfigureAwait(false);

        return (response.StatusCode, bytes);
    }

    private static async Task<string> SendGeminiGenerateAsync(
        HttpClient client,
        ModelProfileRecord profile,
        Uri endpointUri,
        string systemPrompt,
        string userPrompt,
        JsonElement responseJsonSchema,
        int maxTokens,
        CancellationToken cancellationToken)
    {
        var payload = new GeminiGenerateContentRequestWire(
            SystemInstruction: new GeminiContentWire(
                Role: null,
                Parts: [new GeminiTextPartWire(systemPrompt)]),
            Contents:
            [
                new GeminiContentWire(
                    Role: "user",
                    Parts: [new GeminiTextPartWire(userPrompt)]),
            ],
            GenerationConfig: new GeminiGenerationConfigWire(
                MaxOutputTokens: maxTokens,
                ResponseMimeType: "application/json",
                ResponseJsonSchema: responseJsonSchema));

        using var request = new HttpRequestMessage(HttpMethod.Post, endpointUri);
        request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        ApplyHeaderIfNotEmpty(request, "x-goog-api-key", profile.ApiKey);
        request.Content = SerializeJsonContent(payload, DetectionWireJsonContext.Default.GeminiGenerateContentRequestWire);

        using HttpResponseMessage response = await client.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            cancellationToken).ConfigureAwait(false);

        byte[] bytes = await HardenedModelHttpHandler.ReadBoundedBytesAsync(
            response.Content,
            HardenedModelHttpHandler.DefaultNeroMaxResponseBytes,
            cancellationToken).ConfigureAwait(false);

        EnsureSuccessOrThrowSanitized(response.StatusCode, bytes, ModelProtocolKind.GeminiGenerate, profile.ApiKey);
        return ExtractGeminiGenerateContent(bytes);
    }

    public static JuliusModelAnswer ParseDecisionResponse(ReadOnlySpan<byte> responseBytes) =>
        ParseDecisionResponse(responseBytes, false);

    private static JuliusModelAnswer ParseDecisionResponse(ReadOnlySpan<byte> responseBytes, bool metadataOnly)
    {
        try
        {
            using JsonDocument doc = JsonDocument.Parse(responseBytes.ToArray());
            return ParseDecisionAnswers(doc.RootElement, metadataOnly);
        }
        catch (Exception ex) when (ex is JsonException or InvalidOperationException)
        {
            // Malformed JSON or invalid UTF-8 can include untrusted text in the decoder exception.
            throw new InvalidDataException("Decision response contains invalid JSON or text.");
        }
    }

    private static JuliusModelAnswer ParseDecisionAnswers(JsonElement root, bool metadataOnly)
    {
        if (IsUnavailable(root))
        {
            throw new InvalidDataException("Decision provider blocked the response or reported an error.");
        }

        if (root.ValueKind != JsonValueKind.Object
            || CountFields(root, out JsonElement answers, "answers", "results") != 1
            || answers.ValueKind is not (JsonValueKind.Object or JsonValueKind.Array))
        {
            throw new InvalidDataException("Decision response requires one 'answers' or 'results' object or array.");
        }

        Dictionary<string, JsonElement> indexed = IndexDecisionAnswers(answers);
        if (!indexed.TryGetValue("risk_level", out JsonElement risk))
        {
            throw new InvalidDataException("Decision response is missing 'risk_level'.");
        }

        if (risk.ValueKind == JsonValueKind.Undefined)
        {
            throw new InvalidDataException("Decision response contains duplicate or ambiguous 'risk_level' answers.");
        }

        if (IsUnavailable(risk))
        {
            throw new InvalidDataException("Decision provider blocked 'risk_level' or reported an error.");
        }

        if (risk.ValueKind == JsonValueKind.String
            || (risk.ValueKind == JsonValueKind.Object
                && CountFields(risk, out _, "choice", "value", "answer") != 0
                && CountFields(risk, out _, "probabilities", "distribution", "scores",
                    "benign", "low_risk", "suspicious", "malicious") == 0))
        {
            throw new InvalidDataException("Decision 'risk_level' supplied only a choice without probabilities.");
        }

        Span<double> probabilities = stackalloc double[4];
        if (!MatchesAnswerType(risk, binary: false) || !TryReadDistribution(risk, probabilities))
        {
            throw new InvalidDataException(
                "Decision 'risk_level' requires four unique named probabilities in [0, 1] totaling one.");
        }

        var benign = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        var malicious = new Dictionary<string, double>(StringComparer.OrdinalIgnoreCase);
        var behavior = new Dictionary<string, double>(StringComparer.Ordinal);
        if (metadataOnly)
        {
            foreach (LaunchProfile.RoleQuestion role in LaunchProfile.Questions)
            {
                if (indexed.TryGetValue(role.Key, out JsonElement item)
                    && TryParseBinaryProbability(item, role.Key, out double likelihood))
                {
                    behavior.Add(role.Key, likelihood);
                }
            }
        }

        foreach (JuliusFacetQuestion question in JuliusTaxonomy.SupportedQuestions)
        {
            if (indexed.TryGetValue(question.QuestionKey, out JsonElement answer)
                && TryParseBinaryProbability(answer, question.QuestionKey, out double probability))
            {
                question.SelectMap(benign, malicious, behavior).Add(question.AxisKey, probability);
            }
        }

        return new JuliusModelAnswer(
            BenignProbability: probabilities[0],
            LowRiskProbability: probabilities[1],
            SuspiciousProbability: probabilities[2],
            MaliciousProbability: probabilities[3],
            BenignAxisProbabilities: benign,
            MaliciousAxisProbabilities: malicious,
            BehaviorProbabilities: behavior.Count == 0 ? null : behavior);
    }

    private static Dictionary<string, JsonElement> IndexDecisionAnswers(JsonElement answers)
    {
        // Gemini and SystemOne use a map. OpenAI-compatible gateways also return named arrays.
        var indexed = new Dictionary<string, JsonElement>(StringComparer.OrdinalIgnoreCase);
        if (answers.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty property in answers.EnumerateObject())
            {
                AddAnswer(property.Name, property.Value);
            }
        }
        else
        {
            foreach (JsonElement item in answers.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object)
                {
                    continue;
                }

                int count = CountFields(item, out JsonElement name, "name", "id", "question");
                if (count == 1 && name.ValueKind == JsonValueKind.String)
                {
                    AddAnswer(name.GetString()!, item);
                }
                else if (count > 1)
                {
                    // An ambiguous item invalidates every question it purports to answer.
                    foreach (JsonProperty field in item.EnumerateObject())
                    {
                        if (field.Name is "name" or "id" or "question" && field.Value.ValueKind == JsonValueKind.String)
                        {
                            AddAnswer(field.Value.GetString()!, default);
                        }
                    }
                }
            }
        }

        return indexed;

        void AddAnswer(string name, JsonElement answer)
        {
            name = name.Trim();
            if (!indexed.TryAdd(name, answer))
            {
                // Keep duplicates invalid even if a later value is well-formed.
                indexed[name] = default;
            }
        }
    }

    private static bool IsUnavailable(JsonElement element)
    {
        if (element.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty field in element.EnumerateObject())
            {
                if (field.Name is "blocked" or "error" && field.Value.ValueKind is not (JsonValueKind.False or JsonValueKind.Null))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool MatchesAnswerType(JsonElement answer, bool binary)
    {
        if (answer.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        // Gateways can omit the discriminator. An explicit type must match the requested question.
        int count = CountFields(answer, out JsonElement type, "type");
        return count == 0 || (count == 1 && type.ValueKind == JsonValueKind.String
            && (binary ? type.ValueEquals("noul") || type.ValueEquals("predicate") : type.ValueEquals("choice")));
    }

    private static bool TryParseBinaryProbability(JsonElement answer, string questionKey, out double probability)
    {
        if (TryReadProbability(answer, out probability))
        {
            return true;
        }

        if (IsUnavailable(answer) || !MatchesAnswerType(answer, binary: true))
        {
            return false;
        }

        int names = CountFields(answer, out JsonElement name, "name", "id", "question");
        int confidences = CountFields(answer, out JsonElement confidence, "confidence");
        if (names > 1 || (names == 1 && (name.ValueKind != JsonValueKind.String
                || !string.Equals(name.GetString()?.Trim(), questionKey, StringComparison.OrdinalIgnoreCase)))
            || confidences > 1 || (confidences == 1 && !TryReadProbability(confidence, out _)))
        {
            return false;
        }

        // True/false and yes/no are distributions, even if one entry is missing.
        // A Boolean winner conveys no probability. Never rescue an ambiguous answer with confidence.
        if (CountFields(answer, out _, "probabilities", "distribution", "scores", "true", "false", "yes", "no") != 0)
        {
            Span<double> pair = stackalloc double[2];
            if (CountFields(answer, out _, "noul", "predicate", "probability", "score", "p_true") != 0
                || !TryReadDistribution(answer, pair))
            {
                return false;
            }

            probability = pair[0];
            int winners = CountFields(answer, out JsonElement winner, "value", "answer", "choice");
            return winners == 0 || (winners == 1 && winner.ValueKind switch
            {
                JsonValueKind.True => pair[0] >= pair[1],
                JsonValueKind.False => pair[1] >= pair[0],
                _ => false,
            });
        }

        return CountFields(answer, out _, "choice", "answer") == 0
            && CountFields(answer, out JsonElement scalar,
                "noul", "predicate", "probability", "score", "p_true", "value") == 1
            && TryReadProbability(scalar, out probability);
    }

    private static bool TryReadDistribution(JsonElement answer, Span<double> probabilities)
    {
        bool binary = probabilities.Length == 2;
        int wrappers = CountFields(answer, out JsonElement distribution, "probabilities", "distribution", "scores");
        if (wrappers > 1)
        {
            return false;
        }

        if (wrappers == 0)
        {
            distribution = answer;
        }
        else if (binary
            ? CountFields(answer, out _, "true", "false", "yes", "no") != 0
            : CountFields(answer, out _, "benign", "low_risk", "suspicious", "malicious") != 0)
        {
            return false;
        }

        probabilities.Fill(-1);
        if (distribution.ValueKind == JsonValueKind.Object)
        {
            foreach (JsonProperty property in distribution.EnumerateObject())
            {
                if (wrappers == 0 && property.Name is "name" or "id" or "question" or "type" or "error" or "blocked"
                    or "choice" or "answer" or "value" or "confidence" or "probability")
                {
                    continue;
                }

                if (!TryAddProbability(probabilities, property.Name, property.Value))
                {
                    return false;
                }
            }
        }
        else if (distribution.ValueKind == JsonValueKind.Array && distribution.GetArrayLength() == probabilities.Length)
        {
            foreach (JsonElement item in distribution.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object || IsUnavailable(item)
                    || CountFields(item, out JsonElement label, "value", "choice", "label") != 1
                    || CountFields(item, out JsonElement number, "probability", "score") != 1)
                {
                    return false;
                }

                string? name = label.ValueKind switch
                {
                    JsonValueKind.String => label.GetString(),
                    JsonValueKind.True => "true",
                    JsonValueKind.False => "false",
                    _ => null,
                };
                if (name is null || !TryAddProbability(probabilities, name, number))
                {
                    return false;
                }
            }
        }
        else
        {
            return false;
        }

        double sum = 0;
        foreach (double value in probabilities)
        {
            if (value < 0)
            {
                return false;
            }

            sum += value;
        }

        // Independent rounding to four decimal places costs at most 0.00005 per class.
        // Allow a small floating-point margin and normalize only after validating the whole reply.
        if (Math.Abs(sum - 1) > (probabilities.Length * 0.00005) + 0.00001)
        {
            return false;
        }

        for (int i = 0; i < probabilities.Length; i++)
        {
            probabilities[i] /= sum;
        }

        return true;
    }

    private static bool TryAddProbability(Span<double> probabilities, string label, JsonElement number)
    {
        int index = (probabilities.Length, label.Trim().ToLowerInvariant()) switch
        {
            (4, "benign") or (2, "true" or "yes") => 0,
            (4, "low_risk") or (2, "false" or "no") => 1,
            (4, "suspicious") => 2,
            (4, "malicious") => 3,
            _ => -1,
        };
        return index >= 0 && probabilities[index] < 0 && TryReadProbability(number, out probabilities[index]);
    }

    private static bool TryReadProbability(JsonElement number, out double value)
    {
        value = 0;
        return number.ValueKind == JsonValueKind.Number && number.TryGetDouble(out value)
            && double.IsFinite(value) && value is >= 0 and <= 1;
    }

    // JsonElement.TryGetProperty silently selects the last duplicate. Count all equivalent spellings.
    private static int CountFields(JsonElement item, out JsonElement value, params ReadOnlySpan<string> names)
    {
        int count = 0;
        value = default;
        foreach (JsonProperty property in item.EnumerateObject())
        {
            if (names.Contains(property.Name))
            {
                value = property.Value;
                count++;
            }
        }

        return count;
    }

    private static string ExtractOpenAiChatContent(byte[] responseBytes)
    {
        using JsonDocument doc = JsonDocument.Parse(responseBytes);
        JsonElement root = doc.RootElement;
        if (root.TryGetProperty("choices", out JsonElement choices)
            && choices.ValueKind == JsonValueKind.Array
            && choices.GetArrayLength() > 0)
        {
            JsonElement first = choices[0];
            if (first.TryGetProperty("message", out JsonElement msg)
                && msg.TryGetProperty("content", out JsonElement contentEl))
            {
                if (contentEl.ValueKind == JsonValueKind.String)
                {
                    return contentEl.GetString() ?? string.Empty;
                }

                if (contentEl.ValueKind == JsonValueKind.Array)
                {
                    var sb = new StringBuilder();
                    foreach (JsonElement part in contentEl.EnumerateArray())
                    {
                        if (TryGetStringProperty(part, "text", out string? text) && text is not null)
                        {
                            sb.Append(text);
                        }
                    }

                    return sb.ToString();
                }
            }
        }

        throw new InvalidDataException("OpenAI chat response did not contain choices[0].message.content.");
    }

    private static string ExtractOpenAiResponsesContent(byte[] responseBytes)
    {
        using JsonDocument doc = JsonDocument.Parse(responseBytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
        JsonElement root = doc.RootElement;

        // Some compatible gateways omit the status and type tags. An explicit nonterminal
        // status must never yield a report, even if the truncated output happens to parse.
        static bool MatchesIfPresent(JsonElement item, string property, string expected) =>
            !item.TryGetProperty(property, out JsonElement value)
            || (value.ValueKind == JsonValueKind.String && value.ValueEquals(expected));

        if (root.ValueKind != JsonValueKind.Object || !MatchesIfPresent(root, "status", "completed")
            || (root.TryGetProperty("error", out JsonElement error) && error.ValueKind != JsonValueKind.Null)
            || (root.TryGetProperty("incomplete_details", out JsonElement details) && details.ValueKind != JsonValueKind.Null))
        {
            throw new InvalidDataException("OpenAI Responses did not finish the report.");
        }

        // Prefer typed output. A convenience string cannot override an incomplete message
        // or substitute for a final answer when the output contains only reasoning or tools.
        if (!root.TryGetProperty("output", out JsonElement output))
        {
            if (TryGetStringProperty(root, "output_text", out string? text) && !string.IsNullOrWhiteSpace(text))
            {
                return text;
            }
        }
        else if (output.ValueKind == JsonValueKind.Array)
        {
            var sb = new StringBuilder();
            foreach (JsonElement item in output.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object || !MatchesIfPresent(item, "type", "message")
                    || !MatchesIfPresent(item, "role", "assistant")
                    || (item.TryGetProperty("phase", out JsonElement phase) && phase.ValueKind != JsonValueKind.Null
                        && (phase.ValueKind != JsonValueKind.String || !phase.ValueEquals("final_answer"))))
                {
                    continue;
                }

                if (!MatchesIfPresent(item, "status", "completed"))
                {
                    throw new InvalidDataException("OpenAI Responses returned an incomplete report message.");
                }

                if (item.TryGetProperty("content", out JsonElement parts) && parts.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement part in parts.EnumerateArray())
                    {
                        if (part.ValueKind == JsonValueKind.Object && MatchesIfPresent(part, "type", "output_text")
                            && TryGetStringProperty(part, "text", out string? partText))
                        {
                            sb.Append(partText);
                        }
                    }
                }
            }

            if (sb.Length > 0)
            {
                return sb.ToString();
            }
        }

        throw new InvalidDataException("OpenAI Responses API payload did not contain output_text.");
    }

    private static string ExtractAnthropicContent(byte[] responseBytes)
    {
        using JsonDocument doc = JsonDocument.Parse(responseBytes);
        JsonElement root = doc.RootElement;

        if (root.TryGetProperty("content", out JsonElement contentArray)
            && contentArray.ValueKind == JsonValueKind.Array)
        {
            var textBuilder = new StringBuilder();
            foreach (JsonElement block in contentArray.EnumerateArray())
            {
                if (TryGetStringProperty(block, "type", out string? blockType))
                {
                    if (string.Equals(blockType, "tool_use", StringComparison.OrdinalIgnoreCase)
                        && block.TryGetProperty("input", out JsonElement toolInput))
                    {
                        return toolInput.GetRawText();
                    }

                    if (string.Equals(blockType, "text", StringComparison.OrdinalIgnoreCase)
                        && TryGetStringProperty(block, "text", out string? text)
                        && text is not null)
                    {
                        textBuilder.Append(text);
                    }
                }
            }

            if (textBuilder.Length > 0)
            {
                return textBuilder.ToString();
            }
        }

        throw new InvalidDataException("Anthropic Messages API payload did not contain text or tool_use content.");
    }

    private static string ExtractGeminiGenerateContent(byte[] responseBytes)
    {
        using JsonDocument doc = JsonDocument.Parse(responseBytes, new JsonDocumentOptions { AllowDuplicateProperties = false });
        JsonElement root = doc.RootElement;

        if (root.TryGetProperty("candidates", out JsonElement candidates)
            && candidates.ValueKind == JsonValueKind.Array
            && candidates.GetArrayLength() > 0)
        {
            JsonElement first = candidates[0];
            if (first.ValueKind != JsonValueKind.Object
                || (first.TryGetProperty("finishReason", out JsonElement reason)
                    && (reason.ValueKind != JsonValueKind.String || !reason.ValueEquals("STOP"))))
            {
                throw new InvalidDataException("Gemini did not finish the report.");
            }

            if (first.TryGetProperty("content", out JsonElement content)
                && content.ValueKind == JsonValueKind.Object
                && content.TryGetProperty("parts", out JsonElement parts)
                && parts.ValueKind == JsonValueKind.Array)
            {
                var sb = new StringBuilder();
                foreach (JsonElement part in parts.EnumerateArray())
                {
                    // Only final answer parts may reach the report parser or retained history.
                    if (part.ValueKind == JsonValueKind.Object
                        && (!part.TryGetProperty("thought", out JsonElement thought) || thought.ValueKind == JsonValueKind.False)
                        && TryGetStringProperty(part, "text", out string? text) && text is not null)
                    {
                        sb.Append(text);
                    }
                }

                if (sb.Length > 0)
                {
                    return sb.ToString();
                }
            }
        }

        throw new InvalidDataException("Gemini generateContent response did not contain candidates[0].content.parts.");
    }

    private static bool ShouldPreferMaxCompletionTokens(Uri endpointUri, string modelId)
    {
        bool isOfficialOpenAi = string.Equals(endpointUri.DnsSafeHost, "api.openai.com", StringComparison.OrdinalIgnoreCase);
        bool isReasoningOrNextGenModel = modelId.StartsWith("o1", StringComparison.OrdinalIgnoreCase)
            || modelId.StartsWith("o3", StringComparison.OrdinalIgnoreCase)
            || modelId.StartsWith("o4", StringComparison.OrdinalIgnoreCase)
            || modelId.StartsWith("gpt-5", StringComparison.OrdinalIgnoreCase)
            || modelId.StartsWith("gpt-6", StringComparison.OrdinalIgnoreCase);

        return isOfficialOpenAi && isReasoningOrNextGenModel;
    }

    private static ByteArrayContent SerializeJsonContent<T>(T value, JsonTypeInfo<T> typeInfo)
    {
        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(value, typeInfo);
        var content = new ByteArrayContent(jsonBytes);
        content.Headers.ContentType = new MediaTypeHeaderValue("application/json")
        {
            CharSet = "utf-8",
        };
        return content;
    }

    private static void ApplyBearerAuthIfNotEmpty(HttpRequestMessage request, string? apiKey)
    {
        if (!string.IsNullOrWhiteSpace(apiKey))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey.Trim());
        }
    }

    private static void ApplyHeaderIfNotEmpty(HttpRequestMessage request, string headerName, string? value)
    {
        if (!string.IsNullOrWhiteSpace(value))
        {
            request.Headers.TryAddWithoutValidation(headerName, value.Trim());
        }
    }

    private static TaskCanceledException CreateSanitizedTimeoutException(
        ModelProtocolKind protocol,
        TimeSpan timeout,
        Exception innerException)
    {
        string message = string.Create(
            CultureInfo.InvariantCulture,
            $"{protocol} request timed out after {(int)Math.Ceiling(timeout.TotalSeconds)}s.");
        return new TaskCanceledException(message, new TimeoutException(message, innerException));
    }

    private static void EnsureSuccessOrThrowSanitized(
        HttpStatusCode statusCode,
        byte[] responseBytes,
        ModelProtocolKind protocol,
        string? apiKey)
    {
        int code = (int)statusCode;
        if (code is >= 200 and <= 299)
        {
            return;
        }

        string message = ExtractSanitizedErrorText(statusCode, responseBytes, apiKey);
        throw new HttpRequestException($"{protocol} HTTP {code}: {message}", inner: null, statusCode);
    }

    private static string ExtractSanitizedErrorText(
        HttpStatusCode statusCode,
        byte[] responseBytes,
        string? apiKey)
    {
        string raw = responseBytes.Length == 0
            ? statusCode.ToString()
            : Encoding.UTF8.GetString(responseBytes, 0, Math.Min(responseBytes.Length, 4096));
        string scrubbed = ScrubActiveApiKey(raw, apiKey);
        string sanitized = DiagnosticRedactor.SanitizeModelErrorMessage(scrubbed, maxLength: 320);
        return string.IsNullOrWhiteSpace(sanitized)
            ? string.Create(CultureInfo.InvariantCulture, $"HTTP {(int)statusCode} ({statusCode})")
            : sanitized;
    }

    private static string ScrubActiveApiKey(string text, string? apiKey)
    {
        if (string.IsNullOrEmpty(text) || string.IsNullOrWhiteSpace(apiKey))
        {
            return text;
        }

        string trimmedKey = apiKey.Trim();
        if (trimmedKey.Length < 4)
        {
            return text;
        }

        return text.Replace(trimmedKey, DiagnosticRedactor.RedactedSecretPlaceholder, StringComparison.Ordinal);
    }

    private static bool TryGetStringProperty(JsonElement obj, string propertyName, out string? value)
    {
        value = null;
        if (obj.ValueKind == JsonValueKind.Object
            && obj.TryGetProperty(propertyName, out JsonElement prop)
            && prop.ValueKind == JsonValueKind.String)
        {
            value = prop.GetString();
            return true;
        }

        return false;
    }
}
