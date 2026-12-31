using System.Collections.Frozen;
using System.Text.Json.Serialization;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Twelve canonical behavior radar axes: six benign workload classes and six malicious threat families.
/// </summary>
[JsonConverter(typeof(JsonStringEnumConverter<BehaviorAxis>))]
public enum BehaviorAxis
{
    Installer = 0,
    Updater = 1,
    Browser = 2,
    Developer = 3,
    Utility = 4,
    Office = 5,
    Stealer = 6,
    Ransomware = 7,
    Backdoor = 8,
    Miner = 9,
    Worm = 10,
    Loader = 11,
}

/// <summary>
/// Risk accumulation track used by real-time scoring.
/// </summary>
public enum RuleRiskTrack
{
    None = 0,
    SplitPersistBurst = 1,
    PersistOnly = 2,
}

/// <summary>
/// Single transparent feature contribution from a rule to one radar axis.
/// </summary>
public sealed record RuleAxisContribution(
    BehaviorAxis Axis,
    string FeatureId,
    int Points,
    bool IsPrimary,
    bool IsStrong,
    string Rationale);

/// <summary>
/// Complete MITRE ATT&amp;CK v20.2, scoring weight, hard-ceiling, 12-axis radar, and v4 dual-context
/// metadata for one detection rule.
/// </summary>
public sealed record RuleCatalogEntry(
    string RuleId,
    AstaRuleLayer Layer,
    string ExpectedEvent,
    bool IsSuspicious,
    double BaseWeight,
    RuleRiskTrack RiskTrack,
    int HardCeilingCap,
    bool IsStrong,
    bool IsPrimary,
    int Points,
    IReadOnlyList<string> AttackIds,
    IReadOnlyList<RuleAxisContribution> Contributions,
    RuleRole Role = RuleRole.Observation,
    EventTrustLevel RequiredTrust = EventTrustLevel.GuestReported,
    string? PrimaryTactic = null,
    IReadOnlyList<string>? CoversHostSignals = null,
    bool IsRedline = false,
    bool IsLowConfidenceNoise = false,
    string? BenignContext = null,
    string? MaliciousContext = null,
    string? PackId = null);

/// <summary>
/// Zero-codegen authoritative rule catalog assembled directly from
/// <see cref="BuiltInRulePackRegistry.AllRuleSets"/> at startup (&lt; 2 ms), plus the synthetic
/// cross-batch <c>HookCoincidence.RemoteInjectionPair</c> signal and a lightweight frozen legacy v3
/// rule-ID alias table for historical SQLite playback.
/// </summary>
public static class RuleCatalogMetadata
{
    public const string AttackVersion = "20.2";
    public const string CatalogVersion = "sandvisor.matcher.catalog/v4/attack-20.2";
    public const string RemoteInjectionCoincidenceRuleId = "HookCoincidence.RemoteInjectionPair";
    public const string RemoteInjectionCoincidenceGroupKey = "HookCoincidence.Injection";
    public const int NoHardCeiling = 100;
    public const int SinglePointHardCeiling = 45;
    public const int KillChainHardCeiling = 30;
    public const double MaxCustomBaseWeight = 25.0;

    private sealed record CatalogState(
        FrozenDictionary<string, RuleCatalogEntry> Entries,
        FrozenDictionary<string, RuleCatalogEntry> HostSignalIndex,
        int MappedAttackCount);

    private static readonly BehaviorAxis[] s_allAxes =
    [
        BehaviorAxis.Installer,
        BehaviorAxis.Updater,
        BehaviorAxis.Browser,
        BehaviorAxis.Developer,
        BehaviorAxis.Utility,
        BehaviorAxis.Office,
        BehaviorAxis.Stealer,
        BehaviorAxis.Ransomware,
        BehaviorAxis.Backdoor,
        BehaviorAxis.Miner,
        BehaviorAxis.Worm,
        BehaviorAxis.Loader,
    ];

    private static readonly string[] s_emptyAttackIds = [];
    private static readonly RuleAxisContribution[] s_noContributions = [];
    private static readonly FrozenDictionary<string, string> s_legacyIdAliases = BuildLegacyAliases();
    private static readonly Lazy<CatalogState> s_catalog =
        new(BuildCatalog, LazyThreadSafetyMode.ExecutionAndPublication);

    public static IReadOnlyList<BehaviorAxis> AllAxes => s_allAxes;

    public static int TotalCatalogRuleCount => s_catalog.Value.Entries.Count;

    public static int MappedAttackRuleCount => s_catalog.Value.MappedAttackCount;

    public static IReadOnlyDictionary<string, string> LegacyRuleIdAliases => s_legacyIdAliases;

    public static bool IsMaliciousAxis(BehaviorAxis axis) =>
        axis is BehaviorAxis.Stealer
            or BehaviorAxis.Ransomware
            or BehaviorAxis.Backdoor
            or BehaviorAxis.Miner
            or BehaviorAxis.Worm
            or BehaviorAxis.Loader;

    public static bool IsBenignAxis(BehaviorAxis axis) => !IsMaliciousAxis(axis);

    /// <summary>
    /// Resolves a legacy v3 rule identifier (from historical SQLite telemetry databases) to its
    /// canonical v4 <c>SV.*</c> identifier.
    /// </summary>
    public static bool TryResolveLegacyRuleId(string? ruleId, out string? canonicalRuleId)
    {
        if (!string.IsNullOrWhiteSpace(ruleId)
            && s_legacyIdAliases.TryGetValue(ruleId.Trim(), out string? mapped))
        {
            canonicalRuleId = mapped;
            return true;
        }

        canonicalRuleId = null;
        return false;
    }

    public static bool TryGet(string? ruleId, out RuleCatalogEntry? entry)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            entry = null;
            return false;
        }

        string trimmed = ruleId.Trim();
        FrozenDictionary<string, RuleCatalogEntry> entries = s_catalog.Value.Entries;
        if (entries.TryGetValue(trimmed, out entry))
        {
            return true;
        }

        if (s_legacyIdAliases.TryGetValue(trimmed, out string? canonical)
            && entries.TryGetValue(canonical, out entry))
        {
            return true;
        }

        entry = null;
        return false;
    }

    public static bool TryGetPackId(string? ruleId, out string? packId)
    {
        if (TryGet(ruleId, out RuleCatalogEntry? entry)
            && entry is not null
            && !string.IsNullOrWhiteSpace(entry.PackId))
        {
            packId = entry.PackId;
            return true;
        }

        packId = null;
        return false;
    }

    /// <summary>
    /// Resolves the canonical built-in rule pack identifier (matching Settings Detection Rules)
    /// or <c>"custom"</c> for user-imported packs. Handles synthetic host/hook rules and legacy
    /// SQLite rows that predate persisted <c>pack_id</c>.
    /// </summary>
    public static string ResolveCanonicalPackId(string? ruleId, AstaRuleLayer layer, string? explicitPackId = null)
    {
        if (layer == AstaRuleLayer.Custom)
        {
            return "custom";
        }

        if (!string.IsNullOrWhiteSpace(explicitPackId))
        {
            string trimmed = explicitPackId.Trim();
            if (BuiltInRulePackRegistry.TryGetDescriptor(trimmed, out RulePackDescriptor? desc) && desc is not null)
            {
                return desc.PackId;
            }

            if (BuiltInRulePackRegistry.TryMapLegacyPackId(trimmed, out string? mapped) && !string.IsNullOrWhiteSpace(mapped))
            {
                return mapped;
            }
        }

        if (TryGetPackId(ruleId, out string? catalogPack) && !string.IsNullOrWhiteSpace(catalogPack))
        {
            return catalogPack;
        }

        if (!string.IsNullOrWhiteSpace(ruleId))
        {
            string id = ruleId.Trim();
            if (id.StartsWith("HostSignature.", StringComparison.OrdinalIgnoreCase)
                || id.StartsWith("HostAudit.", StringComparison.OrdinalIgnoreCase)
                || id.StartsWith("SV.Host.", StringComparison.OrdinalIgnoreCase))
            {
                return BuiltInRulePackRegistry.HostIntegrityPackId;
            }

            if (id.StartsWith("HookCoincidence.", StringComparison.OrdinalIgnoreCase)
                || id.StartsWith("SV.Hook.", StringComparison.OrdinalIgnoreCase))
            {
                return BuiltInRulePackRegistry.ApiHooksPackId;
            }

            if (id.StartsWith("SV.Benign.", StringComparison.OrdinalIgnoreCase))
            {
                return BuiltInRulePackRegistry.BenignProfilesPackId;
            }

            if (id.StartsWith("SV.Chain.", StringComparison.OrdinalIgnoreCase))
            {
                return BuiltInRulePackRegistry.KillChainsPackId;
            }
        }

        return layer switch
        {
            AstaRuleLayer.Specific => BuiltInRulePackRegistry.KillChainsPackId,
            AstaRuleLayer.ApiHook => BuiltInRulePackRegistry.ApiHooksPackId,
            AstaRuleLayer.Custom => "custom",
            _ => BuiltInRulePackRegistry.WindowsBaselinePackId,
        };
    }

    /// <summary>
    /// Looks up the authoritative <c>host-integrity</c> rule covering a given host signal code.
    /// </summary>
    public static bool TryGetHostSignalRule(string? signalCode, out RuleCatalogEntry? entry)
    {
        if (string.IsNullOrWhiteSpace(signalCode))
        {
            entry = null;
            return false;
        }

        return s_catalog.Value.HostSignalIndex.TryGetValue(signalCode.Trim(), out entry);
    }

    public static bool IsHostSignalCovered(string? signalCode) =>
        TryGetHostSignalRule(signalCode, out _);

    public static IReadOnlyList<string> GetAttackIds(string? ruleId) =>
        TryGet(ruleId, out RuleCatalogEntry? entry) && entry is not null ? entry.AttackIds : s_emptyAttackIds;

    public static string? ResolveAttackTactic(string? techniqueId)
    {
        if (string.IsNullOrWhiteSpace(techniqueId))
        {
            return null;
        }

        string normalized = techniqueId.Trim().ToUpperInvariant();
        int dot = normalized.IndexOf('.');
        string root = dot > 0 ? normalized[..dot] : normalized;
        return root switch
        {
            "T1003" or "T1056" or "T1110" or "T1528" or "T1539" or "T1552" or "T1555" or "T1556" or "T1558" or "T1606" => "Credential Access",
            "T1053" or "T1098" or "T1136" or "T1137" or "T1176" or "T1197" or "T1505" or "T1542" or "T1543" or "T1546" or "T1547" or "T1554" or "T1574" => "Persistence",
            "T1014" or "T1027" or "T1036" or "T1055" or "T1070" or "T1112" or "T1127" or "T1140" or "T1202" or "T1216" or "T1218" or "T1220" or "T1221" or "T1222" or "T1480" or "T1484" or "T1497" or "T1553" or "T1562" or "T1564" or "T1620" or "T1622" => "Defense Evasion",
            "T1485" or "T1486" or "T1489" or "T1490" or "T1491" or "T1496" or "T1529" or "T1561" or "T1565" => "Impact",
            "T1047" or "T1059" or "T1106" or "T1129" or "T1203" or "T1204" or "T1559" or "T1569" => "Execution",
            "T1007" or "T1012" or "T1016" or "T1018" or "T1033" or "T1046" or "T1049" or "T1057" or "T1069" or "T1082" or "T1083" or "T1087" or "T1120" or "T1135" or "T1482" or "T1518" or "T1614" => "Discovery",
            "T1021" or "T1080" or "T1091" or "T1210" or "T1570" => "Lateral Movement",
            "T1005" or "T1039" or "T1074" or "T1113" or "T1115" or "T1119" or "T1185" or "T1560" => "Collection",
            "T1020" or "T1041" or "T1048" or "T1567" => "Exfiltration",
            "T1071" or "T1090" or "T1095" or "T1102" or "T1105" or "T1132" or "T1219" or "T1568" or "T1571" or "T1572" or "T1573" => "Command and Control",
            "T1068" or "T1134" or "T1548" => "Privilege Escalation",
            "T1189" or "T1190" or "T1566" => "Initial Access",
            _ => null,
        };
    }

    /// <summary>
    /// Resolves authoritative metadata for a hit. Built-in rules return their embedded v3 catalog
    /// entry; Custom rules receive a strictly bounded fallback (never HostVerified, base weight
    /// &lt;= 20, hard ceiling never below 45 and defaulting to 100).
    /// </summary>
    public static RuleCatalogEntry Resolve(
        string ruleId,
        AstaRuleLayer layer,
        string severity,
        EventTrustLevel trustLevel)
    {
        if (layer != AstaRuleLayer.Custom && TryGet(ruleId, out RuleCatalogEntry? curated) && curated is not null)
        {
            return curated;
        }

        bool suspicious = severity is "suspicious" or "malicious";
        if (layer == AstaRuleLayer.Custom)
        {
            double customWeight = severity switch
            {
                "malicious" => 20.0,
                "suspicious" => 14.0,
                _ => 0.0,
            };
            return new RuleCatalogEntry(
                ruleId,
                AstaRuleLayer.Custom,
                string.Empty,
                suspicious,
                Math.Min(customWeight, MaxCustomBaseWeight),
                suspicious ? RuleRiskTrack.PersistOnly : RuleRiskTrack.None,
                NoHardCeiling,
                IsStrong: false,
                IsPrimary: false,
                Points: 0,
                s_emptyAttackIds,
                s_noContributions);
        }

        double fallbackWeight = DefaultBaseWeight(layer, severity, trustLevel);
        RuleRiskTrack track = ComputeRiskTrack(layer, suspicious, trustLevel, NoHardCeiling);
        return new RuleCatalogEntry(
            ruleId,
            layer,
            string.Empty,
            suspicious,
            fallbackWeight,
            track,
            NoHardCeiling,
            IsStrong: false,
            IsPrimary: false,
            Points: 0,
            s_emptyAttackIds,
            s_noContributions);
    }

    private static double DefaultBaseWeight(AstaRuleLayer layer, string severity, EventTrustLevel trustLevel) =>
        (layer, severity, trustLevel) switch
        {
            (_, "info", _) => 0.0,
            (_, _, EventTrustLevel.HostVerified) => 55.0,
            (AstaRuleLayer.Specific, "malicious", _) => 40.0,
            (AstaRuleLayer.Specific, _, _) => 32.0,
            (AstaRuleLayer.ApiHook, _, _) => 20.0,
            _ => 12.0,
        };

    private static RuleRiskTrack ComputeRiskTrack(
        AstaRuleLayer layer,
        bool suspicious,
        EventTrustLevel trustLevel,
        int hardCeilingCap)
    {
        if (!suspicious)
        {
            return RuleRiskTrack.None;
        }

        if (layer == AstaRuleLayer.Generic
            && trustLevel != EventTrustLevel.HostVerified
            && hardCeilingCap >= NoHardCeiling)
        {
            return RuleRiskTrack.SplitPersistBurst;
        }

        return RuleRiskTrack.PersistOnly;
    }

    private static CatalogState BuildCatalog()
    {
        IReadOnlyList<OpenRuleSet> ruleSets = BuiltInRulePackRegistry.AllRuleSets;
        var entries = new Dictionary<string, RuleCatalogEntry>(600, StringComparer.OrdinalIgnoreCase);
        var hostSignals = new Dictionary<string, RuleCatalogEntry>(32, StringComparer.OrdinalIgnoreCase);
        int mappedAttackCount = 0;

        for (int s = 0; s < ruleSets.Count; s++)
        {
            IReadOnlyList<OpenRule> rules = ruleSets[s].Rules;
            for (int r = 0; r < rules.Count; r++)
            {
                OpenRule rule = rules[r];
                bool suspicious = rule.Severity is "suspicious" or "malicious";
                double baseWeight = rule.BaseWeight
                    ?? (suspicious ? DefaultBaseWeight(rule.Layer, rule.Severity, rule.RequiredTrust) : 0.0);
                int hardCeiling = rule.HardCeiling;
                RuleRiskTrack riskTrack = ComputeRiskTrack(rule.Layer, suspicious, rule.RequiredTrust, hardCeiling);
                IReadOnlyList<string> attackIds = rule.AttackIds ?? s_emptyAttackIds;
                IReadOnlyList<RuleAxisContribution> contributions = rule.RadarAxes ?? s_noContributions;

                bool isStrong = false;
                bool isPrimary = false;
                int maxPoints = 0;
                for (int c = 0; c < contributions.Count; c++)
                {
                    RuleAxisContribution contribution = contributions[c];
                    isStrong |= contribution.IsStrong;
                    isPrimary |= contribution.IsPrimary;
                    if (contribution.Points > maxPoints)
                    {
                        maxPoints = contribution.Points;
                    }
                }

                var entry = new RuleCatalogEntry(
                    RuleId: rule.Id,
                    Layer: rule.Layer,
                    ExpectedEvent: rule.Event,
                    IsSuspicious: suspicious,
                    BaseWeight: baseWeight,
                    RiskTrack: riskTrack,
                    HardCeilingCap: hardCeiling,
                    IsStrong: isStrong,
                    IsPrimary: isPrimary,
                    Points: maxPoints,
                    AttackIds: attackIds,
                    Contributions: contributions,
                    Role: rule.Role,
                    RequiredTrust: rule.RequiredTrust,
                    PrimaryTactic: rule.PrimaryTactic,
                    CoversHostSignals: rule.CoversHostSignals,
                    IsRedline: rule.IsRedline,
                    IsLowConfidenceNoise: rule.IsLowConfidenceNoise,
                    BenignContext: rule.BenignContext,
                    MaliciousContext: rule.MaliciousContext,
                    PackId: ruleSets[s].PackId);

                if (!entries.TryAdd(entry.RuleId, entry))
                {
                    throw new InvalidOperationException($"Duplicate rule catalog entry: '{entry.RuleId}'.");
                }

                if (attackIds.Count > 0)
                {
                    mappedAttackCount++;
                }

                if (rule.CoversHostSignals is { Count: > 0 } covered)
                {
                    for (int h = 0; h < covered.Count; h++)
                    {
                        hostSignals[covered[h]] = entry;
                    }
                }
            }
        }

        // Synthetic cross-batch coincidence signal synthesized by SandboxDetectionPipeline when a remote
        // memory write is followed within 500 ms by a remote execution primitive on the same target PID.
        var coincidenceEntry = new RuleCatalogEntry(
            RuleId: RemoteInjectionCoincidenceRuleId,
            Layer: AstaRuleLayer.ApiHook,
            ExpectedEvent: OpenRuleSet.ApiCall,
            IsSuspicious: true,
            BaseWeight: 38.0,
            RiskTrack: RuleRiskTrack.PersistOnly,
            HardCeilingCap: SinglePointHardCeiling,
            IsStrong: true,
            IsPrimary: true,
            Points: 80,
            AttackIds: ["T1055"],
            Contributions:
            [
                new RuleAxisContribution(
                    BehaviorAxis.Loader,
                    "loader.remote_injection_pair",
                    80,
                    IsPrimary: true,
                    IsStrong: true,
                    "Cross-batch remote memory write paired with remote execution primitive on the same target PID within 500 ms"),
            ],
            Role: RuleRole.Observation,
            RequiredTrust: EventTrustLevel.GuestReported,
            PrimaryTactic: "Defense Evasion",
            CoversHostSignals: null,
            IsRedline: true,
            IsLowConfidenceNoise: false,
            BenignContext: "Rarely seen in legitimate debuggers, crash-reporting injection agents, or accessibility instrumentation that attach to another running process.",
            MaliciousContext: "Classic cross-process code injection used by loaders, stealers, and C2 implants to execute shellcode or reflective payloads inside trusted host processes.",
            PackId: BuiltInRulePackRegistry.ApiHooksPackId);

        entries.Add(coincidenceEntry.RuleId, coincidenceEntry);
        mappedAttackCount++;

        return new CatalogState(
            entries.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase),
            hostSignals.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase),
            mappedAttackCount);
    }

    private static FrozenDictionary<string, string> BuildLegacyAliases()
    {
        var map = new Dictionary<string, string>(220, StringComparer.OrdinalIgnoreCase)
        {
            // Legacy Sandvisor.Hooks.json (44 -> SV.Hook.*)
            ["Hook.AntiVmRootDevice"] = "SV.Hook.Observe.AntiVmRootDevice",
            ["Hook.AntiDebugHideThread"] = "SV.Hook.Evasion.AntiDebugHideThread",
            ["Hook.UnhookProtectText"] = "SV.Hook.Evasion.UnhookProtectText",
            ["Hook.KnownDllsNtdllOpen"] = "SV.Hook.Observe.KnownDllsNtdllOpen",
            ["Hook.HookTamperedOrUnhooked"] = "SV.Hook.Integrity.HookTampered",
            ["Hook.EtwEventWritePatched"] = "SV.Hook.Integrity.EtwEventWritePatched",
            ["Hook.RemotePeInjection"] = "SV.Hook.Inject.RemotePe",
            ["Hook.RwToRxUnpack"] = "SV.Hook.Observe.RwToRxUnpack",
            ["Hook.RogueRootCertInstall"] = "SV.Hook.Observe.RogueRootCertInstall",
            ["Hook.CredentialDump"] = "SV.Hook.Creds.DumpSignal",
            ["Hook.EtwSessionTamper"] = "SV.Hook.Integrity.EtwSessionTamper",
            ["Hook.ComWmiLateralOrExec"] = "SV.Hook.Observe.ComWmiLateralOrExec",
            ["Hook.ScreenCapture"] = "SV.Hook.Observe.ScreenCapture",
            ["Hook.KeyloggerOrHook"] = "SV.Hook.Input.KeyloggerSignal",
            ["Hook.ProcessHollowing"] = "SV.Hook.Inject.ProcessHollowing",
            ["Hook.EarlyCascadeInjection"] = "SV.Hook.Inject.EarlyCascade",
            ["Hook.WaitingThreadHijacking"] = "SV.Hook.Inject.WaitingThreadHijack",
            ["Hook.ProcessGhosting"] = "SV.Hook.Inject.ProcessGhosting",
            ["Hook.ProcessHerpaderping"] = "SV.Hook.Inject.ProcessHerpaderping",
            ["Hook.PoolPartyInjection"] = "SV.Hook.Inject.PoolParty",
            ["Hook.VssShadowCopyDelete"] = "SV.Hook.Recovery.VssShadowDelete",
            ["Hook.ChromiumAbeAttempt"] = "SV.Hook.Creds.ChromiumAbeAttempt",
            ["Hook.ComTaskScheduler"] = "SV.Hook.Observe.ComTaskScheduler",
            ["Hook.DotNetInMemoryAssembly"] = "SV.Hook.Observe.DotNetInMemoryAssembly",
            ["Hook.DotNetEtwTampered"] = "SV.Hook.Evasion.DotNetEtwTampered",
            ["Hook.AmsiTampered"] = "SV.Hook.Integrity.AmsiTampered",
            ["Hook.DirectSyscallDetected"] = "SV.Hook.Observe.DirectSyscall",
            ["Hook.IndirectSyscallBypass"] = "SV.Hook.Observe.IndirectSyscall",
            ["Hook.CallStackSpoofedSyscall"] = "SV.Hook.Evasion.CallStackSpoofedSyscall",
            ["Hook.InstrumentationCallbackTampered"] = "SV.Hook.Integrity.InstrumentationTampered",
            ["Hook.AgentPipeOrPathProbed"] = "SV.Hook.Observe.AgentPipeProbed",
            ["Hook.AgentOpenProcessTamperAttempt"] = "SV.Hook.Integrity.AgentOpenProcess",
            ["Hook.AgentTerminateProcessAttempt"] = "SV.Hook.Integrity.AgentTerminate",
            ["Hook.HookRingTampered"] = "SV.Hook.Integrity.HookRingTampered",
            ["Hook.ApiHookCircuitBreakerTripped"] = "SV.Hook.Observe.CircuitBreakerTripped",
            ["Hook.Miner.StratumJsonRpc"] = "SV.Hook.Network.StratumJsonRpc",
            ["Hook.Worm.SmbShareConnect"] = "SV.Hook.Network.SmbAdminShareMount",
            ["Hook.Worm.LanConnectBurst"] = "SV.Hook.Network.LanConnectBurst",
            ["Hook.Ransomware.UsnJournalDelete"] = "SV.Hook.Recovery.UsnJournalDelete",
            ["Hook.Ransomware.CryptoEncryptBurst"] = "SV.Hook.Ransomware.CryptoEncryptBurst",
            ["Hook.Ransomware.RestartManagerShutdown"] = "SV.Hook.Ransomware.RestartManagerShutdown",
            ["Hook.Stealer.LsassMemoryAccess"] = "SV.Hook.Creds.LsassMemoryAccess",
            ["Hook.Stealer.DpapiDecryptBurst"] = "SV.Hook.Creds.DpapiDecryptBurst",
            ["Hook.Evasion.UnbackedSensitiveCall"] = "SV.Hook.Inject.UnbackedSensitiveCall",

            // Legacy Sandvisor.Specific.json (57 -> SV.Chain.* / SV.Host.*)
            ["Specific.Stealer.BrowserCredFileAccess"] = "SV.Chain.Stealer.BrowserCredFileAccess",
            ["Specific.Stealer.ChromeCredReadThenDpapi"] = "SV.Chain.Stealer.ChromeCredDpapi",
            ["Specific.Stealer.ChromeCredDpapiExfil"] = "SV.Chain.Stealer.ChromeCredDpapiExfil",
            ["Specific.Stealer.EdgeCredReadThenDpapi"] = "SV.Chain.Stealer.EdgeCredDpapi",
            ["Specific.Stealer.FirefoxProfileThenNss"] = "SV.Chain.Stealer.FirefoxNssOrExfil",
            ["Specific.Stealer.VaultOrCredManagerExfil"] = "SV.Chain.Stealer.VaultOrCredManagerExfil",
            ["Specific.Stealer.DpapiArchiveExfil"] = "SV.Chain.Stealer.DpapiArchiveExfil",
            ["Specific.Stealer.WalletAndArchiveStaging"] = "SV.Chain.Stealer.WalletArchiveStaging",
            ["Specific.Stealer.DiscordTokenAndNetwork"] = "SV.Chain.Stealer.DiscordTokenApiExfil",
            ["Specific.CredentialAccess.LsassMiniDumpWrite"] = "SV.Chain.Creds.LsassMiniDumpWrite",
            ["Specific.CredentialAccess.LsassDumpWithEvasion"] = "SV.Chain.Creds.LsassDumpWithEvasion",
            ["Specific.CredentialAccess.ComsvcsMiniDump"] = "SV.Chain.Creds.ComsvcsMiniDump",
            ["Specific.CredentialAccess.RegSaveSamSystem"] = "SV.Chain.Creds.RegSaveSamSystem",
            ["Specific.CredentialAccess.NtdsUtilIfm"] = "SV.Chain.Creds.NtdsUtilIfm",
            ["Specific.CredentialAccess.SamHiveReadThenExfil"] = "SV.Chain.Creds.SamHiveReadThenExfil",
            ["Specific.Ransomware.VssDeleteThenMassRename"] = "SV.Chain.Ransomware.VssDeleteThenRename",
            ["Specific.Ransomware.VssApiThenDocEncrypt"] = "SV.Chain.Ransomware.VssApiThenDocEncrypt",
            ["Specific.Ransomware.RestartManagerThenDocOverwrite"] = "SV.Chain.Ransomware.RestartManagerOverwrite",
            ["Specific.Ransomware.CryptoApiThenDocRename"] = "SV.Chain.Ransomware.CryptoApiThenDocRename",
            ["Specific.Ransomware.UsnDeleteThenDocRename"] = "SV.Chain.Ransomware.UsnDeleteThenRename",
            ["Specific.Ransomware.DiskDiffHighEntropyBurst"] = "SV.Host.Disk.HighEntropyBurst",
            ["Specific.Ransomware.DiskDiffDocumentHeaderLostBurst"] = "SV.Host.Disk.DocumentHeaderLostBurst",
            ["Specific.Ransomware.RecoveryWipeAndRansomNote"] = "SV.Chain.Ransomware.RecoveryWipeAndNote",
            ["Specific.Injection.PowershellEncodedThenInject"] = "SV.Chain.Inject.PsEncodedThenInject",
            ["Specific.Injection.DotNetReflectiveThenRemoteThread"] = "SV.Chain.Inject.DotNetReflectiveRemote",
            ["Specific.Injection.AmsiPatchThenScriptExec"] = "SV.Chain.Inject.AmsiPatchThenScriptExec",
            ["Specific.Injection.DirectSyscallThenRemoteWrite"] = "SV.Chain.Inject.DirectSyscallRemoteWrite",
            ["Specific.Injection.HollowingChain"] = "SV.Chain.Inject.HollowingChain",
            ["Specific.Injection.PoolPartyChain"] = "SV.Chain.Inject.PoolPartyChain",
            ["Specific.Injection.ScriptHostDropAndExecute"] = "SV.Chain.Inject.ScriptHostDropAndExec",
            ["Specific.Injection.PowerShellDropAndExecute"] = "SV.Chain.Dropper.PowerShellDropAndExec",
            ["Specific.Miner.StratumPortWithHighCpu"] = "SV.Chain.Miner.StratumPortHighCpu",
            ["Specific.Miner.StratumRpcWithHighCpu"] = "SV.Chain.Miner.StratumRpcHighCpu",
            ["Specific.Miner.GpuComputeWithStratum"] = "SV.Chain.Miner.GpuComputeWithStratum",
            ["Specific.Miner.CliFlagsWithStratumConnect"] = "SV.Chain.Miner.CliFlagsWithStratum",
            ["Specific.Miner.HiddenDropperMinerChain"] = "SV.Chain.Miner.DropperExtremeCpu",
            ["Specific.Worm.LanScanThenSmbAdminDrop"] = "SV.Chain.Worm.LanScanSmbDrop",
            ["Specific.Worm.SmbMountAndRemoteService"] = "SV.Chain.Worm.SmbMountRemoteService",
            ["Specific.Worm.HostWfpLanScanBurst"] = "SV.Host.Network.WfpLanScanBurst",
            ["Specific.Worm.SelfReplicateAndPersistence"] = "SV.Chain.Worm.SelfReplicatePersist",
            ["Specific.Worm.WmiLateralAndSmbCopy"] = "SV.Chain.Worm.WmiLateralSmbCopy",
            ["Specific.HostVerified.NetworkMismatch"] = "SV.Host.Network.TelemetryMismatch",
            ["Specific.HostVerified.AgentBinaryTampered"] = "SV.Host.Agent.BinaryTampered",
            ["Specific.HostVerified.WfpIsolationBypassAttempt"] = "SV.Host.Network.WfpIsolationBreach",
            ["Specific.HostVerified.UnmappedPeMemoryPayload"] = "SV.Host.Memory.UnmappedPePayload",
            ["Specific.HostVerified.DiskDiffPersistenceHijack"] = "SV.Host.Disk.PersistenceRegistryHijack",
            ["Specific.HostVerified.DiskDiffSystemBinaryTamper"] = "SV.Host.Disk.SystemBinaryTamper",
            ["Specific.Backdoor.ReverseShellChain"] = "SV.Chain.Backdoor.ReverseShellChain",
            ["Specific.Backdoor.PowerShellRawSocket"] = "SV.Chain.Backdoor.PowerShellRawSocket",
            ["Specific.Backdoor.EtwPatchThenPersistence"] = "SV.Chain.Backdoor.EtwPatchThenPersist",
            ["Specific.Backdoor.UnbackedNetworkBeacon"] = "SV.Chain.Backdoor.UnbackedNetworkBeacon",
            ["Specific.Backdoor.GoExecThenTlsC2"] = "SV.Chain.Backdoor.GoExecThenTlsC2",
            ["Specific.Backdoor.KeyloggerAndClipboardExfil"] = "SV.Chain.Backdoor.KeyloggerThenExfil",
            ["Specific.Backdoor.ClipboardBurstExfil"] = "SV.Chain.Stealer.ClipboardBurstExfil",
            ["Specific.Workflow.OfficeOrReaderScriptTempDrop"] = "SV.Chain.Dropper.OfficeScriptTempDrop",
            ["Specific.Workflow.BrowserOrChatScriptPersistence"] = "SV.Chain.Dropper.BrowserScriptPersist",
            ["Specific.Workflow.ScriptOrUntrustedSshKeyTheft"] = "SV.Chain.Stealer.SshAwsKubeKeyExfil",

            // Legacy Sandvisor.Monitoring.json (Sandvisor.* + Behmon.C.*)
            ["Sandvisor.Ransomware.rename.slow_userdocs"] = "SV.Ransomware.Rename.SlowExtChange",
            ["Sandvisor.Ransomware.rename.temp_ext_evasion"] = "SV.Ransomware.Rename.TempExtEvasion",
            ["Sandvisor.Ransomware.overwrite.slow_userdocs"] = "SV.Ransomware.Rate.SlowDocOverwrite",
            ["Sandvisor.Ransomware.delete.userdocs_burst"] = "SV.Ransomware.Rate.MassDocDeleteBurst",
            ["Sandvisor.Ransomware.rate.write_burst"] = "SV.Ransomware.Rate.SlowDocOverwrite",
            ["Sandvisor.Ransomware.rate.write_slow"] = "SV.Ransomware.Rate.SustainedDocOverwrite",
            ["Sandvisor.Ransomware.rate.suffix_fast"] = "SV.Ransomware.Rate.FastSuffixAppend",
            ["Sandvisor.Ransomware.rate.suffix_slow"] = "SV.Ransomware.Rate.SustainedSuffixAppend",
            ["Sandvisor.Ransomware.recovery.shadow_delete"] = "SV.Ransomware.Recovery.VssAdminDelete",
            ["Sandvisor.Ransomware.recovery.bcdedit_disable"] = "SV.Ransomware.Recovery.BcdeditDisable",
            ["Sandvisor.Ransomware.recovery.wbadmin_usn_wipe"] = "SV.Ransomware.Recovery.WbadminCatalogWipe",
            ["Sandvisor.Ransomware.ransom_note.burst"] = "SV.Ransomware.Note.MultiDirBurst",
            ["Sandvisor.Miner.network.stratum_port"] = "SV.Miner.Activity.StratumPort",
            ["Sandvisor.Miner.process.cli_flags"] = "SV.Miner.Activity.CliFlags",
            ["Sandvisor.Miner.module.gpu_compute"] = "SV.Miner.Observe.GpuModuleLoad",
            ["Sandvisor.Miner.cpu.sustained_high"] = "SV.Miner.Observe.SustainedHighCpu",
            ["Sandvisor.Miner.cpu.extreme_sustained"] = "SV.Miner.Activity.ExtremeCpuSustained",
            ["Sandvisor.Worm.network.lan_scan_burst"] = "SV.Worm.Smb.LanScanBurst",
            ["Sandvisor.Worm.file.smb_admin_share"] = "SV.Worm.Smb.AdminShareCreate",
            ["Sandvisor.Worm.file.smb_admin_write"] = "SV.Worm.Smb.AdminShareExecWrite",
            ["Sandvisor.Worm.file.cross_drive_exe_copy"] = "SV.Miner.Observe.CrossDriveExeCopy",
            ["Sandvisor.Worm.process.remote_exec_cmd"] = "SV.Worm.Smb.NetUseAdminShare",
            ["Sandvisor.Office.process.suite_launch"] = "SV.Benign.Office.SuiteLaunch",
            ["Sandvisor.Office.file.lock_create"] = "SV.Benign.Office.OwnerLockCreate",
            ["Sandvisor.Office.file.document_save"] = "SV.Benign.Office.StandardDocSave",
            ["Sandvisor.Office.file.temp_save_rename"] = "SV.Benign.Office.AtomicTempSave",
            ["Behmon.C.sysmonlog.remove"] = "SV.Defense.Logging.SysmonLogDelete",
            ["Behmon.C.sysmonsettings.key-removed"] = "SV.Defense.Logging.SysmonChannelDisable",
            ["Behmon.C.sysmonsettings.disable"] = "SV.Defense.Logging.SysmonChannelDisable",
            ["Behmon.C.etwlog.remove"] = "SV.Defense.Logging.EtwLogDelete",
            ["Behmon.C.etwsettings.key-removed"] = "SV.Defense.Logging.EtwChannelDisable",
            ["Behmon.C.etwsettings.disable"] = "SV.Defense.Logging.EtwChannelDisable",
            ["Behmon.C.taskfiles.create"] = "SV.Observe.Persist.TaskFileModify",
            ["Behmon.C.taskfiles.write"] = "SV.Observe.Persist.TaskFileModify",
            ["Behmon.C.taskfiles.delete"] = "SV.Observe.Persist.TaskFileModify",

            // Legacy Sandvisor.Community.json (Behmon.A.*)
            ["Behmon.A.settingshandler.delegate"] = "SV.PrivEsc.Uac.MsSettingsDelegate",
            ["Behmon.A.accounthive.write"] = "SV.Creds.Lsass.SamHiveWrite",
            ["Behmon.A.moduleinjection.launch"] = "SV.Exec.LolBin.MavInjectProcess",
            ["Behmon.A.attachments.policy"] = "SV.Benign.Browser.AttachmentPolicy",
            ["Behmon.A.browserhelper.create"] = "SV.Benign.Browser.HelperExtensionReg",
            ["Behmon.A.commandurl.mention"] = "SV.Observe.Recon.CommandLineUrl",
            ["Behmon.A.identity.query"] = "SV.Observe.Recon.IdentityWhoami",
            ["Behmon.A.accounts.command"] = "SV.Discovery.Burst.AccountGroupEnum",
            ["Behmon.A.networkdiscovery.utility"] = "SV.Observe.Recon.NetworkConfig",
            ["Behmon.A.networkdiscovery.shares"] = "SV.Discovery.Burst.NetworkShareEnum",
            ["Behmon.A.systeminfo.shell"] = "SV.Observe.Recon.SystemInventory",
            ["Behmon.A.vault.list"] = "SV.Discovery.Burst.VaultCmdkeyList",
            ["Behmon.A.credentialstore.read"] = "SV.Creds.Secrets.DpapiMasterKeyRead",
            ["Behmon.A.exitmonitor.write"] = "SV.Persist.DllHijack.SilentProcessExit",
            ["Behmon.A.safemoderemoval.key"] = "SV.Persist.Boot.SafeBootServiceDelete",
            ["Behmon.A.wmihost.launch"] = "SV.Observe.System.WmiHostLaunch",
            ["Behmon.A.compiler.launch"] = "SV.Benign.Developer.CompilerInvoke",
            ["Behmon.A.deployment.launch"] = "SV.Benign.Installer.DeploymentServicing",
            ["Behmon.A.webadmin.launch"] = "SV.Benign.Developer.WebServerAdmin",
            ["Behmon.A.credentialcache.preview"] = "SV.Creds.Secrets.WdigestPlaintext",
            ["Behmon.A.systemrestore.preview"] = "SV.Ransomware.Rename.SystemRestoreDisable",
            ["Behmon.A.elevation.preview"] = "SV.PrivEsc.Uac.AlwaysInstallElevated",
            ["Behmon.A.discovery.inventory"] = "SV.Discovery.Burst.ReconCommands",
            ["Behmon.A.archivechild.temp"] = "SV.Chain.Dropper.ArchiveChildTempScript",
            ["Behmon.A.staging.url"] = "SV.Exec.LolBin.PowerShellDownloadCradle",

            // Legacy Sandvisor.System.json (Behmon.B.*)
            ["Behmon.B.autostart.run"] = "SV.Observe.Persist.RunKeyWrite",
            ["Behmon.B.autostart.policy"] = "SV.Persist.Autostart.PolicyRunKey",
            ["Behmon.B.autostart.command"] = "SV.Persist.Handler.CmdAutoRun",
            ["Behmon.B.autostart.legacy"] = "SV.Persist.Autostart.LegacyWinlogonLoad",
            ["Behmon.B.autostart.terminal"] = "SV.Persist.Autostart.TerminalInitialProgram",
            ["Behmon.B.autostart.active-setup"] = "SV.Persist.Autostart.ActiveSetupStub",
            ["Behmon.B.autostart.runonce-step"] = "SV.Persist.Autostart.RunOnceExDll",
            ["Behmon.B.autostart.folder-create"] = "SV.Observe.Persist.StartupFolderWrite",
            ["Behmon.B.autostart.folder-write"] = "SV.Observe.Persist.StartupFolderWrite",
            ["Behmon.B.autostart.shared-create"] = "SV.Observe.Persist.StartupFolderWrite",
            ["Behmon.B.autostart.shared-write"] = "SV.Observe.Persist.StartupFolderWrite",
            ["Behmon.B.jokeware.taskmgr-restrict"] = "SV.Defense.Lockout.TaskMgrRestrict",
            ["Behmon.B.jokeware.regedit-restrict"] = "SV.Defense.Lockout.RegeditRestrict",
            ["Behmon.B.jokeware.shell-restrict"] = "SV.Defense.Lockout.ShellDesktopRestrict",
            ["Behmon.B.jokeware.desktop-restrict"] = "SV.Defense.Lockout.ShellDesktopRestrict",
            ["Behmon.B.jokeware.pages-restrict"] = "SV.Defense.Lockout.ShellDesktopRestrict",
            ["Behmon.B.logon.shell"] = "SV.Persist.Logon.WinlogonShellModify",
            ["Behmon.B.logon.shell-policy"] = "SV.Persist.Logon.CustomShellPolicy",
            ["Behmon.B.logon.extensions"] = "SV.Persist.Logon.WinlogonExtensions",
            ["Behmon.B.logon.notify"] = "SV.Persist.Logon.WinlogonNotify",
            ["Behmon.B.logon.screensaver"] = "SV.Persist.Logon.ScreensaverHijack",
            ["Behmon.B.logon.terminal"] = "SV.Persist.Autostart.TerminalInitialProgram",
            ["Behmon.B.boot.session"] = "SV.Persist.Boot.SessionManagerExec",
            ["Behmon.B.boot.subsystem"] = "SV.Persist.Boot.SessionSubsystem",
            ["Behmon.B.boot.verification"] = "SV.Persist.Boot.VerificationProgram",
            ["Behmon.B.boot.safe-shell"] = "SV.Persist.Boot.SafeBootAlternateShell",
            ["Behmon.B.authentication.packages"] = "SV.Persist.Auth.LsaPackages",
            ["Behmon.B.authentication.providers"] = "SV.Persist.Auth.SecurityProviders",
            ["Behmon.B.authentication.extensions"] = "SV.Persist.Auth.LsaExtensions",
            ["Behmon.B.authentication.registration"] = "SV.Persist.Auth.CredentialProvider",
            ["Behmon.B.execution.association"] = "SV.Persist.Handler.ExeAssocHijack",
            ["Behmon.B.execution.protocol"] = "SV.Benign.Browser.ProtocolHandler",
            ["Behmon.B.execution.server"] = "SV.Persist.DllHijack.ComInprocHkcu",
            ["Behmon.B.execution.appinit"] = "SV.Persist.DllHijack.AppInitDlls",
            ["Behmon.B.execution.libraries"] = "SV.Persist.DllHijack.KnownDlls",
            ["Behmon.B.execution.verifier"] = "SV.Persist.DllHijack.AppVerifier",
            ["Behmon.B.execution.debugger"] = "SV.Persist.DllHijack.IfeoDebugger",
            ["Behmon.B.execution.bits"] = "SV.Persist.DllHijack.BitsNotify",
            ["Behmon.B.execution.cert-library"] = "SV.Persist.DllHijack.CryptSipProvider",
            ["Behmon.B.security.integrity-off"] = "SV.Defense.Defender.HvciIntegrityOff",
            ["Behmon.B.security.blocklist-off"] = "SV.Defense.Defender.DriverBlocklistOff",
            ["Behmon.B.security.logging-off"] = "SV.Defense.Logging.PowerShellLoggingOff",
            ["Behmon.B.browser.proxy"] = "SV.Benign.Browser.ProxyConfig",
            ["Behmon.B.hosts.create"] = "SV.Observe.Persist.HostsFileModify",
            ["Behmon.B.hosts.write"] = "SV.Observe.Persist.HostsFileModify",
            ["Behmon.B.hosts.rename"] = "SV.Observe.Persist.HostsFileModify",
            ["Behmon.B.hosts.delete"] = "SV.Observe.Persist.HostsFileModify",
            ["Behmon.B.scripts.local"] = "SV.Benign.Developer.ScriptPolicyWrite",
            ["Behmon.B.scripts.policy"] = "SV.Benign.Developer.ScriptPolicyWrite",
            ["Behmon.B.scripts.path"] = "SV.Benign.Developer.ScriptPolicyWrite",
            ["Behmon.B.diagnostic.folder"] = "SV.Benign.Developer.CrashDumpConfig",
            ["Behmon.B.diagnostic.dedicated"] = "SV.Benign.Developer.CrashDumpConfig",
            ["Behmon.B.updates.source"] = "SV.Benign.Updater.WindowsUpdatePolicy",
            ["Behmon.B.updates.reboot"] = "SV.Benign.Updater.RebootPolicy",
            ["Behmon.B.updates.automatic"] = "SV.Benign.Updater.AutoUpdatePolicy",
            ["Behmon.B.remote.authentication"] = "SV.Observe.System.RdpConfigWrite",
            ["Behmon.B.remote.port"] = "SV.Observe.System.RdpConfigWrite",
            ["Behmon.B.environment.profiler"] = "SV.Persist.Handler.CorProfilerHijack",
            ["Behmon.B.environment.system"] = "SV.Persist.Handler.SystemEnvHijack",
            ["Behmon.B.firewall.profile"] = "SV.Defense.Firewall.ProfileRegistryOff",
            ["Behmon.B.firewall.rule"] = "SV.Benign.Installer.ServiceOrFirewallReg",
            ["Behmon.B.firewall.forward"] = "SV.Worm.Lateral.RdpShadowOrTunnel",
            ["Behmon.B.trust.root"] = "SV.Observe.System.RootCertWrite",
            ["Behmon.B.startupscript.renamed"] = "SV.Persist.Autostart.StartupScriptRename",
            ["Behmon.B.restrictions.paired"] = "SV.Defense.Lockout.PairedToolsRestrict",
        };

        return map.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }
}
