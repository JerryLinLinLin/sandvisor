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
/// Complete MITRE ATT&amp;CK v20.2, scoring weight, hard-ceiling, and 12-axis radar metadata for one rule.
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
    IReadOnlyList<RuleAxisContribution> Contributions);

/// <summary>
/// Authoritative catalog mapping every built-in rule across Generic, ApiHook, and Specific packs
/// to MITRE ATT&amp;CK v20.2 techniques, 12-axis Benign/Malicious radar features, explicit scoring
/// base weights, and irreversible hard-ceiling caps (100, 45, or 30).
/// </summary>
public static class RuleCatalogMetadata
{
    public const string AttackVersion = "20.2";
    public const string CatalogVersion = "sandvisor.matcher.catalog/v3/attack-20.2";
    public const int NoHardCeiling = 100;
    public const int SinglePointHardCeiling = 45;
    public const int KillChainHardCeiling = 30;
    public const double MaxCustomBaseWeight = 25.0;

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
    private static readonly FrozenDictionary<string, RuleCatalogEntry> s_entries = BuildCatalog();

    public static IReadOnlyList<BehaviorAxis> AllAxes => s_allAxes;

    public static int TotalCatalogRuleCount => s_entries.Count;

    public static int MappedAttackRuleCount { get; } = s_entries.Values.Count(static entry => entry.AttackIds.Count > 0);

    public static bool IsMaliciousAxis(BehaviorAxis axis) =>
        axis is BehaviorAxis.Stealer
            or BehaviorAxis.Ransomware
            or BehaviorAxis.Backdoor
            or BehaviorAxis.Miner
            or BehaviorAxis.Worm
            or BehaviorAxis.Loader;

    public static bool IsBenignAxis(BehaviorAxis axis) => !IsMaliciousAxis(axis);

    public static bool TryGet(string? ruleId, out RuleCatalogEntry? entry)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            entry = null;
            return false;
        }

        return s_entries.TryGetValue(ruleId.Trim(), out entry);
    }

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
            "T1053" or "T1098" or "T1136" or "T1137" or "T1197" or "T1505" or "T1542" or "T1543" or "T1546" or "T1547" or "T1574" => "Persistence",
            "T1027" or "T1036" or "T1055" or "T1070" or "T1112" or "T1140" or "T1202" or "T1218" or "T1222" or "T1480" or "T1484" or "T1497" or "T1553" or "T1562" or "T1564" or "T1620" => "Defense Evasion",
            "T1485" or "T1486" or "T1489" or "T1490" or "T1491" or "T1496" or "T1529" or "T1561" => "Impact",
            "T1047" or "T1059" or "T1106" or "T1129" or "T1204" or "T1559" or "T1569" => "Execution",
            "T1007" or "T1012" or "T1016" or "T1018" or "T1033" or "T1046" or "T1049" or "T1057" or "T1069" or "T1082" or "T1083" or "T1087" or "T1120" or "T1135" or "T1518" or "T1614" => "Discovery",
            "T1021" or "T1080" or "T1091" or "T1210" or "T1570" => "Lateral Movement",
            "T1005" or "T1039" or "T1074" or "T1113" or "T1115" or "T1119" or "T1560" => "Collection",
            "T1020" or "T1041" or "T1048" or "T1567" => "Exfiltration",
            "T1071" or "T1090" or "T1095" or "T1102" or "T1105" or "T1219" or "T1571" or "T1572" or "T1573" => "Command and Control",
            "T1068" or "T1134" or "T1548" => "Privilege Escalation",
            "T1189" or "T1190" or "T1566" => "Initial Access",
            _ => null,
        };
    }

    /// <summary>
    /// Resolves authoritative metadata for a hit. Built-in rules return their curated entry;
    /// Custom rules receive a strictly bounded fallback (never HostVerified, base weight &lt;= 20,
    /// hard ceiling never below 45 and defaulting to 100).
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

        double fallbackWeight = (layer, severity, trustLevel) switch
        {
            (_, "info", _) => 0.0,
            (_, _, EventTrustLevel.HostVerified) => 55.0,
            (AstaRuleLayer.Specific, "malicious", _) => 40.0,
            (AstaRuleLayer.Specific, _, _) => 32.0,
            (AstaRuleLayer.ApiHook, _, _) => 20.0,
            _ => 10.0,
        };
        RuleRiskTrack track = !suspicious
            ? RuleRiskTrack.None
            : layer == AstaRuleLayer.Generic && trustLevel != EventTrustLevel.HostVerified
                ? RuleRiskTrack.SplitPersistBurst
                : RuleRiskTrack.PersistOnly;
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

    private static FrozenDictionary<string, RuleCatalogEntry> BuildCatalog()
    {
        var map = new Dictionary<string, RuleCatalogEntry>(StringComparer.OrdinalIgnoreCase);

        void Add(
            string id,
            AstaRuleLayer layer,
            string expectedEvent,
            bool suspicious,
            double baseWeight,
            RuleRiskTrack riskTrack,
            int hardCeilingCap,
            string[] attackIds,
            params RuleAxisContribution[] contributions)
        {
            // Context may support a workload classification, never a threat floor.
            if (!suspicious)
            {
                contributions = Array.FindAll(contributions, static item => !IsMaliciousAxis(item.Axis));
            }

            bool isStrong = hardCeilingCap == KillChainHardCeiling;
            bool isPrimary = false;
            int maxPoints = 0;
            for (int i = 0; i < contributions.Length; i++)
            {
                isStrong |= contributions[i].IsStrong;
                isPrimary |= contributions[i].IsPrimary;
                if (contributions[i].Points > maxPoints)
                {
                    maxPoints = contributions[i].Points;
                }
            }

            var entry = new RuleCatalogEntry(
                id,
                layer,
                expectedEvent,
                suspicious,
                baseWeight,
                riskTrack,
                hardCeilingCap,
                isStrong,
                isPrimary,
                maxPoints,
                attackIds,
                contributions);
            if (!map.TryAdd(id, entry))
            {
                throw new InvalidOperationException($"Duplicate rule catalog entry: {id}.");
            }
        }

        void AddGeneric(
            string id,
            string expectedEvent,
            bool suspicious,
            string[] attackIds,
            double? weightOverride = null,
            int hardCeilingCap = NoHardCeiling,
            params RuleAxisContribution[] contributions)
        {
            double weight = weightOverride ?? (suspicious ? 12.0 : 0.0);
            RuleRiskTrack track = !suspicious
                ? RuleRiskTrack.None
                : hardCeilingCap < NoHardCeiling
                    ? RuleRiskTrack.PersistOnly
                    : RuleRiskTrack.SplitPersistBurst;
            Add(id, AstaRuleLayer.Generic, expectedEvent, suspicious, weight, track, hardCeilingCap, attackIds, contributions);
        }

        void AddGenericMany(
            string[] ids,
            string expectedEvent,
            bool suspicious,
            string[] attackIds,
            double? weightOverride = null,
            int hardCeilingCap = NoHardCeiling,
            params RuleAxisContribution[] contributions)
        {
            for (int i = 0; i < ids.Length; i++)
            {
                AddGeneric(ids[i], expectedEvent, suspicious, attackIds, weightOverride, hardCeilingCap, contributions);
            }
        }

        void AddHook(
            string id,
            string expectedEvent,
            bool suspicious,
            string[] attackIds,
            double? weightOverride = null,
            int hardCeilingCap = NoHardCeiling,
            params RuleAxisContribution[] contributions)
        {
            double weight = weightOverride ?? (suspicious ? 20.0 : 0.0);
            RuleRiskTrack track = suspicious ? RuleRiskTrack.PersistOnly : RuleRiskTrack.None;
            Add(id, AstaRuleLayer.ApiHook, expectedEvent, suspicious, weight, track, hardCeilingCap, attackIds, contributions);
        }

        void AddHookMany(
            string[] ids,
            string expectedEvent,
            bool suspicious,
            string[] attackIds,
            double? weightOverride = null,
            int hardCeilingCap = NoHardCeiling,
            params RuleAxisContribution[] contributions)
        {
            for (int i = 0; i < ids.Length; i++)
            {
                AddHook(ids[i], expectedEvent, suspicious, attackIds, weightOverride, hardCeilingCap, contributions);
            }
        }

        void AddSpecific(
            string id,
            string expectedEvent,
            double baseWeight,
            int hardCeilingCap,
            string[] attackIds,
            params RuleAxisContribution[] contributions)
        {
            bool suspicious = baseWeight > 0.0;
            Add(id, AstaRuleLayer.Specific, expectedEvent, suspicious, baseWeight,
                suspicious ? RuleRiskTrack.PersistOnly : RuleRiskTrack.None, hardCeilingCap, attackIds, contributions);
        }

        static RuleAxisContribution Primary(BehaviorAxis axis, string featureId, int points, bool strong, string rationale) =>
            new(axis, featureId, points, IsPrimary: true, IsStrong: strong, rationale);

        static RuleAxisContribution Secondary(BehaviorAxis axis, string featureId, int points, bool strong, string rationale) =>
            new(axis, featureId, points, IsPrimary: false, IsStrong: strong, rationale);

        // Shared reusable contribution templates
        RuleAxisContribution[] browserHelper =
        [
            Primary(BehaviorAxis.Browser, "browser.helper_reg", 35, false, "Browser helper object registration"),
        ];
        RuleAxisContribution[] routineAutostart =
        [
            Primary(BehaviorAxis.Backdoor, "backdoor.routine_autostart", 15, false, "Startup entry or Startup folder item (dual-use)"),
        ];
        RuleAxisContribution[] uacOrEnvHijack =
        [
            Primary(BehaviorAxis.Backdoor, "backdoor.uac_or_handler_hijack", 40, true, "Settings handler or system environment variable write"),
            Secondary(BehaviorAxis.Loader, "loader.uac_or_env_hijack", 25, true, "Settings handler or system environment variable write"),
        ];
        RuleAxisContribution[] authIntercept =
        [
            Primary(BehaviorAxis.Stealer, "stealer.auth_intercept", 45, true, "LSA, SSP, or Credential Provider registration write"),
        ];
        RuleAxisContribution[] dllLoadHijack =
        [
            Primary(BehaviorAxis.Loader, "loader.dll_load_hijack", 45, true, "Windows library registration or loading configuration write"),
        ];
        RuleAxisContribution[] securityImpairment =
        [
            Secondary(BehaviorAxis.Backdoor, "backdoor.defense_impairment", 30, true, "Security integrity, blocklist, or logging disable preview"),
            Secondary(BehaviorAxis.Loader, "loader.defense_impairment", 25, true, "Security impairment corroborating loader"),
        ];
        RuleAxisContribution[] logImpairment =
        [
            Secondary(BehaviorAxis.Backdoor, "backdoor.defense_impairment", 30, true, "Sysmon or ETW log or channel impairment"),
            Secondary(BehaviorAxis.Ransomware, "ransomware.log_impairment", 20, true, "Monitoring impairment corroborating destructive activity"),
            Secondary(BehaviorAxis.Loader, "loader.defense_impairment", 25, true, "Monitoring impairment corroborating loader"),
        ];
        RuleAxisContribution[] hostsTamper =
        [
            Secondary(BehaviorAxis.Backdoor, "backdoor.hosts_tamper", 15, false, "Hosts file modification corroboration"),
        ];
        RuleAxisContribution[] credPolicyWeak =
        [
            Primary(BehaviorAxis.Stealer, "stealer.cred_policy_weak", 20, false, "Credential caching, isolation, or delegation policy write"),
        ];
        // A command line describes an intent. The operation may still fail.
        RuleAxisContribution[] recoveryInhibit =
        [
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 15, false, "Command targeting a recovery or backup setting"),
        ];

        // ====================================================================
        // 1. Sandvisor.Community.json (Behmon.A.*, 89 rules) — Generic Layer
        // ====================================================================
        AddGeneric("Behmon.A.settingshandler.delegate", "registry.set", true, s_emptyAttackIds, 12.0, NoHardCeiling, uacOrEnvHijack);
        AddGeneric("Behmon.A.accounthive.write", "file.write", true, ["T1003.002"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.sam_hive_write", 45, true, "Write requested on SAM account database path"));
        AddGeneric("Behmon.A.moduleinjection.launch", "process.start", true, ["T1218.013"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Loader, "loader.module_injection", 45, true, "MavInject launched with module injection arguments"));
        AddGeneric("Behmon.A.archivechild.temp", "file.write", true, s_emptyAttackIds, 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Loader, "loader.archive_temp_drop", 45, true, "Script host referenced an archive path and child shell wrote script in Temp"),
            Secondary(BehaviorAxis.Stealer, "stealer.archive_staging", 20, false, "Archive staging corroborating credential collection"));

        AddGenericMany(["Behmon.A.attachments.policy", "Behmon.A.attachments.redirected"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Browser, "browser.attachment_policy", 20, false, "Attachment handling policy write"));

        AddGeneric("Behmon.A.browserhelper.create", "registry.createKey", false, s_emptyAttackIds, null, NoHardCeiling, browserHelper);
        AddGenericMany(["Behmon.A.browserhelper.subkey", "Behmon.A.browserhelper.root"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, browserHelper);

        AddGenericMany(["Behmon.A.commandurl.mention", "Behmon.A.reversedurl.mention"], "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Secondary(BehaviorAxis.Loader, "loader.url_obfuscation", 15, false, "URL or reversed URL fragment in command"));

        AddGenericMany(["Behmon.A.identity.query", "Behmon.A.systeminfo.shell", "Behmon.A.sessions.query",
                "Behmon.A.management.system", "Behmon.A.management.software"], "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Utility, "utility.system_query", 20, false, "System or user inventory query"));

        AddGenericMany(["Behmon.A.networkdiscovery.utility", "Behmon.A.networkdiscovery.wireless",
                "Behmon.A.networkdiscovery.shares", "Behmon.A.ipconfig.shell",
                "Behmon.A.domaindiagnostics.launch"], "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Utility, "utility.network_query", 20, false, "Network discovery or diagnostics query"));

        AddGenericMany(["Behmon.A.processlist.shell", "Behmon.A.processlist.utility"], "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Utility, "utility.process_query", 20, false, "Process enumeration query"));

        AddGeneric("Behmon.A.discovery.inventory", "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Utility, "utility.inventory_graph", 30, false, "Shell launched both whoami.exe and tasklist.exe within 30s"));

        AddGeneric("Behmon.A.credentialstore.read", "file.read", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.credential_read", 15, false, "Credential store path read request"));
        AddGeneric("Behmon.A.credentialstore.write", "file.write", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.credential_write", 30, false, "Write request in a credential storage directory"));
        AddGenericMany(["Behmon.A.vault.list", "Behmon.A.devicecredentials.mention"], "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.vault_list", 15, false, "Credential vault or device credential listing utility"));
        AddGeneric("Behmon.A.directorydatabase.launch", "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.directory_db", 25, false, "Directory database utility invocation"));
        AddGeneric("Behmon.A.credentialcache.preview", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, credPolicyWeak);

        AddGenericMany(["Behmon.A.backup.disk", "Behmon.A.backup.network", "Behmon.A.backup.optical",
                "Behmon.A.backup.launcher", "Behmon.A.backup.restore-ui", "Behmon.A.backup.backup-ui",
                "Behmon.A.backup.system-ui", "Behmon.A.backup.disk-policy", "Behmon.A.backup.network-policy",
                "Behmon.A.backup.optical-policy", "Behmon.A.backup.run-now", "Behmon.A.recovery.setup"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Utility, "utility.backup_recovery", 25, false, "Windows backup or recovery settings"));

        AddGenericMany(["Behmon.A.archivelibrary.launch", "Behmon.A.archivescript.launch"], "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Loader, "loader.archive_exec", 20, false, "Library or script host invoked with archive path"),
            Secondary(BehaviorAxis.Stealer, "stealer.archive_staging", 20, false, "Archive handling corroborating credential collection"));

        AddGeneric("Behmon.A.staging.url", "file.write", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Loader, "loader.url_temp_exe", 25, false, "Interpreter with URL wrote a program or script in Temp within 60s"),
            Primary(BehaviorAxis.Updater, "updater.staged_exe", 20, false, "URL and Temp write consistent with an updater"),
            Primary(BehaviorAxis.Installer, "installer.staged_exe", 15, false, "URL and Temp write consistent with an installer"));

        AddGeneric("Behmon.A.fileencryption.utility", "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.encryption_utility", 25, false, "File encryption utility invocation"));
        AddGeneric("Behmon.A.systemrestore.preview", "registry.set", false, ["T1490"], null, NoHardCeiling, recoveryInhibit);
        AddGeneric("Behmon.A.safemoderemoval.key", "registry.deleteKey", false, ["T1490"], null, NoHardCeiling, recoveryInhibit);

        AddGenericMany(["Behmon.A.imagedebugger.write", "Behmon.A.exitmonitor.write"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.ifeo_debugger", 25, false, "IFEO debugger or silent process exit monitor write"));

        AddGenericMany(["Behmon.A.remotedesktop.session", "Behmon.A.remotedesktop.connections", "Behmon.A.remotedesktop.assistance"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.remote_access_config", 25, false, "Remote Desktop configuration write"));

        AddGeneric("Behmon.A.compiler.launch", "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.compiler", 40, false, "Managed code compiler invocation"));
        AddGeneric("Behmon.A.deployment.launch", "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.deployment", 35, false, "Application deployment helper invocation"));
        AddGeneric("Behmon.A.httpclient.launch", "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Updater, "updater.http_fetch", 15, false, "Command-line HTTP client invocation"));
        AddGenericMany(["Behmon.A.webadmin.launch", "Behmon.A.databasetool.launch"], "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.web_db_admin", 20, false, "Web server or database administration tool"));
        AddGenericMany(["Behmon.A.webroot.write", "Behmon.A.webapplication.write"], "file.write", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.web_files", 20, false, "Web server or web application file write"));
        AddGenericMany(["Behmon.A.interpreter.launch", "Behmon.A.console.command"], "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.shell_tooling", 15, false, "Management console or script interpreter invocation"));
        AddGeneric("Behmon.A.environment.launch", "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.path_env", 15, false, "Environment variable utility invocation"));
        AddGenericMany(["Behmon.A.filecopy.launch", "Behmon.A.compatibility.launch", "Behmon.A.consolemode.command",
                "Behmon.A.directoryquery.launch", "Behmon.A.directoryexport.launch", "Behmon.A.userlookup.launch"],
            "process.start", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Utility, "utility.file_console", 15, false, "Standard system or directory utility invocation"));

        AddGeneric("Behmon.A.softwarepolicy.create", "registry.createKey", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.A.softwarepolicy.subkey", "Behmon.A.softwarepolicy.root",
                "Behmon.A.securitycenter.shell", "Behmon.A.securitycenter.redirected",
                "Behmon.A.consent.admin", "Behmon.A.consent.admin-redirected",
                "Behmon.A.consent.user", "Behmon.A.consent.user-redirected",
                "Behmon.A.consent.desktop", "Behmon.A.consent.desktop-redirected",
                "Behmon.A.safemode.write", "Behmon.A.elevation.preview", "Behmon.A.scriptlogging.preview"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.A.safemode.create", "registry.createKey", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.A.accounts.command", "Behmon.A.shellhistory.mention", "Behmon.A.certificates.arguments",
                "Behmon.A.wmihost.launch", "Behmon.A.remoteclient.launch"],
            "process.start", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        // ====================================================================
        // 2. Sandvisor.System.json (Behmon.B.*, 123 rules) — Generic Layer
        // ====================================================================
        AddGenericMany(["Behmon.B.autostart.run", "Behmon.B.autostart.extended", "Behmon.B.autostart.runonce-step",
                "Behmon.B.autostart.active-setup"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.startup_reg", 20, false, "Standard logon startup registration"),
            routineAutostart[0]);
        AddGenericMany(["Behmon.B.autostart.command", "Behmon.B.autostart.terminal", "Behmon.B.autostart.scripts"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, routineAutostart);
        AddGeneric("Behmon.B.autostart.remove", "registry.delete", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.autostart.policy", "Behmon.B.autostart.legacy"], "registry.set", true, ["T1547.001"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.suspicious_autostart", 40, true, "Policy or legacy logon autostart write"));

        AddGenericMany(["Behmon.B.autostart.folder-create", "Behmon.B.autostart.shared-create"], "file.create", false, s_emptyAttackIds, null, NoHardCeiling, routineAutostart);
        AddGenericMany(["Behmon.B.autostart.folder-write", "Behmon.B.autostart.shared-write"], "file.write", false, s_emptyAttackIds, null, NoHardCeiling, routineAutostart);
        AddGenericMany(["Behmon.B.autostart.folder-rename", "Behmon.B.autostart.shared-rename"], "file.rename", false, s_emptyAttackIds, null, NoHardCeiling, routineAutostart);

        AddGeneric("Behmon.B.startupscript.staged", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.staged_startup", 25, false, "Temp script write followed by logon entry"),
            Primary(BehaviorAxis.Loader, "loader.staged_startup_script", 25, false, "Same process wrote Temp script and set logon entry"));
        AddGeneric("Behmon.B.startupscript.renamed", "file.rename", true, ["T1547.001"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.suspicious_autostart", 40, true, "Rename to a script in a Startup folder"),
            Primary(BehaviorAxis.Loader, "loader.staged_startup_script", 40, true, "Script entered Startup by rename"));

        AddGenericMany(["Behmon.B.jokeware.taskmgr-restrict", "Behmon.B.jokeware.regedit-restrict",
                "Behmon.B.jokeware.shell-restrict", "Behmon.B.jokeware.desktop-restrict",
                "Behmon.B.jokeware.pages-restrict", "Behmon.B.restrictions.paired"],
            "registry.set", true, s_emptyAttackIds, 10.0, NoHardCeiling,
            Secondary(BehaviorAxis.Ransomware, "ransomware.operator_lockout", 25, true, "Restrictive operator tool lockout corroborating destructive activity"));
        AddGenericMany(["Behmon.B.jokeware.wallpaper", "Behmon.B.jokeware.lockscreen"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Secondary(BehaviorAxis.Ransomware, "ransomware.desktop_defacement", 15, false, "Desktop wallpaper or lockscreen write corroborating ransomware"));
        AddGenericMany(["Behmon.B.jokeware.taskmgr", "Behmon.B.jokeware.regedit", "Behmon.B.jokeware.shell",
                "Behmon.B.jokeware.desktop", "Behmon.B.jokeware.drives", "Behmon.B.jokeware.pages",
                "Behmon.B.jokeware.hide"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.logon.shell-policy", "registry.set", true, ["T1547"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.logon_hijack", 45, true, "User session shell policy write"));
        AddGenericMany(["Behmon.B.logon.extensions", "Behmon.B.logon.notify"], "registry.set", true, ["T1547.004"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.logon_hijack", 45, true, "Winlogon extension or notification package write"));
        AddGeneric("Behmon.B.logon.terminal", "registry.set", true, ["T1547"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.logon_hijack", 45, true, "Terminal Server InitialProgram write"));
        AddGenericMany(["Behmon.B.logon.shell", "Behmon.B.logon.screensaver", "Behmon.B.logon.accessibility"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.boot.session", "Behmon.B.boot.subsystem", "Behmon.B.boot.verification", "Behmon.B.boot.safe-shell"],
            "registry.set", true, ["T1547"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.boot_hijack", 45, true, "Boot, Session Manager, or SafeBoot startup configuration hijack"));
        AddGenericMany(["Behmon.B.boot.safe-option", "Behmon.B.boot.bcd", "Behmon.B.boot.pagefile"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.authentication.packages", "registry.set", true, ["T1547"], 14.0, NoHardCeiling, authIntercept);
        AddGeneric("Behmon.B.authentication.providers", "registry.set", true, ["T1547.005"], 14.0, NoHardCeiling, authIntercept);
        AddGeneric("Behmon.B.authentication.extensions", "registry.set", true, s_emptyAttackIds, 14.0, NoHardCeiling, authIntercept);
        AddGeneric("Behmon.B.authentication.registration", "registry.createKey", true, ["T1556"], 14.0, NoHardCeiling, authIntercept);
        AddGenericMany(["Behmon.B.authentication.setting", "Behmon.B.authentication.order"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.services.image", "Behmon.B.services.start"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.service_reg", 25, false, "Service image or startup registration"),
            Primary(BehaviorAxis.Updater, "updater.service_refresh", 15, false, "Service binary or start update"));
        AddGenericMany(["Behmon.B.services.groups", "Behmon.B.services.monitors", "Behmon.B.services.processors"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.service_reg", 25, false, "Service group or print driver registration"));

        AddGeneric("Behmon.B.execution.association", "registry.set", true, ["T1546.001"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.uac_or_handler_hijack", 40, true, "Executable file association hijack"));
        AddGeneric("Behmon.B.execution.appinit", "registry.set", true, ["T1546.010"], 14.0, NoHardCeiling, dllLoadHijack);
        AddGeneric("Behmon.B.execution.libraries", "registry.set", true, ["T1574"], 14.0, NoHardCeiling, dllLoadHijack);
        AddGeneric("Behmon.B.execution.verifier", "registry.set", true, ["T1546.012"], 14.0, NoHardCeiling, dllLoadHijack);
        AddGeneric("Behmon.B.execution.bits", "registry.set", true, ["T1574"], 12.0, NoHardCeiling, dllLoadHijack);
        AddGeneric("Behmon.B.execution.cert-library", "registry.set", true, s_emptyAttackIds, 12.0, NoHardCeiling, dllLoadHijack);
        AddGeneric("Behmon.B.execution.protocol", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Browser, "browser.protocol_handler", 25, false, "Web protocol handler registration"));
        AddGeneric("Behmon.B.execution.server", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.com_server", 20, false, "In-process or local COM server registration"));
        AddGenericMany(["Behmon.B.execution.mitigation", "Behmon.B.execution.debugger", "Behmon.B.execution.drivers"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.security.integrity-off", "Behmon.B.security.blocklist-off", "Behmon.B.security.logging-off"],
            "registry.set", true, ["T1685"], 14.0, NoHardCeiling, securityImpairment);
        AddGenericMany(["Behmon.B.security.integrity", "Behmon.B.security.blocklist", "Behmon.B.security.logging",
                "Behmon.B.security.notifications"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.shell.hooks", "Behmon.B.shell.approval", "Behmon.B.shell.overlay", "Behmon.B.shell.handlers"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.shell_integration", 25, false, "Shell extension or context menu handler registration"));
        AddGenericMany(["Behmon.B.shell.startup-folder", "Behmon.B.shell.folders", "Behmon.B.shell.autoplay", "Behmon.B.shell.visibility"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.browser.proxy", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Browser, "browser.proxy_config", 30, false, "Internet proxy setting write"));

        AddGeneric("Behmon.B.hosts.create", "file.create", false, s_emptyAttackIds, null, NoHardCeiling, hostsTamper);
        AddGeneric("Behmon.B.hosts.write", "file.write", false, s_emptyAttackIds, null, NoHardCeiling, hostsTamper);
        AddGeneric("Behmon.B.hosts.rename", "file.rename", false, s_emptyAttackIds, null, NoHardCeiling, hostsTamper);
        AddGeneric("Behmon.B.hosts.delete", "file.delete", false, s_emptyAttackIds, null, NoHardCeiling, hostsTamper);

        AddGeneric("Behmon.B.sandbox.launch", "process.start", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.scripts.local", "Behmon.B.scripts.policy", "Behmon.B.scripts.path"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.script_policy", 20, false, "Script execution policy or shell path write"));

        AddGenericMany(["Behmon.B.audit.command", "Behmon.B.audit.modules", "Behmon.B.audit.transcript", "Behmon.B.audit.security"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.diagnostic.reporting", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.B.diagnostic.folder", "Behmon.B.diagnostic.dedicated"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.crash_dump", 25, false, "Local crash dump directory configuration"));

        AddGeneric("Behmon.B.updates.source", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Updater, "updater.policy_source", 35, false, "Managed update source configuration"));
        AddGeneric("Behmon.B.updates.automatic", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Updater, "updater.policy_automatic", 30, false, "Automatic update control write"));
        AddGeneric("Behmon.B.updates.reboot", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Updater, "updater.policy_reboot", 25, false, "Update restart policy write"));

        AddGenericMany(["Behmon.B.remote.authentication", "Behmon.B.remote.port", "Behmon.B.remote.token", "Behmon.B.remote.restriction"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.remote_access_config", 25, false, "Remote session configuration write"));
        AddGeneric("Behmon.B.remote.delegation", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, credPolicyWeak);
        AddGeneric("Behmon.B.remote.history", "registry.delete", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.accounts.cache", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, credPolicyWeak);
        AddGenericMany(["Behmon.B.accounts.list", "Behmon.B.accounts.notice", "Behmon.B.accounts.elevation"],
            "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.environment.search", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.path_env", 15, false, "System program search path write"),
            Primary(BehaviorAxis.Developer, "developer.path_env", 15, false, "System program search path write"));
        AddGeneric("Behmon.B.environment.profiler", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.profiler", 30, false, "Runtime profiler setting write"));
        AddGeneric("Behmon.B.environment.system", "registry.set", true, s_emptyAttackIds, 12.0, NoHardCeiling, uacOrEnvHijack);

        AddGeneric("Behmon.B.isolation.credentials", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, credPolicyWeak);
        AddGenericMany(["Behmon.B.isolation.platform", "Behmon.B.isolation.scenario"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.firewall.profile", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Secondary(BehaviorAxis.Backdoor, "backdoor.firewall_exposure", 20, false, "Firewall profile change corroborating backdoor"));
        AddGeneric("Behmon.B.firewall.rule", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.firewall_reg", 15, false, "Application firewall rule registration"),
            Secondary(BehaviorAxis.Backdoor, "backdoor.firewall_exposure", 20, false, "Firewall rule corroborating backdoor"));
        AddGeneric("Behmon.B.firewall.forward", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.port_forward", 25, false, "Port forwarding configuration"),
            Secondary(BehaviorAxis.Backdoor, "backdoor.firewall_exposure", 20, false, "Port forwarding corroborating backdoor"));

        AddGeneric("Behmon.B.trust.root", "registry.set", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.root_cert", 15, false, "Root trust store provisioning"),
            Primary(BehaviorAxis.Updater, "updater.cert_refresh", 15, false, "Root trust store update"));

        // ====================================================================
        // 3. Sandvisor.Monitoring.json (47 rules) — Generic Layer
        // ====================================================================
        AddGenericMany(["Behmon.C.sysmonlog.remove", "Behmon.C.etwlog.remove"], "file.delete", true, ["T1685.005"], 14.0, NoHardCeiling, logImpairment);
        AddGenericMany(["Behmon.C.sysmonsettings.key-removed", "Behmon.C.etwsettings.key-removed"], "registry.deleteKey", true, ["T1685.001"], 14.0, NoHardCeiling, logImpairment);
        AddGenericMany(["Behmon.C.sysmonsettings.disable", "Behmon.C.etwsettings.disable"], "registry.set", true, ["T1685.001"], 14.0, NoHardCeiling, logImpairment);

        AddGenericMany(["Behmon.C.sysmoncheck.reference", "Behmon.C.etwcheck.reference"], "process.start", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.C.sysmoncheck.read", "Behmon.C.etwcheck.read"], "file.read", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.C.sysmonsettings.write", "Behmon.C.sysmonchange.sequence",
                "Behmon.C.etwsettings.write", "Behmon.C.etwchange.sequence"], "registry.set", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.C.sysmonsettings.setting-removed", "Behmon.C.etwsettings.setting-removed"],
            "registry.delete", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.C.taskfiles.create", "file.create", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.task_file_change", 20, false, "Scheduled task file creation request"));
        AddGeneric("Behmon.C.taskfiles.write", "file.write", false, s_emptyAttackIds, null, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.task_file_change", 20, false, "Scheduled task file write request"));
        AddGeneric("Behmon.C.taskfiles.delete", "file.delete", false, s_emptyAttackIds, null, NoHardCeiling, s_noContributions);

        // Hardened: ransomware.rename_burst carries IsStrong = true!
        AddGeneric("Behmon.C.renameburst.documents", "file.rename", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddGeneric("Behmon.C.renameburst.distinct", "file.rename", false, s_emptyAttackIds, 0.0, NoHardCeiling);

        // Hardened Ransomware rules in Monitoring.json
        AddGeneric("Sandvisor.Ransomware.rename.slow_userdocs", "file.rename", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddGeneric("Sandvisor.Ransomware.rename.temp_ext_evasion", "file.rename", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddGeneric("Sandvisor.Ransomware.overwrite.slow_userdocs", "file.write", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddGeneric("Sandvisor.Ransomware.delete.userdocs_burst", "file.delete", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        // This band counts writes by extension across all directories, including installs.
        // Specific document and recovery rules independently assess destructive effects.
        AddGenericMany(["Sandvisor.Ransomware.rate.write_burst", "Sandvisor.Ransomware.rate.write_slow"],
            "file.write", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGenericMany(["Sandvisor.Ransomware.rate.suffix_fast", "Sandvisor.Ransomware.rate.suffix_slow"], "file.rename", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddGeneric("Sandvisor.Ransomware.recovery.shadow_delete", "process.start", true, ["T1490"], 14.0, NoHardCeiling, recoveryInhibit);
        AddGeneric("Sandvisor.Ransomware.recovery.bcdedit_disable", "process.start", true, ["T1490"], 14.0, NoHardCeiling, recoveryInhibit);
        AddGeneric("Sandvisor.Ransomware.recovery.wbadmin_usn_wipe", "process.start", true, ["T1490"], 14.0, NoHardCeiling, recoveryInhibit);
        AddGeneric("Sandvisor.Ransomware.ransom_note.burst", "file.create", true, ["T1486"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.ransom_note", 45, true, "Ransom note files created across three user directories"));

        // Real-telemetry Miner rules in Monitoring.json
        AddGeneric("Sandvisor.Miner.network.stratum_port", "network.observe", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddGeneric("Sandvisor.Miner.process.cli_flags", "process.start", true, ["T1496.001"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Miner, "miner.cli_flags", 50, true, "Process launched with explicit cryptocurrency miner flags"));
        AddGeneric("Sandvisor.Miner.module.gpu_compute", "module.load", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddGeneric("Sandvisor.Miner.cpu.sustained_high", "process.cpu", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddGeneric("Sandvisor.Miner.cpu.extreme_sustained", "process.cpu", false, s_emptyAttackIds, 0.0, NoHardCeiling);

        // Real-telemetry Worm rules in Monitoring.json
        AddGeneric("Sandvisor.Worm.network.lan_scan_burst", "network.observe", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddGeneric("Sandvisor.Worm.file.smb_admin_share", "file.create", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddGeneric("Sandvisor.Worm.file.smb_admin_write", "file.write", true, ["T1021.002", "T1570"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Worm, "worm.smb_admin_share", 50, true, "Executable or script written to remote SMB administrative share"));
        AddGeneric("Sandvisor.Worm.file.cross_drive_exe_copy", "file.create", false, ["T1091"], 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Worm, "worm.cross_drive_copy", 30, false, "Executables copied to non-system, non-Plan9 secondary volumes"));
        AddGeneric("Sandvisor.Worm.process.remote_exec_cmd", "process.start", true, ["T1021.002", "T1047"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Worm, "worm.remote_exec", 45, true, "Remote SMB share mount or WMI/SC lateral execution command"));

        // Real-telemetry Office rules in Monitoring.json (Benign axis: Office)
        AddGeneric("Sandvisor.Office.process.suite_launch", "process.start", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Office, "office.suite_launch", 35, false, "Standard Office productivity application started"));
        AddGeneric("Sandvisor.Office.file.lock_create", "file.create", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Office, "office.lock_file", 35, false, "Standard Office owner lock file created (~$*.docx/~$*.xlsx)"));
        AddGeneric("Sandvisor.Office.file.document_save", "file.write", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Office, "office.document_save", 30, false, "Office application saved a standard document"));
        AddGeneric("Sandvisor.Office.file.temp_save_rename", "file.rename", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Office, "office.atomic_save", 30, false, "Office atomic temporary-to-document save rename"));

        // Sandvisor.Workflows.json — Generic layer
        AddGeneric("Behmon.E.document.logon-entry", "registry.set", true, ["T1059", "T1547.001"], 10.0, NoHardCeiling,
            Secondary(BehaviorAxis.Backdoor, "backdoor.document_child_logon", 25, false,
                "A document reader's child interpreter set a logon entry"));
        AddGeneric("Behmon.E.messaging.startup-script", "file.write", true, ["T1059", "T1547.001"], 10.0, NoHardCeiling,
            Secondary(BehaviorAxis.Backdoor, "backdoor.messaging_child_startup", 25, false,
                "A messaging application's child interpreter wrote a startup script"));
        AddGeneric("Behmon.E.document.temp-write", "file.write", true, ["T1059"], 10.0, NoHardCeiling,
            Secondary(BehaviorAxis.Loader, "loader.document_child_write", 25, false,
                "A document reader's child interpreter wrote a program or script in Temp"));
        AddGeneric("Behmon.E.browser.script-startup", "registry.set", true, ["T1059", "T1547.001"], 12.0, NoHardCeiling,
            Secondary(BehaviorAxis.Backdoor, "backdoor.browser_child_startup", 25, false,
                "A browser's child interpreter read a script in Downloads and set a startup entry"));
        AddGeneric("Behmon.E.messaging.ssh-key", "file.read", true, ["T1059", "T1552.004"], 10.0, NoHardCeiling,
            Secondary(BehaviorAxis.Stealer, "stealer.messaging_child_ssh", 25, false,
                "A mail or chat app's child interpreter read a standard SSH private key path"));
        AddGeneric("Behmon.E.business.temp-archive", "file.write", false, ["T1560.001"], 0.0, NoHardCeiling,
            Secondary(BehaviorAxis.Utility, "utility.business_archive", 15, false,
                "A business app's child archiver read a data file and wrote an archive in Temp"));
        AddGenericMany(["Behmon.E.admin.wifi-export", "Behmon.E.admin.rdp-export"],
            "file.write", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Secondary(BehaviorAxis.Utility, "utility.settings_export", 15, false,
                "An administrative tool wrote a file after a settings export request"));

        // ====================================================================
        // 4. Sandvisor.Hooks.json (82 rules) — ApiHook Layer
        // ====================================================================
        RuleAxisContribution injectionSignal = Primary(BehaviorAxis.Loader, "loader.module_injection", 15, false, "Guest reported cross-process activity");
        AddHook("Hook.RemotePeInjection", "api.signal", true, ["T1055.002"], 12.0, NoHardCeiling, injectionSignal);
        AddHook("Hook.ProcessHollowing", "api.signal", true, ["T1055.012"], 12.0, NoHardCeiling, injectionSignal);
        AddHook("Hook.WaitingThreadHijacking", "api.signal", true, ["T1055.003"], 12.0, NoHardCeiling, injectionSignal);
        AddHook("Hook.EarlyCascadeInjection", "api.signal", true, ["T1055"], 12.0, NoHardCeiling, injectionSignal);
        AddHook("Hook.PoolPartyInjection", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.ProcessGhosting", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.ProcessHerpaderping", "api.signal", true, ["T1055"], 12.0, NoHardCeiling, injectionSignal);

        RuleAxisContribution[] hookIntegrity =
        [
            Secondary(BehaviorAxis.Loader, "loader.defense_impairment", 15, false, "Guest reported a monitor integrity concern"),
            Secondary(BehaviorAxis.Backdoor, "backdoor.defense_impairment", 15, false, "Guest reported a monitor integrity concern"),
        ];
        AddHook("Hook.EtwEventWritePatched", "api.signal", true, ["T1685"], 12.0, NoHardCeiling, hookIntegrity);
        AddHook("Hook.DotNetEtwTampered", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.AmsiTampered", "api.signal", true, ["T1685"], 12.0, NoHardCeiling, hookIntegrity);
        AddHook("Hook.EtwSessionTamper", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.UnhookProtectText", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.HookTamperedOrUnhooked", "api.signal", true, ["T1562.001"], 12.0, NoHardCeiling, hookIntegrity);
        AddHook("Hook.HookRingTampered", "api.signal", true, ["T1562.001"], 12.0, NoHardCeiling, hookIntegrity);
        AddHook("Hook.InstrumentationCallbackTampered", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);

        AddHook("Hook.AntiDebugHideThread", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.VssShadowCopyDelete", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.RansomwareRestartManager", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddHook("Hook.ChromiumAbeAttempt", "api.signal", true, ["T1555.003"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.credential_read", 15, false, "Request for the browser’s app-bound encryption service"));
        AddHook("Hook.CredentialDump", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.ScreenCapture", "api.signal", false, ["T1113"], 0.0, NoHardCeiling,
            Secondary(BehaviorAxis.Stealer, "stealer.screen_capture", 15, false, "Screen capture via BitBlt"));
        // Input hooks are also used for accessibility and global shortcuts. The
        // signal alone does not establish that keyboard content was collected.
        AddHook("Hook.KeyloggerOrHook", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddHook("Hook.CallStackSpoofedSyscall", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        // Acquiring a handle with terminate rights and actually requesting termination
        // are different observations. Preserve the former, without claiming impairment.
        AddHook("Hook.AgentOpenProcessTamperAttempt", "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.AgentTerminateProcessAttempt", "api.signal", true, ["T1562.001"], 12.0, NoHardCeiling, hookIntegrity);

        AddHookMany(["Hook.AgentPipeOrPathProbed", "Hook.AntiRdpProbe", "Hook.AntiVmRootDevice",
                "Hook.AntiVmFirmware", "Hook.AntiDebugQuery", "Hook.EvasiveLongSleep",
                "Hook.AntiVmAdapterProbe", "Hook.ComWmiLateralOrExec", "Hook.ComTaskScheduler",
                "Hook.RogueRootCertInstall", "Hook.GoTlsCaptured", "Hook.KnownDllsNtdllOpen",
                "Hook.ApiHookCircuitBreakerTripped", "Hook.RwToRxUnpack", "Hook.DotNetInMemoryAssembly",
                "Hook.DirectSyscallDetected", "Hook.IndirectSyscallBypass", "Hook.Wow64HeavensGateStub"],
            "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddHookMany(["Hook.FileDelete", "Hook.FileOpen", "Hook.FileCopy", "Hook.FileMove",
                "Hook.RegistryWrite", "Hook.RegistryDelete", "Hook.ProcessCreate", "Hook.ProcessAccess",
                "Hook.MemoryRead", "Hook.MemoryWrite", "Hook.MemoryProtection", "Hook.RemoteThread",
                "Hook.CryptoEncrypt", "Hook.CryptoDecrypt", "Hook.SecretRead", "Hook.NetworkConnect",
                "Hook.NameQuery", "Hook.ScriptRun", "Hook.ServiceChange", "Hook.ServiceStart",
                "Hook.ClipboardRead", "Hook.ComActivation", "Hook.TaskQuery", "Hook.PipeCreate",
                "Hook.ModuleLoad", "Hook.DataDownload", "Hook.FileMetadata", "Hook.TraceControl"],
            "api.call", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        // New real-telemetry ApiHook rules
        AddHook("Hook.Miner.GpuDllLoad", "api.call", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.Miner.StratumJsonRpc", "api.call", true, ["T1496.001"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Miner, "miner.stratum_rpc", 15, false, "A socket send matched a Stratum message signature"));
        AddHook("Hook.Worm.SmbShareConnect", "api.call", true, ["T1021.002"], 22.0, NoHardCeiling,
            Primary(BehaviorAxis.Worm, "worm.smb_admin_share", 50, true, "WNetAddConnection2W targeting SMB ADMIN$/C$/IPC$ share"));
        AddHook("Hook.Worm.LanConnectBurst", "api.call", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.Ransomware.UsnJournalDelete", "api.call", true, ["T1490"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 15, false, "NTFS USN journal deletion requested via NtFsControlFile"));
        AddHook("Hook.Ransomware.CryptoEncryptBurst", "api.call", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.Ransomware.RestartManagerShutdown", "api.call", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            s_noContributions);
        AddHook("Hook.Stealer.LsassMemoryAccess", "api.call", true, ["T1003.001"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.lsass_dump", 15, false, "A memory read or dump call targeting LSASS reported success"));
        AddHook("Hook.Stealer.DpapiDecryptBurst", "api.call", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        // JIT runtimes also call these APIs from memory outside an image.
        AddHook("Hook.Evasion.UnbackedSensitiveCall", "api.call", false, s_emptyAttackIds, 0.0, NoHardCeiling);
        AddHook("Hook.Loader.ClrHostInitialize", "api.call", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Secondary(BehaviorAxis.Loader, "loader.clr_host", 20, false, "Unmanaged process initialized in-process .NET CLR host"));

        // ====================================================================
        // 5. Sandvisor.Specific.json (49 rules) — Specific Layer
        // ====================================================================
        // 5.1 Browser & Credential Stealer Chains (8)
        AddSpecific("Specific.Stealer.BrowserCredFileAccess", "file.read", 0.0, NoHardCeiling, s_emptyAttackIds);
        AddSpecific("Specific.Stealer.ChromeCredReadThenDpapi", "api.call", 16.0, NoHardCeiling, ["T1555.003"],
            Primary(BehaviorAxis.Stealer, "stealer.browser_dpapi_chain", 20, false, "Chrome login or cookie store access followed by a decryption call"));
        AddSpecific("Specific.Stealer.ChromeCredDpapiExfil", "network.observe", 16.0, NoHardCeiling, ["T1555.003"],
            Primary(BehaviorAxis.Stealer, "stealer.browser_exfil_chain", 20, false, "Chrome store access, decryption and network activity"));
        AddSpecific("Specific.Stealer.EdgeCredReadThenDpapi", "api.call", 16.0, NoHardCeiling, ["T1555.003"],
            Primary(BehaviorAxis.Stealer, "stealer.browser_dpapi_chain", 20, false, "Edge login or cookie store access followed by a decryption call"));
        AddSpecific("Specific.Stealer.FirefoxProfileThenNss", "api.call", 16.0, NoHardCeiling, ["T1555.003"],
            Primary(BehaviorAxis.Stealer, "stealer.browser_dpapi_chain", 20, false, "Firefox profile access and a decryption call"));
        AddSpecific("Specific.Stealer.DpapiArchiveExfil", "network.observe", 0.0, NoHardCeiling, s_emptyAttackIds);
        AddSpecific("Specific.Stealer.WalletAndArchiveStaging", "file.write", 16.0, NoHardCeiling, ["T1560", "T1005"],
            Primary(BehaviorAxis.Stealer, "stealer.wallet_theft", 20, false, "Wallet file read followed by an archive write"));
        AddSpecific("Specific.Stealer.DiscordTokenAndNetwork", "api.call", 0.0, NoHardCeiling, s_emptyAttackIds);

        // 5.2 LSASS & Credential Access Chains (6)
        AddSpecific("Specific.CredentialAccess.LsassMiniDumpWrite", "file.write", 42.0, KillChainHardCeiling, ["T1003.001"],
            Primary(BehaviorAxis.Stealer, "stealer.lsass_dump_chain", 85, true, "LSASS memory access followed by a write to a dump file path"));
        AddSpecific("Specific.CredentialAccess.LsassDumpWithEvasion", "api.call", 44.0, KillChainHardCeiling, ["T1003.001", "T1562.001"],
            Primary(BehaviorAxis.Stealer, "stealer.lsass_dump_chain", 85, true, "Tracing integrity report followed by LSASS memory access"));
        AddSpecific("Specific.CredentialAccess.ComsvcsMiniDump", "process.start", 16.0, NoHardCeiling, ["T1003.001", "T1218.011"],
            Primary(BehaviorAxis.Stealer, "stealer.lsass_dump", 20, false, "A process requested a memory dump through the COM+ library"));
        AddSpecific("Specific.CredentialAccess.RegSaveSamSystem", "process.start", 16.0, NoHardCeiling, ["T1003.002"],
            Primary(BehaviorAxis.Stealer, "stealer.hive_dump", 20, false, "Registry save command targeted a sensitive hive"));
        AddSpecific("Specific.CredentialAccess.NtdsUtilIfm", "process.start", 16.0, NoHardCeiling, ["T1003.003"],
            Primary(BehaviorAxis.Stealer, "stealer.directory_db", 20, false, "Directory services installation media requested"));
        AddSpecific("Specific.CredentialAccess.SamHiveReadThenExfil", "network.observe", 16.0, NoHardCeiling, ["T1003.002", "T1041"],
            Primary(BehaviorAxis.Stealer, "stealer.hive_dump", 20, false, "Sensitive registry hive read and network activity"));

        // 5.3 Ransomware Kill Chains (7)
        AddSpecific("Specific.Ransomware.VssDeleteThenMassRename", "file.rename", 16.0, NoHardCeiling, ["T1490", "T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 20, false, "Snapshot deletion command and a document rename"));
        AddSpecific("Specific.Ransomware.VssApiThenDocEncrypt", "file.write", 16.0, NoHardCeiling, ["T1490", "T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.encryption_chain", 20, false, "Snapshot deletion call and repeated document writes"));
        AddSpecific("Specific.Ransomware.RestartManagerThenDocOverwrite", "file.write", 16.0, NoHardCeiling, ["T1489", "T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.encryption_chain", 20, false, "Restart Manager shutdown followed by repeated document writes"));
        AddSpecific("Specific.Ransomware.CryptoApiThenDocRename", "file.rename", 16.0, NoHardCeiling, ["T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.rename_burst", 20, false, "Encryption call followed by repeated document extension changes"));
        AddSpecific("Specific.Ransomware.UsnDeleteThenDocRename", "file.rename", 16.0, NoHardCeiling, ["T1490", "T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 20, false, "Journal deletion call and repeated document extension changes"));
        AddSpecific("Specific.Ransomware.DiskDiffHighEntropyBurst", "disk.file", 55.0, KillChainHardCeiling, ["T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.high_entropy_disk", 90, true, "At least ten changed documents lost their original headers and gained entropy"));
        AddSpecific("Specific.Ransomware.RecoveryWipeAndRansomNote", "file.create", 44.0, KillChainHardCeiling, ["T1490", "T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 85, true, "Recovery command followed by a file named like a decryption note"));

        // 5.4 Fileless .NET / PowerShell & Remote Injection Chains (7)
        AddSpecific("Specific.Injection.PowershellEncodedThenInject", "api.call", 16.0, NoHardCeiling, ["T1059.001", "T1055"],
            Primary(BehaviorAxis.Loader, "loader.fileless_injection", 20, false, "Encoded PowerShell launch and child process changes"));
        AddSpecific("Specific.Injection.DotNetReflectiveThenRemoteThread", "api.call", 42.0, KillChainHardCeiling, ["T1620", "T1055"],
            Primary(BehaviorAxis.Loader, "loader.fileless_injection", 80, true, "CLR hosting followed by remote write and remote thread creation"));
        AddSpecific("Specific.Injection.AmsiPatchThenScriptExec", "api.call", 38.0, SinglePointHardCeiling, ["T1562.001", "T1059"],
            Primary(BehaviorAxis.Loader, "loader.amsi_bypass_exec", 75, true, "AMSI protection tamper followed by script or CLR execution"));
        AddSpecific("Specific.Injection.DirectSyscallThenRemoteWrite", "api.call", 40.0, SinglePointHardCeiling, ["T1106", "T1055"],
            Primary(BehaviorAxis.Loader, "loader.syscall_injection", 80, true, "Direct or indirect syscall bypass followed by remote memory injection"));
        AddSpecific("Specific.Injection.HollowingChain", "api.call", 42.0, KillChainHardCeiling, ["T1055.012"],
            Primary(BehaviorAxis.Loader, "loader.process_hollowing", 85, true, "Process creation and complementary changes to one child"));
        AddSpecific("Specific.Injection.PoolPartyChain", "api.call", 40.0, SinglePointHardCeiling, ["T1055"],
            Primary(BehaviorAxis.Loader, "loader.poolparty_injection", 80, true, "Worker factory query, remote write, and IO/timer completion injection"));
        AddSpecific("Specific.Injection.ScriptHostDropAndExecute", "process.start", 16.0, NoHardCeiling, ["T1059", "T1105"],
            Primary(BehaviorAxis.Loader, "loader.script_drop_exec", 20, false, "A script host wrote an executable that a descendant launched"));

        // 5.5 Stratum Crypto-Miner Chains (5)
        AddSpecific("Specific.Miner.StratumPortWithHighCpu", "process.cpu", 0.0, NoHardCeiling, s_emptyAttackIds);
        AddSpecific("Specific.Miner.StratumRpcWithHighCpu", "process.cpu", 16.0, NoHardCeiling, ["T1496.001"],
            Primary(BehaviorAxis.Miner, "miner.stratum_cpu_chain", 20, false, "A network send with a mining indicator and a high CPU sample"));
        AddSpecific("Specific.Miner.GpuComputeWithStratum", "network.observe", 0.0, NoHardCeiling, s_emptyAttackIds);
        AddSpecific("Specific.Miner.CliFlagsWithStratumConnect", "network.observe", 16.0, NoHardCeiling, ["T1496.001"],
            Primary(BehaviorAxis.Miner, "miner.cli_stratum_chain", 20, false, "Mining command options and network activity"));
        AddSpecific("Specific.Miner.HiddenDropperMinerChain", "process.cpu", 0.0, NoHardCeiling, s_emptyAttackIds);

        // 5.6 SMB / RDP / Lateral Movement Worm Chains (5)
        AddSpecific("Specific.Worm.LanScanThenSmbAdminDrop", "file.write", 16.0, NoHardCeiling, ["T1021.002", "T1570"],
            Primary(BehaviorAxis.Worm, "worm.smb_spread_chain", 20, false, "Executable write to a recently contacted SMB administrative share"));
        AddSpecific("Specific.Worm.SmbMountAndRemoteService", "api.call", 42.0, KillChainHardCeiling, ["T1021.002", "T1543.003"],
            Primary(BehaviorAxis.Worm, "worm.smb_service_chain", 85, true, "Remote SMB share mount followed by service creation or start"));
        AddSpecific("Specific.Worm.HostWfpLanScanBurst", "network.observe", 16.0, NoHardCeiling, ["T1046", "T1021.002"],
            Primary(BehaviorAxis.Worm, "worm.host_wfp_scan", 20, false, "Blocked connections to five internal hosts"));
        AddSpecific("Specific.Worm.SelfReplicateAndPersistence", "registry.set", 0.0, NoHardCeiling, s_emptyAttackIds);
        AddSpecific("Specific.Worm.WmiLateralAndSmbCopy", "api.call", 42.0, KillChainHardCeiling, ["T1047", "T1021.002"],
            Primary(BehaviorAxis.Worm, "worm.wmi_smb_chain", 85, true, "WMI remote execution followed by SMB administrative file copy"));

        // 5.7 HostVerified Network, Binary & Agent Tampering (6)
        // An integrity observation has no inherent malware family or transport technique.
        AddSpecific("Specific.HostVerified.NetworkMismatch", "host.signal", 16.0, NoHardCeiling, s_emptyAttackIds);
        AddSpecific("Specific.HostVerified.AgentBinaryTampered", "host.signal", 55.0, KillChainHardCeiling, ["T1562.001"]);
        AddSpecific("Specific.HostVerified.WfpIsolationBypassAttempt", "host.signal", 55.0, KillChainHardCeiling, s_emptyAttackIds);
        AddSpecific("Specific.HostVerified.UnmappedPeMemoryPayload", "host.signal", 16.0, NoHardCeiling, ["T1055", "T1620"],
            Primary(BehaviorAxis.Loader, "loader.host_unmapped_pe", 20, false, "Host memory inspection reported an executable image"));
        AddSpecific("Specific.HostVerified.DiskDiffPersistenceHijack", "disk.registry", 16.0, NoHardCeiling, ["T1547", "T1546"],
            Primary(BehaviorAxis.Backdoor, "backdoor.host_disk_persistence", 20, false, "Offline comparison found a new or changed startup target"));
        AddSpecific("Specific.HostVerified.DiskDiffSystemBinaryTamper", "disk.file", 0.0, NoHardCeiling, s_emptyAttackIds);

        // 5.8 Backdoor, C2 & Surveillance Chains (5)
        AddSpecific("Specific.Backdoor.ReverseShellChain", "api.call", 38.0, SinglePointHardCeiling, ["T1059", "T1071"],
            Primary(BehaviorAxis.Backdoor, "backdoor.reverse_shell", 75, true, "Shell or PowerShell established direct outbound socket connection"));
        AddSpecific("Specific.Backdoor.EtwPatchThenPersistence", "registry.set", 42.0, KillChainHardCeiling, ["T1685", "T1547"],
            Primary(BehaviorAxis.Backdoor, "backdoor.evasion_persist_chain", 85, true, "Guest tracing integrity report and logon entry write"));
        AddSpecific("Specific.Backdoor.UnbackedNetworkBeacon", "api.call", 0.0, NoHardCeiling, s_emptyAttackIds);
        AddSpecific("Specific.Backdoor.GoExecThenTlsC2", "api.call", 34.0, SinglePointHardCeiling, ["T1059", "T1071.001"],
            Primary(BehaviorAxis.Backdoor, "backdoor.go_c2_chain", 70, true, "Go command execution correlated with Go TLS or HTTP transport"));
        AddSpecific("Specific.Backdoor.KeyloggerAndClipboardExfil", "api.call", 42.0, KillChainHardCeiling, ["T1056.001", "T1115", "T1041"],
            Primary(BehaviorAxis.Backdoor, "backdoor.surveillance_exfil", 80, true, "Input or clipboard capture followed by outbound transfer"),
            Primary(BehaviorAxis.Stealer, "stealer.clipboard_exfil", 75, true, "Keylogger or clipboard capture exfiltrated over network"));

        return map.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }
}
