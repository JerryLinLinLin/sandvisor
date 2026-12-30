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
/// (plus cross-batch HookCoincidence signals) to MITRE ATT&amp;CK v20.2 techniques, 12-axis
/// Benign/Malicious radar features, explicit scoring base weights, and irreversible hard-ceiling
/// caps (100, 45, or 30).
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
            "T1053" or "T1098" or "T1136" or "T1137" or "T1197" or "T1505" or "T1542" or "T1543" or "T1546" or "T1547" or "T1554" or "T1574" => "Persistence",
            "T1027" or "T1036" or "T1055" or "T1070" or "T1112" or "T1140" or "T1202" or "T1218" or "T1222" or "T1480" or "T1484" or "T1497" or "T1553" or "T1562" or "T1564" or "T1620" or "T1622" => "Defense Evasion",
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
            bool isStrong = false;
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
            Add(id, AstaRuleLayer.Specific, expectedEvent, true, baseWeight, RuleRiskTrack.PersistOnly, hardCeilingCap, attackIds, contributions);
        }

        static RuleAxisContribution Primary(BehaviorAxis axis, string featureId, int points, bool strong, string rationale) =>
            new(axis, featureId, points, IsPrimary: true, IsStrong: strong, rationale);

        static RuleAxisContribution Secondary(BehaviorAxis axis, string featureId, int points, bool strong, string rationale) =>
            new(axis, featureId, points, IsPrimary: false, IsStrong: strong, rationale);

        // Shared reusable contribution templates (generic System/Monitoring rules keep IsStrong = false).
        RuleAxisContribution[] browserHelper =
        [
            Primary(BehaviorAxis.Browser, "browser.helper_reg", 35, false, "Browser helper object registration"),
        ];
        RuleAxisContribution[] uacOrEnvHijackSoft =
        [
            Primary(BehaviorAxis.Backdoor, "backdoor.uac_or_handler_hijack", 35, false, "Settings handler or system environment variable write"),
            Secondary(BehaviorAxis.Loader, "loader.uac_or_env_hijack", 20, false, "Settings handler or system environment variable write"),
        ];
        RuleAxisContribution[] authInterceptSoft =
        [
            Primary(BehaviorAxis.Stealer, "stealer.auth_intercept", 35, false, "LSA, SSP, or Credential Provider registration write"),
        ];
        RuleAxisContribution[] dllLoadHijackSoft =
        [
            Primary(BehaviorAxis.Loader, "loader.dll_load_hijack", 35, false, "Windows library registration or loading configuration write"),
        ];
        RuleAxisContribution[] securityImpairmentSoft =
        [
            Secondary(BehaviorAxis.Backdoor, "backdoor.defense_impairment", 25, false, "Security integrity, blocklist, or logging disable preview"),
            Secondary(BehaviorAxis.Loader, "loader.defense_impairment", 20, false, "Security impairment corroborating loader"),
        ];
        RuleAxisContribution[] logImpairmentSoft =
        [
            Secondary(BehaviorAxis.Backdoor, "backdoor.defense_impairment", 25, false, "Sysmon or ETW log or channel impairment"),
            Secondary(BehaviorAxis.Ransomware, "ransomware.log_impairment", 20, false, "Monitoring impairment corroborating destructive activity"),
            Secondary(BehaviorAxis.Loader, "loader.defense_impairment", 20, false, "Monitoring impairment corroborating loader"),
        ];
        RuleAxisContribution[] recoveryInhibitStrong =
        [
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 40, true, "System recovery or backup inhibition command"),
        ];

        // ====================================================================
        // 1. Sandvisor.Community.json (Behmon.A.*, 82 rules) — Generic Layer
        // ====================================================================
        AddGeneric("Behmon.A.settingshandler.delegate", "registry.set", true, ["T1548.002"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.uac_or_handler_hijack", 40, true, "Current-user ms-settings DelegateExecute hijack"),
            Secondary(BehaviorAxis.Loader, "loader.uac_or_env_hijack", 25, true, "UAC bypass handler hijack"));
        AddGeneric("Behmon.A.accounthive.write", "file.write", true, ["T1003.002"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.sam_hive_write", 45, true, "Write requested on SAM account database path"));
        AddGeneric("Behmon.A.moduleinjection.launch", "process.start", true, ["T1218.013"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Loader, "loader.module_injection", 45, true, "MavInject launched with module injection arguments"));
        AddGeneric("Behmon.A.archivechild.temp", "file.write", true, ["T1059"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Loader, "loader.archive_temp_drop", 45, true, "Script host referenced an archive path and child shell wrote script in Temp"),
            Secondary(BehaviorAxis.Stealer, "stealer.archive_staging", 20, false, "Archive staging corroborating credential collection"));
        AddGeneric("Behmon.A.credentialcache.preview", "registry.set", true, ["T1003"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.wdigest_plaintext", 35, false, "WDigest UseLogonCredential set to enable cleartext password caching"));
        AddGeneric("Behmon.A.systemrestore.preview", "registry.set", true, ["T1490"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 35, false, "System Restore DisableSR policy enabled"));
        AddGeneric("Behmon.A.elevation.preview", "registry.set", true, ["T1548"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Loader, "loader.always_install_elevated", 35, false, "AlwaysInstallElevated policy enabled for elevated MSI execution"));

        // Benign-axis Info indicators (strictly <= 1 benign FeatureId per rule, zero malicious axes, zero ATT&CK IDs).
        AddGenericMany(["Behmon.A.attachments.policy", "Behmon.A.attachments.redirected"], "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Browser, "browser.attachment_policy", 20, false, "Attachment handling policy write"));
        AddGeneric("Behmon.A.browserhelper.create", "registry.createKey", false, s_emptyAttackIds, 0.0, NoHardCeiling, browserHelper);
        AddGenericMany(["Behmon.A.browserhelper.subkey", "Behmon.A.browserhelper.root"], "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, browserHelper);
        AddGeneric("Behmon.A.compiler.launch", "process.start", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.compiler", 40, false, "Managed code compiler invocation"));
        AddGeneric("Behmon.A.deployment.launch", "process.start", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.deployment", 35, false, "Windows deployment servicing tool invocation"));
        AddGeneric("Behmon.A.webadmin.launch", "process.start", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.web_db_admin", 20, false, "IIS web server administration tool"));
        AddGenericMany(["Behmon.A.webroot.write", "Behmon.A.webapplication.write"], "file.write", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.web_files", 20, false, "Web server or web application file write"));

        // Observational Info rules (recon, LOLBins, dual-use staging/policy): zero benign discount, zero malicious axes, zero ATT&CK IDs.
        AddGenericMany(["Behmon.A.commandurl.mention", "Behmon.A.reversedurl.mention",
                "Behmon.A.identity.query", "Behmon.A.systeminfo.shell", "Behmon.A.sessions.query",
                "Behmon.A.management.system", "Behmon.A.management.software",
                "Behmon.A.networkdiscovery.utility", "Behmon.A.networkdiscovery.wireless",
                "Behmon.A.networkdiscovery.shares", "Behmon.A.ipconfig.shell",
                "Behmon.A.domaindiagnostics.launch", "Behmon.A.processlist.shell", "Behmon.A.processlist.utility",
                "Behmon.A.discovery.inventory", "Behmon.A.vault.list", "Behmon.A.devicecredentials.mention",
                "Behmon.A.directorydatabase.launch", "Behmon.A.archivelibrary.launch", "Behmon.A.archivescript.launch",
                "Behmon.A.fileencryption.utility", "Behmon.A.httpclient.launch", "Behmon.A.databasetool.launch",
                "Behmon.A.interpreter.launch", "Behmon.A.console.command", "Behmon.A.environment.launch",
                "Behmon.A.filecopy.launch", "Behmon.A.compatibility.launch", "Behmon.A.consolemode.command",
                "Behmon.A.directoryquery.launch", "Behmon.A.directoryexport.launch", "Behmon.A.userlookup.launch",
                "Behmon.A.accounts.command", "Behmon.A.shellhistory.mention", "Behmon.A.certificates.arguments",
                "Behmon.A.wmihost.launch", "Behmon.A.remoteclient.launch"],
            "process.start", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.A.credentialstore.read", "file.read", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.A.credentialstore.write", "Behmon.A.staging.url"], "file.write", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.A.softwarepolicy.create", "Behmon.A.safemode.create"], "registry.createKey", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.A.safemoderemoval.key", "registry.deleteKey", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.A.backup.disk", "Behmon.A.backup.network", "Behmon.A.backup.optical",
                "Behmon.A.backup.restore-ui", "Behmon.A.backup.backup-ui", "Behmon.A.backup.system-ui",
                "Behmon.A.backup.disk-policy", "Behmon.A.backup.network-policy", "Behmon.A.backup.optical-policy",
                "Behmon.A.backup.run-now", "Behmon.A.recovery.setup", "Behmon.A.exitmonitor.write",
                "Behmon.A.remotedesktop.session", "Behmon.A.remotedesktop.assistance",
                "Behmon.A.softwarepolicy.subkey", "Behmon.A.softwarepolicy.root",
                "Behmon.A.securitycenter.shell", "Behmon.A.securitycenter.redirected",
                "Behmon.A.consent.admin-redirected", "Behmon.A.consent.user-redirected", "Behmon.A.consent.desktop-redirected",
                "Behmon.A.safemode.write"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        // ====================================================================
        // 2. Sandvisor.System.json (Behmon.B.*, 123 rules) — Generic Layer
        //    All 31 suspicious Behmon.B.* rules keep IsStrong = false.
        // ====================================================================
        AddGenericMany(["Behmon.B.autostart.run", "Behmon.B.autostart.extended", "Behmon.B.autostart.runonce-step",
                "Behmon.B.autostart.active-setup", "Behmon.B.autostart.command", "Behmon.B.autostart.terminal",
                "Behmon.B.autostart.scripts", "Behmon.B.startupscript.staged"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.B.autostart.remove", "registry.delete", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.autostart.policy", "Behmon.B.autostart.legacy"], "registry.set", true, ["T1547.001"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.suspicious_autostart", 35, false, "Policy or legacy logon autostart write"));

        AddGenericMany(["Behmon.B.autostart.folder-create", "Behmon.B.autostart.shared-create"], "file.create", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.B.autostart.folder-write", "Behmon.B.autostart.shared-write"], "file.write", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.B.autostart.folder-rename", "Behmon.B.autostart.shared-rename"], "file.rename", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.startupscript.renamed", "file.rename", true, ["T1547.001"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.suspicious_autostart", 35, false, "Rename to a script in a Startup folder"),
            Primary(BehaviorAxis.Loader, "loader.staged_startup_script", 35, false, "Script entered Startup by rename"));

        AddGenericMany(["Behmon.B.jokeware.taskmgr-restrict", "Behmon.B.jokeware.regedit-restrict",
                "Behmon.B.jokeware.shell-restrict", "Behmon.B.jokeware.desktop-restrict",
                "Behmon.B.jokeware.pages-restrict", "Behmon.B.restrictions.paired"],
            "registry.set", true, ["T1562.001"], 10.0, NoHardCeiling,
            Secondary(BehaviorAxis.Ransomware, "ransomware.operator_lockout", 25, false, "Restrictive operator tool lockout corroborating destructive activity"));
        AddGenericMany(["Behmon.B.jokeware.wallpaper", "Behmon.B.jokeware.lockscreen",
                "Behmon.B.jokeware.taskmgr", "Behmon.B.jokeware.regedit", "Behmon.B.jokeware.shell",
                "Behmon.B.jokeware.desktop", "Behmon.B.jokeware.drives", "Behmon.B.jokeware.pages",
                "Behmon.B.jokeware.hide"], "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.logon.shell-policy", "registry.set", true, ["T1547"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.logon_hijack", 35, false, "User session shell policy write"));
        AddGenericMany(["Behmon.B.logon.extensions", "Behmon.B.logon.notify"], "registry.set", true, ["T1547.004"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.logon_hijack", 35, false, "Winlogon extension or notification package write"));
        AddGeneric("Behmon.B.logon.terminal", "registry.set", true, ["T1547"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.logon_hijack", 35, false, "Terminal Server InitialProgram write"));
        AddGenericMany(["Behmon.B.logon.shell", "Behmon.B.logon.screensaver", "Behmon.B.logon.accessibility"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.boot.session", "Behmon.B.boot.subsystem", "Behmon.B.boot.verification", "Behmon.B.boot.safe-shell"],
            "registry.set", true, ["T1547"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.boot_hijack", 35, false, "Boot, Session Manager, or SafeBoot startup configuration hijack"));
        AddGenericMany(["Behmon.B.boot.safe-option", "Behmon.B.boot.bcd", "Behmon.B.boot.pagefile"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.authentication.packages", "registry.set", true, ["T1547"], 14.0, NoHardCeiling, authInterceptSoft);
        AddGeneric("Behmon.B.authentication.providers", "registry.set", true, ["T1547.005"], 14.0, NoHardCeiling, authInterceptSoft);
        AddGeneric("Behmon.B.authentication.extensions", "registry.set", true, ["T1547.005"], 14.0, NoHardCeiling, authInterceptSoft);
        AddGeneric("Behmon.B.authentication.registration", "registry.createKey", true, ["T1556"], 14.0, NoHardCeiling, authInterceptSoft);
        AddGenericMany(["Behmon.B.authentication.setting", "Behmon.B.authentication.order"], "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.services.image", "Behmon.B.services.start", "Behmon.B.services.groups",
                "Behmon.B.services.monitors", "Behmon.B.services.processors"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.service_reg", 25, false, "Service or print component registration"));

        AddGeneric("Behmon.B.execution.association", "registry.set", true, ["T1546.001"], 12.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.uac_or_handler_hijack", 35, false, "Executable file association hijack"));
        AddGeneric("Behmon.B.execution.appinit", "registry.set", true, ["T1546.010"], 14.0, NoHardCeiling, dllLoadHijackSoft);
        AddGeneric("Behmon.B.execution.libraries", "registry.set", true, ["T1574"], 14.0, NoHardCeiling, dllLoadHijackSoft);
        AddGeneric("Behmon.B.execution.verifier", "registry.set", true, ["T1546.012"], 14.0, NoHardCeiling, dllLoadHijackSoft);
        AddGeneric("Behmon.B.execution.bits", "registry.set", true, ["T1574"], 12.0, NoHardCeiling, dllLoadHijackSoft);
        AddGeneric("Behmon.B.execution.cert-library", "registry.set", true, ["T1553"], 12.0, NoHardCeiling, dllLoadHijackSoft);
        AddGeneric("Behmon.B.execution.protocol", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Browser, "browser.protocol_handler", 25, false, "Web protocol handler registration"));
        AddGeneric("Behmon.B.execution.server", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.com_server", 20, false, "In-process or local COM server registration"));
        AddGenericMany(["Behmon.B.execution.mitigation", "Behmon.B.execution.debugger", "Behmon.B.execution.drivers"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.security.integrity-off", "Behmon.B.security.blocklist-off", "Behmon.B.security.logging-off"],
            "registry.set", true, ["T1562.001"], 14.0, NoHardCeiling, securityImpairmentSoft);
        AddGenericMany(["Behmon.B.security.integrity", "Behmon.B.security.blocklist", "Behmon.B.security.logging",
                "Behmon.B.security.notifications"], "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.shell.hooks", "Behmon.B.shell.approval", "Behmon.B.shell.overlay", "Behmon.B.shell.handlers"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.shell_integration", 25, false, "Shell extension or context menu handler registration"));
        AddGenericMany(["Behmon.B.shell.startup-folder", "Behmon.B.shell.folders", "Behmon.B.shell.autoplay", "Behmon.B.shell.visibility"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.browser.proxy", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Browser, "browser.proxy_config", 30, false, "Internet proxy setting write"));

        AddGeneric("Behmon.B.hosts.create", "file.create", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.B.hosts.write", "file.write", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.B.hosts.rename", "file.rename", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.B.hosts.delete", "file.delete", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.sandbox.launch", "process.start", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.scripts.local", "Behmon.B.scripts.policy", "Behmon.B.scripts.path"], "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.script_policy", 20, false, "Script execution policy or shell path write"));

        AddGenericMany(["Behmon.B.audit.command", "Behmon.B.audit.modules", "Behmon.B.audit.transcript", "Behmon.B.audit.security"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.diagnostic.reporting", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.B.diagnostic.folder", "Behmon.B.diagnostic.dedicated"], "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.crash_dump", 25, false, "Local crash dump directory configuration"));

        AddGeneric("Behmon.B.updates.source", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Updater, "updater.policy_source", 35, false, "Managed update source configuration"));
        AddGeneric("Behmon.B.updates.automatic", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Updater, "updater.policy_automatic", 30, false, "Automatic update control write"));
        AddGeneric("Behmon.B.updates.reboot", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Updater, "updater.policy_reboot", 25, false, "Update restart policy write"));

        AddGenericMany(["Behmon.B.remote.authentication", "Behmon.B.remote.port", "Behmon.B.remote.token",
                "Behmon.B.remote.restriction", "Behmon.B.remote.delegation"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.B.remote.history", "registry.delete", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.B.accounts.cache", "Behmon.B.accounts.list", "Behmon.B.accounts.notice", "Behmon.B.accounts.elevation"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.environment.search", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.path_env", 15, false, "System program search path write"));
        AddGeneric("Behmon.B.environment.profiler", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Developer, "developer.profiler", 30, false, "Runtime profiler setting write"));
        AddGeneric("Behmon.B.environment.system", "registry.set", true, ["T1574"], 12.0, NoHardCeiling, uacOrEnvHijackSoft);

        AddGenericMany(["Behmon.B.isolation.credentials", "Behmon.B.isolation.platform", "Behmon.B.isolation.scenario"],
            "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.B.firewall.profile", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.B.firewall.rule", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Installer, "installer.firewall_reg", 15, false, "Application firewall rule registration"));
        AddGeneric("Behmon.B.firewall.forward", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        // Root CA installation is dual-use/MITM risk and must never grant a benign discount.
        AddGeneric("Behmon.B.trust.root", "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        // ====================================================================
        // 3. Sandvisor.Monitoring.json (47 rules) — Generic Layer
        // ====================================================================
        AddGenericMany(["Behmon.C.sysmonlog.remove", "Behmon.C.etwlog.remove"], "file.delete", true, ["T1562.006"], 14.0, NoHardCeiling, logImpairmentSoft);
        AddGenericMany(["Behmon.C.sysmonsettings.key-removed", "Behmon.C.etwsettings.key-removed"], "registry.deleteKey", true, ["T1562.006"], 14.0, NoHardCeiling, logImpairmentSoft);
        AddGenericMany(["Behmon.C.sysmonsettings.disable", "Behmon.C.etwsettings.disable"], "registry.set", true, ["T1562.006"], 14.0, NoHardCeiling, logImpairmentSoft);

        AddGenericMany(["Behmon.C.sysmoncheck.reference", "Behmon.C.etwcheck.reference"], "process.start", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.C.sysmoncheck.read", "Behmon.C.etwcheck.read"], "file.read", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.C.sysmonsettings.write", "Behmon.C.sysmonchange.sequence",
                "Behmon.C.etwsettings.write", "Behmon.C.etwchange.sequence"], "registry.set", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGenericMany(["Behmon.C.sysmonsettings.setting-removed", "Behmon.C.etwsettings.setting-removed"],
            "registry.delete", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGeneric("Behmon.C.taskfiles.create", "file.create", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.C.taskfiles.write", "file.write", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Behmon.C.taskfiles.delete", "file.delete", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        AddGenericMany(["Behmon.C.renameburst.documents", "Behmon.C.renameburst.distinct"],
            "file.rename", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        // Hardened Ransomware rules in Monitoring.json (rate/burst rules keep IsStrong = false; recovery/note remain strong).
        AddGeneric("Sandvisor.Ransomware.rename.slow_userdocs", "file.rename", true, ["T1486"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.rename_burst", 40, false, "Slow-rate extension-changing rename burst across 20 distinct user documents in 60s"));
        AddGeneric("Sandvisor.Ransomware.rename.temp_ext_evasion", "file.rename", true, ["T1486"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.rename_burst", 35, false, "User documents repeatedly renamed to .bak/.tmp/.temp"));
        AddGeneric("Sandvisor.Ransomware.overwrite.slow_userdocs", "file.write", true, ["T1486"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.overwrite_burst", 40, false, "In-place overwrite burst across 20 distinct pre-existing user documents in 60s"));
        AddGeneric("Sandvisor.Ransomware.delete.userdocs_burst", "file.delete", true, ["T1485", "T1486"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.delete_burst", 40, false, "Deletion burst across 20 distinct user documents in 60s"));
        AddGenericMany(["Sandvisor.Ransomware.rate.write_burst", "Sandvisor.Ransomware.rate.write_slow"],
            "file.write", true, ["T1486"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.overwrite_burst", 40, false, "Sliding-window pre-existing document overwrite rate threshold crossed"));
        AddGenericMany(["Sandvisor.Ransomware.rate.suffix_fast", "Sandvisor.Ransomware.rate.suffix_slow"],
            "file.rename", true, ["T1486"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.rename_burst", 40, false, "Sliding-window extension-appended user document rename rate threshold crossed"));
        AddGeneric("Sandvisor.Ransomware.recovery.shadow_delete", "process.start", true, ["T1490"], 14.0, SinglePointHardCeiling, recoveryInhibitStrong);
        AddGeneric("Sandvisor.Ransomware.recovery.bcdedit_disable", "process.start", true, ["T1490"], 14.0, SinglePointHardCeiling, recoveryInhibitStrong);
        AddGeneric("Sandvisor.Ransomware.recovery.wbadmin_usn_wipe", "process.start", true, ["T1490"], 14.0, SinglePointHardCeiling, recoveryInhibitStrong);
        AddGeneric("Sandvisor.Ransomware.ransom_note.burst", "file.create", true, ["T1486"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.ransom_note", 45, true, "Ransom note files created across three user directories"));

        // Real-telemetry Miner rules in Monitoring.json
        AddGeneric("Sandvisor.Miner.network.stratum_port", "network.observe", true, ["T1496.001"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Miner, "miner.stratum_port", 35, false, "Outbound connection to common external Stratum mining pool port"));
        AddGeneric("Sandvisor.Miner.process.cli_flags", "process.start", true, ["T1496.001"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Miner, "miner.cli_flags", 50, true, "Process launched with explicit cryptocurrency miner flags"));
        AddGeneric("Sandvisor.Miner.module.gpu_compute", "api.call", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Sandvisor.Miner.cpu.sustained_high", "process.cpu", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Sandvisor.Miner.cpu.extreme_sustained", "process.cpu", true, ["T1496.001"], 10.0, NoHardCeiling,
            Primary(BehaviorAxis.Miner, "miner.sustained_cpu", 35, false, "Prolonged extreme CPU utilization across 6 samples"));

        // Real-telemetry Worm rules in Monitoring.json
        AddGeneric("Sandvisor.Worm.network.lan_scan_burst", "network.observe", true, ["T1046", "T1021.002"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Worm, "worm.lan_scan", 50, true, "RFC1918 lateral port scan across 5+ distinct internal hosts"));
        AddGeneric("Sandvisor.Worm.file.smb_admin_share", "file.create", true, ["T1021.002", "T1570"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Worm, "worm.smb_admin_share", 45, true, "File created on remote SMB ADMIN$, C$, or IPC$ share"));
        AddGeneric("Sandvisor.Worm.file.smb_admin_write", "file.write", true, ["T1021.002", "T1570"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Worm, "worm.smb_admin_share", 50, true, "Executable or script written to remote SMB administrative share"));
        AddGeneric("Sandvisor.Worm.file.cross_drive_exe_copy", "file.create", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);
        AddGeneric("Sandvisor.Worm.process.remote_exec_cmd", "process.start", true, ["T1021.002", "T1047"], 14.0, NoHardCeiling,
            Primary(BehaviorAxis.Worm, "worm.remote_exec", 45, true, "Remote SMB share mount or WMI/SC lateral execution command"));

        // Real-telemetry Office rules in Monitoring.json (Benign axis: Office, <= 1 feature each)
        AddGeneric("Sandvisor.Office.process.suite_launch", "process.start", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Office, "office.suite_launch", 35, false, "Standard Office productivity application started"));
        AddGeneric("Sandvisor.Office.file.lock_create", "file.create", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Office, "office.lock_file", 35, false, "Standard Office owner lock file created (~$*.docx/~$*.xlsx)"));
        AddGeneric("Sandvisor.Office.file.document_save", "file.write", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Office, "office.document_save", 30, false, "Office application saved a standard document"));
        AddGeneric("Sandvisor.Office.file.temp_save_rename", "file.rename", false, s_emptyAttackIds, 0.0, NoHardCeiling,
            Primary(BehaviorAxis.Office, "office.atomic_save", 30, false, "Office atomic temporary-to-document save rename"));

        // ====================================================================
        // 4. Sandvisor.Hooks.json (44 rules) + HookCoincidence (1) — ApiHook Layer
        // ====================================================================
        RuleAxisContribution injectionSignal = Primary(BehaviorAxis.Loader, "loader.module_injection", 35, true, "Cross-process injection reported by hook");
        AddHook("Hook.RemotePeInjection", "api.signal", true, ["T1055.002"], 22.0, SinglePointHardCeiling, injectionSignal);
        AddHook("Hook.ProcessHollowing", "api.signal", true, ["T1055.012"], 24.0, SinglePointHardCeiling, injectionSignal);
        AddHook("Hook.WaitingThreadHijacking", "api.signal", true, ["T1055.003"], 24.0, SinglePointHardCeiling, injectionSignal);
        AddHook("Hook.EarlyCascadeInjection", "api.signal", true, ["T1055"], 24.0, SinglePointHardCeiling, injectionSignal);
        AddHook("Hook.PoolPartyInjection", "api.signal", true, ["T1055"], 24.0, SinglePointHardCeiling, injectionSignal);
        AddHook("Hook.ProcessGhosting", "api.signal", true, ["T1055"], 24.0, SinglePointHardCeiling, injectionSignal);
        AddHook("Hook.ProcessHerpaderping", "api.signal", true, ["T1055"], 24.0, SinglePointHardCeiling, injectionSignal);

        RuleAxisContribution[] hookIntegrity =
        [
            Secondary(BehaviorAxis.Loader, "loader.defense_impairment", 25, true, "Runtime tracing or AMSI integrity modification"),
            Secondary(BehaviorAxis.Backdoor, "backdoor.defense_impairment", 25, true, "Runtime tracing or AMSI integrity modification"),
        ];
        RuleAxisContribution[] hookIntegritySoft =
        [
            Secondary(BehaviorAxis.Loader, "loader.defense_impairment", 20, false, "Managed runtime diagnostics disabled or code section protection changed"),
            Secondary(BehaviorAxis.Backdoor, "backdoor.defense_impairment", 20, false, "Managed runtime diagnostics disabled or code section protection changed"),
        ];
        AddHook("Hook.EtwEventWritePatched", "api.signal", true, ["T1562.006"], 24.0, SinglePointHardCeiling, hookIntegrity);
        AddHook("Hook.DotNetEtwTampered", "api.signal", true, ["T1562.006"], 16.0, NoHardCeiling, hookIntegritySoft);
        AddHook("Hook.AmsiTampered", "api.signal", true, ["T1562.001"], 24.0, SinglePointHardCeiling, hookIntegrity);
        AddHook("Hook.EtwSessionTamper", "api.signal", true, ["T1562.006"], 22.0, SinglePointHardCeiling, hookIntegrity);
        AddHook("Hook.UnhookProtectText", "api.signal", true, ["T1562.001"], 18.0, NoHardCeiling, hookIntegritySoft);
        AddHook("Hook.HookTamperedOrUnhooked", "api.signal", true, ["T1562.001"], 24.0, SinglePointHardCeiling, hookIntegrity);
        AddHook("Hook.HookRingTampered", "api.signal", true, ["T1562.001"], 24.0, SinglePointHardCeiling, hookIntegrity);
        AddHook("Hook.InstrumentationCallbackTampered", "api.signal", true, ["T1562.001"], 24.0, SinglePointHardCeiling, hookIntegrity);

        AddHook("Hook.AntiDebugHideThread", "api.signal", true, ["T1622"], 16.0, NoHardCeiling,
            Secondary(BehaviorAxis.Loader, "loader.anti_debug", 15, false, "ThreadHideFromDebugger anti-debugging request"));
        AddHook("Hook.VssShadowCopyDelete", "api.signal", true, ["T1490"], 24.0, SinglePointHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 45, true, "Shadow copy deletion reported by hook"));
        AddHook("Hook.ChromiumAbeAttempt", "api.signal", true, ["T1555.003"], 22.0, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.credential_read", 40, true, "Chromium App-Bound Encryption credential access attempt"));
        AddHook("Hook.CredentialDump", "api.signal", true, ["T1003.001"], 24.0, SinglePointHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.lsass_dump", 50, true, "LSASS or credential dump reported by hook"));
        AddHook("Hook.KeyloggerOrHook", "api.signal", true, ["T1056.001"], 18.0, NoHardCeiling,
            Primary(BehaviorAxis.Backdoor, "backdoor.keylogger", 30, false, "Global keyboard or mouse hook installed"),
            Secondary(BehaviorAxis.Stealer, "stealer.keylogger", 20, false, "Global input hook corroborating credential theft"));
        AddHook("Hook.CallStackSpoofedSyscall", "api.signal", true, ["T1106"], 22.0, NoHardCeiling,
            Primary(BehaviorAxis.Loader, "loader.syscall_evasion", 35, true, "Call-stack spoofed syscall reported by hook"));
        AddHookMany(["Hook.AgentOpenProcessTamperAttempt", "Hook.AgentTerminateProcessAttempt"],
            "api.signal", true, ["T1562.001"], 24.0, SinglePointHardCeiling, hookIntegrity);

        // Info signal rules in Hooks.json (zero malicious axes, zero ATT&CK IDs).
        AddHookMany(["Hook.AntiVmRootDevice", "Hook.KnownDllsNtdllOpen", "Hook.RwToRxUnpack",
                "Hook.DotNetInMemoryAssembly", "Hook.RogueRootCertInstall", "Hook.ComWmiLateralOrExec",
                "Hook.ComTaskScheduler", "Hook.ScreenCapture", "Hook.DirectSyscallDetected",
                "Hook.IndirectSyscallBypass", "Hook.AgentPipeOrPathProbed", "Hook.ApiHookCircuitBreakerTripped"],
            "api.signal", false, s_emptyAttackIds, 0.0, NoHardCeiling, s_noContributions);

        // Semantic ApiHook api.call rules
        AddHook("Hook.Miner.StratumJsonRpc", "api.call", true, ["T1496.001"], 22.0, NoHardCeiling,
            Primary(BehaviorAxis.Miner, "miner.stratum_rpc", 55, true, "Stratum JSON-RPC mining message observed on socket send"));
        AddHook("Hook.Worm.SmbShareConnect", "api.call", true, ["T1021.002"], 22.0, NoHardCeiling,
            Primary(BehaviorAxis.Worm, "worm.smb_admin_share", 50, true, "WNetAddConnection2W targeting SMB ADMIN$/C$/IPC$ share"));
        AddHook("Hook.Worm.LanConnectBurst", "api.call", true, ["T1046", "T1021.002"], 22.0, NoHardCeiling,
            Primary(BehaviorAxis.Worm, "worm.lan_scan", 55, true, "Socket connect burst across 5+ internal RFC1918 lateral endpoints"));
        AddHook("Hook.Ransomware.UsnJournalDelete", "api.call", true, ["T1490"], 24.0, SinglePointHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 45, true, "NtFsControlFile FSCTL_DELETE_USN_JOURNAL invoked"));
        AddHook("Hook.Ransomware.CryptoEncryptBurst", "api.call", true, ["T1486"], 16.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.crypto_burst", 25, false, "High-volume symmetric encryption API burst from non-system caller"));
        AddHook("Hook.Ransomware.RestartManagerShutdown", "api.call", true, ["T1489", "T1486"], 16.0, NoHardCeiling,
            Primary(BehaviorAxis.Ransomware, "ransomware.restart_manager", 25, false, "RmStartSession followed by RmShutdown sequence"));
        AddHook("Hook.Stealer.LsassMemoryAccess", "api.call", true, ["T1003.001"], 24.0, SinglePointHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.lsass_dump", 50, true, "Hook observed LSASS process handle or memory dump API"));
        AddHook("Hook.Stealer.DpapiDecryptBurst", "api.call", true, ["T1555"], 8.0, NoHardCeiling,
            Primary(BehaviorAxis.Stealer, "stealer.dpapi_burst", 20, false, "Repeated DPAPI or CNG secret decryption burst from non-system caller"));
        AddHook("Hook.Evasion.UnbackedSensitiveCall", "api.call", true, ["T1055", "T1620"], 20.0, NoHardCeiling,
            Primary(BehaviorAxis.Loader, "loader.unbacked_exec", 35, false, "Remote memory or thread injection API called from unbacked executable region"));

        // Cross-batch HookCoincidence signal (registered directly for deterministic weight/radar/ceiling wiring).
        AddHook("HookCoincidence.RemoteInjectionPair", "api.call", true, ["T1055"], 26.0, SinglePointHardCeiling,
            Primary(BehaviorAxis.Loader, "loader.remote_injection_pair", 65, true, "Cross-batch remote memory write paired with remote thread or APC execution on same target PID"));

        // ====================================================================
        // 5. Sandvisor.Specific.json (56 rules) — Specific Layer
        // ====================================================================
        // 5.1 Browser & Credential Stealer Chains (9)
        AddSpecific("Specific.Stealer.BrowserCredFileAccess", "file.read", 32.0, NoHardCeiling, ["T1555.003"],
            Secondary(BehaviorAxis.Stealer, "stealer.browser_cred_file_read", 50, false, "Non-owning process read browser credential database"));
        AddSpecific("Specific.Stealer.ChromeCredReadThenDpapi", "api.call", 40.0, KillChainHardCeiling, ["T1555.003"],
            Primary(BehaviorAxis.Stealer, "stealer.browser_dpapi_chain", 75, true, "Non-owning process read Chromium browser credentials and called DPAPI"));
        AddSpecific("Specific.Stealer.ChromeCredDpapiExfil", "network.observe", 44.0, KillChainHardCeiling, ["T1555.003", "T1041"],
            Primary(BehaviorAxis.Stealer, "stealer.browser_exfil_chain", 85, true, "Chromium credentials read, DPAPI decrypted, and exfiltrated over network"));
        AddSpecific("Specific.Stealer.EdgeCredReadThenDpapi", "api.call", 40.0, KillChainHardCeiling, ["T1555.003"],
            Primary(BehaviorAxis.Stealer, "stealer.browser_dpapi_chain", 75, true, "Non-Edge process read Edge credentials and called DPAPI"));
        AddSpecific("Specific.Stealer.FirefoxProfileThenNss", "api.call", 40.0, KillChainHardCeiling, ["T1555.003"],
            Primary(BehaviorAxis.Stealer, "stealer.browser_dpapi_chain", 75, true, "Non-Firefox process read Firefox credentials and invoked NSS or network send"));
        AddSpecific("Specific.Stealer.VaultOrCredManagerExfil", "network.observe", 38.0, SinglePointHardCeiling, ["T1555.004", "T1041"],
            Primary(BehaviorAxis.Stealer, "stealer.vault_exfil_chain", 75, true, "Windows Credential Manager or Vault enumeration followed by staging or exfiltration"));
        AddSpecific("Specific.Stealer.DpapiArchiveExfil", "network.observe", 26.0, NoHardCeiling, ["T1560", "T1041"],
            Primary(BehaviorAxis.Stealer, "stealer.archive_exfil_chain", 55, false, "Credential access and DPAPI decrypt followed by archive staging and outbound transfer"));
        AddSpecific("Specific.Stealer.WalletAndArchiveStaging", "file.write", 34.0, SinglePointHardCeiling, ["T1560", "T1005"],
            Primary(BehaviorAxis.Stealer, "stealer.wallet_theft", 65, true, "Cryptocurrency wallet read followed by archive staging"));
        AddSpecific("Specific.Stealer.DiscordTokenAndNetwork", "api.call", 34.0, SinglePointHardCeiling, ["T1528", "T1041"],
            Primary(BehaviorAxis.Stealer, "stealer.token_exfil", 65, true, "Discord token store read followed by outbound network send"));

        // 5.2 LSASS & Credential Access Chains (6)
        AddSpecific("Specific.CredentialAccess.LsassMiniDumpWrite", "file.write", 42.0, KillChainHardCeiling, ["T1003.001"],
            Primary(BehaviorAxis.Stealer, "stealer.lsass_dump_chain", 85, true, "LSASS dump API followed by dump file written to disk"));
        AddSpecific("Specific.CredentialAccess.LsassDumpWithEvasion", "api.call", 44.0, KillChainHardCeiling, ["T1003.001", "T1562.001"],
            Primary(BehaviorAxis.Stealer, "stealer.lsass_dump_chain", 85, true, "Defense tamper signal followed by LSASS memory access"));
        AddSpecific("Specific.CredentialAccess.ComsvcsMiniDump", "process.start", 38.0, SinglePointHardCeiling, ["T1003.001", "T1218.011"],
            Primary(BehaviorAxis.Stealer, "stealer.lsass_dump", 75, true, "Rundll32 comsvcs.dll MiniDump execution"));
        AddSpecific("Specific.CredentialAccess.RegSaveSamSystem", "process.start", 38.0, SinglePointHardCeiling, ["T1003.002"],
            Primary(BehaviorAxis.Stealer, "stealer.hive_dump", 75, true, "Reg.exe export of SAM, SYSTEM, or SECURITY hive"));
        AddSpecific("Specific.CredentialAccess.NtdsUtilIfm", "process.start", 38.0, SinglePointHardCeiling, ["T1003.003"],
            Primary(BehaviorAxis.Stealer, "stealer.directory_db", 75, true, "Ntdsutil IFM Active Directory database dump"));
        AddSpecific("Specific.CredentialAccess.SamHiveReadThenExfil", "network.observe", 42.0, KillChainHardCeiling, ["T1003.002", "T1041"],
            Primary(BehaviorAxis.Stealer, "stealer.hive_dump", 80, true, "SAM or SECURITY hive read followed by outbound transfer"));

        // 5.3 Ransomware Kill Chains (8)
        AddSpecific("Specific.Ransomware.VssDeleteThenMassRename", "file.rename", 44.0, KillChainHardCeiling, ["T1490", "T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 85, true, "Shadow copy deletion followed by extension-changing user document rename"));
        AddSpecific("Specific.Ransomware.VssApiThenDocEncrypt", "file.write", 44.0, KillChainHardCeiling, ["T1490", "T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.encryption_chain", 85, true, "VSS deletion API, symmetric encryption, and user document write"));
        AddSpecific("Specific.Ransomware.RestartManagerThenDocOverwrite", "file.write", 28.0, NoHardCeiling, ["T1489", "T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.encryption_chain", 55, false, "Restart Manager shutdown followed by five distinct user document overwrites"));
        AddSpecific("Specific.Ransomware.CryptoApiThenDocRename", "file.rename", 40.0, KillChainHardCeiling, ["T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.rename_burst", 80, true, "Non-system encryption API followed by five extension-changing user document renames"));
        AddSpecific("Specific.Ransomware.UsnDeleteThenDocRename", "file.rename", 42.0, KillChainHardCeiling, ["T1490", "T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 80, true, "USN journal deletion followed by extension-changing user document rename"));
        AddSpecific("Specific.Ransomware.DiskDiffHighEntropyBurst", "disk.file", 55.0, KillChainHardCeiling, ["T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.high_entropy_disk", 90, true, "Host-verified offline disk diff detected 10+ high-entropy non-compressed user files"));
        AddSpecific("Specific.Ransomware.DiskDiffDocumentHeaderLostBurst", "disk.file", 55.0, KillChainHardCeiling, ["T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.header_lost_disk", 90, true, "Host-verified offline disk diff detected 5+ modified documents with destroyed file headers"));
        AddSpecific("Specific.Ransomware.RecoveryWipeAndRansomNote", "file.create", 44.0, KillChainHardCeiling, ["T1490", "T1486"],
            Primary(BehaviorAxis.Ransomware, "ransomware.recovery_inhibit", 85, true, "Recovery wipe followed by ransom note drop in user folders"));

        // 5.4 Fileless .NET / PowerShell & Remote Injection Chains (8)
        AddSpecific("Specific.Injection.PowershellEncodedThenInject", "api.call", 42.0, KillChainHardCeiling, ["T1059.001", "T1055"],
            Primary(BehaviorAxis.Loader, "loader.fileless_injection", 80, true, "Encoded PowerShell followed by remote process injection"));
        AddSpecific("Specific.Injection.DotNetReflectiveThenRemoteThread", "api.call", 42.0, KillChainHardCeiling, ["T1620", "T1055"],
            Primary(BehaviorAxis.Loader, "loader.fileless_injection", 80, true, "CLR hosting followed by remote write and remote thread creation"));
        AddSpecific("Specific.Injection.AmsiPatchThenScriptExec", "api.call", 38.0, SinglePointHardCeiling, ["T1562.001", "T1059"],
            Primary(BehaviorAxis.Loader, "loader.amsi_bypass_exec", 75, true, "AMSI tamper signal followed by script or CLR execution"));
        AddSpecific("Specific.Injection.DirectSyscallThenRemoteWrite", "api.call", 40.0, SinglePointHardCeiling, ["T1106", "T1055"],
            Primary(BehaviorAxis.Loader, "loader.syscall_injection", 80, true, "Direct or indirect syscall bypass followed by remote memory injection"));
        AddSpecific("Specific.Injection.HollowingChain", "api.call", 42.0, KillChainHardCeiling, ["T1055.012"],
            Primary(BehaviorAxis.Loader, "loader.process_hollowing", 85, true, "Create, unmap or remote PE inject, and remote resume process hollowing chain"));
        AddSpecific("Specific.Injection.PoolPartyChain", "api.signal", 40.0, SinglePointHardCeiling, ["T1055"],
            Primary(BehaviorAxis.Loader, "loader.poolparty_injection", 80, true, "Remote memory write followed by PoolParty thread pool injection signal"));
        AddSpecific("Specific.Injection.ScriptHostDropAndExecute", "process.start", 34.0, SinglePointHardCeiling, ["T1059", "T1105"],
            Primary(BehaviorAxis.Loader, "loader.script_drop_exec", 70, true, "Legacy script host dropped executable to Temp/AppData and launched it"));
        AddSpecific("Specific.Injection.PowerShellDropAndExecute", "process.start", 20.0, NoHardCeiling, ["T1059.001", "T1105"],
            Secondary(BehaviorAxis.Loader, "loader.powershell_drop_exec", 40, false, "PowerShell dropped executable to Temp/AppData and launched it"));

        // 5.5 Stratum Crypto-Miner Chains (5)
        AddSpecific("Specific.Miner.StratumPortWithHighCpu", "process.cpu", 40.0, SinglePointHardCeiling, ["T1496.001"],
            Primary(BehaviorAxis.Miner, "miner.stratum_cpu_chain", 85, true, "External Stratum pool connection correlated with sustained high CPU"));
        AddSpecific("Specific.Miner.StratumRpcWithHighCpu", "process.cpu", 42.0, SinglePointHardCeiling, ["T1496.001"],
            Primary(BehaviorAxis.Miner, "miner.stratum_cpu_chain", 90, true, "Stratum JSON-RPC send correlated with sustained high CPU"));
        AddSpecific("Specific.Miner.GpuComputeWithStratum", "network.observe", 40.0, SinglePointHardCeiling, ["T1496.001"],
            Primary(BehaviorAxis.Miner, "miner.gpu_stratum_chain", 85, true, "GPU compute library load followed by external Stratum mining connection"));
        AddSpecific("Specific.Miner.CliFlagsWithStratumConnect", "network.observe", 42.0, SinglePointHardCeiling, ["T1496.001"],
            Primary(BehaviorAxis.Miner, "miner.cli_stratum_chain", 85, true, "Miner CLI flags followed by external Stratum pool connection"));
        AddSpecific("Specific.Miner.HiddenDropperMinerChain", "process.cpu", 22.0, NoHardCeiling, ["T1496.001"],
            Primary(BehaviorAxis.Miner, "miner.dropper_high_cpu", 45, false, "Dropped Temp or AppData executable sustained extreme CPU across 3 samples"));

        // 5.6 SMB / RDP / Lateral Movement Worm Chains (5)
        AddSpecific("Specific.Worm.LanScanThenSmbAdminDrop", "file.create", 42.0, KillChainHardCeiling, ["T1021.002", "T1570"],
            Primary(BehaviorAxis.Worm, "worm.smb_spread_chain", 85, true, "Internal LAN probe followed by remote SMB administrative share drop"));
        AddSpecific("Specific.Worm.SmbMountAndRemoteService", "api.call", 42.0, KillChainHardCeiling, ["T1021.002", "T1543.003"],
            Primary(BehaviorAxis.Worm, "worm.smb_service_chain", 85, true, "Remote SMB share mount followed by service creation or start"));
        AddSpecific("Specific.Worm.HostWfpLanScanBurst", "network.observe", 55.0, KillChainHardCeiling, ["T1046", "T1021.002"],
            Primary(BehaviorAxis.Worm, "worm.host_wfp_scan", 90, true, "Host-verified WFP blocked lateral LAN scan across 5+ internal hosts"));
        AddSpecific("Specific.Worm.SelfReplicateAndPersistence", "registry.set", 34.0, SinglePointHardCeiling, ["T1091", "T1547.001"],
            Primary(BehaviorAxis.Worm, "worm.replicate_persist", 70, true, "Cross-volume executable drop followed by logon persistence"));
        AddSpecific("Specific.Worm.WmiLateralAndSmbCopy", "api.call", 42.0, KillChainHardCeiling, ["T1047", "T1021.002"],
            Primary(BehaviorAxis.Worm, "worm.wmi_smb_chain", 85, true, "WMI remote execution followed by SMB administrative file copy"));

        // 5.7 HostVerified Network, Binary & Agent Tampering (6)
        AddSpecific("Specific.HostVerified.NetworkMismatch", "host.signal", 55.0, KillChainHardCeiling, ["T1562.001", "T1071"],
            Primary(BehaviorAxis.Backdoor, "backdoor.host_network_mismatch", 90, true, "Host-verified network telemetry mismatch outside guest"));
        AddSpecific("Specific.HostVerified.AgentBinaryTampered", "host.signal", 55.0, KillChainHardCeiling, ["T1562.001"],
            Primary(BehaviorAxis.Backdoor, "backdoor.host_agent_tamper", 90, true, "Host-verified tampering of GuestAgent or hook binary"),
            Secondary(BehaviorAxis.Loader, "loader.host_agent_tamper", 75, true, "Host-verified tampering of monitoring binary"));
        AddSpecific("Specific.HostVerified.WfpIsolationBypassAttempt", "host.signal", 55.0, KillChainHardCeiling, ["T1048"],
            Primary(BehaviorAxis.Stealer, "stealer.host_wfp_exfil", 80, true, "Host-verified WFP blocked exfiltration or covert channel attempt"),
            Primary(BehaviorAxis.Backdoor, "backdoor.host_wfp_breach", 80, true, "Host-verified WFP isolation breach attempt"));
        AddSpecific("Specific.HostVerified.UnmappedPeMemoryPayload", "host.signal", 55.0, KillChainHardCeiling, ["T1055", "T1620"],
            Primary(BehaviorAxis.Loader, "loader.host_unmapped_pe", 90, true, "Host-verified unbacked PE image extracted from guest memory"));
        AddSpecific("Specific.HostVerified.DiskDiffPersistenceHijack", "disk.registry", 55.0, SinglePointHardCeiling, ["T1547", "T1546"],
            Primary(BehaviorAxis.Backdoor, "backdoor.host_disk_persistence", 85, true, "Host-verified offline registry diff uncovered high-risk persistence"));
        AddSpecific("Specific.HostVerified.DiskDiffSystemBinaryTamper", "disk.file", 55.0, KillChainHardCeiling, ["T1554", "T1036"],
            Primary(BehaviorAxis.Backdoor, "backdoor.host_system_binary_tamper", 90, true, "Host-verified offline VHDX diff detected System32/SysWOW64 binary tampering"));

        // 5.8 Backdoor, C2 & Surveillance Chains (7)
        AddSpecific("Specific.Backdoor.ReverseShellChain", "api.call", 38.0, SinglePointHardCeiling, ["T1059", "T1071"],
            Primary(BehaviorAxis.Backdoor, "backdoor.reverse_shell", 75, true, "Shell or encoded PowerShell established direct outbound socket connection"));
        AddSpecific("Specific.Backdoor.PowerShellRawSocket", "api.call", 38.0, SinglePointHardCeiling, ["T1059.001", "T1071"],
            Primary(BehaviorAxis.Backdoor, "backdoor.reverse_shell", 75, true, "PowerShell established direct non-HTTP raw socket connection"));
        AddSpecific("Specific.Backdoor.EtwPatchThenPersistence", "registry.set", 42.0, KillChainHardCeiling, ["T1562.006", "T1547"],
            Primary(BehaviorAxis.Backdoor, "backdoor.evasion_persist_chain", 85, true, "ETW tampering signal followed by persistence installation"));
        AddSpecific("Specific.Backdoor.UnbackedNetworkBeacon", "api.call", 40.0, SinglePointHardCeiling, ["T1071", "T1620"],
            Primary(BehaviorAxis.Backdoor, "backdoor.unbacked_beacon", 80, true, "Repeated outbound network API calls from unbacked memory"),
            Secondary(BehaviorAxis.Loader, "loader.unbacked_exec", 45, true, "Unbacked executable memory network communication"));
        AddSpecific("Specific.Backdoor.GoExecThenTlsC2", "api.call", 34.0, SinglePointHardCeiling, ["T1059", "T1071.001"],
            Primary(BehaviorAxis.Backdoor, "backdoor.go_c2_chain", 70, true, "Go shell/LOLBin command execution correlated with Go TLS or HTTP transport"));
        AddSpecific("Specific.Backdoor.KeyloggerAndClipboardExfil", "api.call", 40.0, SinglePointHardCeiling, ["T1056.001", "T1041"],
            Primary(BehaviorAxis.Backdoor, "backdoor.surveillance_exfil", 80, true, "Global keylogger hook signal followed by outbound transfer"),
            Primary(BehaviorAxis.Stealer, "stealer.clipboard_exfil", 75, true, "Keylogger capture exfiltrated over network"));
        AddSpecific("Specific.Backdoor.ClipboardBurstExfil", "api.call", 20.0, NoHardCeiling, ["T1115", "T1041"],
            Secondary(BehaviorAxis.Stealer, "stealer.clipboard_burst", 40, false, "Repeated clipboard reads followed by outbound network transfer"));

        // 5.9 Curated High-Precision Cross-Process Workflows (3)
        AddSpecific("Specific.Workflow.OfficeOrReaderScriptTempDrop", "file.write", 38.0, SinglePointHardCeiling, ["T1204.002", "T1059"],
            Primary(BehaviorAxis.Loader, "loader.workflow_office_script_drop", 75, true, "Office or PDF reader spawned script interpreter that dropped executable or script in Temp"));
        AddSpecific("Specific.Workflow.BrowserOrChatScriptPersistence", "registry.set", 38.0, SinglePointHardCeiling, ["T1059", "T1547.001"],
            Primary(BehaviorAxis.Backdoor, "backdoor.workflow_browser_persist", 75, true, "Browser or chat client spawned script interpreter that installed registry persistence"),
            Secondary(BehaviorAxis.Loader, "loader.workflow_browser_persist", 45, false, "Browser or chat client script persistence chain"));
        AddSpecific("Specific.Workflow.ScriptOrUntrustedSshKeyTheft", "network.observe", 38.0, SinglePointHardCeiling, ["T1552.004", "T1041"],
            Primary(BehaviorAxis.Stealer, "stealer.workflow_ssh_key_theft", 75, true, "Non-CLI process read SSH, AWS, or Kubernetes credentials and transmitted data"));

        return map.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);
    }
}
