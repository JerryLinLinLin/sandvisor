namespace Sandvisor.Analysis;

internal sealed record AxisFeatureContribution(
    BehaviorCategoryAxis Axis,
    string FeatureId,
    int Points,
    bool IsPrimary,
    bool IsStrong,
    string Rationale);

internal sealed record ApprovedRuleDefinition(
    string RuleId,
    string ExpectedKind,
    bool IsSuspiciousByDefault,
    string[] ConservativeTechniques,
    AxisFeatureContribution[] Contributions,
    HookCategory? ReportCategory = null,
    string? ReportHint = null)
{
    internal bool SupportsHook(BehaviorSignal signal, HookSummary summary)
    {
        if (signal.Kind != ExpectedKind || signal.Suspicious != IsSuspiciousByDefault)
        {
            return false;
        }
        return ExpectedKind switch
        {
            "api.signal" => summary.Activities.Any(row => row.Category == ReportCategory
                && row.Actor == signal.Actor && row.Signals >= signal.Count),
            "api.call" => summary.Activities.Where(row => row.Actor == signal.Actor)
                .Sum(static row => row.Calls) >= signal.Count,
            _ => false,
        };
    }
}

/// <summary>
/// Reviewed public Windows open v2 rules and optional guest hook reports with
/// explicit transparent feature weights and conservative MITRE ATT&amp;CK mappings.
/// </summary>
internal static class BehaviorRuleCatalog
{
    internal const string CatalogVersion = "sandvisor.open-rules.v2/windows-bundled/attack-20.2/hooks-v1.1";

    private static readonly string[] s_emptyTechniques = [];
    private static readonly AxisFeatureContribution[] s_noContributions = [];

    private static readonly Dictionary<BehaviorCategoryAxis, string> s_unsupportedAxisCaveats = new()
    {
        [BehaviorCategoryAxis.Office] =
            "Unknown: approved Windows open v2 rule packs do not emit direct Office application signals; document rename bursts do not establish an Office suite.",
        [BehaviorCategoryAxis.Miner] =
            "Unknown: approved Windows open v2 rule packs do not observe mining protocols, pools, or sustained compute utilization.",
        [BehaviorCategoryAxis.Worm] =
            "Unknown: approved Windows open v2 rule packs do not prove lateral execution or self-replication; share discovery alone is not propagation.",
    };

    private static readonly Dictionary<string, ApprovedRuleDefinition> s_rules = BuildRules();
    private static readonly Dictionary<string, ApprovedRuleDefinition> s_hookRules = BuildHookRules();

    internal static int TotalRuleCount => s_rules.Count;

    internal static int MappedTechniqueRuleCount { get; } = CountMappedRules(s_rules);

    internal static int HookRuleCount => s_hookRules.Count;

    internal static int MappedHookTechniqueRuleCount { get; } = CountMappedRules(s_hookRules);

    internal static bool HasDirectApprovedSignals(BehaviorCategoryAxis axis) =>
        !s_unsupportedAxisCaveats.ContainsKey(axis);

    internal static string GetUnsupportedCaveat(BehaviorCategoryAxis axis) =>
        s_unsupportedAxisCaveats.TryGetValue(axis, out string? caveat)
            ? caveat
            : "Unknown: no qualifying evidence observed for this axis.";

    internal static bool TryGetRule(string? ruleId, out ApprovedRuleDefinition? definition)
    {
        if (string.IsNullOrWhiteSpace(ruleId))
        {
            definition = null;
            return false;
        }

        return s_rules.TryGetValue(ruleId.Trim(), out definition) || s_hookRules.TryGetValue(ruleId, out definition);
    }

    internal static string[] GetConservativeTechniques(string? ruleId)
    {
        if (!TryGetRule(ruleId, out ApprovedRuleDefinition? definition)
            || definition is null
            || definition.ConservativeTechniques.Length == 0)
        {
            return [];
        }

        string[] copy = new string[definition.ConservativeTechniques.Length];
        Array.Copy(definition.ConservativeTechniques, copy, copy.Length);
        return copy;
    }

    private static int CountMappedRules(Dictionary<string, ApprovedRuleDefinition> rules)
    {
        int count = 0;
        foreach (ApprovedRuleDefinition def in rules.Values)
        {
            if (def.ConservativeTechniques.Length > 0)
            {
                count++;
            }
        }

        return count;
    }

    private static Dictionary<string, ApprovedRuleDefinition> BuildRules()
    {
        var map = new Dictionary<string, ApprovedRuleDefinition>(StringComparer.OrdinalIgnoreCase);

        void Add(
            string id,
            string kind,
            bool suspicious,
            string[] techniques,
            params AxisFeatureContribution[] contributions)
        {
            var entry = new ApprovedRuleDefinition(id, kind, suspicious, techniques, contributions);
            if (!map.TryAdd(id, entry))
            {
                throw new InvalidOperationException($"Duplicate rule definition in catalog: {id}.");
            }
        }

        void AddMany(
            string[] ids,
            string kind,
            bool suspicious,
            string[] techniques,
            params AxisFeatureContribution[] contributions)
        {
            for (int i = 0; i < ids.Length; i++)
            {
                Add(ids[i], kind, suspicious, techniques, contributions);
            }
        }

        static AxisFeatureContribution Primary(BehaviorCategoryAxis axis, string featureId, int points, bool strong, string rationale) =>
            new(axis, featureId, points, IsPrimary: true, IsStrong: strong, rationale);

        static AxisFeatureContribution Secondary(BehaviorCategoryAxis axis, string featureId, int points, bool strong, string rationale) =>
            new(axis, featureId, points, IsPrimary: false, IsStrong: strong, rationale);

        // Shared reusable feature contribution sets to keep rule declarations compact and uniform.
        AxisFeatureContribution[] browserHelper =
        [
            Primary(BehaviorCategoryAxis.Browser, "browser.helper_reg", 35, false, "Browser helper object registration"),
        ];
        AxisFeatureContribution[] routineAutostart =
        [
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.routine_autostart", 15, false, "Startup entry or Startup folder item (dual-use)"),
        ];
        AxisFeatureContribution[] uacOrEnvHijack =
        [
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.uac_or_handler_hijack", 40, true, "Settings handler or system environment variable write"),
            Secondary(BehaviorCategoryAxis.Loader, "loader.uac_or_env_hijack", 25, true, "Settings handler or system environment variable write"),
        ];
        AxisFeatureContribution[] authIntercept =
        [
            Primary(BehaviorCategoryAxis.Stealer, "stealer.auth_intercept", 45, true, "LSA/SSP/Credential Provider registration write"),
        ];
        AxisFeatureContribution[] dllLoadHijack =
        [
            Primary(BehaviorCategoryAxis.Loader, "loader.dll_load_hijack", 45, true, "Windows library registration or loading configuration write"),
        ];
        AxisFeatureContribution[] securityImpairment =
        [
            Secondary(BehaviorCategoryAxis.Backdoor, "backdoor.defense_impairment", 30, true, "Security integrity, blocklist, or logging disable preview"),
            Secondary(BehaviorCategoryAxis.Loader, "loader.defense_impairment", 25, true, "Security impairment corroborating loader"),
        ];
        AxisFeatureContribution[] logImpairment =
        [
            Secondary(BehaviorCategoryAxis.Backdoor, "backdoor.defense_impairment", 30, true, "Sysmon or ETW log/channel impairment"),
            Secondary(BehaviorCategoryAxis.Ransomware, "ransomware.log_impairment", 20, true, "Monitoring impairment corroborating destructive activity"),
            Secondary(BehaviorCategoryAxis.Loader, "loader.defense_impairment", 25, true, "Monitoring impairment corroborating loader"),
        ];
        AxisFeatureContribution[] hostsTamper =
        [
            Secondary(BehaviorCategoryAxis.Backdoor, "backdoor.hosts_tamper", 15, false, "Hosts file modification corroboration"),
        ];
        AxisFeatureContribution[] credPolicyWeak =
        [
            Primary(BehaviorCategoryAxis.Stealer, "stealer.cred_policy_weak", 20, false, "Credential caching, isolation, or delegation policy write"),
        ];
        AxisFeatureContribution[] recoveryInhibit =
        [
            Primary(BehaviorCategoryAxis.Ransomware, "ransomware.recovery_inhibit", 35, false, "System Restore disable preview or Safe Mode key deletion"),
        ];

        // ====================================================================
        // Sandvisor.Community.json (Behmon.A.*, 89 rules)
        // ====================================================================

        // Conservative ATT&CK rule: shell handler setting alone does not prove UAC bypass;
        // a write request to SAM does not prove credential dumping.
        Add("Behmon.A.settingshandler.delegate", "registry.set", true, s_emptyTechniques, uacOrEnvHijack);
        Add("Behmon.A.accounthive.write", "file.write", true, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Stealer, "stealer.sam_hive_write", 45, true, "Write requested on SAM account database path"));
        Add("Behmon.A.moduleinjection.launch", "process.start", true, ["T1218.013"],
            Primary(BehaviorCategoryAxis.Loader, "loader.module_injection", 45, true, "mavinject.exe launched with module injection arguments"));
        Add("Behmon.A.archivechild.temp", "file.write", true, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Loader, "loader.archive_temp_drop", 45, true, "Script host referenced an archive path and its child shell requested a script write in Temp"),
            Secondary(BehaviorCategoryAxis.Stealer, "stealer.archive_staging", 20, false, "Archive staging corroborating credential collection"));

        AddMany(["Behmon.A.attachments.policy", "Behmon.A.attachments.redirected"], "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Browser, "browser.attachment_policy", 20, false, "Attachment handling policy write"));

        Add("Behmon.A.browserhelper.create", "registry.createKey", false, s_emptyTechniques, browserHelper);
        AddMany(["Behmon.A.browserhelper.subkey", "Behmon.A.browserhelper.root"], "registry.set", false, s_emptyTechniques, browserHelper);

        AddMany(["Behmon.A.commandurl.mention", "Behmon.A.reversedurl.mention"], "process.start", false, s_emptyTechniques,
            Secondary(BehaviorCategoryAxis.Loader, "loader.url_obfuscation", 15, false, "URL or reversed URL fragment in command"));

        AddMany(["Behmon.A.identity.query", "Behmon.A.systeminfo.shell", "Behmon.A.sessions.query",
                 "Behmon.A.management.system", "Behmon.A.management.software"], "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Utility, "utility.system_query", 20, false, "System or user inventory query"));

        AddMany(["Behmon.A.networkdiscovery.utility", "Behmon.A.networkdiscovery.wireless",
                 "Behmon.A.networkdiscovery.shares", "Behmon.A.ipconfig.shell",
                 "Behmon.A.domaindiagnostics.launch"], "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Utility, "utility.network_query", 20, false, "Network discovery or diagnostics query"));

        AddMany(["Behmon.A.processlist.shell", "Behmon.A.processlist.utility"], "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Utility, "utility.process_query", 20, false, "Process enumeration query"));

        Add("Behmon.A.discovery.inventory", "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Utility, "utility.inventory_graph", 30, false, "Shell launched both whoami.exe and tasklist.exe within 30s"));

        // Credential-adjacent info rules: single read or vault list NEVER elevates Stealer beyond Low.
        Add("Behmon.A.credentialstore.read", "file.read", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Stealer, "stealer.credential_read", 15, false, "Credential store path read request (uncorroborated alone)"));
        Add("Behmon.A.credentialstore.write", "file.write", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Stealer, "stealer.credential_write", 30, false, "Write request in a credential storage directory"));
        AddMany(["Behmon.A.vault.list", "Behmon.A.devicecredentials.mention"], "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Stealer, "stealer.vault_list", 15, false, "Credential vault or device credential listing utility"));
        Add("Behmon.A.directorydatabase.launch", "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Stealer, "stealer.directory_db", 25, false, "Directory database utility invocation"));
        Add("Behmon.A.credentialcache.preview", "registry.set", false, s_emptyTechniques, credPolicyWeak);

        AddMany(["Behmon.A.backup.disk", "Behmon.A.backup.network", "Behmon.A.backup.optical",
                 "Behmon.A.backup.launcher", "Behmon.A.backup.restore-ui", "Behmon.A.backup.backup-ui",
                 "Behmon.A.backup.system-ui", "Behmon.A.backup.disk-policy", "Behmon.A.backup.network-policy",
                 "Behmon.A.backup.optical-policy", "Behmon.A.backup.run-now", "Behmon.A.recovery.setup"],
            "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Utility, "utility.backup_recovery", 25, false, "Windows backup or recovery settings"));

        AddMany(["Behmon.A.archivelibrary.launch", "Behmon.A.archivescript.launch"], "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Loader, "loader.archive_exec", 20, false, "Library or script host invoked with archive path"),
            Secondary(BehaviorCategoryAxis.Stealer, "stealer.archive_staging", 20, false, "Archive handling corroborating credential collection"));

        Add("Behmon.A.staging.url", "file.write", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Loader, "loader.url_temp_exe", 25, false, "Interpreter with URL wrote a program or script in Temp within 60s"),
            Primary(BehaviorCategoryAxis.Updater, "updater.staged_exe", 20, false, "URL and Temp write consistent with an updater"),
            Primary(BehaviorCategoryAxis.Installer, "installer.staged_exe", 15, false, "URL and Temp write consistent with an installer"));

        Add("Behmon.A.fileencryption.utility", "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Ransomware, "ransomware.encryption_utility", 25, false, "File encryption utility invocation (requires corroboration)"));
        Add("Behmon.A.systemrestore.preview", "registry.set", false, s_emptyTechniques, recoveryInhibit);
        Add("Behmon.A.safemoderemoval.key", "registry.deleteKey", false, s_emptyTechniques, recoveryInhibit);

        AddMany(["Behmon.A.imagedebugger.write", "Behmon.A.exitmonitor.write"], "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.ifeo_debugger", 25, false, "IFEO debugger or silent process exit monitor write"));

        AddMany(["Behmon.A.remotedesktop.session", "Behmon.A.remotedesktop.connections", "Behmon.A.remotedesktop.assistance"],
            "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.remote_access_config", 25, false, "Remote Desktop configuration write"));

        Add("Behmon.A.compiler.launch", "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Developer, "developer.compiler", 40, false, "C# or Visual Basic compiler invocation"));
        Add("Behmon.A.deployment.launch", "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Installer, "installer.deployment", 35, false, "Application deployment helper invocation"));
        Add("Behmon.A.httpclient.launch", "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Updater, "updater.http_fetch", 15, false, "Command-line HTTP client invocation"));
        AddMany(["Behmon.A.webadmin.launch", "Behmon.A.databasetool.launch"], "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Developer, "developer.web_db_admin", 20, false, "Web server or database administration tool"));
        AddMany(["Behmon.A.webroot.write", "Behmon.A.webapplication.write"], "file.write", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Developer, "developer.web_files", 20, false, "Web server or web application file write"));
        AddMany(["Behmon.A.interpreter.launch", "Behmon.A.console.command"], "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Developer, "developer.shell_tooling", 15, false, "Management console or script interpreter invocation"));
        Add("Behmon.A.environment.launch", "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Developer, "developer.path_env", 15, false, "Environment variable utility invocation"));
        AddMany(["Behmon.A.filecopy.launch", "Behmon.A.compatibility.launch", "Behmon.A.consolemode.command",
                 "Behmon.A.directoryquery.launch", "Behmon.A.directoryexport.launch", "Behmon.A.userlookup.launch"],
            "process.start", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Utility, "utility.file_console", 15, false, "Standard system or directory utility invocation"));

        // Validated neutral / contextual Behmon.A rules recognized without forcing a category.
        Add("Behmon.A.softwarepolicy.create", "registry.createKey", false, s_emptyTechniques, s_noContributions);
        AddMany(["Behmon.A.softwarepolicy.subkey", "Behmon.A.softwarepolicy.root",
                 "Behmon.A.securitycenter.shell", "Behmon.A.securitycenter.redirected",
                 "Behmon.A.consent.admin", "Behmon.A.consent.admin-redirected",
                 "Behmon.A.consent.user", "Behmon.A.consent.user-redirected",
                 "Behmon.A.consent.desktop", "Behmon.A.consent.desktop-redirected",
                 "Behmon.A.safemode.write", "Behmon.A.elevation.preview", "Behmon.A.scriptlogging.preview"],
            "registry.set", false, s_emptyTechniques, s_noContributions);
        Add("Behmon.A.safemode.create", "registry.createKey", false, s_emptyTechniques, s_noContributions);
        AddMany(["Behmon.A.accounts.command", "Behmon.A.shellhistory.mention", "Behmon.A.certificates.arguments",
                 "Behmon.A.wmihost.launch", "Behmon.A.remoteclient.launch"],
            "process.start", false, s_emptyTechniques, s_noContributions);

        // ====================================================================
        // Sandvisor.System.json (Behmon.B.*, 123 rules)
        // ====================================================================

        AddMany(["Behmon.B.autostart.run", "Behmon.B.autostart.extended", "Behmon.B.autostart.runonce-step",
                 "Behmon.B.autostart.active-setup"], "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Installer, "installer.startup_reg", 20, false, "Standard logon startup registration"),
            routineAutostart[0]);
        AddMany(["Behmon.B.autostart.command", "Behmon.B.autostart.terminal", "Behmon.B.autostart.scripts"],
            "registry.set", false, s_emptyTechniques, routineAutostart);
        Add("Behmon.B.autostart.remove", "registry.delete", false, s_emptyTechniques, s_noContributions);

        AddMany(["Behmon.B.autostart.policy", "Behmon.B.autostart.legacy"], "registry.set", true, ["T1547.001"],
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.suspicious_autostart", 40, true, "Policy or legacy logon autostart write"));

        AddMany(["Behmon.B.autostart.folder-create", "Behmon.B.autostart.shared-create"], "file.create", false, s_emptyTechniques, routineAutostart);
        AddMany(["Behmon.B.autostart.folder-write", "Behmon.B.autostart.shared-write"], "file.write", false, s_emptyTechniques, routineAutostart);
        AddMany(["Behmon.B.autostart.folder-rename", "Behmon.B.autostart.shared-rename"], "file.rename", false, s_emptyTechniques, routineAutostart);

        Add("Behmon.B.startupscript.staged", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.staged_startup", 25, false, "Temp script write followed by logon entry"),
            Primary(BehaviorCategoryAxis.Loader, "loader.staged_startup_script", 25, false, "Same process requested a Temp script write and then set a logon entry"));
        Add("Behmon.B.startupscript.renamed", "file.rename", true, ["T1547.001"],
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.suspicious_autostart", 40, true, "Rename to a script in a Startup folder"),
            Primary(BehaviorCategoryAxis.Loader, "loader.staged_startup_script", 40, true, "Script entered Startup by rename"));

        // Operator restriction / kiosk policies: secondary Ransomware corroborators only; no blanket T1685 claim.
        AddMany(["Behmon.B.jokeware.taskmgr-restrict", "Behmon.B.jokeware.regedit-restrict",
                 "Behmon.B.jokeware.shell-restrict", "Behmon.B.jokeware.desktop-restrict",
                 "Behmon.B.jokeware.pages-restrict", "Behmon.B.restrictions.paired"],
            "registry.set", true, s_emptyTechniques,
            Secondary(BehaviorCategoryAxis.Ransomware, "ransomware.operator_lockout", 25, true, "Restrictive operator tool lockout corroborating destructive activity"));
        AddMany(["Behmon.B.jokeware.wallpaper", "Behmon.B.jokeware.lockscreen"], "registry.set", false, s_emptyTechniques,
            Secondary(BehaviorCategoryAxis.Ransomware, "ransomware.desktop_defacement", 15, false, "Desktop wallpaper or lockscreen write corroborating ransomware"));
        AddMany(["Behmon.B.jokeware.taskmgr", "Behmon.B.jokeware.regedit", "Behmon.B.jokeware.shell",
                 "Behmon.B.jokeware.desktop", "Behmon.B.jokeware.drives", "Behmon.B.jokeware.pages",
                 "Behmon.B.jokeware.hide"], "registry.set", false, s_emptyTechniques, s_noContributions);

        // Logon & boot persistence hijack (suspicious).
        // The Shell policy identifies sign-in startup behavior without a Winlogon registry write.
        Add("Behmon.B.logon.shell-policy", "registry.set", true, ["T1547"],
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.logon_hijack", 45, true, "User session shell policy write"));
        AddMany(["Behmon.B.logon.extensions", "Behmon.B.logon.notify"],
            "registry.set", true, ["T1547.004"],
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.logon_hijack", 45, true, "Winlogon extension or notification package write"));
        Add("Behmon.B.logon.terminal", "registry.set", true, ["T1547"],
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.logon_hijack", 45, true, "Terminal Server InitialProgram write"));
        AddMany(["Behmon.B.logon.shell", "Behmon.B.logon.screensaver", "Behmon.B.logon.accessibility"],
            "registry.set", false, s_emptyTechniques, s_noContributions);

        AddMany(["Behmon.B.boot.session", "Behmon.B.boot.subsystem", "Behmon.B.boot.verification", "Behmon.B.boot.safe-shell"],
            "registry.set", true, ["T1547"],
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.boot_hijack", 45, true, "Boot/Session Manager/SafeBoot startup configuration hijack"));
        AddMany(["Behmon.B.boot.safe-option", "Behmon.B.boot.bcd", "Behmon.B.boot.pagefile"],
            "registry.set", false, s_emptyTechniques, s_noContributions);

        // Authentication / credential provider interception (suspicious).
        // packages matches Authentication Packages, Notification Packages, or Security Packages,
        // so map conservatively to parent T1547 rather than claiming a specific sub-technique.
        Add("Behmon.B.authentication.packages", "registry.set", true, ["T1547"], authIntercept);
        Add("Behmon.B.authentication.providers", "registry.set", true, ["T1547.005"], authIntercept);
        // OSConfig Security Packages alone cannot identify an Authentication Packages registration.
        Add("Behmon.B.authentication.extensions", "registry.set", true, s_emptyTechniques, authIntercept);
        Add("Behmon.B.authentication.registration", "registry.createKey", true, ["T1556"], authIntercept);
        AddMany(["Behmon.B.authentication.setting", "Behmon.B.authentication.order"], "registry.set", false, s_emptyTechniques, s_noContributions);

        // Services & shell registration (dual-use installer/updater context).
        AddMany(["Behmon.B.services.image", "Behmon.B.services.start"], "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Installer, "installer.service_reg", 25, false, "Service image or startup registration"),
            Primary(BehaviorCategoryAxis.Updater, "updater.service_refresh", 15, false, "Service binary or start update"));
        AddMany(["Behmon.B.services.groups", "Behmon.B.services.monitors", "Behmon.B.services.processors"],
            "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Installer, "installer.service_reg", 25, false, "Service group or print driver registration"));

        // Execution hijack (suspicious vs informational).
        Add("Behmon.B.execution.association", "registry.set", true, ["T1546.001"],
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.uac_or_handler_hijack", 40, true, "Executable file association hijack"));
        Add("Behmon.B.execution.appinit", "registry.set", true, ["T1546.010"], dllLoadHijack);
        Add("Behmon.B.execution.libraries", "registry.set", true, ["T1574"], dllLoadHijack);
        Add("Behmon.B.execution.verifier", "registry.set", true, ["T1546.012"], dllLoadHijack);
        Add("Behmon.B.execution.bits", "registry.set", true, ["T1574"], dllLoadHijack);
        // A cryptographic OID handler registration supplies no evidence of an AppCertDLLs write.
        Add("Behmon.B.execution.cert-library", "registry.set", true, s_emptyTechniques, dllLoadHijack);
        Add("Behmon.B.execution.protocol", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Browser, "browser.protocol_handler", 25, false, "Web protocol handler registration"));
        Add("Behmon.B.execution.server", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Installer, "installer.com_server", 20, false, "In-process or local COM server registration"));
        AddMany(["Behmon.B.execution.mitigation", "Behmon.B.execution.debugger", "Behmon.B.execution.drivers"],
            "registry.set", false, s_emptyTechniques, s_noContributions);

        // Security defense impairment (suspicious exact-zero previews).
        AddMany(["Behmon.B.security.integrity-off", "Behmon.B.security.blocklist-off"], "registry.set", true, ["T1685"], securityImpairment);
        Add("Behmon.B.security.logging-off", "registry.set", true, ["T1685"], securityImpairment);
        AddMany(["Behmon.B.security.integrity", "Behmon.B.security.blocklist", "Behmon.B.security.logging",
                 "Behmon.B.security.notifications"], "registry.set", false, s_emptyTechniques, s_noContributions);

        // Shell, Browser, Hosts, Sandbox, Scripts, Audit, Diagnostics, Updates, Remote, Accounts, Env, Firewall, Trust.
        AddMany(["Behmon.B.shell.hooks", "Behmon.B.shell.approval", "Behmon.B.shell.overlay",
                 "Behmon.B.shell.handlers"], "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Installer, "installer.shell_integration", 25, false, "Shell extension or context menu handler registration"));
        AddMany(["Behmon.B.shell.startup-folder", "Behmon.B.shell.folders", "Behmon.B.shell.autoplay", "Behmon.B.shell.visibility"],
            "registry.set", false, s_emptyTechniques, s_noContributions);

        Add("Behmon.B.browser.proxy", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Browser, "browser.proxy_config", 30, false, "Internet proxy setting write"));

        Add("Behmon.B.hosts.create", "file.create", false, s_emptyTechniques, hostsTamper);
        Add("Behmon.B.hosts.write", "file.write", false, s_emptyTechniques, hostsTamper);
        Add("Behmon.B.hosts.rename", "file.rename", false, s_emptyTechniques, hostsTamper);
        Add("Behmon.B.hosts.delete", "file.delete", false, s_emptyTechniques, hostsTamper);

        Add("Behmon.B.sandbox.launch", "process.start", false, s_emptyTechniques, s_noContributions);

        AddMany(["Behmon.B.scripts.local", "Behmon.B.scripts.policy", "Behmon.B.scripts.path"], "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Developer, "developer.script_policy", 20, false, "Script execution policy or shell path write"));

        AddMany(["Behmon.B.audit.command", "Behmon.B.audit.modules", "Behmon.B.audit.transcript", "Behmon.B.audit.security"],
            "registry.set", false, s_emptyTechniques, s_noContributions);

        Add("Behmon.B.diagnostic.reporting", "registry.set", false, s_emptyTechniques, s_noContributions);
        AddMany(["Behmon.B.diagnostic.folder", "Behmon.B.diagnostic.dedicated"], "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Developer, "developer.crash_dump", 25, false, "Local crash dump directory configuration"));

        Add("Behmon.B.updates.source", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Updater, "updater.policy_source", 35, false, "Managed update source configuration"));
        Add("Behmon.B.updates.automatic", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Updater, "updater.policy_automatic", 30, false, "Automatic update control write"));
        Add("Behmon.B.updates.reboot", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Updater, "updater.policy_reboot", 25, false, "Update restart policy write"));

        AddMany(["Behmon.B.remote.authentication", "Behmon.B.remote.port", "Behmon.B.remote.token", "Behmon.B.remote.restriction"],
            "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.remote_access_config", 25, false, "Remote session configuration write"));
        Add("Behmon.B.remote.delegation", "registry.set", false, s_emptyTechniques, credPolicyWeak);
        Add("Behmon.B.remote.history", "registry.delete", false, s_emptyTechniques, s_noContributions);

        Add("Behmon.B.accounts.cache", "registry.set", false, s_emptyTechniques, credPolicyWeak);
        AddMany(["Behmon.B.accounts.list", "Behmon.B.accounts.notice", "Behmon.B.accounts.elevation"],
            "registry.set", false, s_emptyTechniques, s_noContributions);

        Add("Behmon.B.environment.search", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Installer, "installer.path_env", 15, false, "System program search path write"),
            Primary(BehaviorCategoryAxis.Developer, "developer.path_env", 15, false, "System program search path write"));
        Add("Behmon.B.environment.profiler", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Developer, "developer.profiler", 30, false, "Runtime profiler setting write"));
        // Conservative ATT&CK rule: per-user windir setting write alone does not prove UAC bypass.
        Add("Behmon.B.environment.system", "registry.set", true, s_emptyTechniques, uacOrEnvHijack);

        Add("Behmon.B.isolation.credentials", "registry.set", false, s_emptyTechniques, credPolicyWeak);
        AddMany(["Behmon.B.isolation.platform", "Behmon.B.isolation.scenario"], "registry.set", false, s_emptyTechniques, s_noContributions);

        Add("Behmon.B.firewall.profile", "registry.set", false, s_emptyTechniques,
            Secondary(BehaviorCategoryAxis.Backdoor, "backdoor.firewall_exposure", 20, false, "Firewall profile change corroborating backdoor"));
        Add("Behmon.B.firewall.rule", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Installer, "installer.firewall_reg", 15, false, "Application firewall rule registration"),
            Secondary(BehaviorCategoryAxis.Backdoor, "backdoor.firewall_exposure", 20, false, "Firewall rule corroborating backdoor"));
        Add("Behmon.B.firewall.forward", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Developer, "developer.port_forward", 25, false, "Port forwarding configuration (dev/VM context)"),
            Secondary(BehaviorCategoryAxis.Backdoor, "backdoor.firewall_exposure", 20, false, "Port forwarding corroborating backdoor"));

        Add("Behmon.B.trust.root", "registry.set", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Installer, "installer.root_cert", 15, false, "Root trust store provisioning"),
            Primary(BehaviorCategoryAxis.Updater, "updater.cert_refresh", 15, false, "Root trust store update"));

        // ====================================================================
        // Sandvisor.Monitoring.json (Behmon.C.*, 21 rules)
        // ====================================================================

        AddMany(["Behmon.C.sysmonlog.remove", "Behmon.C.etwlog.remove"], "file.delete", true, ["T1685.005"], logImpairment);
        AddMany(["Behmon.C.sysmonsettings.key-removed", "Behmon.C.etwsettings.key-removed"], "registry.deleteKey", true, ["T1685.001"], logImpairment);
        AddMany(["Behmon.C.sysmonsettings.disable", "Behmon.C.etwsettings.disable"], "registry.set", true, ["T1685.001"], logImpairment);

        AddMany(["Behmon.C.sysmoncheck.reference", "Behmon.C.etwcheck.reference"], "process.start", false, s_emptyTechniques, s_noContributions);
        AddMany(["Behmon.C.sysmoncheck.read", "Behmon.C.etwcheck.read"], "file.read", false, s_emptyTechniques, s_noContributions);
        AddMany(["Behmon.C.sysmonsettings.write", "Behmon.C.sysmonchange.sequence",
                 "Behmon.C.etwsettings.write", "Behmon.C.etwchange.sequence"], "registry.set", false, s_emptyTechniques, s_noContributions);
        AddMany(["Behmon.C.sysmonsettings.setting-removed", "Behmon.C.etwsettings.setting-removed"],
            "registry.delete", false, s_emptyTechniques, s_noContributions);

        Add("Behmon.C.taskfiles.create", "file.create", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.task_file_change", 20, false, "Scheduled task file creation request"));
        Add("Behmon.C.taskfiles.write", "file.write", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Backdoor, "backdoor.task_file_change", 20, false, "Scheduled task file write request"));
        Add("Behmon.C.taskfiles.delete", "file.delete", false, s_emptyTechniques, s_noContributions);

        Add("Behmon.C.renameburst.documents", "file.rename", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Ransomware, "ransomware.rename_burst", 20, false, "12 document renames in 12s can also reflect batch processing"));
        Add("Behmon.C.renameburst.distinct", "file.rename", false, s_emptyTechniques,
            Primary(BehaviorCategoryAxis.Ransomware, "ransomware.rename_burst", 35, false, "8 distinct document paths renamed in 10s can also reflect batch processing"));

        return map;
    }

    // Keep the optional hook bundle separate so the baseline counts remain comparable.
    // The service gives a finding its reviewed ID only after checking the sensor identity.
    private static Dictionary<string, ApprovedRuleDefinition> BuildHookRules()
    {
        var rules = new Dictionary<string, ApprovedRuleDefinition>(StringComparer.Ordinal);

        void Report(string id, HookCategory category, bool suspicious, string technique, string hint,
            params AxisFeatureContribution[] contributions) =>
            rules.Add(id, new(id, "api.signal", suspicious, [technique], contributions, category, hint));

        void Unmapped(string kind, HookCategory? category, bool suspicious, params string[] ids)
        {
            foreach (string id in ids)
            {
                rules.Add(id, new(id, kind, suspicious, s_emptyTechniques, s_noContributions, category));
            }
        }

        // Reuse the corresponding actor features from ETW. A stronger observation
        // replaces the hook report for that feature, including across adjacent slices.
        var injection = new AxisFeatureContribution(BehaviorCategoryAxis.Loader, "loader.module_injection",
            25, true, false, "Guest reported a cross-process injection pattern");
        Report("Hook.RemotePeInjection", HookCategory.Memory, true, "T1055.002",
            "guest reports remote image injection pattern", injection);
        Report("Hook.ProcessHollowing", HookCategory.Process, true, "T1055.012",
            "guest reports process hollowing pattern", injection);
        Report("Hook.WaitingThreadHijacking", HookCategory.Process, true, "T1055.003",
            "guest reports thread hijack pattern", injection);
        Report("Hook.EarlyCascadeInjection", HookCategory.Process, true, "T1055",
            "guest reports cross-process injection pattern", injection);
        Report("Hook.PoolPartyInjection", HookCategory.Process, true, "T1055",
            "guest reports cross-process injection pattern", injection);

        // A modification to a tracing routine gives no evidence of a cleared Windows event log.
        AxisFeatureContribution[] integrity =
        [
            new(BehaviorCategoryAxis.Loader, "loader.defense_impairment", 10, false, false,
                "Guest reported a monitoring integrity change"),
            new(BehaviorCategoryAxis.Backdoor, "backdoor.defense_impairment", 10, false, false,
                "Guest reported a monitoring integrity change"),
        ];
        Report("Hook.EtwEventWritePatched", HookCategory.Integrity, true, "T1685",
            "guest reports ETW integrity change", integrity);
        Report("Hook.DotNetEtwTampered", HookCategory.Integrity, true, "T1685",
            "guest reports ETW integrity change", integrity);
        Report("Hook.AmsiTampered", HookCategory.Integrity, true, "T1685",
            "guest reports AMSI integrity change", integrity);
        Report("Hook.AntiDebugHideThread", HookCategory.AntiEvasion, true, "T1622",
            "guest reports thread hiding request");
        Report("Hook.VssShadowCopyDelete", HookCategory.File, true, "T1490",
            "guest reports shadow copy deletion request",
            new AxisFeatureContribution(BehaviorCategoryAxis.Ransomware, "ransomware.recovery_inhibit",
                25, true, false, "Guest reported a shadow copy deletion request"));
        Report("Hook.ChromiumAbeAttempt", HookCategory.CryptoTls, true, "T1555.003",
            "guest reports browser secret access attempt",
            new AxisFeatureContribution(BehaviorCategoryAxis.Stealer, "stealer.credential_read",
                10, true, false, "Guest reported an attempt to access browser credentials"));
        Report("Hook.ScreenCapture", HookCategory.Input, false, "T1113",
            "guest reports screen copy",
            new AxisFeatureContribution(BehaviorCategoryAxis.Stealer, "stealer.screen_capture",
                5, false, false, "Guest reported a screen copy"));

        // A report can describe multiple operations. Credential enumeration, generic
        // input hooks and image changes do not identify a specific ATT&CK technique.
        Unmapped("api.signal", HookCategory.AgentTamper, false,
            "Hook.AgentPipeOrPathProbed");
        Unmapped("api.signal", HookCategory.AgentTamper, true,
            "Hook.AgentOpenProcessTamperAttempt", "Hook.AgentTerminateProcessAttempt");
        Unmapped("api.signal", HookCategory.AntiEvasion, false,
            "Hook.AntiRdpProbe", "Hook.AntiVmRootDevice", "Hook.AntiVmFirmware",
            "Hook.AntiDebugQuery", "Hook.EvasiveLongSleep", "Hook.AntiVmAdapterProbe");
        Unmapped("api.signal", HookCategory.ComWmi, false,
            "Hook.ComWmiLateralOrExec", "Hook.ComTaskScheduler");
        Unmapped("api.signal", HookCategory.CryptoTls, false,
            "Hook.RogueRootCertInstall");
        Unmapped("api.signal", HookCategory.File, false,
            "Hook.RansomwareRestartManager");
        Unmapped("api.signal", HookCategory.GoRuntime, false,
            "Hook.GoTlsCaptured");
        Unmapped("api.signal", HookCategory.Input, true,
            "Hook.KeyloggerOrHook");
        Unmapped("api.signal", HookCategory.Integrity, false,
            "Hook.KnownDllsNtdllOpen", "Hook.ApiHookCircuitBreakerTripped");
        Unmapped("api.signal", HookCategory.Integrity, true,
            "Hook.UnhookProtectText", "Hook.HookTamperedOrUnhooked", "Hook.EtwSessionTamper",
            "Hook.HookRingTampered");
        Unmapped("api.signal", HookCategory.Memory, false,
            "Hook.RwToRxUnpack");
        Unmapped("api.signal", HookCategory.Process, true,
            "Hook.CredentialDump", "Hook.ProcessGhosting", "Hook.ProcessHerpaderping");
        Unmapped("api.signal", HookCategory.Script, false,
            "Hook.DotNetInMemoryAssembly");
        Unmapped("api.signal", HookCategory.SyscallMonitor, false,
            "Hook.DirectSyscallDetected", "Hook.IndirectSyscallBypass", "Hook.Wow64HeavensGateStub");
        Unmapped("api.signal", HookCategory.SyscallMonitor, true,
            "Hook.CallStackSpoofedSyscall", "Hook.InstrumentationCallbackTampered");
        Unmapped("api.call", null, false,
            "Hook.FileDelete", "Hook.FileOpen", "Hook.FileCopy", "Hook.FileMove", "Hook.RegistryWrite", "Hook.RegistryDelete",
            "Hook.ProcessCreate", "Hook.ProcessAccess", "Hook.MemoryRead", "Hook.MemoryWrite",
            "Hook.MemoryProtection", "Hook.RemoteThread", "Hook.CryptoEncrypt", "Hook.CryptoDecrypt",
            "Hook.SecretRead", "Hook.NetworkConnect", "Hook.NameQuery", "Hook.ScriptRun", "Hook.ServiceChange",
            "Hook.ServiceStart", "Hook.ClipboardRead", "Hook.ComActivation", "Hook.TaskQuery", "Hook.PipeCreate",
            "Hook.ModuleLoad", "Hook.DataDownload", "Hook.FileMetadata", "Hook.TraceControl");
        return rules;
    }
}
