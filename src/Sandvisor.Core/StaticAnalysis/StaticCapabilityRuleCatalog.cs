using Sandvisor.Core.Detection;

namespace Sandvisor.Core.StaticAnalysis;

/// <summary>
/// Structural and format facts collected prior to evaluating <see cref="StaticCapabilityRuleCatalog"/>.
/// </summary>
[Flags]
internal enum StaticFactFlags : ulong
{
    None = 0,
    FormatIsPe = 1ul << 0,
    FormatIsDotNet = 1ul << 1,
    FormatIsGo = 1ul << 2,
    FormatIsScript = 1ul << 3,
    FormatIsLnk = 1ul << 4,
    FormatIsOoxml = 1ul << 5,
    FormatIsPdf = 1ul << 6,
    FormatIsRtf = 1ul << 7,
    FormatIsMsi = 1ul << 8,
    FormatIsShellcode = 1ul << 9,
    SubsystemGui = 1ul << 10,
    SubsystemConsole = 1ul << 11,
    NsisMarker = 1ul << 12,
    InnoMarker = 1ul << 13,
    WixMarker = 1ul << 14,
    PyInstallerMarker = 1ul << 15,
    AutoItMarker = 1ul << 16,
    EmbeddedPeDetected = 1ul << 17,
    HasPdbDebugInfo = 1ul << 18,
    OfficeDdeOrOle = 1ul << 19,
    RtfOleExploit = 1ul << 20,
    ScriptDownloadCradle = 1ul << 21,
    ScriptDotNetReflection = 1ul << 22,
    ScriptComShell = 1ul << 23,
    ScriptLolBinCall = 1ul << 24,
    ScriptReverseShell = 1ul << 25,
    ReflectiveLoaderExport = 1ul << 26,
    DotNetPInvokeInjection = 1ul << 27,
    HasExportedDllMain = 1ul << 28,
}

/// <summary>
/// Closed literal IDs scanned via <see cref="StaticCapabilityRuleCatalog.RawLiteralMatcher"/>
/// in a single allocation-free Aho-Corasick pass over ASCII and UTF-16LE bytes.
/// </summary>
internal enum StaticLiteralId : int
{
    SeDebugPrivilege = 0,
    SeImpersonatePrivilege = 1,
    SeTcbPrivilege = 2,
    SeAssignPrimaryTokenPrivilege = 3,
    SeBackupPrivilege = 4,
    SeLoadDriverPrivilege = 5,
    PhysicalDrive0 = 6,
    DevicePhysicalMemory = 7,
    ZoneIdentifierAds = 8,
    ReflectiveLoader = 9,
    AmsiScanBuffer = 10,
    AmsiInitialize = 11,
    AmsiDll = 12,
    AmsiUtils = 13,
    AmsiInitFailed = 14,
    EtwEventWrite = 15,
    NtTraceEvent = 16,
    AddMpPreference = 17,
    SetMpPreference = 18,
    DisableRealtimeMonitoring = 19,
    ExclusionPath = 20,
    WevtutilCl = 21,
    KnownDllsNtdll = 22,
    System32Ntdll = 23,
    MsSettingsOpenCmd = 24,
    DelegateExecute = 25,
    FodhelperExe = 26,
    MscfileOpenCmd = 27,
    NetshAdvfirewall = 28,
    FirewallOff = 29,
    FwPolicy2 = 30,
    CurrentVersionRun = 31,
    CurrentVersionRunOnce = 32,
    Schtasks = 33,
    SchtasksCreate = 34,
    EventFilter = 35,
    EventConsumer = 36,
    CommandLineEventConsumer = 37,
    FilterToConsumerBinding = 38,
    IfeoPath = 39,
    WinlogonPath = 40,
    StartupFolderPath = 41,
    InprocServer32 = 42,
    AppInitDlls = 43,
    LoadAppInitDlls = 44,
    ControlLsa = 45,
    SecurityPackages = 46,
    NotificationPackages = 47,
    UserInitMprLogonScript = 48,
    ActiveSetupStubPath = 49,
    Vssadmin = 50,
    DeleteShadows = 51,
    ShadowcopyDelete = 52,
    Win32ShadowCopy = 53,
    Bcdedit = 54,
    RecoveryEnabledNo = 55,
    BootStatusPolicyIgnore = 56,
    WbadminDeleteCatalog = 57,
    IvssBackupComponents = 58,
    DeleteSnapshots = 59,
    RansomNoteHint = 60,
    StratumTcp = 61,
    StratumSsl = 62,
    RandomX = 63,
    Xmrig = 64,
    MiningSubscribe = 65,
    MiningSubmit = 66,
    EthSubmitWork = 67,
    CryptoNight = 68,
    LsassExe = 69,
    ComsvcsDll = 70,
    MiniDumpToken = 71,
    RegSaveSam = 72,
    RegSaveSystem = 73,
    RegSaveSecurity = 74,
    BrowserLoginData = 75,
    BrowserLocalState = 76,
    BrowserWebData = 77,
    BrowserNetworkCookies = 78,
    BrowserOsCrypt = 79,
    BrowserEncryptedKey = 80,
    FirefoxLoginsJson = 81,
    FirefoxKey4Db = 82,
    FirefoxCert9Db = 83,
    FirefoxCookiesSqlite = 84,
    FirefoxNss3Dll = 85,
    FirefoxPk11SdrDecrypt = 86,
    WalletDat = 87,
    WalletExodus = 88,
    WalletElectrum = 89,
    WalletMetamaskExt = 90,
    WalletAtomic = 91,
    WalletCoinomi = 92,
    WalletPhantom = 93,
    DiscordLevelDb = 94,
    TelegramTdata = 95,
    DiscordTokenPrefix = 96,
    TelegramDesktop = 97,
    AwsCredentials = 98,
    SshIdRsa = 99,
    FileZillaRecent = 100,
    WinScpKey = 101,
    NtdsDit = 102,
    Ntdsutil = 103,
    Esentutl = 104,
    NetshWlanProfile = 105,
    WlanKeyClear = 106,
    VmwareStr = 107,
    VboxGuestStr = 108,
    VboxHarddiskStr = 109,
    QemuHarddiskStr = 110,
    KvmSigStr = 111,
    XenVmmStr = 112,
    SbieDllStr = 113,
    Win32ComputerSystem = 114,
    Win32Bios = 115,
    Win32DiskDrive = 116,
    ToolWireshark = 117,
    ToolProcmon = 118,
    ToolX64dbg = 119,
    ToolOllydbg = 120,
    ToolFiddler = 121,
    ToolProcessHacker = 122,
    ToolIda64 = 123,
    TelegramApiBot = 124,
    DiscordWebhook = 125,
    RfbVncBanner = 126,
    Socks5Token = 127,
    TunnelChisel = 128,
    TunnelFrpc = 129,
    TunnelLigolo = 130,
    SmtpMailFrom = 131,
    SmtpRcptTo = 132,
    Win32Process = 133,
    InvokeWmiMethod = 134,
    InvokeCimMethod = 135,
    NullsoftInst = 136,
    InnoSetupData = 137,
    InnoRdlPts = 138,
    PyInstallerMeipass = 139,
    AutoItAu3Magic = 140,
    CmdExeLiteral = 141,
    SelfDeletePingDel = 142,
    ThreadHideFromDebugger = 143,
    WscriptShell = 144,
    ShellApplication = 145,
    ScheduleService = 146,
    MscoreeDll = 147,
    ClrRuntimeHost = 148,
    PowershellAutomation = 149,
    SqliteOpenStr = 150,
    Count = 151,
}

/// <summary>
/// Closed Go runtime package/symbol IDs scanned directly over <c>.gopclntab</c> <c>funcnametab</c>.
/// </summary>
internal enum GoSymbolId : int
{
    NetHttp = 0,
    NetDial = 1,
    CryptoTls = 2,
    CryptoAes = 3,
    CryptoCipher = 4,
    OsExec = 5,
    OsWriteFile = 6,
    FilepathWalk = 7,
    ArchiveZip = 8,
    SyscallLazyDll = 9,
    SyscallN = 10,
    WindowsSysPkg = 11,
    WindowsRegistry = 12,
    WindowsSvc = 13,
    VirtualAllocEx = 14,
    WriteProcessMemory = 15,
    CreateRemoteThread = 16,
    CryptUnprotectData = 17,
    MiniDumpWriteDump = 18,
    NetSmtp = 19,
    Socks5Proxy = 20,
    Count = 21,
}

/// <summary>
/// Metadata and evaluation predicate for one host-authored static capability rule.
/// </summary>
public sealed class StaticCapabilityRuleDefinition
{
    internal StaticCapabilityRuleDefinition(
        string capabilityId,
        string capabilityNamespace,
        string title,
        IReadOnlyList<string> attckIds,
        IReadOnlyList<string> mbcIds,
        StaticCapabilityBits capabilityBit,
        StaticStructuralAnomalies addedStructuralFlag,
        string? maliciousAxisHint,
        string? benignAxisHint,
        bool isHighSpecificityMalicious,
        Func<StaticEvidenceAccumulator, bool> predicate)
    {
        CapabilityId = capabilityId;
        Namespace = capabilityNamespace;
        Title = title;
        AttckIds = attckIds;
        MbcIds = mbcIds;
        CapabilityBit = capabilityBit;
        AddedStructuralFlag = addedStructuralFlag;
        MaliciousAxisHint = maliciousAxisHint;
        BenignAxisHint = benignAxisHint;
        IsHighSpecificityMalicious = isHighSpecificityMalicious;
        Predicate = predicate;
        HitPrototype = new StaticCapabilityHit(
            capabilityId,
            capabilityNamespace,
            title,
            attckIds,
            mbcIds,
            maliciousAxisHint,
            benignAxisHint,
            isHighSpecificityMalicious);
    }

    public string CapabilityId { get; }

    public string Namespace { get; }

    public string Title { get; }

    public IReadOnlyList<string> AttckIds { get; }

    public IReadOnlyList<string> MbcIds { get; }

    public StaticCapabilityBits CapabilityBit { get; }

    public StaticStructuralAnomalies AddedStructuralFlag { get; }

    public string? MaliciousAxisHint { get; }

    public string? BenignAxisHint { get; }

    public bool IsHighSpecificityMalicious { get; }

    internal Func<StaticEvidenceAccumulator, bool> Predicate { get; }

    internal StaticCapabilityHit HitPrototype { get; }
}

/// <summary>
/// Aggregated static rule evaluation result produced by <see cref="StaticCapabilityRuleCatalog.Evaluate"/>.
/// </summary>
internal sealed record StaticCapabilityEvaluation(
    StaticCapabilityBits CapabilityBits,
    StaticStructuralAnomalies AddedStructuralFlags,
    IReadOnlyList<StaticCapabilityHit> Hits,
    IReadOnlyList<string> Namespaces,
    IReadOnlyList<string> AttckIds,
    IReadOnlyList<string> MbcIds);

/// <summary>
/// Mutable evidence bag populated during bounded PE, .NET, Go, script, LNK, OOXML, and Tier-2 scans.
/// </summary>
internal sealed class StaticEvidenceAccumulator
{
    public const int LiteralBitsetWords = ((int)StaticLiteralId.Count + 63) / 64;
    public const int GoSymbolBitsetWords = ((int)GoSymbolId.Count + 63) / 64;

    private readonly HashSet<string> _imports = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _exports = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _dotNetSymbols = new(StringComparer.OrdinalIgnoreCase);
    private readonly ulong[] _rawLiteralBits = new ulong[LiteralBitsetWords];
    private readonly ulong[] _goSymbolBits = new ulong[GoSymbolBitsetWords];

    public StaticFactFlags Facts { get; set; }

    public StaticStructuralAnomalies StructuralFlags { get; set; }

    public StaticCapabilityBits ExplicitCapabilityBits { get; set; }

    public Span<ulong> RawLiteralBitsSpan => _rawLiteralBits;

    public Span<ulong> GoSymbolBitsSpan => _goSymbolBits;

    private const int MaxStoredSymbolChars = 256;

    public void AddImport(string? dllStem, string functionName)
    {
        if (string.IsNullOrEmpty(functionName) || functionName.Length > MaxStoredSymbolChars)
        {
            return;
        }

        string? safeDll = dllStem is { Length: > 0 and <= MaxStoredSymbolChars } ? dllStem : null;
        _imports.Add(functionName);
        if (safeDll is not null)
        {
            _imports.Add(string.Concat(safeDll, "!", functionName));
        }

        // Normalize Win32 ANSI/Wide suffix (e.g., CreateProcessW -> CreateProcess).
        if (functionName.Length >= 5)
        {
            char last = functionName[^1];
            char prev = functionName[^2];
            if ((last == 'A' || last == 'W') && prev is >= 'a' and <= 'z')
            {
                string stem = functionName[..^1];
                _imports.Add(stem);
                if (safeDll is not null)
                {
                    _imports.Add(string.Concat(safeDll, "!", stem));
                }
            }
        }

        // Normalize Zw* aliases to Nt* counterparts.
        if (functionName.Length >= 5
            && functionName[0] == 'Z'
            && functionName[1] == 'w'
            && functionName[2] is >= 'A' and <= 'Z')
        {
            string ntAlias = string.Concat("Nt", functionName.AsSpan(2));
            _imports.Add(ntAlias);
        }
    }

    public void AddExport(string exportName)
    {
        if (!string.IsNullOrEmpty(exportName) && exportName.Length <= MaxStoredSymbolChars)
        {
            _exports.Add(exportName);
        }
    }

    public void AddDotNetType(string? ns, string typeName)
    {
        if (string.IsNullOrEmpty(typeName) || typeName.Length > MaxStoredSymbolChars)
        {
            return;
        }

        _dotNetSymbols.Add(typeName);
        if (ns is { Length: > 0 and <= MaxStoredSymbolChars })
        {
            _dotNetSymbols.Add(string.Concat(ns, ".", typeName));
        }
    }

    public void AddDotNetMember(string? parentNs, string parentType, string memberName)
    {
        if (string.IsNullOrEmpty(parentType)
            || string.IsNullOrEmpty(memberName)
            || parentType.Length > MaxStoredSymbolChars
            || memberName.Length > MaxStoredSymbolChars)
        {
            return;
        }

        _dotNetSymbols.Add(string.Concat(parentType, "::", memberName));
        if (parentNs is { Length: > 0 and <= MaxStoredSymbolChars })
        {
            _dotNetSymbols.Add(string.Concat(parentNs, ".", parentType, "::", memberName));
        }
    }

    public bool HasImp(string name) => _imports.Contains(name);

    public bool HasAnyImp(string a, string b) => _imports.Contains(a) || _imports.Contains(b);

    public bool HasAnyImp(string a, string b, string c) =>
        _imports.Contains(a) || _imports.Contains(b) || _imports.Contains(c);

    public bool HasAnyImp(string a, string b, string c, string d) =>
        _imports.Contains(a) || _imports.Contains(b) || _imports.Contains(c) || _imports.Contains(d);

    public bool HasAnyImp(params ReadOnlySpan<string> names)
    {
        for (int i = 0; i < names.Length; i++)
        {
            if (_imports.Contains(names[i]))
            {
                return true;
            }
        }

        return false;
    }

    public bool HasExport(string name) => _exports.Contains(name);

    public bool HasDotNet(string symbol) => _dotNetSymbols.Contains(symbol);

    public bool HasAnyDotNet(params ReadOnlySpan<string> symbols)
    {
        for (int i = 0; i < symbols.Length; i++)
        {
            if (_dotNetSymbols.Contains(symbols[i]))
            {
                return true;
            }
        }

        return false;
    }

    public bool HasLit(StaticLiteralId id) =>
        ByteAhoCorasickMatcher.IsRuleMatched(_rawLiteralBits, (int)id);

    public bool HasAnyLit(StaticLiteralId a, StaticLiteralId b) => HasLit(a) || HasLit(b);

    public bool HasAnyLit(StaticLiteralId a, StaticLiteralId b, StaticLiteralId c) =>
        HasLit(a) || HasLit(b) || HasLit(c);

    public bool HasAnyLit(params ReadOnlySpan<StaticLiteralId> ids)
    {
        for (int i = 0; i < ids.Length; i++)
        {
            if (HasLit(ids[i]))
            {
                return true;
            }
        }

        return false;
    }

    public int CountLit(params ReadOnlySpan<StaticLiteralId> ids)
    {
        int count = 0;
        for (int i = 0; i < ids.Length; i++)
        {
            if (HasLit(ids[i]))
            {
                count++;
            }
        }

        return count;
    }

    public bool HasGo(GoSymbolId id) =>
        ByteAhoCorasickMatcher.IsRuleMatched(_goSymbolBits, (int)id);

    public bool HasAnyGo(GoSymbolId a, GoSymbolId b) => HasGo(a) || HasGo(b);

    public bool HasAnyGo(GoSymbolId a, GoSymbolId b, GoSymbolId c) => HasGo(a) || HasGo(b) || HasGo(c);

    public bool HasFact(StaticFactFlags fact) => (Facts & fact) != 0;

    public bool HasAnomaly(StaticStructuralAnomalies anomaly) => (StructuralFlags & anomaly) != 0;

    public bool HasAllAnomalies(StaticStructuralAnomalies anomalies) =>
        (StructuralFlags & anomalies) == anomalies;
}

/// <summary>
/// Curated catalog of ~150 high-specificity static capability rules mapped to behavioral static
/// capability namespaces, MITRE ATT&amp;CK, MBC, <see cref="StaticCapabilityBits"/>, and Julius v4
/// radar axes. 100% pure .NET 10, zero external files, zero reflection, strictly Native AOT-safe.
/// </summary>
public static class StaticCapabilityRuleCatalog
{
    private static readonly Lazy<ByteAhoCorasickMatcher> s_rawLiteralMatcher = new(BuildRawLiteralMatcher);
    private static readonly Lazy<ByteAhoCorasickMatcher> s_goSymbolMatcher = new(BuildGoSymbolMatcher);
    private static readonly List<StaticCapabilityRuleDefinition> s_rules = BuildRules();

    public static IReadOnlyList<StaticCapabilityRuleDefinition> Rules => s_rules;

    public static int RuleCount => s_rules.Count;

    internal static ByteAhoCorasickMatcher RawLiteralMatcher => s_rawLiteralMatcher.Value;

    internal static ByteAhoCorasickMatcher GoSymbolMatcher => s_goSymbolMatcher.Value;

    internal static void EnsureInitialized()
    {
        _ = s_rawLiteralMatcher.Value;
        _ = s_goSymbolMatcher.Value;
    }

    internal static StaticCapabilityEvaluation Evaluate(StaticEvidenceAccumulator evidence)
    {
        StaticCapabilityBits bits = evidence.ExplicitCapabilityBits;
        StaticStructuralAnomalies addedFlags = StaticStructuralAnomalies.None;
        var hits = new List<StaticCapabilityHit>(16);
        var namespaceSet = new HashSet<string>(StringComparer.Ordinal);
        var attckSet = new HashSet<string>(StringComparer.Ordinal);
        var mbcSet = new HashSet<string>(StringComparer.Ordinal);

        List<StaticCapabilityRuleDefinition> rules = s_rules;
        for (int i = 0; i < rules.Count; i++)
        {
            StaticCapabilityRuleDefinition rule = rules[i];
            if (!rule.Predicate(evidence))
            {
                continue;
            }

            bits |= rule.CapabilityBit;
            addedFlags |= rule.AddedStructuralFlag;
            hits.Add(rule.HitPrototype);
            namespaceSet.Add(rule.Namespace);

            for (int a = 0; a < rule.AttckIds.Count; a++)
            {
                attckSet.Add(rule.AttckIds[a]);
            }

            for (int m = 0; m < rule.MbcIds.Count; m++)
            {
                mbcSet.Add(rule.MbcIds[m]);
            }
        }

        return new StaticCapabilityEvaluation(
            bits,
            addedFlags,
            hits,
            SortSet(namespaceSet),
            SortSet(attckSet),
            SortSet(mbcSet));
    }

    /// <summary>
    /// Synthesizes canonical capability hits from compact Guest Tag 12 bitmasks so Tag 12 hints
    /// carry structured namespaces, ATT&amp;CK IDs, and MBC IDs without re-scanning disk bytes.
    /// </summary>
    internal static StaticCapabilityEvaluation SynthesizeFromBitsAndFlags(
        StaticCapabilityBits bits,
        StaticStructuralAnomalies flags)
    {
        var hits = new List<StaticCapabilityHit>(12);
        var namespaceSet = new HashSet<string>(StringComparer.Ordinal);
        var attckSet = new HashSet<string>(StringComparer.Ordinal);
        var mbcSet = new HashSet<string>(StringComparer.Ordinal);

        void AddHit(
            string id,
            string ns,
            string title,
            string[] attck,
            string[] mbc,
            string? malAxis,
            string? benAxis,
            bool highSpec)
        {
            hits.Add(new StaticCapabilityHit(id, ns, title, attck, mbc, malAxis, benAxis, highSpec));
            namespaceSet.Add(ns);
            for (int i = 0; i < attck.Length; i++)
            {
                attckSet.Add(attck[i]);
            }

            for (int i = 0; i < mbc.Length; i++)
            {
                mbcSet.Add(mbc[i]);
            }
        }

        if ((bits & StaticCapabilityBits.ProcessInjection) != 0)
        {
            AddHit("cap.inject.classic_remote_thread", "host-interaction/process/inject", "Process injection API capability", ["T1055"], ["E1055"], DetectionRadarAxes.Loader, null, true);
        }

        if ((bits & StaticCapabilityBits.LsassAccess) != 0)
        {
            AddHit("cap.cred.lsass_minidump", "credential-access/lsass", "LSASS credential memory access", ["T1003.001"], ["E1003.001"], DetectionRadarAxes.Stealer, null, true);
        }

        if ((bits & StaticCapabilityBits.ShadowCopyInhibit) != 0)
        {
            AddHit("cap.impact.vss_delete", "impact/inhibit-recovery", "Volume Shadow Copy or boot recovery inhibition", ["T1490"], ["E1490"], DetectionRadarAxes.Ransomware, null, true);
        }

        if ((bits & StaticCapabilityBits.AntiDebugOrAntiVm) != 0)
        {
            AddHit("cap.anti.debug_api_basic", "anti-analysis/anti-debugging", "Anti-debugging or anti-VM check", ["T1622", "T1497.001"], ["B0001"], DetectionRadarAxes.Loader, null, false);
        }

        if ((bits & StaticCapabilityBits.ScriptAmsiOrEtwBypass) != 0 || (flags & StaticStructuralAnomalies.ScriptAmsiOrEtwBypass) != 0)
        {
            AddHit("cap.evasion.amsi_patch", "defense-evasion/bypass", "AMSI or ETW telemetry bypass indicator", ["T1562.001"], ["F0004"], DetectionRadarAxes.Loader, null, true);
        }

        if ((bits & StaticCapabilityBits.KeylogHooks) != 0)
        {
            AddHit("cap.collect.keylog_hook", "collection/keylog", "Keyboard input capture hooks", ["T1056.001"], ["F0002"], DetectionRadarAxes.Stealer, null, false);
        }

        if ((bits & StaticCapabilityBits.TokenImpersonation) != 0)
        {
            AddHit("cap.token.impersonation_steal", "host-interaction/token/impersonate", "Access token impersonation or privilege elevation", ["T1134"], ["C0005"], DetectionRadarAxes.Backdoor, null, false);
        }

        if ((bits & StaticCapabilityBits.CredentialAccess) != 0)
        {
            AddHit("cap.cred.dpapi_unprotect", "credential-access/credentials", "Credential store or DPAPI access", ["T1555"], ["C0027"], DetectionRadarAxes.Stealer, null, false);
        }

        if ((bits & StaticCapabilityBits.MemoryExecution) != 0 || (flags & StaticStructuralAnomalies.RwxSection) != 0)
        {
            AddHit("cap.load.memory_rwx_alloc", "load-code/memory", "Executable memory allocation or RWX section", ["T1055"], ["C0007"], DetectionRadarAxes.Loader, null, false);
        }

        if ((bits & StaticCapabilityBits.EmbeddedPePayload) != 0)
        {
            AddHit("cap.load.embedded_pe_payload", "load-code/pe", "Embedded PE payload indicator", ["T1027.009"], ["B0032"], DetectionRadarAxes.Loader, null, true);
        }

        if ((bits & StaticCapabilityBits.PersistenceAutorun) != 0)
        {
            AddHit("cap.persist.registry_run_key", "persistence/autorun", "Autostart persistence capability", ["T1547.001"], ["F0012"], DetectionRadarAxes.Backdoor, null, false);
        }

        if ((bits & StaticCapabilityBits.DefenseEvasion) != 0 || (flags & StaticStructuralAnomalies.PackedHighEntropy) != 0)
        {
            AddHit("cap.anti.packed_high_entropy", "defense-evasion/obfuscation", "Packed or defense-evasion structural indicator", ["T1027.002"], ["F0001"], DetectionRadarAxes.Loader, null, false);
        }

        if ((bits & StaticCapabilityBits.DynamicApiResolve) != 0)
        {
            AddHit("cap.load.dynamic_api_resolve", "load-code/dynamic-api", "Dynamic API resolution", ["T1106"], ["B0023"], null, DetectionRadarAxes.Utility, false);
        }

        if ((bits & StaticCapabilityBits.ServiceControl) != 0)
        {
            AddHit("cap.service.create_start", "host-interaction/service", "Windows service control capability", ["T1543.003"], ["C0016"], null, DetectionRadarAxes.Installer, false);
        }

        if ((bits & StaticCapabilityBits.DriverOrHardwareIo) != 0)
        {
            AddHit("cap.driver.ioctl_comm", "host-interaction/driver", "Driver or hardware IOCTL interface", ["T1014"], ["C0001"], null, DetectionRadarAxes.Utility, false);
        }

        if ((bits & StaticCapabilityBits.HttpClient) != 0)
        {
            AddHit("cap.comm.http_client_win", "communication/http/client", "HTTP client capability", ["T1071.001"], ["C0002"], null, DetectionRadarAxes.Utility, false);
        }

        if ((bits & StaticCapabilityBits.RawSocket) != 0)
        {
            AddHit("cap.comm.raw_socket", "communication/socket", "Raw TCP/UDP socket networking", ["T1095"], ["C0001"], null, DetectionRadarAxes.Utility, false);
        }

        if ((bits & StaticCapabilityBits.CryptoApi) != 0)
        {
            AddHit("cap.impact.crypto_api_win", "impact/crypto", "Cryptographic API usage", ["T1486"], ["C0027"], null, DetectionRadarAxes.Utility, false);
        }

        if ((bits & StaticCapabilityBits.ScreenCapture) != 0)
        {
            AddHit("cap.collect.screen_capture_gdi", "collection/screenshot", "Screen capture capability", ["T1113"], ["E1113"], null, DetectionRadarAxes.Utility, false);
        }

        if ((bits & StaticCapabilityBits.ClipboardAccess) != 0)
        {
            AddHit("cap.collect.clipboard_read", "collection/clipboard", "Clipboard access capability", ["T1115"], ["E1115"], null, DetectionRadarAxes.Utility, false);
        }

        if ((bits & StaticCapabilityBits.FileWrite) != 0)
        {
            AddHit("cap.fs.write_file", "host-interaction/file-system/write", "File write capability", ["T1105"], ["C0052"], null, DetectionRadarAxes.Utility, false);
        }

        if ((bits & StaticCapabilityBits.RegistryWrite) != 0)
        {
            AddHit("cap.reg.write_value", "host-interaction/registry/write", "Registry write capability", ["T1112"], ["C0036"], null, DetectionRadarAxes.Installer, false);
        }

        if ((bits & StaticCapabilityBits.NsisInstaller) != 0)
        {
            AddHit("cap.compiler.nsis_installer", "compiler/installer/nsis", "NSIS installer package", [], [], null, DetectionRadarAxes.Installer, false);
        }

        if ((bits & StaticCapabilityBits.InnoInstaller) != 0)
        {
            AddHit("cap.compiler.inno_installer", "compiler/installer/inno", "Inno Setup installer package", [], [], null, DetectionRadarAxes.Installer, false);
        }

        if ((bits & StaticCapabilityBits.WixOrMsiInstaller) != 0)
        {
            AddHit("cap.compiler.wix_msi_installer", "compiler/installer/wix-msi", "WiX or MSI installer package", [], [], null, DetectionRadarAxes.Installer, false);
        }

        if ((bits & StaticCapabilityBits.GoRuntime) != 0)
        {
            AddHit("cap.compiler.go_runtime", "compiler/runtime/go", "Go runtime executable", [], [], null, DetectionRadarAxes.Developer, false);
        }

        if ((bits & StaticCapabilityBits.DotNetApp) != 0)
        {
            AddHit("cap.compiler.dotnet_assembly", "compiler/runtime/dotnet", ".NET managed assembly", [], [], null, DetectionRadarAxes.Developer, false);
        }

        if ((bits & StaticCapabilityBits.GuiApp) != 0)
        {
            AddHit("cap.ui.gui_subsystem", "host-interaction/gui", "Windows GUI application subsystem", [], [], null, DetectionRadarAxes.Utility, false);
        }

        if ((bits & StaticCapabilityBits.ConsoleApp) != 0)
        {
            AddHit("cap.ui.console_subsystem", "host-interaction/console", "Windows Console application subsystem", [], [], null, DetectionRadarAxes.Developer, false);
        }

        return new StaticCapabilityEvaluation(
            bits,
            StaticStructuralAnomalies.None,
            hits,
            SortSet(namespaceSet),
            SortSet(attckSet),
            SortSet(mbcSet));
    }

    private static List<string> SortSet(HashSet<string> set)
    {
        if (set.Count == 0)
        {
            return [];
        }

        var list = new List<string>(set);
        list.Sort(StringComparer.Ordinal);
        return list;
    }

    private static ByteAhoCorasickMatcher BuildRawLiteralMatcher()
    {
        ByteAhoCorasickMatcher.Builder b = ByteAhoCorasickMatcher.CreateBuilder(ignoreAsciiCase: true);

        void Reg(StaticLiteralId id, string lit, BytePatternEncoding enc = BytePatternEncoding.Both) =>
            b.AddPattern(lit, (int)id, enc);

        Reg(StaticLiteralId.SeDebugPrivilege, "SeDebugPrivilege");
        Reg(StaticLiteralId.SeImpersonatePrivilege, "SeImpersonatePrivilege");
        Reg(StaticLiteralId.SeTcbPrivilege, "SeTcbPrivilege");
        Reg(StaticLiteralId.SeAssignPrimaryTokenPrivilege, "SeAssignPrimaryTokenPrivilege");
        Reg(StaticLiteralId.SeBackupPrivilege, "SeBackupPrivilege");
        Reg(StaticLiteralId.SeLoadDriverPrivilege, "SeLoadDriverPrivilege");
        Reg(StaticLiteralId.PhysicalDrive0, "\\\\.\\PhysicalDrive0");
        Reg(StaticLiteralId.DevicePhysicalMemory, "\\Device\\PhysicalMemory");
        Reg(StaticLiteralId.ZoneIdentifierAds, ":Zone.Identifier");
        Reg(StaticLiteralId.ReflectiveLoader, "ReflectiveLoader", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.AmsiScanBuffer, "AmsiScanBuffer");
        Reg(StaticLiteralId.AmsiInitialize, "AmsiInitialize");
        Reg(StaticLiteralId.AmsiDll, "amsi.dll");
        Reg(StaticLiteralId.AmsiUtils, "AmsiUtils");
        Reg(StaticLiteralId.AmsiInitFailed, "amsiInitFailed");
        Reg(StaticLiteralId.EtwEventWrite, "EtwEventWrite");
        Reg(StaticLiteralId.NtTraceEvent, "NtTraceEvent");
        Reg(StaticLiteralId.AddMpPreference, "Add-MpPreference");
        Reg(StaticLiteralId.SetMpPreference, "Set-MpPreference");
        Reg(StaticLiteralId.DisableRealtimeMonitoring, "DisableRealtimeMonitoring");
        Reg(StaticLiteralId.ExclusionPath, "ExclusionPath");
        Reg(StaticLiteralId.WevtutilCl, "wevtutil cl");
        Reg(StaticLiteralId.WevtutilCl, "wevtutil.exe cl");
        Reg(StaticLiteralId.KnownDllsNtdll, "\\KnownDlls\\ntdll.dll");
        Reg(StaticLiteralId.System32Ntdll, "\\System32\\ntdll.dll");
        Reg(StaticLiteralId.MsSettingsOpenCmd, "ms-settings\\shell\\open\\command");
        Reg(StaticLiteralId.DelegateExecute, "DelegateExecute");
        Reg(StaticLiteralId.FodhelperExe, "fodhelper.exe");
        Reg(StaticLiteralId.MscfileOpenCmd, "mscfile\\shell\\open\\command");
        Reg(StaticLiteralId.NetshAdvfirewall, "netsh advfirewall");
        Reg(StaticLiteralId.FirewallOff, "state off");
        Reg(StaticLiteralId.FwPolicy2, "HNetCfg.FwPolicy2");
        Reg(StaticLiteralId.CurrentVersionRun, "\\CurrentVersion\\Run");
        Reg(StaticLiteralId.CurrentVersionRunOnce, "\\CurrentVersion\\RunOnce");
        Reg(StaticLiteralId.Schtasks, "schtasks");
        Reg(StaticLiteralId.SchtasksCreate, "/create");
        Reg(StaticLiteralId.EventFilter, "__EventFilter");
        Reg(StaticLiteralId.EventConsumer, "__EventConsumer");
        Reg(StaticLiteralId.CommandLineEventConsumer, "CommandLineEventConsumer");
        Reg(StaticLiteralId.FilterToConsumerBinding, "__FilterToConsumerBinding");
        Reg(StaticLiteralId.IfeoPath, "Image File Execution Options");
        Reg(StaticLiteralId.WinlogonPath, "Windows NT\\CurrentVersion\\Winlogon");
        Reg(StaticLiteralId.StartupFolderPath, "\\Start Menu\\Programs\\Startup");
        Reg(StaticLiteralId.InprocServer32, "InprocServer32");
        Reg(StaticLiteralId.AppInitDlls, "AppInit_DLLs");
        Reg(StaticLiteralId.LoadAppInitDlls, "LoadAppInit_DLLs");
        Reg(StaticLiteralId.ControlLsa, "Control\\Lsa");
        Reg(StaticLiteralId.SecurityPackages, "Security Packages");
        Reg(StaticLiteralId.NotificationPackages, "Notification Packages");
        Reg(StaticLiteralId.UserInitMprLogonScript, "UserInitMprLogonScript");
        Reg(StaticLiteralId.ActiveSetupStubPath, "Active Setup\\Installed Components");
        Reg(StaticLiteralId.Vssadmin, "vssadmin");
        Reg(StaticLiteralId.DeleteShadows, "delete shadows");
        Reg(StaticLiteralId.ShadowcopyDelete, "shadowcopy delete");
        Reg(StaticLiteralId.Win32ShadowCopy, "Win32_ShadowCopy");
        Reg(StaticLiteralId.Bcdedit, "bcdedit");
        Reg(StaticLiteralId.RecoveryEnabledNo, "recoveryenabled no");
        Reg(StaticLiteralId.BootStatusPolicyIgnore, "ignoreallfailures");
        Reg(StaticLiteralId.WbadminDeleteCatalog, "wbadmin delete catalog");
        Reg(StaticLiteralId.IvssBackupComponents, "IVssBackupComponents");
        Reg(StaticLiteralId.DeleteSnapshots, "DeleteSnapshots");
        Reg(StaticLiteralId.RansomNoteHint, "README_DECRYPT");
        Reg(StaticLiteralId.RansomNoteHint, "HOW_TO_DECRYPT");
        Reg(StaticLiteralId.RansomNoteHint, "YOUR FILES ARE ENCRYPTED");
        Reg(StaticLiteralId.StratumTcp, "stratum+tcp://", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.StratumSsl, "stratum+ssl://", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.RandomX, "randomx", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.Xmrig, "xmrig", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.MiningSubscribe, "mining.subscribe", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.MiningSubmit, "mining.submit", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.EthSubmitWork, "eth_submitWork", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.CryptoNight, "cryptonight", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.LsassExe, "lsass.exe");
        Reg(StaticLiteralId.ComsvcsDll, "comsvcs.dll");
        Reg(StaticLiteralId.MiniDumpToken, "MiniDump");
        Reg(StaticLiteralId.RegSaveSam, "reg save hklm\\sam");
        Reg(StaticLiteralId.RegSaveSystem, "reg save hklm\\system");
        Reg(StaticLiteralId.RegSaveSecurity, "reg save hklm\\security");
        Reg(StaticLiteralId.BrowserLoginData, "Login Data");
        Reg(StaticLiteralId.BrowserLocalState, "Local State");
        Reg(StaticLiteralId.BrowserWebData, "Web Data");
        Reg(StaticLiteralId.BrowserNetworkCookies, "Network\\Cookies");
        Reg(StaticLiteralId.BrowserOsCrypt, "os_crypt", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.BrowserEncryptedKey, "encrypted_key", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.FirefoxLoginsJson, "logins.json");
        Reg(StaticLiteralId.FirefoxKey4Db, "key4.db");
        Reg(StaticLiteralId.FirefoxCert9Db, "cert9.db");
        Reg(StaticLiteralId.FirefoxCookiesSqlite, "cookies.sqlite");
        Reg(StaticLiteralId.FirefoxNss3Dll, "nss3.dll");
        Reg(StaticLiteralId.FirefoxPk11SdrDecrypt, "PK11SDR_Decrypt", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.WalletDat, "wallet.dat");
        Reg(StaticLiteralId.WalletExodus, "\\Exodus\\exodus.wallet");
        Reg(StaticLiteralId.WalletElectrum, "\\Electrum\\wallets");
        Reg(StaticLiteralId.WalletMetamaskExt, "nkbihfbeogaeaoehlefnkodbefgpgknn", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.WalletAtomic, "\\atomic\\Local Storage");
        Reg(StaticLiteralId.WalletCoinomi, "\\Coinomi\\Coinomi");
        Reg(StaticLiteralId.WalletPhantom, "bfnaelmomeimhlpmgjnjophhpkkoljpa", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.DiscordLevelDb, "Local Storage\\leveldb");
        Reg(StaticLiteralId.TelegramTdata, "Telegram Desktop\\tdata");
        Reg(StaticLiteralId.DiscordTokenPrefix, "dQw4w9WgXcQ", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.TelegramDesktop, "Telegram Desktop");
        Reg(StaticLiteralId.AwsCredentials, ".aws\\credentials");
        Reg(StaticLiteralId.SshIdRsa, ".ssh\\id_rsa");
        Reg(StaticLiteralId.FileZillaRecent, "FileZilla\\recentservers.xml");
        Reg(StaticLiteralId.WinScpKey, "Software\\Martin Prikryl\\WinSCP");
        Reg(StaticLiteralId.NtdsDit, "ntds.dit");
        Reg(StaticLiteralId.Ntdsutil, "ntdsutil");
        Reg(StaticLiteralId.Esentutl, "esentutl");
        Reg(StaticLiteralId.NetshWlanProfile, "wlan show profile");
        Reg(StaticLiteralId.WlanKeyClear, "key=clear");
        Reg(StaticLiteralId.VmwareStr, "VMware");
        Reg(StaticLiteralId.VboxGuestStr, "VBoxGuest");
        Reg(StaticLiteralId.VboxHarddiskStr, "VBOX HARDDISK");
        Reg(StaticLiteralId.QemuHarddiskStr, "QEMU HARDDISK");
        Reg(StaticLiteralId.KvmSigStr, "KVMKVMKVM", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.XenVmmStr, "XenVMMXenVMM", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.SbieDllStr, "SbieDll.dll");
        Reg(StaticLiteralId.Win32ComputerSystem, "Win32_ComputerSystem");
        Reg(StaticLiteralId.Win32Bios, "Win32_BIOS");
        Reg(StaticLiteralId.Win32DiskDrive, "Win32_DiskDrive");
        Reg(StaticLiteralId.ToolWireshark, "wireshark.exe");
        Reg(StaticLiteralId.ToolProcmon, "procmon.exe");
        Reg(StaticLiteralId.ToolX64dbg, "x64dbg.exe");
        Reg(StaticLiteralId.ToolOllydbg, "ollydbg.exe");
        Reg(StaticLiteralId.ToolFiddler, "fiddler.exe");
        Reg(StaticLiteralId.ToolProcessHacker, "processhacker.exe");
        Reg(StaticLiteralId.ToolIda64, "ida64.exe");
        Reg(StaticLiteralId.TelegramApiBot, "api.telegram.org/bot");
        Reg(StaticLiteralId.DiscordWebhook, "discord.com/api/webhooks/");
        Reg(StaticLiteralId.DiscordWebhook, "discordapp.com/api/webhooks/");
        Reg(StaticLiteralId.RfbVncBanner, "RFB 003.", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.Socks5Token, "SOCKS5", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.TunnelChisel, "chisel", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.TunnelFrpc, "frpc.ini", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.TunnelLigolo, "ligolo-ng", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.SmtpMailFrom, "MAIL FROM:", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.SmtpRcptTo, "RCPT TO:", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.Win32Process, "Win32_Process");
        Reg(StaticLiteralId.InvokeWmiMethod, "Invoke-WmiMethod");
        Reg(StaticLiteralId.InvokeCimMethod, "Invoke-CimMethod");
        Reg(StaticLiteralId.NullsoftInst, "NullsoftInst", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.InnoSetupData, "Inno Setup Setup Data", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.InnoRdlPts, "rDlPtS", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.PyInstallerMeipass, "_MEIPASS", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.PyInstallerMeipass, "pyi-windows-manifest-filename", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.AutoItAu3Magic, "AU3!EA06", BytePatternEncoding.Ascii);
        Reg(StaticLiteralId.AutoItAu3Magic, "AutoIt3ExecuteScript");
        Reg(StaticLiteralId.CmdExeLiteral, "cmd.exe");
        Reg(StaticLiteralId.SelfDeletePingDel, "ping 127.0.0.1");
        Reg(StaticLiteralId.ThreadHideFromDebugger, "ThreadHideFromDebugger");
        Reg(StaticLiteralId.WscriptShell, "WScript.Shell");
        Reg(StaticLiteralId.ShellApplication, "Shell.Application");
        Reg(StaticLiteralId.ScheduleService, "Schedule.Service");
        Reg(StaticLiteralId.MscoreeDll, "mscoree.dll");
        Reg(StaticLiteralId.ClrRuntimeHost, "ICLRRuntimeHost");
        Reg(StaticLiteralId.PowershellAutomation, "System.Management.Automation");
        Reg(StaticLiteralId.SqliteOpenStr, "sqlite3_open", BytePatternEncoding.Ascii);

        return b.Build();
    }

    private static ByteAhoCorasickMatcher BuildGoSymbolMatcher()
    {
        ByteAhoCorasickMatcher.Builder b = ByteAhoCorasickMatcher.CreateBuilder(ignoreAsciiCase: false);

        void Reg(GoSymbolId id, string sym) => b.AddPattern(sym, (int)id, BytePatternEncoding.Ascii);

        Reg(GoSymbolId.NetHttp, "net/http.(*Client).");
        Reg(GoSymbolId.NetHttp, "net/http.(*Transport).");
        Reg(GoSymbolId.NetHttp, "net/http.Get");
        Reg(GoSymbolId.NetDial, "net.(*Dialer).Dial");
        Reg(GoSymbolId.NetDial, "net.Dial");
        Reg(GoSymbolId.NetDial, "net.Listen");
        Reg(GoSymbolId.CryptoTls, "crypto/tls.(*Conn).");
        Reg(GoSymbolId.CryptoAes, "crypto/aes.NewCipher");
        Reg(GoSymbolId.CryptoCipher, "crypto/cipher.");
        Reg(GoSymbolId.OsExec, "os/exec.(*Cmd).");
        Reg(GoSymbolId.OsWriteFile, "os.WriteFile");
        Reg(GoSymbolId.OsWriteFile, "os.Create");
        Reg(GoSymbolId.FilepathWalk, "path/filepath.Walk");
        Reg(GoSymbolId.ArchiveZip, "archive/zip.");
        Reg(GoSymbolId.SyscallLazyDll, "syscall.NewLazyDLL");
        Reg(GoSymbolId.SyscallLazyDll, "windows.NewLazySystemDLL");
        Reg(GoSymbolId.SyscallN, "syscall.SyscallN");
        Reg(GoSymbolId.SyscallN, "syscall.Syscall");
        Reg(GoSymbolId.WindowsSysPkg, "golang.org/x/sys/windows.");
        Reg(GoSymbolId.WindowsRegistry, "golang.org/x/sys/windows/registry.");
        Reg(GoSymbolId.WindowsSvc, "golang.org/x/sys/windows/svc.");
        Reg(GoSymbolId.VirtualAllocEx, "VirtualAllocEx");
        Reg(GoSymbolId.WriteProcessMemory, "WriteProcessMemory");
        Reg(GoSymbolId.CreateRemoteThread, "CreateRemoteThread");
        Reg(GoSymbolId.CryptUnprotectData, "CryptUnprotectData");
        Reg(GoSymbolId.MiniDumpWriteDump, "MiniDumpWriteDump");
        Reg(GoSymbolId.NetSmtp, "net/smtp.");
        Reg(GoSymbolId.Socks5Proxy, "socks5");

        return b.Build();
    }

    private static List<StaticCapabilityRuleDefinition> BuildRules()
    {
        var rules = new List<StaticCapabilityRuleDefinition>(152);

        void Add(
            string id,
            string ns,
            string title,
            string[] attck,
            string[] mbc,
            StaticCapabilityBits bit,
            string? malAxis,
            string? benAxis,
            bool highSpec,
            Func<StaticEvidenceAccumulator, bool> predicate,
            StaticStructuralAnomalies addedFlag = StaticStructuralAnomalies.None)
        {
            rules.Add(new StaticCapabilityRuleDefinition(
                id,
                ns,
                title,
                attck,
                mbc,
                bit,
                addedFlag,
                malAxis,
                benAxis,
                highSpec,
                predicate));
        }

        // =========================================================================
        // 1. host-interaction/* (33 rules)
        // =========================================================================

        Add("cap.inject.classic_remote_thread", "host-interaction/process/inject",
            "Classic remote thread process injection",
            ["T1055.001"], ["E1055.001"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnyImp("VirtualAllocEx", "NtAllocateVirtualMemory")
                && ev.HasAnyImp("WriteProcessMemory", "NtWriteVirtualMemory")
                && ev.HasAnyImp("CreateRemoteThread", "CreateRemoteThreadEx", "NtCreateThreadEx", "RtlCreateUserThread"));

        Add("cap.inject.process_hollowing", "host-interaction/process/inject",
            "Process hollowing via unmap and context hijack",
            ["T1055.012"], ["E1055.012"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnyImp("CreateProcess", "CreateProcessInternal")
                && ev.HasAnyImp("NtUnmapViewOfSection", "NtWriteVirtualMemory", "WriteProcessMemory")
                && ev.HasAnyImp("SetThreadContext", "NtSetContextThread")
                && ev.HasAnyImp("ResumeThread", "NtResumeThread"));

        Add("cap.inject.apc_queue", "host-interaction/process/inject",
            "APC or Early-Bird remote thread queue injection",
            ["T1055.004"], ["E1055.004"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnyImp("QueueUserAPC", "NtQueueApcThread", "NtQueueApcThreadEx")
                && ev.HasAnyImp("VirtualAllocEx", "NtAllocateVirtualMemory", "WriteProcessMemory", "NtWriteVirtualMemory"));

        Add("cap.inject.section_mapping", "host-interaction/process/inject",
            "Dual-section mapping cross-process injection",
            ["T1055"], ["E1055"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasImp("NtCreateSection")
                && ev.HasImp("NtMapViewOfSection")
                && ev.HasAnyImp("NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC", "NtQueueApcThread", "CreateRemoteThread"));

        Add("cap.inject.thread_hijack", "host-interaction/process/inject",
            "Remote thread execution context hijacking",
            ["T1055.003"], ["E1055.003"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnyImp("OpenThread", "NtOpenThread")
                && ev.HasAnyImp("SuspendThread", "NtSuspendThread")
                && ev.HasAnyImp("GetThreadContext", "NtGetContextThread")
                && ev.HasAnyImp("SetThreadContext", "NtSetContextThread")
                && ev.HasAnyImp("ResumeThread", "NtResumeThread"));

        Add("cap.inject.setwindowshookex_remote", "host-interaction/process/inject",
            "Global Win32 hook DLL injection",
            ["T1055.001"], ["E1055"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasImp("SetWindowsHookEx")
                && ev.HasAnyImp("LoadLibrary", "LoadLibraryEx")
                && ev.HasImp("GetProcAddress")
                && ev.HasAnyImp("FindWindow", "GetWindowThreadProcessId"));

        Add("cap.inject.nt_native_remote_write", "host-interaction/process/inject",
            "Native NT cross-process memory allocation and write",
            ["T1055"], ["E1055"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasImp("NtOpenProcess")
                && ev.HasImp("NtAllocateVirtualMemory")
                && ev.HasImp("NtWriteVirtualMemory"));

        Add("cap.inject.dotnet_remote_pinvoke", "host-interaction/process/inject",
            ".NET P/Invoke remote process injection",
            ["T1055"], ["E1055"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasFact(StaticFactFlags.FormatIsDotNet)
                && ev.HasFact(StaticFactFlags.DotNetPInvokeInjection));

        Add("cap.inject.go_remote_syscall", "host-interaction/process/inject",
            "Go runtime remote process injection symbols",
            ["T1055"], ["E1055"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasFact(StaticFactFlags.FormatIsGo)
                && ev.HasGo(GoSymbolId.VirtualAllocEx)
                && (ev.HasGo(GoSymbolId.WriteProcessMemory) || ev.HasGo(GoSymbolId.CreateRemoteThread)));

        Add("cap.inject.process_doppelganging", "host-interaction/process/inject",
            "Transacted NTFS or process doppelganging",
            ["T1055.013"], ["E1055"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnyImp("CreateTransaction", "NtCreateTransaction")
                && ev.HasAnyImp("CreateFileTransacted", "NtCreateSection")
                && ev.HasAnyImp("RollbackTransaction", "NtRollbackTransaction", "NtCreateProcessEx"));

        Add("cap.inject.atom_bombing", "host-interaction/process/inject",
            "Global atom table code injection",
            ["T1055"], ["E1055"], StaticCapabilityBits.ProcessInjection,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasImp("GlobalAddAtom")
                && ev.HasAnyImp("NtQueueApcThread", "QueueUserAPC")
                && ev.HasImp("GlobalGetAtomName"));

        Add("cap.inject.fiber_shellcode", "host-interaction/process/inject",
            "Fiber-based local shellcode execution",
            ["T1055"], ["E1055"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasAnyImp("VirtualAlloc", "VirtualProtect", "NtAllocateVirtualMemory")
                && ev.HasImp("ConvertThreadToFiber")
                && ev.HasImp("CreateFiber")
                && ev.HasImp("SwitchToFiber"));

        Add("cap.inject.callback_exec", "host-interaction/process/inject",
            "Win32 callback trampoline execution",
            ["T1055"], ["E1055"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasAnyImp("VirtualAlloc", "VirtualProtect", "NtAllocateVirtualMemory")
                && ev.HasAnyImp("EnumTimeFormats", "CertEnumSystemStore", "EnumDateFormats", "EnumUILanguages")
                && ev.HasAnyImp("RtlMoveMemory", "RtlCopyMemory"));

        Add("cap.token.impersonation_steal", "host-interaction/token/impersonate",
            "Access token duplication and impersonation",
            ["T1134.001"], ["C0005"], StaticCapabilityBits.TokenImpersonation,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => ev.HasAnyImp("OpenProcessToken", "NtOpenProcessToken")
                && ev.HasAnyImp("DuplicateToken", "DuplicateTokenEx", "NtDuplicateToken")
                && ev.HasAnyImp("ImpersonateLoggedOnUser", "SetThreadToken", "CreateProcessWithToken", "CreateProcessAsUser"));

        Add("cap.token.debug_privilege", "host-interaction/token/privilege",
            "SeDebugPrivilege token elevation",
            ["T1134"], ["C0005"], StaticCapabilityBits.TokenImpersonation,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.HasLit(StaticLiteralId.SeDebugPrivilege)
                && ev.HasAnyImp("AdjustTokenPrivileges", "NtAdjustPrivilegesToken", "RtlAdjustPrivilege"));

        Add("cap.token.tcb_impersonate_privilege", "host-interaction/token/privilege",
            "High-privilege system token adjustment",
            ["T1134"], ["C0005"], StaticCapabilityBits.TokenImpersonation,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => ev.HasAnyImp("AdjustTokenPrivileges", "NtAdjustPrivilegesToken")
                && ev.HasAnyLit(
                    StaticLiteralId.SeImpersonatePrivilege,
                    StaticLiteralId.SeTcbPrivilege,
                    StaticLiteralId.SeAssignPrimaryTokenPrivilege,
                    StaticLiteralId.SeBackupPrivilege));

        Add("cap.process.enumerate_snapshot", "host-interaction/process/enumerate",
            "Running process enumeration",
            ["T1057"], ["C0017"], StaticCapabilityBits.None,
            null, DetectionRadarAxes.Utility, false,
            static ev => (ev.HasImp("CreateToolhelp32Snapshot") && ev.HasAnyImp("Process32First", "Process32Next"))
                || ev.HasAnyImp("EnumProcesses", "WTSEnumerateProcesses", "NtQuerySystemInformation")
                || ev.HasDotNet("Process::GetProcesses"));

        Add("cap.process.create_native", "host-interaction/process/create",
            "Child process execution",
            ["T1106"], ["C0017"], StaticCapabilityBits.None,
            null, DetectionRadarAxes.Utility, false,
            static ev => ev.HasAnyImp("CreateProcess", "CreateProcessAsUser", "ShellExecute", "ShellExecuteEx", "WinExec")
                || ev.HasDotNet("Process::Start")
                || ev.HasGo(GoSymbolId.OsExec));

        Add("cap.process.terminate", "host-interaction/process/terminate",
            "Process termination capability",
            ["T1489"], ["C0018"], StaticCapabilityBits.None,
            null, DetectionRadarAxes.Utility, false,
            static ev => (ev.HasImp("OpenProcess") && ev.HasImp("TerminateProcess"))
                || ev.HasImp("NtTerminateProcess")
                || ev.HasDotNet("Process::Kill"));

        Add("cap.service.create_start", "host-interaction/service/create",
            "Windows service installation and start",
            ["T1543.003"], ["C0016"], StaticCapabilityBits.ServiceControl,
            null, DetectionRadarAxes.Installer, false,
            static ev => (ev.HasImp("OpenSCManager") && ev.HasAnyImp("CreateService", "StartService"))
                || ev.HasGo(GoSymbolId.WindowsSvc));

        Add("cap.service.modify_control", "host-interaction/service/modify",
            "Windows service control or reconfiguration",
            ["T1569.002"], ["C0016"], StaticCapabilityBits.ServiceControl,
            null, DetectionRadarAxes.Utility, false,
            static ev => ev.HasImp("OpenSCManager")
                && ev.HasImp("OpenService")
                && ev.HasAnyImp("ControlService", "ChangeServiceConfig", "ChangeServiceConfig2", "DeleteService"));

        Add("cap.driver.ioctl_comm", "host-interaction/driver/ioctl",
            "Kernel driver or hardware IOCTL interface",
            ["T1014"], ["C0001"], StaticCapabilityBits.DriverOrHardwareIo,
            null, DetectionRadarAxes.Utility, false,
            static ev => ev.HasImp("DeviceIoControl")
                && (ev.HasAnyImp("SetupDiGetClassDevs", "SetupDiEnumDeviceInterfaces", "CM_Get_Device_ID")
                    || ev.HasLit(StaticLiteralId.PhysicalDrive0)));

        Add("cap.driver.load_nt", "host-interaction/driver/load",
            "Dynamic kernel driver loading",
            ["T1068"], ["E1068"], StaticCapabilityBits.DriverOrHardwareIo,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => ev.HasImp("NtLoadDriver")
                || (ev.HasLit(StaticLiteralId.SeLoadDriverPrivilege) && ev.HasAnyImp("CreateService", "AdjustTokenPrivileges")));

        Add("cap.driver.byovd_physmem", "host-interaction/driver/physmem",
            "Physical memory device mapping access",
            ["T1068"], ["E1068"], StaticCapabilityBits.DriverOrHardwareIo,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => ev.HasLit(StaticLiteralId.DevicePhysicalMemory));

        Add("cap.fs.write_file", "host-interaction/file-system/write",
            "File creation and write capability",
            ["T1105"], ["C0052"], StaticCapabilityBits.FileWrite,
            null, DetectionRadarAxes.Utility, false,
            static ev => (ev.HasImp("CreateFile") && ev.HasImp("WriteFile"))
                || ev.HasAnyDotNet("File::WriteAllBytes", "File::WriteAllText", "File::Create", "FileStream::Write")
                || ev.HasGo(GoSymbolId.OsWriteFile));

        Add("cap.fs.enumerate_recursive", "host-interaction/file-system/enumerate",
            "Filesystem directory traversal",
            ["T1083"], ["C0049"], StaticCapabilityBits.None,
            null, DetectionRadarAxes.Utility, false,
            static ev => (ev.HasAnyImp("FindFirstFile", "FindFirstFileEx") && ev.HasImp("FindNextFile"))
                || ev.HasAnyDotNet("Directory::GetFiles", "Directory::EnumerateFiles", "DirectoryInfo::GetFiles")
                || ev.HasGo(GoSymbolId.FilepathWalk));

        Add("cap.fs.delete_or_wipe", "host-interaction/file-system/delete",
            "File deletion or deferred removal",
            ["T1070.004"], ["C0047"], StaticCapabilityBits.FileWrite,
            null, DetectionRadarAxes.Utility, false,
            static ev => (ev.HasImp("DeleteFile") && ev.HasAnyImp("MoveFileEx", "SetFileAttributes"))
                || ev.HasDotNet("File::Delete"));

        Add("cap.fs.timestomp", "host-interaction/file-system/metadata",
            "File timestamp modification",
            ["T1070.006"], ["E1070.006"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasImp("SetFileTime") && ev.HasImp("GetFileTime") && ev.HasImp("CreateFile"));

        Add("cap.fs.alternate_data_stream", "host-interaction/file-system/ads",
            "NTFS Alternate Data Stream manipulation",
            ["T1564.004"], ["E1564.004"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasLit(StaticLiteralId.ZoneIdentifierAds)
                || ev.HasAnyImp("FindFirstStream", "BackupWrite"));

        Add("cap.reg.write_value", "host-interaction/registry/write",
            "Windows Registry key creation or value write",
            ["T1112"], ["C0036"], StaticCapabilityBits.RegistryWrite,
            null, DetectionRadarAxes.Installer, false,
            static ev => (ev.HasAnyImp("RegCreateKeyEx", "RegOpenKeyEx", "RegCreateKey") && ev.HasAnyImp("RegSetValueEx", "RegSetKeyValue", "NtSetValueKey"))
                || ev.HasAnyDotNet("RegistryKey::SetValue", "Registry::SetValue")
                || ev.HasGo(GoSymbolId.WindowsRegistry));

        Add("cap.reg.delete_key", "host-interaction/registry/delete",
            "Windows Registry key or value deletion",
            ["T1112"], ["C0036"], StaticCapabilityBits.RegistryWrite,
            null, DetectionRadarAxes.Installer, false,
            static ev => ev.HasAnyImp("RegDeleteKey", "RegDeleteKeyEx", "RegDeleteValue", "RegDeleteTree")
                || ev.HasAnyDotNet("RegistryKey::DeleteValue", "RegistryKey::DeleteSubKey"));

        Add("cap.ui.gui_subsystem", "host-interaction/gui",
            "Windows GUI application subsystem",
            [], [], StaticCapabilityBits.GuiApp,
            null, DetectionRadarAxes.Utility, false,
            static ev => ev.HasFact(StaticFactFlags.SubsystemGui));

        Add("cap.ui.console_subsystem", "host-interaction/console",
            "Windows Console application subsystem",
            [], [], StaticCapabilityBits.ConsoleApp,
            null, DetectionRadarAxes.Developer, false,
            static ev => ev.HasFact(StaticFactFlags.SubsystemConsole));

        // =========================================================================
        // 2. load-code/* (14 rules)
        // =========================================================================

        Add("cap.load.dynamic_api_resolve", "load-code/dynamic-api",
            "Dynamic library loading and API resolution",
            ["T1106"], ["B0023"], StaticCapabilityBits.DynamicApiResolve,
            null, DetectionRadarAxes.Utility, false,
            static ev => (ev.HasAnyImp("LoadLibrary", "LoadLibraryEx", "GetModuleHandle", "LdrLoadDll")
                    && ev.HasAnyImp("GetProcAddress", "LdrGetProcedureAddress"))
                || ev.HasImp("LdrGetProcedureAddress"));

        Add("cap.load.memory_rwx_alloc", "load-code/memory",
            "Dynamic virtual memory allocation and protection change",
            ["T1055"], ["C0007"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasAnyImp("VirtualAlloc", "VirtualAllocEx", "NtAllocateVirtualMemory")
                && ev.HasAnyImp("VirtualProtect", "VirtualProtectEx", "NtProtectVirtualMemory"));

        Add("cap.load.dotnet_assembly_load", "load-code/dotnet",
            ".NET in-memory assembly loading",
            ["T1620"], ["E1055"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasFact(StaticFactFlags.FormatIsDotNet)
                && ev.HasAnyDotNet("Assembly::Load", "AppDomain::Load", "AssemblyLoadContext::LoadFromStream"));

        Add("cap.load.dotnet_dynamic_emit", "load-code/dotnet",
            ".NET runtime IL emission or code compilation",
            ["T1027.004"], ["E1027"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasFact(StaticFactFlags.FormatIsDotNet)
                && ev.HasAnyDotNet("System.Reflection.Emit.AssemblyBuilder", "System.Reflection.Emit.DynamicMethod", "Microsoft.CSharp.CSharpCodeProvider", "CodeDomProvider::CompileAssemblyFromSource"));

        Add("cap.load.dotnet_marshal_delegate", "load-code/dotnet",
            ".NET delegate marshaling for native shellcode execution",
            ["T1620"], ["E1055"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasFact(StaticFactFlags.FormatIsDotNet)
                && ev.HasDotNet("Marshal::GetDelegateForFunctionPointer")
                && ev.HasAnyImp("VirtualAlloc", "VirtualProtect", "NtAllocateVirtualMemory"));

        Add("cap.load.clr_hosting_unmanaged", "load-code/dotnet",
            "Unmanaged CLR hosting for in-memory .NET payload execution",
            ["T1620"], ["E1055"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => !ev.HasFact(StaticFactFlags.FormatIsDotNet)
                && (ev.HasAnyImp("CLRCreateInstance", "CorBindToRuntimeEx")
                    || (ev.HasLit(StaticLiteralId.MscoreeDll) && ev.HasLit(StaticLiteralId.ClrRuntimeHost))));

        Add("cap.load.embedded_pe_payload", "load-code/pe",
            "Embedded PE executable payload detected",
            ["T1027.009"], ["B0032"], StaticCapabilityBits.EmbeddedPePayload,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasFact(StaticFactFlags.EmbeddedPeDetected));

        Add("cap.load.reflective_loader", "load-code/pe",
            "Reflective DLL loader indicators",
            ["T1620"], ["E1620"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasFact(StaticFactFlags.ReflectiveLoaderExport)
                || ev.HasLit(StaticLiteralId.ReflectiveLoader));

        Add("cap.load.resource_extraction", "load-code/resource",
            "PE embedded resource extraction",
            ["T1027.009"], ["B0032"], StaticCapabilityBits.None,
            null, DetectionRadarAxes.Installer, false,
            static ev => ev.HasAnyImp("FindResource", "FindResourceEx")
                && ev.HasImp("LoadResource")
                && ev.HasImp("LockResource"));

        Add("cap.load.com_object_create", "load-code/com",
            "COM object instantiation",
            ["T1559.001"], ["C0015"], StaticCapabilityBits.None,
            null, DetectionRadarAxes.Office, false,
            static ev => ev.HasAnyImp("CoInitialize", "CoInitializeEx") && ev.HasImp("CoCreateInstance"));

        Add("cap.load.powershell_automation", "load-code/script",
            "Hosted PowerShell automation runspace",
            ["T1059.001"], ["E1059.001"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasLit(StaticLiteralId.PowershellAutomation)
                || ev.HasAnyDotNet("System.Management.Automation.PowerShell", "System.Management.Automation.Runspaces.RunspaceFactory"));

        Add("cap.load.go_dll_syscall", "load-code/go",
            "Go dynamic Windows DLL and SyscallN invocation",
            ["T1106"], ["B0023"], StaticCapabilityBits.DynamicApiResolve,
            null, DetectionRadarAxes.Developer, false,
            static ev => ev.HasFact(StaticFactFlags.FormatIsGo)
                && ev.HasGo(GoSymbolId.SyscallLazyDll)
                && ev.HasGo(GoSymbolId.SyscallN));

        Add("cap.load.script_dotnet_reflect", "load-code/script",
            "Script-driven in-memory .NET reflection or Add-Type",
            ["T1620"], ["E1059.001"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasFact(StaticFactFlags.ScriptDotNetReflection));

        Add("cap.load.heap_exec_create", "load-code/memory",
            "Executable heap allocation",
            ["T1055"], ["C0007"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasImp("HeapCreate") && ev.HasImp("HeapAlloc") && ev.HasImp("VirtualProtect"));

        // =========================================================================
        // 3. anti-analysis/* (16 rules)
        // =========================================================================

        Add("cap.anti.debug_api_basic", "anti-analysis/anti-debugging",
            "Debugger presence detection APIs",
            ["T1622"], ["B0001"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, false,
            static ev => (ev.HasImp("IsDebuggerPresent") && ev.HasAnyImp("CheckRemoteDebuggerPresent", "NtQueryInformationProcess"))
                || (ev.HasImp("CheckRemoteDebuggerPresent") && ev.HasImp("NtQueryInformationProcess")));

        Add("cap.anti.debug_thread_hide", "anti-analysis/anti-debugging",
            "Hide thread from debugger via NtSetInformationThread",
            ["T1622"], ["B0001.008"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasLit(StaticLiteralId.ThreadHideFromDebugger)
                || (ev.HasImp("NtSetInformationThread") && ev.HasAnyImp("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess")));

        Add("cap.anti.debug_veh_guard", "anti-analysis/anti-debugging",
            "Vectored exception or hardware breakpoint trap",
            ["T1622"], ["B0001.006"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, true,
            static ev => !ev.HasFact(StaticFactFlags.FormatIsGo)
                && ev.HasImp("AddVectoredExceptionHandler")
                && (ev.HasAnyImp("NtContinue", "ZwContinue")
                    || (ev.HasImp("GetThreadContext") && ev.HasImp("SetThreadContext"))));

        Add("cap.anti.debug_timing_check", "anti-analysis/anti-debugging",
            "High-resolution execution timing evasion",
            ["T1497.003"], ["B0003"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasImp("QueryPerformanceCounter")
                && ev.HasAnyImp("GetTickCount", "GetTickCount64")
                && ev.HasAnyImp("Sleep", "SleepEx", "NtDelayExecution")
                && ev.HasAnyImp("IsDebuggerPresent", "CheckRemoteDebuggerPresent"));

        Add("cap.anti.vm_hypervisor_strings", "anti-analysis/anti-vm",
            "Hypervisor or sandbox vendor artifact strings",
            ["T1497.001"], ["B0009"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.CountLit(
                StaticLiteralId.VmwareStr,
                StaticLiteralId.VboxGuestStr,
                StaticLiteralId.VboxHarddiskStr,
                StaticLiteralId.QemuHarddiskStr,
                StaticLiteralId.KvmSigStr,
                StaticLiteralId.XenVmmStr,
                StaticLiteralId.SbieDllStr) >= 2);

        Add("cap.anti.vm_wmi_hardware_probe", "anti-analysis/anti-vm",
            "WMI hardware and BIOS virtualization probe",
            ["T1497.001"], ["B0009.007"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasLit(StaticLiteralId.Win32ComputerSystem)
                && ev.HasAnyLit(StaticLiteralId.Win32Bios, StaticLiteralId.Win32DiskDrive));

        Add("cap.anti.sandbox_tool_check", "anti-analysis/anti-sandbox",
            "Analysis tool process name enumeration",
            ["T1497.001"], ["B0007"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.CountLit(
                StaticLiteralId.ToolWireshark,
                StaticLiteralId.ToolProcmon,
                StaticLiteralId.ToolX64dbg,
                StaticLiteralId.ToolOllydbg,
                StaticLiteralId.ToolFiddler,
                StaticLiteralId.ToolProcessHacker,
                StaticLiteralId.ToolIda64) >= 2);

        Add("cap.anti.sandbox_user_activity", "anti-analysis/anti-sandbox",
            "User input and cursor movement sandbox check",
            ["T1497.002"], ["B0007"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasImp("GetLastInputInfo") && ev.HasImp("GetCursorPos") && ev.HasAnyImp("GetTickCount", "GetTickCount64"));

        Add("cap.anti.sandbox_env_probe", "anti-analysis/anti-sandbox",
            "Hardware capacity anti-sandbox profiling",
            ["T1497.001"], ["B0007"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasImp("GlobalMemoryStatusEx")
                && ev.HasImp("GetDiskFreeSpaceEx")
                && ev.HasImp("GetSystemInfo")
                && ev.HasAnyImp("IsDebuggerPresent", "CheckRemoteDebuggerPresent"));

        Add("cap.anti.packed_section_names", "anti-analysis/packer",
            "Known packer or protector PE section names",
            ["T1027.002"], ["F0001"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.SuspiciousSectionName));

        Add("cap.anti.packed_high_entropy", "anti-analysis/packer",
            "High-entropy packed code with sparse imports",
            ["T1027.002"], ["F0001"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasAllAnomalies(StaticStructuralAnomalies.PackedHighEntropy | StaticStructuralAnomalies.SparseImports));

        Add("cap.anti.tls_callback_early", "anti-analysis/anti-debugging",
            "PE TLS callback paired with packed or sparse binary structure",
            ["T1055"], ["B0001.028"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.TlsCallbacks)
                && (ev.HasAnomaly(StaticStructuralAnomalies.PackedHighEntropy)
                    || ev.HasAnomaly(StaticStructuralAnomalies.RwxSection)
                    || ev.HasAnomaly(StaticStructuralAnomalies.SuspiciousSectionName)
                    || ev.HasAnomaly(StaticStructuralAnomalies.SparseImports)));

        Add("cap.anti.dotnet_obfuscated", "anti-analysis/obfuscation",
            ".NET metadata obfuscated type and method names",
            ["T1027"], ["F0006"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.DotNetObfuscatedNames));

        Add("cap.anti.tier2_peb_walk", "anti-analysis/shellcode",
            "Tier-2 opcode direct PEB/LDR traversal",
            ["T1106"], ["B0023"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.Tier2PebAccess));

        Add("cap.anti.tier2_antidebug_insn", "anti-analysis/anti-debugging",
            "Tier-2 anti-debug or VM-exit timing instruction cluster",
            ["T1622"], ["B0001"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.Tier2AntiDebugInsn));

        Add("cap.anti.sleep_obfuscation", "anti-analysis/anti-sandbox",
            "Timer-queue or context-based sleep obfuscation",
            ["T1497.003"], ["B0003"], StaticCapabilityBits.AntiDebugOrAntiVm,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => ev.HasImp("CreateTimerQueueTimer")
                && ev.HasAnyImp("VirtualProtect", "NtProtectVirtualMemory")
                && ev.HasAnyImp("NtContinue", "RtlCaptureContext", "SystemFunction032"));

        // =========================================================================
        // 4. credential-access/* (16 rules)
        // =========================================================================

        Add("cap.cred.lsass_minidump", "credential-access/lsass",
            "LSASS process memory dump via MiniDumpWriteDump",
            ["T1003.001"], ["E1003.001"], StaticCapabilityBits.LsassAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => (ev.HasImp("MiniDumpWriteDump") || ev.HasGo(GoSymbolId.MiniDumpWriteDump))
                && (ev.HasLit(StaticLiteralId.LsassExe) || ev.HasLit(StaticLiteralId.SeDebugPrivilege)));

        Add("cap.cred.lsass_open_read", "credential-access/lsass",
            "LSASS process handle open and memory read",
            ["T1003.001"], ["E1003.001"], StaticCapabilityBits.LsassAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.HasLit(StaticLiteralId.LsassExe)
                && ev.HasAnyImp("OpenProcess", "NtOpenProcess")
                && ev.HasAnyImp("ReadProcessMemory", "NtReadVirtualMemory", "MiniDumpWriteDump"));

        Add("cap.cred.lsass_comsvcs_dump", "credential-access/lsass",
            "LSASS dump via comsvcs.dll MiniDump export",
            ["T1003.001"], ["E1003.001"], StaticCapabilityBits.LsassAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.HasLit(StaticLiteralId.ComsvcsDll) && ev.HasLit(StaticLiteralId.MiniDumpToken));

        Add("cap.cred.sam_lsa_hive_dump", "credential-access/sam",
            "SAM, SECURITY, or SYSTEM registry hive export",
            ["T1003.002"], ["E1003.002"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, false,
            static ev => ev.HasAnyImp("RegSaveKey", "RegSaveKeyEx")
                || ev.HasAnyLit(StaticLiteralId.RegSaveSam, StaticLiteralId.RegSaveSystem, StaticLiteralId.RegSaveSecurity));

        Add("cap.cred.dpapi_browser_unprotect", "credential-access/dpapi",
            "Windows DPAPI decryption targeting browser or credential stores",
            ["T1555.003"], ["C0027"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => (ev.HasImp("CryptUnprotectData") || ev.HasDotNet("ProtectedData::Unprotect") || ev.HasGo(GoSymbolId.CryptUnprotectData))
                && ev.HasAnyLit(
                    StaticLiteralId.BrowserLoginData,
                    StaticLiteralId.BrowserLocalState,
                    StaticLiteralId.BrowserWebData,
                    StaticLiteralId.BrowserNetworkCookies,
                    StaticLiteralId.BrowserEncryptedKey));

        Add("cap.cred.dpapi_api_general", "credential-access/dpapi",
            "Windows DPAPI secret unprotection API",
            ["T1555"], ["C0027"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, false,
            static ev => ev.HasImp("CryptUnprotectData")
                || ev.HasDotNet("ProtectedData::Unprotect")
                || ev.HasGo(GoSymbolId.CryptUnprotectData));

        Add("cap.cred.browser_chromium_db", "credential-access/browser",
            "Chromium browser password, cookie, and key database targeting",
            ["T1555.003"], ["E1555"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.CountLit(
                StaticLiteralId.BrowserLoginData,
                StaticLiteralId.BrowserLocalState,
                StaticLiteralId.BrowserWebData,
                StaticLiteralId.BrowserNetworkCookies,
                StaticLiteralId.BrowserOsCrypt,
                StaticLiteralId.BrowserEncryptedKey) >= 2);

        Add("cap.cred.browser_firefox_db", "credential-access/browser",
            "Firefox credential and NSS decryption store targeting",
            ["T1555.003"], ["E1555"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.CountLit(
                StaticLiteralId.FirefoxLoginsJson,
                StaticLiteralId.FirefoxKey4Db,
                StaticLiteralId.FirefoxCert9Db,
                StaticLiteralId.FirefoxCookiesSqlite,
                StaticLiteralId.FirefoxNss3Dll,
                StaticLiteralId.FirefoxPk11SdrDecrypt) >= 2);

        Add("cap.cred.windows_vault_enum", "credential-access/vault",
            "Windows Credential Manager or Vault enumeration",
            ["T1555.004"], ["E1555"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, false,
            static ev => ev.HasAnyImp("CredEnumerate", "VaultEnumerateItems", "VaultGetItem", "VaultOpenVault"));

        Add("cap.cred.crypto_wallet_paths", "credential-access/wallet",
            "Cryptocurrency wallet file and extension targeting",
            ["T1552.001"], ["E1552"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.CountLit(
                StaticLiteralId.WalletDat,
                StaticLiteralId.WalletExodus,
                StaticLiteralId.WalletElectrum,
                StaticLiteralId.WalletMetamaskExt,
                StaticLiteralId.WalletAtomic,
                StaticLiteralId.WalletCoinomi,
                StaticLiteralId.WalletPhantom) >= 2);

        Add("cap.cred.messenger_token_paths", "credential-access/session-token",
            "Messaging client session and token harvesting",
            ["T1528"], ["E1528"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.CountLit(
                StaticLiteralId.DiscordLevelDb,
                StaticLiteralId.TelegramTdata,
                StaticLiteralId.DiscordTokenPrefix,
                StaticLiteralId.TelegramDesktop) >= 2);

        Add("cap.cred.ssh_cloud_keys", "credential-access/private-keys",
            "SSH, cloud CLI, or FTP credential store targeting",
            ["T1552.001"], ["E1552"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.CountLit(
                StaticLiteralId.AwsCredentials,
                StaticLiteralId.SshIdRsa,
                StaticLiteralId.FileZillaRecent,
                StaticLiteralId.WinScpKey) >= 2);

        Add("cap.cred.kerberos_lsa_enum", "credential-access/kerberos",
            "LSA authentication package or Kerberos ticket query",
            ["T1558"], ["E1558"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.HasImp("LsaCallAuthenticationPackage")
                && ev.HasAnyImp("LsaConnectUntrusted", "LsaLookupAuthenticationPackage"));

        Add("cap.cred.ntds_dit_access", "credential-access/ntds",
            "Active Directory NTDS.dit database extraction",
            ["T1003.003"], ["E1003.003"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.HasLit(StaticLiteralId.NtdsDit)
                && ev.HasAnyLit(StaticLiteralId.Ntdsutil, StaticLiteralId.Vssadmin, StaticLiteralId.Esentutl));

        Add("cap.cred.wifi_wlan_extract", "credential-access/wifi",
            "Saved Wi-Fi profile password extraction",
            ["T1555"], ["E1555"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, false,
            static ev => (ev.HasImp("WlanGetProfile") && ev.HasImp("WlanEnumInterfaces"))
                || (ev.HasLit(StaticLiteralId.NetshWlanProfile) && ev.HasLit(StaticLiteralId.WlanKeyClear)));

        Add("cap.cred.stealer_sqlite_dpapi", "credential-access/browser",
            "Combined SQLite database query with DPAPI decryption",
            ["T1555.003"], ["E1555"], StaticCapabilityBits.CredentialAccess,
            DetectionRadarAxes.Stealer, null, false,
            static ev => (ev.HasLit(StaticLiteralId.SqliteOpenStr) || ev.HasDotNet("System.Data.SQLite.SQLiteConnection"))
                && (ev.HasImp("CryptUnprotectData") || ev.HasDotNet("ProtectedData::Unprotect")));

        // =========================================================================
        // 5. collection/* (10 rules)
        // =========================================================================

        Add("cap.collect.keylog_hook", "collection/keylog",
            "Low-level keyboard hook keylogging",
            ["T1056.001"], ["F0002"], StaticCapabilityBits.KeylogHooks,
            DetectionRadarAxes.Stealer, null, false,
            static ev => ev.HasImp("SetWindowsHookEx")
                && ev.HasAnyImp("GetForegroundWindow", "GetWindowText", "ToUnicode", "ToAscii", "GetKeyState", "GetKeyboardState"));

        Add("cap.collect.keylog_async_poll", "collection/keylog",
            "Keystroke polling via GetAsyncKeyState",
            ["T1056.001"], ["F0002"], StaticCapabilityBits.KeylogHooks,
            DetectionRadarAxes.Stealer, null, false,
            static ev => ev.HasImp("GetAsyncKeyState")
                && ev.HasAnyImp("GetForegroundWindow", "GetWindowText", "GetKeyState", "MapVirtualKey", "ToUnicode"));

        Add("cap.collect.keylog_rawinput", "collection/keylog",
            "Raw Input HID keyboard capture",
            ["T1056.001"], ["F0002"], StaticCapabilityBits.KeylogHooks,
            DetectionRadarAxes.Stealer, null, false,
            static ev => ev.HasImp("RegisterRawInputDevices") && ev.HasImp("GetRawInputData"));

        Add("cap.collect.screen_capture_gdi", "collection/screenshot",
            "GDI desktop screen capture",
            ["T1113"], ["E1113"], StaticCapabilityBits.ScreenCapture,
            null, DetectionRadarAxes.Utility, false,
            static ev => (ev.HasAnyImp("GetDC", "GetWindowDC")
                    && ev.HasImp("CreateCompatibleDC")
                    && ev.HasImp("CreateCompatibleBitmap")
                    && ev.HasImp("BitBlt"))
                || ev.HasDotNet("Graphics::CopyFromScreen"));

        Add("cap.collect.screen_capture_dxgi", "collection/screenshot",
            "DXGI desktop duplication capture",
            ["T1113"], ["E1113"], StaticCapabilityBits.ScreenCapture,
            null, DetectionRadarAxes.Utility, false,
            static ev => ev.HasAnyImp("CreateDXGIFactory1", "CreateDXGIFactory") && ev.HasImp("D3D11CreateDevice"));

        Add("cap.collect.clipboard_monitor", "collection/clipboard",
            "Clipboard monitoring or replacement",
            ["T1115"], ["E1115"], StaticCapabilityBits.ClipboardAccess,
            DetectionRadarAxes.Stealer, null, false,
            static ev => ev.HasImp("OpenClipboard")
                && ev.HasImp("GetClipboardData")
                && ev.HasAnyImp("AddClipboardFormatListener", "SetClipboardViewer", "SetClipboardData"));

        Add("cap.collect.clipboard_read", "collection/clipboard",
            "Clipboard content read access",
            ["T1115"], ["E1115"], StaticCapabilityBits.ClipboardAccess,
            null, DetectionRadarAxes.Utility, false,
            static ev => (ev.HasImp("OpenClipboard") && ev.HasImp("GetClipboardData"))
                || ev.HasAnyDotNet("Clipboard::GetText", "Clipboard::GetDataObject"));

        Add("cap.collect.audio_capture", "collection/audio",
            "Microphone audio capture",
            ["T1123"], ["E1123"], StaticCapabilityBits.None,
            DetectionRadarAxes.Backdoor, null, false,
            static ev => ev.HasImp("waveInOpen") && ev.HasImp("waveInStart"));

        Add("cap.collect.archive_zip", "collection/archive",
            "Archive or compression staging",
            ["T1560"], ["C0024"], StaticCapabilityBits.ArchiveOrCompression,
            null, DetectionRadarAxes.Utility, false,
            static ev => ev.HasAnyDotNet("System.IO.Compression.ZipArchive", "System.IO.Compression.GZipStream", "System.IO.Compression.ZipFile")
                || ev.HasGo(GoSymbolId.ArchiveZip)
                || ev.HasAnyImp("RtlCompressBuffer", "FCICreate"));

        Add("cap.collect.webcam_capture", "collection/video",
            "Video or webcam capture API",
            ["T1125"], ["E1125"], StaticCapabilityBits.None,
            DetectionRadarAxes.Backdoor, null, false,
            static ev => ev.HasAnyImp("capCreateCaptureWindow", "MFEnumDeviceSources"));

        // =========================================================================
        // 6. defense-evasion/* (16 rules)
        // =========================================================================

        Add("cap.evasion.amsi_patch", "defense-evasion/bypass",
            "In-memory AMSI bypass or patching",
            ["T1562.001"], ["F0004"], StaticCapabilityBits.ScriptAmsiOrEtwBypass,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.ScriptAmsiOrEtwBypass)
                || (ev.HasAnyLit(StaticLiteralId.AmsiScanBuffer, StaticLiteralId.AmsiInitialize)
                    && (ev.HasAnyImp("VirtualProtect", "NtProtectVirtualMemory", "WriteProcessMemory")
                        || ev.HasAnyLit(StaticLiteralId.AmsiInitFailed, StaticLiteralId.AmsiUtils)))
                || (ev.HasLit(StaticLiteralId.AmsiUtils) && ev.HasLit(StaticLiteralId.AmsiInitFailed)),
            StaticStructuralAnomalies.ScriptAmsiOrEtwBypass);

        Add("cap.evasion.etw_patch", "defense-evasion/bypass",
            "In-memory ETW telemetry blinding",
            ["T1562.006"], ["F0004"], StaticCapabilityBits.ScriptAmsiOrEtwBypass,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnyLit(StaticLiteralId.EtwEventWrite, StaticLiteralId.NtTraceEvent)
                && ev.HasAnyImp("GetProcAddress", "LdrGetProcedureAddress")
                && ev.HasAnyImp("VirtualProtect", "NtProtectVirtualMemory", "WriteProcessMemory", "NtWriteVirtualMemory"),
            StaticStructuralAnomalies.ScriptAmsiOrEtwBypass);

        Add("cap.evasion.defender_tamper", "defense-evasion/disable-av",
            "Windows Defender exclusion or real-time protection tampering",
            ["T1562.001"], ["F0004"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnyLit(StaticLiteralId.AddMpPreference, StaticLiteralId.SetMpPreference)
                && ev.HasAnyLit(StaticLiteralId.DisableRealtimeMonitoring, StaticLiteralId.ExclusionPath));

        Add("cap.evasion.eventlog_clear", "defense-evasion/indicator-removal",
            "Windows Event Log clearing",
            ["T1070.001"], ["E1070.001"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Ransomware, null, true,
            static ev => ev.HasAnyImp("ClearEventLog", "EvtClearLog") || ev.HasLit(StaticLiteralId.WevtutilCl));

        Add("cap.evasion.ntdll_unhook", "defense-evasion/unhook",
            "User-mode NTDLL unhooking from KnownDlls or System32",
            ["T1562.001"], ["F0004"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasLit(StaticLiteralId.KnownDllsNtdll)
                || (ev.HasLit(StaticLiteralId.System32Ntdll)
                    && ev.HasAnyImp("CreateFileMapping", "NtCreateSection")
                    && ev.HasAnyImp("VirtualProtect", "NtProtectVirtualMemory")));

        Add("cap.evasion.direct_syscall_tier2", "defense-evasion/syscall",
            "Tier-2 opcode direct NT syscall stub",
            ["T1106"], ["F0004"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.Tier2DirectSyscall));

        Add("cap.evasion.api_hash_tier2", "defense-evasion/obfuscation",
            "Tier-2 opcode dynamic API export hash loop",
            ["T1027.007"], ["B0023"], StaticCapabilityBits.DynamicApiResolve,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.Tier2ApiHashLoop));

        Add("cap.evasion.xor_decrypt_tier2", "defense-evasion/obfuscation",
            "Tier-2 opcode non-zeroing XOR decode loop",
            ["T1027"], ["C0027"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.Tier2NzxorLoop));

        Add("cap.evasion.stack_strings_tier2", "defense-evasion/obfuscation",
            "Tier-2 opcode stack string construction",
            ["T1027"], ["B0032"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.Tier2StackStrings));

        Add("cap.evasion.uac_bypass_registry", "defense-evasion/uac-bypass",
            "Registry hijack UAC bypass pattern",
            ["T1548.002"], ["E1548.002"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, true,
            static ev => (ev.HasLit(StaticLiteralId.MsSettingsOpenCmd) && ev.HasAnyLit(StaticLiteralId.DelegateExecute, StaticLiteralId.FodhelperExe))
                || ev.HasLit(StaticLiteralId.MscfileOpenCmd));

        Add("cap.evasion.parent_pid_spoof", "defense-evasion/process-spoof",
            "Parent PID spoofing via ProcThreadAttributeList",
            ["T1134.004"], ["E1134"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasImp("InitializeProcThreadAttributeList")
                && ev.HasImp("UpdateProcThreadAttribute")
                && ev.HasImp("CreateProcess"));

        Add("cap.evasion.firewall_tamper", "defense-evasion/firewall",
            "Windows Firewall disable or rule tampering",
            ["T1562.004"], ["F0004"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => (ev.HasLit(StaticLiteralId.NetshAdvfirewall) && ev.HasLit(StaticLiteralId.FirewallOff))
                || ev.HasLit(StaticLiteralId.FwPolicy2));

        Add("cap.evasion.lnk_masquerade", "defense-evasion/masquerading",
            "Shortcut hidden window with document icon masquerade",
            ["T1036.007"], ["E1036"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAllAnomalies(StaticStructuralAnomalies.LnkHiddenWindow | StaticStructuralAnomalies.LnkIconMasquerade));

        Add("cap.evasion.lnk_trailing_overlay", "defense-evasion/embedded-payload",
            "Shortcut trailing payload overlay after MS-SHLLINK EOF",
            ["T1027.009"], ["B0032"], StaticCapabilityBits.EmbeddedPePayload,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.LnkTrailingOverlay));

        Add("cap.evasion.rwx_section", "defense-evasion/memory",
            "PE contains writable and executable (RWX) section",
            ["T1027.002"], ["F0001"], StaticCapabilityBits.MemoryExecution,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.RwxSection));

        Add("cap.evasion.self_delete", "defense-evasion/indicator-removal",
            "Self-deletion via NTFS disposition or delayed cmd",
            ["T1070.004"], ["E1070.004"], StaticCapabilityBits.DefenseEvasion,
            DetectionRadarAxes.Loader, null, false,
            static ev => (ev.HasLit(StaticLiteralId.SelfDeletePingDel) && ev.HasLit(StaticLiteralId.CmdExeLiteral))
                || (ev.HasImp("SetFileInformationByHandle") && ev.HasImp("GetModuleFileName") && ev.HasImp("DeleteFile")));

        // =========================================================================
        // 7. persistence/* (10 rules)
        // =========================================================================

        Add("cap.persist.registry_run_key", "persistence/registry",
            "Registry Run or RunOnce autostart key targeting",
            ["T1547.001"], ["F0012"], StaticCapabilityBits.PersistenceAutorun,
            DetectionRadarAxes.Backdoor, null, false,
            static ev => ev.HasAnyLit(StaticLiteralId.CurrentVersionRun, StaticLiteralId.CurrentVersionRunOnce)
                && (ev.HasAnyImp("RegSetValueEx", "RegCreateKeyEx", "RegOpenKeyEx")
                    || ev.HasAnyDotNet("RegistryKey::SetValue", "Registry::SetValue")
                    || ev.HasFact(StaticFactFlags.FormatIsScript)));

        Add("cap.persist.scheduled_task", "persistence/scheduled-task",
            "Windows Scheduled Task creation",
            ["T1053.005"], ["F0012"], StaticCapabilityBits.PersistenceAutorun,
            DetectionRadarAxes.Backdoor, null, false,
            static ev => (ev.HasLit(StaticLiteralId.Schtasks) && ev.HasLit(StaticLiteralId.SchtasksCreate))
                || ev.HasLit(StaticLiteralId.ScheduleService));

        Add("cap.persist.wmi_event_sub", "persistence/wmi",
            "WMI permanent event subscription persistence",
            ["T1546.003"], ["F0012"], StaticCapabilityBits.PersistenceAutorun,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => ev.HasLit(StaticLiteralId.EventFilter)
                && ev.HasAnyLit(StaticLiteralId.EventConsumer, StaticLiteralId.CommandLineEventConsumer, StaticLiteralId.FilterToConsumerBinding));

        Add("cap.persist.ifeo_debugger", "persistence/registry",
            "Image File Execution Options debugger hijacking",
            ["T1546.012"], ["F0012"], StaticCapabilityBits.PersistenceAutorun,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => ev.HasLit(StaticLiteralId.IfeoPath)
                && (ev.HasAnyImp("RegSetValueEx", "RegCreateKeyEx") || ev.HasFact(StaticFactFlags.FormatIsScript)));

        Add("cap.persist.winlogon_helper", "persistence/registry",
            "Winlogon Shell or Userinit persistence targeting",
            ["T1547.004"], ["F0012"], StaticCapabilityBits.PersistenceAutorun,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => ev.HasLit(StaticLiteralId.WinlogonPath)
                && (ev.HasAnyImp("RegSetValueEx", "RegCreateKeyEx") || ev.HasFact(StaticFactFlags.FormatIsScript)));

        Add("cap.persist.startup_folder", "persistence/startup-folder",
            "User Startup folder autostart persistence",
            ["T1547.001"], ["F0012"], StaticCapabilityBits.PersistenceAutorun,
            null, DetectionRadarAxes.Installer, false,
            static ev => ev.HasLit(StaticLiteralId.StartupFolderPath));

        Add("cap.persist.com_hijack", "persistence/com-hijack",
            "COM InprocServer32 registry hijacking",
            ["T1546.015"], ["F0012"], StaticCapabilityBits.PersistenceAutorun,
            DetectionRadarAxes.Backdoor, null, false,
            static ev => ev.HasLit(StaticLiteralId.InprocServer32)
                && ev.HasAnyImp("RegSetValueEx", "RegCreateKeyEx"));

        Add("cap.persist.appinit_dlls", "persistence/registry",
            "AppInit_DLLs registry persistence",
            ["T1546.010"], ["F0012"], StaticCapabilityBits.PersistenceAutorun,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => ev.HasLit(StaticLiteralId.AppInitDlls) && ev.HasLit(StaticLiteralId.LoadAppInitDlls));

        Add("cap.persist.lsa_print_monitor", "persistence/lsa-package",
            "LSA security package or print monitor DLL persistence",
            ["T1547.002"], ["F0012"], StaticCapabilityBits.PersistenceAutorun,
            DetectionRadarAxes.Backdoor, null, true,
            static ev => ev.HasImp("AddMonitor")
                || (ev.HasLit(StaticLiteralId.ControlLsa)
                    && ev.HasAnyLit(StaticLiteralId.SecurityPackages, StaticLiteralId.NotificationPackages)));

        Add("cap.persist.logon_active_setup", "persistence/registry",
            "Logon script or Active Setup StubPath persistence",
            ["T1547.014"], ["F0012"], StaticCapabilityBits.PersistenceAutorun,
            DetectionRadarAxes.Backdoor, null, false,
            static ev => ev.HasAnyLit(StaticLiteralId.UserInitMprLogonScript, StaticLiteralId.ActiveSetupStubPath));

        // =========================================================================
        // 8. impact/* (9 rules)
        // =========================================================================

        Add("cap.impact.vss_delete", "impact/inhibit-recovery",
            "Volume Shadow Copy deletion command",
            ["T1490"], ["E1490"], StaticCapabilityBits.ShadowCopyInhibit,
            DetectionRadarAxes.Ransomware, null, true,
            static ev => (ev.HasLit(StaticLiteralId.Vssadmin) && ev.HasLit(StaticLiteralId.DeleteShadows))
                || ev.HasLit(StaticLiteralId.ShadowcopyDelete)
                || ev.HasLit(StaticLiteralId.Win32ShadowCopy));

        Add("cap.impact.bcdedit_recovery_inhibit", "impact/inhibit-recovery",
            "Boot recovery or backup catalog inhibition",
            ["T1490"], ["E1490"], StaticCapabilityBits.ShadowCopyInhibit,
            DetectionRadarAxes.Ransomware, null, true,
            static ev => (ev.HasLit(StaticLiteralId.Bcdedit)
                    && ev.HasAnyLit(StaticLiteralId.RecoveryEnabledNo, StaticLiteralId.BootStatusPolicyIgnore))
                || ev.HasLit(StaticLiteralId.WbadminDeleteCatalog));

        Add("cap.impact.vss_com_api", "impact/inhibit-recovery",
            "Programmatic VSS snapshot deletion via COM",
            ["T1490"], ["E1490"], StaticCapabilityBits.ShadowCopyInhibit,
            DetectionRadarAxes.Ransomware, null, true,
            static ev => ev.HasLit(StaticLiteralId.IvssBackupComponents) && ev.HasLit(StaticLiteralId.DeleteSnapshots));

        Add("cap.impact.restart_manager_unlock", "impact/ransomware",
            "Restart Manager file-lock shutdown",
            ["T1486"], ["E1486"], StaticCapabilityBits.None,
            DetectionRadarAxes.Ransomware, null, false,
            static ev => ev.HasImp("RmStartSession") && ev.HasImp("RmRegisterResources") && ev.HasImp("RmShutdown"));

        Add("cap.impact.ransom_crypto_combo", "impact/ransomware",
            "Bulk file encryption with recovery inhibition or ransom indicators",
            ["T1486"], ["E1486"], StaticCapabilityBits.CryptoApi,
            DetectionRadarAxes.Ransomware, null, true,
            static ev => (ev.HasAnyImp("CryptEncrypt", "BCryptEncrypt", "NCryptEncrypt")
                    || ev.HasAnyDotNet("System.Security.Cryptography.Aes", "System.Security.Cryptography.RijndaelManaged")
                    || ev.HasGo(GoSymbolId.CryptoAes))
                && (ev.HasLit(StaticLiteralId.RansomNoteHint)
                    || (ev.HasLit(StaticLiteralId.Vssadmin) && ev.HasLit(StaticLiteralId.DeleteShadows))
                    || ev.HasImp("RmShutdown")));

        Add("cap.impact.crypto_api_win", "impact/crypto",
            "Symmetric or asymmetric cryptographic API usage",
            ["T1486"], ["C0027"], StaticCapabilityBits.CryptoApi,
            null, DetectionRadarAxes.Utility, false,
            static ev => ev.HasAnyImp("CryptEncrypt", "CryptDecrypt", "BCryptEncrypt", "BCryptDecrypt", "NCryptEncrypt", "CryptGenKey")
                || ev.HasAnyDotNet("System.Security.Cryptography.Aes", "System.Security.Cryptography.RijndaelManaged", "System.Security.Cryptography.RSACryptoServiceProvider")
                || ev.HasAnyGo(GoSymbolId.CryptoAes, GoSymbolId.CryptoCipher));

        Add("cap.impact.tier2_crypto_const", "impact/crypto",
            "Tier-2 statically embedded cryptographic constants or S-boxes",
            ["T1027"], ["C0027"], StaticCapabilityBits.CryptoApi,
            DetectionRadarAxes.Ransomware, null, false,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.Tier2CryptoOrSocketImmediates));

        Add("cap.impact.disk_mbr_raw_write", "impact/disk-wipe",
            "Raw physical drive or MBR write access",
            ["T1561.002"], ["E1561"], StaticCapabilityBits.DriverOrHardwareIo,
            DetectionRadarAxes.Ransomware, null, true,
            static ev => ev.HasLit(StaticLiteralId.PhysicalDrive0) && ev.HasImp("WriteFile") && ev.HasImp("DeviceIoControl"));

        Add("cap.impact.cryptominer_stratum", "impact/cryptomining",
            "Cryptocurrency mining pool or Stratum protocol indicators",
            ["T1496"], ["E1496"], StaticCapabilityBits.None,
            DetectionRadarAxes.Miner, null, true,
            static ev => ev.CountLit(
                StaticLiteralId.StratumTcp,
                StaticLiteralId.StratumSsl,
                StaticLiteralId.RandomX,
                StaticLiteralId.Xmrig,
                StaticLiteralId.MiningSubscribe,
                StaticLiteralId.MiningSubmit,
                StaticLiteralId.EthSubmitWork,
                StaticLiteralId.CryptoNight) >= 2);

        // =========================================================================
        // 9. communication/* (12 rules)
        // =========================================================================

        Add("cap.comm.http_client_win", "communication/http/client",
            "HTTP/HTTPS client networking",
            ["T1071.001"], ["C0002"], StaticCapabilityBits.HttpClient,
            null, DetectionRadarAxes.Utility, false,
            static ev => ev.HasAnyImp("WinHttpOpen", "WinHttpSendRequest", "InternetOpen", "HttpSendRequest", "URLDownloadToFile", "URLDownloadToCacheFile")
                || ev.HasAnyDotNet("System.Net.Http.HttpClient", "System.Net.WebClient", "System.Net.HttpWebRequest")
                || ev.HasGo(GoSymbolId.NetHttp));

        Add("cap.comm.raw_socket", "communication/socket",
            "Raw TCP/UDP Winsock or socket networking",
            ["T1095"], ["C0001"], StaticCapabilityBits.RawSocket,
            null, DetectionRadarAxes.Utility, false,
            static ev => (ev.HasImp("WSAStartup") && ev.HasAnyImp("socket", "WSASocket", "connect", "send", "recv"))
                || ev.HasAnyDotNet("System.Net.Sockets.Socket", "System.Net.Sockets.TcpClient")
                || ev.HasGo(GoSymbolId.NetDial));

        Add("cap.comm.tls_crypto", "communication/tls",
            "TLS or Schannel encrypted transport",
            ["T1573"], ["C0027"], StaticCapabilityBits.HttpClient,
            null, DetectionRadarAxes.Browser, false,
            static ev => (ev.HasImp("InitializeSecurityContext") && ev.HasImp("EncryptMessage"))
                || ev.HasDotNet("System.Net.Security.SslStream")
                || ev.HasGo(GoSymbolId.CryptoTls));

        Add("cap.comm.dns_custom_query", "communication/dns",
            "Direct DNS record query API",
            ["T1071.004"], ["C0011"], StaticCapabilityBits.RawSocket,
            null, DetectionRadarAxes.Utility, false,
            static ev => ev.HasAnyImp("DnsQuery", "DnsQueryEx", "DnsQuery_A", "DnsQuery_W", "DnsQuery_UTF8"));

        Add("cap.comm.named_pipe_server", "communication/named-pipe",
            "Named pipe IPC server",
            ["T1559"], ["C0003"], StaticCapabilityBits.None,
            null, DetectionRadarAxes.Developer, false,
            static ev => ev.HasImp("CreateNamedPipe") && ev.HasImp("ConnectNamedPipe"));

        Add("cap.comm.smb_lateral_netshare", "communication/smb",
            "SMB network share enumeration or connection",
            ["T1021.002"], ["C0001"], StaticCapabilityBits.None,
            DetectionRadarAxes.Worm, null, false,
            static ev => ev.HasAnyImp("NetShareEnum", "WNetAddConnection2", "WNetOpenEnum"));

        Add("cap.comm.rmm_rdp_vnc", "communication/remote-desktop",
            "Remote desktop, VNC, or RMM interactive control",
            ["T1219"], ["B0022"], StaticCapabilityBits.RemoteDesktopOrRmm,
            DetectionRadarAxes.Backdoor, null, false,
            static ev => ev.HasLit(StaticLiteralId.RfbVncBanner)
                || ev.HasImp("WTSVirtualChannelOpen")
                || (ev.HasImp("SendInput") && ev.HasImp("BitBlt") && ev.HasAnyImp("connect", "WinHttpSendRequest", "HttpSendRequest")));

        Add("cap.comm.telegram_discord_exfil", "communication/webhook-exfil",
            "Telegram bot or Discord webhook exfiltration endpoint",
            ["T1102.002"], ["C0002"], StaticCapabilityBits.HttpClient,
            DetectionRadarAxes.Stealer, null, true,
            static ev => ev.HasAnyLit(StaticLiteralId.TelegramApiBot, StaticLiteralId.DiscordWebhook));

        Add("cap.comm.reverse_shell_pipe", "communication/reverse-shell",
            "Socket-to-shell process standard handle redirection",
            ["T1059"], ["B0022"], StaticCapabilityBits.RawSocket,
            DetectionRadarAxes.Backdoor, null, false,
            static ev => ev.HasFact(StaticFactFlags.ScriptReverseShell)
                || (ev.HasAnyImp("WSASocket", "connect")
                    && ev.HasAnyImp("CreatePipe", "PeekNamedPipe")
                    && ev.HasImp("CreateProcess")
                    && ev.HasLit(StaticLiteralId.CmdExeLiteral)));

        Add("cap.comm.icmp_tunnel", "communication/icmp",
            "Raw ICMP echo packet API",
            ["T1095"], ["C0001"], StaticCapabilityBits.RawSocket,
            DetectionRadarAxes.Backdoor, null, false,
            static ev => ev.HasImp("IcmpCreateFile") && ev.HasImp("IcmpSendEcho"));

        Add("cap.comm.proxy_socks", "communication/proxy",
            "SOCKS5 or reverse tunnel relay indicators",
            ["T1090"], ["C0001"], StaticCapabilityBits.RawSocket,
            DetectionRadarAxes.Backdoor, null, false,
            static ev => (ev.HasLit(StaticLiteralId.Socks5Token) && (ev.HasAnyImp("WSAStartup", "socket") || ev.HasGo(GoSymbolId.NetDial)))
                || ev.HasGo(GoSymbolId.Socks5Proxy)
                || ev.HasAnyLit(StaticLiteralId.TunnelChisel, StaticLiteralId.TunnelFrpc, StaticLiteralId.TunnelLigolo));

        Add("cap.comm.smtp_mail_exfil", "communication/smtp",
            "SMTP mail protocol client or exfiltration",
            ["T1048"], ["C0001"], StaticCapabilityBits.RawSocket,
            DetectionRadarAxes.Stealer, null, false,
            static ev => ev.HasDotNet("System.Net.Mail.SmtpClient")
                || ev.HasGo(GoSymbolId.NetSmtp)
                || (ev.HasLit(StaticLiteralId.SmtpMailFrom) && ev.HasLit(StaticLiteralId.SmtpRcptTo)));

        // =========================================================================
        // 10. execution/* (11 rules)
        // =========================================================================

        Add("cap.exec.script_download_cradle", "execution/script",
            "Script download-and-execute cradle",
            ["T1059", "T1105"], ["E1059"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasFact(StaticFactFlags.ScriptDownloadCradle));

        Add("cap.exec.script_encoded_obfuscated", "execution/script",
            "Encoded or heavily obfuscated script payload",
            ["T1027.010"], ["E1027"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.ScriptEncodedObfuscated));

        Add("cap.exec.script_com_wscript", "execution/script",
            "Script COM automation via WScript.Shell or Shell.Application",
            ["T1059.005"], ["E1059.005"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasFact(StaticFactFlags.ScriptComShell)
                || (ev.HasFact(StaticFactFlags.FormatIsScript) && ev.HasAnyLit(StaticLiteralId.WscriptShell, StaticLiteralId.ShellApplication)));

        Add("cap.exec.wmi_process_create", "execution/wmi",
            "WMI process creation",
            ["T1047"], ["E1047"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasLit(StaticLiteralId.Win32Process)
                && (ev.HasAnyLit(StaticLiteralId.InvokeWmiMethod, StaticLiteralId.InvokeCimMethod)
                    || ev.HasFact(StaticFactFlags.FormatIsScript)
                    || ev.HasImp("CoCreateInstance")));

        Add("cap.exec.office_vba_macro", "execution/office-macro",
            "Office document VBA or Excel 4.0 XLM macro project present",
            ["T1566.001"], ["E1059"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.OfficeMacroPresent));

        Add("cap.exec.office_external_template", "execution/office-template",
            "Office document external remote template injection",
            ["T1221"], ["E1221"], StaticCapabilityBits.HttpClient,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.OfficeExternalTemplate));

        Add("cap.exec.office_dde_ole", "execution/office-dde",
            "Office document DDEAUTO or embedded OLE object",
            ["T1559.002"], ["E1559"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasFact(StaticFactFlags.OfficeDdeOrOle));

        Add("cap.exec.pdf_active_content", "execution/pdf-active",
            "PDF JavaScript or Launch active content",
            ["T1204.002"], ["E1204"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.PdfJsOrLaunchAction));

        Add("cap.exec.rtf_ole_exploit", "execution/rtf-ole",
            "RTF embedded OLE object or Equation Editor exploit indicator",
            ["T1203"], ["E1203"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasFact(StaticFactFlags.RtfOleExploit));

        Add("cap.exec.msi_script_custom_action", "execution/msi-custom-action",
            "MSI package with script or command CustomAction",
            ["T1218.007"], ["E1218"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, true,
            static ev => ev.HasAnomaly(StaticStructuralAnomalies.MsiScriptCustomAction));

        Add("cap.exec.lolbin_invocation", "execution/lolbin",
            "Living-off-the-land binary invocation in script or shortcut",
            ["T1218"], ["E1218"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasFact(StaticFactFlags.ScriptLolBinCall));

        // =========================================================================
        // 11. compiler/* (7 rules)
        // =========================================================================

        Add("cap.compiler.nsis_installer", "compiler/installer/nsis",
            "NSIS installer package",
            [], [], StaticCapabilityBits.NsisInstaller,
            null, DetectionRadarAxes.Installer, false,
            static ev => ev.HasFact(StaticFactFlags.NsisMarker) || ev.HasLit(StaticLiteralId.NullsoftInst));

        Add("cap.compiler.inno_installer", "compiler/installer/inno",
            "Inno Setup installer package",
            [], [], StaticCapabilityBits.InnoInstaller,
            null, DetectionRadarAxes.Installer, false,
            static ev => ev.HasFact(StaticFactFlags.InnoMarker) || ev.HasAnyLit(StaticLiteralId.InnoSetupData, StaticLiteralId.InnoRdlPts));

        Add("cap.compiler.wix_msi_installer", "compiler/installer/wix-msi",
            "WiX Burn bundle or Windows Installer MSI package",
            [], [], StaticCapabilityBits.WixOrMsiInstaller,
            null, DetectionRadarAxes.Installer, false,
            static ev => ev.HasFact(StaticFactFlags.WixMarker) || ev.HasFact(StaticFactFlags.FormatIsMsi));

        Add("cap.compiler.go_runtime", "compiler/runtime/go",
            "Go runtime compiled executable",
            [], [], StaticCapabilityBits.GoRuntime,
            null, DetectionRadarAxes.Developer, false,
            static ev => ev.HasFact(StaticFactFlags.FormatIsGo));

        Add("cap.compiler.dotnet_assembly", "compiler/runtime/dotnet",
            ".NET managed assembly",
            [], [], StaticCapabilityBits.DotNetApp,
            null, DetectionRadarAxes.Developer, false,
            static ev => ev.HasFact(StaticFactFlags.FormatIsDotNet));

        Add("cap.compiler.pyinstaller_bundle", "compiler/packager/pyinstaller",
            "PyInstaller bundled Python executable",
            ["T1027.002"], ["F0001"], StaticCapabilityBits.ArchiveOrCompression,
            null, DetectionRadarAxes.Developer, false,
            static ev => ev.HasFact(StaticFactFlags.PyInstallerMarker) || ev.HasLit(StaticLiteralId.PyInstallerMeipass));

        Add("cap.compiler.autoit_compiled", "compiler/packager/autoit",
            "Compiled AutoIt script executable",
            ["T1027.002"], ["F0001"], StaticCapabilityBits.ScriptExecution,
            DetectionRadarAxes.Loader, null, false,
            static ev => ev.HasFact(StaticFactFlags.AutoItMarker) || ev.HasLit(StaticLiteralId.AutoItAu3Magic));

        return rules;
    }
}
