namespace Sandvisor.Core.StaticAnalysis;

/// <summary>
/// Provenance of a statically inspected artifact across Host launch, memory capture,
/// offline VHDX diff, and Guest Tag 12 lightweight PE header summaries.
/// </summary>
public enum StaticArtifactSourceKind : byte
{
    PreLaunchMapped = 0,
    PreLaunchCopied = 1,
    RuntimeCopied = 2,
    MemoryCapturePe = 3,
    MemoryCaptureShellcode = 4,
    MemoryCaptureAmsiScript = 5,
    OfflineDiskDrop = 6,
    GuestLaunchedPeHint = 7,
}

/// <summary>
/// High-level format classification produced by <c>Sandvisor.StaticAnalyzer</c>.
/// </summary>
public enum StaticArtifactFormatKind : byte
{
    Unknown = 0,
    PeNative = 1,
    PeDotNet = 2,
    PeGo = 3,
    RawShellcode = 4,
    PowerShell = 5,
    Batch = 6,
    VbScript = 7,
    JScript = 8,
    HtaWsf = 9,
    LnkShortcut = 10,
    MsiPackage = 11,
    OfficeDocument = 12,
    PdfDocument = 13,
}

/// <summary>
/// Bounded structural anomaly and high-specificity Tier-1/Tier-2 static flags.
/// Serialized directly as a 32-bit bitmask in SVE2 Tag 12 and host static profiles.
/// </summary>
[Flags]
public enum StaticStructuralAnomalies : uint
{
    None = 0,
    PackedHighEntropy = 1u << 0,
    RwxSection = 1u << 1,
    SuspiciousSectionName = 1u << 2,
    SparseImports = 1u << 3,
    TlsCallbacks = 1u << 4,
    LargeHighEntropyOverlay = 1u << 5,
    RichHeaderAnomaly = 1u << 6,
    DotNetObfuscatedNames = 1u << 7,
    LnkHiddenWindow = 1u << 8,
    LnkTrailingOverlay = 1u << 9,
    LnkIconMasquerade = 1u << 10,
    MsiScriptCustomAction = 1u << 11,
    OfficeMacroPresent = 1u << 12,
    OfficeExternalTemplate = 1u << 13,
    PdfJsOrLaunchAction = 1u << 14,
    ScriptEncodedObfuscated = 1u << 15,
    ScriptAmsiOrEtwBypass = 1u << 16,
    Tier2PebAccess = 1u << 17,
    Tier2DirectSyscall = 1u << 18,
    Tier2ApiHashLoop = 1u << 19,
    Tier2NzxorLoop = 1u << 20,
    Tier2StackStrings = 1u << 21,
    Tier2AntiDebugInsn = 1u << 22,
    Tier2CryptoOrSocketImmediates = 1u << 23,
}

/// <summary>
/// Compact 64-bit host-authored capability vocabulary shared between lightweight Guest Tag 12
/// PE header/IAT scanning (&lt;= 64 KiB) and full Host <c>Sandvisor.StaticAnalyzer</c> profiles.
/// Strictly closed vocabulary so Zone 1 <c>PROC_CTX</c> never includes attacker-controlled text.
/// </summary>
[Flags]
public enum StaticCapabilityBits : ulong
{
    None = 0,
    GuiApp = 1ul << 0,
    ConsoleApp = 1ul << 1,
    NsisInstaller = 1ul << 2,
    InnoInstaller = 1ul << 3,
    WixOrMsiInstaller = 1ul << 4,
    GoRuntime = 1ul << 5,
    DotNetApp = 1ul << 6,
    FileWrite = 1ul << 7,
    RegistryWrite = 1ul << 8,
    HttpClient = 1ul << 9,
    RawSocket = 1ul << 10,
    ServiceControl = 1ul << 11,
    CryptoApi = 1ul << 12,
    DriverOrHardwareIo = 1ul << 13,
    ProcessInjection = 1ul << 14,
    CredentialAccess = 1ul << 15,
    LsassAccess = 1ul << 16,
    ShadowCopyInhibit = 1ul << 17,
    KeylogHooks = 1ul << 18,
    ScreenCapture = 1ul << 19,
    AntiDebugOrAntiVm = 1ul << 20,
    DynamicApiResolve = 1ul << 21,
    PersistenceAutorun = 1ul << 22,
    ScriptExecution = 1ul << 23,
    ScriptAmsiOrEtwBypass = 1ul << 24,
    ClipboardAccess = 1ul << 25,
    ArchiveOrCompression = 1ul << 26,
    RemoteDesktopOrRmm = 1ul << 27,
    MemoryExecution = 1ul << 28,
    TokenImpersonation = 1ul << 29,
    DefenseEvasion = 1ul << 30,
    EmbeddedPePayload = 1ul << 31,
}

/// <summary>
/// Single host-authored static capability rule hit mapped to open capability namespaces
/// and MITRE ATT&amp;CK / MBC identifiers.
/// </summary>
public sealed record StaticCapabilityHit(
    string CapabilityId,
    string Namespace,
    string Title,
    IReadOnlyList<string> AttckIds,
    IReadOnlyList<string> MbcIds,
    string? MaliciousAxisHint = null,
    string? BenignAxisHint = null,
    bool IsHighSpecificityMalicious = false);

/// <summary>
/// Bounded static intent profile produced on the Host (or synthesized from Guest Tag 12 hints).
/// On-disk profiles act strictly as a soft prior and identity context; they never trigger
/// standalone malicious scores or hard ceilings without dynamic execution.
/// </summary>
public sealed record StaticCapabilityProfile(
    string Sha256Hex,
    string GuestPathOrArtifactRef,
    StaticArtifactSourceKind SourceKind,
    StaticArtifactFormatKind FormatKind,
    string Architecture,
    long FileSizeBytes,
    double MaxCodeOrContentEntropy,
    long OverlaySizeBytes,
    double? OverlayEntropy,
    int ImportCount,
    int ExportCount,
    string? ImphashMd5,
    string? PackerOrRuntimeTag,
    StaticStructuralAnomalies StructuralFlags,
    StaticCapabilityBits CapabilityBits,
    IReadOnlyList<StaticCapabilityHit> Capabilities,
    IReadOnlyList<string> Namespaces,
    IReadOnlyList<string> AttckIds,
    IReadOnlyList<string> MbcIds,
    int ScanDurationMs,
    bool Tier2DisasmUsed,
    bool ScanTruncated,
    int? LinkedProcessId = null,
    ulong LinkedProcessStartKey = 0)
{
    public bool HasHighSpecificityMaliciousPrimitive
    {
        get
        {
            if ((StructuralFlags & (StaticStructuralAnomalies.Tier2PebAccess
                    | StaticStructuralAnomalies.Tier2DirectSyscall
                    | StaticStructuralAnomalies.Tier2ApiHashLoop
                    | StaticStructuralAnomalies.Tier2NzxorLoop
                    | StaticStructuralAnomalies.Tier2StackStrings
                    | StaticStructuralAnomalies.ScriptAmsiOrEtwBypass
                    | StaticStructuralAnomalies.OfficeMacroPresent
                    | StaticStructuralAnomalies.OfficeExternalTemplate
                    | StaticStructuralAnomalies.PdfJsOrLaunchAction
                    | StaticStructuralAnomalies.LnkTrailingOverlay
                    | StaticStructuralAnomalies.MsiScriptCustomAction)) != 0
                || (StructuralFlags & (StaticStructuralAnomalies.LnkIconMasquerade | StaticStructuralAnomalies.LnkHiddenWindow))
                    == (StaticStructuralAnomalies.LnkIconMasquerade | StaticStructuralAnomalies.LnkHiddenWindow))
            {
                return true;
            }

            if (Capabilities is { Count: > 0 })
            {
                for (int i = 0; i < Capabilities.Count; i++)
                {
                    if (Capabilities[i].IsHighSpecificityMalicious)
                    {
                        return true;
                    }
                }

                return false;
            }

            return (CapabilityBits & (StaticCapabilityBits.ShadowCopyInhibit
                | StaticCapabilityBits.ScriptAmsiOrEtwBypass)) != 0;
        }
    }

    /// <summary>
    /// Formats up to <paramref name="maxTags"/> closed-vocabulary <c>cap:*</c> tokens for Zone 1 <c>PROC_CTX</c>.
    /// High-specificity threat primitives are prioritized ahead of benign runtime markers.
    /// </summary>
    public static IReadOnlyList<string> FormatCompactCapabilityTags(
        StaticCapabilityBits bits,
        StaticStructuralAnomalies flags,
        int maxTags = 6)
    {
        if (bits == StaticCapabilityBits.None && flags == StaticStructuralAnomalies.None)
        {
            return [];
        }

        int cap = Math.Clamp(maxTags, 1, 12);
        var tags = new List<string>(cap);

        static void AddIf(List<string> list, int limit, bool cond, string tag)
        {
            if (cond && list.Count < limit)
            {
                list.Add(tag);
            }
        }

        // High-specificity threat primitives first
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.Tier2DirectSyscall) != 0, "cap:direct_syscall");
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.Tier2PebAccess) != 0, "cap:peb_walk");
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.Tier2ApiHashLoop) != 0, "cap:api_hash_loop");
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.Tier2NzxorLoop) != 0, "cap:xor_decrypt_loop");
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.Tier2StackStrings) != 0, "cap:stack_strings");
        AddIf(tags, cap, (bits & StaticCapabilityBits.ScriptAmsiOrEtwBypass) != 0 || (flags & StaticStructuralAnomalies.ScriptAmsiOrEtwBypass) != 0, "cap:amsi_etw_bypass");
        AddIf(tags, cap, (bits & StaticCapabilityBits.ProcessInjection) != 0, "cap:process_injection");
        AddIf(tags, cap, (bits & StaticCapabilityBits.LsassAccess) != 0, "cap:lsass_access");
        AddIf(tags, cap, (bits & StaticCapabilityBits.ShadowCopyInhibit) != 0, "cap:shadow_inhibit");
        AddIf(tags, cap, (bits & StaticCapabilityBits.CredentialAccess) != 0, "cap:credential_access");
        AddIf(tags, cap, (bits & StaticCapabilityBits.AntiDebugOrAntiVm) != 0, "cap:anti_analysis");
        AddIf(tags, cap, (bits & StaticCapabilityBits.KeylogHooks) != 0, "cap:keylog_hooks");
        AddIf(tags, cap, (bits & StaticCapabilityBits.TokenImpersonation) != 0, "cap:token_impersonation");
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.PackedHighEntropy) != 0, "cap:packed_high_entropy");
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.RwxSection) != 0, "cap:rwx_section");
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.LnkIconMasquerade) != 0, "cap:lnk_icon_masquerade");
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.OfficeMacroPresent) != 0, "cap:office_macro");
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.OfficeExternalTemplate) != 0, "cap:office_ext_template");
        AddIf(tags, cap, (flags & StaticStructuralAnomalies.ScriptEncodedObfuscated) != 0, "cap:obfuscated_script");

        // Benign / neutral identity markers
        AddIf(tags, cap, (bits & StaticCapabilityBits.NsisInstaller) != 0, "cap:nsis_installer");
        AddIf(tags, cap, (bits & StaticCapabilityBits.InnoInstaller) != 0, "cap:inno_installer");
        AddIf(tags, cap, (bits & StaticCapabilityBits.WixOrMsiInstaller) != 0, "cap:msi_installer");
        AddIf(tags, cap, (bits & StaticCapabilityBits.GoRuntime) != 0, "cap:go_runtime");
        AddIf(tags, cap, (bits & StaticCapabilityBits.DotNetApp) != 0, "cap:dotnet_app");
        AddIf(tags, cap, (bits & StaticCapabilityBits.GuiApp) != 0, "cap:gui_app");
        AddIf(tags, cap, (bits & StaticCapabilityBits.ConsoleApp) != 0, "cap:console_app");
        AddIf(tags, cap, (bits & StaticCapabilityBits.ServiceControl) != 0, "cap:service_control");
        AddIf(tags, cap, (bits & StaticCapabilityBits.DriverOrHardwareIo) != 0, "cap:hw_driver_io");
        AddIf(tags, cap, (bits & StaticCapabilityBits.HttpClient) != 0, "cap:http_client");
        AddIf(tags, cap, (bits & StaticCapabilityBits.RawSocket) != 0, "cap:raw_socket");
        AddIf(tags, cap, (bits & StaticCapabilityBits.CryptoApi) != 0, "cap:crypto_api");
        AddIf(tags, cap, (bits & StaticCapabilityBits.ScreenCapture) != 0, "cap:screen_capture");
        AddIf(tags, cap, (bits & StaticCapabilityBits.FileWrite) != 0, "cap:file_write");
        AddIf(tags, cap, (bits & StaticCapabilityBits.RegistryWrite) != 0, "cap:registry_write");

        return tags;
    }
}
