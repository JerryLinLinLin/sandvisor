using System.Collections.Frozen;
using System.Diagnostics;
using System.Text.Json.Serialization;
using Sandvisor.Core.Detection;
using Sandvisor.Core.Models;
using Sandvisor.Core.StaticAnalysis;
using Sandvisor.Matcher.OpenRules;
using CoreAstaRuleLayer = Sandvisor.Core.Detection.AstaRuleLayer;

namespace Sandvisor.Service.Detection;

/// <summary>
/// High-confidence <c>T1553.002</c> signature/integrity anomaly descriptor synthesized by
/// <see cref="ProcessTrustTable"/> for direct ingestion into <c>SandboxDetectionPipeline</c>.
/// </summary>
internal sealed record SignatureAnomalyDescriptor(
    string RuleId,
    string GroupKey,
    TelemetrySignalSeverity Severity,
    string AttckId,
    string Title,
    string Detail,
    HostAuthenticodeAnomalies AnomalyKind,
    int ProcessId,
    ulong ProcessStartKey,
    string? ImagePath,
    bool IsHighConfidence = true);

/// <summary>
/// Input describing a candidate detection finding evaluated against <see cref="TrustDampingPolicy"/>.
/// </summary>
internal sealed record TrustDampingContext(
    int ProcessId,
    ulong ProcessStartKey,
    string? ImagePath,
    string RuleId,
    string GroupKey,
    CoreAstaRuleLayer Layer,
    TelemetrySignalSeverity Severity,
    IReadOnlyList<string>? AttckIds = null,
    IReadOnlyList<string>? MaliciousAxes = null,
    bool IsUnbackedMemoryExecution = false,
    bool HasCrossTacticHighSeverityEvidence = false);

/// <summary>
/// Outcome of evaluating trust-based score damping for a finding.
/// </summary>
internal sealed record TrustDampingDecision(
    double WeightMultiplier,
    bool IsDamped,
    string Reason,
    ImageSignatureTrustTier EffectiveTrustTier,
    string? VerifiedPublisherOrg);

/// <summary>
/// Immutable snapshot of a tracked process's current Host-verified signature and lineage trust state.
/// </summary>
internal sealed record ProcessTrustSnapshot(
    int ProcessId,
    ulong ProcessStartKey,
    int ParentProcessId,
    ulong ParentProcessStartKey,
    string? ImagePath,
    string? ImageName,
    ImageSignatureTrustTier TrustTier,
    bool SignatureValid,
    string? VerifiedPublisherOrg,
    bool IsHostPreVerified,
    bool IsLolBin,
    bool IsVerifiedLocalAppDataBrowser,
    bool IsMixedTrustLineage,
    bool HasHighSeverityCrossTacticEvidence,
    bool DampingRevoked,
    GuestImageHeaderMatchState LiveHeaderState,
    HostAuthenticodeAnomalies Anomalies,
    PeInstallerRuntimeMarker Marker = PeInstallerRuntimeMarker.None,
    StaticCapabilityBits StaticCapabilityBits = StaticCapabilityBits.None,
    StaticStructuralAnomalies StaticStructuralFlags = StaticStructuralAnomalies.None,
    StaticCapabilityProfile? StaticProfile = null,
    bool IsVerdictPending = false,
    bool IsSystemPathUnverified = false,
    ProcessChainTrust ChainTrust = ProcessChainTrust.Unknown,
    bool HasOwnInstallerPlugin = false,
    string? OriginalFileName = null,
    bool IsVerdictMissing = false,
    bool IsInjectedByOther = false,
    bool IsControlledByOther = false,
    ProcessTrustTable.ModuleCheck ForeignModuleCheck = ProcessTrustTable.ModuleCheck.Passed,
    bool IsStartPending = false)
{
    /// <summary>
    /// Whether findings of this process count as those of an untrusted program. A Windows program that could not
    /// be verified is neutral on its own, but not when an untrusted program put it to work.
    /// </summary>
    public bool IsUntrustedActor =>
        IsLolBin
        || Anomalies != HostAuthenticodeAnomalies.None
        || TrustTier is ImageSignatureTrustTier.Unsigned
            or ImageSignatureTrustTier.UntrustedRoot
            or ImageSignatureTrustTier.Tampered
            or ImageSignatureTrustTier.Revoked
        || (IsSystemPathUnverified && ChainTrust == ProcessChainTrust.UntrustedAncestor);
}

/// <summary>
/// Weakest-link trust of a process's ancestor chain, stopping at the OS shell or service launcher.
/// Only ever tightens a decision: a clean chain earns nothing by itself.
/// </summary>
internal enum ProcessChainTrust : byte
{
    /// <summary>At least one ancestor is missing or has no completed verdict.</summary>
    Unknown = 0,

    /// <summary>Every known ancestor has an acceptable identity, and each line ends at a Windows launcher.</summary>
    Clean = 1,

    /// <summary>At least one ancestor is unsigned, untrusted, revoked, tampered, or mixed-trust.</summary>
    UntrustedAncestor = 2,
}

/// <summary>
/// Scoped Authenticode trust damping policy enforcing:
/// <list type="bullet">
/// <item>37+ LOLBin deny-list (never damped even when Microsoft OS signed);</item>
/// <item>Zero unsigned-installer carve-out (unsigned binaries NEVER receive damping);</item>
/// <item>Zero-damping redlines on credential theft, injection/hollowing, defense evasion/tamper,
/// ransomware, lateral movement, unbacked memory execution, and high-severity cross-tactic evidence;</item>
/// <item>Verified <c>MicrosoftApp</c> / <c>TrustedVendor</c> / non-LOLBin <c>MicrosoftOs</c> /
/// host-verified <c>%LOCALAPPDATA%</c> browser damping strictly on low-confidence installer/noise rule groups.</item>
/// </list>
/// </summary>
internal static class TrustDampingPolicy
{
    public const string SubvertCodeSigningAttckId = "T1553.002";

    public const double MicrosoftOsNonLolBinMultiplier = 0.35;
    public const double VerifiedLocalAppDataBrowserMultiplier = 0.35;
    public const double MicrosoftAppMultiplier = 0.40;
    public const double TrustedVendorMultiplier = 0.50;

    /// <summary>
    /// 37+ Living-Off-The-Land binaries (LOLBins) that MUST NEVER receive <c>MicrosoftOs</c> or
    /// any signature-based damping regardless of valid Microsoft signature.
    /// </summary>
    public static readonly FrozenSet<string> LolBinDenyList = new HashSet<string>(
        [
            "powershell.exe",
            "pwsh.exe",
            "cmd.exe",
            "rundll32.exe",
            "mshta.exe",
            "regsvr32.exe",
            "wscript.exe",
            "cscript.exe",
            "msiexec.exe",
            "certutil.exe",
            "msbuild.exe",
            "svchost.exe",
            "dllhost.exe",
            "wmic.exe",
            "schtasks.exe",
            "sc.exe",
            "net.exe",
            "net1.exe",
            "reg.exe",
            "bitsadmin.exe",
            "mavinject.exe",
            "sdbinst.exe",
            "esentutl.exe",
            "odbcconf.exe",
            "installutil.exe",
            "forfiles.exe",
            "cmstp.exe",
            "hh.exe",
            "pcalua.exe",
            "conhost.exe",
            "regasm.exe",
            "regsvcs.exe",
            "csc.exe",
            "vbc.exe",
            "powershell_ise.exe",
            "curl.exe",
            "tar.exe",
        ],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> s_redlineAttckRoots = new HashSet<string>(
        [
            // Credential Access
            "T1003", "T1056", "T1110", "T1528", "T1539", "T1552", "T1555", "T1556", "T1558", "T1606",
            // Injection / Reflective / Hollowing
            "T1055", "T1620",
            // Defense Evasion / Tamper / Code Signing Subversion
            "T1562", "T1553", "T1070", "T1497",
            // Ransomware / Impact
            "T1486", "T1490", "T1489", "T1485", "T1561",
            // Lateral Movement
            "T1021", "T1080", "T1091", "T1210", "T1570",
        ],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> s_redlineMaliciousAxes = new HashSet<string>(
        [
            DetectionRadarAxes.Stealer,
            DetectionRadarAxes.Ransomware,
            DetectionRadarAxes.Worm,
        ],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> s_sideloadProneExtensions = new HashSet<string>(
        [".dll", ".cpl", ".ocx"],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> s_knownSystem32SideloadDllNames = new HashSet<string>(
        [
            "amsi.dll",
            "bcryptprimitives.dll",
            "cryptbase.dll",
            "cryptsp.dll",
            "cscapi.dll",
            "d3d11.dll",
            "dbgcore.dll",
            "dbghelp.dll",
            "dwmapi.dll",
            "dxgi.dll",
            "edputil.dll",
            "linkinfo.dll",
            "mpclient.dll",
            "mscms.dll",
            "msimg32.dll",
            "netapi32.dll",
            "ntmarta.dll",
            "profapi.dll",
            "propsys.dll",
            "secur32.dll",
            "shcore.dll",
            "sspicli.dll",
            "textshaping.dll",
            "urlmon.dll",
            "userenv.dll",
            "uxtheme.dll",
            "version.dll",
            "winhttp.dll",
            "wininet.dll",
            "winmm.dll",
            "winsta.dll",
            "wtsapi32.dll",
        ],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> s_localAppDataChromeBinaries = new HashSet<string>(
        ["chrome.exe", "elevation_service.exe", "googleupdate.exe", "chrome_proxy.exe", "chrmstp.exe", "updater.exe"],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> s_localAppDataEdgeBinaries = new HashSet<string>(
        ["msedge.exe", "msedgewebview2.exe", "elevation_service.exe", "identity_helper.exe", "microsoftedgeupdate.exe", "msedge_proxy.exe", "pwahelper.exe"],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> s_localAppDataBraveBinaries = new HashSet<string>(
        ["brave.exe", "elevation_service.exe", "braveupdate.exe", "chrmstp.exe"],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> s_localAppDataOperaBinaries = new HashSet<string>(
        ["opera.exe", "opera_autoupdate.exe", "opera_crashreporter.exe", "assistant.exe"],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    private static readonly FrozenSet<string> s_localAppDataOneDriveBinaries = new HashSet<string>(
        ["onedrive.exe"],
        StringComparer.OrdinalIgnoreCase).ToFrozenSet(StringComparer.OrdinalIgnoreCase);

    internal static string NormalizeOriginalFileName(string? rawOriginalFileName)
    {
        if (string.IsNullOrWhiteSpace(rawOriginalFileName))
        {
            return string.Empty;
        }

        string leaf = ExtractFileName(rawOriginalFileName);
        if (leaf.EndsWith(".mui", StringComparison.OrdinalIgnoreCase))
        {
            leaf = leaf[..^4];
        }

        if (leaf.Equals("bsdtar", StringComparison.OrdinalIgnoreCase)
            || leaf.Equals("bsdtar.exe", StringComparison.OrdinalIgnoreCase))
        {
            return "tar.exe";
        }

        if (leaf.Length > 0 && !leaf.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) && !leaf.Contains('.', StringComparison.Ordinal))
        {
            return leaf + ".exe";
        }

        return leaf;
    }

    public static bool IsLolBin(string? imageNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(imageNameOrPath))
        {
            return false;
        }

        string fileName = ExtractFileName(imageNameOrPath);
        return fileName.Length > 0 && LolBinDenyList.Contains(fileName);
    }

    /// <summary>
    /// Returns true ONLY when <paramref name="imagePath"/> resides under an anchored user profile
    /// <c>C:\Users\&lt;user&gt;\AppData\Local\&lt;Browser&gt;\</c> path, is NOT a LOLBin (by disk name
    /// or Authentihash-covered <c>OriginalFilename</c>), AND the Host-verified publisher + binary name
    /// match Microsoft Edge, Google Chrome, or Brave Browser.
    /// </summary>
    public static bool IsVerifiedLocalAppDataBrowser(
        string? imagePath,
        bool signatureValid,
        string? verifiedPublisherOrg,
        string? versionOriginalFileName = null,
        bool isLolBin = false)
    {
        if (!signatureValid || isLolBin || string.IsNullOrWhiteSpace(imagePath) || string.IsNullOrWhiteSpace(verifiedPublisherOrg))
        {
            return false;
        }

        string normalized = NormalizePath(imagePath);
        if (!TryExtractUserLocalAppDataRemainder(normalized, out string remainder))
        {
            return false;
        }

        string diskLeaf = ExtractFileName(normalized);
        string origLeaf = NormalizeOriginalFileName(versionOriginalFileName);
        if (IsLolBin(diskLeaf) || (origLeaf.Length > 0 && IsLolBin(origLeaf)))
        {
            return false;
        }

        string org = verifiedPublisherOrg.Trim();
        if ((org.Equals("Google LLC", StringComparison.OrdinalIgnoreCase)
                || org.Equals("Google Inc", StringComparison.OrdinalIgnoreCase)
                || org.Equals("Google Inc.", StringComparison.OrdinalIgnoreCase))
            && remainder.StartsWith(@"GOOGLE\CHROME\", StringComparison.Ordinal)
            && s_localAppDataChromeBinaries.Contains(diskLeaf)
            && (origLeaf.Length == 0 || s_localAppDataChromeBinaries.Contains(origLeaf)))
        {
            return true;
        }

        if (org.Equals("Microsoft Corporation", StringComparison.OrdinalIgnoreCase)
            && (remainder.StartsWith(@"MICROSOFT\EDGE\", StringComparison.Ordinal)
                || remainder.StartsWith(@"MICROSOFT\EDGEWEBVIEW\", StringComparison.Ordinal)
                || remainder.StartsWith(@"MICROSOFT\EDGECORE\", StringComparison.Ordinal))
            && s_localAppDataEdgeBinaries.Contains(diskLeaf)
            && (origLeaf.Length == 0 || s_localAppDataEdgeBinaries.Contains(origLeaf)))
        {
            return true;
        }

        if ((org.Equals("Brave Software, Inc.", StringComparison.OrdinalIgnoreCase)
                || org.Equals("Brave Software Inc.", StringComparison.OrdinalIgnoreCase)
                || org.Equals("Brave Software, Inc", StringComparison.OrdinalIgnoreCase)
                || org.Equals("Brave Software Inc", StringComparison.OrdinalIgnoreCase))
            && remainder.StartsWith(@"BRAVESOFTWARE\", StringComparison.Ordinal)
            && s_localAppDataBraveBinaries.Contains(diskLeaf)
            && (origLeaf.Length == 0 || s_localAppDataBraveBinaries.Contains(origLeaf)))
        {
            return true;
        }

        if ((org.Equals("Opera Norway AS", StringComparison.OrdinalIgnoreCase)
                || org.Equals("Opera Software AS", StringComparison.OrdinalIgnoreCase)
                || org.Equals("Opera Software ASA", StringComparison.OrdinalIgnoreCase))
            && remainder.StartsWith(@"PROGRAMS\OPERA\", StringComparison.Ordinal)
            && s_localAppDataOperaBinaries.Contains(diskLeaf)
            && (origLeaf.Length == 0 || s_localAppDataOperaBinaries.Contains(origLeaf)))
        {
            return true;
        }

        if (org.Equals("Microsoft Corporation", StringComparison.OrdinalIgnoreCase)
            && remainder.StartsWith(@"MICROSOFT\ONEDRIVE\", StringComparison.Ordinal)
            && s_localAppDataOneDriveBinaries.Contains(diskLeaf)
            && (origLeaf.Length == 0 || s_localAppDataOneDriveBinaries.Contains(origLeaf)))
        {
            return true;
        }

        return false;
    }

    private static bool TryExtractUserLocalAppDataRemainder(string normalizedUpperPath, out string remainder)
    {
        remainder = string.Empty;
        // Anchor strictly to <Drive>:\USERS\<singleUserSegment>\APPDATA\LOCAL\...
        if (normalizedUpperPath.Length < 28
            || normalizedUpperPath[1] != ':'
            || !normalizedUpperPath.AsSpan(2).StartsWith(@"\USERS\", StringComparison.Ordinal))
        {
            return false;
        }

        int userStart = 9;
        int nextSlash = normalizedUpperPath.IndexOf('\\', userStart);
        if (nextSlash <= userStart)
        {
            return false;
        }

        const string LocalAppDataMarker = @"\APPDATA\LOCAL\";
        if (!normalizedUpperPath.AsSpan(nextSlash).StartsWith(LocalAppDataMarker, StringComparison.Ordinal))
        {
            return false;
        }

        remainder = normalizedUpperPath[(nextSlash + LocalAppDataMarker.Length)..];
        return remainder.Length > 0;
    }

    public static bool IsRedlineBehavior(
        string? ruleId,
        string? groupKey,
        IReadOnlyList<string>? attckIds,
        IReadOnlyList<string>? maliciousAxes,
        bool isUnbackedMemoryExecution)
    {
        if (isUnbackedMemoryExecution)
        {
            return true;
        }

        if (RuleCatalogMetadata.TryGet(ruleId, out RuleCatalogEntry? catalogEntry)
            && catalogEntry is not null)
        {
            return catalogEntry.IsRedline;
        }

        if ((!string.IsNullOrWhiteSpace(ruleId) && ruleId.StartsWith("HostSignature.", StringComparison.OrdinalIgnoreCase))
            || (!string.IsNullOrWhiteSpace(groupKey) && groupKey.StartsWith("HostSignature", StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (attckIds is { Count: > 0 })
        {
            for (int i = 0; i < attckIds.Count; i++)
            {
                string raw = attckIds[i];
                if (string.IsNullOrWhiteSpace(raw))
                {
                    continue;
                }

                string trimmed = raw.Trim();
                int dot = trimmed.IndexOf('.');
                string root = dot > 0 ? trimmed[..dot] : trimmed;
                if (s_redlineAttckRoots.Contains(root))
                {
                    return true;
                }
            }
        }

        if (maliciousAxes is { Count: > 0 })
        {
            for (int i = 0; i < maliciousAxes.Count; i++)
            {
                if (!string.IsNullOrWhiteSpace(maliciousAxes[i])
                    && s_redlineMaliciousAxes.Contains(maliciousAxes[i].Trim()))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static bool IsLowConfidenceNoiseRuleGroup(
        string? ruleId,
        string? groupKey,
        CoreAstaRuleLayer layer,
        TelemetrySignalSeverity severity)
    {
        _ = groupKey;
        if (layer == CoreAstaRuleLayer.Custom || severity >= TelemetrySignalSeverity.Critical)
        {
            return false;
        }

        if (severity >= TelemetrySignalSeverity.High && layer != CoreAstaRuleLayer.Generic)
        {
            return false;
        }

        if (RuleCatalogMetadata.TryGet(ruleId, out RuleCatalogEntry? catalogEntry)
            && catalogEntry is not null)
        {
            if (catalogEntry.IsRedline)
            {
                return false;
            }

            if (catalogEntry.IsLowConfidenceNoise)
            {
                return true;
            }

            return layer == CoreAstaRuleLayer.Generic
                && severity <= TelemetrySignalSeverity.Medium
                && !catalogEntry.IsStrong
                && catalogEntry.HardCeilingCap >= RuleCatalogMetadata.NoHardCeiling;
        }

        return layer == CoreAstaRuleLayer.Generic && severity <= TelemetrySignalSeverity.Medium;
    }

    /// <summary>
    /// Returns <see langword="true"/> ONLY when <paramref name="modulePath"/> is a sideload-prone
    /// <c>.dll</c>, <c>.cpl</c>, or <c>.ocx</c> loaded from user-writable, app-local, or shared paths,
    /// or shadowing a <c>System32</c> DLL name — strictly exempting <c>.pyd</c>/<c>.node</c> native
    /// extensions under <c>site-packages</c>/<c>node_modules</c> and legitimate OS directories.
    /// </summary>
    public static bool IsSideloadProneModule(string? modulePath, string? processImagePath)
    {
        if (string.IsNullOrWhiteSpace(modulePath))
        {
            return false;
        }

        string normalized = NormalizePath(modulePath);
        if (normalized.Length == 0)
        {
            return false;
        }

        string fileName = ExtractFileName(normalized);
        string ext = Path.GetExtension(fileName);
        if ((string.Equals(ext, ".pyd", StringComparison.OrdinalIgnoreCase)
                && normalized.Contains(@"\SITE-PACKAGES\", StringComparison.Ordinal))
            || (string.Equals(ext, ".node", StringComparison.OrdinalIgnoreCase)
                && normalized.Contains(@"\NODE_MODULES\", StringComparison.Ordinal)))
        {
            return false;
        }

        if (IsProtectedWindowsSystemDirectory(normalized))
        {
            return false;
        }

        // Any unsigned kernel ModuleLoad outside protected OS directories and outside Program Files
        // (including custom root dirs like C:\Staging\evil.dat/.drv/.ax/.xll or extensionless PE)
        // or app-local to a signed process is sideload-prone.
        if (!IsInProgramFiles(normalized))
        {
            return true;
        }

        if (IsAppLocalToProcess(normalized, processImagePath))
        {
            return true;
        }

        return s_sideloadProneExtensions.Contains(ext) && IsShadowingSystem32DllName(fileName);
    }

    internal static bool HasLoadableModuleExtension(string normalizedPath) =>
        s_sideloadProneExtensions.Contains(Path.GetExtension(normalizedPath));

    internal static bool IsProtectedWindowsSystemDirectory(string normalizedUpperPath) =>
        normalizedUpperPath.StartsWith(@"C:\WINDOWS\SYSTEM32\", StringComparison.Ordinal)
        || normalizedUpperPath.StartsWith(@"C:\WINDOWS\SYSWOW64\", StringComparison.Ordinal)
        || normalizedUpperPath.StartsWith(@"C:\WINDOWS\WINSXS\", StringComparison.Ordinal)
        || normalizedUpperPath.StartsWith(@"C:\WINDOWS\MICROSOFT.NET\", StringComparison.Ordinal);

    internal static bool IsInProgramFiles(string normalizedUpperPath) =>
        normalizedUpperPath.StartsWith(@"C:\PROGRAM FILES\", StringComparison.Ordinal)
        || normalizedUpperPath.StartsWith(@"C:\PROGRAM FILES (X86)\", StringComparison.Ordinal);

    private static bool IsUserWritableOrSharedPath(string normalizedUpperPath) =>
        normalizedUpperPath.StartsWith(@"\\", StringComparison.Ordinal)
        || normalizedUpperPath.StartsWith(@"C:\SHARED\", StringComparison.Ordinal)
        || normalizedUpperPath.StartsWith(@"C:\USERS\", StringComparison.Ordinal)
        || normalizedUpperPath.StartsWith(@"C:\PROGRAMDATA\", StringComparison.Ordinal)
        || normalizedUpperPath.StartsWith(@"C:\WINDOWS\TEMP\", StringComparison.Ordinal)
        || normalizedUpperPath.Contains(@"\TEMP\", StringComparison.Ordinal)
        || (normalizedUpperPath.Length >= 3
            && char.IsAsciiLetter(normalizedUpperPath[0])
            && normalizedUpperPath[0] != 'C'
            && normalizedUpperPath[1] == ':'
            && normalizedUpperPath[2] == '\\');

    private static bool IsAppLocalToProcess(string normalizedModulePath, string? processImagePath)
    {
        if (string.IsNullOrWhiteSpace(processImagePath))
        {
            return false;
        }

        string normalizedProc = NormalizePath(processImagePath);
        if (normalizedProc.Length == 0 || IsProtectedWindowsSystemDirectory(normalizedProc))
        {
            return false;
        }

        int procSlash = normalizedProc.LastIndexOf('\\');
        if (procSlash <= 2)
        {
            return false;
        }

        ReadOnlySpan<char> procDirWithSlash = normalizedProc.AsSpan(0, procSlash + 1);
        return normalizedModulePath.AsSpan().StartsWith(procDirWithSlash, StringComparison.Ordinal);
    }

    private static bool IsShadowingSystem32DllName(string fileName)
    {
        if (string.IsNullOrWhiteSpace(fileName))
        {
            return false;
        }

        if (s_knownSystem32SideloadDllNames.Contains(fileName))
        {
            return true;
        }

        if (fileName.IndexOfAny(['\\', '/', ':']) >= 0)
        {
            return false;
        }

        string systemDir = Environment.SystemDirectory;
        return !string.IsNullOrWhiteSpace(systemDir)
            && File.Exists(Path.Combine(systemDir, fileName));
    }

    public static TrustDampingDecision Evaluate(
        ProcessTrustSnapshot? processTrust,
        TrustDampingContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        ImageSignatureTrustTier tier = processTrust?.TrustTier ?? ImageSignatureTrustTier.Unknown;
        string? org = processTrust is { SignatureValid: true } ? processTrust.VerifiedPublisherOrg : null;

        // 1. Absolute zero-damping redlines first (always 1.0x regardless of signature).
        if (IsRedlineBehavior(
            context.RuleId,
            context.GroupKey,
            context.AttckIds,
            context.MaliciousAxes,
            context.IsUnbackedMemoryExecution))
        {
            return new TrustDampingDecision(1.0, false, "RedlineZeroDamping", tier, org);
        }

        if (context.HasCrossTacticHighSeverityEvidence
            || (processTrust?.HasHighSeverityCrossTacticEvidence ?? false))
        {
            return new TrustDampingDecision(1.0, false, "CrossTacticHighSeverityEvidence", tier, org);
        }

        if (context.Layer == CoreAstaRuleLayer.Custom || context.Severity >= TelemetrySignalSeverity.Critical)
        {
            return new TrustDampingDecision(1.0, false, "SeverityOrCustomExcluded", tier, org);
        }

        // 2. Process trust presence and revocation / mixed-trust lineage checks.
        if (processTrust is null)
        {
            return new TrustDampingDecision(1.0, false, "NoProcessTrustRecord", ImageSignatureTrustTier.Unknown, null);
        }

        if (processTrust.IsLolBin || IsLolBin(context.ImagePath ?? processTrust.ImagePath))
        {
            return new TrustDampingDecision(1.0, false, "LolBinDenied", tier, org);
        }

        if (processTrust.IsMixedTrustLineage)
        {
            return new TrustDampingDecision(1.0, false, "MixedTrustLineageRevoked", tier, org);
        }

        if (processTrust.DampingRevoked || !processTrust.SignatureValid || processTrust.Anomalies != HostAuthenticodeAnomalies.None)
        {
            return new TrustDampingDecision(1.0, false, "SignatureNotCleanOrRevoked", tier, null);
        }

        // A valid signature says who made this program, not who is using it.
        if (processTrust.ChainTrust == ProcessChainTrust.UntrustedAncestor)
        {
            return new TrustDampingDecision(1.0, false, "UntrustedAncestor", tier, org);
        }

        // A setup program that runs its own unsigned plug-in is not suspicious for it, but not fully signed either.
        if (processTrust.HasOwnInstallerPlugin)
        {
            return new TrustDampingDecision(1.0, false, "UnsignedInstallerPlugin", tier, org);
        }

        // 3. NO unsigned-installer carve-out: ONLY verified signed tiers qualify.
        if (tier is not (ImageSignatureTrustTier.MicrosoftOs
            or ImageSignatureTrustTier.MicrosoftApp
            or ImageSignatureTrustTier.TrustedVendor))
        {
            return new TrustDampingDecision(1.0, false, "UntrustedOrUnsignedNoCarveOut", tier, null);
        }

        // 4. Scoped strictly to low-confidence installer/noise rule groups.
        if (!IsLowConfidenceNoiseRuleGroup(context.RuleId, context.GroupKey, context.Layer, context.Severity))
        {
            return new TrustDampingDecision(1.0, false, "RuleGroupNotDampable", tier, org);
        }

        if (processTrust.IsVerifiedLocalAppDataBrowser)
        {
            return new TrustDampingDecision(
                VerifiedLocalAppDataBrowserMultiplier,
                true,
                "VerifiedLocalAppDataBrowser",
                tier,
                org);
        }

        double multiplier = tier switch
        {
            ImageSignatureTrustTier.MicrosoftOs => MicrosoftOsNonLolBinMultiplier,
            ImageSignatureTrustTier.MicrosoftApp => MicrosoftAppMultiplier,
            ImageSignatureTrustTier.TrustedVendor => TrustedVendorMultiplier,
            _ => 1.0,
        };

        return new TrustDampingDecision(
            multiplier,
            multiplier < 1.0,
            multiplier < 1.0 ? $"Verified{tier}" : "NoDamping",
            tier,
            org);
    }

    internal static string NormalizePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        string trimmed = path.Trim().Trim('"').Replace('/', '\\');
        while (trimmed.StartsWith(@"\\?\", StringComparison.Ordinal)
            || trimmed.StartsWith(@"\??\", StringComparison.Ordinal))
        {
            trimmed = trimmed[4..];
        }

        if (trimmed.EndsWith("::$DATA", StringComparison.OrdinalIgnoreCase) && trimmed.Length > 7)
        {
            trimmed = trimmed[..^7];
        }
        else if (trimmed.EndsWith(":$DATA", StringComparison.OrdinalIgnoreCase) && trimmed.Length > 6)
        {
            trimmed = trimmed[..^6];
        }

        return trimmed.ToUpperInvariant();
    }

    internal static string ExtractFileName(string? imageNameOrPath)
    {
        if (string.IsNullOrWhiteSpace(imageNameOrPath))
        {
            return string.Empty;
        }

        string trimmed = imageNameOrPath.Trim().Trim('"');
        int slash = Math.Max(trimmed.LastIndexOf('\\'), trimmed.LastIndexOf('/'));
        return slash >= 0 ? trimmed[(slash + 1)..] : trimmed;
    }

    internal static bool IsTempOrAppDataPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return false;
        }

        string normalized = NormalizePath(path);
        return normalized.Contains(@"\APPDATA\LOCAL\TEMP\", StringComparison.Ordinal)
            || normalized.Contains(@"\WINDOWS\TEMP\", StringComparison.Ordinal)
            || normalized.Contains(@"\APPDATA\ROAMING\", StringComparison.Ordinal)
            || normalized.Contains(@"\APPDATA\LOCAL\", StringComparison.Ordinal);
    }
}

/// <summary>
/// Per-sandbox Host-authoritative image signature and process trust table.
/// Tracks pre-seeded host-verified launch files (with writable-copy invalidation),
/// per-process <c>(Pid, ProcessStartKey)</c> &amp; path trust states, <c>MixedTrustLineage</c>
/// parent damping revocation, scoped <see cref="TrustDampingPolicy"/> evaluation, and high-confidence
/// <c>T1553.002</c> anomaly synthesis.
/// </summary>
internal sealed partial class ProcessTrustTable
{
    private readonly record struct ProcessKey(int ProcessId, ulong ProcessStartKey);

    private sealed class PreSeededLaunchEntry
    {
        public PreSeededLaunchEntry(PreVerifiedLaunchFileSignature signature, string normalizedGuestPath)
        {
            Signature = signature;
            NormalizedGuestPath = normalizedGuestPath;
        }

        public PreVerifiedLaunchFileSignature Signature { get; }

        public string NormalizedGuestPath { get; }

        public bool IsInvalidated { get; set; }

        public string? InvalidationReason { get; set; }
    }

    internal sealed class ProcessTrustRecord
    {
        public int ProcessId;
        public ulong ProcessStartKey;
        public int ParentProcessId;
        public ulong ParentProcessStartKey;

        /// <summary>The parent named by the process itself, set only when another process really created it.</summary>
        public int DeclaredParentProcessId;
        public ulong DeclaredParentProcessStartKey;
        public string? ImagePath;
        public string? NormalizedImagePath;
        public string? ImageName;
        public ImageSignatureTrustTier TrustTier = ImageSignatureTrustTier.Unknown;
        public bool SignatureValid;
        public string? VerifiedPublisherOrg;
        public string? OriginalFileName;
        public bool IsHostPreVerified;
        public bool IsLolBin;
        public bool IsVerifiedLocalAppDataBrowser;
        public bool IsMixedTrustLineage;
        public List<InjectionSource>? InjectionSources;
        public List<ForeignModule>? ForeignModules;
        public bool HasPendingSideloadProneUnsignedModule;
        public bool HasMediumSuspiciousBehavior;
        public bool HasHighSeverityCrossTacticEvidence;

        /// <summary>
        /// The latest inspection ended without a verdict (too large, budget spent, or unreadable). Cancels
        /// damping like <see cref="DampingRevoked"/> but, unlike it, is lifted by a later complete verdict.
        /// </summary>
        public bool HasIncompleteVerdict;

        /// <summary>The guest has reported on this image, with or without a usable result.</summary>
        public bool HasGuestVerdict;

        /// <summary>
        /// The start of this process has been reported, so its parent is known. A signature or an injection can be
        /// reported before that.
        /// </summary>
        public bool HasStartRecord;

        [JsonIgnore]
        public long FirstSeenTimestamp;
        public List<DroppedModule>? DroppedSystemModules;
        public List<string>? InstallerPlugins;
        public bool DampingRevoked;
        public GuestImageHeaderMatchState LiveHeaderState = GuestImageHeaderMatchState.NotChecked;
        public HostAuthenticodeAnomalies Anomalies = HostAuthenticodeAnomalies.None;
        public PeInstallerRuntimeMarker Marker = PeInstallerRuntimeMarker.None;
        public StaticCapabilityBits StaticCapabilityBits = StaticCapabilityBits.None;
        public StaticStructuralAnomalies StaticStructuralFlags = StaticStructuralAnomalies.None;
        public StaticCapabilityProfile? StaticProfile;
    }

    private const int MaxPreSeededEntries = 1024;
    private const int MaxProcessEntries = 4096;
    private const int MaxStaticProfileEntries = 128;
    private const int MaxAncestorWalkDepth = 8;

    /// <summary>
    /// The programs through which Windows starts others for the user or the system, each at the only places where
    /// Windows installs it.
    /// </summary>
    private static readonly FrozenSet<string> s_windowsLauncherPaths = new HashSet<string>(
        [
            @"C:\WINDOWS\EXPLORER.EXE",
            @"C:\WINDOWS\SYSTEM32\RUNTIMEBROKER.EXE",
            @"C:\WINDOWS\SYSTEM32\SERVICES.EXE",
            @"C:\WINDOWS\SYSTEM32\SIHOST.EXE",
            @"C:\WINDOWS\SYSTEM32\SVCHOST.EXE",
            @"C:\WINDOWS\SYSTEM32\USERINIT.EXE",
            @"C:\WINDOWS\SYSTEM32\WINLOGON.EXE",
            @"C:\WINDOWS\SYSWOW64\SVCHOST.EXE",
            @"C:\WINDOWS\SYSWOW64\USERINIT.EXE",
        ],
        StringComparer.Ordinal).ToFrozenSet(StringComparer.Ordinal);

    private readonly Lock _lock = new();
    private readonly Dictionary<string, PreSeededLaunchEntry> _preSeededByGuestPath =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<ProcessKey, ProcessTrustRecord> _byProcessKey = [];
    private readonly Dictionary<int, ProcessKey> _latestKeyByPid = [];
    private readonly Dictionary<string, StaticCapabilityProfile> _staticProfilesByKey =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, StaticCapabilityProfile> _staticProfilesByGuestPath =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _excludedInfrastructurePrefixes =
        new(StringComparer.OrdinalIgnoreCase);
    private readonly Func<long> _timestampProvider;

    public ProcessTrustTable(Func<long>? timestampProvider = null)
    {
        _timestampProvider = timestampProvider ?? Stopwatch.GetTimestamp;
    }

    /// <summary>
    /// Registers sandbox-owned guest infrastructure directory prefixes (e.g., per-sandbox randomized
    /// API hook DLL staging directory) so self-injected Sandvisor modules are never treated as
    /// untrusted third-party sideloaded DLLs on signed processes.
    /// </summary>
    public void SyncExcludedInfrastructurePrefixes(IEnumerable<string>? prefixes)
    {
        if (prefixes is null)
        {
            return;
        }

        lock (_lock)
        {
            foreach (string raw in prefixes)
            {
                string normalized = TrustDampingPolicy.NormalizePath(raw).TrimEnd('\\');
                if (normalized.Length > 3)
                {
                    _excludedInfrastructurePrefixes.Add(normalized);
                }
            }
        }
    }

    private bool IsExcludedInfrastructureModuleLocked(string? modulePath)
    {
        if (_excludedInfrastructurePrefixes.Count == 0 || string.IsNullOrWhiteSpace(modulePath))
        {
            return false;
        }

        string normalized = TrustDampingPolicy.NormalizePath(modulePath);
        if (normalized.Length == 0)
        {
            return false;
        }

        foreach (string prefix in _excludedInfrastructurePrefixes)
        {
            if (normalized.Length >= prefix.Length
                && normalized.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
                && (normalized.Length == prefix.Length || normalized[prefix.Length] == '\\'))
            {
                return true;
            }
        }

        return false;
    }

    /// <summary>
    /// Resets per-boot tracked process trust state and clears writable pre-seeded launch entries
    /// (preserving only immutable read-only Plan 9 mount pre-seeds if re-booted in-place).
    /// Files written to Windows folders are still there after a reboot, so that evidence is kept.
    /// </summary>
    public void ResetForNewBoot()
    {
        lock (_lock)
        {
            _hasEarlierRun = true;
            ClearBootStateLocked();

            List<string>? writableToRemove = null;
            foreach (KeyValuePair<string, PreSeededLaunchEntry> pair in _preSeededByGuestPath)
            {
                if (pair.Value.Signature.IsWritableCopy)
                {
                    writableToRemove ??= [];
                    writableToRemove.Add(pair.Key);
                }
            }

            if (writableToRemove is not null)
            {
                for (int i = 0; i < writableToRemove.Count; i++)
                {
                    _ = _preSeededByGuestPath.Remove(writableToRemove[i]);
                }
            }

            // Retain pre-launch Host static profiles for surviving immutable read-only mounts; clear per-boot guest hints.
            List<string>? ephemeralProfileKeys = null;
            foreach (KeyValuePair<string, StaticCapabilityProfile> pair in _staticProfilesByKey)
            {
                if (pair.Value.SourceKind != StaticArtifactSourceKind.PreLaunchMapped)
                {
                    ephemeralProfileKeys ??= [];
                    ephemeralProfileKeys.Add(pair.Key);
                }
            }

            if (ephemeralProfileKeys is not null)
            {
                for (int i = 0; i < ephemeralProfileKeys.Count; i++)
                {
                    _ = _staticProfilesByKey.Remove(ephemeralProfileKeys[i]);
                }
            }

            _staticProfilesByGuestPath.Clear();
            foreach (StaticCapabilityProfile surviving in _staticProfilesByKey.Values)
            {
                string normPath = TrustDampingPolicy.NormalizePath(surviving.GuestPathOrArtifactRef);
                if (normPath.Length > 0)
                {
                    _staticProfilesByGuestPath[normPath] = surviving;
                }
            }
        }
    }

    /// <summary>
    /// Seeds a pre-Slice-0 Host-verified launch file (from copied-in file or read-only Plan 9 mount).
    /// </summary>
    public void SeedHostVerifiedLaunchFile(PreVerifiedLaunchFileSignature signature)
    {
        ArgumentNullException.ThrowIfNull(signature);
        string normalized = TrustDampingPolicy.NormalizePath(signature.GuestPath);
        if (normalized.Length == 0)
        {
            return;
        }

        lock (_lock)
        {
            // The guest does not report its agent's own writes, so a file copied in by the host is recorded here.
            if (signature.IsWritableCopy)
            {
                RecordFileWriteLocked(normalized, action: null);
            }

            if (_preSeededByGuestPath.Count >= MaxPreSeededEntries && !_preSeededByGuestPath.ContainsKey(normalized))
            {
                return;
            }

            _preSeededByGuestPath[normalized] = new PreSeededLaunchEntry(signature, normalized);
            if (signature.StaticProfile is not null)
            {
                RecordStaticCapabilityProfileLocked(signature.StaticProfile);
            }
        }
    }

    /// <summary>
    /// Records a Host-computed or Guest Tag 12 synthesized <see cref="StaticCapabilityProfile"/>,
    /// keeping richer Host profiles over lightweight Guest Tag 12 hints and attaching capability
    /// metadata to matching tracked processes.
    /// </summary>
    public void RecordStaticCapabilityProfile(StaticCapabilityProfile profile)
    {
        ArgumentNullException.ThrowIfNull(profile);
        lock (_lock)
        {
            RecordStaticCapabilityProfileLocked(profile);
        }
    }

    public IReadOnlyList<StaticCapabilityProfile> GetStaticCapabilityProfiles(int maxCount = 16)
    {
        int cap = Math.Max(1, maxCount);
        lock (_lock)
        {
            if (_staticProfilesByKey.Count == 0)
            {
                return [];
            }

            var ordered = new List<StaticCapabilityProfile>(_staticProfilesByKey.Values);
            ordered.Sort(static (a, b) =>
            {
                int specCmp = b.HasHighSpecificityMaliciousPrimitive.CompareTo(a.HasHighSpecificityMaliciousPrimitive);
                if (specCmp != 0)
                {
                    return specCmp;
                }

                int hostCmp = (b.SourceKind != StaticArtifactSourceKind.GuestLaunchedPeHint)
                    .CompareTo(a.SourceKind != StaticArtifactSourceKind.GuestLaunchedPeHint);
                if (hostCmp != 0)
                {
                    return hostCmp;
                }

                int capCmp = b.Capabilities.Count.CompareTo(a.Capabilities.Count);
                if (capCmp != 0)
                {
                    return capCmp;
                }

                return b.MaxCodeOrContentEntropy.CompareTo(a.MaxCodeOrContentEntropy);
            });

            return ordered.Count <= cap ? ordered : ordered.GetRange(0, cap);
        }
    }

    /// <summary>
    /// Records a kernel ETW module-load signing signal (<c>SignatureLevel == 1</c> unsigned)
    /// without overwriting the hosting process's main EXE trust entry. Sets
    /// <see cref="ProcessTrustSnapshot.IsMixedTrustLineage"/> and revokes trust damping
    /// (<c>tau = 1.00x</c>) ONLY when <paramref name="kernelSignatureLevel"/> is <c>1</c>
    /// AND <see cref="TrustDampingPolicy.IsSideloadProneModule"/> matches, or when the module lies in a
    /// protected Windows folder and was dropped there during the session (level <c>0</c> or <c>1</c>).
    /// </summary>
    public bool RecordLoadedModuleSignal(
        int processId,
        ulong processStartKey,
        string? modulePath,
        byte kernelSignatureLevel)
    {
        if (processId <= 4 || kernelSignatureLevel > 1 || string.IsNullOrWhiteSpace(modulePath))
        {
            return false;
        }

        string normalizedModulePath = TrustDampingPolicy.NormalizePath(modulePath);
        bool isForeignModule = IsForeignModulePath(normalizedModulePath);
        bool isSystemModule = !isForeignModule && TrustDampingPolicy.IsProtectedWindowsSystemDirectory(normalizedModulePath);
        if (kernelSignatureLevel != 1 && !isSystemModule && !isForeignModule)
        {
            return false;
        }

        lock (_lock)
        {
            ProcessTrustRecord? rec = TryFindRecordLocked(processId, processStartKey);
            if (rec is null)
            {
                return false;
            }

            if (IsExcludedInfrastructureModuleLocked(modulePath))
            {
                return false;
            }

            if (isSystemModule)
            {
                return RecordSystemModuleLocked(rec, normalizedModulePath, kernelSignatureLevel);
            }

            _ = RecordForeignModuleLocked(rec, normalizedModulePath);
            if (kernelSignatureLevel != 1)
            {
                return false;
            }

            if (TryAttachInstallerPlugin(rec, normalizedModulePath))
            {
                return HasUntrustedModuleLocked(rec, writerResults: []);
            }

            if (!TrustDampingPolicy.IsSideloadProneModule(modulePath, rec.ImagePath))
            {
                return false;
            }

            MarkSideloadedModule(rec);
            return rec.SignatureValid;
        }
    }

    /// <summary>
    /// Invalidates a writable copied-in launch file entry on ANY guest <c>file.write</c>,
    /// <c>file.create</c>, or <c>file.rename</c> targeting <paramref name="guestPath"/>, and remembers writes
    /// to protected Windows folders together with the process that made them.
    /// Read-only Plan 9 mapped files cannot be modified by the guest and remain valid unless
    /// invalidated by a conflicting Tag 7 Authentihash or <c>ToctouMismatch</c>.
    /// </summary>
    public bool InvalidateWritablePath(
        string? guestPath,
        string? reason = null,
        int writerProcessId = 0,
        ulong writerProcessStartKey = 0ul)
    {
        string normalized = MapAdminShareToLocalPath(TrustDampingPolicy.NormalizePath(guestPath));
        if (normalized.Length == 0)
        {
            return false;
        }

        lock (_lock)
        {
            RecordFileWriteLocked(normalized, reason, writerProcessId, writerProcessStartKey);

            string effectiveReason = string.IsNullOrWhiteSpace(reason) ? "GuestWritablePathMutated" : reason;
            List<string>? invalidatedPaths = null;

            if (_preSeededByGuestPath.TryGetValue(normalized, out PreSeededLaunchEntry? exact)
                && exact.Signature.IsWritableCopy
                && !exact.IsInvalidated)
            {
                exact.IsInvalidated = true;
                exact.InvalidationReason = effectiveReason;
                invalidatedPaths ??= [];
                invalidatedPaths.Add(exact.NormalizedGuestPath);
            }

            // Also invalidate any writable pre-seeded entry under a mutated/renamed parent directory
            // (prevents directory-swap laundering of DropDir -> DropDir_old + EvilDir -> DropDir).
            string dirPrefix = normalized.EndsWith('\\') ? normalized : string.Concat(normalized, "\\");
            foreach (PreSeededLaunchEntry candidate in _preSeededByGuestPath.Values)
            {
                if (!candidate.IsInvalidated
                    && candidate.Signature.IsWritableCopy
                    && candidate.NormalizedGuestPath.StartsWith(dirPrefix, StringComparison.Ordinal))
                {
                    candidate.IsInvalidated = true;
                    candidate.InvalidationReason = effectiveReason;
                    invalidatedPaths ??= [];
                    invalidatedPaths.Add(candidate.NormalizedGuestPath);
                }
            }

            if (invalidatedPaths is null)
            {
                return false;
            }

            // Revoke host-pre-verified trust on any existing process bound to invalidated writable paths.
            foreach (ProcessTrustRecord rec in _byProcessKey.Values)
            {
                if (!rec.IsHostPreVerified || string.IsNullOrEmpty(rec.NormalizedImagePath))
                {
                    continue;
                }

                for (int i = 0; i < invalidatedPaths.Count; i++)
                {
                    if (string.Equals(rec.NormalizedImagePath, invalidatedPaths[i], StringComparison.Ordinal))
                    {
                        rec.IsHostPreVerified = false;
                        rec.SignatureValid = false;
                        rec.TrustTier = ImageSignatureTrustTier.Unknown;
                        rec.VerifiedPublisherOrg = null;
                        rec.DampingRevoked = true;
                        break;
                    }
                }
            }

            return true;
        }
    }

    /// <summary>
    /// Checks whether a pre-seeded launch file entry for <paramref name="guestPath"/> is currently valid (not invalidated).
    /// </summary>
    public bool TryGetActivePreSeededLaunchFile(string? guestPath, out PreVerifiedLaunchFileSignature? signature)
    {
        signature = null;
        string normalized = TrustDampingPolicy.NormalizePath(guestPath);
        if (normalized.Length == 0)
        {
            return false;
        }

        lock (_lock)
        {
            if (_preSeededByGuestPath.TryGetValue(normalized, out PreSeededLaunchEntry? entry)
                && !entry.IsInvalidated)
            {
                signature = entry.Signature;
                return true;
            }

            return false;
        }
    }

    /// <summary>
    /// Records process creation lineage and immediately attaches any active pre-Slice-0 host-verified
    /// launch file trust record for <paramref name="imagePath"/>. <paramref name="parentProcessId"/> is the
    /// process that really created this one; <paramref name="declaredParentProcessId"/> is given when the
    /// process names a different parent. With <paramref name="isStartPending"/> only the parent that the process names
    /// is known, and who really created it is reported later.
    /// </summary>
    public ProcessTrustSnapshot RecordProcessLineage(
        int processId,
        ulong processStartKey,
        int parentProcessId,
        ulong parentProcessStartKey,
        string? imagePath,
        int declaredParentProcessId = 0,
        ulong declaredParentProcessStartKey = 0ul,
        bool isStartPending = false)
    {
        string normalizedPath = TrustDampingPolicy.NormalizePath(imagePath);
        string imageName = TrustDampingPolicy.ExtractFileName(imagePath);
        bool isLolBin = TrustDampingPolicy.IsLolBin(imageName);

        lock (_lock)
        {
            ProcessTrustRecord rec = GetOrCreateRecordLocked(processId, processStartKey);
            rec.HasStartRecord |= !isStartPending;
            if (parentProcessId > 0)
            {
                // The creator can become known after the declared parent; its start key belongs to that parent only.
                if (rec.ParentProcessId != parentProcessId)
                {
                    rec.ParentProcessStartKey = 0ul;
                }

                rec.ParentProcessId = parentProcessId;
            }

            if (parentProcessStartKey != 0ul)
            {
                rec.ParentProcessStartKey = parentProcessStartKey;
            }

            if (declaredParentProcessId > 0)
            {
                rec.DeclaredParentProcessId = declaredParentProcessId;
                rec.DeclaredParentProcessStartKey = declaredParentProcessStartKey;
            }

            if (!string.IsNullOrWhiteSpace(imagePath))
            {
                rec.ImagePath = imagePath;
                rec.NormalizedImagePath = normalizedPath;
                rec.ImageName = imageName;
                // Keep IsLolBin monotonic per (PID, ProcessStartKey) so subsequent process-revision
                // batches never erase a VersionOriginalFileName match for a renamed Microsoft LOLBin.
                rec.IsLolBin |= isLolBin;
            }

            // Pre-Slice-0 trust inheritance: apply valid host-verified launch signature immediately!
            if (rec.TrustTier == ImageSignatureTrustTier.Unknown
                && normalizedPath.Length > 0
                && _preSeededByGuestPath.TryGetValue(normalizedPath, out PreSeededLaunchEntry? preSeed)
                && !preSeed.IsInvalidated)
            {
                ApplyVerificationResultToRecord(
                    rec,
                    preSeed.Signature.VerificationResult,
                    isHostPreVerified: true,
                    liveHeaderState: GuestImageHeaderMatchState.NotChecked);
                if (preSeed.Signature.StaticProfile is not null)
                {
                    AttachStaticProfileToRecord(rec, preSeed.Signature.StaticProfile);
                }
            }
            else if (normalizedPath.Length > 0
                && _staticProfilesByGuestPath.TryGetValue(normalizedPath, out StaticCapabilityProfile? matchedProfile))
            {
                AttachStaticProfileToRecord(rec, matchedProfile);
            }

            return CreateSnapshotLocked(rec);
        }
    }

    /// <summary>
    /// Applies a Host-verified Tag 7/12 guest image signature event to the process trust table,
    /// handling <see cref="GuestImageKind.LoadedModule"/> and <see cref="GuestImageKind.KernelDriver"/>
    /// without overwriting main EXE entries, cross-checking against any pre-seeded host launch file,
    /// and returning any synthesized high-confidence <c>T1553.002</c> anomaly descriptors.
    /// </summary>
    public IReadOnlyList<SignatureAnomalyDescriptor> RecordGuestImageSignature(
        GuestProcessImageSignatureEvent guestEvent,
        HostAuthenticodeVerificationResult verification)
    {
        ArgumentNullException.ThrowIfNull(guestEvent);
        ArgumentNullException.ThrowIfNull(verification);

        if (guestEvent.ImageKind is GuestImageKind.LoadedModule or GuestImageKind.KernelDriver)
        {
            if (guestEvent.ImageKind == GuestImageKind.LoadedModule && guestEvent.ProcessId > 4)
            {
                lock (_lock)
                {
                    ProcessTrustRecord? hostProc = TryFindRecordLocked(guestEvent.ProcessId, guestEvent.ProcessStartKey);
                    if (hostProc is not null && !IsExcludedInfrastructureModuleLocked(guestEvent.ImagePath))
                    {
                        string normalizedModulePath = TrustDampingPolicy.NormalizePath(guestEvent.ImagePath);
                        RecordForeignModuleVerdictLocked(hostProc, normalizedModulePath, verification);
                        bool isUntrusted = IsConfirmedUntrustedVerification(verification);
                        if (isUntrusted && TrustDampingPolicy.IsProtectedWindowsSystemDirectory(normalizedModulePath))
                        {
                            // The Host has checked the file itself, which is as good as the kernel finding it unsigned.
                            _ = RecordSystemModuleLocked(hostProc, normalizedModulePath, kernelSignatureLevel: 1);
                        }
                        else if (isUntrusted
                            && (verification.TrustTier != ImageSignatureTrustTier.Unsigned
                                || !TryAttachInstallerPlugin(hostProc, normalizedModulePath))
                            && TrustDampingPolicy.IsSideloadProneModule(guestEvent.ImagePath, hostProc.ImagePath))
                        {
                            MarkSideloadedModule(hostProc);
                        }
                    }
                }
            }

            return SynthesizeSignatureAnomalyDescriptors(
                guestEvent.ProcessId,
                guestEvent.ProcessStartKey,
                guestEvent.ImagePath,
                verification,
                GuestImageHeaderMatchState.NotChecked);
        }

        string normalizedPath = TrustDampingPolicy.NormalizePath(guestEvent.ImagePath);
        HostAuthenticodeVerificationResult effectiveVerification = verification;

        lock (_lock)
        {
            ProcessTrustRecord rec = GetOrCreateRecordLocked(guestEvent.ProcessId, guestEvent.ProcessStartKey);
            rec.HasGuestVerdict = true;
            if (!string.IsNullOrWhiteSpace(guestEvent.ImagePath))
            {
                rec.ImagePath = guestEvent.ImagePath;
                rec.NormalizedImagePath = normalizedPath;
                rec.ImageName = TrustDampingPolicy.ExtractFileName(guestEvent.ImagePath);
                rec.IsLolBin |= TrustDampingPolicy.IsLolBin(rec.ImageName);
            }

            if (guestEvent.StaticCapabilityBits != StaticCapabilityBits.None)
            {
                rec.StaticCapabilityBits |= guestEvent.StaticCapabilityBits;
            }

            if (guestEvent.StaticStructuralAnomalies != StaticStructuralAnomalies.None)
            {
                rec.StaticStructuralFlags |= guestEvent.StaticStructuralAnomalies;
            }

            // Cross-check against pre-seeded host launch record if present.
            // Already-invalidated writable copies (legitimately overwritten in guest) are judged on
            // their fresh Host Tag 7 verification rather than falsely failing HashMismatch against old bytes.
            if (normalizedPath.Length > 0
                && _preSeededByGuestPath.TryGetValue(normalizedPath, out PreSeededLaunchEntry? preSeed)
                && (!preSeed.IsInvalidated || !preSeed.Signature.IsWritableCopy))
            {
                bool hasHashConflict = !string.IsNullOrWhiteSpace(preSeed.Signature.ExpectedAuthentihashSha256Hex)
                    && !string.IsNullOrWhiteSpace(guestEvent.AuthentihashSha256Hex)
                    && !string.Equals(
                        preSeed.Signature.ExpectedAuthentihashSha256Hex,
                        guestEvent.AuthentihashSha256Hex,
                        StringComparison.OrdinalIgnoreCase);

                bool hasSignedToUnsignedConflict = preSeed.Signature.VerificationResult.SignatureValid
                    && (guestEvent.StaticFlags & PeStaticAnomalies.Unsigned) != 0;

                bool hasSizeConflict = preSeed.Signature.ExpectedSizeBytes > 0
                    && guestEvent.FileSizeBytes > 0
                    && preSeed.Signature.ExpectedSizeBytes != guestEvent.FileSizeBytes;

                bool hasToctou = guestEvent.LiveHeaderState == GuestImageHeaderMatchState.ToctouMismatch;

                if (hasHashConflict || hasSignedToUnsignedConflict || hasSizeConflict || hasToctou)
                {
                    preSeed.IsInvalidated = true;
                    preSeed.InvalidationReason = hasToctou ? "LiveHeaderToctouMismatch" : "Tag7AuthentihashConflict";

                    HostAuthenticodeAnomalies conflictAnomalies = effectiveVerification.Anomalies;
                    if (hasHashConflict || hasSignedToUnsignedConflict || hasSizeConflict)
                    {
                        conflictAnomalies |= HostAuthenticodeAnomalies.SignatureHashMismatch;
                    }

                    if (hasToctou)
                    {
                        conflictAnomalies |= HostAuthenticodeAnomalies.ToctouMismatch;
                    }

                    effectiveVerification = effectiveVerification with
                    {
                        TrustTier = ImageSignatureTrustTier.Tampered,
                        SignatureValid = false,
                        VerifiedPublisherOrg = null,
                        VerifiedSignerCommonName = null,
                        Anomalies = conflictAnomalies,
                    };
                }
            }

            ApplyVerificationResultToRecord(
                rec,
                effectiveVerification,
                isHostPreVerified: false,
                liveHeaderState: guestEvent.LiveHeaderState);

            // Retroactively promote any sideload-prone unsigned DLL loaded while Tag 7 was pending.
            if (rec.HasPendingSideloadProneUnsignedModule && rec.SignatureValid)
            {
                rec.IsMixedTrustLineage = true;
                rec.DampingRevoked = true;
            }

            // Retroactively evaluate MixedTrustLineage if this child exhibited suspicious behavior
            // while Tag 7 was still pending and Host verification now confirms an untrusted tier.
            if (rec.HasMediumSuspiciousBehavior
                && IsConfirmedUntrustedTier(rec)
                && TrustDampingPolicy.IsTempOrAppDataPath(rec.ImagePath))
            {
                _ = ApplyMixedTrustLineageToAncestorsLocked(rec);
            }
        }

        return SynthesizeSignatureAnomalyDescriptors(
            guestEvent.ProcessId,
            guestEvent.ProcessStartKey,
            guestEvent.ImagePath,
            effectiveVerification,
            guestEvent.LiveHeaderState,
            DescribeHeaderMismatch(guestEvent));
    }

    private static string? DescribeHeaderMismatch(GuestProcessImageSignatureEvent guestEvent)
    {
        if (guestEvent.MismatchedLiveHeader is not { } live)
        {
            return null;
        }

        var differences = new List<string>(3);
        Compare(nameof(live.TimeDateStamp), guestEvent.TimeDateStamp, live.TimeDateStamp);
        Compare(nameof(live.SizeOfImage), guestEvent.SizeOfImage, live.SizeOfImage);
        Compare(nameof(live.CheckSum), guestEvent.CheckSum, live.CheckSum);
        return $"The PE header in memory differed from the one on disk in two separate reads: {string.Join(", ", differences)}.";

        void Compare(string field, uint onDisk, uint inMemory)
        {
            if (onDisk != inMemory)
            {
                differences.Add($"{field} 0x{onDisk:X8} on disk and 0x{inMemory:X8} in memory");
            }
        }
    }

    /// <summary>
    /// Records suspicious or high-severity behavior on a process. Automatically detects:
    /// <list type="number">
    /// <item>Redline / high-severity cross-tactic evidence (revoking damping for the process and ancestors);</item>
    /// <item><c>MixedTrustLineage</c> (signed parent spawning an unsigned child in <c>%TEMP%</c>/<c>%APPDATA%</c>
    /// that exhibits suspicious behavior -> immediately revokes damping on the signed parent chain).</item>
    /// </list>
    /// Returns <see langword="true"/> if <c>MixedTrustLineage</c> was triggered.
    /// </summary>
    public bool RecordSuspiciousBehavior(
        int processId,
        ulong processStartKey,
        TelemetrySignalSeverity severity,
        IReadOnlyList<string>? attckIds = null,
        IReadOnlyList<string>? maliciousAxes = null,
        string? ruleId = null,
        string? groupKey = null,
        bool isUnbackedMemoryExecution = false)
    {
        bool isRedline = TrustDampingPolicy.IsRedlineBehavior(
            ruleId,
            groupKey,
            attckIds,
            maliciousAxes,
            isUnbackedMemoryExecution);

        lock (_lock)
        {
            ProcessTrustRecord? rec = TryFindRecordLocked(processId, processStartKey);
            if (rec is null)
            {
                return false;
            }

            if (severity >= TelemetrySignalSeverity.Medium || isRedline)
            {
                rec.HasMediumSuspiciousBehavior = true;
            }

            if (isRedline || severity >= TelemetrySignalSeverity.High)
            {
                rec.HasHighSeverityCrossTacticEvidence = true;
                rec.DampingRevoked = true;
            }

            // Trigger immediate MixedTrustLineage ONLY on confirmed untrusted tiers (not pending Unknown),
            // so validly signed installers unpacking into %TEMP%/%APPDATA% are not permanently revoked
            // before async Tag 7 arrives; RecordGuestImageSignature evaluates retroactively on arrival.
            bool isSuspiciousChildInDropDir = severity >= TelemetrySignalSeverity.Medium
                && IsConfirmedUntrustedTier(rec)
                && TrustDampingPolicy.IsTempOrAppDataPath(rec.ImagePath);

            if (!isSuspiciousChildInDropDir)
            {
                return false;
            }

            return ApplyMixedTrustLineageToAncestorsLocked(rec);
        }
    }

    private static bool IsConfirmedUntrustedVerification(HostAuthenticodeVerificationResult verification) =>
        !verification.SignatureValid
        && verification.TrustTier is ImageSignatureTrustTier.Unsigned
            or ImageSignatureTrustTier.UntrustedRoot
            or ImageSignatureTrustTier.Tampered
            or ImageSignatureTrustTier.Revoked;

    private static bool IsConfirmedUntrustedTier(ProcessTrustRecord rec) =>
        !rec.SignatureValid
        && rec.TrustTier is ImageSignatureTrustTier.Unsigned
            or ImageSignatureTrustTier.UntrustedRoot
            or ImageSignatureTrustTier.Tampered
            or ImageSignatureTrustTier.Revoked;

    private void RecordStaticCapabilityProfileLocked(StaticCapabilityProfile profile)
    {
        string normalizedPath = TrustDampingPolicy.NormalizePath(profile.GuestPathOrArtifactRef);
        string key = !string.IsNullOrWhiteSpace(profile.Sha256Hex)
            ? profile.Sha256Hex.Trim().ToLowerInvariant()
            : (normalizedPath.Length > 0 ? normalizedPath : $"pid:{profile.LinkedProcessId ?? 0}:{profile.SourceKind}");

        if (_staticProfilesByKey.TryGetValue(key, out StaticCapabilityProfile? existing))
        {
            bool existingIsHost = existing.SourceKind != StaticArtifactSourceKind.GuestLaunchedPeHint;
            bool incomingIsHost = profile.SourceKind != StaticArtifactSourceKind.GuestLaunchedPeHint;
            if (existingIsHost && !incomingIsHost)
            {
                // Keep richer Host-computed static analysis profile over lightweight Guest Tag 12 hint,
                // while still propagating process link if missing.
                if (existing.LinkedProcessId is null && profile.LinkedProcessId is > 0)
                {
                    existing = existing with
                    {
                        LinkedProcessId = profile.LinkedProcessId,
                        LinkedProcessStartKey = profile.LinkedProcessStartKey,
                    };
                    _staticProfilesByKey[key] = existing;
                }

                AttachStaticProfileToMatchingProcessesLocked(existing, normalizedPath);
                return;
            }
        }
        else if (_staticProfilesByKey.Count >= MaxStaticProfileEntries)
        {
            // Enforce strict MaxStaticProfileEntries cap across all source kinds:
            // Priority 1: non-high-spec GuestLaunchedPeHint
            // Priority 2: any GuestLaunchedPeHint
            // Priority 3: non-high-spec Host profile (only for incoming Host profiles)
            // Priority 4: first key (only when incoming Host profile has high-spec primitives)
            string? evictNonHighHint = null;
            string? evictAnyHint = null;
            string? evictNonHighHost = null;
            string? evictFirstKey = null;

            foreach (KeyValuePair<string, StaticCapabilityProfile> pair in _staticProfilesByKey)
            {
                evictFirstKey ??= pair.Key;
                bool isHint = pair.Value.SourceKind == StaticArtifactSourceKind.GuestLaunchedPeHint;
                if (isHint)
                {
                    evictAnyHint ??= pair.Key;
                    if (!pair.Value.HasHighSpecificityMaliciousPrimitive)
                    {
                        evictNonHighHint = pair.Key;
                        break;
                    }
                }
                else if (!pair.Value.HasHighSpecificityMaliciousPrimitive)
                {
                    evictNonHighHost ??= pair.Key;
                }
            }

            bool incomingIsHint = profile.SourceKind == StaticArtifactSourceKind.GuestLaunchedPeHint;
            string? evictKey = evictNonHighHint
                ?? (incomingIsHint
                    ? (profile.HasHighSpecificityMaliciousPrimitive ? evictAnyHint : null)
                    : (evictAnyHint ?? evictNonHighHost ?? (profile.HasHighSpecificityMaliciousPrimitive ? evictFirstKey : null)));

            if (evictKey is null)
            {
                return;
            }

            if (_staticProfilesByKey.Remove(evictKey, out StaticCapabilityProfile? evictedProfile)
                && evictedProfile is not null)
            {
                string evictedPath = TrustDampingPolicy.NormalizePath(evictedProfile.GuestPathOrArtifactRef);
                if (evictedPath.Length > 0
                    && _staticProfilesByGuestPath.TryGetValue(evictedPath, out StaticCapabilityProfile? mapped)
                    && ReferenceEquals(mapped, evictedProfile))
                {
                    _ = _staticProfilesByGuestPath.Remove(evictedPath);
                }
            }
        }

        _staticProfilesByKey[key] = profile;
        if (normalizedPath.Length > 0)
        {
            if (!_staticProfilesByGuestPath.ContainsKey(normalizedPath)
                && _staticProfilesByGuestPath.Count >= MaxStaticProfileEntries)
            {
                string? evictPathKey = null;
                foreach (KeyValuePair<string, StaticCapabilityProfile> pair in _staticProfilesByGuestPath)
                {
                    if (!pair.Value.HasHighSpecificityMaliciousPrimitive
                        && pair.Value.SourceKind == StaticArtifactSourceKind.GuestLaunchedPeHint)
                    {
                        evictPathKey = pair.Key;
                        break;
                    }

                    evictPathKey ??= pair.Key;
                }

                if (evictPathKey is not null)
                {
                    _ = _staticProfilesByGuestPath.Remove(evictPathKey);
                }
            }

            if (!_staticProfilesByGuestPath.TryGetValue(normalizedPath, out StaticCapabilityProfile? existingByPath)
                || existingByPath.SourceKind == StaticArtifactSourceKind.GuestLaunchedPeHint
                || profile.SourceKind != StaticArtifactSourceKind.GuestLaunchedPeHint)
            {
                _staticProfilesByGuestPath[normalizedPath] = profile;
            }
        }

        AttachStaticProfileToMatchingProcessesLocked(profile, normalizedPath);
    }

    private void AttachStaticProfileToMatchingProcessesLocked(
        StaticCapabilityProfile profile,
        string normalizedPath)
    {
        if (profile.LinkedProcessId is > 0 and int pid)
        {
            ProcessTrustRecord? rec = TryFindRecordLocked(pid, profile.LinkedProcessStartKey);
            if (rec is not null)
            {
                AttachStaticProfileToRecord(rec, profile);
            }
        }

        if (normalizedPath.Length > 0)
        {
            foreach (ProcessTrustRecord rec in _byProcessKey.Values)
            {
                if (string.Equals(rec.NormalizedImagePath, normalizedPath, StringComparison.Ordinal))
                {
                    AttachStaticProfileToRecord(rec, profile);
                }
            }
        }
    }

    private static void AttachStaticProfileToRecord(ProcessTrustRecord rec, StaticCapabilityProfile profile)
    {
        rec.StaticCapabilityBits |= profile.CapabilityBits;
        rec.StaticStructuralFlags |= profile.StructuralFlags;

        // Never overwrite an executable's PE static profile (FormatKind/Arch/Entropy/Imports)
        // with a non-PE captured memory/script payload (e.g., AMSI PowerShell script buffer
        // captured inside powershell.exe); keep the process PE metrics while still retaining
        // merged capability and structural bitmasks above.
        bool existingIsPe = rec.StaticProfile?.FormatKind is StaticArtifactFormatKind.PeNative
            or StaticArtifactFormatKind.PeDotNet
            or StaticArtifactFormatKind.PeGo;
        bool incomingIsPe = profile.FormatKind is StaticArtifactFormatKind.PeNative
            or StaticArtifactFormatKind.PeDotNet
            or StaticArtifactFormatKind.PeGo;
        if (existingIsPe && !incomingIsPe)
        {
            return;
        }

        if (rec.StaticProfile is null
            || (!existingIsPe && incomingIsPe)
            || (rec.StaticProfile.SourceKind == StaticArtifactSourceKind.GuestLaunchedPeHint
                && profile.SourceKind != StaticArtifactSourceKind.GuestLaunchedPeHint)
            || (profile.HasHighSpecificityMaliciousPrimitive && !rec.StaticProfile.HasHighSpecificityMaliciousPrimitive))
        {
            rec.StaticProfile = profile;
        }
    }

    /// <summary>
    /// Whether <paramref name="rec"/> is a Windows shell or service launcher. A renamed, replaced or planted
    /// file does not qualify, and neither does one of these names in a folder below System32.
    /// </summary>
    private bool IsWindowsLauncherLocked(ProcessTrustRecord rec) =>
        rec.NormalizedImagePath is { } path
        && s_windowsLauncherPaths.Contains(path)
        && !IsWrittenSystemFileLocked(path)
        && (rec.TrustTier is ImageSignatureTrustTier.MicrosoftOs or ImageSignatureTrustTier.Unknown
            || IsUnverifiedSystemProgramLocked(rec));

    private bool ApplyMixedTrustLineageToAncestorsLocked(ProcessTrustRecord child)
    {
        bool mixedTrustTriggered = false;
        int curParentPid = child.ParentProcessId;
        ulong curParentStartKey = child.ParentProcessStartKey;
        var visited = new HashSet<ProcessKey>();

        for (int depth = 0; depth < MaxAncestorWalkDepth && curParentPid > 4; depth++)
        {
            ProcessTrustRecord? parent = TryFindRecordLocked(curParentPid, curParentStartKey);
            if (parent is null)
            {
                break;
            }

            if (IsWindowsLauncherLocked(parent))
            {
                break;
            }

            var parentKey = new ProcessKey(parent.ProcessId, parent.ProcessStartKey);
            if (!visited.Add(parentKey))
            {
                break;
            }

            if (parent.SignatureValid
                && parent.TrustTier is ImageSignatureTrustTier.MicrosoftOs
                    or ImageSignatureTrustTier.MicrosoftApp
                    or ImageSignatureTrustTier.TrustedVendor)
            {
                mixedTrustTriggered = true;
                parent.IsMixedTrustLineage = true;
                parent.DampingRevoked = true;
            }

            curParentPid = parent.ParentProcessId;
            curParentStartKey = parent.ParentProcessStartKey;
        }

        if (mixedTrustTriggered)
        {
            child.IsMixedTrustLineage = true;
            child.DampingRevoked = true;
        }

        return mixedTrustTriggered;
    }

    public ProcessTrustSnapshot? TryGetProcessTrust(int processId, ulong processStartKey)
    {
        lock (_lock)
        {
            return TryFindRecordLocked(processId, processStartKey) is { } rec ? CreateSnapshotLocked(rec) : null;
        }
    }

    public IReadOnlyList<ProcessTrustSnapshot> GetProcessTrustSnapshots(int maxCount = 64)
    {
        int cap = Math.Max(1, maxCount);
        lock (_lock)
        {
            if (_byProcessKey.Count == 0)
            {
                return [];
            }

            var snapshots = new List<ProcessTrustSnapshot>(Math.Min(_byProcessKey.Count, cap));
            foreach (ProcessTrustRecord rec in _byProcessKey.Values)
            {
                snapshots.Add(CreateSnapshotLocked(rec));
                if (snapshots.Count >= cap)
                {
                    break;
                }
            }

            return snapshots;
        }
    }

    public IReadOnlyList<PreVerifiedLaunchFileSignature> GetPreSeededLaunchFilesSnapshot(int maxCount = 128)
    {
        int cap = Math.Max(1, maxCount);
        lock (_lock)
        {
            if (_preSeededByGuestPath.Count == 0)
            {
                return [];
            }

            var list = new List<PreVerifiedLaunchFileSignature>(Math.Min(_preSeededByGuestPath.Count, cap));
            foreach (PreSeededLaunchEntry entry in _preSeededByGuestPath.Values)
            {
                if (!entry.IsInvalidated)
                {
                    list.Add(entry.Signature);
                    if (list.Count >= cap)
                    {
                        break;
                    }
                }
            }

            return list;
        }
    }

    public TrustDampingDecision EvaluateDamping(TrustDampingContext context)
    {
        ArgumentNullException.ThrowIfNull(context);

        ProcessTrustSnapshot? trustSnapshot = TryGetProcessTrust(context.ProcessId, context.ProcessStartKey);
        return TrustDampingPolicy.Evaluate(trustSnapshot, context);
    }

    /// <summary>
    /// Synthesizes high-confidence <c>T1553.002</c> anomaly descriptors strictly for genuine
    /// cryptographic or layout tampering (never on valid Win11 dual-signed OS binaries, unsigned
    /// binaries, or exempt Google/Microsoft Omaha tags).
    /// </summary>
    public static IReadOnlyList<SignatureAnomalyDescriptor> SynthesizeSignatureAnomalyDescriptors(
        int processId,
        ulong processStartKey,
        string? imagePath,
        HostAuthenticodeVerificationResult verification,
        GuestImageHeaderMatchState liveHeaderState = GuestImageHeaderMatchState.NotChecked,
        string? headerMismatchDetail = null)
    {
        ArgumentNullException.ThrowIfNull(verification);

        HostAuthenticodeAnomalies anomalies = verification.Anomalies;
        if (liveHeaderState == GuestImageHeaderMatchState.ToctouMismatch)
        {
            anomalies |= HostAuthenticodeAnomalies.ToctouMismatch;
        }

        if (anomalies == HostAuthenticodeAnomalies.None)
        {
            return [];
        }

        List<SignatureAnomalyDescriptor>? list = null;

        void Add(
            string ruleId,
            string groupKey,
            TelemetrySignalSeverity severity,
            string title,
            string detail,
            HostAuthenticodeAnomalies kind)
        {
            list ??= new List<SignatureAnomalyDescriptor>(2);
            list.Add(new SignatureAnomalyDescriptor(
                RuleId: ruleId,
                GroupKey: groupKey,
                Severity: severity,
                AttckId: TrustDampingPolicy.SubvertCodeSigningAttckId,
                Title: title,
                Detail: detail,
                AnomalyKind: kind,
                ProcessId: processId,
                ProcessStartKey: processStartKey,
                ImagePath: imagePath,
                IsHighConfidence: true));
        }

        if ((anomalies & HostAuthenticodeAnomalies.SignatureHashMismatch) != 0)
        {
            Add(
                "HostSignature.HashMismatch",
                "HostSignatureHashMismatch",
                TelemetrySignalSeverity.Critical,
                "Authenticode PE hash mismatch detected",
                "Embedded PKCS#7 SpcIndirectDataContent digest does not match the computed PE SHA-256 Authentihash.",
                HostAuthenticodeAnomalies.SignatureHashMismatch);
        }

        if ((anomalies & HostAuthenticodeAnomalies.InvalidCryptographicSignature) != 0)
        {
            Add(
                "HostSignature.InvalidCryptographicSignature",
                "HostSignatureCryptoInvalid",
                TelemetrySignalSeverity.Critical,
                "Invalid Authenticode cryptographic signature",
                "Host PKCS#7 cryptographic signature verification failed for the embedded PE certificate block.",
                HostAuthenticodeAnomalies.InvalidCryptographicSignature);
        }

        if ((anomalies & HostAuthenticodeAnomalies.RevokedCert) != 0)
        {
            Add(
                "HostSignature.RevokedCertificate",
                "HostSignatureRevokedCert",
                TelemetrySignalSeverity.Critical,
                "Revoked or disallowed code-signing certificate detected",
                "Signing certificate chain matched a revoked certificate or the Host LocalMachine\\Disallowed store.",
                HostAuthenticodeAnomalies.RevokedCert);
        }

        if ((anomalies & HostAuthenticodeAnomalies.ToctouMismatch) != 0)
        {
            Add(
                "HostSignature.LiveHeaderToctouMismatch",
                "HostSignatureToctouMismatch",
                TelemetrySignalSeverity.Critical,
                "Mapped PE image header diverges from on-disk PE header",
                headerMismatchDetail ?? "Live PEB->ImageBaseAddress (TimeDateStamp, SizeOfImage, CheckSum) explicitly diverged from the on-disk binary.",
                HostAuthenticodeAnomalies.ToctouMismatch);
        }

        if ((anomalies & HostAuthenticodeAnomalies.CertPaddingAnomaly) != 0 && !verification.OmahaTagExempted)
        {
            Add(
                "HostSignature.CertPaddingAnomaly",
                "HostSignatureCertPaddingAnomaly",
                TelemetrySignalSeverity.High,
                "Non-zero Authenticode certificate table padding anomaly (CVE-2013-3900 / SigFlip)",
                "Non-exempt non-zero trailing data was detected inside or after the PE WIN_CERTIFICATE PKCS#7 structure.",
                HostAuthenticodeAnomalies.CertPaddingAnomaly);
        }

        if ((anomalies & HostAuthenticodeAnomalies.MalformedEmbeddedCertTable) != 0)
        {
            Add(
                "HostSignature.MalformedCertTable",
                "HostSignatureMalformedCertTable",
                TelemetrySignalSeverity.High,
                "Malformed PE Authenticode certificate table",
                "PE DataDirectory[4] offset/size or WIN_CERTIFICATE ASN.1 envelope is malformed or out of bounds.",
                HostAuthenticodeAnomalies.MalformedEmbeddedCertTable);
        }

        if ((anomalies & HostAuthenticodeAnomalies.UnverifiedTrailingOverlay) != 0)
        {
            Add(
                "HostSignature.UnverifiedTrailingOverlay",
                "HostSignatureTrailingOverlay",
                TelemetrySignalSeverity.High,
                "Unverified trailing overlay appended after PE certificate table",
                "PE image contains unhashed trailing bytes after the end of DataDirectory[4].",
                HostAuthenticodeAnomalies.UnverifiedTrailingOverlay);
        }

        return list ?? (IReadOnlyList<SignatureAnomalyDescriptor>)[];
    }

    private ProcessTrustRecord GetOrCreateRecordLocked(int processId, ulong processStartKey)
    {
        var key = new ProcessKey(processId, processStartKey);
        if (_byProcessKey.TryGetValue(key, out ProcessTrustRecord? existing))
        {
            _latestKeyByPid[processId] = key;
            return existing;
        }

        // Migrate earlier synthetic (startKey == 0) entry when real ProcessStartKey arrives.
        if (processStartKey != 0ul
            && _byProcessKey.Remove(new ProcessKey(processId, 0ul), out ProcessTrustRecord? synthetic))
        {
            synthetic.ProcessStartKey = processStartKey;
            _byProcessKey[key] = synthetic;
            _latestKeyByPid[processId] = key;
            return synthetic;
        }

        if (_byProcessKey.Count >= MaxProcessEntries)
        {
            // Evict a bounded batch of lowest-risk (non-revoked, non-anomalous, oldest) entries
            // instead of wiping the entire table on a 4,096-process fork storm.
            EvictLowRiskProcessEntriesLocked(Math.Max(64, MaxProcessEntries / 8));
        }

        var created = new ProcessTrustRecord
        {
            ProcessId = processId,
            ProcessStartKey = processStartKey,
            FirstSeenTimestamp = _timestampProvider(),
        };
        _byProcessKey[key] = created;
        _latestKeyByPid[processId] = key;
        AddRecentInjectionsLocked(created);
        return created;
    }

    private void EvictLowRiskProcessEntriesLocked(int countToEvict)
    {
        if (_byProcessKey.Count == 0 || countToEvict <= 0)
        {
            return;
        }

        var candidates = new List<(ProcessKey Key, int Priority, ulong Order)>(_byProcessKey.Count);
        foreach ((ProcessKey key, ProcessTrustRecord rec) in _byProcessKey)
        {
            bool isUntrusted = rec.DampingRevoked
                || rec.HasIncompleteVerdict
                || rec.Anomalies != HostAuthenticodeAnomalies.None
                || GetChainLinkTrustLocked(rec, writerResults: null) == ChainLinkTrust.Untrusted;
            bool hasUntrustedAncestor =
                GetChainTrustLocked(rec, writerResults: null) == ProcessChainTrust.UntrustedAncestor;

            int priority = 0;
            if (isUntrusted && !hasUntrustedAncestor)
            {
                // The top of an untrusted process tree. Without it everything it starts from now on looks clean,
                // so it must outlast any number of its own children.
                priority = 4;
            }
            else if (isUntrusted || hasUntrustedAncestor)
            {
                priority = 3;
            }
            else if (rec.HasHighSeverityCrossTacticEvidence || rec.IsLolBin)
            {
                priority = 2;
            }
            else if (rec.SignatureValid)
            {
                priority = 1;
            }

            candidates.Add((key, priority, key.ProcessStartKey));
        }

        candidates.Sort(static (a, b) =>
        {
            int p = a.Priority.CompareTo(b.Priority);
            return p != 0 ? p : a.Order.CompareTo(b.Order);
        });

        int limit = Math.Min(countToEvict, candidates.Count);
        for (int i = 0; i < limit; i++)
        {
            _byProcessKey.Remove(candidates[i].Key);
        }

        RebuildProcessIdIndexLocked();
    }

    /// <summary>Every process ID that has a record must be in the index: <see cref="FindParentLocked"/> relies on it.</summary>
    private void RebuildProcessIdIndexLocked()
    {
        _latestKeyByPid.Clear();
        foreach (ProcessKey key in _byProcessKey.Keys)
        {
            if (!_latestKeyByPid.TryGetValue(key.ProcessId, out ProcessKey latest)
                || key.ProcessStartKey > latest.ProcessStartKey)
            {
                _latestKeyByPid[key.ProcessId] = key;
            }
        }
    }

    private ProcessTrustRecord? TryFindRecordLocked(int processId, ulong processStartKey)
    {
        if (processStartKey != 0ul && _byProcessKey.TryGetValue(new ProcessKey(processId, processStartKey), out ProcessTrustRecord? exact))
        {
            return exact;
        }

        if (_byProcessKey.TryGetValue(new ProcessKey(processId, 0ul), out ProcessTrustRecord? synthetic))
        {
            return synthetic;
        }

        if (_latestKeyByPid.TryGetValue(processId, out ProcessKey latest)
            && (processStartKey == 0ul || latest.ProcessStartKey == 0ul || latest.ProcessStartKey == processStartKey)
            && _byProcessKey.TryGetValue(latest, out ProcessTrustRecord? byPid))
        {
            return byPid;
        }

        return null;
    }

    private static void ApplyVerificationResultToRecord(
        ProcessTrustRecord rec,
        HostAuthenticodeVerificationResult verification,
        bool isHostPreVerified,
        GuestImageHeaderMatchState liveHeaderState)
    {
        rec.TrustTier = verification.TrustTier;
        rec.SignatureValid = verification.SignatureValid;
        rec.VerifiedPublisherOrg = verification.SignatureValid ? verification.VerifiedPublisherOrg : null;
        rec.IsHostPreVerified = isHostPreVerified;
        rec.LiveHeaderState = liveHeaderState != GuestImageHeaderMatchState.NotChecked
            ? liveHeaderState
            : rec.LiveHeaderState;

        // Skipping an oversized digest is a resource limit of one inspection, not a property of the file: the
        // host copy path has a lower cap than the guest worker, whose complete verdict must be able to replace it.
        rec.Anomalies = (rec.Anomalies & ~HostAuthenticodeAnomalies.OversizedDigestSkipped) | verification.Anomalies;
        rec.HasIncompleteVerdict = !verification.SignatureValid
            && verification.TrustTier == ImageSignatureTrustTier.Unknown;
        if (verification.Marker != PeInstallerRuntimeMarker.None)
        {
            rec.Marker = verification.Marker;
        }

        string normalizedOriginalName = TrustDampingPolicy.NormalizeOriginalFileName(verification.VersionOriginalFileName);
        rec.OriginalFileName = verification.SignatureValid && normalizedOriginalName.Length > 0
            ? normalizedOriginalName
            : null;
        if (normalizedOriginalName.Length > 0 && TrustDampingPolicy.IsLolBin(normalizedOriginalName))
        {
            rec.IsLolBin = true;
        }

        rec.IsVerifiedLocalAppDataBrowser = TrustDampingPolicy.IsVerifiedLocalAppDataBrowser(
            rec.ImagePath,
            verification.SignatureValid,
            verification.VerifiedPublisherOrg,
            verification.VersionOriginalFileName,
            rec.IsLolBin);

        // An unsigned program in a Windows folder is only "unsigned" if it was written during the session,
        // which can become known later, so CreateSnapshotLocked decides that case.
        if (!rec.HasIncompleteVerdict
            && !IsUnsignedInShippedFolder(rec)
            && (!verification.SignatureValid || verification.Anomalies != HostAuthenticodeAnomalies.None))
        {
            rec.DampingRevoked = true;
        }
    }
}
