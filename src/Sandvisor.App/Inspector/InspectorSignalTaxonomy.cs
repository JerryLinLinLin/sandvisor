using System.Text;
using Sandvisor.App.Localization;
using Sandvisor.Core.Models;

namespace Sandvisor.App.ViewModels;

/// <summary>
/// Maps engine-level API categories and security signals into clean, orthogonal
/// industry-standard UI categories (CAPE / VirusTotal / Sysinternals) and
/// MITRE ATT&amp;CK-aligned signal tags.
/// </summary>
internal static class InspectorSignalTaxonomy
{
    public const string CategoryAll = "All";
    public const string CategoryProcess = "Process";
    public const string CategoryMemory = "Memory";
    public const string CategoryFile = "File";
    public const string CategoryRegistry = "Registry";
    public const string CategoryNetwork = "Network";
    public const string CategoryCrypto = "Crypto";
    public const string CategoryScript = "Script";
    public const string CategorySystem = "System";

    public static readonly IReadOnlyList<string> StandardCategoryKeys =
    [
        CategoryAll,
        CategoryProcess,
        CategoryMemory,
        CategoryFile,
        CategoryRegistry,
        CategoryNetwork,
        CategoryCrypto,
        CategoryScript,
        CategorySystem,
    ];

    public readonly record struct SignalPresentation(
        string GroupKey,
        string Label,
        string AttackId,
        bool IsDanger,
        bool IsWarn,
        bool IsInformational);

    public readonly record struct ParsedApiArguments(
        IReadOnlyList<InspectorDetailField> Pairs,
        string? PreviewText);

    public static string NormalizeApiCategoryKey(string? category, string? moduleName = null)
    {
        if (string.IsNullOrWhiteSpace(category))
        {
            return CategorySystem;
        }

        string normalized = NormalizeAlnumUpper(category);
        if (normalized == "GORUNTIME")
        {
            string mod = moduleName?.Trim() ?? string.Empty;
            if (mod.Equals("go:crypto/tls", StringComparison.OrdinalIgnoreCase))
            {
                return CategoryCrypto;
            }

            if (mod.Equals("go:net", StringComparison.OrdinalIgnoreCase)
                || mod.Equals("go:net/http", StringComparison.OrdinalIgnoreCase))
            {
                return CategoryNetwork;
            }

            if (mod.Equals("go:os/exec", StringComparison.OrdinalIgnoreCase))
            {
                return CategoryProcess;
            }

            return CategorySystem;
        }

        return normalized switch
        {
            "PROCESS" or "PROCESSTHREAD" or "LIFECYCLE" => CategoryProcess,
            "MEMORY" or "MEMORYLOADER" => CategoryMemory,
            "FILE" or "FILESYSTEM" => CategoryFile,
            "REGISTRY" => CategoryRegistry,
            "NETWORK" => CategoryNetwork,
            "CRYPTO" or "CRYPTOTLS" => CategoryCrypto,
            "SCRIPT" or "SCRIPTDECOMPRESSION" => CategoryScript,
            _ => CategorySystem,
        };
    }

    public static string FormatCategoryLabel(string? category, string? moduleName = null)
    {
        if (string.IsNullOrWhiteSpace(category))
        {
            return "—";
        }

        return NormalizeApiCategoryKey(category, moduleName) switch
        {
            CategoryProcess => Loc.Instance.InspectorApiCatProcess,
            CategoryMemory => Loc.Instance.InspectorApiCatMemory,
            CategoryFile => Loc.Instance.InspectorApiCatFile,
            CategoryRegistry => Loc.Instance.InspectorApiCatRegistry,
            CategoryNetwork => Loc.Instance.InspectorApiCatNetwork,
            CategoryCrypto => Loc.Instance.InspectorApiCatCrypto,
            CategoryScript => Loc.Instance.InspectorApiCatScript,
            _ => Loc.Instance.InspectorApiCatSystem,
        };
    }

    public static string FormatStandardCategoryKeyLabel(string canonicalKey)
    {
        return canonicalKey switch
        {
            CategoryAll => Loc.Instance.InspectorFilterAll,
            CategoryProcess => Loc.Instance.InspectorApiCatProcess,
            CategoryMemory => Loc.Instance.InspectorApiCatMemory,
            CategoryFile => Loc.Instance.InspectorApiCatFile,
            CategoryRegistry => Loc.Instance.InspectorApiCatRegistry,
            CategoryNetwork => Loc.Instance.InspectorApiCatNetwork,
            CategoryCrypto => Loc.Instance.InspectorApiCatCrypto,
            CategoryScript => Loc.Instance.InspectorApiCatScript,
            CategorySystem => Loc.Instance.InspectorApiCatSystem,
            _ => canonicalKey,
        };
    }

    public static bool IsFlaggedApiEvent(TelemetryApiEvent record)
    {
        if (record.CallerTrustTier >= 2)
        {
            return true;
        }

        string normalizedCat = NormalizeAlnumUpper(record.Category);
        if (normalizedCat is "ANTIEVASION" or "EVASION" or "INTEGRITY" or "UNHOOK" or "TAMPER" or "SYSCALLMONITOR")
        {
            return true;
        }

        return !string.IsNullOrWhiteSpace(record.ReturnStatus)
            && record.ReturnStatus.Contains("TAMPER", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsCriticalApiEvent(TelemetryApiEvent record)
    {
        string normalizedCat = NormalizeAlnumUpper(record.Category);
        if (normalizedCat is "INTEGRITY" or "UNHOOK" or "TAMPER" or "SYSCALLMONITOR")
        {
            return true;
        }

        return !string.IsNullOrWhiteSpace(record.ReturnStatus)
            && record.ReturnStatus.Contains("TAMPER", StringComparison.OrdinalIgnoreCase);
    }

    public static bool IsInjectionSignal(TelemetrySecuritySignal signal)
    {
        string code = signal.SignalCode?.Trim() ?? string.Empty;
        return code.Equals("PoolPartyInjection", StringComparison.OrdinalIgnoreCase)
            || code.Equals("ProcessHollowing", StringComparison.OrdinalIgnoreCase)
            || code.Equals("EarlyCascadeInjection", StringComparison.OrdinalIgnoreCase)
            || code.Equals("WaitingThreadHijacking", StringComparison.OrdinalIgnoreCase)
            || code.Equals("RemotePeInjection", StringComparison.OrdinalIgnoreCase);
    }

    public static SignalPresentation ClassifySignal(TelemetrySecuritySignal signal)
    {
        string code = signal.SignalCode?.Trim() ?? string.Empty;
        if (code.Equals("GoTlsCaptured", StringComparison.OrdinalIgnoreCase))
        {
            // Capturing decrypted TLS traffic is observational visibility, not an alert badge.
            return new SignalPresentation("GoTlsCaptured", string.Empty, string.Empty, false, false, IsInformational: true);
        }

        if (code.Equals("DirectSyscallDetected", StringComparison.OrdinalIgnoreCase)
            || code.Equals("IndirectSyscallBypass", StringComparison.OrdinalIgnoreCase)
            || code.Equals("CallStackSpoofedSyscall", StringComparison.OrdinalIgnoreCase)
            || code.Equals("Wow64HeavensGateStub", StringComparison.OrdinalIgnoreCase))
        {
            return new SignalPresentation("DirectSyscall", Loc.Instance.InspectorSignalDirectSyscall, "T1106", true, false, false);
        }

        if (IsInjectionSignal(signal))
        {
            return new SignalPresentation("Injection", Loc.Instance.InspectorSignalInjection, "T1055", true, false, false);
        }

        if (code.Equals("ProcessGhosting", StringComparison.OrdinalIgnoreCase)
            || code.Equals("ProcessHerpaderping", StringComparison.OrdinalIgnoreCase))
        {
            return new SignalPresentation("ProcessTampering", Loc.Instance.InspectorSignalProcessTampering, "T1055.013", true, false, false);
        }

        if (code.Equals("EtwEventWritePatched", StringComparison.OrdinalIgnoreCase)
            || code.Equals("AmsiTampered", StringComparison.OrdinalIgnoreCase)
            || code.Equals("HookTamperedOrUnhooked", StringComparison.OrdinalIgnoreCase)
            || code.Equals("DotNetEtwTampered", StringComparison.OrdinalIgnoreCase)
            || code.Equals("EtwSessionTamper", StringComparison.OrdinalIgnoreCase)
            || code.Equals("InstrumentationCallbackTampered", StringComparison.OrdinalIgnoreCase)
            || code.Equals("UnhookProtectText", StringComparison.OrdinalIgnoreCase)
            || code.Equals("KnownDllsNtdllOpen", StringComparison.OrdinalIgnoreCase)
            || code.Contains("Tamper", StringComparison.OrdinalIgnoreCase))
        {
            return new SignalPresentation("Tampering", Loc.Instance.InspectorSignalTampering, "T1562.001", true, false, false);
        }

        if (code.Equals("ChromiumAbeAttempt", StringComparison.OrdinalIgnoreCase)
            || code.Equals("CredentialDump", StringComparison.OrdinalIgnoreCase))
        {
            return new SignalPresentation("CredentialAccess", Loc.Instance.InspectorSignalCredentialAccess, "T1555", true, false, false);
        }

        if (code.Equals("VssShadowCopyDelete", StringComparison.OrdinalIgnoreCase)
            || code.Equals("RansomwareRestartManager", StringComparison.OrdinalIgnoreCase))
        {
            return new SignalPresentation("Ransomware", Loc.Instance.InspectorSignalRansomware, "T1489", true, false, false);
        }

        if (code.Equals("RwToRxUnpack", StringComparison.OrdinalIgnoreCase))
        {
            return new SignalPresentation("Unpack", Loc.Instance.InspectorSignalUnpack, "T1027", false, true, false);
        }

        if (code.Equals("DotNetInMemoryAssembly", StringComparison.OrdinalIgnoreCase))
        {
            return new SignalPresentation("InMemoryDotNet", Loc.Instance.InspectorSignalInMemoryDotNet, "T1620", false, true, false);
        }

        if (code.Equals("AntiDebugHideThread", StringComparison.OrdinalIgnoreCase)
            || code.Equals("AntiDebugQuery", StringComparison.OrdinalIgnoreCase)
            || code.Equals("AntiVmFirmware", StringComparison.OrdinalIgnoreCase)
            || code.Equals("AntiVmRootDevice", StringComparison.OrdinalIgnoreCase)
            || code.Equals("AntiRdpProbe", StringComparison.OrdinalIgnoreCase)
            || code.Equals("EvasiveLongSleep", StringComparison.OrdinalIgnoreCase)
            || code.Equals("AntiVmAdapterProbe", StringComparison.OrdinalIgnoreCase))
        {
            bool danger = signal.Severity >= TelemetrySignalSeverity.Critical;
            return new SignalPresentation("AntiAnalysis", Loc.Instance.InspectorSignalAntiAnalysis, "T1497", danger, !danger, false);
        }

        if (code.Equals("KeyloggerOrHook", StringComparison.OrdinalIgnoreCase)
            || code.Equals("ScreenCapture", StringComparison.OrdinalIgnoreCase))
        {
            return new SignalPresentation("Collection", Loc.Instance.InspectorSignalCollection, "T1056", false, true, false);
        }

        if (code.Equals("ComTaskScheduler", StringComparison.OrdinalIgnoreCase)
            || code.Equals("ComWmiLateralOrExec", StringComparison.OrdinalIgnoreCase))
        {
            return new SignalPresentation("Persistence", Loc.Instance.InspectorSignalPersistence, "T1053", false, true, false);
        }

        if (code.Equals("RogueRootCertInstall", StringComparison.OrdinalIgnoreCase))
        {
            return new SignalPresentation("Certificate", Loc.Instance.InspectorSignalCertificate, "T1553.004", false, true, false);
        }

        if (signal.Severity <= TelemetrySignalSeverity.Info)
        {
            return new SignalPresentation(code, string.Empty, string.Empty, false, false, IsInformational: true);
        }

        bool isDanger = signal.Severity >= TelemetrySignalSeverity.Critical;
        string fallbackLabel = string.IsNullOrWhiteSpace(code) ? signal.Category : code;
        return new SignalPresentation(fallbackLabel, fallbackLabel, string.Empty, isDanger, !isDanger, false);
    }

    public static string? ResolvePreferredApiSearchForSignal(TelemetrySecuritySignal signal)
    {
        string code = signal.SignalCode?.Trim() ?? string.Empty;
        return code switch
        {
            "DirectSyscallDetected" => "DirectSyscall",
            "IndirectSyscallBypass" => "IndirectSyscall",
            "PoolPartyInjection" => "TpAlloc",
            "EarlyCascadeInjection" => "NtWriteVirtualMemory",
            "WaitingThreadHijacking" => "NtWriteVirtualMemory",
            "ProcessHollowing" => "NtUnmapViewOfSection",
            "ProcessGhosting" => "NtSetInformationFile",
            "ProcessHerpaderping" => "NtCreateSection",
            "RwToRxUnpack" => "NtProtectVirtualMemory",
            "EtwEventWritePatched" => "EtwEventWrite",
            "AmsiTampered" => "AmsiScanBuffer",
            "ChromiumAbeAttempt" => "CoCreateInstance",
            "RansomwareRestartManager" => "RmShutdown",
            "VssShadowCopyDelete" => "DeleteSnapshots",
            "DotNetInMemoryAssembly" => null,
            "AntiDebugHideThread" => "NtSetInformationThread",
            "AntiVmFirmware" => "GetSystemFirmwareTable",
            "AntiRdpProbe" => "GetSystemMetrics",
            "KeyloggerOrHook" => "SetWindowsHookEx",
            "ScreenCapture" => "BitBlt",
            _ => null,
        };
    }

    /// <summary>
    /// Splits structured TLV summaries (<c>key=value, key2="quoted, value"</c>) into
    /// clean drawer rows while extracting long plaintext previews (<c>preview=...</c>,
    /// <c>plaintext=...</c>, <c>data=...</c>, <c>buffer=...</c>) into a dedicated monospace preview block.
    /// Splits only at commas followed by a valid <c>identifier=</c> boundary so unquoted
    /// HTTP headers, JSON bodies, PowerShell semicolons, and URLs remain intact.
    /// </summary>
    public static ParsedApiArguments ParseStructuredArguments(string? argumentsSummary)
    {
        if (string.IsNullOrWhiteSpace(argumentsSummary))
        {
            return new ParsedApiArguments([], null);
        }

        string trimmed = argumentsSummary.Trim();
        List<string> segments = SplitTlvKeyValueSegments(trimmed);
        List<InspectorDetailField> pairs = new(segments.Count);
        string? preview = null;

        for (int i = 0; i < segments.Count; i++)
        {
            string segment = segments[i].Trim();
            if (segment.Length == 0)
            {
                continue;
            }

            int eqIndex = segment.IndexOf('=');
            if (eqIndex <= 0)
            {
                // Not a structured key=value list; fall back to raw display.
                pairs.Clear();
                preview = null;
                break;
            }

            string key = segment[..eqIndex].Trim();
            string rawValue = eqIndex < segment.Length - 1
                ? segment[(eqIndex + 1)..].Trim()
                : string.Empty;
            if (!IsValidTlvKey(key))
            {
                pairs.Clear();
                preview = null;
                break;
            }

            string unquoted = UnquoteIfWrapped(rawValue);

            // Reject unstructured space-delimited legacy strings (e.g. "base=0x1000 size=0x2000 PAGE_RW")
            // where a single unquoted segment contains another embedded " key=value" pair.
            if (segments.Count == 1
                && (rawValue.Length < 2 || rawValue[0] != '"')
                && ContainsWhitespaceSeparatedKeyEquals(unquoted))
            {
                pairs.Clear();
                preview = null;
                break;
            }

            bool isPreviewKey = key.Equals("preview", StringComparison.OrdinalIgnoreCase)
                || key.Equals("plaintext", StringComparison.OrdinalIgnoreCase)
                || (key.Equals("data", StringComparison.OrdinalIgnoreCase) && unquoted.Length >= 32)
                || (key.Equals("buffer", StringComparison.OrdinalIgnoreCase) && unquoted.Length >= 32);

            if (isPreviewKey && preview is null && unquoted.Length > 0)
            {
                preview = unquoted;
                continue;
            }

            pairs.Add(new InspectorDetailField(key, unquoted.Length > 0 ? unquoted : "—", IsMonospace: true));
        }

        return new ParsedApiArguments(pairs, preview);
    }

    private static List<string> SplitTlvKeyValueSegments(string input)
    {
        var segments = new List<string>();
        int start = 0;
        bool inQuotes = false;
        int parenDepth = 0;

        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (c == '"' && !IsEscapedQuote(input, i))
            {
                inQuotes = !inQuotes;
            }
            else if (!inQuotes)
            {
                if (c == '(')
                {
                    parenDepth++;
                }
                else if (c == ')' && parenDepth > 0)
                {
                    parenDepth--;
                }
                else if (c == ',' && parenDepth == 0 && StartsNextKeyEqualsPair(input, i + 1))
                {
                    segments.Add(input[start..i]);
                    start = i + 1;
                }
            }
        }

        if (start < input.Length)
        {
            segments.Add(input[start..]);
        }

        return segments;
    }

    private static bool IsEscapedQuote(string input, int quoteIndex)
    {
        int backslashes = 0;
        for (int j = quoteIndex - 1; j >= 0 && input[j] == '\\'; j--)
        {
            backslashes++;
        }

        return (backslashes & 1) == 1;
    }

    private static bool StartsNextKeyEqualsPair(string input, int index)
    {
        int i = index;
        while (i < input.Length && input[i] == ' ')
        {
            i++;
        }

        int keyStart = i;
        while (i < input.Length && IsTlvKeyChar(input[i]))
        {
            i++;
        }

        return i > keyStart && i < input.Length && input[i] == '=';
    }

    private static bool ContainsWhitespaceSeparatedKeyEquals(string value)
    {
        for (int i = 1; i < value.Length; i++)
        {
            if (char.IsWhiteSpace(value[i - 1]) && StartsNextKeyEqualsPair(value, i))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsValidTlvKey(string key)
    {
        if (key.Length == 0 || key.Length > 48)
        {
            return false;
        }

        for (int i = 0; i < key.Length; i++)
        {
            if (!IsTlvKeyChar(key[i]))
            {
                return false;
            }
        }

        return true;
    }

    private static bool IsTlvKeyChar(char c) => char.IsLetterOrDigit(c) || c is '_' or '.' or '-';

    private static string UnquoteIfWrapped(string value)
    {
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
        {
            return value[1..^1].Replace("\\\"", "\"", StringComparison.Ordinal);
        }

        return value;
    }

    private static string NormalizeAlnumUpper(string input)
    {
        var sb = new StringBuilder(input.Length);
        for (int i = 0; i < input.Length; i++)
        {
            char c = input[i];
            if (char.IsLetterOrDigit(c))
            {
                sb.Append(char.ToUpperInvariant(c));
            }
        }

        return sb.ToString();
    }
}
