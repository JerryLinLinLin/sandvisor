using System.Globalization;
using System.Text;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Orchestration;

/// <summary>
/// Deterministic, fail-safe ETW + User-Mode API Hook classifier and correlation matcher.
/// Never guesses or fabricates fusions for handle-only or ambiguous calls; unmatched calls
/// stay cleanly categorized under <see cref="UnifiedBehaviorDomain.Api"/>.
/// </summary>
internal static class TelemetryCorrelationEngine
{
    internal const long FileRegistryFusionWindowTicks = 250L * TimeSpan.TicksPerMillisecond;
    internal const long NetworkFusionWindowTicks = 500L * TimeSpan.TicksPerMillisecond;

    internal const string SubcategoryMemory = "memory";
    internal const string SubcategoryCrypto = "crypto";
    internal const string SubcategoryScript = "script";
    internal const string SubcategorySystem = "system";

    private static readonly HashSet<string> s_processCreationApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "NtCreateUserProcess",
        "CreateProcessInternalW",
        "CreateProcessW",
        "CreateProcessA",
        "CreateProcessAsUserW",
        "CreateProcessAsUserA",
        "CreateProcessWithLogonW",
        "CreateProcessWithTokenW",
        "ShellExecuteExW",
        "ShellExecuteExA",
        "ShellExecuteW",
        "WinExec",
    };

    // Cross-process injection, remote thread, APC, context hijack, handle theft, and memory execution APIs.
    // Reclassified out of generic Process/System into the "Memory & Injection" subcategory.
    private static readonly HashSet<string> s_memoryAndInjectionApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "NtCreateThreadEx",
        "CreateRemoteThread",
        "CreateRemoteThreadEx",
        "NtQueueApcThread",
        "NtQueueApcThreadEx",
        "NtQueueApcThreadEx2",
        "QueueUserAPC",
        "QueueUserAPC2",
        "NtSetContextThread",
        "SetThreadContext",
        "Wow64SetThreadContext",
        "NtGetContextThread",
        "GetThreadContext",
        "NtSuspendThread",
        "SuspendThread",
        "NtResumeThread",
        "ResumeThread",
        "NtOpenProcess",
        "OpenProcess",
        "NtDuplicateObject",
        "DuplicateHandle",
        "NtReadVirtualMemory",
        "ReadProcessMemory",
        "NtWriteVirtualMemory",
        "WriteProcessMemory",
        "NtAllocateVirtualMemory",
        "NtAllocateVirtualMemoryEx",
        "VirtualAlloc",
        "VirtualAllocEx",
        "NtProtectVirtualMemory",
        "VirtualProtect",
        "VirtualProtectEx",
        "NtMapViewOfSection",
        "NtMapViewOfSectionEx",
        "MapViewOfFile",
        "MapViewOfFileEx",
        "NtUnmapViewOfSection",
        "NtUnmapViewOfSectionEx",
        "NtCreateSection",
        "NtCreateSectionEx",
        "TpAllocWork",
        "TpPostWork",
        "TpAllocWait",
        "TpAllocTimer",
        "TpAllocIoCompletion",
        "LdrLoadDll",
        "LoadLibraryA",
        "LoadLibraryW",
        "LoadLibraryExA",
        "LoadLibraryExW",
        "RtlAddVectoredExceptionHandler",
        "SetWindowsHookExW",
        "SetWindowsHookExA",
    };

    private static readonly HashSet<string> s_filePathApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "CreateFileW",
        "CreateFileA",
        "CreateFile2",
        "NtCreateFile",
        "NtOpenFile",
        "DeleteFileW",
        "DeleteFileA",
        "NtDeleteFile",
        "MoveFileW",
        "MoveFileA",
        "MoveFileExW",
        "MoveFileExA",
        "MoveFileWithProgressW",
        "CopyFileW",
        "CopyFileA",
        "CopyFileExW",
        "CopyFile2",
        "ReplaceFileW",
        "CreateHardLinkW",
        "CreateSymbolicLinkW",
        "SetFileAttributesW",
        "SetFileAttributesA",
        "NtSetInformationFile",
        "SetFileInformationByHandle",
    };

    private static readonly HashSet<string> s_registryPathApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "RegCreateKeyExW",
        "RegCreateKeyExA",
        "RegCreateKeyW",
        "RegCreateKeyA",
        "RegOpenKeyExW",
        "RegOpenKeyExA",
        "RegOpenKeyW",
        "RegOpenKeyA",
        "RegDeleteKeyW",
        "RegDeleteKeyA",
        "RegDeleteKeyExW",
        "RegDeleteKeyExA",
        "RegDeleteTreeW",
        "RegDeleteTreeA",
        "RegSetKeyValueW",
        "RegSetKeyValueA",
        "RegDeleteKeyValueW",
        "RegDeleteKeyValueA",
        "NtCreateKey",
        "NtOpenKey",
        "NtOpenKeyEx",
        "NtDeleteKey",
        "NtRenameKey",
    };

    private static readonly HashSet<string> s_registryValueHandleApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "RegSetValueExW",
        "RegSetValueExA",
        "RegSetValueW",
        "RegSetValueA",
        "RegDeleteValueW",
        "RegDeleteValueA",
        "NtSetValueKey",
        "NtDeleteValueKey",
    };

    private static readonly HashSet<string> s_networkEndpointApis = new(StringComparer.OrdinalIgnoreCase)
    {
        "connect",
        "WSAConnect",
        "WSAConnectByNameW",
        "WSAConnectByNameA",
        "WSAConnectByList",
        "WinHttpConnect",
        "InternetConnectW",
        "InternetConnectA",
        "InternetOpenUrlW",
        "InternetOpenUrlA",
        "URLDownloadToFileW",
        "URLDownloadToFileA",
        "DnsQuery_W",
        "DnsQuery_A",
        "DnsQuery_UTF8",
        "DnsQueryEx",
        "getaddrinfo",
        "GetAddrInfoW",
        "GetAddrInfoExW",
    };

    internal readonly record struct ApiClassification(
        UnifiedBehaviorDomain Domain,
        string? Subcategory,
        string Action,
        string Target,
        string? Detail,
        string? MatchKey,
        bool IsProcessCreation,
        bool IsRegistryValueOnlyCandidate,
        string? ExtractedValueName,
        string? ExtractedValueData,
        string? ExtractedDomain,
        int ExtractedPort,
        bool IsPersistence);

    internal static bool IsMemoryOrInjectionApi(string? apiName) =>
        !string.IsNullOrWhiteSpace(apiName) && s_memoryAndInjectionApis.Contains(apiName.Trim());

    internal static bool IsProcessCreationApi(string? apiName) =>
        !string.IsNullOrWhiteSpace(apiName) && s_processCreationApis.Contains(apiName.Trim());

    internal static bool IsCriticalApiEvent(TelemetryApiEvent ev)
    {
        string cat = NormalizeAlnumLower(ev.Category);
        if (cat is "integrity" or "unhook" or "tamper" or "agenttamper" or "syscallmonitor")
        {
            return true;
        }

        return !string.IsNullOrWhiteSpace(ev.ReturnStatus)
            && ev.ReturnStatus.Contains("TAMPER", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool IsFlaggedApiEvent(TelemetryApiEvent ev)
    {
        if (ev.CallerTrustTier >= 2 || IsCriticalApiEvent(ev))
        {
            return true;
        }

        string cat = NormalizeAlnumLower(ev.Category);
        return cat is "antievasion" or "evasion";
    }

    private static string NormalizeAlnumLower(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return string.Empty;
        }

        Span<char> buf = stackalloc char[Math.Min(text.Length, 64)];
        int len = 0;
        for (int i = 0; i < text.Length && len < buf.Length; i++)
        {
            char c = text[i];
            if (char.IsAsciiLetterOrDigit(c))
            {
                buf[len++] = char.ToLowerInvariant(c);
            }
        }

        return new string(buf[..len]);
    }

    internal static string FormatHostPortTarget(string host, int port)
    {
        if (port <= 0)
        {
            return host;
        }

        return host.Contains(':', StringComparison.Ordinal) && !host.StartsWith('[')
            ? string.Create(CultureInfo.InvariantCulture, $"[{host}]:{port}")
            : string.Create(CultureInfo.InvariantCulture, $"{host}:{port}");
    }

    internal static string NormalizeFileActionBucket(string? rawAction, string? apiName = null)
    {
        string src = !string.IsNullOrWhiteSpace(rawAction) ? rawAction.Trim() : (apiName?.Trim() ?? string.Empty);
        if (src.Contains("delete", StringComparison.OrdinalIgnoreCase))
        {
            return "delete";
        }

        if (src.Contains("rename", StringComparison.OrdinalIgnoreCase)
            || src.Contains("move", StringComparison.OrdinalIgnoreCase))
        {
            return "rename";
        }

        if (src.Contains("read", StringComparison.OrdinalIgnoreCase)
            && !src.Contains("write", StringComparison.OrdinalIgnoreCase)
            && !src.Contains("create", StringComparison.OrdinalIgnoreCase))
        {
            return "read";
        }

        return "write";
    }

    internal static string? BuildFileMatchKey(string? rawPath, string? rawAction, string? apiName = null)
    {
        if (!SandboxTelemetryDatabase.TryNormalizeConcreteDrivePath(rawPath, out string normalized))
        {
            return null;
        }

        string bucket = NormalizeFileActionBucket(rawAction, apiName);
        return string.Concat("f|", bucket, "|", normalized.ToUpperInvariant());
    }

    internal static string? NormalizeRegistryKeyPath(string? rawKeyPath)
    {
        if (string.IsNullOrWhiteSpace(rawKeyPath))
        {
            return null;
        }

        string trimmed = rawKeyPath.Trim().Trim('"', '\'');
        while (trimmed.Contains("\\\\", StringComparison.Ordinal))
        {
            trimmed = trimmed.Replace("\\\\", "\\", StringComparison.Ordinal);
        }

        trimmed = trimmed.TrimEnd('\\');
        if (trimmed.Length == 0)
        {
            return null;
        }

        if (trimmed.StartsWith(@"\REGISTRY\MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = @"HKLM\" + trimmed[@"\REGISTRY\MACHINE\".Length..];
        }
        else if (string.Equals(trimmed, @"\REGISTRY\MACHINE", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = "HKLM";
        }
        else if (trimmed.StartsWith(@"HKEY_LOCAL_MACHINE\", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = @"HKLM\" + trimmed[@"HKEY_LOCAL_MACHINE\".Length..];
        }
        else if (trimmed.StartsWith(@"HKEY_CURRENT_USER\", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = @"HKCU\" + trimmed[@"HKEY_CURRENT_USER\".Length..];
        }
        else if (trimmed.StartsWith(@"HKEY_CLASSES_ROOT\", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = @"HKCR\" + trimmed[@"HKEY_CLASSES_ROOT\".Length..];
        }
        else if (trimmed.StartsWith(@"HKEY_USERS\", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = @"HKU\" + trimmed[@"HKEY_USERS\".Length..];
        }
        else if (trimmed.StartsWith(@"\REGISTRY\USER\", StringComparison.OrdinalIgnoreCase))
        {
            // Canonicalize \REGISTRY\USER\S-1-5-21-...\Software\... -> HKCU\Software\... when matching user hive.
            string afterUser = trimmed[@"\REGISTRY\USER\".Length..];
            int slash = afterUser.IndexOf('\\');
            if (slash > 0 && afterUser.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase))
            {
                ReadOnlySpan<char> sidSegment = afterUser.AsSpan(0, slash);
                string rest = afterUser[(slash + 1)..];
                trimmed = sidSegment.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)
                    ? @"HKCU\Software\Classes\" + rest
                    : @"HKCU\" + rest;
            }
            else
            {
                trimmed = @"HKU\" + afterUser;
            }
        }

        const string ControlSetPrefix = @"HKLM\SYSTEM\ControlSet";
        if (trimmed.Length >= ControlSetPrefix.Length + 3
            && trimmed.StartsWith(ControlSetPrefix, StringComparison.OrdinalIgnoreCase)
            && char.IsAsciiDigit(trimmed[ControlSetPrefix.Length])
            && char.IsAsciiDigit(trimmed[ControlSetPrefix.Length + 1])
            && char.IsAsciiDigit(trimmed[ControlSetPrefix.Length + 2])
            && (trimmed.Length == ControlSetPrefix.Length + 3 || trimmed[ControlSetPrefix.Length + 3] == '\\'))
        {
            trimmed = string.Concat(@"HKLM\SYSTEM\CurrentControlSet", trimmed[(ControlSetPrefix.Length + 3)..]);
        }

        return trimmed;
    }

    internal static string? BuildRegistryMatchKey(string? rawKeyPath, string? valueName)
    {
        string? normalizedKey = NormalizeRegistryKeyPath(rawKeyPath);
        if (string.IsNullOrWhiteSpace(normalizedKey))
        {
            return null;
        }

        string cleanVal = string.IsNullOrWhiteSpace(valueName) ? string.Empty : valueName.Trim();
        return string.IsNullOrEmpty(cleanVal)
            ? string.Concat("r|", normalizedKey.ToUpperInvariant())
            : string.Concat("r|", normalizedKey.ToUpperInvariant(), "|", cleanVal.ToUpperInvariant());
    }

    internal static string? BuildNetworkMatchKey(string? hostOrEndpoint, int port)
    {
        if (string.IsNullOrWhiteSpace(hostOrEndpoint))
        {
            return null;
        }

        string host = hostOrEndpoint.Trim().Trim('[', ']', '"', '\'').ToLowerInvariant();
        if (host.Length == 0 || host is "0.0.0.0" or "::" or "-")
        {
            return null;
        }

        return port > 0
            ? string.Create(CultureInfo.InvariantCulture, $"n|{host}|{port}")
            : string.Concat("n|", host);
    }

    internal static string ClassifyApiSubcategory(string? category, string? apiName, string? moduleName)
    {
        if (IsMemoryOrInjectionApi(apiName))
        {
            return SubcategoryMemory;
        }

        string cat = category?.Trim().ToLowerInvariant() ?? string.Empty;
        string mod = moduleName?.Trim().ToLowerInvariant() ?? string.Empty;
        string api = apiName?.Trim().ToLowerInvariant() ?? string.Empty;

        if (cat.Contains("mem", StringComparison.Ordinal)
            || cat.Contains("inject", StringComparison.Ordinal)
            || (cat.Contains("hook", StringComparison.Ordinal) && !cat.Contains("unhook", StringComparison.Ordinal))
            || cat.Contains("thread", StringComparison.Ordinal))
        {
            return SubcategoryMemory;
        }

        if (cat.Contains("crypt", StringComparison.Ordinal)
            || cat.Contains("cert", StringComparison.Ordinal)
            || cat.Contains("cred", StringComparison.Ordinal)
            || cat.Contains("dpapi", StringComparison.Ordinal)
            || api.Contains("crypt", StringComparison.Ordinal)
            || api.Contains("bcrypt", StringComparison.Ordinal)
            || api.Contains("ncrypt", StringComparison.Ordinal)
            || api.Contains("cred", StringComparison.Ordinal)
            || mod.Contains("crypt", StringComparison.Ordinal))
        {
            return SubcategoryCrypto;
        }

        if (cat.Contains("script", StringComparison.Ordinal)
            || cat.Contains("amsi", StringComparison.Ordinal)
            || cat.Contains("wmi", StringComparison.Ordinal)
            || cat.Contains("com", StringComparison.Ordinal)
            || cat.Contains("dotnet", StringComparison.Ordinal)
            || cat.Contains(".net", StringComparison.Ordinal)
            || cat.Contains("clr", StringComparison.Ordinal)
            || cat.Contains("golang", StringComparison.Ordinal)
            || cat == "go"
            || api.Contains("amsi", StringComparison.Ordinal)
            || api.Contains("wmi", StringComparison.Ordinal)
            || api.Contains("powershell", StringComparison.Ordinal)
            || mod.Contains("amsi", StringComparison.Ordinal)
            || mod.Contains("clr", StringComparison.Ordinal)
            || mod.Contains("wmi", StringComparison.Ordinal))
        {
            return SubcategoryScript;
        }

        return SubcategorySystem;
    }

    internal static ApiClassification ClassifyApiEvent(TelemetryApiEvent ev)
    {
        string apiName = ev.ApiName?.Trim() ?? string.Empty;
        string category = ev.Category?.Trim() ?? string.Empty;
        string? args = ev.ArgumentsSummary;
        string? detail = ev.Detail;

        // 1. Process creation APIs (handled via Processes enrichment when TargetProcessId > 0).
        if (IsProcessCreationApi(apiName))
        {
            return new ApiClassification(
                Domain: UnifiedBehaviorDomain.Api,
                Subcategory: SubcategorySystem,
                Action: apiName,
                Target: !string.IsNullOrWhiteSpace(args) ? args.Trim() : apiName,
                Detail: detail,
                MatchKey: null,
                IsProcessCreation: true,
                IsRegistryValueOnlyCandidate: false,
                ExtractedValueName: null,
                ExtractedValueData: null,
                ExtractedDomain: null,
                ExtractedPort: 0,
                IsPersistence: false);
        }

        // 2. Cross-process injection / memory APIs ALWAYS route to API -> Memory & Injection.
        if (IsMemoryOrInjectionApi(apiName))
        {
            return new ApiClassification(
                Domain: UnifiedBehaviorDomain.Api,
                Subcategory: SubcategoryMemory,
                Action: apiName,
                Target: !string.IsNullOrWhiteSpace(args) ? args.Trim() : apiName,
                Detail: detail,
                MatchKey: null,
                IsProcessCreation: false,
                IsRegistryValueOnlyCandidate: false,
                ExtractedValueName: null,
                ExtractedValueData: null,
                ExtractedDomain: null,
                ExtractedPort: 0,
                IsPersistence: false);
        }

        // 3. File path-bearing APIs -> UnifiedBehaviorDomain.Files (only when concrete path exists).
        if (s_filePathApis.Contains(apiName)
            || string.Equals(category, "File", StringComparison.OrdinalIgnoreCase)
            || string.Equals(category, "FileSystem", StringComparison.OrdinalIgnoreCase))
        {
            bool prefersDestinationPath = apiName.StartsWith("MoveFile", StringComparison.OrdinalIgnoreCase)
                || apiName.StartsWith("CopyFile", StringComparison.OrdinalIgnoreCase)
                || apiName.StartsWith("ReplaceFile", StringComparison.OrdinalIgnoreCase)
                || apiName.StartsWith("CreateHardLink", StringComparison.OrdinalIgnoreCase)
                || apiName.StartsWith("CreateSymbolicLink", StringComparison.OrdinalIgnoreCase);

            bool hasPath = prefersDestinationPath
                ? (TryExtractDestinationFilePath(args, out string filePath)
                    || TryExtractDestinationFilePath(detail, out filePath))
                : (TryExtractConcreteFilePath(args, out filePath)
                    || TryExtractConcreteFilePath(detail, out filePath));

            if (hasPath)
            {
                string actionLabel = NormalizeFileActionBucket(null, apiName) switch
                {
                    "delete" => "Deleted",
                    "rename" => "Renamed",
                    "read" => "Read",
                    _ => apiName.Contains("Create", StringComparison.OrdinalIgnoreCase) ? "Created" : "Modified",
                };
                string? matchKey = BuildFileMatchKey(filePath, actionLabel, apiName);
                return new ApiClassification(
                    Domain: UnifiedBehaviorDomain.Files,
                    Subcategory: null,
                    Action: actionLabel,
                    Target: filePath,
                    Detail: args,
                    MatchKey: matchKey,
                    IsProcessCreation: false,
                    IsRegistryValueOnlyCandidate: false,
                    ExtractedValueName: null,
                    ExtractedValueData: null,
                    ExtractedDomain: null,
                    ExtractedPort: 0,
                    IsPersistence: false);
            }

            // Handle-only file call (e.g. WriteFile(h=0x...)) stays safely in API -> System.
            return new ApiClassification(
                Domain: UnifiedBehaviorDomain.Api,
                Subcategory: SubcategorySystem,
                Action: apiName,
                Target: !string.IsNullOrWhiteSpace(args) ? args.Trim() : apiName,
                Detail: detail,
                MatchKey: null,
                IsProcessCreation: false,
                IsRegistryValueOnlyCandidate: false,
                ExtractedValueName: null,
                ExtractedValueData: null,
                ExtractedDomain: null,
                ExtractedPort: 0,
                IsPersistence: false);
        }

        // 4. Registry APIs -> UnifiedBehaviorDomain.Registry (exact path or strict unique value-only match).
        if (s_registryPathApis.Contains(apiName)
            || s_registryValueHandleApis.Contains(apiName)
            || string.Equals(category, "Registry", StringComparison.OrdinalIgnoreCase))
        {
            string? regKey = TryExtractRegistryKeyPath(args) ?? TryExtractRegistryKeyPath(detail);
            string? valName = TryExtractNamedField(args, "valueName")
                ?? TryExtractNamedField(args, "value")
                ?? TryExtractNamedField(args, "name")
                ?? TryExtractNamedField(args, "val");
            string? valData = TryExtractNamedField(args, "data");

            // Non-TLV legacy/native hook summaries (SvHookPublishWithCaller -> CombineArgumentsSummary)
            // format RegSetValueExW / NtSetValueKey / NtDeleteValueKey as "<valueName>, <dataPreview>"
            // without a key= prefix. Parse that positional form strictly when no key=value prefix exists.
            if (string.IsNullOrWhiteSpace(valName)
                && string.IsNullOrWhiteSpace(regKey)
                && s_registryValueHandleApis.Contains(apiName)
                && !string.IsNullOrWhiteSpace(args))
            {
                int comma = args.IndexOf(',');
                string firstToken = (comma >= 0 ? args[..comma] : args).Trim().Trim('"', '\'');
                if (firstToken.Length > 0
                    && !firstToken.Contains('=', StringComparison.Ordinal)
                    && !firstToken.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                {
                    valName = firstToken;
                    if (comma >= 0 && string.IsNullOrWhiteSpace(valData))
                    {
                        string tail = args[(comma + 1)..].Trim();
                        if (tail.Length > 0)
                        {
                            valData = tail;
                        }
                    }
                }
            }
            string regAction = apiName.Contains("DeleteValue", StringComparison.OrdinalIgnoreCase)
                ? "DeleteValue"
                : apiName.Contains("Delete", StringComparison.OrdinalIgnoreCase)
                    ? "DeleteKey"
                    : apiName.Contains("Set", StringComparison.OrdinalIgnoreCase)
                        ? "SetValue"
                        : apiName.Contains("Create", StringComparison.OrdinalIgnoreCase)
                            ? "CreateKey"
                            : "OpenKey";

            if (!string.IsNullOrWhiteSpace(regKey))
            {
                string? normalizedKey = NormalizeRegistryKeyPath(regKey);
                if (!string.IsNullOrWhiteSpace(normalizedKey))
                {
                    bool isPersistence = IsPersistenceRegistryKey(normalizedKey);
                    string? matchKey = BuildRegistryMatchKey(normalizedKey, valName);
                    return new ApiClassification(
                        Domain: UnifiedBehaviorDomain.Registry,
                        Subcategory: null,
                        Action: regAction,
                        Target: normalizedKey,
                        Detail: valData ?? args,
                        MatchKey: matchKey,
                        IsProcessCreation: false,
                        IsRegistryValueOnlyCandidate: false,
                        ExtractedValueName: valName,
                        ExtractedValueData: valData,
                        ExtractedDomain: null,
                        ExtractedPort: 0,
                        IsPersistence: isPersistence);
                }
            }

            // Value-only handle call (RegSetValueExW / NtSetValueKey): only eligible for unique ETW fusion
            // if non-empty and not "(Default)". Otherwise fail-safe to API -> System.
            bool eligibleValueCandidate = s_registryValueHandleApis.Contains(apiName)
                && !string.IsNullOrWhiteSpace(valName)
                && !string.Equals(valName.Trim(), "(Default)", StringComparison.OrdinalIgnoreCase);

            return new ApiClassification(
                Domain: UnifiedBehaviorDomain.Api,
                Subcategory: SubcategorySystem,
                Action: apiName,
                Target: !string.IsNullOrWhiteSpace(args) ? args.Trim() : apiName,
                Detail: detail,
                MatchKey: null,
                IsProcessCreation: false,
                IsRegistryValueOnlyCandidate: eligibleValueCandidate,
                ExtractedValueName: valName,
                ExtractedValueData: valData,
                ExtractedDomain: null,
                ExtractedPort: 0,
                IsPersistence: false);
        }

        // 5. Network endpoint-bearing APIs -> UnifiedBehaviorDomain.Network; data-plane stays in API -> System.
        if (s_networkEndpointApis.Contains(apiName))
        {
            if (TryExtractNetworkEndpoint(args, detail, ev.AuxPort, out string host, out int port, out string protocol))
            {
                string target = FormatHostPortTarget(host, port);
                bool looksLikeDomain = !host.Contains(':', StringComparison.Ordinal)
                    && !System.Net.IPAddress.TryParse(host, out _)
                    && host.Any(static c => char.IsAsciiLetter(c));
                return new ApiClassification(
                    Domain: UnifiedBehaviorDomain.Network,
                    Subcategory: null,
                    Action: protocol,
                    Target: target,
                    Detail: args,
                    MatchKey: BuildNetworkMatchKey(host, port),
                    IsProcessCreation: false,
                    IsRegistryValueOnlyCandidate: false,
                    ExtractedValueName: null,
                    ExtractedValueData: null,
                    ExtractedDomain: looksLikeDomain ? host : null,
                    ExtractedPort: port,
                    IsPersistence: false);
            }
        }

        // 6. All remaining API hooks -> UnifiedBehaviorDomain.Api with canonical 4-way subcategory.
        string sub = ClassifyApiSubcategory(category, apiName, ev.ModuleName);
        return new ApiClassification(
            Domain: UnifiedBehaviorDomain.Api,
            Subcategory: sub,
            Action: apiName,
            Target: !string.IsNullOrWhiteSpace(args) ? args.Trim() : apiName,
            Detail: detail,
            MatchKey: null,
            IsProcessCreation: false,
            IsRegistryValueOnlyCandidate: false,
            ExtractedValueName: null,
            ExtractedValueData: null,
            ExtractedDomain: null,
            ExtractedPort: 0,
            IsPersistence: false);
    }

    internal static bool IsPersistenceRegistryKey(string normalizedKeyPath)
    {
        return normalizedKeyPath.Contains(@"\CurrentVersion\Run", StringComparison.OrdinalIgnoreCase)
            || normalizedKeyPath.Contains(@"\CurrentVersion\Winlogon", StringComparison.OrdinalIgnoreCase)
            || normalizedKeyPath.Contains(@"\Image File Execution Options\", StringComparison.OrdinalIgnoreCase)
            || normalizedKeyPath.Contains(@"\Services\", StringComparison.OrdinalIgnoreCase)
            || normalizedKeyPath.Contains(@"\Schedule\TaskCache\", StringComparison.OrdinalIgnoreCase)
            || normalizedKeyPath.Contains(@"\CurrentVersion\Explorer\Shell Folders", StringComparison.OrdinalIgnoreCase);
    }

    internal static bool TryExtractDestinationFilePath(string? text, out string normalizedPath)
    {
        normalizedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string? explicitDst = TryExtractNamedField(text, "dst")
            ?? TryExtractNamedField(text, "dest")
            ?? TryExtractNamedField(text, "target");
        if (!string.IsNullOrWhiteSpace(explicitDst)
            && SandboxTelemetryDatabase.TryNormalizeConcreteDrivePath(explicitDst, out normalizedPath))
        {
            return true;
        }

        // Positional "<src>, <dst>" form used by non-TLV MoveFileWithProgressW / CopyFileExW hooks:
        // collect concrete paths and prefer the second (destination) when present.
        string? first = null;
        string? second = null;
        int pos = 0;
        while (pos < text.Length - 3 && second is null)
        {
            if (char.IsAsciiLetter(text[pos]) && text[pos + 1] == ':' && (text[pos + 2] == '\\' || text[pos + 2] == '/'))
            {
                char quote = pos > 0 && text[pos - 1] is '"' or '\'' ? text[pos - 1] : '\0';
                int end = pos + 3;
                if (quote != '\0')
                {
                    while (end < text.Length && text[end] != quote)
                    {
                        end++;
                    }
                }
                else
                {
                    while (end < text.Length && text[end] is not (',' or ';' or '|' or ')' or ']' or '\r' or '\n' or '"'))
                    {
                        if (text[end] == ' ' && end + 1 < text.Length && text[end + 1] != '-' && HasKeyValueSeparatorAhead(text, end + 1))
                        {
                            break;
                        }

                        end++;
                    }
                }

                string raw = text[pos..end].Trim();
                if (SandboxTelemetryDatabase.TryNormalizeConcreteDrivePath(raw, out string candidate))
                {
                    if (first is null)
                    {
                        first = candidate;
                    }
                    else
                    {
                        second = candidate;
                    }
                }

                pos = end + 1;
                continue;
            }

            pos++;
        }

        if (second is not null)
        {
            normalizedPath = second;
            return true;
        }

        if (first is not null)
        {
            normalizedPath = first;
            return true;
        }

        return false;
    }

    internal static bool TryExtractConcreteFilePath(string? text, out string normalizedPath)
    {
        normalizedPath = string.Empty;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        string s = text;
        for (int i = 0; i < s.Length - 3; i++)
        {
            if (char.IsAsciiLetter(s[i]) && s[i + 1] == ':' && (s[i + 2] == '\\' || s[i + 2] == '/'))
            {
                char quote = i > 0 && s[i - 1] is '"' or '\'' ? s[i - 1] : '\0';
                int end = i + 3;
                if (quote != '\0')
                {
                    while (end < s.Length && s[end] != quote)
                    {
                        end++;
                    }
                }
                else
                {
                    while (end < s.Length && s[end] is not (',' or ';' or '|' or ')' or ']' or '\r' or '\n' or '"'))
                    {
                        if (s[end] == ' ' && end + 1 < s.Length && s[end + 1] != '-' && HasKeyValueSeparatorAhead(s, end + 1))
                        {
                            break;
                        }

                        end++;
                    }
                }

                string raw = s[i..end].Trim();
                if (SandboxTelemetryDatabase.TryNormalizeConcreteDrivePath(raw, out normalizedPath))
                {
                    return true;
                }
            }
        }

        return false;
    }

    private static bool HasKeyValueSeparatorAhead(string text, int start)
    {
        int limit = Math.Min(text.Length, start + 24);
        for (int i = start; i < limit; i++)
        {
            char c = text[i];
            if (c == '=')
            {
                return true;
            }

            if (c is '\\' or '/' or ' ' or ':')
            {
                return false;
            }
        }

        return false;
    }

    internal static string? TryExtractRegistryKeyPath(string? text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        ReadOnlySpan<string> prefixes =
        [
            @"\REGISTRY\MACHINE\",
            @"\REGISTRY\USER\",
            @"HKEY_LOCAL_MACHINE\",
            @"HKEY_CURRENT_USER\",
            @"HKEY_CLASSES_ROOT\",
            @"HKEY_USERS\",
            @"HKLM\",
            @"HKCU\",
            @"HKCR\",
            @"HKU\",
        ];

        for (int p = 0; p < prefixes.Length; p++)
        {
            int idx = text.IndexOf(prefixes[p], StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                continue;
            }

            char quote = idx > 0 && text[idx - 1] is '"' or '\'' ? text[idx - 1] : '\0';
            int end = idx + prefixes[p].Length;
            if (quote != '\0')
            {
                while (end < text.Length && text[end] != quote)
                {
                    end++;
                }
            }
            else
            {
                while (end < text.Length && text[end] is not (',' or ';' or ')' or ']' or '\r' or '\n' or '"'))
                {
                    if (text[end] == ' ' && end + 1 < text.Length && HasKeyValueSeparatorAhead(text, end + 1))
                    {
                        break;
                    }

                    end++;
                }
            }

            string raw = text[idx..end].Trim();
            if (raw.Length > prefixes[p].Length)
            {
                return raw;
            }
        }

        return null;
    }

    internal static string? TryExtractNamedField(string? text, string fieldName)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }

        string marker = fieldName + "=";
        int searchFrom = 0;
        int idx = -1;
        while (searchFrom < text.Length)
        {
            int found = text.IndexOf(marker, searchFrom, StringComparison.OrdinalIgnoreCase);
            if (found < 0)
            {
                break;
            }

            if (found == 0 || text[found - 1] is ' ' or ',' or ';' or '(' or '\t' or '\r' or '\n')
            {
                idx = found;
                break;
            }

            searchFrom = found + 1;
        }

        if (idx < 0)
        {
            return null;
        }

        int start = idx + marker.Length;
        if (start >= text.Length)
        {
            return null;
        }

        if (text[start] is '"' or '\'')
        {
            char q = text[start++];
            int end = text.IndexOf(q, start);
            return end > start ? text[start..end].Trim() : null;
        }

        int stop = start;
        while (stop < text.Length && text[stop] is not (',' or ';' or ')' or '\r' or '\n'))
        {
            stop++;
        }

        string val = text[start..stop].Trim();
        return val.Length > 0 ? val : null;
    }

    internal static bool TryExtractNetworkEndpoint(
        string? args,
        string? detail,
        ushort auxPort,
        out string host,
        out int port,
        out string protocol)
    {
        host = string.Empty;
        port = auxPort;
        protocol = "TCP";

        string combined = string.IsNullOrWhiteSpace(args) ? (detail ?? string.Empty) : args;
        if (string.IsNullOrWhiteSpace(combined))
        {
            return false;
        }

        // Check full URL first (e.g. https://example.com:8443/path).
        int schemeIdx = combined.IndexOf("://", StringComparison.Ordinal);
        if (schemeIdx > 0)
        {
            int schemeStart = schemeIdx - 1;
            while (schemeStart > 0 && char.IsAsciiLetter(combined[schemeStart - 1]))
            {
                schemeStart--;
            }

            int urlEnd = schemeIdx + 3;
            while (urlEnd < combined.Length && !char.IsWhiteSpace(combined[urlEnd]) && combined[urlEnd] is not ('"' or '\'' or ',' or ')' or ';'))
            {
                urlEnd++;
            }

            string urlStr = combined[schemeStart..urlEnd];
            if (Uri.TryCreate(urlStr, UriKind.Absolute, out Uri? uri) && !string.IsNullOrWhiteSpace(uri.Host))
            {
                host = uri.Host;
                port = port > 0 ? port : (uri.Port > 0 ? uri.Port : (string.Equals(uri.Scheme, "https", StringComparison.OrdinalIgnoreCase) ? 443 : 80));
                protocol = uri.Scheme.ToUpperInvariant();
                return true;
            }
        }

        // Check explicit key=value fields emitted by Sandvisor.Hook TLV metadata and legacy strings.
        string? explicitHost = TryExtractNamedField(combined, "endpoint")
            ?? TryExtractNamedField(combined, "remote")
            ?? TryExtractNamedField(combined, "host")
            ?? TryExtractNamedField(combined, "server")
            ?? TryExtractNamedField(combined, "domain")
            ?? TryExtractNamedField(combined, "name")
            ?? TryExtractNamedField(combined, "addr")
            ?? TryExtractNamedField(combined, "ip");
        string? explicitPortStr = TryExtractNamedField(combined, "port")
            ?? TryExtractNamedField(combined, "service");
        if (port <= 0 && !string.IsNullOrWhiteSpace(explicitPortStr)
            && int.TryParse(explicitPortStr, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedPort)
            && parsedPort is > 0 and <= ushort.MaxValue)
        {
            port = parsedPort;
        }

        string candidate = explicitHost ?? combined.Trim();
        // Strip leading/trailing punctuation or trailing space tokens if bare host:port.
        if (explicitHost is null)
        {
            int delim = candidate.IndexOfAny([' ', ',', ';', ')', '(', '\r', '\n']);
            if (delim > 0)
            {
                candidate = candidate[..delim];
            }
        }

        candidate = candidate.Trim('"', '\'', ' ');
        if (candidate.Length == 0 || candidate.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        // Parse host:port (handling bracketed IPv6 before falling through to port-based protocol inference).
        bool parsedBracketedV6 = false;
        if (candidate.StartsWith('['))
        {
            int close = candidate.IndexOf(']');
            if (close > 1)
            {
                host = candidate[1..close];
                if (port <= 0 && close + 2 < candidate.Length && candidate[close + 1] == ':'
                    && int.TryParse(candidate[(close + 2)..], NumberStyles.Integer, CultureInfo.InvariantCulture, out int v6Port)
                    && v6Port is > 0 and <= ushort.MaxValue)
                {
                    port = v6Port;
                }

                parsedBracketedV6 = !string.IsNullOrWhiteSpace(host);
                if (!parsedBracketedV6)
                {
                    return false;
                }
            }
        }

        if (!parsedBracketedV6)
        {
            int colon = candidate.LastIndexOf(':');
            if (colon > 0 && candidate.IndexOf(':') == colon)
            {
                string portPart = candidate[(colon + 1)..];
                if (int.TryParse(portPart, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedInlinePort)
                    && parsedInlinePort is > 0 and <= ushort.MaxValue)
                {
                    host = candidate[..colon];
                    if (port <= 0)
                    {
                        port = parsedInlinePort;
                    }
                }
                else
                {
                    host = candidate;
                }
            }
            else
            {
                host = candidate;
            }
        }

        if (port == 443)
        {
            protocol = "HTTPS";
        }
        else if (port == 80)
        {
            protocol = "HTTP";
        }
        else if (port == 53)
        {
            protocol = "DNS";
        }

        // Reject clearly non-host strings (must contain a dot or colon for IPv4/domain/IPv6, or be localhost).
        return host.Length > 0
            && (host.Contains('.') || host.Contains(':') || string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase));
    }
}
