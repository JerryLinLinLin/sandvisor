using System.Collections.Frozen;
using System.Globalization;
using System.Text.Json;
using Sandvisor.Analysis;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

/// <summary>Only names and classifications from the packaged hook schema may reach detection.</summary>
internal static class HookCatalog
{
    private sealed record Api(string Name, string Module, HookCategory Category, string Operation, bool ReportsStatus);
    private sealed record Catalog(FrozenDictionary<uint, Api> Calls, FrozenDictionary<string, HookFact> Signals);

    private static readonly Catalog? s_catalog = Load();

    internal static HookFact? Normalize(TelemetryApiEvent api)
    {
        if (api is not { Source: TelemetrySource.UserApiHook } || s_catalog is null ||
            !s_catalog.Calls.TryGetValue(api.ApiId, out Api? entry) ||
            api.ApiName != entry.Name || api.ModuleName != entry.Module || api.Category != entry.Category.ToString())
        {
            // Synthetic memory captures can reuse a real API ID. The ID alone is insufficient.
            return null;
        }

        // SvCallerTrustTier describes the guest caller's mapping, never host verification.
        string trust = api.CallerTrustTier switch
        {
            0 => "system", // SystemUi
            1 => "app",
            2 => "other", // UnbackedExec
            _ => "unknown",
        };
        string outcome = entry.ReportsStatus ? Outcome(api.ReturnStatus) : "unknown";
        return new(entry.Name, entry.Category, entry.Operation, outcome, trust);
    }

    internal static HookFact? Normalize(TelemetrySecuritySignal signal)
    {
        if (signal is not { Source: TelemetrySource.UserApiHook, TrustLevel: TelemetryTrustLevel.GuestReported,
                SignalCode.Length: > 0 and <= 96 } || s_catalog is null ||
            !s_catalog.Signals.TryGetValue(signal.SignalCode, out HookFact? fact) ||
            signal.Category != fact.Category.ToString())
        {
            return null;
        }
        return fact;
    }

    private static string Outcome(string? status)
    {
        // HookRingConsumer formats NtStatusOrRet as an eight-digit hexadecimal value.
        // Positive nonzero values include pending operations and informational results.
        if (status is not { Length: 10 } || !status.StartsWith("0x", StringComparison.Ordinal) || status.Contains('\0') ||
            !int.TryParse(status.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out int result))
        {
            return "unknown";
        }
        return result switch { 0 => "success", < 0 => "failure", _ => "unknown" };
    }

    private static Catalog? Load()
    {
        try
        {
            // Use the same package inputs as HookGen. No file paths or guest data enter this reader.
            using JsonDocument schema = Read("categories");
            var categories = new Dictionary<string, HookCategory>(StringComparer.Ordinal);
            foreach (JsonElement item in schema.RootElement.GetProperty("categories").EnumerateArray())
            {
                HookCategory category = Category(Text(item, "display_name"));
                if ((int)category != item.GetProperty("id").GetInt32())
                {
                    return null;
                }
                categories.Add(Text(item, "symbol"), category);
            }

            var signals = new Dictionary<string, HookFact>(StringComparer.Ordinal);
            foreach (JsonElement item in schema.RootElement.GetProperty("signals").EnumerateArray())
            {
                AddSignal(Text(item, "signal_code"), Category(Text(item, "category")));
            }
            // These reports originate in HookRingConsumer itself, outside the generated signal ID table.
            AddSignal("AgentPipeOrPathProbed", HookCategory.AgentTamper);
            AddSignal("AgentOpenProcessTamperAttempt", HookCategory.AgentTamper);
            AddSignal("AgentTerminateProcessAttempt", HookCategory.AgentTamper);
            AddSignal("HookRingTampered", HookCategory.Integrity);
            AddSignal("ApiHookCircuitBreakerTripped", HookCategory.Integrity);

            var calls = new Dictionary<uint, Api>();
            ReadOnlySpan<string> domains =
            [
                "01_process_thread", "02_memory_sections", "03_file_registry", "04_crypto_tls", "05_network_dns",
                "06_script_com", "07_evasion_unhook", "08_go_syscall", "09_service_input",
            ];
            foreach (string domain in domains)
            {
                using JsonDocument document = Read(domain);
                foreach (JsonElement item in document.RootElement.GetProperty("apis").EnumerateArray())
                {
                    string id = Text(item, "id");
                    if (id is not { Length: 6 } || !id.StartsWith("0x", StringComparison.Ordinal) ||
                        !uint.TryParse(id.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out uint key))
                    {
                        return null;
                    }
                    string name = Text(item, "api_name");
                    string module = Text(item, "module");
                    HookCategory category = categories[Text(item, "category")];
                    bool reportsStatus = module == "ntdll.dll" && name.StartsWith("Nt", StringComparison.Ordinal) &&
                        ReportsNativeStatus(key);
                    calls.Add(key, new(name, module, category, Operation(name, category), reportsStatus));
                }
            }
            return new(calls.ToFrozenDictionary(), signals.ToFrozenDictionary(StringComparer.Ordinal));

            void AddSignal(string code, HookCategory category) =>
                signals.Add(code, new(code, category, "hook.signal", "unknown", "unknown"));
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException or InvalidOperationException
            or KeyNotFoundException or ArgumentException or FormatException or IOException)
        {
            // Reject the entire catalog. The caller accounts for unclassified receipts.
            return null;
        }
    }

    private static JsonDocument Read(string resource)
    {
        using Stream stream = typeof(HookCatalog).Assembly.GetManifestResourceStream(
            "Sandvisor.HookCatalog." + resource + ".json") ?? throw new InvalidDataException();
        if (stream.Length is <= 0 or > 65_536)
        {
            throw new InvalidDataException();
        }
        JsonDocument document = JsonDocument.Parse(stream, new() { MaxDepth = 12, AllowDuplicateProperties = false });
        if (document.RootElement.ValueKind == JsonValueKind.Object &&
            document.RootElement.TryGetProperty("schema_version", out JsonElement version) &&
            version.ValueKind == JsonValueKind.Number && version.TryGetInt32(out int number) && number == 1)
        {
            return document;
        }
        document.Dispose();
        throw new InvalidDataException();
    }

    private static string Text(JsonElement item, string field) =>
        item.GetProperty(field).GetString() is { Length: > 0 and <= 96 } text ? text : throw new InvalidDataException();

    private static HookCategory Category(string text) =>
        Enum.TryParse(text, out HookCategory category) && Enum.IsDefined(category) && category.ToString() == text
            ? category : throw new InvalidDataException();

    // Reviewed publishers that forward a returned NTSTATUS in NtStatusOrRet. Keep new IDs unknown until checked.
    // NtDelayExecution, NtTerminateProcess, NtContinue and NtContinueEx write a placeholder zero before the call.
    private static bool ReportsNativeStatus(uint id) => id is
        0x0101 or 0x0103 or 0x0105 or >= 0x0107 and <= 0x010D or >= 0x0119 and <= 0x0126 or
        >= 0x012B and <= 0x012F or >= 0x0132 and <= 0x0136 or 0x0138 or 0x0139 or
        >= 0x0201 and <= 0x0208 or 0x0214 or 0x0215 or 0x021D or >= 0x0301 and <= 0x0306 or
        >= 0x0401 and <= 0x0409 or 0x040C or 0x040D or 0x0801 or 0x0802 or 0x0803 or 0x0816 or 0x0817 or 0x0903;

    // Only the explicitly grouped operations can join corresponding ETW observations.
    // Keep ungrouped calls distinguishable by their canonical category and API name.
    private static string Operation(string api, HookCategory category) => api switch
    {
        "HookInitialized" => "hook.initialized",
        "HookDegraded" => "hook.degraded",
        "NtCreateFile" or "NtOpenFile" => "file.open",
        "NtDeleteFile" or "DeleteFileW" => "file.delete",
        "NtSetInformationFile" or "SetFileAttributesW" => "file.metadata",
        "CopyFileExW" or "CopyFile2" => "file.copy",
        "MoveFileWithProgressW" => "file.move",
        "NtCreateNamedPipeFile" or "CreatePipe" => "pipe.create",
        "NtSetValueKey" or "RegSetValueExW" => "registry.set",
        "NtDeleteValueKey" => "registry.delete",
        "NtCreateKey" => "registry.createkey",
        "NtDeleteKey" => "registry.deletekey",
        "NtOpenKey" or "NtOpenKeyEx" or "RegOpenKeyExW" => "registry.open",
        "NtCreateUserProcess" or "NtCreateProcess" or "NtCreateProcessEx" or "CreateProcessInternalW"
            or "CreateProcessWithLogonW" or "CreateProcessAsUserW" => "process.create",
        "NtOpenProcess" => "process.open",
        "NtTerminateProcess" => "process.terminate",
        "CreateRemoteThread" or "CreateRemoteThreadEx" => "thread.remote",
        "NtReadVirtualMemory" => "memory.read",
        "NtWriteVirtualMemory" or "WriteProcessMemory" => "memory.write",
        "NtAllocateVirtualMemory" or "NtAllocateVirtualMemoryEx" or "VirtualAllocEx" => "memory.allocate",
        "NtProtectVirtualMemory" => "memory.protect",
        "LdrLoadDll" or "LoadLibraryExW" => "module.load",
        "BCryptEncrypt" or "CryptEncrypt" or "EVP_EncryptUpdate" or "PK11_Encrypt" => "crypto.encrypt",
        "BCryptDecrypt" or "CryptDecrypt" or "NCryptDecrypt" or "EVP_DecryptUpdate" or "PK11_Decrypt" => "crypto.decrypt",
        "CryptUnprotectData" or "CredReadW" or "CredReadDomainCredentialsW" or "VaultGetItem" => "credential.read",
        "WSAConnect" or "connect" or "WinHttpConnect" or "InternetConnectW" => "network.connect",
        "DnsQuery_W" or "DnsQueryEx" or "getaddrinfo" or "GetAddrInfoW" => "network.resolve",
        "WSASend" or "send" or "WinHttpSendRequest" or "HttpSendRequestW" => "network.send",
        "WSARecv" or "recv" or "WinHttpReadData" or "InternetReadFile" => "network.receive",
        "URLDownloadToFileW" => "network.download",
        "JsRunScript" or "JsRunSerializedScript" => "script.run",
        "ActiveScriptParseText" or "JsParseScript" => "script.parse",
        "CreateServiceW" => "service.create",
        "ChangeServiceConfigW" => "service.change",
        "StartServiceW" => "service.start",
        "GetClipboardData" => "clipboard.read",
        "SetClipboardData" => "clipboard.write",
        "CoCreateInstance" or "CoCreateInstanceEx" => "com.activate",
        "WbemExecQuery" => "wmi.query",
        "ControlTraceW" or "StopTraceW" => "trace.control",
        _ => category.ToString().ToLowerInvariant() + "." + api.ToLowerInvariant(),
    };
}
