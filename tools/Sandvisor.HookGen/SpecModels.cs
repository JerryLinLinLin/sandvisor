using System.Globalization;
using System.Text;
using System.Text.Json;

namespace Sandvisor.HookGen;

internal sealed record CategorySpec(uint Id, string Symbol, string DisplayName);

internal sealed record SignalSpec(
    uint Id,
    string Symbol,
    string SignalCode,
    string Category,
    string Severity,
    int Score,
    string DefaultSummary);

internal sealed record EnumEntrySpec(string Name, ulong Value);

internal sealed record EnumSpec(string Name, string Kind, IReadOnlyList<EnumEntrySpec> Entries);

internal sealed record ParamSpec(byte Slot, string Label, string WireType, string? Format);

internal sealed record ApiSpec(
    uint Id,
    string Symbol,
    string ApiName,
    string Module,
    string Category,
    IReadOnlyList<ParamSpec> Params);

internal sealed record LoadedHookSpecs(
    IReadOnlyList<CategorySpec> Categories,
    IReadOnlyList<SignalSpec> Signals,
    IReadOnlyList<EnumSpec> Enums,
    IReadOnlyList<ApiSpec> Apis,
    ulong GeneratedAbiHash);

internal static class SpecLoader
{
    private const byte MaxValidSlotExclusive = 240;
    private const ulong Fnv1aOffsetBasis64 = 0xCBF29CE484222325UL;
    private const ulong Fnv1aPrime64 = 0x00000100000001B3UL;

    private static readonly HashSet<string> s_validWireTypes = new(StringComparer.Ordinal)
    {
        "U32",
        "I32",
        "U64",
        "I64",
        "Ptr",
        "NtStatus",
        "Win32Err",
        "Utf8",
        "Utf16Le",
        "BytesPreview",
        "SockAddr",
        "Guid",
        "HandlePid",
        "TlsSecret",
    };

    private static readonly HashSet<string> s_validSeverities = new(StringComparer.Ordinal)
    {
        "Info",
        "Low",
        "Medium",
        "High",
        "Critical",
    };

    private static readonly HashSet<string> s_validScalarFormats = new(StringComparer.Ordinal)
    {
        "hex",
        "size",
        "duration_100ns",
        "bool",
        "dec",
    };

    public static LoadedHookSpecs LoadAndValidate(string specsDirectory)
    {
        string categoriesPath = Path.Combine(specsDirectory, "categories.json");
        string enumsPath = Path.Combine(specsDirectory, "enums.json");
        string catalogDirectory = Path.Combine(specsDirectory, "catalog");

        if (!File.Exists(categoriesPath))
        {
            throw new FileNotFoundException($"Missing hook categories spec: '{categoriesPath}'.");
        }

        if (!File.Exists(enumsPath))
        {
            throw new FileNotFoundException($"Missing hook enums spec: '{enumsPath}'.");
        }

        if (!Directory.Exists(catalogDirectory))
        {
            throw new DirectoryNotFoundException($"Missing hook catalog directory: '{catalogDirectory}'.");
        }

        (List<CategorySpec> categories, List<SignalSpec> signals) = LoadCategoriesAndSignals(categoriesPath);
        List<EnumSpec> enums = LoadEnums(enumsPath);
        List<ApiSpec> apis = LoadCatalogApis(catalogDirectory, categories, enums);

        categories.Sort(static (a, b) => a.Id.CompareTo(b.Id));
        signals.Sort(static (a, b) => a.Id.CompareTo(b.Id));
        enums.Sort(static (a, b) => string.CompareOrdinal(a.Name, b.Name));
        apis.Sort(static (a, b) => a.Id.CompareTo(b.Id));

        ulong abiHash = ComputeCanonicalAbiHash(categories, signals, enums, apis);
        return new LoadedHookSpecs(categories, signals, enums, apis, abiHash);
    }

    private static (List<CategorySpec> Categories, List<SignalSpec> Signals) LoadCategoriesAndSignals(string path)
    {
        using JsonDocument doc = ParseJson(path);
        JsonElement root = doc.RootElement;

        List<CategorySpec> categories = [];
        HashSet<uint> seenCatIds = [];
        HashSet<string> seenCatSymbols = new(StringComparer.Ordinal);
        HashSet<string> validCategoryNames = new(StringComparer.Ordinal);

        if (!root.TryGetProperty("categories", out JsonElement catArray) || catArray.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidDataException($"'{path}': missing 'categories' array.");
        }

        foreach (JsonElement item in catArray.EnumerateArray())
        {
            uint id = ReadRequiredUInt32(item, "id", path);
            if (id >= 31u)
            {
                throw new InvalidDataException($"'{path}': category id {id} must be < 31 to fit in enabled_categories_mask.");
            }

            string symbol = ReadRequiredIdentifier(item, "symbol", path);
            string displayName = ReadRequiredNonEmptyString(item, "display_name", path);

            if (!seenCatIds.Add(id))
            {
                throw new InvalidDataException($"'{path}': duplicate category id {id}.");
            }

            if (!seenCatSymbols.Add(symbol))
            {
                throw new InvalidDataException($"'{path}': duplicate category symbol '{symbol}'.");
            }

            validCategoryNames.Add(symbol);
            validCategoryNames.Add(displayName);
            categories.Add(new CategorySpec(id, symbol, displayName));
        }

        List<SignalSpec> signals = [];
        HashSet<uint> seenSignalIds = [];
        HashSet<string> seenSignalSymbols = new(StringComparer.Ordinal);
        HashSet<string> seenSignalCodes = new(StringComparer.Ordinal);

        if (!root.TryGetProperty("signals", out JsonElement sigArray) || sigArray.ValueKind != JsonValueKind.Array)
        {
            throw new InvalidDataException($"'{path}': missing 'signals' array.");
        }

        foreach (JsonElement item in sigArray.EnumerateArray())
        {
            uint id = ReadRequiredUInt32(item, "id", path);
            if (id == 0u)
            {
                throw new InvalidDataException($"'{path}': signal id must be non-zero.");
            }

            string symbol = ReadRequiredIdentifier(item, "symbol", path);
            string signalCode = ReadRequiredNonEmptyString(item, "signal_code", path);
            string category = ReadRequiredNonEmptyString(item, "category", path);
            string severity = ReadRequiredNonEmptyString(item, "severity", path);
            int score = ReadRequiredInt32(item, "score", path);
            string defaultSummary = ReadRequiredNonEmptyString(item, "default_summary", path);

            if (!seenSignalIds.Add(id))
            {
                throw new InvalidDataException($"'{path}': duplicate signal id {id}.");
            }

            if (!seenSignalSymbols.Add(symbol))
            {
                throw new InvalidDataException($"'{path}': duplicate signal symbol '{symbol}'.");
            }

            if (!seenSignalCodes.Add(signalCode))
            {
                throw new InvalidDataException($"'{path}': duplicate signal_code '{signalCode}'.");
            }

            if (!validCategoryNames.Contains(category))
            {
                throw new InvalidDataException($"'{path}': signal '{symbol}' references unknown category '{category}'.");
            }

            if (!s_validSeverities.Contains(severity))
            {
                throw new InvalidDataException($"'{path}': signal '{symbol}' has invalid severity '{severity}'.");
            }

            if (score is < 0 or > 100)
            {
                throw new InvalidDataException($"'{path}': signal '{symbol}' score {score} must be in 0..100.");
            }

            signals.Add(new SignalSpec(id, symbol, signalCode, category, severity, score, defaultSummary));
        }

        return (categories, signals);
    }

    private static List<EnumSpec> LoadEnums(string path)
    {
        using JsonDocument doc = ParseJson(path);
        JsonElement root = doc.RootElement;

        if (!root.TryGetProperty("enums", out JsonElement enumsObj) || enumsObj.ValueKind != JsonValueKind.Object)
        {
            throw new InvalidDataException($"'{path}': missing 'enums' object.");
        }

        List<EnumSpec> enums = [];
        HashSet<string> seenEnumNames = new(StringComparer.Ordinal);

        foreach (JsonProperty prop in enumsObj.EnumerateObject())
        {
            string enumName = prop.Name;
            if (!IsValidIdentifier(enumName))
            {
                throw new InvalidDataException($"'{path}': invalid enum identifier '{enumName}'.");
            }

            if (!seenEnumNames.Add(enumName))
            {
                throw new InvalidDataException($"'{path}': duplicate enum '{enumName}'.");
            }

            JsonElement def = prop.Value;
            string kind = ReadRequiredNonEmptyString(def, "kind", path);
            if (!string.Equals(kind, "enum", StringComparison.Ordinal)
                && !string.Equals(kind, "bitmask", StringComparison.Ordinal))
            {
                throw new InvalidDataException($"'{path}': enum '{enumName}' has invalid kind '{kind}' (expected 'enum' or 'bitmask').");
            }

            if (!def.TryGetProperty("entries", out JsonElement entriesElem) || entriesElem.ValueKind != JsonValueKind.Array)
            {
                throw new InvalidDataException($"'{path}': enum '{enumName}' missing 'entries' array.");
            }

            List<EnumEntrySpec> entries = [];
            HashSet<string> seenEntryNames = new(StringComparer.Ordinal);
            HashSet<ulong> seenEnumValues = [];

            foreach (JsonElement entry in entriesElem.EnumerateArray())
            {
                string entryName = ReadRequiredNonEmptyString(entry, "name", path);
                ulong value = ReadRequiredUInt64Flexible(entry, "value", path);

                if (!seenEntryNames.Add(entryName))
                {
                    throw new InvalidDataException($"'{path}': enum '{enumName}' has duplicate entry name '{entryName}'.");
                }

                if (string.Equals(kind, "enum", StringComparison.Ordinal) && !seenEnumValues.Add(value))
                {
                    throw new InvalidDataException($"'{path}': enum '{enumName}' has duplicate value 0x{value:X}.");
                }

                if (string.Equals(kind, "bitmask", StringComparison.Ordinal) && value == 0UL)
                {
                    throw new InvalidDataException($"'{path}': bitmask '{enumName}' entry '{entryName}' cannot have zero value.");
                }

                entries.Add(new EnumEntrySpec(entryName, value));
            }

            if (entries.Count == 0)
            {
                throw new InvalidDataException($"'{path}': enum '{enumName}' must contain at least one entry.");
            }

            enums.Add(new EnumSpec(enumName, kind, entries));
        }

        return enums;
    }

    private static List<ApiSpec> LoadCatalogApis(
        string catalogDirectory,
        IReadOnlyList<CategorySpec> categories,
        IReadOnlyList<EnumSpec> enums)
    {
        HashSet<string> validCatSymbols = new(categories.Select(static c => c.Symbol), StringComparer.Ordinal);
        Dictionary<string, EnumSpec> enumMap = enums.ToDictionary(static e => e.Name, StringComparer.Ordinal);

        string[] files = Directory.GetFiles(catalogDirectory, "*.json", SearchOption.TopDirectoryOnly);
        Array.Sort(files, StringComparer.Ordinal);
        if (files.Length == 0)
        {
            throw new InvalidDataException($"No catalog JSON files found under '{catalogDirectory}'.");
        }

        List<ApiSpec> apis = [];
        HashSet<uint> seenApiIds = [];
        HashSet<string> seenApiSymbols = new(StringComparer.Ordinal);

        foreach (string file in files)
        {
            using JsonDocument doc = ParseJson(file);
            JsonElement root = doc.RootElement;

            if (!root.TryGetProperty("apis", out JsonElement apiArray) || apiArray.ValueKind != JsonValueKind.Array)
            {
                throw new InvalidDataException($"'{file}': missing 'apis' array.");
            }

            foreach (JsonElement item in apiArray.EnumerateArray())
            {
                ulong rawId = ReadRequiredUInt64Flexible(item, "id", file);
                if (rawId == 0UL || rawId > uint.MaxValue)
                {
                    throw new InvalidDataException($"'{file}': invalid api id 0x{rawId:X}.");
                }

                uint apiId = (uint)rawId;
                string symbol = ReadRequiredIdentifier(item, "symbol", file);
                string apiName = ReadRequiredNonEmptyString(item, "api_name", file);
                string module = ReadRequiredNonEmptyString(item, "module", file);
                string category = ReadRequiredNonEmptyString(item, "category", file);

                if (!seenApiIds.Add(apiId))
                {
                    throw new InvalidDataException($"'{file}': duplicate api_id 0x{apiId:X4} ('{symbol}').");
                }

                if (!seenApiSymbols.Add(symbol))
                {
                    throw new InvalidDataException($"'{file}': duplicate api symbol '{symbol}'.");
                }

                if (!validCatSymbols.Contains(category))
                {
                    throw new InvalidDataException($"'{file}': api '{symbol}' references unknown category '{category}'.");
                }

                List<ParamSpec> paramList = [];
                HashSet<byte> seenSlots = [];

                if (item.TryGetProperty("params", out JsonElement paramsElem))
                {
                    if (paramsElem.ValueKind != JsonValueKind.Array)
                    {
                        throw new InvalidDataException($"'{file}': api '{symbol}' 'params' must be an array.");
                    }

                    foreach (JsonElement p in paramsElem.EnumerateArray())
                    {
                        int rawSlot = ReadRequiredInt32(p, "slot", file);
                        if (rawSlot < 0 || rawSlot >= MaxValidSlotExclusive)
                        {
                            throw new InvalidDataException(
                                $"'{file}': api '{symbol}' has invalid slot {rawSlot} (must be 0..{MaxValidSlotExclusive - 1}).");
                        }

                        byte slot = (byte)rawSlot;
                        if (!seenSlots.Add(slot))
                        {
                            throw new InvalidDataException($"'{file}': api '{symbol}' has duplicate param slot {slot}.");
                        }

                        string label = ReadRequiredNonEmptyString(p, "label", file);
                        string wireType = ReadRequiredNonEmptyString(p, "wire_type", file);
                        if (!s_validWireTypes.Contains(wireType))
                        {
                            throw new InvalidDataException($"'{file}': api '{symbol}' slot {slot} has invalid wire_type '{wireType}'.");
                        }

                        string? format = null;
                        if (p.TryGetProperty("format", out JsonElement fmtElem) && fmtElem.ValueKind != JsonValueKind.Null)
                        {
                            format = fmtElem.GetString();
                            if (string.IsNullOrWhiteSpace(format))
                            {
                                throw new InvalidDataException($"'{file}': api '{symbol}' slot {slot} has empty format.");
                            }

                            ValidateFormatReference(format, enumMap, file, symbol, slot);
                        }

                        paramList.Add(new ParamSpec(slot, label, wireType, format));
                    }
                }

                paramList.Sort(static (a, b) => a.Slot.CompareTo(b.Slot));
                apis.Add(new ApiSpec(apiId, symbol, apiName, module, category, paramList));
            }
        }

        return apis;
    }

    private static void ValidateFormatReference(
        string format,
        Dictionary<string, EnumSpec> enumMap,
        string file,
        string apiSymbol,
        byte slot)
    {
        if (format.StartsWith("bitmask:", StringComparison.Ordinal))
        {
            string enumName = format["bitmask:".Length..];
            if (!enumMap.TryGetValue(enumName, out EnumSpec? spec))
            {
                throw new InvalidDataException(
                    $"'{file}': api '{apiSymbol}' slot {slot} references unknown enums.json bitmask '{enumName}'.");
            }

            if (!string.Equals(spec.Kind, "bitmask", StringComparison.Ordinal))
            {
                throw new InvalidDataException(
                    $"'{file}': api '{apiSymbol}' slot {slot} uses bitmask:'{enumName}', but enums.json defines it as '{spec.Kind}'.");
            }

            return;
        }

        if (format.StartsWith("enum:", StringComparison.Ordinal))
        {
            string enumName = format["enum:".Length..];
            if (!enumMap.TryGetValue(enumName, out EnumSpec? spec))
            {
                throw new InvalidDataException(
                    $"'{file}': api '{apiSymbol}' slot {slot} references unknown enums.json enum '{enumName}'.");
            }

            if (!string.Equals(spec.Kind, "enum", StringComparison.Ordinal))
            {
                throw new InvalidDataException(
                    $"'{file}': api '{apiSymbol}' slot {slot} uses enum:'{enumName}', but enums.json defines it as '{spec.Kind}'.");
            }

            return;
        }

        if (!s_validScalarFormats.Contains(format))
        {
            throw new InvalidDataException(
                $"'{file}': api '{apiSymbol}' slot {slot} has unsupported format '{format}'.");
        }
    }

    private static ulong ComputeCanonicalAbiHash(
        IReadOnlyList<CategorySpec> categories,
        IReadOnlyList<SignalSpec> signals,
        IReadOnlyList<EnumSpec> enums,
        IReadOnlyList<ApiSpec> apis)
    {
        var canonical = new StringBuilder(32768);
        canonical.Append("TLV_ABI_V2\n");

        foreach (CategorySpec cat in categories)
        {
            canonical.AppendFormat(CultureInfo.InvariantCulture, "C|{0}|{1}|{2}\n", cat.Id, cat.Symbol, cat.DisplayName);
        }

        foreach (SignalSpec sig in signals)
        {
            canonical.AppendFormat(
                CultureInfo.InvariantCulture,
                "S|{0}|{1}|{2}|{3}|{4}|{5}\n",
                sig.Id,
                sig.Symbol,
                sig.SignalCode,
                sig.Category,
                sig.Severity,
                sig.Score);
        }

        foreach (EnumSpec en in enums)
        {
            canonical.AppendFormat(CultureInfo.InvariantCulture, "E|{0}|{1}\n", en.Name, en.Kind);
            foreach (EnumEntrySpec entry in en.Entries.OrderBy(static x => x.Value).ThenBy(static x => x.Name, StringComparer.Ordinal))
            {
                canonical.AppendFormat(CultureInfo.InvariantCulture, "EV|{0:X}|{1}\n", entry.Value, entry.Name);
            }
        }

        foreach (ApiSpec api in apis)
        {
            canonical.AppendFormat(
                CultureInfo.InvariantCulture,
                "A|{0:X4}|{1}|{2}|{3}|{4}\n",
                api.Id,
                api.Symbol,
                api.ApiName,
                api.Module,
                api.Category);
            foreach (ParamSpec p in api.Params)
            {
                canonical.AppendFormat(
                    CultureInfo.InvariantCulture,
                    "P|{0}|{1}|{2}|{3}\n",
                    p.Slot,
                    p.Label,
                    p.WireType,
                    p.Format ?? string.Empty);
            }
        }

        byte[] utf8 = Encoding.UTF8.GetBytes(canonical.ToString());
        ulong hash = Fnv1aOffsetBasis64;
        for (int i = 0; i < utf8.Length; i++)
        {
            hash ^= utf8[i];
            hash *= Fnv1aPrime64;
        }

        return hash == 0UL ? 1UL : hash;
    }

    private static JsonDocument ParseJson(string path)
    {
        string content = File.ReadAllText(path, Encoding.UTF8);
        var options = new JsonDocumentOptions
        {
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow,
        };
        return JsonDocument.Parse(content, options);
    }

    private static uint ReadRequiredUInt32(JsonElement elem, string prop, string path)
    {
        if (!elem.TryGetProperty(prop, out JsonElement val) || val.ValueKind != JsonValueKind.Number || !val.TryGetUInt32(out uint result))
        {
            throw new InvalidDataException($"'{path}': missing or invalid uint32 property '{prop}'.");
        }

        return result;
    }

    private static int ReadRequiredInt32(JsonElement elem, string prop, string path)
    {
        if (!elem.TryGetProperty(prop, out JsonElement val) || val.ValueKind != JsonValueKind.Number || !val.TryGetInt32(out int result))
        {
            throw new InvalidDataException($"'{path}': missing or invalid int32 property '{prop}'.");
        }

        return result;
    }

    private static ulong ReadRequiredUInt64Flexible(JsonElement elem, string prop, string path)
    {
        if (!elem.TryGetProperty(prop, out JsonElement val))
        {
            throw new InvalidDataException($"'{path}': missing property '{prop}'.");
        }

        if (val.ValueKind == JsonValueKind.Number && val.TryGetUInt64(out ulong numeric))
        {
            return numeric;
        }

        if (val.ValueKind == JsonValueKind.String)
        {
            string? text = val.GetString()?.Trim();
            if (!string.IsNullOrEmpty(text))
            {
                if ((text.StartsWith("0x", StringComparison.OrdinalIgnoreCase))
                    && ulong.TryParse(text.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out ulong hexVal))
                {
                    return hexVal;
                }

                if (ulong.TryParse(text, NumberStyles.Integer, CultureInfo.InvariantCulture, out ulong decVal))
                {
                    return decVal;
                }
            }
        }

        throw new InvalidDataException($"'{path}': property '{prop}' is not a valid hex or decimal integer.");
    }

    private static string ReadRequiredNonEmptyString(JsonElement elem, string prop, string path)
    {
        if (!elem.TryGetProperty(prop, out JsonElement val) || val.ValueKind != JsonValueKind.String)
        {
            throw new InvalidDataException($"'{path}': missing string property '{prop}'.");
        }

        string? result = val.GetString();
        if (string.IsNullOrWhiteSpace(result))
        {
            throw new InvalidDataException($"'{path}': string property '{prop}' must not be empty.");
        }

        return result;
    }

    private static string ReadRequiredIdentifier(JsonElement elem, string prop, string path)
    {
        string value = ReadRequiredNonEmptyString(elem, prop, path);
        if (!IsValidIdentifier(value))
        {
            throw new InvalidDataException($"'{path}': property '{prop}' value '{value}' is not a valid identifier.");
        }

        return value;
    }

    private static bool IsValidIdentifier(string text)
    {
        if (string.IsNullOrEmpty(text))
        {
            return false;
        }

        if (!(char.IsAsciiLetter(text[0]) || text[0] == '_'))
        {
            return false;
        }

        for (int i = 1; i < text.Length; i++)
        {
            char c = text[i];
            if (!(char.IsAsciiLetterOrDigit(c) || c == '_'))
            {
                return false;
            }
        }

        return true;
    }
}
