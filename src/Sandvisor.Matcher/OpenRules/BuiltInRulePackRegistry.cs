using System.Collections.Frozen;
using System.Reflection;
using System.Text;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Loads, validates, and caches all built-in rule packs compiled as embedded resources inside
/// <c>Sandvisor.Matcher</c>. Exposes pack descriptors, compiled <see cref="OpenRuleSet"/> instances,
/// and raw UTF-8 JSON text for read-only inspection.
/// </summary>
public static class BuiltInRulePackRegistry
{
    private sealed record BuiltInPackSpec(
        string PackId,
        AstaRuleLayer Layer,
        string Name,
        string ResourceName,
        bool DefaultEnabled);

    private sealed record LoadedPack(
        RulePackDescriptor Descriptor,
        OpenRuleSet RuleSet,
        byte[] RawUtf8,
        string RawJson);

    public const string CommunityPackId = "community";
    public const string SystemPackId = "system";
    public const string MonitoringPackId = "monitoring";
    public const string WorkflowsPackId = "workflows";
    public const string HooksPackId = "hooks";
    public const string SpecificPackId = "specific";

    private static readonly BuiltInPackSpec[] s_specs =
    [
        new(CommunityPackId, AstaRuleLayer.Generic, "Windows Community Behavior",
            "Sandvisor.Matcher.Rules.Sandvisor.Community.json", true),
        new(SystemPackId, AstaRuleLayer.Generic, "Windows System & Persistence",
            "Sandvisor.Matcher.Rules.Sandvisor.System.json", true),
        new(MonitoringPackId, AstaRuleLayer.Generic, "Monitoring & File Activity",
            "Sandvisor.Matcher.Rules.Sandvisor.Monitoring.json", true),
        new(WorkflowsPackId, AstaRuleLayer.Generic, "Application Workflows",
            "Sandvisor.Matcher.Rules.Sandvisor.Workflows.json", true),
        new(HooksPackId, AstaRuleLayer.ApiHook, "Deep User-Mode API & Hook",
            "Sandvisor.Matcher.Rules.Sandvisor.Hooks.json", true),
        new(SpecificPackId, AstaRuleLayer.Specific, "Precision Threat Chains",
            "Sandvisor.Matcher.Rules.Sandvisor.Specific.json", true),
    ];

    private static readonly Lazy<RegistryState> s_state = new(LoadAll, LazyThreadSafetyMode.ExecutionAndPublication);

    private sealed record RegistryState(
        RulePackDescriptor[] Descriptors,
        OpenRuleSet[] RuleSets,
        FrozenDictionary<string, LoadedPack> ById);

    public static IReadOnlyList<RulePackDescriptor> AllDescriptors => s_state.Value.Descriptors;

    public static IReadOnlyList<OpenRuleSet> AllRuleSets => s_state.Value.RuleSets;

    public static OpenRuleSet GetRuleSet(string packId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packId);
        return TryGetRuleSet(packId, out OpenRuleSet? ruleSet) && ruleSet is not null
            ? ruleSet
            : throw new KeyNotFoundException($"Unknown built-in rule pack '{packId}'.");
    }

    public static bool TryGetRuleSet(string packId, out OpenRuleSet? ruleSet)
    {
        if (!string.IsNullOrWhiteSpace(packId) && s_state.Value.ById.TryGetValue(packId.Trim(), out LoadedPack? pack))
        {
            ruleSet = pack.RuleSet;
            return true;
        }

        ruleSet = null;
        return false;
    }

    public static RulePackDescriptor GetDescriptor(string packId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packId);
        return TryGetDescriptor(packId, out RulePackDescriptor? descriptor) && descriptor is not null
            ? descriptor
            : throw new KeyNotFoundException($"Unknown built-in rule pack '{packId}'.");
    }

    public static bool TryGetDescriptor(string packId, out RulePackDescriptor? descriptor)
    {
        if (!string.IsNullOrWhiteSpace(packId) && s_state.Value.ById.TryGetValue(packId.Trim(), out LoadedPack? pack))
        {
            descriptor = pack.Descriptor;
            return true;
        }

        descriptor = null;
        return false;
    }

    public static string GetRawJson(string packId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packId);
        return s_state.Value.ById.TryGetValue(packId.Trim(), out LoadedPack? pack)
            ? pack.RawJson
            : throw new KeyNotFoundException($"Unknown built-in rule pack '{packId}'.");
    }

    public static ReadOnlyMemory<byte> GetRawUtf8(string packId)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packId);
        return s_state.Value.ById.TryGetValue(packId.Trim(), out LoadedPack? pack)
            ? pack.RawUtf8
            : throw new KeyNotFoundException($"Unknown built-in rule pack '{packId}'.");
    }

    public static IReadOnlyList<OpenRuleSet> GetRuleSetsByLayer(AstaRuleLayer layer)
    {
        OpenRuleSet[] all = s_state.Value.RuleSets;
        var filtered = new List<OpenRuleSet>(all.Length);
        for (int i = 0; i < all.Length; i++)
        {
            if (all[i].Layer == layer)
            {
                filtered.Add(all[i]);
            }
        }

        return filtered;
    }

    /// <summary>
    /// Forces loading of all embedded packs and verifies zero cross-pack ID/group collisions.
    /// </summary>
    public static void ValidateAll()
    {
        RegistryState state = s_state.Value;
        OpenRuleSet.ValidateSelection(state.RuleSets);
    }

    private static RegistryState LoadAll()
    {
        Assembly assembly = typeof(BuiltInRulePackRegistry).Assembly;
        var descriptors = new RulePackDescriptor[s_specs.Length];
        var ruleSets = new OpenRuleSet[s_specs.Length];
        var map = new Dictionary<string, LoadedPack>(s_specs.Length, StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < s_specs.Length; i++)
        {
            BuiltInPackSpec spec = s_specs[i];
            using Stream stream = assembly.GetManifestResourceStream(spec.ResourceName)
                ?? throw new InvalidDataException($"Missing embedded rule pack resource '{spec.ResourceName}'.");
            if (stream.Length is <= 0 or > OpenRuleSet.MaxBytes)
            {
                throw new InvalidDataException($"Embedded rule pack '{spec.ResourceName}' has invalid size {stream.Length}.");
            }

            byte[] rawBytes = new byte[stream.Length];
            stream.ReadExactly(rawBytes);

            OpenRuleSet ruleSet = OpenRuleSet.Parse(rawBytes, spec.Layer, spec.PackId);
            var descriptor = new RulePackDescriptor(
                spec.PackId,
                spec.Layer,
                spec.Name,
                spec.ResourceName,
                ruleSet.Sha256,
                ruleSet.Count,
                ruleSet.TotalCount,
                ruleSet.EnabledGraphCount,
                IsBuiltIn: true,
                spec.DefaultEnabled);

            string rawJson = Encoding.UTF8.GetString(rawBytes);
            descriptors[i] = descriptor;
            ruleSets[i] = ruleSet;
            map.Add(spec.PackId, new LoadedPack(descriptor, ruleSet, rawBytes, rawJson));
        }

        OpenRuleSet.ValidateSelection(ruleSets);
        return new RegistryState(descriptors, ruleSets, map.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase));
    }
}
