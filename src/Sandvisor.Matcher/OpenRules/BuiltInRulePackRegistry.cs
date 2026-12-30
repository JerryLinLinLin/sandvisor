using System.Collections.Frozen;
using System.Reflection;
using System.Text;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Loads, validates, and caches all built-in rule packs compiled as embedded resources inside
/// <c>Sandvisor.Matcher</c>. Exposes pack descriptors and compiled <see cref="OpenRuleSet"/>
/// instances while streaming raw JSON/UTF-8 on demand without retaining duplicate RAM copies.
/// </summary>
public static class BuiltInRulePackRegistry
{
    private sealed record BuiltInPackSpec(
        string PackId,
        AstaRuleLayer Layer,
        string Name,
        string Description,
        string ResourceName,
        bool DefaultEnabled);

    private sealed record LoadedPack(
        RulePackDescriptor Descriptor,
        OpenRuleSet RuleSet);

    // Current Detection v4 built-in packs (6 packs).
    public const string BenignProfilesPackId = "benign-profiles";
    public const string WindowsBaselinePackId = "windows-baseline";
    public const string ThreatBehaviorsPackId = "threat-behaviors";
    public const string ApiHooksPackId = "api-hooks";
    public const string KillChainsPackId = "kill-chains";
    public const string HostIntegrityPackId = "host-integrity";

    // Legacy v3 pack identifiers retained strictly for RulePackManager v1->v2 config migration.
    public const string CommunityPackId = "community";
    public const string SystemPackId = "system";
    public const string MonitoringPackId = "monitoring";
    public const string HooksPackId = "hooks";
    public const string SpecificPackId = "specific";

    private static readonly BuiltInPackSpec[] s_specs =
    [
        new(
            BenignProfilesPackId,
            AstaRuleLayer.Generic,
            "Benign Workload Profiles",
            "Informational profiles identifying legitimate installer, updater, browser, developer, utility, and office activity.",
            "Sandvisor.Matcher.Rules.Sandvisor.BenignProfiles.json",
            true),
        new(
            WindowsBaselinePackId,
            AstaRuleLayer.Generic,
            "Windows Behavior Baseline",
            "Persistence, service and scheduled task control, LOLBins, scripting, WMI, discovery bursts, security tampering, and DLL hijacking.",
            "Sandvisor.Matcher.Rules.Sandvisor.WindowsBaseline.json",
            true),
        new(
            ThreatBehaviorsPackId,
            AstaRuleLayer.Generic,
            "Threat Behavior Indicators",
            "Ransomware encryption and recovery tampering, credential stores, crypto-miners, lateral worm spread, C2 exfiltration, Office macros, browser abuse, and unsigned drivers.",
            "Sandvisor.Matcher.Rules.Sandvisor.ThreatBehaviors.json",
            true),
        new(
            ApiHooksPackId,
            AstaRuleLayer.ApiHook,
            "Deep User-Mode API & Hook",
            "In-process user-mode API hooks and runtime signals covering injection, anti-analysis, AMSI/ETW tampering, token abuse, named pipes, and covert network calls.",
            "Sandvisor.Matcher.Rules.Sandvisor.ApiHooks.json",
            true),
        new(
            KillChainsPackId,
            AstaRuleLayer.Specific,
            "Multi-Stage Kill Chains",
            "High-precision multi-step sequences and cross-process activity graphs linking credential theft, ransomware, injection, mining, lateral spread, and backdoor workflows.",
            "Sandvisor.Matcher.Rules.Sandvisor.KillChains.json",
            true),
        new(
            HostIntegrityPackId,
            AstaRuleLayer.Specific,
            "Host-Verified Integrity & Diff",
            "Host-authoritative WFP/VPN isolation alerts, GuestAgent tamper checks, unmapped memory PE captures, offline VHDX/registry diffs, and Authenticode anomalies.",
            "Sandvisor.Matcher.Rules.Sandvisor.HostIntegrity.json",
            true),
    ];

    private static readonly FrozenDictionary<string, string[]> s_legacyPackMap =
        new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            [CommunityPackId] = [WindowsBaselinePackId],
            [SystemPackId] = [WindowsBaselinePackId],
            [MonitoringPackId] = [ThreatBehaviorsPackId],
            [HooksPackId] = [ApiHooksPackId],
            [SpecificPackId] = [KillChainsPackId],
        }.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase);

    private static readonly Lazy<RegistryState> s_state = new(LoadAll, LazyThreadSafetyMode.ExecutionAndPublication);

    private sealed record RegistryState(
        RulePackDescriptor[] Descriptors,
        OpenRuleSet[] RuleSets,
        FrozenDictionary<string, LoadedPack> ById);

    public static IReadOnlyList<RulePackDescriptor> AllDescriptors => s_state.Value.Descriptors;

    public static IReadOnlyList<OpenRuleSet> AllRuleSets => s_state.Value.RuleSets;

    /// <summary>
    /// Maps a legacy v3 pack identifier (<c>community</c>, <c>system</c>, <c>monitoring</c>,
    /// <c>hooks</c>, <c>specific</c>) to its primary v4 pack identifier for config migration.
    /// </summary>
    public static bool TryMapLegacyPackId(string? legacyPackId, out string? mappedPackId)
    {
        if (!string.IsNullOrWhiteSpace(legacyPackId)
            && s_legacyPackMap.TryGetValue(legacyPackId.Trim(), out string[]? mapped)
            && mapped.Length > 0)
        {
            mappedPackId = mapped[0];
            return true;
        }

        mappedPackId = null;
        return false;
    }

    /// <summary>
    /// Maps a legacy v3 pack identifier to one or more v4 pack identifiers for config migration.
    /// </summary>
    public static bool TryMapLegacyPackIds(string? legacyPackId, out IReadOnlyList<string> mappedPackIds)
    {
        if (!string.IsNullOrWhiteSpace(legacyPackId)
            && s_legacyPackMap.TryGetValue(legacyPackId.Trim(), out string[]? mapped))
        {
            mappedPackIds = mapped;
            return true;
        }

        mappedPackIds = [];
        return false;
    }

    /// <summary>
    /// Returns all legacy v3 pack identifiers that map to the specified v4 built-in pack identifier.
    /// </summary>
    public static IReadOnlyList<string> GetLegacyPackIdsMappedTo(string? v2PackId)
    {
        if (string.IsNullOrWhiteSpace(v2PackId))
        {
            return [];
        }

        string trimmed = v2PackId.Trim();
        List<string>? matches = null;
        foreach (KeyValuePair<string, string[]> entry in s_legacyPackMap)
        {
            for (int i = 0; i < entry.Value.Length; i++)
            {
                if (string.Equals(entry.Value[i], trimmed, StringComparison.OrdinalIgnoreCase))
                {
                    matches ??= [];
                    matches.Add(entry.Key);
                    break;
                }
            }
        }

        return matches is null ? [] : matches;
    }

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

    /// <summary>Streams the raw embedded JSON text on demand without caching copies in RAM.</summary>
    public static string GetRawJson(string packId)
    {
        RulePackDescriptor descriptor = GetDescriptor(packId);
        Assembly assembly = typeof(BuiltInRulePackRegistry).Assembly;
        using Stream stream = assembly.GetManifestResourceStream(descriptor.ResourceName)
            ?? throw new InvalidDataException($"Missing embedded rule pack resource '{descriptor.ResourceName}'.");
        using var reader = new StreamReader(stream, Encoding.UTF8, detectEncodingFromByteOrderMarks: true);
        return reader.ReadToEnd();
    }

    /// <summary>Streams the raw embedded UTF-8 bytes on demand without caching copies in RAM.</summary>
    public static ReadOnlyMemory<byte> GetRawUtf8(string packId)
    {
        RulePackDescriptor descriptor = GetDescriptor(packId);
        Assembly assembly = typeof(BuiltInRulePackRegistry).Assembly;
        using Stream stream = assembly.GetManifestResourceStream(descriptor.ResourceName)
            ?? throw new InvalidDataException($"Missing embedded rule pack resource '{descriptor.ResourceName}'.");
        if (stream.Length is <= 0 or > OpenRuleSet.MaxBytes)
        {
            throw new InvalidDataException($"Embedded rule pack '{descriptor.ResourceName}' has invalid size {stream.Length}.");
        }

        byte[] rawBytes = new byte[stream.Length];
        stream.ReadExactly(rawBytes);
        return rawBytes;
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

            OpenRuleSet ruleSet = OpenRuleSet.ParseBuiltInEmbedded(rawBytes, spec.Layer, spec.PackId);
            var descriptor = new RulePackDescriptor(
                spec.PackId,
                spec.Layer,
                ruleSet.PackName ?? spec.Name,
                spec.ResourceName,
                ruleSet.Sha256,
                ruleSet.Count,
                ruleSet.TotalCount,
                ruleSet.EnabledGraphCount,
                IsBuiltIn: true,
                spec.DefaultEnabled,
                ruleSet.PackDescription ?? spec.Description);

            descriptors[i] = descriptor;
            ruleSets[i] = ruleSet;
            map.Add(spec.PackId, new LoadedPack(descriptor, ruleSet));
        }

        OpenRuleSet.ValidateSelection(ruleSets);
        return new RegistryState(descriptors, ruleSets, map.ToFrozenDictionary(StringComparer.OrdinalIgnoreCase));
    }
}
