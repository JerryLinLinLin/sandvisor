using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Sandvisor.Service.Orchestration;

/// <summary>Sandbox-wide differences. These counts cannot establish product identity, intent, or approval.</summary>
internal sealed record InstallerObservations(int AddedUninstallKeys, int ChangedBrowserPolicyValues)
{
    internal string Describe() => string.Create(CultureInfo.InvariantCulture,
        $"disk_sample new_uninstall_keys={AddedUninstallKeys} changed_browser_policy_values={ChangedBrowserPolicyValues} actor=unknown product_relation=unknown effective_settings=unknown consent=unknown\n");
}

internal sealed partial class OfflineRegistryHiveDiffer
{
    // Deliberately separate from persistence watches, their traversal limits and their raw diff feed.
    // A missing root or a corrupt, oversized or ambiguous sample cannot establish an addition.
    internal sealed class InstallerSnapshot
    {
        internal const int MaxKeysPerRoot = 512;
        private readonly Dictionary<string, HashSet<string>> _registrations = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, string> _policies = new(StringComparer.OrdinalIgnoreCase);

        internal void RecordRegistrations(string scope, IReadOnlyList<(string Name, uint NkOffset)> keys)
        {
            if (keys.Count is 0 or > MaxKeysPerRoot)
            {
                return;
            }

            var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach ((string name, _) in keys)
            {
                if (string.IsNullOrWhiteSpace(name) || name.Contains('\\') || name.Contains('\0') || !names.Add(name))
                {
                    return;
                }
            }

            _registrations[scope] = names;
        }

        internal void RecordPolicies(string scope, IReadOnlyList<(string Name, string Preview)> entries)
        {
            var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            foreach ((string name, string preview) in entries)
            {
                if (!s_browserPolicyNames.Contains(name))
                {
                    continue;
                }

                if (string.IsNullOrWhiteSpace(preview) || preview.Length >= MaxValueDataDisplayChars
                    || !values.TryAdd(name, Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(preview)))))
                {
                    return;
                }
            }

            foreach ((string name, string digest) in values)
            {
                _policies[scope + "\\" + name] = digest;
            }
        }

        internal InstallerObservations? Compare(InstallerSnapshot? baseline)
        {
            if (baseline is null)
            {
                return null;
            }

            int added = 0;
            foreach ((string scope, HashSet<string> names) in _registrations)
            {
                if (baseline._registrations.TryGetValue(scope, out var before))
                {
                    added += names.Count(name => !before.Contains(name));
                }
            }

            int changed = _policies.Count(pair => baseline._policies.TryGetValue(pair.Key, out string? prior)
                && prior != pair.Value);
            return added == 0 && changed == 0 ? null : new InstallerObservations(added, changed);
        }
    }

    private static readonly HashSet<string> s_browserPolicyNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "HomepageLocation", "HomepageIsNewTabPage", "DefaultSearchProviderEnabled", "DefaultSearchProviderSearchURL",
    };

    private static readonly string[] s_browserRoots = [@"Policies\Microsoft\Edge", @"Policies\Google\Chrome"];
    private static readonly string[] s_registrationRoots =
    [
        @"Microsoft\Windows\CurrentVersion\Uninstall",
        @"WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    ];

    private static void CollectInstallerSample(
        RegfHiveReader parser, uint root, string logicalRoot, InstallerSnapshot sample, CancellationToken cancellationToken)
    {
        string prefix = logicalRoot.StartsWith(@"HKU\", StringComparison.OrdinalIgnoreCase) ? @"Software\" : "";
        foreach (string key in s_browserRoots)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (parser.TryResolveSubkeyPath(root, prefix + key, out uint node)
                && parser.SampleSize(node, values: true) is > 0 and int count)
            {
                var entries = parser.EnumerateValues(node);
                if (entries.Count == count)
                {
                    sample.RecordPolicies(logicalRoot + "\\" + key, entries);
                }
            }
        }

        foreach (string key in s_registrationRoots)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (parser.TryResolveSubkeyPath(root, prefix + key, out uint node)
                && parser.SampleSize(node, values: false) is > 0 and int count)
            {
                var entries = parser.EnumerateSubkeys(node);
                if (entries.Count == count)
                {
                    sample.RecordRegistrations(logicalRoot + "\\" + key, entries);
                }
            }
        }
    }
}
