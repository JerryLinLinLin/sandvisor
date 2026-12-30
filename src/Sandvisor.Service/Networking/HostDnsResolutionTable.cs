using System.Diagnostics;
using System.Diagnostics.CodeAnalysis;
using System.Net;

namespace Sandvisor.Service.Networking;

/// <summary>
/// Bounded, thread-safe reverse IP-to-domain resolution table populated from host-observed
/// VPN DNS responses (UDP/53 and TCP/53) so subsequent raw-IP TCP/UDP connections inherit
/// authoritative domain attribution without allocating unbounded memory.
/// </summary>
internal sealed class HostDnsResolutionTable
{
    private readonly record struct DomainObservation(string Domain, long RecordedAtTimestamp);

    private sealed class IpResolutionEntry
    {
        public IpResolutionEntry(LinkedListNode<IPAddress> lruNode, long updatedAtTimestamp)
        {
            LruNode = lruNode;
            LastUpdatedTimestamp = updatedAtTimestamp;
        }

        public LinkedListNode<IPAddress> LruNode { get; }

        public List<DomainObservation> Domains { get; } = [];

        public long LastUpdatedTimestamp { get; set; }
    }

    internal const int DefaultMaxEntries = 2048;
    internal const int MaxDomainsPerIp = 8;
    internal static readonly TimeSpan DefaultTtl = TimeSpan.FromMinutes(5);

    private readonly Lock _sync = new();
    private readonly int _maxEntries;
    private readonly TimeSpan _ttl;
    private readonly Func<long> _timestampProvider;
    private readonly Dictionary<IPAddress, IpResolutionEntry> _entries = [];
    private readonly LinkedList<IPAddress> _lru = new();

    public HostDnsResolutionTable(
        int maxEntries = DefaultMaxEntries,
        TimeSpan? ttl = null,
        Func<long>? timestampProvider = null)
    {
        if (maxEntries <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxEntries), "Maximum entries must be positive.");
        }

        TimeSpan effectiveTtl = ttl ?? DefaultTtl;
        if (effectiveTtl <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(ttl), "TTL must be positive.");
        }

        _maxEntries = maxEntries;
        _ttl = effectiveTtl;
        _timestampProvider = timestampProvider ?? Stopwatch.GetTimestamp;
    }

    public int Count
    {
        get
        {
            lock (_sync)
            {
                return _entries.Count;
            }
        }
    }

    public void Record(IPAddress ipAddress, string? domainName)
    {
        ArgumentNullException.ThrowIfNull(ipAddress);

        string? normalizedDomain = NormalizeDomainName(domainName);
        if (normalizedDomain is null)
        {
            return;
        }

        IPAddress normalizedIp = NormalizeIpAddress(ipAddress);
        long now = _timestampProvider();

        lock (_sync)
        {
            if (_entries.TryGetValue(normalizedIp, out IpResolutionEntry? existing))
            {
                PruneExpiredDomainsLocked(existing.Domains, now);
                for (int i = existing.Domains.Count - 1; i >= 0; i--)
                {
                    if (string.Equals(existing.Domains[i].Domain, normalizedDomain, StringComparison.OrdinalIgnoreCase))
                    {
                        existing.Domains.RemoveAt(i);
                    }
                }

                existing.Domains.Insert(0, new DomainObservation(normalizedDomain, now));
                while (existing.Domains.Count > MaxDomainsPerIp)
                {
                    existing.Domains.RemoveAt(existing.Domains.Count - 1);
                }

                existing.LastUpdatedTimestamp = now;
                if (!ReferenceEquals(_lru.First, existing.LruNode))
                {
                    _lru.Remove(existing.LruNode);
                    _lru.AddFirst(existing.LruNode);
                }

                return;
            }

            if (_entries.Count >= _maxEntries)
            {
                EvictExpiredAndOverflowLocked(now);
            }

            LinkedListNode<IPAddress> node = _lru.AddFirst(normalizedIp);
            var created = new IpResolutionEntry(node, now);
            created.Domains.Add(new DomainObservation(normalizedDomain, now));
            _entries[normalizedIp] = created;
        }
    }

    public bool TryGetLatestDomain(IPAddress ipAddress, [NotNullWhen(true)] out string? domainName)
    {
        ArgumentNullException.ThrowIfNull(ipAddress);

        IPAddress normalizedIp = NormalizeIpAddress(ipAddress);
        long now = _timestampProvider();

        lock (_sync)
        {
            if (!_entries.TryGetValue(normalizedIp, out IpResolutionEntry? entry))
            {
                domainName = null;
                return false;
            }

            PruneExpiredDomainsLocked(entry.Domains, now);
            if (entry.Domains.Count == 0)
            {
                _entries.Remove(normalizedIp);
                _lru.Remove(entry.LruNode);
                domainName = null;
                return false;
            }

            domainName = entry.Domains[0].Domain;
            return true;
        }
    }

    public IReadOnlyList<string> GetDomains(IPAddress ipAddress)
    {
        ArgumentNullException.ThrowIfNull(ipAddress);

        IPAddress normalizedIp = NormalizeIpAddress(ipAddress);
        long now = _timestampProvider();

        lock (_sync)
        {
            if (!_entries.TryGetValue(normalizedIp, out IpResolutionEntry? entry))
            {
                return [];
            }

            PruneExpiredDomainsLocked(entry.Domains, now);
            if (entry.Domains.Count == 0)
            {
                _entries.Remove(normalizedIp);
                _lru.Remove(entry.LruNode);
                return [];
            }

            var result = new string[entry.Domains.Count];
            for (int i = 0; i < entry.Domains.Count; i++)
            {
                result[i] = entry.Domains[i].Domain;
            }

            return result;
        }
    }

    public void Clear()
    {
        lock (_sync)
        {
            _entries.Clear();
            _lru.Clear();
        }
    }

    private void PruneExpiredDomainsLocked(List<DomainObservation> domains, long now)
    {
        for (int i = domains.Count - 1; i >= 0; i--)
        {
            if (Stopwatch.GetElapsedTime(domains[i].RecordedAtTimestamp, now) > _ttl)
            {
                domains.RemoveAt(i);
            }
        }
    }

    private void EvictExpiredAndOverflowLocked(long now)
    {
        // Sweep expired entries from the oldest (tail) end first so active mappings stay warm.
        LinkedListNode<IPAddress>? node = _lru.Last;
        while (node is not null)
        {
            LinkedListNode<IPAddress>? previous = node.Previous;
            if (_entries.TryGetValue(node.Value, out IpResolutionEntry? entry))
            {
                if (Stopwatch.GetElapsedTime(entry.LastUpdatedTimestamp, now) > _ttl)
                {
                    _entries.Remove(node.Value);
                    _lru.Remove(node);
                }
                else
                {
                    // LRU is ordered by LastUpdatedTimestamp descending; once a non-expired
                    // tail entry is reached, all newer entries ahead of it are also non-expired.
                    break;
                }
            }
            else
            {
                _lru.Remove(node);
            }

            node = previous;
        }

        while (_entries.Count >= _maxEntries && _lru.Last is LinkedListNode<IPAddress> oldest)
        {
            _entries.Remove(oldest.Value);
            _lru.RemoveLast();
        }
    }

    private static IPAddress NormalizeIpAddress(IPAddress ipAddress) =>
        ipAddress.IsIPv4MappedToIPv6 ? ipAddress.MapToIPv4() : ipAddress;

    private static string? NormalizeDomainName(string? domainName)
    {
        if (string.IsNullOrWhiteSpace(domainName))
        {
            return null;
        }

        string normalized = domainName.Trim().TrimEnd('.');
        if (normalized.Length == 0 || normalized.Length > 253)
        {
            return null;
        }

        if (IPAddress.TryParse(normalized, out _))
        {
            return null;
        }

        return normalized.ToLowerInvariant();
    }
}
