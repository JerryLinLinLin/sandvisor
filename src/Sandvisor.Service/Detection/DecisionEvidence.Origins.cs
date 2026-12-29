using System.Globalization;
using System.Text;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    // A create or earlier read describes a path's observed history only. It cannot
    // establish file identity, unchanged bytes or the process responsible for a write.
    private sealed class OriginHistory
    {
        private readonly record struct Entry(Guid Path, string Origin);

        private readonly Dictionary<Guid, LinkedListNode<Entry>> _paths = [];
        private readonly LinkedList<Entry> _recent = new();

        public long Evictions { get; set; }

        public string Lookup(Guid path)
        {
            if (!_paths.TryGetValue(path, out LinkedListNode<Entry>? node))
            {
                return "unknown";
            }

            Refresh(node);
            return node.Value.Origin;
        }

        public void Remember(Guid path, string origin)
        {
            if (path == Guid.Empty)
            {
                return;
            }

            if (origin == "unknown")
            {
                // An unobserved source can replace a previously known rename destination.
                Remove(path);
                return;
            }

            var entry = new Entry(path, origin);
            if (_paths.TryGetValue(path, out LinkedListNode<Entry>? node))
            {
                node.Value = entry;
                Refresh(node);
                return;
            }

            if (_recent.Count == MaxPaths)
            {
                // Reuse the oldest node during long bursts of installer activity.
                node = _recent.First!;
                _paths.Remove(node.Value.Path);
                node.Value = entry;
                Refresh(node);
                Evictions++;
            }
            else
            {
                node = _recent.AddLast(entry);
            }

            _paths.Add(path, node);
        }

        public void Remove(Guid path)
        {
            if (_paths.Remove(path, out LinkedListNode<Entry>? node))
            {
                _recent.Remove(node);
            }
        }

        public void Clear()
        {
            _paths.Clear();
            _recent.Clear();
        }

        // Gaps invalidate all associations, but prior capacity evictions still
        // qualify the cumulative change totals. No guest event was dropped here.
        public void AppendCoverage(StringBuilder output)
        {
            if (Evictions > 0)
            {
                output.Append(CultureInfo.InvariantCulture, $"path_origin_evictions={Evictions}\n");
            }
        }

        private void Refresh(LinkedListNode<Entry> node)
        {
            if (node != _recent.Last)
            {
                _recent.Remove(node);
                _recent.AddLast(node);
            }
        }
    }
}
