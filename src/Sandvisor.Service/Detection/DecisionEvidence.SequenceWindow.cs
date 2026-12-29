using Sandvisor.Core.Detection;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    // Remember positive sequence IDs within a bounded range, independently of
    // arrival order. A late, previously unseen observation still contributes.
    // Block labels prevent a gap from aliasing one turn of the ring with another.
    private sealed class SequenceWindow
    {
        private const int Blocks = 1024;
        private const int SavedBlocks = 16;
        private long _unavailableBefore;
        private readonly (long Block, ulong Bits)[] _seen = new (long, ulong)[Blocks];

        public long Highest { get; private set; }

        public bool HasSeen(long sequence)
        {
            if (sequence <= 0 || sequence > Highest)
            {
                return false;
            }

            long block = sequence / 64;
            (long label, ulong bits) = _seen[block % Blocks];
            return block == label && (bits & (1UL << (int)(sequence % 64))) != 0;
        }

        public bool TryAdd(long sequence, out bool evicted)
        {
            evicted = false;
            if (sequence <= 0)
            {
                return true;
            }

            if (sequence < _unavailableBefore)
            {
                evicted = true;
                return false;
            }

            Highest = Math.Max(Highest, sequence);
            long block = sequence / 64;
            ref (long Block, ulong Bits) entry = ref _seen[block % Blocks];
            // Never mark a bit in a newer block on behalf of an old sequence.
            // We cannot distinguish a retransmission from a first delivery here.
            if (entry.Block > block)
            {
                evicted = true;
                return false;
            }

            if (entry.Block < block)
            {
                entry = (block, 0);
            }

            ulong mask = 1UL << (int)(sequence % 64);
            bool added = (entry.Bits & mask) == 0;
            entry.Bits |= mask;
            return added;
        }

        public SequenceCheckpoint Capture()
        {
            long last = Highest / 64;
            ulong[] bits = new ulong[Math.Min(SavedBlocks, last + 1)];
            for (int i = 0; i < bits.Length; i++)
            {
                (long block, ulong mask) = _seen[(last - i) % Blocks];
                bits[i] = block == last - i ? mask : 0;
            }

            return new(Highest, bits);
        }

        public static bool Valid(SequenceCheckpoint? saved) =>
            saved is { Highest: >= 0, Blocks: not null }
            && saved.Blocks.Count == Math.Min(SavedBlocks, saved.Highest / 64 + 1);

        public void Restore(SequenceCheckpoint saved)
        {
            Clear();
            Highest = saved.Highest;
            long last = Highest / 64;
            for (int i = 0; i < saved.Blocks.Count; i++)
            {
                _seen[(last - i) % Blocks] = (last - i, saved.Blocks[i]);
            }

            // Older pages are ambiguous, so flag a gap if one actually arrives.
            _unavailableBefore = (last - saved.Blocks.Count + 1) * 64;
        }

        public void Clear()
        {
            Highest = 0;
            _unavailableBefore = 0;
            Array.Clear(_seen);
        }
    }
}
