using System.Buffers;
using System.Text;

namespace Sandvisor.Core.StaticAnalysis;

/// <summary>
/// Byte encoding modes supported when registering ASCII string literals into
/// <see cref="ByteAhoCorasickMatcher"/>.
/// </summary>
[Flags]
public enum BytePatternEncoding : byte
{
    Ascii = 1 << 0,
    Utf16Le = 1 << 1,
    Both = Ascii | Utf16Le,
}

/// <summary>
/// Zero-allocation byte-level Aho-Corasick DFA matcher over <see cref="ReadOnlySpan{T}"/>.
/// <para>
/// Compresses the active byte alphabet into equivalence classes and optionally bakes ASCII
/// case folding directly into the 256-byte symbol table so both ASCII and UTF-16LE literals
/// are matched in a single linear pass with zero string decoding and zero heap allocations.
/// </para>
/// </summary>
public sealed class ByteAhoCorasickMatcher
{
    private readonly ushort[] _byteToSymbol;
    private readonly int[] _transitions;
    private readonly int[] _stateOutputHead;
    private readonly int[] _outputRuleIds;
    private readonly int[] _outputNext;
    private readonly int _stride;

    private ByteAhoCorasickMatcher(
        ushort[] byteToSymbol,
        int[] transitions,
        int[] stateOutputHead,
        int[] outputRuleIds,
        int[] outputNext,
        int stride,
        int maxRuleId,
        bool ignoreAsciiCase)
    {
        _byteToSymbol = byteToSymbol;
        _transitions = transitions;
        _stateOutputHead = stateOutputHead;
        _outputRuleIds = outputRuleIds;
        _outputNext = outputNext;
        _stride = stride;
        MaxRuleId = maxRuleId;
        IgnoreAsciiCase = ignoreAsciiCase;
    }

    public int MaxRuleId { get; }

    public bool IgnoreAsciiCase { get; }

    public int StateCount => _stateOutputHead.Length;

    public int RequiredBitsetWords => MaxRuleId < 0 ? 0 : (MaxRuleId >> 6) + 1;

    /// <summary>
    /// Scans <paramref name="data"/> from the root state in a single allocation-free pass,
    /// setting matched rule bits in <paramref name="matchedRuleBits"/>.
    /// </summary>
    public bool Scan(ReadOnlySpan<byte> data, Span<ulong> matchedRuleBits)
    {
        if (data.IsEmpty || _stride == 0 || matchedRuleBits.IsEmpty)
        {
            return false;
        }

        _ = ScanChunk(data, 0, matchedRuleBits, out bool anyMatched);
        return anyMatched;
    }

    /// <summary>
    /// Scans a streaming chunk starting from <paramref name="currentState"/> and returns the
    /// next automaton state so cross-chunk boundary matches are preserved seamlessly.
    /// </summary>
    public int ScanChunk(
        ReadOnlySpan<byte> data,
        int currentState,
        Span<ulong> matchedRuleBits,
        out bool anyMatched)
    {
        anyMatched = false;
        if (data.IsEmpty || _stride == 0)
        {
            return currentState;
        }

        ushort[] byteToSymbol = _byteToSymbol;
        int[] transitions = _transitions;
        int[] outputHead = _stateOutputHead;
        int[] outputRuleIds = _outputRuleIds;
        int[] outputNext = _outputNext;
        int stride = _stride;
        int state = (uint)currentState < (uint)outputHead.Length ? currentState : 0;

        for (int i = 0; i < data.Length; i++)
        {
            int symbol = byteToSymbol[data[i]];
            if (symbol == 0)
            {
                state = 0;
                continue;
            }

            state = transitions[(state * stride) + (symbol - 1)];
            int outIndex = outputHead[state];
            if (outIndex < 0)
            {
                continue;
            }

            anyMatched = true;
            while (outIndex >= 0)
            {
                int ruleId = outputRuleIds[outIndex];
                int wordIndex = ruleId >> 6;
                if ((uint)wordIndex < (uint)matchedRuleBits.Length)
                {
                    matchedRuleBits[wordIndex] |= 1ul << (ruleId & 63);
                }

                outIndex = outputNext[outIndex];
            }
        }

        return state;
    }

    public static bool IsRuleMatched(ReadOnlySpan<ulong> matchedRuleBits, int ruleId)
    {
        if (ruleId < 0)
        {
            return false;
        }

        int wordIndex = ruleId >> 6;
        return (uint)wordIndex < (uint)matchedRuleBits.Length
            && (matchedRuleBits[wordIndex] & (1ul << (ruleId & 63))) != 0;
    }

    public static void SetRuleMatched(Span<ulong> matchedRuleBits, int ruleId)
    {
        if (ruleId < 0)
        {
            return;
        }

        int wordIndex = ruleId >> 6;
        if ((uint)wordIndex < (uint)matchedRuleBits.Length)
        {
            matchedRuleBits[wordIndex] |= 1ul << (ruleId & 63);
        }
    }

    public static Builder CreateBuilder(bool ignoreAsciiCase = true) => new(ignoreAsciiCase);

    /// <summary>
    /// Mutable builder that compiles ASCII, UTF-16LE, or raw byte patterns into an immutable
    /// alphabet-compressed Aho-Corasick DFA.
    /// </summary>
    public sealed class Builder
    {
        private readonly bool _ignoreAsciiCase;
        private readonly List<(byte[] Pattern, int RuleId)> _patterns = [];
        private int _maxRuleId = -1;

        public Builder(bool ignoreAsciiCase = true)
        {
            _ignoreAsciiCase = ignoreAsciiCase;
        }

        public Builder AddPattern(
            string pattern,
            int ruleId,
            BytePatternEncoding encoding = BytePatternEncoding.Both)
        {
            ArgumentNullException.ThrowIfNull(pattern);
            ArgumentOutOfRangeException.ThrowIfNegative(ruleId);

            if (pattern.Length == 0 || encoding == 0)
            {
                return this;
            }

            if ((encoding & BytePatternEncoding.Ascii) != 0)
            {
                byte[] utf8 = Encoding.UTF8.GetBytes(pattern);
                AddNormalizedBytes(utf8, ruleId);
            }

            if ((encoding & BytePatternEncoding.Utf16Le) != 0)
            {
                byte[] utf16 = Encoding.Unicode.GetBytes(pattern);
                AddNormalizedBytes(utf16, ruleId);
            }

            return this;
        }

        public Builder AddRawBytes(ReadOnlySpan<byte> pattern, int ruleId)
        {
            ArgumentOutOfRangeException.ThrowIfNegative(ruleId);
            if (pattern.IsEmpty)
            {
                return this;
            }

            byte[] copy = pattern.ToArray();
            AddNormalizedBytes(copy, ruleId);
            return this;
        }

        public ByteAhoCorasickMatcher Build()
        {
            ushort[] byteToSymbol = new ushort[256];
            if (_patterns.Count == 0)
            {
                return new ByteAhoCorasickMatcher(
                    byteToSymbol,
                    [],
                    [-1],
                    [],
                    [],
                    stride: 0,
                    maxRuleId: -1,
                    _ignoreAsciiCase);
            }

            // Step 1: Compress active pattern bytes into dense 1-based equivalence classes (1..256).
            int nextSymbol = 1;
            for (int p = 0; p < _patterns.Count; p++)
            {
                byte[] bytes = _patterns[p].Pattern;
                for (int i = 0; i < bytes.Length; i++)
                {
                    byte folded = FoldByte(bytes[i], _ignoreAsciiCase);
                    if (byteToSymbol[folded] == 0)
                    {
                        byteToSymbol[folded] = (ushort)nextSymbol++;
                    }
                }
            }

            if (_ignoreAsciiCase)
            {
                for (int upper = 'A'; upper <= 'Z'; upper++)
                {
                    byteToSymbol[upper] = byteToSymbol[upper | 0x20];
                }
            }

            int stride = nextSymbol - 1;

            // Step 2: Build trie using flat transition storage.
            int initialStateCapacity = Math.Max(64, _patterns.Count * 8);
            int[] transitions = new int[initialStateCapacity * stride];
            Array.Fill(transitions, -1);
            var outputHead = new List<int>(initialStateCapacity) { -1 };
            var outputRuleIds = new List<int>(_patterns.Count);
            var outputNext = new List<int>(_patterns.Count);
            int stateCount = 1;

            for (int p = 0; p < _patterns.Count; p++)
            {
                (byte[] pattern, int ruleId) = _patterns[p];
                int state = 0;
                for (int i = 0; i < pattern.Length; i++)
                {
                    int symbolIndex = byteToSymbol[pattern[i]] - 1;
                    int cell = (state * stride) + symbolIndex;
                    int next = transitions[cell];
                    if (next < 0)
                    {
                        next = stateCount++;
                        if (stateCount > transitions.Length / stride)
                        {
                            int newCapacityStates = Math.Max(stateCount, (transitions.Length / stride) * 2);
                            int oldLength = transitions.Length;
                            Array.Resize(ref transitions, newCapacityStates * stride);
                            Array.Fill(transitions, -1, oldLength, transitions.Length - oldLength);
                        }

                        transitions[cell] = next;
                        outputHead.Add(-1);
                    }

                    state = next;
                }

                // Avoid duplicate rule IDs on the exact same terminal state.
                bool exists = false;
                for (int existing = outputHead[state]; existing >= 0; existing = outputNext[existing])
                {
                    if (outputRuleIds[existing] == ruleId)
                    {
                        exists = true;
                        break;
                    }
                }

                if (!exists)
                {
                    int outIdx = outputRuleIds.Count;
                    outputRuleIds.Add(ruleId);
                    outputNext.Add(outputHead[state]);
                    outputHead[state] = outIdx;
                }
            }

            if (transitions.Length != stateCount * stride)
            {
                Array.Resize(ref transitions, stateCount * stride);
            }

            // Step 3: BFS failure links, full DFA completion, and persistent suffix-output chaining.
            int[] fail = ArrayPool<int>.Shared.Rent(stateCount);
            int[] queue = ArrayPool<int>.Shared.Rent(stateCount);
            try
            {
                int qHead = 0;
                int qTail = 0;
                fail[0] = 0;

                for (int sym = 0; sym < stride; sym++)
                {
                    int child = transitions[sym];
                    if (child >= 0)
                    {
                        fail[child] = 0;
                        queue[qTail++] = child;
                    }
                    else
                    {
                        transitions[sym] = 0;
                    }
                }

                while (qHead < qTail)
                {
                    int current = queue[qHead++];
                    int failState = fail[current];

                    // Chain current state's own output list tail onto failState's already-finalized outputs.
                    int failOutput = outputHead[failState];
                    if (failOutput >= 0)
                    {
                        int ownHead = outputHead[current];
                        if (ownHead < 0)
                        {
                            outputHead[current] = failOutput;
                        }
                        else
                        {
                            int tail = ownHead;
                            while (outputNext[tail] >= 0)
                            {
                                tail = outputNext[tail];
                            }

                            outputNext[tail] = failOutput;
                        }
                    }

                    int currentRow = current * stride;
                    int failRow = failState * stride;
                    for (int sym = 0; sym < stride; sym++)
                    {
                        int next = transitions[currentRow + sym];
                        if (next >= 0)
                        {
                            fail[next] = transitions[failRow + sym];
                            queue[qTail++] = next;
                        }
                        else
                        {
                            transitions[currentRow + sym] = transitions[failRow + sym];
                        }
                    }
                }
            }
            finally
            {
                ArrayPool<int>.Shared.Return(fail);
                ArrayPool<int>.Shared.Return(queue);
            }

            return new ByteAhoCorasickMatcher(
                byteToSymbol,
                transitions,
                outputHead.ToArray(),
                outputRuleIds.ToArray(),
                outputNext.ToArray(),
                stride,
                _maxRuleId,
                _ignoreAsciiCase);
        }

        private void AddNormalizedBytes(byte[] bytes, int ruleId)
        {
            if (_ignoreAsciiCase)
            {
                for (int i = 0; i < bytes.Length; i++)
                {
                    bytes[i] = FoldByte(bytes[i], ignoreAsciiCase: true);
                }
            }

            _patterns.Add((bytes, ruleId));
            if (ruleId > _maxRuleId)
            {
                _maxRuleId = ruleId;
            }
        }

        private static byte FoldByte(byte value, bool ignoreAsciiCase) =>
            ignoreAsciiCase && value is >= (byte)'A' and <= (byte)'Z'
                ? (byte)(value | 0x20)
                : value;
    }
}
