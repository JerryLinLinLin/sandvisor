using System.Diagnostics;

namespace Sandvisor.Service.Detection;

/// <summary>
/// Process-wide admission for remote decisions across sandboxes and boots. Each lease covers
/// one running operation with one behavior call and at most one sequential metadata call.
/// We budget call attempts at the maximum prompt size, independent of provider prices.
/// </summary>
internal sealed partial class DecisionAdmission
{
    private readonly record struct Limits(
        int OwnerConcurrency, int GlobalConcurrency, int OwnerCallsPerMinute, int GlobalCallsPerMinute);

    internal sealed class Lease(DecisionAdmission admission, string ownerSid, int calls, bool isFinal) : IDisposable
    {
        internal string OwnerSid { get; } = ownerSid;
        internal string OwnerKey { get; init; } = FingerprintOwner(ownerSid);
        internal int Calls { get; } = calls;
        internal bool IsFinal { get; } = isFinal;
        internal long? CompletedAt { get; private set; }

        /// <summary>Release concurrency and keep the full charge, including failed or timed-out attempts.</summary>
        public void Dispose() => Complete(refund: false);

        /// <summary>Use only when the caller can guarantee no provider request was dispatched.</summary>
        internal void CancelBeforeDispatch() => Complete(refund: true);

        internal static Lease Recover(DecisionAdmission admission, AdmissionCharge charge, long now) =>
            new(admission, "", charge.Calls, charge.Final) { OwnerKey = charge.Owner, CompletedAt = now };

        private void Complete(bool refund)
        {
            lock (admission._gate)
            {
                if (CompletedAt.HasValue)
                {
                    return;
                }

                CompletedAt = admission.ReadTimestamp();
                if (refund)
                {
                    admission._charges.Remove(this);
                    // The previous disk image remains conservative on failure.
                    admission.TrySaveCharges();
                }
            }
        }
    }

    private const int MaxOwnerSidLength = 256;
    private static readonly long s_windowTicks = 60 * Stopwatch.Frequency;
    private static readonly Limits s_live = new(OwnerConcurrency: 2, GlobalConcurrency: 8,
        OwnerCallsPerMinute: 24, GlobalCallsPerMinute: 96);
    private static readonly Limits s_final = new(OwnerConcurrency: 1, GlobalConcurrency: 2,
        OwnerCallsPerMinute: 4, GlobalCallsPerMinute: 16);

    private readonly Lock _gate = new();
    private readonly Func<long> _timestampProvider;
    private readonly List<Lease> _charges = [];
    private long _lastTimestamp;

    internal DecisionAdmission(Func<long>? timestampProvider = null, string? dataRoot = null)
    {
        _timestampProvider = timestampProvider ?? Stopwatch.GetTimestamp;
        if (dataRoot is not null)
        {
            _chargeFile = Path.Combine(Path.GetFullPath(dataRoot), "decision-attempts-v1.json");
        }
    }

    internal static DecisionAdmission Shared { get; } = new();

    internal Lease? TryReserve(string? ownerSid, int calls, bool isFinal)
    {
        if (ownerSid is null || ownerSid.Length > MaxOwnerSidLength || string.IsNullOrWhiteSpace(ownerSid)
            || calls is < 1 or > 2 || (isFinal && calls != 1))
        {
            return null;
        }

        ownerSid = ownerSid.Trim();
        string ownerKey = FingerprintOwner(ownerSid);
        Limits limits = isFinal ? s_final : s_live;
        lock (_gate)
        {
            long now = ReadTimestamp();
            if (!RecoverCharges(now))
            {
                return null;
            }

            int globalRunning = 0;
            int ownerRunning = 0;
            int globalCalls = calls;
            int ownerCalls = calls;

            // Each entry costs at least one call, so even with arbitrary owner churn this list
            // holds at most the sum of the two global call limits. Denied owners take no space.
            for (int i = _charges.Count - 1; i >= 0; i--)
            {
                Lease charge = _charges[i];
                // Start expiry at completion. Delayed dispatch and long provider timeouts must
                // never age out a reservation while it can still issue a request.
                if (charge.CompletedAt is long completed && now - completed >= s_windowTicks)
                {
                    _charges.RemoveAt(i);
                    continue;
                }

                if (charge.IsFinal != isFinal)
                {
                    continue;
                }

                int running = charge.CompletedAt.HasValue ? 0 : 1;
                globalRunning += running;
                globalCalls += charge.Calls;
                if (string.Equals(charge.OwnerKey, ownerKey, StringComparison.Ordinal))
                {
                    ownerRunning += running;
                    ownerCalls += charge.Calls;
                }
            }

            if (globalRunning >= limits.GlobalConcurrency || ownerRunning >= limits.OwnerConcurrency
                || globalCalls > limits.GlobalCallsPerMinute || ownerCalls > limits.OwnerCallsPerMinute)
            {
                return null;
            }

            var lease = new Lease(this, ownerSid, calls, isFinal);
            _charges.Add(lease);
            if (!TrySaveCharges())
            {
                _charges.RemoveAt(_charges.Count - 1);
                return null;
            }

            return lease;
        }
    }

    // Called under _gate. Injected timestamps use Stopwatch ticks.
    private long ReadTimestamp() => _lastTimestamp = Math.Max(_lastTimestamp, _timestampProvider());
}
