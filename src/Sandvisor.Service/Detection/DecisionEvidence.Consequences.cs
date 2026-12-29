using System.Globalization;
using System.Text;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    private readonly record struct ReadSample(DateTimeOffset At, string PathClass);

    private readonly record struct SendExample(
        int Actor, ReadSample Read, DateTimeOffset Unprotect, DateTimeOffset Send, string Scope);

    // Pin both paths at unprotect time. Later reads cannot explain an earlier
    // unprotect, and the older of the two reads may expire before a send.
    private sealed class ReadWindow
    {
        public ReadSample? Store { get; set; }
        public ReadSample? General { get; set; }
        public ReadSample? StoreBeforeUnprotect { get; set; }
        public ReadSample? GeneralBeforeUnprotect { get; set; }
        public DateTimeOffset Unprotect { get; set; }
        public DateTimeOffset Last { get; set; }
    }

    private const long MaxReadToSendTicks = 5 * TimeSpan.TicksPerSecond;
    private const string LoginStore = "browser-login-store";

    // Keys come only from the bounded process index. Retain no paths, addresses,
    // argument text, network payloads or actor associations across a restore.
    private readonly Dictionary<int, ReadWindow> _readWindows = [];
    private readonly HashSet<(bool Store, int Scope)> _observedReadScopes = [];
    private SendExample? _storeExample;
    private SendExample? _generalExample;
    private SendExample? _pageStore;
    private SendExample? _pageGeneral;
    private bool _historicalStoreOrder;
    private bool _historicalGeneralOrder;
    private bool _timingConflict;
    private bool _trackConsequences;
    private bool _observedSend;

    private bool HasStoreOrder => _historicalStoreOrder || _storeExample is not null;
    private bool HasGeneralOrder => _historicalGeneralOrder || _generalExample is not null;

    private void ResetConsequences()
    {
        _readWindows.Clear();
        _observedReadScopes.Clear();
        _pageStore = null;
        _pageGeneral = null;
        _storeExample = null;
        _generalExample = null;
        _historicalStoreOrder = false;
        _historicalGeneralOrder = false;
        _timingConflict = false;
        _trackConsequences = false;
        _observedSend = false;
    }

    private void PrepareConsequences(bool ordered, GuestTelemetryBatch batch, long previousGuestSequence)
    {
        // Pagination can deliver a late row from a different stream. Only
        // extend a window when every stream advances past the prior page.
        long floor = Math.Max(Math.Max(_fileSequences.Highest, _apiSequences.Highest),
            Math.Max(_networkSequences.Highest, _registrySequences.Highest));
        floor = Math.Max(floor, Math.Max(previousGuestSequence, _restoredLaunchFloor));
        _trackConsequences = ordered && batch.LastSequence >= floor
            && (batch.Files is not { Count: > 0 }
                || batch.Files[0].Sequence > floor && batch.Files[^1].Sequence <= batch.LastSequence)
            && (batch.Registry is not { Count: > 0 }
                || batch.Registry[0].Sequence > floor && batch.Registry[^1].Sequence <= batch.LastSequence)
            && (batch.ApiEvents is not { Count: > 0 }
                || batch.ApiEvents[0].Sequence > floor && batch.ApiEvents[^1].Sequence <= batch.LastSequence)
            && (batch.Network is not { Count: > 0 }
                || batch.Network[0].Sequence > floor && batch.Network[^1].Sequence <= batch.LastSequence);
        if (!_trackConsequences)
        {
            _readWindows.Clear();
        }

        // A later process page may disclose an earlier stop or overlapping PID.
        if (_storeExample is { } store && !StillResolved(store))
        {
            _storeExample = null;
        }

        if (_generalExample is { } general && !StillResolved(general))
        {
            _generalExample = null;
        }
    }

    private void CompleteConsequences()
    {
        // A replay or sequence collision at the end invalidates the whole page,
        // including any provisional example formed before the offending row.
        if (!_groupBackground)
        {
            _readWindows.Clear();
        }
        else
        {
            CommitExample(_pageStore, ref _storeExample);
            CommitExample(_pageGeneral, ref _generalExample);
        }

        _pageStore = null;
        _pageGeneral = null;
    }

    private void CommitExample(SendExample? candidate, ref SendExample? retained)
    {
        if (candidate is not { } example)
        {
            return;
        }

        retained = example;
        if (_observedReadScopes.Add((example.Read.PathClass == LoginStore, ScopePriority(example.Scope))))
        {
            NoveltyRevision++;
        }
    }

    private bool StillResolved(SendExample sample) =>
        _processes.TryGetValue(sample.Actor, out ProcessProfile process) && Resolves(process, sample.Read.At)
        && Resolves(process, sample.Unprotect) && Resolves(process, sample.Send);

    private ReadWindow? AdvanceWindow(int actor, DateTimeOffset at, bool create = false)
    {
        if (!_trackConsequences || !_groupBackground || !_processes.TryGetValue(actor, out ProcessProfile process))
        {
            return null;
        }

        if (!_readWindows.TryGetValue(actor, out ReadWindow? window))
        {
            if (!create)
            {
                return null;
            }

            window = new ReadWindow();
            _readWindows.Add(actor, window);
        }

        // All three timestamps are guest reports. Require agreement with the
        // observed generation and sequence order, with strict times at each step.
        if (at < window.Last || at < DateTimeOffset.UnixEpoch || at == DateTimeOffset.MaxValue
            || !Resolves(process, at))
        {
            _timingConflict |= at < window.Last;
            _readWindows.Remove(actor);
            return null;
        }

        window.Last = at;
        return window;
    }

    private void ObserveRead(int actor, TelemetryFileEvent file, string target)
    {
        if (!_trackConsequences || file.Action != "Read" || file.SizeBytes <= 0 || actor == 0
            || AdvanceWindow(actor, file.TimestampUtc, create: true) is not { } window)
        {
            return;
        }

        var read = new ReadSample(file.TimestampUtc, target);
        if (target == LoginStore)
        {
            window.Store = read;
        }
        else
        {
            window.General = read;
        }
    }

    private void ObserveUnprotect(int actor, TelemetryApiEvent api)
    {
        const uint Truncated = 0x0040;
        if (AdvanceWindow(actor, api.TimestampUtc) is not { } window || (api.Flags & Truncated) != 0)
        {
            return;
        }

        window.StoreBeforeUnprotect = window.Store;
        window.GeneralBeforeUnprotect = window.General;
        window.Unprotect = api.TimestampUtc;
    }

    private static bool WithinWindow(ReadSample read, DateTimeOffset at) =>
        at.UtcTicks - read.At.UtcTicks is > 0 and <= MaxReadToSendTicks;

    private void ObserveSend(int actor, TelemetryNetworkEvent network, string scope)
    {
        _observedSend = true;
        if (AdvanceWindow(actor, network.TimestampUtc) is not { } window
            || network.TimestampUtc <= window.Unprotect)
        {
            return;
        }

        KeepSend(window.StoreBeforeUnprotect, _storeExample, ref _pageStore);
        KeepSend(window.GeneralBeforeUnprotect, _generalExample, ref _pageGeneral);

        void KeepSend(ReadSample? earlier, SendExample? retained, ref SendExample? provisional)
        {
            if (earlier is not { } read || read.At >= window.Unprotect || !WithinWindow(read, network.TimestampUtc)
                || (provisional ?? retained) is { } current && ScopePriority(current.Scope) >= ScopePriority(scope))
            {
                return;
            }

            var sample = new SendExample(actor, read, window.Unprotect, network.TimestampUtc, scope);
            if (StillResolved(sample))
            {
                provisional = sample;
            }
        }
    }

    // Presentation preference within one path family. A destination class
    // does not establish which bytes were sent or whether they were delivered.
    private static int ScopePriority(string scope) => scope switch
    {
        "public" => 3,
        "private" => 2,
        "loopback" => 0,
        _ => 1,
    };

    private void AppendConsequences(StringBuilder output)
    {
        if ((_storeExample ?? _generalExample) is { } example)
        {
            double span = (example.Send - example.Read.At).TotalMilliseconds;
            string family = example.Read.PathClass == LoginStore ? LoginStore : "general " + example.Read.PathClass;
            output.Append(CultureInfo.InvariantCulture, $"Guest order p{example.Actor} over {span:0.####} ms. ");
            output.Append(CultureInfo.InvariantCulture,
                $"Read of {family} path, then DPAPI unprotect OK, then send ({example.Scope}). ");
            if (_historicalStoreOrder && _storeExample is null)
            {
                output.Append("Historical browser-login-store order, actor unavailable. ");
            }
            else if (_historicalGeneralOrder && _generalExample is null)
            {
                output.Append("Historical general read order, actor unavailable. ");
            }
        }
        else if (HasStoreOrder || HasGeneralOrder)
        {
            string family = HasStoreOrder && HasGeneralOrder ? "browser-login-store and general paths"
                : HasStoreOrder ? "browser-login-store path" : "general path";
            output.Append("Historical order (").Append(family)
                .Append("). Read, DPAPI unprotect OK, then send. Actor unavailable. ");
        }
        else if (_reads > 0 && _observedSend && _hookCounts.GetValueOrDefault("CryptUnprotectData")?.Ok > 0)
        {
            output.Append("Read, DPAPI unprotect and send totals may span processes. Same-process order unconfirmed. ");
        }
        else
        {
            return;
        }

        if (_timingConflict)
        {
            output.Append("Some guest times conflict. ");
        }

        output.Append("No content or causal link established.\n");
    }
}
