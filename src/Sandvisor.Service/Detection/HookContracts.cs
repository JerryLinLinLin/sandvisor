using Sandvisor.Analysis;
using Sandvisor.Matcher.OpenRules;

namespace Sandvisor.Service.Detection;

/// <summary>All strings are controlled by the local schema, never copied from guest free text.</summary>
internal sealed record HookFact(string Api, HookCategory Category, string Operation, string Outcome, string Trust);

internal sealed record HookPage(IReadOnlyDictionary<long, OpenEvent> Calls, IReadOnlyList<OpenEvent> Signals,
    HookSummary? Summary, bool Partial, IReadOnlyDictionary<long, OpenEvent> Nearby,
    IReadOnlySet<(ulong Key, string Category)>? Retained)
{
    internal bool CanCite(OpenEvent item) => Retained is null || item.Event is not ("api.call" or "api.signal")
        || Retained.Contains((item.ProcessStartKey, item.Fields["category"]));
}
