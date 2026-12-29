using System.Globalization;
using System.Text;
using Sandvisor.Core.Models;

namespace Sandvisor.Service.Detection;

internal sealed partial class DecisionEvidence
{
    private readonly record struct ScriptCapture(int Actor, ScriptArtifact Artifact);
    private readonly record struct RunRequest(long Sequence, DateTimeOffset At);
    private readonly record struct LaterEffect(int Actor, RunRequest Request, long Sequence, DateTimeOffset At);

    private const int MaxScriptCaptures = 64;
    private const int MaxScriptChars = 520;
    private const long MaxEffectDelay = 5 * TimeSpan.TicksPerSecond;

    private readonly List<ScriptCapture> _scriptCaptures = [];
    private readonly Dictionary<int, RunRequest> _scriptRuns = [];
    private readonly Dictionary<string, LaterEffect> _laterEffects = new(StringComparer.Ordinal);
    private ScriptArtifact.Capabilities _scriptTerms;
    private ScriptArtifact.Capabilities _historicalScriptTerms;
    private bool _scriptLinksReset;
    private bool _scriptGap;
    private bool _scriptsTrimmed;

    internal bool ObserveScriptArtifact(ScriptArtifact artifact)
    {
        ArgumentNullException.ThrowIfNull(artifact);
        int actor = _scriptGap ? 0 : Actor(artifact.Pid, artifact.StartKey, artifact.At);
        // One sample per captured byte sequence and actor. A hook preview can be truncated
        // or ambiguous, so never use a matching name, prefix or timestamp as content identity.
        foreach (ScriptCapture capture in _scriptCaptures)
        {
            if (capture.Actor == actor && capture.Artifact.Fingerprint == artifact.Fingerprint)
            {
                return false;
            }
        }

        if (_scriptCaptures.Count == MaxScriptCaptures)
        {
            _scriptsTrimmed = true;
            return false;
        }

        if ((_scriptCaptures.Count == 0 && _scriptTerms == ScriptArtifact.Capabilities.None)
            || (artifact.Terms & ~_scriptTerms) != 0)
        {
            NoveltyRevision++;
        }

        _scriptTerms |= artifact.Terms;
        _scriptCaptures.Add(new(actor, artifact));
        return true;
    }

    // Only the union of fixed term bits survives a checkpoint. It carries no
    // script identity, actor, time, quantity or association to a run request.
    private void RestoreScriptTerms(int mask)
    {
        const ScriptArtifact.Capabilities Known = ScriptArtifact.Capabilities.Read
            | ScriptArtifact.Capabilities.Write | ScriptArtifact.Capabilities.Network
            | ScriptArtifact.Capabilities.Process | ScriptArtifact.Capabilities.Archive;
        if ((mask & ~(int)Known) != 0)
        {
            _loss = true;
            mask = 0;
        }

        _scriptTerms = (ScriptArtifact.Capabilities)mask;
        ResetScriptLinks();
    }

    private void ResetScriptLinks()
    {
        _scriptLinksReset = true;
        _historicalScriptTerms = _scriptTerms;
        _scriptCaptures.Clear();
        _scriptRuns.Clear();
        _laterEffects.Clear();
    }

    private void PrepareScriptLinks(bool gap)
    {
        _scriptGap = gap;
        if (gap)
        {
            ResetScriptLinks();
        }
    }

    private void ObserveScriptApi(TelemetryApiEvent api, int actor, string symbol)
    {
        // The other script calls request parsing or scanning only. All of these
        // hooks fire before the original call. None reports successful execution.
        if (symbol is not ("JsRunScript" or "JsRunSerializedScript") || _scriptGap || actor == 0)
        {
            return;
        }

        const uint Truncated = 0x0040;
        if ((api.Flags & Truncated) != 0 || api.Sequence <= 0
            || !_processes.TryGetValue(actor, out ProcessProfile profile) || !Resolves(profile, api.TimestampUtc))
        {
            _scriptRuns.Remove(actor);
            return;
        }

        _scriptRuns[actor] = new(api.Sequence, api.TimestampUtc);
    }

    // At most one independently observed example per kind. A later action by
    // the same process does not establish which code (if any) produced it.
    private void ObserveScriptEffect(int actor, DateTimeOffset at, long sequence, string kind)
    {
        if (!_scriptRuns.TryGetValue(actor, out RunRequest request) || sequence <= request.Sequence
            || at.UtcTicks - request.At.UtcTicks is <= 0 or > MaxEffectDelay
            || !_processes.TryGetValue(actor, out ProcessProfile profile)
            || !Resolves(profile, request.At) || !Resolves(profile, at))
        {
            return;
        }

        if (_laterEffects.TryAdd(kind, new(actor, request, sequence, at)))
        {
            NoveltyRevision++;
        }
    }

    private void AppendScripts(StringBuilder output)
    {
        long scans = Requests("AmsiScanBuffer") + Requests("AmsiScanString");
        long parses = Requests("ActiveScriptParseText") + Requests("JsParseScript");
        long runs = Requests("JsRunScript") + Requests("JsRunSerializedScript");
        bool historical = _historicalScriptTerms != ScriptArtifact.Capabilities.None;
        if (scans == 0 && parses == 0 && runs == 0 && _scriptCaptures.Count == 0 && !historical)
        {
            return;
        }

        int start = output.Length;
        output.Append(CultureInfo.InvariantCulture,
            $"Script requests(scan/parse/run)={scans}/{parses}/{runs} outcome=?");
        if (_scriptLinksReset)
        {
            output.Append(" script_links_reset=1");
        }

        if (_scriptCaptures.Count == 0 && _laterEffects.Count == 0 && !historical)
        {
            output.Append('\n');
            return;
        }

        output.Append(". Separate samples, no causal link. omitted=0\n");
        int omitted = output.Length - 2;
        bool trimmed = _scriptsTrimmed;
        if (historical)
        {
            trimmed |= !AppendLine("AMSI historical unlinked cmdlet-terms=" + DescribeTerms(_historicalScriptTerms) + "\n");
        }

        foreach ((string kind, LaterEffect effect) in _laterEffects)
        {
            if (!_processes.TryGetValue(effect.Actor, out ProcessProfile profile)
                || !Resolves(profile, effect.Request.At) || !Resolves(profile, effect.At))
            {
                trimmed = true;
                continue;
            }

            long delay = (effect.At.UtcTicks - effect.Request.At.UtcTicks) / TimeSpan.TicksPerMillisecond;
            string line = string.Create(CultureInfo.InvariantCulture,
                $"p{effect.Actor} run s{effect.Request.Sequence} later {kind} s{effect.Sequence} delta_ms={delay}\n");
            trimmed |= !AppendLine(line);
        }

        for (int i = _scriptCaptures.Count - 1; i >= 0; i--)
        {
            ScriptCapture capture = _scriptCaptures[i];
            ScriptArtifact artifact = capture.Artifact;
            string binding = "p? age_ms=?";
            if (_processes.TryGetValue(capture.Actor, out ProcessProfile profile) && Resolves(profile, artifact.At))
            {
                long age = (artifact.At.UtcTicks - profile.Start.UtcTicks) / TimeSpan.TicksPerMillisecond;
                binding = string.Create(CultureInfo.InvariantCulture, $"p{capture.Actor} age_ms={age}");
            }

            string summary = artifact.Status switch
            {
                ScriptArtifact.ContentStatus.Lexical => "cmdlet-terms=" + DescribeTerms(artifact.Terms),
                ScriptArtifact.ContentStatus.Incomplete => "content=incomplete",
                ScriptArtifact.ContentStatus.Limit => "content=limit",
                _ => "content=invalid",
            };
            if (!AppendLine("AMSI " + binding + " " + summary + "\n"))
            {
                trimmed = true;
                break;
            }
        }

        if (trimmed)
        {
            output[omitted] = '1';
        }

        long Requests(string symbol) => _hookCounts.GetValueOrDefault(symbol)?.Unknown ?? 0;

        bool AppendLine(string line)
        {
            if (output.Length - start + line.Length > MaxScriptChars)
            {
                return false;
            }

            output.Append(line);
            return true;
        }
    }

    private static string DescribeTerms(ScriptArtifact.Capabilities terms)
    {
        var labels = new List<string>(5);
        if ((terms & ScriptArtifact.Capabilities.Read) != 0)
        {
            labels.Add("content-read");
        }

        if ((terms & ScriptArtifact.Capabilities.Write) != 0)
        {
            labels.Add("content-write");
        }

        if ((terms & ScriptArtifact.Capabilities.Network) != 0)
        {
            labels.Add("web-request");
        }

        if ((terms & ScriptArtifact.Capabilities.Process) != 0)
        {
            labels.Add("process-start");
        }

        if ((terms & ScriptArtifact.Capabilities.Archive) != 0)
        {
            labels.Add("archive");
        }

        return labels.Count == 0 ? "none-recognized" : string.Join(',', labels);
    }
}
