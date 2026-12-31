using System.Collections.Frozen;

namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// One reviewed statement that a named, signed program is expected to show one specific behavior.
/// Both halves must hold: who did it, proven by a verified signature, and what exactly was done.
/// The match is then shown as an informational finding with the reason. There is no way to hide one.
/// </summary>
public sealed class ActorExemption
{
    /// <summary>Prefix of the finding that shows an explained match.</summary>
    public const string FindingRuleIdPrefix = "SV.Explained.";

    private readonly Identity[] _actors;
    private readonly FrozenDictionary<string, OpenExpression> _behaviorByEvent;
    private readonly FrozenDictionary<string, LocalizedRuleText> _textByLocale;

    internal ActorExemption(
        string id,
        IReadOnlyList<string> ruleIds,
        Identity[] actors,
        FrozenDictionary<string, OpenExpression> behaviorByEvent,
        ActorExemptionScope scope,
        string owner,
        DateOnly reviewBy,
        string benignProof,
        string hostileProof,
        FrozenDictionary<string, LocalizedRuleText> textByLocale)
    {
        Id = id;
        RuleIds = ruleIds;
        _actors = actors;
        _behaviorByEvent = behaviorByEvent;
        Scope = scope;
        Owner = owner;
        ReviewBy = reviewBy;
        BenignProof = benignProof;
        HostileProof = hostileProof;
        _textByLocale = textByLocale;
    }

    public string Id { get; }

    public string FindingRuleId => FindingRuleIdPrefix + Id;

    public IReadOnlyList<string> RuleIds { get; }

    public ActorExemptionScope Scope { get; }

    public string Owner { get; }

    /// <summary>Day by which the entry must be reviewed. It keeps working afterwards, but the build fails.</summary>
    public DateOnly ReviewBy { get; }

    /// <summary>Name of the test case showing that the intended program is covered.</summary>
    public string BenignProof { get; }

    /// <summary>Name of the test case showing that an impostor is not.</summary>
    public string HostileProof { get; }

    /// <summary>Title and reason in the requested language, or in English when the language is not supported.</summary>
    public LocalizedRuleText GetText(string? languageCode) =>
        _textByLocale[RuleLocalizationCatalog.NormalizeLocale(languageCode)];

    /// <summary>True only when the triggering event proves the behavior. A missing field is not proof.</summary>
    public bool MatchesBehavior(OpenEvent trigger)
    {
        ArgumentNullException.ThrowIfNull(trigger);
        return _behaviorByEvent.TryGetValue(trigger.Event, out OpenExpression? behavior)
            && behavior.Match(trigger) == true;
    }

    /// <summary>True when a program of this name could still turn out to be an accepted actor.</summary>
    public bool CanBeActor(string? imageName)
    {
        for (int i = 0; i < _actors.Length; i++)
        {
            if (_actors[i].HasName(imageName))
            {
                return true;
            }
        }

        return false;
    }

    public bool AcceptsActor(VerifiedActor actor)
    {
        for (int i = 0; i < _actors.Length; i++)
        {
            if (_actors[i].Accepts(actor))
            {
                return true;
            }
        }

        return false;
    }

    internal sealed record Identity(
        FrozenSet<string> Names,
        FrozenSet<ActorSignerTier> SignerTiers,
        FrozenSet<string> SignerOrgs)
    {
        internal bool HasName(string? imageName) => imageName is not null && Names.Contains(imageName);

        // A publisher signs many programs, and any of them can be renamed. The original name exposes that.
        internal bool Accepts(VerifiedActor actor) =>
            HasName(actor.ImageName)
            && HasName(actor.OriginalFileName)
            && SignerTiers.Contains(actor.SignerTier)
            && actor.SignerOrg is not null
            && SignerOrgs.Contains(actor.SignerOrg);
    }
}
