namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Host-verified signature tiers that can identify the actor of an <see cref="ActorExemption"/>.
/// Unsigned, unknown, untrusted, revoked, and tampered files have no tier here on purpose.
/// </summary>
public enum ActorSignerTier
{
    None = 0,
    MicrosoftApp = 1,
    TrustedVendor = 2,
}
