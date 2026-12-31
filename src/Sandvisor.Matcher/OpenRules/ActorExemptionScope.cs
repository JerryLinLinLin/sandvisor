namespace Sandvisor.Matcher.OpenRules;

/// <summary>
/// Which kind of rule an <see cref="ActorExemption"/> may cover. A program that changes its own memory or prepares
/// its own child looks like injection to a rule, but the target shows that nothing foreign was touched.
/// </summary>
public enum ActorExemptionScope
{
    /// <summary>One ordinary action. Injection, disabled defenses, and critical rules are out of reach.</summary>
    Action = 0,

    /// <summary>The program changes system code inside its own process only.</summary>
    OwnProcess = 1,

    /// <summary>The program writes to a process that it created itself from its own program file.</summary>
    OwnChild = 2,
}
