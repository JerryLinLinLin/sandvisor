namespace Sandvisor.Core.Detection;

/// <summary>Host-only display policy. The raw provider estimate is never modified or fed back.</summary>
internal static class AstaScorePolicy
{
    private const double RiskScaleDivisor = 65.0;

    public static int OfflineSafety(double persistentRisk, double burstRisk, double benignDiscount, int ceiling)
    {
        double risk = (1.0 - benignDiscount) * (persistentRisk + burstRisk);
        return ApplyCeiling(100.0 * Math.Exp(-risk / RiskScaleDivisor), ceiling);
    }

    // Loss of a provider answer cannot clear an outstanding concern. Keep the
    // host in the review band until new evidence arrives, without creating a
    // synthetic probability or setting a permanent ceiling.
    public static int WithUnresolvedConcern(int ruleSafety, double lastModelSafety) =>
        lastModelSafety < JuliusScoringEngine.SafeThreshold
            ? Math.Min(ruleSafety, JuliusScoringEngine.SafeThreshold - 1)
            : ruleSafety;

    public static int ApplyCeiling(double score, int ceiling) =>
        Math.Clamp((int)Math.Round(score, MidpointRounding.AwayFromZero), 0, ceiling);
}
