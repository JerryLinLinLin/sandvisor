using System.Text;
using Sandvisor.Core.Detection;

namespace Sandvisor.Service.Detection;

// Replace this reference on each change of consumer and discard it on a gap, mutation or new delivery.
// A stale dispatch must not borrow the next consumer's role or transfer an estimate between providers.
internal sealed record BoundLaunch(int BootSeq, LaunchAssessment Assessment, LaunchConsumptionEvidence Consumer);

internal sealed partial class SandboxDetectionPipeline
{
    internal string PrepareBehaviorPrompt(AsyncDecisionDispatchPlan plan)
    {
        string prompt = plan.ZeroGuestStringPrompt;
        plan.FileHintOmitted = false;
        // A first impression belongs to one live dispatch. Repeating it could anchor later estimates.
        if (plan.Launch is { } launch && plan.ObservedFile is { } observed
            && observed.BootSeq == plan.BootSeq && ReferenceEquals(_boundLaunch, observed)
            && ReferenceEquals(observed.Assessment, launch)
            && LaunchProfile.Describe(launch.File, launch.ForSeries(plan.ComparisonKey),
                observed.Consumer.State) is { } hypothesis)
        {
            // Preserve the complete observation and its actor binding, even near the input limit.
            if (prompt.Contains("launch_access=", StringComparison.Ordinal)
                && Encoding.UTF8.GetByteCount(prompt) + Encoding.UTF8.GetByteCount(hypothesis) + 2
                    <= JuliusScoringEngine.MaxDecisionPromptUtf8Bytes)
            {
                prompt += "\n" + hypothesis + "\n";
            }
            else
            {
                // The optional hypothesis has no bearing on observed telemetry completeness.
                plan.FileHintOmitted = true;
            }
        }

        plan.DispatchedPrompt = prompt;
        return prompt;
    }
}
