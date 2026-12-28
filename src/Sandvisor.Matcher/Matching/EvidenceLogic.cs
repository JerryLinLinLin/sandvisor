namespace Sandvisor.Matcher.Matching;

/// <summary>
/// Missing evidence cannot prove a negative. A definite match completes a disjunction,
/// and a definite mismatch completes a conjunction, even if other inputs are unknown.
/// </summary>
internal static class EvidenceLogic
{
    internal static bool? Evaluate<TNode, TContext>(
        TNode[] children,
        TContext context,
        bool any,
        Func<TNode, TContext, bool?> match)
    {
        bool? result = !any;
        foreach (TNode child in children)
        {
            bool? value = match(child, context);
            if (value == any)
            {
                return any;
            }

            if (!value.HasValue)
            {
                result = null;
            }
        }

        return result;
    }
}
