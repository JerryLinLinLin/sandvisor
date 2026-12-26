namespace Sandvisor.Core.Models;

public enum TelemetryFilterLogic
{
    And = 0,
    Or = 1,
}

public enum TelemetryFilterOperator
{
    Equals = 0,
    NotEquals = 1,
    Contains = 2,
    NotContains = 3,
    StartsWith = 4,
    GreaterThan = 5,
    LessThan = 6,
}

public sealed record TelemetryFilterCondition(
    string Field,
    TelemetryFilterOperator Operator,
    string Value);

public sealed record TelemetryFilterGroup(
    TelemetryFilterLogic Logic,
    IReadOnlyList<TelemetryFilterCondition> Conditions);
