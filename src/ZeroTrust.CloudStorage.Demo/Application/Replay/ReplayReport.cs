namespace ZeroTrust.CloudStorage.Demo.Application.Replay;

/// <summary>
/// Result summary for a replay execution.
/// </summary>
public sealed record ReplayReport(
    IReadOnlyDictionary<string, int> EventSummary,
    IReadOnlyList<ReplayValidationResult> ValidationResults,
    IReadOnlyDictionary<string, string>? DerivedKeyMap,
    IReadOnlyList<string> CorrelationIds);

/// <summary>
/// Represents a single replay validation step.
/// </summary>
public sealed record ReplayValidationResult(
    string Step,
    bool Passed,
    string Details);
