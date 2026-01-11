namespace ZeroTrust.CloudStorage.Demo.Application.Replay;

/// <summary>
/// Input options for trace replay.
/// </summary>
public sealed record ReplayInput(
    string TraceFilePath,
    string? CorrelationId,
    bool Strict,
    bool ShowSecretsInOutput);
