namespace ZeroTrust.CloudStorage.Demo.Application.Replay;

/// <summary>
/// Replays trace events to validate deterministic cryptographic operations.
/// </summary>
/// <remarks>
/// This is a read-only diagnostic tool and must not interact with storage.
/// </remarks>
public interface IReplayEngine
{
    /// <summary>
    /// Replays the trace file and returns validation results.
    /// </summary>
    ReplayReport Replay(ReplayInput input);
}
