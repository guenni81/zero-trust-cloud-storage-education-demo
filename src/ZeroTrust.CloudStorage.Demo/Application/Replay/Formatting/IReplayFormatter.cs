using System.IO;

namespace ZeroTrust.CloudStorage.Demo.Application.Replay.Formatting;

/// <summary>
/// Formats replay output for human-readable or machine-readable consumption.
/// </summary>
public interface IReplayFormatter
{
    /// <summary>
    /// Writes formatted replay output to the provided writer.
    /// </summary>
    void Write(ReplayInput input, ReplayReport report, TextWriter writer);
}
