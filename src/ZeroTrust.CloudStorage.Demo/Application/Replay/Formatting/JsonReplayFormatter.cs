using System.IO;
using System.Text.Json;

namespace ZeroTrust.CloudStorage.Demo.Application.Replay.Formatting;

/// <summary>
/// Formats replay output as JSON.
/// </summary>
public sealed class JsonReplayFormatter : IReplayFormatter
{
    public void Write(ReplayInput input, ReplayReport report, TextWriter writer)
    {
        var json = JsonSerializer.Serialize(report, new JsonSerializerOptions { WriteIndented = true });
        writer.WriteLine(json);
    }
}
