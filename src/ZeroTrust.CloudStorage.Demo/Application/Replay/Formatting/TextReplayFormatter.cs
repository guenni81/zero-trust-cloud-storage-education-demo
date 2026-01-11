using System.IO;

namespace ZeroTrust.CloudStorage.Demo.Application.Replay.Formatting;

/// <summary>
/// Formats replay output as human-readable text.
/// </summary>
public sealed class TextReplayFormatter : IReplayFormatter
{
    public void Write(ReplayInput input, ReplayReport report, TextWriter writer)
    {
        if (report.CorrelationIds.Count == 0)
        {
            writer.WriteLine("Correlation IDs: <none>");
        }
        else
        {
            writer.WriteLine($"Correlation IDs: {string.Join(", ", report.CorrelationIds)}");
        }

        writer.WriteLine("Event counts:");
        foreach (var entry in report.EventSummary.OrderBy(e => e.Key, StringComparer.OrdinalIgnoreCase))
        {
            writer.WriteLine($"  {entry.Key}: {entry.Value}");
        }

        var passed = report.ValidationResults.Count(r => r.Passed);
        var failed = report.ValidationResults.Count(r => !r.Passed && !r.Details.Contains("skipped", StringComparison.OrdinalIgnoreCase));
        var skipped = report.ValidationResults.Count(r => r.Details.Contains("skipped", StringComparison.OrdinalIgnoreCase));

        writer.WriteLine($"Validation summary: pass={passed} fail={failed} warn={skipped}");

        foreach (var result in report.ValidationResults)
        {
            var status = result.Passed ? "PASS" : result.Details.Contains("skipped", StringComparison.OrdinalIgnoreCase) ? "WARN" : "FAIL";
            writer.WriteLine($"{status} {result.Step}: {result.Details}");
        }

        if (input.ShowSecretsInOutput)
        {
            WriteKeyTimeline(report, writer);
        }
    }

    private static void WriteKeyTimeline(ReplayReport report, TextWriter writer)
    {
        writer.WriteLine("Key Timeline:");
        if (report.DerivedKeyMap is null || report.DerivedKeyMap.Count == 0)
        {
            writer.WriteLine("  <no key material available>");
            return;
        }

        foreach (var entry in report.DerivedKeyMap.OrderBy(k => k.Key, StringComparer.OrdinalIgnoreCase))
        {
            var label = entry.Key;
            if (label.StartsWith("block-start-key", StringComparison.OrdinalIgnoreCase))
            {
                label = $"BlockStartKey[{ExtractIndexSuffix(entry.Key)}]";
            }
            else if (label.StartsWith("chunk-key", StringComparison.OrdinalIgnoreCase))
            {
                label = $"ChunkKey[{ExtractIndexSuffix(entry.Key)}]";
            }
            else if (label.StartsWith("hkdf-okm", StringComparison.OrdinalIgnoreCase) || label.StartsWith("hkdf-prk", StringComparison.OrdinalIgnoreCase))
            {
                label = $"HKDF[{ExtractIndexSuffix(entry.Key)}]";
            }

            writer.WriteLine($"  {label}: {entry.Value}");
        }
    }

    private static string ExtractIndexSuffix(string key)
    {
        var parts = key.Split(':', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
        return parts.Length > 1 ? parts[^1] : key;
    }
}
