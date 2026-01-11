using System.IO;
using System.Text.Json;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;

namespace ZeroTrust.CloudStorage.Demo.Application.Replay.Formatting;

/// <summary>
/// Formats replay output as a step-by-step explain plan.
/// </summary>
public sealed class ExplainReplayFormatter : IReplayFormatter
{
    private readonly ReplayExplainNarrator _narrator = new();

    public void Write(ReplayInput input, ReplayReport report, TextWriter writer)
    {
        if (input.ShowSecretsInOutput)
        {
            writer.WriteLine("WARNING: Replay output includes secrets. Do not use on real data.");
        }

        var correlationFilter = input.CorrelationId;
        var step = 1;

        foreach (var evt in ReadEvents(input.TraceFilePath, correlationFilter))
        {
            var narrative = _narrator.Describe(evt.EventType);

            writer.WriteLine($"Step {step}");
            writer.WriteLine($"Timestamp: {evt.TimestampUtc}");
            writer.WriteLine($"Event: {evt.Category} {evt.EventType}");
            writer.WriteLine($"CorrelationId: {evt.CorrelationId}");

            WriteSection(writer, "Input", evt, narrative, input.ShowSecretsInOutput, isInput: true);
            WriteSection(writer, "Output", evt, narrative, input.ShowSecretsInOutput, isInput: false);

            writer.WriteLine("Why");
            writer.WriteLine(narrative.Rationale);
            writer.WriteLine();

            step++;
        }
    }

    private static IEnumerable<TraceEvent> ReadEvents(string path, string? correlationId)
    {
        foreach (var line in File.ReadLines(path))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            var evt = JsonSerializer.Deserialize<TraceEvent>(line);
            if (evt is null)
            {
                continue;
            }

            if (!string.IsNullOrWhiteSpace(correlationId) &&
                !string.Equals(evt.CorrelationId, correlationId, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            yield return evt;
        }
    }

    private static void WriteSection(
        TextWriter writer,
        string title,
        TraceEvent evt,
        ReplayNarrative narrative,
        bool showSecrets,
        bool isInput)
    {
        var fields = isInput ? narrative.InputFields : narrative.OutputFields;
        var printed = false;

        writer.WriteLine(title);

        foreach (var field in fields)
        {
            if (TryGetValue(evt.Data, field, out var value))
            {
                writer.WriteLine($"- {field}: {value}");
                printed = true;
            }
        }

        if (showSecrets && evt.Data.TryGetValue("secrets", out var secretsRaw) && secretsRaw is JsonElement secretsElement)
        {
            foreach (var entry in secretsElement.EnumerateObject())
            {
                if (isInput && !IsSecretInput(evt.EventType, entry.Name))
                {
                    continue;
                }

                if (!isInput && IsSecretInput(evt.EventType, entry.Name))
                {
                    continue;
                }

                if (entry.Value.TryGetProperty("b64", out var b64Element))
                {
                    writer.WriteLine($"- secret:{entry.Name}: {b64Element.GetString()}");
                    printed = true;
                }
            }
        }

        if (!printed)
        {
            writer.WriteLine("- <none>");
        }
    }

    private static bool TryGetValue(Dictionary<string, object?> data, string key, out string value)
    {
        value = string.Empty;
        if (!data.TryGetValue(key, out var raw) || raw is null)
        {
            return false;
        }

        if (raw is string text)
        {
            value = text;
            return true;
        }

        if (raw is JsonElement element)
        {
            value = element.ValueKind == JsonValueKind.String ? element.GetString() ?? string.Empty : element.ToString();
            return true;
        }

        value = raw.ToString() ?? string.Empty;
        return true;
    }

    private static bool IsSecretInput(string eventType, string label)
    {
        return eventType switch
        {
            "Secret" => false,
            "Hkdf" => label.Equals("hkdf-ikm", StringComparison.OrdinalIgnoreCase) ||
                      label.Equals("hkdf-prk", StringComparison.OrdinalIgnoreCase),
            "AeadEncrypt" => label.Equals("aes-gcm-key", StringComparison.OrdinalIgnoreCase),
            "AeadDecrypt" => label.Equals("aes-gcm-key", StringComparison.OrdinalIgnoreCase),
            "BlockStartKey" => label.Equals("block-start-key", StringComparison.OrdinalIgnoreCase),
            "RatchetStep" => label.Equals("ratchet-key", StringComparison.OrdinalIgnoreCase),
            "ChunkKey" => label.Equals("chunk-key", StringComparison.OrdinalIgnoreCase),
            _ => false
        };
    }
}
