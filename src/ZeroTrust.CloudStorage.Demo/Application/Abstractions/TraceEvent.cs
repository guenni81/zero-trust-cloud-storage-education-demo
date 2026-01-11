using System.Text.Json;
using System.Text.Json.Serialization;

namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>
/// Stable trace event schema for replayable diagnostics.
/// </summary>
/// <remarks>
/// Events are emitted in JSONL format with a fixed version number for compatibility.
/// </remarks>
public sealed record TraceEvent(
    [property: JsonPropertyName("traceVersion")] int TraceVersion,
    [property: JsonPropertyName("timestampUtc")] string TimestampUtc,
    [property: JsonPropertyName("category")] string Category,
    [property: JsonPropertyName("eventType")] string EventType,
    [property: JsonPropertyName("correlationId")] string CorrelationId,
    [property: JsonPropertyName("data")] Dictionary<string, object?> Data);

/// <summary>
/// Helper to encode structured trace data without changing the ITraceSink API.
/// </summary>
public static class TraceEventMessage
{
    private const string Prefix = "trace-event:";

    /// <summary>
    /// Formats a structured trace message that can be parsed by trace sinks.
    /// </summary>
    public static string Format(string eventType, Dictionary<string, object?> data)
    {
        var payload = new TraceEventPayload(eventType, data ?? new Dictionary<string, object?>());
        var json = JsonSerializer.Serialize(payload);
        return Prefix + json;
    }

    /// <summary>
    /// Formats a structured secret trace message with standard fields.
    /// </summary>
    public static string FormatSecret(string secretType, string? secretKeyId, string? label = null)
    {
        var data = new Dictionary<string, object?>
        {
            ["secretType"] = secretType
        };

        if (!string.IsNullOrWhiteSpace(secretKeyId))
        {
            data["secretKeyId"] = secretKeyId;
        }

        if (!string.IsNullOrWhiteSpace(label))
        {
            data["label"] = label;
        }

        return Format("Secret", data);
    }

    /// <summary>
    /// Attempts to parse a structured trace message.
    /// </summary>
    public static bool TryParse(string message, out string eventType, out Dictionary<string, object?> data)
    {
        eventType = "Trace";
        data = new Dictionary<string, object?>();

        if (string.IsNullOrWhiteSpace(message) || !message.StartsWith(Prefix, StringComparison.Ordinal))
        {
            return false;
        }

        var json = message[Prefix.Length..];
        var payload = JsonSerializer.Deserialize<TraceEventPayload>(json);
        if (payload is null || string.IsNullOrWhiteSpace(payload.EventType))
        {
            return false;
        }

        eventType = payload.EventType;
        data = payload.Data ?? new Dictionary<string, object?>();
        return true;
    }

    private sealed record TraceEventPayload(string EventType, Dictionary<string, object?> Data);
}
