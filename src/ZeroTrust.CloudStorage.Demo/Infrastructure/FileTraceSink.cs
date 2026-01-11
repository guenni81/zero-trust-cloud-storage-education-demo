using System.Text.Json;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;

namespace ZeroTrust.CloudStorage.Demo.Infrastructure;

/// <summary>
/// Writes trace messages to a JSONL file for structured diagnostics.
/// </summary>
/// <remarks>
/// Each line is a standalone JSON object to keep logs append-only and easy to parse.
/// </remarks>
public sealed class FileTraceSink : ITraceSink, ITraceOptionsAccessor
{
    private readonly TraceOptions _options;
    private readonly string _path;
    private readonly object _gate = new();
    private const int TraceVersion = 1;

    public FileTraceSink(TraceOptions options, string? path = null)
    {
        _options = options ?? TraceOptions.Disabled;
        _path = path ?? Path.Combine("./trace/", "log.jsonl");
    }

    public TraceOptions Options => _options;

    public void Trace(string category, string message)
    {
        try
        {
            if (!_options.Allows(category))
            {
                return;
            }

            var evt = BuildEvent(category, message, null);
            WriteLine(evt);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Trace sink failure: {ex}");
        }
    }

    public void TraceSecret(string category, string label, byte[] secret)
    {
        try
        {
            if (!_options.Allows(category))
            {
                return;
            }

            var evt = BuildEvent(category, label, secret);
            WriteLine(evt);
        }
        catch (Exception ex)
        {
            System.Diagnostics.Debug.WriteLine($"Trace sink failure: {ex}");
        }
    }

    private TraceEvent BuildEvent(string category, string message, byte[]? secret)
    {
        var data = new Dictionary<string, object?>();
        string eventType;
        var structured = false;

        if (TraceEventMessage.TryParse(message, out var parsedType, out var parsedData))
        {
            eventType = parsedType;
            data = parsedData;
            structured = true;
        }
        else
        {
            eventType = secret is null ? "Trace" : "Secret";
            data["message"] = message;
        }

        if (secret is not null)
        {
            if (!data.ContainsKey("label"))
            {
                if (data.TryGetValue("secretType", out var secretTypeObj) && secretTypeObj is string secretType &&
                    !string.IsNullOrWhiteSpace(secretType))
                {
                    data["label"] = secretType;
                }
                else if (structured)
                {
                    data["label"] = eventType;
                }
                else
                {
                    data["label"] = message;
                }
            }

            var label = data["label"]?.ToString() ?? eventType;
            if (_options.ShowSecrets)
            {
                data["secrets"] = new Dictionary<string, object?>
                {
                    [label] = new Dictionary<string, object?>
                    {
                        ["b64"] = Convert.ToBase64String(secret),
                        ["len"] = secret.Length
                    }
                };
            }
            else
            {
                data["secrets_redacted"] = true;
            }
        }

        return new TraceEvent(
            TraceVersion,
            DateTimeOffset.UtcNow.ToString("O"),
            category,
            eventType,
            _options.CorrelationId,
            data);
    }

    private void WriteLine(object payload)
    {
        var json = JsonSerializer.Serialize(payload);
        lock (_gate)
        {
            var directory = Path.GetDirectoryName(_path);
            if (!string.IsNullOrWhiteSpace(directory))
            {
                Directory.CreateDirectory(directory);
            }

            using var stream = new FileStream(_path, FileMode.Append, FileAccess.Write, FileShare.Read);
            using var writer = new StreamWriter(stream);
            writer.WriteLine(json);
            writer.Flush();
            stream.Flush(true);
        }
    }
}
