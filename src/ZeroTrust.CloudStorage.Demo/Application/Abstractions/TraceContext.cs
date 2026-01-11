namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>
/// Bundles trace settings and sink for a single CLI invocation.
/// </summary>
public sealed class TraceContext
{
    public TraceContext(TraceOptions options, ITraceSink sink, string correlationId)
    {
        Options = options ?? TraceOptions.Disabled;
        Sink = sink ?? throw new ArgumentNullException(nameof(sink));
        CorrelationId = correlationId ?? string.Empty;
    }

    public TraceOptions Options { get; }
    public ITraceSink Sink { get; }
    public string CorrelationId { get; }
}
