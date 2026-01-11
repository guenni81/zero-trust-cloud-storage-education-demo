namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>
/// Exposes trace options without changing the ITraceSink surface area.
/// </summary>
/// <remarks>
/// Components can query this to conditionally include large diagnostic payloads.
/// </remarks>
public interface ITraceOptionsAccessor
{
    TraceOptions Options { get; }
}
