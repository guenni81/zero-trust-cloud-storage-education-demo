using ZeroTrust.CloudStorage.Demo.Application.Abstractions;

namespace ZeroTrust.CloudStorage.Demo.Infrastructure;

/// <summary>
/// Fan-out trace sink that forwards events to multiple sinks.
/// </summary>
public sealed class CompositeTraceSink : ITraceSink, ITraceOptionsAccessor
{
    private readonly IReadOnlyList<ITraceSink> _sinks;
    private readonly TraceOptions _options;

    public CompositeTraceSink(IReadOnlyList<ITraceSink> sinks, TraceOptions options)
    {
        _sinks = sinks ?? Array.Empty<ITraceSink>();
        _options = options ?? TraceOptions.Disabled;
    }

    public TraceOptions Options => _options;

    public void Trace(string category, string message)
    {
        foreach (var sink in _sinks)
        {
            try
            {
                sink.Trace(category, message);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Trace sink failure: {ex}");
            }
        }
    }

    public void TraceSecret(string category, string label, byte[] secret)
    {
        foreach (var sink in _sinks)
        {
            try
            {
                sink.TraceSecret(category, label, secret);
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.WriteLine($"Trace sink failure: {ex}");
            }
        }
    }
}
