using ZeroTrust.CloudStorage.Demo.Application.Abstractions;

namespace ZeroTrust.CloudStorage.Demo.Infrastructure;

/// <summary>
/// No-op trace sink for disabled tracing.
/// </summary>
/// <remarks>
/// This avoids null checks while keeping tracing off by default.
/// </remarks>
public sealed class NullTraceSink : ITraceSink, ITraceOptionsAccessor
{
    public TraceOptions Options => TraceOptions.Disabled;

    public void Trace(string category, string message)
    {
    }

    public void TraceSecret(string category, string label, byte[] secret)
    {
    }
}
