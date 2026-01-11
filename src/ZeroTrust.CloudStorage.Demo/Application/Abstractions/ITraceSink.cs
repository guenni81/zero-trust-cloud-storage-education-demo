namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>
/// Minimal tracing sink for diagnostics and security-focused telemetry.
/// </summary>
/// <remarks>
/// This keeps tracing decoupled from business logic so diagnostics can be swapped or disabled.
/// </remarks>
public interface ITraceSink
{
    /// <summary>
    /// Writes a diagnostic trace message for the given category.
    /// </summary>
    void Trace(string category, string message);

    /// <summary>
    /// Writes a diagnostic trace message that includes secret material when permitted.
    /// </summary>
    void TraceSecret(string category, string label, byte[] secret);
}
