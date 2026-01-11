using System.Linq;

namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>
/// Controls tracing behavior for diagnostics and security-sensitive logging.
/// </summary>
/// <remarks>
/// Tracing is disabled by default to avoid leaking information in production-like runs.
/// </remarks>
public sealed class TraceOptions
{
    public static readonly TraceOptions Disabled = new(false, false, Array.Empty<string>(), string.Empty, false);

    /// <summary>
    /// Enables or disables tracing globally.
    /// </summary>
    public bool Enabled { get; }

    /// <summary>
    /// Enables emission of secrets in traces when explicitly allowed.
    /// </summary>
    public bool ShowSecrets { get; }

    /// <summary>
    /// Limits tracing to specific categories when provided; empty means all categories.
    /// </summary>
    public IReadOnlyCollection<string> Categories { get; }

    /// <summary>
    /// Correlates events emitted during a single command execution.
    /// </summary>
    public string CorrelationId { get; }

    /// <summary>
    /// Enables recording of raw object bytes in traces (large logs).
    /// </summary>
    public bool RecordObjectBytes { get; }

    public TraceOptions(
        bool enabled,
        bool showSecrets,
        IReadOnlyCollection<string> categories,
        string correlationId,
        bool recordObjectBytes)
    {
        Enabled = enabled;
        ShowSecrets = showSecrets;
        Categories = categories;
        CorrelationId = correlationId;
        RecordObjectBytes = recordObjectBytes;
    }

    /// <summary>
    /// Returns true if the category should be traced under the current settings.
    /// </summary>
    public bool Allows(string category)
    {
        if (!Enabled)
        {
            return false;
        }

        if (Categories.Count == 0)
        {
            return true;
        }

        return Categories.Contains(category, StringComparer.OrdinalIgnoreCase);
    }
}
