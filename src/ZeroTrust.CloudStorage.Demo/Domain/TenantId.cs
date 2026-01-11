namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Strongly typed tenant identifier.</summary>
/// <remarks>
/// Architecture: Domain. Provides type safety for tenant identifiers across the system.
/// Invariants: Value must be non-empty and stable for a given tenant.
/// </remarks>
public readonly record struct TenantId(
    /// <param name="Value">Raw tenant identifier string.</param>
    string Value)
{
    /// <summary>Returns the raw identifier string.</summary>
    /// <returns>Underlying identifier value.</returns>
    public override string ToString() => Value;
}
