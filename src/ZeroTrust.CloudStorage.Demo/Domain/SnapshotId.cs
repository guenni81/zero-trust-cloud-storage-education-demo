namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Strongly typed snapshot identifier.</summary>
/// <remarks>
/// Architecture: Domain. Provides type safety for snapshot identifiers across the system.
/// Invariants: Value must be non-empty and stable for a given snapshot.
/// </remarks>
public readonly record struct SnapshotId(
    /// <param name="Value">Raw snapshot identifier string.</param>
    string Value)
{
    /// <summary>Returns the raw identifier string.</summary>
    /// <returns>Underlying identifier value.</returns>
    public override string ToString() => Value;
}
