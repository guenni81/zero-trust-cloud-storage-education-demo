namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Strongly typed epoch identifier.</summary>
/// <remarks>
/// Architecture: Domain. Provides type safety for epoch identifiers across the system.
/// Invariants: Value must be non-empty and stable for a given epoch.
/// </remarks>
public readonly record struct EpochId(
    /// <param name="Value">Raw epoch identifier string.</param>
    string Value)
{
    /// <summary>Returns the raw identifier string.</summary>
    /// <returns>Underlying identifier value.</returns>
    public override string ToString() => Value;
}
