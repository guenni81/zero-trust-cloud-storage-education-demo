namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Strongly typed vault identifier.</summary>
/// <remarks>
/// Architecture: Domain. Provides type safety for vault identifiers across the system.
/// Invariants: Value must be non-empty and stable for a given vault.
/// </remarks>
public readonly record struct VaultId(
    /// <param name="Value">Raw vault identifier string.</param>
    string Value)
{
    /// <summary>Returns the raw identifier string.</summary>
    /// <returns>Underlying identifier value.</returns>
    public override string ToString() => Value;
}
