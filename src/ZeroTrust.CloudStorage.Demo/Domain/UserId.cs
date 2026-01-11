namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Strongly typed user identifier.</summary>
/// <remarks>
/// Architecture: Domain. Provides type safety for user identifiers across the system.
/// Invariants: Value must be non-empty and stable for a given user.
/// </remarks>
public readonly record struct UserId(
    /// <param name="Value">Raw user identifier string.</param>
    string Value)
{
    /// <summary>Returns the raw identifier string.</summary>
    /// <returns>Underlying identifier value.</returns>
    public override string ToString() => Value;
}
