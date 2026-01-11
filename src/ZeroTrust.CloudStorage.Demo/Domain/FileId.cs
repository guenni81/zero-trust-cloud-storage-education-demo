namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Strongly typed file identifier.</summary>
/// <remarks>
/// Architecture: Domain. Provides type safety for file identifiers across the system.
/// Invariants: Value must be non-empty and stable for a given file.
/// </remarks>
public readonly record struct FileId(
    /// <param name="Value">Raw file identifier string.</param>
    string Value)
{
    /// <summary>Returns the raw identifier string.</summary>
    /// <returns>Underlying identifier value.</returns>
    public override string ToString() => Value;
}
