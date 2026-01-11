namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Content-addressed object reference.</summary>
/// <remarks>
/// Architecture: Domain. Represents a stable reference into object storage.
/// Invariants: Value must be non-empty and content-addressed where applicable.
/// </remarks>
public readonly record struct ObjectRef(
    /// <param name="Value">Raw object reference string.</param>
    string Value)
{
    /// <summary>Returns the raw identifier string.</summary>
    /// <returns>Underlying identifier value.</returns>
    public override string ToString() => Value;
}
