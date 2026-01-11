namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Strongly typed device identifier.</summary>
/// <remarks>
/// Architecture: Domain. Provides type safety for device identifiers across the system.
/// Invariants: Value must be non-empty and stable for a given device.
/// </remarks>
public readonly record struct DeviceId(
    /// <param name="Value">Raw device identifier string.</param>
    string Value)
{
    /// <summary>Returns the raw identifier string.</summary>
    /// <returns>Underlying identifier value.</returns>
    public override string ToString() => Value;
}
