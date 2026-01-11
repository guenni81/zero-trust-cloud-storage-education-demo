namespace ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;

/// <summary>Wrapper for private key bytes.</summary>
/// <remarks>
/// Architecture: Crypto. Encapsulates sensitive key material to make key handling explicit in APIs.
/// Invariants: Value is raw key material and must not be logged in production contexts.
/// </remarks>
public sealed record PrivateKeyBytes(
    /// <param name="Value">Raw private key bytes.</param>
    byte[] Value)
{
    /// <summary>Returns a defensive copy of the private key bytes.</summary>
    /// <returns>Copy of the private key bytes.</returns>
    /// <remarks>
    /// Why: avoids sharing mutable buffers across call sites with different lifetimes.
    /// // SECURITY: reduces accidental mutation, but does not zeroize the source.
    /// </remarks>
    public byte[] Copy() => Value.ToArray();
}
