namespace ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;

/// <summary>Wrapper for public key bytes.</summary>
/// <remarks>
/// Architecture: Crypto. Encapsulates raw public keys to keep APIs explicit about key material.
/// Invariants: Value is raw public key bytes and must match the algorithm in use.
/// </remarks>
public sealed record PublicKeyBytes(
    /// <param name="Value">Raw public key bytes.</param>
    byte[] Value)
{
    /// <summary>Returns a defensive copy of the public key bytes.</summary>
    /// <returns>Copy of the public key bytes.</returns>
    /// <remarks>
    /// Why: prevents accidental mutation of shared buffers in higher-level code.
    /// </remarks>
    public byte[] Copy() => Value.ToArray();
}
