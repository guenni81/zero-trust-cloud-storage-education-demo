namespace ZeroTrust.CloudStorage.Demo.Crypto;

/// <summary>Abstraction for HKDF derivation.</summary>
/// <remarks>
/// Architecture: Crypto. Provides a minimal interface for HKDF expansion used by ratchets and envelopes.
/// Invariants: info must be unique per derivation purpose.
/// </remarks>
public interface IHkdf
{
    /// <summary>Performs HKDF-Extract and HKDF-Expand in a single call.</summary>
    /// <param name="ikm">Input key material.</param>
    /// <param name="salt">Salt value.</param>
    /// <param name="info">Context string for domain separation.</param>
    /// <param name="length">Number of bytes to derive.</param>
    /// <returns>Output key material.</returns>
    byte[] Expand(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int length);
}
