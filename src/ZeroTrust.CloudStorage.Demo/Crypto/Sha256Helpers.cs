using System.Security.Cryptography;

namespace ZeroTrust.CloudStorage.Demo.Crypto;

/// <summary>Helpers for SHA-256 hashing used across the Crypto layer.</summary>
/// <remarks>
/// Architecture: Crypto. Provides deterministic identifiers for content-addressed storage
/// and trace diagnostics. Invariants: this is not keyed; do not treat as an authentication
/// mechanism.
/// </remarks>
public static class Sha256Helpers
{
    /// <summary>Computes SHA-256 digest bytes.</summary>
    /// <param name="data">Input data.</param>
    /// <returns>Hash bytes.</returns>
    /// <exception cref="ArgumentException">Thrown when input data is empty.</exception>
    /// <remarks>
    /// Why: used where raw binary hash output is required.
    /// // CRYPTO: this is not a MAC; do not use for authenticity checks.
    /// </remarks>
    public static byte[] Hash(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            throw new ArgumentException("Input data must not be empty.", nameof(data));
        }

        return SHA256.HashData(data);
    }

    /// <summary>Computes SHA-256 digest and returns lowercase hex.</summary>
    /// <param name="data">Input data.</param>
    /// <returns>Lowercase hex string.</returns>
    /// <remarks>
    /// Why: used for object naming and stable identifiers in the demo storage layout.
    /// </remarks>
    public static string HashHex(ReadOnlySpan<byte> data)
    {
        var hash = Hash(data);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }
}
