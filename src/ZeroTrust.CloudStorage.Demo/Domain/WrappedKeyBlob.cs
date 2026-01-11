namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Serialized AEAD-wrapped key material.</summary>
/// <remarks>
/// Architecture: Domain. Wrapping keys enables rotation and crypto-erasure without re-encrypting data.
/// Invariants: AEAD parameters must match the algorithm and AAD context used to wrap the key.
/// </remarks>
public sealed record WrappedKeyBlob(
    /// <param name="KeyId">Identifier for the wrapped key.</param>
    string KeyId,
    /// <param name="AeadAlgId">AEAD algorithm identifier.</param>
    AeadAlgorithmId AeadAlgId,
    /// <param name="NonceB64">Base64-encoded AEAD nonce.</param>
    string NonceB64,
    /// <param name="CtB64">Base64-encoded AEAD ciphertext.</param>
    string CtB64,
    /// <param name="TagB64">Base64-encoded AEAD authentication tag.</param>
    string TagB64,
    /// <param name="AadString">AAD string used during wrapping.</param>
    string AadString);

/// <summary>Utility extensions for wrapped key blobs.</summary>
/// <remarks>
/// Architecture: Domain. Provides helper methods for record validity checks.
/// </remarks>
public static class WrappedKeyBlobExtensions
{
    /// <summary>Returns true if the wrapped key blob has no usable content.</summary>
    /// <param name="wrapped">Wrapped key blob.</param>
    /// <returns>True when all fields are empty.</returns>
    /// <remarks>
    /// Why: used to detect crypto-erasure and guard against partial records.
    /// </remarks>
    public static bool IsEmpty(this WrappedKeyBlob wrapped)
    {
        return string.IsNullOrWhiteSpace(wrapped.KeyId)
            && string.IsNullOrWhiteSpace(wrapped.NonceB64)
            && string.IsNullOrWhiteSpace(wrapped.CtB64)
            && string.IsNullOrWhiteSpace(wrapped.TagB64)
            && string.IsNullOrWhiteSpace(wrapped.AadString);
    }
}
