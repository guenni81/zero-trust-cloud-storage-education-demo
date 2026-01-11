namespace ZeroTrust.CloudStorage.Demo.Crypto.Pq;

/// <summary>Interface for ML-KEM operations.</summary>
/// <remarks>
/// Architecture: Crypto. Abstracts post-quantum KEM so the rest of the codebase can remain
/// provider-agnostic. Invariants: implementations must return correctly sized keys and secrets
/// for the configured parameter set (ML-KEM-768).
/// </remarks>
public interface IMlKem
{
    /// <summary>Algorithm identifier (e.g., mlkem768).</summary>
    string AlgId { get; }

    /// <summary>Generates an ML-KEM keypair.</summary>
    /// <returns>Tuple of public key and private key.</returns>
    /// <remarks>
    /// Why: used during enrollment to provide post-quantum confidentiality.
    /// </remarks>
    (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair();

    /// <summary>Encapsulates a shared secret to a public key.</summary>
    /// <param name="publicKey">Recipient public key.</param>
    /// <returns>Ciphertext and shared secret for hybrid key derivation.</returns>
    /// <remarks>
    /// Why: provides the post-quantum contribution to the hybrid envelope session key.
    /// </remarks>
    (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(byte[] publicKey);

    /// <summary>Decapsulates a shared secret from a ciphertext.</summary>
    /// <param name="privateKey">Recipient private key.</param>
    /// <param name="ciphertext">Ciphertext produced by <see cref="Encapsulate"/>.</param>
    /// <returns>Shared secret.</returns>
    /// <remarks>
    /// Why: used on the recipient to recover the post-quantum shared secret.
    /// </remarks>
    byte[] Decapsulate(byte[] privateKey, byte[] ciphertext);
}
