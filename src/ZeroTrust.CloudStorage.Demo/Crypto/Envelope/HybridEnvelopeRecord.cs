namespace ZeroTrust.CloudStorage.Demo.Crypto.Envelope;

/// <summary>Serializable envelope for hybrid key agreement and AES-GCM payload encryption.</summary>
/// <remarks>
/// Architecture: Crypto. Stored as JSON to simplify transport and auditing in this demo architecture.
/// Invariants: fields must match the algorithms and version expected by <see cref="HybridEnvelope"/>.
/// </remarks>
public sealed record HybridEnvelopeRecord(
    /// <param name="Version">Envelope format version.</param>
    /// <param name="ClassicAlgId">Algorithm identifier for X25519.</param>
    /// <param name="PqAlgId">Algorithm identifier for ML-KEM.</param>
    /// <param name="AeadAlgId">Algorithm identifier for AES-GCM.</param>
    /// <param name="SenderClassicPublicKeyB64">Base64-encoded sender X25519 public key.</param>
    /// <param name="PqCiphertextB64">Base64-encoded ML-KEM ciphertext.</param>
    /// <param name="SaltB64">Base64-encoded HKDF salt.</param>
    /// <param name="NonceB64">Base64-encoded AES-GCM nonce.</param>
    /// <param name="CiphertextB64">Base64-encoded AES-GCM ciphertext.</param>
    /// <param name="TagB64">Base64-encoded AES-GCM tag.</param>
    /// <param name="AadString">AAD used during encryption.</param>
    int Version,
    string ClassicAlgId,
    string PqAlgId,
    string AeadAlgId,
    string SenderClassicPublicKeyB64,
    string PqCiphertextB64,
    string SaltB64,
    string NonceB64,
    string CiphertextB64,
    string TagB64,
    string AadString);
