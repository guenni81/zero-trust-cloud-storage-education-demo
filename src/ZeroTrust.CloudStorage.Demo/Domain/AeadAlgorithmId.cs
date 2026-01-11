namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Identifiers for supported AEAD algorithms.</summary>
/// <remarks>
/// Architecture: Domain. Used to label wrapped keys and ciphertexts with their AEAD algorithm.
/// </remarks>
public enum AeadAlgorithmId
{
    /// <summary>Unknown or unspecified algorithm.</summary>
    Unknown = 0,
    /// <summary>AES-256-GCM.</summary>
    Aes256Gcm = 1,
    /// <summary>ChaCha20-Poly1305.</summary>
    ChaCha20Poly1305 = 2
}
