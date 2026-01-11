using System.Security.Cryptography;
using System.Text;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;
using ZeroTrust.CloudStorage.Demo.Crypto.Pq;

namespace ZeroTrust.CloudStorage.Demo.Crypto.Envelope;

/// <summary>Hybrid envelope creation and opening with X25519 + ML-KEM-768.</summary>
/// <remarks>
/// Architecture: Crypto. Provides hybrid key exchange to protect enrollment payloads against
/// classical and post-quantum adversaries. Invariants: AAD must bind identity and replay fields,
/// and both KEM contributions must be mixed via HKDF before AES-GCM encryption.
/// </remarks>
public sealed class HybridEnvelope
{
    /// <summary>Current wire format version.</summary>
    public const int CurrentVersion = 1;
    /// <summary>Identifier for the classical key agreement algorithm.</summary>
    public const string ClassicAlgId = "x25519";
    /// <summary>Identifier for the post-quantum KEM algorithm.</summary>
    public const string PqAlgId = "mlkem768";
    /// <summary>Identifier for the AEAD algorithm used to encrypt the payload.</summary>
    public const string AeadAlgId = "aes-256-gcm";
    // CRYPTO: HKDF info label separates envelope session keys from other derivations.
    private const string InfoLabel = "hybrid-envelope|v1";

    private readonly X25519KeyAgreement _classicAgreement;
    private readonly IMlKem _pqKem;
    private readonly AesGcmAead _aead;
    private readonly IHkdf _hkdf;
    private readonly ITraceSink _trace;

    /// <summary>Initializes the hybrid envelope helper with crypto primitives and tracing.</summary>
    /// <param name="classicAgreement">X25519 key agreement helper.</param>
    /// <param name="pqKem">Post-quantum KEM implementation.</param>
    /// <param name="aead">AEAD for payload encryption.</param>
    /// <param name="hkdf">HKDF for key derivation.</param>
    /// <param name="trace">Tracing sink for envelope events.</param>
    public HybridEnvelope(
        X25519KeyAgreement classicAgreement,
        IMlKem pqKem,
        AesGcmAead aead,
        IHkdf hkdf,
        ITraceSink trace)
    {
        _classicAgreement = classicAgreement;
        _pqKem = pqKem;
        _aead = aead;
        _hkdf = hkdf;
        _trace = trace;
    }

    /// <summary>Creates a hybrid envelope by combining classical and post-quantum shared secrets.</summary>
    /// <param name="payload">Plaintext payload to encrypt.</param>
    /// <param name="aadString">AAD string binding identity and replay fields.</param>
    /// <param name="handshakeSalt">Salt for HKDF extraction/expansion.</param>
    /// <param name="senderClassicPrivateKey">Sender X25519 private key.</param>
    /// <param name="senderClassicPublicKey">Sender X25519 public key.</param>
    /// <param name="receiverClassicPublicKey">Receiver X25519 public key.</param>
    /// <param name="receiverPqPublicKey">Receiver ML-KEM public key.</param>
    /// <returns>Serialized hybrid envelope record.</returns>
    /// <remarks>
    /// Why: provides forward secrecy and post-quantum resilience for device enrollment.
    /// // CRYPTO: AAD must include replay-protection fields to prevent cut-and-paste attacks.
    /// </remarks>
    public HybridEnvelopeRecord Create(
        byte[] payload,
        string aadString,
        byte[] handshakeSalt,
        PrivateKeyBytes senderClassicPrivateKey,
        PublicKeyBytes senderClassicPublicKey,
        PublicKeyBytes receiverClassicPublicKey,
        byte[] receiverPqPublicKey)
    {
        var keyMaterial = DeriveKeyMaterial(
            aadString,
            handshakeSalt,
            senderClassicPrivateKey,
            senderClassicPublicKey,
            receiverClassicPublicKey,
            receiverPqPublicKey);

        return CreateWithKeyMaterial(payload, aadString, keyMaterial);
    }

    /// <summary>Derives the hybrid session key material without encrypting the payload.</summary>
    /// <param name="aadString">AAD string binding identity and replay fields.</param>
    /// <param name="handshakeSalt">Salt for HKDF extraction/expansion.</param>
    /// <param name="senderClassicPrivateKey">Sender X25519 private key.</param>
    /// <param name="senderClassicPublicKey">Sender X25519 public key.</param>
    /// <param name="receiverClassicPublicKey">Receiver X25519 public key.</param>
    /// <param name="receiverPqPublicKey">Receiver ML-KEM public key.</param>
    /// <returns>Key material including session key and KEM artifacts.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are invalid.</exception>
    /// <remarks>
    /// Why: lets callers separate key derivation from payload encryption (useful for staged flows).
    /// // CRYPTO: both shared secrets are concatenated and fed to HKDF for domain separation.
    /// </remarks>
    public HybridEnvelopeKeyMaterial DeriveKeyMaterial(
        string aadString,
        byte[] handshakeSalt,
        PrivateKeyBytes senderClassicPrivateKey,
        PublicKeyBytes senderClassicPublicKey,
        PublicKeyBytes receiverClassicPublicKey,
        byte[] receiverPqPublicKey)
    {
        if (string.IsNullOrWhiteSpace(aadString))
        {
            throw new ArgumentException("AAD string must not be empty.", nameof(aadString));
        }

        if (handshakeSalt.Length == 0)
        {
            throw new ArgumentException("Handshake salt must not be empty.", nameof(handshakeSalt));
        }

        if (receiverPqPublicKey.Length == 0)
        {
            throw new ArgumentException("Receiver post-quantum public key must not be empty.", nameof(receiverPqPublicKey));
        }

        _trace.Trace(TraceCategories.Envelope, "Deriving hybrid envelope session key.");

        // CRYPTO: X25519 provides classical ECDH shared secret.
        var ssClassic = _classicAgreement.DeriveSharedSecret(senderClassicPrivateKey, receiverClassicPublicKey);
        // CRYPTO: ML-KEM provides post-quantum KEM shared secret and ciphertext.
        var (pqCiphertext, ssPq) = _pqKem.Encapsulate(receiverPqPublicKey);
        // CRYPTO: concatenate secrets before HKDF to mix both contributions.
        var ikm = CombineSecrets(ssClassic, ssPq);
        var sessionKey = _hkdf.Expand(ikm, handshakeSalt, Encoding.UTF8.GetBytes(InfoLabel), 32);

        return new HybridEnvelopeKeyMaterial(
            sessionKey,
            senderClassicPublicKey,
            pqCiphertext,
            handshakeSalt);
    }

    /// <summary>Encrypts a payload using pre-derived hybrid key material.</summary>
    /// <param name="payload">Plaintext payload to encrypt.</param>
    /// <param name="aadString">AAD string binding identity and replay fields.</param>
    /// <param name="keyMaterial">Hybrid key material from <see cref="DeriveKeyMaterial"/>.</param>
    /// <returns>Serialized hybrid envelope record.</returns>
    /// <exception cref="ArgumentException">Thrown when payload is empty.</exception>
    /// <remarks>
    /// Why: allows callers to encrypt after key derivation without recomputing KEMs.
    /// </remarks>
    public HybridEnvelopeRecord CreateWithKeyMaterial(
        byte[] payload,
        string aadString,
        HybridEnvelopeKeyMaterial keyMaterial)
    {
        if (payload.Length == 0)
        {
            throw new ArgumentException("Payload must not be empty.", nameof(payload));
        }

        _trace.Trace(TraceCategories.Envelope, "Creating hybrid envelope.");
        // CRYPTO: AAD binds envelope metadata to ciphertext to prevent tampering.
        var aadBytes = Encoding.UTF8.GetBytes(aadString);
        var (nonce, ciphertext, tag) = _aead.Encrypt(
            keyMaterial.SessionKey,
            payload,
            aadBytes,
            purpose: "encrypt-envelope-payload",
            aadString: aadString);

        var record = new HybridEnvelopeRecord(
            CurrentVersion,
            ClassicAlgId,
            PqAlgId,
            AeadAlgId,
            Base64Helpers.Encode(keyMaterial.SenderClassicPublicKey.Value),
            Base64Helpers.Encode(keyMaterial.PqCiphertext),
            Base64Helpers.Encode(keyMaterial.Salt),
            Base64Helpers.Encode(nonce),
            Base64Helpers.Encode(ciphertext),
            Base64Helpers.Encode(tag),
            aadString);
        _trace.Trace(TraceCategories.Envelope, "Hybrid envelope created.");
        _trace.TraceSecret(
            TraceCategories.Envelope,
            TraceEventMessage.FormatSecret("HybridSessionKey", null, "hybrid-session-key"),
            keyMaterial.SessionKey);
        return record;
    }

    /// <summary>Opens a hybrid envelope by deriving the session key and decrypting the payload.</summary>
    /// <param name="envelope">Envelope record to open.</param>
    /// <param name="receiverClassicPrivateKey">Receiver X25519 private key.</param>
    /// <param name="receiverPqPrivateKey">Receiver ML-KEM private key.</param>
    /// <returns>Decrypted payload.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are invalid.</exception>
    /// <exception cref="InvalidOperationException">Thrown when envelope metadata is unsupported.</exception>
    /// <exception cref="CryptographicException">Thrown when decryption fails.</exception>
    /// <remarks>
    /// Why: validates integrity via AES-GCM; any AAD mismatch or tampering fails fast.
    /// </remarks>
    public byte[] Open(
        HybridEnvelopeRecord envelope,
        PrivateKeyBytes receiverClassicPrivateKey,
        byte[] receiverPqPrivateKey)
    {
        var (payload, _) = OpenWithSessionKey(envelope, receiverClassicPrivateKey, receiverPqPrivateKey);
        return payload;
    }

    /// <summary>Opens a hybrid envelope and returns both payload and session key.</summary>
    /// <param name="envelope">Envelope record to open.</param>
    /// <param name="receiverClassicPrivateKey">Receiver X25519 private key.</param>
    /// <param name="receiverPqPrivateKey">Receiver ML-KEM private key.</param>
    /// <returns>Tuple containing payload and session key.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are invalid.</exception>
    /// <exception cref="InvalidOperationException">Thrown when envelope metadata is unsupported.</exception>
    /// <exception cref="CryptographicException">Thrown when decryption fails.</exception>
    /// <remarks>
    /// Why: exposes the session key for workflows that need it (e.g., testing or diagnostics).
    /// </remarks>
    public (byte[] Payload, byte[] SessionKey) OpenWithSessionKey(
        HybridEnvelopeRecord envelope,
        PrivateKeyBytes receiverClassicPrivateKey,
        byte[] receiverPqPrivateKey)
    {
        ValidateEnvelope(envelope);

        if (receiverPqPrivateKey.Length == 0)
        {
            throw new ArgumentException("Receiver post-quantum private key must not be empty.", nameof(receiverPqPrivateKey));
        }

        var senderClassicPublicKey = new PublicKeyBytes(Base64Helpers.Decode(envelope.SenderClassicPublicKeyB64));
        var pqCiphertext = Base64Helpers.Decode(envelope.PqCiphertextB64);
        var salt = Base64Helpers.Decode(envelope.SaltB64);
        var nonce = Base64Helpers.Decode(envelope.NonceB64);
        var ciphertext = Base64Helpers.Decode(envelope.CiphertextB64);
        var tag = Base64Helpers.Decode(envelope.TagB64);
        var aadBytes = Encoding.UTF8.GetBytes(envelope.AadString);

        _trace.Trace(TraceCategories.Envelope, "Opening hybrid envelope.");

        // CRYPTO: receiver recomputes both shared secrets and derives the same session key.
        var ssClassic = _classicAgreement.DeriveSharedSecret(receiverClassicPrivateKey, senderClassicPublicKey);
        var ssPq = _pqKem.Decapsulate(receiverPqPrivateKey, pqCiphertext);
        var ikm = CombineSecrets(ssClassic, ssPq);
        var sessionKey = _hkdf.Expand(ikm, salt, Encoding.UTF8.GetBytes(InfoLabel), 32);
        _trace.TraceSecret(
            TraceCategories.Envelope,
            TraceEventMessage.FormatSecret("HybridSessionKey", null, "hybrid-session-key"),
            sessionKey);

        try
        {
            var payload = _aead.Decrypt(
                sessionKey,
                nonce,
                ciphertext,
                tag,
                aadBytes,
                purpose: "decrypt-envelope-payload",
                aadString: envelope.AadString);
            return (payload, sessionKey);
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException("Hybrid envelope decryption failed.", ex);
        }
    }

    /// <summary>Key material produced during hybrid envelope creation.</summary>
    /// <param name="SessionKey">Derived session key for AES-GCM.</param>
    /// <param name="SenderClassicPublicKey">Sender X25519 public key.</param>
    /// <param name="PqCiphertext">ML-KEM encapsulated ciphertext.</param>
    /// <param name="Salt">HKDF salt.</param>
    public sealed record HybridEnvelopeKeyMaterial(
        byte[] SessionKey,
        PublicKeyBytes SenderClassicPublicKey,
        byte[] PqCiphertext,
        byte[] Salt);

    private static byte[] CombineSecrets(byte[] classic, byte[] pq)
    {
        // CRYPTO: concatenation is safe because HKDF extracts and mixes input material.
        var combined = new byte[classic.Length + pq.Length];
        Buffer.BlockCopy(classic, 0, combined, 0, classic.Length);
        Buffer.BlockCopy(pq, 0, combined, classic.Length, pq.Length);
        return combined;
    }

    private static void ValidateEnvelope(HybridEnvelopeRecord envelope)
    {
        if (envelope.Version != CurrentVersion)
        {
            throw new InvalidOperationException("Unsupported hybrid envelope version.");
        }

        if (!string.Equals(envelope.ClassicAlgId, ClassicAlgId, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Unsupported classic algorithm identifier.");
        }

        if (!string.Equals(envelope.PqAlgId, PqAlgId, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Unsupported post-quantum algorithm identifier.");
        }

        if (!string.Equals(envelope.AeadAlgId, AeadAlgId, StringComparison.Ordinal))
        {
            throw new InvalidOperationException("Unsupported AEAD algorithm identifier.");
        }

        if (string.IsNullOrWhiteSpace(envelope.AadString))
        {
            throw new ArgumentException("AAD string must not be empty.", nameof(envelope));
        }
    }
}
