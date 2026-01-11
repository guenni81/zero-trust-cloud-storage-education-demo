using System.Security.Cryptography;
using NSec.Cryptography;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;

namespace ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;

/// <summary>X25519 key agreement adapter using NSec.</summary>
/// <remarks>
/// Architecture: Crypto. Provides classical ECDH for hybrid key agreements and keeps NSec
/// usage localized. Invariants: keys are raw X25519 keys and must be used only for agreement,
/// not for signing.
/// </remarks>
public sealed class X25519KeyAgreement
{
    private static readonly KeyAgreementAlgorithm Algorithm = KeyAgreementAlgorithm.X25519;
    private readonly ITraceSink _trace;

    /// <summary>Initializes the key agreement helper with a trace sink.</summary>
    /// <param name="trace">Tracing sink for crypto diagnostics.</param>
    public X25519KeyAgreement(ITraceSink trace)
    {
        _trace = trace;
    }

    /// <summary>Generates an X25519 keypair.</summary>
    /// <returns>Tuple containing public and private keys.</returns>
    /// <exception cref="CryptographicException">Thrown when key generation fails.</exception>
    /// <remarks>
    /// Why: used for device enrollment and session establishment in the demo architecture.
    /// </remarks>
    public (PublicKeyBytes PublicKey, PrivateKeyBytes PrivateKey) GenerateKeyPair()
    {
        // CRYPTO: NSec key creation for X25519.
        using var key = new Key(Algorithm, new KeyCreationParameters
        {
            ExportPolicy = KeyExportPolicies.AllowPlaintextExport
        });

        var publicKey = key.PublicKey.Export(KeyBlobFormat.RawPublicKey);
        var privateKey = key.Export(KeyBlobFormat.RawPrivateKey);
        var keyId = Sha256Helpers.HashHex(publicKey);
        var publicKeyB64 = Convert.ToBase64String(publicKey);

        var keygenData = new Dictionary<string, object?>
        {
            ["algorithm"] = "X25519",
            ["keyId"] = keyId,
            ["publicKeyB64"] = publicKeyB64
        };
        _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("KeyGen", keygenData));
        _trace.TraceSecret(
            TraceCategories.Crypto,
            TraceEventMessage.FormatSecret("X25519PrivateKey", null, "x25519-private-key"),
            privateKey);
        return (new PublicKeyBytes(publicKey), new PrivateKeyBytes(privateKey));
    }

    /// <summary>Derives a shared secret with a peer public key.</summary>
    /// <param name="privateKey">Local private key.</param>
    /// <param name="peerPublicKey">Peer public key.</param>
    /// <returns>Raw shared secret bytes.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are empty.</exception>
    /// <exception cref="CryptographicException">Thrown when agreement fails.</exception>
    /// <remarks>
    /// Why: returns raw shared secret bytes for further key derivation (e.g., HKDF).
    /// // CRYPTO: shared secret must be mixed with HKDF before use as an AEAD key.
    /// </remarks>
    public byte[] DeriveSharedSecret(PrivateKeyBytes privateKey, PublicKeyBytes peerPublicKey)
    {
        if (privateKey.Value.Length == 0)
        {
            throw new ArgumentException("Private key must not be empty.", nameof(privateKey));
        }

        if (peerPublicKey.Value.Length == 0)
        {
            throw new ArgumentException("Peer public key must not be empty.", nameof(peerPublicKey));
        }

        try
        {
            // CRYPTO: NSec key import for X25519 agreement.
            using var key = Key.Import(
                Algorithm,
                privateKey.Value,
                KeyBlobFormat.RawPrivateKey,
                new KeyCreationParameters
                {
                    ExportPolicy = KeyExportPolicies.AllowPlaintextExport
                });
            var publicKey = NSec.Cryptography.PublicKey.Import(Algorithm, peerPublicKey.Value, KeyBlobFormat.RawPublicKey);
            using var sharedSecret = Algorithm.Agree(
                key,
                publicKey,
                new SharedSecretCreationParameters
                {
                    ExportPolicy = KeyExportPolicies.AllowPlaintextExport
                });
            if (sharedSecret is null)
            {
                throw new CryptographicException("X25519 shared secret agreement returned null.");
            }

            var secret = sharedSecret.Export(SharedSecretBlobFormat.RawSharedSecret);
            _trace.Trace(TraceCategories.Crypto, "Derived X25519 shared secret.");
            _trace.TraceSecret(
                TraceCategories.Crypto,
                TraceEventMessage.FormatSecret("X25519SharedSecret", null, "x25519-shared-secret"),
                secret);
            return secret;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new CryptographicException("X25519 key agreement failed.", ex);
        }
    }
}
