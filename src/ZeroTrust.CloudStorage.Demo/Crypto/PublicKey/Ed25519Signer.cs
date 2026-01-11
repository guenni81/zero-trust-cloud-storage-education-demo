using System.Security.Cryptography;
using NSec.Cryptography;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;

namespace ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;

/// <summary>Ed25519 signing adapter using NSec.</summary>
/// <remarks>
/// Architecture: Crypto. Decouples signature operations from NSec provider details.
/// Invariants: keys are Ed25519 keys and must not be reused for key agreement.
/// </remarks>
public sealed class Ed25519Signer
{
    private static readonly SignatureAlgorithm Algorithm = SignatureAlgorithm.Ed25519;
    private readonly ITraceSink _trace;

    /// <summary>Initializes the signer with a trace sink.</summary>
    /// <param name="trace">Tracing sink for crypto diagnostics.</param>
    public Ed25519Signer(ITraceSink trace)
    {
        _trace = trace;
    }

    /// <summary>Generates an Ed25519 keypair.</summary>
    /// <returns>Tuple containing public and private keys.</returns>
    /// <exception cref="CryptographicException">Thrown when key generation fails.</exception>
    /// <remarks>
    /// Why: provides signature keys without exposing NSec primitives to callers.
    /// </remarks>
    public (PublicKeyBytes PublicKey, PrivateKeyBytes PrivateKey) GenerateKeyPair()
    {
        // CRYPTO: NSec key creation for Ed25519.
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
            ["algorithm"] = "Ed25519",
            ["keyId"] = keyId,
            ["publicKeyB64"] = publicKeyB64
        };
        _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("KeyGen", keygenData));
        _trace.TraceSecret(
            TraceCategories.Crypto,
            TraceEventMessage.FormatSecret("Ed25519PrivateKey", null, "ed25519-private-key"),
            privateKey);
        return (new PublicKeyBytes(publicKey), new PrivateKeyBytes(privateKey));
    }

    /// <summary>Signs data with the provided private key.</summary>
    /// <param name="privateKey">Signing private key.</param>
    /// <param name="data">Data to sign.</param>
    /// <returns>Signature bytes.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are invalid.</exception>
    /// <exception cref="CryptographicException">Thrown when signing fails.</exception>
    /// <remarks>
    /// Why: signature generation uses NSec's Ed25519 implementation.
    /// </remarks>
    public byte[] Sign(PrivateKeyBytes privateKey, ReadOnlySpan<byte> data)
    {
        if (privateKey.Value.Length == 0)
        {
            throw new ArgumentException("Private key must not be empty.", nameof(privateKey));
        }

        if (data.IsEmpty)
        {
            throw new ArgumentException("Data to sign must not be empty.", nameof(data));
        }

        try
        {
            // CRYPTO: NSec key import for Ed25519.
            using var key = Key.Import(Algorithm, privateKey.Value, KeyBlobFormat.RawPrivateKey);
            var signature = Algorithm.Sign(key, data.ToArray());
            _trace.Trace(TraceCategories.Crypto, "Created Ed25519 signature.");
            _trace.TraceSecret(
                TraceCategories.Crypto,
                TraceEventMessage.FormatSecret("Ed25519Signature", null, "ed25519-signature"),
                signature);
            return signature;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new CryptographicException("Ed25519 signing failed.", ex);
        }
    }

    /// <summary>Verifies a signature for the given data.</summary>
    /// <param name="publicKey">Signing public key.</param>
    /// <param name="data">Signed data.</param>
    /// <param name="signature">Signature to verify.</param>
    /// <returns>True if signature is valid.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are invalid.</exception>
    /// <exception cref="CryptographicException">Thrown when verification fails.</exception>
    /// <remarks>
    /// Why: validates authenticity without exposing low-level NSec APIs.
    /// </remarks>
    public bool Verify(PublicKeyBytes publicKey, ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
    {
        if (publicKey.Value.Length == 0)
        {
            throw new ArgumentException("Public key must not be empty.", nameof(publicKey));
        }

        if (data.IsEmpty)
        {
            throw new ArgumentException("Data to verify must not be empty.", nameof(data));
        }

        if (signature.IsEmpty)
        {
            throw new ArgumentException("Signature must not be empty.", nameof(signature));
        }

        try
        {
            // CRYPTO: NSec public key import for Ed25519.
            var key = NSec.Cryptography.PublicKey.Import(Algorithm, publicKey.Value, KeyBlobFormat.RawPublicKey);
            var verified = Algorithm.Verify(key, data.ToArray(), signature.ToArray());
            _trace.Trace(TraceCategories.Crypto, $"Verified Ed25519 signature (valid={verified}).");
            return verified;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new CryptographicException("Ed25519 verification failed.", ex);
        }
    }
}
