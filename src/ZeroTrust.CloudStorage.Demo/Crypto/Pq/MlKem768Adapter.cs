using System.Security.Cryptography;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;

namespace ZeroTrust.CloudStorage.Demo.Crypto.Pq;

/// <summary>ML-KEM-768 adapter using BouncyCastle 2.6.2 APIs.</summary>
/// <remarks>
/// Architecture: Crypto. Provides post-quantum KEM support for the hybrid enrollment envelope.
/// Invariants: uses the ML-KEM-768 parameter set; inputs/outputs must match those sizes.
/// </remarks>
public sealed class MlKem768Adapter : IMlKem
{
    private readonly ITraceSink _trace;

    /// <summary>Initializes the adapter with a trace sink.</summary>
    /// <param name="trace">Tracing sink for crypto diagnostics.</param>
    public MlKem768Adapter(ITraceSink trace)
    {
        _trace = trace;
    }

    /// <summary>Algorithm identifier for this adapter.</summary>
    public string AlgId => "mlkem768";

    /// <summary>Generates an ML-KEM-768 keypair.</summary>
    /// <returns>Tuple containing public key and private key.</returns>
    /// <exception cref="CryptographicException">Thrown when key generation fails.</exception>
    /// <remarks>
    /// Why: encapsulates BouncyCastle usage in one place for upgrade safety.
    /// </remarks>
    public (byte[] PublicKey, byte[] PrivateKey) GenerateKeyPair()
    {
        try
        {
            // CRYPTO: BouncyCastle ML-KEM key generation for the fixed parameter set.
            var random = new SecureRandom();
            var parameters = MLKemParameters.ml_kem_768;
            var generator = new MLKemKeyPairGenerator();
            generator.Init(new MLKemKeyGenerationParameters(random, parameters));

            AsymmetricCipherKeyPair keyPair = generator.GenerateKeyPair();
            var publicKey = (MLKemPublicKeyParameters)keyPair.Public;
            var privateKey = (MLKemPrivateKeyParameters)keyPair.Private;
            var publicBytes = publicKey.GetEncoded();
            var privateBytes = privateKey.GetEncoded();
            var keyId = Sha256Helpers.HashHex(publicBytes);
            var publicKeyB64 = Convert.ToBase64String(publicBytes);

            var keygenData = new Dictionary<string, object?>
            {
                ["algorithm"] = "ML-KEM-768",
                ["keyId"] = keyId,
                ["publicKeyB64"] = publicKeyB64
            };
            _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("KeyGen", keygenData));
            _trace.TraceSecret(
                TraceCategories.Crypto,
                TraceEventMessage.FormatSecret("MlKemPrivateKey", null, "mlkem-private-key"),
                privateBytes);
            return (publicBytes, privateBytes);
        }
        catch (Exception ex) when (ex is CryptographicException or InvalidOperationException)
        {
            throw new CryptographicException("ML-KEM-768 key generation failed.", ex);
        }
    }

    /// <summary>Encapsulates a shared secret to an ML-KEM public key.</summary>
    /// <param name="publicKey">Recipient public key.</param>
    /// <returns>Ciphertext and shared secret.</returns>
    /// <exception cref="ArgumentException">Thrown when the public key is empty.</exception>
    /// <exception cref="CryptographicException">Thrown when encapsulation fails.</exception>
    /// <remarks>
    /// Why: ciphertext travels with the envelope so the recipient can decapsulate.
    /// </remarks>
    public (byte[] Ciphertext, byte[] SharedSecret) Encapsulate(byte[] publicKey)
    {
        if (publicKey.Length == 0)
        {
            throw new ArgumentException("Public key must not be empty.", nameof(publicKey));
        }

        try
        {
            // CRYPTO: BouncyCastle ML-KEM encapsulation produces ciphertext + shared secret.
            var parameters = MLKemParameters.ml_kem_768;
            var publicKeyParameters = MLKemPublicKeyParameters.FromEncoding(parameters, publicKey);
            var encapsulator = new MLKemEncapsulator(parameters);
            encapsulator.Init(publicKeyParameters);

            var ciphertext = new byte[encapsulator.EncapsulationLength];
            var sharedSecret = new byte[encapsulator.SecretLength];
            encapsulator.Encapsulate(ciphertext, sharedSecret);

            _trace.Trace(TraceCategories.Crypto, "Encapsulated ML-KEM-768 shared secret.");
            _trace.TraceSecret(
                TraceCategories.Crypto,
                TraceEventMessage.FormatSecret("MlKemSharedSecret", null, "mlkem-shared-secret"),
                sharedSecret);
            return (ciphertext, sharedSecret);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or InvalidOperationException)
        {
            throw new CryptographicException("ML-KEM-768 encapsulation failed.", ex);
        }
    }

    /// <summary>Decapsulates a shared secret from an ML-KEM ciphertext.</summary>
    /// <param name="privateKey">Recipient private key.</param>
    /// <param name="ciphertext">Ciphertext produced by encapsulation.</param>
    /// <returns>Shared secret.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are empty.</exception>
    /// <exception cref="CryptographicException">Thrown when decapsulation fails.</exception>
    /// <remarks>
    /// Why: recipient recovers the post-quantum shared secret for hybrid key derivation.
    /// </remarks>
    public byte[] Decapsulate(byte[] privateKey, byte[] ciphertext)
    {
        if (privateKey.Length == 0)
        {
            throw new ArgumentException("Private key must not be empty.", nameof(privateKey));
        }

        if (ciphertext.Length == 0)
        {
            throw new ArgumentException("Ciphertext must not be empty.", nameof(ciphertext));
        }

        try
        {
            // CRYPTO: BouncyCastle ML-KEM decapsulation mirrors encapsulation.
            var parameters = MLKemParameters.ml_kem_768;
            var privateKeyParameters = MLKemPrivateKeyParameters.FromEncoding(parameters, privateKey);
            var decapsulator = new MLKemDecapsulator(parameters);
            decapsulator.Init(privateKeyParameters);

            var sharedSecret = new byte[decapsulator.SecretLength];
            decapsulator.Decapsulate(ciphertext, sharedSecret);
            _trace.Trace(TraceCategories.Crypto, "Decapsulated ML-KEM-768 shared secret.");
            _trace.TraceSecret(
                TraceCategories.Crypto,
                TraceEventMessage.FormatSecret("MlKemSharedSecret", null, "mlkem-shared-secret"),
                sharedSecret);
            return sharedSecret;
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException or InvalidOperationException)
        {
            throw new CryptographicException("ML-KEM-768 decapsulation failed.", ex);
        }
    }
}
