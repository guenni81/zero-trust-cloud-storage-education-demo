using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Crypto.LocalSecrets;

namespace ZeroTrust.CloudStorage.Demo.Infrastructure;

/// <summary>
/// Cross-platform secret protector using Argon2id-derived keys and AES-GCM.
/// </summary>
/// <remarks>
/// This exists to provide a secure fallback on non-Windows platforms.
/// </remarks>
public sealed class FallbackFilePassphraseProtector : ILocalSecretProtector
{
    private const int CurrentSchemaVersion = 1;
    private readonly string _passphrase;
    private readonly LocalSecretProtectionOptions _options;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true
    };

    /// <summary>
    /// Creates a passphrase-based protector with Argon2id parameters.
    /// </summary>
    /// <remarks>
    /// The passphrase is never stored; only wrapped blobs are persisted.
    /// </remarks>
    public FallbackFilePassphraseProtector(string passphrase, LocalSecretProtectionOptions options, ITraceSink trace)
    {
        if (string.IsNullOrWhiteSpace(passphrase))
        {
            throw new ArgumentException("Passphrase must not be empty.", nameof(passphrase));
        }

        _passphrase = passphrase;
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _trace = trace;
        _aead = new AesGcmAead(trace);
    }

    /// <summary>
    /// Protects a secret using Argon2id + AES-GCM and embeds parameters in JSON.
    /// </summary>
    /// <remarks>
    /// Purpose strings are bound via AAD to avoid swapping ciphertext across contexts.
    /// </remarks>
    public byte[] Protect(byte[] secret, string purpose)
    {
        if (secret.Length == 0)
        {
            throw new ArgumentException("Secret must not be empty.", nameof(secret));
        }

        if (string.IsNullOrWhiteSpace(purpose))
        {
            throw new ArgumentException("Purpose must not be empty.", nameof(purpose));
        }

        var salt = RandomNumberGenerator.GetBytes(_options.SaltLength);
        var key = DeriveKey(salt);
        var aad = Encoding.UTF8.GetBytes(purpose);

        var (nonce, ciphertext, tag) = _aead.Encrypt(
            key,
            secret,
            aad,
            purpose: "protect-local-secret",
            keyId: "local-passphrase-kek",
            aadString: purpose);
        _trace.Trace(TraceCategories.Crypto, "Protected secret with passphrase-derived key.");
        _trace.TraceSecret(
            TraceCategories.Crypto,
            TraceEventMessage.FormatSecret("LocalSecret", null, "protected-secret-plaintext"),
            secret);

        var envelope = new ProtectedSecretEnvelope(
            CurrentSchemaVersion,
            Base64Helpers.Encode(salt),
            Base64Helpers.Encode(nonce),
            Base64Helpers.Encode(ciphertext),
            Base64Helpers.Encode(tag),
            purpose);

        var json = JsonSerializer.Serialize(envelope, SerializerOptions);
        return Encoding.UTF8.GetBytes(json);
    }

    /// <summary>
    /// Unprotects a secret using Argon2id + AES-GCM and the provided purpose.
    /// </summary>
    /// <remarks>
    /// Decryption fails if purpose does not match or if tampering is detected.
    /// </remarks>
    public byte[] Unprotect(byte[] blob, string purpose)
    {
        if (blob.Length == 0)
        {
            throw new ArgumentException("Protected blob must not be empty.", nameof(blob));
        }

        if (string.IsNullOrWhiteSpace(purpose))
        {
            throw new ArgumentException("Purpose must not be empty.", nameof(purpose));
        }

        var json = Encoding.UTF8.GetString(blob);
        var envelope = JsonSerializer.Deserialize<ProtectedSecretEnvelope>(json, SerializerOptions);
        if (envelope is null)
        {
            throw new CryptographicException("Protected blob could not be parsed.");
        }

        if (!string.Equals(envelope.Purpose, purpose, StringComparison.Ordinal))
        {
            throw new CryptographicException("Purpose does not match protected blob.");
        }

        var salt = Base64Helpers.Decode(envelope.SaltB64);
        var nonce = Base64Helpers.Decode(envelope.NonceB64);
        var ciphertext = Base64Helpers.Decode(envelope.CiphertextB64);
        var tag = Base64Helpers.Decode(envelope.TagB64);
        var aad = Encoding.UTF8.GetBytes(purpose);

        var key = DeriveKey(salt);
        var secret = _aead.Decrypt(
            key,
            nonce,
            ciphertext,
            tag,
            aad,
            purpose: "unprotect-local-secret",
            keyId: "local-passphrase-kek",
            aadString: purpose);
        _trace.Trace(TraceCategories.Crypto, "Unprotected secret with passphrase-derived key.");
        _trace.TraceSecret(
            TraceCategories.Crypto,
            TraceEventMessage.FormatSecret("LocalSecret", null, "unprotected-secret"),
            secret);
        return secret;
    }

    private byte[] DeriveKey(byte[] salt)
    {
        var builder = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithSalt(salt)
            .WithIterations(_options.Iterations)
            .WithMemoryAsKB(_options.MemoryKb)
            .WithParallelism(_options.Parallelism);

        var generator = new Argon2BytesGenerator();
        generator.Init(builder.Build());

        var key = new byte[32];
        generator.GenerateBytes(Encoding.UTF8.GetBytes(_passphrase), key);
        return key;
    }

    private sealed record ProtectedSecretEnvelope(
        [property: JsonPropertyName("schema_version")] int SchemaVersion,
        [property: JsonPropertyName("salt_b64")] string SaltB64,
        [property: JsonPropertyName("nonce_b64")] string NonceB64,
        [property: JsonPropertyName("ciphertext_b64")] string CiphertextB64,
        [property: JsonPropertyName("tag_b64")] string TagB64,
        [property: JsonPropertyName("purpose")] string Purpose);
}
