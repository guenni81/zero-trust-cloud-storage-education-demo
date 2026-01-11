using System.Security.Cryptography;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;

namespace ZeroTrust.CloudStorage.Demo.Crypto;

/// <summary>
/// AES-GCM helper used by the Crypto layer to provide authenticated encryption with explicit parameters.
/// </summary>
/// <remarks>
/// Architecture: Crypto. This wrapper centralizes AEAD validation and tracing so every caller
/// uses consistent nonce and tag sizes. Invariants: callers must never reuse a nonce with the same key,
/// and must supply the correct associated data (AAD) to prevent context confusion.
/// </remarks>
public sealed class AesGcmAead
{
    /// <summary>Standard AES-GCM nonce size in bytes.</summary>
    /// <remarks>// CRYPTO: 96-bit nonces are required for AES-GCM security bounds.</remarks>
    public const int NonceLength = 12;
    /// <summary>Standard AES-GCM tag size in bytes.</summary>
    /// <remarks>// CRYPTO: 128-bit tags provide full GCM authenticity strength.</remarks>
    public const int TagLength = 16;

    private readonly ITraceSink _trace;

    /// <summary>Initializes the AEAD helper with a trace sink.</summary>
    /// <param name="trace">Tracing sink for crypto diagnostics.</param>
    public AesGcmAead(ITraceSink trace)
    {
        _trace = trace;
    }

    /// <summary>Encrypts plaintext using a randomly generated nonce and caller-provided AAD.</summary>
    /// <param name="key">The AES-GCM key (16/24/32 bytes).</param>
    /// <param name="plaintext">Plaintext to encrypt.</param>
    /// <param name="associatedData">AAD binding the ciphertext to its context.</param>
    /// <param name="purpose">Optional trace purpose label for explainability.</param>
    /// <param name="keyId">Optional identifier for the wrapping key.</param>
    /// <param name="targetKeyId">Optional identifier for the wrapped key.</param>
    /// <param name="aadString">Optional human-readable AAD string for tracing.</param>
    /// <returns>Tuple containing nonce, ciphertext, and tag.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are invalid.</exception>
    /// <remarks>
    /// Why: centralizes encryption so all callers use consistent parameters.
    /// // CRYPTO: nonce reuse with the same key is catastrophic (breaks confidentiality and integrity).
    /// </remarks>
    public (byte[] Nonce, byte[] Ciphertext, byte[] Tag) Encrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData,
        string? purpose = null,
        string? keyId = null,
        string? targetKeyId = null,
        string? aadString = null)
    {
        ValidateKey(key);
        if (plaintext.IsEmpty)
        {
            throw new ArgumentException("Plaintext must not be empty.", nameof(plaintext));
        }

        // CRYPTO: Nonce is generated here to keep nonce creation centralized and consistent.
        var nonce = new byte[NonceLength];
        RandomNumberGenerator.Fill(nonce);
        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagLength];

        using var aes = new AesGcm(key, TagLength);
        // CRYPTO: AAD binds external context (tenant/vault/snapshot/etc.) to the ciphertext.
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

        var nonceB64 = Convert.ToBase64String(nonce);
        var aadB64 = Convert.ToBase64String(associatedData.ToArray());
        var tagB64 = Convert.ToBase64String(tag);
        var combined = new byte[ciphertext.Length + tag.Length];
        Buffer.BlockCopy(ciphertext, 0, combined, 0, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, combined, ciphertext.Length, tag.Length);
        var cipherHash = Sha256Helpers.HashHex(combined);
        var encryptData = new Dictionary<string, object?>
        {
            ["alg"] = "AES-256-GCM",
            ["purpose"] = purpose,
            ["keyId"] = keyId,
            ["targetKeyId"] = targetKeyId,
            ["aadString"] = aadString,
            ["nonceB64"] = nonceB64,
            ["aadB64"] = aadB64,
            ["ptLen"] = plaintext.Length,
            ["ctLen"] = ciphertext.Length,
            ["tagB64"] = tagB64,
            ["ciphertextHash"] = cipherHash
        };
        _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("AeadEncrypt", encryptData));
        _trace.TraceSecret(
            TraceCategories.Crypto,
            TraceEventMessage.FormatSecret("AeadKey", keyId ?? string.Empty, "aes-gcm-key"),
            key.ToArray());

        return (nonce, ciphertext, tag);
    }

    /// <summary>Encrypts plaintext using a caller-provided nonce and AAD.</summary>
    /// <param name="key">The AES-GCM key (16/24/32 bytes).</param>
    /// <param name="nonce">Unique per-key nonce, supplied by the caller.</param>
    /// <param name="plaintext">Plaintext to encrypt.</param>
    /// <param name="associatedData">AAD binding the ciphertext to its context.</param>
    /// <param name="purpose">Optional trace purpose label for explainability.</param>
    /// <param name="keyId">Optional identifier for the wrapping key.</param>
    /// <param name="targetKeyId">Optional identifier for the wrapped key.</param>
    /// <param name="aadString">Optional human-readable AAD string for tracing.</param>
    /// <returns>Tuple containing ciphertext and tag.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are invalid.</exception>
    /// <remarks>
    /// Why: used for deterministic nonce derivation schemes (e.g., per-block base nonce + chunk index).
    /// // CRYPTO: the caller must ensure nonce uniqueness for the given key.
    /// </remarks>
    public (byte[] Ciphertext, byte[] Tag) EncryptWithNonce(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> plaintext,
        ReadOnlySpan<byte> associatedData,
        string? purpose = null,
        string? keyId = null,
        string? targetKeyId = null,
        string? aadString = null)
    {
        ValidateKey(key);
        ValidateNonce(nonce);

        if (plaintext.IsEmpty)
        {
            throw new ArgumentException("Plaintext must not be empty.", nameof(plaintext));
        }

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagLength];

        using var aes = new AesGcm(key, TagLength);
        // CRYPTO: The caller is responsible for nonce uniqueness for the given key.
        aes.Encrypt(nonce, plaintext, ciphertext, tag, associatedData);

        var nonceB64 = Convert.ToBase64String(nonce.ToArray());
        var aadB64 = Convert.ToBase64String(associatedData.ToArray());
        var tagB64 = Convert.ToBase64String(tag);
        var combined = new byte[ciphertext.Length + tag.Length];
        Buffer.BlockCopy(ciphertext, 0, combined, 0, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, combined, ciphertext.Length, tag.Length);
        var cipherHash = Sha256Helpers.HashHex(combined);
        var encryptData = new Dictionary<string, object?>
        {
            ["alg"] = "AES-256-GCM",
            ["purpose"] = purpose,
            ["keyId"] = keyId,
            ["targetKeyId"] = targetKeyId,
            ["aadString"] = aadString,
            ["nonceB64"] = nonceB64,
            ["aadB64"] = aadB64,
            ["ptLen"] = plaintext.Length,
            ["ctLen"] = ciphertext.Length,
            ["tagB64"] = tagB64,
            ["ciphertextHash"] = cipherHash
        };
        _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("AeadEncrypt", encryptData));
        _trace.TraceSecret(
            TraceCategories.Crypto,
            TraceEventMessage.FormatSecret("AeadKey", keyId ?? string.Empty, "aes-gcm-key"),
            key.ToArray());

        return (ciphertext, tag);
    }

    /// <summary>Decrypts ciphertext using a caller-provided nonce and AAD.</summary>
    /// <param name="key">The AES-GCM key (16/24/32 bytes).</param>
    /// <param name="nonce">The nonce used during encryption.</param>
    /// <param name="ciphertext">Ciphertext to decrypt.</param>
    /// <param name="tag">GCM authentication tag.</param>
    /// <param name="associatedData">AAD that must match encryption.</param>
    /// <param name="purpose">Optional trace purpose label for explainability.</param>
    /// <param name="keyId">Optional identifier for the wrapping key.</param>
    /// <param name="targetKeyId">Optional identifier for the wrapped key.</param>
    /// <param name="aadString">Optional human-readable AAD string for tracing.</param>
    /// <returns>Decrypted plaintext.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are invalid.</exception>
    /// <exception cref="CryptographicException">Thrown when authentication fails.</exception>
    /// <remarks>
    /// Why: centralized decryption with strict checks to fail fast on tampering or mismatched AAD.
    /// </remarks>
    public byte[] Decrypt(
        ReadOnlySpan<byte> key,
        ReadOnlySpan<byte> nonce,
        ReadOnlySpan<byte> ciphertext,
        ReadOnlySpan<byte> tag,
        ReadOnlySpan<byte> associatedData,
        string? purpose = null,
        string? keyId = null,
        string? targetKeyId = null,
        string? aadString = null)
    {
        ValidateKey(key);
        ValidateNonce(nonce);
        ValidateTag(tag);

        if (ciphertext.IsEmpty)
        {
            throw new ArgumentException("Ciphertext must not be empty.", nameof(ciphertext));
        }

        var nonceB64 = Convert.ToBase64String(nonce.ToArray());
        var aadB64 = Convert.ToBase64String(associatedData.ToArray());
        var tagB64 = Convert.ToBase64String(tag.ToArray());
        var decryptData = new Dictionary<string, object?>
        {
            ["alg"] = "AES-256-GCM",
            ["purpose"] = purpose,
            ["keyId"] = keyId,
            ["targetKeyId"] = targetKeyId,
            ["aadString"] = aadString,
            ["nonceB64"] = nonceB64,
            ["aadB64"] = aadB64,
            ["ctLen"] = ciphertext.Length,
            ["tagB64"] = tagB64
        };
        _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("AeadDecrypt", decryptData));

        var plaintext = new byte[ciphertext.Length];

        try
        {
            using var aes = new AesGcm(key, TagLength);
            // CRYPTO: authentication failure means ciphertext or AAD was modified.
            aes.Decrypt(nonce, ciphertext, tag, plaintext, associatedData);
            _trace.TraceSecret(
                TraceCategories.Crypto,
                TraceEventMessage.FormatSecret("AeadKey", keyId ?? string.Empty, "aes-gcm-key"),
                key.ToArray());
            return plaintext;
        }
        catch (CryptographicException ex)
        {
            throw new CryptographicException("AES-GCM decryption failed.", ex);
        }
    }

    private static void ValidateKey(ReadOnlySpan<byte> key)
    {
        if (key.IsEmpty)
        {
            throw new ArgumentException("Key must not be empty.", nameof(key));
        }

        if (key.Length is not (16 or 24 or 32))
        {
            throw new ArgumentException("Key length must be 16, 24, or 32 bytes.", nameof(key));
        }
    }

    private static void ValidateNonce(ReadOnlySpan<byte> nonce)
    {
        if (nonce.Length != NonceLength)
        {
            throw new ArgumentException($"Nonce must be {NonceLength} bytes.", nameof(nonce));
        }
    }

    private static void ValidateTag(ReadOnlySpan<byte> tag)
    {
        if (tag.Length != TagLength)
        {
            throw new ArgumentException($"Tag must be {TagLength} bytes.", nameof(tag));
        }
    }
}
