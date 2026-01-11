using System.Security.Cryptography;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Crypto.LocalSecrets;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Creates a user identity with a password-wrapped user access key.</summary>
/// <remarks>
/// The UAK is the key used to wrap tenant and vault grants for the user.
/// </remarks>
public sealed class CreateUserUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the user onboarding use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to keep storage and key handling replaceable.
    /// </remarks>
    public CreateUserUseCase(
        IMetadataStore metadataStore,
        AesGcmAead aead,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _aead = aead;
        _trace = trace;
    }

    /// <summary>
/// Creates a user record and stores a password-wrapped UAK.
    /// </summary>
    /// <remarks>
/// The server only stores a wrapped UAK; plaintext UAK and KEK remain client-side.
    /// </remarks>
    public async Task<UserRecord> ExecuteAsync(
        UserId userId,
        string displayName,
        string password,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(displayName))
        {
            throw new ArgumentException("Display name must not be empty.", nameof(displayName));
        }

        var userAccessKey = RandomNumberGenerator.GetBytes(32);
        var keyId = $"uak-{Guid.NewGuid():N}";
        var kdfParams = CreateKdfParams();
        var kek = UserPasswordKdf.DeriveKey(password, kdfParams);
        var wrappedUak = WrapUak(userAccessKey, userId, keyId, kek);
        var record = new UserRecord(userId, displayName, DateTimeOffset.UtcNow, kdfParams, wrappedUak);

        await _metadataStore.CreateUserAsync(record, cancellationToken);

        _trace.Trace(TraceCategories.Keys, $"User '{userId}' created with UAK '{keyId}'.");
        return record;
    }

    private static PasswordKdfParams CreateKdfParams()
    {
        var options = LocalSecretProtectionOptions.Default;
        var salt = RandomNumberGenerator.GetBytes(options.SaltLength);
        return new PasswordKdfParams(
            options.MemoryKb,
            options.Iterations,
            options.Parallelism,
            Base64Helpers.Encode(salt));
    }

    private WrappedKeyBlob WrapUak(byte[] userAccessKey, UserId userId, string keyId, byte[] kek)
    {
        var aadString = $"user-access-key|user={userId}|keyId={keyId}";
        var aad = System.Text.Encoding.UTF8.GetBytes(aadString);
        var (nonce, ciphertext, tag) = _aead.Encrypt(
            kek,
            userAccessKey,
            aad,
            purpose: "wrap-uak",
            keyId: $"kek-user:{userId.Value}",
            targetKeyId: keyId,
            aadString: aadString);
        _trace.Trace(TraceCategories.Keys, $"Wrapped user access key '{keyId}' with password-derived KEK.");

        return new WrappedKeyBlob(
            keyId,
            AeadAlgorithmId.Aes256Gcm,
            Base64Helpers.Encode(nonce),
            Base64Helpers.Encode(ciphertext),
            Base64Helpers.Encode(tag),
            aadString);
    }
}
