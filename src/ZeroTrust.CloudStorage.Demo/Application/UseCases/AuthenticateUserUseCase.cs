using System.Security.Cryptography;
using System.Text;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Authenticates a user by decrypting the wrapped UAK with a password-derived KEK.</summary>
public sealed class AuthenticateUserUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    public AuthenticateUserUseCase(IMetadataStore metadataStore, AesGcmAead aead, ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _aead = aead;
        _trace = trace;
    }

    public async Task<(string KeyId, byte[] UserAccessKey)> ExecuteAsync(
        UserId userId,
        string password,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            throw new ArgumentException("Password must not be empty.", nameof(password));
        }

        var user = await _metadataStore.GetUserAsync(userId, cancellationToken);
        if (user.WrappedUak is null || user.WrappedUak.IsEmpty())
        {
            throw new InvalidOperationException("User access key material is missing.");
        }

        var kek = UserPasswordKdf.DeriveKey(password, user.PasswordKdfParams);
        var aad = Encoding.UTF8.GetBytes(user.WrappedUak.AadString);

        try
        {
            var nonce = Base64Helpers.Decode(user.WrappedUak.NonceB64);
            var ciphertext = Base64Helpers.Decode(user.WrappedUak.CtB64);
            var tag = Base64Helpers.Decode(user.WrappedUak.TagB64);
            var uak = _aead.Decrypt(
                kek,
                nonce,
                ciphertext,
                tag,
                aad,
                purpose: "unwrap-uak",
                keyId: $"kek-user:{userId.Value}",
                targetKeyId: user.WrappedUak.KeyId,
                aadString: user.WrappedUak.AadString);
            _trace.Trace(TraceCategories.Keys, $"Authenticated user '{userId}'.");
            return (user.WrappedUak.KeyId, uak);
        }
        catch (CryptographicException)
        {
            throw new InvalidOperationException("Invalid password for user authentication.");
        }
    }
}
