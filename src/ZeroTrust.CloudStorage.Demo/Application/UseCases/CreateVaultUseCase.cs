using System.Security.Cryptography;
using System.Text;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Creates a vault and wraps its key under the tenant root key.</summary>
/// <remarks>
/// This establishes per-vault key isolation without re-encrypting existing data.
/// </remarks>
public sealed class CreateVaultUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the vault creation use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to decouple storage and crypto choices.
    /// </remarks>
    public CreateVaultUseCase(
        IMetadataStore metadataStore,
        AesGcmAead aead,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _aead = aead;
        _trace = trace;
    }

    /// <summary>
    /// Generates a vault key, wraps it under the TRK, and stores the vault record.
    /// </summary>
    /// <remarks>
    /// Vault keys are wrapped to enable fast key rotation and crypto-erasure.
    /// </remarks>
    public async Task<VaultRecord> ExecuteAsync(
        TenantId tenantId,
        VaultId vaultId,
        UserId userId,
        byte[] userAccessKey,
        CancellationToken cancellationToken)
    {
        _ = await _metadataStore.GetTenantAsync(tenantId, cancellationToken);
        _ = await _metadataStore.GetUserAsync(userId, cancellationToken);
        var grant = await _metadataStore.GetTenantGrantAsync(tenantId, userId, cancellationToken);
        var tenantRootKey = TenantGrantCrypto.UnwrapTrk(_aead, _trace, grant, userAccessKey);
        var trkId = grant.WrappedTrk.KeyId;

        var vaultKey = RandomNumberGenerator.GetBytes(32);
        var vaultKeyId = $"vaultkey-{Guid.NewGuid():N}";
        var aadString = $"vault-key|tenant={tenantId}|vault={vaultId}|keyId={vaultKeyId}";

        var wrapped = WrapKey(tenantRootKey, trkId, vaultKey, vaultKeyId, aadString);

        var record = new VaultRecord(
            tenantId,
            vaultId,
            vaultKeyId,
            wrapped,
            DateTimeOffset.UtcNow,
            VaultStatus.Active);

        await _metadataStore.CreateVaultAsync(record, cancellationToken);
        await _metadataStore.CreateVaultGrantAsync(new VaultGrant(tenantId, vaultId, userId), cancellationToken);
        _trace.Trace(TraceCategories.Keys, $"Vault '{vaultId}' created for tenant '{tenantId}'.");
        return record;
    }

    private WrappedKeyBlob WrapKey(byte[] kek, string wrappingKeyId, byte[] keyToWrap, string keyId, string aadString)
    {
        var aad = Encoding.UTF8.GetBytes(aadString);
        var (nonce, ciphertext, tag) = _aead.Encrypt(
            kek,
            keyToWrap,
            aad,
            purpose: "wrap-vault-key",
            keyId: wrappingKeyId,
            targetKeyId: keyId,
            aadString: aadString);
        _trace.Trace(TraceCategories.Keys, $"Wrapped key '{keyId}'.");
        _trace.TraceSecret(
            TraceCategories.Keys,
            TraceEventMessage.FormatSecret("VaultKey", keyId, "wrapped-key-plaintext"),
            keyToWrap);

        return new WrappedKeyBlob(
            keyId,
            AeadAlgorithmId.Aes256Gcm,
            Base64Helpers.Encode(nonce),
            Base64Helpers.Encode(ciphertext),
            Base64Helpers.Encode(tag),
            aadString);
    }
}
