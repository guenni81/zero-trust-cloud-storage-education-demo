using System.Security.Cryptography;
using System.Text;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Removes a user from a tenant and rotates the tenant root key.</summary>
/// <remarks>
/// TRK rotation ensures offboarded users cannot decrypt future data.
/// </remarks>
public sealed class RemoveUserFromTenantUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the offboarding use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to keep rotation and grant updates testable.
    /// </remarks>
    public RemoveUserFromTenantUseCase(
        IMetadataStore metadataStore,
        AesGcmAead aead,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _aead = aead;
        _trace = trace;
    }

    /// <summary>
    /// Offboards a user by rotating TRK and rewrapping all dependent keys.
    /// </summary>
    /// <remarks>
    /// This is the core zero-trust offboarding step; data stays encrypted but keys change.
    /// </remarks>
    public async Task ExecuteAsync(
        TenantId tenantId,
        UserId removedUserId,
        UserId grantingUserId,
        byte[] grantingUserAccessKey,
        IReadOnlyDictionary<UserId, UserAccessKeyMaterial> remainingUserKeys,
        CancellationToken cancellationToken)
    {
        _ = await _metadataStore.GetTenantAsync(tenantId, cancellationToken);
        _ = await _metadataStore.GetUserAsync(removedUserId, cancellationToken);

        _trace.Trace(TraceCategories.Offboarding, $"Starting offboarding for user '{removedUserId}'.");

        var memberships = await _metadataStore.ListTenantMembershipsAsync(tenantId, cancellationToken);
        if (memberships.All(m => m.UserId != removedUserId))
        {
            throw new MetadataNotFoundException("User is not a member of the tenant.");
        }

        var grantingGrant = await _metadataStore.GetTenantGrantAsync(tenantId, grantingUserId, cancellationToken);
        var oldTrkId = grantingGrant.WrappedTrk.KeyId;
        var oldTrk = TenantGrantCrypto.UnwrapTrk(_aead, _trace, grantingGrant, grantingUserAccessKey);
        var oldTrkData = new Dictionary<string, object?>
        {
            ["oldTrkId"] = oldTrkId
        };
        _trace.Trace(TraceCategories.Offboarding, TraceEventMessage.Format("TrkRotate", oldTrkData));
        _trace.TraceSecret(
            TraceCategories.Offboarding,
            TraceEventMessage.FormatSecret("TRK", oldTrkId, "old-trk"),
            oldTrk);

        // Rotate the tenant root key.
        var newTrk = RandomNumberGenerator.GetBytes(32);
        var newTrkId = $"trk-{Guid.NewGuid():N}";
        var newTrkData = new Dictionary<string, object?>
        {
            ["oldTrkId"] = oldTrkId,
            ["newTrkId"] = newTrkId
        };
        _trace.Trace(TraceCategories.Offboarding, TraceEventMessage.Format("TrkRotate", newTrkData));
        _trace.TraceSecret(
            TraceCategories.Offboarding,
            TraceEventMessage.FormatSecret("TRK", newTrkId, "new-trk"),
            newTrk);

        // Rewrap all vault keys under the new tenant root key.
        var vaults = await _metadataStore.ListVaultsAsync(tenantId, cancellationToken);
        foreach (var vault in vaults)
        {
            var vaultKey = UnwrapKey(
                oldTrk,
                oldTrkId,
                vault.WrappedVaultKey,
                "vault key",
                "unwrap-vault-key",
                vault.VaultKeyId,
                "VaultKey");
            var aadString = $"vault-key|tenant={tenantId}|vault={vault.VaultId}|keyId={vault.VaultKeyId}";
            var wrappedVaultKey = WrapKey(
                newTrk,
                newTrkId,
                vaultKey,
                vault.VaultKeyId,
                aadString,
                "wrap-vault-key",
                "VaultKey");
            var updatedVault = vault with { WrappedVaultKey = wrappedVaultKey };
            await _metadataStore.UpdateVaultAsync(updatedVault, cancellationToken);
            var rewrapData = new Dictionary<string, object?>
            {
                ["vaultId"] = vault.VaultId.Value,
                ["vaultKeyId"] = vault.VaultKeyId
            };
            _trace.Trace(TraceCategories.Offboarding, TraceEventMessage.Format("TrkRotate", rewrapData));
            _trace.TraceSecret(
                TraceCategories.Offboarding,
                TraceEventMessage.FormatSecret("VaultKey", vault.VaultKeyId, "rewrapped-vault-key"),
                vaultKey);
        }

        // Update tenant grants for remaining users and remove grants for the removed user.
        foreach (var membership in memberships)
        {
            if (membership.UserId == removedUserId)
            {
                await _metadataStore.DeleteTenantMembershipAsync(tenantId, removedUserId, cancellationToken);
                await _metadataStore.DeleteTenantGrantAsync(tenantId, removedUserId, cancellationToken);
                _trace.Trace(TraceCategories.Offboarding, $"Removed tenant membership and grant for user '{removedUserId}'.");
                continue;
            }

            if (!remainingUserKeys.TryGetValue(membership.UserId, out var material))
            {
                throw new InvalidOperationException($"Missing user access key for '{membership.UserId}'.");
            }

            var grant = TenantGrantCrypto.CreateGrant(
                _aead,
                _trace,
                tenantId,
                membership.UserId,
                newTrkId,
                newTrk,
                material.KeyId,
                material.UserAccessKey);

            try
            {
                await _metadataStore.UpdateTenantGrantAsync(grant, cancellationToken);
            }
            catch (MetadataNotFoundException)
            {
                await _metadataStore.CreateTenantGrantAsync(grant, cancellationToken);
            }
        }

        // Remove vault grants for the removed user.
        foreach (var vault in vaults)
        {
            try
            {
                await _metadataStore.DeleteVaultGrantAsync(tenantId, vault.VaultId, removedUserId, cancellationToken);
            }
            catch (MetadataNotFoundException)
            {
                // Ignore missing grants during offboarding.
            }
        }

        _trace.Trace(TraceCategories.Offboarding, $"Offboarding completed for user '{removedUserId}'.");
    }

    public sealed record UserAccessKeyMaterial(string KeyId, byte[] UserAccessKey);

    private byte[] UnwrapKey(
        byte[] kek,
        string wrappingKeyId,
        WrappedKeyBlob wrapped,
        string keyLabel,
        string purpose,
        string targetKeyId,
        string secretType)
    {
        if (wrapped.AeadAlgId != AeadAlgorithmId.Aes256Gcm)
        {
            throw new MetadataStoreException($"Unsupported AEAD algorithm for {keyLabel}.");
        }

        var nonce = Base64Helpers.Decode(wrapped.NonceB64);
        var ciphertext = Base64Helpers.Decode(wrapped.CtB64);
        var tag = Base64Helpers.Decode(wrapped.TagB64);
        var aad = Encoding.UTF8.GetBytes(wrapped.AadString);

        var key = _aead.Decrypt(
            kek,
            nonce,
            ciphertext,
            tag,
            aad,
            purpose: purpose,
            keyId: wrappingKeyId,
            targetKeyId: targetKeyId,
            aadString: wrapped.AadString);
        _trace.Trace(TraceCategories.Keys, $"Unwrapped {keyLabel}.");
        _trace.TraceSecret(
            TraceCategories.Keys,
            TraceEventMessage.FormatSecret(secretType, targetKeyId, "unwrapped-key"),
            key);
        return key;
    }

    private WrappedKeyBlob WrapKey(
        byte[] kek,
        string wrappingKeyId,
        byte[] keyToWrap,
        string keyId,
        string aadString,
        string purpose,
        string secretType)
    {
        var aad = Encoding.UTF8.GetBytes(aadString);
        var (nonce, ciphertext, tag) = _aead.Encrypt(
            kek,
            keyToWrap,
            aad,
            purpose: purpose,
            keyId: wrappingKeyId,
            targetKeyId: keyId,
            aadString: aadString);
        _trace.Trace(TraceCategories.Keys, $"Wrapped key '{keyId}'.");
        _trace.TraceSecret(
            TraceCategories.Keys,
            TraceEventMessage.FormatSecret(secretType, keyId, "wrapped-key-plaintext"),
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
