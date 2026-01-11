using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Performs crypto-erasure of a snapshot by removing key material references.</summary>
/// <remarks>
/// Deleting keys is stronger than deleting files because ciphertext remains unrecoverable.
/// </remarks>
public sealed class DeleteSnapshotUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the snapshot deletion use case.
    /// </summary>
    /// <remarks>
    /// This is intentionally metadata-only to reflect untrusted storage behavior.
    /// </remarks>
    public DeleteSnapshotUseCase(IMetadataStore metadataStore, ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _aead = new AesGcmAead(trace);
        _trace = trace;
    }

    /// <summary>
    /// Removes wrapped key material and manifest references for a snapshot.
    /// </summary>
    /// <remarks>
    /// This is crypto-erasure: data persists but cannot be decrypted without keys.
    /// </remarks>
    public async Task ExecuteAsync(
        TenantId tenantId,
        VaultId vaultId,
        SnapshotId snapshotId,
        UserId userId,
        byte[] userAccessKey,
        CancellationToken cancellationToken)
    {
        _ = await _metadataStore.GetUserAsync(userId, cancellationToken);
        _ = await _metadataStore.GetVaultGrantAsync(tenantId, vaultId, userId, cancellationToken);
        var tenantGrant = await _metadataStore.GetTenantGrantAsync(tenantId, userId, cancellationToken);
        _ = TenantGrantCrypto.UnwrapTrk(_aead, _trace, tenantGrant, userAccessKey);
        var snapshot = await _metadataStore.GetSnapshotAsync(tenantId, vaultId, snapshotId, cancellationToken);
        var removedWrappedKey = snapshot.WrappedSnapshotKey is not null && !snapshot.WrappedSnapshotKey.IsEmpty();
        var removedManifest = !string.IsNullOrWhiteSpace(snapshot.EncryptedManifestRef);

        // Crypto-erasure: drop key and manifest references so recovery is impossible.
        var erased = snapshot with
        {
            Status = SnapshotStatus.Deleted,
            DeletedAtUtc = DateTimeOffset.UtcNow,
            WrappedSnapshotKey = null,
            EncryptedManifestRef = null
        };

        await _metadataStore.UpdateSnapshotAsync(erased, cancellationToken);
        var deleteData = new Dictionary<string, object?>
        {
            ["snapshotId"] = snapshotId.Value,
            ["wrappedSnapshotKeyRemoved"] = removedWrappedKey,
            ["encryptedManifestRemoved"] = removedManifest
        };
        _trace.Trace(TraceCategories.Offboarding, TraceEventMessage.Format("SnapshotDelete", deleteData));
    }
}
