using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Lists snapshot records for a vault with optional filtering.</summary>
public sealed class ListSnapshotsUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    public ListSnapshotsUseCase(IMetadataStore metadataStore, AesGcmAead aead, ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _aead = aead;
        _trace = trace;
    }

    public async Task<IReadOnlyList<SnapshotRecord>> ExecuteAsync(
        TenantId tenantId,
        VaultId vaultId,
        UserId userId,
        byte[] userAccessKey,
        bool includeDeleted,
        CancellationToken cancellationToken)
    {
        _ = await _metadataStore.GetUserAsync(userId, cancellationToken);
        _ = await _metadataStore.GetVaultGrantAsync(tenantId, vaultId, userId, cancellationToken);
        var tenantGrant = await _metadataStore.GetTenantGrantAsync(tenantId, userId, cancellationToken);
        _ = TenantGrantCrypto.UnwrapTrk(_aead, _trace, tenantGrant, userAccessKey);

        var snapshots = await _metadataStore.ListSnapshotsAsync(tenantId, vaultId, cancellationToken);
        if (includeDeleted)
        {
            return snapshots;
        }

        return snapshots.Where(snapshot => snapshot.Status == SnapshotStatus.Active).ToList();
    }
}
