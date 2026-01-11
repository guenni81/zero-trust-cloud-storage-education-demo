using System.Security.Cryptography;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Creates a tenant and provisions a tenant root key.</summary>
/// <remarks>
/// This establishes the root of authority for all keys under the tenant.
/// </remarks>
public sealed class InitTenantUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the tenant initialization use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to keep storage and key handling replaceable.
    /// </remarks>
    public InitTenantUseCase(
        IMetadataStore metadataStore,
        AesGcmAead aead,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _aead = aead;
        _trace = trace;
    }

    /// <summary>
    /// Creates the tenant record and issues the initial tenant grant.
    /// </summary>
    /// <remarks>
    /// The TRK is wrapped under the user's UAK and never stored in plaintext.
    /// </remarks>
    public async Task<TenantRecord> ExecuteAsync(
        TenantId tenantId,
        UserId userId,
        string userAccessKeyId,
        byte[] userAccessKey,
        int chunkSizeBytes,
        int blockSizeChunks,
        CancellationToken cancellationToken)
    {
        if (chunkSizeBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(chunkSizeBytes), "Chunk size must be positive.");
        }

        if (blockSizeChunks <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(blockSizeChunks), "Block size must be positive.");
        }

        _ = await _metadataStore.GetUserAsync(userId, cancellationToken);
        var record = new TenantRecord(
            tenantId,
            chunkSizeBytes,
            blockSizeChunks,
            DateTimeOffset.UtcNow);

        var tenantRootKey = RandomNumberGenerator.GetBytes(32);
        var keyId = $"trk-{Guid.NewGuid():N}";
        var grant = TenantGrantCrypto.CreateGrant(_aead, _trace, tenantId, userId, keyId, tenantRootKey, userAccessKeyId, userAccessKey);
        var membership = new TenantMembershipRecord(tenantId, userId, TenantRole.Owner, DateTimeOffset.UtcNow);

        await _metadataStore.CreateTenantAsync(record, cancellationToken);
        await _metadataStore.CreateTenantGrantAsync(grant, cancellationToken);
        await _metadataStore.CreateTenantMembershipAsync(membership, cancellationToken);

        _trace.Trace(TraceCategories.Keys, $"Tenant '{tenantId}' initialized with TRK '{keyId}'.");
        return record;
    }
}
