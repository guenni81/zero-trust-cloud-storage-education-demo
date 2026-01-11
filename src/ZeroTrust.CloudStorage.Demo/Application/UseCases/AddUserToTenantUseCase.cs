using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Adds a user to a tenant and grants access to the tenant root key.</summary>
/// <remarks>
/// Grants are wrapped under the user's UAK so the server never sees the TRK in plaintext.
/// </remarks>
public sealed class AddUserToTenantUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the tenant membership use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to keep membership and grant handling testable.
    /// </remarks>
    public AddUserToTenantUseCase(
        IMetadataStore metadataStore,
        AesGcmAead aead,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _aead = aead;
        _trace = trace;
    }

    /// <summary>
    /// Adds a user to the tenant and issues a wrapped TRK grant.
    /// </summary>
    /// <remarks>
    /// This separates authorization (membership) from key distribution (grant).
    /// </remarks>
    public async Task ExecuteAsync(
        TenantId tenantId,
        UserId grantingUserId,
        byte[] grantingUserAccessKey,
        UserId userId,
        string userAccessKeyId,
        byte[] userAccessKey,
        TenantRole role,
        CancellationToken cancellationToken)
    {
        _ = await _metadataStore.GetTenantAsync(tenantId, cancellationToken);
        _ = await _metadataStore.GetUserAsync(userId, cancellationToken);

        var grantingGrant = await _metadataStore.GetTenantGrantAsync(tenantId, grantingUserId, cancellationToken);
        var tenantRootKey = TenantGrantCrypto.UnwrapTrk(_aead, _trace, grantingGrant, grantingUserAccessKey);
        var tenantRootKeyId = grantingGrant.WrappedTrk.KeyId;
        var grant = TenantGrantCrypto.CreateGrant(_aead, _trace, tenantId, userId, tenantRootKeyId, tenantRootKey, userAccessKeyId, userAccessKey);
        var membership = new TenantMembershipRecord(tenantId, userId, role, DateTimeOffset.UtcNow);

        await _metadataStore.CreateTenantMembershipAsync(membership, cancellationToken);
        await _metadataStore.CreateTenantGrantAsync(grant, cancellationToken);
        _trace.Trace(TraceCategories.Keys, $"Granted TRK to user '{userId}' for tenant '{tenantId}'.");
    }
}
