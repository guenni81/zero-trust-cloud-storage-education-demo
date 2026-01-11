using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Revokes a user's access to a vault.</summary>
public sealed class RevokeVaultAccessUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly ITraceSink _trace;

    public RevokeVaultAccessUseCase(IMetadataStore metadataStore, ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _trace = trace;
    }

    public async Task<bool> ExecuteAsync(
        TenantId tenantId,
        VaultId vaultId,
        UserId userId,
        UserId requestingUserId,
        CancellationToken cancellationToken)
    {
        _ = await _metadataStore.GetTenantAsync(tenantId, cancellationToken);
        var requester = await _metadataStore.GetTenantMembershipAsync(tenantId, requestingUserId, cancellationToken);
        if (!IsPrivileged(requester.Role))
        {
            throw new InvalidOperationException("Only tenant owners or admins may revoke vault access.");
        }

        var revoked = true;
        try
        {
            await _metadataStore.GetVaultGrantAsync(tenantId, vaultId, userId, cancellationToken);
            await _metadataStore.DeleteVaultGrantAsync(tenantId, vaultId, userId, cancellationToken);
        }
        catch (MetadataNotFoundException)
        {
            revoked = false;
        }

        var traceData = new Dictionary<string, object?>
        {
            ["tenantId"] = tenantId.Value,
            ["vaultId"] = vaultId.Value,
            ["userId"] = userId.Value,
            ["requestingUserId"] = requestingUserId.Value,
            ["revoked"] = revoked
        };
        _trace.Trace(TraceCategories.Offboarding, TraceEventMessage.Format("VaultAccessRevoke", traceData));
        return revoked;
    }

    private static bool IsPrivileged(TenantRole role)
        => role is TenantRole.Owner or TenantRole.Admin;
}
