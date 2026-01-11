using System.Linq;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Lists vaults the user is authorized to access.</summary>
public sealed class ListUserVaultsUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly ITraceSink _trace;

    public ListUserVaultsUseCase(IMetadataStore metadataStore, ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _trace = trace;
    }

    public async Task<IReadOnlyList<UserVaultInfo>> ExecuteAsync(
        TenantId tenantId,
        UserId userId,
        UserId requestingUserId,
        CancellationToken cancellationToken)
    {
        _ = await _metadataStore.GetTenantAsync(tenantId, cancellationToken);
        var requester = await _metadataStore.GetTenantMembershipAsync(tenantId, requestingUserId, cancellationToken);
        var membership = await _metadataStore.GetTenantMembershipAsync(tenantId, userId, cancellationToken);
        if (requestingUserId != userId && !IsPrivileged(requester.Role))
        {
            throw new InvalidOperationException("Only tenant owners or admins may list other users' vaults.");
        }

        var grants = await _metadataStore.ListVaultGrantsForUserAsync(tenantId, userId, cancellationToken);
        var results = new List<UserVaultInfo>();
        foreach (var grant in grants)
        {
            var vault = await _metadataStore.GetVaultAsync(grant.TenantId, grant.VaultId, cancellationToken);
            results.Add(new UserVaultInfo(vault.VaultId, membership.Role, vault.Status, true));
        }

        var traceData = new Dictionary<string, object?>
        {
            ["tenantId"] = tenantId.Value,
            ["userId"] = userId.Value,
            ["requestingUserId"] = requestingUserId.Value,
            ["resultCount"] = results.Count,
            ["vaults"] = results.Select(result => new Dictionary<string, object?>
            {
                ["vaultId"] = result.VaultId.Value,
                ["role"] = result.Role.ToString()
            }).ToList()
        };
        _trace.Trace(TraceCategories.Keys, TraceEventMessage.Format("UserVaultList", traceData));
        return results;
    }

    public sealed record UserVaultInfo(
        VaultId VaultId,
        TenantRole Role,
        VaultStatus Status,
        bool HasAccess);

    private static bool IsPrivileged(TenantRole role)
        => role is TenantRole.Owner or TenantRole.Admin;
}
