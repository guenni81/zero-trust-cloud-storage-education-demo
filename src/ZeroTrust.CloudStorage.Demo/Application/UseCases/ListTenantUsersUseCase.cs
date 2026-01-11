using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Lists users in a tenant with their roles.</summary>
/// <remarks>
/// This provides a consolidated view of membership and user identity data.
/// </remarks>
public sealed class ListTenantUsersUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the list users use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to keep this view layer testable.
    /// </remarks>
    public ListTenantUsersUseCase(IMetadataStore metadataStore, ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _trace = trace;
    }

    /// <summary>
    /// Returns users and roles for the given tenant.
    /// </summary>
    /// <remarks>
    /// Used by administrative views and auditing workflows.
    /// </remarks>
    public async Task<IReadOnlyList<TenantUserInfo>> ExecuteAsync(
        TenantId tenantId,
        UserId requestingUserId,
        CancellationToken cancellationToken)
    {
        _ = await _metadataStore.GetTenantAsync(tenantId, cancellationToken);
        var requester = await _metadataStore.GetTenantMembershipAsync(tenantId, requestingUserId, cancellationToken);
        if (!IsPrivileged(requester.Role))
        {
            throw new InvalidOperationException("Only tenant owners or admins may list tenant users.");
        }

        var memberships = await _metadataStore.ListTenantMembershipsAsync(tenantId, cancellationToken);
        var results = new List<TenantUserInfo>();

        foreach (var membership in memberships)
        {
            var user = await _metadataStore.GetUserAsync(membership.UserId, cancellationToken);
            results.Add(new TenantUserInfo(user.UserId, user.DisplayName, membership.Role, membership.AddedAtUtc));
        }

        var traceData = new Dictionary<string, object?>
        {
            ["tenantId"] = tenantId.Value,
            ["requestingUserId"] = requestingUserId.Value,
            ["count"] = results.Count
        };
        _trace.Trace(TraceCategories.Offboarding, TraceEventMessage.Format("TenantUserList", traceData));
        return results;
    }

    public sealed record TenantUserInfo(
        UserId UserId,
        string DisplayName,
        TenantRole Role,
        DateTimeOffset AddedAtUtc);

    private static bool IsPrivileged(TenantRole role)
        => role is TenantRole.Owner or TenantRole.Admin;
}
