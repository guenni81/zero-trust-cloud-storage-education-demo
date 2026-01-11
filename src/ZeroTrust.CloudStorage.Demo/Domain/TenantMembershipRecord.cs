namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>User membership in a tenant.</summary>
/// <remarks>
/// Architecture: Domain. Records authorization roles separately from key grants.
/// Invariants: membership is required for tenant-level authorization checks.
/// </remarks>
public sealed record TenantMembershipRecord(
    /// <param name="TenantId">Tenant identifier.</param>
    TenantId TenantId,
    /// <param name="UserId">User identifier.</param>
    UserId UserId,
    /// <param name="Role">Role granted within the tenant.</param>
    TenantRole Role,
    /// <param name="AddedAtUtc">When the membership was created.</param>
    DateTimeOffset AddedAtUtc);
