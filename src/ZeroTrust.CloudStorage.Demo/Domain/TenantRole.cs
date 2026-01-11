namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Role of a user within a tenant.</summary>
/// <remarks>
/// Architecture: Domain. Used for tenant-level authorization checks.
/// </remarks>
public enum TenantRole
{
    /// <summary>Owner with full control over tenant and grants.</summary>
    Owner = 0,
    /// <summary>Admin with elevated tenant management permissions.</summary>
    Admin = 1,
    /// <summary>Standard tenant member.</summary>
    Member = 2,
    /// <summary>Read-only tenant member.</summary>
    ReadOnly = 3
}
