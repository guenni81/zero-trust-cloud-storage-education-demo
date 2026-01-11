namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Vault access grant for a user.</summary>
/// <remarks>
/// Architecture: Domain. Grants gate access to vault metadata and wrapped keys without exposing key material.
/// Invariants: vault access is required even if the user can derive the TRK.
/// </remarks>
public sealed record VaultGrant(
    /// <param name="TenantId">Tenant identifier.</param>
    TenantId TenantId,
    /// <param name="VaultId">Vault identifier.</param>
    VaultId VaultId,
    /// <param name="UserId">User identifier.</param>
    UserId UserId);
