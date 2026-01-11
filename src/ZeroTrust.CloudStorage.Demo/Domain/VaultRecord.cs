namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Vault metadata anchored to a tenant.</summary>
/// <remarks>
/// Architecture: Domain. Vaults provide key isolation for different datasets within a tenant.
/// Invariants: WrappedVaultKey must be encrypted under the tenant root key (TRK).
/// </remarks>
public sealed record VaultRecord(
    /// <param name="TenantId">Tenant identifier.</param>
    TenantId TenantId,
    /// <param name="VaultId">Vault identifier.</param>
    VaultId VaultId,
    /// <param name="VaultKeyId">Identifier for the wrapped vault key.</param>
    string VaultKeyId,
    /// <param name="WrappedVaultKey">Vault key wrapped under the tenant root key.</param>
    WrappedKeyBlob WrappedVaultKey,
    /// <param name="CreatedAtUtc">Creation timestamp in UTC.</param>
    DateTimeOffset CreatedAtUtc,
    /// <param name="Status">Lifecycle status.</param>
    VaultStatus Status);
