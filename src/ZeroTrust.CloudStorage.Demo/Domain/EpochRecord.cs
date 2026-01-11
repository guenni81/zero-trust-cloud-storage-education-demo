namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Epoch data and wrapped epoch key for a vault.</summary>
/// <remarks>
/// Architecture: Domain. Epochs support time-based key rotation without re-encrypting data.
/// Invariants: WrappedEpochKey must be encrypted under the vault key.
/// </remarks>
public sealed record EpochRecord(
    /// <param name="TenantId">Tenant identifier.</param>
    TenantId TenantId,
    /// <param name="VaultId">Vault identifier.</param>
    VaultId VaultId,
    /// <param name="EpochId">Epoch identifier.</param>
    EpochId EpochId,
    /// <param name="EpochKeyId">Identifier for the wrapped epoch key.</param>
    string EpochKeyId,
    /// <param name="WrappedEpochKey">Epoch key wrapped under the vault key.</param>
    WrappedKeyBlob WrappedEpochKey);
