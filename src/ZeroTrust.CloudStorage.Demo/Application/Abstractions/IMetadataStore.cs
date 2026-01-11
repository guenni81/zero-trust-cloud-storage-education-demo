using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>Metadata store for tenant, vault, epoch, snapshot, and chunk records.</summary>
/// <remarks>
/// This abstracts the untrusted metadata store and provides a stable API for use cases.
/// </remarks>
public interface IMetadataStore
{
    /// <summary>Creates a tenant record.</summary>
    /// <remarks>Used when initializing a tenant and its policy.</remarks>
    Task CreateTenantAsync(TenantRecord record, CancellationToken cancellationToken);
    /// <summary>Loads a tenant record.</summary>
    /// <remarks>Used for resolving policy and key hierarchy roots.</remarks>
    Task<TenantRecord> GetTenantAsync(TenantId tenantId, CancellationToken cancellationToken);
    /// <summary>Updates a tenant record.</summary>
    /// <remarks>Used during policy changes or administrative updates.</remarks>
    Task UpdateTenantAsync(TenantRecord record, CancellationToken cancellationToken);
    /// <summary>Deletes a tenant record.</summary>
    /// <remarks>Deletion does not remove encrypted objects; crypto-erasure relies on key removal.</remarks>
    Task DeleteTenantAsync(TenantId tenantId, CancellationToken cancellationToken);

    /// <summary>Creates a user record.</summary>
    /// <remarks>Used during onboarding to establish identity metadata.</remarks>
    Task CreateUserAsync(UserRecord record, CancellationToken cancellationToken);
    /// <summary>Loads a user record.</summary>
    /// <remarks>Used to resolve display names and validate memberships.</remarks>
    Task<UserRecord> GetUserAsync(UserId userId, CancellationToken cancellationToken);
    /// <summary>Lists all users.</summary>
    /// <remarks>Used for administrative or reporting flows.</remarks>
    Task<IReadOnlyList<UserRecord>> ListUsersAsync(CancellationToken cancellationToken);
    /// <summary>Updates a user record.</summary>
    /// <remarks>Used for profile updates or administrative changes.</remarks>
    Task UpdateUserAsync(UserRecord record, CancellationToken cancellationToken);
    /// <summary>Deletes a user record.</summary>
    /// <remarks>Deletion removes identity metadata but does not delete shared data.</remarks>
    Task DeleteUserAsync(UserId userId, CancellationToken cancellationToken);

    /// <summary>Creates a device record.</summary>
    /// <remarks>Used during device registration for enrollment and key caching.</remarks>
    Task CreateDeviceAsync(DeviceRecord record, CancellationToken cancellationToken);
    /// <summary>Loads a device record.</summary>
    /// <remarks>Used during device unlock and enrollment acceptance.</remarks>
    Task<DeviceRecord> GetDeviceAsync(DeviceId deviceId, CancellationToken cancellationToken);
    /// <summary>Updates a device record.</summary>
    /// <remarks>Used to refresh cached secrets or public keys.</remarks>
    Task UpdateDeviceAsync(DeviceRecord record, CancellationToken cancellationToken);
    /// <summary>Deletes a device record.</summary>
    /// <remarks>Used when decommissioning a device.</remarks>
    Task DeleteDeviceAsync(DeviceId deviceId, CancellationToken cancellationToken);

    /// <summary>Creates a device grant.</summary>
    /// <remarks>Stores a device-wrapped UAK for enrollment.</remarks>
    Task CreateDeviceGrantAsync(DeviceGrant record, CancellationToken cancellationToken);
    /// <summary>Loads a device grant.</summary>
    /// <remarks>Used when validating device enrollment state.</remarks>
    Task<DeviceGrant> GetDeviceGrantAsync(UserId userId, DeviceId deviceId, CancellationToken cancellationToken);
    /// <summary>Updates a device grant.</summary>
    /// <remarks>Used to rotate device-wrapped UAK material.</remarks>
    Task UpdateDeviceGrantAsync(DeviceGrant record, CancellationToken cancellationToken);
    /// <summary>Deletes a device grant.</summary>
    /// <remarks>Used to remove device-specific access.</remarks>
    Task DeleteDeviceGrantAsync(UserId userId, DeviceId deviceId, CancellationToken cancellationToken);

    /// <summary>Creates a tenant membership record.</summary>
    /// <remarks>Used to grant a user a role within a tenant.</remarks>
    Task CreateTenantMembershipAsync(TenantMembershipRecord record, CancellationToken cancellationToken);
    /// <summary>Loads a tenant membership record.</summary>
    /// <remarks>Used to validate user access to tenant resources.</remarks>
    Task<TenantMembershipRecord> GetTenantMembershipAsync(TenantId tenantId, UserId userId, CancellationToken cancellationToken);
    /// <summary>Lists tenant membership records.</summary>
    /// <remarks>Used for administrative views and offboarding workflows.</remarks>
    Task<IReadOnlyList<TenantMembershipRecord>> ListTenantMembershipsAsync(TenantId tenantId, CancellationToken cancellationToken);
    /// <summary>Updates a tenant membership record.</summary>
    /// <remarks>Used when adjusting a user's tenant role.</remarks>
    Task UpdateTenantMembershipAsync(TenantMembershipRecord record, CancellationToken cancellationToken);
    /// <summary>Deletes a tenant membership record.</summary>
    /// <remarks>Used to remove a user from a tenant.</remarks>
    Task DeleteTenantMembershipAsync(TenantId tenantId, UserId userId, CancellationToken cancellationToken);

    /// <summary>Creates a tenant key grant for a user.</summary>
    /// <remarks>Used to deliver a wrapped TRK to a user access key.</remarks>
    Task CreateTenantGrantAsync(TenantGrant record, CancellationToken cancellationToken);
    /// <summary>Loads a tenant key grant for a user.</summary>
    /// <remarks>Used during access checks and key unwrap workflows.</remarks>
    Task<TenantGrant> GetTenantGrantAsync(TenantId tenantId, UserId userId, CancellationToken cancellationToken);
    /// <summary>Lists tenant key grants.</summary>
    /// <remarks>Used when rotating TRK or offboarding users.</remarks>
    Task<IReadOnlyList<TenantGrant>> ListTenantGrantsAsync(TenantId tenantId, CancellationToken cancellationToken);
    /// <summary>Updates a tenant key grant.</summary>
    /// <remarks>Used after TRK rotation to rewrap user grants.</remarks>
    Task UpdateTenantGrantAsync(TenantGrant record, CancellationToken cancellationToken);
    /// <summary>Deletes a tenant key grant.</summary>
    /// <remarks>Used to revoke TRK access for a user.</remarks>
    Task DeleteTenantGrantAsync(TenantId tenantId, UserId userId, CancellationToken cancellationToken);

    /// <summary>Creates a vault record.</summary>
    /// <remarks>Used to store a wrapped VaultKey and vault metadata.</remarks>
    Task CreateVaultAsync(VaultRecord record, CancellationToken cancellationToken);
    /// <summary>Loads a vault record.</summary>
    /// <remarks>Used for vault operations and key unwrap workflows.</remarks>
    Task<VaultRecord> GetVaultAsync(TenantId tenantId, VaultId vaultId, CancellationToken cancellationToken);
    /// <summary>Lists vault records for a tenant.</summary>
    /// <remarks>Used for administrative views and offboarding.</remarks>
    Task<IReadOnlyList<VaultRecord>> ListVaultsAsync(TenantId tenantId, CancellationToken cancellationToken);
    /// <summary>Updates a vault record.</summary>
    /// <remarks>Used when rewrapping VaultKey under a rotated TRK.</remarks>
    Task UpdateVaultAsync(VaultRecord record, CancellationToken cancellationToken);
    /// <summary>Deletes a vault record.</summary>
    /// <remarks>Used for administrative deletion and crypto-erasure workflows.</remarks>
    Task DeleteVaultAsync(TenantId tenantId, VaultId vaultId, CancellationToken cancellationToken);

    /// <summary>Creates a vault grant for a user.</summary>
    /// <remarks>Used to authorize vault metadata access.</remarks>
    Task CreateVaultGrantAsync(VaultGrant record, CancellationToken cancellationToken);
    /// <summary>Loads a vault grant for a user.</summary>
    /// <remarks>Used to validate access to a vault.</remarks>
    Task<VaultGrant> GetVaultGrantAsync(TenantId tenantId, VaultId vaultId, UserId userId, CancellationToken cancellationToken);
    /// <summary>Lists vault grants for a vault.</summary>
    /// <remarks>Used for administrative auditing and offboarding.</remarks>
    Task<IReadOnlyList<VaultGrant>> ListVaultGrantsAsync(TenantId tenantId, VaultId vaultId, CancellationToken cancellationToken);

    /// <summary>Lists vault grants for a user.</summary>
    /// <remarks>Used to enumerate vaults the user is authorized to access.</remarks>
    Task<IReadOnlyList<VaultGrant>> ListVaultGrantsForUserAsync(TenantId tenantId, UserId userId, CancellationToken cancellationToken);
    /// <summary>Updates a vault grant.</summary>
    /// <remarks>Used to adjust authorization metadata.</remarks>
    Task UpdateVaultGrantAsync(VaultGrant record, CancellationToken cancellationToken);
    /// <summary>Deletes a vault grant.</summary>
    /// <remarks>Used to revoke access to a vault.</remarks>
    Task DeleteVaultGrantAsync(TenantId tenantId, VaultId vaultId, UserId userId, CancellationToken cancellationToken);

    /// <summary>Creates an epoch record.</summary>
    /// <remarks>Epochs scope snapshot keys for a time window.</remarks>
    Task CreateEpochAsync(EpochRecord record, CancellationToken cancellationToken);
    /// <summary>Loads an epoch record.</summary>
    /// <remarks>Used to unwrap epoch keys for snapshots in the same epoch.</remarks>
    Task<EpochRecord> GetEpochAsync(TenantId tenantId, VaultId vaultId, EpochId epochId, CancellationToken cancellationToken);
    /// <summary>Lists epoch records for a vault.</summary>
    /// <remarks>Used to resolve the correct epoch for snapshot restoration.</remarks>
    Task<IReadOnlyList<EpochRecord>> ListEpochsAsync(TenantId tenantId, VaultId vaultId, CancellationToken cancellationToken);
    /// <summary>Updates an epoch record.</summary>
    /// <remarks>Used for key rewrapping or administrative updates.</remarks>
    Task UpdateEpochAsync(EpochRecord record, CancellationToken cancellationToken);
    /// <summary>Deletes an epoch record.</summary>
    /// <remarks>Deletion removes wrapped keys but not encrypted data.</remarks>
    Task DeleteEpochAsync(TenantId tenantId, VaultId vaultId, EpochId epochId, CancellationToken cancellationToken);

    /// <summary>Creates a snapshot record.</summary>
    /// <remarks>Stores wrapped SnapshotKey and encrypted manifest reference.</remarks>
    Task CreateSnapshotAsync(SnapshotRecord record, CancellationToken cancellationToken);
    /// <summary>Loads a snapshot record.</summary>
    /// <remarks>Used to restore or crypto-erase snapshots.</remarks>
    Task<SnapshotRecord> GetSnapshotAsync(TenantId tenantId, VaultId vaultId, SnapshotId snapshotId, CancellationToken cancellationToken);
    /// <summary>Lists snapshot records for a vault.</summary>
    /// <remarks>Used for user-facing snapshot listing.</remarks>
    Task<IReadOnlyList<SnapshotRecord>> ListSnapshotsAsync(TenantId tenantId, VaultId vaultId, CancellationToken cancellationToken);
    /// <summary>Updates a snapshot record.</summary>
    /// <remarks>Used for crypto-erasure by removing key material references.</remarks>
    Task UpdateSnapshotAsync(SnapshotRecord record, CancellationToken cancellationToken);
    /// <summary>Deletes a snapshot record.</summary>
    /// <remarks>Deletion is metadata-only; crypto-erasure is handled by key removal.</remarks>
    Task DeleteSnapshotAsync(TenantId tenantId, VaultId vaultId, SnapshotId snapshotId, CancellationToken cancellationToken);

    /// <summary>Creates a chunk record.</summary>
    /// <remarks>Stores per-chunk metadata required for deterministic decryption.</remarks>
    Task CreateChunkAsync(ChunkRecord record, CancellationToken cancellationToken);
    /// <summary>Loads a chunk record by index.</summary>
    /// <remarks>Used during restore to re-derive keys and nonces.</remarks>
    Task<ChunkRecord> GetChunkAsync(
        TenantId tenantId,
        VaultId vaultId,
        SnapshotId snapshotId,
        int chunkIndex,
        CancellationToken cancellationToken);
    /// <summary>Updates a chunk record.</summary>
    /// <remarks>Reserved for future metadata changes.</remarks>
    Task UpdateChunkAsync(ChunkRecord record, CancellationToken cancellationToken);
    /// <summary>Deletes a chunk record.</summary>
    /// <remarks>Used for garbage collection or administrative cleanup.</remarks>
    Task DeleteChunkAsync(
        TenantId tenantId,
        VaultId vaultId,
        SnapshotId snapshotId,
        int chunkIndex,
        CancellationToken cancellationToken);
}
