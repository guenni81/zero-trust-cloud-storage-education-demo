namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Snapshot metadata and wrapped snapshot key.</summary>
/// <remarks>
/// Architecture: Domain. Snapshot keys encrypt manifests and enable crypto-erasure at snapshot
/// granularity. Invariants: when Status is Deleted, wrapped keys and manifest references must
/// be cleared to make restoration cryptographically impossible.
/// </remarks>
public sealed record SnapshotRecord(
    /// <param name="TenantId">Tenant identifier.</param>
    TenantId TenantId,
    /// <param name="VaultId">Vault identifier.</param>
    VaultId VaultId,
    /// <param name="SnapshotId">Snapshot identifier.</param>
    SnapshotId SnapshotId,
    /// <param name="SnapshotKeyId">Identifier for the wrapped snapshot key.</param>
    string SnapshotKeyId,
    /// <param name="WrappedSnapshotKey">Snapshot key wrapped under the vault epoch key.</param>
    WrappedKeyBlob? WrappedSnapshotKey,
    /// <param name="EncryptedManifestRef">Reference to the encrypted manifest object.</param>
    string? EncryptedManifestRef,
    /// <param name="Status">Snapshot lifecycle status.</param>
    SnapshotStatus Status,
    /// <param name="CreatedAtUtc">Snapshot creation timestamp in UTC.</param>
    DateTimeOffset? CreatedAtUtc,
    /// <param name="DeletedAtUtc">Snapshot deletion timestamp in UTC.</param>
    DateTimeOffset? DeletedAtUtc)
{
    /// <summary>Returns true when the snapshot has been crypto-erased.</summary>
    /// <remarks>
    /// // CRYPTO: Crypto-erasure is represented by clearing wrapped keys and/or manifest refs.
    /// </remarks>
    public bool IsCryptoErased =>
        string.IsNullOrWhiteSpace(EncryptedManifestRef)
        || WrappedSnapshotKey is null
        || WrappedSnapshotKey.IsEmpty();
}
