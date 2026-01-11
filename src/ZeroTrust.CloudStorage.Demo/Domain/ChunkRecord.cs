namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Encrypted chunk location and cryptographic metadata.</summary>
/// <remarks>
/// Architecture: Domain. Stores the minimum metadata required to re-derive keys and nonces
/// deterministically. Invariants: BaseNonce + ChunkIndex must produce unique nonces per key.
/// </remarks>
public sealed record ChunkRecord(
    /// <param name="TenantId">Tenant identifier.</param>
    TenantId TenantId,
    /// <param name="VaultId">Vault identifier.</param>
    VaultId VaultId,
    /// <param name="SnapshotId">Snapshot identifier.</param>
    SnapshotId SnapshotId,
    /// <param name="FileId">File identifier.</param>
    FileId FileId,
    /// <param name="FileVersion">File version.</param>
    int FileVersion,
    /// <param name="BlockIndex">Block index within the file.</param>
    int BlockIndex,
    /// <param name="ChunkIndex">Chunk index within the block.</param>
    int ChunkIndex,
    /// <param name="CtLen">Ciphertext length in bytes.</param>
    long CtLen,
    /// <param name="ObjectRef">Reference to the stored ciphertext object.</param>
    ObjectRef ObjectRef,
    /// <param name="Tag">Base64-encoded AEAD authentication tag.</param>
    string Tag,
    /// <param name="BaseNonce">Base64-encoded base nonce used for per-chunk nonce derivation.</param>
    string BaseNonce,
    /// <param name="AeadAlgId">AEAD algorithm identifier.</param>
    AeadAlgorithmId AeadAlgId);
