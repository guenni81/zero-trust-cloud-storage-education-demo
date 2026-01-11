using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>Input for the backup chunk pipeline.</summary>
/// <remarks>
/// Bundles all context required for deterministic encryption and metadata persistence.
/// </remarks>
public sealed record BackupPipelineInput(
    TenantId TenantId,
    VaultId VaultId,
    SnapshotId SnapshotId,
    FileId FileId,
    int FileVersion,
    int ChunkSizeBytes,
    int BlockSizeChunks,
    byte[] EpochKey,
    PrivacyLevel PrivacyLevel,
    string FilePath,
    IObjectStore ObjectStore,
    IMetadataStore MetadataStore);

/// <summary>Output for the backup chunk pipeline.</summary>
/// <remarks>
/// Used by the caller to build encrypted manifests after pipeline completion.
/// </remarks>
public sealed record BackupPipelineResult(IReadOnlyList<ManifestChunkRecord> ManifestChunks);

/// <summary>Input for the restore chunk pipeline.</summary>
/// <remarks>
/// Provides all data needed to restore chunks deterministically without extra metadata.
/// </remarks>
public sealed record RestorePipelineInput(
    TenantId TenantId,
    VaultId VaultId,
    SnapshotId SnapshotId,
    FileId FileId,
    int FileVersion,
    int BlockSizeChunks,
    byte[] EpochKey,
    IReadOnlyList<ManifestChunkRecord> ManifestChunks,
    string OutputFilePath,
    IObjectStore ObjectStore,
    IMetadataStore MetadataStore);
