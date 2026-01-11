using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>Snapshot manifest payload.</summary>
/// <remarks>
/// Stored encrypted under the snapshot key to minimize metadata exposure in untrusted storage.
/// </remarks>
public sealed record ManifestRecord(
    int SchemaVersion,
    string FileId,
    string? PathPlaintext,
    string? PathHash,
    long FileSize,
    int FileVersion,
    PrivacyLevel Privacy,
    List<ManifestChunkRecord> Chunks);

/// <summary>Manifest entry for an encrypted chunk object.</summary>
/// <remarks>
/// Contains only the data required to locate and decrypt a chunk deterministically.
/// </remarks>
public sealed record ManifestChunkRecord(
    int ChunkIndex,
    int BlockIndex,
    string ObjectRef,
    long CiphertextLength);
