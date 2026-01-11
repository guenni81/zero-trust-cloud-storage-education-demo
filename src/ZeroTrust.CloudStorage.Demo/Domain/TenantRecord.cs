namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Tenant configuration and policy.</summary>
/// <remarks>
/// Architecture: Domain. Anchors storage parameters and is the root for the tenant key hierarchy.
/// Invariants: chunk and block sizes must remain stable to avoid data layout mismatches.
/// </remarks>
public sealed record TenantRecord(
    /// <param name="TenantId">Tenant identifier.</param>
    TenantId TenantId,
    /// <param name="ChunkSizeBytes">Chunk size in bytes.</param>
    int ChunkSizeBytes,
    /// <param name="BlockSizeChunks">Number of chunks per block.</param>
    int BlockSizeChunks,
    /// <param name="CreatedAtUtc">Creation timestamp in UTC.</param>
    DateTimeOffset CreatedAtUtc);
