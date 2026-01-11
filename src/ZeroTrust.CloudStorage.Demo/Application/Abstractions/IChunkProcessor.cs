namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>Processes file chunks for backup and restore pipelines.</summary>
/// <remarks>
/// This abstraction allows swapping pipeline implementations without changing use cases.
/// </remarks>
public interface IChunkProcessor
{
    /// <summary>
    /// Runs the backup pipeline to encrypt chunks and persist metadata.
    /// </summary>
    /// <remarks>
    /// Used by the backup use case to parallelize chunk encryption safely.
    /// </remarks>
    Task<BackupPipelineResult> BackupAsync(
        BackupPipelineInput input,
        ChunkPipelineOptions options,
        CancellationToken cancellationToken);

    /// <summary>
    /// Runs the restore pipeline to decrypt chunks and rebuild the output file.
    /// </summary>
    /// <remarks>
    /// Used by the restore use case to parallelize chunk decryption safely.
    /// </remarks>
    Task RestoreAsync(
        RestorePipelineInput input,
        ChunkPipelineOptions options,
        CancellationToken cancellationToken);
}
