namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>Configuration for chunk processing pipelines.</summary>
/// <remarks>
/// This centralizes performance tuning knobs for backup and restore operations.
/// </remarks>
public sealed record ChunkPipelineOptions(int DegreeOfParallelism, int QueueCapacity)
{
    public static ChunkPipelineOptions Default => new(Environment.ProcessorCount, 64);

    public int EffectiveDegreeOfParallelism => DegreeOfParallelism > 0 ? DegreeOfParallelism : Environment.ProcessorCount;
    public int EffectiveQueueCapacity => QueueCapacity > 0 ? QueueCapacity : 64;
}
