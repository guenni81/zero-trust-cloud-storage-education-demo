namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Stub for future garbage collection of unreferenced objects.</summary>
/// <remarks>
/// This exists to clarify where object lifecycle management would live in the architecture.
/// </remarks>
public sealed class GarbageCollectUseCase
{
    private readonly Application.Abstractions.ITraceSink _trace;

    public GarbageCollectUseCase(Application.Abstractions.ITraceSink trace)
    {
        _trace = trace;
    }

    /// <summary>
    /// Executes the garbage collection stub.
    /// </summary>
    /// <remarks>
    /// No objects are deleted in this demo implementation.
    /// </remarks>
    public Task ExecuteAsync(CancellationToken cancellationToken)
    {
        // TODO: implement reachability analysis across manifests and delete unreferenced objects.
        _trace.Trace(Application.Abstractions.TraceCategories.Storage, "Garbage collection stub executed.");
        return Task.CompletedTask;
    }
}
