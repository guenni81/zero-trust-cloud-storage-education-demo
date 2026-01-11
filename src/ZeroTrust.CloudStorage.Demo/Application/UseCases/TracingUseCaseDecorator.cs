using System.Diagnostics;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>
/// Emits a completion trace event for a use case.
/// </summary>
public sealed class TracingUseCaseDecorator<TRequest, TResponse> : IUseCase<TRequest, TResponse>
{
    private readonly string _useCaseName;
    private readonly IUseCase<TRequest, TResponse> _inner;
    private readonly TraceContext _traceContext;

    public TracingUseCaseDecorator(
        string useCaseName,
        IUseCase<TRequest, TResponse> inner,
        TraceContext traceContext)
    {
        _useCaseName = string.IsNullOrWhiteSpace(useCaseName) ? typeof(TResponse).Name : useCaseName;
        _inner = inner ?? throw new ArgumentNullException(nameof(inner));
        _traceContext = traceContext ?? throw new ArgumentNullException(nameof(traceContext));
    }

    public async Task<TResponse> ExecuteAsync(TRequest request, CancellationToken cancellationToken)
    {
        var stopwatch = Stopwatch.StartNew();
        Exception? failure = null;
        var success = false;

        try
        {
            var response = await _inner.ExecuteAsync(request, cancellationToken);
            success = true;
            return response;
        }
        catch (Exception ex)
        {
            failure = ex;
            throw;
        }
        finally
        {
            stopwatch.Stop();
            var data = new Dictionary<string, object?>
            {
                ["useCase"] = _useCaseName,
                ["correlationId"] = _traceContext.CorrelationId,
                ["durationMs"] = stopwatch.ElapsedMilliseconds,
                ["success"] = success
            };

            if (failure is not null)
            {
                data["exceptionType"] = failure.GetType().Name;
                data["exceptionMessage"] = failure.Message;
            }

            _traceContext.Sink.Trace(TraceCategories.Cli, TraceEventMessage.Format("CommandCompleted", data));
        }
    }
}
