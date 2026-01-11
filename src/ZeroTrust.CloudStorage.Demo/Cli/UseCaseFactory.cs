using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Application.UseCases;

namespace ZeroTrust.CloudStorage.Demo.Cli;

/// <summary>
/// Applies cross-cutting concerns to use cases for CLI execution.
/// </summary>
public sealed class UseCaseFactory
{
    private readonly TraceContext _traceContext;

    public UseCaseFactory(TraceContext traceContext)
    {
        _traceContext = traceContext ?? throw new ArgumentNullException(nameof(traceContext));
    }

    public IUseCase<TRequest, TResponse> Create<TRequest, TResponse>(
        string useCaseName,
        IUseCase<TRequest, TResponse> inner)
    {
        return new TracingUseCaseDecorator<TRequest, TResponse>(useCaseName, inner, _traceContext);
    }
}
