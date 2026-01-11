namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>
/// Contract for application use cases with a single request/response model.
/// </summary>
public interface IUseCase<TRequest, TResponse>
{
    Task<TResponse> ExecuteAsync(TRequest request, CancellationToken cancellationToken);
}
