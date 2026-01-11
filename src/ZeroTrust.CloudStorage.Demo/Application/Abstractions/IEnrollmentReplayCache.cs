namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>Tracks used enrollment identifiers to prevent replay.</summary>
/// <remarks>
/// This is a local device defense against reusing an enrollment package.
/// </remarks>
public interface IEnrollmentReplayCache
{
    /// <summary>
    /// Attempts to register an enrollment id and returns false if already present.
    /// </summary>
    /// <remarks>
    /// Used to enforce one-time enrollment acceptance per device.
    /// </remarks>
    Task<bool> TryRegisterAsync(string enrollmentId, CancellationToken cancellationToken);
}
