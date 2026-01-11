namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>User profile record.</summary>
/// <remarks>
/// Architecture: Domain. Separates identity metadata from key grants and membership data.
/// Invariants: WrappedUak must be encrypted under KEK_user derived from PasswordKdfParams.
/// </remarks>
public sealed record UserRecord(
    /// <param name="UserId">User identifier.</param>
    UserId UserId,
    /// <param name="DisplayName">Human-readable display name.</param>
    string DisplayName,
    /// <param name="CreatedAtUtc">Creation timestamp in UTC.</param>
    DateTimeOffset CreatedAtUtc,
    /// <param name="PasswordKdfParams">Parameters used to derive KEK_user.</param>
    PasswordKdfParams PasswordKdfParams,
    /// <param name="WrappedUak">User access key wrapped under KEK_user.</param>
    WrappedKeyBlob WrappedUak);
