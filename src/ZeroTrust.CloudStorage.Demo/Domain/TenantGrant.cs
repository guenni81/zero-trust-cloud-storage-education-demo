namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Tenant root key grant to a user.</summary>
/// <remarks>
/// Architecture: Domain. The TRK is wrapped under the user's UAK so the server never sees it in plaintext.
/// Invariants: WrappedTrk must only be decryptable with the user's UAK.
/// </remarks>
public sealed record TenantGrant(
    /// <param name="TenantId">Tenant identifier.</param>
    TenantId TenantId,
    /// <param name="UserId">User identifier.</param>
    UserId UserId,
    /// <param name="WrappedTrk">Tenant root key wrapped under the user's UAK.</param>
    WrappedKeyBlob WrappedTrk);
