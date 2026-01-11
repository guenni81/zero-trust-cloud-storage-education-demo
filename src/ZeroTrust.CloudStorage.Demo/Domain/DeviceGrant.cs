namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Device-specific grant containing a wrapped user access key.</summary>
/// <remarks>
/// Architecture: Domain. The wrapped UAK is encrypted for the device so the server never sees plaintext.
/// Invariants: WrappedUak must only be decryptable with the device enrollment-derived key.
/// </remarks>
public sealed record DeviceGrant(
    /// <param name="UserId">User identifier.</param>
    UserId UserId,
    /// <param name="DeviceId">Device identifier.</param>
    DeviceId DeviceId,
    /// <param name="WrappedUak">UAK wrapped under the device-specific key.</param>
    WrappedKeyBlob WrappedUak);
