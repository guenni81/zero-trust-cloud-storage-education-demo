namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Device record bound to a user.</summary>
/// <remarks>
/// Architecture: Domain. Devices cache protected secrets and store public keys for enrollment workflows.
/// Invariants: device-protected values must be encrypted for local storage only.
/// </remarks>
public sealed record DeviceRecord(
    /// <param name="UserId">User identifier.</param>
    UserId UserId,
    /// <param name="DeviceId">Device identifier.</param>
    DeviceId DeviceId,
    /// <param name="DeviceName">Human-readable device name.</param>
    string DeviceName,
    /// <param name="CreatedAtUtc">Creation timestamp in UTC.</param>
    DateTimeOffset CreatedAtUtc,
    /// <param name="UserAccessKeyId">Identifier for the device's UAK reference.</param>
    string UserAccessKeyId,
    /// <param name="DeviceProtectedUakB64">UAK wrapped for local device storage (Base64).</param>
    string? DeviceProtectedUakB64,
    /// <param name="DeviceProtectedTrkCacheB64">TRK cache wrapped for local device storage (Base64).</param>
    string? DeviceProtectedTrkCacheB64,
    /// <param name="ClassicPublicKeyB64">Base64-encoded X25519 public key.</param>
    string ClassicPublicKeyB64,
    /// <param name="PqPublicKeyB64">Base64-encoded ML-KEM public key.</param>
    string PqPublicKeyB64);
