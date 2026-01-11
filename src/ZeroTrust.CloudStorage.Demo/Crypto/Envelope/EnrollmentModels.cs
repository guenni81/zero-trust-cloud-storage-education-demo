using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Crypto.Envelope;

/// <summary>Enrollment package for onboarding a new device.</summary>
/// <remarks>
/// Architecture: Crypto. The package binds device identity to a hybrid-encrypted payload
/// for secure onboarding. Invariants: AAD must include the enrollment id and device identity.
/// </remarks>
public sealed record EnrollmentPackageRecord(
    /// <param name="Version">Envelope format version.</param>
    /// <param name="EnrollmentId">Opaque enrollment identifier used for replay protection.</param>
    /// <param name="CreatedAtUtc">Creation timestamp in UTC.</param>
    /// <param name="TenantId">Tenant identifier.</param>
    /// <param name="UserId">User identifier.</param>
    /// <param name="DeviceId">Device identifier.</param>
    /// <param name="AadString">AAD used to bind metadata to the encrypted payload.</param>
    /// <param name="Envelope">Hybrid envelope carrying the encrypted payload.</param>
    int Version,
    string EnrollmentId,
    DateTimeOffset CreatedAtUtc,
    string TenantId,
    string UserId,
    string DeviceId,
    string AadString,
    HybridEnvelopeRecord Envelope);

/// <summary>Enrollment payload carrying a wrapped user access key.</summary>
/// <remarks>
/// Architecture: Crypto. Delivers a device-wrapped UAK without exposing plaintext to metadata storage.
/// Invariants: WrappedUak must be encrypted under the device-specific key from the hybrid envelope.
/// </remarks>
public sealed record EnrollmentPayloadRecord(
    /// <param name="Version">Payload format version.</param>
    /// <param name="TenantId">Tenant identifier.</param>
    /// <param name="UserId">User identifier.</param>
    /// <param name="DeviceId">Device identifier.</param>
    /// <param name="UserAccessKeyId">Identifier for the wrapped UAK.</param>
    /// <param name="WrappedUak">UAK wrapped under the device-specific key.</param>
    int Version,
    string TenantId,
    string UserId,
    string DeviceId,
    string UserAccessKeyId,
    WrappedKeyBlob WrappedUak);
