using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Crypto.Envelope;
using ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Creates an enrollment package for a new device.</summary>
/// <remarks>
/// This uses a hybrid envelope to deliver a UAK securely to the enrolling device.
/// </remarks>
public sealed class EnrollmentCreateUseCase
{
    private const int EnvelopeVersion = 1;
    private const int PayloadVersion = 1;

    private readonly IMetadataStore _metadataStore;
    private readonly HybridEnvelope _envelope;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the enrollment creation use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to decouple metadata access from encryption logic.
    /// </remarks>
    public EnrollmentCreateUseCase(
        IMetadataStore metadataStore,
        HybridEnvelope envelope,
        AesGcmAead aead,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _envelope = envelope;
        _aead = aead;
        _trace = trace;
    }

    /// <summary>
    /// Builds a hybrid-encrypted enrollment package for the target device.
    /// </summary>
    /// <remarks>
    /// AAD binds tenant/user/device/nonce/timestamp to mitigate tampering and replay.
    /// </remarks>
    public async Task<EnrollmentPackageRecord> ExecuteAsync(
        TenantId tenantId,
        UserId userId,
        DeviceId deviceId,
        string userAccessKeyId,
        byte[] userAccessKey,
        CancellationToken cancellationToken)
    {
        _ = await _metadataStore.GetTenantAsync(tenantId, cancellationToken);
        _ = await _metadataStore.GetUserAsync(userId, cancellationToken);

        var device = await _metadataStore.GetDeviceAsync(deviceId, cancellationToken);
        if (device.UserId != userId)
        {
            throw new InvalidOperationException("Device is not associated with the specified user.");
        }

        if (string.IsNullOrWhiteSpace(device.ClassicPublicKeyB64) || string.IsNullOrWhiteSpace(device.PqPublicKeyB64))
        {
            throw new InvalidOperationException("Device public keys are missing.");
        }

        var enrollmentId = Guid.NewGuid().ToString("N");
        var createdAt = DateTimeOffset.UtcNow;
        var nonce = RandomNumberGenerator.GetBytes(12);
        var nonceB64 = Base64Helpers.Encode(nonce);
        // AAD binds identity, version, timestamp, and nonce to prevent replay and substitution.
        var aadString = $"enroll|tenant={tenantId}|user={userId}|device={deviceId}|ver={EnvelopeVersion}|ts={createdAt:O}|nonce={nonceB64}|id={enrollmentId}";

        var classicAgreement = new X25519KeyAgreement(_trace);
        var (senderPublic, senderPrivate) = classicAgreement.GenerateKeyPair();
        var receiverClassic = new PublicKeyBytes(Base64Helpers.Decode(device.ClassicPublicKeyB64));
        var receiverPq = Base64Helpers.Decode(device.PqPublicKeyB64);
        var handshakeSalt = RandomNumberGenerator.GetBytes(32);

        var keyMaterial = _envelope.DeriveKeyMaterial(
            aadString,
            handshakeSalt,
            senderPrivate,
            senderPublic,
            receiverClassic,
            receiverPq);

        var wrappedUak = BuildWrappedUak(tenantId, userId, deviceId, userAccessKeyId, userAccessKey, keyMaterial.SessionKey);
        var payload = new EnrollmentPayloadRecord(
            PayloadVersion,
            tenantId.Value,
            userId.Value,
            deviceId.Value,
            userAccessKeyId,
            wrappedUak);

        var payloadJson = JsonSerializer.Serialize(payload);
        var payloadBytes = Encoding.UTF8.GetBytes(payloadJson);

        var envelope = _envelope.CreateWithKeyMaterial(payloadBytes, aadString, keyMaterial);

        _trace.Trace(TraceCategories.Envelope, $"Created enrollment package '{enrollmentId}'.");
        return new EnrollmentPackageRecord(
            EnvelopeVersion,
            enrollmentId,
            createdAt,
            tenantId.Value,
            userId.Value,
            deviceId.Value,
            aadString,
            envelope);
    }

    private WrappedKeyBlob BuildWrappedUak(
        TenantId tenantId,
        UserId userId,
        DeviceId deviceId,
        string userAccessKeyId,
        byte[] userAccessKey,
        byte[] sessionKey)
    {
        var aadString = BuildUakAad(tenantId, userId, deviceId, userAccessKeyId);
        var aadBytes = Encoding.UTF8.GetBytes(aadString);
        var (nonce, ciphertext, tag) = _aead.Encrypt(
            sessionKey,
            userAccessKey,
            aadBytes,
            purpose: "wrap-uak-device",
            targetKeyId: userAccessKeyId,
            aadString: aadString);
        _trace.Trace(TraceCategories.Keys, $"Wrapped UAK '{userAccessKeyId}' for device '{deviceId}'.");

        return new WrappedKeyBlob(
            userAccessKeyId,
            AeadAlgorithmId.Aes256Gcm,
            Base64Helpers.Encode(nonce),
            Base64Helpers.Encode(ciphertext),
            Base64Helpers.Encode(tag),
            aadString);
    }

    private static string BuildUakAad(TenantId tenantId, UserId userId, DeviceId deviceId, string uakId)
        => $"device-uak|tenant={tenantId}|user={userId}|device={deviceId}|keyId={uakId}";
}
