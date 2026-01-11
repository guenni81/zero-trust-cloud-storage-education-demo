using System.Text;
using System.Text.Json;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Crypto.Envelope;
using ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Accepts an enrollment package and stores protected secrets on the device.</summary>
/// <remarks>
/// This is the device-side counterpart to enrollment creation and enforces replay protection.
/// </remarks>
public sealed class EnrollmentAcceptUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly IDeviceKeyStore _deviceKeyStore;
    private readonly ILocalSecretProtector _secretProtector;
    private readonly IEnrollmentReplayCache _replayCache;
    private readonly HybridEnvelope _envelope;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the enrollment acceptance use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected so replay caches and protection strategies are replaceable.
    /// </remarks>
    public EnrollmentAcceptUseCase(
        IMetadataStore metadataStore,
        IDeviceKeyStore deviceKeyStore,
        ILocalSecretProtector secretProtector,
        IEnrollmentReplayCache replayCache,
        HybridEnvelope envelope,
        AesGcmAead aead,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _deviceKeyStore = deviceKeyStore;
        _secretProtector = secretProtector;
        _replayCache = replayCache;
        _envelope = envelope;
        _aead = aead;
        _trace = trace;
    }

    /// <summary>
    /// Accepts an enrollment package, decrypts it, and stores the protected UAK.
    /// </summary>
    /// <remarks>
    /// Enrollment IDs are recorded to prevent reuse on the same device.
    /// </remarks>
    public async Task ExecuteAsync(EnrollmentPackageRecord package, CancellationToken cancellationToken)
    {
        if (!await _replayCache.TryRegisterAsync(package.EnrollmentId, cancellationToken))
        {
            throw new InvalidOperationException("Enrollment package was already used.");
        }

        var deviceId = new DeviceId(package.DeviceId);
        var device = await _metadataStore.GetDeviceAsync(deviceId, cancellationToken);

        var keys = await _deviceKeyStore.LoadAsync(deviceId, cancellationToken);
        var classicPrivate = new PrivateKeyBytes(keys.ClassicPrivateKey);

        var (payloadBytes, sessionKey) = _envelope.OpenWithSessionKey(
            package.Envelope,
            classicPrivate,
            keys.PqPrivateKey);

        var payloadJson = Encoding.UTF8.GetString(payloadBytes);
        var payload = JsonSerializer.Deserialize<EnrollmentPayloadRecord>(payloadJson);
        if (payload is null)
        {
            throw new InvalidOperationException("Enrollment payload could not be parsed.");
        }

        if (payload.DeviceId != package.DeviceId || payload.UserId != package.UserId)
        {
            throw new InvalidOperationException("Enrollment payload does not match the package metadata.");
        }

        var uak = UnwrapUak(sessionKey, payload.WrappedUak);
        var protectedUak = _secretProtector.Protect(uak, BuildUakPurpose(device.UserId, device.DeviceId, payload.UserAccessKeyId));

        var updated = device with
        {
            UserAccessKeyId = payload.UserAccessKeyId,
            DeviceProtectedUakB64 = Base64Helpers.Encode(protectedUak)
        };

        await _metadataStore.UpdateDeviceAsync(updated, cancellationToken);
        var grant = new DeviceGrant(device.UserId, device.DeviceId, payload.WrappedUak);
        try
        {
            await _metadataStore.UpdateDeviceGrantAsync(grant, cancellationToken);
        }
        catch (MetadataNotFoundException)
        {
            await _metadataStore.CreateDeviceGrantAsync(grant, cancellationToken);
        }
        _trace.Trace(TraceCategories.Envelope, $"Enrollment package '{package.EnrollmentId}' accepted.");
    }

    private static string BuildUakPurpose(UserId userId, DeviceId deviceId, string uakId)
        => $"device-uak|user={userId}|device={deviceId}|keyId={uakId}";

    private byte[] UnwrapUak(byte[] sessionKey, WrappedKeyBlob wrapped)
    {
        if (wrapped.AeadAlgId != AeadAlgorithmId.Aes256Gcm)
        {
            throw new MetadataStoreException("Unsupported AEAD algorithm for device UAK.");
        }

        var nonce = Base64Helpers.Decode(wrapped.NonceB64);
        var ciphertext = Base64Helpers.Decode(wrapped.CtB64);
        var tag = Base64Helpers.Decode(wrapped.TagB64);
        var aad = Encoding.UTF8.GetBytes(wrapped.AadString);

        return _aead.Decrypt(
            sessionKey,
            nonce,
            ciphertext,
            tag,
            aad,
            purpose: "unwrap-uak-device",
            targetKeyId: wrapped.KeyId,
            aadString: wrapped.AadString);
    }
}
