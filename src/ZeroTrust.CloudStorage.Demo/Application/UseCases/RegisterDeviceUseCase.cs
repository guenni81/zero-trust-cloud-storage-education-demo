using System.Text;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Registers a device and caches a protected user access key.</summary>
/// <remarks>
/// This supports quick unlock by storing device-protected secrets locally.
/// </remarks>
public sealed class RegisterDeviceUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly IDeviceKeyStore _deviceKeyStore;
    private readonly ILocalSecretProtector _secretProtector;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the device registration use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to keep device storage and key protection decoupled.
    /// </remarks>
    public RegisterDeviceUseCase(
        IMetadataStore metadataStore,
        IDeviceKeyStore deviceKeyStore,
        ILocalSecretProtector secretProtector,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _deviceKeyStore = deviceKeyStore;
        _secretProtector = secretProtector;
        _trace = trace;
    }

    /// <summary>
    /// Registers a device and stores its protected key material.
    /// </summary>
    /// <remarks>
    /// Public keys are saved for enrollment; private keys are locally protected.
    /// </remarks>
    public async Task<DeviceRecord> ExecuteAsync(
        UserId userId,
        DeviceId deviceId,
        string userAccessKeyId,
        byte[] userAccessKey,
        string deviceName,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(deviceName))
        {
            throw new ArgumentException("Device name must not be empty.", nameof(deviceName));
        }

        _ = await _metadataStore.GetUserAsync(userId, cancellationToken);
        var purpose = BuildUakPurpose(userId, deviceId, userAccessKeyId);
        var protectedUak = _secretProtector.Protect(userAccessKey, purpose);

        var classicAgreement = new Crypto.PublicKey.X25519KeyAgreement(_trace);
        var (classicPublic, classicPrivate) = classicAgreement.GenerateKeyPair();
        var pqKem = new Crypto.Pq.MlKem768Adapter(_trace);
        var (pqPublic, pqPrivate) = pqKem.GenerateKeyPair();

        await _deviceKeyStore.SaveAsync(
            deviceId,
            classicPublic.Value,
            classicPrivate.Value,
            pqPublic,
            pqPrivate,
            cancellationToken);

        var record = new DeviceRecord(
            userId,
            deviceId,
            deviceName,
            DateTimeOffset.UtcNow,
            userAccessKeyId,
            Base64Helpers.Encode(protectedUak),
            null,
            Base64Helpers.Encode(classicPublic.Value),
            Base64Helpers.Encode(pqPublic));

        try
        {
            await _metadataStore.CreateDeviceAsync(record, cancellationToken);
        }
        catch (MetadataConflictException)
        {
            await _metadataStore.UpdateDeviceAsync(record, cancellationToken);
        }

        _trace.Trace(TraceCategories.Keys, $"Device '{deviceId}' registered for user '{userId}'.");
        return record;
    }

    private static string BuildUakPurpose(UserId userId, DeviceId deviceId, string uakId)
        => $"device-uak|user={userId}|device={deviceId}|keyId={uakId}";
}
