using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Unlocks a device by decrypting cached secrets.</summary>
/// <remarks>
/// This provides demo-level quick unlock without retyping the user passphrase for every operation.
/// </remarks>
public sealed class UnlockDeviceUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly ILocalSecretProtector _secretProtector;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the device unlock use case.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected so local protection can be replaced in tests.
    /// </remarks>
    public UnlockDeviceUseCase(
        IMetadataStore metadataStore,
        ILocalSecretProtector secretProtector,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _secretProtector = secretProtector;
        _trace = trace;
    }

    /// <summary>
    /// Decrypts and returns the cached user access key for the device.
    /// </summary>
    /// <remarks>
    /// The caller is responsible for handling the returned key securely in memory.
    /// </remarks>
    public async Task<byte[]> ExecuteAsync(DeviceId deviceId, CancellationToken cancellationToken)
    {
        var device = await _metadataStore.GetDeviceAsync(deviceId, cancellationToken);
        if (string.IsNullOrWhiteSpace(device.DeviceProtectedUakB64))
        {
            throw new MetadataNotFoundException("Device has no protected user access key.");
        }

        var protectedUak = Base64Helpers.Decode(device.DeviceProtectedUakB64);
        var purpose = BuildUakPurpose(device.UserId, device.DeviceId, device.UserAccessKeyId);
        var uak = _secretProtector.Unprotect(protectedUak, purpose);
        _trace.Trace(TraceCategories.Keys, $"Unlocked device '{deviceId}'.");
        return uak;
    }

    private static string BuildUakPurpose(UserId userId, DeviceId deviceId, string uakId)
        => $"device-uak|user={userId}|device={deviceId}|keyId={uakId}";
}
