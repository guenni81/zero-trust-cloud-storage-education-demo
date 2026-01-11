using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>Stores device keypairs protected by a local secret protector.</summary>
/// <remarks>
/// This allows enrollment workflows to rely on locally protected private keys.
/// </remarks>
public interface IDeviceKeyStore
{
    /// <summary>
    /// Saves device key material with private keys protected at rest.
    /// </summary>
    /// <remarks>
    /// Public keys are stored in plaintext for enrollment purposes.
    /// </remarks>
    Task SaveAsync(
        DeviceId deviceId,
        byte[] classicPublicKey,
        byte[] classicPrivateKey,
        byte[] pqPublicKey,
        byte[] pqPrivateKey,
        CancellationToken cancellationToken);

    /// <summary>
    /// Loads device key material and unprotects private keys.
    /// </summary>
    /// <remarks>
    /// Used when accepting enrollment packages on the device.
    /// </remarks>
    Task<DeviceKeyMaterial> LoadAsync(DeviceId deviceId, CancellationToken cancellationToken);
}

/// <summary>Loaded device key material.</summary>
/// <remarks>
/// Bundles both classical and post-quantum keypairs for hybrid enrollment.
/// </remarks>
public sealed record DeviceKeyMaterial(
    byte[] ClassicPublicKey,
    byte[] ClassicPrivateKey,
    byte[] PqPublicKey,
    byte[] PqPrivateKey);
