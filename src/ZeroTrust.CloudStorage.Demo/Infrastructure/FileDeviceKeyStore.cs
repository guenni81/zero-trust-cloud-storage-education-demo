using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Infrastructure;

/// <summary>File-based device key store protected by a local secret protector.</summary>
/// <remarks>
/// This enables device enrollment while keeping private keys encrypted at rest.
/// </remarks>
public sealed class FileDeviceKeyStore : IDeviceKeyStore
{
    private const int CurrentSchemaVersion = 1;
    private readonly string _rootPath;
    private readonly ILocalSecretProtector _protector;
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true
    };

    /// <summary>
    /// Creates a device key store protected by the given local protector.
    /// </summary>
    /// <remarks>
    /// The protector abstracts DPAPI or passphrase-based protection depending on platform.
    /// </remarks>
    public FileDeviceKeyStore(ILocalSecretProtector protector, string rootPath = "./store/keys/")
    {
        _protector = protector;
        _rootPath = rootPath;
        Directory.CreateDirectory(Path.Combine(_rootPath, "device"));
    }

    /// <summary>
    /// Saves device key material with private keys protected at rest.
    /// </summary>
    /// <remarks>
    /// Public keys remain in plaintext because they are not secret by design.
    /// </remarks>
    public async Task SaveAsync(
        DeviceId deviceId,
        byte[] classicPublicKey,
        byte[] classicPrivateKey,
        byte[] pqPublicKey,
        byte[] pqPrivateKey,
        CancellationToken cancellationToken)
    {
        var classicProtected = _protector.Protect(classicPrivateKey, BuildPurpose(deviceId, "classic-private"));
        var pqProtected = _protector.Protect(pqPrivateKey, BuildPurpose(deviceId, "pq-private"));

        var record = new DeviceKeyRecord(
            CurrentSchemaVersion,
            Base64Helpers.Encode(classicPublicKey),
            Base64Helpers.Encode(pqPublicKey),
            Base64Helpers.Encode(classicProtected),
            Base64Helpers.Encode(pqProtected));

        var json = JsonSerializer.Serialize(record, SerializerOptions);
        await File.WriteAllTextAsync(GetPath(deviceId), json, cancellationToken);
    }

    /// <summary>
    /// Loads device key material and unprotects private keys.
    /// </summary>
    /// <remarks>
    /// Used by enrollment acceptance to decrypt payloads locally.
    /// </remarks>
    public async Task<DeviceKeyMaterial> LoadAsync(DeviceId deviceId, CancellationToken cancellationToken)
    {
        var path = GetPath(deviceId);
        if (!File.Exists(path))
        {
            throw new MetadataNotFoundException("Device key material was not found.");
        }

        var json = await File.ReadAllTextAsync(path, cancellationToken);
        var record = JsonSerializer.Deserialize<DeviceKeyRecord>(json, SerializerOptions);
        if (record is null)
        {
            throw new MetadataStoreException("Device key record could not be parsed.");
        }

        var classicPrivate = _protector.Unprotect(
            Base64Helpers.Decode(record.ClassicPrivateProtectedB64),
            BuildPurpose(deviceId, "classic-private"));

        var pqPrivate = _protector.Unprotect(
            Base64Helpers.Decode(record.PqPrivateProtectedB64),
            BuildPurpose(deviceId, "pq-private"));

        return new DeviceKeyMaterial(
            Base64Helpers.Decode(record.ClassicPublicKeyB64),
            classicPrivate,
            Base64Helpers.Decode(record.PqPublicKeyB64),
            pqPrivate);
    }

    private string GetPath(DeviceId deviceId)
        => Path.Combine(_rootPath, "device", $"{deviceId.Value}.json");

    private static string BuildPurpose(DeviceId deviceId, string label)
        => $"device-key|device={deviceId}|{label}";

    private sealed record DeviceKeyRecord(
        [property: JsonPropertyName("schema_version")] int SchemaVersion,
        [property: JsonPropertyName("classic_public_b64")] string ClassicPublicKeyB64,
        [property: JsonPropertyName("pq_public_b64")] string PqPublicKeyB64,
        [property: JsonPropertyName("classic_private_protected_b64")] string ClassicPrivateProtectedB64,
        [property: JsonPropertyName("pq_private_protected_b64")] string PqPrivateProtectedB64);
}
