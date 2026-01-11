using System.Text.Json;
using System.Text.Json.Serialization;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;

namespace ZeroTrust.CloudStorage.Demo.Infrastructure;

/// <summary>File-backed replay cache for enrollment identifiers.</summary>
/// <remarks>
/// Prevents accepting the same enrollment package more than once on a device.
/// </remarks>
public sealed class FileEnrollmentReplayCache : IEnrollmentReplayCache
{
    private const int CurrentSchemaVersion = 1;
    private readonly string _path;
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true
    };

    /// <summary>
    /// Creates a replay cache stored under the given root path.
    /// </summary>
    /// <remarks>
    /// This is local-only and should be cleared if the device is reset.
    /// </remarks>
    public FileEnrollmentReplayCache(string rootPath = "./store/keys/")
    {
        Directory.CreateDirectory(Path.Combine(rootPath, "enroll"));
        _path = Path.Combine(rootPath, "enroll", "used.json");
    }

    /// <summary>
    /// Attempts to register an enrollment id and returns false if it was seen before.
    /// </summary>
    /// <remarks>
    /// This provides demo-level replay protection by tracking used ids.
    /// </remarks>
    public async Task<bool> TryRegisterAsync(string enrollmentId, CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(enrollmentId))
        {
            throw new ArgumentException("Enrollment identifier must not be empty.", nameof(enrollmentId));
        }

        var record = await LoadAsync(cancellationToken);
        if (record.Ids.Contains(enrollmentId))
        {
            return false;
        }

        record.Ids.Add(enrollmentId);
        var json = JsonSerializer.Serialize(record, SerializerOptions);
        await File.WriteAllTextAsync(_path, json, cancellationToken);
        return true;
    }

    private async Task<EnrollmentReplayRecord> LoadAsync(CancellationToken cancellationToken)
    {
        if (!File.Exists(_path))
        {
            return new EnrollmentReplayRecord(CurrentSchemaVersion, new HashSet<string>(StringComparer.Ordinal));
        }

        var json = await File.ReadAllTextAsync(_path, cancellationToken);
        var record = JsonSerializer.Deserialize<EnrollmentReplayRecord>(json, SerializerOptions);
        if (record is null)
        {
            throw new InvalidOperationException("Enrollment replay cache could not be parsed.");
        }

        return record;
    }

    private sealed record EnrollmentReplayRecord(
        [property: JsonPropertyName("schema_version")] int SchemaVersion,
        [property: JsonPropertyName("ids")] HashSet<string> Ids);
}
