using System.Text.Json;
using System.Text.Json.Serialization;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Infrastructure;

/// <summary>File-based metadata store with JSON envelopes and schema versions.</summary>
/// <remarks>
/// This is the demo stand-in for an untrusted metadata service.
/// </remarks>
public sealed class FileMetadataStore : IMetadataStore
{
    private const int CurrentSchemaVersion = 1;
    private readonly string _rootPath;
    private readonly ITraceSink _trace;
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true
    };

    public FileMetadataStore(ITraceSink trace, string rootPath = "./store/meta/")
    {
        _rootPath = rootPath;
        _trace = trace;
        Directory.CreateDirectory(_rootPath);
        Directory.CreateDirectory(Path.Combine(_rootPath, "user"));
        Directory.CreateDirectory(Path.Combine(_rootPath, "device"));
        Directory.CreateDirectory(Path.Combine(_rootPath, "device-grant"));
        Directory.CreateDirectory(Path.Combine(_rootPath, "tenant-membership"));
        Directory.CreateDirectory(Path.Combine(_rootPath, "tenant-grant"));
        Directory.CreateDirectory(Path.Combine(_rootPath, "vault-grant"));
    }

    /// <inheritdoc />
    public Task CreateTenantAsync(TenantRecord record, CancellationToken cancellationToken)
        => CreateAsync(GetTenantPath(record.TenantId), record, "tenant", cancellationToken);

    /// <inheritdoc />
    public Task<TenantRecord> GetTenantAsync(TenantId tenantId, CancellationToken cancellationToken)
        => ReadAsync<TenantRecord>(GetTenantPath(tenantId), "tenant", cancellationToken);

    /// <inheritdoc />
    public Task UpdateTenantAsync(TenantRecord record, CancellationToken cancellationToken)
        => UpdateAsync(GetTenantPath(record.TenantId), record, "tenant", cancellationToken);

    /// <inheritdoc />
    public Task DeleteTenantAsync(TenantId tenantId, CancellationToken cancellationToken)
        => DeleteAsync(GetTenantPath(tenantId), "tenant", cancellationToken);

    /// <inheritdoc />
    public Task CreateUserAsync(UserRecord record, CancellationToken cancellationToken)
        => CreateAsync(GetUserPath(record.UserId), record, "user", cancellationToken);

    /// <inheritdoc />
    public Task<UserRecord> GetUserAsync(UserId userId, CancellationToken cancellationToken)
        => ReadAsync<UserRecord>(GetUserPath(userId), "user", cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<UserRecord>> ListUsersAsync(CancellationToken cancellationToken)
        => ListAsync<UserRecord>(GetUserFolder(), "user", cancellationToken);

    /// <inheritdoc />
    public Task UpdateUserAsync(UserRecord record, CancellationToken cancellationToken)
        => UpdateAsync(GetUserPath(record.UserId), record, "user", cancellationToken);

    /// <inheritdoc />
    public Task DeleteUserAsync(UserId userId, CancellationToken cancellationToken)
        => DeleteAsync(GetUserPath(userId), "user", cancellationToken);

    /// <inheritdoc />
    public Task CreateDeviceAsync(DeviceRecord record, CancellationToken cancellationToken)
        => CreateAsync(GetDevicePath(record.DeviceId), record, "device", cancellationToken);

    /// <inheritdoc />
    public Task<DeviceRecord> GetDeviceAsync(DeviceId deviceId, CancellationToken cancellationToken)
        => ReadAsync<DeviceRecord>(GetDevicePath(deviceId), "device", cancellationToken);

    /// <inheritdoc />
    public Task UpdateDeviceAsync(DeviceRecord record, CancellationToken cancellationToken)
        => UpdateAsync(GetDevicePath(record.DeviceId), record, "device", cancellationToken);

    /// <inheritdoc />
    public Task DeleteDeviceAsync(DeviceId deviceId, CancellationToken cancellationToken)
        => DeleteAsync(GetDevicePath(deviceId), "device", cancellationToken);

    public Task CreateDeviceGrantAsync(DeviceGrant record, CancellationToken cancellationToken)
        => CreateAsync(GetDeviceGrantPath(record.UserId, record.DeviceId), record, "device grant", cancellationToken);

    public Task<DeviceGrant> GetDeviceGrantAsync(UserId userId, DeviceId deviceId, CancellationToken cancellationToken)
        => ReadAsync<DeviceGrant>(GetDeviceGrantPath(userId, deviceId), "device grant", cancellationToken);

    public Task UpdateDeviceGrantAsync(DeviceGrant record, CancellationToken cancellationToken)
        => UpdateAsync(GetDeviceGrantPath(record.UserId, record.DeviceId), record, "device grant", cancellationToken);

    public Task DeleteDeviceGrantAsync(UserId userId, DeviceId deviceId, CancellationToken cancellationToken)
        => DeleteAsync(GetDeviceGrantPath(userId, deviceId), "device grant", cancellationToken);

    /// <inheritdoc />
    public Task CreateTenantMembershipAsync(TenantMembershipRecord record, CancellationToken cancellationToken)
        => CreateAsync(GetTenantMembershipPath(record.TenantId, record.UserId), record, "tenant membership", cancellationToken);

    /// <inheritdoc />
    public Task<TenantMembershipRecord> GetTenantMembershipAsync(TenantId tenantId, UserId userId, CancellationToken cancellationToken)
        => ReadAsync<TenantMembershipRecord>(GetTenantMembershipPath(tenantId, userId), "tenant membership", cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<TenantMembershipRecord>> ListTenantMembershipsAsync(TenantId tenantId, CancellationToken cancellationToken)
        => ListAsync<TenantMembershipRecord>(GetTenantMembershipFolder(tenantId), "tenant membership", cancellationToken);

    /// <inheritdoc />
    public Task UpdateTenantMembershipAsync(TenantMembershipRecord record, CancellationToken cancellationToken)
        => UpdateAsync(GetTenantMembershipPath(record.TenantId, record.UserId), record, "tenant membership", cancellationToken);

    /// <inheritdoc />
    public Task DeleteTenantMembershipAsync(TenantId tenantId, UserId userId, CancellationToken cancellationToken)
        => DeleteAsync(GetTenantMembershipPath(tenantId, userId), "tenant membership", cancellationToken);

    /// <inheritdoc />
    public Task CreateTenantGrantAsync(TenantGrant record, CancellationToken cancellationToken)
        => CreateAsync(GetTenantGrantPath(record.TenantId, record.UserId), record, "tenant grant", cancellationToken);

    /// <inheritdoc />
    public Task<TenantGrant> GetTenantGrantAsync(TenantId tenantId, UserId userId, CancellationToken cancellationToken)
        => ReadAsync<TenantGrant>(GetTenantGrantPath(tenantId, userId), "tenant grant", cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<TenantGrant>> ListTenantGrantsAsync(TenantId tenantId, CancellationToken cancellationToken)
        => ListAsync<TenantGrant>(GetTenantGrantFolder(tenantId), "tenant grant", cancellationToken);

    /// <inheritdoc />
    public Task UpdateTenantGrantAsync(TenantGrant record, CancellationToken cancellationToken)
        => UpdateAsync(GetTenantGrantPath(record.TenantId, record.UserId), record, "tenant grant", cancellationToken);

    /// <inheritdoc />
    public Task DeleteTenantGrantAsync(TenantId tenantId, UserId userId, CancellationToken cancellationToken)
        => DeleteAsync(GetTenantGrantPath(tenantId, userId), "tenant grant", cancellationToken);

    /// <inheritdoc />
    public Task CreateVaultAsync(VaultRecord record, CancellationToken cancellationToken)
        => CreateAsync(GetVaultPath(record.TenantId, record.VaultId), record, "vault", cancellationToken);

    /// <inheritdoc />
    public Task<VaultRecord> GetVaultAsync(TenantId tenantId, VaultId vaultId, CancellationToken cancellationToken)
        => ReadAsync<VaultRecord>(GetVaultPath(tenantId, vaultId), "vault", cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<VaultRecord>> ListVaultsAsync(TenantId tenantId, CancellationToken cancellationToken)
        => ListAsync<VaultRecord>(GetVaultFolder(tenantId), "vault", cancellationToken);

    /// <inheritdoc />
    public Task UpdateVaultAsync(VaultRecord record, CancellationToken cancellationToken)
        => UpdateAsync(GetVaultPath(record.TenantId, record.VaultId), record, "vault", cancellationToken);

    /// <inheritdoc />
    public Task DeleteVaultAsync(TenantId tenantId, VaultId vaultId, CancellationToken cancellationToken)
        => DeleteAsync(GetVaultPath(tenantId, vaultId), "vault", cancellationToken);

    /// <inheritdoc />
    public Task CreateVaultGrantAsync(VaultGrant record, CancellationToken cancellationToken)
        => CreateAsync(GetVaultGrantPath(record.TenantId, record.VaultId, record.UserId), record, "vault grant", cancellationToken);

    /// <inheritdoc />
    public Task<VaultGrant> GetVaultGrantAsync(TenantId tenantId, VaultId vaultId, UserId userId, CancellationToken cancellationToken)
        => ReadAsync<VaultGrant>(GetVaultGrantPath(tenantId, vaultId, userId), "vault grant", cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<VaultGrant>> ListVaultGrantsAsync(TenantId tenantId, VaultId vaultId, CancellationToken cancellationToken)
        => ListAsync<VaultGrant>(GetVaultGrantFolder(tenantId, vaultId), "vault grant", cancellationToken);

    public async Task<IReadOnlyList<VaultGrant>> ListVaultGrantsForUserAsync(
        TenantId tenantId,
        UserId userId,
        CancellationToken cancellationToken)
    {
        var tenantFolder = GetVaultGrantTenantFolder(tenantId);
        if (!Directory.Exists(tenantFolder))
        {
            return Array.Empty<VaultGrant>();
        }

        var results = new List<VaultGrant>();
        foreach (var vaultFolder in Directory.EnumerateDirectories(tenantFolder))
        {
            var path = Path.Combine(vaultFolder, $"{userId.Value}.json");
            if (!File.Exists(path))
            {
                continue;
            }

            var grant = await ReadAsync<VaultGrant>(path, "vault grant", cancellationToken);
            results.Add(grant);
        }

        return results;
    }

    /// <inheritdoc />
    public Task UpdateVaultGrantAsync(VaultGrant record, CancellationToken cancellationToken)
        => UpdateAsync(GetVaultGrantPath(record.TenantId, record.VaultId, record.UserId), record, "vault grant", cancellationToken);

    /// <inheritdoc />
    public Task DeleteVaultGrantAsync(TenantId tenantId, VaultId vaultId, UserId userId, CancellationToken cancellationToken)
        => DeleteAsync(GetVaultGrantPath(tenantId, vaultId, userId), "vault grant", cancellationToken);

    /// <inheritdoc />
    public Task CreateEpochAsync(EpochRecord record, CancellationToken cancellationToken)
        => CreateAsync(GetEpochPath(record.TenantId, record.VaultId, record.EpochId), record, "epoch", cancellationToken);

    /// <inheritdoc />
    public Task<EpochRecord> GetEpochAsync(TenantId tenantId, VaultId vaultId, EpochId epochId, CancellationToken cancellationToken)
        => ReadAsync<EpochRecord>(GetEpochPath(tenantId, vaultId, epochId), "epoch", cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<EpochRecord>> ListEpochsAsync(TenantId tenantId, VaultId vaultId, CancellationToken cancellationToken)
        => ListAsync<EpochRecord>(GetEpochFolder(tenantId, vaultId), "epoch", cancellationToken);

    /// <inheritdoc />
    public Task UpdateEpochAsync(EpochRecord record, CancellationToken cancellationToken)
        => UpdateAsync(GetEpochPath(record.TenantId, record.VaultId, record.EpochId), record, "epoch", cancellationToken);

    /// <inheritdoc />
    public Task DeleteEpochAsync(TenantId tenantId, VaultId vaultId, EpochId epochId, CancellationToken cancellationToken)
        => DeleteAsync(GetEpochPath(tenantId, vaultId, epochId), "epoch", cancellationToken);

    /// <inheritdoc />
    public Task CreateSnapshotAsync(SnapshotRecord record, CancellationToken cancellationToken)
        => CreateAsync(GetSnapshotPath(record.TenantId, record.VaultId, record.SnapshotId), record, "snapshot", cancellationToken);

    /// <inheritdoc />
    public Task<SnapshotRecord> GetSnapshotAsync(TenantId tenantId, VaultId vaultId, SnapshotId snapshotId, CancellationToken cancellationToken)
        => ReadAsync<SnapshotRecord>(GetSnapshotPath(tenantId, vaultId, snapshotId), "snapshot", cancellationToken);

    /// <inheritdoc />
    public Task<IReadOnlyList<SnapshotRecord>> ListSnapshotsAsync(TenantId tenantId, VaultId vaultId, CancellationToken cancellationToken)
        => ListAsync<SnapshotRecord>(GetSnapshotFolder(tenantId, vaultId), "snapshot", cancellationToken);

    /// <inheritdoc />
    public Task UpdateSnapshotAsync(SnapshotRecord record, CancellationToken cancellationToken)
        => UpdateAsync(GetSnapshotPath(record.TenantId, record.VaultId, record.SnapshotId), record, "snapshot", cancellationToken);

    /// <inheritdoc />
    public Task DeleteSnapshotAsync(TenantId tenantId, VaultId vaultId, SnapshotId snapshotId, CancellationToken cancellationToken)
        => DeleteAsync(GetSnapshotPath(tenantId, vaultId, snapshotId), "snapshot", cancellationToken);

    /// <inheritdoc />
    public Task CreateChunkAsync(ChunkRecord record, CancellationToken cancellationToken)
        => CreateAsync(GetChunkPath(record.TenantId, record.VaultId, record.SnapshotId, record.ChunkIndex), record, "chunk", cancellationToken);

    /// <inheritdoc />
    public Task<ChunkRecord> GetChunkAsync(
        TenantId tenantId,
        VaultId vaultId,
        SnapshotId snapshotId,
        int chunkIndex,
        CancellationToken cancellationToken)
        => ReadAsync<ChunkRecord>(GetChunkPath(tenantId, vaultId, snapshotId, chunkIndex), "chunk", cancellationToken);

    /// <inheritdoc />
    public Task UpdateChunkAsync(ChunkRecord record, CancellationToken cancellationToken)
        => UpdateAsync(GetChunkPath(record.TenantId, record.VaultId, record.SnapshotId, record.ChunkIndex), record, "chunk", cancellationToken);

    /// <inheritdoc />
    public Task DeleteChunkAsync(
        TenantId tenantId,
        VaultId vaultId,
        SnapshotId snapshotId,
        int chunkIndex,
        CancellationToken cancellationToken)
        => DeleteAsync(GetChunkPath(tenantId, vaultId, snapshotId, chunkIndex), "chunk", cancellationToken);

    private async Task CreateAsync<T>(string path, T record, string recordName, CancellationToken cancellationToken)
    {
        if (File.Exists(path))
        {
            throw new MetadataConflictException($"The {recordName} record already exists.");
        }

        await WriteAsync(path, record, recordName, cancellationToken);
    }

    private async Task UpdateAsync<T>(string path, T record, string recordName, CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
        {
            throw new MetadataNotFoundException($"The {recordName} record was not found.");
        }

        await WriteAsync(path, record, recordName, cancellationToken);
    }

    private async Task<T> ReadAsync<T>(string path, string recordName, CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
        {
            throw new MetadataNotFoundException($"The {recordName} record was not found.");
        }

        try
        {
            var json = await File.ReadAllTextAsync(path, cancellationToken);
            var envelope = JsonSerializer.Deserialize<MetadataEnvelope<T>>(json, SerializerOptions);
            if (envelope is null)
            {
                throw new MetadataStoreException($"The {recordName} record could not be parsed.");
            }

            var readData = new Dictionary<string, object?>
            {
                ["operation"] = "MetadataRead",
                ["recordType"] = recordName,
                ["path"] = path
            };
            AddIdData(envelope.Data, readData);
            _trace.Trace(TraceCategories.Storage, TraceEventMessage.Format("MetadataRead", readData));
            return envelope.Data;
        }
        catch (MetadataStoreException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            throw new MetadataStoreException($"Failed to read the {recordName} record.", ex);
        }
    }

    private async Task WriteAsync<T>(string path, T record, string recordName, CancellationToken cancellationToken)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path)!);
            var envelope = new MetadataEnvelope<T>(CurrentSchemaVersion, record);
            var json = JsonSerializer.Serialize(envelope, SerializerOptions);
            await File.WriteAllTextAsync(path, json, cancellationToken);
            var keyIds = FormatKeyIds(record);
            var data = new Dictionary<string, object?>
            {
                ["operation"] = "MetadataWrite",
                ["recordType"] = recordName,
                ["path"] = path
            };
            if (!string.IsNullOrWhiteSpace(keyIds))
            {
                data["keyIds"] = keyIds;
            }
            AddIdData(record, data);
            _trace.Trace(TraceCategories.Storage, TraceEventMessage.Format("MetadataWrite", data));
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new MetadataStoreException($"Failed to write the {recordName} record.", ex);
        }
    }

    private Task DeleteAsync(string path, string recordName, CancellationToken cancellationToken)
    {
        if (!File.Exists(path))
        {
            throw new MetadataNotFoundException($"The {recordName} record was not found.");
        }

        try
        {
            File.Delete(path);
            var deleteData = new Dictionary<string, object?>
            {
                ["operation"] = "MetadataDelete",
                ["recordType"] = recordName,
                ["path"] = path
            };
            _trace.Trace(TraceCategories.Storage, TraceEventMessage.Format("MetadataDelete", deleteData));
            return Task.CompletedTask;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new MetadataStoreException($"Failed to delete the {recordName} record.", ex);
        }
    }

    private string GetTenantPath(TenantId tenantId)
        => Path.Combine(_rootPath, "tenant", $"{tenantId.Value}.json");

    private string GetUserPath(UserId userId)
        => Path.Combine(_rootPath, "user", $"{userId.Value}.json");

    private string GetUserFolder()
        => Path.Combine(_rootPath, "user");

    private string GetDevicePath(DeviceId deviceId)
        => Path.Combine(_rootPath, "device", $"{deviceId.Value}.json");

    private string GetDeviceGrantPath(UserId userId, DeviceId deviceId)
        => Path.Combine(_rootPath, "device-grant", userId.Value, $"{deviceId.Value}.json");

    private string GetTenantMembershipPath(TenantId tenantId, UserId userId)
        => Path.Combine(_rootPath, "tenant-membership", tenantId.Value, $"{userId.Value}.json");

    private string GetTenantMembershipFolder(TenantId tenantId)
        => Path.Combine(_rootPath, "tenant-membership", tenantId.Value);

    private string GetTenantGrantPath(TenantId tenantId, UserId userId)
        => Path.Combine(_rootPath, "tenant-grant", tenantId.Value, $"{userId.Value}.json");

    private string GetTenantGrantFolder(TenantId tenantId)
        => Path.Combine(_rootPath, "tenant-grant", tenantId.Value);

    private string GetVaultPath(TenantId tenantId, VaultId vaultId)
        => Path.Combine(_rootPath, "vault", tenantId.Value, $"{vaultId.Value}.json");

    private string GetVaultFolder(TenantId tenantId)
        => Path.Combine(_rootPath, "vault", tenantId.Value);

    private string GetVaultGrantPath(TenantId tenantId, VaultId vaultId, UserId userId)
        => Path.Combine(_rootPath, "vault-grant", tenantId.Value, vaultId.Value, $"{userId.Value}.json");

    private string GetVaultGrantFolder(TenantId tenantId, VaultId vaultId)
        => Path.Combine(_rootPath, "vault-grant", tenantId.Value, vaultId.Value);

    private string GetVaultGrantTenantFolder(TenantId tenantId)
        => Path.Combine(_rootPath, "vault-grant", tenantId.Value);

    private string GetEpochPath(TenantId tenantId, VaultId vaultId, EpochId epochId)
        => Path.Combine(_rootPath, "epoch", tenantId.Value, vaultId.Value, $"{epochId.Value}.json");

    private string GetEpochFolder(TenantId tenantId, VaultId vaultId)
        => Path.Combine(_rootPath, "epoch", tenantId.Value, vaultId.Value);

    private string GetSnapshotPath(TenantId tenantId, VaultId vaultId, SnapshotId snapshotId)
        => Path.Combine(_rootPath, "snapshot", tenantId.Value, vaultId.Value, $"{snapshotId.Value}.json");

    private string GetSnapshotFolder(TenantId tenantId, VaultId vaultId)
        => Path.Combine(_rootPath, "snapshot", tenantId.Value, vaultId.Value);

    private string GetChunkPath(TenantId tenantId, VaultId vaultId, SnapshotId snapshotId, int chunkIndex)
        => Path.Combine(_rootPath, "chunks", tenantId.Value, vaultId.Value, snapshotId.Value, $"chunk_{chunkIndex}.json");

    private static void AddIdData<T>(T record, Dictionary<string, object?> data)
    {
        switch (record)
        {
            case TenantRecord tenant:
                data["tenantId"] = tenant.TenantId.Value;
                break;
            case UserRecord user:
                data["userId"] = user.UserId.Value;
                break;
            case DeviceRecord device:
                data["userId"] = device.UserId.Value;
                data["deviceId"] = device.DeviceId.Value;
                break;
            case TenantMembershipRecord membership:
                data["tenantId"] = membership.TenantId.Value;
                data["userId"] = membership.UserId.Value;
                break;
            case TenantGrant grant:
                data["tenantId"] = grant.TenantId.Value;
                data["userId"] = grant.UserId.Value;
                break;
            case VaultRecord vault:
                data["tenantId"] = vault.TenantId.Value;
                data["vaultId"] = vault.VaultId.Value;
                break;
            case VaultGrant vaultGrant:
                data["tenantId"] = vaultGrant.TenantId.Value;
                data["vaultId"] = vaultGrant.VaultId.Value;
                data["userId"] = vaultGrant.UserId.Value;
                break;
            case EpochRecord epoch:
                data["tenantId"] = epoch.TenantId.Value;
                data["vaultId"] = epoch.VaultId.Value;
                data["epochId"] = epoch.EpochId.Value;
                break;
            case SnapshotRecord snapshot:
                data["tenantId"] = snapshot.TenantId.Value;
                data["vaultId"] = snapshot.VaultId.Value;
                data["snapshotId"] = snapshot.SnapshotId.Value;
                break;
            case ChunkRecord chunk:
                data["tenantId"] = chunk.TenantId.Value;
                data["vaultId"] = chunk.VaultId.Value;
                data["snapshotId"] = chunk.SnapshotId.Value;
                data["fileId"] = chunk.FileId.Value;
                break;
            case DeviceGrant deviceGrant:
                data["userId"] = deviceGrant.UserId.Value;
                data["deviceId"] = deviceGrant.DeviceId.Value;
                break;
        }
    }

    private sealed record MetadataEnvelope<T>(
        [property: JsonPropertyName("schema_version")] int SchemaVersion,
        [property: JsonPropertyName("data")] T Data);

    private static string FormatKeyIds<T>(T record)
    {
        return record switch
        {
            VaultRecord vault => $"vaultKeyId={vault.VaultKeyId}",
            EpochRecord epoch => $"epochKeyId={epoch.EpochKeyId}",
            SnapshotRecord snapshot => $"snapshotKeyId={snapshot.SnapshotKeyId}",
            TenantGrant grant => $"tenantGrantUser={grant.UserId}",
            VaultGrant grant => $"vaultGrantUser={grant.UserId}",
            DeviceGrant grant => $"deviceGrantDevice={grant.DeviceId}",
            DeviceRecord device => $"userAccessKeyId={device.UserAccessKeyId}",
            _ => string.Empty
        };
    }

    private async Task<IReadOnlyList<T>> ListAsync<T>(string folderPath, string recordName, CancellationToken cancellationToken)
    {
        if (!Directory.Exists(folderPath))
        {
            return Array.Empty<T>();
        }

        try
        {
            var results = new List<T>();
            foreach (var file in Directory.EnumerateFiles(folderPath, "*.json"))
            {
                var json = await File.ReadAllTextAsync(file, cancellationToken);
                var envelope = JsonSerializer.Deserialize<MetadataEnvelope<T>>(json, SerializerOptions);
                if (envelope is null)
                {
                    throw new MetadataStoreException($"A {recordName} record could not be parsed.");
                }

                results.Add(envelope.Data);
            }

            return results;
        }
        catch (MetadataStoreException)
        {
            throw;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException)
        {
            throw new MetadataStoreException($"Failed to list {recordName} records.", ex);
        }
    }
}
