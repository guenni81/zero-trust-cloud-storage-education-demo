using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Backs up a file by encrypting it into chunk objects and recording metadata.</summary>
/// <remarks>
/// This use case orchestrates snapshot creation and delegates chunk processing to a pipeline.
/// </remarks>
public sealed class BackupFileUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly IObjectStore _objectStore;
    private readonly IChunkProcessor _chunkProcessor;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;
    private static readonly JsonSerializerOptions ManifestSerializerOptions = new()
    {
        WriteIndented = true
    };

    /// <summary>
    /// Creates the backup use case with required dependencies.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to keep storage and crypto decisions replaceable.
    /// </remarks>
    public BackupFileUseCase(
        IMetadataStore metadataStore,
        IObjectStore objectStore,
        IChunkProcessor chunkProcessor,
        AesGcmAead aead,
        ITraceSink trace)
    {
        _metadataStore = metadataStore;
        _objectStore = objectStore;
        _chunkProcessor = chunkProcessor;
        _aead = aead;
        _trace = trace;
    }

    /// <summary>
    /// Encrypts a file into chunks, stores objects, and writes a snapshot record.
    /// </summary>
    /// <remarks>
    /// The manifest is encrypted under a snapshot key to prevent metadata leakage.
    /// </remarks>
    public async Task<SnapshotRecord> ExecuteAsync(
        TenantId tenantId,
        VaultId vaultId,
        UserId userId,
        byte[] userAccessKey,
        string filePath,
        PrivacyLevel privacyLevel,
        ChunkPipelineOptions? pipelineOptions,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(filePath))
        {
            throw new ArgumentException("File path must not be empty.", nameof(filePath));
        }

        if (!File.Exists(filePath))
        {
            throw new FileNotFoundException("The file to back up was not found.", filePath);
        }

        _trace.Trace(TraceCategories.Manifest, $"Starting backup for '{filePath}'.");

        _ = await _metadataStore.GetUserAsync(userId, cancellationToken);
        _ = await _metadataStore.GetVaultGrantAsync(tenantId, vaultId, userId, cancellationToken);
        var tenantGrant = await _metadataStore.GetTenantGrantAsync(tenantId, userId, cancellationToken);
        var tenantRootKey = TenantGrantCrypto.UnwrapTrk(_aead, _trace, tenantGrant, userAccessKey);
        var tenantRootKeyId = tenantGrant.WrappedTrk.KeyId;
        var tenant = await _metadataStore.GetTenantAsync(tenantId, cancellationToken);
        var epochId = new EpochId(DateTimeOffset.UtcNow.ToString("yyyy-MM-dd"));
        var (epochRecord, epochKey) = await GetOrCreateEpochAsync(
            tenantId,
            vaultId,
            tenantRootKey,
            tenantRootKeyId,
            epochId,
            cancellationToken);

        var snapshotId = new SnapshotId($"snapshot-{Guid.NewGuid():N}");
        var snapshotKey = RandomNumberGenerator.GetBytes(32);
        var snapshotKeyId = $"snapshotkey-{Guid.NewGuid():N}";
        var snapshotKeyAad = $"snapshot-key|tenant={tenantId}|vault={vaultId}|epoch={epochRecord.EpochId}|snapshot={snapshotId}|keyId={snapshotKeyId}";
        var wrappedSnapshotKey = WrapKey(
            epochKey,
            epochRecord.EpochKeyId,
            snapshotKey,
            snapshotKeyId,
            snapshotKeyAad,
            "wrap-snapshot-key",
            "SnapshotKey");
        var keygenData = new Dictionary<string, object?>
        {
            ["algorithm"] = "SnapshotKey",
            ["keyId"] = snapshotKeyId,
            ["snapshotId"] = snapshotId.Value
        };
        _trace.Trace(TraceCategories.Keys, TraceEventMessage.Format("KeyGen", keygenData));
        _trace.TraceSecret(
            TraceCategories.Keys,
            TraceEventMessage.FormatSecret("SnapshotKey", snapshotKeyId, "snapshot-key"),
            snapshotKey);

        var fileInfo = new FileInfo(filePath);
        if (fileInfo.Length == 0)
        {
            throw new InvalidOperationException("Empty files are not supported in this demo.");
        }

        var fileVersion = 1;
        var normalizedPath = NormalizePath(filePath);
        // Path hashing reduces metadata leakage in manifests; plaintext is only used in debug mode.
        var pathHash = ComputePathHash(snapshotKey, normalizedPath);
        var fileId = new FileId(privacyLevel == PrivacyLevel.Off
            ? Sha256Helpers.HashHex(Encoding.UTF8.GetBytes(normalizedPath))
            : pathHash);
        var pipelineInput = new BackupPipelineInput(
            tenantId,
            vaultId,
            snapshotId,
            fileId,
            fileVersion,
            tenant.ChunkSizeBytes,
            tenant.BlockSizeChunks,
            epochKey,
            privacyLevel,
            filePath,
            _objectStore,
            _metadataStore);

        var pipelineResult = await _chunkProcessor.BackupAsync(
            pipelineInput,
            pipelineOptions ?? ChunkPipelineOptions.Default,
            cancellationToken);

        var manifest = new ManifestRecord(
            SchemaVersion: 2,
            FileId: fileId.Value,
            PathPlaintext: privacyLevel == PrivacyLevel.Off ? normalizedPath : null,
            PathHash: privacyLevel == PrivacyLevel.Off ? null : pathHash,
            FileSize: fileInfo.Length,
            FileVersion: fileVersion,
            Privacy: privacyLevel,
            Chunks: pipelineResult.ManifestChunks.ToList());

        var manifestJson = JsonSerializer.Serialize(manifest, ManifestSerializerOptions);
        var manifestBytes = Encoding.UTF8.GetBytes(manifestJson);
        if (privacyLevel == PrivacyLevel.Strict)
        {
            // Pad the manifest to reduce leakage about its exact size.
            manifestBytes = PadToBucket(manifestBytes, 4096);
        }
        var manifestAad = $"manifest|tenant={tenantId}|vault={vaultId}|snapshot={snapshotId}|fmt=1";
        var (manifestNonce, manifestCiphertext, manifestTag) = _aead.Encrypt(
            snapshotKey,
            manifestBytes,
            Encoding.UTF8.GetBytes(manifestAad),
            purpose: "encrypt-manifest",
            keyId: snapshotKeyId,
            aadString: manifestAad);

        // Store nonce||ciphertext||tag for the manifest to enable later decryption.
        var manifestObjectBytes = new byte[manifestNonce.Length + manifestCiphertext.Length + manifestTag.Length];
        Buffer.BlockCopy(manifestNonce, 0, manifestObjectBytes, 0, manifestNonce.Length);
        Buffer.BlockCopy(manifestCiphertext, 0, manifestObjectBytes, manifestNonce.Length, manifestCiphertext.Length);
        Buffer.BlockCopy(manifestTag, 0, manifestObjectBytes, manifestNonce.Length + manifestCiphertext.Length, manifestTag.Length);

        var manifestRef = await _objectStore.PutAsync(manifestObjectBytes, cancellationToken);
        var manifestHash = Sha256Helpers.HashHex(manifestObjectBytes);
        var manifestData = new Dictionary<string, object?>
        {
            ["objectRef"] = manifestRef.Value,
            ["manifestHash"] = manifestHash,
            ["snapshotId"] = snapshotId.Value
        };
        _trace.Trace(TraceCategories.Manifest, TraceEventMessage.Format("SnapshotCreate", manifestData));

        var snapshotRecord = new SnapshotRecord(
            tenantId,
            vaultId,
            snapshotId,
            snapshotKeyId,
            wrappedSnapshotKey,
            manifestRef.Value,
            SnapshotStatus.Active,
            DateTimeOffset.UtcNow,
            null);

        await _metadataStore.CreateSnapshotAsync(snapshotRecord, cancellationToken);
        _trace.Trace(TraceCategories.Manifest, $"Snapshot metadata stored (snapshot={snapshotRecord.SnapshotId}).");
        return snapshotRecord;
    }

    private async Task<(EpochRecord Record, byte[] EpochKey)> GetOrCreateEpochAsync(
        TenantId tenantId,
        VaultId vaultId,
        byte[] tenantRootKey,
        string tenantRootKeyId,
        EpochId epochId,
        CancellationToken cancellationToken)
    {
        var vaultRecord = await _metadataStore.GetVaultAsync(tenantId, vaultId, cancellationToken);
        var vaultKey = UnwrapKey(
            tenantRootKey,
            tenantRootKeyId,
            vaultRecord.WrappedVaultKey,
            "vault key",
            "unwrap-vault-key",
            vaultRecord.VaultKeyId,
            "VaultKey");

        try
        {
            var epochRecord = await _metadataStore.GetEpochAsync(tenantId, vaultId, epochId, cancellationToken);
            var epochKey = UnwrapKey(
                vaultKey,
                vaultRecord.VaultKeyId,
                epochRecord.WrappedEpochKey,
                "epoch key",
                "unwrap-epoch-key",
                epochRecord.EpochKeyId,
                "EpochKey");
            return (epochRecord, epochKey);
        }
        catch (MetadataNotFoundException)
        {
            // Create a new epoch when none exists for the date.
        }

        var epochKeyBytes = RandomNumberGenerator.GetBytes(32);
        var epochKeyId = $"epochkey-{Guid.NewGuid():N}";
        var epochKeyAad = $"epoch-key|tenant={tenantId}|vault={vaultId}|epoch={epochId}|keyId={epochKeyId}";
        var wrappedEpochKey = WrapKey(
            vaultKey,
            vaultRecord.VaultKeyId,
            epochKeyBytes,
            epochKeyId,
            epochKeyAad,
            "wrap-epoch-key",
            "EpochKey");

        var newRecord = new EpochRecord(tenantId, vaultId, epochId, epochKeyId, wrappedEpochKey);
        await _metadataStore.CreateEpochAsync(newRecord, cancellationToken);

        return (newRecord, epochKeyBytes);
    }

    private WrappedKeyBlob WrapKey(
        byte[] kek,
        string wrappingKeyId,
        byte[] keyToWrap,
        string keyId,
        string aadString,
        string purpose,
        string secretType)
    {
        var aad = Encoding.UTF8.GetBytes(aadString);
        var (nonce, ciphertext, tag) = _aead.Encrypt(
            kek,
            keyToWrap,
            aad,
            purpose: purpose,
            keyId: wrappingKeyId,
            targetKeyId: keyId,
            aadString: aadString);
        _trace.Trace(TraceCategories.Keys, $"Wrapped key '{keyId}'.");
        _trace.TraceSecret(
            TraceCategories.Keys,
            TraceEventMessage.FormatSecret(secretType, keyId, "wrapped-key-plaintext"),
            keyToWrap);

        return new WrappedKeyBlob(
            keyId,
            AeadAlgorithmId.Aes256Gcm,
            Base64Helpers.Encode(nonce),
            Base64Helpers.Encode(ciphertext),
            Base64Helpers.Encode(tag),
            aadString);
    }

    private byte[] UnwrapKey(
        byte[] kek,
        string wrappingKeyId,
        WrappedKeyBlob wrapped,
        string keyLabel,
        string purpose,
        string targetKeyId,
        string secretType)
    {
        if (wrapped.AeadAlgId != AeadAlgorithmId.Aes256Gcm)
        {
            throw new MetadataStoreException($"Unsupported AEAD algorithm for {keyLabel}.");
        }

        var nonce = Base64Helpers.Decode(wrapped.NonceB64);
        var ciphertext = Base64Helpers.Decode(wrapped.CtB64);
        var tag = Base64Helpers.Decode(wrapped.TagB64);
        var aad = Encoding.UTF8.GetBytes(wrapped.AadString);

        var key = _aead.Decrypt(
            kek,
            nonce,
            ciphertext,
            tag,
            aad,
            purpose: purpose,
            keyId: wrappingKeyId,
            targetKeyId: targetKeyId,
            aadString: wrapped.AadString);
        _trace.Trace(TraceCategories.Keys, $"Unwrapped {keyLabel}.");
        _trace.TraceSecret(
            TraceCategories.Keys,
            TraceEventMessage.FormatSecret(secretType, targetKeyId, "unwrapped-key"),
            key);
        return key;
    }

    private static string NormalizePath(string filePath)
    {
        var fullPath = Path.GetFullPath(filePath);
        var normalized = fullPath.Replace(Path.DirectorySeparatorChar, '/');
        return normalized.Replace(Path.AltDirectorySeparatorChar, '/');
    }

    private static string ComputePathHash(byte[] snapshotKey, string normalizedPath)
    {
        using var hmac = new HMACSHA256(snapshotKey);
        var bytes = Encoding.UTF8.GetBytes(normalizedPath);
        return Convert.ToHexString(hmac.ComputeHash(bytes)).ToLowerInvariant();
    }

    private static byte[] PadToBucket(byte[] data, int bucketSize)
    {
        if (bucketSize <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(bucketSize), "Bucket size must be positive.");
        }

        var remainder = data.Length % bucketSize;
        if (remainder == 0)
        {
            return data;
        }

        var targetLength = data.Length + (bucketSize - remainder);
        var padded = new byte[targetLength];
        Buffer.BlockCopy(data, 0, padded, 0, data.Length);

        // JSON allows trailing whitespace, so we pad with spaces.
        Array.Fill(padded, (byte)' ', data.Length, padded.Length - data.Length);
        return padded;
    }
}
