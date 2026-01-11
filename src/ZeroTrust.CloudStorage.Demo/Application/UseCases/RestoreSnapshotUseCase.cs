using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>Restores a snapshot by decrypting the manifest and chunk objects.</summary>
/// <remarks>
/// This use case reconstructs plaintext deterministically without trusting storage order.
/// </remarks>
public sealed class RestoreSnapshotUseCase
{
    private readonly IMetadataStore _metadataStore;
    private readonly IObjectStore _objectStore;
    private readonly IChunkProcessor _chunkProcessor;
    private readonly AesGcmAead _aead;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates the restore use case with required dependencies.
    /// </summary>
    /// <remarks>
    /// Dependencies are injected to keep storage and crypto replaceable.
    /// </remarks>
    public RestoreSnapshotUseCase(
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
    /// Restores a snapshot into the specified output file.
    /// </summary>
    /// <remarks>
    /// The restore pipeline re-derives per-chunk keys and verifies AEAD integrity.
    /// </remarks>
    public async Task ExecuteAsync(
        TenantId tenantId,
        VaultId vaultId,
        SnapshotId snapshotId,
        UserId userId,
        byte[] userAccessKey,
        string outputFilePath,
        ChunkPipelineOptions? pipelineOptions,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(outputFilePath))
        {
            throw new ArgumentException("Output file path must not be empty.", nameof(outputFilePath));
        }

        _trace.Trace(TraceCategories.Manifest, $"Starting restore for snapshot '{snapshotId}'.");

        _ = await _metadataStore.GetUserAsync(userId, cancellationToken);
        try
        {
            _ = await _metadataStore.GetVaultGrantAsync(tenantId, vaultId, userId, cancellationToken);
        }
        catch (MetadataNotFoundException)
        {
            throw new InvalidOperationException("User is not authorized to access this vault.");
        }
        var tenantGrant = await _metadataStore.GetTenantGrantAsync(tenantId, userId, cancellationToken);
        var tenantRootKey = TenantGrantCrypto.UnwrapTrk(_aead, _trace, tenantGrant, userAccessKey);
        var tenantRootKeyId = tenantGrant.WrappedTrk.KeyId;
        var tenant = await _metadataStore.GetTenantAsync(tenantId, cancellationToken);
        var snapshotRecord = await _metadataStore.GetSnapshotAsync(tenantId, vaultId, snapshotId, cancellationToken);
        if (snapshotRecord.Status == SnapshotStatus.Deleted)
        {
            throw new InvalidOperationException("Snapshot is deleted and cannot be restored.");
        }

        if (snapshotRecord.IsCryptoErased)
        {
            throw new InvalidOperationException("Snapshot is crypto-erased and cannot be restored.");
        }

        var manifestRef = snapshotRecord.EncryptedManifestRef;
        if (string.IsNullOrWhiteSpace(manifestRef))
        {
            throw new InvalidOperationException("Snapshot manifest reference is missing.");
        }

        var (epochKey, snapshotKey) = await ResolveSnapshotKeyAsync(
            tenantId,
            vaultId,
            tenantRootKey,
            tenantRootKeyId,
            snapshotRecord,
            cancellationToken);

        var manifestObject = await _objectStore.GetAsync(new ObjectRef(manifestRef), cancellationToken);
        var manifest = DecryptManifest(
            snapshotKey,
            snapshotRecord.SnapshotKeyId,
            tenantId,
            vaultId,
            snapshotId,
            manifestObject);

        var fileId = new FileId(manifest.FileId);
        var pipelineInput = new RestorePipelineInput(
            tenantId,
            vaultId,
            snapshotId,
            fileId,
            manifest.FileVersion,
            tenant.BlockSizeChunks,
            epochKey,
            manifest.Chunks,
            outputFilePath,
            _objectStore,
            _metadataStore);

        await _chunkProcessor.RestoreAsync(
            pipelineInput,
            pipelineOptions ?? ChunkPipelineOptions.Default,
            cancellationToken);

        // Trim padded bytes when strict privacy padding was used.
        using var output = new FileStream(outputFilePath, FileMode.Open, FileAccess.Write, FileShare.None);
        output.SetLength(manifest.FileSize);
        _trace.Trace(TraceCategories.Manifest, $"Restore completed to '{outputFilePath}'.");
    }

    private async Task<(byte[] EpochKey, byte[] SnapshotKey)> ResolveSnapshotKeyAsync(
        TenantId tenantId,
        VaultId vaultId,
        byte[] tenantRootKey,
        string tenantRootKeyId,
        SnapshotRecord snapshotRecord,
        CancellationToken cancellationToken)
    {
        if (snapshotRecord.WrappedSnapshotKey is null)
        {
            throw new InvalidOperationException("Snapshot key material is missing.");
        }

        var vaultRecord = await _metadataStore.GetVaultAsync(tenantId, vaultId, cancellationToken);
        var vaultKey = UnwrapKey(
            tenantRootKey,
            tenantRootKeyId,
            vaultRecord.WrappedVaultKey,
            "vault key",
            "unwrap-vault-key",
            vaultRecord.VaultKeyId,
            "VaultKey");

        var epochs = await _metadataStore.ListEpochsAsync(tenantId, vaultId, cancellationToken);
        foreach (var epochRecord in epochs.OrderByDescending(e => e.EpochId.Value))
        {
            try
            {
                var epochKey = UnwrapKey(
                    vaultKey,
                    vaultRecord.VaultKeyId,
                    epochRecord.WrappedEpochKey,
                    "epoch key",
                    "unwrap-epoch-key",
                    epochRecord.EpochKeyId,
                    "EpochKey");
                var snapshotKey = UnwrapKey(
                    epochKey,
                    epochRecord.EpochKeyId,
                    snapshotRecord.WrappedSnapshotKey,
                    "snapshot key",
                    "unwrap-snapshot-key",
                    snapshotRecord.SnapshotKeyId,
                    "SnapshotKey");
                return (epochKey, snapshotKey);
            }
            catch (CryptographicException)
            {
                // Try the next epoch when the snapshot key cannot be unwrapped.
            }
        }

        throw new CryptographicException("No epoch key could unwrap the snapshot key.");
    }

    private ManifestRecord DecryptManifest(
        byte[] snapshotKey,
        string snapshotKeyId,
        TenantId tenantId,
        VaultId vaultId,
        SnapshotId snapshotId,
        byte[] manifestObject)
    {
        if (manifestObject.Length <= AesGcmAead.NonceLength + AesGcmAead.TagLength)
        {
            throw new CryptographicException("Manifest object is too small to contain nonce, ciphertext, and tag.");
        }

        var nonce = manifestObject.AsSpan(0, AesGcmAead.NonceLength).ToArray();
        var ciphertext = manifestObject.AsSpan(AesGcmAead.NonceLength, manifestObject.Length - AesGcmAead.NonceLength - AesGcmAead.TagLength).ToArray();
        var tag = manifestObject.AsSpan(manifestObject.Length - AesGcmAead.TagLength).ToArray();

        var aadString = $"manifest|tenant={tenantId}|vault={vaultId}|snapshot={snapshotId}|fmt=1";
        var aad = Encoding.UTF8.GetBytes(aadString);

        var plaintext = _aead.Decrypt(
            snapshotKey,
            nonce,
            ciphertext,
            tag,
            aad,
            purpose: "decrypt-manifest",
            keyId: snapshotKeyId,
            aadString: aadString);
        _trace.Trace(TraceCategories.Manifest, "Decrypted snapshot manifest.");
        return ParseManifest(plaintext);
    }

    private static ManifestRecord ParseManifest(byte[] plaintext)
    {
        var json = Encoding.UTF8.GetString(plaintext).TrimEnd();
        var manifest = JsonSerializer.Deserialize<ManifestRecord>(json);
        if (manifest is not null && manifest.SchemaVersion >= 2)
        {
            return manifest;
        }

        var legacy = JsonSerializer.Deserialize<LegacyManifestRecord>(json);
        if (legacy is null)
        {
            throw new CryptographicException("Manifest JSON could not be parsed.");
        }

        return new ManifestRecord(
            SchemaVersion: 1,
            FileId: legacy.FilePathHash,
            PathPlaintext: null,
            PathHash: legacy.FilePathHash,
            FileSize: legacy.FileSize,
            FileVersion: legacy.FileVersion,
            Privacy: PrivacyLevel.Standard,
            Chunks: legacy.Chunks);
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

    private sealed record LegacyManifestRecord(
        string FilePathHash,
        long FileSize,
        int FileVersion,
        List<ManifestChunkRecord> Chunks);
}
