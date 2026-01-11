using System.Buffers;
using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Threading.Channels;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Crypto.Ratchet;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

/// <summary>
/// Channel-based pipeline that parallelizes chunk encryption/decryption.
/// </summary>
/// <remarks>
/// This exists to maximize throughput while keeping nonce derivation and ordering deterministic.
/// </remarks>
public sealed class ChannelChunkPipeline : IChunkProcessor
{
    private readonly AesGcmAead _aead;
    private readonly BlockKeyDerivation _ratchet;
    private readonly ITraceSink _trace;

    public ChannelChunkPipeline(AesGcmAead aead, BlockKeyDerivation ratchet, ITraceSink trace)
    {
        _aead = aead;
        _ratchet = ratchet;
        _trace = trace;
    }

    /// <inheritdoc />
    public async Task<BackupPipelineResult> BackupAsync(
        BackupPipelineInput input,
        ChunkPipelineOptions options,
        CancellationToken cancellationToken)
    {
        var dop = options.EffectiveDegreeOfParallelism;
        var capacity = options.EffectiveQueueCapacity;

        _trace.Trace(TraceCategories.Storage, $"Starting backup pipeline (dop={dop}, queue={capacity}).");

        var workChannel = Channel.CreateBounded<BackupChunkWork>(new BoundedChannelOptions(capacity)
        {
            SingleWriter = true,
            SingleReader = false,
            FullMode = BoundedChannelFullMode.Wait
        });

        var resultChannel = Channel.CreateBounded<BackupChunkResult>(new BoundedChannelOptions(capacity)
        {
            SingleWriter = false,
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait
        });

        // Reader is single-threaded to keep chunkIndex assignment deterministic.
        var reader = Task.Run(() => ReadBackupChunksAsync(input, workChannel.Writer, cancellationToken), cancellationToken);
        var workers = Enumerable.Range(0, dop)
            .Select(_ => Task.Run(() => EncryptChunksAsync(input, workChannel.Reader, resultChannel.Writer, cancellationToken), cancellationToken))
            .ToArray();

        // Writer enforces in-order persistence even if workers complete out of order.
        var writer = Task.Run(() => WriteBackupResultsAsync(input, resultChannel.Reader, cancellationToken), cancellationToken);

        await reader;
        workChannel.Writer.Complete();
        await Task.WhenAll(workers);
        resultChannel.Writer.Complete();

        var result = await writer;
        _trace.Trace(TraceCategories.Storage, $"Backup pipeline completed (chunks={result.Count}).");
        return new BackupPipelineResult(result);
    }

    /// <inheritdoc />
    public async Task RestoreAsync(
        RestorePipelineInput input,
        ChunkPipelineOptions options,
        CancellationToken cancellationToken)
    {
        var dop = options.EffectiveDegreeOfParallelism;
        var capacity = options.EffectiveQueueCapacity;

        _trace.Trace(TraceCategories.Storage, $"Starting restore pipeline (dop={dop}, queue={capacity}).");

        var workChannel = Channel.CreateBounded<RestoreChunkWork>(new BoundedChannelOptions(capacity)
        {
            SingleWriter = true,
            SingleReader = false,
            FullMode = BoundedChannelFullMode.Wait
        });

        var resultChannel = Channel.CreateBounded<RestoreChunkResult>(new BoundedChannelOptions(capacity)
        {
            SingleWriter = false,
            SingleReader = true,
            FullMode = BoundedChannelFullMode.Wait
        });

        var reader = Task.Run(() => ReadRestoreChunksAsync(input, workChannel.Writer, cancellationToken), cancellationToken);
        var workers = Enumerable.Range(0, dop)
            .Select(_ => Task.Run(() => DecryptChunksAsync(input, workChannel.Reader, resultChannel.Writer, cancellationToken), cancellationToken))
            .ToArray();

        // Writer restores chunks in order to recreate the original file layout.
        var writer = Task.Run(() => WriteRestoreResultsAsync(input, resultChannel.Reader, cancellationToken), cancellationToken);

        await reader;
        workChannel.Writer.Complete();
        await Task.WhenAll(workers);
        resultChannel.Writer.Complete();

        await writer;
        _trace.Trace(TraceCategories.Storage, "Restore pipeline completed.");
    }

    private static async Task ReadBackupChunksAsync(
        BackupPipelineInput input,
        ChannelWriter<BackupChunkWork> writer,
        CancellationToken cancellationToken)
    {
        await using var stream = File.OpenRead(input.FilePath);
        var pool = ArrayPool<byte>.Shared;

        var chunkIndex = 0;
        var currentBlockIndex = -1;
        byte[]? blockBaseNonce = null;

        while (true)
        {
            var buffer = pool.Rent(input.ChunkSizeBytes);
            var read = await stream.ReadAsync(buffer.AsMemory(0, input.ChunkSizeBytes), cancellationToken);
            if (read == 0)
            {
                pool.Return(buffer, clearArray: true);
                break;
            }

            var blockIndex = chunkIndex / input.BlockSizeChunks;
            var offsetWithinBlock = chunkIndex % input.BlockSizeChunks;

            if (blockIndex != currentBlockIndex)
            {
                // A new block starts: generate a new base nonce for this block.
                currentBlockIndex = blockIndex;
                blockBaseNonce = RandomNumberGenerator.GetBytes(AesGcmAead.NonceLength);
            }

            if (blockBaseNonce is null)
            {
                pool.Return(buffer, clearArray: true);
                throw new InvalidOperationException("Block base nonce was not initialized.");
            }

            var length = read;
            if (input.PrivacyLevel == PrivacyLevel.Strict && read < input.ChunkSizeBytes)
            {
                // Strict privacy pads the final chunk to a fixed size to reduce leakage.
                Array.Clear(buffer, read, input.ChunkSizeBytes - read);
                length = input.ChunkSizeBytes;
            }

            var work = new BackupChunkWork(
                chunkIndex,
                blockIndex,
                offsetWithinBlock,
                buffer,
                length,
                blockBaseNonce);

            await writer.WriteAsync(work, cancellationToken);
            chunkIndex++;
        }
    }

    private async Task EncryptChunksAsync(
        BackupPipelineInput input,
        ChannelReader<BackupChunkWork> reader,
        ChannelWriter<BackupChunkResult> writer,
        CancellationToken cancellationToken)
    {
        var pool = ArrayPool<byte>.Shared;

        await foreach (var work in reader.ReadAllAsync(cancellationToken))
        {
            try
            {
                var blockStartKey = _ratchet.DeriveBlockStartKey(
                    input.EpochKey,
                    input.TenantId,
                    input.VaultId,
                    input.FileId,
                    input.FileVersion,
                    work.BlockIndex);

                // Ratchet forward within the block to derive the chunk key.
                var chunkKey = _ratchet.DeriveChunkKeyAtOffset(blockStartKey, work.OffsetWithinBlock);

                // Nonce uniqueness: base nonce is per block, last 4 bytes set to chunk index.
                var nonce = new byte[AesGcmAead.NonceLength];
                Buffer.BlockCopy(work.BlockBaseNonce, 0, nonce, 0, work.BlockBaseNonce.Length);
                BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(AesGcmAead.NonceLength - 4), (uint)work.ChunkIndex);
                var nonceData = new Dictionary<string, object?>
                {
                    ["baseNonceB64"] = Base64Helpers.Encode(work.BlockBaseNonce),
                    ["chunkIndex"] = work.ChunkIndex,
                    ["nonceB64"] = Base64Helpers.Encode(nonce)
                };
                _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("NonceDerivation", nonceData));

                // AAD deterministically binds identity and position so tampering is detectable.
                var aadString = $"{input.TenantId}|{input.VaultId}|{input.SnapshotId}|{input.FileId}|{input.FileVersion}|{work.BlockIndex}|{work.ChunkIndex}|fmt=1";
                var aad = System.Text.Encoding.UTF8.GetBytes(aadString);
                var aadData = new Dictionary<string, object?>
                {
                    ["aadString"] = aadString,
                    ["aadB64"] = Base64Helpers.Encode(aad)
                };
                _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("AadConstruct", aadData));

                var plaintext = work.Buffer.AsSpan(0, work.Length);
                var (ciphertext, tag) = _aead.EncryptWithNonce(
                    chunkKey,
                    nonce,
                    plaintext,
                    aad,
                    purpose: "encrypt-chunk",
                    aadString: aadString);

                // Store ciphertext||tag as object bytes.
                var objectBytes = new byte[ciphertext.Length + tag.Length];
                Buffer.BlockCopy(ciphertext, 0, objectBytes, 0, ciphertext.Length);
                Buffer.BlockCopy(tag, 0, objectBytes, ciphertext.Length, tag.Length);

                var result = new BackupChunkResult(
                    work.ChunkIndex,
                    work.BlockIndex,
                    objectBytes,
                    ciphertext.Length,
                    tag,
                    work.BlockBaseNonce);

                await writer.WriteAsync(result, cancellationToken);
            }
            finally
            {
                pool.Return(work.Buffer, clearArray: true);
            }
        }
    }

    private async Task<IReadOnlyList<ManifestChunkRecord>> WriteBackupResultsAsync(
        BackupPipelineInput input,
        ChannelReader<BackupChunkResult> reader,
        CancellationToken cancellationToken)
    {
        var pending = new Dictionary<int, BackupChunkResult>();
        var manifest = new List<ManifestChunkRecord>();
        var nextIndex = 0;

        await foreach (var result in reader.ReadAllAsync(cancellationToken))
        {
            pending[result.ChunkIndex] = result;

            while (pending.TryGetValue(nextIndex, out var ready))
            {
                var objectRef = await input.ObjectStore.PutAsync(ready.ObjectBytes, cancellationToken);

                var chunkRecord = new ChunkRecord(
                    input.TenantId,
                    input.VaultId,
                    input.SnapshotId,
                    input.FileId,
                    input.FileVersion,
                    ready.BlockIndex,
                    ready.ChunkIndex,
                    ready.CiphertextLength,
                    objectRef,
                    Base64Helpers.Encode(ready.Tag),
                    Base64Helpers.Encode(ready.BlockBaseNonce),
                    AeadAlgorithmId.Aes256Gcm);

                await input.MetadataStore.CreateChunkAsync(chunkRecord, cancellationToken);

                manifest.Add(new ManifestChunkRecord(
                    ready.ChunkIndex,
                    ready.BlockIndex,
                    objectRef.Value,
                    ready.CiphertextLength));

                pending.Remove(nextIndex);
                nextIndex++;
            }
        }

        if (pending.Count > 0)
        {
            throw new InvalidOperationException("Chunk pipeline completed with missing results.");
        }

        return manifest;
    }

    private static async Task ReadRestoreChunksAsync(
        RestorePipelineInput input,
        ChannelWriter<RestoreChunkWork> writer,
        CancellationToken cancellationToken)
    {
        foreach (var chunk in input.ManifestChunks.OrderBy(c => c.ChunkIndex))
        {
            var work = new RestoreChunkWork(chunk.ChunkIndex, chunk.BlockIndex, chunk.ObjectRef);
            await writer.WriteAsync(work, cancellationToken);
        }
    }

    private async Task DecryptChunksAsync(
        RestorePipelineInput input,
        ChannelReader<RestoreChunkWork> reader,
        ChannelWriter<RestoreChunkResult> writer,
        CancellationToken cancellationToken)
    {
        await foreach (var work in reader.ReadAllAsync(cancellationToken))
        {
            var chunkRecord = await input.MetadataStore.GetChunkAsync(
                input.TenantId,
                input.VaultId,
                input.SnapshotId,
                work.ChunkIndex,
                cancellationToken);

            var blockStartKey = _ratchet.DeriveBlockStartKey(
                input.EpochKey,
                input.TenantId,
                input.VaultId,
                input.FileId,
                input.FileVersion,
                work.BlockIndex);

            // Ratchet forward within the block to derive the chunk key.
            var offsetWithinBlock = work.ChunkIndex % input.BlockSizeChunks;
            var chunkKey = _ratchet.DeriveChunkKeyAtOffset(blockStartKey, offsetWithinBlock);

            var baseNonce = Base64Helpers.Decode(chunkRecord.BaseNonce);
            var nonce = new byte[AesGcmAead.NonceLength];
            Buffer.BlockCopy(baseNonce, 0, nonce, 0, baseNonce.Length);
            BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(AesGcmAead.NonceLength - 4), (uint)work.ChunkIndex);
            var nonceData = new Dictionary<string, object?>
            {
                ["baseNonceB64"] = Base64Helpers.Encode(baseNonce),
                ["chunkIndex"] = work.ChunkIndex,
                ["nonceB64"] = Base64Helpers.Encode(nonce)
            };
            _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("NonceDerivation", nonceData));

            // AAD must match the backup path exactly to validate integrity.
            var aadString = $"{input.TenantId}|{input.VaultId}|{input.SnapshotId}|{input.FileId}|{input.FileVersion}|{work.BlockIndex}|{work.ChunkIndex}|fmt=1";
            var aad = System.Text.Encoding.UTF8.GetBytes(aadString);
            var aadData = new Dictionary<string, object?>
            {
                ["aadString"] = aadString,
                ["aadB64"] = Base64Helpers.Encode(aad)
            };
            _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("AadConstruct", aadData));

            var objectBytes = await input.ObjectStore.GetAsync(new ObjectRef(work.ObjectRef), cancellationToken);
            if (objectBytes.Length <= AesGcmAead.TagLength)
            {
                throw new CryptographicException("Chunk object is too small to contain ciphertext and tag.");
            }

            var ctLen = objectBytes.Length - AesGcmAead.TagLength;
            var ciphertext = new byte[ctLen];
            var tag = new byte[AesGcmAead.TagLength];
            Buffer.BlockCopy(objectBytes, 0, ciphertext, 0, ctLen);
            Buffer.BlockCopy(objectBytes, ctLen, tag, 0, tag.Length);

            var plaintext = _aead.Decrypt(
                chunkKey,
                nonce,
                ciphertext,
                tag,
                aad,
                purpose: "decrypt-chunk",
                aadString: aadString);

            var result = new RestoreChunkResult(work.ChunkIndex, plaintext, plaintext.Length);
            await writer.WriteAsync(result, cancellationToken);
        }
    }

    private static async Task WriteRestoreResultsAsync(
        RestorePipelineInput input,
        ChannelReader<RestoreChunkResult> reader,
        CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(input.OutputFilePath) ?? ".");
        await using var output = new FileStream(
            input.OutputFilePath,
            FileMode.Create,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 81920,
            useAsync: true);

        var pending = new Dictionary<int, RestoreChunkResult>();
        var nextIndex = 0;

        await foreach (var result in reader.ReadAllAsync(cancellationToken))
        {
            pending[result.ChunkIndex] = result;

            while (pending.TryGetValue(nextIndex, out var ready))
            {
                await output.WriteAsync(ready.Plaintext.AsMemory(0, ready.Length), cancellationToken);
                pending.Remove(nextIndex);
                nextIndex++;
            }
        }

        if (pending.Count > 0)
        {
            throw new InvalidOperationException("Chunk pipeline completed with missing results.");
        }
    }

    private sealed record BackupChunkWork(
        int ChunkIndex,
        int BlockIndex,
        int OffsetWithinBlock,
        byte[] Buffer,
        int Length,
        byte[] BlockBaseNonce);

    private sealed record BackupChunkResult(
        int ChunkIndex,
        int BlockIndex,
        byte[] ObjectBytes,
        int CiphertextLength,
        byte[] Tag,
        byte[] BlockBaseNonce);

    private sealed record RestoreChunkWork(
        int ChunkIndex,
        int BlockIndex,
        string ObjectRef);

    private sealed record RestoreChunkResult(
        int ChunkIndex,
        byte[] Plaintext,
        int Length);
}
