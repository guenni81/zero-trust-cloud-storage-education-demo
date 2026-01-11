using System.Text;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Crypto.Ratchet;

/// <summary>Forward-secure block key derivation using HKDF-SHA256.</summary>
/// <remarks>
/// Architecture: Crypto. This sits in the key hierarchy:
/// TRK → VaultKey → EpochKey → SnapshotKey → BlockStartKey → ChunkKey.
/// Invariants: inputs must be bound to file identity and block index to avoid key reuse across files.
/// </remarks>
public sealed class BlockKeyDerivation
{
    // CRYPTO: Stable domain separation label for HKDF salt.
    private const string SaltLabel = "ZeroTrust.CloudStorage.Demo|fs-salt|v1";
    private readonly IHkdf _hkdf;
    private readonly ITraceSink _trace;

    /// <summary>Initializes the ratchet with a HKDF implementation and trace sink.</summary>
    /// <param name="hkdf">HKDF used for key derivation.</param>
    /// <param name="trace">Tracing sink for ratchet events.</param>
    public BlockKeyDerivation(IHkdf hkdf, ITraceSink trace)
    {
        _hkdf = hkdf;
        _trace = trace;
    }

    /// <summary>Derives a per-block start key bound to file identity and block index.</summary>
    /// <param name="epochKey">Epoch key derived from the vault key.</param>
    /// <param name="tenantId">Tenant identifier (context only).</param>
    /// <param name="vaultId">Vault identifier (context only).</param>
    /// <param name="fileId">File identifier.</param>
    /// <param name="fileVersion">Monotonic file version.</param>
    /// <param name="blockIndex">Zero-based block index.</param>
    /// <returns>Block start key.</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are invalid.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when indexes are negative.</exception>
    /// <remarks>
    /// Why: each block begins from a unique key root without storing per-block secrets.
    /// // CRYPTO: the info string binds the key to file identity and block index.
    /// </remarks>
    public byte[] DeriveBlockStartKey(
        ReadOnlySpan<byte> epochKey,
        TenantId tenantId,
        VaultId vaultId,
        FileId fileId,
        int fileVersion,
        int blockIndex)
    {
        if (epochKey.IsEmpty)
        {
            throw new ArgumentException("Epoch key must not be empty.", nameof(epochKey));
        }

        // tenantId and vaultId are included in the signature for call-site clarity and API consistency.
        _ = tenantId;
        _ = vaultId;

        if (fileVersion < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(fileVersion), "File version must be non-negative.");
        }

        if (blockIndex < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(blockIndex), "Block index must be non-negative.");
        }

        // CRYPTO: include identity and version to prevent key reuse across files or versions.
        var info = $"block|file={fileId}|ver={fileVersion}|blk={blockIndex}";
        var infoBytes = Encoding.UTF8.GetBytes(info);
        var saltBytes = Encoding.UTF8.GetBytes(SaltLabel);

        var key = _hkdf.Expand(epochKey, saltBytes, infoBytes, 32);
        var blockData = new Dictionary<string, object?>
        {
            ["fileId"] = fileId.Value,
            ["fileVersion"] = fileVersion,
            ["blockIndex"] = blockIndex,
            ["info"] = info
        };
        _trace.Trace(TraceCategories.Ratchet, TraceEventMessage.Format("BlockStartKey", blockData));
        _trace.TraceSecret(
            TraceCategories.Ratchet,
            TraceEventMessage.FormatSecret("BlockStartKey", null, "block-start-key"),
            key);
        return key;
    }

    /// <summary>Derives the chunk key at a given offset within a block.</summary>
    /// <param name="blockStartKey">Block start key.</param>
    /// <param name="offsetWithinBlock">Zero-based chunk offset.</param>
    /// <returns>Chunk encryption key.</returns>
    /// <exception cref="ArgumentException">Thrown when the block key is empty.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when offset is negative.</exception>
    /// <remarks>
    /// Why: ratcheting provides forward secrecy within a block without storing all keys.
    /// // CRYPTO: advancing the ratchet ensures past chunk keys cannot be recovered.
    /// </remarks>
    public byte[] DeriveChunkKeyAtOffset(ReadOnlySpan<byte> blockStartKey, int offsetWithinBlock)
    {
        if (blockStartKey.IsEmpty)
        {
            throw new ArgumentException("Block start key must not be empty.", nameof(blockStartKey));
        }

        if (offsetWithinBlock < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(offsetWithinBlock), "Offset must be non-negative.");
        }

        var current = blockStartKey.ToArray();
        for (var i = 0; i < offsetWithinBlock; i++)
        {
            // CRYPTO: each ratchet step derives a new key from the previous one.
            current = RatchetNext(current);
            var stepData = new Dictionary<string, object?>
            {
                ["step"] = i + 1,
                ["offsetWithinBlock"] = offsetWithinBlock
            };
            _trace.Trace(TraceCategories.Ratchet, TraceEventMessage.Format("RatchetStep", stepData));
            _trace.TraceSecret(
                TraceCategories.Ratchet,
                TraceEventMessage.FormatSecret("RatchetKey", null, "ratchet-key"),
                current);
        }

        var chunkKey = RatchetChunkKey(current);
        var chunkData = new Dictionary<string, object?>
        {
            ["offsetWithinBlock"] = offsetWithinBlock
        };
        _trace.Trace(TraceCategories.Ratchet, TraceEventMessage.Format("ChunkKey", chunkData));
        _trace.TraceSecret(
            TraceCategories.Ratchet,
            TraceEventMessage.FormatSecret("ChunkKey", null, "chunk-key"),
            chunkKey);
        return chunkKey;
    }

    // CRYPTO: Derives a chunk encryption key from the current ratchet state.
    private byte[] RatchetChunkKey(ReadOnlySpan<byte> key)
        => _hkdf.Expand(key, ReadOnlySpan<byte>.Empty, "chunk-key"u8, 32);

    // CRYPTO: Advances the ratchet so past keys cannot be recomputed if the current key is exposed.
    private byte[] RatchetNext(ReadOnlySpan<byte> key)
        => _hkdf.Expand(key, ReadOnlySpan<byte>.Empty, "next"u8, 32);
}
