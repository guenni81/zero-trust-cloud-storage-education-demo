using System.Text;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Crypto.Ratchet;
using ZeroTrust.CloudStorage.Demo.Domain;
using ZeroTrust.CloudStorage.Demo.Infrastructure;

namespace ZeroTrust.CloudStorage.Demo.Tests;

public sealed class RatchetTests
{
    [Fact]
    public void Ratchet_derivation_is_deterministic()
    {
        var epochKey = Encoding.UTF8.GetBytes("epoch-key-material");
        var tenantId = new TenantId("tenant-a");
        var vaultId = new VaultId("vault-a");
        var fileId = new FileId("file-a");
        var ratchet = new BlockKeyDerivation(new HkdfSha256(new NullTraceSink()), new NullTraceSink());

        var key1 = ratchet.DeriveBlockStartKey(epochKey, tenantId, vaultId, fileId, 1, 0);
        var key2 = ratchet.DeriveBlockStartKey(epochKey, tenantId, vaultId, fileId, 1, 0);

        Assert.Equal(key1, key2);

        var chunk1 = ratchet.DeriveChunkKeyAtOffset(key1, 3);
        var chunk2 = ratchet.DeriveChunkKeyAtOffset(key2, 3);

        Assert.Equal(chunk1, chunk2);
    }

    [Fact]
    public void Ratchet_block_index_changes_block_keys()
    {
        var epochKey = Encoding.UTF8.GetBytes("epoch-key-material");
        var tenantId = new TenantId("tenant-a");
        var vaultId = new VaultId("vault-a");
        var fileId = new FileId("file-a");
        var ratchet = new BlockKeyDerivation(new HkdfSha256(new NullTraceSink()), new NullTraceSink());

        var key1 = ratchet.DeriveBlockStartKey(epochKey, tenantId, vaultId, fileId, 1, 0);
        var key2 = ratchet.DeriveBlockStartKey(epochKey, tenantId, vaultId, fileId, 1, 1);

        Assert.False(key1.AsSpan().SequenceEqual(key2), "Block index must change the derived block key.");
    }

    [Fact]
    public void Ratchet_offset_changes_chunk_keys()
    {
        var epochKey = Encoding.UTF8.GetBytes("epoch-key-material");
        var tenantId = new TenantId("tenant-a");
        var vaultId = new VaultId("vault-a");
        var fileId = new FileId("file-a");
        var ratchet = new BlockKeyDerivation(new HkdfSha256(new NullTraceSink()), new NullTraceSink());

        var blockStart = ratchet.DeriveBlockStartKey(epochKey, tenantId, vaultId, fileId, 1, 0);
        var key1 = ratchet.DeriveChunkKeyAtOffset(blockStart, 0);
        var key2 = ratchet.DeriveChunkKeyAtOffset(blockStart, 1);

        Assert.False(key1.AsSpan().SequenceEqual(key2), "Offset within block must change the derived chunk key.");
    }
}
