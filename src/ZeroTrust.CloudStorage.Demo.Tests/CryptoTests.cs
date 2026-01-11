using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Infrastructure;

namespace ZeroTrust.CloudStorage.Demo.Tests;

public sealed class CryptoTests
{
    [Fact]
    public void AesGcm_roundtrip_restores_plaintext()
    {
        var key = TestVectors.AesKey32;
        var plaintext = TestVectors.AesPlaintext;
        var aad = TestVectors.AesGcmAad;

        var aead = new AesGcmAead(new NullTraceSink());
        var (nonce, ciphertext, tag) = aead.Encrypt(key, plaintext, aad);
        var decrypted = aead.Decrypt(key, nonce, ciphertext, tag, aad);

        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void Hkdf_is_deterministic_and_sensitive_to_info()
    {
        var ikm = TestVectors.HkdfIkm;
        var salt = TestVectors.HkdfSalt;
        var info = TestVectors.HkdfInfo;
        var otherInfo = TestVectors.HkdfOtherInfo;

        var hkdf = new HkdfSha256(new NullTraceSink());
        var prk = hkdf.Extract(ikm, salt);
        var key1 = hkdf.ExpandPrk(prk, info, 32);
        var key2 = hkdf.ExpandPrk(prk, info, 32);
        var key3 = hkdf.ExpandPrk(prk, otherInfo, 32);

        Assert.Equal(32, key1.Length);
        Assert.Equal(key1, key2);
        Assert.False(key1.AsSpan().SequenceEqual(key3), "HKDF outputs must change when info changes.");
    }
}
