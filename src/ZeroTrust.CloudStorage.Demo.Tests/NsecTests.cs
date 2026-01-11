using System.Text;
using ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;
using ZeroTrust.CloudStorage.Demo.Infrastructure;

namespace ZeroTrust.CloudStorage.Demo.Tests;

public sealed class NsecTests
{
    [Fact]
    public void Ed25519_sign_verify_roundtrip_succeeds()
    {
        var signer = new Ed25519Signer(new NullTraceSink());
        var (publicKey, privateKey) = signer.GenerateKeyPair();

        var message = Encoding.UTF8.GetBytes("signed-message");
        var signature = signer.Sign(privateKey, message);

        Assert.True(signer.Verify(publicKey, message, signature), "Ed25519 signature should verify for the original message.");

        var tampered = Encoding.UTF8.GetBytes("signed-message!");
        Assert.False(signer.Verify(publicKey, tampered, signature), "Ed25519 signature should fail for a tampered message.");
    }

    [Fact]
    public void X25519_shared_secret_is_symmetric()
    {
        var agreement = new X25519KeyAgreement(new NullTraceSink());
        var (publicA, privateA) = agreement.GenerateKeyPair();
        var (publicB, privateB) = agreement.GenerateKeyPair();

        var secretA = agreement.DeriveSharedSecret(privateA, publicB);
        var secretB = agreement.DeriveSharedSecret(privateB, publicA);

        Assert.True(secretA.AsSpan().SequenceEqual(secretB), "X25519 shared secrets must match for both parties.");
        Assert.NotEmpty(secretA);
    }
}
