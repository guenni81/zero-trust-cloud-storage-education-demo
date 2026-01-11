using ZeroTrust.CloudStorage.Demo.Crypto.Pq;
using ZeroTrust.CloudStorage.Demo.Infrastructure;

namespace ZeroTrust.CloudStorage.Demo.Tests;

public sealed class MlKemTests
{
    [Fact]
    public void MlKem_encap_decap_shared_secret_matches()
    {
        var kem = new MlKem768Adapter(new NullTraceSink());
        var (publicKey, privateKey) = kem.GenerateKeyPair();

        var (ciphertext, secret1) = kem.Encapsulate(publicKey);
        var secret2 = kem.Decapsulate(privateKey, ciphertext);

        Assert.Equal(secret1, secret2);
        Assert.NotEmpty(secret1);
    }
}
