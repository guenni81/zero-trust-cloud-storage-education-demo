using System.Text;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Crypto.Envelope;
using ZeroTrust.CloudStorage.Demo.Crypto.Pq;
using ZeroTrust.CloudStorage.Demo.Crypto.PublicKey;
using ZeroTrust.CloudStorage.Demo.Infrastructure;

namespace ZeroTrust.CloudStorage.Demo.Tests;

public sealed class HybridEnvelopeTests
{
    [Fact]
    public void Hybrid_envelope_roundtrip_recovers_payload()
    {
        var trace = new NullTraceSink();
        var classic = new X25519KeyAgreement(trace);
        var pq = new MlKem768Adapter(trace);

        var (senderPublic, senderPrivate) = classic.GenerateKeyPair();
        var (receiverPublic, receiverPrivate) = classic.GenerateKeyPair();
        var (pqPublic, pqPrivate) = pq.GenerateKeyPair();

        var payload = Encoding.UTF8.GetBytes("hybrid-envelope-payload");
        var aad = "envelope-aad";
        var salt = TestVectors.HybridEnvelopeSalt;

        var envelopeBuilder = new HybridEnvelope(
            classic,
            pq,
            new AesGcmAead(trace),
            new HkdfSha256(trace),
            trace);
        var envelope = envelopeBuilder.Create(
            payload,
            aad,
            salt,
            senderPrivate,
            senderPublic,
            receiverPublic,
            pqPublic);

        var opened = envelopeBuilder.Open(envelope, receiverPrivate, pqPrivate);

        Assert.Equal(payload, opened);
    }
}
