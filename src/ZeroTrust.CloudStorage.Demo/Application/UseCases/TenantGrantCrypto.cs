using System.Text;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.UseCases;

internal static class TenantGrantCrypto
{
    public static TenantGrant CreateGrant(
        AesGcmAead aead,
        ITraceSink trace,
        TenantId tenantId,
        UserId userId,
        string trkId,
        byte[] tenantRootKey,
        string uakId,
        byte[] userAccessKey)
    {
        var aadString = $"tenant-trk|tenant={tenantId}|user={userId}|keyId={trkId}|uak={uakId}";
        var wrappedTrk = WrapKey(aead, trace, userAccessKey, tenantRootKey, uakId, trkId, aadString);
        return new TenantGrant(tenantId, userId, wrappedTrk);
    }

    public static byte[] UnwrapTrk(
        AesGcmAead aead,
        ITraceSink trace,
        TenantGrant grant,
        byte[] userAccessKey)
    {
        return UnwrapKey(aead, trace, userAccessKey, grant.WrappedTrk, "tenant root key", "unwrap-trk-grant", grant.WrappedTrk.KeyId);
    }

    private static WrappedKeyBlob WrapKey(
        AesGcmAead aead,
        ITraceSink trace,
        byte[] kek,
        byte[] keyToWrap,
        string wrappingKeyId,
        string keyId,
        string aadString)
    {
        var aad = Encoding.UTF8.GetBytes(aadString);
        var (nonce, ciphertext, tag) = aead.Encrypt(
            kek,
            keyToWrap,
            aad,
            purpose: "wrap-trk-grant",
            keyId: wrappingKeyId,
            targetKeyId: keyId,
            aadString: aadString);
        trace.Trace(TraceCategories.Keys, $"Wrapped key '{keyId}'.");
        trace.TraceSecret(
            TraceCategories.Keys,
            TraceEventMessage.FormatSecret("TRK", keyId, "wrapped-key-plaintext"),
            keyToWrap);

        return new WrappedKeyBlob(
            keyId,
            AeadAlgorithmId.Aes256Gcm,
            Base64Helpers.Encode(nonce),
            Base64Helpers.Encode(ciphertext),
            Base64Helpers.Encode(tag),
            aadString);
    }

    private static byte[] UnwrapKey(
        AesGcmAead aead,
        ITraceSink trace,
        byte[] kek,
        WrappedKeyBlob wrapped,
        string keyLabel,
        string purpose,
        string targetKeyId)
    {
        if (wrapped.AeadAlgId != AeadAlgorithmId.Aes256Gcm)
        {
            throw new MetadataStoreException($"Unsupported AEAD algorithm for {keyLabel}.");
        }

        var nonce = Base64Helpers.Decode(wrapped.NonceB64);
        var ciphertext = Base64Helpers.Decode(wrapped.CtB64);
        var tag = Base64Helpers.Decode(wrapped.TagB64);
        var aad = Encoding.UTF8.GetBytes(wrapped.AadString);

        var key = aead.Decrypt(
            kek,
            nonce,
            ciphertext,
            tag,
            aad,
            purpose: purpose,
            targetKeyId: targetKeyId,
            aadString: wrapped.AadString);
        trace.Trace(TraceCategories.Keys, $"Unwrapped {keyLabel}.");
        trace.TraceSecret(
            TraceCategories.Keys,
            TraceEventMessage.FormatSecret("TRK", targetKeyId, "unwrapped-key"),
            key);
        return key;
    }
}
