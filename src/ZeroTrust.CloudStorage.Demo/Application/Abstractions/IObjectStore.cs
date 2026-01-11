using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>Stores opaque encrypted objects by content address.</summary>
/// <remarks>
/// This abstracts the untrusted object store so higher layers can remain storage-agnostic.
/// </remarks>
public interface IObjectStore
{
    /// <summary>
    /// Stores object bytes and returns a content reference.
    /// </summary>
    /// <remarks>
    /// Used during backup to persist ciphertext and tags as opaque blobs.
    /// </remarks>
    Task<ObjectRef> PutAsync(byte[] bytes, CancellationToken cancellationToken);

    /// <summary>
    /// Retrieves object bytes for a given reference.
    /// </summary>
    /// <remarks>
    /// The caller must validate AEAD integrity after retrieval.
    /// </remarks>
    Task<byte[]> GetAsync(ObjectRef objectRef, CancellationToken cancellationToken);
}
