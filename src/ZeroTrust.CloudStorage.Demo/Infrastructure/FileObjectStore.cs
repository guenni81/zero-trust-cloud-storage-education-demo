using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Infrastructure;

/// <summary>File-based object store using content-addressed filenames.</summary>
/// <remarks>
/// This simulates an untrusted object store while keeping the demo self-contained.
/// </remarks>
public sealed class FileObjectStore : IObjectStore
{
    private readonly string _rootPath;
    private readonly ITraceSink _trace;

    /// <summary>
    /// Creates a file object store rooted at the given path.
    /// </summary>
    /// <remarks>
    /// Content addressing avoids leaking semantic metadata through filenames.
    /// </remarks>
    public FileObjectStore(ITraceSink trace, string rootPath = "./store/objects/")
    {
        _rootPath = rootPath;
        _trace = trace;
        Directory.CreateDirectory(_rootPath);
    }

    /// <summary>
    /// Stores object bytes and returns a content-based reference.
    /// </summary>
    /// <remarks>
    /// The SHA-256 hash of the bytes is used as a stable object reference.
    /// </remarks>
    public async Task<ObjectRef> PutAsync(byte[] bytes, CancellationToken cancellationToken)
    {
        try
        {
            var hex = Sha256Helpers.HashHex(bytes);
            var path = Path.Combine(_rootPath, hex);

            if (!File.Exists(path))
            {
                await File.WriteAllBytesAsync(path, bytes, cancellationToken);
            }

            var putData = new Dictionary<string, object?>
            {
                ["operation"] = "ObjectPut",
                ["objectRef"] = hex,
                ["byteLength"] = bytes.Length,
                ["byteSize"] = bytes.Length,
                ["objectHash"] = hex
            };
            var options = (_trace as ITraceOptionsAccessor)?.Options;
            if (options?.RecordObjectBytes == true)
            {
                putData["objectBytesB64"] = Convert.ToBase64String(bytes);
            }
            _trace.Trace(TraceCategories.Storage, TraceEventMessage.Format("ObjectPut", putData));
            return new ObjectRef(hex);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new ObjectStoreException("Failed to write object to the file store.", ex);
        }
    }

    /// <summary>
    /// Loads object bytes for the given reference.
    /// </summary>
    /// <remarks>
    /// This does not authenticate content; higher layers must verify AEAD tags.
    /// </remarks>
    public async Task<byte[]> GetAsync(ObjectRef objectRef, CancellationToken cancellationToken)
    {
        var path = Path.Combine(_rootPath, objectRef.Value);
        if (!File.Exists(path))
        {
            throw new ObjectNotFoundException($"Object '{objectRef.Value}' was not found.");
        }

        try
        {
            var data = await File.ReadAllBytesAsync(path, cancellationToken);
            var getData = new Dictionary<string, object?>
            {
                ["operation"] = "ObjectGet",
                ["objectRef"] = objectRef.Value,
                ["byteLength"] = data.Length,
                ["byteSize"] = data.Length,
                ["objectHash"] = objectRef.Value
            };
            var options = (_trace as ITraceOptionsAccessor)?.Options;
            if (options?.RecordObjectBytes == true)
            {
                getData["objectBytesB64"] = Convert.ToBase64String(data);
            }
            _trace.Trace(TraceCategories.Storage, TraceEventMessage.Format("ObjectGet", getData));
            return data;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new ObjectStoreException("Failed to read object from the file store.", ex);
        }
    }
}
