namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>Base class for storage-related failures.</summary>
public abstract class StorageException : Exception
{
    protected StorageException(string message) : base(message)
    {
    }

    protected StorageException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>Thrown when the object store fails.</summary>
public sealed class ObjectStoreException : StorageException
{
    public ObjectStoreException(string message) : base(message)
    {
    }

    public ObjectStoreException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>Thrown when an object cannot be found.</summary>
public sealed class ObjectNotFoundException : StorageException
{
    public ObjectNotFoundException(string message) : base(message)
    {
    }
}

/// <summary>Thrown when the metadata store fails.</summary>
public sealed class MetadataStoreException : StorageException
{
    public MetadataStoreException(string message) : base(message)
    {
    }

    public MetadataStoreException(string message, Exception innerException) : base(message, innerException)
    {
    }
}

/// <summary>Thrown when a metadata record cannot be found.</summary>
public sealed class MetadataNotFoundException : StorageException
{
    public MetadataNotFoundException(string message) : base(message)
    {
    }
}

/// <summary>Thrown when a metadata record already exists.</summary>
public sealed class MetadataConflictException : StorageException
{
    public MetadataConflictException(string message) : base(message)
    {
    }
}
