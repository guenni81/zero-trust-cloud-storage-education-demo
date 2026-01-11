namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Role of a user within a vault.</summary>
/// <remarks>
/// Architecture: Domain. Used for server-side authorization of vault operations.
/// </remarks>
public enum VaultRole
{
    /// <summary>Administrative access to the vault.</summary>
    Admin = 0,
    /// <summary>Read/write access to vault data.</summary>
    Writer = 1,
    /// <summary>Read-only access to vault data.</summary>
    Reader = 2
}
