namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Lifecycle state of a vault.</summary>
/// <remarks>
/// Architecture: Domain. Used to gate access to vault metadata and keys.
/// </remarks>
public enum VaultStatus
{
    /// <summary>Vault is active and usable.</summary>
    Active = 0,
    /// <summary>Vault is suspended and unavailable for operations.</summary>
    Suspended = 1,
    /// <summary>Vault is archived and unavailable for operations.</summary>
    Archived = 2
}
