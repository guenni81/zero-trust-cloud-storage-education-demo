namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Lifecycle status of a snapshot record.</summary>
/// <remarks>
/// Architecture: Domain. Used to distinguish active snapshots from tombstoned records.
/// </remarks>
public enum SnapshotStatus
{
    /// <summary>Snapshot is active and eligible for restore.</summary>
    Active = 0,
    /// <summary>Snapshot is deleted (tombstoned) and not eligible for restore.</summary>
    Deleted = 1
}
