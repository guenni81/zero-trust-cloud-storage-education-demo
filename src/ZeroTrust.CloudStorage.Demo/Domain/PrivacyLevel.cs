namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Controls metadata privacy for manifests and records.</summary>
/// <remarks>
/// Architecture: Domain. Determines how much metadata is revealed in manifests.
/// </remarks>
public enum PrivacyLevel
{
    /// <summary>No privacy protections beyond encryption of data chunks.</summary>
    Off = 0,
    /// <summary>Default privacy mode with balanced metadata exposure.</summary>
    Standard = 1,
    /// <summary>Maximum privacy mode with minimal metadata exposure.</summary>
    Strict = 2
}
