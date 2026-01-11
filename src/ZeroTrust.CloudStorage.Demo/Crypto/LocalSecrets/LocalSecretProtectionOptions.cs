namespace ZeroTrust.CloudStorage.Demo.Crypto.LocalSecrets;

/// <summary>Parameters for Argon2id-based local secret protection.</summary>
/// <remarks>
/// Architecture: Crypto. Exposed to allow tuning of KDF cost for different environments.
/// Invariants: values must be compatible with the local secret protector implementation.
/// </remarks>
public sealed record LocalSecretProtectionOptions(
    /// <param name="MemoryKb">Memory cost in kilobytes.</param>
    int MemoryKb,
    /// <param name="Iterations">Number of Argon2 iterations.</param>
    int Iterations,
    /// <param name="Parallelism">Parallelism factor for Argon2.</param>
    int Parallelism,
    /// <param name="SaltLength">Salt length in bytes.</param>
    int SaltLength)
{
    /// <summary>Default KDF parameters for local secret protection.</summary>
    /// <remarks>// SECURITY: tune with care; too low weakens protection, too high harms UX.</remarks>
    public static LocalSecretProtectionOptions Default => new(
        MemoryKb: 64 * 1024,
        Iterations: 3,
        Parallelism: 1,
        SaltLength: 16);
}
