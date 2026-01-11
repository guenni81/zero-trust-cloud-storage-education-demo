namespace ZeroTrust.CloudStorage.Demo.Domain;

/// <summary>Stored parameters for deriving a password-based KEK.</summary>
/// <remarks>
/// Architecture: Domain. Persisted alongside user records to reproduce the KEK during login.
/// Invariants: parameters must remain unchanged once issued for a user.
/// </remarks>
public sealed record PasswordKdfParams(
    /// <param name="MemoryKb">Memory cost in kilobytes.</param>
    int MemoryKb,
    /// <param name="Iterations">Number of Argon2 iterations.</param>
    int Iterations,
    /// <param name="Parallelism">Parallelism factor for Argon2.</param>
    int Parallelism,
    /// <param name="SaltB64">Base64-encoded salt.</param>
    string SaltB64);
