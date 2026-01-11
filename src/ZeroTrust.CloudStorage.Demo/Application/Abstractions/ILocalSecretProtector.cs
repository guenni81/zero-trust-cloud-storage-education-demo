namespace ZeroTrust.CloudStorage.Demo.Application.Abstractions;

/// <summary>Protects secrets at rest on the local device.</summary>
/// <remarks>
/// This abstraction hides platform-specific protection mechanisms from the core logic.
/// </remarks>
public interface ILocalSecretProtector
{
    /// <summary>
    /// Protects a secret for a specific purpose.
    /// </summary>
    /// <remarks>
    /// Purpose is bound as AAD to prevent swapping ciphertext across contexts.
    /// </remarks>
    byte[] Protect(byte[] secret, string purpose);

    /// <summary>
    /// Unprotects a secret for a specific purpose.
    /// </summary>
    /// <remarks>
    /// Decryption fails if the purpose does not match.
    /// </remarks>
    byte[] Unprotect(byte[] blob, string purpose);
}
