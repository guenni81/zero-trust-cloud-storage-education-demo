using System.Security.Cryptography;
using System.Text;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;

namespace ZeroTrust.CloudStorage.Demo.Infrastructure;

/// <summary>Windows DPAPI-based secret protector.</summary>
/// <remarks>
/// This uses OS-managed encryption for secrets at rest when running on Windows.
/// </remarks>
public sealed class WindowsDpapiSecretProtector : ILocalSecretProtector
{
    /// <summary>
    /// Protects a secret using DPAPI with purpose-based entropy.
    /// </summary>
    /// <remarks>
    /// Purpose strings make cross-context decryption harder by binding metadata to ciphertext.
    /// </remarks>
    public byte[] Protect(byte[] secret, string purpose)
    {
        if (secret.Length == 0)
        {
            throw new ArgumentException("Secret must not be empty.", nameof(secret));
        }

        if (string.IsNullOrWhiteSpace(purpose))
        {
            throw new ArgumentException("Purpose must not be empty.", nameof(purpose));
        }

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("DPAPI is only available on Windows.");
        }

        var entropy = Encoding.UTF8.GetBytes(purpose);
        return ProtectedData.Protect(secret, entropy, DataProtectionScope.CurrentUser);
    }

    /// <summary>
    /// Unprotects a secret using DPAPI with purpose-based entropy.
    /// </summary>
    /// <remarks>
    /// Used to recover device secrets without exposing DPAPI directly to the rest of the code.
    /// </remarks>
    public byte[] Unprotect(byte[] blob, string purpose)
    {
        if (blob.Length == 0)
        {
            throw new ArgumentException("Protected blob must not be empty.", nameof(blob));
        }

        if (string.IsNullOrWhiteSpace(purpose))
        {
            throw new ArgumentException("Purpose must not be empty.", nameof(purpose));
        }

        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException("DPAPI is only available on Windows.");
        }

        var entropy = Encoding.UTF8.GetBytes(purpose);
        return ProtectedData.Unprotect(blob, entropy, DataProtectionScope.CurrentUser);
    }
}
