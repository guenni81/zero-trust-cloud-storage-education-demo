using ZeroTrust.CloudStorage.Demo.Application.Abstractions;
using ZeroTrust.CloudStorage.Demo.Crypto.LocalSecrets;

namespace ZeroTrust.CloudStorage.Demo.Infrastructure;

/// <summary>Creates the best available local secret protector.</summary>
/// <remarks>
/// Selects DPAPI on Windows and a passphrase-based fallback on other platforms.
/// </remarks>
public static class LocalSecretProtectorFactory
{
    /// <summary>
    /// Creates a protector with default Argon2id options when DPAPI is unavailable.
    /// </summary>
    /// <remarks>
    /// This keeps the caller logic simple while enabling cross-platform support.
    /// </remarks>
    public static ILocalSecretProtector Create(string passphrase, ITraceSink trace)
    {
        if (OperatingSystem.IsWindows())
        {
            return new WindowsDpapiSecretProtector();
        }

        return new FallbackFilePassphraseProtector(passphrase, LocalSecretProtectionOptions.Default, trace);
    }

    /// <summary>
    /// Creates a protector with custom Argon2id options when DPAPI is unavailable.
    /// </summary>
    /// <remarks>
    /// Used when callers want explicit control over KDF parameters.
    /// </remarks>
    public static ILocalSecretProtector CreateWithOptions(string passphrase, LocalSecretProtectionOptions options, ITraceSink trace)
    {
        if (OperatingSystem.IsWindows())
        {
            return new WindowsDpapiSecretProtector();
        }

        return new FallbackFilePassphraseProtector(passphrase, options, trace);
    }
}
