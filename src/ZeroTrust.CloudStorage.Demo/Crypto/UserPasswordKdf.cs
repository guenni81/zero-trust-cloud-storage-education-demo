using System.Text;
using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Parameters;
using ZeroTrust.CloudStorage.Demo.Domain;

namespace ZeroTrust.CloudStorage.Demo.Crypto;

/// <summary>Argon2id password KDF used to derive a user key-encryption key (KEK).</summary>
/// <remarks>
/// Architecture: Crypto. This derives KEK_user from a user password and stored KDF params.
/// Invariants: parameters must be persisted with the user and used verbatim during authentication.
/// </remarks>
public static class UserPasswordKdf
{
    /// <summary>Derives a 32-byte KEK from a password and KDF parameters.</summary>
    /// <param name="password">User password (never stored by the server).</param>
    /// <param name="parameters">KDF parameters including salt and cost factors.</param>
    /// <returns>Derived key-encryption key (KEK_user).</returns>
    /// <exception cref="ArgumentException">Thrown when inputs are invalid.</exception>
    /// <exception cref="ArgumentNullException">Thrown when parameters are null.</exception>
    /// <remarks>
    /// Why: authenticates users by decrypting the wrapped UAK with KEK_user.
    /// // CRYPTO: Argon2id resists GPU and side-channel attacks better than PBKDF2 alone.
    /// </remarks>
    public static byte[] DeriveKey(string password, PasswordKdfParams parameters)
    {
        if (string.IsNullOrWhiteSpace(password))
        {
            throw new ArgumentException("Password must not be empty.", nameof(password));
        }

        if (parameters is null)
        {
            throw new ArgumentNullException(nameof(parameters));
        }

        if (string.IsNullOrWhiteSpace(parameters.SaltB64))
        {
            throw new ArgumentException("KDF salt must not be empty.", nameof(parameters));
        }

        // CRYPTO: The salt is stored per user and must be unique to prevent precomputation.
        var salt = Base64Helpers.Decode(parameters.SaltB64);
        var builder = new Argon2Parameters.Builder(Argon2Parameters.Argon2id)
            .WithSalt(salt)
            .WithIterations(parameters.Iterations)
            .WithMemoryAsKB(parameters.MemoryKb)
            .WithParallelism(parameters.Parallelism);

        var generator = new Argon2BytesGenerator();
        generator.Init(builder.Build());

        // CRYPTO: 32 bytes = 256-bit KEK for AES-GCM.
        var key = new byte[32];
        generator.GenerateBytes(Encoding.UTF8.GetBytes(password), key);
        return key;
    }
}
