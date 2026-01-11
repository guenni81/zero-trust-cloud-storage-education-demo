using System.Text;

namespace ZeroTrust.CloudStorage.Demo.Tests;

internal static class TestVectors
{
    internal static readonly byte[] AesKey32 = TestHelpers.DeterministicBytes(32, 0xC0FFEEu);
    internal static readonly byte[] AesGcmAad = Encoding.UTF8.GetBytes("context");
    internal static readonly byte[] AesPlaintext = Encoding.UTF8.GetBytes("confidential");
    internal static readonly byte[] HybridEnvelopeSalt = TestHelpers.DeterministicBytes(32, 0xA1B2C3D4u);
    internal static readonly byte[] HkdfIkm = Encoding.UTF8.GetBytes("input-key-material");
    internal static readonly byte[] HkdfSalt = Encoding.UTF8.GetBytes("salt");
    internal static readonly byte[] HkdfInfo = Encoding.UTF8.GetBytes("info");
    internal static readonly byte[] HkdfOtherInfo = Encoding.UTF8.GetBytes("other-info");
}

internal static class TestHelpers
{
    // Deterministic pseudo-random bytes for tests only. Do not use in production.
    internal static byte[] DeterministicBytes(int length, uint seed)
    {
        if (length < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Length must be non-negative.");
        }

        var output = new byte[length];
        var state = seed == 0 ? 1u : seed;

        for (var i = 0; i < output.Length; i++)
        {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            output[i] = (byte)state;
        }

        return output;
    }
}

internal sealed class TempDirectory : IDisposable
{
    internal TempDirectory()
    {
        Path = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "ZeroTrust.CloudStorage.Demo.Tests", Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(Path);
    }

    internal string Path { get; }

    public void Dispose()
    {
        try
        {
            if (System.IO.Directory.Exists(Path))
            {
                System.IO.Directory.Delete(Path, recursive: true);
            }
        }
        catch (IOException)
        {
            // Best-effort cleanup for temporary test folders.
        }
        catch (UnauthorizedAccessException)
        {
            // Best-effort cleanup for temporary test folders.
        }
    }
}
