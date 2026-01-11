namespace ZeroTrust.CloudStorage.Demo.Crypto;

/// <summary>Utility helpers for Base64 operations used in storage records.</summary>
/// <remarks>
/// Architecture: Crypto. Centralizes encoding/decoding to keep consistent error handling
/// across JSON persistence and trace output.
/// </remarks>
public static class Base64Helpers
{
    /// <summary>Encodes bytes as Base64.</summary>
    /// <param name="bytes">Binary input.</param>
    /// <returns>Base64 string.</returns>
    /// <exception cref="ArgumentException">Thrown when input bytes are empty.</exception>
    /// <remarks>
    /// Why: storage-friendly serialization of binary blobs in JSON records.
    /// </remarks>
    public static string Encode(ReadOnlySpan<byte> bytes)
    {
        if (bytes.IsEmpty)
        {
            throw new ArgumentException("Input bytes must not be empty.", nameof(bytes));
        }

        return Convert.ToBase64String(bytes);
    }

    /// <summary>Decodes Base64 into bytes.</summary>
    /// <param name="base64">Base64-encoded input.</param>
    /// <returns>Decoded bytes.</returns>
    /// <exception cref="ArgumentException">Thrown when input is empty or invalid Base64.</exception>
    /// <remarks>
    /// Why: used when loading wrapped keys and encrypted payloads from persistent storage.
    /// </remarks>
    public static byte[] Decode(string base64)
    {
        if (string.IsNullOrWhiteSpace(base64))
        {
            throw new ArgumentException("Base64 input must not be empty.", nameof(base64));
        }

        try
        {
            return Convert.FromBase64String(base64);
        }
        catch (FormatException ex)
        {
            throw new ArgumentException("Base64 input is not valid.", nameof(base64), ex);
        }
    }
}
