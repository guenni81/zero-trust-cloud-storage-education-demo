using System.Security.Cryptography;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;

namespace ZeroTrust.CloudStorage.Demo.Crypto;

/// <summary>
/// HKDF-SHA256 implementation used by the Crypto layer for key derivation.
/// </summary>
/// <remarks>
/// Architecture: Crypto. Centralizes extract/expand semantics so all callers derive keys
/// consistently and with explicit context strings. Invariants: info must be unique per
/// derivation purpose to prevent key reuse across domains.
/// </remarks>
public sealed class HkdfSha256 : IHkdf
{
    private const int HashLength = 32;
    private readonly ITraceSink _trace;

    /// <summary>Initializes the HKDF implementation with a trace sink.</summary>
    /// <param name="trace">Tracing sink for crypto diagnostics.</param>
    public HkdfSha256(ITraceSink trace)
    {
        _trace = trace;
    }

    /// <summary>Performs HKDF-Extract using HMAC-SHA256.</summary>
    /// <param name="ikm">Input key material.</param>
    /// <param name="salt">Salt value; if empty, an all-zero salt is used.</param>
    /// <returns>Pseudo-random key (PRK) suitable for HKDF-Expand.</returns>
    /// <exception cref="ArgumentException">Thrown when input key material is empty.</exception>
    /// <remarks>
    /// Why: Extract normalizes variable-length input into a fixed-length PRK for safe expansion.
    /// // CRYPTO: salt randomization hardens weak input key material.
    /// </remarks>
    public byte[] Extract(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt)
    {
        if (ikm.IsEmpty)
        {
            throw new ArgumentException("Input key material must not be empty.", nameof(ikm));
        }

        // CRYPTO: RFC 5869 specifies all-zero salt when none is provided.
        var saltBytes = salt.IsEmpty ? new byte[HashLength] : salt.ToArray();
        var saltB64 = Convert.ToBase64String(saltBytes);
        var extractData = new Dictionary<string, object?>
        {
            ["phase"] = "extract",
            ["ikmLen"] = ikm.Length,
            ["saltB64"] = saltB64
        };
        _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("Hkdf", extractData));
        _trace.TraceSecret(
            TraceCategories.Crypto,
            TraceEventMessage.FormatSecret("HkdfIkm", null, "hkdf-ikm"),
            ikm.ToArray());

        using var hmac = new HMACSHA256(saltBytes);
        var prk = hmac.ComputeHash(ikm.ToArray());
        _trace.TraceSecret(
            TraceCategories.Crypto,
            TraceEventMessage.FormatSecret("HkdfPrk", null, "hkdf-prk"),
            prk);
        return prk;
    }

    /// <summary>Performs HKDF-Expand using HMAC-SHA256.</summary>
    /// <param name="prk">Pseudo-random key from HKDF-Extract.</param>
    /// <param name="info">Context string that separates derived keys.</param>
    /// <param name="length">Number of bytes to derive.</param>
    /// <returns>Output key material (OKM) of requested length.</returns>
    /// <exception cref="ArgumentException">Thrown when the PRK is empty.</exception>
    /// <exception cref="ArgumentOutOfRangeException">Thrown when length is invalid.</exception>
    /// <remarks>
    /// Why: Expand provides deterministic subkeys per context.
    /// // CRYPTO: info must be unique per key purpose to avoid cross-protocol key reuse.
    /// </remarks>
    public byte[] ExpandPrk(ReadOnlySpan<byte> prk, ReadOnlySpan<byte> info, int length)
    {
        if (prk.IsEmpty)
        {
            throw new ArgumentException("Pseudo-random key must not be empty.", nameof(prk));
        }

        if (length <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Output length must be positive.");
        }

        if (length > 255 * HashLength)
        {
            throw new ArgumentOutOfRangeException(nameof(length), "Output length exceeds the HKDF limit.");
        }

        using var hmac = new HMACSHA256(prk.ToArray());
        var okm = new byte[length];
        var t = Array.Empty<byte>();
        var offset = 0;
        byte counter = 1;

        while (offset < length)
        {
            // CRYPTO: HKDF block counter ensures each block is unique.
            var input = new byte[t.Length + info.Length + 1];
            Buffer.BlockCopy(t, 0, input, 0, t.Length);
            info.CopyTo(input.AsSpan(t.Length));
            input[^1] = counter;

            t = hmac.ComputeHash(input);
            var bytesToCopy = Math.Min(t.Length, length - offset);
            Buffer.BlockCopy(t, 0, okm, offset, bytesToCopy);
            offset += bytesToCopy;
            counter++;
        }

        var infoB64 = Convert.ToBase64String(info.ToArray());
        var expandData = new Dictionary<string, object?>
        {
            ["phase"] = "expand",
            ["infoB64"] = infoB64,
            ["outLen"] = length
        };
        _trace.Trace(TraceCategories.Crypto, TraceEventMessage.Format("Hkdf", expandData));
        _trace.TraceSecret(
            TraceCategories.Crypto,
            TraceEventMessage.FormatSecret("HkdfPrk", null, "hkdf-prk"),
            prk.ToArray());
        _trace.TraceSecret(
            TraceCategories.Crypto,
            TraceEventMessage.FormatSecret("HkdfOkm", null, "hkdf-okm"),
            okm);
        return okm;
    }

    /// <summary>Convenience method for HKDF-Extract followed by HKDF-Expand.</summary>
    /// <param name="ikm">Input key material.</param>
    /// <param name="salt">Salt value.</param>
    /// <param name="info">Context string.</param>
    /// <param name="length">Number of bytes to derive.</param>
    /// <returns>Output key material (OKM).</returns>
    /// <remarks>
    /// Why: reduces boilerplate for common derive-then-expand flows.
    /// </remarks>
    public byte[] Expand(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt, ReadOnlySpan<byte> info, int length)
    {
        var prk = Extract(ikm, salt);
        return ExpandPrk(prk, info, length);
    }
}
