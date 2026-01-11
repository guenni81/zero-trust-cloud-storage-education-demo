using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ZeroTrust.CloudStorage.Demo.Application.Abstractions;

namespace ZeroTrust.CloudStorage.Demo.Application.Replay;

/// <summary>
/// Reconstructs deterministic operations from trace events and validates outputs.
/// </summary>
/// <remarks>
/// Replay can only validate operations when the trace includes the required secrets.
/// Without secret material, only structural checks are possible.
/// </remarks>
public sealed class ReplayEngine : IReplayEngine
{
    private const int HkdfHashLen = 32;
    private const int LookaheadWindow = 16;

    /// <inheritdoc />
    public ReplayReport Replay(ReplayInput input)
    {
        if (string.IsNullOrWhiteSpace(input.TraceFilePath))
        {
            throw new ArgumentException("Trace file path must not be empty.", nameof(input));
        }

        if (!File.Exists(input.TraceFilePath))
        {
            throw new FileNotFoundException("Trace file was not found.", input.TraceFilePath);
        }

        var summary = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);
        var validations = new List<ReplayValidationResult>();
        var derivedKeys = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var includeDerived = input.ShowSecretsInOutput;
        var correlationIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        var state = new ReplayState(includeDerived, derivedKeys);
        var buffer = new List<BufferedEvent>(LookaheadWindow);

        var index = 0;
        foreach (var line in File.ReadLines(input.TraceFilePath))
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            var evt = JsonSerializer.Deserialize<TraceEvent>(line);
            if (evt is null)
            {
                throw new InvalidDataException("Trace event could not be parsed.");
            }

            if (!string.IsNullOrWhiteSpace(input.CorrelationId) &&
                !string.Equals(evt.CorrelationId, input.CorrelationId, StringComparison.OrdinalIgnoreCase))
            {
                index++;
                continue;
            }

            if (!string.IsNullOrWhiteSpace(evt.CorrelationId))
            {
                correlationIds.Add(evt.CorrelationId);
            }

            summary[evt.EventType] = summary.GetValueOrDefault(evt.EventType) + 1;
            buffer.Add(new BufferedEvent(evt, index));

            if (buffer.Count > LookaheadWindow)
            {
                ProcessEvent(buffer, validations, state, input.Strict);
                buffer.RemoveAt(0);
            }

            index++;
        }

        while (buffer.Count > 0)
        {
            ProcessEvent(buffer, validations, state, input.Strict);
            buffer.RemoveAt(0);
        }

        var includeKeys = includeDerived && derivedKeys.Count > 0;
        var correlationList = correlationIds.OrderBy(id => id, StringComparer.OrdinalIgnoreCase).ToList();
        return new ReplayReport(summary, validations, includeKeys ? derivedKeys : null, correlationList);
    }

    private static void ProcessEvent(
        IReadOnlyList<BufferedEvent> window,
        List<ReplayValidationResult> results,
        ReplayState state,
        bool strict)
    {
        var current = window[0];
        var evt = current.Event;

        switch (evt.EventType)
        {
            case "Hkdf":
                ProcessHkdf(window, results, state, strict);
                break;
            case "BlockStartKey":
            case "RatchetStep":
            case "ChunkKey":
                ProcessRatchet(window, results, state, strict);
                break;
            case "NonceDerivation":
                ProcessNonce(evt, results, strict);
                break;
            case "AadConstruct":
                ProcessAad(evt, results, strict);
                break;
            case "AeadEncrypt":
                ProcessAeadEncrypt(window, results, state, strict);
                break;
            case "ObjectPut":
                ProcessObjectPut(evt, results, state, strict);
                break;
            case "ObjectGet":
                ProcessObjectGet(evt, results, strict);
                break;
        }
    }

    private static void ProcessHkdf(
        IReadOnlyList<BufferedEvent> window,
        List<ReplayValidationResult> results,
        ReplayState state,
        bool strict)
    {
        var evt = window[0].Event;
        var phase = GetString(evt.Data, "phase");
        if (string.Equals(phase, "extract", StringComparison.OrdinalIgnoreCase))
        {
            var saltB64 = GetString(evt.Data, "saltB64");
            var ikm = FindSecretInWindow(window, "hkdf-ikm", window[0].Index);
            var prk = FindSecretInWindow(window, "hkdf-prk", window[0].Index);

            if (string.IsNullOrWhiteSpace(saltB64) || ikm is null || prk is null)
            {
                AddResultStrict(results, "HKDF extract", strict, "Missing salt or secret material.");
                return;
            }

            var salt = Convert.FromBase64String(saltB64);
            var computedPrk = HkdfExtract(ikm, salt);
            var match = computedPrk.AsSpan().SequenceEqual(prk);
            AddResult(results, "HKDF extract", match, match ? "PRK matches trace." : "PRK does not match trace.");

            if (state.IncludeDerived)
            {
                state.DerivedKeys[$"hkdf-prk:{window[0].Index}"] = Convert.ToBase64String(computedPrk);
            }
        }
        else if (string.Equals(phase, "expand", StringComparison.OrdinalIgnoreCase))
        {
            var infoB64 = GetString(evt.Data, "infoB64");
            var outLen = GetInt(evt.Data, "outLen");
            var prk = FindSecretInWindow(window, "hkdf-prk", window[0].Index);
            var okm = FindSecretInWindow(window, "hkdf-okm", window[0].Index);

            if (string.IsNullOrWhiteSpace(infoB64) || outLen <= 0 || prk is null || okm is null)
            {
                AddResultStrict(results, "HKDF expand", strict, "Missing info, length, or secret material.");
                return;
            }

            var info = Convert.FromBase64String(infoB64);
            var computedOkm = HkdfExpand(prk, info, outLen);
            var match = computedOkm.AsSpan().SequenceEqual(okm);
            AddResult(results, "HKDF expand", match, match ? "OKM matches trace." : "OKM does not match trace.");

            if (state.IncludeDerived)
            {
                state.DerivedKeys[$"hkdf-okm:{window[0].Index}"] = Convert.ToBase64String(computedOkm);
            }
        }
    }

    private static void ProcessRatchet(
        IReadOnlyList<BufferedEvent> window,
        List<ReplayValidationResult> results,
        ReplayState state,
        bool strict)
    {
        var evt = window[0].Event;
        if (string.Equals(evt.EventType, "BlockStartKey", StringComparison.OrdinalIgnoreCase))
        {
            state.RatchetCurrent = FindSecretInWindow(window, "block-start-key", window[0].Index);
            if (state.RatchetCurrent is null)
            {
                AddResultStrict(results, "Ratchet block start", strict, "Missing block start key secret.");
            }
            else if (state.IncludeDerived)
            {
                state.DerivedKeys[$"block-start-key:{window[0].Index}"] = Convert.ToBase64String(state.RatchetCurrent);
            }

            return;
        }

        if (string.Equals(evt.EventType, "RatchetStep", StringComparison.OrdinalIgnoreCase))
        {
            var expected = FindSecretInWindow(window, "ratchet-key", window[0].Index);
            if (state.RatchetCurrent is null || expected is null)
            {
                AddResultStrict(results, "Ratchet step", strict, "Missing ratchet key material.");
                return;
            }

            var prk = HkdfExtract(state.RatchetCurrent, ReadOnlySpan<byte>.Empty);
            var computed = HkdfExpand(prk, "next"u8.ToArray(), 32);
            var match = computed.AsSpan().SequenceEqual(expected);
            AddResult(results, "Ratchet step", match, match ? "Ratchet key matches trace." : "Ratchet key does not match trace.");
            state.RatchetCurrent = computed;

            if (state.IncludeDerived)
            {
                state.DerivedKeys[$"ratchet-key:{window[0].Index}"] = Convert.ToBase64String(computed);
            }

            return;
        }

        if (string.Equals(evt.EventType, "ChunkKey", StringComparison.OrdinalIgnoreCase))
        {
            var expected = FindSecretInWindow(window, "chunk-key", window[0].Index);
            if (state.RatchetCurrent is null || expected is null)
            {
                AddResultStrict(results, "Chunk key", strict, "Missing chunk key material.");
                return;
            }

            var prk = HkdfExtract(state.RatchetCurrent, ReadOnlySpan<byte>.Empty);
            var computed = HkdfExpand(prk, "chunk-key"u8.ToArray(), 32);
            var match = computed.AsSpan().SequenceEqual(expected);
            AddResult(results, "Chunk key", match, match ? "Chunk key matches trace." : "Chunk key does not match trace.");

            if (state.IncludeDerived)
            {
                state.DerivedKeys[$"chunk-key:{window[0].Index}"] = Convert.ToBase64String(computed);
            }
        }
    }

    private static void ProcessNonce(TraceEvent evt, List<ReplayValidationResult> results, bool strict)
    {
        var baseNonceB64 = GetString(evt.Data, "baseNonceB64");
        var nonceB64 = GetString(evt.Data, "nonceB64");
        var chunkIndex = GetInt(evt.Data, "chunkIndex");

        if (string.IsNullOrWhiteSpace(baseNonceB64) || string.IsNullOrWhiteSpace(nonceB64) || chunkIndex < 0)
        {
            AddResultStrict(results, "Nonce derivation", strict, "Missing base nonce, nonce, or chunk index.");
            return;
        }

        var baseNonce = Convert.FromBase64String(baseNonceB64);
        var nonce = new byte[baseNonce.Length];
        Buffer.BlockCopy(baseNonce, 0, nonce, 0, baseNonce.Length);
        BinaryPrimitives.WriteUInt32BigEndian(nonce.AsSpan(nonce.Length - 4), (uint)chunkIndex);
        var computedB64 = Convert.ToBase64String(nonce);
        var match = string.Equals(computedB64, nonceB64, StringComparison.Ordinal);
        AddResult(results, "Nonce derivation", match, match ? "Nonce matches derivation." : "Nonce does not match derivation.");
    }

    private static void ProcessAad(TraceEvent evt, List<ReplayValidationResult> results, bool strict)
    {
        var aadString = GetString(evt.Data, "aadString");
        var aadB64 = GetString(evt.Data, "aadB64");

        if (string.IsNullOrWhiteSpace(aadString) || string.IsNullOrWhiteSpace(aadB64))
        {
            AddResultStrict(results, "AAD construction", strict, "Missing AAD string or AAD bytes.");
            return;
        }

        var computedB64 = Convert.ToBase64String(Encoding.UTF8.GetBytes(aadString));
        var match = string.Equals(computedB64, aadB64, StringComparison.Ordinal);
        AddResult(results, "AAD construction", match, match ? "AAD bytes match trace." : "AAD bytes do not match trace.");
    }

    private static void ProcessAeadEncrypt(
        IReadOnlyList<BufferedEvent> window,
        List<ReplayValidationResult> results,
        ReplayState state,
        bool strict)
    {
        var evt = window[0].Event;
        var nonceB64 = GetString(evt.Data, "nonceB64");
        var aadB64 = GetString(evt.Data, "aadB64");
        var ctLen = GetInt(evt.Data, "ctLen");
        var tagB64 = GetString(evt.Data, "tagB64");
        var cipherHash = GetString(evt.Data, "ciphertextHash");
        var key = FindSecretInWindow(window, "aes-gcm-key", window[0].Index);

        if (string.IsNullOrWhiteSpace(cipherHash))
        {
            AddResultStrict(results, "AEAD encrypt", strict, "Missing ciphertext hash for AEAD event.");
            return;
        }

        var record = new AeadTraceRecord(
            cipherHash,
            nonceB64 ?? string.Empty,
            aadB64 ?? string.Empty,
            ctLen,
            tagB64 ?? string.Empty,
            key);

        state.AeadByCipherHash[cipherHash] = record;
    }

    private static void ProcessObjectPut(
        TraceEvent evt,
        List<ReplayValidationResult> results,
        ReplayState state,
        bool strict)
    {
        var objectHash = GetString(evt.Data, "objectHash");
        var byteSize = GetInt(evt.Data, "byteSize");
        var objectBytesB64 = GetString(evt.Data, "objectBytesB64");

        if (!string.IsNullOrWhiteSpace(objectBytesB64))
        {
            var bytes = Convert.FromBase64String(objectBytesB64);
            var computedHash = Sha256HashHex(bytes);
            var hashMatch = string.Equals(computedHash, objectHash, StringComparison.OrdinalIgnoreCase);
            var lenMatch = byteSize >= 0 && byteSize == bytes.Length;
            var pass = hashMatch && lenMatch;
            AddResult(results, "Object put hash", pass, pass ? "Object hash matches content." : "Object hash does not match content.");

            if (!string.IsNullOrWhiteSpace(objectHash) && state.AeadByCipherHash.TryGetValue(objectHash, out var aead))
            {
                ValidateAeadAgainstObjectBytes(aead, bytes, results, strict);
            }

            return;
        }

        AddResultStrict(results, "Object put hash", strict, "Object bytes were not recorded for validation.");
    }

    private static void ProcessObjectGet(TraceEvent evt, List<ReplayValidationResult> results, bool strict)
    {
        var objectHash = GetString(evt.Data, "objectHash");
        var byteSize = GetInt(evt.Data, "byteSize");
        var objectBytesB64 = GetString(evt.Data, "objectBytesB64");

        if (string.IsNullOrWhiteSpace(objectBytesB64))
        {
            AddResultStrict(results, "Object get hash", strict, "Object bytes were not recorded for validation.");
            return;
        }

        var bytes = Convert.FromBase64String(objectBytesB64);
        var computedHash = Sha256HashHex(bytes);
        var hashMatch = string.Equals(computedHash, objectHash, StringComparison.OrdinalIgnoreCase);
        var lenMatch = byteSize >= 0 && byteSize == bytes.Length;
        var pass = hashMatch && lenMatch;
        AddResult(results, "Object get hash", pass, pass ? "Object hash matches content." : "Object hash does not match content.");
    }

    private static void ValidateAeadAgainstObjectBytes(
        AeadTraceRecord record,
        byte[] objectBytes,
        List<ReplayValidationResult> results,
        bool strict)
    {
        if (record.Key is null)
        {
            AddResultStrict(results, "AEAD encrypt", strict, "Missing AEAD key material for validation.");
            return;
        }

        if (string.IsNullOrWhiteSpace(record.NonceB64) || string.IsNullOrWhiteSpace(record.AadB64))
        {
            AddResultStrict(results, "AEAD encrypt", strict, "Missing nonce or AAD for validation.");
            return;
        }

        var nonce = Convert.FromBase64String(record.NonceB64);
        var aad = Convert.FromBase64String(record.AadB64);
        var tag = Convert.FromBase64String(record.TagB64);

        if (nonce.Length != 12)
        {
            AddResult(results, "AEAD encrypt", false, "Nonce length does not match AES-GCM requirements.");
            return;
        }

        if (tag.Length != 16)
        {
            AddResult(results, "AEAD encrypt", false, "Tag length does not match AES-GCM requirements.");
            return;
        }

        var ctLen = record.CiphertextLength;
        if (ctLen <= 0 || objectBytes.Length != ctLen + tag.Length)
        {
            AddResult(results, "AEAD encrypt", false, "Ciphertext length does not match trace.");
            return;
        }

        var ciphertext = new byte[ctLen];
        Buffer.BlockCopy(objectBytes, 0, ciphertext, 0, ctLen);
        var recordedTag = new byte[tag.Length];
        Buffer.BlockCopy(objectBytes, ctLen, recordedTag, 0, tag.Length);

        try
        {
            var plaintext = new byte[ciphertext.Length];
            using var aes = new AesGcm(record.Key, tag.Length);
            aes.Decrypt(nonce, ciphertext, recordedTag, plaintext, aad);

            var recomputed = new byte[ciphertext.Length];
            var recomputedTag = new byte[tag.Length];
            aes.Encrypt(nonce, plaintext, recomputed, recomputedTag, aad);

            var match = recomputed.AsSpan().SequenceEqual(ciphertext) && recomputedTag.AsSpan().SequenceEqual(recordedTag);
            AddResult(results, "AEAD encrypt", match, match ? "AEAD recomputation matches trace." : "AEAD recomputation does not match trace.");
        }
        catch (CryptographicException)
        {
            AddResult(results, "AEAD encrypt", false, "AEAD decryption failed with recorded data.");
        }
    }

    private static byte[]? FindSecretInWindow(IReadOnlyList<BufferedEvent> window, string label, int currentIndex)
    {
        byte[]? best = null;
        var bestDistance = int.MaxValue;

        foreach (var entry in window)
        {
            if (TryGetSecret(entry.Event, label, out var secret))
            {
                var distance = Math.Abs(entry.Index - currentIndex);
                if (distance < bestDistance)
                {
                    best = secret;
                    bestDistance = distance;
                }
            }
        }

        return best;
    }

    private static bool TryGetSecret(TraceEvent evt, string label, out byte[]? secret)
    {
        secret = null;
        if (!evt.Data.TryGetValue("secrets", out var secretsRaw) || secretsRaw is null)
        {
            return false;
        }

        if (!TryGetJsonElement(secretsRaw, out var secretsElement) || secretsElement.ValueKind != JsonValueKind.Object)
        {
            return false;
        }

        if (!secretsElement.TryGetProperty(label, out var labelElement))
        {
            return false;
        }

        if (!labelElement.TryGetProperty("b64", out var b64Element))
        {
            return false;
        }

        var b64 = b64Element.GetString();
        if (string.IsNullOrWhiteSpace(b64))
        {
            return false;
        }

        secret = Convert.FromBase64String(b64);
        return true;
    }

    private static string? GetString(Dictionary<string, object?> data, string key)
    {
        if (!data.TryGetValue(key, out var value) || value is null)
        {
            return null;
        }

        if (value is string text)
        {
            return text;
        }

        if (TryGetJsonElement(value, out var element))
        {
            return element.ValueKind == JsonValueKind.String ? element.GetString() : element.ToString();
        }

        return value.ToString();
    }

    private static int GetInt(Dictionary<string, object?> data, string key)
    {
        if (!data.TryGetValue(key, out var value) || value is null)
        {
            return -1;
        }

        if (value is int number)
        {
            return number;
        }

        if (TryGetJsonElement(value, out var element))
        {
            if (element.ValueKind == JsonValueKind.Number && element.TryGetInt32(out var parsed))
            {
                return parsed;
            }
        }

        if (int.TryParse(value.ToString(), out var result))
        {
            return result;
        }

        return -1;
    }

    private static bool TryGetJsonElement(object value, out JsonElement element)
    {
        if (value is JsonElement json)
        {
            element = json;
            return true;
        }

        element = default;
        return false;
    }

    private static void AddResult(List<ReplayValidationResult> results, string step, bool passed, string details)
        => results.Add(new ReplayValidationResult(step, passed, details));

    private static void AddResultStrict(List<ReplayValidationResult> results, string step, bool strict, string details)
        => results.Add(new ReplayValidationResult(step, !strict, strict ? details : $"{details} (skipped)"));

    private static byte[] HkdfExtract(ReadOnlySpan<byte> ikm, ReadOnlySpan<byte> salt)
    {
        var saltBytes = salt.IsEmpty ? new byte[HkdfHashLen] : salt.ToArray();
        using var hmac = new HMACSHA256(saltBytes);
        return hmac.ComputeHash(ikm.ToArray());
    }

    private static byte[] HkdfExpand(ReadOnlySpan<byte> prk, ReadOnlySpan<byte> info, int length)
    {
        using var hmac = new HMACSHA256(prk.ToArray());
        var okm = new byte[length];
        var t = Array.Empty<byte>();
        var offset = 0;
        byte counter = 1;

        while (offset < length)
        {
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

        return okm;
    }

    private static string Sha256HashHex(ReadOnlySpan<byte> data)
    {
        var hash = SHA256.HashData(data);
        return Convert.ToHexString(hash).ToLowerInvariant();
    }

    private sealed record BufferedEvent(TraceEvent Event, int Index);

    private sealed record AeadTraceRecord(
        string CiphertextHash,
        string NonceB64,
        string AadB64,
        int CiphertextLength,
        string TagB64,
        byte[]? Key);

    private sealed class ReplayState
    {
        public ReplayState(bool includeDerived, Dictionary<string, string> derivedKeys)
        {
            IncludeDerived = includeDerived;
            DerivedKeys = derivedKeys;
        }

        public bool IncludeDerived { get; }
        public Dictionary<string, string> DerivedKeys { get; }
        public Dictionary<string, AeadTraceRecord> AeadByCipherHash { get; } = new(StringComparer.OrdinalIgnoreCase);
        public byte[]? RatchetCurrent { get; set; }
    }
}
