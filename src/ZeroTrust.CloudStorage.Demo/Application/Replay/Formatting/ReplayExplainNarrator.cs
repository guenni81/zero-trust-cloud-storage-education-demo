namespace ZeroTrust.CloudStorage.Demo.Application.Replay.Formatting;

/// <summary>
/// Provides deterministic rationale text and recommended fields per event type.
/// </summary>
public sealed class ReplayExplainNarrator
{
    public ReplayNarrative Describe(string eventType)
    {
        return eventType switch
        {
            "Hkdf" => new ReplayNarrative(
                "HKDF derives deterministic subkeys from input material.",
                new[] { "phase", "saltB64", "infoB64", "ikmLen", "outLen" },
                new[] { "secrets" }),
            "BlockStartKey" => new ReplayNarrative(
                "Block start keys isolate blocks so compromise is localized and replay cost is bounded.",
                new[] { "fileId", "fileVersion", "blockIndex", "info" },
                new[] { "secrets" }),
            "RatchetStep" => new ReplayNarrative(
                "Ratcheting advances the key so past keys cannot be recomputed, providing forward secrecy within a block.",
                new[] { "step", "offsetWithinBlock" },
                new[] { "secrets" }),
            "ChunkKey" => new ReplayNarrative(
                "Chunk keys are derived per offset to encrypt each chunk independently within a block.",
                new[] { "offsetWithinBlock" },
                new[] { "secrets" }),
            "AeadEncrypt" => new ReplayNarrative(
                "AEAD encryption relies on unique nonces and AAD to bind ciphertext to its context.",
                new[] { "purpose", "keyId", "targetKeyId", "aadString", "aadB64", "ptLen" },
                new[] { "nonceB64", "tagB64", "ctLen", "ciphertextHash" }),
            "AeadDecrypt" => new ReplayNarrative(
                "AEAD decryption validates the tag and AAD; mismatches indicate tampering.",
                new[] { "purpose", "keyId", "targetKeyId", "aadString", "aadB64", "nonceB64", "tagB64", "ctLen" },
                Array.Empty<string>()),
            "NonceDerivation" => new ReplayNarrative(
                "Nonces are derived to ensure uniqueness per chunk within a block.",
                new[] { "baseNonceB64", "chunkIndex", "nonceB64" },
                Array.Empty<string>()),
            "AadConstruct" => new ReplayNarrative(
                "AAD binds the ciphertext to tenant, vault, snapshot, and chunk identity to prevent swaps.",
                new[] { "aadString", "aadB64" },
                Array.Empty<string>()),
            "Secret" => new ReplayNarrative(
                "Secret material is emitted only when secrets tracing is enabled; otherwise it is redacted.",
                new[] { "secretType", "secretKeyId", "label" },
                new[] { "secrets", "secrets_redacted" }),
            "ObjectPut" => new ReplayNarrative(
                "Object storage persists ciphertext bytes under content-addressed names.",
                new[] { "operation", "objectRef", "byteLength" },
                new[] { "objectBytesB64" }),
            "ObjectGet" => new ReplayNarrative(
                "Object retrieval loads ciphertext bytes for decryption and integrity checks.",
                new[] { "operation", "objectRef", "byteLength" },
                new[] { "objectBytesB64" }),
            "MetadataRead" => new ReplayNarrative(
                "Metadata reads retrieve wrapped keys and references from the untrusted store.",
                new[] { "operation", "recordType", "path", "tenantId", "vaultId", "userId", "snapshotId", "fileId" },
                Array.Empty<string>()),
            "MetadataWrite" => new ReplayNarrative(
                "Metadata writes persist wrapped keys and references to the untrusted store.",
                new[] { "operation", "recordType", "path", "tenantId", "vaultId", "userId", "snapshotId", "fileId", "keyIds" },
                Array.Empty<string>()),
            "MetadataDelete" => new ReplayNarrative(
                "Metadata deletes remove records from the untrusted store while data objects remain.",
                new[] { "operation", "recordType", "path" },
                Array.Empty<string>()),
            "SnapshotDelete" => new ReplayNarrative(
                "Removing wrapped snapshot keys is crypto-erasure; ciphertext remains but is unrecoverable.",
                new[] { "snapshotId", "snapshotKeyId", "status" },
                Array.Empty<string>()),
            "TrkRotate" => new ReplayNarrative(
                "TRK rotation revokes access without re-encrypting data by rewrapping descendant keys.",
                new[] { "oldTrkId", "newTrkId", "vaultId", "vaultKeyId" },
                new[] { "secrets" }),
            "KeyGen" => new ReplayNarrative(
                "Key generation produces fresh asymmetric or symmetric keys used by the system.",
                new[] { "algorithm", "keyId", "publicKeyB64" },
                new[] { "secrets" }),
            "UserVaultList" => new ReplayNarrative(
                "Vault listing returns only vaults the user is authorized to see.",
                new[] { "tenantId", "userId", "resultCount" },
                new[] { "vaults" }),
            "CommandCompleted" => new ReplayNarrative(
                "Command completion captures success or failure for the CLI command flow.",
                new[] { "useCase", "durationMs", "success", "exceptionType", "exceptionMessage" },
                Array.Empty<string>()),
            _ => new ReplayNarrative(
                $"Trace event '{eventType}' captured for diagnostic replay.",
                Array.Empty<string>(),
                Array.Empty<string>())
        };
    }
}

/// <summary>
/// Describes how to explain an event type in replay output.
/// </summary>
public sealed record ReplayNarrative(
    string Rationale,
    IReadOnlyList<string> InputFields,
    IReadOnlyList<string> OutputFields);
