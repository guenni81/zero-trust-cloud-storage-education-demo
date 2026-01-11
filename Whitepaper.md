# ZeroTrust.CloudStorage.Demo

## Whitepaper

### Abstract

ZeroTrust.CloudStorage.Demo addresses the gap between traditional cloud storage and the security expectations of modern threat models. Classical server-side or simple client-side encryption is insufficient when the storage provider, metadata store, or object store can be compromised. This project demonstrates a concrete architecture for end-to-end encrypted storage with strict key hierarchy, forward-secure ratcheting, crypto-erasure, and hybrid post-quantum key agreement. The result is a system that minimizes trust in infrastructure and concentrates authority in cryptographic keys held by the client.

## 1. Introduction

### The Problem with Traditional Cloud Storage and Backups

Conventional cloud storage assumes that infrastructure controls and access policies are enforced by the service provider. Users implicitly trust the provider to restrict access, preserve integrity, and prevent insider abuse. This assumption fails when the provider is compromised, misconfigured, or compelled to disclose data.

### Why Encryption Alone Is Not Enough

Basic encryption without key hierarchy and access control does not prevent metadata leakage, unauthorized key reuse, or unsafe key distribution. Without forward secrecy, a single key compromise can expose the entire history of stored data. Without crypto-erasure, deletion remains dependent on provider compliance.

## 2. Design Goals

- **Zero-knowledge storage:** The server must never possess plaintext keys or data.
- **Cryptographic access control:** Access decisions are enforced by key grants, not server policy.
- **Forward secrecy for stored data:** Compromise of a key should not expose all historical data.
- **Post-quantum readiness:** Protect against harvest-now-decrypt-later threats.
- **Crypto-erasure:** Deletion is enforced by key destruction, not file deletion.

## 3. Adversary Model

- **Cloud provider compromised:** The provider is assumed to be fully hostile.
- **Storage leaks:** Encrypted blobs and metadata can be read or copied.
- **Insider threats:** Operators can access stored ciphertexts and metadata.
- **Stolen devices:** Local devices can be stolen, requiring local secret protection.

## 4. Key Architecture

### Key Graph

The system uses a strict key graph: TRK → VaultKey → EpochKey → SnapshotKey → BlockStartKey → ChunkKey. Each link is a wrapped relationship.

### Ownership and Authority

- The **Tenant Root Key (TRK)** is the root authority for a tenant.
- **Vault keys** are scoped to a vault and wrapped under the TRK.
- **Epoch keys** provide time-based rotation within a vault.
- **Snapshot keys** protect snapshot manifests.
- **Block and chunk keys** are derived with ratcheting to protect data blocks.

### Why TRK Is the True Authority

All access to a tenant’s data can ultimately be reduced to the ability to unwrap the TRK or its descendants. This makes TRK grants the strongest control point for tenant access.

## 5. Data Encryption Model

### Chunked AEAD

Files are split into fixed-size chunks and encrypted with AES-GCM. Each chunk is independently authenticated.

### AAD Binding

Associated data binds ciphertexts to context: tenant, vault, snapshot, file, block, and chunk indices. This prevents substitution attacks across contexts.

### Block Ratcheting

Block start keys are derived from the epoch key with HKDF. Per-chunk keys are derived by ratcheting, providing forward secrecy across blocks and chunks.

## 6. Post-Quantum Hybrid Security

### Why ML-KEM Is Used

ML-KEM-768 provides a post-quantum key encapsulation mechanism standardized for strong security margins against quantum adversaries.

### Why It Is Combined with X25519

Hybridization preserves classical security while adding post-quantum resilience. The shared secret is derived from both a classical ECDH and a post-quantum KEM, then mixed with HKDF.

## 7. Crypto-Erasure

### Mathematical Deletion

Data is rendered unrecoverable by deleting or invalidating wrapped keys, not by deleting ciphertexts.

### File Deletion vs. Key Deletion

File deletion depends on provider compliance and is reversible if backups exist. Key deletion invalidates the cryptographic root of access and is stronger by design.

## 8. Multi-Tenant & Organizational Security

### User Grants

Users receive wrapped TRKs or access keys, enabling tenant access without trusting server policy.

### Vault Grants

Vault access is scoped and can be controlled per user, independent of tenant membership.

### Offboarding

Offboarding rotates the TRK and rewraps vault keys for remaining users, removing the departed user’s future access.

## 9. Limitations and Tradeoffs

- **Metadata leakage:** Some metadata remains visible, even when paths are hashed.
- **Performance vs. security:** Chunking and ratcheting introduce overhead but improve resilience.
- **Usability vs. cryptographic purity:** Local secret protection and passphrases are required for strong guarantees.

### Replayability and Auditability

The system exposes a replay mode that validates deterministic operations recorded in structured traces. This improves auditability by allowing independent verification of HKDF derivations, ratchet steps, nonce construction, and content-addressed integrity checks. Replay is a diagnostic tool only; it is not a security boundary and is safe only when secret tracing is disabled.

## 10. Conclusion

ZeroTrust.CloudStorage.Demo demonstrates a realistic security architecture for cloud storage under zero-trust assumptions. It integrates key hierarchy, forward-secure storage, crypto-erasure, and hybrid post-quantum mechanisms into a coherent system. The design is directly extensible to production systems that need strong confidentiality, robust access control, and long-term cryptographic durability.
