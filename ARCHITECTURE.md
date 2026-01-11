# Architecture

## Purpose of This Architecture

This document describes the technical architecture of ZeroTrust.CloudStorage.Demo for software architects and security engineers. It is focused on key hierarchy, threat assumptions, and the storage security model rather than product features or UI concerns.

## Why This Project Exists

The project exists to demonstrate a practical, end-to-end, zero-trust storage model where the server, metadata store, and object store are all assumed to be compromised. It provides a concrete implementation of key hierarchy, key wrapping, forward-secure ratcheting, and hybrid post-quantum key agreement.

## What Real-World Systems It Is Modeling

The demo models encrypted cloud storage systems that:

- Separate metadata and object storage.
- Use client-side encryption with server-side storage of encrypted blobs.
- Support multi-tenant and multi-user access control.
- Require crypto-erasure as the primary deletion mechanism.
- Anticipate post-quantum threats through hybrid key exchange.

## Trust and Threat Model

### What Is Trusted

- The local client execution environment at the moment of use.
- The cryptographic libraries used for primitives (NSec and BouncyCastle).
- The user’s local secret protection mechanism (DPAPI or passphrase-based protection).

### What Is Explicitly Not Trusted

- The server.
- The metadata store.
- The object store.
- Network links between client and stores.
- Any previously stored data once a local device has been compromised.

### What Attackers Are Assumed to Be Able to Do

- Read, copy, and delete any metadata or object blobs.
- Modify stored metadata or stored objects (tamper, reorder, delete).
- Observe traffic patterns and request timing.
- Capture encrypted payloads now and attempt decryption in the future.

## User-Centric Trust Model

### User Key Encryption Key (KEK)

Each user derives a KEK from their password (or equivalent local secret). The KEK never leaves the user environment and is only used to wrap or unwrap the User Access Key (UAK).

### User Access Key (UAK)

The UAK is a random symmetric key owned by the user and protected locally by the KEK and device-bound wrapping. The UAK is the user’s root for unwrapping tenant grants.

### TRK Grants per User

Tenant access is conveyed through per-user TRK grants. A grant wraps the TRK with the user’s UAK so that the server can distribute access without seeing or owning the TRK. The server stores grants but does not possess the TRK, the UAK, or the KEK at any time.

## High-Level System Overview

### Client

The client is responsible for key generation, encryption, decryption, ratcheting, and validation of ciphertexts. All encryption is performed before any data is written to storage.

### Metadata Store

The metadata store holds JSON-encoded records for tenants, vaults, epochs, snapshots, chunks, users, and grants. It does not contain plaintext data, only wrapped keys and references.

### Object Store

The object store holds immutable ciphertext blobs addressed by their SHA-256 hash. Objects are encrypted payloads such as chunk ciphertexts and encrypted manifests.

### Key Graph

Keys form a graph of wrapped relationships with a user-owned root:

KEK → UAK → wrapped TRK → VaultKey → EpochKey → SnapshotKey → BlockStartKey → ChunkKey

User and device access is governed by wrapped grants and local secret protection.

## Key Hierarchy and Ownership

### Tenant Root Key (TRK)

The TRK is the tenant’s top-level symmetric key and is the authority for all vault keys in the tenant. It is wrapped for users as per-user grants, and only the client can unwrap it via the user’s UAK. The server never owns or sees the TRK in plaintext.

### Vault Keys

Each vault has a unique symmetric key wrapped under the TRK. Vault keys are used to wrap epoch keys for that vault.

### Epoch Keys

Epoch keys are time-bounded keys derived for the vault and used to wrap snapshot keys. They allow rotation and scoped forward secrecy.

### Snapshot Keys

Each snapshot has a unique symmetric key used to encrypt the snapshot manifest. Snapshot keys are wrapped under the epoch key.

### Block and Chunk Keys

Block and chunk keys are derived from the epoch key using HKDF-based ratcheting. These keys encrypt individual chunks and provide forward secrecy within a snapshot.

### User Access Keys and Device Keys

User Access Keys (UAK) are random symmetric keys used to unwrap tenant grants. Device keys are local secrets used to protect UAKs or cached TRKs on a per-device basis.

## Device Model

### Device IDs

Each device has a stable device ID stored in local configuration. Device IDs are used to bind wrapped UAKs to specific devices and to register device enrollment metadata in the server-side store.

### Device-Bound Wrapped UAK

The UAK is wrapped per device using local secret protection (DPAPI or equivalent) and stored alongside a device ID. This ensures that exfiltrated wrapped UAK blobs are not portable across devices.

### Hybrid Enrollment (X25519 + ML-KEM)

New device enrollment uses a hybrid key agreement (X25519 + ML-KEM-768) to establish a secure channel between an authorized device and the new device. The authorized device rewraps the UAK (or a derived device key) for the new device and uploads only wrapped artifacts. The UAK itself is never exposed to the server or transmitted in plaintext; authorization is accomplished by wrapping keys for the new device within the hybrid session.

### Authorization Without Exposing Keys

A new device becomes authorized by receiving a device-bound wrapped UAK created by an already-authorized device. The server only relays wrapped blobs and enrollment metadata; it cannot derive UAK or TRK material because it never receives unwrapped secrets.

## Why Key Wrapping Is Used Instead of Re-Encryption

Key wrapping avoids re-encrypting large datasets when access changes or keys rotate. Only wrapped keys and grants are updated, which is faster and minimizes data movement. It also enables crypto-erasure by deleting or invalidating small key blobs instead of touching large ciphertext data.

## Performance

- Content-addressed storage avoids duplicate writes.
- Chunking and channel-based pipelines allow parallel encryption and I/O.
- Key wrapping reduces costly data re-encryption during rotations.

## Security

- All encryption uses authenticated encryption with associated data (AEAD).
- AAD binds ciphertexts to their logical context to detect substitution and replay.
- Metadata is treated as hostile and validated by AEAD on the client.

## Execution Boundaries

### UseCase Decorators

UseCase decorators wrap core use cases with cross-cutting concerns such as authorization checks, trace propagation, input validation, and failure handling. They enforce policy consistently across user-facing operations without duplicating logic in each command.

### Command Execution Boundary

Each command executes within an explicit boundary that constructs a TraceContext, validates authorization, and ensures all storage operations pass through client-side cryptographic validation. This boundary is the point where user identity, device identity, and grants are resolved into active keys.

### Authorization and Tracing Enforcement

Authorization is enforced before any key unwrapping or storage access. Tracing is enforced at the boundary and propagated through all sub-operations so that every cryptographic step and storage call is attributable to a specific command instance.

## Tracing and Replay

### TraceContext and correlationId

Each command creates a TraceContext that includes a `correlationId` used to tie together all events across client, metadata store, and object store interactions. The correlationId is preserved across nested operations and use case decorators.

### JSONL Trace Logs

Tracing emits line-delimited JSON (JSONL) events so the full execution path can be reconstructed and machine-verified. Each event includes the correlationId, operation type, inputs/outputs (as hashes or identifiers), and cryptographic derivation metadata.

### Replay Engine

Replay Mode reads JSONL traces and re-evaluates deterministic operations such as HKDF outputs, ratchet steps, nonce derivation, AAD construction, and content-addressed hashes when inputs are available. Replay is read-only by design.

### Auditability via Replay

Replay makes the cryptographic system auditable because it can deterministically validate that each derived key, nonce, and ciphertext binding matches the specified inputs and context. This provides evidence that the system followed the intended cryptographic protocol even when the server and storage are assumed hostile.

## Crypto-Erasure

Deleting wrapped keys (snapshot key, vault key, or TRK) renders stored ciphertext unrecoverable. This is stronger than deleting files because it invalidates the cryptographic root of data access. Snapshot deletion is performed as key destruction, manifest removal, and tombstone metadata so that clients can prove deletion without revealing plaintext.

## Forward Secrecy for Storage

### Epochs

Epochs allow periodic rotation of keys and limit exposure from key compromise.

### Block Ratcheting

Block ratcheting derives per-block start keys and per-chunk keys so that leakage of one key does not expose other blocks or chunks. It ensures forward secrecy at the storage level within a snapshot.

### What Is Protected and What Is Not

- Protected: plaintext contents, manifest contents, and cryptographic keys.
- Not protected: traffic patterns, timing, and total data volume.

## Hybrid Post-Quantum Design

### X25519 + ML-KEM-768

Hybrid envelopes combine a classical ECDH secret (X25519) with a post-quantum KEM secret (ML-KEM-768). Both are required to derive the session key.

### HKDF Mixing

The two shared secrets are concatenated and mixed with HKDF to derive a single session key for AES-GCM.

### Harvest-Now-Decrypt-Later Resistance

Hybrid design ensures that captured ciphertexts remain protected even if classical cryptography is weakened by future quantum capabilities.

## Multi-User and Tenant Security

### TRK Grants

The TRK is wrapped per user and stored as a grant, enabling tenant access control independent of storage.

### Vault Grants

Vault access is granted by associating users with specific vaults; vault keys can be rewrapped per user if required.

### Offboarding via TRK Rotation

When a user is removed, the TRK is rotated and all vault keys are rewrapped. The removed user’s grants are deleted, eliminating future access.

## Crypto-Erasure Model

### Snapshot Deletion

Deleting a snapshot removes the wrapped snapshot key and the encrypted manifest reference, making the snapshot unrecoverable. It also writes tombstone metadata to prevent replay of stale manifests and to provide evidence of deletion to other clients.

### Vault Deletion

Deleting or invalidating a vault key erases access to all epochs and snapshots in that vault.

### Tenant Deletion

Deleting or invalidating the TRK removes access to all vaults and all data for the tenant.

## What This Architecture Deliberately Does Not Do

- Traffic analysis resistance or padding at the transport layer.
- Perfect metadata hiding; some structural metadata remains visible.
- Malware defense on compromised endpoints.
