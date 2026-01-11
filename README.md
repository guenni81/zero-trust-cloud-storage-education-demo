## 🔐 ZeroTrust.CloudStorage.Demo — A Zero-Trust Storage System Built on Modern Cryptography

What if cloud storage did not require trust in servers, administrators, or backup systems?

Most “encrypted” cloud services still rely on the provider to:
- hold or manage keys,
- enforce access control,
- and decide who can read which data.

The files may be encrypted —  
but **the power remains with the infrastructure**.

**ZeroTrust.CloudStorage.Demo** is a different model.

It is a fully working, end-to-end encrypted, **multi-user, multi-device, multi-vault storage system** built around one simple rule:

> **Not servers, but cryptographic keys decide who can read data.**

---

### What this project actually demonstrates

This is not “AES over S3”.  
It is a **complete cryptographic control plane for cloud data**.

The system models:

- **Tenant Root Keys (TRK)** as the true cryptographic owners of all data
- **User keys (KEK, UAK)** instead of server-side accounts
- **Vaults, epochs, snapshots, blocks, and chunks** as a structured key graph
- **Forward-secure block ratcheting**, so key leaks do not expose the past
- **Crypto-erasure**, where deleting data means deleting keys, not trusting storage
- **Post-quantum hybrid security** using  
  **X25519 (NSec)** and **ML-KEM (BouncyCastle 2.6.2)**
- **Zero-knowledge servers** that store ciphertext and metadata they cannot interpret

It also supports **real cryptographic offboarding**:  
removing a user rotates the root of trust and instantly revokes access without re-encrypting stored data.

---

### 🔍 You can see the cryptography happen

The system includes a built-in **Tracing and Replay Engine**.

Every cryptographic operation is recorded:
- which keys are derived
- how ratchets advance
- how nonces and AAD are constructed
- which chunks belong to which snapshot

With:

```text
replay --trace-file run.jsonl --format explain --show-secrets
```

you get a **cryptographic execution plan**:

```text
UAK → TRK → VaultKey → SnapshotKey → BlockStartKey → ChunkKey → AES-GCM → Object Store
```
with inputs, outputs, and explanations for why each step exists.

---

No black boxes.
No “just trust us”.

This is not a product.  
It is a **reference architecture**.

It answers real questions that most cloud systems avoid:

- How do you revoke access without re-encrypting terabytes?
- How do you get forward secrecy for stored data?
- What does Zero-Trust look like when it is enforced by cryptography?
- How can post-quantum cryptography be integrated today?

And most importantly:

> **How do you make cryptographic systems inspectable and verifiable for engineers?**


### TL;DR

- A working zero-trust cloud storage system built around cryptographic keys, not server trust  
- Multi-user, multi-device, multi-vault with real cryptographic access control  
- Data is encrypted in chunks with forward-secure block ratcheting  
- Deleting data means deleting keys (crypto-erasure), not trusting storage  
- Post-quantum hybrid security using X25519 + ML-KEM  
- Built-in tracing and replay let you inspect every cryptographic step  

## Project Goals
- Demonstrate a zero-trust client workflow for cloud object storage.
- Keep cryptographic control on the client side and minimize metadata leakage.
- Provide a clean, SOLID-aligned structure for experimentation and extension.
- Show hybrid classical + post-quantum key agreement for device enrollment.

## What this demo proves about Zero-Trust, E2EE storage and cryptographic key architecture
- End-to-end encryption (E2EE) is feasible even when the server and storage are untrusted.
- Key hierarchy enables compartmentalization (tenant, vault, epoch, snapshot, block, chunk) without re-encrypting all data.
- Forward-secure ratcheting limits blast radius if a block key is exposed.
- Crypto-erasure is achieved by deleting keys and key references rather than bulk deleting data.

## Threat Model
- The storage server is untrusted.
- The object store is untrusted and may read, modify, drop, or reorder data.
- The metadata store is untrusted and may read, modify, drop, or reorder metadata.
- The client must detect tampering and protect confidentiality.

Trusted:
- Local device while locked and the user-provided secrets used to unlock it.
- User password-derived KEK wraps the UAK; TRK grants are wrapped under the UAK.

Not trusted:
- Server, object store, metadata store.
- Any network path between client and server.

## High-Level Architecture
Hierarchy:
- Tenant → Vault → Epoch → Snapshot → File → Block → Chunk

Key hierarchy:
- TRK (Tenant Root Key): wraps vault keys.
- VaultKey: wraps epoch keys for a vault.
- EpochKey: wraps snapshot keys for a date-based epoch.
- SnapshotKey: encrypts snapshot manifest.
- BlockStartKey: derived per block from epoch key.
- ChunkKey: ratcheted per chunk within a block.

## Cryptographic Design
AES-GCM:
- Nonce length 12 bytes, tag length 16 bytes.
- AAD binds tenant/vault/snapshot/file/block/chunk identifiers to ciphertext.
- Nonce uniqueness is enforced by per-block base nonces plus chunk index.

HKDF-based ratcheting:
- BlockStartKey derived from epoch key and block identity using HKDF-SHA256.
- ChunkKey derived by ratcheting within the block using HKDF-SHA256.
- Forward secrecy across blocks: exposure of one block does not reveal others.

Key wrapping:
- Keys are wrapped under parent keys (TRK, VaultKey, EpochKey) instead of re-encrypting data.
- This enables fast key rotation and crypto-erasure.

## Hybrid Post-Quantum Security
- Device enrollment uses X25519 (NSec) and ML-KEM-768 (BouncyCastle 2.6.2).
- Hybrid is used because it provides classical security (X25519) and post-quantum security (ML-KEM) simultaneously.
- This reduces risk from future quantum attacks while retaining widely vetted classical primitives.

## Crypto-Erasure
- Deleting a Snapshot removes the wrapped SnapshotKey and manifest reference.
- Deleting a Vault or Tenant means deleting the relevant keys (VaultKey/TRK) and grants.
- Deleting keys is stronger than deleting files because encrypted data is unrecoverable without keys.

## Implemented Features (Baseline)
- Console entry point with simple command dispatch.
- File-based object store and metadata store (local filesystem).
- Domain, application, infrastructure, crypto, and CLI layers scaffolded.
- NuGet integration for NSec (Ed25519, X25519) and BouncyCastle (ML-KEM).

## Build
```bash
dotnet build ZeroTrust.CloudStorage.Demo.slnx
```

## Testing
```bash
dotnet test
```

Test coverage includes:
- Unit tests focused on crypto primitives and deterministic invariants.
- Integration tests that run the full backup/restore flow against file-based stores in per-test temporary directories.

## CLI Usage
```bash
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- create-user --user u1 --name "Demo User" --password <pwd>
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- init-tenant --tenant t1 --user u1 --password <pwd> --chunk-size 65536 --block-chunks 8
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- create-vault --tenant t1 --vault v1 --user u1 --password <pwd>
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- backup-file --tenant t1 --vault v1 --user u1 --password <pwd> --path ./demo.txt --privacy standard --dop 4 --queue 64
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- list-snapshots --tenant t1 --vault v1 --user u1 --password <pwd> [--all]
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- restore --tenant t1 --vault v1 --snapshot <id> --user u1 --password <pwd> --out ./restored.txt --dop 4 --queue 64
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- delete-snapshot --tenant t1 --vault v1 --snapshot <id> --user u1 --password <pwd>
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- gc
```

## Demo Flow (expanded)
1. User creation
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- create-user --user u1 --name "Demo User" --password <pwd>
   ```
   - Derives a KEK from the password and wraps the UAK.

2. Tenant creation
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- init-tenant --tenant t1 --user u1 --password <pwd> --chunk-size 65536 --block-chunks 8
   ```
   - Creates a TenantRecord and a Tenant Root Key (TRK).
   - TRK is wrapped under the creator's UAK and stored as a tenant grant.

3. Vault creation
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- create-vault --tenant t1 --vault v1 --user u1 --password <pwd>
   ```
   - Generates a VaultKey and wraps it under the TRK.
   - Stores a VaultRecord with the wrapped VaultKey.

4. File backup
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- backup-file --tenant t1 --vault v1 --user u1 --password <pwd> --path ./demo.txt --privacy standard --dop 4 --queue 64
   ```
   - Uses a date-based EpochId and creates an EpochKey if needed.
   - Creates a SnapshotKey wrapped under the EpochKey.
   - Splits the file into chunks, derives BlockStartKey and ChunkKey, and encrypts each chunk.
   - Writes ciphertext||tag to the object store and persists ChunkRecords.
   - Encrypts a manifest under the SnapshotKey and stores it as an object.

5. Snapshot listing
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- list-snapshots --tenant t1 --vault v1 --user u1 --password <pwd>
   ```
   - Lists active snapshots by default in a table (status + cryptoErased).
   - Use `--all` to include deleted tombstones.

6. Restore
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- restore --tenant t1 --vault v1 --snapshot <id> --user u1 --password <pwd> --out ./restored.txt --dop 4 --queue 64
   ```
   - Resolves the EpochKey that unwraps the SnapshotKey.
   - Decrypts the manifest and chunk objects.
   - Re-derives block and chunk keys deterministically to restore plaintext.

7. Snapshot deletion (crypto-erasure)
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- delete-snapshot --tenant t1 --vault v1 --snapshot <id> --user u1 --password <pwd>
   ```
   - Tombstones the snapshot, removing wrapped SnapshotKey and manifest reference.
   - Encrypted objects remain but are unrecoverable without keys.

8. Offboarding a user
   - Removes tenant membership and grants.
   - Rotates the TRK (TRK2) and rewraps all VaultKeys.
   - Reissues tenant grants for remaining users under TRK2.
   - Removed user no longer has access to new keys.

9. Trace-enabled backup (debug only)
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- backup-file --tenant t1 --vault v1 --user u1 --password <pwd> --path ./demo.txt --privacy standard --dop 4 --queue 64 --trace --trace-secrets --trace-categories Crypto,Ratchet,Keys,Manifest,Storage
   ```
   - Emits a warning about secret tracing and prints detailed cryptographic traces.
   - Observe TRK, VaultKey, EpochKey, and SnapshotKey in `Keys` traces (only when `--trace-secrets` is set).
   - Observe BlockStartKey and ChunkKeys in `Ratchet` traces for each block/chunk.
   - Observe AES-GCM nonces, AAD, and ciphertext lengths in `Crypto` traces.
   - Inspect manifest hashes and snapshot creation records in `Manifest` traces.

## Tracing Output
To persist trace output as JSONL:
```bash
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- --trace --trace-file ./trace/run.jsonl --trace-categories Cli,Crypto,Keys,Storage backup-file --tenant t1 --vault v1 --user u1 --password <pwd> --path ./demo.txt
```
- Each line in `./trace/run.jsonl` is a single JSON event with a correlation id.
- Command-level tracing emits a `CommandCompleted` event when each command finishes (success or failure).

## Demo Flow (multi-user)
1. Create Alice (Owner) and a tenant
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- create-user --user alice --name "Alice" --password <alicePwd>
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- init-tenant --tenant t1 --user alice --password <alicePwd> --chunk-size 65536 --block-chunks 8
   ```

2. Create Bob (Member) and add him to the tenant
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- create-user --user bob --name "Bob" --password <bobPwd>
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- tenant add-user --tenant t1 --actor alice --password <alicePwd> --user bob --user-password <bobPwd> --role Member
   ```

3. List tenant users (admin-only)
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- tenant list-users --tenant t1 --user alice --password <alicePwd>
   ```

4. Create a vault and grant Bob access
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- create-vault --tenant t1 --vault v1 --user alice --password <alicePwd>
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- vault grant-access --tenant t1 --vault v1 --actor alice --password <alicePwd> --user bob
   ```

5. List Bob's vaults
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- user list-vaults --tenant t1 --user bob --password <bobPwd>
   ```

6. Backup and restore as Bob (while granted)
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- backup-file --tenant t1 --vault v1 --user alice --password <alicePwd> --path ./demo.txt --privacy standard --dop 4 --queue 64
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- list-snapshots --tenant t1 --vault v1 --user bob --password <bobPwd>
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- restore --tenant t1 --vault v1 --snapshot <id> --user bob --password <bobPwd> --out ./restored.txt --dop 4 --queue 64
   ```

7. Revoke Bob's vault access (admin-only) and verify denial
   ```bash
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- vault revoke-access --tenant t1 --vault v1 --user bob --actor alice --password <alicePwd>
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- list-snapshots --tenant t1 --vault v1 --user bob --password <bobPwd>
   dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- restore --tenant t1 --vault v1 --snapshot <id> --user bob --password <bobPwd> --out ./restored.txt
   ```
   - The last two commands should fail because Bob no longer has vault access.

## Privacy Modes
- off: store plaintext paths in the manifest (debug only).
- standard: store HMAC-SHA256(snapshotKey, normalizedPath).
- strict: standard plus last-chunk padding and manifest padding to reduce size leakage.

## Tracing and Debugging
Tracing is disabled by default. Use it only on non-sensitive demo data.

Enable tracing:
- CLI flags: `--trace`, `--trace-categories`, `--trace-file`.
- Environment variables: `ZT_TRACE=1`, `ZT_TRACE_CATEGORIES`, `ZT_TRACE_SINK`, `ZT_TRACE_SECRETS=1`.

Categories:
- `Crypto`, `Ratchet`, `Keys`, `Storage`, `Manifest`, `Offboarding`, `Envelope`.

Viewing key material and ratchet steps:
- Use `--trace-secrets` (or `ZT_TRACE_SECRETS=1`) to emit key material in Base64.
- Use `--trace-categories Crypto,Ratchet,Keys` to follow HKDF outputs, AES-GCM nonces/AAD, and ratchet steps.
- Use `--trace-file ./trace/run1.jsonl` to capture JSONL logs for replay analysis.

Trace schema (JSONL):
- `traceVersion`: integer, currently `1`.
- `timestampUtc`: ISO-8601 UTC timestamp string.
- `category`: trace category string.
- `eventType`: event name such as `KeyGen`, `Hkdf`, `AeadEncrypt`, `AeadDecrypt`, `ObjectPut`, `ObjectGet`, `SnapshotCreate`, `SnapshotDelete`, `TrkRotate`.
- `correlationId`: groups events for a single command execution.
- `data`: event-specific object. Secret material appears under `data.secrets` only when secrets are enabled.

Replay notes:
- Deterministic replay requires secrets (e.g., HKDF inputs and derived keys).
- Without secrets, the replay engine can only validate structural fields like AAD encoding and nonce derivation.

Example event:
```json
{"traceVersion":1,"timestampUtc":"2025-01-01T12:00:00.0000000Z","category":"Crypto","eventType":"AeadEncrypt","correlationId":"2d9f0f2b7a5a4e5c9af7a6c45a8a2a33","data":{"alg":"AES-256-GCM","nonceB64":"...","aadB64":"...","ctLen":1024,"tagB64":"..."}} 
```

## Replay Mode
Replay validates deterministic operations from a trace file and reports pass/fail/warn results. It never writes to storage.

Example:
```bash
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- replay --trace-file ./trace/run1.jsonl --strict --show-secrets
```

Explain format example:
```bash
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- replay --trace-file ./trace/run.jsonl --correlation <id> --format explain --show-secrets
```

## Diagnostics and Tracing (Environment Variables)
Tracing is disabled by default. Enable it explicitly when debugging and avoid enabling secrets in shared environments.

- `ZT_TRACE=1` enables tracing.
- `ZT_TRACE_SINK=console|file` selects the sink (default: console). `file` writes JSONL to `./trace/log.jsonl`.
- `ZT_TRACE_SECRETS=1` allows secret material to be emitted in traces (Base64).
- `ZT_TRACE_CATEGORIES=Crypto,Keys,Manifest` filters to a comma-separated list of categories. Empty means all categories.

## Device Enrollment (Hybrid Envelope)
Device enrollment uses a hybrid X25519 + ML-KEM-768 envelope to deliver a wrapped User Access Key (UAK) to a new device.
The payload is encrypted with AAD that binds tenant, user, device, and an enrollment nonce/timestamp.

Commands:
```bash
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- device enroll-create --tenant t1 --user u1 --device d2
dotnet run --project src/ZeroTrust.CloudStorage.Demo/ZeroTrust.CloudStorage.Demo.csproj -- device enroll-accept --package ./store/keys/enroll/enroll_d2.json
```

Security properties (demo-level):
- Hybrid envelope provides classical and post-quantum confidentiality for enrollment payloads.
- AAD binds tenant/user/device and includes a nonce and timestamp to reduce replay risk.
- Enrollment identifiers are cached locally to prevent re-accepting the same package.

Limitations:
- Enrollment packages are stored locally and are not authenticated beyond AAD checks.
- Passphrase-based protection is for demo use and does not replace real device management.

## What This Demo Does NOT Protect Against
- Malware on unlocked devices.
- Compromised endpoints.
- Traffic analysis or metadata timing correlation.
