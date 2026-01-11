# Security Philosophy
This demo prioritizes clear key separation, explicit trust boundaries, and cryptographic erasure over server-side trust. It demonstrates how end-to-end encryption can remain effective even when storage infrastructure is compromised.

# Trust Boundaries
Trusted:
- User-controlled devices while unlocked and actively in use.
- Local secret protection mechanisms used to unwrap keys.

Not trusted:
- Servers, object stores, and metadata stores.
- Network paths and transport intermediaries.

# Root of Trust
Users own the keys; servers never do. The TRK (Tenant Root Key) is the true authority for a tenant and is only ever unwrapped on user devices. The server stores wrapped grants and ciphertext but does not possess plaintext keys or the ability to unwrap them.

# Key Hierarchy and Authority
- TRK (Tenant Root Key) is the root of authority for a tenant.
- VaultKey is wrapped under TRK and governs a vault.
- EpochKey is wrapped under VaultKey and scopes daily key rotation.
- SnapshotKey is wrapped under EpochKey and encrypts the manifest.
- BlockStartKey and ChunkKey are derived from EpochKey via HKDF ratcheting.

# Forward Secrecy for Storage
Block-based ratcheting ensures that compromise of a block key does not reveal other blocks. Chunk keys are derived in-order within a block to prevent reuse and to provide deterministic restore without storing per-chunk keys.

# Post-Quantum Strategy
Device enrollment uses a hybrid of X25519 (classical) and ML-KEM-768 (post-quantum). Both shared secrets are combined via HKDF so that security holds if either scheme remains secure.

# User vs Server Compromise
Server compromise exposes only ciphertext, wrapped keys, and metadata. Attackers can delete or tamper with stored objects, but cannot decrypt user data or unwrap TRK grants without user-held secrets.
Device compromise exposes whatever keys are present in memory or protected locally on that device. An attacker with device access can decrypt data available to that device, and can exfiltrate wrapped keys for offline abuse.
Password theft allows an attacker to derive the user KEK and attempt to unwrap the UAK on that device, but still does not give the server any additional power. If a password is stolen alongside device artifacts, the attacker can recover the UAK and thus unwrap TRK grants for that user.

# Offboarding
User removal is enforced by TRK rotation and VaultKey re-wrapping. After rotation, old grants become invalid and removed users cannot unwrap the new TRK. Because snapshots are encrypted under keys derived from the current TRK/VaultKey lineage, removed users cannot decrypt new snapshots. Old snapshots are re-keyed or become inaccessible once their wrapping keys are rotated and grants are removed.

# Device Security
Hybrid enrollment uses X25519 + ML-KEM-768 to protect against harvest-now-decrypt-later attacks; both shared secrets are required to derive the session key for device authorization. Device-local secret protection (e.g., DPAPI or passphrase-based wrapping) binds the UAK to a specific device so that exfiltrated wrapped blobs are not portable across devices.

# Crypto-Erasure Guarantees
Deleting wrapped keys or key references makes ciphertext unrecoverable, even if encrypted objects remain. This is stronger than file deletion in untrusted storage because the server never holds keys.
Snapshot deletion is implemented as tombstoned crypto-erasure: the snapshot record persists with a Deleted status while key and manifest references are removed. Listing snapshots hides deleted records by default; use the `--all` flag to include them.

# Debug and Demo Mode
Tracing with secrets completely breaks security. It exposes keys, nonces, and derived material that must never leave a secure boundary in a real system.
This mode exists only to make the cryptography observable and reproducible for learning and debugging.
Production systems must never emit key material, ratchet states, or raw secrets to logs, traces, or telemetry.

# Tracing & Replay Security
Trace logs contain structured execution events such as operation names, correlation identifiers, hashes, and derivation metadata. They may include secrets only when explicitly enabled with `--trace-secrets`, which is dangerous because it can leak keys, nonces, and intermediate material.
Replay is an audit tool for deterministic validation of cryptographic steps, not a runtime security feature. It re-evaluates trace data after the fact to confirm protocol correctness; it does not prevent compromise or enforce access control at runtime.
Production systems must never capture, store, or replay secrets in traces; audits must be performed with redacted data or in isolated test environments only.

# Threats Out of Scope
- Malware on unlocked devices or compromised endpoints.
- Keylogging and local credential theft.
- Side-channel attacks against local cryptographic libraries.
- Traffic analysis and timing correlation.
- User behavior, social engineering, and operational mistakes.
- Physical compromise of devices without secure enclaves.

# Responsible Disclosure
This demo is not production software. If you discover a security issue that could affect downstream usage or educational material, please open a private issue or contact the maintainer directly before public disclosure.

# AI Assistance Notice
Parts of this demo and its documentation were produced with AI assistance. All output should be reviewed for correctness and security before any real-world use.
