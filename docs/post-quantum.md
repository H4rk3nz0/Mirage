# Post-quantum support in Mirage

The **default build** includes ML-KEM-768 in session establishment. The
**experimental build** adds offline signatures for configuration files and
release manifests. Existing v1 peers can communicate without a signing key.

| Scope | Mechanism | What changes for operators |
| --- | --- | --- |
| Session v1 | Noise XX with X25519 and ML-KEM-768 | No configuration, identity or invite changes |
| Announcements, bootstrap and refresh tokens | Ed25519 | Existing verification rules still apply |
| Signed JSON files | Ed25519 **and** ML-DSA-65 | Supply the trusted public key and signature on each launch |
| Release manifest | Both signatures over the checksum file, then SHA-256 over the chosen archive | Verify locally with a previously trusted key |

The optional signing provider is a preview. Its upstream implementation has
not received an independent audit. Keep the established release attestation
and distribution controls. The checks below establish interoperability and
file integrity under the configured key. They do not certify the software or
make the entire system post-quantum secure.

## Build and inspect

From the project root, use the workspace toolchain and the checked-in lockfile.

```sh
cargo build --locked --release -p mirage-client -p mirage-bridge --features experimental-pq --bins
target/release/mirage-client --protocol-map --json
```

Use the binaries from that build for the commands below. On Windows the
executables have an `.exe` suffix. Look for `cryptography.hybrid_file_signatures`
in the output. A standard build reports `false`, omits `mirage-sign` and rejects
requests for signed configuration. Do not use `--all-features` for shipping
builds because the workspace also contains test-only features.

## Sign a deployment

Run the signing commands on a trusted machine in a private directory.
Secret keys are unencrypted files. On Unix the signer uses mode `0600`.
On Windows restrict the directory's access permissions before generating
keys. Do not put signing keys in source control, the release directory or CI.
All output paths must be new.

```sh
mirage-sign keygen deployment.key
mirage-sign public deployment.key deployment.pub
mirage-sign sign client-config deployment.key client.json client.sig
mirage-sign sign bridge-config deployment.key bridge.json bridge.sig
```

Distribute the **public key independently** of the files it authenticates.
Install it and the service launch arguments where a config writer cannot
change them. Give the client only its own file and signature. Bridge JSON
contains private keys and stays on the bridge. A signature does not encrypt
either file. Keep the signing key off both machines.

```sh
mirage-client client.json --signed-config deployment.pub client.sig --check-config
mirage-bridge bridge.json --signed-config deployment.pub bridge.sig --check-config
```

For normal startup remove only `--check-config`. Keep `--signed-config`
in the service definition. Omitting it selects the existing unsigned mode.
With the flag present the daemon reads the file once, requires both signatures
and parses those same bytes. A changed newline requires a new signature.
Unknown formats, the wrong purpose and missing signatures stop startup.

Signed mode excludes mutable bridge administration and command-line
configuration overrides. Omit `admin_bind`, `--admin-ui`, `--paranoid` and
`--management-bind`. Set required options in the signed JSON. This applies
to file-based daemon invocation. A pasted invite, the GUI and mobile
library entry points do not inherit this policy. Files referenced by path
inside the JSON need separate protection.

## Verify a download

Use a separate signing key for releases. On a trusted release machine,
verify the build provenance and the manifest contents before signing.

```sh
mirage-sign keygen release.key
mirage-sign public release.key release.pub
mirage-sign sign release-manifest release.key SHA256SUMS.txt SHA256SUMS.sig
```

Use a previously installed verifier and trusted public key on the receiving
machine. Replace the sample archive name with the actual filename.

```sh
mirage-sign verify-artifact release.pub SHA256SUMS.txt SHA256SUMS.sig mirage-example.zip
```

The verifier accepts GNU SHA-256 records with a plain ASCII basename and
requires an exact filename match. It rejects duplicate names, including
case-only differences. The selected file is streamed with a 16 GiB limit.
The manifest and JSON files each have a 16 MiB limit. The verifier never
installs or executes the archive. The normal GitHub release job does not hold
the private key or automatically produce a detached signature.

## Rotate and recover

1. Generate a fresh pair under new filenames. Preserve the current key until rollout finishes, unless it is compromised.
2. Sign the intended document again and verify it offline with the new public key.
3. Distribute the new trusted key independently, switch the pinned paths and run the offline checks before restarting.
4. Remove trust in the old public key. If replacing a compromised key, also review and rotate any exposed credentials.

These signatures do not enforce a monotonic version or expiration. Pin the
intended release or configuration revision through the deployment system.
An older file with a valid signature remains valid for the same key and purpose.

## Compatibility contract

The session continues to use wire version 1. The Rust ML-KEM API now returns
an owning `MlKemSharedSecret` that clears its allocation on drop. Use
`secret.as_bytes()` to borrow it for derivation. Hop material borrows the
handshake's secret, so derive hop keys before consuming the handshake.
Automatic cleanup covers the owned buffers. It cannot guarantee removal of
all compiler, provider, allocator, OS or caller copies.

The preview uses a separate binary format with exact sizes. Every record
starts with the eight ASCII bytes shown below. Fields follow in table order.

| Record | Header | Contents | Total bytes |
| --- | --- | --- | ---: |
| Private | `MRSK0001` | 32-byte Ed25519 seed and 32-byte ML-DSA-65 seed | 72 |
| Public | `MRPK0001` | 32-byte Ed25519 key and 1,952-byte ML-DSA-65 key | 1,992 |
| Signature | `MRSG0001` | 64-byte Ed25519 signature and 3,309-byte ML-DSA-65 signature | 3,381 |

Each provider signs the same bytes in order. Start with ASCII
`mirage-file-ed25519-ml-dsa-65-v1` followed by one zero byte. Append a
one-byte purpose (1 for client, 2 for bridge, 3 for release manifest),
the complete public record including its header, and the exact document.
The caller chooses the expected purpose. There is no algorithm fallback.

The [session compatibility harness](../.github/scripts/check_session_interop.mjs)
accepts one or two separately compiled `wire_compat` examples. The
[ML-KEM](../.github/scripts/check_mlkem.mjs) and
[signature](../.github/scripts/check_pq_signing.mjs) checks use an independent
OpenSSL implementation via Node 24. All fixtures are local and ephemeral.

Provider references include [RustCrypto ML-KEM](https://docs.rs/ml-kem/0.3.7/ml_kem/),
[RustCrypto ML-DSA](https://docs.rs/ml-dsa/0.1.3/ml_dsa/) and the
[zeroize memory handling notes](https://docs.rs/zeroize/1.8.2/zeroize/#stackheap-zeroing-notes).
