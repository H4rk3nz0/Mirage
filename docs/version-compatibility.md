# Compatibility between two alpha versions

On 27 December 2026, a Windows x64 host ran the session example and a
limited set of offline CLI commands from two independent source snapshots.
The [machine-readable record](measurements/compatibility-018-020.json)
identifies the archives, lockfiles, shared example and tested executables.
The earlier snapshot is a historical reference. This test does not declare
it supported for deployment.

| Input | First build | Second build |
|---|---|---|
| Package version | 0.1.8-alpha.1 | 0.2.0-alpha.3 |
| Source base | Original Mirage-main.zip | Mirage-milestone-6-source.zip |
| Rust compiler | 1.86.0 | 1.87.0 |
| Session program | Debug with the shared example added | Debug with the shared example updated |
| CLI programs | Debug client, bridge and key generator | Preview 5 default-feature release client and bridge |
| Session wire version | 1 | 1 |

Both workspaces used their own unchanged Cargo.lock. The check used the
same [test example](../crates/session/examples/wire_compat.rs) in each
workspace. No library implementation from one version was copied into
the other. Every original historical source file was compared byte for
byte with the ZIP after the run. The two current CLI executables were
also matched against the portable ZIP.

## Results

| Initiator | Responder | Legacy token | FS token | Final record and EOF |
|---|---|---|---|---|
| Historical | Current | Passed | Passed | Passed in both cases |
| Current | Historical | Passed | Passed | Passed in both cases |

Both peers exchanged data in both directions and agreed across the epoch
change. The initiator then wrote a final application message and shut down.
The receiver checked the whole message followed by a clean EOF. The parent
process connected only the two local pipes, with a 15-second deadline per
case. Both roles exited with code zero in each case. Five further runs
reproduced the session and CLI reports exactly.

The 16 [CLI checks](../tools/check_legacy_cli.py) cover version identification,
temporary file generation, bad JSON, unknown arguments and historical
positional forms. Both current roles accepted files produced by the old
key generator. The current client accepted the management override. The
current bridge accepted the admin option with and without an explicit
local address. All fixture bytes were preserved.

An unknown trailing option previously went unrecognised, so the historical
bridge reached JSON decoding and rejected the incomplete file. The current
bridge rejects the option during argument parsing even when the file is
valid. Both errors return 2. Check the argument list first and remove the
unsupported option before retrying. Do not assume an older program emits
a JSON validation report.

Only the current programs received a valid file for validation. The
historical client may examine a route and the historical bridge may open
a listener after successful parsing. Historical daemon checks therefore
used deliberately incomplete JSON. This test leaves reverse configuration
acceptance, real daemon connections and native upgrade behavior unverified.

## Preview 13

On 27 December 2026 the Windows x64 test used the rebuilt preview 13
client and bridge with the same historical tools. Both runs returned
the expected exit codes for [all 16 commands](measurements/legacy-cli-13-windows.json).
Each input file retained its original bytes.

A [separate session test](measurements/sessions-13-windows.json) paired the
historical debug example with a fresh release example from checkpoint 13.
Both runs passed in both directions with each token format. The reports
include the two example digests and every exit code. The examples exchanged
data over local pipes. No daemon or external service was involved.

## Reproduce from trusted local inputs

Use separate working copies and the matching Rust toolchain in each. Verify
the historical archive digest against the record before extracting it. A
digest identifies the tested bytes and provides no publisher assurance.
Start with both dependency sets available locally. Copy only the current
`crates/session/examples/wire_compat.rs` into the corresponding path in
the disposable historical checkout, creating its examples directory
if needed. Keep each build in its own target directory. Do not change
either lockfile.

In each source root, build the same fixture with default features.

```sh
cargo build --offline --locked -p mirage-session --example wire_compat
```

Build the historical CLI programs in the historical root.

```sh
cargo build --offline --locked -p mirage-client -p mirage-bridge --bin mirage-client --bin mirage-bridge --bin mirage-keygen
```

For the Windows example below, set `$previous` to the historical debug
directory and `$current` to the current debug directory. Set `$portable`
to the extracted preview 5 directory containing the two current executables.
This reproduces the first comparison.

For preview 13, set `$portable` to its extracted directory. Leave the
historical build unchanged. In the checkpoint 13 checkout, apply the
[preview build settings](build-provenance.md#portable-preview-13), then run

```powershell
cargo build -j 1 --offline --locked --release --target x86_64-pc-windows-msvc -p mirage-session --example wire_compat
$current = Join-Path $out 'x86_64-pc-windows-msvc\release'
```

Run both checks with Node 24 and Python 3.11 or later.

```powershell
node .github/scripts/check_session_interop.mjs --json "$previous/examples/wire_compat.exe" "$current/examples/wire_compat.exe"
python tools/check_legacy_cli.py $previous $portable
node --test .github/scripts/test_session_interop.mjs
cargo test --locked -p mirage-session --lib both_peers_require_the_exact_session_wire_version
```

A single executable runs a self-test. Two executables run both version
orders. JSON mode requires the updated example and records both exit
codes. Different advertised wire versions stop before exchange with
`incompatible_wire_versions`. Use two builds with a common supported
session version. The plain checker still accepts historical two-argument
examples without the extra EOF assertion.

An exit of 0 indicates all checks passed. The session checker returns 1
for an incompatible pair or failed exchange, and 2 for missing or
unrecognised fixtures. CLI failures return 1 with failed or blocked rows.
Argument errors return 2. Never publish keys or raw generated configuration.
