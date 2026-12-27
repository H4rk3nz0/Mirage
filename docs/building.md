# Building Mirage & supported platforms

Use the **source ZIP** for all platforms. Extract it and run Cargo in
the directory that contains `Cargo.toml` and `Cargo.lock`. Windows,
Linux and macOS use the same Rust sources. The mobile bindings live under
`bindings/android` and `bindings/ios` and require their platform SDKs.

Keep the hidden `.github` and `.cargo` directories when copying source.
The Rust tests include a JSON fixture from `.github/fixtures` at compile time.
Change the version in the workspace manifest and add its changelog entry.
CI, mobile builds and releases refresh `Cargo.lock` once and share it with
the platform jobs. The local release script also refreshes it before building.
For a direct local build after editing the manifest, use `cargo build`.
Cargo updates the lockfile automatically. The release jobs use `--locked`
after the shared file is ready. If the lockfile is missing, Cargo prefers
dependencies compatible with the workspace Rust version. Download the
release's `Cargo.lock` alongside the source to reuse its exact versions.

The optional `-windows-x64.zip` contains prebuilt Windows programs.
The [Linux x86-64 preview](linux-cli-checks.md) contains five command-line
programs cross-compiled on Windows and tested under Alpine Linux in QEMU.
The Linux desktop and native installation still need separate checks.
To build the client, bridge and setup wizard on the host, run

```sh
cargo build --locked --release -p mirage-client -p mirage-bridge --bin mirage-client --bin mirage-bridge --bin mirage-setup
```

The programs appear under `target/release` unless you chose a different
target directory. Windows adds `.exe` to each name.

The standard workspace build includes ML-KEM-768 without additional flags.
The [offline signing preview](post-quantum.md) requires `experimental-pq`.
This guide lists supported platforms, explains the release builds and covers
cross-compilation for older routers, MIPS and mobile devices.

Unless noted otherwise, the builds use **Rust 1.87 (stable)** as pinned in
`rust-toolchain.toml`.

```sh
cargo build --locked --release --workspace     # standard build, host target
```

## Build and release checks

The [CI workflow](../.github/workflows/ci.yml) builds all workspace targets on Linux,
links the Windows client, GUI and bridge, and runs the transport and TUN tests on
Windows. Both platforms exercise the setup wizard and key generator. A failing
test binary leaves the remaining binaries and doctests eligible
to run. The failure summary lists affected jobs and local commands. For the optional
offline measurements, see [Proteus throughput](proteus-throughput.md).
CI also exercises authenticated sessions across a key rotation and checks
ML-KEM-768 and both file signatures against OpenSSL using Node 24.

Run these checks from the repository root before tagging a release. The shell
commands below assume Bash, Python 3.11 or newer, Node 24, ShellCheck and
actionlint. Use the Rust toolchain pinned in the checkout.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-features --all-targets -- -D warnings
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --no-deps --all-features --keep-going
cargo build --locked --workspace --all-targets
cargo test --locked --workspace --all-targets --no-fail-fast
cargo test --locked --workspace --doc --no-fail-fast
node .github/scripts/check_protocol_map.mjs
python3 .github/scripts/check_workspace_map.py
python3 .github/scripts/check_config_reports.py
python3 .github/scripts/check_benchmarks.py
node .github/scripts/check_session_interop.mjs "${CARGO_TARGET_DIR:-target}/debug/examples/wire_compat"
node .github/scripts/check_mlkem.mjs
python3 -m unittest discover -s .github/scripts -v
shopt -s globstar nullglob
shellcheck --severity=warning .github/scripts/*.sh scripts/**/*.sh bindings/**/*.sh
actionlint .github/workflows/*.yml
```

The Python suite checks toolchain and package metadata, the guides' local
links and JSON examples, and the release tools with temporary fixtures.
Mock builders let it exercise failed builds and missing mobile exports
without installing the mobile SDKs. See [the signing preview](post-quantum.md)
for the additional feature-specific checks.

For a local build, `bash scripts/build-release.sh` writes archives under
`dist/`. It skips unavailable builders, reports failed targets and continues
with the rest. It returns a failure status if any attempted target failed or
none succeeded. Check the published paths in the log. A previous archive
remains in place if its replacement fails. Local archives cover a subset of
the release matrix and use different names from tagged releases.

The release job runs CI against the triggering commit and checks that the tag
still identifies that commit immediately before publication. A manual release
must start on a ref at the existing tag's commit. Packaging jobs reuse dependency
downloads and rebuild their binaries. The release validator checks all 19 expected
assets, required archive members and archive integrity. The release job then
creates and verifies a [release inventory](release-inventory.md) before generating checksums.
The portable validator checks installer container formats. The platform jobs
compare desktop archive members and Linux package payloads with the original
build outputs. They check Debian and macOS version fields and verify each DMG.
The Windows job checks [the MSI database and payload](platform-evidence.md#inspect-a-windows-installer)
with Windows Installer and WiX v3. Android checks cover the ABI and JNI exports. iOS checks cover
the header and exported symbols in both slices. These checks do not install
the packages or exercise device drivers.

To check a local copy, put only the 19 assets in one directory and run
`python3 .github/scripts/validate_release.py v0.2.0-alpha.3 release-artifacts`,
substituting the actual tag and directory. Exclude the checksums file.

---

## Supported target matrix

The [release workflow](../.github/workflows/release.yml) builds and publishes these on every
`v*` tag:

| Target triple | Class | Notes |
|---|---|---|
| `x86_64-unknown-linux-musl` | Desktop / server | Statically linked CLI |
| `aarch64-unknown-linux-musl` | Server / SBC | 64-bit ARM (RPi 3+, most cloud ARM) |
| `armv7-unknown-linux-musleabihf` | Router / SBC | 32-bit ARM v7 hard-float (RPi 2+, many routers) |
| `arm-unknown-linux-musleabihf` | Router / SBC | ARM v6 hard-float (RPi 1 / Zero, ARM11 routers) |
| `arm-unknown-linux-musleabi` | Router | ARM v6 **soft-float** (low-end OpenWrt without VFP) |
| `x86_64-apple-darwin` | Desktop | Intel macOS |
| `aarch64-apple-darwin` | Desktop | Apple-silicon macOS |
| `x86_64-pc-windows-msvc` | Desktop | Windows |

The Linux CLI binaries (`mirage-client`, `mirage-bridge`, `mirage-keygen`, `mirage-publish`,
`mirage-setup`) link statically against musl. They run independently of the glibc
version on older router firmware.

The desktop GUI (`mirage-client-gui`) ships in separate `...-gui` archives with the
matching `mirage-client` daemon it supervises. Slint's software renderer lets
`cargo build` compile the GUI without GTK or system build libraries. On Linux,
the windowing backend (winit) loads X11 or Wayland libraries at runtime. A
fully static musl binary cannot load these libraries, so the Linux GUI uses
**glibc**. The macOS and Windows GUI builds are native.

### How the router/ARM cross-builds work

The musl-ARM legs do **not** use `cross`. `ring` (Mirage's only C dependency, pulled in through
QUIC and cert generation) ships C + perl-asm and needs a real musl C cross-compiler. The release
job installs one per triple with
[`taiki-e/setup-cross-toolchain-action`](https://github.com/taiki-e/setup-cross-toolchain-action),
which sets `CC_<triple>`, `AR_<triple>` and `CARGO_TARGET_<TRIPLE>_LINKER` for
`cargo build --target <triple>`. The job runs `rustup target add` only on
the pinned 1.87 toolchain to preserve the minimum supported Rust version.

To reproduce an ARM router build locally you need the matching musl cross toolchain (e.g. from
[musl.cc](https://musl.cc) or your distro), then:

```sh
export CC_arm_unknown_linux_musleabihf=arm-linux-musleabihf-gcc
export CARGO_TARGET_ARM_UNKNOWN_LINUX_MUSLEABIHF_LINKER=arm-linux-musleabihf-gcc
rustup target add arm-unknown-linux-musleabihf
cargo build --release --target arm-unknown-linux-musleabihf \
    -p mirage-client -p mirage-bridge
```

`ring` supports every ARM/musl target listed here. The only additional tool
CI needs for these targets is the cross-compiler (`gcc`).

---

## RISC-V (buildable, not yet a release leg)

Rust provides **tier 2 support with prebuilt std** for
`riscv64gc-unknown-linux-gnu`. The full transport set compiles without
changes. On this target, `ring` uses its slower portable implementation
without assembly. Demand has not yet justified adding a release build.
For RISC-V routers or single-board computers, follow the ARM build
procedure with a `riscv64-linux-gnu-gcc` cross toolchain.

---

## MIPS routers (advanced / deferred)

**MIPS is unsupported in release builds.** Two independent issues affect
classic OpenWrt MIPS devices such as ath79 and ramips.

1. **No standard library on the stable pin.** Every MIPS triple
   (`mips-unknown-linux-musl`, `mipsel-unknown-linux-musl`, `mips64...-muslabi64`) was demoted to
   Rust **tier 3**. `rustup target add mipsel-unknown-linux-musl` on the 1.87 toolchain returns
   `rust-std ... unavailable for download`. Building therefore requires **nightly `-Z build-std`**,
   which breaks the stable toolchain pin the project holds.
2. **`ring` has no MIPS backend.** `ring` reaches the client through QUIC (`quinn-proto` ->
   Hysteria2 + MASQUE), cert generation (`rcgen`), WebRTC (`webrtc` + the vendored
   `webrtc-dtls`), **and** the workspace's pinned `rustls`/`tokio-rustls` `ring` provider (used
   for ordinary HTTPS). Its build fails hunting for `mipsel-linux-musl-gcc` because there is no
   MIPS assembly to compile.

A MIPS build requires nightly Rust and a **reduced client** with fewer transports.

1. Use a **nightly** toolchain with `rust-src`, and `cargo build -Z build-std=std,panic_abort`.
2. Provide a musl-MIPS C toolchain (OpenWrt SDK, or musl.cc) and export the usual
   `CC_/AR_/CARGO_TARGET_*_LINKER` env for the triple.
3. **Drop the ring-only transports** - Hysteria2, MASQUE, and WebRTC (all QUIC/DTLS) - and swap
   the rustls provider to the pure-Rust [`rustls-rustcrypto`](https://github.com/rustls/rustls-rustcrypto)
   so the TLS-family carriers (Reality, WebSocket, meek, DoH, dnstt, Shadowsocks-2022, obfs) still
   work. This requires a separate build-time transport selection for MIPS.

CI does not build this variant. It requires nightly Rust, supports fewer
carriers and lacks an audit of the big-endian codecs. Prefer an **ARM**
router for the full build described above.

---

## Mobile (iOS / Android)

The mobile packages provide an **embeddable Rust core library and FFI bindings**.
The phone app links the library and calls it directly. There are no mobile CLI
binaries.

- **[Android build guide](building-android.md)** - per-ABI `.so`, UniFFI Kotlin bindings, and a
  reference `VpnService`.
- **[iOS build guide](building-ios.md)** - `staticlib` -> XCFramework, a Swift
  `NEPacketTunnelProvider` bridge, and the Apple Developer account gates.

`ring` supports arm64 and x86-64 on both Android and iOS. Each app still
needs FFI bindings and integration with the platform's VPN APIs.

---

## Nix builds

```sh
nix build .#mirage-bridge     # or .#mirage-client, etc.
```

The flake selects the Rust 1.87 channel and uses the committed Cargo.lock. This
archive does not include flake.lock, so Nix inputs can resolve to different
revisions on different machines. Byte-for-byte reproducibility has not yet been
demonstrated; commit flake.lock and compare independent builds before relying on it.
