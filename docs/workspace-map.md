# Mirage workspace map

Cargo reports **39 packages**, **12 binary targets** and **162 normal dependency declarations**
between workspace members. The map includes all platforms and optional edges.
Use the [protocol map](protocol-map.md) for runtime support and the [build guide](building.md)
for the smaller set of binaries distributed on each platform.

## Where changes cross boundaries

| Surface | Integration contract | What to check |
|---|---|---|
| Desktop | The [GUI](../crates/client-gui/src/main.rs) launches the [client](../crates/client/src/bin/mirage-client.rs) as a separate process. | Review CLI arguments, status JSON, child lifecycle and both binaries together. Cargo cannot see this link. |
| Mobile | The [FFI](../crates/mobile-ffi/src/lib.rs) embeds the client library and accepts a device or packet callbacks. | Check [Android](building-android.md) JNI and [iOS](building-ios.md) C exports and shutdown on each platform. |
| Embedded Rust | [MirageCore](../crates/core/src/lib.rs) exposes a separate stream API with a smaller feature set. | Exercise its example and API independently of the daemon. |
| Client and bridge | The two daemons share session and protocol libraries and exchange data across processes. | Run the [session compatibility check](../.github/scripts/check_session_interop.mjs) in addition to package tests. |
| Signing preview | [Optional file signatures](post-quantum.md) use a separate build. | Verify both default and experimental builds. The [session test feature](../crates/session/src/lib.rs) must stay out of distributed binaries. |
| Superseded work | The [migration library](../crates/migration/src/lib.rs) documents why it remains standalone. | Keep it outside runtime dependencies. |

## Binary ownership

Source links include Cargo's auto-discovered binaries. A dash means no explicit required feature.

| Target | Package | Required features |
|---|---|---|
| [`mirage-cover-fetch`](../crates/bridge/src/bin/mirage-cover-fetch.rs) | `mirage-bridge` | - |
| [`mirage-keygen`](../crates/bridge/src/bin/mirage-keygen.rs) | `mirage-bridge` | - |
| [`mirage-publish`](../crates/bridge/src/bin/mirage-publish.rs) | `mirage-bridge` | - |
| [`mirage-rotate`](../crates/bridge/src/bin/mirage-rotate.rs) | `mirage-bridge` | - |
| [`mirage-setup`](../crates/bridge/src/bin/mirage-setup.rs) | `mirage-bridge` | - |
| [`mirage-sign`](../crates/bridge/src/bin/mirage-sign.rs) | `mirage-bridge` | `experimental-pq` |
| [`mirage-bridge`](../crates/bridge/src/main.rs) | `mirage-bridge` | - |
| [`mirage-client`](../crates/client/src/bin/mirage-client.rs) | `mirage-client` | - |
| [`mirage-cohort-refresh`](../crates/client/src/bin/mirage-cohort-refresh.rs) | `mirage-client` | - |
| [`mirage-pt-client`](../crates/client/src/bin/mirage-pt-client.rs) | `mirage-client` | - |
| [`mirage-client-gui`](../crates/client-gui/src/main.rs) | `mirage-client-gui` | - |
| [`mirage-cover-record`](../crates/cover/src/bin/mirage-cover-record.rs) | `mirage-cover` | - |

## Feature declarations

These are Cargo feature definitions. Actual selections depend on the build command.

| Package | Feature | Enables |
|---|---|---|
| `mirage-bridge` | `experimental-pq` | `mirage-crypto/experimental-pq` |
| `mirage-client` | `experimental-pq` | `mirage-crypto/experimental-pq` |
| `mirage-crypto` | `experimental-pq` | `dep:ml-dsa` |
| `mirage-session` | `danger-no-token` | - |
| `mirage-session` | `default` | - |

## Dependency direction

Read each row from the owner on the left to its direct dependencies on the right.
Names omit the common `mirage-` prefix. Package links open manifests and library links open source.
Brackets show requested features. A question mark denotes an optional dependency.
Downstream counts distinct direct and indirect consumers through normal or build edges,
excluding the package itself. Dev dependencies appear separately.

| Package | Library outputs | Downstream | Normal and build dependencies | Dev dependencies |
|---|---|---:|---|---|
| [`adversary`](../crates/adversary/Cargo.toml) | [lib](../crates/adversary/src/lib.rs) | 0 | `circuit`, `common`, `crypto`, `discovery`, `session`, `transport`, `transport-obfs`, `transport-reality` | - |
| [`bridge`](../crates/bridge/Cargo.toml) | [lib](../crates/bridge/src/lib.rs) | 0 | `circuit`, `common`, `cover`, `crypto`, `discovery`, `discovery-dht`, `discovery-dns-txt`, `discovery-nostr`, `mux`, `quic-obfs`, `runtime`, `session`, `socks5`, `spec`, `transport`, `transport-dnstt`, `transport-doh`, `transport-hysteria2`, `transport-masque`, `transport-meek`, `transport-mux`, `transport-obfs`, `transport-pad`, `transport-reality`, `transport-shadowsocks`, `transport-vless`, `transport-webrtc`, `transport-ws` | `runtime`, `session [danger-no-token]` |
| [`circuit`](../crates/circuit/Cargo.toml) | [lib](../crates/circuit/src/lib.rs) | 6 | `common`, `crypto`, `spec` | - |
| [`client`](../crates/client/Cargo.toml) | [lib](../crates/client/src/lib.rs) | 1 | `circuit`, `common`, `cover`, `crypto`, `discovery`, `discovery-dht`, `discovery-dns-txt`, `discovery-nostr`, `mux`, `onion`, `quic-obfs`, `runtime`, `session`, `socks5`, `time`, `transport`, `transport-dnstt`, `transport-doh`, `transport-hysteria2`, `transport-masque`, `transport-meek`, `transport-pad`, `transport-reality`, `transport-shadowsocks`, `transport-vless`, `transport-webrtc`, `transport-ws`, `tun` | - |
| [`client-gui`](../crates/client-gui/Cargo.toml) | - | 0 | `common` | - |
| [`common`](../crates/common/Cargo.toml) | [lib](../crates/common/src/lib.rs) | 33 | - | - |
| [`core`](../crates/core/Cargo.toml) | [lib](../crates/core/src/lib.rs) | 0 | `crypto`, `discovery`, `session`, `transport`, `transport-obfs`, `transport-reality` | - |
| [`cover`](../crates/cover/Cargo.toml) | [lib](../crates/cover/src/lib.rs) | 3 | `common` | - |
| [`crypto`](../crates/crypto/Cargo.toml) | [lib](../crates/crypto/src/lib.rs) | 29 | - | - |
| [`discovery`](../crates/discovery/Cargo.toml) | [lib](../crates/discovery/src/lib.rs) | 26 | `common`, `crypto`, `spec` | `socks5` |
| [`discovery-dht`](../crates/discovery-dht/Cargo.toml) | [lib](../crates/discovery-dht/src/lib.rs) | 3 | `common`, `crypto`, `discovery`, `spec` | - |
| [`discovery-dns-txt`](../crates/discovery-dns-txt/Cargo.toml) | [lib](../crates/discovery-dns-txt/src/lib.rs) | 3 | `common`, `discovery`, `spec` | - |
| [`discovery-nostr`](../crates/discovery-nostr/Cargo.toml) | [lib](../crates/discovery-nostr/src/lib.rs) | 3 | `common`, `discovery`, `spec` | - |
| [`migration`](../crates/migration/Cargo.toml) | [lib](../crates/migration/src/lib.rs) | 0 | `common`, `crypto` | - |
| [`mobile-ffi`](../crates/mobile-ffi/Cargo.toml) | [cdylib, rlib, staticlib](../crates/mobile-ffi/src/lib.rs) | 0 | `client`, `tun` | - |
| [`mux`](../crates/mux/Cargo.toml) | [lib](../crates/mux/src/lib.rs) | 3 | `common` | - |
| [`onion`](../crates/onion/Cargo.toml) | [lib](../crates/onion/src/lib.rs) | 2 | `common`, `crypto`, `discovery`, `spec` | - |
| [`quic-obfs`](../crates/quic-obfs/Cargo.toml) | [lib](../crates/quic-obfs/src/lib.rs) | 5 | `common` | - |
| [`router`](../crates/router/Cargo.toml) | [lib](../crates/router/src/lib.rs) | 4 | `circuit`, `crypto`, `discovery` | - |
| [`runtime`](../crates/runtime/Cargo.toml) | [lib](../crates/runtime/src/lib.rs) | 3 | `circuit`, `discovery`, `router`, `session`, `transport` | `crypto` |
| [`session`](../crates/session/Cargo.toml) | [lib](../crates/session/src/lib.rs) | 6 | `common`, `crypto`, `discovery`, `spec` | `crypto`, `discovery` |
| [`socks5`](../crates/socks5/Cargo.toml) | [lib](../crates/socks5/src/lib.rs) | 3 | - | - |
| [`spec`](../crates/spec/Cargo.toml) | [lib](../crates/spec/src/lib.rs) | 28 | - | - |
| [`time`](../crates/time/Cargo.toml) | [lib](../crates/time/src/lib.rs) | 2 | - | - |
| [`transport`](../crates/transport/Cargo.toml) | [lib](../crates/transport/src/lib.rs) | 19 | `common`, `discovery` | - |
| [`transport-dnstt`](../crates/transport-dnstt/Cargo.toml) | [lib](../crates/transport-dnstt/src/lib.rs) | 3 | `common`, `crypto`, `transport` | - |
| [`transport-doh`](../crates/transport-doh/Cargo.toml) | [lib](../crates/transport-doh/src/lib.rs) | 3 | `transport`, `transport-meek` | - |
| [`transport-hysteria2`](../crates/transport-hysteria2/Cargo.toml) | [lib](../crates/transport-hysteria2/src/lib.rs) | 3 | `crypto`, `discovery`, `quic-obfs`, `transport`, `transport-reality` | - |
| [`transport-masque`](../crates/transport-masque/Cargo.toml) | [lib](../crates/transport-masque/src/lib.rs) | 3 | `common`, `crypto`, `discovery`, `quic-obfs`, `transport`, `transport-reality` | - |
| [`transport-meek`](../crates/transport-meek/Cargo.toml) | [lib](../crates/transport-meek/src/lib.rs) | 4 | `common`, `crypto`, `discovery`, `transport` | `transport-reality` |
| [`transport-mux`](../crates/transport-mux/Cargo.toml) | [lib](../crates/transport-mux/src/lib.rs) | 1 | `common`, `crypto`, `transport`, `transport-obfs`, `transport-shadowsocks`, `transport-vless` | `crypto`, `transport`, `transport-shadowsocks`, `transport-vless` |
| [`transport-obfs`](../crates/transport-obfs/Cargo.toml) | [lib](../crates/transport-obfs/src/lib.rs) | 4 | `common`, `crypto`, `discovery`, `transport` | `session` |
| [`transport-pad`](../crates/transport-pad/Cargo.toml) | [lib](../crates/transport-pad/src/lib.rs) | 3 | `transport` | - |
| [`transport-reality`](../crates/transport-reality/Cargo.toml) | [lib](../crates/transport-reality/src/lib.rs) | 7 | `common`, `crypto`, `spec`, `transport` | - |
| [`transport-shadowsocks`](../crates/transport-shadowsocks/Cargo.toml) | [lib](../crates/transport-shadowsocks/src/lib.rs) | 4 | `common`, `crypto`, `discovery`, `transport` | - |
| [`transport-vless`](../crates/transport-vless/Cargo.toml) | [lib](../crates/transport-vless/src/lib.rs) | 4 | `crypto`, `discovery`, `transport` | - |
| [`transport-webrtc`](../crates/transport-webrtc/Cargo.toml) | [lib](../crates/transport-webrtc/src/lib.rs) | 3 | `common`, `crypto`, `discovery`, `transport` | - |
| [`transport-ws`](../crates/transport-ws/Cargo.toml) | [lib](../crates/transport-ws/src/lib.rs) | 3 | `common`, `crypto`, `discovery`, `transport` | - |
| [`tun`](../crates/tun/Cargo.toml) | [lib](../crates/tun/src/lib.rs) | 2 | - | - |

## Check a change

Run these commands from the workspace root with Python 3.11+ and the pinned Cargo.
The default command checks this page. After changing a manifest or target, review
`workspace-map.next.md`, replace `docs/workspace-map.md` with that file in UTF-8
and run the check again.

```sh
python3 .github/scripts/check_workspace_map.py
python3 .github/scripts/check_workspace_map.py --impact mirage-session
python3 .github/scripts/check_workspace_map.py --json
python3 .github/scripts/check_workspace_map.py --render > workspace-map.next.md
```

`--impact` lists consumers whose builds may change and extra packages whose tests
use those builds. Also check the runtime boundaries above. The graph omits external
dependencies, examples, test targets, build scripts and benchmark targets. It uses
offline Cargo metadata without resolving the active feature set. This inventory
alone cannot establish platform support, test coverage or wire compatibility.
