# Feature reference

The standard workspace build includes these components. Enable the ones you use
in the runtime configuration.

- [Carriers](#carriers)
- [Layers](#layers)
- [Discovery](#discovery)
- [How you use the tunnel](#how-you-use-the-tunnel)
- [Multi-hop](#multi-hop)
- [Defenses](#defenses)
- [Binaries](#binaries)

---

## Carriers

A **carrier** transports the encrypted session between the client and a bridge.
The client can try several configured carriers. Each requires a compatible
bridge listener. See the [protocol map](protocol-map.md) for bridge settings,
discovery capability bits, and components available only through other interfaces.

| Client mode | Transport | Client settings |
|---|---|---|
| Reality | TCP | `reality_enabled` and `reality_sni` |
| Hysteria2 | QUIC over UDP | `hysteria2_enabled` |
| MASQUE / HTTP/3 | QUIC over UDP | `h3_enabled` |
| WebRTC | Data channel over UDP with separate signaling | `webrtc_signaling_host` |
| meek | HTTP over TCP | `meek_front_domain` |
| WebSocket | HTTP upgrade over TCP | `ws_enabled` |
| Shadowsocks-2022 | TCP | `ss2022_psk_hex`. Additional policy checks apply when it is the only carrier. |
| DoH | DNS messages in HTTP over TCP | `doh_front_domain` |
| dnstt | DNS over UDP | `dnstt_enabled`, `dnstt_domain`, and `dnstt_resolver` |
| Raw | Session over TCP for testing | `allow_insecure_raw` and no other configured carrier |

The bridge also supports `obfs-tcp`. The standard client has no dial mode for it.
VLESS is an optional authentication header sent over a carrier before the
session handshake.

### Privacy before the session

WebSocket, meek, and DoH send cleartext HTTP by default. Set `carrier_tls`
to `true` to start TLS on the client. A TLS terminator can read the HTTP
exchange and any credentials sent before the session. Protect the connection
from that terminator to the bridge separately.

The client checks **every configured candidate**, including failover entries,
when `vless_uuid_hex` is set. It rejects raw TCP and dnstt, and requires
`carrier_tls` for WebSocket, meek, and DoH. An incompatible entry prevents
the client from building the pool.

---

## Layers

| Layer | What it does | Settings |
|---|---|---|
| **Padding and jitter** | Groups frame sizes into buckets and varies timing. | Match `pad_enabled` on both ends. |
| **Constant bitrate** | Sends fixed-size padding frames at intervals, including when idle. | `pad_enabled`, `pad_cbr_frame_bytes`, and `pad_cbr_interval_ms` |
| **Stream multiplexing** | Shares a session across streams with per-stream flow control. | Match `stream_mux_enabled` on both ends. Circuit relay disables this on the client. |
| **Cover traffic** | Fetches configured destinations through the tunnel while idle. | `cover_destinations` |
| **Encrypted ClientHello (ECH)** | When negotiated, encrypts the inner TLS hostname on the path to the TLS endpoint. The endpoint can still read it. | WebSocket, meek, or DoH with `carrier_tls` and an ECH configuration from the invite or `carrier_ech_config`. |

---

## Discovery

An invite can supply the bridge details directly. For optional updates,
clients look up sealed announcements at locations derived from the invite's
secret salt and the discovery epoch. Multiple channels can run together.

| Channel | Who can observe requests | Client settings |
|---|---|---|
| **Nostr** | Relay operators | `nostr_relays` |
| **DHT** (BEP-44) | Public DHT peers | `dht_enabled` |
| **DNS TXT** | Resolvers and authoritative DNS servers | `dns_discovery_apexes` |

These lookups are separate from the tunnel. Sealing an announcement protects
its contents. Lookup timing and network addresses may still be observable.

---

## How you use the tunnel

**SOCKS5 proxy** listens on `127.0.0.1:1080` by default. Configure each
application separately. In clients that support `socks5h://`, that scheme
passes the hostname through the proxy for resolution at the bridge.

**TUN VPN** uses `"tun_enabled": true` to route device traffic through a
userspace IP stack. The client installs capture routes and bypass routes for
bridge addresses, then removes those routes on normal shutdown.

Whole-device routing is wired on **Linux** (`iproute2`), **macOS** (`utun` + `/sbin/route`), and
**Windows** (Wintun + `netsh`). All three need elevation - root/`CAP_NET_ADMIN` on Linux, `sudo`
on macOS, an elevated Administrator terminal on Windows. If routes can't be installed the client
fails closed. The SOCKS5 listener runs alongside TUN everywhere, so apps can use either.

---

## Multi-hop

Operators enable `circuit_relay_enabled` and clients request `circuit_relay`.
The client selects up to three eligible bridges and uses a separate token for
each hop. With no eligible additional hop, the circuit runs through **one
bridge**, which sees the client and the destination. A shared operator can
correlate connections across multiple bridges.

---

## Defenses

| Mechanism | Scope and limits |
|---|---|
| **Inbound connection handling** | The bridge can forward some unrecognized connections to a configured target. The response and timing depend on the listener and target. |
| **Capability tokens** | The bridge checks signatures, bridge identity, expiry, and replay state. Supported formats include directly signed tokens and tokens with an inline epoch-key certificate. |
| **Replay protection** | The bridge tracks spent tokens. Protection across restarts depends on the replay state it retains. |
| **Session encryption** | The session combines Noise XX with ML-KEM-768. Session encryption starts after carrier setup. |
| **Padding and replay pacing** | These change frame sizes and timing at a bandwidth and latency cost. Network observers can still measure traffic. See [Proteus throughput](proteus-throughput.md). |
| **Logging** | Log redaction applies only to the fields it covers. Review diagnostics and external service logs before sharing them. |
| **Egress restrictions** | The default policy excludes private and loopback destinations. |
| **Rate limiting** | Per-IP connection and rate limits constrain resource use. |

See [Internals](internals.md) for the timing rules and the
[security model](security-model.md) for assumptions and limits.

---

## Binaries

Every one is in the standard build.

| Binary | What it's for |
|---|---|
| **`mirage-client`** | The client daemon. SOCKS5 proxy and/or TUN VPN. |
| **`mirage-client-gui`** | Graphical client for managing profiles, connecting from an invite or `client.json`, and viewing carrier and discovery status. |
| **`mirage-bridge`** | The bridge daemon operators run. |
| **`mirage-setup`** | Runs preflight checks and writes client and bridge configurations and a systemd unit. |
| **`mirage-keygen`** | One-shot key/invite generator for scripted deployments. |
| **`mirage-publish`** | Publishes bridge announcements to Nostr / DNS / DHT. Run on your workstation. |
| **`mirage-rotate`** | Key and invite rotation. |
| **`mirage-cover-fetch`** | Downloads a real TLS transcript to use as cover material. |
| **`mirage-cover-record`** | Records traffic measurements for a Proteus replay library. |
| **`mirage-cohort-refresh`** | Requests a cohort update from a bridge for diagnostics. |
| **`mirage-pt-client`** | Tor pluggable-transport (PT 2.1) adapter - run Mirage as a Tor PT. |

---

See also [Configuration](configuration.md), [Internals](internals.md), and the
[Security model](security-model.md).
