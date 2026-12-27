# Mirage protocol map

Use either binary to inspect the same static inventory. These commands run
without a config, invite, listener, DNS lookup or connection.

```sh
mirage-client --protocol-map
mirage-bridge --protocol-map --json
```

For a particular deployment, run `mirage-client client.json --check-config`
and `mirage-bridge bridge.json --check-config`. Compare the selected carriers,
padding, session multiplexing and Proteus settings. An offline check cannot
establish reachability, peer identity or end-to-end compatibility.

## Discovery assignments

The announcement stores a bitfield. The table uses zero-based bit positions.
The decoder accepts a nonzero subset of `0x3fff` for this field. Other
announcement checks, including signature verification by the consumer,
still apply.

| Bit | Registry name | Role | Configuration or restriction |
| ---: | --- | --- | --- |
| 0 | `reality-v2` | Carrier | `reality_enabled` on both peers |
| 1 | `quic-masque` | Carrier | HTTP/3, selected by `h3_enabled` |
| 2 | `webrtc` | Carrier | Client signaling host and bridge `webrtc_enabled` |
| 3 | `shadowsocks-2022` | Carrier | Shared 32-byte key in `ss2022_psk_hex` |
| 4 | `doh-tunnel` | Carrier | Client `doh_front_domain`, shared HTTP listener |
| 5 | `obfs-tcp` | Carrier | Library adapter and bridge `obfs_enabled`. No dedicated client JSON switch |
| 6 | `obfs4` | Retired | Reserved for decoding older records |
| 7 | `ws-tunnel` | Carrier | WebSocket, selected by `ws_enabled` |
| 8 | `hysteria2` | Carrier | UDP, selected by `hysteria2_enabled` |
| 9 | `vless` | Layer | UUID authentication before session encryption |
| 10 | `meek` | Carrier | Client `meek_front_domain`, shared HTTP listener |
| 11 | `circuit-relay` | Feature | Relay support requires an underlying carrier |
| 12 | `hls` | Retired | Reserved for decoding older records |
| 13 | `proteus-required` | Requirement | Both peers need compatible pacing and usable traces |

Only the nine carrier bits contribute to the carrier mask `0x05bf`. Route
selection requires a nonempty intersection of both peers' carrier bits.
For example, sharing only bit 11 gives two peers no common transport.
An announcement containing only bits 9 and 13 can be decoded, but yields no
route. A common bit alone cannot establish that a client has the required
adapter, credentials, settings or reachable endpoint.

DNS tunneling (`dnstt`) and explicitly enabled raw TCP have no assigned bit.
The wizard refuses to mint an invite for a set containing no representable
carrier. It leaves retired bit positions reserved.

## Reading the JSON

Map schema 1 exposes `assigned_mask`, `carrier_mask`, `entries` and the
version and limit fields below. JSON masks are integers. Each entry has a
stable `name`, a `kind`, a numeric `bit` or `null`, and two arrays of
configuration key names, `client_fields` and `bridge_fields`. A null bit
means no assignment. Empty arrays indicate no dedicated JSON control listed
for that side. For example, the client's management listener is a CLI option.
The map omits live configuration values. Consumers should use names for
lookups and allow extra entries and fields within a schema version.

| JSON field | Value | Meaning |
| --- | ---: | --- |
| `schema_version` | 1 | Format of this command's JSON output |
| `spec_version` | `0.1.0` | Documented revision, independent of the package release |
| `session_wire_version` | 1 | Both handshake messages use this big-endian unsigned 16-bit value. Peers require equality |
| `max_frame_plaintext` | 16,384 | Plaintext bytes per session frame, excluding framing and authentication overhead |
| `ratchet_seconds` | 3,600 | Default session key update interval, checked on write |
| `discovery_epoch_seconds` | 3,600 | Discovery rendezvous interval |
| `token_grace_seconds` | 60 | Default expiry allowance. The expiry check rejects times strictly later than signed expiry plus grace |

The signed token expiry controls token lifetime independently of discovery
rotation. An invite can remain valid after its original bootstrap tokens expire.
Changing this inventory leaves session encoding, bit assignments and recorded
traffic schedules unchanged.

The additive `cryptography` object reports the session Noise pattern, KEM,
public key and ciphertext lengths, discovery signature algorithm and
`hybrid_file_signatures` availability. That Boolean describes the local
build. It does not say whether a particular file was verified. The
[signing preview](post-quantum.md) has no announcement bit or session negotiation.

## Other components and privacy boundaries

| Component | What to verify |
| --- | --- |
| Session, padding and multiplexing | `mux_enabled` dispatches connections at the bridge. `stream_mux_enabled` shares an authenticated session. Check the latter and padding settings on both peers. |
| VLESS and outer TLS | The UUID travels before session encryption. The client rejects raw TCP and DNS tunneling with VLESS, and requires `carrier_tls` for WebSocket, meek and DoH when VLESS is enabled. Every fallback is checked. |
| Invite, static configuration and discovery | Treat invites and generated configs as credentials. Public DHT discovery is opt-in in setup. Enabling discovery can disclose queries to resolvers, relays or DHT peers. |
| Token refresh, claims and cohort state | Protect the bridge's state files. Redaction in CLI summaries does not erase stored state or change access to management endpoints. |
| Proteus | The wizard asks each machine's recording preference separately. Declining requires a local trace library. Existing configs with Proteus enabled and no `proteus_profile` can still contact external sites directly at startup. |
| WebRTC | Empty ICE server lists use host candidates. Signaling and peer connections can still expose addresses. |
| Forwarding and diagnostics | The bridge can forward connections to configured destinations, including the Reality endpoint. The active bridge doctor contacts configured Reality hosts and checks `doctor_upstream` only when supplied. Client doctor also makes live connections. |
| SOCKS5, TUN and management | Check listener scope, routing privileges and access controls. Restrict client management, bridge admin, metrics and gossip listeners to intended peers. |
| Circuit relay and rendezvous | An enabled relay flag cannot guarantee multiple hops. The current client can proceed through the entry alone when no additional bridge qualifies. |

The map documents implementation roles and configuration boundaries. Network
peers and observers can still see connection metadata, including addresses,
timing and volume. The map makes no anonymity or detection-resistance claim.

See the [configuration reference](configuration.md), [operator guide](operators.md)
and [throughput measurements](proteus-throughput.md). The shared sources are
the [registry](../crates/discovery/src/protocol.rs), [wire definitions](../crates/discovery/src/wire.rs)
and [session constants](../crates/spec/src/lib.rs).
