# Internals

See the [protocol map](protocol-map.md) for client and bridge support,
and the [security model](security-model.md) for assumptions and limitations.

## Layers

The client gets bridge details from an invite or explicit configuration.
Optional discovery refreshes those details independently of application traffic.

| Component | Role |
|---|---|
| `socks5`, `tun` | Accept application requests or IP traffic on the client. |
| `client`, `bridge` | Select a configured carrier on the client and accept it at a compatible bridge listener. |
| `transport-mux` | Dispatch incoming connections on a shared bridge listener. |
| `transport-vless`, `transport-pad` | Provide optional pre-session authentication and stream padding, respectively. |
| `session`, `crypto`, `spec` | Authenticate peers, protect frames, and define compatibility rules. |
| `mux` | Share an established session across logical streams with per-stream flow control. |
| `circuit`, `onion`, `runtime` | Support circuit relay through one or more bridges. |
| `discovery`, `discovery-nostr`, `discovery-dns-txt`, `discovery-dht` | Publish and retrieve sealed bridge records. |

## Session layer

The [spec constants](../crates/spec/src/lib.rs) distinguish the package
release, the documented protocol revision, and session wire compatibility.
Both `SPEC_VERSION` and `MIN_SUPPORTED_SPEC_VERSION` are `0.1.0`.
The handshake exchanges only the numeric `WIRE_VERSION`.

| Session rule | Current value |
|---|---|
| Wire version | Messages 1 and 2 carry a big-endian `u16`. Each receiver requires exactly `1`. |
| Maximum frame plaintext | 16,384 bytes. The stream splits larger writes across frames. |
| Frame overhead | A 2-byte length prefix and two 16-byte authentication tags. A full frame is 16,418 bytes before carrier overhead and optional padding. |
| Key ratchet | The sender checks elapsed time on writes. The default interval is 3,600 seconds. |
| Token expiry | The default verifier rejects a token when the current time exceeds its signed `expires_at` plus 60 seconds. |

The session combines Noise XX and ML-KEM-768. Handshake message 3 carries
the capability token inside the encrypted Noise payload. The bridge checks
the token's signature, bridge binding, expiry, and replay state. It supports
directly signed tokens and tokens with an inline epoch-key certificate.
A bridge can also issue refresh tokens for subsequent sessions.

A token can span several discovery epochs. The historical
`CAPABILITY_TOKEN_WINDOW_SECONDS` alias refers to the discovery interval.
The signed expiry determines the token's lifetime. Neither token expiry nor
discovery rotation sets the session key ratchet schedule.

## Carrier layer

The [client](../crates/client/src/lib.rs) builds a pool of `TransportMode`
entries from the configured carriers. Some implementations use the
`ClientTransport` trait. The standard client also has dedicated dial paths.
The session sees a duplex byte stream, so its frame boundaries can differ
from both carrier records and network packets.

VLESS sends a UUID before the session handshake. The client validates
every configured carrier before dialing with this credential. WebSocket,
meek, and DoH require client-originated TLS for VLESS. The TLS endpoint
can still read the credential. See [privacy before the session](features.md#privacy-before-the-session)
for the complete restrictions.

## Discovery layer

Operators publish sealed bridge descriptors to Nostr relays, DNS TXT
records, or the BitTorrent mainline DHT. Clients derive lookup locations
from the invite's shared salt and a 3,600-second discovery epoch.
The DHT uses a blinded Ed25519 publishing key per epoch. Invite holders
can derive the public key needed to verify the record.

Sealing protects record contents. Relays, resolvers, and DHT peers may
observe lookup timing and source addresses, even across epoch boundaries.

## Multi-hop

The client can extend a circuit one bridge at a time, authenticating each
hop separately. Enabling `circuit_relay` disables client stream multiplexing.
The path has up to three hops. If the pool has no eligible additional bridge,
the entry also serves as exit and sees both the client and the destination.

With separate entry and exit bridges, the entry sees the client's address
and the exit sees the destination. Fixed-size cells still reveal traffic
volume and timing. A common operator or colluding bridges may correlate
activity at both ends.

## Testing

Run the session compatibility, frame, and token tests from the workspace root.

```sh
cargo test --locked -p mirage-spec -p mirage-session
```

The [Podman integration scripts](../scripts/podman-e2e/) exercise client
and bridge processes together. Successful connections test interoperability.
They provide no measurement of privacy against a network observer.
