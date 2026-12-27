# Mirage quick start

Start with one bridge and one client. For a second bridge, see
[two-bridge setup](#two-bridge-cohort-setup-alpha-cooperation-features).

Version 0.2.0-alpha.3 is an early alpha. APIs, configuration fields and
wire formats may change. Use a test network first.

## What you get in this alpha

The client provides a local SOCKS5 proxy. Optional TUN mode routes TCP
and UDP traffic and requires OS privileges. The client and bridge use
Noise XX with ML-KEM-768. Multi-hop routing can fall back to the entry
bridge alone when no other peer qualifies.

See [features](docs/features.md) for carriers and [metrics](#metrics-optional)
for monitoring.
The [protocol map](docs/protocol-map.md) lists support by component,
including transports available only in the library or bridge.

## Prerequisites

Install Rust with rustup. From the repository root, build with the
[project toolchain](rust-toolchain.toml).

```sh
cargo build --locked --release
```

The commands below use the programs in `target/release/`.


- `mirage-bridge` - bridge daemon
- `mirage-client` - client daemon (SOCKS5 local proxy)
- `mirage-setup` - interactive configuration wizard
- `mirage-keygen` - key + invite generator
- `mirage-publish` - Nostr/DNS/DHT announcement publisher

---

## Minimal single-bridge setup (no cohort)

### 1. Create a matching pair

Select **New deployment**. Choose private output paths outside the source
tree and an address your clients can reach. The default **Balanced** profile
enables Reality and Hysteria2. Supply the deployment's Reality hostname.
If you enable Proteus, the wizard asks each machine's recording preference
separately. Automatic recording defaults to **No**. For each machine
where you decline, supply its [local trace library path](docs/operators.md#9-proteus--paranoid-mode-optional).

```sh
./target/release/mirage-setup
```

Review all output paths. Keep the bridge configuration private. The wizard
stores the invite in the client file and omits it from the summary.
Share only the client file with its intended user. The **Bridge only**
workflow saves a separate invite file instead. Public DHT discovery is
opt-in. Replace the example file paths below with the paths you chose.

### 2. Check both files offline

```sh
./target/release/mirage-bridge bridge.json --check-config
./target/release/mirage-client client.json --check-config
```

Compare the reported padding, multiplexing and Proteus settings. Review
the listener scopes and the bridge's log privacy settings. These commands
can run while an existing deployment is using the ports.

### 3. Run the bridge

```sh
./target/release/mirage-bridge bridge.json
```

Add `--admin-ui` to enable the local dashboard. The bridge writes its access URL
to a private file. See the [operator guide](docs/operators.md#8-admin-web-ui-optional).

### 4. Check connectivity and run the client

On the client machine, use the client file from step 1. The first command
performs a live TCP check. It cannot verify a complete session or a UDP path.

```sh
./target/release/mirage-client doctor client.json
./target/release/mirage-client client.json
```

With the client running, test the default proxy in a separate terminal.

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

---

## Two-bridge cohort setup (alpha cooperation features)

Bridges can share signed events over a private management network.
Delivery depends on peer connectivity. Keep local replay protection
enabled on each bridge.

### 1. Generate keys for both bridges

Unlike the setup wizard, `mirage-keygen` writes secret JSON to standard
output. Use a new file in a private directory outside the repository.
The following POSIX shell example restricts new files to your account.
Set `PRIVATE_DIR` to your private directory first.

```sh
umask 077
./target/release/mirage-keygen \
  --bridge-endpoint 192.0.2.10:8443 \
  --cohort-endpoint 192.0.2.20:8443 \
  --tokens 16 \
  > "${PRIVATE_DIR:?set PRIVATE_DIR}/cohort.json"
```

Replace the example public and management addresses with your own.
In `cohort.json`, the primary bridge is under `bridge` and its peer is
under `cohort.bridges[0]`. Each has an `ed25519_pk_hex` public key. List
the other bridge's public key in `gossip_authorized_peer_pks`. Each
bridge automatically authorizes its own key. Keep the combined file
private and copy only the relevant keys into each bridge configuration.
The fragments below omit carrier settings. Retain compatible settings
for the clients of each bridge.

### 2. Bridge A config (`bridge-a.json`)

```json
{
  "bind": "0.0.0.0:8443",
  "bridge_x25519_sk_hex": "<bridge-A x25519 sk>",
  "bridge_ed25519_pk_hex": "<bridge-A ed25519 pk>",
  "bridge_ed25519_sk_hex": "<bridge-A ed25519 sk>",
  "operator_ed25519_pk_hex": "<operator pk>",
  "replay_log_path": "/var/lib/mirage/bridge-a-replay.log",

  "gossip_bind": "10.0.0.10:9443",
  "gossip_peers": ["10.0.0.20:9443"],
  "gossip_authorized_peer_pks": [
    "<bridge-B ed25519 pk>"
  ],
  "gossip_probe_threshold": 5
}
```

### 3. Bridge B config (`bridge-b.json`)

Mirror config for bridge B, with gossip_peers pointing at A.

```json
{
  "bind": "0.0.0.0:8443",
  "bridge_x25519_sk_hex": "<bridge-B x25519 sk>",
  "bridge_ed25519_pk_hex": "<bridge-B ed25519 pk>",
  "bridge_ed25519_sk_hex": "<bridge-B ed25519 sk>",
  "operator_ed25519_pk_hex": "<operator pk>",
  "replay_log_path": "/var/lib/mirage/bridge-b-replay.log",

  "gossip_bind": "10.0.0.20:9443",
  "gossip_peers": ["10.0.0.10:9443"],
  "gossip_authorized_peer_pks": [
    "<bridge-A ed25519 pk>"
  ]
}
```

### 4. Check and start each bridge

Run the commands for A on its server. On B use `bridge-b.json` instead.
Confirm that the gossip listener is restricted to the management network.

```sh
./target/release/mirage-bridge bridge-a.json --check-config
./target/release/mirage-bridge bridge-a.json
```

### 5. Client config with multi-entry pool

The `invite.url` in `cohort.json` is for the primary bridge. To configure
two entries explicitly, obtain an invite for each bridge and use the
[`invites` array](docs/getting-started.md#command-line) with matching
carrier settings. Never distribute `cohort.json` to clients.

---

## Reality TLS carrier

The wizard asks for a deployment-specific hostname and writes the paired
configuration. Setup leaves the hostname unresolved. A live
`mirage-bridge bridge.json --doctor` check contacts the configured Reality
destinations. The separate upstream test is opt-in through
[`doctor_upstream`](docs/configuration.md#listener--limits).

---

## Single-port protocol mux (alpha.2)

`mux_enabled` defaults to `true` and lets several TCP carriers share
the bridge listener. It is independent of `stream_mux_enabled`, which
controls multiplexing within an established session. Review any forwarding
destinations in the [bridge settings](docs/configuration.md#carriers-bridge-side).

---

## Shadowsocks-2022 carrier (alpha.2)

The wizard generates a 32-byte shared secret when this carrier is enabled.
Protect both configuration files. The bridge configuration contains this field.

```json
{
  "ss2022_psk_hex": "<32-byte hex PSK>"
}
```

Add to client config:

```json
{
  "ss2022_psk_hex": "<same 32-byte hex PSK>"
}
```

Both sides must use the same PSK. Other enabled carriers may also be used.

---

## WebSocket carrier (alpha.2)

WebSocket tunnels the Mirage session over HTTP/1.1 upgrade. Effective behind
CDNs (Cloudflare, Fastly) that proxy WebSocket connections.

Add to bridge config:

```json
{
  "ws_enabled": true
}
```

Add to client config:

```json
{
  "ws_enabled": true,
  "ws_path": "/"
}
```

Keep the operator's signed invite intact. If the endpoint changes,
obtain updated settings from the operator.

---

## VLESS framing

The UUID is a private credential sent before session encryption. Both
endpoints need the same value and an encrypted outer transport. The client
rejects raw TCP and dnstt with VLESS. For WebSocket, meek and DoH it also
requires `carrier_tls: true`. These checks include fallback transports.

Set the field in both configuration files.

```json
{
  "vless_uuid_hex": "<UUID - accepts standard format with dashes or plain 32-char hex>"
}
```

Use the UUID generated for this deployment. Treat the file containing
it as a secret. Run both offline checks before starting either daemon.

---

## Hysteria2 QUIC carrier (alpha.2)

Hysteria2 uses UDP/QUIC. The Balanced profile enables it on the same
port number as the TCP listener. The client uses the endpoint supplied
in its invite. The offline checks cannot verify UDP connectivity.

Add to bridge config:

```json
{
  "hysteria2_enabled": true,
  "hysteria2_send_rate_mbps": 100
}
```

Add to client config:

```json
{
  "hysteria2_enabled": true,
  "hysteria2_send_rate_mbps": 50
}
```

An explicit `hysteria2_bind` overrides the UDP listener. Check the
[bridge settings](docs/configuration.md#carriers-bridge-side) before
changing it.

---

## DoH tunnel carrier (alpha.2)

The wizard leaves this carrier disabled when you leave the DoH domain
blank. If enabled, the paired client uses the supplied `doh_front_domain`.
The WebSocket setting alone does not enable DoH on the client.

---

## Metrics (optional)

```json
{
  "metrics_bind": "127.0.0.1:9100"
}
```

Read the Prometheus metrics with `curl http://127.0.0.1:9100/metrics`.

---

## Security notes for alpha operators

Keep `bridge_ed25519_sk_hex` private. Anyone with this key can sign false
probe, token-burn and distress events.

Each bridge reads `gossip_authorized_peer_pks` at startup and drops
events from unlisted keys. If events are missing, check that each peer
lists the other's public key. When rotating keys, update all peer
configurations together and restart the bridges.

Check the replay log path in the offline summary and verify that the
service account can write to it. With an empty `replay_log_path`, the
bridge keeps replay history in memory and loses it on restart.

Restrict `gossip_bind` to a management network, a VPN or a firewall
allowlist of peer IPs. Gossip events carry signatures, but the TCP
listener accepts unauthenticated connections. A flood can exhaust the
default `max_inbound_connections=64` limit. The bridge logs a warning at
startup for a public bind unless `gossip_bind_public_ok` is set to `true`.

---

## Known alpha limitations

- There are no Tor hidden-service endpoints.
- The metrics endpoint lacks distress and liveness dashboards.
- `MultiEntryPool` chooses entries by recent latency. Cohort distress
  signals have no effect on the weights.
- Hysteria2 uses a self-signed TLS certificate by default. The client skips
  certificate verification and authenticates the bridge in the Noise
  session. To supply a certificate and key, set `hysteria2_cert_der_path`
  and `hysteria2_key_der_path`.

---

## Reporting issues

Use the project issue tracker. Describe which events you expected and
which appeared in the log. Include only the relevant settings and log
lines. Remove credentials, invites, addresses, hostnames, private paths,
admin URLs and all `_sk_` values before posting.
