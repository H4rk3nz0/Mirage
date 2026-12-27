# Configuration

Mirage uses a single JSON file per role, one for the **client** and one for
the **bridge**. The standard build selects carriers and discovery channels
at runtime. [Experimental file signatures](post-quantum.md) require a build
with the `experimental-pq` feature.

Supply one file, either as a positional path or with `--config <path>`.
Unknown or repeated options and competing config paths are errors.
`mirage-setup` can generate both files. Keep them private. The bridge
file contains private keys and the client file contains a bearer invite.
In **Bridge only** mode the wizard writes a separate private invite file.

### Check before starting

```sh
mirage-client --config client.json --check-config
mirage-bridge bridge.json --check-config
```

The offline check skips port binding, discovery, network detection and
state-file updates. Review the listener scopes and compare padding, stream
multiplexing and Proteus on both sides. The bridge also reports replay
storage and log privacy settings.

### Compare a pair without exchanging private files

Run each command on the machine that already holds the corresponding config.
Save each report to a new file. Use UTF-8, including in PowerShell 7 or later.

```sh
mirage-client --config client.json --check-config --json > client.report
mirage-bridge --config bridge.json --check-config --json > bridge.report
```

Only exchange the two small reports with the other operator. From a source
checkout with Python 3.11 or later, compare them locally.

```sh
python3 tools/compare_preflight.py client.report bridge.report
```

Exit 0 means the reported padding, stream multiplexing and Proteus on/off
switches agree. Exit 1 lists every disagreement. Exit 2 means at least one
report could not be compared. Append `--json` to the comparison command for
machine output. Keep the reports private. They reveal the listener scope
and three settings even though they omit addresses, paths, invites and keys.

An example of a successful daemon report follows.

```json
{
  "schema_version": 1,
  "role": "client",
  "ok": true,
  "signature_verified": false,
  "summary": {
    "listener_scope": "loopback",
    "padding": false,
    "stream_mux": true,
    "proteus": false
  },
  "error": null
}
```

The primary listener scope is `loopback`, `wildcard`, `specific address` or
`hostname`. Hostnames stay unresolved. A signed config must still pass the same
verification as a normal launch. Only a fully accepted signed check sets
`signature_verified` to true. The JSON report itself is unsigned.

In JSON mode each daemon exits 0 for an accepted config and 2 for a rejection.
On rejection, `ok` and `signature_verified` are false, `summary` is null and
`error` identifies the stage. `arguments` means review the invocation,
`config` covers reading, signature policy and decoding, and `settings` covers
validation of the decoded configuration. Run the text check locally for more
detail. Automation should also treat missing output as an error.

The comparison covers the three configured framing switches. It cannot confirm
compatible carriers, matching credentials, environment overrides, available
resources or connectivity. Resolve disagreements with your operator before
changing either file.

### Preview a configuration migration

From the source checkout, run the [migration preview](../tools/preview_migration.py)
with Python 3.11 or later. Supply the role, the trusted directory containing
the matching daemon and the local configuration. Use the same working
directory as a normal launch so relative references resolve the same way.

```sh
python3 tools/preview_migration.py bridge ./target/release bridge.json
python3 tools/preview_migration.py client ./target/release client.json
```

The preview runs the selected daemon's offline JSON check. It can flag
one change today. The bridge ignores a non-null top-level `obfs_bind`.
The tool rejects repeated JSON keys, including nested assignments. It
prints fixed guidance and leaves the original bytes untouched. It does
not start a listener, create a replacement file or add a configuration
version field.

| Exit | Meaning | Action |
|---|---|---|
| 0 | Validation passed with no known migration to suggest. | Keep the original. This check does not review every unrecognised field. |
| 1 | Validation passed and a deprecated setting needs review. | Remove the named setting in a separate copy. Validate the copy before switching. Keep the original available for rollback. |
| 2 | The preview could not validate the input or confirm that the same bytes were checked. | Check the role, files and signature policy. Use the ordinary offline check if the platform is unsupported. |

**Signed configurations** require the same trusted public key and detached
signature as a normal signed launch. Omitting the option requests an unsigned
check. On Windows, use a daemon built with `experimental-pq`.

```sh
python3 tools/preview_migration.py bridge ./target/release bridge.json --signed-config deployment.pub bridge.sig
```

Changing any signed byte requires the operator to sign the new file.
Verify the new file and its own signature together before use. Keep the
old file and signature together for rollback. A failed signed check never
retries unsigned.

The preview accepts local regular files up to 16 MiB for JSON and 64 KiB
each for the public key and signature. Windows holds the files open for
shared reading. Linux supports unsigned previews using a sealed in-memory
copy and `/proc/self/fd`. The signed reader rejects those descriptor paths.
Other combinations refuse the preview. Use a trusted private directory
and avoid concurrent edits. The preview cannot freeze files referenced
inside the configuration.

### Live diagnostics

Both live checks try the local TCP port. An occupied port is a warning
because a running daemon may already own it.

- `mirage-client doctor client.json` tests bridge entries over TCP. It
  returns a failure status if none respond. Check individual results for
  partial failures. Success cannot establish a UDP path or a full session.
- `mirage-bridge bridge.json --doctor` contacts the configured Reality
  destinations when Reality is enabled. It skips the separate upstream
  test unless you set `doctor_upstream`. Any failed remote check returns
  a failure status.

Unlisted keys take their default. Booleans default to `false`, optional strings
to unset, and lists to empty unless noted.

---

## Client

### Connection

| Key | Default | Meaning |
|---|---|---|
| `local_bind` | Required in JSON | SOCKS5 listen address. The wizard and invite CLI use `127.0.0.1:1080`. Use `socks5h://` in apps so DNS resolves at the bridge. |
| `invite` | - | A single `mirage://...` invite. |
| `invites` | `[]` | Multiple invites (a cohort). The client pools all their bridges. |
| `handshake_timeout_secs` | `10` | Per-bridge handshake deadline. |
| `entry_failure_backoff_secs` | `30` | How long to skip a bridge after a failure, in seconds. |
| `success_state_path` | User state directory, if available | Stores per-network carrier history in `mirage/success-state.json` under `$XDG_STATE_HOME` or `$HOME/.local/state`. Set to `""` to disable persistence. |
| `circuit_relay` | `false` | Request multi-hop onion routing (bridge must allow it). |

### Carrier selection

Carriers are tried adaptively; enabling more gives the client more ways around a
block. Each is selected at runtime - nothing to recompile.

| Key | Default | Meaning |
|---|---|---|
| `reality_enabled` | `false` | Reality TLS-mimicry carrier. |
| `reality_sni` | - | Cover SNI the Reality handshake presents. |
| `reality_tls_fingerprint` | - | ClientHello fingerprint profile to imitate. |
| `carrier_tls`, `carrier_tls_sni` | - | Generic TLS carrier + its SNI. |
| `ws_enabled`, `ws_path` | `false`, `/` | WebSocket carrier and its request path. |
| `quic_obfs_password` | - | Shared password for QUIC (Hysteria2/H3) obfuscation. |
| `quic_obfs_disable` | `false` | Turn QUIC obfuscation off (must match the bridge). |
| `wu_evasion` | `false` | Add a printable preamble to high-entropy carriers (obfuscated QUIC + Shadowsocks-2022). It targets the first-TCP-payload heuristic measured by Wu et al.; the prefix length leaks through its first character, and its QUIC use has not been validated. A per-network posture; must match the bridge. See `allow_ss2022_outer`. |
| `dnstt_enabled`, `dnstt_domain`, `dnstt_resolver` | `false` | DNS-tunnel carrier, delegated zone and explicit resolver IP address and port. |
| `meek_front_domain`, `meek_path` | - | Domain-fronting (meek) front host and path. |
| `doh_front_domain` | - | DNS-over-HTTPS front domain. |
| `webrtc_signaling_host`, `webrtc_path`, `webrtc_ice_servers` | - | WebRTC signaling host, path and ICE servers. An empty list uses host candidates only, without a default STUN or TURN service. |
| `vless_uuid_hex` | - | Shared VLESS credential, sent before the encrypted Mirage session. Every selected carrier, including fallbacks, must protect the UUID. Raw TCP and dnstt are incompatible. WebSocket, meek and DoH require `carrier_tls`. |
| `allow_insecure_raw` | `false` | Permit the unauthenticated plain-TCP carrier (testing only). |

### Whole-device VPN (TUN)

See [getting-started section 4](getting-started.md#4-whole-device-vpn-optional)
for platform-specific privileges on Linux, macOS and Windows.

| Key | Default | Meaning |
|---|---|---|
| `tun_enabled` | `false` | Enable device-wide routing through TUN, including apps without SOCKS settings. |
| `tun_name` | `mirage0` | Interface name. |
| `tun_address` | `10.200.0.1` | Interface address. |
| `tun_netmask` | `255.255.255.0` | Interface netmask. |
| `tun_mtu` | `1400` | Interface MTU. |

### Discovery

| Key | Default | Meaning |
|---|---|---|
| `nostr_relays` | `[]` | Nostr relay URLs to fetch bridge announcements from. |
| `dns_discovery_apexes` | `[]` | DNS apexes carrying TXT-record announcements. |
| `dht_enabled` | `false` | Discover bridges over the BitTorrent mainline DHT. |
| `dht_bootstrap_addrs` | `[]` | When DHT discovery is enabled, an empty list uses public bootstrap nodes. |
| `discovery_interval_secs` | `300` | How often to re-fetch announcements. |

### Proteus (traffic shaping)

Proteus adds framing on supported carriers. Both ends must agree on
whether it is enabled.

When Proteus is enabled, `mirage-setup` asks separately about automatic
recording for each machine. The default answer is **No**, which requires
a local `proteus_profile` path on that machine. Automatic recording makes
direct HTTPS requests at runtime and exposes the machine's public IP to
the recording sources. Existing and manually written configurations
retain the behavior described below.

| Key | Default | Meaning |
|---|---|---|
| `proteus` | - | `true` selects replay shaping and allows automatic recording when `proteus_profile` is unset. The `lean` and `balanced` budgets cover 2.5 and 6 GB/day respectively, including padding. Explicit modes include `"replay"`, `"video"` and `"browse"`. See [Proteus](proteus.md). |
| `proteus_max_gb_day` | tier ceiling | Override the wire budget in GB/day (`40`) or use `"unlimited"` to remove the cost filter. User throughput remains below the available cover bytes after framing, loss, and idle slots. A larger budget can admit faster captures but does not establish that they match real traffic. See [Proteus](proteus.md). |
| `proteus_sources` | `global` | Automatic recording uses a named pack or a comma-separated list. The global pack includes Wikipedia and PeerTube. A custom list still permits fallback to global video sources, and recording may also contact the configured Reality host. Use a local `proteus_profile` to disable automatic recording. |
| `proteus_profile` | - | Pin a specific trace file or library directory instead. **Setting this turns auto-sourcing off**, and also turns off the bridge-library sync. |
| `proteus_profile_up` | - | Separate library for the UPSTREAM direction. Self-sourcing sets this to the dense `upstream` class automatically; if you pin `proteus_profile` by hand you should set this too, or the tunnel inherits a 20x-slower download. Note that pointing `proteus_profile` at a library ROOT pools the class subdirs for downstream but deliberately EXCLUDES `upstream/`, which is recorded dense to carry flow control and is the wrong shape to wear as downstream browsing. See [Proteus](proteus.md). |

Cost ceilings cap what an envelope costs to replay, by **rejecting a capture and recording a
different one** - every trace stays a real capture, so a budget changes which real flow gets
worn and never synthesises a cheaper-looking one. The same accept-or-re-record machinery
enforces the latency ceiling, the opening-silence check and the upstream-gap check; a
capture that fails any of them is replaced rather than repaired.

The auto-sourced library lands in `$MIRAGE_STATE_DIR/cover`, else `$XDG_STATE_HOME/mirage/cover`,
else `~/.local/state/mirage/cover`. Env equivalents: `MIRAGE_PROTEUS`,
`MIRAGE_PROTEUS_PROFILE`, `MIRAGE_PROTEUS_PROFILE_UP`.

`paranoid: true` turns Proteus on as part of the strong posture. Details, including
per-site target-conditioned replay and what a given envelope costs to replay
continuously: [cover sources](../tools/cover-sources/README.md).

### Privacy & cover traffic

| Key | Default | Meaning |
|---|---|---|
| `pad_enabled` | `true` | Frame padding. Match the bridge setting. Constant bitrate requires a frame size. |
| `pad_cbr_frame_bytes`, `pad_cbr_interval_ms` | -, `10` | Padding frame size and cadence. |
| `stream_mux_enabled` | `true` | Multiplex multiple flows over one carrier connection. Circuit relay disables this on the client. |
| `cover_destinations` | `[]` | Real hosts to fetch as decoy traffic when idle. |
| `cover_idle_secs`, `cover_interval_secs` | `60`, `30` | Idle threshold before cover starts and its cadence. |
| `cover_max_fraction` | `0.05` | Cap cover at this fraction of real traffic. |

---

## Bridge

### Listener & limits

| Key | Default | Meaning |
|---|---|---|
| `bind` | Required | TCP listen address including port. Use an IP literal for UDP listeners, for example `[::]:8443`. |
| `doctor_upstream` | Unset | Optional TCP destination for `--doctor` only. Supply an operator-approved `host:port` such as `operator.example:443`. No built-in upstream test target. |
| `max_concurrent_sessions` | `4096` | Positive limit on simultaneous sessions. |
| `pad_enabled`, `stream_mux_enabled` | `true`, `true` | Frame padding and stream multiplexing. Use matching client settings. |
| `handshake_timeout_secs` | `10` | Per-connection handshake deadline. |
| `replay_capacity` | - | Size of the token/handshake replay set. |
| `rate_limit_per_ip_per_minute`, `max_concurrent_per_ip`, `rate_limit_max_entries` | - | Per-IP rate limiting. |

### Exit policy (SSRF containment)

| Key | Default | Meaning |
|---|---|---|
| `allow_private_network_targets` | `false` | Permit proxying to RFC1918/CGNAT/ULA. Loud opt-in. |
| `allow_loopback_targets` | `false` | Permit proxying to loopback - **independent** of the above. |
| `anonymize_target_logs` | `true` | Redact destinations in bridge logs. |
| `anonymize_client_logs` | `true` | Replace client IPs with per-run labels. Events with the same label are linkable during that run. |

> Link-local, the cloud-metadata endpoint, and multicast are refused regardless
> of these flags.

### Carriers (bridge side)

| Key | Default | Meaning |
|---|---|---|
| `reality_enabled`, `reality_cover_addr(s)` | `false` | Reality carrier and the real cover site(s) it fronts. |
| `reality_tls_mode` | `ephemeral` | Reality TLS identity: `ephemeral` (a fresh self-signed cert per connection), `pinned` (serve `reality_tls_cert_der_path`, signed by `reality_tls_signing_sk_hex`), or `borrow` (auto-fetch the cover site's real leaf cert at startup for passive cert-comparison parity - still needs `reality_tls_signing_sk_hex`, and requires `reality_cover_addr(s)`). |
| `reality_tls_cert_der_path`, `reality_tls_signing_sk_hex` | - | Pinned-cert DER path and its Ed25519 signing key (required for `pinned`; `borrow` needs only the signing key). |
| `reality_probe_accept_legacy` | `false` | Accept pre-epoch-MAC probes (keep off unless mid-migration). |
| `hysteria2_enabled`, `hysteria2_bind` | `false` | Hysteria2 QUIC carrier and its UDP listener (defaults to the `bind` host:port). |
| `hysteria2_send_rate_mbps` | `100` | Advertised send rate (Mbps) the Hysteria2 congestion control paces to. |
| `hysteria2_hostname` | - | TLS front (SNI) the Hysteria2 listener presents. Set this to an HTTP/3 origin you serve. If empty, the bridge derives its own SAN from the static key. |
| `hysteria2_brutal` | `false` | Opt-in BRUTAL loss-immune congestion control. Leave OFF except on genuinely lossy/hostile links - a constant send rate is itself a behavioural tell. |
| `hysteria2_cert_der_path`, `hysteria2_key_der_path` | - | Serve a real leaf cert (DER) + PKCS#8 key (DER) instead of a self-signed one; set **both or neither**. Closes the self-signed-cert active-prober tell. |
| `obfs_enabled` | `false` | Enable the obfs-tcp carrier on the primary listener. |
| `obfs_bind` | Unset | Deprecated and ignored. See [Preview a configuration migration](#preview-a-configuration-migration). |
| `ws_enabled` | `false` | Accept the WebSocket carrier. |
| `quic_obfs_password`, `quic_obfs_secret_hex`, `quic_obfs_disable` | - | QUIC obfuscation credentials. `quic_obfs_secret_hex` also keys the anti-probe knock - set it, and it's embedded in invites automatically. |
| `wu_evasion` | `false` | Add the same experimental printable preamble on high-entropy carriers. For QUIC it must match the client; Shadowsocks is auto-detected per connection. This is not validated as native QUIC cover or a general entropy-DPI bypass. |
| `dnstt_enabled`, `dnstt_domain`, `dnstt_bind` | `false` | DNS-tunnel carrier. |
| `vless_uuid_hex` | - | VLESS credential. |
| `shadow_target`, `http_shadow_target` | `reality_cover_addr` | Where unauthenticated/probe traffic is transparently forwarded. Both default to `reality_cover_addr` verbatim. **Leave them alone unless you know why.** See below. |

#### Why the probe decoys default to the cover host

Both fields forward probe traffic somewhere; the question is where. The answer is
not "anywhere plausible", and it is not even "the right host on a sensible port" -
it is **`reality_cover_addr` exactly**. That is a measured result rather than a
preference, and both of the plausible-looking alternatives were tried and leak.

The test scores a single endpoint's probe classes *against each other*: send 17
TLS/HTTP-shaped probes, take each class's median latency, and ask whether they
form one cluster or two. A real web host forwards nothing, so every class costs
one round trip and the medians are unimodal. A bridge that answers some classes
locally and forwards the rest splits into a fast group and a slow group. The
split needs no reference capture of the genuine host, which is what makes it
worth defending against.

Against a live bridge:

| `http_shadow_target` | `http11` bytes | `http11` timing | gap stat G | p |
|---|---|---|---|---|
| unset | 0 vs 0 | 21.3 / 33.4 ms | 10.74 | 0.0002 |
| `example.com:80` | 406 vs 0 | 13.5 / 32.4 ms | 10.90 | 0.0002 |
| cover host `:80` | **173 vs 0** | 32.0 / 31.9 ms | 0.23 | 1.0 |
| **`reality_cover_addr`** (`:443`) | **0 vs 0** | **32.0 / 31.9 ms** | **0.47** | **0.9993** |

Row 2 is why "point it at a plaintext-HTTP server" - all the old startup warning
asked for - is not the fix. It moves the outlier from 21.3 ms to 13.5 ms and leaves
the endpoint exactly as separable. The observable was never "does this answer HTTP
plausibly"; it is **"does this cost what the cover host costs,"** and only a decoy
at the cover's own distance pays the right price.

Row 3 is why the **port** matters, and it is a tell this project introduced while
fixing the timing one. The cover's `:443` is a TLS port: it answers a plaintext GET
with silence and a FIN. Its `:80` answers with a real 301. So forwarding to `:80`
closed the timing partition and opened a **173-vs-0 byte channel** - the worse of the
two, because bytes are categorical and cost a prober a single probe rather than a
hundred.

Row 4 is the answer, and it is the same principle as the rest of the design:
**forward, do not emulate.** Send failed HTTP probes to the cover's own TLS port and
the genuine host produces both the silence and the round trip, because it is the
genuine host doing it.

The bridge now warns on a different host *and* on the right host at a different
port. Reproduce with `scripts/probe-suite/`; predictions and outcomes are recorded
before each run in `scripts/probe-suite/PREREGISTERED.md`.

#### Cover-host choice is a latency decision

A related measurement, from the same suite: a splice does not add cost, it
**relocates** cost out of the connect phase into the response phase, because its own
setup to the cover happens after the prober's connect has already returned.

    cover host : connect 17.84 + post-connect 14.11 = 31.95 ms
    bridge     : connect  0.09 + post-connect 31.89 = 31.98 ms

The bridge's post-connect cost equals the cover's *entire* cost to within 0.06 ms.
The size of that relocation is the **bridge-to-cover RTT**, so a bridge network-close
to its cover host is far harder to separate on timing than one far from it.

Prefer a `reality_cover_addr` that is close to the bridge. This is not yet checked at
startup, and the figures above come from a bridge on loopback - they are a lower
bound on a real deployment's gap, not a measurement of one.

**What this does not fix.** The cross-arm comparator (`compare.py`, which does need
a synchronised capture of the real host) still separates 9 of 17 classes on byte-level
and connection-lifecycle differences. Closing the partition removes the tell available
to a prober who knows only the bridge's address; it does not make the bridge
indistinguishable from the host it fronts.

The bridge takes the same `proteus` / `proteus_profile` / `proteus_profile_up` keys as the
client, with the same meanings - see [Proteus](#proteus-traffic-shaping). Both ends must
have it on.

### Multi-hop

| Key | Default | Meaning |
|---|---|---|
| `circuit_relay_enabled` | `false` | Act as a relay hop in onion circuits. |
| `relay_peers` | `[]` | Next-hop bridges this relay may extend to. |

### Discovery publishing & cohorts

Announcements are published by `mirage-publish` (which holds the operator key
only during its run). Related keys: `cohort_announcements_path`,
`cohort_reveal_cap_per_token`, `cohort_reveal_jitter`, `refresh_enabled`,
`refresh_per_root_cap`, `refresh_ttl_seconds`, `claim_enabled`, `claim_capacity`.

### Port-hopping

Port-hopping rotates the listen port every epoch from a shared salt, so a censor
who blocks one port loses it within an epoch. When enabled, the bridge listens on
the **current and next epoch's derived ports in addition to `bind`**, and clients
must hold a matching `port_hop` invite (mint one with `mirage-keygen
--port-base <N> --port-range <N>`).

| Key | Default | Meaning |
|---|---|---|
| `derived_port_base` | - (off) | Lower bound (>= 1024) of the derived-port range. Set with `derived_port_range` to enable. |
| `derived_port_range` | - | Width of the range. Typical `100`-`8192`; larger = more rotation entropy and more collateral cost to a censor blocking the whole range. |
| `derived_port_shared_salt_hex` | - | 32-byte hex salt shared with clients (carried by the `port_hop` invite / keygen JSON). **Required** - without it the feature stays disabled (the bridge warns and falls back to `bind` only). |
| `derived_port_bind_host` | host of `bind` | Bind host for the derived ports. Rarely overridden. |

### Metrics, gossip, durability

`metrics_bind` exposes Prometheus metrics (keep it on loopback). `gossip_*` lets a
fleet of bridges share probe intelligence. Replay/claim durability is controlled
by `replay_log_path` / `claim_log_path` and their `_fsync` toggles.
An omitted `replay_log_path` uses a file in the bridge's state directory
when available. Without a state directory, or with an explicit `""`, replay
protection is in memory and resets on restart.

### Admin web UI

An optional local web UI to view live counters, edit this config, and restart the
service - see [operators.md section 8](operators.md#8-admin-web-ui-optional). Enable it
with the `--admin-ui` flag or these keys:

| Key | Default | Meaning |
|---|---|---|
| `admin_bind` | - (off) | `host:port` for the admin UI. Keep it on loopback because it can edit bridge config, including secrets. An explicit public bind is allowed with a warning but still requires a loopback `Host` header. `--admin-ui [addr]` enables it and overrides this value. |
| `admin_service` | `mirage-bridge` | systemd unit the UI's **Restart** button targets. |

---

Secrets (`*_sk_hex`, `*_secret_hex`, `ss2022_psk_hex`, the `invite`) are
sensitive. On Unix, `mirage-setup` and `mirage-keygen` set config file
permissions to `0600`. On Windows, use a private folder with restricted
access. The tools prepare all requested files first and replace each file
atomically. If a later replacement fails, check the reported paths before
retrying. The whole batch cannot be rolled back automatically. Never commit
these files.
