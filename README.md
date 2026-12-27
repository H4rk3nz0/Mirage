<p align="center">
  <img src="assets/mirage-banner.svg" alt="Mirage" width="640">
</p>

<p align="center">
  <a href="docs/getting-started.md">Getting started</a> ·
  <a href="docs/operators.md">Run a bridge</a> ·
  <a href="docs/features.md">Features</a> ·
  <a href="docs/security-model.md">Security model</a>
</p>

# Mirage

[Engineering roadmap](docs/development-plan.md) · [Workspace map](docs/workspace-map.md) · [Release inventory](docs/release-inventory.md)

Mirage is a self-hosted proxy. The client takes traffic from SOCKS5 or a
TUN interface and sends it through an encrypted session to a bridge.
The exit bridge connects to the destination. Operators can choose from
several carriers to suit the network.

Mirage is in alpha. Wire formats and configuration can change. Tests have
yet to establish whether observers can distinguish Mirage traffic from a
real service under the same conditions. Read the [security model](docs/security-model.md)
before using Mirage on a hostile network.

## Quick start

Install a [release archive](../../releases) or [build from source](#releases-and-development).
Ask the bridge operator for a private `client.json` or an invite and the
matching connection settings. Both the file and the invite grant access.
Keep them private.

If the operator supplies an invite for a Reality bridge with default settings,
create `client.json` and replace both placeholders with the supplied values.

```json
{
  "local_bind": "127.0.0.1:1080",
  "invite": "mirage://...",
  "reality_enabled": true,
  "reality_sni": "hostname-from-operator.example"
}
```

```sh
mirage-client client.json --check-config
mirage-client client.json
```

Point applications at `socks5h://127.0.0.1:1080` so hostname resolution goes
through the bridge. For example:

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

Run `mirage-client-gui` to select the file or enter an invite and Reality SNI.
Use the file for other carriers or custom settings. TUN mode is available for
device routing; its DNS and platform limits are described in the
[client guide](docs/getting-started.md#4-whole-device-vpn-optional).

To run a bridge, you need a reachable address and port. Choose **New
deployment** in the setup wizard. It stores the invite in `client.json` and
keeps the bridge keys in `bridge.json`. Share only the client file through a
private channel. **Bridge only** writes the invite to a separate private
file, by default `invite.txt`. Neither summary prints the invite.

```sh
mirage-setup
mirage-bridge bridge.json --check-config
mirage-client client.json --check-config
mirage-bridge bridge.json
```

The optional admin UI (`mirage-bridge bridge.json --admin-ui`) stores its
one-run access URL in a private file. Manual runs place it beside the config;
the generated systemd service uses its state directory. The URL is not printed
to service logs. See the [operator instructions](docs/operators.md#8-admin-web-ui-optional).

The [client guide](docs/getting-started.md) covers GUI, TUN, and troubleshooting.
The [operator guide](docs/operators.md) covers service installation, access,
rotation, and multi-hop deployments. See the [protocol map](docs/protocol-map.md)
for carrier requirements and the limits of configuration checks.

The v1 session uses Noise XX and ML-KEM-768. For deployment files, the
[post-quantum signing preview](docs/post-quantum.md) adds a separate
Ed25519 and ML-DSA-65 check. It is disabled in standard builds.

## How the stack fits together

The carrier determines what the opening exchange looks like. Once the
connection starts, optional Proteus pacing controls record sizes, direction
and timing. A match at either stage tells us little about the full flow.

```text
application -> SOCKS5 / TUN -> Mirage client -> carrier -> bridge -> destination
                                     |                     |
                              encrypted session      optional relay circuit
```

The session authenticates the bridge and protects payloads independently
of the carrier. Discovery lets invited clients find a bridge after its
address changes. A circuit can cross up to three bridges. Separate
operators limit what each sees only when the circuit uses multiple hops.
If no other peer qualifies, the entry bridge can also serve as the exit.

| Layer | Role |
|---|---|
| Ingress | Local SOCKS5 proxy or a TUN interface for device traffic. |
| Session | Noise-XX with ML-KEM-768, authenticated frames, and capability-token access. |
| Carrier | Network transport for the session. Clients can configure several for failover. |
| Discovery | Invite-gated bridge updates through Nostr, DNS TXT, or the DHT. |
| Circuit | Optional onion routing through up to three bridges. |

The [protocol map](docs/protocol-map.md) lists which components support
each carrier and framing option.

| Carrier | Wire transport | Main constraint |
|---|---|---|
| Reality-style | TLS-like TCP; unauthorized probes are forwarded to a cover site | Probe timing and lifecycle can differ from the cover site. |
| Hysteria2 | QUIC over UDP | Requires a usable UDP path; obfuscation changes its wire appearance. |
| MASQUE | HTTP/3 over QUIC | Requires UDP and a suitable HTTP/3 deployment. |
| WebRTC | DTLS/SCTP data channel | Requires signaling and ICE; a data channel is not a video call. |
| WebSocket | HTTP upgrade over TCP | Visible HTTP and TLS details must fit the hosting setup. |
| meek | HTTP polling | Cleartext by default. Outer TLS requires `carrier_tls`. |
| Shadowsocks-2022 | Proxy protocol framing | Traffic volume and timing can reflect demand. |
| VLESS | UUID header on a compatible carrier | Requires an encrypted outer transport. |
| DoH | HTTP polling with DNS headers | Cleartext by default. Outer TLS requires `carrier_tls`. |
| dnstt | DNS queries | Lower throughput and higher overhead. |
| obfs-tcp | Opaque TCP | Library and bridge support only. Raw ciphertext can be blocked by entropy filters. |

See [features](docs/features.md) for enablement and [configuration](docs/configuration.md)
for the settings. [Internals](docs/internals.md) covers the session and wire
formats.

## Proteus traffic shaping

Proteus is an optional layer that records traffic from a cover workload and
replays its record sizes, directions, and timing. Each scheduled record is sent
whether or not application data is waiting; data replaces padding inside that
record. The schedule is chosen without consulting the application's momentary
demand. Enable it on both the client and bridge; a framing mismatch prevents
the session from working:

```json
{ "proteus": true }
```

Each side can source and refresh its cover library automatically. A custom
library can be recorded with `mirage-cover-record` and selected with
`proteus_profile`; pinning a profile disables automatic sourcing. The profile
must match the claimed cover host. See [cover sources](tools/cover-sources/README.md).
Proteus does not pace every carrier; check the [carrier
list](docs/proteus.md#which-carriers-actually-wear-it).

Cover traffic runs for the lifetime of a session, including idle periods. The
usable user rate cannot exceed the cover's replaceable bytes after framing and
loss. The configured GB/day figure expresses a continuous rate as a 24-hour
equivalent; traffic is incurred only while connected.

| Cover budget | Approximate wire-rate ceiling |
|---|---:|
| 2.5 GB/day (default) | 0.23 Mbit/s |
| 6 GB/day | 0.56 Mbit/s |

```json
{ "proteus": true, "proteus_max_gb_day": 40 }
```

A higher budget can admit faster cover, but it cannot remove the cover-rate
bound. Browser-like cover offers short gaps at modest rates. Segmented video
can offer more bytes but has shown multi-second gaps, so it may stall an
interactive stream. A high-rate video path has not been validated end to end.
The [cover scheduling analysis](docs/cover-scheduling.md) explains why both
the cumulative service rate and gap structure matter. The measurements there
are provisional because the original capture tool omitted long-lived flows.

With Proteus off, the connection avoids cover bandwidth and pacing delays.
Traffic then follows application demand more closely. The client setting
`"paranoid": true` enables Proteus along with other restrictions. The
bridge needs matching settings. See [Proteus](docs/proteus.md) for
carrier coverage and measurements.

## Security and evidence

An invite controls access to a bridge. Observers may still identify
connections or correlate traffic across the network.

| Observation | Current limit |
|---|---|
| Active probing | Forwarded Reality probes can differ from the cover site's response timing and connection lifecycle. |
| Passive flow analysis | Proteus uses a finite trace library; repetitions and measured timing residuals remain. No matched real-origin versus tunnel result establishes indistinguishability. |
| First-payload entropy | The optional printable preamble addresses one published TCP heuristic. It does not turn an opaque carrier into native TLS or QUIC. |
| Bridge trust | A single exit bridge sees destinations. Separate operators and a multi-hop circuit reduce what one operator can correlate. |
| End-to-end observation | An observer watching both ends can correlate volume and timing. |
| Device routing | TUN behavior depends on OS routes and DNS configuration; the client does not cover every platform leak path. |

Earlier cover-class captures omitted long-lived connections. Their corrected
numbers remain provisional; the [measurement notes](docs/measurement-methodology.md)
and [security model](docs/security-model.md) explain the evidence and open
problems. Report a concrete security weakness using the process in the
[security model](docs/security-model.md#reporting-a-weakness).

The [successor study](docs/proteus-successor-study.md) develops native video
playback and download carriers with exact content restoration, allocation at
body-chunk commitment, and cache selection for usable deadline service. It
includes the earlier [cover-native proposal](docs/cover-native-proposal.md),
mathematical limits, source review, and experiments. No successor transport or
claimed performance improvement has been validated.

## Releases and development

The [releases page](../../releases) carries archives for Linux, macOS, and
Windows. Check [building and platforms](docs/building.md) for the target matrix,
mobile status, and Nix builds. Save the archive and `SHA256SUMS.txt` in the
same directory. Run both checks there before opening the archive.

```sh
sha256sum --check --ignore-missing SHA256SUMS.txt
gh attestation verify <archive> --owner <ORG>
```

Replace `<archive>` with the downloaded filename and `<ORG>` with the owner
of the release repository. Check that the output shows `OK` for that exact
archive and that attestation verification succeeds.

Build from source with the toolchain in [rust-toolchain.toml](rust-toolchain.toml):

```sh
cargo build --release --workspace
```

The workspace build includes the carriers, GUI and TUN support.
Run these checks before submitting a change.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo test --locked --workspace --all-targets
cargo audit --deny warnings
```

CI pins `cargo-audit` to version `0.22.1` and fails on advisories outside
the [reviewed exceptions](.cargo/audit.toml). CI also checks release workflows.
Releases require a tag matching the workspace version, using
`vMAJOR.MINOR.PATCH` or `vMAJOR.MINOR.PATCH-alpha.N` (likewise `beta` or `rc`).
Set `[workspace.package].version` in `Cargo.toml`, run `cargo update --workspace`
to refresh `Cargo.lock`, and move the release notes from `Unreleased` to a
matching `CHANGELOG.md` heading. Commit those files before creating the tag.
The release workflow reads the version at the tagged commit; a later commit to
`main` cannot repair a tag on an older commit.

The [documentation index](docs/) links to the configuration reference,
internals, platform notes, measurements, and operator procedures.

## License

AGPL-3.0-or-later. See [LICENSE](LICENSE).
