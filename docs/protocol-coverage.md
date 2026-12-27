# Protocol fixture coverage

The [public inventory](protocol-map.md) names a component and its settings.
This index points a reviewer to the crate responsible for a specific local
contract, a working case and a refusal or fallback case. It tracks all 39
entries, including the 25 with no discovery bit. Two bits are retired.

## Reading the index

- **Integrated** means a component is wired into a client or bridge path.
  The evidence column narrows each claim to what the listed cases check.
- **Adapter** means library and bridge support with no dedicated standard
  client mode. **Test** marks a deliberate test configuration.
- **Reserved** covers only the discovery registry. The old bits remain
  assigned and cannot be selected as carriers. No runtime platform is claimed.
- **Experimental** is available for separately gated components. The
  optional signing build reports a capability outside these 39 entries.

**L**, **M** and **W** refer to Linux, macOS and Windows desktop or server
builds in the [platform matrix](building.md). They give the target scope
for review. Native execution on each target, driver installation, service
reachability and cross-release behaviour each need independent evidence.
The index makes no mobile, release stability or third-party compatibility
claim.

Follow a fixture link to its source file. Its title gives the test function.
**Both** indicates one function contains the positive and negative cases.
The [machine-readable index](../.github/fixtures/protocol-coverage.json)
stores each reference as a crate-relative path followed by `#` and a Rust
function name. The owner is the first review point for the named cases,
even where the component spans other crates.

<!-- coverage:start -->
| Registry entry | Level | Target | Review crate | Fixtures | Evidence boundary |
|---|---|---|---|---|---|
| `reality-v2` | integrated | L M W | [mirage-transport-reality](../crates/transport-reality/Cargo.toml) | [Accept](../crates/transport-reality/src/carrier.rs "pinned_tls_identity_mimicry_roundtrip") / [Reject](../crates/transport-reality/src/carrier.rs "pinned_tls_wrong_override_pubkey_fails") | Local pinned identity and mismatched override. |
| `quic-masque` | integrated | L M W | [mirage-transport-masque](../crates/transport-masque/Cargo.toml) | [Accept](../crates/transport-masque/src/h3.rs "h3_roundtrip_large_payload") / [Reject](../crates/transport-masque/src/h3.rs "h3_benign_probe_gets_404") | HTTP/3 payload exchange and an unsupported request. |
| `webrtc` | integrated | L M W | [mirage-transport-webrtc](../crates/transport-webrtc/Cargo.toml) | [Accept](../crates/transport-webrtc/src/imp.rs "loopback_data_channel_tunnels_bytes_both_ways") / [Reject](../crates/transport-webrtc/src/lib.rs "dial_without_signaling_is_an_explicit_error") | Loopback data channel and absent signalling. |
| `shadowsocks-2022` | integrated | L M W | [mirage-transport-shadowsocks](../crates/transport-shadowsocks/Cargo.toml) | [Accept](../crates/transport-shadowsocks/src/lib.rs "full_handshake_roundtrip") / [Reject](../crates/transport-shadowsocks/src/lib.rs "auth_fail_wrong_psk") | Carrier handshake and an incorrect shared key. |
| `doh-tunnel` | integrated | L M W | [mirage-transport-doh](../crates/transport-doh/Cargo.toml) | [Accept](../crates/transport-doh/src/lib.rs "doh_auth_frame_valid") / [Reject](../crates/transport-doh/src/lib.rs "doh_wrong_pk_rejected") | HTTP request authentication only. |
| `obfs-tcp` | adapter | L M W | [mirage-transport-obfs](../crates/transport-obfs/Cargo.toml) | [Accept](../crates/transport-obfs/src/lib.rs "server_authenticate_accepts_valid_auth") / [Reject](../crates/transport-obfs/src/lib.rs "server_authenticate_rejects_garbage") | Bridge and library only. The standard client has no dial mode. |
| `obfs4` | reserved | — | [mirage-discovery](../crates/discovery/Cargo.toml) | [Reserved](../crates/discovery/src/protocol.rs "map_covers_every_bit_once_in_wire_order") | Bit 6 remains reserved and excluded from carrier routing. |
| `ws-tunnel` | integrated | L M W | [mirage-transport-ws](../crates/transport-ws/Cargo.toml) | [Accept](../crates/transport-ws/src/lib.rs "real_client_path_completes_handshake") / [Reject](../crates/transport-ws/src/lib.rs "client_rejects_wrong_accept") | Client handshake and invalid accept value. |
| `hysteria2` | integrated | L M W | [mirage-transport-hysteria2](../crates/transport-hysteria2/Cargo.toml) | [Accept](../crates/transport-hysteria2/src/lib.rs "hysteria2_client_server_roundtrip") / [Reject](../crates/transport-hysteria2/src/lib.rs "hysteria2_wrong_knock_rejected") | Paired transport and wrong opening value. |
| `vless` | integrated | L M W | [mirage-transport-vless](../crates/transport-vless/Cargo.toml) | [Accept](../crates/transport-vless/src/lib.rs "vless_header_round_trip") / [Reject](../crates/transport-vless/src/lib.rs "vless_rejects_wrong_uuid") | Header encoding and UUID validation. |
| `meek` | integrated | L M W | [mirage-transport-meek](../crates/transport-meek/Cargo.toml) | [Accept](../crates/transport-meek/src/lib.rs "multconn_new_session_accepted") / [Reject](../crates/transport-meek/src/lib.rs "multconn_wrong_pk_rejected") | Session admission and wrong key. |
| `circuit-relay` | integrated | L M W | [mirage-bridge](../crates/bridge/Cargo.toml) | [Accept](../crates/bridge/tests/two_bridge_relay_e2e.rs "two_bridge_circuit_data_round_trip") / [Reject](../crates/bridge/src/circuit_executor.rs "relay_disabled_executor_errors_on_open_next_hop") | Two local bridge sessions and a disabled relay. |
| `hls` | reserved | — | [mirage-discovery](../crates/discovery/Cargo.toml) | [Reserved](../crates/discovery/src/protocol.rs "map_covers_every_bit_once_in_wire_order") | Bit 12 remains reserved and excluded from carrier routing. |
| `proteus-required` | integrated | L M W | [mirage-transport-reality](../crates/transport-reality/Cargo.toml) | [Accept](../crates/transport-reality/src/paced.rs "paced_download_bulk_roundtrips_exactly") / [Reject](../crates/transport-reality/src/paced.rs "parser_rejects_every_truncated_frame_including_missing_pad") | Paced stream data and incomplete input. Carrier coverage varies. |
| `dnstt` | integrated | L M W | [mirage-transport-dnstt](../crates/transport-dnstt/Cargo.toml) | [Accept](../crates/transport-dnstt/src/transport.rs "carrier_roundtrip_over_udp") / [Reject](../crates/transport-dnstt/src/arq.rs "query_name_rejects_wrong_domain") | Local UDP exchange and a mismatched domain. |
| `raw` | test | L M W | [mirage-client](../crates/client/Cargo.toml) | [Both](../crates/client/src/lib.rs "carrier_tls_does_not_protect_vless_on_raw_tcp_or_dns") | Explicit test configuration allowed without VLESS and rejected with it. |
| `session` | integrated | L M W | [mirage-session](../crates/session/Cargo.toml) | [Accept](../crates/session/src/tunnel.rs "connect_accept_full_roundtrip") / [Reject](../crates/session/src/handshake.rs "both_peers_require_the_exact_session_wire_version") | Paired session and incompatible wire versions. |
| `carrier-tls` | integrated | L M W | [mirage-client](../crates/client/Cargo.toml) | [Accept](../crates/client/src/lib.rs "carrier_tls_roundtrips_through_carrier_conn") / [Reject](../crates/client/src/lib.rs "preflight_protects_vless_on_each_http_carrier") | TLS stream and offline HTTP carrier policy. |
| `listener-mux` | integrated | L M W | [mirage-transport-mux](../crates/transport-mux/Cargo.toml) | [Accept](../crates/transport-mux/tests/mux_integration.rs "obfs_auth_routed_correctly") / [Reject](../crates/transport-mux/tests/mux_integration.rs "obfs_garbage_falls_through") | Listener dispatch and fallback for unrecognised input. |
| `padding` | integrated | L M W | [mirage-transport-pad](../crates/transport-pad/Cargo.toml) | [Accept](../crates/transport-pad/src/lib.rs "pad_round_trip") / [Reject](../crates/transport-pad/src/lib.rs "pad_reader_rejects_truncated_default_frame") | Default padded stream and truncated non-CBR frame. |
| `stream-mux` | integrated | L M W | [mirage-mux](../crates/mux/Cargo.toml) | [Accept](../crates/mux/src/conn.rs "open_echo_roundtrip") / [Reject](../crates/mux/src/frame.rs "stream_id_zero_rejected") | Stream exchange and reserved stream identifier. |
| `cbr-padding` | integrated | L M W | [mirage-transport-pad](../crates/transport-pad/Cargo.toml) | [Accept](../crates/transport-pad/src/lib.rs "pad_cbr_round_trip") / [Reject](../crates/transport-pad/src/lib.rs "pad_reader_rejects_oversized_payload_len_cbr") | Fixed-size frame exchange and oversized payload length. |
| `token-refresh` | integrated | L M W | [mirage-discovery](../crates/discovery/Cargo.toml) | [Accept](../crates/discovery/src/refresh.rs "request_roundtrip") / [Reject](../crates/discovery/src/refresh.rs "request_rejects_zero_and_over_cap") | Refresh request codec and count bounds. |
| `invite-claim` | integrated | L M W | [mirage-discovery](../crates/discovery/Cargo.toml) | [Accept](../crates/discovery/src/claim_client.rs "happy_path_with_tokens") / [Reject](../crates/discovery/src/claim_client.rs "token_pin_mismatch_rejected_at_client") | Claim response and a mismatched token pin. |
| `derived-ports` | integrated | L M W | [mirage-discovery](../crates/discovery/Cargo.toml) | [Accept](../crates/discovery/src/derive.rs "derive_port_in_range") / [Reject](../crates/discovery/src/derive.rs "derive_port_rejects_zero_range") | Range boundaries in the shared port calculation. |
| `onion-rendezvous` | integrated | L M W | [mirage-bridge](../crates/bridge/Cargo.toml) | [Accept](../crates/bridge/src/session_task.rs "a_rendezvous_crosses_two_session_tasks") / [Reject](../crates/bridge/src/rendezvous_router.rs "a_backlogged_peer_fails_instead_of_stalling_the_router") | Session task pairing and a blocked peer. |
| `invite` | integrated | L M W | [mirage-discovery](../crates/discovery/Cargo.toml) | [Accept](../crates/discovery/src/invite.rs "roundtrip_text") / [Reject](../crates/discovery/src/invite.rs "rejects_unsupported_version") | Text encoding and unsupported document version. |
| `static-bridge` | integrated | L M W | [mirage-client](../crates/client/Cargo.toml) | [Accept](../crates/client/src/lib.rs "offline_pool_needs_no_runtime_and_leaves_state_untouched") / [Reject](../crates/client/src/lib.rs "invalid_credentials_only_identify_the_field") | Static pool construction and invalid credential decoding. |
| `cohort` | integrated | L M W | [mirage-discovery](../crates/discovery/Cargo.toml) | [Accept](../crates/discovery/src/cohort_client.rs "happy_path_multi_announcement") / [Reject](../crates/discovery/src/cohort_client.rs "bad_signature_rejected_at_client") | Client announcement handling. Bridge file loading remains separate. |
| `nostr` | integrated | L M W | [mirage-discovery-nostr](../crates/discovery-nostr/Cargo.toml) | [Accept](../crates/discovery-nostr/src/wrap.rs "build_then_unpack_roundtrip") / [Reject](../crates/discovery-nostr/src/wrap.rs "unpack_rejects_wrong_kind") | Event wrapping and unsupported kind. |
| `dns-txt` | integrated | L M W | [mirage-discovery-dns-txt](../crates/discovery-dns-txt/Cargo.toml) | [Accept](../crates/discovery-dns-txt/src/chunk.rs "roundtrip_multi_chunk") / [Reject](../crates/discovery-dns-txt/src/chunk.rs "bad_base64_rejected") | TXT chunks and invalid encoding. |
| `dht` | integrated | L M W | [mirage-discovery-dht](../crates/discovery-dht/Cargo.toml) | [Accept](../crates/discovery-dht/src/lib.rs "publish_then_fetch_roundtrip") / [Reject](../crates/discovery-dht/src/lib.rs "publish_rejected_over_mirage_size") | Mock store and publication size boundary. |
| `socks5` | integrated | L M W | [mirage-socks5](../crates/socks5/Cargo.toml) | [Accept](../crates/socks5/src/server.rs "connect_to_ipv4_literal_echo") / [Reject](../crates/socks5/src/server.rs "rejects_wrong_version") | Local echo and wrong SOCKS version. |
| `tun` | integrated | L M W | [mirage-tun](../crates/tun/Cargo.toml) | [Accept](../crates/tun/src/device.rs "memory_tun_roundtrips_inject_and_capture") / [Reject](../crates/tun/src/device.rs "memory_tun_rejects_oversize") | In-memory packet exchange only. Native drivers and route changes need separate tests. |
| `admin` | integrated | L M W | [mirage-bridge](../crates/bridge/Cargo.toml) | [Accept](../crates/bridge/src/admin.rs "server_enforces_auth_and_host_and_serves_status") / [Reject](../crates/bridge/src/admin.rs "write_rejects_invalid_config") | Administrative status and invalid settings. |
| `management` | integrated | L M W | [mirage-client](../crates/client/Cargo.toml) | [Accept](../crates/client/src/status.rs "supports_legacy_and_current_status_without_private_strings") / [Reject](../crates/client/src/status.rs "rejects_future_versions_duplicates_and_malformed_counters") | CLI support snapshots and incompatible status data. |
| `metrics` | integrated | L M W | [mirage-bridge](../crates/bridge/Cargo.toml) | [Accept](../crates/bridge/src/metrics.rs "http_responder_serves_metrics") / [Reject](../crates/bridge/src/metrics.rs "http_responder_405s_non_get") | Metric response and rejected HTTP method. |
| `gossip` | integrated | L M W | [mirage-discovery](../crates/discovery/Cargo.toml) | [Accept](../crates/discovery/src/cohort_gossip_tcp.rs "tcp_gossip_propagates_event_across_two_peers") / [Reject](../crates/discovery/src/cohort_gossip_tcp.rs "tcp_gossip_refuses_to_publish_unauthorized") | Two local peers and unauthorised publication. |
| `diagnostics` | integrated | L M W | [mirage-bridge](../crates/bridge/Cargo.toml) | [Both](../crates/bridge/src/main.rs "admin_and_offline_checks_reject_invalid_listener_settings") | Offline upstream setting validation only. No live doctor checks. |
<!-- coverage:end -->

## Checking a change

Run from the workspace root. The first two commands require Node and the
source tree only. The final command reads the two already-built debug
binaries. Use `--release` for an optimised pair. Both commands honour
`CARGO_TARGET_DIR` and use the local offline inventory command.

```sh
node .github/scripts/check_protocol_map.mjs --fixtures-only
node --test .github/scripts/test_protocol_map.mjs
node .github/scripts/check_protocol_map.mjs
```

The source check verifies the declared owner, both non-ignored Rust test
declarations for active entries, the reservation tests and the documentation.
The binary check additionally compares both emitted maps, including their
build features, and checks every entry name, kind, bit and both masks
against the index. Keep the two builds on the same feature set.

When a name or test changes, update the JSON index. Use
`node .github/scripts/check_protocol_map.mjs --print-table` to reproduce
the table between the coverage markers. Review what the tests assert.
A matching declaration alone cannot establish that a test runs, passes
or still exercises the intended behaviour.

For example, to exercise the non-CBR truncation fixture directly, run
`cargo test --locked -p mirage-transport-pad --lib pad_reader_rejects_truncated_default_frame`
and check that the runner reports one executed test. For a reference under
`tests/`, replace `--lib` with `--test` and the filename stem.
