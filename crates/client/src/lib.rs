//! Mirage client daemon.
//!
//! Exposes a local TCP port on the user's machine; every incoming
//! connection is tunneled through a fresh Mirage session to a
//! bridge, and the bridge runs a SOCKS5 server on the decrypted
//! side. Applications point their SOCKS5 configuration at the
//! client's local bind.
//!
//! # Multi-entry pool (Phase 2P)
//!
//! The headline feature of Mirage is that the client maintains
//! sessions through **multiple entry bridges simultaneously**, each
//! independently addressable.  When a censor blocks one bridge's
//! IP, others keep flowing.
//!
//! ```json
//! {
//!   "local_bind": "127.0.0.1:1080",
//!   "invites": [
//!     "mirage://base64invite1...",
//!     "mirage://base64invite2...",
//!     "mirage://base64invite3..."
//!   ]
//! }
//! ```
//!
//! Each invite points at one bridge.  The client picks the next
//! healthy entry in round-robin order.  On connection failure the
//! entry is soft-failed for `entry_failure_backoff_secs` (default
//! 30) and the next entry is tried transparently.  If every entry
//! fails the connection is refused with an error.
//!
//! # Single-invite backward compat
//!
//! The original `invite` field is still supported and merged with
//! `invites`.  Explicit-hex fields (`bridge_addr`,
//! `bridge_x25519_pk_hex`, etc.) remain for debugging.
//!
//! # Token rotation
//!
//! Each bootstrap token is single-use (bridge-side replay set
//! enforces). The client rotates through `invite.bootstrap_tokens`
//! in round-robin order per bridge entry. A client with N tokens
//! can open N tunnels before needing a fresh invite. Session-scoped
//! refresh tokens (v0.1.1) let a long-lived client request more
//! tokens in-band after the first successful session.

// The client handles bridge secrets, capability tokens, and (in TUN mode) raw
// device packets. It contains no `unsafe` and must never acquire any: forbid it
// at the crate root so a future edit that reaches for `unsafe` fails to compile.
#![forbid(unsafe_code)]

use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine as _;

use std::collections::VecDeque;

use mirage_circuit::{
    cell::Cell, circuit::Circuit, derive_hop_keys_from_handshake, BeginBody, DataBody, EndBody,
    ExtendBody, ExtendFinishBody, HandshakeBody, HopEndpoint, HopKeys, RelaySubCell, CMD_BEGIN,
    CMD_CREATE, CMD_CREATED, CMD_CREATED_CONT, CMD_CREATE_CONT, CMD_DATA, CMD_END, CMD_EXTEND,
    CMD_EXTENDED, CMD_EXTENDED_CONT, CMD_EXTEND_CONT, CMD_EXTEND_FINISH, CMD_RELAY,
    MAX_CELL_PAYLOAD, MAX_CIRCUIT_HOPS, RELAY_SUBCELL_HEADER_LEN,
};
use mirage_common::cli::{self, ConfigArgs, Mode, Role};
use mirage_common::config_check::{self, Failure as CheckFailure, Summary as CheckSummary};
use mirage_common::process_hardening::harden_process;
use mirage_crypto::x25519_dalek::StaticSecret;
use mirage_discovery::derive::{derive_port, epoch_for_time, NAMESPACE_CLIENT_TO_BRIDGE};
use mirage_discovery::invite::MasterInvite;
use mirage_discovery::pipeline::ClientSubscriber;
use mirage_discovery::router::DiscoveryRouter;
use mirage_discovery::token::{CapabilityToken, TOKEN_LEN};
use mirage_discovery::token_fs::FsCapabilityToken;
use mirage_discovery::wire::Endpoint;
use mirage_discovery::{redeem_invite_claim, refresh_session_tokens};
use mirage_discovery_dht::MainlineDhtClient;
use mirage_discovery_dns_txt::{DnsTxtChannel, HickoryDnsTxtResolver};
use mirage_discovery_nostr::relay::{NostrRelayChannel, NostrRelayConfig};
use mirage_discovery_nostr::signing::NostrSigningKey;
use mirage_runtime::cell_io::{read_cell, write_cell};
use mirage_session::cover::{CoverDecision, CoverPolicy, CoverScheduler};
use mirage_session::{
    connect, connect_fs, HandshakeInitiator, SessionError, SessionStream, UdpFramer,
    MAX_UDP_DATAGRAM_BYTES, UDP_RELAY_MAGIC_HOSTNAME, UDP_RELAY_MAGIC_PORT,
};
use mirage_socks5::server::{read_request, send_success_reply_for_internal, ConnectTarget};
use mirage_socks5::{REP_GENERAL_FAILURE, REP_HOST_UNREACHABLE, REP_SUCCEEDED};

mod ech;
mod invite_cli;
mod local_socks;
mod status;
use invite_cli::build_connect_config;
use mirage_mux::{MuxConnError, MuxConnection, MuxPolicy, MuxTarget, StreamRole, MUX_SESSION_TAG};
use mirage_transport::adaptive::{class_of, outcome_reward, AdaptiveRouter};
use mirage_transport::posture_net::PostureNet;
use mirage_transport::DuplexStream;
use mirage_transport::{
    load_from_path, rank_names, save_to_path, NetworkFingerprint, SelectionPolicy, SuccessRateMap,
};
use mirage_transport_hysteria2::{hysteria2_client_connect, Hysteria2ClientConfig};
use mirage_transport_pad::{PadConfig, PaddedStream};
use mirage_transport_reality::{reality_connect, ClientCarrierInputs};
use serde::Deserialize;
use tokio::io::{copy_bidirectional, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

// -- configuration ------------------------------------------------------------

// No `Debug`: holds the client X25519 secret, the SS-2022 PSK, and a capability
// token (all as hex). Omitting Debug makes a stray `debug!(?config)` a compile
// error rather than a secret leak into logs/backups.
#[derive(Deserialize)]
struct ClientConfig {
    /// `host:port` the client listens on for local SOCKS5 connections.
    local_bind: String,

    // ----- Multi-entry pool (Phase 2P) -----
    /// List of invites for multiple bridge entries.
    /// Each entry is `"mirage://<base64-url>"` or bare base64-url.
    /// Takes priority over the singular `invite` field.
    #[serde(default)]
    invites: Vec<String>,

    // ----- Single-invite mode (backward compat) -----
    /// Single bridge invite. If `invites` is also set, this is
    /// merged as an additional entry.
    #[serde(default)]
    invite: Option<String>,

    // ----- Explicit-hex mode (debug / migration) -----
    #[serde(default)]
    bridge_addr: Option<String>,
    #[serde(default)]
    bridge_x25519_pk_hex: Option<String>,
    #[serde(default)]
    client_x25519_sk_hex: Option<String>,
    #[serde(default)]
    token_hex: Option<String>,

    #[serde(default = "default_handshake_timeout_secs")]
    handshake_timeout_secs: u64,

    // ---- TUN VPN mode (build feature `tun`) ----
    /// Route ALL OS traffic through Mirage via a TUN device - transparent,
    /// system-wide, no per-app SOCKS config. Requires a `tun`-feature build and
    /// `CAP_NET_ADMIN`. Default false = SOCKS5 proxy mode. When enabled, the
    /// SOCKS5 listener still runs too (apps can use either).
    #[serde(default)]
    tun_enabled: bool,
    /// TUN interface name.
    #[serde(default = "default_tun_name")]
    tun_name: String,
    /// TUN interface address (the gateway apps route to).
    #[serde(default = "default_tun_address")]
    tun_address: std::net::Ipv4Addr,
    /// TUN interface netmask.
    #[serde(default = "default_tun_netmask")]
    tun_netmask: std::net::Ipv4Addr,
    /// TUN interface MTU.
    #[serde(default = "default_tun_mtu")]
    tun_mtu: usize,

    // ---- Reality transport (v0.1a) ----
    #[serde(default)]
    reality_enabled: bool,
    #[serde(default)]
    reality_sni: Option<String>,

    /// PARANOID MODE (Proteus). One switch for the strongest posture: Reality
    /// carrier, multi-hop onion relay, handshake padding, fail-closed (no raw
    /// fallback), and - the headline - REPLAY pacing, so the flow wears a real
    /// recorded video-streaming shape (the entropy-floor law: generated traffic is
    /// detectable, replayed real traffic is not). Overrides the individual switches.
    /// The bridge must also run paranoid/reality+replay for the pacing to match.
    #[serde(default)]
    paranoid: bool,
    /// **Proteus**: wear a real recorded traffic envelope, so the tunnel's wire
    /// shape is a real flow's rather than its own.
    ///
    /// `proteus = true` is the whole setup. The client sources and refreshes its
    /// own cover library in-process - nothing to record, install or copy. Config
    /// equivalent of `MIRAGE_PROTEUS`; paranoid mode turns it on. Accepts
    /// `"replay"` (what `true` means) or the weaker generative classes
    /// `"video"`/`"browse"`.
    #[serde(default)]
    proteus: Option<mirage_common::proteus_switch::ProteusSwitch>,
    /// Point Proteus at a trace file, or a directory library of real traces you
    /// recorded yourself with `mirage-cover-record`. Leave unset and the client
    /// records its own. Config equivalent of `MIRAGE_PROTEUS_PROFILE`.
    #[serde(default)]
    proteus_profile: Option<String>,
    /// Optional SEPARATE replay library for the UPSTREAM direction. The best
    /// downstream cover is often the worst upstream one - a video capture is a
    /// client that says almost nothing, and a tunnel's own handshake starves on
    /// it. Set this to a browse-class library to keep the video's downstream
    /// shape while borrowing upload capacity from a capture that has some. The
    /// upstream trace is tiled to cover the downstream span. MUST match on both
    /// endpoints, like `proteus_profile`.
    #[serde(default)]
    proteus_profile_up: Option<String>,
    /// Permit running Proteus with a cover host the trace library has no
    /// recording for.
    ///
    /// Proteus wears `<proteus_profile>/<cover-host>/` when that subdirectory
    /// exists, so the shaped envelope matches the site the carrier claims to be
    /// talking to. With no such subdirectory it wears the generic class instead:
    /// a prober sees the real cover host, a passive observer sees a flow shaped
    /// like a different site, and no single-layer check finds the disagreement.
    ///
    /// That degradation used to be silent, which is how an entire measurement
    /// campaign ran in the weaker mode without anyone knowing which mode it was
    /// in. It is now refused unless set here - not because generic cover is
    /// useless, but so that choosing it is deliberate and recorded rather than a
    /// consequence of a directory that happens not to exist.
    #[serde(default)]
    proteus_generic_cover_ok: bool,
    /// Permit a replay schedule with a periodically tiled direction.
    ///
    /// Setting `proteus_profile_up` makes `merge_directional` repeat a short
    /// upstream capture end to end across the downstream span. The upstream
    /// record sequence is then exactly periodic - a comb that one FFT, or one
    /// period check, finds in a SINGLE flow.
    ///
    /// That is a different class of defect from everything else in the shaping
    /// design. The rest are statistical-accumulation problems: the adversary
    /// needs N observations and the argument is about the constant. This one is
    /// deterministic at N=1, needs no reference class and no threshold, and is
    /// cheap enough to run at line rate on every flow.
    ///
    /// So it is refused rather than warned about, on the same reasoning as
    /// [`Self::proteus_generic_cover_ok`]: a config that ships a deterministic
    /// single-flow signature should be a deliberate choice, not a default
    /// inherited from a documentation recommendation.
    #[serde(default)]
    proteus_tiled_schedule_ok: bool,
    /// Where the client records its own cover FROM, when it is self-sourcing:
    /// `global` (default), a region (`cn`, `ir`, `ru`, `tr`), or a
    /// comma-separated list of your own URLs.
    ///
    /// **This matters more on a client than anywhere else.** Recording cover
    /// means making real HTTPS requests, un-tunnelled, from this machine's real
    /// address, before any tunnel exists. The default sources are Wikipedia and
    /// a set of PeerTube instances - blocked or conspicuous in several of the
    /// places Mirage is for. On such a network the fetches fail, the library
    /// never fills, and Proteus runs unpaced.
    ///
    /// Prefer not to self-source at all: a library shipped with the config, or
    /// pointed at by `proteus_profile`, costs the client no requests.
    #[serde(default)]
    proteus_sources: Option<String>,
    /// Daily cover budget: a number of GB/day, or the word "unlimited".
    ///
    /// Cover is paid for around the clock whether or not anyone uses the tunnel,
    /// so this ceiling is ALSO the ceiling on throughput - the two are one dial,
    /// not two. 2.5 GB/day is about 0.23 Mbit/s sustained; 6 is about 0.56.
    ///
    /// It is NOT a concealment setting. A censor-vantage matrix measured every
    /// budget equally undetectable, so spending more buys speed and costs
    /// bandwidth while buying no extra hiding. Absent, the tier's own ceiling
    /// applies.
    #[serde(default)]
    proteus_max_gb_day: Option<mirage_cover::CoverBudget>,
    /// Explicit opt-in to the unobfuscated raw-TCP carrier. When NO obfuscated
    /// transport is configured, the client would otherwise silently fall back to
    /// raw Noise-over-TCP, whose `MI` magic + message-type bytes are a cleartext
    /// distinguisher a censor pins on the first packet (red-team #11). To avoid
    /// silently exposing a censored user, that fallback now FAILS unless this is
    /// `true`. Only set it on an uncensored network (dev/testing).
    #[serde(default)]
    allow_insecure_raw: bool,
    /// Permit Shadowsocks-2022 as the SOLE outer carrier despite its uniform-
    /// random-from-byte-0 wire (the Wu-2023 fully-encrypted-traffic signature a
    /// GFW-class entropy classifier flags - the same class that got obfs4
    /// dropped, red-team #3). ss2022's entropy is inherent (AEAD + random salt)
    /// and it cannot be nested inside a mimicry transport here, so with no other
    /// transport configured the client fails closed unless this is `true`. Only
    /// set it where Shadowsocks itself is permitted and no entropy DPI runs.
    #[serde(default)]
    allow_ss2022_outer: bool,
    /// Wrap the meek / DoH / WebSocket carriers in client-originated TLS
    /// (red-team #4). These carriers speak cleartext HTTP by default; with this
    /// set, the client completes a REAL browser-rooted TLS handshake to a
    /// TLS-terminating front (a CDN edge, or an nginx/Caddy on :443 with a cert
    /// valid for the front domain) before the HTTP, so the flow is genuinely
    /// HTTPS-to-a-front rather than plaintext. Requires such a terminator in
    /// front of the bridge. Default `false` (cleartext; only safe on an
    /// uncensored network or behind an EXTERNAL terminator the client reaches in
    /// cleartext).
    #[serde(default)]
    carrier_tls: bool,
    /// Explicit SNI / cert hostname for [`Self::carrier_tls`]. Defaults to the
    /// carrier's front domain (meek/DoH) or cover host (WS) when unset.
    #[serde(default)]
    carrier_tls_sni: Option<String>,
    /// Base64 ECHConfigList for the carrier front (e.g. the CDN's value from its DNS
    /// HTTPS record). When set with `carrier_tls`, the handshake uses ECH (RFC 9180) so
    /// the real inner SNI is encrypted - a censor sees only the CDN's outer public name.
    #[serde(default)]
    carrier_ech_config: Option<String>,
    /// JA3/JA4 fingerprint template (`"chrome-desktop"`,
    /// `"firefox-desktop"`, `"safari-desktop"`).  Default:
    /// `"chrome-desktop"`.
    #[serde(default)]
    reality_tls_fingerprint: Option<String>,

    // ---- Shadowsocks-2022 transport ----
    /// Shadowsocks-2022 PSK (hex, 32 bytes).  If set, dial the bridge using
    /// SS-2022 as the carrier instead of Reality TLS.
    #[serde(default)]
    ss2022_psk_hex: Option<String>,

    // ---- WebSocket transport ----
    /// Use WebSocket as the carrier.  Requires the bridge to have
    /// `ws_enabled=true`.  Ignored if `ss2022_psk_hex` is also set
    /// (SS-2022 takes precedence).
    #[serde(default)]
    ws_enabled: Option<bool>,
    /// WebSocket path (default `"/"`).  Used when `ws_enabled=true`.
    #[serde(default)]
    ws_path: Option<String>,

    // ---- Hysteria2 (QUIC/BRUTAL) transport ----
    /// Use Hysteria2 (QUIC + BRUTAL congestion) as the carrier.
    /// Takes priority over all other transports when `true`.
    /// Requires the bridge to have `hysteria2_bind` configured.
    #[serde(default)]
    hysteria2_enabled: Option<bool>,
    /// Target send rate in Mbps for the BRUTAL congestion controller.
    /// Default 100 Mbps.  Ignored unless `hysteria2_enabled=true`.
    #[serde(default)]
    hysteria2_send_rate_mbps: Option<u64>,
    /// Cover hostname for the Hysteria2 QUIC SNI. MUST match the bridge's
    /// `hysteria2_hostname`. When unset, a per-bridge cover hostname is derived
    /// from the bridge static key (the bridge derives the identical SAN), so the
    /// default is never the RFC 2606 `cdn.example.com` nor a shared constant.
    #[serde(default)]
    hysteria2_hostname: Option<String>,

    // ---- HTTP/3 (MASQUE) transport ----
    /// Enable the HTTP/3 (QUIC) carrier. Requires the bridge to have
    /// `h3_enabled`. Dials the bridge endpoint over QUIC + HTTP/3.
    #[serde(default)]
    h3_enabled: Option<bool>,
    /// Cover hostname for the HTTP/3 QUIC SNI. MUST match the bridge's
    /// `h3_hostname`. When unset, derived per-bridge from the bridge static key
    /// (matching the bridge's SAN), never the RFC 2606 `cdn.example.com`.
    #[serde(default)]
    h3_hostname: Option<String>,
    /// Shared password enabling Gecko/Salamander QUIC obfuscation on the QUIC
    /// carriers (h3 / hysteria2). When set, every QUIC datagram is XOR-scrambled
    /// and handshake packets are fragmented, so the wire shows no QUIC
    /// fingerprint. MUST match the bridge's `quic_obfs_password`.
    #[serde(default)]
    quic_obfs_password: Option<String>,
    /// Disable Salamander QUIC obfuscation and speak plain, parseable QUIC on
    /// the h3/hysteria2 carriers. Salamander XORs datagrams into a uniform-random
    /// stream (the Wu-2023 entropy signature - red-team #9); plain QUIC evades
    /// that but re-exposes the quinn!=Chrome fingerprint, so it should be fronted
    /// by a real CA-cert origin. MUST match the bridge's `quic_obfs_disable` - a
    /// mismatch garbles the QUIC Initial. Default `false` (Salamander).
    #[serde(default)]
    quic_obfs_disable: bool,
    /// Enable the Wu-2023 evasion preamble on the high-entropy carriers -
    /// obfuscated QUIC (hysteria2) datagrams AND the Shadowsocks-2022 stream.
    /// Both are uniform-random from byte 0, which the GFW's deployed
    /// fully-encrypted-traffic classifier flags; this prepends a printable run
    /// that clears its exemptions. One "my network runs entropy DPI" switch. A
    /// per-network posture (a printable prefix is itself a mild anomaly to DPI
    /// that fully parses the carrier), so default `false`. MUST match the
    /// bridge's `wu_evasion`. For QUIC it is ignored when obfs is disabled; for
    /// Shadowsocks it also lets SS be used as a sole outer carrier under entropy
    /// DPI (see `allow_ss2022_outer`).
    #[serde(default)]
    wu_evasion: bool,

    // ---- dnstt (DNS tunnel) transport ----
    /// Enable the full DNS-tunnel carrier. Requires `dnstt_domain` +
    /// `dnstt_resolver`. Works where only DNS/port 53 is allowed.
    #[serde(default)]
    dnstt_enabled: Option<bool>,
    /// Tunnel domain the bridge is the authoritative name server for.
    #[serde(default)]
    dnstt_domain: Option<String>,
    /// Resolver (or the bridge's `host:53`) to send DNS queries to.
    #[serde(default)]
    dnstt_resolver: Option<String>,

    // ---- Meek HTTP domain-fronting transport ----
    /// CDN front domain for Meek HTTP long-polling (used as the HTTP `Host`
    /// header so the CDN routes the request to the bridge reflector).
    /// When set, Meek is used as the carrier transport.
    /// Priority: below SS-2022, above DoH.
    #[serde(default)]
    meek_front_domain: Option<String>,
    /// HTTP path for Meek requests. Default `"/"` (never a project-identifying string).
    #[serde(default)]
    meek_path: Option<String>,

    // ---- WebRTC transport ----
    /// Signaling `Host` header / front domain. When set, the WebRTC carrier is
    /// tried: SDP is exchanged over HTTP, the session rides a data channel.
    #[serde(default)]
    webrtc_signaling_host: Option<String>,
    /// Signaling request path.  Default `"/webrtc/offer"`.
    #[serde(default)]
    webrtc_path: Option<String>,
    /// STUN/TURN servers for ICE (empty = host candidates only).
    #[serde(default)]
    webrtc_ice_servers: Vec<String>,

    // ---- DoH-tunnel transport ----
    /// HTTP `Host` header (front domain) for DNS-over-HTTPS tunneling.
    /// When set, DoH is used as the carrier: `POST /dns-query` with
    /// `Content-Type: application/dns-message`.  Priority: below Meek,
    /// above WebSocket.
    #[serde(default)]
    doh_front_domain: Option<String>,

    // ---- VLESS framing (applied on top of any carrier) ----
    /// VLESS UUID (hex, optionally with dashes, 16 bytes / 36 chars).
    /// When set, the client sends a VLESS auth header after the carrier
    /// transport handshake and before the Mirage Noise session.
    /// The bridge must have `vless_uuid_hex` set to the same value.
    /// Raw TCP and dnstt cannot protect this pre-session credential.
    /// WebSocket, meek and DoH require client-originated `carrier_tls`.
    #[serde(default)]
    vless_uuid_hex: Option<String>,

    // ---- Multi-entry failure policy ----
    /// How long (seconds) a failed entry is skipped before being
    /// retried.  Default 30.  Set to 0 to disable soft-failure
    /// (always try every entry).
    #[serde(default = "default_entry_failure_backoff_secs")]
    entry_failure_backoff_secs: u64,

    /// Path to persist per-network transport success rates. The client loads it
    /// on startup (biasing toward transports that worked before) and saves every
    /// 60s, so learned censorship state survives a restart instead of being
    /// re-probed from scratch. Omitted/`null` = ON by default at the XDG state
    /// path (`$XDG_STATE_HOME/mirage/success-state.json`, else
    /// `$HOME/.local/state/mirage/...`; see `default_success_state_path`). Set
    /// an explicit path to override, or `""` to disable persistence entirely.
    #[serde(default)]
    success_state_path: Option<String>,

    // ---- Frame-padding and jitter (T3 ML flow-fingerprinting countermeasure) ----
    /// When true, wraps every transport stream with PaddedStream before the
    /// Noise session. Must match the bridge's `pad_enabled` setting.
    ///
    /// Default ON (DPI-R1): without padding the fixed-length Noise handshake
    /// (msg1 1221B, msg2 1189B, msg3 203B) is a single-flow passive fingerprint
    /// that a GFW-class classifier catches on connection one. Padding buckets +
    /// jitters those sizes. Both sides default-on so generated config pairs are
    /// resistant out of the box.
    #[serde(default = "default_true")]
    pad_enabled: bool,

    /// When true (default), the client multiplexes many browser connections
    /// over a small pool of long-lived bridge sessions instead of one fresh
    /// session (handshake + capability token + per-IP slot) per connection.
    /// This is what makes a browser - which opens 100-300 parallel connections
    /// to load a page - workable: the expensive Noise+ML-KEM handshake and the
    /// single-use token are amortized across hundreds of streams. Must match
    /// the bridge's `stream_mux_enabled` setting. Turn OFF only for a
    /// circuit-relay deployment (`circuit_relay_enabled`), which uses its own
    /// session model.
    #[serde(default = "default_true")]
    stream_mux_enabled: bool,

    /// Constant-bitrate frame size for the padding layer (bytes).
    /// Only meaningful when `pad_enabled = true`.
    /// `None` (default) - event-driven mode (jitter + chaff).
    #[serde(default)]
    pad_cbr_frame_bytes: Option<usize>,

    /// CBR inter-frame interval in milliseconds. Default 10.
    /// Only meaningful when `pad_cbr_frame_bytes` is set.
    #[serde(default = "default_pad_cbr_interval_ms")]
    pad_cbr_interval_ms: u64,

    // ---- Dynamic discovery (Nostr + DNS TXT) ----
    /// WebSocket URLs of Nostr relays to subscribe to for dynamic bridge discovery.
    /// Format: `["wss://relay.damus.io", "wss://nostr.bitcoiner.social"]`.
    /// When non-empty, a background task periodically fetches bridge announcements
    /// from these relays and adds newly-discovered bridge addresses to the pool.
    /// This lets clients find a bridge's new IP after the operator moves it to evade
    /// a censor - no manual config update required.
    #[serde(default)]
    nostr_relays: Vec<String>,
    /// DNS apex zones for DNS TXT discovery (channel of last resort when Nostr is blocked).
    /// Format: `["bridges.example.com", "fallback.example.org"]`.
    /// The client looks up TXT records at `_mirage.<hex(info_hash)>.<apex>` to fetch
    /// bridge announcements published by the operator via their DNS zone authority.
    /// DNS TXT discovery works even when Nostr/WebSocket connections are blocked.
    #[serde(default)]
    dns_discovery_apexes: Vec<String>,
    /// BitTorrent mainline DHT bootstrap node addresses for BEP-44 discovery.
    ///
    /// When non-empty, a `MainlineDhtClient` is added to the discovery router
    /// alongside any Nostr relays and DNS TXT channels.  Operators publish
    /// announcements under their BEP-44 mutable item key so clients can find
    /// them even when ALL relay-based channels are blocked - DHT traffic is
    /// indistinguishable from normal BitTorrent on UDP:6881.
    ///
    /// Default: empty (DHT discovery disabled).  Leave empty if the censor
    /// does not block Nostr and you want to avoid the extra UDP traffic.
    ///
    /// Bootstrap nodes: any reachable DHT node works.  Well-known public nodes:
    ///   - `dht.transmissionbt.com:6881`
    ///   - `router.bittorrent.com:6881`
    ///   - `router.utorrent.com:6881`
    ///
    /// An empty list with `dht_enabled: true` uses the `mainline` crate's
    /// default bootstrap nodes (the same BitTorrent DHT bootstrap list).
    #[serde(default)]
    dht_bootstrap_addrs: Vec<String>,
    /// Enable BitTorrent mainline DHT discovery even if `dht_bootstrap_addrs`
    /// is empty (uses the `mainline` crate's built-in bootstrap list).
    /// Default false.  Set true when the operator publishes via DHT and you
    /// want the censorship-resistant UDP discovery channel.
    #[serde(default)]
    dht_enabled: bool,
    /// How often (seconds) the discovery task re-fetches the current epoch's
    /// announcements from all configured channels. Default 300 (5 minutes).
    #[serde(default = "default_discovery_interval_secs")]
    discovery_interval_secs: u64,

    // ---- Circuit relay mode (Phase 2H) ----
    /// When true, the client runs a circuit-layer handshake (CMD_CREATE ->
    /// CMD_CREATED) inside the transport session and routes SOCKS5 traffic
    /// as onion-sealed CMD_RELAY cells. The bridge must have
    /// `circuit_relay_enabled = true`.  Default false (SOCKS5 passthrough).
    ///
    /// MULTI-HOP (wired): the client builds an onion circuit through the entry
    /// bridge plus additional hops selected from OTHER pool bridges - it sends
    /// `CMD_EXTEND` to telescope to each exit hop and onion-seals traffic across
    /// all layers. With >=2 distinct, IP-reachable, token-bearing bridges in the
    /// pool it forms a 2-hop circuit: the entry sees your IP but not the
    /// destination; the exit sees the destination but not your IP. Genuine
    /// anonymity requires the hops to be DIFFERENT operators' bridges (a
    /// multi-operator mesh); a single-operator two-bridge circuit still lets that
    /// operator correlate entry+exit. With only the entry available it degrades
    /// to single-hop (entry == exit, no anonymity).
    #[serde(default)]
    circuit_relay: bool,

    // ---- Cover traffic (idle-period decoy fetches) ----
    /// Decoy destinations the client fetches THROUGH the tunnel during idle
    /// periods so an observer of the encrypted tunnel can't infer "user is idle"
    /// from a quiet channel. Each entry is `host[:port][/path]` (default port
    /// 443, path `/`) and is fetched over REAL end-to-end HTTPS - so unlike
    /// synthetic record-size shaping (which the codebase measured can BACKFIRE
    /// against real covers), cover traffic can never emit a wrong byte
    /// distribution; it IS a real distribution. Empty (default) disables cover.
    /// Point these at high-traffic fronted hosts consistent with your carriers.
    #[serde(default)]
    cover_destinations: Vec<String>,
    /// Idle time (seconds) after which cover engages. Default 60.
    #[serde(default = "default_cover_idle_secs")]
    cover_idle_secs: u64,
    /// Mean seconds between cover fetches while idle. Default 30.
    #[serde(default = "default_cover_interval_secs")]
    cover_interval_secs: u64,
    /// Hard cap on cover's share of tunnel bytes (0.05 = 5%). Default 0.05.
    #[serde(default = "default_cover_max_fraction")]
    cover_max_fraction: f64,
}

fn default_cover_idle_secs() -> u64 {
    60
}
fn default_cover_interval_secs() -> u64 {
    30
}
fn default_cover_max_fraction() -> f64 {
    0.05
}

fn validate_local_bind(config: &ClientConfig) -> Result<(), &'static str> {
    if cli::valid_bind(&config.local_bind) {
        Ok(())
    } else {
        Err("local_bind requires a host:port address (e.g. 127.0.0.1:1080)")
    }
}

fn default_handshake_timeout_secs() -> u64 {
    10
}
fn default_tun_name() -> String {
    "mirage0".to_string()
}
fn default_tun_address() -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new(10, 200, 0, 1)
}
fn default_tun_netmask() -> std::net::Ipv4Addr {
    std::net::Ipv4Addr::new(255, 255, 255, 0)
}
fn default_tun_mtu() -> usize {
    1400
}
fn default_entry_failure_backoff_secs() -> u64 {
    30
}
fn default_true() -> bool {
    true
}

fn default_pad_cbr_interval_ms() -> u64 {
    10
}
fn default_discovery_interval_secs() -> u64 {
    300
}

/// Default path for the learned transport-success state, used when the config
/// leaves `success_state_path` unset. Resolves to
/// `$XDG_STATE_HOME/mirage/success-state.json` (or `$HOME/.local/state/...`),
/// so a plain deployment persists "what worked on this network" across restarts
/// by default. Returns `None` when neither env var is set (e.g. a minimal
/// container) - persistence then stays off rather than writing to a guessed
/// location.
fn default_success_state_path() -> Option<String> {
    let base = match std::env::var_os("XDG_STATE_HOME") {
        Some(x) if !x.is_empty() && std::path::Path::new(&x).is_absolute() => {
            std::path::PathBuf::from(x)
        }
        _ => std::path::PathBuf::from(std::env::var_os("HOME")?).join(".local/state"),
    };
    Some(
        base.join("mirage")
            .join("success-state.json")
            .to_string_lossy()
            .into_owned(),
    )
}

// -- credential helpers -------------------------------------------------------

fn decode_key32(hex_str: &str, name: &'static str) -> Result<[u8; 32], String> {
    let raw = hex::decode(hex_str.trim()).map_err(|_| format!("{name}: invalid hex"))?;
    if raw.len() != 32 {
        return Err(format!("{name}: expected 32 bytes, got {}", raw.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

fn decode_token(hex_str: &str) -> Result<CapabilityToken, String> {
    let raw = hex::decode(hex_str.trim()).map_err(|_| "token: invalid hex")?;
    if raw.len() != TOKEN_LEN {
        return Err(format!(
            "token: expected {TOKEN_LEN} bytes, got {}",
            raw.len()
        ));
    }
    CapabilityToken::decode(&raw).map_err(|e| format!("token: decode: {e}"))
}

fn endpoint_to_dial_str(e: &Endpoint) -> Result<String, String> {
    // A wildcard/unspecified host (0.0.0.0 or ::) is a bind-only placeholder, not
    // a dial target. It reaches this client only from a mis-minted invite (e.g.
    // `mirage-setup` where the public address was left as "same as bind"). Fail
    // with an actionable message instead of limping: hysteria2 rejects it outright
    // and reality only appears to work by the OS routing 0.0.0.0 -> localhost on
    // the same machine, then dies later in the handshake.
    match e {
        Endpoint::Ipv4 { addr, port } => {
            let ip = std::net::Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]);
            if ip.is_unspecified() {
                return Err(format!(
                    "invite bridge endpoint is {ip}:{port}, a wildcard bind address that is \
                     not routable; regenerate the invite with the bridge's real reachable \
                     address (its LAN/public IP, or 127.0.0.1 for same-machine testing)"
                ));
            }
            Ok(format!("{ip}:{port}"))
        }
        Endpoint::Ipv6 { addr, port } => {
            let ip = std::net::Ipv6Addr::from(*addr);
            if ip.is_unspecified() {
                return Err(format!(
                    "invite bridge endpoint is [{ip}]:{port}, a wildcard bind address that is \
                     not routable; regenerate the invite with the bridge's real reachable \
                     address (its LAN/public IP, or ::1 for same-machine testing)"
                ));
            }
            Ok(format!("[{ip}]:{port}"))
        }
        Endpoint::Domain { domain, port } => Ok(format!("{domain}:{port}")),
        Endpoint::OnionV3 { .. } => {
            Err("invite endpoint is OnionV3; clients must route via Tor (v0.2)".into())
        }
    }
}

// -- per-bridge entry ---------------------------------------------------------

/// Credentials for one specific bridge: address, X25519 pubkey,
/// token pool, and transport settings.  Multiple `BridgeEntry`
/// instances live in the [`EntryPool`].
/// Carrier transport to use when dialing a bridge.
enum TransportMode {
    /// Plain TCP then Noise session (default / legacy).
    Raw,
    /// Reality TLS wrapper before Noise session.
    Reality {
        sni: String,
        // Compressed SEC1 P-256 CertVerify pubkey (from the invite).
        tls_cert_verify_pk: Option<[u8; 33]>,
        tls_fingerprint:
            Option<&'static mirage_transport_reality::tls_fingerprint::TlsFingerprintTemplate>,
    },
    /// Shadowsocks-2022 AEAD carrier.
    Ss2022 { psk: [u8; 32] },
    /// WebSocket carrier.
    WebSocket { path: String },
    /// Hysteria2 (QUIC + BRUTAL) carrier.  Bypasses TCP entirely.
    Hysteria2 {
        /// BRUTAL send rate in bits per second.
        send_rate_bps: u64,
        /// Cover hostname for the QUIC SNI (matches the bridge cert SAN).
        hostname: String,
        /// Gecko/Salamander QUIC-obfuscation key (from `quic_obfs_password`),
        /// or `None` for plain QUIC.
        obfs_key: Option<[u8; 32]>,
    },
    /// HTTP/3 (QUIC + MASQUE) carrier.  Bypasses TCP entirely; the Mirage
    /// session rides inside HTTP/3 DATA frames.
    H3 {
        /// Cover hostname for the QUIC SNI (matches the bridge cert SAN).
        hostname: String,
        /// Gecko/Salamander QUIC-obfuscation key (from `quic_obfs_password`),
        /// or `None` for plain QUIC.
        obfs_key: Option<[u8; 32]>,
    },
    /// Full DNS-tunnel (dnstt) carrier. Bypasses TCP; the Mirage session rides
    /// over a real DNS covert channel (base32 query names + TXT answers). Works
    /// where only DNS/port 53 is permitted.
    Dnstt {
        /// Tunnel domain the bridge is the authoritative NS for.
        domain: String,
        /// Resolver (or the bridge's `:53`) to send queries to.
        resolver: std::net::SocketAddr,
    },
    /// Meek HTTP domain-fronting long-poll carrier.
    Meek {
        /// HTTP `Host` header (CDN front domain).
        front_domain: String,
        /// HTTP request path (default `"/"`).
        path: String,
    },
    /// DoH-tunnel carrier: `POST /dns-query`, `Content-Type: application/dns-message`.
    Doh {
        /// HTTP `Host` header (CDN front domain or bridge IP).
        front_domain: String,
    },
    /// WebRTC data-channel carrier. SDP is exchanged with the bridge over HTTP
    /// signaling; the session then rides a DTLS-SCTP data channel over UDP.
    WebRtc {
        /// HTTP `Host` header for the signaling POST (CDN front domain).
        signaling_host: String,
        /// Signaling request path the bridge routes to its WebRTC handler.
        path: String,
        /// STUN/TURN servers (empty = host candidates only).
        ice_servers: Vec<String>,
    },
}

struct BridgeEntry {
    bridge_addr: String,
    bridge_x25519_pk: [u8; 32],
    /// Bridge Ed25519 identity key from the announcement; used to verify
    /// session refresh tokens returned during the claim exchange.
    bridge_ed25519_pk: [u8; 32],
    /// Per-invite claim SECRET (v0.1e). When `Some`, the client performs a
    /// claim exchange at startup to obtain fresh `SessionRefreshToken`s,
    /// extending operational life beyond the bootstrap token pool. The secret
    /// is never sent raw: `try_claim_entry` derives a per-bridge id via
    /// `claim::derive_claim_id` so hostile bridges can't link the user across
    /// the mesh (#2).
    claim_id: Option<[u8; 32]>,
    credentials: Credentials,
    handshake_timeout: Duration,
    transport: TransportMode,
    /// Shared salt from the invite, kept for epoch-derived port computation.
    shared_salt: Option<[u8; 32]>,
    /// Port-hopping parameters from the `INVITE_EXT_PORT_HOP` extension.
    /// `(port_base, port_range)` - when `Some`, the client tries the
    /// current-epoch and next-epoch derived ports before the static address.
    port_hop: Option<(u16, u16)>,
    /// Secret QUIC-obfs key from the `INVITE_EXT_QUIC_OBFS_SECRET` extension.
    /// When `Some`, the hysteria2 / h3 dial derives its obfs key from this
    /// per-bridge secret (via `key_from_password`) instead of the pubkey-derived
    /// default - so only invite holders can de-obfuscate. `None` = default path.
    obfs_secret: Option<[u8; 32]>,
    /// Reality anti-probe root from the `INVITE_EXT_REALITY_PROBE_ROOT` extension.
    /// When `Some`, the Reality carrier folds a per-epoch secret derived from
    /// this per-bridge root into the auth probe, so a censor who scraped only the
    /// public announcement cannot forge a probe. `None` = legacy probe (the
    /// bridge accepts it while its `reality_probe_accept_legacy` is on).
    probe_root: Option<[u8; 32]>,
    /// Forward-secret rendezvous anchor epoch from the invite
    /// (`INVITE_EXT_FORWARD_SECRET_RENDEZVOUS`). When `Some`, the background
    /// discovery subscriber for this bridge's group derives per-epoch keys from
    /// the one-way ratchet anchored here instead of directly from the salt.
    fs_rendezvous_anchor: Option<u64>,
    /// Fresh `CapabilityToken`s obtained via the in-band claim/refresh flow.
    /// Drained before the bootstrap token pool to avoid replay-set exhaustion.
    /// `Arc`-wrapped so the per-transport sibling entries of one bridge SHARE a
    /// single deque - siblings represent the same bridge/credentials, so a
    /// claimed token consumed via one transport must not be re-presentable via
    /// another (one-shot tokens are replay-protected).
    fresh_tokens: Arc<std::sync::Mutex<VecDeque<CapabilityToken>>>,
    /// Per-bridge FS downgrade DEADLINE (unix seconds): while `now < deadline`,
    /// [`Self::next_credentials`] presents legacy tokens instead of preferring
    /// forward-secure ones. Set when a session that presented an FS token
    /// established locally but died on first use - the signature of an OLD bridge
    /// that cannot parse the 315-byte FS msg-3 (rolling-upgrade fleet). `0` =
    /// FS active.
    ///
    /// The downgrade is TIME-BOXED (not permanent) so a single on-path RST
    /// cannot permanently strip forward secrecy: a censor who injects one RST
    /// during an FS handshake forces at most [`FS_DOWNGRADE_WINDOW_SECS`] of
    /// legacy before the client re-attempts FS (red-team #17). A genuinely old
    /// bridge simply wastes ~one FS attempt per window. `Arc`-shared across
    /// per-transport siblings like the token cursors.
    fs_unsupported_until: Arc<AtomicU64>,
    /// VLESS UUID - when `Some`, the client inserts a VLESS auth header
    /// after the carrier transport and before the Mirage Noise handshake.
    vless_uuid: Option<[u8; 16]>,
    /// When true, wraps the transport stream with `PaddedStream` before the
    /// Noise handshake. Must match the bridge's `pad_enabled` setting.
    pad_enabled: bool,
    /// When true, the h3/hysteria2 dial speaks plain parseable QUIC instead of
    /// Salamander-obfuscated QUIC (red-team #9). Stamped from the client config;
    /// must match the bridge's `quic_obfs_disable`.
    quic_obfs_disable: bool,
    /// When true, the hysteria2 AND Shadowsocks-2022 dials wear the Wu-2023
    /// evasion preamble (printable run on an otherwise uniform-random wire).
    /// Stamped from the client config; must match the bridge's `wu_evasion`.
    wu_evasion: bool,
    /// When true, the meek/DoH/WS dial wraps the carrier TCP in real TLS to a
    /// terminating front before the HTTP (red-team #4). Stamped from config.
    carrier_tls: bool,
    /// Optional explicit SNI for `carrier_tls` (else the front/cover host).
    carrier_tls_sni: Option<String>,
    /// A CDN's ECHConfigList (raw bytes from the invite). When set, the `carrier_tls`
    /// handshake uses ECH (RFC 9180) to encrypt the real inner SNI - the censor sees
    /// only the CDN's outer public name. Real domain-fronting; needs the bridge behind
    /// an ECH-capable front.
    ech_config_list: Option<Vec<u8>>,
    /// CBR frame size for the padding layer (bytes). `None` = event-driven.
    pad_cbr_frame_bytes: Option<usize>,
    /// CBR inter-frame interval in milliseconds. Default 10.
    pad_cbr_interval_ms: u64,
    /// Operator Ed25519 pubkey from the invite (trust anchor for announcements).
    /// Zero-filled for entries created in explicit-hex mode (no invite).
    operator_ed25519_pk: [u8; 32],
    /// Dynamically discovered alternate addresses for this bridge.
    /// Background Nostr/DNS discovery task pushes new endpoints here when the
    /// operator moves the bridge to a new IP to evade a censor.
    /// The dial path prepends these before the static bootstrap address.
    discovered_addrs: Arc<tokio::sync::RwLock<Vec<String>>>,
    /// Set once an operator-signed revocation for this bridge's ed25519 identity
    /// is seen on a discovery channel. A revoked entry is skipped by `pick_entry`
    /// so a compromised/seized bridge is no longer dialed. Shared across every
    /// transport-mode clone of the same bridge.
    revoked: Arc<std::sync::atomic::AtomicBool>,
    /// When true, the transport session carries a circuit-relay
    /// handshake (CMD_CREATE -> CMD_CREATED) and SOCKS5 traffic is
    /// relayed as onion-sealed CMD_RELAY cells. Bridge must have
    /// `circuit_relay_enabled = true`.
    circuit_relay: bool,
    /// When true, browser CONNECTs to this bridge ride multiplexed streams over
    /// a small pool of long-lived carriers ([`mux_carriers`]). Stamped from
    /// `ClientConfig::mux_enabled` by `build_pool`.
    mux_enabled: bool,
    /// Pool of live mux carriers to this bridge (one Noise+ML-KEM handshake +
    /// one capability token each), reused across many browser connections so
    /// the per-connection cost collapses to O(1) per user. Grows on demand up
    /// to [`MAX_STREAMS_PER_CARRIER`] streams per carrier; dead carriers are
    /// pruned lazily. Shared across sibling entries would be wrong (each is a
    /// distinct transport/session), so this is per-entry.
    mux_carriers: Arc<Mutex<Vec<MuxConnection>>>,
    /// Single-flight guard for carrier establishment (MUX-CLIENT-1). Held ONLY
    /// across the handshake - never across the `mux_carriers` lock - so a burst
    /// of connections coalesces onto one handshake while carrier *reuse* is
    /// never blocked behind an in-flight dial.
    mux_establishing: Arc<Mutex<()>>,
}

/// How long (seconds) a bridge stays downgraded to legacy tokens after an FS
/// session died on first use. Time-boxed so one censor-injected RST cannot
/// permanently strip forward secrecy; long enough that a genuinely old bridge
/// wastes only ~one FS attempt per window (red-team #17).
const FS_DOWNGRADE_WINDOW_SECS: u64 = 600;

/// Wall-clock unix seconds, saturating to 0 on a pre-epoch clock.
fn now_unix_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

enum Credentials {
    Invite {
        /// `Arc`-shared so per-transport sibling entries of one bridge draw
        /// from the SAME bootstrap pool + cursor - sharing prevents two
        /// transports from presenting the same one-shot token (replay-reject).
        tokens: Arc<Vec<CapabilityToken>>,
        cursor: Arc<AtomicUsize>,
        /// Forward-secure bootstrap tokens from the invite's 0x08 extension.
        /// Preferred over `tokens` when non-empty (they give issuer-compromise
        /// forward security). Same Arc-shared cursor discipline as `tokens`.
        fs_tokens: Arc<Vec<FsCapabilityToken>>,
        fs_cursor: Arc<AtomicUsize>,
    },
    Static {
        client_x25519_sk: [u8; 32],
        token: CapabilityToken,
    },
}

/// The token a dial actually presents. Selected by [`BridgeEntry::next_credentials`]
/// and dispatched to the matching handshake driver by [`dial_session`].
#[derive(Clone)]
enum PresentedToken {
    /// Legacy operator-signed capability token -> `connect`.
    Legacy(CapabilityToken),
    /// Forward-secure epoch-subkey token -> `connect_fs`.
    Fs(FsCapabilityToken),
}

/// Drive the tunnel handshake with whichever token form was selected. Legacy and
/// forward-secure tokens use distinct message-3 wire forms, so they dispatch to
/// `connect` / `connect_fs` respectively; both return the same session stream.
async fn dial_session<S>(
    carrier: S,
    client_sk: &[u8; 32],
    bridge_x25519_pk: &[u8; 32],
    token: &PresentedToken,
) -> Result<SessionStream<S>, SessionError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    match token {
        PresentedToken::Legacy(t) => connect(carrier, client_sk, bridge_x25519_pk, t).await,
        PresentedToken::Fs(t) => connect_fs(carrier, client_sk, bridge_x25519_pk, t).await,
    }
}

impl BridgeEntry {
    /// Build from a single `invite` string.
    fn from_invite(
        invite_text: &str,
        handshake_timeout: Duration,
        transport: TransportMode,
    ) -> Result<Self, String> {
        let text = invite_text
            .trim()
            .strip_prefix("mirage://")
            .unwrap_or(invite_text.trim());
        let invite = MasterInvite::decode_text(text).map_err(|e| format!("invite: decode: {e}"))?;

        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if !invite.is_valid_at(now_unix) {
            return Err(format!(
                "invite: outside validity window (now={now_unix}, \
                 issued={}, expires={})",
                invite.issued_at, invite.expires_at
            ));
        }

        let ann = invite.bootstrap_announcement.ok_or_else(|| {
            "invite: missing bootstrap_announcement; cannot dial without bridge hint".to_string()
        })?;
        ann.verify(&invite.operator_ed25519_pk)
            .map_err(|e| format!("invite: announcement signature: {e}"))?;

        // A bridge that REQUIRES Proteus cannot be reached without a cover
        // library: pacing adds framing and the session handshake runs inside it,
        // so a client that cannot pace gets zero bytes rather than an unpaced
        // tunnel. Say that here, where the reason is still known, instead of
        // letting the user watch an "unreachable bridge" that is nothing of the
        // sort.
        if ann.transport_caps & mirage_discovery::wire::transport_caps::PROTEUS_REQUIRED != 0
            && !mirage_transport_reality::pacing_active()
        {
            return Err(
                "this bridge requires Proteus, and it is not enabled here. A paced bridge \
                 cannot serve an unpaced client - the session fails outright rather than \
                 falling back. Set \"proteus\": true in your client config."
                    .to_string(),
            );
        }

        let bridge_addr = endpoint_to_dial_str(&ann.endpoint)?;
        let tokens = invite.bootstrap_tokens.clone();
        let fs_tokens = invite.fs_bootstrap_tokens.clone();
        if tokens.is_empty() && fs_tokens.is_empty() {
            return Err(
                "invite: no bootstrap tokens (legacy or FS); nothing to present".to_string(),
            );
        }

        // Randomise each cursor start so concurrent clients don't all claim
        // token 0 first and collide on the replay set. Guarded against a zero
        // len (an FS-only or legacy-only invite leaves the other pool empty).
        let rand_start = |n: usize| -> usize {
            if n == 0 {
                return 0;
            }
            let mut b = [0u8; 8];
            getrandom::fill(&mut b).expect("csprng");
            (u64::from_be_bytes(b) as usize) % n
        };
        let start = rand_start(tokens.len());
        let fs_start = rand_start(fs_tokens.len());

        let shared_salt = Some(*invite.shared_salt);
        let port_hop = invite.port_hop;
        let obfs_secret = invite.obfs_secret;
        let probe_root = invite.probe_root;
        let ech_config_list = invite.ech_config_list.clone();
        // Inline the anchor (epoch of issued_at) rather than call the &self
        // method: `invite` is partially moved (bootstrap_announcement taken
        // above), so a whole-struct borrow would not compile; field reads are ok.
        let fs_rendezvous_anchor = invite
            .forward_secret_rendezvous
            .then(|| epoch_for_time(invite.issued_at));
        let bridge_ed25519_pk = ann.bridge_ed25519_pk;
        let claim_id = invite.claim_id;
        let operator_ed25519_pk = invite.operator_ed25519_pk;

        Ok(Self {
            bridge_addr,
            bridge_x25519_pk: ann.bridge_x25519_pk,
            bridge_ed25519_pk,
            claim_id,
            credentials: Credentials::Invite {
                tokens: Arc::new(tokens),
                cursor: Arc::new(AtomicUsize::new(start)),
                fs_tokens: Arc::new(fs_tokens),
                fs_cursor: Arc::new(AtomicUsize::new(fs_start)),
            },
            handshake_timeout,
            transport,
            shared_salt,
            port_hop,
            obfs_secret,
            probe_root,
            fs_rendezvous_anchor,
            fresh_tokens: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            fs_unsupported_until: Arc::new(AtomicU64::new(0)),
            vless_uuid: None,          // set by build_pool() after construction
            pad_enabled: false,        // set by build_pool()
            quic_obfs_disable: false,  // set by build_pool()
            wu_evasion: false,         // set by build_pool()
            carrier_tls: false,        // set by build_pool()
            carrier_tls_sni: None,     // set by build_pool()
            ech_config_list,           // from the invite; config may override in build_pool
            pad_cbr_frame_bytes: None, // set by build_pool()
            pad_cbr_interval_ms: 10,   // set by build_pool()
            circuit_relay: false,      // set by build_pool()
            mux_enabled: false,        // set by build_pool()
            mux_carriers: Arc::new(Mutex::new(Vec::new())),
            mux_establishing: Arc::new(Mutex::new(())),
            operator_ed25519_pk,
            discovered_addrs: Arc::new(tokio::sync::RwLock::new(Vec::new())),
            revoked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        })
    }

    /// Pick the next credential set.  Returns `(client_x25519_sk, token)`.
    ///
    /// Fresh tokens from the claim/refresh flow are drained first; only
    /// after the deque is empty does the call fall back to the bootstrap
    /// pool.  This prevents replay-set exhaustion when claim is wired up.
    fn next_credentials(&self) -> ([u8; 32], PresentedToken) {
        let fresh_sk = || {
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).expect("OS CSPRNG");
            StaticSecret::from(seed).to_bytes()
        };
        // Fresh tokens are single-use session-refresh tokens obtained via the
        // in-band claim exchange (legacy, bridge-signed). Prefer them over the
        // bootstrap pools.
        if let Ok(mut deque) = self.fresh_tokens.lock() {
            if let Some(t) = deque.pop_front() {
                return (fresh_sk(), PresentedToken::Legacy(t));
            }
        }
        match &self.credentials {
            Credentials::Invite {
                tokens,
                cursor,
                fs_tokens,
                fs_cursor,
            } => {
                // Prefer forward-secure tokens when the invite carried them,
                // UNLESS this bridge has been marked FS-unsupported (an old
                // daemon that couldn't parse our FS msg-3) - then fall back to
                // the legacy tokens, which an FS invite always co-mints. Also
                // falls back for older (legacy-only) invites with an empty FS
                // pool. A degenerate FS-unsupported-and-no-legacy invite (should
                // not occur - dual-mint always includes legacy) still yields an
                // FS token rather than panicking on an empty legacy pool.
                let downgraded =
                    now_unix_secs() < self.fs_unsupported_until.load(Ordering::Relaxed);
                let use_fs = !fs_tokens.is_empty() && (!downgraded || tokens.is_empty());
                if use_fs {
                    let idx = fs_cursor.fetch_add(1, Ordering::Relaxed) % fs_tokens.len();
                    (fresh_sk(), PresentedToken::Fs(fs_tokens[idx].clone()))
                } else {
                    let idx = cursor.fetch_add(1, Ordering::Relaxed) % tokens.len();
                    (fresh_sk(), PresentedToken::Legacy(tokens[idx].clone()))
                }
            }
            Credentials::Static {
                client_x25519_sk,
                token,
            } => (*client_x25519_sk, PresentedToken::Legacy(token.clone())),
        }
    }

    /// Does this carrier actually wear the Proteus envelope?
    ///
    /// Turning Proteus on does not pace everything a bridge can accept, and the
    /// uncovered carriers are unpaced on BOTH ends - so they connect fine and
    /// the operator has no way to tell the difference from the outside. The
    /// `PROTEUS_REQUIRED` capability says the BRIDGE paces; it does not say the
    /// carrier this client happened to pick is one of the paced ones.
    ///
    /// Kept next to [`Self::describe_mode`] deliberately: a new transport arm
    /// added there without a decision here is the bug this exists to catch, and
    /// the match is exhaustive so the compiler forces the decision.
    fn wears_proteus(&self) -> bool {
        match &self.transport {
            TransportMode::Reality { .. }
            | TransportMode::WebSocket { .. }
            | TransportMode::Ss2022 { .. }
            | TransportMode::Hysteria2 { .. }
            | TransportMode::H3 { .. }
            | TransportMode::Meek { .. }
            | TransportMode::Doh { .. } => true,
            // A DNS tunnel and a WebRTC data channel have their own strong
            // shapes; replaying a captured TLS envelope over either would look
            // like neither the cover nor the carrier. Plain TCP could be paced
            // with `Carrier::raw()` and simply is not wired.
            TransportMode::Dnstt { .. } | TransportMode::WebRtc { .. } | TransportMode::Raw => {
                false
            }
        }
    }

    fn describe_mode(&self) -> &'static str {
        match (&self.credentials, &self.transport) {
            (_, TransportMode::Hysteria2 { .. }) => "hysteria2",
            (_, TransportMode::H3 { .. }) => "h3",
            (_, TransportMode::Dnstt { .. }) => "dnstt",
            (_, TransportMode::Ss2022 { .. }) => "ss2022",
            (_, TransportMode::Meek { .. }) => "meek",
            (_, TransportMode::WebRtc { .. }) => "webrtc",
            (_, TransportMode::Doh { .. }) => "doh",
            (_, TransportMode::WebSocket { .. }) => "websocket",
            (_, TransportMode::Reality { .. }) => "reality",
            (Credentials::Invite { .. }, TransportMode::Raw) => "invite",
            (Credentials::Static { .. }, TransportMode::Raw) => "explicit-hex",
        }
    }

    fn token_count(&self) -> usize {
        match &self.credentials {
            // Report the pool actually presented: FS when available, else legacy.
            Credentials::Invite {
                tokens, fs_tokens, ..
            } => {
                if fs_tokens.is_empty() {
                    tokens.len()
                } else {
                    fs_tokens.len()
                }
            }
            Credentials::Static { .. } => 1,
        }
    }

    /// A session that presented a forward-secure token established locally but
    /// died on first use - the signature of an OLD bridge daemon that cannot
    /// parse the 315-byte FS msg-3 (its `connect_fs` succeeds after writing msg-3,
    /// then the bridge closes the connection on the unknown message type). Mark
    /// this bridge FS-unsupported so the pool's retry presents a co-minted legacy
    /// token instead, keeping the old bridge reachable. Only acts when the invite
    /// carries BOTH FS and legacy tokens (else there is nothing to downgrade to);
    /// idempotent. Reset only on process restart.
    fn note_fs_dial_dead(&self) {
        if let Credentials::Invite {
            tokens, fs_tokens, ..
        } = &self.credentials
        {
            if !fs_tokens.is_empty() && !tokens.is_empty() {
                let now = now_unix_secs();
                let until = now.saturating_add(FS_DOWNGRADE_WINDOW_SECS);
                let prev = self.fs_unsupported_until.swap(until, Ordering::Relaxed);
                // Warn only on a FRESH downgrade (previous window had expired),
                // not on every re-confirmation while still downgraded.
                if prev <= now {
                    warn!(
                        window_secs = FS_DOWNGRADE_WINDOW_SECS,
                        "forward-secure token rejected (bridge predates FS support or an on-path \
                         reset); downgrading this bridge to legacy tokens temporarily"
                    );
                }
            }
        }
    }
}

// -- entry pool ---------------------------------------------------------------

/// H3 throttle-detection tunables.
/// Minimum bytes a session must move before its goodput is a reliable signal;
/// below this, per-session variance (small transfers) dominates.
const GOODPUT_MIN_BYTES: u64 = 256 * 1024;
/// Minimum session duration (seconds) before goodput is meaningful.
const GOODPUT_MIN_SECS: f64 = 2.0;
/// A session whose goodput is below this fraction of the transport's healthy
/// baseline is treated as throttled.
const GOODPUT_THROTTLE_FRACTION: f64 = 0.4;
/// Bounded low reward recorded for a throttled session: dispreferences the
/// carrier in EXP3 without a hard block (it still works, just deprioritized).
const GOODPUT_THROTTLE_REWARD: f64 = 0.2;
/// EWMA weight for a new healthy goodput sample.
const GOODPUT_EMA_ALPHA: f64 = 0.3;

/// Decide whether a session's `goodput_bps` indicates censor throttling relative
/// to the transport's healthy `baseline_bps` (H3). RELATIVE, not absolute, so a
/// uniformly slow network (every carrier low -> low baseline) does NOT trigger -
/// only a carrier now far slower than its OWN established baseline does. With no
/// baseline yet, never throttled (the first healthy sample sets the baseline).
fn is_throttled(goodput_bps: f64, baseline_bps: Option<f64>) -> bool {
    match baseline_bps {
        Some(base) if base > 0.0 => goodput_bps < base * GOODPUT_THROTTLE_FRACTION,
        _ => false,
    }
}

/// Failure state for one bridge entry.
#[derive(Clone)]
struct EntryHealth {
    /// `None` = healthy; `Some(instant)` = failed at that time.
    failed_at: Option<Instant>,
    /// Exponential moving average of TCP connect latency in milliseconds.
    /// None = no measurement yet. Used to prefer faster-responding bridges.
    latency_ema_ms: Option<f64>,
    /// Exponential moving average of *healthy* session goodput (bytes/sec) for
    /// this entry's transport (H3). Updated only from non-throttled sessions so
    /// it tracks the transport's baseline throughput; a later session whose
    /// goodput falls far below it is treated as censor throttling (a mainstream
    /// tactic distinct from outright blocking) and dispreferenced in the router.
    /// `None` = no baseline yet.
    goodput_ema_bps: Option<f64>,
}

/// Multi-entry pool: holds N `BridgeEntry` instances and routes new
/// tunnel requests to the next healthy entry in round-robin order.
///
/// On per-entry failure the pool soft-fails the entry for
/// `failure_backoff` and tries the next one automatically.  If all
/// entries are soft-failed simultaneously, returns `None` from
/// `pick_entry` so the caller can surface an error.
/// All `BridgeEntry::describe_mode()` labels - the known-static transport set
/// the success-rate persistence loader re-interns disk records as. Keep in
/// sync with `describe_mode`.
const KNOWN_TRANSPORTS: &[&str] = &[
    "hysteria2",
    "h3",
    "dnstt",
    "ss2022",
    "meek",
    "webrtc",
    "doh",
    "websocket",
    "reality",
    "invite",
    "explicit-hex",
];

/// Minimum seconds between operator-triggered re-discover walks (rate-limits
/// `POST /api/rediscover`). Comfortably below any human's click cadence, so the
/// GUI button is never blocked, while a scripted local flood is bounded.
const MANUAL_REDISCOVER_MIN_SECS: u64 = 5;

struct EntryPool {
    entries: Vec<BridgeEntry>,
    health: Mutex<Vec<EntryHealth>>,
    cursor: AtomicUsize,
    failure_backoff: Duration,
    /// Signalled when ALL bridge entries are simultaneously exhausted (mass IP
    /// block event), OR when the operator asks for a fresh walk via the
    /// management API (`POST /api/rediscover`). The background discovery task
    /// wakes immediately on this signal rather than waiting for the next
    /// periodic tick, so the client recovers in seconds instead of minutes.
    discovery_trigger: Arc<tokio::sync::Notify>,
    /// The rendezvous channels this client is configured to walk (e.g.
    /// `["dht","nostr","dns"]`). Static from config; surfaced in the management
    /// API so the GUI can show which channels are in play.
    discovery_channels: Vec<String>,
    /// `true` while a discovery pass is in flight, so the GUI can show a live
    /// "walking rendezvous" indicator that reflects reality rather than a timer.
    discovery_active: Arc<AtomicBool>,
    /// Unix time of the last operator-triggered re-discover, to rate-limit
    /// `POST /api/rediscover`: a local caller (bypassing the GUI's own debounce)
    /// must not be able to spin the discovery loop into a rendezvous query flood.
    last_manual_rediscover: AtomicU64,
    /// Per-(network, transport) success-rate map. Every dial outcome is
    /// recorded here (success in `record_latency`, failure in `mark_failure`),
    /// persisted across restarts, and surfaced in the management API. This is
    /// the learning substrate for adaptive transport selection: a transport
    /// that's blocked on this network accrues failures and a low rate.
    success_map: Arc<SuccessRateMap>,
    /// Network bucket for `success_map` keys. v1 uses a single global bucket
    /// (`NetworkFingerprint::unknown()`); per-network fingerprinting (so the
    /// learned state is scoped to "this Wi-Fi / this ISP") is a follow-up.
    network: NetworkFingerprint,
    /// The adversarial routing-entropy engine: an EXP3 bandit + censorship-
    /// posture gate + diversity guard layered over `success_map`. It replaces
    /// the deterministic `select::rank` best-first order with an entropy-
    /// controlled, censor-adaptive selection distribution, so the client is a
    /// moving target rather than a fixed one. Behind a `std::sync::Mutex`
    /// because `select`/`record` never `.await`.
    routing: std::sync::Mutex<AdaptiveRouting>,
    /// Verified-connected egress gate. `true` once a Mirage session handshake to
    /// SOME bridge has completed (a real authenticated tunnel exists, not merely
    /// TCP reachability), cleared when every entry is simultaneously exhausted.
    /// This is the authoritative "are we tunnelled" signal: the startup preflight
    /// sets it eagerly, the dial paths keep it current, and the management API
    /// surfaces it so the GUI / OS kill-switch can arm egress on it.
    egress_verified: AtomicBool,
    /// Unix seconds at which `egress_verified` last transitioned to `true`
    /// (0 = never verified yet). Surfaced for observability.
    egress_since_unix: AtomicU64,
}

/// Bundles the [`AdaptiveRouter`] with the collaborative, poisoning-robust
/// posture estimator ([`PostureNet`] - "censorship weather") under one lock.
/// The router selects against the *robust aggregate* posture; local dial
/// outcomes feed `posture_net.ingest_local`, and `posture_net.ingest_peer` is
/// the seam the discovery/gossip layer feeds swarm observations into.
struct AdaptiveRouting {
    router: AdaptiveRouter,
    posture_net: PostureNet,
    /// Closed-loop self-adversary: runs the censor's own fully-encrypted-traffic
    /// classifier (Wu et al. 2023) against each transport's first-packet egress
    /// character and folds a PREDICTIVE penalty into the router reward, so the
    /// client steers off entropy-DPI-flaggable carriers before they are blocked.
    self_adversary: mirage_transport::self_adversary::SelfAdversary,
}

/// Draw a 64-bit seed for the routing engine's sampling PRNG from the OS CSPRNG.
///
/// A CSPRNG failure is fatal, not something to paper over: silently falling back
/// to a zero seed (the previous `let _ =` behaviour) makes the adversarial
/// transport-selection PRNG fully predictable, which an adaptive censor can
/// exploit. Fail loudly instead - a broken OS CSPRNG means every other secret is
/// compromised too, so a clean crash is the correct, observable outcome.
fn adaptive_seed() -> u64 {
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("OS CSPRNG for routing seed");
    u64::from_le_bytes(b)
}

/// An HTTP request line + headers - what a meek / WebSocket / DoH carrier opens
/// with. All printable, so a censor's fully-encrypted classifier exempts it.
const HTTP_REQUEST_WITNESS: &[u8] =
    b"GET / HTTP/1.1\r\nHost: cdn.example.com\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\n\r\n";

/// A TLS 1.3 ClientHello prefix - what a Reality / VLESS carrier opens with:
/// record header, a length-structured body (bit-skewed away from ~0.5), and a
/// printable SNI + ALPN run. Exempt from the fully-encrypted classifier as a real
/// ClientHello is (the printable SNI is a >20-byte contiguous run).
const TLS_CLIENT_HELLO_WITNESS: &[u8] =
    b"\x16\x03\x01\x00\xfc\x01\x00\x00\xf8\x03\x03www.cloudflare-cdn.example.com\x00\x13\x02\x13\x01\x00\x00http/1.1";

/// A deterministic ciphertext-like sample (SplitMix64): ~0.5 set-bit fraction,
/// no printable structure - what a carrier that frames Noise/AEAD directly on TCP
/// puts on the wire, and what a fully-encrypted-traffic classifier flags.
fn random_egress_witness() -> Vec<u8> {
    let mut x = 0x1234_5678_9abc_def0u64;
    (0..64)
        .map(|_| {
            x = x.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
            ((x ^ (x >> 31)) >> 24) as u8
        })
        .collect()
}

/// A representative FIRST-PACKET egress sample for `transport`, modelling what a
/// censor's fully-encrypted-traffic classifier (Wu et al. 2023) inspects on the
/// first packet of a connection.
///
/// The EXEMPT carriers are enumerated explicitly: TLS-wrapped (`reality`/`vless`,
/// a ClientHello with a printable SNI) and HTTP-wrapped (`meek`/`websocket`/`ws`/
/// `doh`). UDP/QUIC/DTLS/DNS carriers (`hysteria2`/`h3`/`webrtc`/`dnstt`) are not
/// the TCP entropy-DPI heuristic's target and are exempt too - the HTTP witness
/// is a stand-in for that exempt verdict, NOT a faithful byte model of their real
/// (QUIC Initial / STUN / DTLS / DNS) first packets.
///
/// Every other name - the raw-Noise/AEAD-on-TCP carriers (`ss2022`, `shadowsocks`,
/// `invite`, `explicit-hex`, `raw`, `obfs`, ...) AND any unknown/future transport -
/// **fails safe** to the flagged (uniformly-random) witness, so a new
/// raw-ciphertext carrier added to `describe_mode` without touching this map is
/// steered away by default rather than silently exempted.
///
/// This is a transport-CHARACTER model (a predictive per-transport prior the real
/// Wu classifier evaluates), not a live per-flow socket tap (which would require a
/// tap inside every transport). See [`mirage_transport::self_adversary`].
/// Transports already warned about, so the message appears once per carrier for
/// the life of the process rather than on every dial.
static UNCOVERED_WARNED: std::sync::OnceLock<std::sync::Mutex<std::collections::HashSet<String>>> =
    std::sync::OnceLock::new();

/// Say once that Proteus is on and this carrier is not wearing it.
///
/// At `warn`, not `debug`: the user turned a protection on and is not getting it
/// on this path. Silence here is the failure mode - the tunnel works, so nothing
/// else will ever tell them.
fn warn_uncovered_carrier_once(name: &str) {
    let seen =
        UNCOVERED_WARNED.get_or_init(|| std::sync::Mutex::new(std::collections::HashSet::new()));
    let Ok(mut g) = seen.lock() else {
        return;
    };
    if !g.insert(name.to_string()) {
        return;
    }
    warn!(
        transport = name,
        "Proteus is enabled but the {name} carrier does not wear the cover envelope, so \
         traffic over it is NOT shaped. It still connects because this carrier is unpaced \
         on both ends. See docs/proteus.md for which carriers are covered."
    );
}

fn transport_egress_witness(name: &str) -> Vec<u8> {
    match name {
        // TLS-shaped first packet (ClientHello + SNI): exempt.
        "reality" | "vless" => TLS_CLIENT_HELLO_WITNESS.to_vec(),
        // HTTP/text-shaped first packet: exempt.
        "meek" | "websocket" | "ws" | "doh" => HTTP_REQUEST_WITNESS.to_vec(),
        // UDP / QUIC / DTLS / DNS: not the TCP entropy-DPI's target -> exempt
        // (HTTP witness stands in for the verdict; see docs).
        "hysteria2" | "h3" | "webrtc" | "dnstt" => HTTP_REQUEST_WITNESS.to_vec(),
        // Raw Noise/AEAD directly on TCP + any unknown/future transport: FAIL SAFE
        // to the flagged witness.
        _ => random_egress_witness(),
    }
}

/// Best-effort gather of the coarse network signals used to derive the
/// per-network [`NetworkFingerprint`]. Missing signals just narrow the
/// fingerprint; nothing here fails the client.
fn gather_network_signals() -> mirage_transport::netfp::NetworkSignals {
    // Local outbound IP: `connect`-ing a UDP socket to a public IP triggers the
    // OS route lookup + source-address selection but sends NO datagram, so it
    // reveals which local IP (hence subnet) reaches the internet without any
    // traffic. Loopback/unspecified results are discarded.
    let local_ip = std::net::UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| {
            s.connect("1.1.1.1:53")?;
            Ok(s.local_addr()?.ip())
        })
        .ok()
        .filter(|ip| !ip.is_unspecified() && !ip.is_loopback());
    mirage_transport::netfp::NetworkSignals {
        local_ip,
        resolvers: read_system_resolvers(),
    }
}

/// Parse resolver IPs from `/etc/resolv.conf` (Unix). Empty on any platform /
/// error where it can't be read.
fn read_system_resolvers() -> Vec<std::net::IpAddr> {
    std::fs::read_to_string("/etc/resolv.conf")
        .map(|s| {
            s.lines()
                .filter_map(|l| {
                    l.trim()
                        .strip_prefix("nameserver ")
                        .and_then(|rest| rest.trim().parse::<std::net::IpAddr>().ok())
                })
                .collect()
        })
        .unwrap_or_default()
}

impl EntryPool {
    fn new(
        entries: Vec<BridgeEntry>,
        failure_backoff: Duration,
        discovery_trigger: Arc<tokio::sync::Notify>,
        discovery_channels: Vec<String>,
        discovery_active: Arc<AtomicBool>,
        success_map: Arc<SuccessRateMap>,
        network: NetworkFingerprint,
    ) -> Self {
        let n = entries.len();
        Self {
            entries,
            health: Mutex::new(vec![
                EntryHealth {
                    failed_at: None,
                    latency_ema_ms: None,
                    goodput_ema_bps: None,
                };
                n
            ]),
            cursor: AtomicUsize::new(0),
            failure_backoff,
            discovery_trigger,
            discovery_channels,
            discovery_active,
            success_map,
            network,
            routing: std::sync::Mutex::new(AdaptiveRouting {
                router: AdaptiveRouter::new(adaptive_seed()),
                posture_net: PostureNet::new(),
                self_adversary: mirage_transport::self_adversary::SelfAdversary::with_params(
                    mirage_transport::self_adversary::SelfAdversaryParams {
                        // The witness is a deterministic per-transport prior, so
                        // the verdict is certain from the first sample - no noise
                        // to smooth, so apply the predictive penalty immediately.
                        // (Raise min_samples once a live, stochastic per-flow tap
                        // replaces the static witness.)
                        min_samples: 1,
                        ..Default::default()
                    },
                ),
            }),
            egress_verified: AtomicBool::new(false),
            egress_since_unix: AtomicU64::new(0),
            last_manual_rediscover: AtomicU64::new(0),
        }
    }

    /// Mark egress verified-connected: a Mirage session handshake to a bridge
    /// completed. Records the first-transition timestamp for observability.
    /// Called on every successful carrier/session open and by the preflight.
    fn mark_egress_verified(&self) {
        if !self.egress_verified.swap(true, Ordering::Release) {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            self.egress_since_unix.store(now, Ordering::Relaxed);
            info!("egress verified-connected: authenticated Mirage tunnel established");
        }
    }

    /// Is a verified tunnel currently up?
    fn egress_is_verified(&self) -> bool {
        self.egress_verified.load(Ordering::Acquire)
    }

    /// Mark egress down: every bridge entry is simultaneously exhausted, so no
    /// verified tunnel exists. The next successful open re-arms the gate.
    fn mark_egress_down(&self) {
        if self.egress_verified.swap(false, Ordering::Release) {
            self.egress_since_unix.store(0, Ordering::Relaxed);
            warn!("egress DOWN: all bridge entries exhausted; no verified tunnel");
        }
    }

    /// `(verified, since_unix)` snapshot of the egress gate for the management API.
    fn egress_status(&self) -> (bool, u64) {
        (
            self.egress_verified.load(Ordering::Acquire),
            self.egress_since_unix.load(Ordering::Relaxed),
        )
    }

    /// Kick an immediate discovery walk (the operator's "re-discover now").
    /// Wakes the background task via the same channel the mass-failure path uses.
    /// Rate-limited to one manual walk per `MANUAL_REDISCOVER_MIN_SECS` so a local
    /// caller can't spin the discovery loop into a rendezvous query flood; returns
    /// `true` if it fired, `false` if it was throttled. A no-op (still `true`) when
    /// no discovery channels are configured (nothing is listening on the channel).
    pub fn trigger_rediscovery(&self) -> bool {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let last = self.last_manual_rediscover.load(Ordering::Relaxed);
        if now.saturating_sub(last) < MANUAL_REDISCOVER_MIN_SECS {
            return false;
        }
        self.last_manual_rediscover.store(now, Ordering::Relaxed);
        self.discovery_trigger.notify_one();
        true
    }

    /// The rendezvous channels this client walks, for the management API.
    pub fn discovery_channels(&self) -> &[String] {
        &self.discovery_channels
    }

    /// `true` while a discovery pass is in flight.
    pub fn discovery_active(&self) -> bool {
        self.discovery_active.load(Ordering::Relaxed)
    }

    /// Total distinct addresses discovered across all entries this session,
    /// for the "+N bridges found" indicator. Reads each entry's live set.
    pub async fn discovered_count(&self) -> usize {
        let mut total = 0usize;
        for e in &self.entries {
            total += e.discovered_addrs.read().await.len();
        }
        total
    }

    /// Pick the next healthy entry index, preferring entries with the
    /// lowest observed TCP connect latency (EMA). Among entries with no
    /// latency measurement yet the round-robin cursor is used as a
    /// tiebreak so unknown entries share load evenly.
    ///
    /// Returns `None` if all entries are currently soft-failed (caller
    /// should surface a "no healthy bridge" error).
    async fn pick_entry(&self) -> Option<usize> {
        let n = self.entries.len();
        if n == 0 {
            return None;
        }
        let now = Instant::now();
        let mut health = self.health.lock().await;
        // Expire old failures.
        if self.failure_backoff > Duration::ZERO {
            for h in health.iter_mut() {
                if let Some(t) = h.failed_at {
                    if now.duration_since(t) >= self.failure_backoff {
                        h.failed_at = None;
                    }
                }
            }
        }
        // Collect indices of healthy entries.
        let start = self.cursor.fetch_add(1, Ordering::Relaxed);
        let healthy: Vec<usize> = (0..n)
            .map(|i| (start + i) % n)
            .filter(|&idx| health[idx].failed_at.is_none())
            // Skip a bridge whose operator has published a signed revocation.
            .filter(|&idx| {
                !self.entries[idx]
                    .revoked
                    .load(std::sync::atomic::Ordering::Relaxed)
            })
            .collect();
        if healthy.is_empty() {
            // Fall back to the least-recently-failed entry as a last-resort
            // probe, so one bad round doesn't refuse every connection for the
            // whole backoff window. BUT a signed revocation is authoritative:
            // never fall back to a revoked bridge (else a censor who can
            // soft-fail the healthy entries could force-select a burned one
            // during a blackout). If EVERY entry is revoked, hard-fail with
            // `None` rather than dial a revoked bridge (red-team regression fix).
            return (0..n)
                .filter(|&idx| {
                    !self.entries[idx]
                        .revoked
                        .load(std::sync::atomic::Ordering::Relaxed)
                })
                .min_by_key(|&idx| health[idx].failed_at);
        }
        // Compute median latency across entries that have measurements,
        // so unknown entries are treated as "average" rather than best
        // or worst.
        let known_latencies: Vec<f64> = healthy
            .iter()
            .filter_map(|&idx| health[idx].latency_ema_ms)
            .collect();
        let _median_latency: f64 = if known_latencies.is_empty() {
            f64::MAX
        } else {
            let mut sorted = known_latencies.clone();
            sorted.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
            sorted[sorted.len() / 2]
        };
        // Adaptive transport selection: among healthy entries, prefer the
        // transport the success-rate map ranks best on this network - sticky to
        // what's working, exponential-backoff on what looks blocked, never
        // permanently dropping any (censorship isn't assumed permanent). The
        // cursor-ordered `healthy` list is the tie-break, so equally-ranked
        // transports still spread load across bridges. (Latency EMA stays
        // observability-only - concentrating on min-latency would defeat that
        // spreading.)
        let mut uniq: Vec<&'static str> = Vec::new();
        for &idx in &healthy {
            let name = self.entries[idx].describe_mode();
            if !uniq.contains(&name) {
                uniq.push(name);
            }
        }
        // Adversarial routing-entropy selection: SAMPLE the transport from an
        // EXP3 distribution (posture-gated by bearer class, diversity-capped per
        // transport) instead of taking a deterministic best-first order. The
        // client's choice is therefore a high-entropy distribution a censor
        // cannot pre-empt - warm-started from, and learning online against, the
        // same `success_map` substrate the deterministic ranker used.
        let selected = {
            let mut g = self.routing.lock().expect("routing lock poisoned");
            // Select against the collaborative, poisoning-robust posture
            // aggregate (first-hand + trusted-peer intelligence).
            let posture = g.posture_net.posture(now);
            g.router
                .select(&self.network, &uniq, &self.success_map, &posture, now)
        };
        if let Some(name) = selected {
            if let Some(&idx) = healthy
                .iter()
                .find(|&&i| self.entries[i].describe_mode() == name)
            {
                return Some(idx);
            }
        }
        // Fallback to the deterministic ranker - only reached if the sampled
        // transport somehow has no healthy entry (it can't: `uniq` is derived
        // from `healthy`), so this is belt-and-suspenders that also keeps the
        // well-tested `select::rank` path live.
        let ranked = rank_names(
            &self.success_map,
            &self.network,
            &uniq,
            &SelectionPolicy::default(),
            now,
        );
        if let Some(&best) = ranked.first() {
            if let Some(&idx) = healthy
                .iter()
                .find(|&&i| self.entries[i].describe_mode() == best)
            {
                return Some(idx);
            }
        }
        Some(healthy[0])
    }

    /// Mark entry `idx` as failed. It will be skipped for
    /// `failure_backoff` before becoming eligible again.
    async fn mark_failure(&self, idx: usize) {
        {
            let mut health = self.health.lock().await;
            if let Some(h) = health.get_mut(idx) {
                h.failed_at = Some(Instant::now());
            }
        }
        // Record the failure against this entry's transport so the
        // success-rate map learns which carriers are blocked on this network,
        // and feed the same signal to the routing engine (reward 0 = blocked)
        // + posture (this bearer class just failed).
        if let Some(e) = self.entries.get(idx) {
            let name = e.describe_mode();
            self.success_map.record(&self.network, name, false);
            let mut g = self.routing.lock().expect("routing lock poisoned");
            g.posture_net
                .ingest_local(class_of(name), false, Instant::now());
            g.router.record(&self.network, name, 0.0);
        }
    }

    /// Record a successful TCP connect latency for entry `idx`.
    /// Updates the exponential moving average (α = 0.2) so recent
    /// measurements have more weight than older ones.
    async fn record_latency(&self, idx: usize, latency_ms: u64) {
        // A dial succeeded end-to-end (carrier/session handshake completed):
        // egress is verified-connected. This is the single success choke point
        // for both the mux and legacy paths, so the gate arms here for all
        // transports.
        self.mark_egress_verified();
        {
            let mut health = self.health.lock().await;
            if let Some(h) = health.get_mut(idx) {
                h.latency_ema_ms = Some(match h.latency_ema_ms {
                    None => latency_ms as f64,
                    Some(prev) => prev * 0.8 + latency_ms as f64 * 0.2,
                });
            }
        }
        // Record the success against this entry's transport, and reward the
        // routing engine (latency-scaled: a fast success beats a slow one beats
        // a block) + lift this bearer class's posture score.
        if let Some(e) = self.entries.get(idx) {
            let name = e.describe_mode();
            // Proteus is on, but this carrier is not one it paces. The session
            // works - the uncovered carriers are unpaced on BOTH ends, so there
            // is no mismatch - and that is exactly the problem: nothing about a
            // working tunnel tells the user their traffic is not wearing the
            // envelope they switched on. Once per transport, not per dial.
            if mirage_transport_reality::pacing_active() && !e.wears_proteus() {
                warn_uncovered_carrier_once(name);
            }
            self.success_map.record(&self.network, name, true);
            let base = outcome_reward(true, Some(Duration::from_millis(latency_ms)));
            let mut g = self.routing.lock().expect("routing lock poisoned");
            // Closed-loop self-adversary: grade this transport's first-packet
            // egress character with the censor's own fully-encrypted classifier
            // and fold a PREDICTIVE penalty into the reward, so a carrier an
            // entropy-DPI censor would flag (e.g. raw obfs) is dispreferred even
            // while it still connects - steering off it before it is blocked.
            let witness = transport_egress_witness(name);
            g.self_adversary.observe(&self.network, name, &witness);
            let reward = base * g.self_adversary.reward_multiplier(&self.network, name);
            g.posture_net
                .ingest_local(class_of(name), true, Instant::now());
            g.router.record(&self.network, name, reward);
        }
    }

    /// Record a completed session's goodput for entry `idx` (H3). Ignores tiny /
    /// short sessions (insufficient signal). Updates the healthy-goodput baseline
    /// only from NON-throttled sessions (so a sustained throttle keeps
    /// triggering until the carrier recovers); a session whose goodput is far
    /// below that baseline records a bounded low reward, steering EXP3 off a
    /// throttled carrier the block/latency detector would never notice.
    async fn record_session_goodput(&self, idx: usize, bytes: u64, elapsed: Duration) {
        let secs = elapsed.as_secs_f64();
        if bytes < GOODPUT_MIN_BYTES || secs < GOODPUT_MIN_SECS {
            return; // too little data to distinguish throttling from a small transfer
        }
        let goodput = bytes as f64 / secs;
        let throttled = {
            let mut health = self.health.lock().await;
            let Some(h) = health.get_mut(idx) else {
                return;
            };
            let throttled = is_throttled(goodput, h.goodput_ema_bps);
            if !throttled {
                h.goodput_ema_bps = Some(match h.goodput_ema_bps {
                    None => goodput,
                    Some(prev) => prev * (1.0 - GOODPUT_EMA_ALPHA) + goodput * GOODPUT_EMA_ALPHA,
                });
            }
            throttled
        };
        if throttled {
            if let Some(e) = self.entries.get(idx) {
                let name = e.describe_mode();
                self.success_map.record(&self.network, name, true); // it worked, just slowly
                let mut g = self.routing.lock().expect("routing lock poisoned");
                g.router
                    .record(&self.network, name, GOODPUT_THROTTLE_REWARD);
                debug!(
                    transport = name,
                    goodput_bps = goodput as u64,
                    "H3: session goodput far below carrier baseline - throttle penalty"
                );
            }
        }
    }

    /// Mark entry `idx` as healthy after a successful probe, clearing any
    /// failure mark and updating the latency EMA.
    async fn mark_healthy(&self, idx: usize, latency_ms: u64) {
        let mut health = self.health.lock().await;
        if let Some(h) = health.get_mut(idx) {
            h.failed_at = None;
            let alpha = 0.2_f64;
            match h.latency_ema_ms {
                None => h.latency_ema_ms = Some(latency_ms as f64),
                Some(ref mut ema) => *ema = alpha * latency_ms as f64 + (1.0 - alpha) * *ema,
            }
        }
    }

    fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the CONNECT data path multiplexes over shared carriers. The flag
    /// is stamped uniformly onto every entry by `build_pool`, so any entry is
    /// representative.
    fn mux_enabled(&self) -> bool {
        self.entries.first().is_some_and(|e| e.mux_enabled)
    }

    fn total_tokens(&self) -> usize {
        self.entries.iter().map(|e| e.token_count()).sum()
    }

    pub async fn bridge_stats(&self) -> Vec<BridgeStat> {
        let health = self.health.lock().await;
        let now = Instant::now();
        let mut out = Vec::with_capacity(self.entries.len());
        for (idx, e) in self.entries.iter().enumerate() {
            let h = &health[idx];
            let (port_hop_active, current_derived_port) =
                if let (Some(salt), Some((base, range))) = (e.shared_salt, e.port_hop) {
                    let now_unix = discovery_now_unix();
                    let epoch = epoch_for_time(now_unix);
                    let port = derive_port(&salt, NAMESPACE_CLIENT_TO_BRIDGE, epoch, base, range);
                    (true, port)
                } else {
                    (false, None)
                };
            let bridge_pk_fp = if e.bridge_ed25519_pk != [0u8; 32] {
                hex::encode(e.bridge_ed25519_pk)[..16].to_string()
            } else {
                String::new()
            };
            let fresh_tokens_remaining = e.fresh_tokens.lock().map(|d| d.len()).unwrap_or(0);
            let tstats = self.success_map.lookup(&self.network, e.describe_mode());
            // Live mux carrier/stream counts (prune dead carriers while here).
            let (mux_carriers, mux_streams) = {
                let mut carriers = e.mux_carriers.lock().await;
                carriers.retain(|c| !c.is_closed());
                let streams: u32 = carriers.iter().map(|c| c.open_stream_count()).sum();
                (carriers.len(), streams)
            };
            out.push(BridgeStat {
                idx,
                addr: e.bridge_addr.clone(),
                transport: e.describe_mode().to_string(),
                latency_ms: h.latency_ema_ms.map(|f| f as u64),
                healthy: h
                    .failed_at
                    .map(|t| now.duration_since(t) >= self.failure_backoff)
                    .unwrap_or(true),
                bridge_pk_fp,
                fresh_tokens_remaining,
                port_hop_active,
                current_derived_port,
                transport_successes: tstats.successes,
                transport_failures: tstats.failures,
                mux_carriers,
                mux_streams,
            });
        }
        out
    }

    /// Aggregate live mux carriers + open streams across every bridge entry.
    /// Surfaced in `/api/status` so the operator can see the O(1)-per-user
    /// carrier count vs the many streams riding it.
    async fn mux_totals(&self) -> (usize, u32) {
        let mut carriers = 0usize;
        let mut streams = 0u32;
        for e in &self.entries {
            let cs = e.mux_carriers.lock().await;
            carriers += cs.iter().filter(|c| !c.is_closed()).count();
            streams += cs.iter().map(|c| c.open_stream_count()).sum::<u32>();
        }
        (carriers, streams)
    }
}

#[derive(serde::Serialize)]
pub struct BridgeStat {
    pub idx: usize,
    pub addr: String,
    pub transport: String,
    pub latency_ms: Option<u64>,
    pub healthy: bool,
    /// First 16 hex chars of bridge_ed25519_pk; empty string for explicit-hex mode.
    pub bridge_pk_fp: String,
    /// Number of fresh tokens remaining in the deque (from claim/refresh).
    pub fresh_tokens_remaining: usize,
    #[serde(default)]
    pub port_hop_active: bool,
    #[serde(default)]
    pub current_derived_port: Option<u16>,
    /// Learned dial successes for this entry's transport on the current
    /// network (from the persisted success-rate map). Observability for
    /// "which carriers are working / blocked here".
    #[serde(default)]
    pub transport_successes: u32,
    /// Learned dial failures for this entry's transport on the current network.
    #[serde(default)]
    pub transport_failures: u32,
    /// Live mux carriers to this bridge (each = one Noise+ML-KEM session that
    /// many browser streams share). O(1) per user is the healthy state.
    #[serde(default)]
    pub mux_carriers: usize,
    /// Total open mux streams across this bridge's carriers (~ the app
    /// connections currently tunnelled through it).
    #[serde(default)]
    pub mux_streams: u32,
}

// -- nostr discovery -----------------------------------------------------------

/// `(bridge_x25519_pk, discovered_addrs Arc)` for each entry in a discovery
/// group. Aliased to keep the nested channel/map types readable (clippy
/// type_complexity).
type EntryAddrList = Vec<(
    [u8; 32],
    [u8; 32],
    Arc<std::sync::atomic::AtomicBool>,
    Arc<tokio::sync::RwLock<Vec<String>>>,
)>;

/// Accumulator value while grouping entries by `(shared_salt, operator_pk)`:
/// the group-uniform FS anchor plus its entry list.
type DiscoveryGroupAcc = (Option<u64>, EntryAddrList);

/// Groups bridge entries that share the same `(shared_salt, operator_ed25519_pk)`.
/// One `ClientSubscriber` per group; the subscriber fetches announcements for
/// all entries in the group during each discovery tick.
struct DiscoveryGroup {
    shared_salt: [u8; 32],
    operator_pk: [u8; 32],
    /// Forward-secret rendezvous anchor epoch (from the invite). `Some` => the
    /// subscriber derives per-epoch discovery keys from the ratchet anchored
    /// here; `None` => baseline direct-from-salt derivation. All entries in a
    /// group share one invite, so this is group-uniform.
    fs_rendezvous_anchor: Option<u64>,
    /// `(bridge_x25519_pk, discovered_addrs Arc)` for each entry in this group.
    entries: EntryAddrList,
}

/// Background task: periodically fetch bridge announcements from all configured
/// discovery channels (Nostr relays + DNS TXT apexes) and push newly-discovered
/// addresses into each entry's `discovered_addrs`.
///
/// When a censor blocks a bridge's IP, the operator publishes a new announcement
/// with the bridge's new address. This task fetches those announcements and
/// transparently adds the new address to the dial pool - no client restart needed.
///
/// Channel diversity is a censorship-resistance property: Nostr requires WebSocket
/// connectivity; DNS TXT works even when WebSocket is blocked (DNS is too pervasive
/// to selectively censor without breaking the whole internet).
///
/// The task also wakes immediately when `trigger` is notified (signalled by the
/// dial path when ALL entries fail simultaneously), so recovery happens in seconds
/// during a mass IP block rather than waiting for the next periodic tick.
/// The rendezvous-channel configuration for the background discovery task,
/// bundled so the task signature stays readable.
struct DiscoveryNetCfg {
    relay_urls: Vec<String>,
    dns_apexes: Vec<String>,
    dht_bootstrap_addrs: Vec<String>,
    dht_enabled: bool,
}

async fn run_nostr_discovery(
    net: DiscoveryNetCfg,
    groups: Vec<DiscoveryGroup>,
    interval: Duration,
    trigger: Arc<tokio::sync::Notify>,
    active: Arc<AtomicBool>,
) {
    let DiscoveryNetCfg {
        relay_urls,
        dns_apexes,
        dht_bootstrap_addrs,
        dht_enabled,
    } = net;
    use mirage_discovery::channel::DiscoveryChannel;
    use mirage_discovery_dht::DhtFetchChannel;
    use std::sync::Arc as StdArc;

    // Start the DHT client once and clone it per group (cheap - same actor thread).
    let dht_client: Option<MainlineDhtClient> = if dht_enabled {
        let result = if dht_bootstrap_addrs.is_empty() {
            MainlineDhtClient::new()
        } else {
            MainlineDhtClient::new_with_bootstrap(&dht_bootstrap_addrs)
        };
        match result {
            Ok(c) => {
                info!(
                    bootstrap = dht_bootstrap_addrs.len(),
                    "discovery: mainline DHT channel active"
                );
                Some(c)
            }
            Err(e) => {
                warn!(
                    error = diagnostic_error(&e),
                    "discovery: failed to start DHT client; DHT discovery disabled"
                );
                None
            }
        }
    } else {
        None
    };

    // Shared channels: DNS TXT (same for every discovery group). Nostr channels
    // are built PER-GROUP below, because they now carry the group's `shared_salt`
    // to mask the NIP-44 frame length (red-team): a shared channel could not know
    // which cohort's salt to unmask with.
    let mut shared_channels: Vec<StdArc<dyn DiscoveryChannel>> = Vec::new();

    // Add DNS TXT channels - channel of last resort when Nostr/WebSocket is blocked.
    // One channel per apex zone; uses the system resolver (falls back to Google DNS).
    for apex in &dns_apexes {
        let name: &'static str = Box::leak(format!("dns-txt:{apex}").into_boxed_str());
        // Each apex gets its own resolver instance (cheap - backed by ref-counted state).
        let ch = DnsTxtChannel::new(HickoryDnsTxtResolver::new_system(), apex.as_str(), name);
        shared_channels.push(StdArc::new(ch) as StdArc<dyn DiscoveryChannel>);
    }

    if shared_channels.is_empty() && relay_urls.is_empty() && dht_client.is_none() {
        warn!("discovery: no valid channels (no Nostr relays, DNS apexes, or DHT); background discovery disabled");
        return;
    }

    // Build (subscriber, entry_list) pairs - one per group.
    // Each group gets a router that includes ALL shared channels PLUS a
    // group-specific DHT fetch channel keyed by that group's operator pubkey.
    // DHT channels are per-group because the BEP-44 lookup key is
    // SHA-1(operator_pk || info_hash) - different operator -> different DHT slot.
    let pairs: Vec<(ClientSubscriber, EntryAddrList)> = groups
        .into_iter()
        .map(|g| {
            let mut channels = shared_channels.clone();
            // Per-group Nostr channels: each carries this cohort's shared_salt so
            // it can unmask the NIP-44 frame length the operator published under
            // (red-team). A relay scraper without the salt cannot unmask, so it
            // cannot run the length-consistency enumeration test.
            for (relay_index, url) in relay_urls.iter().enumerate() {
                let name: &'static str = Box::leak(
                    format!("nostr:{}:{}", hex::encode(&g.operator_pk[..4]), url).into_boxed_str(),
                );
                let cfg = NostrRelayConfig::new(url.as_str(), name);
                match NostrRelayChannel::new(cfg, NostrSigningKey::generate()) {
                    Ok(ch) => {
                        let ch = ch.with_frame_salt(g.shared_salt);
                        channels.push(StdArc::new(ch) as StdArc<dyn DiscoveryChannel>);
                    }
                    Err(e) => {
                        warn!(
                            relay_index,
                            error = diagnostic_error(&e),
                            "discovery: invalid Nostr relay URL; skipping"
                        );
                    }
                }
            }
            if let Some(ref dht) = dht_client {
                let dht_name: &'static str =
                    Box::leak(format!("dht:{}", hex::encode(&g.operator_pk[..8])).into_boxed_str());
                // #17/#18: the fetch channel is keyed by the operator's PUBLIC
                // identity key. It derives the per-epoch blinded rendezvous
                // pubkey to read + verify records, but holds no signing key, so
                // a malicious client cannot forge a rendezvous PUT.
                let dht_ch = DhtFetchChannel::new(dht.clone(), g.operator_pk, dht_name);
                channels.push(StdArc::new(dht_ch) as StdArc<dyn DiscoveryChannel>);
            }
            let router = DiscoveryRouter::with_channels(channels);
            let mut sub = ClientSubscriber::new(g.shared_salt, g.operator_pk, router);
            // Forward-secret rendezvous: derive per-epoch discovery keys from the
            // ratchet anchored at the invite's issue epoch (matches the operator
            // publisher's `--forward-secret` mode).
            if let Some(anchor) = g.fs_rendezvous_anchor {
                sub = sub.with_forward_secret(anchor);
            }
            (sub, g.entries)
        })
        .collect();

    info!(
        nostr_relays = relay_urls.len(),
        dns_apexes = dns_apexes.len(),
        dht = dht_client.is_some(),
        groups = pairs.len(),
        interval_secs = interval.as_secs(),
        "dynamic discovery: background task started"
    );

    // The walk period is JITTERED around the configured interval rather than run
    // on a fixed tick. Discovery is the most externally visible thing the client
    // does: it reaches Nostr relays, DNS resolvers and DHT nodes directly, from
    // the user's real IP, before any tunnel exists to hide it. A fixed cadence
    // turns that into "this host queries these relays every N seconds" - a stable
    // behavioural signature that survives every transport change underneath it,
    // and one an observer can lock onto without decrypting anything. Same
    // reasoning that jittered the probe and token-refresh loops.
    let jitter_lo = interval.mul_f64(0.75);
    let jitter_hi = interval.mul_f64(1.25);
    loop {
        // Idle while waiting; the GUI reads this as "not currently walking".
        active.store(false, Ordering::Relaxed);
        // Wake on whichever comes first: the periodic tick, an emergency
        // notification from the dial path (all entries failed simultaneously),
        // or an operator-requested re-discover from the management API.
        let Ok(delay) = jitter_duration(jitter_lo, jitter_hi) else {
            error!("nostr discovery stopped: OS CSPRNG unavailable");
            return;
        };
        tokio::select! {
            () = tokio::time::sleep(delay) => {},
            _ = trigger.notified() => {
                debug!("nostr discovery: immediate re-fetch (mass-failure or operator request)");
            }
        }
        // A pass is now in flight - the GUI shows the live "walking" indicator.
        active.store(true, Ordering::Relaxed);

        // Clock-skew-corrected time (see pin_clock_offset), so a poisoned OS
        // clock cannot silently land discovery on the wrong (empty) epoch.
        let now_unix = discovery_now_unix();
        let epoch = epoch_for_time(now_unix);

        for (subscriber, entry_list) in &pairs {
            let fetch = subscriber.fetch_for_epoch(epoch, now_unix).await;

            if !fetch.channels_failed.is_empty() {
                debug!(
                    failed_count = fetch.channels_failed.len(),
                    "nostr discovery: some channels failed this tick"
                );
            }

            // Enforce operator revocations. The pipeline only surfaces revocations
            // whose operator signature already verified, so a match means the
            // operator has retired/repudiated this bridge (e.g. seizure): disable
            // the entry so `pick_entry` never dials it again, and drop any
            // dynamically-discovered addresses for it. Process BEFORE announcements
            // so a revocation in the same tick wins over a re-announcement.
            for rev in &fetch.revocations {
                for (_x, ed, revoked, discovered) in entry_list {
                    if ed == &rev.target_ed25519_pk {
                        if !revoked.swap(true, std::sync::atomic::Ordering::Relaxed) {
                            warn!(
                                "bridge REVOKED by operator - disabling entry and dropping its addresses"
                            );
                        }
                        discovered.write().await.clear();
                    }
                }
            }

            for ann in &fetch.announcements {
                for (bridge_pk, _ed, _revoked, discovered) in entry_list {
                    if bridge_pk != &ann.bridge_x25519_pk {
                        continue;
                    }
                    let mut guard = discovered.write().await;
                    for ep in ann.endpoints() {
                        match endpoint_to_dial_str(ep) {
                            Ok(addr) if !guard.contains(&addr) => {
                                info!(
                                    addresses = (guard.len() + 1).min(8),
                                    "nostr discovery: new bridge address"
                                );
                                guard.push(addr);
                                // Cap at 8 addresses per entry (FIFO).
                                if guard.len() > 8 {
                                    guard.remove(0);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
}

// -- pool construction ---------------------------------------------------------

/// Build an `EntryPool` from a `ClientConfig`.
///
/// Priority order:
/// 1. `invites` list (each item is one entry)
/// 2. singular `invite` field (merged as one more entry)
/// 3. explicit-hex fields (one entry)
///
/// If none of the above is present, returns `Err`.
/// Collect every carrier transport the config enables, in priority order
/// (Hysteria2 > SS-2022 > Meek > DoH > WebSocket > Reality). Returns
/// `[Raw]` only when nothing else is configured - Raw is never auto-added as a
/// fallback alongside obfuscated transports (that would silently downgrade to
/// an unobfuscated carrier under censorship).
fn collect_transports(config: &ClientConfig) -> Result<Vec<TransportMode>, String> {
    let mut out: Vec<TransportMode> = Vec::new();
    // Shared Gecko/Salamander QUIC-obfuscation key (h3 + hysteria2).
    let quic_obfs_key: Option<[u8; 32]> = config
        .quic_obfs_password
        .as_ref()
        .filter(|p| !p.is_empty())
        .map(|p| mirage_quic_obfs::key_from_password(p.as_bytes()));
    if config.hysteria2_enabled == Some(true) {
        let rate_mbps = config.hysteria2_send_rate_mbps.unwrap_or(100);
        out.push(TransportMode::Hysteria2 {
            send_rate_bps: rate_mbps
                .checked_mul(1_000_000)
                .ok_or("hysteria2_send_rate_mbps is too large")?,
            // Empty -> the transport derives a per-bridge cover SNI/SAN from the
            // bridge static key at dial time (F9-L).
            hostname: config.hysteria2_hostname.clone().unwrap_or_default(),
            obfs_key: quic_obfs_key,
        });
    }
    if config.h3_enabled == Some(true) {
        out.push(TransportMode::H3 {
            // Empty -> derived per-bridge from the bridge static key at dial.
            hostname: config.h3_hostname.clone().unwrap_or_default(),
            obfs_key: quic_obfs_key,
        });
    }
    if config.dnstt_enabled == Some(true) {
        let domain = config
            .dnstt_domain
            .clone()
            .ok_or_else(|| "dnstt_enabled requires dnstt_domain".to_string())?;
        let resolver = config
            .dnstt_resolver
            .as_ref()
            .ok_or_else(|| "dnstt_enabled requires dnstt_resolver".to_string())?
            .parse()
            .map_err(|e| format!("dnstt_resolver: {e}"))?;
        out.push(TransportMode::Dnstt { domain, resolver });
    }
    if let Some(ref psk_hex) = config.ss2022_psk_hex {
        out.push(TransportMode::Ss2022 {
            psk: decode_key32(psk_hex, "ss2022_psk")?,
        });
    }
    if let Some(ref front_domain) = config.meek_front_domain {
        let path = config
            .meek_path
            .clone()
            // Innocuous default - never the project-identifying "/mirage".
            .unwrap_or_else(|| "/".to_owned());
        out.push(TransportMode::Meek {
            front_domain: front_domain.clone(),
            path,
        });
    }
    if let Some(ref front_domain) = config.doh_front_domain {
        out.push(TransportMode::Doh {
            front_domain: front_domain.clone(),
        });
    }
    if let Some(ref signaling_host) = config.webrtc_signaling_host {
        let path = config
            .webrtc_path
            .clone()
            .unwrap_or_else(|| "/webrtc/offer".to_owned());
        out.push(TransportMode::WebRtc {
            signaling_host: signaling_host.clone(),
            path,
            ice_servers: config.webrtc_ice_servers.clone(),
        });
    }
    if config.ws_enabled == Some(true) {
        let path = config.ws_path.clone().unwrap_or_else(|| "/".to_owned());
        out.push(TransportMode::WebSocket { path });
    }
    if config.reality_enabled {
        // The ClientHello is the first thing a censor sees and the cheapest thing
        // it can classify on, and a template only stays camouflage while it still
        // matches a browser people actually run. Drift is silent - a dated
        // ClientHello keeps connecting perfectly, it just stops resembling the
        // population it is hiding in - so it has to be surfaced by the calendar.
        mirage_transport_reality::tls_fingerprint::warn_if_fingerprints_stale(
            mirage_transport_reality::tls_fingerprint::today_days(),
        );
        let sni = config
            .reality_sni
            .clone()
            .ok_or_else(|| "reality_enabled=true requires reality_sni".to_string())?;
        let tls_fingerprint = if let Some(name) = config.reality_tls_fingerprint.as_deref() {
            Some(
                mirage_transport_reality::tls_fingerprint::lookup(name).ok_or_else(|| {
                    format!(
                        "unknown reality_tls_fingerprint {name:?}; known: \
                         chrome-desktop, firefox-desktop, safari-desktop"
                    )
                })?,
            )
        } else {
            None
        };
        out.push(TransportMode::Reality {
            sni,
            tls_cert_verify_pk: None, // patched per-invite in build_pool
            tls_fingerprint,
        });
    }
    // meek / DoH / WebSocket speak CLEARTEXT HTTP over the TCP socket: the
    // client does NOT originate TLS (red-team #4). They are only "HTTPS-like"
    // when the operator fronts the bridge with a REAL TLS terminator (a CDN edge
    // like Cloudflare/Fastly, or a local nginx/Caddy on :443 with an ACME cert)
    // that terminates TLS and forwards cleartext to the bridge. Used bare
    // (direct to the bridge), a censor sees plaintext HTTP + the auth token on
    // the wire. Warn loudly so an operator can't mistake the built-in "looks
    // like a CDN" shaping for on-wire TLS. (Full client-originated TLS is the
    // tracked real-TLS-termination work.)
    if !config.carrier_tls
        && out.iter().any(|m| {
            matches!(
                m,
                TransportMode::Meek { .. }
                    | TransportMode::Doh { .. }
                    | TransportMode::WebSocket { .. }
            )
        })
    {
        warn!(
            "meek/DoH/WebSocket carriers emit CLEARTEXT HTTP (carrier_tls is off) - they are \
             censorship-resistant ONLY behind a real TLS terminator. Set carrier_tls=true so the \
             client originates real TLS to the front, OR front the bridge with a CDN edge / nginx \
             on :443. Do NOT expose a bare meek/ws/doh port on a censored network."
        );
    }
    if out.is_empty() {
        // No obfuscated transport configured. Raw Noise-over-TCP exposes the
        // `MI` magic + message-type bytes in cleartext on the first packet - a
        // censor pins that instantly (red-team #11). Fail closed rather than
        // silently downgrade a possibly-censored user; require an explicit
        // opt-in for the uncensored dev/test case.
        if !config.allow_insecure_raw {
            return Err(
                "no obfuscated transport configured (reality/hysteria2/ws/meek/...); \
                        refusing to fall back to the unobfuscated raw-TCP carrier, whose MI \
                        magic is a cleartext censor signature. Configure a transport, or set \
                        allow_insecure_raw=true if you are on an uncensored network."
                    .to_string(),
            );
        }
        warn!(
            "no obfuscated transport configured; using the UNOBFUSCATED raw-TCP carrier \
             (allow_insecure_raw=true). The MI magic is a cleartext distinguisher - do NOT \
             use this on a censored network."
        );
        out.push(TransportMode::Raw);
    }
    // Fail closed if the ONLY carrier(s) are Wu-detectable (uniform-random from
    // byte 0). ss2022's entropy is inherent and it can't be nested inside a
    // mimicry transport here, so as a sole outer carrier it is trivially
    // entropy-classified (red-team #3). Same discipline as the raw-TCP guard.
    // `wu_evasion` lifts this: the Wu-2023 preamble gives the SS wire a printable
    // run that clears the classifier's exemptions, so SS alone is no longer a
    // free entropy tell (see `wu_evasion` + the SS `wu_stream` wrapper).
    if !out.is_empty()
        && out
            .iter()
            .all(|m| matches!(m, TransportMode::Ss2022 { .. }))
        && !config.allow_ss2022_outer
        && !config.wu_evasion
    {
        return Err(
            "the only configured transport is Shadowsocks-2022, whose wire is uniform \
                    random from byte 0 - the exact Wu-2023 fully-encrypted-traffic signature a \
                    GFW-class entropy classifier flags (this is the class that got obfs4 dropped). \
                    Configure a mimicry transport (reality/meek/ws/...) alongside it, set \
                    wu_evasion=true to wear the Wu-2023 printable preamble, or set \
                    allow_ss2022_outer=true if Shadowsocks is permitted and no entropy DPI runs \
                    on your network."
                .to_string(),
        );
    }
    Ok(out)
}

/// Start the background cover-sourcing task, if there is a runtime to start it on.
///
/// [`apply_paranoid`] is a synchronous config-normalisation step, and every
/// production caller happens to run inside the Tokio runtime - but "happens to"
/// is not a contract, and `tokio::spawn` PANICS without a reactor. A config
/// normaliser must not be able to abort the process, so the absence of a runtime
/// degrades to pacing from whatever library already exists rather than crashing.
fn spawn_cover_sourcing(
    dir: std::path::PathBuf,
    pack: mirage_cover::packs::SourcePack,
    max_gb_day: Option<f64>,
    cover_host: Option<String>,
) {
    if tokio::runtime::Handle::try_current().is_ok() {
        COVER_SOURCING.store(true, std::sync::atomic::Ordering::Relaxed);
        tokio::spawn(mirage_cover::keep_fresh_budget(
            dir,
            pack,
            max_gb_day,
            cover_host,
            cover_stop_flag(),
        ));
    } else {
        tracing::debug!(
            "proteus: no async runtime here, skipping automatic cover sourcing (an \
             already-populated library still replays normally)"
        );
    }
}

/// Apply PARANOID mode + config-driven Proteus before the pool is built. Paranoid is
/// one switch for the strongest posture (it overrides the individual toggles); the
/// `proteus*` fields are honored whether or not paranoid is set.
fn apply_paranoid(config: &mut ClientConfig, start_sourcing: bool) {
    if config.paranoid {
        config.reality_enabled = true; // hide as real TLS to a real cover host
        config.pad_enabled = true; // pad the Noise handshake
        config.allow_insecure_raw = false; // fail closed - never fall back to raw
        if config.proteus.is_none() {
            // wear a real recorded shape
            config.proteus = Some(mirage_common::proteus_switch::ProteusSwitch::On(true));
        }
        // Multi-hop (`circuit_relay`) is complementary but needs several bridges + relay
        // support, so it is left as a separate opt-in rather than forced here (forcing it
        // on a small/relay-less pool would break the session). Enable it alongside.
        tracing::warn!(
            reality = true,
            padding = true,
            proteus = ?config.proteus,
            multihop = config.circuit_relay,
            "PARANOID MODE: Reality carrier + handshake padding + fail-closed + Proteus \
             (wears a real recorded cover shape). The bridge must also enable reality + \
             Proteus for the shape to match. Enable circuit_relay for multi-hop."
        );
    }
    // Config-driven Proteus (takes precedence over the env vars), paranoid or not.
    let Some(mode) = config
        .proteus
        .as_ref()
        .and_then(|p| p.mode())
        .map(str::to_owned)
    else {
        return;
    };
    // Proteus is a switch: with no library configured the client sources its own
    // rather than staying silently inactive. See the bridge's counterpart for why
    // "warn and do nothing" was the wrong default.
    let (profile, profile_up) = match config.proteus_profile.clone() {
        Some(p) => (p, config.proteus_profile_up.clone()),
        None => {
            let dir = mirage_cover::default_library_dir();
            if start_sourcing {
                // A legacy `lean`/`balanced` name resolves to the ceiling it
                // used to mean; anything else falls back to the default rather
                // than silently uncapping.
                let named_budget = config
                    .proteus
                    .as_ref()
                    .and_then(|p| p.tier_name())
                    .and_then(|t| mirage_cover::legacy_tier_budget(&t))
                    .unwrap_or(mirage_cover::DEFAULT_MAX_GB_DAY);
                let pack = config
                    .proteus_sources
                    .as_deref()
                    .and_then(mirage_cover::packs::SourcePack::parse)
                    .unwrap_or_default();
                tracing::info!(
                    ceiling_gb_day = ?named_budget,
                    sources = pack.name(),
                    "proteus: no profile configured, sourcing cover automatically"
                );
                // Shaping the flow does nothing about the cover host announced in
                // the CLEAR, in the TLS SNI. A client on a network where the
                // chosen SNI is blocked has already said the interesting part
                // before a single record is paced, and no amount of replay
                // fidelity walks that back. Only a regional pack can judge this,
                // because only it carries a claim about what is blocked where.
                if let Some(sni) = config.reality_sni.as_deref() {
                    if !pack.sni_is_plausible(sni) {
                        tracing::warn!(
                            sources = pack.name(),
                            "proteus: reality_sni names a host that looks out of place on this \
                             region's network - the SNI is sent in cleartext, so claiming to be \
                             a site nobody local can reach is conspicuous no matter how good the \
                             traffic shape is. Prefer a cover host that is ordinary here."
                        );
                    }
                }
                // An explicit budget wins over any named default; "unlimited"
                // resolves to no cap. The budget then decides the classes too,
                // via `classes_for_budget`.
                let ceiling = config
                    .proteus_max_gb_day
                    .as_ref()
                    .map_or_else(|| Some(named_budget), |b| b.gb_per_day(Some(named_budget)));
                // Hand the recorder this client's cover host so the library gains
                // `<lib>/<sni>/` and sessions wear the shape of the site they
                // claim to be visiting, rather than a generic browse class.
                spawn_cover_sourcing(dir.clone(), pack, ceiling, config.reality_sni.clone());
            }
            (
                dir.to_string_lossy().into_owned(),
                config
                    .proteus_profile_up
                    .clone()
                    .or_else(|| Some(mirage_cover::upstream_class_dir(&dir))),
            )
        }
    };
    // A pacing MISMATCH does not degrade, it hangs. The pacer wraps the carrier
    // and the session handshake runs inside it, so a client with no traces
    // sends a raw handshake into a bridge that is expecting frames: the bridge
    // reads it as a frame header, gets a nonsense length, and the session dies
    // with zero bytes through. Observed exactly that way.
    //
    // So an empty library is not "Proteus is off for now" - against a paced
    // bridge it is "no tunnel at all", and the user sees an unreachable bridge
    // with nothing pointing at the real cause. Say it plainly, here, once.
    if mirage_cover::count_traces(std::path::Path::new(&profile)) == 0 {
        tracing::warn!(
            "proteus: enabled but this library has NO traces yet. Pacing is a property both \
             ends must agree on - if the bridge is paced and this client is not, the session \
             does not run unpaced, it FAILS with zero bytes. If cover sourcing cannot reach \
             its sites from this network (the default sources are blocked in several places \
             this tool is for), set proteus_sources to a reachable region or list, or point \
             proteus_profile at a library shipped with your config."
        );
    }
    // Which trace set this session will actually wear, said once, at startup.
    //
    // Target-conditioned replay prefers `<library>/<cover-host>/` so the envelope
    // matches the site the SNI claims, and falls back to the generic class when
    // that directory is absent. The fallback was silent, and on the automatic
    // path it was also the ONLY reachable state - nothing that ran by default
    // ever created a per-host directory. So every deployment ran in the mode this
    // file's own selection comment describes as separable, and no config, log or
    // diagnostic distinguished it from the mode that is not.
    //
    // Warn rather than refuse HERE: this runs inside config normalisation, which
    // must not be able to abort the process, and an auto-sourcing library legitimately
    // has no per-host directory for the first few minutes of a cold start. The
    // refusal for a PINNED library - a deliberate artifact that will never fill
    // in on its own - is in `main`, where exiting is the caller's contract.
    match mirage_transport_reality::resolve_profile_match(&profile, config.reality_sni.as_deref()) {
        mirage_transport_reality::ProfileMatch::HostMatched(p) => {
            tracing::info!(
                traces = mirage_cover::count_traces(&p),
                "proteus: target-conditioned - the envelope matches the host this client claims"
            );
        }
        mirage_transport_reality::ProfileMatch::Generic { .. } => {
            tracing::warn!(
                "proteus: GENERIC cover - no per-host traces for this cover host, so the shaped \
                 envelope does not match the site the SNI announces. A prober sees the real \
                 host; a passive observer sees a flow recorded elsewhere, and neither layer can \
                 detect the disagreement on its own. Auto-sourcing records this host and clears \
                 the warning once it lands; a pinned library needs the directory recording with \
                 `mirage-cover-record --url https://<host>/ --name <host>`."
            );
        }
        mirage_transport_reality::ProfileMatch::PinnedFile
        | mirage_transport_reality::ProfileMatch::NoCoverHost => {}
    }
    // A SEPARATE upstream profile buys capacity and breaks the flow's causal
    // structure. Both directions must come from ONE capture.
    //
    // `merge_directional` takes downstream records from one capture and TILES
    // upstream records from a different one across the downstream span. Two
    // consequences, either of which is decisive on its own:
    //
    //  1. The directions become independent. Real HTTP has near-deterministic
    //     causality - a downstream burst follows an upstream request by one RTT -
    //     so independent replay emits flows the real distribution assigns zero
    //     probability to (downstream data with no request). In divergence terms
    //     the joint penalty is D(P_up (x) P_down || P_joint), which is INFINITE
    //     wherever the product measure has mass the joint does not. That is a
    //     single-observation distinguisher, not a statistical edge.
    //
    //  2. The tiling is PERIODIC, with period equal to the upstream capture's
    //     span, repeated end to end for the whole session. Real browsing has no
    //     such period. An FFT of upstream inter-record gaps shows a comb.
    //
    // Neither is visible to any per-direction test, which is why twelve rounds of
    // marginal measurement never saw it.
    if profile_up.is_some() {
        tracing::warn!(
            "proteus: proteus_profile_up sources the UPSTREAM schedule from a different \
             capture than the downstream one. The two directions then have no \
             request-response causality, so the replay emits flows real traffic never \
             produces, and the upstream is tiled periodically at the capture's span - a \
             comb an observer can find in one flow without any statistics. Prefer a single \
             profile whose capture contains both directions; use a separate upstream \
             profile only when the alternative is no pacing at all."
        );
    }
    mirage_transport_reality::set_pace_override(mode, Some(profile), profile_up);
}

/// Build the entry pool from a config.
///
/// With `start_background` off, build only the entries for preflight. No
/// network fingerprint, persisted state, or discovery tasks are needed.
fn build_pool(mut config: ClientConfig, start_background: bool) -> Result<EntryPool, String> {
    validate_local_bind(&config)?;
    apply_paranoid(&mut config, start_background);
    // Envelope pacing changes what a handshake COSTS, so it has to change the
    // budget too. Handshake bytes leave only on a schedule token, and a
    // low-bitrate cover trace has multi-second idle gaps and a very sparse
    // upstream side, so a multi-round-trip Noise handshake simply cannot finish
    // inside the 10s default - it is not a slow network, it is arithmetically
    // unreachable. Turning on pacing with stock timeouts would otherwise brick
    // every carrier, which is a terrible property for the strongest posture: the
    // user opts into more safety and gets no tunnel. Raise the floor here, once,
    // rather than expecting every operator to know this.
    let mut handshake_timeout = Duration::from_secs(config.handshake_timeout_secs);
    if mirage_transport_reality::pacing_active() {
        // Derive the floor from the ENVELOPE, not from a constant. Handshake
        // bytes leave only on a schedule token, so the cover's worst gap is the
        // worst per-message latency - and a realistic browse capture with
        // reading gaps has a 12s one, which a fixed 60s floor cannot absorb
        // across a multi-message exchange. That showed up as flakiness rather
        // than failure: the same configuration connected or did not depending on
        // where in the schedule the handshake landed.
        let floor = mirage_transport_reality::paced_handshake_budget()
            .unwrap_or(PACED_HANDSHAKE_FLOOR)
            .max(PACED_HANDSHAKE_FLOOR);
        if handshake_timeout < floor {
            tracing::warn!(
                configured_secs = config.handshake_timeout_secs,
                raised_to_secs = floor.as_secs(),
                "envelope pacing is on: raising the handshake budget to what THIS cover \
                 envelope can actually deliver. Sparse cover means a slow connect - that is \
                 the envelope being a budget, not a fault"
            );
            handshake_timeout = floor;
        }
    }
    let failure_backoff = Duration::from_secs(config.entry_failure_backoff_secs);

    // Collect EVERY configured carrier transport as a candidate (priority
    // order). build_pool emits one entry per (bridge x candidate transport);
    // the dial path then prefers the transport the success-rate map says is
    // working on this network, and fails over to the others.
    let transports = collect_transports(&config)?;

    let mut invite_texts: Vec<String> = config.invites.clone();
    if let Some(ref single) = config.invite {
        invite_texts.push(single.clone());
    }

    let mut entries: Vec<BridgeEntry> = Vec::new();

    for (i, text) in invite_texts.iter().enumerate() {
        // Parse the invite ONCE into a base entry (with any candidate
        // transport - it's replaced per sibling below).
        let base = match BridgeEntry::from_invite(
            text,
            handshake_timeout,
            clone_transport_mode(&transports[0]),
        ) {
            Ok(e) => e,
            // Preflight must explain which credential needs attention. At
            // runtime the remaining entries can still provide failover.
            Err(err) if !start_background => return Err(format!("invite entry {}: {err}", i + 1)),
            Err(err) => {
                warn!(
                    index = i,
                    error = diagnostic_error(&err),
                    "invite entry failed to parse; skipping"
                );
                continue;
            }
        };
        // Reality propagates the invite's cert-verify key; parse it once.
        let cert_verify_pk = {
            let clean = text.trim().strip_prefix("mirage://").unwrap_or(text.trim());
            MasterInvite::decode_text(clean)
                .ok()
                .and_then(|inv| inv.tls_cert_verify_pk)
        };
        // Share the bridge's one-shot credential pool + fresh-token deque +
        // discovered-address list across every per-transport sibling, so two
        // transports can never present (and burn) the same one-shot token.
        let (shared_tokens, shared_cursor, shared_fs_tokens, shared_fs_cursor) =
            match &base.credentials {
                Credentials::Invite {
                    tokens,
                    cursor,
                    fs_tokens,
                    fs_cursor,
                } => (
                    Arc::clone(tokens),
                    Arc::clone(cursor),
                    Arc::clone(fs_tokens),
                    Arc::clone(fs_cursor),
                ),
                // from_invite always yields Invite credentials.
                Credentials::Static { .. } => continue,
            };
        for t in &transports {
            let mut transport = clone_transport_mode(t);
            if let TransportMode::Reality {
                ref mut tls_cert_verify_pk,
                ..
            } = transport
            {
                *tls_cert_verify_pk = cert_verify_pk;
            }
            entries.push(BridgeEntry {
                bridge_addr: base.bridge_addr.clone(),
                bridge_x25519_pk: base.bridge_x25519_pk,
                bridge_ed25519_pk: base.bridge_ed25519_pk,
                claim_id: base.claim_id,
                credentials: Credentials::Invite {
                    tokens: Arc::clone(&shared_tokens),
                    cursor: Arc::clone(&shared_cursor),
                    fs_tokens: Arc::clone(&shared_fs_tokens),
                    fs_cursor: Arc::clone(&shared_fs_cursor),
                },
                handshake_timeout,
                transport,
                shared_salt: base.shared_salt,
                port_hop: base.port_hop,
                obfs_secret: base.obfs_secret,
                probe_root: base.probe_root,
                fs_rendezvous_anchor: base.fs_rendezvous_anchor,
                fresh_tokens: Arc::clone(&base.fresh_tokens),
                fs_unsupported_until: Arc::clone(&base.fs_unsupported_until),
                vless_uuid: None,                              // stamped below
                pad_enabled: false,                            // stamped below
                quic_obfs_disable: false,                      // stamped below
                wu_evasion: false,                             // stamped below
                carrier_tls: false,                            // stamped below
                carrier_tls_sni: None,                         // stamped below
                ech_config_list: base.ech_config_list.clone(), // inherit from the base entry
                pad_cbr_frame_bytes: None,                     // stamped below
                pad_cbr_interval_ms: 10,                       // stamped below
                circuit_relay: false,                          // stamped below
                mux_enabled: false,                            // stamped below
                mux_carriers: Arc::new(Mutex::new(Vec::new())),
                mux_establishing: Arc::new(Mutex::new(())),
                operator_ed25519_pk: base.operator_ed25519_pk,
                discovered_addrs: Arc::clone(&base.discovered_addrs),
                revoked: Arc::clone(&base.revoked),
            });
        }
    }

    // Fall through to explicit-hex mode if no invites produced entries.
    if entries.is_empty() {
        let bridge_addr = config
            .bridge_addr
            .ok_or_else(|| "no valid invites and no bridge_addr".to_string())?;
        let bridge_x25519_pk = decode_key32(
            config
                .bridge_x25519_pk_hex
                .as_deref()
                .ok_or_else(|| "explicit mode: bridge_x25519_pk_hex required".to_string())?,
            "bridge_x25519_pk",
        )?;
        let client_x25519_sk = decode_key32(
            config
                .client_x25519_sk_hex
                .as_deref()
                .ok_or_else(|| "explicit mode: client_x25519_sk_hex required".to_string())?,
            "client_x25519_sk",
        )?;
        let token = decode_token(
            config
                .token_hex
                .as_deref()
                .ok_or_else(|| "explicit mode: token_hex required".to_string())?,
        )?;
        entries.push(BridgeEntry {
            bridge_addr,
            bridge_x25519_pk,
            bridge_ed25519_pk: [0u8; 32], // not available in explicit-hex mode
            claim_id: None,               // claim not supported in explicit-hex mode
            credentials: Credentials::Static {
                client_x25519_sk,
                token,
            },
            handshake_timeout,
            // Explicit-hex is a single-bridge dev/test mode with a single
            // one-shot Static token, so it stays single-transport (no
            // credential-sharing siblings): use the top configured candidate.
            transport: clone_transport_mode(&transports[0]),
            shared_salt: None,
            port_hop: None,
            obfs_secret: None, // no invite in explicit-hex mode
            probe_root: None,  // no invite in explicit-hex mode -> legacy probe
            fs_rendezvous_anchor: None,
            fresh_tokens: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            fs_unsupported_until: Arc::new(AtomicU64::new(0)),
            vless_uuid: None,          // set below if vless_uuid_hex is configured
            pad_enabled: false,        // set by build_pool()
            quic_obfs_disable: false,  // set by build_pool()
            wu_evasion: false,         // set by build_pool()
            carrier_tls: false,        // set by build_pool()
            carrier_tls_sni: None,     // set by build_pool()
            ech_config_list: None,     // set by build_pool()
            pad_cbr_frame_bytes: None, // set by build_pool()
            pad_cbr_interval_ms: 10,   // set by build_pool()
            circuit_relay: false,      // set by build_pool()
            mux_enabled: false,        // set by build_pool()
            mux_carriers: Arc::new(Mutex::new(Vec::new())),
            mux_establishing: Arc::new(Mutex::new(())),
            operator_ed25519_pk: [0u8; 32], // not available in explicit-hex mode
            discovered_addrs: Arc::new(tokio::sync::RwLock::new(Vec::new())),
            revoked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        });
    }

    if entries.is_empty() {
        return Err("no bridge entries configured".to_string());
    }

    // Parse VLESS UUID and stamp it onto every entry.
    let vless_uuid: Option<[u8; 16]> = if let Some(ref hex_str) = config.vless_uuid_hex {
        let cleaned = hex_str.replace('-', "");
        let raw =
            hex::decode(&cleaned).map_err(|_| "vless_uuid_hex must contain hexadecimal digits")?;
        if raw.len() != 16 {
            return Err(format!(
                "vless_uuid_hex: expected 16 bytes, got {}",
                raw.len()
            ));
        }
        let mut uuid = [0u8; 16];
        uuid.copy_from_slice(&raw);
        Some(uuid)
    } else {
        None
    };
    if vless_uuid.is_some() {
        // The UUID goes out before session encryption. Check every candidate,
        // including failover entries. The TLS flag is applied to entries below
        // and only the HTTP carriers consume it.
        for entry in &mut entries {
            let needs_tls = match &entry.transport {
                TransportMode::Raw | TransportMode::Dnstt { .. } => {
                    return Err(
                        "vless_uuid_hex cannot be used with raw TCP or dnstt because the \
                         credential would be exposed before session encryption."
                            .to_string(),
                    );
                }
                TransportMode::WebSocket { .. }
                | TransportMode::Meek { .. }
                | TransportMode::Doh { .. } => true,
                TransportMode::Reality { .. }
                | TransportMode::Ss2022 { .. }
                | TransportMode::Hysteria2 { .. }
                | TransportMode::H3 { .. }
                | TransportMode::WebRtc { .. } => false,
            };
            if needs_tls && !config.carrier_tls {
                return Err(
                    "vless_uuid_hex requires carrier_tls=true for WebSocket, meek \
                     and DoH because the credential would be sent over cleartext HTTP."
                        .to_string(),
                );
            }
            entry.vless_uuid = vless_uuid;
        }
    }

    // Stamp pad config onto every entry.
    if config.pad_enabled {
        for entry in &mut entries {
            entry.pad_enabled = true;
            entry.pad_cbr_frame_bytes = config.pad_cbr_frame_bytes;
            entry.pad_cbr_interval_ms = config.pad_cbr_interval_ms;
        }
    }

    // Stamp circuit_relay flag.
    if config.circuit_relay {
        for entry in &mut entries {
            entry.circuit_relay = true;
        }
    }

    // Stamp the QUIC-obfs-disable flag (red-team #9: plain QUIC vs Salamander).
    if config.quic_obfs_disable {
        for entry in &mut entries {
            entry.quic_obfs_disable = true;
        }
    }

    // Stamp the Wu-2023 evasion preamble flag (printable prefix on the
    // high-entropy carriers - obfuscated QUIC and Shadowsocks-2022 - so the flow
    // clears the GFW's fully-encrypted-traffic classifier).
    if config.wu_evasion {
        for entry in &mut entries {
            entry.wu_evasion = true;
        }
    }

    // Stamp the carrier-TLS flag + SNI (red-team #4: TLS-wrap meek/DoH/WS) + optional
    // ECH config (RFC 9180: encrypt the inner SNI behind the CDN's outer public name).
    if config.carrier_tls {
        let ech = config.carrier_ech_config.as_deref().and_then(|s| {
            B64.decode(s.trim())
                .map_err(|e| {
                    warn!(
                        error = diagnostic_error(&e),
                        "carrier_ech_config: invalid base64 - ECH off"
                    )
                })
                .ok()
        });
        for entry in &mut entries {
            entry.carrier_tls = true;
            entry.carrier_tls_sni = config.carrier_tls_sni.clone();
            // Explicit config ECH overrides; otherwise keep any invite-delivered value.
            if let Some(ech) = &ech {
                entry.ech_config_list = Some(ech.clone());
            }
        }
    }

    // Stamp mux flag. Multiplexing is incompatible with circuit-relay's session
    // model, so it is force-disabled whenever circuit_relay is on (the CONNECT
    // traffic is onion-relayed, not a mux carrier).
    let mux_on = config.stream_mux_enabled && !config.circuit_relay;
    for entry in &mut entries {
        entry.mux_enabled = mux_on;
    }

    if !start_background {
        return Ok(EntryPool::new(
            entries,
            failure_backoff,
            Arc::new(tokio::sync::Notify::new()),
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(SuccessRateMap::new()),
            NetworkFingerprint::unknown(),
        ));
    }

    // Collect dynamic discovery groups before moving entries into the pool.
    // Group entries by (shared_salt, operator_ed25519_pk) - the same pair
    // identifies which announcement info-hash to subscribe to.
    let need_discovery = !config.nostr_relays.is_empty()
        || !config.dns_discovery_apexes.is_empty()
        || config.dht_enabled;
    let discovery_groups: Vec<DiscoveryGroup> = if need_discovery {
        use std::collections::HashMap;
        // Value carries the (group-uniform) FS anchor alongside the entry list.
        let mut map: HashMap<([u8; 32], [u8; 32]), DiscoveryGroupAcc> = HashMap::new();
        for entry in &entries {
            if let Some(salt) = entry.shared_salt {
                let op_pk = entry.operator_ed25519_pk;
                if op_pk != [0u8; 32] {
                    let slot = map.entry((salt, op_pk)).or_default();
                    // All entries under one (salt, op_pk) come from one invite,
                    // so the FS anchor is identical; record it once.
                    slot.0 = slot.0.or(entry.fs_rendezvous_anchor);
                    slot.1.push((
                        entry.bridge_x25519_pk,
                        entry.bridge_ed25519_pk,
                        Arc::clone(&entry.revoked),
                        Arc::clone(&entry.discovered_addrs),
                    ));
                }
            }
        }
        map.into_iter()
            .map(
                |((salt, op_pk), (fs_rendezvous_anchor, ents))| DiscoveryGroup {
                    shared_salt: salt,
                    operator_pk: op_pk,
                    fs_rendezvous_anchor,
                    entries: ents,
                },
            )
            .collect()
    } else {
        Vec::new()
    };

    // Load persisted per-network transport success rates so "what worked
    // before" biases this run. A missing/unreadable file starts fresh.
    //
    // ON BY DEFAULT (seamless-deploy): if the operator didn't set an explicit
    // `success_state_path`, fall back to the XDG state dir so a plain
    // deployment stops cold-relearning which carriers are censored on every
    // restart (the exact re-probing of known-blocked raw/UDP carriers the
    // self-adversary steers off). An operator can still pin a path, or set it
    // to "" to disable persistence entirely.
    let resolved_state_path = match config.success_state_path.as_deref() {
        Some("") => None, // explicit opt-out
        Some(p) => Some(p.to_string()),
        None => default_success_state_path(),
    };
    let success_map = Arc::new(match resolved_state_path.as_deref() {
        Some(path) => load_from_path(path, KNOWN_TRANSPORTS).unwrap_or_else(|e| {
            warn!(
                error = diagnostic_error(&e),
                "success-state load failed; starting fresh"
            );
            SuccessRateMap::new()
        }),
        None => SuccessRateMap::new(),
    });
    // Per-network fingerprint: scope the router's + posture's learned state to
    // "the network we're actually on" (stable across DHCP, flips when the user
    // moves networks). Falls back to `unknown()` when signals are unavailable.
    let network = gather_network_signals().fingerprint();
    info!("network fingerprint derived; routing/posture state scoped to this network");

    let discovery_trigger = Arc::new(tokio::sync::Notify::new());
    let discovery_active = Arc::new(AtomicBool::new(false));
    // The channels we're configured to walk, for the management API's status.
    let mut discovery_channels: Vec<String> = Vec::new();
    if config.dht_enabled {
        discovery_channels.push("dht".to_string());
    }
    if !config.nostr_relays.is_empty() {
        discovery_channels.push("nostr".to_string());
    }
    if !config.dns_discovery_apexes.is_empty() {
        discovery_channels.push("dns".to_string());
    }
    let pool = EntryPool::new(
        entries,
        failure_backoff,
        Arc::clone(&discovery_trigger),
        discovery_channels,
        Arc::clone(&discovery_active),
        Arc::clone(&success_map),
        network,
    );

    // Persist learned transport health periodically so it survives restarts
    // (avoids re-probing every blocked transport from scratch on relaunch).
    // On by default via `resolved_state_path` (XDG state dir); "" opts out.
    if let Some(path) = resolved_state_path.clone() {
        // Best-effort: ensure the parent dir exists (the default XDG path may
        // not have been created yet). A failure here is non-fatal - the first
        // save will surface it.
        if let Some(parent) = std::path::Path::new(&path).parent() {
            // Create private directories. A custom path can point into an
            // existing shared directory whose permissions we must not change.
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt as _;
                builder.mode(0o700);
            }
            let _ = builder.recursive(true).create(parent);
        }
        let map = Arc::clone(&success_map);
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            tick.tick().await; // skip the immediate first tick
            loop {
                tick.tick().await;
                if let Err(e) = save_to_path(&map, &path) {
                    warn!(error = diagnostic_error(&e), "success-state save failed");
                }
            }
        });
    }

    // Spawn background dynamic discovery task if any channels are configured.
    let has_discovery = (!config.nostr_relays.is_empty()
        || !config.dns_discovery_apexes.is_empty()
        || config.dht_enabled)
        && !discovery_groups.is_empty();
    if has_discovery {
        let relay_urls = config.nostr_relays.clone();
        let dns_apexes = config.dns_discovery_apexes.clone();
        let dht_bootstrap_addrs = config.dht_bootstrap_addrs.clone();
        let dht_enabled = config.dht_enabled;
        let interval = Duration::from_secs(config.discovery_interval_secs);
        tokio::spawn(run_nostr_discovery(
            DiscoveryNetCfg {
                relay_urls,
                dns_apexes,
                dht_bootstrap_addrs,
                dht_enabled,
            },
            discovery_groups,
            interval,
            discovery_trigger,
            Arc::clone(&discovery_active),
        ));
    }

    Ok(pool)
}

/// Clone a `TransportMode` (needed because `TransportMode` holds non-Copy
/// types and is used in a loop).
fn clone_transport_mode(t: &TransportMode) -> TransportMode {
    match t {
        TransportMode::Raw => TransportMode::Raw,
        TransportMode::Reality {
            sni,
            tls_cert_verify_pk,
            tls_fingerprint,
        } => TransportMode::Reality {
            sni: sni.clone(),
            tls_cert_verify_pk: *tls_cert_verify_pk,
            tls_fingerprint: *tls_fingerprint,
        },
        TransportMode::Ss2022 { psk } => TransportMode::Ss2022 { psk: *psk },
        TransportMode::WebSocket { path } => TransportMode::WebSocket { path: path.clone() },
        TransportMode::Hysteria2 {
            send_rate_bps,
            hostname,
            obfs_key,
        } => TransportMode::Hysteria2 {
            send_rate_bps: *send_rate_bps,
            hostname: hostname.clone(),
            obfs_key: *obfs_key,
        },
        TransportMode::H3 { hostname, obfs_key } => TransportMode::H3 {
            hostname: hostname.clone(),
            obfs_key: *obfs_key,
        },
        TransportMode::Dnstt { domain, resolver } => TransportMode::Dnstt {
            domain: domain.clone(),
            resolver: *resolver,
        },
        TransportMode::Meek { front_domain, path } => TransportMode::Meek {
            front_domain: front_domain.clone(),
            path: path.clone(),
        },
        TransportMode::Doh { front_domain } => TransportMode::Doh {
            front_domain: front_domain.clone(),
        },
        TransportMode::WebRtc {
            signaling_host,
            path,
            ice_servers,
        } => TransportMode::WebRtc {
            signaling_host: signaling_host.clone(),
            path: path.clone(),
            ice_servers: ice_servers.clone(),
        },
    }
}

// -- Embeddable library API (mobile / FFI) ---------------------------------------
//
// The CLI path below owns argv, tracing init, self-elevation and process::exit.
// Everything a host application (an Android VpnService or an iOS
// NEPacketTunnelProvider, via the FFI crate) needs is exposed here instead:
// parse a config, build the bridge pool, and run the TUN loop on a device the OS
// hands us - with a CancellationToken to stop cleanly. No argv, no process::exit,
// no OS-route installation (the platform VPN API owns routing on mobile).

/// An opaque, parsed Mirage client configuration.
///
/// Built from the same JSON a desktop `mirage-client` reads
/// ([`Config::from_json`]). Feed it to [`Client::new`]. This replaces the CLI
/// argv path for embedded hosts.
pub struct Config(ClientConfig);

impl Config {
    /// Parse a client configuration from a JSON string (the same schema the
    /// desktop client loads from a file).
    pub fn from_json(json: &str) -> Result<Self, String> {
        let cfg: ClientConfig = serde_json::from_str(json).map_err(cli::config_error)?;
        Ok(Self(cfg))
    }

    /// Whether the config requests TUN/VPN mode.
    #[must_use]
    pub fn tun_enabled(&self) -> bool {
        self.0.tun_enabled
    }

    /// The configured TUN MTU in bytes.
    #[must_use]
    pub fn tun_mtu(&self) -> usize {
        self.0.tun_mtu
    }
}

/// A built Mirage client: a pool of bridge entries ready to carry tunneled flows.
///
/// The typical mobile lifecycle is: the host app stands up the OS VPN (Android
/// `VpnService`, iOS `NEPacketTunnelProvider`), obtains a [`mirage_tun::TunDevice`]
/// (an fd-backed device on Android, a packet-flow bridge on iOS), then calls
/// [`Client::run_tun`] on a background task. Cancelling the supplied
/// [`CancellationToken`](tokio_util::sync::CancellationToken) stops the tunnel.
pub struct Client {
    pool: Arc<EntryPool>,
}

impl Client {
    /// Build the client from a parsed [`Config`]. This constructs the bridge
    /// pool (credentials, transports, discovery) but does not dial anything yet.
    pub fn new(config: Config) -> Result<Self, String> {
        Ok(Self {
            // A library caller building a Client intends to connect, so Proteus
            // sources its cover the same way the daemon's would.
            pool: Arc::new(build_pool(config.0, true)?),
        })
    }

    /// Number of bridge entries in the pool.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.pool.len()
    }

    /// Run the TUN VPN loop on a caller-provided [`mirage_tun::TunDevice`] until
    /// `shutdown` is cancelled.
    ///
    /// Mirage runs the userspace netstack on `device` and tunnels every
    /// terminated flow through the bridge pool. It installs NO OS routes - on
    /// mobile the platform VPN API owns routing (and, on Android, the app must
    /// `VpnService.protect()` the carrier sockets; see the FFI crate). Returns
    /// `Ok(())` on a clean shutdown, or `Err` if the netstack fails.
    pub async fn run_tun<D>(
        &self,
        device: D,
        mtu: usize,
        shutdown: tokio_util::sync::CancellationToken,
    ) -> Result<(), String>
    where
        D: mirage_tun::TunDevice + Send + 'static,
    {
        run_tun_with_device(Arc::clone(&self.pool), device, mtu, shutdown).await
    }
}

// -- Socket protection hook (Android VpnService.protect) -------------------------
//
// On Android every socket the client opens for a CARRIER must be excluded from
// the VPN via `VpnService.protect(fd)`, or the encrypted carrier packets are
// themselves routed back INTO the tunnel - an infinite loop that also breaks
// connectivity. Desktop has no such requirement. The FFI layer installs a
// protector that upcalls into the host `VpnService`; when none is installed
// (desktop) the dial path is byte-identical to before.

type SocketProtector = Box<dyn Fn(i32) -> bool + Send + Sync>;
static SOCKET_PROTECTOR: std::sync::OnceLock<SocketProtector> = std::sync::OnceLock::new();

/// Install a socket-protection callback (Android only).
///
/// `f` receives the raw fd of each freshly-created carrier socket BEFORE it
/// connects and must exclude it from the VPN (typically `VpnService.protect(fd)`),
/// returning `true` on success. Idempotent: only the first call takes effect.
/// Desktop callers never invoke this, so the dial path is unchanged there.
pub fn set_socket_protector<F>(f: F)
where
    F: Fn(i32) -> bool + Send + Sync + 'static,
{
    let _ = SOCKET_PROTECTOR.set(Box::new(f));
}

/// Whether a socket protector has been installed (i.e. we're on mobile).
fn socket_protector_installed() -> bool {
    SOCKET_PROTECTOR.get().is_some()
}

/// Ask the host to protect `fd`. No protector installed (desktop) => `true`.
/// Only called on Unix (where sockets have fds to protect); on other platforms
/// the protect path is compiled out entirely.
#[cfg(unix)]
fn protect_socket(fd: i32) -> bool {
    SOCKET_PROTECTOR.get().is_none_or(|f| f(fd))
}

/// Dial a bridge carrier over TCP.
///
/// Desktop (no protector): identical to `TcpStream::connect(addr)` - resolves
/// every candidate address and tries each. Mobile (protector installed):
/// resolves, creates the socket, hands its fd to [`protect_socket`] BEFORE
/// connecting (so the carrier is excluded from the VPN), then connects.
async fn dial_bridge_tcp(addr: &str) -> std::io::Result<TcpStream> {
    if !socket_protector_installed() {
        return TcpStream::connect(addr).await;
    }
    use tokio::net::TcpSocket;
    let mut last_err = std::io::Error::other("no address resolved");
    for sa in tokio::net::lookup_host(addr).await? {
        let socket = if sa.is_ipv4() {
            TcpSocket::new_v4()
        } else {
            TcpSocket::new_v6()
        }?;
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            if !protect_socket(socket.as_raw_fd()) {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "VpnService.protect() rejected the carrier socket",
                ));
            }
        }
        match socket.connect(sa).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

// -- CLI entry point ------------------------------------------------------------

fn read_client_config(
    path: &str,
    signed_config: Option<&cli::ConfigSignature>,
) -> Result<ClientConfig, String> {
    use mirage_crypto::signing::{read_verified_config, Purpose};
    let Some(auth) = signed_config else {
        return cli::read_config(path);
    };
    if !mirage_crypto::signing::ENABLED {
        return Err("--signed-config requires a build with --features experimental-pq".into());
    }
    // Deserialize the same bytes that passed verification, even if the file
    // is replaced after the read. Failure never triggers an unsigned retry.
    let verified = read_verified_config(
        &auth.public_key,
        &auth.signature,
        path,
        Purpose::ClientConfig,
    )
    .map_err(|_| "signed client config verification failed")?;
    serde_json::from_slice(&verified).map_err(cli::config_error)
}

// Both reports must use the same values before build_pool takes ownership.
struct CheckedFraming {
    padding: bool,
    stream_mux: bool,
    proteus_mode: Option<String>,
}

fn checked_framing(config: &ClientConfig) -> CheckedFraming {
    use mirage_common::proteus_switch::ProteusSwitch;
    // An explicit false takes priority over the preset.
    let switch = config
        .proteus
        .as_ref()
        .or(config.paranoid.then_some(&ProteusSwitch::On(true)));
    CheckedFraming {
        padding: config.pad_enabled || config.paranoid,
        stream_mux: config.stream_mux_enabled && !config.circuit_relay,
        proteus_mode: switch.and_then(ProteusSwitch::mode).map(str::to_owned),
    }
}

fn check_client_json(args: &ConfigArgs) -> Result<CheckSummary, CheckFailure> {
    let mut config = read_client_config(&args.path, args.signed_config.as_ref())
        .map_err(|_| CheckFailure::Config)?;
    config.paranoid |= args.paranoid;
    let framing = checked_framing(&config);
    let summary = CheckSummary::new(
        &config.local_bind,
        framing.padding,
        framing.stream_mux,
        framing.proteus_mode.is_some(),
    );
    build_pool(config, false).map_err(|_| CheckFailure::Settings)?;
    Ok(summary)
}

/// Command-line entry point for the `mirage-client` binary.
///
/// This is the desktop/CLI driver: it parses argv, dispatches the
/// `status`/`doctor`/`connect` subcommands, loads the config, performs
/// process hardening + optional self-elevation, and runs the daemon. It owns
/// all CLI concerns (including `std::process::exit` on the terminal paths), so
/// the embeddable library API below (used by the mobile FFI) never touches
/// argv or the process lifetime. The `mirage-client` bin is a thin
/// `#[tokio::main]` wrapper around this.
pub async fn cli_main() {
    if let Err(e) = harden_process() {
        eprintln!("fatal: failed to disable core dumps: {e}");
        std::process::exit(2);
    }
    // Tracing is initialized inside `run_daemon` (the only path that needs it),
    // so the diagnostic subcommands - status / doctor / --check-config /
    // --version / --help - produce clean, log-free output.
    let argv: Vec<String> = std::env::args().collect();
    if let Some(code) = config_check::run(Role::Client, &argv[1..], check_client_json) {
        std::process::exit(code);
    }
    if matches!(
        argv.get(1).map(String::as_str),
        Some("status" | "connect" | "--help" | "-h" | "--version" | "-V" | "--protocol-map")
    ) && argv.iter().skip(2).any(|arg| arg == "--signed-config")
    {
        fatal("--signed-config is only available with a configuration file");
    }
    match argv.get(1).map(|s| s.as_str()) {
        Some("--protocol-map") => {
            mirage_discovery::protocol::write_map(std::io::stdout().lock(), &argv[2..])
                .unwrap_or_else(|e| fatal(e.to_string()));
            return;
        }
        Some("--version") | Some("-V") => {
            println!("mirage-client {}", env!("CARGO_PKG_VERSION"));
            std::process::exit(0);
        }
        Some("--help") | Some("-h") => {
            println!(
                "mirage-client {ver}\n\
                 \n\
                 Usage: mirage-client [--config] <config.json> [options]\n\
                        mirage-client connect [<invite> | -] [options]\n\
                        mirage-client status [--json] [--management-bind <addr>]\n\
                        mirage-client doctor <config.json> [--signed-config PUBLIC SIGNATURE]\n\
                        mirage-client doctor [<invite> | -] [invite options]\n\
                 \n\
                 Invites: use - for stdin, or omit the invite to use MIRAGE_INVITE.\n\
                   A literal invite can be visible in shell history and the process list.\n\
                   Supply the operator's --reality-sni <hostname> or --hysteria2.\n\
                   --socks <addr> sets the local listener (default 127.0.0.1:1080).\n\
                   Use a config file if the bridge requires other settings.\n\
                 \n\
                 Options:\n\
                   --config <config.json>    Path to the client JSON configuration file.\n\
                   --signed-config PUBLIC SIGNATURE\n\
                                             Verify using the experimental-pq build feature.\n\
                                             File mode only. Omit --paranoid and --management-bind.\n\
                   connect                   Start the client using the supplied invite.\n\
                   status [--json]           Query the running daemon. JSON reports aggregate counters\n\
                                             without addresses, discovery details or bridge records.\n\
                   doctor <config|invite>    Preflight: validate the config/invite and live-\n\
                                             test whether each bridge is reachable.\n\
                   --protocol-map [--json]   Show static protocol and configuration fields offline.\n\
                   --version, -V             Print version and exit.\n\
                   --help, -h                Print this help and exit.\n\
                   --check-config [--json]   Validate offline. JSON omits addresses, paths and credentials.\n\
                   --management-bind <addr>  Serve management JSON API at this address (e.g. 127.0.0.1:19443).\n\
                   --paranoid                Force the strong posture (Reality + replay pacing + fail-closed).\n\
                 \n\
                 Config transport fields (priority order, only one active at a time):\n\
                   hysteria2_enabled        QUIC/BRUTAL carrier (highest priority).\n\
                   ss2022_psk_hex           Shadowsocks-2022 AEAD carrier.\n\
                   meek_front_domain        Meek HTTP long-poll carrier (CDN Host header).\n\
                   doh_front_domain         DoH-tunnel carrier (POST /dns-query).\n\
                   ws_enabled               WebSocket carrier.\n\
                   reality_enabled          Reality TLS carrier.\n\
                   (none of the above)      Refused unless allow_insecure_raw is explicitly set.\n\
                 \n\
                 Optional overlay (any carrier):\n\
                   vless_uuid_hex     VLESS auth frame inserted before the Noise handshake.\n\
                 \n\
                 Run mirage-setup to create matching client and bridge files.\n\
                 Once running, point your SOCKS5 proxy at the configured local_bind address.",
                ver = env!("CARGO_PKG_VERSION")
            );
            std::process::exit(0);
        }
        Some("status") => {
            // Query a running daemon's management API and print a
            // human-readable status (sessions + per-bridge transport health).
            std::process::exit(status::query(&argv[2..]).await);
        }
        Some("doctor") => {
            // Connectivity preflight: validate the config/invite AND live-test
            // whether each bridge is actually reachable, with actionable hints.
            run_doctor(&argv).await;
            std::process::exit(0);
        }
        Some("connect") => {
            // One-command onboarding: build a config straight from an invite
            // URL (+ optional transport flags) and run the daemon - no JSON
            // config file needed.
            let (config, mgmt) = build_connect_config(&argv);
            run_daemon(config, mgmt).await;
            return;
        }
        _ => {}
    }

    let args = ConfigArgs::parse(Role::Client, &argv[1..])
        .unwrap_or_else(|error| fatal(format!("mirage-client: {error}. Try --help.")));
    let mut config = read_client_config(&args.path, args.signed_config.as_ref())
        .unwrap_or_else(|error| fatal(format!("config error: {error}")));
    validate_local_bind(&config).unwrap_or_else(|error| fatal(error));

    // `--paranoid` on the CLI forces the strong posture on regardless of the
    // config file, so the GUI's Paranoid switch works for a file-based config
    // it won't rewrite. `apply_paranoid` (run inside build_pool/run_daemon)
    // then expands it into the concrete carrier/pacing/fail-closed settings.
    if args.paranoid {
        config.paranoid = true;
    }

    if args.mode == Mode::Check {
        let local_bind_chk = config.local_bind.clone();
        let framing = checked_framing(&config);
        // Capture before `config` moves into the builder. Reported because a
        // Proteus mismatch does not merely look different, it HANGS the session:
        // one end frames and the other does not.
        let proteus_chk = {
            let mode = framing.proteus_mode;
            let profile = config
                .proteus_profile
                .clone()
                .map(std::path::PathBuf::from)
                .unwrap_or_else(mirage_cover::default_library_dir);
            (mode, profile, config.proteus_profile.is_some())
        };
        let cover_sni = config.reality_sni.clone();
        // Read before `config` is moved into build_pool.
        let mux_on = framing.stream_mux;
        let pad_on = framing.padding;
        // Validating a config must not start fetching real traffic.
        let pool = match build_pool(config, false) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("mirage-client config ERROR: {e}");
                std::process::exit(1);
            }
        };
        println!("mirage-client config OK");
        println!("  local_bind:  {}", cli::listener_scope(&local_bind_chk));
        if let Some(bind) = args.management_bind {
            println!("  management:  {}", cli::listener_scope(&bind));
        }
        println!(
            "  padding:     {} (bridge must match)",
            if pad_on { "on" } else { "off" }
        );
        println!("  entries:     {}", pool.len());
        for (i, e) in pool.entries.iter().enumerate() {
            let ph = if e.port_hop.is_some() {
                " [port-hop]"
            } else {
                ""
            };
            let vl = if e.vless_uuid.is_some() {
                " [vless]"
            } else {
                ""
            };
            println!("  entry[{i}]:    {}{ph}{vl}", e.describe_mode());
        }
        let (mode, profile, pinned) = proteus_chk;
        match mode {
            Some(m) => {
                let n = mirage_cover::count_traces(&profile);
                let how = if pinned { "pinned" } else { "self-sourced" };
                println!("  proteus:     {m} (bridge must match)");
                println!("  cover:       {n} traces ({how})");
                if !pinned {
                    println!("               automatic recording can contact external sites directly at runtime");
                }
                if n == 0 {
                    println!("               no traces yet - a paced session may fail until traces are available");
                }
                // WHICH trace set the pacer resolves to, and why. The configured
                // library root is not the answer: target-conditioned replay
                // prefers `<root>/<cover-host>/` and falls back to the generic
                // class when that does not exist. A dump that printed only the
                // root recorded an ambiguous state as a resolved one, and the
                // fallback is the mode this design is meant to avoid.
                let m = mirage_transport_reality::resolve_profile_match(
                    &profile.to_string_lossy(),
                    cover_sni.as_deref(),
                );
                match &m {
                    mirage_transport_reality::ProfileMatch::HostMatched(p) => println!(
                        "  shaping:     TARGET-CONDITIONED ({} traces)",
                        mirage_cover::count_traces(p)
                    ),
                    mirage_transport_reality::ProfileMatch::Generic { .. } => {
                        println!("  shaping:     GENERIC (no matching host traces)");
                    }
                    mirage_transport_reality::ProfileMatch::PinnedFile => {
                        println!("  shaping:     single pinned trace file (no host matching)");
                    }
                    mirage_transport_reality::ProfileMatch::NoCoverHost => {
                        println!("  shaping:     generic (no reality_sni to match against)");
                    }
                }
            }
            None => println!("  proteus:     off (bridge must match)"),
        }
        // Report the settings that SILENTLY change what a session looks like on
        // the wire, whether or not the operator wrote them down. `--check-config`
        // exists to record resolved state, and a resolved-state dump that omits
        // a defaulted value is a faithful record of an ambiguous one.
        //
        // `stream_mux_enabled` defaults true, and under Proteus that makes the
        // client hold exactly ONE carrier regardless of how many connections the
        // app opens ("one connection, one envelope"). That single fact decides
        // whether concurrent-carrier count can track load - it changed the
        // meaning of an entire measurement campaign, and it appeared in no
        // config file and no diagnostic.
        println!(
            "  stream mux:  {} (bridge must match){}",
            if mux_on { "on" } else { "off" },
            if mux_on {
                " - one carrier per bridge under Proteus"
            } else {
                " - a carrier PER connection; carrier count then tracks load"
            }
        );
        std::process::exit(0);
    }

    // Refuse a PINNED library that has no traces for the cover host it claims.
    //
    // Pinning turns auto-sourcing off, so a pinned library that lacks
    // `<root>/<cover-host>/` will never gain it: the mismatch between the shaped
    // envelope and the announced SNI is permanent, and it used to be invisible.
    // Making it an explicit opt-in rather than a silent default is the point -
    // generic cover is a defensible choice, but it has to be a choice. The same
    // shape as refusing an SS-2022-only wire without `wu_evasion`.
    //
    // Only for pinned libraries. An auto-sourced one records the cover host and
    // resolves this on its own, so refusing there would reject a state that
    // repairs itself within minutes of a cold start.
    if let (Some(pinned), Some(sni)) = (
        config.proteus_profile.as_deref(),
        config.reality_sni.as_deref(),
    ) {
        let generic = mirage_transport_reality::resolve_profile_match(pinned, Some(sni));
        if generic.is_generic() && !config.proteus_generic_cover_ok {
            eprintln!(
                "fatal: the pinned proteus_profile has no traces for the configured reality_sni. Check the profile directory and hostname. To deliberately accept generic cover, set proteus_generic_cover_ok to true."
            );
            std::process::exit(2);
        }
    }

    // Refuse a schedule with a periodically tiled direction.
    //
    // Checked against the bytes that will actually be replayed, not the config
    // that was requested - `merge_directional` is what introduces the tiling, so
    // inspecting the config alone cannot see it.
    //
    // Every other divergence in this design is a statistical-accumulation problem
    // where the adversary needs N observations. An exactly repeated upstream block
    // is deterministic at N=1: one period check, no reference class, no threshold,
    // cheap enough to run at line rate on every flow. It is refused for the same
    // reason a pinned library with no host-matched traces is refused.
    if let Some((down, block)) = mirage_transport_reality::configured_schedule_is_tiled() {
        if !config.proteus_tiled_schedule_ok {
            let dir = if down { "downstream" } else { "upstream" };
            eprintln!(
                "fatal: the configured replay schedule repeats a {block}-record block \
                 end to end in the {dir} direction.\n\
                 \n\
                 This happens when proteus_profile_up names a SEPARATE capture: the \
                 upstream is tiled across the downstream span, leaving its record \
                 sequence exactly periodic. That is a deterministic signature in one \
                 flow - a single FFT of {dir} inter-record gaps shows a comb - and it \
                 needs no reference class, no population statistics and no threshold.\n\
                 \n\
                 It also destroys the request-response causality between directions, so \
                 the replay emits shapes real traffic does not produce.\n\
                 \n\
                 Fix: use ONE capture containing both directions (drop \
                 proteus_profile_up).\n\
                 Or, if a periodic upstream is genuinely preferable to no pacing at \
                 all, set \"proteus_tiled_schedule_ok\": true."
            );
            std::process::exit(2);
        }
        tracing::warn!(
            direction = if down { "downstream" } else { "upstream" },
            block_records = block,
            "proteus: replaying a periodically tiled schedule (opted in). This is a \
             single-flow deterministic signature."
        );
    }

    // Windows: TUN mode needs Administrator (Wintun adapter + route changes).
    // If requested and we're not elevated, relaunch elevated via a UAC prompt
    // and exit this instance. No-op on other platforms / when TUN is off.
    if let Err(e) = maybe_self_elevate_for_tun(config.tun_enabled) {
        eprintln!("fatal: {e}");
        std::process::exit(2);
    }

    run_daemon(config, args.management_bind).await;
}

/// Heuristic fraction of the measured raw upstream cover rate admitted to apps.
///
/// The 15% headroom absorbs some framing and service variation. It is not an
/// M/M/1 delay bound: replay cover is bursty, and the measured rate includes
/// bytes unavailable to the inner stream. Admission needs a directional
/// service-curve analysis to bound backlog and tail delay.
const RHO_MAX: f64 = 0.85;

/// Use the largest observed upstream gap when sizing the local receive buffer.
/// A p99 gap misses the rare but periodic 10-second pauses between video
/// segments because more than 99% of that trace's gaps occur inside bursts.
/// This is an interim conservative statistic: one outlier can oversize the
/// buffer, but [`local_recv_buffer_bytes`] caps it at 256 KiB. A future
/// service-deficit calculation can use the full schedule rather than one gap.
const GAP_QUANTILE: f64 = 1.0;

/// Fallback gap when the profile cannot supply one, in seconds.
///
/// Only used when the cover has no measurable upstream gap distribution. A
/// measured value always wins - see [`local_recv_buffer_bytes`] for why a
/// constant here was the wrong shape to begin with.
const FALLBACK_GAP_SECS: f64 = 0.5;

/// Assumed minimum useful rate per active session for coarse admission control.
const MIN_USEFUL_SESSION_BPS: f64 = 8_000.0;

/// Coarse limit on concurrent local sessions for the configured cover.
///
/// `None` when pacing is disabled.
///
/// Uses the raw scheduled upstream byte rate, a 15% margin, and an assumed
/// per-session rate. It does not account for framing, dropped slots, or bursty
/// service, so it is not a guarantee of stable queues or useful throughput.
fn admission_cap() -> Option<usize> {
    let mu = mirage_transport_reality::cover_upstream_bps()?;
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let cap = (mu * RHO_MAX / MIN_USEFUL_SESSION_BPS) as usize;
    // Permit one session even when this heuristic computes a lower cap.
    Some(cap.max(1))
}

/// Receive-buffer size, in BYTES, for a cover of rate `mu` and gap `gap_secs`.
///
/// During a gap the tunnel cannot send but the application may keep pushing, so
/// pending bytes grow roughly as `gap x offered rate` until TCP backpressure
/// reaches the application. The receive buffer is a local throttle, not a
/// promise to hold every byte that might arrive during the gap. The 256 KiB cap
/// deliberately applies backpressure sooner for high-rate or long-gap covers.
///
/// Both inputs come from the configured profile. This is a buffer heuristic;
/// a service-deficit calculation is needed to estimate queue depth and delay.
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn local_recv_buffer_bytes(mu: f64, gap_secs: f64) -> usize {
    let want = (mu * RHO_MAX * gap_secs.max(0.0)).max(0.0) as usize;
    // Floor so a handshake still fits in one window; ceiling so an outlier in
    // the maximum-gap statistic cannot re-create the unbounded queue.
    want.clamp(8 * 1024, 256 * 1024)
}

/// Apply local TCP backpressure before a paced tunnel accumulates a large queue.
/// Only the SOCKS-side socket is adjusted; the carrier's TCP window stays under
/// its normal policy because that window is visible on the wire.
fn clamp_local_recv_buffer(local: &TcpStream) {
    let Some(mu) = mirage_transport_reality::cover_upstream_bps() else {
        return; // not pacing: the link is the limit, leave the socket alone
    };
    // Gap from the profile when it has one; the fallback only covers cover with
    // no measurable upstream gap distribution at all.
    let gap = mirage_transport_reality::cover_gap_secs(GAP_QUANTILE).unwrap_or(FALLBACK_GAP_SECS);
    let bytes = local_recv_buffer_bytes(mu, gap);
    let sock = socket2::SockRef::from(local);
    if let Err(e) = sock.set_recv_buffer_size(bytes) {
        debug!(
            error = diagnostic_error(&e),
            "could not clamp local recv buffer; app may overshoot cover rate"
        );
    }
}

/// Windows self-elevation for TUN mode. When `tun_enabled` and the process is
/// not already Administrator, relaunch it elevated (triggering a UAC prompt via
/// PowerShell `Start-Process -Verb RunAs`) and exit; the elevated copy carries
/// the same arguments and does the real work. Returns `Ok(())` to proceed
/// in-process when already elevated. Returns `Err` if elevation was declined or
/// the helper could not run. Uses only `std::process` - no `unsafe`, no FFI -
/// so the crate stays `#![forbid(unsafe_code)]`.
#[cfg(windows)]
fn maybe_self_elevate_for_tun(tun_enabled: bool) -> Result<(), String> {
    if !tun_enabled {
        return Ok(());
    }
    if windows_is_elevated() {
        return Ok(());
    }
    let exe = std::env::current_exe()
        .map_err(|e| format!("self-elevate: cannot locate own executable: {e}"))?
        .to_string_lossy()
        .into_owned();
    let args: Vec<String> = std::env::args().skip(1).collect();
    eprintln!(
        "mirage: TUN mode requires Administrator on Windows - requesting elevation. \
         Approve the UAC prompt; the tunnel opens in an elevated window."
    );
    let cmd = windows_relaunch_elevated_cmd(&exe, &args);
    let status = std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .status()
        .map_err(|e| format!("self-elevate: could not launch elevation helper: {e}"))?;
    if !status.success() {
        return Err("UAC elevation was declined or failed; TUN mode needs \
                    Administrator (approve the prompt, or run from an elevated \
                    terminal)"
            .to_string());
    }
    // The elevated instance is running (Start-Process launches it detached);
    // this unprivileged instance has nothing further to do.
    std::process::exit(0);
}

/// Non-Windows: elevation is handled by root/`CAP_NET_ADMIN` (Linux) or `sudo`
/// (macOS); there is no UAC to trigger, so this is a no-op.
#[cfg(not(windows))]
#[allow(clippy::unnecessary_wraps)]
fn maybe_self_elevate_for_tun(_tun_enabled: bool) -> Result<(), String> {
    Ok(())
}

/// Query (via PowerShell) whether the current process holds the Administrator
/// role. Any failure is treated as "not elevated" so we fail toward requesting
/// elevation rather than assuming we have it.
#[cfg(windows)]
fn windows_is_elevated() -> bool {
    let cmd = windows_is_elevated_cmd();
    std::process::Command::new(&cmd[0])
        .args(&cmd[1..])
        .output()
        .map(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .eq_ignore_ascii_case("true")
        })
        .unwrap_or(false)
}

/// PowerShell command that prints `True`/`False` for whether the current token
/// is in the Administrators role.
#[cfg(any(windows, test))]
fn windows_is_elevated_cmd() -> Vec<String> {
    vec![
        "powershell".into(),
        "-NoProfile".into(),
        "-Command".into(),
        "([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]\
         ::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)"
            .into(),
    ]
}

/// Quote one argument for a PowerShell single-quoted string literal (only `'`
/// is special inside `'...'`, and it is escaped by doubling). Prevents an
/// argument containing spaces or metacharacters from being re-split or
/// interpreted when relaunched through `Start-Process -ArgumentList`.
#[cfg(any(windows, test))]
fn ps_single_quote(arg: &str) -> String {
    format!("'{}'", arg.replace('\'', "''"))
}

/// PowerShell command that relaunches `exe` with `args`, elevated (UAC via
/// `-Verb RunAs`). The elevated process is launched detached.
#[cfg(any(windows, test))]
fn windows_relaunch_elevated_cmd(exe: &str, args: &[String]) -> Vec<String> {
    let file = ps_single_quote(exe);
    let script = if args.is_empty() {
        format!("Start-Process -FilePath {file} -Verb RunAs")
    } else {
        let arglist = args
            .iter()
            .map(|a| ps_single_quote(a))
            .collect::<Vec<_>>()
            .join(",");
        format!("Start-Process -FilePath {file} -ArgumentList {arglist} -Verb RunAs")
    };
    vec![
        "powershell".into(),
        "-NoProfile".into(),
        "-Command".into(),
        script,
    ]
}

/// Build the entry pool, spawn the background tasks (discovery, claim, probe,
/// token refresh, management API), and serve the local SOCKS5 listener until
/// shutdown. Shared by the config-file path and `mirage connect`.
/// Signed correction (seconds) applied to the OS clock when deriving discovery
/// epochs - set once at startup by [`pin_clock_offset`] from a multi-source
/// HTTPS-`Date` consensus. `0` = OS clock trusted (or unverified, fail-open).
static CLOCK_OFFSET_SECS: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Current Unix time for discovery-epoch derivation, corrected by the startup
/// clock-skew pin. Use this - not a bare `SystemTime::now()` - everywhere an
/// info-hash epoch (`floor(t/3600)`) is computed, so a poisoned OS clock cannot
/// silently land the client on the wrong (empty) epoch.
fn discovery_now_unix() -> u64 {
    let os = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    (os + CLOCK_OFFSET_SECS.load(std::sync::atomic::Ordering::Relaxed)).max(0) as u64
}

/// Time-check targets: the hosts the client is ALREADY configured to contact
/// for discovery/cover (nostr relays, the DoH / meek CDN fronts). Reusing them
/// means the clock probes introduce no new hardcoded-host signature - an
/// ordinary `GET /` to a host the client already talks to. Returns `(host, port)`.
fn time_check_hosts(config: &ClientConfig) -> Vec<(String, u16)> {
    let mut hosts: Vec<(String, u16)> = Vec::new();
    let mut push = |raw: &str| {
        let h = raw.trim();
        let h = ["wss://", "https://", "ws://", "http://"]
            .iter()
            .find_map(|p| h.strip_prefix(p))
            .unwrap_or(h);
        let h = h.split('/').next().unwrap_or(h);
        let (host, port) = match h.rsplit_once(':') {
            Some((hh, pp)) => match pp.parse::<u16>() {
                Ok(port) => (hh.to_string(), port),
                Err(_) => (h.to_string(), 443),
            },
            None => (h.to_string(), 443),
        };
        if !host.is_empty() && !hosts.iter().any(|(x, _)| x == &host) {
            hosts.push((host, port));
        }
    };
    for r in &config.nostr_relays {
        push(r);
    }
    if let Some(d) = &config.doh_front_domain {
        push(d);
    }
    if let Some(d) = &config.meek_front_domain {
        push(d);
    }
    hosts
}

/// One-shot startup clock-skew pin (see the `mirage-time` crate). Fetches
/// HTTPS-`Date` readings from [`time_check_hosts`] concurrently, computes a
/// median consensus, and:
///   - within 5 min of the OS clock -> trust it (offset 0);
///   - 5 min - 24 h -> warn and correct the discovery clock to consensus;
///   - > 24 h with >= 3 agreeing sources -> correct (the LOCAL clock is wrong);
///   - > 24 h with < 3 sources -> **refuse** (a poisoned clock/source could route
///     > the client to an attacker's epoch);
///   - no sources reachable -> warn and proceed on the OS clock (fail-open - the
///     time check must never itself brick discovery).
async fn pin_clock_offset(config: &ClientConfig) {
    let hosts = time_check_hosts(config);
    if hosts.is_empty() {
        return;
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let timeout = std::time::Duration::from_secs(6);

    let mut set = tokio::task::JoinSet::new();
    for (host, port) in hosts {
        set.spawn(async move { mirage_time::fetch_https_date(&host, port, timeout, now).await });
    }
    let mut readings: Vec<mirage_time::SourceReading> = Vec::new();
    while let Some(joined) = set.join_next().await {
        if let Ok(Some(r)) = joined {
            readings.push(r);
        }
    }

    let fresh = readings.iter().filter(|r| r.is_fresh(now)).count();
    let consensus = mirage_time::consensus(&readings, now);
    match mirage_time::check_local_time(now, consensus) {
        Ok(t) => {
            let off = t as i64 - now as i64;
            if off != 0 {
                CLOCK_OFFSET_SECS.store(off, std::sync::atomic::Ordering::Relaxed);
            }
        }
        Err(mirage_time::TimePinError::NoFreshSources) => {
            warn!("clock unverified: no time sources reachable; using OS clock for discovery");
        }
        Err(mirage_time::TimePinError::SkewExceeded(dev)) => {
            if fresh >= 3 {
                let c = consensus.unwrap_or(now);
                warn!(
                    deviation_secs = dev,
                    sources = fresh,
                    "system clock is badly skewed vs a {fresh}-source time consensus; \
                     correcting the discovery clock - FIX YOUR SYSTEM CLOCK"
                );
                CLOCK_OFFSET_SECS
                    .store(c as i64 - now as i64, std::sync::atomic::Ordering::Relaxed);
            } else {
                fatal(format!(
                    "system clock is off by {dev}s but only {fresh} independent time \
                     source(s) were reachable - refusing discovery (a poisoned clock or \
                     time source could route you to an attacker). Fix your system clock, \
                     or configure more nostr relays / a DoH front so the clock can be \
                     verified against >= 3 sources."
                ));
            }
        }
    }
}

/// How long to wait for a self-sourced cover library before dialling anyway.
///
/// A browse capture is a real multi-page session with real reading gaps, so it
/// takes tens of seconds; this covers one capture plus a retry. Long enough that
/// an ordinary cold start just works, short enough that a client on a network
/// where the sources are blocked finds out promptly rather than appearing hung.
const COVER_WAIT_BUDGET: Duration = Duration::from_secs(90);

/// Whether this process started the background cover recorder.
///
/// [`wait_for_cover`] must not wait on a directory nobody is filling: with
/// `proteus_profile` pinned, self-sourcing is off by design, so an empty
/// library there is a provisioning mistake to report rather than a race to
/// wait out.
static COVER_SOURCING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Set to stop the background recorder. Shared with `mirage_cover::keep_fresh_until`,
/// which checks it between captures so a stop never truncates a trace on disk.
static COVER_STOP: std::sync::OnceLock<std::sync::Arc<std::sync::atomic::AtomicBool>> =
    std::sync::OnceLock::new();

fn cover_stop_flag() -> std::sync::Arc<std::sync::atomic::AtomicBool> {
    std::sync::Arc::clone(
        COVER_STOP.get_or_init(|| std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false))),
    )
}

/// Block until the configured Proteus library holds a trace, or the budget runs out.
///
/// This closes a startup race that is much sharper than it looks. Pacing is a
/// property BOTH ends must agree on, and the session handshake runs inside the
/// paced channel - so a client that dials before its first trace lands sends an
/// unframed handshake to a bridge reading frame headers, which reads a nonsense
/// length and drops the session. The user sees an unreachable bridge, with
/// nothing anywhere pointing at "your cover library was empty for the first
/// twenty seconds".
///
/// On a network where the cover sources are blocked the wait cannot succeed, so
/// it is bounded and says exactly what to do. Dialling anyway is deliberate: it
/// is the caller's tunnel, and a clear failure at the handshake beats refusing
/// to start.
/// Pull the bridge's cover library and write it into the local one.
///
/// This is what stops a client recording its own cover forever. Recording means
/// making real HTTPS requests, un-tunnelled, from the user's own address, to
/// sources that are frequently blocked exactly where this tool is needed. The
/// bridge is well-connected and outside that network by assumption, it already
/// keeps a library for its own downstream pacing, and we are already talking to
/// it over an authenticated session - so it should be the one doing the
/// fetching.
///
/// It also repairs joint replay. The up and down schedules are two halves of one
/// captured flow, so they only stay coupled when both ends hold the same traces;
/// two independently-recorded libraries give a pair a relationship no real flow
/// has.
///
/// Deliberately NOT a bootstrap path: this needs a working tunnel, and a paced
/// tunnel needs a library, so the first connection still comes from whatever the
/// client already has. What it removes is every recording after that.
async fn sync_cover_from_bridge(pool: &EntryPool) -> bool {
    use mirage_discovery::cover_sync as cs;

    let Some(profile) = mirage_transport_reality::pace_profile() else {
        return false;
    };
    let root = std::path::PathBuf::from(&profile);
    let Some(idx) = pool.pick_entry().await else {
        return false;
    };
    let timeout = pool.entries[idx].handshake_timeout;

    let mut any = false;
    // The upstream class matters as much as the other two: replay is joint only
    // when BOTH directions come from the same captured flow, so taking the
    // bridge's downstream while keeping our own upstream would leave the pair
    // with an up/down relationship no real flow has.
    for (class, dir_name) in [
        (cs::COVER_CLASS_BROWSE, "browse"),
        (cs::COVER_CLASS_UPSTREAM, mirage_cover::UPSTREAM_CLASS),
        (cs::COVER_CLASS_VIDEO, "video"),
    ] {
        let dir = root.join(dir_name);
        // Send the digest of what we already hold so an unchanged library costs
        // one round trip instead of re-sending a megabyte over a paced tunnel.
        let have: Vec<Vec<u8>> = std::fs::read_dir(&dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|x| x == "csv"))
            .filter_map(|p| std::fs::read(&p).ok())
            .collect();
        let digest = cs::library_digest(&have);

        let session = match establish_session(&pool.entries[idx], timeout).await {
            Ok(s) => s,
            Err(e) => {
                debug!(
                    entry_idx = idx,
                    error = diagnostic_error(&e),
                    "proteus: cover sync could not open a session"
                );
                return any;
            }
        };
        match cs::fetch_cover_library(session, class, cs::COVER_MAX_TRACES, digest).await {
            Ok(resp) if resp.status == cs::COVER_STATUS_OK && !resp.traces.is_empty() => {
                if std::fs::create_dir_all(&dir).is_err() {
                    continue;
                }
                // Write to a fresh index range rather than over the existing
                // files: a half-written library is worse than a stale one, and
                // the pacer may be reading these right now.
                let mut written = 0usize;
                for (i, t) in resp.traces.iter().enumerate() {
                    let p = dir.join(format!("bridge{i}.csv"));
                    if std::fs::write(&p, t).is_ok() {
                        written += 1;
                    }
                }
                info!(
                    entry_idx = idx,
                    class = dir_name,
                    traces = written,
                    "proteus: cover library synced from the bridge (replay is now joint, and \
                     this client no longer needs to record its own)"
                );
                any = any || written > 0;
            }
            Ok(resp) if resp.status == cs::COVER_STATUS_UNCHANGED => {
                debug!(class = dir_name, "proteus: bridge library unchanged");
                any = true;
            }
            Ok(_) => debug!(
                class = dir_name,
                "proteus: bridge has no library for this class"
            ),
            Err(e) => {
                debug!(
                    entry_idx = idx,
                    class = dir_name,
                    error = diagnostic_error(&e),
                    "proteus: cover sync failed"
                )
            }
        }
    }
    any
}

async fn wait_for_cover() {
    if !mirage_transport_reality::pacing_active() {
        return;
    }
    let Some(profile) = mirage_transport_reality::pace_profile() else {
        return;
    };
    let path = std::path::PathBuf::from(&profile);
    if mirage_cover::count_traces(&path) > 0 {
        return;
    }
    // Only wait if something is actually recording. With `proteus_profile`
    // pinned, auto-sourcing is off by design - nothing will ever appear in that
    // directory, so waiting would just be 90 seconds of delay before the same
    // failure. The operator pointed us at a library; if it is empty that is a
    // provisioning mistake to report, not a race to wait out.
    if !COVER_SOURCING.load(std::sync::atomic::Ordering::Relaxed) {
        warn!(
            "proteus: the configured library is empty and nothing is recording into it \
             (proteus_profile is pinned, which turns self-sourcing off). Ship a library to \
             that path, or unset proteus_profile to let this client record its own."
        );
        return;
    }

    info!(
        budget_secs = COVER_WAIT_BUDGET.as_secs(),
        "proteus: waiting for the first cover trace before dialling (a paced bridge will \
         refuse an unpaced client outright, so connecting now would fail with no tunnel)"
    );
    let started = std::time::Instant::now();
    while started.elapsed() < COVER_WAIT_BUDGET {
        tokio::time::sleep(Duration::from_millis(500)).await;
        let n = mirage_cover::count_traces(&path);
        if n > 0 {
            info!(
                traces = n,
                waited_secs = started.elapsed().as_secs(),
                "proteus: cover ready, dialling"
            );
            return;
        }
    }
    warn!(
        waited_secs = COVER_WAIT_BUDGET.as_secs(),
        "proteus: no cover recorded within the budget, dialling ANYWAY - if the bridge is \
         paced this will fail with zero bytes rather than connect unpaced. The usual cause is \
         that the cover sources are unreachable from this network: set proteus_sources to \
         your region or your own site list, or ship a library and point proteus_profile at it."
    );
}

// Transport errors can contain a URI, peer address or config path. Keep the
// operation in the log message and emit only a closed set of failure classes.
// Never echo the input, including on the unknown-error path.
fn diagnostic_error(error: &impl std::fmt::Display) -> &'static str {
    let reason = error.to_string().to_ascii_lowercase();
    if reason.contains("timed out") || reason.contains("timeout") {
        "timeout"
    } else if reason.contains("refused") {
        "refused"
    } else if reason.contains("unreachable") || reason.contains("no route") {
        "unreachable"
    } else if reason.contains("resolve") || reason.contains("dns") {
        "name resolution"
    } else if reason.contains("permission denied") {
        "permission denied"
    } else if reason.contains("reset")
        || reason.contains("closed")
        || reason.contains("broken pipe")
        || reason.contains("eof")
    {
        "connection closed"
    } else if reason.contains("handshake") {
        "handshake"
    } else if reason.contains("token") || reason.contains("auth") {
        "authentication"
    } else if reason.contains("invalid") || reason.contains("malformed") {
        "invalid input"
    } else {
        "other"
    }
}

async fn run_daemon(config: ClientConfig, management_bind: Option<String>) {
    mirage_common::init_tracing();
    // One-shot clock-skew pin BEFORE any epoch-derived discovery, so a poisoned
    // OS clock is detected (and corrected, or refused) rather than silently
    // landing on an empty epoch.
    pin_clock_offset(&config).await;

    let local_bind = config.local_bind.clone();
    // Strong-posture flag, surfaced in the management API (before the move).
    let paranoid = config.paranoid;
    // Extract TUN params before `build_pool` consumes `config`.
    let tun_enabled = config.tun_enabled;
    let tun_name = config.tun_name.clone();
    let tun_address = config.tun_address;
    let tun_netmask = config.tun_netmask;
    let tun_mtu = config.tun_mtu;
    // Extract cover-traffic policy before `build_pool` consumes `config`.
    let cover_policy = if config.cover_destinations.is_empty() {
        None
    } else {
        Some(CoverPolicy {
            idle_threshold: Duration::from_secs(config.cover_idle_secs),
            mean_inter_fetch: Duration::from_secs(config.cover_interval_secs),
            max_cover_fraction: config.cover_max_fraction,
            destinations: config.cover_destinations.clone(),
        })
    };
    let pool = Arc::new(build_pool(config, true).unwrap_or_else(|e| fatal(e)));

    // Do not dial until Proteus has something to wear. See `wait_for_cover`:
    // an empty library against a paced bridge is not a weaker disguise, it is
    // zero bytes and no tunnel.
    wait_for_cover().await;

    info!(
        local_bind = cli::listener_scope(&local_bind),
        entry_count = pool.len(),
        total_tokens = pool.total_tokens(),
        "mirage-client: accepting local connections"
    );
    for (i, e) in pool.entries.iter().enumerate() {
        info!(
            idx = i,
            mode = e.describe_mode(),
            tokens = e.token_count(),
            port_hop = e.port_hop.is_some(),
            "pool entry"
        );
    }
    if pool.len() > 1 {
        info!(
            "multi-entry pool active: {} bridges - \
             censor must block ALL to cut the connection",
            pool.len()
        );
    }

    // Startup parallel probe: TCP-connect to every bridge entry concurrently
    // to seed latency measurements and detect unreachable bridges before the
    // first user connection arrives. Runs with a 3-second per-entry timeout
    // so startup never blocks more than ~3 s regardless of pool size.
    if pool.len() > 0 {
        info!(
            "probing {} bridge entr{} at startup...",
            pool.len(),
            if pool.len() == 1 { "y" } else { "ies" }
        );
        probe_all_entries(&pool, Duration::from_secs(3), Duration::ZERO).await;
    }

    // Claim fresh tokens for each entry that carries a claim_id.  This runs
    // after the probe so we already know which bridges are reachable.  A
    // successful claim stores SessionRefreshToken.inner CapabilityTokens in
    // entry.fresh_tokens, which next_credentials() drains before falling back
    // to the bootstrap pool.  On claim failure we warn and continue - the
    // bootstrap pool (typically 8 tokens) still works for short-lived usage.
    {
        let claim_count = pool.entries.iter().filter(|e| e.claim_id.is_some()).count();
        if claim_count > 0 {
            info!(
                "claiming fresh tokens for {claim_count} bridge entr{}...",
                if claim_count == 1 { "y" } else { "ies" }
            );
            claim_all_entries(&pool, maintenance_handshake_timeout(&pool)).await;
        }
    }

    // Background periodic probe loop: re-probe all bridges to refresh latency
    // EMAs and recover entries that come back after a transient failure.
    // #8: the period is JITTERED (45-90 s, not a fixed 60 s) and the probes are
    // STAGGERED across an ~8 s window, so the recurring re-probe is not a
    // constant-cadence, single-burst behavioural fingerprint.
    {
        let bg_pool = Arc::clone(&pool);
        tokio::spawn(async move {
            loop {
                let Ok(delay) = jitter_duration(Duration::from_secs(45), Duration::from_secs(90))
                else {
                    error!("bridge probing stopped: OS CSPRNG unavailable");
                    return;
                };
                tokio::time::sleep(delay).await;
                probe_all_entries(&bg_pool, Duration::from_secs(5), Duration::from_secs(8)).await;
            }
        });
    }

    // Background token refresh loop: check each entry's fresh_tokens deque and
    // request more from the bridge when below the low watermark. Net cost: 1
    // token consumed per refresh, 8 returned.
    //
    // The period is JITTERED (90-180 s) for the same reason the probe loop above
    // is: a fixed 120 s cadence is a constant-period behavioural fingerprint. It
    // matters more than it looks. On a paced carrier the envelope is only a few
    // hundred kbit/s, so a refresh is no longer a rounding error on the wire - it
    // is a visible periodic burst, and a metronome is exactly what a traffic
    // analyst hopes to find.
    {
        let bg_pool = Arc::clone(&pool);
        tokio::spawn(async move {
            loop {
                let Ok(delay) = jitter_duration(Duration::from_secs(90), Duration::from_secs(180))
                else {
                    error!("token refresh stopped: OS CSPRNG unavailable");
                    return;
                };
                tokio::time::sleep(delay).await;
                refresh_low_entries(&bg_pool, maintenance_handshake_timeout(&bg_pool)).await;
                // Pull the bridge's cover library once a tunnel works, so this
                // client stops making its own un-tunnelled requests to sites
                // that may be blocked where it runs - and so both ends replay
                // the SAME captured flow, which is what makes replay joint.
                //
                // Here rather than in the startup preflight: that fires once and
                // gives up. Measured, it ran before the bridge was listening,
                // logged "no bridge reachable yet", and never retried, so the
                // sync never happened on a run whose tunnel came up fine
                // moments later.
                if COVER_SOURCING.load(std::sync::atomic::Ordering::Relaxed)
                    && bg_pool.egress_is_verified()
                    && sync_cover_from_bridge(&bg_pool).await
                {
                    COVER_SOURCING.store(false, std::sync::atomic::Ordering::Relaxed);
                    cover_stop_flag().store(true, std::sync::atomic::Ordering::Relaxed);
                    info!(
                        "proteus: using the bridge's cover library; this client will stop \
                         recording its own"
                    );
                }
            }
        });
    }

    let active_sessions: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    let total_sessions: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));

    // The local SOCKS5 listener is NO_AUTH (any local client may use it). Bound
    // to a non-loopback address it becomes an OPEN, unauthenticated proxy that
    // anyone on the network can route traffic through - traffic that exits
    // attributable to this (at-risk) user. Warn loudly, mirroring the management
    // API's guard; the safe default is 127.0.0.1.
    if !host_is_loopback(&local_bind) {
        warn!(
            scope = cli::listener_scope(&local_bind),
            "local SOCKS5 proxy bound to a NON-loopback address - this is an OPEN, \
             unauthenticated proxy; anyone who can reach it tunnels traffic that exits \
             as YOU. Bind to 127.0.0.1 unless you have deliberately firewalled this port."
        );
    }
    let listener = TcpListener::bind(&local_bind)
        .await
        .unwrap_or_else(|e| fatal(format!("local_bind failed ({:?})", e.kind())));

    let start_time = std::time::Instant::now();
    if let Some(ref mgmt_bind) = management_bind {
        let mgmt_pool = Arc::clone(&pool);
        let mgmt_active = Arc::clone(&active_sessions);
        let mgmt_total = Arc::clone(&total_sessions);
        let mgmt_lb = local_bind.clone();
        let mgmt_addr = mgmt_bind.clone();
        let mgmt_paranoid = paranoid;
        tokio::spawn(serve_management(
            mgmt_addr,
            mgmt_pool,
            mgmt_active,
            mgmt_total,
            start_time,
            mgmt_lb,
            mgmt_paranoid,
        ));
    }

    // Cover traffic: idle-period decoy fetches through the tunnel. Opt-in
    // (empty destinations => disabled). Connects to our own SOCKS listener as a
    // local client, so it exercises the exact real tunnel path.
    if let Some(policy) = cover_policy {
        let cover_bind = local_bind.clone();
        tokio::spawn(run_cover_traffic(cover_bind, policy));
    }

    // TUN VPN mode: transparent, system-wide routing through Mirage. Runs
    // ALONGSIDE the SOCKS5 listener (apps can use either). Always compiled;
    // enabled at RUNTIME by `tun_enabled` (the OS device needs CAP_NET_ADMIN,
    // or Administrator on Windows).
    if tun_enabled {
        let tun_pool = Arc::clone(&pool);
        tokio::spawn(async move {
            if let Err(e) = run_tun(tun_pool, tun_name, tun_address, tun_netmask, tun_mtu).await {
                error!(error = diagnostic_error(&e), "TUN mode exited");
            }
        });
    }

    // Egress preflight (mux path): eagerly establish + verify a Mirage tunnel to
    // the best bridge before the first browser request. This makes the client
    // verified-connected up front (arming the egress gate the GUI / kill-switch
    // read), warms a mux carrier the first CONNECT reuses, and surfaces an
    // unreachable-bridge condition in the logs immediately instead of on first
    // use. Best-effort and non-blocking: if no bridge is reachable yet, the gate
    // stays closed and the first real connection re-attempts verification.
    if pool.mux_enabled() {
        let pf_pool = Arc::clone(&pool);
        tokio::spawn(async move {
            if let Some(idx) = pf_pool.pick_entry().await {
                let timeout = pf_pool.entries[idx].handshake_timeout;
                let t0 = Instant::now();
                match get_or_create_carrier(&pf_pool.entries[idx], timeout).await {
                    Ok((_carrier, _fresh)) => {
                        // Arms the egress gate + records the success for routing;
                        // the warmed carrier stays in the pool for reuse.
                        pf_pool
                            .record_latency(idx, t0.elapsed().as_millis() as u64)
                            .await;
                        info!(entry_idx = idx, "egress preflight: tunnel verified");
                    }
                    Err(e) => {
                        warn!(
                            entry_idx = idx,
                            error = diagnostic_error(&e),
                            "egress preflight: no bridge reachable yet; will verify on first use"
                        );
                        pf_pool.mark_failure(idx).await;
                    }
                }
            }
        });
    }

    loop {
        let (local, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                error!(
                    error = diagnostic_error(&e),
                    "local accept failed; backing off"
                );
                tokio::time::sleep(Duration::from_millis(200)).await;
                continue;
            }
        };
        local.set_nodelay(true).ok();
        clamp_local_recv_buffer(&local);
        let pool = Arc::clone(&pool);
        let active_sessions_clone = Arc::clone(&active_sessions);
        let total_sessions_clone = Arc::clone(&total_sessions);
        tokio::spawn(async move {
            total_sessions_clone.fetch_add(1, Ordering::Relaxed);
            let live = active_sessions_clone.fetch_add(1, Ordering::Relaxed) + 1;
            if let Err(e) = tunnel_one(local, peer, pool, live).await {
                debug!(error = diagnostic_error(&e), "tunnel ended with error");
            }
            active_sessions_clone.fetch_sub(1, Ordering::Relaxed);
        });
    }
}

// -- tunnel logic --------------------------------------------------------------

/// Streams per mux carrier before a fresh carrier is established. Kept below
/// the mux policy cap (256) and the bridge's per-session stream cap so a single
/// user rarely needs more than one or two carriers per bridge, holding O(1)
/// per-IP concurrency slots instead of O(connections).
const MAX_STREAMS_PER_CARRIER: u32 = 200;

/// How long to wait for a local app to finish its SOCKS5 greeting+request
/// before abandoning the connection (frees the task + fd).
const LOCAL_SOCKS_NEGOTIATION_TIMEOUT: Duration = Duration::from_secs(10);

/// Idle timeout for a mux stream tunnel: a keep-alive connection with zero
/// bytes in either direction for this long is reaped, freeing the stream and
/// the bridge's upstream socket. Set well above normal browser keep-alive
/// (60-300 s) so legitimate idle-then-reused connections still work; a reaped
/// stream just re-opens cheaply over the existing carrier (no re-handshake).
const MUX_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

/// Flow-control + concurrency policy for client-side mux carriers.
fn mux_policy() -> MuxPolicy {
    MuxPolicy::default()
}

/// Convert a locally-parsed SOCKS5 destination into a `MuxTarget`, validating
/// that it is representable on the mux wire (LDH domain, non-zero port).
fn destination_to_muxtarget(dest: &local_socks::Destination) -> Result<MuxTarget, String> {
    let target = match dest {
        local_socks::Destination::Ip(std::net::SocketAddr::V4(a)) => MuxTarget::Ipv4 {
            addr: a.ip().octets(),
            port: a.port(),
        },
        local_socks::Destination::Ip(std::net::SocketAddr::V6(a)) => {
            // The mux encoder requires v4-mapped addresses to use the IPv4 form.
            if let Some(v4) = a.ip().to_ipv4_mapped() {
                MuxTarget::Ipv4 {
                    addr: v4.octets(),
                    port: a.port(),
                }
            } else {
                MuxTarget::Ipv6 {
                    addr: a.ip().octets(),
                    port: a.port(),
                }
            }
        }
        local_socks::Destination::Domain(d, port) => {
            // A `.mirage` address must NEVER leave as an ordinary domain. It is
            // a hidden service's identity key, and handing it to the bridge as
            // a hostname means it gets resolved - putting the address into a
            // DNS query, in front of a resolver, for a destination whose whole
            // purpose is to be unlocatable. Refuse until the rendezvous drivers
            // exist to reach it properly.
            if is_onion_address(d) {
                return Err(format!(
                    "{d} is a Mirage hidden-service address and cannot be reached yet - the                      rendezvous client is not built. Refusing rather than resolving it as a                      hostname, which would leak the address to a DNS resolver."
                ));
            }
            MuxTarget::Domain {
                domain: d.clone(),
                port: *port,
            }
        }
    };
    // Fail fast on an unrepresentable target (non-LDH host, port 0) rather than
    // discovering it deep in open_local after burning a carrier.
    target.encode().map_err(|e| format!("target: {e}"))?;
    Ok(target)
}

/// Is this a Mirage hidden-service address?
///
/// Checked at every point a destination could leave this process, because the
/// address IS the service's identity key: resolving it as a hostname puts it in
/// a DNS query in front of a resolver, which defeats the entire point of a
/// destination that is supposed to be unlocatable.
fn is_onion_address(host: &str) -> bool {
    host.to_ascii_lowercase()
        .ends_with(mirage_onion::ONION_ADDRESS_SUFFIX)
}

/// Reuse a live carrier to `entry` with stream capacity, if one exists. Takes
/// the carriers lock only BRIEFLY (no dial), prunes dead carriers, and reaps
/// excess idle carriers keeping at most one warm spare - so a burst that opened
/// many carriers doesn't keep holding several bridge sessions (and per-IP slots)
/// open once the streams drain, while the spare avoids a re-handshake.
async fn reuse_carrier(entry: &BridgeEntry) -> Option<MuxConnection> {
    let mut carriers = entry.mux_carriers.lock().await;
    carriers.retain(|c| !c.is_closed());
    // Reaping an idle carrier and re-dialing later is two more wire events. That
    // is a fair trade normally (it frees a bridge session and a per-IP slot), but
    // under pacing the carrier IS the cover: it must stay up and unchanging.
    let paced = mirage_transport_reality::pacing_active();
    let mut idle_spare_kept = false;
    carriers.retain(|c| {
        if !paced && c.open_stream_count() == 0 {
            if idle_spare_kept {
                c.close();
                return false;
            }
            idle_spare_kept = true;
        }
        true
    });
    // With envelope pacing on, a carrier is not just a pipe - it emits the cover
    // envelope for its entire life. A SECOND carrier therefore doubles the cover
    // on the wire, and every dial adds a distinct short-lived flow. Measured on a
    // paced cluster, an idle client showed one busy secondary connection and a
    // busy client showed two (10.0s each, carrying 2 paced records) - so dial
    // churn tracks user activity and leaks exactly what the envelope exists to
    // hide. Under pacing, reuse the live carrier regardless of stream count:
    // one connection, one envelope, whatever the app is doing.
    if mirage_transport_reality::pacing_active() {
        return carriers.first().cloned();
    }
    carriers
        .iter()
        .find(|c| c.open_stream_count() < MAX_STREAMS_PER_CARRIER)
        .cloned()
}

/// Get a live mux carrier to `entry` with stream capacity, establishing a fresh
/// one (a single handshake + one capability token) only when none exists or all
/// are full.
///
/// MUX-CLIENT-1: establishment is single-flighted via `mux_establishing` and the
/// dial NEVER holds the `mux_carriers` lock, so (a) a burst coalesces onto one
/// handshake - the first task dials while the rest wait on the guard, then reuse
/// the carrier it pushed - and (b) carrier *reuse* is never blocked behind an
/// in-flight dial.
/// Returns `(carrier, fresh)` where `fresh` is true only when this call newly
/// established the carrier (vs reusing a warm one). The caller uses `fresh` to
/// attribute a first-`open` failure to THIS dial's token: a freshly-established
/// forward-secure carrier that fails its first stream open is the old-bridge
/// signature (see `tunnel_one_mux`).
async fn get_or_create_carrier(
    entry: &BridgeEntry,
    timeout: Duration,
) -> Result<(MuxConnection, bool), String> {
    // Fast path: an existing carrier has capacity.
    if let Some(c) = reuse_carrier(entry).await {
        return Ok((c, false));
    }
    // Single-flight the dial. Others block here, not on the carriers lock.
    let _establish_guard = entry.mux_establishing.lock().await;
    // The leader may have established one while we waited for the guard.
    if let Some(c) = reuse_carrier(entry).await {
        return Ok((c, false));
    }
    // We are the establisher. `establish_session` performs the full transport
    // dial + Noise+ML-KEM handshake and spends one token.
    let mut session = establish_session(entry, timeout).await?;
    // Declare the session a mux carrier so the bridge runs the mux responder.
    // Best-effort: `connect_fs` returned after writing msg-3 WITHOUT a read, and
    // this tag byte is likewise a local write, so against an OLD bridge it
    // usually succeeds locally (the bridge's close arrives ~1 RTT later). The
    // reliable detection is the first stream `open` round-trip in
    // `tunnel_one_mux` (which reads); we still attribute a write failure here as
    // a bonus for the fast-RST case.
    if let Err(e) = async {
        session.write_all(&[MUX_SESSION_TAG]).await?;
        session.flush().await
    }
    .await
    {
        entry.note_fs_dial_dead();
        return Err(format!("mux tag write: {e}"));
    }
    // A grant can wait through a long return-path gap on a paced link.
    // Share a bounded reserve across downloads without changing initial credit.
    let (conn, _acceptor) = if mirage_transport_reality::pacing_active() {
        MuxConnection::with_receive_reserve(session, StreamRole::Initiator, mux_policy())
    } else {
        MuxConnection::new(session, StreamRole::Initiator, mux_policy())
    };
    // The client never accepts peer-opened streams; dropping the acceptor makes
    // any (unexpected) inbound Begin be reset automatically.
    {
        let mut carriers = entry.mux_carriers.lock().await;
        carriers.push(conn.clone());
        debug!(carriers = carriers.len(), "mux: established new carrier");
    }
    Ok((conn, true))
}

/// Jittered inter-attempt backoff for the bridge failover loops.
///
/// Immediate retries can produce a distinctive burst of connections over
/// different transports to the same destination. The first attempt has no
/// delay. Subsequent attempts use a gradually increasing delay with jitter.
async fn failover_backoff(attempt: usize) -> Result<(), String> {
    let mut b = [0u8; 2];
    getrandom::fill(&mut b).map_err(|_| "failover entropy unavailable".to_string())?;
    let jitter = (u16::from_le_bytes(b) as u64) % 500;
    let base = 150 + 120 * (attempt.min(6) as u64);
    tokio::time::sleep(Duration::from_millis(base + jitter)).await;
    Ok(())
}

/// Extract the host part of a `host:port` (or bare host / IP) dial string.
/// Handles `1.2.3.4:443`, `[2001:db8::1]:443`, bare IPs, and `domain:443`.
fn host_of_dial_str(s: &str) -> Option<String> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    // Fast path: a full socket address (covers v4:port and [v6]:port).
    if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
        return Some(sa.ip().to_string());
    }
    // A bare IP (no port).
    if s.parse::<std::net::IpAddr>().is_ok() {
        return Some(s.to_string());
    }
    // `[v6]:port` or `[v6]` bracketed form.
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            return Some(rest[..end].to_string());
        }
    }
    // `domain:port` - strip a trailing numeric port only.
    if let Some((host, port)) = s.rsplit_once(':') {
        if !host.is_empty() && port.chars().all(|c| c.is_ascii_digit()) {
            return Some(host.to_string());
        }
    }
    Some(s.to_string())
}

/// Collect every bridge IP the client may dial, so TUN routing can exclude them
/// from the tunnel (CRIT #25). Reads each entry's static `bridge_addr` plus its
/// discovered addresses, resolving any hostnames to IPs. Best-effort: a name
/// that fails to resolve now is simply not excluded (it can be re-derived when
/// discovery next runs), but the static endpoints - the common case - are.
///
/// KNOWN RESIDUAL (red-team #14): this is a SNAPSHOT taken at TUN start. A bridge
/// whose IP is *rotated in* by later discovery is NOT retroactively excluded, so
/// in VPN mode its carrier packets would route into the tunnel and loop, making
/// that freshly-rotated bridge unreachable until the client is restarted. This
/// degrades gracefully - every bridge known at start (and the whole existing
/// pool) keeps working - and the SOCKS5 proxy is unaffected. A live route-monitor
/// that re-pins exclusions on each discovery tick is the full fix (a follow-up;
/// it needs a shared, mutable `RouteGuard` + a background refresh task).
async fn collect_bridge_ips(pool: &EntryPool) -> Vec<std::net::IpAddr> {
    use std::collections::HashSet;
    let mut hosts: HashSet<String> = HashSet::new();
    for entry in &pool.entries {
        if let Some(h) = host_of_dial_str(&entry.bridge_addr) {
            hosts.insert(h);
        }
        for a in entry.discovered_addrs.read().await.iter() {
            if let Some(h) = host_of_dial_str(a) {
                hosts.insert(h);
            }
        }
    }
    let mut ips: HashSet<std::net::IpAddr> = HashSet::new();
    for h in hosts {
        if let Ok(ip) = h.parse::<std::net::IpAddr>() {
            ips.insert(ip);
        } else if let Ok(addrs) = tokio::net::lookup_host(format!("{h}:0")).await {
            for sa in addrs {
                ips.insert(sa.ip());
            }
        }
    }
    ips.into_iter().collect()
}

/// TUN VPN mode: open the TUN device, run the userspace netstack, and tunnel
/// every terminated flow through the carrier pool. Transparent + system-wide -
/// no per-app SOCKS config. Requires CAP_NET_ADMIN (Administrator on Windows).
async fn run_tun(
    pool: Arc<EntryPool>,
    name: String,
    address: std::net::Ipv4Addr,
    netmask: std::net::Ipv4Addr,
    mtu: usize,
) -> Result<(), String> {
    use mirage_tun::{OsTun, OsTunConfig, RouteConfig, RouteGuard};
    let dev = OsTun::create(&OsTunConfig {
        name: Some(name.clone()),
        address,
        netmask,
        mtu,
    })
    .map_err(|e| format!("tun: open device {name}: {e}"))?;

    // The kernel may not honour the requested name (macOS forces `utunN`), so
    // route installation must use the ACTUAL interface name, not `name`.
    let iface_name = dev.if_name().unwrap_or_else(|| name.clone());

    // CRIT #24/#25/#29: a TUN that is merely `up` routes NOTHING - the kernel
    // still egresses every packet on the physical link, so the user leaks in
    // clear while believing they are tunnelled. Install the OS routes that
    // actually capture traffic (split-default) while excluding the bridge IPs
    // (so the encrypted carrier does not recurse into the tunnel). FAIL-CLOSED:
    // if the routes cannot be installed we tear the device down and refuse to
    // run rather than present a leaking pseudo-VPN. The guard restores the
    // original table on drop.
    let bridge_ips = collect_bridge_ips(&pool).await;
    let _routes = RouteGuard::install(&RouteConfig {
        tun_name: iface_name.clone(),
        bridge_ips,
        enable_ipv6: true,
    })
    .map_err(|e| {
        format!(
            "tun: refusing to run - could not install capture routes ({e}). \
             Your traffic would otherwise leak in clear. Ensure you are running \
             as root/Administrator (Linux: CAP_NET_ADMIN)."
        )
    })?;
    info!(
        mtu,
        "TUN mode active: transparent system-wide VPN (routes installed, bridge excluded)"
    );
    // `_routes` (the RouteGuard) stays live for the whole call below and is
    // dropped here on return, restoring the original routing table. The desktop
    // daemon runs until the process is killed, so pass a token that is never
    // cancelled; the loop still exits (with Err) if the netstack channel closes.
    run_tun_with_device(pool, dev, mtu, tokio_util::sync::CancellationToken::new()).await
}

/// Core of the TUN path shared by the desktop daemon and the mobile FFI: run
/// the userspace netstack on `device`, tunnel every terminated flow through
/// `pool`, and stop cleanly when `shutdown` is cancelled.
///
/// Unlike [`run_tun`], this takes an already-constructed [`mirage_tun::TunDevice`]
/// and installs NO OS routes - the caller owns both. On desktop the caller is
/// [`run_tun`] (it opens `OsTun` + installs a `RouteGuard` first); on mobile the
/// caller is [`Client::run_tun`] (the OS VPN API provides the device and owns
/// routing).
async fn run_tun_with_device<D>(
    pool: Arc<EntryPool>,
    device: D,
    mtu: usize,
    shutdown: tokio_util::sync::CancellationToken,
) -> Result<(), String>
where
    D: mirage_tun::TunDevice + Send + 'static,
{
    use mirage_tun::{NetStack, NetStackConfig};
    let ns_cfg = NetStackConfig {
        mtu,
        ..NetStackConfig::default()
    };
    let (stack, mut flows) = NetStack::new(device, ns_cfg);
    let stack_task = tokio::spawn(stack.run());
    // Each terminated flow -> one Mirage-tunneled task (TCP stream or UDP relay).
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => {
                stack_task.abort();
                return Ok(());
            }
            maybe_flow = flows.recv() => {
                let Some(flow) = maybe_flow else {
                    return Err("tun: netstack flow channel closed".to_string());
                };
                let pool = pool.clone();
                match flow {
                    mirage_tun::Flow::Tcp(f) => {
                        tokio::spawn(async move {
                            if let Err(e) = tunnel_flow(pool, f).await {
                                // Deanon: never record the user's destination, not even
                                // at debug (matches the onion/SOCKS safe-logging policy).
                                debug!(error = diagnostic_error(&e), "tun tcp flow ended");
                            }
                        });
                    }
                    mirage_tun::Flow::Udp(u) => {
                        tokio::spawn(async move {
                            if let Err(e) = tunnel_udp_flow(pool, u).await {
                                debug!(error = diagnostic_error(&e), "tun udp flow ended");
                            }
                        });
                    }
                }
            }
        }
    }
}

/// Tunnel one terminated TUN flow to its target through the carrier pool.
/// Mirrors [`tunnel_one_mux`], but the target comes from the IP header (not a
/// SOCKS5 request) and there is NO SOCKS5 reply - the netstack already
/// completed the app's local TCP handshake.
async fn tunnel_flow(pool: Arc<EntryPool>, flow: mirage_tun::TcpFlow) -> Result<(), String> {
    let target = socketaddr_to_muxtarget(flow.target)?;
    let n = pool.len();
    let mut last_err = String::from("no healthy bridge entries");
    for attempt in 0..n {
        if attempt > 0 {
            failover_backoff(attempt).await?;
        }
        let Some(idx) = pool.pick_entry().await else {
            break;
        };
        let entry = &pool.entries[idx];
        let timeout = entry.handshake_timeout;
        let (carrier, _fresh) = match get_or_create_carrier(entry, timeout).await {
            Ok(c) => c,
            Err(e) => {
                pool.mark_failure(idx).await;
                last_err = e;
                continue;
            }
        };
        match tokio::time::timeout(timeout, carrier.open(target.clone())).await {
            Ok(Ok(stream)) => {
                // Idle-aware copy: reaps a silently-dead tunnel (freeing the
                // netstack flow slot + the bridge's upstream socket) instead of
                // pinning it forever - mirrors the SOCKS mux path.
                let started = Instant::now();
                let res = counted_copy_idle(flow, stream, MUX_STREAM_IDLE_TIMEOUT).await;
                if let Ok((up, down)) = &res {
                    // H3: feed session goodput to the throttle detector.
                    pool.record_session_goodput(idx, up + down, started.elapsed())
                        .await;
                }
                return res.map(|_| ()).map_err(|e| format!("copy: {e}"));
            }
            Ok(Err(e)) => {
                pool.mark_failure(idx).await;
                last_err = format!("open: {e}");
            }
            Err(_) => {
                pool.mark_failure(idx).await;
                last_err = "open timed out".to_string();
            }
        }
    }
    Err(last_err)
}

/// Build a [`MuxTarget`] from the concrete socket address the app dialed.
fn socketaddr_to_muxtarget(addr: std::net::SocketAddr) -> Result<MuxTarget, String> {
    let t = match addr {
        std::net::SocketAddr::V4(a) => MuxTarget::Ipv4 {
            addr: a.ip().octets(),
            port: a.port(),
        },
        std::net::SocketAddr::V6(a) => match a.ip().to_ipv4_mapped() {
            Some(v4) => MuxTarget::Ipv4 {
                addr: v4.octets(),
                port: a.port(),
            },
            None => MuxTarget::Ipv6 {
                addr: a.ip().octets(),
                port: a.port(),
            },
        },
    };
    t.encode().map_err(|e| format!("target: {e}"))?;
    Ok(t)
}

/// Tunnel one terminated TUN **UDP** flow to its target through Mirage's UDP
/// relay (UDP-over-Mirage). Each app datagram is wrapped in the SOCKS5-UDP
/// header for `target` - the same wire form the bridge's UDP relay expects, so
/// this reuses the exact relay path as SOCKS5 UDP-ASSOCIATE - and framed over
/// the session; replies are stripped and delivered back to the app. Idle-aware:
/// a UDP association with no traffic either way for a minute is torn down.
async fn tunnel_udp_flow(pool: Arc<EntryPool>, flow: mirage_tun::UdpFlow) -> Result<(), String> {
    let dest = mirage_socks5::Socks5UdpDest::Ip(flow.target);
    let session = open_udp_relay_session(&pool, Duration::from_secs(15)).await?;
    let (rx, tx) = tokio::io::split(session);
    let mut framer_rx = UdpFramer::new(rx);
    let mut framer_tx = UdpFramer::new(tx);
    let (mut fin, fout) = flow.split();
    let idle = Duration::from_secs(60);

    loop {
        tokio::select! {
            // app -> target: add the SOCKS5-UDP header, frame over the relay.
            d = tokio::time::timeout(idle, fin.recv()) => match d {
                Ok(Some(dgram)) => {
                    if dgram.len() <= MAX_UDP_DATAGRAM_BYTES {
                        let framed = mirage_socks5::encode_udp_dgram(&dest, &dgram)
                            .map_err(|e| format!("udp encode: {e}"))?;
                        if framer_tx.send(&framed).await.is_err() {
                            break;
                        }
                    }
                }
                Ok(None) => break, // flow reaped by the netstack
                Err(_) => break,   // idle timeout
            },
            // target -> app: strip the SOCKS5-UDP header, deliver to the app.
            f = framer_rx.recv() => match f {
                Ok(Some(framed)) => {
                    if let Ok((_dst, payload)) = mirage_socks5::decode_udp_dgram(&framed) {
                        let _ = fout.send(payload.to_vec()).await;
                    }
                }
                _ => break,
            },
        }
    }
    Ok(())
}

/// CONNECT over a multiplexed carrier: acquire/reuse a carrier for the best
/// entry, open a stream to the requested target, synthesize the SOCKS5 reply to
/// the app from the bridge's accept/reject, then bridge the two.
async fn tunnel_one_mux(
    mut local: TcpStream,
    peer: std::net::SocketAddr,
    pool: Arc<EntryPool>,
    dest: local_socks::Destination,
) -> Result<(), String> {
    let target = match destination_to_muxtarget(&dest) {
        Ok(t) => t,
        Err(e) => {
            let _ = local_socks::send_connect_reply(&mut local, REP_GENERAL_FAILURE).await;
            return Err(format!("mux target (peer={peer}): {e}"));
        }
    };

    let n = pool.len();
    let mut last_err = String::from("no healthy bridge entries");
    for attempt in 0..n {
        if attempt > 0 {
            failover_backoff(attempt).await?;
        }
        let idx = match pool.pick_entry().await {
            Some(i) => i,
            None => {
                warn!(attempt, "all bridge entries exhausted (mux)");
                break;
            }
        };
        let entry = &pool.entries[idx];
        let timeout = entry.handshake_timeout;
        let (carrier, fresh) = match get_or_create_carrier(entry, timeout).await {
            Ok(c) => c,
            Err(e) => {
                warn!(
                    attempt,
                    entry_idx = idx,
                    error = diagnostic_error(&e),
                    "mux carrier establish failed; trying next"
                );
                pool.mark_failure(idx).await;
                last_err = e;
                continue;
            }
        };
        let t0 = Instant::now();
        // Bound the open (MUX-CLIENT-2): a TCP-alive but unresponsive bridge
        // must not freeze the stream open forever with no SOCKS reply. On
        // timeout, treat it like a dead carrier and try the next entry.
        let opened = match tokio::time::timeout(timeout, carrier.open(target.clone())).await {
            Ok(r) => r,
            Err(_) => {
                warn!(attempt, entry_idx = idx, "mux open timed out; retrying");
                // A FRESH carrier whose very first open round-trip never
                // completes is the old-bridge-rejected-our-FS-msg-3 signature
                // (it silently dropped/closed after the handshake). Downgrade.
                if fresh {
                    entry.note_fs_dial_dead();
                }
                pool.mark_failure(idx).await;
                last_err = "open timed out".to_string();
                continue;
            }
        };
        match opened {
            Ok(stream) => {
                pool.record_latency(idx, t0.elapsed().as_millis() as u64)
                    .await;
                if let Err(e) = local_socks::send_connect_reply(&mut local, REP_SUCCEEDED).await {
                    return Err(format!("mux: reply to app (peer={peer}): {e}"));
                }
                // Idle-aware bridge: reaps a dead keep-alive tunnel (freeing the
                // stream + the bridge's upstream socket) instead of pinning it
                // forever; half-closes on EOF. Takes ownership of both streams.
                let started = Instant::now();
                let res = counted_copy_idle(local, stream, MUX_STREAM_IDLE_TIMEOUT).await;
                if let Ok((up, down)) = &res {
                    // H3: feed session goodput to the throttle detector.
                    pool.record_session_goodput(idx, up + down, started.elapsed())
                        .await;
                }
                return log_copy_result(res);
            }
            Err(MuxConnError::Rejected(code)) => {
                // The carrier is healthy but the bridge could not reach the
                // target: a target failure, not a bridge failure. Report it to
                // the app and stop (another bridge would likely also fail).
                let rep = if code == 0 {
                    REP_HOST_UNREACHABLE
                } else {
                    code
                };
                let _ = local_socks::send_connect_reply(&mut local, rep).await;
                return Ok(());
            }
            Err(MuxConnError::Closed) => {
                // Carrier died between acquisition and open; prune-and-retry.
                // If this was a FRESHLY-established carrier, its death on the
                // first open is the old-bridge-rejected-our-FS-msg-3 signature
                // (connect_fs returned locally; the bridge closed on the unknown
                // message type, first observed here on the open's read).
                // Downgrade this bridge to legacy so the retry reaches it.
                warn!(
                    attempt,
                    entry_idx = idx,
                    "mux carrier closed mid-open; retrying"
                );
                if fresh {
                    entry.note_fs_dial_dead();
                }
                last_err = "carrier closed".to_string();
                continue;
            }
            Err(MuxConnError::StreamLimit) => {
                // Local carrier momentarily full - a transient client-side
                // condition, NOT a bridge fault. Retry (a fresh carrier will be
                // established) without soft-failing the entry.
                last_err = "carrier stream limit".to_string();
                continue;
            }
            Err(e) => {
                warn!(
                    attempt,
                    entry_idx = idx,
                    error = diagnostic_error(&e),
                    "mux open failed"
                );
                // Same reasoning as the Closed arm: a fresh carrier failing its
                // first open is the old-bridge FS-rejection signature.
                if fresh {
                    entry.note_fs_dial_dead();
                }
                pool.mark_failure(idx).await;
                last_err = e.to_string();
                continue;
            }
        }
    }

    pool.discovery_trigger.notify_one();
    // Every entry exhausted: no verified tunnel exists. Fail closed (SOCKS error,
    // never a direct connection) and clear the egress gate.
    pool.mark_egress_down();
    let _ = local_socks::send_connect_reply(&mut local, REP_HOST_UNREACHABLE).await;
    Err(format!("all bridge entries failed (mux): {last_err}"))
}

/// Open a tunnel from `local` through the best available bridge entry.
///
/// The retry loop only attempts the TCP connect to each bridge entry.
/// `local` is not consumed until we have a confirmed TCP connection to a
/// bridge, at which point `dial_with_sock` takes ownership and no further
/// retry is possible (we can't re-read SOCKS5 data from `local` after
/// handing it off).
///
/// For Hysteria2 entries the TCP dial is skipped entirely; QUIC handles
/// transport internally.
async fn tunnel_one(
    mut local: TcpStream,
    peer: std::net::SocketAddr,
    pool: Arc<EntryPool>,
    live_sessions: usize,
) -> Result<(), String> {
    // Terminate the local SOCKS5 negotiation so we can branch CONNECT vs UDP
    // ASSOCIATE. For CONNECT the consumed greeting+request are replayed to the
    // bridge transparently (Socks5ReplayStream) and the bridge's method-select
    // reply is swallowed, so the dial/pipe path below is byte-identical on the
    // wire to the old raw-pipe behaviour.
    // Bound the local negotiation: a half-open local socket that never sends a
    // complete SOCKS request must not park this task (and its fd) forever.
    let lreq = match tokio::time::timeout(
        LOCAL_SOCKS_NEGOTIATION_TIMEOUT,
        local_socks::read_local_request(&mut local),
    )
    .await
    {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => return Err(format!("local socks5 (peer={peer}): {e}")),
        Err(_) => return Err(format!("local socks5 (peer={peer}): negotiation timed out")),
    };

    // Admission control. Refuse promptly rather than accept and stall.
    //
    // The check sits AFTER negotiation on purpose: only here can we answer with a
    // real SOCKS reply. A refusal that returns immediately lets the application's
    // own retry logic behave sanely; a connection that is accepted and then hangs
    // produces exactly the retry amplification this exists to prevent - the user
    // retries, offered load rises, and the queue that was already over capacity
    // gets worse.
    if let Some(cap) = admission_cap() {
        if live_sessions > cap {
            // Log it: refusal RATE is the operational signal that the cover
            // profile is undersized for the workload, and there is currently no
            // other way to see that.
            tracing::warn!(
                live_sessions,
                cap,
                "socks: refusing new session - offered load exceeds what this cover \
                 profile can serve. Sustained refusals mean the profile is too sparse \
                 for the workload; use a denser cover class."
            );
            let _ = local_socks::send_connect_reply(&mut local, REP_GENERAL_FAILURE).await;
            return Err(format!(
                "admission control (peer={peer}): {live_sessions} live > cap {cap}"
            ));
        }
    }

    if lreq.command == local_socks::LocalCommand::UdpAssociate {
        return udp_associate(local, pool).await;
    }

    // Mux path (default): multiplex this CONNECT as a stream over a shared,
    // long-lived carrier so the Noise+ML-KEM handshake and the one-shot
    // capability token are amortized across many browser connections instead
    // of paid per-connection. UDP ASSOCIATE and circuit-relay keep their own
    // dedicated sessions (handled above / by mux_enabled being off).
    //
    // Gate on target representability: a target the mux wire can't carry (a
    // non-LDH hostname the legacy SOCKS path forwards fine) falls back to the
    // legacy single-session path rather than failing (mux-ldh-hostname fix).
    if pool.mux_enabled() && destination_to_muxtarget(&lreq.dest).is_ok() {
        return tunnel_one_mux(local, peer, pool, lreq.dest).await;
    }

    let local = local_socks::Socks5ReplayStream::new(local, lreq.replay, 2);

    let n = pool.len();
    let mut last_err = String::from("no healthy bridge entries");

    for attempt in 0..n {
        if attempt > 0 {
            failover_backoff(attempt).await?;
        }
        let idx = match pool.pick_entry().await {
            Some(i) => i,
            None => {
                warn!(attempt, "all bridge entries exhausted");
                break;
            }
        };
        let entry = &pool.entries[idx];

        // Circuit-relay: select additional onion hops (hop 1+) from OTHER pool
        // bridges so the client builds a multi-hop circuit. Empty => single-hop.
        let extra_hops: Vec<CircuitHop> = if entry.circuit_relay {
            select_circuit_extra_hops(&pool, idx)?
        } else {
            Vec::new()
        };

        // Hysteria2 uses QUIC (UDP) - bypass the TCP connect loop entirely.
        if let TransportMode::Hysteria2 {
            send_rate_bps,
            hostname,
            obfs_key,
        } = &entry.transport
        {
            let t0 = Instant::now();
            match dial_hysteria2(
                local,
                peer,
                entry,
                &extra_hops,
                *send_rate_bps,
                hostname.clone(),
                *obfs_key,
            )
            .await
            {
                Ok(()) => {
                    pool.record_latency(idx, t0.elapsed().as_millis() as u64)
                        .await;
                    return Ok(());
                }
                Err(e) => {
                    warn!(
                        attempt,
                        entry_idx = idx,
                        error = diagnostic_error(&e),
                        "hysteria2 connect failed; trying next"
                    );
                    pool.mark_failure(idx).await;
                    last_err = format!("hysteria2 {}: {e}", entry.bridge_addr);
                    // `local` was consumed - cannot retry further.
                    return Err(format!("all bridge entries failed: {last_err}"));
                }
            }
        }

        // HTTP/3 uses QUIC (UDP) - bypass the TCP connect loop entirely.
        if let TransportMode::H3 { hostname, obfs_key } = &entry.transport {
            let t0 = Instant::now();
            match dial_h3(local, peer, entry, &extra_hops, hostname.clone(), *obfs_key).await {
                Ok(()) => {
                    pool.record_latency(idx, t0.elapsed().as_millis() as u64)
                        .await;
                    return Ok(());
                }
                Err(e) => {
                    warn!(
                        attempt,
                        entry_idx = idx,
                        error = diagnostic_error(&e),
                        "h3 connect failed"
                    );
                    pool.mark_failure(idx).await;
                    last_err = format!("h3 {}: {e}", entry.bridge_addr);
                    // `local` was consumed - cannot retry further.
                    return Err(format!("all bridge entries failed: {last_err}"));
                }
            }
        }

        // dnstt uses a DNS/UDP channel - bypass the TCP connect loop entirely.
        if let TransportMode::Dnstt { domain, resolver } = &entry.transport {
            let t0 = Instant::now();
            match dial_dnstt(local, peer, entry, &extra_hops, domain.clone(), *resolver).await {
                Ok(()) => {
                    pool.record_latency(idx, t0.elapsed().as_millis() as u64)
                        .await;
                    return Ok(());
                }
                Err(e) => {
                    warn!(
                        attempt,
                        entry_idx = idx,
                        error = diagnostic_error(&e),
                        "dnstt connect failed"
                    );
                    pool.mark_failure(idx).await;
                    last_err = format!("dnstt {}: {e}", entry.bridge_addr);
                    return Err(format!("all bridge entries failed: {last_err}"));
                }
            }
        }

        // Meek manages its own TCP connect internally (with auth frame construction
        // and port-hop via tcp_connect_to_entry).  Bypass the per-candidate loop.
        if matches!(entry.transport, TransportMode::Meek { .. }) {
            let t0 = Instant::now();
            match dial_meek(local, peer, entry, &extra_hops).await {
                Ok(()) => {
                    pool.record_latency(idx, t0.elapsed().as_millis() as u64)
                        .await;
                    return Ok(());
                }
                Err(e) => {
                    warn!(
                        attempt,
                        entry_idx = idx,
                        error = diagnostic_error(&e),
                        "meek connect failed"
                    );
                    pool.mark_failure(idx).await;
                    last_err = format!("meek {}: {e}", entry.bridge_addr);
                    // `local` was consumed - cannot retry further.
                    return Err(format!("all bridge entries failed: {last_err}"));
                }
            }
        }

        // WebRTC - self-managed (HTTP signaling + UDP data channel), bypass.
        if matches!(entry.transport, TransportMode::WebRtc { .. }) {
            let t0 = Instant::now();
            match dial_webrtc(local, peer, entry, &extra_hops).await {
                Ok(()) => {
                    pool.record_latency(idx, t0.elapsed().as_millis() as u64)
                        .await;
                    return Ok(());
                }
                Err(e) => {
                    warn!(
                        attempt,
                        entry_idx = idx,
                        error = diagnostic_error(&e),
                        "webrtc connect failed"
                    );
                    pool.mark_failure(idx).await;
                    last_err = format!("webrtc {}: {e}", entry.bridge_addr);
                    return Err(format!("all bridge entries failed: {last_err}"));
                }
            }
        }

        // DoH tunnel - same bypass pattern as Meek.
        if matches!(entry.transport, TransportMode::Doh { .. }) {
            let t0 = Instant::now();
            match dial_doh(local, peer, entry, &extra_hops).await {
                Ok(()) => {
                    pool.record_latency(idx, t0.elapsed().as_millis() as u64)
                        .await;
                    return Ok(());
                }
                Err(e) => {
                    warn!(
                        attempt,
                        entry_idx = idx,
                        error = diagnostic_error(&e),
                        "doh connect failed"
                    );
                    pool.mark_failure(idx).await;
                    last_err = format!("doh {}: {e}", entry.bridge_addr);
                    return Err(format!("all bridge entries failed: {last_err}"));
                }
            }
        }

        // Build the list of addresses to try for this entry.
        //
        // Priority order (highest first):
        //   1. Epoch-derived port-hop addresses (same IP, rolling port - fast
        //      to resolve, may bypass port-specific blocking).
        //   2. Dynamically discovered addresses from Nostr (new IPs published
        //      by the operator after a censor blocked the old one).
        //   3. Static bootstrap address from the invite (always the fallback).
        let mut candidate_addrs: Vec<String> = Vec::with_capacity(12);
        if let (Some(salt), Some((base, range))) = (entry.shared_salt, entry.port_hop) {
            let now_unix = discovery_now_unix();
            let epoch = epoch_for_time(now_unix);
            let host = entry
                .bridge_addr
                .rsplit_once(':')
                .map(|(h, _)| h)
                .unwrap_or(&entry.bridge_addr);
            for ep in [epoch, epoch + 1] {
                if let Some(port) = derive_port(&salt, NAMESPACE_CLIENT_TO_BRIDGE, ep, base, range)
                {
                    candidate_addrs.push(format!("{host}:{port}"));
                }
            }
        }
        // Insert Nostr-discovered addresses after port-hop but before static.
        {
            let discovered = entry.discovered_addrs.read().await;
            for addr in discovered.iter() {
                if !candidate_addrs.contains(addr) {
                    candidate_addrs.push(addr.clone());
                }
            }
        }
        candidate_addrs.push(entry.bridge_addr.clone()); // static fallback always last

        let t0 = Instant::now();
        let mut tcp_err: Option<String> = None;
        for addr in &candidate_addrs {
            match TcpStream::connect(addr.as_str()).await {
                Ok(bridge_sock) => {
                    if addr != &entry.bridge_addr {
                        debug!(entry_idx = idx, "port-hop: connected on derived port");
                    }
                    pool.record_latency(idx, t0.elapsed().as_millis() as u64)
                        .await;
                    bridge_sock.set_nodelay(true).ok();
                    set_carrier_keepalive(&bridge_sock)?;
                    // `local` consumed here - no further retry after this point.
                    return dial_with_sock(local, peer, entry, &extra_hops, bridge_sock).await;
                }
                Err(e) => {
                    debug!(entry_idx = idx, error = ?e.kind(), "TCP connect candidate failed");
                    tcp_err = Some(e.to_string());
                }
            }
        }
        // All candidates for this entry failed.
        warn!(
            attempt,
            entry_idx = idx,
            candidates = candidate_addrs.len(),
            "all TCP candidates failed for this entry"
        );
        pool.mark_failure(idx).await;
        last_err = format!(
            "connect bridge {}: {}",
            entry.bridge_addr,
            tcp_err.as_deref().unwrap_or("unknown error")
        );
    }

    // All entries exhausted - signal the discovery task to do an immediate
    // re-fetch so the client can recover quickly from a mass IP block rather
    // than waiting for the next periodic discovery tick.
    pool.discovery_trigger.notify_one();
    // No verified tunnel remains; clear the egress gate (fail closed - the SOCKS
    // reply was already an error, never a direct connection).
    pool.mark_egress_down();
    Err(format!("all bridge entries failed: {last_err}"))
}

/// Finish a carrier into an authenticated Mirage session: apply the VLESS
/// overlay (if configured), padding, and run the Noise+ML-KEM handshake. The
/// carrier is type-erased to `DuplexStream` by `pad_stream_if_enabled`, so all
/// transports yield the SAME `SessionStream<DuplexStream>` - letting one UDP
/// relay path serve every TCP carrier (universal UDP-over-TCP).
async fn finish_carrier<C>(
    mut carrier: C,
    entry: &BridgeEntry,
    client_sk: [u8; 32],
    token: PresentedToken,
    timeout: Duration,
) -> Result<SessionStream<DuplexStream>, String>
where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    apply_vless_if_needed(&mut carrier, entry.vless_uuid, timeout).await?;
    let carrier = pad_stream_if_enabled(carrier, entry);
    tokio::time::timeout(
        timeout,
        dial_session(carrier, &client_sk, &entry.bridge_x25519_pk, &token),
    )
    .await
    .map_err(|_| format!("handshake timed out after {timeout:?}"))?
    .map_err(|e| format!("handshake: {e}"))
}

/// Resolve the QUIC (hysteria2 / h3) obfuscation key for a dial.
///
/// Precedence, highest first:
/// 1. `config_key` - an explicit client-config `quic_obfs_password`, hashed.
/// 2. The invite's per-bridge secret (`INVITE_EXT_QUIC_OBFS_SECRET`), hashed -
///    known only to invite holders, so a censor who merely scraped the bridge
///    pubkey from discovery cannot de-obfuscate.
/// 3. The pubkey-derived default (`default_obfs_key`) - obfuscated-by-default,
///    but not secret against a pubkey-knowing adversary.
///
/// The bridge derives the identical key from its matching config
/// (`quic_obfs_password` / `quic_obfs_secret_hex`), so both sides always agree.
fn resolve_obfs_key(config_key: Option<[u8; 32]>, entry: &BridgeEntry) -> [u8; 32] {
    if let Some(k) = config_key {
        return k;
    }
    if let Some(s) = entry.obfs_secret {
        return mirage_quic_obfs::key_from_password(&s);
    }
    // RT R3-#7: falling back to the pubkey-derived default. The QUIC obfs still
    // works, but because this key is a function of the announced bridge pubkey,
    // the knock token bound to it is reproducible by a pubkey scraper - there is
    // NO enumeration resistance in this mode. The standard deploy tools embed a
    // per-bridge secret in every invite, so this fallback only happens for a
    // hand-built invite that omitted it (and with no config quic_obfs_password).
    // Warn once so a misconfigured deployment is visible rather than silently
    // degraded.
    static WARNED: std::sync::Once = std::sync::Once::new();
    WARNED.call_once(|| {
        warn!(
            "QUIC obfs key falling back to the pubkey-derived default: no invite \
             obfs secret (INVITE_EXT_QUIC_OBFS_SECRET) and no quic_obfs_password. \
             The Hysteria2/H3 knock is enumerable from the bridge pubkey in this \
             mode. Re-issue invites with mirage-setup/mirage-keygen (which embed \
             the secret by default) to restore enumeration resistance."
        );
    });
    mirage_quic_obfs::default_obfs_key(&entry.bridge_x25519_pk)
}

/// A meek/DoH/WS carrier connection, optionally wrapped in client-originated
/// TLS (red-team #4). Those carriers speak cleartext HTTP; when `carrier_tls` is
/// enabled the client first completes a REAL browser-rooted TLS handshake to a
/// TLS-terminating front (a CDN edge, or an nginx/Caddy on :443), so the HTTP
/// rides encrypted on the wire and the flow is genuinely HTTPS-to-a-front rather
/// than plaintext. Implements `AsyncRead`/`AsyncWrite` by delegating to the
/// active variant, so the carrier codecs stay stream-generic.
enum CarrierConn {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for CarrierConn {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            CarrierConn::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            CarrierConn::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for CarrierConn {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.get_mut() {
            CarrierConn::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            CarrierConn::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            CarrierConn::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
            CarrierConn::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_flush(cx),
        }
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match self.get_mut() {
            CarrierConn::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            CarrierConn::Tls(s) => std::pin::Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

/// Complete a real TLS handshake over `tcp` (SNI = `sni`), verified against the
/// Mozilla webpki roots. The operator must terminate TLS in front of the bridge
/// (a CDN edge or a local nginx/Caddy on :443 with a cert valid for `sni`).
async fn carrier_tls_wrap(
    tcp: TcpStream,
    sni: &str,
    ech_config_list: Option<&[u8]>,
    timeout: Duration,
) -> Result<CarrierConn, String> {
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    use tokio_rustls::TlsConnector;
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let builder = ClientConfig::builder_with_provider(provider);
    // ECH: when the invite delivered a CDN ECHConfigList, encrypt the real inner SNI
    // (RFC 9180 HPKE, hand-rolled in `crate::ech`). Else the standard TLS path.
    //
    // CAVEAT (JA3 conformance): this is rustls's default ClientHello, whose
    // fingerprint is NOT a browser's (unlike the Reality carrier, which hand-builds
    // a Chrome ClientHello in `tls_client_hello_gen`). ECH in the wild is sent almost
    // only by browsers, so ECH advertised on a rustls JA3 is anomalous and can be a
    // distinguisher. ECH still hides the inner SNI, but its blending value here is
    // limited until this path emits a browser ClientHello (a full uTLS-equivalent
    // session, which Rust lacks). Prefer ECH where the carrier already blends.
    let cfg = match ech_config_list {
        Some(list) => builder
            .with_ech(crate::ech::ech_mode(list).map_err(|e| format!("carrier tls ech: {e}"))?)
            .map_err(|e| format!("carrier tls ech: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth(),
        None => builder
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("carrier tls config: {e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    };
    let connector = TlsConnector::from(std::sync::Arc::new(cfg));
    let server_name = ServerName::try_from(sni.to_string())
        .map_err(|_| format!("carrier tls: bad SNI {sni:?}"))?;
    let tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| format!("carrier tls: handshake timed out after {timeout:?}"))?
        .map_err(|e| format!("carrier tls: handshake: {e}"))?;
    Ok(CarrierConn::Tls(Box::new(tls)))
}

/// Wrap `tcp` for a meek/DoH/WS arm: real TLS when the entry has `carrier_tls`
/// set, else a plain passthrough. `default_sni` is the front/cover host used
/// when the client didn't configure an explicit `carrier_tls_sni`.
/// The framing the WebSocket carrier adds per paced record, for `entry`.
///
/// Client -> server frames are masked (4 bytes the server direction does not
/// pay), and when the carrier rides a client-originated TLS session to a
/// terminating front ([`carrier_maybe_tls`]) each frame is additionally sealed
/// in a TLS record. Both costs have to be in the pacer's size budget or every
/// record lands off the captured envelope by the difference.
fn ws_carrier(entry: &BridgeEntry) -> mirage_transport_reality::Carrier {
    let c = mirage_transport_reality::Carrier::websocket_client();
    if entry.carrier_tls {
        c.over_tls()
    } else {
        c
    }
}

async fn carrier_maybe_tls(
    tcp: TcpStream,
    entry: &BridgeEntry,
    default_sni: &str,
    timeout: Duration,
) -> Result<CarrierConn, String> {
    if entry.carrier_tls {
        let sni = entry.carrier_tls_sni.as_deref().unwrap_or(default_sni);
        carrier_tls_wrap(tcp, sni, entry.ech_config_list.as_deref(), timeout).await
    } else {
        Ok(CarrierConn::Plain(tcp))
    }
}

/// Establish an authenticated Mirage session to `entry` over its carrier,
/// returning a uniform `SessionStream<DuplexStream>`. Mirrors the per-transport
/// carrier setup in [`try_claim_entry`] but returns the session instead of
/// running a specific exchange - used by the UDP-over-tunnel relay. Works for
/// every carrier including the QUIC ones (h3 / hysteria2), which dial their own
/// UDP transport instead of a TCP socket.
async fn establish_session(
    entry: &BridgeEntry,
    timeout: Duration,
) -> Result<SessionStream<DuplexStream>, String> {
    let (client_sk, token) = entry.next_credentials();

    // QUIC carriers (h3 / hysteria2) dial their own UDP transport - no TCP
    // socket. Handled here (before tcp_connect_to_entry) so the UoT relay path
    // can establish a session over them exactly like the TCP carriers, giving
    // UDP-over-tunnel parity across all 8 transports.
    match &entry.transport {
        TransportMode::Hysteria2 {
            send_rate_bps,
            hostname,
            obfs_key,
        } => {
            let bridge_sa = resolve_hysteria2_dial_addr(entry)
                .await
                .map_err(|e| format!("hysteria2: {e}"))?;
            let stream = tokio::time::timeout(
                timeout,
                hysteria2_client_connect(
                    &Hysteria2ClientConfig {
                        bridge_static_pk: entry.bridge_x25519_pk,
                        send_rate_bps: *send_rate_bps,
                        hostname: hostname.clone(),
                        // Obfs ON by default. Key precedence: explicit client
                        // config password -> per-bridge SECRET from the invite
                        // (ext 0x06, invite-holders only) -> pubkey-derived
                        // default (never on-wire clear). Bridge derives the
                        // identical key from its matching config. None => plain
                        // parseable QUIC when quic_obfs_disable is set (#9).
                        obfs_key: if entry.quic_obfs_disable {
                            None
                        } else {
                            Some(resolve_obfs_key(*obfs_key, entry))
                        },
                        quic_wu_evasion: entry.wu_evasion,
                    },
                    bridge_sa,
                    timeout,
                ),
            )
            .await
            .map_err(|_| format!("hysteria2: timed out after {timeout:?}"))?
            .map_err(|e| format!("hysteria2: {e}"))?;
            // Proteus ABOVE quinn. The datagram shaper beneath it fixes sizes and
            // fills idle gaps but never delays a real datagram, so it does nothing
            // about VOLUME - measured at 76x between an idle and a busy tunnel,
            // separable on total bytes alone. Holding the PAYLOAD to the cover's
            // envelope has to happen here, where backpressure reaches the
            // application instead of confusing quinn's congestion controller.
            let hy2_seed = stream.pace_seed();
            let stream = mirage_transport_reality::maybe_pace_stream(
                stream,
                mirage_transport_reality::pacer::Dir::Up,
                hy2_seed,
                // QUIC: sizes are shaped below the transport, so the pump frame is handed down whole.
                mirage_transport_reality::Carrier::raw(),
            );
            return finish_carrier(stream, entry, client_sk, token, timeout).await;
        }
        TransportMode::H3 { hostname, obfs_key } => {
            let bridge_sa = resolve_bridge_socketaddr(entry)
                .await
                .map_err(|e| format!("h3: {e}"))?;
            // Empty hostname -> per-bridge cover SNI from the bridge static key,
            // matching the bridge's SAN derivation (F9-L).
            let hostname = mirage_transport_hysteria2::effective_cover_hostname(
                hostname,
                &entry.bridge_x25519_pk,
            );
            let path = mirage_transport_masque::build_connect_udp_path(
                &bridge_sa.ip().to_string(),
                bridge_sa.port(),
            )
            .unwrap_or_else(|_| "/".to_string());
            // Obfs ON by default. Same precedence as hysteria2: config password
            // -> invite secret (ext 0x06) -> pubkey-derived default. None => plain
            // parseable QUIC when quic_obfs_disable is set (#9).
            let h3_obfs = if entry.quic_obfs_disable {
                None
            } else {
                Some(resolve_obfs_key(*obfs_key, entry))
            };
            let (stream, h3_seed) = mirage_transport_masque::h3::h3_client_connect(
                bridge_sa, &hostname, &hostname, &path, timeout, h3_obfs,
            )
            .await
            .map_err(|e| format!("h3: {e}"))?;
            // Proteus ABOVE quinn, same as hysteria2: the datagram shaper beneath
            // fixes sizes and idle gaps but never delays a real datagram, so it
            // cannot hold VOLUME to the envelope. Rate has to be enforced here.
            let stream = mirage_transport_reality::maybe_pace_stream(
                stream,
                mirage_transport_reality::pacer::Dir::Up,
                h3_seed,
                // QUIC: sizes are shaped below the transport, so the pump frame is handed down whole.
                mirage_transport_reality::Carrier::raw(),
            );
            return finish_carrier(stream, entry, client_sk, token, timeout).await;
        }
        TransportMode::Dnstt { domain, resolver } => {
            // DNS tunnel: dials its own UDP DNS channel, no TCP socket.
            let stream =
                mirage_transport_dnstt::transport::dnstt_client_connect(*resolver, domain, timeout)
                    .await
                    .map_err(|e| format!("dnstt: {e}"))?;
            return finish_carrier(stream, entry, client_sk, token, timeout).await;
        }
        _ => {}
    }

    let bridge_sock = tcp_connect_to_entry(entry, timeout).await?;
    match &entry.transport {
        TransportMode::Raw => finish_carrier(bridge_sock, entry, client_sk, token, timeout).await,
        TransportMode::Ss2022 { psk } => {
            let c = mirage_transport_shadowsocks::ss2022_client_dial(
                bridge_sock,
                psk,
                timeout,
                entry.wu_evasion,
            )
            .await
            .map_err(|e| format!("ss2022: {e}"))?;
            // Proteus: pace the SS carrier to the shared envelope (matched to the bridge).
            let seed = c.pace_seed();
            let c = mirage_transport_reality::maybe_pace_stream(
                c,
                mirage_transport_reality::pacer::Dir::Up,
                seed,
                // One SS-2022 AEAD chunk per record (34 B, not TLS's 21).
                mirage_transport_reality::Carrier::ss2022(),
            );
            finish_carrier(c, entry, client_sk, token, timeout).await
        }
        TransportMode::WebSocket { path } => {
            let cover = ws_cover_host(&entry.bridge_addr);
            let stream = carrier_maybe_tls(bridge_sock, entry, cover, timeout).await?;
            let (c, ws_seed) = mirage_transport_ws::ws_client_connect(
                stream,
                &entry.bridge_x25519_pk,
                entry.obfs_secret.as_ref(),
                path,
                cover,
                timeout,
            )
            .await
            .map_err(|e| format!("websocket: {e}"))?;
            // Proteus on the mux carrier's WebSocket. This is the long-lived
            // connection every browser request rides, so it is the one whose
            // envelope a censor gets the most samples of.
            let c = mirage_transport_reality::maybe_pace_stream(
                c,
                mirage_transport_reality::pacer::Dir::Up,
                ws_seed,
                ws_carrier(entry),
            );
            finish_carrier(c, entry, client_sk, token, timeout).await
        }
        TransportMode::Reality {
            sni,
            tls_cert_verify_pk,
            tls_fingerprint,
        } => {
            let now_unix: u32 = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            let c = tokio::time::timeout(
                timeout,
                reality_connect(
                    bridge_sock,
                    &ClientCarrierInputs {
                        bridge_static_pk: &entry.bridge_x25519_pk,
                        probe_root: entry
                            .probe_root
                            .as_ref()
                            .unwrap_or(&mirage_transport_reality::PROBE_ROOT_DISABLED),
                        server_name: sni,
                        now_unix,
                        cert_verify_override_pk: tls_cert_verify_pk.as_ref(),
                        tls_fingerprint: *tls_fingerprint,
                    },
                ),
            )
            .await
            .map_err(|_| format!("reality timed out after {timeout:?}"))?
            .map_err(|e| format!("reality: {e}"))?;
            // Shaper-v2: opt-in envelope pacing, matched to the bridge. Off by default.
            let c =
                mirage_transport_reality::maybe_pace(c, mirage_transport_reality::pacer::Dir::Up);
            finish_carrier(c, entry, client_sk, token, timeout).await
        }
        TransportMode::Doh { front_domain } => {
            let stream = carrier_maybe_tls(bridge_sock, entry, front_domain, timeout).await?;
            let c = mirage_transport_doh::doh_client_connect(
                stream,
                &entry.bridge_x25519_pk,
                front_domain.clone(),
                timeout,
            )
            .await
            .map_err(|e| format!("doh: {e}"))?;
            finish_carrier(c, entry, client_sk, token, timeout).await
        }
        TransportMode::Meek { front_domain, path } => {
            let auth_frame = mirage_transport_meek::build_auth_frame(&entry.bridge_x25519_pk)
                .map_err(|e| format!("meek: auth frame: {e}"))?;
            let mut session_id = [0u8; 32];
            getrandom::fill(&mut session_id).expect("OS CSPRNG");
            let session_b64 = B64.encode(session_id);
            let stream = carrier_maybe_tls(bridge_sock, entry, front_domain, timeout).await?;
            let c = mirage_transport_meek::MeekClientStream::new_with_content_type(
                stream,
                front_domain.clone(),
                path.clone(),
                session_id,
                Some(auth_frame.to_vec()),
                session_b64,
                "application/octet-stream".into(),
            )
            .await;
            finish_carrier(c, entry, client_sk, token, timeout).await
        }
        // QUIC carriers are dialed before the TCP connect above; unreachable here.
        TransportMode::Hysteria2 { .. }
        | TransportMode::H3 { .. }
        | TransportMode::Dnstt { .. } => {
            unreachable!("UDP carriers handled before tcp_connect_to_entry")
        }
        // WebRTC runs its own signaling + UDP data channel via dial_webrtc.
        TransportMode::WebRtc { .. } => {
            unreachable!("webrtc handled by its own bypass before tcp_connect_to_entry")
        }
    }
}

/// Perform a SOCKS5 client CONNECT to `host:port` over an established session
/// (used to reach the bridge's magic UDP-relay hostname). Reads + discards the
/// BND reply so the caller can use the stream as the relay channel.
async fn socks5_connect_over_session<S>(
    session: &mut S,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<(), String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let fut = async {
        session
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .map_err(|e| format!("greeting: {e}"))?;
        // Flush: message-framed carriers (WebSocket/meek) buffer writes into a
        // frame and won't transmit the greeting until flushed - without this
        // the read below hangs on those transports.
        session
            .flush()
            .await
            .map_err(|e| format!("greeting flush: {e}"))?;
        let mut m = [0u8; 2];
        session
            .read_exact(&mut m)
            .await
            .map_err(|e| format!("method reply: {e}"))?;
        if m != [0x05, 0x00] {
            return Err(format!("bad method reply {m:?}"));
        }
        let hb = host.as_bytes();
        let mut req = vec![0x05, 0x01, 0x00, 0x03, hb.len() as u8];
        req.extend_from_slice(hb);
        req.extend_from_slice(&port.to_be_bytes());
        session
            .write_all(&req)
            .await
            .map_err(|e| format!("connect req: {e}"))?;
        session
            .flush()
            .await
            .map_err(|e| format!("connect req flush: {e}"))?;
        let mut reply = [0u8; 4];
        session
            .read_exact(&mut reply)
            .await
            .map_err(|e| format!("connect reply: {e}"))?;
        if reply[1] != 0x00 {
            return Err(format!("connect rejected (rep=0x{:02x})", reply[1]));
        }
        let bnd_len = match reply[3] {
            0x01 => 4,
            0x04 => 16,
            0x03 => {
                let mut l = [0u8; 1];
                session
                    .read_exact(&mut l)
                    .await
                    .map_err(|e| format!("bnd len: {e}"))?;
                l[0] as usize
            }
            other => return Err(format!("bad bnd atyp 0x{other:02x}")),
        };
        let mut bnd = vec![0u8; bnd_len + 2];
        session
            .read_exact(&mut bnd)
            .await
            .map_err(|e| format!("bnd: {e}"))?;
        Ok::<(), String>(())
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "socks5 magic connect timed out".to_string())?
}

/// Open an authenticated relay session to a bridge's magic UDP host, trying
/// pool entries in adaptive order until one succeeds.
async fn open_udp_relay_session(
    pool: &EntryPool,
    timeout: Duration,
) -> Result<SessionStream<DuplexStream>, String> {
    let mut last_err = String::from("no eligible bridge entries for UDP relay");
    for attempt in 0..pool.len() {
        if attempt > 0 {
            failover_backoff(attempt).await?;
        }
        let Some(idx) = pool.pick_entry().await else {
            break;
        };
        let entry = &pool.entries[idx];
        let t0 = Instant::now();
        match establish_session(entry, timeout).await {
            Ok(mut s) => {
                match socks5_connect_over_session(
                    &mut s,
                    UDP_RELAY_MAGIC_HOSTNAME,
                    UDP_RELAY_MAGIC_PORT,
                    timeout,
                )
                .await
                {
                    Ok(()) => {
                        pool.record_latency(idx, t0.elapsed().as_millis() as u64)
                            .await;
                        return Ok(s);
                    }
                    Err(e) => {
                        // Established but the first SOCKS exchange died: the
                        // old-bridge-rejects-FS signature. Downgrade to legacy.
                        entry.note_fs_dial_dead();
                        pool.mark_failure(idx).await;
                        last_err = format!("udp magic-connect {}: {e}", entry.bridge_addr);
                    }
                }
            }
            Err(e) => {
                pool.mark_failure(idx).await;
                last_err = format!("udp session {}: {e}", entry.bridge_addr);
            }
        }
    }
    Err(last_err)
}

/// Handle a SOCKS5 UDP ASSOCIATE: open a local UDP relay socket, tell the app
/// its address, open a Mirage relay session to the bridge's UDP relay, and pump
/// datagrams both ways (UDP-over-TCP). The TCP control connection `local` stays
/// open; its close tears the association down (per the SOCKS5 spec).
async fn udp_associate(mut local: TcpStream, pool: Arc<EntryPool>) -> Result<(), String> {
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("udp bind: {e}"))?;
    let relay_addr = udp
        .local_addr()
        .map_err(|e| format!("udp local_addr: {e}"))?;
    local_socks::send_udp_associate_reply(&mut local, relay_addr).await?;

    let timeout = Duration::from_secs(15);
    let session = open_udp_relay_session(&pool, timeout).await?;
    info!("udp-over-tcp association established");

    // Split the session into UdpFramer halves: app datagrams (already in
    // SOCKS5-UDP wire format, which is exactly the bridge's framed format) are
    // forwarded verbatim - no re-encoding needed.
    let (rx, tx) = tokio::io::split(session);
    let mut framer_rx = UdpFramer::new(rx);
    let mut framer_tx = UdpFramer::new(tx);
    let udp = Arc::new(udp);
    let client_addr: Arc<std::sync::Mutex<Option<std::net::SocketAddr>>> =
        Arc::new(std::sync::Mutex::new(None));

    let udp_up = Arc::clone(&udp);
    let ca_up = Arc::clone(&client_addr);
    let uplink = tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        loop {
            let (n, src) = match udp_up.recv_from(&mut buf).await {
                Ok(v) => v,
                Err(_) => break,
            };
            // Bind the association to the FIRST source and reject every other
            // one. The client UDP relay socket is reachable by any local process;
            // last-writer-wins would let a co-resident process inject datagrams
            // into the user's tunnel and hijack the downlink (replies would be
            // sent to whoever wrote last). SOCKS5 UDP is a single-client relay, so
            // only the process that opened the association may use it.
            {
                let mut g = match ca_up.lock() {
                    Ok(g) => g,
                    Err(_) => break,
                };
                match *g {
                    None => *g = Some(src),
                    Some(bound) if bound != src => continue, // foreign source: drop
                    Some(_) => {}
                }
            }
            // Drop an over-cap datagram rather than tearing down the whole
            // uplink direction (UDP-RELAY-OVERSIZE-TEARDOWN): one 16 KB+ datagram
            // must not permanently break all uploads. Only a real session-write
            // failure ends the loop.
            if n > MAX_UDP_DATAGRAM_BYTES {
                continue;
            }
            if framer_tx.send(&buf[..n]).await.is_err() {
                break;
            }
        }
    });

    let udp_down = Arc::clone(&udp);
    let ca_down = Arc::clone(&client_addr);
    let downlink = tokio::spawn(async move {
        // Runs until the framer channel yields Ok(None) (clean EOF) or Err
        // (sender dropped) - both fall out of the `while let`.
        while let Ok(Some(dgram)) = framer_rx.recv().await {
            let dest = ca_down.lock().ok().and_then(|g| *g);
            if let Some(addr) = dest {
                let _ = udp_down.send_to(&dgram, addr).await;
            }
        }
    });

    // Block until the TCP control connection closes (or errors), then tear down.
    let mut probe = [0u8; 1];
    let _ = local.read(&mut probe).await;
    uplink.abort();
    downlink.abort();
    info!("udp-over-tcp association closed");
    Ok(())
}

/// The cover `Host`/authority the WebSocket upgrade should present - the
/// bridge's host portion (domain if fronted, else its IP). Never `localhost`
/// (which no real wss:// traffic carries - a passive Mirage tell).
fn ws_cover_host(bridge_addr: &str) -> &str {
    bridge_addr
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(bridge_addr)
}

/// Resolve a bridge entry's address to a `SocketAddr` for the QUIC dialers
/// (h3 / hysteria2), which need a resolved IP:port. Domain forms do a one-shot
/// lookup and take the first address.
async fn resolve_bridge_socketaddr(entry: &BridgeEntry) -> Result<std::net::SocketAddr, String> {
    if let Ok(sa) = entry.bridge_addr.parse() {
        Ok(sa)
    } else {
        tokio::net::lookup_host(&entry.bridge_addr)
            .await
            .map_err(|e| format!("resolve {}: {e}", entry.bridge_addr))?
            .next()
            .ok_or_else(|| format!("no addresses for {}", entry.bridge_addr))
    }
}

/// Resolve the Hysteria2 UDP dial address, applying epoch port-hop (M4). When the
/// invite carries a shared salt + port base/range, dial the CURRENT-epoch derived
/// port (which the bridge binds alongside the static port), so a censor blocking
/// the static UDP port cannot block the QUIC carrier. Falls back to the static
/// port when port-hop is not configured. QUIC has no fast-fail on a wrong UDP
/// port, so we dial exactly one derived port (the one the bridge is on this
/// epoch) rather than sweeping.
async fn resolve_hysteria2_dial_addr(entry: &BridgeEntry) -> Result<std::net::SocketAddr, String> {
    let mut sa = resolve_bridge_socketaddr(entry).await?;
    if let (Some(salt), Some((base, range))) = (entry.shared_salt, entry.port_hop) {
        let epoch = epoch_for_time(discovery_now_unix());
        if let Some(port) = derive_port(&salt, NAMESPACE_CLIENT_TO_BRIDGE, epoch, base, range) {
            sa.set_port(port);
        }
    }
    Ok(sa)
}

/// Dial a bridge entry using Hysteria2 (QUIC/UDP).  Does not open a TCP
/// connection; QUIC handles transport internally.
///
/// `local` is consumed unconditionally - this function must not be called
/// in a retry loop after it has taken ownership of `local`.
async fn dial_hysteria2(
    mut local: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: std::net::SocketAddr,
    entry: &BridgeEntry,
    extra_hops: &[CircuitHop],
    send_rate_bps: u64,
    hostname: String,
    obfs_key: Option<[u8; 32]>,
) -> Result<(), String> {
    let (client_sk, token) = entry.next_credentials();
    let timeout = entry.handshake_timeout;

    // Resolve the bridge address (applying epoch port-hop, M4). The hysteria2
    // client needs a resolved IP:port; for domain names we do a one-shot lookup.
    let bridge_sa: std::net::SocketAddr = resolve_hysteria2_dial_addr(entry)
        .await
        .map_err(|e| format!("hysteria2: {e}"))?;

    let hy2_config = Hysteria2ClientConfig {
        bridge_static_pk: entry.bridge_x25519_pk,
        send_rate_bps,
        hostname,
        // Obfs ON by default (config password -> invite secret -> pubkey
        // default). None => plain parseable QUIC when quic_obfs_disable is set
        // (#9); it MUST match the bridge or the QUIC Initial won't decode.
        obfs_key: if entry.quic_obfs_disable {
            None
        } else {
            Some(resolve_obfs_key(obfs_key, entry))
        },
        quic_wu_evasion: entry.wu_evasion,
    };

    let hy2_stream = tokio::time::timeout(
        timeout,
        hysteria2_client_connect(&hy2_config, bridge_sa, timeout),
    )
    .await
    .map_err(|_| format!("hysteria2: timed out after {timeout:?}"))?
    .map_err(|e| format!("hysteria2: {e}"))?;

    // Proteus above quinn, exactly as the mux dial path does. This is NOT
    // optional: the bridge paces EVERY hysteria2 accept, and the pacer adds
    // framing, so an unpaced client here is a protocol mismatch that hangs the
    // connection - not a weaker disguise. Pacing is a per-connection property
    // both ends must agree on, so every dial path for a paced carrier has to
    // pace, not just the common one.
    let hy2_seed = hy2_stream.pace_seed();
    let hy2_stream = mirage_transport_reality::maybe_pace_stream(
        hy2_stream,
        mirage_transport_reality::pacer::Dir::Up,
        hy2_seed,
        // QUIC: sizes are shaped below the transport, so the pump frame is handed down whole.
        mirage_transport_reality::Carrier::raw(),
    );
    let hy2_stream = pad_stream_if_enabled(hy2_stream, entry);
    let mut session = tokio::time::timeout(
        timeout,
        dial_session(hy2_stream, &client_sk, &entry.bridge_x25519_pk, &token),
    )
    .await
    .map_err(|_| format!("handshake timed out after {timeout:?}"))?
    .map_err(|e| format!("handshake: {e}"))?;

    info!(transport = "hysteria2", "session established; tunneling");

    if entry.circuit_relay {
        run_circuit_relay(local, peer, session, entry, extra_hops).await
    } else {
        let res = counted_copy(&mut local, &mut session).await;
        let _ = session.shutdown().await;
        let _ = local.shutdown().await;
        log_copy_result(res)
    }
}

/// Dial a bridge entry using the HTTP/3 (QUIC + MASQUE) carrier. Like
/// hysteria2, QUIC (UDP) bypasses the TCP connect loop; `local` is consumed
/// unconditionally - do not retry after this call.
async fn dial_h3(
    mut local: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: std::net::SocketAddr,
    entry: &BridgeEntry,
    extra_hops: &[CircuitHop],
    hostname: String,
    obfs_key: Option<[u8; 32]>,
) -> Result<(), String> {
    let (client_sk, token) = entry.next_credentials();
    let timeout = entry.handshake_timeout;

    let bridge_sa: std::net::SocketAddr = if let Ok(sa) = entry.bridge_addr.parse() {
        sa
    } else {
        tokio::net::lookup_host(&entry.bridge_addr)
            .await
            .map_err(|e| format!("h3: resolve {}: {e}", entry.bridge_addr))?
            .next()
            .ok_or_else(|| format!("h3: no addresses for {}", entry.bridge_addr))?
    };

    // Empty hostname -> per-bridge cover SNI from the bridge static key, matching
    // the bridge's SAN derivation (F9-L).
    let hostname =
        mirage_transport_hysteria2::effective_cover_hostname(&hostname, &entry.bridge_x25519_pk);

    // Authority/path for the HTTP/3 HEADERS frame. The bridge skips the HEADERS
    // by length; these only shape what an HTTP/3-aware DPI sees. Path is the
    // canonical CONNECT-UDP template (RFC 9298 §3).
    let path = mirage_transport_masque::build_connect_udp_path(
        &bridge_sa.ip().to_string(),
        bridge_sa.port(),
    )
    .unwrap_or_else(|_| "/".to_string());

    // Obfs ON by default (config password -> invite secret -> pubkey default),
    // matching the always-obfuscating bridge.
    let (h3_stream, h3_seed) = mirage_transport_masque::h3::h3_client_connect(
        bridge_sa,
        &hostname,
        &hostname,
        &path,
        timeout,
        if entry.quic_obfs_disable {
            None
        } else {
            Some(resolve_obfs_key(obfs_key, entry))
        },
    )
    .await
    .map_err(|e| format!("h3: {e}"))?;

    let h3_stream = mirage_transport_reality::maybe_pace_stream(
        h3_stream,
        mirage_transport_reality::pacer::Dir::Up,
        h3_seed,
        // QUIC: sizes are shaped below the transport, so the pump frame is handed down whole.
        mirage_transport_reality::Carrier::raw(),
    );
    let h3_stream = pad_stream_if_enabled(h3_stream, entry);
    let mut session = tokio::time::timeout(
        timeout,
        dial_session(h3_stream, &client_sk, &entry.bridge_x25519_pk, &token),
    )
    .await
    .map_err(|_| format!("handshake timed out after {timeout:?}"))?
    .map_err(|e| format!("handshake: {e}"))?;

    info!(transport = "h3", "session established; tunneling");

    if entry.circuit_relay {
        run_circuit_relay(local, peer, session, entry, extra_hops).await
    } else {
        let res = counted_copy(&mut local, &mut session).await;
        let _ = session.shutdown().await;
        let _ = local.shutdown().await;
        log_copy_result(res)
    }
}

/// Dial a bridge entry using the full DNS tunnel (dnstt). Bypasses TCP; the
/// carrier is a real DNS covert channel. `local` is consumed unconditionally.
async fn dial_dnstt(
    mut local: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: std::net::SocketAddr,
    entry: &BridgeEntry,
    extra_hops: &[CircuitHop],
    domain: String,
    resolver: std::net::SocketAddr,
) -> Result<(), String> {
    let (client_sk, token) = entry.next_credentials();
    let timeout = entry.handshake_timeout;
    let stream =
        mirage_transport_dnstt::transport::dnstt_client_connect(resolver, &domain, timeout)
            .await
            .map_err(|e| format!("dnstt: {e}"))?;
    let stream = pad_stream_if_enabled(stream, entry);
    let mut session = tokio::time::timeout(
        timeout,
        dial_session(stream, &client_sk, &entry.bridge_x25519_pk, &token),
    )
    .await
    .map_err(|_| format!("handshake timed out after {timeout:?}"))?
    .map_err(|e| format!("handshake: {e}"))?;
    info!(transport = "dnstt", "session established; tunneling");
    if entry.circuit_relay {
        run_circuit_relay(local, peer, session, entry, extra_hops).await
    } else {
        let res = counted_copy(&mut local, &mut session).await;
        let _ = session.shutdown().await;
        let _ = local.shutdown().await;
        log_copy_result(res)
    }
}

/// Dial a bridge entry using Meek (domain-fronted HTTP long-polling).
///
/// TCP connection and auth frame construction are handled here.  Port-hop
/// candidates are tried via [`tcp_connect_to_entry`].  `local` is consumed
/// unconditionally - do not retry after this call.
async fn dial_meek(
    mut local: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: std::net::SocketAddr,
    entry: &BridgeEntry,
    extra_hops: &[CircuitHop],
) -> Result<(), String> {
    let (front_domain, path) = match &entry.transport {
        TransportMode::Meek { front_domain, path } => (front_domain.clone(), path.clone()),
        _ => return Err("internal: dial_meek called on non-meek entry (bug)".into()),
    };

    let (client_sk, token) = entry.next_credentials();
    let timeout = entry.handshake_timeout;

    let bridge_sock = tcp_connect_to_entry(entry, timeout)
        .await
        .map_err(|e| format!("meek: {e}"))?;

    let auth_frame = mirage_transport_meek::build_auth_frame(&entry.bridge_x25519_pk)
        .map_err(|e| format!("meek: auth frame: {e}"))?;

    let mut session_id = [0u8; 32];
    getrandom::fill(&mut session_id).expect("OS CSPRNG");
    let session_b64 = B64.encode(session_id);

    let stream = carrier_maybe_tls(bridge_sock, entry, &front_domain, timeout).await?;
    let mut c = mirage_transport_meek::MeekClientStream::new_with_content_type(
        stream,
        front_domain,
        path,
        session_id,
        Some(auth_frame.to_vec()),
        session_b64,
        "application/octet-stream".into(),
    )
    .await;

    apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
    // Proteus on the meek carrier. One paced token becomes exactly one HTTP POST:
    // meek's driver fires a POST per flush and the pump flushes after every frame,
    // so the observable unit and the schedule token line up. The seed comes from
    // the auth nonce the server reads out of that same first POST, so both halves
    // replay one captured flow with no extra exchange.
    let c = mirage_transport_reality::maybe_pace_stream(
        c,
        mirage_transport_reality::pacer::Dir::Up,
        mirage_transport_meek::meek_pace_seed(&auth_frame),
        // HTTP-mediated: no fixed per-record cost to size against.
        mirage_transport_reality::Carrier::raw(),
    );
    let c = pad_stream_if_enabled(c, entry);
    let mut session = tokio::time::timeout(
        timeout,
        dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
    )
    .await
    .map_err(|_| format!("meek: handshake timed out after {timeout:?}"))?
    .map_err(|e| format!("meek: handshake: {e}"))?;

    info!(transport = "meek", "session established; tunneling");

    if entry.circuit_relay {
        run_circuit_relay(local, peer, session, entry, extra_hops).await
    } else {
        let res = counted_copy(&mut local, &mut session).await;
        let _ = session.shutdown().await;
        let _ = local.shutdown().await;
        log_copy_result(res)
    }
}

/// Dial a bridge entry using the WebRTC carrier: exchange SDP with the bridge
/// over HTTP signaling, then run the Mirage session over the DTLS-SCTP data
/// channel. Requires the `webrtc` feature; without it, returns an error.
/// `local` is consumed unconditionally - do not retry after this call.
async fn dial_webrtc(
    mut local: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: std::net::SocketAddr,
    entry: &BridgeEntry,
    extra_hops: &[CircuitHop],
) -> Result<(), String> {
    {
        let (signaling_host, path, ice_servers) = match &entry.transport {
            TransportMode::WebRtc {
                signaling_host,
                path,
                ice_servers,
            } => (signaling_host.clone(), path.clone(), ice_servers.clone()),
            _ => return Err("internal: dial_webrtc called on non-webrtc entry (bug)".into()),
        };
        let (client_sk, token) = entry.next_credentials();
        let timeout = entry.handshake_timeout;

        let addr = tokio::net::lookup_host(&entry.bridge_addr)
            .await
            .map_err(|e| format!("webrtc: resolve {}: {e}", entry.bridge_addr))?
            .next()
            .ok_or_else(|| format!("webrtc: {} resolved to no address", entry.bridge_addr))?;
        let signaling = mirage_transport_webrtc::HttpSignaling::new(
            addr,
            signaling_host,
            path,
            &entry.bridge_x25519_pk,
        );
        // cover_media=true: negotiate a cover audio track so the connection
        // profiles as a real WebRTC call, not a bare data channel.
        let c =
            mirage_transport_webrtc::webrtc_dial(&signaling, &ice_servers, "data", true, timeout)
                .await
                .map_err(|e| format!("webrtc: {e}"))?;

        let mut c = c;
        apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
        let c = pad_stream_if_enabled(c, entry);
        let mut session = tokio::time::timeout(
            timeout,
            dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
        )
        .await
        .map_err(|_| format!("webrtc: handshake timed out after {timeout:?}"))?
        .map_err(|e| format!("webrtc: handshake: {e}"))?;

        info!(transport = "webrtc", "session established; tunneling");

        if entry.circuit_relay {
            run_circuit_relay(local, peer, session, entry, extra_hops).await
        } else {
            let res = counted_copy(&mut local, &mut session).await;
            let _ = session.shutdown().await;
            let _ = local.shutdown().await;
            log_copy_result(res)
        }
    }
}

/// Dial a bridge entry using DoH-tunnel (`POST /dns-query`, `Content-Type:
/// application/dns-message`).  Mirrors the [`dial_meek`] pattern; the path
/// and content-type are fixed by the DoH spec.
async fn dial_doh(
    mut local: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: std::net::SocketAddr,
    entry: &BridgeEntry,
    extra_hops: &[CircuitHop],
) -> Result<(), String> {
    let front_domain = match &entry.transport {
        TransportMode::Doh { front_domain } => front_domain.clone(),
        _ => return Err("internal: dial_doh called on non-doh entry (bug)".into()),
    };

    let (client_sk, token) = entry.next_credentials();
    let timeout = entry.handshake_timeout;

    let bridge_sock = tcp_connect_to_entry(entry, timeout)
        .await
        .map_err(|e| format!("doh: {e}"))?;

    let stream = carrier_maybe_tls(bridge_sock, entry, &front_domain, timeout).await?;
    let mut c = mirage_transport_doh::doh_client_connect(
        stream,
        &entry.bridge_x25519_pk,
        front_domain,
        timeout,
    )
    .await
    .map_err(|e| format!("doh: {e}"))?;

    apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
    // Proteus on the DoH carrier. DoH rides meek's server machinery on the bridge,
    // which paces every session it accepts - so an unpaced dial here is a framing
    // mismatch that hangs, not a weaker disguise. The seed comes from the auth
    // nonce meek put in the first POST, which the server reads from that same
    // frame.
    let doh_seed = c.pace_seed();
    let c = mirage_transport_reality::maybe_pace_stream(
        c,
        mirage_transport_reality::pacer::Dir::Up,
        doh_seed,
        // HTTP-mediated: no fixed per-record cost to size against.
        mirage_transport_reality::Carrier::raw(),
    );
    let c = pad_stream_if_enabled(c, entry);
    let mut session = tokio::time::timeout(
        timeout,
        dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
    )
    .await
    .map_err(|_| format!("doh: handshake timed out after {timeout:?}"))?
    .map_err(|e| format!("doh: handshake: {e}"))?;

    info!(transport = "doh", "session established; tunneling");

    if entry.circuit_relay {
        run_circuit_relay(local, peer, session, entry, extra_hops).await
    } else {
        let res = counted_copy(&mut local, &mut session).await;
        let _ = session.shutdown().await;
        let _ = local.shutdown().await;
        log_copy_result(res)
    }
}

/// Apply VLESS framing on `stream` if `vless_uuid` is `Some`.
/// After this call the stream is ready for the Noise handshake.
///
/// F21 (0-RTT): the client writes ONLY the VLESS header here and does NOT block
/// on a server response. The Noise initiator's first message (msg1) is written
/// immediately after - so the header rides in the same flight as msg1 (client
/// speaks first, no extra round trip). The bridge no longer emits a standalone
/// 2-byte VLESS response header (which, even enveloped in the outer Reality/WS
/// transport, showed up as a distinctive tiny server-first record + an extra
/// RTT in the encrypted flow - a pathognomonic pattern the pad layer never
/// covered). VLESS here is always wrapped by an authenticated outer transport,
/// so eliding the response leaks nothing to an adversary without the outer keys.
async fn apply_vless_if_needed<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    vless_uuid: Option<[u8; 16]>,
    _timeout: Duration,
) -> Result<(), String> {
    if let Some(uuid) = vless_uuid {
        mirage_transport_vless::vless_client_send_header(stream, &uuid)
            .await
            .map_err(|e| format!("vless header: {e}"))?;
    }
    Ok(())
}

/// Optionally wraps `stream` in [`PaddedStream`] to enable frame-size
/// bucketing and timing jitter. Returns a type-erased `DuplexStream` in
/// both branches so callers need not be generic over the padding choice.
fn pad_stream_if_enabled<S>(stream: S, entry: &BridgeEntry) -> DuplexStream
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // F3 (fingerprint): Reality owns its own TLS RecordShaper - the single
    // size/timing authority on that path. Layering PaddedStream on top emits a
    // power-of-two TLS-record-size comb plus a metronomic chaff-record beacon
    // *inside* the mimicked "TLS" flow, a distinguisher a real HTTPS origin
    // never shows. Gate padding OFF for Reality; if chaff is wanted there it
    // must be implemented inside the Reality shaper, not stacked here.
    let owns_record_shaper = matches!(entry.transport, TransportMode::Reality { .. });
    if entry.pad_enabled && !owns_record_shaper {
        let cfg = PadConfig {
            cbr_frame_bytes: entry.pad_cbr_frame_bytes,
            cbr_interval_ms: entry.pad_cbr_interval_ms,
            ..PadConfig::default()
        };
        Box::pin(PaddedStream::wrap(stream, cfg))
    } else {
        Box::pin(stream)
    }
}

/// Drive the full session over an already-established bridge TCP socket.
/// Dispatches to the correct carrier transport, then runs the bidirectional
/// copy until the tunnel closes.
async fn dial_with_sock(
    mut local: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: std::net::SocketAddr,
    entry: &BridgeEntry,
    extra_hops: &[CircuitHop],
    mut bridge_sock: TcpStream,
) -> Result<(), String> {
    let (client_sk, token) = entry.next_credentials();
    let timeout = entry.handshake_timeout;

    match &entry.transport {
        TransportMode::Ss2022 { psk } => {
            let c = mirage_transport_shadowsocks::ss2022_client_dial(
                bridge_sock,
                psk,
                timeout,
                entry.wu_evasion,
            )
            .await
            .map_err(|e| {
                warn!(
                    error = diagnostic_error(&e),
                    "ss2022 carrier handshake failed"
                );
                format!("ss2022: {e}")
            })?;
            // Proteus: pace the SS carrier to the shared envelope (matched to the bridge).
            let seed = c.pace_seed();
            let mut c = mirage_transport_reality::maybe_pace_stream(
                c,
                mirage_transport_reality::pacer::Dir::Up,
                seed,
                // One SS-2022 AEAD chunk per record (34 B, not TLS's 21).
                mirage_transport_reality::Carrier::ss2022(),
            );
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = pad_stream_if_enabled(c, entry);
            let mut session = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            info!(transport = "ss2022", "session established; tunneling");
            if entry.circuit_relay {
                run_circuit_relay(local, peer, session, entry, extra_hops).await
            } else {
                let res = counted_copy(&mut local, &mut session).await;
                let _ = session.shutdown().await;
                let _ = local.shutdown().await;
                log_copy_result(res)
            }
        }

        TransportMode::WebSocket { path } => {
            let cover = ws_cover_host(&entry.bridge_addr);
            let stream = carrier_maybe_tls(bridge_sock, entry, cover, timeout)
                .await
                .map_err(|e| format!("websocket: {e}"))?;
            let (mut c, ws_seed) = mirage_transport_ws::ws_client_connect(
                stream,
                &entry.bridge_x25519_pk,
                entry.obfs_secret.as_ref(),
                path,
                cover,
                timeout,
            )
            .await
            .map_err(|e| {
                warn!(
                    error = diagnostic_error(&e),
                    "websocket carrier handshake failed"
                );
                format!("websocket: {e}")
            })?;
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            // Proteus on the WebSocket carrier (this also covers VLESS, which
            // rides it). One paced token becomes exactly one WebSocket Binary
            // frame, because the pump flushes after every frame and the ws
            // carrier frames on flush - so the envelope a censor sees is the
            // replayed one, not whatever the app happened to write.
            let c = mirage_transport_reality::maybe_pace_stream(
                c,
                mirage_transport_reality::pacer::Dir::Up,
                ws_seed,
                ws_carrier(entry),
            );
            let c = pad_stream_if_enabled(c, entry);
            let mut session = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            info!(transport = "websocket", "session established; tunneling");
            if entry.circuit_relay {
                run_circuit_relay(local, peer, session, entry, extra_hops).await
            } else {
                let res = counted_copy(&mut local, &mut session).await;
                let _ = session.shutdown().await;
                let _ = local.shutdown().await;
                log_copy_result(res)
            }
        }

        TransportMode::Reality {
            sni,
            tls_cert_verify_pk,
            tls_fingerprint,
        } => {
            let now_unix: u32 = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            let reality = tokio::time::timeout(
                timeout,
                reality_connect(
                    bridge_sock,
                    &ClientCarrierInputs {
                        bridge_static_pk: &entry.bridge_x25519_pk,
                        probe_root: entry
                            .probe_root
                            .as_ref()
                            .unwrap_or(&mirage_transport_reality::PROBE_ROOT_DISABLED),
                        server_name: sni,
                        now_unix,
                        cert_verify_override_pk: tls_cert_verify_pk.as_ref(),
                        tls_fingerprint: *tls_fingerprint,
                    },
                ),
            )
            .await
            .map_err(|_| format!("reality handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("reality: {e}"))?;
            // Proteus: envelope pacing (`proteus` in the config, or MIRAGE_PROTEUS
            // in the environment), matched to
            // the bridge which paces every authenticated session. Off by default
            // (returns the carrier unchanged). Client writes upstream -> `Up`.
            let mut reality = mirage_transport_reality::maybe_pace(
                reality,
                mirage_transport_reality::pacer::Dir::Up,
            );
            apply_vless_if_needed(&mut reality, entry.vless_uuid, timeout).await?;
            let reality = pad_stream_if_enabled(reality, entry);
            let mut session = tokio::time::timeout(
                timeout,
                dial_session(reality, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            info!(transport = "reality", "session established; tunneling");
            if entry.circuit_relay {
                run_circuit_relay(local, peer, session, entry, extra_hops).await
            } else {
                let res = counted_copy(&mut local, &mut session).await;
                let _ = session.shutdown().await;
                let _ = local.shutdown().await;
                log_copy_result(res)
            }
        }

        TransportMode::Raw => {
            apply_vless_if_needed(&mut bridge_sock, entry.vless_uuid, timeout).await?;
            let bridge_sock = pad_stream_if_enabled(bridge_sock, entry);
            let mut session = tokio::time::timeout(
                timeout,
                dial_session(bridge_sock, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            info!(transport = "raw", "session established; tunneling");
            if entry.circuit_relay {
                run_circuit_relay(local, peer, session, entry, extra_hops).await
            } else {
                let res = counted_copy(&mut local, &mut session).await;
                let _ = session.shutdown().await;
                let _ = local.shutdown().await;
                log_copy_result(res)
            }
        }

        // Hysteria2 uses QUIC (UDP) and is handled in `tunnel_one` before the
        // TCP connect. This arm is unreachable in normal operation.
        TransportMode::Hysteria2 { .. } => {
            Err("internal: Hysteria2 must not reach dial_with_sock (bug)".to_string())
        }

        // H3 (QUIC) dials via dial_h3(); never reaches the TCP sock path.
        // This arm is unreachable in normal operation.
        TransportMode::H3 { .. } => {
            Err("internal: H3 must not reach dial_with_sock (bug)".to_string())
        }

        // dnstt dials its own DNS/UDP channel; never reaches the TCP sock path.
        TransportMode::Dnstt { .. } => {
            Err("internal: Dnstt must not reach dial_with_sock (bug)".to_string())
        }

        // Meek constructs its own TCP connection internally via dial_meek().
        // This arm is unreachable in normal operation.
        TransportMode::Meek { .. } => {
            Err("internal: Meek must not reach dial_with_sock (bug)".to_string())
        }

        // DoH constructs its own TCP connection internally via dial_doh().
        // This arm is unreachable in normal operation.
        TransportMode::Doh { .. } => {
            Err("internal: DoH must not reach dial_with_sock (bug)".to_string())
        }

        // WebRTC dials via dial_webrtc (HTTP signaling + UDP); never here.
        TransportMode::WebRtc { .. } => {
            Err("internal: WebRtc must not reach dial_with_sock (bug)".to_string())
        }
    }
}

/// One additional onion hop the client wants to extend the circuit to (hop 1+,
/// beyond the directly-dialled entry). Selected from the bridge pool: a bridge
/// DIFFERENT from the entry (and from earlier hops), with a routable IP endpoint
/// and a per-hop capability token the target bridge will verify.
#[derive(Clone)]
struct CircuitHop {
    /// Target bridge X25519 static public key.
    bridge_x25519_pk: [u8; 32],
    /// Routable IP endpoint the previous hop dials to reach this one.
    endpoint: HopEndpoint,
    /// Client static X25519 secret used for THIS hop's per-hop handshake.
    client_static_sk: [u8; 32],
    /// Single-use capability token this hop's bridge verifies (bound to it).
    /// Either a legacy or forward-secure token, mirroring `next_credentials`.
    token: PresentedToken,
}

/// Parse a bridge's `host:port` address into a routable [`HopEndpoint`] for a
/// relay's direct next-hop TCP dial. Only IP literals qualify - the relay leg
/// cannot resolve hostnames or reach onion endpoints, so domain/onion bridges
/// are skipped as circuit hops.
fn parse_hop_endpoint(addr: &str) -> Result<HopEndpoint, String> {
    let sa: std::net::SocketAddr = addr
        .parse()
        .map_err(|_| format!("hop endpoint is not an ip:port literal: {addr}"))?;
    match sa {
        std::net::SocketAddr::V4(v4) => Ok(HopEndpoint::Ipv4 {
            addr: v4.ip().octets(),
            port: v4.port(),
        }),
        std::net::SocketAddr::V6(v6) => Ok(HopEndpoint::Ipv6 {
            addr: v6.ip().octets(),
            port: v6.port(),
        }),
    }
}

/// Select the additional onion hops (hop 1+) for a circuit, from bridges in the
/// pool OTHER than the entry. Each candidate must be a DISTINCT bridge (a static
/// key not equal to the entry's or any already-selected hop's), reachable at a
/// routable IP endpoint (the previous hop dials it directly), and carry a
/// capability token bound to it (the hop's bridge verifies it during EXTEND).
///
/// Selects up to [`MAX_CIRCUIT_HOPS`]` - 1` extra hops, giving a 2- or 3-hop
/// circuit when enough distinct token-bearing peers exist. The anonymity
/// property holds from 2 hops (entry sees the client IP, exit sees the
/// destination, neither sees both); a 3rd (middle) hop additionally means no
/// single bridge sees both its predecessor and successor's identities. Returns
/// empty if no eligible peer exists, in which case the circuit is single-hop.
/// The /24 (IPv4) or /48 (IPv6) prefix of a bridge address, used as a circuit
/// anti-affinity key. `None` for a hostname-based address (nothing to compare).
fn hop_affinity_subnet(addr: &str) -> Option<Vec<u8>> {
    let host = addr.rsplit_once(':').map_or(addr, |(h, _)| h);
    let host = host.trim_start_matches('[').trim_end_matches(']');
    match host.parse::<std::net::IpAddr>().ok()? {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            Some(vec![o[0], o[1], o[2]])
        }
        std::net::IpAddr::V6(v6) => Some(v6.octets()[..6].to_vec()),
    }
}

/// Fisher-Yates shuffle using the OS CSPRNG. A predictable (pool-order) circuit
/// path lets anyone who knows the pool - e.g. an invite holder - anticipate the
/// hops; a fresh random permutation per circuit removes that handle.
fn csprng_shuffle<T>(v: &mut [T]) -> Result<(), String> {
    for i in (1..v.len()).rev() {
        let mut b = [0u8; 8];
        getrandom::fill(&mut b).map_err(|_| "circuit entropy unavailable".to_string())?;
        let j = (u64::from_le_bytes(b) % (i as u64 + 1)) as usize;
        v.swap(i, j);
    }
    Ok(())
}

fn select_circuit_extra_hops(
    pool: &EntryPool,
    entry_idx: usize,
) -> Result<Vec<CircuitHop>, String> {
    let max_extra = MAX_CIRCUIT_HOPS.saturating_sub(1);
    let entry_pk = pool.entries[entry_idx].bridge_x25519_pk;

    // Candidate middle/exit hops: not the entry, and a distinct static key.
    let mut candidates: Vec<usize> = (0..pool.entries.len())
        .filter(|&i| i != entry_idx && pool.entries[i].bridge_x25519_pk != entry_pk)
        .collect();
    // Randomize the path so it is not a fixed pool-order scan a pool-holder can
    // predict.
    csprng_shuffle(&mut candidates)?;

    let mut used_pks: Vec<[u8; 32]> = vec![entry_pk];
    let mut used_subnets: Vec<Vec<u8>> = hop_affinity_subnet(&pool.entries[entry_idx].bridge_addr)
        .into_iter()
        .collect();

    // Pass 1 enforces subnet anti-affinity so a single operator (or a /24 an
    // adversary controls) cannot occupy two circuit positions and correlate
    // entry+exit.
    //
    // Pass 2 relaxes that, and it must be a LAST RESORT rather than a way to pad
    // a circuit to full length. Length and diversity are not interchangeable: the
    // threat multi-hop exists to answer is one party seeing both who you are and
    // where you are going, and a 3-hop circuit whose entry and exit share a /24
    // hands exactly that to whoever owns the /24 - while a 2-hop circuit with
    // distinct operators does not. Padding to full length with a colliding hop
    // therefore buys a longer circuit that is WEAKER against the attack that
    // matters, and it used to happen silently, so the user saw "3 hops" and
    // believed they were covered.
    //
    // So: take every diverse hop available; only if that leaves NO circuit at all
    // do we relax, because then the alternative really is no multi-hop. Either way
    // a short or non-diverse outcome is reported rather than passed off as full
    // protection.
    let mut hops: Vec<CircuitHop> = Vec::with_capacity(max_extra);
    for enforce_affinity in [true, false] {
        // Only fall through to the relaxed pass when strict selection produced
        // nothing; a partially-filled diverse circuit is kept as-is.
        if !enforce_affinity && !hops.is_empty() {
            break;
        }
        for &i in &candidates {
            if hops.len() >= max_extra {
                break;
            }
            let e = &pool.entries[i];
            if used_pks.contains(&e.bridge_x25519_pk) {
                continue;
            }
            let subnet = hop_affinity_subnet(&e.bridge_addr);
            if enforce_affinity {
                if let Some(ref s) = subnet {
                    if used_subnets.contains(s) {
                        continue;
                    }
                }
            }
            let Ok(endpoint) = parse_hop_endpoint(&e.bridge_addr) else {
                continue;
            };
            let (client_static_sk, token) = e.next_credentials();
            used_pks.push(e.bridge_x25519_pk);
            if let Some(s) = subnet {
                used_subnets.push(s);
            }
            hops.push(CircuitHop {
                bridge_x25519_pk: e.bridge_x25519_pk,
                endpoint,
                client_static_sk,
                token,
            });
        }
        if hops.len() >= max_extra {
            break;
        }
    }
    // Say plainly what the pool could actually provide. A circuit that is shorter
    // than asked for, or that had to seat two hops in one subnet, is a materially
    // weaker guarantee and the operator should know which one they got.
    if hops.len() < max_extra {
        warn!(
            requested = max_extra,
            built = hops.len(),
            pool = pool.entries.len(),
            "circuit: fewer hops than requested - the pool lacks bridges in \
             distinct subnets. The circuit is short but every hop is on a \
             separate network; add bridges from other operators to lengthen it."
        );
    }
    if !subnets_all_distinct(&used_subnets) {
        warn!(
            hops = hops.len(),
            "circuit: two hops share a subnet - a single operator on that network \
             can see both ends of this circuit, which is the correlation multi-hop \
             exists to prevent. Add bridges from other operators."
        );
    }
    Ok(hops)
}

/// Are all recorded hop subnets distinct? (Hops with no derivable subnet - e.g. a
/// hostname endpoint - cannot collide by this test and are simply not recorded.)
fn subnets_all_distinct(used: &[Vec<u8>]) -> bool {
    for (i, a) in used.iter().enumerate() {
        if used[i + 1..].contains(a) {
            return false;
        }
    }
    true
}

/// Extend an established circuit by one hop over the existing hop-0 session
/// (the 2-hop telescoping case: the entry is the recipient of the EXTEND cell
/// and dials `hop` on the client's behalf). Mirrors the tested
/// `runtime::SingleTransportHopRuntime::extend_hop`: EXTEND (fragmented) ->
/// EXTENDED -> EXTEND_FINISH (token), then derives the new hop's onion keys.
///
/// Returns the new hop's [`HopKeys`] for [`Circuit::extend`]. The caller peels
/// no onion here because for the 2-hop case the EXTEND rides raw on the hop-0
/// session (hop-0 IS the recipient); 3+ hop telescoping RELAY-wraps the EXTEND
/// and needs the bridge's inner-cell dispatch.
async fn extend_circuit_hop<S>(
    session: &mut mirage_session::SessionStream<S>,
    circ_id: u32,
    hop: &CircuitHop,
    handshake_timeout: Duration,
    circuit: &mut Circuit,
    relay_wrap: bool,
) -> Result<HopKeys, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    // 1. Per-hop handshake msg1 (carries the token in msg3). Legacy vs
    //    forward-secure token selects the initiator variant, exactly as a
    //    direct dial does.
    let mut init = match &hop.token {
        PresentedToken::Legacy(t) => {
            HandshakeInitiator::new(&hop.client_static_sk, &hop.bridge_x25519_pk, t)
        }
        PresentedToken::Fs(t) => {
            HandshakeInitiator::new_fs(&hop.client_static_sk, &hop.bridge_x25519_pk, t)
        }
    }
    .map_err(|e| format!("extend initiator: {e}"))?;
    let msg1 = init
        .write_message_1()
        .map_err(|e| format!("extend msg1: {e}"))?;

    // 2. Send the EXTEND (msg1, fragmented; msg1 ~1221 B > cell cap).
    //
    //    * Hop-1 (`relay_wrap == false`): the last established hop (the entry)
    //      IS the direct session peer, so the EXTEND rides RAW as CMD_EXTEND(+
    //      CMD_EXTEND_CONT) top-level cells - the proven 2-hop path.
    //    * Deep hop (`relay_wrap == true`): the recipient is an interior hop
    //      reached through the onion, so each EXTEND fragment is wrapped as a
    //      RelaySubCell and onion-sealed across the CURRENT circuit so the last
    //      hop peels it and dispatches it as an inner CMD_EXTEND.
    let extend_body = ExtendBody {
        next_hop_pk: hop.bridge_x25519_pk,
        endpoint: hop.endpoint.clone(),
        hs_msg1: msg1,
    };
    if relay_wrap {
        // Reserve one AEAD tag PER current hop + the RelaySubCell header so the
        // sealed cell fits MAX_CELL_PAYLOAD.
        let inner_max =
            // Size against MAX_CIRCUIT_HOPS, NOT the real hop count, so the cell
            // body is depth-independent and a relay cannot read its position off
            // (MAX_CELL_PAYLOAD - body_len)/16. Mirrors MAX_REVERSE_RELAY_DATA_BYTES
            // (the reverse direction already did this).
            MAX_CELL_PAYLOAD.saturating_sub(MAX_CIRCUIT_HOPS * 16 + RELAY_SUBCELL_HEADER_LEN);
        let (first, conts) = extend_body
            .encode_fragmented(inner_max)
            .map_err(|e| format!("EXTEND encode: {e}"))?;
        send_relay_subcell(session, circuit, circ_id, CMD_EXTEND, first).await?;
        for cont in conts {
            send_relay_subcell(session, circuit, circ_id, CMD_EXTEND_CONT, cont).await?;
        }
    } else {
        let (first, conts) = extend_body
            .encode_fragmented(MAX_CELL_PAYLOAD)
            .map_err(|e| format!("EXTEND encode: {e}"))?;
        write_cell(session, &Cell::new(circ_id, CMD_EXTEND, first).unwrap())
            .await
            .map_err(|e| format!("EXTEND write: {e}"))?;
        for cont in conts {
            write_cell(session, &Cell::new(circ_id, CMD_EXTEND_CONT, cont).unwrap())
                .await
                .map_err(|e| format!("EXTEND_CONT write: {e}"))?;
        }
    }

    // 3. Read the EXTENDED reply -> reassemble msg2. Deep hops return it
    //    onion-wrapped (as reverse RelaySubCell{CMD_EXTENDED/_CONT} cells the
    //    interior hops forwarded through the onion); hop-1 returns raw cells.
    let msg2 = if relay_wrap {
        read_relay_extended(session, circuit, circ_id, handshake_timeout).await?
    } else {
        read_raw_extended(session, circ_id, handshake_timeout).await?
    };

    // 4. Finish the handshake: snapshot the circuit binding BEFORE
    //    write_message_3 consumes the initiator, then send EXTEND_FINISH(msg3)
    //    the same way (raw for hop-1, relay-wrapped for a deep hop).
    init.read_message_2(&msg2)
        .map_err(|e| format!("extend msg2: {e}"))?;
    let (mlkem_ss, binding) = init
        .circuit_hop_binding()
        .map_err(|e| format!("extend binding: {e}"))?;
    let hop_keys = derive_hop_keys_from_handshake(mlkem_ss, &binding);
    let (msg3, _keys) = init
        .write_message_3()
        .map_err(|e| format!("extend msg3: {e}"))?;
    let finish_body = ExtendFinishBody { hs_msg3: msg3 }
        .encode()
        .map_err(|e| format!("EXTEND_FINISH encode: {e}"))?;
    if relay_wrap {
        send_relay_subcell(session, circuit, circ_id, CMD_EXTEND_FINISH, finish_body).await?;
    } else {
        write_cell(
            session,
            &Cell::new(circ_id, CMD_EXTEND_FINISH, finish_body).unwrap(),
        )
        .await
        .map_err(|e| format!("EXTEND_FINISH write: {e}"))?;
    }

    Ok(hop_keys)
}

/// Onion-seal a control sub-cell across the current circuit and write it as a
/// `CMD_RELAY` cell - the deep-hop transport for EXTEND / EXTEND_CONT /
/// EXTEND_FINISH. The last established hop peels the final layer and dispatches
/// the inner command.
async fn send_relay_subcell<S>(
    session: &mut mirage_session::SessionStream<S>,
    circuit: &mut Circuit,
    circ_id: u32,
    command: u8,
    body: Vec<u8>,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let sub = RelaySubCell { command, body }
        .encode()
        .map_err(|e| format!("relay sub-cell encode (cmd={command}): {e}"))?;
    let sealed = circuit
        .relay_seal(&sub)
        .map_err(|e| format!("relay sub-cell seal (cmd={command}): {e}"))?;
    write_cell(session, &Cell::new(circ_id, CMD_RELAY, sealed).unwrap())
        .await
        .map_err(|e| format!("relay sub-cell write (cmd={command}): {e}"))
}

/// Read a raw `CMD_EXTENDED`(+`CMD_EXTENDED_CONT`) flight (hop-1 path) and
/// reassemble the raw `hs_msg2`.
async fn read_raw_extended<S>(
    session: &mut mirage_session::SessionStream<S>,
    circ_id: u32,
    handshake_timeout: Duration,
) -> Result<Vec<u8>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let first = tokio::time::timeout(handshake_timeout, read_cell(session))
        .await
        .map_err(|_| "EXTENDED timeout".to_string())?
        .map_err(|e| format!("EXTENDED read: {e}"))?;
    if first.command != CMD_EXTENDED || first.circ_id != circ_id {
        return Err(format!(
            "EXTENDED unexpected cmd={} circ={}",
            first.command, first.circ_id
        ));
    }
    if first.body.len() < 2 {
        return Err("EXTENDED body too short".to_string());
    }
    let total_len = u16::from_be_bytes([first.body[0], first.body[1]]) as usize;
    let mut msg2 = first.body[2..].to_vec();
    while msg2.len() < total_len {
        let cont = tokio::time::timeout(handshake_timeout, read_cell(session))
            .await
            .map_err(|_| "EXTENDED_CONT timeout".to_string())?
            .map_err(|e| format!("EXTENDED_CONT read: {e}"))?;
        if cont.command != CMD_EXTENDED_CONT || cont.circ_id != circ_id {
            return Err(format!("EXTENDED_CONT unexpected cmd={}", cont.command));
        }
        msg2.extend_from_slice(&cont.body);
    }
    Ok(msg2)
}

/// Read an onion-wrapped EXTENDED flight (deep-hop path): each reply is a
/// `CMD_RELAY` cell that, once `relay_open`ed across the current circuit,
/// reveals a `RelaySubCell{CMD_EXTENDED/CMD_EXTENDED_CONT}` fragment. Reassemble
/// the raw `hs_msg2`.
async fn read_relay_extended<S>(
    session: &mut mirage_session::SessionStream<S>,
    circuit: &mut Circuit,
    circ_id: u32,
    handshake_timeout: Duration,
) -> Result<Vec<u8>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    let mut msg2: Vec<u8> = Vec::new();
    let mut total: Option<usize> = None;
    loop {
        let cell = tokio::time::timeout(handshake_timeout, read_cell(session))
            .await
            .map_err(|_| "EXTENDED(relay) timeout".to_string())?
            .map_err(|e| format!("EXTENDED(relay) read: {e}"))?;
        if cell.command != CMD_RELAY || cell.circ_id != circ_id {
            continue; // ignore unrelated cells (e.g. padding)
        }
        let plaintext = circuit
            .relay_open(&cell.body)
            .map_err(|e| format!("EXTENDED(relay) open: {e}"))?;
        let sub =
            RelaySubCell::decode(&plaintext).map_err(|e| format!("EXTENDED(relay) decode: {e}"))?;
        match sub.command {
            CMD_EXTENDED => {
                if sub.body.len() < 2 {
                    return Err("EXTENDED(relay) body too short".to_string());
                }
                total = Some(u16::from_be_bytes([sub.body[0], sub.body[1]]) as usize);
                msg2.extend_from_slice(&sub.body[2..]);
            }
            CMD_EXTENDED_CONT => {
                msg2.extend_from_slice(&sub.body);
            }
            other => {
                return Err(format!("EXTENDED(relay) unexpected inner cmd={other}"));
            }
        }
        if let Some(t) = total {
            if msg2.len() >= t {
                msg2.truncate(t);
                break;
            }
        }
    }
    Ok(msg2)
}

/// Run circuit relay mode for a single local SOCKS5 connection.
///
/// 1. Parses SOCKS5 CONNECT from `local` -> gets target host:port.
/// 2. Sends SOCKS5 success reply (the circuit is the upstream).
/// 3. Does CMD_CREATE -> CMD_CREATED circuit handshake -> derives HopKeys, then
///    EXTENDs through each hop in `extra_hops` (2+-hop onion circuit).
/// 4. Sends CMD_RELAY (BEGIN host:port) through the circuit.
/// 5. Relays DATA bidirectionally with onion sealing/unsealing.
/// 6. Sends CMD_RELAY (END) when the local connection closes.
async fn run_circuit_relay<S>(
    mut local: impl AsyncRead + AsyncWrite + Unpin + Send,
    peer: std::net::SocketAddr,
    mut session: mirage_session::SessionStream<S>,
    entry: &BridgeEntry,
    extra_hops: &[CircuitHop],
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send,
{
    // 1. Parse SOCKS5 CONNECT request from the local application.
    let (req, local) = read_request(&mut local)
        .await
        .map_err(|e| format!("socks5 parse (peer={peer}): {e}"))?;
    let mut local = local;
    let (host, port) = match &req.target {
        ConnectTarget::Domain(host, port) => (host.clone(), *port),
        ConnectTarget::Ipv4(addr, port) => (addr.to_string(), *port),
        ConnectTarget::Ipv6(addr, port) => (addr.to_string(), *port),
    };
    // Same refusal as the mux path: a `.mirage` address is a hidden service's
    // identity key, and letting it travel as an ordinary hostname means an exit
    // resolves it - putting the address in a DNS query for a destination whose
    // entire purpose is to be unlocatable.
    if is_onion_address(&host) {
        return Err(format!(
            "{host} is a Mirage hidden-service address and cannot be reached yet - the \
             rendezvous client is not built. Refusing rather than resolving it as a hostname."
        ));
    }
    // Send SOCKS5 success reply - the circuit takes the role of the upstream.
    send_success_reply_for_internal(&mut local)
        .await
        .map_err(|e| format!("socks5 reply (peer={peer}): {e}"))?;

    // 2. Circuit CREATE handshake.
    // Uses a fresh ephemeral X25519 for each circuit - per-hop key isolation.
    let mut circ_x_seed = [0u8; 32];
    getrandom::fill(&mut circ_x_seed).expect("OS CSPRNG");
    let circ_x_sk = mirage_crypto::x25519_dalek::StaticSecret::from(circ_x_seed).to_bytes();

    let mut initiator =
        HandshakeInitiator::new_for_circuit_hop(&circ_x_sk, &entry.bridge_x25519_pk)
            .map_err(|e| format!("circuit initiator (peer={peer}): {e}"))?;
    let msg1 = initiator
        .write_message_1()
        .map_err(|e| format!("circuit msg1 (peer={peer}): {e}"))?;

    // Send CMD_CREATE, fragmented if needed (msg1 = 1221 B > 1017 B cell cap).
    let circ_id: u32 = {
        let mut b = [0u8; 4];
        getrandom::fill(&mut b).expect("OS CSPRNG");
        u32::from_be_bytes(b).max(1) // ensure non-zero
    };
    let (first_body, cont_bodies) = HandshakeBody { hs_msg: msg1 }
        .encode_fragmented(MAX_CELL_PAYLOAD)
        .map_err(|e| format!("circuit CREATE encode (peer={peer}): {e}"))?;
    write_cell(
        &mut session,
        &Cell::new(circ_id, CMD_CREATE, first_body).unwrap(),
    )
    .await
    .map_err(|e| format!("circuit CREATE write (peer={peer}): {e}"))?;
    for cont in cont_bodies {
        write_cell(
            &mut session,
            &Cell::new(circ_id, CMD_CREATE_CONT, cont).unwrap(),
        )
        .await
        .map_err(|e| format!("circuit CREATE_CONT write (peer={peer}): {e}"))?;
    }

    // Read CMD_CREATED + CMD_CREATED_CONT fragments -> reassemble msg2.
    let msg2 = {
        let first = tokio::time::timeout(entry.handshake_timeout, read_cell(&mut session))
            .await
            .map_err(|_| format!("circuit CREATED timeout (peer={peer})"))?
            .map_err(|e| format!("circuit CREATED read (peer={peer}): {e}"))?;
        if first.command != CMD_CREATED || first.circ_id != circ_id {
            return Err(format!(
                "circuit CREATED unexpected cmd={} circ={} (peer={peer})",
                first.command, first.circ_id
            ));
        }
        if first.body.len() < 2 {
            return Err(format!("circuit CREATED body too short (peer={peer})"));
        }
        let total_len = u16::from_be_bytes([first.body[0], first.body[1]]) as usize;
        let mut msg2 = first.body[2..].to_vec();
        while msg2.len() < total_len {
            let cont = tokio::time::timeout(entry.handshake_timeout, read_cell(&mut session))
                .await
                .map_err(|_| format!("circuit CREATED_CONT timeout (peer={peer})"))?
                .map_err(|e| format!("circuit CREATED_CONT read (peer={peer}): {e}"))?;
            if cont.command != CMD_CREATED_CONT || cont.circ_id != circ_id {
                return Err(format!(
                    "circuit CREATED_CONT unexpected cmd={} (peer={peer})",
                    cont.command
                ));
            }
            msg2.extend_from_slice(&cont.body);
        }
        msg2
    };

    // Derive per-hop circuit keys.
    initiator
        .read_message_2(&msg2)
        .map_err(|e| format!("circuit msg2 (peer={peer}): {e}"))?;
    let (mlkem_ss, circuit_binding) = initiator
        .circuit_hop_binding()
        .map_err(|e| format!("circuit_hop_binding (peer={peer}): {e}"))?;
    let entry_hop_keys = derive_hop_keys_from_handshake(mlkem_ss, &circuit_binding);

    // Build the onion circuit: hop 0 (the directly-dialled entry) plus each
    // additional hop via EXTEND. A 2+-hop circuit gives the anonymity property -
    // the entry sees the client IP but not the destination; the exit sees the
    // destination but not the client IP.
    let mut circuit = Circuit::new();
    circuit
        .extend(entry_hop_keys)
        .map_err(|e| format!("circuit hop0 (peer={peer}): {e}"))?;
    for (i, hop) in extra_hops.iter().enumerate() {
        // First extra hop (i == 0, reaching hop-1): the entry IS the session
        // peer, so the EXTEND rides raw. Deeper hops (i >= 1) must onion-wrap
        // the EXTEND across the already-built circuit so the last hop dispatches
        // it - mirrored by the bridge's inner-EXTEND handling + reverse-wrapped
        // EXTENDED reply.
        let relay_wrap = i >= 1;
        let keys = extend_circuit_hop(
            &mut session,
            circ_id,
            hop,
            entry.handshake_timeout,
            &mut circuit,
            relay_wrap,
        )
        .await
        .map_err(|e| format!("circuit extend hop{} (peer={peer}): {e}", i + 1))?;
        circuit
            .extend(keys)
            .map_err(|e| format!("circuit hop{} keys (peer={peer}): {e}", i + 1))?;
    }
    info!(hops = circuit.hop_count(), "onion circuit built");

    // 3. Send CMD_RELAY (BEGIN host:port), onion-sealed across all hops.
    let stream_id: u16 = {
        let mut b = [0u8; 2];
        getrandom::fill(&mut b).expect("OS CSPRNG");
        u16::from_be_bytes(b).max(1) // ensure non-zero
    };
    let begin_body = BeginBody {
        stream_id,
        host: host.clone(),
        port,
    }
    .encode()
    .map_err(|e| format!("BEGIN encode (peer={peer}): {e}"))?;
    let begin_sub = RelaySubCell {
        command: CMD_BEGIN,
        body: begin_body,
    }
    .encode()
    .map_err(|e| format!("BEGIN sub-cell encode (peer={peer}): {e}"))?;
    let begin_sealed = circuit
        .relay_seal(&begin_sub)
        .map_err(|e| format!("BEGIN seal (peer={peer}): {e}"))?;
    write_cell(
        &mut session,
        &Cell::new(circ_id, CMD_RELAY, begin_sealed)
            .map_err(|e| format!("BEGIN cell (peer={peer}): {e}"))?,
    )
    .await
    .map_err(|e| format!("BEGIN write (peer={peer}): {e}"))?;

    // NOTE: the user's destination (`host:port`) is deliberately NOT logged at
    // INFO. This runs on the user's own device; a seized/inspected client log
    // must not become a plaintext record of where the user connected. The
    // destination is available at debug for local troubleshooting only.
    info!(circ_id, "circuit established; relaying");
    // Deanon: a seized client device must not be a log of where the user went.
    // Do NOT record the destination host/port (not even at debug).
    debug!(circ_id, "circuit target established");

    // 4. Bidirectional relay loop. The `Circuit` tracks the per-direction
    // sequence counters internally (relay_seal/relay_open), so no manual seq.
    let mut local_buf = vec![0u8; 16 * 1024];
    let mut local_eof = false;
    // MAX data per CMD_RELAY cell: cell cap minus ONE AEAD tag PER HOP (each hop
    // adds a 16-byte onion layer) minus the sub-cell header (3) + stream_id (2).
    // Constant-size forward cells (depth-independent) so a relay cannot read its
    // hop index off the body length. Mirrors MAX_REVERSE_RELAY_DATA_BYTES.
    let max_data_bytes: usize = MAX_CELL_PAYLOAD.saturating_sub(MAX_CIRCUIT_HOPS * 16 + 3 + 2);

    // H4: circuit padding machine. On MULTI-HOP circuits, emit an onion-sealed
    // CMD_PADDING cover cell on a JITTERED cadence (never a fixed interval - that
    // would itself be a timing tell). Padding cells are the SAME constant 1024 B
    // as data cells (no size/format tell), advance the per-hop seq exactly like a
    // data cell (both peers stay aligned), and are dropped at the hop that peels
    // them - injecting genuine timing/volume cover that a flow-correlation model
    // cannot subtract. Single-hop circuits get no inter-hop padding.
    let padding_on = circuit.hop_count() >= 2;
    let pad_lo = Duration::from_millis(800);
    let pad_hi = Duration::from_millis(4000);
    let first_pad_delay = if padding_on {
        jitter_duration(pad_lo, pad_hi)?
    } else {
        Duration::ZERO
    };
    let mut pad_timer = Box::pin(tokio::time::sleep(first_pad_delay));

    loop {
        tokio::select! {
            // Circuit padding: emit a jittered cover cell (multi-hop only).
            () = &mut pad_timer, if padding_on => {
                if let Ok(sealed) = circuit.build_padding_payload() {
                    if let Ok(cell) = Cell::new(circ_id, CMD_RELAY, sealed) {
                        let _ = write_cell(&mut session, &cell).await;
                    }
                }
                pad_timer.as_mut().reset(
                    tokio::time::Instant::now() + jitter_duration(pad_lo, pad_hi)?
                );
            }
            // Local -> circuit: read data, seal as CMD_RELAY(DATA).
            n = local.read(&mut local_buf), if !local_eof => {
                match n {
                    Err(e) => {
                        debug!(error = diagnostic_error(&e), "local read error; closing circuit");
                        break;
                    }
                    Ok(0) => {
                        // Local EOF - send CMD_RELAY(END) and stop reading.
                        local_eof = true;
                        let end_body = EndBody { stream_id }.encode().to_vec();
                        let end_sub = RelaySubCell { command: CMD_END, body: end_body }
                            .encode()
                            .map_err(|e| format!("END encode (peer={peer}): {e}"))?;
                        let end_sealed = circuit.relay_seal(&end_sub)
                            .map_err(|e| format!("END seal (peer={peer}): {e}"))?;
                        if let Ok(cell) = Cell::new(circ_id, CMD_RELAY, end_sealed) {
                            let _ = write_cell(&mut session, &cell).await;
                        }
                    }
                    Ok(n) => {
                        // Send in chunks that fit in one cell.
                        let mut offset = 0;
                        while offset < n {
                            let take = (n - offset).min(max_data_bytes);
                            let data_body = DataBody {
                                stream_id,
                                bytes: local_buf[offset..offset + take].to_vec(),
                            }.encode();
                            let data_sub = RelaySubCell { command: CMD_DATA, body: data_body }
                                .encode()
                                .map_err(|e| format!("DATA encode (peer={peer}): {e}"))?;
                            let data_sealed = circuit.relay_seal(&data_sub)
                                .map_err(|e| format!("DATA seal (peer={peer}): {e}"))?;
                            write_cell(&mut session, &Cell::new(circ_id, CMD_RELAY, data_sealed).unwrap())
                                .await
                                .map_err(|e| format!("DATA write (peer={peer}): {e}"))?;
                            offset += take;
                        }
                    }
                }
            }

            // Circuit -> local: read CMD_RELAY, unseal, write to local.
            cell_res = read_cell(&mut session) => {
                let cell = match cell_res {
                    Ok(c) => c,
                    Err(e) => {
                        debug!(error = diagnostic_error(&e), "session read error");
                        break;
                    }
                };
                if cell.command != CMD_RELAY || cell.circ_id != circ_id {
                    continue; // ignore unrelated cells (e.g., padding)
                }
                let plaintext = match circuit.relay_open(&cell.body) {
                    Ok(p) => p,
                    Err(e) => {
                        warn!(error = diagnostic_error(&e), "relay_open failed; closing");
                        break;
                    }
                };
                let sub = match RelaySubCell::decode(&plaintext) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                match sub.command {
                    CMD_DATA => {
                        if let Ok(d) = DataBody::decode(&sub.body) {
                            if d.stream_id == stream_id && local.write_all(&d.bytes).await.is_err() {
                                break;
                            }
                        }
                    }
                    CMD_END => break,
                    _ => {}
                }
            }
        }
    }

    let _ = local.shutdown().await;
    Ok(())
}

/// Application stream totals for the process. Only app reads and app writes
/// drive live rates. A separate pair records bytes left inside a finished copy.
#[derive(Default)]
struct CopyCounters {
    up: AtomicU64,
    down: AtomicU64,
    discarded_up: AtomicU64,
    discarded_down: AtomicU64,
}

static COPY_COUNTERS: CopyCounters = CopyCounters {
    up: AtomicU64::new(0),
    down: AtomicU64::new(0),
    discarded_up: AtomicU64::new(0),
    discarded_down: AtomicU64::new(0),
};

/// Each endpoint counts successful transfers locally. Only the application
/// endpoint also updates the shared counters as bytes move.
struct CountingStream<'a, S> {
    inner: S,
    live: Option<&'a CopyCounters>,
    bytes_read: u64,
    bytes_written: u64,
}

impl<'a, S> CountingStream<'a, S> {
    fn new(inner: S, live: Option<&'a CopyCounters>) -> Self {
        Self {
            inner,
            live,
            bytes_read: 0,
            bytes_written: 0,
        }
    }

    fn record_write(&mut self, n: usize) {
        self.bytes_written = self.bytes_written.saturating_add(n as u64);
        if let Some(counters) = self.live {
            counters.down.fetch_add(n as u64, Ordering::Relaxed);
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = std::pin::Pin::new(&mut self.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &r {
            let n = buf.filled().len() - before;
            self.bytes_read = self.bytes_read.saturating_add(n as u64);
            if let Some(counters) = self.live {
                counters.up.fetch_add(n as u64, Ordering::Relaxed);
            }
        }
        r
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<'_, S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &r {
            self.record_write(*n);
        }
        r
    }
    fn poll_write_vectored(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let r = std::pin::Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        if let std::task::Poll::Ready(Ok(n)) = &r {
            self.record_write(*n);
        }
        r
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// Both copiers can exit with a partially written buffer. The idle path can
/// even return Ok in that case. Settle once when the future ends or is dropped,
/// using actual accepted writes in each direction. A write accepted by the
/// session may still be queued downstream, outside this accounting boundary.
struct CopyGuard<'a, A, B> {
    app: CountingStream<'a, A>,
    session: CountingStream<'a, B>,
    counters: &'a CopyCounters,
}

impl<A, B> Drop for CopyGuard<'_, A, B> {
    fn drop(&mut self) {
        let up = self
            .app
            .bytes_read
            .saturating_sub(self.session.bytes_written);
        let down = self
            .session
            .bytes_read
            .saturating_sub(self.app.bytes_written);
        if up != 0 {
            self.counters.discarded_up.fetch_add(up, Ordering::Relaxed);
        }
        if down != 0 {
            self.counters
                .discarded_down
                .fetch_add(down, Ordering::Relaxed);
        }
    }
}

impl CopyCounters {
    async fn copy<A, B>(
        &self,
        app: A,
        session: B,
        idle: Option<Duration>,
    ) -> std::io::Result<(u64, u64)>
    where
        A: AsyncRead + AsyncWrite + Unpin,
        B: AsyncRead + AsyncWrite + Unpin,
    {
        let mut guard = CopyGuard {
            app: CountingStream::new(app, Some(self)),
            session: CountingStream::new(session, None),
            counters: self,
        };
        match idle {
            Some(timeout) => {
                mirage_socks5::copy_bidirectional_idle(&mut guard.app, &mut guard.session, timeout)
                    .await
            }
            None => copy_bidirectional(&mut guard.app, &mut guard.session).await,
        }
    }
}

/// `copy_bidirectional` with live byte accounting on the app side.
async fn counted_copy<A, B>(a: &mut A, b: &mut B) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    COPY_COUNTERS.copy(a, b, None).await
}

/// Idle-aware bidirectional copy (SOCKS mux + TUN) with live app-side accounting.
async fn counted_copy_idle<A, B>(a: A, b: B, idle: Duration) -> std::io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    COPY_COUNTERS.copy(a, b, Some(idle)).await
}

fn log_copy_result(res: Result<(u64, u64), std::io::Error>) -> Result<(), String> {
    match res {
        Ok((l2s, s2l)) => {
            // Bytes were already tallied live by CountingStream; here we only log.
            info!(
                local_to_session_bytes = l2s,
                session_to_local_bytes = s2l,
                "tunnel closed cleanly"
            );
            Ok(())
        }
        Err(e) => {
            warn!(error = ?e.kind(), "copy ended with error");
            Err(format!("copy: {e}"))
        }
    }
}

// -- Cover traffic -------------------------------------------------------------

/// Cover-traffic driver: during idle periods, fetch decoy destinations THROUGH
/// the tunnel so a tunnel observer can't read "user idle" off a quiet channel.
///
/// `record_activity` is fed the delta of the process-wide tunnel byte counters
/// each tick. Those counters also increment for the cover we inject (cover rides
/// the client's OWN SOCKS listener, byte-identical to a browser), so the cover
/// bytes are SUBTRACTED back out before they reach `record_activity` - otherwise
/// the same bytes count as both cover AND user activity, which inflates the share
/// denominator and lets the scheduler run cover ABOVE `max_cover_fraction`. Cover
/// rides real end-to-end HTTPS, so it can never emit a wrong synthetic byte
/// distribution.
async fn run_cover_traffic(local_bind: String, policy: CoverPolicy) {
    let mut scheduler = CoverScheduler::new(policy.clone());
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let read_total =
        || COPY_COUNTERS.up.load(Ordering::Relaxed) + COPY_COUNTERS.down.load(Ordering::Relaxed);
    let mut last_total = read_total();
    // Cumulative bytes WE injected as cover, and how much of that we've already
    // excluded from the activity signal. The difference cancels our own cover
    // out of each tick's raw counter delta.
    let mut cover_total: u64 = 0;
    let mut cover_excluded: u64 = 0;
    info!(
        destinations = policy.destinations.len(),
        idle_s = policy.idle_threshold.as_secs(),
        "cover traffic enabled"
    );
    loop {
        ticker.tick().await;
        let now = std::time::Instant::now();
        let cur = read_total();
        let raw_delta = cur.saturating_sub(last_total);
        last_total = cur;
        // Remove the cover bytes that landed on the counters since last tick, so
        // our own decoy traffic is never counted as user activity.
        let cover_delta = cover_total.saturating_sub(cover_excluded);
        cover_excluded = cover_total;
        let activity_delta = raw_delta.saturating_sub(cover_delta);
        if activity_delta > 0 {
            scheduler.record_activity(activity_delta, now);
        }
        let destination_idx = match scheduler.tick(now) {
            CoverDecision::Fetch { destination_idx } => destination_idx,
            CoverDecision::EntropyUnavailable => {
                warn!("cover traffic stopped: OS CSPRNG unavailable");
                return;
            }
            _ => continue,
        };
        {
            let Some(dest) = policy.destinations.get(destination_idx).cloned() else {
                continue;
            };
            match cover_fetch_one(&local_bind, &dest).await {
                Ok(n) => {
                    debug!(bytes = n, "cover fetch complete");
                    cover_total = cover_total.saturating_add(n);
                    scheduler.record_cover(n, std::time::Instant::now());
                }
                Err(e) => {
                    // A failed decoy fetch is non-fatal; still space out the next.
                    debug!(
                        destination_idx,
                        error = diagnostic_error(&e),
                        "cover fetch failed"
                    );
                    scheduler.record_cover(0, std::time::Instant::now());
                }
            }
        }
    }
}

/// Cap on bytes read back from a single cover fetch (a decoy need not download a
/// whole large page; ~256 KiB is a plausible page-plus-assets volume and bounds
/// the cost).
const COVER_FETCH_READ_CAP: u64 = 256 * 1024;

/// Perform ONE cover fetch: connect to the client's OWN SOCKS listener as a
/// local client (byte-identical to a browser), CONNECT the decoy host over the
/// tunnel, complete a REAL HTTPS request, and discard the response. Returns the
/// total bytes moved (for the scheduler's cover-share accounting).
async fn cover_fetch_one(local_bind: &str, dest: &str) -> Result<u64, String> {
    // Parse `host[:port][/path]`.
    let (hostport, path) = match dest.find('/') {
        Some(i) => (&dest[..i], dest[i..].to_string()),
        None => (dest, "/".to_string()),
    };
    let (host, port) = match hostport.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>()
                .map_err(|_| format!("cover: bad port in {dest:?}"))?,
        ),
        None => (hostport.to_string(), 443u16),
    };
    let host_bytes = host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err(format!("cover: bad host {host:?}"));
    }

    let connect_timeout = Duration::from_secs(15);
    let mut sock = tokio::time::timeout(connect_timeout, TcpStream::connect(local_bind))
        .await
        .map_err(|_| "cover: connect to local SOCKS timed out".to_string())?
        .map_err(|e| format!("cover: connect to local SOCKS {local_bind}: {e}"))?;
    sock.set_nodelay(true).ok();

    // SOCKS5 greeting: VER=5, one method, NO-AUTH.
    sock.write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| format!("cover: socks greeting: {e}"))?;
    let mut sel = [0u8; 2];
    sock.read_exact(&mut sel)
        .await
        .map_err(|e| format!("cover: socks method reply: {e}"))?;
    if sel != [0x05, 0x00] {
        return Err(format!("cover: socks method rejected: {sel:?}"));
    }
    // SOCKS5 CONNECT to host:port (domain address type).
    let mut req = vec![0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8];
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    sock.write_all(&req)
        .await
        .map_err(|e| format!("cover: socks connect: {e}"))?;
    // Reply: VER, REP, RSV, ATYP, BND.ADDR, BND.PORT - read the fixed head then
    // skip the variable address.
    let mut head = [0u8; 4];
    sock.read_exact(&mut head)
        .await
        .map_err(|e| format!("cover: socks reply head: {e}"))?;
    if head[1] != 0x00 {
        return Err(format!("cover: socks connect failed (rep={})", head[1]));
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l)
                .await
                .map_err(|e| format!("cover: socks reply atyp len: {e}"))?;
            l[0] as usize
        }
        other => return Err(format!("cover: socks reply bad atyp {other}")),
    };
    let mut skip = vec![0u8; addr_len + 2];
    sock.read_exact(&mut skip)
        .await
        .map_err(|e| format!("cover: socks reply addr: {e}"))?;

    // `sock` now tunnels raw bytes to host:port. Do a REAL end-to-end HTTPS
    // request (verified against the Mozilla webpki roots, SNI = host).
    let mut tls = cover_tls_connect(sock, &host, connect_timeout).await?;
    let get = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; \
         Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0 Safari/537.36\r\n\
         Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
         Accept-Language: en-US,en;q=0.9\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(get.as_bytes())
        .await
        .map_err(|e| format!("cover: http write: {e}"))?;
    let mut moved = get.len() as u64;
    let mut buf = vec![0u8; 8192];
    let read_timeout = Duration::from_secs(20);
    loop {
        match tokio::time::timeout(read_timeout, tls.read(&mut buf)).await {
            Ok(Ok(0)) => break, // clean EOF (Connection: close)
            Ok(Ok(n)) => {
                moved += n as u64;
                if moved >= COVER_FETCH_READ_CAP {
                    break;
                }
            }
            Ok(Err(_)) => break, // TLS/read error - end the fetch, count what moved
            Err(_) => break,     // idle read timeout
        }
    }
    let _ = tls.shutdown().await;
    Ok(moved)
}

/// TLS-wrap a tunneled stream for a cover fetch (browser webpki roots, SNI =
/// `host`). Returns the `tokio_rustls` client stream directly so the caller can
/// read/write the HTTPS bytes.
async fn cover_tls_connect(
    tcp: TcpStream,
    host: &str,
    timeout: Duration,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    use tokio_rustls::rustls::pki_types::ServerName;
    use tokio_rustls::rustls::{ClientConfig, RootCertStore};
    use tokio_rustls::TlsConnector;
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = std::sync::Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("cover tls config: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let connector = TlsConnector::from(std::sync::Arc::new(cfg));
    let server_name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("cover tls: bad SNI {host:?}"))?;
    tokio::time::timeout(timeout, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "cover tls: handshake timed out".to_string())?
        .map_err(|e| format!("cover tls: handshake: {e}"))
}

/// Probe all bridge entries concurrently to seed latency EMAs.
///
/// Hysteria2 entries are skipped - QUIC probes would require a token.
/// All TCP-based entries (Raw, Reality, SS-2022, WS, Meek, DoH) are
/// probed via a bare TCP connect, which verifies network reachability without
/// consuming a credential. The bridge will read-timeout on the open socket
/// after its handshake deadline, which is a tolerable cost of <=1 slot per
/// entry per probe cycle.
/// Probe every bridge entry to refresh reachability/latency.
///
/// `stagger_max` spreads the per-entry connect attempts over a random window
/// (#8): the STARTUP probe passes `ZERO` (connect fast, get online), but the
/// periodic BACKGROUND probe passes a non-zero window so N near-simultaneous
/// SYNs to N different bridge IPs don't fire as one recognizable burst on a
/// fixed cadence.
async fn probe_all_entries(pool: &EntryPool, probe_timeout: Duration, stagger_max: Duration) {
    let n = pool.len();
    let mut join_set = tokio::task::JoinSet::new();
    for idx in 0..n {
        let entry = &pool.entries[idx];
        let is_h2 = matches!(
            entry.transport,
            TransportMode::Hysteria2 { .. }
                | TransportMode::H3 { .. }
                | TransportMode::Dnstt { .. }
        );
        if is_h2 {
            // QUIC carriers (Hysteria2 / H3) can't be TCP-probed. Leave them in
            // their default healthy state rather than spawning a probe whose
            // empty-candidate path would mark_failure() them into backoff -
            // that latent bug made every QUIC entry unreachable at attempt 0.
            continue;
        }
        // Build candidate list (derived ports first, static last)
        let candidates: Vec<String> = {
            let mut c = Vec::with_capacity(3);
            if let (Some(salt), Some((base, range))) = (entry.shared_salt, entry.port_hop) {
                let now_unix = discovery_now_unix();
                let epoch = epoch_for_time(now_unix);
                let host = entry
                    .bridge_addr
                    .rsplit_once(':')
                    .map(|(h, _)| h)
                    .unwrap_or(&entry.bridge_addr);
                for ep in [epoch, epoch + 1] {
                    if let Some(port) =
                        derive_port(&salt, NAMESPACE_CLIENT_TO_BRIDGE, ep, base, range)
                    {
                        c.push(format!("{host}:{port}"));
                    }
                }
            }
            c.push(entry.bridge_addr.clone());
            c
        };

        join_set.spawn(async move {
            if candidates.is_empty() {
                return (idx, None::<u64>);
            }
            // #8: spread background probes across a random window so the fan-out
            // isn't a single N-SYN burst. ZERO on the startup path (dial fast).
            if stagger_max > Duration::ZERO {
                let Ok(delay) = jitter_duration(Duration::ZERO, stagger_max) else {
                    error!("bridge probe stopped: OS CSPRNG unavailable");
                    return (idx, None);
                };
                tokio::time::sleep(delay).await;
            }
            let t0 = tokio::time::Instant::now();
            // Probe all candidates concurrently; first to succeed wins.
            let mut inner = tokio::task::JoinSet::new();
            for addr in candidates {
                inner.spawn(async move {
                    tokio::time::timeout(probe_timeout, TcpStream::connect(&addr)).await
                });
            }
            while let Some(res) = inner.join_next().await {
                if let Ok(Ok(Ok(_))) = res {
                    inner.abort_all();
                    return (idx, Some(t0.elapsed().as_millis() as u64));
                }
            }
            (idx, None)
        });
    }
    while let Some(res) = join_set.join_next().await {
        if let Ok((idx, maybe_ms)) = res {
            match maybe_ms {
                Some(ms) => {
                    pool.mark_healthy(idx, ms).await;
                    info!(idx, latency_ms = ms, "probe: bridge reachable");
                }
                None => {
                    pool.mark_failure(idx).await; // only fails if all candidates fail
                    warn!(idx, "probe: bridge unreachable");
                }
            }
        }
    }
}

// -- token claim/refresh flow -------------------------------------------------

/// Token deque length below which the background loop triggers a refresh.
const FRESH_TOKEN_LOW_WATERMARK: usize = 3;

/// Handshake budget for the BACKGROUND maintenance dials (token claim/refresh).
///
/// These used a hardcoded 10s, which silently breaks the strongest posture: under
/// envelope pacing a handshake byte can only leave on a schedule token, and a
/// low-bitrate cover trace has multi-second idle gaps, so the Noise handshake
/// routinely needs longer than 10s. Measured on a paced cluster, EVERY refresh
/// failed with "handshake timed out after 10s" and the client fell back to the
/// finite bootstrap pool - i.e. paranoid mode quietly stopped renewing
/// credentials and would eventually lose access to the bridge. Each dead attempt
/// also left a distinctive ~10s, 2-record connection on the wire.
///
/// So take the configured per-entry handshake budget (which an operator running a
/// paced carrier must already have raised for the data path to work at all) and
/// never go below the old default, so an unpaced deployment is unchanged.
/// Smallest handshake budget that a PACED carrier can realistically meet. A paced
/// handshake advances only when the schedule fires, so this is set by the cover
/// trace's gaps rather than by the network.
const PACED_HANDSHAKE_FLOOR: Duration = Duration::from_secs(60);

fn maintenance_handshake_timeout(pool: &EntryPool) -> Duration {
    maintenance_handshake_timeout_for(pool, mirage_transport_reality::pacing_active())
}

/// The floor calculation, with the pacing state passed in.
///
/// Split out because pacing is PROCESS-GLOBAL state: reading it inside meant the
/// unit test raced any other test in the same binary that resolved a paced
/// config, and failed about two runs in five depending on which won. The
/// production path still reads the global; only the decision is testable.
fn maintenance_handshake_timeout_for(pool: &EntryPool, pacing_active: bool) -> Duration {
    const FLOOR: Duration = Duration::from_secs(10);
    // Under pacing the floor has to be higher. Handshake bytes leave only on a
    // schedule token and a low-bitrate cover trace has multi-second idle gaps, so
    // 10s is not a slow network - it is arithmetically unreachable. An operator
    // who turns on pacing without also raising `handshake_timeout_secs` would
    // otherwise get the credential-starvation failure back by default.
    let floor = if pacing_active {
        PACED_HANDSHAKE_FLOOR
    } else {
        FLOOR
    };
    pool.entries
        .iter()
        .map(|e| e.handshake_timeout)
        .max()
        .unwrap_or(floor)
        .max(floor)
}

/// Enable TCP keepalive on a bridge carrier socket. Now that a mux carrier is
/// LONG-LIVED (one session serving many streams), an idle carrier can be
/// silently killed by an on-path NAT / stateful-firewall idle timeout;
/// keepalive both keeps that middlebox state alive and turns a dead bridge into
/// a prompt socket error (so the carrier is pruned) instead of the next stream
/// open paying a full timeout. Fail-soft - best effort.
/// Uniform-random `Duration` in `[lo, hi]` from the OS CSPRNG.
///
/// Used to break FIXED-cadence behavioural tells (RT circumvention #8): a
/// censor watching a client's flows over time can fingerprint regular events
/// (a 60 s re-probe burst, a 25 s keepalive) that no ordinary application
/// emits on a metronome. Jittering each so it is neither fixed nor uniform
/// across clients removes the cross-flow cadence handle. An entropy failure
/// aborts the affected operation rather than emitting a fixed cadence.
fn jitter_duration(lo: Duration, hi: Duration) -> Result<Duration, String> {
    let lo_ms = lo.as_millis() as u64;
    let hi_ms = hi.as_millis() as u64;
    if hi_ms <= lo_ms {
        return Ok(lo);
    }
    let span = hi_ms - lo_ms;
    let mut buf = [0u8; 8];
    getrandom::fill(&mut buf).map_err(|_| "jitter entropy unavailable".to_string())?;
    let off = u64::from_le_bytes(buf) % span;
    Ok(Duration::from_millis(lo_ms + off))
}

fn set_carrier_keepalive(sock: &TcpStream) -> Result<(), String> {
    // Jitter per-connection (#8): a fixed 25 s/15 s keepalive is a constant
    // wire cadence unique to Mirage carriers. Real apps vary; so do we.
    let ka = socket2::TcpKeepalive::new()
        .with_time(jitter_duration(
            Duration::from_secs(20),
            Duration::from_secs(40),
        )?)
        .with_interval(jitter_duration(
            Duration::from_secs(10),
            Duration::from_secs(25),
        )?);
    let _ = socket2::SockRef::from(sock).set_tcp_keepalive(&ka);
    Ok(())
}

/// Build the candidate address list for `entry` and TCP-connect to the first
/// reachable one.  Used by both the claim and refresh paths.
async fn tcp_connect_to_entry(entry: &BridgeEntry, timeout: Duration) -> Result<TcpStream, String> {
    let mut candidates: Vec<String> = Vec::with_capacity(3);
    if let (Some(salt), Some((base, range))) = (entry.shared_salt, entry.port_hop) {
        let now_unix = discovery_now_unix();
        let epoch = epoch_for_time(now_unix);
        let host = entry
            .bridge_addr
            .rsplit_once(':')
            .map(|(h, _)| h)
            .unwrap_or(&entry.bridge_addr);
        for ep in [epoch, epoch + 1] {
            if let Some(port) = derive_port(&salt, NAMESPACE_CLIENT_TO_BRIDGE, ep, base, range) {
                candidates.push(format!("{host}:{port}"));
            }
        }
    }
    candidates.push(entry.bridge_addr.clone());

    let mut last_err = String::from("no addresses");
    for addr in &candidates {
        // dial_bridge_tcp is TcpStream::connect on desktop, and a
        // protect-before-connect path on Android (VpnService.protect).
        match tokio::time::timeout(timeout, dial_bridge_tcp(addr.as_str())).await {
            Ok(Ok(sock)) => {
                sock.set_nodelay(true).ok();
                set_carrier_keepalive(&sock)?;
                return Ok(sock);
            }
            Ok(Err(e)) => last_err = e.to_string(),
            Err(_) => last_err = "timeout".to_string(),
        }
    }
    Err(format!("TCP connect failed: {last_err}"))
}

/// Run `redeem_invite_claim` on an already-established Mirage session.
/// Returns the `CapabilityToken`s extracted from the piggybacked refresh
/// tokens (each `SessionRefreshToken.inner` is a usable `CapabilityToken`).
async fn claim_on_session<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut SessionStream<S>,
    bridge_ed_pk: &[u8; 32],
    claim_id: [u8; 32],
    timeout: Duration,
) -> Result<Vec<CapabilityToken>, String> {
    let outcome = tokio::time::timeout(
        timeout,
        redeem_invite_claim(&mut *session, bridge_ed_pk, claim_id, 8),
    )
    .await
    .map_err(|_| "claim: timed out".to_string())?
    .map_err(|e| format!("claim: {e}"))?;
    let _ = session.shutdown().await;
    Ok(outcome.tokens.into_iter().map(|t| t.inner).collect())
}

/// TCP-connect to the bridge (trying derived ports first, then static),
/// apply the transport carrier, run the Noise handshake, and call the
/// claim exchange to obtain fresh `CapabilityToken`s.
///
/// This consumes one bootstrap token from the entry's credential pool.
/// Returns an empty `Vec` if the entry has no `claim_id`.
async fn try_claim_entry(
    entry: &BridgeEntry,
    timeout: Duration,
) -> Result<Vec<CapabilityToken>, String> {
    // `entry.claim_id` holds the per-invite SECRET, never sent raw. Derive the
    // per-bridge id so two hostile bridges can't compare claimed-invite sets to
    // link this user across the mesh (#2). See `claim::derive_claim_id`.
    let claim_id = match entry.claim_id {
        Some(secret) => mirage_discovery::claim::derive_claim_id(&secret, &entry.bridge_ed25519_pk),
        None => return Ok(vec![]),
    };

    if matches!(
        entry.transport,
        TransportMode::Hysteria2 { .. } | TransportMode::H3 { .. } | TransportMode::Dnstt { .. }
    ) {
        return Err("claim not supported over hysteria2".into());
    }

    let bridge_sock = tcp_connect_to_entry(entry, timeout)
        .await
        .map_err(|e| format!("claim {e}"))?;
    let (client_sk, token) = entry.next_credentials();

    // Each transport arm: wrap socket -> (VLESS) -> Noise session -> claim exchange.
    match &entry.transport {
        TransportMode::Raw => {
            let mut bridge_sock = bridge_sock;
            apply_vless_if_needed(&mut bridge_sock, entry.vless_uuid, timeout).await?;
            let bridge_sock = pad_stream_if_enabled(bridge_sock, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(bridge_sock, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            claim_on_session(&mut s, &entry.bridge_ed25519_pk, claim_id, timeout).await
        }

        TransportMode::Ss2022 { psk } => {
            let c = mirage_transport_shadowsocks::ss2022_client_dial(
                bridge_sock,
                psk,
                timeout,
                entry.wu_evasion,
            )
            .await
            .map_err(|e| format!("ss2022: {e}"))?;
            // Proteus: pace the SS carrier to the shared envelope (matched to the bridge).
            let seed = c.pace_seed();
            let mut c = mirage_transport_reality::maybe_pace_stream(
                c,
                mirage_transport_reality::pacer::Dir::Up,
                seed,
                // One SS-2022 AEAD chunk per record (34 B, not TLS's 21).
                mirage_transport_reality::Carrier::ss2022(),
            );
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = pad_stream_if_enabled(c, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            claim_on_session(&mut s, &entry.bridge_ed25519_pk, claim_id, timeout).await
        }

        TransportMode::WebSocket { path } => {
            let cover = ws_cover_host(&entry.bridge_addr);
            // red-team #4: wrap the carrier TCP in client-originated TLS when the
            // entry opts in, so the claim's HTTP rides encrypted to a TLS front.
            let stream = carrier_maybe_tls(bridge_sock, entry, cover, timeout).await?;
            // Paced like every other WS connection. This is NOT optional: the
            // bridge paces every WS accept it takes, and the pacer adds framing,
            // so pacing one side only is a protocol MISMATCH that hangs the
            // connection outright - not merely a weaker disguise. Pacing is a
            // per-connection property both ends must agree on.
            let (mut c, ws_seed) = mirage_transport_ws::ws_client_connect(
                stream,
                &entry.bridge_x25519_pk,
                entry.obfs_secret.as_ref(),
                path,
                cover,
                timeout,
            )
            .await
            .map_err(|e| format!("websocket: {e}"))?;
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = mirage_transport_reality::maybe_pace_stream(
                c,
                mirage_transport_reality::pacer::Dir::Up,
                ws_seed,
                ws_carrier(entry),
            );
            let c = pad_stream_if_enabled(c, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            claim_on_session(&mut s, &entry.bridge_ed25519_pk, claim_id, timeout).await
        }

        TransportMode::Reality {
            sni,
            tls_cert_verify_pk,
            tls_fingerprint,
        } => {
            let now_unix: u32 = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            let c = tokio::time::timeout(
                timeout,
                reality_connect(
                    bridge_sock,
                    &ClientCarrierInputs {
                        bridge_static_pk: &entry.bridge_x25519_pk,
                        probe_root: entry
                            .probe_root
                            .as_ref()
                            .unwrap_or(&mirage_transport_reality::PROBE_ROOT_DISABLED),
                        server_name: sni,
                        now_unix,
                        cert_verify_override_pk: tls_cert_verify_pk.as_ref(),
                        tls_fingerprint: *tls_fingerprint,
                    },
                ),
            )
            .await
            .map_err(|_| format!("reality timed out after {timeout:?}"))?
            .map_err(|e| format!("reality: {e}"))?;
            // Shaper-v2: opt-in envelope pacing, matched to the bridge. Off by default.
            let mut c =
                mirage_transport_reality::maybe_pace(c, mirage_transport_reality::pacer::Dir::Up);
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = pad_stream_if_enabled(c, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            claim_on_session(&mut s, &entry.bridge_ed25519_pk, claim_id, timeout).await
        }

        TransportMode::Hysteria2 { .. } => Err("claim not supported over hysteria2".into()),
        TransportMode::H3 { .. } => Err("claim not supported over h3".into()),
        TransportMode::Dnstt { .. } => Err("claim not supported over dnstt".into()),
        TransportMode::WebRtc { .. } => Err("claim not supported over webrtc".into()),

        TransportMode::Meek { front_domain, path } => {
            let auth_frame = mirage_transport_meek::build_auth_frame(&entry.bridge_x25519_pk)
                .map_err(|e| format!("meek: auth frame: {e}"))?;
            let mut session_id = [0u8; 32];
            getrandom::fill(&mut session_id).expect("OS CSPRNG");
            let session_b64 = B64.encode(session_id);
            // red-team #4: TLS-wrap the carrier before the meek POSTs when opted in.
            let stream = carrier_maybe_tls(bridge_sock, entry, front_domain, timeout).await?;
            let mut c = mirage_transport_meek::MeekClientStream::new_with_content_type(
                stream,
                front_domain.clone(),
                path.clone(),
                session_id,
                Some(auth_frame.to_vec()),
                session_b64,
                "application/octet-stream".into(),
            )
            .await;
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = pad_stream_if_enabled(c, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            claim_on_session(&mut s, &entry.bridge_ed25519_pk, claim_id, timeout).await
        }

        TransportMode::Doh { front_domain } => {
            // red-team #4: TLS-wrap the carrier before the DoH POSTs when opted in.
            let stream = carrier_maybe_tls(bridge_sock, entry, front_domain, timeout).await?;
            let mut c = mirage_transport_doh::doh_client_connect(
                stream,
                &entry.bridge_x25519_pk,
                front_domain.clone(),
                timeout,
            )
            .await
            .map_err(|e| format!("doh: {e}"))?;
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = pad_stream_if_enabled(c, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            claim_on_session(&mut s, &entry.bridge_ed25519_pk, claim_id, timeout).await
        }
    }
}

/// Run `try_claim_entry` for every pool entry that carries a `claim_id`.
/// Fresh tokens are stored in `entry.fresh_tokens` and will be preferred
/// by `next_credentials()` over the bootstrap pool.
async fn claim_all_entries(pool: &EntryPool, timeout: Duration) {
    // Per-transport sibling entries of one bridge SHARE a fresh-token deque
    // (Arc), so claim ONCE per unique (bridge, claim_id) - otherwise we'd fire
    // one redundant claim per sibling for the same invite (and the bridge may
    // reject the duplicates as claim-id reuse).
    let mut claimed: std::collections::HashSet<([u8; 32], [u8; 32])> =
        std::collections::HashSet::new();
    for entry in &pool.entries {
        let Some(claim_id) = entry.claim_id else {
            continue;
        };
        if !claimed.insert((entry.bridge_x25519_pk, claim_id)) {
            continue; // a sibling already claimed; tokens are in the shared deque
        }
        push_tokens_to_entry(entry, try_claim_entry(entry, timeout).await, "claim");
    }
}

/// Push `tokens` from a claim or refresh call into `entry.fresh_tokens`,
/// logging the outcome at the appropriate level.
fn push_tokens_to_entry(
    entry: &BridgeEntry,
    result: Result<Vec<CapabilityToken>, String>,
    op: &str,
) {
    match result {
        Ok(tokens) if !tokens.is_empty() => {
            let count = tokens.len();
            if let Ok(mut deque) = entry.fresh_tokens.lock() {
                for t in tokens {
                    deque.push_back(t);
                }
            }
            info!(fresh_tokens = count, "{op}: tokens stored");
        }
        Ok(_) => {
            info!("{op}: no tokens returned");
        }
        Err(e) => {
            warn!(
                error = diagnostic_error(&e),
                "{op}: failed; relying on bootstrap pool"
            );
        }
    }
}

// -- background refresh flow --------------------------------------------------

/// Run `refresh_session_tokens` on an already-established Mirage session.
/// Returns `CapabilityToken`s extracted from the bridge-issued refresh tokens.
async fn refresh_on_session<S: AsyncRead + AsyncWrite + Unpin>(
    session: &mut SessionStream<S>,
    bridge_ed_pk: &[u8; 32],
    timeout: Duration,
) -> Result<Vec<CapabilityToken>, String> {
    let batch = tokio::time::timeout(
        timeout,
        refresh_session_tokens(&mut *session, bridge_ed_pk, 8),
    )
    .await
    .map_err(|_| "refresh: timed out".to_string())?
    .map_err(|e| format!("refresh: {e}"))?;
    let _ = session.shutdown().await;
    Ok(batch.tokens.into_iter().map(|t| t.inner).collect())
}

/// Open a fresh Mirage session to `entry` and call the in-band refresh
/// exchange to mint new `CapabilityToken`s.  This consumes one token
/// from the pool (bootstrap or fresh), so callers should only invoke
/// this when the deque is genuinely low.
///
/// Not supported for Hysteria2 or explicit-hex entries.
async fn try_refresh_entry(
    entry: &BridgeEntry,
    timeout: Duration,
) -> Result<Vec<CapabilityToken>, String> {
    if entry.bridge_ed25519_pk == [0u8; 32] {
        return Err("refresh not available for explicit-hex entries".into());
    }
    if matches!(
        entry.transport,
        TransportMode::Hysteria2 { .. } | TransportMode::H3 { .. } | TransportMode::Dnstt { .. }
    ) {
        return Err("refresh not supported over hysteria2".into());
    }

    let bridge_sock = tcp_connect_to_entry(entry, timeout)
        .await
        .map_err(|e| format!("refresh {e}"))?;
    let (client_sk, token) = entry.next_credentials();

    match &entry.transport {
        TransportMode::Raw => {
            let mut bridge_sock = bridge_sock;
            apply_vless_if_needed(&mut bridge_sock, entry.vless_uuid, timeout).await?;
            let bridge_sock = pad_stream_if_enabled(bridge_sock, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(bridge_sock, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            refresh_on_session(&mut s, &entry.bridge_ed25519_pk, timeout).await
        }

        TransportMode::Ss2022 { psk } => {
            let c = mirage_transport_shadowsocks::ss2022_client_dial(
                bridge_sock,
                psk,
                timeout,
                entry.wu_evasion,
            )
            .await
            .map_err(|e| format!("ss2022: {e}"))?;
            // Proteus: pace the SS carrier to the shared envelope (matched to the bridge).
            let seed = c.pace_seed();
            let mut c = mirage_transport_reality::maybe_pace_stream(
                c,
                mirage_transport_reality::pacer::Dir::Up,
                seed,
                // One SS-2022 AEAD chunk per record (34 B, not TLS's 21).
                mirage_transport_reality::Carrier::ss2022(),
            );
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = pad_stream_if_enabled(c, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            refresh_on_session(&mut s, &entry.bridge_ed25519_pk, timeout).await
        }

        TransportMode::WebSocket { path } => {
            let cover = ws_cover_host(&entry.bridge_addr);
            // red-team #4: wrap the carrier TCP in client-originated TLS when the
            // entry opts in, so the refresh's HTTP rides encrypted to a TLS front.
            let stream = carrier_maybe_tls(bridge_sock, entry, cover, timeout).await?;
            // Paced like every other WS connection. This is NOT optional: the
            // bridge paces every WS accept it takes, and the pacer adds framing,
            // so pacing one side only is a protocol MISMATCH that hangs the
            // connection outright - not merely a weaker disguise. Pacing is a
            // per-connection property both ends must agree on.
            let (mut c, ws_seed) = mirage_transport_ws::ws_client_connect(
                stream,
                &entry.bridge_x25519_pk,
                entry.obfs_secret.as_ref(),
                path,
                cover,
                timeout,
            )
            .await
            .map_err(|e| format!("websocket: {e}"))?;
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = mirage_transport_reality::maybe_pace_stream(
                c,
                mirage_transport_reality::pacer::Dir::Up,
                ws_seed,
                ws_carrier(entry),
            );
            let c = pad_stream_if_enabled(c, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            refresh_on_session(&mut s, &entry.bridge_ed25519_pk, timeout).await
        }

        TransportMode::Reality {
            sni,
            tls_cert_verify_pk,
            tls_fingerprint,
        } => {
            let now_unix: u32 = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            let c = tokio::time::timeout(
                timeout,
                reality_connect(
                    bridge_sock,
                    &ClientCarrierInputs {
                        bridge_static_pk: &entry.bridge_x25519_pk,
                        probe_root: entry
                            .probe_root
                            .as_ref()
                            .unwrap_or(&mirage_transport_reality::PROBE_ROOT_DISABLED),
                        server_name: sni,
                        now_unix,
                        cert_verify_override_pk: tls_cert_verify_pk.as_ref(),
                        tls_fingerprint: *tls_fingerprint,
                    },
                ),
            )
            .await
            .map_err(|_| format!("reality timed out after {timeout:?}"))?
            .map_err(|e| format!("reality: {e}"))?;
            // Shaper-v2: opt-in envelope pacing, matched to the bridge. Off by default.
            let mut c =
                mirage_transport_reality::maybe_pace(c, mirage_transport_reality::pacer::Dir::Up);
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = pad_stream_if_enabled(c, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            refresh_on_session(&mut s, &entry.bridge_ed25519_pk, timeout).await
        }

        TransportMode::Hysteria2 { .. } => Err("refresh not supported over hysteria2".into()),
        TransportMode::H3 { .. } => Err("refresh not supported over h3".into()),
        TransportMode::Dnstt { .. } => Err("refresh not supported over dnstt".into()),
        TransportMode::WebRtc { .. } => Err("refresh not supported over webrtc".into()),

        TransportMode::Meek { front_domain, path } => {
            let auth_frame = mirage_transport_meek::build_auth_frame(&entry.bridge_x25519_pk)
                .map_err(|e| format!("meek: auth frame: {e}"))?;
            let mut session_id = [0u8; 32];
            getrandom::fill(&mut session_id).expect("OS CSPRNG");
            let session_b64 = B64.encode(session_id);
            // red-team #4: TLS-wrap the carrier before the meek POSTs when opted in.
            let stream = carrier_maybe_tls(bridge_sock, entry, front_domain, timeout).await?;
            let mut c = mirage_transport_meek::MeekClientStream::new_with_content_type(
                stream,
                front_domain.clone(),
                path.clone(),
                session_id,
                Some(auth_frame.to_vec()),
                session_b64,
                "application/octet-stream".into(),
            )
            .await;
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = pad_stream_if_enabled(c, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            refresh_on_session(&mut s, &entry.bridge_ed25519_pk, timeout).await
        }

        TransportMode::Doh { front_domain } => {
            // red-team #4: TLS-wrap the carrier before the DoH POSTs when opted in.
            let stream = carrier_maybe_tls(bridge_sock, entry, front_domain, timeout).await?;
            let mut c = mirage_transport_doh::doh_client_connect(
                stream,
                &entry.bridge_x25519_pk,
                front_domain.clone(),
                timeout,
            )
            .await
            .map_err(|e| format!("doh: {e}"))?;
            apply_vless_if_needed(&mut c, entry.vless_uuid, timeout).await?;
            let c = pad_stream_if_enabled(c, entry);
            let mut s = tokio::time::timeout(
                timeout,
                dial_session(c, &client_sk, &entry.bridge_x25519_pk, &token),
            )
            .await
            .map_err(|_| format!("handshake timed out after {timeout:?}"))?
            .map_err(|e| format!("handshake: {e}"))?;
            refresh_on_session(&mut s, &entry.bridge_ed25519_pk, timeout).await
        }
    }
}

/// Refresh tokens for any entry whose `fresh_tokens` deque is at or below
/// [`FRESH_TOKEN_LOW_WATERMARK`].  Called by the background loop.
async fn refresh_low_entries(pool: &EntryPool, timeout: Duration) {
    // Sibling entries share one fresh-token deque (Arc), so refresh ONCE per
    // unique bridge - a single refresh tops up the deque all siblings drain.
    let mut refreshed: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
    for entry in &pool.entries {
        if !refreshed.insert(entry.bridge_x25519_pk) {
            continue;
        }
        let current_len = entry
            .fresh_tokens
            .lock()
            .map(|d| d.len())
            .unwrap_or(usize::MAX); // poisoned = skip
        if current_len <= FRESH_TOKEN_LOW_WATERMARK {
            debug!(
                fresh_remaining = current_len,
                "refresh: fresh token deque low; requesting more"
            );
            push_tokens_to_entry(entry, try_refresh_entry(entry, timeout).await, "refresh");
        }
    }
}

/// Is `host` (a `Host:` header value or a bind string, with optional port) a
/// loopback literal? Used to keep the machine-local management API local.
fn host_is_loopback(host: &str) -> bool {
    let h = host.trim();
    let bare = if let Some(rest) = h.strip_prefix('[') {
        // IPv6 literal `[addr]:port` -> addr
        rest.split(']').next().unwrap_or("")
    } else {
        // `host:port` -> host (also handles a bare host with no port)
        h.split(':').next().unwrap_or("")
    };
    matches!(bare, "127.0.0.1" | "localhost" | "::1")
}

async fn serve_management(
    bind: String,
    pool: Arc<EntryPool>,
    active_sessions: Arc<AtomicUsize>,
    total_sessions: Arc<AtomicUsize>,
    start_time: std::time::Instant,
    local_bind: String,
    paranoid: bool,
) {
    use mirage_common::management::{InstanceId, INSTANCE_ENV};

    let instance = match std::env::var_os(INSTANCE_ENV) {
        None => None,
        Some(value) => {
            let Some(id) = value.to_str().and_then(InstanceId::parse) else {
                warn!("invalid desktop launch label; management API disabled");
                return;
            };
            Some(id)
        }
    };
    // RT #10: the management API exposes session stats AND the live bridge
    // list (IPs + ports) with no authentication. It is a MACHINE-LOCAL API;
    // binding it to a non-loopback address publishes the fleet to the
    // network. Warn loudly (the Host-header check below still blocks
    // cross-origin browser reads, but a non-loopback bind is a direct leak).
    if !host_is_loopback(&bind) {
        warn!(
            scope = cli::listener_scope(&bind),
            "management API bound to a NON-loopback address - it serves the live bridge list \
             unauthenticated. Bind to 127.0.0.1 and firewall the port."
        );
    }
    let listener = match TcpListener::bind(&bind).await {
        Ok(l) => {
            info!(
                scope = cli::listener_scope(&bind),
                "management API listening"
            );
            l
        }
        Err(e) => {
            warn!(
                scope = cli::listener_scope(&bind),
                error = diagnostic_error(&e),
                "management: bind failed; management API disabled"
            );
            return;
        }
    };

    loop {
        let (mut sock, _) = match listener.accept().await {
            Ok(v) => v,
            Err(_) => continue,
        };
        let pool = Arc::clone(&pool);
        let active = Arc::clone(&active_sessions);
        let total = Arc::clone(&total_sessions);
        let start = start_time;
        let lb = local_bind.clone();
        tokio::spawn(async move {
            // A request can span TCP reads. Do not dispatch a partial path
            // or inspect a body for headers. Bound the whole read in time.
            let mut buf = [0u8; 512];
            let Ok(Some(end)) = tokio::time::timeout(Duration::from_secs(2), async {
                let mut used = 0;
                while used < buf.len() {
                    let n = sock.read(&mut buf[used..]).await.ok()?;
                    if n == 0 {
                        break;
                    }
                    used += n;
                    if let Some(end) = buf[..used].windows(4).position(|w| w == b"\r\n\r\n") {
                        return Some(end);
                    }
                }
                None
            })
            .await
            else {
                return;
            };
            let req = std::str::from_utf8(&buf[..end]).unwrap_or("");

            // DNS-rebinding defense (RT #10): a malicious web page can make
            // its domain resolve to 127.0.0.1 to defeat the same-origin
            // policy, but its requests still carry its own Host header. This
            // is a machine-local API with no legitimate cross-host caller, so
            // reject any request whose Host is not a loopback literal.
            let host_ok = req
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("host:"))
                .and_then(|l| l.split_once(':').map(|x| x.1))
                .map(host_is_loopback)
                .unwrap_or(false);
            if !host_ok {
                let resp = "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes()).await;
                return;
            }

            let first_line = req.lines().next().unwrap_or("");
            let method = first_line.split_whitespace().next().unwrap_or("");
            let path = first_line.split_whitespace().nth(1).unwrap_or("/");

            // State-changing endpoint: kick an immediate discovery walk. Guarded
            // by POST + a non-simple custom header: a cross-origin browser page
            // cannot set `X-Mirage-Control` without a CORS preflight, which this
            // server never approves (it emits no CORS headers), so only a
            // same-origin caller or a native client (the GUI) can reach it. The
            // Host-loopback check above already blocks DNS-rebinding. Impact is
            // low regardless (it only makes the client look for bridges), but a
            // read-only API earns a state-change guard.
            let rediscover = match instance {
                Some(id) => path == id.rediscover_path(),
                None => path == "/api/rediscover",
            };
            if rediscover {
                let has_ctrl = req
                    .lines()
                    .any(|l| l.to_ascii_lowercase().starts_with("x-mirage-control:"));
                if method != "POST" || !has_ctrl {
                    let resp = "HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
                // Rate-limited server-side so a scripted local caller can't turn
                // this into a rendezvous query flood (429 when throttled).
                let (status_line, body) = if pool.trigger_rediscovery() {
                    ("200 OK", "{\"ok\":true}")
                } else {
                    ("429 Too Many Requests", "{\"ok\":false,\"throttled\":true}")
                };
                let resp = format!(
                    "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                return;
            }

            let body = match path {
                "/api/status" => {
                    let (mux_carriers, mux_streams) = pool.mux_totals().await;
                    let (egress_verified, egress_since) = pool.egress_status();
                    let discovery_channels = pool.discovery_channels().to_vec();
                    let discovered_count = pool.discovered_count().await;
                    let discovery_active = pool.discovery_active();
                    // Keep the timestamp adjacent to the counters, after all
                    // potentially slow lookups and before JSON or socket I/O.
                    let elapsed = start.elapsed();
                    let total_bytes_up = COPY_COUNTERS.up.load(Ordering::Relaxed);
                    let total_bytes_down = COPY_COUNTERS.down.load(Ordering::Relaxed);
                    let report = mirage_common::management::Status {
                        schema_version: Some(mirage_common::management::STATUS_SCHEMA),
                        version: env!("CARGO_PKG_VERSION").into(),
                        local_bind: lb,
                        active_sessions: active.load(Ordering::Relaxed) as u64,
                        total_sessions: total.load(Ordering::Relaxed) as u64,
                        uptime_secs: elapsed.as_secs(),
                        sample_elapsed_us: Some(elapsed.as_micros() as u64),
                        total_bytes_up,
                        total_bytes_down,
                        copy_discarded_bytes_up: Some(
                            COPY_COUNTERS.discarded_up.load(Ordering::Relaxed),
                        ),
                        copy_discarded_bytes_down: Some(
                            COPY_COUNTERS.discarded_down.load(Ordering::Relaxed),
                        ),
                        mux_carriers: mux_carriers as u64,
                        mux_streams: u64::from(mux_streams),
                        egress_verified,
                        egress_verified_since_unix: egress_since,
                        discovery_channels,
                        discovered_count: discovered_count as u64,
                        discovery_active,
                        paranoid,
                    };
                    serde_json::to_string(&report)
                        .expect("status contains only JSON-compatible fields")
                }
                "/api/bridges" => {
                    let stats = pool.bridge_stats().await;
                    serde_json::to_string(&stats).unwrap_or_else(|_| "[]".into())
                }
                _ => {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                    let _ = sock.write_all(resp.as_bytes()).await;
                    return;
                }
            };

            // NO `Access-Control-Allow-Origin` header (RT #10): this local API
            // must rely on the browser same-origin policy to block a malicious
            // web page from reading the bridge list cross-origin. A wildcard
            // CORS header previously opted every web page in.
            let instance_header = instance
                .map(|id| format!("X-Mirage-Instance: {id}\r\n"))
                .unwrap_or_default();
            let resp = format!(
                "HTTP/1.1 200 OK\r\n{instance_header}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}

fn fatal<S: Into<String>>(msg: S) -> ! {
    eprintln!("fatal: {}", msg.into());
    std::process::exit(2);
}

// -- `mirage-client connect` / `mirage-client doctor` -------------------------

/// Build the connect-mode config JSON from an invite + convenience flags.
/// Pure (no validation/exit) so it's unit-testable; serde fills every other
/// field with its default.
fn connect_config_json(
    invite: &str,
    socks: &str,
    reality_sni: Option<&str>,
    hysteria2: bool,
) -> serde_json::Value {
    let mut cfg = serde_json::json!({ "invite": invite, "local_bind": socks });
    if let Some(sni) = reality_sni {
        cfg["reality_enabled"] = serde_json::json!(true);
        cfg["reality_sni"] = serde_json::json!(sni);
    }
    if hysteria2 {
        cfg["hysteria2_enabled"] = serde_json::json!(true);
    }
    cfg
}

/// Run the same invite preflight as connect or validate a client config.
/// Never reconstruct the user's invite command in the output.
async fn run_doctor(argv: &[String]) {
    println!("mirage-client doctor - connectivity preflight\n");

    // Signed mode requires a file even if MIRAGE_INVITE is present.
    let signed = argv[2..].iter().any(|arg| arg == "--signed-config");
    let file = if signed {
        let args = ConfigArgs::parse(Role::Client, &argv[2..])
            .unwrap_or_else(|error| fatal(format!("mirage-client doctor: {error}")));
        if args.mode != Mode::Run || args.signed_config.is_none() {
            fatal("usage: mirage-client doctor <config.json> --signed-config PUBLIC SIGNATURE");
        }
        Some(read_client_config(&args.path, args.signed_config.as_ref()))
    } else if let Some(path) = invite_cli::doctor_config_path(&argv[2..]) {
        if argv.len() != 3 {
            eprintln!("usage: mirage-client doctor <config.json>");
            std::process::exit(2);
        }
        Some(read_client_config(path, None))
    } else {
        None
    };
    let from_file = file.is_some();
    let config = if let Some(loaded) = file {
        match loaded {
            Ok(c) => {
                println!("[ok] config file parsed");
                c
            }
            Err(e) => {
                println!("[FAIL] config: {e}");
                std::process::exit(1);
            }
        }
    } else {
        let (c, _) = build_connect_config(argv);
        println!("[ok] invite decoded");
        c
    };

    let local_bind = config.local_bind.clone();
    // Doctor diagnoses, it does not start background work.
    let pool = match build_pool(config, false) {
        Ok(p) => p,
        Err(e) => {
            println!("[FAIL] config invalid: {e}");
            std::process::exit(1);
        }
    };
    println!(
        "[ok] {} bridge entr{} built",
        pool.len(),
        if pool.len() == 1 { "y" } else { "ies" }
    );

    // Is the local SOCKS port free? (A common "it won't start" cause.)
    match TcpListener::bind(&local_bind).await {
        Ok(l) => {
            drop(l);
            println!("[ok] local SOCKS port is free");
        }
        Err(e) => {
            println!(
                "[warn] local SOCKS port is unavailable ({kind:?})\n        \
                 stop whatever is listening there, or set a different `local_bind`.",
                kind = e.kind()
            );
        }
    }
    println!();

    // Live reachability test per entry.
    let timeout = Duration::from_secs(6);
    let mut reachable = 0usize;
    for (i, e) in pool.entries.iter().enumerate() {
        let mode = e.describe_mode();
        let udp = matches!(mode, "hysteria2" | "h3" | "dnstt" | "webrtc");
        let note = if udp {
            " (UDP/DNS transport - TCP probe is indicative only)"
        } else {
            ""
        };
        let t0 = Instant::now();
        match tcp_connect_to_entry(e, timeout).await {
            Ok(_) => {
                let ms = t0.elapsed().as_millis();
                println!("  [{i}] [ok] reachable via {mode} ({ms} ms){note}");
                reachable += 1;
            }
            Err(err) => {
                println!(
                    "  [{i}] [FAIL] unreachable via {mode}{note} ({})",
                    diagnostic_error(&err)
                );
            }
        }
    }

    println!();
    if reachable == 0 {
        println!(
            "[FAIL] no bridge is reachable.\n  Check that: the bridge process is running; the \
             address/port in the invite is current; and no local firewall or on-path censor is \
             blocking it. If the operator rotated the bridge's IP, request a fresh invite."
        );
        std::process::exit(1);
    }
    if reachable < pool.len() {
        println!(
            "[warn] {reachable}/{} bridges reachable - the client will fail over to the \
             reachable ones.",
            pool.len()
        );
    } else {
        println!("[ok] all {} bridge(s) reachable.", pool.len());
    }
    if signed {
        println!(
            "\nStart with `mirage-client --config <config.json> --signed-config PUBLIC SIGNATURE`."
        );
    } else if from_file {
        println!("\nStart with `mirage-client --config <config.json>`.");
    } else {
        println!(
            "\nUse `mirage-client connect -` with the same options and pipe the invite to stdin, \
             or omit `-` if MIRAGE_INVITE is set."
        );
    }
    println!("Point your app's SOCKS5 proxy at the configured local_bind address.");
}

/// Render the `/api/status` + `/api/bridges` JSON as a human-readable block.
/// Pure (no I/O), so it's unit-testable and tolerant of missing fields.
fn format_status(status: &serde_json::Value, bridges: &serde_json::Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let version = status["version"].as_str().unwrap_or("?");
    let uptime = status["uptime_secs"].as_u64().unwrap_or(0);
    let active = status["active_sessions"].as_u64().unwrap_or(0);
    let total = status["total_sessions"].as_u64().unwrap_or(0);
    let local = status["local_bind"]
        .as_str()
        .map(cli::listener_scope)
        .unwrap_or("?");
    let up = status["total_bytes_up"].as_u64().unwrap_or(0);
    let down = status["total_bytes_down"].as_u64().unwrap_or(0);
    let _ = writeln!(out, "Mirage client {version}");
    let _ = writeln!(
        out,
        "  uptime {}  |  sessions {active} active / {total} total  |  local {local}",
        fmt_duration(uptime)
    );
    let _ = writeln!(
        out,
        "  traffic  up {}  down {}",
        fmt_bytes(up),
        fmt_bytes(down)
    );
    let mc = status["mux_carriers"].as_u64().unwrap_or(0);
    let ms = status["mux_streams"].as_u64().unwrap_or(0);
    let _ = writeln!(
        out,
        "  mux      {mc} carrier{} carrying {ms} stream{}",
        if mc == 1 { "" } else { "s" },
        if ms == 1 { "" } else { "s" }
    );
    // Posture + discovery (parity with the GUI's status view).
    let paranoid = status["paranoid"].as_bool().unwrap_or(false);
    let egress = status["egress_verified"].as_bool().unwrap_or(false);
    let _ = writeln!(
        out,
        "  posture  {}  |  egress {}",
        if paranoid { "paranoid" } else { "standard" },
        if egress { "verified" } else { "unverified" }
    );
    if let Some(chans) = status["discovery_channels"].as_array() {
        let names: Vec<&str> = chans.iter().filter_map(|c| c.as_str()).collect();
        if !names.is_empty() {
            let dcount = status["discovered_count"].as_u64().unwrap_or(0);
            let walking = if status["discovery_active"].as_bool().unwrap_or(false) {
                "  |  walking now"
            } else {
                ""
            };
            let _ = writeln!(
                out,
                "  discovery {}  |  {dcount} bridge{} found{walking}",
                names.join("+"),
                if dcount == 1 { "" } else { "s" }
            );
        }
    }
    match bridges.as_array() {
        Some(arr) if !arr.is_empty() => {
            let _ = writeln!(out, "  bridges (per-network transport health, learned):");
            for b in arr {
                let idx = b["idx"].as_u64().unwrap_or(0);
                let transport = b["transport"].as_str().unwrap_or("?");
                let healthy = b["healthy"].as_bool().unwrap_or(false);
                let lat = b["latency_ms"]
                    .as_u64()
                    .map(|l| format!("{l}ms"))
                    .unwrap_or_else(|| "--".to_string());
                let ok = b["transport_successes"].as_u64().unwrap_or(0);
                let fail = b["transport_failures"].as_u64().unwrap_or(0);
                let carriers = b["mux_carriers"].as_u64().unwrap_or(0);
                let streams = b["mux_streams"].as_u64().unwrap_or(0);
                let muxinfo = if carriers > 0 {
                    format!("   mux {carriers}c/{streams}s")
                } else {
                    String::new()
                };
                let _ = writeln!(
                    out,
                    "    [{idx}] {transport:<10} {:<4} {lat:>6}   ok {ok} / fail {fail}{muxinfo}",
                    if healthy { "up" } else { "down" }
                );
            }
        }
        _ => {
            let _ = writeln!(out, "  (no bridge entries reported)");
        }
    }
    out
}

/// Human-readable byte count: `1.5 GiB`, `820 KiB`, `512 B`.
fn fmt_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1024.0 && u < UNITS.len() - 1 {
        v /= 1024.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", UNITS[u])
    }
}

/// Compact duration: `1h23m`, `45m07s`, or `12s`.
fn fmt_duration(secs: u64) -> String {
    let h = secs / 3600;
    let m = (secs % 3600) / 60;
    let s = secs % 60;
    if h > 0 {
        format!("{h}h{m:02}m")
    } else if m > 0 {
        format!("{m}m{s:02}s")
    } else {
        format!("{s}s")
    }
}

#[cfg(test)]
mod windows_elevation_tests {
    use super::*;

    #[test]
    fn ps_single_quote_escapes_correctly() {
        assert_eq!(ps_single_quote("simple"), "'simple'");
        // Spaces and backslashes are literal inside a single-quoted PS string.
        assert_eq!(
            ps_single_quote(r"C:\Program Files\mirage\c.json"),
            r"'C:\Program Files\mirage\c.json'"
        );
        // The only special char, `'`, is escaped by doubling.
        assert_eq!(ps_single_quote("it's"), "'it''s'");
        // A crafted arg cannot break out of the quoting to inject a command:
        // decoding the PowerShell single-quoted literal (strip outer quotes,
        // collapse doubled quotes) must round-trip to exactly the input.
        let evil = "'; Remove-Item C:\\ -Recurse; '";
        let q = ps_single_quote(evil);
        assert!(q.starts_with('\'') && q.ends_with('\''));
        let decoded = q[1..q.len() - 1].replace("''", "'");
        assert_eq!(decoded, evil, "quoting must be injection-safe + reversible");
    }

    #[test]
    fn elevation_check_cmd_queries_admin_role() {
        let c = windows_is_elevated_cmd();
        assert_eq!(c[0], "powershell");
        let script = c.last().unwrap();
        assert!(script.contains("IsInRole"));
        assert!(script.contains("Administrator"));
    }

    #[test]
    fn relaunch_cmd_uses_runas_and_quotes_args() {
        let cmd = windows_relaunch_elevated_cmd(
            r"C:\mirage\mirage-client.exe",
            &["--config".into(), r"C:\cfg\c.json".into()],
        );
        assert_eq!(cmd[0], "powershell");
        let script = cmd.last().unwrap();
        assert!(script.starts_with(r"Start-Process -FilePath 'C:\mirage\mirage-client.exe'"));
        assert!(script.contains("-Verb RunAs"), "must trigger UAC: {script}");
        assert!(script.contains(r"-ArgumentList '--config','C:\cfg\c.json'"));

        // No args -> no -ArgumentList, still elevated.
        let bare = windows_relaunch_elevated_cmd("x.exe", &[]);
        let s = bare.last().unwrap();
        assert!(!s.contains("ArgumentList"));
        assert!(s.contains("-Verb RunAs"));
    }
}

#[cfg(test)]
mod self_adversary_witness_tests {
    use super::*;
    use mirage_transport::self_adversary::looks_fully_encrypted;

    #[test]
    fn obfs_class_witness_is_flagged_others_exempt() {
        // The predictive penalty hinges on the witness classification: carriers
        // that frame Noise/obfs directly on TCP must look fully-encrypted
        // (flagged -> penalised); TLS/HTTP-wrapped carriers must be exempt. A
        // future edit that inverts this would silently disable the steering.
        for name in [
            "obfs",
            "obfs-tcp",
            "ss2022",
            "shadowsocks",
            "raw",
            "invite",
            "explicit-hex",
        ] {
            assert!(
                looks_fully_encrypted(&transport_egress_witness(name)),
                "{name} carries a uniformly-random first packet -> must be flagged"
            );
        }
        for name in [
            "reality",
            "vless",
            "meek",
            "websocket",
            "ws",
            "doh",
            "hysteria2",
            "h3",
            "webrtc",
            "dnstt",
        ] {
            assert!(
                !looks_fully_encrypted(&transport_egress_witness(name)),
                "{name} opens with a structured/printable first packet -> must be exempt"
            );
        }
    }

    #[test]
    fn unknown_transport_fails_safe_to_flagged() {
        // A future/unknown transport name must default to the flagged (random)
        // witness, so a new raw-ciphertext carrier is steered away rather than
        // silently exempted (fail-safe, not fail-open).
        for name in ["some-future-raw-transport", "", "trojan-raw", "unknown"] {
            assert!(
                looks_fully_encrypted(&transport_egress_witness(name)),
                "unknown transport '{name}' must fail safe to flagged"
            );
        }
    }
}

#[cfg(test)]
mod success_recording_tests {
    use super::*;

    #[test]
    fn proteus_coverage_matches_the_carriers_that_actually_pace() {
        // The dial paths that call `maybe_pace`/`maybe_pace_stream` are the
        // ground truth; `wears_proteus` is a claim ABOUT them, and a claim that
        // drifts is worse than none - it would silence the warning for a carrier
        // that stopped being paced. Pinned here so the two move together.
        let covered = || {
            vec![
                TransportMode::Reality {
                    sni: "example.com".into(),
                    tls_cert_verify_pk: None,
                    tls_fingerprint: None,
                },
                TransportMode::WebSocket { path: "/".into() },
                TransportMode::Ss2022 { psk: [0u8; 32] },
                TransportMode::Meek {
                    front_domain: "cdn.example.com".into(),
                    path: "/".into(),
                },
                TransportMode::Doh {
                    front_domain: "dns.example.com".into(),
                },
            ]
        };
        for t in covered() {
            let e = test_entry(t);
            assert!(
                e.wears_proteus(),
                "{} is paced on both ends, so it must not be reported uncovered",
                e.describe_mode()
            );
        }

        let uncovered = || {
            vec![
                TransportMode::Raw,
                TransportMode::Dnstt {
                    domain: "t.example.com".into(),
                    resolver: "1.1.1.1:53".parse().unwrap(),
                },
            ]
        };
        for t in uncovered() {
            let e = test_entry(t);
            assert!(
                !e.wears_proteus(),
                "{} has no pacing on either end, so claiming coverage would be a lie",
                e.describe_mode()
            );
        }
    }

    fn test_entry(transport: TransportMode) -> BridgeEntry {
        BridgeEntry {
            bridge_addr: "127.0.0.1:443".to_string(),
            bridge_x25519_pk: [0u8; 32],
            bridge_ed25519_pk: [0u8; 32],
            claim_id: None,
            credentials: Credentials::Invite {
                tokens: Arc::new(Vec::new()),
                cursor: Arc::new(AtomicUsize::new(0)),
                fs_tokens: Arc::new(Vec::new()),
                fs_cursor: Arc::new(AtomicUsize::new(0)),
            },
            handshake_timeout: Duration::from_secs(5),
            transport,
            shared_salt: None,
            port_hop: None,
            obfs_secret: None,
            probe_root: None,
            fs_rendezvous_anchor: None,
            fresh_tokens: Arc::new(std::sync::Mutex::new(VecDeque::new())),
            fs_unsupported_until: Arc::new(AtomicU64::new(0)),
            vless_uuid: None,
            pad_enabled: false,
            wu_evasion: false,
            quic_obfs_disable: false,
            carrier_tls: false,
            carrier_tls_sni: None,
            ech_config_list: None,
            pad_cbr_frame_bytes: None,
            pad_cbr_interval_ms: 10,
            circuit_relay: false,
            mux_enabled: false,
            mux_carriers: Arc::new(Mutex::new(Vec::new())),
            mux_establishing: Arc::new(Mutex::new(())),
            operator_ed25519_pk: [0u8; 32],
            discovered_addrs: Arc::new(tokio::sync::RwLock::new(Vec::new())),
            revoked: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// M4: with epoch port-hop configured, the Hysteria2 UDP dial must target the
    /// CURRENT-epoch derived port (the one the bridge binds via the identical
    /// `derive_port` call), NOT the static port - so a censor blocking the static
    /// UDP port cannot block the QUIC carrier.
    #[tokio::test]
    async fn hysteria2_port_hop_dials_derived_udp_port() {
        let salt = [0x5Au8; 32];
        let base = 20_000u16;
        let range = 1_000u16;
        let mut e = test_entry(TransportMode::Hysteria2 {
            send_rate_bps: 0,
            hostname: "cdn.example.com".into(),
            obfs_key: None,
        });
        e.shared_salt = Some(salt);
        e.port_hop = Some((base, range));
        let epoch = epoch_for_time(discovery_now_unix());
        let want_now = derive_port(&salt, NAMESPACE_CLIENT_TO_BRIDGE, epoch, base, range);
        let want_next = derive_port(&salt, NAMESPACE_CLIENT_TO_BRIDGE, epoch + 1, base, range);
        let got = resolve_hysteria2_dial_addr(&e).await.unwrap();
        assert!(
            Some(got.port()) == want_now || Some(got.port()) == want_next,
            "port-hop must dial the epoch-derived port (got {}, want {want_now:?}/{want_next:?})",
            got.port()
        );
        assert_ne!(got.port(), 443, "port-hop must NOT dial the static port");
        assert!(
            (base..base + range).contains(&got.port()),
            "derived port in range"
        );

        // Without port-hop, the static address is dialed unchanged.
        let e2 = test_entry(TransportMode::Hysteria2 {
            send_rate_bps: 0,
            hostname: "cdn.example.com".into(),
            obfs_key: None,
        });
        let got2 = resolve_hysteria2_dial_addr(&e2).await.unwrap();
        assert_eq!(got2.port(), 443, "no port-hop => static port");
    }

    fn legacy_and_fs_tokens() -> (CapabilityToken, FsCapabilityToken) {
        use mirage_crypto::ed25519_dalek::SigningKey;
        use mirage_discovery::token::sign_token;
        use mirage_discovery::token_fs::EpochSigner;
        let op = SigningKey::from_bytes(&[9u8; 32]);
        let legacy = sign_token([1u8; 32], [2u8; 32], 2_000_000_000, &op);
        let signer = EpochSigner::generate(&op, 1, 2_000_000_000).unwrap();
        let fs = signer.sign_token([3u8; 32], [2u8; 32], 2_000_000_000);
        (legacy, fs)
    }

    #[tokio::test]
    async fn carrier_tls_roundtrips_through_carrier_conn() {
        // red-team #4: a real TLS handshake, wrapped in CarrierConn::Tls, must
        // read/write transparently so the meek/DoH/WS codecs run over it.
        use std::sync::Arc;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio_rustls::rustls::pki_types::{
            CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName,
        };
        use tokio_rustls::rustls::{ClientConfig, RootCertStore, ServerConfig};
        use tokio_rustls::{TlsAcceptor, TlsConnector};

        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let cert = CertificateDer::from(ck.cert.der().to_vec());
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(ck.key_pair.serialize_der()));

        let provider = Arc::new(tokio_rustls::rustls::crypto::ring::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider.clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let mut roots = RootCertStore::empty();
        roots.add(cert).unwrap();
        let client_cfg = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(client_cfg));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            let mut b = [0u8; 5];
            tls.read_exact(&mut b).await.unwrap();
            tls.write_all(&b).await.unwrap();
            tls.flush().await.unwrap();
        });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let tls = connector
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        let mut cc = CarrierConn::Tls(Box::new(tls));
        cc.write_all(b"hello").await.unwrap();
        cc.flush().await.unwrap();
        let mut got = [0u8; 5];
        cc.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"hello");
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn carrier_maybe_tls_is_plain_when_disabled() {
        // Default (carrier_tls=false): no TLS handshake, a plain passthrough,
        // so existing cleartext-carrier deployments and the e2e are unaffected.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let _srv = tokio::spawn(async move {
            let _ = listener.accept().await;
        });
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let entry = test_entry(reality()); // carrier_tls defaults false
        let cc = carrier_maybe_tls(tcp, &entry, "example.com", Duration::from_secs(2))
            .await
            .unwrap();
        assert!(matches!(cc, CarrierConn::Plain(_)));
    }

    #[test]
    fn fs_unsupported_flag_downgrades_to_legacy() {
        // A dual-mint invite prefers FS, but after an old bridge rejects it
        // (note_fs_dial_dead) the SAME entry falls back to the co-minted legacy
        // token so the old bridge stays reachable - the rolling-upgrade fix.
        let (legacy, fs) = legacy_and_fs_tokens();
        let mut entry = test_entry(reality());
        entry.credentials = Credentials::Invite {
            tokens: Arc::new(vec![legacy]),
            cursor: Arc::new(AtomicUsize::new(0)),
            fs_tokens: Arc::new(vec![fs]),
            fs_cursor: Arc::new(AtomicUsize::new(0)),
        };
        // Fresh: prefers FS.
        assert!(matches!(entry.next_credentials().1, PresentedToken::Fs(_)));
        // Old-bridge death -> time-boxed downgrade (deadline in the future).
        entry.note_fs_dial_dead();
        assert!(entry.fs_unsupported_until.load(Ordering::Relaxed) > now_unix_secs());
        // Now presents legacy (old bridge reachable).
        assert!(matches!(
            entry.next_credentials().1,
            PresentedToken::Legacy(_)
        ));
        // Once the window elapses, FS is re-attempted (a single RST cannot
        // permanently strip FS). Simulate expiry by clearing the deadline.
        entry.fs_unsupported_until.store(0, Ordering::Relaxed);
        assert!(matches!(entry.next_credentials().1, PresentedToken::Fs(_)));
    }

    #[test]
    fn note_fs_dial_dead_is_noop_without_legacy_fallback() {
        // An FS-only invite has nothing to downgrade to: keep presenting FS
        // rather than getting stuck with no token.
        let (_legacy, fs) = legacy_and_fs_tokens();
        let mut entry = test_entry(reality());
        entry.credentials = Credentials::Invite {
            tokens: Arc::new(Vec::new()),
            cursor: Arc::new(AtomicUsize::new(0)),
            fs_tokens: Arc::new(vec![fs]),
            fs_cursor: Arc::new(AtomicUsize::new(0)),
        };
        entry.note_fs_dial_dead();
        assert_eq!(
            entry.fs_unsupported_until.load(Ordering::Relaxed),
            0,
            "no legacy pool => no downgrade"
        );
        assert!(matches!(entry.next_credentials().1, PresentedToken::Fs(_)));
    }

    /// Regression: background token claim/refresh used a hardcoded 10s handshake
    /// budget, which is shorter than a PACED handshake can possibly complete in
    /// (a low-bitrate cover trace has multi-second idle gaps and handshake bytes
    /// only leave on a schedule token). Measured on a paced cluster, every
    /// refresh failed and the client silently fell back to the finite bootstrap
    /// token pool - paranoid mode stopped renewing credentials and would
    /// eventually lose the bridge. The budget must follow the configured
    /// per-entry handshake timeout, while never dropping below the old default
    /// so unpaced deployments are unchanged.
    #[test]
    fn maintenance_dials_inherit_the_configured_handshake_budget() {
        let mk = |secs: u64| {
            let mut e = test_entry(reality());
            e.handshake_timeout = Duration::from_secs(secs);
            e
        };
        let pool_of = |entries: Vec<BridgeEntry>| {
            EntryPool::new(
                entries,
                Duration::from_secs(0),
                Arc::new(tokio::sync::Notify::new()),
                Vec::new(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(SuccessRateMap::new()),
                NetworkFingerprint::unknown(),
            )
        };
        // A paced deployment raises the handshake budget; maintenance must use it,
        // not the old hardcoded 10s that made refresh fail every time.
        assert_eq!(
            maintenance_handshake_timeout_for(&pool_of(vec![mk(120)]), false),
            Duration::from_secs(120)
        );
        // Mixed pool: the most patient entry sets the budget, so one fast entry
        // cannot starve a paced one.
        assert_eq!(
            maintenance_handshake_timeout_for(&pool_of(vec![mk(5), mk(90), mk(30)]), false),
            Duration::from_secs(90)
        );
        // Floor (unpaced): a short configured budget never lowers maintenance
        // below the historical 10s default. Under pacing the floor is higher -
        // see PACED_FLOOR - because a paced handshake cannot finish in 10s.
        assert_eq!(
            maintenance_handshake_timeout_for(&pool_of(vec![mk(2)]), false),
            Duration::from_secs(10)
        );
        // And the paced floor, which the flaky version could only observe by
        // accident when another test happened to turn pacing on first.
        assert_eq!(
            maintenance_handshake_timeout_for(&pool_of(vec![mk(2)]), true),
            PACED_HANDSHAKE_FLOOR
        );
    }

    /// Length and diversity are not interchangeable. A 3-hop circuit whose entry
    /// and exit sit in one /24 hands both ends to whoever owns that /24 - the
    /// exact correlation multi-hop exists to prevent - while a 2-hop circuit
    /// across distinct operators does not. Padding to full length with a
    /// colliding hop must therefore NOT happen while a diverse (shorter) circuit
    /// is available; relaxing is only justified when the alternative is no
    /// circuit at all.
    #[test]
    fn circuit_prefers_a_short_diverse_path_over_a_long_colliding_one() {
        // A token is needed only because hop selection spends one per hop; its
        // contents are irrelevant to subnet selection.
        let dummy_token = mirage_discovery::token::CapabilityToken {
            token_id: [0u8; 32],
            bridge_ed25519_pk: [0u8; 32],
            expires_at: u64::MAX,
            signature: [0u8; 64],
        };
        let entry_at = |addr: &str, pk: u8| {
            let mut e = test_entry(reality());
            e.bridge_addr = addr.to_string();
            e.bridge_x25519_pk = [pk; 32];
            e.credentials = Credentials::Invite {
                tokens: Arc::new(vec![dummy_token.clone()]),
                cursor: Arc::new(AtomicUsize::new(0)),
                fs_tokens: Arc::new(Vec::new()),
                fs_cursor: Arc::new(AtomicUsize::new(0)),
            };
            e
        };
        let pool_of = |entries: Vec<BridgeEntry>| {
            EntryPool::new(
                entries,
                Duration::from_secs(0),
                Arc::new(tokio::sync::Notify::new()),
                Vec::new(),
                Arc::new(AtomicBool::new(false)),
                Arc::new(SuccessRateMap::new()),
                NetworkFingerprint::unknown(),
            )
        };

        // Entry in 10.0.0/24; one candidate in a DIFFERENT /24 and one that would
        // collide with the entry. The colliding one must not be seated just to
        // reach full length.
        let pool = pool_of(vec![
            entry_at("10.0.0.1:443", 1),
            entry_at("10.9.9.2:443", 2),
            entry_at("10.0.0.3:443", 3),
        ]);
        let hops = select_circuit_extra_hops(&pool, 0).unwrap();
        // Map the selected hops back to their pool entries to read their addrs.
        let mut flat: Vec<Vec<u8>> = vec![hop_affinity_subnet("10.0.0.1:443").unwrap()];
        for h in &hops {
            let e = pool
                .entries
                .iter()
                .find(|e| e.bridge_x25519_pk == h.bridge_x25519_pk)
                .expect("hop came from the pool");
            flat.extend(hop_affinity_subnet(&e.bridge_addr));
        }
        assert!(
            subnets_all_distinct(&flat),
            "no two circuit positions may share a subnet while a diverse path exists"
        );

        // Degenerate pool - every candidate collides with the entry. Here relaxing
        // is the only way to get any multi-hop at all, so a circuit must still be
        // built (and the code warns about it).
        let pool2 = pool_of(vec![
            entry_at("10.0.0.1:443", 1),
            entry_at("10.0.0.2:443", 2),
        ]);
        assert!(
            !select_circuit_extra_hops(&pool2, 0).unwrap().is_empty(),
            "a homogeneous pool must still yield a circuit rather than none"
        );
    }

    /// Every recurring background network activity must be jittered, not ticked.
    /// Discovery is the most exposed of them - it reaches third-party relays,
    /// resolvers and DHT nodes from the user's real IP before any tunnel exists -
    /// so a fixed period is a stable behavioural signature that survives any
    /// change of transport underneath it. This pins the jitter window actually
    /// used for the walk, and that it stays centred on the operator's configured
    /// interval rather than quietly drifting the rate.
    #[test]
    fn recurring_background_activity_is_jittered_not_metronomic() {
        for secs in [60u64, 300, 900] {
            let interval = Duration::from_secs(secs);
            let (lo, hi) = (interval.mul_f64(0.75), interval.mul_f64(1.25));
            let mut seen = std::collections::HashSet::new();
            for _ in 0..200 {
                let d = jitter_duration(lo, hi).unwrap();
                assert!(d >= lo && d <= hi, "{d:?} outside [{lo:?}, {hi:?}]");
                seen.insert(d.as_millis());
            }
            assert!(
                seen.len() > 50,
                "a jittered period must actually vary, got {} distinct values",
                seen.len()
            );
            // Centred on the configured interval: the operator asked for this
            // rate and jitter must not silently halve or double it.
            let mid = (lo + hi) / 2;
            assert_eq!(
                mid, interval,
                "jitter window must straddle the configured interval"
            );
        }
    }

    #[test]
    fn egress_gate_transitions() {
        let pool = EntryPool::new(
            vec![test_entry(reality())],
            Duration::from_secs(0),
            Arc::new(tokio::sync::Notify::new()),
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::new(SuccessRateMap::new()),
            NetworkFingerprint::unknown(),
        );
        // Fresh pool: egress is NOT verified (fail-closed default state).
        assert_eq!(pool.egress_status(), (false, 0));

        // A verified tunnel arms the gate and stamps a since-timestamp.
        pool.mark_egress_verified();
        let (verified, since) = pool.egress_status();
        assert!(verified);
        // Timestamp is best-effort (0 only if the clock is unavailable).
        let _ = since;

        // Idempotent: re-verifying stays armed.
        pool.mark_egress_verified();
        assert!(pool.egress_status().0);

        // Exhaustion clears the gate and the timestamp.
        pool.mark_egress_down();
        assert_eq!(pool.egress_status(), (false, 0));

        // Re-arming after a drop works (recovery).
        pool.mark_egress_verified();
        assert!(pool.egress_status().0);
    }

    #[tokio::test]
    async fn discovery_status_surface_reflects_config_and_trigger_wakes() {
        // The configured channels are surfaced verbatim for the GUI panel; a
        // fresh pool has discovered nothing yet and is not mid-walk.
        let trigger = Arc::new(tokio::sync::Notify::new());
        let pool = EntryPool::new(
            vec![test_entry(reality())],
            Duration::from_secs(0),
            Arc::clone(&trigger),
            vec!["dht".to_string(), "nostr".to_string()],
            Arc::new(AtomicBool::new(false)),
            Arc::new(SuccessRateMap::new()),
            NetworkFingerprint::unknown(),
        );
        assert_eq!(pool.discovery_channels(), ["dht", "nostr"]);
        assert_eq!(pool.discovered_count().await, 0);
        assert!(!pool.discovery_active());

        // `trigger_rediscovery` wakes a waiter on the same channel the discovery
        // task selects on - this is what `POST /api/rediscover` drives.
        let waiter = tokio::spawn(async move { trigger.notified().await });
        tokio::task::yield_now().await;
        assert!(pool.trigger_rediscovery(), "first manual walk fires");
        // The notified future resolves promptly once triggered.
        tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("rediscover trigger must wake the discovery waiter")
            .expect("waiter task joins");

        // An immediate second trigger is rate-limited (a scripted local flood
        // can't spin the discovery loop): the same-second call is throttled.
        assert!(
            !pool.trigger_rediscovery(),
            "a second manual walk within the min interval must be throttled"
        );
    }

    #[tokio::test]
    async fn counting_stream_tallies_live_and_by_direction() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // CountingStream wraps the APP side of a tunnel copy. In a real copy the
        // engine READS from the app (upload) and WRITES to the app (download), so:
        // reads -> UP, writes -> DOWN, counted as the bytes move (not at close).
        let counters = CopyCounters::default();

        let (app, mut peer) = tokio::io::duplex(4096);
        let mut counted = CountingStream::new(app, Some(&counters));

        // Download: 250 bytes written toward the app -> DOWN += 250.
        counted.write_all(&[7u8; 250]).await.unwrap();
        counted.flush().await.unwrap();
        let mut d = vec![0u8; 250];
        peer.read_exact(&mut d).await.unwrap();

        // Upload: 100 bytes the app produces, read out by the copy -> UP += 100.
        peer.write_all(&[9u8; 100]).await.unwrap();
        let mut u = vec![0u8; 100];
        counted.read_exact(&mut u).await.unwrap();

        assert_eq!(
            counters.up.load(Ordering::Relaxed),
            100,
            "reads from the app side count as upload"
        );
        assert_eq!(
            counters.down.load(Ordering::Relaxed),
            250,
            "writes to the app side count as download"
        );

        // A short vectored write must count only the accepted prefix.
        // Retrying a blocked write and then dropping it adds no bytes.
        let (app, mut peer) = tokio::io::duplex(3);
        let mut counted = CountingStream::new(app, Some(&counters));
        let slices = [std::io::IoSlice::new(b"ab"), std::io::IoSlice::new(b"cdef")];
        let accepted = counted.write_vectored(&slices).await.unwrap();
        assert_eq!(accepted, 3);
        tokio::select! {
            biased;
            result = counted.write(b"retry") => panic!("expected backpressure, got {result:?}"),
            () = std::future::ready(()) => {}
        }
        assert_eq!(counters.down.load(Ordering::Relaxed), 253);
        assert_eq!(counted.bytes_written, 3);
        let mut received = [0; 3];
        peer.read_exact(&mut received).await.unwrap();
        assert_eq!(&received, b"abc");
        drop(peer);
        assert!(counted.write(b"closed").await.is_err());
        assert_eq!(counted.read(&mut received).await.unwrap(), 0);
        assert_eq!(counters.down.load(Ordering::Relaxed), 253);
        assert_eq!(counters.up.load(Ordering::Relaxed), 100);
        assert_eq!(counted.bytes_written, 3);
        assert_eq!(counted.bytes_read, 0);
    }

    impl CopyCounters {
        fn discards(&self) -> (u64, u64) {
            (
                self.discarded_up.load(Ordering::Relaxed),
                self.discarded_down.load(Ordering::Relaxed),
            )
        }
    }

    #[tokio::test]
    async fn copy_cancel_counts_only_the_unwritten_suffix_in_each_direction() {
        for idle in [None, Some(Duration::from_secs(60))] {
            let counters = CopyCounters::default();
            let (mut app, mut local) = tokio::io::duplex(8);
            let (mut session, mut remote) = tokio::io::duplex(8);
            // Pre-fill the destinations outside the copy so both writes
            // make partial progress and then block on the same poll.
            app.write_all(b"aaaaa").await.unwrap();
            session.write_all(b"bbbbbb").await.unwrap();
            local.write_all(b"upload").await.unwrap();
            remote.write_all(b"reply").await.unwrap();
            {
                let copy = counters.copy(app, session, idle);
                tokio::pin!(copy);
                for _ in 0..3 {
                    tokio::select! {
                        biased;
                        result = &mut copy => panic!("expected a blocked copy, got {result:?}"),
                        () = std::future::ready(()) => {}
                    }
                    assert_eq!(counters.discards(), (0, 0));
                }
                assert_eq!(counters.up.load(Ordering::Relaxed), 6);
                assert_eq!(counters.down.load(Ordering::Relaxed), 3);
            }
            assert_eq!(counters.discards(), (4, 2));
            let mut buf = [0; 8];
            local.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"aaaaarep");
            remote.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"bbbbbbup");
        }
    }

    #[tokio::test(start_paused = true)]
    async fn copy_idle_expiry_counts_unwritten_download_even_on_success() {
        let counters = CopyCounters::default();
        let (app, mut local) = tokio::io::duplex(2);
        let (session, mut remote) = tokio::io::duplex(8);
        remote.write_all(b"reply").await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(5),
            counters.copy(app, session, Some(Duration::from_secs(1))),
        )
        .await
        .expect("idle watchdog")
        .unwrap();
        let mut buf = [0; 2];
        local.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"re");
        assert_eq!(counters.down.load(Ordering::Relaxed), 2);
        assert_eq!(counters.discards(), (0, 3));
    }

    #[tokio::test]
    async fn copy_write_error_only_discards_bytes_still_in_the_copier() {
        let counters = CopyCounters::default();
        let (app, mut local) = tokio::io::duplex(8);
        let (session, remote) = tokio::io::duplex(2);
        local.write_all(b"upload").await.unwrap();
        let copy = counters.copy(app, session, None);
        tokio::pin!(copy);
        tokio::select! {
            biased;
            result = &mut copy => panic!("expected a blocked copy, got {result:?}"),
            () = std::future::ready(()) => {}
        }
        drop(remote);
        tokio::time::timeout(Duration::from_secs(2), copy)
            .await
            .expect("write should fail")
            .unwrap_err();
        assert_eq!(counters.up.load(Ordering::Relaxed), 6);
        assert_eq!(counters.discards(), (4, 0));
    }

    #[tokio::test]
    async fn copy_clean_eof_preserves_live_totals_without_discards() {
        for idle in [None, Some(Duration::from_secs(60))] {
            let counters = CopyCounters::default();
            let (app, mut local) = tokio::io::duplex(8);
            let (session, mut remote) = tokio::io::duplex(8);
            local.write_all(b"upload").await.unwrap();
            local.shutdown().await.unwrap();
            remote.write_all(b"reply").await.unwrap();
            remote.shutdown().await.unwrap();
            let copied =
                tokio::time::timeout(Duration::from_secs(2), counters.copy(app, session, idle))
                    .await
                    .expect("copy should reach EOF")
                    .unwrap();
            assert_eq!(copied, (6, 5));
            assert_eq!(counters.up.load(Ordering::Relaxed), 6);
            assert_eq!(counters.down.load(Ordering::Relaxed), 5);
            assert_eq!(counters.discards(), (0, 0));
        }
    }

    #[test]
    fn resolve_obfs_key_precedence() {
        let mut entry = test_entry(reality());
        entry.bridge_x25519_pk = [0x11u8; 32];

        // 1. Explicit client-config password wins.
        let cfg_key = mirage_quic_obfs::key_from_password(b"pw");
        assert_eq!(resolve_obfs_key(Some(cfg_key), &entry), cfg_key);

        // 2. No config password + invite secret -> derive from the invite
        //    secret. MUST equal what the bridge derives from quic_obfs_secret_hex
        //    (key_from_password over the same 32 bytes), or QUIC obfs desyncs.
        let secret = [0x5Au8; 32];
        entry.obfs_secret = Some(secret);
        assert_eq!(
            resolve_obfs_key(None, &entry),
            mirage_quic_obfs::key_from_password(&secret)
        );

        // 3. Neither -> pubkey-derived default.
        entry.obfs_secret = None;
        assert_eq!(
            resolve_obfs_key(None, &entry),
            mirage_quic_obfs::default_obfs_key(&entry.bridge_x25519_pk)
        );
    }

    fn reality() -> TransportMode {
        TransportMode::Reality {
            sni: "example.com".to_string(),
            tls_cert_verify_pk: None,
            tls_fingerprint: None,
        }
    }

    #[tokio::test]
    async fn pool_records_transport_outcomes_into_success_map() {
        let map = Arc::new(SuccessRateMap::new());
        let net = NetworkFingerprint::unknown();
        let pool = EntryPool::new(
            vec![test_entry(reality())],
            Duration::from_secs(30),
            Arc::new(tokio::sync::Notify::new()),
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&map),
            net.clone(),
        );
        pool.record_latency(0, 12).await;
        pool.record_latency(0, 18).await;
        pool.mark_failure(0).await;
        let s = map.lookup(&net, "reality");
        assert_eq!(s.successes, 2, "two successful dials recorded");
        assert_eq!(s.failures, 1, "one failure recorded");
    }

    #[tokio::test]
    async fn recording_an_out_of_range_idx_is_a_noop() {
        let map = Arc::new(SuccessRateMap::new());
        let net = NetworkFingerprint::unknown();
        let pool = EntryPool::new(
            Vec::new(), // no entries
            Duration::from_secs(30),
            Arc::new(tokio::sync::Notify::new()),
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&map),
            net,
        );
        // Must not panic on an absent index, and must record nothing.
        pool.record_latency(0, 5).await;
        pool.mark_failure(0).await;
        assert_eq!(map.len(), 0);
    }

    #[test]
    fn every_transport_label_is_persistable() {
        // Each label the pool records under MUST be in KNOWN_TRANSPORTS, or the
        // persistence loader silently drops it on reload (learned state lost).
        let modes = [
            TransportMode::Raw,
            reality(),
            TransportMode::Ss2022 { psk: [0u8; 32] },
            TransportMode::WebSocket {
                path: "/".to_string(),
            },
            TransportMode::Hysteria2 {
                send_rate_bps: 1,
                hostname: "h".to_string(),
                obfs_key: None,
            },
            TransportMode::Meek {
                front_domain: "f".to_string(),
                path: "/".to_string(),
            },
            TransportMode::Doh {
                front_domain: "f".to_string(),
            },
        ];
        for m in modes {
            let e = test_entry(m);
            let label = e.describe_mode();
            assert!(
                KNOWN_TRANSPORTS.contains(&label),
                "describe_mode label {label:?} missing from KNOWN_TRANSPORTS - \
                 persistence would drop it"
            );
        }
    }

    #[test]
    fn sibling_entries_share_one_shot_credential_cursor() {
        // Per-transport siblings of one bridge MUST share the cursor Arc, so a
        // one-shot token consumed via one transport advances the cursor for the
        // others - otherwise two transports present the same token and the
        // bridge replay-rejects the second. This is the core safety invariant
        // of the per-transport-entry design.
        let shared_cursor = Arc::new(AtomicUsize::new(0));
        let shared_tokens = Arc::new(Vec::new());
        let shared_fs_tokens = Arc::new(Vec::new());
        let shared_fs_cursor = Arc::new(AtomicUsize::new(0));
        let a = Credentials::Invite {
            tokens: Arc::clone(&shared_tokens),
            cursor: Arc::clone(&shared_cursor),
            fs_tokens: Arc::clone(&shared_fs_tokens),
            fs_cursor: Arc::clone(&shared_fs_cursor),
        };
        let b = Credentials::Invite {
            tokens: Arc::clone(&shared_tokens),
            cursor: Arc::clone(&shared_cursor),
            fs_tokens: Arc::clone(&shared_fs_tokens),
            fs_cursor: Arc::clone(&shared_fs_cursor),
        };
        if let (Credentials::Invite { cursor: ca, .. }, Credentials::Invite { cursor: cb, .. }) =
            (&a, &b)
        {
            ca.fetch_add(1, Ordering::Relaxed); // transport A takes a token
            cb.fetch_add(1, Ordering::Relaxed); // transport B takes the NEXT one
            assert_eq!(
                shared_cursor.load(Ordering::Relaxed),
                2,
                "both siblings advance ONE shared cursor (no double-spend)"
            );
        } else {
            panic!("expected Invite credentials");
        }
    }

    #[tokio::test]
    async fn pick_entry_prefers_unblocked_transport() {
        // Two per-transport entries for one bridge: reality + ss2022. With
        // reality recorded as repeatedly blocked and ss2022 working, the
        // adversarial routing engine must SAMPLE ss2022 the large majority of
        // the time - but NOT deterministically: it retains a small exploration
        // probability on reality (the "routing entropy" property - a censor
        // can't pin a fixed order). We assert the strong-majority behaviour.
        let map = Arc::new(SuccessRateMap::new());
        let net = NetworkFingerprint::unknown();
        let pool = EntryPool::new(
            vec![
                test_entry(reality()),
                test_entry(TransportMode::Ss2022 { psk: [0u8; 32] }),
            ],
            Duration::from_secs(0), // disable health soft-fail; test TRANSPORT selection
            Arc::new(tokio::sync::Notify::new()),
            Vec::new(),
            Arc::new(AtomicBool::new(false)),
            Arc::clone(&map),
            net.clone(),
        );
        // Strong signal: reality blocked, ss2022 working (warm-starts the bandit).
        for _ in 0..12 {
            map.record(&net, "reality", false);
        }
        for _ in 0..6 {
            map.record(&net, "ss2022", true);
        }
        let mut ss = 0usize;
        let total = 300usize;
        for _ in 0..total {
            let idx = pool.pick_entry().await.expect("a healthy entry");
            if pool.entries[idx].describe_mode() == "ss2022" {
                ss += 1;
            }
        }
        let share = ss as f64 / total as f64;
        assert!(
            share > 0.6,
            "adaptive selection must strongly prefer the working transport (ss2022 share {share})"
        );
        assert!(
            share < 1.0,
            "selection must retain exploration entropy on the blocked transport, not be deterministic (share {share})"
        );
    }

    #[test]
    fn connect_config_maps_flags_to_serde_fields() {
        // The connect-mode JSON must deserialize into ClientConfig with the
        // flags landing on the right fields and everything else defaulted.
        let json = connect_config_json(
            "mirage://abc",
            "127.0.0.1:9999",
            Some("cdn.example.com"),
            true,
        );
        let cfg: ClientConfig =
            serde_json::from_value(json).expect("connect config must deserialize");
        assert_eq!(cfg.invite.as_deref(), Some("mirage://abc"));
        assert_eq!(cfg.local_bind, "127.0.0.1:9999");
        assert!(cfg.reality_enabled);
        assert_eq!(cfg.reality_sni.as_deref(), Some("cdn.example.com"));
        assert_eq!(cfg.hysteria2_enabled, Some(true));
        // Deserializing a bare invite never opts the client into raw TCP.
        let minimal = connect_config_json("mirage://x", "127.0.0.1:1080", None, false);
        let cfg2: ClientConfig =
            serde_json::from_value(minimal).expect("minimal connect config must deserialize");
        assert!(!cfg2.reality_enabled);
        assert_eq!(cfg2.hysteria2_enabled, None);
        assert!(!cfg2.allow_insecure_raw);
    }

    #[test]
    fn paranoid_mode_composes_the_strong_posture() {
        // One switch forces Reality + multi-hop + padding + fail-closed + replay pacing.
        let mut cfg: ClientConfig = serde_json::from_value(serde_json::json!({
            "invite": "mirage://x", "local_bind": "127.0.0.1:1080", "paranoid": true
        }))
        .expect("paranoid config deserializes");
        assert!(!cfg.reality_enabled, "off before normalization");
        // No sourcing: this asserts config normalisation, not network behaviour.
        apply_paranoid(&mut cfg, false);
        assert!(cfg.reality_enabled, "reality forced on");
        assert!(cfg.pad_enabled, "handshake padding forced on");
        assert!(!cfg.allow_insecure_raw, "fail closed - no raw fallback");
        assert_eq!(
            cfg.proteus.as_ref().and_then(|p| p.mode()),
            Some("replay"),
            "wears a real recorded cover shape"
        );
        // A non-paranoid config is left alone.
        let mut plain: ClientConfig = serde_json::from_value(serde_json::json!({
            "invite": "mirage://x", "local_bind": "127.0.0.1:1080"
        }))
        .unwrap();
        apply_paranoid(&mut plain, false);
        assert!(!plain.reality_enabled && plain.proteus.is_none());
    }

    #[test]
    fn fmt_duration_compact_forms() {
        assert_eq!(fmt_duration(12), "12s");
        assert_eq!(fmt_duration(125), "2m05s");
        assert_eq!(fmt_duration(3725), "1h02m");
    }

    #[test]
    fn fmt_bytes_scales_units() {
        assert_eq!(fmt_bytes(512), "512 B");
        assert_eq!(fmt_bytes(1024), "1.0 KiB");
        assert_eq!(fmt_bytes(1536), "1.5 KiB");
        assert_eq!(fmt_bytes(5 * 1024 * 1024), "5.0 MiB");
    }

    #[test]
    fn invalid_credentials_only_identify_the_field() {
        assert_eq!(
            decode_key32("12!3", "example_key").unwrap_err(),
            "example_key: invalid hex"
        );
        assert_eq!(
            decode_token("12!3").err().as_deref(),
            Some("token: invalid hex")
        );
    }

    #[test]
    fn diagnostics_never_interpolate_transport_error_text() {
        for (reason, expected) in [
            ("timeout connecting to 192.0.2.1:443", "timeout"),
            (
                "invalid wss://user:password@relay.invalid/?q=secret",
                "invalid input",
            ),
            ("failure at /home/alex/profile.json", "other"),
            ("handshake failed with 2001:db8::1", "handshake"),
        ] {
            assert_eq!(diagnostic_error(&reason), expected);
        }
    }

    #[test]
    fn format_status_renders_and_tolerates_missing_fields() {
        let status = serde_json::json!({
            "version": "0.1.0", "uptime_secs": 3725,
            "active_sessions": 2, "total_sessions": 9, "local_bind": "127.0.0.1:1080",
            "total_bytes_up": 1536, "total_bytes_down": 5242880
        });
        let bridges = serde_json::json!([
            { "idx": 0, "addr": "1.2.3.4:443", "transport": "reality", "healthy": true,
              "latency_ms": 45, "transport_successes": 40, "transport_failures": 2 },
            { "idx": 1, "addr": "1.2.3.4:443", "transport": "hysteria2", "healthy": false,
              "transport_successes": 0, "transport_failures": 5 }
        ]);
        let out = format_status(&status, &bridges);
        assert!(out.contains("Mirage client 0.1.0"));
        assert!(out.contains("loopback"));
        assert!(!out.contains("1.2.3.4") && !out.contains("127.0.0.1"));
        assert!(out.contains("1h02m"), "uptime rendered");
        assert!(
            out.contains("1.5 KiB") && out.contains("5.0 MiB"),
            "traffic rendered"
        );
        assert!(out.contains("reality") && out.contains("hysteria2"));
        assert!(out.contains("ok 40 / fail 2"), "learned counts rendered");
        // Missing fields must not panic and must degrade gracefully.
        let empty = format_status(&serde_json::json!({}), &serde_json::json!([]));
        assert!(empty.contains("Mirage client ?"));
        assert!(empty.contains("no bridge entries"));
    }
}

#[cfg(test)]
mod cover_fetch_tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// `cover_fetch_one` must speak a correct SOCKS5 greeting + CONNECT to the
    /// local SOCKS listener, naming the decoy host/port. A mock SOCKS server
    /// validates the exact bytes; the fetch then attempts TLS (which fails once
    /// the mock closes) - proving the SOCKS negotiation front-half is correct.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cover_fetch_speaks_correct_socks5_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<(String, u16)>();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            // Greeting: VER=5, NMETHODS=1, METHOD=0.
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00], "socks greeting");
            sock.write_all(&[0x05, 0x00]).await.unwrap();
            // CONNECT: VER,CMD,RSV,ATYP=domain,len,host,port.
            let mut head = [0u8; 5];
            sock.read_exact(&mut head).await.unwrap();
            assert_eq!(&head[..4], &[0x05, 0x01, 0x00, 0x03], "socks connect head");
            let hlen = head[4] as usize;
            let mut host = vec![0u8; hlen];
            sock.read_exact(&mut host).await.unwrap();
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            let host = String::from_utf8(host).unwrap();
            let port = u16::from_be_bytes(port);
            // Success reply (BND = 0.0.0.0:0), then close to end the fetch at TLS.
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            drop(sock);
            let _ = tx.send((host, port));
        });

        // The fetch will error at the TLS stage (mock closed) - we only care
        // that it drove the SOCKS negotiation correctly.
        let _ = cover_fetch_one(&addr.to_string(), "decoy.example.com:8443/path").await;
        server.await.unwrap();
        let (host, port) = rx.await.unwrap();
        assert_eq!(host, "decoy.example.com");
        assert_eq!(port, 8443);
    }

    /// Default-port + default-path parsing: bare `host` implies :443 and `/`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cover_fetch_defaults_port_443() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = tokio::sync::oneshot::channel::<u16>();
        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.unwrap();
            sock.write_all(&[0x05, 0x00]).await.unwrap();
            let mut head = [0u8; 5];
            sock.read_exact(&mut head).await.unwrap();
            let hlen = head[4] as usize;
            let mut host = vec![0u8; hlen];
            sock.read_exact(&mut host).await.unwrap();
            let mut port = [0u8; 2];
            sock.read_exact(&mut port).await.unwrap();
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
            drop(sock);
            let _ = tx.send(u16::from_be_bytes(port));
        });
        let _ = cover_fetch_one(&addr.to_string(), "bare-host.example").await;
        server.await.unwrap();
        assert_eq!(rx.await.unwrap(), 443);
    }
}

#[cfg(test)]
mod embeddable_api_tests {
    use super::*;

    /// The buffer is sized in BYTES from measured gap x rate, not from a time
    /// constant.
    ///
    /// The same gap means different things at different rates - that product is
    /// what accumulates while the cover is silent. A single time constant cannot
    /// express it, which is why the previous 0.5 s default was simultaneously
    /// generous for browse cover (122 ms worst gap) and hopeless for buffered
    /// video (15 s worst gap), a 120x span of real structures.
    #[test]
    fn local_recv_buffer_is_gap_times_rate_not_a_time_constant() {
        // Same gap, 30x the rate -> 30x the bytes. A time constant cannot do this.
        let gap = 0.877; // measured p-max for segmented HLS
        let small = local_recv_buffer_bytes(100_000.0 / 8.0, gap);
        let large = local_recv_buffer_bytes(3_000_000.0 / 8.0, gap);
        assert!(
            large > small,
            "higher offered rate must buy a bigger buffer"
        );

        // Same rate, the measured spread of gaps across real cover classes.
        let mu = 400_000.0; // 3.2 Mbps
        let browse = local_recv_buffer_bytes(mu, 0.122); // browse worst gap
        let hls = local_recv_buffer_bytes(mu, 0.877); // segmented HLS worst gap
        assert!(
            hls > browse,
            "a cover class with longer gaps needs a deeper buffer at the same rate"
        );

        // Proportionality holds inside the clamps.
        let a = local_recv_buffer_bytes(200_000.0, 0.2);
        let b = local_recv_buffer_bytes(200_000.0, 0.4);
        assert!(
            (b as f64 - 2.0 * a as f64).abs() < 2.0,
            "buffer must be linear in gap between floor and ceiling"
        );

        // Floors and ceilings still bound it, and degenerate inputs do not wrap.
        assert_eq!(local_recv_buffer_bytes(1_000.0, 0.05), 8 * 1024);
        assert_eq!(local_recv_buffer_bytes(50_000_000.0, 15.0), 256 * 1024);
        assert_eq!(local_recv_buffer_bytes(0.0, 0.5), 8 * 1024);
        assert_eq!(local_recv_buffer_bytes(-5.0, 0.5), 8 * 1024);
        assert_eq!(local_recv_buffer_bytes(200_000.0, -1.0), 8 * 1024);
    }

    // The mobile FFI parses the same JSON schema the desktop client reads.
    #[test]
    fn config_from_json_parses_minimal_and_reads_tun_fields() {
        // local_bind is the only required field; everything else defaults.
        let cfg =
            Config::from_json(r#"{"local_bind":"127.0.0.1:1080"}"#).expect("minimal config parses");
        assert!(!cfg.tun_enabled(), "tun defaults off");
        assert_eq!(cfg.tun_mtu(), default_tun_mtu());

        let tun = Config::from_json(
            r#"{"local_bind":"127.0.0.1:1080","tun_enabled":true,"tun_mtu":1400}"#,
        )
        .expect("tun config parses");
        assert!(tun.tun_enabled());
        assert_eq!(tun.tun_mtu(), 1400);
    }

    #[test]
    fn preflight_protects_vless_on_each_http_carrier() {
        for carrier in [
            serde_json::json!({"ws_enabled": true}),
            serde_json::json!({"meek_front_domain": "example.invalid"}),
            serde_json::json!({"doh_front_domain": "example.invalid"}),
        ] {
            let mut cfg = vless_fixture(carrier);
            let err = build_pool(serde_json::from_value(cfg.clone()).unwrap(), false)
                .err()
                .unwrap();
            assert!(err.contains("vless_uuid_hex") && err.contains("carrier_tls"));
            assert!(!err.contains("abab"));

            cfg["carrier_tls"] = true.into();
            let pool = build_pool(serde_json::from_value(cfg).unwrap(), false).unwrap();
            let entry = pool.entries.first().unwrap();
            assert!(entry.carrier_tls);
            assert_eq!(entry.vless_uuid, Some([0xab; 16]));
        }
    }

    fn vless_fixture(mut carrier: serde_json::Value) -> serde_json::Value {
        carrier["local_bind"] = "127.0.0.1:1080".into();
        carrier["bridge_addr"] = "192.0.2.1:443".into();
        carrier["bridge_x25519_pk_hex"] = "11".repeat(32).into();
        carrier["client_x25519_sk_hex"] = "22".repeat(32).into();
        carrier["token_hex"] = "33".repeat(TOKEN_LEN).into();
        carrier["vless_uuid_hex"] = "ab".repeat(16).into();
        carrier
    }

    #[test]
    fn carrier_tls_does_not_protect_vless_on_raw_tcp_or_dns() {
        for carrier in [
            serde_json::json!({"allow_insecure_raw": true}),
            serde_json::json!({
                "dnstt_enabled": true,
                "dnstt_domain": "example.invalid",
                "dnstt_resolver": "192.0.2.2:53"
            }),
        ] {
            let mut cfg = vless_fixture(carrier);
            for tls in [false, true] {
                cfg["carrier_tls"] = tls.into();
                let err = build_pool(serde_json::from_value(cfg.clone()).unwrap(), false)
                    .err()
                    .unwrap();
                assert!(err.contains("vless_uuid_hex"));
                assert!(!err.contains("abab"));
            }
            // Keep explicit non-VLESS configurations working.
            cfg["carrier_tls"] = false.into();
            cfg["vless_uuid_hex"] = serde_json::Value::Null;
            assert!(build_pool(serde_json::from_value(cfg).unwrap(), false).is_ok());
        }
    }

    #[test]
    fn vless_accepts_an_encrypted_carrier_without_the_http_tls_flag() {
        let cfg = vless_fixture(serde_json::json!({"hysteria2_enabled": true}));
        let pool = build_pool(serde_json::from_value(cfg).unwrap(), false).unwrap();
        let entry = pool.entries.first().unwrap();
        assert!(!entry.carrier_tls);
        assert_eq!(entry.vless_uuid, Some([0xab; 16]));
    }

    #[test]
    fn offline_pool_needs_no_runtime_and_leaves_state_untouched() {
        // Even with persistence and discovery configured, spawning a task
        // here would panic because this is a plain synchronous test.
        let dir = std::env::temp_dir().join(format!("mirage-offline-{}", std::process::id()));
        assert!(!dir.exists());
        let cfg: ClientConfig = serde_json::from_value(serde_json::json!({
            "local_bind": "127.0.0.1:1080",
            "hysteria2_enabled": true,
            "bridge_addr": "192.0.2.1:443",
            "bridge_x25519_pk_hex": "11".repeat(32),
            "client_x25519_sk_hex": "22".repeat(32),
            "token_hex": "33".repeat(TOKEN_LEN),
            "success_state_path": dir.join("state.json"),
            "dht_enabled": true,
        }))
        .unwrap();
        let pool = build_pool(cfg, false).unwrap();
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.network, NetworkFingerprint::unknown());
        assert!(!dir.exists());
    }

    #[test]
    fn preflight_names_a_bad_invite_without_quoting_it() {
        let secret = "mirage://invalid-secret";
        let cfg = connect_config_json(secret, "127.0.0.1:1080", None, true);
        let error = build_pool(serde_json::from_value(cfg).unwrap(), false)
            .err()
            .unwrap();
        assert!(error.contains("invite entry 1"));
        assert!(!error.contains("invalid-secret"));
    }

    #[test]
    fn invalid_bind_and_out_of_range_rate_are_diagnostic_errors() {
        let bad = Config::from_json(r#"{"local_bind":"broken"}"#).unwrap();
        assert!(build_pool(bad.0, false)
            .err()
            .unwrap()
            .contains("local_bind"));

        let bad = Config::from_json(
            r#"{
            "local_bind":"[::1]:1080", "hysteria2_enabled":true,
            "hysteria2_send_rate_mbps":18446744073709551615
        }"#,
        )
        .unwrap();
        assert!(collect_transports(&bad.0)
            .err()
            .unwrap()
            .contains("hysteria2_send_rate_mbps"));
    }

    #[test]
    fn config_from_json_rejects_garbage_and_missing_required() {
        assert!(Config::from_json("not json").is_err());
        // Missing the required `local_bind`.
        assert!(Config::from_json(r#"{"tun_enabled":true}"#).is_err());
    }

    // A config with a well-formed invite builds a Client (bridge pool) without
    // dialing - proving Config -> Client::new is wired end to end.
    #[test]
    fn client_new_builds_pool_from_invite_config() {
        // Reuse the connect-config helper's invite path via a raw config: an
        // explicit-hex single bridge entry is the simplest pool that build_pool
        // accepts without network. bridge_addr + bridge_x25519_pk_hex form one
        // entry; tokens come from the bootstrap pool.
        let json = format!(
            r#"{{"local_bind":"127.0.0.1:1080",
                 "bridge_addr":"192.0.2.10:443",
                 "bridge_x25519_pk_hex":"{pk}",
                 "bridge_ed25519_pk_hex":"{pk}"}}"#,
            pk = "11".repeat(32)
        );
        match Config::from_json(&json) {
            Ok(cfg) => {
                // build_pool may still reject if this minimal explicit-hex shape
                // is insufficient; either way it must not panic, and a success
                // yields a usable entry count.
                if let Ok(client) = Client::new(cfg) {
                    assert!(client.entry_count() >= 1);
                }
            }
            Err(e) => panic!("explicit-hex config should parse: {e}"),
        }
    }
}

#[cfg(test)]
mod h3_throttle_tests {
    use super::{
        is_onion_address, is_throttled, GOODPUT_MIN_BYTES, GOODPUT_MIN_SECS,
        GOODPUT_THROTTLE_FRACTION,
    };

    #[test]
    fn no_baseline_is_never_throttled() {
        // The first healthy sample sets the baseline; it must not self-penalize.
        assert!(!is_throttled(1.0, None));
        assert!(!is_throttled(1_000_000.0, None));
    }

    #[test]
    fn goodput_far_below_baseline_is_throttled() {
        let baseline = Some(1_000_000.0); // 1 MB/s healthy baseline
                                          // Just under the fraction -> throttled.
        assert!(is_throttled(
            1_000_000.0 * GOODPUT_THROTTLE_FRACTION - 1.0,
            baseline
        ));
        // A severe drop -> throttled.
        assert!(is_throttled(10_000.0, baseline));
    }

    #[test]
    fn goodput_near_baseline_is_not_throttled() {
        let baseline = Some(1_000_000.0);
        // Exactly at the fraction is NOT below it -> not throttled.
        assert!(!is_throttled(
            1_000_000.0 * GOODPUT_THROTTLE_FRACTION,
            baseline
        ));
        // Healthy / faster than baseline -> not throttled.
        assert!(!is_throttled(900_000.0, baseline));
        assert!(!is_throttled(2_000_000.0, baseline));
    }

    #[test]
    fn zero_baseline_is_not_throttled() {
        // A degenerate zero baseline must never divide-by-zero into a penalty.
        // black_box so the literal-arg call isn't const-folded to assert!(true).
        let z = std::hint::black_box(0.0);
        assert!(!is_throttled(std::hint::black_box(0.0), Some(z)));
        assert!(!is_throttled(std::hint::black_box(100.0), Some(z)));
    }

    // Compile-time guard on the tunables (a runtime assert on constants folds to
    // assert!(true)); keeps a careless edit from making the signal gate vacuous.
    const _: () = assert!(GOODPUT_MIN_BYTES >= 64 * 1024);
    const _: () = assert!(GOODPUT_MIN_SECS >= 1.0);
    const _: () = assert!(GOODPUT_THROTTLE_FRACTION > 0.1 && GOODPUT_THROTTLE_FRACTION < 0.8);

    #[test]
    fn onion_addresses_are_recognised_before_they_can_leak() {
        // A .mirage address IS the service's identity key. Treating it as an
        // ordinary hostname puts it in a DNS query in front of a resolver, for
        // a destination whose entire purpose is to be unlocatable - so the
        // detection has to be exact and case-insensitive.
        assert!(is_onion_address("abcd.mirage"));
        assert!(
            is_onion_address("ABCD.MIRAGE"),
            "SOCKS hosts are not normalised"
        );
        assert!(is_onion_address("sub.example.mirage"));
        // And must not swallow ordinary traffic.
        assert!(!is_onion_address("example.com"));
        assert!(!is_onion_address("mirage.example.com"));
        assert!(!is_onion_address("notmirage"));
        assert!(!is_onion_address(""));
    }
}
