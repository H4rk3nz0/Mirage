//! Offline inventory for both daemons. Entries name configuration fields,
//! never configuration values. A bit identifies a wire capability, not an
//! instruction to enable a transport or a claim about the current connection.

use crate::wire::transport_caps::*;
use std::io::{self, Write};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Kind {
    Carrier,
    Layer,
    Feature,
    Required,
    Retired,
    Discovery,
    Interface,
}

impl Kind {
    const fn label(self) -> &'static str {
        match self {
            Self::Carrier => "carrier",
            Self::Layer => "layer",
            Self::Feature => "feature",
            Self::Required => "requirement",
            Self::Retired => "retired",
            Self::Discovery => "discovery",
            Self::Interface => "interface",
        }
    }
}

struct Entry {
    mask: u32,
    name: &'static str,
    kind: Kind,
    client: &'static [&'static str],
    bridge: &'static [&'static str],
}

const fn entry(
    mask: u32,
    name: &'static str,
    kind: Kind,
    client: &'static [&'static str],
    bridge: &'static [&'static str],
) -> Entry {
    Entry {
        mask,
        name,
        kind,
        client,
        bridge,
    }
}

// Keep numbered entries in ascending bit order. Zero means this item has
// no discovery capability bit. An empty field list means no dedicated toggle.
const ENTRIES: &[Entry] = &[
    entry(
        REALITY_V2,
        NAME_REALITY_V2,
        Kind::Carrier,
        &["reality_enabled"],
        &["reality_enabled"],
    ),
    entry(
        QUIC_MASQUE,
        NAME_QUIC_MASQUE,
        Kind::Carrier,
        &["h3_enabled"],
        &["h3_enabled"],
    ),
    entry(
        WEBRTC,
        NAME_WEBRTC,
        Kind::Carrier,
        &["webrtc_signaling_host", "webrtc_ice_servers"],
        &["webrtc_enabled", "webrtc_ice_servers"],
    ),
    entry(
        SHADOWSOCKS_2022,
        NAME_SHADOWSOCKS_2022,
        Kind::Carrier,
        &["ss2022_psk_hex"],
        &["ss2022_psk_hex"],
    ),
    entry(
        DOH_TUNNEL,
        NAME_DOH_TUNNEL,
        Kind::Carrier,
        &["doh_front_domain"],
        &[],
    ),
    entry(
        OBFS_TCP,
        NAME_OBFS_TCP,
        Kind::Carrier,
        &[],
        &["obfs_enabled"],
    ),
    entry(OBFS4, NAME_OBFS4, Kind::Retired, &[], &[]),
    entry(
        WS_TUNNEL,
        NAME_WS_TUNNEL,
        Kind::Carrier,
        &["ws_enabled"],
        &["ws_enabled"],
    ),
    entry(
        HYSTERIA2,
        NAME_HYSTERIA2,
        Kind::Carrier,
        &["hysteria2_enabled"],
        &["hysteria2_enabled"],
    ),
    entry(
        VLESS,
        NAME_VLESS,
        Kind::Layer,
        &["vless_uuid_hex"],
        &["vless_uuid_hex"],
    ),
    entry(MEEK, NAME_MEEK, Kind::Carrier, &["meek_front_domain"], &[]),
    entry(
        CIRCUIT_RELAY,
        NAME_CIRCUIT_RELAY,
        Kind::Feature,
        &["circuit_relay"],
        &["circuit_relay_enabled"],
    ),
    entry(HLS, NAME_HLS, Kind::Retired, &[], &[]),
    entry(
        PROTEUS_REQUIRED,
        "proteus-required",
        Kind::Required,
        &["proteus"],
        &["proteus"],
    ),
    entry(
        0,
        "dnstt",
        Kind::Carrier,
        &["dnstt_enabled", "dnstt_domain", "dnstt_resolver"],
        &["dnstt_enabled", "dnstt_domain"],
    ),
    entry(0, "raw", Kind::Carrier, &["allow_insecure_raw"], &[]),
    entry(0, "session", Kind::Layer, &[], &[]),
    entry(
        0,
        "carrier-tls",
        Kind::Layer,
        &["carrier_tls", "carrier_tls_sni", "carrier_ech_config"],
        &[],
    ),
    entry(0, "listener-mux", Kind::Layer, &[], &["mux_enabled"]),
    entry(
        0,
        "padding",
        Kind::Layer,
        &["pad_enabled"],
        &["pad_enabled"],
    ),
    entry(
        0,
        "stream-mux",
        Kind::Layer,
        &["stream_mux_enabled"],
        &["stream_mux_enabled"],
    ),
    entry(
        0,
        "cbr-padding",
        Kind::Layer,
        &["pad_cbr_frame_bytes", "pad_cbr_interval_ms"],
        &["pad_cbr_frame_bytes", "pad_cbr_interval_ms"],
    ),
    entry(0, "token-refresh", Kind::Feature, &[], &["refresh_enabled"]),
    entry(0, "invite-claim", Kind::Feature, &[], &["claim_enabled"]),
    entry(
        0,
        "derived-ports",
        Kind::Feature,
        &[],
        &["derived_port_base", "derived_port_range"],
    ),
    entry(
        0,
        "onion-rendezvous",
        Kind::Feature,
        &[],
        &["onion_rendezvous_enabled"],
    ),
    entry(0, "invite", Kind::Discovery, &["invite", "invites"], &[]),
    entry(
        0,
        "static-bridge",
        Kind::Discovery,
        &["bridge_addr", "bridge_x25519_pk_hex"],
        &[],
    ),
    entry(
        0,
        "cohort",
        Kind::Discovery,
        &[],
        &["cohort_announcements_path"],
    ),
    entry(0, "nostr", Kind::Discovery, &["nostr_relays"], &[]),
    entry(
        0,
        "dns-txt",
        Kind::Discovery,
        &["dns_discovery_apexes"],
        &[],
    ),
    entry(0, "dht", Kind::Discovery, &["dht_enabled"], &[]),
    entry(0, "socks5", Kind::Interface, &["local_bind"], &[]),
    entry(0, "tun", Kind::Interface, &["tun_enabled"], &[]),
    entry(0, "admin", Kind::Interface, &[], &["admin_bind"]),
    entry(0, "management", Kind::Interface, &[], &[]),
    entry(0, "metrics", Kind::Interface, &[], &["metrics_bind"]),
    entry(
        0,
        "gossip",
        Kind::Interface,
        &[],
        &["gossip_bind", "gossip_peers"],
    ),
    entry(0, "diagnostics", Kind::Interface, &[], &["doctor_upstream"]),
];

pub(crate) const fn carrier_mask() -> u32 {
    let mut mask = 0;
    let mut i = 0;
    while i < ENTRIES.len() {
        if matches!(ENTRIES[i].kind, Kind::Carrier) {
            mask |= ENTRIES[i].mask;
        }
        i += 1;
    }
    mask
}

pub(crate) fn carrier_names(caps: u32) -> Vec<&'static str> {
    ENTRIES
        .iter()
        .filter(|e| e.kind == Kind::Carrier && caps & e.mask != 0)
        .map(|e| e.name)
        .collect()
}

/// Write the shared static protocol inventory. No config or session is loaded.
/// Accept only an optional JSON switch, without echoing untrusted arguments.
pub fn write_map(mut out: impl Write, args: &[String]) -> io::Result<()> {
    use mirage_spec::{
        DISCOVERY_EPOCH_SECONDS, MAX_FRAME_SIZE, RATCHET_EPOCH_SECONDS, SPEC_VERSION,
        TOKEN_GRACE_SECONDS, WIRE_VERSION,
    };
    use serde_json::json;
    match args {
        [] => {}
        [arg] if arg == "--json" => {
            let entries: Vec<_> = ENTRIES
                .iter()
                .map(|e| {
                    json!({
                        "name": e.name, "kind": e.kind.label(),
                        "bit": (e.mask != 0).then(|| e.mask.trailing_zeros()),
                        "client_fields": e.client, "bridge_fields": e.bridge,
                    })
                })
                .collect();
            let map = json!({
                "schema_version": 1, "spec_version": SPEC_VERSION,
                "cryptography": {
                    "noise": mirage_spec::NOISE_PATTERN,
                    "session_kem": "ML-KEM-768",
                    "kem_public_key_bytes": mirage_crypto::hybrid_kem::MLKEM_EK_BYTES,
                    "kem_ciphertext_bytes": mirage_crypto::hybrid_kem::MLKEM_CT_BYTES,
                    "discovery_signature": "Ed25519",
                    "hybrid_file_signatures": mirage_crypto::signing::ENABLED,
                },
                "session_wire_version": WIRE_VERSION, "max_frame_plaintext": MAX_FRAME_SIZE,
                "token_grace_seconds": TOKEN_GRACE_SECONDS, "ratchet_seconds": RATCHET_EPOCH_SECONDS,
                "discovery_epoch_seconds": DISCOVERY_EPOCH_SECONDS,
                "assigned_mask": MASK_DEFINED, "carrier_mask": MASK_CARRIERS, "entries": entries,
            });
            serde_json::to_writer_pretty(&mut out, &map)?;
            return writeln!(out);
        }
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "usage: --protocol-map [--json]",
            ))
        }
    }
    writeln!(out, "Mirage spec {SPEC_VERSION}   Session wire v{WIRE_VERSION}   Frame limit {MAX_FRAME_SIZE} bytes")?;
    writeln!(
        out,
        "Session {} + ML-KEM-768   Discovery Ed25519   Hybrid file signatures {}",
        mirage_spec::NOISE_PATTERN,
        if mirage_crypto::signing::ENABLED {
            "experimental"
        } else {
            "unavailable"
        }
    )?;
    writeln!(
        out,
        "Static inventory. A dash means no assigned bit or no dedicated field."
    )?;
    writeln!(
        out,
        "{:<4} {:<19} {:<13} {:<52} BRIDGE FIELDS",
        "BIT", "NAME", "KIND", "CLIENT FIELDS"
    )?;
    let fields = |f: &[&str]| {
        if f.is_empty() {
            "-".to_owned()
        } else {
            f.join(", ")
        }
    };
    for e in ENTRIES {
        let bit = if e.mask == 0 {
            "-".to_owned()
        } else {
            e.mask.trailing_zeros().to_string()
        };
        writeln!(
            out,
            "{bit:<4} {:<19} {:<13} {:<52} {}",
            e.name,
            e.kind.label(),
            fields(e.client),
            fields(e.bridge)
        )?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_covers_every_bit_once_in_wire_order() {
        let mut all = 0;
        let mut names = std::collections::HashSet::new();
        for e in ENTRIES {
            assert!(names.insert(e.name));
            if e.mask != 0 {
                assert!(e.mask.is_power_of_two() && e.mask > all);
                all |= e.mask;
            }
        }
        assert_eq!(all, MASK_DEFINED);
        assert_eq!(MASK_DEFINED, 0x3fff);
        assert_eq!(
            MASK_CARRIERS,
            MASK_DEFINED & !(OBFS4 | HLS | CIRCUIT_RELAY | PROTEUS_REQUIRED | VLESS)
        );
        assert_eq!(
            names_for_caps(REALITY_V2 | CIRCUIT_RELAY | PROTEUS_REQUIRED | OBFS4 | VLESS),
            vec![NAME_REALITY_V2]
        );
        assert!(names_for_caps(1 << 31 | HLS).is_empty());
    }

    #[test]
    fn both_formats_describe_the_same_static_entries() {
        let mut text = Vec::new();
        write_map(&mut text, &[]).unwrap();
        let text = String::from_utf8(text).unwrap();
        let mut bytes = Vec::new();
        write_map(&mut bytes, &["--json".to_owned()]).unwrap();
        let map: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        let rows = map["entries"].as_array().unwrap();
        assert_eq!(rows.len(), ENTRIES.len());
        for (row, e) in rows.iter().zip(ENTRIES) {
            assert!(text.contains(e.name));
            assert_eq!(row["name"], e.name);
            assert_eq!(row["bit"].is_null(), e.mask == 0);
        }
        assert_eq!(map["session_wire_version"], mirage_spec::WIRE_VERSION);
        assert_eq!(map["schema_version"], 1);
        assert_eq!(
            map["cryptography"]["hybrid_file_signatures"],
            mirage_crypto::signing::ENABLED
        );
        assert_eq!(map["cryptography"]["kem_public_key_bytes"], 1184);
        assert_eq!(map["cryptography"]["kem_ciphertext_bytes"], 1088);
        assert_eq!(map["carrier_mask"], MASK_CARRIERS);
        assert_eq!(map["assigned_mask"], MASK_DEFINED);
        assert_eq!(map["max_frame_plaintext"], mirage_spec::MAX_FRAME_SIZE);
        assert_eq!(
            map["discovery_epoch_seconds"],
            mirage_spec::DISCOVERY_EPOCH_SECONDS
        );
        let err = write_map(Vec::new(), &["private-input".to_string()]).unwrap_err();
        assert!(!err.to_string().contains("private-input"));
    }
}
