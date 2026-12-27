//! Inspect one final replay CSV locally, using the same parser and carrier
//! accounting as the paced channel. No connection is opened.
use mirage_transport_reality::{
    paced::Carrier,
    pacer::{Dir, MeasuredProfile},
};
use std::{env, fs, io};

fn main() -> io::Result<()> {
    let usage = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "usage: replay_budget <profile.csv> [tls|raw|ss2022|ws|wss]",
        )
    };
    let mut args = env::args_os().skip(1);
    let path = args.next().ok_or_else(usage)?;
    let mode = args.next().unwrap_or_else(|| "tls".into());
    if args.next().is_some() {
        return Err(usage());
    }
    let profile = MeasuredProfile::from_csv(&fs::read_to_string(path)?)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no replay records"))?;
    let mut usable = true;
    for dir in [Dir::Up, Dir::Down] {
        let ws = if dir == Dir::Up {
            Carrier::websocket_client()
        } else {
            Carrier::websocket_server()
        };
        let carrier = match mode.to_str() {
            Some("tls") => Carrier::tls(),
            Some("raw") => Carrier::raw(),
            Some("ss2022") => Carrier::ss2022(),
            Some("ws") => ws,
            Some("wss") => ws.over_tls(),
            _ => return Err(usage()),
        };
        match carrier.replay_budget(&profile.tokens, dir) {
            Ok(b) => {
                let seconds = b.cycle.as_secs_f64();
                println!(
                    "{dir:?} records={} cycle_s={seconds:.3} wire_Bps={:.1} payload_ceiling_Bps={:.1} max_gap_ms={:.2}",
                    b.records,
                    b.wire_bytes as f64 / seconds,
                    b.payload_bytes as f64 / seconds,
                    b.max_gap.as_secs_f64() * 1000.0,
                );
            }
            Err(e) => {
                eprintln!("{dir:?} {e}");
                usable = false;
            }
        }
    }
    if !usable {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unusable bidirectional replay",
        ));
    }
    Ok(())
}
