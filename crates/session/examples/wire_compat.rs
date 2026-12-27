//! One side of the offline v1 compatibility test. Run via check_session_interop.mjs.
//! The credentials and clock are public test fixtures. Stdout carries only wire bytes.

use mirage_crypto::ed25519_dalek::SigningKey;
use mirage_crypto::x25519_dalek::{PublicKey, StaticSecret};
use mirage_discovery::replay::ReplaySet;
use mirage_discovery::token::sign_token;
use mirage_discovery::token_fs::{EpochSigner, EpochSubkeyCert};
use mirage_session::wire::{MSG_1_LEN, MSG_2_LEN, MSG_3_LEN_WITH_FS_TOKEN, MSG_3_LEN_WITH_TOKEN};
use mirage_session::{
    AcceptedTokenKind, HandshakeInitiator, HandshakeResponder, Role, SessionFramer, TokenVerifier,
    AEAD_TAG_LEN, MAX_FRAME_PLAINTEXT,
};
use std::io::{self, Read, Write};
use zeroize::Zeroizing;

const NOW: u64 = 1_700_000_000;
const TOKEN_ID: [u8; 32] = [0x11; 32];
const CLIENT: [u8; 32] = [0x22; 32];
const BRIDGE: [u8; 32] = [0x33; 32];

fn read(len: usize) -> io::Result<Vec<u8>> {
    let mut bytes = vec![0; len];
    io::stdin().read_exact(&mut bytes)?;
    Ok(bytes)
}

fn write(bytes: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(bytes)?;
    out.flush()
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let role = match args.next().as_deref() {
        Some("--describe") if args.next().is_none() => {
            println!(
                "stream-eof-v1 {} {}",
                env!("CARGO_PKG_VERSION"),
                mirage_spec::WIRE_VERSION
            );
            return Ok(());
        }
        Some("initiator") => Role::Initiator,
        Some("responder") => Role::Responder,
        _ => return Err("expected initiator or responder".into()),
    };
    let fs = match args.next().as_deref() {
        Some("legacy") => false,
        Some("fs") => true,
        _ => return Err("expected legacy or fs".into()),
    };
    let check_eof = match args.next().as_deref() {
        None => false,
        Some("--stream-eof") if args.next().is_none() => true,
        _ => return Err("unknown fixture option".into()),
    };
    let operator = SigningKey::from_bytes(&[0x44; 32]);
    let identity = SigningKey::from_bytes(&[0x55; 32])
        .verifying_key()
        .to_bytes();
    let m3_len = if fs {
        MSG_3_LEN_WITH_FS_TOKEN
    } else {
        MSG_3_LEN_WITH_TOKEN
    };
    let keys = match role {
        Role::Initiator => {
            let remote = PublicKey::from(&StaticSecret::from(BRIDGE)).to_bytes();
            let mut peer = if fs {
                let seed = Zeroizing::new([0x66; 32]);
                let pk = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
                let cert = EpochSubkeyCert::mint(&operator, 1, pk, NOW + 7200);
                let signer = EpochSigner::new(seed, cert)?;
                let token = signer.sign_token(TOKEN_ID, identity, NOW + 3600);
                HandshakeInitiator::new_fs(&CLIENT, &remote, &token)?
            } else {
                let token = sign_token(TOKEN_ID, identity, NOW + 3600, &operator);
                HandshakeInitiator::new(&CLIENT, &remote, &token)?
            };
            write(&peer.write_message_1()?)?;
            peer.read_message_2(&read(MSG_2_LEN)?)?;
            let (m3, keys) = peer.write_message_3()?;
            assert_eq!(m3.len(), m3_len);
            write(&m3)?;
            keys
        }
        Role::Responder => {
            let mut peer =
                HandshakeResponder::new(&BRIDGE, &identity, operator.verifying_key().as_bytes())?;
            peer.read_message_1(&read(MSG_1_LEN)?)?;
            write(&peer.write_message_2()?)?;
            let mut replay = ReplaySet::new(16);
            let mut verifier = TokenVerifier::new(&mut replay, NOW);
            let keys = peer.read_message_3(&read(m3_len)?, &mut verifier)?;
            assert_eq!(verifier.last_accepted_token_id, Some(TOKEN_ID));
            assert_eq!(
                verifier.last_accepted_kind,
                Some(AcceptedTokenKind::Bootstrap)
            );
            keys
        }
    };

    // Only the initiator advances explicitly. Its peer must follow on receipt.
    let mut framer = SessionFramer::from_session_keys(keys, role)?;
    for (epoch, size) in [(0, 1), (1, MAX_FRAME_PLAINTEXT)] {
        let request = vec![0x71; size];
        let response = vec![0x82; size];
        let frame_len = 2 + size + 2 * AEAD_TAG_LEN;
        if role == Role::Initiator {
            if epoch == 1 {
                framer.advance_epoch()?;
            }
            write(&framer.send(&request)?)?;
            assert!(framer.recv(&read(frame_len)?)? == response);
        } else {
            assert!(framer.recv(&read(frame_len)?)? == request);
            write(&framer.send(&response)?)?;
        }
        assert_eq!(framer.current_epoch(), epoch);
    }
    if check_eof {
        tokio::runtime::Builder::new_current_thread()
            .build()?
            .block_on(stream_close(framer, role))?;
    }
    Ok(())
}

// The parent pipes the two processes together, with a deadline. Once the
// initiator flushes and exits its stdout closes. Verify that the other
// version's stream delivers the complete final record followed by EOF.
async fn stream_close(framer: SessionFramer, role: Role) -> io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let pipes = tokio::io::join(tokio::io::stdin(), tokio::io::stdout());
    let mut stream = mirage_session::SessionStream::new(framer, pipes);
    const FINAL: &[u8] = b"end of synthetic session";
    if role == Role::Initiator {
        stream.write_all(FINAL).await?;
        stream.shutdown().await?;
    } else {
        let mut buf = [0; FINAL.len()];
        stream.read_exact(&mut buf).await?;
        assert_eq!(buf, FINAL);
        assert_eq!(stream.read(&mut [0]).await?, 0);
    }
    Ok(())
}
