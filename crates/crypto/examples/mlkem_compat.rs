//! Offline cross-provider fixture for check_mlkem.mjs. Only ephemeral public
//! keys, ciphertexts and test comparison digests cross the process boundary.
use mirage_crypto::hybrid_kem::{generate_keypair, MlKemEk, MLKEM_CT_BYTES, MLKEM_EK_BYTES};
use mirage_crypto::sha2::{Digest, Sha256};
use std::io::{self, Read, Write};

fn main() -> io::Result<()> {
    let (public, private) = generate_keypair();
    let mut output = io::stdout().lock();
    output.write_all(&public.to_bytes())?;
    output.flush()?;

    let mut input = io::stdin().lock();
    let mut peer = [0; MLKEM_EK_BYTES];
    let mut ct = [0; MLKEM_CT_BYTES];
    input.read_exact(&mut peer)?;
    input.read_exact(&mut ct)?;
    let peer = MlKemEk::from_bytes(&peer).map_err(io::Error::other)?;
    let incoming = private.decapsulate(&ct);
    let (outgoing_ct, outgoing) = peer.encapsulate();
    output.write_all(&outgoing_ct)?;
    output.write_all(&Sha256::digest(incoming.as_bytes()))?;
    output.write_all(&Sha256::digest(outgoing.as_bytes()))?;
    output.flush()
}
