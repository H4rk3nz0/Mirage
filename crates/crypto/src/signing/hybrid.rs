//! Preview v1 file format. Both providers sign and verify the same bytes.
//! The caller supplies the trusted key independently of the signature.

use super::{Purpose, MAX_DOCUMENT_BYTES};
use ed25519_dalek as ed;
use ml_dsa::{Keypair, MlDsa65, Signer, Verifier};
use zeroize::Zeroizing;

const SECRET: &[u8; 8] = b"MRSK0001";
const PUBLIC: &[u8; 8] = b"MRPK0001";
const SIGNATURE: &[u8; 8] = b"MRSG0001";
const DOMAIN: &[u8] = b"mirage-file-ed25519-ml-dsa-65-v1\0";
const INVALID: &str = "hybrid signature verification failed";

/// Version header and two independently generated 32-byte seeds.
pub const SECRET_LEN: usize = 8 + 32 + 32;
/// Version header, Ed25519 public key and ML-DSA-65 public key.
pub const PUBLIC_LEN: usize = 8 + 32 + 1952;
/// Version header, Ed25519 signature and ML-DSA-65 signature.
pub const SIGNATURE_LEN: usize = 8 + 64 + 3309;

/// Create a new file signing identity. Never reuse a bridge identity here.
pub fn generate() -> Result<Zeroizing<Vec<u8>>, &'static str> {
    let mut key = Zeroizing::new(vec![0; SECRET_LEN]);
    key[..8].copy_from_slice(SECRET);
    getrandom::fill(&mut key[8..]).map_err(|_| "OS randomness unavailable")?;
    Ok(key)
}

struct Keys {
    ed: ed::SigningKey,
    pq: ml_dsa::SigningKey<MlDsa65>,
}

impl Keys {
    fn load(secret: &[u8]) -> Result<Self, &'static str> {
        let error = "invalid file signing key";
        if secret.len() != SECRET_LEN || !secret.starts_with(SECRET) {
            return Err(error);
        }
        let first = secret[8..40].try_into().map_err(|_| error)?;
        let second = Zeroizing::new(ml_dsa::Seed::try_from(&secret[40..]).map_err(|_| error)?);
        Ok(Self {
            ed: ed::SigningKey::from_bytes(first),
            pq: ml_dsa::SigningKey::from_seed(&second),
        })
    }

    fn public(&self) -> Vec<u8> {
        let mut result = Vec::with_capacity(PUBLIC_LEN);
        result.extend_from_slice(PUBLIC);
        result.extend_from_slice(self.ed.verifying_key().as_bytes());
        result.extend_from_slice(&self.pq.verifying_key().encode());
        result
    }
}

/// Export the public key for distribution over an independent trusted channel.
pub fn public_key(secret: &[u8]) -> Result<Vec<u8>, &'static str> {
    Ok(Keys::load(secret)?.public())
}

fn message(
    purpose: Purpose,
    public: &[u8],
    document: &[u8],
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    if document.is_empty() || document.len() > MAX_DOCUMENT_BYTES {
        return Err("empty or oversized document");
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(
        DOMAIN.len() + 1 + PUBLIC_LEN + document.len(),
    ));
    bytes.extend_from_slice(DOMAIN);
    bytes.push(purpose as u8);
    bytes.extend_from_slice(public);
    bytes.extend_from_slice(document);
    Ok(bytes)
}

/// Sign a purpose, the complete public key pair and a byte-exact document.
pub fn sign(purpose: Purpose, secret: &[u8], document: &[u8]) -> Result<Vec<u8>, &'static str> {
    use ed25519_dalek::Signer as _;
    let keys = Keys::load(secret)?;
    let public = keys.public();
    let input = message(purpose, &public, document)?;
    let ed = keys
        .ed
        .try_sign(&input)
        .map_err(|_| "Ed25519 signing failed")?;
    let pq = keys
        .pq
        .try_sign(&input)
        .map_err(|_| "ML-DSA-65 signing failed")?;
    let mut bytes = Vec::with_capacity(SIGNATURE_LEN);
    bytes.extend_from_slice(SIGNATURE);
    bytes.extend_from_slice(&ed.to_bytes());
    bytes.extend_from_slice(&pq.encode());
    drop(input);
    verify(purpose, &public, document, &bytes)?;
    Ok(bytes)
}

/// Accept exactly one supported format. Both signatures are mandatory.
pub fn verify(
    purpose: Purpose,
    public: &[u8],
    document: &[u8],
    signature: &[u8],
) -> Result<(), &'static str> {
    if public.len() != PUBLIC_LEN
        || !public.starts_with(PUBLIC)
        || signature.len() != SIGNATURE_LEN
        || !signature.starts_with(SIGNATURE)
    {
        return Err(INVALID);
    }
    let input = message(purpose, public, document)?;
    let ed = ed::VerifyingKey::try_from(&public[8..40]).map_err(|_| INVALID)?;
    let sig = ed::Signature::from_slice(&signature[8..72]).map_err(|_| INVALID)?;
    ed.verify_strict(&input, &sig).map_err(|_| INVALID)?;
    let encoded =
        ml_dsa::EncodedVerifyingKey::<MlDsa65>::try_from(&public[40..]).map_err(|_| INVALID)?;
    let pq = ml_dsa::VerifyingKey::<MlDsa65>::decode(&encoded);
    let sig = ml_dsa::Signature::<MlDsa65>::try_from(&signature[72..]).map_err(|_| INVALID)?;
    pq.verify(&input, &sig).map_err(|_| INVALID)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_signatures_and_trusted_keys_are_required() {
        fn wipe<T: zeroize::ZeroizeOnDrop>() {}
        wipe::<ed::SigningKey>();
        wipe::<ml_dsa::SigningKey<MlDsa65>>();
        let purpose = Purpose::ClientConfig;
        let doc = b"{}\n";
        let secret = generate().unwrap();
        let public = public_key(&secret).unwrap();
        let signature = sign(purpose, &secret, doc).unwrap();
        assert_eq!(public.len(), PUBLIC_LEN);
        assert_eq!(signature.len(), SIGNATURE_LEN);
        verify(purpose, &public, doc, &signature).unwrap();
        for index in [7, 8, 72] {
            let mut changed = signature.clone();
            changed[index] ^= 1;
            assert!(verify(purpose, &public, doc, &changed).is_err());
        }
        assert!(verify(purpose, &public, doc, &signature[..72]).is_err());
        assert!(verify(purpose, &public, b"{}", &signature).is_err());
        assert!(verify(Purpose::BridgeConfig, &public, doc, &signature).is_err());
        assert!(verify(Purpose::ReleaseManifest, &public, doc, &signature).is_err());
        let other = public_key(&generate().unwrap()).unwrap();
        assert!(verify(purpose, &other, doc, &signature).is_err());
    }
}
