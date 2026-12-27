//! ML-KEM-768 wrapper providing a stable in-tree API.
//!
//! Keep upstream RNG and array types internal. The public key and ciphertext
//! have fixed v1 encodings. Secret outputs belong to a single owner until
//! a caller borrows them for key derivation.

use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport},
    EncapsulationKey, MlKem768,
};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// ML-KEM-768 encapsulation key wire length.
pub const MLKEM_EK_BYTES: usize = 1184;
/// ML-KEM-768 ciphertext wire length.
pub const MLKEM_CT_BYTES: usize = 1088;
/// ML-KEM-768 shared secret length.
pub const MLKEM_SS_BYTES: usize = 32;

/// ML-KEM-768 decapsulation key. Zeroized on drop by upstream.
pub struct MlKemDk(<MlKem768 as Kem>::DecapsulationKey);

/// ML-KEM-768 encapsulation key (public, wire-serializable).
#[derive(Clone)]
pub struct MlKemEk(<MlKem768 as Kem>::EncapsulationKey);

/// Generate a fresh ML-KEM-768 keypair using the OS RNG (via `getrandom`).
pub fn generate_keypair() -> (MlKemEk, MlKemDk) {
    let (dk, ek) = MlKem768::generate_keypair();
    (MlKemEk(ek), MlKemDk(dk))
}

impl MlKemEk {
    /// Serialize to wire bytes.
    pub fn to_bytes(&self) -> [u8; MLKEM_EK_BYTES] {
        let exported = self.0.to_bytes();
        let mut out = [0u8; MLKEM_EK_BYTES];
        out.copy_from_slice(exported.as_slice());
        out
    }

    /// Parse from wire bytes. Returns an error if the key fails validation.
    pub fn from_bytes(bytes: &[u8; MLKEM_EK_BYTES]) -> Result<Self, &'static str> {
        use ml_kem::array::Array;
        let arr = Array::try_from(bytes.as_slice()).map_err(|_| "ek length mismatch")?;
        let ek = EncapsulationKey::<MlKem768>::new(&arr).map_err(|_| "ek validation failed")?;
        Ok(Self(ek))
    }

    /// Encapsulate using the OS RNG (via `getrandom`).
    ///
    /// The returned secret is erased on drop, including early returns.
    pub fn encapsulate(&self) -> ([u8; MLKEM_CT_BYTES], MlKemSharedSecret) {
        let (ct, mut ss) = self.0.encapsulate();
        let secret = MlKemSharedSecret::take_from(&mut ss);
        let mut bytes = [0u8; MLKEM_CT_BYTES];
        bytes.copy_from_slice(ct.as_slice());
        (bytes, secret)
    }
}

impl MlKemDk {
    /// Decapsulate a fixed-length ciphertext. ML-KEM uses implicit rejection.
    /// Application data still requires authenticated session processing.
    pub fn decapsulate(&self, ct: &[u8; MLKEM_CT_BYTES]) -> MlKemSharedSecret {
        let mut ss = self
            .0
            .decapsulate_slice(ct)
            .expect("ciphertext length is a compile-time constant");
        MlKemSharedSecret::take_from(&mut ss)
    }
}

/// One owned ML-KEM secret. Moving it transfers the allocation instead of
/// copying the secret bytes. Do not add Debug, Clone or serialization here.
///
/// ```compile_fail
/// use mirage_crypto::hybrid_kem::MlKemSharedSecret;
/// println!("{:?}", MlKemSharedSecret::default());
/// ```
///
/// ```compile_fail
/// use mirage_crypto::hybrid_kem::MlKemSharedSecret;
/// let secret = MlKemSharedSecret::default();
/// let moved = secret;
/// let second_owner = secret;
/// ```
#[derive(Default)]
pub struct MlKemSharedSecret(Box<Zeroizing<[u8; MLKEM_SS_BYTES]>>);

impl MlKemSharedSecret {
    /// Import raw bytes. Callers remain responsible for any copies they keep.
    pub fn new(mut bytes: [u8; MLKEM_SS_BYTES]) -> Self {
        let mut secret = Self::default();
        secret.0.copy_from_slice(&bytes);
        bytes.zeroize();
        secret
    }

    // A reference to the provider's buffer avoids another by-value argument.
    fn take_from(source: &mut ml_kem::kem::SharedKey<MlKem768>) -> Self {
        let mut secret = Self::default();
        secret.0.copy_from_slice(source.as_slice());
        source.as_mut_slice().zeroize();
        secret
    }

    /// Borrow the secret for a key derivation without taking a copy.
    pub fn as_bytes(&self) -> &[u8; MLKEM_SS_BYTES] {
        &self.0
    }
}

impl Zeroize for MlKemSharedSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

// The owned Zeroizing buffer wipes itself before Box deallocates it.
impl ZeroizeOnDrop for MlKemSharedSecret {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let (ek, dk) = generate_keypair();
        let (ct, ss_a) = ek.encapsulate();
        let ss_b = dk.decapsulate(&ct);
        assert!(ss_a.as_bytes() == ss_b.as_bytes());
    }

    #[test]
    fn ek_serialization_roundtrip() {
        let (ek, dk) = generate_keypair();
        let bytes = ek.to_bytes();
        let ek2 = MlKemEk::from_bytes(&bytes).expect("reparse");
        // Encapsulating against the reparsed EK and decapsulating with original DK
        // must still succeed - proves the reconstructed EK is identical.
        let (ct, ss_a) = ek2.encapsulate();
        let ss_b = dk.decapsulate(&ct);
        assert!(ss_a.as_bytes() == ss_b.as_bytes());
    }

    #[test]
    fn different_encapsulations_yield_different_ct() {
        let (ek, _) = generate_keypair();
        let (ct1, _) = ek.encapsulate();
        let (ct2, _) = ek.encapsulate();
        assert_ne!(ct1, ct2, "ML-KEM encapsulation is randomized");
    }

    #[test]
    fn tampered_ciphertext_does_not_match() {
        let (ek, dk) = generate_keypair();
        let (mut ct, ss_a) = ek.encapsulate();
        ct[0] ^= 0x01;
        let ss_b = dk.decapsulate(&ct);
        assert!(ss_a.as_bytes() != ss_b.as_bytes());
    }

    #[test]
    fn provider_and_session_secret_lifetimes() {
        fn requires_wipe<T: ZeroizeOnDrop>() {}
        requires_wipe::<<MlKem768 as Kem>::DecapsulationKey>();
        requires_wipe::<MlKemSharedSecret>();
        let mut original = ml_kem::kem::SharedKey::<MlKem768>::default();
        original.fill(0xAB);
        let mut secret = MlKemSharedSecret::take_from(&mut original);
        assert!(original.iter().all(|&b| b == 0));
        assert!(secret.as_bytes().iter().all(|&b| b == 0xAB));
        secret.zeroize();
        assert!(secret.as_bytes().iter().all(|&b| b == 0));
    }
}
