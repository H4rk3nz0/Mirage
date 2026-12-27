//! Detached signatures for offline deployment files. The preview provider is
//! opt-in. A default build must reject a verification request before any read.

use zeroize::Zeroizing;

/// Whether this build has the optional offline signature provider.
pub const ENABLED: bool = cfg!(feature = "experimental-pq");

/// The application selects the accepted purpose, never the input file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Purpose {
    /// Client JSON including any embedded private invite.
    ClientConfig = 1,
    /// Bridge configuration (keep this document private).
    BridgeConfig = 2,
    /// SHA256SUMS.txt for a release.
    ReleaseManifest = 3,
}

/// Maximum input file size, excluding the separate public key and signature.
pub const MAX_DOCUMENT_BYTES: usize = 16 * 1024 * 1024;

#[cfg(feature = "experimental-pq")]
mod hybrid;
#[cfg(feature = "experimental-pq")]
pub use hybrid::*;

/// Authenticate exact configuration bytes or refuse when no provider was built.
/// The caller must deserialize the returned buffer without reopening the path.
pub fn read_verified_config(
    public_path: &str,
    signature_path: &str,
    config_path: &str,
    purpose: Purpose,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    #[cfg(not(feature = "experimental-pq"))]
    {
        let _ = (public_path, signature_path, config_path, purpose);
        Err("signed configuration requires a build with --features experimental-pq")
    }
    #[cfg(feature = "experimental-pq")]
    {
        if purpose == Purpose::ReleaseManifest {
            return Err("expected a configuration purpose");
        }
        let public = read_bounded(public_path, PUBLIC_LEN)?;
        let signature = read_bounded(signature_path, SIGNATURE_LEN)?;
        let config = read_bounded(config_path, MAX_DOCUMENT_BYTES)?;
        verify(purpose, &public, &config, &signature)?;
        Ok(config)
    }
}

/// Load one bounded regular file into a buffer that is wiped on every exit.
#[cfg(feature = "experimental-pq")]
pub fn read_bounded(
    path: impl AsRef<std::path::Path>,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, &'static str> {
    use std::io::Read;
    let path = path.as_ref();
    if !path
        .symlink_metadata()
        .map_err(|_| "cannot inspect input")?
        .is_file()
    {
        return Err("input must be a regular file");
    }
    let file = std::fs::File::open(path).map_err(|_| "cannot open input")?;
    let info = file.metadata().map_err(|_| "cannot inspect opened input")?;
    if !info.is_file() || info.len() > limit.min(MAX_DOCUMENT_BYTES) as u64 {
        return Err("invalid or oversized input");
    }
    let len = info.len() as usize;
    let mut bytes = Zeroizing::new(Vec::with_capacity(len + 1));
    file.take(info.len() + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read input")?;
    if bytes.len() != len {
        return Err("input size changed while reading");
    }
    Ok(bytes)
}

#[cfg(all(test, not(feature = "experimental-pq")))]
#[test]
fn disabled_provider_never_falls_back_to_unsigned_loading() {
    let error = read_verified_config("", "", "", Purpose::BridgeConfig).unwrap_err();
    assert!(error.contains("experimental-pq"));
}
