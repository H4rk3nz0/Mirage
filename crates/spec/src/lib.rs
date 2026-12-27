//! Session compatibility, frame limits and timing defaults.
//!
//! The package version identifies a build. The spec strings identify the
//! documented revision. Session compatibility depends on [`WIRE_VERSION`],
//! which both peers check for exact equality during the handshake.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

/// Revision of the protocol specification implemented by this build.
pub const SPEC_VERSION: &str = "0.1.0";

/// Earliest documented spec revision supported by this implementation.
/// The session handshake carries only the numeric [`WIRE_VERSION`].
pub const MIN_SUPPORTED_SPEC_VERSION: &str = "0.1.0";

/// Session wire version encoded as a big-endian u16 in handshake messages 1
/// and 2. Both endpoints reject any other value. Discovery records and
/// individual carriers have their own format rules.
pub const WIRE_VERSION: u16 = 1;

/// Noise parameter string used by both v1 peers and the offline inventory.
pub const NOISE_PATTERN: &str = "Noise_XX_25519_ChaChaPoly_SHA256";

/// Default session ratchet interval in seconds. The stream checks elapsed
/// time when writing and may use a caller-specified interval.
pub const RATCHET_EPOCH_SECONDS: u64 = 3600;

/// Default clock-skew allowance in seconds for signed token expiries.
/// The verifier rejects a token once the current time exceeds its signed
/// expiry plus this allowance. Other validation rules still apply.
pub const TOKEN_GRACE_SECONDS: u64 = 60;

/// Duration of a discovery rendezvous epoch in seconds.
pub const DISCOVERY_EPOCH_SECONDS: u64 = 3600;

/// Historical alias retained for downstream callers. A token's lifetime
/// comes from its signed expiry and can span multiple discovery epochs.
pub const CAPABILITY_TOKEN_WINDOW_SECONDS: u64 = DISCOVERY_EPOCH_SECONDS;

/// Maximum session frame size (bytes, plaintext).
///
/// Excludes the length prefix and authentication tags. The session stream
/// splits larger writes across frames. A frame can span many TCP segments.
pub const MAX_FRAME_SIZE: usize = 16 * 1024;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[allow(clippy::const_is_empty)] // deliberately asserts the version consts are populated
    fn versions_are_present() {
        assert!(!SPEC_VERSION.is_empty());
        assert!(!MIN_SUPPORTED_SPEC_VERSION.is_empty());
    }

    #[test]
    fn session_v1_limits_and_defaults() {
        assert_eq!(WIRE_VERSION, 1);
        assert_eq!(MAX_FRAME_SIZE, 16_384);
        assert_eq!(RATCHET_EPOCH_SECONDS, 3_600);
        assert_eq!(DISCOVERY_EPOCH_SECONDS, 3_600);
        assert_eq!(TOKEN_GRACE_SECONDS, 60);
        assert_eq!(CAPABILITY_TOKEN_WINDOW_SECONDS, DISCOVERY_EPOCH_SECONDS);
    }
}
