//! Mobile FFI for Mirage.
//!
//! [`MirageVpn`] runs [`mirage_client`] with the host app's JSON configuration.
//! The platform determines how packets reach the tunnel.
//!
//! - On Android, a Kotlin `VpnService` passes its TUN file descriptor through
//!   JNI. The app retains ownership of the descriptor and calls
//!   `VpnService.protect(fd)` for each carrier socket to prevent routing loops.
//! - On iOS, a Swift `NEPacketTunnelProvider` exchanges packets with
//!   [`mirage_tun::ChannelTun`] through the XCFramework's `mirage_vpn_*` C ABI.
//!   See `bindings/ios/PacketTunnelProvider.swift` for the callback lifecycle.
//!
//! # Safety
//! The crate uses `deny(unsafe_code)` so JNI and C pointer handling can opt
//! in locally. The upstream crates handle the protocol in safe Rust.

#![deny(unsafe_code)]
#![warn(missing_docs)]

use tokio_util::sync::CancellationToken;

#[cfg(unix)]
pub mod android;

#[cfg(unix)]
mod cabi;

/// A running Mirage VPN instance. Opaque to the host: created by a `start_*`
/// entry point, torn down by [`MirageVpn::stop`]. Holds the Tokio runtime that
/// drives the tunnel and a [`CancellationToken`] that stops it.
pub struct MirageVpn {
    runtime: tokio::runtime::Runtime,
    shutdown: CancellationToken,
    /// Present only in packet-flow (iOS) mode: the sink app-outbound packets are
    /// pushed into via [`MirageVpn::push_inbound`].
    inbound: Option<mirage_tun::ChannelTunSink>,
}

impl MirageVpn {
    /// Start the VPN on an OS-provided TUN **file descriptor** (the Android
    /// `VpnService` model).
    ///
    /// - `config_json` is the same JSON schema a desktop `mirage-client` reads.
    /// - `tun_fd` is the fd from `VpnService.establish()` (already configured
    ///   with address/MTU/routes by the app). Mirage does NOT close it or touch
    ///   routing - the app owns both.
    /// - `protector` is called with each carrier socket's fd before it connects,
    ///   so the host can `VpnService.protect()` it (returns `true` on success).
    ///   Passing `None` on Android will loop traffic back into the tunnel - it
    ///   is only correct to omit on a host that does no VPN-side routing.
    ///
    /// # Errors
    /// Returns a human-readable message if the config is invalid, the pool
    /// cannot be built, the fd cannot be adopted, or the runtime cannot start.
    #[cfg(unix)]
    pub fn start_fd<P>(
        config_json: &str,
        tun_fd: std::os::unix::io::RawFd,
        protector: Option<P>,
    ) -> Result<Self, String>
    where
        P: Fn(i32) -> bool + Send + Sync + 'static,
    {
        let cfg = mirage_client::Config::from_json(config_json)?;
        let mtu = cfg.tun_mtu();
        if let Some(p) = protector {
            mirage_client::set_socket_protector(p);
        }
        // The app keeps ownership of the ParcelFileDescriptor, so do not close
        // the fd on drop here.
        let dev = mirage_tun::OsTun::from_fd(tun_fd, mtu, false).map_err(|e| e.to_string())?;
        Self::spawn(cfg, dev, mtu, None)
    }

    /// Start the VPN in **packet-flow** mode (the iOS `NEPacketTunnelProvider`
    /// model): the host delivers app packets by pushing them via
    /// [`MirageVpn::push_inbound`], and each packet the tunnel produces for
    /// delivery to apps is handed to `on_outbound`.
    ///
    /// - `config_json` - the desktop client's JSON schema.
    /// - `mtu_hint` - the tunnel MTU; `0` uses the config's `tun_mtu`.
    /// - `on_outbound` - invoked with each outbound IP packet (write it via
    ///   `packetFlow.writePackets`). Called from a Tokio worker thread.
    ///
    /// # Errors
    /// Returns a message if the config is invalid, the pool cannot be built,
    /// or the runtime cannot start.
    pub fn start_packet_flow<W>(
        config_json: &str,
        mtu_hint: usize,
        on_outbound: W,
    ) -> Result<Self, String>
    where
        W: Fn(&[u8]) + Send + 'static,
    {
        let cfg = mirage_client::Config::from_json(config_json)?;
        let mtu = if mtu_hint > 0 {
            mtu_hint
        } else {
            cfg.tun_mtu()
        };
        let (device, handle) = mirage_tun::ChannelTun::new(mtu, 512);
        let sink = handle.inbound_sink();
        let vpn = Self::spawn(cfg, device, mtu, Some(sink))?;
        // Detach the drain. The VPN's cancellation token controls its lifetime.
        drop(vpn.spawn_outbound(handle, on_outbound));
        Ok(vpn)
    }

    fn spawn_outbound<W>(
        &self,
        mut handle: mirage_tun::ChannelTunHandle,
        on_outbound: W,
    ) -> tokio::task::JoinHandle<()>
    where
        W: Fn(&[u8]) + Send + 'static,
    {
        let sd = self.shutdown.clone();
        self.runtime.spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    () = sd.cancelled() => break,
                    pkt = handle.next_outbound() => match pkt {
                        Some(p) => on_outbound(&p),
                        None => break,
                    },
                }
            }
        })
    }

    /// Push an app-outbound IP packet into the tunnel (packet-flow mode only).
    /// Returns `false` if the queue is full (dropped) or not in packet-flow mode.
    #[must_use]
    pub fn push_inbound(&self, pkt: Vec<u8>) -> bool {
        self.inbound.as_ref().is_some_and(|s| s.try_push(pkt))
    }

    /// Start the VPN driving a caller-provided [`mirage_tun::TunDevice`]. The
    /// fd and packet-flow entry points both funnel through here.
    fn spawn<D>(
        cfg: mirage_client::Config,
        device: D,
        mtu: usize,
        inbound: Option<mirage_tun::ChannelTunSink>,
    ) -> Result<Self, String>
    where
        D: mirage_tun::TunDevice + Send + 'static,
    {
        let client = mirage_client::Client::new(cfg)?;
        let vpn = Self::with_runtime(inbound)?;
        let sd = vpn.shutdown.clone();
        vpn.runtime.spawn(async move {
            match client.run_tun(device, mtu, sd).await {
                Ok(()) => tracing::info!("mirage vpn: tunnel stopped"),
                Err(e) => tracing::error!(error = %e, "mirage vpn: tunnel ended with error"),
            }
        });
        Ok(vpn)
    }

    fn with_runtime(inbound: Option<mirage_tun::ChannelTunSink>) -> Result<Self, String> {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("tokio runtime: {e}"))?;
        Ok(Self {
            runtime,
            shutdown: CancellationToken::new(),
            inbound,
        })
    }

    /// Signal shutdown and tear the tunnel down, giving in-flight tasks a brief
    /// grace period before the runtime is dropped.
    pub fn stop(self) {
        self.shutdown.cancel();
        self.runtime
            .shutdown_timeout(std::time::Duration::from_secs(2));
    }
}

/// FFI ABI/library version, exposed so a host can sanity-check the linked core.
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_nonempty() {
        assert!(!super::version().is_empty());
    }

    // The C ABI version string must be NUL-terminated and match the crate.
    #[cfg(unix)]
    #[test]
    fn cabi_version_matches() {
        let ptr = super::cabi::mirage_vpn_version();
        // SAFETY (test-only): the pointer is a 'static NUL-terminated string.
        #[allow(unsafe_code)]
        let s = unsafe { std::ffi::CStr::from_ptr(ptr) }.to_str().unwrap();
        assert_eq!(s, super::version());
    }

    #[test]
    fn packet_flow_rejects_bad_config() {
        assert!(super::MirageVpn::start_packet_flow("not json", 1400, |_| {}).is_err());
    }

    // The fixture owns the device in place of the client and IP stack.
    // Holding off recv makes queue saturation independent of task scheduling.
    fn exercise_packet_flow(cancel_first: bool) {
        use mirage_tun::{ChannelTun, TunDevice, TunError};
        use std::time::Duration;
        use tokio::sync::mpsc;

        let (mut device, handle) = ChannelTun::new(64, 2);
        let vpn = super::MirageVpn::with_runtime(Some(handle.inbound_sink()))
            .expect("packet-flow runtime must start");
        let shutdown = vpn.shutdown.clone();
        let (tx, mut replies) = mpsc::channel(2);
        let mut drain = vpn.spawn_outbound(handle, move |packet| {
            tx.try_send(packet.to_vec()).expect("unexpected callback");
        });

        vpn.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let mut buf = [0; 64];
                for first in [1u8, 3, 5, 7] {
                    assert!(vpn.push_inbound(vec![first, 0xa5]));
                    assert!(vpn.push_inbound(vec![first + 1, 0xa5]));
                    assert!(!vpn.push_inbound(vec![0xff]));
                    for id in [first, first + 1] {
                        let n = device.recv(&mut buf).await.unwrap();
                        assert_eq!(&buf[..n], &[id, 0xa5]);
                        device.send(&[0x5a, id]).await.unwrap();
                        assert_eq!(replies.recv().await.unwrap(), [0x5a, id]);
                    }
                }
                if cancel_first {
                    // Only cancellation can end the drain while the device
                    // and runtime are both still alive.
                    shutdown.cancel();
                    (&mut drain).await.expect("outbound task panicked");
                    assert!(matches!(device.send(&[0xff]).await, Err(TunError::Closed)));
                }
            })
            .await
            .expect("packet-flow fixture stalled");
        });
        vpn.stop();
        assert!(shutdown.is_cancelled());
        assert!(drain.is_finished());
        // The callback owned the sole sender. Disconnection also requires
        // an empty queue, so no extra or future callbacks can be observed.
        assert_eq!(
            replies.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        );
    }

    #[test]
    fn packet_flow_start_push_stop() {
        exercise_packet_flow(false);
    }

    #[test]
    fn packet_flow_cancellation_stops_callbacks_with_device_open() {
        exercise_packet_flow(true);
    }
}
