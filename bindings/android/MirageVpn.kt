package dev.mirage.vpn

import android.net.VpnService

/**
 * JNI bridge to the Mirage mobile FFI (`libmirage_mobile_ffi.so`, built from
 * `crates/mobile-ffi`).
 *
 * [MirageVpnService] passes the TUN file descriptor to the Rust client and
 * stops the client before closing the descriptor.
 */
object MirageVpn {
    init {
        // Use the cdylib name from crates/mobile-ffi/Cargo.toml without lib or .so.
        System.loadLibrary("mirage_mobile_ffi")
    }

    /**
     * Start the tunnel.
     *
     * @param configJson client configuration in the desktop `mirage-client` schema.
     * @param tunFd raw descriptor from `VpnService.Builder.establish()`. The app
     *   owns the [android.os.ParcelFileDescriptor] and closes it after [nativeStop].
     * @param vpnService service that calls `protect(fd)` on each carrier socket
     *   to prevent packets from looping back into the tunnel.
     * @return an opaque handle, or 0 on failure (see logcat tag "mirage").
     */
    external fun nativeStart(configJson: String, tunFd: Int, vpnService: VpnService): Long

    /** Stop the tunnel and free the handle returned by [nativeStart]. */
    external fun nativeStop(handle: Long)
}
