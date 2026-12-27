package dev.mirage.vpn

import android.content.Intent
import android.net.VpnService
import android.os.ParcelFileDescriptor
import android.util.Log

/**
 * Reference Android [VpnService] that runs a Mirage tunnel.
 *
 * The service creates the TUN interface, passes its descriptor to Rust and
 * closes it after the tunnel stops. The host app supplies the UI, configuration,
 * foreground notification and always-on or kill-switch controls. See `TODO(app)`.
 *
 * Manifest requirements:
 * ```xml
 * <uses-permission android:name="android.permission.FOREGROUND_SERVICE"/>
 * <uses-permission android:name="android.permission.FOREGROUND_SERVICE_SPECIAL_USE"/>
 * <service android:name="dev.mirage.vpn.MirageVpnService"
 *          android:permission="android.permission.BIND_VPN_SERVICE"
 *          android:foregroundServiceType="specialUse"
 *          android:exported="false">
 *     <intent-filter><action android:name="android.net.VpnService"/></intent-filter>
 * </service>
 * ```
 * Before starting, the app must call `VpnService.prepare(context)` and handle the
 * consent Activity result.
 */
class MirageVpnService : VpnService() {

    private var tunInterface: ParcelFileDescriptor? = null
    private var handle: Long = 0L

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        // TODO(app): supply desktop-compatible JSON from settings or an imported invite.
        val configJson = intent?.getStringExtra(EXTRA_CONFIG_JSON)
            ?: run {
                Log.e(TAG, "no config provided; stopping")
                stopSelf()
                return START_NOT_STICKY
            }

        // TODO(app): promote to a foreground service with a notification here,
        // or Android will kill the VPN shortly after backgrounding.

        try {
            startTunnel(configJson)
        } catch (e: Exception) {
            Log.e(TAG, "failed to start Mirage tunnel", e)
            stopSelf()
            return START_NOT_STICKY
        }
        return START_STICKY
    }

    private fun startTunnel(configJson: String) {
        // Android routes packets into the TUN interface. Apply any per-app
        // exclusions before calling establish().
        val builder = Builder()
            .setSession("Mirage")
            .setMtu(MTU)
            .addAddress("10.111.0.2", 32)          // TUN-local address (any private /32)
            .addRoute("0.0.0.0", 0)                // capture all IPv4
            .addRoute("::", 0)                     // capture all IPv6
            .addDnsServer("1.1.1.1")               // TODO(app): a DNS you trust
        // TODO(app): builder.addDisallowedApplication(packageName)  // don't tunnel ourselves

        val pfd = builder.establish()
            ?: throw IllegalStateException("VpnService.establish() returned null (permission not granted?)")
        tunInterface = pfd

        // Rust borrows the descriptor (close_on_drop = false). stopTunnel closes it.
        handle = MirageVpn.nativeStart(configJson, pfd.fd, this)
        if (handle == 0L) {
            throw IllegalStateException("native start failed (see logcat tag \"mirage\")")
        }
        Log.i(TAG, "Mirage tunnel up")
    }

    private fun stopTunnel() {
        if (handle != 0L) {
            MirageVpn.nativeStop(handle)
            handle = 0L
        }
        tunInterface?.close()
        tunInterface = null
        Log.i(TAG, "Mirage tunnel down")
    }

    override fun onDestroy() {
        stopTunnel()
        super.onDestroy()
    }

    companion object {
        private const val TAG = "mirage"
        private const val MTU = 1400
        /** Intent extra carrying the client config JSON. */
        const val EXTRA_CONFIG_JSON = "dev.mirage.vpn.CONFIG_JSON"
    }
}
