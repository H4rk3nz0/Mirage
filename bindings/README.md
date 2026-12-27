# Mirage mobile bindings

The Android and iOS examples embed the [Rust client](../crates/mobile-ffi)
using the same JSON configuration as the desktop client.

| Platform | Tunnel interface | Build guide |
|---|---|---|
| [Android](android) | `MirageVpnService.kt` passes a TUN file descriptor through the JNI methods in `MirageVpn.kt`. | [Android integration](../docs/building-android.md) |
| [iOS](ios) | `PacketTunnelProvider.swift` exchanges packets through the C interface in `mirage.h`. | [iOS and XCFramework packaging](../docs/building-ios.md) |

Each example shows how to start and stop the tunnel. Follow the `TODO(app)`
markers to supply configuration and platform services. The host app provides
the UI, configuration storage and store packaging. The runtime configuration
selects carriers, discovery, onion routing and cover traffic.
