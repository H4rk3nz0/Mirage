# Getting started

Ask your bridge operator for a client configuration file or a `mirage://...`
invite and matching settings. Anyone with either credential can use it.

- [1. Install](#1-install)
- [2. Connect](#2-connect)
- [3. Point your apps at it](#3-point-your-apps-at-it)
- [4. Whole-device VPN (optional)](#4-whole-device-vpn-optional)
- [5. When a network blocks you](#5-when-a-network-blocks-you)
- [Troubleshooting](#troubleshooting)

---

## 1. Install

Download the archive for your platform from [releases](../../../releases) and
verify it before running it:

```sh
sha256sum -c SHA256SUMS.txt
gh attestation verify <archive> --owner <ORG>     # Sigstore build provenance
```

Or build the standard workspace:

```sh
cargo build --release --workspace
```

---

## 2. Connect

### Graphical client

```sh
mirage-client-gui                 # or: mirage-client-gui client.json  (opens already connecting)
```

Keep the GUI and `mirage-client` from the same build in the same directory.
On Unix the GUI also checks `/usr/local/bin` and `/usr/bin`. It never searches
the working directory or `PATH` for the client.

1. In **Connection**, choose **Config file** and **Browse** to your operator's
   `client.json`. Use **Check file** to validate it locally. This checks the
   configuration without contacting the bridge. File connections also run
   this check automatically. **Cancel check** leaves an existing connection
   running. A check times out after 12 seconds. A late result is discarded.
2. If you received a Reality invite instead, choose **Invite**, paste the
   private invite and enter the Reality SNI hostname from your operator.
   Switching tabs preserves both drafts. Only the selected source is used.
   For other carriers or custom settings, use the operator's file.
3. Click **Connect**. **Proxy ready** means the local listener is available.
   Click **Copy** on the SOCKS proxy address and paste the full `socks5h://`
   URL into your application's proxy settings. Open a page in that app.
4. **Connected** means the client has completed a tunnel handshake. If
   status becomes unavailable, check **Activity** or use **Reconnect**.
   **Cancel** stops a pending launch. See [Status and recovery](status.md)
   for version mismatches, stale readings and a local support snapshot.

The download and upload charts share a scale and show up to 32 samples.
Switch between **Bytes/s** and **Mbps** to compare the smoothed rates.
The byte totals come from the running client. They reset on restart.
**Activity** lets you pause updates, filter to **Issues only** and clear
the displayed events. It keeps the latest 500 entries and limits each
to 2,048 bytes. Switching profiles keeps the history and stops new entries
from the old client. Review logs for private information before sharing.

Protect saved profiles like a client configuration file. The GUI stores
`mirage/gui-profiles.json` under `%APPDATA%` on Windows,
`$HOME/Library/Application Support` on macOS, or `$XDG_CONFIG_HOME`
(falling back to `$HOME/.config`) on Linux. If no absolute user directory
is available, you can still connect without loading or saving profiles.

- **Save as profile** stores the full path to a configuration file. If an
  older profile contains a relative path, use **Edit** and **Browse** to
  select the original file before saving. For an invite, saving stores the
  invite and hostname on disk. A one-off invite goes to the client over stdin.
- In **Profiles**, choose **Edit** to update the settings. Enter a name and
  click **Save**. Replacing an existing name or removing a profile requires
  confirmation. Names are case-sensitive. If two entries have the same
  name, the GUI leaves the file alone. Back up `gui-profiles.json` before
  you give each entry a unique name or restore a known working copy.
- **Re-discover** checks the rendezvous channels (DHT, Nostr and DNS)
  immediately, before the next scheduled check. **Discovery** lists the
  active channels and the number of bridges found.
- **Reconnect** uses the active connection. Use **Change connection** to
  prepare a different one, and **Back to connection** to return to the
  current session without switching.
- **Paranoid** enables Reality, Proteus and fail-closed settings without
  editing the configuration. The connection fails if the bridge has
  Proteus disabled.

The Linux **AppImage** and **`.deb`**, macOS **`.dmg`** and Windows **`.msi`**
packages each include the GUI and its `mirage-client` daemon. Alpha installers
are unsigned. See [install.md](install.md) for the one-time steps to handle
OS warnings. To build both binaries locally, run
`cargo build --release -p mirage-client-gui -p mirage-client`.

### Command line

Check the operator's file offline, then start the client.

```sh
mirage-client --config client.json --check-config
mirage-client client.json
```

If you received an invite and matching settings, `mirage-setup` offers
**Client only** to create `client.json`. Use a private terminal because
pasted credentials can appear in scrollback.

If the invite requires Proteus, the wizard asks whether to allow automatic
recording. The default **No** requires a local trace library path on this
client. Make sure the library contains traces before starting the client.
Opting in allows direct HTTPS requests to external sites at runtime.
Those sites can see the client's public IP address.

For an invite with default Reality settings, replace the example hostname
with the one from your operator. The following commands read one line from
a private file. You can also pipe the output of your password manager.

```sh
mirage-client doctor - --reality-sni hostname-from-operator.example < invite.txt
mirage-client connect - --reality-sni hostname-from-operator.example < invite.txt
```

For a Hysteria2 bridge using the standard settings, use `--hysteria2` in
place of the hostname option. To change the local listener add
`--socks 127.0.0.1:1081`. Both commands accept `MIRAGE_INVITE` when you
omit the invite argument. An explicit invite or `-` takes precedence.
Avoid typing a literal invite on the command line because it can appear in
the process list and shell history.

**Multiple bridges.** Use `invites` to configure a pool. The following
examples assume Hysteria2 is enabled on each bridge. Keep the carrier
settings supplied by your operator.

```json
{
  "local_bind": "127.0.0.1:1080",
  "invites": ["mirage://...", "mirage://..."],
  "hysteria2_enabled": true
}
```

---

## 3. Point your apps at it

The client is a standard **SOCKS5** proxy on `127.0.0.1:1080`.

```sh
curl --proxy socks5h://127.0.0.1:1080 https://example.com
```

> **Use `socks5h`.** The `h` makes the proxy resolve hostnames. Plain `socks5`
> uses your local resolver and may expose DNS outside the tunnel.

**Firefox:** Settings -> Network Settings -> Manual proxy -> SOCKS v5 `127.0.0.1:1080`, and
tick **"Proxy DNS when using SOCKS v5"**.

**Chrome/Chromium:**

```sh
chromium --proxy-server="socks5://127.0.0.1:1080" \
         --host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"
```

---

## 4. Whole-device VPN (optional)

TUN mode routes device traffic through the client without per-app proxy setup.
It is included in the standard client; enable it in config:

```json
{
  "local_bind": "127.0.0.1:1080",
  "invite": "mirage://...",
  "hysteria2_enabled": true,
  "tun_enabled": true
}
```

On start the client opens the TUN device and installs split-default routes, plus a
per-bridge bypass route so the encrypted carrier packets to the bridge don't loop back into the
tunnel. It restores the previous routes when it exits. If route installation
fails, the client reports the error and refuses to start TUN mode. See the
[security model](security-model.md) for DNS and route limitations.

It needs elevated privileges for the network device and the routing table:

| Platform | Backend | Requirement |
|---|---|---|
| Linux | `/dev/net/tun` + `iproute2` | `CAP_NET_ADMIN` (or root) - `sudo setcap cap_net_admin+ep ./mirage-client`, or run with `sudo` |
| macOS | `utun` + `/sbin/route` | root - run with `sudo` |
| Windows | Wintun + `netsh` | **Administrator** - launch from an elevated terminal (Wintun and route changes both require it), and keep `wintun.dll` next to the `.exe` |

> Routing support for macOS and Windows is new and follows the approach
> used by WireGuard and OpenVPN. Report routing issues on these platforms.
> The SOCKS5 listener remains available alongside TUN on every platform.

Tunables: `tun_name`, `tun_address`, `tun_netmask`, `tun_mtu` - see
[configuration](configuration.md).

---

## 5. When a network blocks you

Mirage holds several carriers and picks what works. If a network is hostile, the useful
knobs are:

| Situation | Try |
|---|---|
| Everything blocked but web browsing | `meek_front_domain` (CDN-fronted) |
| QUIC allowed | `hysteria2_enabled` / `h3_enabled` |
| Video calls work | `webrtc_signaling_host` |
| Only DNS escapes | `dnstt_enabled` + `dnstt_domain`, or `doh_front_domain` |
| Aggressive ML flow classifier | `pad_enabled: true` (padding + timing jitter) |

You don't have to guess blindly - the client scores carriers on live success and prefers
what has been working. Details in [features](features.md).

Discovery refreshes bridge records associated with an invite. Public DHT
discovery is off by default and there are no preset Nostr relays or DNS
discovery zones. The example below opts into two external services. Keep
the invite in the config and use the relay supplied by your operator.

```json
{
  "local_bind": "127.0.0.1:1080",
  "invite": "mirage://...",
  "hysteria2_enabled": true,
  "nostr_relays": ["wss://relay.example"],
  "dht_enabled": true
}
```

---

## Troubleshooting

Run `mirage-client client.json --check-config` first. An invalid invite is
identified by its position in the list, starting at 1. Then use
`mirage-client doctor client.json` for a live check of the local port and
bridge TCP reachability. The report identifies entries by number. Check
each result because the command can succeed when only one entry responds.
A TCP connection cannot verify a full session or a UDP path. Review any
diagnostics before sharing them.

**"connection refused" from curl** - the client isn't running or is bound elsewhere. Check
`local_bind`.

**Connects, but no traffic** - you're probably using `socks5` instead of `socks5h`, or the
bridge can't reach the destination.

**TUN mode won't start** - check the startup error. One common cause is missing
privileges: Linux needs `CAP_NET_ADMIN`/root (grant it with `setcap`, above, or run under
`sudo`), macOS needs `sudo`, and Windows needs an **elevated** (Administrator) terminal - the
Wintun adapter and the route changes both require it. The Windows CLI can
request elevation via UAC. Run the client in a terminal to see startup errors.

**All carriers fail on one network but work on another** - that network is blocking your
current carrier. Try the table above; start with `meek` or `dnstt`.

**Windows: "failed to load wintun.dll"** - the DLL must be in the same directory as
`mirage-client.exe`.

---

Next: **[Feature reference](features.md)** * **[Configuration](configuration.md)** *
**[Security model](security-model.md)**
