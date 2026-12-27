# Operator guide

When you run a bridge, other people's traffic exits through your server.
This guide covers setting up a bridge on a VPS, granting access and
maintaining the service.

- [1. What you need](#1-what-you-need)
- [2. Run the wizard](#2-run-the-wizard)
- [3. Install it as a service](#3-install-it-as-a-service)
- [4. Hand out access](#4-hand-out-access)
- [5. Publish bridge updates](#5-publish-bridge-updates)
- [6. Multi-hop](#6-multi-hop)
- [7. Operating it](#7-operating-it)

---

## 1. What you need

- A server with a **public IP**. Anything from a $5 VPS upward.
- A port available for the selected carriers. Check TCP and UDP separately.
- The `mirage-bridge` and `mirage-setup` binaries.

> **Where you host matters more than any config.** A bridge in a jurisdiction that honours
> takedown requests from the censoring country is a bridge with a short life.

---

## 2. Run the wizard

```sh
mirage-setup
```

Choose **New deployment** for a matching `bridge.json` and `client.json`.
The client file contains the invite. **Bridge only** writes the bridge
configuration and a separate private invite file (default `invite.txt`).
The summary omits the invite. Keep the bridge's private keys on the server.
Use a private terminal for setup. Pasted credentials such as a TSIG secret
can appear in the terminal's scrollback or a session recording.

| Profile | Carriers |
|---|---|
| **Balanced** (default) | Reality and Hysteria2 |
| **Max reach** | Reality, Hysteria2, Shadowsocks-2022, WebSocket, WebRTC and HTTP/3, with optional meek, DoH and dnstt |
| **Stealth** | Reality only |
| **Behind a CDN** | WebSocket with optional meek |
| **Custom** | Individual carrier choices |

Choose a private output directory and review all paths, including optional
service, timer and TSIG files. The wizard checks paths and asks about each
existing file before writing. Declining an overwrite leaves all files
untouched. Replacing the bridge identity invalidates existing invites.
Private files use mode `0600` on Unix and inherit the parent directory's
permissions on Windows.

Each file is replaced atomically, with the bridge identity last. If a write
fails partway through, check the list of files already written before using
them. Back up an existing deployment before replacing it.

Run these offline checks before installing a new pair.

```sh
mirage-bridge bridge.json --check-config
mirage-client client.json --check-config
```

### Deployment settings

**Addresses.** Supply an address clients can reach and a nonzero port.
Wildcards such as `0.0.0.0` are for listeners only. For a local IP literal,
the wizard briefly tries to bind the TCP port. It skips this check for
hostnames and leaves them unresolved.

**External services.** Supply the deployment's Reality, HTTP/3 and WebRTC
hostnames when prompted, without a scheme, port or path. An empty WebRTC
ICE server list uses host candidates only. If you enable dnstt for a
paired client, supply the resolver's IP address and port.

**Forwarding.** Review where the bridge sends unrecognised connections.
Leaving `shadow_target` unset can still forward them to a configured Reality
destination. See [bridge settings](configuration.md#carriers-bridge-side).

**Peer settings.** Keep padding, stream multiplexing and Proteus settings
compatible on both peers. Compare the two offline reports after any edits.
For a live test, `mirage-bridge bridge.json --doctor` checks the local TCP
port and configured Reality destinations. The separate upstream test runs
only when you set [`doctor_upstream`](configuration.md#listener--limits).

---

## 3. Install it as a service

The generated unit targets **systemd 251 or newer**. It uses
[`LoadCredential=`](https://www.freedesktop.org/software/systemd/man/251/systemd.exec.html#Credentials)
to give the dynamic service user a read-only copy of the root-owned config.
Install the file under the name shown below even if you chose a different
local filename. The unit expects the binary at `/usr/local/bin/mirage-bridge`.

```sh
sudo install -Dm600 bridge.json /etc/mirage/bridge.json
sudo install -Dm644 mirage-bridge.service /etc/systemd/system/mirage-bridge.service
sudo systemctl daemon-reload && sudo systemctl enable --now mirage-bridge
journalctl -u mirage-bridge -f
```

Open the port:

```sh
sudo ufw allow 443/tcp && sudo ufw allow 443/udp   # UDP is needed for Hysteria2 / HTTP-3
```

---

## 4. Hand out access

Privately send the generated **client file** to the intended user. For
**Bridge only**, send the private invite file and matching carrier settings.
For a Reality bridge with default settings the desktop client needs the
Reality SNI hostname. Send the file for custom settings.

```sh
mirage-client client.json      # or open this file in mirage-client-gui
```

Invites are **bearer credentials**. Anyone holding one can use your bridge.
Keep them out of logs, screenshots and command-line arguments.

Running `mirage-keygen` again creates a new identity. An invite for that
identity will not grant access to an existing deployment. Its standard
output contains bridge secrets and an invite even when the operator key
is redacted. Redirect it to a new private file outside the repository.
If you use port-hopping, the invite must carry matching port parameters.

With `--write-bridge-config` and `--write-client-config`, keygen stages all
requested files before replacing any of them. Use distinct file paths in
existing private directories. Existing files require `--force`. That flag
applies to all requested outputs, and a fresh bridge identity invalidates
previous invites. Redirecting standard output with `>` bypasses this file
review because the shell opens the destination before keygen starts.

Use `--bridge-endpoint` for the address clients should reach. Supply
`--bridge-bind` separately if the local listener uses a different address
or port. For example, a public DNS name can point to a router that forwards
UDP to a numeric listener on the bridge.

**Rotation.** `mirage-rotate` rolls keys on a schedule. Rotating the bridge identity key
invalidates outstanding invites, which is exactly what you want after a suspected
compromise - and exactly what you don't want by accident.

---

## 5. Publish bridge updates

**Discovery channels** let clients with an invite find updated bridge records
at rendezvous locations that rotate every epoch. Clients still need the
invite's salt and credentials.

Public DHT access is opt-in. The wizard supplies no default Nostr relays.
Choosing publication destinations does not populate the paired client's
`nostr_relays` or `dns_discovery_apexes`. Configure those lists separately
if you want clients to use those channels.

Announcements are time-limited. The optional publisher service and timer
are templates for an operator who **already holds the matching
`keygen.json`**. The wizard does not save the operator signing key or
create that file. Skip this step for a wizard-only deployment. Generating
fresh keys will create a different identity.

On a systemd 251+ publisher host, install the matching private file and the
two templates. Install `tsig.key` at `/etc/mirage/tsig.key` with mode
`0600` first if DNS publishing is enabled.

```sh
sudo install -Dm600 keygen.json /etc/mirage/keygen.json
sudo install -Dm644 mirage-publish.service mirage-publish.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now mirage-publish.timer
systemctl list-timers mirage-publish.timer      # confirm the next fire time
```

The timer fires one minute past every hour **in UTC**, because an epoch is
`unix_secs / 3600` and boundaries therefore land on the UTC hour. That suffix is not
decoration: on a host at +05:30 an unqualified `*:01:00` fires at 11:31 UTC - 31 minutes
into the epoch instead of 1 - and a DST host drifts by an hour twice a year. Each run
publishes `--epochs 0,1` (current + next), so a late or missed run still leaves a valid
announcement covering the following hour.

A one-shot on a timer rather than `mirage-publish --daemon`: the operator secret is then
resident for the seconds a publish takes instead of for the life of a process. The daemon
mode still exists if you prefer one long-running process.

| Channel | Trade-off |
|---|---|
| **DHT** (BEP-44) | No relay list to block; slower, and the DHT is public. |
| **Nostr** | Fast and reliable; relays can be blocked or can log. |
| **DNS TXT** | Works wherever DNS works; needs a domain you control **and** a server that accepts RFC 2136 dynamic updates (BIND, Knot, PowerDNS, deSEC). Rotates like the others once configured. |

### Rotating DNS TXT

Give `mirage-publish` a zone and a TSIG key and it writes the epoch's record itself:

```sh
mirage-publish --from keygen.json \
  --dns-server ns1.example.org:53 --dns-zone example.org \
  --tsig-name mirage-key. --tsig-secret-file /etc/mirage/tsig.key
```

`mirage-setup` asks for these and bakes them into the timer. One protocol rather than a
per-provider HTTP client: provider APIs change auth and record semantics on their own
schedule, and each one is a dependency that fails silently at 3am.

Each publish REPLACES the record set at the name rather than appending - without that, a
republish every hour would pile up stale announcements until the answer no longer fit.

Two things worth knowing:

- **Keep the secret in a file, never on the command line.** `--tsig-secret` exists but warns:
  `/proc/<pid>/cmdline` is world-readable (mode 444), so any local user can read the key while
  the process runs - hourly, under the timer. A systemd unit under `/etc/systemd/system` is
  world-readable too, which is why `mirage-setup` writes `tsig.key` at `0600` and points the
  unit at it with `--tsig-secret-file`. This is the same reason the operator key has always
  come from `--from <file>` rather than a flag.
- The TSIG key is less dangerous than the operator key - announcements stay operator-signed,
  so a stolen TSIG key cannot forge one that verifies - but it can delete your records and
  take the channel offline.
- `--dns-apex` exists for delegating discovery to a subdomain: update zone `example.org` but
  hang the records off `d.example.org`.

**Where you install the timer is a security decision.** It reads the operator Ed25519
secret, and whoever holds that key can forge future announcements - redirecting every client
that discovers this bridge. The bridge daemon deliberately does not hold it, which is why
this is a separate unit. Installing it on the bridge host is supported and is what a
single-host deployment will do; it collapses that separation, so a bridge compromise then
yields the signing key too. A separate operator host with outbound access to the relays and
no inbound exposure is stronger.

> Discovery is inherently a trade-off: anything that lets users find you also lets a censor
> enumerate you. Mirage rotates rendezvous locations per epoch to raise that cost, but it
> does not eliminate it. See the [security model](security-model.md).

---

## 6. Multi-hop

A relay-enabled bridge can be a middle hop in a circuit of up to three
bridges. Each hop authenticates separately. If no additional bridge
qualifies, the current client can proceed through the entry alone. In that
case the same bridge sees both the client and the destination.

The wizard can enable the bridge's relay role with this setting.

```json
{ "circuit_relay_enabled": true }
```

Review peer authorization and account for the bandwidth used by relayed sessions.

---

## 7. Operating it

**Watch it.**

```sh
journalctl -u mirage-bridge -f
```

Set `metrics_bind` for counters - **bind it to localhost**, never a public interface.

**Log privacy.** Both `anonymize_client_logs` and `anonymize_target_logs`
default to `true`. The bridge uses per-run labels for client IPs and
redacts destinations. The same label can still link events during one
run. Restrict access to logs and review them before sharing.

**Don't become an open proxy.** `allow_private_network_targets` and
`allow_loopback_targets` default to `false` - that's what stops a client using your bridge to
reach `127.0.0.1` or your cloud metadata endpoint. Turning them on is almost always wrong.

**Abuse.** You are the exit for other people's traffic. Expect complaints, publish contact
info for your host, and consider the rate-limit knobs (`rate_limit_per_ip_per_minute`,
`max_concurrent_per_ip`).

**Capacity.** `max_concurrent_sessions` defaults to 4096. Real limits are usually bandwidth
and file descriptors (`LimitNOFILE`) before CPU.

Every knob: **[configuration](configuration.md)**.

---

## 8. Admin web UI (optional)

Run the **local web UI** to see live counters. With a writable manual
configuration the UI can also save edits.

The generated systemd service receives a **read-only** configuration.
Edit `/etc/mirage/bridge.json` as the administrator, validate it with
`sudo mirage-bridge --config /etc/mirage/bridge.json --check-config`, then
run `sudo systemctl restart mirage-bridge` to load a fresh copy.

```sh
mirage-bridge bridge.json --admin-ui        # serves on http://127.0.0.1:3825
```

Pass an address to override the default: `--admin-ui 127.0.0.1:9000`. At
startup the bridge writes the access URL to a secret file and logs its path.
The setup-generated systemd unit uses its writable state directory; a manual
run without `STATE_DIRECTORY` writes beside the config. For example:

```sh
sudo cat /var/lib/mirage/bridge.json.admin-url   # setup-generated systemd unit
cat bridge.json.admin-url                        # manual run with bridge.json
```

Open the URL in the file. The fragment is not part of the initial HTTP request;
the page sends the token in an `Authorization` header for API calls. The file
is mode `0600` on Unix and inherits the directory ACL on Windows. Protect it
like the bridge config. The UI:

- shows the live dashboard (sessions, per-transport counts, Reality probes, rate-limit drops);
- can **Save** configuration edits when the process has write access to the config directory
- can **Restart** the `mirage-bridge` systemd unit when permitted by the host

It defaults to loopback and requires the token; it can read and write your bridge config,
including key material. Keep it on `127.0.0.1` (SSH-forward a port to reach it remotely). An
explicit public bind is allowed but the server still requires a loopback `Host` header.
Secret fields (`*_sk_hex`, PSKs, salts, the relay token) are masked in the
browser and preserved on save - the UI can neither display nor overwrite a secret you don't retype.

You can also enable it from the config file instead of the flag: `"admin_bind": "127.0.0.1:3825"`.

## 9. Proteus + paranoid mode (optional)

**Proteus** uses recorded traffic schedules on supported carriers. If you
enable it, the wizard asks separately whether the bridge and client may
record automatically. Both prompts default to **No**. For each machine
where you decline, provide a local trace library path on that machine.
Make sure the library contains traces and the daemon can read it before
startup. The wizard records the path without copying the library.

Automatic recording contacts external HTTPS sites directly at runtime.
Those sites can see the recording machine's public IP address. Existing
configurations are unchanged. A manual `"proteus": true` setting without
a `proteus_profile` path still allows automatic recording.

### Budget for it before you enable it

An open session consumes bandwidth even when idle. The schedule limits
how many bytes can be sent. Framing, flow control, loss and idle slots
reduce the rate available to applications. The table estimates bandwidth
cost. See the [throughput measurements](proteus-throughput.md) for the
difference between scheduled bytes and delivered application data.

| budget | cover bill per client | sustained throughput |
|---|---|---|
| 2.5 GB/day (default) | 2.5 GB/day | ~0.23 Mbit/s |
| 6 GB/day (adds video cover) | 6 GB/day | ~0.56 Mbit/s |

The table assumes one client connected for a full day. Multiply the daily
cost by the number of clients and the average fraction of the day each
spends connected. A client online for two hours uses two hours of cover.

Set `proteus_max_gb_day` to a daily limit or `"unlimited"`. Higher budgets
allow the recorder to use video cover. At ~2 GB/hour connected, the
schedule allows roughly 5 Mbit/s. At ~7-11 GB/hour it allows 15-25 Mbit/s.
Application throughput can be lower.

**Browse cover.** The budget also affects worst-case latency. The tunnel
stalls during gaps between page loads. Shortening these gaps increases
bandwidth use and requires a larger budget. There is no independent
latency setting. See [Proteus](proteus.md) for the derivation.

**Video cover.** Each stall lasts as long as a video segment. Measured
stalls were 5.8 s on the default PeerTube sources and 10 s on Aparat and
Turkey's NTV. None of the HLS sources tested met the 2 s ceiling. A higher
budget selects a higher bitrate for the same segments, so the stalls last
just as long. For low latency, keep the budget below the 6 GB/day video
threshold and use browse cover.

Choose the lowest budget that meets your users' throughput and latency
requirements. Measurements from a censor's vantage point could not
distinguish the tested budgets from one another. They do **not** establish
that the tunnel is undetectable. A replicated measurement found a small
residual activity signal at every tested budget (about AUC 0.57 against
a 0.53 control). See [Proteus](proteus.md). Running Reality without Proteus
avoids the cover cost for deployments that need line rate, but exposes
the flow shape to traffic analysis.

Note also that Proteus does not cover every carrier. Reality, WebSocket, Shadowsocks-2022,
Hysteria2, h3, meek and DoH wear the envelope; plain TCP, obfs-tcp, dnstt and WebRTC do not, on
either end, and nothing warns you. `mirage-keygen --proteus` advertises that the BRIDGE paces - it
does not promise that the carrier a given client picks is one of the seven.

Proteus is a per-connection property: **both ends must have it on**, or one side frames and the other
does not and the session hangs rather than merely looking different.

For the strongest posture set `"paranoid": true` instead, which turns on Proteus along with the
Reality carrier and strict anti-probe.

Generate invites with `mirage-keygen --proteus` so they advertise that this bridge requires
pacing. A client without Proteus then refuses the invite up front with the reason, instead of
failing inside a handshake and looking like an unreachable bridge - a paced bridge cannot serve an
unpaced client, so the session fails outright rather than falling back.

Clients pull this bridge's cover library over the tunnel once connected and stop recording their
own, which also makes replay *joint* (both ends replaying one captured flow rather than two
unrelated ones).

If you want a *specific* envelope - your own site, a particular stream, an upload endpoint you
control - record it with `mirage-cover-record` and set `proteus_profile`. Setting that path turns
auto-sourcing off. Prefer ONE capture containing both directions.

`proteus_profile_up` - a separate upstream capture - buys upload capacity at a cost that was
previously understated here. The two directions then come from unrelated flows, so the replay has
no request-response causality and can emit shapes real traffic never produces (downstream data
with no preceding request); and the upstream is *tiled periodically* at that capture's span, which
puts a comb in the upstream inter-record spectrum. Both are visible in a single flow, without
statistics. Use it only when the alternative is no pacing at all, and expect the client to warn.

Details, including per-site target-conditioned replay and the bandwidth cost of a
given profile: [`tools/cover-sources/README.md`](../tools/cover-sources/README.md) and
[Proteus](proteus.md).
