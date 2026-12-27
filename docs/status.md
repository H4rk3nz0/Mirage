# Client status and recovery

## Read a status snapshot

When the client runs with a management listener, the CLI can read its current
state. The desktop starts a matching client with a local listener. The default
address for the status command is `127.0.0.1:19443`.

```sh
mirage-client status
mirage-client status --json
```

The first command also asks for per-bridge statistics. The second requests only
the status endpoint and prints a small aggregate. It never uploads a report.
Review it locally before sharing. Uptime, session counts and transferred bytes
can reveal activity. To choose a different local listener, supply
`--management-bind 127.0.0.1:19444` to both the running daemon and the CLI.

The following synthetic example uses the [shared fixture](../.github/fixtures/status-v1.json).

```json
{
  "schema_version": 1,
  "ok": true,
  "source_schema": 1,
  "cli_version": "0.2.0-alpha.3",
  "state": "connected",
  "listener_scope": "loopback",
  "total_bytes_up": 1024,
  "total_bytes_down": 2048,
  "uptime_secs": 73,
  "active_sessions": 2,
  "total_sessions": 8
}
```

- **Exit 0.** `connected` means the daemon reports verified egress after a
  successful handshake. `proxy_ready` means the daemon has replied and its
  verification flag is false. A successful handshake does not guarantee a
  particular site is reachable.
- **Exit 1.** `unavailable` means there was no usable response. Check the
  daemon, listener and timeout. `incompatible_status` identifies an unknown
  schema or unexpected field type. Use the client and GUI from the same build.
  Neither error proves the tunnel is disconnected.
- **Exit 2.** Review the invocation and local startup errors. A malformed
  command or process failure can produce no JSON. Check the exit code before
  relying on a response.

The JSON command constructs a fixed subset of fields. It omits addresses,
hostnames, profile names, discovery configuration, logs and the per-bridge
list. The `cli_version` field comes from the command being run. The daemon's
raw response can contain private data. Do not forward it as a support report.

## Review a desktop support snapshot

While the matching daemon is running, open **Activity** and choose
**Support snapshot**. Read the JSON before copying it. The preview freezes
the sample so an ordinary counter update cannot change what you copy.
**Refresh preview** replaces it with the latest usable sample. **Copy
snapshot** puts the reviewed text on the system clipboard only. Clipboard
history or synchronization may retain a copy. Nothing is sent automatically.

The CLI and desktop use the same field list. In both, `cli_version` identifies
the local build that prepared the report. No configuration values, logs,
bridge list or version string from the running process are copied. The
activity totals and uptime are still worth reviewing before sharing.

A missed poll, a change of process or verification state, or a mismatch
between the current state and the displayed state invalidates the preview.
The latest sample must be under five seconds old. Review expires one minute
after the displayed sample was collected. Refresh once the display is
current. Closing the preview restores the activity view with its filter
and pause settings.

## Correct an offline file check

If a connection is active, open **Change connection** first. Choose
**Config file**, select the client file and use **Check file**. The desktop
asks its matching client for a schema 1 offline report. The result
and process exit code must agree. A successful check validates the file
locally. It cannot establish whether a remote service is reachable.

| Check result | Next action |
|---|---|
| Check command rejected | Keep the supplied desktop and client executables together. Select the file again. |
| Configuration could not be read | Check permissions and JSON syntax. Ask the operator for a replacement if needed. |
| Settings failed validation | Review required files and invite expiry with the operator. |
| Report missing, invalid or incompatible | Install a matched pair with schema 1 support. Older status responses remain readable separately. |
| Check cancelled or timed out | Correct any file access problem and retry. The current connection continues during validation. |

Loading a saved profile leaves any editable draft in place. Use **Edit**
to put the saved values into the form. The desktop checks the launch ID on
every status and bridge reply. It also checks that the child is still alive
before displaying the result. Keep the desktop and client from the same
download together.

### When the desktop says Client not verified

Another process may already be listening on `127.0.0.1:19443`. A client
from an older bundle can also reply without the launch ID. Mirage hides
the proxy address, counters and bridge details and clears any reviewed
support snapshot. A missing or different ID prevents the reply from
making the connection appear ready.

1. Choose **Review activity**. Look for a management bind failure.
2. If you started a separate client, give it a different management port.
   Keep port 19443 available for the desktop. Check that the desktop and
   client executables came from the same bundle.
3. Choose **Reconnect**. A client that could not bind at startup needs
   a restart after the port becomes free. To stop instead, use **Disconnect**.

The standalone CLI reads the address you select. It does not know which
process a desktop started. A successful CLI report alone cannot resolve
this warning.

## Recover using the keyboard

Press **Tab** to move forward or **Shift+Tab** to move back. A focus
outline marks the selected button. Press **Enter** or **Space** once to
activate it. On a short screen the form scrolls to show the focused action,
including the final row in a long profile list.

- For **Client not verified**, choose **Review activity** to investigate.
  Return to **Connection** and choose **Reconnect** once the conflict is
  resolved. **Disconnect** stops the current client.
- When **Check file** starts, focus moves to **Cancel check**. Press
  **Escape** there to cancel the pending check. The selected path stays in
  the form and an existing client keeps running.
- In the file browser, use **Up** or **Down** for one entry and **Home**
  or **End** for the first or last entry. Press **Enter** to open a folder
  or choose a file. **Escape** closes the browser without selecting a file.

## Interpret the desktop

**Proxy ready** means the local listener has answered. Copy its SOCKS URL
into the app you want to use. **Connected** reports a verified handshake.
Neither state confirms system-wide routing. Apps with separate network
settings may still connect directly.

The desktop identifies a loopback listener and warns about hostnames and
addresses outside loopback. It disables **Copy address** for a wildcard,
an invalid destination or port zero. A wildcard such as `0.0.0.0` describes
where to listen. It cannot tell the app which address to use. If access is
only intended on this device, configure a loopback listener and a fixed
port. A warning leaves the original configuration untouched.

| Display | What happened | Action |
|---|---|---|
| Starting | The new process has not returned a usable status yet. | Wait for the first sample or cancel the pending launch. |
| Proxy ready | A usable local status arrived without a verified session. | Confirm your application uses the proxy. |
| Connected | The daemon reports verified egress. | Read the current counters and totals. |
| Status unavailable | Three consecutive polls produced no usable status. | Check Activity. Polling continues and a good sample restores the display. |
| Client not verified | The status reply lacks the expected launch ID or has an ambiguous ID. | Check the local port and installed pair, then reconnect. |
| Incompatible status | A response had an unsupported schema or unexpected contents. | Check versions. This state clears after a valid sample or process exit. |
| Stopping | A worker is waiting for the owned client process to exit. | Wait for it to finish before reconnecting. |
| Offline | The client is stopped. | Select a profile to connect. |
| Disconnected | An operation failed. | Review Activity and the selected profile. |

Cancelling a file check and stopping a client are separate actions. A cancelled
or superseded request cannot apply a later result. A recovered monitor starts
a new rate sample window. This avoids counting a pause in status collection
as a burst of traffic.

## Read the transfer rates

The two tiles show average application throughput over the interval printed
above them. The desktop targets one status request every 500 ms. It uses the
actual interval, even when a request is late. A dash means there is no new
measurement. A valid interval with no transferred bytes shows zero. **Bytes/s**
uses binary units such as KiB/s and MiB/s. **Mbps** uses decimal megabits per
second. The graphs share a vertical scale and retain 32 measured intervals.

An upload is counted when Mirage reads bytes from an application stream.
A download is counted when Mirage writes bytes to that stream. These counters
do not prove remote delivery, predict link capacity or include packet headers
and transport overhead. See [Rate measurements](rate-measurements.md).

## Management interface for maintainers

The daemon, CLI and GUI share [the management data types](../crates/common/src/management.rs).
Keep the listener on loopback. The local interface has no user authentication.
Read-only tools use `GET /api/status` and, only when needed, `GET /api/bridges`.
The status report is a separate contract from the offline
[configuration check](configuration.md#compare-a-pair-without-exchanging-private-files).

| Property | Contract |
|---|---|
| Version | A missing `schema_version` is the legacy format. The snapshot emits `source_schema: null` in that case. An explicit version must be the integer 1. Additional unknown fields are ignored. |
| Required fields | A nonempty `local_bind` string, unsigned integer `total_bytes_up` and `total_bytes_down`, and boolean `egress_verified`. |
| Other fields | Session, uptime, mux and discovery counts default to zero when absent. Optional strings and lists default to empty and flags to false. Legacy zeroes can therefore mean a field was unavailable. |
| HTTP framing | One complete UTF-8 HTTP 200 response with an exact Content-Length. The complete reply, including headers, is bounded to 64 KiB for status and 4 MiB for bridge details. |
| Deadlines | The CLI allows three seconds per request. The GUI uses a two-second request deadline. |
| Byte accounting | The application-side stream counts successful reads as upload and successful writes as download. Partial writes count only accepted bytes. These totals include neither a measurement of wire overhead nor confirmation of remote delivery. |
| Snapshot consistency | Fields are sampled separately. Totals reset with the process. Polling, queue movement and session completion may overlap a sample. |
| Counter time | Optional `sample_elapsed_us` gives monotonic microseconds since daemon startup, sampled beside the byte counters. It stays out of the support report. |
| Copy discards | Optional `copy_discarded_bytes_up` and `copy_discarded_bytes_down` count bytes left unwritten when a copy ends. Missing values mean unavailable. They stay out of the support report. |

### Desktop launch identity

The desktop generates a fresh 128-bit ID for each launch. It passes 32
lowercase hexadecimal characters to the child in `MIRAGE_DESKTOP_INSTANCE`.
File checks remove this variable. The daemon emits a single
`X-Mirage-Instance` header on successful status and bridge responses.
Neither GET request includes the expected value. The ID stays outside
the JSON, saved profiles and support reports. An invalid environment
value disables the management listener.

The desktop accepts only a matching ID. A failed bridge check contributes
no rows. A failed status check invalidates the rate baseline immediately.
The next matching status starts a new interval. A supervised daemon
accepts the rediscovery action on `POST /api/instances/{id}/rediscover`
with the existing control header. Standalone daemons retain the original
`POST /api/rediscover` route. A delayed click sent to a replacement client
does not match its route.

This is an accidental mix-up check. Local callers can read the header.
The management API remains unauthenticated and should stay on loopback.
The unscoped CLI continues to support legacy status JSON. Use matching
desktop and client executables when upgrading or rolling back.

Changes to required fields or their meaning require a new schema and a
migration test. Test additive changes against the legacy fixture, the
current shared fixture, the loopback CLI tests and the GUI monitor tests.
