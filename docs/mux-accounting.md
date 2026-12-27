# Mux byte accounting

`MuxConnection::byte_usage()` reports one connection's traffic at the
plaintext mux boundary. Clones share the same totals. A new connection
starts at zero. Keep a handle until the writer finishes and stream handles
are released if you need final counts.

The existing [desktop rates](rate-measurements.md) measure the application
side of the client copier. A single transfer can cross both boundaries.
Adding their totals would count some bytes twice. The new local API does
not change the desktop rates, support report, frame format or queue limits.

## Reading a sample

| Field | What it counts |
|---|---|
| `stream_written`, `stream_read` | Payload accepted by mux stream writes and returned by mux stream reads. |
| `mux_written`, `data_written` | All encoded bytes accepted by carrier writes and the DATA body portion of that same prefix. |
| `mux_read`, `decoded`, `data_read` | Bytes received from the carrier, bytes in complete decoded frames and the DATA body portion of those frames. Decoding precedes stream validation. |
| `frame_queue_bytes`, `frame_queue_data` | Encoded size and DATA body size of frames waiting in the state machine. |
| `writer_bytes`, `writer_data` | Remaining encoded bytes and DATA body bytes in the writer's active batch. |
| `send_discarded` | Outgoing payload abandoned in stream staging, in queued frames at teardown or in an unfinished carrier write. |
| `receive_discarded` | Decoded DATA rejected on arrival or released unread when its last owner goes away. |

Use `queue_usage()` alongside this sample for bytes staged by applications,
payload buffered for readers, allocation capacity, cancelled opens and
deferred controls. It visits registered streams only. A detached stream can
still drain buffered bytes after a reset. Those bytes enter
`receive_discarded` only if the final owner releases them unread.

For outgoing traffic, subtract `data_written` from `mux_written` to get
header and control bytes. For incoming traffic, subtract `data_read` from
`decoded`. The gap between `mux_read` and `decoded` can include an
incomplete frame, malformed input or a tail left unread by the decoder at
shutdown. Its contents remain unclassified.

The counters include no session tag, encryption, transport framing,
retransmissions or packet headers. A carrier can accept bytes into another
queue before a flush fails. Such bytes remain accepted in these counters.
These observations cannot establish remote delivery or packet loss.

## Reconciliation

Fields are sampled separately. Sample at rest for arithmetic comparisons.
The two queue sizes and two writer sizes are current gauges. Other fields
are cumulative unsigned 64-bit byte counters. Once all streams and tasks
finish and the queues empty, the following totals should agree.

| Input | Accounted output |
|---|---|
| `stream_written` | `data_written + send_discarded` |
| `data_read` | `stream_read + receive_discarded` |

An explicit `MuxConnection::close()` cancels the reader and writer even if
the carrier stalls in a write, flush or shutdown. Cancellation takes effect
when the task yields. The closed flag can become visible before final byte
counts settle. Stream half-close and ordinary peer EOF keep their existing
shutdown paths. After a zero-length write on a nonempty batch, a write error
or a flush error, the writer drops the failed carrier without awaiting
shutdown. Bytes accepted before a flush error stay in the written totals.

In the [partial-write fixture](../crates/mux/tests/byte_usage.rs), the
application submits 32,758 bytes. The carrier accepts a seven-byte DATA
header and two payload bytes after the opening frame. At that point
16,375 payload bytes remain in the writer, 16,377 are in the frame queue
and four are staged by the application. Closing the connection clears the
queue and staging buffer. The writer accounts for its remaining payload
while the peer stays open without reading. Two bytes were accepted and
32,756 were discarded. A separate test walks every pair of cuts in a mixed
40-byte batch to check that controls never enter the payload totals.

Run the local fixtures from the source root.

```sh
cargo test --locked -p mirage-mux --lib --test byte_usage
cargo test --locked -p mirage-mux --test carrier_e2e --test flow_isolation
```
