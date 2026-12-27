# A successor to Proteus

Research review, 11 November 2026. No successor transport is implemented here.
The accompanying calculator produces bounds and examines instrumented body
opportunities; it does not measure censorship resistance.

## Decision

The strongest direction is to replace replay with **the execution of a real,
reliable application**, while moving Mirage's multiplexing to the point where
that application commits its next body chunk. Its real implementation must
determine requests, chunk lengths, pacing, congestion response, retries, and
completion. Mirage can choose the protected contents of an existing chunk;
it cannot create another chunk because the proxy queue grew.

This can remove an artificial instantaneous rate ceiling and several concrete
queueing costs. It cannot make an occasional small cover workload into an
always-available fast proxy. The research problem is to find a genuine workload
with enough **causal service in both directions**, then demonstrate that embedding
does not change its execution under observation or interference.

With a cooperating public service, the concrete candidate is **native playback
or download with exact content restoration, a service-wide padded reverse
channel, and a cache selected for timely tunnel service**. The real application
remains useful and continues controlling its behavior. A finite native speed
test is an optional laboratory control for substitution overhead, not the
everyday disguise. Generic encrypted sync is not the assumed winner.

This advances the [earlier proposal](cover-native-proposal.md) in four ways:

1. It checks content commitments and early delivery, rather than assuming that
   any encrypted object can accept fresh messages while it is downloading.
2. It separates instantaneous rate, total byte cost, and availability. Changing
   how a byte budget is spent can improve the first while worsening the third.
3. It treats the real application's behavior under a causal network adversary
   as part of the contract, including whether it remains useful.
4. It identifies the current ordered session, mux credit, and FIFO as integration
   constraints. Putting today's byte stream inside H3 would retain several of
   today's bottlenecks.

## Concrete candidate: keep the real player running

Use the cooperating service's actual player and origin. Keep its ordinary
browser transport, ABR algorithm, requests, playback buffer, decoder, QoE
calculations, and session lifecycle. The origin reads and processes its real
media. A separate reconstruction cache holds exact original assets or ranges
already known at both endpoints. Before an eligible body chunk is committed,
the origin can substitute equal-length authenticated inner bytes. The client
extracts them and restores the exact original media **before** native parsing,
hashing, or decoding.

Crucially, restoration is gated by arrivals: knowing a segment locally must
not release it to the player before its corresponding network bytes arrive.
Otherwise the player's throughput estimate, ABR choices, buffering, and next
requests change. The native application, not Mirage's queue, decides which
video, rendition, range, connection, or next episode exists.

Release restored cover bytes according to outer-authenticated body arrivals
and the verified reference, without waiting for a whole inner AEAD record.
Inner authentication gates delivery to the proxy separately. Otherwise the
inner framing itself can change the player's buffer and request decisions.

This removes replay's path mismatch. Congestion changes actual delivery and
the real player responds normally. Downstream capacity can approach the
**currently selected rendition's eligible body goodput**, not arbitrary link
capacity. A 10 Mbit/s video cannot conceal 100 Mbit/s continuously. A genuine
large download can run near path speed until its native finite completion.

The first video candidate should be a real low-latency linear channel using
known prerecorded assets, with an actual audience. That provides meaningful
playback and potentially small source models. An unpredictable live camera
does not offer free reconstruction. Game/file downloads are candidates when
the exact original bytes can be restored before checksum/signature verification.
Unknown original bytes pass through unchanged: the real app works, but that
chunk supplies no tunnel capacity. A terminal opaque private-file download
that has no predetermined content has a different contract and may not require
restoration; a public hashed game package does.

### Solve the reverse direction at the public service

Video transport ACKs are not arbitrary upstream payload slots. Under provider
cooperation, the native app could deploy **fixed-size encrypted session/QoE
capsules for public and authorized users alike**, on its normal playback
cadence. Ordinary clients pad unused space; authorized clients replace only
that padding with inner authentication, aggregated flow credit, and small
requests before the same app encryption. Statistics and control still reach
the normal service. Fixed-size telemetry can also reduce ordinary users'
metadata leakage, giving it a public purpose.

For scale, a 2 KiB capsule every 250 ms costs about 29.5 decimal MB/hour and
provides at most 65.5 kbit/s before statistics, framing, and authentication.
That body cost is about 0.66% of a 10 Mbit/s video's bytes; HTTP/transport costs
are additional. This could support bootstrap, credit, and light upstream use.
It does not enable large uploads. Those need genuine native upload opportunities.

This is an explicit **change deployed to the public application**, not a claim
that existing telemetry already has this capacity. A secret-only extra POST
cadence would fail the disguise. Public adoption, cost, client consent/options,
and behavior under paused/rebuffered playback must be validated. A hypothetical
updated public population cannot be used as evidence before deployment.

### The research contribution: cache for causal service

Content restoration, learned models, generated content, and byte-range handling
are already in [Balboa](https://www.usenix.org/system/files/sec21-rosen.pdf).
Renaming that mechanism would not be a successor contribution. The proposed new
research target is **which side information to retain, and when to allocate
inner bytes, to maximize usable deadline service under the unchanged native app**.
Literature-wide novelty for this specific optimization is not established here.

Let cache item `j` cost `s_j` bytes, with selection `x_j` and total budget `C`.
Let `a_wj` be the net body bytes item `j` would make reconstructible within
isolated arrival/deadline case `w`, using the actual commitment and delivery
times. Each body opportunity belongs to one item in this simple additive model;
overlapping models require union/dependency constraints, not double counting.
Let `c_w` denote any cache-independent capacity, such as the public capsules'
eligible padding. Cache selection can maximize actual deadline coverage:

$$
\max \sum_w p_w y_w,\qquad
\sum_j s_j x_j\le C,\qquad
c_w+\sum_j a_{wj}x_j\ge B_w y_w,\qquad x_j,y_w\in\{0,1\}.
$$

This values a small upstream or frequent video-part opportunity when it prevents
starvation, instead of retaining only the largest matched download bursts.
The partial-progress surrogate
`sum_w p_w min(B_w, c_w + sum_j a_wj x_j)` is monotone submodular under additive
contributions. Threshold deadline coverage has complementarities; a naive
greedy hit-rate policy has no equivalent guarantee. Use an exact small reference
solver first, then evaluate a scalable heuristic on held-out native histories.

For simultaneous messages, cases cannot each reuse a whole chunk. A separate
offline allocation graph connects message `j` only to chunks `i` with matching
direction, `release_j < commit_i`, and `delivery_i <= deadline_j`. Assign bytes
`z_ji` with `sum_j z_ji <= capacity_i` and `sum_i z_ji >= message_bytes_j`.
With divisible frames and without ordering/credit constraints this is a max-flow
feasibility problem. Its optimum is an oracle for diagnosing wasted opportunities,
not an online guarantee; real stream dependencies and credit must be added.

The cache policy uses ordinary app/source observations and a predeclared task
distribution. Current proxy backlog cannot choose content, rungs, starts, or
cache-bypassing requests. Keep the reconstruction cache separate from the app's
own cache. Count only bytes the unmodified app actually fetches: popularity
does not help if normal caching removes the network transfer.

Before substitution, the receiver must authenticate, verify, and pin the required
reference for the operation. It sends an authenticated readiness acknowledgment
identifying the model, version, and session epoch through existing capsules.
The sender cannot substitute until that acknowledgment arrives; readiness must
not survive an unacknowledged restart or epoch change. Eviction cannot invalidate
an outstanding grant.
On a model miss send original bytes at the same native opportunity. Disk work,
cache lookup, copies, and receiver credit must be included in idle/loaded tests;
model access itself can otherwise perturb playback.

[restoration_cache.py](../tools/research/restoration_cache.py) is an exact small
reference solver for this objective. Its deliberately constructed example picks
a cache covering 10 of 11 isolated deadline cases, while a byte-hit objective
covers 1 of 11 at the same storage cost. That illustrates different objectives;
it is not a measured tenfold improvement. The exhaustive solver is not itself
a novel algorithm. Real evidence must come from held-out application histories.

### Count where the side information came from

If original content `X` and an independent inner message `M` must both be
recoverable from `n` body bits and initial shared side information `S0`, lossless
coding requires, ideally,

$$
H(M)\le n-H(X\mid S_0)-\text{framing}.
$$

Use the full content sequence for repeated operations, not independent per-job
entropies. An incompressible asset first learned on this same link and then
transferred `k` times has ideal capacity at most `(k-1)L` across `kL` wire bytes:
50% at two transfers, 80% at five, 90% at ten, before overhead. This assumes the
real app actually performs those transfers. A newly compressed video or game
patch may leave essentially no capacity on first use. External pre-sharing can
improve first-use capacity, but acquisition, storage, versions, and invalidation
remain part of the bill.

The promised advancement is therefore specific: **native ABR/download behavior,
near-native use of reconstructible bytes, service-aware cache selection, and
enough publicly native reverse capacity to avoid starvation**. Whether that
combination yields a worthwhile product is an experiment, not a theorem of
unlimited cover throughput.

## What the disguise must cover

The goal is stronger than a convincing ClientHello or a low classifier score.
A censor should see an ordinary instance of the declared service: its endpoint,
DNS and certificate context, protocol implementation, packet sizes and times,
direction relationships, connection count, retries, and lifetime. A service
that normally changes behavior after loss must do so here too.

Three properties need separate evidence:

| Property | Required evidence |
|---|---|
| Membership in ordinary cover traffic | Real service versus embedded service, including entire account histories and endpoint priors. |
| Privacy of inner demand | Changing protected requests cannot change the cover controller, receiver credit, or job lifecycle. |
| Relationship anonymity | A separate argument about observers linking the first hop to destination-side traffic. A covered first hop alone does not provide it. |

The primary adversary is an observer controlling the client's access network.
It can record flows, run ordinary clients, probe the public endpoint, and apply
causal loss, delay, rate limits, reordering, resets, and path changes. It knows
the design. It can control a destination that a tunnel user visits and try to
watermark the inner workload. An unrevoked invitation, compromised client,
compromised bridge, provider collusion, or broad observation of arbitrary
destination-side traffic adds powers that need a separate claim. Selected
attacker-controlled destinations remain in scope for the watermark tests.

“Entropy masking” should mean that bytes occur in their correct native protocol
context. TLS ciphertext is supposed to have high entropy. A printable prefix
before an otherwise unexplained stream is a narrow filter bypass, not a native
TLS or QUIC application. The successor should use a real client and server stack
with ordinary certificate validation and lifecycle. A self-hosted public service
still has a cheap-to-block IP; a cooperating popular service changes that cost
but introduces provider, account, and deployment dependencies.

## What the current code actually does

These findings come from the source, not a new live-wire experiment. Links are
to the implementation inspected for this study.

| Finding | Consequence |
|---|---|
| [`WRITE_BOUND`](../crates/transport-reality/src/paced.rs) is 256 KiB, held in a byte FIFO. | Stream identity is lost before cover service. New interactive bytes cannot overtake committed bulk bytes. |
| [`DEFAULT_INITIAL_WINDOW`](../crates/mux/src/policy.rs) is 65,536 bytes. | A backlogged stream can hit an inner credit ceiling well before a fast outer path is full. |
| [`CarrierSet`, `HeteroCarrierSet`, and `ClassifiedStream`](../crates/transport-reality/src/pacer.rs) are tested primitives without production instantiations in the inspected tree. | Their existence does not establish a live concurrent browse/bulk solution. |
| The live [`write_pump`](../crates/transport-reality/src/paced.rs) serializes token writes, drops replay tokens more than 1.5 seconds overdue, and ends after its app closes and drains. | Logical token invariance is narrower than invariance of packets and session lifetime. The client does retain/reuse paced carriers; this is not one closure per proxied stream. |
| `merge_directional` can combine downstream from one capture with tiled upstream from another. | Real marginal traces do not establish a genuine joint request/response process. |
| Missing or empty replay can return no pacing schedule. | There is no universal strict-cover failure contract. A successor must expose unavailable cover rather than silently send a different shape. |
| [Cover setup](../crates/client/src/lib.rs) may wait 90 seconds, generate direct source traffic, and needs an existing tunnel for bridge-library sync. | Cold start and profile maintenance are architectural usability costs. |
| [Cover admission](../crates/cover/src/lib.rs) evaluates capture rates as continuous GB/day equivalents. | It rejects fast cover instead of spending a fixed total budget in shorter jobs. This is a policy choice, not an information bound. |

The existing budget is not a hard total-wire meter: capture acceptance checks a
directional rate estimate and can retain an over-budget capture after retries.
A replacement needs explicit accounting for both directions, framing, ACKs,
and retransmissions. Stopping mid-job when that meter fills is itself observable;
jobs must reserve against an actual native retry/time/byte limit, or explicitly
permit budget overrun or ordinary native failure. A conservative estimate alone
cannot bound arbitrarily many retransmissions.

One current explanation also needs narrowing. The Jensen argument involving
`E[min(capacity, demand)]` in [Proteus](proteus.md) models instantaneous matching
without carrying unsent demand forward. A stable, work-conserving queue can use
every available slot at saturation. Burst variance principally costs delay,
finite-buffer loss, and completion time; it is not an additional universal
asymptotic throughput tax.

## Four limits that guide the design

### Available bytes are a real ceiling

Let an independently generated native job provide eligible body chunks with
net inner capacity `c_i`. For incompressible user traffic,

$$
\mathrm{delivered\ user\ bytes}(T)\leq\sum_{i\;\mathrm{delivered\ by}\;T}c_i.
$$

Better packing and multiplexing recover wasted capacity. They do not create
more capacity under an unchanged cover process. FEC does not evade this bound;
it spends more of the available bytes and is useful only for an identified
loss/latency problem. The square-root law is not a universal limit either:
same-length substitution in an existing encrypted body can have linear
capacity under its stated distribution and encryption assumptions.

### Fast jobs and continuous service spend the same budget differently

At 2.5 decimal GB/day, continuous wire rate is about 0.2315 Mbit/s. The same
bytes could instead be spent as follows. These are arithmetic examples, not
validated cover workloads or measured goodput.

| Wire rate while transmitting | Transmission time bought by 2.5 GB |
|---:|---:|
| 20 Mbit/s | 16 min 40 s |
| 50 Mbit/s | 6 min 40 s |
| 100 Mbit/s | 3 min 20 s |

This is a useful route to high instantaneous throughput. At 50 Mbit/s the
available time is only 0.463% of a day. Forty ten-second opportunities per day,
evenly spaced, are roughly 36 minutes apart. Calling the admitted transfers
fast while hiding this waiting time would misrepresent usability.

A fixed byte quota completes sooner on a faster path. Choosing object size as
estimated rate times desired duration creates a size/path correlation; stopping
at a fixed time creates cancellation behavior. Either can be legitimate for a
particular application, but must come from that application's real policy.
Neither is a free way to prescribe arbitrary connection lifetimes.

### Future messages cannot use past filler

Let `S(t)` be cumulative usable service from a demand-independent process.
If every previously unknown `B`-byte burst arriving at any time `t` must finish
within `D`, a necessary condition is

$$
S(t+D)-S(t)\geq B\quad\text{for every }t.
$$

Apply this to disjoint windows: idle service must average at least `B/D`.
This is a necessary bound, not sufficient: transmission commitment, network
delay, existing backlog, and reverse credit can make requirements stricter.

| New burst | Deadline | Minimum continuous usable rate | Minimum decimal GB/day |
|---:|---:|---:|---:|
| 8 KiB | 250 ms | 0.262 Mbit/s | 2.83 |
| 64 KiB | 100 ms | 5.243 Mbit/s | 56.62 |
| 1 MiB | 250 ms | 33.554 Mbit/s | 362.39 |

For stationary service with mean `mu` and a random arrival independent of the
schedule, Markov's inequality gives another necessary bound:

$$
\Pr[\mathrm{finish\ within}\ D]
\leq\Pr[S(t+D)-S(t)\geq B]
\leq\min(1,\mu D/B).
$$

Consequently 99% success requires at least `0.99 B/D` mean service, even before
competing traffic. Deliberately using the proxy only while a genuine job exists
changes the arrival assumption and supports that narrower usage mode. Admission
can defer or reject other arrivals; its evaluation must count those arrivals.

### A better model cannot make rare behavior common for free

Suppose an adaptive controller chooses action `a` from a known ordinary policy
`p0(a | history)`. A one-step optimization of useful service `u(a)` minus a KL
penalty has the exponential-tilt solution

$$
p_\lambda(a)\propto p_0(a)\exp(\lambda u(a)).
$$

This is a useful way to calculate a frontier, not a disguise guarantee. Dynamic
control also needs future state value and feasibility constraints. The chain
rule sums conditional divergence over the entire history. A per-window budget
cannot be reset without accounting for what the same observer already saw.

In a deliberately simple model, each of 60 ordinary decisions chooses 25 Mbit/s
service with probability 0.1 and 0.25 Mbit/s otherwise. The reference mean is
2.725 Mbit/s. A total KL budget of 0.02 nats permits a maximum mean fast-choice
fraction of approximately 0.107834, for 2.919 Mbit/s mean service. An adaptive
policy may spend more on individual decisions or rare histories; this is not
a pointwise conditional-probability cap. Raising the common probability to 0.5
instead spends approximately 30.65 nats. The first case implies a Pinsker upper
bound of 0.1 on total variation **for this exact toy reference**; the second
has no useful Pinsker bound. Large KL alone does not prove detection by a
particular deployed censor.

An accurate learned model could help select native workloads and find bad
regions. Matching a model perfectly establishes equality to the model. It does
not establish equality to real users, especially on unseen accounts or under
network interventions. Distribution-preserving coding and minimum-entropy
coupling are established [steganographic prior art](https://arxiv.org/abs/2210.14889),
not an escape from the supply of plausible body bytes. Black-box cover selection
also has [sampling costs](https://www.cs.bu.edu/~reyzin/papers/bbstego.pdf).

## Proposed architecture

### Native jobs own the wire

A job is a genuine application operation: a file transfer, an upload, or a
finite measurement. Its policy and persistent app state determine starts,
roles, sizes, concurrency, dependencies, completion, cancellation, and the next
operation. Actual native transport feedback determines transmission timing.
There is no replay clock trying to make a 100 ms path wear a trace from a
different path.

The central interface is an immutable grant for the next body chunk:

```text
real application policy + native transport feedback
                       |
             existing body opportunity
                       |
             grant(length, lane, cutoff)
                       |
        prepared inner frames or equal-length filler
                       |
         commit once through normal body producer
                       |
      real application encryption and native transport
```

The grant consumer may select which inner streams use the bytes. It cannot
advance a grant, increase its length, open a new native stream, extend a job,
or stop it early. An empty queue takes the same native producer, hashing,
encryption, validation, read-credit, and storage paths.

The precise boundary matters. QUIC accepts immutable stream bytes before packet
encryption and may retransmit them. Substitution must occur before that handoff;
accepted bytes cannot be rewritten later. A bounded, identical send-ahead
policy must fill the native bandwidth-delay product without committing seconds
of filler ahead of new messages. CPU-heavy preparation belongs off that path.
If prepared user data misses a cutoff, filler wins. These are requirements to
test, not a claim that a Rust type signature eliminates shared-resource channels.

The receiver must consume native bytes and issue credit even when a proxy
consumer is slow. Hidden credit controls which inner frames are sent; it cannot
pause the outer app. Use bounded queues/spooling and reject excess inner work
while the native operation continues. Otherwise covert receive pressure leaks
back into packet timing.

### Content must remain valid after the entire operation

“Encrypted object” is insufficient. If an object's URL, manifest, ETag, or
block index already commits its hash, late replacement violates the application.
If verification and delivery occur only at file completion, a ten-minute file
can impose ten-minute interactive latency even if packets arrive continuously.

Eligible applications need either native incremental production and
authentication, or a way to restore original content before the real receiver
uses it. The latter is the Balboa model and requires shared original-content
state. [RFC 8188](https://www.rfc-editor.org/rfc/rfc8188.html) illustrates efficient
record encryption, but a surrounding manifest can still forbid late changes.
Do not invent a new streaming format and then count it as an existing population.

### Mirage needs a structured data path

The current [`ClientTransport::dial`](../crates/transport/src/lib.rs) returns an
opaque duplex stream. Add an experimental structured interface alongside it;
keep existing carriers on their current adapter. The inner mux should retain
stream identity until a grant is committed and drain at most its net capacity.
Do not feed the result back through the old 256 KiB FIFO.

At 0.2315 Mbit/s, a full 256 KiB FIFO represents about 9.06 seconds of wire
service before overhead. At 50 Mbit/s it is about 42 ms. Moving selection later
recovers this avoidable delay; it cannot shorten the native gap until the next
eligible opportunity.

Inner flow credit must also fit the service rate and feedback delay. A 65,536-byte
window with a 100 ms credit round trip has an optimistic ceiling near
5.24 Mbit/s. A 50 Mbit/s stream needs at least 625,000 bytes in flight at that
delay, before safety margin. Reverse cover gaps can make credit feedback much
slower than the path RTT. Outer QUIC credit does not replace this inner credit.

Today's [`SessionFramer`](../crates/session/src/frames.rs) uses stateful Noise
transport with ordered implicit receive state. Sending those frames across
independently completing native lanes either requires global reordering or
breaks the session. Global reordering restores cross-lane head-of-line blocking.

The first controlled prototype should use independent existing sessions on a
fixed number of **already native** lanes. It needs a lane-allocation design for
inner streams; a single stream still has one lane's limits. A later wire version
could use a supported stateless record construction with explicit identifiers,
unique nonces, replay windows, lane/epoch binding, and reviewed key derivation
from the hybrid session. That is protocol work requiring review, not a small
configuration change. Keep the existing authenticated hybrid security; do not
invent a cipher or weaken nonce/rekey rules to gain concurrency.

Native cancellation also needs explicit treatment. A partially received body
can discard inner bytes even though the connection remains healthy. The tunnel
may retain and acknowledge logical lane offsets, then use later **existing**
opportunities to repair missing bytes. It cannot cause an extra range request
or retry. That ordered repair can still block the affected lane; independent
authenticated records are a later protocol option, not an assumed property of
the current session. Native retransmission must always reuse already committed
bytes on its stream.

### Usability has to expose actual opportunity

An invitation should identify the application adapter and authenticated peer,
policy version, and permitted job class. Standard application setup replaces
trace download and cover-corpus bootstrap. Outer TLS uses ordinary validation;
inner authentication remains independent of a CDN or storage provider. A TLS
exporter can bind the inner session only when its intended peer actually
terminates that TLS connection.

The client can truthfully report whether service is available, expected waiting
time, directional usable rate, and remaining reserved budget. These are derived
from the application and measurements. A missing adapter, unsuitable workload,
or exhausted budget must produce an explicit unavailable state. Automatically
falling back to an unshaped stream would break the promised contract.

User-demand-triggered fast jobs, extra native lanes, and shorter idle tails are
possible efficiency modes. They change the stronger demand-privacy contract
and are not part of the strict successor claim. They must not be hidden behind
an adaptive setting with the same security description.

## Which real workload should be tested?

| Candidate | Useful property | Reason it is not yet a replacement |
|---|---|---|
| Native speed test | Deliberately opaque high-rate load; finite native behavior is inspectable; little original-content state. | Short, often sequential directions; frequent recurrence is unusual; limited collateral value. Best execution experiment. |
| Browser file transfer | Arbitrary bytes and a genuine reliable delivery task; some implementations stream without advance hashes. | Direction balance, application ACK windows, peer placement, user population, and completion semantics need evidence. |
| Encrypted sync/backup | Potentially large reliable transfers and useful cover activity. | Hash commitments, deduplication, cache, revision visibility, sparse reverse service, and account churn. Scratch traffic is not ordinary usage by definition. |
| Reliable video delivery | High downstream capacity and a real audience. | Upstream scarcity, media semantics, buffering, and different latency utility. Two opposite streams may be anomalous. |
| WebRTC video/gaming | Naturally interactive, sometimes high rate. | Loss-tolerant media and reliable proxy utility differ; known differential degradation attacks. Native data-channel use is a different cover class. |
| Generic MASQUE, WebTransport, or H3 stream | Efficient protocol machinery. | A transport protocol is not an application workload or a user population. |

Concrete source checks narrow the search:

* [NDT7](https://github.com/m-lab/ndt-server/blob/main/spec/ndt7-protocol.md)
  uses WebSocket/TLS and random binary load messages. Tests normally last up to
  ten seconds. In download only the server sends binary load; in upload only
  the client does. An arbitrary reverse binary lane violates the native
  protocol. Preserve measurement messages and termination. Run owned endpoints.
* [LibreSpeed](https://github.com/librespeed/speedtest/blob/master/doc.md)
  is another finite native comparison, with download/upload phases and adaptive
  duration. Its multiple HTTP streams are app behavior, not permission to add
  arbitrary tunnel lanes or run indefinitely.
* [PairDrop's transfer code](https://github.com/schlagmichdoch/PairDrop/blob/master/public/scripts/network.js)
  uses a reliable ordered data channel and announces file metadata without
  precommitting file hashes in the inspected path. It waits for application
  ACKs between approximately 1.024 MB partitions. A stop-and-wait estimate
  `P / (RTT + P/B)` is about 76 Mbit/s on a 1 Gbit/s, 100 ms path before other
  costs. Native implementation does not automatically mean line-rate service.
* [Wormhole.app](https://wormhole.app/security) commits torrent piece hashes;
  [Syncthing](https://docs.syncthing.net/specs/bep-v1.html) publishes block hashes
  in its index. They do not permit arbitrary fresh post-commitment replacement.
* [Magic Wormhole](https://magic-wormhole.readthedocs.io/en/latest/file-transfer-protocol.html)
  supplies useful streaming file semantics, but its
  [documented transit handshake](https://magic-wormhole.readthedocs.io/en/latest/transit.html)
  is readily identifiable. It does not provide popular HTTPS cover merely
  because the file bytes are encrypted.

No inspected application establishes every requirement. Before selecting the
long-lived carrier, collect actual directional rates, job processes, relevant
user prevalence, and latency service. A self-hosted service with native clients
can establish conditional execution; it cannot inherit another provider's
population, domains, or collateral protection.

## A more useful equivalence argument

Let `W` describe the **persistent workload policy and its random tape**: account
state, job starts, roles, sizes, dependencies, cancellations, and future jobs.
It is not a packet trace. Let `P_W` be its genuine distribution and `Q_W` the
distribution used for tunnel users.

For a causal censor policy `pi`, let `L^pi(. | W)` be the native transcript law
and `K^pi_M(. | W)` the embedded transcript law for protected demand `M`.
Transcripts include censor actions as well as packets and lifecycle events.
Use total variation for observable metadata or an idealized encryption model;
actual AEAD provides computational indistinguishability, not statistical
equality of ciphertext laws. In that idealized model, the mixture/triangle
inequality gives

$$
\operatorname{TV}(Q_W K^\pi_M,P_W L^\pi)
\leq \operatorname{TV}(Q_W,P_W)
+ E_{W\sim P_W}\operatorname{TV}(K^\pi_M(\cdot|W),L^\pi(\cdot|W)).
$$

The first term is workload mismatch; the second is conditional execution
mismatch. It is possible to make the second small while the first is large:
perfect execution of a file-transfer app running improbably often still fails.
Conditioning on a chosen fast profile cannot erase the cost of selecting that
profile in the first place.

An active claim needs a bound uniform over allowed causal censor policies and
protected workloads. Couple native and embedded job policies, then run the same
censor decision rule in both worlds. While their observable histories agree,
that rule makes the same intervention. Bound divergence at each subsequent
native event, including pauses, errors, completion, reconnects, and next jobs.
In an idealized coupling the failure bound is workload mismatch plus the sum
of conditional execution errors, clipped at one. Real encrypted contents add a
computational cryptographic term under equal-length, fresh-nonce assumptions.

This is a proof obligation. No empirical bound on these terms currently exists
for Mirage. A test with one predetermined loss trace is an open-loop test.
An adaptive test must let the same attack policy react to each world's own
observed history after they diverge. A passive histogram result cannot establish
that stronger claim.

The implementation obligations include identical native content processing,
storage work, flow credit, compression/cache policy, and externally visible
errors. Background preparation can still compete for CPU or memory. A detached
controller API helps auditing but does not prove those obligations.

## Prior art and the actual contribution to pursue

| Work | Implication for this design |
|---|---|
| [The Parrot is Dead](https://www.cs.cornell.edu/~shmat/shmat_oak13parrot.pdf) | Protocol imitation misses dependent channels, implementation quirks, and active behavior. Execute a real app. |
| [Balboa](https://arxiv.org/abs/2104.05871) | Live content replacement and shared original-content models already exist; replacement timing is a real concern. |
| [Huma, NDSS 2026](https://www.ndss-symposium.org/wp-content/uploads/2026-f328-paper.pdf) | Deferred replacement and realistic overt browsing are direct prior art. Neither native substitution nor background preparation is our invention. |
| [Differential Degradation](https://arxiv.org/abs/2409.06247) | A censor can destroy proxy utility while leaving the nominal cover useful, even without detecting it. Reliable transport is necessary for these candidates, not sufficient protection. |
| [ditto](https://www.ndss-symposium.org/wp-content/uploads/2022-56B-paper.pdf) | Shape protection can execute at very high speed on dedicated WAN hardware. Continuous cover cost and public-app resemblance are separate questions. |
| [NetShaper](https://www.usenix.org/system/files/usenixsecurity24-sabzi.pdf) | Adaptive traffic shaping can have explicit demand-privacy guarantees. That does not prove membership in an allowed native application. |
| [Ephemeral defenses, PoPETs 2026](https://petsymposium.org/popets/2026/popets-2026-0022.php) | Per-connection randomized defenses are useful comparisons; passive fingerprint resistance is a narrower objective than this study's cover contract. |
| [UPGen](https://www.usenix.org/conference/usenixsecurity25/presentation/wails) | Plausible unknown protocols offer a different threat-specific route. They do not meet a requirement to behave as a declared known service. Its Proteus research framework is separate from Mirage's Proteus. |

The contribution worth attempting is an implementation and evaluation that joins
**native execution under causal interference, late chunk allocation, and honest
service availability**. It needs a precisely chosen workload and demonstrated
gains. This review has not established a new steganographic primitive or priority
for that combination.

## Experiment sequence

### 1. Falsify the execution and throughput hypothesis cheaply

Start with a small catalog of exact encoded media and the cooperating service's
real low-latency player, for example an actual
[dash.js deployment](https://dashif.org/dash.js/pages/usage/low-latency.html).
Public and authorized clients use the same body-transform path. Bundle the
reference assets for the first experiment and include their acquisition/storage
cost. Preserve the normal [ABR rules](https://dashif.org/dash.js/pages/usage/abr/settings.html),
native cache behavior, decoder, and delivery-gated playback. Add the public
reverse-capsule contract in both conditions. An experimental public deployment
is not yet evidence of a substantial innocent population.

Compare ordinary byte-hit cache selection with deadline-service selection at
equal cache and bootstrap cost. Record model misses, selected rungs, request
abandonment, seeks, pauses, buffer state, and dropped frames. A genuine large
hashed-file download is a second workload: verify that the reconstructed file
is byte-identical and that fresh inner data can enter future body chunks.

An owned native speed-test implementation can isolate substitution overhead if
the media experiment fails. That control uses sessions/keys established
separately in the laboratory. Its one-way phases do not establish reverse
Mirage handshake/credit service, and no extra native measurement fields should
be invented to conceal that limitation.

Run the original public app, updated public app with capsules, authorized idle,
and authorized saturated conditions at 10/50/100 Mbit/s,
with 20/100/300 ms RTT and controlled loss. Vary order, host load, and endpoint
placement. Record synchronized wire traces plus body cutoff, validation, and
delivery/ACK events. Report payload efficiency relative to **the same native
workload's body goodput**, CPU, memory, allocations, and loaded latency.

A preliminary engineering target is at least 90% of native eligible-body
goodput under saturation. This is an acceptance target, not a prediction. If
it fails, identify crypto, copying, credit, batching, or backpressure costs
before adding more cover mechanisms. This stage establishes implementation
facts and content correctness; it does not validate long-lived cover.

### 2. Reject unsuitable everyday workloads before integrating the proxy

Instrument genuine viewing/download histories with consent. Capture the
complete native operation and persistent logical state, not just packet sizes.
Test whether fresh content can enter after each commitment and be safely
consumed before whole-job completion. Measure both directions separately.

Compute minimum and lower-quantile causal service over deadline windows. Check
normal starts, stops, recurrence, concurrent jobs, and real peer placement.
Reject any candidate whose desired sustained use is rare in the relevant
innocent population or whose reverse service cannot support inner control.
If none passes, there is no demonstrated strict successor for that operating
point. Do not substitute a synthetic workload and retain the same claim.

### 3. Integrate grants, credit, and the session deliberately

Build the structured carrier, late mux allocation, hidden flow control, and
bounded receiver consumption behind an experimental flag. Begin with independent
existing sessions per native lane. Measure per-stream limits before designing
a new record protocol. No byte queue may cause the cover app to wait for payload.

Compare against current Proteus, the unmodified native app, and VLESS/REALITY
as a throughput reference. Use both equal wire budgets and equal application
workloads. Distinguish better utilization from buying more cover bytes.

### 4. Attempt to break the whole behavior

Test unauthorized probes and invalid credentials; idle, bursty, saturated, and
adversarial destination workloads; CPU/storage pressure; loss bursts; delay;
reordering; MTU changes; receive-window restriction; resets; resumption; and
fallback to another native transport. [QUIC's own stream/connection credit](https://www.rfc-editor.org/rfc/rfc9000.html)
and packetization remain part of the observation.

Use causal attackers that throttle after a visible byte threshold, stall near
completion, or force reconnects after characteristic events. Compare real
application utility against proxy goodput **and** interactive task deadlines.
A bulk transfer surviving imposed delay does not imply a browser inside it
remains usable. That is a surviving differential-degradation risk.

Train detectors on real-versus-embedded traces, never replay-versus-replay.
Hold out whole users/accounts, networks, client versions, origins, and days.
Include endpoint priors and multi-session behavior. Evaluate 1/10/100-session
account histories and genuine-versus-genuine null controls. Report low-FPR
operating points with confidence intervals, not just balanced accuracy or AUC.
Zero false alarms among about 30,000 independent benign histories only supports
a one-sided 95% upper bound near `10^-4`; near `10^-5` needs about 300,000.
Correlated histories reduce the effective sample count. Small pilots must state
their weaker evidence.

### 5. Judge usability across all offered work

Report start waiting, admission fraction, outage duration, directional goodput,
and completion-time tails for every offered request. Do not discard requests
that arrived between native jobs. Publish idle wire bytes, total wire/user byte
ratio, and costs at both high and low utilization. Include fallback failure and
the operator's domain, certificate, provider, account, and update requirements.

The engineering hypothesis is near-native **active** service with less profile
maintenance and less avoidable FIFO delay. Continuous availability, innocent
workload prevalence, and provider collateral remain conditions to establish.

## Reproduce the calculations and inspect opportunities

The standard-library tool is [cover_frontier.py](../tools/research/cover_frontier.py):

```sh
python tools/research/cover_frontier.py
python tools/research/cover_frontier.py \
  --opportunities opportunities.csv --start-s 0 --end-s 600 \
  --window-s 0.1 0.25 1 5 --burst-bytes 65536
python tools/research/restoration_cache.py
python tools/research/restoration_cache.py --model cache-model.json
```

The required CSV schema is:

```csv
commit_s,delivery_s,direction,usable_bytes
0.040,0.090,down,8192
0.045,0.095,up,2048
```

`commit_s` is the last cutoff at which newly ready payload could be chosen,
including preparation margin. `delivery_s` is when that body capacity is safely
available to the receiver; a sender-observed validation ACK gives a conservative
timestamp on the same clock. If clocks differ, bound synchronization error and
adjust conservatively. The raw pcap timestamp of encrypted bytes is neither
timestamp automatically. `usable_bytes` is net capacity after the required inner
framing/authentication, not raw TLS payload size.

For a fresh burst arriving at `t`, chunk `i` can help a deadline `D` only when

$$
t < \mathrm{commit}_i\quad\text{and}\quad\mathrm{delivery}_i\leq t+D.
$$

Thus its eligible arrival interval is
`[delivery_i - D, commit_i)`. The tool sweeps these intervals exactly for the
recorded chunk model and reports minima and time-weighted quantiles. Looking
only at delivery times would wrongly let a new message use a chunk whose
contents had already been committed. Each chunk is atomic in this model;
independently authenticated subchunks require their own timestamps. With exact
timestamps, the result is an isolated-burst capacity ceiling for these chunks;
backlog, stream ordering, dependencies, and inner credit can reduce it. Conservative
ACK/cutoff timestamps can instead undercount real opportunity. Do not infer a
universal upper or lower bound on actual proxy performance from those margins.

Observation start/end are explicit, including silent periods. Only arrival
times with a full future deadline window are summarized; the excluded end span
is reported. An undelivered chunk contributes no observed capacity; do not omit
its surrounding outage from the recording interval. Strict minima include the
final admissible arrival instant; time-weighted quantiles ignore single-point
events. Uniform-time fractions are
descriptions of this finite recording, not a fitted user arrival distribution,
confidence bound, or guarantee about future network behavior.

The analytic examples and synthetic checks are reproducible. No native
application traces or end-to-end performance measurements were collected in
this research cycle. The next decisive result is whether a real workload passes
the service and equivalence gates above.

The cache solver takes `assets`, `opportunities`, `cases`, and
`cache_budget_bytes` in a JSON object. Assets have `id` and `storage_bytes`;
opportunities have `asset`, `commit_s`, `delivery_s`, `direction`, and
`usable_bytes`. Cases have `arrival_s`, absolute `deadline_s`, `direction`,
`bytes`, and integer `weight`. It handles at most 18 assets and uses exact
fractional scores. Cases are isolated alternatives, not simultaneous flows.
Cache-independent capacity can be modeled as an available asset with zero
**storage** cost; its wire and bootstrap costs still count separately.
It does not automatically charge model acquisition or solve online eviction;
those costs and causality must be supplied in the experiment.
