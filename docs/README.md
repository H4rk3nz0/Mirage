# Mirage documentation

Mirage provides a local SOCKS5 proxy or TUN interface backed by an encrypted
session to a bridge. It supports several carriers and discovery methods.

## Setup and operation

| Doc | For |
|---|---|
| **[Getting started](getting-started.md)** | Connect with a bridge invite. |
| **[Install the desktop app](install.md)** | Desktop packages and signing status. |
| **[Operator guide](operators.md)** | Run a bridge. |
| **[Feature reference](features.md)** | Carriers, discovery methods, and binaries. |
| **[Protocol map](protocol-map.md)** | Client dial modes, bridge support, discovery capabilities, and optional layers. |
| **[Post-quantum support](post-quantum.md)** | Session compatibility, signing a deployment, verifying downloads, and key rotation. |
| **[Configuration](configuration.md)** | Runtime settings and defaults. |
| **[Status and recovery](status.md)** | Desktop states, local status JSON and counter definitions. |
| **[Building and platforms](building.md)** | Build targets, routers, and mobile clients. |
| **[Linux CLI checks](linux-cli-checks.md)** | Repeat the diskless Linux guest tests and check the saved results. |

## Design and measurements

| Doc | For |
|---|---|
| **[Engineering roadmap](development-plan.md)** | Milestones, owners, dependencies, acceptance tests and release decisions. |
| **[Mux byte accounting](mux-accounting.md)** | Reconcile application payload, queued frames, carrier writes and discarded bytes. |
| **[Paired application copies](paired-copy.md)** | Replay Windows controls and measure verified copy time, first byte, CPU and working set. |
| **[Workspace map](workspace-map.md)** | Crate dependencies, executable owners and cross-process boundaries. |
| **[Release inventory](release-inventory.md)** | Verify the package set and the registry inputs against a release checkout. |
| **[Build provenance](build-provenance.md)** | Review toolchains, targets, selected features, native link requests and product digests by job. |
| **[Protocol fixture coverage](protocol-coverage.md)** | Check each map entry against its owner and local acceptance and rejection cases. |
| **[Alpha version compatibility](version-compatibility.md)** | Read and reproduce the two-way session and historical command-line checks. |
| **[Platform evidence](platform-evidence.md)** | Rehearse a Windows portable upgrade and see which native checks remain open. |
| **[Mobile kit checks](mobile-contract.md)** | Verify packaged sources, slice metadata and the libraries checked before packaging. |
| **[Internals](internals.md)** | Session compatibility, frame limits, token expiry, and discovery epochs. |
| **[Security model](security-model.md)** | Threats, assumptions, and limitations. |
| **[Proteus](proteus.md)** | Replay shaping, measurements, and cost. |
| **[Proteus throughput](proteus-throughput.md)** | Measured pacer cost, mux credit stalls, and the offline replay capacity tool. |
| **[Proteus 2.0](proteus-2.0.md)** | Traffic shaping design and measurement results. |
| **[Cover selection](cover-scheduling.md)** | Queueing analysis and corrections to the original measurements. |
| **[Measurement methodology](measurement-methodology.md)** | How measurement failures were found and corrected. |
| **[Cover-native transport proposal](cover-native-proposal.md)** | High-throughput research design; unimplemented and unvalidated. |
| **[Proteus successor study](proteus-successor-study.md)** | Native playback/download design, causal capacity, restoration-cache optimization, and falsification plan. |

## Build and configuration

The standard workspace build includes the carriers, discovery methods, desktop
client, and TUN support. Select the components you use in the JSON configuration.

```sh
cargo build --release --workspace
```

## Vocabulary

| Term | Meaning |
|---|---|
| **Bridge** | The server an operator runs. Clients tunnel through it to reach the internet. |
| **Client** | The local daemon on your machine. Exposes a SOCKS5 proxy and/or a TUN device. |
| **Carrier** | The transport carrying a session, such as Reality, WebRTC, or DNS. |
| **Session** | The authenticated, encrypted channel between client and bridge, independent of carrier. |
| **Invite** | A sensitive `mirage://...` string containing bridge details and access material. Carrier settings must also match the bridge. |
| **Discovery channel** | Where invite holders refresh bridge records (Nostr / DNS TXT / DHT). |
| **Circuit** | An onion route through one to three bridges. A single bridge sees both the client and the destination. |
| **Cohort** | A set of bridges an operator runs together, sharing discovery and rotation. |
