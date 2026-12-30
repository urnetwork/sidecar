# Handoff: fitting sidecar to connect's merged `sidecar` branch

*2026-12-02. For the build, which wrote connect's half of this (QD-1462, QD-1523, QD-1524).*

## The short version

**2026-12-30 update.** Connect's main has released `Pack.grouped_ack` at 17 and `Ack.held` at 19. `Ack.nothing_delivered` is field 21, `Pack.plaintext_heard` field 18, and `Ack.plaintext_sequence_ranges`, field 20, is a message.

**2026-12-17 update (QD-1928).** Connect then used field 19 for `Ack.nothing_delivered`. Field 17 is `connected_race_reset_predecessors`, and field 18 is `queued_opening_cancellation`. `CreateContract.window_delegation` is field 11. The contract copies those bytes unchanged into `StoredContract.window_delegation` at 16. Connect’s `TunnelLocalIpv4` chooses host 150 of the first free 10.a.b.0/24 in numerical order, avoiding the device’s real local subnets. If all /24s overlap, it falls back to 10.0.0.150. The field 18 assignment below describes the earlier merge.

- connect's `sidecar` branch moved to `df4de243` on 2026-12-02: connect's `main` merged in, `Ack.nothing_delivered` at field 18, and golang-jwt v5.4.0.
- sidecar's `main` now builds beside it. It didn't before, because connect requires URnetwork's quic-go since `73e1b2d6` and sidecar had no replace for it.
- 12 sidecar tests fail beside it. They need sidecar's half of QD-1462 and QD-1523, which the owner asked the build to write (2026-12-02: "Land now, build fits").

## What landed with this file

- **The dependency upgrade** the owner asked for on 2026-12-01. Every module sidecar shares with connect is at connect's version. The commit `500d8539` names the modules held back and why.
- **The quic-go replace** (`13518064`): `github.com/urnetwork/quic-go => ../quic-go` in the root, cli, smtpproof and mlsinterop, with its `check` rule, its `dependencies.yml` row and DESIGN.md §4.7. Upstream quic-go stays in cli alone, for `discovery_watch_dial_linux_test.go`'s independent peer.
- **The token schedule's copy of golang-jwt** (`c3afe994`): v5.4.0 reads a zero `exp` or `iat` as 1970 and refuses a line break inside a segment, so `api_token_schedule.go` and `testdata/token/sdk_schedule.json` follow. sdk's `sidecar` branch is still at v5.3.1 and differs on those inputs until sdk's `main` is merged there.

**Siblings to build beside** (all on their `sidecar` branches except quic-go):

| Repo | Commit | Note |
|---|---|---|
| connect | `df4de243` | |
| gvisor | `7c36ce1ab` | connect calls `tcp.Endpoint.EnableCarrierPacing`, so an older gvisor doesn't build |
| quic-go | `dea870c3` (`main`) | a new sibling; a worktree layout needs it beside the others |
| glog | `558c4ce` | |
| operator-core | `a330f79` | |

## What fails, and why

All 12 pass on sidecar's `main` before this (`0cb7a398`) beside connect `50fe68f3`, and fail beside connect `12ac8ae4`; the five in `sidecartest` were rerun beside `df4de243`, which adds only the extender directory's change, and fail the same way. The new versions aren't the cause: the same versions passed beside `50fe68f3`.

### 1. The overlay is no longer public (QD-1462, QD-1523): 7 tests

- `sidecartest`: `TestBridgePublicExitsRefuseOverlayAndPrivateDestinations`.
- `sidecartest/fault`: `TestFs38Share`, `TestFs38Forged`, `TestFs38ShareDaemonListensOnNoPortOfTheUpstreams`, `TestFs38ShareDatagramToTheDaemonsPortIsDenied`, `TestFs38ShareHeldDatagramSaysWhereItStopped`, `TestFs38ShareRefusedDatagramSaysTheWindowLostIt`.

**Cause.** connect's `main` judges all of 100.64.0.0/10 not public unicast. Under the public rules a window's own client refuses a flow to an overlay address ("the window refused the echo", "the window's link refused 7 packets"), and a host's provider refuses one before its egress hook decides it. `CfaaSecurityPolicySettings.PublicUnicastPrefixes` (`3b15a8c9`) is connect's answer: the sidecar names its network's overlay block on the clients and hosts it builds.

**Where sidecar builds them:**
- the product: `bridge_provider.go`'s `defaultBridgeProviderParts` (`RemoteUserNatProviderSettings.PublicUnicastPrefixes`), and `device/bridge_link_settings.go`'s `BridgeLinkMultiClientSettings` with its check, which `cli/bridge_host.go` uses (`MultiClientSettings.SecurityPolicyGenerator`). Same-network links run in `ProvideMode_Network`, which bypasses the public rules; a share's links don't.
- the test network: `sidecartest/bridge_net.go` (the window's `NewRemoteUserNatClient`, the sender's multi client, the exit's generator), `sidecartest/bridge_net_forwarding.go` and `sidecartest/fault/fs21.go`.

**The block** comes from the network's bridge state, may be RFC 1918 (Q-BRIDGE-7) and can be changed by an admin, while a provider's and a client's settings are fixed when they are built.

**The public-exits test's premise changed too.** It expects the release before the drop to carry an overlay flow to its target and only count it. connect's `main` now refuses it there as not public, an Incident, whether or not `DropSharedAddressSpace` is on.

### 2. IPv6 documentation addresses are no longer public (QD-1462): 1 test

- root: `TestEgressAddressCheckCorpus`.

**Cause.** connect's table holds 3fff::/20 not public, as `2001:db8::/32` already was. `testdata/fetch/address/corpus.txt` and `fetch_address_test.go` use `3fff:10::1` and `3fff:20::1` as public addresses. connect's own test changed the same line to `public: false`. The IPv4 TEST-NETs stay public.

### 3. A P2P lane must be bound to its peer (QD-1462): 4 tests, all in the test network

- `sidecartest`: `TestNetLinkCarriesItsTransportType`, `TestP2pForgedControlIdStaysDroppedWithP2pOn`, `TestPushControlIdDroppedOverP2pKeptOverH1`, and under `sidecar_testhooks` and `sidecar_leaktest` also `TestP2pPairMovesAndBackUnderALiveRpcAndStream`.

**Cause.** A P2P or unknown carrier takes a plaintext Pack only from the peer its lane is bound to, and drops the control id, the client's own id and any other source as forged. `sidecartest/net_connect.go` registers each receive route with `NewReceiveGatewayTransportWithType`, which binds nothing.

**The fix** is a binding in the test network: `TransferCarrierProperties.WithAuthenticatedSource(peerId)` on a P2P link's receive lane. The two forged-control tests then expect the frame dropped before it is acked, as connect's `TestDefaultClientP2pRouteTakesOnlyItsBoundPeer` does, in place of `DroppedControlSource`.

## Design text to fold

connect's commits change what DESIGN.md says of C3, C5, C6a, C8, C15, C18, C20 and C21 (their messages list each: `73e1b2d6`, `2befc056`, `db1282f0`, `3b15a8c9`). Before entry 27, DESIGN.md still had C6a's shadow release carry overlay flows (§4.6, §17.6, and §22.7's public-exits row). Put the QD records in DESIGN-AMENDMENTS.md with your change, or send them, and the design side folds them.

## Outside this repo

- **operator-core** (`sidecar`, `a330f79`) needs the same quic-go require and replace for its own tests. sidecar's build doesn't need it there.
- **build** (`sidecar`): `all/run.sh` has no quic-go steps, and `main`'s has. Once `main` is merged in, `sidecar_release_edit` and the operator-core edit need `go_mod_edit_require github.com/urnetwork/quic-go`, and `check`'s release model (`release_test.go`) follows the step.
- **server** and **sn** (`sidecar`) still require upstream quic-go, so neither builds beside connect `df4de243`.

## Failures that were there before

- `TestComputeRoutesMatchOpenApi`: connect documents a route sidecar doesn't have yet.
- `TestEveryRegisteredClauseHasItsTests`: only in a folder not named `sidecar`.
- The three `TestGate…SidecarAndSdkTests…` tests and `check`'s `TestDeps`, `TestHygiene` and release-step tests: they need sdk, server or build checked out beside this repo.
- `TestHygiene` and `TestLayering` also report style and layering findings from `edf35a32` ("Expand Sidecar integration and recovery coverage"): real timers and dropped subtest results in the new cli tests, and `cli/daemon_search_passive_erase_test.go` importing evsservice.
- `TestDaemonSearchNamedRepoScansGrantedFileWithIndexOff` in cli is flaky, with "an index file moved under its writer: read at 1, the head at 2" from the reader's `IndexStatus`. It failed 2 of 9 full cli runs on `0cb7a398` beside the old connect and 7 of 12 here, and passes alone (8 of 8 in each).
- The js leg: the root's tests run out of wasm memory, on `0cb7a398` too. The 12 packages that run under wasm pass.
