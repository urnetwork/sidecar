## 6. The sidecar subprotocol: envelope, RPC, streams, server push

### 6.1 Purpose and scope

This section owns the sidecar's wire protocol on connect's subprotocol layer: id, envelope, chunking, RPC, streams, push (X8), peer authentication, `HeadCheck` and its control contracts, typed `Signed`, encryption and contract modes, and the message, signed-type, code, topic and Hello feature registries. Sockets go to §9, policy and the config repo to §7 and §8, the witness rule to §2, evs notifications and remote search's rules to §11 (§11.14), keys to §5 and §10, payer and escrow to §20 (X11), wakes to §18 and §19, connect changes to §4 (X9). On Community a local store's holder is the sequencer HeadCheck compares against and sends its store's hints itself, api waking its sleeping phones (6.4, 6.8; owner decision 816).

### 6.2 Requirements

| id | requirement | source |
|---|---|---|
| R-PROTO-1 | Sidecar traffic rides connect; the sidecar depends only on connect | PLAN.md:7 |
| R-PROTO-2 | The subprotocol protobufs live in `sidecar/protocol` | PLAN.md:15-16 |
| R-PROTO-3 | Changes to a subscribed dir or subpath are notified "via a subprotocol message" | PLAN.md:55 |
| R-PROTO-4 | tlsedge reaches one listener over the subprotocol after find-listener and accept | PLAN.md:82 |
| R-PROTO-5 | Rules affecting a client are "sent in real time" | PLAN.md:119 |
| R-PROTO-6 | Every frame, with overheads, fits one 16 KiB transport message; connect does not fragment | connect/transfer.go:1700-1724 |
| R-PROTO-7 | Handlers never block and copy what they keep | connect/subprotocol.go:77-85 |
| R-PROTO-8 | Residents and relays cannot read peer traffic; pushes are hints, never content | CONVENTIONS §0; owner decision 17 |
| R-PROTO-9 | Memory is bounded per peer and per process, within §18.4's mobile budgets | [R:sdk-clients] |
| R-PROTO-10 | Every ack has stated semantics; a transfer ack is not delivery | connect/transfer.go:17309-17335 |
| R-PROTO-11 | Sidecar connect traffic runs e2e Required, never Opportunistic or Off | CONVENTIONS §0 |
| R-PROTO-12 | Any admitted reader sidecar, agents included, can witness a writer's pins, whatever the network's policy | owner decision 129; derived |
| R-PROTO-13 | On Community a local store's holder sequences its log and hints its store's subscribers itself, devices witnessing one another's pins against it, and only a content-free wake for a sleeping phone passes through api | owner decision 816 |

### 6.3 What exists today

- **Registration.** Ids below 1024 are refused, the reserved variants are unexported, and each id has one typed codec (connect/subprotocol.go:46-50, :512-535).
- **Dispatch.** Inline, with no source check; ControlId refuses sends and has no contract or e2e session (connect/subprotocol.go:590-651, :902-905; connect/transfer_encrypt.go:3684-3686).
- **Size and order.** A 16 KiB floor and pool classes up to 8 KiB (connect/transfer.go:1700-1724; connect/message_pool.go:423-431); order holds within a send sequence, which 60 s without an ack ends (connect/transfer.go:5781-5796, :904).
- **Encryption.** Off by default, Opportunistic in the sdk provider (sdk/device_local_provider.go:258). Required holds sends and discards received plaintext after acking it (connect/transfer_encrypt.go:470-497). Two peers of connect's `sidecar` branch agree in their handshake, by the protocol name `urnetwork/sequence/2`, that the receipts of what a session seals come sealed too; a sender that must seal then takes no other receipt for a sealed message, and one that the peer went past without it ends with an error, never as delivered (connect/transfer_sealed_receipts.go). With a peer that does not name it, receipts go as on main. The owner reads that branch before it is pushed. `Peer` exposes no session key (connect/transfer.go:608-620).

Missing: peer RPC, streams, flow control, application acks, sidecar push (residents send only listener-produced control frames, with no ack callback, server/connect/resident.go:4901-4908, though `Client.Send` takes one per frame, connect/transfer.go:4228-4235), and a source check on ControlId frames over P2P.

### 6.4 Id allocation, versioning, negotiation, peer identity

- **Id.** One public id, `sidecar.SubprotocolId = 0x5552` (21842, "UR"), registered per client with `connect.RegisterSubprotocol`; 21843-21851 are held, and sdk refuses 21842-21851 for apps (§18). An inner `type` (§6.11) puts all services behind one dispatcher.
- **Versioning.** `version` is the wire major (1). An unknown major gets `Error{VERSION}` with the receiver's range in `Error.min_version` and `max_version` (§6.5), an unknown type UNIMPLEMENTED; unknown fields are skipped, and an unknown code fails its call or stream without retry.
- **Hello.** `Hello`/`HelloResult` carry versions, features (§6.11's registry: bit 0 serves remote search, bit 1 asks it; unknown bits are ignored), limits, the sender's `SidecarIdentityBinding` (§5.5) and its session proof (below). `HelloResult` and `HeadCheckResult` are messages of their own with their requests' fields and numbers (protocol/envelope.proto). A responder's HelloResult waits for connect, on a goroutine of its own, for what is left of the Hello's `timeout_ms`, since the session it rides back may still be being established when the Hello arrives; at most `HelloResultPeerWaitCount` (1) wait for one peer at once, one past it going with zero wait as the dispatcher's other replies do (6.6), so a pair's first exchange no longer waits out the initiator's `DefaultCallTimeout` (owner decision 904).
- **Identity check (D-PROTO-13).** Connect binds a session key to a client id only through the platform, so an operator can substitute keys at first contact (connect/transfer_key_history.go:22-26). A peer session carries no stream or non-Hello RPC until the binding's signatures verify, its `client_public_key` equals the session key that C15 exposes on `Peer` in M1 (connect/transfer_encrypt.go:1152-1157; owner decision 22), its `identity_public_key` matches a pin: set on first use per `sidecar_id` in M1 (§2.8 EX6), and from M2 the peer's `SidecarAdmit` (§7.9; owner decisions 3, 5, 112), chained to the genesis its invite or auth key carried, or trusted on first use with a safety number (EX5), and its session proof verifies.
  - **Session proof (owner decision 821; D-PROTO-28).** Connect's session proves the peer's ClientKey, an Ed25519 key, so whoever could find that key's private half could stand between two sidecars while each saw the other's true binding. So each side's `Hello` and `HelloResult` also carry a `Signed` `SessionProof` by its identity key (purpose `session-proof`, `SIGNED_SESSION_PROOF`), over the two ids and the session's exporter, 32 bytes under label `urnetwork-sidecar-v1 session` with no context (C25). The receiver uses the exporter of the very session that opened the peer's frame. Its `Peer` carries that session's epoch (QD-1734). Refuse a proof over any other, so two sessions joined in the middle never pass. A proof stands for one epoch of the session: a side's Hello ends when the epoch does (Hello endings, below).

  - **Stream epochs (QD-1864).** Bind each stream to the session role and companion slot on which it opened. A frame on another slot never enters it. At a new epoch of the same slot, trigger a fresh Hello immediately and hold frames within the stream's credit. Deliver them in order only after a proof for that epoch, on that slot. Refuse failed or stale proofs, discard held frames on failure or close, and never charge the hold beyond the available credit. Rekey must pass FS-150 before this stream protection can be claimed.
  - A mismatch answers `Error{UNAUTHENTICATED}`, rejects opens with `StreamReject{INVALID}`, resets streams with IDENTITY and alarms.
  - **Local stores (owner decision 816; D-PROTO-25, D-PROTO-26).** On Community the pin is the peer's `SidecarAdmit` in the device's current store (§7.9's Local stores), so devices of two stores, an island's and another's, compare no pins and witness nothing of each other (§8's D-ACL-27), unless the person paired them: each of two paired devices' islands admits the other device by its own signature, for reach alone (bit 5), once the person has compared their pairing number on both (§7.9's pair row), so each pins the other by that admission, and they hold an ordinary session in which each answers what the other asks by its own island's policy for reach alone (§8's D-ACL-29), with HeadCheck's auth rows left out between them (HeadCheck, below); neither pins the other island's other sidecars, which stay unadmitted to it (§8's D-ACL-27). Two restricted sessions alone cross stores otherwise, each with a peer whose binding verifies on a Network contract of the same network, the platform's word, from api's client list, that it is the network's client, its identity key pinned on first use as M1's are (§2.8 EX6), and never its client JWT, which a peer could replay at api: a store's holder answering, on its plain `evs/store` (§9.4), a client its store does not admit the log's routes and its own member's recovery wraps (a device joining the network store it found in §9.6's listeners list, a recovering one, an agent filing its own admission; §7.9's routes, discover and join rows), an island's holder answering another member device only the pairing route, while its person has pairing open, whose pairing number then binds the first-use pins of both devices (§7.9's pair row; §8's D-ACL-28); and between islands of one network that no pairing joins, DESIGN-COMPUTE.md's listeners live ask, `LISTENERS`, which a host answers with the `file` view and `asker_view`, never own-view or hidden entries, with the dials to its listed entries that its policy gives every client of the network (DESIGN-COMPUTE.md §26.7; §8's D-ACL-28), any device of the network asking (owner decision 816's answer 24). Every other call from such a peer answers PERMISSION_DENIED and every other open INVALID, a remote Harness's attach included (DESIGN-COMPUTE.md §7.10), nothing touching storage, keys, policy or deposits crossing, until its admission in the device's store verifies, by a join or a pairing, and the ordinary pin replaces the first-use one; a revoked device, which the revoking device removes at api (§7.10), loses even these with its client, and an unpaired one its admission in the island that revoked it. One more restricted session crosses no stores: between an enclave that holds the network's storage, started again, and the device that started it, neither of which can read the other's admission on the closed disk. It carries `ENCLAVE_STORE_LOOK` and `ENCLAVE_STORE_OPEN` alone (6.11; owner decision 1620). A device that its store lets go while their session stands (§11.13.1's removal) is told nothing: the holder's gate closes, and the device's next `evs/store` open there, answered INVALID, ends its own Hello and goes once more under a fresh one, which takes the restricted session that reads it why.
  - **Hello endings (owner decisions 692, 693).** A side's Hello with a peer ends at `HelloCacheTimeout`, at a change of C15's session key or of the session's epoch (C25), checked per frame, on a send's ack error, and when connect reports that the peer lost its session with this client (C22's `EncryptionEventPeerSessionLost`), as a peer restarted under its kept identity does (§6.9). A gate that holds no Hello with the sender, or only one from before the sender's admission ended, refuses its call `UNAUTHENTICATED` and its open `StreamReject{INVALID}` at once, and refuses an answer to a call whose Hello ended while the call was in flight. A call meets either refusal once with a fresh Hello and the same request, under its request_id and deadline, so a handler that ran answers from what it kept (§6.6). A Hello whose own proof was refused so runs once more too, where the session moved to a new epoch in between (`HelloSessionMovedRetryCount`). It first waits, within its deadline, for a handshake that is under way to end, since the refusal can come before this side's own session has moved. An open meets an INVALID that way only when the Hello it went under ended while it was in flight, or when the gate says that it refused the open since it had ended the proof of that session, which it does with a `retry_after_ms` of 1 beside INVALID: the session moved to another epoch than the Hello proved, which the peer can have before the opener has, `HelloCacheTimeout` passed at the gate first, or the gate ended the proof for a reason of its own side (a session that it started and lost, an ack error, a Hello of its own that failed). Any other INVALID under a Hello that still stands is the listener's own answer, §9.6's admission among its reasons, never with a wait, and is returned as it is, so no admission runs twice. A dispatcher that receives a HelloResult no Hello of its own awaits, from a sidecar it holds no Hello with, runs a fresh Hello toward that peer at once, at most one in flight per peer: it is the peer's word that its gate opened to this side under a Hello this side no longer holds, as when connect replays a Hello from before a restart (C21). An edge's dispatcher, and a peer it knows as an edge, run none.
  - Edges carry no binding; their tickets' `dialer_network_id` (`urnetwork-edge`) identifies them (§9, §13.5), so their opens need no Hello. A sidecar's calls and NO_REPLY sends to an edge need none either (owner decision 624): a call marked for an edge (`CallOptions.Edge`, as `StreamOpenRequest.Edge` marks an open) runs no Hello and no HeadCheck, is refused for a peer the dispatcher knows as a sidecar, and has its answer admitted from a Service-mode source, as the inline guard already admits an edge's answers to calls a sidecar made of it; `Subprotocol.SendEdge(clientId, messageType, body)` sends a NO_REPLY envelope under the same rule; and the edge role registers NO_REPLY handlers, which hand such an envelope to its engine. The edge's identity is the signed `ur/` ticket the dialer verified, the basis its stream already rests on, and the wire is unchanged. Cross-network peers reach sidecars only by IP (§6.10.1).
- **Security floor.** Required mode, the `Signed` rules, the identity check and the chunk limits are never feature-gated. Releases carry `MinSecureVersion`, which the `core` topic can raise; a lower `secure_version` gets VERSION. The raise is unsigned, so it is a live denial and never stored state (owner decision 295): a device applies the lesser of the floor `GET /sidecar/sync/core` currently reports and its own compiled `secure_version`, never below its compiled `MinSecureVersion`, and persists nothing, so a forged floor never refuses a peer at this device's version or newer and ends when the operator stops asserting it; a value above the device's own version prompts an upgrade through `ur status`, and §2.8's connect-4 discloses the raise under I-4 as a denial.
- **HeadCheck (D-PROTO-14, D-PROTO-17).** Sidecars compare the auth pin (§7.9), generations (§10.5), ref heads (§11.8) and recovery vetoes (§7.9) by `HeadCheck` (§6.5), at most 16 of each list (4 vetoes, a device's own before those it holds for others) a message, rotating, so a fork between two communicating peers shows within ⌈shared items / 16⌉ rounds. On Community (owner decision 816; D-PROTO-23) "api" in the auth rows below is the store's holder, its log's sequencer (§7.9's Local stores), which the store's devices witness as they witness api: a holder that shows two of them different logs is a FORK once they compare, one that withholds entries is PROOF OF WITHHOLDING by a peer's proof, and an entry only its prover signed, which the holder answers with another at that position, names the prover as here; the holder, an admitted sidecar, witnesses too, so a device whose only peer is the holder has no witness against it. Two sidecars whose current stores differ, paired devices among them, send each other no auth row, veto, `proven` or `unverified` pin, each of which names its own store's log under one `network_id`, and compare only the generations and ref heads of the repos both read, so an island's log is witnessed by its own store's sidecars alone (D-PROTO-26). A witness never refreshes a pin it did not reconcile:

```text
auth     same n: A must match, else FORK
         peer ahead: fetch entries (mine, peer's] from api and check that they chain to the peer's A; if api
           does not serve them within HeadCheckFetchTimeout (2 tries, 10 min), ask the peer for a
           HeadCheckProof, which any sidecar, phones included, serves from what §7.9's retain row keeps, its
           newest 1 MiB of entries and any proof it verified (a responder whose kept entries do not reach
           back to my n within 1 MiB answers NOT_FOUND): one that chains from my A to the peer's, with valid
           signatures, is PROOF OF WITHHOLDING; with neither, the pin is UNVERIFIED, the peer its claimant:
           alarm and retry each round until I reach that pin, or its claimant withdraws it or is revoked or
           parked
         peer behind: it fetches up to my pin and repeats the check at once, once, so that I, who compared the
           pin it sent first, count it too, or asks me for a proof; after a later try the next round compares
proven   a device holding PROOF OF WITHHOLDING or an auth FORK sends the withheld tip, or the pin it forks
           with, as HeadCheck.proven, keeping the proof it verified, if any (<= 1 MiB, by §7.9's retain
           row), and serving it while that state lasts; a peer reconciles proven as the auth rows say,
           except that a conflict no proof shows is UNVERIFIED, not a FORK
relay    a device sends the UNVERIFIED pins it holds, highest first, as HeadCheck.unverified, each with its
           path: the claimant, then each sidecar that relayed it; a receiver appends the sender and ignores
           a copy whose path then holds itself or more than 8; unless the auth rows resolve it (entries
           from api, or the claimant's proof: PROOF OF WITHHOLDING), it holds the copy as UNVERIFIED, never
           as its pin (a conflict at its position stays UNVERIFIED, never a FORK), until it reaches the pin
           or a sidecar on the path is revoked or parked in its state, and relays it in turn; a device
           holds at most 64 pins, 4 taken from one peer, keeping the highest; so a stop crosses each
           HeadCheck hop at that pair's next HeadCheck, at once with a proof and at witness_bound_hours
           without one, and a false copy stalls writers only until a sidecar on its path, its maker
           included, is revoked or parked, the denial FORK accepts
gens     same g: C_g must match, else FORK; else the lower side reads gen/ up to the higher, checking the chain
refs     same version: same chain, else FORK; else the lower side reads the ref's signed statements from its
           version up (§11.9) and recomputes C forward; a chain that does not extend its pin is a FORK
vetoes   a receiver verifies each veto and acts on it by §7.9's precedence rule
FORK     alarm with both pins as evidence; stop sealing in the affected repo, or for auth in every shared group;
           a proof of entries only its prover signed, which api answers with another entry at that position, is
           a FORK naming the prover; if api answers "no such entry", sealing still stops, so an admitted sidecar
           can stall its peers' shared-group writes until revoked, a denial any compromised device can cause;
           a device's own FORK at an activation it refuses, holding a veto (§7.9's precedence row), ends once
           its log goes on past it
round    the first RPC or stream per peer per hour, and at each start and each HeadCheckInterval (1 h) up to
           HeadCheckRoundPeerCount (4) admitted sidecars sharing a repo, at random, else any: up to 2 of other
           members (their devices or the agents they sponsor), the rest own devices and agents; in the
           foreground, an app host with remote search on counts its first-choice own search indexer (§11.14)
           among those own picks, the other picks staying random (D-SDK-27)
           a start's round that finds no one to pick, since the dispatcher attaches before the state that names
           the peers has loaded, runs again at once when that state names one, once a start; one that has no
           witness, though a pick answered, refused or could not be looked up, as one does that has not read this
           device's admission yet, runs again HeadCheckTimeout later, 3 rounds a start at most
           the hours count the time a device slept, which its timers leave out: a seal, and the host's check of
           the clock after a sleep (§17.8), ask for a round where the last began an hour ago or more, and a seal
           where it is refused for want of a witness, HeadCheckTimeout apart
witness  refreshes witnessed_at only when, after reconciliation, the peer is admitted and neither revoked,
           parked nor suspended in my state, both hold the same auth pin, neither sends proven or
           unverified, no field forks and I hold no UNVERIFIED pin; a peer that stays behind, or is ahead
           with entries I cannot fetch, never counts
stops    no consistent witness: alarm at 24 h and, in shared groups, stop sealing new content at
           witness_bound_hours; PROOF OF WITHHOLDING: alarm and stop sealing in shared groups at once, until
           api serves the entries; rotations and revocations never stop; what else a device
           stopped at a refused base does and leaves is in §7.9 (What a base must hold)
           a device that was off or asleep as the 24 h alarm came due, so sees it HeadCheckInterval or more late,
           compares before it alarms: the alarm waits one HeadCheckInterval, in which it runs a round, once in a lapse,
           over restarts and sleeps too, so a device open only briefly still alarms, and the stop waits for nothing.
           Every device keeps these rows whichever store its network uses, a native one on the
           hosted store as the page Worker and a local store's devices do; while it is offline there, sealing what it
           queues, its persisted stops judge, and a stops file that does not open stops sealing
alarms   FORK, PROOF OF WITHHOLDING, UNVERIFIED and the 24 h alarm raise §5.4's head_alarm event (fork,
           withheld, unverified, unwitnessed) with both pins and the peer's sidecar_id, each standing one once:
           a head evs or a holder serves off a ref's pin is refused at every read and alarmed at the first, and
           another such head is another fork, at most 16 while the pin stands
           (EvsSettings.HeadForkAlarmCount), the count anew once the pin moves; so is a second value at a repo
           key's pin and another history of the configuration log at this device's own
           (GkmSettings and ConfigClientSettings, a HeadForkAlarmCount of 16 each); Status() shows
           witnessed_at and each UNVERIFIED pin held, and `ur status` both, each removal no other device is
           known to hold yet, and why content refused since the start waits, with what ends it; a push reset
           that lowers a durable topic raises the
           event's fifth kind, rollback (§6.8; owner decision 300), fork staying for two pins that disagree;
           so does a log rolled back: api or the store's holder names, on a page with no entry past my pin, a
           newest entry below it (§7.9's restore row), and still does when asked again a minute on
           (ConfigClientSettings.RollbackConfirmInterval), so a holder behind for a moment raises nothing; once
           until it reaches the pin again or falls lower still, with my pin and the tip it names; a holder that
           answers nothing, or an older one that names no tip, raises nothing; the alarm stops no sealing, the
           tip being the holder's word and no entry
           withheld for a hint alone, no pin, waits the same minute where a device's store serves the log: that
           log ends where the store moved, and a peer that went over first may hint past its end; until then this
           device takes the hint for one it has not reached, as before. api, which holds one log, has no such wait
revoker  the signer of a revocation shows it unwitnessed until a HeadCheck peer holds an auth pin at or past
           its position, retrying every 10 min and at each start; the console alarms after 1 h
```

  - **Witnesses** (owner decision 129). Any admitted reader sidecar, agents included, witnesses, unless the counting device holds it revoked, parked (§7.9's cascade) or suspended: all read the config, so all compare auth pins, which carry revocations, and generations, on Community only those of one current store comparing auth pins (D-PROTO-26). Own devices count; peers of other members are what crosses a cohort the server draws along member lines. Sidecars show `witnessed_at`.
  - **Control contracts (D-PROTO-18, D-PROTO-21).** Witnessing and remote search need no reach grant: the contract gate issues a Network contract of class `control` only to two admitted sidecars of one network, neither revoked, parked nor suspended (§8.10, which governs), whose class C13 seals (§6.10); on Community any two of the network's clients get a Network contract of class data with no check but that, so their witnessing needs no control class (§8.10; owner decision 816). On it receivers accept only Hello, Ping, HeadCheck and HeadCheckProof exchanges and, at a sidecar that serves remote search (Hello feature bit 0), §11.14's SEARCH from an admitted member device of its network, answered with SEARCH_RESULT; they refuse other RPCs with PERMISSION_DENIED and streams with DENIED, and providers' EgressHook denies all IP.
  - **Bound** (D-TRUST-10). `ServiceSettings.witness_bound_hours` (default 72 h, 24-168 h) is per-network config (§7.9), which §2.8 publishes as the exposure bound for a withheld revocation; across a split, §2.8's bound does not hold. From M8, `POST /sidecar/wake` summons the member's silent app hosts (owner decision 88), never a desktop: a round asks for a silent device of its own member that is no indexer, since no row says which is a phone, and api pushes only to one that holds a wake token. api wakes a device at most once an hour, whoever asks, and DESIGN-COMPUTE.md §35.7's "First pass ready" goes by the same route, so a round asks only for a witness the device needs: its last consistent one `HeadCheckWakeAge` (12 h) old, or a revocation it signed that no peer holds. It asks for one device again `HeadCheckWakeInterval` (4 h) later, `WakeInterval` (1 h) after a refusal: at 12, 16 and 20 h, before the 24 h alarm. A phone asleep through an ordinary day is left alone, and a notice refused for a round's summons is asked for again as the hour ends.

### 6.5 Envelope, size budget, chunking

```proto
syntax = "proto3";
package urnetwork.sidecar;               // not connect's "bringyour"
option go_package = "github.com/urnetwork/sidecar/protocol";

message Envelope {
  uint32 version = 1;      // wire major
  uint32 type = 2;         // MessageType (§6.11): service << 8 | message
  fixed64 request_id = 3;  // random: RPC correlation, idempotency key, chunk group
  uint32 flags = 4;        // 1 RESPONSE, 2 ERROR, 4 MORE, 8 NO_REPLY
  uint64 stream_id = 5;
  uint32 timeout_ms = 6;   // requests: relative deadline
  Chunk chunk = 7;
  bytes body = 15;
}
message Chunk { uint32 index = 1; uint32 count = 2; uint32 total_byte_count = 3;
                bytes sha256 = 4; }        // of the whole body; final chunk only
message Error {
  uint32 code = 1;             // ErrorCode
  string message = 2;
  uint32 retry_after_ms = 3;   // RESOURCE_EXHAUSTED, UNAVAILABLE
  bytes result_ref = 4;        // ALREADY_EXISTS for an uncached response
  uint32 min_version = 5;      // ERR_VERSION only: the receiver's range, with Hello's meaning
  uint32 max_version = 6;
}
enum ErrorCode {               // permanent once released (D-PROTO-20); prose drops the ERR_ prefix; OK is
                               //   never sent, and an Error carrying it fails its call as an unknown code does
  ERR_OK = 0; ERR_CANCELLED = 1; ERR_INVALID_ARGUMENT = 2; ERR_DEADLINE_EXCEEDED = 3;
  ERR_NOT_FOUND = 4; ERR_ALREADY_EXISTS = 5; ERR_PERMISSION_DENIED = 6; ERR_RESOURCE_EXHAUSTED = 7;
  ERR_FAILED_PRECONDITION = 8; ERR_ABORTED = 9; ERR_UNAVAILABLE = 10; ERR_UNIMPLEMENTED = 11;
  ERR_UNAUTHENTICATED = 12; ERR_TOO_LARGE = 13; ERR_VERSION = 14;
}
message Hello {                    // HelloResult has the same fields
  uint32 min_version = 1;
  uint32 max_version = 2;
  uint32 secure_version = 3;       // refused below MinSecureVersion
  uint64 features = 4;             // §6.11's registry; never security properties
  uint32 max_body_byte_count = 5;
  uint32 initial_window = 6;       // credit the sender grants a stream before accepting it (§6.7)
  bytes binding = 7;               // §5.5 SidecarIdentityBinding, both signatures; empty from edges
  bytes session_proof = 8;         // 6.4: the sender's Signed SessionProof; empty from edges
}
message SessionProof {             // 6.4, 6.9 Signed, purpose session-proof, by the identity key
  bytes network_id = 1;
  bytes sidecar_id = 2;            // the signer
  bytes client_id = 3;             // the signer's client
  bytes peer_client_id = 4;        // the client it answers
  bytes exporter = 5;              // 32 B: the session's exporter (C25)
}
message HeadCheck {                // HeadCheckResult has the same fields (I-16); any admitted sidecar answers
  bytes   network_id = 1;
  AuthPin auth = 2;                // §7.9's (n, A_n), from protocol/bridge (§4.4)
  reserved 3;
  repeated GenHead gens = 4;       // repos both read, <= 16, rotating
  repeated RefHead refs = 5;       // refs both read, <= 16, rotating
  repeated bytes vetoes = 6;       // Signed RecoveryVetoes pending or recently activated in the sender's
                                   //   view (§7.9), <= 4
  AuthPin proven = 7;              // only while the sender holds PROOF OF WITHHOLDING or an auth FORK
                                   //   (§6.4): the withheld tip, or the pin it forks with
  repeated UnverifiedPin unverified = 8; // only while the sender holds UNVERIFIED pins (§6.4's relay):
                                         //   <= 4, highest first
}
message UnverifiedPin { AuthPin pin = 1; repeated bytes path = 2; } // sidecar_ids: the claimant, then
                                                                    //   each relayer before the sender
message GenHead   { bytes group_id = 1; uint64 generation = 2; bytes commitment = 3; }    // C_g (§10.5)
message RefHead   { bytes repo_id = 1; bytes ref_id = 2; uint64 version = 3; bytes chain = 4; }  // C_v (§11.8)
message HeadCheckProofRequest { uint64 after = 1; }   // the requester's n
message HeadCheckProof { repeated bytes entries = 1; } // AuthEntries after it up to the responder's proven pin,
                                                      //   else its auth pin, <= 1 MiB; a base as its header
                                                      //   only, its rows by hash from api
```

```text
budget item (bytes)
transport message limit                    16,384
MaxEnvelopeByteCount (protocol's value)    4,080
header / body / StreamData data            <= 64 / <= 4,016 / <= 4,000
final chunk: header with sha256 / body     <= 70 / <= 3,980
carrier overheads: wrapper (connect/subprotocol.go:110-116), encrypted pack, contract frame,
  8 hops (inference)                       7 + ~180 + ~1,123 + ~150
worst-case carrier                         5,540 (34% of the limit)
StreamOpen                                 <= 3,800: target 128 (so §9's names <= 112), metadata 1,024,
                                           ticket 512, early data 2,048
StreamData; PushReset                      <= 4,016; <= 4,016 (48 versions, then complete=false)
Hello; HelloResult                         <= 10,240 B each, at most three envelopes (~9.1 KB: §5.5's binding
                                           ~5.5 KB, the session proof ~3.6 KB); a peer with no Hello may hold
                                           one partial Hello, for at most 10 s
HeadCheck; HeadCheckProof                  ~3.3 KB at 16 of each list, ~250 more a veto, ~200 an
                                           unverified pin, chunked past 4,016, two envelopes at most at
                                           those caps; <= 1 MiB, chunked (about 3.6 KB an entry)
PushHint; control messages                 <= 400; <= 300; Ping and Pong carry no body (one envelope,
                                           <= 32 B with the wrapper)
search request (SEARCH, §11.14)            one envelope, no chunk header, body exactly 4,016 B, timeout_ms 10,000
search reply (SEARCH_RESULT)               steps x 16,384 B of body (steps 1-4; 1 in v1), chunked as 4 x steps
                                           envelopes of 4,016 B and a final one of 320 x steps B: five at one step
```

- **Why 4,080.** Frames stay in the 4 KiB pool class and carriers, with [R:connect-transport]'s overheads, in the 8 KiB class; an 8 KiB cap would halve frame counts but unpool data carriers (connect/transfer.go:1714-1718).
- **Enforcement.** Senders refuse oversized envelopes with TOO_LARGE, the codec refuses them on receive (connect/subprotocol.go:643-650), and a test asserts that every maximal envelope fits.
- **Chunking.** A body over 4,016 B, such as a batch of key deliveries, spans envelopes sharing a request_id, reassembled by (source, request_id, RESPONSE) and checked against the final chunk's sha256; chunks are cut every 4,016 B, and a rest over the final chunk's 3,980 B is followed by an empty final chunk, so a body's length fixes its envelope sizes; bodies past the reassembly cap (§6.6) use HTTPS (§10, §11). Chunks ride one sequence, so they arrive in order. MORE (4) is set on every chunk but the final, and every chunk repeats the first's type, flags apart from MORE, request_id and timeout_ms, a mismatch dropping the group. Connect signals no sequence exit, so a partial message ends at `ReassemblyIdleTimeout`, or when index 0 of its group arrives again, which restarts the group; the sender resends it whole.

### 6.6 Request/response RPC

- **Calls.** A request carries a random `request_id` and a `timeout_ms` (default 15 s, at most 55 s, before the 60 s sequence exit; always 10,000 on SEARCH, so its envelope has one length). The response echoes it with RESPONSE and the request's result type (§6.11), or on failure with RESPONSE, ERROR, type ERROR (0x0006) and an `Error` body; any other type fails the call without retry. It goes on the request's `peer.TransferKey` (connect/subprotocol.go:690-699); replies to edges settle as Service (§6.10.1).
- **Idempotency.** Retries keep their request_id. Receivers cache mutating methods' responses by (source, request_id) within the settings below; a response over 16 KiB is not cached, and its retry gets `Error{ALREADY_EXISTS}` with a `result_ref`. Cancel is best effort: an envelope of type CANCEL (0x0005) that names the call in `request_id`, with no body and the flag NO_REPLY (8), which Cancel and stream frames set. SEARCH mutates nothing and is never cancelled: a retry repeats its (search_id, page), which the indexer answers from the cursor's last reply (§11.14), never from this cache.
- **Threading.** The inline handler checks size, source (§6.8), identity and contract class (§6.4), and §8's hook, copies the bytes (`connect.RetainSubprotocolBytes`) into a bounded per-peer queue without waiting, and answers RESOURCE_EXHAUSTED when it is full.
- **Failure.** Only immediate send refusals are retried; a lost ack surfaces only at connect's 60 s AckTimeout (connect/transfer.go:904), after the deadline, so the call returns DEADLINE_EXCEEDED or UNAVAILABLE and the caller retries with its request_id. The dispatcher's own replies, its refusals and Pongs, go to connect with zero wait and are dropped if it cannot take them at once, a handler's answer waiting up to its request's deadline and a HelloResult up to its Hello's (6.4); `Stats()` counts each reply connect did not take in `ReplyFailedCount` (owner decision 904).
- **Scope.** Peer RPC runs between a network's sidecars and with edges. Sidecar→server calls use HTTPS: ControlId refuses sends, and in-band control has no replies (server/connect/resident_controller.go:61-63).

**Bounds (D-PROTO-16; owner decision 297).** Every value that sets a limit, size, count, time, interval, threshold, retry or budget is a field of its owning component's settings object, set only by that object's `Default...Settings()` constructor, with `applyMobile...`-style overrides (connect/CODESTYLE.md:142-145), and read from the instance where it is used: no package-level `const` or `var` holds one, and no such literal sits in logic, tests alone using literals to configure settings. Protocol and format limits are fields too, the 4,080 B envelope, a DROP's 256 KiB body and 1,048,576 list values, the 1 MiB part and the maximum call timeout among them: their defaults are the protocol's values, and changing one is a protocol change, never made on one side alone, so wherever a section calls a limit a constant it reads as such a field. Only identifiers stay named constants: enum values, proto field numbers, error, type and statement codes, version numbers, magic strings and cryptographic constants such as the empty tree's SHA-256. Code this build writes follows the rule, and each change moves the constants of that kind in the files it touches, the drafted code's remaining ones moving in the review phase's sweep (§23.8; owner decision 552); upstream code that predates it moves when a change edits the function that reads the limit (connect/CODESTYLE.md's "Migrate when you touch it"), a one-line wiring change or an added struct field moving nothing around it, and file-wide or system-wide legacy constants, server's `model.DefaultContractExpiration` and network_client_model.go's limits among them, move in the review phase's sweep, one track per legacy area building that area's settings object once; vendored third_party code stays as its upstream wrote it. Process-wide caps inside §5's `MemoryBudgetByteCount` answer RESOURCE_EXHAUSTED.

```go
// SidecarSettings.ProtocolSettings *SidecarProtocolSettings (§5.4). Defaults: desktop; mobile after ";", which iOS
// and Android builds and every js leg apply, the process's reassembly at 2 MiB and stream credit at 8 MiB among
// them (§18.4; owner decision 815).
type SidecarProtocolSettings struct {
	HelloCacheTimeout               time.Duration // 10 min; Hello state also ends at any change of C15's
	                                              // session key, checked per frame, on a send's ack
	                                              // error, connect signaling no sequence exit, and at
	                                              // connect's report that the peer lost its session
	                                              // (C22; §6.4's Hello endings)
	DefaultCallTimeout              time.Duration // 15 s (protocol maximum 55 s)
	HelloResultPeerWaitCount        int           // 1: HelloResults waiting at once for one peer's session
	                                              // (6.4; owner decision 904)
	PeerQueueMessageCount           int           // 64
	ReassemblyMaxBodyByteCount      int64         // 256 KiB (protocol maximum 1 MiB)
	ReassemblyPeerCount             int           // 8; 4: two search pages (§11.14) and HeadCheck both ways at one peer
	ReassemblyPeerByteCount         int64         // 2 MiB; 512 KiB
	ReassemblyProcessByteCount      int64         // 16 MiB; 2 MiB
	ReassemblyIdleTimeout           time.Duration // 30 s from the last chunk
	IdempotencyTimeout              time.Duration // 10 min
	IdempotencyPeerByteCount        int64         // 256 KiB; 64 KiB
	IdempotencyProcessByteCount     int64         // 4 MiB; 512 KiB
	IdempotencyMaxResponseByteCount int64         // 16 KiB
	StreamInitialWindowByteCount    int64         // 16 KiB, advertised in Hello
	StreamMinWindowByteCount        int64         // 256 KiB; 64 KiB
	StreamMaxWindowByteCount        int64         // 1 MiB; 256 KiB
	StreamPeerCreditByteCount       int64         // 8 MiB; 1 MiB. Edge peers: grows with streams
	StreamProcessCreditByteCount    int64         // 64 MiB; 8 MiB
	StreamMaxPeerCreditFraction     float64       // 1/8 per stream
	PingTimeout                     time.Duration // 15 s without inbound traffic
	PeerSilenceTimeout              time.Duration // 45 s, before connect's 60 s exit
	ContractRenewTimeout            time.Duration // 10 s after an unanswered Ping, and again until the bound
	HeadCheckInterval               time.Duration // 1 h per peer; overdue after 1 h without a consistent result (§6.4)
	HeadCheckRoundPeerCount         int           // 4 per round: up to 2 of other members, the rest own devices
	                                              // and agents (§6.4; owner decision 129)
	HeadCheckTimeout                time.Duration // 10 s per scheduled call; a silent own app host may get a wake (M8)
	HeadCheckFetchTimeout           time.Duration // 10 min (2 tries) for api to serve a peer's newer entries,
	                                              // before asking the peer for a HeadCheckProof
	HeadCheckUnwitnessedInterval    time.Duration // 10 min while a revocation this device signed is unwitnessed
	HeadCheckWakeAge                time.Duration // 12 h since the last witness before a round wakes a silent own device
	HeadCheckWakeInterval           time.Duration // 4 h between such wakes of one device
	WakeInterval                    time.Duration // 1 h per woken device, whoever asks, as the api enforces; woken
	                                              // sidecars check first
	// The stop at ServiceSettings.witness_bound_hours (default 72 h, 24-168 h) is per-network config (§7.9),
	// the only per-network value here; the 24 h witness alarm is fixed by owner decision 129, neither a
	// ServiceSettings field nor a local setting.
	SyncRefetchInterval             time.Duration // 1 h
	UnhintedRefetchInterval         time.Duration // 15 s in a browser, 0 (none) elsewhere
	EnablePeerP2p                   bool          // true, but in a page's Worker, which has no peer
	                                              // connections: same-network P2P for a pair whose Hello
	                                              // verified, while the network's direct_links is on
	                                              // (owner decisions 296, 1593; D-PROTO-10)
	// The protocol's limits are settings fields too (owner decision 297), their defaults the protocol's values:
	// the 4,080 B envelope with its 4,016 B body, 3,980 B final chunk body and 4,000 B StreamData (§6.5), the
	// 55 s call maximum and the 1 MiB reassembly maximum; another value is another protocol.
}

// Resident publishers (server/connect) and the api long-poll.
type SidecarPublisherSettings struct {
	HintCoalesceTimeout time.Duration // 100 ms per topic
	TopicHintBodyCount  int           // 64 per topic per batch: distinct hints keeping their bytes (owner decision 782)
	PendingResetCount   int           // 1 per resident
	QueueByteCount      int64         // 64 KiB per resident
	LongPollHoldTimeout time.Duration // 25 s; the lb's proxy_read_timeout is 30 s
}
```

### 6.7 Streams

```proto
message StreamOpen { string target = 1; bytes metadata = 2; bytes ticket = 3; uint32 window = 4; bytes early_data = 5; }
message StreamAccept { uint32 window = 1; }
message StreamReject { uint32 code = 1; uint32 retry_after_ms = 2; }  // StreamRejectCode
message StreamData { uint64 offset = 1; bytes data = 2; }             // data <= 4,000 B
message StreamWindow { uint64 consumed_offset = 1; uint64 max_offset = 2; }
message StreamClose { uint64 final_offset = 1; }                      // half-close; offsets: below
message StreamReset { uint32 code = 1; uint64 final_offset = 2; }     // StreamResetCode
enum StreamRejectCode {   // §9's ticket codes, same numbers; QUOTA §20; prose drops the prefixes; zero: §6.11
  SR_UNSPECIFIED = 0; SR_RETRY = 1; SR_BUSY = 2; SR_DENIED = 3; SR_INVALID = 4; SR_QUOTA = 5; }
enum StreamResetCode {    // QUOTA §20.6, IDENTITY §6.4; zero: §6.11
  RST_UNSPECIFIED = 0; RST_DRAINING = 1; RST_REVOKED = 2; RST_PEER_TIMEOUT = 3; RST_TRANSFER_FAILED = 4;
  RST_PROTOCOL = 5; RST_CANCELLED = 6; RST_QUOTA = 7; RST_IDENTITY = 8; }
```

- **Open.** Ids are uint64, never reused per peer, and even from the side with the lower client id. `target` is a `<net>:<name>` socket (§9) or a service target (§13, §15), with a per-target `metadata` schema such as §13.5's `TlsEdgeOpen`; the acceptor checks `ticket` with §9's admission and §8's local policy. `early_data` (≤2,048 B, such as a ClientHello) is the stream's first bytes, and StreamData may follow at once. A sidecar's open rejected INVALID after the Hello it went under ended is opened once more under a fresh Hello, and an INVALID under a standing Hello is returned as it is (§6.4's Hello endings; owner decision 692).
- **Credit.** Each receiver grants credit per direction (as SSH windows, RFC 4254 §5.2) within the per-peer and per-process budgets; an edge's budget grows with its streams, so one slow visitor cannot stall the rest. StreamData lands in per-stream, credit-bounded buffers, not §5's component queues (connect/CODESTYLE.md:123).

```text
offsets  per direction, from 0, early_data first; an offset counts the bytes before it: StreamData.offset
         is data[0]'s, consumed_offset (the delivery ack) the bytes the reader took, offset + len(data) never
         passes max_offset, and final_offset (StreamClose, StreamReset) counts every byte sent, QUIC's final
         size (RFC 9000 §4.5); data past max_offset or a known final_offset, or a final_offset that changes
         or is below the bytes received, resets with PROTOCOL
open     data to the acceptor: max_offset is the acceptor's Hello.initial_window (StreamInitialWindowByteCount;
           16 KiB without a Hello, as from edges) until StreamAccept.window replaces it, the pre-accept part
           held against the acceptor's peer credit and discarded on reject; data to the opener: max_offset
           starts at StreamOpen.window
window   a receiver commits StreamMinWindowByteCount (64 KiB above half of GOMEMLIMIT, §13.6) of its peer
           and process credit before sending its window (StreamOpen's or StreamAccept's), else the acceptor
           answers StreamReject{BUSY} and the opener fails locally with RESOURCE_EXHAUSTED; each StreamWindow
           it then sends sets max_offset - consumed_offset between that minimum and
           min(StreamMaxWindowByteCount, 1/8 of the peer's credit), growing toward the maximum while the
           reader keeps up; max_offset never falls
```

- **Errors.** Ack errors reset with TRANSFER_FAILED; offsets leave room for a later resume.
- **A restarted peer.** A side answers an accept, data, a window or a close for a stream it never held, as after its own restart, with `StreamReset{PEER_TIMEOUT}` whose `final_offset` is 2^64-1, a size it does not know, so the other side's reads and writes end at once and not at a silence bound that the pair's other traffic puts off. It answers nothing for a stream that ended here, and never a reset or a reject. One answer is on its way for a stream at a time, however many of its frames come, and one connect does not take goes again each `CallSendRetryInterval`, for `PeerSilenceTimeout` at most. A side that only reads sends nothing such an answer could follow, so once connect reports that the peer lost its session, or a Hello proves one of the pair's sessions at another epoch, it sends the window of each stream that still owes something again. A stream the other side had closed, whose every byte came, is still read to its end, whatever a reset of unknown size says: only what this side would still write to it fails, with that code.
- **Keepalive.** While streams are open, 15 s without inbound traffic sends a Ping, and 45 s resets the peer's streams with PEER_TIMEOUT, before connect's 60 s exit. A Ping unanswered for 10 s also asks connect for a new contract with the peer (`Client.RenewContract`, C26), and once more 10 s later, by the peer whatever its number of streams, so one that is simply off costs two contracts, given back unused: the platform that lost its Redis evidence of the pair's open contract drops the pair's messages, both ways and without a word, until a new contract of the pair is created, and connect would ask for one only at its 60 s exit, so without the ask a Redis loss would end streams that §9 keeps up. A Redis that stays away longer than about 35 s still ends them (§19.10). A peer with no open stream has no Ping, so a call, a Hello or a stream's open asks as well: once its frame went unacknowledged by the peer's client for 1 s, counted from its first frame, and again each 10 s until one is acknowledged or nobody waits any more. All of them together ask at most once a second for a peer. Without that ask the first call after the loss would run out unanswered, and so would each after it until connect's 60 s exit (WEB-4). The same loop rereads, at least every 15 s while streams run, each sidecar peer's admission in this side's state, and this side's own, since a sidecar not itself admitted gets no peer (§5.6): a peer the state has revoked, parked or let expire has the streams it opened under that admission reset with REVOKED, while one it opened since over a restricted session (D-PROTO-25), as a device its store let go does at that store, stands on its listener's word alone, and a side the state revokes resets its own sidecar streams with REVOKED, each end at its own wake on its own view of the state, so either may reset first; an edge, which carries no admission, is not reread.
- **Shared sequence.** A lost pack stalls a peer's streams until resent (300 ms floor; connect/transfer.go:883-923), but ~4 KB carriers already ride a reliable carrier whose blocking dominates (connect/transport_h3_datagram.go:22-41). A pair's 2 MiB resend queue (connect/transfer.go:961) allows about 20 MiB/s at 100 ms RTT (inference), so bulk evs data uses HTTPS.

### 6.8 Server push (X8)

A resident exists only while its client is connected, so push is idempotent state sync, not a mailbox.

```text
owning service           Redis, slot of {scp_<C>}         resident of C (connect)             sidecar C
 one script on the slot: ver (hash), hint (stream),
 HSET if higher, INCR n, n (string; INCR is class $);
 XADD seq; returns h,    tok and live, read only
 tok, live ------------> keyspace event on {scp_C}n --> publisher: XRANGE hint after the
                                                        last id sent ------ PushHint ----> newer version: fetch it
                                                        on start: HGETALL ver - PushReset -> checks pins (I-16)
                                                        frame ack: SET ack h if higher,    seq gap or incomplete
                                                        while tok exists                   reset: GET /sidecar/sync/versions
 then, if tok and the topic is mail, team, evs, core or support: a separate XADD to §18.7's {wakeq_<shard>},
 due now if forced or live is absent, else in 15 s --> §19's push sender, unless ack >= h -- APNs/FCM wake
                                                                  {topic class, version} --> app resyncs
```

```proto
message PushReset { uint64 epoch = 1; repeated TopicVersion versions = 2; bool complete = 3; } // <= 48 versions a part
message TopicVersion { string topic = 1; uint64 version = 2; }
message PushHint {
  uint64 seq = 1;        // the INCR value; a gap means hints were lost
  string topic = 2;      // the topic registry below
  uint64 version = 3;
  uint32 kind = 4;       // the owner's MessageType (§6.11), or 0
  bytes hint = 5;        // that message, <= 256 B: ids, kinds, versions; never content; dropped when superseded or
                         // past its topic's bound (owner decision 782)
}
message PollResponse {   // sidecar/protocol/push.proto: GET /sidecar/sync/poll's 200 body, application/octet-stream
  bytes cursor = 1;      // opaque: the last hint stream id included, unchanged after an empty hold
  repeated PushHint hints = 2;
  PushReset reset = 3;   // first, for an empty cursor or one past the stream's retention
}
```

```go
type SidecarPublisher interface { Start(ctx context.Context, env *PublisherEnv); Reset(); Close() }
type PublisherEnv struct {
	ClientId, NetworkId connect.Id
	Send   func(frame *protocol.Frame, ack connect.AckFunction) bool // the resident's ControlId send with connect's
	                                                                 // frame ack (server/connect/resident.go:4901-4908;
	                                                                 // connect/transfer.go:4228-4235)
	Redis  PublisherRedis             // GET, HGETALL, XRANGE, the ack script, §18.7's {scp_<C>}live refresh
	Topics []string                   // all; ["team"] for an acl_enforcing device client (§18.6)
}
```

- **Publishers (D-PROTO-5).** Server-only types in `sidecar/pushservice` (owner decision 104) on the exchange's shared keyEventSubscriber (server/connect/key_event_subscriber.go:62-73), hosted by residents of clients whose token carries §7.4's sidecar mark and, for topic `team` only, of `acl_enforcing` device clients (§18.6), a resident reading `strict_exp` and `acl_enforcing` from `network_client_owner` once at construction, in its existing profile read; they read Redis without per-client subscriptions (server/model/peer_model.go:31-35).
- **State rules.** A reset follows the resident's start, then hints with monotonic per-topic versions. A reset is a run of `PushReset` parts with one `epoch`, on the resident and the poll alike; the client applies their union only once `complete = true`, and an incomplete reset or a `seq` gap sends it to `GET /sidecar/sync/versions` (paged). `epoch` is any value unique per run for that client, publishers using the resident's start time in ms; `seq` is the script's INCR value, taken before its XADD and stored in the entry, and `n` restarts at 1 when its 1 h key expires, so any `seq` but the last plus one, a lower one included, is a gap. Clients ignore versions at or below their own, fetch newer state over HTTPS (the owner's API, or for `core` alone `GET /sidecar/sync/core`), and resync on reconnect and hourly, so once a reset completes or a `versions` refetch has run, correctness never depends on delivery. The first refetch may be applied before a component subscribes, so one that subscribes is first told of each of its topics that moved since the push client began. A burst of hints may fill the bounded queue they wait in (§6.6): the resident counts a frame that found no place as delivered, and the last of a burst leaves no `seq` gap that a later hint would show, so the client then asks `versions` too. A reset never lowers a persisted durable version (a topic it omits keeps the client's): a reset, a resident's or a poll's, that shows a durable topic lower than or conflicting with the version held applies its other topics and sends the client to `versions` once, and only that page, read from the stores that never fall, judges the fall and alarms if it is real (owner decision 603), while §8's gates go on judging by the newest state this client verified, the revocations in it included, and take nothing of a lower one (I-16, §7.9), so a fall opens no access and, being api's word alone, shuts nobody out; a clock version's fall is a gap (topic registry). The alarm for a `versions` page that presents a durable topic (`team`, `dns`, `gkm:<group_id>`) below the version the client holds is `head_alarm` of kind `rollback` (owner decision 300), its evidence the two `TopicVersion`s as protobuf bytes, the held one first, then the offered one; `Consistent()` is false until reconciled, as for every head alarm, and `fork` stays for two pins that disagree, so a person reading the alarm sees that api lowered a version.
- **Sync routes.** `GET /sidecar/sync/versions?cursor=` answers 200 `PollResponse` with `reset` set and no hints, at most 48 versions a page, `complete = false` and a cursor until the last: `team` from `network_acl_head`, omitted for a Community network, whose log api does not hold (Local stores, below), `dns` from its serial, `core` from `{scp_<C>}ver` or else api's clock, so an hourly resync always fetches `core`, and the rest from `{scp_<C>}ver`, omitting what has expired, which a client keeps. `GET /sidecar/sync/<topic>?since=` serves `core` only; other topics answer 404 and use their owners' routes. `GET /sidecar/sync/core` always answers 200 with JSON `{"version": "<decimal>", "min_secure_version": n, "gates": ["evs", ...], "revoked": bool}`: `gates` is `SidecarConfig.GatesFor` of the token's network, and `revoked` whether api holds this sidecar revoked, a candidate the client verifies against the config (§5.6); it names no other sidecar, a client serving one. `{scp_<C>}ver` lives at most 1 h, so a client fetches it at each reconnect and hourly resync whatever `versions` shows. Under DESIGN-COMPUTE.md's authorization features (§7.9), the `core` state also names the features every gate serving the network implements, and each `core` request the features its sidecar's release implements, which api keeps per sidecar, unsigned, for the turn-on prompt alone (§2.8's api-7, `{scf_<network_id>}`; owner decisions 744, 750, 770, 775).
- **Late pages and retry waits (owner decision 299).** The client's push machine counts its inputs, each reset part and hint applied, and each `versions` refetch notes the count when it starts. A page whose refetch began before an input the machine has since applied takes only its rises: a durable topic it shows lower, or an open reset run it would end, sends the client to `versions` again, one more refetch at most, and a clock topic it shows lower waits for the next page; a page begun after every applied input keeps the rules above, its alarms and adopted falls included, so every alarm a timely page earns still comes and none comes from a page that was only late. A failed refetch waits out a backoff that doubles from `RetryMinInterval` to `RetryMaxInterval`: a reconnect, the connect generation's when its client connects again or the long-poll generation's first successful poll after a failure, ends a pending wait at once and refetches, being a changed input that connect's transport already paces, while every other ask (a `seq` gap, an abandoned reset run, an undecodable frame, a poll's incomplete reset) is kept and served when the wait ends, the next failure's wait doubling from where it stood.
- **Pages in place of hints.** A browser's socket may be refused, by an environment whose `browser_origins` does not name the page's origin yet or by a network between, while its requests pass, and its person waits at it for what another device writes: a shared file, a message in a thread, an approval, a mail, a key. While the socket does not stand and a tab of the network is visible, the page Worker asks `versions` again `UnhintedRefetchInterval` (15 s) after each answer, one request for every topic, and each topic's subscribers fetch what moved as after any resync, so a person sees it within about 15 s. Nothing is asked for this while no tab is visible, while the computer sleeps or once the socket stands; as either ends the next request comes at once where the last answer is that old, so turning to and fro asks no more often. A service that gives no answer is asked by the backoff above, up to `RetryMaxInterval` (5 min) apart, a person who turns to the page again being asked for once more, at once or, where the last request is not `UnhintedRefetchInterval` old, as it is, and a 401 asks for a refresh, whose refusal ends the client as it does everywhere (§5.6): no socket tells such a page that its account was closed. Since `{scp_<C>}ver` lives an hour from its making, a hint of its last seconds, or of an hour nobody looked, may show in no page. So a page that omits a topic the page before it showed, one that comes an hour or more after it, one that comes late and shows none of that page's topics as they were, and the first one more than `UnhintedRefetchInterval` after the socket fell may each have missed a hint. A socket that stands while its computer sleeps brings none either, so a client that did not run for more than a minute counts the time as without its socket and asks for a page as it wakes. The next page a person looks at, or the first asked for once the socket stands again, sends the subscribers of each topic it omits to look, and has every repo the client follows read, since the missed hint may be a repo's first. `core`, which each page shows by api's clock where `ver` holds none, is fetched at the first such page and then only for a hint's version, which two pages in a row show alike. A page's client asks `GET /sidecar/sync/core` while its socket does not stand too, and holds api's gates by the answer, so what a person writes there takes the format of any other device's. It costs api one authenticated Redis read each 15 s for a browser looked at, about 67 a second for a thousand. A native client asks hourly alone, sparing its battery, its connection being its own to make.
- **Hints.** One script on the slot, like server/redis.go:955-958's conditional SET, writes `ver` (raising a field only if higher, so concurrent writers never lower one, and a raised clock's past the stored value as the registry below says), `hint` (`MAXLEN ~256`) and `n`, each key with `EXPIRE ... 3600 NX`, and returns the stream id, `tok` and `live` from the same slot for §18.7's wake step, which never shares a command with them. Versions stay exact: Redis's Lua keeps numbers as doubles, exact only below 2^53, and evs's push sequence is near 1.8 × 10^18 (§11.10), so every version is a canonical decimal string (digits only, no leading zero, at most 20) from the caller's `ARGV` to `ver` and the hint stream, never passed through `tonumber` or arithmetic: "higher" compares lengths, then, at equal length, the digits before the last 10 and the last 10 as two numbers, each exact; a raised clock's raise past a stored value, `core`'s, `sock`'s (owner decision 718), `mail`'s, `tls`'s, `gkm`'s, `compute`'s or `support`'s, is `HINCRBY` by 1; and a stream id compares as its two integer parts, as server/model/subscription_redis_admission.go:192-207 keeps its counters as strings. Publishers parse each version with `strconv.ParseUint`, the wire carries it as uint64 (`PushHint`, `TopicVersion`), and the core holds it as uint64 on every build leg; a binding that shows one passes a decimal string, since syscall/js turns an int64 into a JS number. The listener (`__keyspace@0__:{scp_*}n`) sends `PushReset`, then `PushHint`s after the last stream id sent, coalescing a topic's hints over 100 ms: a hint that a later one of its topic in the batch repeats, the same kind and the same bytes, is superseded and goes as its `seq` alone, which the client's push machine counts, so no gap shows, and applies to no subscriber, the later copy carrying the topic, version and bytes; distinct hints each keep their bytes, the newest `TopicHintBodyCount` (64) of a topic, past which the older ones keep their topic, version and kind and lose their `hint` bytes, their owners' recovery (the next ask, the resync) covering them (owner decision 782). It sends each batch with connect's frame ack and, on the ack, raises `{scp_<C>}ack` to the batch's last stream id while `tok` exists (EX 3600).
- **Trigger rule (D-PROTO-12).** Production enables keyspace classes K, g, $, s and x only (xops/redis-set-notify-keyspace-events.sh:23; server/redis.go:929-930): HSET (h) and XADD (t) emit nothing, so the INCR ($) triggers, and its value is the `seq`. `EXPIRE NX` emits one g event per key generation, not one per write to every connect process (server/CPUOPT3.md Part E §4.8). §13's kill switch uses the same trigger.
- **Long-poll.** HTTP-only sandboxes poll `GET /sidecar/sync/poll?cursor=` from v0. Each poll holds at most 25 s and answers 200 `PollResponse` on a hint or after an empty hold, never 204, which carries no body; the hold fits the http block's 30 s `proxy_read_timeout` (warp/warpctl/config.go:1320) and the 15 min idle timeout of owner decision 34's `ssl_preread` stream hop (:1383). A hold that finds nothing past its cursor also reads `n`, as the listener does, so a stream that Redis lost and made again below the cursor answers a reset. An ephemeral client's polls also refresh §18.8's liveness lease (D-SDK-17).

**Topic registry.** Only topics that gate access stay durable. A version comes from the owner's durable state, which never falls, a Postgres restore included (§19.10): `team`'s authorization log position (on Community its store's holder's, sent over the store's stream alone; Local stores, below), `dns`'s serial and `gkm:<group_id>`'s epoch and generation; or from a clock: api's for `core`, each writer's for `mail`, `tls` and `compute`, gkm's, sockets' (§9.5), the feedback service's for `support`, or, for evs's push sequence, the `TIME` of the Redis master that creates it (§11.10). The script never lowers a stored version, so a clock version falls only when Redis loses it and the next writer's clock trails the last one's by more than the time since (for evs, since the sequence's creation). A client takes such a fall, shown by a reset or a `versions` refetch, as a gap, never an alarm: it refetches the topic, checks what it fetches against its pins (I-16) and adopts the new value. §6.11 gives hint kinds. The config repo's `evs:` topic carries rules in real time (R-PROTO-5; owner decisions 5, 6). evs's subscription leases are server soft state in Redis, which holders re-create at their hourly resync (§11.10); hint and subscription semantics are unchanged for clients (owner decision 136).

```text
topic              owner            version
core               §5               api's clock in µs, which the script raises to the stored value plus one, by
                                    HINCRBY, when not above it, as gkm's
team               §7; §20 limits   the authorization log position n (§7.9); a limit change raises no n and
                                    reaches clients at the hourly resync; on Community the store's holder
                                    sends it over the store's stream, and api serves none (Local stores)
sock               §9               sockets' clock in ms, per client (§9.5), raised past the stored value by
                                    HINCRBY as mail's is, so a second hint in one ms reaches the client
                                    (owner decision 718)
mail               §14, §15         the writer's clock in ms, per client, raised past the stored value by
                                    HINCRBY as gkm's is, so mxedge, smtpedge and api may all write it; no
                                    durable sequence
tls                §13              the writer's clock in ms, per client, as mail's
dns                §12              zone serial, which a restore raises above every serial issued before
                                    it (§12.6); a sidecar refetches its zone through GET /dns/zone (§12.8)
gkm (per client)   §10              gkm's clock in µs, which the script raises to the stored value plus one,
                                    by HINCRBY, when not above it, so while Redis keeps that value, skew
                                    between gkm instances never makes a work hint (pending, wrap-pending)
                                    stale
gkm:<group_id>     §10              the generation, which every rotation raises
evs:<repo_id>      §11              the repo's push sequence, which every commit on any ref raises by one,
                                    since heads are per ref: Redis soft state created at its master's TIME in
                                    µs × 1,000, a decimal string near 1.8 × 10^18 that no script turns into a
                                    number (§11.10), so a loss restarts it above every earlier value unless
                                    the new master's clock trails the creator's by more than the time since
                                    creation, less 1 µs per 1,000 commits; a skip or a fall sends the client
                                    to the window (§11.10); on a Community local store, its holder's push
                                    sequence (§11.13.1), hinted by the holder (Local stores, below)
compute            DESIGN-COMPUTE.md §9.9: the writer's clock in ms, per client, raised past the stored value
                                    by HINCRBY as mail's is, since any taskworker that runs compute_suspend may
                                    change a network's state; a hint carries no state, and the device reads
                                    the balance route on it
support            DESIGN-COMPUTE.md §28.9: the feedback service's clock in ms, per client, raised past the
                                    stored value by HINCRBY as mail's is, since any of its instances may append
                                    a member's events, two of them in one ms; a wake class, as mail is (§18.7)
```

**Direct overruns (DESIGN-COMPUTE.md 44.5).** Settlement also hints `compute` whenever a direct overrun opens or adds to a question. Wake the charged member's devices and those of Owners, Admins and Network admins, or every member device on Community. Send no content. Devices read `GET api/compute/overruns` under the charge visibility rules and raise `compute_overrun` for each unseen result.

DESIGN-COMPUTE.md adds the last two topics, which push_topic.go declares. `compute`, DESIGN-COMPUTE.md §9.9's, is hinted through `Push.HintSidecars` by the taskworkers that run `compute_suspend`, whenever a network's compute state changes, for its member devices; its hint names nothing, and each device reads the balance route on it, raising `compute_low` when the state it reads has changed. `support`, DESIGN-COMPUTE.md §28.9's (owner decision 783), is hinted through `Push.HintSidecars` by the feedback service, for each sidecar of a member whose support conversation gained an event and for a tagged sender's own: its hint, support.proto's `SupportHint` `{product, entry, seq}` under `SUPPORT_HINT` (§6.11), names the event and never its content, and the device reads the conversation from the service on it. It wakes the apps as `mail` does (§18.7), whose notification the app composes itself with no reply's text, and a hint on the sidecar product's thread asks nothing of the apps' client.

**Local stores (owner decision 816; D-PROTO-24).** A Community network's stores belong to no owning service: each holder's storage service (§11.13.1) sends its store's hints itself, as `PushHint`s on each subscriber's open `evs/store` stream (§9), with the topics, kinds and bytes hosted evs and gkm would write (`evs:<repo_id>` with §11.10's delta, coalesced as evs coalesces, `gkm` and `gkm:<group_id>`) and its log's positions under `team`, so its subscribers apply them by this subsection's state rules, end to end, relays seeing only ciphertext (I-3). `team` counts one log's entries, so a device that goes over to another store, its own new island after the network's store left it (§11.13.1) or one it joins, lets its position fall to that log's end once it has read the log there and holds no hint past it: until then every hint up to the position it held would be ignored. A browser's page Worker keeps the stream too, once it joined the store (§11.13.1), for the log's positions and `gkm`'s hints, so it opens a repo's key as soon as a holder of it answers its late ask (§10.6), not at its log follower's next retry. A subscriber whose lease (§11.10) is live but whose stream is closed, a phone whose app sleeps among them, gets each `evs:<repo_id>` hint through api, which the holder asks for it; no other topic goes this way, so a sleeping phone learns of the log, keys and everything else at its next wake or resync, from its holder:

```text
POST /sidecar/hint {hints: [{sidecar_id, topic, version, kind}]}        Client; any sidecar client, of any
                                                                        tier (§7.4's allowlist; QD-1571)
  hints    1 to 64; topic evs:<repo_id>, the id in the UUID form subscribers already match (QD-1571);
           version the holder's push
           sequence for that repo as a canonical decimal (§11.13.1); kind EVS_HEAD_CHANGED; no hint bytes, so
           api learns no ref, chain or push id
  checks   each target sidecar is a client of the caller's network, of any tier, since a hosted
           network's local stores serve until their migrations after an upgrade end (§11.12, §20.7); an
           item that fails answers 403 alone; api reads no projection rows for it (§8.10)
  effect   per item, this subsection's script on the target's {scp_<C>} as an owning service runs it, then
           §18.7's enqueue for the evs wake class, so a connected target's resident publishes the hint and
           §19.4's push sender wakes one that is not, unless acked; 200 with each item's result
  limits   600 items a minute per network, counted in api-13's {sq_<network_id>} rates; beyond, 429
           {retry_after_ms}, the holder keeping the newest version per repo and target to ask again
```

A woken device resyncs with its holder, never with api, and api's resets and `versions` pages omit `team` for a Community network, so none lowers it and none raises a rollback; the target's `{scp_<C>}` keeps the versions api wrote at the holder's request as it keeps evs's, 1 h (connect-4).

**Security.**
- **Exposure.** ControlId pushes need no contract (server/controller/connect_controller.go:609-628), skip Required by construction (`ReceiveNoSession`, §6.3) and ride wss TLS (sdk/network_space.go:686); they carry topics, versions and server-held ids, or the repo ids a Community holder names in `POST /sidecar/hint` (Local stores), never content.
- **Guard (D-PROTO-8).** Push types are accepted only when `source.IsControlSource()` and `peer.TransportType` is h1, h3, h3dns or h3dnspump (connect/transfer_route_manager.go:153-157), and nothing else from ControlId. P2P receive checks no source (connect/transport_p2p.go:1927-1990), but `TransportType` comes from the carrier (:2317-2318), so the guard holds until C3 lands.

### 6.9 Peer authentication and encryption

**Claims.** Source ids are platform-attested, as residents drop forwards not from their own client (server/connect/resident.go:4991-5002), and cryptographic once §6.4's check binds the Required session to an admitted identity. The HMAC'd contract's Network attests the same network, but ControlId and contract-free peers show it too (connect/transfer.go:17297-17303): check `IsControlSource()` first.

**Signatures (D-PROTO-7).** Anything other clients act on, or the server stores or relays, carries a typed `Signed`: evs heads and manifests (§11), config records (purpose `authority`, §7.9), bridge statements (`bridge`, §17.8), socket registrations (§9), slot deletions, records (§16) and approvals, generations (`gen-rotate`, §10.5), reader keys and wraps (`reader-key`, `reader-wrap`, §10.5), window delegations and share certificates (`window-delegation`, §17.9), directory cards and repo announcements (`directory`, §16.11), re-seed statements (`evs-reseed`, §11.6), group forms (`group-form`, §10.6), session proofs (`session-proof`, §6.4), TLS key attestations, members-device logins and link tokens (`tls-key`, `edge-login`, `tls-link`, §13.7, §13.8) and §5's binding, whose two signatures have the purposes `binding-client` and `binding-identity` (§5.4). DESIGN-COMPUTE.md adds three: `attach-origin`, an attach link's origin (`SIGNED_ATTACH_ORIGIN`, 0x1808; owner decision 755); `disclosure-ack`, an Owner's or Admin's acknowledgment of a disclosure for the network, by an approval-capable device's identity key (`SIGNED_DISCLOSURE_ACK`, 0x1809; owner decisions 765, 773); and `enclave-setup`, the statement by which an indexer incarnation's sponsor vouches for what its device installed over SSH (`SIGNED_ENCLAVE_SETUP`, 0x180A; owner decision 773), DESIGN-COMPUTE.md §7.10, §2.8 and §11.7 giving their bodies. Owner decision 816 adds two of §11's: `evs-moved`, a merged repo's boundary per ref, by a repo admin in the destination (`SIGNED_EVS_MOVED`, 0x1405), and `store-export`, an export's manifest, by the exporting device (`SIGNED_EVS_STORE_MANIFEST`, 0x1406), §11.6 and §11.13.1 giving their bodies. A presence key's own proof inside its `KeyRegister` covers the same signed bytes under purpose `key-proof` (§7.9's record bytes). A chain wallet's double key signs api's sign-in challenge as bytes of their own, under the label `urnetwork-sidecar-v1/wallet-sign-in` and in no `Signed`, since api checks them once and keeps nothing (DESIGN-MCP.md §51.5). Verifiers check a `Signed` with `VerifySigned` against the type they expect, so `sidecar/device` verifies without linking `protocol` (§4.4), and parse a body only as the type its (purpose, type) registers in §6.11's `SignedType`, refusing any other or unknown type. Bytes on a verified Required session need no signature. A statement whose check needs an authorization state carries that state in its typed body, never in `Signed`: a log statement's `StatementHeader.at` (§7.9), a GenRotate's `auth` and a late `KeyDelivery`'s `auth` and `time_ms` (§10.5).

**Private input (QD-2000, DESIGN-COMPUTE §37.15).** The consenting approval-capable device double-signs the local `human-input` statement under its current identity. Its own live registered presence key countersigns an act containing just that statement (§7.9, §16.6). Verify both against the original session, account, authority, device, request, destination, choices and expiry at use. Consume the request once. Refuse substitution, tampering, replay, revocation, expiry, cancellation, session loss and unsupported hosts without supplying any value. This statement has no ordinary approval authority. An ordinary approval cannot supply private input. RECORD.md §5.1 defines the exact bytes.

```proto
// sidecar/protocol/bridge/signed.proto (§4.4), with SignedType (§6.11): VerifySigned's input
message Signed {
  bytes body = 1; bytes signer_id = 2; bytes key_id = 3; bytes signature = 4;
  WebAuthnEvidence webauthn = 5;   // a presence key's evidence: for Signed's own signature
                                   //   by a WebAuthn key, or, key_id set, §7.9's
                                   //   presence countersignature beside an identity key's
  uint32 type = 6;                 // SignedType (§6.11)
  bytes public_key = 7;            // the signing key (below), where a verifier may hold only its hash
}  // signed bytes: "urnetwork-sidecar-v1/" || purpose || 0x00 || u32be(type) || body
message WebAuthnEvidence {
  bytes authenticator_data = 1; bytes client_data_json = 2;   // webauthn-es256 and webauthn-rs256 keys only
  bytes key_id = 3;              // countersignature: the presence key's KeyRegister key_id
  bytes signature = 4;           // countersignature: its signature, as the key's profile has it (§16.6)
  uint32 act_size = 5;           // m, the act's statements: 1 to 65,535
  uint32 act_index = 6;          // this statement's leaf, 0 to m - 1
  repeated bytes act_path = 7;   // its RFC 9162 §2.1.3 inclusion path, at most 16 hashes
}  // countersigned bytes: "urnetwork-sidecar-v1/presence-act" || 0x00 || signer_id ||
   //   u32be(act_size) || root, root being RFC 9162's MTH over the SHA-256 of each of the
   //   act's statements' signed bytes, in act order; "presence-act" is no §6.11 purpose
```

```go
// sidecar/protocol/bridge (§4.4). Refuses a type other than expectedType, then checks the signature over the
// signed bytes; callers resolve key_id to its key record. Evidence must fit: with its key_id, a countersignature,
// only beside an identity key's signature, and without it only a KeyRegister's own proof (§7.9's record bytes).
type SignedKeyAlg int // SignedKeyAlgDouble; and, for a countersignature or a key's own proof alone,
                      // SignedKeyAlgEcdsaP256 (DER), SignedKeyAlgWebAuthnEs256
func VerifySigned(signed *Signed, purpose string, expectedType SignedType, keyAlg SignedKeyAlg, publicKey []byte) error
// VerifyPresenceCountersign checks signed.webauthn as §7.9's presence countersignature by the key its key_id
// names (keyAlg and publicKey from that key's KeyRegister): signed's leaf, its inclusion path to the act's root,
// then §16.6's countersign check over the countersigned bytes, UV set; the caller decides that one is required.
func VerifyPresenceCountersign(signed *Signed, purpose string, keyAlg SignedKeyAlg, publicKey []byte) error
```

**Double signatures (owner decision 821; D-PROTO-27).** Every `Signed` carries two signatures by one signing key, and both must verify:

```text
seed        32 B: all that a keychain, an auth key's bundle or a recovery code holds
halves      HKDF-SHA256(seed, salt empty, info "urnetwork-sidecar-v1/sig-ed25519" or ".../sig-mldsa65", 32 B):
            RFC 8032's Ed25519 seed and FIPS 204's ML-DSA-65 seed (crypto/mldsa, in Go since 1.27)
public key  1,984 B: the Ed25519 key (32) || the ML-DSA-65 key (1,952)
key hash    SHA-256("urnetwork-sidecar-v1/signing-key" || 0x00 || public key), 32 B: what rows, pins, links and
            fixed layouts hold where they held a 32-byte key
signature   3,373 B: Ed25519 (64) || ML-DSA-65 (3,309), both over the signed bytes above; ML-DSA's context is
            "urnetwork-sidecar-v1/double", hedged in the product and deterministic in test vectors
check       both lengths, then Ed25519, then ML-DSA-65; a key or signature of another length, a half missing or
            a half that fails refuses the whole, so neither half ever stands alone
the key     a verifier that holds the key checks under it; one that holds its hash takes the key from
            Signed.public_key, refuses one whose hash differs, and keeps it by hash, so a peer sends it once
```

**Checks by posture (QD-1732).** A config writer includes the signer's whole 1,984-byte key in `Signed.public_key` on each base header, SidecarRevoke, Suspend, Unsuspend and GrantRevoke. The posture reader verifies the key hash, retains the checked key by hash and never fetches a missing one. Refuse a missing or mismatched key when the statement requires it.

**Signature budgets (QD-1778).** Set signing and verification limits in settings on each leg. On a native Mac or Linux server allow 5 ms to sign and 2 ms to verify. In Chrome on js/wasm allow 50 ms and 20 ms respectively, and at most 100 ms extra to open a session including both double checks, the binding and session proof. On a real phone's iOS extension allow 20 ms and 10 ms respectively and at most 5 MB of extra memory while signing. Report each excess and its magnitude to the owner and hold release on any miss or missing required measurement.

Verification reads Ed25519 first, since it is the cheaper; §22.8 measures both on every leg, and a verifier that reads the same `Signed` again keeps its result by the SHA-256 of its bytes. ML-DSA alone was not taken: both halves must fall before a statement is forged.

- **Algorithm.** The key record that `key_id` names fixes it, never the message: a double signature for identity, recovery, Delegation, forwarding and share keys (a host's pinned `BridgeShareKey`, a verified ShareCert's `signer_public_key`), and ECDSA P-256 or WebAuthn ES256 for a presence key's countersignature (DER signatures; §16.6's profiles, verified per use), each key registered through an I-8 channel, which never stands without the double signature beside it (owner decision 821's answer 2). Agent subkeys are Ed25519, outside `Signed` (§5.5). WebAuthn's challenge is the SHA-256 of the signed bytes, so it covers the type. A presence countersignature (§7.9's presence row; owner decisions 185, 187) runs the same profile over its act's countersigned bytes, whose Merkle leaves hash the act's statements' signed bytes, so each still covers its own type, and verifies with its one statement and that statement's inclusion path.
- **Signers.** Whatever the server stores or verifies is signed by a sidecar identity key (`signer_id` = `sidecar_id`), a member's recovery key (`signer_id` = `member_id`, `key_id` = the key's hash, the key itself in `public_key`, which `bridge.VerifyRecoverySigned` matches to the member row's `recovery_key_sha256`; §7.9), a Delegation's key (`signer_id` = `delegation_id`, `key_id` = its public key's hash), which signs only its admissions or, for a forwarding Delegation, only its sidecar's `WindowDelegation`s (§7.9; owner decision 197), or a share key, never an agent subkey, so agent ids stay off the server: a share's pinned ShareKey signs only its ShareCerts, and the ShareSigner a ShareCert certifies only that share's link `WindowDelegation`s, each with `signer_id` = `share_id` and `key_id` = its public key's hash (§17.9); subkeys sign only sealed provenance (§11), and the ClientKey only §5's binding. An identity key leaves `key_id` empty, and a verifier picks the path from the two lengths, never by trying keys: 16 and 0 a sidecar, 16 and 32 a member's recovery key, 32 and 32 a Delegation, so a `sidecar_id` chosen equal to a `member_id` confuses nothing. §16.6 fixes each approval evidence type's signer (owner decision 75).

**Encryption (D-PROTO-6, D-PROTO-29).** Sidecar-owned clients, and edge platform clients toward sidecars, run `EncryptionModeRequired` (R-PROTO-11), their sessions on X25519MLKEM768 alone (C24; owner decision 821's answer 4): held sends to a peer without a session surface as UNAVAILABLE (ENCRYPTION), and its plaintext is acked, then discarded (connect/transfer.go:17309-17335). The owner directive rules out Off and Opportunistic, which sends plaintext until a session forms, or forever (connect/transfer_encrypt.go:477-483), so no sidecar shares the sdk device client (owner decision 4). Relays hold a frame, its size and timing only in memory while forwarding it.

**URnetwork's services (owner decision 821's answer 4; D-PROTO-29).** A sidecar's and an edge's TLS to a URnetwork host, api, auth, evs, gkm, sockets, dns, the platform's transports and the compute hosts among them, requires TLS 1.3 and X25519MLKEM768. On platform connections keep Chrome's greeting, which also offers older groups (QD-1780). Check the negotiated group immediately after the handshake. If the group is missing or differs, close before sending any application data and report UNAVAILABLE with the reason. Other sidecar clients offer only X25519MLKEM768. Each accepts only a certificate chain whose every key is RSA of 2,048 bits or more, or ECDSA P-384 or P-521, so a certificate authority's P-256 key signs nothing a sidecar believes. URnetwork's hosts take their certificates from a chain of that kind (§19). Hosts that are not URnetwork's, a provider's, a calendar's or a mail server's, keep the platform's own rules, and so does a browser: ur.io's pages and the key origin's Worker use what the browser negotiates (§18.8). An app's Sidecar opens its platform connection as the app does, through extenders alone where the person chose that; its requests to api, evs and gkm take the app's resolver and proxy and still go direct, since an extender forwards only the hosts its operator allows.

**Session recovery (owner decisions 691, 692, 693).** A client restarted under its kept connect identity, a sidecar generation's (§5.9's `connect_identity`), an edge's derived one (§13.6) or an sdk device's, presents the key, sequence certificate and provide keys it had, so peers' contracts to it stay valid, and connect's C21 recovers the per-peer session at once whichever side speaks first: a stale initiator drops its demoted epoch's handshake records before its new ClientHello, and the restarted responder answers each attempt once. A restarted daemon is reached in under a second by calls and streams, where it took about two minutes. connect then resends the peer's unacknowledged backlog under the recovery epoch, its oldest Pack first, which may carry a Hello, an open or a held write from before the restart: C22's report ends the peer's Hello (§6.4), a replayed Hello's answer prompts a fresh Hello at the peer (§6.4's Hello endings), and a replayed socket open names a listen the restart ended, so §9.6's admission refuses it at step 2. A ticketless sidecar-internal target may take a replayed open as a new stream, which its opener resets within a round trip.

### 6.10 Contracts and accounting

Same-network sidecar traffic uses Network, witnesses and remote search without a reach grant a Network contract of class `control` (§6.4), edges Service (C9) both ways, and cross-network shares FriendsAndFamily (owner decision 11); C13 seals every contract's subject, source network and class, whatever its mode (item 4, D-PROTO-19). Every byte is debited (owner decision 10): relayed same-network bytes from close reports (`CloseContract`'s byte counts, connect/protocol/transfer.proto:650-653), edge bytes by lease, shares from the dialer's escrow (§20.6). Neither mode CreateContract computes today fits (§8.3): Network grants allow-all egress, LAN and loopback included, and Public would list sidecars in VPN exits' egress index (server/model/egress_index.go:1308-1315). Contract rows keep today's retention (§2.8 connect-1): contracts expire within 60 min (server/model/subscription_contract_expiration.go:14); paid ones (shares) are reaped 7 days after payout and unpaid ones (Network, Service) at 300 days (server/model/subscription_model.go:47-52); close-report evidence goes after 35-91 days (server/db_contract_close_evidence.go:94).

**Remote search's contracts (owner decision 609).** A requester-indexer pair's contracts are accounted like any peer's: connect keeps no window ledger, withholds no report, reports no floor and moves no sequence at a window's end, no Hello marks the pair, and app hosts keep no pair warm and send no keepalive Ping. The fixed sizes that hide a search's pages from relays stay (§6.11, §11.14). api's retained contract rows and close reports therefore show when a phone searched through an indexer and how many 20 KiB exchanges it took, the same that and when evs-26 concedes for "search more", and never a query, hit or repo (§2.8's connect-5). This reverses owner decisions 176, 188 and 191, which had C19 account the pair in 55-minute windows at a 256 KiB floor, with a keepalive a minute in the foreground and a search that found its session lost re-establishing it at once.

#### 6.10.1 Service and share relationships

§6 owns the mechanism (D-PROTO-15), §20 the payer and escrow; items 1-3 are §4's C9, item 4 needs C13, and item 5 C18.

1. **Service = 6.** ProvideMode ends at 5 (connect/protocol/transfer.proto:354-361). C9 makes providers drop IP from Service sources and accept only subprotocol 21842 from them, with no escrow or payout (§20's leases bill the bytes), and settles replies as Service, as same-network replies settle as Network (server/controller/connect_controller.go:912-927). connect asks for such a reply as a plain non-companion contract in the reply direction, never as a companion (connect/ip.go:9393-9411); in a network with a head row §8.10's contract rule passes it as a reply once contract creation finds its origin, and sidecar RPC replies ride that rule.
2. **Who.** One end is a platform client in `urnetwork-edge` (its network id is `config/<env>/sidecar.yml`'s `urnetwork_edge`, §19.11), and the destination advertises Service: edges always, a sidecar only while it holds a `tls/` or `smtp/` registration, or while it holds a `ur/` stream (§13.6; owner decision 298): a sidecar that dials a `ur/` name holds Service from the ticket's open until its last `ur/` stream ends, as a listener holds it for its lease, with one provide frame at the first hold and one at the last release, so the edge's replies on that stream (StreamAccept, SmtpPreambleResult, the MX's TLS bytes, SmtpOutcome) get Service contracts and a sidecar that sends mail through `ur/smtpedge` without receiving any works. While held, edges get Service contracts to the sidecar only for its live `{svc_<sidecar>}` pairs, the inline handler admits from a Service source only stream frames, Ping, Pong and answers to the sidecar's own calls, and an edge's StreamOpen reaches only listeners the sidecar has. A connect resident whose first read of sidecar.yml failed, the file there but unreadable or unparsable with no earlier read to keep, knows no `urnetwork_edge` until its first good read, and meanwhile settles an edge end's contract by the ordinary rules, which may give Public or FriendsAndFamily where the destination advertises them, or Network between two clients in `urnetwork-edge`: a gap in D-PROTO-6 and D-PROTO-9 while a push is broken, recorded as accepted, since the edges are the platform's own processes and closing it would add a column to every CreateContract's relationship query, while the edge clients' `rev/` objects close on such a read (§9.8; owner decision 641).
3. **Authorization.** At Find, sockets records §9's pair as field `<dialer_client_id>` of `{svc_<listener_client_id>}`, expiring under §9.6's rule (HEXPIRE; Redis 8.10.2, xops/main/ansible/playbook-redis-clusters.yml:634): a `tls/` or `smtp/` pair at the lesser of the grant's remaining life and 15 min, renewed by its listener's accepted registration (owner decision 338), and a `ur/` pair at its service's grant length, 60 min by default and 125 min for `ur/smtpedge`. The pair is keyed by its non-edge end in every namespace (owner decision 298): a `ur/` Find, where the edge listens as `ur/<service>` and a sidecar dials (D-SOCK-11), writes field `<edge listener client_id>` of `{svc_<sidecar dialer client_id>}`, the roles swapped in the key and the ticket unchanged, so CreateContract's read is always field `<edge>` of `{svc_<sidecar>}` whichever end listens. Revocation and unlisten remove a `ur/` pair from the dialer's key; the edge's last unlisten does not reach it, so a `ur/` pair ends at its ttl. CreateContract issues Service only while the pair lives (one Redis read, no new PostgreSQL query), with a deadline at the earlier of the grant expiry and 60 min. Residents forward the contract under the contract-hole projection, keyed on client pairs (connect/CODESTYLE.md:108-109).
4. **Shares.** When the relationship is Public, the admins' signed id-only projection (§8) holds a share covering both subjects, and the destination is a marked sidecar client, CreateContract returns FriendsAndFamily, never for sdk device clients, which advertise FriendsAndFamily whenever they provide Public (sdk/device_local.go:4734-4744). In every mode (Network, Service, FriendsAndFamily) the contract signer fills `source_subject_client_id` from the source client's stored `network_client.acl_subject_client_id` (D-ACL-3), never a request field, and seals it with `source_network_id`, the contract class (`data` or `control`) and, for a window client, the subject's `WindowDelegation` (§17.9), copied unchanged (C13), so `Peer` and `EgressFlow` carry one sealed set whatever the mode.
5. **Egress.** Service sources get no IP. FriendsAndFamily sources carry owner decision 86's cross-network forwards and invites, reaching private destinations only through C18, a per-flow decision of C5's `EgressHook` on C13's sealed source network that passes only at sidecar-owned Required targets holding an explicit cross-network route grant (§8). C18 stays off in sdk providers, which keep treating FriendsAndFamily as Public (connect/ip_security.go:385-390, :574-576); §17.9 aliases foreign overlay addresses. A share's companion (return) contract inherits the forward contract's subject, source network and class and seals no `WindowDelegation`, which is the forward contract's alone (owner decision 301): a companion request carries none, the signer copies none and the server keeps no forward contract's delegation, and none is missed, since §17.9's verify row admits a native flow only when the delegation's `window_client_id` is the contract's own source, which on a companion is the replying provider. Only the dialer's network is escrowed, for both directions (owner decision 11); a cross-network share never normalizes to Network (item 1).

### 6.11 Message catalog index and codec conventions

**Program files (CA-111, QD-1519, QD-1642, QD-1645).** The proposed `SIGNED_PROGRAM_EXPORT` for `.agentx` was reversed by QD-1642. Leave it out. Identify the import source by the file’s SHA-256. As QD-1645 requires, import only agents and instructions. Any exported history stays in the file.

Owners define messages; §6 assigns numbers, permanent once released. An RPC's result type is its request's value + 1 (HELLO_RESULT, PONG). Services 0x80-0xFF are unreleased experiments. Push kinds ride in `PushHint.hint`.

```proto
// sidecar/protocol/types.proto. Comments: owner; carrier.
enum MessageType {
  MESSAGE_TYPE_NONE = 0;
  HELLO = 0x0001; HELLO_RESULT = 0x0002; PING = 0x0003; PONG = 0x0004;        // §6; peer
  CANCEL = 0x0005; ERROR = 0x0006; HEAD_CHECK = 0x0007; HEAD_CHECK_RESULT = 0x0008;
  HEAD_CHECK_PROOF_REQUEST = 0x0009; HEAD_CHECK_PROOF = 0x000A;              // §6.4; peer RPC
  PUSH_RESET = 0x0101; PUSH_HINT = 0x0102;                                    // §6; ControlId -> client
  STREAM_OPEN = 0x0201; STREAM_ACCEPT = 0x0202; STREAM_REJECT = 0x0203;       // §6; peer
  STREAM_DATA = 0x0204; STREAM_WINDOW = 0x0205; STREAM_CLOSE = 0x0206; STREAM_RESET = 0x0207;
  SOCKET_HINT = 0x1001;                       // §9.5; push sock: {kind: revoked or drain, listen_id}
  // 0x11 §8: none; policy rides the config repo (owner decisions 5, 6)
  MEMBERSHIP_CHANGED = 0x1201; APPROVAL_REQUESTED = 0x1202;                   // §7; push team
  AUTHORITY_HEAD_CHANGED = 0x1203;
  GKM_HINT = 0x1301;                          // §10; push gkm, gkm:<group_id>
  EVS_HEAD_CHANGED = 0x1401;                  // §11; push evs:<repo_id>
  reserved 0x1402 to 0x1403;                  // withdrawn EvsHeadCheck: ref pins ride HeadCheck; never reused
  reserved "EVS_HEAD_CHECK", "EVS_HEAD_CHECK_RESULT";
  SEARCH = 0x1404; SEARCH_RESULT = 0x1405;    // §11.14; peer RPC, remote search (owner decision 175)
  EVIDENCE = 0x1406; EVIDENCE_RESULT = 0x1407; // DESIGN-COMPUTE.md §11.6, §11.10; peer RPC, a member's device
                                              // asking the indexer enclave for its evidence (owner decision 752)
  ENCLAVE_SETTINGS = 0x1408; ENCLAVE_SETTINGS_RESULT = 0x1409; // DESIGN-COMPUTE.md §11.7's steps in the
                                              // person's own cloud; peer RPC, the device that made B sending
                                              // the admitted incarnation its settings sealed to P (QD-1543)
  GIT_HOST = 0x140B; GIT_HOST_RESULT = 0x140C; // DESIGN-COMPUTE.md §57; peer RPC on the control class too, an
                                              // agents' enclave asking a device of its sponsor (git_host.proto)
  STORAGE_COPY = 0x140D; STORAGE_COPY_RESULT = 0x140E; // §11.13; peer RPC between a network's own devices about the
                                              // full copies of its storage; JSON
  TLS_EDGE_OPEN = 0x1501; TLS_HINT = 0x1502;  // §13; StreamOpen metadata; push tls
  TLS_CHARGE_BIND = 0x1503; TLS_CHARGE_BIND_RESULT = 0x1504; // §13.7; RPC listener to tlsedge (owner decision 812)
  SMTP_PREAMBLE = 0x1601; SMTP_PREAMBLE_RESULT = 0x1602; SMTP_OUTCOME = 0x1603; // §14; stream to smtpedge, the
                                              // outcome a NO_REPLY envelope to the ticket's listener
  SMTP_STATUS = 0x1604;                       // §14; push mail
  SMTP_PROOF = 0x1605; SMTP_PROOF_RESULT = 0x1606;                            // §14; BDAT and DATA proofs, on the stream to smtpedge, M9
  SMTP_HANDSHAKE = 0x1607; SMTP_HANDSHAKE_RESULT = 0x1608;                    // §14; TLS 1.3's disclosed SHTS, on the stream to smtpedge, M9
  MAIL_INGRESS = 0x1701; MAIL_HINT = 0x1702;  // §15; StreamOpen metadata; push mail
  // 0x18 §16 MCP: the directory's notices ride §11's hints (§16.11); DESIGN-COMPUTE.md's support hint takes the first
  SUPPORT_HINT = 0x1801;                      // DESIGN-COMPUTE.md §28.9; push support: {product, entry, seq}
  // 0x19 §17: bridge rules ride the config repo (owner decision 5); listeners' live ask is DESIGN-COMPUTE.md's
  LISTENERS = 0x1901; LISTENERS_RESULT = 0x1902; // DESIGN-COMPUTE.md §26.8; peer RPC on the control class too
                                              // (owner decision 770)
  EXIT_ADDRESSES = 0x1903; EXIT_ADDRESSES_RESULT = 0x1904; // DESIGN-COMPUTE.md §22.4; peer RPC on a data-class
                                              // contract only, a device asking the exit its egress reached
  CORE_HINT = 0x1A01;                         // §5; push core
  DNS_ZONE_CHANGED = 0x1B01;                  // §12; push dns
  DNS_SD_WATCH = 0x1B02; DNS_SD_WATCH_RESULT = 0x1B03; // §12.9.1, §17.7.1; peer RPC on a data-class contract
                                              // only (owner decision 778)
}

// sidecar/protocol/bridge/signed.proto, beside Signed (§4.4), so sidecar/device reads it without protocol.
// Signed.type (§6.9): service << 8 | n, with MessageType's service bytes; names SIGNED_<MESSAGE>; one value
// per body message, added by its owner with the format that defines it; permanent once released. A verifier
// refuses 0, an unknown value, and any value its position does not expect; a heterogeneous list (deltas)
// maps each value to its parser and purpose.
enum SignedType {
  SIGNED_TYPE_NONE = 0;
  reserved 0x1306;                        // an MLS credential, which owner decision 1598 took out
  reserved 0x1A02;                        // AgentCert has no signature (§5.5, owner decision 821)
  // 0x10xx §9: SIGNED_SOCKET_REGISTRATION 0x1001, SIGNED_SOCKET_TICKET 0x1002; and what a paired device states of
  //   itself (§7.9's pair row): SIGNED_PAIRED_REACH 0x1003 (purpose paired-reach), SIGNED_PAIRED_SSH_KEY 0x1004
  //   (paired-ssh-key)
  // 0x11xx §8 acl statements, GrantActivate: 0x1101 to 0x110F in §8.8's row order, then 0x1110
  //   ApprovalDelivery (§16.8; owner decision 447) and 0x1111 RepoPrefixRules
  // 0x12xx §7 config records and log statements: 0x1201 to 0x1215 in §7.9's row order, then
  //   SIGNED_ROLE_RIGHTS 0x1216 (7.5's RoleRights; purpose authority), SIGNED_ROLE_FOLLOW 0x1217 and
  //   SIGNED_ROLE_LEAVE 0x1218 (auth.proto's RoleFollow and RoleLeave; purpose authority), and SIGNED_MEMBER_ACT 0x1219
  //   (config.proto's MemberAct, for api alone and never in the log; purpose member-act)
  // 0x13xx §10: SIGNED_GEN_ROTATE 0x1301, SIGNED_READER_KEY 0x1302, SIGNED_READER_WRAP 0x1303,
  //   SIGNED_DELEGATION_WRAP 0x1304, SIGNED_GROUP_FORM 0x1305 (purpose group-form); 0x1306 is
  //   not used again
  // 0x14xx §11: SIGNED_EVS_PUSH 0x1401, SIGNED_EVS_RESEED 0x1402, SIGNED_EVS_PATH_MAP 0x1403,
  //   SIGNED_EVS_IMPORT 0x1404 (§11.6's four); SIGNED_EVS_MOVED 0x1405 (purpose evs-moved) and
  //   SIGNED_EVS_STORE_MANIFEST 0x1406 (purpose store-export; §11.13.1, owner decision 816)
  // 0x15xx §13: SIGNED_TLS_KEY_ATTESTATION 0x1501 (purpose tls-key), SIGNED_TLS_EDGE_LOGIN 0x1502
  //   (edge-login), SIGNED_TLS_LINK 0x1503 (tls-link)
  // 0x16xx §14: SIGNED_SMTP_OUTBOX 0x1601 (purpose smtp-outbox), over §15.7's o/ entry, which signed.proto
  //   takes with the outbox's sender (owner decision 445)
  // 0x17xx §15: SIGNED_MAIL_BURNED 0x1701 (purpose mail-burned), over 15.9's MailBurned; 0x1Bxx §12
  // 0x1Axx §5: SIGNED_SIDECAR_BINDING 0x1A01 (purposes binding-client and binding-identity),
  //   0x1A02 withdrawn (agent-cert: an AgentCert carries no signature; owner decision 821), SIGNED_SESSION_PROOF 0x1A03 (purpose session-proof;
  //   owner decision 821)
  // 0x18xx §16 records, ApprovalDecision (§16.8); 0x1805 SIGNED_DIRECTORY_CARD, 0x1806 SIGNED_DIRECTORY_REPO
  //   (its body RepoAnnouncement), purpose directory (§16.11); DESIGN-COMPUTE.md's 0x1808
  //   SIGNED_ATTACH_ORIGIN (purpose attach-origin), 0x1809 SIGNED_DISCLOSURE_ACK (disclosure-ack) and 0x180A
  //   SIGNED_ENCLAVE_SETUP (enclave-setup), which signed.proto declares, 0x1807 left free
  //   (owner decisions 755, 765, 773)
  //   SIGNED_HUMAN_INPUT = 0x180C (purpose human-input, QD-2000), local only. Leave 0x180B withdrawn
  //   (QD-1642). This statement adds no record kind or RPC.
  // 0x19xx §17: 17.8's statements 0x1901-0x1907 (purpose bridge), WindowDelegation 0x1908 and ShareCert
  //   0x1909 (window-delegation); SIGNED_SHARE_STATEMENT 0x190A (share_statement.proto's; purpose bridge)
}
```

§12.9.1's watch takes `DNS_SD_WATCH` = 0x1B02 and `DNS_SD_WATCH_RESULT` = 0x1B03 beside `DNS_ZONE_CHANGED` (owner decision 778): a peer RPC that §17.7.1's hosts answer only on a data-class contract, never the control class, which types.proto declares and the fence above holds. It stays apart from DESIGN-COMPUTE.md's `LISTENERS` pair, which D-PROTO-18 puts on the control class: the listeners list is the whole network's (owner decision 770), entries a viewer may not reach included, so a viewer without reach still refreshes it, while a watch answers only what reach admits; a DNS-SD instance has no field for a listed entry's kind, bind, description source, end or `shared` mark; and one list answered two ways could disagree (§17.7.1).

DESIGN-COMPUTE.md §22.4's exit check takes `EXIT_ADDRESSES` = 0x1903 and `EXIT_ADDRESSES_RESULT` = 0x1904, beside the listeners' live ask at §17's service byte, as types.proto declares and the fence above holds: under a network's `exits`, a device asks the exit its egress window's bridge link reached for its own addresses, and the exit answers its host's interface addresses, loopback and link-local left out, and the public address it is reached by, where api saw its own request come from, against which the device's egress refuses that host's own services for the session's life (DESIGN-COMPUTE-AMENDMENTS.md's QD-1467). The exit answers for its own host, and only a peer its compile lets exit through it. It runs peer to peer over a Required session on the pair's Network contract of class data, never control (D-PROTO-18), so no server reads a field and only sizes and timing show (§2.8's connect-1 and connect-2), and exit_addresses.proto stays off the forwarding leg, since nothing of the egress runs in a VPN component (owner decision 197):

```proto
// sidecar/protocol/exit_addresses.proto (DESIGN-COMPUTE.md §22.4)
message ExitAddresses {                   // EXIT_ADDRESSES 0x1903's body: no field
}
message ExitAddressesResult {             // EXIT_ADDRESSES_RESULT 0x1904's body; each address 4 B IPv4 or 16 B
                                          // IPv6, most significant octet first, each list within its settings
  repeated bytes interface_addresses = 1; // the host's, loopback and link-local left out
  repeated bytes public_addresses = 2;    // where api saw the exit's own request come from; never empty
}
```

DESIGN-COMPUTE.md §28.9's support hint takes `SUPPORT_HINT` = 0x1801, the first value at §16's service byte, which §16's own messages leave free, as types.proto declares and the fence above holds (owner decision 783): the kind of a `PushHint` on topic `support` (§6.8), whose bytes are support.proto's `SupportHint`, `{string product = 1; string entry = 2; uint32 seq = 3}`, the fields in the order DESIGN-COMPUTE.md §28.9 writes them, naming the event and never its content. support.proto stays off the forwarding leg, since nothing of the support skill runs in a VPN component (owner decision 197).

Owner decision 1620's two peer RPCs are `ENCLAVE_STORE_LOOK` = 0x140F, its result 0x1410, and `ENCLAVE_STORE_OPEN` = 0x1411, its result 0x1412, which types.proto and enclave.proto declare and the fence above leaves out. By the first, the device that started an enclave holding the network's storage reads the log on its disk, and by the same call with `read` it asks the person's other devices how far they have read. By the second it brings the signed yes that opens the disk, `SIGNED_ENCLAVE_STORE_REOPEN` = 0x180D (purpose enclave-store-reopen), which is no statement of the log, and the answer is the log's new end or one word for the refusal (DESIGN-COMPUTE.md §11.7).

```text
edge codes, numbered here beside ErrorCode (6.5) and StreamRejectCode and StreamResetCode (6.7)
TlsChargeBindResult.status (§13)    field 1, TlsChargeBindStatus (TLS_CHARGE_BIND_STATUS_): UNSPECIFIED 0,
                                    BOUND 1, BAD_GRANT 2, OTHER_ENDPOINT 3, OUTSIDE_PREFIX 4, REVOKED 5,
                                    BALANCE_EMPTY 6. Zero and unknown values are protocol errors.
SmtpPreambleResult.code (§14)       UNSPECIFIED 0, OK 1, HALTED 2, QUOTA 3, DENIED 4, NO_MX 5, NO_TLS 6,
                                    TRY_LATER 7, KEYS 8
SmtpProofResult.code (§14)          UNSPECIFIED 0, OK 1, INVALID 2, TRY_LATER 3, QUOTA 4
SmtpHandshakeResult.code (§14)      UNSPECIFIED 0, OK 1, INVALID 2
SmtpStatus.kind (§14)               UNSPECIFIED 0, HALTED 1, QUOTA 2, CLEAR 3, in PushHint.hint on topic mail
TlsEdgeOpen (§13), MailIngress      no code of their own: the listener answers StreamAccept, or StreamReject
  (§15) streams                     with a StreamRejectCode, and ends with a StreamResetCode
zero                                every code but ErrorCode starts at UNSPECIFIED 0, which no sender sets; a
                                    receiver takes it as a protocol error, never as retry, drain or success:
                                    a reject as INVALID, a reset as PROTOCOL, and an edge result by resetting
                                    its stream with PROTOCOL
```

```text
Hello.features   bit n set: the sender implements n, in Hello and HelloResult alike; senders set only bits
                 they implement; receivers ignore unknown bits and grant or refuse nothing by a peer's bit,
                 each side deciding by its own state (§6.4's floor); a bit is permanent once released
0 serves remote  set by a sidecar that serves §11.14's remote search, a designated search indexer (§7.9);
  search v1      requesters ask only a peer that set it
1 asks remote    set by an app host toward each search indexer its remote-search mode lets it ask (§18.4); it
  searches       marks nothing, the pair's contracts being accounted like any peer's (§6.10; owner decision
                 609)
```

- **Files.** One proto3 `sidecar/protocol/<service>.proto` per service, generated by protoc-gen-go v1.36.12, sdk/build's pin [R:sdk-clients], as connect's are by v1.36.11 (connect/protocol/transfer.pb.go:1-4). What `sidecar/device` parses lives in `sidecar/protocol/bridge/*.proto` instead (§4.4; std and protobuf only): `Signed`, `WebAuthnEvidence` and `SignedType`; §7.9's `AuthPin`, `AuthEntry`, `ProjectionHeader`, `StatementHeader`, `Genesis` and every other record a device verifies against the anchor or applies between states, at least `SidecarRevoke`, `MemberRevoke`, `Suspend`, `Unsuspend`, `GrantRevoke` and §17.8's statements, `BridgeWithdraw` included; and §17's `BridgeState` (with `BridgeIdentity` and `BridgeShareKey`), `Pending`, `WindowDelegation` and `ShareCert`. `protocol`'s files, config.proto and acl.proto among them, import these and never redeclare them: both packages are `urnetwork.sidecar`, where a duplicate panics at init (§4.9).
- **Rules.** No `oneof` in envelope, stream or push messages or anything they carry (Q-TEST-6, closed by peer review), since protobuf-go allocates a wrapper per set oneof and hot-path decodes stay allocation-free; §22.5's lint walks the released descriptors from those roots, with an allowlist empty in v0. Others may use one. Hot fields use numbers 1-15.
- **Codecs.** v0 uses `connect.ProtoCodec`, which allocates per receive (connect/subprotocol.go:237-259). From M5, if §22 measures the cost worth removing, a pooled envelope codec, byte-identical to `proto.Marshal` like connect's wrapper (connect/subprotocol.go:138-227), implements `SubprotocolMessagePool` (:72-75), fuzzed by §22.

### 6.12 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| One public id, inner type (vs one id per service) | One check point; no connect change | Per-service stats in the sidecar | Chosen |
| Reserved id below 1024 | Network namespace | Unexported; invisible to queries | Rejected |
| Streams on one sequence | Today's API; credit isolates readers | Shared fate | Chosen, from M5 |
| Explicit lanes per stream | No cross-stream blocking | Off by default; starve without floors (connect/transfer.go:5978-5981) | Later (C7) |
| TCP over `connect.Tun` | Per-connection congestion control | Nested congestion control (RFC 9484 §10); ~20% overhead | §17 only |
| A quorum of witnesses | One colluding peer cannot vouch | Owner decision 129 chose any one admitted reader sidecar; a split defeats both | Rejected |
| Witnesses only under reach grants | No new contract class | From M4 any network's document, a Team's default one included, can leave sidecars unwitnessed | Rejected (D-PROTO-18) |
| A uvarint type in the signed bytes | 1-3 B shorter | Non-canonical varints let one statement sign two ways | Rejected: u32be |
| A contract class of its own for search | Policy could cut it | The gate marks which contracts carry search; a new class for C13 to seal | Rejected |
| The pair's Network contract, data or control | Works under every document; looks like HeadCheck at the gate | Policy cannot cut it (admins retire `search` instead) | Chosen (D-PROTO-21) |
| C19's windows: the marked pair's reports withheld to each 55-minute window's end at a 256 KiB floor, with a keepalive a minute in the foreground (owner decisions 176, 188) | Up to five pages a window read as none in api's rows | About 1.4k lines and 3k test lines in connect and 1.7k in sidecar, a sweep every connect merge waited on, 512 KiB of transfer balance a warm pair an hour in the foreground | Removed (owner decision 609): the pair's contracts are accounted like any peer's |

### 6.13 Decisions proposed

**D-PROTO-1 (proposed).** One public id, 21842, carries §6.5's envelope. *Why:* no connect change; one dispatcher.

**D-PROTO-2 (proposed).** Envelopes are capped at 4,080 B, with chunking (§6.5). *Why:* buffers stay pooled; connect does not fragment.

**D-PROTO-3 (proposed).** RPC follows §6.6; sidecar→server calls use HTTPS. *Why:* calls fail before the 60 s exit.

**D-PROTO-4 (proposed).** Streams follow §6.7 on one sequence per peer from M5, revisited if the TLS edge measures p99 shared-sequence stalls above 500 ms. *Why:* carrier blocking dominates; M1-M4 need only RPC and push.

**D-PROTO-5 (proposed).** Push follows §6.8, with wakes for wake-class hints a token holder's stack does not ack (§18.7; X8 (b); owner decisions 17, 88); the long-poll answers 200 `PollResponse`, and a reset applies only once complete. *Why:* state sync fits resident lifetimes.

**D-PROTO-6 (proposed).** Sidecar-owned clients run Required and provide Network, plus Service and FriendsAndFamily only per §6.10.1, never Public; edge platform clients run Required and relay-only toward sidecars, but for §6.10.1's accepted window while a sidecar.yml push is broken (owner decision 641). *Why:* the directive rules out Opportunistic; Public enters the egress index.

**D-PROTO-7 (proposed).** Statements others act on carry a typed `Signed` (§6.9), whose signed bytes name the message type. *Why:* transfer authentication proves nothing to third parties.

**D-PROTO-8 (proposed).** Push types are accepted only from ControlId on platform carriers, and nothing else from ControlId. *Why:* P2P can forge ControlId.

**D-PROTO-9 (proposed).** Cross-network grants and edge relationships are never minted as ProvideMode Network, but for §6.10.1's accepted window while a sidecar.yml push is broken (owner decision 641). *Why:* Network grants LAN and loopback egress.

**D-PROTO-10 (proposed).** Two sidecars of one network, their Hellos verified, may move from the relay to a direct connection of their own (`SidecarProtocolSettings.EnablePeerP2p`), unless the network's `direct_links` is off (owner decisions 296, 1593): off, a sidecar asks for no stream. A direct connection carries its own peer's frames and nobody else's (`P2pPeerSourceOnly`), and a client that also serves guests opens a stream only with its own network (`ProviderStreamNetworkOnly`). Where the two have no direct path, connect tries again after a pause that grows from 5 seconds to 10 minutes and ends early when a network changes or the other side tries, since each try is negotiated over the relay. Paired devices, shares and compute exits stay on the relay. §2.8's connect-2 and §2.10 say what a pair on a direct connection shows. *Why:* D-PROTO-8, not the carrier, is the control.

**D-PROTO-11 (proposed).** Package `urnetwork.sidecar`, protoc-gen-go v1.36.12, and `connect.ProtoCodec` until §22 justifies a pooled codec. *Why:* no registry or sdk-pin conflicts.

**D-PROTO-12 (proposed).** Hint writes and triggers follow §6.8, every version a canonical decimal string in Redis and its scripts, never a Lua number, and uint64 on the wire. *Why:* HSET and XADD emit nothing in production; concurrent writers would lower versions; Redis's Lua holds numbers as doubles, exact only below 2^53, so evs's push sequence, near 1.8 × 10^18, would round to a multiple of 256.

**D-PROTO-13 (proposed).** Peer sessions pass §6.4's identity check before streams or RPC. *Why:* first-contact key substitution (EX6); owner decision 3.

**D-PROTO-14 (proposed).** Sidecars compare pins by HeadCheck (D-PROTO-17) on §6.4's schedule, any admitted reader sidecar witnessing (owner decision 129), reconcile, and refuse lower or conflicting values; across a split, §2.8's bound does not hold. *Why:* withholding and rollback are otherwise invisible.

**D-PROTO-15 (proposed).** Edges use Service and shares FriendsAndFamily, reaching private destinations only through C18 (§6.10.1; owner decision 11). *Why:* no Network privilege, egress index, new PostgreSQL query or foreign packets in sdk providers' NATs.

**D-PROTO-16 (proposed).** Every limit, protocol and format limits included, is a field of §6.6's settings or of its owning component's settings object, with process-wide caps; only identifiers are named constants (§6.6's bounds; owner decision 297), and no security property is feature-gated (§6.4). *Why:* connect/CODESTYLE.md:142-145, whose exceptions narrow to identifiers; code and tests read one place; no downgrade by negotiation.

**D-PROTO-17 (proposed).** HeadCheck compares the auth pin, generations, ref heads and vetoes, at most 16 of each a message and rotating, and reconciles a lower side; a device counts as a witness only a peer at its pin, neither revoked, parked nor suspended in its state, that sends neither `proven` nor `unverified`, and none while it holds an UNVERIFIED pin itself; proof of withholding or a FORK stops sealing at once and rides on as `proven`, and a higher pin that neither api nor its claimant proves is UNVERIFIED and rides on as `unverified` with its relay path, each receiver holding it until it reaches the pin or a sidecar on the path is revoked or parked (§6.4). *Why:* v0 must detect ref and generation forks, a peer that is merely behind proves nothing, and a writer that a chain of up to 8 HeadCheck hops links to a holder must stop, at `witness_bound_hours` when the server drops the proof or the gap is wider than the newest 1 MiB of entries a holder, phones included, keeps to serve it; the path ends a false pin's denial when its maker is revoked or parked, as FORK's ends at revocation.

**D-PROTO-18 (proposed).** Two admitted sidecars of one network, neither revoked, parked nor suspended (§8.10 governs), and only they, get a Network contract of class `control` with no reach grant, carrying only Hello, Ping, HeadCheck and HeadCheckProof, D-PROTO-21's SEARCH pair at a sidecar that serves remote search, and DESIGN-COMPUTE.md's LISTENERS pair, a peer RPC for listeners' live ask (owner decision 770); receivers refuse streams and other RPCs on it, and providers deny IP (§6.4, §8.10). *Why:* owner decision 129's witnesses need a path that policy cannot cut.

**D-PROTO-19 (proposed).** On every contract, whatever its mode, C13 seals the server-authenticated sidecar subject (the stored `acl_subject_client_id`), the source network, the contract class and the subject's `WindowDelegation`; a companion contract inherits its forward contract's subject, source network and class, and seals no `WindowDelegation`, which is the forward contract's alone (owner decision 301); the dialer's network alone is escrowed (§6.10.1). *Why:* grants key on the subject, and a client-asserted subject is forgeable; one set for every mode gives C5's hook and C18 the same fields; §17.9 verifies the delegation.

**D-PROTO-20 (proposed).** §6's codes are frozen enums whose 0 is UNSPECIFIED, a protocol error (ErrorCode keeps OK, never sent), the poll body is `PollResponse`, and a partial `PushReset` advances no applied version. *Why:* the wire freezes at M2, and a default-constructed code must never read as retry, drain or success.

**D-PROTO-21 (proposed).** `SEARCH` (0x1404) and `SEARCH_RESULT` (0x1405) carry §11.14's remote search, to a designated search indexer (owner decisions 175, 178), on the pair's Network contract: data where reach allows, otherwise the control class, whose receivers accept SEARCH only at a sidecar advertising Hello feature bit 0, and SEARCH_RESULT only as its reply. Search requests always carry `timeout_ms` 10,000, are never cancelled, and repeat by (search_id, page). DESIGN-COMPUTE.md's `EVIDENCE` (0x1406) and `EVIDENCE_RESULT` (0x1407) are the ask by which a member's device has the network's indexer enclave answer, on the device's own nonce, a quote or report with its public keys and B and, for an incarnation set up over SSH, its sponsor's setup statement, saying too whether its mail receiver and search service are up, which the device that ran its steps takes as its readiness (owner decisions 752, 773; DESIGN-COMPUTE.md §11.6, §11.10). *Why:* remote search must work under every policy document without a reach grant, and carries no IP. On the control class the gate sees what HeadCheck shows it, and the indexer's own evaluation authorizes each repo.

**D-PROTO-22 (withdrawn).** Superseded by owner decision 609: the remote-search pair's contracts are accounted like any peer's, with no windows, floor, withheld reports or keepalive.

**D-PROTO-23 (proposed).** On Community HeadCheck's auth rows read a local store's holder where they read api: entries come from the holder's log routes (§7.9's Local stores), and the store's devices witness one another's pins, the holder among them, so a holder that shows two devices different logs is a FORK once they compare and one that withholds is PROOF OF WITHHOLDING by a peer's proof, with every other rule of 6.4 unchanged (owner decision 816). *Why:* owner decision 816's answer 10 has the holder sequence the log; HeadCheck already assumes its sequencer may fork or withhold, so only where it fetches changes.

**D-PROTO-24 (proposed).** A Community store's holder sends its store's hints itself, the `PushHint`s hosted evs and gkm would write and its log's `team` positions, on each subscriber's open `evs/store` stream, and asks api, by `POST /sidecar/hint` (Client; 1 to 64 items of `{sidecar_id, topic evs:<repo_id>, version, kind}`, the topic in the UUID form subscribers already match, with no hint bytes; any sidecar client as caller, bounded by 600 items a minute per network; QD-1571), to hint a subscriber whose lease is live and whose stream is closed, api running 6.8's script and §18.7's enqueue for it as an owning service, so its resident publishes the hint or §19.4's push sender wakes it; api serves no `team` version for a Community network (6.8's Local stores). *Why:* owner decision 816's "Indexer runs evs" keeps the protocol, and the holder cannot reach a sleeping phone's app, which only APNs and FCM wake; carrying no hint bytes leaves api the repo id and push sequence alone, and keeping `team` off api's path keeps a durable topic out of soft state.

**D-PROTO-25 (proposed).** On Community a Hello pin is the peer's `SidecarAdmit` in the device's current store, so sidecars of two stores compare no pins and witness nothing of each other, unless the person paired them, each island then admitting the other device for reach alone and pinning it by that admission (§7.9's pair row); otherwise two restricted sessions alone cross stores, each with a peer whose binding verifies on a Network contract of the network, pinned on first use and proven by no bearer token: a holder's pre-admission routes on its plain `evs/store`, which an island's holder narrows for another member device to the pairing route while its pairing is open, and between islands no pairing joins the listeners live ask with the dials to the asked host's listed entries (D-ACL-28); every other call and open is refused, a remote Harness's attach included, and nothing touching storage, keys, policy or deposits crosses (6.4's Local stores). *Why:* a joining, recovering, self-admitting or pairing device must reach a store's log, recovery wraps or pairing route before any admission exists, as it reaches api and gkm for a hosted store; owner decision 816 has an island's peers' listeners come from the live ask (DESIGN-COMPUTE.md §26.13; §17.11), and its answer 19 has paired devices admitted by each island's own signature after the person's comparison, for reach alone, so a pin there rests on no server's word; a client JWT shown to a peer would be a bearer that peer could replay at api; and anything wider would let a client that only api vouches for act on a person's device.

**D-PROTO-26 (proposed).** On Community HeadCheck's auth rows, vetoes and `proven` and `unverified` pins pass only between two sidecars of one current store; two of different stores, paired devices among them, compare only the generations and ref heads of the repos both read, so each island's log is witnessed by its own store's sidecars (6.4's HeadCheck). *Why:* `HeadCheck.auth` names one log by the network's id, which every island of a network shares, so pins of two islands' logs would read as a FORK; a field naming the store would change M2's frozen wire for a witness that adds little, an island's log being sequenced by its own device, whose compromise is that island's anyway.

**D-PROTO-27 (proposed).** Every `Signed` is a double signature, Ed25519 and ML-DSA-65 by halves of one seed over the same bytes, both of which must verify; layouts that held a 32-byte key hold the new key's hash, and `Signed.public_key` carries the key where a verifier may hold only that. *Why:* owner decision 821; 256-bit curves may be weak, and no one kind of signature is trusted alone.

**D-PROTO-28 (proposed).** A `Hello` carries the sender's identity-key signature over the session's exporter, for that epoch. A stream keeps its opening slot and holds new-epoch frames within credit for a fresh proof (QD-1864). *Why:* owner decision 821; connect's session proves only an Ed25519 key, and a binding read by itself passes through a party in the middle.

**D-PROTO-29 (proposed).** Between URnetwork's own ends, sidecars, edges and services, key exchange is X25519MLKEM768 alone, and a service's certificate chain is RSA or P-384 throughout. A platform connection uses Chrome's greeting and closes on any other group before sending application data (QD-1780). *Why:* owner decision 821's answer 4; a fallback to X25519 alone could be recorded now and read later, and a P-256 authority could vouch for a false host.

### 6.14 Open questions

**Q-PROTO-1.** [X8] How do server services push to clients in real time? **Decided by owner 2026-11-03 (owner decision 17):** (b), ControlId-sourced hints (§6.8), amending SUBPROTOCOL.md decision 6 (connect/SUBPROTOCOL.md:372-373) so the control id may send subprotocol frames to clients, never receive them (C12), plus an HTTPS long-poll fallback in v0. *Residual:* none.

**Q-PROTO-2.** May a sidecar share the device's client (X10, §5)? **Decided by owner 2026-11-03 (owner decision 4):** no. Each sidecar owns a Required client (§5.5, Q-CORE-1), and no sidecar role runs in the iOS tunnel (owner decision 87). *Residual:* none.

**Q-PROTO-3.** Which provide modes carry edge and share traffic (cross-cutting, X11)? **Decided by owner 2026-11-03 (owner decision 11):** (b), Service (6, C9, M5) for edges, authorized by §9's Find-recorded pair, and FriendsAndFamily (2) with a sealed source network (C13) for shares (§6.10.1). *Residual:* none.

**Q-PROTO-4.** Cross-cutting (§2.8, §11.14, §20.6). Should connect keep remote search's byte totals per contract, which show roughly how many search pages ran in each contract hour? **Decided by owner 2026-11-05 (owner decision 176):** (b), connect change C19 (§4.6), hiding up to five pages an hour by rounding the marked pair's reports up to 128 KiB, at ~5 MiB a day for a phone foregrounded in 20 separate hours, against the free tier's 30 GiB daily grant (config/all/pro.yml:88-89); §2.8's connect-5 states what remains visible (options (a), disclosure alone, and (c), shorter contract retention, not taken). **Amended by owner 2026-11-06 (owner decision 188), after the meta review's F18:** rounding each report did not hide one page once background, checkpoints or contracts opened after idle exits put a page across a step, so C19 reports each §6.10 window, both directions, at a floor F = 256 KiB covering five exchanges and the pair's scheduled background at its maximum, F plus 128 KiB steps past it, withholding every report to the window's end, with a keepalive a minute while the app is in the foreground: 512 KiB a window, ~10 MiB a day for a phone foregrounded in 20 separate hours and at most 13.5 MiB a day a pair; the same windows at a 128 KiB floor, which covers only the routine schedule, and the claim narrowed to 128 KiB quantization were not taken. **Amended by owner 2026-11-06 (owner decision 191), after the meta review's checks:** a search that finds the pair's foreground session lost (120 s with no Pong) re-establishes it at once by its own Hello, whose contract and successor keep that search's time in connect's rows, as connect-5 discloses beside a failover's window; waiting for the keepalive's re-establishment, which can stall a search up to a minute after an outage at the indexer's end, was not taken. **Amended by owner 2026-11-17 (owner decision 609), after the complexity review:** C19's window accounting goes, with its floor, withheld reports, keepalive and warm pairs; the pair's contracts are accounted like any peer's, so api's rows show when a phone searched through an indexer and how many 20 KiB exchanges it took, the fixed sizes still hiding pages from relays; keeping both and deferring remote search were not taken. *Residual:* none.

### 6.15 Departures from PLAN.md

- **PLAN.md:82:** edges are platform clients in Service mode, not clients per served network (owner decisions 11, 59; §13.14, Q-TLS-5).

### 6.16 Interfaces

- **Provides:** `sidecar.Subprotocol` (§4.4's `envelope_`, `rpc_`, `stream_`, `push_` and `codec_` files) with `Call`, `Handle`, `OpenStream` (a `net.Conn` with `CloseWrite`), `Listen` and `Subscribe`; `SidecarPublisher` (`sidecar/pushservice`); typed `Signed`, `SignedType`, `VerifySigned` and `VerifyPresenceCountersign` (`protocol/bridge`, §4.4); `HeadCheck`, `HeadCheckProof`, `witnessed_at` and the control-contract message rule; `CallOptions.Edge`, `Subprotocol.SendEdge` and the edge role's `HandleNoReply`, by which a sidecar calls and sends to an edge with no Hello (§6.4; owner decision 624); the code, topic, Hello feature and message registries; `PollResponse`; §6.10's accounting, remote search's contracts among it, and §6.10.1's contract mechanism.
- **Consumes:** §5's Required client, identity key, binding and `GET /sidecar/identity/<sidecar_id>`; §7.9's authorization log (AuthPin, entries from api or on Community from its store's holder, RecoveryVeto), its Local stores and island pairing (owner decision 816, answer 19), admissions, `IndexerSet` and `ServiceSettings.witness_bound_hours`; §9.6's listeners list, by which a joining device finds a holder; D-TRUST-10 (§2); §10.4's pins and §10.5's `gen/`; §11.9's ref statements, §11.10's push sequences and §11.14's remote rules; §8's hook, local policy, signed projection and §8.10's control contracts; §9's tickets and Find-recorded pairs; §4's connect changes (C13's seals); §17.9's `WindowDelegation`; §20's payer and escrow; §18.7's wake trigger, §18.8's lease and §19's push sender.
- **Subprotocol messages:** §6.11's services 0x00 and 0x02 (peer↔peer) and 0x01 (ControlId→client), and service 0x14's SEARCH pair (peer→peer: an app host to a search indexer, §11.14).
- **API routes:** `GET /sidecar/sync/versions?cursor=` (200 `PollResponse`, paged), `GET /sidecar/sync/<topic>?since=`, which serves `core` alone (§6.8's sync routes), and `GET /sidecar/sync/poll?cursor=` (≤25 s; 200 `PollResponse`); `POST /sidecar/wake {sidecar_id}` (another admitted device of the caller's member, on Community any other sidecar client of that member, api holding no admissions; hourly at most, whoever asks, 429 with `retry_after_ms` past it; §18's content-free wake on `core`); `POST /sidecar/hint {hints}` (a Community store's holder, 6.8's Local stores; owner decision 816); `POST /sidecar/close` (an ephemeral page's best-effort unload beacon, reaping that client at once; D-SDK-17). All are in sidecar/api/sidecar.yml, Client class except `/sidecar/close`: `sendBeacon` sets no Authorization header and Workers lack it (https://www.w3.org/TR/beacon/), so the key-origin iframe document sends, as a text/plain body, a 128-bit close capability minted with the ephemeral client (§7.7, §18.8), which authorizes only that client's close; the route is Public, a credential of its own kind (server/api/route_authz.go:23-26).
- **Tables:** PostgreSQL: §18.8's `network_client_lease` (api; MG1), one row per ephemeral client. Its poll writes `seen_time` only when `SET {scp_<clientId>}hb 1 NX EX 300` sets or errs, so at most once per 300 s while Redis answers; no poll writes `network_client`, whose `auth_time` keeps `ConnectNetworkClient`'s hourly refresh (server/model/network_client_model.go:3625-3634); `/sidecar/close` matches `close_sha256`. Redis: `{scp_<clientId>}ver`, `hint` and `n` (owners write by script, api for a Community holder's `POST /sidecar/hint`; residents and api read); api-13's `{sq_<network_id>}` rates count those hints; §18.7's `{scp_<clientId>}live`, `tok` and `ack`, and `{wakeq_<shard>}` (owning services, evs included, write; §19's push sender reads); §18.8's `{scp_<clientId>}hb` (api); `{svc_<listenerClientId>}` (sockets writes; CreateContract reads); `{wake_<sidecarId>}` (api's hourly limit, TTL 1 h).
- **Services and config:** resident publishers in server/connect behind `EnableSidecarPush`; `config/<env>/sidecar.yml`'s `push` gate and `urnetwork_edge` key, the `urnetwork-edge` network's id (§19.11).
- **Assumptions about other sections:** §5.4's `SidecarSettings.ProtocolSettings` carries `SidecarProtocolSettings`, its `head_alarm` event §6.4's alarms, and its status `witnessed_at` and each UNVERIFIED pin held; §2.8's EX6 lasts until M2's admission check; §7.9's presence row says which statements carry `Signed.webauthn` as a countersignature, and §16.6's countersign row checks it (owner decisions 185, 187); §11.10 creates each repo's push sequence in Redis at its master's `TIME` in µs × 1,000, a decimal string no script turns into a Lua number, so a loss restarts it above its old values beyond the masters' clock skew; §12.6's restore raises the zone serial above every value issued before the restore, §7.9 keeps `team`'s log position, and every other topic's version is a clock, whose fall is a gap, so §19.10 needs no step for them; §4 lists `sidecar/pushservice` (owner decision 104), and §4.6's C13 and §17.6's `EgressFlow` seal the source network in every mode, with the class; connect accounts remote search's pair like any peer's, §4.6's C19 withdrawn (owner decision 609); §11.14 pads every search body as its sizes rule states; §7.9 and §17 declare what a device verifies in `protocol/bridge`, §7.9's retain row that every sidecar, phones included, keeps the newest 1 MiB of entries a HeadCheckProof serves, its cascade which sidecars are parked, and §17.9 the share keys' `signer_id` and `key_id` as §6.9 gives them; §8.10 issues control contracts from M4, with the contract gate (§8.19, §23.6); §9.6 takes `StreamRejectCode`'s numbers (retry 1 to quota 5); §18.7 defines the wake trigger; §7.7's ephemeral mint inserts the `network_client_lease` row, and §7.8's enroll and auth-client responses return its `close` capability once; §22.5 tests the long-poll, `team` hints at `acl_enforcing` device clients, stable code numbers, the zero rule and the partial-reset rule, and FS-17 a relayed proof (desktop holder, peer and writer, the writer-holder contracts dropped; again with a phone holder serving it from its newest 1 MiB, and the writer stops at once), a relayed `unverified` pin with that proof dropped and with a gap wider than the phone's kept entries (the phone answers NOT_FOUND, the peer sends `unverified` and counts for no one, and the writer stops at `witness_bound_hours`), an R-X-Y-W chain, a copy cleared by its relayer's revocation, and a parked peer that counts for no one; FS-125 keeps its number, held with C19's withdrawn windows (owner decision 609). For Community (owner decision 816): §7.9's Local stores give the holder api's log routes, which 6.4's auth rows read, and §11.13.1's storage service sends its store's hints on each subscriber's `evs/store` stream and calls `POST /sidecar/hint` for a live lease whose stream is closed, keeping its push sequence above its earlier values across restarts as §11.10's is; §18.7's enqueue takes api as the owning service of those hints, and §18.6 gives an app's forwarding role its `team` positions and config reads from its store's holder; §9 carries `evs/store` and lets an unadmitted client of the network reach a holder for 6.4's pre-admission routes; §2.8's connect-4 and api-6 list the holder's hint requests; §22 tests a Community fork caught between two devices, a holder's withholding shown by proof, a phone woken by `POST /sidecar/hint`, a Hello refused between two islands' devices, and two paired devices holding an ordinary session, pinned by each island's admission, with no auth row between them (D-PROTO-26).

### 6.17 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| ControlId pushes forged over P2P | Low | High | Carrier guard; C3 in M1 |
| One stalled pack resets a peer's streams | Medium | Medium | Keepalive, reset codes, RPC retry |
| Redis load from fan-out and a pattern on every master | Medium | Medium | Class-$ trigger, `EXPIRE NX`, coalescing; §19 load test |
| Redis loss drops hints, subscription leases and evs push sequences | Low | Medium | Sequences restart above old values beyond the masters' clock skew, and clients take a jump or a clock version's fall as a gap and resync; holders re-create leases hourly (§11.10; owner decision 136) |
| Ack-and-discard hides misconfigured peers | Medium | Medium | App responses; ENCRYPTION reason |
| Edge or share contracts minted as Network, or FriendsAndFamily IP past its grant | Medium | High | D-PROTO-9; C18 per flow, off on sdk providers; §22 tests |
| First-contact key substitution in M1, before admissions | Low | Critical | C15 and Hello's check in M1; admissions from M2; EX6 (§2.8) |
| No witness for a writer: weekend CI, a lone cloud agent, an absent team | Medium | Medium | Agents witness too, over control contracts; alarm at 24 h; shared writes stop at `witness_bound_hours`, up to 168 h (owner decision 129) |
| A relaying server withholds a revocation and drops cross-split traffic; stale writers witness one another and keep sealing to the removed reader | Medium | High | A HeadCheck path from a holder, direct or within 8 hops through peers relaying `proven` or `unverified`, stops the writer: at once with a proof, at `witness_bound_hours` without one (dropped, or a gap wider than the newest 1 MiB of entries the holder keeps); each round includes peers of other members (§6.4); where no path crosses, owner decision 129's bound does not hold, as §2.8 states |
| Memory across hundreds of peers | Low | High | Per-process caps; mobile defaults |
| A Community store's holder shows two devices different logs, or a device's only peer is the holder, which then has no witness against it (owner decision 816) | Low | High | Devices of one store compare pins (FORK) and relay proofs (6.4); the holder is the person's own device; agents witness too; personal networks have no bound (§2.8) |
| A client that only api vouches for, a server-minted one included, takes one of 6.4's two cross-store sessions on Community: reads a store's log and its member's recovery wraps, asks an island's device to pair, or asks an island's listeners and dials its listed entries (owner decision 816, answers 19 and 24) | Low | Medium | the log is id-level and the wraps open only under the member's code; a joining device compares the safety number before any admission, and a pairing the pairing number on both devices, the pairing route answering only while pairing is open and admitting for reach alone; a listeners answer gives what the listeners rule already opens to every client of the network, never own-view entries; attach and everything else stay refused; a revoked device loses both with its client, which the revoking device removes at api (§7.10) |
| Paired devices witness nothing of each other's island logs, and an island's log has no witness where its device admits no other sidecar (owner decision 816's answer 19; D-PROTO-26) | Medium | Low | an island's holder is the island's own device, whose compromise is that island's anyway; a paired device reads none of the other island's storage, so it trusts no head there to need a witness; a network store's devices witness one another fully |
| A compromised sidecar of a Community network floods its network's phones with wakes through `POST /sidecar/hint` | Low | Low | 600 items a minute per network; §19.4's one wake per 10 s per client; content-free; a removal at api ends its token (§7.10) |
| Relays time remote searches and count their pages, and api's rows show when a phone searched through an indexer and how many exchanges it took | High | Low | Fixed sizes hide each page's content and length; the rest is disclosed in §2.8's connect-5, as evs-26 discloses "search more" (owner decision 609) |

### 6.18 Phasing

- **v0 (M1, same network).** Hello with M1's identity check, RPC, chunking, typed `Signed`, the numbered codes, hint push, the long-poll fallback with `PollResponse` and §18.8's lease (MG1), `POST /sidecar/close`, and `connect.ProtoCodec`; C3, C12 and C15.
- **M2.** Hello checks admissions; scheduled HeadCheck over auth pins, generations, ref heads and vetoes (§7, §10, §11), with the `proven` and `unverified` relays and owner decision 129's witness alarm and stop; the wire freezes. With §11.13.1's islands (owner decision 816's answer 17): Hello's store-scoped pin (D-PROTO-25) and HeadCheck's auth rows from an island's holder (D-PROTO-23); the cross-store listeners ask comes with DESIGN-COMPUTE.md's listeners at M13a.
- **M4.** C13's seals (D-PROTO-19), with §17's bridge; control contracts (D-PROTO-18) with §8.10's contract gate, since from then a network's document can cut every other witness path.
- **M5-M6.** Streams with §9's `tls/`, and the pooled codec if measured worthwhile; Service edges (C9, M5); FriendsAndFamily shares with C18 (M6); same-network P2P, on unless the network's `direct_links` is off (owner decisions 296, 1593); with §11.13.1's network store at M5 (owner decision 816's answer 17), a holder's pre-admission session on `evs/store` (D-PROTO-25), its hints on its streams (D-PROTO-24) and its devices witnessing one another (D-PROTO-23); with island pairing at M5 (answer 19), paired devices' sessions under each island's admission and D-PROTO-26's HeadCheck rule.
- **M8.** `POST /sidecar/wake`, wakes through §19's push sender for unacked hints (§18.7), and `team` hints to `acl_enforcing` device clients, with §18's mobile hosts (owner decision 88); `POST /sidecar/hint`, by which a Community holder has api wake its sleeping phones (D-PROTO-24; owner decision 816).
- **M10 (v1; owner decision 169).** The SEARCH pair, Hello's feature bits 0 and 1 and the control class's acceptance of SEARCH, app hosts asking from the later of M10's and M8's exits (§18), the pair's contracts accounted like any peer's (owner decision 609); their bytes freeze at M10's Gn-out, additive to M2's wire.
- **Later.** [Logical lanes (C7)](DESIGN-DEFER.md#repo-c7-logical-lanes), and [stream resume](DESIGN-DEFER.md#proto-stream-resume).
- **Deferred.** DESIGN-DEFER.md holds an entry for each Later item, linked above, and for [this section's v1 set](DESIGN-DEFER.md#proto-v1) (owner decision 587).
