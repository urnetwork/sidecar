## 9. Abstract socket listeners and the scheduler

### 9.1 Purpose and scope

This section owns PLAN.md's abstract socket listener (PLAN.md:67-69): the `<net>:<name>` grammar and name blinding, registration, find-listener and accept (PLAN.md:82), the scheduler, the `sockets` service, the Go API, `ur share`, `evs/store`, the socket through which a Community store's holder serves the network's sidecars and islands pair (owner decision 816), the listeners list, by which a network's clients see who listens on a name (owner decision 816's answer 23), and gate, quota, overload and metrics hooks. §6 owns streams and contract modes, §7 and §8 the config repo, policy and projection (X3), §13 the TLS front, §14 and §15 mail, §17 forwards and invites. Each connection reaches one listener; group fan-out is §15's.

### 9.2 Requirements

| Id | Requirement | Source |
|---|---|---|
| R-SOCK-1 | Publish that a client listens on `network:name` | PLAN.md:69 |
| R-SOCK-2 | Reach one of many listeners via a fair scheduler "similar to socket reuse on linux" | PLAN.md:69 |
| R-SOCK-3 | The TLS edge does find-listener and accept | PLAN.md:82 |
| R-SOCK-4 | Reach controlled by client, group, network | PLAN.md:74 |
| R-SOCK-5 | Renames and reclaims never move or capture registrations | `server/controller/account_controller.go:13` |
| R-SOCK-6 | Service off the data path; load-aware for uneven listeners | derived |
| R-SOCK-7 | TLS edge by tier, as §20.4 gives it (PLAN.md: 1/20/200); forwards unlimited | PLAN.md:358-359; owner decision 911 |
| R-SOCK-8 | One naming rule for §13-§15; Go adapters; CLI and MCP hooks | PLAN.md:17-20; derived |
| R-SOCK-9 | Internal names hidden from servers; gates read only the signed projection, and of a Community network none, checking only that both ends are its clients | owner decisions 3, 67, 72, 816 |
| R-SOCK-10 | `ur share add` makes a link that `ur share get` redeems at most `--count` times; file transfer counts toward the transfer balance | cli/UI.md:35-38, :97; R-CTX-31 |
| R-SOCK-11 | A Community store's holder serves its storage service's routes to the network's sidecars end to end, the holder judging each caller by its verified identity against the store's config | owner decision 816 |
| R-SOCK-12 | The service lists, to a network's own clients alone, every client currently listening on a name in that network, with each registration's mark and fields, blinded names staying blinded; devices find a Community store's holder and its mail receiver so, api keeping no row of either | owner decision 816, answer 23 |

### 9.3 What exists today

- No repo has a listener registry, accept handshake, scheduler or client-to-client stream ([R:connect-transport] §2.10); sdk listeners are "future work" (`sdk/SOCKET.md:7`).
- Substrate: ids ≥1024 and inline non-blocking handlers (`connect/subprotocol.go:46-50`, `:78`); 16 KiB frames and a 60 s ack timeout (`connect/transfer.go:1722-1724`, `:904`); receivers get the source id and `Peer{ProvideMode, Roles, Principal}` (`:608-619`); residents drop forwards not from their client (`server/connect/resident.go:4950`).
- Precedents: HMACed contracts (`connect/transfer_contract_manager.go:291-317`); Redis 8.10.2 hash-field TTLs (`xops/main/ansible/playbook-redis-clusters.yml:634`); Lua helpers (`server/redis.go:955-966`).
- Removal revokes, deletes provide keys and sets `{X}c_removed` for the client and its active descendants (`server/model/network_client_model.go:1485-1612`, `server/model/client_close_model.go:54-66`); connect consumes the flag (`server/connect/key_event_subscriber.go:129`). The 30-day idle marker skips it (`server/model/network_client_model.go:4315-4340`); idle clients hold no lease. Child tokens fail once an ancestor is inactive (`server/session/by_jwt.go:678-699`).
- warp lbs proxy to same-host blocks with `least_conn` (`warp/warpctl/config.go:1644-1665`) on every lb host (`warp/services/services.go:521-551`).

### 9.4 Addresses and namespaces

**Reserved host (QD-1517, QD-1518).** Reserve every `programs-` label for §13.9. Refuse ordinary `tls/` listeners and DNS owners, including in `ScreenHost` and `ValidateListen`.

```text
address = [ net ":" ] name     ; no net: the caller's network; ur/ names: urnetwork-edge
net     = dns-label            ; a §12 label or alias (X5)
name    = seg *7( "/" seg )    ; 1-8 segments, <= 112 bytes: <net>:<name> fits §6's 128 B target (10-char label)
seg     = 1*63( %x61-7A / DIGIT / "-" / "_" / "." ) / "@"   ; not "." or ".."
                               ; uppercase ASCII folds to lowercase; other bytes are refused
; reserved first segments: tls, smtp, c (retired: invites use §17's IP path, owner decision 86), ur, sys,
; share (9.9's `ur share` only, blinded), evs (evs/store only, in plaintext: 9.9's store socket, owner
; decision 816), single characters and "_"-prefixed segments; new namespaces need a §9 amendment
```

- **Canonical key `(network_id, name)`.** §12 resolves `<net>` per call (legacy names only interactively, D-DNS-2), and stored state holds the id, so renames move nothing.
- **Blinding (Q-SOCK-4, D-SOCK-13).** Edge names (`tls/`, `smtp/`, `ur/`), public anyway (SNI, DNS, MX), and `evs/store`, which names no content and must be found before a sidecar reads its store's config (9.9; owner decision 816), reach the service in plaintext; others only as the token paths below, like evs paths (owner decision 2), sealed for listings; the service refuses other plaintext names. The keys derive from `K_sock`, the config repo's 32-byte socket-name key, which every admitted sidecar reads (§7.9; agents and overflow member devices by wrap, owner decisions 114, 144). On Community each store's config holds its own `K_sock`, so a name an island's sidecars blind reaches only that island's, a device paired with it holding no key of its config and dialing only the names its pair's reach answer gives it, by token path, never `K_sock` (9.9's Pairing), and one under the network store's only the sidecars that read it (owner decision 816).
- **Rotation.** `K_sock` rotates on the key-holder changes that make §11.6's path epochs due, in classes of its own: a member's or member device's removal and compromise retirements at once; other key-holder shrinks and authorization expiries (§7.9's expiry identities) at most daily (a reap of an agent its live Delegation covers is none). The path epochs themselves are all batched (owner decision 585), and these classes stay as they are. Only config writers change it (§8.8), so it rotates in the next writer head, republishing the projection, which on Community its store's holder keeps, no gate reading it (§7.9's Local stores; owner decision 816); without a writer online it waits, and member devices alarm 24 h after the trigger (`socket_key_overdue`), once for each; the config follower's status names the time it fell due until a head has rotated the key, `ur status` prints it under the network and an app's team state carries it. No person's save is waited for: the device that made the removal saves the head at once, and every config writer's device that is on watches for a rotation still due and saves one after a random delay of up to a minute, and again 10 min later while no head has rotated the key, so a device that was off does what it missed; each plans on the head it finds, so of several one rotates. The file keeps the log position and the time of the newest rotation (`covered_n`, `covered_ms`; 8.8), so no head rotates again for a holder who left before the present key was made. A rotating head keeps the previous key in the `socket/key` file with `rotated_at_ms` (§8.8). Listeners register both paths until `rotated_at_ms` + 10 min by their own clock, so §2.8 sock-1's 10 min holds even with no writer online, and a lister tries the previous key while the file holds it. The overlap is kept at the gates too, wherever they read a projection, so never on Community: while the file holds a previous key, compile writes a second target under that key beside each `sock:` target, and the first writer head at or after `rotated_at_ms` + 10 min clears it; a requested grant's `sock:` entry is a literal token path with no second path, so it works while listeners register that path, through the overlap, and then its subject requests again (§8.8; owner decision 334).

```text
keys   K_tok = HKDF-SHA256(K_sock, salt network_id, info "urnetwork-sidecar-v1/socket-token"), 32 B; K_seal the
       same with info "urnetwork-sidecar-v1/socket-seal"
token  t_0 = network_id (16 B); t_i = HMAC-SHA256(K_tok, t_{i-1} || seg_i)[:16], seg_i lowercased;
       name_token = t_1 || ... || t_n, as in §8's AclRows
seal   sealed_name = nonce[24] || XChaCha20-Poly1305(K_seal, nonce, pt = name || 0x00 to 112 B,
       ad = network_id || name_token): 152 B, a random nonce per seal; names hold no 0x00
open   a lister tries the newest K_sock, then within a rotation's 10 min overlap the previous one, strips the
       0x00 padding and keeps a name only if it re-derives name_token
```

| Namespace (owner) | Form, example (`acme` is an alias) | Listen; dialer | Stream protocol |
|---|---|---|---|
| TLS endpoint (§13) | `tls/<port>/<host>`, `acme:tls/443/blog` | approved `listen`, and `publish` on `dns:<host>` (§13.9); tlsedge | `tls`, passed through (X1, D-TLS-1) |
| Inbound mail (§15) | `smtp/<port>/<host>`, `acme:smtp/25/mx` | approved `listen`; mxedge | `smtp-starttls`, ending in the receiver (X6) |
| Platform (§13-§15) | `ur/<service>`, `ur/smtpedge` | `urnetwork-edge` clients; any enrolled client, authorized by the service (§14.5), not §8 | per service |
| Application | any other, `acme:db/primary` (blinded) | `listen`; `dial` within the network (other networks use IP, §6.4) | the listener's |
| Share (9.9) | `share/<token>` (blinded) | `listen` by `ur share add`, `exclusive`; `dial` by `ur share get`, within the network | 9.9's share header |
| Store (9.9; owner decision 816) | `evs/store` (plaintext) | `listen` by each Community store's holder, under protocol `evs-store`, version 1 (QD-1714), marked `network` or `island` with its store Genesis's hash, which 9.6's listeners list shows; `dial` naming one holder, by the network's clients alone; no §8 grant at either end | 9.9's store header, then HTTP or hints |

`ur/` Finds cross networks, as the names resolve to `urnetwork-edge`. `<host>` is `@` or one LDH label (`blog`, `api-dev`), as a wildcard certificate covers one label; a v1 Team scope (Q-TLS-3; owner decisions 40, 58) adds `<label>.<scope>` hosts within one 63-byte segment (`smtp/`: `mx.<scope>`), and deeper names are refused. Custom domains (§12) alias such hosts. `<port>` has no leading zeros: `tls/` takes §13's 443, 8443, 8883 and 5671 (owner decision 121), `smtp/` 25. Owners register `ValidateListen` (quota, certificate, port, host depth, the scope against the projection and, in a member scope, its consented devices, §8.5; owner decision 126; for `tls/`, a `raw` application mode only under a publish grant whose audience is `public` or `link`, §13.7) and `FirstListen`/`LastUnlisten` hooks, which stay seams with no DNS consumer: a zone's `*` and `@` address records follow its grants, never its listeners (§12.7; owner decision 335).

### 9.5 Registration

A registration is a lease on `(network_id, name, listener_client_id)`, at most one per client and name, since one connect client serves a client id (§5).

```go
// POST /socket/registrations (JSON, sidecar/api/sidecar.yml): the client's full set, so listen,
// heartbeat, drain and unlisten are one idempotent call; a set over 1,024 entries goes as pages
type SocketRegistrationsArgs struct {
    SetVersion    uint64                `json:"set_version"`   // per client, increasing; a set's pages share
                                                                // it; older sets are refused
    KeyStart      []byte                `json:"key_start"`     // this page is the whole set within name keys
    KeyEnd        []byte                `json:"key_end"`       // [key_start, key_end); empty: unbounded
    Registrations []*SocketRegistration `json:"registrations"` // <= 1,024, sorted by name key (name, or
                                                                // name_token for blinded names)
}
type SocketRegistration struct {
    Name       string      `json:"name"`        // tls/, smtp/ and ur/ names, and evs/store (9.4)
    NameToken  []byte      `json:"name_token"`  // other names: the token path, 16 B a segment
    SealedName []byte      `json:"sealed_name"` // with name_token: 9.4's 152 B seal
    ListenId   *connect.Id `json:"listen_id"`   // random per Listen; older tickets refused
    Protocol   string      `json:"protocol"`    // default "tcp"; one protocol per group
    Version    int         `json:"version"`
    Alpn       []string    `json:"alpn"`        // tls/: ALPN ids served
    AppMode    string      `json:"app_mode"`    // tls/: "http" (default; h2, http/1.1 or no ALPN reach §13.7's
                                                 // HTTP front, D-TLS-13) or "raw"; evs/store: "network" or
                                                 // "island" (9.9); other names: ""
    Weight     int         `json:"weight"`      // default 100, 1-1000: relative share
    MaxStreams int         `json:"max_streams"` // default 256: hard cap at the listener
    Exclusive  bool        `json:"exclusive"`   // refuse later registrations
    Affinity   bool        `json:"affinity"`    // honor affinity keys (9.7)
    Serving    bool        `json:"serving"`     // default true; false keeps the lease, takes no tickets
    Draining   bool        `json:"draining"`    // no new tickets; issued ones accepted
    Inflight   int         `json:"inflight"`    // load report
    StoreGenesis []byte    `json:"store_genesis"` // evs/store: SHA-256 of its store's Signed Genesis, 32 B (9.9;
                                                 // owner decision 816's answer 23); other names: empty, left
                                                 // out of the JSON (QD-1714)
    Claim      []byte      `json:"claim"`       // §6 Signed by the identity key, purpose socket-registration, over
                                                 // (network_id, name or token path, listen_id, protocol, app_mode,
                                                 // store_genesis, and program_share for a program page's host, whose
                                                 // host it is, for at most an hour: DESIGN-COMPUTE 29.11); Find
                                                 // returns it with tickets for the dialer's check, and the listeners
                                                 // list with each listener (9.6)
    CertifiedNames []string          `json:"certified_names"` // tls/: the custom hosts and aliases mapped to this
                                                 // name for which the listener has an unexpired certificate
                                                 // installed; outside the signed claim, since they only route
    AcmeNames      []*SocketAcmeName `json:"acme_names"`      // tls/: the names it holds a pending TLS-ALPN-01
                                                 // challenge for, each {name, claim_seq}: the account lock's
                                                 // claim it answers under (§13.8)
    GrantExpireMillis int64        `json:"grant_expire_millis"` // tls/: the expiry it states, Unix ms, which the
                                                 // time box of a network that keeps its own log reads in
                                                 // place of a publish grant's (D-TLS-16): its listener states
                                                 // its own grant's end at each call, or
                                                 // SocketPublishNoEndMillis, the year 2200, for one that never
                                                 // ends; refused past or absent, beyond the cap of the
                                                 // network's plan, 7 days on Community, 24 h on probation on
                                                 // every plan and none above, and on any other namespace;
                                                 // kept with the lease and carried as its tickets'
                                                 // grant_expire_time_millis; a hosted network ignores it; outside
                                                 // the signed claim; 0 states no grant (QD-1576)
}
```

- **Pages.** A call carries at most 1,024 entries and takes one bucket token (9.10); a larger set, unlimited in size (owner decision 66), goes as pages over consecutive key ranges under one `set_version`. Each page is the whole set within its range (an entry outside it refuses the page), so entries it lacks there unlisten at once, and an eager report sends only its own page.
- **Re-check.** Each call re-checks the projection (9.10), on Community only that the caller is the network's client (owner decision 816), and quota per entry and recreates missing state, so Redis loss heals in one heartbeat; an entry answered `revoked` closes with its streams. The service judges a page on one verified state and stamps each lease with the listener's `sidecar_id`, the authorization log position it was admitted at, which a Community lease lacks, and the page's `set_version`. A removal for cause leaves a tombstone in the group for 10 min, and an unlisten one for 60 s: a later write admitted below the tombstone's position, or from an older set, is refused, and the caller of a write fenced by a position its process has not reached is answered `unavailable` with `retry_after_ms`, its page's other entries applied (DESIGN-DETAILS.md section 13).
- **Certified and ACME names.** A `tls/` registration may list the custom hosts and aliases it is certified for and the names it holds an ACME claim for. §13.9's `ValidateListen` holds both to rows, a certified name to the sidecar's unexpired certificate row and an ACME name to the account lock's claim that sidecar holds, drops what the rows do not bear out and never refuses the entry for them, so a listener keeps its network names; a list past its count, a setting, is malformed (DESIGN-DETAILS.md section 17, 17.2.10).
- **Lease.** Heartbeats every 15 s ± 20% carry load, and eager reports follow in-flight moves ≥ max(8, 25% of `max_streams`), at most every 2 s; leases are 45 s hash-field TTLs whose expiry stops tickets, not streams.
- **Unlisten** stops tickets at once (a racing ticket gets `retry`, the `tcp_migrate_req` analog); **drain** ends at zero in-flight or after 30 s (cloudflared's default, [R:ext-edge] §2.8), resetting the rest.

```proto
message SocketHint {             // §6 0x1001, topic `sock`: the client calls registrations at once, and the
                                 // answer is authoritative; version: a per-client sequence from the service
                                 // clock (ms), which Redis loss cannot lower
  SocketHintKind kind = 1;
  bytes listen_id = 2;
}
enum SocketHintKind {
  SOCKET_HINT_KIND_UNSPECIFIED = 0;
  SOCKET_HINT_REVOKED = 1;       // a grant was revoked or §21 suspended the name
  SOCKET_HINT_DRAIN = 2;         // forced drain
}
```

### 9.6 Find and accept

The service never contacts the listener; the dialer presents a Find ticket in the §6 OPEN (D-SOCK-4).

```text
dialer               sockets service               listener L1 / L2
  | POST /socket/find --> | projection: dial? pick (9.7) |
  | <-- [ticket L1, ticket L2]                         |
  | §6 OPEN{ticket L1, early data} ---------------> L1 admits
  | <------------------------------- ACCEPT | REJECT(code)
  | retry/busy/5 s timeout: OPEN{ticket L2} ------> L2
  | both fail: Find with the failed tickets (<= 3 Finds)
```

**Find** runs in order, and a refusal signs nothing (D-SOCK-15):

```text
step  check (service)                                                           refusal
1     the calling client's control-plane bound (9.10)                           unavailable, retry_after_ms
2     the newest verified projection allows the dial (9.10), checked before     denied
      the group is read, so refusals hide names; on Community, that both ends
      are the network's clients
3     the paying network (§20.6: the listener's for edge Finds, else the        quota
      caller's) is not spent in §20.7's OverLimit set, re-read every 5 s;
      on evs/store a spent caller is answered instead, its ticket marked
      direct_only, which its dialer takes on a direct path alone (§20.6;
      QD-1573)
4     pick (9.7), then the listener check: the service signs only for a         no_listener; busy;
      listener its own newest state allows, judged on its lease's stored        unavailable
      sidecar_id, removing one it refuses for cause, and gives no ticket for
      one admitted at a position above its own: unavailable when none of the
      picked can be judged (DESIGN-DETAILS.md section 13); on Community, any
      live listener that is the network's client
5     sign the primary and backup tickets; edge and ur/ Finds write the {svc_} pair, a tls/ or smtp/
      pair only at or above the floor a removal left
```

```proto
message SocketTicket {           // signed: <= 370 B with a 112-byte name and dialer_sidecar_id, or an 8-segment token path
  bytes ticket_id = 1;           // 16 random bytes, single use
  bytes network_id = 2;
  string name = 3;               // tls/, smtp/ and ur/ names, and evs/store
  bytes listener_client_id = 4;
  bytes listen_id = 5;           // 16 B
  bytes dialer_client_id = 6;    // edges: one of the caller's K clients
  bytes dialer_network_id = 7;
  uint64 issue_time_millis = 8;
  uint64 expire_time_millis = 9; // issue + 30 s
  uint64 policy_version = 10;    // §7.9 log position n that allowed it, at or after any GrantActivate; 0 on
                                 // Community, whose log the service never holds (owner decision 816)
  bytes grant_id = 11;           // projection or requested grant: receipts, revocation
  bool backup = 12;
  uint64 grant_expire_time_millis = 13; // streams end here; 0: none; ur/: issue + its service's grant
                                 // length, 60 min by default (ur/smtpedge: 125 min); a Community tls/
                                 // name's: the expiry its registration states (9.5; QD-1576)
  bytes name_token = 14;         // other names: the token path (9.4)
  reserved 15;                   // withdrawn policy_delta_seq
  bytes dialer_sidecar_id = 16;  // 16 B, ur/ tickets alone: the dialer's sidecar, its listener's subject (owner
                                 // decision 560; ur/ tickets, below)
  bool direct_only = 17;         // evs/store alone, a spent network's (Find's step 3, §20.6): its dialer
                                 // refuses a relayed path (QD-1573)
}
message SignedSocketTicket {     // in StreamOpen.ticket (<= 512 B); purpose socket-ticket
  string key_id = 1;             // the service key of signature, Ed25519: evidence alone
  bytes ticket = 2;              // SocketTicket
  bytes signature = 3;
  bytes mac = 4;                 // what admits (owner decision 821): HMAC-SHA256(ticket_key,
                                 // "urnetwork-sidecar-v1/socket-ticket" || 0x00 || ticket), 32 B
}
```

**Find's request.** `POST /socket/find` carries `protocol`, `min_version` and `alpn`, 9.7's filter, and, for a dial tlsedge resolved through the custom-host map or the alias table, `server_name`, the hello's server name, empty for a name under the network's own zone; §2.8's sock-2 lists them (DESIGN-DETAILS.md section 17, 17.2.10). A dial of `evs/store` adds `holder`, the `sidecar_id` of the holder it names (9.9; owner decision 816).

**Listeners list (owner decision 816's answer 23; D-SOCK-21, D-SOCK-22).** Beside Find, which picks a listener to dial, a client asks who is listening: `POST /socket/listeners` answers every client currently listening on one name in the caller's own network, which `GET /socket/list`, a listing of names, does not. It is how a Community device finds its network store's holder and the islands it may pair with on `evs/store`, and its network's mail receiver on `smtp/25/mx`, api keeping no row of either:

```text
request  {name | name_token, cursor}: a plaintext name (tls/, smtp/ or evs/store, 9.4), or for a blinded
         name the token path the caller would dial, so a blinded name stays blinded and the service learns no
         name it does not already hold; a <net>: prefix and ur/ names, which name another network, answer 400
answer   {listeners: [{listener_client_id, sidecar_id, listen_id, protocol, version, alpn, app_mode,
         store_genesis, serving, draining, claim}], cursor}: every live lease of the name's group (9.8), at
         most 1,024 a page in lease-key order, with the mark app_mode carries (network, island or, on the
         old holder of a store that moved up, moved on evs/store, §11.13.1) and each registration's other fields, its load, weight, ejection state and certified and
         ACME names left out, which only route; claim is the Signed registration, which the caller may check
         against the listener's binding before acting (§5.5); a lease past its 45 s TTL is gone, so a
         listener that is offline is never listed, and the answer is a snapshot, true when read
who      only the network's own clients, by the service token every /socket/ route takes (9.8), on every
         tier, with no §8 grant, as for GET /socket/list; one bucket token a page (9.10)
uses     on Community, the evs/store entry marked network names the network store's holder and its Genesis
         hash, which a joining device holds the store's Signed Genesis to (§7.9's discover and join rows),
         and those marked island name the devices a person may pair with (§7.9's pair row); a Community
         device lists smtp/25/mx before it listens there, refusing to start while another client of the
         network listens, and lists it again right after it registers: a device not yet serving withdraws
         if another there is serving or, neither serving, if its sidecar_id is the higher of the two, and a
         serving receiver never yields, raising an alarm naming another it finds there at its hourly re-list,
         for the person to move the mail repos or revoke it; so the network keeps one receiver, which moves
         only by the wizard's migration of the mail repos (§15.4), with no registration time compared;
         mxedge's Finds are unchanged
```

**`ur/` tickets (owner decision 560).** A `ur/` ticket names its dialer's sidecar in `dialer_sidecar_id = 16`, 16 bytes, which the service fills at Find from the `ur_sidecar_id` of the caller's service token, which it has already authenticated (9.8's service tokens; owner decision 588), and signs with the rest; `tls/`, `smtp/` and edge tickets leave it empty, edges naming no sidecar. smtpedge reads the stream's subject from the admitted ticket, with no client-to-sidecar lookup or cache, and judges §8's `mail_send` for it (§14.5), a `ur/` stream whose ticket names no dialer sidecar answering TRY_LATER, failing closed; every `ur/` listener may read its subject the same way. The field adds about 18 B, within `StreamOpen.ticket`'s 512 B.

**Edge Finds.** A `urnetwork-edge` caller sends its K client ids, and each ticket's `dialer_client_id` is `ids[h(listener_client_id) mod K]`, so a listener's edge streams share one client (§13.6). Edge and `ur/` Finds set §6.10.1's pair, field `<dialer_client_id>` of `{svc_<listener_client_id>}`, under one of two rules. A `tls/` or `smtp/` pair is written with a TTL of the lesser of the grant's remaining life and 15 min; a registration call that accepts an edge entry of the client renews its pairs, at most every 5 min a process; and a removal leaves a floor that refuses a write allowed at an older position, so a revoked, removed or dead listener's pairs end within 15 min whatever any sweep did (owner decision 338). A `ur/` pair lives its service's grant length, refreshed per Find: grant length is per `ur/` service, 60 min by default, and `ur/smtpedge`'s is 125 min, `grant_expire_time_millis` = issue + 125 min with a `{svc_}` TTL of 125 min, §14.4's 2 h of DATA plus 5 min for the ticket's 30 s, the pre-TLS exchange and `SmtpOutcome`. Contracts keep §6.10.1's rule and roll at their 60-minute deadline while the pair lives, and the edge's own timers still end the connection at §14.4's 30 min, or 2 h in DATA mode, so the longer grant adds no longer session. Revocation or the last edge unlisten deletes a pair.

**Listener admission** runs in order; step 6 is owner decision 6's local evaluation:

```text
step  check                                                                         refusal (StreamRejectCode)
1     the MAC verifies under the ticket_key this listen's registration response gave   invalid
2     listener_client_id is this client; listen_id is current                       invalid; retry
3     dialer_client_id is the Required session's source, always; it passed §6.4's   invalid
      Hello check unless dialer_network_id is urnetwork-edge (edges send no Hello),
      and an edge ticket names a tls/ or smtp/ name
4     unexpired by local clock plus the server_time offset; ticket_id unseen,       invalid
      kept until expiry
5     in-flight below max_streams; §20 has not stopped new streams (§20.6)          busy; quota
6     its own evaluation of the config repo, at the ticket's log position or        denied
      later (§7.9), allows the dial; on Community, of its store's config at its
      tip, and on evs/store the holder's admission check (9.9)
7     ACCEPT, keeping the ticket as reach evidence (§16); the stream ends at
      grant_expire_time_millis or revocation, or sooner as the grant this device's own
      config allowed it by ends, or its dialer's admission, unless another grant allows
      it (I-5); each wait read again after a sleep or a clock step (§17.8; owner
      decision 798)
```

**Ticket keys (owner decision 821; D-SOCK-23).** The response to a listen's first registration carries `ticket_key`, 32 random bytes that the service draws for that `listen_id`, keeps in its lease and gives the listener again at each heartbeat, over TLS that has no X25519 fallback (§6.9); a lease that Redis lost takes a fresh one, and a listener takes a ticket under the newest it holds or, for 60 s, the one before. A ticket's MAC under it admits, so whoever finds the service's Ed25519 key forges no ticket; the signature stays in the ticket as reach evidence (step 7), which a record's reader weighs as the service's word and no more. A MAC keeps a ticket inside its 512 B, where a double signature would add 3.4 KB to every stream's open.

**Replay set (owner decision 694).** Step 4's seen ticket_ids are held in memory, per listener, each until its ticket expires. A listener draws a new listen_id at every Listen (9.5) and nothing stores one, so after a restart every listener is new: an open connect replays from before the restart (§6.9's session recovery) carries a ticket naming the old process's listen and meets step 2's retry, or no target before the daemon listens again, and its opener resets the stream on any reject after its open was answered. Within a process, listeners and their replay sets outlive a reconnect, so a replay onto the same listen meets step 4. A listener that ever keeps its listen_id across a restart must keep its replay set with it; the sockets component's restart test fails the day one does.

**Dialer.** Before OPEN, a sidecar dialer checks the ticket's claim against the listener's Hello binding and the listener's `listen` grant in its own config (owner decision 3), on `evs/store` that the listener is its store's holder (9.9) and, for a ticket marked `direct_only`, that the path is direct, refusing a relayed one before its Hello (step 3; QD-1573), and on a blinded name a paired device's reach answer gave it, that the listener is that device, whose `listen` grant it cannot read (9.9's Pairing; owner decision 816's answer 19). Each attempt waits 5 s: `retry`, `busy` and timeouts try the next ticket, `denied` stops, `quota` waits `retry_after_ms`, `invalid` refetches once. These are §6.7's `StreamRejectCode`, one to one: `retry` 1, `busy` 2, `denied` 3, `invalid` 4, `quota` 5; 0, unspecified, is a protocol error, taken as `invalid` (§6.11). The next Find carries the failed tickets, which the service verifies, so only holders report. A report excludes the listener for that dialer; ejection for all needs reporters from 2 networks within 30 s, read literally: reporters whose `dialer_network_id`s differ, so ejection and `ejections_total` act on `ur/` names only, and other namespaces rely on exclusion, the backup ticket and the 45 s lease; edges report only accept timeouts. Both last 30 s per consecutive ejection, up to 300 s, for at most half a group (Envoy's defaults, https://www.envoyproxy.io/docs/envoy/latest/api-v3/config/cluster/v3/outlier_detection.proto).

### 9.7 The scheduler

Each Find runs weighted power of two choices (P2C; owner decision 65), which stays effective on stale load where least-loaded herds (Mitzenmacher, IEEE TPDS 11(1), 2000, https://www.eecs.harvard.edu/~michaelm/abstracts/tpds2000.html):
1. Filter to live, `serving` listeners not draining, ejected or excluded for this dialer, matching protocol, version and ALPN (an offered id the listener serves, or none, which §13.7 dispatches by `AppMode`), with `reported_inflight < max_streams`, the listener's own report alone, `est` staying for step 3's comparison; if none remain, ignore ejections and exclusions. A dial with a server name matches only listeners certified for it; a dial offering `acme-tls/1` matches only listeners holding a claim for the name, whatever their load, and takes the one with the newest claim, with no backup and no draw; and a listener that lists only `acme-tls/1` matches no other dial (DESIGN-DETAILS.md section 17, 17.2.10). A dial of `evs/store` matches only the listener whose stored `sidecar_id` is its `holder`, with no backup ticket, so P2C never mixes one network's holders (9.9; owner decision 816). Without affinity, groups above 64 listeners filter a random 64 (`ZRANDMEMBER`, Redis ≥6.2, https://redis.io/docs/latest/commands/zrandmember/), bounding a Find's cost.
2. Sample two distinct candidates in proportion to `weight`.
3. Pick the lower `(est + 1) / weight`; the other is the backup.
4. `est = reported_inflight + issued`, where `issued` sums, over dialers, each dialer's primary tickets since the listener's last report, each counted for at most 30 s (unredeemed tickets expire), and clamped per dialer at c = max(4, ⌊10% of `max_streams`⌋). The clamp bounds the estimate only: Find never refuses or delays a ticket for it, so a dialer's tickets are limited by step 1's `reported_inflight < max_streams`, its control-plane bucket (9.10) and the listener's admission (9.6, step 5).

- **Affinity (opt-in).** A rendezvous hash of `affinity_key` skips listeners above 1.25 × mean `est` (https://arxiv.org/abs/1608.01350); tlsedge sends a keyed hash of the visitor's /24 or /48, never stored.
- **Fairness.** Weighted sampling reaches every listener, and no dialer moves `est` by more than c. A dialer that takes tickets and opens nothing cannot make a listener look fuller than c streams to others. In turn, one dialer's burst of short connections counts at most c above the last report, so P2C can send that burst to one listener past its real load until the listener's next report: an eager one once in-flight moves by max(8, 25% of `max_streams`), at most every 2 s, else the 15 s heartbeat (9.5). The listener's `max_streams` answers the excess `busy`, and the backup ticket takes it. Find's own `busy` means the listener said it is full: step 1 never filters on `est`, which would hold a listener with many dialers to about `max_streams` new streams per report interval. Saturation returns `busy` without a server queue, and dialers back off with jitter.
- **Throughput.** One Find issues one primary ticket for one stream, so a sidecar dialer opens at most `sockets_control_qps` new streams a second per sockets process (50, burst 500; 9.10), and an edge process W2's 2,000 (§19.5), whatever c is. A listener takes at most `max_streams` over its mean stream time: a 256-stream listener with 100 ms streams takes about 2,560 a second. A lone sidecar dialer is therefore bound by its bucket, never by c: connection throughput is the lesser of the dialers' buckets and `max_streams` over the mean stream time, never concurrent-stream capacity alone (§22.5's one-dialer case).

### 9.8 The sockets service

Stateless processes keep all state in Redis Cluster, with no Postgres tables; §2.8's sock-1 to sock-5 give fields and TTLs, and `sock` hints are connect-4.

```text
{sg_<network_id>_<h16(name)>}  group HASH: per listener m: registration, r: in-flight, i: issued, e: ejection,
                               x: a removal's tombstone (9.5);
                               per dialer shares and exclusions; v: version; ZSET …ix orders the leases;
                               h16 is the first 16 hex digits of SHA-256
{svc_<listener_client_id>}     Service pairs (9.6), with the floor their last removal left
{sn_<network_id>}names         the listing index; entries leave with their leases; one field, which a listing
                               skips, holds the newest revocation sweep's claim
{sc_<client_id>}set            each client's set, ordered by name key for pages (9.5); expires 5 min after
                               the client's last call
```

Hash tags are per group (D-SOCK-7). A Find is one group-key script (check `v`, filter or sample, read two loads, increment one) plus a `{svc_}` write per edge ticket; counters are advisory, the listener cap authoritative. `server/cli/sockets` runs on every lb host, since each lb proxies only to its own; 100,000 listeners make about 6,700 registration calls/s. Only the service makes tickets: their MACs under each lease's `ticket_key` (9.6), and their evidence signature (vault `secret_files`, a yearly rotation with overlap; keys at `GET /socket/keys`). The ticket key file is written by `sidecarctl sockets ticket-keygen -out <file> [-in <file>]` (§19.4): it reads the existing file if `-in` names one, adds a new Ed25519 key that expires RotationInterval (365 days) plus KeyOverlap (1 day) after its creation, drops expired keys, writes the file 0600, refusing to overwrite unless `-in` names the same file, and prints no key; the operator runs it once a year in each environment and places the file in vault, and the block rereads it every minute (owner decision 354, whose 30 days owner decision 590 makes 365: a leaked key could forge tickets for up to a year, but a forged ticket alone admits nothing, since 9.6's steps 3 and 6 still check the session's source and the listener's reading of the config). Every listed key verifies until its expiry, and the newest settled key signs while it outlives `SignMargin`: a key settles `SettleTime` (10 min) after the later of its `created_millis` and the first read in which this process saw it, a per-process map keeping each key's first sight, so however long the hand placement takes it only delays the switch, and no ticket names a key a listener has not been given; a restarted process sees every key as new, so for its first `SettleTime` the oldest live key that outlives `SignMargin` signs, one every listener already holds, and blocks may sign under different keys for up to a reread interval, each of which every listener verifies; the command prints no placement deadline (owner decision 562). Each process caches each network's newest base and the entries after it from api (§8.9) and acts on what narrows it; a Community network has none, so for it the service checks only that both ends are its clients and acts on its clients' removals alone, the rest of this paragraph's state and sweeps never applying (owner decision 816). On `{X}c_removed` (`server/model/client_close_model.go:64`) every process refuses the client's leases from memory at once and removes them with its pairs; after an entry that can narrow, which every statement kind is but those that only grant or admit, one process a network and position, by a claim in `{sn_}names`, sweeps the network's leases against its state, removes for cause those it refuses, with the pairs of a listener left with no edge entry, and sends `SocketHint`; a §21 suspension is refused from the kill set in memory. A sweep that dies leaves nothing wrong: each lease it did not reach is judged at its listener's next heartbeat and at any Find that picks it, and its pair ends by its TTL (DESIGN-DETAILS.md section 13). A process acts on a network's state only while it has no evidence older than 5 s that the authorization log passed it; past that it answers `unavailable` for that network until it has verified the new entries, and with no such evidence its last verified state serves without limit (§8.9; owner decision 337).

**Service tokens (owner decision 588).** The `/socket/*` routes take the 15-minute service tokens that evs, gkm and dns take: sockets is an audience of §7.8's exchange, which grants it to an admitted sidecar's client with no scope, and the block verifies a token offline, with no SQL, against the svc- JWKS it mounts as they do (`oauth-jwks-svc.json`), through `sidecarhost`'s Authenticator. The token names its client, the sidecar it acts for in `ur_sidecar_id`, which is the caller's §8 subject, its subject client in `ur_subject_client_id` and, in a team, its `member_id`. A removed client, a revoked sidecar and a removed member are refused through §7.8's signed `rev/` objects, which the block reads for the token's three subjects on the first metadata cluster (`sidecar.RevocationChecker`, cached at most 5 s), and through the removal and projection events above, on Community only a removed client, a revoked sidecar's among them once the revoking device's `POST /network/remove-client` with its Signed `SidecarRevoke` lands (§7.10), api keeping no sidecar revocation of its own, and each listener's own check refusing the sidecar from the revocation's entry (9.6's step 6; owner decision 816); a token's 15 minutes bound the rest. A token that does not verify, another audience's, an expired one and one a `rev/` object voids answer 401, as does a client token presented in a service token's place, and a device refused so exchanges and asks once more, as evs's, gkm's and dns's clients do, so a suspension that was lifted fails no dial for the token the device had before it; a block with no cluster, or whose `rev/` read fails, answers `unavailable`. A Find still makes no Postgres call, but the exchange does, so sockets stops taking sidecars' new registrations and Finds about 15 minutes into a Postgres outage, as evs and gkm stop new sessions, where the earlier check ran about an hour; each sidecar makes one more exchange every 15 minutes (§19.10). This reverses owner decisions 347 and 497, under which sockets checked Client-class tokens against a verify-only by_jwt keyring and a Redis revocation record with no Postgres, and what served them: the `sidecar_id` claim `POST /sidecar/bind` re-minted into by_client_jwt (§5.6), the record's member and user fields (owner decision 561), sock-5's valid-check time, `revocation_record_enabled` as a step of sockets' rollout, and `sidecarctl jwt export-jwks` with its file (owner decision 578). None of them is built, and neither owner step remains.

**Edge clients' tokens (owner decision 589).** `urnetwork-edge`'s platform clients, which no sidecar binds and no exchange serves, get theirs from api: `POST /internal/gate/edge-client` (§13.6) answers, beside each client's jwt and only once that jwt's mint has found the client active, a 15-minute service token of audience sockets naming the client, with `network_id` and `ur_client_id` and no sidecar, member or scope, signed under the svc- set as the exchange signs. `server.NewPlatformClientSource` keeps it beside the jwt and renews both, and the edge hosts present it to sockets: tlsedge's and mxedge's router's Finds the first client's, and smtpedge's `ur/smtpedge` registrations each client's own. A removed edge client is refused by its client `rev/` object, which its removal writes, and the route's checks of block, host, slot and index still bound what a stolen edge bearer can mint (§13.6). api's removal finds an edge client by sidecar.yml's `urnetwork_edge`, and while its process has no good read of the file, the file there but unreadable or unparsable with no earlier read to keep, by the device spec `edge`, which the mint sets: one query in the removal's own transaction, run only while that read is marked, owes the `rev/` object for each removed client on an edge device in the client's own network, so I-15 holds whatever the file reads, sockets keeping its own good read through a broken push; a user device that names itself `edge` owes a harmless extra `rev/` object when removed then (owner decision 641). sockets so takes service tokens alone. Since the mint reads Postgres, an edge's token is not renewed while Postgres is lost: the source holds the last one until it ends, and the edge's Finds and registrations are then refused until api answers again (§19.10).

### 9.9 Client API

```go
// package sidecar, files socket_*.go (§4 places the engine); §18 wraps it for gomobile
type SocketAddress struct {
    NetworkId    *connect.Id // set once resolved
    NetworkLabel string      // "" is the caller's network
    Name         string
}
type SocketListenSettings struct { // defaults as in 9.5
    Protocol   string
    Version    int
    Alpn       []string
    AppMode    string         // tls/: "http" (default) or "raw" (9.5)
    Weight     int
    MaxStreams int
    Exclusive  bool
    Affinity   bool
    Decision   *bridge.Signed // ApprovalDecision for tls/ and smtp/ (§5.4's gate)
    Expires    time.Duration  // tls/ and smtp/: how long the grant asked lasts, filed as an absolute expiry held
                              // to the requests rule's maxExpiry; 0 takes its expiresDefault (§8.6; owner decision 687)
}
type SocketDialSettings struct {
    Protocol      string
    MinVersion    int
    Alpn          []string
    AffinityKey   []byte
    AcceptTimeout time.Duration // default 5 s
}
func ParseSocketAddress(text string) (*SocketAddress, error)
// Listen on tls/ and smtp/ calls §5.4's Authorize (I-8), which may return *ApprovalPendingError.
func (self *Sidecar) Listen(ctx context.Context, address string, settings *SocketListenSettings) (*SocketListener, error)
func (self *Sidecar) Dial(ctx context.Context, address string, settings *SocketDialSettings) (*SocketConn, error)
// The listeners list (9.6): every client of the caller's own network listening on address's name now, its
// pages followed; a blinded name is sent as its token path. Not a dial: nothing is reserved or opened.
func (self *Sidecar) ListSocketListeners(ctx context.Context, address string) ([]*SocketListenerEntry, error)
type SocketListenerEntry struct {
    ClientId     *connect.Id
    SidecarId    *Id      // the lease's verified sidecar
    ListenId     *connect.Id
    Protocol     string
    Version      int
    Alpn         []string
    AppMode      string   // evs/store: "network" or "island"
    StoreGenesis []byte   // evs/store: its store Genesis's SHA-256
    Serving      bool
    Draining     bool
    Claim        []byte   // the Signed registration, checked against the binding before it is returned
}
// *SocketListener implements net.Listener (Accept, Close, Addr). Close unlistens at once;
// accepted conns stay open, and a pending Accept returns net.ErrClosed.
func (self *SocketListener) AcceptSocket(ctx context.Context) (*SocketConn, error)
func (self *SocketListener) Drain(ctx context.Context) error // returns at zero in-flight or ctx end (like http.Server.Shutdown), then closes
func (self *SocketListener) SetServing(serving bool)         // e.g. false while the local target refuses
func (self *SocketListener) GrantExpires() time.Time         // when the grant a tls/ or smtp/ listen registered under ends:
                                                             // its action's expiry where a decision on that action
                                                             // activated the grant; zero for a name whose listen asks no
                                                             // grant and for one a standing grant passed
                                                             // (owner decisions 687, 792)
// *SocketConn implements net.Conn; Close sends FIN and stops reading (the peer reads io.EOF).
// Deadlines are local (os.ErrDeadlineExceeded, Timeout() true); the stream survives them.
// RemoteAddr is the dialer's network and client id, Network() "ur"; edge client IPs arrive in-band (§13).
func (self *SocketConn) CloseWrite() error // FIN
func (self *SocketConn) Abort() error      // reset
func (self *SocketConn) Ticket() *SocketTicket
// Errors are *net.OpError{Net: "ur"} wrapping one of these. All but ErrSocketReset are Find's errors too,
// in 9.6's step order; no_listener, busy, quota and unavailable carry retry_after_ms.
var (
    ErrSocketNoListener  error // syscall.ECONNREFUSED
    ErrSocketBusy        error // syscall.ECONNREFUSED
    ErrSocketDenied      error // syscall.EACCES
    ErrSocketReset       error // syscall.ECONNRESET
    ErrSocketUnavailable error
    ErrSocketQuota       error
)
```

CLI (added to cli/UI.md): `ur socket`; `ur socket listen <addr> [<ip>:]<port> [--expires=d]` (to a local port; `serving=false` while it refuses; prints `ur approve <id>` for outward names, whose grant asks `--expires` as `tls_publish` does, the rule's `expiresDefault` when it is omitted; once it listens, its line ends `until <time>`, in RFC 3339, the end of the grant it registered under, as `ur bridge` names a forward's end, or says that a standing grant covers an outward listen with no end, and neither for an application name; `ur socket` prints the end beside each listen, both from the daemon's socket status, whose `grant_expires_ms` `socket.listen`'s reply and `socket.local`'s listing carry, left out where a standing grant passed the listen or its name asks none; owner decision 687); `ur socket dial <addr> [--listen=[<ip>:]<port>]` (a local forward: 0.0.0.0/:: unless `<ip>` is given, without the TLS-only rule; D-TRUST-8, owner decisions 84, 130; else stdin/stdout (`ssh -o ProxyCommand`); `ur socket ls [<net>]` (unseals names locally); `ur socket listeners <addr>` (9.6's listeners list, one line a listener: its client and sidecar ids, protocol, mark and state; owner decision 816's answer 23); `ur socket drain <addr>`. `ur bridge public-tls` (cli/UI.md:47) is `listen tls/443/<host>`; §16.5 maps the MCP tools.

**Share (D-SOCK-16).** `ur share add <path> [--count=n] [--expires=d]` hashes the file, writes the record below, listens `exclusive` on `share/<token>` (`<token>`: 16 random bytes, lowercase base32) and prints the link `<net>:share/<token>#<k>`, whose fragment `k` is base64url(the sharer's `sidecar_id` ‖ a 256-bit secret). An omitted `--count` means one use, `--count=n` n, and `--count=0` unlimited uses until the expiry; with `uses` 0 only a Remove or `expire_millis` ends a share, since the end row's Done for each of `uses` Reserves cannot fire. `--expires` defaults to 24 h, and `ur share add` refuses more than 30 days, the longest ordinary grant (owner decision 74), so every share ends. `ur share get <link> <out>`, which also takes `-` for the link and then reads it from stdin, so that the link's reusable secret stays out of argv, `ps` and shell history (owner decision 336), dials from a sidecar of the sharer's network, the only one an application name reaches (§6.4), on Community one that reads the sharer's store, since each store's config has its own `K_sock` and admissions, so that before a store indexer a share reaches only the sidecars the sharer's island admits (owner decision 816), and before OPEN refuses a listener whose verified `sidecar_id` is not `k`'s. `ur share` blocks and lists live shares with their remaining uses and expiry; `ur share rm <token>` ends one early (`--expires` and `rm` added to cli/UI.md). Records survive restarts, but a share is served only while the sharing sidecar runs (the daemon stays up while one is live, §5.8), as the CLI and `ur status` say. Both ends need §8's `listen` and `dial` on `share/`, which the implicit document gives untagged subjects; bytes count toward the network's transfer balance like any same-network stream (§20.6).

```text
record  <state>/net/<network_id>/share/<token>, local file class `share` (§5.9), append-only; each record
        is fsynced before the step it guards (§16's reserve-before-effect ledger, D-MCP-11)
  Share{token, path, size, mtime, sha256, secret, uses (0: unlimited), expire_millis}   at add, after hashing
  Reserve{get_id, use_index, getter_sidecar_id, millis}   Done{get_id, millis}   Remove{millis}
get     getter -> version[1] = 1 ‖ secret[32] ‖ get_id[16] ‖ u64be offset
        (get_id random, kept with <out>.part until a clean close)
        sharer, under the share's mutex, first match:
          the secret differs (constant time), a Remove exists,     reset; no use spent
            or the sharer's clock is at or past expire_millis
          the file's size or mtime differs from Share             status changed
          get_id is reserved by this getter                       resume at offset; spent after its Done
          count(Reserve) < uses, or uses = 0                      append Reserve, fsync: the linearization point
          otherwise                                               status spent
        sharer -> status[1] (0 ok, 1 spent, 2 changed); ok adds u64be size ‖ sha256[32], then bytes [offset, size)
        getter: SHA-256 over [0, size) equals sha256; it renames <out>.part to <out> and sends done[1] = 1,
        and the sharer appends Done
end     a Remove, a Done for each of `uses` Reserves, or expire_millis (by timer, read again after a sleep or
        a clock step, §17.8 and owner decision 798, and at start for a sharer offline then): reset the
        share's streams, unlisten and delete the record
```

Served uses never exceed `uses`, counted by Reserves, and no get starts, resumes or keeps streaming at or past `expire_millis`; a crash or a lost stream never frees a Reserve (burn on uncertainty), and only its own getter resumes it.

**Share in the apps (owner decision 1433).** A person makes, sees, ends and opens these links in every app: the same link, uses, end and same-network rule, by the person's own tap and never by a tool, a deep link or an agent. An app beside a daemon asks the daemon, as `ur` does. An app that is its own core serves the links itself, only while it runs, and says so before a link is made:

- A phone, a tablet and the Mac app (`SidecarFileShares`, socket_share_app.go) serve a copy of the file, `<state>/shared/<network_id>/<token>/<name>`, unsealed in the app's own storage, which no phone backup takes. The file the person picked is only read. The copy goes with its share: at the last Done, a Remove or the expiry, at the next look where a kill cut that off, and with the network at a sign-out or a deleted account, whose erase waits until the shares have ended.
- ur.io's page (`SidecarPageFileShares`, socket_share_page.go) holds the file and the ledger in memory, up to a bound, so its links end with the page and no use outlives them. The link itself is shown and pasted in the key origin's frame alone; the page's script never has it.

**Store socket (owner decision 816; D-SOCK-17).** Each Community store's holder serves its storage service (§11.13.1, §5.4) on `evs/store`, a reserved name sent in plaintext, since a sidecar must reach its holder before it reads that store's config: a device joining the network store, an island's device among them once 9.6's listeners list shows that store, a recovering device that holds only its code, an agent filing its own admission, and a device pairing with an island's (§7.9's discover, join and pair rows). Every holder of the network registers it, under protocol `evs-store`, version 1 (QD-1714), marking in `app_mode`, `network` for the network store's holder or `island`, and in `store_genesis` the SHA-256 of its store's Signed Genesis, both of which its signed claim covers and the listeners list shows (owner decision 816's answer 23), with `max_streams` of `Storage.ListenStreamCount` (1,024) and the default weight; it registers while another sidecar may need it, a network store always and an island while it admits a sidecar besides its device, holds a live Delegation that may admit one (§7.8), is paired with another island's device or has its person's pairing open (§7.9's pair row), and unlistens at its service's stop. A dial names its holder: Find's `holder` carries that `sidecar_id`, which an admitted sidecar takes from its verified config (the subject of the `IndexerSet` carrying `store`, the running incarnation where that subject is the network's indexer enclave, or, to reach a device it is paired with, that device, which its own island admits with bit 5), an island's agent from its auth key bundle's `holder_sidecar_id` (§7.8), and a sidecar the store does not yet admit from the listeners list's entry, a hint it acts on only once the store's Signed Genesis matches the entry's `store_genesis` and passes the safety-number check or the recovery anchor (§7.9's join row; §5.6), or, for an island it pairs with, once the person has compared the pairing number on both devices (§7.9's pair row), and 9.7 keeps that listener alone. Sockets checks these Finds only as 9.10's Community rule says, both ends being the network's clients, and no §8 grant applies at either end: holding the store is the listen's authority and the store's admission the dial's. The dialer checks before OPEN that the listener's verified `sidecar_id` is the holder it named. The holder admits by 9.6's steps 1 to 5, then at step 6 reads the dialer's sidecar in its store's log at the tip: one admitted and neither parked, suspended nor revoked takes every route its grants allow, evs's guard (§11.8) taking the stream's verified peer in place of a token, so api mints nothing for a local store; any other client of the network takes only the pre-admission routes §11.13.1 lists (the log's routes, its Genesis's read and the filing of its own admission or recovery statement among them, and its member's recovery wraps), save that an island's holder gives another member device only the pairing route, `POST /evs/v1/store/pair`, and that only while its person has pairing open on it, and a device it is paired with, whose bit-5 admission is for reach alone, only that route's `unpair` and `reach` forms and, where the island's device is the network's mail receiver, its remote mail routes (§15.4's D-MAIL-22), never evs's, gkm's or the log's, while §8's D-ACL-27 and D-ACL-28 refuse another island's other sidecars (§7.9's island and pair rows). Pairing rides this socket, the pairing route and then the paired devices' reach and remote mail calls, so it lands with it (owner decision 816's answer 19). A host reaches the socket on §18.9's rungs 1 and 2, never on rung 3 or an HTTPS-only leg. Each stream opens with a header and carries one of two kinds:

```text
header  StoreOpen = version[1] = 1 ‖ kind[1], in OPEN's early data; any other version or kind resets the stream;
        two fixed bytes, storage.proto declaring only its kinds, StoreOpenKind 1 http and 2 hints (QD-1714;
        11.13.1's storage wire)
http    kind 1: HTTP/1.1 requests and replies, kept alive, one at a time: evs's /evs/v1 routes (§11.20), gkm's
        (§10.6), §7.9's log routes (POST /network/config/delta and /projection, and the log's reads) and §11.12's
        migration routes, as the hosted services answer them; on an island, the pairing route, POST
        /evs/v1/store/pair {offer | confirm | cancel | unpair | reach} (§7.9's pair row), and, where the
        island's device is the network's mail receiver, its remote mail routes, POST /mail/v1/remote/<call>,
        one a mail call, which it answers a device paired with it (§15.4's D-MAIL-22); no Authorization
        header, the stream's verified peer standing for the token; each route keeps its own bounds (an 8 MiB
        segment, a push's parts), and §6.7's credit bounds what is in flight
hints   kind 2: the holder writes, at open, a PushReset of each topic it serves the dialer, then every PushHint
        §6.8's Local stores gives it, evs:<repo_id> as pushes match the dialer's leases (§11.10), gkm,
        gkm:<group_id> and the log's team positions, all as §6.8 encodes them, each
        behind a 4-byte big-endian length; the dialer writes nothing, and a lost stream loses nothing, the next
        one's reset carrying what moved
count   a device keeps at most Storage.StreamCount (4) http streams and one hints stream to its holder, an idle
        http stream closing after Storage.StreamIdleTimeout (60 s); a phone with no hints stream open is woken
        by §18.7's push sender, which the holder asks for the same content-free hint hosted evs sends (§6.8)
paths   direct where the two devices' networks let them, else relayed, as every pair of one network's sidecars is
        (§6, D-PROTO-10); relayed bytes debit the network's transfer balance as any relayed same-network stream
        does (§20.6), and a direct connection debits nothing; the holder's own Sidecar reaches its store in process, with no stream; a read
        from a local store debits no hosted download (§20)
away    a dialer that finds no listener, or gets no ACCEPT within 5 s, works from its cache and queues its
        pushes (§11.11), redialing on Storage.HolderRetryInterval, 30 s doubling to 10 min; while a person
        waits, a read, list or search of theirs having found the holder away in the last minute
        (Storage.HolderWaitWindow), it redials from 1 s, doubling to 30 s, as for a store it was just told of;
        a view left open that is fetched again by its own clock is no read of theirs; a device whose own network
        comes back, of which its system tells an app and the ur daemon alike, redials at once and then on that short
        schedule, since the holder may never have been away; a holder that speaks on its verified session, by its
        Hello, a call or an answer, is redialed at once too, the short schedule and the long one beginning anew,
        though the dials of words that keep coming stand 1 s, doubling to 30 s, apart, so a holder that comes and
        goes, or serves no store, is not dialed without end, and one that says nothing keeps the schedule it has;
        a dial that fails after the holder answered a later dial, or a request on a stream that outlived the
        outage, as those do that were under way when the device's network came back, says nothing of the holder:
        it is made once more, and only a dial that fails with nothing answered since it began marks the holder
        away
```

**Pairing (owner decision 816's answer 19).** Two Community islands' untagged devices, browser devices aside (§18's D-SDK-40), pair over `evs/store` (§7.9's pair row): one lists `evs/store`'s `island` entries (9.6), dials the chosen device's for the pairing route's `offer`, `confirm` and `cancel` forms, which that device answers only while its person has pairing open, and each island then admits the other device with capability bit 5, for reach alone. What reach needs from the other island is all a paired device gets, by the route's `reach` form, asked at each session and again when a dial it names is refused: the other device's derived overlay address with its derivation's i (§17.4), the subnet routes it serves the asker, and, for each blinded name it listens on that its island's policy lets the asker dial, that name with its token path, through a `K_sock` rotation's overlap both paths (9.4); never `K_sock`, a key, the config or the policy, so the paired device dials those names by their token paths alone, listed services' entries and badges coming by the live `LISTENERS` ask, the device's own evaluation (DESIGN-COMPUTE.md §26.8). Dialing such a name, it checks before OPEN that the listener's verified `sidecar_id` is the device it paired with and that the device's last reach answer gave that token path, in place of the `listen` grant it cannot read (9.6's dialer), and the listener admits it by its island's policy for reach at step 6. Where that device is the network's mail receiver, it answers the paired device's remote mail routes, `POST /mail/v1/remote/<call>`, on the same socket, a service call, the caller reading no repo itself (§15.4's D-MAIL-22). Every other route of the holder, evs's, gkm's and the log's, refuses a bit-5 caller, and the route's `unpair` form carries an unpairing's revocation (§7.9's unpair row).

**Deposits on Community (owner decision 816).** A deposit into a Community store, such as a same-network sender's mail or a tagged sidecar's records, goes to that store's holder over `evs/store`, as any push does (a mail receiver, itself the mail repos' holder, commits its own deposits in process; §15.4's D-MAIL-18), from a sidecar the store admits, and only while the holder is online: the store indexer, or the receiving device's island where there is none, the deposit's address naming the holder (§11.12). With none answering, the depositor's outbox keeps the deposit and retries, as SMTP's senders retry for outside mail, and nothing waits on URnetwork's servers. No deposit crosses networks, so `evs/store` serves the network's own sidecars alone.

**Cloud VMs (owner decision 817; D-SOCK-20).** A cloud indexer or cloud enclave (§3.6) opens no inbound port: its daemon dials URnetwork's api, relays and sockets as any device does, and every stream that reaches it, an edge's `tls/` or `smtp/` stream, an `evs/store` stream or a peer's, arrives over those outbound connections (§6), so egress is all it needs. The wizard gives it, per cloud, the cheapest path that stays egress only (vendor pages read 2026-12-01):

```text
GCP   a VPC network of the wizard's own with no ingress firewall rule, so the implied deny-ingress rule refuses
      every unsolicited packet and the implied allow-egress rule lets the daemon out, replies returning
      (https://docs.cloud.google.com/firewall/docs/firewalls); the VM takes an ephemeral external IPv4 address,
      $0.005 an hour on a standard VM, rather than Cloud NAT, which adds $0.0014 a VM-hour and $0.045 a GiB
      processed, every relayed byte twice billed (https://cloud.google.com/vpc/network-pricing,
      https://cloud.google.com/nat/pricing)
AWS   a VPC and public subnet of the stack's own, the instance in a security group with no inbound rule, which
      lets nothing in but replies to its own connections, security groups being stateful
      (https://docs.aws.amazon.com/vpc/latest/userguide/vpc-security-groups.html); the instance takes a public
      IPv4 address, $0.005 an hour, rather than a NAT gateway, $0.045 an hour and $0.045 a GB processed
      (https://aws.amazon.com/vpc/pricing/); AWS's egress-only internet gateway, which costs nothing, carries
      IPv6 alone (https://docs.aws.amazon.com/vpc/latest/userguide/egress-only-internet-gateway.html), so an
      IPv6-only VM waits until every host §18.9's table names answers on IPv6
      (Later: DESIGN-DEFER.md's sock-cloud-ipv6-only entry)
both  the daemon's local services bind loopback (§5.8), so a rule added later exposes none of them; its mail
      receiver binds no direct MX (§15.4), whose public TCP 25 nothing could reach, and takes mail over the
      relays as before; the cloud's own data transfer charges fall on the person's account, never
      URnetwork's (owner decision 817)
```

### 9.10 ACL, quotas, abuse, identity, metrics

- **Gates (X3, D-SOCK-14).** The service checks each registration and Find against the network's newest verified id-only projection (§7.9, §8.9; owner decisions 5, 72): `listen` and `dial` rules over subjects and token paths, `tls/` publish and `smtp/` listen grants, grant ids and expiries. Requested grants count once their GrantActivate enters the authorization log (§7.9; owner decision 74); edge listens need one or a standing grant (I-8). Edge Finds run as `autogroup:public` on `tls/` (§13.5), passing under any publish grant for the host, whatever its audience: the gate reports the audience and judges neither it nor a raw link's pin, which the listener's front does from its own evaluation (§8.10, §13.7; owner decision 348), so a members visitor without a session reaches §7.8's edge login at the front and a link URL's token is traded for its cookie; they check the receiver's `listen` on `smtp/` (§15.4). For §13.9's system publish `tls/443/mta-sts`, each receiver's own approved `smtp/25/mx` listen grant stands in for the `tls/` listen and publish grants at registration, Find and admission, and its expiry or revocation ends that receiver's publish. Without a policy document, the implicit one gives untagged subjects `dial` and `listen` on every application name, disclosed (owner decisions 105, 120). Both ends re-derive the grant (9.6), and revocation resets its streams. On Community the service holds no projection (owner decision 816): it checks a registration or a Find, §13.9's system publish included, only for both ends being the network's clients, as for a network without a config repo (§8.9); each listener's own evaluation (9.6's step 6), the holder's on `evs/store`, decides the rest, so a Community network loses the server's defense in depth here, as §2 accepts. The listeners list (9.6) reads no projection on any tier: it checks only that the caller is a client of the name's network, as `GET /socket/list` does, so it shows the network's clients which of them listen on a name they could already list, a blinded one only to a caller holding its token path (owner decision 816's answer 23). A device judges the streams open on it again at each save of the config: by the new base's rows at once, which end each stream they no longer allow, and by its local detail once the device has read it. Until then the rest stay as they were, nothing new opens, and a detail not read within `ListenDetailTimeout` (30 s) ends them (HOME-10). An open stream is judged by its listener's name under each key of the newest `socket/key` the device read, and by the path its ticket named, so the head that clears a rotated key (9.4) ends no stream whose grant stands.
- **Quotas.** `tls_endpoints` (PLAN.md:358) counts active publish grants per (host, port) at activation (§20.7); `ValidateListen` refuses a `tls/` listen without one, except the system publish, which takes no unit (§13.9). A Community network's grants never reach the service, so there `ValidateListen` counts the network's live `tls/` registrations per (host, port) against the tier's count instead, refusing one past it, and its devices' own checks hold each listen to its approval (I-8; D-SOCK-19; owner decision 816); taskworker reads those live registrations, plaintext as every `tls/` name is, from the listing index for §21.6's proactive check (D-ABUSE-9).
- **Overload protection, no caps** (Q-SOCK-2, owner decision 66). Established streams and forwards are unlimited; the transfer balance alone limits use. System-protection bounds, equal for every network and tier, keep a byte-free client from pinning Redis or the signing key (D-SOCK-15): a per-process token bucket per calling client over Finds and registration pages of at most 1,024 entries (`sockets_control_qps`, default 50 calls/s, burst 500; 9.5) answers `unavailable` with `retry_after_ms` before any sampling or signing, and Find's spend check (9.6) answers `quota` before signing, the listener's step 5 staying the authoritative stop. No count of names, listeners or streams is capped. Processes serve calls in per-network fair-share order, shedding the heaviest network only when saturated; 9.7 bounds group and dialer costs, and §19 sets per-address lb limits (W2) and per-edge-process Find limits, which replace the bucket for `urnetwork-edge` callers.
- **Hijack.** `listen` grants, `exclusive` and the `ur/` rule prevent group hijack (the SO_REUSEPORT same-UID analog), except under a blanket `listen` grant (9.16).
- **Removal (X10).** Besides 9.8's deletion, connect closes the client's transports (code 4005, `server/CLIENTCLOSE.md` §4), so dialers use backup tickets; a child listener is removed with its parent (9.3) and fails its next call once its parent is otherwise inactive.
- **Metrics** (`urnetwork_sockets_*`): `find_total{result}`, `find_seconds`, `registrations`, `registration_calls_total{result}`, `failure_reports_total{reason}`, `exclusions_total`, `ejections_total`; no network, name, client or IP labels.

### 9.11 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| Service pushes to the listener first (X8) | Early refusal | A non-e2e ControlId push per connection (§6.8) | Rejected |
| Per-listener MAC ticket (contract pattern) | Cheap verify | Server holds the keys; no receipt | Rejected |
| 4-tuple hash (SO_REUSEPORT) | Stateless, sticky | Load-blind; aborts a closing socket's queue without `tcp_migrate_req` ([R:ext-edge] §2.10) | Opt-in affinity |
| Presence-only liveness | No heartbeats | Residents outlive disconnects ~5 min (`server/CLIENTCLOSE.md`); no load data | Rejected |
| Edge-delegated ticket keys | Edges survive a sockets outage | Keys on edge hosts; C9 still needs Redis | [Later](DESIGN-DEFER.md#sock-edge-delegated-ticket-keys) |
| Plaintext application names | Server-side globs | URnetwork reads every internal name | Rejected (owner decision 67) |
| One HMAC per whole name | Hides depth | No server-side prefix grants | Rejected |
| `ur share` as an evs object sealed under a link-fragment key | Works while the sharer is offline | Changes format 1, which freezes at M2 | Rejected (D-SOCK-16) |
| A Community store's routes over §6's RPC frames | No socket registration | 16 KiB frames and request-reply only, where segments stream and a push runs to many parts | Rejected (D-SOCK-17) |
| `evs/store` blinded under each store's `K_sock` | The service never learns which client holds a store | A sidecar the store does not yet admit holds no `K_sock`, so no joining, recovering, self-admitting or pairing sidecar could reach the holder or find it in the listeners list | Rejected: plaintext, each dial naming its holder (D-SOCK-17) |
| api's store row and receiver row, which devices write and read as hints (the first fold's draft) | A holder or receiver is known while it is offline | Two server tables of a Community network's storage and mail, kept in step with what actually listens | Not taken (owner decision 816's answer 23): the listeners list (D-SOCK-21) |
| Discovery by pairing alone, each device learning the network store from a device it paired with | No server lists anything | A device paired with none, a new one included, could not find the store | Not taken (owner decision 816's answer 23) |
| `POST /socket/list` for the listeners list, as the owner's question named it | The name the question used | `GET /socket/list` already lists a network's names, and one path with two methods meaning two things would mislead | Rejected: `POST /socket/listeners` (D-SOCK-22) |
| A cloud VM behind Cloud NAT or a NAT gateway, with no address of its own | No public address on the VM | An hourly charge and $0.045 for each gigabyte processed, which a store indexer's relayed traffic multiplies, where an address with no inbound rule is as closed for $0.005 an hour | Rejected (D-SOCK-20; owner decision 817) |
| An inbound port on a cloud indexer for direct dials | Peers could reach it without relays | An exposed service on the person's account, and nothing in the design dials a sidecar inbound | Rejected: egress only (owner decision 817) |
| A Community store's routes over HTTPS to a holder's own address | Plain HTTP clients | A holder behind NAT has no reachable address, and its TLS would need a certificate per holder | Rejected (owner decision 816's end-to-end transport) |

### 9.12 Decisions proposed

**D-SOCK-1 (proposed).** Key sockets on `(network_id, name)`, resolving `<net>` per call. *Why:* names are mutable and reclaimable.

**D-SOCK-2 (proposed).** Use 9.4's namespaces and host forms, refusing deeper names. *Why:* one rule for §13-§15; a wildcard covers one label, and owner decision 40's scopes add one.

**D-SOCK-3 (proposed).** Registrations are 45 s leases renewed every 15 s by the full set, in pages of at most 1,024 entries (9.5), carrying load. *Why:* one idempotent path; Redis loss heals in one interval.

**D-SOCK-4 (proposed).** Find returns single-use 30 s tickets (primary, backup), MACed under the listener's lease key (D-SOCK-23), carrying the grant expiry; the service never contacts listeners. *Why:* push stays off the connection path; tickets are reach evidence.

**D-SOCK-5 (proposed).** Schedule by weighted P2C on `(est + 1) / weight` with listener caps, opt-in affinity, a per-dialer clamp on each dialer's share of `est`, which never refuses or delays a ticket, and 64-listener samples. *Why:* load-aware, stale-tolerant and bounded; a clamp that stopped issuance would hold a lone short-connection dialer to c tickets per report, about 25 per 15 s on a 256-stream listener, since short connections never move in-flight enough for an eager report (meta review CC-06).

**D-SOCK-6 (proposed).** Dial with a 5 s accept timeout, the backup ticket, then ≤3 Finds carrying failed tickets; ejection needs reporters from 2 networks. *Why:* bounded latency; a lying reporter harms only itself.

**D-SOCK-7 (proposed).** Keep state in Redis Cluster with per-group hash tags and field TTLs. *Why:* warp has no key routing; per-network tags create hot nodes.

**D-SOCK-8 (proposed).** Adopt 9.9's `net.Listener`/`net.Conn` API with syscall-compatible errors. *Why:* existing Go code and retry logic work unchanged.

**D-SOCK-9 (proposed).** Delete registrations on `{X}c_removed`; keep no per-dial record beyond §2.8's sock-2 fields (≤300 s) and sock-3 pairs, a `tls/` or `smtp/` pair at most 15 min past its listener's last accepted registration and a `ur/` pair its service's grant length (owner decision 338). *Why:* reuses the removal signal; minimal metadata.

**D-SOCK-10 (proposed).** Host the engine as `server/cli/sockets`, its routes authorized by a 15-minute service token of audience `sockets` (§7.8, 9.8; owner decision 588, which reverses the Postgres-free check of Client-class tokens that owner decisions 347 and 497 gave them). *Why:* registration load stays off `api`, and sockets authenticates as evs, gkm and dns do.

**D-SOCK-11 (proposed).** Platform services listen as `ur/<service>` in `urnetwork-edge`, authorized by the service. *Why:* sidecars reach smtpedge through the same Find and Service path.

**D-SOCK-12 (proposed).** Edge tickets bind one of the caller's K clients, and edge Finds write the `{svc_}` pair authorizing C9 until the grant ends, a `tls/` or `smtp/` pair living at most 15 min past its listener's last accepted registration (owner decision 338); source equality holds for edge tickets too, and only the Hello check is waived (9.6). *Why:* step 3 stays exact; contracts outlive the ticket, not the grant.

**D-SOCK-13 (proposed).** Send names outside `tls/`, `smtp/` and `ur/` only as 9.4's HMAC token paths, sealed for listings, under the config repo's `K_sock`, rotated on §11.6's triggers. *Why:* owner decision 67, built like evs paths (owner decision 2); prefix grants still work.

**D-SOCK-14 (proposed).** Gate registrations and Finds on the signed id-only projection (§7.9, §8), and a Community network's on its clients' membership alone, since api holds no projection of it (9.10; owner decision 816); listener and dialer each re-derive the grant from the config repo. *Why:* owner decisions 3, 6 and 72: a breached server can only deny or delay, within §2.8's exposure bound.

**D-SOCK-15 (proposed).** System protection bounds registration and Find work, never the number of names or established use: a per-client token bucket charges each Find and each registration page of at most 1,024 entries, larger sets going as pages (9.5), and a spend check precedes signing (9.6, 9.10). *Why:* owner decision 66 allows system-protection bounds but no count caps; an authenticated byte-free client otherwise pins Redis and the signing key.

**D-SOCK-16 (proposed).** `ur share` is a live sharer: a blinded `share/<token>` socket, a fragment-borne 256-bit secret, a durable use count and an expiry (24 h by default, at most 30 days), on the transfer balance, available while the sharing sidecar runs (9.9). *Why:* R-CTX-31; no link outlives its expiry, even with unlimited uses; an evs object under a link key would change format 1, which freezes at M2.

**D-SOCK-17 (proposed).** Each Community store's holder serves its storage service on `evs/store`, a reserved name in plaintext that every holder of the network registers, marked `network` or `island` with its store Genesis's hash; a dial names its holder, from the store's verified config, an agent's bundle or, before admission, the listeners list's entry (D-SOCK-21), so 9.7 keeps that listener alone; no §8 grant applies at either end, sockets checking only the network's clients; the holder admits a dialer by its own reading of the store's log at the tip, evs's guard taking the stream's verified peer in place of a token, and gives any other client of the network the pre-admission routes alone, an island's holder narrowing them for another member device to the pairing route while its pairing is open, and giving a paired device, admitted for reach alone, only that route's paired forms and a receiver's remote mail (§7.9's island and pair rows); each stream carries HTTP/1.1 with evs's, gkm's, the log's and migration's routes, or the holder's hints, as 9.9 frames them, a device keeping at most four HTTP streams and one hints stream, its bytes debited as any relayed same-network stream's; it serves the network's own clients alone, no deposit crossing networks (owner decision 816). *Why:* the owner chose one code path for hosted and local and an end-to-end transport over the network's own connections; a joining, recovering, self-admitting or pairing sidecar must reach its holder before it reads the store's config, and an island's device must find and reach the network store's holder, which a name blinded under the store's key would bar; naming the holder keeps one group of several holders from mixing; the stream's peer is already verified by §6's Hello, so no token or api mint is needed, and the plaintext name shows the service only which clients hold stores, which §2.8's sock-1 lists.

**D-SOCK-18 (proposed).** From M13a ur.io's page Worker, on its `sidecar_page` leg with the full connect client over C4, dials `evs/store` to reach its Community network store, and `ur/smtpedge` for the mail it sends (D-SMTP-18); every other socket dial from a browser stays [Later](DESIGN-DEFER.md#sdk-extension-worker) (§4.6's C4 row; owner decisions 794, 816). *Why:* a page Worker is a full member device from M13a, and on Community its current store is the network store once one exists, which no hosted evs serves, so without this one dial it could reach none of its network's content. **Amended by owner decisions 1150 and 1440.** While ur.io/app is open its page Worker also listens on `smtp/25/mx` for its network's mail, and on nothing else. The mail-host key stays with the Worker in the key origin and never reaches the page (§15.6). Its core holds it to these three names before anybody is asked (`SidecarSocketSettings.Names`), and whoever verifies a listener's claim refuses one of a browser's device on any name but `smtp/25/mx` (`AclState.MayListen`, by the admission's browser bit; owner decision 1436). sockets answers the key origin on `POST /socket/registrations`, `/socket/listeners` and `/socket/find` alone, for the exact origins of connect.yml's `browser_origins`. On a hosted network the page gives way: it looks at the listeners list every minute, stops for a device that is no browser as soon as that one serves, once the messages it has in hand have ended, and listens again when none is left; of two pages the lower `sidecar_id` receives (mail_receiver_yield.go). On Community the store's holder is the one receiver (§15.4).

**D-SOCK-19 (proposed).** On Community, where no publish grant reaches the service, `ValidateListen` counts a network's live `tls/` registrations per (host, port) against its tier's `tls_endpoints` and refuses one past it, the system publish taking no unit as before; edge Finds pass for any live registration of the host, the listener's front judging the audience as it already does (§13.7), and each device's own check holds a listen to its I-8 approval (9.10; owner decision 816). *Why:* a tier limit must still bind a network whose grants the servers never see, and a registration is the one thing the service sees of a Community listen.

**D-SOCK-20 (proposed).** A cloud indexer or cloud enclave opens no inbound port, every stream reaching it over its own outbound connections: on GCP a VPC network with no ingress firewall rule and an ephemeral external IPv4 address, on AWS a security group with no inbound rule and a public IPv4 address, never Cloud NAT or a NAT gateway; IPv6-only VMs wait until every host the daemon dials answers on IPv6 (9.9; owner decision 817). *Why:* the owner asked for egress only by the cheapest path per cloud: each cloud's implied or default rules refuse unsolicited inbound traffic at no charge, and an address at $0.005 an hour costs less than a NAT's hourly charge plus its $0.045 for every relayed gigabyte.

**D-SOCK-21 (decided; owner decision 816, answer 23).** The sockets service answers a generic list query: every client currently listening on a name in the caller's own network, with each registration's mark and the fields it carries, for `evs/store` its mark, `network` or `island`, and its store's Genesis hash; only the network's own clients may ask, blinded names stay blinded, the caller supplying the name it would dial, and the results are live, so a listener that is offline is not listed; devices find the network store's holder by listing `evs/store` for the `network` mark, admission still comparing safety numbers, and the receiver by listing `smtp/25/mx`, api keeping no store row and no receiver row; on Community a device refuses to start listening on `smtp/25/mx` while the list shows another device of the network listening there, the receiver moving only through the wizard's migration of the mail repos and mxedge finding it as it does today; it lands at M5 with sockets (9.6, 9.9). *Why:* the owner asked "Can socket have a generic way to expose all the clients currently listenening?" and chose "Sockets lists listeners (Recommended)": "Sockets answers a generic \"who is listening on this name in my network\" query, with each registration's mark. Devices find the store's holder by listing `evs/store` (marked `network`) and the receiver by listing `smtp/25/mx`. api keeps no store row and no receiver row; admission still compares safety numbers."; api's store and receiver rows, and pairing alone for discovery, were not taken.

**D-SOCK-22 (proposed).** The list is `POST /socket/listeners` {name or name_token, cursor}, beside `GET /socket/list`, which lists names: per live lease it answers the listener's client and sidecar ids, listen id, protocol, version, ALPN, `app_mode` and `store_genesis`, `serving`, `draining` and its Signed claim, at most 1,024 a page, leaving out load, weight, ejection state and certified and ACME names, which only route; `store_genesis`, the SHA-256 of a holder's store Genesis, is a registration field the claim covers; the list takes one bucket token a page, refuses a `<net>:` prefix and `ur/` names, which name another network, and reads no projection on any tier, as `GET /socket/list` does; `ListSocketListeners` and `ur socket listeners` carry it; a Community device lists `smtp/25/mx` again right after it registers there, one not yet serving withdrawing if another there serves or, neither serving, if its `sidecar_id` is the higher, while a serving receiver never yields, raising an alarm at its hourly re-list on another it finds there (9.6). *Why:* a route named for what it lists reads plainly beside the existing names listing; the Genesis hash under the signed claim lets a joining device hold the Genesis it reads to what the holder declared; a receiver that yielded to any other listener would hand a network's mail to a modified client that registered first, and ordering two devices that do not yet serve by their ids settles a race with no registration time, which the list does not carry.

**D-SOCK-23 (proposed).** A ticket is admitted on an HMAC-SHA256 under a key the listener's own registration returned; the service's Ed25519 signature stays in it as evidence. *Why:* owner decision 821; a double signature would not fit a ticket's 512 B in `StreamOpen`, and the listener and the service share a secret already.

### 9.13 Open questions

**Q-SOCK-1.** Is load-aware weighted P2C, with opt-in affinity, an acceptable reading of PLAN.md:69's "similar to socket reuse on linux"? **Decided by owner 2026-11-03 (owner decision 65):** yes, as 9.7 designs, with drain and retry. *Residual:* none.

**Q-SOCK-2.** Do abuse caps contradict "IP and port forward [unlimited]" (PLAN.md:359)? **Decided by owner 2026-11-03 (owner decision 66):** yes, so none apply; the transfer balance alone limits use, and 9.10 keeps overload protection. *Residual:* none.

**Q-SOCK-3.** Which relationship carries cross-network streams (X11, §20)? **Decided by owner 2026-11-03 (implied by owner decision 59):** Q-PROTO-3 (b), accepted with owner decision 11: Service (C9) for edges, authorized by 9.6's pair; shares ride §17's IP path as FriendsAndFamily (owner decision 86). *Residual:* none.

**Q-SOCK-4.** Should application names be blinded from the server? **Decided by owner 2026-11-03 (owner decision 67):** yes, as 9.4's token paths under the config repo's `K_sock` (D-SOCK-13); public edge names stay plaintext, and clients resolve names locally. *Residual:* none.

**Q-SOCK-5.** Cross-cutting (§7.9, §11.13.1, §15.4). How does a Community device find its network store's holder and its network's mail receiver, which no server row names? **Decided by owner 2026-12-01 (owner decision 816, answer 23):** the owner asked "Can socket have a generic way to expose all the clients currently listenening?", then chose "Sockets lists listeners (Recommended)": a generic list of who is listening on a name in the caller's network, with each registration's mark; devices find the store's holder by listing `evs/store` (marked `network`) and the receiver by listing `smtp/25/mx`, api keeping no store row and no receiver row, and admission still comparing safety numbers (9.6's listeners list; D-SOCK-21, D-SOCK-22). api's store and receiver rows, and pairing alone for discovery, were not taken. *Residual:* 9.16's rows for a forged `network` entry and a second listener on `smtp/25/mx`.

### 9.14 Departures from PLAN.md

- The scheduler is load-aware, not a 4-tuple hash (Q-SOCK-1, owner decision 65).
- Internal names reach the server blinded (Q-SOCK-4, owner decision 67).
- PLAN.md:74: other networks reach a listener by IP through a §17 share, not a §9 dial (§8.16; Q-BRIDGE-6, owner decision 86).
- PLAN.md:82's tls edge "opens a client on a network": edges are `urnetwork-edge` platform clients in Service mode (§13.14, Q-TLS-5; owner decisions 11, 59).

### 9.15 Interfaces

- **Provides:** the grammar, namespaces and token paths; registry, scheduler, tickets, admission; the control-plane bounds; `{svc_}` pairs; hooks; `SocketHint`; the Go API, `ur socket` and `ur share`; `evs/store`, its header, its HTTP and hints streams, the Community gate rule and Community's `tls_endpoints` count by registration (9.9, 9.10, D-SOCK-17 to D-SOCK-19; owner decision 816); the listeners list, `store_genesis`, `ListSocketListeners` and `ur socket listeners`, by which devices find a Community store's holder, the islands to pair with and the mail receiver, and the receiver's refusal to start beside another (9.6, D-SOCK-21, D-SOCK-22; owner decision 816's answer 23); cloud VMs' egress-only networking per cloud (9.9, D-SOCK-20; owner decision 817).
- **Consumes:** §6 streams, `StreamRejectCode`, `Signed`, the Hello check, topic `sock`, Required mode; §4 C9; §5 identity keys, `Authorize`, local file classes; §7.9's authorization log and projection (§8's rows and audiences, statements, revocations); the config repo's `K_sock` and policy; §12 resolution; §13-§15 edge dialers, hooks; §16's reserve-before-effect ledger (D-MCP-11); §19, §20 limits and `OverLimit`; §21 suspensions; for `evs/store`, §5.4's storage service and `Storage` settings, §11.13.1's engines on the local backend, §11.8's guard, §11.10's leases, §11.11's cache and queue, §11.12's deposits and migration routes, §7.9's log routes and `IndexerSet.store`, §6.8's `PushHint` and `PushReset` encodings and §18.7's wakes.
- **Subprotocol messages:** `SocketHint` (0x1001, ControlId→client, topic `sock`; revocation, forced drain); `SignedSocketTicket` in `StreamOpen.ticket`; `StreamRejectCode` `retry|busy|denied|invalid|quota` (1-5; 0 unspecified) in `StreamReject.code`; on `share/` streams, 9.9's fixed-width share header; on `evs/store` streams, 9.9's `StoreOpen` header, then HTTP/1.1 or length-prefixed `PushReset` and `PushHint`.
- **API routes** (Client class, authorized by a service token with aud `sockets`, 9.8; owner decision 588): `POST /socket/registrations` (Client; 9.5, pages of ≤1,024 entries; statuses, `server_time`, keys); `POST /socket/find` (Client; 9.6, errors 9.9; platform callers add K client ids; an `evs/store` dial adds `holder`); `GET /socket/list` (Client, same network; token paths, edge and sealed names); `POST /socket/listeners` (Client, same network; 9.6's listeners list, live leases of one name with their marks, pages of ≤1,024; owner decision 816's answer 23); `GET /socket/keys` (Public).
- **Tables:** none (9.8's Redis keys, behind `SocketStore`).
- **Services and config:** `server/cli/sockets`; vault ticket keys; the svc- JWKS and the first metadata cluster's `rev/` objects, read only (9.8); pro.yml `tls_endpoints`; `sockets_control_qps` and `urnetwork_edge` (the `urnetwork-edge` network id) in `config/<env>/sidecar.yml` (§6.10.1, §19.11).
- **Assumptions about other sections:**
  - §4.5's engine stores include `SocketStore`, with field TTLs and an atomic pick-and-increment.
  - §7.9's projection lists Team scopes (9.4); §11.6's REMOVE generations are the key-holder changes 9.4 classes, authorization expiries among them, though §11.6 batches every path epoch.
  - §13.7 dispatches on `AppMode` (D-TLS-13) and defines a raw endpoint's `link` check; §20.7's `OverLimit` lists spent networks within 5 s.
  - §22.5's §9 row tests 9.5's pages, 9.4's vectors, 9.9's share and 9.7's clamp (owner decision 551).
  - For Community (owner decision 816): §8.9's gates treat a Community network as one without a config repo; §7.9 names the store's holder by `IndexerSet.store` and tells an island's agents their holder by their anchor, finds a holder by the listeners list rather than any api row, and pairs islands over `evs/store`'s pairing route (its discover and pair rows; answers 19 and 23); §11.13.1 lists the pre-admission routes a holder gives a client of the network it does not admit, `POST /evs/v1/store/pair` among an island holder's, and registers an island's `evs/store` while it is paired or its pairing is open; §15.4 lists `smtp/25/mx` before a Community receiver listens, refusing to start beside another, and keeps no `mail_network.receiver_sidecar_id`; §2.8's sock-1 lists each holder's plaintext `evs/store` registration with its `network` or `island` mark and its store Genesis's hash, sock-2 each listeners-list call, and §13.9's system publish needing no grant there; taskworker reads a Community network's live `tls/` registrations from the service for §21.6's proactive check (D-ABUSE-9); §11.12's deposits reach a Community holder over `evs/store` from the network's own sidecars alone, no deposit crossing networks, and their address names the holder; §11.8's guard takes a stream's verified peer in place of a token; §20.6 debits relayed `evs/store` bytes as same-network streams; §13.9 and §20.7 count a Community network's `tls_endpoints` by live registrations (D-SOCK-19); DESIGN-COMPUTE.md §11's adapters and §18.5's `CloudSetup()` create 9.9's cloud networking, the GCP network with no ingress rule and the AWS stack's security group with no inbound rule, and §22 checks a created VM refuses every inbound connection; §22.5 tests 9.9's store socket: its header, admission at the tip, the holder check, hints after a reconnect, and the away path; and 9.6's listeners list: live leases only, a lease gone at its TTL, the mark and `store_genesis` under the claim, a blinded name answered by its token path alone, another network's caller and a `<net>:` or `ur/` name refused, a Community device refusing to listen on `smtp/25/mx` beside another, and a race of two settling after both register, the one not serving or, neither serving, the higher `sidecar_id` withdrawing while a serving receiver never yields; and 9.9's Pairing: a bit-5 caller given the pairing route's paired forms and a receiver's remote mail but no evs, gkm or log route, a reach answer carrying no `K_sock`, and a paired dial by a given token path checked against the paired device.

### 9.16 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| A dead listener costs 5 s until skipped | Medium | Medium | Backup ticket; exclusion; 45 s lease |
| A leaked signing key forges tickets until rotation | Low | High | Vault; rotation; both ends' checks refuse unauthorized streams |
| Reconnect storms, uncapped groups or byte-free clients load the service | Medium | Medium | Jitter; `retry_after_ms`; sampling; the per-client bucket and pre-sign spend check (D-SOCK-15); fair queuing; shedding |
| The bucket delays a legitimate client making over 50 calls a second: opening that many streams, or renewing over about 768,000 names (750 pages per 15 s) | Low | Low | Burst 500; `retry_after_ms`; 45 s leases outlast a late page; `find_total` and `registration_calls_total{result}` show it; sidecar.yml tunes the bound |
| Edge names are public; token paths show structure; a dropped or expired reader, with server help, tests guessed names until `K_sock` rotates | High | Low | §2.8 rows; rotation and its alarm (9.4) |
| A blanket `listen` grant (§8.5's grant 1) lets any member's untagged device join an application group and take dials | Medium | Medium | `exclusive`; narrower `listen` rules |
| An outage of sockets or its Redis fails Finds (`unavailable`) and new edge connections; streams stay up, but outlast connect's own Redis for about 35 s only (§19.10) | Low | High | Every lb host; failover; §19.10; SLO burn pages the out-of-hours rota (owner decision 143) |
| Dialers inflate `est` or report falsely | Medium | Medium | 9.7's per-dialer share cap and decay; step 1 filters on the listener's own report, so `est` never refuses; two-network ejection, for `ur/` names |
| One dialer's burst of short connections reaches one listener past its real load until the listener's next report, since that dialer's tickets count at most c in `est` | Medium | Low | The listener's `max_streams` admission and the backup ticket; eager reports at most every 2 s (9.5, 9.7) |
| A Community holder that is offline stops its store's reads of content no cache holds and delays every queued write (owner decision 816) | High | Medium | §11.11's cache and write queue; the quiet sync status; a store indexer is an always-on daemon (§3.6) |
| Relayed store traffic spends a Community network's transfer balance (owner decision 816) | High | Medium | the cache answers repeat reads; the holder's own device needs no stream; a direct connection debits nothing (9.9) |
| A client of the network registers `evs/store` marked `network`, posing as the network store's holder, so the listeners list shows two | Low | Medium | admitted sidecars name their holder from their verified config and check its verified `sidecar_id`; a sidecar the store does not yet admit names the holder the list's entry gives and trusts it only once the store's Signed Genesis matches the entry's `store_genesis` and passes the safety-number check or the recovery anchor, the comparison choosing between two entries (9.9; §7.9's join row; §5.6) |
| A modified client of a Community network listens on `smtp/25/mx` first, so the honest receiver refuses to start, or two devices start at once, each having found the list empty | Low | High | the modified client's case is owner decision 816's accepted loss of server gates: the receiver's alarm at its hourly re-list names it, and the person revokes it, its removal at api ending its lease (§7.10); a racing pair settles at once, each listing again right after it registers, a device not yet serving withdrawing for a serving one or, neither serving, the higher `sidecar_id` withdrawing, and a serving receiver never yielding (9.6; §15.4) |
| Someone adds an inbound rule to a cloud VM's firewall or security group (owner decision 817) | Low | Medium | the daemon's local services bind loopback (§5.8), and every sidecar stream still needs the relays and its own checks (9.6) |
| A Community network loses the server's gate behind each listener's own check (owner decision 816) | Medium | Medium | every listener, the holder included, evaluates its store's signed policy itself (9.6's step 6); §2 states the loss as accepted |
| A leaked share link lets any sidecar of the network redeem its remaining uses until it expires | Medium | Medium | `--count` (one use when omitted; with `--count=0` only `ur share rm` or the expiry ends it); `--expires` (24 h default); `ur share rm`; each Reserve names the getter; `ur share get -` reads the link from stdin |

### 9.17 Phasing

- **v0 (§23 M5):** the `sockets` service with 9.10's bounds; blinded application names; `tls/` with §13, `AppMode` included; tickets, P2C and 9.7's per-dialer clamp on `est`; `SocketHint`; the Go API; `ur socket` and `ur share`; MCP tools. Blocked by §6 streams, §5 identity, the config repo and projection (X3, M2) and §4's C9.
- **v0, mail track:** `smtp/` with §15 (M7); `ur/` once §14 passes D-SMTP-16's gate, DATA mode included (M9; owner decisions 35, 99, 125).
- **v1 (M6):** affinity, with §13; Team scope hosts (owner decisions 40, 55, 58), the `smtp/` ones with §15.
- **Community's `evs/store` (owner decision 816's answer 17), at M5 with v0:** the store socket, its Community gate rule and the store's hints, with §11.13.1's network store, nothing of the service coming forward to M2, whose islands need no socket; the listeners list with `store_genesis` (D-SOCK-21, D-SOCK-22; answer 23), and island pairing's route and paired reads, which ride the socket (answer 19), the `smtp/25/mx` receiver check with the mail milestones; phone wakes for a holder at M8; the page Worker's `evs/store` dial at M13a (D-SOCK-18); deposits with the mail milestones, M7 and M9.
- **Cloud VMs (owner decision 817):** 9.9's egress-only networking at M8, with the apps' cloud wizard; IPv6-only cloud VMs [Later](DESIGN-DEFER.md#sock-cloud-ipv6-only).
- **Later:** [region-aware selection](DESIGN-DEFER.md#sock-region-aware-selection) (one lb site today, [R:ext-edge] §5 R8), [slow start](DESIGN-DEFER.md#sock-slow-start), [edge-delegated ticket keys](DESIGN-DEFER.md#sock-edge-delegated-ticket-keys), [registration over push](DESIGN-DEFER.md#sock-registration-over-push).
- **Deferred:** DESIGN-DEFER.md holds an entry for each Later item, linked above, and for [this section's v1 set](DESIGN-DEFER.md#sock-v1) (owner decision 587).
