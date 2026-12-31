## 5. The Sidecar core: identity, keys, lifecycle, local state

### 5.1 Purpose and scope

This section owns `sidecar.Sidecar` (lifecycle, components, events, the outward-action gate); the client identity (X10); the client side of login, enrollment, pairing, admission, owner consent, refresh, revocation and AUTHZ1; the daemon, local IPC, local state, keys, recovery and platform variants; and where a daemon or app runs Community's storage service, with its settings, event and control methods, island pairing's among them (owner decision 816). §6 owns the subprotocol; §7 enrollment routes, auth keys, OAuth, the AUTHZ1 server fix and config records; §8 policy; §9 the `evs/store` socket; §10 the repos' keys; §11 evs, its local backend (§11.13.1), the cache and write queue and migration; §16 MCP and approvals; §18 hosting; §20 counting.

### 5.2 Requirements

| Id | Requirement | Source |
|---|---|---|
| R-CORE-1 | Import connect only | PLAN.md:7 |
| R-CORE-2 | Hold "an authenticated jwt, connect client, api, and encryption key" | PLAN.md:14 |
| R-CORE-3 | The CLI speaks stdio MCP, as `ur mcp` (owner decision 57, as CO-257 changed it) | PLAN.md:19-20 |
| R-CORE-4 | Run in the sdk, the apps, and the extension's web worker | PLAN.md:28 |
| R-CORE-5 | The git identity is the sidecar client id | PLAN.md:59 |
| R-CORE-6 | `--instance`; `ur login/logout/status/daemon/install-daemon/uninstall-daemon` | cli/UI.md:10-19 |
| R-CORE-7 | A keychain encoded with a pass; changing the pass re-encodes it | cli/UI.md:82-85 |
| R-CORE-8 | Any number of in-daemon agents, free, with their bytes debited (pitch5's "never metered" changes) | sidecar/design/pitch5.html:844, :849; owner decisions 4, 10 |
| R-CORE-9 | `ur connect --token`; "Log in with URnetwork" | sidecar/design/mocks/recurd-app.html:712, :930 |
| R-CORE-10 | Agent tokens ≤1 h, key-bound, never in the agent's environment | sidecar/FEEDBACK-SYSTEM.md:139; §2 I-7 |
| R-CORE-11 | No sidecar credential can administer the network | §2 I-6 |
| R-CORE-12 | Identities survive the client reaper | server/model/network_client_model.go:4179, :4199 |
| R-CORE-13 | Settings-owned tunables; a `Logger` with connect's methods; pure Go for wasm; mobile budgets | connect/CODESTYLE.md:140-151, :179-182; [R:sdk-clients] §3 |
| R-CORE-14 | Outward actions need an I-8 approval from every entry point | §2 I-8; owner decision 75 |
| R-CORE-15 | One person in several networks, no key linking them | §7 R-TEAM-3; owner decision 23 |
| R-CORE-16 | Admission and revocation only by signed config-repo records, from v0 | owner decisions 3, 5, 110, 112, 127 |
| R-CORE-17 | Owner-bound repos take only consented devices; members' devices alarm on admissions under them that they did not sign | owner decision 126 |
| R-CORE-18 | Each network's search index cache stays sealed on the device, is fetched by sync position, holds no query, and is deleted with the content or access it derives from | owner decision 166; §11 D-EVS-26 |
| R-CORE-19 | An indexer's remote serving leaves local searches their targets and persists no query, its served record one row a requester, repo and day | owner decisions 175, 294; I-13 |
| R-CORE-20 | On Community a daemon runs the storage service for its island or, as the store indexer, the network store, an indexer enclave only the network store, on a persistent volume, and an app's or browser's sidecar role its own island only; each device sets its own store cap and cache cap | owner decision 816 |
| R-CORE-21 | A cloud VM's daemon enrolls at its first boot with the single-use invite in its startup metadata, then waits for a member device's approval | owner decision 817 |

### 5.3 What exists today

**connect**
- `BringYourApi` has `AuthNetworkClient(Sync)`, `RemoveNetworkClient` and `GetClientKey`, but no refresh (connect/api.go:20-62, :256-330, :548-570). `NewClient` (connect/transfer.go:2267) takes a `ClientKeySeed` (:1657-1663) and `ClientAuth` (connect/transport.go:348-364).
- `ClientKeyManager.Sign` signs without a label (connect/transfer_key.go:221-229), and the key history does not stop an operator malicious from first contact (connect/transfer_key_history.go:22-26). The ClientKey is plain Ed25519 from a 32-byte seed (connect/transfer_key.go:127-129).
- Package connect's untagged tun.go imports gVisor (connect/tun.go:38-50), so a file using any connect type, even `Id` (connect/id.go:15), `Logger` (connect/log.go:41), `MonitorValue` or `CallbackList` (connect/util.go:74, :220), links the IP stack.

**server**
- A client token creates only its own children (`source_client_id`, server/model/network_client_model.go:191, :374-394). A child is exempt from the client caps (:535, :757-779), never becomes a peer (connect/transfer.go:17611-17617) and ends with its parent (server/session/by_jwt.go:679-700).
- The reaper deactivates a top-level client after 30 idle days and deletes it 30 days later, and deletes a child after 30 days unseen (server/model/network_client_model.go:4179, :4199, :4467). One resident serves each client id and instance (server/model/network_client_resident_model.go:62-68).
- `/auth/code-create` escalates a client token (server/api/route_authz.go:123), and expiry is not enforced (server/session/AUTH.md:229; §7.3); a removed client's tokens stop at once (server/session/AUTH.md:197). `GET /auth/refresh` takes a bare Client token (route_authz.go:115), and `POST /network/auth-client` (OwnClient) mints and reissues client tokens (:132), neither with a proof of possession.

**Missing:** everything below.

### 5.4 Sidecar: fields, settings, lifecycle, components

**Reserved approval kinds (QD-1923).** After one-click unsubscribe, reserve 31 `delivery_review` and 32 `threads_finish`. If independent review fails again after the retry on an unattended run, park each outward action under 31. Only the person can answer on an approval-capable device. No standing approval covers it. Drop the action after seven days without an answer. Use 32 to Finish one thread or a batch, or to grant standing approval for a named repository. The person's confirmed Drop of a thread stays separate (DESIGN-COMPUTE.md 16.3, 36.12, 49.8).

**Programs (CA-109, CA-110, QD-1511).** Use kind 28 `program_share` and kind 29 `program_schedule`. Creating a schedule or widening its scope takes kind 29. Use `Sidecar.Authorize` at action version 5 on an approval-capable device. Neither the safety classifier nor a server gate decides these actions. Look up the effect key on the kind-60 share or the kind-59 schedule naming the approval.

**Template settings (QD-2152, QD-2153, QD-2161).** Kind 29 binds the exact installed release and preview, the separate drafting recipient and each agent’s delivery reviewer, including the disclosed terms and the cost of both checks. A change to eval drafts from the installed program requires a fresh approval for the same schedule. Its sealed `draft_change` card grants no install files, branch, push, pull request or launch. Preserve the trigger and due clock. See DESIGN-COMPUTE §§29.10, 41.7 and 41.19.

**One-click unsubscribe (I-8, QD-1753).** The confirmed one-click unsubscribe is an outward action. Bind the approved effect to the stored message and the exact destination. Require a verified DKIM signature covering both `List-Unsubscribe` and `List-Unsubscribe-Post`. Send the fixed RFC 8058 control value `List-Unsubscribe=One-Click` through the network’s egress as §15.9.2 specifies. Keep the incoming body local. An unrelated valid signature, a changed destination or missing approval authorizes nothing. In an app that runs its own core and has no gate of its host’s, the person’s tap and confirmation file the request through the private one-call gate of §15.10 (QD-2025; the owner, 2026-12-22), for that one message and destination and nothing else. Both are read again after the approval, and a changed one refuses. The live action waits for the gate, signature checks and passkey prerequisite.

```go
// Every leg: sidecar.go, settings.go and the root's id, log and monitor files import no connect package, so
// §18.10's sidecar_http leg links them (§4.4) and no connect package, its Id being the root's own twin of
// operator-core's (owner decision 276). Sidecar is safe for concurrent use.
type Id = operator.Id // operator-core's: server.Id moved, type Id connect.Id with its marshalling (§4.5;
                      // owner decision 251); connect-facing files convert: connect.Id(id); NewId stays here, on
                      // crypto/rand

type Logger interface { // connect.Logger's methods (connect/log.go:41); connect-facing files adapt it
	Info(args ...any)
	Infof(format string, args ...any)
	Warningf(format string, args ...any)
	Errorf(format string, args ...any)
	V(level int32) Verbose // Verbose: Enabled(), Info, Infof
}

// MonitorValue[T comparable] and CallbackList[T any]: the root's copies of connect/util.go:74, :220.

type SidecarApi struct { // net/http: bind, refresh, the exchange and the sidecar routes (§7-§20)
	stateLock  sync.Mutex
	byJwt      string                                        // the authenticated jwt
	dpopSigner func(method, url, ath string) (string, error) // the ClientKey's proof (§7.4), by crypto/ed25519
	transport  http.RoundTripper // connect leg: dials by its ClientStrategy's ConnectSettings().DialContext
	                             // (connect/net_http.go:777, connect/net.go:232), egress-bound as
	                             // connect/net_http.go:3663-3668 requires; sidecar_http: net/http's fetch
}

type Sidecar struct {
	host           SidecarHost // Store(); KeyStore() (nil: pass only); TokenSource() (nil: D-CORE-8's refresher)
	settings       *SidecarSettings
	sidecarApi     *SidecarApi
	state          *MonitorValue[SidecarState] // Locked → Unenrolled ⇄ Offline ⇄ Online (5.6); a locked
	                                           // store → Locked (5.9); only a verified SidecarRevoke → Revoked
	eventCallbacks *CallbackList[SidecarEventFunction]

	stateLock sync.Mutex
	keychain  *keychain        // nil while locked; holds this network's root key R_n (5.9)
	identity  *SidecarIdentity // ids and identity public key
	leg       *sidecarLeg      // declared per leg: !sidecar_http, a BringYourApi on the same jwt, the components
	                           // and one connect.Client per client generation; sidecar_http, the long-poll (§6.8)
}

type SidecarAction struct { // every outward action (I-8)
	Kind      SidecarActionKind // tls/ or smtp/ publish or listen; forward; expose; egress change; invite or share;
	                            // alias create or delete; agent-config write or delete in a shared repo (§16.5);
	                            // DNS user record set or delete; mail to a non-member with no approved-recipient
	                            // record (§15.7's rcpt/; owner decision 280), or to any non-member in a tainted
	                            // run; an access request through the team directory (§16.11; CanonicalAction
	                            // version 3); payment; a restore; a TL4 allowance for a recipient domain (§14.4).
	                            // On the wire one verb a value (§16.8): 1 publish,
	                            // 2 listen, 3 forward, 4 expose, 5 egress_change, 6 invite, 7 share,
	                            // 8 alias_create (burners too, §15.8), 9 alias_delete, 10 agent_config_write,
	                            // 11 agent_config_delete, 12 dns_set, 13 dns_delete, 14 mail_send,
	                            // 15 access_request, 16 payment, 17 restore, 18 mail_tls_unauthenticated (owner
	                            // decision 436), new kinds appending: DESIGN-COMPUTE.md's 19 enclave_create,
	                            // 20 enclave_egress_direct, 21 compute_budget_raise, 22 enclave_delete,
	                            // 23 fetch_unlisted_url, 24 tainted_send, 25 calendar_write, 26 service_write
	                            // (owner decisions 737, 749, 756, 768, 772), 27 support_send (owner
	                            // decision 783), 28 program_share, 29 program_schedule, 30 mail_unsubscribe
	                            // (QD-1861), 31 delivery_review and 32 threads_finish (QD-1923).
	                            // Kinds 19 through 32 require CanonicalAction version 5 (§16.8).
	                            // For publish and listen, host and socket_name distinguish tls/ from smtp/.
	Canonical []byte            // built by the daemon; payload_sha256 = SHA-256(Canonical)
	Risk      SidecarRisk       // 1 normal, 2 high, the wire's values (§16.8); every action is normal: no policy
	                            // field and no classifier raises one, and no decision needs an SSHSIG, in v0 and
	                            // every milestone until a customer asks (owner decision 279)
	RunId     *Id               // a decision binds (approval_id, run_id, agent_id) and authorizes at most
	AgentId   *Id               // `uses` distinct actions, each once (§16 D-MCP-11)
	Effect    SidecarEffect     // live, set by the caller: what Authorize runs once the use is reserved (§16.6)
	Outcome   *SidecarOutcome   // set by Authorize
}

type SidecarEffect interface { // one outward action's effect, idempotent per effectKey, which is empty under a
	// standing grant, where no ledger row is kept
	Run(ctx context.Context, effectKey []byte) (effectRef []byte, err error)
}
type SidecarOutcome struct { // what a use's effect came to (§16.6)
	State     string // done, not_done or uncertain
	EffectRef []byte // the component's reference to what it did
}
// A kind's lookup reads only the stored action, so a restart reconciles a reserved use with no caller alive; a
// kind with no registered lookup is refused before its Reserve.
type SidecarEffectLookup func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error)

type SidecarEvent struct { // AddEventCallback, `ur status`, the sdk listener (§18.5), ur://acl/grants
	Kind        SidecarEventKind // state, approval_pending, member_added, member_removed, key_changed, refused,
	                             // admission_alarm, recovery_rebind, recovery_window, recovery_unseen (5.6),
	                             // admissions_near_cap: on admin devices, from 90% of config_admissions' cap, with
	                             // §7.10's cleanup list,
	                             // head_alarm (§6.4); index_mismatch, index_malformed (§11.14); search_alarm: an
	                             // indexer's hit that its text disproves, or a local hit it omitted (§11.14);
	                             // history_drop: a drop's state changed (§11.7); access_request: an approver's
	                             // pending directory request, and access_decided: the requester's, with its
	                             // outcome; directory_erasure: a repo owner's revocation still waiting for the
	                             // directory's erasure runner past 24 h, then done (§16.11); erasure: an erasure
	                             // this device runs or may finish changed state (§11.12); mail_send: an internet
	                             // send's outcome for a recipient domain changed (§14.5); evs_conflict: §11.11's
	                             // restart row left a local conflict ref, or its kept row keeps a change the
	                             // store didn't take, Outcome its reason, an ordinary event; evs_alarm: storage
	                             // that fails a reader's or writer's check (EvsAlarm); evs_gap: a re-pin past
	                             // §11.9's budget (VerifiedSince); record_alarm: the record's and the directory's
	                             // reader alarms (RecordAlarm; §16); credential_store: an enrolled daemon found a
	                             // readable network by_jwt in a host store (5.6), with no path or value, ur status
	                             // naming the store kind; ct_alarm: §13's CT watch, Evidence[0] the leaf's
	                             // SHA-256; mail_receiver_alarm: D-MAIL-15's and D-MAIL-17's (§15); mail_records:
	                             // a mail domain's prompt changed, a fix was made, or a key this device holds is
	                             // missing from DNS or not its own (§15.9.1); bridge_alarm
	                             // (§17); key_changed: gkm serves under this sidecar's id a ReaderKey it never
	                             // signed (§10.5's readerkey row; owner decision 358); storage: Storage changed,
	                             // its mode or holder, the holder's reachability, the queue's count, a cap reached
	                             // or cleared, a cache eviction, a migration's state, an export's progress, a
	                             // pairing's offer or state, a downgrade's grace warnings or a store enclave's
	                             // countdown (owner decision 816)
	State       SidecarState
	Reason      SidecarStateReason // Unenrolled: expired, refused, parent_lost, session_ended, network_deleted, keystore_lost;
	                               // Offline: subprotocol_store_failed, the damaged sealed file in the
	                               // network's subprotocol store a generation could not start on (5.9's
	                               // Failed; owner decision 616); Revoked: signed (§18.5's GetStateReason)
	GroupId     *Id // membership kinds: the §10 group
	SidecarId   *Id // membership kinds: the reader; admission_alarm: the admitted sidecar;
	                // recovery_rebind: its signer; recovery_unseen: the recovered device; head_alarm: the peer,
	                // nil for a fork evs shows; index alarms, history_drop and evs_alarm: the signer;
	                // search_alarm: the indexer; record_alarm: the writer or signer; mail_receiver_alarm: the
	                // receiver, or on Community the later of two devices sockets lists on smtp/25/mx
	RepoId      *Id    // index alarms, search_alarm, history_drop, directory_erasure, erasure, evs_conflict,
	                   // evs_alarm, evs_gap, record_alarm, mail_receiver_alarm
	RefId       *Id    // index alarms, history_drop, evs_alarm, evs_gap; evs_conflict: the local conflict ref
	Path        string // index alarms: the alarmed path; history_drop: its first listed path (§18.5's Drops
	                   // lists all); evs_conflict, evs_alarm: its path; a path local to this device, never
	                   // logged (I-13)
	DropId      *Id              // history_drop
	DropState   SidecarDropState // history_drop: pending, cancelled, executing, done (a held drop reads done,
	                             // owner decision 184), refused, or invalid: it failed this device's checks (§11.7)
	NotBefore   time.Time        // history_drop: its window's end (owner decision 183)
	SearchAlarm SidecarSearchAlarm // search_alarm: mismatch (an opened hit's text disproves it) or omission (a
	                               // local confirmed hit that no page of the checked span returned)
	RequestId   *Id // access_request, access_decided: the directory request; directory_erasure: its erasure request
	Outcome     string // access_decided: approved, denied, cancelled or expired; directory_erasure: pending or done
	SendId      *Id // mail_send: the send, whose outcomes §18.5's GetSendResult reads
	ApprovalId  *Id
	HeadAlarm   SidecarHeadAlarm // head_alarm: fork (two pins that disagree; a head evs serves that does not
	                             // extend this device's pin is one, SidecarId nil and Evidence this device's
	                             // RefHead and evs's), withheld (PROOF OF WITHHOLDING), unverified, unwitnessed
	                             // (24 h without a consistent witness; 1 h for a revocation it signed), or
	                             // rollback: a push reset presenting a durable topic below the version this
	                             // client holds (§6.8; owner decision 300), SidecarId nil and Evidence the
	                             // two TopicVersions as protobuf bytes, the held one first; or an authorization
	                             // log whose holder names a tip below this device's pin (§6.4, §7.9's restore
	                             // row), SidecarId nil and Evidence the two AuthPins, this device's first
	Evidence    [2][]byte        // head_alarm: my pin and the peer's or api's (on Community the store holder's,
	                             // owner decision 816), as §6.5 encodes them (AuthPin,
	                             // GenHead or RefHead); recovery_rebind at a void or a compromise
	                             // rebind: the AuthPins at which keychain.wrap was sealed to the binding that went
	                             // and re-sealed (5.9);
	                             // ct_alarm: [0], the leaf's SHA-256; key_changed: [0], the foreign key's SHA-256
	EvsAlarm    SidecarEvsAlarm  // evs_alarm, a closed set: missing_segment, tamper (a failed entry hash, AEAD,
	                             // oid or statement), version_rule (off §11.7's rule), epoch_overdue (a writer
	                             // 1 h past due_by_ms) or prefix_rule (8.8's rules)
	VerifiedSince time.Time      // evs_gap: the time of the newest re-pin past §11.9's budget, which the pin
	                             // record holds; EvsRepo.VerifiedSince(refId) answers it later, zero when
	                             // nothing was skipped
	RecordAlarm SidecarRecordAlarm // record_alarm, a closed set of 15: chain_gap, chain_fork, bad_entry (RECORD.md
	                             // section 5.4's steps 1-4, section 5.5's steps 1-3, 5 and 6), depositor_kind,
	                             // deposit_unjudged (a depositor's deposits stand, nothing lost, their pin before
	                             // what this device retains; RECORD.md section 5.4's step 3),
	                             // early_removal (a BASE or ERASE taking an entry before keep_days, or a class 7
	                             // entry), path_rule, parked_writer, over_cap, over_limit (§16.11's limits row),
	                             // id_reuse, bad_erasure (an ERASE, CUT or CLOSURE from another signer, or an
	                             // erasure_request that fails its check), bad_decision, log_check (RECORD.md
	                             // section 10.2) and moderation, which apps show as a notice; head_alarm stays
	                             // HeadCheck's, index_mismatch the index's and evs_alarm storage tampering's
	BridgeAlarm string           // bridge_alarm: block_conflict (§17.4), share_holder_removed (§17.9),
	                             // principal_mismatch (§17.9's verify), state_unverified (§17.8), block_refused
	                             // (D-BRIDGE-16) or, from a VPN component, narrowing_overdue (§18.10's memory row,
	                             // backing off to daily; owner decision 487)
	Erasure     *SidecarErasure  // erasure: its id, state and what is left (§11.12, §11.13's wait)
	Storage     *SidecarStorageState // storage: the network's storage as this device now sees it, which §18.5's
	                             // Storage().Status() also answers (owner decision 816)
}

type SidecarStorageState struct { // where a network's content lives, as this device sees it (owner decision 816)
	Mode            string // hosted (compute plans, Team); network: a store indexer holds the network store; island:
	                       // local, with no store indexer, this device holding its own
	Holder          string // network: the store indexer's config device name; island: this device's; hosted: ""
	HolderId        *Id    // the holder's sidecar_id; nil when hosted
	HolderThis      bool   // this device holds the current store
	HolderEnclave   bool   // the holder is the network's indexer enclave (DESIGN-COMPUTE.md §11.10)
	HolderProvider  string // an enclave holder's provider, which the storage screen names; else ""
	HolderEnd       time.Time // a provider enclave holder stopped for its compute balance: its 72-hour grace's
	                       // end (DESIGN-COMPUTE.md §9), when the adapter deletes its volume; never a cloud VM's,
	                       // which its own cloud bills; else zero
	HolderCloud     string // gcp | aws: the holder is a VM in the person's own cloud account, made by the apps'
	                       // cloud wizard (owner decision 817); else ""
	HolderAccount   string // that GCP project or AWS account, which the storage screen names
	GraceKind       string // "": none; chosen (a chosen downgrade: 30 days) or lapse (90 days, its mail deposits
	                       // still landing), the hosted store read-only meanwhile; paying restores all (§20.7)
	GraceEnd        time.Time // when the hosted copies are deleted; else zero
	GraceWarning    time.Time // the next warning: 7 and 1 days before a chosen downgrade's end, 30, 7 and 1
	                       // before a lapse's; else zero
	Clearable       bool   // a browser holds this island, which the browser may clear (§18.8)
	Backup          bool   // a phone's island rides its iCloud or Google backup, sealed objects only (OsBackup)
	BackupRecovery  bool   // the member's recovery binding stands in the log and its wraps in the store (§10.5), so an
	                       // island restored from a backup taken now opens with the code. The log takes a binding
	                       // first, and a backup taken before its wraps stand opens with no code. A phone that only
	                       // came back with its island goes by the binding alone
	StoreBytes      int64  // the current store's bytes, as its holder last reported them
	CapBytes        int64  // the holder's cap; 0: none, the store unbounded
	DiskBytes       int64  // the holder's disk, or an enclave's volume, as the holder last reported it
	FreeBytes       int64  // its free space then
	Full            bool   // the holder is at its cap, refusing pushes that add payload (§20.7's list); on another
	                       // device, while the holder refuses its waiting changes so (DESIGN-UI.md's ST2)
	CacheBytes      int64  // this device's cache of a Community store another device holds (§11.11)
	CacheCapBytes   int64  // 0: unbounded
	Queued          int    // pushes in the write queue, not yet delivered to the holder (§11.11): the quiet sync
	                       // status, never the migration bar
	QueueWaits      EvsQueueWaits // why they wait although the holder is there: storage_full, locked, or ""
	Unsaved         int    // changes the holder didn't take, kept until the person decides (§11.11's kept row)	Left            int    // changes made for a store that left this device, which its own island cannot take
	                       // (§11.13.1's left row): they stay here, listed and exported by 5.8's storage.left
	Refused         int    // queued files and deposits that ended refused in the last 7 days with no caller to hear of
	                       // it: this device sends none of them again; a file whose path a later change here saved
	                       // is none of them any more
	RefusedRepo     string // the newest's repo by the name it has here, its path, "" for a deposit, and its code
	RefusedPath     string
	RefusedCode     string
	MovingRepo      string // a repo whose branches come over from a store that left this device, which its file
	                       // changes wait for (§11.13.1's left row); "": none
	MovingWait      string // moving, or why the last try did not bring them: slow, disk_full, again
	NotOpen         string // why the store this device holds did not open: disk_full, again; each is tried again
	                       // every Storage.Device.OpenRetryInterval; "": it is open, or another device holds it
	HolderReachable bool   // the holder answered within Storage.HolderRetryInterval
	HolderUnasked   bool   // no dial of the holder ended since this device started: offline is not known yet
	MigrationBytes  int64  // local content outside the current store, which the migration bar shows; 0: no bar
	Migrations      int    // migrations listed (5.8's storage.migrations), the bar's count
	Migration       string // the newest's state: "": none; pending, running, paused, clash (waiting on a
	                       // person's choice), done or failed (its STORAGE_ or EVS_ code in storage.migrations)
	Paired          int    // island: devices paired with it for reach alone (5.8's storage.pairings; §7.9's
	                       // pairing); 0 on a hosted or a network store, whose designation retires them
	PairingPending  bool   // a pairing waits for the person to compare its safety number on both devices
	Restored        string // the store an export brought back beside the one in use (§11.13.1): "" | unfinished (its
	                       // restore stopped, the same import goes on) | words (waits for the 12 words) | window
	RestoredExport  time.Time // when that export was taken
}

type SidecarErasure struct { // §11.12's erasure as its eraser's device, or a device that may finish it, sees it
	ErasureId   Id
	State       string    // fenced: its CUTs committed, its documents masked and unpublishable, its own keys
	                      // gone with the first ERASE; rewriting; waiting: a 429 for its allowance or turn, or
	                      // room for its CUT in a ref's full erasure set (§11.12's cut row);
	                      // done: every key destroyed; stalled: no device that may finish it is running
	ObjectsLeft int64     // rekey objects not yet re-keyed (§11.13's wait row)
	BytesLeft   int64     // their closure bytes
	Unreached   time.Time // the last try that couldn't read a path's oldest versions: what evs showed is
	                      // destroyed, and a part is left until evs shows it; zero: none (unreached_ms)
	NextTry     time.Time // the last 429's retry_after_ms, or this device's next try of a file erasure it has not
	                      // finished (§11.12's file row); zero when none waits
	Finish      time.Time // §11.13's bound from BytesLeft, the allowance and the turns; zero below the limit
	// Erasures' alone, an event leaving them out: what was erased and who may still hold it (§11.12's file and
	// holders rows)
	Path            string    // a file's erasure: the file, as this device names it
	ErasedAt        time.Time // the newest ERASE's time, or the file's DROP's; zero: nothing destroyed yet
	EraserSidecarId Id
	HoldersKnown    bool      // false: what Holders rests on could not be read
	Holders         []*SidecarErasureHolder // each device not known to have synced since: its sidecar_id, member_id,
	                                        // last known sync, and whether its access was removed
}

type SidecarStatus struct { // Status(): `ur status`, §18.5's GetState and GetStateReason
	State       SidecarState
	Reason      SidecarStateReason
	Opening     bool      // State is still locked and the keychain is open: its identity is being read, and an
	                      // event tells how that ended. What gives up on a locked device waits for it
	Generation  int64     // the bound client generation (5.5)
	WitnessedAt time.Time // the newest consistent HeadCheck witness (§6.4); zero: none yet
	Unverified  [][]byte  // the open UNVERIFIED auth pins (§6.4), as AuthPin bytes; empty: none
	SecureUpdateDue bool  // core asserts a secure floor past this release's secure_version (§6.4)
	CtWatchDegraded bool  // §13's CT watch cannot run as it should
	Lines       []string  // one line a condition, such as an unmirrored log or a waiting erasure, filled by each
	                      // component through the core's status seam and printed by `ur status` as is; nothing
	                      // parses them
}

type SidecarIdentityBinding struct { // 5.5; signed by the ClientKey and the identity key
	NetworkId, SidecarId, ClientId Id
	Generation                     int64 // 1 for a sidecar_id's first binding, then n+1 for every new client:
	                                     // re-enrollment, pairing, fallback (5.8)
	ClientPublicKey                []byte
	IdentityPublicKey              []byte
	IssuedAt                       time.Time
	Browser                        bool // the device says that it runs in a browser (7.9's Browsers)
}
// On the wire, in protocol/bridge/auth.proto: SidecarIdentityBinding{network_id = 1, sidecar_id = 2,
// client_id = 3, generation = 4 (int64), client_public_key = 5, identity_public_key = 6, issued_at_ms = 7 (int64),
// browser = 8 (bool, owner decision 1436)},
// carried as SignedSidecarIdentityBinding{body = 1, client_signature = 2, identity_signature = 3}, body being the
// first message's bytes. Each signature is over §6.9's signed bytes with SIGNED_SIDECAR_BINDING = 0x1A01: purpose
// binding-client by the ClientKey, connect's Ed25519, and binding-identity by the identity key, a double signature. Verifiers check the received body
// bytes, never a re-marshal. Hello.binding and POST /sidecar/bind carry the marshalled wrapper, and 5.15's
// signatures column stores those bytes verbatim, since the table's other columns cannot rebuild them.

type SidecarSettings struct { // validate refuses every number that is not positive, on every leg, so zero is
	// never unlimited or off; only a field tagged settings:"zero" gives zero a meaning, which its comment states:
	// Search.CacheByteCount (in memory), AutoLockTimeout (never), IdleExitTimeout (never), Storage.CapByteCount
	// and Storage.CacheByteCount (unbounded)
	Instance, ApiUrl, PlatformUrl, AuthUrl, AppVersion string
	EvsUrl, GkmUrl, SocketsUrl, DnsUrl                 string // every url empty in DefaultSidecarSettings, so
	                             // NewSidecar refuses until its host sets them from §18.9's embedded host table,
	                             // the one copy of these names (§19.4's; owner decision 282)
	Connect               *SidecarConnectSettings      // client generations (below)
	ProtocolSettings      *SidecarProtocolSettings     // §6.6
	TokenRefreshSettings  *SidecarTokenRefreshSettings // sdk's schedule (sdk/device_token_manager.go:20-27, :266-275): jti-drawn 0.4-0.5 window, 5 min floor, 15 min retry
	KeychainSettings      *SidecarKeychainSettings     // Argon2id parameters, pass and code tries (5 per 10 min),
	                             // AutoLockTimeout: 10 min with no request on any local socket (control, mcp, hook,
	                             // git), never while 5.8's busy rule holds; zero never locks (5.9; owner decision 284)
	LocalSettings         *SidecarLocalSettings        // sockets; IdleExitTimeout: 10 min, zero never exits, counted
	                             // only by an auto-spawned daemon (5.8); RequestTimeout: 30 s for a local request's
	                             // own work, a person's wait (a /dev/tty confirmation, the daemon's presence
	                             // prompt) running under its method's own bound, and git-mode streams and MCP
	                             // sessions keeping theirs (Mcp.CallTimeout); a ur git command, an evs import or
	                             // export, a store's import, an export of what is left and a file's transfer have
	                             // none and end with their caller;
	                             // FirstPort: 17000 (5.8);
	                             // EventRingEventCount and EventWaitTimeout: 5.8's events method
	Mcp                   *SidecarMcpSettings          // §16
	Ingest                *SidecarIngestSettings       // §16.7
	Record                *SidecarRecordSettings       // §16.8
	Search                *SidecarSearchSettings       // §16.10; 5.9's index cache; §11.14's remote search
	RepoIndex             *RepoIndexSettings           // the index files of the general repos this device writes
	                             // (below; §11.14)
	Directory             *SidecarDirectorySettings    // §16.11
	Storage               *SidecarStorageSettings      // Community's storage service and cache (below; owner
	                             // decision 816)
	ComponentQueueMessageCount, ComponentQueueByteCount int // 256 envelopes, four of §6.6's 64-message peer
	                             // queues; 1 MiB, 256 envelopes in their 4 KiB pool class, a reassembled body
	                             // counting by its size, so one 256 KiB body takes a quarter of the queue
	MemoryBudgetByteCount int64 // §18.4's budget: 32 MiB on iOS and every js leg, 16 MiB on Android (owner decision 815);
	                            // contains §6's process-wide reassembly, idempotency and credit caps; proving
	                            // (§14) sits outside it, under the injected prover's own MemoryMaxByteCount
	                            // (2,496 MiB: two loaded shapes and one proof in flight, kept by counting and a
	                            // collection after each proof; owner decision 647; DESIGN-DETAILS.md section
	                            // 3, 3.2.8):
	                            // SmtpSenderSettings.ProverConcurrency defaults to 1, and a host records p/ only
	                            // after Prover.Measure finishes inside that bound, one that cannot recording
	                            // none and only queueing
	StreamChunkByteCount  int
	Log                   Logger // nil: connect.DefaultLogger() (glog), adapted; sidecar_http: none unless set
}

type SidecarSearchSettings struct { // §16.10's limits, 5.9's cache and §11.14's remote search; defaults only from
	// DefaultSidecarSettings(), which hosts adjust per class as sdk's applyMobileLowMemoryClientSettings does
	// (sdk/mobile_memory_policy.go:332; §18.4); a daemon designated for search (§7.9) applies CacheByteCount
	// 16 GiB and MemoryBudgetByteCount 192 MiB (owner decision 175)
	CacheByteCount         int64            // 4 GiB; 0 keeps the cache in memory (ephemeral sidecars)
	MemoryByteCount        int64            // 64 MiB of decoded index state, inside MemoryBudgetByteCount; app
	                                        // and page hosts set §18.4's smaller working sets, and every js leg
	                                        // defaults to 8 MiB plus 256 KiB of version-table pages (owner
	                                        // decision 815)
	VersionCacheByteCount  int64            // 256 KiB of 5.9's version-table pages a process, inside MemoryByteCount
	BackgroundByteCount    int64            // 1 GiB a day a network of sync downloads
	MoreByteCount          int64            // 1 GiB a call
	AllPolicy              string           // §18.4's mode for all: background (desktops, indexers), on_demand
	                                        // (ephemeral, cloud)
	HintCoalesce           time.Duration    // 1 min a repo, on the leading edge: a quiet interval's first hint
	                                        //   fetches at once (§16.10; owner decision 450)
	CursorTimeout          time.Duration    // 10 min idle, local and remote cursors
	HeadRefreshInterval    time.Duration    // 10 min: at most one forced head refresh a repo
	NonWriterSyncInterval  time.Duration    // 15 min: a reader that is not a writer syncs an owner-bound index
	                                        // at most this often (§16.10's receipts)
	SessionSearchCount     int              // 2 at once a session
	SessionSearchRate      SidecarRate      // 5 a second, burst 10, a session
	SessionCursorCount     int              // 16 open a session, the oldest dropped
	DaemonSearchCount      int              // 4 local searches at once; 1 on every js leg, fitting the Worker's
	                                        // 8 MiB (owner decision 815)
	PageCpu                time.Duration    // 2 s of CPU a page, local or remote
	PageCandidateCount     int              // 1,000 candidates verified a page
	TooBroadCandidateCount int              // 20,000 candidates in a partition answer too_broad
	PageByteCount          int              // 64 KiB of MCP results a page
	RemoteMode             string           // "on" until the person picks on, own or off (5.9's state)
	RemoteTimeout          [2]time.Duration // 3 s unmetered, 5 s metered without a first page, then the next
	                                        // indexer
	RemoteServe            bool             // answer remote searches once designated: true on daemon hosts,
	                                        // false on app hosts
	RemoteSearchCount      int              // 4 remote searches computing at once, beside DaemonSearchCount
	RemoteQueueCount       int              // 16 waiting, each at most RemoteQueueTimeout, else
	                                        // RESOURCE_EXHAUSTED
	RemoteQueueTimeout     time.Duration    // 1 s
	RemoteCpuPerMinute     time.Duration    // 30 s of CPU a minute for all remote work
	RemoteCursorCount      int              // 64 open remote cursors, the oldest dropped
	RemoteRequesterRate    SidecarRate      // 30 a minute, burst 10: per requester at an indexer, and per
	                                        // indexer at a requester
	RemoteOwnAskCount      int              // 2 own indexers a search asks at once (§11.14's order row)
	RemoteSkipTimeout      time.Duration    // 2 min: a failed indexer is not asked (D-SDK-27)
	RemoteOnlineTimeout    time.Duration    // 10 min: how long a HelloResult, Pong or page keeps an indexer
	                                        // online, and the own indexer that answered last first
	RemoteRefusedTimeout   time.Duration    // 10 min: a repo an indexer refused in coverage is not asked of it
	RemoteServedTimeout    time.Duration    // 24 h: 5.9's memory of which repos each indexer served
	RemoteMismatchCount    int              // 3 mismatches from one indexer within RemoteMismatchInterval, 24 h,
	RemoteMismatchInterval time.Duration    // void its claims and skip it for RemoteDistrustTimeout, 24 h
	RemoteDistrustTimeout  time.Duration    // (§11.14's merge row)
	SkewGuard              time.Duration    // 40 min: evs's time check both ways (§11.8's 5b), which bounds a
	                                        // fold; a value of the format, changed on no side alone
	PinRingCount           int              // 64 (version, chain) pairs kept a ref, to match a coverage's pin
	RetainFactor           int              // 2: a retained bucket lives at most 2 of its windows past its
	                                        // roll-up
	ResyncInterval         time.Duration    // 1 h: §11.14's resync
	SyncRoundCount         int              // sync rounds at once a network: 4 on daemon hosts, 1 on app hosts
	                                        // and every js leg (DESIGN-DETAILS.md 7.2.1)
	                                        // and page Workers
	SyncRetryInterval      time.Duration    // 30 s, doubling to ResyncInterval: a round that failed on a read
	                                        // (these fourteen: DESIGN-DETAILS.md section 7, 7.2.1)
	ServedRecordTimeout    time.Duration    // 30 d: an owner's indexer keeps 5.9's served records, by their day
	ServedRecordCount      int              // 8,192 served rows at most, the oldest days dropped first: a last
	                                        // bound that ordinary use and one abusive reader never reach (owner
	                                        // decision 294)
	CompanionInterval      time.Duration    // 5 min on every host: the companion push's cadence (§11.14); 1 min once
	                                        // D-TEST-11's M2 run fixes 1 KiB blocks; no server signal carries it
	CompanionLogCount       int             // 4,096: the versions of a git ref past what ur/index holds that one
	                                        // companion push looks through; a ref further behind is a backfill's
	CompanionBuildByteCount int             // 8 MiB of entries one companion push carries, the rest the next one's
	CompanionNamesByteCount int64           // 32 MiB: the names partition a device that may not merge reads, §18.4's
	                                        // cap; past it the names are left to a device that may
	CompanionMissedCount    int             // 64: a device that may not merge indexes this many of its own pushes
	                                        // whose journal was lost, from the ref's log; more are a backfill's
	CompanionJournalWait    time.Duration   // 30 s: a push of this device that no journal unit holds is left this
	                                        // long to the process still journaling it (these five are readings)
}

type RepoIndexSettings struct { // the index host of a device that writes general repos: each git push's companion push
	// after it, and the upkeep, backfills and roll-ups, of its repos' indexes (§11.14); every value a reading
	TickInterval time.Duration // 1 min: how often upkeep looks whether a hint named one of its repos
	LookInterval time.Duration // 1 h: how often a repo is looked at though no hint named it
	StartWait    time.Duration // 1 min: upkeep begins this long after the device starts; zero begins at once
	MoveTimeout  time.Duration // 10 s: how long a committed git push looks for the files it moved, whose contents a
	                           // sparse clone may have to fetch; past it a moved file that also changed is a new one
	Schedule     *IndexerSearchSettings // TickInterval 1 min; IndexerGrace 24 h, §11.14's day past a bucket's expiry
	Backfill     *IndexBackfillSettings // BackfillAge 10 min (§11.14's coverage row) and AttemptCount 8; a push of a
	                           // git ref's backfill looks through BuildVersionCount 4,096 versions and stops at the
	                           // end of the push that passes BuildChangeCount 4,096 changed paths; NamesVersionCount
	                           // 128: a file-mode ref's names manifest is written again this many versions on, though
	                           // no name changed
}

type SidecarRate struct { // Count per Interval, bursting to Burst
	Count, Burst int
	Interval     time.Duration
}

type SidecarDirectorySettings struct { // §16.11's team directory, in team networks; its renewal and expiry
	// times are format values that every reader applies alike (§16.11), not settings (connect/CODESTYLE.md:145)
	SessionSyncInterval   time.Duration // 15 min while the daemon serves a session in the network
	IdleSyncInterval      time.Duration // 1 h otherwise
	ViewCoalesce          time.Duration // 30 s: a sync at each directory search or view, coalesced
	PhoneMeteredByteCount int64         // 8 MiB of cards a metered session on phones, which keep cards only while
	                                    // the view is open
	RenewJitter           time.Duration // ±5 min on hourly run renewals
}

type SidecarStorageSettings struct { // Community's storage service and cache (owner decision 816; D-CORE-24);
	// hosts adjust them per class as for Search (§18.4), and the person's cap and cache choices, made in the app's
	// storage settings or by ur storage cap and cache, persist per network in 5.9's storage.state over them
	CapByteCount        int64         // settings:"zero": 0, the default, leaves a held store unbounded, limited
	                                  // only by its disk; at a cap the service refuses the pushes that add
	                                  // payload, as §20.7's over-limit list does (§11.13.1)
	CacheByteCount      int64         // settings:"zero": 0, unbounded, on daemon hosts; 2 GiB on app hosts and
	                                  // every js leg: Community's cache of a store another device holds, evicting
	                                  // least recently used clean, unpinned content, never a queued write (§11.11)
	MemoryByteCount     int64         // 64 MiB on daemon hosts, 4 MiB on app hosts and every js leg: a held
	                                  // store's in-process state (leases, the push sequence, hints, the head
	                                  // cache), inside MemoryBudgetByteCount; pushes stream through §11.15's Blobs
	HolderRetryInterval time.Duration // 30 s, doubling to 10 min: redialing an unreachable holder, and at once at
	                                  // a foreground, the person's retry, this device's return to the network or
	                                  // the holder's own word (§9.9)
	HolderWaitWindow    time.Duration // 1 min: how long after a read, list or search that somebody waits for found
	                                  // the holder away the redials go from 1 s, doubling to HolderRetryInterval,
	                                  // instead (§9.9); 0 for never
	StreamCount         int           // 4 http streams a device keeps to its holder, beside one hints stream
	StreamIdleTimeout   time.Duration // 60 s: an idle http stream to the holder closes
	ListenStreamCount   int           // 1,024: the holder's evs/store max_streams, so 200 devices' five each fit
	ReserveByteCount    int64         // 1 GiB: a held store refuses payload while its disk's free space is under
	                                  // it, as at its cap (§11.13.1's refusal row)
	OsBackup            bool          // app hosts: true, the default: a phone's island rides its iCloud or Google
	                                  // backup, sealed objects only, its keys kept out (5.9's backup; §11.13.1's
	                                  // backup row); the person's switch in storage settings persists over it
}

func DefaultSidecarSettings() *SidecarSettings
func (self *Sidecar) Unlock(passphrase []byte) error // nil: the key store's wrap of U (5.9)
func (self *Sidecar) UnlockAndWait(ctx context.Context, passphrase []byte) error // Unlock, answered once the state has left
	// Locked, or with the reason it stays there: what an app calls, whose person sees the state next
func (self *Sidecar) Enroll(ctx context.Context, credential *SidecarEnrollCredential) error
func (self *Sidecar) Authorize(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error // runs the
	// effect: nil once action.Outcome exists, *ApprovalPendingError while pending, any other error a refusal
func (self *Sidecar) RegisterEffectLookup(kind SidecarActionKind, lookup SidecarEffectLookup) func()
func (self *Sidecar) Sign(purpose string, signedType bridge.SignedType, body []byte, agentId *Id) (*bridge.Signed, error) // §6.9
func (self *Sidecar) ServiceToken(ctx context.Context, resource string, scopes []string) (string, error)
func (self *Sidecar) Status() SidecarStatus
func (self *Sidecar) AddEventCallback(callback SidecarEventFunction) func()
func (self *Sidecar) Close()
func (self *Sidecar) CloseAndWait(ctx context.Context) error

// 5.6's revocation of another of this member's devices (D-CORE-20), on every leg, a read_only or ephemeral
// caller answering REVOKE_NOT_CAPABLE: ur devices revoke confirmed on /dev/tty, a remote-mode app's control calls
// (5.8) and §18.5's SidecarApprovals reach it, never MCP
type MemberDevice struct { // Devices(): this member's admitted sidecars, this one first
	SidecarId  Id
	Name       string    // its config device name
	This       bool      // the calling sidecar, which signs out instead
	ReadOnly   bool      // a page Worker (§18.8)
	Ephemeral  bool      // a quick burner
	CanApprove bool      // it can answer this member's approvals (§16.6); false while this sidecar can't tell
	State      string    // live, pending (suspended while its revocation awaits cosigns), parked, stale (a browser
	                     // that signed no ReaderKey for stale_leaf_days, §7.10) or revoked
	RevokeReason string  // why a revoked one was: lost, removed, compromise, unpaired or reaped; empty for one
	                     // that stands, and where the log doesn't say
	AdmittedAt time.Time
	LastChange time.Time // a browser's alone: when it last signed a ReaderKey (§7.10's stale row); zero: not known
}
type DeviceRevokeItem struct { // one row of a plan
	Effect   string // park, void, stands, reseal (5.9's backup rule) or key (offered for KeyRevoke)
	Kind     string // what the row names: device, delegation, recovery_binding, key, evs_share, grant, ...
	Id       []byte // an Id's 16 bytes, a recovery_binding's 32-byte key hash or a key's key_id (§6.9)
	Name     string // a device's or key's name, or an EvsShare's repo
	Position uint64 // the entry that carries it
}
type DeviceRevokePlan struct {
	PlanId     Id     // the first 16 B of SHA-256 over the target and its revocation state, the reason, since_n,
	                  // Signatures, Presence and the key item ids, never a statement header (5.6's sign)
	SidecarId  Id
	Name       string // the target's config device name
	Reason     string // "lost" or "compromise", SidecarRevoke's reasons (§7.9)
	SinceN     uint64 // compromise: where P starts (5.6), with its entry's time
	SinceTime  time.Time
	Items      []DeviceRevokeItem
	Signatures int  // counted signatures needed: 1, or k for an AdminSet member's device, this one counting once
	Presence   bool // set from the log, never by the caller: RevokeDevice needs presence (5.6's approval)
}
type DeviceRevokeError struct { // every refusal of the two calls below
	Code     string // 5.6's REVOKE_ codes
	Position uint64 // REVOKE_PARKS_SELF: the entry that puts this sidecar in P
}
func (self *Sidecar) Devices() ([]MemberDevice, error) // FAILED_PRECONDITION while Locked or Unenrolled
func (self *Sidecar) PreviewDeviceRevoke(ctx context.Context, sidecarId Id, reason string, lostAt time.Time,
	sinceN uint64) (*DeviceRevokePlan, error) // sinceN 0: the proposed position, which needs a loss time (5.6's
	// plan; owner decision 292); lost ignores both
func (self *Sidecar) RevokeDevice(ctx context.Context, planId Id, revokeKeyIds [][]byte,
	presence func(challenge []byte) ([]byte, error)) (entry *bridge.AuthPin, proposalId []byte, err error)
	// presence: the host's check over the act's countersigned bytes (§7.9's presence row), returning §6.9's
	// WebAuthnEvidence, which becomes each statement's countersignature (in control mode by 5.8's two calls), nil
	// only while the plan's Presence is unset; revokeKeyIds: the plan's key items the person left selected;
	// proposalId: §7.9's 32-byte proposal_id, set while k > 1 pends

// The search engine, search_*.go on every leg, and search_remote_*.go, which asks and serves §11.14's remote
// search, where connect links; §16.10's tools and `ur search` call it, and §18.5's SidecarSearch wraps it.
type SearchRequest struct {
	Text         string              // §16.10's query
	Repos        []Id                // empty: every readable repo with its index on (never secret, config, mailcfg)
	Scope        SearchScope         // SearchCached (default: buckets and any cached all), SearchLatest, SearchAll:
	                                 // the partitions; §16.10's breadth is SearchBreadth (SearchBreadthRepo,
	                                 // SearchBreadthNetwork, SearchBreadthAll), §22.4's oracle parameter
	                                 // sidecartest.SearchScope, a struct holding one of each, and search.proto's
	                                 // scope keeps its own 1 and 2
	Since, Until time.Time           // zero: unbounded
	Fuzzy        bool                // near hits even when 3 or more exact hits exist
	Filters      []SearchFieldFilter // §16.10's doc-table filters: from, subject, agent, run, kind, path prefix
	IncludeSpam  bool                // mail the device's join marks spam, which a search otherwise leaves out, and
	IncludeTrash bool                //   trash likewise (§15.7, §16.10's include; owner decision 444)
	AllowMetered bool                // scope all may fetch past §18.4's 25 MiB on a metered link
	Remote       string              // "": the network's remote mode (5.9's state); "off": this search stays local
	PageSize     int                 // default 50
}
type SearchHit struct {
	Repo, Ref  Id
	Path       string         // or a derived document's registered name (§11.14)
	Version    uint64
	Time       time.Time
	Signer     Id             // the document version's writer, for grouping by agent (§16.10)
	Fields     []SearchField  // display fields: title or subject, from, and kind-specific ones
	Snippet    string         // verified hits: around the match; mail: i/'s snippet; else empty
	State      SearchHitState // SearchVerified, SearchConfirmed, SearchPossible, SearchNear, SearchUnmatched (a
	                          // local possible or near hit an indexer's checked span disproved, §11.14's merge)
	Partition  SearchPartition
	Correction string         // SearchNear: the corrected term
	By         string         // "": this device; else the answering indexer's config name (§11.14)
}
type SearchProgress struct {
	Searched, Total          int       // partitions
	FetchBytes, FetchedBytes int64     // scope all: bytes still to fetch, and fetched so far
	Uncovered                int       // changes not yet searchable
	Waiting                  string    // "", "metered", "offline", "update"
	CoveredFrom              time.Time
	Remote, FallbackReason   string    // §18.5's remote states and fallback reasons
	RemoteBy                 *Id       // the indexer asked, or the one a notice names
}
// SearchStatus and SearchIndexer carry §18.5's SidecarSearchStatus and SidecarIndexer fields.
func (self *Sidecar) Search(ctx context.Context, request *SearchRequest) (*SearchStream, error)
func (self *SearchStream) Next() (page []SearchHit, progress SearchProgress, done bool, err error) // replaces the last
func (self *Sidecar) GetSearchStatus(repoId *Id) (*SearchStatus, error) // search_status (§16.10), GetStatus (§18.5)
func (self *Sidecar) SetSearchConditions(unmetered, charging, lowPower bool) // the host's reports (§18.7)
func (self *Sidecar) SetSearchForeground(foreground bool) // the app's lifecycle and a page Worker's tab visibility
                                                          // (§18.7); unreported counts as background
func (self *Sidecar) RunSearchBackgroundSync(ctx context.Context) error // an OS window, ctx's deadline its budget
                                                                        // (§18.5's budgetMillis); resumes next time
func (self *Sidecar) SetSearchPolicy(repoId *Id, mode string) error // nil repoId: every repo; "": the host default
func (self *Sidecar) DropSearchCache(repoId *Id) error              // nil repoId: every repo; 5.9's state stays;
                                                                    // resets the sync's loaded manifest, plan and
                                                                    // versions of each dropped ref, so its next
                                                                    // round fetches again (owner decision 599)
// remote search's requester side, on app hosts only (§18.4; CLI and browser requesters are Later):
func (self *Sidecar) GetSearchIndexers() []SearchIndexer                      // those that may answer, own first
func (self *Sidecar) SetSearchRemote(mode string) error                       // on, own or off (5.9's state)
func (self *Sidecar) AcknowledgeSearchIndexer(memberId *Id, allow bool) error // the notice; false sets own

// !sidecar_http files only, with the client generations, streams, sockets, bridge, tls and smtp listeners and
// the engine host interfaces (host_*.go), as §4.4 says; the sidecar_http leg declares SidecarConnectSettings
// empty and NewSidecar without components.
type SidecarConnectSettings struct {
	ClientStrategySettings    *connect.ClientStrategySettings // connect's default; in an app its network space's, so its
	                                                          // Sidecar dials as the app does (extenders, VLESS, DoH, proxy)
	ClientStrategyOpened      func(strategy *connect.ClientStrategy) // a host puts later changes of its dialing on it
	ClientSettings            *connect.ClientSettings // Required, no P2P; provides Network, plus Service while on tls/ or smtp/ (§13.6) and FriendsAndFamily while sharing (§8.11); never Public (§6)
	PlatformTransportSettings *connect.PlatformTransportSettings
	StorageEngines            SidecarStorageEngines // §4.5's seam: set by cli/ for ur daemon, sdk's app host and,
	                                                // from M13a, the page Worker's main; nil holds no store
	                                                // (owner decision 816)
}

// The storage service's engines (§4.5, §11.13.1; owner decision 816): evsservice's and gkmservice's, built over the
// ServiceHost the local backend fills for one held store; the root never imports them, as it never imports smtpproof
type SidecarStorageEngines func(host *ServiceHost) (evs operator.HttpEngine, gkm operator.HttpEngine, err error)

type SidecarComponent interface {
	Name() string                 // "evs", "sockets", "mail", "bridge", "tls", "storage" (owner decision 816)
	Attach(env *SidecarEnv) error // per client generation; returns promptly
	Close()
}

type SidecarEnv struct { // immutable; Ctx ends with the generation
	Ctx         context.Context
	Client      *connect.Client
	Api         *connect.BringYourApi
	SidecarApi  *SidecarApi
	Identity    *SidecarIdentity
	Secrets     SidecarSecrets // keychain namespace
	Store       SidecarStore   // component directory, streaming I/O
	Subprotocol *Subprotocol   // §6: inline, zero-wait handlers; streams
	Authorize   func(ctx context.Context, action *SidecarAction, decision *bridge.Signed) error // the gate: takes
	                                                    // the same action, its Effect included, and sets its Outcome
	Log         Logger
}

func NewSidecar(ctx context.Context, host SidecarHost, components []SidecarComponent, settings *SidecarSettings) (*Sidecar, error)
func (self *Sidecar) Pair(ctx context.Context, childJwt string) error // 5.8: same network, new ClientKey, generation n+1;
	// before anything is sent, childJwt must name this network and carry both the strict_exp and the admin_refused
	// claim (§7.4; D-CORE-7; owner decision 291)
func (self *Sidecar) AddComponent(component SidecarComponent) (func(), error)
```

**Lifecycle.** Per client generation, `run()` builds the client, registers §6's id 21842, handles §6's `core` push, and calls `Attach` outside `stateLock`; in the `sidecar_http` leg a generation is its long-poll (§6.8), which carries `core`, and no component attaches: §18.10's kept files run on `SidecarApi` and the keychain. Complete envelopes go to their component's bounded, zero-wait queue, which drops and counts when full (connect/CODESTYLE.md:119). `StreamData` fills per-stream buffers bounded by §6.7's credit instead, since stream bytes cannot be dropped (:123); an overrun resets the stream with PROTOCOL. Callbacks never block or call `CloseAndWait` (:171).

**Outward-action gate (I-8).** Every outward method calls `Authorize`, which passes under an active approved grant (§8) or a §16.6 decision that passes its spend check (owner decision 75), reserving the use durably before the effect (§16 D-MCP-11); otherwise it writes an `ApprovalRequest`, emits `approval_pending` and returns pending. `Authorize` runs the effect itself: under a decision, §16.6's steps 1 to 6 with the action's `Effect`; under a standing grant, the effect with an empty key and no ledger row. A retry returns the recorded `Outcome` without calling `Run` again unless that outcome is uncertain, and the approval's mutex covers steps 1 to 4 only, never `Run`. A kind with no registered `SidecarEffectLookup` is refused before its Reserve. In a tainted run (I-9) each outward action needs a fresh decision: the daemon spends no further use of a decision whose request was untainted (§16.6's TS1), and harness evidence counts only if the matching `requests` rule names it (owner decision 142). MCP, control mode, the CLI, local SMTP submission and the sdk remote backend all pass it; server-visible actions carry the decision to §8.10's gate.

**Who runs the gate (owner decision 1423, 2026-12-26).** Any app alone can do everything it offers, with no `ur` and no second device beside it. So every core that follows its network's config runs §16.6's gate over that config, one per core, by one path: `ur daemon` beside each network's bridge, and a phone's, a Mac's or a browser page's own core. The gate stands from the moment the follower stands, reconciles the uses that an earlier run left open, and goes when the follower closes, refuses its log or gives way to the next, so it stands again after a restart and after the network's store moved. A person's own act and an agent's file the same request as with `ur`, and the person answers it on the same device with its presence key (§16.6's host table). The network extension runs no gate, nor does a page that only reads. Without one every outward action is refused as not ready. Each refusal is logged by its kind and its reason alone, and an app gets the reason.

**Storage service (owner decision 816; D-CORE-21).** Every host has the `storage` component (QD-1887). On each client generation `Attach` starts `runStorageLimits` for an immediate read and refreshes at `Storage.Device.LimitsRefreshInterval`. Where the storage is changes with its move and not with the plan (owner decision 1188), so the end of a move here, and a store's answer that the storage left it for a store that the last limits do not name, have them read again at once and then at waits doubled from `Storage.Device.LimitsFollowInterval` up to the refresh interval, until api names that store; a store's word alone moves nothing. The restricted-session switch and the grace source work even with nil `StorageEngines`. Such a host refuses to open a store, including a phone's island. Unlock and lock still start and stop the limits work safely. With engines, on Community or while a local store awaits migration after an upgrade (§11.12), the component holds one store, the network's current store when this device holds it, and a second only during a migration (§11.13.1): its own island while the network store arrives, or a source not yet freed (an island once a store indexer is designated, a local store after an upgrade, the old store after a move), at `<state>/store/<network_id>-<g8>/`, g8 the hex of the first 8 bytes of that store's Genesis's SHA-256, until the migration frees it; a device holding neither runs no store. A `ur daemon` holds its island, or the network store where its `IndexerSet` carries `store` (§7.9), every byte under `<state>/store/<network_id>/` (5.9); an app's or a browser's sidecar role holds only its own island, an app's in its container and served only while the app is open (§3.6), a page Worker's in the key origin's storage, which the browser may clear (§18.8), and never the network store but for that island while it gives it to the store indexer it named (§11.13.1), which else only a store indexer holds: an always-on `ur daemon` the person runs or, where the person pays for one and its provider reattaches a persistent volume to each new incarnation, the network's indexer enclave, whose `ur` keeps `<state>/store/<network_id>/` alone on that volume, its scratch disk staying scratch for everything else (DESIGN-COMPUTE.md §11.10). The component fills the local backend's `ServiceHost` over that directory (§4.5, §11.13.1), hands it to `StorageEngines` and serves the engines' handlers: in process to its own Sidecar, whose evs, gkm and log clients then take a transport that calls the handlers with no socket and no token, and over §9.9's `evs/store` to the other sidecars the store admits and, for the pre-admission routes alone, to the network's other clients, listening while another sidecar may need it: always for the network store, and for an island while it admits a sidecar besides its device (its agents, the servers its device sponsors, the devices paired with it, §7.9's pair row), holds a live Delegation that may admit one (§7.8) or has pairing open, its registration plaintext and marked `network` or `island` (§9.9). A paired device, its `SidecarAdmit` marked `SIDECAR_CAPABILITY_PAIRED`, takes there only the pairing route's `unpair` and `reach` forms, never an evs, gkm or log route, nor `K_sock`, a key or a config read (§7.9's pair row); on the mail receiver's island the listener also hands its remote mail routes, `/mail/v1/remote/`, to this Sidecar's mail component, never the keyless service (§15.4's D-MAIL-22). As the store's holder it also answers §7.9's log routes, each statement and base checked against S(tip) and appended by the root's verifier (`storage_log`), as api does for a hosted network, and asks §18.7's push sender to wake a sleeping phone for a hint (§6.8). A device whose store another holds runs no service: its clients take §9.9's dialer, §11.11 keeps its cache and write queue, and `Storage.HolderRetryInterval` paces its redials. **Start:** after `Unlock` and before the first client generation attaches, the component opens the store, rebuilding its in-process state as hosted evs does after a Redis loss (heads from `head/`, the push sequence from the newest batch, leases at their holders' next renewal; §11.10), sweeping what a crash left half-written (temp files, a put's lock) and resuming a migration's record (§11.12); each generation's `Attach` then listens. **Stop:** at a generation's end it unlistens and drains as §9.5 drains; at `Close` or `CloseAndWait`, `uninstall-daemon` or the unit's stop (5.8) it also lets each push in flight commit or fail by its head CAS, fsyncs and closes the store. A Locked sidecar runs no client generation, so its store serves no other sidecar until `Unlock`, and 5.9's busy rule never locks a store indexer. The service is keyless (I-1): it opens no repo key, its files are evs's own ciphertext as their writers sealed them (5.9), and holding the store gives this device's sidecar no read, its own reads passing its admission and grants as any device's do. The component raises `storage` at each change of `SidecarStorageState`, and `ur status` prints one line saying where the network's content lives, its holder, whether that is offline, and what waits (5.4's `Lines`).

### 5.5 Identity (X10)

| Level | Id | Durable | Key | Admitted by |
|---|---|---|---|---|
| Network | `network_id` | yes | — | platform |
| Member | `user_id` (§7) | yes | recovery keys (5.9) | login; an admin's config-repo record |
| Sidecar (a device instance in one network) | `sidecar_id` | until revoked | identity key, a double signing key (owner decision 821; §6.9); X-Wing ReaderKey (§10.5) | `SidecarAdmit` in the config repo (5.6) |
| Client (transport) | `client_id` | until reaped | connect ClientKey | operator-signed history |
| Agent | `agent_id` in the sidecar | per registration | Ed25519 subkey, `not_after` ≤30 d (v1), read only inside a double-signed statement | an attribution label |
| Forwarding (apps; owner decision 197) | its forwarding Delegation's `delegation_id` | until revoked, superseded or its sidecar's revocation | forwarding key, a double signing key; X-Wing forwarding reader key; its forwarding clients' ClientKeys, all generated in the VPN component and never exported | its sidecar's forwarding Delegation (§7.9, §18.6) |

- **Binding.** `POST /sidecar/bind` appends each `SidecarIdentityBinding` (5.4) to a never-reaped log, which §6's `Hello` checks (D-PROTO-13). A `sidecar_id`'s first binding has generation 1 and creates its `sidecar_identity` row; each new client (5.8) binds generation n+1, the newest plus one, under the same `sidecar_id` and identity key, which that row holds, keeping admissions and grants. A client binds once, whatever the `sidecar_id`: `sidecar_identity_binding.client_id` is unique across every sidecar, so a copied token cannot bind a key of its own, and a binding must carry the key enrollment stored in `network_client_owner.client_public_key` where that column is set (§7.4, §7.7; 5.15's refusals). The binding names the client id as well as its key, so a peer resolves a client to its sidecar from signed bytes (§17.9). The `sidecar_id` names ReaderKeys, statements, admissions, client names and bridge addresses; the client id stays the transport, contract and policy subject. Git committers (owner decision 81) and §8's `sidecar:<id>` and `client:<id>` resolve through the log, and a sidecar reads a repo iff a subject it hosts does.
- **Agents.** A device or `--instance` is one sidecar per network. Agents are attribution labels on its client (`source = agent_asserted`) holding no credential or group key; the daemon signs, decrypts and enforces per-agent reads for them. Own reach (grants, an overlay address, an ssh key) needs the agent's own sidecar under its own OS user, container or VM, or in a wasm sandbox (DESIGN-COMPUTE.md §58.5) (owner decision 4); otherwise grants attach to the sidecar, usable by any local process (owner decision 47). An in-daemon agent has a durable `agent_id`, one per (sidecar, label): a random `Id` minted at the label's first session and kept in the network's keychain.ur beside that agent's subkey record, so it is restored with keychain.ur (5.9's backup) and cannot be guessed from the label; once `AgentRevoke` tombstones it, the label's next session mints a new one, a new registration being a new `agent_id` (owner decision 285). The daemon resolves a session's label to its id, which `McpSession` exposes and every MCP tool passes, into evs pushes' sealed provenance and `NewSidecarAction`'s `agentId` (§16.5; owner decision 470); a session with no agent has none. Under DESIGN-COMPUTE.md's sidecar skill a label is also the agent's registered name, with a card in its member's `agents` repo (owner decisions 744, 747; DESIGN-COMPUTE.md §20.5).
- **Signatures.** §6's typed `Signed` (a purpose and §6.11's `SignedType`), a double signature in v0 (owner decision 821; §6.9): the identity key signs every statement the server, or on Community the store's holder (owner decision 816), stores or verifies, every approval, a presence key's countersignature beside it where the evidence is `presence` (§16.6), and each session in its `Hello` (§6.4); agent subkeys, Ed25519, only sealed provenance that a double-signed statement carries, ended by a local `AgentRevoke` and by `not_after` (below), so that forging one needs the statement's signature too; the ClientKey, connect's Ed25519 key, only the binding and §7.4's DPoP proofs, nothing resting on either alone; an app's forwarding key only its sidecar's `WindowDelegation`s (§17.9). A compromised identity key means a `SidecarRevoke` for compromise and a new `sidecar_id`.
- **Signing keys (owner decision 821; D-CORE-28).** An identity, forwarding, Delegation, share or recovery signing key is one 32-byte seed, from which §6.9 derives both halves, so `keychain.ur`'s rows, the auth key's bundle and the recovery code keep their sizes; the seed never leaves the daemon or app process, and the halves are derived at unlock and held in memory as the seed is. `crypto/mldsa` is Go's standard library's, so no leg gains a module; a js/wasm Worker signs and verifies in Go as every leg does.
- **Agent subkeys (v1).** An `AgentCert{sidecar_id, agent_id, public_key, not_after_ms}`, `not_after_ms` at most 30 days after it is made, vouches for a subkey and carries no signature of its own (owner decision 821): it rides inside the sealed provenance it vouches for, RECORD.md section 5.3's `AgentSignedBody` and a push's sealed metadata (§11.6), which the identity key's double signature covers, and never in a log statement or config record; from `RecordEntry.version` 3, which writers emit and readers take beside version 2, the subkey signs log_id, entry_id and the body's SHA-256 under its own signing tag, `record-agent-hash`, rather than the whole body under `record-agent`, so the body streams through its hash (§16.8; RECORD.md section 5.3; owner decision 815's follow-up 17). A reader checks that the certificate names the sidecar that signed the carrying entry, that the entry's time is before `not_after_ms`, and then the subkey's signature: a bad signature alarms, and an absent certificate reads `agent_asserted`. `AgentRevoke` is a local act, not a record (owner decision 285): `Sidecar.AgentRevoke(agentId)` deletes the subkey from `keychain.ur`, and the daemon signs nothing more with it, since a subkey never leaves the daemon; readers bound a subkey by its certificate's `not_after_ms`. A compromised daemon is a `SidecarRevoke{reason: compromise}`, and provenance from its `since_n` on reads unattributed.

### 5.6 Login, enrollment, admission, refresh, revocation

**Enrollment and sign-out (QD-1764, QD-1767).** When a single network loses its keychain, follow §5.9’s single-network recovery before enrollment. Account sign-out closes the Sidecar and keeps its state. The phone stays admitted until the person signs the device out or another device revokes it. Only “Sign out” on this device’s row and `ur logout` call `Logout`. First explain what will be lost. If this phone holds a repo’s only copy, identify it and offer to move it before confirmation. `ur logout` does the same in the terminal: it names each such repo, offers `ur storage migrate` and `ur storage export` and asks about that loss by itself, then names the changes not sent yet and asks about the sign-out. Where the device is locked or has not verified the network, it says that it cannot tell and asks about that. The daemon takes the call only with the review the person confirmed, and from no harness. A vault its own store lists no object of is no loss and is not named; where the store does not say so, it is. A repo that moved away and came back, or that a move under way or an import has brought here, is named again: the last move decides.

**Signing out a device that holds storage (owner decision 1187).**
- *Only this device uses it.* The storage is removed at sign-out. Before that, the page names what is lost for good and takes a separate yes. Nothing is asked about storage that the device left, once all of it moved or where nothing was ever saved in it: a computer that joined a store with nothing of its own keeps no more than the vault an app makes by itself. Without a terminal that yes is `ur logout --delete-storage`. On ur.io it is a press in the key origin's own sheet, which gets what is lost from its Worker: the page may ask for that question and offer an export first, and its own word deletes nothing (owner decision 1479).
- *Others use it.* Sign-out is refused until the storage is moved or those devices are removed. A move that isn't finished refuses too.
- *It can't be read.* Signing out goes ahead, and the storage is left on the device, never deleted. A sign-in there to the same network finds it again. In a browser, "Also remove this browser" refuses with Try again while the storage can't be read, since nothing would open it later. Signing out with that switch off leaves everything there.
- *The device can't leave the network (owner decision 1204).* It is offline, others use its storage, that storage is being moved, its keys are gone or locked, or it was removed. The apps then offer “Sign out and leave it here”: keys and storage stay on the device, and the next sign-in there finds them. Moving the storage first stays the way to take the device out of the network.
- *Every way of signing out asks the same (owner decision 1250),* also This device on the Sessions page, and switching networks. It asks when storage or unsaved work on the device would be deleted or left there, and otherwise not at all.
- *On a computer (owner decision 1276).* Where the app runs the sidecar inside itself (§18.4), signing out takes the computer out of the network after the same question, and nothing of the person goes on running there. Where the person's own installed `ur` runs it, the computer stays in the network. The question says that everything stays here, and how to take the computer out.
- *Storage that another person left on the device (owner decision 1255).* Whoever is signed in sees that it is there, its size and since when, and no name. Only its own person can delete it, after signing in there.
- *All that is left, with nobody signed in (owner decision 1471).* A sign-in can end for good while the device still has the network's data: the account was deleted long ago, or its words are lost. Then no sign-in erases it, so the signed-out app does, by the person's own yes in its question (`ActConfirmed`). The question names every network that goes, by the name that the state keeps beside its ids for this, and the person can leave one out: nobody loses a second network by an answer about the first. `EraseSidecarStateLeft` takes the ones left chosen, whoever's they are, their keys first, storage that a sign-out kept and the sessions' folders included. A state that can't be read names none, and goes as a whole by a row that says so. Until all of it is gone, `SidecarStateLeftOf` says that something is left, and the same act goes on with it. The question itself is one controller in the sdk for the phones, the Mac, Windows and Linux (`SidecarLeftDataViewController`): it offers the act, asks with every network chosen, erases the ones left chosen, and shows a failure with the same choices still standing. Where somebody signed in meanwhile nothing goes, and the question closes. ur.io's sheet stays the key origin's own (owner decision 1479).
  - On a phone it takes every person's state (the sdk's `SidecarAppHost.EraseLeftData`). While the app holds any sign-in it refuses, and whoever signs in meanwhile waits for it.
  - On a computer it takes the instance under the daemon's lock (`EraseSidecarInstanceLeft`, `SidecarDaemon.EraseLeftData`). While any daemon has the instance, nothing is left and nothing goes, and `ur logout` is the way out. An installed `ur` that is signed in runs no daemon after a restart of the computer, or once its last one had nothing to do for a while. Nothing in the state tells its network from one whose sign-in ended for good, so the question names it like the others, and says that `ur` in the terminal is signed out of the chosen ones too. The person who still uses it leaves it out.
  - On a Mac the sandboxed app can't read the state, and the `ur` that it started goes on after its sign-out. So it asks that `ur`: `daemon.left` says what is left of which network, and whether the app started this daemon (`ur app-daemon start` gives it `--app-started`). By the person's yes `daemon.left.erase` ends it, with the chosen networks. It erases them once nothing has the instance open and before it gives back the lock, and the app starts it again to hear that nothing of them is left. A daemon of a unit, of a terminal or of the person's own `ur` refuses, and the app names `ur logout`. Where none runs, the app starts its own only if it had one here before, which a file in its state says without a name.
  - On ur.io the key origin does it for a frame that took no sign-in (`kept_look`, `kept_question`). The page can only ask for the question: it is a sheet of the key origin's own over the page, with a row for each network, and its own button alone erases, whatever the page says (owner decision 1479). No passkey is asked for, since nobody is signed in. Of the chosen networks each person's database goes first, with the keys, and then their files. It refuses while a Worker in any tab holds a person's lock.
- *A sign-in that merely ended* removes nothing. An agent's shell can't sign out at all.

**Erasing a deleted account's network from a device (owner decisions 1170, 1172, 1177, 1181).** This is another act than a sign-out, which leaves the store that the network's other devices may still read. It takes everything the device keeps of the network, its store included. A member of a Team can delete their own account while they are signed in to the Team: the server's answer names the network that ended, and the device erases that one, not the Team's, which goes on.
- *Whose act.* A person's, confirmed on that device. It is never an agent's, and the server's word alone erases nothing. The app that deleted the account or the Team erases once it has read the server's confirmation, with the network id that names. In a browser ur.io's page has no word in it: the key origin asks in its own sheet, by itself in the browser that the network was deleted from, and the press there alone erases (owner decision 1526). Another device learns it when its own sign-in is refused (`network_deleted`; §7.8). It says so, and erases only when the person presses “Erase from this device” there. So whoever got into the account and deleted it doesn't reach the copies on every device.
- *In which order.* One write of `sidecar.json` drops the network's record and names the network in `erasing_networks`, so no start opens it again. Then its generation, the store it serves and its sessions end, and the sessions' folders go. The files follow, `keychain.wrap` first, so a kill leaves only ciphertext without its key. The mark goes last, and a start after a kill goes on where the erasing stopped.
- *A sign-in that was cut off* leaves keys and no record. They can be erased as well.
- *What stays.* The device's other networks, and the folders a person chose to keep the network's files in.
- *What isn't saved goes too.* Before the person confirms, they read how many sessions hold work that stands nowhere else, how many couldn't be checked, by the rule that keeps a folder at a start (DESIGN-COMPUTE.md §7.5), and how many changes made there the storage doesn't have. In a browser it is the changes alone, since no session works in a folder there.
- *On `ur`.* `ur erase [--network=<name>]` asks on the terminal first. It refuses a network whose account isn't known here to be deleted and names `ur logout`, the command for an account that stands. `ur doctor` names `ur erase` once the account is gone.

**What the approval of a new device shows (owner decision 1190).** It shows the name the device gave and the member's address, both marked as what the request says. Neither proves who is asking, so the safety number (below) stays what the person compares. For `ur` to approve a phone, our server gets a small route that only reads and lists the caller's own devices that wait to be let in (owner decision 1232).

**Letting in a device takes the computer's own unlock (owner decision 1489).** A device that is let in may answer for the person from then on, and any program on a computer can send the person's yes. So on a computer the yes also takes its password, Touch ID or Windows Hello, in the prompt that §16.6 describes, which names the network and how the device's number begins.
- *For what.* Every yes that admits a device or confirms one for its person: an admission and its cosign, an invited person's first device, a new device that an alarm asks about, a browser (5.8's `approvals.browser_confirm`), and a pairing's match (§7.9). A no, a removal and a dismissal ask nothing.
- *When.* Once the act is built and before anything is signed. Then the request is judged again, since the prompt may stand for minutes. Where the log asks for a presence key, that key alone is enough, and nobody is asked twice. A phone and the page ask for their key or passkey as before.
- *A first approval key that a program brings (the lead's reading).* Whoever has an approval key of this device can let in devices with it. So where the device has no live key yet, `keys.presence.begin` takes the unlock too, before the new key proves itself. The prompt says that it is for a key and what the key can do, and the rules below hold for it as well. A later key takes the answer of one before it. `ur keys add-presence` and the apps' own page for the key ask for no second unlock: there Windows Hello, the security key or the Mac asks the person itself. No app of ours calls `keys.presence.begin` today.
- *A computer that can't ask* goes on with the yes alone, or somebody with one such computer could never add a second device: nobody is at a screen, nothing shows a prompt, or the account has no password. A prompt that failed, or that another program kept off the screen, is no such computer.
- *Once it asked, it always asks.* A computer that ever showed its person a prompt, for whatever it was, lets in no device without one. Where the prompt is gone, the refusal says why and how to get it back. Until then another device of the person's or a presence key lets the device in.
- *Where that is kept, and how safe it is.* In the keychain of each network that is open then (`unlock_asked`), beside the keys which this device signs with. Whoever deletes it there deletes those too, and the device lets in nobody. It is as safe as the keys and no safer. A program of the person's that can read `ur`'s key store signs without `ur`. One that kept a copy of the files from before the first prompt can put that copy back. And before the first prompt, a program that ends whatever shows it makes the computer one that can't ask.
- *A server that is entered with an SSH key.* On an account whose password is locked, the prompt comes up in the terminal and no answer fits. The person gives the account a password once (`sudo passwd <name>`), or lets the device in on another one. Where `ur` runs as root, or the system has no polkit, there is no prompt, and the yes stands alone.
- *A sign-in key made pre-approved* lets its devices in with no question, so making one is to take the unlock. No app and no `ur` makes one.

| Path | Credential (used once, then erased) | Client |
|---|---|---|
| `ur login [--invite <link>] [--separate]` | §7.8's `ur-cli` (PKCE; the device grant in v1) mints a single-use, user-owned auth key (≤5 min) for the daemon, then drops the OAuth token, and offers to register a platform presence key (§16.6); `--invite` joins a Team in the same browser sign-in (7.5's join), on a new device alone, and not with `--device` | top-level (§20.8); a child after pairing (5.8, M8) |
| `ur connect --token ur-authkey-…` | A §7 auth key (expiry, uses, tags, ephemeral), whose server part alone enrollment sends (§7.8); from a pre-approved key's client-only `#<bundle>` the daemon signs its own `SidecarAdmit` with the Delegation's key, carrying exactly the Delegation's tags and `not_after` and the key's own ephemeral mark (§7.9's scoped), and keeps only its reader key (§10.5); a key with a `#<bundle>` is taken from `--token-file` alone and refused on the command line, where a copy that admits until its Delegation ends would stay in the shell's history; `urn_` keys are refused | top-level; tagged or user-owned |
| `ur connect --token-file <path>` | The same key read from a mode 0600 file, which `ur` unlinks after enrolling, erasing its copy: a cloud VM's setup writes it and the `--project` cloud profile's SessionStart hook passes it (§16.9); `ur` reads no key from its environment and refuses to enroll if `ur-authkey-` appears there (owner decision 449) | top-level; tagged |
| sdk host | The device's token mints the child (`admin_refused: true`); the host's `TokenSource` refreshes it (§18.7), with the core's DPoP signer installed (`Api.SetDpopSigner`) | child |

- **Enrollment.** The daemon generates the ClientKey seed, identity signing seed, ReaderKey and `sidecar_id`, calls `POST /network/enroll` (§7) or `/network/auth-client`, declaring no provider egress unless `ur proxy` or a public exit is set (§20.8), then `POST /sidecar/bind`, and persists the keychain only if the reply confirms `admin_refused`. The bind answers the generation alone, and enrollment, child enrollment and pairing keep the token they bound with: a service reads a sidecar from its service token's `ur_sidecar_id` (§7.8), sockets included, so the client token carries no `sidecar_id` claim, and the re-mint that owner decision 286 had the sidecar adopt, with the sdk host's `SidecarTokenSourceRemint`, is gone (owner decision 588). An `--ephemeral` keychain stays in memory, but a cloud VM's sidecar, enrolled by `--token-file`, keeps its keychain in a mode 0600 file, since a paused VM loses its processes, so a restored VM rejoins until its client is reaped (§7.7, 30-36 min; §16.9); reaping revokes it (§7.10).
- **Readable credentials (D-TRUST-3; owner decision 283).** `ur` refuses to enroll, and an enrolled daemon alarms at each start and at each `SyncRefetchInterval` (the `credential_store` event, 5.4), while a store on its host holds a readable network `by_jwt`, whatever §7.4's stage. The check is by state, with no signal: no reply field, config key or other spoofable input turns it off, a host the app and extension releases cleaned passes by itself, and a later `ur` release drops the check once the fleet has moved. It reports a store only if this user can read it and it holds a token, and never copies, logs or sends a value. App stores: under `%LOCALAPPDATA%\URnetwork`, `$XDG_DATA_HOME/urnetwork`, the Flatpak's own data folder, `$XDG_STATE_HOME/urnetwork`, `~/Documents` but on a Mac, and the Documents of the macOS containers `network.ur` and `com.bringyour.urnetwork`, and in each network space's folder below them (`network_spaces/<host>/<environment>`), any `.by/.auth_state` whose JSON `by_jwt` is non-empty (sdk/local_state_auth.go:31-35), or a non-empty legacy `.by/.by_jwt`. Extension stores (extension/src/background/index.ts:134): a Chrome, Chromium, Edge or Brave profile's `Extensions/*/*/manifest.json` naming URnetwork, or a Firefox profile's `extensions.json` naming `urnetwork@bringyour.com`, at a version below D-SDK-11's first non-persisting release, which stays unset, so every version counts, until that release ships. The extension's versions are dates, so the number is known only then. While a browser keeps an older version's folder beside the new one, the older counts. The refusal, `ur status` and `ur doctor` say which app or browser it is and what to update, with no path. macOS asks the person before a program reads another app's container, so only an enrollment, which a person began, looks into the two containers; the alarm, `ur status` and `ur doctor` do not, and a container the person refused counts as none. The Mac's own apps make no such check: their sandbox keeps them from reading a browser's profile, so somebody who sets up there beside an older extension isn't told. No extension's storage is opened, and no LevelDB or IndexedDB is parsed. An extension that is turned off in its browser counts as clean in the first release (owner decision 1334).
- **Recovery setup.** `ur login`, once its device is admitted or has signed Genesis and base 1 and its member has no current binding, offers recovery setup on `/dev/tty` (5.9's recovery code). The computer's own unlock guards that step (§16.6; owner decision 1151), so a computer without an unlock makes no code: the login goes through, and a sentence says what to do. The network's first code is the exception (owner decision 1475): on a computer that can't ask, the device that the genesis names binds it without an unlock, once, while the log holds no code of its member's and none waits, within 5 minutes of the moment that this process anchored the network on its own genesis, and for the person's own call alone. That moment is kept in memory, so a restart ends it. A computer that has a prompt goes on asking, also where the prompt failed. `ur status` and the apps' Settings show when the code that counts was made, by its entry's time. `ur login --recover` is a code-only recovered device's command, reading the 12 words only from `/dev/tty`, as the pass is, never argv, env or stdin. `ur keychain open-vault`, read the same way, is for a device of M's that is let in and was given no key of M's vault: M's code in effect opens the vault there at once, whether or not another device holds the key (owner decision 1180). The recovery window doesn't apply, since it is there to let M's devices stop a stranger who has only the words, and one of them let this device in, so that any holder would give it the key. It takes M's own confirmation (`recovery.open_vault` over control mode, refused below an agent's program), a device whose row is M's and consented (§8.5; one that only an admin let in is refused until a device of M's approves it), and the binding in effect at the newest state, which it reads first; it opens the copy of the vault's key alone (§10.8), holds it to the generation's commitment before it keeps it, files nothing, and changes no device, binding or generation. `ur login --replace` and `ur connect --token <key> --replace` run on a restored state directory whose machine-id hash differs: they keep the `sidecar_id` and identity key, bind generation n+1 on the new client and remove the old client (5.9's backup).
- **Admission (owner decisions 3, 5, 6, 110, 112-114, 126-128, 144, 149).** Until a config-repo `SidecarAdmit` (§7.9) names it, a sidecar gets no peer, wrap or grant. The rules:

```text
genesis  before the owner's first untagged device signs it (§7.9), tagged and ephemeral enrollments
         get no_genesis; a ur login device without an invite's or auth key's anchor shows a safety
         number over the genesis and its identity key for the admitter to compare (§2.8 EX5; not
         built yet, 2026-12-23: ur login prints no number); a
         code-only recovered device, which has no admitter, passes §7.9's recovery anchor in this
         order before any wrap, sealed write or further statement:
           1 it takes the config group's RK_g from its config RecoveryWrap once admitted (signers),
             no other delivery preceding 3
           2 that RK_g matches gen/<g>'s C_g and opens, down the ladder, the config head its newest
             verified base names
           3 the head's records chain to a genesis whose SHA-256 its own binding's genesis_sig there
             signs under the signing key its code derives
         a failed check raises head_alarm (fork, with that base's AuthPin) and it acts no further
         (§2.8 EX5)
         on Community, ur login or a device's first use joins the network store where it finds one
         by §9.6's listeners list on evs/store, its network mark (owner decision 816's answer 23), by
         admission there after the safety number over that store's Genesis, and else, unless its
         key's bundle names a store as a cloud VM's does (5.8), bootstraps its own island, signing
         that island's Genesis as its owner's first device, trust on first use (§7.9's Bootstrap);
         an island joins a network store later by admission there and its migration (§11.12), and
         pairs with another island after the pairing row's number, each island admitting the other
         device for reach alone (§7.9's pair row; owner decision 816's answer 19)
safety   the safety number (owner decision 281): digest = SHA-256("urnetwork-sidecar-v1/safety-number" ||
         0x00 || genesis_sha256 || identity_key_sha256), both 32 bytes, identity_key_sha256 being
         §6.9's key hash of the verified identity key (QD-1731) and genesis_sha256 being
         SHA-256(the Signed Genesis); N is the digest read big-endian, and the number is N mod 10^60,
         zero-padded to 60 decimal digits, shown as 12 groups of 5 in three lines of 4 groups; ur and
         §18.5's SidecarApprovals show it identically, and one vector is byte-equal on every leg
pairing  the pairing number of two Community islands' devices (owner decision 816's answer 19; §7.9's
         pair row, D-TEAM-42): digest = SHA-256("urnetwork-sidecar-v1/pairing-number" || 0x00 ||
         network_id || the two distinct 32-byte identity key hashes, lower in byte order first), using
         §6.9's key hash on each key as the
         pairing stream's Hello verified them, so either side computes it alone, shown as the safety
         number is, ur pair add and §18.5's Pairings() alike; the person compares the two screens, the
         only trust step, and each device signs its island's admission of the other, for reach alone,
         only on a match its own person confirms (5.8's storage.pair), on a computer with its own
         unlock (owner decision 1489, above)
         what the paired devices sign for each other afterwards, their reach answers and SSH keys, names
         this digest (§7.9's PairedReach and PairedSshKey), so it holds for this pairing's two keys alone
signers  one admin: a device of a member outside the AdminSet
         alone, the member's consented device (§8.5): its own untagged devices, admitting them
           unless the network turns self_admit off and revoking them always (§7.10); its recovery
           key admits the same, with one admin's cosign while self_admit is off
         k of n: an AdminSet member's device; its existing device counts as one, and a counted
           member's recovery key may stand for that member under §7.9's recovery window and veto
           (recovery_window), so a personal network (k = 1) recovers alone after it, and so does an
           Owner at any k, for one new device of their own (owner decision 1355)
         voided: a binding §7.9's cascade voids admits nothing and no binding is restored, so
           until a device of the member's outside P binds a fresh code the member's new device
           comes in only by an admin's admission, parked for owner-bound repos (owner decision 592)
         a tag owner's device, or an auth key's Delegation: sidecars with its tags (§7.8)
         never a read_only device (§7.9)
consent  member M's owner-bound repos (vault, mailbox, secret) take a device d only if
         consented(d, M) (§8.5): M's consented device or recovery key signed its admission, d is M's
         first device and enrolled from an invite to M, d signed the Genesis, or M's consented device
         signed OwnerConfirm{d}; never an ephemeral d; others, such as one an admin alone admitted,
         stay parked there
alarm    M's devices raise admission_alarm for every admission under M that none of them signed,
         recovery-key ones included, and approval_pending for an unconsented one (D-CORE-13); for an
         admin-admitted page Worker, its OwnerConfirm or its answer to that alarm also revokes the
         stale Workers M's groups show and offers to revoke the others (§7.10's stale row);
         each raises recovery_rebind for every RecoveryRebind of M, naming for a compromise rebind the
         span its retired binding was current, one it signed itself included; for one it did not sign,
         another device of M's included, "not me" offers to revoke that signer for compromise from a
         since_n at or before the rebind, and "I did this" runs 5.9's compromise procedure (owner
         decision 212); and for every binding of M that §7.9's cascade voids, naming any span its
         keychain.wrap was sealed
         to it (5.9); every member device shows recovery_window while an authority statement with a
         recovery-key signature is pending, from
         §7.9's window start p, and raises recovery_unseen if it activates less than 72 h minus 10
         min after the device applied p, or though the person vetoed it there, the veto never having
         landed, or if the device first verifies a valid veto only after
         applying the activation; each device that may revoke the recovered device then offers its
         revocation (§7.9); a device raises each of these once, also for what its log applied before
         it listened, as after each start, or while its keychain was locked, going on from the newest
         entry it recorded for that log (a new device from its own admission), and for what a base
         folded meanwhile from the rows that base keeps; a window that ended unheard is told by how
         it ended alone; an answer whose statement was refused, lapsed before it landed, or
         went as a proposal that ended without the cosigns it needed, is no answer: the device asks
         its person again, under a new approval id; every admitted
         sidecar raises head_alarm for each of §6.4's alarms:
         FORK, PROOF OF WITHHOLDING, an UNVERIFIED pin, and no consistent witness (5.4)
reads    every admitted sidecar, ephemeral ones included, reads the config repo and, in a team
           network, the directory (owner decisions 6, 171; §8.6's ceiling excepts both)
         member devices: by per-generation ReaderWraps in every repo they read (§10.4; owner decision
           1598); the signer of an admission or revocation delivers or rotates what it requires in the
           config repo and the directory, so a self-admitted device reads with no admin online (owner
           decision 128); a recovery-admitted device, once anchored (genesis), reads by its RecoveryWrap,
           then by wraps (§10.9)
         tagged, ephemeral, CI and cloud sidecars: per-generation ReaderWraps (§10.5),
           a Delegation-admitted one at once through its Delegation's reader key;
           on data repos they default to deposit (§8.5)
revoke   a revocation needs a new generation not wrapped to its target, by any writer, the revoking
         device first; a SidecarRevoke for
         compromise parks §7.9's cascade closure P from its since_n, a log position, each record
         counted from its carrying entry, never its signer's at, each parked device until a signer
         outside P confirms it; it voids the Delegations a sidecar in P signed, and those sidecars'
         recovery bindings, KeyRegisters and EvsShares until a signer outside P signs them again,
         and ends the Delegation that admitted the revoked sidecar, if one did, parking the sidecars
         it admitted from since_n (§7.9's delegation row, D-TEAM-26)
```

- **Refresh.** `sidecarTokenManager`, a root file in both legs, runs the sdk schedule on `GET /auth/refresh` through `SidecarApi` with a DPoP proof that crypto/ed25519 signs by the ClientKey (§7.4), and on a refused credential (connect's `AuthorizationClosed`, connect/transport.go:528, or a 401), against §7's 7-day, no-grace expiry (D-TEAM-14); it installs tokens in `SidecarApi` and the keychain and, where connect links, by `api.SetByJwt` and `transport.SetAuth` (:1924). A refused refresh returns the sidecar to `Unenrolled` with its identity and admission; only a `SidecarRevoke` that verifies against the config, announced by the `core` push, a refused bind or the refusal of the credential itself (D-CORE-29, below), means `Revoked`; an unverifiable claim leaves it Unenrolled and alarms (`refused`). Events of an older client generation are dropped. A re-enrollment whose binding got no answer is posted again, its bytes unchanged, until api answers; once api refuses that client's own token, the next enrollment goes past it on a new client, as the generation after it where api had bound it. A pairing with that same client waits for it instead, since api binds a client once. The next enrollment or pairing posts it before its own, whichever action left it, also while the device still runs on its old client. A start whose candidate's client api refuses runs that old client where api's newest binding is still that client's, also at a later start that reaches no api, and so does one whose candidate api refuses for good. A start gives api 10 s to answer such a binding (`PendingBindingTimeout`), and until it is finished asks again every 30 s (`PendingBindingRetryInterval`). A start that meets something else holding the enrollment, as a logout or a short check of it, runs no client before it has judged such a binding: api may have bound it, and a device that runs its old client looks at it no more. Until that is over the device reads as `Opening`, and then the start goes on by itself. After a Postgres restore, a refresh whose identity, binding or registration api lacks answers `restore_required`, and the daemon re-registers its identity and newest binding (`POST /sidecar/bind`, taken once the re-published projection admits the key, and at once on Community, where api holds none (owner decision 816)), then its mail host keys, its DKIM selectors, TLS endpoints and push token (§19.10, §15.9.1).
- **Refused before it read its removal (D-CORE-29).** The entry that removes a device ends its client, so the refusal can reach the device before the entry does. After api's confirmed refusal of a generation, unless the credential expired, the device asks `GET /network/config/projection` again with the refused credential alone, for at most `RemovalCheckTimeout` (2 min): every `RemovalCheckRetryInterval` (1 s) while api does not answer or no verified state stands yet, and after each refusal that names no removal, with a wait that doubles up to 16 s, since a member's removal ends their clients at api before an admin's device signs it (§7.10). The 401 carries the signed entry that removed it, and nothing else (§7.10's `refused` row), which is a claim like any other (I-4): it counts only when it removes this device's own `sidecar_id` by a statement that the keys, roles and rules of the state this device holds accept. The entry right after the held tip is applied to the log, so callbacks, alarms and the device list hear of it as of any entry. One further on leaves the log where it stands, since the entries between are no longer this device's to read: its `at` past the held tip cannot be checked against the chain, all else is, and the removal is held beside the log. Either way the sidecar is `Revoked(signed)` and keeps its keys (owner decision 64); from then on it signs one thing alone, the manifest of an export of the storage it still keeps (11.13.1's `back`). A claim that does not verify leaves it `Unenrolled(refused)` with the `refused` alarm, its log, identity and keys untouched; where no refusal carries a claim in that time, it stays as the refusal left it until its next start asks again. A removal held beside the log ends what the device may still use of its person's connections and logins as one in the log does. On Community api holds no log (§7.10's `refused` row), so a device whose store in use is a local one asks api nothing there.
- **Revocation.** `ur logout` signs a `SidecarRevoke` (`removed`) for its own `sidecar_id`, removes its client (`POST /network/remove-client`) and wipes state. Before that it asks once more for the removal of each client that a re-enrollment here replaced, by that client's own token, and goes on whatever comes of it after 10 s for all of them (`ReplacedRemoveTimeout`): the sign-out itself ends every client ever bound to the device, on hosted by the log's entry and on Community by the signed removal below. Last, before the wipe, it asks the same for the client of a re-enrollment whose binding never finished, which no sign-out ends. When api refuses this device's own token while the log holds the device removed, its client counts as gone on hosted; on Community, whose log api does not read, only once api refuses the token's refresh too, and until then nothing is wiped. A logout that ends before its wipe leaves the network here, so the next one signs the device out. A signer allowed above revokes a lost device as `lost`, or as `compromise` with `since_n` (above): the device proposes the first entry timed at or after the loss time the person gives, or the tip where that time is past but later than the log's newest entry (plan, below; owner decision 292), which the person may move earlier, and lists what P parks and voids before the person confirms on `/dev/tty` or in an app's UI; it signs none whose P holds its own sidecar. The server removes the revoked client (§7.10), closing its connections within about 90 s (server/session/AUTH.md:197); on Community api reads no revocation, so the revoking device removes the revoked client itself in the same act, sending `POST /network/remove-client` with the Signed `SidecarRevoke`, and for a lost device the ids of those that its verified log still admits, and retrying until api answers, and until that removal lands the revoked client passes every server gate while the store's holder and every device refuse it from its entry on (§7.10's Community row, D-TEAM-38; owner decision 816). On every tier each device holding a kept cloud credential, the revoking device first, removes the revoked device's identity from that resource's list in the same act, so its cloud access ends with its admission (§18.5's revocation; owner decision 817). Stale revocations (§7.10's `stale` row) ride the act that carries them, under that act's confirmation and, wherever this sidecar registered a live presence key, its one presence check (owner decision 187): a page Worker's admission, the member's `OwnerConfirm` of an admin-admitted page Worker (`ur approve` on `/dev/tty` included, D-CORE-13), or its answer to that admission's alarm. Every other revocation by a member of another of its own devices runs as 5.4's `PreviewDeviceRevoke` and `RevokeDevice` (D-CORE-20), §18.5's alarm answers that revoke a named device included (the admission alarm, `recovery_rebind` and `recovery_unseen`), with the `since_n` the alarm fixes; a `ur` command confirmed on `/dev/tty`, §18.5's `SidecarApprovals` in an app's UI and a remote-mode app's control calls (5.8) reach them, never MCP. `ur devices` lists 5.4's `Devices()`; `ur devices revoke <name|sidecar_id> [--compromise [--since <time|position>]] [--keep-key <key_id>]...`, which with `--compromise` and no `--since` asks on the terminal for an RFC 3339 time or a log position before it calls the daemon and fails without a terminal, prints the plan, signs once the person confirms on `/dev/tty`, under Presence after the daemon's presence prompt, and at k > 1 also signs the target's `Suspend` (sign); `ur approve <proposal_id>` prints a revocation proposal's plan and signs its `AuthorityCosign` under the same approval. The rules:

```text
scope     a sidecar whose admission names this sidecar's member M: M's untagged devices, page
          Workers and quick burners, parked, stale and admin-admitted ones included; never this
          sidecar, which signs out instead, nor a tagged sidecar M sponsors, which its tag owner or
          an admin revokes (§7.10's agents row)
caller    a device approval-capable for M (§16.6: consented, untagged, not ephemeral, not
          read_only, on a host that signs decisions) that is not suspended (§8.8)
approval  the person's approval at this device, recorded with its evidence in the membership entry
          the act writes (§16.8): presence wherever M holds a live presence key whose KeyRegister
          this sidecar signed (§7.9's KeyRegister signer row), the plan's derivation setting its
          Presence from the log, never from the caller (an app's SidecarPresenceSigner, in local
          mode or in remote mode by 5.8's two calls, or the daemon's presence prompt; §16.6's
          profiles), whose one per-use check, with UV, covers the act's root (§7.9's presence row)
          and becomes that key's countersignature on each of the act's statements, which api, or on
          Community the store's holder (owner decision 816), and every member device verify (owner
          decisions 185, 187), a check that fails, is refused or
          returns no evidence verifying against such a key cancelling the act; else the person's
          confirmation in an app's UI or of a ur command on /dev/tty (D-CORE-13); never a harness
          hook's evidence, MCP or an unconfirmed control call (§16.6's control mode, refused from
          MCP and never rows; owner decision 142)
reasons   lost: SidecarRevoke{reason: lost}, no cascade, what the device signed standing, also
          for an evicted page Worker not yet stale, lost acting as removed would (§7.10);
          compromise: SidecarRevoke{reason: compromise, since_n}, §7.9's cascade from since_n
          parking P and voiding what P signed as 7.9 lists, and a compromise retirement, so each
          repo the device read rotates as cause REMOVE with a path epoch due within 24 h, as every
          due is (§10.8, §11.6; owner decision 585)
plan      PreviewDeviceRevoke derives at the tip: since_n as above, the first entry timed at or after
          the loss time, or, where this device keeps no entry back to that time (§7.9's retain row), the
          position after the newest entry it knows to be older, a base's or one that admitted a sidecar,
          so what a thief signed is never left standing for a since_n later than the loss; or, where that
          time is past but later than the log's newest entry, the tip, the largest since_n §7.9's
          verifier accepts for a revocation landing at the next position (0 < since_n < n), the plan
          then showing what that voids, the tip entry itself where the target signed it; a compromise with neither a loss time nor a position answers REVOKE_SINCE,
          since nothing says where P starts and no default is guessed, least of all the target's
          admission entry (owner decision 292); never later than proposed, and
          after a compromise rebind at r clamped to r + 1 for the rebind's signer and for any device
          whose closure would reach it, so the rebind stands, unless the person moves it earlier, when
          the plan shows the rebind voiding and who must sign it again (5.9; owner decision 212);
          §7.9's cascade list (what P parks and voids, what stands, and each device that sealed
          keychain.wrap to a binding it voids, under 5.9's backup rule); each presence or SSH key
          the target registered (§7.9's KeyRow signer) that the cascade does not void; the counted
          signatures it needs: 1, or k for an AdminSet member's device, this one counting once
          (§7.9's authority and counted rows); and its Presence (approval); a target already
          revoked answers that entry and, under Presence, its key items still registered, which
          RevokeDevice then revokes alone; compromise after a lost or removed revocation, any of
          the three after an unpaired one (QD-1561), or from an earlier since_n than a standing
          compromise one, signs anew. A compromise plan that reaches back to a merge entry of the
          target's (decision 1439) names what no device opens any more once it is signed: the
          projects, vaults and other stores that entry names and that still stand, and the first
          position and loss time that lose nothing, with a digest of all that. RevokeDevice and the
          cosign sign such a plan only with that digest, which a surface sends once the person was
          shown the counts, so an older one is refused by name. A loss time after a merge entry that
          is the newest of all proposes the position after it: the act then signs Suspend{target}
          first, whose entry is that position. An alarm's own answer keeps the alarm's position,
          since a foreign device could else shield what it did before by signing a merge: where
          that loses files, one press answers REVOKE_LOSES_FILES with nothing signed, and the
          alarm's plan, shown with what it loses and no later time, signs and decides it
sign      RevokeDevice re-derives the plan at the tip it signs at, answering REVOKE_STALE only if
          its PlanId changed and REVOKE_PARKS_SELF if P now holds this sidecar, while park and
          void items that records entered after the preview add, each resting on a signature in
          P, join unasked, the result listing them; runs the approval; signs the SidecarRevoke or,
          at k > 1, its AuthorityProposal with, in the same act, Suspend{target} signed as its
          owner (§8.8's signer row), so the target loses scope within 5 s, and later generations, while
          cosigns are due; other AdminSet devices cosign by ur approve <proposal_id> confirmed on
          /dev/tty or through §18.5's Decide, the proposal pending until the k-th cosign or its
          not_after; with presence evidence, also a KeyRevoke of each listed key the person left
          selected (§7.9's KeyRegister signer row), else none; and posts each as §7.9's statement,
          keeping its signed bytes in keychain.ur (5.9) until it lands, so a kill or an uncertain
          post retries the same bytes until its not_after
waits     a proposal in the log is not its act. From its post on, the device that signed it lists it in
          the approvals as an item of kind proposal, which takes no decision: what the act is, that it
          has not taken effect, whose signatures may still count and how many it takes, read from the
          newest verified state, and its not_after. The same holds for every act that goes as an
          AuthorityProposal (a member's removal or role, the Owners and Admins, a recovery binding, an
          agents' enclave) and for a cosign that left its proposal open. ur prints the words under the
          command that signed, and §18.5's results carry them. The completing cosign, a veto, or a read
          of the log past its not_after, never the device's clock alone, ends it: the approvals event
          goes out, and the item says how it ended until the person takes it away. A revocation, a
          member's removal, a change of the Owners and Admins or a naming of the network's storage
          holder, signed as no answer to an approval, whose post was to go again and was then refused
          or lapsed is told by the same event and item, unless another signature did it meanwhile. A
          statement whose time ended before its post was answered may be in the log all the same: its
          item says that this device has yet to read it, until it read the log to its end, and that it is
          closed where the log took more entries since than its state remembers (§7.9's replay row).
          What it answered is asked again once. A naming of the storage holder takes effect with the end
          of the holder before, which its act signs beside it: where either did not land, its person is
          told that the storage stays. The newest 32 that ended stay listed, those that took effect
          going first
effects   from the revocation's position n', at k > 1 its completing cosign's (§7.10; §10.7's KF4):
          the target leaves every repo's key holders, so a write needs a generation covering n'
          (412; receivers 451); api removes its client, and evs and gkm refuse its tokens through
          rev/ (§7.8), or on Community the store's holder its streams (§9.9); this device
          first, then any writer, rotates every repo it read (§10.9);
          each repo's next generation is cause REMOVE, each file's next write a full checkpoint,
          and paths re-key at once (§10.8); the target keeps only what it could decrypt through its
          last generation (owner decision 64), and verifiers refuse what its identity key signs
          later. What this device saves at once for a removal that landed, the bridge block signed
          again (§17.4) and what the target moved in (§11.13.1), ends in times of its own and never
          against the bound of the request that signed (5.8): the entry stands whatever becomes of it
codes     REVOKE_SELF         the target is this sidecar: sign out instead
          REVOKE_NOT_OWN      no admitted sidecar of M has that id: another member's, a tagged
                              one, or an unknown id
          REVOKE_NOT_CAPABLE  this device is not approval-capable for M, or is suspended
          REVOKE_CANCELLED    the person cancelled, or the presence check failed, was refused or,
                              under Presence, sent no evidence verifying against such a key
          REVOKE_SINCE        a since_n later than proposed or past the tip, a future loss time, or
                              a compromise with neither a loss time nor a position
          REVOKE_PARKS_SELF   P would hold this sidecar; it names the entry that puts it there
          REVOKE_MOVING       an ordinary removal of the device that the network's storage still comes
                              from: go on without it, or remove it as lost or stolen (compromise),
                              which nothing holds up
          REVOKE_LOSES_FILES  the plan starts on or before the entry by which the target brought its
                              storage in (§7.9, HostedMerge), so no device could open those files
                              any more, and the call didn't carry the plan's own digest of that loss
          REVOKE_STALE        the plan's PlanId changed at the tip: preview again
          REVOKE_REFUSED      api, on Community the store's holder, or a verifier refused a
                              statement at the tip, or none landed by its not_after
          and, as elsewhere, FAILED_PRECONDITION while Locked or Unenrolled, and UNAVAILABLE while
          api, or on Community the store's holder, is unreachable before anything is signed (owner
          decision 816)
```

- **Presence countersignature (owner decisions 185, 187).** Wherever this sidecar registered a live presence key, an act that signs a statement §7.9's presence row covers runs one presence check over the act's root and puts that key's countersignature on each statement it signs, and api, or on Community the store's holder (owner decision 816), and every member device refuse a covered statement without it (D-TEAM-32). Such acts are 5.4's `RevokeDevice`, with its `Suspend` at k > 1 and §18.5's alarm answers that run through it; `ur approve <proposal_id>` and `Decide`'s cosign of a covered proposal; an admin's revocation of another member's device, §7.10's `cleanup` revocations included; an admin's or tag owner's revocation of a tagged sidecar (§7.10's `agents` row) and a `DelegationRevoke` that parks its agents (`since_n` > 0, §7.9's `delegation` row; owner decision 192); a page Worker's admission, `OwnerConfirm` or alarm answer that carries §7.10's stale revocations; a `Suspend` of another sidecar and a `RecoveryVeto`, from a `ur` command or `Decide`; `ur keys add-presence` and `ur keys rm` for a presence key, a device's first key needing none, since it has no live one; and, under owner decision 189, the admission or confirmation of a member device (the signers and alarm rows above, `ur approve` and `Decide` included), an admin's AdminSet change or member removal, a `RecoveryBind` or `RecoveryRebind`, `ur keychain recovery-rotate`'s included, and an auth key that lets devices in without a question (owner decisions 1611, 1621). The device builds the act's statements first, so the check covers their exact bytes, and keeps them with their countersignatures in `keychain.ur` until each lands (5.9), a kill retrying the same bytes. The check runs where the key is, by the daemon's presence prompt or an app's `SidecarPresenceSigner`, a remote-mode app's by 5.8's two calls, with UV (§16.6's countersign row). A remote-mode app's two-call act decides at its hold where that is: when every live presence key of this sidecar's is one the daemon host's own authenticator holds, the first call answers no bytes and the second runs the daemon's presence prompt over the act's bytes before signing, the person's wait outside the request bound; otherwise the app's `SidecarPresenceSigner` countersigns as above; and for the app's own `KeyRegister` beside a host-held live key, the app proves its new key and the daemon's prompt countersigns (owner decision 290). A check that fails, is refused or returns no evidence verifying against such a key signs nothing, which 5.4's calls answer `REVOKE_CANCELLED`. A sidecar with no live presence key signs these on the person's confirmation (D-CORE-13), and a recovery key's statements carry none.

### 5.7 AUTHZ1: a sidecar token must not administer the network

**Threat.** A same-user agent, inside the trust boundary (owner decision 47), reads the client token and posts `/auth/code-create` for a network login. §7.4's P0 (D-TEAM-1) refuses child and admin-refused tokens on all 38 gated routes and confines `strict_exp` bearers to its sidecar-route allowlist, and D-TEAM-14 expires sidecar-held ones after 7 days, renewable only with the ClientKey's DPoP proof, all before any sidecar ships (owner decisions 45, 103, 131).

| Mitigation | Residual |
|---|---|
| Only the daemon holds the token: never in env, argv, logs, MCP, replies, or any file but the keychain (I-7) | a same-user process reading the keychain; a token copied alone renews, exchanges and mints nothing, but authenticates a transport until `exp` (Q-CORE-4 (c)) |
| Service tokens (§7.8): one audience, ClientKey-proved, never leaving the daemon; harness git uses the local git server and `git-remote-ur` (§11) | scoped, 15 min |
| No admin path in the daemon or MCP: `ur admin` and `ur login` run §7.8's `ur-cli` in the CLI process, with one-command, DPoP-bound admin tokens whose `cmd` digest binds method, path and body, used once (D-TEAM-7) | the person must check the consent code |

**The person's own sign-in at a terminal (owner decision 1593).** A command that needs the person themselves (the account's name, sign-ins, API keys, deletion, making a team) asks at the terminal how they sign in: with address and password there; with Enter on ur.io, by Google, Apple, Microsoft, X, a wallet or any other way; or with a sign-in code or a seed phrase. On ur.io they compare a code with the terminal's and allow the one command. What the terminal gets is a sign-in of kind `terminal`: for 15 minutes (the server gives an hour at most), given once to that process's key, ended with the command. It is as old as the sign-in that allowed it, so a password reset or a sign-out everywhere in between refuses it. It reaches the routes that `ur`'s own commands ask for and no other (one list, sidecar terminal_sign_in_routes.go, which the server reads): it can't be renewed, opens no other sign-in, changes no way to sign in, shares no device and says nowhere that money goes. An API key or an auth key that the person asks for by name stays possible, and the page and `ur approve login` say before the yes that what the terminal changes or makes stays (server session/AUTH.md, "A terminal's sign-in"). It is listed in Sessions as "For one command of ur" while it lives. Under an agent every such command is refused before it asks.

**`ur login` without a browser here.** Over SSH, on a server and in a container `ur login` shows the page and the code for another device by itself; `--device` asks for that anywhere. **`ur signup`** without `--ap2` is for a person: ur.io makes the account in the way they choose, and this computer is in its network afterwards. ur.io's page then opens on a new account and offers signing in too.

### 5.8 The daemon and local IPC

```text
harness --stdio-- ur (relay) ---+                                  ur daemon --instance X
git --- git-remote-ur ----------+-- unix socket / named pipe -->   local API | MCP sessions | git
ur status, ur login, app -------+   peer-credential check          a Sidecar per network --> platform

hello   {"ur_local":1,"mode":"mcp"|"control"|"hook","version","harness","agent","cwd","pid"}
        mode mcp uses the installed harness and agent with the session reported by the hooks (§16.7)
        {"ur_local":1,"mode":"git","version","repo":"<net>/<repo>","service":"git-upload-pack"|"git-receive-pack"}
        {"ur_local":1,"mode":"git-hook","version","service":"pre-receive"|"proc-receive"}    names no repo
        in mcp mode the relay names the harness installed with its agent. Bind the relay to the session
        that harness's hooks report (DESIGN-COMPUTE.md 7.12).
.ur     network = "k7q2m9"        # TOML at a project root: a label or alias
        agent = "api-refactor"    # optional default for --agent
        claims = "off"            # optional: off < prompt < auto, §16.11's announcement setting; narrower than
                                  # the member's applies at once, wider only once the member confirms it
        project = "billing-api"   # optional: the label this project's runs announce (§16.11)

pair    app (device client D, same network) --control socket--> daemon
        app: POST /network/auth-client {source_client_id: D, admin_refused: true} -> child C's jwt
        app --Pair(C's jwt)--> daemon: C's jwt must name this network and this sidecar's member and carry
                                       the strict_exp and admin_refused claims, else nothing is sent
                                       (owner decision 291);
                                       new ClientKey; POST /sidecar/bind generation n+1; remove any
                                       top-level client; the SidecarAdmit stands (it names sidecar_id)
lost    D removed or reaped -> C ends (5.3) -> daemon Unenrolled (parent_lost), identity kept -> ur login
        or re-pair
unpair  ur login -> the person's yes, or --separate -> top-level client as the next generation -> remove C
        only ur login asks: the daemon does not, and ur connect --token unpairs without a question
offer   ur login, nothing set up here, and a signed-in app read this daemon's status in the last 90 s -> the person
        takes the app -> its "Set up this computer" pairs, as above; or signs in to ur on its own, one more device.
        Not on a Mac, nor with the Flatpak, whose apps are devices of their own (18.4; owner decision 1231)
```

- **One daemon per instance.** `ur mcp` relays to the daemon, where MCP runs (§16), never logging to stdout. Bare `ur` did too when stdin was not a terminal, until CO-257 (owner decision 57). If none answers, `ur` spawns `ur daemon` detached, which is R-SDK-9's local device that listens: §18.5's `NewSidecarRemote` with no daemon reports `offline` and embeds none. A flock on `<state>/lock` keeps one: a daemon gives it back only once every Sidecar it hosted has closed, and whatever starts the next waits for that, after 30 s saying what it waited for and starting none beside it. A killed one leaves the lock free at once. An auto-spawned daemon exits when idle for `LocalSettings.IdleExitTimeout` (10 minutes) unless mail, sockets or bridge is on, or an enclave names this device as its keeper, which watches with nobody at the computer (DESIGN-COMPUTE.md §11.7), a store's `evs/store` listener counting as none of these while each open `evs/store` stream counts as a local request (D-CORE-21), or its device is an indexer (§3.6; owner decision 150), which runs from its unit (below) and never idles out, nor while its Harness holds an open run, whose agent waits for its inbox, or while a gateway grant exists, whose port its unit holds by launchd's Sockets or a systemd socket unit where the OS offers one (owner decisions 736, 744; DESIGN-COMPUTE.md §20.7, §8.4); a unit-run daemon never counts it. It hosts a `Sidecar` per network, sharing the unlock key U (5.9) and MCP endpoint but no client, root key or identity key (Q-CORE-6). Where a network designates it for search (§7.9), it registers §6.11's SEARCH handler on that network's `Sidecar` and sets Hello feature bit 0 (§6.4) while `Search.RemoteServe` is on, and serves §11.14's remote searches in its search engine within D-CORE-17's budget, outside every MCP session and run, so serving taints none (I-9). In MCP mode the installed `--harness` word must match the session’s hooks to make an offer. A missing or mismatched word leaves ordinary MCP service available. `clientInfo` is a cross-check only (§16.7).
- **Protocol.** After the hello, the socket carries newline-delimited JSON-RPC 2.0 or, after a `git` hello, raw pkt-line bytes for one repo of that `<net>`'s `Sidecar` (§11.11). A `git-hook` hello (owner decision 293) carries `ur git-hook <name>`'s relay of a mount's pre-receive and proc-receive hooks: its `service` is the hook's name, and after the hello the relay sends one JSON header line `{session, object_directory, alternate_object_directories}`, the session being the one the daemon set in `UR_GIT_SESSION` when it started git-receive-pack; then both sides send frames of one channel byte, a 4-byte big-endian length and the bytes: stdin and stdin's end from the relay; stdout, stderr and the one-byte exit code from the daemon. That stream may stay open up to `ReceivePublishTimeout` (30 min), not `RequestTimeout`; the session id grants nothing, and a relay that cannot reach the daemon exits 1, so the push is refused, never taken unhooked. The daemon registers each mode on the control socket under the peer-uid check below. The mode selects a protocol, never a privilege (D-CORE-9): authority statements, admissions, a revocation of another of the member's devices (5.6, with its presence check), `OwnerConfirm`, `KeyRegister`, `IndexerSet` and `ServiceSettings.directory` (§7.9), acl and bridge statements other than §16.6's own-resource filings and the RepoCreate of an agents or an agent repo, and the acts of control mode's `ur directory` methods (§16.11: announcing a repo or revoking its announcement, approving or denying a request, erasing, a `claims` value wider than `.ur`'s) are signed only for a `ur` command confirmed on /dev/tty or in an app's UI (D-CORE-13); a directory request passes 5.4's gate as an `access_request`. Where an act signs a statement §7.9's presence row covers and the live presence key the daemon registered is a remote-mode app's, the app's call takes two: the first returns the act's countersigned bytes over the statements the daemon built, which the app signs by `SignWithPresence` and sends back in the second, and only then does the daemon sign them, each carrying the countersignature (5.6's approval and presence countersignature); `RevokeDevice`, `Decide`'s admissions, confirmations, cosigns and vetoes, and the app's `KeyRegister` take that path alike. Where every live presence key of this sidecar's is instead one the daemon host's own authenticator holds, the first call answers no bytes, which the app shows as the host's prompt, and the second runs the daemon's presence prompt over the act's bytes before signing, the person's wait outside the request bound; for the app's own `KeyRegister` beside a host-held live key, the app proves its new key and the daemon's prompt countersigns (5.6; owner decision 290). While a control call waits outside its request bound, for a person, for a base another device is to sign first (§11.13.1) or for what a removal that landed still has this device save (5.6's `effects`), the daemon says so on the session (the notification `request.waits`, `{waiting: true}`, and `{waiting: false}` once the bound runs on), and the caller's own timeout stands still as long, so neither `ur` nor an app gives up a call that only waits. The own-resource filings (a `GrantActivate` of this sidecar's own approved request, §8.8; a `GrantRevoke` of a grant whose subject it is; its own `BridgeAddress` for its first map as a host, §17.4; the `BridgeRoute`, `BridgeMap` and `BridgeWithdraw` of its own rules, §17.8) are signed from any mode, one for an outward action only through 5.4's gate. Version skew is refused, but for a hook's event between `ur update` and the daemon's restart (DESIGN-COMPUTE.md 45.8); replies never carry tokens, keys, the pass or the recovery code, which a walk of each reply holds them to. One reply carries a secret of a login, `mail.secret.reveal`'s, after the computer's own unlock (owner decision 1102, §15.8), and `mail.password.generate`'s a password that is no login's yet. A remote-mode `Sidecar` hears the daemon's events through the control method `events` (owner decision 287), a method, not a mode: `{after: <cursor>, wait_ms}` answers the events past the cursor from a bounded per-daemon ring, each with its generation and kind and the ids §18.5 lists, never a secret, or `gap: true` when the ring has passed the cursor, after which the app reads `GetState` for where things stand; the ring's size and the longest wait are settings (`LocalSettings.EventRingEventCount`, `EventWaitTimeout`). The sdk's remote backend keeps one long-poll open on a second control session and feeds `AddEventListener` from it, so every event kind reaches a remote-mode app, and the native host's allow-list carries `events`, so the extension hears the alarms. Mail adds four methods to the core's table (owner decision 288): `mail.check_send`, taking a draft's fields and answering §14.5's `SmtpSendCheck` as JSON (each recipient domain's mode, the encoded bytes, the DATA cap, the expected delay and the prediction), and `mail.send_result`, taking a `send_id` and answering `SmtpSendResult` (each domain's outcome), both plain reads that sign and send nothing and so need no confirmation (D-CORE-13); `mail.sends`, a plain read of the member's sends and their outcomes (§18.5's list of sends); and `mail.send`, which goes through the daemon's gate like a submission, held for an I-8 approval (§15.10's step 1), and which, with `mail.list` and `mail.read`, an agent's shell is refused (§16.6). The sdk's remote backend calls each, so desktop apps on `ur daemon` get §18.5's `CheckSend`, `GetSendResult` and `Send`. TLS adds one Confirm method, `tls.edge_login.sign` (owner decision 489), beside its `Sidecar.SignTlsEdgeLogin`: it signs the device's `TlsEdgeLogin` over an origin and a nonce for §13.7's members-device login only for a call confirmed on /dev/tty or in an app's UI (D-CORE-13), and an unconfirmed call is refused and signs nothing, so no same-user process, an agent's included, vouches as the device for a login the person never saw; the sdk's remote backend sends §18.5's `SignEdgeLogin` through it with `confirmed` set, the bound call being the person's act in the app's UI, as `AnnounceRepo` and `RevokeRepo` go. A control-mode `search` (§16.10) or `ur directory` listing (§16.11) returns untrusted text only when the call asks for it, as `ur search` and `ur directory` do by default only when stdout is a terminal, and first taints each run whose harness process is the caller's ancestor (§16.6; §16.7's pid ancestry). A confirmation that comes from such a caller counts for nothing: a Confirm method is refused to it before its handler runs (§16.6). The daemon reads the caller's process, its pid and its start time, as it takes the connection, and holds every later reading to that one process: a caller that has ended counts as an agent, whoever has its pid by then, and is given nothing that had to taint a run first.
- **Several networks.** A `ur` command that acts on one network, such as `ur approve`, `ur admin`, `ur keys`, `ur acl`, `ur keychain`, `ur record`, `ur evs`, `ur mount` and `ur lfs-agent`, takes `--network` with that network's label or alias. Without it the only network a daemon hosts answers, and a daemon that hosts several refuses and names them. `ur login --recover` acts on the network just signed in to, or the one `--network` names. An app gives no decision to a daemon of several networks that is too old to be told the decision's network: nothing is signed, and the person is told to update `ur`.
- **Storage methods (owner decision 816; D-CORE-22).** `ur storage` reaches the daemon by control methods beside the core's. `storage.status`, which answers 5.4's `SidecarStorageState` as JSON, the holder's disk figures included, with a boolean `owner_device` beside the state (absent means false, QD-1877), for `ur storage status` and the apps' bar; `storage.migrations`, which lists each migration with its id, `reason` (`designated`, `upgrade`, `downgrade` for a chosen one, `lapse` for a lapsed payment's, `store_moved`, `store_removed`, `holder_stopped`, `holder_lost` or `import`), the destinations it offers (`choices`), the device that drives it (`driver`), the sidecars it lists for re-admission (`readmit`), its inventory (repos, sizes, destination, time estimate), its clashes, each with its `choices`, its keep-both name and what a merge puts up for review, and its progress; `storage.export {dir}`, which has the holder write §11.12's sealed copy with its manifest; and `storage.pairings`, which lists this island's pairings (owner decision 816's answer 19), each with its peer's `sidecar_id` and device name, its `state` (`offered` by this device, `incoming` from the peer, `confirming`, `paired`, `ended` by either side or `retired` by a store indexer's designation), its pairing number while `confirming` (5.6's pairing row), whether this island has confirmed it and whether the peer is the mail receiver, beside the `candidates`, the network's other devices holding islands that §9.6's listeners list shows online, are plain reads that sign and move nothing, so need no confirmation, as `mail.check_send` needs none; `storage.left`, which lists what stays on this device for a store that left it (§11.13.1's left row), each with its `kind` (`file`, `message`, `git` or `record`), repo, names, count and time and never its content, is a plain read too; `storage.cache {bytes|none}` sets this device's cache cap at once, since a cache only evicts clean content. `storage.left.export {dir}`, which writes that content into a new folder under `dir` and taints the caller's harness runs first as `ur record export` does; `storage.cap {bytes|none}`; `storage.import {give_up}`, which deletes what an earlier import brought back beside this device's own store (§11.13.1), takes no export, and which no `RequestTimeout` ends, since a large copy takes its time; `storage.migrate {migration, destination, clash, choice, approve, approved}`, which starts a migration, taking a destination where it lists `choices`, answers one clash a call, `keep-both`, `merge` or `skip` (§11.12), and with `approve` answers a settings merge's review by the ids of the `review_items` to sign (11.13.1), with `storage.pause` and `storage.resume`; `storage.pair {peer, confirm}`, which opens pairing on this device and offers a pairing to a candidate or accepts the peer's offer over §7.9's pairing route (`POST /evs/v1/store/pair`), answering the pairing with its pairing number, and, called again with `confirm` `match` once the person has compared the two devices' numbers, signs this island's admission of the peer for reach alone (§7.9's pair row), or with `mismatch` cancels it on both; and `storage.unpair {peer}`, this island's `SidecarRevoke{reason: unpaired}` of the peer, which the route hands the peer so its island revokes this device in turn (§7.9's unpair row), act only for a call confirmed on /dev/tty or in an app's UI (D-CORE-13), never through MCP, since a cap refuses the network's writes, a move frees its source once the destination has verified every object, a merge signs config records, and a pairing admits a device on a comparison only the person can make (D-CORE-27). `ur storage status | cap <size>|none | cache <size>|none | export <dir> | import <dir> | left [<dir>] | migrate [--resolve <clash> keep-both|merge|skip]` maps onto them one to one, `migrate` with no option walking the wizard's four steps on the terminal, and `ur pair add [<device>] | rm <device> | ls` onto `storage.pair`, `storage.unpair` and `storage.pairings` (§7.9's pair row), `add` with no device listing the candidates, then printing the pairing number in 5.6's twelve groups and asking on /dev/tty whether the other device shows the same. A device whose store another holds sends a migration's methods on to the holder over `evs/store` (§9.9), under §11.12's rule for who may drive one, and the holder's daemon does the moving. A remote-mode app files a `store` designation, an indexer enclave's included, through the confirmed path every `IndexerSet` takes (D-CORE-13; §7.9); the sdk's remote backend calls each method, so desktop apps get §18.5's `Storage()` from the daemon, and the native host's allow-list carries the plain ones, `storage.status`, `storage.migrations`, `storage.pairings`, `storage.export` and `storage.cache`. The pairing methods answer `STORAGE_REFUSED` on a hosted store and a network store, and pairing rides §9's sockets, so it lands at M5 (owner decision 816's answer 19).
- **Changes that aren't in the storage (owner decision 816; owner decisions 1458, 1466 and 1480).** `storage.conflicts` lists the changes made on this device that the store didn't take or that met a newer version (§11.11's kept row): files, messages and what was left for somebody else, each with its reason and the choices it has; its row refuses it to an agent's shell. `storage.conflicts.save {queue_id, dir}` writes each version there is as a new file in an absolute directory, never over one. `storage.conflicts.take {queue_id, take, version}` is a Confirm method: mine, theirs or both for two versions, again or delete for a refused change. "Again" never goes over a newer version: a file that meets one has two versions to choose from then. `ur storage conflicts [save <id> <dir> | take <id> (mine | theirs | both) | again <id> | delete <id>]` reaches them, and `network.unsaved_work`, what a sign-out's and an erase's question reads, counts what waits and what is kept in `change_count`, with `changes_unread` where there may be more than it could count.
- **Takeout methods (owner decision 1497).** `ur takeout` and the page of a desktop app whose own process runs no services both call `takeout.*` (§11.13.1). All of them are the person's alone, also `takeout.status` and `takeout.measure`, which take no confirmation. `takeout.start` and `takeout.go_on` ask for the computer's unlock before the answer, in a prompt that names the network and the folder and says whether saved logins are in it. The daemon goes on with the copy after the command or the page is closed.
- **Restore methods (owner decision 1271).** `ur storage restore` and the page of a desktop app whose own process runs the services call `storage.restore.*`, which bring an export back into empty storage (§11.13.1). `storage.join.page` and `act`, `storage.bring_back.page` and `act`, and `storage.copies.page`, `act`, `begin` and `finish` serve the join, the files brought back and the full copies: a page is read, an act is a Confirm method, and `bring_back.page` is the person's alone, since it names what is in the picked files.
  - `status` says where a restore stands. `check` reads an export whole, and `start` begins its restore with the 12 words. `continue` takes them again: after a stop, or once this device is let in, to open the storage and remove every other device. They cross once for each act. Where the export held a recovery open by the same code, somebody else may know the words, and `status` then ends with `needs_new_code`: the storage serves this device alone until a new recovery code is made on it. That holds whether this device's admission closed that recovery (§7.9's team_roles) or left it open, since this device can't stop it by a veto when the same code let it in too (owner decision 1405); the new code closes it then.
  - `cancel` stops what runs, and the same export goes on with it later. `let_go` is for a page that closes: it ends a check and lets go of the export's files, and a restore that has begun goes on.
  - `give_up` removes what a stopped restore wrote, and `start_new` starts new storage instead.
  - `let_go`, as every one that acts, needs the person's own confirmation (D-CORE-13).
- **Erasing a deleted network (5.6).** `network.erase {network, deleted_network_id?, by_jwt?}` and `network.erase_unenrolled {deleted_network_id, by_jwt?}` are Confirm methods, refused to a program below an agent's. Neither takes a caller's word: the daemon erases only once the server told it `network_deleted` in answer to a token of that network. Unless the network's state already says so, it asks at the call, with this computer's own token or the sign-in in `by_jwt`, which it never keeps or logs. Offline it refuses and says so. The app that deleted the account passes the id the server's answer named and that sign-in. The second takes what a cut-off sign-in left of a network this computer isn't in, and ends none it is in. Where nothing is kept of that network, it asks nothing.
- **Cloud control (owner decision 817, QD-1857 to QD-1859).** Only a control session can use the wizard. Neither MCP, hooks nor the native host relay its methods. `cloud.clouds`, `cloud.plan`, `cloud.status`, `cloud.stacks` and `cloud.facts` read. `cloud.sign_in_begin`, `cloud.projects` and `cloud.sign_in_end` handle the person's sign-in. Create, resume, start, restart, update, stop, resize, delete and forget require confirmation. `cloud.restart` and `cloud.update` `{stack_id}` answer as `cloud.create` does, their steps on the daemon's own context (DESIGN-COMPUTE.md §11.7, §11.11). The confirmed `cloud.share` method refuses with `CLOUD_NOT_SHARED` in v1. Each device signs in for itself (QD-1670).
  - On GCP, `cloud.projects {sign_in_id, redirect_url}` uses the open sign-in to list projects and whether billing is on for CL2. The redirect is empty when the loopback received it. The answer for `EndSignIn` is `{"redirect_url": …, "project": …}`. On a new stack (zero `StackId`), the adapter holds the setup token and selected project in memory. `CloudWizard.SignInEnd` skips `Put` for a zero id. `CreateStack` requires a live setup and uses `CloudCredentialStore.Put` only once the new stack has its identifiers. Erase setup at completion or expiry. Missing or expired sign-in gives `CLOUD_SIGN_IN`.
  - For a new stack, `cloud.create` takes the sdk's `new_stack_id`. Persist the record before starting the steps on the daemon's own context and answer immediately with the record. Serialize creates and mark a running stack so a second call waits. The sdk keeps the id across restarts, polls `cloud.status` for listener progress every few seconds and uses `cloud.create {stack_id}` only to resume a stopped create, including after a restart or an admission card. A control request's deadline must not end a running create.
  - For an existing stack, the person’s Sign in here action calls `cloud.sign_in_begin` with only the nonzero `stack_id` (QD-2042). Resolve cloud and region from the current member’s authoritative record on the selected network before opening sign-in. An older caller’s explicit values must match. Refuse missing, malformed, stale or unauthorized records and mismatched inputs. This path needs no earlier credential or VM status call. New-stack setup still names the cloud and region.
  - `cloud.regions {cloud, kind, shape, data_disk_gib}` and `cloud.enclave_offers {kind, shape, data_disk_gib}` are CL5's and T67's comparisons for a desktop app (owner decision 1100; QD-2178, QD-2195). The daemon runs `CloudWizard.Regions` and `EnclaveOffers` with their checks unchanged. Both are Confirm methods, since each is the person's own ask in the app. They refuse an agent's session, a container and a caller with a harness process among its ancestors. The daemon starts neither itself, keeps no measurement and stops when the session ends. No proven row gives `CLOUD_NOT_OFFERED`.
  - `cloud.stacks` reads `CloudWizard.Stacks(ctx)`. `CloudCredentialStore.StackIds()` enumerates this device's credentials with `SidecarSecrets.List("cloud_credential/")`. Return one `CloudStackStatus` per id, a missing stack record as deleted and a VM read failure as that stack's `CLOUD_` code. Keep the other rows visible. The credential store is the only inventory of the stacks that count. After them comes each stack of the member's vault with no version that counts and one a removed device of theirs wrote, whether or not this device has a credential for it. Such a row has `claim`, the newest record that device wrote and its id, and `CLOUD_UNCHECKED`, never deleted: the server may still run and cost money. A listing of the vault that fails is the call's error, never a shorter list.
  - `cloud.facts {stack_id, cloud}` reads what the cloud says of a stack's server under the person's own sign-in: its name, project or account, zone, when it was made, sidecar's label and its state. A claim starts, stops, resizes, resumes and designates nothing. Its sign-in adds no identity of this device to the cloud and keeps no credential. `cloud.delete` for it takes `facts_sha256`, the digest of the facts the person was shown, asks the cloud again and deletes only what the cloud answers under the stack's label, never what the record names. Without the label it refuses with `CLOUD_NOT_LABELLED`, for another server than the one shown with `CLOUD_FACTS_CHANGED`, and for none with `CLOUD_NOT_THERE`. A server that may hold the network's store needs `delete_store` too. The confirmed `cloud.forget {stack_id}` removes the claim's record and asks no cloud. An AWS stack answers only the device that made it, so its claim carries `console_url` instead.
- **Authentication.** The peer uid must equal the daemon's (SO_PEERCRED; LOCAL_PEERCRED in a 0700 directory; a go-winio pipe with a user-SID DACL); same-user agents may call it (owner decision 47), and outward actions still pass the gate. Control uses nothing else (owner decision 84): `--port` (cli/UI.md:17-18) sets the first port of the local services (§11, §15), `LocalSettings.FirstPort`, 17000 by default, in this order: git http or https 17000, git ssh 17001, submission 17002, IMAP 17003; a second instance on one host passes its own `--port`, and a taken port fails naming the flag. They bind `0.0.0.0/::` unless `--listen` narrows them (cli/UI.md:11), authenticate every caller and, off loopback, serve only TLS, or ssh for git (owner decision 130).
- **Calls that need the person's own yes (owner decisions 1171, 1173, 1178).** Seventeen more control methods are Confirm methods: `logout`, `enroll`, `pair`, `id.rm`, `mail.enable`, `evs.rekey.start`, `burner.rotate`, `burner.pause`, `tun.down`, `tun.up`, `keys.rotate`, `keychain.rotate`, `keychain.pass`, `share.add`, `socket.listen`, `socket.dial` and `bridge.discovery`.
  - *The yes.* An app's pressed button or a typed command is the yes, so no new question appears, and a server that nobody sits at goes on working.
  - *Who is refused.* A program below an agent's in the list of processes. Otherwise an agent's shell could sign the computer out and wipe its keys. Unknown counts as an agent: a caller whose list of processes can't be read to the top, one that has already ended, and one in a container are refused too.
  - *Without a run.* On a daemon that hosts no network, or while a network's keys are lost, no run names a harness. There a harness's own program above the caller tells one, or the mark that the harness gives what it starts (16.6). An agent's program that has neither passes for the person's.
  - *The first pass.* `keychain.pass` also asks for the computer's own unlock where it has one (§16.6; owner decision 1151). Without an unlock the yes is enough, and `ur` says that the pass opens all its keys. Changing or dropping a pass needs the old one, as today.
  - *New methods.* One that doesn't say whether it needs the yes fails a test.
  - *One exception.* An ephemeral machine's first sign-in stays open to an agent's program (16.9).
- **Project file (owner decisions 23, 170).** `.ur` names a label or alias, never a legacy network_name (D-DNS-2), holds no secret and may be committed. The daemon finds it from the hello's `cwd` up to the git top level or `$HOME`. A network-scoped call uses its `network` argument, else `.ur`, else the only network; otherwise it fails with FAILED_PRECONDITION naming the networks. A committed `.ur`'s `claims` narrows a member's setting at once and widens it only after the member confirms once, on /dev/tty or in an app, never through MCP; the value is fixed for each session (D-CORE-18; owner decision 170).
- **Pairing (owner decisions 4, 87).** A desktop app in remote mode (§18.4) pairs over the control socket, a sandboxed app (apple/app/app.xcodeproj/project.pbxproj:1129, :1762) through its app-group socket (5.9); the daemon never holds the device's token.
- **Whose identity goes on.** A team is one network of several people (§7.5), and a re-enrollment or a re-pair keeps the sidecar's identity and with it that person's mail, sessions and signature, so the network alone never says who may bind the next generation. The bound client token and the new one each name a member, `member_id` or in a personal network `user_id`, which its owner keeps as `member_id` when the network becomes a team in place (owner decision 934): only the same member goes on. A tagged sidecar is the network's (owner decision 83), so another admin's tagged key goes on with it. A member's client on a tagged identity, a tagged one on a member's and a token naming nobody are refused. The core asks this before it resumes, mints or binds, for `Pair`, an app host's enrollment and a page's; an auth key's member is known only from the client api enrolls, so there it asks before the bind and removes that client, the key's use already counted, which `ur connect` says. A refusal changes nothing of the enrolled identity. A start over (5.9) and the enrollment that finishes it ask the same. api asks the same of its owner rows at `POST /sidecar/bind`. The person whose sidecar it is runs `ur logout` first. The daemon's `sidecar.enrollment` answers `member_id`, from sidecar.json (5.9) while the keychain does not open and for a start over that waits for its new device, and a desktop app attaches only where it is its own sign-in's: on another member's daemon, or one that names nobody, it attaches nothing, shows nothing of it, a count or a name included, and offers no pairing; an attached app detaches when its sign-in changes.
- **Turns.** A daemon lets go of `<state>/lock` last, once its runs are sealed, its records sent, and its Sidecars, bridges, local engine and support log closed, so the next one never reads a state that the last still writes. A daemon that a `ur` spawned meanwhile waits for the lock while no daemon answers the socket, 10 s at most. A unit's daemon waits as long as it takes, and asks one that a `ur` spawned to hand over: that one ends once no session has been open for 5 s and no run, model pull, gateway call, forward or storage job is under way, even where mail or an indexer's standing would keep it up. `uninstall-daemon --purge` asks whatever daemon still runs to end, waits 90 s for it, and holds the lock while it deletes `<state>`, the lock's file last; a daemon that doesn't end stops the purge with the state kept.
- **Units.** The daemon runs as the user (Q-CORE-3). `install-daemon` writes a LaunchAgent `network.ur.ur.<instance>` (macOS), `systemctl --user enable --now ur@<instance>` plus linger when headless (Linux), or a Task Scheduler logon task (Windows); `uninstall-daemon` removes it, first retiring the device's indexer designations (§7.9), and `--purge` also revokes the client and `sidecar_id` and deletes the state and the OS key store's item that wraps U (5.9); the uninstall scripts run it for each instance, as the person (§4.10), and `ur doctor` writes a unit again or restarts it (DESIGN-COMPUTE.md §38.15, §38.16); a unit names `ur`'s stable path, never a release's folder, and after `ur update` each instance's daemon restarts through its unit at its next idle minute (DESIGN-COMPUTE.md §45.6, §45.8); `ur indexer add` installs the unit if absent, so an indexer restarts at the user's login, or at boot under linger (owner decision 150). On a store indexer, retiring the `store` designation is a migration (§11.12), so `uninstall-daemon` first asks for the store's move, by `ur storage migrate`'s wizard, and refuses until it completes; and `--purge`, which would delete a store this device holds, island or network store, first names its size and offers `ur storage export`, deleting it only after the person confirms its loss on /dev/tty (owner decision 816; D-CORE-23).
- **Enclave lifecycle (QD-1808).** A broker-managed incarnation uses its admitted network identity (capability bit 3 and `tag:enclave-<id>`) to read only its own state and current incarnation number at `GET /compute/v1/enclaves/{id}`. It polls at `LivenessInterval`. A verified `stopping`, `deleting` or newer incarnation triggers self-revocation. A failed read revokes nothing. The orchestrator allows a bounded grace after entering `stopping`, then destroys the VM and revokes an unresponsive incarnation as lost. Owner-operated clouds have no broker reader. The person stops the VM from the app with the kept credential and can revoke it there.
- **First boot on a cloud VM (owner decision 817; D-CORE-26).** A cloud indexer or cloud enclave (§3.6) boots URnetwork's image, whose system unit runs `ur daemon` as an unprivileged user of its own with `--listen 127.0.0.1`, so the local services above bind loopback alone whatever firewall rule is added later (§9.9). At its first start, with no state, an ordinary cloud indexer's `cli/cloud_boot.go` reads the single-use invite the apps' cloud wizard put in the VM's startup metadata: on GCP the instance attribute `ur-invite`, from `http://metadata.google.internal/computeMetadata/v1/instance/attributes/ur-invite` with the `Metadata-Flavor: Google` header; on AWS the instance's user data, from `http://169.254.169.254/latest/user-data` with the session token IMDSv2's `PUT /latest/api/token` returns, the image requiring IMDSv2. A cloud enclave instead reads the same three names on either cloud (QD-1840). GCP supplies instance attributes. AWS supplies exactly three newline-terminated user-data lines, `ur-bootstrap=<B base64url>`, `ur-nonce=<nonce base64url>` and `ur-invite=<invite>`. Reject the whole launch for a missing, repeated or unknown key. The invite is a single-use auth key that expires in minutes, whose client-only bundle (§7.8) carries the anchor of the store the VM joins and its holder; the daemon enrolls with it as `ur connect --token` does (5.6), binds its first generation, keeps U as a headless Linux host does, under a 0600 key file (5.9), an enclave as DESIGN-COMPUTE.md §11 says, and writes one line to the VM's serial console naming its `sidecar_id` and its identity key's safety number. It then waits, enrolled and unadmitted, reaching only the pre-admission routes (§9.9), until the person's device admits it: the wizard reads that line through the cloud's API with the credential it keeps (Compute Engine's serial port output, EC2's latest console output) and proposes the admission only for the sidecar it names, so no other reader of the invite, a process on the VM or another principal of the account, can pass as the VM; an enclave's admission waits instead on its evidence, which binds that identity key to the published measurement (DESIGN-COMPUTE.md §11). For a cloud indexer or the indexer enclave the wizard then files the plan's designation, an `IndexerSet` with its services, carrying `store` on Community where the person makes it the store indexer (§7.9; §18.5's `SidecarCloudSpec.Store`); an agents' enclave takes none. A start after enrollment never reads the metadata again, while one before it reads it anew, so an invite the wizard replaced after the first lapsed reaches the VM at its next boot (DESIGN-COMPUTE.md §11.7; §18.5's `Create`), and the spent invite stays there harmless, since neither cloud lets the VM rewrite it (EC2's user data changes only while the instance is stopped). A cloud indexer's daemon updates as any host's does (§4.10, which ships no self-updater in v0), and the wizard also offers the newest image as a planned move, a new VM taking over the persistent disk, make before break, while a cloud enclave takes updates only by that planned move, since a package changed in place would leave its measured image (DESIGN-COMPUTE.md §11.3).

### 5.9 Local state, keychain, OS key stores, recovery

**Android setup (QD-1707, QD-1720).** After AN-34 and before enabling forwarding, supply the key store and directory on devices under either gate state. Before setup the SDK creates no key and writes no file. Only `EnableBridge` controls forwarding. Preserve the interim behavior with forwarding disabled until its prerequisites are met.

```text
<state>  macOS ~/Library/Application Support/ur/<i>; Linux $XDG_STATE_HOME/ur/<i>;
         Windows %LOCALAPPDATA%\URnetwork\ur\<i>
  sidecar.json      non-secret: urls, network/client/sidecar ids, each network's member id (whose
                    sidecar it is, readable while the keychain is locked or lost) and the name the
                    server gave it with its newest token (so that whoever is asked whether to erase it
                    sees which one it is), instance id,
                    machine-id hash; a start over's receipt, with the member who confirmed it;
                    erasing_networks, each network whose erasing hasn't finished (5.6)
  workspaces.json   the devices the person signed out of or erased here, and the installations before a
                    loss of the keys, by hashes, so that a start knows whose agents' folders it finds
                    (owner decision 1177)
  unlock.wrap       the instance unlock key U (32 B), wrapped by the OS keystore and the pass (Argon2id
                    params, salt)
  net/<network_id>/
    keychain.wrap   R_n wrapped by U and, by HPKE, to its member's current recovery X-Wing key in n only,
                    re-sealed as the device applies each change to that member's current binding (a
                    RecoveryBind or RecoveryRebind, or §7.9's cascade voiding the one in effect, which
                    leaves none), with no HPKE copy while none is current
    keychain.ur     AEAD(R_n): n's client jwt, ClientKey seed, the generation's connect identity
                    (connect_identity: a 32 B seed under the client id and generation it was drawn
                    for, at its first start, from which its client's sequence certificate and provide
                    keys derive, so a restart presents them again and peers' contracts hold, §6.9; a
                    predecessor's gives way to a new seed), identity and agent keys, ReaderKeys
                    (a fresh X-Wing pair once the current is 6 days old, each with a not_after at most
                    7 days after signing, never re-signed; a replaced or lapsed private key kept until
                    30 days past its not_after, for the deliveries made to it, §10.5), a Delegation's
                    reader key (§7.8), a pending recovery proposal's or admission's id (§7.9),
                    statements signed and not yet landed, such as a revocation
                    and its KeyRevokes (5.6) or an admission and §7.10's stale revocations, each stale
                    one re-checked before a retry (§7.10), §10's key cache, which from v0's first
                    generation keeps each verified GenRotate's Signed bytes beside its RK_g (§10.5)
    authlog/        §7.9's retained log, as its retain row says: on a member device, every entry from
                    api's retention point on, or on Community from its store holder's, for a site loss
                    (§19.10) or a lost holder. One directory a store: once the log goes on in another
                    store (§11.13.1's whole moves) it is kept in that store's too, so a restart there
                    still holds the store to the pin this device had. A device stopped after its clients
                    switched and before that copy was whole starts from the store it left, whose copy goes
                    only once the new one is there. A file of vetoes (§7.9) stays in each store the log left
                    until the one in use holds the same, over a restart too. A device that joined the log at its
                    holder goes on in the hosted store on that join's genesis and head, its enrollment's
                    naming the island it had before
    approvals/ runs/ restore/ <component>/   §16's approval ledger, run taint and restore points, and
                    each component's state, under keys derived from R_n, evs's with §11.9's pins and a
                    head reader's read records: one per path read (ref_id, path, entry version, pin at
                    last read), at most HeadReadRecordCount = 65,536 a network, least recently used out
                    (owner decision 209; DESIGN-COMPUTE §53.7; and the two newest config heads this device verified for a base, so
                    one that starts again while its Community store's holder is away still knows the network's
                    policy, by which its agents' reads of the cache are judged (D-MCP-36)
    log/            durable writes not yet in their files (DESIGN-COMPUTE §53.2): sealed segments, replayed over
                    the files at a start and cut at a checkpoint, an erase and an orderly close
    search/<repo_id>/<ref_id>/  file class search: the index files this device keeps, as the sealed evs
                    records it fetched, and their derived data (below); never a query, hit or cursor
    search.state    file class search: the search state that is not derived (below)
    directory/      file class search: the team directory's fetched cards and entries and their folded state
                    (§16.11; on phones in memory, while its view is open), deleted with a lost read; never a
                    query (owner decision 171)
    storage.state   file class storage: the person's cap and cache choices for this network, over 5.4's
                    Storage settings (owner decision 816), the store in use, the store an export brought back
                    and each store that arrived whole from another device, their Genesis naming their
                    directories below, and whether a store this device held went to another one (§11.13.1)
  store/<network_id>/  Community's held store, the device's island or, on the store indexer, the network
                    store (owner decision 816; §11.13.1): §11.4's place names (repo/ head/ log/ pb/ idx/ slot/
                    hp/ pmap/ pidx/ drops/ gkm/ seg/ pack/, and what the first cluster holds for a network) as
                    files on one disk, written by temp file, fsync and rename, beside migrate/, a running
                    migration's record, which the holder resumes (§11.12); during a migration a second store
                    of the network beside it at store/<network_id>-<g8>/ (§11.13.1), where a store an
                    export brought back stays for good; evs's own ciphertext
                    and ids as their writers sealed them, never sealed again under R_n, since the storage
                    service holds no key (I-1); an app keeps it in its StateDir, a page Worker in the key
                    origin's private file system, in the bucket that holds the network's keys (§18.8's Islands; D-SDK-36), and an indexer enclave holding the network store on its persistent
                    volume, outside the incarnation's dm-crypt key, reattached at each restart
                    (DESIGN-COMPUTE.md §11.10)
  hook-notes/       plaintext, 0600: one small file for each hook event that reached no daemon, until the daemon has
                    counted it as a gap of its run (§16.7), or for 30 days where no network here takes it
  lock, log/ (size-bounded: ur.log and three older files, 4 MiB each, 0600; what the daemon says to stderr, with the
             time, since nobody reads the stderr of one that ur, launchd or Windows started, and last why it ended, so
             a log without that is one of a daemon that crashed or was killed; opaque ids alone, I-13; and
             ur-crash.txt, what the Go runtime says as the daemon's process dies of a panic or a fatal error, 0600,
             an ephemeral daemon's too, which has no log: empty while the daemon runs and gone at an orderly end, the
             last three crashes kept, each cut to 1 MiB by the next daemon, and named by ur doctor)
socket   $XDG_RUNTIME_DIR/ur/<i>.sock; macOS DARWIN_USER_TEMP_DIR (104-byte sun_path), plus, for a
         sandboxed desktop app, a short-named socket in its app-group container, a group the ur
         bundle also claims (§4.10): ~/Library/Group Containers/6BGU69Q742.group.network.ur/
         (apple/app/network/network-macOS.entitlements:35-38; the direct build's group differs);
         Windows \\.\pipe\urnetwork-ur-<sid>-<i>
```

- **Instances.** Names match `[a-z0-9][a-z0-9-]{0,31}` (default `default`, or `UR_INSTANCE`). A phone app and a browser name the instance for one member in one network (`SidecarInstanceForMember`, 32 hex digits), since a team is one network of several people, and two of them may share a device. Each instance has its own state, daemon, sockets and U, and per network its own client, `sidecar_id`, R_n and persisted connect `InstanceId`, so restarts keep the resident.
- **At rest.** Each network's 32-byte random root key R_n derives an HKDF-SHA256 key per file class (`urnetwork-sidecar-v1/local/<class>`). Files are sealed in streamed chunks with XChaCha20-Poly1305 (wasm's AES is table-based), path in the AAD, via temp file, fsync, rename. A Blob's scratch chunks (§11.15), 64 KiB each, live in scratch files under `net/<network_id>/.scratch/`, sealed and authenticated like every file, the scratch path in the authenticated data, so a scratch file copied into a durable path fails to open; a key rotation re-seals them; a scratch file's commit is its rename alone, with no file or directory sync, so none is durable; and the startup sweep removes the directory (owner decision 815). The two 64 KiB buffers each open or create takes are kept for reuse, zeroed before each reuse, and a file refuses every use after its Close (owner decision 815). `store/` is the one exception: its files are evs's ciphertext, which the keyless storage service writes as received, so a reader of them sees what evs's servers would see of a hosted store (§11.5), names and contents staying sealed (owner decision 816). A locked or failing store never resets identity (§18.5).
- **Index cache (D-CORE-16) and search state.** §16.10's search, remote serving and every host's §11.14 read path read only this cache; apps keep it in their StateDir and browsers in the key origin's own IndexedDB store (§18.8):

```text
holds     per indexed ref this device follows: the ref version it verified (§11.9) and each index file it
          keeps, as the sealed evs records it fetched under the repo's object keys, checked against its entry
          version's content_sha256 before it is kept (a mirror of the ref shares its copies), and beside each
          kept record its file id and its wrapped object key exactly as its segment header carried it, sealed
          under the repo generation's key, about 100 B a file, so no plaintext key rests on the device and the
          cache still holds no key: a reader that holds the repo key at that generation, from §10's client as
          any evs read does, unwraps it per file and opens the record one 64 KiB frame at a time, so searches
          read kept shards, postings and slots without reading evs; for a slot-keyed repo (record-class repos
          and group inboxes, §11.14's keys row) the slot's 72 B wrapped object key block exactly as the slot
          object carried it, that slot key's generation and the segment's generation whose manifest_g seals
          the record header, about 80 B more a file, a reader asking gkm for both generations when they differ
          (owner decision 289); derived data sealed under HKDF(R_n, "urnetwork-sidecar-v1/local/search") with
          XChaCha20-Poly1305, random nonces, AAD = repo || ref || path || version || part: the search manifest
          (what §11.14's pin row records, and the last Search.PinRingCount pins replayed) with the sync
          round's plan beside it (§11.14's Reads, DESIGN-DETAILS.md section 7), each shard's dictionary block
          index and n_d array, the version table (below), and on desktops the local layer (commits past
          indexed_through this device indexed from its own plaintext, dropped once the index covers them),
          mismatched entries and the local vocabulary; a bucket a roll-up dropped, kept where a stale all is
          cached until that all shows it rolled up (a/m's rolled_through_day), and never past two bucket
          lengths after the roll-up, so search stays complete between a roll-up and its download
versions  the version table, per index root: for each doc key and ref id the partitions this device keeps hold
          (shards' doc and tombstone tables, sealed slots, heads, large entries), its highest version there,
          whether that is a tombstone, and the file holding it, in key order in 4 KiB sealed pages under a page
          index; immutable runs, per bucket one for its shards, rewritten from the shards that changed when its
          manifest changes, and one for its other files, rewritten when one of them changes, and one for all
          where kept, at each roll-up or rewrite it applies; each by a streaming merge of key-ordered inputs (a
          slot's entries sorted in memory), at most 16 at once and 1 MiB; a running search keeps its snapshot's
          runs as it keeps its files; keys an ERASE names, and the documents a ref's erasure set lists (§11.14's
          epoch row), join it as erased, the former until the rewritten files are cached; §11.14's newest row
          probes it
state     not derived, so ur search sync --evict, DropCache and the bounds row's eviction keep it: per-device
          policy overrides (§18.4); remote search's mode, its notice answers, which repos each indexer served,
          for 24 h, and an indexer's distrust deadline (§18.4, §11.14's merge row); on an owner's indexer, the
          served record, one row per (requester sidecar_id, repo_id, UTC day): {requester, repo, day, count,
          first time, last time}, written at page 0 once a search and naming no query; the first remote search
          an EvsShare reader makes in an owner-bound repo on a day adds the row, and each later one that day
          raises its count and moves its last time; rows are kept Search.ServedRecordTimeout (30 days) by
          their day, so the owner's view holds exact counts for the whole 30 days in at most readers x repos x
          30 rows whatever a requester's rate, only the times inside a day going unkept, with
          Search.ServedRecordCount (8,192) a last bound, the oldest days dropped first (D-CORE-17; owner
          decision 294); deleted with the network's local state
never     a query, query history, hit, snippet, cursor (memory only, 10 min), result count or per-query verdict,
          local or remote, on the asking phone and on the answering indexer (owner decision 175); a file no
          verified entry version named
policy    latest of every repo in scope, from hints; all by Search.AllPolicy, §18.4's modes: background on
          desktops and indexers, wifi_charging plus "search more" on phones (for repos no designated indexer
          answers, owner decision 178) and in browser tabs, on_demand ("search more" only) on ephemeral and
          cloud sidecars, owner decision 154's per-device override, since their cache lives in memory and would
          re-download all at every start (owner decisions 150, 154; §18.4 for browsers); a device may reproduce
          a merge, roll-up or erasure rewrite from files it holds and check content_sha256 instead of
          downloading it (§11.14)
delete    at once, on an ERASE or CLOSURE hint (§11.12, §16.8): every cached version the CLOSURE replaced with
          its derived data, every kept record whose slot key the ERASE destroys, so the time a device could
          still unwrap an erased document's key ends at that deletion (I-EVS-13, read as evs's storage plus a
          device cache that drops at the ERASE hint; owner decision 289), the erased keys from the key cache,
          the repo's retained buckets, the erased
          documents' local-layer entries and those this device journaled for its next companion push
          (§11.14), and their words in the vocabulary (decremented from the text read before it is deleted),
          their keys masked until the replacements are cached; on a CUT's hint or a synced erasure set, the
          documents it lists: their journaled and local-layer entries, masked in search at once (§11.14);
          files a newer ref version no longer names,
          except a dropped bucket held as above; every file of a repo this sidecar no longer reads (a removal,
          a generation not wrapped to it, a revoked EvsShare or grant) or that is deleted, shredded or has its
          index turned off, looked at with each entry of the config log and once a start, whether or not anybody
          searches (a grant that ends by its time alone is found at the next of these); ur search sync --evict;
          Locked drops the decoded state and open cursors
dropped   applying an executed drop (its window passed with no cancel, and evs reports it done; §11.11)
          deletes what only listed versions name wherever this device holds it: segments and slot copies in its
          sealed mirror (a full mirror's push records lose the small content too, and a re-seed goes without it,
          §11.13), any copy in this cache, and every
          decrypted local copy of a listed version, §16.7's restore points (file class restore) of the same file of the same repo and ref included,
          keeping statements, served entry versions and every id named by a version no executed drop lists (the
          kept head's re-cited chunk set, renames, copies on other refs, reverts), as §11.11's Drops paragraph and §11.13's job do; a device
          offline at the drop deletes when it syncs (owner decisions 173, 183; D-CORE-19). Restore
          points keep every copy still (§11.11)
bounds    Search.CacheByteCount (4 GiB; 16 GiB on a daemon designated for search, which evicts no all of a repo
          it serves while under it, §11.14; 0 on ephemeral sidecars, whose cache stays in memory inside
          MemoryBudgetByteCount), the version table's pages included: all partitions go first, least recently
          searched; phones and browsers keep §18.4's caps and drop all shards unused for 30 days; past a cap,
          "search more" searches each all shard as it lands and keeps the youngest that fit (§18.4); decoded
          dictionaries and doc tables in an LRU within Search.MemoryByteCount (64 MiB on the daemon, inside
          MemoryBudgetByteCount), with Search.VersionCacheByteCount (256 KiB a process) of version-table pages,
          one 64 KiB frame decrypted at a time; each search's own state, its frames, the query's lists and its
          pending candidates, within §18.4's working set (8 MiB a search on daemons, §16.10)
rebuild   all of it but state is derived: an AEAD failure drops the file and refetches it, and deleting the
          directory costs only the downloads; a browser evicts the key origin's storage whole (storage pressure
          on a best-effort origin; Safari's 7-day cap on script-written storage), keychain and token
          with the cache, so its next Worker enrolls as a new sidecar_id (§18.8), and on Community its island
          with them, as its storage screen says (owner decision 816)
```

- **Pass (cli/UI.md:82-85).** Argon2id at 64 MiB, t=3, p=4 (RFC 9106 §4), or 19 MiB, t=2, p=1 on mobile and wasm (OWASP), iOS and Android builds and every js leg applying it to new wraps only, an existing wrap keeping the cost it was made with (owner decision 815). The pass or the OS keystore yields U, which opens every R_n (owner decision 23's shared unlock); a pass change, `ur keychain pass`, rewraps U under a new pass, and `ur keychain rotate` rotates U and every R_n. The CLI reads the pass only from `/dev/tty` with echo off, and the pass approves nothing (owner decisions 47, 75). Setting the first pass is guarded as making a recovery code is: it takes the person's own yes, and the computer's unlock where it has one, and never works below an agent's program (5.8; owner decision 1178).
- **Auto-lock (owner decision 284).** `KeychainSettings.AutoLockTimeout` defaults to 10 minutes. Idle means no request on any local socket (control, mcp, hook, git) for that long since the last one was answered: a push or a file of gigabytes may take longer, so no idle time runs while a request is being answered, a git transfer being one from its first byte to its last, nor during the steps of a confirmed cloud create, while an open MCP session that asks nothing holds nothing off. An open `evs/store` stream to a store this device holds counts as a request (D-CORE-21), and the lock never applies while 5.8's busy rule holds: mail, sockets or bridge on, an enclave that names this device as its keeper (DESIGN-COMPUTE.md §11.7), or an indexer, a store indexer among them (owner decision 816). Nor does it apply while this device offers an open session of a harness that the person started, Claude Code, Codex or another (owner decision 1716; DESIGN-COMPUTE.md §7.12): from the write of the offer to the session's end, or to the next look once its process has gone. A session whose delivery path is off, one that the network's model policy refuses and one that a run opened for itself don't count. It holds only the keychain: the daemon's end and an update's restart wait for the harness's open `ur mcp` session, as before, and the daemon's log says what holds the keychain. What locks it all the same, `ur lock` or a key store that the computer has locked, ends no such session: it is offered again once the keychain is open. Mail differs in two places: on a phone it doesn't keep the keychain open, so the app locks after the 10 minutes, and there the time runs from the person's last touch or request (`AutoLockIgnoresReads`), since mail reads the keychain by itself; and an open ur.io page keeps its keys (§15.6). What a person started and watches holds the keychain open while it runs, and the 10 minutes begin at its end: an export or its check, a storage move, a file opened, saved or handed over, and the first try of a support message's files. It lets go once such work makes no progress. Locking drops U and every R_n from memory and enters Locked; where a key store holds U, the next local request runs `Unlock(nil)` by itself, under three rules. First, a request may say that nobody asked for it (`ur_quiet`), as an app's own look at the status does, and it then neither counts as use nor opens the keychain. The daemon's status and its state event say when the idle time alone closed the keychain (`idle_locked`), so an app leaves its page as it is, while after `ur lock` it says that the keychain is locked. Second, a keychain that only the idle time closed opens again for exactly those callers for whom `ur unlock` works: a control session of a process with no harness among its ancestors. The harnesses are known by their process names there, since the run files that name them exactly are sealed under the closed keychain (§16.7). An MCP, hook or git session, an agent's session and a caller that can't be read find it closed. Third, `ur unlock` tries the key store first: where that holds U, it opens the keychain without asking for a pass, and it still needs a terminal. Zero never locks, for a host to set on purpose. `ur lock` drops U and every R_n at once, as auto-lock does, and needs no confirmation, since it only narrows.
- **What a person types, on `ur`'s socket.** A request over `ur`'s socket can carry what a person typed: a recovery code, the keychain's pass, a new sign-in's secret. Both ends clear the bytes that carried it, for every request: the caller once they are sent, the daemon's received line before the handler runs, its copy of the params as the handler ends, and the read buffers behind them. Two copies stay until the memory is used again, because no code of ours reaches them: the JSON encoder's own buffer, and the text that a typed recovery code is parsed from.
- **Getting several networks back.** A computer in several networks whose key store lost `ur`'s key gets each network back by its own way: by that network's recovery code, by the pass that was set before the loss, which opens every network of `ur`'s whose own keychain file is still on this computer, or as a new device. `ur`'s status says for each network whether that pass opens it (`lost_pass_opens`), and `ur unlock` lists those networks by id and asks for the pass, also when `ur` is open again after the first one came back. A network's name is sealed with its keys, so `ur` can't name it then. Wrong passes are on the same count as at every unlock.
- **Which store holds the key, on Linux (owner decision 1133).** `ur` keeps its unlock key's wrap in the desktop's keyring, or in a key file (0600) on a host that has none. Once the wrap is in one, `ur` notes beside the key file which kind it is, and nothing else. It says that the key is lost only where that store was reached, was open and has no such entry. No session bus, a closed keyring, an error, no answer in ten seconds, or a key file that can't be read all mean locked. The bus must be this user's own, so under sudo or su `ur` never asks somebody else's keyring. `ur status`, `ur unlock` and `ur doctor` name the store, what is in the way and what to do.
- **A closed keyring (owner decisions 1130 and 1134).** Only a person's press in the app, or `ur unlock` in a terminal, has the desktop open its keyring in its own window. `ur` never sees that password. One window stands at a time, for at most two minutes, and one that was closed brings no second by itself. Where the store was tried and couldn't open and a pass is set, the app's locked page takes the pass, and `ur unlock` asks for it.
- **Recovery code (owner decisions 62, 127, 149, 592).** 128 bits as 12 BIP-39 words, shown once per membership, so no recovery key links a person's networks (owner decision 23) and no device keeps a master secret. The words are BIP-39 of 16 random bytes E with its standard 4-bit checksum (the first 4 bits of SHA-256 of the 16 bytes), on the English list, which the root embeds, so it gains no module; a word off the list, named by its place, or a bad checksum is refused at entry and uses no try. Any other wrong code counts as a wrong pass does, on the same counter (5.4), on the disk before the code is compared; past the limit a right one is refused too, and a right one clears the count. The keys derive from E, not from the words and with no BIP-39 PBKDF2 step: `sign_seed = HKDF-SHA256(ikm = E, salt empty, info "urnetwork-sidecar-v1/recovery-sign", 32 bytes)`, the seed of a double signing key (§6.9), and `xwing_seed` the same with info `"urnetwork-sidecar-v1/recovery-xwing"`, used as crypto/hpke's `MLKEM768X25519().NewPrivateKey(xwing_seed)`; E is zeroed once both are derived, and testdata/recovery/ pins a code to both public keys and a `genesis_sig`, byte-equal on every leg. The first code is made at `ur login`'s recovery setup (5.6); `ur keychain recovery-rotate` runs the same path, signing `RecoveryBind` when the member has no binding and `RecoveryRebind` otherwise. The `ur` process draws the 16 bytes, derives both keys, computes `genesis_sig` from the network id and Genesis hash the daemon returns, prints the 12 words once on `/dev/tty`, and sends the daemon only the two public keys and `genesis_sig` to sign, under §7.9's presence row, or on a computer after its own unlock (§16.6; owner decision 1151); declining leaves no binding, so `keychain.wrap` has no HPKE copy and `ur status` says so. For apps, §18.5's `CreateRecoveryCode` on `SidecarApprovals` runs in process and hands the words to the host's UI, never over control mode. The code derives X-Wing and signing recovery keys, which a `RecoveryBind` config record binds to the member (§7.9); devices wrap that network's R_n and the member's repo key generations to the X-Wing key (§10.8). With the code alone, a new device restores, reading before admission only the authorization log and its member's recovery wraps (§7.9), admits itself under 5.6's signers, passes §7.9's recovery anchor in 5.6's order (genesis), then opens its repos and revokes the lost devices, rotating their groups (§10.8). `ur keychain recovery-rotate` signs a `RecoveryRebind` (§7.9), countersigned where §7.9's presence row asks (owner decision 189): the old code then admits nothing and gets no new wrap, nor does any code of the member's once §7.9's cascade voids the binding in effect, which leaves no binding and restores no earlier one, until a device of the member's outside the cascade binds a fresh code by `RecoveryBind` (owner decision 592); what a code still reads, whatever the window or a veto, §10.8 says. `ur login --recover` refuses a code with no binding in effect and says what is left: a fresh code from a device the revocation does not cover, or an admin's admission, parked for owner-bound repos (owner decision 126). On Community each island keeps a log of its own, so an island's first device finds its member with no binding there: `ur login`'s recovery setup then first offers to bind the member's existing code of this network, read from `/dev/tty` as `--recover` reads it, from which it derives the same two keys and signs this island's `RecoveryBind` and `genesis_sig`, so one code serves every store of the network, and only if the person has none makes a new one; a migration's merge keeps the destination's binding and carries no source's (§11.12; D-CORE-25; owner decision 816).
- **The 12 words on a device that was let in (owner decision 1180).** A device that is already let in, by another device or by the network's own rule, but that lacks the vault's key, may open the vault with the person's 12 words at once. §7.9's 72 hours stay for a device that isn't let in yet and comes in by the words (owner decision 1162).
- **Backup.** OS-keystore wraps are device-bound, so a backup restores only with the pass (U) or a network's code (its R_n); new hardware keeps the `sidecar_id` only via `--replace` (`ur login --replace`, or `ur connect --token <key> --replace`; 5.6), which binds generation n+1 on the new client and removes the old client. No re-seal reaches a backup sealed before it, whose `keychain.wrap` the code it was sealed to still opens, and with it all of `keychain.ur` (the client jwt, ClientKey seed, identity and agent keys, ReaderKeys, a Delegation's reader key, unlanded statements and §10's key cache) and, by keys derived from R_n, `approvals/`, `runs/`, `restore/` and component state. So each device whose backups may hold a sealing to a code retired for compromise, or to a binding §7.9's cascade voids (the span its `recovery_rebind` names, 5.6), is revoked for compromise and enrolled anew, never moved by `--replace`, which keeps its identity key (§7.9, §10.8); for a void, each device that may revoke it offers that revocation from a since_n at the voided binding's entry, since no keychain was sealed to that binding earlier. For a compromise rebind landing at position r, `recovery-rotate --compromise` lists each device of the member live while the retired binding was current, raises `recovery_rebind` naming that span on its own device too, and offers each a compromise revocation, since_n defaulting to §7.9's loss-time proposal, clamped to r + 1 for the rebind's signer and for any device whose closure would reach that signer, so the rebind stands; a person who believes a clone acted may move it earlier, and the plan then shows the rebind voiding and who must sign it again. The rebind's signer goes last: it enrolls a replacement, which revokes it from a since_n after that admission, so where no signer outside exists, what a clone signed before that position stands (owner decision 212). A backup of `<state>` carries `store/` as it then was: restored onto a daemon that holds a store others pin, it rolls that store back, which each device that pinned past it alarms as a fork (§6.4), so such a store is kept by `ur storage export` and returns by `ur storage restore` on a device with no storage, or by `ur storage import` into the storage in use (§11.12, §11.13.1; owner decision 816). How somebody goes on whose only device is lost is in §11.13.1 too (owner decision 1158). A phone's island is the exception (§11.13.1's backup row; owner decision 816): while the storage settings' backup switch is on, its default (5.4's `Storage.OsBackup`), the app leaves `store/` where its iCloud or Google backup takes it, sealed objects only, and keeps `keychain.ur`, `keychain.wrap` and every other file that holds a key out of that backup (iOS's excluded-from-backup flag, Android's no-backup directory), so no key rides it but what the platform's own keychain backup carries; restoring the phone brings the island back, readable once its keys return through that keychain backup or §10.8's recovery binding, which reads the island's recovery wraps, its objects staying unreadable without either, as the storage screen says.
- **Store states (D-CORE-15).** The OS key stores and the sdk's `SidecarKeyStore` (§18.5) answer reads with one of four statuses and writes with Ok, Locked or Failed:

```text
Present  a value that fails decoding or AEAD counts as Failed, never Absent
Locked   the sidecar enters Locked; once the store unlocks, the host calls Unlock(nil): the daemon asks a store
         that is locked or failed again every KeychainSettings.StoreRetryInterval (5 s) and at a request
Failed   as Locked, and alarms; neither Locked nor Failed creates, overwrites or deletes anything; a sealed
         file of the network's subprotocol store (§6.8's push versions and the pins beside them) that fails
         decoding as a client generation starts is Failed too: the generation does not start, the sidecar
         enters Locked or stays Offline with a reason naming the store, and it raises refused once, so a host
         and ur status see why it is not online; a later wake retries, one event and then a wait for a wake,
         never a spin; a file class that rebuilds what is derived there can follow if the review phase finds
         files there safe to rebuild (owner decision 616)
Absent   no sidecar_id recorded in sidecar.json: create U; R_n is created only at network n's first
         enrollment, with no sidecar_id recorded for n
         one recorded: the item is lost; open U by the pass, else Unenrolled (keystore_lost),
         creating nothing until the person acts for a network n: by n's recovery code, or by
         confirming re-enrollment as a new device; that act gives the lost U up and creates a new
         one (below); a lost net/<network_id>/keychain.wrap is the same loss for network n
         and uses the single-network recovery below (QD-1764)
```

**Single-network recovery (QD-1764).** If one network loses its keychain, offer its recovery code first. Before starting over, tell the person that the old device’s data on this phone is lost, that the old device stays listed until revoked and that this phone starts fresh. Only the person’s confirmation in the app or on the terminal may start over. Refuse MCP, a harness ancestor, a healthy keychain, a locked or failed store and a revoked device. A team is one network of several people (5.6), and a start over ends one person's sidecar: refuse any other member than the one sidecar.json names, for the start over and for the enrollment that finishes it (`other_member`). A record that names nobody, an earlier build's, starts over only for the sign-in whose own client is its `parent_client_id`, which it then names; a receipt that names nobody is finished by nobody. The order is the check, the receipt with the member, the move of the files, the record dropped, the new enrollment. Keep the old sealed files out of the live network. A restart sees either the original loss, from which the same person confirms again, or an unenrolled network awaiting that person's new device. When the retained files go is in the next paragraph. A failed attempt cannot expose a candidate’s identity or anchor. Return the old device ID and offer “Revoke the old device” on another device. Starting over never revokes it.

**Taking a start over back (owner decision 1175, and 1245 for two devices with a storage each).** Until the network's log shows the new device admitted, the person can take a start over back, and the old device goes on. This holds in every app and for `ur keychain start-over`. `ur keychain start-over --undo` is the command for it, and its question says until when it works and that it can't be undone after that.

*What is kept, and until when.*
- The lost device's sealed files are moved aside and stay past the login. They go once the log shows the device now in place admitted by an act of the network, except beside a storage of the new device's own (below). If nobody ever admits it, as on an account with one device, they stay.
- On Community a new device starts a log of its own and is in it from the first entry. A device alone in the log it started doesn't count as admitted.
- Each start over keeps its own files. An `unlock.wrap` of a lost key stays as long as files moved aside still need it.
- A logout, or erasing the account here, takes them along like the live ones. A logout while the network still waits for its new device is refused, as before. The refusal says what helps: set this device up again in the network, or take the start over back.

*Taking it back.*
- *Whose act.* The person's own confirmed act, for the member whose device it was, and refused to an agent's program.
- *With what.* That member's recovery code, or the pass that the old keychain had. Wrong ones share one count of tries and change nothing else.
- *What comes back.* The old keys are opened before anything moves. After several start overs it is the one that the person names, else the newest that the code or pass opens.
- *When it refuses.* Once the new device was admitted; if the old device was revoked; on a copied machine; and while the log can't be read to its end. The one exception: where the lost old device itself held the network's store, its log went with it, so nobody was admitted since.
- *While the new device has cloud computers or servers.* It also refuses while the new device keeps a cloud computer's credential, or a log that it started itself names a server or an agents' cloud computer that stands. The old device reads neither that log nor those credentials, so while it is in place none of the person's devices could stop such a computer, and it would go on costing money. The person removes them first. A stopped cloud computer counts too, since its disk still costs money. A browser's page doesn't count, since it ends by itself. What the network's own log names doesn't count either, since the old device reads that log as well. When the device can't tell whether there is such a computer, it refuses too, with a reason of its own (`ErrSidecarStartOverUnchecked`): it couldn't be checked.
- *Two devices with a storage each (owner decision 1245).* On the free plan a new device that no other device of the person can let into the old storage starts its own beside it (§11), so it can hold files, mail, sessions and notes. Taking the start over back loses none of that: the device in place is set aside, with its keys, its storage and its client, as the old one was. Nothing of the two is merged. The person can go back to it the same way, as often as they like. A device set aside has its keys under the key in use, so no code or pass is asked for it, only the person's confirmed act; the same holds for the old one once it came back. A new U takes the kept devices' keys along.
- *When others use the new device's storage.* While another device that wasn't revoked, or another person, is in the log that the new device started, the change is refused (`ErrSidecarStartOverShared`): they count on that storage, which only the device in place serves.
- *What an admission takes.* Only what a lost device left that had no storage of its own. A device with a storage beside the one in place stays until the person removes it, and so does one that they set aside.
- *Removing a kept device.* By its id, for its person's confirmed act: its receipt says so first, so it can't come back, then its keys go, then its storage unless another device here uses the same place, then the receipt. A stop at any step is finished by the next start. The device that a network waits to replace can't be removed. The apps list such a device under Storage and on the first set-up page, and delete it there (owner decisions 1187, 1245 and 1255).
- *In which order.* A new device without a log or a storage of its own goes: its record, then its client at api, then the old record and the old files return. If api doesn't answer, it stays as it was. One that is set aside stops first, since mail can come in until then, and is checked once more. Then one write of `sidecar.json` names the old record again with a receipt of the other one, and the files change places. A stop at any step leaves the one device or the other in place, whole, with the other one kept.
- *Over the daemon* the method is `keychain.start_over.take_back`, with `old_sidecar_id` for one of several kept devices, and the code or the pass where it needs one. `status` lists `kept_devices` for each network, each with what brings it back (`code_opens`, `pass_opens`, or `opens` for the confirmed act alone) and `set_aside`. `take_back_state` says why none of them can come back now, and a refusal carries the same id as its `data.reason`: `take_back_shared`, `take_back_machines`, `take_back_admitted` or `take_back_unchecked`. The daemon's state format is then 3.

**The storage of a device that starts over (owner decision 1245).** On the free plan the lost device may have held the network's storage. As the storage opens, the new device reads the log that it finds there.
- *Another of the person's devices stands in that log,* or the log never began: the new device goes on there.
- *The lost device was the only one:* nobody could ever let the new one in. So it starts a storage of its own beside the old one, and never writes into the old one.
- *The old storage stays* until the person takes the start over back or deletes it by a confirmed act (owner decision 1177). Nothing merges the two by itself. A sign-out counts both and says how many are an old device's.

**Who could let the new device in.** Whether anybody could stands in the log that the lost keys seal, so `ur keychain start-over` asks the person. With nobody to let it in, `ur` gives nothing up and says why and what still works. Where the pass set back then still opens the network, its first question names that way first, and so does `ur doctor`. A desktop app reads it before the person decides, by `keychain.start_over.admission`: what is lost and what still opens it, and who would let the new device in. Lost keys leave no token, so the app sends that of its own device client in the same network, by which the daemon reads the log at api; the daemon keeps and logs none of it. Without an answer from api it says nothing about the new device, and a log that it can't judge whole is “unknown”.

**A lost U, one network at a time (QD-1764).** U opens every network of the instance, so losing it loses each of them, and each comes back by its own act: its recovery code, or a start over by the rules above. The key store is asked again at that moment, and every refusal comes before the first write. The first such act gives the lost U up, in this order, each a durable write: `sidecar.json`'s `lost_unlock_generation` marks every U up to the lost one; the old `unlock.wrap` is kept whole as `unlock-lost/<generation>.wrap`; a new W goes into the key store under a new item; `unlock.wrap` names a new U, of a generation past every one a file here names, with no pass until the person sets one. The act itself follows, so a stop before the mark leaves the old loss, and a stop after it leaves the next unlock to finish the new U by itself and each network, the acted one too, its own loss to act on again. The mark takes nothing away: a network whose `keychain.wrap` still names a U given up reads `keystore_lost`, never damaged, and opens as before, with no press, once the key store has the old item again, or once the person types the pass that U had (`UnlockLostNetworks`, on the pass's count). Its roots then move under the current U. A kept `unlock.wrap` goes, with an item that came back, once no `keychain.wrap` names a U it opens, and the mark with the last one. A rotation passes over a network that waits. A new U that is lost in its turn needs the person again. With no key store (pass only) a lost `unlock.wrap` has no recovery code here: a confirmed start over waits for the pass the person then sets.


| Platform | Wrap of U |
|---|---|
| macOS CLI | The data protection keychain (`AfterFirstUnlockThisDeviceOnly`, group `<team>.network.ur.cli`) via purego, from a Developer ID `ur` bundle (§4.10; D-CORE-12) |
| Apps, extension | The host's `SidecarKeyStore` (§18.5, §18.7) |
| Windows | DPAPI |
| Linux desktop | Secret Service |
| Linux, either | The store that wraps U is chosen once, before anything is wrapped, and noted in `<state>/keystore/store` once the wrap is there: the Secret Service, whose own dialog makes a collection where there is none, and the key file on a host without one, or where there is no collection and no dialog can be shown, as over ssh. At a later start a store that does not answer, has no collection open or is closed is Locked, never Absent. Absent, and with it a loss, comes only from the store that held the wrap, reached and open. A wrap found in the other store puts the note right (owner decisions 1133, 1134) |
| Linux headless | The pass, else a 0600 key file with a warning; on a cloud indexer the key file, which its cloud can read as it can the VM's memory and disks, as the wizard says (owner decision 817) |

**Forwarding's keys (owner decision 197).** An app's VPN component keeps its forwarding key, forwarding reader key, forwarding clients' ClientKey seeds and tokens, and a forwarding root key that seals its posture, compiled state and config cache by this section's file sealing, apart from the sidecar role's, so neither reads the other's (§18.6); its key sets sit in two slots, current and next, a set promoted only when the component's own state shows its Delegation live, beside the floor, the highest pin it committed, below which a restored store is pending (§18.6's setup and posture; DESIGN-DETAILS.md section 4); it generates them only at a setup, and after one a store state other than Present leaves forwarding pending, never resets it, and only its sidecar's own sign-out wipes it:

| VPN component | Forwarding's keys |
|---|---|
| iOS and macOS network extension | The extension's own keychain access group, never the app's `network.ur.sidecar` group or the app-group container, `AfterFirstUnlockThisDeviceOnly` |
| Android VPN service | Seeds sealed under an AndroidKeyStore key of its own alias in the service's `noBackupFilesDir`, unusable before the first unlock, when forwarding stays pending; app work runs the service in a process of its own (§18.15) |
| Windows app service | DPAPI under the service's own account, in its state directory |
| Linux app service | A 0600 file owned by the service's user, in its state directory |

### 5.10 Platform variants, build tags, logging, metrics, memory

| Variant | Build | Host | IPC |
|---|---|---|---|
| CLI darwin | `CGO_ENABLED=0`; keychain file `darwin && !ios && !sdk_mobile_bind` (purego; GOOS=ios satisfies `darwin`; 5.11's fallbacks) | `ur daemon` | socket |
| CLI linux | `CGO_ENABLED=0`; files `linux && !android` (GOOS=android satisfies `linux`) | `ur daemon` | socket |
| CLI windows | `CGO_ENABLED=0` | `ur daemon` | pipe |
| gomobile | sdk's `sdk_mobile_bind`; the `ios_extension` leg links only §18's forwarding role, `sidecar/device` and the root's forwarding files (D-SDK-20; owner decision 197); gomobile type-checks the macOS slices as GOOS=ios with its `macos` tag, on which desktop files also select, and compiles the archive they link as GOOS=darwin (§18.10's tags; owner decisions 493, 554) | app process, which on Community also runs the storage service for the app's island, with the engines sdk's host injects (5.4; owner decision 816); forwarding in the VPN component (§18), which holds no store | none, or the socket for the macOS app's remote mode (§18.5); forwarding's setup over the device RPC (§18.6) |
| wasm | `GOOS=js GOARCH=wasm`, `_js.go` files; the page Worker builds `-tags sidecar_http`, leaving out the root's connect-facing files and linking no connect package, its `Id` the root's own twin of operator-core's (owner decisions 251, 276): 5.4's every-leg types and `SidecarApi` carry its identity, keychain, token path (bind, DPoP refresh, exchange) and approval views (§18.10); from M13a ur.io's page Worker builds `-tags sidecar_page`, with the full connect client, package sdk's view controllers and, on Community, the storage service for its island (§4.4, §18.10; owner decisions 794, 816, 1096) | extension worker, ur.io pages (owner decisions 26, 76) | none |

- **Settings, logs, memory.** `DefaultSidecarSettings()` is the only source of defaults (connect/CODESTYLE.md:144, :151). Logs go through `settings.Log` behind `V(n).Enabled()`, never with secrets, content or peer IPs; `SidecarStats` feeds `ur status --stats`, with no telemetry, and on a search indexer counts remote pages served, refusals by code, CPU seconds and queue waits, with no requester, repo or query label (I-13). The host sets the process limit (`sdk.SetMemoryLimit`; 32 MiB in the iOS app) and the sidecar keeps to `MemoryBudgetByteCount`, §16.10's decoded index state (`Search.MemoryByteCount`) and remote search's working sets and cursors included (≤ 8 MiB a computing search; D-CORE-17), and on Community a held store's in-process state within `Storage.MemoryByteCount` (5.4; owner decision 816).

### 5.11 Alternatives considered

| Option | Pros | Cons | Verdict |
|---|---|---|---|
| Each MCP process embeds a Sidecar | no daemon | N child clients or a fight over the resident; an admission and a wrap per process | rejected |
| The ClientKey signs everything | already attested | reaped with its client; unlabeled | rejected |
| Connect's types in every root file | one `Id`, `Logger` and api client | the page Worker links gVisor: a connect-only js/wasm main is 55.0 MB (§18.10) | rejected (5.4; D-SDK-19) for `Logger` and the api client; the `Id` is operator-core's, composing connect's, on every leg but the page Worker's, which keeps a twin and so links no gVisor (owner decisions 251, 276) |
| Network credential beside the client token, as in sdk's `.auth_state` (sdk/local_state_auth.go:28-37) | admin from the CLI | an admin credential agents can read | rejected |
| Share the device's client in process (X10 option (c)) | no second client | Opportunistic (sdk/device_local_provider.go:258); escapes the admin-refused mark (I-6); no sidecar role in the iOS tunnel (D-SDK-1) | ruled out (owner decision 4; owner directive 2026-11-03) |
| One root key per instance, wrapped to each membership's recovery key | one key | one network's recovery code opens every network's keys (owner decision 23) | rejected (D-CORE-14) |
| macOS: the file-based login keychain, or a cgo leg | no bundle; Apple's C API | deprecating (D-CORE-12); cgo breaks §4.7 | fallbacks if the bundle or purego fails §22.5 |
| The storage service in a process of its own beside `ur daemon` | a crash in it spares the Sidecar | a second unit and IPC to supervise, while the daemon already holds the network's client and listens | rejected (D-CORE-21; owner decision 816) |
| A held store sealed again under R_n at rest | a stolen disk shows none of the store's ids or sizes | the keyless service would need the keychain to serve, and the objects are already ciphertext, showing what evs's servers see of a hosted store | rejected (D-CORE-21) |

### 5.12 Decisions proposed

**D-CORE-1 (proposed).** PLAN.md:14's jwt, client, api and encryption key are the sidecar's own `by_client_jwt`, one `connect.Client` per generation (none in the `sidecar_http` leg), the root's net/http `SidecarApi` plus, outside the `sidecar_http` leg, `BringYourApi`, and its network's keychain root key R_n; files outside `!sidecar_http` use only the root's `Id`, an alias of operator-core's but in the `sidecar_http` leg, where it is a twin with the same methods and encodings (owner decisions 251, 276), and its `Logger`, `MonitorValue` and `CallbackList` (5.4). Each `connect.Client` sets connect's `GateReceiveOnSignedIdentity` (§4.6 C15), so it opens no frame of a session whose signed-identity check is pending or failed. *Why:* PLAN.md:7; an agent-readable network credential is an admin credential; the page Worker runs no connect client, and importing connect links gVisor (5.3), which operator-core's `Id` brings to every leg that aliases it.

**D-CORE-2 (proposed).** `NewSidecar` returns a running Sidecar with its components attached; there is no `Start`. *Why:* connect/CODESTYLE.md:169.

**D-CORE-3 (proposed).** Envelopes go to bounded zero-wait component queues and stream bytes to credit-bounded buffers (5.4). *Why:* handlers must not block (connect/subprotocol.go:77-85); stream bytes cannot be dropped (connect/CODESTYLE.md:123).

**D-CORE-4 (proposed).** One client per sidecar, a child of the device client where an sdk host or pairing provides one, else top-level; agents are labels on it unless they run their own sidecar. *Why:* owner decision 4.

**D-CORE-5 (proposed).** Durable identity is the `sidecar_id` and identity key, admitted by a config-repo `SidecarAdmit` and bound to each client generation, its id and key, by a never-reaped, dual-signed binding. *Why:* clients are reaped and re-parented; operator attestation could add readers.

**D-CORE-6 (proposed).** The identity key signs every statement; agent subkeys sign only sealed provenance, each under an `AgentCert` of at most 30 days inside a body the identity key's double signature covers, ended by a local `AgentRevoke` and by `not_after` (5.5; owner decision 285). *Why:* domain separation; survival across client generations; no agent id on the server (§11.5).

**D-CORE-7 (proposed).** Enrollment uses only one-time or scoped credentials, never a network credential or `urn_` key; the daemon declares no provider egress by default and fails closed without the admin-refused mark, `Pair` requiring both the `strict_exp` and the `admin_refused` claim of a token it did not mint (owner decision 291). *Why:* AUTHZ1, D-TEAM-6, §20.8.

**D-CORE-8 (proposed).** The core reimplements the sdk refresh schedule, and a refused refresh ends the client generation, not the sidecar; only a verified `SidecarRevoke` revokes. *Why:* connect has no refresh, sdk is not importable (§4.6), and a lost client is no revocation.

**D-CORE-9 (proposed).** One daemon per instance hosts a `Sidecar` per network behind uid-checked sockets or a pipe that grant nothing by mode and return no secret but one of a login's, or one signature of its passkey, after the computer's own unlock for it (owner decision 1102). *Why:* one owner of the clients and keychain; owner decisions 23, 84.

**D-CORE-10 (proposed).** A random root key seals local files with XChaCha20-Poly1305, one per network, each wrapped by the instance unlock key, which the OS keystore and the pass wrap, and by only that network's recovery key (D-CORE-14). *Why:* cli/UI.md:82-85; unattended start; owner decisions 23, 62.

**D-CORE-11 (proposed).** Every outward action passes `Sidecar.Authorize` from every entry point, under an approved grant or a §16.6 decision labeled by its evidence, each use reserved before its effect (§16 D-MCP-11). *Why:* any same-user process can drive the CLI or control mode (owner decision 75).

**D-CORE-12 (proposed).** macOS wraps the unlock key in the data protection keychain via purego, from a bundled `ur`. *Why:* §4 forbids cgo; a bare CLI cannot use access groups; TN3137 puts the file-based keychain "on the road to deprecation" (https://developer.apple.com/documentation/technotes/tn3137-on-mac-keychains).

**D-CORE-13 (proposed).** Members' devices alarm as 5.6 states and sign `OwnerConfirm` only through `ur approve` on `/dev/tty` or the app after the safety-number check (5.6's safety row; owner decision 281), never MCP. *Why:* owner decision 126; no rogue admin or stolen recovery code adds a reader, and no stolen device rebinds its member's code, unseen.

**D-CORE-14 (proposed).** Local roots are per network under one instance unlock key. *Why:* owner decision 23's shared unlock must not let one network's recovery code open another's keys.

**D-CORE-15 (proposed).** No store state but `Absent`, with no recorded `sidecar_id`, creates a root key; a lost item asks the person before a new identity, and before the new U that one network's recovery code or start over needs, which leaves every other network's files as they are. *Why:* a lock or a store fault must never reset identity.

**D-CORE-16 (proposed).** The index cache is per-network sealed local state (5.9) on every host: the sealed evs records fetched by sync position, each checked against its entry version's `content_sha256`, plus derived data under the local `search` key, which includes the version table that searches mask their candidates against, never a query, hit or cursor. It deletes at once what an erasure replaces, with its derived data, local-layer and journaled entries and vocabulary words, what a newer ref version drops (a dropped bucket is kept only until the cached all covers its roll-up), and every file of a repo the sidecar stops reading or whose index is turned off. *Why:* an index is a representation of its documents, which D-EVS-26 requires erasure to destroy, every decrypted copy included (§11.12); per-network roots keep networks unlinked (D-CORE-14).

**D-CORE-17 (proposed).** A daemon designated for search answers remote searches (§11.14) within its own budget (5.4's `Remote*` settings): 4 at once beside the 4 local searches and 16 queued for at most 1 s, 30 s of CPU a minute, 2 s and 1,000 verifications a page, 64 cursors, and per-requester rates. It keeps all of every repo it reads within a 16 GiB cache, and persists no query, hit, snippet, cursor or result count, only the owner-bound served record, one row per requester, repo and UTC day with its count and its first and last times, for 30 days and at most `Search.ServedRecordCount` rows (5.9; owner decision 294). *Why:* owner decision 175's phones must not starve local agents' searches (§16.10's targets), I-13 bars queries from every log, and an owner keeps D-MCP-18's view of shared reads without an evs write at search time.

**D-CORE-18 (proposed).** The harness config's `claims` (auto, prompt, off), set per member and per project, defaults to auto in team networks, unless `ServiceSettings.directory.runs` sets the team's default (§7.9), and to off in personal ones. A committed `.ur` may set it and the `project` label its runs announce: a narrower value applies at once, a wider one after one confirmation on /dev/tty or in an app, never through MCP. The value is fixed for each session with its instructions. *Why:* owner decision 170; a committed file must not widen what a member shares.

**D-CORE-19 (proposed).** Devices delete dropped content locally on applying an executed drop (5.9). *Why:* owner decision 173's "the dropped content is gone" covers the customer's own copies that the sidecar manages.

**D-CORE-20 (proposed).** Apart from §7.10's stale revocations, which ride the act that carries them, under its confirmation and, where its signer registered a live presence key, its one presence check (owner decision 187) (a page Worker's admission, or the member's `OwnerConfirm` of an admin-admitted page Worker, `ur approve` on `/dev/tty` included, or answer to that admission's alarm), a member revokes another of its own devices only through 5.4's `PreviewDeviceRevoke` and `RevokeDevice`, §18.5's alarm answers that revoke a named device included, with the `since_n` the alarm fixes: from a device approval-capable for that member and not suspended, never for itself, another member's device or a tagged sidecar; after the person's approval at that device, by presence wherever the member holds a live presence key whose `KeyRegister` this sidecar signed, the plan setting `Presence` from the log, never from the caller, the check's countersignature riding each statement of the act for api, or on Community the store's holder (owner decision 816), and every member device to verify (D-TEAM-32; owner decisions 185, 187), else by the person's confirmation in an app's UI or on `/dev/tty` (D-CORE-13), never on a harness hook's evidence, MCP or an unconfirmed control call; as `lost` or `compromise`, SidecarRevoke's own reasons, the second with §7.9's cascade from `since_n`; on a plan the person reviewed and the device re-derives when it signs, answering `REVOKE_STALE` only if its `PlanId` changed; at k > 1 suspending the target in the same act; with `KeyRevoke` of the keys the target registered only under presence evidence (5.6). *Why:* §5.6 promised an app path that no bound call carried: `Decide` answers only pending items, the core offered only the generic `Sign`, and `Core()` is Go-only; a compromise revocation parks devices and voids bindings, so a thief holding an unlocked device must pass its presence check (owner decision 142), which no caller can skip by omitting it, nor modified software by not running it, since every verifier checks its countersignature (owner decision 185); a plan whose target, reason, since_n, signatures or keys changed is not signed; a lost device must not keep its access while cosigns are due; and the scope keeps one member's device from revoking another's, which stays admin authority (§7.10).

**D-CORE-21 (proposed).** Each Sidecar runs the limits half of `storage` on every host (QD-1887). On Community a host with engines can also run the storage service for one store, the current store when this device holds it, and a second only during a migration (§11.13.1): a `ur daemon` its island or, as the store indexer, the network store; the network's indexer enclave, as the store indexer, only the network store, on a provider volume that outlives its incarnations; an app's or a browser's sidecar role only its own island, never the network store but for that island while it gives it to the store indexer it named (5.4). It serves its own Sidecar in process and others over `evs/store`, listening always for the network store and for an island while it admits a sidecar besides this device or holds a live Delegation that may admit one; that listener holds no busy rule, while each open `evs/store` stream counts as a local request for the idle-exit and auto-lock clocks (5.8, 5.9); the store's files are evs's own ciphertext, never sealed again under R_n (5.9) (owner decision 816). *Why:* the owner chose the indexer running evs and a lone device running it for itself, one code path for hosted and local; a laptop held busy by an idle listener would never lock or exit, while an agent mid-write must not lose its store; a keyless service needs no key to serve, as hosted evs needs none (I-1).

**D-CORE-22 (proposed).** §5.8's `storage.*` control methods back `ur storage` and §18.5's `Storage()` on desktops: status, the migration list and export are plain reads, and the cache cap is set at once; the store cap, import and every migration step act only for a call confirmed on /dev/tty or in an app's UI, never through MCP; a device whose store another holds sends a migration's methods on to the holder, whose daemon moves (owner decision 816). *Why:* a cap refuses the whole network's writes, a move frees its source and a merge signs config records, so none may come from a same-user process unasked (owner decisions 47, 75), while a status read must reach every surface the bar does.

**D-CORE-23 (proposed).** On a store indexer, `uninstall-daemon` first asks for the store's move and refuses until it completes, and `--purge` deletes a store this device holds only after naming its size, offering `ur storage export` and the person's confirmation on /dev/tty (5.8; owner decision 816). *Why:* retiring the `store` designation is a migration (§11.12), and a Community store has no hosted copy, so an uninstall must never be the way a network's data disappears.

**D-CORE-24 (proposed).** 5.4's `Storage` settings default as owner decision 816 set them: a held store unbounded (`CapByteCount` 0) and a cache 2 GiB on app hosts and every js leg and unbounded on daemon hosts, the person's choices persisting per network in 5.9's `storage.state` over them; a held store's in-process state within 64 MiB on daemons and 4 MiB elsewhere; redials every 30 s doubling to 10 min; 4 http streams and one hints stream a device; 1,024 streams at the holder's listener; and a phone's island in its iCloud or Google backup, sealed objects only and its keys kept out, unless the person switches it off. *Why:* the owner's answer took the 2 GiB example for phones and unbounded stores, and answer 16 put a phone's island in its OS backup by default, behind a switch; the stream counts bound a holder's load at a household's scale, and the memory bounds fit §18.4's app budgets.

**D-CORE-25 (proposed).** On Community an island's first device, finding its member with no recovery binding in that island's log, first offers to bind the member's existing code of the network, read from `/dev/tty`, signing the island's `RecoveryBind` and `genesis_sig` with the keys it derives, and makes a new code only where the person has none; a merge keeps the destination's binding (5.9; owner decision 816). *Why:* one code per membership must keep serving a network whose devices start as islands, or a person would hold a code per device of one network, and two codes never merge into one binding; owner decision 23's rule is about networks, which islands of one network do not cross.

**D-CORE-26 (proposed).** A cloud VM's first start reads the wizard's single-use, minutes-long invite from GCE's metadata server or EC2's user data through IMDSv2, enrolls with it, writes its `sidecar_id` and safety number to the serial console and waits unadmitted; the wizard proposes the admission only for the sidecar that console line names, an enclave's only after its evidence verifies; the image runs `ur daemon` unprivileged with `--listen 127.0.0.1` (5.8; owner decision 817). *Why:* the cloud's metadata is readable by every process on the VM and by the account's other principals, so the invite alone must not decide which device the person admits, and the serial console is the one channel the VM writes and only the account's credential reads; loopback binding keeps a later firewall change from exposing the local services.

**D-CORE-27 (proposed).** Island pairing is §5.8's `storage.pairings`, a plain read with its candidates from §9.6's listeners list, and `storage.pair` and `storage.unpair`, the person's confirmed acts, never through MCP, which `ur pair add|rm|ls` and §18.5's `Pairings()` call: `storage.pair` opens pairing on this device and runs §7.9's pairing route, both devices showing 5.6's pairing number, SHA-256 over its label, the network id and the two identity keys in bytewise order, in the safety number's sixty digits, and each device signs its island's admission of the other, for reach alone, only once its own person confirms the numbers match, a mismatch cancelling it on both; a pairing reads paired only once that admission landed in this island's log, waits until then in words, across a restart too, and is taken back in words where the admission was refused or lapsed, on the peer too, which may have recorded its own side: the route's `unfiled` form tells it, again until it answers, and it refuses this device from then on, until its person pairs again or unpairs; `storage.unpair` files this island's `SidecarRevoke{reason: unpaired}`, which the route hands the other so one unpairing ends both directions (5.4's `Paired` and `PairingPending`; owner decision 816's answer 19). *Why:* the owner made the comparison the only trust step, so the number binds both identities and the network and nothing either side could vary, and only a person can compare two screens; the methods sit with the storage methods since pairing exists only for islands, which a store indexer's designation retires.

**D-CORE-28 (proposed).** Every signing key but agent subkeys is one 32-byte seed deriving an Ed25519 and an ML-DSA-65 half (§6.9), so a keychain, an auth key's bundle and a recovery code hold what they held. *Why:* owner decision 821; a found Ed25519 private scalar gives neither the seed nor the other half.

**D-CORE-29 (proposed).** The refusal of a removed device's credential carries the one signed entry that removed it, on the log's own route (§7.10's `refused` row), and the device takes it only as its own removal verified under the state it holds (5.6). *Why:* the entry's effects end the client while its hint is on the way, so a device that lost the race never learned that it was removed, only that it was refused. *Rejected:* a delay before the effects, which leaves a lost device its access; a read of the log up to the removal, which hands a removed device entries it had not read; and api's bare word, which proves nothing (I-4).

### 5.13 Open questions

**Q-CORE-1.** [X10] What client identity does a sidecar run under? **Decided by owner 2026-11-03 (owner decision 4):** its own Required client (D-CORE-4, 5.8), never the device's own client (5.11). *Residual:* none.

**Q-CORE-2.** Cross-cutting. How do standalone and cloud-VM sidecars count? **Decided by owner 2026-11-03 (owner decision 4):** one declaring no egress is exempt from `concurrent_clients` and the 100-client cap and counts against `sidecar_clients` (§20.8, Q-QUOTA-4). **Changed by owner decision 1515 (2026-12-26):** each is a device and counts in `concurrent_clients`; only the 100-client cap still leaves it out. *Residual:* none.

**Q-CORE-3.** Does the daemon run as the user or a service account? **Decided by owner 2026-11-03 (implied by owner decision 59):** the user, everywhere, since agents are inside the device trust boundary (owner decision 47). *Residual:* none.

**Q-CORE-4.** Cross-cutting (§6, §7). Must a sidecar prove possession of its ClientKey? **Closed by peer review 2026-11-04:** (b) in v0: a `strict_exp` bearer adds a DPoP proof (RFC 9449) by its ClientKey on refresh, the token exchange and `POST /network/auth-client` (§7.4), the jti single-use and the key the newest bound one; sdk hosts carry it through `Api.SetDpopSigner`, installed by sdk/sidecar.go, before D-CORE-8's refresher is switched off on any host; (c), proof on transport auth, later, with its residual stated in §7.4. *Residual:* none.

**Q-CORE-5.** Is the recovery code also a member of each group? **Decided by owner 2026-11-03 (owner decision 62):** no; it derives keys for §10.8's recovery wraps (5.9), and an admin re-add restores team repos, not owner-bound ones (owner decision 126). *Residual:* none.

**Q-CORE-6.** Cross-cutting. How does one device join several networks? **Decided by owner 2026-11-03 (owner decision 23):** one daemon hosts a `Sidecar` per network (5.8), sharing the keychain unlock and MCP endpoint but no client, root key or identity key; a team sidecar is top-level there (§20.8). *Residual:* none.

### 5.14 Departures from PLAN.md

None: PLAN.md:14 and :59's git identity hold, and D-CORE-1 reads "encryption key". MCP by `ur mcp` alone is §16's departure from PLAN.md:20 (owner decision 57, as CO-257 changed it).

### 5.15 Interfaces

- **Provides:** the 5.4 API, its alarms, state reasons and `Status()` with `witnessed_at`, open UNVERIFIED pins and the components' status lines; `Authorize` with its effect seam (`SidecarEffect`, `SidecarOutcome`, `RegisterEffectLookup`); 5.8's `events`, `mail.check_send`, `mail.send_result`, `mail.sends` and `mail.send` control methods, 15.10's `mail.on_approval.*` ones, 15.4's `mail.store.*` ones and 15.8's `mail.secret.reveal`, `mail.password.generate`, `mail.password.rotate`, `mail.vault.passkey.create` and `mail.vault.passkey.assert` for a desktop app (owner decisions 1099, 1101 and 1102), the `storage.*` methods with island pairing's `storage.pairings`, `storage.pair` and `storage.unpair` (D-CORE-27), 5.6's pairing number and its `git-hook` mode; its every-leg root types and `SidecarApi`; the identity key, ReaderKey and binding; the client side of admission, owner consent, pairing and recovery; the per-network keychain and its store states; 5.8's local JSON-RPC, `git` mode, `ur directory` methods and `.ur` rules, with `claims` and `project` (D-CORE-18); 5.9's index cache and search state, the served record included, and 5.4's `Search` and `Directory` settings; the search engine's API (5.4); remote serving within D-CORE-17's budget; local deletion of dropped content (D-CORE-19); a member's revocation of its own other devices, through 5.4's `Devices`, `PreviewDeviceRevoke` and `RevokeDevice` under 5.6's rules and `REVOKE_` codes (D-CORE-20), with `ur devices` and `ur devices revoke`; for Community (owner decision 816), the `storage` component and its start and stop (D-CORE-21), `SidecarConnectSettings.StorageEngines`, 5.4's `Storage` settings (D-CORE-24), the `storage` event with `SidecarStorageState`, 5.8's `storage.*` methods and `ur storage` (D-CORE-22), `uninstall-daemon`'s rule for a holder (D-CORE-23), 5.9's `store/<network_id>/` and `storage.state`, and an island's recovery binding by the member's existing code (D-CORE-25); a cloud VM's first boot from its startup metadata, its serial-console line and its loopback-only local services (D-CORE-26; owner decision 817).
- **Consumes:** §6 (id 21842, typed `Signed` and §6.11's `SignedType`, both in `protocol/bridge`, `Hello` and its feature bit 0, `core` push, `SidecarProtocolSettings`, HeadCheck's `witnessed_at` and alarms, §6.11's SEARCH pair); §7 (enrollment, auth keys and their client-only bundle, Delegations, `ur-cli`, token exchange, P0 with its route allowlist and DPoP proof, D-TEAM-14, config records); §8 (`autogroup:sidecar`, `sidecar:<id>`, consent); §10 (ReaderWraps, recovery wraps); §11.7's executed drops and drop states; §11.11; §11.14's search index (files, their entry versions' plaintext hashes, manifests, ERASE and CLOSURE hints, index alarms) and remote rules; §16 (`ur approve`, D-MCP-11's ledger, presence keys, the `Mcp`, `Ingest` and `Record` settings, 16.10's search limits, sync policy and taint rule, 16.11's directory, its signing rules and `claims`); §18 (`TokenSource`, `SidecarKeyStore`, remote mode, `sidecar_http`, 18.4's search modes, caps and working sets, 18.8's search store); §19.10; §20.8; §4 (purego, the bundle, §4.4's build tags); for Community (owner decision 816), §11.13.1's local backend and storage service, §11.11's cache and write queue, §11.12's migration, export and import, §9.9's `evs/store`, §7.9's `IndexerSet.store` and §4.5's engine seam.
- **Subprotocol messages:** `core` push (server → sidecar: a revocation hint, verified against the config (5.6); forced resync; §6). Its body is protocol/core.proto's `CoreHint{kind = 1, sidecar_id = 2, min_secure_version = 3}`, with `CoreHintKind` REVOCATION 1, RESYNC 2, WAKE 3, MIN_SECURE 4 and GATES 5 after UNSPECIFIED 0: `PushHint.kind` is 0x1A01 and `PushHint.hint` the marshalled message, under 256 B. `sidecar_id` is this client's own, set only on REVOCATION, and `min_secure_version` only on MIN_SECURE; an unknown kind or a dropped body is a bare resync, and no field carries authority (5.6).
- **API routes:** existing `POST /network/auth-client` (also the pairing child) and `POST /network/remove-client` (OwnClient; on Community also another sidecar client of the network, carrying the revoking device's Signed `SidecarRevoke`, §7.4's allowlist, §7.10), `GET /auth/refresh` (Client), auth-client and refresh taking a `strict_exp` bearer's DPoP proof (§7.4); refresh gains one error, `restore_required` (5.6, §19.10). New, classified by §7:
  - `POST /sidecar/bind` (Client; also re-registration after a restore, which stays gated on the projection admitting the identity key, except on Community, where api holds no projection; owner decision 816): the request is JSON `{"binding": "<base64 of the wrapper>"}`, 5.4's `SignedSidecarIdentityBinding`, and the reply 200 `{"generation": n}` alone (5.6; owner decision 588). A refusal uses the server's existing coded body, `{"error": "<text>", "code": "<code>"}`: 403 `sidecar_revoked`; 400 `binding_invalid` for a bad signature, a malformed body, or a bearer token whose client differs from the binding's `client_id` or whose network differs from its `network_id`; 409 `generation_conflict` for a later binding that is not the newest plus one or does not carry the row's `identity_public_key`; 403 `other_member` for a later binding whose client is another member's than the newest one's, or tagged where that one is a member's, or the reverse (5.8), by both clients' `network_client_owner` rows, a client whose row is gone or names neither passing; 409 `client_bound` for a second binding of a client, whatever its `sidecar_id`, and for a binding whose `client_public_key` differs from a non-NULL `network_client_owner.client_public_key`. A retry whose wrapper bytes equal the stored row's answers 200 with that generation and writes nothing, which also covers re-registration after a restore; any other bytes for a bound client answer `client_bound`.
  - `GET /sidecar/identity/<sidecar_id>` (Client, for the caller's own network or one with an active §8.11 share): `identity_public_key`, `identity_alg`, `status` and the current binding, never `user_id`, and `bindings`: that sidecar's stored wrappers in base64, newest first, 64 a page, `?before_generation=<g>` for the next.
  - `POST /internal/gate/sidecar-identity-clients` (internal, on §8.9's gate surface, whose prefix the lb refuses from outside, by the gkm and mxedge caller classes' bearers alone, never a client's token, and outside the `/sidecar/` family a `strict_exp` token reaches, §7.4; owner decision 686): `{sidecar_ids}`, at most 1,000, answering each id's current `client_id` and `generation` and omitting unknown or revoked ids; it logs no per-target record. Hosts that keep Postgres off §6.8's hint path, `server/cli/gkm` and mxedge's router among them, call it behind the `Push.HintSidecars` seam, each process keeping a map of at most 65,536 entries with a 5-minute TTL, a miss batching one call and a failed call returning an error the caller counts and passes over, since §6.8's hourly resync covers a lost hint; taskworker, which may read Postgres, resolves from `sidecar_identity_binding`.
  - `GET /sidecar/sync/core` (Client): §6.8's `core` state, JSON `{"version", "min_secure_version", "gates", "revoked", "member_devices"}`, always 200; `member_devices` names at most 16 lasting devices the log does not admit yet, each by its `sidecar_id`, `member_id` and the `invite_id` it asks to join by (7.5): the caller's own member's, and to a team Owner's or Admin's device every member's while `self_admit` is off, and while it is on only one that asks to join by an invite and whose member has no device in the log, which is also named to the devices of the member who made that invite, while they may still invite; it is where to look and no authority, since a person compares the device's safety number before anything is signed; `revoked` is a candidate the client verifies against the config (5.6), and `min_secure_version` an unsigned floor a device applies only as §6.4's live denial, never persisting it (owner decision 295).
  - `GET /sidecar/signing-key/<hex hash>` (Client, own network only, owner decision 821, D-TEAM-44, QD-1735). Look up the 1,984-byte key in the caller's network, hashing identity rows and bindings first, then checking that network's base and statement objects. Only a process-local cache may retain lookup results. Never consult another network, even across an active share. Unknown hashes answer 404. The client checks the returned key against §6.9's requested hash.
  - `GET /sidecar/identity?client_id=<id>` (Client, for the caller's own network or one with an active §8.11 share): `{sidecar_id, identity_public_key, identity_alg, status, tagged, binding}` for that client's binding of any generation, 404 if none, `tagged` the client's tag mark from its owner row, which an island's holder reads at its pairing route, failing closed while api is unreachable, since pairing is online anyway (D-TEAM-42; QD-1560). Verifiers check both signatures and the identity key against their pin, so api stays untrusted. Its callers are a replaying reader, only for a commit whose committer differs from `<client_id>@ur.invalid` taken from that push's own `EvsPush.client_id`, under the signature it already verifies (an equal committer passes with no lookup), which requires the binding's `sidecar_id` to equal the push's `signer_sidecar_id`, `SidecarCommitter` refusing what stays unresolved; §8's selector resolution; and §17's compile, for a subject's client ids. Never the packet path.
- **Tables:** owned by api; migration ≥926; never reaped, but deleted with their network.
  - `sidecar_identity(sidecar_id, network_id, identity_public_key, identity_alg, status, create_time, revoke_time)`;
  - `sidecar_identity_binding(sidecar_id, generation, client_id, client_public_key, signatures, create_time)`, append-only, `client_id` unique across every sidecar and `signatures` the wrapper's bytes verbatim (5.4).
- **Services and config:** no new server service; 5.8's client units, the `.ur` file and the macOS bundle.
- **Assumptions about other sections:** §7.9 and §8.8 define the signers, `self_admit`, the recovery window and its start p, its veto, a late veto's precedence and `recovery_unseen`, the rebind alarm, `RecoveryBind`, `OwnerConfirm`, `SidecarRevoke`'s reasons and compromise cascade from `since_n`, the voids at which 5.6 alarms and 5.9 re-seals, `no_genesis` and the recovery `anchor`, by which a code-only recovered device anchors on its config RecoveryWrap, a void leaving no binding to admit by (owner decision 592); §7.4 the DPoP rule and stage 2's wait for the app and extension releases; §10 delivers every repo's key to member devices and agents, the config's and the directory's by an admission's signer (owner decisions 114, 128, 182, 1598), and parks unconsented devices; §6.6 and §16 define `SidecarProtocolSettings` and the `Mcp`, `Ingest` and `Record` settings, and §16.6 the own-resource filings 5.8 admits from any mode and TS1's refusal (5.4); §7.9's retain row and fold cadence bound the log 5.9 retains, and §18.4 applies them per host; §6.4 and §7.9's anchor define `head_alarm`'s alarms; §18.5 relays 5.4's alarms, `recovery_rebind` (at a void too) and `head_alarm` included, offers admins the veto of a recovery-signed authority statement, and maps its state reasons; §18.10's leg links only 5.4's every-leg files; §11.11 serves the `git` mode; §11.14's entry versions carry each index file's plaintext SHA-256 and a/m marks each roll-up, so 5.9 checks files and keeps a dropped bucket until all covers it; §16.10 binds a `ur` caller to its run by process ancestry (§16.7); §11.7 reports a held drop as done (owner decision 184) and states the reader checks whose failure 5.4 reports as `invalid`; §18.4 keeps its policy overrides, remote mode and notice answers in 5.9's search state; §18.5 binds 5.6's device revocation for apps, its presence check by the host's `SidecarPresenceSigner`, a remote-mode app's over 5.8's two calls, and lets other AdminSet devices cosign a revocation's AuthorityProposal through `Decide`; §16.8's membership entries carry the revocation's approval evidence; §7.10's `stale` row has the member's consented device, at its `OwnerConfirm` of an admin-admitted page Worker or its answer to that admission's alarm, revoke the member's stale Workers its groups show (D-TEAM-29); §7.9's `scoped` row lets the member's consented device revoke its own untagged devices whatever `self_admit` says, its `counted` and `authority` rows count an AdminSet member's existing device as one of the k, never the target, and its cascade adds a confirmation's subject to P only if that confirmation lifted the subject's park or the subject's consent rests on it alone; §8.8's `Suspend` signer row lets the owner of an AdminSet member's device suspend it alone (5.6's sign); §7.9's presence row and §6.9's `Signed.webauthn` define the countersignature 5.6's acts carry, §16.6's countersign row its check with UV, and §18.5's `SignWithPresence` returns its evidence (owner decisions 185, 187); for Community (owner decision 816), §11.13.1 states the local backend's contract, which evs's and gkm's engines run on unchanged, and the store's layout under `<state>/store/<network_id>/`, §11.11 keeps the cache in the sealed mirror and the write queue in the journal, §11.12 says who may drive a migration and which migration routes the holder answers over `evs/store`, §9.9 carries those with evs's, gkm's and the log's routes, §7.9 says how a device joins the network store, which it finds by §9.6's listeners list on `evs/store` for the `network` mark, and how two islands pair, each admitting the other device for reach alone, a designation retiring the pairings, with §9 carrying the pairing's exchange, §18.7's push sender wakes a phone for a holder, and §18.5 binds `Storage()` and `Pairings()`, its `Status` carrying 5.4's `SidecarStorageState`; for a cloud VM (owner decision 817), §7.8's single-use auth key and its bundle carry the anchor and holder 5.8's first boot uses, the wizard (§18.5's `CloudSetup()`) writes the invite under `ur-invite` or as user data and keeps a credential that may read its own VMs' serial console, DESIGN-COMPUTE.md §11 binds an enclave's identity key in its evidence, and §19's images run 5.8's unit.

### 5.16 Risks

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| A same-user agent uses the sidecar's token or keys (owner decision 47) | High | High | the P0, D-TEAM-14, ClientKey proofs, the gate |
| A same-uid process, such as a prompt-injected agent's shell, forges a PermissionRequest hook event (owner decisions 47, 75) | Medium | High | §16.17's row (owner decision 142) |
| The app's `.auth_state` or the extension's `chrome.storage.local` on the same host holds a network `by_jwt` | Medium | Critical | §7.4's stage 2, before the first desktop sidecar, waits for the app (§18.7) and extension releases that stop persisting it (owner decision 45); until then, preview networks only and 5.6's enrollment refusal (D-TRUST-3) |
| A sidecar ships before the P0 | Medium | Critical | fail closed (D-CORE-7) |
| A store loses its item, or a host reports a lock as absence | Medium | High | D-CORE-15: `keystore_lost` and the person's confirmation, never a silent new identity; the pass's wrap of U |
| An approver skips the safety-number comparison | Medium | High | invites and auth keys carry the genesis; every device sees admissions; HeadCheck (§6) |
| A person confirms a Community pairing without comparing the two devices' numbers, so an island admits a device it did not mean to (D-CORE-27) | Low | Medium | the pairing admits for reach alone, never content or its keys; each side must confirm on its own device; `storage.pairings` and the storage screen list every paired device; one `storage.unpair` ends it |
| A paired daemon's parent client is removed or reaped (5.3), ending its child | Medium | Medium | identity and admission survive; `ur login` re-binds (5.8) |
| Losing every device and the code loses data | Low | High | recovery wraps; admin re-add (owner decision 62) |
| A rogue or compromised admin admits a device under a member | Medium | High | §8.18's row (owner decision 126) |
| A thief holding an unlocked device that registered no presence key, or a same-uid process speaking control mode for a remote-mode app whose daemon registered none (owner decision 47), revokes or suspends the member's other devices, as `compromise` parking what they admitted; in a personal network the thief's device is then the member's only AdminSet device and can veto every recovery window (§7.9's Recovery) | Low | High | wherever this sidecar registered a live presence key, as `ur login` and the apps offer (owner decision 142), 5.6's presence check, set from the log so no caller skips it, puts its countersignature on each statement of the act, which api, or on Community the store's holder, and every member device verify, so modified software cannot skip it either (owner decisions 185, 187, 816); with none, the person's confirmation alone, which a same-uid process can forge (disclosed; owner decision 47); every member device sees each revocation; P never holds its signer; a parked device returns by an AdmissionConfirm or OwnerConfirm from outside P, and a revoked one enrolls anew |
| An AdminSet member's lost device stays admitted, and what P would park and void stands, while its revocation's AuthorityProposal waits for another admin's cosign (k > 1; owner decision 110) | Medium | Medium | the proposer's Suspend ends its access within 5 s meanwhile (§8.8); other AdminSet devices cosign by `ur approve <proposal_id>` on `/dev/tty`, or list the proposal in `GetPending` and cosign through `Decide` (§18.5); an admin's remove-client denies at the server at once (§7.10) |
| A stolen recovery code, or the code a stolen device rebinds its member to, with that member's login or the operator's help, reads its wraps at once, whatever the window or a veto, until a compromise rebind or §7.9's cascade voids its binding, and opens keychain backups sealed to it; with `self_admit` on, for a member outside the AdminSet, it also admits a device at once, which reads the member's repos until revoked (owner decisions 112, 126, 127, 149) | Low | High | the member's devices alarm (`recovery_rebind` at the rebind and at its void) and revoke it; `ur keychain recovery-rotate --compromise`, then revoking for compromise and enrolling anew each device whose backups may hold a sealing to it (5.9); no device stores the code |
| An index cache keeps an erased document's postings, or a removed reader keeps a repo's index | Low | Medium | D-CORE-16 deletes on the ERASE or CLOSURE hint, on a ref version that drops a file, on a lost read and when the index is turned off; cursors end (§16 D-MCP-25); copies an agent already took stay (§11.12's residual) |
| Phones' searches starve local agents | Low | Medium | the remote budget (D-CORE-17) |
| A Community store's holder fills its disk, or its cap refuses the network's writes (owner decision 816) | Medium | Medium | the cap refuses only pushes that add payload, so erasures, maintenance and config still pass; `storage` events and "`Storage full on <device>`"; `ur storage cap none` |
| An island on a phone is served only while its app is open, and a browser may clear a page Worker's island (owner decision 816) | High | Medium | each island serves its own device in process; a phone's island rides its OS backup unless switched off (5.9's backup); the storage screen says where the data lives and what the browser may do; a store indexer holds the network's content on an always-on daemon |
| A holder's agent mid-write loses its store when the holder's daemon idles out or locks | Low | Medium | an open `evs/store` stream counts as a local request (D-CORE-21); the agent's write queue keeps its pushes (§11.11) |
| `uninstall-daemon --purge` deletes a store no other holds | Low | High | D-CORE-23's refusal, size and export offer, and confirmation on /dev/tty |
| A cloud VM's invite, in metadata every process on the VM and the account's other principals can read, is spent by someone else first (owner decision 817) | Low | High | single use and minutes long; the wizard proposes the admission only for the sidecar the VM's serial console names, an enclave's only after its evidence verifies (D-CORE-26) |
| An enclave store indexer's provider rolls its volume back, or the enclave stops past its compute grace (owner decision 816) | Low | High | devices' verified heads and pins refuse a lower head with an alarm (§6.4) and their write queues deliver again what they hold (§11.11); before the 72-hour grace ends the bar's wizard offers to move the store and the storage screen counts down (DESIGN-COMPUTE.md §9) |

### 5.17 Phasing

- **v0 (§23 M1-M3)**, after §7's P0 and D-TEAM-14: M1, the daemon on darwin, linux and windows, top-level enrollment (`ur connect --token`, `ur login`), `/sidecar/bind`, refresh with DPoP proofs and `restore_required`, fail-closed, the per-network keychain under U with D-CORE-15's store states, the local API, and 5.4's every-leg root types and `SidecarApi`, which §4.7's `sidecar_http` check holds from M1; M2, config-repo admission and revocation with the key authority, owner consent, alarms, the config repo's wraps, and ReaderKeys (owner decisions 3, 112, 114, 126, 127, 144), the recovery code, its wraps of R_n and its rotation, the `git` mode (§11), and `ur indexer` with 5.8's unit and idle rules (owner decision 150); M3, the gate with D-MCP-11's reserved uses and owner decision 142's tainted-run rule, a member's revocation of its own devices through 5.6's calls and `ur devices`, with their presence check, whose countersignature §7.9's M2 verifier already requires (D-CORE-20; owner decisions 185, 187), and `.ur`, with §16.
- **v0, app hosts (§23 M8):** sdk hosts and desktop pairing (§18.17), with `SidecarApprovals`' device list and revocation (D-SDK-30); forwarding's identity row and key stores in every app's VPN component (5.5, 5.9; owner decision 197).
- **Browser (§18.17):** the HTTPS-only wasm page Worker, built `-tags sidecar_http`, for ur.io/app at M4 and the team console at M6 (owner decisions 26, 76, 820).
- **v1 (§23 M6):** several networks per daemon, with team networks (owner decisions 23, 55); the RFC 8628 device grant; agent subkeys; `.ur`'s `claims` and `project`, the directory's control methods, its group, local state and `Directory` settings, and the `access_request` action and events (owner decisions 170, 171, 182).
- **v1, §23's M10 (owner decision 169):** 5.9's index cache and search state and the `Search` settings, with §16.10's search and 5.4's engine API (owner decision 163); remote serving and the served record with the index cache (owner decision 175); local deletion of dropped content (owner decision 173); the index, search and drop event kinds.
- **Community's storage service (owner decision 816's answer 17):** M2, the daemon's `storage` component for its island, the engine seam, 5.4's `Storage` settings and `storage` event, 5.8's `storage.*` methods and `ur storage`, 5.9's `store/` and `storage.state`, and D-CORE-23's uninstall rule, with §11.13.1's local backend; M5, with §9's sockets, the network store and the component's `evs/store` listener, which also serves an island's other sidecars, a non-holder's dialer, cache and write queue, §9.6's listeners list in the join, and island pairing with 5.8's `storage.pairings`, `storage.pair` and `storage.unpair` and 5.6's pairing number (D-CORE-27; owner decision 816's answers 19 and 23); M8, app hosts holding their islands and their storage settings; M13a, the page Worker's island.
- **The cloud wizard (owner decision 817):** 5.8's first boot on a cloud VM and D-CORE-26's checks at M8, with the apps.
- **Later:** [the extension's Worker](DESIGN-DEFER.md#sdk-extension-worker) and its wasm streams over C4, which ur.io's page Worker takes at M13a (owner decision 794); [transport proof of possession](DESIGN-DEFER.md#core-transport-proof-of-possession) (Q-CORE-4 (c)).
- **Deferred:** DESIGN-DEFER.md holds an entry for each Later item, linked above, and for [this section's v1 set](DESIGN-DEFER.md#core-v1) (owner decision 587).
