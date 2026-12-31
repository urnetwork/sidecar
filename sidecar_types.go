// §5.4's every-leg types: the Sidecar itself, its events, status, outward actions, the identity
// binding and a member's device list. None names a connect type, so §18.10's sidecar_http leg links
// this file (§4.4). The methods on these types land with their milestones: this file fixes the
// shapes other tracks compile against.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// Since when the start under way gets no further (sidecar_starting.go), on every leg since the Sidecar holds it. The
// zero value is ready.
type sidecarStartWatch struct {
	stateLock sync.Mutex
	// moves with each progress it makes
	since    time.Time
	progress uint64
	// when the device was first seen to stand, zero while it doesn't
	stood time.Time
}

// One network's sidecar: its own Required client, durable sidecar_id and identity key (D-CORE-4,
// D-CORE-5). Safe for concurrent use.
//
// §5.4's keychain is the instance's, reached through coreSecrets (keys_keychain.go), so the Sidecar
// keeps no root key of its own. NewSidecar (sidecar_new_connect.go on connect legs) sets what is set
// once, and the run loop (sidecar_core.go) alone starts and ends the client generations.
type Sidecar struct {
	// D-PROTO-25's restricted sessions, on for Community only (rpc_restricted.go)
	restrictedSessions atomic.Bool
	// Held while an approver's answer is filed for its requester, on the legs that file one (record_approval_deliver.go)
	approvalDeliveryLock sync.Mutex
	// The Sidecars of the other networks that the same daemon hosts, whose runs may stand above a caller of this one
	// (record_run_beside.go). The daemon alone writes it.
	hostedBeside atomic.Pointer[[]*Sidecar]
	// Repos of the network's came to the hosted store, which the key upkeep waits on.
	hostedReposCame sidecarCountSignal
	// A value is to be sealed to this device and gkm has no key of its yet, which the key upkeep waits on; and gkm took
	// one, which the seal waits on (DeviceSealer.awaitOwnKey).
	readerKeyAsked sidecarCountSignal
	readerKeyTaken sidecarCountSignal
	host           SidecarHost
	settings       *SidecarSettings
	log            Logger
	// The sidecar's client of api, on every leg, holding its jwt and DPoP signer (api_client.go).
	// Set once at construction.
	sidecarApi *SidecarApi
	// What another company's web server is reached through (newWebTransport), nil on a leg without a client strategy. Set
	// once at construction.
	webTransport http.RoundTripper
	// A member host consumes this network's core rollout across client generations. Guarded by stateLock.
	followCoreGates bool
	// Mirrors lifecycle's state for a caller waiting on a change, and is written only with it.
	state *MonitorValue[SidecarState]
	// The acts that wait for the person's key now (presence_act_signs.go).
	presenceSigns presenceActSigns
	// Under stateLock: the idle time closed the keychain, so the next use opens it, and the client that it ended is not
	// back yet.
	idleLocked bool
	resumes    bool
	// How often this network was locked, whatever locked it (keychainClosed).
	lockCount atomic.Uint64
	// Each names the harness of an open session that this device offers, "" for none: one for each host of such sessions
	// (harness_attached_keychain.go).
	offeredHarnesses CallbackList[func() string]
	// Under stateLock: what each ends as the network ends here for good (onNetworkEnd).
	networkEnds []func()
	// The requests that a take back of a lasting approval waits on in this process (finishStandingEnd).
	standingEnds   sync.Map
	eventCallbacks *CallbackList[func(sidecarQueuedEvent)]
	// ServiceToken's cache, under its own lock (api_service_token.go).
	serviceTokens sidecarServiceTokens
	// The network's DnsClient, its label table and its zone watch.
	dns sidecarDns
	// D-TLS-8's CT watch, where the tls component runs one.
	tlsCt sidecarTlsCt
	// Running totals for `ur status --stats` (sidecar_stats.go).
	stats sidecarStats
	// Raised for each change the run loop must look at that the instance's state does not show: an
	// enrollment, a generation's end, a component added or removed, a close.
	wakes *MonitorValue[uint64]
	// Raised when this device asks to be let in, for the generation that sends the join again
	// (identity_member_invite.go).
	memberAsks *MonitorValue[uint64]
	// Holds one while a join is read, sent and kept, so the page's look and the generation send none twice.
	memberAskTurn chan struct{}
	// What the run loop's last pass acted on (WaitSettled).
	passes *MonitorValue[sidecarPass]
	// The number of the generation running, 0 when none: what a caller waits on for a generation to have
	// ended and been joined.
	runningGenerationNumber *MonitorValue[int64]

	// Set once by NewSidecar. instance holds U and this network's keychain, shared with the
	// instance's other Sidecars; leg is what only the leg runs.
	instance *SidecarInstance
	clock    Clock
	// The member's secret repos whose creation stopped halfway, under its own lock.
	unfinishedSecretRepos unfinishedSecretRepos
	// Held over each write of the approvals mode, which this device's writes take in the order they were made.
	approvalsModeLock gkmFlowLock
	leg               sidecarLeg
	ctx               context.Context
	cancel            context.CancelFunc
	// Closed once the run loop has returned, with every generation joined and every component closed.
	done chan struct{}
	// D-TRUST-3's scan of this host's credential stores (identity_host_stores.go), which a test replaces. mayAsk where
	// a person began what needs it.
	hostStores func(mayAsk bool) []SidecarHostCredentialStore
	// One enrollment at a time, held across its requests, so never stateLock (identity_enroll.go).
	enrollLock sync.Mutex
	// A first child enrollment whose binding api may have recorded though its answer was lost, nil for none. Under
	// enrollLock (identity_enroll_child.go).
	unansweredChild *sidecarUnansweredChild
	// Taken before enrollLock by each short check of the committed enrollment, so two checks wait for one another
	// (lockEnrollCheck).
	enrollCheckLock sync.Mutex
	// One agent subkey change at a time, a mint, a renewal or a revocation, so a revocation is never undone by a
	// mint that read the record before it (identity_agent.go). Never held with stateLock.
	agentSubkeyLock sync.Mutex
	// The HarnessTuneHandler that this device's tuning installed (harness_tune.go).
	harnessTune atomic.Value
	// §16's approval ledger and run store, under their own lock (record_ledger.go).
	records sidecarRecords
	// Pushes the index files the general repos' journals hold (repo_index.go), nil while no host is bound.
	flushRepoIndex atomic.Pointer[func(ctx context.Context) error]
	// The network's verified config state, which admission, acts and alarms read (identity_authority.go).
	authorities sidecarAuthorities
	// When the member's browsers last ran, which §7.10's stale revocations and the device list read (identity_worker_use.go).
	workerUses sidecarWorkerUses
	// The invites' proofs this device verified for the devices it is admitting (identity_first_device.go).
	memberJoins sidecarMemberJoins
	// §5.6's alarm watcher on that state's entries (identity_alarms.go).
	alarms sidecarAlarms
	// What api answered of the names of the devices that wait to be let in, by sidecar id (identity_admission_claims.go).
	admissionNames sync.Map
	// What api answered of the sign-ins that an approval's revoke ends, by sidecar id (identity_revoke_sign_out.go).
	approvalSignOuts sync.Map
	// The same for the lost device that a page of the storage would have removed.
	lostSignOuts sync.Map
	// §7.10's cleanup on admin devices: when its cap was read and the lists a person was shown (identity_cleanup.go).
	cleanups sidecarCleanups
	// §6.4's state Status reads witnessed_at and the UNVERIFIED pins from (sidecar_status.go).
	headCheckStatuses sidecarHeadCheckStatuses
	// What a host that has ur's tunnel shows of it, nothing on a device whose app has it (SetTunnelView in tunnel_view.go).
	tunnelView atomic.Value
	// The search index's share Status shows, as the last ReadIndexShare left it (sidecar_status_index.go).
	indexShares sidecarIndexShares
	// What keeps the open record's entries back, as its writer notes it (record_hold.go), so nothing a record of an
	// earlier enrollment met is shown; nil before the first.
	recordHolds atomic.Pointer[recordHolds]
	// Applies a taint this device's spool took while Locked, for the drain of each record this Sidecar opens
	// (SetSpoolTaintHandler in record_writer_start.go); nil where no hook's host installed one.
	spoolTaintHandler atomic.Pointer[func(id SpoolRecordId, record *SpoolRecord) error]
	// The storage component's device half: its status sources, coalesced events, cached limits and storage.state
	// (storage_status.go, storage_limits.go, storage_state.go).
	storage sidecarStorageDevice
	// §16's ledger and spend check behind Authorize (sidecar_gate.go).
	gates sidecarGates
	// A core hint's revocation claim being checked (identity_revoke_self.go).
	revocationClaims sidecarRevocationClaims
	// The devices api named as bound under this device's member, being checked against the log
	// (identity_waiting_devices.go).
	waitingDevices sidecarWaitingDevices
	// The folders of a phone that its agents may use (given_folder_types.go).
	givenFolders givenFolders
	// keychain.wrap's recovery copy and the binding it is sealed to (keys_recovery_seal.go).
	recovery recoverySealer
	// The device revocation plans previewed here, which RevokeDevice signs (identity_revoke_plan.go).
	revokePlans sidecarRevokePlans
	// The k > 1 revocations this device proposed, watched for their completing cosign (identity_revoke_device.go).
	revokeWatches sidecarRevokeWatches
	// Community's removals at api, retried one loop at a time (identity_remove_api.go).
	apiRemovalRetry sidecarRetryLoop
	// What api said of a restore, and the removals sent again since (identity_remove_again.go).
	removesAgain sidecarRemovesAgain
	// What api was told of who is let in, one round at a time (identity_let_in_api.go).
	letIns sidecarLetIns
	// The statements a post left pending, retried one loop at a time (identity_pending.go).
	pendingStatementRetry sidecarRetryLoop
	// The binding that a start did not finish, tried again by one loop at a time (identity_binding_retry.go).
	pendingBindingRetry sidecarRetryLoop
	// Something waits for enrollLock to be free, to wake the run loop then (wakeOnceEnrollmentIsFree).
	enrollmentAwaited atomic.Bool
	// A code-only recovery's seams and its one-at-a-time lock (identity_recover.go).
	recoveries sidecarRecoveries
	// This device's own statements by the entry api answered, which its log may not show yet (identity_pending.go).
	landed sidecarLandedStatements
	// §5.9's search state, the index cache and §5.4's search seams (sidecar_search.go), made on first use. Held as any,
	// so this file, which the forwarding leg links, names none of their types: that leg runs no search (§18.10).
	search atomic.Value
	// The full mirrors this device keeps by its designation (sidecar_mirrors.go), nil where no host binds them. Held as
	// any, as search is.
	mirrors atomic.Value
	// The daily git-lfs prunes of the repos mounted on this device (sidecar_lfs_prunes.go), nil where no host binds them.
	// Held as any, as search is.
	lfsPrunes atomic.Value
	// Enrolled device's attached folders (§39.5). Other legs do not index host paths.
	fileFolders atomic.Value
	// File editors are held on enrolled devices only.
	fileEditors atomic.Value
	// Forwarding's setup for the app's VPN component, which a host installs (bridge_setup_forward.go). Held as any, as
	// search is: the forwarding leg sets up nothing.
	forwardingSetup atomic.Value
	// The enclaves in the person's own cloud that only this process can still finish (sidecar_unfinished_enclaves.go).
	unfinishedEnclaves sidecarUnfinishedEnclaves
	// Told when a VPN component may lack something of this role's (AddForwardingCallback).
	forwardingCallbacks CallbackList[func()]
	// How often they were told, which a paired app that missed one compares (daemon_bridge_community.go).
	forwardingChangeCount atomic.Uint64
	// The network's config follower, which a host starts (sidecar_config_follower.go). Held as any, as search is: the
	// forwarding-only leg builds none.
	configFollower atomic.Value
	// The log refused what the auth key let this device in with: the key was used up or ended (noteAuthKeyRefused).
	authKeyRefused atomic.Bool
	// The network's shares with other networks (network_shares.go).
	networkShares sidecarNetworkShares
	// The network whose store answered that it has no log: nobody started it (identity_network_start.go).
	networkLogAbsent atomic.Pointer[Id]
	// The SidecarNetworkStart the host heard last.
	networkStartTold atomic.Value
	// The store refused the network the person asked this device to start (NetworkStartRefused).
	networkStartRefusal atomic.Bool
	// The start of a network by this process, whose first recovery code needs no unlock (identity_recovery_first.go).
	firstCode sidecarFirstCode
	// The SidecarOnlyDevice the host heard last (identity_only_device.go).
	onlyDeviceTold atomic.Value
	// What the host heard last of this device's wait to be let in (identity_waiting.go).
	waitingTold atomic.Value
	// The enrolled app or browser host owns one GKM and EVS replica for its identity. Only what opens, replaces or closes
	// the replica holds the lock alone. All that only looks which one stands, or tells its watchers, holds it as a
	// reader, so none is refused for another's sake.
	memberReplicaLock sync.RWMutex
	memberReplica     interface{ Close() }
	// The watchers' signal. Readers of the replica take turns at it by its own lock.
	memberReplicaWakeLock sync.Mutex
	memberReplicaWake     chan struct{}
	// The start under way (sidecar_starting.go).
	startWatch sidecarStartWatch
	// The network's mail (Sidecar.Mail, mail_client.go). Held as any, as search is: the forwarding leg holds no mail.
	mail atomic.Value
	// What an executed drop reaches beside the mirror and the index cache (state_drop_apply.go). Held as any, as search
	// is: the forwarding leg applies no drop.
	drops atomic.Value
	// An app host's approval parts: the approval log installed in place of the record's, and the phone's part
	// (record_approval_app.go). Held as any, as search is: the forwarding leg decides no approval.
	approvalApps atomic.Value
	// What wakes a phone's closed app (sidecar_wake_leases.go). Held as any, as search is.
	wakeLeases atomic.Value
	// DESIGN-COMPUTE §3.3's components, constructed as the Sidecar starts and closed as its run loop ends
	// (compute_sidecar.go). Held as any, as search is: the forwarding and page Worker legs run no compute.
	compute atomic.Value
	// The compute credentials each area registers for this Sidecar's secret matcher (DESIGN-COMPUTE §2.5,
	// compute_custody.go), made on the first registration. Held as any, as search is: the forwarding leg holds no
	// matcher.
	computeCustody atomic.Value

	// Asks the person before a save of what agents follow, nil on an app and ur (harness_save.go).
	savePresence atomic.Pointer[func(ctx context.Context, step *HarnessSaveStep) SidecarPresenceCheck]
	savePress    atomic.Pointer[func(ctx context.Context, step *HarnessSaveStep) error]

	stateLock sync.Mutex
	lifecycle sidecarLifecycle
	// Installed with the private RECORD guard. Close touches only stateLock.
	recordShutdown *sidecarRecordShutdown
	// Optional admission for an app's item-boundary pause. A forwarding host installs none.
	workBoundary sidecarWorkBoundary
	// raised and not yet delivered, oldest first
	eventQueue []sidecarQueuedEvent
	// a goroutine is delivering eventQueue, which every later event joins
	eventDelivering bool
	// The core's namespace of this network's keychain.ur, which holds the identity key, the ClientKey
	// seed and the newest binding (identity_keys.go). Nil until the sidecar knows its network.
	coreSecrets SidecarSecrets
	// Ids, generation and public keys, never a private key. Nil until the keychain holds an identity.
	identity *SidecarIdentity
	// An ephemeral enrollment's close capability, in memory alone (identity_ephemeral_close.go). Empty for none.
	ephemeralClose string
	// this device's own client once api removed it on its signed sign-out (identity_remove_api.go)
	removedClientId *Id
	// A logout holds the client's token itself, no client running, and the run loop starts none until it ended. A start
	// that was under way leaves the token where it fails (identity_logout.go, dropStartToken).
	signingOut bool
	// The network this sidecar is enrolled in: the host store's, or the one Enroll recorded. Nil before.
	networkId *Id
	// The client generation running, which only the run loop starts and ends. Nil when none runs.
	generation *sidecarGeneration
	// The newest generation a confirmed rejection ended. It does not start again: a re-enrollment binds
	// the next one (D-CORE-8).
	endedGeneration int64
	// Why it ended, which outlasts a lock of the keychain (identity_deleted_question.go).
	endedReason sidecarEndedReason
	// the last sign-in's, zero for none (identity_revoke_self.go)
	revokedAnswer sidecarRevokedAnswer
	// How often the connection came back, as the host heard of it (ConnectionReturned).
	connectionReturns *MonitorValue[uint64]
	// The instance state the run loop last acted on, so Failed alarms once each time it is entered.
	instanceState SidecarInstanceState
	// The run loop read this network's keychain since the instance opened, and it failed (SidecarStatus.Opening).
	keychainFailed bool
	// The instance state whose reconcile the run loop has finished, empty while one runs. Behind the instance's own
	// while the loop catches up with a lock or an unlock (awaitUnlockReconciled).
	reconciledInstanceState *MonitorValue[SidecarInstanceState]
	// Closing seals admission. Closed also revokes the enrollment used
	// by an already admitted run to release its session claim.
	closing bool
	closed  bool

	// This device's store tracker, storage join and migration engine (sidecar_store_handle.go, storage_join.go,
	// storage_migrate.go).
	storeTracking   sidecarPart
	storageJoining  sidecarPart
	storageBringing sidecarPart
	migrationEngine sidecarPart
	// what is picked to be brought back (storage_bring_back.go)
	storageBringingBack sidecarPart
	storageCopying      sidecarPart
	// this device's copy of what starts the enclave that holds the network's storage (enclave_store_reopen_kept.go)
	enclaveHolding sidecarPart
	// an agents' enclave's stores on its sponsor's vault (enclave_daemon.go)
	enclaveSponsor sidecarPart
}

// A part of a Sidecar that some legs do not link, so of no type here: its own file makes it at first use. The Sidecar
// holds it and no table of the process does, since a part may lead back to its Sidecar, by a listener or by what the
// host's log and stores hold, and a table would then keep every closed one for the life of the process.
type sidecarPart struct {
	lock  sync.Mutex
	value any
}

// A first child enrollment api may have recorded: what the next try posts again. With no result its mint got no answer,
// and the next try mints with its keys.
type sidecarUnansweredChild struct {
	parentClientId Id
	keys           *sidecarIdentityKeys
	readerKeySeed  []byte
	sidecarId      Id
	result         *SidecarAuthClientResult
	signedBinding  []byte
}

// What an outward action does (I-8), as CanonicalAction.kind carries it (§16.8). Zero is no action,
// and refused, so a value left unset never reads as one.
//
// §5.4 lists these in prose with no numbers, and the numbers here are §5.4's order with §16.7's
// restore appended, as plan-MCP-wire-enum-numbers.md fills them, and then §14.4's TL4 allowance
// (QD-729). record.proto's SidecarActionKind holds the same values, which record_kind_test.go
// checks, and they freeze with it at M3.
type SidecarActionKind uint32

const (
	// Refused wherever a kind is read.
	SidecarActionUnspecified SidecarActionKind = 0
	// A tls/ or smtp/ name published to the internet (§13).
	SidecarActionPublish SidecarActionKind = 1
	// A listener on a tls/ or smtp/ name (§9).
	SidecarActionListen SidecarActionKind = 2
	// A port forward (§17).
	SidecarActionForward SidecarActionKind = 3
	// A subnet route or map (§17).
	SidecarActionExpose SidecarActionKind = 4
	// A change to what this sidecar lets out (§17).
	SidecarActionEgressChange SidecarActionKind = 5
	// An invite into the network (§7).
	SidecarActionInvite SidecarActionKind = 6
	// A share of a repo or a grant (§8, §11).
	SidecarActionShare SidecarActionKind = 7
	// A new mail alias (§15.8).
	SidecarActionAliasCreate SidecarActionKind = 8
	// An alias's deletion (§15.8).
	SidecarActionAliasDelete SidecarActionKind = 9
	// A write to an agent-config file in a shared repo (§16.5).
	SidecarActionAgentConfigWrite SidecarActionKind = 10
	// A delete of one (§16.5).
	SidecarActionAgentConfigDelete SidecarActionKind = 11
	// A user DNS record set (§12).
	SidecarActionDnsSet SidecarActionKind = 12
	// A user DNS record deleted (§12).
	SidecarActionDnsDelete SidecarActionKind = 13
	// Mail to a non-member not yet approved, or to any non-member in a tainted run (§15, §16.5).
	SidecarActionMail SidecarActionKind = 14
	// An access request through the team directory (§16.11; CanonicalAction version 3).
	SidecarActionAccessRequest SidecarActionKind = 15
	// A payment.
	SidecarActionPayment SidecarActionKind = 16
	// A run_restore apply, which puts a run's files back (§16.7).
	SidecarActionRestore SidecarActionKind = 17
	// The allowance to send one recipient domain's mail through an MX that cannot be authenticated, §14.4's TL4,
	// which an active URnetwork edge could read (owner decision 38, QD-729).
	SidecarActionMailTlsUnauthenticated SidecarActionKind = 18
)

// How much an outward action could cost, the larger of policy's and the daemon's classifier's
// (§16.8). Ordered, because an agent may only raise it. Zero is unset and refused, and the numbers
// are plan-MCP-wire-enum-numbers.md's, as SidecarActionKind's are.
type SidecarRisk uint32

const (
	// Refused wherever a risk is read.
	SidecarRiskUnspecified SidecarRisk = 0
	// An approval on its usual channels.
	SidecarRiskNormal SidecarRisk = 1
	// An approval that also carries the member's SSHSIG (§16.6).
	SidecarRiskHigh SidecarRisk = 2
)

// What the person is told of an earlier act (approval_earlier_act.go). The run keeps no text of it, so it is an act of the same kind, and the same act only where
// Same says so.
type ApprovalEarlierAct struct {
	// the device that began it, or may have; the zero Id for the device that asks
	SidecarId Id
	// when it began, the zero time where only the device is known
	Began    time.Time
	Evidence protocol.ApprovalEarlierEvidence
	// it is the request's action to the byte
	Same bool

	// the approval that it was reserved under, the zero Id for none: its use answers a retry of the same action, as ever
	approvalId Id
}

// A yes of the person's that holds for the rest of a session, as an action that asks for one names it to the gate
// (record_approval_session.go): which earlier requests asked for the same.
type ApprovalSessionYes interface {
	// Whether action, which a request of runId asked for, asks for this yes too: of the same session, for the same thing.
	AsksSame(runId Id, action *protocol.CanonicalAction) bool
}

// One outward action on its way through §5.4's gate (I-8).
type SidecarAction struct {
	// Additional local refusal immediately before a fresh use. Never authorizes.
	mayReserve func(Id) bool
	// The same before an effect whose use was reserved earlier runs again. An outcome that stands is answered without it.
	mayRetry func(Id) bool
	// Additional local refusal before a person is asked, for an effect that would refuse whatever they answered. Not
	// consulted where a decision or a use of this action stands already. Never authorizes. Nil asks.
	mayAsk func(context.Context) error
	// When the asker stops waiting, after which its request takes no answer. Only ever shortens the request's life.
	// Zero leaves it.
	notAfter time.Time
	// A typed value from a tainted reader selected this action's destination.
	// Applies only to this action and never grants authority or changes its bytes.
	readerTarget bool
	// An act of the run that may already have been done, and that this one may repeat; set by the run, nil for none. Only a person who
	// is told of it decides (approval_earlier_act.go).
	earlier *ApprovalEarlierAct
	// Only a person decides, though nothing may already have been done (harness_act_mark.go) and though a standing grant or
	// rule covers it (BridgeFileOrigin.AsksPerson): no standing grant, schedule or automatic decision counts. Only ever
	// refuses.
	asksPerson bool
	// The person took back what this very act did before; set by the gate from the effect (SidecarEffectTakenBack), nil for not.
	takenBack *approvalTakenBack
	Kind      SidecarActionKind
	// Built by the daemon, never by an agent. payload_sha256 is SHA-256 of these bytes as stored.
	Canonical []byte
	// max(policy, daemon classifier), which an agent may only raise.
	Risk SidecarRisk
	// A decision binds (approval_id, run_id, agent_id) and authorizes at most uses distinct actions,
	// each once (D-MCP-11).
	RunId   *Id
	AgentId *Id
	// What the action binds on this device alone, built by the daemon as Canonical is: filed as ApprovalRequest's
	// socket_name, local_port, weight and alpn, which approvers render and request_sha256 covers, and no server sees
	// (QD-740, QD-772). A decision spends only on an action whose Detail is its request's. Nil for none.
	Detail *SidecarActionDetail
	// How many distinct actions the agent asks a template's approval to cover (§16.6's multi-use row; QD-1010), filed
	// as ApprovalRequest.uses, which approvers render and sign: 2 or more with a template (Canonical's scope = true, or
	// Template), and 0 or 1, one use, with any other action. Any other pairing is refused (ErrApprovalUses).
	Uses uint32
	// A template Canonical falls inside, of its kind (scope = true), built by the daemon as Canonical is, which the
	// agent asks Uses of in the action's place (owner decision 613: mail_send's uses, NewMailTemplateAction): the gate
	// spends a decision that covers the action as ever, and where none does it files the template's request, not the
	// action's, and answers pending with the template's id, so this action and each later one that falls inside the
	// template spend its uses once a person approves it. Nil for none.
	Template []byte
	// The agent's own words about the action, filed as ApprovalRequest.summary and shown to an approver as
	// untrusted text, never as the action (D-MCP-17). Empty for none.
	Summary string
	// Set for an action that asks for a yes to the rest of its session: the gate files no second request beside one that
	// waits for the same yes, and answers ErrApprovalSessionYes once it is given. Never authorizes. Nil files one each time.
	SessionYes ApprovalSessionYes
	// The component's effect, live and set by the caller, which Authorize runs once its use is reserved, or at
	// once under a standing grant (plan-MCP-effect-seam). The gate refuses an action without one.
	Effect SidecarEffect
	// What the effect came to, set by Authorize when it answers nil. A retry of the same action finds the recorded
	// outcome here without the effect running again, unless that outcome is uncertain (AU4).
	Outcome *SidecarOutcome
}

// What an outward action binds on the requesting device beside its CanonicalAction (§16.8's ApprovalRequest fields
// 14 to 17; QD-740, QD-772): a socket_listen's socket name, the local port a socket_listen, tls_publish,
// bridge_forward or bridge_expose points at, a listen's weight and a publish's ALPNs. The kind table says which of
// them a kind takes.
type SidecarActionDetail struct {
	// A listen's name in its one form, which its action's grant_dst names as a server may see it
	// (SocketListenGrantDst); "" for none.
	SocketName string
	// 0 for none.
	LocalPort uint32
	Weight    int32
	Alpn      []string
}

// Whether two details bind the same values, nil binding none.
func (self *SidecarActionDetail) Equal(other *SidecarActionDetail) bool {
	a, b := SidecarActionDetail{}, SidecarActionDetail{}
	if self != nil {
		a = *self
	}
	if other != nil {
		b = *other
	}
	return a.SocketName == b.SocketName && a.LocalPort == b.LocalPort && a.Weight == b.Weight && slices.Equal(a.Alpn, b.Alpn)
}

// A copy, its slices its own; nil for nil.
func (self *SidecarActionDetail) clone() *SidecarActionDetail {
	if self == nil {
		return nil
	}
	return &SidecarActionDetail{SocketName: self.SocketName, LocalPort: self.LocalPort, Weight: self.Weight, Alpn: slices.Clone(self.Alpn)}
}

// One O tool's effect, which §16.6's spend step 5 runs (plan-MCP-effect-seam). A mail body or a file's bytes are not
// in CanonicalAction, so the effect comes in with the action rather than being rebuilt from it.
type SidecarEffect interface {
	// Runs the effect, idempotent per effectKey: a second run under one key finds the first's effect and answers its
	// reference. The key is empty under a standing grant, which keeps no ledger row. An error wrapping
	// ErrSidecarEffectNotDone proves no effect happened; any other error leaves the use uncertain.
	Run(ctx context.Context, effectKey []byte) (effectRef []byte, err error)
}

// An effect whose store another device may hold (owner decision 816's Community; §16.6's spend step 3): the spend
// refuses it, retryably and before its Reserve, while that holder is unreachable, so no use is reserved for a push
// that could only wait. EvsWriteEffect is one.
type SidecarEffectHolder interface {
	SidecarEffect
	// nil while the effect's store's holder answers, or where the effect needs no other device (a hosted store, this
	// device the holder); else an error an *EvsHolderOfflineError is in, which the refusal carries as it is.
	HolderAway() error
}

// An effect that sets a state which something later can take back (owner decision 1461). The gate answers the same action
// asked again with its finished use only while the effect stands, and asks afresh once it does not, or where that is not
// known. An effect without this is a deed: its finished use answers for as long as the approval is kept.
type SidecarEffectStanding interface {
	SidecarEffect
	// Whether what the finished use of effectKey did, effectRef its reference, still holds: by what this device last knew,
	// and by what it did itself since, though nothing it reads shows that yet. An error says that it is not known.
	Stands(ctx context.Context, effectKey []byte, effectRef []byte) (bool, error)
}

// An effect that a private input of the person's own fills (DESIGN-COMPUTE §37.15). The call that waits for that input
// did nothing yet and is made again with it, so it is asked for once an approval can be spent on the effect and before
// the use is reserved. Asked for in Run, the wait would end the use not_done, which AU4 answers to the call made again,
// and what the person typed would never be sent.
type SidecarAskingEffect interface {
	SidecarEffect
	// Whether something is still to be asked before the effect runs. False once Ask answered nil. effectKey is the key of
	// a use reserved before, as by a call a crash cut short, and nil ahead of the Reserve: false too where the effect may
	// have happened under it, since it then answers what it kept and takes no input.
	Asks(ctx context.Context, effectKey []byte) bool
	// Asks for it, holding none of the gate's locks. An error, that the call waits among them, is the call's own and
	// spends nothing.
	Ask(ctx context.Context) error
}

// An effect whose result a person may end, as bridge_close withdraws an exposure's rule. A use answers a call of the
// same action again with its outcome (AU4) only while what it filed stands: a call after its end is a new act, which
// takes a decision of its own. An exposure is one, and a mail address, whose record may be removed and asked for again;
// a forward's action, sealed afresh once its grant is withdrawn, is another act by its bytes.
type SidecarEndedEffect interface {
	SidecarEffect
	// Whether what a use filed by doneAt, by the reference it answered, has ended since. False where it cannot say.
	Ended(ctx context.Context, effectRef []byte, doneAt time.Time) bool
}

// An effect that is held, at its use, to all that the person's yes rested on. Where some of it changed, nothing is sent
// and the use ends not_done, which AU4 would answer to every later call of the same action. Such a call is a new act
// instead, which takes a card and a decision of its own (DESIGN-COMPUTE §7.8). The use itself stays spent.
type SidecarReaskedEffect interface {
	SidecarEffect
	// Whether the same action may be asked for again after a use of it that ended not_done.
	AsksAgain() bool
}

// An effect whose yes rests on more than its action's bytes name. What that was when the card was made is kept beside
// the request, and each use of the yes is held to it, also one by a later call of the same action or after a restart,
// whose own effect has read what holds by then (DESIGN-COMPUTE §7.8).
type SidecarRestingEffect interface {
	SidecarEffect
	// What a card made now would rest on.
	RestsOn() []byte
	// Holds the effect, before it runs, to what the card of the yes it spends rested on. Nil is a card that kept nothing.
	HeldTo(rests []byte)
}

// What a card for effect made now rests on, nil for an effect that names nothing.
func approvalRests(effect SidecarEffect) []byte {
	if resting, ok := effect.(SidecarRestingEffect); ok {
		return resting.RestsOn()
	}
	return nil
}

// When the person took an act back, the zero time where that isn't known (record_gate_taken_back.go).
type approvalTakenBack struct {
	at time.Time
}

// An effect whose very act the person may have taken back once it was done (owner decision 1562). The gate lets it be done
// again only by a yes that the person gave to this act alone since: no standing grant, schedule or automatic decision, no
// template and no older approval counts.
type SidecarEffectTakenBack interface {
	SidecarEffect
	// Whether the person took it back with nothing done since, or that isn't known, and when; the zero time where that isn't
	// known. Never for the person's own press.
	TakenBack(ctx context.Context) (bool, time.Time)
}

// The signed fields a run needs for the note on an immediate device
// decision. A receipt grants no authority and never crosses a transport.
type approvalAutoReceipt struct {
	approvalId Id
	reason     uint32
	score      uint32
}

// What a use's effect came to (§16.6's Outcome).
type SidecarOutcome struct {
	// done, not_done or uncertain.
	State ApprovalOutcomeState
	// The component's reference to what it did, opaque to the gate. Empty unless done.
	EffectRef []byte
	// The reserved use that returned this outcome, supplied in memory by the gate. A component can recover a
	// receipt under this key when an older ledger entry recorded an incomplete reference.
	effectKey []byte
	// Only the caller making the first use announces the device decision.
	automatic *approvalAutoReceipt
	// The effect's error in this call; nil on a retry that found a recorded outcome. Never stored.
	Err error
	// When the ledger recorded this outcome, where the call was answered from it: nothing was done now. Zero where the
	// effect ran for this call.
	RecordedTime time.Time
}

// When what a done outcome names was done, where that was before this call, which then did nothing: what a tool's
// answer says, so nobody is told that it was done now.
func (self *SidecarOutcome) DoneBefore() (time.Time, bool) {
	if self == nil || self.State != ApprovalOutcomeDone || self.RecordedTime.IsZero() {
		return time.Time{}, false
	}
	return self.RecordedTime, true
}

// A time as an answer to a model or a program names it.
func approvalRecordedTimeText(at time.Time) string {
	return at.UTC().Format(time.RFC3339)
}

// A kind's Lookup (§16.6's spend step 5): from the stored action and its effect key alone, so a restart reconciles a
// reserved use with no caller alive, whether the effect happened. done and not_done are the component's proof;
// uncertain, or an error, leaves the use uncertain.
type SidecarEffectLookup func(ctx context.Context, canonical []byte, effectKey []byte) (*SidecarOutcome, error)

// An effect's error proving no effect happened, which records the use's Outcome not_done; the use stays consumed.
// A server gate's refusal proves that only at an action's first presentation (§16.6's spend step 5).
var ErrSidecarEffectNotDone = errors.New("the effect did not happen")

// What Authorize answers while an action waits for a person's decision.
type ApprovalPendingError struct {
	// The request the decision will name, which a person sees in `ur approve`.
	ApprovalId Id
	// The request is another action's of the same session, which waits for the yes that this one needs too
	// (SidecarAction.SessionYes): its decision spends nothing here, and the action is presented again after it.
	Shared bool
}

// Names the request and nothing of the action.
func (self *ApprovalPendingError) Error() string {
	return fmt.Sprintf("approval %s is pending", self.ApprovalId)
}

// What a SidecarEvent reports. Other tracks add their kinds beside the ones here (DNS's dns_alarm,
// bridge's bridge_alarm), so a host passes along a kind it does not know.
type SidecarEventKind string

const (
	// The state or its reason changed.
	SidecarEventState SidecarEventKind = "state"
	// An action or an admission waits for a person's decision (§5.4, §5.6).
	SidecarEventApprovalPending SidecarEventKind = "approval_pending"
	// A leaf or wrapped reader joined a §10 group.
	SidecarEventMemberAdded SidecarEventKind = "member_added"
	// One left.
	SidecarEventMemberRemoved SidecarEventKind = "member_removed"
	// A peer's key changed.
	SidecarEventKeyChanged SidecarEventKind = "key_changed"
	// This device's log holds a new or a revoked approval key (§16.6): what is shown of the keys, and what a card can be
	// decided with, is read again.
	SidecarEventPresenceKeys SidecarEventKind = "presence_keys"
	// Something this sidecar relies on refused or failed its checks, and no finer kind says so.
	SidecarEventRefused SidecarEventKind = "refused"
	// An admission under this member that none of its devices signed (§5.6).
	SidecarEventAdmissionAlarm SidecarEventKind = "admission_alarm"
	// A RecoveryRebind this device did not sign, or a binding §7.9's cascade voids (§5.6).
	SidecarEventRecoveryRebind SidecarEventKind = "recovery_rebind"
	// A recovery-signed statement is pending (§5.6).
	SidecarEventRecoveryWindow SidecarEventKind = "recovery_window"
	// A recovery activated too soon for this device to have seen it (§5.6).
	SidecarEventRecoveryUnseen SidecarEventKind = "recovery_unseen"
	// On admin devices, from 90% of config_admissions' cap, with §7.10's cleanup list.
	SidecarEventAdmissionsNearCap SidecarEventKind = "admissions_near_cap"
	// One of §6.4's alarms or §6.8's rollback, named by HeadAlarm.
	SidecarEventHeadAlarm SidecarEventKind = "head_alarm"
	// On member devices, K_sock has been due to rotate for 24 h and no config writer's device has (§9.4).
	SidecarEventSocketKeyOverdue SidecarEventKind = "socket_key_overdue"
	// An index entry disagrees with its document (§11.14).
	SidecarEventIndexMismatch SidecarEventKind = "index_mismatch"
	// An index file failed its format (§11.14).
	SidecarEventIndexMalformed SidecarEventKind = "index_malformed"
	// An indexer's hit that its text disproves, or a local hit it omitted (§11.14).
	SidecarEventSearchAlarm SidecarEventKind = "search_alarm"
	// A drop's state changed (§11.7).
	SidecarEventHistoryDrop SidecarEventKind = "history_drop"
	// An approver's pending directory request (§16.11).
	SidecarEventAccessRequest SidecarEventKind = "access_request"
	// The requester's, with its outcome (§16.11).
	SidecarEventAccessDecided SidecarEventKind = "access_decided"
	// A repo owner's revocation still waiting for the directory's erasure runner past 24 h, then
	// done (§16.11).
	SidecarEventDirectoryErasure SidecarEventKind = "directory_erasure"
	// An erasure this device runs or may finish changed state (§11.12).
	SidecarEventErasure SidecarEventKind = "erasure"
	// An internet send's outcome for a recipient domain changed (§14.5).
	SidecarEventMailSend SidecarEventKind = "mail_send"
	// Mail DNS status changed. The event carries neither a domain nor a key.
	SidecarEventMailRecords SidecarEventKind = "mail_records"
	// A local git ref the sync engine could not move, its commits kept under the conflict ref Path names
	// (§11.11's restart row; plan-EVS1-evs-events).
	SidecarEventEvsConflict SidecarEventKind = "evs_conflict"
	// An evs read or replay failed a check, named by EvsAlarm (plan-EVS1-evs-events). A head not extending a pin is
	// head_alarm's fork instead.
	SidecarEventEvsAlarm SidecarEventKind = "evs_alarm"
	// A head reader re-pinned past §11.9's catch-up budget: VerifiedSince is the re-pin's time
	// (g0-recheck-0-head-reader-read-paths#3).
	SidecarEventEvsGap SidecarEventKind = "evs_gap"
	// A store on this host holds a readable network credential (D-TRUST-3; plan-CORE-host-store-refusal #3),
	// raised by an enrolled sidecar at each start and each SyncRefetchInterval. It names no path or value: `ur
	// status` names the store's kind.
	SidecarEventCredentialStore SidecarEventKind = "credential_store"
	// The record found what it alarms on, named by RecordAlarm, in the log RepoId, from the writer or signer
	// SidecarId where one is known (plan-RECORD-alarm-kinds). A storage failure is evs_alarm's, and a head not
	// extending a pin head_alarm's.
	SidecarEventRecordAlarm SidecarEventKind = "record_alarm"
	// The bridge found what it alarms on, named by BridgeAlarm (plan-BRIDGE-small-readings #17, DESIGN-DETAILS
	// 12.2.2): the sidecar it concerns in SidecarId where one is named, never a prefix, an address or a name (I-13).
	SidecarEventBridgeAlarm SidecarEventKind = "bridge_alarm"
	// Where the network's content lives, as this device sees it, changed (§5.4's Storage; owner decision 816): Storage
	// carries the new SidecarStorageState. Coalesced, and a change of Queued alone at most once a
	// Storage.Device.StatusEventInterval (storage_status.go).
	SidecarEventStorage SidecarEventKind = "storage"
	// SidecarStatus.DeviceLimit is another now.
	SidecarEventDeviceLimit SidecarEventKind = "device_limit"
	// This device took a newer compute policy (DESIGN-COMPUTE §5.4): what is shown of its disclosures, and a waiting
	// request that one of them opens, is read again. No component raises it on a leg that holds no policy.
	SidecarEventComputePolicyChanged SidecarEventKind = "compute_policy_changed"
)

// The zone watch's alarm (D-TRUST-9; DNS-M5-22): a record the device did not request, or resolvers that disagree.
const SidecarEventDnsAlarm SidecarEventKind = "dns_alarm"

// A reader found a receiver or a record it alarms on (reading 8, reading 15; QD-534): SidecarId the receiver or the
// record's signer, RepoId the repo, MailReceiverAlarm why.
const SidecarEventMailReceiverAlarm SidecarEventKind = "mail_receiver_alarm"

// Why a mail_receiver_alarm fired.
type SidecarMailReceiverAlarm string

const (
	// Internet mail a receiver that is none of the network's mail indexers took, under team_mail: indexers.
	SidecarMailReceiverAlarmUndesignated SidecarMailReceiverAlarm = "undesignated"
	// A member scope's deposit from a receiver that is no consented device of the scope's member.
	SidecarMailReceiverAlarmScope SidecarMailReceiverAlarm = "scope"
	// A deposit ingest passed over or wrote as evidence unavailable: a wrong signer, evidence of another message, a
	// depositor with no right there (MailIngestAlarm).
	SidecarMailReceiverAlarmDeposit SidecarMailReceiverAlarm = "deposit"
	// A mailcfg version a reader passed over: a creator that is not the push's signer, a signer that may not change
	// the record (MailConfigAlarm; reading 15).
	SidecarMailReceiverAlarmRecord SidecarMailReceiverAlarm = "record"
	// On Community, more than one device of the network listed on smtp/25/mx (§15.4's one receiver, D-MAIL-17): raised
	// by a serving receiver at its re-list and by a reader, once for each other device listed, SidecarId naming it.
	SidecarMailReceiverAlarmListed SidecarMailReceiverAlarm = "listed"
	// On Community, internet mail a sidecar other than its store's holder received (D-MAIL-17): SidecarId the receiver
	// that deposited it.
	SidecarMailReceiverAlarmNotHolder SidecarMailReceiverAlarm = "not_holder"
)

// Why a dns_alarm fired.
type SidecarDnsAlarm string

const (
	// The two resolvers answered one name and type differently, twice.
	SidecarDnsAlarmSplit SidecarDnsAlarm = "split"
	// The resolvers agree on records this device did not request.
	SidecarDnsAlarmUnrequested SidecarDnsAlarm = "unrequested"
	// The resolvers agree on records GET /dns/zone does not show.
	SidecarDnsAlarmZoneMismatch SidecarDnsAlarm = "zone_mismatch"
)

// The network's DnsClient, which holds the label table it feeds (Sidecar.NetworkLabels), and the zone watch the daemon
// attached (dns_client.go, dns_watch.go), which the legs other than ios_extension build, held through interfaces they
// meet so every leg compiles the Sidecar.
type sidecarDns struct {
	// One opening of the label table at a time, held across its store read, so never stateLock.
	labelsLock sync.Mutex

	stateLock sync.Mutex
	client    sidecarDnsClient
	watch     sidecarZoneWatch

	// told when the network's name zones may read differently (dns_label_zone_row.go's AddNameZonesCallback)
	nameZonesCallbacks CallbackList[func()]
}

// What the Sidecar holds a DnsClient as.
type sidecarDnsClient interface {
	isSidecarDnsClient()
}

// What the Sidecar holds a zone watch as: whether its last pass found a resolver failing.
type sidecarZoneWatch interface {
	Degraded() bool
}

// The attached zone watch's "zone watch degraded", false with none attached.
func (self *sidecarDns) zoneWatchDegraded() bool {
	self.stateLock.Lock()
	watch := self.watch
	self.stateLock.Unlock()
	return watch != nil && watch.Degraded()
}

// D-TLS-8's CT watch found a logged certificate it cannot read back to a device of this network (tls_ct.go).
const SidecarEventCtAlarm SidecarEventKind = "ct_alarm"

// Why a ct_alarm fired.
type SidecarCtAlarm string

const (
	// No row's attestation verifies for the certificate's key and names.
	SidecarCtAlarmUnattested SidecarCtAlarm = "unattested"
	// Every identity that attests it was first pinned under 24 hours before it was issued.
	SidecarCtAlarmRecentIdentity SidecarCtAlarm = "recent_identity"
)

// The CT watch the tls component attached, held through an interface so every leg compiles the Sidecar.
type sidecarTlsCt struct {
	stateLock sync.Mutex
	watch     sidecarCtWatch
}

// What the Sidecar holds a CT watch as: whether its last pass was degraded.
type sidecarCtWatch interface {
	Degraded() bool
}

// The attached CT watch's "CT watch degraded", false with none attached.
func (self *sidecarTlsCt) degraded() bool {
	self.stateLock.Lock()
	watch := self.watch
	self.stateLock.Unlock()
	return watch != nil && watch.Degraded()
}

// Why a bridge_alarm fired: QD-557's five, DESIGN-DETAILS 12.7's three, this build's map_refused and §17.4's
// shared_block.
type SidecarBridgeAlarm string

const (
	// A block that collides with what the host's physical path needs, or a route prefix that collides with the
	// table's own block entries (§17.4).
	SidecarBridgeAlarmBlockConflict SidecarBridgeAlarm = "block_conflict"
	// A share's ShareKey holder left Y's AdminSet or was revoked (§17.9).
	SidecarBridgeAlarmShareHolderRemoved SidecarBridgeAlarm = "share_holder_removed"
	// A client id a host refused names another sidecar or none (§17.9's verify).
	SidecarBridgeAlarmPrincipalMismatch SidecarBridgeAlarm = "principal_mismatch"
	// A ledger file or a sealed body that does not verify: the state in force stands (§17.8).
	SidecarBridgeAlarmStateUnverified SidecarBridgeAlarm = "state_unverified"
	// A head's BridgeBlock a reader refuses: it keeps the previous block (D-BRIDGE-16).
	SidecarBridgeAlarmBlockRefused SidecarBridgeAlarm = "block_refused"
	// The unfolded statements' opened bodies passed BridgeLedgerSettings.UnfoldedBodyMaxByteCount: the state stands.
	SidecarBridgeAlarmLedgerOverBudget SidecarBridgeAlarm = "ledger_over_budget"
	// A share's table hashes to other than its pin, or holds another version (DESIGN-DETAILS 12.2.7).
	SidecarBridgeAlarmShareTableMismatch SidecarBridgeAlarm = "share_table_mismatch"
	// A start's catch-up waited past BridgeComponentSettings.CatchUpAlarmTimeout for the config's follow to reach the
	// posture's pin (DESIGN-DETAILS 12.2.5).
	SidecarBridgeAlarmCatchUpWaiting SidecarBridgeAlarm = "catch_up_waiting"
	// A map onto a block address or one of the daemon's listeners, which the compile voids (§17.6, D-BRIDGE-19).
	SidecarBridgeAlarmMapRefused SidecarBridgeAlarm = "map_refused"
	// Another network this device joined first holds the same block, so the device routes it to that network alone
	// until an admin of either cycles one (§17.4's uniqueness row; BRIDGE-M6-06).
	SidecarBridgeAlarmSharedBlock SidecarBridgeAlarm = "shared_block"
)

// Why a record_alarm fired (plan-RECORD-alarm-kinds): a closed set of 14.
type SidecarRecordAlarm string

const (
	// A writer's chain skips seqs: at once from a writer with no deposit ref on the log, past ChainGapTimeout from one
	// that deposits (RECORD.md section 5.5's chain step).
	SidecarRecordAlarmChainGap SidecarRecordAlarm = "chain_gap"
	// Two entries at one seq of a writer's chain, or a stream wound back below what this device read.
	SidecarRecordAlarmChainFork SidecarRecordAlarm = "chain_fork"
	// An entry that fails a check: RECORD.md section 5.4's steps 1 to 4, section 5.5's steps 1 to 3, 5 and 6.
	SidecarRecordAlarmBadEntry SidecarRecordAlarm = "bad_entry"
	// A receipt-only depositor's entry of another kind (section 5.4's class step).
	SidecarRecordAlarmDepositorKind SidecarRecordAlarm = "depositor_kind"
	// A depositor's deposits stand, nothing of them lost: this device no longer holds the state they were made at, so
	// it cannot say whether they were allowed (section 5.4's right step).
	SidecarRecordAlarmDepositUnjudged SidecarRecordAlarm = "deposit_unjudged"
	// A BASE or ERASE taking an entry before keep_days, or a class 7 entry.
	SidecarRecordAlarmEarlyRemoval SidecarRecordAlarm = "early_removal"
	SidecarRecordAlarmPathRule     SidecarRecordAlarm = "path_rule"
	// A device admitted without the author's consent, which only deposits (§16.8).
	SidecarRecordAlarmParkedWriter SidecarRecordAlarm = "parked_writer"
	// A body past section 6.4's caps.
	SidecarRecordAlarmOverCap SidecarRecordAlarm = "over_cap"
	// §16.11's limits row.
	SidecarRecordAlarmOverLimit SidecarRecordAlarm = "over_limit"
	// plan-RECORD-small-readings#2.
	SidecarRecordAlarmIdReuse SidecarRecordAlarm = "id_reuse"
	// An ERASE, CUT or CLOSURE from another signer, or an erasure_request that fails its check.
	SidecarRecordAlarmBadErasure  SidecarRecordAlarm = "bad_erasure"
	SidecarRecordAlarmBadDecision SidecarRecordAlarm = "bad_decision"
	// RECORD.md section 10.2.
	SidecarRecordAlarmLogCheck SidecarRecordAlarm = "log_check"
	// Shown as a notice.
	SidecarRecordAlarmModeration SidecarRecordAlarm = "moderation"
)

// Why an evs_alarm fired (plan-EVS1-evs-events): a closed set.
type SidecarEvsAlarm string

const (
	// A path's newest version whose content evs does not serve (§11.7, §11.9's collected row).
	SidecarEvsAlarmMissingSegment SidecarEvsAlarm = "missing_segment"
	// A failed entry hash, AEAD, oid or statement.
	SidecarEvsAlarmTamper SidecarEvsAlarm = "tamper"
	// A version off §11.7's rule: a creation not at max(b, m) + 1, a write not at its base + 1.
	SidecarEvsAlarmVersionRule SidecarEvsAlarm = "version_rule"
	// A writer an hour past a path epoch's due_by_ms (§11.6).
	SidecarEvsAlarmEpochOverdue SidecarEvsAlarm = "epoch_overdue"
	// From M6: a stream push off its prefix rule (§16.11), and a change a repo's prefix write rules do not allow its
	// signer (DESIGN-DETAILS 16.2.10), which carries a SidecarEvsAlarmDetail.
	SidecarEvsAlarmPrefixRule SidecarEvsAlarm = "prefix_rule"
)

// What an evs_alarm of reason prefix_rule stands for (DESIGN-DETAILS 16.2.10): a closed set.
type SidecarEvsAlarmDetail string

const (
	// A change of a file-mode ref this device does not follow: its signer's rules do not allow its path.
	SidecarEvsAlarmDetailIgnored SidecarEvsAlarmDetail = "ignored"
	// A git-mode push the mounts refused whole, its ref stopped at the version before (16.2.6).
	SidecarEvsAlarmDetailRefused SidecarEvsAlarmDetail = "refused"
	// A rule set that is void, the set below it staying in force; raised once a set a device, with the row's signer
	// and position in place of a push.
	SidecarEvsAlarmDetailSetVoid SidecarEvsAlarmDetail = "set_void"
	// A rule set of a later release, which this device cannot read: once a set a device, as set_void.
	SidecarEvsAlarmDetailSetNewer SidecarEvsAlarmDetail = "set_newer"
	// More ignored versions over a path than a read walks back under.
	SidecarEvsAlarmDetailDepth SidecarEvsAlarmDetail = "depth"
	// The effective version is gone from evs and this device holds no copy.
	SidecarEvsAlarmDetailUnavailable SidecarEvsAlarmDetail = "unavailable"
)

// A drop's state as a device reports it (§11.7).
type SidecarDropState string

const (
	SidecarDropPending   SidecarDropState = "pending"
	SidecarDropCancelled SidecarDropState = "cancelled"
	SidecarDropExecuting SidecarDropState = "executing"
	// A held drop reads done too (owner decision 184).
	SidecarDropDone    SidecarDropState = "done"
	SidecarDropRefused SidecarDropState = "refused"
	// It failed this device's checks (§11.7).
	SidecarDropInvalid SidecarDropState = "invalid"
)

// Why a search_alarm fired (§11.14).
type SidecarSearchAlarm string

const (
	// An opened hit's text disproves it.
	SidecarSearchAlarmMismatch SidecarSearchAlarm = "mismatch"
	// A local confirmed hit that no page of the checked span returned.
	SidecarSearchAlarmOmission SidecarSearchAlarm = "omission"
)

// Which alarm a head_alarm carries: one of §6.4's four, or a rollback of the log or of a push topic (§6.4, §6.8; owner
// decision 300).
type SidecarHeadAlarm string

const (
	// Two pins that disagree (§6.4), a head evs serves that does not extend this device's pin among them.
	SidecarHeadAlarmFork SidecarHeadAlarm = "fork"
	// A peer holds proof that its entries are being withheld (§6.4).
	SidecarHeadAlarmWithheld   SidecarHeadAlarm = "withheld"
	SidecarHeadAlarmUnverified SidecarHeadAlarm = "unverified"
	// 24 h without a consistent witness, or 1 h for a revocation this device signed.
	SidecarHeadAlarmUnwitnessed SidecarHeadAlarm = "unwitnessed"
	// A versions page (GET /sidecar/sync/versions) presented a durable topic (team, dns, gkm:<group_id>) below the
	// version this client holds: api lowered a version, where fork is two pins that disagree (§6.8; owner decision 300,
	// QD-928). A resident's or a poll's reset showing one lower raises nothing and sends the client to versions, whose
	// page judges it (QD-1044). SidecarId is nil and Evidence the two TopicVersions as protobuf bytes, the held one
	// first, then the offered one. The push client's Consistent() is false until the topic's owner reconciles it, as
	// for every head alarm. The config follower raises it too, for an authorization log whose holder names a tip below
	// this device's pin (§7.9's restore row; ConfigClient.checkRollback): Evidence is then the two AuthPins, this
	// device's first, then the holder's.
	SidecarHeadAlarmRollback SidecarHeadAlarm = "rollback"
)

// What AddEventCallback, `ur status` and the sdk listener see (§18.5). Each field's comment says
// which kinds fill it. Never log a Path, which is local to this device (I-13).
type SidecarEvent struct {
	Kind SidecarEventKind
	// The client generation it comes from, as §18.5's State block has every event name. A callback
	// of an older generation is dropped (D-SDK-14). Zero is an event no client raised, such as a
	// config alarm, which emitEvent stamps with the current generation.
	Generation int64
	// state: the state moved to; refused: offline, for a generation whose subprotocol store failed as it started.
	State SidecarState
	// state: §18.5's GetStateReason; refused: subprotocol_store_failed beside that State (§5.9's Failed; owner
	// decision 616).
	Reason SidecarStateReason
	// state: SidecarStatus.IdleLocked.
	IdleLocked bool
	// Membership kinds: the §10 group.
	GroupId *Id
	// Membership kinds: the leaf or wrapped reader; admission_alarm: the admitted sidecar;
	// recovery_rebind: its signer; recovery_unseen: the recovered device; head_alarm: the peer, none for
	// rollback, or the device that signed a base this one refused; index alarms and history_drop: the signer;
	// search_alarm: the indexer; evs_alarm: the signer of what failed, where one is known; record_alarm: the writer or
	// signer, where one is known; listeners_alarm: the device the ignored file's path names.
	SidecarId *Id
	// Index alarms, search_alarm, history_drop, directory_erasure, erasure, evs_conflict, evs_alarm, evs_gap,
	// record_alarm (the log), listeners_alarm (the network's listeners repo).
	RepoId *Id
	// Index alarms, history_drop, evs_conflict, evs_alarm, evs_gap.
	RefId *Id
	// Index alarms: the alarmed path; history_drop: its first listed path, §18.5's Drops listing
	// all; evs_conflict: the local conflict ref, or the kept change's file; evs_alarm: the path, where one is named; listeners_alarm: the
	// ignored file, s/<sidecar_id>.
	Path string
	// history_drop.
	DropId *Id
	// history_drop.
	DropState SidecarDropState
	// history_drop: its window's end (owner decision 183).
	NotBefore time.Time
	// search_alarm.
	SearchAlarm SidecarSearchAlarm
	// access_request, access_decided: the directory request; directory_erasure: its erasure request; evs_conflict: the
	// queued change that is kept (EvsUnsettledChange.QueueId), nil for a git update's conflict ref.
	RequestId *Id
	// access_decided: approved, denied, cancelled or expired; directory_erasure: pending or done; listeners_alarm
	// (DESIGN-COMPUTE §26.6's writers and admins rows): why the viewer ignored a device's file or its removal,
	// listeners_view.go's ListenersAlarmReason; evs_conflict: why a queued change wasn't saved, an EvsUnsettledReason.
	Outcome string
	// mail_send: the send, whose outcomes §18.5's GetSendResult reads.
	SendId *Id
	// approval_pending.
	ApprovalId *Id
	// head_alarm.
	HeadAlarm SidecarHeadAlarm
	// head_alarm: this device's pin and the peer's or api's, as §6.5 encodes them (AuthPin, GenHead
	// or RefHead), or for a push topic's rollback the TopicVersion held and the one offered, as protobuf bytes;
	// recovery_rebind at a void and at a compromise rebind: the AuthPins at which keychain.wrap was sealed to the binding
	// that went and re-sealed (§5.9), none where it never was; ct_alarm: [0], the leaf's SHA-256.
	Evidence [2][]byte
	// erasure: its id, state and what is left (§11.12, §11.13's wait).
	Erasure *SidecarErasure
	// evs_alarm.
	EvsAlarm SidecarEvsAlarm
	// evs_alarm of reason prefix_rule (DESIGN-DETAILS 16.2.10): what it stands for; the ref version and the push of
	// the first change it names, or for set_void and set_newer the set's log position and no push; and how many
	// changes it stands for, one event a (repo, ref, signer) in AclPrefixSettings.AlarmInterval. disclosure_changed:
	// Version is the disclosure's current version.
	EvsAlarmDetail SidecarEvsAlarmDetail
	Version        uint64
	PushId         *Id
	Count          int
	// evs_gap: the newest re-pin past the catch-up budget.
	VerifiedSince time.Time
	// record_alarm.
	RecordAlarm SidecarRecordAlarm
	// bridge_alarm.
	BridgeAlarm SidecarBridgeAlarm
	// dns_alarm (D-TRUST-9's zone watch).
	DnsAlarm SidecarDnsAlarm
	// ct_alarm (D-TLS-8's CT watch). SidecarId names the attesting identity of a recent_identity alarm, and
	// Evidence[0] is the leaf's SHA-256: the logged certificate's, or its precertificate's while only that is logged.
	CtAlarm SidecarCtAlarm
	// mail_receiver_alarm (D-MAIL-15, D-MAIL-17, reading 8): SidecarId the receiver, the record's signer or, for
	// listed, the other device listed; RepoId the repo, nil for listed.
	MailReceiverAlarm SidecarMailReceiverAlarm
	// upgrade_required (DESIGN-COMPUTE §16.6's hold): the authorization features the network turned on that this
	// release lacks, which the update that ends the hold brings.
	AuthFeatures AuthFeature
	// disclosure_changed (DESIGN-COMPUTE §2.8's new version row; disclosure_network.go): the disclosure whose network
	// acknowledgment names an older version than the newest verified policy's, its current version in Version.
	DisclosureId string
	// storage: the network's storage as this device now sees it, which StorageStatus also answers (owner decision 816).
	Storage *SidecarStorageState
}

// Called for each event, on whatever goroutine raised it. It must not block or call CloseAndWait
// (connect/CODESTYLE.md:171), and it may see two events in the opposite of their order, each naming
// its own State and Generation, so one that needs the state now reads Status.
type SidecarEventFunction func(event SidecarEvent)

// §11.12's erasure as its eraser's device, or a device that may finish it, sees it.
type SidecarErasure struct {
	ErasureId Id
	// fenced: its CUTs committed, its documents masked and unpublishable, its own keys gone with the
	// first ERASE; rewriting; waiting: a 429 for its allowance or turn, or room for its CUT in a ref's
	// full erasure set (§11.12's cut row); done: every key destroyed; stalled: no device that may
	// finish it is running.
	State string
	// Rekey objects not yet re-keyed (§11.13's wait row).
	ObjectsLeft int64
	// Their closure bytes.
	BytesLeft int64
	// The last try that couldn't read a path's oldest versions: what it came to is destroyed, and a part is left no
	// erasure can name until evs shows it. Zero where the last try read every path down to its first version.
	Unreached time.Time
	// The last 429's retry_after_ms, or this device's next try of a file erasure it has not finished. Zero when none
	// waits.
	NextTry time.Time
	// §11.13's bound from BytesLeft, the allowance and the turns. Zero below the limit. A file erasure by history's is
	// the latest its deletions start.
	Finish time.Time
	// The file it erased as this device names it, empty for an erasure of anything else. Never logged (I-13).
	Path string
	// When its newest ERASE, or its DROP, was signed, and by which sidecar. Zero in an event; the time is zero too for a
	// file erasure of this device's that has destroyed nothing yet, whose holders are not derived.
	ErasedAt        time.Time
	EraserSidecarId Id
	// Whether Holders was derived: false in an event, and where evs did not serve what it rests on, which says nothing
	// of who holds a copy.
	HoldersKnown bool
	// The devices that may still hold a copy: each other one that read the repo as it was erased and is not known to
	// have synced since (§11.12's holders row). Never the copies no device can report (SidecarErasureUnknownCopies).
	Holders []*SidecarErasureHolder
}

// One device that may still hold a copy of what an erasure destroyed.
type SidecarErasureHolder struct {
	SidecarId Id
	// Its member, nil for a tagged device.
	MemberId *Id
	// The newest moment this device knows it was in sync with the repo, which is before the erasure. Zero: none known.
	LastSync time.Time
	// It lost its access since the erasure, so it does not sync again and its copy is not recalled.
	Removed bool
}

// What every list of an erasure's holders says beside them, in the app and in ur alike: the copies nobody can report.
const SidecarErasureUnknownCopies = "A copy made outside UR, such as a clone made with stock git, a saved file or a screenshot, cannot be known or taken back."

// What Status() answers: `ur status`, §18.5's GetState and GetStateReason.
type SidecarStatus struct {
	State  SidecarState
	Reason SidecarStateReason
	// State is Locked by the idle time alone, until it has left Locked (§5.9's auto-lock): the next use opens it, and
	// what an app shows of it can stay.
	IdleLocked bool
	// State is still Locked, and the keychain is open: its identity is being read, and State leaves Locked next. An event
	// says so when it has, and also where this network's own keychain fails, which leaves it Locked. False while the
	// keychain is shut, so that what gives up on a locked device waits here instead.
	Opening bool
	// The bound client generation (§5.5): Offline and Online name the generation whose client is in that state, and
	// every other state the one the keychain binds.
	Generation int64
	// Whether this device compares its copy of the network's log with other devices' (HeadCheck, §6.4). False: nothing
	// here does, and the two below say nothing.
	Witnesses bool
	// The newest consistent HeadCheck witness (§6.4). Zero: none yet.
	WitnessedAt time.Time
	// The open UNVERIFIED auth pins (§6.4), as AuthPin bytes. Empty: none.
	Unverified [][]byte
	// The log positions of the removals this device signed that no other device has been seen to hold (§7.10's confirm
	// row), lowest first. Empty: none, or nothing here compares the log with another device's.
	UnwitnessedRevocations []uint64
	// core asserts a secure floor past this release's own secure_version (§6.4): api's unsigned word, which refuses no
	// peer at this release or newer and asks the person to update.
	SecureUpdateDue bool
	// "zone watch degraded": a resolver of D-TRUST-9's zone watch failed at its last pass, or the zone did not read
	// (DnsWatch).
	ZoneWatchDegraded bool
	// "CT watch degraded": D-TLS-8's CT watch could not read a source, the rows or verified config at its last pass.
	CtWatchDegraded bool
	// The search index's share of the network's storage, shown apart from content (D-QUOTA-10), as this device last
	// read it from its repos' index status (Sidecar.ReadIndexShare). nil: none read yet.
	IndexShare *SidecarIndexShare
	// Not connected because the network had as many devices connected as its plan allows (concurrent_clients): when this
	// one tries again by itself. Zero: not held off so.
	DeviceLimitRetryAt time.Time
	// The limit that holds it off, with how many devices are connected of how many (QuotaRefusalTextOf). Nil: not held
	// off so, or the numbers aren't known yet.
	DeviceLimit *QuotaRefusal
	// What has kept this device's record entries from evs, or from who waits for them, for HoldNoticeAfter or longer,
	// the oldest first.
	RecordHolds []RecordHold
}

// The search index's files across the repos one read covered (D-QUOTA-10; §11.14's status row). They count toward the
// network's storage like any evs bytes (§20.7's stored row), which is why `ur status` shows them apart from content.
type SidecarIndexShare struct {
	// The repos asked, and of them those whose index this build could not read: an error, or a root in a newer
	// format. A repo of a kind that holds no index (config, mailcfg, secret) counts in neither.
	RepoCount       int64
	UnreadRepoCount int64
	// The index files at each index ref's head and their bytes, pads included, over every root of every repo read.
	// Replaced index versions still in their batch count toward storage for up to 26 h too (owner decision 165),
	// and no head lists them, so this is a floor on the index's stored bytes, never more than them.
	FileCount int64
	ByteCount int64
	// When the read ended, on the Sidecar's clock.
	ReadAt time.Time
}

// The share Status shows, under its own lock: a read's result, replaced whole by the next read.
type sidecarIndexShares struct {
	stateLock sync.Mutex
	share     *SidecarIndexShare
}

// The last share read, a copy sharing nothing; nil before any read.
func (self *sidecarIndexShares) get() *SidecarIndexShare {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.share == nil {
		return nil
	}
	share := *self.share
	return &share
}

// Keeps a copy of share as what Status shows.
func (self *sidecarIndexShares) set(share *SidecarIndexShare) {
	var kept *SidecarIndexShare
	if share != nil {
		copied := *share
		kept = &copied
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.share = kept
}

// One client generation of a sidecar (§5.5), signed by the ClientKey and the identity key. Its wire
// form is plan-CORE-binding-wire #1's SignedSidecarIdentityBinding (identity_binding.go).
type SidecarIdentityBinding struct {
	NetworkId Id
	SidecarId Id
	ClientId  Id
	// n+1 for every new client: re-enrollment, pairing, fallback (§5.8).
	Generation        int64
	ClientPublicKey   []byte
	IdentityPublicKey []byte
	IssuedAt          time.Time
	// The device says that it runs in a browser. Whoever admits it marks its admission so (owner decision 1436).
	Browser bool
}

// One of this member's admitted sidecars, as Devices() lists them, the calling sidecar first.
type MemberDevice struct {
	SidecarId Id
	// Its config device name.
	Name string
	// The calling sidecar, which signs out instead.
	This bool
	// A page Worker (§18.8).
	ReadOnly bool
	// A quick burner.
	Ephemeral bool
	// It can answer this member's approvals (§16.6's approval-capable device): consented, neither ReadOnly nor
	// Ephemeral, and standing. False while this sidecar can't tell.
	CanApprove bool
	// live, pending (suspended while its revocation awaits cosigns), parked, stale (a browser that has not run for
	// stale_leaf_days) or revoked.
	State string
	// Why a revoked one was: lost, removed, compromise, unpaired or reaped. Empty for one that stands, and where the
	// log doesn't say.
	RevokeReason string
	AdmittedAt   time.Time
	// What let it in, nil where the log can't tell.
	LetIn *DeviceLetIn
	// When a browser's newest ReaderKey was made, as last read. Zero: none read, and for a device that is no browser.
	LastChange time.Time
	// It brought its own storage into the network, and a loss from this time on loses none of it. No choice of a time starts
	// earlier by itself. Zero: it brought none, or no time can reach back there.
	KeepsFilesFrom time.Time
}

// One row of a DeviceRevokePlan.
type DeviceRevokeItem struct {
	// park, void, stands, reseal (§5.9's backup rule), key (offered for KeyRevoke) or lose: what goes with the device for
	// good, which holds no revocation.
	Effect string
	// What the row names: device, delegation, recovery_binding, key, evs_share, grant, and so on; of a lose row inbox or
	// moved (DeviceRevokeKindInbox, DeviceRevokeKindMoved).
	Kind string
	// An Id's 16 bytes, a recovery_binding's 32-byte key hash or a key's key_id (§6.9).
	Id []byte
	// A device's or key's name, or an EvsShare's repo; of a lose row where the keys or the history stand
	// (config_inbox_keys.go).
	Name string
	// The entry that carries it.
	Position uint64
}

// What PreviewDeviceRevoke shows a person and RevokeDevice re-derives before it signs (§5.6).
type DeviceRevokePlan struct {
	// The first 16 B of SHA-256 over the target and its revocation state, the reason, since_n,
	// Signatures, Presence and the key item ids, never a statement header (§5.6's sign).
	PlanId    Id
	SidecarId Id
	// The target's config device name.
	Name string
	// "lost" or "compromise", SidecarRevoke's reasons (§7.9).
	Reason string
	// Compromise: where P starts (§5.6), with its entry's time.
	SinceN    uint64
	SinceTime time.Time
	Items     []DeviceRevokeItem
	// Counted signatures needed: 1, or k for an AdminSet member's device, this one counting once.
	Signatures int
	// Set from the log, never by the caller: RevokeDevice needs presence (§5.6's approval).
	Presence bool
	// What no device could open any more after it, nil for nothing (identity_revoke_loses.go).
	Loses *DeviceRevokeLoses
	// What it does to the device's app: a DeviceSignOut* value (identity_revoke_sign_out.go). Only to be shown, and only a
	// preview's plan has it.
	SignOut string
}

// Every refusal of PreviewDeviceRevoke and RevokeDevice.
type DeviceRevokeError struct {
	// §5.6's REVOKE_ codes.
	Code string
	// REVOKE_PARKS_SELF: the entry that puts this sidecar in P. REVOKE_LOSES_FILES: the first position that loses nothing.
	Position uint64
}

// The code, which carries no device name.
func (self *DeviceRevokeError) Error() string {
	return self.Code
}

// One provenance signature by an agent's subkey, with the certificate a reader checks it under: what RECORD.md 5.3's
// AgentSignedBody and §11.6's sealed metadata carry (identity_agent.go's Sidecar.SignProvenance makes it). Here, on
// every leg, since EvsClientArgs names its signer on every leg.
type AgentProvenanceSignature struct {
	AgentId   Id
	KeyId     []byte
	Signature []byte
	Cert      []byte
}

// One line of an approval page.
type ApprovalLine struct {
	// An ApprovalLine* id, or an ApprovalField* one where the two say the same; empty for a field this build has no form
	// for, which an app shows under Name.
	Id string `json:"id,omitempty"`
	// The field as the terminal names it: send.text.
	Name string `json:"name"`
	// Which entry of several it belongs to, from 1: the second file's path. 0 where there is one.
	Entry int `json:"entry,omitempty"`
	// What the field holds, in order: several for a list. A text of several lines is one value.
	Values []*ApprovalNoteValue `json:"values"`
	// Words an agent or somebody else wrote, which keep their mark: a message's text, the agent's reason.
	Outside bool `json:"outside,omitempty"`
	// Only support asks for it.
	Support bool `json:"support,omitempty"`
}

// One value of a note.
type ApprovalNoteValue struct {
	// The name the note's words give it: count. For content the line it stands on, an ApprovalField* id: url, host.
	Id string `json:"id"`
	// An ApprovalValue* kind.
	Kind   string `json:"kind_id"`
	Text   string `json:"text,omitempty"`
	Number int64  `json:"number,omitempty"`
}

// A save the person confirms, by the name a host tells them what it is with.
type HarnessSave string

// What a person confirms, for the words a host tells them.
type HarnessSaveStep struct {
	Save HarnessSave
	// The provider whose disclosure the save accepts for later runs, by its name in the disclosure's id. Empty for none.
	Accepts string
	// What it does, line by line (harness_save_facts.go). Nobody is asked for a step without.
	Facts []*ApprovalLine
}

// A migration's state (§18's SidecarMigration.state).
type SidecarMigrationState string

const (
	SidecarMigrationPending SidecarMigrationState = "pending"
	SidecarMigrationClashed SidecarMigrationState = "clash"
	SidecarMigrationRunning SidecarMigrationState = "running"
	SidecarMigrationPaused  SidecarMigrationState = "paused"
	SidecarMigrationDone    SidecarMigrationState = "done"
	SidecarMigrationFailed  SidecarMigrationState = "failed"
)
