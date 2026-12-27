// gkm's client side of the groups one sidecar holds (KEYS-M2-20, KEYS-M2-21; DESIGN-DETAILS 6.2.4): one manager per
// repo's group, each flow single-flight, over what the device keeps of a repo in keychain.ur under gkm's namespace
// (§5.9, 6.2.2's names):
//
//	<repo_id>/gen/<g>    RK_g with gen/<g>'s Signed GenRotate bytes, which a re-form copies byte for byte
//	                     (plan-KEYS-reform-ladder rule 2), and whether this device holds g as poisoned
//	<repo_id>/draft      a rotation's RK' and its Signed GenRotate, written before anything is staged
//	<repo_id>/pins       the group, the newest epoch adopted with its epoch_authenticator and header, and the
//	                     newest generation held with its C_g; they never fall (R8, I-16)
//	<repo_id>/pending    KF1's draft, the Welcomes this device committed and has not yet written, and the Adds of
//	                     other leaves' commits whose Welcomes it watches for (QD-747, gkm_welcome_watch.go); a
//	                     bootstrap draft holds its group and RK_1 alone until CreateGroup signs it (QD-824,
//	                     gkm_create.go)
//
// A flow is a method that runs to its end or to an error, and every transition it makes is fenced by the object it
// writes at gkm, each an If-None-Match create, and by the member checks (gkm_verify_*.go) at this device's own
// state. A kill at any point resumes from the keychain: nothing here keeps a flow's progress in memory alone.
//
// GkmGroupClient is GkmClient's real implementation: RotateRepo (KEYS-M2-20), CreateGroup and AuthAdvanced
// (KEYS-M2-21), CurrentRepoKey, RepoKey, EnsureWritable, DropKey and ForgetRepo (KEYS-M2-22, gkm_access.go), and
// the group sync, pins and HeadCheck heads (KEYS-M2-23, gkm_sync.go and gkm_pins.go).
//
// A device that holds no generation of its config repo, every member device but the network's first, gets no verified
// state until its config follower stands, and the follower cannot stand until it opens the config heads (QD-817). The
// follower hands such a device the states it verified rows-only (GkmConfigJoiner's AuthUnconfirmed), which serve one
// purpose: to join the config group, by its Welcome (JoinWelcomes) or a wrap (CurrentRepoKey and RepoKey's first
// wrap), and open the config repo's generation keys. Every other flow reads currentState, which never answers an
// unconfirmed state, so a seal, a commit, a rotation, an admission, and a key of any other repo refuse with
// ErrGkmUnavailable until the follower stands and AuthAdvanced gives the first verified state.
//
// Locks: a manager's flowLock is held across a whole flow and its I/O, which gkm can keep waiting for minutes, so a
// caller for a key, a seal, a deposit or a repo's first group waits for it only while its context lasts: a loop held up
// here still ends with its device's close. Held key reads only take its keyReadLock.
// Shredding and recovery anchor publication take keyReadLock exclusively under flowLock. Neither is taken under
// stateLock, which guards only the newest state and the manager table. Safe for concurrent use.

package sidecar

import (
	"bytes"
	"context"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What the group flows call at gkm: GkmApi's methods, so a test fakes them.
type GkmGroupApi interface {
	CreateGroup(ctx context.Context, repoId Id, request *protocol.GkmGroupCreateRequest) error
	Forms(ctx context.Context, repoId Id) (*protocol.GkmFormsReply, error)
	Epochs(ctx context.Context, repoId Id, groupId Id, after uint64) (*protocol.GkmEpochsReply, error)
	CommitEpoch(ctx context.Context, repoId Id, groupId Id, epoch uint64, request *protocol.GkmEpochRequest) error
	Generations(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error)
	ClaimGeneration(ctx context.Context, repoId Id, groupId Id, generation uint64, rotate *bridge.Signed) error
	Wraps(ctx context.Context, repoId Id, groupId Id, generation uint64, query *GkmWrapsQuery) (*protocol.GkmWrapsReply, error)
	UploadWraps(ctx context.Context, repoId Id, groupId Id, generation uint64, commitment []byte, batch *protocol.GkmWrapBatch) (*protocol.GkmWrapBatchReply, error)
	UploadRecoveryWraps(ctx context.Context, repoId Id, groupId Id, generation uint64, commitment []byte, batch *protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error)
	ReaderKey(ctx context.Context, sidecarId Id) (*bridge.Signed, error)
	ReaderKeys(ctx context.Context, sidecarIds []Id) ([]*bridge.Signed, error)
	DelegationKey(ctx context.Context, configRepoId Id, delegationId []byte) ([]byte, error)
	DelegationKeys(ctx context.Context, configRepoId Id, delegationIds [][]byte) ([][]byte, error)
	ClaimKeyPackage(ctx context.Context, repoId Id, groupId Id, target Id) (*protocol.GkmKeyPackageClaimReply, error)
	GroupInfo(ctx context.Context, repoId Id, groupId Id, want *uint64) (*protocol.GkmGroupInfoObject, error)
	UploadGroupInfo(ctx context.Context, repoId Id, groupId Id, object *protocol.GkmGroupInfoObject) error
	UploadWelcome(ctx context.Context, repoId Id, groupId Id, epoch uint64, request *protocol.GkmWelcomeRequest) error
	WelcomeStands(ctx context.Context, repoId Id, groupId Id, epoch uint64) (bool, error)
	Welcomes(ctx context.Context) ([]*protocol.GkmWelcomeEntry, error)
	DropKeys(ctx context.Context, repoId Id, since uint64) (*protocol.GkmGenerationsReply, error)
}

var _ GkmGroupApi = (*GkmApi)(nil)

// The kinds of alarm a flow raises (§10.9), as GkmAlarm.Kind names them.
const (
	// A commit, rotation or delivery a member check refused: never adopted, never encrypted to.
	GkmAlarmRefused = "refused"
	// A pin off this device's chain, or a pin that would fall: §5.4's head_alarm (fork).
	GkmAlarmHead = "head_alarm"
	// An owner-bound repo's unconsented device waits for approval (§8.5).
	GkmAlarmApprovalPending = "approval_pending"
	// A delivery's path holds bytes this rotation did not write.
	GkmAlarmWrapConflict = "wrap_conflict"
)

// One alarm of a flow: opaque ids and positions only (I-13).
type GkmAlarm struct {
	Kind    string
	RepoId  Id
	GroupId Id
	Epoch   uint64
	// The generation the alarm poisons or names, 0 for none.
	Generation uint64
	// The committer, signer or waiting device the alarm names.
	SidecarId Id
	Reason    GkmRefusalReason
	Detail    string
}

// The X-Wing key a member's current RecoveryBind publishes, with the binding's signing key hash (§6.9), which names
// the binding in a RecoveryWrap's path (§10.6, §10.8).
type GkmRecoveryKey struct {
	XwingPublicKey   []byte
	BindingKeySha256 []byte
}

// What a GkmGroupClient takes.
type GkmGroupClientArgs struct {
	// The local support ring. Nil records no events.
	SupportLog SupportLogWriter
	SidecarId  Id
	NetworkId  Id
	// The Delegation whose DelegationWraps this sidecar opens in place of deliveries to itself, by ReaderPrivateKey,
	// which then answers the Delegation's reader key: a Go app's run (go_app_join.go). Nil for any other.
	DelegationId []byte
	Api          GkmGroupApi
	// Signs with the identity key: GenRotates, deliveries and GroupForms.
	Sign GkmSignFunction
	// The network's keychain.ur under gkm's namespace (§5.9).
	Secrets SidecarSecrets
	// The network's root sealed store for private proofs, listing cursors and replay drafts.
	// A native keychain supplies this by default and determines the storage namespace.
	Store SidecarStore
	// The draft MLS engine. Nil for v0 clients, which give every holder a KeyDelivery.
	Mls MlsEngine
	// The private key of a ReaderKey this sidecar signed, by its key's digest: GkmUpkeep.ReaderPrivateKey. Nil opens
	// no delivery.
	ReaderPrivateKey func(keySha256 []byte) (hpke.PrivateKey, error)
	// RK_g where this sidecar's keychain holds it outside of Secrets, nil for a generation it doesn't: Sidecar.GkmHeldKey
	// for a migration's clients, whose records are their own. What this sidecar made itself it wrapped to nobody
	// (gkm_deliver.go), so no delivery gives it. Taken only for the very statement it was kept with: C_g, group and
	// authorization pin. Nil looks nowhere, as for a merge's destination.
	HeldKey func(repoId Id, generation uint64) *EvsRepoKey
	// RK_g of a generation that this sidecar made at this client's own log with another client: a merged repo's first
	// write rotates it (gkm_access.go) while the merge still delivers its keys. Taken only for a statement that this
	// sidecar signed at a pin on the state's chain, which no store can state of another log's, and none that a moved
	// form carries. Otherwise as HeldKey. Nil looks nowhere.
	OwnKey func(repoId Id, generation uint64) *EvsRepoKey
	// A_0 of the log this sidecar enrolled in, nil where none is recorded: the log of records that name none and whose
	// pin the state retains no longer (gkm_log.go). An error ends the flow that asks. Nil takes them as the state's.
	EnrolledLog func() ([]byte, error)
	// This sidecar's identity key, which tells a carried form it signed itself (gkm_log.go). Nil knows none as its own.
	IdentityPublicKey []byte
	// The newest state this sidecar verified of the log whose A_0 is genesisSha256, one it followed before the log its
	// states are of now; nil for a log it holds none of. A form that carries that log's ladder is judged there too
	// (gkm_log.go). Nil takes no carried form over generations this sidecar holds, but one it signed itself.
	// Sidecar.GkmSourceAuth answers it from what the sidecar kept of that log.
	SourceAuth func(genesisSha256 []byte) GkmAuthView
	// The reader key of the Delegation that admitted this sidecar, which its pre-approved auth key's bundle left in the
	// keychain (§10.5's covered row; identity_bundle.go): what opens that Delegation's wraps. ErrGkmKeyMissing where none
	// is kept. Nil reads by ReaderWraps alone.
	DelegationPrivateKey func() (hpke.PrivateKey, error)
	// The digest of this sidecar's current ReaderKey, which a late ask wants a delivery to. Nil asks for none.
	ReaderKeySha256 func() []byte
	// Asks the ReaderKey upkeep for a pass now (GkmUpkeep.Refresh), which uploads the current ReaderKey where gkm does
	// not hold it yet, and whose upload resyncs the hint intake: what a late ask that finds no current ReaderKey calls
	// instead of asking, at most once a LateAskInterval, since no holder can seal a delivery to a sidecar gkm serves
	// no ReaderKey for (DESIGN-DETAILS 6.2.4's asker row: such a device publishes one first). It must not block. Nil
	// leaves the ask to the upkeep's own next pass.
	PublishReaderKey func()
	// Has the ReaderKey upkeep read gkm's copy of this sidecar's ReaderKey again (GkmUpkeep.CheckReaderKey), called where
	// a repo's group was re-formed, at most once a LateAskInterval: the site loss that took the group took the ReaderKeys
	// too, and no holder can seal a late delivery to a sidecar gkm serves none for. It must not block. Nil leaves it to
	// the upkeep's daily check.
	CheckReaderKey func()
	// A member's current RecoveryBind key, from the config repo's sealed RecoveryBindBody, which TEAM's ConfigClient
	// opens (§7.9). Nil, or an answer of none for a member that holds a recovery identity, refuses the rotation
	// rather than leave that member without its RecoveryWrap (D-KEYS-18).
	RecoveryKey func(memberId Id) (*GkmRecoveryKey, error)
	// Reads the effective binding in the exact state used to compute the generation's holders.
	RecoveryKeyAt          func(state GkmAuthView, memberId Id) (*GkmRecoveryKey, error)
	OwnRecoveryKey         func(*GkmRecoveryKey) error
	AwaitingRecoveryAnchor func() bool
	// The repos this sidecar reads at its newest state, the list its token scopes come from: where a Welcome's
	// group is looked for. Nil joins only groups of repos this device already holds.
	ReaderRepoIds func() []Id
	// Each alarm a flow raises (§10.9): refused, head_alarm, approval_pending. It must not block. Nil drops them.
	Alarm func(alarm *GkmAlarm)
	// HeadStopState.SealAllowed: whether new content may be sealed in a group now, which EnsureWritable asks only
	// after its commits and rotations, since the witness stop never holds a Remove, a rotation or a revocation
	// (owner decision 129). Nil allows.
	SealAllowed func(groupId Id) error
	// The fork at which the log behind this client's states stopped, nil while it follows. Meanwhile nobody is added to
	// a group and nobody is handed a key, since a newer entry may have revoked them; removes and rotations go on
	// (owner decision 129). Nil never stops.
	AuthFork func() error
	// Waits, before EnsureWritable's flow, until this device has read the authorization log to its end since it started
	// (config_client_start_read.go). Nil waits for nothing.
	AwaitStartRead func(ctx context.Context) error
	// Waits until this device's authorization log has applied entry n, asking for it, for a key made at an entry this
	// client's state is still below (gkm_pin_wait.go); the state reaches this client by AuthAdvanced. The caller bounds
	// it. Nil waits for nothing: such a key answers ErrGkmAuthAhead at once.
	AwaitPin func(ctx context.Context, n uint64) error
	// HeadStopState.ReportFork: a pin this client refuses stops sealing there as a fork HeadCheck finds does
	// (§6.4). It must not block. Nil reports none.
	ReportFork func(fork HeadFork)
	// Whether this process holds the network's state: §18.8's Web Lock in a page Worker, §5.8's flock elsewhere.
	// One that does not loads no MLS state and runs no flow. Nil holds it.
	HoldsState func() bool
	// A uniform draw in [0, max), for the jittered waits. Nil draws from crypto/rand.
	Jitter func(max time.Duration) time.Duration
	// nil takes the defaults.
	Settings *GkmSettings
	// nil is real time.
	Clock Clock
	Log   Logger
	// Whether Clock shows api's time by now, false until an answer of api's has set it. Nil is a clock that is right.
	clockRead func() bool
	// Foreground-only hosts park the actual hint work between operations.
	beforeWork sidecarWorkWait
}

// One sidecar's group flows. See the file header.
type GkmGroupClient struct {
	args       *GkmGroupClientArgs
	records    gkmClientRecords
	settings   *GkmSettings
	clock      Clock
	log        Logger
	lateAsks   *GkmLateAsks
	rebindLock sync.Mutex
	rebindWake chan struct{}

	// who waits for a repo's next held generation; its own lock
	generationWaits gkmGenerationWaits

	stateLock sync.Mutex
	// the newest verified state the log applier gave
	state GkmAuthView
	// state's position, 0 before the first, for the calls that wait for it
	statePosition *MonitorValue[uint64]
	// the newest state the config follower verified rows-only before it stands, no config head checked, and the config
	// repo its genesis names (AuthUnconfirmed; QD-817): what joining the config group and opening the config repo's keys
	// run at while no verified state is held, nothing else; nil once one is
	unconfirmedState        GkmAuthView
	unconfirmedConfigRepoId Id
	repoIdManagers          map[Id]*gkmGroupManager
	// the hint work running now, by kind and repo
	hintWorkKeys map[string]bool
	// the groups commit hints named that this device holds none of, each with the looks it has had for the repo a
	// re-form gave it, waiting for the next (gkm_sync.go's followHintedGroups)
	hintedGroupIdLooks map[Id]int
	// what HeadCheck and the acks read from memory: each held repo's pins and its tree's leaves (gkm_pins.go)
	repoIdHeads map[Id]*gkmRepoHead
	// the forks alarmed at each pin, each once (gkm_pins.go); its own lock
	forks *evsForkAlarms
	// when a late ask for a GroupInfo or a waiting leaf's want last went, by repo (H2)
	repoIdWantAskedAt map[Id]time.Time
	// why each moved repo's deliveries waited so far, which the log gets once a reason
	repoIdMigrationWaits map[Id]map[string]bool
	// when a late ask with no current ReaderKey last asked the upkeep to publish one (PublishReaderKey), zero for never
	readerKeyAskedAt time.Time
	// when a followed re-form last had the upkeep check gkm's copy of the ReaderKey (CheckReaderKey), zero for never
	readerKeyCheckedAt time.Time
	// when this device last joined a group through its last-resort KeyPackage, read from the keychain at first use
	lastResortJoinedAt     time.Time
	lastResortJoinedLoaded bool
	// what the flows' yields measured (gkm_yield.go)
	yieldStats GkmYieldStats
	// the DelegationWraps rotations skipped for a forwarding Delegation whose reader key neither the log nor gkm gave
	// (gkm_deliver.go)
	delegationWrapsSkipped atomic.Uint64
	// the newest state at which this device alarmed a refused RepoCreate of a repo an agent created, by repo
	// (FormAgentRepos)
	agentRepoRefusedVersions map[Id]uint64
	// AttachHints' ctx, which the Welcome watches' timers run under; nil until hints are attached, and then no
	// timer runs and the engine asks when its driver next runs it (gkm_welcome_watch.go)
	hintsCtx context.Context
}

var _ GkmClient = (*GkmGroupClient)(nil)

// A key client that lets a device take its config group's key before its config follower stands (QD-817): while the
// keychain holds no generation of the config repo, the follower applies the log rows-only as a gate does (§7.9's device
// posture), hands each state it so reaches to AuthUnconfirmed, and re-reads every base with its head judged in full
// before it stands. GkmGroupClient, and a host's key client over one.
type GkmConfigJoiner interface {
	// Whether the keychain holds RK_g of some generation of the repo, and a channel closed once it next takes a
	// generation of it: armed before the look, so a key taken between them closes it.
	RepoKeyHeld(repoId Id) (bool, <-chan struct{})
	// A state the follower verified rows-only, no config head checked, and the config repo its genesis names. It serves
	// only to join the config group, by its Welcome (KF2) or a wrap, and to open the config repo's generation keys:
	// every other act refuses on it. It never blocks; a state at or below the newest given changes nothing, and none
	// does once a verified state is held.
	AuthUnconfirmed(state GkmAuthView, configRepoId Id)
}

var _ GkmConfigJoiner = (*GkmGroupClient)(nil)

// A client with no state yet: every flow refuses with ErrGkmUnavailable until the first AuthAdvanced.
func NewGkmGroupClient(args *GkmGroupClientArgs) (*GkmGroupClient, error) {
	if args == nil || args.Api == nil || args.Sign == nil || args.Secrets == nil || args.SidecarId == (Id{}) {
		return nil, fmt.Errorf("%w: gkm's group client needs its sidecar, api, signer and keychain", errInvalidSettings)
	}
	settings := args.Settings
	if settings == nil {
		settings = DefaultGkmSettings()
	}
	records, err := newGkmClientRecords(args.NetworkId, args.Store, args.Secrets)
	if err != nil {
		return nil, err
	}
	return &GkmGroupClient{
		records:            records,
		args:               args,
		settings:           settings,
		clock:              clockOrReal(args.Clock),
		log:                loggerOrDefault(args.Log),
		lateAsks:           NewGkmLateAsks(settings),
		repoIdManagers:     map[Id]*gkmGroupManager{},
		hintWorkKeys:       map[string]bool{},
		hintedGroupIdLooks: map[Id]int{},
		rebindWake:         make(chan struct{}, 1),
		repoIdHeads:        map[Id]*gkmRepoHead{},
		forks:              newEvsForkAlarms(),
		repoIdWantAskedAt:  map[Id]time.Time{},
		statePosition:      NewMonitorValue(uint64(0)),
	}, nil
}

// Whether a key client that holds held, nil for none, takes state in its place: one at a later position, or one at the same
// position without somebody who was removed past a hold (configRemovedThrough; decision 1247). Everything that keeps the
// newest state for a key client asks here, so that a removal reaches the keys behind each of them.
func GkmAuthNewer(state GkmAuthView, held GkmAuthView) bool {
	if held == nil {
		return true
	}
	n, heldN := state.Pin().GetVersion(), held.Pin().GetVersion()
	return heldN < n || heldN == n && configRemovedThrough(held) < configRemovedThrough(state)
}

// §7.9's applier, after each entry it applies. It never blocks, and a state that isn't newer than one already given changes
// nothing (GkmAuthNewer; I-16). The flows a new state makes due, a commit of pending changes and a rotation, run when their
// driver calls RunPending: at a pending hint, at EnsureWritable (KEYS-M2-22) and at the hint intake's resync. Once
// hints are attached, a KeyDelivery client also takes the first wrap of each repo the new state lets it read, and
// writes the first wraps of the admissions it signed that the new state holds (deliverAdmittedFirstWraps).
func (self *GkmGroupClient) AuthAdvanced(state GkmAuthView) {
	if state == nil {
		return
	}
	self.stateLock.Lock()
	before := self.state
	if !GkmAuthNewer(state, before) {
		self.stateLock.Unlock()
		return
	}
	self.state = state
	self.statePosition.Set(state.Pin().GetVersion())
	// A verified state supersedes the unconfirmed one it reaches.
	if self.unconfirmedState != nil && self.unconfirmedState.Pin().GetVersion() <= state.Pin().GetVersion() {
		self.unconfirmedState, self.unconfirmedConfigRepoId = nil, Id{}
	}
	ctx := self.hintsCtx
	self.stateLock.Unlock()
	select {
	case self.rebindWake <- struct{}{}:
	default:
	}
	if ctx != nil && self.KeyDeliveryOnly() && self.args.ReaderRepoIds != nil {
		go self.runHintItem(ctx, func() { self.syncNewReaderRepos(ctx, before, state) })
	}
	if ctx != nil && self.KeyDeliveryOnly() && before != nil {
		go self.runHintItem(ctx, func() { self.deliverAdmittedFirstWraps(ctx, before, state) })
	}
	if ctx != nil {
		go self.runHintItem(ctx, func() { self.forgetShredded(ctx, state) })
	}
}

// The first wraps of the admissions this device signed (§3.7's F1 and §7.9's wrapped row: "signing an admission, it
// writes the new device's first wrap"; KF2's wrapped row): in v0 every member device and agent reads the config and the
// team directory by wraps, so for each config or directory repo this device holds, each sidecar that reads it at state
// but not at before, whose admission this device signed, gets one LATE delivery of the newest generation at once
// (DeliverFirstWrap), under the late delivery's checks, so a self-admitted device reads with no config writer online.
// One whose ReaderKey gkm does not serve yet is passed: its ask's wrap-pending, which this device as the granting
// device answers at once, or this device's next sync delivers it. A first state, with nothing before it to tell the
// new admissions by, writes none, the syncs answering those instead.
func (self *GkmGroupClient) deliverAdmittedFirstWraps(ctx context.Context, before GkmAuthView, state GkmAuthView) {
	repoIds, err := self.heldRepoIds()
	if err != nil {
		return
	}
	now := self.clock.Now()
	for _, repoId := range repoIds {
		if ctx.Err() != nil {
			return
		}
		if !gkmGroupLeafRanked(state.Repo(repoId)) {
			continue
		}
		readBefore := before.RepoReadersAt(repoId, now)
		for _, readerId := range state.RepoReadersAt(repoId, now) {
			// the admission first, a row's few signers, so only the devices this one admitted are looked for before
			if readerId == self.args.SidecarId || !gkmAdmissionSignedBy(state, readerId, self.args.SidecarId) || slices.Contains(readBefore, readerId) {
				continue
			}
			self.hintWork(ctx, "first-wrap:"+gkmPathId(readerId), repoId, func() {
				self.logFlowError("first wrap", self.DeliverFirstWrap(ctx, repoId, readerId))
			})
		}
	}
}

// A new grant can refer to a generation the repo has held for some time. Ask for its wrap at the grant,
// including for a vault or mailbox that became readable after the config follower first stood. An agent repo its
// member's enclave created has no generation until a device forms its group, so this device tries that at once.
func (self *GkmGroupClient) syncNewReaderRepos(ctx context.Context, before GkmAuthView, state GkmAuthView) {
	now := self.clock.Now()
	enclaveCreated := false
	for _, repoId := range self.args.ReaderRepoIds() {
		if ctx.Err() != nil {
			return
		}
		if before != nil && slices.Contains(before.RepoReadersAt(repoId, now), self.args.SidecarId) {
			continue
		}
		self.hintWork(ctx, "sync", repoId, func() { self.logFlowError("reader grant", self.SyncRepo(ctx, repoId)) })
		if agentRepo, ok := GkmEnclaveAgentRepoAt(state, repoId, now); ok && 0 < len(agentRepo.FormerIds) {
			enclaveCreated = true
		}
	}
	if enclaveCreated {
		self.hintTask(ctx, gkmHintWorkForm, Id{}, func() { self.formNewAgentRepos(ctx) })
	}
}

// The hint work kind of FormAgentRepos, one at a time for the whole client.
const gkmHintWorkForm = "form"

// FormAgentRepos for a repo whose RepoCreate just landed, tried again after AgentRepoFormWait and then twice as long
// each time, up to AgentRepoFormMaxWait, at most AgentRepoFormTryCount times, while it fails: evs places the repo, and
// gkm's gate reads its entry, just after this device does, and the enclave's agent waits for the group.
func (self *GkmGroupClient) formNewAgentRepos(ctx context.Context) {
	wait := self.settings.AgentRepoFormWait
	for tryCount := 1; ; tryCount += 1 {
		var err error
		if !self.runHintItem(ctx, func() { err = self.FormAgentRepos(ctx) }) {
			return
		}
		if err == nil || self.settings.AgentRepoFormTryCount <= tryCount {
			self.logFlowError("form", err)
			return
		}
		if self.waitUntil(ctx, self.clock.Now().Add(wait)) != nil {
			return
		}
		wait = min(2*wait, self.settings.AgentRepoFormMaxWait)
	}
}

// The config follower's state before it stands (GkmConfigJoiner; QD-817), kept for the config group's join alone, or one
// past where it stands, kept for a newer config key alone (ConfigClient's followAhead): nothing for a state at or below
// the newest verified or unconfirmed one. Never blocks.
func (self *GkmGroupClient) AuthUnconfirmed(state GkmAuthView, configRepoId Id) {
	if state == nil || configRepoId == (Id{}) {
		return
	}
	self.stateLock.Lock()
	if self.state != nil && state.Pin().GetVersion() <= self.state.Pin().GetVersion() ||
		self.unconfirmedState != nil && state.Pin().GetVersion() <= self.unconfirmedState.Pin().GetVersion() {
		self.stateLock.Unlock()
		return
	}
	self.unconfirmedState, self.unconfirmedConfigRepoId = state, configRepoId
	ctx := self.hintsCtx
	self.stateLock.Unlock()
	if ctx != nil && self.KeyDeliveryOnly() {
		self.hintWork(ctx, "sync", configRepoId, func() { self.logFlowError("config join", self.SyncRepo(ctx, configRepoId)) })
	}
}

// Whether the keychain holds RK_g of some generation of the repo, and a channel closed once it next takes a generation
// of it (GkmConfigJoiner). It reads no state, so it answers in a process that does not hold the network's state too.
func (self *GkmGroupClient) RepoKeyHeld(repoId Id) (bool, <-chan struct{}) {
	// armed before the look, so a generation kept between them closes it
	changed := self.generationWaits.signal(repoId)
	held, err := gkmKeychainHoldsRepoKey(self.args.Secrets, repoId)
	if err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[gkm]%s the keychain's generations do not read: %v", repoId, err)
	}
	return err == nil && held, changed
}

// Whether secrets, a network's keychain under gkm's namespace, holds RK_g of some generation of the repo, a poisoned
// one never opened not counting: read with no state, by a key client or by its host before one is built
// (Sidecar.GkmRepoKeyHeld).
func gkmKeychainHoldsRepoKey(secrets SidecarSecrets, repoId Id) (bool, error) {
	names, err := secrets.List(gkmRepoRecordName(repoId, "gen/"))
	if err != nil {
		return false, err
	}
	// 20-digit names sort as numbers, and the newest is the likeliest held
	for index := len(names) - 1; 0 <= index; index -= 1 {
		encoded, err := secrets.Get(names[index])
		if errors.Is(err, ErrSidecarStoreAbsent) {
			continue
		}
		if err != nil {
			return false, err
		}
		held, err := decodeGkmHeldGeneration(encoded)
		clear(encoded)
		if err != nil {
			return false, err
		}
		if held.key != nil {
			return true, nil
		}
	}
	return false, nil
}

// Reports whether this client forms and follows groups using only signed generations and their deliveries.
func (self *GkmGroupClient) KeyDeliveryOnly() bool {
	return self.args.Mls == nil
}

// The newest verified state, or ErrGkmUnavailable before the first, and in a process that does not hold the
// network's state, where no flow runs. An unconfirmed state never answers here (joiningState).
func (self *GkmGroupClient) currentState() (GkmAuthView, error) {
	if !self.holdsState() {
		return nil, fmt.Errorf("%w: this process does not hold the network's state", ErrGkmUnavailable)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.state == nil {
		return nil, fmt.Errorf("%w: no verified state yet", ErrGkmUnavailable)
	}
	return self.state, nil
}

// Whether a fork stops the log behind this client's states.
func (self *GkmGroupClient) authForked() bool {
	return self.args.AuthFork != nil && self.args.AuthFork() != nil
}

// The state a join of the config group runs at (QD-817): the newest verified state, else the newest unconfirmed one the
// config follower handed over before it stands, with the config repo it serves; confirmed says which.
// ErrGkmUnavailable with neither, and in a process that does not hold the network's state.
func (self *GkmGroupClient) joiningState() (state GkmAuthView, configRepoId Id, confirmed bool, err error) {
	if !self.holdsState() {
		return nil, Id{}, false, fmt.Errorf("%w: this process does not hold the network's state", ErrGkmUnavailable)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	switch {
	case self.state != nil:
		return self.state, Id{}, true, nil
	case self.unconfirmedState != nil:
		return self.unconfirmedState, self.unconfirmedConfigRepoId, false, nil
	}
	return nil, Id{}, false, fmt.Errorf("%w: no verified state yet", ErrGkmUnavailable)
}

// The state a read of the repo's keys runs at: the newest verified state, but for the config repo alone the newest
// unconfirmed one, while none is verified (QD-817) or while it is ahead (AuthUnconfirmed), whose wraps and ladder open
// the config repo's generation keys. ErrGkmUnavailable for any other repo while no verified state is held.
func (self *GkmGroupClient) keyState(repoId Id) (GkmAuthView, error) {
	state, configRepoId, confirmed, err := self.joiningState()
	if err != nil {
		return nil, err
	}
	if self.args.AwaitingRecoveryAnchor != nil && self.args.AwaitingRecoveryAnchor() {
		return nil, ErrGkmRecoveryNotAnchored
	}
	if !confirmed && repoId != configRepoId {
		return nil, fmt.Errorf("%w: no verified state yet, and an unconfirmed one opens the config repo's keys alone", ErrGkmUnavailable)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.unconfirmedState != nil && self.unconfirmedConfigRepoId == repoId {
		return self.unconfirmedState, nil
	}
	return state, nil
}

// The repo's manager, made at first use.
func (self *GkmGroupClient) manager(repoId Id) *gkmGroupManager {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	manager, ok := self.repoIdManagers[repoId]
	if !ok {
		manager = &gkmGroupManager{client: self, repoId: repoId}
		self.repoIdManagers[repoId] = manager
	}
	return manager
}

// Raises an alarm, if anything listens.
func (self *GkmGroupClient) alarm(alarm *GkmAlarm) {
	if self.log.V(1).Enabled() {
		self.log.Infof("[gkm]alarm %s reason=%s epoch=%d generation=%d", alarm.Kind, alarm.Reason, alarm.Epoch, alarm.Generation)
	}
	if self.args.Alarm != nil {
		self.args.Alarm(alarm)
	}
}

// A uniform draw in [0, max).
func (self *GkmGroupClient) jitter(max time.Duration) time.Duration {
	if max <= 0 {
		return 0
	}
	if self.args.Jitter != nil {
		return self.args.Jitter(max)
	}
	drawn, err := rand.Int(rand.Reader, big.NewInt(int64(max)))
	if err != nil {
		return 0
	}
	return time.Duration(drawn.Int64())
}

// Waits out a delay on the client's clock, or ctx: ctx's error once it has ended, the delay's end taken as it ended
// included, so a flow's next step never runs on the dead context, and an ended ctx asks the clock for nothing.
func (self *GkmGroupClient) wait(ctx context.Context, delay time.Duration) error {
	if delay <= 0 || ctx.Err() != nil {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
	case <-self.clock.After(delay):
	}
	// select takes either of its ready cases at random: the delay's end taken as ctx ended answers the end
	return ctx.Err()
}

// Waits until the clock reaches at, the wait set for that time itself (QD-1425), or until ctx ends, answering as wait
// does. A time already reached waits for nothing.
func (self *GkmGroupClient) waitUntil(ctx context.Context, at time.Time) error {
	if !self.clock.Now().Before(at) || ctx.Err() != nil {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
	case <-ClockAfterAt(self.clock, at):
	}
	// select takes either of its ready cases at random: the time's wait taken as ctx ended answers the end
	return ctx.Err()
}

// The lock of a group's flows. A flow holds it for as long as gkm takes to answer, so a caller with a limit of its own
// takes it with that limit (LockWithin). The zero value is unlocked.
type gkmFlowLock struct {
	once sync.Once
	// one place: a value stands in it while the lock is held
	holder chan struct{}
}

// The lock's one place, made at its first use, so that a zero lock works.
func (self *gkmFlowLock) place() chan struct{} {
	self.once.Do(func() { self.holder = make(chan struct{}, 1) })
	return self.holder
}

// Takes the lock, waiting for its holder.
func (self *gkmFlowLock) Lock() {
	self.place() <- struct{}{}
}

// Takes the lock unless ctx ends first, whose error it then answers. A lock that is free is taken whatever ctx says.
func (self *gkmFlowLock) LockWithin(ctx context.Context) error {
	select {
	case self.place() <- struct{}{}:
		return nil
	default:
	}
	select {
	case self.place() <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Gives the lock back. Panics when nothing holds it.
func (self *gkmFlowLock) Unlock() {
	select {
	case <-self.place():
	default:
		panic("a group's flow lock released with no holder")
	}
}

// One repo's group as this sidecar drives it. One flow runs at a time.
type gkmGroupManager struct {
	client *GkmGroupClient
	repoId Id
	// held across a flow and its I/O; never taken under the client's stateLock
	flowLock gkmFlowLock
	// serializes held key reads with a shred and publishing the result of a recovery anchor
	keyReadLock sync.RWMutex
	// under flowLock: the first look at which the rows named no other device that held a vault's missing key, zero
	// where the last look found one (vaultKeyWaiting)
	noKeyHolderSince time.Time
	// under flowLock: this process raised the alarm for records of another log than its state's (alarmOtherLog)
	otherLogAlarmed bool
	// guards writableTurn; held for no I/O, and no other lock is taken under it
	turnLock sync.Mutex
	// the writers that wait for flowLock, nil while none waits (gkm_access.go)
	writableTurn *gkmWritableTurn
}

// The keychain records' version byte.
const gkmRecordVersion = 1

// The flags of a generation record.
const (
	gkmGenerationRecordPoisoned = 1 << 0
	gkmGenerationRecordHasKey   = 1 << 1
)

// The keychain name of one of a repo's records.
func gkmRepoRecordName(repoId Id, rest string) string {
	return gkmPathId(repoId) + "/" + rest
}

// <repo_id>/gen/<g>.
func gkmGenerationRecordName(repoId Id, generation uint64) string {
	return gkmRepoRecordName(repoId, "gen/"+gkmPathGeneration(generation))
}

// One generation as this device holds it: gen/<g>'s verified statement, RK_g where it could open it, and whether a
// check poisoned it.
type gkmHeldGeneration struct {
	generation *GkmGeneration
	// nil for a poisoned generation this device never opened
	key      *EvsRepoKey
	poisoned bool
}

// A Signed GenRotate read back from this device's own sealed keychain, which verified it under its signer's
// admitted key before it stored it: held to its format, its signature not checked again.
func gkmStoredGeneration(signedBytes []byte) (*GkmGeneration, error) {
	signed := &bridge.Signed{}
	if err := proto.Unmarshal(signedBytes, signed); err != nil {
		return nil, fmt.Errorf("%w: a stored GenRotate: %w", ErrGkmMalformed, err)
	}
	signerId, err := IdFromBytes(signed.GetSignerId())
	if err != nil {
		return nil, fmt.Errorf("%w: a stored GenRotate names no signer", ErrGkmMalformed)
	}
	rotate := &protocol.GenRotate{}
	if err := proto.Unmarshal(signed.GetBody(), rotate); err != nil {
		return nil, fmt.Errorf("%w: a stored GenRotate: %w", ErrGkmMalformed, err)
	}
	if err := checkGkmGenRotate(rotate); err != nil {
		return nil, err
	}
	return &GkmGeneration{Signed: signed, SignerId: signerId, Rotate: rotate}, nil
}

// A Signed statement's stored bytes.
func gkmSignedBytes(signed *bridge.Signed) ([]byte, error) {
	encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(signed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrGkmMalformed, err)
	}
	return encoded, nil
}

// version | flags | u32 length | Signed GenRotate | RK_g where held.
func (self *gkmHeldGeneration) encode() ([]byte, error) {
	signedBytes, err := gkmSignedBytes(self.generation.Signed)
	if err != nil {
		return nil, err
	}
	flags := byte(0)
	if self.poisoned {
		flags |= gkmGenerationRecordPoisoned
	}
	if self.key != nil {
		flags |= gkmGenerationRecordHasKey
	}
	encoded := []byte{gkmRecordVersion, flags}
	encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(signedBytes)))
	encoded = append(encoded, signedBytes...)
	if self.key != nil {
		encoded = append(encoded, self.key.repoKey...)
	}
	return encoded, nil
}

// A generation record's fields.
func decodeGkmHeldGeneration(encoded []byte) (*gkmHeldGeneration, error) {
	malformed := fmt.Errorf("%w: a generation record", ErrGkmMalformed)
	if len(encoded) < 6 || encoded[0] != gkmRecordVersion {
		return nil, malformed
	}
	flags := encoded[1]
	signedByteCount := int(binary.BigEndian.Uint32(encoded[2:6]))
	rest := encoded[6:]
	if signedByteCount < 0 || len(rest) < signedByteCount {
		return nil, malformed
	}
	generation, err := gkmStoredGeneration(rest[:signedByteCount])
	if err != nil {
		return nil, err
	}
	held := &gkmHeldGeneration{generation: generation, poisoned: flags&gkmGenerationRecordPoisoned != 0}
	rest = rest[signedByteCount:]
	if flags&gkmGenerationRecordHasKey != 0 {
		if len(rest) != gkmRepoKeyByteCount {
			return nil, malformed
		}
		key, err := OpenEvsRepoKey(generation, rest)
		if err != nil {
			return nil, err
		}
		held.key = key
	} else if len(rest) != 0 {
		return nil, malformed
	}
	return held, nil
}

// A stored record, or ErrGkmKeyMissing for none.
func (self *GkmGroupClient) getRecord(name string) ([]byte, error) {
	encoded, err := self.args.Secrets.Get(name)
	if errors.Is(err, ErrSidecarStoreAbsent) {
		return nil, fmt.Errorf("%w: no record %s", ErrGkmKeyMissing, name[len(name)-min(len(name), 8):])
	}
	return encoded, err
}

// Generation g of a repo as held, or ErrGkmKeyMissing.
func (self *GkmGroupClient) heldGeneration(repoId Id, generation uint64) (*gkmHeldGeneration, error) {
	encoded, err := self.getRecord(gkmGenerationRecordName(repoId, generation))
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	return decodeGkmHeldGeneration(encoded)
}

// The newest generation of a repo this device holds a record of, or ErrGkmKeyMissing for none.
func (self *GkmGroupClient) newestHeldGeneration(repoId Id) (*gkmHeldGeneration, error) {
	names, err := self.args.Secrets.List(gkmRepoRecordName(repoId, "gen/"))
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: no generation of the repo is held", ErrGkmKeyMissing)
	}
	// 20-digit names sort as numbers
	encoded, err := self.getRecord(names[len(names)-1])
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	return decodeGkmHeldGeneration(encoded)
}

// Keeps a generation. A record already there at g of another statement is a fork and is never replaced, its key with
// it, even where both name one C_g: a commitment says nothing of a statement's log or holders. One of the same
// statement gains the key or the poison this one carries, and loses neither.
func (self *GkmGroupClient) putHeldGeneration(repoId Id, held *gkmHeldGeneration) error {
	defer lockGkmRepoRecords(repoId)()
	if err := self.records.checkForgotten(repoId); err != nil {
		return err
	}
	rotate := held.generation.Rotate
	existing, err := self.heldGeneration(repoId, rotate.GetGeneration())
	switch {
	case err == nil:
		if !proto.Equal(existing.generation.Rotate, rotate) {
			self.alarm(&GkmAlarm{Kind: GkmAlarmHead, RepoId: repoId, Generation: rotate.GetGeneration(), Reason: GkmRefusalFork, Detail: "a second statement at a generation this device holds"})
			return fmt.Errorf("%w: generation %d holds another statement", ErrGkmAuthOffChain, rotate.GetGeneration())
		}
		if held.key == nil {
			held.key = existing.key
		}
		held.poisoned = held.poisoned || existing.poisoned
	case errors.Is(err, ErrGkmKeyMissing):
	default:
		return err
	}
	encoded, err := held.encode()
	if err != nil {
		return err
	}
	defer clear(encoded)
	if err := self.args.Secrets.Put(gkmGenerationRecordName(repoId, rotate.GetGeneration()), encoded); err != nil {
		return err
	}
	// a directory writer that waits before its rotation looks again (gkm_directory.go)
	self.generationWaits.held(repoId)
	return nil
}

// A repo's pins (R8, 6.2.6): its group, the newest epoch this device adopted with its epoch_authenticator and its
// header, and the newest generation it holds with its commitment. KEYS-M2-23 compares them with HeadCheck's.
type gkmRepoPins struct {
	groupId Id
	// 0 with no authenticator: this device is no leaf, or has adopted none
	epoch              uint64
	epochAuthenticator []byte
	// the adopted epoch's GkmCommitHeader, encoded: the floor of the next commit's pin and generation (R2)
	epochHeader []byte
	generation  uint64
	commitment  []byte
}

// version | group_id | u64 epoch | u16 length | authenticator | u16 length | header | u64 generation | u16 length |
// commitment.
func (self *gkmRepoPins) encode() []byte {
	encoded := []byte{gkmRecordVersion}
	encoded = append(encoded, self.groupId.Bytes()...)
	encoded = binary.BigEndian.AppendUint64(encoded, self.epoch)
	for _, field := range [][]byte{self.epochAuthenticator, self.epochHeader} {
		encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(field)))
		encoded = append(encoded, field...)
	}
	encoded = binary.BigEndian.AppendUint64(encoded, self.generation)
	encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(self.commitment)))
	return append(encoded, self.commitment...)
}

// A pins record's fields.
func decodeGkmRepoPins(encoded []byte) (*gkmRepoPins, error) {
	malformed := fmt.Errorf("%w: a pins record", ErrGkmMalformed)
	remaining := encoded
	failed := false
	take := func(byteCount int) []byte {
		if failed || len(remaining) < byteCount {
			failed = true
			return nil
		}
		taken := remaining[:byteCount]
		remaining = remaining[byteCount:]
		return taken
	}
	takeUint64 := func() uint64 {
		taken := take(8)
		if taken == nil {
			return 0
		}
		return binary.BigEndian.Uint64(taken)
	}
	takeField := func() []byte {
		length := take(2)
		if length == nil {
			return nil
		}
		return bytes.Clone(take(int(binary.BigEndian.Uint16(length))))
	}
	if version := take(1); version == nil || version[0] != gkmRecordVersion {
		return nil, malformed
	}
	pins := &gkmRepoPins{}
	groupIdBytes := take(gkmIdByteCount)
	if groupIdBytes == nil {
		return nil, malformed
	}
	groupId, err := IdFromBytes(groupIdBytes)
	if err != nil {
		return nil, malformed
	}
	pins.groupId = groupId
	pins.epoch = takeUint64()
	pins.epochAuthenticator = takeField()
	pins.epochHeader = takeField()
	pins.generation = takeUint64()
	pins.commitment = takeField()
	if failed || len(remaining) != 0 {
		return nil, malformed
	}
	return pins, nil
}

// A repo's pins, or ErrGkmKeyMissing for a repo this device holds no group of.
func (self *GkmGroupClient) repoPins(repoId Id) (*gkmRepoPins, error) {
	encoded, err := self.getRecord(gkmRepoRecordName(repoId, "pins"))
	if err != nil {
		return nil, err
	}
	return decodeGkmRepoPins(encoded)
}

// Moves a repo's pins forward by edit, which sees the stored pins or, for a repo with none, a zero value. A pin
// that would fall, or a group that would change, is a fork alarm and nothing is written (R8): a re-formed group's
// new id is taken only along a verified GroupForm chain, by movePinsToReform (gkm_reform.go).
func (self *GkmGroupClient) advancePins(repoId Id, edit func(pins *gkmRepoPins)) error {
	stored, err := self.repoPins(repoId)
	if errors.Is(err, ErrGkmKeyMissing) {
		stored = &gkmRepoPins{}
	} else if err != nil {
		return err
	}
	next := *stored
	edit(&next)
	fell := next.epoch < stored.epoch || next.generation < stored.generation ||
		stored.groupId != (Id{}) && next.groupId != stored.groupId ||
		next.epoch == stored.epoch && 0 < len(stored.epochAuthenticator) && !bytes.Equal(next.epochAuthenticator, stored.epochAuthenticator) ||
		next.generation == stored.generation && 0 < len(stored.commitment) && !bytes.Equal(next.commitment, stored.commitment)
	if fell {
		self.alarm(&GkmAlarm{Kind: GkmAlarmHead, RepoId: repoId, GroupId: stored.groupId, Epoch: next.epoch, Generation: next.generation, Reason: GkmRefusalFork, Detail: "a pin that would fall or fork"})
		return fmt.Errorf("%w: a pin that would fall or fork", ErrGkmAuthOffChain)
	}
	if err := self.args.Secrets.Put(gkmRepoRecordName(repoId, "pins"), next.encode()); err != nil {
		return err
	}
	self.pinsMoved(repoId, stored, &next)
	return nil
}

// The group's MLS state as this sidecar last adopted it, or ErrMlsGroupUnknown for a sidecar that holds no leaf.
func (self *GkmGroupClient) loadGroup(groupId Id) (MlsGroup, error) {
	if self.args.Mls == nil {
		return nil, ErrMlsGroupUnknown
	}
	if !self.holdsState() {
		return nil, fmt.Errorf("%w: this process does not hold the network's state", ErrGkmUnavailable)
	}
	return self.args.Mls.LoadGroup(groupId)
}

// gen/<g> of a group, fetched and verified under the identity keys the state admits; ErrGkmKeyMissing when gkm
// holds none.
func (self *GkmGroupClient) fetchGeneration(ctx context.Context, state GkmAuthView, repoId Id, groupId Id, generation uint64) (*GkmGeneration, error) {
	signedBytes, err := self.fetchGenerationBytes(ctx, repoId, groupId, generation)
	if err != nil {
		return nil, err
	}
	// a re-formed group's ladder names its old group (gkm_reform.go)
	return self.parseServedGeneration(ctx, state, repoId, groupId, generation, signedBytes)
}

// Reads gen/<g> as signed, without choosing how to authenticate a re-formed group's ladder.
func (self *GkmGroupClient) fetchGenerationBytes(ctx context.Context, repoId Id, groupId Id, generation uint64) ([]byte, error) {
	if generation == 0 {
		return nil, fmt.Errorf("%w: generation 0", ErrGkmKeyMissing)
	}
	reply, err := self.generationPage(ctx, repoId, groupId, generation-1)
	if err != nil {
		return nil, err
	}
	if len(reply.GetGenerations()) == 0 {
		return nil, fmt.Errorf("%w: gkm holds no gen/%d", ErrGkmKeyMissing, generation)
	}
	return gkmSignedBytes(reply.GetGenerations()[0])
}

// A Welcome this device's commit owes its joiners: written to the keychain before the commit is uploaded, so a kill
// between the epoch's 200 and the Welcome's write loses nothing once this device returns.
type gkmOwedWelcome struct {
	epoch uint64
	// SHA-256 of the commit's MLSMessage: the Welcome is owed only if this commit holds the epoch
	commitSha256 []byte
	// the GkmWelcomeRequest, encoded
	request []byte
}

// A repo's pending-change record: KF1's draft until the group stands with its deliveries, the Welcomes owed, and the
// Welcomes of other leaves' Adds this device watches for, with the group and epoch they are current at.
type gkmPendingRecord struct {
	create       *gkmCreateDraft
	owedWelcomes []*gkmOwedWelcome
	// the watches hold only while this device's group is watchGroupId at watchEpoch (gkm_welcome_watch.go)
	watchGroupId   Id
	watchEpoch     uint64
	welcomeWatches []*gkmWelcomeWatch
}

// version | u32 length | [group_id | RK_1 | request] | u16 count | { u64 epoch | commit hash | u32 length | request }
// | group_id | u64 epoch | u16 count | { u64 epoch | u64 time_ms | u8 flags | u16 count | { sidecar_id } }. A record
// that ends after its owed Welcomes holds no watch. A bootstrap draft's request is empty (DraftGroup).
func (self *gkmPendingRecord) encode() []byte {
	encoded := []byte{gkmRecordVersion}
	create := []byte{}
	if self.create != nil {
		create = append(create, self.create.groupId.Bytes()...)
		create = append(create, self.create.repoKey...)
		create = append(create, self.create.request...)
	}
	encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(create)))
	encoded = append(encoded, create...)
	encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(self.owedWelcomes)))
	for _, owed := range self.owedWelcomes {
		encoded = binary.BigEndian.AppendUint64(encoded, owed.epoch)
		encoded = append(encoded, owed.commitSha256...)
		encoded = binary.BigEndian.AppendUint32(encoded, uint32(len(owed.request)))
		encoded = append(encoded, owed.request...)
	}
	if len(self.welcomeWatches) == 0 {
		return encoded
	}
	encoded = append(encoded, self.watchGroupId.Bytes()...)
	encoded = binary.BigEndian.AppendUint64(encoded, self.watchEpoch)
	encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(self.welcomeWatches)))
	for _, watch := range self.welcomeWatches {
		encoded = binary.BigEndian.AppendUint64(encoded, watch.epoch)
		encoded = binary.BigEndian.AppendUint64(encoded, uint64(watch.timeMs))
		flags := byte(0)
		if watch.unwelcomed {
			flags |= gkmWelcomeWatchUnwelcomed
		}
		encoded = append(encoded, flags)
		encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(watch.sidecarIds)))
		for _, sidecarId := range watch.sidecarIds {
			encoded = append(encoded, sidecarId.Bytes()...)
		}
	}
	return encoded
}

// A pending record's fields.
func decodeGkmPendingRecord(encoded []byte) (*gkmPendingRecord, error) {
	malformed := fmt.Errorf("%w: a pending record", ErrGkmMalformed)
	remaining := encoded
	failed := false
	take := func(byteCount int) []byte {
		if failed || byteCount < 0 || len(remaining) < byteCount {
			failed = true
			return nil
		}
		taken := remaining[:byteCount]
		remaining = remaining[byteCount:]
		return taken
	}
	takeUint := func(byteCount int) uint64 {
		taken := take(byteCount)
		if taken == nil {
			return 0
		}
		padded := make([]byte, 8)
		copy(padded[8-byteCount:], taken)
		return binary.BigEndian.Uint64(padded)
	}
	if version := take(1); version == nil || version[0] != gkmRecordVersion {
		return nil, malformed
	}
	record := &gkmPendingRecord{}
	if create := take(int(takeUint(4))); 0 < len(create) {
		// exactly a group and RK_1 is a bootstrap draft, no request signed yet
		if len(create) < gkmIdByteCount+gkmRepoKeyByteCount {
			return nil, malformed
		}
		groupId, err := IdFromBytes(create[:gkmIdByteCount])
		if err != nil {
			return nil, malformed
		}
		record.create = &gkmCreateDraft{
			groupId: groupId,
			repoKey: bytes.Clone(create[gkmIdByteCount : gkmIdByteCount+gkmRepoKeyByteCount]),
			request: bytes.Clone(create[gkmIdByteCount+gkmRepoKeyByteCount:]),
		}
	}
	for count := takeUint(2); 0 < count && !failed; count -= 1 {
		owed := &gkmOwedWelcome{epoch: takeUint(8)}
		owed.commitSha256 = bytes.Clone(take(gkmDigestByteCount))
		owed.request = bytes.Clone(take(int(takeUint(4))))
		record.owedWelcomes = append(record.owedWelcomes, owed)
	}
	if !failed && 0 < len(remaining) {
		groupId, err := IdFromBytes(take(gkmIdByteCount))
		if err != nil {
			return nil, malformed
		}
		record.watchGroupId = groupId
		record.watchEpoch = takeUint(8)
		for count := takeUint(2); 0 < count && !failed; count -= 1 {
			watch := &gkmWelcomeWatch{epoch: takeUint(8), timeMs: int64(takeUint(8))}
			flags := take(1)
			watch.unwelcomed = flags != nil && flags[0]&gkmWelcomeWatchUnwelcomed != 0
			for idCount := takeUint(2); 0 < idCount && !failed; idCount -= 1 {
				sidecarId, err := IdFromBytes(take(gkmIdByteCount))
				if err != nil {
					return nil, malformed
				}
				watch.sidecarIds = append(watch.sidecarIds, sidecarId)
			}
			record.welcomeWatches = append(record.welcomeWatches, watch)
		}
	}
	if failed || len(remaining) != 0 {
		return nil, malformed
	}
	return record, nil
}

// The repo's pending record, empty for none.
func (self *gkmGroupManager) pendingRecord() (*gkmPendingRecord, error) {
	encoded, err := self.client.getRecord(gkmRepoRecordName(self.repoId, "pending"))
	if errors.Is(err, ErrGkmKeyMissing) {
		return &gkmPendingRecord{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer clear(encoded)
	return decodeGkmPendingRecord(encoded)
}

// Keeps the repo's pending record, or removes it once it holds nothing.
func (self *gkmGroupManager) putPendingRecord(record *gkmPendingRecord) error {
	name := gkmRepoRecordName(self.repoId, "pending")
	if record.create == nil && len(record.owedWelcomes) == 0 && len(record.welcomeWatches) == 0 {
		return self.client.args.Secrets.Delete(name)
	}
	encoded := record.encode()
	defer clear(encoded)
	return self.client.args.Secrets.Put(name, encoded)
}

// Records the Welcome a commit to epoch will owe, before the commit is uploaded.
func (self *gkmGroupManager) oweWelcome(epoch uint64, commit []byte, request *protocol.GkmWelcomeRequest) error {
	requestBytes, err := proto.MarshalOptions{Deterministic: true}.Marshal(request)
	if err != nil {
		return err
	}
	record, err := self.pendingRecord()
	if err != nil {
		return err
	}
	commitSha256 := sha256.Sum256(commit)
	record.owedWelcomes = slices.DeleteFunc(record.owedWelcomes, func(owed *gkmOwedWelcome) bool { return owed.epoch == epoch })
	record.owedWelcomes = append(record.owedWelcomes, &gkmOwedWelcome{epoch: epoch, commitSha256: commitSha256[:], request: requestBytes})
	return self.putPendingRecord(record)
}

// Drops the Welcome owed for epoch: its commit lost the epoch, or its Welcome stands.
func (self *gkmGroupManager) dropOwedWelcome(epoch uint64) error {
	record, err := self.pendingRecord()
	if err != nil {
		return err
	}
	kept := slices.DeleteFunc(slices.Clone(record.owedWelcomes), func(owed *gkmOwedWelcome) bool { return owed.epoch == epoch })
	if len(kept) == len(record.owedWelcomes) {
		return nil
	}
	record.owedWelcomes = kept
	return self.putPendingRecord(record)
}

// 6.2.4's welcome step, and its resumption after a kill: each Welcome this device owes is written, with its
// pointers, if its own commit holds the epoch; one whose commit lost the epoch, or never landed, is dropped, since a
// staged commit that dies is made again. gkm writes welcome/<n> and each pointer If-None-Match, equal bytes
// answering success, so a repeat finishes what a crash left. While a fork stops the log each stays owed.
func (self *gkmGroupManager) writeOwedWelcomes(ctx context.Context, groupId Id) error {
	client := self.client
	if client.authForked() {
		return nil
	}
	record, err := self.pendingRecord()
	if err != nil {
		return err
	}
	for _, owed := range slices.Clone(record.owedWelcomes) {
		standing, err := client.args.Api.Epochs(ctx, self.repoId, groupId, owed.epoch-1)
		if err != nil {
			return err
		}
		mine := false
		if entries := standing.GetEpochs(); 0 < len(entries) && entries[0].GetEpoch() == owed.epoch {
			commitSha256 := sha256.Sum256(entries[0].GetObject().GetCommit())
			mine = bytes.Equal(commitSha256[:], owed.commitSha256)
		}
		if mine {
			request := &protocol.GkmWelcomeRequest{}
			if err := proto.Unmarshal(owed.request, request); err != nil {
				return fmt.Errorf("%w: an owed Welcome", ErrGkmMalformed)
			}
			if err := client.args.Api.UploadWelcome(ctx, self.repoId, groupId, owed.epoch, request); err != nil && !IsGkmStatus(err, http.StatusConflict) {
				// a 409 is a Welcome that already stands for the epoch, which only this uploader wrote
				return err
			}
		}
		if err := self.dropOwedWelcome(owed.epoch); err != nil {
			return err
		}
	}
	return nil
}

// The repo among those this sidecar reads whose newest GroupForm names groupId, which a Welcome's pointer does not
// say. What gkm answers here binds nothing: a wrong repo fails at the GenWrap, whose KEK and gen/<g> name the repo.
func (self *GkmGroupClient) repoOfGroup(ctx context.Context, groupId Id) (Id, bool, error) {
	repoIds, err := self.heldRepoIds()
	if err != nil {
		return Id{}, false, err
	}
	for _, repoId := range repoIds {
		if pins, err := self.repoPins(repoId); err == nil && pins.groupId == groupId {
			return repoId, true, nil
		}
	}
	if self.args.ReaderRepoIds == nil {
		return Id{}, false, nil
	}
	for _, repoId := range self.args.ReaderRepoIds() {
		signed, err := self.serviceForm(ctx, repoId, Id{})
		if err != nil {
			if _, refused := GkmErrorOf(err); refused {
				continue
			}
			return Id{}, false, err
		}
		if signed != nil {
			form := &protocol.GroupForm{}
			if err := proto.Unmarshal(signed.GetBody(), form); err == nil && bytes.Equal(form.GetGroupId(), groupId.Bytes()) {
				return repoId, true, nil
			}
		}
	}
	return Id{}, false, nil
}

// Whether groupId is the repo's group: the group of its pins where this device holds them, else the group its newest
// GroupForm at gkm names, a re-form's included, which joinInFlow follows along a verified form chain. What gkm answers
// binds nothing, as repoOfGroup's rule says.
func (self *GkmGroupClient) isGroupOfRepo(ctx context.Context, repoId Id, groupId Id) (bool, error) {
	if pins, err := self.repoPins(repoId); err == nil && pins.groupId == groupId {
		return true, nil
	} else if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
		return false, err
	}
	signed, err := self.serviceForm(ctx, repoId, Id{})
	if err != nil {
		if _, refused := GkmErrorOf(err); refused {
			return false, nil
		}
		return false, err
	}
	if signed == nil {
		return false, nil
	}
	form := &protocol.GroupForm{}
	if err := proto.Unmarshal(signed.GetBody(), form); err != nil {
		return false, nil
	}
	return bytes.Equal(form.GetGroupId(), groupId.Bytes()), nil
}

// KF2's joiner (the welcome hint's work, and each resync's): takes each Welcome gkm holds for this sidecar. Of the
// pointers for one group it takes the one with the highest epoch above the newest it reached and skips the rest: a
// lower one names a leaf a later Remove took out, or an epoch at or below its pin (I-16). Returns the repos joined.
// On an unconfirmed state, before the config follower stands, it takes the config group's Welcome alone (QD-817), and
// every other group's waits for a verified state.
func (self *GkmGroupClient) JoinWelcomes(ctx context.Context) ([]Id, error) {
	if self.args.Mls == nil {
		return nil, nil
	}
	state, configRepoId, confirmed, err := self.joiningState()
	if err != nil {
		return nil, err
	}
	entries, err := self.args.Api.Welcomes(ctx)
	if err != nil {
		return nil, err
	}
	groupIdEntries := map[Id]*protocol.GkmWelcomeEntry{}
	groupIds := []Id{}
	for _, entry := range entries {
		groupId, err := IdFromBytes(entry.GetPointer().GetGroupId())
		if err != nil {
			continue
		}
		best, ok := groupIdEntries[groupId]
		if !ok {
			groupIds = append(groupIds, groupId)
		}
		if !ok || best.GetPointer().GetEpoch() < entry.GetPointer().GetEpoch() {
			groupIdEntries[groupId] = entry
		}
	}
	joinedRepoIds := []Id{}
	errs := []error{}
	for _, groupId := range groupIds {
		var repoId Id
		var found bool
		if confirmed {
			repoId, found, err = self.repoOfGroup(ctx, groupId)
		} else {
			// an unconfirmed state looks at the config repo alone
			repoId = configRepoId
			found, err = self.isGroupOfRepo(ctx, configRepoId, groupId)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if !found {
			continue
		}
		manager := self.manager(repoId)
		joined, err := func() (bool, error) {
			manager.flowLock.Lock()
			defer manager.flowLock.Unlock()
			return manager.joinInFlow(ctx, state, groupId, groupIdEntries[groupId])
		}()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if joined {
			joinedRepoIds = append(joinedRepoIds, repoId)
			vaultSupport{log: self.args.SupportLog}.groupJoined()
		}
	}
	return joinedRepoIds, errors.Join(errs...)
}

// One Welcome join (§10.6's two phases): the Welcome gives the epoch's exporter and so KEK_n; GenWrap_n gives
// RK_g, accepted only against gen/<g>'s C_g, the generation itself judged by the rotation checks; K_groupinfo of
// the generation the epoch names opens the sealed GroupInfo; and only then does the engine verify the GroupInfo's
// signature and tree against the Welcome. Nothing the Welcome or gkm says is trusted before those pass.
func (self *gkmGroupManager) joinInFlow(ctx context.Context, state GkmAuthView, groupId Id, entry *protocol.GkmWelcomeEntry) (bool, error) {
	client := self.client
	epoch := entry.GetPointer().GetEpoch()
	if pins, err := client.repoPins(self.repoId); err == nil {
		if pins.groupId != groupId {
			// another group of the repo: a re-form's, followed first along a form chain this device verifies
			// (gkm_reform.go), so a Welcome taken before a sync joins; any other group is no join
			adopted, err := self.adoptReformInFlow(ctx, state)
			if errors.Is(err, ErrGkmWait) || err == nil && !adopted {
				return false, nil
			}
			if err != nil {
				return false, err
			}
			if pins, err = client.repoPins(self.repoId); err != nil {
				return false, err
			}
			if pins.groupId != groupId {
				return false, nil
			}
		}
		if epoch <= pins.epoch {
			// an epoch at or below the one reached is no join
			return false, nil
		}
	} else if !errors.Is(err, ErrGkmKeyMissing) {
		return false, err
	}
	if err := self.startRecordsLog(state); err != nil {
		return false, err
	}
	pendingJoin, err := client.args.Mls.JoinWelcome(entry.GetWelcome())
	if err != nil {
		return false, err
	}
	if pendingJoin.GroupId() != groupId || pendingJoin.Epoch() != epoch {
		return false, fmt.Errorf("%w: a Welcome that is not its pointer's", ErrGkmAuthentication)
	}
	standing, err := client.args.Api.Epochs(ctx, self.repoId, groupId, epoch-1)
	if err != nil {
		return false, err
	}
	if len(standing.GetEpochs()) == 0 || standing.GetEpochs()[0].GetEpoch() != epoch {
		return false, fmt.Errorf("%w: gkm holds no epoch %d for a Welcome", ErrGkmKeyMissing, epoch)
	}
	object := standing.GetEpochs()[0].GetObject()
	// the commit's header as its clear framing shows it; gkm's copy where the commit is no member's
	headerBytes := []byte{}
	if parsed, err := ParseMlsHeader(object.GetCommit()); err == nil {
		headerBytes = parsed.AuthenticatedData
	} else {
		encoded, err := proto.MarshalOptions{Deterministic: true}.Marshal(object.GetHeader())
		if err == nil {
			headerBytes = encoded
		}
	}
	header := &protocol.GkmCommitHeader{}
	if err := proto.Unmarshal(headerBytes, header); err != nil || header.GetGeneration() == 0 {
		return false, fmt.Errorf("%w: epoch %d names no generation to join with", ErrGkmKeyMissing, epoch)
	}
	held, err := self.judgedGeneration(ctx, state, groupId, header.GetGeneration())
	if err != nil {
		return false, err
	}
	if held.poisoned {
		return false, fmt.Errorf("%w: epoch %d carries a poisoned generation", ErrGkmCommitRefused, epoch)
	}
	kek, err := MlsKek(pendingJoin, self.repoId)
	if err != nil {
		return false, err
	}
	key, err := OpenGkmGenWrap(held.generation, groupId, epoch, kek, object.GetGenWrap())
	clear(kek)
	if err != nil {
		return false, err
	}
	sealedGroupInfo, groupInfoGeneration := object.GetSealedGroupInfo(), object.GetGroupInfoGeneration()
	if len(sealedGroupInfo) == 0 {
		// above 16 leaves the GroupInfo rides group-info, asked for by epoch
		groupInfoObject, err := client.args.Api.GroupInfo(ctx, self.repoId, groupId, &epoch)
		if err != nil {
			return false, err
		}
		if groupInfoObject.GetEpoch() != epoch || len(groupInfoObject.GetSealedGroupInfo()) == 0 {
			return false, fmt.Errorf("%w: no GroupInfo of epoch %d yet", ErrGkmKeyMissing, epoch)
		}
		sealedGroupInfo, groupInfoGeneration = groupInfoObject.GetSealedGroupInfo(), groupInfoObject.GetGeneration()
	}
	groupInfoKey := key
	if groupInfoGeneration != header.GetGeneration() {
		other, err := client.heldGeneration(self.repoId, groupInfoGeneration)
		if err != nil {
			return false, err
		}
		if other.key == nil {
			return false, fmt.Errorf("%w: generation %d, which seals the GroupInfo", ErrGkmKeyMissing, groupInfoGeneration)
		}
		groupInfoKey = other.key
	}
	groupInfo, err := OpenGkmGroupInfo(groupInfoKey, groupId, epoch, sealedGroupInfo)
	if err != nil {
		return false, err
	}
	group, err := pendingJoin.Complete(groupInfo)
	if err != nil {
		return false, err
	}
	if err := client.putHeldGeneration(self.repoId, &gkmHeldGeneration{generation: held.generation, key: key}); err != nil {
		return false, err
	}
	epochAuthenticator := group.EpochAuthenticator()
	err = client.advancePins(self.repoId, func(pins *gkmRepoPins) {
		pins.groupId = groupId
		pins.epoch = epoch
		pins.epochAuthenticator = epochAuthenticator
		pins.epochHeader = headerBytes
		if pins.generation < header.GetGeneration() {
			pins.generation = header.GetGeneration()
			pins.commitment = key.Commitment()
		}
	})
	if err != nil {
		return false, err
	}
	// the ladder below the generation the epoch carried (KF2). A failure leaves the join standing: the next read of
	// an older generation walks again
	self.walkLadderForLater(ctx, state, groupId)
	if lastResort, ok := pendingJoin.(MlsLastResortJoin); ok && lastResort.LastResort() {
		// its leaf's HPKE key is every other Welcome's that package serves: a path at once, and a new package
		if err := self.noteLastResortJoin(); err != nil {
			return false, err
		}
	}
	return true, nil
}

// The granting device's first wrap (KF2's wrapped row): one LATE delivery of the newest generation to an agent, or
// in the config and directory groups to a wrapped member device, at once, under the late delivery's checks.
func (self *GkmGroupClient) DeliverFirstWrap(ctx context.Context, repoId Id, sidecarId Id) error {
	manager := self.manager(repoId)
	manager.flowLock.Lock()
	defer manager.flowLock.Unlock()
	return manager.deliverLateInFlow(ctx, "s:"+hex.EncodeToString(sidecarId.Bytes()))
}

// The repo this device holds whose group is groupId.
func (self *GkmGroupClient) heldRepoOfGroup(groupId Id) (Id, bool) {
	repoIds, err := self.heldRepoIds()
	if err != nil {
		return Id{}, false
	}
	for _, repoId := range repoIds {
		if pins, err := self.repoPins(repoId); err == nil && pins.groupId == groupId {
			return repoId, true
		}
	}
	return Id{}, false
}

// Takes gkm's hints (§10.14): pending runs the engine, the granting device at once and every other writer after
// PendingCommitDelay plus jitter, then the drop key's renewal, since gkm hints pending to a repo's writers when its
// drop key has under 7 days left (§10.6's drop keys row); welcome joins; wrap-pending answers with a late delivery
// after its own wait; and each resync runs all three for every repo held, so a lost hint costs at most the resync
// interval. A hint is only a wake: whatever it names is refetched and verified. commit catches up or resyncs (KF5,
// gkm_sync.go), and one naming a group this device holds none of has it look for the held repo a re-form gave that
// group, whose form it follows at once (takeCommitHint); a resync also runs each repo's due self-update and its drop
// key's renewal. Each wake's work runs on its own goroutine until ctx ends, one at a time per repo and kind, so a wait
// never holds the intake and a repeated hint piles nothing up.
//
// In KeyDelivery mode pending names a group: one this device holds takes what gkm holds past it at once, a delivery
// to it among them, and then, where it would hand something on (KeyDeliveryPending: a LATE delivery to a holder the
// newest claim did not reach, a rotation), the granting device answers at once and every other holder after
// PendingCommitWait, whose PUT then meets the granting device's delivery (KF2, KF3); one it holds nothing of may carry
// a first wrap or a creation's STAGED delivery to it, so each readable repo it holds nothing of takes what stands for
// it at once and then waits as a held one does.
func (self *GkmGroupClient) AttachHints(ctx context.Context, hints *GkmHints) {
	if hints == nil {
		return
	}
	hints.setWorkWait(self.args.beforeWork)
	// before any write asks: a group whose repo isn't known counts as shared with somebody else (HeadStopState.SealAllowed)
	if err := self.LoadHeads(); err != nil {
		self.logFlowError("heads", err)
		go self.loadHeadsAgain(ctx)
	}
	state := func() GkmAuthView {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.hintsCtx = ctx
		return self.state
	}()
	if state != nil {
		go self.runHintItem(ctx, func() { self.forgetShredded(ctx, state) })
	}
	pending := func(repoId Id) {
		self.hintTask(ctx, "pending", repoId, func() {
			var granting bool
			if !self.runHintItem(ctx, func() {
				changes, isGranting, err := self.Pending(ctx, repoId)
				// With no changes of its own, this device still processes what gkm holds past its epoch.
				granting = err != nil || changes.Empty() || isGranting
			}) {
				return
			}
			if self.wait(ctx, self.PendingCommitWait(granting)) != nil {
				return
			}
			self.runHintItem(ctx, func() {
				self.logFlowError("pending", self.RunPending(ctx, repoId))
				// A drop key nearing expiry renews whatever the generation's age (QD-065).
				self.logFlowError("drop key renewal", self.RenewDropKey(ctx, repoId))
			})
		})
	}
	if self.args.Mls == nil {
		if self.args.RecoveryKeyAt != nil {
			go self.followRecoveryBinding(ctx)
		}
		wakeRebind := func() {
			select {
			case self.rebindWake <- struct{}{}:
			default:
			}
		}
		syncReadable := func(ctx context.Context) {
			wakeRebind()
			if self.args.ReaderRepoIds == nil {
				return
			}
			// an agent repo its member's enclave created and no device has formed yet (DESIGN-COMPUTE §16.6)
			self.hintWork(ctx, gkmHintWorkForm, Id{}, func() {
				self.logFlowError("form", self.FormAgentRepos(ctx))
			})
			for _, repoId := range self.args.ReaderRepoIds() {
				self.hintWork(ctx, "sync", repoId, func() {
					self.logFlowError("sync", self.SyncRepo(ctx, repoId))
					self.logFlowError("pending", self.RunPending(ctx, repoId))
					self.logFlowError("drop key renewal", self.RenewDropKey(ctx, repoId))
				})
			}
		}
		pendingDelivery := func(ctx context.Context, repoId Id) {
			self.hintTask(ctx, "pending", repoId, func() {
				var granting bool
				if !self.runHintItem(ctx, func() {
					pending, isGranting, err := self.KeyDeliveryPending(ctx, repoId)
					granting = err != nil || !pending || isGranting
				}) {
					return
				}
				if self.wait(ctx, self.PendingCommitWait(granting)) != nil {
					return
				}
				self.runHintItem(ctx, func() {
					self.logFlowError("sync", self.SyncRepo(ctx, repoId))
					self.logFlowError("pending", self.RunPending(ctx, repoId))
					self.logFlowError("drop key renewal", self.RenewDropKey(ctx, repoId))
				})
			})
		}
		// each readable repo this device holds no group of: what a pending wake about a group it does not hold may
		// bring, a first wrap or a creation's STAGED delivery to it, which the pending work takes first, and then waits
		// as for any group before it answers another's late ask
		pendingUnheld := func(ctx context.Context) {
			if self.args.ReaderRepoIds == nil {
				return
			}
			for _, repoId := range self.args.ReaderRepoIds() {
				if _, err := self.repoPins(repoId); errors.Is(err, ErrGkmKeyMissing) {
					pendingDelivery(ctx, repoId)
				}
			}
		}
		hints.AddResync(func(ctx context.Context) {
			self.logFlowError("heads", self.LoadHeads())
			syncReadable(ctx)
		})
		hints.SetHandler(protocol.GkmHintKind_GKM_HINT_PENDING, func(ctx context.Context, wake *GkmHintWake) {
			if wake.GroupId == nil {
				syncReadable(ctx)
				return
			}
			wakeRebind()
			if repoId, ok := self.heldRepoOfGroup(*wake.GroupId); ok {
				pendingDelivery(ctx, repoId)
				return
			}
			pendingUnheld(ctx)
		})
		hints.SetHandler(protocol.GkmHintKind_GKM_HINT_COMMIT, self.takeCommitHint)
		hints.SetHandler(protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, func(ctx context.Context, wake *GkmHintWake) {
			if wake.GroupId != nil && wake.Recipient != "" {
				if repoId, ok := self.heldRepoOfGroup(*wake.GroupId); ok {
					self.hintWork(ctx, "deliver:"+wake.Recipient, repoId, func() {
						self.logFlowError("deliver", self.DeliverLate(ctx, repoId, wake.Recipient))
					})
				}
			}
		})
		return
	}
	hints.SetHandler(protocol.GkmHintKind_GKM_HINT_PENDING, func(ctx context.Context, wake *GkmHintWake) {
		if wake.GroupId == nil {
			// a repo with no group yet, which a sidecar with no leaf created (QD-638)
			self.hintWork(ctx, gkmHintWorkForm, Id{}, func() {
				self.logFlowError("form", self.FormAgentRepos(ctx))
			})
			return
		}
		if repoId, ok := self.heldRepoOfGroup(*wake.GroupId); ok {
			pending(repoId)
		}
	})
	hints.SetHandler(protocol.GkmHintKind_GKM_HINT_WELCOME, func(ctx context.Context, wake *GkmHintWake) {
		joinedRepoIds, err := self.JoinWelcomes(ctx)
		self.logFlowError("welcome", err)
		self.selfUpdateJoined(ctx, joinedRepoIds)
	})
	hints.SetHandler(protocol.GkmHintKind_GKM_HINT_COMMIT, self.takeCommitHint)
	hints.SetHandler(protocol.GkmHintKind_GKM_HINT_WRAP_PENDING, func(ctx context.Context, wake *GkmHintWake) {
		if wake.GroupId == nil {
			return
		}
		repoId, ok := self.heldRepoOfGroup(*wake.GroupId)
		if !ok {
			return
		}
		if wake.Recipient == "" {
			// a waiting leaf's want, or a resync's (H2): the Remove it waits on, and the GroupInfo above 16 leaves
			self.hintWork(ctx, "want", repoId, func() {
				self.logFlowError("want", self.AnswerWant(ctx, repoId))
			})
			return
		}
		recipient := wake.Recipient
		self.hintWork(ctx, "wrap-pending:"+recipient, repoId, func() {
			self.logFlowError("wrap-pending", self.DeliverLate(ctx, repoId, recipient))
		})
	})
	hints.AddResync(func(ctx context.Context) {
		self.logFlowError("heads", self.LoadHeads())
		joinedRepoIds, err := self.JoinWelcomes(ctx)
		self.logFlowError("welcome", err)
		self.selfUpdateJoined(ctx, joinedRepoIds)
		self.hintWork(ctx, gkmHintWorkForm, Id{}, func() {
			self.logFlowError("form", self.FormAgentRepos(ctx))
		})
		repoIds, err := self.heldRepoIds()
		if err != nil {
			return
		}
		for _, repoId := range repoIds {
			// catch-up or resync first, then the changes this device may commit, its self-update and a drop key's
			// renewal, one repo's work at a time
			self.hintWork(ctx, "sync", repoId, func() {
				self.logFlowError("sync", self.SyncRepo(ctx, repoId))
				self.logFlowError("self-update", self.RunSelfUpdate(ctx, repoId))
				self.logFlowError("drop key renewal", self.RenewDropKey(ctx, repoId))
			})
			pending(repoId)
		}
	})
}

// QD-638's member step: for each repo this device reads and holds no group of whose creator holds no leaf, a
// tagged or ephemeral sidecar, the device judges the repo's RepoCreate at its state (GkmFormsAgentRepo) and, when it
// may form the group and gkm holds no form of the repo yet, runs KF1's steps 2 to 4 as the group's creator: the
// owner marker, the form, epoch 0 with its own leaf, generation 1 and its deliveries, the agent's ReaderWrap among
// them. The agent activates the repo once it holds generation 1, and every other holder is the pending engine's, as
// for any repo. A RepoCreate this device refuses is alarmed once per state and left keying; a race another device won
// ends this one's creation (ErrGkmGroupFormed), which is no error here. A device that holds no leaf forms nothing.
// In KeyDelivery mode a tagged creator forms its own repo's group, so the step takes an enclave's agent repos alone,
// whose creator signs no GroupForm in any mode (DESIGN-COMPUTE §16.6). A creation of its own that a kill or a lost
// answer cut short is finished here too, though its group stands: no other device can stage generation 1's deliveries,
// and gkm takes no other delivery while the repo is keying.
func (self *GkmGroupClient) FormAgentRepos(ctx context.Context) error {
	if self.args.ReaderRepoIds == nil {
		return nil
	}
	state, err := self.currentState()
	if err != nil {
		return err
	}
	errs := []error{}
	for _, repoId := range self.args.ReaderRepoIds() {
		unfinished, err := self.manager(repoId).createUnfinished()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if _, err := self.repoPins(repoId); err == nil && !unfinished {
			continue
		} else if err != nil && !errors.Is(err, ErrGkmKeyMissing) {
			errs = append(errs, err)
			continue
		}
		agentRepo, err := GkmFormsAgentRepo(state, repoId, self.args.SidecarId, self.clock.Now())
		if errors.Is(err, ErrGkmNoRepo) {
			continue
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if self.KeyDeliveryOnly() && !agentRepo.Enclave {
			continue
		}
		if agentRepo.Verdict.Refused {
			if self.noteAgentRepoRefused(repoId, state.Pin().GetVersion()) {
				self.alarm(&GkmAlarm{
					Kind: GkmAlarmRefused, RepoId: repoId, SidecarId: agentRepo.CreatorId,
					Reason: agentRepo.Verdict.Reason, Detail: agentRepo.Verdict.Detail,
				})
			}
			continue
		}
		if !agentRepo.Form {
			continue
		}
		if !unfinished {
			signed, err := self.serviceForm(ctx, repoId, Id{})
			if err != nil && !IsGkmStatus(err, http.StatusNotFound) {
				errs = append(errs, err)
				continue
			}
			// a 404 may be the one gkm cached for 5 s as this device asked ahead of the placement (§11.8's resolve row):
			// the group's POST reads the placement anew, and is told of another's group by a 409
			if signed != nil {
				// formed already: this device joins by its Welcome
				continue
			}
		}
		repo := state.Repo(repoId)
		groupArgs := &GkmCreateGroupArgs{NetworkId: self.args.NetworkId, RepoId: repoId, Kind: repo.GetKind()}
		if ownerMemberId, err := IdFromBytes(repo.GetOwnerMemberId()); err == nil {
			groupArgs.OwnerMemberId = &ownerMemberId
		}
		_, err = self.CreateGroup(ctx, groupArgs)
		if err != nil && !errors.Is(err, ErrGkmGroupFormed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// Whether a refusal of repoId's RepoCreate at the state of version is new, and so alarmed: once per repo and state.
func (self *GkmGroupClient) noteAgentRepoRefused(repoId Id, version uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.agentRepoRefusedVersions == nil {
		self.agentRepoRefusedVersions = map[Id]uint64{}
	}
	if refused, ok := self.agentRepoRefusedVersions[repoId]; ok && version <= refused {
		return false
	}
	self.agentRepoRefusedVersions[repoId] = version
	return true
}

// Runs a dispatched hint's finite work under the active generation's permission.
func (self *GkmGroupClient) runHintItem(ctx context.Context, work func()) bool {
	release, err := self.args.beforeWork.begin(ctx)
	if err != nil {
		return false
	}
	defer release()
	work()
	return true
}

// Starts a finite hint operation. The worker takes admission after dispatch, on its own goroutine.
func (self *GkmGroupClient) hintWork(ctx context.Context, kind string, repoId Id, work func()) {
	self.hintTask(ctx, kind, repoId, func() { self.runHintItem(ctx, work) })
}

// Coalesces work by repo. A native sync or pending wake arriving during a pass may carry the first delivery for a
// device that was still waiting at that pass, so run it once more; and so does the look for a hinted group's repo,
// since a group queued as its pass ends would otherwise wait for the next hint (followHintedGroups).
// A task that waits for a clock takes admission around each actual operation.
func (self *GkmGroupClient) hintTask(ctx context.Context, kind string, repoId Id, work func()) {
	key := kind + ":" + gkmPathId(repoId)
	self.stateLock.Lock()
	if _, running := self.hintWorkKeys[key]; running {
		if (kind == "sync" || kind == "pending" || kind == gkmHintWorkForm) && self.KeyDeliveryOnly() || kind == gkmHintWorkHintedGroups {
			self.hintWorkKeys[key] = true
		}
		self.stateLock.Unlock()
		return
	}
	self.hintWorkKeys[key] = false
	self.stateLock.Unlock()
	go func() {
		for {
			if ctx.Err() == nil {
				work()
			}
			self.stateLock.Lock()
			if ctx.Err() != nil || !self.hintWorkKeys[key] {
				delete(self.hintWorkKeys, key)
				self.stateLock.Unlock()
				return
			}
			self.hintWorkKeys[key] = false
			self.stateLock.Unlock()
		}
	}()
}

// The barriers of a late ask's follow-up, keyed by its repo: where an ask would start one, on the asking flow's
// goroutine, a follow-up of the repo that already runs taking it in, and where one ends.
const (
	gkmBarrierLateAskFollow    = "gkm.late-ask.follow"
	gkmBarrierLateAskFollowEnd = "gkm.late-ask.follow.end"
)

// After a late ask (askLate), the repo is synced again as soon as the next ask may go, while its newest generation is
// still held without its key, which asks again (DESIGN-DETAILS 6.2.4's asker row: with since its first ask, at most
// once a LateAskInterval, which gkm reads to widen its hint to other holders after its LateAskWidenAge) and not at
// whatever next syncs the repo, which may be the hourly resync. An ask's wrap-pending hint is lossy: a holder's push
// batch keeps the bytes of each distinct hint of its per-client gkm topic only up to the topic's TopicHintBodyCount
// (pushservice's publisher), a reset carries no hint's bytes, gkm at a state that cannot answer yet hints nobody, and
// gkm, its host's client lookup or Redis may lose one, each leaving the ask a resync at that holder, and a resync
// delivers to the holders that joined since a claim (answerLateInFlow), not to one the claim held whose rotator passed
// it for want of a ReaderKey, as a re-former's rotation passes a device that published its key late: that holder's asks
// alone bring its delivery. One follow-up runs a repo at a time, an ask made meanwhile following on in it at that ask's
// own time (lateAskWake). The follow-ups of an ask end once its first is a ResyncInterval old, from when the resyncs
// ask, or a LateAskInterval old where that is longer, so a lost hint is asked again once at least: neither the
// follow-up nor an ask its last sync makes starts another past that age. An ask is judged at now, when it was made, the
// time the late asks hold it by (GkmLateAsks.Ask), and not by the clock once its answer is back: a slow answer would
// carry an ask made within the hour past that age, and it would start no follow-up. None runs without hints attached,
// where the caller's syncs ask.
func (self *GkmGroupClient) followLateAsk(repoId Id, since time.Time, now time.Time) {
	ctx := func() context.Context {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.hintsCtx
	}()
	if ctx == nil || self.settings.LateAskInterval <= 0 || self.lateAskFollowAge() <= now.Sub(since) {
		return
	}
	testHookBarrier(gkmBarrierLateAskFollow, gkmPathId(repoId))
	self.hintTask(ctx, "late-ask", repoId, func() {
		defer testHookBarrier(gkmBarrierLateAskFollowEnd, gkmPathId(repoId))
		for at := now.Add(self.settings.LateAskInterval); !at.IsZero(); {
			if self.waitUntil(ctx, at) != nil {
				return
			}
			at = time.Time{}
			self.runHintItem(ctx, func() { at = self.lateAskWake(ctx, repoId, since) })
		}
	})
}

// Whether err says that gkm has yet to answer for a repo of which this device holds nothing: no placement of it, no
// answer at all, or a refusal of this device where state, which it read of the same store's log, lists it among the
// repo's readers. gkm then judged by a state that is behind, as a holder's gate is for a moment after it signed a
// device's admission (StorageService.logLanded), and api's is after a grant (§8.9).
func (self *GkmGroupClient) repoUnanswered(ctx context.Context, state GkmAuthView, repoId Id, err error) bool {
	if IsGkmStatus(err, http.StatusNotFound) || gkmUnreachable(ctx, err) {
		return true
	}
	if ctx.Err() != nil || !IsGkmStatus(err, http.StatusForbidden) && !errors.Is(err, errGkmPeerRefused) {
		return false
	}
	_, reads := gkmFindId(state.RepoReaders(repoId), self.args.SidecarId)
	return reads
}

// After gkm answered that it has no placement of a repo this device holds nothing of yet, or gave no answer about it, or
// refused it on a state that is behind (repoUnanswered), the repo is synced again, as UnplacedRetryInterval says. The creator's delivery hints this device once, and a gkm that
// still keeps its 404 then has nothing for it; and a device that joins a network's store asks for the config's key once,
// at the state its rows-only pass reached (AuthUnconfirmed), maybe of a holder whose gkm has yet to load the network's
// state or whose connection just went. Without this the device would hold no key of the repo until the hourly resync,
// and the join would not end. One follow-up runs a repo at a time, and none without hints attached, where the caller's
// syncs ask.
func (self *GkmGroupClient) followUnplaced(repoId Id) {
	ctx := func() context.Context {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.hintsCtx
	}()
	if ctx == nil || self.settings.UnplacedRetryInterval <= 0 {
		return
	}
	self.hintTask(ctx, "unplaced", repoId, func() {
		for delay := self.settings.UnplacedRetryInterval; delay < self.settings.ResyncInterval; delay *= 2 {
			if self.wait(ctx, delay) != nil {
				return
			}
			var unplaced bool
			if !self.runHintItem(ctx, func() {
				if _, err := self.repoPins(repoId); !errors.Is(err, ErrGkmKeyMissing) {
					return
				}
				err := self.SyncRepo(ctx, repoId)
				self.logFlowError("unplaced repo", err)
				if state, stateErr := self.keyState(repoId); stateErr == nil {
					unplaced = self.repoUnanswered(ctx, state, repoId, err)
				}
			}) || !unplaced {
				return
			}
		}
	})
}

// Logs what a hint's flow ended with. A wait is the expected end of a flow whose turn has not come.
func (self *GkmGroupClient) logFlowError(flow string, err error) {
	if err != nil && self.log.V(1).Enabled() {
		self.log.Infof("[gkm]%s: %v", flow, err)
	}
}
