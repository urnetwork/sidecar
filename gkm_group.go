// gkm's client side of the groups one sidecar holds (KEYS-M2-20, KEYS-M2-21; DESIGN-DETAILS 6.2.4): one manager per
// repo's group, each flow single-flight, over what the device keeps of a repo in keychain.ur under gkm's namespace
// (§5.9, 6.2.2's names):
//
//	<repo_id>/gen/<g>    RK_g with gen/<g>'s Signed GenRotate bytes, which a re-form copies byte for byte
//	                     (plan-KEYS-reform-ladder rule 2), and whether this device holds g as poisoned
//	<repo_id>/draft      a rotation's RK' and its Signed GenRotate, written before anything is staged
//	<repo_id>/pins       the group and the newest generation held with its C_g; they never fall (R8, I-16)
//	<repo_id>/pending    KF1's draft; a bootstrap draft holds its group and RK_1 alone until CreateGroup signs it
//	                     (QD-824, gkm_create.go)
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
// purpose: to join the config group by a wrap (CurrentRepoKey and RepoKey's first wrap), and open the config repo's
// generation keys. Every other flow reads currentState, which never answers an unconfirmed state, so a seal, a
// rotation, an admission, and a key of any other repo refuse with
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
	"cmp"
	"context"
	"crypto/hpke"
	"crypto/rand"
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
	Generations(ctx context.Context, repoId Id, groupId Id, since uint64) (*protocol.GkmGenerationsReply, error)
	ClaimGeneration(ctx context.Context, repoId Id, groupId Id, generation uint64, rotate *bridge.Signed) error
	Wraps(ctx context.Context, repoId Id, groupId Id, generation uint64, query *GkmWrapsQuery) (*protocol.GkmWrapsReply, error)
	UploadWraps(ctx context.Context, repoId Id, groupId Id, generation uint64, commitment []byte, batch *protocol.GkmWrapBatch) (*protocol.GkmWrapBatchReply, error)
	UploadRecoveryWraps(ctx context.Context, repoId Id, groupId Id, generation uint64, commitment []byte, batch *protocol.GkmRecoveryWrapBatch) (*protocol.GkmWrapBatchReply, error)
	ReaderKey(ctx context.Context, sidecarId Id) (*bridge.Signed, error)
	ReaderKeys(ctx context.Context, sidecarIds []Id) ([]*bridge.Signed, error)
	DelegationKey(ctx context.Context, configRepoId Id, delegationId []byte) ([]byte, error)
	DelegationKeys(ctx context.Context, configRepoId Id, delegationIds [][]byte) ([][]byte, error)
	DropKeys(ctx context.Context, repoId Id, since uint64) (*protocol.GkmGenerationsReply, error)
}

var _ GkmGroupApi = (*GkmApi)(nil)

// The kinds of alarm a flow raises (§10.9), as GkmAlarm.Kind names them.
const (
	// A rotation or delivery a member check refused: never adopted, never encrypted to.
	GkmAlarmRefused = "refused"
	// A pin off this device's chain, or a pin that would fall: §5.4's head_alarm (fork).
	GkmAlarmHead = "head_alarm"
	// A delivery's path holds bytes this rotation did not write.
	GkmAlarmWrapConflict = "wrap_conflict"
)

// One alarm of a flow: opaque ids and positions only (I-13).
type GkmAlarm struct {
	Kind    string
	RepoId  Id
	GroupId Id
	// The generation the alarm poisons or names, 0 for none.
	Generation uint64
	// The signer or waiting device the alarm names.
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
	// Whether the newest move of this sidecar's between two stores that names the repo has not brought it over yet, or
	// was told to leave it out: records of another log are then what the move left, and raise no alarm (gkm_log.go).
	// Nil knows of no move.
	OwnMove func(repoId Id) bool
	// The reader key of the Delegation that admitted this sidecar, which its pre-approved auth key's bundle left in the
	// keychain (§10.5's covered row; identity_bundle.go): what opens that Delegation's wraps. ErrGkmKeyMissing where none
	// is kept. Nil reads by ReaderWraps alone.
	DelegationPrivateKey func() (hpke.PrivateKey, error)
	// The digest of this sidecar's current ReaderKey at the store that repoId is in, which a late ask wants a delivery to
	// (GkmUpkeep.RepoReaderKeySha256). Nil asks for none.
	ReaderKeySha256 func(repoId Id) []byte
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
	// Told where RecoveryCodeOpens may answer otherwise than before. It must not call back into a rebind. Nil tells nobody.
	RecoveryOpensChanged func()
	// The repos this sidecar reads at its newest state, the list its token scopes come from: what each resync takes
	// keys of. Nil follows only the repos this device already holds.
	ReaderRepoIds func() []Id
	// Each alarm a flow raises (§10.9). It must not block. Nil drops them.
	Alarm func(alarm *GkmAlarm)
	// HeadStopState.SealAllowed: whether new content may be sealed in a group now, which EnsureWritable asks only
	// after its rotations, since the witness stop never holds a rotation or a revocation
	// (owner decision 129). Nil allows.
	SealAllowed func(groupId Id) error
	// The fork at which the log behind this client's states stopped, nil while it follows. Meanwhile nobody is added to
	// a group and nobody is handed a key, since a newer entry may have revoked them; rotations go on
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
	// One that does not runs no flow. Nil holds it.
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
	// This device's own clock, where Clock shows api's time, which any answer of api's moves either way. Nil is Clock.
	deviceClock Clock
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
	// this device's own clock, which the wait for a coming repo's keys goes by (gkm_log.go)
	deviceClock Clock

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
	// the entry above this device's state that a repo's last sync ended at, by repo, until the state reaches it
	// (gkm_pin_wait.go's followAheadPin)
	repoIdAheadPins map[Id]uint64
	// what HeadCheck reads from memory: each held repo's pins (gkm_pins.go)
	repoIdHeads map[Id]*gkmRepoPins
	// the forks alarmed at each pin, each once (gkm_pins.go); its own lock
	forks *evsForkAlarms
	// why each moved repo's deliveries waited so far, which the log gets once a reason
	repoIdMigrationWaits map[Id]map[string]bool
	// when a late ask with no current ReaderKey last asked the upkeep to publish one (PublishReaderKey), zero for never
	readerKeyAskedAt time.Time
	// when a followed re-form last had the upkeep check gkm's copy of the ReaderKey (CheckReaderKey), zero for never
	readerKeyCheckedAt time.Time
	// what the flows' yields measured (gkm_yield.go)
	yieldStats GkmYieldStats
	// the DelegationWraps rotations skipped for a forwarding Delegation whose reader key neither the log nor gkm gave
	// (gkm_deliver.go)
	delegationWrapsSkipped atomic.Uint64
	// the newest state at which this device alarmed a refused RepoCreate of a repo an agent created, by repo
	// (FormAgentRepos)
	agentRepoRefusedVersions map[Id]uint64
	// AttachHints' ctx, which the work a new state or a late ask starts runs under; nil until hints are attached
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
	// only to join the config group by a wrap, and to open the config repo's generation keys:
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
		deviceClock:        clockOrReal(cmp.Or(args.deviceClock, args.Clock)),
		log:                loggerOrDefault(args.Log),
		lateAsks:           NewGkmLateAsks(settings),
		repoIdManagers:     map[Id]*gkmGroupManager{},
		hintWorkKeys:       map[string]bool{},
		hintedGroupIdLooks: map[Id]int{},
		repoIdAheadPins:    map[Id]uint64{},
		rebindWake:         make(chan struct{}, 1),
		repoIdHeads:        map[Id]*gkmRepoPins{},
		forks:              newEvsForkAlarms(),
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
// nothing (GkmAuthNewer; I-16). The flows a new state makes due, a delivery and a rotation, run when their
// driver calls RunPending: at a pending hint, at EnsureWritable (KEYS-M2-22) and at the hint intake's resync. Once
// hints are attached, it also takes the first wrap of each repo the new state lets it read, syncs each repo whose last
// sync ended at an entry the new state reaches (followAheadPin), and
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
	reachedRepoIds := []Id{}
	for repoId, pin := range self.repoIdAheadPins {
		if pin <= state.Pin().GetVersion() {
			reachedRepoIds = append(reachedRepoIds, repoId)
			delete(self.repoIdAheadPins, repoId)
		}
	}
	self.stateLock.Unlock()
	select {
	case self.rebindWake <- struct{}{}:
	default:
	}
	for _, repoId := range reachedRepoIds {
		self.syncReached(ctx, repoId)
	}
	if ctx != nil && self.args.ReaderRepoIds != nil {
		go self.runHintItem(ctx, func() { self.syncNewReaderRepos(ctx, before, state) })
	}
	if ctx != nil && before != nil {
		go self.runHintItem(ctx, func() { self.deliverAdmittedFirstWraps(ctx, before, state) })
	}
	if ctx != nil {
		go self.runHintItem(ctx, func() { self.forgetShredded(ctx, state) })
	}
}

// The first wraps of the admissions this device signed (§3.7's F1 and §7.9's wrapped row: "signing an admission, it
// writes the new device's first wrap"; KF2): for each config or directory repo this device holds, each sidecar that
// reads it at state but not at before, whose admission this device signed, gets one LATE delivery of the newest
// generation at once (DeliverFirstWrap), under the late delivery's checks, so a self-admitted device reads with no
// config writer online. One whose ReaderKey gkm does not serve yet is passed: its ask's wrap-pending, which this device
// as the granting device answers at once, or this device's next sync delivers it. A first state, with nothing before it
// to tell the new admissions by, writes none, the syncs answering those instead.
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
	if ctx != nil {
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
		self.log.Infof("[gkm]alarm %s reason=%s generation=%d", alarm.Kind, alarm.Reason, alarm.Generation)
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
	return gkmWaitUntil(ctx, self.clock, at)
}

// waitUntil on clock.
func gkmWaitUntil(ctx context.Context, clock Clock, at time.Time) error {
	if !clock.Now().Before(at) || ctx.Err() != nil {
		return ctx.Err()
	}
	select {
	case <-ctx.Done():
	case <-ClockAfterAt(clock, at):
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
	// under flowLock: the drafted group whose id was taken while gkm showed no form of the repo, and when that was first
	// so (isAbsentLong)
	absentGroupId Id
	absentSince   time.Time
	// guards the two below; held for the wait's keychain record, and no lock but that record's is taken under it
	otherLogLock sync.Mutex
	// how long the records' refusal under the state's log goes without an alarm, nil for none noted (gkm_log.go)
	otherLogWait *gkmOtherLogWait
	// the logs, by A_0, under which this process raised the alarm for records of another (alarmOtherLog)
	otherLogAlarmed map[string]bool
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

// A repo's pins (R8, 6.2.6): its group and the newest generation it holds with its commitment. KEYS-M2-23 compares
// them with HeadCheck's.
type gkmRepoPins struct {
	groupId    Id
	generation uint64
	commitment []byte
}

// version | group_id | u64 generation | u16 length | commitment.
func (self *gkmRepoPins) encode() []byte {
	encoded := []byte{gkmRecordVersion}
	encoded = append(encoded, self.groupId.Bytes()...)
	encoded = binary.BigEndian.AppendUint64(encoded, self.generation)
	encoded = binary.BigEndian.AppendUint16(encoded, uint16(len(self.commitment)))
	return append(encoded, self.commitment...)
}

// A pins record's fields, an earlier build's too (gkm_records_earlier.go).
func decodeGkmRepoPins(encoded []byte) (*gkmRepoPins, error) {
	if pins, earlier := earlierGkmRepoPins(encoded); earlier {
		return pins, nil
	}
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
	fell := next.generation < stored.generation ||
		stored.groupId != (Id{}) && next.groupId != stored.groupId ||
		next.generation == stored.generation && 0 < len(stored.commitment) && !bytes.Equal(next.commitment, stored.commitment)
	if fell {
		self.alarm(&GkmAlarm{Kind: GkmAlarmHead, RepoId: repoId, GroupId: stored.groupId, Generation: next.generation, Reason: GkmRefusalFork, Detail: "a pin that would fall or fork"})
		return fmt.Errorf("%w: a pin that would fall or fork", ErrGkmAuthOffChain)
	}
	if err := self.args.Secrets.Put(gkmRepoRecordName(repoId, "pins"), next.encode()); err != nil {
		return err
	}
	self.pinsMoved(repoId, stored, &next)
	return nil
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

// A repo's pending record: KF1's draft until the group stands with its deliveries.
type gkmPendingRecord struct {
	create *gkmCreateDraft
}

// version | group_id | RK_1 | request, or the version alone for none. A bootstrap draft's request is empty
// (DraftGroup).
func (self *gkmPendingRecord) encode() []byte {
	encoded := []byte{gkmRecordVersion}
	if self.create != nil {
		encoded = append(encoded, self.create.groupId.Bytes()...)
		encoded = append(encoded, self.create.repoKey...)
		encoded = append(encoded, self.create.request...)
	}
	return encoded
}

// A pending record's fields, an earlier build's too (gkm_records_earlier.go).
func decodeGkmPendingRecord(encoded []byte) (*gkmPendingRecord, error) {
	malformed := fmt.Errorf("%w: a pending record", ErrGkmMalformed)
	if len(encoded) == 0 || encoded[0] != gkmRecordVersion {
		return nil, malformed
	}
	create, earlier := earlierGkmPendingCreate(encoded)
	if !earlier {
		create = encoded[1:]
	}
	if len(create) == 0 {
		return &gkmPendingRecord{}, nil
	}
	// exactly a group and RK_1 is a bootstrap draft, no request signed yet
	if len(create) < gkmIdByteCount+gkmRepoKeyByteCount {
		return nil, malformed
	}
	groupId, err := IdFromBytes(create[:gkmIdByteCount])
	if err != nil {
		return nil, malformed
	}
	return &gkmPendingRecord{create: &gkmCreateDraft{
		groupId: groupId,
		repoKey: bytes.Clone(create[gkmIdByteCount : gkmIdByteCount+gkmRepoKeyByteCount]),
		request: bytes.Clone(create[gkmIdByteCount+gkmRepoKeyByteCount:]),
	}}, nil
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
	if record.create == nil {
		return self.client.args.Secrets.Delete(name)
	}
	encoded := record.encode()
	defer clear(encoded)
	return self.client.args.Secrets.Put(name, encoded)
}

// The granting device's first wrap (KF2): one LATE delivery of the newest generation to the reader it let in, at once,
// under the late delivery's checks.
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

// Takes gkm's hints (§10.14). A hint is only a wake: whatever it names is refetched and verified. pending names a
// group: one this device holds takes what gkm holds past it at once, a delivery to it among them, and then, where it
// would hand something on (KeyDeliveryPending: a LATE delivery to a holder the newest claim did not reach, a rotation),
// the granting device answers at once and every other holder after PendingCommitWait, whose PUT then meets the granting
// device's delivery (KF2, KF3); after it the drop key is renewed, since gkm hints pending to a repo's writers when its
// drop key has under 7 days left (§10.6's drop keys row). One it holds nothing of may carry a first wrap or a
// creation's STAGED delivery to it, so each readable repo it holds nothing of takes what stands for it at once and then
// waits as a held one does. wrap-pending answers with a late delivery after its own wait. commit syncs (KF5,
// gkm_sync.go), and one naming a group this device holds none of has it look for the held repo a re-form gave that
// group, whose form it follows at once (takeCommitHint). Each resync does all of it for every repo this device reads,
// so a lost hint costs at most the resync interval. Each wake's work runs on its own goroutine until ctx ends, one at a
// time per repo and kind, so a wait never holds the intake and a repeated hint piles nothing up.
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
		// a repo a tagged sidecar or its member's enclave created and no device has formed yet (QD-638, DESIGN-COMPUTE
		// §16.6)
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
}

// QD-638's member step: for each repo this device reads and holds no group of, made by a tagged or ephemeral sidecar
// (owner decision 365), or by an agents' enclave for this device's member, which signs no GroupForm (DESIGN-COMPUTE
// §16.6), the device judges the repo's RepoCreate at its state (GkmFormsAgentRepo) and, when it may form the group and
// gkm holds no form of the repo yet, runs KF1's steps 2 to 4 as the group's creator: the owner marker, the form,
// generation 1 and its deliveries, the agent's ReaderWrap among them. The agent activates the repo once it holds
// generation 1, and every other holder is the late delivery's, as for any repo. A RepoCreate this device refuses, of a
// repo gkm holds no form of, is alarmed once per state and left keying: a creator that left after its repo's group was
// formed is no fault. A race another device won ends this one's creation (ErrGkmGroupFormed), which is no error here. A
// creation of its own that a kill or a lost answer cut short is finished here too, though its group stands: no other
// device can stage generation 1's deliveries, and gkm takes no other delivery while the repo is keying.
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
		if !agentRepo.Form && !agentRepo.Verdict.Refused {
			continue
		}
		if !unfinished {
			signed, err := self.placedServiceForm(ctx, repoId, Id{})
			if err != nil && !IsGkmStatus(err, http.StatusNotFound) {
				errs = append(errs, err)
				continue
			}
			// a 404 may be the one gkm cached for 5 s as this device asked ahead of the placement (§11.8's resolve row):
			// the group's POST reads the placement anew, and is told of another's group by a 409
			if signed != nil {
				// formed already: this device reads by a late delivery
				continue
			}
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
		if kind == "sync" || kind == "pending" || kind == gkmHintWorkForm || kind == gkmHintWorkHintedGroups {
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
