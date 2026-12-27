//go:build !ios_extension && !sidecar_http

// HeadCheck on the page Worker and on native devices, whichever store their network uses (§6.4, §18.8's identity row).
// The witness joins the selected store's HeadStopState to each active dispatcher and keeps it through client generation
// changes:
//
//	sources  the page's own member replica: the config client's log, its key client's generation and epoch pins, its
//	         EvsClient's ref pins and its state's admissions, each read as a step asks, so a replica that opened again
//	         is read from then on. With no replica standing there is no pin, so an exchange is refused and witnesses
//	         nothing
//	peers    a sidecar as the page's newest verified state holds it: admitted, revoked, parked or suspended
//	rounds   the admitted sidecars of that state, the member's own devices and sponsored agents apart from others'
//	         a start's round waits for the first state that names one (awaitHeadCheckState)
//	stops    the state's stops and alarms: head_alarm goes to the Sidecar's events, the status to Status, and the
//	         key client asks SealAllowed before it seals (member_replica.go), as §6.4's stops row says
//	offline  a native device whose store is hosted seals its queued writes with no dispatcher up, so its stops are read
//	         from the persisted state then, and its groups are judged by the state its key client seals by. The page,
//	         which writes only online, and a local store, whose holder a promotion or a move may change, wait for the
//	         dispatcher instead
//	wakes    a native device that needs a witness summons its member's silent devices by POST /sidecar/wake (§6.4's
//	         Bound, rpc_headcheck_wake.go). No state says which device is a phone, so each of the member's own that isn't
//	         an indexer, which never sleeps, is asked for, and api wakes only one whose app gave it a wake token: never a
//	         desktop. A phone that a wake alone lets run summons no other, nor does the page Worker, open only while a
//	         person looks at it
//
// Safe for concurrent use. Nothing is called out while stateLock is held; startLock, which only the stop state's start
// takes, is held while that start reads its store.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Tunables of the page Worker's HeadCheck. §6.4's own times and counts are SidecarProtocolSettings'.
type PageWitnessSettings struct {
	// Whether the page Worker joins HeadCheck at all: true. False leaves its views unwitnessed.
	Enabled bool
}

// HeadCheck on.
func DefaultPageWitnessSettings() *PageWitnessSettings {
	return &PageWitnessSettings{Enabled: true}
}

// Nothing to refuse: both values are whole.
func (self *PageWitnessSettings) validate() error {
	return nil
}

// What the page's HeadCheck reads, each part at use. Nil answers are a page whose replica does not stand.
type pageWitnessSources struct {
	// The production source follows the selected store. Injected test sources can use one unscoped log.
	storeRef func() StorageStoreRef
	// The authorization log's side, nil for none standing.
	auth func() HeadCheckAuthSource
	gens func() HeadCheckGenSource
	// The epoch pins, whose client holds them with the generations'.
	groups func() HeadCheckGroupSource
	refs   func() HeadCheckRefSource
	// The newest verified state, nil for none.
	state func() *ConfigState
	// How that state holds a sidecar.
	peer func(sidecarId Id) HeadCheckPeer
	// The repo a group's keys are of, as this device's pins name it.
	groupRepo func(groupId Id) (Id, bool)
	// The state and the repo a stop judges a group by where they are not the two above: for a hosted store with no
	// verified follower standing, as offline, the key client's own, which is what it seals by. nil takes the two above.
	sealed func(groupId Id) (state *ConfigState, repoId Id, repoKnown bool)
	// A fork the log's follower already holds, nil for none.
	fork func() *HeadFork
}

// The page's own member replica as HeadCheck's sources.
func newPageWitnessSources(running *Sidecar) *pageWitnessSources {
	return newPageWitnessSourcesAtStore(running, nil)
}

// The state and the repo a stop judges a group by. A nil state judges it as shared, under the least bound.
func (self *pageWitnessSources) sealing(groupId Id) (state *ConfigState, repoId Id, repoKnown bool) {
	if self.sealed != nil {
		return self.sealed(groupId)
	}
	repoId, repoKnown = self.groupRepo(groupId)
	return self.state(), repoId, repoKnown
}

// Reads the standing follower and its clients, optionally restricted to the store this transport opened.
func newPageWitnessSourcesAtStore(running *Sidecar, boundStore *StorageStoreRef) *pageWitnessSources {
	follower := func() (*ConfigClient, *SidecarConfigFollower, *ConfigState) {
		return running.headCheckFollower(boundStore, false)
	}
	clients := func() (*GkmGroupClient, *EvsClient) {
		config, followed, verified := follower()
		if config == nil || followed.args.HeadCheckClients == nil {
			return nil, nil
		}
		group, evs := followed.args.HeadCheckClients()
		if group != nil {
			group.stateLock.Lock()
			state := group.state
			group.stateLock.Unlock()
			// An earlier projection may still grant a peer access that the standing follower has withdrawn.
			if state != verified {
				group = nil
			}
		}
		return group, evs
	}
	state := func() *ConfigState {
		_, _, verified := follower()
		return verified
	}
	repoOf := func(group *GkmGroupClient, groupId Id) (Id, bool) {
		if group == nil {
			return Id{}, false
		}
		_, repoIds, heads := group.heads()
		for index, head := range heads {
			if head.pins.groupId == groupId {
				return repoIds[index], true
			}
		}
		return Id{}, false
	}
	return &pageWitnessSources{
		storeRef: running.headCheckStoreRef,
		auth: func() HeadCheckAuthSource {
			config, _, verified := follower()
			if config == nil {
				return nil
			}
			if config.args != nil && config.args.keepJoinFloor != nil {
				return &joinedStoreHeadCheckAuth{ConfigClient: config, state: verified}
			}
			return config
		},
		gens: func() HeadCheckGenSource {
			if group, _ := clients(); group != nil {
				return group
			}
			return nil
		},
		groups: func() HeadCheckGroupSource {
			if group, _ := clients(); group != nil {
				return group
			}
			return nil
		},
		refs: func() HeadCheckRefSource {
			if _, evs := clients(); evs != nil {
				return evs
			}
			return nil
		},
		state: state,
		peer: func(sidecarId Id) HeadCheckPeer {
			return pageWitnessPeer(state(), sidecarId)
		},
		groupRepo: func(groupId Id) (Id, bool) {
			group, _ := clients()
			return repoOf(group, groupId)
		},
		sealed: func(groupId Id) (*ConfigState, Id, bool) {
			verified := state()
			if verified != nil || boundStore == nil || !storageRefHosted(*boundStore) {
				group, _ := clients()
				repoId, known := repoOf(group, groupId)
				return verified, repoId, known
			}
			standing := running.ConfigFollower()
			if standing == nil || standing.args.HeadCheckClients == nil {
				return nil, Id{}, false
			}
			group, _ := standing.args.HeadCheckClients()
			if group == nil {
				return nil, Id{}, false
			}
			group.stateLock.Lock()
			sealing, _ := group.state.(*ConfigState)
			group.stateLock.Unlock()
			if sealing == nil {
				return nil, Id{}, false
			}
			repoId, known := repoOf(group, groupId)
			return sealing, repoId, known
		},
		fork: func() *HeadFork {
			config, _, _ := running.headCheckFollower(boundStore, true)
			if config == nil {
				return nil
			}
			// a hold or a re-derivation's wait stops the log too, but nothing forked
			fork := config.Fork()
			if fork == nil || !errors.Is(fork, ErrConfigFork) {
				return nil
			}
			local := config.Pin()
			if fork.HasLocalChain {
				local = &bridge.AuthPin{Version: fork.N, Chain: bytes.Clone(fork.LocalChain[:])}
			}
			remote := &bridge.AuthPin{Version: fork.N, Chain: bytes.Clone(fork.RemoteChain[:])}
			return &HeadFork{Kind: HeadForkAuth, Local: configPinBytes(local), Remote: configPinBytes(remote)}
		},
	}
}

// Returns the follower only when it has verified the selected log. A source never waits on a host's replica lock.
func (self *Sidecar) headCheckFollower(boundStore *StorageStoreRef, forkEvidence bool) (*ConfigClient, *SidecarConfigFollower, *ConfigState) {
	follower := self.ConfigFollower()
	if follower == nil {
		return nil, nil, nil
	}
	follower.stateLock.Lock()
	config, projection := follower.client, follower.projection
	selection, verified := follower.storeSelection, follower.storeState
	standing := follower.state.Value() == SidecarConfigFollowerStanding
	follower.stateLock.Unlock()
	if !standing || config == nil || projection == nil {
		return nil, nil, nil
	}
	sourceRef := projection.sourceRef()
	var currentStore StorageStoreRef
	if config.args != nil && config.args.keepJoinFloor != nil {
		// The successor's Genesis only identifies the log. A joined follower must verify its tip
		// and signed designation on the active selection before HeadCheck can read from it.
		var active bool
		currentStore, active = self.storeTracker().activeSelection(selection, false)
		if !active || verified == nil || (!forkEvidence && config.State() != verified) {
			return nil, nil, nil
		}
	} else {
		currentStore = self.headCheckStoreRef()
		verified = config.State()
	}
	if !headCheckStoreMatches(sourceRef, currentStore) ||
		(boundStore != nil && !headCheckStoreMatches(*boundStore, currentStore)) {
		return nil, nil, nil
	}
	return config, follower, verified
}

// Asks ready at once and after each change of the state headCheckFollower answers, until it answers true: another
// follower or replica, one that stands, and each position its log reaches. False once ctx ends.
func (self *Sidecar) awaitHeadCheckState(ctx context.Context, ready func() bool) bool {
	for {
		// each signal is taken before ready reads, so no change between the two is missed
		_, replica := self.WatchMemberReplica()
		var stands, position <-chan struct{}
		if follower := self.ConfigFollower(); follower != nil {
			_, stands = follower.state.Get()
			if client := follower.Client(); client != nil {
				_, position = client.position.Get()
			}
		}
		if ready() {
			return true
		}
		select {
		case <-replica:
		case <-stands:
		case <-position:
		case <-ctx.Done():
			return false
		}
	}
}

// A joined holder's auth answers use the exact state that admitted its
// selection. Fetch may advance the follower, after which callers capture
// a new proof. A stale snapshot cannot serve entries from a newer log.
type joinedStoreHeadCheckAuth struct {
	*ConfigClient
	state *ConfigState
}

// Returns the pin of the state that verified the joined store selection.
func (self *joinedStoreHeadCheckAuth) Pin() *bridge.AuthPin {
	return self.state.Pin()
}

// Returns a copy of the chain digest at a position retained by the captured state.
func (self *joinedStoreHeadCheckAuth) ChainAt(version uint64) ([]byte, bool) {
	chain, ok := self.state.chainAt(version)
	if !ok {
		return nil, false
	}
	return bytes.Clone(chain[:]), true
}

// Checks a proof against the state captured for this store selection.
func (self *joinedStoreHeadCheckAuth) VerifyAuthProof(ctx context.Context, entries [][]byte, through *bridge.AuthPin) error {
	return verifyConfigAuthProofAt(self.state, entries, through)
}

// Serves retained entries only while the follower still holds this exact snapshot.
func (self *joinedStoreHeadCheckAuth) AuthProof(after uint64) ([][]byte, error) {
	return self.ConfigClient.authProofAt(after, self.state)
}

var (
	_ HeadCheckAuthSource  = (*pageWitnessSources)(nil)
	_ HeadCheckVetoOrigins = (*pageWitnessSources)(nil)
	_ HeadCheckGenSource   = (*pageWitnessSources)(nil)
	_ HeadCheckGroupSource = (*pageWitnessSources)(nil)
	_ HeadCheckRefSource   = (*pageWitnessSources)(nil)
	_ HeadCheckPeerState   = (*pageWitnessSources)(nil)
)

// What an act answers while no replica stands.
var errPageWitnessNoReplica = errors.New("page witness: no member replica stands")

// See HeadCheckAuthSource: nil while none stands, which compares with nothing and witnesses nothing.
func (self *pageWitnessSources) Pin() *bridge.AuthPin {
	if auth := self.auth(); auth != nil {
		return auth.Pin()
	}
	return nil
}

// The fork that stops the replica's log, by which the stop of a recovery it refused ends no sooner than the refusal
// (HeadStopState.sweepForks).
func (self *pageWitnessSources) Fork() *ConfigForkError {
	if forks, ok := self.auth().(interface{ Fork() *ConfigForkError }); ok {
		return forks.Fork()
	}
	return nil
}

// See headCheckReadPastSource.
func (self *pageWitnessSources) ReadPast(pin *bridge.AuthPin) bool {
	auth := self.auth()
	return auth != nil && headCheckReadPast(auth, pin)
}

// See HeadCheckAuthSource.
func (self *pageWitnessSources) ChainAt(version uint64) ([]byte, bool) {
	if auth := self.auth(); auth != nil {
		return auth.ChainAt(version)
	}
	return nil, false
}

// See HeadCheckAuthSource.
func (self *pageWitnessSources) Vetoes() [][]byte {
	if auth := self.auth(); auth != nil {
		return auth.Vetoes()
	}
	return nil
}

// See HeadCheckVetoOrigins.
func (self *pageWitnessSources) VetoOrigins() (own [][]byte, peers [][]byte) {
	if auth := self.auth(); auth != nil {
		return headCheckVetoOrigins(auth)
	}
	return nil, nil
}

// See HeadCheckAuthSource.
func (self *pageWitnessSources) FetchAuth(ctx context.Context, through *bridge.AuthPin) error {
	if auth := self.auth(); auth != nil {
		return auth.FetchAuth(ctx, through)
	}
	return errPageWitnessNoReplica
}

// See HeadCheckAuthSource.
func (self *pageWitnessSources) VerifyAuthProof(ctx context.Context, entries [][]byte, through *bridge.AuthPin) error {
	if auth := self.auth(); auth != nil {
		return auth.VerifyAuthProof(ctx, entries, through)
	}
	return ErrHeadCheckProofInvalid
}

// See HeadCheckAuthSource.
func (self *pageWitnessSources) AuthProof(after uint64) ([][]byte, error) {
	if auth := self.auth(); auth != nil {
		return auth.AuthProof(after)
	}
	return nil, ErrHeadCheckProofNotFound
}

// See HeadCheckAuthSource.
func (self *pageWitnessSources) HoldVeto(ctx context.Context, signedVeto []byte) error {
	if auth := self.auth(); auth != nil {
		return auth.HoldVeto(ctx, signedVeto)
	}
	return errPageWitnessNoReplica
}

// See HeadCheckGenSource.
func (self *pageWitnessSources) GenHeads(peerSidecarId Id) []*protocol.GenHead {
	if gens := self.gens(); gens != nil {
		return gens.GenHeads(peerSidecarId)
	}
	return nil
}

// See HeadCheckGenSource.
func (self *pageWitnessSources) GenHead(groupId Id) (*protocol.GenHead, bool) {
	if gens := self.gens(); gens != nil {
		return gens.GenHead(groupId)
	}
	return nil, false
}

// See HeadCheckGenSource.
func (self *pageWitnessSources) CatchUpGen(ctx context.Context, through *protocol.GenHead) (HeadCheckCatchUp, error) {
	if gens := self.gens(); gens != nil {
		return gens.CatchUpGen(ctx, through)
	}
	return HeadCheckCatchUpUnserved, errPageWitnessNoReplica
}

// See HeadCheckGroupSource.
func (self *pageWitnessSources) GroupHeads(peerSidecarId Id) []*protocol.GroupHead {
	if groups := self.groups(); groups != nil {
		return groups.GroupHeads(peerSidecarId)
	}
	return nil
}

// See HeadCheckGroupSource.
func (self *pageWitnessSources) GroupHead(groupId Id) (*protocol.GroupHead, bool) {
	if groups := self.groups(); groups != nil {
		return groups.GroupHead(groupId)
	}
	return nil, false
}

// See HeadCheckRefSource.
func (self *pageWitnessSources) RefHeads(peerSidecarId Id) []*protocol.RefHead {
	if refs := self.refs(); refs != nil {
		return refs.RefHeads(peerSidecarId)
	}
	return nil
}

// See HeadCheckRefSource.
func (self *pageWitnessSources) RefHead(repoId Id, refId Id) (HeadCheckRef, bool) {
	if refs := self.refs(); refs != nil {
		return refs.RefHead(repoId, refId)
	}
	return HeadCheckRef{}, false
}

// See HeadCheckRefSource.
func (self *pageWitnessSources) CatchUpRef(ctx context.Context, through *protocol.RefHead) (HeadCheckCatchUp, error) {
	if refs := self.refs(); refs != nil {
		return refs.CatchUpRef(ctx, through)
	}
	return HeadCheckCatchUpUnserved, errPageWitnessNoReplica
}

// See headCheckPeerRefNoter.
func (self *pageWitnessSources) NotePeerRefs(peerSidecarId Id, refs []*protocol.RefHead) {
	if noter, ok := self.refs().(headCheckPeerRefNoter); ok {
		noter.NotePeerRefs(peerSidecarId, refs)
	}
}

// See HeadCheckPeerState: the newest verified state's row, and no admission while there is none.
func (self *pageWitnessSources) HeadCheckPeer(sidecarId Id) HeadCheckPeer {
	return self.peer(sidecarId)
}

// How state holds a sidecar: nothing for one it never admitted, which counts for nothing; a paired device of another
// island, its row carrying capability bit 5, as of another current store, whose log its auth pin names (D-PROTO-26).
// The verified row establishes the admission. Hello checks the peer's key against that admission before any exchange.
func pageWitnessPeer(state *ConfigState, sidecarId Id) HeadCheckPeer {
	if state == nil {
		return HeadCheckPeer{}
	}
	row := state.SidecarRow(sidecarId)
	if row == nil {
		return HeadCheckPeer{}
	}
	return HeadCheckPeer{
		Admitted:   true,
		Revoked:    row.GetRevokedAt() != 0,
		Parked:     state.Parked(sidecarId),
		Suspended:  state.Suspended(sidecarId),
		OtherStore: configRowPaired(row),
	}
}

// The member a sidecar answers to: the member a device is of, or the sponsor of a tagged one. False for one whose
// member the state does not name.
func pageWitnessMember(state *ConfigState, sidecarId Id) (Id, bool) {
	row := state.SidecarRow(sidecarId)
	if 0 < len(row.GetTagIds()) {
		return state.Sponsor(sidecarId)
	}
	memberId, known := configRowMember(row)
	return memberId, known && memberId != (Id{})
}

// The sidecars a round may pick, in id order: every other one state admits and has not revoked, each with whether it
// is this member's own, a device or a sponsored agent, and whether it reads a repo this device reads.
func pageWitnessCandidates(state *ConfigState, selfId Id) []HeadCheckCandidate {
	candidates := []HeadCheckCandidate{}
	if state == nil {
		return candidates
	}
	sharing := map[Id]bool{}
	if acl, err := state.Acl(); err == nil {
		for _, repoId := range acl.RepoIds() {
			readers := state.RepoReaders(repoId)
			if !slices.Contains(readers, selfId) {
				continue
			}
			for _, readerId := range readers {
				sharing[readerId] = true
			}
		}
	}
	selfMemberId, selfKnown := pageWitnessMember(state, selfId)
	for _, sidecarId := range state.SidecarIds() {
		if sidecarId == selfId || !headCheckStanding(pageWitnessPeer(state, sidecarId)) {
			continue
		}
		memberId, known := pageWitnessMember(state, sidecarId)
		candidates = append(candidates, HeadCheckCandidate{
			SidecarId:  sidecarId,
			Own:        selfKnown && known && memberId == selfMemberId,
			SharesRepo: sharing[sidecarId],
		})
	}
	return candidates
}

// Whether sidecarId may be a phone of this device's member, whose app sleeps while it is closed: an admitted device of the
// member's own, neither an agent, a browser session that ends nor another island's, and no indexer, which is an always-on
// daemon.
func pageWitnessMaySleep(state *ConfigState, selfId Id, sidecarId Id) bool {
	if state == nil || sidecarId == selfId || !headCheckStanding(pageWitnessPeer(state, sidecarId)) {
		return false
	}
	row := state.SidecarRow(sidecarId)
	selfMemberId, selfKnown := pageWitnessMember(state, selfId)
	memberId, known := configRowMember(row)
	if !selfKnown || !known || memberId != selfMemberId || !configRowMemberDevice(row) {
		return false
	}
	return !slices.ContainsFunc(state.Indexers(), func(indexer ConfigIndexer) bool { return indexer.SidecarId == sidecarId })
}

// Whether a repo's readers hold another member's device, which makes its group shared (§6.4's stops row). A group
// whose repo this device cannot name, or a reader whose member the state does not name, reads as shared: the wider stop.
func pageWitnessShared(state *ConfigState, selfId Id, repoId Id, repoKnown bool) bool {
	if state == nil || !repoKnown {
		return true
	}
	selfMemberId, selfKnown := pageWitnessMember(state, selfId)
	if !selfKnown {
		return true
	}
	for _, readerId := range state.RepoReaders(repoId) {
		if memberId, known := pageWitnessMember(state, readerId); !known || memberId != selfMemberId {
			return true
		}
	}
	return false
}

// Whether both devices currently read this repo. A live covering delegation is a generation reader.
func pageWitnessBothRead(state *ConfigState, selfId Id, peerId Id, repoId Id, at time.Time, generation bool) bool {
	if state == nil {
		return false
	}
	acl, err := state.Acl()
	if err != nil {
		return false
	}
	reads := func(sidecarId Id) bool {
		if acl.EvsAccess(AclSidecarSubject(sidecarId), repoId, AclTokenAudienceEvs, at).Rights.Has(AclEvsRead) {
			return true
		}
		if !generation {
			return false
		}
		row, standing := state.standingSidecar(sidecarId, at.UnixMilli())
		return standing && !configRowPaired(row) && !state.Suspended(sidecarId) && GkmCovered(state, sidecarId, repoId, at)
	}
	return reads(selfId) && reads(peerId)
}

// The page Worker's HeadCheck on one Sidecar (the file's comment).
type pageWitness struct {
	ctx      context.Context
	cancel   context.CancelFunc
	sidecar  *Sidecar
	sources  *pageWitnessSources
	settings *PageWitnessSettings
	// A native device, which seals queued writes to a hosted store with no dispatcher up (the file's comment).
	native bool

	// each generation joined, which close joins
	workers sync.WaitGroup
	// the generations joined now: what a test waits on, with no sleep
	joinedCount *MonitorValue[int]

	// one start of the stop state at a time
	startLock sync.Mutex

	stateLock sync.Mutex
	// The selected log's stop state, kept across generations that use the same store.
	stop      *HeadStopState
	stopStore StorageStoreRef
	// whose the stop state is: a generation of another sidecar or network gets no HeadCheck
	sidecarId Id
	networkId Id
	// takes the status off Status
	removeStatus func()
	// The generation that requested attachment. The dispatcher is published once that attachment succeeds.
	generation *SidecarEnv
	// the running generation's dispatcher, whose rounds the stop state asks for
	subprotocol *Subprotocol
	closed      bool
}

// Publishes the scoped seal guard before the host can start its follower or dispatcher.
func (self *pageWitness) installSealingGuard() {
	if !self.settings.Enabled || self.sources.storeRef == nil {
		return
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if !self.closed && self.removeStatus == nil {
		self.removeStatus = self.sidecar.InstallHeadCheckStatus(self)
	}
}

// A witness on running over sources, which joins nothing until a generation attaches; it ends with ctx or its close.
func newPageWitness(ctx context.Context, running *Sidecar, sources *pageWitnessSources, settings *PageWitnessSettings) *pageWitness {
	cancelCtx, cancel := context.WithCancel(ctx)
	return &pageWitness{
		ctx:      cancelCtx,
		cancel:   cancel,
		sidecar:  running,
		sources:  sources,
		settings: settings,

		joinedCount: NewMonitorValue(0),
	}
}

// Joins HeadCheck to one generation's dispatcher until the generation ends. A generation of another identity than the
// first one's is refused, since the stop state is one network's and one device's.
func (self *pageWitness) attach(env *SidecarEnv) error {
	if !self.settings.Enabled {
		return nil
	}
	if env.Ctx == nil || env.Identity == nil || env.Subprotocol == nil || env.SidecarApi == nil {
		return fmt.Errorf("%w: a generation with no identity, dispatcher or api", ErrPageConnectArgs)
	}
	self.stateLock.Lock()
	switch {
	case self.closed || self.ctx.Err() != nil || env.Ctx.Err() != nil:
		self.stateLock.Unlock()
		return ErrSidecarClosed
	case (self.generation != nil || self.stop != nil) &&
		(self.sidecarId != env.Identity.SidecarId || self.networkId != env.Identity.NetworkId):
		self.stateLock.Unlock()
		return fmt.Errorf("%w: a generation of another identity", ErrPageConnectArgs)
	}
	self.generation, self.subprotocol = env, nil
	self.sidecarId, self.networkId = env.Identity.SidecarId, env.Identity.NetworkId
	self.stateLock.Unlock()
	if self.sources.storeRef != nil {
		self.installSealingGuard()
		return self.followStore(env)
	}
	leave, err := self.attachCurrentStore(env, StorageStoreRef{})
	if err != nil {
		return err
	}
	context.AfterFunc(self.ctx, leave)
	context.AfterFunc(env.Ctx, leave)
	return nil
}

// Reattaches the transport when the selected store changes. Store notifications only wake the generation worker.
func (self *pageWitness) followStore(env *SidecarEnv) error {
	self.stateLock.Lock()
	if self.closed || self.ctx.Err() != nil {
		self.stateLock.Unlock()
		return ErrSidecarClosed
	}
	self.workers.Add(1)
	self.stateLock.Unlock()
	changed := make(chan struct{}, 1)
	removeStore := self.sidecar.AddStoreListener(func(*StorageStoreHandle) {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	ctx, cancel := context.WithCancel(env.Ctx)
	stopClose := context.AfterFunc(self.ctx, cancel)
	go func() {
		defer self.workers.Done()
		defer stopClose()
		defer cancel()
		defer removeStore()
		self.sidecar.RefreshCurrentStore()
		for ctx.Err() == nil {
			selected := self.sources.storeRef()
			leave, err := self.attachCurrentStore(env, selected)
			if err != nil && !errors.Is(err, errPageWitnessNoReplica) && !errors.Is(err, ErrSidecarClosed) {
				self.sidecar.log.Warningf("[headcheck]could not attach to the current store: %s", err)
			}
			for ctx.Err() == nil && headCheckSelectionUnchanged(selected, self.sources.storeRef()) {
				select {
				case <-changed:
				case <-ctx.Done():
				}
			}
			if leave != nil {
				leave()
			}
		}
	}()
	return nil
}

// Whether to keep waiting for a store notification. An unchanged incomplete selection waits too.
func headCheckSelectionUnchanged(before StorageStoreRef, now StorageStoreRef) bool {
	return bytes.Equal(before.GenesisSha256, now.GenesisSha256) && (storageSameStore(before, now) ||
		(before.HolderId == nil && now.HolderId == nil && before.Mode == now.Mode))
}

// Attaches the captured store's stop state to the generation until the returned function detaches it.
func (self *pageWitness) attachCurrentStore(env *SidecarEnv, storeRef StorageStoreRef) (func(), error) {
	stop, err := self.stopState(env, storeRef)
	if err != nil {
		return nil, err
	}
	joins := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.ctx.Err() != nil || self.generation != env || env.Ctx.Err() != nil {
			return false
		}
		// counted while the witness is open, so close never waits beside a count that starts after it
		self.workers.Add(1)
		return true
	}()
	if !joins {
		return nil, ErrSidecarClosed
	}
	api := env.SidecarApi
	selfId := env.Identity.SidecarId
	headCheckEnv := &HeadCheckEnv{
		Stop: stop,
		Candidates: func() []HeadCheckCandidate {
			return pageWitnessCandidates(self.sources.state(), selfId)
		},
		AwaitCandidates: self.sidecar.awaitHeadCheckState,
		Identity: func(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error) {
			return api.GetIdentity(ctx, sidecarId, 0)
		},
	}
	if self.native {
		headCheckEnv.Wake = api.WakeSidecar
		headCheckEnv.AppHost = func(sidecarId Id) bool {
			return !self.sidecar.onlyWoken() && pageWitnessMaySleep(self.sources.state(), selfId, sidecarId)
		}
	}
	detach, err := env.Subprotocol.AttachHeadCheck(headCheckEnv)
	if err != nil {
		self.workers.Done()
		return nil, err
	}
	ready := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.ctx.Err() != nil || self.generation != env || env.Ctx.Err() != nil || self.stop != stop {
			return false
		}
		self.subprotocol = env.Subprotocol
		return true
	}()
	if !ready {
		detach()
		self.workers.Done()
		return nil, ErrSidecarClosed
	}
	self.joinedCount.Update(func(count int) int {
		return count + 1
	})
	var once sync.Once
	leave := func() {
		once.Do(func() {
			defer self.workers.Done()
			detach()
			func() {
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				if self.generation == env && self.subprotocol == env.Subprotocol {
					self.subprotocol = nil
				}
			}()
			self.joinedCount.Update(func(count int) int {
				return count - 1
			})
		})
	}
	return leave, nil
}

// Opens the captured log's durable stops for a generation.
func (self *pageWitness) stopState(env *SidecarEnv, storeRef StorageStoreRef) (*HeadStopState, error) {
	return self.openStop(env.Identity, storeRef, func() bool {
		return self.generation == nil || (self.generation == env && env.Ctx.Err() == nil)
	})
}

// Opens the captured log's durable stops and restores any fork the follower already holds. current, asked under
// stateLock, says whether the caller may still open them.
func (self *pageWitness) openStop(identity *SidecarIdentity, storeRef StorageStoreRef, current func() bool) (*HeadStopState, error) {
	self.startLock.Lock()
	defer self.startLock.Unlock()
	sources := self.sources
	if self.sources.storeRef != nil {
		if !headCheckStoreMatches(storeRef, storeRef) {
			return nil, errPageWitnessNoReplica
		}
		sources = newPageWitnessSourcesAtStore(self.sidecar, &storeRef)
	}
	held, err := func() (*HeadStopState, error) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		switch {
		case self.closed || self.ctx.Err() != nil || !current():
			return nil, ErrSidecarClosed
		case self.stop != nil && (self.sidecarId != identity.SidecarId || self.networkId != identity.NetworkId):
			return nil, fmt.Errorf("%w: a generation of another identity", ErrPageConnectArgs)
		}
		return self.stop, nil
	}()
	if err != nil || (held != nil && held.ctx.Err() == nil && headCheckStoreMatches(self.stopStore, storeRef)) {
		return held, err
	}
	if held != nil {
		held.Close()
	}
	networkId := identity.NetworkId
	store, err := self.sidecar.instance.Store(&networkId).Directory(headCheckStopDirectory(storeRef), sidecarAuthlogClass)
	if err != nil {
		return nil, err
	}
	selfId := identity.SidecarId
	stop, err := NewHeadStopState(self.ctx, &HeadStopStateEnv{
		SidecarId: selfId,
		NetworkId: networkId,
		Sources: &HeadCheckSources{
			Auth:   sources,
			Gens:   sources,
			Groups: sources,
			Refs:   sources,
			Peers:  sources,
			SharesGen: func(peerSidecarId Id, groupId Id) bool {
				repoId, known := sources.groupRepo(groupId)
				return known && pageWitnessBothRead(sources.state(), selfId, peerSidecarId, repoId, self.sidecar.clock.Now(), true)
			},
			SharesRepo: func(peerSidecarId Id, repoId Id) bool {
				return pageWitnessBothRead(sources.state(), selfId, peerSidecarId, repoId, self.sidecar.clock.Now(), false)
			},
		},
		Store:    store,
		Settings: self.sidecar.settings.ProtocolSettings,
		Clock:    self.sidecar.clock,
		Log:      self.sidecar.log,
		WitnessBoundHours: func() (uint32, bool) {
			if state, _, _ := sources.sealing(Id{}); state != nil {
				return state.WitnessBoundHours()
			}
			return 0, false
		},
		SharedGroup: func(groupId Id) bool {
			state, repoId, known := sources.sealing(groupId)
			return pageWitnessShared(state, selfId, repoId, known)
		},
		Alarm: func(event SidecarEvent) {
			if sources.storeRef != nil && !headCheckStoreMatches(storeRef, sources.storeRef()) {
				return
			}
			if err := self.sidecar.Alarm(event); err != nil {
				self.sidecar.log.Warningf("[headcheck]an alarm did not raise: %s", err)
			}
		},
		RequestRound: self.requestRound,
	})
	if err != nil {
		return nil, err
	}
	if fork := sources.fork(); fork != nil {
		stop.ReportFork(*fork)
	}
	kept := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.ctx.Err() != nil || !current() {
			return false
		}
		if self.removeStatus == nil {
			self.removeStatus = self.sidecar.InstallHeadCheckStatus(self)
		}
		self.stop, self.stopStore, self.sidecarId, self.networkId = stop, storeRef, selfId, networkId
		return true
	}()
	if !kept {
		// the witness closed as the state started
		stop.Close()
		return nil, ErrSidecarClosed
	}
	return stop, nil
}

// The same local log keeps its stops through promotion or holder replacement. Hosted retains its existing location.
func headCheckStopDirectory(storeRef StorageStoreRef) string {
	if storageRefHosted(storeRef) {
		return sidecarAuthlogDirectoryName
	}
	return fmt.Sprintf("%s-local-%x", sidecarAuthlogDirectoryName, storeRef.GenesisSha256)
}

// Asks the running generation's transport for a round. Never blocks.
func (self *pageWitness) requestRound() {
	subprotocol := func() *Subprotocol {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.subprotocol
	}()
	if subprotocol == nil {
		return
	}
	if transport := subprotocol.headCheck.Load(); transport != nil {
		transport.requestRound()
	}
}

// Ends the witness: its status leaves Status, each generation joined leaves, and the stop state ends, all joined.
func (self *pageWitness) close() {
	stop, removeStatus := func() (*HeadStopState, func()) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.closed = true
		stop, removeStatus := self.stop, self.removeStatus
		self.removeStatus = nil
		return stop, removeStatus
	}()
	self.cancel()
	if removeStatus != nil {
		removeStatus()
	}
	self.workers.Wait()
	if stop != nil {
		stop.Close()
	}
}

// The stop for the selected store, and whether sealing must wait for the current generation to load and attach it.
func (self *pageWitness) currentStop() (stop *HeadStopState, pending bool) {
	stop, storeRef, ready := func() (*HeadStopState, StorageStoreRef, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return nil, StorageStoreRef{}, false
		}
		ready := self.subprotocol != nil && self.generation != nil && self.generation.Ctx.Err() == nil
		return self.stop, self.stopStore, ready
	}()
	if self.sources.storeRef != nil {
		currentStore := self.sources.storeRef()
		if stop == nil || !headCheckStoreMatches(storeRef, currentStore) {
			return nil, true
		}
	}
	if stop != nil && stop.ctx.Err() != nil {
		return nil, true
	}
	return stop, self.sources.storeRef != nil && !ready
}

// Whether this witness checks the selected store's log. One whose connection is away still does, once it is back.
func (self *pageWitness) runsHeadCheck() bool {
	stop, pending := self.currentStop()
	return stop != nil || pending
}

// The newest consistent witness for the selected store.
func (self *pageWitness) WitnessedAt() time.Time {
	if stop, _ := self.currentStop(); stop != nil {
		return stop.WitnessedAt()
	}
	return time.Time{}
}

// The removals this device signed that no other device of the selected store has been seen to hold.
func (self *pageWitness) UnwitnessedRevocations() []uint64 {
	if stop, _ := self.currentStop(); stop != nil {
		return stop.UnwitnessedRevocations()
	}
	return nil
}

// The selected store's unverified auth pins.
func (self *pageWitness) Unverified() [][]byte {
	if stop, _ := self.currentStop(); stop != nil {
		return stop.Unverified()
	}
	return nil
}

// The stop state that judges a seal or takes a fork now: the current one, or while no dispatcher is up on a native
// device whose store is hosted, the persisted one, opened where this run has not yet. A state that does not open stops
// sealing, as it does online.
func (self *pageWitness) sealStop() (*HeadStopState, error) {
	stop, pending := self.currentStop()
	if !pending {
		return stop, nil
	}
	if !self.native || self.sources.storeRef == nil {
		return nil, errPageWitnessNoReplica
	}
	storeRef := self.sources.storeRef()
	identity := self.sidecar.Identity()
	if !storageRefHosted(storeRef) || identity == nil {
		return nil, errPageWitnessNoReplica
	}
	return self.openStop(identity, storeRef, func() bool { return true })
}

// Sealing queries use the selected store's stop state. A transport bound to a former store cannot clear sealing.
func (self *pageWitness) SealAllowed(groupId Id) error {
	stop, err := self.sealStop()
	if err != nil {
		return err
	}
	if stop != nil {
		return stop.SealAllowed(groupId)
	}
	return nil
}

// Why content this device had to seal waits, judged as a seal is, so offline too.
func (self *pageWitness) SealStops() []*HeadStopError {
	if stop, err := self.sealStop(); err == nil && stop != nil {
		return stop.SealStops()
	}
	return nil
}

// Tracks a revocation this device signed in the live store's stop state, which keeps it over a restart.
func (self *pageWitness) TrackRevocation(position uint64) {
	if stop, _ := self.sealStop(); stop != nil {
		stop.TrackRevocation(position)
	}
}

// Asks for the round the device slept past (HeadStopState.CheckClock), as Sidecar.CheckClock has it do.
func (self *pageWitness) CheckClock() {
	if stop, _ := self.currentStop(); stop != nil {
		stop.CheckClock()
	}
}

// Routes an externally observed fork to the live store's stop state.
func (self *pageWitness) ReportFork(fork HeadFork) {
	if stop, _ := self.sealStop(); stop != nil {
		stop.ReportFork(fork)
	}
}
