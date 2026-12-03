//go:build !ios_extension && !sidecar_http

// HeadCheck on ur.io's page Worker (§6.4, §18.8's identity row; owner decisions 129 and 794; HARN-M13-03): with a connect
// client the page Worker answers HeadCheck and runs its rounds as any member device does, so its views are witnessed
// and Status shows witnessed_at. pageWitness joins the transport (rpc_headcheck.go) to each client generation's
// dispatcher, over one HeadStopState a network, which outlives the generations:
//
//	sources  the page's own member replica: the config client's log, its key client's generation and epoch pins, its
//	         EvsClient's ref pins and its state's admissions, each read as a step asks, so a replica that opened again
//	         is read from then on. With no replica standing there is no pin, so an exchange is refused and witnesses
//	         nothing
//	peers    a sidecar as the page's newest verified state holds it: admitted, revoked, parked or suspended
//	rounds   the admitted sidecars of that state, the member's own devices and sponsored agents apart from others'
//	stops    the state's stops and alarms: head_alarm goes to the Sidecar's events, the status to Status, and the
//	         page's key client asks SealAllowed before it seals (member_replica.go), as §6.4's stops row says
//
// The page Worker summons no one: POST /sidecar/wake is an app's (§6.4's Bound), and a page names no app host.
//
// Safe for concurrent use. Nothing is called out while stateLock is held.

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
	// A fork the log's follower already holds, nil for none.
	fork func() *HeadFork
}

// The page's own member replica as HeadCheck's sources.
func newPageWitnessSources(running *Sidecar) *pageWitnessSources {
	state := func() *ConfigState {
		if replica := running.MemberReplica(); replica != nil {
			if config := replica.Config(); config != nil {
				return config.State()
			}
		}
		return nil
	}
	return &pageWitnessSources{
		auth: func() HeadCheckAuthSource {
			if replica := running.MemberReplica(); replica != nil {
				if config := replica.Config(); config != nil {
					return config
				}
			}
			return nil
		},
		gens: func() HeadCheckGenSource {
			if group := running.replicaGroup(); group != nil {
				return group
			}
			return nil
		},
		groups: func() HeadCheckGroupSource {
			if group := running.replicaGroup(); group != nil {
				return group
			}
			return nil
		},
		refs: func() HeadCheckRefSource {
			if replica := running.MemberReplica(); replica != nil {
				if evs := replica.Evs(); evs != nil {
					return evs
				}
			}
			return nil
		},
		state: state,
		peer: func(sidecarId Id) HeadCheckPeer {
			return pageWitnessPeer(state(), sidecarId)
		},
		groupRepo: func(groupId Id) (Id, bool) {
			group := running.replicaGroup()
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
		},
		fork: func() *HeadFork {
			replica := running.MemberReplica()
			if replica == nil {
				return nil
			}
			config := replica.Config()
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

// The key client of the member replica this host opened, nil while its configuration does not stand.
func (self *Sidecar) replicaGroup() *GkmGroupClient {
	replica := self.MemberReplica()
	if replica == nil || replica.Config() == nil {
		return nil
	}
	return replica.group
}

var (
	_ HeadCheckAuthSource  = (*pageWitnessSources)(nil)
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

// See HeadCheckPeerState: the newest verified state's row, and no admission while there is none.
func (self *pageWitnessSources) HeadCheckPeer(sidecarId Id) HeadCheckPeer {
	return self.peer(sidecarId)
}

// How state holds a sidecar: nothing for one it never admitted, which counts for nothing.
func pageWitnessPeer(state *ConfigState, sidecarId Id) HeadCheckPeer {
	if state == nil {
		return HeadCheckPeer{}
	}
	row := state.SidecarRow(sidecarId)
	if row == nil || len(state.IdentityKey(sidecarId)) == 0 {
		return HeadCheckPeer{}
	}
	return HeadCheckPeer{
		Admitted:  true,
		Revoked:   row.GetRevokedAt() != 0,
		Parked:    state.Parked(sidecarId),
		Suspended: state.Suspended(sidecarId),
	}
}

// The member a sidecar answers to: the member a device is of, or the sponsor of a tagged one. False for one whose
// member the state does not name.
func pageWitnessMember(state *ConfigState, sidecarId Id) (Id, bool) {
	admission := state.Sidecar(sidecarId)
	if admission == nil {
		return Id{}, false
	}
	if 0 < len(admission.TagIds) {
		return state.Sponsor(sidecarId)
	}
	return admission.MemberId, admission.MemberId != (Id{})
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

// The page Worker's HeadCheck on one Sidecar (the file's comment).
type pageWitness struct {
	ctx      context.Context
	cancel   context.CancelFunc
	sidecar  *Sidecar
	sources  *pageWitnessSources
	settings *PageWitnessSettings

	stateLock sync.Mutex
	// one a network, from the first generation's attach
	stop *HeadStopState
	// whose the stop state is: a generation of another sidecar or network gets no HeadCheck
	sidecarId Id
	networkId Id
	// takes the status off Status
	removeStatus func()
	// the running generation's dispatcher, whose rounds the stop state asks for
	subprotocol *Subprotocol
	closed      bool
}

func newPageWitness(ctx context.Context, running *Sidecar, sources *pageWitnessSources, settings *PageWitnessSettings) *pageWitness {
	cancelCtx, cancel := context.WithCancel(ctx)
	return &pageWitness{
		ctx:      cancelCtx,
		cancel:   cancel,
		sidecar:  running,
		sources:  sources,
		settings: settings,
	}
}

// Joins HeadCheck to one generation's dispatcher until the generation ends. A generation of another identity than the
// first one's is refused, since the stop state is one network's and one device's.
func (self *pageWitness) attach(env *SidecarEnv) error {
	if !self.settings.Enabled {
		return nil
	}
	if env.Identity == nil || env.Subprotocol == nil || env.SidecarApi == nil {
		return fmt.Errorf("%w: a generation with no identity, dispatcher or api", ErrPageConnectArgs)
	}
	stop, err := self.stopState(env.Identity)
	if err != nil {
		return err
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.subprotocol = env.Subprotocol
	}()
	api := env.SidecarApi
	selfId := env.Identity.SidecarId
	detach, err := env.Subprotocol.AttachHeadCheck(&HeadCheckEnv{
		Stop: stop,
		Candidates: func() []HeadCheckCandidate {
			return pageWitnessCandidates(self.sources.state(), selfId)
		},
		Identity: func(ctx context.Context, sidecarId Id) (*SidecarIdentityRecord, error) {
			return api.GetIdentity(ctx, sidecarId, 0)
		},
	})
	if err != nil {
		return err
	}
	// the generation's end, or the witness's
	stopWatch := context.AfterFunc(self.ctx, detach)
	context.AfterFunc(env.Ctx, func() {
		stopWatch()
		detach()
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.subprotocol == env.Subprotocol {
			self.subprotocol = nil
		}
	})
	return nil
}

// The network's stop state, started at the first generation's attach from authlog/ (§5.9), with its status shown by
// Status and any fork the follower already holds reported to it.
func (self *pageWitness) stopState(identity *SidecarIdentity) (*HeadStopState, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed {
		return nil, ErrSidecarClosed
	}
	if self.stop != nil {
		if self.sidecarId != identity.SidecarId || self.networkId != identity.NetworkId {
			return nil, fmt.Errorf("%w: a generation of another identity", ErrPageConnectArgs)
		}
		return self.stop, nil
	}
	networkId := identity.NetworkId
	store, err := self.sidecar.instance.Store(&networkId).Directory(sidecarAuthlogDirectoryName, sidecarAuthlogClass)
	if err != nil {
		return nil, err
	}
	selfId := identity.SidecarId
	stop, err := NewHeadStopState(self.ctx, &HeadStopStateEnv{
		SidecarId: selfId,
		NetworkId: networkId,
		Sources: &HeadCheckSources{
			Auth:   self.sources,
			Gens:   self.sources,
			Groups: self.sources,
			Refs:   self.sources,
			Peers:  self.sources,
		},
		Store:    store,
		Settings: self.sidecar.settings.ProtocolSettings,
		Clock:    self.sidecar.clock,
		Log:      self.sidecar.log,
		WitnessBoundHours: func() (uint32, bool) {
			if state := self.sources.state(); state != nil {
				return state.WitnessBoundHours()
			}
			return 0, false
		},
		SharedGroup: func(groupId Id) bool {
			repoId, known := self.sources.groupRepo(groupId)
			return pageWitnessShared(self.sources.state(), selfId, repoId, known)
		},
		Alarm: func(event SidecarEvent) {
			if err := self.sidecar.Alarm(event); err != nil {
				self.sidecar.log.Warningf("[headcheck]an alarm did not raise: %s", err)
			}
		},
		RequestRound: self.requestRound,
	})
	if err != nil {
		return nil, err
	}
	self.stop, self.sidecarId, self.networkId = stop, selfId, networkId
	self.removeStatus = self.sidecar.InstallHeadCheckStatus(stop)
	if fork := self.sources.fork(); fork != nil {
		// a fork the follower found before this state ran stops sealing from its start
		go stop.ReportFork(*fork)
	}
	return stop, nil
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

// Ends the witness: its status leaves Status, and the stop state ends and is joined.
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
	if stop != nil {
		stop.Close()
	}
}

// The newest consistent witness, zero for none yet.
func (self *pageWitness) witnessedAt() time.Time {
	stop := func() *HeadStopState {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return self.stop
	}()
	if stop == nil {
		return time.Time{}
	}
	return stop.WitnessedAt()
}
