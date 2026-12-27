//go:build !ios_extension && !sidecar_http

// The live ask (DESIGN-COMPUTE §26.8's live ask and own view, D-LSTN-7, Appendix D's §6.11 and D-PROTO-18 rows; R-LSTN-3;
// LSTN-M13-12): LISTENERS and LISTENERS_RESULT (0x1901, 0x1902; protocol/listeners.proto), a peer RPC only sidecars of
// one network exchange. It rides the control-class contract any two admitted sidecars hold whatever their policy
// (rpc_contract_class.go), so a viewer refreshes the list of a host the policy keeps it from reaching, and an edge drops
// both (stream_edge.go). It stays apart from DESIGN §17.7.1's watch, which rides data-class contracts alone and answers
// only what a viewer may reach (D-LSTN-7).
//
//	answer    the host's ListenersAskServer, a component that serves LISTENERS on each client generation's dispatcher
//	          (Sidecar.ServeListenersAsk). It answers only an asker its verified state holds standing, admitted and neither
//	          revoked, parked, past its not_after nor suspended (PERMISSION_DENIED otherwise), and only an ask whose
//	          device_scope names the host itself (NOT_FOUND otherwise). It dumps its tables at once
//	          (ListenersComponent.DumpNow) and answers file, its list as it would publish it, a withheld file with no
//	          entries where its gate withholds; and own_view_entries, its own-view and hidden entries, only where
//	          include_own_view asks and the asker is a consented device of the host's member, or for a tagged host of its
//	          sponsor (DESIGN §8.5). An asker refused them gets the published list alone, never an error that says what
//	          is hidden. A list the dump finds changed is written on the publisher's schedule (DumpNow)
//	interval  each asker is answered from a dump of its own at most once an AskMinInterval: a repeat inside it is
//	          answered from the newest list a dump gave, with no new dump, and a repeat that finds none yet waits for the
//	          dump its first ask began, so a burst of asks costs the host at most one dump an asker an interval
//	bounds    an answer is held to the asker's reassembly bound, its Hello's max_body_byte_count: own-view entries past
//	          it are left out from the last, and a file that alone passes it answers RESOURCE_EXHAUSTED; the file itself
//	          holds the list's caps (EntryMaxCount, FileMaxByteCount)
//	ask       the viewer's Refresh asks one device, its own view too where the device is another of the viewer's
//	          person's, or a tagged one they sponsor, and takes the answer (ListenersViewer.TakeLive); RefreshOwn asks
//	          every other device of the viewer's person and the agents' enclaves they sponsor, whose container sockets
//	          come only this way (LSTN-M14-01), as opening a view does in the background (Open). The open views are
//	          called once an answer is taken. The Sidecar's
//	          asker reaches a host over its running client generation: the host's client resolved as HeadCheck resolves
//	          a peer's, a standing Hello's or else its binding from api verified against the host's admission in this
//	          device's state; its Hello run and the peer held to the host's sidecar; then one call, all within AskTimeout
//
//	seen      a device is there when it answers: the viewer asks each one whose list and last answer are past half of
//	          OfflineAge, any member's or tagged, for the list it publishes, each at most once a SeenAskInterval and at
//	          most SeenAskMaxCount at a time, the newest lists first (askUnseen). So a list needs no write to read young,
//	          and one that does not answer reads offline by its file's age
//
// On Community (owner decision 816's answers 19 and 24; D-LSTN-14; DESIGN §8's D-ACL-28 and D-ACL-29), each store its
// own, a host answers askers outside its store too, and a viewer on an island asks them:
//
//	other     a client of the network the host's store holds no admission of, another island's device, which reaches it
//	          over §6.4's restricted session (D-PROTO-25, rpc_restricted.go): the host takes it as an other client of
//	          the network for the listeners rules alone (AclState.ListenerReachOfOtherClient) and answers file and
//	          asker_view, never own_view_entries, whatever include_own_view asks. A peer whose admission the host's
//	          store holds but that no longer stands, revoked, parked, suspended, past its not_after or its member gone,
//	          gets nothing, the listeners session among it (§6.4's Local stores: a revoked device loses even these),
//	          an unpaired device's revoked bit-5 admission among them until the rows carry a revocation's reason
//	          (storage-plan-paired-row-reason; storage_peer.go's classifier refuses it alike)
//	paired    a device the host's island admits with capability bit 5 (D-ACL-29), standing, over the pairing's
//	          ordinary session: file and asker_view, since it too holds no copy of the host's config, and its own view
//	          only where the pairing admitted it as the device of the member the host's admission names, or of a tagged
//	          host's sponsor (§26.8's own view row: a device paired with the host among the member's devices)
//	asker     asker_view (ListenersResult.asker_view): the host's overlay address as its own compiled state holds it,
//	          with the derivation it is of the host's id in the network's derived block, empty where it holds none or
//	          one no derivation names (DESIGN §17.4); its private name as its store's config names it; and each file
//	          entry's badge, in the file's order, as its hook decides that asker's flow, a paired asker's by the hook's
//	          own code over its compiled state, which holds the asker's subject, and an other client's by the listener
//	          rules every client of the network is given, DESIGN's allow-all where the host's network has no document.
//	          The bridge's flow admission of an other client at the host (device/'s host profile) is the bridge
//	          lane's: until it lands the hook refuses such a flow whatever the badge says
//	viewer    on an island, Refresh of a device outside the viewer's config asks it as such a host, its client resolved
//	          from api's binding of it, verified and of this network, its key pinned on first use by the restricted
//	          Hello; RefreshOwn and opening a view also ask the island's peers a ListenersViewer.SetIslandPeers source
//	          names. A local app lists online clients with its network credential. The root checks the client's
//	          signed binding as a candidate. Only the subsequent Hello establishes the peer's identity.
//
// Pro and Team are unchanged: no restricted session runs there, no admission carries bit 5, and the server reads the
// outside rows only where ListenersAskServerArgs.Community answers true.
//
// Nothing a list holds reaches a log (I-13): refusals name a reason, never an entry or an address. Safe for concurrent
// use.

package sidecar

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The ask server's name among a Sidecar's components, a seal class's form.
const listenersAskComponentName = "listeners-ask"

var (
	// No live ask goes from here now: no asker is wired to the viewer, or no client generation runs to carry one.
	ErrListenersAskUnavailable = errors.New("listeners: no live ask can be sent from here now")
	// The device named is not a standing device of the network as this viewer's verified state holds it.
	ErrListenersDeviceNotFound = errors.New("listeners: no such device in this network")
	// On a Community island the peers' source (ListenersViewer.SetIslandPeers) did not answer: RefreshOwn joins it
	// beside each device's ask that failed, and it names no device.
	ErrListenersIslandPeers = errors.New("listeners: the island's peers could not be listed")
	// An answer that is not the asked device's: its Hello names another sidecar, its binding does not verify against
	// the device's admission, or it does not read.
	errListenersAskPeer = errors.New("listeners: the answer is not the asked device's")
	// A file that alone passes the asker's reassembly bound.
	errListenersAskTooLarge = errors.New("listeners: the list is past what the asker reassembles")
)

// What a host reads of its network's verified state to judge an asker (the file's answer row).
type ListenersAskAuthority interface {
	// Whether askerId stands in the network at now: admitted, neither revoked, parked, past its not_after nor suspended.
	// ErrListenersNoState where the host holds no verified state.
	Stands(askerId Id, now time.Time) (bool, error)
	// Whether askerId may see hostId's own view and hidden entries: a consented device of the member hostId's admission
	// names, or, for a tagged host, of its sponsor (DESIGN §8.5). False where that cannot be told.
	SeesOwnView(askerId Id, hostId Id) bool
}

// ListenersAskAuthority over an ACL state: its view's admissions, its suspensions and §8.5's consent.
type listenersAclAskAuthority struct {
	// the state as it stands at each ask; an error holds none
	acl func() (*AclState, error)
}

// See ListenersAskAuthority.
func (self *listenersAclAskAuthority) Stands(askerId Id, now time.Time) (bool, error) {
	acl, err := self.acl()
	if err != nil {
		return false, err
	}
	return listenersAskStands(acl, askerId, now.UnixMilli()), nil
}

// See ListenersAskAuthority.
func (self *listenersAclAskAuthority) SeesOwnView(askerId Id, hostId Id) bool {
	acl, err := self.acl()
	return err == nil && listenersAskSeesOwnView(acl, askerId, hostId)
}

// Whether askerId stands in acl's network at nowMs, so a host answers it at all: an admission not revoked, parked or past
// its not_after, its member still one, and no Suspend naming it, which closes its contracts too (DESIGN §8.6).
func listenersAskStands(acl *AclState, askerId Id, nowMs int64) bool {
	if acl == nil || !acl.Admitted(askerId) || acl.Suspended(askerId) || acl.View().Parked(askerId) {
		return false
	}
	return admissionStanding(acl.View().Sidecar(askerId), askerId, nowMs) == nil
}

// Whether askerId may see hostId's own view and hidden entries (§26.8): a consented device of the member an untagged
// host's admission names, or, for a tagged host, of its sponsor, an agents' enclave's being the member its incarnation's
// admission names beside its tags (listenersEnclaveSponsor, LSTN-M14-01); none once that member is removed, and never a
// suspended one.
func listenersAskSeesOwnView(acl *AclState, askerId Id, hostId Id) bool {
	if acl == nil || askerId == hostId || acl.Suspended(askerId) {
		return false
	}
	memberId, ok := listenersAskHostMember(acl, hostId)
	return ok && acl.ConsentedFor(askerId, memberId)
}

// The member whose devices see hostId's own view (§26.8): the member an untagged host's admission names, or a tagged
// host's sponsor, an agents' enclave's being the member its incarnation's admission names (listenersEnclaveSponsor);
// false where the state holds none.
func listenersAskHostMember(acl *AclState, hostId Id) (Id, bool) {
	host := acl.View().Sidecar(hostId)
	if host == nil {
		return Id{}, false
	}
	memberId := host.MemberId
	if 0 < len(host.TagIds) || memberId == (Id{}) {
		sponsorId, ok := acl.View().Sponsor(hostId)
		if !ok {
			sponsorId, ok = listenersEnclaveSponsor(acl.View(), hostId)
		}
		if !ok {
			return Id{}, false
		}
		memberId = sponsorId
	}
	return memberId, true
}

// How a Community host's verified state takes an asker (the file's other and paired rows).
type ListenersAskerClass int

const (
	// an asker the host's store admits, standing and not paired: answered as on Pro and Team
	ListenersAskerInside ListenersAskerClass = iota
	// a device the host's island admits with capability bit 5 (DESIGN §8's D-ACL-29), standing: file and asker_view,
	// and its own view only where the pairing admitted it as the host's member's device
	ListenersAskerPaired
	// a client of the network the host's store holds no admission of (D-ACL-28): file and asker_view alone
	ListenersAskerOther
	// a sidecar whose admission in the host's store no longer stands: revoked, parked, suspended, past its not_after or
	// its member gone. It gets nothing (§6.4's Local stores)
	ListenersAskerRefused
)

// What a Community host reads beside ListenersAskAuthority to answer an asker outside its own store (the file's other
// and paired rows). An authority that does not implement it answers no such asker: a restricted peer is refused, and a
// paired one is answered as any standing asker, with no asker_view.
type ListenersAskOutsideAuthority interface {
	// How the host's verified state takes askerId at now. ErrListenersNoState where the host holds none.
	Outside(askerId Id, now time.Time) (ListenersAskerClass, error)
	// Whether a paired askerId sees hostId's own view and hidden entries: the pairing admitted it under the member
	// hostId's admission names, or a tagged host's sponsor (§26.8's own view row). False where that cannot be told.
	PairedSeesOwnView(askerId Id, hostId Id) bool
}

// See ListenersAskOutsideAuthority.
func (self *listenersAclAskAuthority) Outside(askerId Id, now time.Time) (ListenersAskerClass, error) {
	acl, err := self.acl()
	if err != nil {
		return ListenersAskerRefused, err
	}
	return listenersAskOutside(acl, askerId, now.UnixMilli()), nil
}

// See ListenersAskOutsideAuthority.
func (self *listenersAclAskAuthority) PairedSeesOwnView(askerId Id, hostId Id) bool {
	acl, err := self.acl()
	return err == nil && listenersAskPairedSeesOwnView(acl, askerId, hostId)
}

// How acl takes askerId at nowMs (ListenersAskerClass): no admission at all is an other client of the network; one that
// does not stand is refused, a bit-5 one revoked as unpaired among them while the rows carry no revocation's reason
// (the file's other row); a standing bit-5 one is paired; any other standing one is inside.
func listenersAskOutside(acl *AclState, askerId Id, nowMs int64) ListenersAskerClass {
	switch {
	case acl == nil:
		return ListenersAskerRefused
	case acl.View().Sidecar(askerId) == nil:
		if acl.Suspended(askerId) {
			return ListenersAskerRefused
		}
		return ListenersAskerOther
	case !listenersAskStands(acl, askerId, nowMs):
		return ListenersAskerRefused
	case acl.Paired(askerId):
		return ListenersAskerPaired
	}
	return ListenersAskerInside
}

// Whether a paired askerId sees hostId's own view (§26.8's own view row, the file's paired row): a bit-5 admission, not
// revoked, naming the member whose devices see the host's own view (listenersAskHostMember), never a suspended one. The
// asker's standing at the ask is its class's (listenersAskOutside).
func listenersAskPairedSeesOwnView(acl *AclState, askerId Id, hostId Id) bool {
	if acl == nil || askerId == hostId || !acl.Paired(askerId) || acl.Suspended(askerId) || !acl.Admitted(askerId) {
		return false
	}
	memberId, ok := listenersAskHostMember(acl, hostId)
	if !ok {
		return false
	}
	asker := acl.View().Sidecar(askerId)
	return asker != nil && len(asker.TagIds) == 0 && asker.MemberId == memberId
}

// What a host's asker_view is asked for (ListenersAskServerArgs.AskerView).
type ListenersAskerQuestion struct {
	AskerId Id
	// the host's island admits the asker paired (D-ACL-29); false for an other client of the network (D-ACL-28)
	Paired bool
	// the file the answer carries, whose entries the badges follow in order
	File *protocol.ListenersFile
	Now  time.Time
}

// What NewListenersAskServer takes.
type ListenersAskServerArgs struct {
	// This host's sidecar id, false before it has one. Required.
	HostId func() (Id, bool)
	// The list as it would publish it after a dump at once: the host's ListenersComponent.DumpNow. Required.
	Dump func(ctx context.Context) (*ListenersList, error)
	// Whom the host answers, and whom it gives its own view. Required. On Community it also takes askers outside its own
	// store where it implements ListenersAskOutsideAuthority (the file's other and paired rows).
	Authority ListenersAskAuthority
	// Whether this host is on Community (Sidecar.StorageMode an island or the network store), read at each ask. Nil, or
	// false, reads no outside row, so Pro and Team answer as before.
	Community func() bool
	// A local or remote unpairing immediately ends paired reach, before the config tombstone arrives.
	PairRefused func(Id) bool
	// The host's word to an asker outside its own store (the file's asker row): its asker_view for the asker, over the
	// file the answer carries. Nil answers no such asker: a restricted peer is refused, and a paired one is answered
	// as any standing asker.
	AskerView func(ctx context.Context, question *ListenersAskerQuestion) (*protocol.ListenersAskerView, error)
	// Nil is DefaultListenersSettings.
	Settings *ListenersSettings
	// Nil reads real time.
	Clock Clock
	// Nil is the default logger.
	Log Logger
}

// What an ask server has answered, in counts alone (I-13).
type ListenersAskCounts struct {
	// asks answered from a dump begun for them
	Dumped uint64
	// repeats inside AskMinInterval, answered from the newest list a dump gave
	Repeated uint64
	// answers that carried the host's own view
	OwnViews uint64
	// answers that carried asker_view, to an asker outside the host's store (the file's other and paired rows)
	AskerViews uint64
	// asks refused: no verified peer, a body that does not read, another device's scope, an asker that does not stand
	Refused uint64
	// asks that found nothing to answer: no identity or state here, a dump that failed, a file past the asker's bound
	Failed uint64
}

// One asker's newest ask answered from a dump of its own: when it came, and the dump it began, which a repeat that finds
// no list held yet waits for.
type listenersAsked struct {
	at   time.Time
	dump *listenersAskDump
}

// One dump an ask began: its list once done is closed, nil where it failed.
type listenersAskDump struct {
	done chan struct{}
	list *ListenersList
}

// The host's side of the live ask (the file's answer, interval and bounds rows), a component that serves LISTENERS on
// each of its Sidecar's client generations.
type ListenersAskServer struct {
	args     *ListenersAskServerArgs
	settings *ListenersSettings
	clock    Clock
	log      Logger

	stateLock sync.Mutex
	// each asker answered from a dump within AskMinInterval, pruned at each ask; only standing askers and, on
	// Community, the network's other clients enter it, so it holds at most the network's clients of one interval
	asked map[Id]*listenersAsked
	// the newest list a dump gave, by the order its dump began in; nil before the first
	newest    *ListenersList
	newestSeq uint64
	dumpSeq   uint64
	counts    ListenersAskCounts
}

// An ask server over args.
func NewListenersAskServer(args *ListenersAskServerArgs) (*ListenersAskServer, error) {
	if args == nil || args.HostId == nil || args.Dump == nil || args.Authority == nil {
		return nil, fmt.Errorf("%w: a listeners ask server needs its host's id, its dump and its authority", errInvalidSettings)
	}
	settings := listenersSettingsOrDefault(args.Settings)
	if err := settings.validate(); err != nil {
		return nil, err
	}
	return &ListenersAskServer{
		args:     args,
		settings: settings,
		clock:    clockOrReal(args.Clock),
		log:      loggerOrDefault(args.Log),
		asked:    map[Id]*listenersAsked{},
	}, nil
}

// Serves the live ask (the file's answer row) on each of this Sidecar's client generations, over its listeners component
// and its verified state, until the answer takes it away: the daemon's beside each network's bridge (LSTN-M13-13) and
// the apps' (LSTN-M13-14). ErrComputeComponentUnavailable where this Sidecar holds no listeners component.
func (self *Sidecar) ServeListenersAsk() (func(), error) {
	component, err := self.Listeners()
	if err != nil {
		return nil, err
	}
	server, err := NewListenersAskServer(&ListenersAskServerArgs{
		HostId: func() (Id, bool) {
			identity := self.Identity()
			if identity == nil {
				return Id{}, false
			}
			return identity.SidecarId, true
		},
		Dump: component.DumpNow,
		Authority: &listenersAclAskAuthority{acl: func() (*AclState, error) {
			state, _, ok := listenersSidecarState(self)
			if !ok {
				return nil, ErrListenersNoState
			}
			return state.Acl()
		}},
		Community: func() bool {
			return self.StorageMode() != StorageModeHosted
		},
		PairRefused: self.IslandPairingPeerRefused,
		AskerView: func(ctx context.Context, question *ListenersAskerQuestion) (*protocol.ListenersAskerView, error) {
			return self.listenersAskerView(ctx, component, question)
		},
		Settings: component.settings,
		Clock:    self.clock,
		Log:      self.log,
	})
	if err != nil {
		return nil, err
	}
	return self.AddComponent(server)
}

// See SidecarComponent.
func (self *ListenersAskServer) Name() string {
	return listenersAskComponentName
}

// Serves LISTENERS on the generation's dispatcher until env.Ctx ends. See SidecarComponent.
func (self *ListenersAskServer) Attach(env *SidecarEnv) error {
	if env == nil || env.Subprotocol == nil {
		return errors.New("listeners ask: the generation's dispatcher")
	}
	return self.attach(env.Ctx, env.Subprotocol)
}

// What the server reaches of a generation's dispatcher: a *Subprotocol, or a test's.
type listenersAskHandlers interface {
	Handle(messageType protocol.MessageType, handler SubprotocolHandler, options *HandleOptions) (remove func(), err error)
}

// Attach on a dispatcher.
func (self *ListenersAskServer) attach(ctx context.Context, dispatcher listenersAskHandlers) error {
	remove, err := dispatcher.Handle(protocol.MessageType_LISTENERS, self.handle, nil)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, remove)
	return nil
}

// Nothing of the server's own runs between asks, and an ask ends with its request. See SidecarComponent.
func (self *ListenersAskServer) Close() {
}

// What the server has answered so far.
func (self *ListenersAskServer) Counts() ListenersAskCounts {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.counts
}

// Moves the counts under the lock.
func (self *ListenersAskServer) count(update func(counts *ListenersAskCounts)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	update(&self.counts)
}

// One ask (the file's answer row). Refused PERMISSION_DENIED without a verified peer or for an asker that does not stand,
// INVALID_ARGUMENT for a body that does not read, and NOT_FOUND for a scope that is not this host; UNAVAILABLE while this
// host has no identity, no verified state or no list to answer, and RESOURCE_EXHAUSTED for a file past the asker's
// bound. No refusal names an entry, and none says what the asker is not shown.
func (self *ListenersAskServer) handle(ctx context.Context, request *SubprotocolRequest) ([]byte, error) {
	refuse := func(code protocol.ErrorCode, message string) ([]byte, error) {
		self.count(func(counts *ListenersAskCounts) { counts.Refused += 1 })
		return nil, &SubprotocolError{Code: code, Message: message}
	}
	fail := func(code protocol.ErrorCode, message string) ([]byte, error) {
		self.count(func(counts *ListenersAskCounts) { counts.Failed += 1 })
		return nil, &SubprotocolError{Code: code, Message: message}
	}
	if request.Peer == nil {
		return refuse(protocol.ErrorCode_ERR_PERMISSION_DENIED, "no verified peer")
	}
	ask := &protocol.ListenersRequest{}
	if err := proto.Unmarshal(request.Body, ask); err != nil {
		return refuse(protocol.ErrorCode_ERR_INVALID_ARGUMENT, "the ask does not read")
	}
	hostId, ok := self.args.HostId()
	if !ok {
		return fail(protocol.ErrorCode_ERR_UNAVAILABLE, "this device has no identity yet")
	}
	if !bytes.Equal(ask.GetDeviceScope(), hostId.Bytes()) {
		return refuse(protocol.ErrorCode_ERR_NOT_FOUND, "the ask names another device")
	}
	askerId := request.Peer.SidecarId
	now := self.clock.Now()
	class, err := self.classify(request.Peer, now)
	if err != nil {
		return fail(protocol.ErrorCode_ERR_UNAVAILABLE, "this device holds no verified state of the network")
	}
	if class == ListenersAskerRefused {
		return refuse(protocol.ErrorCode_ERR_PERMISSION_DENIED, "the asker does not stand in this network")
	}
	list, err := self.list(ctx, askerId, now)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[listeners] a live ask found no list to answer")
		}
		return fail(protocol.ErrorCode_ERR_UNAVAILABLE, "this device has no list to answer")
	}
	ownView := false
	var askerView *protocol.ListenersAskerView
	switch class {
	case ListenersAskerInside:
		ownView = ask.GetIncludeOwnView() && self.args.Authority.SeesOwnView(askerId, hostId)
	case ListenersAskerPaired, ListenersAskerOther:
		// an other client never gets the own view, whatever it asks (D-ACL-28)
		askerView, err = self.args.AskerView(ctx, &ListenersAskerQuestion{AskerId: askerId, Paired: class == ListenersAskerPaired,
			File: list.File, Now: now})
		if err != nil || askerView == nil {
			if self.log.V(1).Enabled() {
				self.log.Infof("[listeners] a live ask from outside this store found no asker view to answer")
			}
			return fail(protocol.ErrorCode_ERR_UNAVAILABLE, "this device cannot say what the asker may reach yet")
		}
	}
	// The dump and the host's view may wait on I/O. Recheck the class after both before releasing an
	// outside answer, and read permission for the paired own view only at that point.
	if askerView != nil {
		current, err := self.classify(request.Peer, self.clock.Now())
		if err != nil {
			return fail(protocol.ErrorCode_ERR_UNAVAILABLE, "this device holds no verified state of the network")
		}
		if current != class {
			return refuse(protocol.ErrorCode_ERR_PERMISSION_DENIED, "the asker's admission changed")
		}
		if class == ListenersAskerPaired && ask.GetIncludeOwnView() {
			outside := self.args.Authority.(ListenersAskOutsideAuthority)
			ownView = outside.PairedSeesOwnView(askerId, hostId)
		}
	}
	body, err := listenersAskAnswer(list, ownView, askerView, request.Peer.MaxBodyByteCount, self.settings)
	switch {
	case errors.Is(err, errListenersAskTooLarge):
		return fail(protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED, "the list is past what the asker reassembles")
	case err != nil:
		return fail(protocol.ErrorCode_ERR_UNAVAILABLE, "this device's list does not write")
	}
	self.count(func(counts *ListenersAskCounts) {
		if ownView {
			counts.OwnViews += 1
		}
		if askerView != nil {
			counts.AskerViews += 1
		}
	})
	return body, nil
}

// How the host takes peer at now (the file's answer, other and paired rows). A restricted peer (D-PROTO-25), whose
// admission the host's store does not hold standing, is answered only on Community, and only as an other client of the
// network, one the store holds no admission of at all; a peer of an ordinary session must stand, and on Community a
// standing bit-5 admission is paired. An error where the host holds no verified state.
func (self *ListenersAskServer) classify(peer *SubprotocolPeerIdentity, now time.Time) (ListenersAskerClass, error) {
	outside, hasOutside := self.args.Authority.(ListenersAskOutsideAuthority)
	community := hasOutside && self.args.AskerView != nil && self.args.Community != nil && self.args.Community()
	if peer.Restricted {
		if !community {
			return ListenersAskerRefused, nil
		}
		class, err := outside.Outside(peer.SidecarId, now)
		if err != nil {
			return ListenersAskerRefused, err
		}
		if class != ListenersAskerOther {
			// one admitted since its Hello holds an ordinary session at its next; any other is refused
			return ListenersAskerRefused, nil
		}
		return ListenersAskerOther, nil
	}
	stands, err := self.args.Authority.Stands(peer.SidecarId, now)
	if err != nil {
		return ListenersAskerRefused, err
	}
	if !stands {
		return ListenersAskerRefused, nil
	}
	if community {
		class, err := outside.Outside(peer.SidecarId, now)
		if err != nil {
			return ListenersAskerRefused, err
		}
		if class == ListenersAskerPaired {
			if self.args.PairRefused != nil && self.args.PairRefused(peer.SidecarId) {
				return ListenersAskerRefused, nil
			}
			return ListenersAskerPaired, nil
		}
		if class != ListenersAskerInside {
			return ListenersAskerRefused, nil
		}
	}
	return ListenersAskerInside, nil
}

// The list an ask of askerId's at now is answered from (the file's interval row): the newest list a dump gave where the
// asker was answered from a dump of its own within AskMinInterval, or that dump's own where none is held yet; else a
// dump begun for this ask. A failed dump keeps no interval, so the asker's next ask dumps again.
func (self *ListenersAskServer) list(ctx context.Context, askerId Id, now time.Time) (*ListenersList, error) {
	held, wait, dump, seq := func() (*ListenersList, *listenersAskDump, *listenersAskDump, uint64) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		for heldId, asked := range self.asked {
			if self.settings.AskMinInterval <= now.Sub(asked.at) {
				delete(self.asked, heldId)
			}
		}
		if asked, ok := self.asked[askerId]; ok {
			self.counts.Repeated += 1
			if self.newest != nil {
				return self.newest, nil, nil, 0
			}
			return nil, asked.dump, nil, 0
		}
		self.dumpSeq += 1
		dump := &listenersAskDump{done: make(chan struct{})}
		self.asked[askerId] = &listenersAsked{at: now, dump: dump}
		self.counts.Dumped += 1
		return nil, nil, dump, self.dumpSeq
	}()
	switch {
	case held != nil:
		return held, nil
	case wait != nil:
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-wait.done:
		}
		if wait.list == nil {
			return nil, errors.New("listeners: the dump an earlier ask began failed")
		}
		return wait.list, nil
	}
	testHookBarrier("listeners_ask.dump.before", "")
	list, err := self.args.Dump(ctx)
	testHookBarrier("listeners_ask.dump.after", "")
	if err == nil && (list == nil || list.File == nil) {
		err = errors.New("listeners: the dump answered no list")
	}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if err == nil {
			dump.list = list
			if self.newestSeq < seq {
				self.newest, self.newestSeq = list, seq
			}
		} else if asked, ok := self.asked[askerId]; ok && asked.dump == dump {
			delete(self.asked, askerId)
		}
		close(dump.done)
	}()
	if err != nil {
		return nil, err
	}
	return list, nil
}

// One ask's answer (the file's bounds row): list's file as it would publish it, askerView where the asker is outside the
// host's store, and its own view where ownView, held to maxByteCount, the asker's reassembly bound (none where zero):
// own-view entries past it left out from the last, and errListenersAskTooLarge for a file that, with askerView, alone
// passes it, since the asker reads the file's entries by its badges.
func listenersAskAnswer(list *ListenersList, ownView bool, askerView *protocol.ListenersAskerView, maxByteCount uint32,
	settings *ListenersSettings) ([]byte, error) {
	file, err := MarshalListenersFile(list.File, settings)
	if err != nil {
		return nil, err
	}
	result := &protocol.ListenersResult{File: file, AskerView: askerView}
	byteCount := proto.Size(result)
	if 0 < maxByteCount && int64(maxByteCount) < int64(byteCount) {
		return nil, errListenersAskTooLarge
	}
	if ownView {
		for _, entry := range list.Own {
			// field 2's tag, the entry's length and its bytes
			cost := protowire.SizeTag(2) + protowire.SizeBytes(proto.Size(entry))
			if 0 < maxByteCount && int64(maxByteCount) < int64(byteCount+cost) {
				break
			}
			result.OwnViewEntries = append(result.OwnViewEntries, entry)
			byteCount += cost
		}
	}
	return proto.Marshal(result)
}

// What a viewer asks a host live with (the file's ask row).
type ListenersAsker interface {
	// hostId's answer to a LISTENERS naming it, asking its own view too where includeOwnView, or why there is none.
	Ask(ctx context.Context, hostId Id, includeOwnView bool) (*protocol.ListenersResult, error)
}

// What an ask reaches of a client generation's dispatcher: a *Subprotocol, or a test's.
type listenersAskDispatcher interface {
	EnsureHello(ctx context.Context, clientId Id) error
	PeerIdentity(clientId Id) (*SubprotocolPeerIdentity, bool)
	Call(ctx context.Context, clientId Id, messageType protocol.MessageType, body []byte, options *CallOptions) ([]byte, error)
}

// One live ask of hostId over dispatcher (the file's ask row): the host's client by resolve, its Hello run and the peer
// held to the host's sidecar, then the call within timeout. TakeLive then parses the answer's file for the host.
func askListenersHost(ctx context.Context, dispatcher listenersAskDispatcher, resolve func(ctx context.Context) (Id, error), hostId Id,
	includeOwnView bool, timeout time.Duration) (*protocol.ListenersResult, error) {
	clientId, err := resolve(ctx)
	if err != nil {
		return nil, err
	}
	if err := dispatcher.EnsureHello(ctx, clientId); err != nil {
		return nil, err
	}
	peer, ok := dispatcher.PeerIdentity(clientId)
	if !ok || peer.SidecarId != hostId {
		return nil, errListenersAskPeer
	}
	body, err := proto.Marshal(&protocol.ListenersRequest{DeviceScope: hostId.Bytes(), IncludeOwnView: includeOwnView})
	if err != nil {
		return nil, err
	}
	response, err := dispatcher.Call(ctx, clientId, protocol.MessageType_LISTENERS, body, &CallOptions{
		Timeout: timeout,
		checkPeer: func(current *SubprotocolPeerIdentity) bool {
			return listenersSamePeer(peer, current)
		},
	})
	if err != nil {
		return nil, err
	}
	result := &protocol.ListenersResult{}
	if err := proto.Unmarshal(response, result); err != nil {
		return nil, fmt.Errorf("%w: it does not read", errListenersAskPeer)
	}
	return result, nil
}

// A re-Hello during an internal retry must preserve the host's identity and the scope of this request.
func listenersSamePeer(expected, current *SubprotocolPeerIdentity) bool {
	if current == nil || current.SidecarId != expected.SidecarId || current.Restricted != expected.Restricted ||
		peerSessionOtherStore(current) != peerSessionOtherStore(expected) ||
		!bytes.Equal(current.IdentityPublicKey, expected.IdentityPublicKey) {
		return false
	}
	if expected.Restricted || !peerSessionOtherStore(expected) {
		return true
	}
	return bytes.Equal(current.Admission.Row.GetAdmissionSha256(), expected.Admission.Row.GetAdmissionSha256())
}

// ListenersAsker over a Sidecar's running client generation (the file's ask row).
type listenersSidecarAsker struct {
	sidecar  *Sidecar
	settings *ListenersSettings
}

// See ListenersAsker.
func (self *listenersSidecarAsker) Ask(ctx context.Context, hostId Id, includeOwnView bool) (*protocol.ListenersResult, error) {
	subprotocol := self.sidecar.runningSubprotocol()
	if subprotocol == nil {
		return nil, fmt.Errorf("%w: no client generation runs", ErrListenersAskUnavailable)
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.AskTimeout)
	defer cancel()
	resolve := func(ctx context.Context) (Id, error) {
		return self.sidecar.listenersHostClient(ctx, subprotocol, hostId)
	}
	return askListenersHost(ctx, subprotocol, resolve, hostId, includeOwnView, self.settings.AskTimeout)
}

// The client this Sidecar reaches hostId at (the file's ask row): a standing Hello's, else its current binding from
// api, which counts only once it verifies, names this network and the host, and carries the identity key the host's
// admission in this device's verified state holds. On a Community island a host that state holds no admission of at
// all is another island's device (the file's viewer row): a standing restricted Hello's client, else its binding from
// api, verified and naming this network and the host, its key pinned on first use by the restricted Hello that follows
// (D-PROTO-25). ErrListenersDeviceNotFound for any other host the state does not hold standing.
func (self *Sidecar) listenersHostClient(ctx context.Context, subprotocol *Subprotocol, hostId Id) (Id, error) {
	state, _, ok := listenersSidecarState(self)
	if !ok {
		return Id{}, ErrListenersNoState
	}
	admission := state.Sidecar(hostId)
	outside := admission == nil && self.listenersIsland()
	if !outside {
		if admissionStanding(admission, hostId, self.clock.Now().UnixMilli()) != nil || state.Suspended(hostId) ||
			(configRowPaired(admission.Row) && self.IslandPairingPeerRefused(hostId)) {
			return Id{}, ErrListenersDeviceNotFound
		}
		if clientId, ok := listenersAdmittedClientOf(subprotocol, hostId, admission); ok {
			return clientId, nil
		}
	} else {
		if clientId, ok := listenersRestrictedClientOf(subprotocol, hostId); ok {
			return clientId, nil
		}
	}
	if self.sidecarApi == nil {
		return Id{}, fmt.Errorf("%w: no api to resolve the device's client", ErrListenersAskUnavailable)
	}
	record, err := self.sidecarApi.GetIdentity(ctx, hostId, 0)
	if err != nil {
		return Id{}, err
	}
	binding, err := VerifySidecarIdentityBinding(record.Binding)
	if err != nil {
		return Id{}, fmt.Errorf("%w: %w", errListenersAskPeer, err)
	}
	if binding.SidecarId != hostId || binding.NetworkId != state.NetworkId() {
		return Id{}, errListenersAskPeer
	}
	if !outside {
		key, known := admissionIdentityKeySha256(admission)
		if !known || binding.IdentityKeySha256() != key {
			return Id{}, errListenersAskPeer
		}
	}
	return binding.ClientId, nil
}

// Whether this Sidecar views as a Community island (the file's viewer row): its store holds only its own island's
// files (StorageModeIsland), and D-PROTO-25's restricted sessions run, which alone carry an ask to another island.
func (self *Sidecar) listenersIsland() bool {
	return self.RestrictedSessions() && self.StorageMode() == StorageModeIsland
}

// Resolves the app's online client ids into candidates for an island viewer. Only the app lists the
// network's clients. No network credential crosses this boundary. A candidate confers no admission.
func (self *Sidecar) ListenersIslandPeers(ctx context.Context, networkId Id, clients []Id) ([]Id, error) {
	identity := self.Identity()
	if identity == nil || identity.NetworkId != networkId || !self.listenersIsland() || self.sidecarApi == nil {
		return nil, ErrListenersIslandPeers
	}
	return listenersIslandPeerIds(ctx, identity, clients, self.sidecarApi.GetIdentityByClient)
}

// Only the current binding for this client in this network is a hint. A plain app client may have no binding.
// Keep independent verified candidates when one lookup fails.
func listenersIslandPeerIds(ctx context.Context, identity *SidecarIdentity, clients []Id,
	lookup func(context.Context, Id) (*SidecarIdentityRecord, error)) ([]Id, error) {
	seen := map[Id]bool{identity.ClientId: true}
	peers := []Id{}
	var failed error
	for _, clientId := range clients {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if clientId == (Id{}) || seen[clientId] {
			continue
		}
		seen[clientId] = true
		record, err := lookup(ctx, clientId)
		var refusal *SidecarApiError
		if errors.As(err, &refusal) && refusal.Status == http.StatusNotFound {
			continue
		}
		if err != nil || record == nil || record.Status != "active" {
			failed = ErrListenersIslandPeers
			continue
		}
		binding, err := VerifySidecarIdentityBinding(record.Binding)
		if err != nil || binding.NetworkId != identity.NetworkId || binding.ClientId != clientId ||
			binding.SidecarId != record.SidecarId || !bytes.Equal(binding.IdentityPublicKey, record.IdentityPublicKey) {
			failed = ErrListenersIslandPeers
			continue
		}
		if record.SidecarId != identity.SidecarId {
			peers = append(peers, record.SidecarId)
		}
	}
	return peers, failed
}

// HeadCheck excludes other stores. A paired listener can use its verified ordinary Hello, provided the
// identity key and pairing still match this admission. A restricted Hello never substitutes for one.
func listenersAdmittedClientOf(subprotocol *Subprotocol, hostId Id, admission *AclSidecar) (Id, bool) {
	key, ok := admissionIdentityKeySha256(admission)
	if !ok {
		return Id{}, false
	}
	paired := configRowPaired(admission.Row)
	now := subprotocol.clock.Now()
	subprotocol.stateLock.Lock()
	defer subprotocol.stateLock.Unlock()
	for sourceId, identity := range subprotocol.sourceIdIdentities {
		peer := identity.peer
		if peer == nil || peer.SidecarId != hostId || peer.Restricted || !now.Before(identity.expireTime) ||
			paired != peerSessionOtherStore(peer) || !isSigningKeyLength(peer.IdentityPublicKey) ||
			bridge.SigningKeyHash(peer.IdentityPublicKey) != key {
			continue
		}
		if paired && !bytes.Equal(peer.Admission.Row.GetAdmissionSha256(), admission.Row.GetAdmissionSha256()) {
			continue
		}
		return Id(sourceId), true
	}
	return Id{}, false
}

// The client of a standing restricted Hello with sidecarId (rpc_restricted.go), as verifiedClientOf finds an ordinary
// one's; false for none.
func listenersRestrictedClientOf(subprotocol *Subprotocol, sidecarId Id) (Id, bool) {
	now := subprotocol.clock.Now()
	subprotocol.stateLock.Lock()
	defer subprotocol.stateLock.Unlock()
	for sourceId, identity := range subprotocol.sourceIdIdentities {
		if identity.peer != nil && identity.peer.Restricted && identity.peer.SidecarId == sidecarId && now.Before(identity.expireTime) {
			return Id(sourceId), true
		}
	}
	return Id{}, false
}

// Whether a viewer of viewerMemberId asks device for its own view (the file's ask row): another of the viewer's person's
// untagged devices, or a tagged one they sponsor. The host decides whether to give it.
func listenersAskOwnView(device *ListenersViewDevice, viewerMemberId Id) bool {
	if viewerMemberId == (Id{}) {
		return false
	}
	if len(device.TagIds) == 0 {
		return device.MemberId == viewerMemberId
	}
	return device.SponsorId == viewerMemberId
}

// The scope requested from one host. The request's address also identifies its place in the per-host order.
type listenersAskTarget struct {
	hostId        Id
	networkId     Id
	ownView       bool
	outside       bool
	paired        bool
	pairAdmission string
	fromPeers     bool
}

// A live ask cannot upgrade its own rights with fields in the response.
func listenersTarget(config *ListenersViewConfig, hostId Id, device *ListenersViewDevice) *listenersAskTarget {
	target := &listenersAskTarget{hostId: hostId, networkId: config.NetworkId}
	if device == nil {
		target.outside = true
		return target
	}
	target.ownView = listenersAskOwnView(device, config.ViewerMemberId)
	if device.Paired {
		target.outside, target.paired = true, true
		target.pairAdmission = device.pairAdmission
	}
	return target
}

// Asks hostId for its list now (the file's ask row) and takes its answer, its own view too where hostId is another of
// this viewer's person's devices or a tagged one they sponsor; the open views are called once it is taken. A refresh of
// this device dumps its own tables at once instead (ListenersViewerArgs.DumpOwn). On a Community island a device the
// config does not hold is asked as another island's (the file's viewer row), never for its own view.
// ErrListenersDeviceNotFound for a device the config does not hold standing, anywhere else, ErrListenersAskUnavailable
// where no asker is wired.
func (self *ListenersViewer) Refresh(ctx context.Context, hostId Id) error {
	generation := self.viewGeneration()
	viewerId, ok := self.args.ViewerId()
	if !ok {
		return ErrSidecarNoIdentity
	}
	if hostId == viewerId {
		if self.args.DumpOwn != nil {
			if err := self.args.DumpOwn(ctx); err != nil {
				return err
			}
		}
		self.changed()
		return nil
	}
	if self.args.Ask == nil {
		return ErrListenersAskUnavailable
	}
	config, err := self.args.Network.Config(ctx, viewerId)
	if err != nil {
		return err
	}
	index := slices.IndexFunc(config.Devices, func(device *ListenersViewDevice) bool { return device.SidecarId == hostId })
	var device *ListenersViewDevice
	switch {
	case 0 <= index:
		device = config.Devices[index]
		if device.Suspended || device.pairRefused {
			return ErrListenersDeviceNotFound
		}
	case !config.Island || hostId == (Id{}):
		return ErrListenersDeviceNotFound
	}
	target := listenersTarget(config, hostId, device)
	self.readBeforeAsk(ctx, config, target)
	moved, err := self.ask(ctx, target, generation)
	if moved {
		self.changed()
	}
	return err
}

// Asks every other device of this viewer's person, and each agents' enclave the person sponsors, for its list and own
// view at once (the file's ask row), as opening a view does, and takes each answer; the open views are called once,
// after the last. On a Community island it also asks each paired device of the config, and each peer its island
// peers' source names that the config does not hold, without the own view unless the device is the person's (the
// file's viewer row; §26.8's Community island row), since neither's file is in this island's repo. The asks run side
// by side, each within AskTimeout; the error joins each one that failed, the answers taken from the rest standing. A
// tagged viewer has no person, and asks none of its own.
func (self *ListenersViewer) RefreshOwn(ctx context.Context) error {
	return self.refreshOwn(ctx, self.viewGeneration())
}

// Refreshes this view generation using the network and island peer sources.
func (self *ListenersViewer) refreshOwn(ctx context.Context, generation uint64) error {
	viewerId, ok := self.args.ViewerId()
	if !ok {
		return ErrSidecarNoIdentity
	}
	if self.args.Ask == nil {
		return ErrListenersAskUnavailable
	}
	config, err := self.args.Network.Config(ctx, viewerId)
	if err != nil {
		return err
	}
	asked := []*listenersAskTarget{}
	held := map[Id]bool{viewerId: true}
	for _, device := range config.Devices {
		held[device.SidecarId] = true
		if device.SidecarId == viewerId || device.Suspended || device.pairRefused {
			continue
		}
		person := config.ViewerMemberId != (Id{})
		own := person && len(device.TagIds) == 0 && device.MemberId == config.ViewerMemberId
		sponsored := person && device.Enclave && device.SponsorId == config.ViewerMemberId
		if own || sponsored || (config.Island && device.Paired) {
			asked = append(asked, listenersTarget(config, device.SidecarId, device))
		}
	}
	var peersErr error
	withdrawn := false
	if peers := self.islandPeersSource(); config.Island && peers != nil {
		// A complete online list may end an older unpaired answer, never a later one or a pending ask.
		previous := self.outsideAnswers()
		peersCtx, cancel := context.WithTimeout(ctx, self.settings.ViewReadTimeout)
		peerIds, err := peers(peersCtx)
		cancel()
		if err != nil {
			peersErr = fmt.Errorf("%w: %w", ErrListenersIslandPeers, err)
		}
		for _, peerId := range peerIds {
			if peerId == (Id{}) || held[peerId] {
				continue
			}
			held[peerId] = true
			target := listenersTarget(config, peerId, nil)
			target.fromPeers = true
			asked = append(asked, target)
		}
		if err == nil {
			withdrawn = self.withdrawAbsent(previous, held, generation)
		}
	}
	self.readBeforeAsk(ctx, config, asked...)
	errs := make([]error, len(asked))
	moved := make([]bool, len(asked))
	var asks sync.WaitGroup
	for index, ask := range asked {
		asks.Add(1)
		go func() {
			defer asks.Done()
			moved[index], errs[index] = self.ask(ctx, ask, generation)
		}()
	}
	asks.Wait()
	if withdrawn || slices.Contains(moved, true) {
		self.changed()
	}
	return errors.Join(append(errs, peersErr)...)
}

// The source only describes hosts it previously supplied. Neither a direct ask by id nor a pairing
// depends on the app's device list, which omits child clients.
func (self *ListenersViewer) outsideAnswers() map[Id]*listenersLive {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	previous := map[Id]*listenersLive{}
	for hostId, live := range self.live {
		if live.askerView != nil && live.fromPeers {
			previous[hostId] = live
		}
	}
	return previous
}

// Marks unanswered each host of previous that held no longer lists, unless the lease moved on; whether any changed.
func (self *ListenersViewer) withdrawAbsent(previous map[Id]*listenersLive, held map[Id]bool, generation uint64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.closed || generation != self.leaseGen {
		return false
	}
	changed := false
	for hostId, live := range previous {
		if !held[hostId] && self.live[hostId] == live {
			self.live[hostId] = &listenersLive{unanswered: true, networkId: live.networkId}
			changed = true
		}
	}
	return changed
}

// The next ask ends an outside answer and its route immediately. Only the last ask begun for this host
// may publish a replacement or mark it offline. No lock is held over the call or parsing.
func (self *ListenersViewer) ask(ctx context.Context, target *listenersAskTarget, generation uint64) (bool, error) {
	hostId := target.hostId
	var storedVersion uint64
	start := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || generation != self.leaseGen {
			return false
		}
		self.pending[hostId] = target
		storedVersion = self.storedVersionWithLock(hostId)
		if held := self.live[hostId]; held != nil && (held.askerView != nil || held.unanswered) {
			delete(self.live, hostId)
		}
		return true
	}()
	if !start {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, self.settings.AskTimeout)
	defer cancel()
	result, err := self.args.Ask.Ask(ctx, hostId, target.ownView)
	var live *listenersLive
	if err == nil {
		live, err = self.readAnswer(target, result)
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.pending[hostId] != target {
		return false, err
	}
	delete(self.pending, hostId)
	if err != nil {
		if !target.outside {
			return false, err
		}
		// A first unanswered island peer is visible too. Keep no address, name or own entries from a prior ask.
		live = &listenersLive{
			unanswered: true, paired: target.paired, networkId: target.networkId, pairAdmission: target.pairAdmission,
		}
	}
	live.storedVersion = storedVersion
	self.live[hostId] = live
	return true, err
}

// Opening a view starts a background refresh unless one already runs for the current view generation.
func (self *ListenersViewer) refreshOwnInBackground() {
	if self.args.Ask == nil {
		return
	}
	generation, started := func() (uint64, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		generation := self.leaseGen
		if self.closed || (self.askingOwn && self.askingOwnGen == generation) {
			return 0, false
		}
		self.askingOwn = true
		self.askingOwnGen = generation
		self.asks.Add(1)
		return generation, true
	}()
	if !started {
		return
	}
	go func() {
		defer self.asks.Done()
		err := self.refreshOwn(self.asksCtx, generation)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if self.askingOwnGen == generation {
				self.askingOwn = false
			}
		}()
		if err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[listeners] a live ask of this person's other devices was not answered")
		}
	}()
}

// List, after asking the devices whose lists are too old to tell whether they are there (the file's seen row), for a
// caller with no view open: it waits SeenAskWait at most, and a device that has not answered by then reads by its file.
func (self *ListenersViewer) ListSeen(ctx context.Context) (*ListenersView, error) {
	generation := self.viewGeneration()
	view, config, err := self.list(ctx)
	if err != nil {
		return nil, err
	}
	unseen := self.takeUnseen(view, config)
	if len(unseen) == 0 {
		return view, nil
	}
	askCtx, cancel := context.WithTimeout(ctx, self.settings.SeenAskWait)
	defer cancel()
	if !self.askUnseen(askCtx, unseen, generation) {
		return view, nil
	}
	view, _, err = self.list(ctx)
	return view, err
}

// The devices of view to ask whether they are there (the file's seen row), each counted as asked now. None where no
// asker is wired. A paired or another island's device is RefreshOwn's, since only an answer lists it.
func (self *ListenersViewer) takeUnseen(view *ListenersView, config *ListenersViewConfig) []*listenersAskTarget {
	if self.args.Ask == nil {
		return nil
	}
	devices := map[Id]*ListenersViewDevice{}
	for _, device := range config.Devices {
		devices[device.SidecarId] = device
	}
	old := []*ListenersDeviceView{}
	for _, deviceView := range view.Devices {
		device := devices[deviceView.SidecarId]
		if device != nil && !device.Paired && deviceView.Listed && deviceView.Group != ListenersGroupThisDevice &&
			self.settings.OfflineAge/2 < deviceView.Age {
			old = append(old, deviceView)
		}
	}
	slices.SortStableFunc(old, func(a *ListenersDeviceView, b *ListenersDeviceView) int { return cmp.Compare(a.Age, b.Age) })
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	for hostId, at := range self.seenAskedAt {
		if self.settings.SeenAskInterval <= view.At.Sub(at) {
			delete(self.seenAskedAt, hostId)
		}
	}
	unseen := []*listenersAskTarget{}
	for _, deviceView := range old {
		if self.settings.SeenAskMaxCount <= len(unseen) {
			break
		}
		if _, asked := self.seenAskedAt[deviceView.SidecarId]; asked {
			continue
		}
		self.seenAskedAt[deviceView.SidecarId] = view.At
		unseen = append(unseen, listenersTarget(config, deviceView.SidecarId, devices[deviceView.SidecarId]))
	}
	return unseen
}

// Asks each of unseen side by side, and answers whether any answer was taken.
func (self *ListenersViewer) askUnseen(ctx context.Context, unseen []*listenersAskTarget, generation uint64) bool {
	moved := make([]bool, len(unseen))
	var asks sync.WaitGroup
	for index, target := range unseen {
		asks.Add(1)
		go func() {
			defer asks.Done()
			moved[index], _ = self.ask(ctx, target, generation)
		}()
	}
	asks.Wait()
	return slices.Contains(moved, true)
}

// Asks view's unseen devices while a view is open, and calls the open views once an answer was taken.
func (self *ListenersViewer) askUnseenInBackground(view *ListenersView, config *ListenersViewConfig) {
	open := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		return !self.closed && 0 < len(self.views)
	}()
	if !open {
		return
	}
	unseen := self.takeUnseen(view, config)
	if len(unseen) == 0 {
		return
	}
	generation, started := func() (uint64, bool) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed {
			return 0, false
		}
		self.asks.Add(1)
		return self.leaseGen, true
	}()
	if !started {
		return
	}
	go func() {
		defer self.asks.Done()
		if self.askUnseen(self.asksCtx, unseen, generation) {
			self.changed()
		}
	}()
}

// The standing device a person names: its sidecar id, its client name or its private name, case aside for a name.
// ErrListenersDeviceNotFound where none is that, or a name two devices share.
func (self *ListenersViewer) resolveDevice(ctx context.Context, name string) (Id, error) {
	viewerId, ok := self.args.ViewerId()
	if !ok {
		return Id{}, ErrSidecarNoIdentity
	}
	config, err := self.args.Network.Config(ctx, viewerId)
	if err != nil {
		return Id{}, err
	}
	if sidecarId, err := ParseId(name); err == nil {
		for _, device := range config.Devices {
			if device.SidecarId == sidecarId {
				if device.pairRefused {
					return Id{}, ErrListenersDeviceNotFound
				}
				return sidecarId, nil
			}
		}
		// on an island, another island's device by its id, which Refresh asks as such (the file's viewer row)
		if config.Island && sidecarId != (Id{}) {
			return sidecarId, nil
		}
		return Id{}, ErrListenersDeviceNotFound
	}
	found := []Id{}
	for _, device := range config.Devices {
		if device.pairRefused {
			continue
		}
		if (device.ClientName != "" && strings.EqualFold(device.ClientName, name)) ||
			(device.PrivateName != "" && strings.EqualFold(device.PrivateName, name)) {
			found = append(found, device.SidecarId)
		}
	}
	if config.Island {
		// another island's device by the private name its last answer's asker_view gave
		for _, hostId := range self.askedNamed(name, config) {
			if !slices.Contains(found, hostId) {
				found = append(found, hostId)
			}
		}
	}
	if len(found) != 1 {
		return Id{}, ErrListenersDeviceNotFound
	}
	return found[0], nil
}

// What a host's asker_view is built from (listenersAskerViewOf): its own verified state and policy, its compiled
// state, its hook's evaluation and its name.
type listenersAskerViewSource struct {
	networkId Id
	hostId    Id
	acl       *AclState
	state     *ConfigState
	// the document's local policy as the host compiled it; nil with none
	local *AclLocalPolicy
	// the state the host's hook enforces, its bridge's newest compile; nil before one
	compiled *bridge.BridgeState
	// the hook's own evaluation (ListenersHost.Reach); nil evaluates nothing
	reach ListenersReachFunction
	// the network's acknowledgment of listeners:publish, nil where none stands
	networkAck *BridgeListenersNetworkAck
	// <client>.<net>.<root> as the host's store's config names it; empty where it is not known here
	privateName string
}

// The Sidecar's asker_view (the file's asker row): its address as its bridge's newest compile holds it, its private
// name as its store's config and its bridge's zone give it, and each entry's badge for the asker, by its hook's own
// evaluation for a paired asker and by the listener rules every client is given for an other client.
// ErrListenersNoState where it holds no verified state.
func (self *Sidecar) listenersAskerView(ctx context.Context, component *ListenersComponent, question *ListenersAskerQuestion) (*protocol.ListenersAskerView, error) {
	state, hostId, ok := listenersSidecarState(self)
	if !ok || state.Base() == nil {
		return nil, ErrListenersNoState
	}
	acl, err := state.Acl()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrListenersNoState, err)
	}
	follower := self.ConfigFollower()
	if follower == nil {
		// closed since the state was read
		return nil, ErrListenersNoState
	}
	source := &listenersAskerViewSource{networkId: state.NetworkId(), hostId: hostId, acl: acl, state: state, local: follower.AclLocal()}
	if question.Paired {
		// the implicit rule's hold, which a tagged asker's badge reads (listenersAclBadgePolicy.WaitsForNetworkAck)
		source.networkAck = self.ListenersNetworkAck(ctx)
	}
	if bridgeComponent := self.bridgeComponent(); bridgeComponent != nil {
		if compiled := bridgeComponent.Compiled(); compiled != nil {
			source.compiled = compiled.State
		}
	}
	if binding := component.currentBinding(); binding != nil {
		source.reach = binding.host.Reach
	}
	if zone := listenersSidecarZone(self); zone != "" {
		if heads := follower.Heads(); heads != nil {
			base := state.Base()
			if head, err := heads.ReadConfigHead(ctx, base.GetConfigVersion(), base.GetConfigHeadSha256()); err == nil {
				if label := listenersHeadLabels(state, head)[hostId]; label != "" {
					source.privateName = label + "." + zone
				}
			}
		}
	}
	return listenersAskerViewOf(source, question), nil
}

// The host's asker_view for question (the file's asker row): its compiled address where it is a derivation of its id in
// the network's derived block, with that derivation's i, none otherwise; its private name; and a badge each entry of the
// file, in its order. Pure.
func listenersAskerViewOf(source *listenersAskerViewSource, question *ListenersAskerQuestion) *protocol.ListenersAskerView {
	view := &protocol.ListenersAskerView{PrivateName: source.privateName, Badges: []*protocol.ListenersAskerBadge{}}
	address := listenersStateAddress(source.compiled)
	if address.IsValid() {
		derivation, err := CheckCommunityBridgeClaim(source.networkId, source.hostId, bridgePairedBits(address))
		if err != nil {
			// on an island the host's address is a derivation of its id (§17.4); any other is one no asker can check
			address = netip.Addr{}
		} else {
			view.OverlayAddress = address.String()
			view.DerivationI = uint32(derivation)
		}
	}
	listed := ListenersListedSetOf(question.File, nil)
	if question.Paired {
		policy := &listenersAclBadgePolicy{acl: source.acl, state: source.state, viewer: question.AskerId, networkAck: source.networkAck}
		for _, entry := range question.File.GetEntries() {
			badge := ListenersBadgeOf(&ListenersBadgeQuestion{
				Entry:   entry,
				HostId:  source.hostId,
				Address: address,
				// the asker's own conditions, its overlay and its view's age, are the asker's to add
				Overlay: true,
				State:   source.compiled,
				Listed:  listed,
				Viewer:  question.AskerId,
				Now:     question.Now,
				Reach:   source.reach,
				Policy:  policy,
			})
			view.Badges = append(view.Badges, listenersAskerBadgeWire(badge))
		}
		return view
	}
	judge := &listenersOtherClientJudge{
		hasDocument:      source.acl.HasDocument(),
		hasListenersRule: (&listenersAclBadgePolicy{acl: source.acl}).HasListenersRule(question.Now),
		rules:            source.acl.ListenerReachOfOtherClient(AclSidecarSubject(source.hostId), question.Now),
		local:            source.local,
		nowMs:            question.Now.UnixMilli(),
	}
	for _, entry := range question.File.GetEntries() {
		view.Badges = append(view.Badges, listenersAskerBadgeWire(judge.badge(entry, address, listed)))
	}
	return view
}

// What judges an entry's badge for an other client of the network (the file's other and asker rows): the listener rules
// every client of the network is given at the host (AclState.ListenerReachOfOtherClient), over the host's own listed
// set, which bounds what D-ACL-28's session dials.
type listenersOtherClientJudge struct {
	hasDocument      bool
	hasListenersRule bool
	rules            []AclReachRule
	local            *AclLocalPolicy
	nowMs            int64
}

// An entry's badge for an other client (§26.7's table; D-ACL-28: it dials the listed entries alone): no address for an
// overlay entry where the host holds none; a socket or map entry of the host's listed set reachable by DESIGN's
// allow-all where the host's network has no document, as for any untagged source, an app device among them, and else by
// a listener rule taking its port, and a shared one, which no listed set holds, shared port where either would take
// it; a public tls entry by its audience. Anything else is blocked: a forward, which no listed set holds and only a rule
// naming the host and port opens (Q-LSTN-4), by the listeners rule's absence or an admin's narrowing as a listed entry
// no rule takes; and unevaluated a members' tls audience, which the edge judges by api's word of the asker, a socket
// name, which D-ACL-28's session never dials, and ssh, which §12.5's rules judge.
func (self *listenersOtherClientJudge) badge(entry *protocol.ListenersEntry, address netip.Addr, listed *ListenersListedSet) ListenersBadge {
	kind := entry.GetKind()
	switch kind {
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP,
		protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD, protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SSH:
		if !address.IsValid() {
			return ListenersBadge{Kind: ListenersBadgeNoAddress}
		}
	}
	unevaluated := ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixUnevaluated}
	blocked := ListenersBadge{Kind: ListenersBadgeBlocked, Fix: ListenersFixNarrowed}
	if !self.hasListenersRule {
		blocked.Fix = ListenersFixNoListenersRule
	}
	switch kind {
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_SOCKET, protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_MAP:
		port := entry.GetPort()
		ipProtocol := uint32(0)
		switch entry.GetProto() {
		case protocol.ListenersProtocol_LISTENERS_PROTOCOL_TCP:
			ipProtocol = aclIpProtocolTcp
		case protocol.ListenersProtocol_LISTENERS_PROTOCOL_UDP:
			ipProtocol = aclIpProtocolUdp
		}
		if port == 0 || 0xffff < port || ipProtocol == 0 {
			return unevaluated
		}
		takes := !self.hasDocument || slices.ContainsFunc(self.rules, func(rule AclReachRule) bool {
			return AclListenerRuleTakesPort(self.local, rule, ipProtocol, uint16(port), self.nowMs)
		})
		switch {
		case !takes:
			return blocked
		case entry.GetShared():
			return ListenersBadge{Kind: ListenersBadgeSharedPort}
		case !listed.Holds(entry.GetProto(), uint16(port)):
			return blocked
		case !self.hasDocument:
			return ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsNoPolicy}
		}
		return ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsListenersRule}
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_FORWARD:
		return blocked
	case protocol.ListenersEntryKind_LISTENERS_ENTRY_KIND_TLS:
		if entry.GetAudience() == protocol.AclAudience_ACL_AUDIENCE_PUBLIC {
			return ListenersBadge{Kind: ListenersBadgeReachable, Admits: ListenersAdmitsAudience}
		}
	}
	return unevaluated
}

// A badge's wire form in asker_view (§26.7's words the host gives): reachable, blocked, shared port or no address. The
// asker's own conditions, offline and not from here, and the own view's kinds are none a host gives: blocked,
// unevaluated.
func listenersAskerBadgeWire(badge ListenersBadge) *protocol.ListenersAskerBadge {
	unevaluated := &protocol.ListenersAskerBadge{Kind: protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_BLOCKED,
		Fix: protocol.ListenersAskerFix_LISTENERS_ASKER_FIX_UNEVALUATED}
	switch badge.Kind {
	case ListenersBadgeReachable:
		admits, ok := listenersAskerAdmitsWire[badge.Admits]
		if !ok {
			return unevaluated
		}
		return &protocol.ListenersAskerBadge{Kind: protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_REACHABLE, Admits: admits,
			GrantId: bytes.Clone(badge.GrantId)}
	case ListenersBadgeBlocked:
		fix, ok := listenersAskerFixWire[badge.Fix]
		if !ok {
			return unevaluated
		}
		return &protocol.ListenersAskerBadge{Kind: protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_BLOCKED, Fix: fix}
	case ListenersBadgeSharedPort:
		return &protocol.ListenersAskerBadge{Kind: protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_SHARED_PORT}
	case ListenersBadgeNoAddress:
		return &protocol.ListenersAskerBadge{Kind: protocol.ListenersAskerBadgeKind_LISTENERS_ASKER_BADGE_KIND_NO_ADDRESS}
	}
	return unevaluated
}

// What admits a reachable entry, by its wire value.
var listenersAskerAdmitsWire = map[ListenersAdmits]protocol.ListenersAskerAdmits{
	ListenersAdmitsNoPolicy:      protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_NO_POLICY,
	ListenersAdmitsListenersRule: protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_LISTENERS_RULE,
	ListenersAdmitsRule:          protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_RULE,
	ListenersAdmitsAudience:      protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_AUDIENCE,
	ListenersAdmitsSocketRule:    protocol.ListenersAskerAdmits_LISTENERS_ASKER_ADMITS_SOCKET_RULE,
}

// A blocked entry's fix, by its wire value.
var listenersAskerFixWire = map[ListenersBlockedFix]protocol.ListenersAskerFix{
	ListenersFixNoListenersRule: protocol.ListenersAskerFix_LISTENERS_ASKER_FIX_NO_LISTENERS_RULE,
	ListenersFixNarrowed:        protocol.ListenersAskerFix_LISTENERS_ASKER_FIX_NARROWED,
	ListenersFixNetworkAck:      protocol.ListenersAskerFix_LISTENERS_ASKER_FIX_NETWORK_ACK,
	ListenersFixUnevaluated:     protocol.ListenersAskerFix_LISTENERS_ASKER_FIX_UNEVALUATED,
}

// The first overlay address a compiled state's rules hold, invalid for none or rules that do not read.
func listenersStateAddress(state *bridge.BridgeState) netip.Addr {
	if state == nil {
		return netip.Addr{}
	}
	rules := &bridge.BridgeRules{}
	if err := proto.Unmarshal(state.GetRules(), rules); err != nil {
		return netip.Addr{}
	}
	addresses := rules.GetAddresses()
	if len(addresses) == 0 {
		return netip.Addr{}
	}
	return bridgePairedAddr(addresses[0])
}
