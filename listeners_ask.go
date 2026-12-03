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
// Nothing a list holds reaches a log (I-13): refusals name a reason, never an entry or an address. Safe for concurrent
// use.

package sidecar

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol"
)

// The ask server's name among a Sidecar's components, a seal class's form.
const listenersAskComponentName = "listeners-ask"

var (
	// No live ask goes from here now: no asker is wired to the viewer, or no client generation runs to carry one.
	ErrListenersAskUnavailable = errors.New("listeners: no live ask can be sent from here now")
	// The device named is not a standing device of the network as this viewer's verified state holds it.
	ErrListenersDeviceNotFound = errors.New("listeners: no such device in this network")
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
	host := acl.View().Sidecar(hostId)
	if host == nil {
		return false
	}
	memberId := host.MemberId
	if 0 < len(host.TagIds) || memberId == (Id{}) {
		sponsorId, ok := acl.View().Sponsor(hostId)
		if !ok {
			sponsorId, ok = listenersEnclaveSponsor(acl.View(), hostId)
		}
		if !ok {
			return false
		}
		memberId = sponsorId
	}
	return acl.ConsentedFor(askerId, memberId)
}

// What NewListenersAskServer takes.
type ListenersAskServerArgs struct {
	// This host's sidecar id, false before it has one. Required.
	HostId func() (Id, bool)
	// The list as it would publish it after a dump at once: the host's ListenersComponent.DumpNow. Required.
	Dump func(ctx context.Context) (*ListenersList, error)
	// Whom the host answers, and whom it gives its own view. Required.
	Authority ListenersAskAuthority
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
	// each asker answered from a dump within AskMinInterval, pruned at each ask; only standing askers enter it, so it
	// holds at most the network's admitted sidecars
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
	stands, err := self.args.Authority.Stands(askerId, now)
	if err != nil {
		return fail(protocol.ErrorCode_ERR_UNAVAILABLE, "this device holds no verified state of the network")
	}
	if !stands {
		return refuse(protocol.ErrorCode_ERR_PERMISSION_DENIED, "the asker does not stand in this network")
	}
	list, err := self.list(ctx, askerId, now)
	if err != nil {
		if self.log.V(1).Enabled() {
			self.log.Infof("[listeners] a live ask found no list to answer")
		}
		return fail(protocol.ErrorCode_ERR_UNAVAILABLE, "this device has no list to answer")
	}
	ownView := ask.GetIncludeOwnView() && self.args.Authority.SeesOwnView(askerId, hostId)
	body, err := listenersAskAnswer(list, ownView, request.Peer.MaxBodyByteCount, self.settings)
	switch {
	case errors.Is(err, errListenersAskTooLarge):
		return fail(protocol.ErrorCode_ERR_RESOURCE_EXHAUSTED, "the list is past what the asker reassembles")
	case err != nil:
		return fail(protocol.ErrorCode_ERR_UNAVAILABLE, "this device's list does not write")
	}
	if ownView {
		self.count(func(counts *ListenersAskCounts) { counts.OwnViews += 1 })
	}
	return body, nil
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

// One ask's answer (the file's bounds row): list's file as it would publish it, and its own view where ownView, held to
// maxByteCount, the asker's reassembly bound (none where zero): own-view entries past it left out from the last, and
// errListenersAskTooLarge for a file that alone passes it.
func listenersAskAnswer(list *ListenersList, ownView bool, maxByteCount uint32, settings *ListenersSettings) ([]byte, error) {
	file, err := MarshalListenersFile(list.File, settings)
	if err != nil {
		return nil, err
	}
	result := &protocol.ListenersResult{File: file}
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
	response, err := dispatcher.Call(ctx, clientId, protocol.MessageType_LISTENERS, body, &CallOptions{Timeout: timeout})
	if err != nil {
		return nil, err
	}
	result := &protocol.ListenersResult{}
	if err := proto.Unmarshal(response, result); err != nil {
		return nil, fmt.Errorf("%w: it does not read", errListenersAskPeer)
	}
	return result, nil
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
// admission in this device's verified state holds. ErrListenersDeviceNotFound for a host that state does not hold
// standing.
func (self *Sidecar) listenersHostClient(ctx context.Context, subprotocol *Subprotocol, hostId Id) (Id, error) {
	if clientId, ok := subprotocol.verifiedClientOf(hostId); ok {
		return Id(clientId), nil
	}
	state, _, ok := listenersSidecarState(self)
	if !ok {
		return Id{}, ErrListenersNoState
	}
	admission := state.Sidecar(hostId)
	if admissionStanding(admission, hostId, self.clock.Now().UnixMilli()) != nil {
		return Id{}, ErrListenersDeviceNotFound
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
	if binding.SidecarId != hostId || binding.NetworkId != state.NetworkId() ||
		!bytes.Equal(binding.IdentityPublicKey, admission.Row.GetIdentityPublicKey()) {
		return Id{}, errListenersAskPeer
	}
	return binding.ClientId, nil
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

// Asks hostId for its list now (the file's ask row) and takes its answer, its own view too where hostId is another of
// this viewer's person's devices or a tagged one they sponsor; the open views are called once it is taken. A refresh of
// this device dumps its own tables at once instead (ListenersViewerArgs.DumpOwn). ErrListenersDeviceNotFound for a
// device the config does not hold standing, ErrListenersAskUnavailable where no asker is wired.
func (self *ListenersViewer) Refresh(ctx context.Context, hostId Id) error {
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
	if index < 0 {
		return ErrListenersDeviceNotFound
	}
	if err := self.ask(ctx, hostId, listenersAskOwnView(config.Devices[index], config.ViewerMemberId)); err != nil {
		return err
	}
	self.changed()
	return nil
}

// Asks every other device of this viewer's person, and each agents' enclave the person sponsors, for its list and own
// view at once (the file's ask row), as opening a view does, and takes each answer; the open views are called once,
// after the last. The asks run side by side, each within AskTimeout; the error joins each one that failed, the answers
// taken from the rest standing. A tagged viewer has no person, and asks no one.
func (self *ListenersViewer) RefreshOwn(ctx context.Context) error {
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
	hostIds := []Id{}
	for _, device := range config.Devices {
		if device.SidecarId == viewerId || device.Suspended || config.ViewerMemberId == (Id{}) {
			continue
		}
		own := len(device.TagIds) == 0 && device.MemberId == config.ViewerMemberId
		sponsored := device.Enclave && device.SponsorId == config.ViewerMemberId
		if own || sponsored {
			hostIds = append(hostIds, device.SidecarId)
		}
	}
	if len(hostIds) == 0 {
		return nil
	}
	errs := make([]error, len(hostIds))
	var asks sync.WaitGroup
	for index, hostId := range hostIds {
		asks.Add(1)
		go func() {
			defer asks.Done()
			errs[index] = self.ask(ctx, hostId, true)
		}()
	}
	asks.Wait()
	if slices.Contains(errs, nil) {
		self.changed()
	}
	return errors.Join(errs...)
}

// One ask of hostId within AskTimeout, its answer taken.
func (self *ListenersViewer) ask(ctx context.Context, hostId Id, includeOwnView bool) error {
	ctx, cancel := context.WithTimeout(ctx, self.settings.AskTimeout)
	defer cancel()
	result, err := self.args.Ask.Ask(ctx, hostId, includeOwnView)
	if err != nil {
		return err
	}
	return self.TakeLive(hostId, result)
}

// Opening a view's ask (Open): one RefreshOwn in the background where an asker is wired and none runs yet, ended by the
// viewer's close.
func (self *ListenersViewer) refreshOwnInBackground() {
	if self.args.Ask == nil {
		return
	}
	started := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.closed || self.askingOwn {
			return false
		}
		self.askingOwn = true
		self.asks.Add(1)
		return true
	}()
	if !started {
		return
	}
	go func() {
		defer self.asks.Done()
		err := self.RefreshOwn(self.asksCtx)
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.askingOwn = false
		}()
		if err != nil && self.log.V(1).Enabled() {
			self.log.Infof("[listeners] a live ask of this person's other devices was not answered")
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
				return sidecarId, nil
			}
		}
		return Id{}, ErrListenersDeviceNotFound
	}
	found := []Id{}
	for _, device := range config.Devices {
		if (device.ClientName != "" && strings.EqualFold(device.ClientName, name)) ||
			(device.PrivateName != "" && strings.EqualFold(device.PrivateName, name)) {
			found = append(found, device.SidecarId)
		}
	}
	if len(found) != 1 {
		return Id{}, ErrListenersDeviceNotFound
	}
	return found[0], nil
}
