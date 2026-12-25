//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// The daemon's half of a paired desktop app's Community hand-off (STORAGE-814 T62; D-SDK-35; §18.6's community row): on a
// Community network the VPN component of the app follows the log, the config and gkm's statements from pages of its sidecar
// role's store, and on a desktop that role is ur daemon, which reaches the component through the app alone.
//
//	bridge.forwarding.community  one step of a run of Sidecar.HandForwardingCommunity. A call that names no run starts
//	                             one, ending the network's last, and answers its first page, an ask of where the
//	                             component stands. Each later call names the run and carries where the component stands
//	                             after the page before, or no standing where the component did not take it, and answers
//	                             the next page, or done with the parts that did not go
//	bridge.forwarding.changes    a long poll: answers once the component may lack something the role holds
//	                             (AddForwardingCallback) past the change the caller names, or after EventWaitTimeout
//
// Both answer a paired app's control session alone (daemon_bridge.go). A run lives as long as the session that started
// it and never past its own RunTimeout, so an app that went away leaves none. The daemon signs nothing here, and the
// component is trusted with what it says of itself only as far as a local role trusts it: its standing says which pages
// it lacks. No page carries a token or a key. Safe for concurrent use.

package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"sync"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// The Community methods' names.
const (
	DaemonMethodForwardingCommunity = "bridge.forwarding.community"
	DaemonMethodForwardingChanges   = "bridge.forwarding.changes"
)

var (
	// A step of a run that ended, or that another start replaced.
	ErrDaemonForwardingCommunityRun = errors.New("bridge.forwarding.community names a run that is not under way")
	// The component did not take a page.
	errDaemonForwardingCommunityRefused = errors.New("the VPN component did not take a page of the network")
	// The session of a waiting call ended.
	errDaemonForwardingSessionEnded = errors.New("bridge.forwarding: the session ended while its call waited")
)

// bridge.forwarding.community's params.
type DaemonForwardingCommunityParams struct {
	Network string `json:"network,omitempty"`
	// The run the last reply named, "" to start one.
	Run string `json:"run,omitempty"`
	// Where the component stands after the last reply's page, absent where it did not take the page.
	Standing *DaemonForwardingCommunityStanding `json:"standing,omitempty"`
}

// A component's ForwarderCommunityStanding.
type DaemonForwardingCommunityStanding struct {
	Community bool `json:"community,omitempty"`
	Hosted    bool `json:"hosted,omitempty"`
	// The bridge.AuthPin, encoded, empty for none.
	Tip []byte `json:"tip,omitempty"`
	// Bases as ForwarderCommunityBase.Bytes.
	Heads            [][]byte `json:"heads,omitempty"`
	Wanted           []byte   `json:"wanted,omitempty"`
	NewestGeneration uint64   `json:"newest_generation,omitempty"`
	PageByteCount    int64    `json:"page_byte_count,omitempty"`
}

// A ForwarderCommunityPage.
type DaemonForwardingCommunityPage struct {
	SignedGenesis []byte   `json:"signed_genesis,omitempty"`
	Entries       [][]byte `json:"entries,omitempty"`
	Rows          [][]byte `json:"rows,omitempty"`
	Heads         [][]byte `json:"heads,omitempty"`
	Gkm           [][]byte `json:"gkm,omitempty"`
	GkmGroup      []byte   `json:"gkm_group,omitempty"`
	Paired        [][]byte `json:"paired,omitempty"`
}

// bridge.forwarding.community's reply.
type DaemonForwardingCommunityReply struct {
	Run string `json:"run"`
	// The page for the component, an empty one asking where it stands; nil once done.
	Page *DaemonForwardingCommunityPage `json:"page,omitempty"`
	// The run ended: nothing more goes.
	Done bool `json:"done,omitempty"`
	// The parts that did not go, by name (ForwardingCommunityHandResult.Incomplete), once done.
	Incomplete []string `json:"incomplete,omitempty"`
}

// bridge.forwarding.changes' params.
type DaemonForwardingChangesParams struct {
	Network string `json:"network,omitempty"`
	// The change the last reply answered, 0 for none yet, which waits only where nothing changed since the start.
	After uint64 `json:"after,omitempty"`
}

// bridge.forwarding.changes' reply.
type DaemonForwardingChangesReply struct {
	// How often the component may have come to lack something since the network's sidecar started.
	Change uint64 `json:"change"`
}

// The standing a component answered, one that does not read refused.
func daemonForwardingCommunityStandingOf(carried *DaemonForwardingCommunityStanding) (*ForwarderCommunityStanding, error) {
	standing := &ForwarderCommunityStanding{Community: carried.Community, Hosted: carried.Hosted, NewestGeneration: carried.NewestGeneration,
		PageByteCount: carried.PageByteCount}
	if 0 < len(carried.Tip) {
		tip := &bridge.AuthPin{}
		if err := proto.Unmarshal(carried.Tip, tip); err != nil || tip.GetVersion() == 0 || len(tip.GetChain()) != sha256.Size {
			return nil, errors.New("the component's tip does not read")
		}
		standing.Tip = tip
	}
	for _, head := range carried.Heads {
		base, err := ParseForwarderCommunityBase(head)
		if err != nil {
			return nil, errors.New("a head the component holds does not read")
		}
		standing.Heads = append(standing.Heads, base)
	}
	if 0 < len(carried.Wanted) {
		base, err := ParseForwarderCommunityBase(carried.Wanted)
		if err != nil {
			return nil, errors.New("the head the component wants does not read")
		}
		standing.Wanted = &base
	}
	return standing, nil
}

// One run under way for a network. hand waits for the app's next step to carry each page and its answer.
type daemonForwardingCommunityRun struct {
	id     string
	cancel context.CancelFunc
	// a page the component is to take, and what it answered: nil where it did not take it
	pages     chan *ForwarderCommunityPage
	standings chan *ForwarderCommunityStanding
	// closed once the run ended, incomplete and err set before
	ended      chan struct{}
	incomplete []string
	err        error
}

// ForwardingCommunityHand, over the app's steps.
func (self *daemonForwardingCommunityRun) hand(ctx context.Context, page *ForwarderCommunityPage) (*ForwarderCommunityStanding, error) {
	select {
	case self.pages <- page:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case standing := <-self.standings:
		if standing == nil {
			return nil, errDaemonForwardingCommunityRefused
		}
		return standing, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// The runs under way, one a network at most. Made with the methods.
type daemonForwardingCommunityRuns struct {
	// Sidecar.HandForwardingCommunity, or a test's.
	handOver func(ctx context.Context, sidecar *Sidecar, networkId Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error)

	stateLock sync.Mutex
	runs      map[Id]*daemonForwardingCommunityRun
}

func newDaemonForwardingCommunityRuns() *daemonForwardingCommunityRuns {
	return &daemonForwardingCommunityRuns{
		handOver: func(ctx context.Context, sidecar *Sidecar, networkId Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
			return sidecar.HandForwardingCommunity(ctx, networkId, nil, hand)
		},
		runs: make(map[Id]*daemonForwardingCommunityRun),
	}
}

// Starts a run for the call's network once the one before it has ended, since two would empty one another's scratch
// directory (forwardingCommunityScratchDirectory). It ends with the call's session and with the Sidecar.
func (self *daemonForwardingCommunityRuns) start(call *DaemonCall) *daemonForwardingCommunityRun {
	runCtx, cancel := context.WithCancel(call.Sidecar.ctx)
	run := &daemonForwardingCommunityRun{id: NewId().String(), cancel: cancel, pages: make(chan *ForwarderCommunityPage),
		standings: make(chan *ForwarderCommunityStanding), ended: make(chan struct{})}
	self.stateLock.Lock()
	before := self.runs[call.NetworkId]
	self.runs[call.NetworkId] = run
	self.stateLock.Unlock()
	go func() {
		defer func() {
			cancel()
			close(run.ended)
		}()
		if before != nil {
			before.cancel()
			<-before.ended
		}
		result, err := self.handOver(runCtx, call.Sidecar, call.NetworkId, run.hand)
		if result != nil {
			run.incomplete = result.Incomplete
		}
		if !errors.Is(err, ErrForwardingCommunityIncomplete) {
			run.err = err
		}
	}()
	go func() {
		select {
		case <-call.SessionDone:
			cancel()
		case <-run.ended:
		}
	}()
	return run
}

// The network's run under way named id, nil for another or none.
func (self *daemonForwardingCommunityRuns) named(networkId Id, id string) *daemonForwardingCommunityRun {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if run := self.runs[networkId]; run != nil && run.id == id {
		return run
	}
	return nil
}

// Forgets run once its end was told, unless another took its place.
func (self *daemonForwardingCommunityRuns) forget(networkId Id, run *daemonForwardingCommunityRun) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runs[networkId] == run {
		delete(self.runs, networkId)
	}
}

// One step (the file's community row).
func (self *daemonForwardingCommunityRuns) step(ctx context.Context, call *DaemonCall) (*DaemonForwardingCommunityReply, error) {
	params := &DaemonForwardingCommunityParams{}
	if 0 < len(call.Params) && json.Unmarshal(call.Params, params) != nil {
		return nil, errors.New("bridge.forwarding.community takes a run and where the component stands")
	}
	var run *daemonForwardingCommunityRun
	if params.Run == "" {
		run = self.start(call)
	} else {
		if run = self.named(call.NetworkId, params.Run); run == nil {
			return nil, ErrDaemonForwardingCommunityRun
		}
		var standing *ForwarderCommunityStanding
		if params.Standing != nil {
			read, err := daemonForwardingCommunityStandingOf(params.Standing)
			if err != nil {
				return nil, err
			}
			standing = read
		}
		select {
		case run.standings <- standing:
		case <-run.ended:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	select {
	case page := <-run.pages:
		return &DaemonForwardingCommunityReply{Run: run.id, Page: &DaemonForwardingCommunityPage{SignedGenesis: page.SignedGenesis,
			Entries: page.Entries, Rows: page.Rows, Heads: page.Heads, Gkm: page.Gkm, GkmGroup: page.GkmGroup, Paired: page.Paired}}, nil
	case <-run.ended:
		self.forget(call.NetworkId, run)
		if run.err != nil {
			return nil, run.err
		}
		return &DaemonForwardingCommunityReply{Run: run.id, Done: true, Incomplete: run.incomplete}, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// One wait for a change (the file's changes row).
func daemonForwardingChanges(ctx context.Context, call *DaemonCall) (*DaemonForwardingChangesReply, error) {
	params := &DaemonForwardingChangesParams{}
	if 0 < len(call.Params) && json.Unmarshal(call.Params, params) != nil {
		return nil, errors.New("bridge.forwarding.changes takes the last change answered")
	}
	changed := make(chan struct{}, 1)
	// before the count is read, so none falls between the two
	remove := call.Sidecar.AddForwardingCallback(func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	})
	defer remove()
	if change := call.Sidecar.forwardingChangeCount.Load(); change != params.After {
		return &DaemonForwardingChangesReply{Change: change}, nil
	}
	select {
	case <-changed:
	case <-call.Sidecar.clock.After(call.Sidecar.settings.LocalSettings.EventWaitTimeout):
	case <-call.SessionDone:
		return nil, errDaemonForwardingSessionEnded
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	return &DaemonForwardingChangesReply{Change: call.Sidecar.forwardingChangeCount.Load()}, nil
}
