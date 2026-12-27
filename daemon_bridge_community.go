//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// The Community pages of a paired remote-mode app's VPN component, over the daemon's control socket (STORAGE-814 T62;
// D-SDK-35; §18.6's community row): on a Community network the log, the config and gkm live in a store that api does not
// hold, and on a desktop `ur daemon` holds that store while the app holds the component, so the daemon's Sidecar runs
// the hand (Sidecar.HandForwardingCommunity) and the app carries each page to its component and each standing back.
//
//	bridge.forwarding.community  one step of a hand. The first call, with no run, begins one and answers its id and
//	                             its first page. Each later call names the run and carries what the component answered
//	                             the page before, its standing or its refusal, and answers the next page. An answer
//	                             with no page is the hand's end: the parts that did not go, and why
//
// A Sidecar has one hand at a time: another beginning ends the one before, as an app that started again does, and waits
// until it has ended, since both would read into one scratch directory. A hand ends with the session that began it, at
// its own ForwardingCommunityHandSettings.RunTimeout, and with the Sidecar's store. One that ends while the component has
// a page answers the app's next step with its end, as every hand does. The caller's rule is the setup's: a
// paired app's control session alone. What crosses is what crosses the device channel on a phone, sealed or signed
// bytes that the component verifies as it verifies api's; no key and no token is among them (I-7).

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

// The Community hand's method.
const DaemonMethodForwardingCommunity = "bridge.forwarding.community"

// A step of a hand that no longer runs: it ended, or the app began another since.
var ErrDaemonForwardingCommunityRun = errors.New("no such hand of the Community pages runs")

// ForwarderCommunityPage on the control socket.
type DaemonForwardingCommunityPage struct {
	GenesisSha256 []byte   `json:"genesis_sha256,omitempty"`
	SignedGenesis []byte   `json:"signed_genesis,omitempty"`
	Entries       [][]byte `json:"entries,omitempty"`
	Rows          [][]byte `json:"rows,omitempty"`
	Heads         [][]byte `json:"heads,omitempty"`
	Gkm           [][]byte `json:"gkm,omitempty"`
	GkmGroup      []byte   `json:"gkm_group,omitempty"`
	// The whole paired set, absent where the page says nothing of it.
	Paired [][]byte `json:"paired,omitempty"`
}

// ForwarderCommunityStanding on the control socket.
type DaemonForwardingCommunityStanding struct {
	Community bool `json:"community,omitempty"`
	Hosted    bool `json:"hosted,omitempty"`
	// The bridge.AuthPin, encoded, empty for none.
	Tip []byte `json:"tip,omitempty"`
	// Each base as ForwarderCommunityBase.Bytes gives it.
	Heads            [][]byte `json:"heads,omitempty"`
	Wanted           []byte   `json:"wanted,omitempty"`
	NewestGeneration uint64   `json:"newest_generation,omitempty"`
	PageByteCount    int64    `json:"page_byte_count,omitempty"`
}

// bridge.forwarding.community's params.
type DaemonForwardingCommunityParams struct {
	Network string `json:"network,omitempty"`
	// The hand this step belongs to, empty to begin one.
	Run string `json:"run,omitempty"`
	// What the component answered the page before: its standing, or else why it refused the page.
	Standing *DaemonForwardingCommunityStanding `json:"standing,omitempty"`
	Refusal  string                             `json:"refusal,omitempty"`
}

// bridge.forwarding.community's reply.
type DaemonForwardingCommunityReply struct {
	Run string `json:"run"`
	// The next page for the component, nil once the hand has ended.
	Page *DaemonForwardingCommunityPage `json:"page,omitempty"`
	// At the hand's end, the parts that did not go (ForwardingCommunityHandResult.Incomplete), and why.
	Incomplete []string `json:"incomplete,omitempty"`
	Cause      string   `json:"cause,omitempty"`
}

// The standing the app carried, as the hand reads its next page from it.
func (self *DaemonForwardingCommunityStanding) decode() (*ForwarderCommunityStanding, error) {
	standing := &ForwarderCommunityStanding{
		Community: self.Community, Hosted: self.Hosted, NewestGeneration: self.NewestGeneration, PageByteCount: self.PageByteCount,
	}
	if 0 < len(self.Tip) {
		tip := &bridge.AuthPin{}
		if err := proto.Unmarshal(self.Tip, tip); err != nil || tip.GetVersion() == 0 || len(tip.GetChain()) != sha256.Size {
			return nil, errors.New("the component's tip does not read")
		}
		standing.Tip = tip
	}
	for _, head := range self.Heads {
		base, err := ParseForwarderCommunityBase(head)
		if err != nil {
			return nil, errors.New("a head the component holds does not read")
		}
		standing.Heads = append(standing.Heads, base)
	}
	if 0 < len(self.Wanted) {
		base, err := ParseForwarderCommunityBase(self.Wanted)
		if err != nil {
			return nil, errors.New("the head the component wants does not read")
		}
		standing.Wanted = &base
	}
	return standing, nil
}

// What runs a hand for one network's Sidecar: Sidecar.HandForwardingCommunity, or a test's.
type daemonForwardingCommunityHand func(ctx context.Context, sidecar *Sidecar, networkId Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error)

// What the component answered one page.
type daemonForwardingCommunityTake struct {
	standing *ForwarderCommunityStanding
	err      error
}

// One hand, stepped by the app's calls.
type daemonForwardingCommunityRun struct {
	id        string
	networkId Id
	cancel    context.CancelFunc
	// a page on its way to the app, and what the component answered it
	pages chan *ForwarderCommunityPage
	takes chan daemonForwardingCommunityTake
	// closed once the hand has ended; result and err stand from then on
	ended  chan struct{}
	result *ForwardingCommunityHandResult
	err    error
	// closed once no step may name the hand any more
	gone chan struct{}
}

// Whether the hand has ended.
func (self *daemonForwardingCommunityRun) over() bool {
	select {
	case <-self.ended:
		return true
	default:
		return false
	}
}

// The hands of one daemon, at most one for a Sidecar: the one that runs, or the last until the app heard its end, another
// began or its session ended. Safe for concurrent use.
type daemonForwardingCommunityRuns struct {
	hand daemonForwardingCommunityHand

	stateLock sync.Mutex
	runs      map[*Sidecar]*daemonForwardingCommunityRun
}

// No hand is under way yet. A nil hand is the Sidecar's own, HandForwardingCommunity, for the networkId of the call.
// A daemon's hands, none begun. A nil hand is the Sidecar's own.
func newDaemonForwardingCommunityRuns(hand daemonForwardingCommunityHand) *daemonForwardingCommunityRuns {
	if hand == nil {
		hand = func(ctx context.Context, sidecar *Sidecar, networkId Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
			return sidecar.HandForwardingCommunity(ctx, networkId, nil, hand)
		}
	}
	return &daemonForwardingCommunityRuns{hand: hand, runs: map[*Sidecar]*daemonForwardingCommunityRun{}}
}

// Begins a hand for call's Sidecar once the one before has ended. It outlives the call and ends with the call's session.
func (self *daemonForwardingCommunityRuns) begin(ctx context.Context, call *DaemonCall) (*daemonForwardingCommunityRun, error) {
	runCtx, cancel := context.WithCancel(context.WithoutCancel(ctx))
	run := &daemonForwardingCommunityRun{
		id: NewId().String(), networkId: call.NetworkId, cancel: cancel,
		pages: make(chan *ForwarderCommunityPage), takes: make(chan daemonForwardingCommunityTake), ended: make(chan struct{}), gone: make(chan struct{}),
	}
	for {
		previous := func() *daemonForwardingCommunityRun {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			previous := self.runs[call.Sidecar]
			if previous != nil && !previous.over() {
				return previous
			}
			if previous != nil {
				close(previous.gone)
			}
			self.runs[call.Sidecar] = run
			return nil
		}()
		if previous == nil {
			break
		}
		previous.cancel()
		select {
		case <-previous.ended:
		case <-ctx.Done():
			cancel()
			return nil, ctx.Err()
		}
	}
	go func() {
		defer cancel()
		run.result, run.err = self.hand(runCtx, call.Sidecar, call.NetworkId, run.send)
		close(run.ended)
	}()
	go func() {
		select {
		case <-call.SessionDone:
			cancel()
			<-run.ended
			self.forget(call.Sidecar, run)
		case <-run.gone:
		}
	}()
	return run, nil
}

// Takes away a hand that ended, unless another took its place.
func (self *daemonForwardingCommunityRuns) forget(sidecar *Sidecar, run *daemonForwardingCommunityRun) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.runs[sidecar] == run {
		delete(self.runs, sidecar)
		close(run.gone)
	}
}

// The hand of call's Sidecar and network that id names.
func (self *daemonForwardingCommunityRuns) named(call *DaemonCall, id string) (*daemonForwardingCommunityRun, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	run := self.runs[call.Sidecar]
	if run == nil || run.id != id || run.networkId != call.NetworkId {
		return nil, ErrDaemonForwardingCommunityRun
	}
	return run, nil
}

// One call: see the file header.
func (self *daemonForwardingCommunityRuns) step(ctx context.Context, call *DaemonCall) (*DaemonForwardingCommunityReply, error) {
	params := &DaemonForwardingCommunityParams{}
	if 0 < len(call.Params) && json.Unmarshal(call.Params, params) != nil {
		return nil, errors.New("bridge.forwarding.community's params do not read")
	}
	if params.Run == "" {
		if params.Standing != nil || params.Refusal != "" {
			return nil, errors.New("bridge.forwarding.community takes a component's answer with the hand it belongs to")
		}
		run, err := self.begin(ctx, call)
		if err != nil {
			return nil, err
		}
		return self.next(ctx, call.Sidecar, run)
	}
	run, err := self.named(call, params.Run)
	if err != nil {
		return nil, err
	}
	take := daemonForwardingCommunityTake{}
	switch {
	case params.Refusal != "":
		take.err = errors.New(params.Refusal)
	case params.Standing != nil:
		take.standing, take.err = params.Standing.decode()
	default:
		take.err = errors.New("the component answered nothing")
	}
	select {
	case run.takes <- take:
	case <-run.ended:
	case <-ctx.Done():
		run.cancel()
		return nil, ctx.Err()
	}
	return self.next(ctx, call.Sidecar, run)
}

// The hand's ForwardingCommunityHand: page to the app's call, and what its next call carries back.
func (self *daemonForwardingCommunityRun) send(ctx context.Context, page *ForwarderCommunityPage) (*ForwarderCommunityStanding, error) {
	select {
	case self.pages <- page:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	select {
	case take := <-self.takes:
		return take.standing, take.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// The hand's next page, or its end, which is told once. A call that ends first ends the hand, whose page nobody would
// take.
func (self *daemonForwardingCommunityRuns) next(ctx context.Context, sidecar *Sidecar, run *daemonForwardingCommunityRun) (*DaemonForwardingCommunityReply, error) {
	select {
	case page := <-run.pages:
		return &DaemonForwardingCommunityReply{Run: run.id, Page: &DaemonForwardingCommunityPage{
			GenesisSha256: page.GenesisSha256,
			SignedGenesis: page.SignedGenesis,
			Entries:       page.Entries,
			Rows:          page.Rows,
			Heads:         page.Heads,
			Gkm:           page.Gkm,
			GkmGroup:      page.GkmGroup,
			Paired:        page.Paired,
		}}, nil
	case <-run.ended:
	case <-ctx.Done():
		run.cancel()
		return nil, ctx.Err()
	}
	self.forget(sidecar, run)
	reply := &DaemonForwardingCommunityReply{Run: run.id}
	if run.err != nil {
		if !errors.Is(run.err, ErrForwardingCommunityIncomplete) {
			return nil, run.err
		}
		reply.Cause = run.err.Error()
	}
	if run.result != nil {
		reply.Incomplete = run.result.Incomplete
	}
	return reply, nil
}
