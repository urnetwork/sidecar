//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// The daemon's Community methods (daemon_bridge_community.go): a paired app's steps carry each page of a run and the
// component's answer to it, a page it did not take included; one run a network, ended by the next, by its session and by
// its own end; and a wait for changes answers at the next one, at its bound and at its session's end.

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// A paired app's control session on world's network, whose steps go to runs.
type testForwardingCommunityApp struct {
	t       *testing.T
	world   *testForwardingWorld
	runs    *daemonForwardingCommunityRuns
	session chan struct{}
}

// An app on a network of its own whose Sidecar runs until the test ends.
func newTestForwardingCommunityApp(t *testing.T) *testForwardingCommunityApp {
	t.Helper()
	world := newTestForwardingWorld(t)
	world.sidecar.ctx = t.Context()
	return &testForwardingCommunityApp{t: t, world: world, runs: newDaemonForwardingCommunityRuns()}
}

// One step with run and standing, its reply checked by the daemon's own walk.
func (self *testForwardingCommunityApp) step(run string, standing *DaemonForwardingCommunityStanding) (*DaemonForwardingCommunityReply, error) {
	self.t.Helper()
	params, err := json.Marshal(&DaemonForwardingCommunityParams{Run: run, Standing: standing})
	if err != nil {
		self.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(self.t.Context(), testScaled(30*time.Second))
	defer cancel()
	reply, err := self.runs.step(ctx, &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: params, NetworkId: self.world.networkId(),
		Sidecar: self.world.sidecar, SessionDone: self.session})
	if err != nil {
		return nil, err
	}
	if err := checkDaemonReply(reply); err != nil {
		self.t.Fatalf("the reply walk refused a page: %v", err)
	}
	return reply, nil
}

func (self *testForwardingCommunityApp) mustStep(run string, standing *DaemonForwardingCommunityStanding) *DaemonForwardingCommunityReply {
	self.t.Helper()
	reply, err := self.step(run, standing)
	if err != nil {
		self.t.Fatal(err)
	}
	return reply
}

func TestForwardingCommunityStepsCarryEachPageAndItsAnswer(t *testing.T) {
	app := newTestForwardingCommunityApp(t)
	world := app.world
	tip := &bridge.AuthPin{Version: 7, Chain: bytes.Repeat([]byte{7}, 32)}
	held := ForwarderCommunityBase{Version: 3, Chain: [32]byte{3}}
	wanted := ForwarderCommunityBase{Version: 6, Chain: [32]byte{6}}
	var standings []*ForwarderCommunityStanding
	var refusal error
	app.runs.handOver = func(ctx context.Context, sidecar *Sidecar, networkId Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
		if sidecar != world.sidecar || networkId != world.networkId() {
			t.Error("the run is another network's")
		}
		for _, page := range []*ForwarderCommunityPage{{}, {SignedGenesis: []byte("genesis"), Entries: [][]byte{[]byte("one"), []byte("two")},
			Rows: [][]byte{[]byte("rows")}, Heads: [][]byte{[]byte("head")}, Gkm: [][]byte{[]byte("rotate")}, GkmGroup: []byte("group"), Paired: [][]byte{{}}}} {
			standing, err := hand(ctx, page)
			if err != nil {
				refusal = err
				return &ForwardingCommunityHandResult{Incomplete: []string{"log"}}, ErrForwardingCommunityIncomplete
			}
			standings = append(standings, standing)
		}
		return &ForwardingCommunityHandResult{}, nil
	}
	encodedTip, err := proto.Marshal(tip)
	if err != nil {
		t.Fatal(err)
	}
	stands := &DaemonForwardingCommunityStanding{Community: true, Tip: encodedTip, Heads: [][]byte{held.Bytes()}, Wanted: wanted.Bytes(),
		NewestGeneration: 5, PageByteCount: 1 << 20}

	first := app.mustStep("", nil)
	if first.Run == "" || first.Done || first.Page == nil || len(first.Page.Entries) != 0 {
		t.Fatalf("a run begins with %+v, want an ask of where the component stands", first)
	}
	second := app.mustStep(first.Run, stands)
	if second.Run != first.Run || second.Done || string(second.Page.SignedGenesis) != "genesis" || len(second.Page.Entries) != 2 ||
		string(second.Page.Rows[0]) != "rows" || string(second.Page.Heads[0]) != "head" || string(second.Page.Gkm[0]) != "rotate" ||
		string(second.Page.GkmGroup) != "group" || len(second.Page.Paired) != 1 {
		t.Fatalf("the second page is %+v", second.Page)
	}
	if len(standings) != 1 || !standings[0].Community || !proto.Equal(standings[0].Tip, tip) || !standings[0].HoldsHead(held) ||
		*standings[0].Wanted != wanted || standings[0].NewestGeneration != 5 || standings[0].PageByteCount != 1<<20 {
		t.Fatalf("the run read the component's standing as %+v", standings)
	}
	// the component did not take the page: the run hears it, and says what did not go
	last := app.mustStep(first.Run, nil)
	if !last.Done || last.Page != nil || !slices.Equal(last.Incomplete, []string{"log"}) || !errors.Is(refusal, errDaemonForwardingCommunityRefused) {
		t.Fatalf("the run ended with %+v, its page's refusal %v", last, refusal)
	}
	if _, err := app.step(first.Run, stands); !errors.Is(err, ErrDaemonForwardingCommunityRun) {
		t.Fatalf("a step of a run that ended: %v", err)
	}

	// a run that could not begin says why
	app.runs.handOver = func(context.Context, *Sidecar, Id, ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
		return nil, ErrForwardingSetupUnavailable
	}
	if _, err := app.step("", nil); !errors.Is(err, ErrForwardingSetupUnavailable) {
		t.Fatalf("a run with no setup installed: %v", err)
	}
	// Pro and Team hand nothing
	app.runs.handOver = func(context.Context, *Sidecar, Id, ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
		return &ForwardingCommunityHandResult{}, nil
	}
	if reply := app.mustStep("", nil); !reply.Done || len(reply.Incomplete) != 0 {
		t.Fatalf("a run with nothing to hand: %+v", reply)
	}
	// bytes that are no standing never reach the run
	app.runs.handOver = func(ctx context.Context, _ *Sidecar, _ Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
		_, err := hand(ctx, &ForwarderCommunityPage{})
		return nil, err
	}
	run := app.mustStep("", nil).Run
	for name, broken := range map[string]*DaemonForwardingCommunityStanding{
		"tip": {Community: true, Tip: []byte("no pin")}, "head": {Community: true, Heads: [][]byte{{1}}}, "wanted": {Community: true, Wanted: []byte{1}},
	} {
		if _, err := app.step(run, broken); err == nil {
			t.Errorf("a standing whose %s does not read was taken", name)
		}
	}
	if _, err := app.step(run, nil); !errors.Is(err, errDaemonForwardingCommunityRefused) {
		t.Fatalf("a component that does not say where it stands: %v", err)
	}
}

// Two runs would empty one another's scratch directory, so the next begins only once the last has ended; and a run whose
// app went away ends with the app's session.
func TestForwardingCommunityKeepsOneRunANetwork(t *testing.T) {
	app := newTestForwardingCommunityApp(t)
	app.session = make(chan struct{})
	under, most := 0, 0
	ended := make(chan error, 3)
	app.runs.handOver = func(ctx context.Context, _ *Sidecar, _ Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
		// each run waits for the one before it, so nothing else guards these
		under += 1
		most = max(most, under)
		defer func() { under -= 1 }()
		_, err := hand(ctx, &ForwarderCommunityPage{})
		ended <- err
		return nil, err
	}
	first := app.mustStep("", nil)
	second := app.mustStep("", nil)
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("the run before ended with %v", err)
	}
	if _, err := app.step(first.Run, &DaemonForwardingCommunityStanding{Community: true}); !errors.Is(err, ErrDaemonForwardingCommunityRun) {
		t.Fatalf("a step of the run before: %v", err)
	}
	close(app.session)
	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) || second.Run == first.Run {
			t.Fatalf("the run of a session that ended: %v", err)
		}
	case <-time.After(testScaled(30 * time.Second)):
		t.Fatal("a run outlived the session that started it")
	}
	app.session = nil
	third := app.mustStep("", nil)
	if _, err := app.step(third.Run, nil); !errors.Is(err, errDaemonForwardingCommunityRefused) {
		t.Fatalf("a run after both: %v", err)
	}
	if most != 1 {
		t.Fatalf("%d runs at once", most)
	}
}

// A clock whose waits passed already.
type testForwardingPassedClock struct {
	Clock
}

func (self testForwardingPassedClock) After(time.Duration) <-chan time.Time {
	passed := make(chan time.Time, 1)
	passed <- self.Now()
	return passed
}

func TestForwardingChangesAnswersAtTheNextChange(t *testing.T) {
	world := newTestForwardingWorld(t)
	change := func(ctx context.Context, after uint64, session <-chan struct{}) (uint64, error) {
		params, err := json.Marshal(&DaemonForwardingChangesParams{After: after})
		if err != nil {
			t.Fatal(err)
		}
		reply, err := daemonForwardingChanges(ctx, &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: params,
			NetworkId: world.networkId(), Sidecar: world.sidecar, SessionDone: session})
		if err != nil {
			return 0, err
		}
		return reply.Change, nil
	}
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(30*time.Second))
	defer cancel()
	// the setup installed is a change the caller has not heard of
	now, err := change(ctx, 0, nil)
	if err != nil || now == 0 {
		t.Fatalf("the first answer: %d, %v", now, err)
	}
	type answer struct {
		change uint64
		err    error
	}
	answered := make(chan answer, 1)
	go func() {
		next, err := change(ctx, now, nil)
		answered <- answer{change: next, err: err}
	}()
	awaitTestParked(t, "a wait with nothing new", "select", "daemonForwardingChanges", answered)
	world.sidecar.forwardingChanged()
	if got := <-answered; got.err != nil || got.change != now+1 {
		t.Fatalf("the wait answered %d, %v, want %d", got.change, got.err, now+1)
	}
	ended := make(chan struct{})
	close(ended)
	if _, err := change(ctx, now+1, ended); !errors.Is(err, errDaemonForwardingSessionEnded) {
		t.Fatalf("a wait whose session ended: %v", err)
	}
	world.sidecar.clock = testForwardingPassedClock{Clock: world.sidecar.clock}
	if same, err := change(ctx, now+1, nil); err != nil || same != now+1 {
		t.Fatalf("a wait at its bound: %d, %v", same, err)
	}
}
