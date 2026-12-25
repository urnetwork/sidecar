//go:build !js && !ios && !android && !sdk_mobile_bind && !ios_extension

// The Community pages over the control socket (daemon_bridge_community.go): each step carries one page out and the
// component's answer to it back, a refusal reaches the hand as its page's error, the last answer names what did not go,
// and a hand ends with its session or when the app begins another.

package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Steps hands against a paired Sidecar whose hand is hand.
type testDaemonForwardingCommunity struct {
	method      *DaemonMethod
	sidecar     *Sidecar
	networkId   Id
	sessionDone chan struct{}
}

// That Sidecar, its session open.
func newTestDaemonForwardingCommunity(hand daemonForwardingCommunityHand) *testDaemonForwardingCommunity {
	methods := daemonForwardingMethods(func(sidecar *Sidecar) bool { return true }, hand)
	return &testDaemonForwardingCommunity{
		method: methods[len(methods)-1], sidecar: &Sidecar{}, networkId: NewId(), sessionDone: make(chan struct{}),
	}
}

// Hands params to the method as the daemon does, and reads its reply.
func (self *testDaemonForwardingCommunity) step(t *testing.T, params *DaemonForwardingCommunityParams) (*DaemonForwardingCommunityReply, error) {
	t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		t.Fatal(err)
	}
	reply, err := self.method.Handler(t.Context(), &DaemonCall{
		Hello: &DaemonHello{Mode: DaemonModeControl}, Params: encoded, NetworkId: self.networkId, Sidecar: self.sidecar, SessionDone: self.sessionDone,
	})
	if err != nil {
		return nil, err
	}
	if err := checkDaemonReply(reply); err != nil {
		t.Fatalf("the reply walk refused a page: %v", err)
	}
	// as the socket carries it
	encoded, err = json.Marshal(reply)
	if err != nil {
		t.Fatal(err)
	}
	carried := &DaemonForwardingCommunityReply{}
	if err := json.Unmarshal(encoded, carried); err != nil {
		t.Fatal(err)
	}
	return carried, nil
}

// A hand's pages go out in order, each standing and each refusal come back to it as the component gave them, and its
// end names the parts that did not go.
func TestDaemonForwardingCommunityStepsAHand(t *testing.T) {
	base := ForwarderCommunityBase{Version: 7, Chain: sha256.Sum256([]byte("base"))}
	tip := &bridge.AuthPin{Version: 9, Chain: bytes.Repeat([]byte{9}, sha256.Size)}
	tipBytes, err := proto.Marshal(tip)
	if err != nil {
		t.Fatal(err)
	}
	page := &ForwarderCommunityPage{
		GenesisSha256: []byte("chain"),
		SignedGenesis: []byte("genesis"), Entries: [][]byte{[]byte("entry-1"), []byte("entry-2")}, Rows: [][]byte{[]byte("rows")},
		Heads: [][]byte{[]byte("head")}, Gkm: [][]byte{[]byte("rotate")}, GkmGroup: []byte("group"),
	}
	var heard *ForwarderCommunityStanding
	var refused error
	community := newTestDaemonForwardingCommunity(func(ctx context.Context, sidecar *Sidecar, networkId Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
		standing, err := hand(ctx, &ForwarderCommunityPage{})
		if err != nil {
			return nil, err
		}
		heard = standing
		if _, err := hand(ctx, page); err != nil {
			return nil, err
		}
		// an unpairing's one empty frame is a set, unlike no word of it
		_, refused = hand(ctx, &ForwarderCommunityPage{Paired: [][]byte{{}}})
		return &ForwardingCommunityHandResult{Incomplete: []string{"paired"}}, errors.Join(ErrForwardingCommunityIncomplete, refused)
	})

	first, err := community.step(t, &DaemonForwardingCommunityParams{})
	if err != nil {
		t.Fatal(err)
	}
	if first.Run == "" || first.Page == nil || len(first.Page.Entries) != 0 || first.Page.Paired != nil {
		t.Fatalf("the first step: %+v", first)
	}
	second, err := community.step(t, &DaemonForwardingCommunityParams{Run: first.Run, Standing: &DaemonForwardingCommunityStanding{
		Community: true, Tip: tipBytes, Heads: [][]byte{base.Bytes()}, Wanted: base.Bytes(), NewestGeneration: 3, PageByteCount: 1 << 20,
	}})
	if err != nil {
		t.Fatal(err)
	}
	if heard == nil || !heard.Community || heard.Hosted || !proto.Equal(heard.Tip, tip) || !slices.Equal(heard.Heads, []ForwarderCommunityBase{base}) ||
		heard.Wanted == nil || *heard.Wanted != base || heard.NewestGeneration != 3 || heard.PageByteCount != 1<<20 {
		t.Fatalf("the hand heard %+v", heard)
	}
	if second.Run != first.Run || second.Page == nil || !bytes.Equal(second.Page.GenesisSha256, page.GenesisSha256) ||
		!bytes.Equal(second.Page.SignedGenesis, page.SignedGenesis) || !bytes.Equal(second.Page.GkmGroup, page.GkmGroup) ||
		!slices.EqualFunc(second.Page.Entries, page.Entries, bytes.Equal) || !slices.EqualFunc(second.Page.Rows, page.Rows, bytes.Equal) ||
		!slices.EqualFunc(second.Page.Heads, page.Heads, bytes.Equal) || !slices.EqualFunc(second.Page.Gkm, page.Gkm, bytes.Equal) {
		t.Fatalf("the second step's page: %+v", second.Page)
	}
	third, err := community.step(t, &DaemonForwardingCommunityParams{Run: first.Run, Standing: &DaemonForwardingCommunityStanding{Community: true, PageByteCount: 1 << 20}})
	if err != nil {
		t.Fatal(err)
	}
	if third.Page == nil || len(third.Page.Paired) != 1 || len(third.Page.Paired[0]) != 0 {
		t.Fatalf("the third step's page: %+v", third.Page)
	}
	last, err := community.step(t, &DaemonForwardingCommunityParams{Run: first.Run, Refusal: "the component's own words"})
	if err != nil {
		t.Fatal(err)
	}
	if refused == nil || refused.Error() != "the component's own words" || last.Page != nil || !slices.Equal(last.Incomplete, []string{"paired"}) || last.Cause == "" {
		t.Fatalf("the hand ended with %+v after %v", last, refused)
	}
	if _, err := community.step(t, &DaemonForwardingCommunityParams{Run: first.Run}); !errors.Is(err, ErrDaemonForwardingCommunityRun) {
		t.Fatalf("a step of a hand that ended: %v", err)
	}
}

// A hand that cannot run answers its error, as the Sidecar gave it, and a standing that does not read fails its page.
func TestDaemonForwardingCommunityAnswersWhatFails(t *testing.T) {
	community := newTestDaemonForwardingCommunity(func(ctx context.Context, sidecar *Sidecar, networkId Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
		return nil, ErrForwardingSetupUnavailable
	})
	if _, err := community.step(t, &DaemonForwardingCommunityParams{}); !errors.Is(err, ErrForwardingSetupUnavailable) {
		t.Fatalf("a hand with no setup: %v", err)
	}
	community = newTestDaemonForwardingCommunity(func(ctx context.Context, sidecar *Sidecar, networkId Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
		_, err := hand(ctx, &ForwarderCommunityPage{})
		return nil, err
	})
	for _, standing := range []*DaemonForwardingCommunityStanding{
		nil, {Community: true, Tip: []byte("no pin")}, {Community: true, Heads: [][]byte{[]byte("short")}}, {Community: true, Wanted: []byte("short")},
	} {
		first, err := community.step(t, &DaemonForwardingCommunityParams{})
		if err != nil {
			t.Fatal(err)
		}
		if reply, err := community.step(t, &DaemonForwardingCommunityParams{Run: first.Run, Standing: standing}); err == nil {
			t.Errorf("a standing %+v was taken: %+v", standing, reply)
		}
	}
}

// A hand that ends while the component works on its page, as at its RunTimeout, tells the app's next step what did not go,
// and the step after that finds no hand. Another begins though nobody asked, and a session's end leaves nothing.
func TestDaemonForwardingCommunityTellsAnEndBetweenSteps(t *testing.T) {
	runs := newDaemonForwardingCommunityRuns(func(ctx context.Context, sidecar *Sidecar, networkId Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
		if _, err := hand(ctx, &ForwarderCommunityPage{Entries: [][]byte{[]byte("entry")}}); err != nil {
			return &ForwardingCommunityHandResult{Incomplete: []string{"log"}}, errors.Join(ErrForwardingCommunityIncomplete, err)
		}
		return &ForwardingCommunityHandResult{}, nil
	})
	sessionDone := make(chan struct{})
	owner, networkId := &Sidecar{}, NewId()
	step := func(params *DaemonForwardingCommunityParams) (*DaemonForwardingCommunityReply, error) {
		return runs.step(t.Context(), &DaemonCall{Params: mustJson(params), NetworkId: networkId, Sidecar: owner, SessionDone: sessionDone})
	}
	standing := func() *daemonForwardingCommunityRun {
		runs.stateLock.Lock()
		defer runs.stateLock.Unlock()
		return runs.runs[owner]
	}
	// begins a hand that ends with its page at the component
	cutOff := func() (string, *daemonForwardingCommunityRun) {
		t.Helper()
		first, err := step(&DaemonForwardingCommunityParams{})
		if err != nil || first.Page == nil {
			t.Fatalf("the first step: %+v, %v", first, err)
		}
		run := standing()
		run.cancel()
		<-run.ended
		return first.Run, run
	}
	id, _ := cutOff()
	answer := &DaemonForwardingCommunityParams{Run: id, Standing: &DaemonForwardingCommunityStanding{Community: true}}
	if last, err := step(answer); err != nil || last.Page != nil || !slices.Equal(last.Incomplete, []string{"log"}) || last.Cause == "" {
		t.Fatalf("the step after the end: %+v, %v", last, err)
	}
	if _, err := step(answer); !errors.Is(err, ErrDaemonForwardingCommunityRun) {
		t.Fatalf("a step once the end was told: %v", err)
	}
	id, _ = cutOff()
	_, run := cutOff()
	if _, err := step(&DaemonForwardingCommunityParams{Run: id, Refusal: "late"}); !errors.Is(err, ErrDaemonForwardingCommunityRun) {
		t.Fatalf("a step of the replaced hand: %v", err)
	}
	close(sessionDone)
	select {
	case <-run.gone:
	case <-t.Context().Done():
		t.Fatal("a hand outlived its session")
	}
	if standing() != nil {
		t.Fatal("the ended session's hand is still kept")
	}
}

// Another hand of the same Sidecar begins only once the one before has ended, and a session's end ends its hand.
func TestDaemonForwardingCommunityHandEndsWithItsSession(t *testing.T) {
	running := make(chan struct{}, 1)
	ended := make(chan error, 2)
	community := newTestDaemonForwardingCommunity(func(ctx context.Context, sidecar *Sidecar, networkId Id, hand ForwardingCommunityHand) (*ForwardingCommunityHandResult, error) {
		select {
		case running <- struct{}{}:
		default:
			t.Error("two hands ran at once")
		}
		_, err := hand(ctx, &ForwarderCommunityPage{})
		<-running
		ended <- err
		return nil, err
	})
	first, err := community.step(t, &DaemonForwardingCommunityParams{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := community.step(t, &DaemonForwardingCommunityParams{})
	if err != nil {
		t.Fatal(err)
	}
	if err := <-ended; !errors.Is(err, context.Canceled) {
		t.Fatalf("the hand another replaced ended with %v", err)
	}
	if _, err := community.step(t, &DaemonForwardingCommunityParams{Run: first.Run, Refusal: "late"}); !errors.Is(err, ErrDaemonForwardingCommunityRun) {
		t.Fatalf("a step of the replaced hand: %v", err)
	}
	if second.Run == first.Run {
		t.Fatal("two hands took one name")
	}
	close(community.sessionDone)
	select {
	case err := <-ended:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the hand ended with %v", err)
		}
	case <-t.Context().Done():
		t.Fatal("the hand outlived its session")
	}
}
