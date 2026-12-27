//go:build !ios_extension && !sidecar_http

package sidecar_test

// The direct path on the wire (INFER-M12-03; DESIGN-COMPUTE §6.6's steps 2 and 3): btauth/1's window and a new nonce
// for a missed one, the broker's held waited out, the upload's bound, the call's 9 minutes from its nonce, and a
// connection and an egress window for each call, on infer_direct_test.go's world of fakes.

import (
	"bytes"
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// A request that misses btauth/1's window asks again with a new nonce on a new connection, the earlier authorization's
// material kept for its settlement.
func TestDirectWindowMissedAsksNewNonce(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.provider.Script(testDirectTurn())
	world.broker.after = func(n int) {
		if n == 0 {
			// the first answer arrives past the provider's window
			world.clock.Advance(11 * time.Second)
		}
	}
	events, err := world.infer(world.call("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if testDirectText(events) != "Hello" {
		t.Errorf("text %q", testDirectText(events))
	}
	asked := world.broker.asked()
	if len(asked) != 2 || !bytes.Equal(asked[0].GetRequestId(), asked[1].GetRequestId()) || asked[0].GetNonce() == asked[1].GetNonce() ||
		!bytes.Equal(asked[0].GetBodySha256(), asked[1].GetBodySha256()) {
		t.Fatalf("asked %v", asked)
	}
	refusals := world.provider.Refusals()
	if len(refusals) != 1 || refusals[0].Status != http.StatusUnauthorized {
		t.Errorf("refusals %v", refusals)
	}
	calls := world.provider.Calls()
	if len(calls) != 1 || calls[0].Nonce != asked[1].GetNonce() {
		t.Errorf("calls %v", calls)
	}
	if sessions, _, dials := world.egress.state(); len(sessions) != 2 || dials != 2 {
		t.Errorf("%d windows, %d dials", len(sessions), dials)
	}
	if kept := world.settlement.kept(); len(kept) != 2 || kept[0].Nonce != asked[0].GetNonce() {
		t.Errorf("kept %v", kept)
	}
}

// A retry the broker holds while the earlier nonce's window is open is waited out, then signed.
func TestDirectRetryWaitsOutTheEarlierWindow(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.provider.Script(testDirectTurn())
	world.broker.after = func(n int) {
		if n == 0 {
			world.clock.Advance(11 * time.Second)
		}
	}
	world.broker.refuse = func(n int) error {
		if n == 1 {
			return &sidecar.ComputeServiceError{Route: "POST /v1/infer/authorize", Status: http.StatusTooManyRequests, Code: "held", Reason: "window", RetryAfter: time.Second}
		}
		return nil
	}
	// the wait the second ask's held starts: one second past the clock the late answer left
	inferThroughHeldWindow(t, world, world.clock.Now().Add(11*time.Second+time.Second), time.Second)
	if asked := world.broker.asked(); len(asked) != 3 {
		t.Errorf("%d asks", len(asked))
	}
}

// Makes one call that the broker holds once, and moves the clock by window once the call waits until until.
func inferThroughHeldWindow(t *testing.T, world *testDirectPathWorld, until time.Time, window time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		_, err := world.infer(world.call("hello"))
		done <- err
	}()
	for {
		pending, added := world.clock.WatchTimers()
		if slices.ContainsFunc(pending, until.Equal) {
			break
		}
		select {
		case <-added:
		case err := <-done:
			t.Fatalf("ended before the held was waited out: %v", err)
		}
	}
	world.clock.Advance(window)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// The broker took the first ask and its answer was lost, so the client's resend finds the nonce used. The call asks
// under a new nonce, waits out the earlier one's window and is signed, all as the one request the broker holds for.
func TestDirectLostAuthorizationIsWaitedOutAndSigned(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.provider.Script(testDirectTurn())
	const window = 10 * time.Second
	world.broker.refuse = func(n int) error {
		refusal := &sidecar.ComputeServiceError{Route: "POST /v1/infer/authorize", Status: http.StatusBadRequest}
		switch n {
		case 0:
			refusal.Code, refusal.Reason = "invalid", "nonce_reused"
			// the broker's clock went on
			world.clock.Advance(time.Millisecond)
		case 1:
			refusal.Code, refusal.Reason, refusal.RetryAfter = "held", "window", window
		default:
			return nil
		}
		return refusal
	}
	inferThroughHeldWindow(t, world, world.clock.Now().Add(time.Millisecond+window), window)
	asked := world.broker.asked()
	if len(asked) != 3 {
		t.Fatalf("%d asks", len(asked))
	}
	for _, again := range asked[1:] {
		if !bytes.Equal(again.GetRequestId(), asked[0].GetRequestId()) || again.GetNonce() == asked[0].GetNonce() {
			t.Errorf("asked again as request %x under nonce %d, want request %x under a new nonce", again.GetRequestId(), again.GetNonce(), asked[0].GetRequestId())
		}
	}
	if calls := world.provider.Calls(); len(calls) != 1 {
		t.Errorf("the provider took %d calls", len(calls))
	}
	// a nonce that is always taken is asked for once more and no further
	world = newTestDirectPathWorld(t, nil)
	world.broker.refuse = func(int) error {
		return &sidecar.ComputeServiceError{Route: "POST /v1/infer/authorize", Status: http.StatusBadRequest, Code: "invalid", Reason: "nonce_reused"}
	}
	if _, err := world.infer(world.call("hello")); sidecar.InferErrorCodeOf(err) != sidecar.InferErrorCapacity {
		t.Errorf("err %v", err)
	}
	if asked := world.broker.asked(); len(asked) != 2 {
		t.Errorf("%d asks", len(asked))
	}
}

// A body the measured upload rate cannot deliver within 8 s is not sent: context_length, and nothing asked or sent.
func TestDirectSlowUploadFailsContextLength(t *testing.T) {
	world := newTestDirectPathWorld(t, &testDirectPathOptions{meter: &testDirectMeter{rate: 1000}})
	_, err := world.infer(world.call(strings.Repeat("a", 64*1024)))
	if sidecar.InferErrorCodeOf(err) != sidecar.InferErrorContextLength {
		t.Fatalf("err %v", err)
	}
	if len(world.broker.asked()) != 0 || len(world.provider.Calls()) != 0 || len(world.provider.Refusals()) != 0 {
		t.Error("something left the device")
	}
	// a body the rate carries goes
	world = newTestDirectPathWorld(t, &testDirectPathOptions{meter: &testDirectMeter{rate: 1024 * 1024}})
	world.provider.Script(testDirectTurn())
	if _, err := world.infer(world.call(strings.Repeat("a", 64*1024))); err != nil {
		t.Fatal(err)
	}
	// and one past the direct path's own bound never is
	world = newTestDirectPathWorld(t, &testDirectPathOptions{settings: func(settings *sidecar.InferSettings) { settings.DirectBodyMaxByteCount = 1024 }})
	_, err = world.infer(world.call(strings.Repeat("a", 2048)))
	if sidecar.InferErrorCodeOf(err) != sidecar.InferErrorContextLength {
		t.Fatalf("err %v", err)
	}
	if sessions, _, _ := world.egress.state(); len(sessions) != 0 {
		t.Error("a window opened for a body past the bound")
	}
}

// The stream ends 9 minutes after its nonce, on the path's clock, whatever the provider holds: the call fails naming its
// bound, the provider's call closed, the settlement material kept.
func TestDirectStreamEndsAtNineMinutes(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	stall := computetest.NewScriptedStall(1)
	turn := testDirectTurn()
	turn.Stall = stall
	world.provider.Script(turn)
	done := make(chan error, 1)
	go func() {
		_, err := world.infer(world.call("hello"))
		done <- err
	}()
	<-stall.Reached()
	if err := world.clock.AwaitTimers(context.Background(), 1); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.settings.DirectCallMaxDuration - time.Second)
	select {
	case err := <-done:
		t.Fatalf("ended before its bound: %v", err)
	default:
	}
	ended := world.provider.CallEnded()
	world.clock.Advance(time.Second)
	err := <-done
	if sidecar.InferErrorCodeOf(err) != sidecar.InferErrorEngineFailed || !strings.Contains(err.Error(), "bound") {
		t.Fatalf("err %v", err)
	}
	testDirectMaybeCharged(t, err, true)
	<-ended
	calls := world.provider.Calls()
	if len(calls) != 1 || calls[0].State != computetest.FakeInferenceCallClosed {
		t.Fatalf("calls %+v", calls)
	}
	if kept := world.settlement.kept(); len(kept) != 1 || kept[0].Complete {
		t.Errorf("kept %+v", kept)
	}
}

// Each call takes a connection of its own through a window of its own, preferring an exit other than the last call's.
func TestDirectNoConnectionReuse(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.provider.Script(testDirectTurn(), testDirectTurn())
	for range 2 {
		if _, err := world.infer(world.call("hello")); err != nil {
			t.Fatal(err)
		}
		// a nonce is the broker's clock in nanoseconds, which the fake clock holds still: move it
		world.clock.Advance(time.Millisecond)
	}
	sessions, exits, dials := world.egress.state()
	if len(sessions) != 2 || dials != 2 {
		t.Fatalf("%d windows, %d dials", len(sessions), dials)
	}
	if len(sessions[0].Exclude) != 0 || !slices.Equal(sessions[1].Exclude, exits[:1]) || sessions[1].Egress != sidecar.AclComputeEgressAuto {
		t.Errorf("windows %+v", sessions)
	}
	if calls := world.provider.Calls(); len(calls) != 2 {
		t.Errorf("%d calls", len(calls))
	}
}

// The provider sees a direct call after admission selected this device, and
// the normal automatic-egress dialer never receives an automatic request.
func TestDirectPathByChoice(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.provider.Script(testDirectTurn())
	call := world.call("hello")
	call.Egress = sidecar.ModelEgressDevice
	if _, err := world.infer(call); err != nil {
		t.Fatal(err)
	}
	sessions, _, dials := world.egress.state()
	if len(sessions) != 1 || sessions[0].Egress != sidecar.AclComputeEgressDirect || dials != 1 || len(world.provider.Calls()) != 1 {
		t.Fatal("wrong direct route")
	}
	if kept := world.settlement.kept(); len(kept) != 1 || kept[0].Egress != sidecar.ModelEgressDevice {
		t.Fatal("the call did not report this device")
	}
}

// An unavailable country refuses the call before authorization. The person
// gets a stable code and their own choice, without a fallback request.
func TestDirectPathByChoiceUnavailable(t *testing.T) {
	world := newTestDirectPathWorld(t, nil)
	world.egress.refused = true
	call := world.call("hello")
	call.Egress = "auto:ca"
	_, err := world.infer(call)
	if sidecar.InferErrorCodeOf(err) != sidecar.InferErrorEgressUnavailable || !strings.Contains(err.Error(), "auto:ca") || len(world.broker.asked()) != 0 || len(world.provider.Calls()) != 0 {
		t.Fatalf("route refusal: %v", err)
	}
	sessions, _, dials := world.egress.state()
	if len(sessions) != 1 || sessions[0].RequiredCountry != "ca" || dials != 0 {
		t.Fatal("another way was tried")
	}
}

// What a direct call's failure says of its cost. A refusal costs nothing. A failure inside the provider and an answer that
// broke off may be charged, for no receipt says that they aren't. Each is one call.
func TestDirectFailureSaysWhetherItMayBeCharged(t *testing.T) {
	for _, test := range []struct {
		name    string
		turn    computetest.FakeInferenceTurn
		charged bool
	}{
		{name: "too many requests", turn: computetest.FakeInferenceTurn{ErrorStatus: http.StatusTooManyRequests}},
		{name: "no room", turn: computetest.FakeInferenceTurn{ErrorStatus: http.StatusServiceUnavailable}},
		{name: "it failed", turn: computetest.FakeInferenceTurn{ErrorStatus: http.StatusInternalServerError}, charged: true},
		{name: "a gateway before it failed", turn: computetest.FakeInferenceTurn{ErrorStatus: http.StatusBadGateway}, charged: true},
		{name: "it broke off", turn: computetest.FakeInferenceTurn{Deltas: []string{"Hel", "lo"}, CutAfterDeltas: 1}, charged: true},
	} {
		world := newTestDirectPathWorld(t, nil)
		world.provider.Script(&test.turn)
		_, err := world.infer(world.call("hello"))
		if calls := len(world.provider.Calls()) + len(world.provider.Refusals()); err == nil || calls != 1 {
			t.Fatalf("%s: %v after %d calls", test.name, err, calls)
		}
		testDirectMaybeCharged(t, err, test.charged)
	}
}
