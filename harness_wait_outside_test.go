//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Waits made away from the Harness's loop (harness_wait_outside.go; DESIGN-COMPUTE §34.5): a run's work takes the run's
// ids, events, meter and clock, other work is held to the register alone, and a held wait keeps its row's deadline.
package sidecar

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A fetch's wait on clock, a minute at most.
func testOutsideWait(clock Clock) *HarnessWait {
	return &HarnessWait{Row: "K-68", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the page at docs.example",
		Deadline: clock.Now().Add(time.Minute)}
}

// Work a tool's call does shows as that call's wait, counts to its run, and ends at a deadline kept in length on the
// run's clock although the tool's part of the device has a clock of its own.
func TestHarnessWaitOutsideServesItsCall(t *testing.T) {
	other := newHarnessTestClock()
	other.Sleep(72 * time.Hour)
	var world *harnessTestWorld
	entered := make(chan struct{})
	var workErr error
	tools := map[string]*HarnessToolSpec{
		"read": harnessLoopTool("read", "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			_, workErr = waitForWork(ctx, other, testOutsideWait(other), func(ctx context.Context) (struct{}, error) {
				close(entered)
				<-ctx.Done()
				return struct{}{}, ctx.Err()
			})
			return &HarnessToolResult{Text: "cut", Trust: HarnessToolTrusted}, nil
		}),
	}
	world = newHarnessTestWorld(t, nil, tools, nil)
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"first", "read", `{"path":"a"}`}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "read it")
	<-entered
	var open *HarnessWaitRecord
	for _, record := range world.harness.RunWaits(agent.Run().Id()).Open {
		if record.Row == "K-68" {
			open = record
		}
	}
	if open == nil || open.CallId != "first" || open.RunId != agent.Run().Id() || !open.Deadline.Equal(world.clock.Now().Add(time.Minute)) {
		t.Fatalf("the call's wait is %+v", open)
	}
	world.clock.Advance(time.Minute)
	events := log.until(t, HarnessEventAgentSettled)
	if !errors.Is(workErr, ErrHarnessWaitDeadline) || !errors.Is(workErr, context.Canceled) {
		t.Fatalf("work the deadline cut answered %v", workErr)
	}
	phases := map[string]*HarnessWaitRecord{}
	for _, event := range events {
		if record := event.Wait(); record != nil && record.Row == "K-68" {
			phases[record.Phase] = record
		}
	}
	end := phases[HarnessWaitPhaseEnd]
	if phases[HarnessWaitPhaseStart] == nil || end == nil || end.Ended != HarnessWaitDeadline || end.DurationMs != time.Minute.Milliseconds() {
		t.Fatalf("the wait's events are %+v", phases)
	}
	if spent := world.harness.RunWaits(agent.Run().Id()).ByCause[HarnessWaitProvider]; spent < time.Minute {
		t.Fatalf("the run's meter holds %s of provider time", spent)
	}
}

// Work that waits inside its own wait, as a fetch does for its exit, is shown twice and counted once: the run's meter sums
// its causes, open and closed, and a second is a second.
func TestHarnessWaitWithinWorkCountsOnce(t *testing.T) {
	var world *harnessTestWorld
	entered, left := make(chan struct{}), make(chan struct{})
	tools := map[string]*HarnessToolSpec{
		"read": harnessLoopTool("read", "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			waitForWork(ctx, world.clock, testOutsideWait(world.clock), func(ctx context.Context) (struct{}, error) {
				exit := &HarnessWait{Row: "K-77", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "the connection's exit",
					Deadline: world.clock.Now().Add(20 * time.Second)}
				return waitForWork(ctx, world.clock, exit, func(ctx context.Context) (struct{}, error) {
					close(entered)
					<-left
					return struct{}{}, nil
				})
			})
			return &HarnessToolResult{Text: "read", Trust: HarnessToolTrusted}, nil
		}),
	}
	world = newHarnessTestWorld(t, nil, tools, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"first", "read", `{"path":"a"}`}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "read it")
	<-entered
	world.clock.Advance(10 * time.Second)
	open := agent.parallelMeter(world.clock.Now()).Waits
	close(left)
	log.until(t, HarnessEventAgentSettled)
	closed := world.harness.RunWaits(agent.Run().Id()).ByCause
	if open[HarnessWaitProvider] != 10_000 || open[HarnessWaitDevice] != 0 ||
		closed[HarnessWaitProvider] < 10*time.Second || closed[HarnessWaitDevice] != 0 {
		t.Fatalf("ten seconds count as %v while open and %v after", open, closed)
	}
}

// A change of what a wait watches that comes just before the wait begins ends it no more than one during it: it begins
// on the channel it is given next. A planned restart of the gateway else cuts the call it waits for (K-43).
func TestHarnessWaitAsksAgainBeforeItBegins(t *testing.T) {
	clock := newHarnessTestClock()
	changed, next := make(chan struct{}), make(chan struct{})
	close(changed)
	asked, began := 0, false
	wait := testOutsideWait(clock)
	wait.again = func() <-chan struct{} {
		if asked++; asked == 1 {
			return next
		}
		return nil
	}
	wait.begin = func() {
		began = true
		close(next)
	}
	if err := WaitRegistered(t.Context(), clock, wait, changed, nil); err != nil || !began || asked != 2 {
		t.Fatalf("the wait ended with %v, begun %t, asked again %d times", err, began, asked)
	}
}

// Hardware makers' records that never come, but for the one whose path ends in served.
type testSilentRecords struct {
	served string
	once   sync.Once
	asked  chan struct{}
}

// The one record that is served, or no answer until the request ends.
func (self *testSilentRecords) RoundTrip(request *http.Request) (*http.Response, error) {
	if self.served != "" && strings.HasSuffix(request.URL.Path, self.served) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("a record")), Request: request}, nil
	}
	self.once.Do(func() { close(self.asked) })
	<-request.Context().Done()
	return nil, request.Context().Err()
}

// An egress that reaches nothing until the fetch ends.
type testSilentEgress struct {
	once  sync.Once
	asked chan struct{}
}

// See ServiceEgressDialer.
func (self *testSilentEgress) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	self.once.Do(func() { close(self.asked) })
	<-ctx.Done()
	return nil, ctx.Err()
}

// Google's endorsement of a launch is waited for as the maker's other records are (K-2): its run shows the wait, and the
// run's limit ends the fetch, which the limit's own words then say.
func TestHarnessRunLimitEndsTheEndorsementsFetch(t *testing.T) {
	tdx := newTestTdxWorld(t)
	egress := &testSilentEgress{asked: make(chan struct{})}
	client, err := NewAttestCollateralClient(&AttestCollateralClientArgs{Settings: tdx.settings, CacheUrl: "https://collateral.example",
		Egress: egress, Clock: tdx.clock})
	if err != nil {
		t.Fatal(err)
	}
	world, agent := testAgentNearItsLimit(t)
	ctx := agent.workContext(t.Context())
	answers := make(chan error, 1)
	go func() {
		_, err := client.gceEndorsement(ctx, ComputePolicyCpuSnp, bytes.Repeat([]byte{0xab}, attestRtmrByteCount))
		answers <- err
	}()
	<-egress.asked
	rows := []string{}
	for _, record := range world.harness.RunWaits(agent.Run().Id()).Open {
		rows = append(rows, record.Row)
	}
	if !slices.Contains(rows, "K-2") {
		t.Errorf("while the endorsement is fetched the run waits for %v", rows)
	}
	world.clock.Advance(10 * time.Second)
	if err := <-answers; AttestCollateralCheckOf(err) != AttestCollateralCheckUnavailable || !errors.Is(err, errHarnessWaitRunLimit) {
		t.Fatalf("an endorsement's fetch cut at the run's limit answered %v", err)
	}
}

// Nor does it refuse the instances, or end what an earlier read of them assigned, where the records it was reading are the
// hardware maker's (K-2).
func TestHarnessRunLimitIsNoTeeRefusalOfRecords(t *testing.T) {
	tee, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	world, agent := testAgentNearItsLimit(t)
	records := &testSilentRecords{asked: make(chan struct{})}
	collateral, err := NewAttestCollateralClient(&AttestCollateralClientArgs{Settings: tee.tdx.settings, CacheUrl: "https://collateral.example",
		CacheHttpClient: &http.Client{Transport: records}, Clock: tee.tdx.clock})
	if err != nil {
		t.Fatal(err)
	}
	verifier.collateral = collateral
	ctx := agent.workContext(t.Context())
	admission, err := beginInferTeeAdmission(ctx, call, verifier)
	if err != nil {
		t.Fatal(err)
	}
	transport := tee.tdx.provider.Transport
	answers := make(chan error, 1)
	go func() {
		_, err := admission.takeInvocation(ctx, testInferTeePrepared(tee), http.MethodPost, transport.Invoke, transport.Envelope)
		answers <- err
	}()
	<-records.asked
	world.clock.Advance(10 * time.Second)
	err = <-answers
	var failure *InferError
	if !errors.As(err, &failure) || failure.Code != InferErrorCanceled {
		t.Fatalf("the records read at the run's limit answered %v", err)
	}
}

// A record that needs another first says why that one is missing, so an ended wait is not taken for a refused record.
func TestAttestCollateralSaysWhyItsRootIsMissing(t *testing.T) {
	tdx := newTestTdxWorld(t)
	records := &testSilentRecords{served: "/" + AttestCollateralIntelRootCaCrl, asked: make(chan struct{})}
	client, err := NewAttestCollateralClient(&AttestCollateralClientArgs{Settings: tdx.settings, CacheUrl: "https://collateral.example",
		CacheHttpClient: &http.Client{Transport: records}, Clock: tdx.clock})
	if err != nil {
		t.Fatal(err)
	}
	ref, err := NewAttestCollateralRef(ComputePolicyVendorIntel, AttestCollateralIntelRootCaCrl, nil, tdx.settings)
	if err != nil {
		t.Fatal(err)
	}
	world, agent := testAgentNearItsLimit(t)
	ctx := agent.workContext(t.Context())
	answers := make(chan error, 1)
	go func() {
		_, err := client.Get(ctx, ref, tdx.policy)
		answers <- err
	}()
	<-records.asked
	world.clock.Advance(10 * time.Second)
	if err := <-answers; AttestCollateralCheckOf(err) != AttestCollateralCheckRoot || !errors.Is(err, errHarnessWaitRunLimit) {
		t.Fatalf("the root's record cut at the run's limit answered %v", err)
	}
}

// A change of what a wait watches does not say that it is over. Where its context ended too, before the wait or as the
// change came, the wait answers that: a planned restart whose daemon is told to stop else waits its whole time again.
func TestHarnessWaitEndedAsItsWatchChanged(t *testing.T) {
	clock := newHarnessTestClock()
	for _, before := range []bool{true, false} {
		// a wait picks at random between two things that are both true
		for range 64 {
			ctx, cancel := context.WithCancel(t.Context())
			changed := make(chan struct{})
			change := func() {
				close(changed)
				cancel()
			}
			wait := testOutsideWait(clock)
			wait.again = func() <-chan struct{} { return nil }
			if before {
				change()
			} else {
				wait.begin = change
			}
			if err := WaitRegistered(ctx, clock, wait, changed, nil); !errors.Is(err, context.Canceled) {
				t.Fatalf("ended before the wait %t: it answered %v", before, err)
			}
		}
	}
}

// An egress whose exits answer nothing, each lookup or each window saying that it was asked.
type testSilentExits struct {
	exit    Id
	windows bool
	asked   chan struct{}
	dials   []ServiceEgressDialArgs
}

// Records the dial; the exits' own session, or no window at all.
func (self *testSilentExits) Session(ctx context.Context, args *ServiceEgressDialArgs) (ServiceEgressDialSession, error) {
	self.dials = append(self.dials, *args)
	if self.windows {
		return nil, self.silence(ctx)
	}
	return self, nil
}

// Tells that it was asked, and waits for ctx.
func (self *testSilentExits) silence(ctx context.Context) error {
	select {
	case self.asked <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return ctx.Err()
}

// The exit's id, with no name.
func (self *testSilentExits) Exit() (Id, string) { return self.exit, "" }

// No answer.
func (self *testSilentExits) Resolve(ctx context.Context, host string) ([]netip.Addr, error) {
	return nil, self.silence(ctx)
}

// No answer.
func (self *testSilentExits) DialPinned(ctx context.Context, host string, port uint16, addrs []netip.Addr) (net.Conn, error) {
	return nil, self.silence(ctx)
}

// Nothing to close.
func (self *testSilentExits) Close() error { return nil }

// An agent whose run is at its limit ten seconds from now.
func testAgentNearItsLimit(t *testing.T) (*harnessTestWorld, *harnessAgent) {
	t.Helper()
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	agent.startDeadline(&harnessInput{requested: world.clock.Now()})
	agent.deadline.lock.Lock()
	agent.deadline.current.FirstReady = world.clock.Now()
	due := agent.deadline.current.Due
	agent.deadline.lock.Unlock()
	world.clock.Advance(due.Add(-10 * time.Second).Sub(world.clock.Now()))
	return world, agent
}

// A run at its limit ends its call's wait for the connection's exit before the exit's own time is up. The exit did not
// fail: the connection's record keeps it, no other is tried, and the call is told of a timeout.
func TestHarnessRunLimitKeepsTheConnectionsExit(t *testing.T) {
	for _, windows := range []bool{true, false} {
		world, agent := testAgentNearItsLimit(t)
		dialer := &testSilentExits{exit: testConfigId("exit"), windows: windows, asked: make(chan struct{}, 1)}
		egress, err := NewServiceEgress(&ServiceEgressArgs{Dialer: dialer, Clock: world.clock})
		if err != nil {
			t.Fatal(err)
		}
		written := 0
		session, err := egress.Session(&ServiceEgressSessionArgs{
			Policy: &ComputeRoutePolicy{Enabled: true, Egress: AclComputeEgressAuto},
			Route:  &ServiceRoute{Exit: &ServiceExit{ClientId: dialer.exit, ChosenMs: world.clock.Now().UnixMilli()}},
			Hosts:  []*ServiceEgressHost{{Name: "api.service.example", Port: 443}},
			KeepExit: func(ctx context.Context, was *ServiceExit, next *ServiceExit) (*ServiceExit, error) {
				written += 1
				return next, nil
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		request, err := http.NewRequestWithContext(agent.workContext(t.Context()), http.MethodGet, "https://api.service.example/v1/items", nil)
		if err != nil {
			t.Fatal(err)
		}
		answers := make(chan error, 1)
		go func() {
			response, err := session.Do(request)
			if err == nil {
				response.Body.Close()
			}
			answers <- err
		}()
		<-dialer.asked
		world.clock.Advance(10 * time.Second)
		err = <-answers
		var refusal *ServiceError
		if !errors.As(err, &refusal) || refusal.Code != ServiceCodeTimeout {
			t.Fatalf("windows %t: the call at its run's limit answered %v", windows, err)
		}
		if written != 0 || len(dialer.dials) != 1 {
			t.Fatalf("windows %t: the exit was replaced: %d writes, dials %+v", windows, written, dialer.dials)
		}
		session.Close()
	}
}

// A TEE evidence dialer that never answers.
type testSilentEvidence struct {
	asked chan struct{}
}

// Tells of the dial, and waits for ctx.
func (self *testSilentEvidence) DialTls(ctx context.Context, address string) (*tls.Conn, error) {
	close(self.asked)
	<-ctx.Done()
	return nil, ctx.Err()
}

// A run at its limit while a TEE model's evidence is read learned nothing of the instances: the call is canceled, not
// refused as unverified, which the person would read and the support log would count.
func TestHarnessRunLimitIsNoTeeRefusal(t *testing.T) {
	_, call, verifier, _ := testInferTeeAdmissionWorld(t, nil)
	world, agent := testAgentNearItsLimit(t)
	dialer := &testSilentEvidence{asked: make(chan struct{})}
	verifier.dialer = dialer
	answers := make(chan error, 1)
	go func() {
		_, err := beginInferTeeAdmission(agent.workContext(t.Context()), call, verifier)
		answers <- err
	}()
	<-dialer.asked
	world.clock.Advance(10 * time.Second)
	err := <-answers
	var failure *InferError
	if !errors.As(err, &failure) || failure.Code != InferErrorCanceled {
		t.Fatalf("the evidence read at its run's limit answered %v", err)
	}
}

// With no run the wait is still held to its row and its deadline, its work is joined, an answer that came stands, and
// work that panics panics its caller.
func TestHarnessWaitOutsideOfAnyRun(t *testing.T) {
	clock := newHarnessTestClock()
	answer, err := waitForWork(t.Context(), clock, testOutsideWait(clock), func(context.Context) (string, error) { return "page", nil })
	if err != nil || answer != "page" {
		t.Fatalf("answered %q, %v", answer, err)
	}
	refused := errors.New("no such page")
	if _, err := waitForWork(t.Context(), clock, testOutsideWait(clock), func(context.Context) (string, error) { return "", refused }); err != refused {
		t.Fatalf("work's own error came back as %v", err)
	}

	ended := false
	done := make(chan error, 1)
	entered := make(chan struct{})
	go func() {
		_, err := waitForWork(t.Context(), clock, testOutsideWait(clock), func(ctx context.Context) (string, error) {
			close(entered)
			<-ctx.Done()
			ended = true
			return "", refused
		})
		done <- err
	}()
	<-entered
	clock.Advance(time.Minute)
	if err := <-done; !errors.Is(err, ErrHarnessWaitDeadline) || !errors.Is(err, refused) || err.Error() != refused.Error() || !ended {
		t.Fatalf("at the deadline %v, joined %t", err, ended)
	}

	for name, mutate := range map[string]func(*HarnessWait){
		"row":   func(w *HarnessWait) { w.Row = "K-0" },
		"cause": func(w *HarnessWait) { w.Cause = HarnessWaitPerson },
		"holds": func(w *HarnessWait) { w.Holds = HarnessWaitHoldsRun },
		"on":    func(w *HarnessWait) { w.On = "" },
	} {
		wait := testOutsideWait(clock)
		mutate(wait)
		started := false
		_, err := waitForWork(t.Context(), clock, wait, func(context.Context) (string, error) { started = true; return "", nil })
		if !errors.Is(err, ErrHarnessWaitInvalid) || started {
			t.Fatalf("a wait with another %s started its work (%t): %v", name, started, err)
		}
	}
	if err := WaitRegistered(t.Context(), clock, nil, nil, nil); !errors.Is(err, ErrHarnessWaitInvalid) {
		t.Fatalf("no wait at all: %v", err)
	}

	defer func() {
		if recover() != "broken" {
			t.Fatal("work's panic did not reach its caller")
		}
	}()
	waitForWork(t.Context(), clock, testOutsideWait(clock), func(context.Context) (string, error) { panic("broken") })
}

// A caller that had stopped before the wait hears so from the work itself, in its own words.
func TestHarnessWaitOutsideAfterItsCaller(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	clock := newHarnessTestClock()
	stopped := errors.New("the fetch was stopped")
	_, err := waitForWork(ctx, clock, testOutsideWait(clock), func(ctx context.Context) (string, error) {
		if ctx.Err() == nil {
			t.Error("the work's context is still live")
		}
		return "", stopped
	})
	if err != stopped {
		t.Fatalf("answered %v", err)
	}
}

// A wait nothing sits in is checked as any other: it needs its row's deadline, and is over at it.
func TestHarnessWaitHeld(t *testing.T) {
	clock := newHarnessTestClock()
	outbox := &HarnessWait{Row: "K-82", Cause: HarnessWaitProvider, Holds: HarnessWaitHoldsCall, On: "the feedback service"}
	if _, err := HoldWait(outbox, clock.Now()); !errors.Is(err, ErrHarnessWaitInvalid) {
		t.Fatalf("a row with a deadline was held without one: %v", err)
	}
	outbox.Deadline = clock.Now().Add(7 * 24 * time.Hour)
	held, err := HoldWait(outbox, clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	if held.Default != harnessWaitRegister["K-82"].atDeadline || !held.Started.Equal(clock.Now()) {
		t.Fatalf("the held wait is %+v", held)
	}
	if held.Over(outbox.Deadline.Add(-time.Nanosecond)) || !held.Over(outbox.Deadline) {
		t.Fatal("the held wait ends at another time than its deadline")
	}
	inbox := &HarnessWait{Row: "K-62", Cause: HarnessWaitDevice, Holds: HarnessWaitHoldsCall, On: "scout's run to open again"}
	if held, err = HoldWait(inbox, clock.Now()); err != nil {
		t.Fatal(err)
	}
	if held.Over(clock.Now().Add(365 * 24 * time.Hour)) {
		t.Fatal("a wait with no deadline ended")
	}
	inbox.Cause = HarnessWaitPerson
	if _, err := HoldWait(inbox, clock.Now()); !errors.Is(err, ErrHarnessWaitInvalid) {
		t.Fatalf("a held wait of another cause: %v", err)
	}
}
