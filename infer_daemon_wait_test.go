//go:build !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension && !windows

package sidecar

// infer.run waits for a model as long as the model takes, past the bound of a daemon's request, and ends with its
// caller's session, and an agent's program reaches a model on this device alone (infer_daemon.go): each held on the
// method's own handler, over a started sidecar, under the daemon's bound.

import (
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
)

// One infer.run under a daemon's bound, whose clock the test moves.
type testInferRunBounded struct {
	world *testInferRouterWorld
	clock *presenceActTestClock
	// closed as the caller's session ends
	left chan struct{}
	// the events the caller heard, in order
	heard chan *InferEvent
	ended chan *testInferRunEnd
}

type testInferRunEnd struct {
	result   any
	err      error
	timedOut bool
}

// Starts infer.run of model on a sidecar whose one local model answers by script. The caller can't be named, so it counts
// as an agent's program.
func startTestInferRunBounded(t *testing.T, model string, script testInferScript) *testInferRunBounded {
	t.Helper()
	world := newTestInferRouterWorld(t, func(world *testInferRouterWorld) { world.engine.script = script })
	registrations := sidecarComputeRegistrations
	t.Cleanup(func() { sidecarComputeRegistrations = registrations })
	sidecarComputeRegistrations = slices.Clone(registrations)
	index := slices.IndexFunc(registrations, func(registration *sidecarComputeRegistration) bool {
		return registration.name == computeInferComponentName
	})
	if index < 0 {
		t.Fatal("inference registers no component")
	}
	sidecarComputeRegistrations[index] = newSidecarComputeRegistration(computeInferComponentName, func(_ *Sidecar) (*sidecarInfer, error) {
		return &sidecarInfer{router: world.router}, nil
	}, nil)
	instance, enrollment := newTestEnrolledInstance(t)
	sidecar, err := NewSidecar(context.Background(), &testSidecarHost{store: instance.Store(&enrollment.networkId)}, nil,
		testSidecarSettings(newTestSidecarPlatform()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), sidecarTestTimeout)
		defer cancel()
		if err := sidecar.CloseAndWait(ctx); err != nil {
			t.Error(err)
		}
	})

	// the call is recorded, and the record is the identity's, which the Sidecar reads once it runs
	awaitSidecarStatus(t, sidecar, atStatus(SidecarStateOffline, 1))
	methods := DaemonInferMethods(nil)
	run := slices.IndexFunc(methods, func(method *DaemonMethod) bool { return method.Name == DaemonMethodInferRun })
	if run < 0 {
		t.Fatal("no infer.run")
	}
	encoded, err := json.Marshal(&DaemonInferRunParams{Model: model, Prompt: "hello"})
	if err != nil {
		t.Fatal(err)
	}
	bounded := &testInferRunBounded{world: world, clock: newPresenceActTestClock(), left: make(chan struct{}), heard: make(chan *InferEvent, 16),
		ended: make(chan *testInferRunEnd, 1)}
	call := &DaemonCall{Hello: &DaemonHello{Mode: DaemonModeControl}, Params: encoded, NetworkId: enrollment.networkId, Sidecar: sidecar,
		SessionDone: bounded.left, Notify: func(method string, params any) error {
			bounded.heard <- params.(*InferEvent)
			return nil
		}}
	daemon := newDispatchTestDaemon(t)
	daemon.clock = bounded.clock
	go func() {
		result, err, timedOut := daemon.runBounded(func(ctx context.Context) (any, error) { return methods[run].Handler(ctx, call) })
		bounded.ended <- &testInferRunEnd{result: result, err: err, timedOut: timedOut}
	}()
	return bounded
}

// Waits until the caller heard an event of kind.
func (self *testInferRunBounded) hear(t *testing.T, kind InferEventKind) {
	t.Helper()
	for {
		select {
		case event := <-self.heard:
			if event.Kind == kind {
				return
			}
		case end := <-self.ended:
			// what the caller heard before the end is there already
			self.ended <- end
			for 0 < len(self.heard) {
				if event := <-self.heard; event.Kind == kind {
					return
				}
			}
			t.Fatalf("infer.run ended before %s: %+v", kind, end)
		case <-time.After(sidecarTestTimeout):
			t.Fatalf("no %s came", kind)
		}
	}
}

// The reply, once infer.run ended by itself.
func (self *testInferRunBounded) reply(t *testing.T) *DaemonInferRunReply {
	t.Helper()
	select {
	case end := <-self.ended:
		reply, ok := end.result.(*DaemonInferRunReply)
		if end.timedOut || end.err != nil || !ok {
			t.Fatalf("infer.run ended with %+v", end)
		}
		return reply
	case <-time.After(sidecarTestTimeout):
		t.Fatal("infer.run did not end")
		return nil
	}
}

// A model that loads and answers for an hour is heard to its end: the 30 seconds of a daemon's request don't count
// while it works.
func TestDaemonInferRunWaitsForASlowModel(t *testing.T) {
	loaded, answered := make(chan struct{}), make(chan struct{})
	bounded := startTestInferRunBounded(t, "local-gemma-4-e4b", func(ctx context.Context, call *InferCall, emit InferEmit) error {
		emit(&InferEvent{Kind: InferEventStart})
		for _, step := range []struct {
			when chan struct{}
			text string
		}{{when: loaded, text: "half"}, {when: answered, text: " and half"}} {
			select {
			case <-step.when:
			case <-ctx.Done():
				return ctx.Err()
			}
			emit(&InferEvent{Kind: InferEventText, Text: step.text})
		}
		emit(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 3, OutputTokens: 2}})
		return nil
	})
	bounded.hear(t, InferEventStart)
	bounded.clock.advance(time.Hour)
	close(loaded)
	bounded.hear(t, InferEventText)
	bounded.clock.advance(time.Hour)
	close(answered)
	bounded.hear(t, InferEventUsage)
	reply := bounded.reply(t)
	if reply.Error != nil || !reply.Recorded || reply.Usage == nil || reply.Usage.OutputTokens != 2 {
		t.Errorf("the reply is %+v, its error %+v", reply, reply.Error)
	}
}

// A caller who leaves in the middle of an answer ends the model's call, and the call is recorded with the usage known
// by then.
func TestDaemonInferRunEndsWithItsCaller(t *testing.T) {
	stopped := make(chan struct{})
	bounded := startTestInferRunBounded(t, "local-gemma-4-e4b", func(ctx context.Context, call *InferCall, emit InferEmit) error {
		defer close(stopped)
		emit(&InferEvent{Kind: InferEventText, Text: "half"})
		emit(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 3, OutputTokens: 1}})
		<-ctx.Done()
		return ctx.Err()
	})
	bounded.hear(t, InferEventUsage)
	close(bounded.left)
	reply := bounded.reply(t)
	select {
	case <-stopped:
	case <-time.After(sidecarTestTimeout):
		t.Fatal("the model's call went on without its caller")
	}
	if reply.Error == nil || reply.Error.Code != InferErrorCanceled || !reply.Recorded || reply.Usage == nil || reply.Usage.OutputTokens != 1 {
		t.Errorf("the reply is %+v, its error %+v", reply, reply.Error)
	}
}

// The method's handler asks who calls: a caller nobody can name gets no remote model, and no run opens.
func TestDaemonInferRunHandlerAsksWhoCalls(t *testing.T) {
	bounded := startTestInferRunBounded(t, "engy-glm-5.2-high", testInferAnswer("local"))
	reply := bounded.reply(t)
	if reply.Error == nil || reply.Error.Code != InferErrorModelRefused || reply.RunId != (Id{}) || len(bounded.world.direct.called()) != 0 {
		t.Errorf("the reply is %+v, its error %+v, after %d calls", reply, reply.Error, len(bounded.world.direct.called()))
	}
}

// An agent's program is answered by a model on this device, and refused any other with no run opened and nothing sent: a
// remote one, and a name nobody knows, the router's words saying why. A person's call reaches the remote one.
func TestDaemonInferRunGivesAnAgentLocalModelsAlone(t *testing.T) {
	for _, fixture := range []struct {
		model  string
		person bool
		runs   bool
		says   string
	}{
		{model: "local-gemma-4-e4b", runs: true},
		{model: "engy-glm-5.2-high", says: "on this device"},
		{model: "chutes-qwen3.8-27b-tee-high", says: "on this device"},
		{model: "engy-unknown-high", says: "engy-unknown-high"},
		{model: "local-unknown-off", says: "local-unknown-off"},
		{model: "engy-glm-5.2-high", person: true, runs: true},
	} {
		world := newTestInferRouterWorld(t, nil)
		host := newTestInferDaemonHost(world.router)
		host.host.underHarness = func(ctx context.Context) bool { return !fixture.person }
		reply, err := daemonInferRun(t.Context(), host.host, &DaemonInferRunParams{Model: fixture.model, Prompt: "hello"}, host.notify)
		if err != nil {
			t.Fatalf("%s: %v", fixture.model, err)
		}
		calls := len(world.engine.called()) + len(world.direct.called()) + len(world.tee.called())
		if fixture.runs {
			if reply.Error != nil || !reply.Recorded || len(host.runs) != 1 || reply.RunId != host.runs[0].RunId || calls != 1 {
				t.Errorf("%s, person %t: %+v, its error %+v, %d runs, %d calls", fixture.model, fixture.person, reply, reply.Error, len(host.runs), calls)
			}
			continue
		}
		if reply.Error == nil || reply.Error.Code != InferErrorModelRefused || !strings.Contains(reply.Error.Message, fixture.says) ||
			len(host.runs) != 0 || len(host.writer.drafts) != 0 || calls != 0 {
			t.Errorf("%s: %+v, its error %+v, %d runs, %d calls", fixture.model, reply, reply.Error, len(host.runs), calls)
		}
	}
}

// An agent whose run belongs to one of the person's networks stays an agent where its call names another: else that other
// network would pay for a remote model without the run's marks.
func TestDaemonInferKnowsAnAgentOfAnotherNetwork(t *testing.T) {
	own, err := SystemProcessTable().Process(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	instance, _, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	first, second := testNetworkId, NewId()
	enrollTestNetwork(t, instance, second)
	started := startTestDaemon(t, nil)
	sidecars := map[Id]*Sidecar{}
	for _, network := range []Id{first, second} {
		sidecars[network] = &Sidecar{settings: testDefaultSettings(), networkId: &network, instance: instance}
		if err := started.daemon.AddSidecar(network, sidecars[network]); err != nil {
			t.Fatal(err)
		}
	}
	underHarness := func(network Id) bool {
		return daemonInferUnderHarness(t.Context(), &DaemonCall{daemon: started.daemon, NetworkId: network, Sidecar: sidecars[network],
			Hello: &DaemonHello{Mode: DaemonModeControl, PeerPid: int64(own.Identity.Pid)}})
	}
	if underHarness(first) || underHarness(second) {
		t.Fatal("a person's program was taken for an agent's")
	}
	runs, err := sidecars[first].Runs()
	if err != nil {
		t.Fatal(err)
	}
	if err := runs.Create(t.Context(), &RunFile{RunId: NewId(), Harness: "claude", ProcessId: own.Identity.Pid, ProcessStartMillis: own.Identity.StartMillis}); err != nil {
		t.Fatal(err)
	}
	if !underHarness(first) {
		t.Error("an agent isn't one on its own network")
	}
	if !underHarness(second) {
		t.Error("an agent isn't one where its call names the person's other network")
	}
}

// The model_call of an answer that was cut short holds the counts known by then.
func TestDaemonInferRunRecordsACutAnswer(t *testing.T) {
	world := newTestInferRouterWorld(t, func(world *testInferRouterWorld) {
		world.engine.script = func(ctx context.Context, call *InferCall, emit InferEmit) error {
			emit(&InferEvent{Kind: InferEventText, Text: "half"})
			emit(&InferEvent{Kind: InferEventUsage, Usage: &InferUsage{InputTokens: 3, OutputTokens: 1}})
			<-ctx.Done()
			return ctx.Err()
		}
	})
	host := newTestInferDaemonHost(world.router)
	ctx, leave := context.WithCancel(t.Context())
	defer leave()
	reply, err := daemonInferRun(ctx, host.host, &DaemonInferRunParams{Model: "local-gemma-4-e4b", Prompt: "hello"}, func(method string, params any) error {
		if params.(*InferEvent).Kind == InferEventUsage {
			leave()
		}
		return nil
	})
	if err != nil || reply.Error == nil || reply.Error.Code != InferErrorCanceled || !reply.Recorded || len(host.writer.drafts) != 1 {
		t.Fatalf("the reply is %+v, %v, with %d drafts", reply, err, len(host.writer.drafts))
	}
	body, ok := host.writer.drafts[0].Body.(*protocol.ModelCallBody)
	if !ok || body.InputTokens != 3 || body.OutputTokens != 1 || body.Route != RecordModelCallRouteLocal {
		t.Errorf("the model_call is %+v", body)
	}
}
