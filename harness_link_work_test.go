//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"net"
	"runtime"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Hands on each line that a receiver writes.
type testLineChannel struct {
	ssh.Channel
	ctx   context.Context
	lines chan []byte
}

func (self *testLineChannel) Write(data []byte) (int, error) {
	select {
	case self.lines <- append([]byte{}, data...):
		return len(data), nil
	case <-self.ctx.Done():
		return 0, self.ctx.Err()
	}
}

// The link of a person's other device that watches one agent, from the oldest event kept.
type testPlanWatch struct {
	world *harnessTestWorld
	agent *harnessAgent
	lines chan []byte
	send  *harnessWatchSender
	log   *HarnessLinkLog
	// the watch was answered
	isAnswered bool
}

func newTestPlanWatch(t *testing.T, world *harnessTestWorld, agent HarnessAgent) *testPlanWatch {
	caller, host := net.Pipe()
	t.Cleanup(func() { caller.Close() })
	channel := &testLineChannel{ctx: t.Context(), lines: make(chan []byte, 1024)}
	callerId := NewId()
	link := &sshDeviceLink{
		channel: channel, conn: host, stop: func() bool { return true },
		grant:  &sshDeviceGrant{local: &sshDeviceIdentity{}, source: AclSidecarSubject(callerId)},
		header: HarnessAttachHeader{SidecarId: callerId, Mode: HarnessAttachModeCarried, Origin: HarnessPersonOrigin()},
	}
	self := &testPlanWatch{world: world, agent: agent.(*harnessAgent), lines: channel.lines, log: NewHarnessLinkLog(agent.Id(), false, nil)}
	self.send = &harnessWatchSender{
		codec: NewHarnessRpcCodec(link, HarnessRpcReceiver, world.harness.settings), harness: world.harness,
		authorize: func(context.Context) bool { return true },
	}
	return self
}

func (self *testPlanWatch) begin(ctx context.Context) error {
	name := self.agent.id.String()
	cmd := NewHarnessRpcCommand("watch", HarnessRpcManageSubscribe)
	cmd.Origin = HarnessPersonOrigin()
	cmd.SetField("agents", []string{name})
	cmd.SetField("from", map[string]uint64{name: 0})
	return self.send.subscribe(ctx, cmd)
}

// The next event that the link is told, which its log has then.
func (self *testPlanWatch) next(t *testing.T) *HarnessEvent {
	t.Helper()
	for {
		select {
		case line := <-self.lines:
			if !self.isAnswered {
				// the answer comes before any event
				self.isAnswered = true
				continue
			}
			event := &HarnessEvent{}
			if err := json.Unmarshal(line, event); err != nil {
				t.Fatal(err)
			}
			self.log.Add(event)
			return event
		case <-time.After(20 * time.Second):
			t.Fatal("the link was told nothing more")
		}
	}
}

// All that the link is told of the plan up to now, in order.
func (self *testPlanWatch) plans(t *testing.T) (updates []*HarnessWorkUpdate) {
	t.Helper()
	// one that waits for its place in the cadence comes first
	told := make(chan struct{})
	go func() {
		defer close(told)
		self.agent.workEvents.wait()
	}()
	evsTestAwait(t, "the end of the plan's events", func() bool {
		self.world.clock.advanceIfDue(time.Second)
		select {
		case <-told:
			return true
		default:
			return false
		}
	})
	if err := self.world.harness.Emit(self.agent.id, NewHarnessAgentStartEvent()); err != nil {
		t.Fatal(err)
	}
	last := self.world.harness.stamper.seqOf(self.agent.id)
	for {
		event := self.next(t)
		if last <= event.Seq {
			return updates
		}
		if event.Type != HarnessEventWorkUpdate {
			continue
		}
		update := event.WorkUpdate()
		if update == nil {
			t.Fatal("a plan that doesn't read")
		}
		updates = append(updates, update)
	}
}

// A link is told of an agent by its events alone. One that begins to watch is told the plan as it is, although it changed
// with nothing watching and so made no event, and the log of its events has it. No later view is told that plan again.
func TestHarnessWatchTellsThePlanNothingWatched(t *testing.T) {
	world, agent := newHarnessWorkEventWorld(t, nil)
	harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan, `{"goal":"First goal"}`})
	if agent.(*harnessAgent).workObserved() {
		t.Fatal("something watched the agent as its plan changed")
	}
	watch := newTestPlanWatch(t, world, agent)
	defer watch.send.close()
	if err := watch.begin(t.Context()); err != nil {
		t.Fatal(err)
	}
	for !watch.log.Work().IsKnown {
		watch.next(t)
	}
	work := watch.log.Work()
	if work.Update.Revision != 1 || work.Update.Work == nil || work.Update.Work.Goal != "First goal" || work.Seq != watch.log.Seq() {
		t.Fatalf("the plan told: %+v", work)
	}
	watch.agent.tellWork()
	if again := watch.plans(t); len(again) != 0 {
		t.Fatalf("the plan was told again: %+v", again)
	}
}

// The plan changes at the moment that a watch begins. Whichever comes first, the last that the view is told is the newer plan.
// The older one may come before it, or not at all.
func TestHarnessWatchBeginsAsThePlanChanges(t *testing.T) {
	const tryCount = 24
	// from the model's answer that holds the new plan to the model call after it, in turns of the scheduler, by the try before
	between := 1000
	toldBoth := 0
	for i := range tryCount {
		world, agent := newHarnessWorkEventWorld(t, nil)
		harnessWorkPrompt(t, world, agent, [3]string{"plan", AgentToolWorkPlan, `{"goal":"Older goal"}`})
		watch := newTestPlanWatch(t, world, agent)
		calls := make(chan struct{}, 8)
		world.router.inferring = func(*InferRequest) { calls <- struct{}{} }
		begun, turnCount := make(chan error, 1), make(chan int, 1)
		go func() {
			<-calls
			count := 0
			for ; count < between*i/tryCount; count += 1 {
				runtime.Gosched()
			}
			begun <- watch.begin(t.Context())
			for ; len(calls) == 0; count += 1 {
				runtime.Gosched()
			}
			turnCount <- count
		}()
		harnessWorkPrompt(t, world, agent, [3]string{"plan2", AgentToolWorkPlan, `{"goal":"Newer goal"}`})
		if err := <-begun; err != nil {
			t.Fatalf("try %d: %v", i, err)
		}
		between = max(<-turnCount, tryCount)

		updates := watch.plans(t)
		if len(updates) == 0 {
			t.Fatalf("try %d: no plan was told", i)
		}
		for j, update := range updates[1:] {
			if CompareHarnessWorkUpdates(updates[j], update) > 0 {
				t.Fatalf("try %d: an older plan after a newer one: %+v after %+v", i, update, updates[j])
			}
		}
		if last := updates[len(updates)-1]; last.Revision != 2 || last.Work == nil || last.Work.Goal != "Newer goal" {
			t.Fatalf("try %d: the plan told last: %+v", i, last)
		}
		if work := watch.log.Work(); !work.IsKnown || work.Update.Revision != 2 {
			t.Fatalf("try %d: the plan known: %+v", i, work)
		}
		if updates[0].Revision == 1 {
			toldBoth += 1
		}
		watch.send.close()
	}
	t.Logf("%d of %d watches were told the older plan first", toldBoth, tryCount)
}

// The orders in which a change and a view that begins to watch can reach an agent's events. Each change is told once, and none
// after a newer one.
func TestHarnessWorkEventsKeepTheOrder(t *testing.T) {
	type offer struct {
		serial   uint64
		observed bool
	}
	for name, test := range map[string]struct {
		offers []offer
		want   []uint64
	}{
		"the view began first":                             {offers: []offer{{serial: 1, observed: true}, {serial: 2, observed: true}}, want: []uint64{1, 2}},
		"the change came first":                            {offers: []offer{{serial: 1, observed: false}, {serial: 2, observed: false}, {serial: 2, observed: true}}, want: []uint64{2}},
		"the change looked before the view, and came late": {offers: []offer{{serial: 1, observed: true}, {serial: 2, observed: true}, {serial: 2, observed: false}}, want: []uint64{1, 2}},
		"the view read the older plan, and came late":      {offers: []offer{{serial: 1, observed: false}, {serial: 2, observed: true}, {serial: 1, observed: true}}, want: []uint64{2}},
		"the older plan was told before":                   {offers: []offer{{serial: 1, observed: true}, {serial: 2, observed: false}, {serial: 2, observed: true}, {serial: 1, observed: true}}, want: []uint64{1, 2}},
		"a plan older than any the agent knows":            {offers: []offer{{serial: 2, observed: false}, {serial: 0, observed: true}, {serial: 2, observed: true}}, want: []uint64{2}},
	} {
		events, clock := &harnessWorkEvents{}, newHarnessTestClock()
		told := []uint64{}
		for _, offer := range test.offers {
			events.offer(&HarnessWorkUpdate{Revision: offer.serial}, offer.serial, offer.observed, clock, 10*time.Millisecond,
				func(update *HarnessWorkUpdate) { told = append(told, update.Revision) })
			clock.Advance(time.Second)
			events.wait()
		}
		if !slices.Equal(told, test.want) {
			t.Errorf("%s: told %v, want %v", name, told, test.want)
		}
	}
}

// The log has the newest plan that an event told, or says that none did.
func TestHarnessLinkLogWork(t *testing.T) {
	agent := newTestLinkAgent(t, true, nil)
	plan := func(update *HarnessWorkUpdate) {
		t.Helper()
		agent.seq += 1
		event := NewHarnessWorkUpdateEvent(update)
		event.Agent, event.Seq = agent.id.String(), agent.seq
		agent.log.Add(event)
	}
	expect := func(isKnown bool, revision uint64, seq uint64, running bool) *HarnessWorkUpdate {
		t.Helper()
		work := agent.log.Work()
		if work.IsKnown != isKnown || (work.Update != nil) != isKnown || isKnown && work.Update.Revision != revision ||
			work.Seq != seq || work.Running != running {
			t.Fatalf("work %+v of %+v", work, work.Update)
		}
		return work.Update
	}
	runId := NewId()
	agent.log.Begin(0)
	expect(false, 0, 0, true)
	agent.add(HarnessEventAgentStart)
	expect(false, 0, 0, true)
	plan(&HarnessWorkUpdate{RunId: runId, Revision: 1, Work: &AgentWorkSnapshot{Goal: "First goal", Revision: 1}})
	expect(true, 1, 2, true)
	plan(&HarnessWorkUpdate{RunId: runId, Revision: 2, Work: &AgentWorkSnapshot{Goal: "Second goal", Revision: 2}})
	agent.add(HarnessEventAgentSettled)
	if update := expect(true, 2, 3, false); update.Work.Goal != "Second goal" {
		t.Fatalf("goal %q", update.Work.Goal)
	}
	// a plan that was cleared is known to be none
	plan(&HarnessWorkUpdate{RunId: runId, Revision: 3})
	if update := expect(true, 3, 5, false); update.Work != nil {
		t.Fatalf("a cleared plan: %+v", update.Work)
	}
	// a link that goes on keeps it, one that begins elsewhere knows nothing until it is told
	agent.log.Begin(5)
	expect(true, 3, 5, false)
	agent.log.Begin(9)
	expect(false, 0, 0, false)
	agent.seq = 9
	plan(&HarnessWorkUpdate{RunId: runId, Revision: 4, Work: &AgentWorkSnapshot{Goal: "Third goal", Revision: 4}})
	expect(true, 4, 10, false)
	// one that doesn't read is not taken for the plan before it
	agent.add(HarnessEventWorkUpdate, "withheld", "true")
	expect(false, 0, 11, false)
}
