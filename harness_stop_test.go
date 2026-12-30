//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A stop ends a run that is paused because the app is away, while it settles as paused and afterwards. No return takes
// it up, and the next prompt starts anew.
func TestHarnessStopEndsAPausedRun(t *testing.T) {
	for _, when := range []string{"while it settles", "once it is paused"} {
		t.Log(when)
		router := newHarnessScriptedRouter(t)
		host := &harnessTestHost{directory: t.TempDir(), mobile: true}
		var world *harnessTestWorld
		var agent HarnessAgent
		world = newHarnessTestWorld(t, router, nil, &HarnessArgs{Observer: func(agentId Id, event *HarnessEvent) {
			if when == "while it settles" && event.Type == HarnessEventAgentSettled && harnessStopReason(event) == HarnessStopBackgrounded {
				agent.Abort()
				host.setForeground(true)
				world.harness.HostForegroundChanged(context.Background())
			}
		}})
		world.harness.SetHost(host)
		agent = world.agent(t, &HarnessAgentSpec{Name: "phone"})
		log := harnessCollect(t, agent)
		if err := agent.Prompt(t.Context(), "work", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopBackgrounded {
			t.Fatalf("in the background: %s", reason)
		}
		if when == "once it is paused" {
			if err := agent.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
			agent.Abort()
		}
		waitHarnessTurnStop(t, agent, log, HarnessStopAborted)
		host.setForeground(true)
		world.harness.HostForegroundChanged(t.Context())
		if err := agent.Resume(t.Context()); err != nil {
			t.Fatal(err)
		}
		if calls := len(router.made()); agent.Running() || calls != 0 {
			t.Fatalf("a stopped run went on: running %t, %d calls", agent.Running(), calls)
		}
		router.script(harnessTextCall("done"))
		if err := agent.Prompt(t.Context(), "again", nil); err != nil {
			t.Fatal(err)
		}
		waitHarnessTurnStop(t, agent, log, HarnessStopEnded)
		requests := router.made()
		if len(requests) != 1 {
			t.Fatalf("the next prompt made %d calls", len(requests))
		}
		if last := requests[0].Messages; last[len(last)-1].Text() != "again" {
			t.Fatalf("the next prompt asked %q", last[len(last)-1].Text())
		}
	}
}

// A stop and the app's return in the same moment: whichever comes first, the run is stopped once Abort has returned, and
// makes no call after it settled.
func TestHarnessStopWinsOverTheReturn(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	host := &harnessTestHost{directory: t.TempDir(), mobile: true}
	world.harness.SetHost(host)
	for i := range 60 {
		host.setForeground(false)
		agent := world.agent(t, &HarnessAgentSpec{}).(*harnessAgent)
		held := harnessTextCall("never")
		held.release = make(chan struct{})
		router.script(held)
		if err := agent.Prompt(t.Context(), "work", nil); err != nil {
			t.Fatal(err)
		}
		if i%2 == 0 {
			// else the two also meet the run that still pauses
			if err := agent.WaitForIdle(t.Context()); err != nil {
				t.Fatal(err)
			}
		}
		var both sync.WaitGroup
		start := make(chan struct{})
		both.Go(func() {
			<-start
			agent.Abort()
		})
		both.Go(func() {
			<-start
			host.setForeground(true)
			world.harness.HostForegroundChanged(t.Context())
		})
		close(start)
		both.Wait()
		if err := agent.waitUntilStopped(t.Context()); err != nil {
			t.Fatal(err)
		}
		calls := len(router.made())
		world.harness.HostForegroundChanged(t.Context())
		if agent.Running() || agent.lastStopReason != HarnessStopAborted || len(router.made()) != calls {
			t.Fatalf("round %d: running %t, settled %s, %d calls after %d", i, agent.Running(), agent.lastStopReason, len(router.made()), calls)
		}
		agent.Close()
	}
}

// A stop ends the whole tree below the agent, running or paused, and what that work still sends starts nothing: it waits
// for the next prompt, and isn't shown as a queued message.
func TestHarnessStopEndsTheWholeTree(t *testing.T) {
	for _, foreground := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		router := newHarnessScriptedRouter(t)
		settings := DefaultHarnessSettings()
		// all four work at the same time, whatever the machine
		settings.AgentConcurrentCount = 4
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Settings: settings})
		host := &harnessTestHost{directory: t.TempDir(), mobile: true, foreground: foreground}
		world.harness.SetHost(host)
		parent := world.agent(t, &HarnessAgentSpec{Name: "parent"}).(*harnessAgent)
		child, err := world.harness.Launch(ctx, parent.Id(), &HarnessLaunchSpec{Name: "child", Model: harnessTestModel})
		if err != nil {
			t.Fatal(err)
		}
		grandchild, err := world.harness.Launch(ctx, child.Id(), &HarnessLaunchSpec{Name: "grandchild", Model: harnessTestModel})
		if err != nil {
			t.Fatal(err)
		}
		other := world.agent(t, &HarnessAgentSpec{Name: "other"}).(*harnessAgent)
		tree := []*harnessAgent{parent, child.(*harnessAgent), grandchild.(*harnessAgent)}
		for _, agent := range append([]*harnessAgent{other}, tree...) {
			held := harnessTextCall("never")
			held.release = make(chan struct{})
			router.script(held)
			if err := agent.Prompt(ctx, "work", nil); err != nil {
				t.Fatal(err)
			}
			if !foreground {
				if err := agent.WaitForIdle(ctx); err != nil {
					t.Fatal(err)
				}
				continue
			}
			select {
			case <-router.called:
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			}
		}
		calls := len(router.made())
		parent.Abort()
		if err := parent.waitUntilStopped(ctx); err != nil {
			t.Fatal(err)
		}
		for _, agent := range tree {
			if agent.Running() || agent.lastStopReason != HarnessStopAborted {
				t.Fatalf("foreground %t: %s settled %s, running %t", foreground, agent.name, agent.lastStopReason, agent.Running())
			}
		}
		if other.lastStopReason == HarnessStopAborted || foreground != other.Running() {
			t.Fatalf("foreground %t: another agent stopped with it", foreground)
		}
		other.Abort()
		if err := other.waitUntilStopped(ctx); err != nil {
			t.Fatal(err)
		}
		host.setForeground(true)
		world.harness.HostForegroundChanged(ctx)
		for _, agent := range tree {
			if err := agent.deliverRunMessage(ctx, HarnessRunOrigin(agent.run.Id(), agent.id, false), "a late result"); err != nil {
				t.Fatal(err)
			}
			steering, followUps := agent.queues()
			if agent.Running() || len(steering)+len(followUps) != 0 {
				t.Fatalf("a late result: running %t, shown %v %v", agent.Running(), steering, followUps)
			}
		}
		if len(router.made()) != calls {
			t.Fatalf("foreground %t: %d calls after the stop", foreground, len(router.made())-calls)
		}
		router.stateLock.Lock()
		router.calls = nil
		router.stateLock.Unlock()
		router.script(harnessTextCall("one"), harnessTextCall("two"))
		if err := parent.Prompt(ctx, "again", nil); err != nil {
			t.Fatal(err)
		}
		if err := parent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		requests := router.made()
		last := requests[len(requests)-1]
		found := false
		for _, message := range last.Messages {
			found = found || strings.Contains(message.Text(), "a late result")
		}
		if !found {
			t.Fatalf("foreground %t: the next prompt lost the late result", foreground)
		}
	}
}

// A stopped agent starts nothing for a late result of its own work. The person's answer to a question that it left open
// goes on with it, and is heard once.
func TestHarnessStoppedAgentGoesOnWithThePersonsAnswer(t *testing.T) {
	ctx := t.Context()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "keeper"}).(*harnessAgent)
	call := harnessTextCall("never")
	call.release = make(chan struct{})
	router.script(call)
	if err := agent.Prompt(ctx, "work", nil); err != nil {
		t.Fatal(err)
	}
	harnessAwait(t, "the call of the model", router.called)
	agent.AbortAs(HarnessPersonOrigin())
	if err := agent.waitUntilStopped(ctx); err != nil {
		t.Fatal(err)
	}
	calls := len(router.made())
	if err := agent.deliverLater(ctx, "a late result", false); err != nil {
		t.Fatal(err)
	}
	if agent.Running() || !agent.wasStopped() || len(router.made()) != calls {
		t.Fatalf("a late result: running %t, stopped %t, %d calls more", agent.Running(), agent.wasStopped(), len(router.made())-calls)
	}
	const answer = "[sidecar] The person answered: Which cache size?: 64 MiB"
	router.script(harnessTextCall("done"))
	if err := agent.deliverLater(ctx, answer, true); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	requests := router.made()
	if len(requests) != calls+1 || agent.wasStopped() {
		t.Fatalf("the answer made %d calls, stopped %t", len(requests)-calls, agent.wasStopped())
	}
	heard := 0
	for _, message := range requests[len(requests)-1].Messages {
		heard += strings.Count(message.Text(), answer)
	}
	if heard != 1 {
		t.Fatalf("the agent heard the answer %d times", heard)
	}
}

// A stop ends the agent's jobs too, and their results wake nobody.
func TestHarnessStopEndsJobs(t *testing.T) {
	started, ended := make(chan struct{}), make(chan struct{})
	tool := &harnessTestTool{name: "compare", tier: HarnessToolTierRead}
	tool.execute = func(ctx context.Context, id string, args []byte, update func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
		close(started)
		defer close(ended)
		<-ctx.Done()
		return nil, ctx.Err()
	}
	world, agent := testHarnessJobWorld(t, tool, 1)
	result := agent.runCall(t.Context(), agent.run, &HarnessPiToolCall{Id: "one", Name: tool.name, Arguments: json.RawMessage(`{"path":"x","background":true}`)})
	var view harnessJobView
	if err := json.Unmarshal(result.details, &view); err != nil || view.Job == "" {
		t.Fatalf("background start: %s, %v", result.text, err)
	}
	for i, step := range []chan struct{}{started, ended} {
		if i == 1 {
			agent.Abort()
		}
		select {
		case <-step:
		case <-time.After(10 * time.Second):
			t.Fatalf("step %d of the job did not come", i)
		}
	}
	agent.jobs.workers.Wait()
	if job, _, err := agent.jobs.read(view.Job, false); err != nil || job.Status != "stopped" {
		t.Fatalf("the job: %+v, %v", job, err)
	}
	if calls := len(world.router.made()); agent.Running() || calls != 0 {
		t.Fatalf("a stopped job woke its agent: running %t, %d calls", agent.Running(), calls)
	}
}

// Another device hears that a run is stopped once it has settled, and an error where that takes too long.
func TestHarnessStopForAnotherDeviceStands(t *testing.T) {
	for _, late := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		settling, settle := make(chan struct{}), make(chan struct{})
		router := newHarnessScriptedRouter(t)
		world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Observer: func(agentId Id, event *HarnessEvent) {
			if event.Type == HarnessEventAgentSettled && harnessStopReason(event) == HarnessStopAborted {
				close(settling)
				<-settle
			}
		}})
		world.harness.SetHost(&harnessTestHost{directory: t.TempDir(), mobile: true})
		agent := world.agent(t, &HarnessAgentSpec{Name: "phone"}).(*harnessAgent)
		if err := agent.Prompt(ctx, "work", nil); err != nil {
			t.Fatal(err)
		}
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		type answer struct {
			response *HarnessRpcResponse
			err      error
		}
		answers := make(chan answer, 1)
		go func() {
			response, err := agent.remoteSessionCommand(ctx, NewHarnessRpcCommand("stop", HarnessRpcAbort))
			answers <- answer{response: response, err: err}
		}()
		select {
		case <-settling:
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		select {
		case early := <-answers:
			t.Fatalf("answered before the stop stands: %+v", early)
		default:
		}
		if !late {
			close(settle)
		}
		for waiting := true; waiting; {
			select {
			case got := <-answers:
				waiting = false
				if late && (got.response != nil || !errors.Is(got.err, context.Canceled)) || !late && (got.err != nil || !got.response.Success) {
					t.Fatalf("late %t: %+v, %v", late, got.response, got.err)
				}
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			default:
				if late {
					// the stop's own limit, once it is set
					world.clock.advanceIfDue(world.harness.settings.AbortTimeout)
				}
				runtime.Gosched()
			}
		}
		if late {
			close(settle)
		}
		if err := agent.waitUntilStopped(ctx); err != nil || agent.lastStopReason != HarnessStopAborted {
			t.Fatalf("settled %s, %v", agent.lastStopReason, err)
		}
	}
}

// A summary that is written ahead is a paid model call beside the turn: a stop ends it, also once the turn has ended.
func TestHarnessStopEndsASummaryWrittenAhead(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	entry := testInferRemoteEntry("engy", "glm-5.2", ComputeLabelA1, InferEffortHigh)
	entry.ContextWindow = 32768
	router := newHarnessScriptedRouter(t, entry)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, nil).(*harnessAgent)
	// the newest message is kept as it is, so a summary needs one before it
	for _, text := range []string{strings.Repeat("A", 71000), strings.Repeat("B", 13000)} {
		if _, err := agent.journalMessage(ctx, NewHarnessPiUserMessage(text, nil, world.clock.Now().UnixMilli()), false, ""); err != nil {
			t.Fatal(err)
		}
	}
	held := harnessTextCall("never")
	held.release = make(chan struct{})
	router.script(held)
	if err := agent.compactIfDue(ctx); err != nil {
		t.Fatal(err)
	}
	ahead := agent.ahead
	if ahead == nil {
		t.Fatal("no background summary")
	}
	select {
	case <-router.called:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	agent.Abort()
	select {
	case <-ahead.done:
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	if ahead.err == nil || agent.ahead != nil {
		t.Fatalf("the summary went on: %v", ahead.err)
	}
}

// What a stopped run still asked for is gone with it: an approval that another device gives afterwards sends nothing,
// then or later, and the same call after the next prompt asks anew. The same for a call that held the turn.
func TestHarnessStopTakesBackWhatItAskedFor(t *testing.T) {
	for _, park := range []bool{true, false} {
		for _, person := range []bool{true, false} {
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			approval := newTestApprovalWorld(t)
			spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
				name: "held", tier: HarnessToolTierOutward,
				outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) {
					return &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: approval.mailAction("someone@example.com"),
						PolicyRisk: SidecarRiskNormal, Effect: approval.effect}, nil
				},
			}}, false, HarnessProfileLocal)
			settings := DefaultHarnessSettings()
			settings.ParkCalls = park
			world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{
				Settings: settings, Gate: approval.gate, Approvals: &harnessGateApprovals{gate: approval.gate},
			})
			agent := world.agent(t, nil).(*harnessAgent)
			log := harnessCollect(t, agent)
			// prompts the agent, and answers the request its call files
			asks := func(count int) Id {
				t.Helper()
				world.router.script(harnessToolsCall([3]string{fmt.Sprintf("send %d", count), spec.Name, "{}"}), harnessTextCall("Waiting."), harnessTextCall("Sent."))
				if err := agent.Prompt(ctx, "send a note", nil); err != nil {
					t.Fatal(err)
				}
				var id Id
				for id == (Id{}) {
					if ctx.Err() != nil {
						t.Fatalf("park %t, person %t: request %d was never filed", park, person, count)
					}
					approval.log.stateLock.Lock()
					if count <= len(approval.log.filed) {
						id = approval.log.filed[count-1].ApprovalId()
					}
					approval.log.stateLock.Unlock()
					runtime.Gosched()
				}
				return id
			}
			decide := func(id Id) {
				t.Helper()
				request, err := ParseStoredApprovalRequest(approval.state(id).Request)
				if err != nil {
					t.Fatal(err)
				}
				approval.log.putDecision(id, approval.approve(request))
				if _, err := approval.inbox.Receive(ctx, approval.approve(request)); err != nil {
					t.Fatal(err)
				}
			}
			first := asks(1)
			if park {
				log.until(t, HarnessEventCallParked)
			}
			origin := (*HarnessOrigin)(nil)
			if person {
				origin = HarnessPersonOrigin()
			}
			if err := agent.abortUntilStopped(ctx, origin); err != nil {
				t.Fatal(err)
			}
			if err := agent.WaitForIdle(ctx); err != nil {
				t.Fatal(err)
			}
			calls := len(world.router.made())
			decide(first)
			agent.parkedWorkers.Wait()
			if _, effects := approval.effect.counts(); effects != 0 || agent.Running() || len(world.router.made()) != calls {
				t.Fatalf("park %t, person %t: approved after the stop, %d effects, running %t, %d calls", park, person, effects,
					agent.Running(), len(world.router.made())-calls)
			}
			if err := approval.inbox.Poll(ctx); err != nil {
				t.Fatal(err)
			}
			if told := approval.log.withdrawnIds(); person != (len(told) == 1) || person && told[0] != first {
				t.Fatalf("person %t: told of %v", person, told)
			}
			world.router.stateLock.Lock()
			world.router.calls = nil
			world.router.stateLock.Unlock()
			second := asks(2)
			if second == first {
				t.Fatalf("park %t: the next prompt took up the request of the stopped run", park)
			}
			if _, effects := approval.effect.counts(); effects != 0 {
				t.Fatalf("park %t: %d effects before the second approval", park, effects)
			}
			decide(second)
			for effects := 0; effects != 1; _, effects = approval.effect.counts() {
				if ctx.Err() != nil {
					t.Fatalf("park %t: the second approval sent nothing", park)
				}
				runtime.Gosched()
			}
			agent.Abort()
			if err := agent.WaitForIdle(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// Stops an agent while its call's request is being made, which names its approvers before the inbox has it.
type harnessStoppedByApprovers struct {
	ApprovalStates
	stop func()
}

func (self *harnessStoppedByApprovers) Approvers(action *StoredCanonicalAction, sidecarId Id, now time.Time) ([]Id, error) {
	self.stop()
	return self.ApprovalStates.Approvers(action, sidecarId, now)
}

// A request that is filed as its agent's stop goes through is taken back too, whether its call would then park or wait.
func TestHarnessStopTakesBackWhatIsFiledMeanwhile(t *testing.T) {
	for _, park := range []bool{true, false} {
		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		approval := newTestApprovalWorld(t)
		spec := harnessTestSpec(&harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
			name: "held", tier: HarnessToolTierOutward,
			outward: func(*HarnessCall, []byte) (*HarnessAuthorizeRequest, error) {
				return &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: approval.mailAction("someone@example.com"),
					PolicyRisk: SidecarRiskNormal, Effect: approval.effect}, nil
			},
		}}, false, HarnessProfileLocal)
		settings := DefaultHarnessSettings()
		settings.ParkCalls = park
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{
			Settings: settings, Gate: approval.gate, Approvals: &harnessGateApprovals{gate: approval.gate},
		})
		agent := world.agent(t, nil).(*harnessAgent)
		stopped := &harnessStoppedByApprovers{ApprovalStates: approval.states, stop: sync.OnceFunc(func() { agent.AbortAs(HarnessPersonOrigin()) })}
		approval.args.States = func() (ApprovalStates, error) { return stopped, nil }
		world.router.script(harnessToolsCall([3]string{"send", spec.Name, "{}"}), harnessTextCall("never"))
		if err := agent.Prompt(ctx, "send a note", nil); err != nil {
			t.Fatal(err)
		}
		if err := agent.WaitForIdle(ctx); err != nil {
			t.Fatal(err)
		}
		agent.parkedWorkers.Wait()
		if err := approval.inbox.Poll(ctx); err != nil {
			t.Fatal(err)
		}
		if filed, told := approval.log.filedCount(), approval.log.withdrawnIds(); filed != 1 || len(told) != 1 {
			t.Fatalf("park %t: %d requests, and %v taken back", park, filed, told)
		}
		if calls := world.harness.ParkedCalls(agent.run.Id()); len(calls) != 0 {
			t.Fatalf("park %t: %d calls wait after the stop", park, len(calls))
		}
	}
}

// Counts who asked how an approval stands: a call that waits for one has asked once.
type harnessCountedApprovals struct {
	*harnessGateApprovals
	statuses atomic.Int64
}

func (self *harnessCountedApprovals) Status(approvalId Id) (*ApprovalStatus, error) {
	self.statuses.Add(1)
	return self.harnessGateApprovals.Status(approvalId)
}

// A tool whose calls share nothing, so that two of one turn wait at the same time.
type harnessApartOutwardTool struct {
	*harnessTestOutwardTool
}

// See HarnessToolKeyed.
func (self *harnessApartOutwardTool) Keys(args []byte) []HarnessToolKey {
	return []HarnessToolKey{{Kind: string(harnessKeyFile), Name: string(args), Writes: true}}
}

// See harnessApartOutwardTool.
type harnessApartTool struct {
	*harnessTestTool
}

// See HarnessToolKeyed.
func (self *harnessApartTool) Keys(args []byte) []HarnessToolKey {
	return []HarnessToolKey{{Kind: string(harnessKeyFile), Name: string(args), Writes: true}}
}

// Two calls of one turn wait at the same time, each for its own request or both for the same, and the person stops the
// run here or on another device: neither asks again or reserves a use, however the withdrawal wakes them. The calls are
// parked, hold their turn before they run, or ask while they run.
func TestHarnessStopOfTwoCallsThatWait(t *testing.T) {
	for _, form := range []string{"parked", "held", "running"} {
		for _, same := range []bool{false, true} {
			for _, remote := range []bool{false, true} {
				t.Logf("%s same %t remote %t", form, same, remote)
				func() {
					ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
					defer cancel()
					approval := newTestApprovalWorld(t)
					mail := func(args []byte) *HarnessAuthorizeRequest {
						recipient := "a@example.com"
						if !same && bytes.Contains(args, []byte("second")) {
							recipient = "b@example.com"
						}
						return &HarnessAuthorizeRequest{Kind: SidecarActionMail, Action: approval.mailAction(recipient),
							PolicyRisk: SidecarRiskNormal, Effect: approval.effect}
					}
					var tool HarnessTool = &harnessApartOutwardTool{harnessTestOutwardTool: &harnessTestOutwardTool{harnessTestTool: &harnessTestTool{
						name: "send_it", tier: HarnessToolTierOutward,
						outward: func(_ *HarnessCall, args []byte) (*HarnessAuthorizeRequest, error) { return mail(args), nil },
					}}}
					if form == "running" {
						tool = &harnessApartTool{harnessTestTool: &harnessTestTool{name: "send_it", tier: HarnessToolTierWrite,
							execute: func(ctx context.Context, _ string, args []byte, _ func(*HarnessToolUpdate)) (*HarnessToolResult, error) {
								call, _ := HarnessCallFromContext(ctx)
								if _, err := call.Run().Authorize(ctx, mail(args)); err != nil {
									return nil, err
								}
								return &HarnessToolResult{Text: "sent", Trust: HarnessToolTrusted}, nil
							}}}
					}
					spec := harnessTestSpec(tool, false, HarnessProfileLocal)
					settings := DefaultHarnessSettings()
					settings.ParkCalls = form == "parked"
					approvals := &harnessCountedApprovals{harnessGateApprovals: &harnessGateApprovals{gate: approval.gate}}
					world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{spec.Name: spec}, &HarnessArgs{
						Settings: settings, Gate: approval.gate, Approvals: approvals,
					})
					agent := world.agent(t, nil).(*harnessAgent)
					log := harnessCollect(t, agent)
					thread := world.harness.threadLog()
					world.router.script(harnessToolsCall([3]string{"one", spec.Name, `{"which":"first"}`}, [3]string{"two", spec.Name, `{"which":"second"}`}),
						harnessTextCall("Waiting."), harnessTextCall("never"))
					if err := agent.Prompt(ctx, "send two notes", nil); err != nil {
						t.Fatal(err)
					}
					if form == "parked" {
						log.until(t, HarnessEventCallParked)
						log.until(t, HarnessEventCallParked)
						if err := agent.WaitForIdle(ctx); err != nil {
							t.Fatal(err)
						}
					}
					for approvals.statuses.Load() < 2 || !thread.waits(agent.id) {
						if ctx.Err() != nil {
							t.Fatalf("the two calls never waited, %d requests, shown in the thread: %t", approval.log.filedCount(), thread.waits(agent.id))
						}
						runtime.Gosched()
					}
					want := 2
					if same {
						want = 1
					}
					if filed := approval.log.filedCount(); filed != want {
						t.Fatalf("%d requests before the stop", filed)
					}
					if remote {
						command := NewHarnessRpcCommand("stop", HarnessRpcAbort)
						command.Origin = HarnessPersonOrigin()
						if response, err := agent.remoteSessionCommand(ctx, command); err != nil || !response.Success {
							t.Fatalf("the other device's stop: %+v, %v", response, err)
						}
					} else if err := agent.abortUntilStopped(ctx, HarnessPersonOrigin()); err != nil {
						t.Fatal(err)
					}
					if err := agent.WaitForIdle(ctx); err != nil {
						t.Fatal(err)
					}
					agent.parkedWorkers.Wait()
					// a tool's own call may end a moment after its turn
					for thread.waits(agent.id) {
						if ctx.Err() != nil {
							t.Fatal("a thread opened after the stop still shows an approval to answer")
						}
						runtime.Gosched()
					}
					calls := len(world.router.made())
					if err := approval.inbox.Poll(ctx); err != nil {
						t.Fatal(err)
					}
					approval.log.stateLock.Lock()
					requests := slices.Clone(approval.log.filed)
					approval.log.stateLock.Unlock()
					if len(requests) != want || len(approval.log.withdrawnIds()) != want {
						t.Fatalf("%d requests and %v taken back", len(requests), approval.log.withdrawnIds())
					}
					// an approval that comes now is spent by neither
					for _, filed := range requests {
						id := filed.ApprovalId()
						request, err := ParseStoredApprovalRequest(approval.state(id).Request)
						if err != nil {
							t.Fatal(err)
						}
						approval.log.putDecision(id, approval.approve(request))
						if _, err := approval.inbox.Receive(ctx, approval.approve(request)); err != nil {
							t.Fatal(err)
						}
						if state := approval.state(id); len(state.Reserves) != 0 {
							t.Fatalf("a use of %s is reserved", id)
						}
					}
					agent.parkedWorkers.Wait()
					settled := HarnessStopAborted
					if form == "parked" {
						// the turn had ended while its calls waited on
						settled = HarnessStopEnded
					}
					if _, effects := approval.effect.counts(); effects != 0 || agent.Running() || agent.lastStopReason != settled ||
						len(world.router.made()) != calls || approval.log.filedCount() != want {
						t.Fatalf("%d effects, running %t, settled %s, %d calls more, %d requests", effects, agent.Running(), agent.lastStopReason,
							len(world.router.made())-calls, approval.log.filedCount())
					}
				}()
			}
		}
	}
}
