//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The app's host as a test sets it.
type harnessTestHost struct {
	directory string
	mobile    bool

	stateLock  sync.Mutex
	foreground bool
}

func (self *harnessTestHost) WorkspaceDirectory() string {
	return self.directory
}

func (self *harnessTestHost) Mobile() bool {
	return self.mobile
}

func (self *harnessTestHost) Foreground() bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.foreground
}

// Moves the app in or out of the foreground.
func (self *harnessTestHost) setForeground(foreground bool) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.foreground = foreground
}

// An agent started while a phone's host is set makes its workspace in the app's directory, under the phone's cap; with
// the host taken away, the Harness's own directory and cap again.
func TestHarnessHostWorkspaceInTheAppsDirectory(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	host := &harnessTestHost{directory: t.TempDir(), mobile: true, foreground: true}
	world.harness.SetHost(host)
	agent := world.agent(t, &HarnessAgentSpec{Name: "phone"}).(*harnessAgent)
	if !strings.HasPrefix(agent.workspace.hostPath, host.directory+string(filepath.Separator)) ||
		agent.workspace.capByteCount != world.harness.settings.WorkspacePhoneByteCount {
		t.Fatalf("the workspace %s, cap %d", agent.workspace.hostPath, agent.workspace.capByteCount)
	}
	world.harness.SetHost(nil)
	desktop := world.agent(t, &HarnessAgentSpec{Name: "desktop"}).(*harnessAgent)
	if strings.HasPrefix(desktop.workspace.hostPath, host.directory) || desktop.workspace.capByteCount != world.harness.workspaceCap {
		t.Fatalf("with no host: %s, cap %d", desktop.workspace.hostPath, desktop.workspace.capByteCount)
	}
}

// A host whose app comes back while the loop reads that it is away.
type harnessReturningHost struct {
	harnessTestHost
	back atomic.Pointer[func()]
}

func (self *harnessReturningHost) Foreground() bool {
	foreground := self.harnessTestHost.Foreground()
	if !foreground {
		if back := self.back.Swap(nil); back != nil {
			(*back)()
		}
	}
	return foreground
}

// The app may come back while a paused run is still ending, or between the boundary that saw it away and the pause.
// The run then goes on by itself, once: no later return is needed.
func TestHarnessHostReturnWhileTheRunStillPauses(t *testing.T) {
	for _, when := range []string{"while the run ends", "before the pause stands"} {
		t.Log(when)
		router := newHarnessScriptedRouter(t)
		host := &harnessReturningHost{harnessTestHost: harnessTestHost{directory: t.TempDir(), mobile: true}}
		var world *harnessTestWorld
		back := func() {
			host.setForeground(true)
			world.harness.HostForegroundChanged(context.Background())
		}
		world = newHarnessTestWorld(t, router, nil, &HarnessArgs{Observer: func(agentId Id, event *HarnessEvent) {
			if when == "while the run ends" && event.Type == HarnessEventAgentSettled && harnessStopReason(event) == HarnessStopBackgrounded {
				back()
			}
		}})
		world.harness.SetHost(host)
		agent := world.agent(t, &HarnessAgentSpec{Name: "phone"})
		log := harnessCollect(t, agent)
		router.script(harnessTextCall("done"))
		if when == "before the pause stands" {
			host.back.Store(&back)
		}
		if err := agent.Prompt(t.Context(), "work", nil); err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{HarnessStopBackgrounded, HarnessStopEnded} {
			events := log.until(t, HarnessEventAgentSettled)
			if reason := harnessStopReason(events[len(events)-1]); reason != want {
				t.Fatalf("settled %s, want %s", reason, want)
			}
		}
		world.harness.HostForegroundChanged(t.Context())
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		if calls := len(router.made()); calls != 1 || agent.Run().PromptCount() != 1 {
			t.Fatalf("the return made %d calls of %d prompts", calls, agent.Run().PromptCount())
		}
	}
}

// The app may leave again while the ended run looks at the foreground: it stays paused, and the next return takes it up.
// The prompt is sent once, however often the app comes and goes.
func TestHarnessHostLeavesAgainAsThePausedRunGoesOn(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	host := &harnessTestHost{directory: t.TempDir(), mobile: true}
	starts := 0
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Observer: func(agentId Id, event *HarnessEvent) {
		switch event.Type {
		case HarnessEventAgentStart:
			starts += 1
			// the second start is the paused run that goes on: the app is gone before its first item
			if starts == 2 {
				host.setForeground(false)
			}
		case HarnessEventAgentSettled:
			if starts == 1 {
				host.setForeground(true)
			}
		}
	}})
	world.harness.SetHost(host)
	agent := world.agent(t, &HarnessAgentSpec{Name: "phone"})
	log := harnessCollect(t, agent)
	router.script(harnessTextCall("done"))
	if err := agent.Prompt(t.Context(), "work", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventAgentSettled)
	waitHarnessTurnStop(t, agent, log, HarnessStopBackgrounded)
	if calls := len(router.made()); agent.Running() || calls != 0 {
		t.Fatalf("with the app away again: running %t, %d calls", agent.Running(), calls)
	}
	host.setForeground(true)
	world.harness.HostForegroundChanged(t.Context())
	waitHarnessTurnStop(t, agent, log, HarnessStopEnded)
	requests := router.made()
	if len(requests) != 1 || agent.Run().PromptCount() != 1 {
		t.Fatalf("%d calls of %d prompts", len(requests), agent.Run().PromptCount())
	}
	prompts := 0
	for _, message := range requests[0].Messages {
		if message.Text() == "work" {
			prompts += 1
		}
	}
	if prompts != 1 {
		t.Fatalf("the prompt stands %d times in the request", prompts)
	}
}

// Only a paused run goes on with the app's return: one that ended, failed or came to its limit does not start again.
func TestHarnessHostReturnStartsNoEndedRun(t *testing.T) {
	tools := map[string]*HarnessToolSpec{"read_it": harnessLoopTool("read_it", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "read", Trust: HarnessToolTrusted}, nil
		})}
	refused := &harnessScriptedCall{refuse: &InferError{Code: InferErrorPlanLimit, Message: "the plan's limit"}}
	for want, call := range map[string]*harnessScriptedCall{
		HarnessStopEnded:            harnessTextCall("done"),
		HarnessStopMaxTurns:         harnessToolsCall([3]string{"call_1", "read_it", "{}"}),
		string(InferErrorPlanLimit): refused,
	} {
		t.Log(want)
		router := newHarnessScriptedRouter(t)
		host := &harnessTestHost{directory: t.TempDir(), mobile: true, foreground: true}
		var world *harnessTestWorld
		settled := []string{}
		world = newHarnessTestWorld(t, router, tools, &HarnessArgs{Observer: func(agentId Id, event *HarnessEvent) {
			if event.Type == HarnessEventAgentSettled {
				settled = append(settled, harnessStopReason(event))
				host.setForeground(false)
				host.setForeground(true)
				world.harness.HostForegroundChanged(context.Background())
			}
		}})
		world.harness.SetHost(host)
		agent := world.agent(t, &HarnessAgentSpec{Name: "phone", MaxTurnCount: 1})
		router.script(call)
		if err := agent.Prompt(t.Context(), "work", nil); err != nil {
			t.Fatal(err)
		}
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		world.harness.HostForegroundChanged(t.Context())
		if calls := len(router.made()); !slices.Equal(settled, []string{want}) || agent.Running() || calls != 1 {
			t.Fatalf("settled %v, running %t, %d calls", settled, agent.Running(), calls)
		}
	}
}

// In the background a prompt starts no model call and settles backgrounded at its item boundary; back in the
// foreground the agent takes up from where it left, the model called once, and ends.
func TestHarnessHostBackgroundResumesFromWhereItLeft(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	host := &harnessTestHost{directory: t.TempDir(), mobile: true}
	world.harness.SetHost(host)
	agent := world.agent(t, &HarnessAgentSpec{Name: "phone"})
	log := harnessCollect(t, agent)
	router.script(harnessTextCall("done"))
	if err := agent.Prompt(context.Background(), "work", nil); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopBackgrounded || len(router.made()) != 0 {
		t.Fatalf("in the background: %s, %d calls", reason, len(router.made()))
	}
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	// still in the background, nothing resumes
	world.harness.HostForegroundChanged(context.Background())
	if len(router.made()) != 0 {
		t.Fatalf("a background change resumed the agent")
	}
	host.setForeground(true)
	world.harness.HostForegroundChanged(context.Background())
	events = log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded || len(router.made()) != 1 {
		t.Fatalf("back in the foreground: %s, %d calls", reason, len(router.made()))
	}
	last := router.made()[0].Messages
	if text := last[len(last)-1].Text(); text != "work" {
		t.Fatalf("the resumed call's last message: %q", text)
	}
}

// On a phone something may ask for the Harness before the app has set its host. The runs it held open wait for that, and
// then make their workspaces in the app's directory, under the phone's cap.
func TestHarnessRunsReopenOnceTheAppSetsItsHost(t *testing.T) {
	openRuns := newHarnessTestOpenRuns()
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{OpenRuns: openRuns})
	agent := world.agent(t, &HarnessAgentSpec{Name: "keeper"})
	router.script(harnessTextCall("done"))
	if err := agent.Prompt(context.Background(), "begin", nil); err != nil {
		t.Fatal(err)
	}
	if err := agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewHarness(&HarnessArgs{Router: router, Journal: world.journal, Skill: world.skill, Runs: world.runs,
		Clock: world.clock, Tools: map[string]*HarnessToolSpec{}, TurnHooks: map[string]HarnessTurnHook{},
		WorkspaceParent: filepath.Join(t.TempDir(), "absent"), OpenRuns: openRuns, RunReader: &harnessTestRunReader{journal: world.journal}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)

	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if reopened, err := restarted.reopenHosted(ended, true); !errors.Is(err, context.Canceled) || len(reopened) != 0 {
		t.Fatalf("before the host: %d runs, %v", len(reopened), err)
	}
	type outcome struct {
		agents []HarnessAgent
		err    error
	}
	done := make(chan outcome, 1)
	go func() {
		agents, err := restarted.reopenHosted(context.Background(), true)
		done <- outcome{agents: agents, err: err}
	}()
	directory := t.TempDir()
	restarted.SetHost(&harnessTestHost{directory: directory, mobile: true, foreground: true})
	reopened := <-done
	if reopened.err != nil || len(reopened.agents) != 1 {
		t.Fatalf("after the host: %d runs, %v", len(reopened.agents), reopened.err)
	}
	workspace := reopened.agents[0].(*harnessAgent).workspace
	if filepath.Dir(workspace.HostPath()) != directory || workspace.CapByteCount() != restarted.Settings().WorkspacePhoneByteCount {
		t.Errorf("a workspace of %d bytes outside the app's directory", workspace.CapByteCount())
	}
}

// The person leaves the app under a call on the device's own model, which the router ends canceled with reason
// backgrounded. The run asks nothing and settles backgrounded. Back in the app it makes the call again and ends, with
// nothing of the first answer in what it sends.
func TestHarnessHostLeavesUnderALocalCall(t *testing.T) {
	left := &InferError{Code: InferErrorCanceled, Reason: InferCanceledReasonBackgrounded, Message: "the app left the foreground"}
	for name, call := range map[string]*harnessScriptedCall{
		"under the answer": {events: []*InferEvent{{Kind: InferEventStart}, {Kind: InferEventText, Text: "half an"}, {Kind: InferEventError, Error: left}}},
		"before the start": {events: []*InferEvent{{Kind: InferEventError, Error: left}}},
		"at the dispatch":  {refuse: left},
	} {
		t.Log(name)
		router := newHarnessScriptedRouter(t)
		host := &harnessTestHost{directory: t.TempDir(), mobile: true, foreground: true}
		leave := sync.Once{}
		router.inferring = func(request *InferRequest) {
			leave.Do(func() { host.setForeground(false) })
		}
		world := newHarnessTestWorld(t, router, nil, nil)
		world.harness.SetHost(host)
		agent := world.agent(t, &HarnessAgentSpec{Name: "phone"})
		log := harnessCollect(t, agent)
		router.script(call, harnessTextCall("done"))
		if err := agent.Prompt(t.Context(), "work", nil); err != nil {
			t.Fatal(err)
		}
		events := log.until(t, HarnessEventAgentSettled)
		if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopBackgrounded || len(router.made()) != 1 {
			t.Fatalf("the app left: %s, %d calls, %v", reason, len(router.made()), harnessEventTypesOf(events))
		}
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		host.setForeground(true)
		world.harness.HostForegroundChanged(t.Context())
		events = log.until(t, HarnessEventAgentSettled)
		if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded || len(router.made()) != 2 {
			t.Fatalf("back in the app: %s, %d calls", reason, len(router.made()))
		}
		for _, message := range router.made()[1].Messages {
			if strings.Contains(message.Text(), "half an") {
				t.Fatalf("the second call sends the first one's answer: %q", message.Text())
			}
		}
		if agent.Run().PromptCount() != 1 {
			t.Fatalf("the prompt went %d times", agent.Run().PromptCount())
		}
	}
}

// A call the phone's system cuts while the app is away is made again once the app is back (§6.5): the run pauses at
// its item boundary, its wait on the app (K-13) starts, and nothing is asked until the return.
func TestHarnessHostCallCutInTheBackgroundIsMadeAgain(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	host := &harnessTestHost{directory: t.TempDir(), mobile: true, foreground: true}
	world.harness.SetHost(host)
	agent := world.agent(t, &HarnessAgentSpec{Name: "phone"})
	log := harnessCollect(t, agent)
	cut := &harnessScriptedCall{release: make(chan struct{}), events: []*InferEvent{
		{Kind: InferEventStart}, {Kind: InferEventText, Text: "do"},
		{Kind: InferEventError, Error: &InferError{Code: InferErrorEngineFailed, Message: "the stream was cut"}},
	}}
	router.script(cut, harnessTextCall("done"))
	if err := agent.Prompt(context.Background(), "work", nil); err != nil {
		t.Fatal(err)
	}
	log.until(t, HarnessEventMessageUpdate)
	host.setForeground(false)
	close(cut.release)
	log.until(t, HarnessEventAutoRetryStart)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	if err := world.clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	world.clock.Advance(world.harness.settings.RetryBase)
	events := log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopBackgrounded || len(router.made()) != 1 {
		t.Fatalf("away from the app: %s, %d calls", reason, len(router.made()))
	}
	host.setForeground(true)
	world.harness.HostForegroundChanged(context.Background())
	events = log.until(t, HarnessEventAgentSettled)
	if reason := harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded || len(router.made()) != 2 {
		t.Fatalf("back in the app: %s, %d calls", reason, len(router.made()))
	}
	last := router.made()[1].Messages
	if text := last[len(last)-1].Text(); text != "work" {
		t.Fatalf("the call made again asks %q", text)
	}
}

// A phone whose person looks away and is back before the run has settled: the report of the return reaches the Harness
// while nothing is paused yet.
type harnessGlanceHost struct {
	harnessTestHost
	harness *Harness
	glance  sync.Once
}

// Away once: the return is reported before the look is over.
func (self *harnessGlanceHost) Foreground() bool {
	away := false
	self.glance.Do(func() { away = true })
	if away {
		self.harness.HostForegroundChanged(context.Background())
	}
	return !away
}

// A return the run was too late to hear still takes it up again: with no further report, the paused run goes on once
// it has settled.
func TestHarnessHostReturnWhileSettlingResumes(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	world := newHarnessTestWorld(t, router, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "phone"})
	log := harnessCollect(t, agent)
	world.harness.SetHost(&harnessGlanceHost{harnessTestHost: harnessTestHost{directory: t.TempDir(), mobile: true}, harness: world.harness})
	router.script(harnessTextCall("done"))
	if err := agent.Prompt(context.Background(), "work", nil); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{HarnessStopBackgrounded, HarnessStopEnded} {
		events := log.until(t, HarnessEventAgentSettled)
		if reason := harnessStopReason(events[len(events)-1]); reason != want {
			t.Fatalf("the run settled as %s, want %s", reason, want)
		}
	}
	if len(router.made()) != 1 {
		t.Fatalf("%d calls", len(router.made()))
	}
}

// A phone whose person comes back as a run ends and leaves again at once. The app reports the return before it answers
// the ended run, and answers once the run that report took up has paused in its turn and is still ending.
type harnessReturnHost struct {
	harnessTestHost
	ctx     context.Context
	harness *Harness
	agent   *harnessAgent
	paused  chan struct{}
	asks    atomic.Int32
}

// Away while the agent works. The first look of a run that ended is the one that reports the return.
func (self *harnessReturnHost) Foreground() bool {
	if self.agent.Running() {
		return self.harnessTestHost.Foreground()
	}
	switch self.asks.Add(1) {
	case 1:
		self.harness.HostForegroundChanged(self.ctx)
		select {
		case <-self.paused:
		case <-self.ctx.Done():
		}
		return true
	case 2, 3:
		// the report's own looks: whether the app is back, and whether the agent may go on
		return true
	}
	return self.harnessTestHost.Foreground()
}

// A run that ends as the app's report of a return resumes its agent finds the agent running, which is the return taken up
// and no failure to log. The agent goes on from there once.
func TestHarnessHostReturnReportedWhileTheRunEndsIsNoFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), testScaled(60*time.Second))
	defer cancel()
	router := newHarnessScriptedRouter(t)
	lines := &testLineLogger{}
	world := newHarnessTestWorld(t, router, nil, &HarnessArgs{Log: lines})
	agent := world.agent(t, &HarnessAgentSpec{Name: "phone"}).(*harnessAgent)
	host := &harnessReturnHost{harnessTestHost: harnessTestHost{directory: t.TempDir(), mobile: true}, ctx: ctx, harness: world.harness,
		agent: agent, paused: make(chan struct{})}
	release := make(chan struct{})
	var turns atomic.Int32
	// held from the second run's pause to its end, where the agent both runs and stands paused
	world.journal.leaving = func() {
		if turns.Add(1) == 2 {
			close(host.paused)
			select {
			case <-release:
			case <-ctx.Done():
			}
		}
	}
	world.harness.SetHost(host)
	router.script(harnessTextCall("done"))
	runCtx, err := agent.startRun()
	if err != nil {
		t.Fatal(err)
	}
	// on this goroutine, which has it back once the first run has ended and resumed what it could
	agent.runPrompt(runCtx, &harnessInput{requested: world.clock.Now(), text: "work", origin: HarnessPersonOrigin()})
	if ctx.Err() != nil || turns.Load() != 2 {
		t.Fatalf("the return was not taken up as the run ended: %d turns, %v", turns.Load(), ctx.Err())
	}
	if text := lines.text(); strings.Contains(text, "did not resume in the foreground") {
		t.Errorf("the log: %s", text)
	}
	log := harnessCollect(t, agent)
	close(release)
	if err := agent.WaitForIdle(ctx); err != nil {
		t.Fatal(err)
	}
	host.setForeground(true)
	world.harness.HostForegroundChanged(ctx)
	for reason := ""; reason != HarnessStopEnded; {
		events := log.until(t, HarnessEventAgentSettled)
		if reason = harnessStopReason(events[len(events)-1]); reason != HarnessStopEnded && reason != HarnessStopBackgrounded {
			t.Fatalf("the run settled as %s", reason)
		}
	}
	if len(router.made()) != 1 {
		t.Fatalf("%d calls", len(router.made()))
	}
}

// A phone away from its app that notes, when it is asked about an agent whose run is over, whether that agent already
// reads idle.
type harnessRestHost struct {
	harnessTestHost
	agent *harnessAgent
	idle  chan bool
}

// Away; once the run ended it notes whether the agent already reads idle.
func (self *harnessRestHost) Foreground() bool {
	self.agent.stateLock.Lock()
	running, idle := self.agent.running, self.agent.idle
	self.agent.stateLock.Unlock()
	if running {
		return false
	}
	read := false
	select {
	case <-idle:
		read = true
	default:
	}
	select {
	case self.idle <- read:
	default:
	}
	return false
}

// A paused run asks whether the app came back before its agent reads idle. Asked after, it would hear of a return that
// whoever waited for idle brings about, and start again beside what they do next.
func TestHarnessHostAsksForTheReturnBeforeIdle(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	agent := world.agent(t, &HarnessAgentSpec{Name: "phone"}).(*harnessAgent)
	host := &harnessRestHost{harnessTestHost: harnessTestHost{directory: t.TempDir(), mobile: true}, agent: agent, idle: make(chan bool, 1)}
	world.harness.SetHost(host)
	if err := agent.Prompt(t.Context(), "work", nil); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	select {
	case read := <-host.idle:
		if read {
			t.Fatal("the run asked for the app's return after its agent read idle")
		}
	case <-ctx.Done():
		t.Fatal("the paused run never asked for the app's return")
	}
}
