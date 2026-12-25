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
		t.Run(when, func(t *testing.T) {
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
		})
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
		t.Run(want, func(t *testing.T) {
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
		})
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
		t.Run(name, func(t *testing.T) {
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
		})
	}
}
