//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"path/filepath"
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
	case 2:
		// the report's own look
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
