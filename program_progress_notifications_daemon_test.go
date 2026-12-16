//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// The first path of T14's "Tell me when it finishes" (DESIGN-UI Q-UI-99; PROGRAM-PROGRESS.md, item 10): on one
// consented device, the person turns a program's switch on through the daemon's program.notify, as ur program notify
// and a remote-mode app call it; the program's session, opened and prompted through harness.agent and harness.prompt,
// is stopped as program.stop stops it; and program.finishes answers one content-free notice for that run until the
// device acknowledges it, across a restart of the notifier over the same sealed state.

package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The host's finish notices over files, watching its Harness, with the daemon's finish methods added to its own.
func newTestProgramFinishes(t *testing.T, host *testProgramHost, files sidecar.SidecarStore) *sidecar.ProgramFinishNotifier {
	t.Helper()
	notifier, err := sidecar.NewProgramFinishNotifier(&sidecar.ProgramFinishNotifierArgs{
		Store:    func() sidecar.SidecarStore { return files },
		Programs: func() (*sidecar.ProgramStore, error) { return host.store, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(notifier.Watch(host.harness))
	for _, method := range sidecar.NewDaemonProgramFinishMethods(&sidecar.DaemonProgramFinishArgs{
		Notifier: notifier,
		HarnessAncestor: func(ctx context.Context, call *sidecar.DaemonCall) bool {
			return call.Hello == nil || call.Hello.PeerPid != testProgramPersonPid
		},
	}) {
		host.methods[method.Name] = method
	}
	return notifier
}

// Calls a program method from a local control session of pid, confirmed or not, decoding its reply into result.
func (self *testProgramHost) controlCall(name string, pid int64, confirmed bool, params any, result any) error {
	self.t.Helper()
	encoded, err := json.Marshal(params)
	if err != nil {
		self.t.Fatal(err)
	}
	reply, err := self.methods[name].Handler(self.t.Context(), &sidecar.DaemonCall{
		Hello: &sidecar.DaemonHello{PeerPid: pid, Mode: sidecar.DaemonModeControl}, Params: encoded, Confirmed: confirmed,
	})
	if err != nil {
		return err
	}
	replied, err := json.Marshal(reply)
	if err != nil {
		self.t.Fatal(err)
	}
	return json.Unmarshal(replied, result)
}

// Prompts agent through harness.prompt with the model's call held, and stops the run once the call waits, as
// program.stop aborts each of the program's agents on this device; then waits for the run to settle.
func (self *testProgramHost) promptAndStop(agent sidecar.HarnessAgent, text string) {
	self.t.Helper()
	self.router.stateLock.Lock()
	self.router.hold, self.router.held = make(chan struct{}), make(chan struct{}, 1)
	held := self.router.held
	self.router.stateLock.Unlock()
	defer func() {
		self.router.stateLock.Lock()
		self.router.hold, self.router.held = nil, nil
		self.router.stateLock.Unlock()
	}()
	reply := &sidecar.HarnessPromptReply{}
	if err := self.call(sidecar.HarnessDaemonMethodPrompt, testProgramPersonPid, true,
		&sidecar.HarnessPromptParams{Agent: agent.Id().String(), Text: text, Mode: sidecar.HarnessPromptModePrompt}, reply); err != nil {
		self.t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(self.t.Context(), sidecar.ScaledForTest(60*time.Second))
	defer cancel()
	select {
	case <-held:
	case <-ctx.Done():
		self.t.Fatal("the model's call never started")
	}
	agent.Abort()
	self.idle(agent)
}

// The person's switch, off until they turn it on, and the run they stop announced once, as identifiers and a reason.
func TestProgramFinishNoticeThroughTheDaemon(t *testing.T) {
	host := newTestProgramHost(t)
	files := sidecartest.NewFakeStore().Root()
	notifier := newTestProgramFinishes(t, host, files)
	admitted := make(chan *sidecar.ProgramFinishNotice, 4)
	remove, err := notifier.AddListener(func(notice *sidecar.ProgramFinishNotice) { admitted <- notice })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(remove)

	agent, _ := host.newSession("watcher")
	program := sidecar.HarnessAgentProgramForTest(agent)
	if program == nil {
		t.Fatal("a new session's agent has no program")
	}
	switched := &sidecar.DaemonProgramNotifyReply{}
	if err := host.controlCall(sidecar.DaemonMethodProgramNotify, testProgramPersonPid, false,
		&sidecar.DaemonProgramNotifyParams{Program: program.String()}, switched); err != nil || switched.Notify {
		t.Fatalf("a fresh program's switch: %+v, %v", switched, err)
	}
	on := true
	if err := host.controlCall(sidecar.DaemonMethodProgramNotify, testProgramPersonPid+1, false,
		&sidecar.DaemonProgramNotifyParams{Program: program.String(), Notify: &on}, switched); !errors.Is(err, sidecar.ErrProgramPersonAct) {
		t.Fatalf("a caller under a harness turned the switch unconfirmed: %v", err)
	}
	if err := host.controlCall(sidecar.DaemonMethodProgramNotify, testProgramPersonPid, false,
		&sidecar.DaemonProgramNotifyParams{Program: program.String(), Notify: &on}, switched); err != nil || !switched.Notify {
		t.Fatalf("the person's switch: %+v, %v", switched, err)
	}

	// another program, its switch never turned on, stopped the same way: nothing to show
	other, _ := host.newSession("quiet")
	observed := sidecar.ProgramFinishObservedForTest(notifier)
	host.promptAndStop(other, "Count the open issues")
	ctx, cancel := context.WithTimeout(t.Context(), sidecar.ScaledForTest(60*time.Second))
	defer cancel()
	if err := sidecar.WaitProgramFinishObservedForTest(ctx, notifier, observed+1); err != nil {
		t.Fatalf("the quiet program's stop was not observed: %v", err)
	}

	host.promptAndStop(agent, "Draft the release notes for 3.2\nList every fix since 3.1.")
	var notice *sidecar.ProgramFinishNotice
	select {
	case notice = <-admitted:
	case <-ctx.Done():
		t.Fatal("the stopped run was never announced")
	}
	runId := agent.Run().Id()
	want := sidecar.ProgramFinishNotice{ProgramId: *program, RunId: runId, AgentId: agent.Id(), Reason: sidecar.ProgramFinishReasonStopped}
	if *notice != want {
		t.Fatalf("the notice: %+v, want %+v", notice, want)
	}
	if recorded := host.programOfRun(runId); recorded == nil || *recorded != *program {
		t.Fatalf("the notice's program %s is not the one the run's root names: %v", program, recorded)
	}

	finishes := &sidecar.DaemonProgramFinishesReply{}
	if err := host.controlCall(sidecar.DaemonMethodProgramFinishes, testProgramPersonPid, false,
		&sidecar.DaemonProgramFinishesParams{}, finishes); err != nil || len(finishes.Finishes) != 1 || *finishes.Finishes[0] != want {
		t.Fatalf("program.finishes: %+v, %v", finishes, err)
	}
	var raw struct {
		Finishes []map[string]any `json:"finishes"`
	}
	encoded, err := json.Marshal(finishes)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(encoded, &raw); err != nil || len(raw.Finishes) != 1 {
		t.Fatalf("the reply's form: %s, %v", encoded, err)
	}
	keys := []string{}
	for key := range raw.Finishes[0] {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	if !slices.Equal(keys, []string{"agent", "program", "reason", "run"}) {
		t.Fatalf("a notice carries more than identifiers and a reason: %s", encoded)
	}
	for _, word := range []string{"Draft", "release", "watcher", "issues"} {
		if strings.Contains(string(encoded), word) {
			t.Fatalf("a notice carries the run's words: %s", encoded)
		}
	}

	// the same sealed state after a restart still holds the notice until it is acknowledged
	restarted, err := sidecar.NewProgramFinishNotifier(&sidecar.ProgramFinishNotifierArgs{
		Store:    func() sidecar.SidecarStore { return files },
		Programs: func() (*sidecar.ProgramStore, error) { return host.store, nil },
	})
	if err != nil {
		t.Fatal(err)
	}
	if pending, err := restarted.Pending(); err != nil || len(pending) != 1 || *pending[0] != want {
		t.Fatalf("a restart lost the pending notice: %+v, %v", pending, err)
	}
	if err := host.controlCall(sidecar.DaemonMethodProgramFinishes, testProgramPersonPid, false,
		&sidecar.DaemonProgramFinishesParams{Acknowledge: []*sidecar.ProgramFinishNotice{&want}}, finishes); err != nil || len(finishes.Finishes) != 0 {
		t.Fatalf("an acknowledged notice is still pending: %+v, %v", finishes, err)
	}
	if pending, err := restarted.Pending(); err != nil || len(pending) != 0 {
		t.Fatalf("an acknowledged notice came back after a restart: %+v, %v", pending, err)
	}
	forged := want
	forged.RunId = sidecar.NewId()
	if err := host.controlCall(sidecar.DaemonMethodProgramFinishes, testProgramPersonPid, false,
		&sidecar.DaemonProgramFinishesParams{Acknowledge: []*sidecar.ProgramFinishNotice{&forged}}, finishes); err == nil {
		t.Fatal("a notice no run produced was acknowledged")
	}

	// the same run stopped again is the same outcome: no second notice
	observed = sidecar.ProgramFinishObservedForTest(notifier)
	host.promptAndStop(agent, "Try once more")
	if err := sidecar.WaitProgramFinishObservedForTest(ctx, notifier, observed+1); err != nil {
		t.Fatalf("the second stop was not observed: %v", err)
	}
	if err := host.controlCall(sidecar.DaemonMethodProgramFinishes, testProgramPersonPid, false,
		&sidecar.DaemonProgramFinishesParams{}, finishes); err != nil || len(finishes.Finishes) != 0 {
		t.Fatalf("the same outcome was announced twice: %+v, %v", finishes, err)
	}
	select {
	case again := <-admitted:
		t.Fatalf("a listener was handed the same outcome again: %+v", again)
	default:
	}

	off := false
	if err := host.controlCall(sidecar.DaemonMethodProgramNotify, testProgramPersonPid, false,
		&sidecar.DaemonProgramNotifyParams{Program: program.String(), Notify: &off}, switched); err != nil || switched.Notify {
		t.Fatalf("turning the switch off: %+v, %v", switched, err)
	}
}
