//go:build (linux || darwin) && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// The managed plan's machine against a real process: the desktop driver starts, speaks to and ends the `agy` that
// computetest installs, whose sign-in page and models a fake Google serves. Who may ask and where an event goes is the
// test's own, since no link between two devices takes part (GPLAN-1 to GPLAN-5).
package sidecar_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// This test's binary is also the `agy` the fixture installs.
func init() { computetest.RunFakeAntigravity() }

const (
	testAntigravityPerson = "dana@mail.example"
	testAntigravityOrigin = "from your phone, asked by you"
	testAntigravityWait   = time.Minute
)

// One prompt that waits for the person.
type testAntigravityAsk struct {
	device sidecar.Id
	event  *sidecar.GooglePlanEvent
	answer chan testAntigravityAnswer
}

// The person's answer to a prompt, and what kind of act it was given by.
type testAntigravityAnswer struct {
	origin sidecar.SidecarActOrigin
	allow  bool
}

// Answers as the person who confirmed it.
func (self *testAntigravityAsk) reply(allow bool) {
	self.answer <- testAntigravityAnswer{origin: sidecar.SidecarActConfirmed, allow: allow}
}

// Dana's laptop, with Antigravity on it, and the phone she asks from.
type testAntigravityComputer struct {
	t                     *testing.T
	google                *computetest.FakeAntigravityGoogle
	antigravity           *computetest.FakeAntigravity
	clock                 *sidecartest.FakeClock
	machine               *sidecar.GooglePlanMachine
	phone, tablet, laptop sidecar.Id
	asks                  chan *testAntigravityAsk
	told                  chan *sidecar.GooglePlanEvent

	stateLock sync.Mutex
	grant     sidecar.GooglePlanGrant
	offer     *sidecar.GooglePlanOffer
	records   []sidecar.GooglePlanEvent
}

// That laptop with its models listed, on a Google that change may set otherwise.
func newTestAntigravityComputer(t *testing.T, change func(*sidecar.GooglePlanSettings)) *testAntigravityComputer {
	t.Helper()
	google, err := computetest.NewFakeAntigravityGoogle(t.Name())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(google.Close)
	efforts := []sidecar.InferEffort{sidecar.InferEffortLow, sidecar.InferEffortMedium, sidecar.InferEffortHigh}
	resets := sidecartest.DefaultClockStart().Add(3 * time.Hour)
	google.SetAccount(&computetest.FakeAntigravityAccount{Email: testAntigravityPerson, Plan: "Google AI Pro",
		Models: []sidecar.GooglePlanModel{{Id: "gemini-4-neon", Name: "Gemini 4 Neon", Efforts: efforts}, {Id: "gemini-4-carbon", Name: "Gemini 4 Carbon", Efforts: efforts}},
		Limits: []sidecar.GooglePlanLimit{computetest.FakeAntigravityLimit("gemini", "5h", 0.2, resets), computetest.FakeAntigravityLimit("gemini", "weekly", 0.5, resets.AddDate(0, 0, 4))}})
	folder, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	antigravity, err := computetest.NewFakeAntigravity(&computetest.FakeAntigravityArgs{Directory: folder, Google: google, Browser: func(page string) {
		signedIn, err := google.SignIn(t.Context(), "laptop-browser/1", page, testAntigravityPerson)
		if err != nil {
			t.Errorf("sign in on Google's page: %v", err)
			return
		}
		response, err := http.Get(signedIn.ReturnUrl)
		if err != nil {
			t.Errorf("return to Antigravity: %v", err)
			return
		}
		response.Body.Close()
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(antigravity.Close)

	on, owner := true, sidecar.NewId()
	self := &testAntigravityComputer{t: t, google: google, antigravity: antigravity, clock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		phone: sidecar.NewId(), tablet: sidecar.NewId(), laptop: sidecar.NewId(), asks: make(chan *testAntigravityAsk), told: make(chan *sidecar.GooglePlanEvent, 256)}
	self.grant = sidecar.GooglePlanGrant{Owner: owner, Origin: sidecar.SidecarActConfirmed, OriginLine: testAntigravityOrigin, Disclosure: true,
		Policy: &sidecar.PlanDefinition{Id: sidecar.PlanIdGoogle, Text: sidecar.GooglePlanSession, Runtime: "agy", On: &on, LeastVersion: computetest.FakeAntigravityLeast}}
	settings := sidecar.DefaultGooglePlanSettings()
	if change != nil {
		change(settings)
	}
	self.machine, err = sidecar.NewGooglePlanMachineForTest(t.Context(), &sidecar.GooglePlanMachineArgs{
		MachineId: self.laptop, Owner: owner, Host: "dana-laptop", Settings: settings, Clock: self.clock,
		Runtime: sidecar.NewGooglePlanDesktopForTest(antigravity.Binary(), antigravity.Work(), antigravity.Home(), computetest.NewFakeAntigravityCodec()),
		Admit: func(_ context.Context, device, _ sidecar.Id) (*sidecar.GooglePlanGrant, error) {
			if !slices.Contains([]sidecar.Id{self.phone, self.tablet, self.laptop}, device) {
				return nil, sidecar.ErrGooglePlanOwner
			}
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			grant := self.grant
			grant.Device = device
			return &grant, nil
		},
		Publish: func(_ context.Context, offer *sidecar.GooglePlanOffer) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.offer = offer
			return nil
		},
		Redact: func(text string) string { return text },
		Record: func(_ context.Context, _ sidecar.Id, event *sidecar.GooglePlanEvent) error {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			self.records = append(self.records, *event)
			return nil
		},
		Notify: func(_ sidecar.Id, event *sidecar.GooglePlanEvent) { self.told <- event },
		Ask: func(ctx context.Context, device sidecar.Id, event *sidecar.GooglePlanEvent) (sidecar.SidecarActOrigin, bool, error) {
			ask := &testAntigravityAsk{device: device, event: event, answer: make(chan testAntigravityAnswer, 1)}
			select {
			case self.asks <- ask:
			case <-ctx.Done():
				return sidecar.SidecarActUnconfirmed, false, ctx.Err()
			}
			select {
			case answer := <-ask.answer:
				return answer.origin, answer.allow, nil
			case <-ctx.Done():
				return sidecar.SidecarActUnconfirmed, false, ctx.Err()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(self.machine.Close)
	return self
}

// Changes what the daemon grants from now on.
func (self *testAntigravityComputer) allow(change func(*sidecar.GooglePlanGrant)) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	change(&self.grant)
}

// Dana signs in at the laptop, in its own browser.
func (self *testAntigravityComputer) signIn() {
	self.t.Helper()
	challenge, err := self.machine.Begin(self.t.Context(), self.laptop, false)
	if err != nil {
		self.t.Fatal(err)
	}
	if challenge.Url != "" || challenge.NeedsCode || !self.antigravity.SignedIn() {
		self.t.Fatalf("the laptop's own sign-in answered %+v", challenge)
	}
}

// The offer the phone shows now.
func (self *testAntigravityComputer) shown() *sidecar.GooglePlanOffer {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.offer
}

// The events recorded of run.
func (self *testAntigravityComputer) recorded(run sidecar.Id) []sidecar.GooglePlanEvent {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	events := []sidecar.GooglePlanEvent{}
	for _, event := range self.records {
		if event.RunId == run {
			events = append(events, event)
		}
	}
	return events
}

// A task on the laptop, from its default model.
func (self *testAntigravityComputer) task(text string) *sidecar.GooglePlanTask {
	return &sidecar.GooglePlanTask{MachineId: self.laptop, RunId: sidecar.NewId(), Model: "gemini-4-carbon", Effort: sidecar.InferEffortHigh, Task: text}
}

// One run under way, asked from the phone.
type testAntigravityRun struct {
	task  *sidecar.GooglePlanTask
	event *sidecar.GooglePlanEvent
	err   error
	done  chan struct{}
}

// Runs task from the phone, on a goroutine of its own.
func (self *testAntigravityComputer) start(task *sidecar.GooglePlanTask) *testAntigravityRun {
	run := &testAntigravityRun{task: task, done: make(chan struct{})}
	go func() {
		defer close(run.done)
		run.event, run.err = self.machine.Run(self.t.Context(), self.phone, task)
	}()
	return run
}

// Waits for the run's end, a prompt it had no reason to make failing it.
func (self *testAntigravityComputer) end(run *testAntigravityRun) (*sidecar.GooglePlanEvent, error) {
	self.t.Helper()
	select {
	case <-run.done:
		return run.event, run.err
	case ask := <-self.asks:
		self.t.Fatalf("%q asked for %q", run.task.Task, ask.event.Text)
	case <-time.After(testAntigravityWait):
		self.t.Fatalf("%q did not end", run.task.Task)
	}
	return nil, nil
}

// Waits for the run's next prompt.
func (self *testAntigravityComputer) prompt(run *testAntigravityRun, text string) *testAntigravityAsk {
	self.t.Helper()
	select {
	case ask := <-self.asks:
		if ask.device != self.phone || ask.event.RunId != run.task.RunId || ask.event.Kind != "permission" || ask.event.Text != text || !ask.event.Untrusted {
			self.t.Fatalf("%q asked %s for %+v, want %q", run.task.Task, ask.device, ask.event, text)
		}
		return ask
	case <-run.done:
		self.t.Fatalf("%q ended before it asked for %q: %+v, %v", run.task.Task, text, run.event, run.err)
	case <-time.After(testAntigravityWait):
		self.t.Fatalf("%q never asked for %q", run.task.Task, text)
	}
	return nil
}

// Waits for reached, which must come before run ends.
func (self *testAntigravityComputer) await(what string, reached <-chan struct{}, run *testAntigravityRun) {
	self.t.Helper()
	select {
	case <-reached:
	case <-run.done:
		self.t.Fatalf("%q ended before %s: %+v, %v", run.task.Task, what, run.event, run.err)
	case <-time.After(testAntigravityWait):
		self.t.Fatalf("wait for %s", what)
	}
}

// The next thing of one kind the phone is told.
func (self *testAntigravityComputer) hear(kind string) *sidecar.GooglePlanEvent {
	self.t.Helper()
	limit := time.After(testAntigravityWait)
	for {
		select {
		case event := <-self.told:
			if event.Kind == kind {
				return event
			}
		case <-limit:
			self.t.Fatalf("the phone was not told %s", kind)
		}
	}
}

// How Antigravity's prompts were answered, once it was sent count answers. A stopped run's answer is written beside it.
func (self *testAntigravityComputer) choices(count int) []string {
	self.t.Helper()
	ctx, cancel := context.WithTimeout(self.t.Context(), 30*time.Second)
	defer cancel()
	for {
		frames, err := self.antigravity.Frames("")
		if err != nil {
			self.t.Fatal(err)
		}
		choices := []string{}
		for _, frame := range frames {
			if strings.Contains(frame.Line, "always") {
				self.t.Fatalf("a standing answer was sent: %s", frame.Line)
			}
			if frame.Method != "" {
				continue
			}
			var answer struct {
				Outcome struct {
					Outcome  string `json:"outcome"`
					OptionId string `json:"optionId"`
				} `json:"outcome"`
			}
			if err := json.Unmarshal(frame.Result, &answer); err != nil {
				self.t.Fatal(err)
			}
			choices = append(choices, answer.Outcome.Outcome+answer.Outcome.OptionId)
		}
		if count <= len(choices) {
			return choices
		}
		select {
		default:
			runtime.Gosched()
		case <-ctx.Done():
			self.t.Fatalf("Antigravity was answered %v, want %d answers", choices, count)
		}
	}
}

// Every value of one field of the messages a method was sent.
func (self *testAntigravityComputer) sent(method, field string) []string {
	self.t.Helper()
	frames, err := self.antigravity.Frames(method)
	if err != nil {
		self.t.Fatal(err)
	}
	values := []string{}
	for _, frame := range frames {
		fields := map[string]any{}
		if err := json.Unmarshal(frame.Params, &fields); err != nil {
			self.t.Fatal(err)
		}
		text, _ := fields[field].(string)
		values = append(values, text)
	}
	return values
}

// Google hears from Antigravity and from the browsers people signed in with, and what it issued is nowhere the machine
// writes.
func (self *testAntigravityComputer) checkGoogle(browsers ...string) {
	self.t.Helper()
	agents := append(browsers, "antigravity/"+computetest.FakeAntigravityPinned)
	for _, request := range self.google.Requests() {
		if !slices.Contains(agents, request.Agent) {
			self.t.Errorf("%q called %s%s", request.Agent, request.Host, request.Path)
		}
	}
	starts, err := self.antigravity.Starts()
	if err != nil {
		self.t.Fatal(err)
	}
	frames, err := self.antigravity.Frames("")
	if err != nil {
		self.t.Fatal(err)
	}
	self.stateLock.Lock()
	kept, err := json.Marshal([]any{self.records, self.offer, starts, frames})
	self.stateLock.Unlock()
	if err != nil {
		self.t.Fatal(err)
	}
	secrets := self.google.Secrets()
	if len(secrets) == 0 {
		self.t.Error("Google issued nothing to look for")
	}
	for index, secret := range secrets {
		if strings.Contains(string(kept), secret) {
			self.t.Errorf("the machine wrote Google's secret %d", index)
		}
	}
}

// GPLAN-1: a task from the phone runs as Antigravity's own session on the laptop, on the model and thinking level
// asked for, and Disconnect leaves the laptop's own login alone.
func TestGooglePlanAntigravityRunsATask(t *testing.T) {
	computer := newTestAntigravityComputer(t, nil)
	computer.signIn()
	offer := computer.shown()
	if offer.Account != testAntigravityPerson || offer.Plan != "Google AI Pro" || offer.Version != computetest.FakeAntigravityPinned || len(offer.Models) != 2 ||
		len(offer.Limits) != 2 || offer.Limits[0].Left != 0.2 || offer.Credits || offer.ReadOnly || !offer.SandboxEnabled {
		t.Fatalf("the laptop offers %+v", offer)
	}

	const words = "run on gemini 4 carbon high, add a test for the parser"
	computer.google.Script(&computetest.FakeAntigravityScript{Task: words, Answer: "Added parser_test.go.", Steps: []*computetest.FakeAntigravityStep{
		{Kind: computetest.FakeAntigravitySay, Text: "I will read the parser."},
		{Kind: computetest.FakeAntigravityEdit, Path: "parser_test.go", Text: "package parser\n"},
	}})
	project, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	task := computer.task(words)
	task.Folder = project
	run := computer.start(task)
	ask := computer.prompt(run, "Edit parser_test.go")
	if _, err := os.Stat(filepath.Join(project, "parser_test.go")); !os.IsNotExist(err) {
		t.Fatalf("the edit was made before Dana answered: %v", err)
	}
	ask.reply(true)
	result, err := computer.end(run)
	if err != nil || result.Kind != "end_turn" || result.Text != "Added parser_test.go." || result.Input == 0 || result.Output == 0 || !result.Untrusted || !result.ContextPartial {
		t.Fatalf("the run ended as %+v, %v", result, err)
	}
	if data, err := os.ReadFile(filepath.Join(project, "parser_test.go")); err != nil || string(data) != "package parser\n" {
		t.Fatalf("the edit reads %q, %v", data, err)
	}

	kinds := []string{}
	for _, event := range computer.recorded(task.RunId) {
		kinds = append(kinds, event.Kind)
		if !event.ContextPartial {
			t.Errorf("the %s entry claims the whole context", event.Kind)
		}
	}
	if !slices.Equal(kinds, []string{"task", "progress", "permission", "permission_answer", "progress", "end_turn"}) {
		t.Errorf("the run recorded %v", kinds)
	}
	if prompts, err := computer.antigravity.Prompts(); err != nil || !slices.Equal(prompts, []string{testAntigravityOrigin + "\n" + words}) {
		t.Errorf("Antigravity was sent %q, %v", prompts, err)
	}
	opened, err := computer.antigravity.Frames("session/new")
	if err != nil || len(opened) != 1 {
		t.Fatalf("%d sessions opened, %v", len(opened), err)
	}
	var session struct {
		Folder  string `json:"cwd"`
		Servers []struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(opened[0].Params, &session); err != nil || session.Folder != project || len(session.Servers) != 1 || session.Servers[0].Command != "ur" ||
		!slices.Equal(session.Servers[0].Args, []string{"mcp", "--harness", "agy", "--run", task.RunId.String()}) {
		t.Errorf("the session opened with %s, %v", opened[0].Params, err)
	}
	if modes := computer.sent("session/set_mode", "modeId"); !slices.Equal(modes, []string{"default"}) {
		t.Errorf("the session's modes were %v", modes)
	}
	if values := computer.sent("session/set_config_option", "value"); !slices.Equal(values, []string{"gemini-4-carbon", "high"}) {
		t.Errorf("the session's options were %v", values)
	}
	starts, err := computer.antigravity.Starts()
	if err != nil {
		t.Fatal(err)
	}
	for _, start := range starts {
		if line := strings.Join(start.Args, " "); line != "--version" && line != "usage --json" && line != "acp --sandbox" {
			t.Errorf("Antigravity was started with %q", line)
		}
		for _, name := range start.Env {
			if strings.HasPrefix(name, "SIDECAR") || strings.HasPrefix(name, "UR_") || strings.Contains(name, "KEY") || strings.Contains(name, "TOKEN") {
				t.Errorf("Antigravity was given %s", name)
			}
		}
	}
	generated := 0
	for _, request := range computer.google.Requests() {
		if request.Path == "/v1/generate" {
			generated++
			if request.Model != "gemini-4-carbon" || request.Thinking != "high" || request.Email != testAntigravityPerson {
				t.Errorf("a model call reads %+v", request)
			}
		}
	}
	if generated != 3 {
		t.Errorf("the task took %d model calls, want 3", generated)
	}
	computer.checkGoogle("laptop-browser/1")

	if err := computer.machine.Disconnect(t.Context(), computer.laptop); err != nil {
		t.Fatal(err)
	}
	if offer := computer.shown(); offer != nil || !computer.antigravity.SignedIn() {
		t.Errorf("after Disconnect the laptop offers %+v, signed in %t", offer, computer.antigravity.SignedIn())
	}
	if _, err := computer.machine.Run(t.Context(), computer.phone, computer.task(words)); !errors.Is(err, sidecar.ErrGooglePlanMachine) {
		t.Errorf("a run after Disconnect answered %v", err)
	}
}

// GPLAN-1: a third run waits for one of the two under way, and says where.
func TestGooglePlanAntigravityQueues(t *testing.T) {
	computer := newTestAntigravityComputer(t, nil)
	computer.signIn()
	holds := []*computetest.FakeAntigravityHold{computetest.NewFakeAntigravityHold(), computetest.NewFakeAntigravityHold()}
	runs := []*testAntigravityRun{}
	for index, words := range []string{"count the files", "count the lines"} {
		computer.google.Script(&computetest.FakeAntigravityScript{Task: words, Answer: "Counted.", Steps: []*computetest.FakeAntigravityStep{
			{Kind: computetest.FakeAntigravitySay, Text: "Counting.", Hold: holds[index]}}})
		runs = append(runs, computer.start(computer.task(words)))
		computer.await("its model call", holds[index].Reached(), runs[index])
	}
	third := computer.start(computer.task("count the words"))
	if queued := computer.hear("queued"); queued.RunId != third.task.RunId || queued.Text != "dana-laptop" {
		t.Fatalf("the phone was told %+v", queued)
	}
	if offer := computer.shown(); offer.Running != 2 || offer.Queued != 1 {
		t.Fatalf("the laptop shows %d running and %d queued", offer.Running, offer.Queued)
	}
	if prompts, err := computer.antigravity.Prompts(); err != nil || len(prompts) != 2 {
		t.Fatalf("Antigravity was sent %q, %v", prompts, err)
	}
	holds[0].Release()
	for _, run := range []*testAntigravityRun{runs[0], third} {
		if result, err := computer.end(run); err != nil || result.Kind != "end_turn" {
			t.Fatalf("%q ended as %+v, %v", run.task.Task, result, err)
		}
	}
	holds[1].Release()
	// words that no tool call parts are one message, however long the model paused in it
	if result, err := computer.end(runs[1]); err != nil || result.Text != "Counting.Counted." {
		t.Fatalf("the second run ended as %+v, %v", result, err)
	}
}

// GPLAN-7: under the person's TEE only, or a Team's floor, Antigravity is handed nothing more, and so Google reads nothing
// (DESIGN-COMPUTE §47.5, D-GPLAN-11): not a new task, not one that waited for its turn since before the rule, and not a
// word to the run that is under way. With both off again a task goes.
func TestGooglePlanAntigravityUnderAFloor(t *testing.T) {
	computer := newTestAntigravityComputer(t, func(settings *sidecar.GooglePlanSettings) { settings.Concurrent = 1 })
	computer.signIn()
	const before, waited, steered, asked, floored, after = "count the files", "count the words", "count the lines as well", "count the pages", "count the commas", "count the files again"
	hold := computetest.NewFakeAntigravityHold()
	computer.google.Script(&computetest.FakeAntigravityScript{Task: before, Answer: "Counted.", Steps: []*computetest.FakeAntigravityStep{
		{Kind: computetest.FakeAntigravitySay, Text: "Counting.", Hold: hold}}})
	running := computer.start(computer.task(before))
	computer.await("its model call", hold.Reached(), running)
	waiting := computer.start(computer.task(waited))
	computer.hear("queued")

	refused := func(what string, err error, rule sidecar.ComputeModelRule) {
		t.Helper()
		var refusal *sidecar.ComputeModelRefusedError
		if !errors.As(err, &refusal) || refusal.Rule != rule {
			t.Errorf("%s answered %v, want it refused by %s", what, err, rule)
		}
	}
	computer.allow(func(grant *sidecar.GooglePlanGrant) {
		grant.Models = &sidecar.HarnessModelsKeyRead{Key: &sidecar.HarnessModelsKey{TeeOnly: true}}
	})
	refused("a word to the run under TEE only", computer.machine.Steer(t.Context(), computer.phone, running.task.RunId, steered), sidecar.ComputeModelRuleTeeOnly)
	hold.Release()
	if result, err := computer.end(running); err != nil || result.Kind != "end_turn" {
		t.Fatalf("the run from before the rule ended as %+v, %v", result, err)
	}
	_, err := computer.end(waiting)
	refused("the task that waited", err, sidecar.ComputeModelRuleTeeOnly)
	_, err = computer.end(computer.start(computer.task(asked)))
	refused("a task under TEE only", err, sidecar.ComputeModelRuleTeeOnly)
	computer.allow(func(grant *sidecar.GooglePlanGrant) {
		grant.Models = nil
		grant.Network = sidecar.DefaultComputeNetworkModels()
		grant.Network.Floor = sidecar.ComputeLabelAp
	})
	_, err = computer.end(computer.start(computer.task(floored)))
	refused("a task under a Team's floor", err, sidecar.ComputeModelRuleFloor)
	computer.allow(func(grant *sidecar.GooglePlanGrant) { grant.Network = nil })
	if result, err := computer.end(computer.start(computer.task(after))); err != nil || result.Kind != "end_turn" {
		t.Fatalf("a task with both rules off ended as %+v, %v", result, err)
	}

	if prompts, err := computer.antigravity.Prompts(); err != nil || !slices.Equal(prompts, []string{testAntigravityOrigin + "\n" + before, testAntigravityOrigin + "\n" + after}) {
		t.Errorf("Antigravity was sent %q, %v", prompts, err)
	}
	generated := ""
	for _, request := range computer.google.Requests() {
		generated += request.Body + "\n"
	}
	for _, words := range []string{waited, steered, asked, floored} {
		if strings.Contains(generated, words) {
			t.Errorf("Google read %q", words)
		}
	}
	if !strings.Contains(generated, after) {
		t.Error("Google's requests do not hold what a task says, so they show nothing of the refused ones")
	}
	computer.checkGoogle("laptop-browser/1")
}

// GPLAN-2: an agent's runs stop at the hour's wake limit and go on an hour later. Each prompt is the task's own words
// after its origin line, a request for one bare completion too.
func TestGooglePlanAntigravityWakes(t *testing.T) {
	if wakes := sidecar.DefaultGooglePlanSettings().Wakes; wakes != 20 {
		t.Fatalf("an agent wakes %d times an hour", wakes)
	}
	computer := newTestAntigravityComputer(t, func(settings *sidecar.GooglePlanSettings) {
		settings.Wakes, settings.GreyAfter = 2, 2*time.Hour
	})
	computer.signIn()
	computer.allow(func(grant *sidecar.GooglePlanGrant) { grant.Agent = true })
	want := []string{}
	ask := func(words string, refusal error) {
		t.Helper()
		result, err := computer.end(computer.start(computer.task(words)))
		if !errors.Is(err, refusal) || refusal == nil && result.Kind != "end_turn" {
			t.Fatalf("%q ended as %+v, %v, want %v", words, result, err, refusal)
		}
		if refusal == nil {
			want = append(want, testAntigravityOrigin+"\n"+words)
		}
	}
	ask("just the next token", nil)
	ask("read the notes", nil)
	ask("read them again", sidecar.ErrGooglePlanWake)
	computer.clock.Advance(time.Hour)
	ask("read them once more", nil)
	if prompts, err := computer.antigravity.Prompts(); err != nil || !slices.Equal(prompts, want) {
		t.Errorf("Antigravity was sent %q, %v, want %q", prompts, err, want)
	}
	computer.checkGoogle("laptop-browser/1")

	// the next policy turns the plan off, and nothing more is sent
	off := false
	computer.allow(func(grant *sidecar.GooglePlanGrant) {
		policy := *grant.Policy
		policy.On, grant.Policy = &off, &policy
	})
	ask("read them after the policy", sidecar.ErrPlanOff)
	if prompts, err := computer.antigravity.Prompts(); err != nil || len(prompts) != len(want) {
		t.Errorf("Antigravity was sent %q after the policy, %v", prompts, err)
	}
}

// GPLAN-3: the person alone answers, once each time, and Stop ends a run that waits.
func TestGooglePlanAntigravityPrompts(t *testing.T) {
	computer := newTestAntigravityComputer(t, nil)
	computer.signIn()
	command := func(words string, steps ...*computetest.FakeAntigravityStep) *sidecar.GooglePlanTask {
		computer.google.Script(&computetest.FakeAntigravityScript{Task: words, Answer: "Went on.", Steps: steps})
		return computer.task(words)
	}

	// a denied command never runs, and the run goes on
	run := computer.start(command("run the linter", &computetest.FakeAntigravityStep{Kind: computetest.FakeAntigravityCommand, Command: "echo lint"}))
	computer.prompt(run, "Run echo lint").reply(false)
	if result, err := computer.end(run); err != nil || result.Kind != "end_turn" || result.Text != "Went on." {
		t.Fatalf("the denied run ended as %+v, %v", result, err)
	}

	// an answer that is no person's is no answer
	run = computer.start(command("run the formatter", &computetest.FakeAntigravityStep{Kind: computetest.FakeAntigravityCommand, Command: "echo format"}))
	computer.prompt(run, "Run echo format").answer <- testAntigravityAnswer{origin: sidecar.SidecarActUnconfirmed, allow: true}
	if result, err := computer.end(run); err != nil || result.Kind != "cancelled" {
		t.Fatalf("the run an agent answered ended as %+v, %v", result, err)
	}

	// Accept edits lets edits through and still asks for a command
	computer.allow(func(grant *sidecar.GooglePlanGrant) { grant.AcceptEdits = true })
	accept := command("write and build", &computetest.FakeAntigravityStep{Kind: computetest.FakeAntigravityEdit, Path: "main.go", Text: "package main\n"},
		&computetest.FakeAntigravityStep{Kind: computetest.FakeAntigravityCommand, Command: "echo build"})
	accept.AcceptEdits = true
	run = computer.start(accept)
	computer.prompt(run, "Run echo build").reply(true)
	if result, err := computer.end(run); err != nil || result.Kind != "end_turn" {
		t.Fatalf("the Accept edits run ended as %+v, %v", result, err)
	}
	if commands, err := computer.antigravity.Commands(); err != nil || !slices.Equal(commands, []string{"echo build"}) {
		t.Fatalf("Antigravity ran %q, %v", commands, err)
	}
	if modes := computer.sent("session/set_mode", "modeId"); !slices.Equal(modes, []string{"default", "default", "accept-edits"}) {
		t.Errorf("the sessions' modes were %v", modes)
	}

	// an unanswered prompt waits until the phone that asked stops the run
	run = computer.start(command("run the release", &computetest.FakeAntigravityStep{Kind: computetest.FakeAntigravityCommand, Command: "echo release"}))
	computer.prompt(run, "Run echo release")
	if err := computer.machine.Stop(t.Context(), computer.tablet, run.task.RunId); !errors.Is(err, sidecar.ErrGooglePlanOwner) {
		t.Fatalf("another device's Stop answered %v", err)
	}
	if err := computer.machine.Stop(t.Context(), computer.phone, run.task.RunId); err != nil {
		t.Fatal(err)
	}
	if _, err := computer.end(run); !errors.Is(err, context.Canceled) {
		t.Fatalf("the stopped run ended with %v", err)
	}
	if result, err := computer.end(computer.start(computer.task("say hello"))); err != nil || result.Kind != "end_turn" {
		t.Fatalf("the run after Stop ended as %+v, %v", result, err)
	}
	if cancelled := computer.sent("session/cancel", "sessionId"); len(cancelled) != 1 || cancelled[0] == "" {
		t.Errorf("Antigravity was told to cancel %q", cancelled)
	}
	if choices := computer.choices(4); !slices.Equal(choices, []string{"selectedreject", "cancelled", "selectedallow", "cancelled"}) {
		t.Errorf("the prompts were answered %v", choices)
	}
}

// GPLAN-4: a run that spends the plan stops there and nothing else runs. AI credits show once Dana turned them on in
// Antigravity, and a release that reports no usage shows no shares.
func TestGooglePlanAntigravityLimit(t *testing.T) {
	computer := newTestAntigravityComputer(t, nil)
	if err := computer.antigravity.SetCredits(true); err != nil {
		t.Fatal(err)
	}
	computer.signIn()
	if offer := computer.shown(); !offer.Credits || offer.Limits[1].Window != "weekly" || offer.Limits[1].Left != 0.5 {
		t.Fatalf("the laptop offers %+v", offer)
	}
	spend := func(computer *testAntigravityComputer) {
		t.Helper()
		computer.google.Script(&computetest.FakeAntigravityScript{Task: "review everything", Answer: "Reviewed.", Steps: []*computetest.FakeAntigravityStep{
			{Kind: computetest.FakeAntigravitySay, Text: "Reviewing.", Spend: 0.2}}})
		run := computer.start(computer.task("review everything"))
		result, err := computer.end(run)
		if !errors.Is(err, sidecar.ErrGooglePlanLimit) || result == nil || result.Kind != "plan_limit" {
			t.Fatalf("the run over the limit ended as %+v, %v", result, err)
		}
		if told := computer.hear("plan_limit"); told.RunId != run.task.RunId {
			t.Fatalf("the phone was told %+v", told)
		}
		if prompts, err := computer.antigravity.Prompts(); err != nil || len(prompts) != 1 {
			t.Fatalf("Antigravity was sent %q, %v", prompts, err)
		}
	}
	spend(computer)
	computer.checkGoogle("laptop-browser/1")

	old := newTestAntigravityComputer(t, nil)
	if err := old.antigravity.SetRelease(computetest.FakeAntigravityOld); err != nil {
		t.Fatal(err)
	}
	if _, err := old.machine.Begin(t.Context(), old.laptop, false); !errors.Is(err, sidecar.ErrGooglePlanVersion) || old.antigravity.SignedIn() {
		t.Fatalf("a release below the policy's answered %v, signed in %t", err, old.antigravity.SignedIn())
	}
	old.allow(func(grant *sidecar.GooglePlanGrant) {
		policy := *grant.Policy
		policy.LeastVersion, grant.Policy = "1.5.0", &policy
	})
	old.signIn()
	if offer := old.shown(); offer.Version != computetest.FakeAntigravityOld || len(offer.Limits) != 0 {
		t.Fatalf("a release without usage offers %+v", offer)
	}
	spend(old)
	if starts, err := old.antigravity.Starts(); err != nil || slices.ContainsFunc(starts, func(start computetest.FakeAntigravityStart) bool { return slices.Contains(start.Args, "usage") }) {
		t.Fatalf("a release without usage was asked for it: %+v, %v", starts, err)
	}
}

// GPLAN-5: a sign-in away from the machine. The page opens on the phone, its code goes back once, from that phone, and
// is kept nowhere.
func TestGooglePlanAntigravityRelay(t *testing.T) {
	computer := newTestAntigravityComputer(t, nil)
	challenge, err := computer.machine.Begin(t.Context(), computer.phone, false)
	if err != nil {
		t.Fatal(err)
	}
	if !challenge.NeedsCode || !challenge.ValidFor(computer.laptop.String()) || !strings.HasPrefix(challenge.Url, "https://"+computetest.FakeAntigravitySignInHost+"/") {
		t.Fatalf("the phone was given %+v", challenge)
	}
	signedIn, err := computer.google.SignIn(t.Context(), "phone-browser/1", challenge.Url, testAntigravityPerson)
	if err != nil {
		t.Fatal(err)
	}
	if err := computer.machine.SendCode(t.Context(), computer.tablet, signedIn.Code); !errors.Is(err, sidecar.ErrPlanSigninRefused) || computer.antigravity.SignedIn() {
		t.Fatalf("another device's code answered %v", err)
	}
	if err := computer.machine.SendCode(t.Context(), computer.phone, signedIn.Code); err != nil {
		t.Fatal(err)
	}
	if err := computer.machine.SendCode(t.Context(), computer.phone, signedIn.Code); !errors.Is(err, sidecar.ErrPlanSigninRefused) {
		t.Fatalf("the code sent twice answered %v", err)
	}
	if offer := computer.shown(); offer == nil || offer.Account != testAntigravityPerson {
		t.Fatalf("the laptop offers %+v", offer)
	}
	task := computer.task("say hello")
	task.Model = "gemini-4-neon"
	if result, err := computer.end(computer.start(task)); err != nil || result.Kind != "end_turn" {
		t.Fatalf("the run ended as %+v, %v", result, err)
	}
	computer.checkGoogle("phone-browser/1")
}
