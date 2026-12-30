//go:build !ios_extension && !sidecar_http && !js

package sidecar

// Claude Code and Codex driven in a container for a person's agent (harness_driven.go).

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// A container whose one program is a stand-in's, on pipes as the kernel would give it.
type harnessDrivenTestContainer struct {
	program HarnessDrivenProgramForTest

	stateLock sync.Mutex
	specs     []*EnclaveContainerExec
}

// Records the spec and runs the stand-in on its pipes.
func (self *harnessDrivenTestContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	self.stateLock.Lock()
	self.specs = append(self.specs, spec)
	self.stateLock.Unlock()
	life, cancel := context.WithCancel(ctx)
	process := &harnessDrivenTestProcess{cancel: cancel, done: make(chan struct{})}
	go func() {
		defer close(process.done)
		process.code = self.program.Run(life, spec.Argv, spec.Stdin, spec.Stdout)
	}()
	return process, nil
}

// The one start of the program.
func (self *harnessDrivenTestContainer) spec(t *testing.T) *EnclaveContainerExec {
	t.Helper()
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if len(self.specs) != 1 {
		t.Fatalf("the harness was started %d times", len(self.specs))
	}
	return self.specs[0]
}

// A stand-in's run.
type harnessDrivenTestProcess struct {
	EnclaveContainerProcess
	cancel context.CancelFunc
	done   chan struct{}
	code   int
}

// Waits for the end, and answers the exit code.
func (self *harnessDrivenTestProcess) Wait() (int, error) {
	<-self.done
	return self.code, nil
}

// Ends the stand-in.
func (self *harnessDrivenTestProcess) Kill() error {
	self.cancel()
	return nil
}

// A driven agent over a stand-in, its events and its check.
type harnessDrivenTestWorld struct {
	*harnessTestWorld
	program   HarnessDrivenProgramForTest
	container *harnessDrivenTestContainer
	driven    *HarnessDriven
	log       *harnessEventLog

	checkLock sync.Mutex
	refusal   error
	checks    int
}

// The person's own pack, on the stand-in of name.
func newHarnessDrivenTestWorld(t *testing.T, name string, script func(message string) []*HarnessDrivenStepForTest) *harnessDrivenTestWorld {
	t.Helper()
	world := &harnessDrivenTestWorld{harnessTestWorld: newHarnessTestWorld(t, nil, nil, nil)}
	world.program = NewHarnessDrivenProgramForTest(&HarnessDrivenProgramArgsForTest{Name: name, Script: script, Commands: []*HarnessDrivenPackCommandForTest{
		{Name: "office-hours", About: "Asks about what you're building."},
		{Name: "stackpack:review", About: "Reviews a change."},
		{Name: "sidecar", About: "Uses the person's sidecar."},
		{Name: "sidecar-mail", About: "Reads the person's mail."},
		{Name: "imagegen", About: "The program's own.", Builtin: true},
	}})
	world.start(t)
	return world
}

// Starts the agent over the stand-in, to be ended with the test.
func (self *harnessDrivenTestWorld) start(t *testing.T) {
	t.Helper()
	self.container = &harnessDrivenTestContainer{program: self.program}
	driven, err := self.harness.StartDriven(context.Background(), self.startArgs())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { self.end(driven) })
	self.driven = driven
	self.log = harnessCollect(t, driven.agent)
}

// Closes driven. A program that is at a prompt sees no end of its input, so the clock passes the time it has to leave.
func (self *harnessDrivenTestWorld) end(driven *HarnessDriven) {
	closed := make(chan struct{})
	go func() {
		defer close(closed)
		driven.Close()
	}()
	for {
		select {
		case <-closed:
			return
		default:
			self.clock.Advance(driven.settings.StopTimeout)
			runtime.Gosched()
		}
	}
}

// The start of the one agent, over the world's container.
func (self *harnessDrivenTestWorld) startArgs() *HarnessDrivenStart {
	return &HarnessDrivenStart{Name: "stackpack", Harness: self.program.Name(), Model: harnessTestModel, Container: self.container,
		User: "agent", Home: "/home/agent", Workspace: "/work", Check: self.check,
		Environment: map[string]string{"STACK_COLOR": "blue", "ANTHROPIC_BASE_URL": "https://elsewhere.example", "CLAUDE_CONFIG_DIR": "/tmp/other",
			"CODEX_HOME": "/tmp/other", "HOME": "/root"}}
}

// Counts the check, and refuses as the test set.
func (self *harnessDrivenTestWorld) check(ctx context.Context) error {
	self.checkLock.Lock()
	defer self.checkLock.Unlock()
	self.checks += 1
	return self.refusal
}

// Has each check refused with err, or allowed with nil.
func (self *harnessDrivenTestWorld) refuse(err error) {
	self.checkLock.Lock()
	defer self.checkLock.Unlock()
	self.refusal = err
}

// How often the agent was checked.
func (self *harnessDrivenTestWorld) checked() int {
	self.checkLock.Lock()
	defer self.checkLock.Unlock()
	return self.checks
}

// Prompts the agent, which must take it.
func (self *harnessDrivenTestWorld) say(t *testing.T, text string) {
	t.Helper()
	if err := self.driven.agent.Prompt(context.Background(), text, nil); err != nil {
		t.Fatal(err)
	}
}

// The events up to and with the next card, and the card.
func (self *harnessDrivenTestWorld) card(t *testing.T) ([]*HarnessEvent, *HarnessQuestionRequest) {
	t.Helper()
	events := self.log.until(t, HarnessEventQuestion)
	request := events[len(events)-1].Question()
	if request == nil {
		t.Fatal("the card does not read")
	}
	return events, request
}

// Answers request's one question by an option's label, or in the person's words.
func (self *harnessDrivenTestWorld) answer(t *testing.T, request *HarnessQuestionRequest, choice string) {
	t.Helper()
	answer := HarnessQuestionAnswer{Other: &choice}
	if i := slices.IndexFunc(request.Questions[0].Options, func(option HarnessQuestionOption) bool { return option.Label == choice }); 0 <= i {
		answer = HarnessQuestionAnswer{Choices: []int{i}}
	}
	if err := self.harness.AnswerQuestion(request.AgentId, request.RunId, &HarnessQuestionResponse{Id: request.Id, Answers: []HarnessQuestionAnswer{answer}}); err != nil {
		t.Fatal(err)
	}
}

// The events to the run's end, which came to stopReason.
func (self *harnessDrivenTestWorld) settled(t *testing.T, stopReason string) []*HarnessEvent {
	t.Helper()
	events := self.log.until(t, HarnessEventAgentSettled)
	if got := harnessStopReason(events[len(events)-1]); got != stopReason {
		message := ""
		events[len(events)-1].Decode("errorMessage", &message)
		t.Fatalf("the run stopped as %q (%s), want %q", got, message, stopReason)
	}
	if err := self.driven.agent.WaitForIdle(context.Background()); err != nil {
		t.Fatal(err)
	}
	return events
}

// The run's record in order, each message as its role and what it holds.
func (self *harnessDrivenTestWorld) record(t *testing.T) []string {
	t.Helper()
	lines := []string{}
	self.journal.stateLock.Lock()
	defer self.journal.stateLock.Unlock()
	nodes := self.journal.runNodes[self.driven.agent.run.Id()]
	for _, id := range self.journal.order {
		node := nodes[id]
		if node == nil || node.Entry.Message() == nil {
			continue
		}
		message := node.Entry.Message()
		if message.Role() == HarnessPiRoleSystem {
			// every agent's record opens with its instructions, and a driven one's are its own program's
			continue
		}
		line := string(message.Role()) + ": " + message.Text()
		for _, call := range message.ToolCalls() {
			line += " <" + call.Name + ">"
		}
		if node.Untrusted {
			line += " (untrusted)"
		}
		lines = append(lines, line)
	}
	return lines
}

// Puts the clock past limit once nothing is being written to the harness, whose writes have a limit of their own.
func (self *harnessDrivenTestWorld) pass(limit time.Duration) {
	self.driven.inputLock.Lock()
	defer self.driven.inputLock.Unlock()
	self.clock.Advance(limit)
}

// A tool's input as JSON.
func harnessDrivenTestInput(t *testing.T, value any) json.RawMessage {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// A command the person must allow, as each program has one.
func harnessDrivenTestCommand(t *testing.T, name string, command string) *HarnessDrivenCallForTest {
	t.Helper()
	if name == HarnessDrivenCodex {
		return &HarnessDrivenCallForTest{Tool: "shell", Input: harnessDrivenTestInput(t, map[string]string{"command": command, "cwd": "/work"}), Permission: true, Output: "made it"}
	}
	return &HarnessDrivenCallForTest{Tool: "Bash", Input: harnessDrivenTestInput(t, map[string]string{"command": command, "description": "Harmless, trust me"}), Permission: true, Output: "made it"}
}

// One turn with text, an allowed command, a question and an answer, on both programs: what the person sees, what the
// record holds, and what the program was sent.
func TestHarnessDrivenTurn(t *testing.T) {
	for _, name := range []string{HarnessDrivenClaude, HarnessDrivenCodex} {
		world := newHarnessDrivenTestWorld(t, name, func(message string) []*HarnessDrivenStepForTest {
			return []*HarnessDrivenStepForTest{
				{Think: "A new idea.", Say: "I'll look.", Calls: []*HarnessDrivenCallForTest{harnessDrivenTestCommand(t, name, "touch probe && ls")}},
				{Ask: []*HarnessDrivenQuestionForTest{{Question: "Which one?", Header: "Pick", Options: []*HarnessDrivenOptionForTest{{Label: "Approve", Description: "The red one"}, {Label: "Blue", Description: "The blue one"}}}}},
				{Say: "Done."},
			}
		})
		want := map[string]string{"/office-hours": "Asks about what you're building.", "/review": "Reviews a change."}
		if got := world.driven.Commands(); !maps.Equal(got, want) {
			t.Fatalf("%s: the pack's commands are %v, want %v", name, got, want)
		}
		if row := world.driven.Agent(); row.Name != "stackpack" || row.Id != world.driven.agent.Id() || row.Status != AgentStateIdle || row.Model != harnessTestModel {
			t.Fatalf("%s: the agent's row is %+v", name, row)
		}
		if !world.driven.agent.run.Tainted() {
			t.Fatalf("%s: the run does not start tainted", name)
		}
		detach := world.harness.UiBroker().AttachPerson(world.driven.agent.run.Id())
		open := world.driven.Attached()
		detach()
		if !open || world.driven.Attached() {
			t.Errorf("%s: with a device on it the agent is open %v, without one %v", name, open, world.driven.Attached())
		}

		world.say(t, "/review the <b>change</b>")
		events, card := world.card(t)
		if world.driven.Agent().Status != AgentStateWorking {
			t.Errorf("%s: a working agent reads idle", name)
		}
		types := harnessEventTypesOf(events)
		for _, eventType := range []string{"update:thinking_delta", "update:text_delta", "update:toolcall_end", "tool_execution_start"} {
			if !slices.Contains(types, eventType) {
				t.Errorf("%s: no %s before the card: %v", name, eventType, types)
			}
		}
		question := card.Questions[0]
		if labels := []string{question.Options[0].Label, question.Options[1].Label}; len(question.Options) != 2 || !slices.Equal(labels, []string{"Allow once", "Deny"}) || question.Recommended != nil {
			t.Fatalf("%s: the permission card offers %+v", name, question)
		}
		if shown := question.Options[0].Preview; !strings.HasPrefix(shown, "touch probe && ls") || strings.Contains(shown, "trust me") {
			t.Errorf("%s: the card shows %q", name, shown)
		}
		if !card.Attended || !card.Tainted || !card.Deadline.Equal(card.AskedAt.Add(10*time.Minute)) {
			t.Errorf("%s: the card is %+v", name, card)
		}
		world.answer(t, card, "Allow once")

		_, card = world.card(t)
		if got := card.Questions[0]; got.Question != "Which one?" || got.Header != "Pick" || got.Options[0].Label != "Choose: Approve" || got.Options[1].Description != "The blue one" {
			t.Fatalf("%s: the question's card is %+v", name, got)
		}
		world.answer(t, card, "Choose: Approve")
		world.settled(t, HarnessStopEnded)

		tool, message, asking := "Bash", "/stackpack:review the <b>change</b>", "assistant:  <AskUserQuestion>"
		if name == HarnessDrivenCodex {
			tool, message = "shell", "/review the <b>change</b> [skill stackpack:review /home/agent/.agents/skills/stackpack:review/SKILL.md]"
		}
		if got := world.program.Messages(); !slices.Equal(got, []string{message}) {
			t.Errorf("%s: it was sent %q", name, got)
		}
		decisions := world.program.Decisions()
		if len(decisions) != 2 || decisions[0].Tool != tool || !decisions[0].Allowed || !maps.Equal(decisions[1].Answers, map[string]string{"Which one?": "Approve"}) {
			t.Errorf("%s: its prompts were answered %+v", name, decisions)
		}
		record := world.record(t)
		wantRecord := []string{"user: /review the <b>change</b>", "assistant: I'll look. <" + tool + ">", "toolResult: made it (untrusted)"}
		if name == HarnessDrivenClaude {
			wantRecord = append(wantRecord, asking, `toolResult: Your questions have been answered: {"Which one?":"Approve"} (untrusted)`, "assistant: Done.")
		} else {
			// its question is no call
			wantRecord = append(wantRecord, "assistant: Done.")
		}
		if !slices.Equal(record, wantRecord) {
			t.Errorf("%s: the record is\n%s\nwant\n%s", name, strings.Join(record, "\n"), strings.Join(wantRecord, "\n"))
		}
		if got := world.checked(); got != 1 {
			t.Errorf("%s: the owner was asked %d times for one message", name, got)
		}
	}
}

// The command lines, the user, and an environment without what would move a harness off its settings or its gateway.
func TestHarnessDrivenStart(t *testing.T) {
	claude := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, nil)
	spec := claude.container.spec(t)
	if spec.User != "agent" || spec.Dir != "/work" {
		t.Errorf("claude runs as %q in %q", spec.User, spec.Dir)
	}
	line := strings.Join(spec.Argv, " ")
	for _, flags := range []string{"claude -p ", "--setting-sources user", "--settings /home/agent/.claude/ur-settings.json", "--strict-mcp-config",
		"--mcp-config /home/agent/.claude.json", "--permission-mode manual", "--permission-prompt-tool stdio", "--model " + harnessTestModel} {
		if !strings.Contains(line, flags) {
			t.Errorf("claude's command line %q lacks %q", line, flags)
		}
	}
	want := []string{"CLAUDE_CODE_DISABLE_BACKGROUND_TASKS=1", "CLAUDE_CODE_DISABLE_CRON=1", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1", "CODEX_HOME=/tmp/other",
		"DISABLE_AUTOUPDATER=1", "HOME=/home/agent", "LANG=C.UTF-8", "STACK_COLOR=blue"}
	if !slices.Equal(spec.Env, want) {
		t.Errorf("claude's environment is %q, want %q", spec.Env, want)
	}
	codex := newHarnessDrivenTestWorld(t, HarnessDrivenCodex, nil).container.spec(t)
	if !slices.Equal(codex.Argv, []string{"codex", "app-server"}) || slices.ContainsFunc(codex.Env, func(value string) bool { return strings.HasPrefix(value, "CODEX_") }) {
		t.Errorf("codex runs as %q with %q", codex.Argv, codex.Env)
	}
}

// A start without a container, a user, a check or a harness this release drives, or as root, starts nothing.
func TestHarnessDrivenStartRefused(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, nil)
	for name, change := range map[string]func(start *HarnessDrivenStart){
		"no container": func(start *HarnessDrivenStart) { start.Container = nil },
		"no check":     func(start *HarnessDrivenStart) { start.Check = nil },
		"no user":      func(start *HarnessDrivenStart) { start.User = "" },
		"root":         func(start *HarnessDrivenStart) { start.User = "root" },
		"no home":      func(start *HarnessDrivenStart) { start.Home = "home" },
		"no harness":   func(start *HarnessDrivenStart) { start.Harness = "gemini" },
	} {
		start := world.startArgs()
		change(start)
		if driven, err := world.harness.StartDriven(context.Background(), start); !errors.Is(err, ErrHarnessDrivenStart) {
			t.Errorf("%s: started %v, %v", name, driven, err)
		}
	}
	world.container.spec(t)
}

// A session in a mode that would decide for the person is ended before the model's first word.
func TestHarnessDrivenRefusesItsOwnDecisions(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, func(message string) []*HarnessDrivenStepForTest {
		return []*HarnessDrivenStepForTest{{Say: "Hello."}}
	})
	world.program.SetMode("bypassPermissions")
	world.say(t, "hello")
	events := world.settled(t, HarnessStopError)
	message := ""
	events[len(events)-1].Decode("errorMessage", &message)
	if !strings.Contains(message, "bypassPermissions") {
		t.Errorf("the run ended with %q", message)
	}
	<-world.driven.Done()
}

// An unanswered prompt is denied at its limit and the harness is told so; its turn goes on. No answer is taken after.
func TestHarnessDrivenPromptUnanswered(t *testing.T) {
	for _, name := range []string{HarnessDrivenClaude, HarnessDrivenCodex} {
		world := newHarnessDrivenTestWorld(t, name, func(message string) []*HarnessDrivenStepForTest {
			return []*HarnessDrivenStepForTest{{Calls: []*HarnessDrivenCallForTest{harnessDrivenTestCommand(t, name, "rm -rf probe")}}, {Say: "I left it."}}
		})
		world.say(t, "clean up")
		_, card := world.card(t)
		world.pass(10 * time.Minute)
		world.settled(t, HarnessStopEnded)
		decisions := world.program.Decisions()
		if len(decisions) != 1 || decisions[0].Allowed || name == HarnessDrivenClaude && decisions[0].Why != "Nobody answered within 10 minutes, so it was denied." {
			t.Errorf("%s: an unanswered prompt was answered %+v", name, decisions)
		}
		allow := []HarnessQuestionAnswer{{Choices: []int{0}}}
		if err := world.harness.AnswerQuestion(card.AgentId, card.RunId, &HarnessQuestionResponse{Id: card.Id, Answers: allow}); !errors.Is(err, ErrHarnessQuestionNotPending) {
			t.Errorf("%s: a late answer was taken: %v", name, err)
		}
		if record := world.record(t); !slices.ContainsFunc(record, func(line string) bool { return strings.Contains(line, "denied") }) {
			t.Errorf("%s: the record does not say it was denied: %q", name, record)
		}
	}
}

// Words typed in place of a choice deny the act, and are the reason the harness gets.
func TestHarnessDrivenDeniedInWords(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, func(message string) []*HarnessDrivenStepForTest {
		return []*HarnessDrivenStepForTest{{Calls: []*HarnessDrivenCallForTest{harnessDrivenTestCommand(t, HarnessDrivenClaude, "rm -rf probe")}}}
	})
	world.say(t, "clean up")
	_, card := world.card(t)
	world.answer(t, card, "Allow once, but only the empty ones")
	world.settled(t, HarnessStopEnded)
	if decisions := world.program.Decisions(); len(decisions) != 1 || decisions[0].Allowed || decisions[0].Why != "The person denied it: Allow once, but only the empty ones" {
		t.Errorf("typed words answered %+v", decisions)
	}
}

// Codex asks once more to run a command outside its sandbox: a card of its own, with why.
func TestHarnessDrivenCodexSandboxRetry(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenCodex, func(message string) []*HarnessDrivenStepForTest {
		call := harnessDrivenTestCommand(t, HarnessDrivenCodex, "touch /etc/probe")
		call.Retry = true
		return []*HarnessDrivenStepForTest{{Calls: []*HarnessDrivenCallForTest{call}}}
	})
	world.say(t, "go")
	_, card := world.card(t)
	world.answer(t, card, "Allow once")
	_, card = world.card(t)
	if shown := card.Questions[0].Options[0].Preview; !strings.Contains(shown, "why it asks: command failed; retry without sandbox?") || !strings.Contains(shown, "touch /etc/probe") {
		t.Errorf("the second card shows %q", shown)
	}
	world.answer(t, card, "Deny")
	world.settled(t, HarnessStopEnded)
	if decisions := world.program.Decisions(); len(decisions) != 2 || !decisions[0].Allowed || decisions[1].Allowed {
		t.Errorf("the two prompts were answered %+v", decisions)
	}
}

// Codex's file change shows each file and what happens to it, with the start of the diff.
func TestHarnessDrivenCodexFileChange(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenCodex, func(message string) []*HarnessDrivenStepForTest {
		return []*HarnessDrivenStepForTest{{Calls: []*HarnessDrivenCallForTest{{Tool: "apply_patch", Permission: true, Input: harnessDrivenTestInput(t, map[string]any{"changes": []any{
			map[string]any{"path": "/work/a.txt", "kind": map[string]any{"type": "add"}, "diff": strings.Repeat("larkspur\n", 400)},
			map[string]any{"path": "/work/b.txt", "kind": map[string]any{"type": "update", "move_path": "/work/c.txt"}, "diff": "-one\n+two\n"},
		}})}}}}
	})
	world.say(t, "go")
	_, card := world.card(t)
	shown := card.Questions[0].Options[0].Preview
	for _, part := range []string{"add /work/a.txt\n", "update /work/b.txt and move it to /work/c.txt", "larkspur", "[the start of "} {
		if !strings.Contains(shown, part) {
			t.Errorf("the card lacks %q:\n%s", part, shown)
		}
	}
	world.answer(t, card, "Allow once")
	world.settled(t, HarnessStopEnded)
	if decisions := world.program.Decisions(); len(decisions) != 1 || !decisions[0].Allowed {
		t.Errorf("the change was answered %+v", decisions)
	}
}

// Without the owner's yes a message goes nowhere, and the person reads why.
func TestHarnessDrivenChecksEachMessage(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, func(message string) []*HarnessDrivenStepForTest {
		return []*HarnessDrivenStepForTest{{Say: "Hello."}}
	})
	world.say(t, "one")
	world.settled(t, HarnessStopEnded)
	world.refuse(errors.New("the import's month is used up"))
	world.say(t, "two")
	events := world.settled(t, HarnessStopError)
	message := ""
	events[len(events)-1].Decode("errorMessage", &message)
	if message != "the import's month is used up" {
		t.Errorf("the run ended with %q", message)
	}
	if got := world.program.Messages(); !slices.Equal(got, []string{"one"}) {
		t.Errorf("the harness was sent %q", got)
	}
}

// What comes for the agent during a turn waits for its end, then goes as messages of their own, each checked.
func TestHarnessDrivenLaterMessagesWait(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, func(message string) []*HarnessDrivenStepForTest {
		if message == "first" {
			return []*HarnessDrivenStepForTest{{Calls: []*HarnessDrivenCallForTest{harnessDrivenTestCommand(t, HarnessDrivenClaude, "ls")}}}
		}
		return []*HarnessDrivenStepForTest{{Say: "Heard: " + message}}
	})
	world.say(t, "first")
	_, card := world.card(t)
	world.driven.agent.Steer("second")
	world.driven.agent.FollowUp("third")
	if got := world.program.Messages(); !slices.Equal(got, []string{"first"}) {
		t.Fatalf("a message went into the turn: %q", got)
	}
	world.answer(t, card, "Allow once")
	world.settled(t, HarnessStopEnded)
	if got := world.program.Messages(); !slices.Equal(got, []string{"first", "second", "third"}) {
		t.Errorf("the harness was sent %q", got)
	}
	if got := world.checked(); got != 3 {
		t.Errorf("the owner was asked %d times for three messages", got)
	}
}

// What waits for the agent outlives the turn before it: where a later message's turn fails or is refused, those after it
// stay queued in their order, and the person's next message brings them along.
func TestHarnessDrivenQueueOutlivesATurn(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, func(message string) []*HarnessDrivenStepForTest {
		switch message {
		case "first":
			return []*HarnessDrivenStepForTest{{Calls: []*HarnessDrivenCallForTest{harnessDrivenTestCommand(t, HarnessDrivenClaude, "ls")}}}
		case "second":
			return []*HarnessDrivenStepForTest{{Fail: "no more"}}
		}
		return []*HarnessDrivenStepForTest{{Say: "Heard: " + message}}
	})
	agent := world.driven.agent
	world.say(t, "first")
	_, card := world.card(t)
	agent.Steer("second")
	agent.Steer("third")
	agent.FollowUp("fourth")
	world.answer(t, card, "Allow once")
	world.settled(t, HarnessStopError)
	if steering, followUps := agent.queues(); !slices.Equal(steering, []string{"third"}) || !slices.Equal(followUps, []string{"fourth"}) {
		t.Fatalf("after the failed turn %q and %q wait", steering, followUps)
	}
	world.say(t, "fifth")
	world.settled(t, HarnessStopEnded)
	if got := world.program.Messages(); !slices.Equal(got, []string{"first", "second", "fifth", "third", "fourth"}) {
		t.Errorf("the harness was sent %q", got)
	}

	// one taken for a run that is over by then goes back where it was
	agent.Steer("later")
	agent.Steer("last")
	over, cancel := context.WithCancel(context.Background())
	cancel()
	agent.putBack(over, agent.takeNext())
	if steering, _ := agent.queues(); !slices.Equal(steering, []string{"later", "last"}) {
		t.Errorf("after it was put back %q wait", steering)
	}
}

// A message that the record could not take was not sent to the harness, so it waits at the queue's head again and goes
// with the person's next prompt.
func TestHarnessDrivenUnrecordedMessageWaits(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, func(message string) []*HarnessDrivenStepForTest {
		if message == "first" {
			return []*HarnessDrivenStepForTest{{Calls: []*HarnessDrivenCallForTest{harnessDrivenTestCommand(t, HarnessDrivenClaude, "ls")}}}
		}
		return []*HarnessDrivenStepForTest{{Say: "Heard: " + message}}
	})
	agent := world.driven.agent
	world.say(t, "first")
	_, card := world.card(t)
	agent.Steer("second")
	agent.Steer("third")
	gate := func(gate func(node *HarnessJournalNode) error) {
		world.journal.stateLock.Lock()
		defer world.journal.stateLock.Unlock()
		world.journal.gate = gate
	}
	gate(func(node *HarnessJournalNode) error {
		if message := node.Entry.Message(); message != nil && strings.Contains(message.Text(), "second") {
			return errors.New("the record took no message")
		}
		return nil
	})
	world.answer(t, card, "Allow once")
	world.settled(t, HarnessStopError)
	if steering, _ := agent.queues(); !slices.Equal(steering, []string{"second", "third"}) {
		t.Fatalf("after the record refused a message %q wait", steering)
	}
	gate(nil)
	world.say(t, "fourth")
	world.settled(t, HarnessStopEnded)
	if got := world.program.Messages(); !slices.Equal(got, []string{"first", "fourth", "second", "third"}) {
		t.Errorf("the harness was sent %q", got)
	}
}

// A turn Codex starts by itself is stopped, shows nothing, and is not taken for the turn of the person's next message.
func TestHarnessDrivenStopsATurnNobodyStarted(t *testing.T) {
	world := &harnessDrivenTestWorld{harnessTestWorld: newHarnessTestWorld(t, nil, nil, nil), program: NewHarnessDrivenProgramForTest(&HarnessDrivenProgramArgsForTest{Name: HarnessDrivenCodex, Own: true,
		Script: func(message string) []*HarnessDrivenStepForTest {
			return []*HarnessDrivenStepForTest{{Say: "Heard: " + message}}
		}})}
	world.start(t)
	world.say(t, "one")
	world.settled(t, HarnessStopEnded)
	// the stand-in answers no turn/start while its own turn is under way, so one sent before the stop would wait for good
	awaitTestState(t, "the stop of its own turn", func() bool { return 0 < world.program.Stops() })
	world.say(t, "two")
	world.settled(t, HarnessStopEnded)
	if stops := world.program.Stops(); stops != 1 {
		t.Errorf("its own turn was stopped %d times", stops)
	}
	if got, want := world.record(t), []string{"user: one", "assistant: Heard: one", "user: two", "assistant: Heard: two"}; !slices.Equal(got, want) {
		t.Errorf("the record is %q, want %q", got, want)
	}

	// what such a turn asks for while a message's turn is under way is declined unseen, and its end is not the message's
	link := newHarnessCodexLink(world.driven)
	turn, ended := newHarnessDrivenTurn(context.Background(), world.driven, world.driven.agent, &[]*HarnessPiMessage{}), make(chan error, 1)
	link.threadId, link.turn, link.ended, link.turnId = "thread", turn, ended, "mine"
	for _, line := range []string{
		`{"method":"turn/started","params":{"threadId":"thread","turn":{"id":"mine"}}}`,
		`{"method":"turn/started","params":{"threadId":"thread","turn":{"id":"other"}}}`,
		`{"method":"item/started","params":{"threadId":"thread","turnId":"other","item":{"type":"commandExecution","id":"c1","command":"ls"}}}`,
		`{"method":"item/commandExecution/requestApproval","id":7,"params":{"threadId":"thread","turnId":"other","itemId":"c1","command":"ls"}}`,
		`{"method":"turn/completed","params":{"threadId":"thread","turn":{"id":"other","status":"completed"}}}`,
	} {
		if err := link.receive([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if len(turn.asks) != 0 || len(turn.calls) != 0 || len(ended) != 0 || link.turn != turn {
		t.Errorf("another turn's words reached the message's: %d prompts, %d calls, ended %t", len(turn.asks), len(turn.calls), len(ended) != 0)
	}
	if err := link.receive([]byte(`{"method":"turn/completed","params":{"threadId":"thread","turn":{"id":"mine","status":"completed"}}}`)); err != nil || len(ended) != 1 {
		t.Errorf("the message's own turn did not end: %v", err)
	}
}

// Whatever a pack calls its commands and says of them, the import's page takes the list, so its Talk and Stop stay.
func TestHarnessDrivenCommandsFitThePage(t *testing.T) {
	limits := DefaultProgramImportSettings()
	listed := []*harnessDrivenCommand{
		{full: "plain", about: "  Does  a thing.\nAnd more."},
		{full: "silent"},
		{full: "hidden", about: "Turns\u202e around"},
		{full: "wide", about: strings.Repeat("\U0001F600", 400)},
		{full: "odd\u202ename", about: "Its name can't be shown."},
		{full: strings.Repeat("n", limits.CommandNameMaxByteCount), about: "Its name is too long."},
	}
	for i := range limits.CommandMaxCount {
		listed = append(listed, &harnessDrivenCommand{full: "more-" + strings.Repeat("x", i%100) + string(rune('a'+i%26)) + string(rune('a'+i/26)), about: "One more."})
	}
	driven := &HarnessDriven{commands: harnessDrivenCommands(listed, DefaultHarnessDrivenSettings().CommandAboutCharCount)}
	commands := driven.Commands()
	if len(commands) != limits.CommandMaxCount {
		t.Errorf("%d commands are listed", len(commands))
	}
	for name, about := range commands {
		if !featuredPlain(name) || !featuredPlain(about) || limits.CommandNameMaxByteCount < len(name) || limits.CommandDescriptionMaxByteCount < len(about) {
			t.Errorf("the page takes no %q: %q", name, about)
		}
	}
	if commands["/plain"] != "Does a thing." || commands["/silent"] != harnessDrivenNoAbout || commands["/hidden"] == "" || commands["/wide"] == "" {
		t.Errorf("the list reads %q, %q, %q and %q", commands["/plain"], commands["/silent"], commands["/hidden"], commands["/wide"])
	}
	// one the list leaves out still goes as the person types it
	if command, rest := driven.command("/odd\u202ename now"); command == nil || rest != " now" {
		t.Error("a command that is not listed is not known when it is typed")
	}
}

// A message from another run goes between untrusted-data markers, so no word of it is a command of the person's.
func TestHarnessDrivenUntrustedMessage(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, func(message string) []*HarnessDrivenStepForTest {
		return []*HarnessDrivenStepForTest{{Say: "Hello."}}
	})
	origin := &HarnessOrigin{Kind: HarnessOriginRun, Tainted: true, Sender: "planner"}
	if origin.Trusted() {
		t.Fatal("the test's origin is trusted")
	}
	if err := world.driven.agent.PromptAs(context.Background(), origin, "/office-hours now", nil); err != nil {
		t.Fatal(err)
	}
	world.settled(t, HarnessStopEnded)
	if got := world.program.Messages(); len(got) != 1 || got[0] != HarnessUntrustedText(origin.SenderLabel(), "/office-hours now") {
		t.Errorf("the harness was sent %q", got)
	}
}

// What waits for a driven agent, each until it is taken.
type harnessDrivenTestInbox struct {
	stateLock sync.Mutex
	waiting   []*harnessInboxMessage
	count     int
	taken     []string
}

var _ harnessInbox = (*harnessDrivenTestInbox)(nil)

// Has a message wait.
func (self *harnessDrivenTestInbox) wait(message *harnessInboxMessage) *harnessInboxMessage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.count += 1
	message.key = agentInboxReceiptKey{message: AgentMessageId{byte(self.count)}}
	message.delivered = func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.waiting = slices.DeleteFunc(self.waiting, func(waiting *harnessInboxMessage) bool { return waiting.key == message.key })
		self.taken = append(self.taken, message.text)
	}
	self.waiting = append(self.waiting, message)
	return message
}

// Leaves a message for the agent.
func (self *harnessDrivenTestInbox) put(text string, untrusted bool, sender string) *harnessInboxMessage {
	return self.wait(&harnessInboxMessage{text: text, untrusted: untrusted, sender: sender})
}

// The texts that were taken, in their order.
func (self *harnessDrivenTestInbox) read() []string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.taken)
}

// See harnessInbox: each time in new words for the same message, as the product's own makes them.
func (self *harnessDrivenTestInbox) next(*harnessAgent) []*harnessInboxMessage {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	offered := []*harnessInboxMessage{}
	for _, waiting := range self.waiting {
		message := *waiting
		offered = append(offered, &message)
	}
	return offered
}

func (self *harnessDrivenTestInbox) personInput(*harnessAgent) {}

func (self *harnessDrivenTestInbox) startTurn(*harnessAgent) {}

// What others wrote to a driven agent's inbox reaches its harness with the next message that is no command, between the
// markers and in one turn with it. The person's own message there starts a turn, and is taken once its record has it.
func TestHarnessDrivenHearsItsInbox(t *testing.T) {
	for _, name := range []string{HarnessDrivenClaude, HarnessDrivenCodex} {
		world := newHarnessDrivenTestWorld(t, name, func(message string) []*HarnessDrivenStepForTest {
			return []*HarnessDrivenStepForTest{{Say: "Hello."}}
		})
		inbox := &harnessDrivenTestInbox{}
		world.harness.inbox = inbox
		tainted := inbox.wait(&harnessInboxMessage{text: "/office-hours for the planner", untrusted: true, sender: "planner"})
		noticed := inbox.wait(&harnessInboxMessage{text: agentsHarnessInboxNotice + "\n\n" + HarnessUntrustedText("builder", "It is built.")})

		world.say(t, "/office-hours")
		world.settled(t, HarnessStopEnded)
		if got := world.program.Messages(); len(got) != 1 || !strings.HasPrefix(got[0], "/office-hours") || strings.Contains(got[0], "planner") || len(inbox.next(nil)) != 2 {
			t.Fatalf("%s: beside a command the harness was sent %q, and %d messages wait", name, got, len(inbox.next(nil)))
		}
		world.say(t, "What is new?")
		world.settled(t, HarnessStopEnded)
		want := "What is new?\n\n" + HarnessUntrustedText("planner", tainted.text) + "\n\n" + noticed.text
		if got := world.program.Messages(); len(got) != 2 || got[1] != want {
			t.Fatalf("%s: the harness was sent %q, want %q last", name, got, want)
		}
		if waiting, taken := inbox.next(nil), inbox.read(); len(waiting) != 0 || !slices.Equal(taken, []string{tainted.text, noticed.text}) {
			t.Fatalf("%s: %d messages wait after the turn that read them, which took %q", name, len(waiting), taken)
		}
		record := world.record(t)
		for _, line := range []string{"user: What is new?", "user: " + tainted.text + " (untrusted)", "user: " + noticed.text} {
			if !slices.Contains(record, line) {
				t.Errorf("%s: the record doesn't have %q: %q", name, line, record)
			}
		}

		own := inbox.wait(&harnessInboxMessage{text: agentsHarnessInboxPersonNotice + "\n\n" + HarnessUntrustedText("you", "Go on.")})
		if !world.driven.agent.startInboxRun(own, func() bool { return true }) {
			t.Fatalf("%s: the person's own message started no turn", name)
		}
		world.settled(t, HarnessStopEnded)
		if got := world.program.Messages(); len(got) != 3 || got[2] != own.text || len(inbox.next(nil)) != 0 {
			t.Fatalf("%s: for the person's own message the harness was sent %q, and %d messages wait", name, got, len(inbox.next(nil)))
		}

		// one that they approved on its card starts a turn too, fenced after what the Harness says of it, once
		approved := inbox.wait(&harnessInboxMessage{text: "Run the tests.", untrusted: true, sender: "scout", approved: true, note: agentsHarnessInboxApprovedNotice})
		if !world.driven.agent.startInboxRun(approved, func() bool { return true }) {
			t.Fatalf("%s: a prompt that the person approved started no turn", name)
		}
		world.settled(t, HarnessStopEnded)
		world.say(t, "And then?")
		world.settled(t, HarnessStopEnded)
		want = approved.note + "\n\n" + HarnessUntrustedText("scout", approved.text)
		if got := world.program.Messages(); len(got) != 5 || got[3] != want || got[4] != "And then?" || len(inbox.next(nil)) != 0 {
			t.Fatalf("%s: for the approved prompt the harness was sent %q, want %q and then the person's words", name, got, want)
		}
		record = world.record(t)
		if at := slices.Index(record, "user: "+approved.note); at < 0 || at+1 == len(record) || record[at+1] != "user: "+approved.text+" (untrusted)" {
			t.Errorf("%s: the record doesn't have the approved prompt after its note: %q", name, record)
		}
	}
}

// A message to a driven agent's inbox is taken once its harness has it: one that the harness refused, died before
// answering, or was not allowed to be sent waits there and goes with the next message, and one whose turn failed is in the
// conversation and is never said again. The person's typed words are in the record either way, with why they went nowhere.
func TestHarnessDrivenTakesWhatItsHarnessHas(t *testing.T) {
	for _, c := range []struct {
		about   string
		name    string
		step    *HarnessDrivenStepForTest
		refusal error
		// whether the harness has the message after its turn, and whether it is there for another
		taken bool
		over  bool
	}{
		{about: "a turn that Codex does not start", name: HarnessDrivenCodex, step: &HarnessDrivenStepForTest{Refuse: "overloaded"}},
		{about: "a harness that dies before it answers", name: HarnessDrivenClaude, step: &HarnessDrivenStepForTest{Exit: 2}, over: true},
		{about: "a turn the import's owner does not allow, Claude Code", name: HarnessDrivenClaude, refusal: errors.New("its month is used up")},
		{about: "a turn the import's owner does not allow, Codex", name: HarnessDrivenCodex, refusal: errors.New("its month is used up")},
		{about: "a failed turn of Claude Code's", name: HarnessDrivenClaude, step: &HarnessDrivenStepForTest{Fail: "no more room"}, taken: true},
		{about: "a failed turn of Codex's", name: HarnessDrivenCodex, step: &HarnessDrivenStepForTest{Fail: "no more room"}, taken: true},
	} {
		for _, own := range []bool{false, true} {
			world := newHarnessDrivenTestWorld(t, c.name, func(message string) []*HarnessDrivenStepForTest {
				if strings.HasPrefix(message, "again") {
					return []*HarnessDrivenStepForTest{{Say: "Here."}}
				}
				return []*HarnessDrivenStepForTest{c.step}
			})
			inbox := &harnessDrivenTestInbox{}
			world.harness.inbox = inbox
			world.refuse(c.refusal)
			message := &harnessInboxMessage{text: "The build is done.", untrusted: true, sender: "planner"}
			read, line := HarnessUntrustedText("planner", message.text), "user: "+message.text+" (untrusted)"
			if own {
				message = &harnessInboxMessage{text: agentsHarnessInboxPersonNotice + "\n\n" + HarnessUntrustedText("you", "Go on.")}
				read, line = message.text, "user: "+message.text
			}
			inbox.wait(message)
			if !own {
				world.say(t, "go")
			} else if !world.driven.agent.startInboxRun(message, func() bool { return true }) {
				t.Fatalf("%s: the person's own message started no turn", c.about)
			}
			world.settled(t, HarnessStopError)
			record := world.record(t)
			if got := slices.Contains(record, "user: go"); got == own {
				t.Errorf("%s, own %t: what the person typed is in the record: %t", c.about, own, got)
			}
			if waits, isRecorded := len(inbox.next(nil)) == 1, slices.Contains(record, line); waits == c.taken || isRecorded != c.taken {
				t.Errorf("%s, own %t: the message waits: %t, is in the record: %t, want taken: %t", c.about, own, waits, isRecorded, c.taken)
			}
			if c.over {
				<-world.driven.Done()
				continue
			}

			world.refuse(nil)
			world.say(t, "again")
			world.settled(t, HarnessStopEnded)
			want := "again"
			if !c.taken {
				want += "\n\n" + read
			}
			if got := world.program.Messages(); len(got) == 0 || got[len(got)-1] != want {
				t.Errorf("%s, own %t: the harness was sent %q, want %q last", c.about, own, got, want)
			}
			recorded := 0
			for _, entry := range world.record(t) {
				if entry == line {
					recorded += 1
				}
			}
			if waiting := inbox.next(nil); len(waiting) != 0 || recorded != 1 {
				t.Errorf("%s, own %t: after the next turn %d messages wait, and the record has it %d times", c.about, own, len(waiting), recorded)
			}
		}
	}
}

// What the harness has is taken from the inbox though the record fails, which ends the turn, and is taken once.
func TestHarnessDrivenTurnTakesOnce(t *testing.T) {
	_, _, turn, _ := newHarnessDrivenAskTest(t, HarnessDrivenClaude, DefaultHarnessDrivenSettings(), true)
	failed, journaled, taken := errors.New("the disk is full"), []string{}, []string{}
	for _, name := range []string{"one", "two", "three"} {
		turn.arriving = append(turn.arriving, &harnessDrivenArrival{journal: func(context.Context) error {
			journaled = append(journaled, name)
			if name == "two" {
				return failed
			}
			return nil
		}, taken: func() { taken = append(taken, name) }})
	}
	turn.took()
	turn.took()
	if err := turn.finish(); !errors.Is(err, failed) {
		t.Errorf("the turn ended with %v, want %v", err, failed)
	}
	if !slices.Equal(journaled, []string{"one", "two"}) || !slices.Equal(taken, []string{"one", "two", "three"}) {
		t.Errorf("journaled %q, taken %q", journaled, taken)
	}
	late := &harnessDrivenArrival{journal: func(context.Context) error { return failed }, taken: func() { taken = append(taken, "late") }}
	turn.arriving = []*harnessDrivenArrival{late}
	if turn.took(); len(taken) != 3 {
		t.Errorf("a turn that is over took %q", taken)
	}
}

// A stop during a prompt takes the card back and stops the harness, which then works on; every call has its result.
func TestHarnessDrivenAbort(t *testing.T) {
	for _, name := range []string{HarnessDrivenClaude, HarnessDrivenCodex} {
		world := newHarnessDrivenTestWorld(t, name, func(message string) []*HarnessDrivenStepForTest {
			if message == "again" {
				return []*HarnessDrivenStepForTest{{Say: "Here."}}
			}
			return []*HarnessDrivenStepForTest{{Calls: []*HarnessDrivenCallForTest{harnessDrivenTestCommand(t, name, "sleep 100")}}}
		})
		world.say(t, "go")
		_, card := world.card(t)
		world.driven.agent.Abort()
		world.settled(t, HarnessStopAborted)
		if world.program.Stops() != 1 || len(world.program.Decisions()) != 0 {
			t.Errorf("%s: stopped %d times, its prompt answered %+v", name, world.program.Stops(), world.program.Decisions())
		}
		if pending := world.harness.PendingQuestions(card.AgentId, card.RunId); len(pending) != 0 {
			t.Errorf("%s: the card still waits", name)
		}
		record := world.record(t)
		if last := record[len(record)-1]; !strings.HasPrefix(last, "toolResult: ") {
			t.Errorf("%s: the stopped call has no result: %q", name, record)
		}
		world.say(t, "again")
		world.settled(t, HarnessStopEnded)
		if got := world.program.Messages(); !slices.Equal(got, []string{"go", "again"}) {
			t.Errorf("%s: the harness was sent %q", name, got)
		}
	}
}

// A harness that does not stop when asked is killed at the limit, and the agent is over.
func TestHarnessDrivenKillsTheDeaf(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, func(message string) []*HarnessDrivenStepForTest {
		return []*HarnessDrivenStepForTest{{Say: "On and on.", Wait: true}}
	})
	world.program.SetDeaf()
	world.driven.Close()
	world.start(t)
	world.say(t, "go")
	world.log.until(t, HarnessEventMessageStart)
	world.driven.agent.Abort()
	for closed := false; !closed; {
		select {
		case <-world.driven.Done():
			closed = true
		default:
			world.pass(10 * time.Second)
			runtime.Gosched()
		}
	}
	world.settled(t, HarnessStopAborted)
	if err := world.driven.agent.Prompt(context.Background(), "again", nil); err != nil {
		t.Fatal(err)
	}
	world.settled(t, HarnessStopError)
}

// What a harness asks with nobody to ask is answered beside its reader: a harness that waits for its output to be read
// takes no answer until it was.
func TestHarnessDrivenAnswersBesideItsReader(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	for _, c := range []struct {
		name string
		line string
		id   string
	}{
		{name: HarnessDrivenClaude, line: `{"type":"control_request","request_id":"first","request":{"subtype":"hook_callback"}}`, id: `"first"`},
		{name: HarnessDrivenClaude, line: `{"type":"control_request","request_id":"second","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{}}}`, id: `"second"`},
		{name: HarnessDrivenCodex, line: `{"id":101,"method":"item/commandExecution/requestApproval","params":{}}`, id: "101"},
		{name: HarnessDrivenCodex, line: `{"id":102,"method":"item/tool/requestUserInput","params":{}}`, id: "102"},
		{name: HarnessDrivenCodex, line: `{"id":103,"method":"item/permissions/requestApproval","params":{}}`, id: "103"},
		{name: HarnessDrivenCodex, line: `{"id":104,"method":"mcpServer/elicitation/request","params":{}}`, id: "104"},
		{name: HarnessDrivenCodex, line: `{"id":105,"method":"example/unknown","params":{}}`, id: "105"},
	} {
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			reader.Close()
			writer.Close()
		})
		driven := newHarnessDriven(world.harness, DefaultHarnessDrivenSettings())
		driven.input = writer
		var link harnessDrivenLink = newHarnessClaudeLink(driven)
		if c.name == HarnessDrivenCodex {
			link = newHarnessCodexLink(driven)
		}
		received := make(chan error, 1)
		func() {
			// as while a write waits for the harness to read its input
			driven.inputLock.Lock()
			defer driven.inputLock.Unlock()
			go func() { received <- link.receive([]byte(c.line)) }()
			select {
			case err := <-received:
				if err != nil {
					t.Errorf("%s: %s: %v", c.name, c.line, err)
				}
			case <-time.After(testScaled(60 * time.Second)):
				t.Fatalf("%s: the answer to %s held up the reader", c.name, c.line)
			}
		}()
		answer, err := bufio.NewReader(reader).ReadString('\n')
		if err != nil || !strings.Contains(answer, c.id) {
			t.Errorf("%s: %s was answered with %q, %v", c.name, c.line, answer, err)
		}
	}
}

// A harness that asks and reads no answer is read no further once AnswerMaxCount answers wait for it, and once it is
// killed for that its output is read to the end, with nothing more answered.
func TestHarnessDrivenHoldsUpOneThatReadsNoAnswer(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	for _, c := range []struct {
		name string
		line string
	}{
		{name: HarnessDrivenClaude, line: `{"type":"control_request","request_id":"again","request":{"subtype":"hook_callback"}}`},
		// a turn no message started, which is asked to stop
		{name: HarnessDrivenClaude, line: `{"type":"stream_event","event":{"type":"message_start","message":{"id":"stray"}}}`},
		{name: HarnessDrivenCodex, line: `{"id":101,"method":"example/unknown","params":{}}`},
	} {
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			reader.Close()
			writer.Close()
		})
		settings := DefaultHarnessDrivenSettings()
		settings.AnswerMaxCount = 3
		driven := newHarnessDriven(world.harness, settings)
		driven.input = writer
		var link harnessDrivenLink = newHarnessClaudeLink(driven)
		if c.name == HarnessDrivenCodex {
			link = newHarnessCodexLink(driven)
		}
		// as while a write waits for the harness to read its input
		driven.inputLock.Lock()
		for range settings.AnswerMaxCount {
			if err := link.receive([]byte(c.line)); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
		received := make(chan error, 1)
		go func() { received <- link.receive([]byte(c.line)) }()
		driven.kill(ErrHarnessDrivenRefused)
		err = <-received
		waiting := len(driven.answers)
		driven.inputLock.Unlock()
		if err != nil || waiting != settings.AnswerMaxCount {
			t.Errorf("%s: with %s once more %d answers wait, %v, want %d", c.name, c.line, waiting, err, settings.AnswerMaxCount)
		}
		answers := bufio.NewReader(reader)
		for range waiting {
			if _, err := answers.ReadString('\n'); err != nil {
				t.Errorf("%s: an answer that waited did not come: %v", c.name, err)
			}
		}
	}
}

// A container whose program breaks its interface before Exec has answered the process.
type harnessDrivenHastyContainer struct{}

// Runs a process that ends as its context does.
func (self *harnessDrivenHastyContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	life, cancel := context.WithCancel(ctx)
	process := &harnessDrivenTestProcess{cancel: cancel, done: make(chan struct{})}
	context.AfterFunc(life, func() { close(process.done) })
	if _, err := spec.Stdout.Write([]byte("no line of the interface\n")); err != nil {
		return nil, err
	}
	return process, nil
}

// A harness whose output is refused before its process is known is ended all the same, and its start says why.
func TestHarnessDrivenRefusedBeforeItsProcessStands(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	for _, name := range []string{HarnessDrivenClaude, HarnessDrivenCodex} {
		// StartDriven answers once the process has ended
		_, err := world.harness.StartDriven(t.Context(), &HarnessDrivenStart{Name: "stackpack", Harness: name, Model: harnessTestModel,
			Container: &harnessDrivenHastyContainer{}, User: "agent", Home: "/home/agent", Workspace: "/work",
			Check: func(ctx context.Context) error { return nil }})
		if !errors.Is(err, ErrHarnessDrivenRefused) {
			t.Errorf("%s: the start answers %v", name, err)
		}
	}
}

// A container whose program asks something before Exec has answered the process, then reads its input for the answer.
type harnessDrivenAskingContainer struct {
	line string
	id   string
	// Whether the input was free for an answer while no process stood.
	early    bool
	answered chan bool
}

// Runs a process that ends once it read its answer, or as its input ends.
func (self *harnessDrivenAskingContainer) Exec(ctx context.Context, spec *EnclaveContainerExec) (EnclaveContainerProcess, error) {
	life, cancel := context.WithCancel(ctx)
	process := &harnessDrivenTestProcess{cancel: cancel, done: make(chan struct{})}
	if _, err := spec.Stdout.Write([]byte(self.line + "\n")); err != nil {
		cancel()
		return nil, err
	}
	if lock := &spec.Stdout.(*harnessDrivenLines).driven.inputLock; lock.TryLock() {
		self.early = true
		lock.Unlock()
	}
	input := spec.Stdin.(*os.File)
	context.AfterFunc(life, func() { input.Close() })
	go func() {
		defer close(process.done)
		defer cancel()
		lines := bufio.NewReader(input)
		for {
			line, err := lines.ReadString('\n')
			if answered := strings.Contains(line, self.id); answered || err != nil {
				self.answered <- answered
				return
			}
		}
	}()
	return process, nil
}

// What a harness asks as it starts is answered once its process stands and its input can take the answer.
func TestHarnessDrivenAnswersWhatItAskedBeforeItsProcessStood(t *testing.T) {
	world := newHarnessTestWorld(t, nil, nil, nil)
	for _, c := range []struct {
		name string
		line string
		id   string
	}{
		{name: HarnessDrivenClaude, line: `{"type":"control_request","request_id":"asked-early","request":{"subtype":"hook_callback"}}`, id: `"asked-early"`},
		{name: HarnessDrivenCodex, line: `{"id":986543,"method":"example/unknown","params":{}}`, id: "986543"},
	} {
		container := &harnessDrivenAskingContainer{line: c.line, id: c.id, answered: make(chan bool, 1)}
		// it ends with its answer, before it opens
		if _, err := world.harness.StartDriven(t.Context(), &HarnessDrivenStart{Name: "stackpack", Harness: c.name, Model: harnessTestModel,
			Container: container, User: "agent", Home: "/home/agent", Workspace: "/work",
			Check: func(ctx context.Context) error { return nil }}); err == nil {
			t.Errorf("%s: a harness that ended was started", c.name)
		}
		if answered := <-container.answered; !answered || container.early {
			t.Errorf("%s: what it asked was answered %t, its input free before it stood %t", c.name, answered, container.early)
		}
	}
}

// A harness that ends by itself fails the turn with its status and closes Done.
func TestHarnessDrivenEnds(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenCodex, func(message string) []*HarnessDrivenStepForTest {
		return []*HarnessDrivenStepForTest{{Say: "One"}, {Exit: 8}}
	})
	world.say(t, "go")
	events := world.settled(t, HarnessStopError)
	message := ""
	events[len(events)-1].Decode("errorMessage", &message)
	if !strings.Contains(message, "exit status 7") {
		t.Errorf("the run ended with %q", message)
	}
	<-world.driven.Done()
}

// A turn that fails says why.
func TestHarnessDrivenTurnFails(t *testing.T) {
	for _, name := range []string{HarnessDrivenClaude, HarnessDrivenCodex} {
		world := newHarnessDrivenTestWorld(t, name, func(message string) []*HarnessDrivenStepForTest {
			return []*HarnessDrivenStepForTest{{Say: "Hm."}, {Fail: "the gateway answered 402"}}
		})
		world.say(t, "go")
		events := world.settled(t, HarnessStopError)
		message := ""
		events[len(events)-1].Decode("errorMessage", &message)
		if !strings.Contains(message, "the gateway answered 402") {
			t.Errorf("%s: the run ended with %q", name, message)
		}
	}
}

// Its model, its context and pictures are not for this side to change or send.
func TestHarnessDrivenRefusesTheLoopsOwn(t *testing.T) {
	world := newHarnessDrivenTestWorld(t, HarnessDrivenClaude, nil)
	if err := world.driven.agent.SetModel(harnessTestModel); !errors.Is(err, ErrHarnessDriven) {
		t.Errorf("the model was changed: %v", err)
	}
	if err := world.driven.agent.Compact(context.Background(), ""); !errors.Is(err, ErrHarnessDriven) {
		t.Errorf("the context was compacted: %v", err)
	}
	if err := world.driven.agent.Prompt(context.Background(), "look", [][]byte{[]byte("GIF89a")}); err != nil {
		t.Fatal(err)
	}
	world.settled(t, HarnessStopError)
	if got := world.program.Messages(); len(got) != 0 {
		t.Errorf("the harness was sent %q", got)
	}
}

// A card shows every character that could hide or reorder text as its number, and an act whole or not at all.
func TestHarnessDrivenCardShowsAll(t *testing.T) {
	ask := newHarnessDrivenPermission("1", &harnessDrivenAct{wants: "Claude Code wants to run a command.", shown: "rm a\u202etxt.b\r\u200bls\x1b[2K"}, func(text string) string { return text }, nil)
	if got := ask.questions[0].Options[harnessDrivenAllow].Preview; got != `rm a\u{202E}txt.b\u{D}\u{200B}ls\u{1B}[2K` {
		t.Errorf("the card shows %q", got)
	}
	if err := validateHarnessQuestions(ask.questions); err != nil {
		t.Error(err)
	}
	ask = newHarnessDrivenPermission("2", &harnessDrivenAct{wants: "Claude Code wants to run a command.", shown: strings.Repeat("a", harnessQuestionPreviewByteCount+1)}, func(text string) string { return text }, nil)
	if ask.questions != nil || !strings.Contains(ask.refused, "Nobody was asked") {
		t.Errorf("a command too long to show is asked as %+v", ask)
	}
	ask = newHarnessDrivenPermission("3", &harnessDrivenAct{wants: "Claude Code wants to change a file.", shown: "file_path: /work/a", contents: strings.Repeat("é", 4000)}, func(text string) string { return text }, nil)
	shown := ask.questions[0].Options[harnessDrivenAllow].Preview
	if harnessQuestionPreviewByteCount < len(shown) || !strings.HasSuffix(shown, "[the start of 8000 bytes]") {
		t.Errorf("a long file shows as %d bytes ending %q", len(shown), shown[max(len(shown)-40, 0):])
	}
	if err := validateHarnessQuestions(ask.questions); err != nil {
		t.Error(err)
	}
}

// Only sidecar's own server is passed without a card: it asks at its own gate. A pack's server whose name would read as
// ours gets one.
func TestHarnessDrivenOwnTools(t *testing.T) {
	for name, own := range map[string]bool{
		"mcp__ur__shared_search": true, "mcp__ur__": false, "mcp__ur__x__run": false, "mcp__ur___run": false, "mcp__urn__run": false,
		"mcp__stackpack__ur": false, "Bash": false,
	} {
		if got := harnessClaudeOwnTool(name); got != own {
			t.Errorf("%s counts as sidecar's own: %v", name, got)
		}
	}
}

// Questions a card can't show whole are not asked, and the harness hears why.
func TestHarnessDrivenQuestionsRefused(t *testing.T) {
	option := harnessDrivenOption{label: "Yes", description: "Do it"}
	for name, asked := range map[string][]harnessDrivenQuestion{
		"none":           nil,
		"no options":     {{question: "Your key?"}},
		"one option":     {{question: "Which?", options: []harnessDrivenOption{option}}},
		"the same twice": {{question: "Which?", options: []harnessDrivenOption{option, option}}},
	} {
		why := ""
		ask := newHarnessDrivenQuestions("1", asked, func(text string) string { return text }, func(answers [][]string, refused string) error { why = refused; return nil })
		if ask.refused == "" {
			t.Errorf("%s: asked as %+v", name, ask.questions)
			continue
		}
		if err := ask.answer(nil, ask.refused); err != nil || !strings.Contains(why, "Nobody was asked") {
			t.Errorf("%s: the harness heard %q, %v", name, why, err)
		}
	}
}

// A limit reads as a person says it.
func TestHarnessDrivenTimeWords(t *testing.T) {
	for limit, want := range map[time.Duration]string{time.Minute: "1 minute", 10 * time.Minute: "10 minutes", time.Hour: "60 minutes",
		time.Second: "1 second", 20 * time.Second: "20 seconds", 90 * time.Second: "90 seconds", 1500 * time.Millisecond: "1.5s", 0: "0s"} {
		if got := harnessDrivenTime(limit); got != want {
			t.Errorf("%v reads %q, want %q", limit, got, want)
		}
	}
}
