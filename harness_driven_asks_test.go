//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a driven harness asks without reading an answer, and how many of its prompts the person has at once
// (harness_driven_turn.go, harness_driven_codex.go).

import (
	"bufio"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

// A driven harness's link over a pipe this test reads, with the person's message under way where turns says so.
func newHarnessDrivenAskTest(t *testing.T, name string, settings *HarnessDrivenSettings, turns bool) (*HarnessDriven, harnessDrivenLink, *harnessDrivenTurn, *bufio.Reader) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		reader.Close()
		writer.Close()
	})
	// an answer that never comes fails the test
	if err := reader.SetReadDeadline(time.Now().Add(testScaled(60 * time.Second))); err != nil {
		t.Fatal(err)
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	driven := newHarnessDriven(world.harness, settings)
	driven.input = writer
	var turn *harnessDrivenTurn
	if turns {
		turn = newHarnessDrivenTurn(t.Context(), driven, world.agent(t, nil).(*harnessAgent), "", &[]*HarnessPiMessage{})
	}
	if name == HarnessDrivenCodex {
		link := newHarnessCodexLink(driven)
		link.turn, link.turnId = turn, "message"
		return driven, link, turn, bufio.NewReader(reader)
	}
	link := newHarnessClaudeLink(driven)
	link.turn = turn
	return driven, link, turn, bufio.NewReader(reader)
}

// Turns of Codex's own that are to be stopped, and prompts nobody is asked about, are answers that wait for the harness
// too: past AnswerMaxCount it is read no further, and once it is killed for that it is read to its end.
func TestHarnessDrivenHoldsUpUnreadRefusals(t *testing.T) {
	long := strings.Repeat("a", harnessQuestionPreviewByteCount+1)
	for _, c := range []struct {
		name    string
		harness string
		turns   bool
		line    string
		want    string
	}{
		{name: "a turn of its own", harness: HarnessDrivenCodex,
			line: `{"method":"turn/started","params":{"turn":{"id":"own-%d"}}}`, want: `"turn/interrupt"`},
		{name: "a command too long to show", harness: HarnessDrivenClaude, turns: true,
			line: `{"type":"control_request","request_id":"long-%d","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"` + long + `"}}}`,
			want: "Nobody was asked"},
	} {
		settings := DefaultHarnessDrivenSettings()
		settings.AnswerMaxCount = 3
		driven, link, turn, answers := newHarnessDrivenAskTest(t, c.harness, settings, c.turns)
		// as while a write waits for the harness to read its input
		driven.inputLock.Lock()
		for i := range settings.AnswerMaxCount {
			if err := link.receive(fmt.Appendf(nil, c.line, i)); err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
		}
		received := make(chan error, 1)
		go func() { received <- link.receive(fmt.Appendf(nil, c.line, settings.AnswerMaxCount)) }()
		driven.kill(ErrHarnessDrivenRefused)
		err := <-received
		waiting := len(driven.answers)
		driven.inputLock.Unlock()
		if err != nil || waiting != settings.AnswerMaxCount {
			t.Errorf("%s: %d answers wait, %v, want %d", c.name, waiting, err, settings.AnswerMaxCount)
		}
		for range waiting {
			if answer, err := answers.ReadString('\n'); err != nil || !strings.Contains(answer, c.want) {
				t.Errorf("%s: an answer that waited came as %q, %v", c.name, answer, err)
			}
		}
		if turn != nil {
			if err := turn.finish(); err != nil {
				t.Errorf("%s: the turn ended with %v", c.name, err)
			}
		}
	}
}

// Past PromptMaxCount prompts with the person a further one is denied, and the harness is told why.
func TestHarnessDrivenDeniesAPromptPastThoseThatWait(t *testing.T) {
	for _, c := range []struct {
		harness string
		line    string
		want    string
	}{
		{harness: HarnessDrivenClaude, line: `{"type":"control_request","request_id":"one-more","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"ls"}}}`,
			want: "Nobody was asked: 2 of its prompts wait for the person already."},
		{harness: HarnessDrivenCodex, line: `{"id":7,"method":"item/commandExecution/requestApproval","params":{"turnId":"message","command":"ls","cwd":"/work"}}`,
			want: `"decline"`},
	} {
		settings := DefaultHarnessDrivenSettings()
		settings.PromptMaxCount = 2
		driven, link, turn, answers := newHarnessDrivenAskTest(t, c.harness, settings, true)
		turn.askedCount = settings.PromptMaxCount
		if err := link.receive([]byte(c.line)); err != nil {
			t.Fatalf("%s: %v", c.harness, err)
		}
		if answer, err := answers.ReadString('\n'); err != nil || !strings.Contains(answer, c.want) {
			t.Errorf("%s: a prompt past those that wait was answered with %q, %v", c.harness, answer, err)
		}
		if driven.askCount != 0 || turn.askedCount != settings.PromptMaxCount {
			t.Errorf("%s: %d prompts were put to the person, and %d wait", c.harness, driven.askCount, turn.askedCount)
		}
		if err := turn.finish(); err != nil {
			t.Errorf("%s: the turn ended with %v", c.harness, err)
		}
	}
}

// A prompt's place is free before the harness hears its answer, so one that asks one at a time is asked about each.
func TestHarnessDrivenPromptsOneAfterAnother(t *testing.T) {
	for _, name := range []string{HarnessDrivenClaude, HarnessDrivenCodex} {
		calls := []*HarnessDrivenCallForTest{}
		for i := range 3 {
			calls = append(calls, harnessDrivenTestCommand(t, name, fmt.Sprintf("make part-%d", i)))
		}
		world := newHarnessDrivenTestWorld(t, name, func(message string) []*HarnessDrivenStepForTest {
			steps := []*HarnessDrivenStepForTest{}
			for _, call := range calls {
				steps = append(steps, &HarnessDrivenStepForTest{Calls: []*HarnessDrivenCallForTest{call}})
			}
			return append(steps, &HarnessDrivenStepForTest{Say: "All three are made."})
		})
		world.driven.settings.PromptMaxCount = 1
		world.say(t, "make them")
		for i := range calls {
			_, request := world.card(t)
			if shown := request.Questions[0].Options[harnessDrivenAllow].Preview; !strings.Contains(shown, fmt.Sprintf("make part-%d", i)) {
				t.Fatalf("%s: card %d shows %q", name, i, shown)
			}
			world.answer(t, request, "Allow once")
		}
		world.settled(t, HarnessStopEnded)
		decisions := world.program.Decisions()
		if len(decisions) != len(calls) {
			t.Errorf("%s: %d prompts were answered, want %d", name, len(decisions), len(calls))
		}
		for i, decision := range decisions {
			if !decision.Allowed {
				t.Errorf("%s: prompt %d was denied: %s", name, i, decision.Why)
			}
		}
	}
}
