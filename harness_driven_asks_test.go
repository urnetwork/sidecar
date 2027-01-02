//go:build !ios_extension && !sidecar_http && !js

package sidecar

// What a driven harness asks without reading an answer, and how many of its prompts the person has at once
// (harness_driven_turn.go, harness_driven_codex.go).

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"slices"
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
	limit := testScaled(60 * time.Second)
	if err := reader.SetReadDeadline(time.Now().Add(limit)); errors.Is(err, os.ErrNoDeadline) {
		// as on Windows: the read ends with its writer
		timer := time.AfterFunc(limit, func() { writer.Close() })
		t.Cleanup(func() { timer.Stop() })
	} else if err != nil {
		t.Fatal(err)
	}
	world := newHarnessTestWorld(t, nil, nil, nil)
	driven := newHarnessDriven(world.harness, settings)
	driven.input = writer
	var turn *harnessDrivenTurn
	if turns {
		turn = newHarnessDrivenTurn(t.Context(), driven, world.agent(t, nil).(*harnessAgent), &[]*HarnessPiMessage{})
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

// A turn Codex starts by itself between turn/start and its answer is not the message's either: its prompt is declined
// unseen, its words are not shown and its end is not the message's, while what the message's own turn said by then shows.
func TestHarnessDrivenTellsTurnsApartOnceItsMessageHasOne(t *testing.T) {
	const (
		mineStarted    = `{"method":"turn/started","params":{"threadId":"","turn":{"id":"mine"}}}`
		mineSays       = `{"method":"item/agentMessage/delta","params":{"threadId":"","turnId":"mine","itemId":"m1","delta":"Heard"}}`
		mineSaysMore   = `{"method":"item/agentMessage/delta","params":{"threadId":"","turnId":"mine","itemId":"m1","delta":" you."}}`
		mineCompleted  = `{"method":"turn/completed","params":{"threadId":"","turn":{"id":"mine","status":"completed"}}}`
		otherStarted   = `{"method":"turn/started","params":{"threadId":"","turn":{"id":"other"}}}`
		otherSays      = `{"method":"item/agentMessage/delta","params":{"threadId":"","turnId":"other","itemId":"m2","delta":"Nobody asked."}}`
		otherCalls     = `{"method":"item/started","params":{"threadId":"","turnId":"other","item":{"type":"commandExecution","id":"c1","command":"ls"}}}`
		otherAsks      = `{"id":7,"method":"item/commandExecution/requestApproval","params":{"threadId":"","turnId":"other","itemId":"c1","command":"ls","cwd":"/work"}}`
		otherCompleted = `{"method":"turn/completed","params":{"threadId":"","turn":{"id":"other","status":"completed"}}}`
		started        = `"result":{"turn":{"id":"mine"}}`
		refused        = `"error":{"message":"no turn now"}`
		declined       = `{"id":7,"result":{"decision":"decline"}}`
		stopped        = `"method":"turn/interrupt","params":{"threadId":"","turnId":"other"}`
	)
	for _, c := range []struct {
		name string
		// what Codex writes before its answer to turn/start, the answer, and what it writes then
		before []string
		answer string
		after  []string
		// what it is answered at once with the answer, what the message's turn shows, and how that ends
		answered []string
		says     string
		fails    string
	}{
		{name: "another turn's prompt", before: []string{otherStarted, otherSays, otherCalls, otherAsks}, answer: started,
			after: []string{mineStarted, mineSays, mineSaysMore, mineCompleted}, answered: []string{declined, stopped}, says: "Heard you."},
		{name: "another turn's end", before: []string{otherStarted, otherSays, otherCompleted}, answer: started,
			after: []string{mineStarted, mineSays, mineSaysMore, mineCompleted}, says: "Heard you."},
		{name: "both turns at once", before: []string{mineStarted, mineSays, otherStarted, otherSays, otherAsks}, answer: started,
			after: []string{mineSaysMore, mineCompleted}, answered: []string{declined, stopped}, says: "Heard you."},
		{name: "the whole of the message's turn", before: []string{otherStarted, otherCompleted, mineStarted, mineSays, mineSaysMore, mineCompleted}, answer: started,
			says: "Heard you."},
		{name: "a message that is refused", before: []string{otherStarted, otherSays, otherCalls, otherAsks}, answer: refused,
			answered: []string{declined, stopped}, fails: "no turn now"},
	} {
		driven, link, turn, answers := newHarnessDrivenAskTest(t, HarnessDrivenCodex, DefaultHarnessDrivenSettings(), true)
		receive := func(lines ...string) {
			t.Helper()
			for _, line := range lines {
				if err := link.receive([]byte(line)); err != nil {
					t.Fatalf("%s: %s: %v", c.name, line, err)
				}
			}
		}
		ended, err := link.begin("go", turn)
		if err != nil {
			t.Fatal(err)
		}
		if request, err := answers.ReadString('\n'); err != nil || !strings.Contains(request, `"id":1,"method":"turn/start"`) {
			t.Fatalf("%s: the message went as %q, %v", c.name, request, err)
		}
		// nothing is written until every answer that is due waits
		driven.inputLock.Lock()
		receive(c.before...)
		if len(turn.asks) != 0 || len(turn.calls) != 0 || turn.stream != nil || len(ended) != 0 || len(driven.answers) != 0 {
			t.Errorf("%s: before it was told apart it reached the message's turn: %d prompts, %d calls, text %t, ended %t, %d answers", c.name,
				len(turn.asks), len(turn.calls), turn.stream != nil, len(ended) != 0, len(driven.answers))
		}
		receive(`{"id":1,` + c.answer + `}`)
		waiting := len(driven.answers)
		driven.inputLock.Unlock()
		got := []string{}
		for range waiting {
			answer, err := answers.ReadString('\n')
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			got = append(got, answer)
		}
		if len(got) != len(c.answered) || slices.ContainsFunc(c.answered, func(want string) bool {
			return !slices.ContainsFunc(got, func(answer string) bool { return strings.Contains(answer, want) })
		}) {
			t.Errorf("%s: it was answered %q, want %q", c.name, got, c.answered)
		}
		if len(turn.asks) != 0 || len(turn.calls) != 0 {
			t.Errorf("%s: another turn reached the message's: %d prompts, %d calls", c.name, len(turn.asks), len(turn.calls))
		}
		receive(c.after...)
		select {
		case err := <-ended:
			if (err == nil) != (c.fails == "") || err != nil && !strings.Contains(err.Error(), c.fails) {
				t.Errorf("%s: the message's turn ended with %v, want %q", c.name, err, c.fails)
			}
		default:
			t.Errorf("%s: the message's turn did not end", c.name)
		}
		if err := turn.finish(); err != nil {
			t.Errorf("%s: the turn's record: %v", c.name, err)
		}
		says := ""
		for _, message := range *turn.newMessages {
			says += message.Text()
		}
		if says != c.says {
			t.Errorf("%s: the message's turn shows %q, want %q", c.name, says, c.says)
		}
	}
}

// A turn Claude Code starts by itself just before the person's message goes to it is not the message's: its words are not
// shown, its prompt is denied unseen and its end, whose result lists the model's messages it began, is not the message's.
// A result that does not list them is, so that no message waits for good.
func TestHarnessDrivenTellsAClaudeTurnBegunBeforeTheMessage(t *testing.T) {
	const (
		otherStarted = `{"type":"stream_event","event":{"type":"message_start","message":{"id":"msg_1"}},"parent_tool_use_id":null}`
		otherSays    = `{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Nobody asked."}},"parent_tool_use_id":null}`
		otherCalls   = `{"type":"assistant","message":{"id":"msg_1","content":[{"type":"tool_use","id":"toolu_1","name":"Bash","input":{"command":"ls"}}]},"parent_tool_use_id":null}`
		otherAsks    = `{"type":"control_request","request_id":"other","request":{"subtype":"can_use_tool","tool_name":"Bash","input":{"command":"ls"},"tool_use_id":"toolu_1"}}`
		otherStopped = `{"type":"result","subtype":"error_during_execution","is_error":true,"errors":["stopped"],"begun_message_ids":["msg_1"]}`
		mineStarted  = `{"type":"stream_event","event":{"type":"message_start","message":{"id":"msg_2"}},"parent_tool_use_id":null}`
		mineSays     = `{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Heard you."}},"parent_tool_use_id":null}`
		mineEnded    = `{"type":"result","subtype":"success","is_error":false,"result":"Heard you.","begun_message_ids":["msg_2"]}`
	)
	for _, c := range []struct {
		name string
		// what Claude Code writes once its own turn asked for a command
		after []string
	}{
		{name: "it ends before the message's turn", after: []string{otherStopped, mineStarted, mineSays, mineEnded}},
		{name: "its end never came", after: []string{mineEnded}},
	} {
		_, asked, turn, answers := newHarnessDrivenAskTest(t, HarnessDrivenClaude, DefaultHarnessDrivenSettings(), true)
		link := asked.(*harnessClaudeLink)
		link.turn = nil
		receive := func(lines ...string) {
			t.Helper()
			for _, line := range lines {
				if err := link.receive([]byte(line)); err != nil {
					t.Fatalf("%s: %s: %v", c.name, line, err)
				}
			}
		}
		answered := func(want string) {
			t.Helper()
			if answer, err := answers.ReadString('\n'); err != nil || !strings.Contains(answer, want) {
				t.Fatalf("%s: it was sent %q, %v, want %s", c.name, answer, err, want)
			}
		}
		receive(otherStarted)
		answered(`"subtype":"interrupt"`)
		ended, err := link.begin("go", turn)
		if err != nil {
			t.Fatal(err)
		}
		answered(`"type":"user"`)
		receive(otherSays, otherCalls, otherAsks)
		if len(turn.asks) != 0 || len(turn.calls) != 0 || turn.stream != nil {
			t.Fatalf("%s: another turn reached the message's: %d prompts, %d calls, text %t", c.name, len(turn.asks), len(turn.calls), turn.stream != nil)
		}
		answered("No message is being worked on")
		for _, line := range c.after {
			if len(ended) != 0 {
				t.Fatalf("%s: the message's turn ended before %s: %v", c.name, line, <-ended)
			}
			receive(line)
		}
		select {
		case err := <-ended:
			if err != nil {
				t.Errorf("%s: the message's turn ended with %v", c.name, err)
			}
		default:
			t.Errorf("%s: the message's turn did not end", c.name)
		}
		if err := turn.finish(); err != nil {
			t.Errorf("%s: the turn's record: %v", c.name, err)
		}
		says := ""
		for _, message := range *turn.newMessages {
			says += message.Text()
		}
		if says != "Heard you." {
			t.Errorf("%s: the message's turn shows %q", c.name, says)
		}
	}
}

// A prompt of the message's own turn that Codex took back before its answer to turn/start leaves no card with the person.
func TestHarnessDrivenPromptTakenBackBeforeItsTurnIsKnown(t *testing.T) {
	_, link, turn, _ := newHarnessDrivenAskTest(t, HarnessDrivenCodex, DefaultHarnessDrivenSettings(), true)
	if _, err := link.begin("go", turn); err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{
		`{"id":7,"method":"item/commandExecution/requestApproval","params":{"threadId":"","turnId":"mine","command":"ls","cwd":"/work"}}`,
		`{"method":"serverRequest/resolved","params":{"threadId":"","requestId":7}}`,
		`{"id":1,"result":{"turn":{"id":"mine"}}}`,
	} {
		if err := link.receive([]byte(line)); err != nil {
			t.Fatal(err)
		}
	}
	if len(turn.asks) != 1 {
		t.Errorf("%d prompts came to the message's turn, want the one", len(turn.asks))
	}
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		turn.asking.Wait()
	}()
	select {
	case <-gone:
	case <-time.After(testScaled(60 * time.Second)):
		t.Error("the card still waits for the person")
	}
	if err := turn.finish(); err != nil {
		t.Error(err)
	}
}

// What waits for Codex's answer to turn/start is bounded: past HeldMaxByteCount it is refused, as for a line too long.
func TestHarnessDrivenHoldsOnlySoMuchForATurnsId(t *testing.T) {
	line := `{"method":"item/agentMessage/delta","params":{"threadId":"","turnId":"other","itemId":"m1","delta":"On and on."}}`
	settings := DefaultHarnessDrivenSettings()
	settings.HeldMaxByteCount = 2 * len(line)
	_, link, turn, _ := newHarnessDrivenAskTest(t, HarnessDrivenCodex, settings, true)
	for _, answer := range []string{`{"id":1,"result":{"turn":{"id":"mine"}}}`, `{"id":2,"result":{"turn":{"id":"mine"}}}`} {
		if _, err := link.begin("go", turn); err != nil {
			t.Fatal(err)
		}
		// each answer frees what waited for it
		for _, line := range []string{line, line, answer, line} {
			if err := link.receive([]byte(line)); err != nil {
				t.Fatalf("%s: %v", line, err)
			}
		}
	}
	if _, err := link.begin("go", turn); err != nil {
		t.Fatal(err)
	}
	var err error
	for range 3 {
		if err != nil {
			t.Fatalf("it was refused before the bound: %v", err)
		}
		err = link.receive([]byte(line))
	}
	if err == nil {
		t.Error("more than HeldMaxByteCount waits")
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
