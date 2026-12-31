package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// Each test gets its own local daemon. No external session or permission
// relay participates.
func testUrRunOffer() map[string]any {
	return map[string]any{"id": "chosen", "device": "studio", "project": "source", "session": "one", "permission": "ask", "binary": "claude", "harness": "Claude Code", "model": "Opus 5.5", "effort": "max", "disclosure": map[string]any{"id": "harness:claude", "version": 4, "locale": "en", "revision": 3, "text": "Exposed\nPrivate"}}
}

// Selection and disclosure are independent decisions. The send binds only
// the reviewed offer id and task. The first terminal result ends the watch.
func TestUrRunSelection(t *testing.T) {
	id := strings.Repeat("a", 32)
	stand := &testUrModelsStand{replies: map[string][]any{
		"runs.offers": {[]any{testUrRunOffer()}},
		"runs.start":  {map[string]string{"run": id}},
		"runs.list":   {[]any{map[string]string{"id": id, "state": "finished", "result": "result\u001b text"}}},
	}}
	cli, out, _ := testUrModelsCli(t, stand, "yes", "yes")
	if code := cli.main(t.Context(), []string{"ur", "run", "--model", "opus 5.5", "--on", "studio", "--when-busy", "new", "--read-only", "the task"}); code != urExitOk {
		t.Fatal(code, out.stderr)
	}
	names, confirmed, data := stand.recorded()
	if !slices.Equal(names, []string{"runs.offers", "runs.start", "runs.list"}) || !slices.Equal(confirmed, []bool{false, true, false}) {
		t.Fatal(names, confirmed)
	}
	p := &sidecar.DaemonRunsParams{}
	start := &sidecar.DaemonRunStart{}
	if json.Unmarshal(data[1], p) != nil || json.Unmarshal(p.Request, start) != nil || start.Offer != "chosen" || start.Task != "the task" || !start.ReadOnly ||
		start.WhenBusy != "new_session" || start.Disclosure == nil || start.Disclosure.Version != 4 || start.Disclosure.Id != "harness:claude" || start.Model != "" {
		t.Fatal(string(data[1]))
	}
	if strings.Contains(out.stdout.String(), "\x1b") || !strings.Contains(out.stdout.String(), "result text") {
		t.Fatal(out.stdout)
	}
}

// Ambiguity lists choices without an effect. A pipe can neither consent
// to a disclosure nor choose among open sessions.
func TestUrRunNoTerminal(t *testing.T) {
	stand := &testUrModelsStand{replies: map[string][]any{"runs.offers": {[]any{testUrRunOffer(), testUrRunOffer()}, []any{testUrRunOffer()}}}}
	cli, out, _ := testUrModelsCli(t, stand)
	cli.stdin = strings.NewReader("1\nyes\nyes\n")
	args := []string{"ur", "run", "--model=opus", "task"}
	if cli.main(t.Context(), args) != urExitOk || !strings.Contains(out.stdout.String(), "studio") {
		t.Fatal(out.stderr, out.stdout)
	}
	if cli.main(t.Context(), args) == urExitOk || !strings.Contains(out.stderr.String(), "disclosure_required") {
		t.Fatal(out.stderr)
	}
	if names, _, _ := stand.recorded(); !slices.Equal(names, []string{"runs.offers", "runs.offers"}) {
		t.Fatal(names)
	}
}

// A permission needs the exact message, a current local prompt and the
// controlling terminal. A different device never gets an answer.
func TestUrRunPrompt(t *testing.T) {
	id, prompt := strings.Repeat("a", 32), strings.Repeat("b", 32)
	for _, test := range []struct {
		local, tty bool
		name       string
		success    bool
	}{
		{true, true, prompt, true}, {true, false, prompt, false}, {false, true, prompt, false}, {true, true, strings.Repeat("c", 32), false},
		{true, true, "BBBBBBBB-bbbb-bbbb-bbbb-bbbbbbbbbbbb", true}, {true, true, prompt[:8], false},
	} {
		card := map[string]any{"id": id, "state": "waiting", "prompt": map[string]any{"id": prompt, "text": "allow?", "local": test.local, "personal": true, "relayed": true, "deadline_ms": time.Now().Add(time.Minute).UnixMilli()}}
		stand := &testUrModelsStand{replies: map[string][]any{"runs.list": {[]any{card}}, "runs.answer": {true}}}
		var lines []string
		if test.tty {
			lines = []string{"yes"}
		}
		cli, out, _ := testUrModelsCli(t, stand, lines...)
		cli.stdin = strings.NewReader("yes\n")
		code := cli.main(t.Context(), []string{"ur", "run", "answer", id, test.name, "deny"})
		names, confirmed, params := stand.recorded()
		if (code == urExitOk) != test.success || slices.Contains(names, "runs.answer") != test.success {
			t.Fatal(test, code, names, out.stderr)
		}
		if test.success && (!confirmed[1] || !strings.Contains(string(params[1]), `"allow":false`) || !strings.Contains(string(params[1]), `"`+prompt+`"`)) {
			t.Fatal("wrong one-shot decision", string(params[1]))
		}
	}
}

// A follow-up and a withdrawal use different message shapes.
func TestUrRunSteerAndStop(t *testing.T) {
	id := strings.Repeat("a", 32)
	stand := &testUrModelsStand{replies: map[string][]any{"runs.steer": {true}, "runs.stop": {true}}}
	cli, out, _ := testUrModelsCli(t, stand, "yes", "yes")
	for _, args := range [][]string{{"ur", "run", "steer", id, "next", "--follow-up"}, {"ur", "run", "stop", id}} {
		if cli.main(t.Context(), args) != urExitOk {
			t.Fatal(args, out.stderr)
		}
	}
	names, _, params := stand.recorded()
	if !slices.Equal(names, []string{"runs.steer", "runs.stop"}) || !strings.Contains(string(params[0]), "follow_up") || strings.Contains(string(params[1]), "text") {
		t.Fatal(names)
	}
}

// A tool writes a run's id with dashes and a card without. An agent's start is answered in the tool's form, and the id
// that its answer names is taken by each command (DESIGN-COMPUTE §31.5).
func TestUrRunTakesAToolsId(t *testing.T) {
	id := strings.Repeat("ab", 16)
	written := sidecar.ToolIdTextOf(id)
	if written == id {
		t.Fatalf("a tool writes the id as %q", written)
	}
	card := map[string]string{"id": id, "state": "finished", "result": "the report"}
	stand := &testUrModelsStand{replies: map[string][]any{
		"runs.offers": {[]any{testUrRunOffer()}},
		"runs.start":  {map[string]string{"run": written}},
		"runs.list":   {[]any{card}, []any{card}},
		"runs.steer":  {true},
		"runs.stop":   {true},
	}}
	cli, out, tty := testUrModelsCli(t, stand, "yes", "yes", "yes", "yes")
	for _, args := range [][]string{
		{"ur", "run", "--model=opus 5.5", "the task"}, {"ur", "run", "show", strings.ToUpper(written)}, {"ur", "run", "steer", written, "next"}, {"ur", "run", "stop", written},
	} {
		if cli.main(t.Context(), args) != urExitOk {
			t.Fatalf("%q: %s", args, out.stderr)
		}
	}
	shown := out.stdout.String()
	if named, _, _ := strings.Cut(strings.TrimPrefix(shown, "run "), "\n"); named != written || strings.Count(shown, written+"  finished") != 2 ||
		strings.Contains(shown, id) || strings.Count(shown, "the report") != 2 {
		t.Fatalf("the run reads %q", shown)
	}
	if asked := tty.written.String(); !strings.Contains(asked, "Send steer to run "+written+"?") || !strings.Contains(asked, "Stop or withdraw run "+written+"?") ||
		strings.Contains(asked, id) {
		t.Fatalf("the questions read %q", asked)
	}
	names, _, params := stand.recorded()
	if !slices.Equal(names, []string{"runs.offers", "runs.start", "runs.list", "runs.list", "runs.steer", "runs.stop"}) {
		t.Fatal(names)
	}
	for _, sent := range params[4:] {
		if !strings.Contains(string(sent), `"run":"`+id+`"`) {
			t.Errorf("the daemon was sent %s", sent)
		}
	}
	if cli.main(t.Context(), []string{"ur", "run", "show", written[:8]}) == urExitOk {
		t.Error("the start of an id was taken for the whole")
	}
}

// The cards' JSON has the ids as the lines have them, with dashes (DESIGN-COMPUTE §31.5).
func TestUrRunListsIdsWithDashes(t *testing.T) {
	id, prompt := strings.Repeat("ab", 16), strings.Repeat("cd", 16)
	stand := &testUrModelsStand{replies: map[string][]any{"runs.list": {[]any{
		map[string]any{"id": id, "state": "waiting", "prompt": map[string]any{"id": prompt, "text": "allow?"}}, map[string]any{"id": id, "state": "finished"},
	}}}}
	cli, out, _ := testUrModelsCli(t, stand)
	if code := cli.main(t.Context(), []string{"ur", "run", "ls", "--json"}); code != urExitOk {
		t.Fatalf("exit %d: %s", code, out.stderr)
	}
	cards := []*sidecar.DaemonRunCard{}
	if err := json.Unmarshal([]byte(out.stdout.String()), &cards); err != nil || len(cards) != 2 || cards[0].Id != sidecar.ToolIdTextOf(id) ||
		cards[0].Prompt == nil || cards[0].Prompt.Id != sidecar.ToolIdTextOf(prompt) || cards[1].Id != cards[0].Id {
		t.Fatalf("the cards read %s, %v", out.stdout, err)
	}
}

// A run that waits for something nobody here can end says what (DESIGN-COMPUTE §34.5).
func TestUrRunSummaryNamesItsWait(t *testing.T) {
	card := &sidecar.DaemonRunCard{Id: "run-id", State: "sent", Device: "dana-laptop", Waits: "dana-laptop, which is away"}
	if text := urRunSummary(card); !strings.HasSuffix(text, "  waits for dana-laptop, which is away") {
		t.Fatalf("a request its device has not taken reads %q", text)
	}
}

// A prompt the harness can't relay names the device it waits at, and gives no
// id a person would answer from here in vain (BOT-6).
func TestUrRunPromptAtSession(t *testing.T) {
	card := &sidecar.DaemonRunCard{State: "waiting", Harness: "Codex", Device: "dana-laptop"}
	if err := json.Unmarshal([]byte(`{"prompt":{"id":"prompt-id","text":"shell\nmake","device":"dana-laptop","personal":true,"local":true,"relayed":false}}`), card); err != nil {
		t.Fatal(err)
	}
	if text := urRunSummary(card); !strings.Contains(text, "It waits for your answer at dana-laptop") || !strings.Contains(text, "make") || strings.Contains(text, "prompt-id") {
		t.Fatalf("an unrelayed prompt reads %q", text)
	}
	card.Prompt.Relayed = true
	if text := urRunSummary(card); !strings.Contains(text, "Prompt prompt-id") || strings.Contains(text, "waits for your answer") {
		t.Fatalf("a relayed prompt reads %q", text)
	}
	// the card's ids are in 32 digits, and the person reads both with their dashes (DESIGN-COMPUTE §31.5)
	card.Id, card.Prompt.Id = strings.Repeat("ab", 16), strings.Repeat("cd", 16)
	if text := urRunSummary(card); !strings.HasPrefix(text, sidecar.ToolIdTextOf(card.Id)+"  waiting") || !strings.Contains(text, "Prompt "+sidecar.ToolIdTextOf(card.Prompt.Id)) {
		t.Fatalf("a prompt's ids read %q", text)
	}
}
