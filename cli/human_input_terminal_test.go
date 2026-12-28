package cli

import (
	"bytes"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A private question of an agent in a run that read outside content, with control bytes in the agent's name.
func testUrHumanQuestion(fields ...sidecar.HumanInputField) *sidecar.DaemonHumanRequest {
	return &sidecar.DaemonHumanRequest{AgentName: "build\x1b[2J helper", DeviceName: "dana-laptop", Request: sidecar.HumanInputRequest{
		RequestId: sidecar.NewId(), DeviceId: sidecar.NewId(), RunId: sidecar.NewId(), AgentId: sidecar.NewId(), Tainted: true, NotAfterMs: 4_102_444_800_000,
		Task: "publish the image", Call: "login --password ⟦ask:password:Registry⟧", Destination: sidecar.HumanDestination{Origin: "https://registry.example:443"},
		Fields: fields,
	}}
}

// ur secrets answer shows the whole request, reads each value hidden, and sends just what was typed with its use.
func TestUrSecretsAnswerSendsWhatWasTyped(t *testing.T) {
	const typed = "synthetic plum"
	password, code := sidecar.HumanInputField{Kind: "password", Label: "Registry"}, sidecar.HumanInputField{Kind: "code", Label: "Phone code"}
	saved := sidecar.HumanInputField{Label: "Deploy key", Saved: true}
	human := newTestUrHumans()
	socketPath := startTestUrDaemon(t, shortTestDirectory(t), human.register(t)).socketPath
	taken := func() ([]*sidecar.DaemonHumanSubmitParams, []sidecar.Id) {
		human.stateLock.Lock()
		defer human.stateLock.Unlock()
		submits, declines := human.submits, human.declines
		human.submits, human.declines = nil, nil
		return submits, declines
	}
	run := func(lines []string, args ...string) (int, string, string, string) {
		t.Helper()
		cli, out, errs := newTestUrCli(socketPath)
		tty := &testTty{lines: lines}
		cli.openTty = func() (urTty, error) { return tty, nil }
		code := cli.main(t.Context(), append([]string{"ur", "secrets", "answer"}, args...))
		return code, tty.written.String(), out.String(), errs.String()
	}
	if code, _, out, errs := run(nil); code != urExitOk || out != "No agent waits for private input.\n" {
		t.Errorf("nothing waits: %d %q %q", code, out, errs)
	}
	request := testUrHumanQuestion(password, code, saved)
	human.set("queue:2", request)
	// a value for the whole run isn't taken in one that read outside content
	exit, shown, out, errs := run([]string{typed, "maybe", "run", "save", "123 456", "y"})
	answers, declines := taken()
	if exit != urExitOk || len(answers) != 1 || len(declines) != 0 || !strings.HasSuffix(out, urHarnessHumanSubmitted+"\n") {
		t.Fatalf("%d %q %q, %d answers", exit, out, errs, len(answers))
	}
	answer := answers[0]
	if answer.Shown.RequestId != request.Request.RequestId || len(answer.Values) != 3 || string(answer.Values[0]) != typed ||
		string(answer.Values[1]) != "123 456" || len(answer.Values[2]) != 0 || strings.Join(answer.Uses, ",") != sidecar.HumanInputSave+",," {
		t.Errorf("it sent %d values with the uses %q", len(answer.Values), answer.Uses)
	}
	for _, want := range []string{"read outside content", "helper", "publish the image", "login --password", "https://registry.example:443", "Registry", "Phone code", "Deploy key"} {
		if !strings.Contains(shown, want) {
			t.Errorf("the terminal doesn't show %q: %q", want, shown)
		}
	}
	if strings.Contains(shown+out+errs, typed) || strings.Contains(shown, "\x1b") {
		t.Errorf("the terminal shows what was typed, or an agent's control bytes: %q", shown)
	}

	untainted := testUrHumanQuestion(password)
	untainted.Request.Tainted = false
	human.set("queue:3", untainted)
	if code, _, _, errs := run([]string{typed, "run"}); code != urExitOk {
		t.Errorf("for this run: %d %q", code, errs)
	} else if answers, _ := taken(); len(answers) != 1 || strings.Join(answers[0].Uses, ",") != sidecar.HumanInputUseRun {
		t.Errorf("for this run it sent %d answers", len(answers))
	}
	human.set("queue:4", request)

	// a blank answer and a no send nothing, and the request waits on
	sentNothing := func() bool {
		submits, declines := taken()
		return len(submits) == 0 && len(declines) == 0
	}
	for _, lines := range [][]string{{""}, {typed, "", "123 456", "n"}} {
		if code, _, out, errs := run(lines); code != urExitOk || !sentNothing() || !strings.Contains(out, "still waits") {
			t.Errorf("%d lines typed: %d %q %q", len(lines), code, out, errs)
		}
	}
	if code, _, _, errs := run([]string{"n"}, "--decline"); code != urExitOk || !sentNothing() {
		t.Errorf("no refusal after all: %d %q", code, errs)
	}
	if code, _, _, errs := run([]string{"y"}, "--decline"); code != urExitOk {
		t.Errorf("a refusal: %d %q", code, errs)
	} else if submits, declines := taken(); len(submits) != 0 || !slices.Equal(declines, []sidecar.Id{request.Request.RequestId}) {
		t.Errorf("a refusal sent %d answers and %d refusals", len(submits), len(declines))
	}
	for outcome, want := range map[string]string{
		sidecar.HumanInputClosed: "no longer waits", sidecar.HumanInputUnverified: "presence was not verified", sidecar.HumanInputAnswering: "another terminal",
	} {
		human.stateLock.Lock()
		human.outcome = outcome
		human.stateLock.Unlock()
		if code, _, _, errs := run([]string{typed, "once", "123 456", "y"}); code == urExitOk || !strings.Contains(errs, want) || strings.Contains(errs, typed) {
			t.Errorf("an answer that ended %s: %d %q", outcome, code, errs)
		}
	}
	taken()

	// over SSH the person isn't at the device that checks their presence
	cli, _, stderr := newTestUrCli(socketPath)
	getenv := cli.getenv
	cli.getenv = func(name string) string {
		if name == "SSH_CONNECTION" {
			return "192.0.2.1 50000 192.0.2.2 22"
		}
		return getenv(name)
	}
	if code := cli.main(t.Context(), []string{"ur", "secrets", "answer"}); code == urExitOk || !sentNothing() || !strings.Contains(stderr.String(), "dana-laptop") {
		t.Errorf("over SSH: %d %q", code, stderr)
	}
}

// In the console a question waits under Needs you and never opens by itself, since the person may be typing a prompt. The
// one that is open ends with its request, and what was typed is cleared.
func TestUrHarnessConsoleHumanWaitsUnderNeedsYou(t *testing.T) {
	const typed = "synthetic plum"
	request := testUrHumanQuestion(sidecar.HumanInputField{Kind: "code", Label: "Phone code"})
	human := newTestUrHumans()
	console := newTestUrHumanScreen(t, human)
	screen := console.screen
	console.send("my draft")
	screen.humanSnapshot(t.Context(), human.set("queue:2", request))
	console.show("[Needs you 1]", true)
	if screen.input.lifetime.private != nil || screen.input.frame.draft != "my draft" {
		t.Fatalf("a new question took the prompt: %q", screen.input.frame.draft)
	}
	open := func() {
		t.Helper()
		console.open()
		console.send("\r")
		if screen.input.lifetime.private == nil {
			t.Fatalf("Needs you opened no field: %q", screen.input.frame.hint)
		}
	}
	open()
	console.send(typed)
	held := screen.input.lifetime.private.values[0]
	console.show(typed, false)
	console.show("publish the image", true)
	screen.humanSnapshot(t.Context(), human.set("queue:3"))
	if screen.input.lifetime.private != nil || !bytes.Equal(held, make([]byte, len(held))) || screen.input.frame.needsYouCount != 0 || screen.input.frame.draft != "my draft" {
		t.Error("a question that is gone stays open, or keeps what was typed")
	}

	screen.humanSnapshot(t.Context(), human.set("queue:4", request))
	open()
	console.send(typed)
	console.show("Enter Submit", true)
	console.send("\r")
	screen.humanOutcome(<-screen.humanOutcomes)
	if submits, _ := human.sent(); len(submits) != 1 || string(submits[0].Values[0]) != typed || submits[0].Shown.RequestId != request.Request.RequestId {
		t.Errorf("Enter sent %d answers: %q", len(submits), screen.input.frame.hint)
	}
	_, changed := human.read()
	open()
	console.send("\x1b[B\r")
	<-changed
	if submits, declines := human.sent(); len(submits) != 1 || !slices.Equal(declines, []sidecar.Id{request.Request.RequestId}) {
		t.Errorf("Cancel sent %d answers and %d refusals: %q", len(submits), len(declines), screen.input.frame.hint)
	}
}
