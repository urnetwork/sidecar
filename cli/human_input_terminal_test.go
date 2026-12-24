package main

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"github.com/urnetwork/sidecar"
)

// A daemon at which an agent's private questions wait.
type testUrHuman struct {
	stateLock sync.Mutex
	version   uint64
	requests  []*sidecar.HumanInputRequest
	answers   []*sidecar.HumanInputAnswerParams
	changed   chan struct{}
	refuses   error
}

func (self *testUrHuman) set(requests ...*sidecar.HumanInputRequest) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.requests = requests
	self.version += 1
	close(self.changed)
	self.changed = make(chan struct{})
}

func (self *testUrHuman) taken() []*sidecar.HumanInputAnswerParams {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	taken := self.answers
	self.answers = nil
	return taken
}

func startTestUrHuman(t *testing.T, requests ...*sidecar.HumanInputRequest) (*testUrHuman, string) {
	self := &testUrHuman{changed: make(chan struct{})}
	self.set(requests...)
	started := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{{
			Name: sidecar.HumanInputMethodWaiting,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.HumanInputWaitingParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				for {
					self.stateLock.Lock()
					reply, changed := &sidecar.HumanInputWaiting{Version: self.version, Requests: self.requests}, self.changed
					self.stateLock.Unlock()
					if reply.Version != params.After {
						return reply, nil
					}
					select {
					case <-changed:
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				}
			},
		}, {
			Name: sidecar.HumanInputMethodAnswer, Confirm: true,
			Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				params := &sidecar.HumanInputAnswerParams{}
				if err := json.Unmarshal(call.Params, params); err != nil {
					return nil, err
				}
				self.stateLock.Lock()
				defer self.stateLock.Unlock()
				self.answers = append(self.answers, params)
				return struct{}{}, self.refuses
			},
		}} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	return self, started.socketPath
}

func testUrHumanRequest(fields ...sidecar.HumanInputField) *sidecar.HumanInputRequest {
	return &sidecar.HumanInputRequest{
		RequestId: sidecar.NewId(), RunId: sidecar.NewId(), AgentId: sidecar.NewId(), AgentName: "build\x1b[2J helper", Tainted: true,
		Task: "publish the image", Call: "login --password ⟦ask:password:Registry⟧", Destination: sidecar.HumanDestination{Origin: "https://registry.example:443"},
		Fields: fields,
	}
}

// ur secrets answer shows the whole request, reads each value hidden, and sends just what was typed with its use.
func TestUrSecretsAnswerSendsWhatWasTyped(t *testing.T) {
	const typed = "synthetic plum"
	password, code := sidecar.HumanInputField{Kind: "password", Label: "Registry"}, sidecar.HumanInputField{Kind: "code", Label: "Phone code"}
	saved := sidecar.HumanInputField{Label: "Deploy key", Saved: true}
	human, socketPath := startTestUrHuman(t)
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
	request := testUrHumanRequest(password, code, saved)
	human.set(request)
	exit, shown, out, errs := run([]string{typed, "maybe", "run", "123 456", "y"})
	answers := human.taken()
	if exit != urExitOk || len(answers) != 1 {
		t.Fatalf("%d %q %q, %d answers", exit, out, errs, len(answers))
	}
	answer := answers[0]
	if answer.RequestId != request.RequestId || answer.Decline || len(answer.Values) != 3 || string(answer.Values[0]) != typed ||
		string(answer.Values[1]) != "123 456" || len(answer.Values[2]) != 0 || strings.Join(answer.Uses, ",") != sidecar.HumanInputUseRun+",," {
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

	// a blank answer and a no send nothing, and the request waits on
	for _, lines := range [][]string{{""}, {typed, "", "123 456", "n"}} {
		if code, _, out, errs := run(lines); code != urExitOk || len(human.taken()) != 0 || !strings.Contains(out, "still waits") {
			t.Errorf("%d lines typed: %d %q %q", len(lines), code, out, errs)
		}
	}
	if code, _, _, errs := run([]string{"n"}, "--decline"); code != urExitOk || len(human.taken()) != 0 {
		t.Errorf("no refusal after all: %d %q", code, errs)
	}
	if code, _, _, errs := run([]string{"y"}, "--decline"); code != urExitOk {
		t.Errorf("a refusal: %d %q", code, errs)
	} else if answers := human.taken(); len(answers) != 1 || !answers[0].Decline || len(answers[0].Values) != 0 {
		t.Errorf("a refusal sent %d answers", len(answers))
	}
	human.refuses = sidecar.ErrHumanInputNotWaiting
	if code, _, _, errs := run([]string{typed, "once", "123 456", "y"}); code == urExitOk || !strings.Contains(errs, "no longer waits") || strings.Contains(errs, typed) {
		t.Errorf("a request that is gone: %d %q", code, errs)
	}
}

// In the console a question waits under Needs you and never opens by itself, since the person may be typing a prompt. The
// one that is open ends with its request, and what was typed is cleared.
func TestUrHarnessConsoleHumanWaitsUnderNeedsYou(t *testing.T) {
	const typed = "synthetic plum"
	request := testUrHumanRequest(sidecar.HumanInputField{Kind: "code", Label: "Phone code"})
	human, socketPath := startTestUrHuman(t, request)
	cli, _, _ := newTestUrCli(socketPath)
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, 4096)}
	renderer := sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Settings: sidecar.DefaultHarnessSettings(), Out: transcript})
	view := &urHarnessView{cli: cli, person: true, renderer: renderer, agent: &sidecar.HarnessAgentReply{Run: "run"}}
	screen := &urHarnessLiveScreen{view: view, settings: defaultUrHarnessConsoleSettings(), transcript: transcript}
	screen.input.privacy = &urHarnessConsolePrivacy{ctx: t.Context(), cli: cli}
	decoder := newUrHarnessConsoleDecoder(screen.settings.draftBytes)
	defer decoder.close()
	screen.input.lifetime = decoder.lifetime
	screen.refreshPills(t.Context())
	send := func(text string) {
		decoder.feed([]byte(text), func(event *urHarnessConsoleInputEvent) { screen.receive(t.Context(), event) })
	}
	size := urHarnessConsoleSize{columns: 100, rows: 30}
	feed := view.humanFeed(t.Context())
	send("my draft")
	screen.humanSnapshot(t.Context(), <-feed)
	if screen.input.lifetime.private != nil || screen.input.frame.draft != "my draft" || !strings.Contains(screen.layout(size).screen(), "[Needs you 1]") {
		t.Fatalf("a new question took the prompt: %q", screen.layout(size).screen())
	}
	open := func() {
		t.Helper()
		screen.open(t.Context(), urHarnessConsoleChoiceId{subject: urHarnessHumanSubject + request.RequestId.String(), choice: "Needs you"})
		if screen.input.lifetime.private == nil {
			t.Fatalf("Needs you opened no field: %q", screen.input.frame.hint)
		}
	}
	open()
	send(typed)
	held := screen.input.lifetime.private.values[0]
	if body := screen.layout(size).screen(); strings.Contains(body, typed) || !strings.Contains(body, "publish the image") {
		t.Errorf("the open question is drawn as %q", body)
	}
	human.set()
	screen.humanSnapshot(t.Context(), <-feed)
	if screen.input.lifetime.private != nil || !bytes.Equal(held, make([]byte, len(held))) || screen.input.frame.needsYouCount != 0 || screen.input.frame.draft != "my draft" {
		t.Error("a question that is gone stays open, or keeps what was typed")
	}

	human.set(request)
	screen.humanSnapshot(t.Context(), <-feed)
	open()
	send(typed)
	screen.layout(size).screen()
	send("\r")
	if answers := human.taken(); len(answers) != 1 || string(answers[0].Values[0]) != typed || answers[0].RequestId != request.RequestId {
		t.Errorf("Enter sent %d answers: %q", len(answers), screen.input.frame.hint)
	}
	open()
	send("\x1b[B\r")
	if answers := human.taken(); len(answers) != 1 || !answers[0].Decline {
		t.Errorf("Cancel sent %d answers: %q", len(answers), screen.input.frame.hint)
	}
}
