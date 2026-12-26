package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The daemon's side of one attached terminal: its management view, and the views of the agent's session it opens.
type testUrAttachedFiles struct {
	t     *testing.T
	row   sidecar.HarnessManageAgent
	view  string
	held  string
	count int
	calls []string
	// Whether the host answers, and what the terminal is told of it.
	away         bool
	reconnecting bool
	// What a command and an answer to a dialog are answered with, nil for none.
	dropped error
}

func (self *testUrAttachedFiles) Call(_ context.Context, method string, params any, confirmed bool, result any) error {
	p, reply := params.(*sidecar.HarnessRemoteParams), result.(*sidecar.HarnessRemoteReply)
	if method != sidecar.HarnessDaemonMethodRemote || !confirmed || p.Network != "example" || p.Harness != "enclave:build1" {
		self.t.Errorf("the terminal called %s with %+v", method, p)
	}
	if p.Operation == "events" {
		reply.Reconnecting = self.reconnecting
		return nil
	}
	if self.away && p.Operation != "unmanage" {
		self.calls = append(self.calls, p.Operation+" failed")
		return sidecar.ErrHarnessRpcRefused
	}
	switch {
	case (p.Operation == "command" || p.Operation == "respond_ui") && self.dropped != nil:
		self.calls = append(self.calls, p.Operation+" failed")
		return self.dropped
	case p.Operation == "respond_ui" && p.View == self.view:
	case p.Operation == "manage" && p.View == self.view:
		reply.Agents = []sidecar.HarnessManageAgent{self.row}
	case p.Operation == "attach":
		var body struct{ Session string }
		if json.Unmarshal(p.Body, &body) != nil || body.Session != self.row.Run.String() || p.View != self.held {
			self.t.Errorf("the terminal attached with %+v", p)
		}
		if p.View == "" {
			self.count += 1
			self.held = sidecar.NewId().String()
		}
		reply.View, reply.Agent = self.held, self.row.Id.String()
	case p.Operation == "unmanage" && p.View == self.held && p.View != "":
		self.held = ""
	default:
		self.t.Errorf("the terminal asked for %s on %q", p.Operation, p.View)
	}
	self.calls = append(self.calls, p.Operation)
	return nil
}

// /open at an attached terminal shows the card of the agent's file at its host and opens it at Enter, over one link of
// the agent's own session. The question's answer is the question's, never the agent's next line, and a host that is
// away is told by the card.
func TestUrHarnessAttachOpensTheAgentsFile(t *testing.T) {
	cli, _, errOut := newTestUrCli("unreachable")
	daemon := &testUrAttachedFiles{t: t, view: sidecar.NewId().String(), row: sidecar.HarnessManageAgent{Id: sidecar.NewId(), Run: sidecar.NewId(), Name: "builder"}}
	asked := []string{}
	refused := errors.New("the editor stops here")
	edit := func(_ context.Context, method string, args *sidecar.FileEditorCall) (*sidecar.FileEditorAnswer, error) {
		asked = append(asked, strings.Join([]string{method, args.Host, args.Path, args.AgentId}, " "))
		if method != "files.card" {
			return nil, refused
		}
		return &sidecar.FileEditorAnswer{Card: &sidecar.FileCardResult{Cards: []*sidecar.FileCard{{Name: "report.txt", Path: args.Path, Location: args.Host}}}}, nil
	}
	// the run the terminal was told of when it chose the agent is no longer the agent's
	view := &urHarnessView{cli: cli, person: true, json: true, network: "example", agent: &sidecar.HarnessAgentReply{Agent: daemon.row.Id.String(), Run: sidecar.NewId().String()}}
	remote := &urHarnessAttach{view: view, name: "enclave:build1", client: daemon, handle: daemon.view, edit: edit}
	tty := &testUrHarnessTty{lines: make(chan string, 16)}
	for _, line := range []string{"/open", "/opener", "/open out/report.txt", "", "/open out/report.txt", "no", "/open ur://notes.example/plan.md", "", "/quit"} {
		tty.lines <- line
	}
	if err := remote.run(t.Context(), tty); err != nil {
		t.Fatal(err)
	}
	card, open := "files.card enclave:build1 out/report.txt ", "files.open enclave:build1 out/report.txt "
	if want := []string{card, open, card, "files.card  ur://notes.example/plan.md ", "files.open  ur://notes.example/plan.md "}; !slices.Equal(asked, want) {
		t.Errorf("the terminal asked the editor for %q, wanted %q", asked, want)
	}
	if want := []string{"manage", "attach", "attach"}; !slices.Equal(daemon.calls, want) || daemon.count != 1 {
		t.Errorf("the terminal held the session with %q and %d links, wanted %q and one", daemon.calls, daemon.count, want)
	}
	if said := errOut.String(); strings.Count(said, refused.Error()) != 2 || !strings.Contains(said, "Use /open <path or words>") || !strings.Contains(said, "Use /help") {
		t.Errorf("the terminal said %q", said)
	}

	// Its host away, the file is still asked for there, and the session that ended is let go.
	daemon.calls, daemon.away, asked = nil, true, nil
	tty.lines <- "/open out/report.txt"
	tty.lines <- ""
	tty.lines <- "/quit"
	if err := remote.run(t.Context(), tty); err != nil {
		t.Fatal(err)
	}
	if want := []string{"attach failed", "unmanage", "manage failed", "attach failed"}; !slices.Equal(daemon.calls, want) || !slices.Equal(asked, []string{card, open}) {
		t.Errorf("with its host away the terminal asked %q and the editor %q", daemon.calls, asked)
	}

	// The host is back: the terminal holds the session again by itself, and a save that waited goes on.
	daemon.calls, daemon.reconnecting = nil, true
	if err := remote.events(t.Context()); err != nil || len(daemon.calls) != 0 {
		t.Fatalf("while the terminal waits for its host it asked %q: %v", daemon.calls, err)
	}
	daemon.away, daemon.reconnecting = false, false
	if err := remote.events(t.Context()); err != nil {
		t.Fatal(err)
	}
	if want := []string{"manage", "attach"}; !slices.Equal(daemon.calls, want) || remote.files == "" || remote.files != daemon.held {
		t.Errorf("with its host back the terminal asked %q and holds %q", daemon.calls, remote.files)
	}
	remote.leaveFiles(t.Context())
	daemon.calls = nil
	if remote.leaveFiles(t.Context()); len(daemon.calls) != 0 {
		t.Errorf("a terminal that holds no session let %q go", daemon.calls)
	}
}

// The daemon's side of a terminal whose editor saves: it says when the terminal holds the agent's session.
type testUrAttachedSave struct {
	*testUrAttachedFiles
	attached chan struct{}
}

func (self *testUrAttachedSave) Call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	err := self.testUrAttachedFiles.Call(ctx, method, params, confirmed, result)
	if p := params.(*sidecar.HarnessRemoteParams); err == nil && p.Operation == "attach" && p.View == "" {
		close(self.attached)
	}
	return err
}

// A save in the editor waits for the agent's host. The terminal is the editor's meanwhile, and holds the agent's session
// again as soon as the host is back, so that the save goes on.
func TestUrHarnessAttachHoldsTheSessionAgainWhileTheEditorSaves(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()
	cli, _, _ := newTestUrCli("unreachable")
	daemon := &testUrAttachedSave{attached: make(chan struct{}), testUrAttachedFiles: &testUrAttachedFiles{t: t, view: sidecar.NewId().String(),
		row: sidecar.HarnessManageAgent{Id: sidecar.NewId(), Run: sidecar.NewId(), Name: "build"}}}
	view := &urHarnessView{cli: cli, person: true, json: true, network: "example",
		agent: &sidecar.HarnessAgentReply{Agent: daemon.row.Id.String(), Run: daemon.row.Run.String()}}
	remote := &urHarnessAttach{view: view, name: "enclave:build1", client: daemon, handle: daemon.view, filed: true, reconnecting: true}
	if err := remote.aside(ctx, func() error {
		select {
		case <-daemon.attached:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}); err != nil {
		t.Fatalf("the save went on with %v, and the terminal asked for %q", err, daemon.calls)
	}
	if remote.files == "" || remote.files != daemon.held {
		t.Fatalf("the terminal holds %q of the session %q", remote.files, daemon.held)
	}
}

// A line typed after the link to the agent's host ended, before a poll could say so, is told as not sent, and the
// terminal stays attached. A refusal still ends it.
func TestUrHarnessAttachKeepsALineItsHostCannotTake(t *testing.T) {
	cli, _, errOut := newTestUrCli("unreachable")
	daemon := &testUrAttachedFiles{t: t, view: sidecar.NewId().String(), row: sidecar.HarnessManageAgent{Id: sidecar.NewId(), Run: sidecar.NewId(), Name: "builder"}}
	view := &urHarnessView{cli: cli, person: true, json: true, network: "example", agent: &sidecar.HarnessAgentReply{Agent: daemon.row.Id.String(), Run: daemon.row.Run.String()}}
	remote := &urHarnessAttach{view: view, name: "enclave:build1", client: daemon, handle: daemon.view}
	for _, dropped := range []error{sidecar.ErrHarnessRemoteReconnecting, &sidecar.DaemonRpcError{Code: 1, Message: sidecar.ErrHarnessRemoteReconnecting.Error()}} {
		daemon.dropped, daemon.calls = dropped, nil
		errOut.Reset()
		tty := &testUrHarnessTty{lines: make(chan string, 2)}
		tty.lines <- "Go on."
		tty.lines <- "/quit"
		if err := remote.run(t.Context(), tty); err != nil || !slices.Equal(daemon.calls, []string{"command failed"}) || !strings.Contains(errOut.String(), urHarnessNotSent) || view.running {
			t.Errorf("a line its host could not take: %v after %q, and the terminal said %q", err, daemon.calls, errOut.String())
		}
	}
	daemon.dropped = sidecar.ErrHarnessRpcRefused
	tty := &testUrHarnessTty{lines: make(chan string, 1)}
	tty.lines <- "Go on."
	if err := remote.run(t.Context(), tty); !errors.Is(err, sidecar.ErrHarnessRpcRefused) {
		t.Errorf("a refused line: %v", err)
	}
}

// A question of the agent's outlives an answer that was not sent: it stands again, and the next line answers it. One its
// host no longer takes is said to be closed, and the terminal stays attached.
func TestUrHarnessAttachKeepsAnUnsentAnswersDialog(t *testing.T) {
	for _, c := range []struct {
		dropped error
		says    string
		shown   int
		waits   bool
	}{
		{dropped: sidecar.ErrHarnessRemoteReconnecting, says: urHarnessNotSent, shown: 2, waits: true},
		{dropped: &sidecar.DaemonRpcError{Code: 1, Message: sidecar.ErrHarnessRemoteReconnecting.Error()}, says: urHarnessNotSent, shown: 2, waits: true},
		{dropped: sidecar.ErrHarnessRpcRefused, says: urHarnessDialogClosed, shown: 1},
		{dropped: &sidecar.DaemonRpcError{Code: 1, Message: sidecar.ErrHarnessRpcRefused.Error()}, says: urHarnessDialogClosed, shown: 1},
	} {
		cli, _, _ := newTestUrCli("unreachable")
		out := &bytes.Buffer{}
		daemon := &testUrAttachedFiles{t: t, view: sidecar.NewId().String(), dropped: c.dropped}
		view := &urHarnessView{cli: cli, person: true, network: "example", agent: &sidecar.HarnessAgentReply{Agent: sidecar.NewId().String()},
			renderer: sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: out})}
		remote := &urHarnessAttach{view: view, name: "enclave:build1", client: daemon, handle: daemon.view}
		view.renderer.Render(t.Context(), sidecar.NewHarnessUiRequestEvent(&sidecar.HarnessUiRequest{Id: "failure", Method: sidecar.HarnessUiSelect,
			Title: "Remote model failure", Options: []string{sidecar.HarnessFailureRetry, sidecar.HarnessFailureLocal}}))
		tty := &testUrHarnessTty{lines: make(chan string, 2)}
		tty.lines <- "/answer 1"
		tty.lines <- "/quit"
		if err := remote.run(t.Context(), tty); err != nil || !slices.Equal(daemon.calls, []string{"respond_ui failed"}) {
			t.Errorf("%v: the terminal ended with %v after %q", c.dropped, err, daemon.calls)
		}
		if text := out.String(); !strings.Contains(text, c.says) || strings.Count(text, "? Remote model failure") != c.shown || (view.renderer.Dialog() != nil) != c.waits {
			t.Errorf("%v: the dialog waits %t after\n%s", c.dropped, view.renderer.Dialog() != nil, text)
		}
		if !c.waits {
			continue
		}
		daemon.dropped, daemon.calls = nil, nil
		if err := remote.line(t.Context(), "/answer 1"); err != nil || !slices.Equal(daemon.calls, []string{"respond_ui"}) || view.renderer.Dialog() != nil {
			t.Errorf("%v: once the host is back the answer went as %q: %v", c.dropped, daemon.calls, err)
		}
	}
}
