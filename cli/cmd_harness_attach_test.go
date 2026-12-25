package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// One authenticated local connection. Recording every operation also
// catches an attempted replay or daemon method fallback.
type testUrRemoteCalls struct {
	t       *testing.T
	agent   string
	handle  string
	calls   []string
	modes   []string
	refuses bool
}

// A malformed command cannot select another network or unconfirmed path.
func (self *testUrRemoteCalls) Call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	p := params.(*sidecar.HarnessRemoteParams)
	if method != sidecar.HarnessDaemonMethodRemote || !confirmed || p.Network != "example" || p.Harness != "enclave:studio" || p.View != self.handle {
		self.t.Fatalf("unexpected call: %s %+v", method, p)
	}
	self.calls = append(self.calls, p.Operation)
	if p.Operation == "command" {
		var command sidecar.HarnessRemoteCommand
		if json.Unmarshal(p.Body, &command) != nil || command.Agent != self.agent {
			self.t.Fatal("wrong agent")
		}
		self.modes = append(self.modes, command.Mode)
		if self.refuses {
			return sidecar.ErrHarnessAgentRunning
		}
	}
	if p.Operation == "events" {
		event := sidecar.NewHarnessAgentStartEvent()
		event.Agent, event.Enclave, event.Seq = self.agent, p.Harness, 1
		raw, err := event.Json()
		if err != nil {
			return err
		}
		result.(*sidecar.HarnessRemoteReply).Events = []json.RawMessage{raw}
	}
	return nil
}

// Confirmed commands address only the selected agent. A failed prompt
// cannot be silently transformed into a steer or sent a second time.
func TestUrHarnessRemoteTerminalSelection(t *testing.T) {
	cli, out, _ := newTestUrCli("unreachable")
	row := sidecar.HarnessManageAgent{Id: sidecar.NewId(), Run: sidecar.NewId(), Name: "editor"}
	other := sidecar.HarnessManageAgent{Id: sidecar.NewId(), Run: sidecar.NewId(), Name: "helper"}
	tty := &testUrHarnessTty{lines: make(chan string, 10)}
	tty.lines <- "wrong id"
	tty.lines <- row.Id.String()
	if _, err := urHarnessChooseRemote(tty, []sidecar.HarnessManageAgent{row, other}); err == nil {
		t.Fatal("accepted an unlisted agent")
	}
	chosen, err := urHarnessChooseRemote(tty, []sidecar.HarnessManageAgent{row, other})
	if err != nil || chosen.Id != row.Id {
		t.Fatal(err)
	}
	call := &testUrRemoteCalls{t: t, agent: row.Id.String(), handle: sidecar.NewId().String()}
	view := &urHarnessView{cli: cli, person: true, json: true, network: "example", agent: &sidecar.HarnessAgentReply{Agent: call.agent}}
	remote := &urHarnessAttach{view: view, name: "enclave:studio", client: call, handle: call.handle}
	for _, line := range []string{"/close", "/model local", "/read", "/work earlier", "/answer y", "hello", "/follow read", "/abort", "/quit"} {
		tty.lines <- line
	}
	close(tty.lines)
	if err := remote.run(t.Context(), tty); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), call.agent) || !slices.Equal(call.modes, []string{"steer", "follow_up", "abort"}) {
		t.Fatalf("%v %s", call.modes, out.String())
	}
	view.running = false
	call.refuses = true
	if !errors.Is(remote.line(t.Context(), "once"), sidecar.ErrHarnessAgentRunning) || !slices.Equal(call.modes, []string{"steer", "follow_up", "abort", "prompt"}) {
		t.Fatalf("replayed command %v", call.modes)
	}
}

// Both forms require the controlling terminal. Neither a pipe of yeses
// nor the global network option can serve as confirmation.
func TestUrHarnessRemoteFormsNeedTty(t *testing.T) {
	for _, args := range [][]string{{"ur", "harness", "--enclave=studio", "--json"}, {"ur", "enclave", "attach", "studio", "--plain", "--network=example"}} {
		cli, _, errOut := newTestUrCli("unreachable")
		cli.stdin = strings.NewReader("yes\n")
		cli.openTty = func() (urTty, error) { return nil, io.EOF }
		if status := cli.main(t.Context(), args); status != urExitFailed || !strings.Contains(errOut.String(), errUrNoTty.Error()) {
			t.Fatalf("%v exit=%v %s", args, status, errOut.String())
		}
	}
}

// The daemon's word that what the terminal showed is redacted comes under the last seq shown, and is drawn as a note.
// Any other event under a seq already shown still ends the attach.
func TestUrHarnessRemoteRedactionKeepsTheAttach(t *testing.T) {
	cli, out, _ := newTestUrCli("unreachable")
	agent := sidecar.NewId().String()
	attach := &urHarnessAttach{view: &urHarnessView{cli: cli, person: true, json: true, network: "example", agent: &sidecar.HarnessAgentReply{Agent: agent}}, name: "enclave:studio"}
	event := func(event *sidecar.HarnessEvent, seq uint64) json.RawMessage {
		event.Agent, event.Enclave, event.Seq = agent, attach.name, seq
		raw, err := event.Json()
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	shown := &sidecar.HarnessRemoteReply{Events: []json.RawMessage{event(sidecar.NewHarnessAgentStartEvent(), 4), event(sidecar.NewHarnessRedactionEvent(), 4)}}
	if err := attach.show(t.Context(), shown); err != nil || !strings.Contains(out.String(), `"redaction"`) {
		t.Fatalf("%v, after %s", err, out.String())
	}
	for _, repeated := range []json.RawMessage{event(sidecar.NewHarnessAgentStartEvent(), 4), event(sidecar.NewHarnessRedactionEvent(), 3), event(sidecar.NewHarnessRedactionEvent(), 0)} {
		if err := attach.show(t.Context(), &sidecar.HarnessRemoteReply{Events: []json.RawMessage{repeated}}); !errors.Is(err, sidecar.ErrHarnessRpcRefused) {
			t.Errorf("%s: %v", repeated, err)
		}
	}
}

// Where the run's host no longer keeps what the agent did while the link was down, the terminal says so and goes on,
// also where the host came back and numbers the agent's events anew.
func TestUrHarnessRemoteGapIsSaid(t *testing.T) {
	cli, out, notices := newTestUrCli("unreachable")
	agent := sidecar.NewId().String()
	attach := &urHarnessAttach{view: &urHarnessView{cli: cli, person: true, json: true, network: "example", agent: &sidecar.HarnessAgentReply{Agent: agent}}, name: "enclave:studio", last: 40}
	event := sidecar.NewHarnessAgentStartEvent()
	event.Agent, event.Enclave, event.Seq = agent, attach.name, 3
	raw, err := event.Json()
	if err != nil {
		t.Fatal(err)
	}
	if err := attach.show(t.Context(), &sidecar.HarnessRemoteReply{Gap: true, Events: []json.RawMessage{raw}}); err != nil {
		t.Fatal(err)
	}
	if said := out.String() + notices.String(); !strings.Contains(said, urHarnessGapNotice) || !strings.Contains(out.String(), `"agent_start"`) || attach.last != 3 {
		t.Fatalf("the terminal showed %s and stands at event %d", said, attach.last)
	}
}
