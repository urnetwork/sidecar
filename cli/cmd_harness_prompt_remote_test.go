package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The daemon's link to a session elsewhere: each read of its events takes the next of replies, and what it was asked to
// do is kept.
type testUrHarnessElsewhere struct {
	replies  [][]string
	commands []sidecar.HarnessRemoteCommand
	// called as a read of the events finds no more
	quiet func()
}

func (self *testUrHarnessElsewhere) Call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	asked := params.(*sidecar.HarnessRemoteParams)
	if method != sidecar.HarnessDaemonMethodRemote || !confirmed {
		return fmt.Errorf("%s, confirmed %t", method, confirmed)
	}
	switch asked.Operation {
	case "command":
		command := sidecar.HarnessRemoteCommand{}
		if err := json.Unmarshal(asked.Body, &command); err != nil {
			return err
		}
		self.commands = append(self.commands, command)
	case "events":
		if len(self.replies) == 0 {
			if self.quiet != nil {
				self.quiet()
			}
			return nil
		}
		for _, raw := range self.replies[0] {
			reply := result.(*sidecar.HarnessRemoteReply)
			reply.Events = append(reply.Events, json.RawMessage(raw))
		}
		self.replies = self.replies[1:]
	}
	return nil
}

// A prompt in an open session elsewhere is answered by what that session says to it, not by the end of its last turn.
// One that a new agent started with isn't sent again. A session at work is left alone, and Ctrl-C stops the run there.
func TestUrHarnessPromptInASessionElsewhere(t *testing.T) {
	agent := sidecar.NewId().String()
	event := func(seq int, kind string, members string) string {
		return fmt.Sprintf(`{"type":%q,"agent":%q,"enclave":"enclave:studio","seq":%d%s}`, kind, agent, seq, members)
	}
	turn := func(seq int, text string) []string {
		return []string{
			event(seq, "agent_start", ""),
			event(seq+1, "message_end", fmt.Sprintf(`,"message":{"role":"assistant","content":[{"type":"text","text":%q}]}`, text)),
			event(seq+2, "agent_settled", `,"aborted":false,"stopReason":"ended"`),
		}
	}
	for _, c := range []struct {
		name      string
		replies   [][]string
		isStarted bool
		interrupt bool
		stdout    string
		modes     []string
		code      int
		fails     bool
	}{
		{name: "an open session", replies: [][]string{turn(1, "An older answer."), turn(4, "It is 214.50.")}, stdout: "It is 214.50.\n", modes: []string{"prompt"}},
		{name: "a new one", isStarted: true, replies: [][]string{turn(1, "It is 214.50.")}, stdout: "It is 214.50.\n"},
		{name: "one at work", replies: [][]string{{event(1, "agent_start", "")}}, fails: true},
		{name: "Ctrl-C", replies: [][]string{nil, {event(1, "agent_start", "")}}, interrupt: true, modes: []string{"prompt", "abort"}, code: urExitInterrupted, fails: true},
	} {
		cli, stdout, _ := newTestUrCli("unreachable")
		ctx, interrupt := context.WithCancel(t.Context())
		link := &testUrHarnessElsewhere{replies: c.replies}
		if c.interrupt {
			link.quiet = interrupt
		}
		view := &urHarnessView{cli: cli, person: true, agent: &sidecar.HarnessAgentReply{Agent: agent, Name: "editor"}}
		attach := &urHarnessAttach{view: view, name: "enclave:studio", client: link, handle: sidecar.NewId().String(), instructions: "add them up", isStarted: c.isStarted}
		err := attach.askOnce(ctx, &testTty{}, &urHarnessAsked{prompt: "add them up", person: true, attended: true}, false)
		interrupt()
		modes := []string(nil)
		for _, command := range link.commands {
			if command.Agent != agent || command.Mode == sidecar.HarnessPromptModePrompt && command.Text != "add them up" {
				t.Errorf("%s: sent %+v", c.name, command)
			}
			modes = append(modes, command.Mode)
		}
		var exit *urExitError
		if (err != nil) != c.fails || c.code != 0 && (!errors.As(err, &exit) || exit.code != c.code) || stdout.String() != c.stdout || !slices.Equal(modes, c.modes) {
			t.Errorf("%s: %v, stdout %q, sent %q", c.name, err, stdout, modes)
		}
	}
}
