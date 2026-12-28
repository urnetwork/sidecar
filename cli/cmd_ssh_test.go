package cli

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// An authenticated UI session. No trust, invocation or output is
// supplied by the command-line process.
type testUrSshCaller struct {
	t          *testing.T
	command    string
	substitute bool
	lost       bool
	calls      int
}

// A single preview, one decision, a binary output event and exit.
func (self *testUrSshCaller) Call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	p := params.(*sidecar.HarnessRemoteParams)
	if method != sidecar.HarnessDaemonMethodRemote || !confirmed || p.Network != "example" || p.Harness != "" || (self.calls < 2) != (p.View == "") {
		self.t.Fatal("wrong scope")
	}
	self.calls++
	out := result.(*sidecar.HarnessRemoteReply)
	switch self.calls {
	case 1:
		var args map[string]string
		if p.Operation != "ssh_preview" || json.Unmarshal(p.Body, &args) != nil || len(args) != 3 || args["host"] != "guest" || args["user"] != "root" || args["command"] != self.command {
			self.t.Fatal("wrong preview")
		}
		out.SshReview = &sidecar.SshReview{Network: "network", Host: "guest", EnclaveId: "enclave", Incarnation: 3, Fingerprint: "SHA256:synthetic", Reference: "private-reference", User: "root", Command: self.command}
		if self.substitute {
			out.SshReview.Command = "other"
		}
	case 2:
		var confirmation sidecar.HarnessRemoteKeyConfirmation
		if p.Operation != "ssh_open" || json.Unmarshal(p.Body, &confirmation) != nil || confirmation.Reference != "private-reference" || !confirmation.Confirmed {
			self.t.Fatal("wrong decision")
		}
		// ur daemon asks the person meanwhile
		if _, bounded := ctx.Deadline(); bounded {
			self.t.Error("a login as root waits for the person no longer than for a program")
		}
		if self.lost {
			return io.ErrUnexpectedEOF
		}
		out.View = "one-terminal"
	case 3, 4:
		if p.Operation != "ssh_read" || p.View != "one-terminal" || len(p.Body) != 0 {
			self.t.Fatal("wrong recipient")
		}
		if self.calls == 3 {
			out.SshEvent = &sidecar.SshTerminalEvent{Data: []byte{0, 255, 10}}
		} else {
			code := uint32(0)
			out.SshEvent = &sidecar.SshTerminalEvent{Exit: &code}
		}
	default:
		self.t.Fatal("command repeated")
	}
	return nil
}

// Neither an input stream nor an affirmative token on a different
// target can confirm a root request. A lost open never replays.
func TestUrSshExactLogin(t *testing.T) {
	for _, mode := range []string{"decline", "lost", "substitution", "ok"} {
		cli, out, _ := newTestUrCli("unreachable")
		tty := &testUrRegisterKeyTty{testUrHarnessTty: &testUrHarnessTty{lines: make(chan string, 1)}}
		answer := "yes"
		if mode == "decline" {
			answer = "no"
		}
		tty.lines <- answer
		close(tty.lines)
		server := &testUrSshCaller{t: t, command: "synthetic\n\x1b[2J", substitute: mode == "substitution", lost: mode == "lost"}
		remote := &urHarnessAttach{client: server, view: &urHarnessView{cli: cli, person: true, network: "example"}}
		terminal := &urSshTerminal{remote: remote, tty: tty}
		err := terminal.open(t.Context(), "guest", "root", server.command)
		if err == nil {
			err = terminal.stream(t.Context())
		}
		want := map[string]int{"ok": 4, "decline": 1, "substitution": 1, "lost": 2}[mode]
		if (err == nil) != (mode == "ok") || server.calls != want || mode == "ok" && out.String() != "\x00\xff\n" {
			t.Fatal(mode, err, server.calls)
		}
		text := tty.prompt.String()
		if strings.Contains(text, "private-reference") || strings.Contains(text, "\x1b") || mode != "substitution" && (!strings.Contains(text, "SHA256:synthetic") || !strings.Contains(text, "incarnation 3") || !strings.Contains(text, "root")) {
			t.Fatal("incorrect human review")
		}
	}
}

// A login as root that the daemon refused says why, and what the person can do where this computer has nothing to ask them
// with. No other device answers for it, so none is named.
func TestUrSshRootSaysWhatToDo(t *testing.T) {
	refused := func(reason sidecar.PersonUnlockReason) error {
		refusal := &sidecar.HarnessLinkRefusal{Reason: sidecar.HarnessLinkUnlockPrefix + string(reason)}
		return urSshRootError(&sidecar.DaemonRpcError{Message: refusal.Error()}, "linux")
	}
	for reason, words := range map[sidecar.PersonUnlockReason][]string{
		sidecar.PersonUnlockUnsupported: {"can't ask for this computer's unlock here", "each one needs your yes", "ur keys add-presence", "without --user root"},
		sidecar.PersonUnlockNoAgent:     {"nothing in this session can ask for your password", "pkttyagent", "ur keys add-presence", "without --user root"},
		sidecar.PersonUnlockDeclined:    {"no login as root: you did not unlock"},
		sidecar.PersonUnlockChanged:     {"changed while you were asked: try again"},
	} {
		err := refused(reason)
		if !errors.Is(err, sidecar.ErrSshCommandRefused) || strings.Contains(err.Error(), "another device") {
			t.Errorf("%s: %v", reason, err)
		}
		for _, word := range words {
			if !strings.Contains(err.Error(), word) {
				t.Errorf("%s says %q, without %q", reason, err, word)
			}
		}
		if len(words) == 1 && strings.Contains(err.Error(), "What you can do") {
			t.Errorf("%s offers ways round the person's answer: %v", reason, err)
		}
	}
	for _, other := range []error{nil, io.ErrUnexpectedEOF, &sidecar.DaemonRpcError{Message: "refused"}} {
		if err := urSshRootError(other, "linux"); err != other {
			t.Errorf("%v became %v", other, err)
		}
	}
}

// Both forms select the same private path. Root, editing and option
// combinations cannot trigger a fallback to another terminal or mode.
func TestUrSshSpelling(t *testing.T) {
	if name, user, network, err := urSshSelection("guest.example", "", ""); err != nil || name != "guest" || network != "example" || user != "agent" {
		t.Fatal("qualified name")
	}
	for _, args := range [][3]string{{"guest.example", "agent", "second"}, {"guest", "edit", ""}, {"guest", "other", ""}, {"known-hosts", "", ""}, {"agent", "", ""}, {"config", "", ""}, {"--stdio", "", ""}, {"guest.", "root", ""}} {
		if _, _, _, err := urSshSelection(args[0], args[1], args[2]); err == nil {
			t.Fatal("unexpected selection", args)
		}
	}
	for _, argv := range [][]string{{"ur", "ssh", "guest.example", "--user=root", "synthetic"}, {"ur", "enclave", "ssh", "guest", "--network=example", "--user=root"}, {"ur", "ssh", "guest"}} {
		cli, _, out := newTestUrCli("unreachable")
		cli.stdin = strings.NewReader("yes\n")
		cli.openTty = func() (urTty, error) { return nil, io.EOF }
		if code := cli.main(t.Context(), argv); code != urExitFailed || !strings.Contains(out.String(), errUrNoTty.Error()) {
			t.Fatal(argv, code, out.String())
		}
	}
}

// A command-only connection never receives a confirmation or a login.
type testUrSshRun struct {
	t     *testing.T
	in    *sidecar.DaemonSshRunParams
	reply sidecar.DaemonSshRunReply
	err   error
	calls int
}

// Observe the actual request and simulate a lost reply after execution.
func (self *testUrSshRun) Call(ctx context.Context, method string, in any, confirmed bool, result any) error {
	self.calls++
	if self.calls != 1 || confirmed || method != sidecar.DaemonMethodSshRun || self.in != in {
		self.t.Fatal("command retried or confirmed")
	}
	*result.(*sidecar.DaemonSshRunReply) = self.reply
	return self.err
}

// Never downshift a lost response to a terminal. A person starts an
// independent review only on a positive no-run proof.
func TestUrSshRunControl(t *testing.T) {
	for _, tool := range []string{"ur ssh", "ur enclave ssh"} {
		for _, mode := range []string{"answer", "person", "lost", "both", "empty", "timed out"} {
			cli, out, stderr := newTestUrCli("unreachable")
			in := &sidecar.DaemonSshRunParams{Network: "example", Tool: tool, Host: "guest", Command: "synthetic"}
			test := &testUrSshRun{t: t, in: in}
			if mode != "empty" && mode != "person" {
				test.reply.Result = &sidecar.SshExecResult{Stdout: "a\x1b[2J\n", Stderr: "b\n", Truncated: true, TimedOut: mode == "timed out"}
			}
			test.reply.NeedsTerminal = mode == "person" || mode == "both"
			if mode == "lost" {
				test.err = io.EOF
			}
			done, err := urSshRun(t.Context(), cli, test, in)
			if test.calls != 1 || (mode == "person") == done || (err == nil) != (mode == "answer" || mode == "person") {
				t.Fatal(tool, mode, err)
			}
			if mode == "answer" || mode == "timed out" {
				if out.String() != "a�[2J\n" || !strings.HasPrefix(stderr.String(), "b\n") || !strings.Contains(stderr.String(), "truncated") {
					t.Fatal(tool, mode, out, stderr)
				}
			} else if out.Len() != 0 || stderr.Len() != 0 {
				t.Fatal("unconfirmed bytes escaped")
			}
		}
	}
}
