// Terminal and console entry points share the no-echo read and confirmation.
// Only synthetic text crosses the test daemon.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Retains the borrowed buffer to check the command zeroes it after use.
type testUrRedactTty struct {
	*testTty
	secret []byte
	reads  int
}

// A no-echo read, separate from echoed lines.
func (self *testUrRedactTty) readSecretLine() ([]byte, error) {
	self.reads++
	return self.secret, nil
}

// Drives command dispatch, the terminal, and real control calls for preview and confirmation.
func TestUrRedactTerminalAndConsole(t *testing.T) {
	value := "synthetic-phrase"
	calls := make(chan string, 12)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, name := range []string{sidecar.RedactionsDaemonMethodPreview, sidecar.RedactionsDaemonMethodRedact} {
			confirm := name == sidecar.RedactionsDaemonMethodRedact
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: confirm, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				var params sidecar.RedactionsValueParams
				if json.Unmarshal(call.Params, &params) != nil || string(params.Value) != value || call.Confirmed != confirm || call.Hello.Mode != sidecar.DaemonModeControl {
					return nil, errors.New("incorrect redaction request")
				}
				calls <- name
				if confirm {
					return &sidecar.RedactionDecided{HistoryRewritePending: true, FileRepositories: []string{"ur://acme/ops"}}, nil
				}
				return &sidecar.RedactionPreview{Length: len(value), FileRepositories: []string{"ur://acme/ops"}}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	for _, command := range []string{"redact", "redact " + value, "/redact", "/redact " + value} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		tty := &testUrRedactTty{testTty: &testTty{lines: []string{"yes"}}, secret: []byte(value)}
		cli.openTty = func() (urTty, error) { return tty, nil }
		cli.stdin = strings.NewReader("never read this")
		if strings.HasPrefix(command, "/") {
			view := &urHarnessView{cli: cli, agent: &sidecar.HarnessAgentReply{}, person: true}
			if _, err := view.line(t.Context(), urHarnessInputLine{text: command}, nil); err != nil {
				t.Fatal(err)
			}
		} else if code := cli.main(t.Context(), append([]string{"ur"}, strings.Fields(command)...)); code != urExitOk {
			t.Fatalf("exit %d: %s", code, stderr)
		}
		if len(calls) != 2 || <-calls != sidecar.RedactionsDaemonMethodPreview || <-calls != sidecar.RedactionsDaemonMethodRedact {
			t.Fatal("expected preview then confirmed change")
		}
		if !strings.Contains(command, " ") && (tty.reads != 1 || !bytes.Equal(tty.secret, make([]byte, len(value)))) {
			t.Fatal("missing no-echo read or uncleared buffer")
		}
		if strings.Count(stdout.String(), "Also in a file's name in ur://acme/ops") != 1 {
			t.Fatal("missing or repeated repository warning")
		}
		if strings.Count(stdout.String(), urRedactionCommits) != 1 || !strings.HasSuffix(strings.TrimRight(stdout.String(), "\n"), urRedactionCommits) {
			t.Fatal("the result does not end with what commits keep", stdout.String())
		}
		if strings.Contains(stdout.String()+stderr.String()+tty.written.String(), value) {
			t.Fatal("the command echoed the value")
		}
		if strings.Contains(stderr.String(), urRedactArgvWarning) != (command == "redact "+value) {
			t.Fatal("wrong shell warning")
		}
	}
	cli, _, _ := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader(value + "\nyes\n")
	if cli.main(t.Context(), []string{"ur", "redact"}) == urExitOk {
		t.Fatal("read from stdin")
	}
	view := &urHarnessView{cli: cli, agent: &sidecar.HarnessAgentReply{}}
	if _, err := view.line(t.Context(), urHarnessInputLine{text: "/redact " + value}, nil); !errors.Is(err, sidecar.ErrHarnessPersonOnly) {
		t.Fatal("accepted non-person console input")
	}
	if len(calls) != 0 {
		t.Fatal("untrusted input reached daemon")
	}
}

// A value redacted from the list says what commits keep, and a kept one doesn't.
func TestUrRedactionsDecideSaysCommitsStay(t *testing.T) {
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.RedactionsDaemonMethodDecide, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			return &sidecar.RedactionDecided{EntryIds: []string{"entry"}}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
	})
	for answer, count := range map[string]int{"redact": 1, "keep": 0} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{"yes"}}, nil }
		if code := cli.main(t.Context(), []string{"ur", "redactions", answer, "entry"}); code != urExitOk {
			t.Fatalf("%s: exit %d: %s", answer, code, stderr)
		}
		if strings.Count(stdout.String(), urRedactionCommits) != count {
			t.Errorf("%s: %s", answer, stdout.String())
		}
	}
}

// A recorded path with omissions cannot prove delivery to a provider.
func TestUrRedactPossibleRead(t *testing.T) {
	caveat := sidecar.RedactionCaveat{
		Sent:     sidecar.RedactionSentTo{Kind: "model", Label: "none", Provider: "synthetic\nprovider"},
		Possible: true, Rotate: true,
	}
	line := urRedactionCaveat(caveat)
	if !strings.Contains(line, "May have been sent") || !strings.Contains(line, "no TEE") || !strings.Contains(line, "Rotate it.") || strings.Contains(line, "\n") {
		t.Fatal("wrong model caveat", line)
	}
}
