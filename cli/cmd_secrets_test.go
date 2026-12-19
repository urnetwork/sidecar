// Synthetic command fixture. No OS terminal, saved account or keychain.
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

// All variants dispatch over control. A value crosses only the confirmed
// add call and the caller's original terminal buffer is cleared.
func TestUrSecretsCommands(t *testing.T) {
	const value = "synthetic-terminal-input"
	destination := sidecar.HumanDestination{Origin: "https://demo.example:443", ConnectionId: sidecar.NewId()}
	choice := sidecar.HumanSecretChoice{Label: "service", Destination: destination}
	info := sidecar.HumanSecret{Name: "sample", Kind: "text", Destination: destination, SavedAtMs: 1}
	calls := make(chan string, 16)
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		for _, name := range []string{sidecar.HumanSecretsMethodChoices, sidecar.HumanSecretsMethodList, sidecar.HumanSecretsMethodRemove, sidecar.HumanSecretsMethodAdd} {
			change := name == sidecar.HumanSecretsMethodAdd || name == sidecar.HumanSecretsMethodRemove
			err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: name, Confirm: change, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
				if call.Hello.Mode != sidecar.DaemonModeControl || call.Confirmed != change {
					return nil, errors.New("incorrect mode or confirmation")
				}
				calls <- name
				switch name {
				case sidecar.HumanSecretsMethodChoices:
					return []sidecar.HumanSecretChoice{choice}, nil
				case sidecar.HumanSecretsMethodList:
					return []sidecar.HumanSecret{info}, nil
				case sidecar.HumanSecretsMethodAdd:
					var params sidecar.HumanSecretAddParams
					if json.Unmarshal(call.Params, &params) != nil || params.Name != info.Name || params.Choice != choice || string(params.Value) != value {
						return nil, errors.New("unexpected save")
					}
					clear(params.Value)
				case sidecar.HumanSecretsMethodRemove:
					var params sidecar.HumanSecretRemoveParams
					if json.Unmarshal(call.Params, &params) != nil || params.Shown != info {
						return nil, errors.New("unexpected removal")
					}
				}
				return struct{}{}, nil
			}})
			if err != nil {
				t.Fatal(err)
			}
		}
	})
	for _, command := range []string{"secrets", "secrets ls", "secrets add sample", "secrets rm sample"} {
		cli, stdout, stderr := newTestUrCli(daemon.socketPath)
		lines := []string{"yes"}
		expected := []string{sidecar.HumanSecretsMethodList}
		if command == "secrets add sample" {
			lines = []string{"1", "yes"}
			expected = []string{sidecar.HumanSecretsMethodChoices, sidecar.HumanSecretsMethodAdd}
		} else if command == "secrets rm sample" {
			expected = append(expected, sidecar.HumanSecretsMethodRemove)
		}
		tty := &testUrRedactTty{testTty: &testTty{lines: lines}, secret: []byte(value)}
		cli.openTty = func() (urTty, error) { return tty, nil }
		cli.stdin = strings.NewReader("never read this")
		if code := cli.main(t.Context(), append([]string{"ur"}, strings.Fields(command)...)); code != urExitOk {
			t.Fatalf("%s exited %d", command, code)
		}
		if len(calls) != len(expected) {
			t.Fatalf("unexpected call count for %s", command)
		}
		for _, want := range expected {
			if got := <-calls; got != want {
				t.Fatalf("expected %s, got %s", want, got)
			}
		}
		if strings.Contains(stdout.String()+stderr.String()+tty.written.String(), value) {
			t.Fatal("the terminal echoed a private input")
		}
		if command == "secrets add sample" {
			if tty.reads != 1 || !bytes.Equal(tty.secret, make([]byte, len(tty.secret))) {
				t.Fatal("the no-echo read did not clear its buffer")
			}
		} else if tty.reads != 0 {
			t.Fatal("only add may read an input")
		}
	}
}
