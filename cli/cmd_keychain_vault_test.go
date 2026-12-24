package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// ur keychain open-vault reads the 12 words from the terminal alone, hands them to the daemon once with the person's
// confirmation, says each refusal in a sentence, and writes no word back.
func TestKeychainOpenVaultReadsTheCodeFromTheTerminalAlone(t *testing.T) {
	words := testUrRecoveryWords(t)
	refusal := ""
	typed := []string{}
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		methods := sidecar.DaemonRecoveryVaultMethods()
		if len(methods) != 1 || methods[0].Name != sidecar.DaemonMethodRecoveryOpenVault || !methods[0].Confirm || !methods[0].Network {
			t.Fatalf("methods %+v", methods)
		}
		if err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: sidecar.DaemonMethodRecoveryOpenVault, Confirm: true, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			params := &sidecar.DaemonRecoveryOpenVaultParams{}
			if err := json.Unmarshal(call.Params, params); err != nil {
				return nil, err
			}
			typed = append(typed, string(params.Words))
			return &sidecar.DaemonRecoveryOpenVaultReply{Refusal: refusal}, nil
		}}); err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader(words + "\n")
	if code := cli.main(context.Background(), []string{"ur", "keychain", "open-vault"}); code == urExitOk || len(typed) != 0 {
		t.Fatalf("with no terminal: exit %d, %d codes", code, len(typed))
	}
	tty := &testTty{lines: []string{words}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	if code := cli.main(context.Background(), []string{"ur", "keychain", "open-vault"}); code != urExitOk {
		t.Fatalf("exit %d: %q", code, stderr.String())
	}
	if len(typed) != 1 || typed[0] != words || !strings.Contains(stdout.String(), "is open on this device") {
		t.Fatalf("the daemon got %d codes: %q", len(typed), stdout.String())
	}
	for name, text := range urVaultCodeRefusals {
		refusal = name
		tty.lines = []string{words}
		stderr.Reset()
		if code := cli.main(context.Background(), []string{"ur", "keychain", "open-vault"}); code == urExitOk || !strings.Contains(stderr.String(), text) {
			t.Errorf("%s: exit %d: %q", name, code, stderr.String())
		}
	}
	for _, word := range strings.Fields(words) {
		if strings.Contains(stdout.String(), word) || strings.Contains(tty.written.String(), word) {
			t.Errorf("a word of the code was written back: %q", word)
		}
	}
}
