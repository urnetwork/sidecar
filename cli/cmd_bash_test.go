// The native command forwards the stand-in verbatim. It never reads
// the attached session's terminal or the caller's standard input.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Test the real command registry and a synthetic control daemon.
func TestUrBashStandIn(t *testing.T) {
	command := "read < ⟦ask:text:Demo input⟧"
	daemon := startTestUrDaemon(t, shortTestDirectory(t), func(daemon *sidecar.Daemon) {
		err := daemon.RegisterMethod(&sidecar.DaemonMethod{Name: urBashMethod, Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
			var params sidecar.HumanBashParams
			if json.Unmarshal(call.Params, &params) != nil || params.Command != command || params.Enclave != "demo" || call.Confirmed {
				return nil, errors.New("incorrect enclave request")
			}
			return &sidecar.HumanBashResult{Stdout: "[REDACTED:demo]"}, nil
		}})
		if err != nil {
			t.Fatal(err)
		}
	})
	cli, stdout, stderr := newTestUrCli(daemon.socketPath)
	cli.stdin = strings.NewReader("must never be read")
	if code := cli.main(t.Context(), []string{"ur", "bash", "--enclave=demo", command}); code != urExitOk || stdout.String() != "[REDACTED:demo]" {
		t.Fatalf("exit %d, %s", code, stderr)
	}
}
