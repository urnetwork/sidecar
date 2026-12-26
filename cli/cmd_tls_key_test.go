// ur tls key rotate: a yes on the terminal reaches the daemon's method with what the person said of the old key, a no
// reaches nothing, a device that serves no certificate hears of no old one, and the method is a confirmed one that only a target hosting Sidecars has.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestUrTlsKeyRotateAsksThenRotates(t *testing.T) {
	for _, step := range []struct {
		args      []string
		answer    string
		callCount int
		suspected bool
		serving   bool
		want      string
		unwanted  string
	}{
		{args: []string{"ur", "tls", "key", "rotate"}, answer: "yes", callCount: 1, serving: true, want: "a new TLS key is set: the old one serves until the new one's certificate is installed"},
		{args: []string{"ur", "tls", "key", "rotate"}, answer: "yes", callCount: 1, want: "a new TLS key is set: this device serves no certificate now", unwanted: "the old one serves"},
		{args: []string{"ur", "tls", "key", "rotate", "--suspected"}, answer: "yes", callCount: 1, suspected: true, want: "a new TLS key is set: this device serves no certificate now", unwanted: "revoked then"},
		{args: []string{"ur", "tls", "key", "rotate", "--suspected"}, answer: "yes", callCount: 1, suspected: true, serving: true, want: "the old key's certificates are revoked then"},
		{args: []string{"ur", "tls", "key", "rotate"}, answer: "n", want: "nothing changed"},
	} {
		daemon := &testUrBridgeDaemon{}
		cli, out, _ := startTestUrSocketCli(t, daemon.method(urMethodTlsKeyRotate, true, func(callCount int) (any, error) {
			return &urTlsKeyRotateReply{Serving: step.serving}, nil
		}))
		cli.openTty = func() (urTty, error) { return &testTty{lines: []string{step.answer}}, nil }
		if code := cli.main(context.Background(), step.args); code != urExitOk || !strings.Contains(out.String(), step.want) ||
			step.unwanted != "" && strings.Contains(out.String(), step.unwanted) {
			t.Fatalf("%v answered %q: exit %d, %s", step.args, step.answer, code, out.String())
		}
		calls, confirmed := daemon.calls()
		if len(calls) != step.callCount {
			t.Fatalf("%v answered %q: %d calls", step.args, step.answer, len(calls))
		}
		if step.callCount == 0 {
			continue
		}
		params := &urTlsKeyRotateParams{}
		if err := json.Unmarshal(calls[0], params); err != nil || !confirmed[0] || params.Suspected != step.suspected {
			t.Fatalf("%v called with %s, confirmed %t: %v", step.args, calls[0], confirmed[0], err)
		}
	}
}

func TestUrTlsKeyMethodsNeedASidecarWithTls(t *testing.T) {
	if methods := urTlsKeyMethods(nil); methods != nil {
		t.Fatal("methods on a target that hosts no Sidecar")
	}
	methods := urTlsKeyMethods(&urDaemonNetwork{})
	if len(methods) != 1 || methods[0].Name != urMethodTlsKeyRotate || !methods[0].Network || !methods[0].Confirm {
		t.Fatalf("%d methods", len(methods))
	}
	world := newTestUrFollowWorld(t, 1)
	running := world.host(world.networks[0], nil)
	call := &sidecar.DaemonCall{Sidecar: running, Params: json.RawMessage(`{"suspected":true}`), Confirmed: true}
	if _, err := methods[0].Handler(world.ctx, call); !errors.Is(err, sidecar.ErrTlsComponentAbsent) {
		t.Fatalf("a rotation on a Sidecar that runs no tls: %v", err)
	}
}
