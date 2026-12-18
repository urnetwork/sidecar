package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Keep all prompts on the same terminal that accepted the answer.
type testUrRegisterKeyTty struct {
	*testUrHarnessTty
	prompt bytes.Buffer
}

// Preserve the reviewed public details for the test.
func (self *testUrRegisterKeyTty) Write(p []byte) (int, error) { return self.prompt.Write(p) }

// The daemon returns an opaque reference on exactly one connection.
type testUrRegisterKeyControl struct {
	t      *testing.T
	calls  int
	refuse bool
}

// Ensure the confirmation never includes caller-selected key material.
func (self *testUrRegisterKeyControl) Call(ctx context.Context, method string, params any, confirmed bool, result any) error {
	p := params.(*sidecar.HarnessRemoteParams)
	if method != sidecar.HarnessDaemonMethodRemote || !confirmed || p.Network != "example" || p.View != "" || p.Harness != "" {
		self.t.Fatal("untrusted route")
	}
	self.calls++
	if self.calls == 1 && p.Operation == "register_key_preview" && len(p.Body) == 0 {
		result.(*sidecar.HarnessRemoteReply).Key = &sidecar.HarnessRemoteKeyPreview{Device: "this-device", Network: "this-network", Purpose: "ssh", Fingerprint: "SHA256:test-ssh", Reference: "private-reference"}
		return nil
	}
	var c sidecar.HarnessRemoteKeyConfirmation
	if self.calls != 2 || p.Operation != "register_key" || json.Unmarshal(p.Body, &c) != nil || c.Reference != "private-reference" || !c.Confirmed {
		self.t.Fatal("incorrect or repeated decision")
	}
	if self.refuse {
		return io.ErrUnexpectedEOF
	}
	return nil
}

// No piped consent, replay, accidental yes or presentation of the
// private reference, even on a failed final registration.
func TestUrHarnessRegisterKey(t *testing.T) {
	cli, _, errOut := newTestUrCli("unreachable")
	cli.stdin = strings.NewReader("yes\n")
	cli.openTty = func() (urTty, error) { return nil, io.EOF }
	if exit := cli.main(t.Context(), []string{"ur", "harness", "register-key", "--network=example"}); exit != urExitFailed || !strings.Contains(errOut.String(), errUrNoTty.Error()) {
		t.Fatalf("terminal bypass %d %s", exit, errOut.String())
	}
	for _, answer := range []string{"", "yes ", "no", "Yes", "y"} {
		control := &testUrRegisterKeyControl{t: t, refuse: answer == "y"}
		tty := &testUrRegisterKeyTty{testUrHarnessTty: &testUrHarnessTty{lines: make(chan string, 1)}}
		tty.lines <- answer
		close(tty.lines)
		remote := &urHarnessAttach{client: control, view: &urHarnessView{cli: cli, person: true, network: "example"}}
		err := remote.registerKey(t.Context(), tty)
		want := 1
		if answer == "Yes" || answer == "y" {
			want = 2
		}
		if control.calls != want || (err == nil) != (answer == "Yes") {
			t.Fatalf("answer %q made %d calls: %v", answer, control.calls, err)
		}
		shown := tty.prompt.String()
		if !strings.Contains(shown, "this-device") || !strings.Contains(shown, "this-network") || !strings.Contains(shown, "SSH") || !strings.Contains(shown, "SHA256:test-ssh") || strings.Contains(shown, "private-reference") {
			t.Fatalf("incomplete preview %q", shown)
		}
	}
}
