// Antigravity's release refusal and silent design-stage hook through the normal command parser.

package main

import (
	"context"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestAgyInstallCommandRefusesBeforeEffects(t *testing.T) {
	executable, home := urHarnessExecutable, urHarnessHome
	t.Cleanup(func() { urHarnessExecutable, urHarnessHome = executable, home })
	unexpectedPath := func() (string, error) {
		t.Fatal("a refused install tried to resolve a path")
		return "", nil
	}
	urHarnessExecutable, urHarnessHome = unexpectedPath, unexpectedPath
	for _, test := range []struct {
		flag string
		want string
	}{
		{want: "agy install awaits hook conformance"},
		{flag: "--project", want: "agy --project is unavailable. The user install awaits hook conformance"},
		{flag: "--gateway", want: "agy install awaits hook conformance"},
	} {
		cli, stdout, stderr := newTestUrCli("fixture-unused")
		cli.cwd = unexpectedPath
		cli.stateDirectory = func(string) (string, error) { return unexpectedPath() }
		cli.socketPath = func(string) (string, error) { return unexpectedPath() }
		cli.openTty = func() (urTty, error) {
			t.Fatal("a refused install tried to open a terminal")
			return nil, nil
		}
		args := []string{"ur", "install-harness", "agy"}
		if test.flag != "" {
			args = append(args, test.flag)
		}
		code := cli.main(t.Context(), args)
		if code != urExitFailed || stdout.Len() != 0 || !strings.Contains(stderr.String(), test.want) {
			t.Errorf("%q received exit %d, stdout %q, stderr %q", test.flag, code, stdout, stderr)
		}
	}
}

func TestAgyHookCommandIsSilentOnDaemonRefusal(t *testing.T) {
	const path = "/fixture/agy/transcript.jsonl"
	const payload = `{"transcriptPath":"` + path + `","conversationId":"fixture-conversation"}`
	for _, required := range []bool{false, true} {
		cli, stdout, stderr := newTestUrCli("fixture-unused")
		cli.stdin = strings.NewReader(payload)
		cli.cwd = func() (string, error) { return "/fixture/agy", nil }
		dialed := false
		cli.dialDaemon = func(ctx context.Context, socketPath string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			dialed = true
			if socketPath != "fixture-unused" || hello.Mode != sidecar.DaemonModeHook || hello.Harness != "agy" {
				t.Errorf("unexpected hook route: %q, %+v", socketPath, hello)
			}
			return nil, &sidecar.DaemonHelloRefusal{Code: "mode"}
		}
		args := []string{"ur", "hook", "agy"}
		want := urExitOk
		if required {
			args = append(args, "--required")
			want = urExitHookRequired
		}
		code := cli.main(t.Context(), args)
		if code != want || !dialed || stdout.Len() != 0 || strings.Contains(stderr.String(), path) {
			t.Errorf("required=%t exit=%d dialed=%t stdout=%q stderr=%q", required, code, dialed, stdout, stderr)
		}
	}
}
