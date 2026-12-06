// The standing-instructions command's dispatch, terminal confirmation and
// temporary edit file, over a daemon standing in for the vault methods.

package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/sidecar"
)

// A record of which instruction methods the command calls and with what scope.
type testUrHarnessInstructionsCalls struct {
	stateLock sync.Mutex
	names     []string
	confirmed []bool
	show      sidecar.HarnessInstructionsShowParams
	set       sidecar.HarnessInstructionsSetParams
}

// Registers a fake vault behind the regular CLI socket transport.
func testUrHarnessInstructionsDaemon(t *testing.T, current *sidecar.HarnessInstructions, calls *testUrHarnessInstructionsCalls) *urCli {
	t.Helper()
	dir, err := os.MkdirTemp("", "ur-hi-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	daemon := startTestUrDaemon(t, dir, func(daemon *sidecar.Daemon) {
		for _, method := range []*sidecar.DaemonMethod{
			{
				Name: sidecar.HarnessDaemonMethodInstructionsShow,
				Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					calls.stateLock.Lock()
					defer calls.stateLock.Unlock()
					calls.names = append(calls.names, sidecar.HarnessDaemonMethodInstructionsShow)
					calls.confirmed = append(calls.confirmed, call.Confirmed)
					return current, decodeUrParams(call, &calls.show)
				},
			},
			{
				Name:    sidecar.HarnessDaemonMethodInstructionsSet,
				Confirm: true,
				Handler: func(ctx context.Context, call *sidecar.DaemonCall) (any, error) {
					calls.stateLock.Lock()
					defer calls.stateLock.Unlock()
					calls.names = append(calls.names, sidecar.HarnessDaemonMethodInstructionsSet)
					calls.confirmed = append(calls.confirmed, call.Confirmed)
					return nil, decodeUrParams(call, &calls.set)
				},
			},
		} {
			if err := daemon.RegisterMethod(method); err != nil {
				t.Fatal(err)
			}
		}
	})
	cli, _, _ := newTestUrCli(daemon.socketPath)
	return cli
}

// Both forms dispatch to the standing-instructions show method. The bytes go
// to the controlling terminal, without terminal control sequences.
func TestUrHarnessInstructionsShowRoutes(t *testing.T) {
	calls := &testUrHarnessInstructionsCalls{}
	cli := testUrHarnessInstructionsDaemon(t, &sidecar.HarnessInstructions{Text: "Reread the diff.\n\x1b[0m"}, calls)
	tty := &testTty{}
	cli.openTty = func() (urTty, error) { return tty, nil }
	for _, args := range [][]string{
		{"ur", "harness", "instructions"},
		{"ur", "harness", "instructions", "show", "--network=personal"},
	} {
		if code := cli.main(t.Context(), args); code != urExitOk {
			t.Fatalf("%v exited %d: %s", args, code, cli.stderr)
		}
	}
	if shown := tty.written.String(); !strings.Contains(shown, "Reread the diff.\n") || strings.Contains(shown, "\x1b") {
		t.Fatalf("terminal output: %q", shown)
	}
	if out := cli.stdout.(interface{ String() string }).String(); out != "" {
		t.Fatalf("private text was written to stdout: %q", out)
	}
	calls.stateLock.Lock()
	defer calls.stateLock.Unlock()
	if !slices.Equal(calls.names, []string{sidecar.HarnessDaemonMethodInstructionsShow, sidecar.HarnessDaemonMethodInstructionsShow}) ||
		calls.show.Network != "personal" {
		t.Fatalf("the show requests were %v, %+v", calls.names, calls.show)
	}
}

// An edit preloads the exact bytes, asks the terminal, and only then sends the
// confirmed replacement together with the vault and original text.
func TestUrHarnessInstructionsEditConfirmation(t *testing.T) {
	testUrHarnessInstructionsEdit(t, "yes", true)
}

// Declining on the controlling terminal leaves the vault untouched.
func TestUrHarnessInstructionsEditDecline(t *testing.T) {
	testUrHarnessInstructionsEdit(t, "no", false)
}

// Exercises an edit through its terminal confirmation and the daemon client.
func testUrHarnessInstructionsEdit(t *testing.T, terminalLine string, saves bool) {
	t.Helper()
	live := &sidecar.HarnessInstructions{Text: "  Old\r\n", VaultId: sidecar.NewId(), MaxByteCount: 8192}
	calls := &testUrHarnessInstructionsCalls{}
	cli := testUrHarnessInstructionsDaemon(t, live, calls)
	tty := &testTty{lines: []string{terminalLine}}
	cli.openTty = func() (urTty, error) { return tty, nil }
	cli.getenv = func(name string) string {
		if name == "EDITOR" {
			return "a-local-editor --terminal"
		}
		return ""
	}
	var editPath string
	const edited = "Keep the café results.\n\tInclude the appendix.\n"
	editor := func(ctx context.Context, name, path string) error {
		editPath = path
		text, err := os.ReadFile(path)
		if err != nil || string(text) != live.Text || name != "a-local-editor --terminal" {
			t.Fatalf("the editor opened %q, %q, %v", text, name, err)
		}
		info, err := os.Stat(path)
		if err != nil || (runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0) {
			t.Fatalf("the editor's file is not private: %v, %v", info, err)
		}
		if err := os.WriteFile(path+"~", text, 0o600); err != nil {
			return err
		}
		return os.WriteFile(path, []byte(edited), 0o600)
	}
	if err := runUrHarnessInstructionsOn(t.Context(), cli,
		docopt.Opts{"<show_or_edit>": "edit", "--network": "personal"}, editor); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(editPath)); !os.IsNotExist(err) {
		t.Fatalf("editor directory and backups were kept: %v", err)
	}
	if shown := tty.written.String(); !strings.Contains(shown, `Keep the café results.\n`) || !strings.Contains(shown, "Save these instructions for new runs?") {
		t.Fatalf("terminal output: %q", shown)
	}
	calls.stateLock.Lock()
	defer calls.stateLock.Unlock()
	if !saves {
		if len(calls.names) != 1 {
			t.Fatalf("a declined edit wrote to the vault: %v", calls.names)
		}
		return
	}
	if !slices.Equal(calls.names, []string{sidecar.HarnessDaemonMethodInstructionsShow, sidecar.HarnessDaemonMethodInstructionsSet}) ||
		!slices.Equal(calls.confirmed, []bool{false, true}) || calls.set.Network != "personal" ||
		calls.set.VaultId != live.VaultId || calls.set.Before == nil || *calls.set.Before != live.Text ||
		calls.set.Text == nil || *calls.set.Text != edited {
		t.Fatalf("the edit was sent as %v, %v, %+v", calls.names, calls.confirmed, calls.set)
	}
}

// Confirmation shows line endings, invisible code points and literal escapes
// separately, so two different underlying edits cannot share a preview.
func TestUrHarnessInstructionsExactPreview(t *testing.T) {
	var output bytes.Buffer
	if err := printUrHarnessInstructionsPreview(&output, "café \"quoted\"\u202e\t\\u202e\u00a0\r\nlast\u200b\u034f\ufe0f"); err != nil {
		t.Fatal(err)
	}
	want := `"café \"quoted\"\u202e\t\\u202e\u00a0\r\n"` + "\n" + `"last\u200b\u034f\ufe0f"` + "\n"
	if output.String() != want {
		t.Fatalf("preview was %q, want %q", output.String(), want)
	}
}

// Without a controlling terminal, a piped yes cannot open the editor or send
// an instruction request, and invalid output does not survive on disk.
func TestUrHarnessInstructionsEditFailures(t *testing.T) {
	cli, _, stderr := newTestUrCli("")
	cli.stdin = strings.NewReader("yes\n")
	if code := cli.main(t.Context(), []string{"ur", "harness", "instructions", "edit"}); code == urExitOk ||
		!strings.Contains(stderr.String(), "/dev/tty") {
		t.Fatalf("edit without terminal exited %d: %s", code, stderr)
	}
	failed := errors.New("editor failed")
	for _, row := range []struct {
		name string
		text string
		err  error
	}{
		{name: "editor failure", err: failed},
		{name: "too large", text: "abcde", err: sidecar.ErrHarnessInstructionsInvalid},
		{name: "invalid utf-8", text: "\xff", err: sidecar.ErrHarnessInstructionsInvalid},
	} {
		var editPath string
		_, err := editUrHarnessInstructions(t.Context(), "test-editor", &sidecar.HarnessInstructions{MaxByteCount: 4},
			func(ctx context.Context, _ string, path string) error {
				editPath = path
				if row.err == failed {
					return failed
				}
				return os.WriteFile(path, []byte(row.text), 0o600)
			})
		if !errors.Is(err, row.err) {
			t.Fatalf("%s: edit returned %v", row.name, err)
		}
		if _, err := os.Stat(filepath.Dir(editPath)); !os.IsNotExist(err) {
			t.Fatalf("%s: failed edit was kept: %v", row.name, err)
		}
	}
}
