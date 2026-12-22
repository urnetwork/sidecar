package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// Only the admitted surface can supply raw keys. No current repository
// implies no preselection from the environment.
type testTemplateTty struct {
	urTty
	closed bool
	raw    bytes.Buffer
}

func (self *testTemplateTty) Close() error { self.closed = true; return nil }

func (self *testTemplateTty) chooseTemplate(ctx context.Context, cli *urCli) (bool, error) {
	chunks := make(chan []byte, 2)
	chunks <- []byte("\r")
	chunks <- []byte("\x04")
	close(chunks)
	return true, cli.templateKeys(ctx, &urHarnessConsoleTerminal{output: &self.raw}, urHarnessConsoleSize{columns: 80, rows: 14}, chunks)
}

// A separate direct command and /templates use the same attended state
// without treating terminal answers as instructions to a model.
func TestUrProgramTemplateBareConsole(t *testing.T) {
	cli, stdout, stderr := newTestUrCli("")
	tty := &testTemplateTty{}
	opened := 0
	cli.openTty = func() (urTty, error) { opened++; return tty, nil }
	cli.getenv = func(string) string { return "" }
	cli.stdinIsTerminal = func() bool { return false }
	cli.stdoutIsTerminal = func() bool { return true }
	argv := []string{"ur", "program", "new", "--template"}
	if code := cli.main(t.Context(), argv); code == urExitOk || opened != 0 {
		t.Fatal("piped input opened the picker", code)
	}
	stderr.Reset()
	cli.stdinIsTerminal = func() bool { return true }
	if code := cli.main(t.Context(), argv); code != urExitOk || opened != 1 || !tty.closed || stdout.Len() != 0 || !strings.Contains(tty.raw.String(), "Templates") || !strings.Contains(tty.raw.String(), "Repository") {
		t.Fatalf("code %d opened %d closed %t screen %q stderr %q", code, opened, tty.closed, tty.raw.String(), stderr.String())
	}
}
