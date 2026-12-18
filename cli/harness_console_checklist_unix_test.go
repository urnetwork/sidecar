//go:build darwin || linux

// A real controlling terminal verifies raw keys, resize handling, cancellation and terminal restoration.
package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"github.com/creack/pty"
	"golang.org/x/term"
)

// Each observed complete frame is a barrier before the next key or resize.
func TestInstallChecklistPty(t *testing.T) {
	if path := os.Getenv(testUrHarnessConsoleUnixPty); path != "" {
		ctx, cancel, _ := testUrHarnessConsoleUnixChildContext(t, path)
		defer cancel()
		original, err := term.GetState(int(os.Stdin.Fd()))
		if err != nil {
			t.Fatal(err)
		}
		cli, _, home, state, _ := testInstallBatch(t)
		for _, name := range []string{"claude", "codex"} {
			testInstallFile(t, home+"/.local/bin/"+name, "", 0o700)
		}
		cli.openTty = openOsTty
		cli.getenv = func(string) string { return "" }
		for _, want := range []int{0, 130} {
			if got := cli.main(ctx, []string{"ur", "install"}); got != want {
				t.Fatalf("exit %d, want %d: %s", got, want, cli.stderr)
			}
			after, err := term.GetState(int(os.Stdin.Fd()))
			if err != nil || !testUrHarnessConsolePtyAttributesRestored(original, after) {
				t.Fatal("terminal attributes not restored")
			}
			if entries, err := os.ReadDir(state); err != nil || len(entries) != 0 {
				t.Fatalf("cancelled install wrote to %s", state)
			}
		}
		return
	}
	master, slave := testUrHarnessConsoleUnixOpenPty(t)
	resize := func(cols uint16) {
		if err := pty.Setsize(slave, &pty.Winsize{Cols: cols, Rows: 24}); err != nil {
			t.Fatal(err)
		}
	}
	resize(100)
	child := testUrHarnessConsoleUnixStart(t, master, slave, "checklist")
	frame := func(want string) {
		var out strings.Builder
		for !strings.Contains(out.String(), "Esc cancel") {
			var data [256]byte
			n, err := master.Read(data[:])
			if err != nil {
				t.Fatal(err)
			}
			out.Write(data[:n])
		}
		if !strings.Contains(out.String(), want) {
			t.Fatalf("missing %q: %s", want, out.String())
		}
	}
	send := func(text string) {
		if _, err := io.WriteString(master, text); err != nil {
			t.Fatal(err)
		}
	}
	frame("> [x] claude")
	resize(120)
	frame("> [x] claude")
	send("\x1b[B")
	frame("> [x] codex")
	send(" ")
	frame("> [ ] codex")
	send("\x1b")
	frame("> [x] claude")
	send("\x03")
	child.wait(t)
}
