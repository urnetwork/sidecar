//go:build darwin || linux

// Exercises normal command dispatch with a test-owned Unix terminal and a synthetic view.
package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"runtime"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/creack/pty"
	"github.com/urnetwork/sidecar"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const (
	testUrHarnessConsoleLocalPasteStart = "\x1b[200~first\n\xc3"
	testUrHarnessConsoleLocalPasteEnd   = "\xa9\x1b[201~"
	testUrHarnessConsoleLocalDraft      = "first\né"
)

// Drives both ordinary command forms through the admitted PTY, raw input, redraw and detach.
func TestUrHarnessConsoleLocalTerminal(t *testing.T) {
	if path := os.Getenv(testUrHarnessConsoleUnixPty); path != "" {
		testUrHarnessConsoleLocalChild(t, path)
		return
	}

	initialSize := urHarnessConsoleSize{columns: 24, rows: 6}
	resized := urHarnessConsoleSize{columns: 10, rows: 4}
	frame := urHarnessConsoleFrame{sessionName: "fixture"}
	drafted := frame
	drafted.draft = testUrHarnessConsoleLocalDraft
	drafted.draftCursor = utf8.RuneCountInString(drafted.draft)
	want := urConsoleEnterScreen + urConsoleEnablePaste +
		frame.layout(initialSize, "").screen() + drafted.layout(initialSize, "").screen() + drafted.layout(resized, "").screen() +
		urConsoleDisablePaste + urConsoleResetStyle + urConsoleShowCursor + urConsoleLeaveScreen
	for _, form := range []string{"bare", "harness"} {
		master, slave := testUrHarnessConsoleUnixOpenPTY(t)
		if err := pty.Setsize(slave, &pty.Winsize{Cols: uint16(initialSize.columns), Rows: uint16(initialSize.rows)}); err != nil {
			t.Fatal(err)
		}
		child := testUrHarnessConsoleUnixStart(t, slave, form)
		masterFd := int(master.Fd())
		if err := unix.SetNonblock(masterFd, true); err != nil {
			t.Fatal(err)
		}
		write := func(input string) {
			t.Helper()
			if n, err := unix.Write(masterFd, []byte(input)); err != nil || n != len(input) {
				t.Fatalf("%s: PTY input wrote %d of %d: %v", form, n, len(input), err)
			}
		}
		child.step(t, 'R')
		write(testUrHarnessConsoleLocalPasteStart)
		child.step(t, '1')
		write(testUrHarnessConsoleLocalPasteEnd)
		child.step(t, '2')
		if err := pty.Setsize(slave, &pty.Winsize{Cols: uint16(resized.columns), Rows: uint16(resized.rows)}); err != nil {
			t.Fatal(err)
		}
		child.step(t, 'S')
		write("\x04")
		child.wait(t)
		testUrHarnessConsoleUnixScreen(t, masterFd, want)
	}
}

// Runs ordinary CLI dispatch with only the disposable display and synthetic view registered.
func testUrHarnessConsoleLocalChild(t *testing.T, path string) {
	ctx, _, report := testUrHarnessConsoleUnixChildContext(t, path)
	output := testUrHarnessConsoleLocalOpen(t, path, os.O_WRONLY)
	inputFd, outputFd := int(os.Stdin.Fd()), int(output.Fd())
	before, err := term.GetState(inputFd)
	if err != nil {
		t.Fatal(err)
	}
	flags := func() [2]int {
		var status [2]int
		for index, fd := range [2]int{inputFd, outputFd} {
			value, err := unix.FcntlInt(uintptr(fd), unix.F_GETFL, 0)
			if err != nil {
				t.Fatal(err)
			}
			status[index] = value
		}
		return status
	}
	beforeFlags := flags()
	inherited, err := os.Stdin.Stat()
	if err != nil {
		t.Fatal(err)
	}
	cli := newUrCli()
	if cli.harnessConsole != nil {
		t.Fatal("the stock CLI registered a console without its display and session owners")
	}
	var stderr strings.Builder
	cli.stdout = output
	cli.stderr = &stderr
	cli.stdoutIsTerminal = func() bool { return isTerminal(output) }
	cli.openTty = func() (urTty, error) {
		t.Fatal("the admitted CLI opened the legacy line input")
		return nil, nil
	}
	cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		t.Fatal("the synthetic console reached a daemon")
		return nil, nil
	}
	cli.spawnDaemon = func([]string) error {
		t.Fatal("the synthetic console tried to start a daemon")
		return nil
	}
	args := []string{"ur", "--instance=console-fixture"}
	want := urHarnessConsoleArgs{instance: "console-fixture"}
	if os.Getenv(testUrHarnessConsoleUnixCase) == "harness" {
		args = append(args, "harness", "--network=fixture-net", "--agent=fixture-agent", "--model=fixture-model")
		want.network = "fixture-net"
		want.agentName = "fixture-agent"
		want.modelName = "fixture-model"
	}
	displayCalls, runCalls := 0, 0
	var chunks <-chan []byte
	var resizes <-chan struct{}
	cli.harnessConsole = newUrHarnessConsoleLocal(
		func(_ context.Context, stdin, stdout *os.File) bool {
			displayCalls++
			for _, opened := range []*os.File{stdin, stdout} {
				info, err := opened.Stat()
				if err != nil || !os.SameFile(info, inherited) {
					t.Fatalf("display owner received a different terminal: %v", err)
				}
			}
			if stdin == stdout || stdin == os.Stdin || stdout == output {
				t.Fatal("display owner did not receive independently opened handles")
			}
			return true
		},
		func(ctx context.Context, terminal *urHarnessConsoleTerminal, size urHarnessConsoleSize, args urHarnessConsoleArgs, input <-chan []byte) error {
			runCalls++
			raw, err := term.GetState(inputFd)
			if err != nil || raw == nil || testUrHarnessConsolePtyAttributesRestored(before, raw) {
				t.Fatalf("console did not enter raw mode: %v", err)
			}
			if args != want || size != (urHarnessConsoleSize{columns: 24, rows: 6}) {
				t.Fatalf("console args %+v, size %+v", args, size)
			}
			chunks, resizes = input, terminal.resizes
			return testUrHarnessConsoleLocalView(t, ctx, terminal, size, input, report)
		},
	)
	if exit := cli.main(ctx, args); exit != urExitOk || displayCalls != 1 || runCalls != 1 || stderr.Len() != 0 {
		t.Fatalf("exit %d, display checks %d, view runs %d, stderr %q", exit, displayCalls, runCalls, stderr.String())
	}
	after, err := term.GetState(inputFd)
	afterFlags := flags()
	if err != nil || !testUrHarnessConsolePtyAttributesRestored(before, after) || afterFlags != beforeFlags {
		t.Fatalf("restored terminal attributes %v, inherited flags %v before and %v after: %v",
			testUrHarnessConsolePtyAttributesRestored(before, after), beforeFlags, afterFlags, err)
	}
	if _, open := <-chunks; open {
		t.Fatal("input was still open after CLI exit")
	}
	for range resizes {
	}
}

// Uses the shared input and frame logic with no owner for prompt or tool intents.
func testUrHarnessConsoleLocalView(t *testing.T, ctx context.Context, terminal *urHarnessConsoleTerminal, size urHarnessConsoleSize, input <-chan []byte, report *os.File) error {
	decoder := newUrHarnessConsoleDecoder(64)
	defer decoder.close()
	view := urHarnessConsoleInputView{lifetime: decoder.lifetime, frame: urHarnessConsoleFrame{sessionName: "fixture"}}
	var detach urHarnessConsoleIntent
	feed := func(want string) error {
		var data []byte
		for len(data) < len(want) {
			select {
			case <-ctx.Done():
				return ctx.Err()
			case chunk, open := <-input:
				if !open {
					return io.ErrUnexpectedEOF
				}
				data = append(data, chunk...)
			}
		}
		if string(data) != want {
			t.Fatalf("raw input %q, want %q", data, want)
		}
		decoder.feed(data, func(event *urHarnessConsoleInputEvent) {
			intent := view.apply(event)
			switch intent.kind {
			case urHarnessIntentNone:
			case urHarnessIntentDetach:
				detach = intent
			default:
				t.Fatalf("the synthetic view issued intent %d", intent.kind)
			}
		})
		return nil
	}
	paint := func() error { return terminal.write(view.frame.layout(size, "").screen()) }
	if err := paint(); err != nil {
		return err
	}
	testUrHarnessConsoleUnixReport(t, report, 'R')
	if err := feed(testUrHarnessConsoleLocalPasteStart); err != nil {
		return err
	}
	if view.frame.draft != "" {
		t.Fatal("an incomplete paste reached the draft")
	}
	testUrHarnessConsoleUnixReport(t, report, '1')
	if err := feed(testUrHarnessConsoleLocalPasteEnd); err != nil {
		return err
	}
	if view.frame.draft != testUrHarnessConsoleLocalDraft {
		t.Fatalf("paste produced draft %q", view.frame.draft)
	}
	if err := paint(); err != nil {
		return err
	}
	testUrHarnessConsoleUnixReport(t, report, '2')
	select {
	case <-ctx.Done():
		return ctx.Err()
	case _, open := <-terminal.resizes:
		if !open {
			return io.ErrUnexpectedEOF
		}
	}
	size, err := terminal.size()
	if err != nil || size != (urHarnessConsoleSize{columns: 10, rows: 4}) {
		t.Fatalf("resized PTY %+v: %v", size, err)
	}
	if err := paint(); err != nil {
		return err
	}
	testUrHarnessConsoleUnixReport(t, report, 'S')
	if err := feed("\x04"); err != nil {
		return err
	}
	if detach.kind != urHarnessIntentDetach || detach.text != testUrHarnessConsoleLocalDraft ||
		detach.cursor != utf8.RuneCountInString(testUrHarnessConsoleLocalDraft) {
		t.Fatalf("detach intent %+v", detach)
	}
	return nil
}

// Refuses each ineligible pair on a native controlling PTY before a mode write.
func TestUrHarnessConsoleLocalDeclinesUnowned(t *testing.T) {
	if path := os.Getenv(testUrHarnessConsoleUnixPty); path != "" {
		testUrHarnessConsoleLocalDeclinesChild(t, path)
		return
	}
	master, slave := testUrHarnessConsoleUnixOpenPTY(t)
	child := testUrHarnessConsoleUnixStart(t, slave, "")
	child.wait(t)
	masterFd := int(master.Fd())
	if err := unix.SetNonblock(masterFd, true); err != nil {
		t.Fatal(err)
	}
	testUrHarnessConsoleUnixScreen(t, masterFd, "")
}

// Checks stream identity, file access and declined display authority without running a view.
func testUrHarnessConsoleLocalDeclinesChild(t *testing.T, path string) {
	ctx, _, _ := testUrHarnessConsoleUnixChildContext(t, path)
	output := testUrHarnessConsoleLocalOpen(t, path, os.O_WRONLY)
	readOnly := testUrHarnessConsoleLocalOpen(t, path, os.O_RDONLY)
	master, foreign := testUrHarnessConsoleUnixOpenPTY(t)
	pipeReader, pipeWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer pipeReader.Close()
	defer pipeWriter.Close()
	before, err := term.GetState(int(os.Stdin.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	run := func(context.Context, *urHarnessConsoleTerminal, urHarnessConsoleSize, urHarnessConsoleArgs, <-chan []byte) error {
		t.Fatal("the console ran without an eligible terminal and display owner")
		return nil
	}
	if newUrHarnessConsoleLocal(nil, run) != nil || newUrHarnessConsoleLocal(func(context.Context, *os.File, *os.File) bool {
		return true
	}, nil) != nil {
		t.Fatal("the local entry accepted a missing owner")
	}
	for _, c := range []struct {
		name         string
		input        io.Reader
		output       io.Writer
		displayCalls int
		cancel       bool
	}{
		{name: "stdin pipe", input: pipeReader, output: output},
		{name: "stdout pipe", input: os.Stdin, output: pipeWriter},
		{name: "mismatched terminals", input: os.Stdin, output: foreign},
		{name: "foreign terminal", input: foreign, output: foreign},
		{name: "pty master", input: master, output: master},
		{name: "unreadable input", input: output, output: output},
		{name: "unwritable output", input: os.Stdin, output: readOnly},
		{name: "unclaimed display", input: os.Stdin, output: output, displayCalls: 1},
		{name: "canceled during display check", input: os.Stdin, output: output, displayCalls: 1, cancel: true},
	} {
		caseCtx, cancel := context.WithCancel(ctx)
		cli, _, _ := newTestUrCli("console-fixture")
		cli.stdin, cli.stdout = c.input, c.output
		cli.stdinIsTerminal = func() bool { return true }
		cli.stdoutIsTerminal = func() bool { return true }
		calls := 0
		cli.harnessConsole = newUrHarnessConsoleLocal(func(context.Context, *os.File, *os.File) bool {
			calls++
			if c.cancel {
				cancel()
			}
			return false
		}, run)
		handled, err := cli.tryHarnessConsole(caseCtx, urHarnessConsoleArgs{})
		cancel()
		var wantErr error
		if c.cancel {
			wantErr = context.Canceled
		}
		if handled != c.cancel || !errors.Is(err, wantErr) || calls != c.displayCalls {
			t.Errorf("%s: handled %v, err %v, display checks %d", c.name, handled, err, calls)
		}
	}
	after, err := term.GetState(int(os.Stdin.Fd()))
	if err != nil || !testUrHarnessConsolePtyAttributesRestored(before, after) {
		t.Fatalf("unclaimed terminal attributes changed: %v", err)
	}
	if runtime.GOOS == "linux" {
		testUrHarnessConsoleLocalControlHandoff(t, ctx, output, master, foreign, run)
	}
}

// Switches the private session's controlling tty during admission and verifies both terminals.
func testUrHarnessConsoleLocalControlHandoff(
	t *testing.T,
	ctx context.Context,
	output, nextMaster, nextSlave *os.File,
	run urHarnessConsoleLocalRun,
) {
	t.Helper()
	previousFd := int(os.Stdin.Fd())
	nextFd := int(nextSlave.Fd())
	// Both slaves can host a viewport, and the replacement will own the foreground group.
	for _, slave := range []*os.File{os.Stdin, nextSlave} {
		if err := pty.Setsize(slave, &pty.Winsize{Cols: 16, Rows: 4}); err != nil {
			t.Fatal(err)
		}
	}
	var previousStat, nextStat unix.Stat_t
	if err := unix.Fstat(previousFd, &previousStat); err != nil {
		t.Fatal(err)
	}
	if err := unix.Fstat(nextFd, &nextStat); err != nil {
		t.Fatal(err)
	}
	if previousStat.Rdev == nextStat.Rdev {
		t.Fatal("handoff requires two distinct PTYs")
	}
	liveDevice, err := urHarnessConsoleControllingDevice()
	if err != nil || liveDevice != uint32(previousStat.Rdev) {
		t.Fatalf("handoff must start on the inherited disposable PTY: %v", err)
	}
	previousState, err := term.GetState(previousFd)
	if err != nil {
		t.Fatal(err)
	}
	nextState, err := term.GetState(nextFd)
	if err != nil {
		t.Fatal(err)
	}

	// Linux notifies the old foreground group when its private session leader detaches.
	hangups := make(chan os.Signal, 1)
	signal.Notify(hangups, unix.SIGHUP)
	detach := func(device uint32) error {
		current, err := urHarnessConsoleControllingDevice()
		if err != nil {
			return err
		}
		if current != device {
			return unix.ENOTTY
		}
		tty, err := os.OpenFile(urHarnessConsoleControllingPath, os.O_RDONLY|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
		if err != nil {
			return err
		}
		defer tty.Close()
		if err := unix.IoctlSetInt(int(tty.Fd()), unix.TIOCNOTTY, 0); err != nil {
			return err
		}
		select {
		case <-hangups:
			return nil
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	attached := false
	defer func() {
		if attached {
			if err := detach(uint32(nextStat.Rdev)); err != nil {
				t.Errorf("release the replacement controlling PTY: %v", err)
				return
			}
		}
		signal.Stop(hangups)
	}()
	cli, _, _ := newTestUrCli("console-fixture")
	cli.stdin, cli.stdout = os.Stdin, output
	cli.stdinIsTerminal = func() bool { return isTerminal(os.Stdin) }
	cli.stdoutIsTerminal = func() bool { return isTerminal(output) }
	checked := 0
	cli.harnessConsole = newUrHarnessConsoleLocal(func(context.Context, *os.File, *os.File) bool {
		checked++
		if err := detach(uint32(previousStat.Rdev)); err != nil {
			t.Fatalf("detach the private controlling PTY: %v", err)
		}
		if err := unix.IoctlSetInt(nextFd, unix.TIOCSCTTY, 0); err != nil {
			t.Fatalf("attach the replacement controlling PTY: %v", err)
		}
		attached = true
		device, err := urHarnessConsoleControllingDevice()
		foreground, groupErr := unix.IoctlGetInt(nextFd, unix.TIOCGPGRP)
		if err != nil || groupErr != nil || device != uint32(nextStat.Rdev) || foreground != unix.Getpgrp() {
			t.Fatalf("replacement device %d, foreground %d: %v", device, foreground, errors.Join(err, groupErr))
		}
		return true
	}, run)
	if handled, err := cli.tryHarnessConsole(ctx, urHarnessConsoleArgs{}); handled || err != nil || checked != 1 {
		t.Fatalf("handoff handled %v, display checks %d: %v", handled, checked, err)
	}
	for _, check := range []struct {
		fd    int
		state *term.State
	}{
		{fd: previousFd, state: previousState},
		{fd: nextFd, state: nextState},
	} {
		state, err := term.GetState(check.fd)
		if err != nil || !testUrHarnessConsolePtyAttributesRestored(check.state, state) {
			t.Fatalf("handoff changed PTY attributes on fd %d: %v", check.fd, err)
		}
	}
	masterFd := int(nextMaster.Fd())
	if err := unix.SetNonblock(masterFd, true); err != nil {
		t.Fatal(err)
	}
	testUrHarnessConsoleUnixScreen(t, masterFd, "")
}

// Opens another description of the already verified synthetic slave.
func testUrHarnessConsoleLocalOpen(t *testing.T, path string, access int) *os.File {
	t.Helper()
	file, err := os.OpenFile(path, access|unix.O_NOCTTY|unix.O_NONBLOCK, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { file.Close() })
	return file
}
