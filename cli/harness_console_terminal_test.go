// Checks terminal ownership and frame placement using supplied session events.

package cli

import (
	"context"
	"errors"
	"io"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"unicode/utf8"

	"github.com/creack/pty"
	"github.com/urnetwork/sidecar"
	"golang.org/x/term"
)

// Adapts a supplied write, including its byte count, to io.Writer.
type testUrHarnessConsoleWriter func(string) (int, error)

// Forwards the supplied bytes to the scripted terminal write.
func (self testUrHarnessConsoleWriter) Write(p []byte) (int, error) {
	return self(string(p))
}

// The one call ur harness makes before its console: whether the session needs a vault made (harnessRecordVault). The
// daemon that refuses it is asked nothing more, and any other dial ends the test with words.
func testUrHarnessConsoleDial(t *testing.T, args []string, words string) func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
	asked := false
	return func(_ context.Context, _ string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
		if asked || hello.Mode != sidecar.DaemonModeControl {
			t.Fatal(words)
		}
		asked = true
		return nil, &sidecar.DaemonHelloRefusal{Code: sidecar.DaemonHelloErrorVersionSkew, Version: "fixture"}
	}
}

// None of these routes may try to acquire the full-screen terminal.
func TestUrHarnessConsolePreservesCommandRoutes(t *testing.T) {
	for _, c := range []struct {
		name      string
		args      []string
		stdinTty  bool
		stdoutTty bool
		mode      string
		// asks first whether the session needs a vault made
		vault     bool
		instance  string
		code      int
		out       string
		diagnosis string
	}{
		{name: "two pipes print help", code: urExitOk, out: "Start here:"},
		{name: "piped input prints help with terminal output", stdoutTty: true, code: urExitOk, out: "Start here:"},
		{name: "redirected output prints help", stdinTty: true, code: urExitOk, out: "Start here:"},
		{name: "two terminals print help", stdinTty: true, stdoutTty: true, code: urExitOk, out: "Start here:"},
		{name: "ur mcp uses MCP", args: []string{"mcp"}, mode: sidecar.DaemonModeMcp, code: urExitFailed},
		{name: "plain by itself is nothing", args: []string{"--plain"}, stdinTty: true, stdoutTty: true, code: urExitUsage, diagnosis: "ur has no command \"--plain\""},
		{name: "plain of an instance", args: []string{"harness", "--plain", "--instance", "console-fixture"}, stdinTty: true, stdoutTty: true,
			mode: sidecar.DaemonModeControl, vault: true, instance: "console-fixture", code: urExitFailed},
		{name: "explicit plain", args: []string{"harness", "--plain"}, stdinTty: true, stdoutTty: true, mode: sidecar.DaemonModeControl, vault: true, code: urExitFailed},
		{name: "no prompt on redirected input", args: []string{"harness"}, code: urExitUsage, diagnosis: "standard input has no prompt"},
		{name: "a prompt", args: []string{"harness", "add them up"}, stdinTty: true, stdoutTty: true, mode: sidecar.DaemonModeControl, vault: true, code: urExitFailed},
		{name: "explicit redirected output", args: []string{"harness"}, stdinTty: true, mode: sidecar.DaemonModeControl, vault: true, code: urExitFailed},
		{name: "json", args: []string{"harness", "--json"}, stdinTty: true, stdoutTty: true, mode: sidecar.DaemonModeControl, vault: true, code: urExitFailed},
		{name: "conflicting output modes", args: []string{"harness", "--plain", "--json"}, stdinTty: true, stdoutTty: true,
			code: urExitUsage, diagnosis: "Usage:"},
		{name: "global help", args: []string{"help"}, stdinTty: true, stdoutTty: true, code: urExitOk, out: "Start here:"},
		{name: "harness help", args: []string{"harness", "--help"}, stdinTty: true, stdoutTty: true, code: urExitOk, out: "[--plain | --json]"},
		{name: "enclave plain", args: []string{"harness", "--enclave=build1", "--plain"}, stdinTty: true, stdoutTty: true,
			code: urExitFailed, diagnosis: errUrNoTty.Error()},
		{name: "runs subcommand", args: []string{"harness", "runs", "--size"}, stdinTty: true, stdoutTty: true,
			mode: sidecar.DaemonModeControl, code: urExitFailed},
	} {
		cli, stdout, stderr := newTestUrCli("console-fixture")
		cli.getenv = func(string) string { return "fixture-default" }
		cli.stdinIsTerminal = func() bool { return c.stdinTty }
		cli.stdoutIsTerminal = func() bool { return c.stdoutTty }
		cli.harnessConsole = &urHarnessConsole{
			acquire: func(io.Reader, io.Writer) *urHarnessConsoleTerminal {
				t.Fatalf("%s: acquired the full-screen terminal", c.name)
				return nil
			},
			run: func(context.Context, *urHarnessConsoleTerminal, urHarnessConsoleSize, urHarnessConsoleArgs) error {
				t.Fatalf("%s: ran the full-screen session", c.name)
				return nil
			},
		}
		var modes []string
		cli.dialDaemon = func(ctx context.Context, path string, hello *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			modes = append(modes, hello.Mode)
			return nil, &sidecar.DaemonHelloRefusal{Code: sidecar.DaemonHelloErrorVersionSkew, Version: "fixture"}
		}
		cli.spawnDaemon = func([]string) error {
			t.Fatalf("%s: tried to start a daemon", c.name)
			return nil
		}
		code := cli.main(context.Background(), append([]string{"ur"}, c.args...))
		instance := c.instance
		if instance == "" {
			instance = "fixture-default"
		}
		if code != c.code || cli.instance != instance {
			t.Errorf("%s: exit %d, instance %q, stderr %q", c.name, code, cli.instance, stderr.String())
		}
		var wantModes []string
		if c.mode != "" {
			wantModes = []string{c.mode}
		}
		if c.vault {
			wantModes = append(wantModes, sidecar.DaemonModeControl)
		}
		if c.stdoutTty && c.code == urExitFailed {
			// a command that ran asks then whether a network needs a newer version (cmd_newer_version.go), and which
			// programs finished (program_finish_lines.go)
			wantModes = append(wantModes, sidecar.DaemonModeControl, sidecar.DaemonModeControl)
		}
		if !slices.Equal(modes, wantModes) {
			t.Errorf("%s: daemon hello modes %v, expected %v", c.name, modes, wantModes)
		}
		if (c.out == "" && stdout.Len() != 0) || !strings.Contains(stdout.String(), c.out) {
			t.Errorf("%s: stdout %q, expected %q", c.name, stdout.String(), c.out)
		}
		if !strings.Contains(stderr.String(), c.diagnosis) || strings.Contains(stdout.String()+stderr.String(), "\x1b") {
			t.Errorf("%s: unexpected output %q / %q", c.name, stdout.String(), stderr.String())
		}
	}
}

// The line view takes over where either owner or a known display baseline is missing.
func TestUrHarnessConsoleRequiresBothOwners(t *testing.T) {
	for _, scenario := range []string{"no guard", "no runner", "guard declined", "unknown display"} {
		cli, stdout, stderr := newTestUrCli("console-fixture")
		cli.stdinIsTerminal = func() bool { return true }
		cli.stdoutIsTerminal = func() bool { return true }
		acquired, released := false, false
		console := &urHarnessConsole{
			acquire: func(io.Reader, io.Writer) *urHarnessConsoleTerminal {
				acquired = true
				if scenario == "guard declined" {
					return nil
				}
				return &urHarnessConsoleTerminal{
					output: testUrHarnessConsoleWriter(func(string) (int, error) {
						t.Fatalf("%s: wrote to an unowned display", scenario)
						return 0, nil
					}),
					size: func() (urHarnessConsoleSize, error) {
						t.Fatalf("%s: sized an unowned display", scenario)
						return urHarnessConsoleSize{}, nil
					},
					saveAttributes: func() (*term.State, error) { return new(term.State), nil },
					makeRaw: func() error {
						t.Fatalf("%s: changed an unowned terminal", scenario)
						return nil
					},
					restoreAttributes: func(*term.State) error { return nil },
					release: func() error {
						released = true
						return nil
					},
				}
			},
			run: func(context.Context, *urHarnessConsoleTerminal, urHarnessConsoleSize, urHarnessConsoleArgs) error {
				t.Fatalf("%s: ran the full-screen session", scenario)
				return nil
			},
		}
		switch scenario {
		case "no guard":
			console.acquire = nil
		case "no runner":
			console.run = nil
		}
		cli.harnessConsole = console
		cli.openTty = func() (urTty, error) { return nil, errUrNoTty }
		cli.dialDaemon = func(context.Context, string, *sidecar.DaemonHello) (*sidecar.DaemonClient, error) {
			return nil, &sidecar.DaemonHelloRefusal{Code: sidecar.DaemonHelloErrorVersionSkew, Version: "fixture"}
		}
		code := cli.main(context.Background(), []string{"ur", "--instance=console-fixture", "harness"})
		wantAcquired := scenario == "guard declined" || scenario == "unknown display"
		if code != urExitFailed || acquired != wantAcquired || released != (scenario == "unknown display") {
			t.Errorf("%s: exit %d, acquired %v, released %v", scenario, code, acquired, released)
		}
		if stdout.Len() != 0 || strings.Contains(stderr.String(), "\x1b") {
			t.Errorf("%s: stdout %q, stderr %q", scenario, stdout.String(), stderr.String())
		}
	}
}

// Cancellation in acquisition or cleanup ends the command and releases an acquired surface.
func TestUrHarnessConsoleCanceledAcquisitionDoesNotFallBack(t *testing.T) {
	for _, fixture := range []struct {
		name       string
		args       []string
		surface    bool
		cancelAt   string
		stopErr    error
		releaseErr error
	}{
		{name: "declined", args: []string{"ur", "harness"}, cancelAt: "acquire"},
		{name: "unowned_harness", args: []string{"ur", "harness"}, surface: true, cancelAt: "acquire"},
		{name: "cleanup_stop", args: []string{"ur", "harness"}, surface: true, cancelAt: "stop"},
		{name: "harness_cleanup_release", args: []string{"ur", "harness"}, surface: true, cancelAt: "release"},
		{name: "harness_cleanup_error", args: []string{"ur", "harness"}, surface: true, cancelAt: "release",
			stopErr: errors.New("fixture stop failure"), releaseErr: errors.New("fixture release failure")},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		cli, stdout, stderr := newTestUrCli("console-fixture")
		cli.stdinIsTerminal = func() bool { return true }
		cli.stdoutIsTerminal = func() bool { return true }
		var cleanup []string
		cleanupStep := func(name string, err error) error {
			cleanup = append(cleanup, name)
			if fixture.cancelAt == name {
				cancel()
			}
			return err
		}
		cli.harnessConsole = &urHarnessConsole{
			acquire: func(io.Reader, io.Writer) *urHarnessConsoleTerminal {
				if fixture.cancelAt == "acquire" {
					cancel()
				}
				if !fixture.surface {
					return nil
				}
				return &urHarnessConsoleTerminal{
					stop:    func() error { return cleanupStep("stop", fixture.stopErr) },
					release: func() error { return cleanupStep("release", fixture.releaseErr) },
				}
			},
			run: func(context.Context, *urHarnessConsoleTerminal, urHarnessConsoleSize, urHarnessConsoleArgs) error {
				t.Fatalf("%s: ran a canceled console session", fixture.name)
				return nil
			},
		}
		cli.dialDaemon = testUrHarnessConsoleDial(t, fixture.args, fixture.name+": a canceled console invocation reached the ordinary daemon route")
		var wantCleanup []string
		if fixture.surface {
			wantCleanup = []string{"stop", "release"}
		}
		wantErr := errors.Join(fixture.stopErr, fixture.releaseErr)
		if wantErr == nil {
			wantErr = context.Canceled
		}
		code := cli.main(ctx, fixture.args)
		cancel()
		if code != urExitFailed || stdout.Len() != 0 || stderr.String() != "ur harness: "+wantErr.Error()+"\n" {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", fixture.name, code, stdout.String(), stderr.String())
		}
		if !slices.Equal(cleanup, wantCleanup) {
			t.Errorf("%s: cleanup %v, expected %v", fixture.name, cleanup, wantCleanup)
		}
	}
}

// The ordinary two-terminal invocation passes parsed options only to the admitted fixture.
func TestUrHarnessConsoleRunsOwnedFixture(t *testing.T) {
	cli, stdout, stderr := newTestUrCli("console-fixture")
	cli.stdinIsTerminal = func() bool { return true }
	cli.stdoutIsTerminal = func() bool { return true }
	size := urHarnessConsoleSize{columns: 24, rows: 4}
	state := new(term.State)
	terminal := &urHarnessConsoleTerminal{
		ownsDisplayBaseline: true,
		output:              stdout,
		size:                func() (urHarnessConsoleSize, error) { return size, nil },
		saveAttributes:      func() (*term.State, error) { return state, nil },
		makeRaw:             func() error { return nil },
		restoreAttributes:   func(*term.State) error { return nil },
	}
	which := []string{}
	cli.harnessConsole = &urHarnessConsole{
		acquire: func(input io.Reader, output io.Writer) *urHarnessConsoleTerminal {
			if input != cli.stdin || output != cli.stdout {
				t.Fatal("acquired a different stream pair")
			}
			return terminal
		},
		run: func(ctx context.Context, got *urHarnessConsoleTerminal, gotSize urHarnessConsoleSize, args urHarnessConsoleArgs) error {
			if got != terminal || gotSize != size {
				t.Fatalf("terminal %p and size %+v", got, gotSize)
			}
			which = append(which, args.instance, args.network, args.agentName, args.modelName)
			return nil
		},
	}
	for _, c := range []struct {
		args []string
		want []string
	}{
		{args: []string{"ur", "--instance=console-fixture", "harness"}, want: []string{"console-fixture", "", "", ""}},
		{args: []string{"ur", "--instance=console-fixture", "harness", "--network=sample", "--agent=reader", "--model=fixture"},
			want: []string{"console-fixture", "sample", "reader", "fixture"}},
	} {
		which = nil
		stdout.Reset()
		cli.dialDaemon = testUrHarnessConsoleDial(t, c.args, "the owned fixture reached the ordinary daemon route")
		code := cli.main(context.Background(), c.args)
		if code != urExitOk || !slices.Equal(which, c.want) || stderr.Len() != 0 {
			t.Fatalf("%v: exit %d, options %v, stderr %q", c.args, code, which, stderr.String())
		}
		if want := urConsoleEnterScreen + urConsoleEnablePaste + urConsoleDisablePaste + urConsoleResetStyle +
			urConsoleShowCursor + urConsoleLeaveScreen; stdout.String() != want {
			t.Errorf("%v: display writes %q", c.args, stdout.String())
		}
	}
}

// Exercises each setup and rollback step with failures and cancellation.
func TestUrHarnessConsoleRestoresEveryAttempt(t *testing.T) {
	fault := errors.New("fixture terminal failure")
	setup := []string{"size", "save", "raw", urConsoleEnterScreen, urConsoleEnablePaste, "run"}
	cleanup := []string{"stop", urConsoleDisablePaste, urConsoleResetStyle, urConsoleShowCursor, urConsoleLeaveScreen, "restore", "release"}
	for _, c := range []struct {
		fail     string
		cancelAt string
		want     []string
		err      error
		handled  bool
	}{
		{fail: "size", want: []string{"size", "stop", "release"}},
		{fail: "empty size", want: []string{"size", "stop", "release"}},
		{cancelAt: "size", want: []string{"size", "stop", "release"}, err: context.Canceled, handled: true},
		{fail: "size", cancelAt: "size", want: []string{"size", "stop", "release"}, err: context.Canceled, handled: true},
		{fail: "save", want: []string{"size", "save", "stop", "release"}},
		{fail: "empty snapshot", want: []string{"size", "save", "stop", "release"}},
		{cancelAt: "save", want: []string{"size", "save", "stop", "release"}, err: context.Canceled, handled: true},
		{fail: "save", cancelAt: "save", want: []string{"size", "save", "stop", "release"}, err: context.Canceled, handled: true},
		{fail: "raw", want: []string{"size", "save", "raw", "stop", "restore", "release"}, err: fault, handled: true},
		{cancelAt: "raw", want: []string{"size", "save", "raw", "stop", "restore", "release"},
			err: context.Canceled, handled: true},
		{fail: urConsoleEnterScreen, want: []string{"size", "save", "raw", urConsoleEnterScreen, "stop", urConsoleResetStyle,
			urConsoleShowCursor, urConsoleLeaveScreen, "restore", "release"}, err: io.ErrShortWrite, handled: true},
		{cancelAt: urConsoleEnterScreen, want: []string{"size", "save", "raw", urConsoleEnterScreen, "stop", urConsoleResetStyle,
			urConsoleShowCursor, urConsoleLeaveScreen, "restore", "release"}, err: context.Canceled, handled: true},
		{fail: urConsoleEnablePaste, want: slices.Concat(setup[:5], cleanup), err: fault, handled: true},
		{cancelAt: urConsoleEnablePaste, want: slices.Concat(setup[:5], cleanup), err: context.Canceled, handled: true},
		{fail: "run", want: slices.Concat(setup, cleanup), err: fault, handled: true},
		{fail: urConsoleDisablePaste, want: slices.Concat(setup, cleanup), err: fault, handled: true},
		{fail: urConsoleResetStyle, want: slices.Concat(setup, cleanup), err: fault, handled: true},
		{fail: "restore", want: slices.Concat(setup, cleanup), err: fault, handled: true},
		{want: slices.Concat(setup, cleanup), handled: true},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		saved := new(term.State)
		var calls []string
		step := func(name string) error {
			calls = append(calls, name)
			if c.cancelAt == name {
				cancel()
			}
			if c.fail == name {
				return fault
			}
			return nil
		}
		var runCtx context.Context
		terminal := &urHarnessConsoleTerminal{
			ownsDisplayBaseline: true,
			output: testUrHarnessConsoleWriter(func(text string) (int, error) {
				err := step(text)
				if err == nil {
					return len(text), nil
				}
				if text == urConsoleEnterScreen {
					return len(text) - 1, nil
				}
				return len(text) - 1, err
			}),
			size: func() (urHarnessConsoleSize, error) {
				if c.fail == "empty size" {
					return urHarnessConsoleSize{}, step("size")
				}
				return urHarnessConsoleSize{columns: 24, rows: 4}, step("size")
			},
			saveAttributes: func() (*term.State, error) {
				if c.fail == "empty snapshot" {
					return nil, step("save")
				}
				return saved, step("save")
			},
			makeRaw: func() error { return step("raw") },
			restoreAttributes: func(state *term.State) error {
				if state != saved {
					t.Errorf("%q: restore received a different snapshot", c.fail)
				}
				return step("restore")
			},
			stop: func() error {
				if runCtx != nil && !errors.Is(runCtx.Err(), context.Canceled) {
					t.Errorf("%q: the input and resize context is still active", c.fail)
				}
				return step("stop")
			},
			release: func() error { return step("release") },
		}
		handled, err := terminal.withSession(ctx, func(ctx context.Context, size urHarnessConsoleSize) error {
			runCtx = ctx
			return step("run")
		})
		cancel()
		if handled != c.handled || !errors.Is(err, c.err) || !slices.Equal(calls, c.want) {
			t.Errorf("failure %q, cancel at %q: handled %v, err %v, calls %q, expected %v/%v/%q",
				c.fail, c.cancelAt, handled, err, calls, c.handled, c.err, c.want)
		}
	}
}

// A normal session exit cancels and joins both producers before restoring display or kernel attributes.
func TestUrHarnessConsoleJoinsFixtureInputAndResize(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		joined := false
		inputDone, resizeDone := make(chan struct{}), make(chan struct{})
		terminal := &urHarnessConsoleTerminal{
			ownsDisplayBaseline: true,
			output: testUrHarnessConsoleWriter(func(text string) (int, error) {
				if text == urConsoleDisablePaste && !joined {
					t.Error("cleanup began before the fixture producers joined")
				}
				return len(text), nil
			}),
			size:              func() (urHarnessConsoleSize, error) { return urHarnessConsoleSize{columns: 4, rows: 1}, nil },
			saveAttributes:    func() (*term.State, error) { return new(term.State), nil },
			makeRaw:           func() error { return nil },
			restoreAttributes: func(*term.State) error { return nil },
			stop: func() error {
				<-inputDone
				<-resizeDone
				joined = true
				return nil
			},
		}
		handled, err := terminal.withSession(context.Background(), func(ctx context.Context, size urHarnessConsoleSize) error {
			for _, done := range []chan struct{}{inputDone, resizeDone} {
				go func() {
					<-ctx.Done()
					close(done)
				}()
			}
			synctest.Wait()
			return nil
		})
		if !handled || err != nil || !joined {
			t.Fatalf("handled %v, err %v, joined %v", handled, err, joined)
		}
	})
}

// The raw frame reserves the bottom corner and moves the cursor with any visual continuation.
func TestUrHarnessConsoleDrawsExactNarrowCells(t *testing.T) {
	for _, c := range []struct {
		draft  string
		cursor int
		rows   int
		screen string
	}{
		{draft: "界e\u0301", cursor: 3, rows: 1, screen: "\x1b[2J\x1b[1;1H界e\u0301\x1b[1;4H"},
		{draft: "ab", cursor: 2, rows: 4, screen: "\x1b[2J\x1b[1;1H> ab\x1b[3;1Hh\x1b[4;1H[Se\x1b[2;1H"},
		{draft: "a界\u0301", cursor: 1, rows: 4, screen: "\x1b[2J\x1b[1;1H> a\x1b[2;1H界\u0301\x1b[3;1Hh\x1b[4;1H[Se\x1b[2;1H"},
		{draft: "a\n界", cursor: 1, rows: 4, screen: "\x1b[2J\x1b[1;1H> a\x1b[2;1H界\x1b[3;1Hh\x1b[4;1H[Se\x1b[1;4H"},
	} {
		frame := urHarnessConsoleFrame{draft: c.draft, draftCursor: c.cursor, hint: "h"}
		layout := frame.layout(urHarnessConsoleSize{columns: 4, rows: c.rows}, "")
		if screen := layout.screen(); screen != c.screen {
			t.Errorf("draft %q and cursor %d, got %q, expected %q", c.draft, c.cursor, screen, c.screen)
		}
	}
}

// Metadata cannot add a fake hint or pill row. The focus starts at the pill's real cell.
func TestUrHarnessConsoleKeepsPillAndHintPositions(t *testing.T) {
	frame := urHarnessConsoleFrame{
		sessionName: "Demo\nSession", contextShare: "12%", hint: "one\nhint", focusedPill: "Model", needsYouCount: 2, running: true,
	}
	layout := frame.layout(urHarnessConsoleSize{columns: 96, rows: 8}, "")
	want := "DemoSession 12% [Session] <Model> [Harness] [Agents] [Balance] [Needs you 2] [Stop]"
	if layout.rows[6] != "onehint" || layout.rows[7] != want || layout.cursorRow != 8 || layout.cursorColumn != 27 {
		t.Fatalf("layout %+v", layout)
	}
	idle := (urHarnessConsoleFrame{}).layout(urHarnessConsoleSize{columns: 96, rows: 4}, "")
	if idle.rows[3] != "[Session] [Model] [Harness] [Agents] [Balance]" || idle.cursorRow != 2 || idle.cursorColumn != 3 {
		t.Fatalf("idle layout %+v", idle)
	}
}

// A typed paste keeps newline text inside the draft and leaves the session and selection alone.
func TestUrHarnessConsolePasteOnlyUpdatesDraft(t *testing.T) {
	frame := urHarnessConsoleFrame{sessionName: "Demo", draft: "aZ", draftCursor: 1, focusedPill: "Model", running: true}
	frame.insertPaste("first\r\nsecond\rthird\x1b\u009b\u202e")
	want := urHarnessConsoleFrame{sessionName: "Demo", draft: "afirst\nsecond\nthirdZ", draftCursor: 19, focusedPill: "Model", running: true}
	if frame != want {
		t.Fatalf("paste produced %+v, expected %+v", frame, want)
	}
}

// The fixture renders the shared printable event, keeps partial multiline draft, and redraws after shrinking.
func TestUrHarnessConsoleRedrawsFixture(t *testing.T) {
	ctx := context.Background()
	event := sidecar.NewHarnessEvent(sidecar.HarnessEventCompactionStart)
	if err := event.SetField("reason", "fixture"); err != nil {
		t.Fatal(err)
	}
	var line strings.Builder
	sidecar.NewHarnessTerminalRenderer(&sidecar.HarnessTerminalRendererArgs{Out: &line}).Render(ctx, event)
	printable := strings.TrimSuffix(line.String(), "\n")
	if printable == "" {
		t.Fatal("the shared event renderer produced no line")
	}

	frame := urHarnessConsoleFrame{
		sessionName: "Demo\nSession", contextShare: "12%", hint: "one\nhint", draft: "aZ", draftCursor: 1, focusedPill: "Model",
	}
	paste := "first\r\nsecond\x1b\u009b\u202e"
	updates := make(chan urHarnessConsoleUpdate, 1)
	resizes := make(chan struct{}, 1)
	size := urHarnessConsoleSize{columns: 54, rows: 6}
	var writes []string
	terminal := &urHarnessConsoleTerminal{
		output: testUrHarnessConsoleWriter(func(text string) (int, error) {
			writes = append(writes, text)
			switch len(writes) {
			case 1:
				updates <- urHarnessConsoleUpdate{event: event}
			case 2:
				updates <- urHarnessConsoleUpdate{paste: &paste}
			case 3:
				size = urHarnessConsoleSize{columns: 30, rows: 4}
				resizes <- struct{}{}
			case 4:
				close(updates)
			default:
				t.Fatal("redrew the fixture without an update")
			}
			return len(text), nil
		}),
		size:    func() (urHarnessConsoleSize, error) { return size, nil },
		resizes: resizes,
	}
	if err := runUrHarnessConsoleViewport(ctx, terminal, size, frame, updates); err != nil {
		t.Fatal(err)
	}
	if len(writes) != 4 {
		t.Fatalf("drew %d frames", len(writes))
	}
	for _, text := range writes {
		if !strings.HasPrefix(text, "\x1b[2J") || strings.ContainsAny(text, "\r\n\u009b\u202e") {
			t.Errorf("frame control or escaping %q", text)
		}
	}
	if strings.Contains(writes[0], printable) || !strings.Contains(writes[1], printable) || !strings.Contains(writes[2], printable) {
		t.Errorf("shared event line %q, frames %q", printable, writes[:3])
	}
	want := "\x1b[2J\x1b[1;1H> afirst\x1b[2;1HsecondZ\x1b[3;1Honehint" +
		"\x1b[4;1H<Model> [Harness] [Agents]\x1b[4;1H"
	if writes[3] != want {
		t.Fatalf("resized frame %q", writes[3])
	}
}

// The viewport keeps a bounded recent tail even when the renderer emits many lines or one very long line.
func TestUrHarnessConsoleBoundsTranscriptTail(t *testing.T) {
	limit := sidecar.DefaultHarnessSettings().OutputByteCount
	transcript := &urHarnessConsoleTranscript{data: make([]byte, 0, limit)}
	checkWrite := func(text string, asBytes bool) {
		t.Helper()
		var n int
		var err error
		if asBytes {
			n, err = transcript.Write([]byte(text))
		} else {
			n, err = io.WriteString(transcript, text)
		}
		if err != nil || n != len(text) || cap(transcript.data) != limit || len(transcript.data) > limit {
			t.Fatalf("write %d of %d, retained %d with capacity %d, err %v", n, len(text), len(transcript.data), cap(transcript.data), err)
		}
		if !utf8.Valid(transcript.data) {
			t.Fatal("the retained tail split a UTF-8 rune")
		}
	}
	checkWrite("old line outside the viewport\n", false)
	chunk := strings.Repeat("word ", 120) + "\n"
	for range 3*limit/len(chunk) + 1 {
		checkWrite(chunk, false)
	}
	if strings.Contains(string(transcript.data), "old line outside the viewport") {
		t.Fatal("the writer retained an evicted line")
	}

	longLine := "discarded prefix " + strings.Repeat("界", limit) + "e\u0301\n"
	checkWrite(longLine, true)
	tail := string(transcript.data)
	if strings.Contains(tail, "discarded prefix") || !strings.HasSuffix(tail, "界e\u0301\n") {
		t.Fatal("the writer lost the end of the oversized line")
	}
	checkWrite("latest visible text\n", false)
	frame := urHarnessConsoleFrame{draft: "held prompt", draftCursor: 4, focusedPill: "Balance"}
	layout := frame.layout(urHarnessConsoleSize{columns: 40, rows: 8}, string(transcript.data))
	screen := layout.screen()
	if !strings.Contains(screen, "e\u0301") || !strings.Contains(screen, "latest visible text") ||
		!strings.Contains(screen, "> held prompt") || !strings.HasSuffix(screen, "\x1b[8;1H<Balance>\x1b[8;1H") {
		t.Fatalf("bounded tail frame %q", screen)
	}
}

// Darwin marks pending input for reprocessing when a fresh slave returns to canonical mode.
func testUrHarnessConsolePtyAttributesRestored(before, after *term.State) bool {
	if before == nil || after == nil {
		return false
	}
	if reflect.DeepEqual(before, after) {
		return true
	}
	if runtime.GOOS != "darwin" {
		return false
	}

	// State embeds an opaque state with one termios field in x/term v0.48.0.
	beforeState := reflect.ValueOf(before).Elem()
	afterState := reflect.ValueOf(after).Elem()
	if beforeState.NumField() != 1 || beforeState.Field(0).Kind() != reflect.Struct || beforeState.Field(0).NumField() != 1 {
		return false
	}
	beforeTermios := beforeState.FieldByName("termios")
	afterTermios := afterState.FieldByName("termios")
	if beforeTermios.Kind() != reflect.Struct || !beforeTermios.Comparable() || !afterTermios.Comparable() {
		return false
	}
	// ICANON and PENDIN from Darwin's sys/termios.h.
	const darwinCanonical = 0x100
	const darwinPendingInput = 0x20000000
	beforeFlags := beforeTermios.FieldByName("Lflag")
	afterFlags := afterTermios.FieldByName("Lflag")
	if beforeFlags.Kind() != reflect.Uint64 {
		return false
	}
	flags := beforeFlags.Uint()
	if flags&darwinCanonical == 0 || flags&darwinPendingInput != 0 || afterFlags.Uint() != flags|darwinPendingInput {
		return false
	}
	for i := range beforeTermios.NumField() {
		if beforeTermios.Type().Field(i).Name != "Lflag" && !beforeTermios.Field(i).Equal(afterTermios.Field(i)) {
			return false
		}
	}
	return true
}

// A disposable native PTY keeps its original kernel attributes on normal exit and after a viewport write fails.
func TestUrHarnessConsoleRestoresDisposablePty(t *testing.T) {
	master, slave, err := pty.Open()
	if errors.Is(err, pty.ErrUnsupported) {
		t.Skip("this platform has no disposable PTY")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 4, Rows: 1}); err != nil {
		t.Fatal(err)
	}
	before, err := term.GetState(int(slave.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	fault := errors.New("fixture draw failure")
	for _, drawErr := range []error{nil, fault} {
		terminal := urHarnessConsoleFileTerminal(slave, true, nil)
		if terminal == nil {
			t.Fatal("owned disposable PTY did not qualify")
		}
		var written strings.Builder
		collected := io.MultiWriter(slave, &written)
		terminal.output = testUrHarnessConsoleWriter(func(text string) (int, error) {
			if drawErr != nil && strings.HasPrefix(text, "\x1b[2J") {
				count, err := io.WriteString(collected, "\x1b[2J")
				return count, errors.Join(err, drawErr)
			}
			return io.WriteString(collected, text)
		})
		handled, gotErr := terminal.withSession(context.Background(), func(ctx context.Context, size urHarnessConsoleSize) error {
			raw, err := term.GetState(int(slave.Fd()))
			if err != nil || raw == nil || testUrHarnessConsolePtyAttributesRestored(before, raw) {
				t.Fatalf("no raw attribute change, err %v", err)
			}
			if size != (urHarnessConsoleSize{columns: 4, rows: 1}) {
				t.Fatalf("owned terminal size %+v", size)
			}
			updates := make(chan urHarnessConsoleUpdate)
			close(updates)
			return runUrHarnessConsoleViewport(ctx, terminal, size, urHarnessConsoleFrame{draft: "界e\u0301", draftCursor: 3}, updates)
		})
		after, err := term.GetState(int(slave.Fd()))
		restored := testUrHarnessConsolePtyAttributesRestored(before, after)
		if !handled || !errors.Is(gotErr, drawErr) || err != nil || !restored {
			t.Fatalf("PTY handled %v, session error %v, restored %v, attribute error %v", handled, gotErr, restored, err)
		}
		want := urConsoleEnterScreen + urConsoleEnablePaste + "\x1b[2J"
		if drawErr == nil {
			want += "\x1b[1;1H界e\u0301\x1b[1;4H"
		}
		want += urConsoleDisablePaste + urConsoleResetStyle + urConsoleShowCursor + urConsoleLeaveScreen
		if written.String() != want {
			t.Errorf("PTY writes %q", written.String())
		}
	}
}
