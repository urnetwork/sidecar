//go:build darwin || linux

// Exercises the Unix Console guard with test-owned controlling terminals.
package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/urnetwork/sidecar"
	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

const (
	testUrHarnessConsoleUnixPty  = "UR_HARNESS_CONSOLE_UNIX_TEST_PTY"
	testUrHarnessConsoleUnixCase = "UR_HARNESS_CONSOLE_UNIX_TEST_CASE"
	testUrHarnessConsoleFirst    = "\x1b[200~one\n\xc3"
	testUrHarnessConsoleSecond   = "\xa9\n\x1b[201~\x03"
)

// Drives the raw input, resize and idle cancellation from a disposable PTY master.
func TestUrHarnessConsoleUnixTransport(t *testing.T) {
	if path := os.Getenv(testUrHarnessConsoleUnixPty); path != "" {
		testUrHarnessConsoleUnixTransportChild(t, path)
		return
	}

	master, slave := testUrHarnessConsoleUnixOpenPty(t)
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 40, Rows: 12}); err != nil {
		t.Fatal(err)
	}
	child := testUrHarnessConsoleUnixStart(t, master, slave, "")
	fd := int(master.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	child.step(t, 'R')
	for i, text := range []string{testUrHarnessConsoleFirst, testUrHarnessConsoleSecond} {
		if n, err := unix.Write(fd, []byte(text)); err != nil || n != len(text) {
			t.Fatalf("PTY input write %d of %d: %v", n, len(text), err)
		}
		child.step(t, byte('1'+i))
	}
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 70, Rows: 19}); err != nil {
		t.Fatal(err)
	}
	child.wait(t)

	want := urConsoleEnterScreen + urConsoleEnablePaste + urConsoleDisablePaste +
		urConsoleResetStyle + urConsoleShowCursor + urConsoleLeaveScreen
	child.screen(t, want)
}

// Checks the slave through terminal setup, input, a kernel resize and restoration.
func testUrHarnessConsoleUnixTransportChild(t *testing.T, path string) {
	ctx, cancel, report := testUrHarnessConsoleUnixChildContext(t, path)
	fd := int(os.Stdin.Fd())
	before, err := term.GetState(fd)
	if err != nil {
		t.Fatal(err)
	}
	var resizes <-chan struct{}
	handled, err := withUrHarnessConsoleUnixTerminal(ctx, path, true,
		func(ctx context.Context, terminal *urHarnessConsoleTerminal, size urHarnessConsoleSize, chunks <-chan []byte) error {
			raw, err := term.GetState(fd)
			if err != nil || testUrHarnessConsolePtyAttributesRestored(before, raw) {
				t.Fatalf("PTY did not enter raw mode: %v", err)
			}
			if size != (urHarnessConsoleSize{columns: 40, rows: 12}) {
				t.Fatalf("initial PTY size %+v", size)
			}
			resizes = terminal.resizes
			testUrHarnessConsoleUnixReport(t, report, 'R')
			for i, want := range []string{testUrHarnessConsoleFirst, testUrHarnessConsoleSecond} {
				var received []byte
				for len(received) < len(want) {
					select {
					case <-ctx.Done():
						return ctx.Err()
					case chunk, open := <-chunks:
						if !open {
							return io.ErrUnexpectedEOF
						}
						received = append(received, chunk...)
					}
				}
				if string(received) != want {
					t.Fatalf("PTY input %q, want %q", received, want)
				}
				testUrHarnessConsoleUnixReport(t, report, byte('1'+i))
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case _, open := <-resizes:
				if !open {
					return io.ErrUnexpectedEOF
				}
			}
			size, err = terminal.size()
			if err != nil || size != (urHarnessConsoleSize{columns: 70, rows: 19}) {
				t.Fatalf("resized PTY size %+v: %v", size, err)
			}

			// The master stays open and sends no more bytes while cancellation wakes the reader.
			cancel()
			if _, open := <-chunks; open {
				t.Fatal("PTY reader delivered bytes after its idle session was canceled")
			}
			return ctx.Err()
		})
	after, attrErr := term.GetState(fd)
	if !handled || !errors.Is(err, context.Canceled) || err.Error() != context.Canceled.Error() ||
		attrErr != nil || !testUrHarnessConsolePtyAttributesRestored(before, after) {
		t.Fatalf("PTY handled %v, session error %v, restored %v, attribute error %v",
			handled, err, testUrHarnessConsolePtyAttributesRestored(before, after), attrErr)
	}
	for range resizes {
	}
}

// Leaves the master unread while cancellation and timeout end two separate display waits.
func TestUrHarnessConsoleUnixDisplayBackpressure(t *testing.T) {
	if path := os.Getenv(testUrHarnessConsoleUnixPty); path != "" {
		testUrHarnessConsoleUnixBackpressureChild(t, path)
		return
	}

	for _, scenario := range []string{"cancel", "timeout"} {
		// Leave the master's output queue unread until the child verifies both the wait and restoration.
		master, slave := testUrHarnessConsoleUnixOpenPty(t)
		if err := pty.Setsize(slave, &pty.Winsize{Cols: 40, Rows: 12}); err != nil {
			t.Fatal(err)
		}
		child := testUrHarnessConsoleUnixStart(t, master, slave, scenario)
		child.step(t, 'W')
		if scenario == "cancel" {
			if err := child.parent.Close(); err != nil {
				t.Fatal(err)
			}
		}
		child.wait(t)
	}
}

// Verifies the kernel wait result and the guard's restoration with a full output queue.
func testUrHarnessConsoleUnixBackpressureChild(t *testing.T, path string) {
	ctx, _, report := testUrHarnessConsoleUnixChildContext(t, path)
	canceled := os.Getenv(testUrHarnessConsoleUnixCase) == "cancel"
	wantErr := os.ErrDeadlineExceeded
	if canceled {
		wantErr = context.Canceled
	}
	fd := int(os.Stdin.Fd())
	before, err := term.GetState(fd)
	if err != nil {
		t.Fatal(err)
	}
	var inverses []string
	var waiting, woke, expired bool
	poll := func(descriptors []unix.PollFd, milliseconds int) (int, error) {
		if !waiting {
			// Announce only after the writer hits backpressure and neither descriptor is ready.
			ready, err := unix.Poll(descriptors, 0)
			if ready != 0 || err != nil {
				return ready, err
			}
			waiting = true
			testUrHarnessConsoleUnixReport(t, report, 'W')
		}
		for {
			ready, err := unix.Poll(descriptors, milliseconds)
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if err == nil {
				woke = woke || descriptors[1].Revents&(unix.POLLIN|unix.POLLHUP) != 0
				expired = expired || ready == 0
			}
			return ready, err
		}
	}
	handled, err := withUrHarnessConsoleUnixTerminal(ctx, path, true,
		func(_ context.Context, terminal *urHarnessConsoleTerminal, _ urHarnessConsoleSize, _ <-chan []byte) error {
			output, ok := terminal.output.(*urHarnessConsoleUnixDisplay)
			if !ok {
				t.Fatalf("unexpected Unix terminal writer %T", terminal.output)
			}
			terminal.output = testUrHarnessConsoleWriter(func(text string) (int, error) {
				switch text {
				case urConsoleDisablePaste, urConsoleResetStyle, urConsoleShowCursor, urConsoleLeaveScreen:
					inverses = append(inverses, text)
					return io.WriteString(output, text)
				}
				return output.write([]byte(text), poll)
			})
			testUrHarnessConsoleUnixFillDisplay(t, path)
			return terminal.write(strings.Repeat("x", 1<<20))
		})
	after, attrErr := term.GetState(fd)
	if !handled || !errors.Is(err, wantErr) || attrErr != nil || !testUrHarnessConsolePtyAttributesRestored(before, after) {
		t.Fatalf("PTY backpressure handled %v, session error %v, want %v, restored %v, attribute error %v",
			handled, err, wantErr, testUrHarnessConsolePtyAttributesRestored(before, after), attrErr)
	}
	wantWake, wantExpiry := canceled, !canceled
	if !waiting || woke != wantWake || expired != wantExpiry {
		t.Fatalf("PTY output wait entered %v, cancellation pipe ready %v, poll expired %v, expected cancellation %v",
			waiting, woke, expired, canceled)
	}
	if want := []string{urConsoleDisablePaste, urConsoleResetStyle, urConsoleShowCursor, urConsoleLeaveScreen}; !slices.Equal(inverses, want) {
		t.Fatalf("attempted display restoration %q, want %q", inverses, want)
	}
}

// Fills the test-owned slave's output queue until a nonblocking write reports backpressure.
func testUrHarnessConsoleUnixFillDisplay(t *testing.T, path string) {
	t.Helper()
	fd, err := unix.Open(path, unix.O_WRONLY|unix.O_NOCTTY|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(fd)
	pad := bytes.Repeat([]byte{'x'}, 4096)
	for total := 0; total < 1<<20; {
		n, err := unix.Write(fd, pad)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) {
			return
		}
		if err != nil || n <= 0 {
			t.Fatalf("fill PTY queue: %d bytes, %v", n, err)
		}
		total += n
	}
	t.Fatal("the unread PTY output queue did not fill")
}

// Checks refusal without changing the PTY modes or redirected file.
func TestUrHarnessConsoleUnixDeclinesUnowned(t *testing.T) {
	master, slave := testUrHarnessConsoleUnixOpenPty(t)
	slaveFd := int(slave.Fd())
	before, err := term.GetState(slaveFd)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	redirected := filepath.Join(dir, "redirected")
	if err := os.WriteFile(redirected, []byte("original"), 0600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "unopened")
	for _, c := range []struct {
		name   string
		path   string
		owned  bool
		cancel bool
	}{
		{name: "unclaimed display", path: missing},
		{name: "redirected display", path: redirected, owned: true},
		{name: "outside foreground", path: slave.Name(), owned: true},
		{name: "canceled before open", path: missing, owned: true, cancel: true},
	} {
		ctx, cancel := context.WithCancel(t.Context())
		var wantErr error
		if c.cancel {
			cancel()
			wantErr = context.Canceled
		}
		handled, err := withUrHarnessConsoleUnixTerminal(ctx, c.path, c.owned,
			func(context.Context, *urHarnessConsoleTerminal, urHarnessConsoleSize, <-chan []byte) error {
				t.Fatalf("%s: unexpected PTY session", c.name)
				return nil
			})
		cancel()
		if handled != c.cancel || !errors.Is(err, wantErr) {
			t.Errorf("%s: PTY handled %v: %v", c.name, handled, err)
		}
	}
	after, err := term.GetState(slaveFd)
	if err != nil || !testUrHarnessConsolePtyAttributesRestored(before, after) {
		t.Fatalf("unowned PTY attributes changed: %v", err)
	}
	content, err := os.ReadFile(redirected)
	if err != nil || string(content) != "original" {
		t.Fatalf("redirected output %q: %v", content, err)
	}
	masterFd := int(master.Fd())
	if err := unix.SetNonblock(masterFd, true); err != nil {
		t.Fatal(err)
	}
	testUrHarnessConsoleUnixScreen(t, masterFd, "")
}

// Owns the report and lifetime pipes for one private terminal child.
type testUrHarnessConsoleUnixProcess struct {
	master *os.File
	output []byte
	waited bool
	report *os.File
	parent *os.File
	logs   *bytes.Buffer
	done   <-chan error
}

// The parent holds a pipe whose EOF cancels the child even if its test parent exits abruptly.
func testUrHarnessConsoleUnixStart(t *testing.T, master, slave *os.File, scenario string) *testUrHarnessConsoleUnixProcess {
	t.Helper()
	report, reportWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { report.Close() })
	defer reportWriter.Close()
	parentReader, parent, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { parent.Close() })
	defer parentReader.Close()

	// Keep the child budget alive during test cleanup so closing the pipe can drive terminal restoration.
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	deadline, _ := ctx.Deadline()
	if err := report.SetReadDeadline(deadline); err != nil {
		t.Fatal(err)
	}
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, executable, "-test.run=^"+t.Name()+"$")
	// the child is the person's own ur in their terminal, whoever started the tests
	cmd.Env = append(sidecar.EnvironmentWithoutAgentMarks(os.Environ()),
		testUrHarnessConsoleUnixPty+"="+slave.Name(),
		testUrHarnessConsoleUnixCase+"="+scenario,
	)
	cmd.Stdin = slave
	cmd.ExtraFiles = []*os.File{reportWriter, parentReader}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	logs := new(bytes.Buffer)
	cmd.Stdout = logs
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
		close(done)
	}()
	child := &testUrHarnessConsoleUnixProcess{master: master, report: report, parent: parent, logs: logs, done: done}
	t.Cleanup(func() {
		parent.Close()
		child.wait(t)
	})
	return child
}

// Reads the next child acknowledgement within the fixture deadline.
func (self *testUrHarnessConsoleUnixProcess) step(t *testing.T, want byte) {
	t.Helper()
	var got [1]byte
	if _, err := io.ReadFull(self.report, got[:]); err != nil || got[0] != want {
		t.Fatalf("PTY report %q, want %q: %v", got, want, err)
	}
}

// The child closes its report pipe after the terminal guard and its assertions have finished.
// Darwin can wait for queued terminal output on session-leader exit. Read it after this barrier
// and before waiting for exit, leaving the queue untouched throughout the backpressure checks.
func (self *testUrHarnessConsoleUnixProcess) wait(t *testing.T) {
	t.Helper()
	if self.waited {
		return
	}
	self.waited = true
	var extra [1]byte
	if n, err := self.report.Read(extra[:]); n != 0 || !errors.Is(err, io.EOF) {
		t.Errorf("unexpected final PTY report: %d bytes, %v", n, err)
	}
	fd := int(self.master.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	self.output = testUrHarnessConsoleUnixRead(t, fd)
	if err := <-self.done; err != nil {
		t.Errorf("PTY child: %v\n%s", err, self.logs)
	}
	// A write subsequent to the report barrier would violate the fixture's ownership contract.
	if trailing := testUrHarnessConsoleUnixRead(t, fd); len(trailing) != 0 {
		t.Errorf("%d late PTY bytes", len(trailing))
	}
}

// Checks the complete output collected across terminal restoration.
func (self *testUrHarnessConsoleUnixProcess) screen(t *testing.T, want string) {
	t.Helper()
	if !self.waited || string(self.output) != want {
		t.Fatalf("PTY display %q, want %q", self.output, want)
	}
}

// Verifies the inherited terminal and binds cancellation to the parent pipe.
func testUrHarnessConsoleUnixChildContext(t *testing.T, path string) (context.Context, context.CancelFunc, *os.File) {
	t.Helper()
	session, err := unix.Getsid(0)
	if err != nil || session != os.Getpid() {
		t.Fatalf("PTY child has no private session: %v", err)
	}
	report := os.NewFile(3, "PTY fixture report")
	t.Cleanup(func() { report.Close() })
	reportInfo, err := report.Stat()
	if err != nil || reportInfo.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("missing private PTY report pipe: %v", err)
	}
	pathInfo, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	inputInfo, err := os.Stdin.Stat()
	if err != nil || !os.SameFile(pathInfo, inputInfo) {
		t.Fatalf("fixture does not own its input PTY: %v", err)
	}

	const parentFd = 4
	var pipeInfo unix.Stat_t
	if err := unix.Fstat(parentFd, &pipeInfo); err != nil || pipeInfo.Mode&unix.S_IFMT != unix.S_IFIFO {
		t.Fatalf("missing private PTY parent pipe: %v", err)
	}
	if err := unix.SetNonblock(parentFd, true); err != nil {
		t.Fatal(err)
	}
	parent := os.NewFile(parentFd, "PTY fixture parent")
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	deadline, _ := ctx.Deadline()
	if err := parent.SetReadDeadline(deadline); err != nil {
		parent.Close()
		t.Fatal(err)
	}
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		var buf [1]byte
		parent.Read(buf[:])
		cancel()
	}()
	t.Cleanup(func() {
		parent.Close()
		<-watched
	})
	return ctx, cancel, report
}

// Acknowledges a fixture step through the private report pipe.
func testUrHarnessConsoleUnixReport(t *testing.T, report *os.File, value byte) {
	t.Helper()
	if _, err := report.Write([]byte{value}); err != nil {
		t.Fatal(err)
	}
}

// Allocates a disposable terminal pair and registers both ends for cleanup.
func testUrHarnessConsoleUnixOpenPty(t *testing.T) (*os.File, *os.File) {
	t.Helper()
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		slave.Close()
		master.Close()
	})
	return master, slave
}

// The fixture's writers have stopped and the parent keeps the slave open for this read.
func testUrHarnessConsoleUnixScreen(t *testing.T, input int, want string) {
	t.Helper()
	if output := testUrHarnessConsoleUnixRead(t, input); string(output) != want {
		t.Fatalf("PTY display %q, want %q", output, want)
	}
}

// Collects all queued bytes, including the backpressure fixture's deliberately filled queue.
func testUrHarnessConsoleUnixRead(t *testing.T, input int) []byte {
	t.Helper()
	var buf [128]byte
	var output []byte
	for {
		n, err := unix.Read(input, buf[:])
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if errors.Is(err, unix.EAGAIN) || (err == nil && n == 0) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		output = append(output, buf[:n]...)
	}
	return output
}
