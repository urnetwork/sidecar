//go:build linux

// ur app-daemon against real daemons (§5.8, §18.4's desktop rows): each ur and each daemon here is a process of its own,
// this test image run as ur by TestMain, on a private home and runtime folder, with a release it is told by its
// environment. No service of URnetwork's is dialed: every service url is a closed port of this host's, or a test's own.
// The sdk's opener is driven over the same image (sdk's sidecar_daemon_e2e_test.go).

package cli

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/urnetwork/sidecar"
)

// One person's computer: a home, a runtime folder and the urs installed on it.
type testUrComputer struct {
	t    *testing.T
	root string
}

func newTestUrComputer(t *testing.T) *testUrComputer {
	t.Helper()
	if testing.Short() {
		t.Skip("starts processes")
	}
	// short, for the socket's path
	root, err := os.MkdirTemp("", "ur")
	if err != nil {
		t.Fatal(err)
	}
	computer := &testUrComputer{t: t, root: root}
	t.Cleanup(func() {
		computer.kill(syscall.SIGKILL)
		os.RemoveAll(root)
	})
	for _, name := range []string{"home", "run"} {
		if err := os.Mkdir(filepath.Join(root, name), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return computer
}

// Puts this image at path under the root as a new file, as a package's upgrade does, and answers where.
func (self *testUrComputer) install(path string) string {
	self.t.Helper()
	path = filepath.Join(self.root, path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		self.t.Fatal(err)
	}
	image, err := os.Executable()
	if err != nil {
		self.t.Fatal(err)
	}
	source, err := os.Open(image)
	if err != nil {
		self.t.Fatal(err)
	}
	defer source.Close()
	staged, err := os.OpenFile(path+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		self.t.Fatal(err)
	}
	if _, err := io.Copy(staged, source); err != nil {
		self.t.Fatal(err)
	}
	if err := staged.Close(); err != nil {
		self.t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		self.t.Fatal(err)
	}
	return path
}

// ur at path as version, in this computer's environment alone.
func (self *testUrComputer) command(ctx context.Context, path string, version string, args ...string) *exec.Cmd {
	command := exec.CommandContext(ctx, path, args...)
	command.Dir = "/"
	command.Env = []string{
		testUrProcessVersionVariable + "=" + version,
		testUrProcessTopVariable + "=" + strconv.Itoa(os.Getpid()),
		"HOME=" + filepath.Join(self.root, "home"),
		"XDG_RUNTIME_DIR=" + filepath.Join(self.root, "run"),
		"PATH=/usr/bin:/bin",
	}
	return command
}

// ur app-daemon's answer.
func (self *testUrComputer) appDaemon(path string, version string, command string, appVersion string) (*urAppDaemonAnswer, error) {
	ctx, cancel := context.WithTimeout(self.t.Context(), urTestTimeout)
	defer cancel()
	process := self.command(ctx, path, version, "app-daemon", command, "--app-version="+appVersion)
	stderr := &bytes.Buffer{}
	process.Stderr = stderr
	output, err := process.Output()
	if err != nil {
		return nil, errors.New(err.Error() + ": " + stderr.String())
	}
	answer := &urAppDaemonAnswer{}
	if err := json.Unmarshal(output, answer); err != nil {
		return nil, err
	}
	return answer, nil
}

func (self *testUrComputer) mustAppDaemon(path string, version string, command string, appVersion string, want urAppDaemonAnswer) {
	self.t.Helper()
	answer, err := self.appDaemon(path, version, command, appVersion)
	if err != nil {
		self.t.Fatalf("ur app-daemon %s: %s", command, err)
	}
	if *answer != want {
		self.t.Fatalf("ur app-daemon %s: %+v, not %+v", command, *answer, want)
	}
}

// The processes that run a ur of this computer's.
func (self *testUrComputer) pids() []int {
	entries, _ := os.ReadDir("/proc")
	pids := []int{}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		if executable, err := os.Readlink(filepath.Join("/proc", entry.Name(), "exe")); err == nil && strings.HasPrefix(executable, self.root+"/") {
			pids = append(pids, pid)
		}
	}
	return pids
}

func (self *testUrComputer) kill(signal syscall.Signal) {
	for _, pid := range self.pids() {
		syscall.Kill(pid, signal)
	}
}

// Waits for the processes of this computer's past count to end. At least count run: a start answers once its daemon does.
func (self *testUrComputer) awaitProcessCount(count int) {
	self.t.Helper()
	end := time.Now().Add(urTestTimeout)
	for {
		pids := self.pids()
		if len(pids) == count {
			return
		}
		remaining := int(time.Until(end).Milliseconds())
		if len(pids) < count || remaining <= 0 {
			self.t.Fatalf("%d processes run, not %d", len(pids), count)
		}
		if err := awaitProcessEnd(pids, remaining); err != nil {
			self.t.Fatal(err)
		}
	}
}

// Waits until one of pids has ended, for at most timeoutMilliseconds.
func awaitProcessEnd(pids []int, timeoutMilliseconds int) error {
	fds := []unix.PollFd{}
	defer func() {
		for _, fd := range fds {
			unix.Close(int(fd.Fd))
		}
	}()
	for _, pid := range pids {
		fd, err := unix.PidfdOpen(pid, 0)
		if errors.Is(err, unix.ESRCH) {
			return nil
		}
		if err != nil {
			return err
		}
		fds = append(fds, unix.PollFd{Fd: int32(fd), Events: unix.POLLIN})
	}
	if _, err := unix.Poll(fds, timeoutMilliseconds); err != nil && !errors.Is(err, unix.EINTR) {
		return err
	}
	return nil
}

const (
	testAppPath   = "usr/lib/urnetwork/ur"
	testOtherPath = "usr/local/bin/ur"
)

// However many ask at once, one daemon starts, and the socket and the state are the person's alone. A terminate ends it.
func TestAppDaemonStartsOne(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	computer.mustAppDaemon(path, testAppOldVersion, "look", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonNone, UrVersion: testAppOldVersion})
	computer.awaitProcessCount(0)

	running := urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion}
	var group sync.WaitGroup
	for range 4 {
		group.Go(func() {
			answer, err := computer.appDaemon(path, testAppOldVersion, "start", testAppOldVersion)
			if err != nil || *answer != running {
				t.Errorf("a start among others: %+v, %v", answer, err)
			}
		})
	}
	group.Wait()
	// the others found the instance's lock taken and ended
	computer.awaitProcessCount(1)

	state := filepath.Join(computer.root, "home", ".local", "state", "ur", "default")
	for path, mode := range map[string]os.FileMode{
		filepath.Join(computer.root, "run", "ur"):                 0o700,
		filepath.Join(computer.root, "run", "ur", "default.sock"): 0o600,
		state:                                0o700,
		filepath.Join(state, "lock"):         0o600,
		filepath.Join(state, "release.json"): 0o600,
	} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&^mode != 0 {
			t.Errorf("%s is %s, wider than %s", path, info.Mode().Perm(), mode)
		}
	}

	computer.kill(syscall.SIGTERM)
	computer.awaitProcessCount(0)
	computer.mustAppDaemon(path, testAppOldVersion, "look", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonNone, UrVersion: testAppOldVersion})
}

// A daemon that an agent's ur command started, or that is that command, has none of the agent's marks, so what it starts
// has none either (§16.6). The system shows a detached one without them too.
func TestAppDaemonThatAnAgentStarted(t *testing.T) {
	marks := []string{sidecar.AgentMarkEnvironment, "CLAUDE_CODE_CHILD_SESSION=1", "CODEX_THREAD_ID=synthetic"}
	marked := func(environment string) string {
		for _, mark := range marks {
			name, _, _ := strings.Cut(mark, "=")
			if strings.Contains(environment, name+"=") {
				return name
			}
		}
		return ""
	}
	for _, args := range [][]string{{"app-daemon", "start", "--app-version=" + testAppOldVersion}, {"daemon"}} {
		computer := newTestUrComputer(t)
		pipePath := filepath.Join(computer.root, "starts")
		if err := unix.Mkfifo(pipePath, 0o600); err != nil {
			t.Fatal(err)
		}
		// also open for writing, so that the open does not wait for the daemon's
		pipe, err := os.OpenFile(pipePath, os.O_RDWR|unix.O_NONBLOCK, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer pipe.Close()
		if err := pipe.SetReadDeadline(time.Now().Add(urTestTimeout)); err != nil {
			t.Fatal(err)
		}
		agent := computer.command(t.Context(), computer.install(testAppPath), testAppOldVersion, args...)
		agent.Env = append(agent.Env, marks...)
		agent.Env = append(agent.Env, testUrProcessStartsVariable+"="+pipePath)
		if err := agent.Start(); err != nil {
			t.Fatal(err)
		}
		started, err := bufio.NewReader(pipe).ReadString(0)
		if err != nil {
			t.Fatalf("ur %v: %v", args, err)
		}
		if name := marked(started); name != "" || !strings.Contains(started, "HOME="+computer.root) {
			t.Errorf("ur %v started a program with %q in %q", args, name, started)
		}
		if args[0] == "daemon" {
			computer.kill(syscall.SIGTERM)
			agent.Wait()
			continue
		}
		if err := agent.Wait(); err != nil {
			t.Fatalf("ur %v: %v", args, err)
		}
		pids := computer.pids()
		if len(pids) != 1 {
			t.Fatalf("%d processes run", len(pids))
		}
		environment, err := os.ReadFile(filepath.Join("/proc", strconv.Itoa(pids[0]), "environ"))
		if name := marked(string(environment)); err != nil || name != "" || !strings.Contains(string(environment), "HOME="+computer.root) {
			t.Errorf("the daemon was started with %q, %v", name, err)
		}
	}
}

// A killed daemon leaves its socket and its lock file, and the next starts over both.
func TestAppDaemonStartsAfterACrash(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	running := urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion}
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion, running)
	computer.kill(syscall.SIGKILL)
	computer.awaitProcessCount(0)
	if _, err := os.Lstat(filepath.Join(computer.root, "run", "ur", "default.sock")); err != nil {
		t.Fatalf("a killed daemon left no socket: %s", err)
	}
	computer.mustAppDaemon(path, testAppOldVersion, "look", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonNone, UrVersion: testAppOldVersion})
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion, running)
	computer.awaitProcessCount(1)
}

// A daemon that dies of a panic in a goroutine of its own, its stderr read by nobody, leaves the panic's words and stack in
// its state, an ephemeral one too, which writes no log. The next daemon keeps that trace and says that it is there, and one
// that ends in order leaves none.
func TestDaemonLeavesATraceOfItsCrash(t *testing.T) {
	for _, args := range [][]string{{"daemon"}, {"daemon", "--ephemeral"}} {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			computer := newTestUrComputer(t)
			path := computer.install(testAppPath)
			ctx, cancel := context.WithTimeout(t.Context(), 2*urTestTimeout)
			defer cancel()
			pipe := filepath.Join(computer.root, "crash")
			if err := unix.Mkfifo(pipe, 0o600); err != nil {
				t.Fatal(err)
			}
			first := computer.serveArgs(ctx, path, testAppOldVersion, args, testUrProcessCrashVariable+"="+pipe)
			hold, err := os.OpenFile(pipe, os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			hold.Close()
			if said, err := first.wait(); err == nil || !strings.Contains(said, testUrProcessCrashWords) {
				t.Fatalf("the daemon that crashes: %v, %s", err, said)
			}

			state := filepath.Join(computer.root, "home", ".local", "state", "ur", "default")
			logs := testUrDaemonLogs(t, state)
			trace := logs[urDaemonCrashFileName]
			if !strings.HasPrefix(trace, "panic: "+testUrProcessCrashWords) || !strings.Contains(trace, "crashTestUr") {
				t.Fatalf("the trace of the crash: %q of %v", trace, slices.Collect(maps.Keys(logs)))
			}
			if info, err := os.Lstat(filepath.Join(state, urDaemonLogDirectoryName, urDaemonCrashFileName)); err != nil || info.Mode().Perm() != 0o600 {
				t.Fatalf("the trace is open to others: %v, %v", info, err)
			}

			second := computer.serveArgs(ctx, path, testAppOldVersion, args)
			if err := second.command.Process.Signal(syscall.SIGTERM); err != nil {
				t.Fatal(err)
			}
			if said, err := second.wait(); err != nil {
				t.Fatalf("the next daemon's end: %v, %s", err, said)
			}
			logs = testUrDaemonLogs(t, state)
			if _, left := logs[urDaemonCrashFileName]; left || logs[urDaemonCrashFileName+".1"] != trace {
				t.Fatalf("after the next daemon: %v", logs)
			}
			if log, written := logs[urDaemonLogFileName]; written != (len(args) == 1) || (written && !strings.Contains(log, "the daemon before this one crashed")) {
				t.Fatalf("the log of the next daemon: %q", log)
			}
		})
	}
}

// What a daemon ran and left behind when it was killed has none of its lock: the next one starts at once.
func TestAppDaemonStartsBesideAKilledOnesChild(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	file := filepath.Join(computer.root, "child")
	daemon := computer.serve(ctx, path, testAppOldVersion,
		testUrProcessChildVariable+"=echo $$ > '"+file+".new' && mv '"+file+".new' '"+file+"' && exec sleep 300")
	child := 0
	for child == 0 {
		if text, err := os.ReadFile(file); err == nil {
			if child, err = strconv.Atoi(strings.TrimSpace(string(text))); err != nil {
				t.Fatal(err)
			}
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("the daemon's child did not start")
		case <-time.After(time.Millisecond):
		}
	}
	defer syscall.Kill(child, syscall.SIGKILL)
	if err := daemon.command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	daemon.wait()
	held, err := sidecar.DaemonLockHeld(filepath.Join(computer.root, "home", ".local", "state", "ur", "default"))
	if err != nil || held {
		t.Fatalf("the lock of a killed daemon whose child runs on: %t, %v", held, err)
	}
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion})
	if err := syscall.Kill(child, 0); err != nil {
		t.Fatalf("the child ended before the next daemon started: %v", err)
	}
}

// A daemon started while the last one still closes waits for it, and serves then.
func TestDaemonWaitsForTheOneThatEnds(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	state := filepath.Join(computer.root, "home", ".local", "state", "ur", "default")
	if err := os.MkdirAll(state, 0o700); err != nil {
		t.Fatal(err)
	}
	// stands for the one that ends: it has the lock, and nothing answers at the socket
	lock, err := os.OpenFile(filepath.Join(state, "lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	command := computer.command(ctx, path, testAppOldVersion, "daemon")
	stderr, err := command.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	daemon := &testUrDaemonProcess{t: t, command: command, lines: bufio.NewScanner(stderr)}
	daemon.until("waiting for the last daemon of instance default")
	lock.Close()
	daemon.until("daemon of instance default serving")
	computer.mustAppDaemon(path, testAppOldVersion, "look", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion})
	if err := command.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if log, err := daemon.wait(); err != nil {
		t.Fatalf("its end: %v, %s", err, log)
	}
}

// A daemon of a testUrComputer's that a test started itself.
type testUrDaemonProcess struct {
	t       *testing.T
	command *exec.Cmd
	lines   *bufio.Scanner
}

// Runs `ur daemon` at path until it serves, environment beside the computer's own.
func (self *testUrComputer) serve(ctx context.Context, path string, version string, environment ...string) *testUrDaemonProcess {
	self.t.Helper()
	return self.serveArgs(ctx, path, version, []string{"daemon"}, environment...)
}

// The same of ur with args, which start a daemon.
func (self *testUrComputer) serveArgs(ctx context.Context, path string, version string, args []string, environment ...string) *testUrDaemonProcess {
	self.t.Helper()
	command := self.command(ctx, path, version, args...)
	command.Env = append(command.Env, environment...)
	stderr, err := command.StderrPipe()
	if err != nil {
		self.t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		self.t.Fatal(err)
	}
	daemon := &testUrDaemonProcess{t: self.t, command: command, lines: bufio.NewScanner(stderr)}
	daemon.until("daemon of instance default serving")
	return daemon
}

// Reads what it logs until a line holds words.
func (self *testUrDaemonProcess) until(words string) {
	self.t.Helper()
	for self.lines.Scan() {
		if strings.Contains(self.lines.Text(), words) {
			return
		}
	}
	self.t.Fatalf("the daemon ended before it said %q: %v", words, self.lines.Err())
}

// Waits for its end, and answers what it logged last.
func (self *testUrDaemonProcess) wait() (string, error) {
	lines := []string{}
	for self.lines.Scan() {
		lines = append(lines, self.lines.Text())
	}
	return strings.Join(lines, "\n"), self.command.Wait()
}

// A pipe that holds a daemon in its last write until the test closes it (testUrProcessClosingVariable).
type testUrClosingHold struct {
	t    *testing.T
	path string
}

func (self *testUrComputer) closingHold() *testUrClosingHold {
	self.t.Helper()
	path := filepath.Join(self.root, "closing")
	if err := unix.Mkfifo(path, 0o600); err != nil {
		self.t.Fatal(err)
	}
	return &testUrClosingHold{t: self.t, path: path}
}

// Asks the daemon to end, and comes back once it is in its last write: the write ends when what it answers is closed.
func (self *testUrClosingHold) end(ctx context.Context, daemon *testUrDaemonProcess) io.Closer {
	self.t.Helper()
	if err := daemon.command.Process.Signal(syscall.SIGTERM); err != nil {
		self.t.Fatal(err)
	}
	opened := make(chan *os.File, 1)
	go func() {
		// waits for the daemon to open the other end
		pipe, err := os.OpenFile(self.path, os.O_WRONLY, 0)
		if err != nil {
			self.t.Error(err)
		}
		opened <- pipe
	}()
	select {
	case pipe := <-opened:
		return pipe
	case <-ctx.Done():
		self.t.Fatal("the daemon never came to its last write")
		return nil
	}
}

// Far past what a daemon needs to start: one begun beside the first would run by then.
const testUrSlowCloseMilliseconds = 11_000

// A daemon that takes 11 s to close what it had open: a start meanwhile waits, with nothing started beside it, and
// answers once the next daemon serves, which finds what the first wrote last.
func TestAppDaemonWaitsForOneThatClosesSlowly(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	ctx, cancel := context.WithTimeout(t.Context(), 2*urTestTimeout)
	defer cancel()
	hold := computer.closingHold()
	first := computer.serve(ctx, path, testAppOldVersion, testUrProcessClosingVariable+"="+hold.path)
	closing := hold.end(ctx, first)

	start := computer.command(ctx, path, testAppOldVersion, "app-daemon", "start", "--app-version="+testAppOldVersion)
	output := &bytes.Buffer{}
	start.Stdout = output
	stderr, err := start.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := start.Start(); err != nil {
		t.Fatal(err)
	}
	said := bufio.NewScanner(stderr)
	if !said.Scan() || !strings.Contains(said.Text(), "waiting for the last daemon of instance default") {
		t.Fatalf("the start said %q: %v", said.Text(), said.Err())
	}
	if err := awaitProcessEnd([]int{first.command.Process.Pid, start.Process.Pid}, testUrSlowCloseMilliseconds); err != nil {
		t.Fatal(err)
	}
	if pids := computer.pids(); len(pids) != 2 || !slices.Contains(pids, first.command.Process.Pid) || !slices.Contains(pids, start.Process.Pid) {
		t.Fatalf("while the first daemon closes: %v run, not it (%d) and the start (%d) alone", pids, first.command.Process.Pid, start.Process.Pid)
	}
	state := filepath.Join(computer.root, "home", ".local", "state", "ur", "default")
	if _, err := os.Lstat(filepath.Join(state, testUrLastWriteName)); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("the last write before its end: %v", err)
	}

	closing.Close()
	for said.Scan() {
	}
	if err := start.Wait(); err != nil {
		t.Fatalf("the start: %v", err)
	}
	answer := &urAppDaemonAnswer{}
	if err := json.Unmarshal(output.Bytes(), answer); err != nil || *answer != (urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion}) {
		t.Fatalf("the start answered %s: %v", output, err)
	}
	if written, err := os.ReadFile(filepath.Join(state, testUrLastWriteName)); err != nil || string(written) != testUrLastWriteName {
		t.Fatalf("what the first daemon wrote last: %q, %v", written, err)
	}
	if log, err := first.wait(); err != nil || strings.Contains(log, "the last write failed") {
		t.Fatalf("the first daemon's end: %v, %s", err, log)
	}
	computer.awaitProcessCount(1)
}

// A daemon that never comes to the end of its closing: a start and a daemon by hand each say after their limit what they
// waited for, and neither runs beside it. Killed, it leaves the lock free at once.
func TestAppDaemonRunsNoneBesideOneThatNeverCloses(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	ctx, cancel := context.WithTimeout(t.Context(), 2*urTestTimeout)
	defer cancel()
	hold := computer.closingHold()
	first := computer.serve(ctx, path, testAppOldVersion, testUrProcessClosingVariable+"="+hold.path)
	defer hold.end(ctx, first).Close()

	const words = "the last daemon of instance default still has what it opened: it neither answers nor ends"
	for _, args := range [][]string{{"daemon"}, {"app-daemon", "start", "--app-version=" + testAppOldVersion}, {"status"}} {
		command := computer.command(ctx, path, testAppOldVersion, args...)
		command.Env = append(command.Env, testUrProcessCloseTimeoutVariable+"=300ms")
		output, err := command.CombinedOutput()
		if err == nil || !strings.Contains(string(output), words) {
			t.Errorf("ur %v beside a daemon that never closes: %v, %s", args, err, output)
		}
		if pids := computer.pids(); len(pids) != 1 || pids[0] != first.command.Process.Pid {
			t.Fatalf("after ur %v: %v run, not the first (%d) alone", args, pids, first.command.Process.Pid)
		}
	}

	if err := first.command.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	first.wait()
	lock, err := os.Open(filepath.Join(computer.root, "home", ".local", "state", "ur", "default", "lock"))
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatalf("the lock of a killed daemon: %v", err)
	}
	lock.Close()
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion})
	computer.awaitProcessCount(1)
}

// Two urs of a person's: a daemon of the one is never replaced by a start of the other, only by the person's restart, and
// never by an older release, which is told so before it opens the state.
func TestAppDaemonAndAnotherUr(t *testing.T) {
	computer := newTestUrComputer(t)
	app, other := computer.install(testAppPath), computer.install(testOtherPath)
	computer.mustAppDaemon(other, testAppOldVersion, "start", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion})

	otherVersion := urAppDaemonAnswer{Result: urAppDaemonOtherVersion, UrVersion: testAppNewVersion, DaemonVersion: testAppOldVersion, Restart: true}
	computer.mustAppDaemon(app, testAppNewVersion, "look", testAppNewVersion, otherVersion)
	before := computer.pids()
	computer.mustAppDaemon(app, testAppNewVersion, "start", testAppNewVersion, otherVersion)
	if after := computer.pids(); len(before) != 1 || len(after) != 1 || before[0] != after[0] {
		t.Fatalf("a start replaced the other ur's daemon: %v, %v", before, after)
	}

	running := urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppNewVersion}
	computer.mustAppDaemon(app, testAppNewVersion, "restart", testAppNewVersion, running)
	computer.awaitProcessCount(1)

	// the older one now finds a newer daemon, then none and a newer release's state
	computer.mustAppDaemon(other, testAppOldVersion, "look", testAppOldVersion,
		urAppDaemonAnswer{Result: urAppDaemonOtherVersion, UrVersion: testAppOldVersion, DaemonVersion: testAppNewVersion})
	computer.mustAppDaemon(other, testAppOldVersion, "restart", testAppOldVersion,
		urAppDaemonAnswer{Result: urAppDaemonOtherVersion, UrVersion: testAppOldVersion, DaemonVersion: testAppNewVersion})
	computer.kill(syscall.SIGTERM)
	computer.awaitProcessCount(0)
	computer.mustAppDaemon(other, testAppOldVersion, "start", testAppOldVersion,
		urAppDaemonAnswer{Result: urAppDaemonNewerState, UrVersion: testAppOldVersion, DaemonVersion: testAppNewVersion})
	for _, args := range [][]string{{"status"}, {"daemon"}} {
		ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
		output, err := computer.command(ctx, other, testAppOldVersion, args...).CombinedOutput()
		cancel()
		if err == nil || !strings.Contains(string(output), "last ran the daemon of instance default") || !strings.Contains(string(output), testAppNewVersion) {
			t.Errorf("an older ur %v over a newer one's state: %v, %s", args, err, output)
		}
	}
	computer.awaitProcessCount(0)
	computer.mustAppDaemon(app, testAppNewVersion, "start", testAppNewVersion, running)
}

// An app whose ur is another release than itself starts nothing.
func TestAppDaemonOfAnotherAppRelease(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppNewVersion, urAppDaemonAnswer{Result: urAppDaemonOtherVersion, UrVersion: testAppOldVersion})
	computer.awaitProcessCount(0)
}

// The app's update puts another file at its ur's path: the daemon stays while a session is open and ends at its idle
// minute, and the next start runs the new release over the same state. A package put back older at that path runs too.
func TestAppDaemonThroughTheAppsUpdate(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion})
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	session, err := sidecar.DialDaemon(ctx, filepath.Join(computer.root, "run", "ur", "default.sock"), &sidecar.DaemonHello{
		Mode: sidecar.DaemonModeControl, Version: testAppOldVersion, Pid: int64(os.Getpid()), Cwd: "/",
	})
	if err != nil {
		t.Fatal(err)
	}
	computer.install(testAppPath)
	// the daemon looks at the path at each of these calls too
	for range 20 {
		computer.mustAppDaemon(path, testAppNewVersion, "look", testAppNewVersion,
			urAppDaemonAnswer{Result: urAppDaemonOtherVersion, UrVersion: testAppNewVersion, DaemonVersion: testAppOldVersion, Restart: true})
	}
	computer.awaitProcessCount(1)
	session.Close()
	computer.awaitProcessCount(0)
	computer.mustAppDaemon(path, testAppNewVersion, "start", testAppNewVersion, urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppNewVersion})

	computer.install(testAppPath)
	computer.awaitProcessCount(0)
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion})
}

// What is in directory and below: each file's mode and content's hash.
func testUrTree(t *testing.T, directory string) map[string]string {
	t.Helper()
	tree := map[string]string{}
	err := filepath.WalkDir(directory, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		tree[path] = info.Mode().String()
		if info.Mode().IsRegular() {
			content, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			tree[path] += fmt.Sprintf(" %x", sha256.Sum256(content))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return tree
}

// An older package put back over a newer release's state in a format it does not know: at that release's own path, and by
// the person's word, it says so, starts nothing and changes nothing. The newer release put back goes on.
func TestAppDaemonLeavesAStateItCannotRead(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppPath)
	running := urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppNewVersion}
	computer.mustAppDaemon(path, testAppNewVersion, "start", testAppNewVersion, running)
	computer.kill(syscall.SIGTERM)
	computer.awaitProcessCount(0)
	state := filepath.Join(computer.root, "home", ".local", "state", "ur", "default")
	release, err := readUrDaemonRelease(state)
	if err != nil || release == nil || release.Format != urDaemonStateFormat {
		t.Fatalf("the record: %+v, %v", release, err)
	}
	release.Format += 1
	if err := writeUrDaemonRelease(state, release); err != nil {
		t.Fatal(err)
	}
	logPath, _ := urDaemonLogPath(state)
	// the state as it stands, and its log, which holds what each start said and whose lines stay
	read := func() (map[string]string, string) {
		log, err := os.ReadFile(logPath)
		if err != nil {
			t.Fatal(err)
		}
		tree := testUrTree(t, state)
		delete(tree, logPath)
		return tree, string(log)
	}
	before, logBefore := read()

	computer.install(testAppPath)
	computer.mustAppDaemon(path, testAppOldVersion, "start", testAppOldVersion,
		urAppDaemonAnswer{Result: urAppDaemonNewerState, UrVersion: testAppOldVersion, DaemonVersion: testAppNewVersion})
	for _, args := range [][]string{{"status"}, {"daemon"}, {"daemon", "--allow-older"}} {
		ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
		output, err := computer.command(ctx, path, testAppOldVersion, args...).CombinedOutput()
		cancel()
		if err == nil || !strings.Contains(string(output), "cannot read what it wrote: nothing was changed; install ur "+testAppNewVersion) {
			t.Errorf("an older ur %v: %v, %s", args, err, output)
		}
	}
	computer.awaitProcessCount(0)
	after, logAfter := read()
	if !maps.Equal(before, after) {
		t.Fatalf("an older ur changed the state: %v, was %v", after, before)
	}
	// every daemon says there why it ended, one that is refused too (DESIGN 5.9's log/)
	if said, grew := strings.CutPrefix(logAfter, logBefore); !grew || !strings.Contains(said, "cannot read what it wrote") {
		t.Fatalf("an older ur dropped lines of the log, or doesn't say there why it ended: %s, was %s", logAfter, logBefore)
	}

	release.Format = urDaemonStateFormat
	if err := writeUrDaemonRelease(state, release); err != nil {
		t.Fatal(err)
	}
	computer.install(testAppPath)
	computer.mustAppDaemon(path, testAppNewVersion, "start", testAppNewVersion, running)
}
