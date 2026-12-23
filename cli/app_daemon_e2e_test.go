//go:build linux

// ur app-daemon against real daemons (§5.8, §18.4's desktop rows): each ur and each daemon here is a process of its own,
// this test image run as ur by TestMain, on a private home and runtime folder, with a release it is told by its
// environment. No service of URnetwork's is dialed: every service url is a closed port of this host's, or a test's own.
// The sdk's opener is driven over the same image (sdk's sidecar_daemon_e2e_test.go).

package main

import (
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
	before := testUrTree(t, state)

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
	if after := testUrTree(t, state); !maps.Equal(before, after) {
		t.Fatalf("an older ur changed the state: %v, was %v", after, before)
	}

	release.Format = urDaemonStateFormat
	if err := writeUrDaemonRelease(state, release); err != nil {
		t.Fatal(err)
	}
	computer.install(testAppPath)
	computer.mustAppDaemon(path, testAppNewVersion, "start", testAppNewVersion, running)
}
