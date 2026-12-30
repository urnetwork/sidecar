//go:build linux

// A desktop app that runs ur's daemon in its own process, against real urs of the same person (in_app.go; owner decisions
// 1226 to 1228): each app and each ur here is a process of its own, on a computer of the test's (app_daemon_e2e_test.go).

package cli

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math/rand/v2"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

const testAppProgramPath = "opt/URnetwork.AppImage"

// The app's process.
type testAppProcess struct {
	t       *testing.T
	command *exec.Cmd
	stdin   io.WriteCloser
	stdout  *bufio.Reader
	stderr  *bytes.Buffer
}

// Runs the image at path as the app of version, with no daemon yet.
func (self *testUrComputer) app(path string, version string) *testAppProcess {
	self.t.Helper()
	command := self.command(self.t.Context(), path, version)
	command.Env = append(command.Env, testUrProcessAppVariable+"=1")
	app := &testAppProcess{t: self.t, command: command, stderr: &bytes.Buffer{}}
	command.Stderr = app.stderr
	stdin, err := command.StdinPipe()
	if err != nil {
		self.t.Fatal(err)
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		self.t.Fatal(err)
	}
	app.stdin, app.stdout = stdin, bufio.NewReader(stdout)
	if err := command.Start(); err != nil {
		self.t.Fatal(err)
	}
	return app
}

func (self *testAppProcess) say(word string) {
	self.t.Helper()
	if _, err := io.WriteString(self.stdin, word+"\n"); err != nil {
		self.t.Fatalf("%s: %v", word, err)
	}
}

func (self *testAppProcess) want(word string, want testAppAnswer) {
	self.t.Helper()
	self.say(word)
	line, err := self.stdout.ReadBytes('\n')
	if err != nil {
		self.command.Process.Kill()
		self.command.Wait()
		self.t.Fatalf("%s: %v\n%s", word, err, self.stderr)
	}
	answer := testAppAnswer{}
	if err := json.Unmarshal(line, &answer); err != nil {
		self.t.Fatal(err)
	}
	if answer != want {
		self.command.Process.Kill()
		self.command.Wait()
		self.t.Fatalf("%s: %+v, not %+v\n%s", word, answer, want, self.stderr)
	}
}

// Ends the app as a person's Quit does, once its daemon has ended.
func (self *testAppProcess) exit() {
	self.t.Helper()
	self.stdin.Close()
	if err := self.command.Wait(); err != nil {
		self.t.Fatalf("the app's end: %v\n%s", err, self.stderr)
	}
}

func (self *testUrComputer) state() string {
	return filepath.Join(self.root, "home", ".local", "state", "ur", "default")
}

func (self *testUrComputer) release() urDaemonRelease {
	self.t.Helper()
	release, err := readUrDaemonRelease(self.state())
	if err != nil || release == nil {
		self.t.Fatalf("the state's release: %+v, %v", release, err)
	}
	return *release
}

// Every file of the state by its path and content, its log and the lock aside.
func (self *testUrComputer) files() string {
	self.t.Helper()
	listing := &strings.Builder{}
	err := filepath.WalkDir(self.state(), func(path string, entry os.DirEntry, err error) error {
		if err != nil || !entry.Type().IsRegular() || strings.Contains(path, "/support-log/") || entry.Name() == "lock" {
			return err
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		listing.WriteString(path + " " + string(content) + "\n")
		return nil
	})
	if err != nil {
		self.t.Fatal(err)
	}
	return listing.String()
}

// Ends the daemon as its service manager does, and waits for it.
func (self *testUrDaemonProcess) terminate() {
	self.t.Helper()
	if err := self.command.Process.Signal(syscall.SIGTERM); err != nil {
		self.t.Fatal(err)
	}
	if log, err := self.wait(); err != nil {
		self.t.Fatalf("the daemon's end: %v, %s", err, log)
	}
}

// The app serves the person's own ur of its release at ur's socket, under ur's lock, and gives both back.
func TestInAppDaemonServesUr(t *testing.T) {
	computer := newTestUrComputer(t)
	path, ur := computer.install(testAppProgramPath), computer.install(testOtherPath)
	app := computer.app(path, testAppOldVersion)
	app.want("start", testAppAnswer{Result: "started"})
	app.want("start", testAppAnswer{Result: "held"})
	app.want("busy", testAppAnswer{Result: "idle"})
	// ur finds it, and starts nothing beside it
	computer.mustAppDaemon(ur, testAppOldVersion, "start", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonRunning, UrVersion: testAppOldVersion})
	computer.awaitProcessCount(1)
	for path, mode := range map[string]os.FileMode{
		filepath.Join(computer.root, "run", "ur"):                 0o700,
		filepath.Join(computer.root, "run", "ur", "default.sock"): 0o600,
		filepath.Join(computer.state(), "lock"):                   0o600,
	} {
		info, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm()&^mode != 0 {
			t.Errorf("%s is %s, wider than %s", path, info.Mode().Perm(), mode)
		}
	}
	other := computer.app(path, testAppOldVersion)
	other.want("start", testAppAnswer{Result: "other"})
	other.exit()

	began := time.Now()
	app.want("quit", testAppAnswer{Result: "ended"})
	if took := time.Since(began); 8*time.Second < took {
		t.Errorf("the app's daemon took %s to end", took)
	}
	if held, err := sidecar.DaemonLockHeld(computer.state()); err != nil || held {
		t.Fatalf("the lock once the app's daemon has ended: %t, %v", held, err)
	}
	if _, err := os.Lstat(filepath.Join(computer.root, "run", "ur", "default.sock")); err == nil {
		t.Error("the app's daemon left its socket")
	}
	computer.mustAppDaemon(ur, testAppOldVersion, "look", testAppOldVersion, urAppDaemonAnswer{Result: urAppDaemonNone, UrVersion: testAppOldVersion})
	// and again in the same process, over the same state
	app.want("start", testAppAnswer{Result: "started"})
	app.want("close", testAppAnswer{Result: "ended"})
	app.exit()
	computer.awaitProcessCount(0)
}

// Where the person's own daemon runs, the app starts none and changes nothing, and takes over once that has ended.
func TestInAppDaemonLeavesTheirs(t *testing.T) {
	computer := newTestUrComputer(t)
	path, ur := computer.install(testAppProgramPath), computer.install(testOtherPath)
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	daemon := computer.serve(ctx, ur, testAppOldVersion)
	before := computer.release()
	app := computer.app(path, testAppOldVersion)
	app.want("start", testAppAnswer{Result: "other"})
	if after := computer.release(); after != before {
		t.Fatalf("an app that found a daemon wrote %+v over %+v", after, before)
	}
	daemon.terminate()
	app.want("start", testAppAnswer{Result: "started"})
	if release := computer.release(); !release.App || release.Restarts || release.Unit || release.Path != path {
		t.Fatalf("the app's record of itself: %+v", release)
	}
	app.want("quit", testAppAnswer{Result: "ended"})
	app.exit()
}

// A daemon that the person's unit runs waits for the app's to end, and serves then. Asked to end while it waits, it ends
// as one that did nothing wrong.
func TestUnitDaemonWaitsForTheApp(t *testing.T) {
	computer := newTestUrComputer(t)
	path, ur := computer.install(testAppProgramPath), computer.install(testOtherPath)
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	unit := func() *testUrDaemonProcess {
		t.Helper()
		command := computer.command(ctx, ur, testAppOldVersion, "daemon", "--unit")
		stderr, err := command.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		daemon := &testUrDaemonProcess{t: t, command: command, lines: bufio.NewScanner(stderr)}
		daemon.until("another daemon serves this instance: this one waits until it ends")
		return daemon
	}
	app := computer.app(path, testAppOldVersion)
	app.want("start", testAppAnswer{Result: "started"})
	unit().terminate()
	waiting := unit()
	app.want("quit", testAppAnswer{Result: "ended"})
	waiting.until("daemon of instance default serving")
	app.want("start", testAppAnswer{Result: "other"})
	waiting.terminate()
	app.exit()
}

// Of two releases the older opens nothing that the newer wrote, whichever of the two is the app, and says which to update.
func TestInAppDaemonOfAnotherRelease(t *testing.T) {
	computer := newTestUrComputer(t)
	path, ur := computer.install(testAppProgramPath), computer.install(testOtherPath)
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	computer.serve(ctx, ur, testAppNewVersion).terminate()
	before := computer.files()
	older := computer.app(path, testAppOldVersion)
	older.want("start", testAppAnswer{Result: "newer", Version: urReleaseName(testAppNewVersion)})
	older.exit()
	if after := computer.files(); after != before {
		t.Fatalf("an app that is older changed the state:\n%s\nwas\n%s", after, before)
	}

	newer := computer.app(path, testAppNewVersion)
	newer.want("start", testAppAnswer{Result: "started"})
	// while it runs, an older ur is told so in place of any answer: ur status has it as its daemon's line, and what
	// needs the daemon fails with it
	words := urAppOtherReleaseText(testAppNewVersion, testAppOldVersion)
	output, err := computer.command(ctx, ur, testAppOldVersion, "status").CombinedOutput()
	if err != nil || !strings.Contains(string(output), "daemon:     "+words+"\n") {
		t.Errorf("an older ur's status beside the app: %v, %s", err, output)
	}
	output, err = computer.command(ctx, ur, testAppOldVersion, "keys", "ls").CombinedOutput()
	if err == nil || !strings.Contains(string(output), words) {
		t.Errorf("an older ur beside the app: %v, %s", err, output)
	}
	newer.want("quit", testAppAnswer{Result: "ended"})
	newer.exit()
	// and once it has ended, an older ur starts nothing over its state
	output, err = computer.command(ctx, ur, testAppOldVersion, "status").CombinedOutput()
	if err == nil || !strings.Contains(string(output), "The URnetwork app last ran ur "+urReleaseName(testAppNewVersion)) ||
		!strings.Contains(string(output), "ur update") {
		t.Errorf("an older ur after the app: %v, %s", err, output)
	}
	computer.awaitProcessCount(0)
}

// The app killed at any moment, of its first start, of a later one or of its end, leaves what the next start opens.
func TestInAppDaemonKilledAtAnyMoment(t *testing.T) {
	computer := newTestUrComputer(t)
	path := computer.install(testAppProgramPath)
	measured := computer.app(path, testAppOldVersion)
	began := time.Now()
	measured.want("start", testAppAnswer{Result: "started"})
	start := time.Since(began)
	began = time.Now()
	measured.want("quit", testAppAnswer{Result: "ended"})
	quit := time.Since(began)
	measured.exit()
	for run := range 24 {
		if run%3 == 0 {
			// this one is the instance's first
			if err := os.RemoveAll(computer.state()); err != nil {
				t.Fatal(err)
			}
		}
		app := computer.app(path, testAppOldVersion)
		moment := time.Duration(rand.Int64N(int64(start + start/4)))
		if run%3 == 2 {
			app.want("start", testAppAnswer{Result: "started"})
			app.say("quit")
			moment = time.Duration(rand.Int64N(int64(quit + quit/4)))
		} else {
			app.say("start")
		}
		time.Sleep(moment)
		if err := app.command.Process.Kill(); err != nil {
			t.Fatal(err)
		}
		app.command.Wait()
		next := computer.app(path, testAppOldVersion)
		next.want("start", testAppAnswer{Result: "started"})
		next.want("quit", testAppAnswer{Result: "ended"})
		next.exit()
		for line := range strings.Lines(next.stderr.String()) {
			if strings.HasPrefix(line, "E ") {
				t.Errorf("after a kill %s into run %d the next start says: %s", moment, run, line)
			}
		}
	}
	computer.awaitProcessCount(0)
}
