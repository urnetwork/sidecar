//go:build !windows

package cli

import (
	"bufio"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// The daemon that a cloud machine's first ur starts, ephemeral and so without a log, dies of a panic in a goroutine of its
// own (REC-7): the panic's words and stack stand in its state. The next daemon keeps that trace, says that it is there, and
// leaves none of its own as it ends in order. Each is this image as ur, a process of its own on a private home, which reaches
// no service (ur_process_test.go). TestDaemonLeavesATraceOfItsCrash has the daemon with a log too, on Linux alone, since it
// would open this account's keychain here.
func TestEphemeralDaemonLeavesATraceOfItsCrash(t *testing.T) {
	if testing.Short() {
		t.Skip("starts processes")
	}
	image, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	root := shortTestDirectory(t)
	home, run := filepath.Join(root, "home"), filepath.Join(root, "run")
	for _, directory := range []string{home, run} {
		if err := os.Mkdir(directory, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	pipe := filepath.Join(root, "crash")
	if err := unix.Mkfifo(pipe, 0o600); err != nil {
		t.Fatal(err)
	}
	state := filepath.Join(home, ".local", "state", "ur", "default")
	if runtime.GOOS == "darwin" {
		state = filepath.Join(home, "Library", "Application Support", "ur", "default")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 2*urTestTimeout)
	defer cancel()
	// a daemon that serves, and what it says from there to its end
	serve := func(environment ...string) (*exec.Cmd, func() (string, error)) {
		t.Helper()
		command := exec.CommandContext(ctx, image, "daemon", "--ephemeral")
		command.Dir = "/"
		command.Env = append([]string{testUrProcessVersionVariable + "=" + testAppOldVersion, testUrProcessTopVariable + "=" + strconv.Itoa(os.Getpid()),
			"HOME=" + home, "TMPDIR=" + run, "XDG_RUNTIME_DIR=" + run, "PATH=/usr/bin:/bin"}, environment...)
		stderr, err := command.StderrPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err := command.Start(); err != nil {
			t.Fatal(err)
		}
		said := []string{}
		lines := bufio.NewScanner(stderr)
		for lines.Scan() {
			said = append(said, lines.Text())
			if strings.Contains(lines.Text(), "daemon of instance default serving") {
				return command, func() (string, error) {
					for lines.Scan() {
						said = append(said, lines.Text())
					}
					return strings.Join(said, "\n"), command.Wait()
				}
			}
		}
		t.Fatalf("the daemon ended before it served: %v\n%s", command.Wait(), strings.Join(said, "\n"))
		return nil, nil
	}

	_, ended := serve(testUrProcessCrashVariable + "=" + pipe)
	hold, err := os.OpenFile(pipe, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	hold.Close()
	if said, err := ended(); err == nil || !strings.Contains(said, testUrProcessCrashWords) {
		t.Fatalf("the daemon that crashes: %v\n%s", err, said)
	}
	logs := testUrDaemonLogs(t, state)
	trace := logs[urDaemonCrashFileName]
	if len(logs) != 1 || !strings.HasPrefix(trace, "panic: "+testUrProcessCrashWords) || !strings.Contains(trace, "crashTestUr") {
		t.Fatalf("what the daemon that crashed left: %q", logs)
	}
	if info, err := os.Lstat(filepath.Join(state, urDaemonLogDirectoryName, urDaemonCrashFileName)); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("the trace is open to others: %v, %v", info, err)
	}

	next, ended := serve()
	if err := next.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if said, err := ended(); err != nil || !strings.Contains(said, "the daemon before this one crashed") {
		t.Fatalf("the next daemon: %v\n%s", err, said)
	}
	if logs := testUrDaemonLogs(t, state); len(logs) != 1 || logs[urDaemonCrashFileName+".1"] != trace {
		t.Fatalf("after the next daemon: %q", logs)
	}
}
