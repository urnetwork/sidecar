//go:build linux && ur_enclave

// Native launch ownership around cancellation, without a shell, network, or
// enclave image. The helper is a fixed re-execution of this test binary.
package sidecar

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

const (
	enclaveContainerDeadlineHelperEnv = "UR_ENCLAVE_DEADLINE_FIXTURE"
	enclaveContainerDeadlineReady     = "fixed helper ready\n"
	enclaveContainerDeadlinePartial   = "fixed helper partial stderr\n"
	enclaveContainerDeadlineAdvance   = "advance fixed helper\n"
	enclaveContainerDeadlineHeld      = "fixed helper still held\n"
)

// A benign child writes two fixed markers and waits on its parent's pipe.
func TestEnclaveContainerFixedDeadlineHelper(t *testing.T) {
	if os.Getenv(enclaveContainerDeadlineHelperEnv) != "1" {
		return
	}
	write := func(output *os.File, text string) {
		if _, err := io.WriteString(output, text); err != nil {
			os.Exit(2)
		}
	}
	write(os.Stderr, enclaveContainerDeadlinePartial)
	write(os.Stdout, enclaveContainerDeadlineReady)
	input := bufio.NewReader(os.Stdin)
	line, err := input.ReadString('\n')
	if errors.Is(err, io.EOF) {
		os.Exit(0)
	}
	if err != nil || line != enclaveContainerDeadlineAdvance {
		os.Exit(2)
	}
	write(os.Stdout, enclaveContainerDeadlineHeld)
	if _, err := io.Copy(io.Discard, input); err != nil {
		os.Exit(2)
	}
	os.Exit(0)
}

// A start uses only the test binary and one fixed selector.
func enclaveContainerFixedDeadlineCommand(t *testing.T) *EnclaveContainerCommand {
	t.Helper()
	binary, err := os.Executable()
	if err != nil || !filepath.IsAbs(binary) {
		t.Fatalf("resolve the native test executable: %v", err)
	}
	return &EnclaveContainerCommand{
		Argv: []string{binary, "-test.run=^TestEnclaveContainerFixedDeadlineHelper$", "-test.count=1", "-test.timeout=15s"},
		Env:  []string{enclaveContainerDeadlineHelperEnv + "=1"},
	}
}

// An already canceled or expired launch must not return a running process.
func TestEnclaveContainerLinuxRejectsEndedLaunchContext(t *testing.T) {
	system := newEnclaveContainerLinuxSystem()
	canceled, stopCanceled := context.WithCancel(t.Context())
	stopCanceled()
	expired, stopExpired := context.WithDeadline(t.Context(), time.Now().Add(-time.Second))
	defer stopExpired()
	for _, launch := range []struct {
		name string
		call func(context.Context, *EnclaveContainerCommand) (EnclaveContainerProcess, error)
	}{
		{name: "supervisor", call: system.Start},
		{name: "exec", call: system.Run},
	} {
		for _, deadline := range []struct {
			name string
			ctx  context.Context
			err  error
		}{
			{name: "canceled", ctx: canceled, err: context.Canceled},
			{name: "expired", ctx: expired, err: context.DeadlineExceeded},
		} {
			process, err := launch.call(deadline.ctx, enclaveContainerFixedDeadlineCommand(t))
			if process != nil {
				// Own cleanup even if old code incorrectly started it.
				killErr := process.Kill()
				_, waitErr := process.Wait()
				t.Errorf("%s/%s started a process despite %v (launch %v, cleanup %v / %v)", launch.name, deadline.name, deadline.err, err, killErr, waitErr)
				continue
			}
			if !errors.Is(err, deadline.err) {
				t.Errorf("%s/%s launch refusal = %v, want %v", launch.name, deadline.name, err, deadline.err)
			}
		}
	}
	// A preparation error must not mask a context that has already ended.
	command := enclaveContainerFixedDeadlineCommand(t)
	command.CgroupPath = filepath.Join(t.TempDir(), "missing-parent")
	command.CgroupLeaf = true
	process, err := system.Run(canceled, command)
	if process != nil {
		killErr := process.Kill()
		_, waitErr := process.Wait()
		t.Errorf("started a process beneath an absent parent (cleanup %v / %v)", killErr, waitErr)
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("preparation masked ended launch: %v, want %v", err, context.Canceled)
	}
	if _, err := os.Stat(command.CgroupPath); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("unexpected preparation beneath an absent parent: %v", err)
	}
}

// Cancels at the first context check that can see a prepared leaf directory.
// The disposable directory is not a mounted cgroup.
type enclaveContainerLeafCancelContext struct {
	context.Context
	cancel   context.CancelFunc
	path     string
	observed bool
	readErr  error
}

// Rechecks the temporary leaf before reporting the launch lifetime.
func (self *enclaveContainerLeafCancelContext) Err() error {
	if !self.observed {
		var entries []os.DirEntry
		entries, self.readErr = os.ReadDir(self.path)
		self.observed = len(entries) == 1 && entries[0].IsDir()
		if self.readErr != nil || self.observed {
			self.cancel()
		}
	}
	return self.Context.Err()
}

// The final cancellation check must run after leaf preparation and remove that leaf on refusal.
func TestEnclaveContainerLinuxRemovesPreparedLeafOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	check := &enclaveContainerLeafCancelContext{Context: ctx, cancel: cancel, path: t.TempDir()}
	command := enclaveContainerFixedDeadlineCommand(t)
	command.CgroupPath, command.CgroupLeaf = check.path, true
	process, err := newEnclaveContainerLinuxSystem().Run(check, command)
	if process != nil {
		killErr := process.Kill()
		_, waitErr := process.Wait()
		t.Errorf("started a process from a canceled leaf (cleanup %v / %v)", killErr, waitErr)
	}
	if check.readErr != nil {
		t.Fatal(check.readErr)
	}
	if !check.observed {
		t.Error("context did not observe a prepared exec leaf before launch")
	}
	if !errors.Is(err, context.Canceled) {
		t.Errorf("leaf launch refusal = %v, want %v", err, context.Canceled)
	}
	entries, readErr := os.ReadDir(check.path)
	if readErr != nil || len(entries) != 0 {
		t.Fatalf("refused launch left %d prepared leaves, read error %v", len(entries), readErr)
	}
}

// A successful launch transfers process ownership. Closing its launch context
// alone cannot kill it; an explicit owner Kill and Wait preserve prior output.
func TestEnclaveContainerLinuxCallerReapsOwnedProcess(t *testing.T) {
	inRead, inWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer inRead.Close()
	defer inWrite.Close()
	outRead, outWrite, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer outRead.Close()
	defer outWrite.Close()
	stderr, err := os.CreateTemp(t.TempDir(), "partial-stderr-")
	if err != nil {
		t.Fatal(err)
	}
	defer stderr.Close()
	command := enclaveContainerFixedDeadlineCommand(t)
	command.Stdin, command.Stdout, command.Stderr = inRead, outWrite, stderr
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	process, err := newEnclaveContainerLinuxSystem().Run(ctx, command)
	if err != nil || process == nil {
		t.Fatalf("launch the fixed helper: %v", err)
	}
	native, ok := process.(*enclaveContainerLinuxProcess)
	if !ok {
		_ = process.Kill()
		_, _ = process.Wait()
		t.Fatalf("unexpected native process handle %T", process)
	}
	var waitDone chan struct{}
	defer func() {
		// Cleanup must still end the fixture if the behavior under test fails.
		_ = inWrite.Close()
		_ = native.cmd.Process.Kill()
		if waitDone == nil {
			_, _ = process.Wait()
			return
		}
		select {
		case <-waitDone:
		case <-time.After(5 * time.Second):
			t.Error("fixed helper did not reap during cleanup")
		}
	}()
	_ = inRead.Close()
	_ = outWrite.Close()
	output := bufio.NewReader(outRead)
	read := func(want string) {
		t.Helper()
		if err := outRead.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		got, err := output.ReadString('\n')
		if err != nil || got != want {
			t.Fatalf("fixed helper output = %q, %v, want %q", got, err, want)
		}
	}
	read(enclaveContainerDeadlineReady)
	cancel()
	if _, err := io.WriteString(inWrite, enclaveContainerDeadlineAdvance); err != nil {
		t.Fatal(err)
	}
	read(enclaveContainerDeadlineHeld)
	if err := process.Kill(); err != nil {
		t.Fatal(err)
	}
	waitDone = make(chan struct{})
	var exitCode int
	var waitErr error
	go func() {
		defer close(waitDone)
		exitCode, waitErr = process.Wait()
	}()
	select {
	case <-waitDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the explicitly killed fixed helper was not reaped")
	}
	if exitCode != -1 || waitErr != nil || native.cmd.ProcessState == nil {
		t.Fatalf("reaped process exit = %d, %v, state %v", exitCode, waitErr, native.cmd.ProcessState)
	}
	status, ok := native.cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() || status.Signal() != syscall.SIGKILL {
		t.Fatalf("unexpected reaped child status: %v", native.cmd.ProcessState)
	}
	stderrBytes, err := os.ReadFile(stderr.Name())
	if err != nil || string(stderrBytes) != enclaveContainerDeadlinePartial {
		t.Fatalf("partial stderr = %q, %v, want %q", stderrBytes, err, enclaveContainerDeadlinePartial)
	}
}

// A scope's kill is over only once the kernel counts no process in it. The process the scope began with is dead in each
// case, and what it left behind is what the scope's own count says.
func TestEnclaveContainerLinuxKillWaitsForTheScope(t *testing.T) {
	for name, sample := range map[string]struct {
		events string
		later  string
		left   bool
	}{
		"empty": {events: "populated 0\nfrozen 0\n"}, "gone": {}, "left behind": {events: "populated 1\nfrozen 0\n", left: true},
		"slow to die": {events: "populated 1\nfrozen 0\n", later: "populated 0\nfrozen 0\n"},
	} {
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("sleep", "600")
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			scope := t.TempDir()
			count := filepath.Join(scope, "cgroup.events")
			if sample.events != "" {
				if err := os.WriteFile(count, []byte(sample.events), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			process := &enclaveContainerLinuxProcess{cmd: cmd, cgroupPath: scope, emptyTimeout: 100 * time.Millisecond}
			if sample.later != "" {
				process.emptyTimeout = time.Minute
				time.AfterFunc(20*time.Millisecond, func() {
					// whole at once, as the kernel's own file is
					os.WriteFile(count+".next", []byte(sample.later), 0o600)
					os.Rename(count+".next", count)
				})
			}
			if err := process.Kill(); (err != nil) != sample.left {
				t.Errorf("the kill answered %v", err)
			}
			if _, err := process.Wait(); err != nil {
				t.Error(err)
			}
		})
	}
}
