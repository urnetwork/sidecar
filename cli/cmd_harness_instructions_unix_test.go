//go:build darwin || linux

// The Unix editor uses the real controlling terminal despite redirected input
// and output, and receives the temporary path as one literal argument.

package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/creack/pty"
	"golang.org/x/sys/unix"
)

// Enters the helper case as a child with a controlling PTY and redirected Go streams.
func TestUrHarnessInstructionsUnixEditorTerminal(t *testing.T) {
	const helperPathEnv = "UR_TEST_INSTRUCTIONS_EDITOR_PATH"
	if path := os.Getenv(helperPathEnv); path != "" {
		fmt.Fprintln(os.Stdout, "editor helper entered")
		tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		tty.Close()
		fmt.Fprintln(os.Stdout, "editor helper opened its controlling terminal")
		null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer null.Close()
		stdin, stdout, stderr := os.Stdin, os.Stdout, os.Stderr
		os.Stdin, os.Stdout, os.Stderr = null, null, null
		defer func() { os.Stdin, os.Stdout, os.Stderr = stdin, stdout, stderr }()
		const editor = `/bin/sh -c 'test -t 0 && test -t 1 && test -t 2 && printf edited > "$1"' ur-editor`
		if err := editUrHarnessInstructionsOnTty(t.Context(), editor, path); err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(stdout, "editor exited successfully")
		return
	}
	path := filepath.Join(t.TempDir(), "instructions & kept.txt")
	ctx, cancel := context.WithTimeout(t.Context(), urTestTimeout)
	defer cancel()
	master, slave, err := pty.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	masterFd := int(master.Fd())
	if err := unix.SetNonblock(masterFd, true); err != nil {
		t.Fatal(err)
	}
	child, err := os.StartProcess(os.Args[0], []string{os.Args[0], "-test.run=^TestUrHarnessInstructionsUnixEditorTerminal$"}, &os.ProcAttr{
		Env:   append(os.Environ(), helperPathEnv+"="+path),
		Files: []*os.File{slave, slave, slave},
		Sys:   &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer child.Release()
	slave.Close()

	status, transcript, err := waitTestUrHarnessInstructionsEditor(ctx, child.Pid, masterFd)
	t.Logf("editor terminal output %q", transcript)
	if err != nil {
		if !errors.Is(err, unix.ECHILD) {
			// The session and its editor have their own process group. Closing
			// the master also releases a session draining in the kernel.
			killErr := unix.Kill(-child.Pid, unix.SIGKILL)
			if errors.Is(killErr, unix.ESRCH) {
				killErr = nil
			}
			master.Close()
			reapCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
			_, _, reapErr := waitTestUrHarnessInstructionsEditor(reapCtx, child.Pid, -1)
			cancel()
			err = errors.Join(err, killErr, reapErr)
		}
		t.Fatalf("waiting for the terminal editor helper: %v", err)
	}
	if !status.Exited() || status.ExitStatus() != 0 {
		t.Fatalf("the terminal editor helper failed with wait status %v", status)
	}
	text, err := os.ReadFile(path)
	if err != nil || string(text) != "edited" {
		t.Fatalf("the editor did not receive the exact path: %q, %v", text, err)
	}
}

// Drains the PTY even after its diagnostic buffer fills. A session can block
// exiting with unread terminal output on Darwin, so never block in wait4.
func waitTestUrHarnessInstructionsEditor(ctx context.Context, pid, masterFd int) (unix.WaitStatus, string, error) {
	const captureLimit = 4 * 1024
	var status unix.WaitStatus
	var transcript []byte
	var readBuffer [captureLimit]byte
	var poll []unix.PollFd
	if masterFd >= 0 {
		poll = []unix.PollFd{{Fd: int32(masterFd), Events: unix.POLLIN}}
	}
	for ctx.Err() == nil {
		reaped, err := unix.Wait4(pid, &status, unix.WNOHANG, nil)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return status, string(transcript), err
		}
		if reaped == pid {
			if len(poll) != 0 {
				// On Linux the final output can remain queued after exit.
				if count, _ := unix.Read(masterFd, readBuffer[:]); count > 0 {
					transcript = append(transcript, readBuffer[:min(count, captureLimit-len(transcript))]...)
				}
			}
			return status, string(transcript), nil
		}
		ready, err := unix.Poll(poll, 25)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return status, string(transcript), err
		}
		if ready <= 0 {
			continue
		}
		count, err := unix.Read(masterFd, readBuffer[:])
		if count > 0 {
			transcript = append(transcript, readBuffer[:min(count, captureLimit-len(transcript))]...)
			continue
		}
		if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil && !errors.Is(err, unix.EIO) {
			return status, string(transcript), err
		}
		// The slave closed. Linux reports EIO instead of EOF.
		poll = nil
	}
	return status, string(transcript), ctx.Err()
}
