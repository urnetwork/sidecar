//go:build darwin || linux

// Use the actual foreground terminal and authenticated local event
// subscription. A finite synthetic token producer can never reach an engine.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"golang.org/x/sys/unix"
)

// DUE-22. Drive both halves of the terminal while the current run is
// busy. Each key must appear within the same guard as before the stream.
func TestUrHarnessDeadlineTerminalUnderLoad(t *testing.T) {
	if path := os.Getenv(testUrHarnessConsoleUnixPty); path != "" {
		ctx, _, _ := testUrHarnessConsoleUnixChildContext(t, path)
		cli, _, _ := newTestUrCli(os.Getenv(testUrHarnessConsoleUnixCase))
		cli.updateHost = &urUpdateHost{version: "unversioned"}
		handled, err := withUrHarnessConsoleUnixTerminal(ctx, path, true, func(ctx context.Context, terminal *urHarnessConsoleTerminal, size urHarnessConsoleSize, input <-chan []byte) error {
			return cli.runHarnessConsole(ctx, terminal, size, urHarnessConsoleArgs{}, input)
		})
		if !handled || err != nil {
			t.Fatalf("console handling %v, %v", handled, err)
		}
		return
	}

	fake := newTestUrHarnessDaemon()
	fake.agent.Running = true
	daemon := startTestUrDaemon(t, shortTestDirectory(t), fake.register)
	master, slave := testUrHarnessConsoleUnixOpenPty(t)
	if err := pty.Setsize(slave, &pty.Winsize{Cols: 132, Rows: 24}); err != nil {
		t.Fatal(err)
	}
	child := testUrHarnessConsoleUnixStart(t, master, slave, daemon.socketPath)
	fd := int(master.Fd())
	if err := unix.SetNonblock(fd, true); err != nil {
		t.Fatal(err)
	}
	write := func(input string) {
		t.Helper()
		if n, err := unix.Write(fd, []byte(input)); n != len(input) || err != nil {
			t.Fatalf("input %d, %v", n, err)
		}
	}
	// What the terminal wrote while the test waited for a call. One frame can be more than the terminal holds, and the
	// child gives up on a write that waits past its bound, so the terminal is read during those waits too.
	behind := ""
	await := func(method string) testUrHarnessCall {
		t.Helper()
		waiting, answered, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		drained := make(chan string, 1)
		go func() {
			drained <- testUrHarnessConsoleUnixDrain(fd, int(waiting.Fd()))
		}()
		defer func() {
			answered.Close()
			behind += <-drained
			waiting.Close()
		}()
		return fake.await(t, method)
	}
	// Drain output continuously. Every read remains bounded, even
	// if a broken renderer keeps emitting unrelated model text.
	observe := func(want string, until time.Time) {
		t.Helper()
		var display strings.Builder
		display.WriteString(behind)
		behind = ""
		for !strings.Contains(display.String(), want) {
			left := time.Until(until)
			if left <= 0 {
				t.Fatalf("terminal did not echo %q before the deadline", want)
			}
			poll := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}, {Fd: int32(child.report.Fd()), Events: unix.POLLIN}}
			n, err := unix.Poll(poll, max(1, int(left.Milliseconds())))
			if err == unix.EINTR {
				continue
			}
			if err != nil || n == 0 || poll[0].Revents&unix.POLLIN == 0 {
				t.Fatalf("terminal stopped before %q, %v", want, err)
			}
			display.Write(testUrHarnessConsoleUnixRead(t, fd))
		}
	}
	if !await(sidecar.HarnessDaemonMethodEvents).confirmed {
		t.Fatal("missing attended subscription")
	}
	observe("[Stop]", time.Now().Add(urTestTimeout))
	bound := sidecartest.Scaled(defaultUrHarnessConsoleUnixSettings().writeTimeout)
	draft := ""
	key := func(letter string) {
		t.Helper()
		started := time.Now()
		draft += letter
		write(letter)
		observe("> "+draft, started.Add(bound))
		t.Logf("draft length %d echoed in %s", len(draft), time.Since(started))
	}
	key("h")
	// Bound CPU work per synthetic token. The frame and the token can
	// arrive in either order. The next read proves the token was consumed.
	for i, letter := range []string{"e", "l", "p"} {
		started := make(chan struct{})
		finished := make(chan struct{})
		go func() {
			defer close(finished)
			digest := sha256.Sum256([]byte(letter))
			close(started)
			for range 4096 {
				digest = sha256.Sum256(digest[:])
			}
			next := uint64(i + 1)
			raw := fmt.Sprintf(`{"type":"message_update","agent":%q,"seq":%d,"assistantMessageEvent":{"type":"text_delta","contentIndex":0,"delta":"%x"}}`, fake.agent.Agent, next, digest[:4])
			fake.queue(next, false, raw)
		}()
		<-started
		key(letter)
		<-finished
		await(sidecar.HarnessDaemonMethodEvents)
	}
	write("\r")
	steer := await(sidecar.HarnessDaemonMethodPrompt)
	var params sidecar.HarnessPromptParams
	if !steer.confirmed || json.Unmarshal(steer.params, &params) != nil || params.Mode != sidecar.HarnessPromptModeSteer || params.Text != draft || params.Agent != fake.agent.Agent {
		t.Fatal("typing did not steer the active run")
	}
	observe("Steer queued", time.Now().Add(bound))
	write("\x1b[B" + strings.Repeat("\x1b[C", 5) + "\r\r\x04")
	stop := await(sidecar.HarnessDaemonMethodPrompt)
	var abort sidecar.HarnessPromptParams
	if !stop.confirmed || json.Unmarshal(stop.params, &abort) != nil || abort.Mode != sidecar.HarnessPromptModeAbort || abort.Agent != fake.agent.Agent {
		t.Fatal("stop did not reach the active run")
	}
	testUrHarnessConsoleUnixDrain(fd, int(child.report.Fd()))
	child.wait(t)
	if len(fake.callsOf(sidecar.HarnessDaemonMethodClose)) != 0 {
		t.Fatal("terminal detach closed the agent")
	}
}

// Reads the terminal until the descriptor until has something to read or its writer closed it, and returns what it read.
func testUrHarnessConsoleUnixDrain(terminal int, until int) string {
	var output strings.Builder
	var buf [4096]byte
	fds := []unix.PollFd{{Fd: int32(terminal), Events: unix.POLLIN}, {Fd: int32(until), Events: unix.POLLIN}}
	for {
		if _, err := unix.Poll(fds, -1); err != nil && err != unix.EINTR {
			return output.String()
		} else if err != nil {
			continue
		}
		if fds[0].Revents != 0 {
			n, err := unix.Read(terminal, buf[:])
			if 0 < n {
				output.Write(buf[:n])
			} else if err != unix.EINTR && err != unix.EAGAIN {
				// the other side is closed, which poll would tell again and again
				fds[0].Fd = -1
			}
			continue
		}
		if fds[1].Revents != 0 {
			return output.String()
		}
	}
}
