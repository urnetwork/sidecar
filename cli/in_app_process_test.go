//go:build !windows

// This test image as a desktop app that runs ur's daemon in its own process, for in_app_e2e_test.go: one word a line on
// stdin, one JSON object a line on stdout. TestMain runs it where the environment says so (ur_process_test.go).

package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/urnetwork/sidecar"
)

// Set, this image is such an app, and no ur.
const testUrProcessAppVariable = "UR_TEST_PROCESS_APP"

// How long the app's daemon has to come up.
const testAppStartTimeout = 30 * time.Second

// What the app answers to a word.
type testAppAnswer struct {
	// started, other, newer, held, refused, ended, late, busy or idle.
	Result string `json:"result"`
	// With newer: the release that ran the instance.
	Version string `json:"version,omitempty"`
	// With refused and ended: why.
	Error string `json:"error,omitempty"`
}

func runTestAppProcess() int {
	newUrInAppCli = newTestUrProcessCli
	var running sidecar.InAppDaemon
	start := func() *testAppAnswer {
		ctx, cancel := context.WithTimeout(context.Background(), testAppStartTimeout)
		defer cancel()
		daemon, err := sidecar.StartInAppDaemon(ctx, &sidecar.InAppDaemonArgs{
			Instance: "default", Log: newUrStderrLogger(os.Stderr), UrPath: func() string { return "" },
		})
		var newer *sidecar.InAppDaemonNewerState
		switch {
		case errors.As(err, &newer):
			return &testAppAnswer{Result: "newer", Version: newer.Version}
		case errors.Is(err, sidecar.ErrInAppDaemonOther):
			return &testAppAnswer{Result: "other"}
		case errors.Is(err, sidecar.ErrInAppDaemonHeld):
			return &testAppAnswer{Result: "held"}
		case err != nil:
			return &testAppAnswer{Result: "refused", Error: err.Error()}
		}
		running = daemon
		return &testAppAnswer{Result: "started"}
	}
	end := func(drain bool) *testAppAnswer {
		if drain {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			running.Drain(ctx)
		}
		running.Close()
		select {
		case <-running.Done():
		case <-time.After(urInAppCloseTimeout + time.Second):
			return &testAppAnswer{Result: "late"}
		}
		answer := &testAppAnswer{Result: "ended"}
		if err := running.Err(); err != nil {
			answer.Error = err.Error()
		}
		return answer
	}
	words := map[string]func() *testAppAnswer{
		"start": start,
		"quit":  func() *testAppAnswer { return end(true) },
		"close": func() *testAppAnswer { return end(false) },
		"busy": func() *testAppAnswer {
			if running.Busy() {
				return &testAppAnswer{Result: "busy"}
			}
			return &testAppAnswer{Result: "idle"}
		},
	}
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		word, ok := words[lines.Text()]
		if !ok {
			fmt.Fprintf(os.Stderr, "the test's app does not know %q\n", lines.Text())
			return 1
		}
		if err := json.NewEncoder(os.Stdout).Encode(word()); err != nil {
			return 1
		}
	}
	return 0
}
