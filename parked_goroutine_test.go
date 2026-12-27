//go:build !ios_extension

package sidecar

import (
	"bytes"
	"runtime"
	"slices"
	"testing"
	"time"
)

// Waits until a goroutine stands blocked in state, as the runtime names it ("select", "chan receive", "sync.Mutex.Lock"),
// with each of functions on its stack. What a test holds back is then known to be waited for, where a moment without an
// answer would prove nothing.
func testAwaitParked(t *testing.T, state string, functions ...string) {
	t.Helper()
	deadline := time.After(ScaledForTest(30 * time.Second))
	for !testIsParked(state, functions...) {
		select {
		case <-deadline:
			t.Fatalf("nothing waits in %q (%s)", functions, state)
		default:
			runtime.Gosched()
		}
	}
}

// Waits until done, for a change of another goroutine's that nothing tells. What tells its change is waited for itself.
func testAwaitDone(t *testing.T, what string, done func() bool) {
	t.Helper()
	deadline := time.After(ScaledForTest(30 * time.Second))
	for !done() {
		select {
		case <-deadline:
			t.Fatalf("waited in vain for %s", what)
		default:
			runtime.Gosched()
		}
	}
}

// Whether a goroutine stands as testAwaitParked says, now.
func testIsParked(state string, functions ...string) bool {
	stacks := make([]byte, 1024*1024)
	for {
		count := runtime.Stack(stacks, true)
		if count < len(stacks) {
			stacks = stacks[:count]
			break
		}
		stacks = make([]byte, 2*len(stacks))
	}
	return slices.ContainsFunc(bytes.Split(stacks, []byte("\n\n")), func(stack []byte) bool {
		// goroutine 7 [chan receive, 2 minutes]:
		header, _, _ := bytes.Cut(stack, []byte("\n"))
		return bytes.Contains(header, []byte("["+state)) &&
			!slices.ContainsFunc(functions, func(function string) bool { return !bytes.Contains(stack, []byte(function)) })
	})
}
