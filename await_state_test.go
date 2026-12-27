package sidecar

// Waits for a state that no event tells of, among them a goroutine parked at a lock, with a bound and no sleep.

import (
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

// Waits for a state that no event tells of, which holds reads, and fails the test where it never comes.
func awaitTestState(t *testing.T, what string, holds func() bool) {
	t.Helper()
	guard := time.After(testScaled(30 * time.Second))
	for !holds() {
		select {
		case <-guard:
			t.Fatalf("%s: it never came", what)
		default:
		}
		runtime.Gosched()
	}
}

// Waits until a goroutine is parked at calls (testParkedAt) and fails the test where ended answers first, so a test
// proves that a call waits by the wait itself and not by the time that passes.
func awaitTestParked[T any](t *testing.T, what string, state string, calls string, ended <-chan T) {
	t.Helper()
	awaitTestState(t, what, func() bool {
		select {
		case answer := <-ended:
			t.Fatalf("%s: it ended with %v and did not wait", what, answer)
		default:
		}
		return testParkedAt(state, calls)
	})
}

// Whether a goroutine is parked in state, as a stack dump names it (sync.Mutex.Lock, select), with calls on its stack:
// its functions, the innermost first, each without its package's path and its arguments and with " < " between them.
func testParkedAt(state string, calls string) bool {
	dump := make([]byte, 1024*1024)
	for {
		byteCount := runtime.Stack(dump, true)
		if byteCount < len(dump) {
			dump = dump[:byteCount]
			break
		}
		dump = make([]byte, 2*len(dump))
	}
	for _, stack := range strings.Split(string(dump), "\n\n") {
		head, frames, _ := strings.Cut(stack, "\n")
		_, status, _ := strings.Cut(head, "[")
		status, _, _ = strings.Cut(status, "]")
		status, _, _ = strings.Cut(status, ",")
		if status != state {
			continue
		}
		functions := []string{}
		for _, line := range strings.Split(frames, "\n") {
			if line == "" || line[0] == '\t' || strings.HasPrefix(line, "created by ") {
				continue
			}
			if end := strings.LastIndex(line, "("); 0 < end {
				line = line[:end]
			}
			functions = append(functions, line[strings.LastIndex(line, "/")+1:])
		}
		if strings.Contains(strings.Join(functions, " < "), calls) {
			return true
		}
	}
	return false
}

// The barrier sees a goroutine that waits for a lock, by the function it waits in, and none once the lock is free.
func TestParkedAtSeesAWaitForALock(t *testing.T) {
	lock := &parkedTestLock{}
	lock.stateLock.Lock()
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		lock.take()
	}()
	awaitTestParked(t, "the lock's second holder", "sync.Mutex.Lock", "sidecar.(*parkedTestLock).take", ended)
	if testParkedAt("select", "sidecar.(*parkedTestLock).take") || testParkedAt("sync.Mutex.Lock", "sidecar.(*parkedTestLock).give") {
		t.Fatal("a wait counts in another state or function")
	}
	lock.stateLock.Unlock()
	<-ended
	if testParkedAt("sync.Mutex.Lock", "sidecar.(*parkedTestLock).take") {
		t.Fatal("a wait counts after its end")
	}
}

// A lock whose second holder parks in take, a function of its own that testParkedAt can name.
type parkedTestLock struct {
	stateLock sync.Mutex
}

// Holds the lock for an instant, under a name of its own.
func (self *parkedTestLock) take() {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
}
