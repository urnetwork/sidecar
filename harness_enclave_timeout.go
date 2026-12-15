//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"time"
)

// Bounds for the enclave tool's future timeout option and per-stream capture.
type harnessEnclaveTimeoutSettings struct {
	// The command window when the option is omitted.
	DefaultSeconds int64
	// The smallest explicit window, in seconds.
	MinSeconds int64
	// The largest explicit window, in seconds.
	MaxSeconds int64
	// The bytes retained independently for each output stream.
	StreamByteCount int
}

// Takes the owner-selected timeout and stream limits from §7.5 and Q-HARN-29.
func defaultHarnessEnclaveTimeoutSettings() harnessEnclaveTimeoutSettings {
	return harnessEnclaveTimeoutSettings{
		DefaultSeconds:  120,
		MinSeconds:      1,
		MaxSeconds:      86_400,
		StreamByteCount: 256 * 1024,
	}
}

// The option must be omitted or contain an in-range integer number of seconds.
var errHarnessEnclaveTimeout = errors.New("timeout_s must be an integer in the allowed range")

// Resolves an omitted option and validates a supplied value before converting its units.
func (self harnessEnclaveTimeoutSettings) timeout(option json.RawMessage) (time.Duration, error) {
	seconds := self.DefaultSeconds
	if option != nil {
		var supplied *int64
		if err := json.Unmarshal(option, &supplied); err != nil || supplied == nil {
			return 0, errHarnessEnclaveTimeout
		}
		seconds = *supplied
	}
	if seconds < max(1, self.MinSeconds) || min(self.MaxSeconds, int64(math.MaxInt64)/int64(time.Second)) < seconds {
		return 0, errHarnessEnclaveTimeout
	}
	return time.Duration(seconds) * time.Second, nil
}

// The retained prefix of a stream. Each stream has one writer, which finishes before the owner publishes completion.
type harnessEnclaveStream struct {
	byteCount int
	data      []byte
	truncated bool
}

// Keeps what fits and consumes the full write so an overflowing pipe can still drain.
func (self *harnessEnclaveStream) Write(data []byte) (int, error) {
	keep := min(len(data), max(0, self.byteCount-len(self.data)))
	self.data = append(self.data, data[:keep]...)
	self.truncated = self.truncated || keep < len(data)
	return len(data), nil
}

// What the owner reports after reaping and draining its entire execution scope, or when it cannot prove that cleanup.
type harnessEnclaveProcessCompletion struct {
	finishedAt time.Time
	exitCode   int
	// The owner stopped the scope, which can finish on the same clock tick as the request.
	stopped bool
	err     error
}

// One settled result, separate from the synthetic scope's cleanup errors.
type harnessEnclaveProcessOutcome struct {
	exitCode        int
	timedOut        bool
	stdout          string
	stderr          string
	stdoutTruncated bool
	stderrTruncated bool
}

// Signals exercised by the fake owner. The waiter owns closing stop once. The owner dates and sends one completion
// on the waiter's clock after its scope is empty and it has stopped writing to both streams. The mailbox has room
// for this report even when the waiter has already left.
type harnessEnclaveProcess struct {
	stop      chan struct{}
	completed chan harnessEnclaveProcessCompletion
	stdout    harnessEnclaveStream
	stderr    harnessEnclaveStream
}

// Creates the fake owner's private signals and two independently bounded streams.
func (self harnessEnclaveTimeoutSettings) capture() *harnessEnclaveProcess {
	return &harnessEnclaveProcess{
		stop:      make(chan struct{}),
		completed: make(chan harnessEnclaveProcessCompletion, 1),
		stdout:    harnessEnclaveStream{byteCount: self.StreamByteCount},
		stderr:    harnessEnclaveStream{byteCount: self.StreamByteCount},
	}
}

// The ownership protocol supplied no settled process result.
var errHarnessEnclaveProcessIncomplete = errors.New("the owned process did not confirm cleanup")

// Arms a cancellable clock signal for an absolute limit.
func harnessEnclaveProcessTimer(clock Clock, limit time.Time) (<-chan struct{}, func() bool) {
	fired := make(chan struct{})
	stop := ClockAfterFuncAt(clock, limit, func() { close(fired) })
	return fired, stop
}

// Publishes bytes only once the owner has finished writing and confirmed cleanup.
func (self *harnessEnclaveProcess) outcome(completion harnessEnclaveProcessCompletion, received bool, interrupted error, timedOut bool) (*harnessEnclaveProcessOutcome, error) {
	if completion.err != nil {
		return nil, errors.Join(interrupted, completion.err)
	}
	if !received || completion.finishedAt.IsZero() {
		return nil, errors.Join(interrupted, errHarnessEnclaveProcessIncomplete)
	}
	if interrupted != nil {
		return nil, interrupted
	}
	return &harnessEnclaveProcessOutcome{
		exitCode:        completion.exitCode,
		timedOut:        timedOut,
		stdout:          string(self.stdout.data),
		stderr:          string(self.stderr.data),
		stdoutTruncated: self.stdout.truncated,
		stderrTruncated: self.stderr.truncated,
	}, nil
}

// Waits once for already-owned work. The finish time decides whether the command exceeded its limit, including
// when the owner could only publish it after a stop request. At the limit, an applied stop counts as a timeout.
// Without a published result, caller cancellation wins if already observed. Once stop is requested, a separate
// cleanup interval applies regardless of the caller's cancellation.
func (self *harnessEnclaveProcess) wait(ctx context.Context, clock Clock, timeout, cleanupTimeout time.Duration) (*harnessEnclaveProcessOutcome, error) {
	if self.stop == nil || self.completed == nil || timeout <= 0 || cleanupTimeout <= 0 {
		return nil, errHarnessEnclaveProcessIncomplete
	}
	clock = clockOrReal(clock)
	limit := clock.Now().Add(timeout)
	deadline, stopDeadline := harnessEnclaveProcessTimer(clock, limit)
	defer stopDeadline()
	select {
	case completed, ok := <-self.completed:
		return self.outcome(completed, ok, nil, completed.finishedAt.After(limit))
	case <-ctx.Done():
	case <-deadline:
	}
	select {
	case completed, ok := <-self.completed:
		return self.outcome(completed, ok, nil, completed.finishedAt.After(limit))
	default:
	}
	interrupted := ctx.Err()
	cleanupLimit := clock.Now().Add(cleanupTimeout)
	close(self.stop)
	cleanup, stopCleanup := harnessEnclaveProcessTimer(clock, cleanupLimit)
	defer stopCleanup()
	var completed harnessEnclaveProcessCompletion
	var received bool
	select {
	case completed, received = <-self.completed:
	case <-cleanup:
		select {
		case completed, received = <-self.completed:
		default:
		}
	}
	if received && completed.finishedAt.After(cleanupLimit) {
		return nil, errors.Join(interrupted, errHarnessEnclaveProcessIncomplete, completed.err)
	}
	timedOut := completed.finishedAt.After(limit) || (completed.finishedAt.Equal(limit) && completed.stopped)
	return self.outcome(completed, received, interrupted, timedOut)
}
