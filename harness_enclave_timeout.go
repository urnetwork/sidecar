//go:build !ios_extension && !sidecar_http

// bash's time and output limits in an enclave's Harness (DESIGN-COMPUTE §7.5's bash row; D-HARN-31, Q-HARN-29;
// HARN-M14-05, plan HARNESS-MODES's runtime contracts), for harness_tool_bash.go:
//
//	timeout   timeout_s, a whole number of seconds from BashMinTimeout to BashMaxTimeout, or BashTimeout where the
//	          call names none; anything else (a fraction, a string, null, a number past the range) is refused before
//	          the command starts
//	streams   stdout and stderr each keep their first BashStreamByteCount bytes; a write past that is read whole and
//	          dropped, so a command writing more never blocks on a full pipe, and the stream is marked truncated
//	owner     the goroutine that holds the started process (own): it waits for the process to exit, which on the
//	          container's system returns only once both streams are written in full (HarnessContainer), and reports
//	          one completion dated on the Harness's clock; asked to stop, it kills the process and everything it
//	          started (its Exec's cgroup leaf) and joins it before it reports
//	waiter    the call (wait): at the limit, or at the call's cancel, it asks the owner to stop and gives it
//	          BashStopTimeout to confirm; output is published only once the owner confirms, so a result never holds
//	          bytes a live writer could still change, and a cleanup that fails or comes late fails the call with none
//	          of the output
//
// Whether a command timed out is read from the finish time its owner reports, not from which signal the waiter saw
// first: a command that finished before its limit is not timed out even where its report came after the stop, and one
// stopped at its limit exactly is.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sync"
	"time"
)

var (
	// The call's timeout_s is not a whole number of seconds within bash's range.
	errHarnessEnclaveTimeout = errors.New("timeout_s must be a whole number of seconds")
	// The owner reported no settled end of the command and everything it started, or reported it too late.
	errHarnessEnclaveProcessIncomplete = errors.New("the command's process did not confirm it ended with everything it started")
	// The wait was made with no owner signals, or given no time.
	errHarnessEnclaveProcessArgs = errors.New("the command's wait has no owner or no time")
)

// The time a call's timeout_s option gives its command: BashTimeout where option is absent, else the whole seconds it
// names, refused outside BashMinTimeout to BashMaxTimeout and wherever the bound it reads is not positive.
func harnessBashTimeout(settings *HarnessSettings, option json.RawMessage) (time.Duration, error) {
	refused := fmt.Errorf("%w from %d to %d", errHarnessEnclaveTimeout, int64(settings.BashMinTimeout/time.Second),
		int64(settings.BashMaxTimeout/time.Second))
	if option == nil {
		if settings.BashTimeout <= 0 {
			return 0, refused
		}
		return settings.BashTimeout, nil
	}
	var seconds *int64
	if err := json.Unmarshal(option, &seconds); err != nil || seconds == nil {
		return 0, refused
	}
	if *seconds < 1 || math.MaxInt64/int64(time.Second) < *seconds {
		return 0, refused
	}
	timeout := time.Duration(*seconds) * time.Second
	if settings.BashMinTimeout <= 0 || settings.BashMaxTimeout <= 0 || timeout < settings.BashMinTimeout ||
		settings.BashMaxTimeout < timeout {
		return 0, refused
	}
	return timeout, nil
}

// The kept prefix of one stream. Each stream has one writer, the process's copy of it, which finishes before the owner
// reports.
type harnessEnclaveStream struct {
	stateLock sync.Mutex
	byteCount int
	data      []byte
	truncated bool
}

// Keeps what fits and consumes the whole write, so an overflowing pipe still drains.
func (self *harnessEnclaveStream) Write(data []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	keep := min(len(data), max(0, self.byteCount-len(self.data)))
	self.data = append(self.data, data[:keep]...)
	self.truncated = self.truncated || keep < len(data)
	return len(data), nil
}

// Take a bounded copy while the command can still be writing.
func (self *harnessEnclaveStream) snapshot() string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return string(self.data)
}

// Read both pipes without keeping a writer waiting for a listener.
func (self *harnessEnclaveProcess) snapshot() string {
	out, errText := self.stdout.snapshot(), self.stderr.snapshot()
	if out == "" {
		return errText
	}
	if errText == "" {
		return out
	}
	return out + "\n" + errText
}

// What the owner reports once the process has exited with its streams written, or once a stop's kill is joined; or
// that it cannot prove that cleanup.
type harnessEnclaveProcessCompletion struct {
	finishedAt time.Time
	exitCode   int
	// The owner stopped the process, which can finish on the same clock tick as the limit.
	stopped bool
	err     error
}

// One settled result.
type harnessEnclaveProcessOutcome struct {
	exitCode        int
	timedOut        bool
	stdout          string
	stderr          string
	stdoutTruncated bool
	stderrTruncated bool
}

// One command's signals and streams. The waiter closes stop once. The owner publishes
// one completion on the waiter's clock, after both streams stop writing.
type harnessEnclaveProcess struct {
	stop       chan struct{}
	completed  chan struct{}
	completion harnessEnclaveProcessCompletion
	stdout     harnessEnclaveStream
	stderr     harnessEnclaveStream
}

// A command's signals, and its two streams, each kept to BashStreamByteCount.
func newHarnessEnclaveProcess(settings *HarnessSettings) *harnessEnclaveProcess {
	byteCount := int(min(max(0, settings.BashStreamByteCount), int64(math.MaxInt)))
	return &harnessEnclaveProcess{
		stop:      make(chan struct{}),
		completed: make(chan struct{}),
		stdout:    harnessEnclaveStream{byteCount: byteCount},
		stderr:    harnessEnclaveStream{byteCount: byteCount},
	}
}

// Owns process for its waiter, on a goroutine of its own. Once process exits by itself, with its streams written, it
// reports its exit dated on clock; once stop closes first, it kills process and everything it started and reports
// once process's Wait has returned, the kill's failure being the report's error. A stopped process's own Wait error
// is not one: the container's system may answer one for a process that did not exit by itself.
func (self *harnessEnclaveProcess) own(process EnclaveContainerProcess, clock Clock) {
	clock = clockOrReal(clock)
	type exit struct {
		code int
		err  error
	}
	exited := make(chan exit, 1)
	go func() {
		code, err := process.Wait()
		exited <- exit{code: code, err: err}
	}()
	select {
	case done := <-exited:
		self.publish(harnessEnclaveProcessCompletion{finishedAt: clock.Now(), exitCode: done.code, err: done.err})
		return
	case <-self.stop:
	}
	killErr := process.Kill()
	done := <-exited
	self.publish(harnessEnclaveProcessCompletion{finishedAt: clock.Now(), exitCode: done.code, stopped: true,
		err: killErr})
}

// Publish exactly once. The owner never waits for a caller that has already left.
func (self *harnessEnclaveProcess) publish(completion harnessEnclaveProcessCompletion) {
	self.completion = completion
	close(self.completed)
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

// Waits once for the owned command. The finish time decides whether the command passed its limit, including when the
// owner could only report it after a stop request; at the limit, an applied stop counts as a timeout. Without a
// reported result, the caller's cancellation wins if already observed. Once stop is requested, cleanupTimeout applies
// whatever the caller's cancellation or its run's limit; a command stopped at that limit counts as timed out too. A
// wait given no time still stops the command, and answers none of its output.
func (self *harnessEnclaveProcess) wait(ctx context.Context, clock Clock, timeout, cleanupTimeout time.Duration) (*harnessEnclaveProcessOutcome, error) {
	if self.stop == nil || self.completed == nil {
		return nil, errHarnessEnclaveProcessArgs
	}
	if timeout <= 0 || cleanupTimeout <= 0 {
		close(self.stop)
		return nil, errHarnessEnclaveProcessArgs
	}
	clock = clockOrReal(clock)
	limit := clock.Now().Add(timeout)
	owner := &Harness{clock: clock}
	wait := &HarnessWait{Row: "K-22", Cause: HarnessWaitJob, Holds: HarnessWaitHoldsCall,
		On: "the command to finish", Deadline: limit}
	if call, ok := HarnessCallFromContext(ctx); ok && call.Run() != nil {
		wait.AgentId = call.AgentId()
		wait.RunId = call.Run().Id()
		wait.CallId = call.ToolCallId()
		if call.agent != nil {
			owner = call.agent.harness
		}
	}
	// A published completion wins even when cancellation and the limit race.
	err := owner.Wait(ctx, wait, self.completed, nil)
	select {
	case <-self.completed:
		return self.outcome(self.completion, true, nil, self.completion.finishedAt.After(limit))
	default:
	}
	interrupted := ctx.Err()
	if errors.Is(err, ErrHarnessWaitInvalid) {
		interrupted = err
	}
	cleanupLimit := clock.Now().Add(cleanupTimeout)
	close(self.stop)
	wait.On = "the stopped command and its streams to close"
	wait.Deadline = cleanupLimit
	owner.Wait(context.WithValue(context.WithoutCancel(ctx), harnessPastRunLimitKey{}, true), wait, self.completed, nil)
	var completed harnessEnclaveProcessCompletion
	var received bool
	select {
	case <-self.completed:
		completed, received = self.completion, true
	default:
	}
	if received && completed.finishedAt.After(cleanupLimit) {
		return nil, errors.Join(interrupted, errHarnessEnclaveProcessIncomplete, completed.err)
	}
	timedOut := completed.finishedAt.After(limit) || (completed.finishedAt.Equal(limit) && completed.stopped) ||
		(completed.stopped && errors.Is(err, ErrHarnessWaitDeadline))
	return self.outcome(completed, received, interrupted, timedOut)
}
