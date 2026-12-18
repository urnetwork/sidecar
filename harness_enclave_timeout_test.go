//go:build !ios_extension && !sidecar_http

// bash's limits (harness_enclave_timeout.go) on the owner protocol alone: timeout_s's range and form, each stream kept
// to its cap, and the waiter's reading of a fake owner's reports at the limit, at a cancel, racing the deadline, late
// and failing, on synctest's clock.

package sidecar

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"testing/synctest"
	"time"
)

// timeout_s takes a whole number of seconds from 1 to 86,400, 120 where absent; every other form is refused, and so is
// every call while a bound it reads is unset.
func TestHarnessEnclaveTimeoutOption(t *testing.T) {
	settings := DefaultHarnessSettings()
	for _, fixture := range []struct {
		name   string
		option json.RawMessage
		want   time.Duration
	}{
		{name: "omitted", want: 120 * time.Second},
		{name: "minimum", option: json.RawMessage("1"), want: time.Second},
		{name: "maximum", option: json.RawMessage("86400"), want: 24 * time.Hour},
		{name: "zero", option: json.RawMessage("0")},
		{name: "negative", option: json.RawMessage("-1")},
		{name: "above maximum", option: json.RawMessage("86401")},
		{name: "integer overflow", option: json.RawMessage("9223372036854775808")},
		{name: "fraction", option: json.RawMessage("1.5")},
		{name: "null", option: json.RawMessage("null")},
		{name: "string", option: json.RawMessage(`"120"`)},
		{name: "boolean", option: json.RawMessage("true")},
		{name: "array", option: json.RawMessage("[120]")},
		{name: "empty value", option: json.RawMessage{}},
	} {
		duration, err := harnessBashTimeout(settings, fixture.option)
		if fixture.want == 0 {
			if duration != 0 || !errors.Is(err, errHarnessEnclaveTimeout) {
				t.Errorf("%s returned %s, %v, want invalid timeout", fixture.name, duration, err)
			}
		} else if duration != fixture.want || err != nil {
			t.Errorf("%s returned %s, %v, want %s", fixture.name, duration, err, fixture.want)
		}
	}
	if settings.BashStreamByteCount != 256*1024 {
		t.Errorf("stream cap is %d bytes, want 256 KiB", settings.BashStreamByteCount)
	}
	for _, unset := range []func(settings *HarnessSettings){
		func(settings *HarnessSettings) { settings.BashMinTimeout = 0 },
		func(settings *HarnessSettings) { settings.BashMaxTimeout = 0 },
	} {
		settings := DefaultHarnessSettings()
		unset(settings)
		if duration, err := harnessBashTimeout(settings, json.RawMessage("120")); !errors.Is(err, errHarnessEnclaveTimeout) {
			t.Errorf("an unset bound took %s, %v", duration, err)
		}
	}
	settings.BashTimeout = 0
	if duration, err := harnessBashTimeout(settings, nil); !errors.Is(err, errHarnessEnclaveTimeout) {
		t.Errorf("an unset default took %s, %v", duration, err)
	}
}

// A command's signals and streams, each kept to byteCount.
func newTestHarnessEnclaveProcess(byteCount int) (*harnessEnclaveProcess, <-chan struct{}, func(harnessEnclaveProcessCompletion)) {
	settings := DefaultHarnessSettings()
	settings.BashStreamByteCount = int64(byteCount)
	process := newHarnessEnclaveProcess(settings)
	return process, process.stop, process.publish
}

// A completion reported before the wait settles it, cancelled or not, with no stop asked.
func TestHarnessEnclaveProcessKeepsPublishedCompletion(t *testing.T) {
	process, stop, completed := newTestHarnessEnclaveProcess(5)
	if n, err := process.stderr.Write([]byte("error text")); n != len("error text") || err != nil {
		t.Fatalf("overflowing the stream consumed %d bytes and returned %v", n, err)
	}
	clock := RealClock{}
	completed(harnessEnclaveProcessCompletion{finishedAt: clock.Now(), exitCode: 7})
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	outcome, err := process.wait(ctx, clock, time.Second, time.Second)
	if err != nil || outcome == nil || outcome.exitCode != 7 || outcome.timedOut || outcome.stdout != "" ||
		outcome.stdoutTruncated || outcome.stderr != "error" || !outcome.stderrTruncated {
		t.Fatalf("already-published completion returned %+v, %v", outcome, err)
	}
	select {
	case <-stop:
		t.Error("an already settled execution was asked to stop")
	default:
	}
}

// At the limit the owner is asked to stop, and both streams' output so far returns marked timed out.
func TestHarnessEnclaveProcessTimeoutKeepsBothStreams(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		process, stop, completed := newTestHarnessEnclaveProcess(5)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		clock := RealClock{}
		if n, err := process.stdout.Write([]byte("abcdef")); n != 6 || err != nil {
			t.Fatalf("overflowing stdout consumed %d bytes and returned %v", n, err)
		}
		var stoppedAt time.Time
		go func() {
			<-stop
			stoppedAt = clock.Now()
			cancel()
			process.stderr.Write([]byte("warn"))
			completed(harnessEnclaveProcessCompletion{finishedAt: clock.Now(), exitCode: -1, stopped: true})
		}()
		started := clock.Now()
		outcome, err := process.wait(ctx, clock, time.Second, time.Second)
		if err != nil || outcome == nil || !outcome.timedOut || outcome.stdout != "abcde" || !outcome.stdoutTruncated ||
			outcome.stderr != "warn" || outcome.stderrTruncated {
			t.Fatalf("deadline returned %+v, %v", outcome, err)
		}
		if elapsed := stoppedAt.Sub(started); elapsed != time.Second {
			t.Errorf("stop requested after %s, want one second", elapsed)
		}
	})
}

// A cancel stops the command and waits for the owner's report before it fails the call.
func TestHarnessEnclaveProcessCancellationWaitsForConfirmation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		process, stop, completed := newTestHarnessEnclaveProcess(5)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		clock := RealClock{}
		type settlement struct {
			outcome *harnessEnclaveProcessOutcome
			err     error
		}
		settled := make(chan settlement, 1)
		go func() {
			outcome, err := process.wait(ctx, clock, time.Minute, time.Second)
			settled <- settlement{outcome: outcome, err: err}
		}()
		synctest.Wait()
		cancel()
		<-stop
		synctest.Wait()
		select {
		case <-settled:
			t.Fatal("cancel returned while the fake owner still held its scope")
		default:
		}
		completed(harnessEnclaveProcessCompletion{finishedAt: clock.Now(), exitCode: -1})
		result := <-settled
		if result.outcome != nil || !errors.Is(result.err, context.Canceled) {
			t.Errorf("cancellation returned %+v, %v", result.outcome, result.err)
		}
	})
}

// A clock whose callbacks fire at twice their delay, recording the limits set.
type testHarnessEnclaveLateClock struct {
	RealClock
	limits []time.Time
}

func (self *testHarnessEnclaveLateClock) AfterAt(at time.Time) <-chan time.Time {
	return self.RealClock.After(at.Sub(self.Now()))
}

func (self *testHarnessEnclaveLateClock) AfterFuncAt(at time.Time, callback func()) func() bool {
	self.limits = append(self.limits, at)
	return self.RealClock.AfterFunc(2*at.Sub(self.Now()), callback)
}

// A command reported finished after its limit is timed out even where its report beat the late timer.
func TestHarnessEnclaveProcessComparesFinishToDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		process, stop, completed := newTestHarnessEnclaveProcess(5)
		clock := &testHarnessEnclaveLateClock{}
		limit := clock.Now().Add(time.Second)
		go func() {
			<-clock.After(1500 * time.Millisecond)
			completed(harnessEnclaveProcessCompletion{finishedAt: clock.Now()})
		}()
		outcome, err := process.wait(t.Context(), clock, time.Second, time.Second)
		if err != nil || outcome == nil || !outcome.timedOut {
			t.Errorf("completion after the deadline and before its callback returned %+v, %v", outcome, err)
		}
		if len(clock.limits) != 1 || !clock.limits[0].Equal(limit) {
			t.Errorf("command wait armed at %v, want %v", clock.limits, limit)
		}
		select {
		case <-stop:
			t.Error("an already-reaped scope was asked to stop")
		default:
		}
	})
}

// A command that finished before its limit, reported only after the stop, is not timed out.
func TestHarnessEnclaveProcessKeepsTimelyFinishPublishedAfterStop(t *testing.T) {
	for _, elapsed := range []time.Duration{time.Second - time.Nanosecond, time.Second} {
		synctest.Test(t, func(t *testing.T) {
			process, stop, completed := newTestHarnessEnclaveProcess(5)
			clock := RealClock{}
			finishedAt := clock.Now().Add(elapsed)
			go func() {
				<-stop
				completed(harnessEnclaveProcessCompletion{finishedAt: finishedAt, exitCode: 7})
			}()
			outcome, err := process.wait(t.Context(), clock, time.Second, time.Second)
			if err != nil || outcome == nil || outcome.timedOut || outcome.exitCode != 7 {
				t.Errorf("finish at %s published after stop returned %+v, %v", elapsed, outcome, err)
			}
		})
	}
}

// A cleanup reported past its bound fails the call with no output.
func TestHarnessEnclaveProcessRefusesLateCleanupProof(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		process, stop, completed := newTestHarnessEnclaveProcess(5)
		clock := &testHarnessEnclaveLateClock{}
		started := clock.Now()
		go func() {
			<-stop
			<-clock.After(1500 * time.Millisecond)
			completed(harnessEnclaveProcessCompletion{finishedAt: clock.Now()})
		}()
		outcome, err := process.wait(t.Context(), clock, time.Second, time.Second)
		if outcome != nil || !errors.Is(err, errHarnessEnclaveProcessIncomplete) {
			t.Errorf("late cleanup and a delayed timer returned %+v, %v", outcome, err)
		}
		if len(clock.limits) != 2 || !clock.limits[0].Equal(started.Add(time.Second)) || !clock.limits[1].Equal(started.Add(3*time.Second)) {
			t.Errorf("command and cleanup limits were %v", clock.limits)
		}
	})
}

// A cleanup never reported fails the call at its bound, and the owner's late report does not block.
func TestHarnessEnclaveProcessUnconfirmedCleanupHasABound(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		process, stop, completed := newTestHarnessEnclaveProcess(5)
		clock := RealClock{}
		started := clock.Now()
		outcome, err := process.wait(t.Context(), clock, time.Second, 2*time.Second)
		if outcome != nil || !errors.Is(err, errHarnessEnclaveProcessIncomplete) {
			t.Errorf("unconfirmed cleanup returned %+v, %v", outcome, err)
		}
		select {
		case <-stop:
		default:
			t.Error("timeout did not ask the fake owner to stop")
		}
		if elapsed := clock.Now().Sub(started); elapsed != 3*time.Second {
			t.Errorf("unconfirmed cleanup finished after %s, want three seconds", elapsed)
		}
		sent := make(chan struct{})
		go func() {
			completed(harnessEnclaveProcessCompletion{finishedAt: clock.Now(), stopped: true})
			close(sent)
		}()
		synctest.Wait()
		select {
		case <-sent:
		default:
			t.Error("the fake owner's single late cleanup report would block")
		}
	})
}

// A cleanup that failed withholds the output.
func TestHarnessEnclaveProcessCleanupFailureWithholdsOutput(t *testing.T) {
	process, _, completed := newTestHarnessEnclaveProcess(5)
	process.stdout.Write([]byte("held"))
	failed := errors.New("synthetic cleanup failure")
	completed(harnessEnclaveProcessCompletion{err: failed})
	outcome, err := process.wait(t.Context(), RealClock{}, time.Second, time.Second)
	if outcome != nil || !errors.Is(err, failed) {
		t.Errorf("failed cleanup returned %+v, %v", outcome, err)
	}
}

// A wait given no time still asks the owner to stop, and answers no output.
func TestHarnessEnclaveProcessWithoutTimeStopsTheCommand(t *testing.T) {
	for _, timeouts := range [][2]time.Duration{{0, time.Second}, {time.Second, 0}} {
		process, stop, _ := newTestHarnessEnclaveProcess(5)
		outcome, err := process.wait(t.Context(), RealClock{}, timeouts[0], timeouts[1])
		if outcome != nil || !errors.Is(err, errHarnessEnclaveProcessArgs) {
			t.Errorf("a wait of %v returned %+v, %v", timeouts, outcome, err)
		}
		select {
		case <-stop:
		default:
			t.Errorf("a wait of %v left the command running", timeouts)
		}
	}
}
