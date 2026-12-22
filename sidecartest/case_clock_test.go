package sidecartest

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// Each worker's pass runs at each of its own times on the way, in time order, and none between steps.
func TestCaseClockRunsEachPassAtItsOwnTime(t *testing.T) {
	clock := NewCaseClock(nil, nil)
	start := clock.Now()
	type pass struct {
		name string
		at   time.Duration
	}
	passes := []pass{}
	keep := func(name string) CaseClockPass {
		return func(ctx context.Context, now time.Time) error {
			if late := clock.Now().Sub(now); late < 0 || time.Minute < late {
				t.Errorf("%s's pass at %s ran with the clock at %s", name, now, clock.Now())
			}
			passes = append(passes, pass{name: name, at: now.Sub(start).Round(time.Minute)})
			return nil
		}
	}
	if err := errors.Join(clock.Every("daily", 24*time.Hour, keep("daily")), clock.Every("half", 12*time.Hour, keep("half"))); err != nil {
		t.Fatal(err)
	}
	if err := clock.AdvanceTo(t.Context(), start.Add(37*time.Hour)); err != nil {
		t.Fatal(err)
	}
	wants := []pass{{"half", 12 * time.Hour}, {"daily", 24 * time.Hour}, {"half", 24 * time.Hour}, {"half", 36 * time.Hour}}
	if len(passes) != len(wants) {
		t.Fatalf("the passes were %v, want %v", passes, wants)
	}
	for index, want := range wants {
		if passes[index] != want {
			t.Errorf("pass %d was %v, want %v", index, passes[index], want)
		}
	}
	if clock.PassCount("half") != 3 || clock.PassCount("daily") != 1 || clock.PassCount("unknown") != 0 {
		t.Errorf("half ran %d times and daily %d", clock.PassCount("half"), clock.PassCount("daily"))
	}
	if passed := clock.Now().Sub(start); passed < 37*time.Hour || 38*time.Hour < passed {
		t.Errorf("the clock moved %s, want 37 hours", passed)
	}
	if calls := clock.base.log.Calls(); len(calls) != 3 || !strings.Contains(calls[2].String(), "4 passes") {
		t.Errorf("the log keeps %v", calls)
	}
}

// A wait ends when a step passes its time, and one still ahead does not.
func TestCaseClockEndsAWaitThatAStepPasses(t *testing.T) {
	clock := NewCaseClock(nil, nil)
	hour, week := clock.After(time.Hour), clock.After(7*24*time.Hour)
	called := make(chan struct{})
	clock.AfterFunc(time.Hour, func() { close(called) })
	stop := clock.AfterFunc(time.Hour, func() { t.Error("a stopped call ran") })
	if !stop() || stop() {
		t.Error("stop does not say once that it stopped the call")
	}
	if err := clock.Advance(t.Context(), 2*time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, done := range []func() bool{
		func() bool {
			select {
			case <-hour:
				return true
			case <-t.Context().Done():
				return false
			}
		},
		func() bool {
			select {
			case <-called:
				return true
			case <-t.Context().Done():
				return false
			}
		},
	} {
		if !done() {
			t.Fatal("a wait that the step passed did not end")
		}
	}
	select {
	case at := <-week:
		t.Errorf("a wait of a week ended at %s", at)
	default:
	}
	if err := clock.Advance(t.Context(), 7*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	<-week
}

// One part's clock is wrong by its skew, moves with the world, and is put right.
func TestCaseClockSkewsOnePart(t *testing.T) {
	clock := NewCaseClock(nil, nil)
	laptop := clock.Skewed("laptop", -2*time.Hour)
	near := func(got time.Duration, want time.Duration) bool { return (got - want).Abs() < time.Minute }
	if apart := clock.Now().Sub(laptop.Now()); !near(apart, 2*time.Hour) {
		t.Errorf("the laptop is %s behind, want 2 hours", apart)
	}
	start := clock.Now()
	if err := laptop.Advance(t.Context(), 72*time.Hour); err != nil {
		t.Fatal(err)
	}
	if moved := clock.Now().Sub(start); !near(moved, 72*time.Hour) {
		t.Errorf("the world moved %s with the laptop's 72 hours", moved)
	}
	laptop.SetSkew(0)
	if apart := clock.Now().Sub(laptop.Now()); !near(apart, 0) {
		t.Errorf("the laptop is %s behind once put right", apart)
	}
}

func TestCaseClockRefusesWhatItWasNotScriptedFor(t *testing.T) {
	nothing := func(ctx context.Context, now time.Time) error { return nil }
	settings := DefaultCaseClockSettings()
	settings.MaxAdvance = 100 * time.Hour
	settings.MaxPassCount = 50
	for _, check := range []struct {
		name string
		call func(clock *CaseClock) error
		want string
	}{
		{"back", func(clock *CaseClock) error { return clock.Advance(t.Context(), -time.Hour) }, "is already past"},
		{"too far", func(clock *CaseClock) error { return clock.Advance(t.Context(), 101*time.Hour) }, "over the most one step goes"},
		{"too many passes", func(clock *CaseClock) error {
			return errors.Join(clock.Every("hourly", time.Hour, nothing), clock.Advance(t.Context(), 99*time.Hour))
		}, "over 50 passes"},
		{"no interval", func(clock *CaseClock) error { return clock.Every("hourly", 0, nothing) }, "needs a name, an interval"},
		{"one name twice", func(clock *CaseClock) error {
			return errors.Join(clock.Every("hourly", time.Hour, nothing), clock.Every("hourly", time.Hour, nothing))
		}, "already runs a pass of that name"},
	} {
		err := check.call(NewCaseClock(nil, settings))
		if !errors.Is(err, ErrCaseUnscripted) || !strings.Contains(err.Error(), check.want) {
			t.Errorf("%s: %v, want %q", check.name, err, check.want)
		}
	}
}

// A pass that fails ends the step at its own time, so the case sees the world as it stood.
func TestCaseClockStopsAtTheFirstPassThatFails(t *testing.T) {
	clock := NewCaseClock(nil, nil)
	start := clock.Now()
	broken := errors.New("the store is gone")
	if err := clock.Every("hourly", time.Hour, func(ctx context.Context, now time.Time) error {
		if 3*time.Hour <= now.Sub(start) {
			return broken
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if err := clock.Advance(t.Context(), 24*time.Hour); !errors.Is(err, broken) || !strings.Contains(err.Error(), "hourly's pass at") {
		t.Fatalf("the step ended with %v", err)
	}
	if passed := clock.Now().Sub(start).Round(time.Hour); passed < 3*time.Hour || 4*time.Hour < passed {
		t.Errorf("the clock stands %s on, want at the failed pass", passed)
	}
}
