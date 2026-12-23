//go:build !ios_extension && !sidecar_http && !js

// DeviceLimit (DESIGN-THIRD-PASS §53.6; R-MANY-4, Q-MANY-6): the line and its turns, the deadline, what a refused call
// is told and what it leaves, and a Harness call's wait in its run. The time is the test clock's, and every wait on
// another goroutine is for a state of the limit.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// What one Take answered.
type testDeviceAnswer struct {
	name  string
	place *DevicePlace
	err   error
}

// A call of agentId that may wait until the time until.
func testDeviceCall(agentId Id, until time.Time) *DeviceCall {
	return &DeviceCall{AgentId: agentId, Until: until}
}

// Starts a call of agentId that waits until the time until, answering on answers under name, and returns once it is in
// line behind the waiting calls before it.
func startDeviceCall(t *testing.T, ctx context.Context, limit *DeviceLimit, agentId Id, until time.Time, name string, answers chan *testDeviceAnswer) {
	t.Helper()
	count := limit.WaiterCount()
	go func() {
		place, err := limit.Take(ctx, testDeviceCall(agentId, until))
		answers <- &testDeviceAnswer{name: name, place: place, err: err}
	}()
	awaitDeviceWaiters(t, limit, count+1)
}

// A rate of maxCount a second over clock.
func newTestDeviceRate(clock Clock, maxCount int) *DeviceLimit {
	return NewDeviceLimit(&DeviceLimitArgs{On: "test calls a second", MaxCount: maxCount, Window: time.Second, Clock: clock})
}

// Calls past a rate wait and take its places as the window frees them, none refused and never more than the rate at
// once.
func TestDeviceLimitRateWaits(t *testing.T) {
	clock := newHarnessTestClock()
	limit := newTestDeviceRate(clock, 5)
	start := clock.Now()
	until := start.Add(10 * time.Second)
	for range 5 {
		if _, err := limit.Take(t.Context(), testDeviceCall(Id{}, until)); err != nil {
			t.Fatal(err)
		}
	}
	answers := make(chan *testDeviceAnswer, 25)
	for i := range 25 {
		startDeviceCall(t, t.Context(), limit, Id{}, until, fmt.Sprintf("%02d", i), answers)
	}
	names := []string{}
	for second := range 5 {
		clock.Advance(time.Second - time.Nanosecond)
		awaitDeviceWaiters(t, limit, 25-5*second)
		clock.Advance(time.Nanosecond)
		awaitDeviceWaiters(t, limit, 20-5*second)
		served := []string{}
		for range 5 {
			answer := <-answers
			if answer.err != nil {
				t.Fatalf("%s: %v", answer.name, answer.err)
			}
			served = append(served, answer.name)
		}
		slices.Sort(served)
		names = append(names, served...)
	}
	if !slices.IsSorted(names) {
		t.Errorf("served out of the order they came: %v", names)
	}
}

// The agents with calls waiting take turns, so one agent's burst does not stand before another's single call, and each
// agent's calls go in the order they came.
func TestDeviceLimitTurns(t *testing.T) {
	clock := newHarnessTestClock()
	limit := NewDeviceLimit(&DeviceLimitArgs{On: "test windows", MaxCount: 1, Clock: clock})
	until := clock.Now().Add(time.Minute)
	held, err := limit.Take(t.Context(), testDeviceCall(Id{}, until))
	if err != nil {
		t.Fatal(err)
	}
	busy, quiet, late := NewId(), NewId(), NewId()
	answers := make(chan *testDeviceAnswer, 16)
	for i := range 5 {
		startDeviceCall(t, t.Context(), limit, busy, until, fmt.Sprintf("busy%d", i), answers)
	}
	startDeviceCall(t, t.Context(), limit, quiet, until, "quiet0", answers)
	startDeviceCall(t, t.Context(), limit, late, until, "late0", answers)
	startDeviceCall(t, t.Context(), limit, quiet, until, "quiet1", answers)
	served := []string{}
	for range 8 {
		held.GiveBack()
		answer := <-answers
		if answer.err != nil {
			t.Fatalf("%s: %v", answer.name, answer.err)
		}
		served = append(served, answer.name)
		held = answer.place
	}
	want := []string{"busy0", "quiet0", "late0", "busy1", "quiet1", "busy2", "busy3", "busy4"}
	if !slices.Equal(served, want) {
		t.Errorf("served %v, wanted %v", served, want)
	}
}

// A call that waits as long as it may is refused, each told a later time than the one before; a refused call holds no
// place and stands before nobody.
func TestDeviceLimitRefuses(t *testing.T) {
	clock := newHarnessTestClock()
	for name, limit := range map[string]*DeviceLimit{
		"rate": NewDeviceLimit(&DeviceLimitArgs{On: "test calls a minute", MaxCount: 2, Window: time.Minute, Clock: clock}),
		"room": NewDeviceLimit(&DeviceLimitArgs{On: "test windows", MaxCount: 2, Clock: clock}),
	} {
		until := clock.Now().Add(10 * time.Second)
		places := []*DevicePlace{}
		for range 2 {
			place, err := limit.Take(t.Context(), testDeviceCall(Id{}, until))
			if err != nil {
				t.Fatal(name, err)
			}
			places = append(places, place)
		}
		answers := make(chan *testDeviceAnswer, 8)
		for i := range 8 {
			startDeviceCall(t, t.Context(), limit, NewId(), until, fmt.Sprint(i), answers)
		}
		clock.Advance(10*time.Second - time.Nanosecond)
		awaitDeviceWaiters(t, limit, 8)
		clock.Advance(time.Nanosecond)
		retries := map[time.Duration]bool{}
		for range 8 {
			answer := <-answers
			limitErr, ok := deviceLimitErrorOf(answer.err)
			if !ok || answer.place != nil || limitErr.Err != nil || limitErr.RetryAfter <= 0 {
				t.Fatalf("%s: %+v, %v", name, answer.place, answer.err)
			}
			if retries[limitErr.RetryAfter] {
				t.Errorf("%s: two callers are told %s", name, limitErr.RetryAfter)
			}
			retries[limitErr.RetryAfter] = true
		}
		// one that waited for another's place is refused with its own time too
		if limitErr := limit.refusal(); retries[limitErr.RetryAfter] {
			t.Errorf("%s: a joined caller is told another's %s", name, limitErr.RetryAfter)
		}
		// nothing of theirs is left: a place given back goes to the next call at once
		awaitDeviceWaiters(t, limit, 0)
		places[0].GiveBack()
		if _, err := limit.Take(t.Context(), testDeviceCall(Id{}, clock.Now())); err != nil {
			t.Errorf("%s: after the refusals: %v", name, err)
		}
		if _, err := limit.Take(t.Context(), testDeviceCall(Id{}, clock.Now())); err == nil {
			t.Errorf("%s: a place more than the limit", name)
		}
	}
}

// A call whose time ends as a rate's place comes free takes the place, though the clock's word of it is still to come.
func TestDeviceLimitPlaceComesWithTheDeadline(t *testing.T) {
	clock := newHarnessTestClock()
	limit := newTestDeviceRate(clock, 1)
	if _, err := limit.Take(t.Context(), testDeviceCall(Id{}, clock.Now())); err != nil {
		t.Fatal(err)
	}
	first, second := limit.join(NewId()), limit.join(NewId())
	func() {
		// the time alone, no timer fired
		clock.stateLock.Lock()
		defer clock.stateLock.Unlock()
		clock.now = clock.now.Add(time.Second)
	}()
	if place := limit.leave(second); place != nil {
		t.Error("the second in line took the first one's place")
	}
	if place := limit.leave(first); place == nil {
		t.Error("the first in line left a free place")
	}
	if limit.WaiterCount() != 0 {
		t.Error("a call that left stands in line")
	}
}

// GiveBack undoes a rate's place once, and never another call's.
func TestDeviceLimitGiveBackOnce(t *testing.T) {
	clock := newHarnessTestClock()
	limit := newTestDeviceRate(clock, 2)
	first, err := limit.Take(t.Context(), testDeviceCall(Id{}, clock.Now()))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := limit.Take(t.Context(), testDeviceCall(Id{}, clock.Now())); err != nil {
		t.Fatal(err)
	}
	first.GiveBack()
	first.GiveBack()
	if _, err := limit.Take(t.Context(), testDeviceCall(Id{}, clock.Now())); err != nil {
		t.Fatal(err)
	}
	if _, err := limit.Take(t.Context(), testDeviceCall(Id{}, clock.Now())); err == nil {
		t.Fatal("a place given back twice was taken twice")
	}
	clock.Advance(time.Second)
	first.GiveBack()
	for range 2 {
		if _, err := limit.Take(t.Context(), testDeviceCall(Id{}, clock.Now())); err != nil {
			t.Fatal(err)
		}
	}
}

// A call whose context ends leaves the line at once, holding nothing, and the calls behind it keep their turns.
func TestDeviceLimitCallerLeaves(t *testing.T) {
	clock := newHarnessTestClock()
	limit := NewDeviceLimit(&DeviceLimitArgs{On: "test windows", MaxCount: 1, Clock: clock})
	until := clock.Now().Add(time.Minute)
	held, err := limit.Take(t.Context(), testDeviceCall(Id{}, until))
	if err != nil {
		t.Fatal(err)
	}
	agentId := NewId()
	answers := make(chan *testDeviceAnswer, 2)
	ctx, cancel := context.WithCancel(t.Context())
	startDeviceCall(t, ctx, limit, agentId, until, "leaves", answers)
	startDeviceCall(t, t.Context(), limit, agentId, until, "stays", answers)
	cancel()
	answer := <-answers
	limitErr, ok := deviceLimitErrorOf(answer.err)
	if answer.name != "leaves" || !ok || !errors.Is(answer.err, context.Canceled) || limitErr.RetryAfter != 0 {
		t.Fatalf("%s: %v", answer.name, answer.err)
	}
	held.GiveBack()
	if answer := <-answers; answer.name != "stays" || answer.err != nil {
		t.Fatalf("%s: %v", answer.name, answer.err)
	}
	if _, err := limit.Take(ctx, testDeviceCall(agentId, until)); !errors.Is(err, context.Canceled) {
		t.Errorf("an ended call: %v", err)
	}
	if limit.WaiterCount() != 0 {
		t.Error("an ended call stands in line")
	}
}

// A limit that has ended ends the calls waiting at it, and gives no place from then on, though one is free.
func TestDeviceLimitEnds(t *testing.T) {
	clock := newHarnessTestClock()
	ctx, end := context.WithCancel(t.Context())
	defer end()
	limit := NewDeviceLimit(&DeviceLimitArgs{On: "test windows", MaxCount: 1, Ctx: ctx, Clock: clock})
	until := clock.Now().Add(time.Minute)
	held, err := limit.Take(t.Context(), testDeviceCall(Id{}, until))
	if err != nil {
		t.Fatal(err)
	}
	answers := make(chan *testDeviceAnswer, 1)
	startDeviceCall(t, t.Context(), limit, NewId(), until, "waits", answers)
	end()
	if answer := <-answers; answer.place != nil || !errors.Is(answer.err, context.Canceled) {
		t.Errorf("a call waiting as the limit ended: %v", answer.err)
	}
	held.GiveBack()
	for range 100 {
		if _, err := limit.Take(t.Context(), testDeviceCall(Id{}, until)); !errors.Is(err, context.Canceled) {
			t.Fatalf("a call after the limit ended: %v", err)
		}
	}
}

// Under many agents at once a room never holds more than its places, and every call that asks is answered.
func TestDeviceLimitChurn(t *testing.T) {
	limit := NewDeviceLimit(&DeviceLimitArgs{On: "test windows", MaxCount: 4, Clock: newHarnessTestClock()})
	until := limit.clock.Now().Add(time.Minute)
	var stateLock sync.Mutex
	held, most := 0, 0
	var calls sync.WaitGroup
	for range 32 {
		calls.Add(1)
		agentId := NewId()
		go func() {
			defer calls.Done()
			for range 50 {
				place, err := limit.Take(t.Context(), testDeviceCall(agentId, until))
				if err != nil {
					t.Error(err)
					return
				}
				func() {
					stateLock.Lock()
					defer stateLock.Unlock()
					held += 1
					most = max(most, held)
				}()
				runtime.Gosched()
				func() {
					stateLock.Lock()
					defer stateLock.Unlock()
					held -= 1
				}()
				place.GiveBack()
			}
		}()
	}
	calls.Wait()
	if 4 < most || limit.WaiterCount() != 0 || len(limit.places) != 0 {
		t.Errorf("%d held at once, %d waiting, %d places left", most, limit.WaiterCount(), len(limit.places))
	}
}

// How long a call may wait is half its timeout by default, and none where the settings say so.
func TestDeviceLimitWaitUntil(t *testing.T) {
	now := newHarnessTestClock().Now()
	if until := DefaultDeviceLimitSettings().waitUntil(now, 20*time.Second); !until.Equal(now.Add(10 * time.Second)) {
		t.Errorf("half of 20 s: %s", until.Sub(now))
	}
	if until := (*DeviceLimitSettings)(nil).waitUntil(now, 20*time.Second); !until.Equal(now.Add(10 * time.Second)) {
		t.Errorf("no settings: %s", until.Sub(now))
	}
	if until := (&DeviceLimitSettings{}).waitUntil(now, 20*time.Second); !until.Equal(now) {
		t.Errorf("a divisor of 0: %s", until.Sub(now))
	}
}

// A Harness call's wait at a device limit is its run's: the wait event names K-143 and the limit as it starts and ends,
// and its time is counted to the host (§34.5, R-PAR-8).
func TestDeviceLimitWaitShown(t *testing.T) {
	var limit *DeviceLimit
	world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{
		"ask": harnessLoopTool("ask", "", HarnessToolTierRead, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			call, _ := deviceCallOf(ctx, &DeviceCallArgs{Timeout: 20 * time.Second, Clock: limit.clock})
			if _, err := limit.Take(ctx, call); err != nil {
				return nil, err
			}
			return &HarnessToolResult{Text: "went", Trust: HarnessToolTrusted}, nil
		}),
	}, nil)
	limit = newTestDeviceRate(world.clock, 1)
	if _, err := limit.Take(t.Context(), testDeviceCall(Id{}, world.clock.Now())); err != nil {
		t.Fatal(err)
	}
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	world.router.script(harnessToolsCall([3]string{"first", "ask", `{}`}), harnessTextCall("done"))
	harnessPromptIdle(t, agent, "ask")
	waits := []*HarnessWaitRecord{}
	collect := func(events []*HarnessEvent) {
		for _, event := range events {
			if wait := event.Wait(); wait != nil && wait.Row == "K-143" {
				waits = append(waits, wait)
			}
		}
	}
	for len(waits) == 0 {
		collect(log.until(t, HarnessEventWait))
	}
	world.clock.Advance(time.Second)
	collect(log.until(t, HarnessEventAgentSettled))
	if len(waits) != 2 || waits[0].Phase != HarnessWaitPhaseStart || waits[1].Ended != HarnessWaitDone ||
		waits[0].Cause != HarnessWaitHost || waits[0].CallId != "first" || !strings.Contains(waits[0].On, "test calls a second") ||
		waits[0].Deadline.Sub(waits[0].Started) != 10*time.Second || waits[1].DurationMs != 1000 {
		t.Fatalf("waits %+v", waits)
	}
	if waited := world.harness.RunWaits(waits[0].RunId).ByCause[HarnessWaitHost]; waited != time.Second {
		t.Errorf("the run's time waiting on the host is %s", waited)
	}
}

// What was taken for a call goes back, the last first, where a limit refused it before any window carried it, and stays
// taken for a call that failed otherwise or that a window carried.
func TestDeviceCallGivesBackUnused(t *testing.T) {
	clock := newHarnessTestClock()
	refusal := newTestDeviceRate(clock, 1).refusal()
	for _, c := range []struct {
		name    string
		windows []error
		want    []string
	}{
		{name: "no window asked for"},
		{name: "refused", windows: []error{refusal}, want: []string{"second", "first"}},
		{name: "refused inside another error", windows: []error{fmt.Errorf("no window: %w", refusal)}, want: []string{"second", "first"}},
		{name: "failed", windows: []error{errors.New("no exit answered")}},
		{name: "carried, then refused", windows: []error{nil, refusal}},
	} {
		call := newDeviceCall(&DeviceCallArgs{Timeout: 20 * time.Second, Clock: clock})
		var gave []string
		call.took(func() { gave = append(gave, "first") })
		call.took(func() { gave = append(gave, "second") })
		for _, err := range c.windows {
			call.noteWindow(err, 0)
		}
		call.end()
		call.end()
		if !slices.Equal(gave, c.want) {
			t.Errorf("%s: gave back %v, wanted %v", c.name, gave, c.want)
		}
	}
}

// One DeviceCall goes through a call's parts by its context, and a Harness call's names its agent and run.
func TestDeviceCallOfContext(t *testing.T) {
	clock := newHarnessTestClock()
	args := &DeviceCallArgs{AgentId: NewId(), Timeout: 20 * time.Second, Clock: clock}
	call, carried := deviceCallOf(t.Context(), args)
	if carried || call.AgentId != args.AgentId || call.Until.Sub(call.Began) != 10*time.Second {
		t.Fatalf("a call of none: %t %s", carried, call.Until.Sub(call.Began))
	}
	if same, carried := deviceCallOf(call.context(t.Context()), &DeviceCallArgs{Timeout: time.Hour, Clock: clock}); !carried || same != call {
		t.Error("the context's call is not the one given")
	}
	run := &HarnessRun{runId: NewId(), agentId: NewId()}
	ctx := harnessCallContext(t.Context(), NewHarnessCall(&HarnessCallArgs{Run: run}))
	if call, _ := deviceCallOf(ctx, args); call.AgentId != run.agentId || call.RunId != run.runId {
		t.Errorf("a Harness call's: agent %s, run %s", call.AgentId, call.RunId)
	}
}
