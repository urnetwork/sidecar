//go:build !ios_extension

// WorkJoin (DESIGN-THIRD-PASS §53.4, R-MANY-2): identical work runs once for everyone waiting, a caller that gives up
// ends only its own wait, and the next call after an answer works again. The counts are of work done, and every wait on
// another goroutine is for a state of the join.

package sidecar

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// What one Do answered.
type testWorkJoinAnswer struct {
	value string
	first bool
	err   error
}

// How many callers wait for key's work in flight.
func (self *WorkJoin[K, V]) callerCount(key K) int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if works := self.keyWorks[key]; 0 < len(works) {
		return works[len(works)-1].callerCount
	}
	return 0
}

// A join whose callers leave work silent for a second, wait a minute in all and take no failure of another's but one
// sharesError names. A value always stands.
func newTestWorkJoinWithin(clock Clock, sharesError func(err error) bool) *WorkJoin[string, string] {
	return NewWorkJoinWithin(&WorkJoinWithin[string, string]{
		Clock: clock, JoinTimeout: time.Second, WaitTimeout: time.Minute,
		SharesError: sharesError, Stands: func(key string, value string) bool { return true },
	})
}

// Waits until count callers wait for key.
func awaitWorkJoinCallers[K comparable, V any](t *testing.T, join *WorkJoin[K, V], key K, count int) {
	t.Helper()
	deadline := time.After(ScaledForTest(10 * time.Second))
	for join.callerCount(key) != count {
		select {
		case <-deadline:
			t.Fatalf("%d callers wait, wanted %d", join.callerCount(key), count)
		default:
		}
		runtime.Gosched()
	}
}

// Starts one caller of key and answers through the channel.
func startWorkJoinCaller(ctx context.Context, join *WorkJoin[string, string], key string, work func(ctx context.Context) (string, error)) chan *testWorkJoinAnswer {
	answers := make(chan *testWorkJoinAnswer, 1)
	go func() {
		value, first, err := join.Do(ctx, key, work)
		answers <- &testWorkJoinAnswer{value: value, first: first, err: err}
	}()
	return answers
}

// Two hundred callers of one key do its work once and get its value; a call after the answer works again.
func TestWorkJoinOnce(t *testing.T) {
	join := NewWorkJoin[string, string]()
	count := atomic.Int64{}
	held := make(chan struct{})
	work := func(ctx context.Context) (string, error) {
		count.Add(1)
		<-held
		return "value", nil
	}
	callers := []chan *testWorkJoinAnswer{}
	for range 200 {
		callers = append(callers, startWorkJoinCaller(t.Context(), join, "a", work))
	}
	awaitWorkJoinCallers(t, join, "a", 200)
	close(held)
	first := 0
	for _, answers := range callers {
		answer := <-answers
		if answer.err != nil || answer.value != "value" {
			t.Fatalf("a caller got %q and %v", answer.value, answer.err)
		}
		if answer.first {
			first += 1
		}
	}
	if first != 1 || count.Load() != 1 {
		t.Errorf("%d callers did the work and it ran %d times, wanted one of each", first, count.Load())
	}
	if _, first, err := join.Do(t.Context(), "a", work); !first || err != nil || count.Load() != 2 {
		t.Errorf("the next call was first %v, got %v, and the work ran %d times", first, err, count.Load())
	}
}

// Work of other keys runs side by side: each waits for the other to have started.
func TestWorkJoinKeysApart(t *testing.T) {
	join := NewWorkJoin[string, string]()
	started := sync.WaitGroup{}
	started.Add(2)
	callers := []chan *testWorkJoinAnswer{}
	for _, key := range []string{"a", "b"} {
		callers = append(callers, startWorkJoinCaller(t.Context(), join, key, func(ctx context.Context) (string, error) {
			started.Done()
			started.Wait()
			return key, nil
		}))
	}
	for i, key := range []string{"a", "b"} {
		if answer := <-callers[i]; answer.value != key || !answer.first || answer.err != nil {
			t.Errorf("key %s got %+v", key, answer)
		}
	}
}

// Everyone already waiting gets the one failure, and the next call asks again.
func TestWorkJoinFailureShared(t *testing.T) {
	join := NewWorkJoin[string, string]()
	count := atomic.Int64{}
	held := make(chan struct{})
	failed := errors.New("failed")
	work := func(ctx context.Context) (string, error) {
		if count.Add(1) == 1 {
			<-held
			return "", failed
		}
		return "value", nil
	}
	callers := []chan *testWorkJoinAnswer{}
	for range 8 {
		callers = append(callers, startWorkJoinCaller(t.Context(), join, "a", work))
	}
	awaitWorkJoinCallers(t, join, "a", 8)
	close(held)
	for _, answers := range callers {
		if answer := <-answers; !errors.Is(answer.err, failed) {
			t.Errorf("a waiting caller got %v", answer.err)
		}
	}
	if count.Load() != 1 {
		t.Errorf("the failing work ran %d times", count.Load())
	}
	if value, first, err := join.Do(t.Context(), "a", work); value != "value" || !first || err != nil {
		t.Errorf("the next call got %q, first %v, %v", value, first, err)
	}
}

// The first caller gives up: it returns at once, its work goes on uncanceled, and the one still waiting gets the value.
func TestWorkJoinFirstCallerLeaves(t *testing.T) {
	join := NewWorkJoin[string, string]()
	held := make(chan struct{})
	workCtxs := make(chan context.Context, 1)
	work := func(ctx context.Context) (string, error) {
		workCtxs <- ctx
		<-held
		return "value", ctx.Err()
	}
	firstCtx, firstCancel := context.WithCancel(t.Context())
	first := startWorkJoinCaller(firstCtx, join, "a", work)
	workCtx := <-workCtxs
	second := startWorkJoinCaller(t.Context(), join, "a", work)
	awaitWorkJoinCallers(t, join, "a", 2)
	firstCancel()
	if answer := <-first; !errors.Is(answer.err, context.Canceled) || answer.value != "" || !answer.first {
		t.Errorf("the first caller got %+v", answer)
	}
	if workCtx.Err() != nil {
		t.Error("the work was canceled while another waited for it")
	}
	close(held)
	if answer := <-second; answer.value != "value" || answer.first || answer.err != nil {
		t.Errorf("the second caller got %+v", answer)
	}
}

// Everyone gives up: the work is canceled, and a call that comes before it has stopped starts its own.
func TestWorkJoinLastCallerCancels(t *testing.T) {
	join := NewWorkJoin[string, string]()
	canceled, stopped := make(chan struct{}), make(chan struct{})
	started := make(chan struct{})
	slow := func(ctx context.Context) (string, error) {
		close(started)
		<-ctx.Done()
		close(canceled)
		<-stopped
		return "late", nil
	}
	ctx, cancel := context.WithCancel(t.Context())
	callers := []chan *testWorkJoinAnswer{}
	for range 2 {
		callers = append(callers, startWorkJoinCaller(ctx, join, "a", slow))
	}
	awaitWorkJoinCallers(t, join, "a", 2)
	<-started
	cancel()
	for _, answers := range callers {
		if answer := <-answers; !errors.Is(answer.err, context.Canceled) {
			t.Errorf("a caller got %v", answer.err)
		}
	}
	<-canceled
	held := make(chan struct{})
	next := startWorkJoinCaller(t.Context(), join, "a", func(ctx context.Context) (string, error) {
		<-held
		return "value", ctx.Err()
	})
	awaitWorkJoinCallers(t, join, "a", 1)
	// the abandoned work answers now, to nobody, and leaves the next call's in place
	close(stopped)
	joiner := startWorkJoinCaller(t.Context(), join, "a", slow)
	awaitWorkJoinCallers(t, join, "a", 2)
	close(held)
	if answer := <-next; answer.value != "value" || !answer.first || answer.err != nil {
		t.Errorf("the next call got %+v", answer)
	}
	if answer := <-joiner; answer.value != "value" || answer.first || answer.err != nil {
		t.Errorf("a call joining it got %+v", answer)
	}
}

// A caller whose context has ended starts nothing and joins nothing.
func TestWorkJoinEndedCaller(t *testing.T) {
	join := NewWorkJoin[string, string]()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, first, err := join.Do(ctx, "a", func(ctx context.Context) (string, error) {
		t.Error("the work ran")
		return "", nil
	})
	if first || !errors.Is(err, context.Canceled) || join.callerCount("a") != 0 {
		t.Errorf("got %v with %d callers", err, join.callerCount("a"))
	}
}

// A key of the values a caller's context carries.
type testWorkJoinValue struct{}

// The work reads the first caller's values, and neither its deadline nor its cancellation.
func TestWorkJoinWorkContext(t *testing.T) {
	join := NewWorkJoin[string, string]()
	ctx, cancel := context.WithTimeout(context.WithValue(t.Context(), testWorkJoinValue{}, "first"), time.Hour)
	defer cancel()
	value, _, err := join.Do(ctx, "a", func(ctx context.Context) (string, error) {
		if _, ok := ctx.Deadline(); ok {
			t.Error("the work has the first caller's deadline")
		}
		value, _ := ctx.Value(testWorkJoinValue{}).(string)
		return value, nil
	})
	if value != "first" || err != nil {
		t.Errorf("got %q and %v", value, err)
	}
}

// evsTestClock with timers: advance calls each function whose time has come.
type evsTestTimerClock struct {
	*evsTestClock

	timersLock sync.Mutex
	timers     map[*evsTestTimer]bool
}

type evsTestTimer struct {
	at       time.Time
	function func()
}

func newEvsTestTimerClock() *evsTestTimerClock {
	return &evsTestTimerClock{evsTestClock: newEvsTestClock(), timers: map[*evsTestTimer]bool{}}
}

func (self *evsTestTimerClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	if timeout <= 0 {
		function()
		return func() bool { return false }
	}
	timer := &evsTestTimer{at: self.Now().Add(timeout), function: function}
	self.timersLock.Lock()
	defer self.timersLock.Unlock()
	self.timers[timer] = true
	return func() bool {
		self.timersLock.Lock()
		defer self.timersLock.Unlock()
		waits := self.timers[timer]
		delete(self.timers, timer)
		return waits
	}
}

func (self *evsTestTimerClock) advance(by time.Duration) {
	self.evsTestClock.advance(by)
	now, due := self.Now(), []func(){}
	func() {
		self.timersLock.Lock()
		defer self.timersLock.Unlock()
		for timer := range self.timers {
			if !timer.at.After(now) {
				delete(self.timers, timer)
				due = append(due, timer.function)
			}
		}
	}()
	for _, function := range due {
		function()
	}
}

// Waits until count timers run.
func (self *evsTestTimerClock) awaitTimers(t *testing.T, count int) {
	t.Helper()
	deadline := time.After(ScaledForTest(10 * time.Second))
	for {
		running := func() int {
			self.timersLock.Lock()
			defer self.timersLock.Unlock()
			return len(self.timers)
		}()
		if running == count {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("%d timers run, wanted %d", running, count)
		default:
		}
		runtime.Gosched()
	}
}

// Work heard of within the timeout is joined and waited for, however long it takes. Once it has been silent for that
// long the callers that joined it do it themselves, later callers join theirs, and its own caller still has its answer.
func TestWorkJoinWithinLeavesSilentWork(t *testing.T) {
	clock := newEvsTestTimerClock()
	join := newTestWorkJoinWithin(clock, func(err error) bool { return false })
	hears := make(chan func(), 1)
	first, own := make(chan string), make(chan string)
	workCtxs := make(chan context.Context, 1)
	starter := startWorkJoinCaller(t.Context(), join, "a", func(ctx context.Context) (string, error) {
		hears <- workHeard(ctx)
		workCtxs <- ctx
		return <-first, nil
	})
	hear, workCtx := <-hears, <-workCtxs
	begun := make(chan struct{}, 2)
	ownWork := func(ctx context.Context) (string, error) {
		begun <- struct{}{}
		return <-own, nil
	}
	clock.advance(time.Second - 1)
	joiner := startWorkJoinCaller(t.Context(), join, "a", ownWork)
	awaitWorkJoinCallers(t, join, "a", 2)
	clock.awaitTimers(t, 1)
	// heard of just in time, twice: the joiner waits on, for its whole timeout from then
	for range 2 {
		hear()
		clock.advance(time.Second - 1)
		clock.awaitTimers(t, 1)
		if count := join.callerCount("a"); count != 2 {
			t.Fatalf("%d callers of work that is heard of", count)
		}
	}
	clock.advance(1)
	<-begun
	later := startWorkJoinCaller(t.Context(), join, "a", ownWork)
	awaitWorkJoinCallers(t, join, "a", 2)
	if workCtx.Err() != nil {
		t.Error("the work was canceled while its own caller waits")
	}
	own <- "own"
	for name, answers := range map[string]chan *testWorkJoinAnswer{"joiner": joiner, "later": later} {
		if answer := <-answers; answer.value != "own" || answer.err != nil || answer.first != (name == "joiner") {
			t.Errorf("the %s got %+v", name, answer)
		}
	}
	first <- "first"
	if answer := <-starter; answer.value != "first" || answer.err != nil || !answer.first {
		t.Errorf("the first caller got %+v", answer)
	}
	// silent since before the call: not joined at all
	starter = startWorkJoinCaller(t.Context(), join, "a", func(ctx context.Context) (string, error) { return <-first, nil })
	awaitWorkJoinCallers(t, join, "a", 1)
	clock.advance(time.Second)
	next := startWorkJoinCaller(t.Context(), join, "a", ownWork)
	own <- "own"
	if answer := <-next; answer.value != "own" || !answer.first {
		t.Errorf("a call after the silence got %+v", answer)
	}
	first <- "first"
	<-starter
	clock.awaitTimers(t, 0)
	if count := join.callerCount("a"); count != 0 {
		t.Errorf("%d callers after the answers", count)
	}
}

// The caller that began the work gives up: its ended context ends its own wait alone, and the others still get the
// answer of the same work.
func TestWorkJoinWithinOutlivesItsFirstCaller(t *testing.T) {
	join := newTestWorkJoinWithin(newEvsTestTimerClock(), func(err error) bool { return false })
	answers := make(chan string)
	workCtxs := make(chan context.Context, 2)
	work := func(ctx context.Context) (string, error) {
		workCtxs <- ctx
		select {
		case answer := <-answers:
			return answer, nil
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	ctx, giveUp := context.WithCancel(t.Context())
	first := startWorkJoinCaller(ctx, join, "a", work)
	workCtx := <-workCtxs
	joiner := startWorkJoinCaller(t.Context(), join, "a", work)
	awaitWorkJoinCallers(t, join, "a", 2)
	giveUp()
	if answer := <-first; !errors.Is(answer.err, context.Canceled) {
		t.Errorf("the first caller got %+v", answer)
	}
	if count := join.callerCount("a"); count != 1 || workCtx.Err() != nil {
		t.Fatalf("after the first caller left: %d callers, the work's context %v", count, workCtx.Err())
	}
	answers <- "same"
	if answer := <-joiner; answer.value != "same" || answer.err != nil || answer.first {
		t.Errorf("the joiner got %+v", answer)
	}
	if len(workCtxs) != 0 {
		t.Error("the work was done twice")
	}
}

// A failure is every waiting caller's only where sharesError names it. Of any other each does the work itself, with its
// own context's values, once: its own failure is its answer.
func TestWorkJoinWithinTakesNoOthersFailure(t *testing.T) {
	judged, failed := errors.New("judged"), errors.New("failed")
	for _, shared := range []bool{false, true} {
		join := newTestWorkJoinWithin(newEvsTestTimerClock(), func(err error) bool { return errors.Is(err, judged) })
		failure := failed
		if shared {
			failure = judged
		}
		held := make(chan struct{})
		count := atomic.Int64{}
		work := func(ctx context.Context) (string, error) {
			count.Add(1)
			name, _ := ctx.Value(testWorkJoinValue{}).(string)
			switch name {
			case "first":
				<-held
				return "", failure
			case "fails too":
				return "", errors.New("own failure")
			}
			return name, nil
		}
		names := []string{"first", "joiner", "fails too"}
		callers := []chan *testWorkJoinAnswer{}
		for index, name := range names {
			callers = append(callers, startWorkJoinCaller(context.WithValue(t.Context(), testWorkJoinValue{}, name), join, "a", work))
			awaitWorkJoinCallers(t, join, "a", index+1)
		}
		close(held)
		first, joiner, fails := <-callers[0], <-callers[1], <-callers[2]
		if !errors.Is(first.err, failure) {
			t.Errorf("shared %t: the first caller got %+v", shared, first)
		}
		if shared {
			if !errors.Is(joiner.err, judged) || !errors.Is(fails.err, judged) || count.Load() != 1 {
				t.Errorf("a shared failure: %+v and %+v after %d runs", joiner, fails, count.Load())
			}
			continue
		}
		if joiner.value != "joiner" || joiner.err != nil || fails.err == nil || errors.Is(fails.err, failed) || count.Load() != 3 {
			t.Errorf("another's failure: %+v and %+v after %d runs", joiner, fails, count.Load())
		}
	}
}

// A synctest bubble's time from when evsTestClock starts, so what the world signed is not of the future.
type evsTestBubbleClock struct {
	offset time.Duration
}

func newEvsTestBubbleClock() evsTestBubbleClock {
	return evsTestBubbleClock{offset: newEvsTestClock().Now().Sub(time.Now())}
}

func (self evsTestBubbleClock) Now() time.Time {
	return time.Now().Add(self.offset)
}

func (self evsTestBubbleClock) After(timeout time.Duration) <-chan time.Time {
	return time.After(timeout)
}

func (self evsTestBubbleClock) AfterFunc(timeout time.Duration, function func()) func() bool {
	return time.AfterFunc(timeout, function).Stop
}

// A join in a synctest bubble whose callers leave work silent for a second, and take no failure but their own.
func newTestWorkJoinSlow(waitTimeout time.Duration, stands bool) *WorkJoin[string, string] {
	return NewWorkJoinWithin(&WorkJoinWithin[string, string]{
		Clock: newEvsTestBubbleClock(), JoinTimeout: time.Second, WaitTimeout: waitTimeout,
		SharesError: func(err error) bool { return false }, Stands: func(key string, value string) bool { return stands },
	})
}

// Work that is silent for timeout and then answers with its number, from 1, or fails at ends with its context.
type testSlowWork struct {
	timeout    time.Duration
	failure    error
	beginCount atomic.Int64
	endCount   atomic.Int64
}

func (self *testSlowWork) do(ctx context.Context) (string, error) {
	order := self.beginCount.Add(1)
	defer self.endCount.Add(1)
	select {
	case <-time.After(self.timeout):
		if self.failure != nil && order == 1 {
			return "", self.failure
		}
		return strconv.FormatInt(order, 10), nil
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// What count callers at once end with, and after how long, in the order they ended.
func testWorkJoinAtOnce(t *testing.T, join *WorkJoin[string, string], count int, work func(ctx context.Context) (string, error)) string {
	ends := make(chan string, count)
	startTime := time.Now()
	for range count {
		go func() {
			value, _, err := join.Do(t.Context(), "a", work)
			ends <- fmt.Sprintf("%s%v at %s", value, err, time.Since(startTime))
		}()
	}
	seen := []string{}
	for range count {
		seen = append(seen, <-ends)
	}
	return strings.Join(seen, ", ")
}

// Many callers of slow work: those that leave it together do it once more between them, and its value answers them all
// where it still stands. Where it does not, each has the value of the newer work it waits for. A failure is its own
// caller's alone. The works that nobody waits for any longer end.
func TestWorkJoinWithinSharesSlowWork(t *testing.T) {
	for _, slow := range []struct {
		name    string
		stands  bool
		failure error
		ends    string
	}{
		{name: "stands", stands: true, ends: "1<nil> at 3.5s, 1<nil> at 3.5s, 1<nil> at 3.5s, 1<nil> at 3.5s, 1<nil> at 3.5s, 1<nil> at 3.5s"},
		{name: "does not stand", ends: "1<nil> at 3.5s, 2<nil> at 4.5s, 3<nil> at 5.5s, 4<nil> at 6.5s, 5<nil> at 7.5s, 6<nil> at 8.5s"},
		{name: "fails", stands: true, failure: errors.New("broken"), ends: "broken at 3.5s, 2<nil> at 4.5s, 2<nil> at 4.5s, 2<nil> at 4.5s, 2<nil> at 4.5s, 2<nil> at 4.5s"},
	} {
		synctest.Test(t, func(t *testing.T) {
			join := newTestWorkJoinSlow(time.Minute, slow.stands)
			work := &testSlowWork{timeout: 3500 * time.Millisecond, failure: slow.failure}
			if ends := testWorkJoinAtOnce(t, join, 6, work.do); ends != slow.ends {
				t.Errorf("%s: %s", slow.name, ends)
			}
			synctest.Wait()
			if begun, ended := work.beginCount.Load(), work.endCount.Load(); begun != ended || (slow.stands && slow.failure == nil && begun != 4) {
				t.Errorf("%s: %d works, %d ended", slow.name, begun, ended)
			}
			if len(join.keyWorks) != 0 {
				t.Errorf("%s: %d works still named", slow.name, len(join.keyWorks["a"]))
			}
		})
	}
}

// A bubble's time whose at'th reading, counted from when it is armed, first runs step.
type testWorkJoinStepClock struct {
	evsTestBubbleClock
	armed     atomic.Bool
	readCount atomic.Int64
	at        int64
	step      func()
}

func (self *testWorkJoinStepClock) Now() time.Time {
	if self.armed.Load() && self.readCount.Add(1) == self.at {
		self.step()
	}
	return self.evsTestBubbleClock.Now()
}

// The older work's answer comes as a caller leaves it for being silent, at each moment of that the clock can tell: the
// caller has that answer, and does the work itself for none. It had left the one work and was not in a newer yet, so it
// missed the answer and waited for its own as long again.
func TestWorkJoinWithinMissesNoAnswerAsItLeaves(t *testing.T) {
	stepped := true
	for at := int64(1); stepped; at += 1 {
		synctest.Test(t, func(t *testing.T) {
			clock := &testWorkJoinStepClock{evsTestBubbleClock: newEvsTestBubbleClock(), at: at}
			join := newTestWorkJoinWithin(clock, func(err error) bool { return false })
			held := make(chan string)
			first := startWorkJoinCaller(t.Context(), join, "a", func(ctx context.Context) (string, error) { return <-held, nil })
			synctest.Wait()
			stepped = false
			clock.step = func() {
				stepped = true
				held <- "older"
				if answer := <-first; answer.value != "older" || answer.err != nil {
					t.Errorf("reading %d: the first caller got %+v", at, answer)
				}
			}
			second := startWorkJoinCaller(t.Context(), join, "a", func(ctx context.Context) (string, error) { return "own", nil })
			synctest.Wait()
			clock.armed.Store(true)
			answer := <-second
			clock.armed.Store(false)
			if stepped && (answer.value != "older" || answer.first || answer.err != nil) {
				t.Errorf("reading %d: the caller that was leaving got %+v", at, answer)
			}
			if !stepped {
				// no such reading: the caller left before any answer
				if at < 3 || answer.value != "own" || !answer.first {
					t.Errorf("reading %d: with no answer yet the caller got %+v", at, answer)
				}
				held <- "older"
				<-first
			}
			synctest.Wait()
			if len(join.keyWorks) != 0 {
				t.Errorf("reading %d: %d works still named", at, len(join.keyWorks["a"]))
			}
		})
	}
}

// Many callers of work whose answer comes at the very moment that they leave its newest repeat, over and over: each has
// that answer, and nobody begins the work again for having missed it.
func TestWorkJoinWithinAnswersThoseThatLeaveAtThatMoment(t *testing.T) {
	const callerCount = 100
	for range 50 {
		for seconds := 1; seconds <= 3; seconds += 1 {
			synctest.Test(t, func(t *testing.T) {
				join := newTestWorkJoinSlow(time.Minute, true)
				work := &testSlowWork{timeout: time.Duration(seconds) * time.Second}
				end := fmt.Sprintf("1<nil> at %ds", seconds)
				if ends := testWorkJoinAtOnce(t, join, callerCount, work.do); ends != strings.Repeat(end+", ", callerCount-1)+end {
					t.Errorf("work of %d s: %s", seconds, ends)
				}
				synctest.Wait()
				if begun, ended := work.beginCount.Load(), work.endCount.Load(); begun < int64(seconds) || int64(seconds)+1 < begun || begun != ended || len(join.keyWorks) != 0 {
					t.Errorf("work of %d s: %d works, %d ended, %d keys named", seconds, begun, ended, len(join.keyWorks))
				}
			})
		}
	}
}

// Work that never answers: every caller has waited for others' for WaitTimeout at the most when it does the work itself,
// once and with all the work's own time. Work that is heard of is waited for past that, and once it is silent the
// caller does it itself.
func TestWorkJoinWithinEndsAChain(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		join := newTestWorkJoinSlow(5*time.Second, true)
		work := &testSlowWork{timeout: time.Hour}
		limited := func(ctx context.Context) (string, error) {
			ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
			defer cancel()
			return work.do(ctx)
		}
		late := "context deadline exceeded at "
		if ends := testWorkJoinAtOnce(t, join, 8, limited); ends != late+"20s, "+late+"21s, "+late+"22s, "+late+"23s, "+late+"24s, "+late+"25s, "+late+"25s, "+late+"25s" {
			t.Errorf("silent work: %s", ends)
		}
		if count := work.beginCount.Load(); count != 8 || len(join.keyWorks) != 0 {
			t.Errorf("%d works of 8 callers, %d keys named", count, len(join.keyWorks))
		}
	})
	synctest.Test(t, func(t *testing.T) {
		join := newTestWorkJoinSlow(5*time.Second, true)
		beginCount := atomic.Int64{}
		heard := func(ctx context.Context) (string, error) {
			if beginCount.Add(1) == 1 {
				for range 16 {
					time.Sleep(time.Second / 2)
					workHeard(ctx)()
				}
				<-ctx.Done()
				return "", ctx.Err()
			}
			return "own", nil
		}
		ctx, giveUp := context.WithCancel(t.Context())
		first := startWorkJoinCaller(ctx, join, "a", heard)
		synctest.Wait()
		startTime := time.Now()
		answers := []chan *testWorkJoinAnswer{startWorkJoinCaller(t.Context(), join, "a", heard), startWorkJoinCaller(t.Context(), join, "a", heard)}
		for _, answer := range answers {
			if got, after := <-answer, time.Since(startTime); got.value != "own" || got.err != nil || after != 9*time.Second {
				t.Errorf("work heard of for 8 s: %+v after %s", got, after)
			}
		}
		if count := beginCount.Load(); count != 3 {
			t.Errorf("%d works, wanted each caller's own", count)
		}
		giveUp()
		<-first
	})
}

// The last caller to leave the newest work, which ends it, begins its own while older work goes on: it does not turn to
// work that began before what it left, and whose answer need not stand for it.
func TestWorkJoinWithinDoesNotTurnToOlderWork(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		join := newTestWorkJoinSlow(time.Minute, false)
		held := make(chan string)
		hears := make(chan func(), 1)
		first := startWorkJoinCaller(t.Context(), join, "a", func(ctx context.Context) (string, error) {
			hears <- workHeard(ctx)
			return <-held, nil
		})
		synctest.Wait()
		silent := func(ctx context.Context) (string, error) {
			<-ctx.Done()
			return "", ctx.Err()
		}
		ctx, giveUp := context.WithCancel(t.Context())
		second := startWorkJoinCaller(ctx, join, "a", silent)
		synctest.Wait()
		time.Sleep(time.Second)
		synctest.Wait()
		// joins the second caller's work, and is soon alone with it
		third := startWorkJoinCaller(t.Context(), join, "a", func(ctx context.Context) (string, error) { return "own", nil })
		synctest.Wait()
		giveUp()
		<-second
		time.Sleep(900 * time.Millisecond)
		(<-hears)()
		startTime := time.Now()
		if answer := <-third; answer.value != "own" || !answer.first || time.Since(startTime) != 100*time.Millisecond {
			t.Errorf("the third caller got %+v after %s", answer, time.Since(startTime))
		}
		held <- "older"
		if answer := <-first; answer.value != "older" {
			t.Errorf("the first caller got %+v", answer)
		}
	})
}

// Work that panics panics every caller with its value and stack, and frees the key.
func TestWorkJoinPanic(t *testing.T) {
	join := NewWorkJoin[string, string]()
	held := make(chan struct{})
	faults := make(chan any, 2)
	for range 2 {
		go func() {
			defer func() { faults <- recover() }()
			join.Do(t.Context(), "a", func(ctx context.Context) (string, error) {
				<-held
				panic("broken work")
			})
		}()
	}
	awaitWorkJoinCallers(t, join, "a", 2)
	close(held)
	for range 2 {
		fault, _ := (<-faults).(error)
		if fault == nil || !strings.Contains(fault.Error(), "broken work") || !strings.Contains(fault.Error(), "work_join_test.go") {
			t.Errorf("a caller's panic was %v", fault)
		}
	}
	if value, first, err := join.Do(t.Context(), "a", func(ctx context.Context) (string, error) { return "value", nil }); value != "value" || !first || err != nil {
		t.Errorf("the next call got %q, first %v, %v", value, first, err)
	}
}

// Work that ends its goroutine answers an error rather than leaving its callers waiting.
func TestWorkJoinUnanswered(t *testing.T) {
	join := NewWorkJoin[string, string]()
	_, _, err := join.Do(t.Context(), "a", func(ctx context.Context) (string, error) {
		runtime.Goexit()
		return "value", nil
	})
	if !errors.Is(err, errWorkJoinUnanswered) {
		t.Errorf("got %v", err)
	}
}

// Callers coming and going under many keys: each answer is its own key's, and nothing is left in flight.
func TestWorkJoinChurn(t *testing.T) {
	join := NewWorkJoin[int, int]()
	callers := sync.WaitGroup{}
	for caller := range 64 {
		callers.Add(1)
		go func() {
			defer callers.Done()
			for i := range 200 {
				key := (caller + i) % 5
				ctx, cancel := context.WithCancel(t.Context())
				if i%3 == 0 {
					go cancel()
				}
				value, _, err := join.Do(ctx, key, func(ctx context.Context) (int, error) {
					runtime.Gosched()
					return key, nil
				})
				if err == nil && value != key {
					t.Errorf("key %d got %d", key, value)
				}
				if err != nil && !errors.Is(err, context.Canceled) {
					t.Errorf("key %d got %v", key, err)
				}
				cancel()
			}
		}()
	}
	callers.Wait()
	if count := len(join.keyWorks); count != 0 {
		t.Errorf("%d keys are left in flight", count)
	}
}
