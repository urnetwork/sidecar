package model

// One change of a compute tier on Stripe (§48.6): which tries of it are the same change.

import (
	"context"
	"testing"
	"time"

	operator "github.com/urnetwork/operator-core"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The same change begun again within the repeat time is the one that stands, with its id and its time, on a host whose
// clock is behind the first one's too; a change of another kind takes its place, so one made again after its undo is
// new; one that ended, and one past the repeat time, are new too; and ending a change another replaced ends nothing.
func TestComputeTierAttemptIsTheSameChangeUntilItEnds(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	redis := sidecartest.NewFakeRedis(ctx, nil, nil, nil, nil)
	defer redis.Close()
	networkId := operator.Id(sidecar.NewId())
	const repeatTime = 10 * time.Minute
	start := time.Date(2027, time.March, 1, 12, 0, 0, 0, time.UTC)
	begin := func(from string, to string, at time.Duration) (*ComputeTierAttempt, bool) {
		t.Helper()
		attempt := &ComputeTierAttempt{
			AttemptId: operator.Id(sidecar.NewId()), SubscriptionId: "sub_synthetic", From: from, To: to, TimeMs: start.Add(at).UnixMilli(),
		}
		answer, err := ComputeTierAttemptBegin(ctx, redis, networkId, attempt, repeatTime)
		if err != nil {
			t.Fatal(err)
		}
		return answer, answer.AttemptId == attempt.AttemptId
	}
	first, fresh := begin("pro", "ultra", 0)
	if !fresh {
		t.Fatalf("the first change is another's: %+v", first)
	}
	if again, fresh := begin("pro", "ultra", time.Minute); fresh || *again != *first {
		t.Fatalf("a repeat is %+v, want %+v", again, first)
	}
	if again, fresh := begin("pro", "ultra", -50*time.Millisecond); fresh || *again != *first {
		t.Fatalf("a repeat by a clock that is behind is %+v, want %+v", again, first)
	}
	undo, fresh := begin("ultra", "pro", 2*time.Minute)
	if !fresh {
		t.Fatalf("the undo is the change it undoes: %+v", undo)
	}
	if err := ComputeTierAttemptEnd(ctx, redis, networkId, first); err != nil {
		t.Fatal(err)
	}
	if again, fresh := begin("ultra", "pro", 3*time.Minute); fresh || *again != *undo {
		t.Fatalf("ending a replaced change ended the one after it: %+v", again)
	}
	second, fresh := begin("pro", "ultra", 4*time.Minute)
	if !fresh || second.AttemptId == first.AttemptId {
		t.Fatalf("the change made again after its undo is the first: %+v", second)
	}
	if err := ComputeTierAttemptEnd(ctx, redis, networkId, second); err != nil {
		t.Fatal(err)
	}
	third, fresh := begin("pro", "ultra", 5*time.Minute)
	if !fresh {
		t.Fatalf("a refused change stands: %+v", third)
	}
	if late, fresh := begin("pro", "ultra", 5*time.Minute+repeatTime); !fresh {
		t.Fatalf("a change past the repeat time stands: %+v", late)
	}
	if _, err := ComputeTierAttemptBegin(ctx, redis, networkId, &ComputeTierAttempt{From: "pro", To: "ultra"}, repeatTime); err == nil {
		t.Fatal("a change with no id, subscription or time began")
	}
}

// A network's changes of tier are made one after the other: a second waits until the first is done, or until its own
// request ends, and another network's is not held up. What the last one named is there to be read by its subscription.
func TestComputeTierLockMakesOneChangeAtATime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	redis := sidecartest.NewFakeRedis(ctx, nil, nil, nil, nil)
	defer redis.Close()
	networkId, otherId := operator.Id(sidecar.NewId()), operator.Id(sidecar.NewId())
	settings := DefaultComputeLedgerSettings()
	clock := sidecartest.NewFakeClock(time.Date(2027, time.March, 1, 12, 0, 0, 0, time.UTC))
	lock := func(ctx context.Context, networkId operator.Id) (func(), error) {
		return ComputeTierLock(ctx, clock, redis, networkId, settings.TierChangeLockTime, settings.TierChangeLockPollTime)
	}
	unlock, err := lock(ctx, networkId)
	if err != nil {
		t.Fatal(err)
	}
	other, err := lock(ctx, otherId)
	if err != nil {
		t.Fatalf("another network waits: %v", err)
	}
	other()
	taken := make(chan error, 1)
	go func() {
		second, err := lock(ctx, networkId)
		if err == nil {
			second()
		}
		taken <- err
	}()
	if err := clock.AwaitTimers(ctx, 1); err != nil {
		t.Fatal(err)
	}
	hungUp, hangUp := context.WithCancel(ctx)
	hangUp()
	if _, err := lock(hungUp, networkId); err == nil {
		t.Fatal("two changes of one network are under way")
	}
	select {
	case err := <-taken:
		t.Fatalf("the second change began before the first was done: %v", err)
	default:
	}
	if standing, err := ComputeTierAttemptStanding(ctx, redis, networkId); err != nil || standing != nil {
		t.Fatalf("a change stands before any: %+v %v", standing, err)
	}
	attempt := &ComputeTierAttempt{AttemptId: operator.Id(sidecar.NewId()), SubscriptionId: "sub_synthetic", From: "urnetwork_pro", To: "mini", TimeMs: 1}
	if _, err := ComputeTierAttemptBegin(ctx, redis, networkId, attempt, time.Minute); err != nil {
		t.Fatal(err)
	}
	unlock()
	clock.Advance(settings.TierChangeLockPollTime)
	if err := <-taken; err != nil {
		t.Fatalf("the second change: %v", err)
	}
	if standing, err := ComputeTierAttemptStanding(ctx, redis, networkId); err != nil || standing == nil || *standing != *attempt {
		t.Fatalf("the change that stands is %+v, %v", standing, err)
	}
	session := &ComputeTierSession{SessionId: "cs_synthetic", MemberId: operator.Id(sidecar.NewId()), Tier: "mini", PriceNanoUsd: 1}
	if err := ComputeTierSessionPut(ctx, redis, networkId, session, time.Minute); err != nil {
		t.Fatal(err)
	}
	if last, err := ComputeTierSessionGet(ctx, redis, networkId); err != nil || last == nil || *last != *session {
		t.Fatalf("the last Checkout is %+v, %v", last, err)
	}
	if last, err := ComputeTierSessionGet(ctx, redis, otherId); err != nil || last != nil {
		t.Fatalf("another network's last Checkout is %+v, %v", last, err)
	}
	if err := ComputeTierSessionPut(ctx, redis, networkId, &ComputeTierSession{SessionId: "cs_synthetic"}, time.Minute); err == nil {
		t.Fatal("a Checkout of nobody was recorded")
	}
}
