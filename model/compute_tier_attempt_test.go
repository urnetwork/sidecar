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
