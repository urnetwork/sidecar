// evs on a Community holder's StorageMemory (§11.13.1's memory row; owner decision 816's answer 2): every script evs
// runs names its twin's Name from the root, and the root's twins answer alike on StorageMemory and on FakeRedis, step
// by step and state by state; and the push sequence, raised as step 8 raises it, never repeats a value after the
// holder restarts with its clock set back (FS-127's "the next hint version exceeds every earlier one").

package evsservice

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// Every script evsservice runs, each of which a store that runs no Lua must have a twin for.
func evsScripts() []*sidecar.RedisScript {
	return []*sidecar.RedisScript{
		PushSequenceRaiseScript,
		HeadCachePutScript,
		LeasePutScript,
		LeaseDeleteScript,
		LeaseSweepScript,
		ClientRepoPutScript,
		ClientRepoRemoveScript,
		budgetLeaseTakeScript,
		budgetLeaseReleaseScript,
		writeBudgetPublishEpochScript,
		nightlySumsWriteScript,
		nightlySumsMissingScript,
	}
}

// The root registers a twin under each script's Name, one for each, so no script runs twinless on a holder.
func TestEvsScriptsHaveTheRootsTwins(t *testing.T) {
	twinNames := []string{}
	sidecar.RegisterEvsRedisTwins(func(name string, twin sidecar.RedisTwin) {
		twinNames = append(twinNames, name)
	})
	scriptNames := []string{}
	for _, script := range evsScripts() {
		scriptNames = append(scriptNames, script.Name)
	}
	slices.Sort(twinNames)
	slices.Sort(scriptNames)
	if !slices.Equal(twinNames, scriptNames) {
		t.Fatalf("twins %q, scripts %q", twinNames, scriptNames)
	}
}

// One script run of the comparison.
type evsTwinStep struct {
	script *sidecar.RedisScript
	keys   []string
	args   []string
	// the fake clock moves this far first
	advance time.Duration
}

// A key's value on a store, as text: a string's bytes, a hash's fields in order, or absent.
func evsTwinSnapshot(t *testing.T, redis sidecar.Redis, key string) string {
	t.Helper()
	fieldValues, err := redis.HashGetAll(t.Context(), key)
	if errors.Is(err, sidecar.ErrRedisWrongType) {
		value, found, err := redis.Get(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("string %t %q", found, value)
	}
	if err != nil {
		t.Fatal(err)
	}
	snapshot := "hash"
	for _, field := range slices.Sorted(maps.Keys(fieldValues)) {
		snapshot += fmt.Sprintf(" %q=%q", field, fieldValues[field])
	}
	return snapshot
}

// A reply as text, kinds and values, nested.
func evsTwinReply(reply *sidecar.RedisReply, err error) string {
	if err != nil {
		return "error"
	}
	switch reply.Kind {
	case sidecar.RedisReplyInteger:
		return "integer " + strconv.FormatInt(reply.Integer, 10)
	case sidecar.RedisReplyBulk:
		return fmt.Sprintf("bulk %q", reply.Bulk)
	case sidecar.RedisReplyArray:
		replies := []string{}
		for _, nested := range reply.Replies {
			replies = append(replies, evsTwinReply(nested, nil))
		}
		return fmt.Sprintf("array %q", replies)
	}
	return "nil"
}

// The same runs of evs's scripts, with evs's own key families and arguments, answer the same on StorageMemory as on
// FakeRedis, and leave the same values behind them, ttls included, which the clock's moves between steps test.
func TestEvsScriptTwinsAnswerAlikeOnStorageMemoryAndFakeRedis(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 123456*1000))
	fake := sidecartest.NewFakeRedis(ctx, clock, nil, nil, nil)
	t.Cleanup(fake.Close)
	sidecartest.RegisterEvsTwins(fake)
	memory, err := sidecar.NewStorageMemory(ctx, clock, sidecartest.NewFakeSequenceCeiling(0), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(memory.Close)

	repoId, clientId := testId("twin repo"), testId("twin client")
	sequenceKey, headKey := PushSequenceKey(repoId), HeadCacheKey(repoId)
	leaseKey, leaseVersionKey, clientKey := LeaseKey(repoId), LeaseVersionKey(repoId), ClientRepoKey(clientId)
	budgetKey, nightKey := writeBudgetKey("meta-1"), NightlySumsKey(20271)
	keys := []string{sequenceKey, headKey, leaseKey, leaseVersionKey, clientKey, budgetKey, nightKey}
	ms := func(offset time.Duration) string {
		return strconv.FormatInt(clock.Now().Add(offset).UnixMilli(), 10)
	}
	ttl := strconv.FormatInt(DefaultEvsHintSettings().PushSequenceTtl.Milliseconds(), 10)
	steps := []func() *evsTwinStep{
		func() *evsTwinStep {
			return &evsTwinStep{script: PushSequenceRaiseScript, keys: []string{sequenceKey}, args: []string{ttl}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: PushSequenceRaiseScript, keys: []string{sequenceKey}, args: []string{ttl}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: HeadCachePutScript, keys: []string{headKey}, args: []string{"ref-a", "1800000000000000002", "entry 2", "600000"}}
		},
		// a lower version leaves the entry, and an equal one too
		func() *evsTwinStep {
			return &evsTwinStep{script: HeadCachePutScript, keys: []string{headKey}, args: []string{"ref-a", "1800000000000000001", "entry 1", "600000"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: HeadCachePutScript, keys: []string{headKey}, args: []string{"ref-a", "1800000000000000002", "entry 2b", "600000"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: HeadCachePutScript, keys: []string{headKey}, args: []string{"ref-a", "18000000000000000030", "entry 30", "600000"}}
		},
		// one holder takes the repo's one seat, a second is refused at the cap, the first renews
		func() *evsTwinStep {
			return &evsTwinStep{script: LeasePutScript, keys: []string{leaseKey, leaseVersionKey}, args: []string{ms(0), "holder-a", "1", "604800000", "holder-a|ref|0|", ms(time.Hour), "holder-a|ref|0|p1", ms(2 * time.Hour)}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: LeasePutScript, keys: []string{leaseKey, leaseVersionKey}, args: []string{ms(0), "holder-b", "1", "604800000", "holder-b|ref|0|", ms(time.Hour)}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: LeasePutScript, keys: []string{leaseKey, leaseVersionKey}, args: []string{ms(0), "holder-a", "1", "604800000", "holder-a|*|0|", ms(3 * time.Hour)}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: LeaseDeleteScript, keys: []string{leaseKey, leaseVersionKey}, args: []string{"exact", "holder-a|ref|0|", "holder-x|ref|0|"}}
		},
		// past the first leases' hour the sweep takes what lapsed
		func() *evsTwinStep {
			return &evsTwinStep{script: LeaseSweepScript, keys: []string{leaseKey, leaseVersionKey}, args: []string{ms(0)}, advance: 150 * time.Minute}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: LeaseDeleteScript, keys: []string{leaseKey, leaseVersionKey}, args: []string{"prefix", "holder-a|"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: ClientRepoPutScript, keys: []string{clientKey}, args: []string{ms(0), "repo-1", "2", ms(-7 * 24 * time.Hour), "691200000"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: ClientRepoPutScript, keys: []string{clientKey}, args: []string{ms(0), "repo-2", "2", ms(-7 * 24 * time.Hour), "691200000"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: ClientRepoPutScript, keys: []string{clientKey}, args: []string{ms(0), "repo-3", "2", ms(-7 * 24 * time.Hour), "691200000"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: ClientRepoPutScript, keys: []string{clientKey}, args: []string{ms(0), "repo-1", "2", ms(-7 * 24 * time.Hour), "691200000"}, advance: time.Hour}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: ClientRepoRemoveScript, keys: []string{clientKey}, args: []string{"repo-2"}}
		},
		// a lapsed member leaves the count, so a third repo has room again
		func() *evsTwinStep {
			return &evsTwinStep{script: ClientRepoPutScript, keys: []string{clientKey}, args: []string{ms(0), "repo-3", "2", ms(-time.Minute), "691200000"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: budgetLeaseTakeScript, keys: []string{budgetKey}, args: []string{budgetLeaseField, "loop-a", "15000"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: budgetLeaseTakeScript, keys: []string{budgetKey}, args: []string{budgetLeaseField, "loop-b", "15000"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: budgetLeaseReleaseScript, keys: []string{budgetKey}, args: []string{budgetLeaseField, "loop-b"}}
		},
		// the lease's 15 s pass, and the other loop takes it
		func() *evsTwinStep {
			return &evsTwinStep{script: budgetLeaseTakeScript, keys: []string{budgetKey}, args: []string{budgetLeaseField, "loop-b", "15000"}, advance: 16 * time.Second}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: budgetLeaseReleaseScript, keys: []string{budgetKey}, args: []string{budgetLeaseField, "loop-b"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: nightlySumsWriteScript, keys: []string{nightKey}, args: []string{"meta-1:0", "sums", "172800000"}}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: nightlySumsWriteScript, keys: []string{nightKey}, args: []string{"meta-1:1", "more sums", "172800000"}, advance: time.Hour}
		},
		func() *evsTwinStep {
			return &evsTwinStep{script: nightlySumsMissingScript, keys: []string{nightKey}, args: []string{"meta-1:0", "meta-1:2", "meta-1:1", "meta-1:3"}}
		},
		// the night's 48 h from its first write pass, a later write having left them
		func() *evsTwinStep {
			return &evsTwinStep{script: nightlySumsMissingScript, keys: []string{nightKey}, args: []string{"meta-1:0", "meta-1:1"}, advance: 47 * time.Hour}
		},
		// the clock's moves left the sequence within its 30 d, so the raise goes on from the value it held
		func() *evsTwinStep {
			return &evsTwinStep{script: PushSequenceRaiseScript, keys: []string{sequenceKey}, args: []string{ttl}}
		},
	}
	for index, build := range steps {
		step := build()
		clock.Advance(step.advance)
		step = build()
		fakeReply := evsTwinReply(fake.RunScript(ctx, step.script, step.keys, step.args))
		memoryReply := evsTwinReply(memory.RunScript(ctx, step.script, step.keys, step.args))
		if fakeReply != memoryReply || fakeReply == "error" {
			t.Fatalf("step %d, %s: FakeRedis %s, StorageMemory %s", index, step.script.Name, fakeReply, memoryReply)
		}
		for _, key := range keys {
			if fakeValue, memoryValue := evsTwinSnapshot(t, fake, key), evsTwinSnapshot(t, memory, key); fakeValue != memoryValue {
				t.Fatalf("step %d, %s: %s on FakeRedis %s, on StorageMemory %s", index, step.script.Name, key, fakeValue, memoryValue)
			}
		}
	}
}

// FS-127: step 8's raise on a holder's memory, the memory restarted on its store's ceiling with its clock an hour
// behind: the repo's next hint version exceeds every earlier one, and GET .../refs reads it.
func TestPushSequenceOnStorageMemoryNeverRepeatsAfterARestart(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 123456*1000))
	ceiling := sidecartest.NewFakeSequenceCeiling(0)
	memory, err := sidecar.NewStorageMemory(ctx, clock, ceiling, nil)
	if err != nil {
		t.Fatal(err)
	}
	repoId := testId("held repo")
	sequenceTtl := DefaultEvsHintSettings().PushSequenceTtl
	var last uint64
	for range 1024 {
		sequence, err := RaisePushSequence(ctx, memory, repoId, sequenceTtl)
		if err != nil {
			t.Fatal(err)
		}
		if sequence <= last {
			t.Fatalf("%d after %d", sequence, last)
		}
		last = sequence
	}
	// as on hosted evs, FS-62's vector
	if last != 1793836800123457024 {
		t.Fatalf("the 1,024th raise ends at %d", last)
	}
	memory.Close()

	restarted, err := sidecar.NewStorageMemory(ctx, clock.WithOffset(-time.Hour), ceiling, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(restarted.Close)
	if read, err := ReadPushSequence(ctx, restarted, repoId); err != nil || read != 0 {
		t.Fatalf("the restart kept the sequence: %d %v", read, err)
	}
	next, err := RaisePushSequence(ctx, restarted, repoId, sequenceTtl)
	if err != nil {
		t.Fatal(err)
	}
	if next <= last {
		t.Fatalf("after the restart %d, not above %d", next, last)
	}
	if read, err := ReadPushSequence(ctx, restarted, repoId); err != nil || read != next {
		t.Fatalf("read %d %v, raised %d", read, err, next)
	}
}
