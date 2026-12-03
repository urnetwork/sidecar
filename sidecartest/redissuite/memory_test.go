package redissuite

import (
	"context"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// A Community holder's soft state (§11.13.1's memory row; owner decision 816) keeps host_redis.go's contract as
// FakeRedis and production's cluster do: the suite runs on StorageMemory unchanged, on the fake clock, its own twins
// registered beside evs's, with the memory's default bound, which the suite's keys stay far within.
func TestStorageMemoryConforms(t *testing.T) {
	clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
	memory, err := sidecar.NewStorageMemory(t.Context(), clock, sidecartest.NewFakeSequenceCeiling(0), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(memory.Close)
	Run(t, &Target{
		Redis: memory,
		Pass:  clock.Advance,
		RegisterScript: func(name string, function sidecartest.FakeRedisScriptFunction) {
			if err := memory.RegisterScript(name, function); err != nil {
				t.Fatal(err)
			}
		},
		EventTimeout: 10 * time.Second,
		PassBlockedRead: func(ctx context.Context, start func()) {
			timerCount := len(clock.PendingTimers())
			start()
			if err := clock.AwaitTimers(ctx, timerCount+1); err != nil {
				t.Error(err)
				return
			}
			clock.Advance(1 * time.Second)
		},
	})
	// the suite's scripts reach only what they declare, and nothing it writes comes near the bound
	if stats := memory.Stats(); stats.UndeclaredKeyCount != 0 || stats.EvictedKeyCount != 0 || stats.RefusedCallCount != 0 {
		t.Errorf("stats %+v", stats)
	}
}
