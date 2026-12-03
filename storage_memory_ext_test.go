//go:build !sidecar_http && !sidecar_page && !ios_extension && !js

// StorageMemory (§11.13.1's memory row; owner decision 816), past what redissuite holds it to: the push sequence
// staying above every value sent before across a restart with the clock set back (FS-127's restart clause, "the
// next hint version exceeds every earlier one"), its durable ceiling written once a step and never below a write that
// may have landed, a ceiling write that fails handing out nothing; eviction within MemoryByteCount, the caches first
// and the push sequence never, and the refusal once only kept keys remain; one expiry timer for every ttl; its byte
// count returning to zero; the slot rule, the declared-keys rule and missing twins; a subscriber that falls behind
// hearing Resync; and Close.

package sidecar_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// evs's raise as the memory runs it, by its Name.
var storageMemoryRaiseScript = &sidecar.RedisScript{Name: sidecar.EvsPushSequenceRaiseScriptName, Source: "-- run by its twin"}

// A script the memory has no twin for.
var storageMemoryUnknownScript = &sidecar.RedisScript{Name: "storage-memory-test-unknown", Source: "return 1"}

// A twin that reads a key its KEYS do not name.
var storageMemoryStrayScript = &sidecar.RedisScript{Name: "storage-memory-test-stray", Source: "return redis.call('GET', KEYS[1])"}

// §11.10's 30 d, as evs passes it.
const storageMemoryTestSequenceTtlMs = "2592000000"

func newTestStorageMemory(t *testing.T, clock sidecar.Clock, ceiling sidecar.StorageSequenceCeiling, settings *sidecar.StorageMemorySettings) *sidecar.StorageMemory {
	t.Helper()
	memory, err := sidecar.NewStorageMemory(t.Context(), clock, ceiling, settings)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(memory.Close)
	return memory
}

// One raise of key's push sequence: its value.
func raiseStorageMemorySequence(t *testing.T, memory *sidecar.StorageMemory, key string) uint64 {
	t.Helper()
	reply, err := memory.RunScript(t.Context(), storageMemoryRaiseScript, []string{key}, []string{storageMemoryTestSequenceTtlMs})
	if err != nil {
		t.Fatal(err)
	}
	if reply.Kind != sidecar.RedisReplyBulk {
		t.Fatalf("a reply of kind %d, not a bulk string", reply.Kind)
	}
	value, err := strconv.ParseUint(string(reply.Bulk), 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

// FS-127: a holder's restart drops its push sequences, and with its clock an hour behind, the next value of every
// repo, those raised before and one never raised, still exceeds every value sent before, the ceiling written ahead
// of each.
func TestStorageMemorySequenceNeverRepeatsAfterARestartWithTheClockSetBack(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 123456*1000))
	ceiling := sidecartest.NewFakeSequenceCeiling(0)
	settings := sidecar.DefaultStorageMemorySettings()
	// a small step, so ten raises cross the ceiling more than once
	settings.SequenceCeilingStep = 4
	memory, err := sidecar.NewStorageMemory(t.Context(), clock, ceiling, settings)
	if err != nil {
		t.Fatal(err)
	}
	sent := []uint64{}
	for range 10 {
		sent = append(sent, raiseStorageMemorySequence(t, memory, "{evsq_a}"))
	}
	// the first seeds from the clock in µs x 1,000, as hosted evs's script does (FS-62's vector)
	if sent[0] != 1793836800123456001 {
		t.Fatalf("the first raise %d", sent[0])
	}
	for index := 1; index < len(sent); index += 1 {
		if sent[index] != sent[index-1]+1 {
			t.Fatalf("raise %d: %d after %d", index, sent[index], sent[index-1])
		}
	}
	sent = append(sent, raiseStorageMemorySequence(t, memory, "{evsq_b}"))
	if len(ceiling.Writes()) < 3 || ceiling.Ceiling() <= slices.Max(sent) {
		t.Fatalf("ceiling %d after %d writes, the highest value %d", ceiling.Ceiling(), len(ceiling.Writes()), slices.Max(sent))
	}
	memory.Close()

	restarted := newTestStorageMemory(t, clock.WithOffset(-time.Hour), ceiling, settings)
	for _, key := range []string{"{evsq_a}", "{evsq_b}", "{evsq_c}"} {
		value := raiseStorageMemorySequence(t, restarted, key)
		if value <= slices.Max(sent) {
			t.Fatalf("%s after the restart: %d, not above %d", key, value, slices.Max(sent))
		}
		sent = append(sent, value)
		if ceiling.Ceiling() <= value {
			t.Fatalf("%s handed out %d at or past the ceiling %d", key, value, ceiling.Ceiling())
		}
	}
}

// §11.10's step: a repo's raises write the ceiling once per 2^20, the first raise's ceiling 2^20 past its value.
func TestStorageMemorySequenceWritesItsCeilingOncePerStep(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	ceiling := sidecartest.NewFakeSequenceCeiling(0)
	memory := newTestStorageMemory(t, clock, ceiling, nil)
	first := raiseStorageMemorySequence(t, memory, "{evsq_a}")
	for range 999 {
		raiseStorageMemorySequence(t, memory, "{evsq_a}")
	}
	if writes := ceiling.Writes(); len(writes) != 1 || writes[0] != first+1024*1024 {
		t.Fatalf("writes %v after a first raise of %d", writes, first)
	}
	if stats := memory.Stats(); stats.SequenceCeiling != first+1024*1024 {
		t.Fatalf("stats %+v", stats)
	}
}

// A ceiling write that fails hands out no value and leaves the key unset, and the raise after it lands.
func TestStorageMemorySequenceCeilingWriteFailureHandsOutNothing(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	ceiling := sidecartest.NewFakeSequenceCeiling(0)
	memory := newTestStorageMemory(t, clock, ceiling, nil)
	ceiling.FailWritesBeforeLanding(1)
	if reply, err := memory.RunScript(ctx, storageMemoryRaiseScript, []string{"{evsq_a}"}, []string{storageMemoryTestSequenceTtlMs}); !errors.Is(err, sidecartest.ErrFakeSequenceCeilingWrite) {
		t.Fatalf("a raise whose ceiling failed: %+v %v", reply, err)
	}
	if _, found, err := memory.Get(ctx, "{evsq_a}"); err != nil || found {
		t.Fatalf("a failed raise left a value: %v %v", found, err)
	}
	value := raiseStorageMemorySequence(t, memory, "{evsq_a}")
	if ceiling.Ceiling() <= value {
		t.Fatalf("%d at or past the ceiling %d", value, ceiling.Ceiling())
	}
}

// A ceiling write that landed and lost its answer hands out nothing; the next write never goes below it, and a
// restart resumes above it.
func TestStorageMemorySequenceCeilingNeverFallsBelowALostAnswer(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	ceiling := sidecartest.NewFakeSequenceCeiling(0)
	memory, err := sidecar.NewStorageMemory(ctx, clock, ceiling, nil)
	if err != nil {
		t.Fatal(err)
	}
	ceiling.FailWritesAfterLanding(1)
	if _, err := memory.RunScript(ctx, storageMemoryRaiseScript, []string{"{evsq_a}"}, []string{storageMemoryTestSequenceTtlMs}); !errors.Is(err, sidecartest.ErrFakeSequenceCeilingWrite) {
		t.Fatalf("a raise whose ceiling lost its answer: %v", err)
	}
	landed := ceiling.Ceiling()
	// the fake refuses a lower write, so this raise passing shows the memory wrote at least what landed
	value := raiseStorageMemorySequence(t, memory, "{evsq_a}")
	if value >= ceiling.Ceiling() || ceiling.Ceiling() < landed {
		t.Fatalf("%d against the ceiling %d, %d having landed", value, ceiling.Ceiling(), landed)
	}
	memory.Close()
	restarted := newTestStorageMemory(t, clock, ceiling, nil)
	if after := raiseStorageMemorySequence(t, restarted, "{evsq_a}"); after <= max(value, landed) {
		t.Fatalf("after the restart %d, not above %d", after, max(value, landed))
	}
}

// A store whose ceiling cannot be read does not open, since no value would be known new; nor does one with none.
func TestStorageMemoryRefusesToOpenWithoutItsCeiling(t *testing.T) {
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	ceiling := sidecartest.NewFakeSequenceCeiling(0)
	ceiling.FailReads(errors.New("the control file is unreadable"))
	if _, err := sidecar.NewStorageMemory(t.Context(), clock, ceiling, nil); err == nil {
		t.Fatal("opened on an unreadable ceiling")
	}
	if _, err := sidecar.NewStorageMemory(t.Context(), clock, nil, nil); err == nil {
		t.Fatal("opened with no ceiling")
	}
}

// Settings that count only what the keys hold, so a test's sums are exact.
func exactStorageMemorySettings(memoryByteCount int64) *sidecar.StorageMemorySettings {
	settings := sidecar.DefaultStorageMemorySettings()
	settings.MemoryByteCount = memoryByteCount
	settings.KeyOverheadByteCount = 0
	settings.ElementOverheadByteCount = 0
	return settings
}

// §11.13.1's memory row: past MemoryByteCount the memory evicts the verified caches, {evsh_} and {acl_}e, least
// recently used first, then other keys least recently used first, and never the push sequence.
func TestStorageMemoryEvictsTheCachesFirstAndNeverThePushSequence(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	memory := newTestStorageMemory(t, clock, sidecartest.NewFakeSequenceCeiling(0), exactStorageMemorySettings(500))
	// each hash is its 8-byte key, a 1-byte field and n bytes: 109 for 100
	hash := func(key string, byteCount int) {
		if err := memory.HashSet(ctx, key, map[string][]byte{"f": bytes.Repeat([]byte("x"), byteCount)}); err != nil {
			t.Fatal(err)
		}
	}
	hash("{evsl_a}", 100)
	hash("{evsh_a}", 100)
	hash("{evsh_b}", 100)
	hash("{acl_n}e", 100)
	raiseStorageMemorySequence(t, memory, "{evsq_a}")
	// a read makes {evsh_a} the most recently used cache
	if _, found, err := memory.HashGet(ctx, "{evsh_a}", "f"); err != nil || !found {
		t.Fatalf("%v %v", found, err)
	}
	present := func(key string) bool {
		t.Helper()
		values, err := memory.HashGetAll(ctx, key)
		if err != nil {
			t.Fatal(err)
		}
		return 0 < len(values)
	}

	hash("{evsl_b}", 100)
	if present("{evsh_b}") || !present("{evsh_a}") || !present("{acl_n}e") || !present("{evsl_a}") || !present("{evsl_b}") {
		t.Fatal("the least recently used cache was not the one evicted")
	}
	hash("{evsl_c}", 300)
	if present("{acl_n}e") || present("{evsh_a}") || present("{evsl_a}") || !present("{evsl_b}") || !present("{evsl_c}") {
		t.Fatal("the caches did not go before the leases, or the newer leases went first")
	}
	if _, found, err := memory.Get(ctx, "{evsq_a}"); err != nil || !found {
		t.Fatalf("the push sequence was evicted: %v %v", found, err)
	}
	if stats := memory.Stats(); stats.EvictedKeyCount != 4 || 500 < stats.ByteCount {
		t.Fatalf("stats %+v", stats)
	}
}

// With only kept keys over the bound, a write that could grow the memory is refused as Redis refuses one past
// maxmemory, and a delete passes and makes room.
func TestStorageMemoryRefusesWritesPastItsBoundWithOnlyKeptKeys(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	memory := newTestStorageMemory(t, clock, sidecartest.NewFakeSequenceCeiling(0), exactStorageMemorySettings(100))
	// each sequence is an 8-byte key and a 19-digit value: four are 108 bytes
	for index := range 4 {
		raiseStorageMemorySequence(t, memory, fmt.Sprintf("{evsq_%d}", index))
	}
	if _, err := memory.RunScript(ctx, storageMemoryRaiseScript, []string{"{evsq_4}"}, []string{storageMemoryTestSequenceTtlMs}); !errors.Is(err, sidecar.ErrStorageMemoryFull) {
		t.Fatalf("a raise past the bound: %v", err)
	}
	if err := memory.Set(ctx, "{other}a", []byte("v"), 0); !errors.Is(err, sidecar.ErrStorageMemoryFull) {
		t.Fatalf("a write past the bound: %v", err)
	}
	for index := range 4 {
		if _, found, err := memory.Get(ctx, fmt.Sprintf("{evsq_%d}", index)); err != nil || !found {
			t.Fatalf("a push sequence went: %v %v", found, err)
		}
	}
	if err := memory.Delete(ctx, []string{"{evsq_0}"}); err != nil {
		t.Fatal(err)
	}
	raiseStorageMemorySequence(t, memory, "{evsq_4}")
	if stats := memory.Stats(); stats.RefusedCallCount != 2 || stats.EvictedKeyCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

// Every key, field, ttl, stream entry, group and pending delivery the memory counts it gives back when it goes, by a
// delete, an expiry, an acknowledgement or a trim.
func TestStorageMemoryByteCountReturnsToZero(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	memory := newTestStorageMemory(t, clock, sidecartest.NewFakeSequenceCeiling(0), nil)
	if err := memory.Set(ctx, "{a}s", []byte("value"), time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := memory.Increment(ctx, "{a}n", time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := memory.HashSet(ctx, "{a}h", map[string][]byte{"f": []byte("1"), "g": []byte("22")}); err != nil {
		t.Fatal(err)
	}
	if err := memory.HashExpire(ctx, "{a}h", []string{"f"}, time.Second); err != nil {
		t.Fatal(err)
	}
	// a field rewritten in place, its ttl cleared
	if err := memory.HashSet(ctx, "{a}h", map[string][]byte{"g": []byte("333")}); err != nil {
		t.Fatal(err)
	}
	if err := memory.StreamGroupCreate(ctx, "{a}x", "senders"); err != nil {
		t.Fatal(err)
	}
	entryIds := []string{}
	for index := range 3 {
		entryId, err := memory.StreamAdd(ctx, "{a}x", 0, map[string][]byte{"n": []byte(strconv.Itoa(index))})
		if err != nil {
			t.Fatal(err)
		}
		entryIds = append(entryIds, entryId)
	}
	if _, err := memory.StreamGroupRead(ctx, "{a}x", "senders", "sender-1", 10, 0); err != nil {
		t.Fatal(err)
	}
	if err := memory.StreamGroupAck(ctx, "{a}x", "senders", entryIds[:1]); err != nil {
		t.Fatal(err)
	}
	raiseStorageMemorySequence(t, memory, "{evsq_a}")
	if stats := memory.Stats(); stats.KeyCount != 5 || stats.ByteCount <= 0 {
		t.Fatalf("stats %+v", stats)
	}
	// the field's second passes: one field goes, its hash stays
	clock.Advance(2 * time.Second)
	if values, err := memory.HashGetAll(ctx, "{a}h"); err != nil || len(values) != 1 {
		t.Fatalf("%q %v", values, err)
	}
	// the string's minute passes
	clock.Advance(time.Minute)
	if err := memory.Delete(ctx, []string{"{a}s", "{a}n", "{a}h", "{a}x"}); err != nil {
		t.Fatal(err)
	}
	if err := memory.Delete(ctx, []string{"{evsq_a}"}); err != nil {
		t.Fatal(err)
	}
	if stats := memory.Stats(); stats.KeyCount != 0 || stats.ByteCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
}

// A held store's many ttls cost one timer on the clock, and each still expires on time, firing its event.
func TestStorageMemoryExpiresEveryTtlOnOneTimer(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	memory := newTestStorageMemory(t, clock, sidecartest.NewFakeSequenceCeiling(0), nil)
	events := make(chan sidecar.RedisKeyEvent, 512)
	remove, err := memory.AddKeyEventCallback("{t}*", func(event sidecar.RedisKeyEvent) {
		events <- event
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	before := len(clock.PendingTimers())
	const keyCount = 100
	for index := range keyCount {
		if err := memory.Set(ctx, fmt.Sprintf("{t}%d", index), []byte("v"), time.Duration(index+1)*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	if pending := len(clock.PendingTimers()); pending != before+1 {
		t.Fatalf("%d timers for %d ttls", pending-before, keyCount)
	}
	clock.Advance(keyCount * time.Second)
	if stats := memory.Stats(); stats.KeyCount != 0 {
		t.Fatalf("stats %+v", stats)
	}
	// each Set fired twice, its value and its ttl, and each expiry once
	guard := time.After(10 * time.Second)
	for count := 0; count < 3*keyCount; count += 1 {
		select {
		case <-events:
		case <-guard:
			t.Fatalf("%d events of %d", count, 3*keyCount)
		}
	}
}

// §22.4's rule at run time: a call's keys share one hash tag or it is refused, as a cluster refuses keys on two slots.
func TestStorageMemoryRefusesCrossSlot(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	memory := newTestStorageMemory(t, clock, sidecartest.NewFakeSequenceCeiling(0), nil)
	if _, err := memory.GetMany(ctx, []string{"{a}1", "{b}2"}); !errors.Is(err, sidecar.ErrRedisCrossSlot) {
		t.Fatalf("a cross-slot read: %v", err)
	}
	if err := memory.Delete(ctx, []string{"{a}1", "a"}); !errors.Is(err, sidecar.ErrRedisCrossSlot) {
		t.Fatalf("an untagged key beside a tagged one: %v", err)
	}
	if _, err := memory.RunScript(ctx, storageMemoryStrayScript, []string{"{a}1", "{b}2"}, nil); !errors.Is(err, sidecar.ErrRedisCrossSlot) {
		t.Fatalf("a cross-slot script: %v", err)
	}
	if _, err := memory.GetMany(ctx, []string{"{a}1", "{a}2"}); err != nil {
		t.Fatalf("one tag: %v", err)
	}
}

// A script reaches only what its KEYS name, a script with no twin fails, and evs's raise is the memory's own.
func TestStorageMemoryScriptsKeepTheirRules(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	memory := newTestStorageMemory(t, clock, sidecartest.NewFakeSequenceCeiling(0), nil)
	if err := memory.RegisterScript(storageMemoryStrayScript.Name, func(call *sidecar.RedisTwinCall) (*sidecar.RedisReply, error) {
		value, _, err := call.Get(call.Keys[0] + "-other")
		return sidecar.RedisBulkReply(value), err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := memory.RunScript(ctx, storageMemoryStrayScript, []string{"{a}1"}, nil); !errors.Is(err, sidecar.ErrRedisKeyNotDeclared) {
		t.Fatalf("a stray key: %v", err)
	}
	if stats := memory.Stats(); stats.UndeclaredKeyCount != 1 {
		t.Fatalf("stats %+v", stats)
	}
	if _, err := memory.RunScript(ctx, storageMemoryUnknownScript, []string{"{a}1"}, nil); !errors.Is(err, sidecar.ErrRedisNoTwin) {
		t.Fatalf("a script with no twin: %v", err)
	}
	noop := func(call *sidecar.RedisTwinCall) (*sidecar.RedisReply, error) {
		return sidecar.RedisNilReply(), nil
	}
	if err := memory.RegisterScript(storageMemoryStrayScript.Name, noop); err == nil {
		t.Fatal("a second twin for one script")
	}
	if err := memory.RegisterScript(sidecar.EvsPushSequenceRaiseScriptName, noop); err == nil {
		t.Fatal("a twin in place of the memory's own raise")
	}
	if _, err := memory.RunScript(ctx, storageMemoryRaiseScript, []string{"{evsq_a}"}, []string{"0"}); err == nil {
		t.Fatal("a raise with a ttl that would delete its value")
	}
}

// A subscriber that falls KeyEventQueueCount behind drops what it held and tells its callback Resync.
func TestStorageMemoryKeyEventsResyncWhenTheSubscriberFallsBehind(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	settings := sidecar.DefaultStorageMemorySettings()
	settings.KeyEventQueueCount = 2
	memory := newTestStorageMemory(t, clock, sidecartest.NewFakeSequenceCeiling(0), settings)
	entered := make(chan struct{})
	release := make(chan struct{})
	events := make(chan sidecar.RedisKeyEvent, 16)
	first := true
	remove, err := memory.AddKeyEventCallback("{e}*", func(event sidecar.RedisKeyEvent) {
		if first {
			first = false
			close(entered)
			<-release
		}
		events <- event
	})
	if err != nil {
		t.Fatal(err)
	}
	defer remove()
	if err := memory.Set(ctx, "{e}0", []byte("v"), 0); err != nil {
		t.Fatal(err)
	}
	guard := time.After(10 * time.Second)
	select {
	case <-entered:
	case <-guard:
		t.Fatal("the first event never came")
	}
	// the callback holds the subscriber: two queue, and the third and fourth overflow it
	for index := 1; index <= 4; index += 1 {
		if err := memory.Set(ctx, fmt.Sprintf("{e}%d", index), []byte("v"), 0); err != nil {
			t.Fatal(err)
		}
	}
	close(release)
	want := []sidecar.RedisKeyEvent{{Key: "{e}0"}, {Resync: true}, {Key: "{e}4"}}
	for _, wantEvent := range want {
		select {
		case event := <-events:
			if event != wantEvent {
				t.Fatalf("event %+v, want %+v", event, wantEvent)
			}
		case <-guard:
			t.Fatalf("no event, want %+v", wantEvent)
		}
	}
}

// Close ends a blocked group read and refuses every later call.
func TestStorageMemoryCloseEndsItsCalls(t *testing.T) {
	ctx := t.Context()
	clock := sidecartest.NewFakeClock(time.Unix(1793836800, 0))
	memory, err := sidecar.NewStorageMemory(ctx, clock, sidecartest.NewFakeSequenceCeiling(0), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := memory.StreamGroupCreate(ctx, "{w}q", "senders"); err != nil {
		t.Fatal(err)
	}
	timerCount := len(clock.PendingTimers())
	done := make(chan error, 1)
	go func() {
		_, err := memory.StreamGroupRead(context.Background(), "{w}q", "senders", "sender-1", 1, time.Hour)
		done <- err
	}()
	// the read has set its block's timer, so it waits
	if err := clock.AwaitTimers(ctx, timerCount+1); err != nil {
		t.Fatal(err)
	}
	memory.Close()
	select {
	case err := <-done:
		if !errors.Is(err, sidecar.ErrStorageMemoryClosed) {
			t.Fatalf("a blocked read at Close: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("a blocked read outlived Close")
	}
	if err := memory.Set(ctx, "{w}a", []byte("v"), 0); !errors.Is(err, sidecar.ErrStorageMemoryClosed) {
		t.Fatalf("a call after Close: %v", err)
	}
}
