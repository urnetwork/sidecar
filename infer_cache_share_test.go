//go:build !ios_extension && !sidecar_http

package sidecar

// Each model's cached share on this device (DESIGN-SECOND-PASS.md entry 25 §50.13; CACHE-4's "Settings shows this
// device's over 30 days"): the router counts each call's usage by model and UTC day in the network's sealed store, and
// a model's share over the window is its reads over its input.

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Calls counted by model, their h the one definition; a day counts its bound of models; a new day counts again; days
// past the window drop; a second book over the same store reads the same; a file that does not read is reported, and
// the next count starts it again; without a store nothing is counted.
func TestCacheShareCountsEachModelOverItsWindow(t *testing.T) {
	instance, _, _ := enrolledInstance(t)
	store := storeOf(t, instance, testNetworkId, inferCacheShareClass)
	clock := newHarnessTestClock()
	settings := &InferCacheShareSettings{WindowDayCount: 3, ModelMaxCount: 2, FileMaxByteCount: 1024 * 1024}
	book := newInferCacheShareBook(settings, clock, func() (SidecarStore, error) { return store, nil }, nil)
	call := func(provider string, model string) *InferCall {
		return &InferCall{Entry: testInferRemoteEntry(provider, model, ComputeLabelNone, InferEffortHigh)}
	}
	engy, chutes, saygm := call("engy", "glm-5.2"), call("chutes", "kimi-3"), call("saygm", "qwen-4")
	shares := func() map[string]InferCacheShare {
		t.Helper()
		listed, err := book.shares()
		if err != nil {
			t.Fatal(err)
		}
		byModel := map[string]InferCacheShare{}
		for i, share := range listed {
			if 0 < i && share.Model <= listed[i-1].Model {
				t.Fatalf("the shares are not by model name: %v", listed)
			}
			byModel[share.Model] = *share
		}
		return byModel
	}

	if got := shares(); len(got) != 0 {
		t.Fatalf("an empty book: %v", got)
	}
	book.count(engy, &InferUsage{InputTokens: 1000, CachedTokens: 900, CacheWriteTokens: 50, OutputTokens: 5})
	book.count(engy, &InferUsage{InputTokens: 3000, CachedTokens: 1500})
	book.count(chutes, &InferUsage{InputTokens: 200})
	// a third model past the day's bound of two, a call with no usage and one with no entry count nothing
	book.count(saygm, &InferUsage{InputTokens: 7})
	book.count(engy, nil)
	book.count(&InferCall{}, &InferUsage{InputTokens: 7})
	got := shares()
	if len(got) != 2 || got["engy-glm-5.2"] != (InferCacheShare{Model: "engy-glm-5.2", Calls: 2, InputTokens: 4000, CachedTokens: 2400, CacheWriteTokens: 50}) ||
		got["chutes-kimi-3"] != (InferCacheShare{Model: "chutes-kimi-3", Calls: 1, InputTokens: 200}) {
		t.Fatalf("the first day: %+v", got)
	}
	if share := got["engy-glm-5.2"]; share.HitRate() != 0.6 {
		t.Fatalf("engy's h over two calls: %v, not reads over input", share.HitRate())
	}

	// the next day counts its own models, and the share sums both days
	clock.Advance(24 * time.Hour)
	book.count(saygm, &InferUsage{InputTokens: 100, CachedTokens: 25})
	book.count(engy, &InferUsage{InputTokens: 1000, CachedTokens: 1000})
	got = shares()
	if len(got) != 3 || got["saygm-qwen-4"].InputTokens != 100 || got["engy-glm-5.2"].InputTokens != 5000 ||
		got["engy-glm-5.2"].CachedTokens != 3400 || got["engy-glm-5.2"].Calls != 3 {
		t.Fatalf("the second day: %+v", got)
	}

	// three days on, the first day has left the window
	clock.Advance(2 * 24 * time.Hour)
	got = shares()
	if len(got) != 2 || got["engy-glm-5.2"].InputTokens != 1000 || got["chutes-kimi-3"].Calls != 0 {
		t.Fatalf("the window: %+v", got)
	}
	// and a count rewrites the file without it
	book.count(chutes, &InferUsage{InputTokens: 10})
	again := newInferCacheShareBook(settings, clock, func() (SidecarStore, error) { return store, nil }, nil)
	listed, err := again.shares()
	if err != nil || len(listed) != 3 || listed[0].Model != "chutes-kimi-3" || listed[0].InputTokens != 10 {
		t.Fatalf("a second book over the store: %+v, %v", listed, err)
	}

	// a file that does not read is the reader's error, and the next count starts it again
	writer, err := store.Create(inferCacheShareFileName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Write([]byte(`{"version":9}`)); err != nil {
		t.Fatal(err)
	}
	if err := writer.Commit(); err != nil {
		t.Fatal(err)
	}
	writer.Close()
	if _, err := book.shares(); !errors.Is(err, errInferCacheShareFile) {
		t.Fatalf("an unreadable file read: %v", err)
	}
	book.count(engy, &InferUsage{InputTokens: 4, CachedTokens: 1})
	if got := shares(); len(got) != 1 || got["engy-glm-5.2"].InputTokens != 4 {
		t.Fatalf("after a fresh start: %+v", got)
	}

	// before the Sidecar enrolls there is no store: nothing is counted, and the reader says why
	unenrolled := newInferCacheShareBook(nil, clock, func() (SidecarStore, error) { return nil, errors.New("not enrolled") }, nil)
	unenrolled.count(engy, &InferUsage{InputTokens: 1})
	if _, err := unenrolled.shares(); err == nil {
		t.Fatal("a book with no store read")
	}
}

// The router hands each dispatched call's usage to its counter before the reader sees it, a local call's and a remote
// one's alike.
func TestInferRouterCountsEachCallsUsage(t *testing.T) {
	world := newTestInferRouterWorld(t, nil)
	counted := map[string]uint64{}
	world.router.usage = func(call *InferCall, usage *InferUsage) {
		counted[inferCacheShareModel(call)] += usage.InputTokens
	}
	for _, model := range []string{"engy-glm-5.2-high", "chutes-qwen3.8-27b-tee-high"} {
		events, err := world.router.Infer(context.Background(), &InferRequest{Model: model,
			Messages: []*InferMessage{{Role: InferRoleUser, Parts: []*InferPart{{Kind: InferPartText, Text: "hi"}}}}})
		if err != nil {
			t.Fatal(err)
		}
		testInferDrain(t, events)
	}
	if counted["engy-glm-5.2"] != 3 || counted["chutes-qwen3.8-27b-tee"] != 3 || len(counted) != 2 {
		t.Fatalf("counted %v", counted)
	}
}
