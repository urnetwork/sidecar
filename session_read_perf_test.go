//go:build !ios_extension && !sidecar_http && !js

// What it costs to show a run's session, by its length (DESIGN-COMPUTE §24.6, §24.7): a synthetic run journaled through the
// session journal into sidecartest's streams, read on another device of the member that has synced the vault. The long
// lengths are asked for by name, since their fixture takes minutes:
//
//	SESSION_PERF_ENTRIES=100,5000,50000 go test -run TestSessionReadPerf -v -timeout 60m .

package sidecar_test

import (
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// The lengths to measure: SESSION_PERF_ENTRIES, or 100 alone.
func testSessionPerfEntryCounts(t *testing.T) []int {
	t.Helper()
	text := os.Getenv("SESSION_PERF_ENTRIES")
	if text == "" {
		return []int{100}
	}
	counts := []int{}
	for _, part := range strings.Split(text, ",") {
		count, err := strconv.Atoi(part)
		if err != nil {
			t.Fatal(err)
		}
		counts = append(counts, count)
	}
	return counts
}

// A run of entryCount entries, a prompt and its answer by turns, pushed as it grows.
func testSessionPerfRun(t *testing.T, world *testSessionJournalWorld, entryCount int) *sidecar.SessionRun {
	t.Helper()
	run := testSessionRun()
	world.world.runs.StartRun(run.RunId)
	parent := ""
	nodes := []*sidecar.SessionNode{}
	flush := func() {
		if len(nodes) == 0 {
			return
		}
		world.journalNodes(run, nodes...)
		nodes = nil
		if err := world.record.Flush(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	for i := range entryCount {
		key := fmt.Sprintf("%08x", i+1)
		role, text := "user", fmt.Sprintf("prompt %d of the synthetic session", i)
		if i%2 == 1 {
			role, text = "assistant", fmt.Sprintf("answer %d: %s", i, strings.Repeat("some words of text ", 40))
		}
		nodes = append(nodes, testSessionMessage(key, parent, role, text))
		parent = key
		if len(nodes) == 100 {
			flush()
		}
	}
	flush()
	return run
}

// The heap in use after a collection.
func testSessionPerfHeap() uint64 {
	runtime.GC()
	runtime.GC()
	stats := runtime.MemStats{}
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

// Showing a run by opening it whole: the bodies read before the first line, the time, and what stays in memory after the
// view itself is let go.
func TestSessionReadPerfOpenWhole(t *testing.T) {
	for _, entryCount := range testSessionPerfEntryCounts(t) {
		world := newTestSessionJournalWorld(t, nil, nil)
		started := time.Now()
		run := testSessionPerfRun(t, world, entryCount)
		t.Logf("entries=%d: fixture %v", entryCount, time.Since(started).Round(time.Millisecond))

		device := world.world.device(true)
		streams := &testSessionCountingStreams{RecordStreams: device.tap.RecordStreams}
		device.tap.RecordStreams = streams
		record := device.open()
		started = time.Now()
		if err := record.Reader().Sync(t.Context(), world.world.vaultId); err != nil {
			t.Fatal(err)
		}
		synced := time.Since(started)
		before := testSessionPerfHeap()
		started = time.Now()
		view, err := record.SessionReader().Open(t.Context(), world.world.vaultId, run.RunId)
		if err != nil {
			t.Fatal(err)
		}
		opened := time.Since(started)
		if len(view.Nodes) != entryCount {
			t.Fatalf("%d nodes of %d", len(view.Nodes), entryCount)
		}
		withView := testSessionPerfHeap()
		runtime.KeepAlive(view)
		view = nil
		after := testSessionPerfHeap()
		t.Logf("entries=%d: header sync %v, open %v, body reads %d, held with the view %d KiB, held after it %d KiB", entryCount,
			synced.Round(time.Microsecond), opened.Round(time.Microsecond), streams.reads(),
			(withView-min(before, withView))/1024, (after-min(before, after))/1024)
		runtime.KeepAlive(record)
	}
}
