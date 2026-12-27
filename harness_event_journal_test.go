//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"bytes"
	"math"
	"testing"
)

// Count and byte eviction both release the dropped payload and retain the suffix in order.
func TestHarnessEventJournalEvictionReleasesPayload(t *testing.T) {
	for _, limits := range []struct {
		name       string
		eventCount int
		byteCount  int64
	}{
		{name: "count", eventCount: 2, byteCount: 64},
		{name: "bytes", eventCount: 3, byteCount: 9},
	} {
		backing := make([]harnessEventJournalEntry, 3)
		journal := &harnessEventJournal{events: backing[:0]}
		for index, encoded := range []string{`"a"`, `"bb"`, `"ccc"`} {
			if !journal.add(uint64(index+1), []byte(encoded), limits.eventCount, limits.byteCount) {
				t.Fatalf("%s: refused event %d", limits.name, index+1)
			}
		}
		if backing[0].json != nil || journal.byteCount != 9 {
			t.Errorf("%s: eviction kept a payload reference or incorrect byte count (%d)", limits.name, journal.byteCount)
		}
		if journal.add(3, []byte(`"duplicate"`), limits.eventCount, limits.byteCount) {
			t.Errorf("%s: accepted a repeated sequence", limits.name)
		}
		events, next, gap := journal.read(0, 3, 64)
		if len(events) != 2 || string(events[0]) != `"bb"` || string(events[1]) != `"ccc"` || next != 3 || !gap {
			t.Errorf("%s: replay from zero: %s, next %d, gap %t", limits.name, events, next, gap)
		}
		events, next, gap = journal.read(1, 2, 1)
		if len(events) != 1 || string(events[0]) != `"bb"` || next != 2 || gap {
			t.Errorf("%s: bounded page: %s, next %d, gap %t", limits.name, events, next, gap)
		}
	}
}

// The daemon's view sees the last event at the end of the sequence range and an empty page at that cursor.
func TestHarnessViewLogJournalCursorDoesNotWrap(t *testing.T) {
	view := newHarnessViewLog(DefaultHarnessSettings())
	agentId := NewId()
	event := &HarnessEvent{Type: HarnessEventAgentStart, Agent: agentId.String(), Seq: math.MaxUint64}
	view.add(agentId, event)
	read := view.read(agentId, math.MaxUint64-1, 1, 1024)
	if len(read.events) != 1 || read.next != math.MaxUint64 || read.gap || !read.known {
		t.Fatalf("reading the last event: %+v", read)
	}
	read = view.read(agentId, math.MaxUint64, 1, 1024)
	if len(read.events) != 0 || read.next != math.MaxUint64 || read.gap || !read.known {
		t.Fatalf("reading after the last event: %+v", read)
	}

	settings := DefaultHarnessSettings()
	settings.DaemonViewEventCount = 0
	view = newHarnessViewLog(settings)
	// as the daemon's does, which tells a view what became of an agent that closed
	view.keepAll()
	view.add(agentId, event)
	view.close(agentId)
	read = view.read(agentId, math.MaxUint64-1, 1, 1024)
	if len(read.events) != 0 || !read.gap || read.resumeAfter != math.MaxUint64 || !read.resumeClosed {
		t.Fatalf("reading a closed view after eviction: %+v", read)
	}

	// a log that nobody reads lets go of an agent as it closes
	view = newHarnessViewLog(settings)
	view.add(agentId, event)
	view.close(agentId)
	if read = view.read(agentId, math.MaxUint64-1, 1, 1024); len(read.events) != 0 || read.known {
		t.Fatalf("reading an agent that closed with nobody reading: %+v", read)
	}
}

// Large-event stubs still advance the local view, which replays their exact bytes.
func TestHarnessViewLogJournalReplaysOversizeStub(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.DaemonViewEventMaxByteCount = 1
	view := newHarnessViewLog(settings)
	agentId := NewId()
	event := &HarnessEvent{Type: HarnessEventAgentStart, Agent: agentId.String(), Seq: 1}
	encoded, err := event.Json()
	if err != nil {
		t.Fatal(err)
	}
	view.add(agentId, event)
	read := view.read(agentId, 0, 1, 1024)
	if len(read.events) != 1 || !bytes.Equal(read.events[0], harnessViewStub(event, len(encoded))) ||
		read.next != 1 || read.gap || !read.known {
		t.Fatalf("reading the stub: %+v", read)
	}
}
