//go:build !ios_extension && !sidecar_http && !js

// The one limit every agent's kept events share (DESIGN-COMPUTE §53.7): the oldest of any agent goes first, and a view
// that had not read it is told of the gap.

package sidecar

import (
	"encoding/json"
	"math/rand"
	"strings"
	"sync"
	"testing"
)

// The bytes the log counts, and those its rings hold.
func harnessViewBytes(view *harnessViewLog) (counted int64, held int64) {
	view.stateLock.Lock()
	defer view.stateLock.Unlock()
	for _, ring := range view.agentRings {
		for i := range ring.journal.events {
			held += ring.journal.events[i].byteCount()
		}
	}
	return view.byteCount, held
}

// A stamped event of byteCount bytes or so, which joins no other.
func harnessViewEvent(agentId Id, seq uint64, byteCount int) *HarnessEvent {
	args, _ := json.Marshal(map[string]string{"text": strings.Repeat("a", byteCount)})
	event := NewHarnessToolExecutionStartEvent("call", "read", args)
	event.Agent, event.Seq = agentId.String(), seq
	return event
}

// Adds an event of byteCount bytes or so.
func harnessViewAdd(view *harnessViewLog, agentId Id, seq uint64, byteCount int) {
	view.add(agentId, harnessViewEvent(agentId, seq, byteCount))
}

// Three agents' events, one of them closed, drop oldest first across all three.
func TestHarnessViewLogSharesOneLimit(t *testing.T) {
	settings := DefaultHarnessSettings()
	view := newHarnessViewLog(settings)
	view.keepAll()
	agentIds := []Id{NewId(), NewId(), NewId()}
	for seq := uint64(1); seq <= 10; seq += 1 {
		for _, agentId := range agentIds {
			harnessViewAdd(view, agentId, seq, 1000)
		}
	}
	counted, held := harnessViewBytes(view)
	if counted != held {
		t.Fatalf("%d bytes counted of %d held", counted, held)
	}
	view.close(agentIds[0])
	// room for all but the 6 oldest events, so one more drops 7
	each := held / 30
	settings.DaemonViewTotalByteCount = held - 6*each + each/10
	harnessViewAdd(view, agentIds[2], 11, 1000)
	if counted, held = harnessViewBytes(view); settings.DaemonViewTotalByteCount < held || counted != held {
		t.Fatalf("%d bytes held of %d", held, settings.DaemonViewTotalByteCount)
	}
	for i, first := range []uint64{4, 3, 3} {
		read := view.read(agentIds[i], 0, 100, 1<<20)
		if !read.gap || len(read.events) == 0 {
			t.Fatalf("agent %d's reader was told of no gap over %d events", i, len(read.events))
		}
		if read := view.read(agentIds[i], first-1, 100, 1<<20); read.gap {
			t.Errorf("agent %d no longer holds its event %d", i, first)
		}
		if read := view.read(agentIds[i], first-2, 100, 1<<20); !read.gap {
			t.Errorf("agent %d still holds its event %d", i, first-1)
		}
	}
	// a closed agent's events no longer count once its ring goes
	settings.DaemonViewClosedAgentCount = 0
	view.close(agentIds[1])
	if counted, held = harnessViewBytes(view); counted != held || view.read(agentIds[1], 0, 1, 1).known {
		t.Fatalf("%d bytes counted of %d held after two agents went", counted, held)
	}
	settings.DaemonViewTotalByteCount = -1
	harnessViewAdd(view, agentIds[2], 12, 1000)
	if counted, held = harnessViewBytes(view); counted != 0 || held != 0 {
		t.Fatalf("a limit of none keeps %d bytes", held)
	}
}

// 200 agents stream at once and never hold more than the one limit.
func TestHarnessViewLogLimitHoldsForManyAgents(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.DaemonViewTotalByteCount = 256 * 1024
	view := newHarnessViewLog(settings)
	view.keepAll()
	group := sync.WaitGroup{}
	for range 200 {
		agentId := NewId()
		group.Go(func() {
			for seq := uint64(1); seq <= 40; seq += 1 {
				harnessViewAdd(view, agentId, seq, 400)
				if counted, held := harnessViewBytes(view); settings.DaemonViewTotalByteCount < held || counted != held {
					t.Errorf("%d bytes held and %d counted, of %d", held, counted, settings.DaemonViewTotalByteCount)
					return
				}
			}
		})
	}
	group.Wait()
}

// Joined deltas count what they hold, and while one agent writes a long answer, the events of the others that came before
// its newest words go first.
func TestHarnessViewLogCountsJoinedText(t *testing.T) {
	settings := DefaultHarnessSettings()
	settings.EventDeltaRunByteCount = 1 << 20
	view := newHarnessViewLog(settings)
	view.keepAll()
	writer, other := NewId(), NewId()
	delta := func(seq uint64) {
		event := harnessTestDelta(0, strings.Repeat("a", 100))
		event.Agent, event.Seq = writer.String(), seq
		view.add(writer, event)
	}
	delta(1)
	harnessViewAdd(view, other, 1, 1000)
	delta(2)
	counted, held := harnessViewBytes(view)
	if counted != held || held < 1200 {
		t.Fatalf("%d bytes counted of %d held", counted, held)
	}
	settings.DaemonViewTotalByteCount = held
	delta(3)
	if read := view.read(other, 0, 10, 1<<20); !read.gap || len(read.events) != 0 {
		t.Fatalf("the other agent's older event: gap %t, %d events", read.gap, len(read.events))
	}
	read := view.read(writer, 0, 10, 1<<20)
	if read.gap || len(read.events) != 1 {
		t.Fatalf("the answer's text: gap %t, %d events", read.gap, len(read.events))
	}
	if nested := harnessTestEventOf(t, read.events[0]).AssistantMessageEvent(); nested == nil || len(nested.Delta) != 300 {
		t.Fatalf("the answer's text: %+v", nested)
	}
	if counted, held = harnessViewBytes(view); counted != held {
		t.Fatalf("%d bytes counted of %d held", counted, held)
	}
}

// Over any order of events, joined text, turns, threads and closes, the count is what the rings hold, the limit holds, and
// what goes is always the oldest entry kept.
func TestHarnessViewLogDropsTheOldestOfAll(t *testing.T) {
	for seed := range int64(20) {
		random := rand.New(rand.NewSource(seed))
		settings := DefaultHarnessSettings()
		settings.DaemonViewTotalByteCount, settings.DaemonViewClosedAgentCount = 20_000, 2
		settings.EventDeltaRunByteCount, settings.DaemonViewEventByteCount, settings.ViewEventByteCount = 500, 6_000, 6_000
		view := newHarnessViewLog(settings)
		agentIds, seqs, threads := []Id{}, []uint64{}, []int{}
		for range 12 {
			agentIds, seqs, threads = append(agentIds, NewId()), append(seqs, 0), append(threads, 0)
		}
		for step := range 1500 {
			at := random.Intn(len(agentIds))
			agentId := agentIds[at]
			before := harnessViewOrders(view)
			switch choice := random.Intn(100); {
			case choice < 60:
				seqs[at] += 1
				event := harnessTestDelta(0, strings.Repeat("a", 1+random.Intn(200)))
				event.Agent, event.Seq = agentId.String(), seqs[at]
				view.add(agentId, event)
			case choice < 85:
				seqs[at] += 1
				harnessViewAdd(view, agentId, seqs[at], random.Intn(1500))
			case choice < 90:
				seqs[at] += 1
				event := harnessTestTurnStart("node")
				event.Agent, event.Seq = agentId.String(), seqs[at]
				view.add(agentId, event)
			case choice < 93:
				view.openThread(agentId, seqs[at])
				threads[at] += 1
			case choice < 96:
				if 0 < threads[at] {
					view.closeThread(agentId)
					threads[at] -= 1
				}
			case choice < 98:
				view.close(agentId)
				agentIds[at], seqs[at], threads[at] = NewId(), 0, 0
			default:
				if 700 < step {
					view.keepAll()
				}
			}
			if counted, held := harnessViewBytes(view); counted != held || settings.DaemonViewTotalByteCount < held {
				t.Fatalf("seed %d, step %d: %d bytes counted of %d held, of %d", seed, step, counted, held, settings.DaemonViewTotalByteCount)
			}
			harnessViewCheckOldest(t, view, before, agentId)
		}
	}
}

// Every kept entry's order, by its agent.
func harnessViewOrders(view *harnessViewLog) map[Id][]uint64 {
	view.stateLock.Lock()
	defer view.stateLock.Unlock()
	orders := map[Id][]uint64{}
	for agentId, ring := range view.agentRings {
		for i := range ring.journal.events {
			orders[agentId] = append(orders[agentId], ring.journal.events[i].order)
		}
	}
	return orders
}

// Holds the heap to a scan of every ring, and what the agents beside the step's own lost to the oldest of all.
func harnessViewCheckOldest(t *testing.T, view *harnessViewLog, before map[Id][]uint64, stepAgentId Id) {
	t.Helper()
	after := harnessViewOrders(view)
	view.stateLock.Lock()
	defer view.stateLock.Unlock()
	oldest, count := uint64(0), 0
	for _, orders := range after {
		count += 1
		if oldest == 0 || orders[0] < oldest {
			oldest = orders[0]
		}
	}
	if len(view.oldestRings) != count || 0 < count && view.oldestRings[0].oldestOrder != oldest {
		t.Fatalf("%d rings in the heap of %d that keep an entry", len(view.oldestRings), count)
	}
	for agentId, orders := range before {
		if agentId == stepAgentId || view.agentRings[agentId] == nil {
			// its own bounds, its turn or the close dropped these
			continue
		}
		dropped := orders[:len(orders)-len(after[agentId])]
		if len(dropped) != 0 && 0 < count && oldest < dropped[len(dropped)-1] {
			t.Fatalf("an entry of order %d went before one of %d", dropped[len(dropped)-1], oldest)
		}
	}
}
