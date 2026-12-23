//go:build !ios_extension && !sidecar_http && !js

// The one limit every agent's kept events share (DESIGN-COMPUTE §53.7): the oldest of any agent goes first, and a view
// that had not read it is told of the gap.

package sidecar

import (
	"strings"
	"sync"
	"testing"
)

// The bytes the log counts, and those its rings hold.
func harnessViewBytes(view *harnessViewLog) (counted int64, held int64) {
	view.stateLock.Lock()
	defer view.stateLock.Unlock()
	for _, ring := range view.agentRings {
		for _, event := range ring.journal.events {
			held += int64(len(event.json))
		}
	}
	return view.byteCount, held
}

// Adds an event of byteCount bytes or so.
func harnessViewAdd(view *harnessViewLog, agentId Id, seq uint64, byteCount int) {
	event := NewHarnessMessageUpdateEvent(nil, &HarnessAssistantMessageEvent{Type: "text_delta", Delta: strings.Repeat("a", byteCount)})
	event.Agent, event.Seq = agentId.String(), seq
	view.add(agentId, event)
}

// Three agents' events, one of them closed, drop oldest first across all three.
func TestHarnessViewLogSharesOneLimit(t *testing.T) {
	settings := DefaultHarnessSettings()
	view := newHarnessViewLog(settings)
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
