//go:build !js && !ios && !android && !sdk_mobile_bind

// An attached run's private counts in its coverage (DESIGN-COMPUTE §37.22).

package mcp

import (
	"bytes"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/sidecartest"
)

// See ingestPrivateNetwork.
func (self *fakeMcpNetwork) RunPrivateCounts(runId sidecar.Id) *sidecar.RunPrivateCounts {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.privateCounts[runId]
}

// See ingestPrivateNetwork.
func (self *fakeMcpNetwork) WatchPrivateCounts(answered func(runIds []sidecar.Id)) (func(), func()) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.answeredWatches == nil {
		self.answeredWatches = map[int]func([]sidecar.Id){}
	}
	id := len(self.answeredWatches)
	self.answeredWatches[id] = answered
	return func() {}, func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.answeredWatches[id] = nil
	}
}

// The person decides a value of runIds, whose counts are then those given.
func (self *fakeMcpNetwork) answer(counts *sidecar.RunPrivateCounts, runIds ...sidecar.Id) {
	watches := func() []func([]sidecar.Id) {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		if self.privateCounts == nil {
			self.privateCounts = map[sidecar.Id]*sidecar.RunPrivateCounts{}
		}
		for _, runId := range runIds {
			self.privateCounts[runId] = counts
		}
		watches := []func([]sidecar.Id){}
		for _, watch := range self.answeredWatches {
			if watch != nil {
				watches = append(watches, watch)
			}
		}
		return watches
	}()
	for _, watch := range watches {
		watch(runIds)
	}
}

// Two sessions of a harness: the ended one's coverage counts what it met, and again once the person decides it, with
// nothing else of its end repeated; the live one counts the answer when it ends. A closed ingest seals nothing more.
func TestIngestCoverageCountsAnswers(t *testing.T) {
	env := newIngestTestEnv(t)
	harness := env.harnessIn(sidecartest.FakeHarnessClaudeCode)
	for _, sessionId := range []string{"s1", "s2"} {
		if err := harness.SessionStart(sessionId, "startup"); err != nil {
			t.Fatal(err)
		}
	}
	ended := env.runOf(sidecartest.FakeHarnessClaudeCode, "s1")
	live := env.runOf(sidecartest.FakeHarnessClaudeCode, "s2")
	counts := func(kept uint64) *sidecar.RunPrivateCounts {
		return &sidecar.RunPrivateCounts{Values: []sidecar.RunValueCount{{Kind: "github-pat", Found: 1, Asked: 1, Kept: kept}}}
	}
	coverages := func(runId sidecar.Id) []*protocol.Coverage {
		bodies := []*protocol.Coverage{}
		for _, draft := range env.writer.of(sidecar.RecordKindCoverage) {
			if body := draft.Body.(*protocol.Coverage); bytes.Equal(body.RunId, runId[:]) {
				bodies = append(bodies, body)
			}
		}
		return bodies
	}
	env.network.answer(counts(0), ended, live)
	if err := harness.SessionEnd("s1", "exit"); err != nil {
		t.Fatal(err)
	}
	if held := coverages(ended); len(held) != 1 || !proto.Equal(held[0].GetPrivate(), counts(0).Coverage()) {
		t.Fatalf("the ended run's coverage: %v", held)
	}
	env.network.answer(counts(1), ended, live)
	held := coverages(ended)
	if len(held) != 2 || !proto.Equal(held[1].GetPrivate(), counts(1).Coverage()) || held[1].FirstSeq != held[0].FirstSeq || held[1].Harness != held[0].Harness {
		t.Fatalf("the ended run's coverage after the answer: %v", held)
	}
	if held := coverages(live); len(held) != 0 {
		t.Fatalf("a run at work was covered: %v", held)
	}
	if err := harness.SessionEnd("s2", "exit"); err != nil {
		t.Fatal(err)
	}
	if held := coverages(live); len(held) != 1 || !proto.Equal(held[0].GetPrivate(), counts(1).Coverage()) {
		t.Fatalf("the live run's coverage: %v", held)
	}
	env.ingest.Close(t.Context())
	env.network.answer(counts(0), ended)
	if held := coverages(ended); len(held) != 2 {
		t.Fatalf("a closed ingest sealed %d coverage entries", len(held))
	}
}

// An answer the person gives while the ended run's file does not open is counted once it does: the coverage keeps no
// count of a value as still unanswered.
func TestAnswerWaitsForAnEndedRunsFile(t *testing.T) {
	env := newIngestTestEnv(t)
	harness, runId := env.startedSession("s1")
	counts := func(kept uint64) *sidecar.RunPrivateCounts {
		return &sidecar.RunPrivateCounts{Values: []sidecar.RunValueCount{{Kind: "github-pat", Found: 1, Asked: 1, Kept: kept}}}
	}
	env.network.answer(counts(0), runId)
	if err := harness.SessionEnd("s1", "exit"); err != nil {
		t.Fatal(err)
	}
	env.coverage()
	runs := env.network.runs
	env.network.runs = nil
	env.network.answer(counts(1), runId)
	idle := sidecar.DefaultSidecarSettings().Record.CoverageIdleTimeout
	env.clock.Advance(idle + time.Second)
	env.coverage()
	env.network.runs = runs
	env.clock.Advance(idle + time.Second)
	coverages := env.writer.of(sidecar.RecordKindCoverage)
	if len(coverages) != 2 {
		t.Fatalf("%d coverages after the file opened", len(coverages))
	}
	if held := coverages[1].Body.(*protocol.Coverage); !proto.Equal(held.GetPrivate(), counts(1).Coverage()) {
		t.Errorf("the later coverage's counts: %v", held.GetPrivate())
	}
	env.clock.Advance(3 * idle)
	if coverages := env.writer.of(sidecar.RecordKindCoverage); len(coverages) != 2 {
		t.Errorf("one answer sealed %d more coverages", len(coverages)-1)
	}
}
