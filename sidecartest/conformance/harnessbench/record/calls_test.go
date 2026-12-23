//go:build !ios_extension && !sidecar_http

package record

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest/conformance/harnessbench"
)

// One run's calls journaled as the harness writes them, one after the other down one branch.
type testCallsRun struct {
	world *checkpointWorld
	first *sidecar.RecordEntryRef
	last  *sidecar.SessionJournaled
}

func (self *testCallsRun) add(message *sidecar.HarnessPiMessage) {
	parent := ""
	if self.last != nil {
		parent = self.last.Key
	}
	self.last = self.world.message(parent, message, 0)
	if self.first == nil {
		self.first = self.last.Entry
	}
}

// A call of one tool and its result, marked as the harness marks a refusal or a cut.
func (self *testCallsRun) call(id string, name string, arguments string, isError bool, members map[string]any) {
	self.add(self.world.assistantBlocks(sidecar.HarnessPiStopToolUse, testStreakBlock(id, name, arguments)))
	result := sidecar.NewHarnessPiToolResultMessage(id, name, []*sidecar.HarnessPiBlock{sidecar.NewHarnessPiTextBlock("result")}, nil, isError, self.world.clock.Now().UnixMilli())
	for member, value := range members {
		if err := result.SetField(member, value); err != nil {
			self.world.t.Fatal(err)
		}
	}
	self.add(result)
}

func (self *testCallsRun) observe() *Observation {
	self.world.t.Helper()
	observation, err := Read(self.world.t.Context(), self.world.reader, self.world.checkpoint(self.world.coverage(self.first.Seq, self.last.Entry.Seq)))
	if err != nil {
		self.world.t.Fatal(err)
	}
	return observation
}

// A run's counts tell a call that fits its tool from one that does not and one to a tool the agent lacks, an edit that
// applied from one that did not, a repeat across turns, and a capped result the model went back for.
func TestReadCheckpointCountsARunsCalls(t *testing.T) {
	run := &testCallsRun{world: newCheckpointWorld(t)}
	cut := map[string]any{"resultCap": map[string]any{"byteCount": 90_000, "headByteCount": 1000, "tailByteCount": 1000, "lineCount": 900, "fromLine": 10, "toLine": 890}}
	run.call("a", "grep", `{"pattern":"total"}`, false, cut)
	run.call("b", "result_read", `{"id":"a","from":10}`, false, nil)
	run.call("c", "read", `{"path":"big.txt"}`, false, cut)
	run.call("d", "read", `{"offset":5,"path":"big.txt"}`, false, nil)
	run.call("e", "read", `{"path":"other.txt","offset":5}`, false, cut)
	run.call("f", "edit", `{"path":"x"}`, true, map[string]any{"refusedCall": sidecar.HarnessRefusedCallArguments})
	run.call("g", "launch_rocket", `{}`, true, map[string]any{"refusedCall": sidecar.HarnessRefusedCallTool})
	for _, id := range []string{"h", "i", "j"} {
		run.call(id, "bash", `{"command":"make test"}`, true, nil)
	}
	run.call("k", "edit", `{"path":"x","old":"a","new":"b"}`, false, nil)
	open := run.observe()
	want := CallCounts{Calls: 11, WellFormed: 9, Lacked: 1, Edits: 2, EditsApplied: 1, LongestIdentical: 3, Capped: 3, CappedRecovered: 2}
	if open.Calls != want {
		t.Fatalf("a run cut before its answer counts %+v, want %+v", open.Calls, want)
	}
	run.add(run.world.assistantBlocks(sidecar.HarnessPiStopStop, sidecar.NewHarnessPiTextBlock("The total is right now.")))
	want.Answered = true
	answered := run.observe()
	if answered.Calls != want {
		t.Fatalf("the answered run counts %+v, want %+v", answered.Calls, want)
	}
}

// The report sums a probed pair's runs under the probe's own pins: a run with no answer stopped with no result, and an
// answer the checker found wrong is a refuted claim. A pair with no passed probe has no rates.
func TestReportCallsJoinsTheProbe(t *testing.T) {
	probe := &harnessbench.ProbeReport{Serving: harnessbench.ServingPin{Provider: testProvider, Quantization: "fp8"}, Model: "scripted", ModelVersion: "r1",
		Effort: sidecar.InferEffortHigh, TurnCount: 1, Reasoning: harnessbench.ProbeReasoningAccepted}
	run := func(counts CallCounts, checker harnessbench.CheckerVerdict) CallRun {
		return CallRun{Observation: &Observation{Calls: counts}, Checker: checker}
	}
	report, err := ReportCalls(probe, []CallRun{
		run(CallCounts{Calls: 4, WellFormed: 4, LongestIdentical: 2, Answered: true}, harnessbench.CheckerPass),
		run(CallCounts{Calls: 3, WellFormed: 2, Lacked: 1, LongestIdentical: 5, Answered: true}, harnessbench.CheckerFail),
		run(CallCounts{Calls: 2, WellFormed: 2}, harnessbench.CheckerFail),
		run(CallCounts{Calls: 9, Unread: 1, Answered: true}, harnessbench.CheckerFail),
	})
	if err != nil {
		t.Fatal(err)
	}
	if report.Serving != probe.Serving || report.Effort != sidecar.InferEffortHigh || report.Reasoning != harnessbench.ProbeReasoningAccepted ||
		report.Runs != 3 || report.UnreadRuns != 1 || report.NoResultRuns != 1 || report.RefutedClaims != 1 ||
		report.Counts != (CallCounts{Calls: 9, WellFormed: 8, Lacked: 1, LongestIdentical: 5}) {
		t.Errorf("the report %+v", report)
	}
	probe.Failures = []harnessbench.ProbeFailure{{Check: sidecar.HarnessProbeReasoning}}
	if report, err := ReportCalls(probe, nil); err == nil || report != nil {
		t.Errorf("a pair that failed its probe has the rates %+v", report)
	}
	probe.Failures = nil
	if _, err := ReportCalls(probe, []CallRun{{Observation: &Observation{}}}); err == nil || !strings.Contains(err.Error(), "verdict") {
		t.Errorf("a run without a verdict: %v", err)
	}
}
