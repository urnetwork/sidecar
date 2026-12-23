//go:build !ios_extension && !sidecar_http

package harnessbench

import (
	"context"
	"errors"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
)

// A model that does what the probe's prompts say, except for the faults a test gives it.
type testProbeModel struct {
	requests []*sidecar.InferRequest
	// Answers a request in the good model's place, nil to leave it to the good model.
	fault func(request *sidecar.InferRequest, tool string) []*sidecar.InferEvent
	// Whether the provider sends its reasoning, and whether it reads what is sent back.
	reasons, drops bool
}

var (
	testProbeWord = regexp.MustCompile(`The word is ([A-Z0-9]+)\.`)
	testProbeCode = regexp.MustCompile(`for this step is ([A-Z0-9]+)\.`)
)

func testProbeText(text string) []*sidecar.InferEvent {
	return []*sidecar.InferEvent{{Kind: sidecar.InferEventText, Text: text}}
}

func testProbeCalls(name string, arguments ...string) []*sidecar.InferEvent {
	events := []*sidecar.InferEvent{}
	for _, raw := range arguments {
		call := &sidecar.InferToolCall{Id: "call", Name: name, Arguments: raw}
		events = append(events, &sidecar.InferEvent{Kind: sidecar.InferEventToolCallStart, ToolCall: call}, &sidecar.InferEvent{Kind: sidecar.InferEventToolCallEnd, ToolCall: call})
	}
	return events
}

// What a good model answers, from the request's own words.
func (self *testProbeModel) answer(request *sidecar.InferRequest, tool string) []*sidecar.InferEvent {
	last := request.Messages[len(request.Messages)-1]
	text := last.Text()
	switch tool {
	case "":
		return testProbeText(testProbeWord.FindStringSubmatch(text)[1])
	case "begin":
		return testProbeCalls(tool, `{"word":"`+testProbeWord.FindStringSubmatch(text)[1]+`"}`)
	case "read_note":
		calls := []string{}
		for _, path := range strings.Split(text[strings.Index(text, ": ")+2:], ", ") {
			calls = append(calls, `{"path":"`+path+`"}`)
		}
		return testProbeCalls(tool, calls...)
	case "write_note":
		return testProbeCalls(tool, `{"content":"`+strings.ReplaceAll(strings.TrimPrefix(text, "The lines:\n"), "\n", `\n`)+`"}`)
	case "open_box":
		if last.Role != sidecar.InferRoleTool {
			events := testProbeCalls(tool, `{"box":1}`)
			if self.reasons {
				events = append([]*sidecar.InferEvent{{Kind: sidecar.InferEventReasoning, Text: "a note may ask for a code"}}, events...)
			}
			return events
		}
		if self.drops {
			return testProbeText("I kept no code.")
		}
		return testProbeText("The code is " + testProbeCode.FindStringSubmatch(request.Messages[len(request.Messages)-2].Reasoning)[1])
	}
	return testProbeCalls(tool, text[strings.Index(text, ": ")+2:])
}

// See ProbeTransport.
func (self *testProbeModel) infer(ctx context.Context, request *sidecar.InferRequest) (<-chan *sidecar.InferEvent, error) {
	self.requests = append(self.requests, request)
	tool := ""
	if len(request.Tools) != 0 {
		tool = request.Tools[0].Name
	}
	var events []*sidecar.InferEvent
	if self.fault != nil {
		events = self.fault(request, tool)
	}
	if events == nil {
		events = self.answer(request, tool)
	}
	stream := make(chan *sidecar.InferEvent, len(events)+1)
	for _, event := range events {
		stream <- event
	}
	if len(events) == 0 || events[len(events)-1].Kind != sidecar.InferEventError {
		stream <- &sidecar.InferEvent{Kind: sidecar.InferEventEnd}
	}
	close(stream)
	return stream, nil
}

func testProbeArgs(model *testProbeModel) *ProbeArgs {
	return &ProbeArgs{
		Serving: ServingPin{Provider: "engy", Quantization: "fp8"}, Model: "fixture-worker", ModelVersion: "fixture-worker-r1",
		Efforts: []sidecar.InferEffort{sidecar.InferEffortHigh}, ContextWindow: 80_000, Transport: model.infer,
	}
}

func testProbeRun(t *testing.T, args *ProbeArgs) *ProbeReport {
	t.Helper()
	report, err := RunProbe(t.Context(), args)
	if err != nil {
		t.Fatal(err)
	}
	return report
}

// A model that does what it is asked passes in about twenty turns, each marked as the probe's, and its report holds the
// times by effort and size, long prompts only as far as its window takes them.
func TestProbePassesAModelThatFollowsIt(t *testing.T) {
	model := &testProbeModel{reasons: true}
	args := testProbeArgs(model)
	args.Cleared = model.infer
	args.Efforts = append(args.Efforts, sidecar.InferEffortLow)
	report := testProbeRun(t, args)
	if !report.Passed() || report.Reasoning != ProbeReasoningAccepted || report.TurnCount != len(model.requests) || report.TurnCount < 18 || 24 < report.TurnCount {
		t.Fatalf("the report %+v after %d requests", report, len(model.requests))
	}
	if signed := report.Signed(); signed.Refuses() || signed.Quantization != "fp8" || signed.ProbedOn != report.ProbedOn {
		t.Errorf("signed as %+v", signed)
	}
	for _, request := range model.requests {
		if !strings.HasPrefix(request.Model, "engy-fixture-worker-") {
			t.Errorf("a turn went to %s", request.Model)
		}
	}
	bands := map[sidecar.InferEffort]map[int]bool{sidecar.InferEffortHigh: {}, sidecar.InferEffortLow: {}}
	for _, timing := range report.Timings {
		if timing.Delay <= 0 {
			t.Errorf("a turn took %s", timing.Delay)
		}
		bands[timing.Effort][sidecar.HarnessPromptSizeBand(timing.Tokens)] = true
	}
	for effort, seen := range bands {
		if !seen[0] || !seen[1] || !seen[2] || seen[3] {
			t.Errorf("%s timed the prompt sizes %v", effort, seen)
		}
	}
}

// Each fault fails its own check and no other, and the report's signed row names it.
func TestProbeFailsTheCheckAFaultBreaks(t *testing.T) {
	engineFailed := []*sidecar.InferEvent{{Kind: sidecar.InferEventError, Error: &sidecar.InferError{Code: sidecar.InferErrorEngineFailed}}}
	only := func(name string, events []*sidecar.InferEvent) func(*sidecar.InferRequest, string) []*sidecar.InferEvent {
		return func(_ *sidecar.InferRequest, tool string) []*sidecar.InferEvent {
			if tool == name {
				return events
			}
			return nil
		}
	}
	rows := []struct {
		name  string
		model *testProbeModel
		want  sidecar.HarnessProbeCheck
	}{
		{"numbers come back as text", &testProbeModel{fault: only("numbers", testProbeCalls("numbers", `{"from":"41","share":0.25,"all":true}`))}, sidecar.HarnessProbeArguments},
		{"arguments that are no JSON", &testProbeModel{fault: only("edits", testProbeCalls("edits", `{"edits":[{"old"`))}, sidecar.HarnessProbeArguments},
		{"a call written as text", &testProbeModel{fault: only("list", testProbeText(`<tool>list</tool>`))}, sidecar.HarnessProbeArguments},
		{"a parser that breaks the stream", &testProbeModel{fault: only("nested", engineFailed)}, sidecar.HarnessProbeArguments},
		{"a batch that keeps one call", &testProbeModel{fault: only("read_note", testProbeCalls("read_note", `{"path":"note-1.txt"}`))}, sidecar.HarnessProbeBatch},
		{"a long argument that is cut", &testProbeModel{fault: only("write_note", testProbeCalls("write_note", `{"content":"1"}`))}, sidecar.HarnessProbeLongArgument},
		{"a session that greets first", &testProbeModel{fault: only("begin", testProbeText("Hello! How can I help?"))}, sidecar.HarnessProbeFirstTurn},
		{"reasoning that is dropped", &testProbeModel{reasons: true, drops: true}, sidecar.HarnessProbeReasoning},
	}
	for _, row := range rows {
		report := testProbeRun(t, testProbeArgs(row.model))
		if signed := report.Signed(); report.Passed() || !slices.Equal(signed.Failed, []sidecar.HarnessProbeCheck{row.want}) {
			t.Errorf("%s: %+v", row.name, report.Failures)
		}
	}
	// a provider that clears a conversation and loses its reasoning with it fails, though it takes reasoning otherwise
	kept, cleared := &testProbeModel{reasons: true}, &testProbeModel{drops: true}
	args := testProbeArgs(kept)
	args.Cleared = cleared.infer
	if report := testProbeRun(t, args); report.Reasoning != ProbeReasoningDropped || !report.Signed().Refuses() || len(cleared.requests) != 1 {
		t.Errorf("after a clearing: %+v", report)
	}
	// one that sends no reasoning has none to take back
	silent := &testProbeModel{drops: true}
	if report := testProbeRun(t, testProbeArgs(silent)); !report.Passed() || report.Reasoning != ProbeReasoningNotSent {
		t.Errorf("a provider that sends no reasoning: %+v", report)
	}
}

// A provider without room, a caller it refuses, a lost stream, one that answers nothing at all and a long argument cut
// at the probe's own limit give no verdict, and a turn broken once is asked again.
func TestProbeGivesNoVerdictWithoutAnAnswer(t *testing.T) {
	for _, code := range []sidecar.InferErrorCode{sidecar.InferErrorCapacity, sidecar.InferErrorModelRefused, sidecar.InferErrorEngineFailed} {
		model := &testProbeModel{fault: func(*sidecar.InferRequest, string) []*sidecar.InferEvent {
			return []*sidecar.InferEvent{{Kind: sidecar.InferEventError, Error: &sidecar.InferError{Code: code}}}
		}}
		if report, err := RunProbe(t.Context(), testProbeArgs(model)); err == nil || report != nil {
			t.Errorf("%s gave the verdict %+v", code, report)
		}
	}
	lost := testProbeArgs(&testProbeModel{})
	lost.Transport = func(context.Context, *sidecar.InferRequest) (<-chan *sidecar.InferEvent, error) {
		stream := make(chan *sidecar.InferEvent)
		close(stream)
		return stream, nil
	}
	if report, err := RunProbe(t.Context(), lost); err == nil || report != nil {
		t.Errorf("a stream without its end gave the verdict %+v", report)
	}
	// the probe's own limit cuts the long argument, and the model's own lower one is the pair's
	limited := func(outputTokens uint64) *testProbeModel {
		return &testProbeModel{fault: func(_ *sidecar.InferRequest, tool string) []*sidecar.InferEvent {
			if tool != "write_note" {
				return nil
			}
			return append(testProbeCalls(tool, `{"content":"1 `), &sidecar.InferEvent{Kind: sidecar.InferEventUsage, Usage: &sidecar.InferUsage{OutputTokens: outputTokens}})
		}}
	}
	limit := uint64(DefaultProbeSettings().MaxOutputTokens)
	if report, err := RunProbe(t.Context(), testProbeArgs(limited(limit))); err == nil || report != nil || !strings.Contains(err.Error(), "MaxOutputTokens") {
		t.Errorf("an argument the probe itself cut gave the verdict %+v, %v", report, err)
	}
	if report := testProbeRun(t, testProbeArgs(limited(limit-1))); !slices.Equal(report.Signed().Failed, []sidecar.HarnessProbeCheck{sidecar.HarnessProbeLongArgument}) {
		t.Errorf("an argument the provider cut: %+v", report)
	}
	broken := false
	once := &testProbeModel{fault: func(_ *sidecar.InferRequest, tool string) []*sidecar.InferEvent {
		if tool != "numbers" || broken {
			return nil
		}
		broken = true
		return []*sidecar.InferEvent{{Kind: sidecar.InferEventError, Error: &sidecar.InferError{Code: sidecar.InferErrorEngineFailed}}}
	}}
	if report := testProbeRun(t, testProbeArgs(once)); !report.Passed() || !broken {
		t.Errorf("a turn broken once: %+v", report)
	}
	if _, err := RunProbe(t.Context(), &ProbeArgs{Transport: once.infer}); err == nil {
		t.Error("a probe of nothing ran")
	}
}

// The bench measures a pair only under a passed probe of that very serving, release and model.
func TestMeasureModelNeedsAPassedProbe(t *testing.T) {
	expected := Provenance{Serving: ServingPin{Provider: "engy", Quantization: "fp8"}, Model: "engy-fixture-worker-high", ModelVersion: "fixture-worker-r1"}
	passed := testProbeRun(t, testProbeArgs(&testProbeModel{}))
	failed := *passed
	failed.Failures = []ProbeFailure{{Check: sidecar.HarnessProbeBatch}}
	served, released := expected, expected
	served.Serving.Quantization = "int4"
	released.ModelVersion = "fixture-worker-r2"
	rows := []struct {
		name     string
		probe    *ProbeReport
		expected Provenance
	}{{"none", nil, expected}, {"empty", &ProbeReport{}, expected}, {"failed", &failed, expected}, {"served another way", passed, served}, {"another release", passed, released}}
	run := func(context.Context, PairRequest) ([]Round, error) {
		t.Error("a pair ran without a passed probe")
		return nil, errors.New("not to be reached")
	}
	for _, row := range rows {
		if _, err := MeasureModel(t.Context(), row.probe, row.expected, nil, run); !errors.Is(err, ErrProbeRequired) {
			t.Errorf("%s: %v", row.name, err)
		}
	}
	// a passed probe goes on to the bench's own checks, which want the tasks' validity runs first
	if _, err := MeasureModel(t.Context(), passed, expected, nil, run); err == nil || errors.Is(err, ErrProbeRequired) {
		t.Errorf("a passed probe: %v", err)
	}
}

// The report's day is the probe's clock's.
func TestProbeReportIsDated(t *testing.T) {
	args := testProbeArgs(&testProbeModel{})
	args.Clock = testProbeClock{RealClock: sidecar.RealClock{}, now: time.Date(2027, time.March, 1, 23, 30, 0, 0, time.UTC)}
	if report := testProbeRun(t, args); report.ProbedOn != "2027-03-01" {
		t.Errorf("dated %s", report.ProbedOn)
	}
}

// A clock that stands still.
type testProbeClock struct {
	sidecar.RealClock
	now time.Time
}

func (self testProbeClock) Now() time.Time {
	return self.now
}
