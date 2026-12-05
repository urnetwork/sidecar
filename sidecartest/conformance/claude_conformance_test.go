//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Replays the pinned synthetic Messages requests through a granted gateway and the scripted local model.
package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The clock lets the test advance once the stream follower has armed a keepalive after flushing text.
type claudeKeepaliveClock struct {
	*sidecartest.FakeClock
	interval    time.Duration
	textWritten atomic.Bool
	armed       chan struct{}
	armedOnce   sync.Once
}

// Signals after the gateway schedules a keepalive armed during the scripted pause.
func (self *claudeKeepaliveClock) After(duration time.Duration) <-chan time.Time {
	timer := self.FakeClock.After(duration)
	if duration == self.interval && self.textWritten.Load() {
		self.armedOnce.Do(func() { close(self.armed) })
	}
	return timer
}

// Drives a model pause with a clock and two barriers. The model resumes after the gateway flushes a ping.
func TestConformanceReplaysClaudeCode(t *testing.T) {
	transcripts, err := LoadTranscripts("testdata", HarnessClaudeCode)
	if err != nil {
		t.Fatal(err)
	}
	if TranscriptOfRole(transcripts, TranscriptRoleCurrent) == nil {
		t.Fatal("no current Claude Code transcript")
	}
	laptop := newTestConformanceSidecar(t)
	for _, transcript := range transcripts {
		replayClaudeTranscript(t, laptop, transcript)
	}
}

// Replays one pin and verifies what reached the model and the recorder beyond the wire checks.
func replayClaudeTranscript(t *testing.T, laptop *sidecartest.TestSidecar, transcript *Transcript) {
	t.Helper()
	clock := &claudeKeepaliveClock{
		FakeClock: sidecartest.NewFakeClock(sidecartest.DefaultClockStart()),
		interval:  sidecar.DefaultGatewaySettings().KeepaliveInterval,
		armed:     make(chan struct{}),
	}
	stall := computetest.NewScriptedStall(1)
	target, model := newTestScriptedGateway(t, laptop, sidecartest.FakeHarnessClaudeCode, clock, func(request *TranscriptRequest, turn *computetest.ScriptedTurn) {
		if request.Expect.Ping {
			turn.Stall = stall
		}
	})
	defer func() {
		stall.Release()
		target.Close()
	}()
	if target.fronts.MountMessagesConformanceFixture(func(frame []byte) {
		if bytes.HasPrefix(frame, []byte("event: content_block_delta\n")) {
			clock.textWritten.Store(true)
		}
		if bytes.HasPrefix(frame, []byte("event: ping\n")) {
			stall.Release()
		}
	}) {
		t.Log("the replay uses the test Messages adapter and token-count estimate")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	clockDone := make(chan struct{})
	defer func() {
		cancel()
		<-clockDone
	}()
	go func() {
		defer close(clockDone)
		select {
		case <-stall.Reached():
		case <-ctx.Done():
			return
		}
		select {
		case <-clock.armed:
			clock.Advance(clock.interval)
		case <-ctx.Done():
		}
	}()
	report, err := Run(ctx, transcript, target.Target())
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range report.Failures() {
		t.Error(failure)
	}
	t.Logf("Claude Code %s (%s): %d requests replayed", transcript.Manifest.Version, transcript.Manifest.Pin, len(report.Requests))

	modelCalls, records := model.Calls(), target.Recorded()
	callIndex := 0
	for _, session := range transcript.Sessions {
		var runId sidecar.Id
		handle := target.SessionHandle(session.Id)
		for _, request := range session.Requests {
			if request.Model == nil {
				continue
			}
			if callIndex >= len(modelCalls) || callIndex >= len(records) {
				t.Fatalf("%s/%s did not reach the model and recorder", session.Id, request.Name)
			}
			call, record := modelCalls[callIndex], records[callIndex]
			callIndex++
			if handle == nil || record.Handle != handle.Key() || record.Api != sidecar.SessionGatewayApiMessages ||
				record.Harness != sidecartest.FakeHarnessClaudeCode || record.RunId == (sidecar.Id{}) || record.End == nil ||
				record.End.Outcome != sidecar.GatewayRecordCompleted || len(record.Items) != len(request.Expect.Output) {
				t.Errorf("%s/%s has an incomplete or unbound record: %+v", session.Id, request.Name, record)
			}
			if runId != (sidecar.Id{}) && record.RunId != runId {
				t.Errorf("%s/%s recorded into another run", session.Id, request.Name)
			}
			runId = record.RunId
			if call.Request.Model != computetest.ScriptedModelDefaultName || call.Request.MaxOutput != 1024 {
				t.Errorf("%s/%s model or token maximum was changed: %+v", session.Id, request.Name, call.Request)
			}
			if call.Request.Reasoning != "" && call.Request.Reasoning != string(sidecar.InferEffortOff) {
				t.Errorf("%s/%s changed the catalog model's reasoning effort to %q", session.Id, request.Name, call.Request.Reasoning)
			}
			if len(call.Request.Tools) != 1 || call.Request.Tools[0].Name != "FixtureRead" {
				t.Errorf("%s/%s lost the client tool: %v", session.Id, request.Name, call.Request.Tools)
			}
			routed, err := json.Marshal(call.Request)
			if err != nil {
				t.Fatal(err)
			}
			for _, ignored := range []string{"adaptive", "output_config", "context_management", "cache_control", "defer_loading", `"strict"`,
				"fixture-mid-session-hint", "fixture-attribution"} {
				if bytes.Contains(routed, []byte(ignored)) {
					t.Errorf("%s/%s routed Claude-only field or text %q", session.Id, request.Name, ignored)
				}
			}
			if !slices.ContainsFunc(call.Request.Messages, func(message *sidecar.InferMessage) bool {
				return message.Role == sidecar.InferRoleSystem && message.Text() == "Use the fixture tool to read the result."
			}) {
				t.Errorf("%s/%s lost the ordinary system prompt", session.Id, request.Name)
			}
			if request.Name == "summarize-fixture" && !slices.ContainsFunc(call.Request.Messages, func(message *sidecar.InferMessage) bool {
				return message.Role == sidecar.InferRoleTool && message.ToolCallId == "toolu_fixture_read" &&
					strings.Contains(message.Text(), "synthetic observation")
			}) {
				t.Errorf("%s/%s lost the previous tool result", session.Id, request.Name)
			}
		}
	}
	if callIndex != len(modelCalls) || callIndex != len(records) || model.Remaining() != 0 {
		t.Errorf("%d modeled requests, %d model calls, %d records, %d turns still scripted", callIndex, len(modelCalls), len(records), model.Remaining())
	}
}

// Optional native Claude Code smoke. UR_CONFORMANCE_CLAUDE_LAUNCHER selects ur claude for hosts with the wrapper.
func TestConformanceLiveClaudeCode(t *testing.T) {
	transcripts, err := LoadTranscripts("testdata", HarnessClaudeCode)
	if err != nil {
		t.Fatal(err)
	}
	current := TranscriptOfRole(transcripts, TranscriptRoleCurrent)
	if current == nil {
		t.Fatal("no pinned Claude Code version")
	}
	args := &LiveHarnessArgs{
		Harness:        HarnessClaudeCode,
		ClaudeLauncher: os.Getenv(ConformanceClaudeLauncherEnv),
		ClaudeVersion:  current.Manifest.Version,
		Model:          computetest.ScriptedModelDefaultName,
		Prompt:         "Reply with a short greeting.",
		Directory:      t.TempDir(),
	}

	live := NewLiveHarness(args)
	if _, reason := live.binary(); reason != "" {
		t.Skipf("open: %s", reason)
	}
	target, model := newTestScriptedGateway(t, newTestConformanceSidecar(t), sidecartest.FakeHarnessClaudeCode, nil, nil)
	if target.fronts.MountMessagesConformanceFixture(nil) {
		t.Log("native Claude smoke uses the test Messages adapter")
	}
	token, err := target.Token(t.Context(), &TranscriptSession{Id: "3f6ab3ac-84d2-4f05-a511-00000000ffff"})
	if err != nil {
		t.Fatal(err)
	}
	args.BaseUrl, args.Token = target.BaseUrl(), token
	if err := model.Script(&computetest.ScriptedTurn{
		Text: []string{"Hello from the scripted model."}, Usage: &sidecar.InferUsage{InputTokens: 10, OutputTokens: 6},
	}); err != nil {
		t.Fatal(err)
	}
	result := live.Run(t.Context())
	switch result.Result {
	case LiveResultOpen:
		t.Skipf("open: %s", result.Reason)
	case LiveResultPass:
		records := target.Recorded()
		if len(model.Calls()) != 1 || model.Remaining() != 0 || len(records) != 1 || records[0].End == nil ||
			records[0].End.Outcome != sidecar.GatewayRecordCompleted {
			t.Fatalf("Claude %s exited successfully without completing the scripted gateway turn: %s", result.Version, result.Output)
		}
		if args.ClaudeLauncher == "" {
			t.Logf("Claude %s passed the native gateway smoke", result.Version)
		} else {
			t.Logf("Claude %s passed through ur claude", result.Version)
		}
	default:
		t.Fatalf("Claude %s: %s\n%s", result.Version, result.Reason, result.Output)
	}
}
