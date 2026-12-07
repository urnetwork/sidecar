//go:build !js && !ios && !android && !sdk_mobile_bind

// Design fixtures for Antigravity's named fields, a coverage gap on the real daemon handler, and its ask policy.

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

type agyDesignFixture struct {
	Harness  string `json:"harness"`
	Recorded string `json:"recorded"`
	Events   []struct {
		// The fixture labels the event outside its payload.
		Name    string          `json:"name"`
		Payload json.RawMessage `json:"payload"`
	} `json:"events"`
}

// Reads the design-only corpus kept outside the pinned conformance replay layout.
func readAgyDesignFixture(t *testing.T) agyDesignFixture {
	t.Helper()
	var fixture agyDesignFixture
	readConformanceJson(t, filepath.Join("..", "testdata", "harness", "agy", "design-manifest.json"), &fixture)
	if fixture.Harness != agyHookHarness || fixture.Recorded != "design" {
		t.Fatalf("unrecognized agy fixture provenance: %q, %q", fixture.Harness, fixture.Recorded)
	}
	return fixture
}

func TestAgyHookReadsDesignFieldsWithoutBinding(t *testing.T) {
	fixture := readAgyDesignFixture(t)
	adapter, ok := HookAdapterFor(fixture.Harness)
	if !ok || adapter.Harness() != fixture.Harness || !adapter.ReportsSessionStart() {
		t.Fatal("the Antigravity hook adapter is missing")
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	eventNames := []string{}
	for _, entry := range fixture.Events {
		eventNames = append(eventNames, entry.Name)
		input, err := readAgyHookInput(entry.Payload, ingest.HarnessConfigDepthCount)
		wantConversationId := ""
		if entry.Name == "SessionStart" {
			wantConversationId = "fixture-conversation"
		}
		if input.transcriptPath != "/fixture/agy/transcript.jsonl" || input.conversationId != wantConversationId || err != nil {
			t.Fatalf("%s read %+v, %v", entry.Name, input, err)
		}
		if event, err := adapter.Parse(entry.Payload, ingest); event != nil || !errors.Is(err, ErrHookPayload) || !strings.Contains(err.Error(), "event discriminator") {
			t.Fatalf("%s produced a bound event or unexpected error: %+v, %v", entry.Name, event, err)
		}
	}
	if !slices.Equal(eventNames, agyHookEvents) {
		t.Errorf("fixture hooks %q differ from the projection %q", eventNames, agyHookEvents)
	}
}

func TestAgyHookRejectsMalformedKnownFields(t *testing.T) {
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, test := range []struct {
		payload string
		field   string
	}{
		{payload: `{"transcriptPath":`, field: "json"},
		{payload: `null`, field: "json object"},
		{payload: `{"transcript_path":"/fixture/alias"}`, field: "transcriptPath"},
		{payload: `{"transcriptPath":null}`, field: "transcriptPath"},
		{payload: `{"transcriptPath":"private-fixture-path","transcriptPath":42}`, field: "transcriptPath"},
		{payload: `{"transcriptPath":"private-fixture-path","conversationId":7}`, field: "conversationId"},
	} {
		_, err := readAgyHookInput([]byte(test.payload), ingest.HarnessConfigDepthCount)
		if !errors.Is(err, ErrHookPayload) || !strings.HasSuffix(err.Error(), ": "+test.field) || strings.Contains(err.Error(), "private-fixture-path") {
			t.Errorf("%s error %v", test.field, err)
		}
	}
}

func TestAgyForceAskUsesOnlyOutwardUrTools(t *testing.T) {
	for _, test := range []struct {
		event  string
		tool   string
		server string
		want   string
	}{
		{event: "PreToolUse", tool: "dns_set", server: "ur", want: "force_ask"},
		{event: "PreToolUse", tool: "evs_list", server: "ur"},
		{event: "PreToolUse", tool: "mail_send", server: "ur"},
		{event: "PreToolUse", tool: "dns_set", server: "other"},
		{event: "PreToolUse", tool: "unknown_fixture_tool", server: "ur"},
		{event: "PostToolUse", tool: "dns_set", server: "ur"},
	} {
		if got := agyHookDecision(test.event, test.server, test.tool); got != test.want {
			t.Errorf("%s %s/%s returned %q, want %q", test.event, test.server, test.tool, got, test.want)
		}
	}
	event := &HookEvent{
		Harness:      agyHookHarness,
		HarnessEvent: agyPreToolUse,
		Kind:         HookEventPreToolUse,
		ToolServer:   "ur",
		ToolName:     "dns_set",
	}
	if answer := HookAnswerFor(event); answer != nil || harnessAskingEvent(event) {
		t.Fatalf("the design-only decision produced a wire answer or approval evidence: %q", answer)
	}
	event.HarnessEvent = ""
	event.Kind = HookEventPermissionRequest
	if harnessAskingEvent(event) {
		t.Fatal("an unnamed agy event counted as approval evidence")
	}
}

func TestAgyUnbindableHooksTaintCallerRun(t *testing.T) {
	ctx := context.Background()
	env := newHookTestEnv(t)
	env.server.SetHookCapture(func(ctx context.Context, captured *HookCaptured) error {
		t.Error("an unbindable event reached hook capture")
		return nil
	})
	seedRun := func() *sidecar.RunFile {
		process := env.table.Spawn(env.terminal.Identity.Pid, "agy")
		run := &sidecar.RunFile{
			RunId:              sidecar.NewId(),
			Harness:            agyHookHarness,
			SessionIds:         []string{sidecar.NewId().String()},
			ProcessId:          process.Identity.Pid,
			ProcessStartMillis: process.Identity.StartMillis,
		}
		if err := env.network.runs.Create(ctx, run); err != nil {
			t.Fatal(err)
		}
		return run
	}
	callerRun := seedRun()
	otherRun := seedRun()
	shell := env.table.Spawn(callerRun.ProcessId, "sh")
	hook := env.table.Spawn(shell.Identity.Pid, "ur")
	hello := &sidecar.DaemonHello{
		Mode:    sidecar.DaemonModeHook,
		Harness: agyHookHarness,
		PeerPid: int64(hook.Identity.Pid),
	}
	fixture := readAgyDesignFixture(t)
	for _, entry := range fixture.Events {
		if err := env.sink(hello, entry.Payload); !errors.Is(err, ErrHookPayload) {
			t.Fatalf("%s took an unbindable event: %v", entry.Name, err)
		}
	}
	looksLikeOtherHarness := []byte(`{"transcriptPath":"/fixture/agy/transcript.jsonl","session_id":"fixture-foreign-session","hook_event_name":"PermissionRequest","tool_name":"mcp__ur__dns_set"}`)
	if err := env.sink(hello, looksLikeOtherHarness); !errors.Is(err, ErrHookPayload) {
		t.Fatalf("an event shaped like another harness was taken: %v", err)
	}
	run, err := env.network.runs.Get(callerRun.RunId)
	if err != nil || !run.Tainted || !slices.Contains(run.TaintReasons, sidecar.RunTaintCoverageLapse) || !slices.Contains(run.Gaps, sidecar.RecordCoverageGapHookFailure) {
		t.Fatalf("the caller's run did not record its coverage lapse: %+v, %v", run, err)
	}
	if !env.taintedOnDisk(run.RunId) || env.taintedOnDisk(otherRun.RunId) {
		t.Fatal("stored taint did not stay with the caller")
	}
	if runs, err := env.network.runs.List(ctx); err != nil || len(runs) != 2 {
		t.Fatalf("an unbindable event changed the run inventory: %v, %v", runs, err)
	}
}
