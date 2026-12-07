//go:build !js && !ios && !android && !sdk_mobile_bind

// The registry over the stock hook parsers and their local answers.

package mcp

import (
	"slices"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Every stock installer uses the binary name assigned to its adapter in this release.
func TestHarnessNamesAreBinaries(t *testing.T) {
	if got := HarnessNames(); !slices.Equal(got, []string{"claude", "codex", "grok"}) {
		t.Fatalf("install harnesses = %v", got)
	}
}

// The stock hook ids select their actual adapters and only Cursor supplies the local permission answer.
func TestHookRegistrySelectsCurrentAdapters(t *testing.T) {
	if got := HookHarnesses(); !slices.Equal(got, []string{"claude", "codex", "grok"}) {
		t.Fatalf("hook harnesses = %v", got)
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, test := range []struct {
		id      string
		payload string
		kind    HookEventKind
		answer  string
	}{
		{
			id:      "claude",
			payload: `{"session_id":"s1","hook_event_name":"SessionStart","source":"startup"}`,
			kind:    HookEventSessionStart,
		},
		{
			id:      "codex",
			payload: `{"session_id":"s1","hook_event_name":"SessionEnd"}`,
			kind:    HookEventSessionEnd,
		},
		{
			id:      "grok",
			payload: `{"conversation_id":"s1","hook_event_name":"beforeMCPExecution","server":"ur","tool_name":"mail_send"}`,
			kind:    HookEventPreToolUse,
			answer:  `{"permission":"ask"}`,
		},
	} {
		adapter, ok := HookAdapterFor(test.id)
		if !ok || adapter.Harness() != test.id {
			t.Fatalf("missing hook adapter for %s", test.id)
		}
		event, err := adapter.Parse([]byte(test.payload), ingest)
		if err != nil {
			t.Fatalf("%s: %v", test.id, err)
		}
		if event == nil || event.Harness != test.id || event.Kind != test.kind || event.Unknown || event.Drifted {
			t.Fatalf("%s: unexpected hook event %+v", test.id, event)
		}
		answer := HookAnswerFor(event)
		if test.answer == "" && answer != nil {
			t.Errorf("%s: silent hook returned an answer %q", test.id, answer)
		}
		if got := string(answer); got != test.answer {
			t.Errorf("%s: hook answer = %q, want %q", test.id, got, test.answer)
		}
	}
	// The former internal identifier must take the same path as any unknown harness.
	for _, unknown := range []string{"unregistered", "claude-code", "cursor"} {
		if adapter, ok := HookAdapterFor(unknown); ok || adapter != nil {
			t.Fatalf("unknown harness %q has a hook adapter", unknown)
		}
	}
	if answer := HookAnswerFor(&HookEvent{Harness: "unregistered"}); answer != nil {
		t.Errorf("unregistered harness has a hook answer %q", answer)
	}
}
