//go:build !js && !ios && !android && !sdk_mobile_bind

// The design fixture exercises the named transcript field separately from release conformance.

package mcp

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The QD-1592 fixture manifest is consumed here and stays outside the release-conformance directory layout.
func readGeminiDesignFixture(t *testing.T) []byte {
	t.Helper()
	root := filepath.Join("..", "testdata", "harness", "gemini")
	data, err := os.ReadFile(filepath.Join(root, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var manifest struct {
		Harness               string   `json:"harness"`
		Recorded              string   `json:"recorded"`
		DocumentedEvents      []string `json:"documented_events"`
		TranscriptOnlyPayload string   `json:"transcript_only_payload"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Harness != geminiHookHarness || manifest.Recorded != "design" || manifest.TranscriptOnlyPayload != "transcript-only.json" ||
		!slices.Equal(manifest.DocumentedEvents, geminiDesignHookEvents) {
		t.Fatalf("the design-only fixture manifest: %+v", manifest)
	}
	payload, err := os.ReadFile(filepath.Join(root, manifest.TranscriptOnlyPayload))
	if err != nil {
		t.Fatal(err)
	}
	return payload
}

// A documented transcript is readable as data while the unavailable identity prevents binding or approval.
func TestGeminiDesignHookLeavesSessionUnbound(t *testing.T) {
	payload := readGeminiDesignFixture(t)
	decoded, err := readGeminiHookDraft(payload)
	if err != nil || decoded.TranscriptPath != "/fixture/session.jsonl" {
		t.Fatalf("documented transcript field: %+v, %v", decoded, err)
	}
	adapter := &geminiHookDraftAdapter{}
	if adapter.Harness() != geminiHookHarness || adapter.Version() != 0 || !adapter.ReportsSessionStart() {
		t.Fatal("unexpected Gemini design adapter metadata")
	}
	ingest := sidecar.DefaultSidecarSettings().Ingest
	for _, raw := range []string{string(payload), `{"transcript_path":"/fixture/unknown.jsonl","fixtureUnknown":true}`} {
		event, err := adapter.Parse([]byte(raw), ingest)
		if event != nil || !errors.Is(err, ErrHookPayload) || !strings.Contains(err.Error(), "identity schema is unavailable") {
			t.Fatalf("an unsupported payload bound an event %v, error %v", event, err)
		}
	}
	for _, raw := range []string{`null`, `[]`, `{"transcript_path":7}`} {
		event, err := adapter.Parse([]byte(raw), ingest)
		if event != nil || !errors.Is(err, ErrHookPayload) || !strings.HasSuffix(err.Error(), ": json") {
			t.Fatalf("malformed payload %s read as event %v, error %v", raw, event, err)
		}
	}
}

// The normal receiver remains closed to Gemini. A synthetic BeforeTool claim has no local answer.
func TestGeminiDesignHookRemainsUnregistered(t *testing.T) {
	if adapter, registered := HookAdapterFor(geminiHookHarness); registered || adapter != nil || slices.Contains(HookHarnesses(), geminiHookHarness) {
		t.Fatal("Gemini's design schema entered the live registry")
	}
	outward := &HookEvent{Harness: geminiHookHarness, HarnessEvent: "BeforeTool", ToolServer: urMcpServerName, ToolName: "mail_send"}
	if answer := HookAnswerFor(outward); answer != nil {
		t.Fatalf("an unsupported Gemini approval response was emitted: %q", answer)
	}
	env := newHookTestEnv(t)
	err := sidecartest.SendFakeGeminiHook(env.table, env.terminal.Identity.Pid, t.TempDir(), env.sink, readGeminiDesignFixture(t))
	if !errors.Is(err, ErrHookPayload) || !strings.HasSuffix(err.Error(), ": harness") {
		t.Fatalf("the normal receiver admitted an unreleased Gemini event: %v", err)
	}
	if runs, err := env.network.runs.List(t.Context()); err != nil || len(runs) != 0 {
		t.Fatalf("the rejected hook left runs: %+v, %v", runs, err)
	}
}
