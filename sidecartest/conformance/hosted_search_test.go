//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// Checks the two harness settings and the gateway's handling of both hosted search request shapes.
package conformance

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
	"github.com/urnetwork/sidecar/sidecartest/computetest"
)

// The Codex install disables hosted search, and the gateway drops any hosted tool the client still sends.
// Claude Code's WebSearch follows the deny rule and the gateway answers a side request without model dispatch.
func TestHostedSearchIsOffInBothHarnesses(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()
	laptop := newTestConformanceSidecar(t)
	codex, codexModel := newTestScriptedGateway(t, laptop, HarnessCodex, nil, nil)
	codexProfilePath := installHostedSearchConformanceSettings(t, codex, HarnessCodex)
	codexProfile, err := os.ReadFile(codexProfilePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, setting := range []string{`web_search = "disabled"`, `external_web_access = false`} {
		if !slices.Contains(strings.Split(string(codexProfile), "\n"), setting) {
			t.Errorf("the installed Codex profile lacks %s", setting)
		}
	}
	codexReplay := hostedSearchTranscript(t, HarnessCodex, func(request *TranscriptRequest) bool {
		return slices.Contains(request.Expect.DroppedTools, "web_search")
	})
	codexReport, err := Run(ctx, codexReplay, codex.Target())
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range codexReport.Failures() {
		t.Error(failure)
	}
	codexCalls := codexModel.Calls()
	if len(codexCalls) != 1 || codexModel.Remaining() != 0 {
		t.Fatalf("Codex dispatched %d calls with %d model turns still scripted", len(codexCalls), codexModel.Remaining())
	}
	var tools []string
	for _, tool := range codexCalls[0].Request.Tools {
		tools = append(tools, tool.Name)
	}
	if !slices.Equal(tools, []string{"shell", "update_plan"}) {
		t.Errorf("the Codex model received %v, want its two function tools", tools)
	}
	codexRecords := codex.Recorded()
	if len(codexRecords) != 1 || bytes.Contains(codexRecords[0].Body, []byte(`"web_search"`)) {
		t.Errorf("the Codex recorder received the hosted tool or the wrong call count: %+v", codexRecords)
	}
	checkHostedSearchNotice(t, codex, sidecar.GatewayHostedSearchApiResponses, HarnessCodex, "web_search", false)
	codex.Close()

	claude, claudeModel := newTestScriptedGateway(t, laptop, sidecartest.FakeHarnessClaudeCode, nil, nil)
	if claude.fronts.MountMessagesConformanceFixture(nil) {
		t.Log("the Claude side request uses the test Messages adapter")
	}
	claudeProfilePath := installHostedSearchConformanceSettings(t, claude, sidecartest.FakeHarnessClaudeCode)
	claudeProfile, err := os.ReadFile(claudeProfilePath)
	if err != nil {
		t.Fatal(err)
	}
	var claudeSettings struct {
		Permissions struct {
			Deny []string `json:"deny"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(claudeProfile, &claudeSettings); err != nil || !slices.Contains(claudeSettings.Permissions.Deny, "WebSearch") {
		t.Fatalf("the Claude settings lack the WebSearch deny rule: %s (%v)", claudeProfile, err)
	}
	claudeReplay := hostedSearchTranscript(t, HarnessClaudeCode, func(request *TranscriptRequest) bool {
		return request.Expect.HostedSearchError == "unavailable"
	})
	claudeReport, err := Run(ctx, claudeReplay, claude.Target())
	if err != nil {
		t.Fatal(err)
	}
	for _, failure := range claudeReport.Failures() {
		t.Error(failure)
	}
	if calls, records := len(claudeModel.Calls()), len(claude.Recorded()); calls != 0 || records != 0 {
		t.Errorf("Claude's hosted search dispatched %d model calls and wrote %d call records", calls, records)
	}
	checkHostedSearchNotice(t, claude, sidecar.GatewayHostedSearchApiMessages, sidecartest.FakeHarnessClaudeCode, "web_search_20250305", true)
}

// Installs the harness in a temporary home and returns its separate gateway profile.
func installHostedSearchConformanceSettings(t *testing.T, target *GatewayTarget, harness string) string {
	t.Helper()
	home := t.TempDir()
	args := &mcp.HarnessInstallArgs{
		Harness:        harness,
		Home:           home,
		UrPath:         filepath.Join(t.TempDir(), "ur"),
		StateDirectory: t.TempDir(),
		Ingest:         sidecar.DefaultSidecarSettings().Ingest,
	}
	install := func() {
		t.Helper()
		plan, err := mcp.PlanHarnessInstall(args)
		if err != nil {
			t.Fatal(err)
		}
		if err := plan.Write(); err != nil {
			t.Fatal(err)
		}
	}
	install()
	model := computetest.ScriptedModelDefaultName
	profilePath, personalPath := filepath.Join(home, ".codex", "ur.config.toml"), filepath.Join(home, ".codex", "config.toml")
	if harness == sidecartest.FakeHarnessClaudeCode {
		profilePath, personalPath = filepath.Join(home, ".claude", "ur-settings.json"), filepath.Join(home, ".claude", "settings.json")
	}
	personal, err := os.ReadFile(personalPath)
	if err != nil {
		t.Fatal(err)
	}
	if refusal := mcp.HarnessGatewayRefusal(harness); refusal == nil {
		networkId := target.network.NetworkId()
		if networkId == nil {
			t.Fatal("the gateway target has no network")
		}
		tiers := map[string]string{}
		for _, tier := range mcp.HarnessGatewayTiers(harness) {
			tiers[tier] = model
		}
		args.Gateway = &mcp.HarnessGateway{
			Port:                    target.port,
			NetworkId:               *networkId,
			Tiers:                   tiers,
			Models:                  []*mcp.HarnessGatewayModel{{Name: model, ContextWindow: 32768, MaxOutput: 8192, Tools: true, Effort: "off"}},
			StreamIdleTimeoutMillis: sidecar.DefaultGatewaySettings().HarnessStreamIdleTimeout.Milliseconds(),
		}
		install()
	} else if harness == sidecartest.FakeHarnessClaudeCode && errors.Is(refusal, mcp.ErrHarnessGatewayRefused) {
		t.Log("Claude gateway settings use the documented settings fixture until the install adapter lands")
		helper := shellQuote(args.UrPath) + " gateway token --harness claude-code"
		if profilePath, err = writeClaudeConformanceSettings(home, target.BaseUrl(), model, helper); err != nil {
			t.Fatal(err)
		}
	} else {
		t.Fatal(refusal)
	}
	if got, err := os.ReadFile(personalPath); err != nil || !bytes.Equal(got, personal) {
		t.Errorf("the gateway profile wrote into %s: %v", personalPath, err)
	}
	return profilePath
}

// Reuses the first hosted-search request of the current pinned transcript without later turn dependencies.
func hostedSearchTranscript(t *testing.T, harness string, match func(*TranscriptRequest) bool) *Transcript {
	t.Helper()
	transcripts, err := LoadTranscripts("testdata", harness)
	if err != nil {
		t.Fatal(err)
	}
	transcript := TranscriptOfRole(transcripts, TranscriptRoleCurrent)
	if transcript == nil {
		t.Fatalf("no current fixture for %s", harness)
	}
	for _, session := range transcript.Sessions {
		for _, request := range session.Requests {
			if match(request) {
				selected := *session
				selected.Requests = []*TranscriptRequest{request}
				return &Transcript{Directory: transcript.Directory, Manifest: transcript.Manifest, Sessions: []*TranscriptSession{&selected}}
			}
		}
	}
	t.Fatalf("the %s fixture has no hosted-search request", harness)
	return nil
}

// A notice identifies what the gateway did with the hosted tool, without keeping the query.
func checkHostedSearchNotice(t *testing.T, target *GatewayTarget, api sidecar.GatewayHostedSearchApi, harness, tool string, answered bool) {
	t.Helper()
	notice := target.fronts.HostedSearch().Notice().Snapshot()
	if len(notice.Recent) != 1 {
		t.Fatalf("%s posted %d hosted-search notices, want one", harness, len(notice.Recent))
	}
	entry := notice.Recent[0]
	if entry.Harness != harness || entry.Api != api || entry.Answered != answered || !slices.Equal(entry.Items, []string{tool}) {
		t.Errorf("%s's notice was %+v, want %s with answered=%v", harness, entry, tool, answered)
	}
}
