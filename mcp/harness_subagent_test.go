//go:build !js && !ios && !android && !sdk_mobile_bind

// The subagent's admission (DESIGN-MCP.md §51.11; D-AG-24; AGENT-28's step 1, AGENT-29's step 3 and AGENT-30, on the
// admission alone until the second pass's run tools call it).

package mcp

import (
	"context"
	"errors"
	"testing"
)

// The network's usable models: local and tee ones, and a plan model outside limited_use runs.
type testSubagentModels struct{}

func (testSubagentModels) Usable(ctx context.Context, model string, limitedUse bool) error {
	switch model {
	case "local:scripted", "tee:model", "harness:claude-opus":
		return nil
	case "plan:chatgpt":
		if limitedUse {
			return errors.New("a person's plan is never used in a limited_use run")
		}
		return nil
	}
	return errors.New("no grant reaches this model server")
}

func TestAdmitMcpSubagent(t *testing.T) {
	ctx := context.Background()
	claude := &McpSubagentAsker{Agent: "builder", Harness: "claude", OfferedModels: []string{"harness:claude-opus"}}

	// on this device: W, tainted from its start, its record naming the asker
	start, err := AdmitMcpSubagent(ctx, &McpSubagentRequest{Harness: "ur", Task: "summarize", Model: "local:scripted"}, claude, testSubagentModels{}, 0)
	if err != nil {
		t.Fatal(err)
	}
	if start.Tier != McpTierWrite || start.OutwardKind != 0 || !start.Tainted || start.Depth != 1 || start.Asker.Agent != "builder" || start.Asker.Harness != "claude" {
		t.Errorf("this device: %+v", start)
	}
	// on the enclave (which implies harness ur) or another device: O, kind 24
	for _, on := range []string{McpSubagentOnEnclave, "desktop"} {
		request := &McpSubagentRequest{Task: "summarize", Model: "tee:model", On: on}
		if on != McpSubagentOnEnclave {
			request.Harness = "ur"
		}
		if !McpSubagentRequested(request) {
			t.Fatalf("%s isn't a subagent request", on)
		}
		start, err := AdmitMcpSubagent(ctx, request, claude, testSubagentModels{}, 0)
		if err != nil {
			t.Fatal(err)
		}
		if start.Tier != McpTierOutward || start.OutwardKind != 24 || !start.Tainted || start.Request.Harness != "ur" {
			t.Errorf("on %s: %+v", on, start)
		}
	}
	if McpSubagentRequested(&McpSubagentRequest{Harness: "claude", Model: "harness:claude-opus"}) {
		t.Error("a run on another harness's session is a subagent request")
	}

	refusals := []struct {
		name    string
		request *McpSubagentRequest
		asker   *McpSubagentAsker
		want    error
	}{
		{"the asker's own model", &McpSubagentRequest{Harness: "ur", Task: "t", Model: "harness:claude-opus"}, claude, ErrMcpSubagentAskerOffers},
		{"past the depth", &McpSubagentRequest{Harness: "ur", Task: "t", Model: "local:scripted"},
			&McpSubagentAsker{Agent: "sub", Harness: "ur", Depth: 2}, ErrMcpSubagentTooDeep},
		{"an ungranted model server", &McpSubagentRequest{Harness: "ur", Task: "t", Model: "server:ungranted"}, claude, ErrMcpSubagentModelUnusable},
		{"a plan in a limited_use run", &McpSubagentRequest{Harness: "ur", Task: "t", Model: "plan:chatgpt", LimitedUse: true}, claude, ErrMcpSubagentModelUnusable},
		{"another harness on the enclave", &McpSubagentRequest{Harness: "codex", Task: "t", Model: "tee:model", On: "enclave"}, claude, ErrMcpSubagentNotUr},
		{"no task", &McpSubagentRequest{Harness: "ur", Model: "tee:model"}, claude, ErrMcpSubagentNoTask},
	}
	for _, refusal := range refusals {
		if _, err := AdmitMcpSubagent(ctx, refusal.request, refusal.asker, testSubagentModels{}, 0); !errors.Is(err, refusal.want) {
			t.Errorf("%s: %v, want %v", refusal.name, err, refusal.want)
		}
	}

	// a subagent's own subagent is allowed to the depth: 1 asks for 2 under the default; a setting of 3 allows 3
	if start, err := AdmitMcpSubagent(ctx, &McpSubagentRequest{Harness: "ur", Task: "t", Model: "local:scripted"}, &McpSubagentAsker{Harness: "ur", Depth: 1}, testSubagentModels{}, 0); err != nil || start.Depth != 2 {
		t.Errorf("depth 2: %+v %v", start, err)
	}
	if _, err := AdmitMcpSubagent(ctx, &McpSubagentRequest{Harness: "ur", Task: "t", Model: "local:scripted"}, &McpSubagentAsker{Harness: "ur", Depth: 2}, testSubagentModels{}, 3); err != nil {
		t.Errorf("depth 3 under a setting of 3: %v", err)
	}
}
