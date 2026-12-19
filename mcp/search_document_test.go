//go:build !js && !ios && !android && !sdk_mobile_bind

// A synthetic search handler can copy every visible field in a response. Only the authenticated host's
// local search has proof of the public document identifier (QD-2160).
package mcp

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// Exercise the actual tool call and error shaping. No source field or document label can assert authority.
func TestSearchDocumentNeedsLocalProof(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	const version = "2025-06-18"
	search := &testMcpSearch{}
	env := newTestSearchToolEnv(t, search)
	hit := testMcpSearchHit("own")
	hit.Network = env.networkId.String()
	hit.Doc.Key = key
	hit.Ref = sidecar.NewId().String()
	search.answer = func(context.Context, *sidecar.SearchToolEnv, *sidecar.SearchToolArgs) (*sidecar.SearchToolResult, error) {
		return &sidecar.SearchToolResult{
			Hits:     []*sidecar.SearchToolHit{hit},
			Coverage: []*sidecar.SearchToolCoverage{{RepoId: hit.RepoId, RefId: hit.Ref, State: "searched", IndexedThrough: 1}},
			Status:   sidecar.SearchToolStatus{Complete: true, Trust: "own"},
		}, nil
	}
	response := env.callTool(env.conn(version), version, "search", map[string]any{"query": "limiter"})
	wantMcpError(t, response, McpCodeResultRefused, "credential")
	wire, err := json.Marshal(response)
	if err != nil || strings.Contains(string(wire), key) || len(response.Result) > 0 && string(response.Result) != "null" {
		t.Fatal("a refused search returned document bytes")
	}
	if env.network.runs.Tainted(env.runId) || len(env.sink.sunk()) != 0 {
		t.Fatal("the refused read caused a write")
	}
}
