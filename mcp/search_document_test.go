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

// A search handler whose search_agents answers one group of hit.
type testMcpSearchOfHit struct {
	testMcpSearch
	hit *sidecar.SearchToolHit
}

func (self *testMcpSearchOfHit) Agents(context.Context, *sidecar.SearchToolEnv, *sidecar.SearchAgentsToolArgs) (*sidecar.SearchAgentsToolResult, error) {
	return &sidecar.SearchAgentsToolResult{
		Groups:   []*sidecar.SearchToolGroup{{Key: "one", Trust: "own", HitCount: 1, Top: []*sidecar.SearchToolHit{self.hit}}},
		Complete: true, Trust: "own",
	}, nil
}

// Exercise the actual tool calls and error shaping. No source field or document label can assert authority.
func TestSearchDocumentNeedsLocalProof(t *testing.T) {
	const key = "0123456789abcdef0123456789abcdef"
	const version = "2025-06-18"
	search := &testMcpSearchOfHit{}
	env := newTestSearchToolEnv(t, search)
	hit := testMcpSearchHit("own")
	hit.Network = env.networkId.String()
	hit.Doc.Key = key
	hit.Ref = sidecar.NewId().String()
	search.hit = hit
	search.answer = func(context.Context, *sidecar.SearchToolEnv, *sidecar.SearchToolArgs) (*sidecar.SearchToolResult, error) {
		return &sidecar.SearchToolResult{
			Hits:     []*sidecar.SearchToolHit{hit},
			Coverage: []*sidecar.SearchToolCoverage{{RepoId: hit.RepoId, RefId: hit.Ref, State: "searched", IndexedThrough: 1}},
			Status:   sidecar.SearchToolStatus{Complete: true, Trust: "own"},
		}, nil
	}
	conn := env.conn(version)
	for _, call := range []struct {
		tool      string
		arguments map[string]any
	}{{tool: "search", arguments: map[string]any{"query": "limiter"}}, {tool: "search_agents", arguments: map[string]any{"task": "limiter"}}} {
		response := env.callTool(conn, version, call.tool, call.arguments)
		wantMcpError(t, response, McpCodeResultRefused, "credential")
		wire, err := json.Marshal(response)
		if err != nil || strings.Contains(string(wire), key) || len(response.Result) > 0 && string(response.Result) != "null" {
			t.Fatalf("a refused %s returned document bytes", call.tool)
		}
	}
	if env.network.runs.Tainted(env.runId) || len(env.sink.sunk()) != 0 {
		t.Fatal("the refused read caused a write")
	}
}
