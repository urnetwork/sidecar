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

// A search's answer whose proof of its document ids holds, or ended on its way to the caller.
type testMcpProofAnswer struct {
	Key   string `json:"key"`
	ended bool
}

func (self *testMcpProofAnswer) ProofEnded() bool {
	return self.ended
}

// FIND-1. What a search read can change after it answered and before its answer goes out, as when an entry of the record
// comes in, and the proof of its document ids ends with that. The search begins anew, and is not refused for ids that
// look like a secret. One that ends each time, and a page of a cursor, say that the search ended. An answer whose proof
// didn't end is refused as before.
func TestSearchBeginsAnewWhereItsProofEndedBeforeDelivery(t *testing.T) {
	const secret, plain = "0123456789abcdef0123456789abcdef", "00"
	const version = "2025-06-18"
	answers, asked := []*testMcpProofAnswer{}, 0
	answer := func(ctx context.Context) (*testMcpProofAnswer, error) {
		asked += 1
		return answers[min(asked, len(answers))-1], nil
	}
	access := func() ([]McpAccess, error) { return nil, nil }
	env := newTestToolEnvWith(t, func(catalog *McpCatalog) {
		AddTool(catalog, &McpToolSpec[sidecar.SearchToolArgs]{Name: "proof_search", Tier: McpTierRead, Description: "A search of this test.",
			Access: func(*McpCall, *sidecar.SearchToolArgs) ([]McpAccess, error) { return access() },
		}, func(ctx context.Context, call *McpCall, in *sidecar.SearchToolArgs, result *McpResult) (*testMcpProofAnswer, error) {
			return answer(ctx)
		})
		AddTool(catalog, &McpToolSpec[sidecar.SearchAgentsToolArgs]{Name: "proof_search_agents", Tier: McpTierRead, Description: "Another search of this test.",
			Access: func(*McpCall, *sidecar.SearchAgentsToolArgs) ([]McpAccess, error) { return access() },
		}, func(ctx context.Context, call *McpCall, in *sidecar.SearchAgentsToolArgs, result *McpResult) (*testMcpProofAnswer, error) {
			return answer(ctx)
		})
	})
	conn := env.conn(version)
	ended, fresh := &testMcpProofAnswer{Key: secret, ended: true}, &testMcpProofAnswer{Key: plain}
	limit := 1 + sidecar.DefaultSearchToolSettings().RestartCount
	for _, row := range []struct {
		name      string
		tool      string
		arguments map[string]any
		answers   []*testMcpProofAnswer
		want      int
		code      int64
	}{
		{name: "it ended once", tool: "proof_search", arguments: map[string]any{"query": "limiter"}, answers: []*testMcpProofAnswer{ended, fresh}, want: 2},
		{name: "it ended twice", tool: "proof_search_agents", arguments: map[string]any{"task": "limiter"}, answers: []*testMcpProofAnswer{ended, ended, fresh}, want: 3},
		{name: "it ends each time", tool: "proof_search_agents", arguments: map[string]any{"task": "limiter"}, answers: []*testMcpProofAnswer{ended}, want: limit, code: McpCodeFailedPrecondition},
		{name: "a cursor's page", tool: "proof_search", arguments: map[string]any{"cursor": "next"}, answers: []*testMcpProofAnswer{ended, fresh}, want: 1, code: McpCodeFailedPrecondition},
		{name: "nothing changed", tool: "proof_search", arguments: map[string]any{"query": "limiter"}, answers: []*testMcpProofAnswer{{Key: secret}, fresh}, want: 1, code: McpCodeResultRefused},
	} {
		answers, asked = row.answers, 0
		response := env.callTool(conn, version, row.tool, row.arguments)
		switch {
		case asked != row.want:
			t.Errorf("%s: it searched %d times, want %d", row.name, asked, row.want)
		case row.code == 0 && (response.Error != nil || !strings.Contains(string(response.Result), `"key":"`+plain+`"`)):
			t.Errorf("%s: the answer is %s, %+v", row.name, response.Result, response.Error)
		case row.code != 0 && (response.Error == nil || response.Error.Code != row.code || strings.Contains(string(response.Result), secret)):
			t.Errorf("%s: the answer is %s, %+v, want error %d", row.name, response.Result, response.Error, row.code)
		}
	}
}
