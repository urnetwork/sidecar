//go:build sidecar_e2e && sidecar_search_diagnostics && !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
)

// The ordinary DTO still crosses the stock catalog. This synthetic content responder has no signed local
// document proof, even when it uses the same identifier shape as FL-4's enrolled index (QD-2160). What is delivered has
// its ids as every tool writes them. The withheld document ids have the 32 digits that the index keeps.
func TestMcpDeliversOrdinarySearchMetadata(t *testing.T) {
	const version = "2025-11-25"
	const hitId = "dGVzdC1zdXJ2ZXktaGl0IQ"
	for _, row := range []struct {
		name       string
		docKey     string
		credential bool
		unproven   bool
	}{
		{name: "ordinary_repeated_bytes", docKey: sidecar.ToolIdTextOf("01020304010203040102030401020304")},
		{name: "ordinary_opaque_id", docKey: "91b4c7a6d850fe320b2e41c05893fa76", unproven: true},
		{name: "synthetic_credential", docKey: "01020304010203040102030401020304", credential: true},
		{name: "unproven_with_credential", docKey: "91b4c7a6d850fe320b2e41c05893fa76", credential: true, unproven: true},
	} {
		hit := &sidecar.SearchToolHit{
			HitId: hitId, Repo: "id:" + (sidecar.Id{1}).String(), Network: (sidecar.Id{2}).String(),
			RefId: (sidecar.Id{3}).String(), Doc: sidecar.SearchToolDoc{Type: "entry", Key: row.docKey},
			Version: 4, Time: "2026-11-05T07:12:09Z", Kind: "claim", Match: "confirmed", By: "field",
			Partition: "current", Trust: "own", Source: "content",
			Fields:  map[string]string{"title": "Sanderling survey", "writer": (sidecar.Id{4}).String()},
			Snippet: "Survey the east bank at low tide.",
			Open:    &sidecar.SearchToolOpen{Tool: "record_query", Arguments: map[string]any{"hit": hitId}},
		}
		if row.credential {
			hit.Snippet = string(testToolCredential)
		}
		search := &testMcpSearchDelivery{
			hit: hit, agent: (sidecar.Id{5}).String(), member: (sidecar.Id{6}).String(),
		}
		search.answer = func(_ context.Context, _ *sidecar.SearchToolEnv, _ *sidecar.SearchToolArgs) (*sidecar.SearchToolResult, error) {
			return &sidecar.SearchToolResult{
				Hits: []*sidecar.SearchToolHit{hit}, Coverage: []*sidecar.SearchToolCoverage{{
					Repo: hit.Repo, RefId: hit.RefId, State: "searched",
				}},
				Counts: sidecar.SearchToolCounts{Confirmed: 1, Repos: 1},
				Status: sidecar.SearchToolStatus{Complete: true, Trust: "own"},
			}, nil
		}
		env := newTestSearchToolEnv(t, search)
		conn := env.conn(version)
		// Each row's verdict on each tool is its own, as each subtest's was: a failed one is reported, naming its row and
		// tool, and the rest still run.
		check := func(tool string, arguments map[string]any, readHit func(json.RawMessage) *sidecar.SearchToolHit) {
			t.Helper()
			before := len(search.recorded())
			response := env.callTool(conn, version, tool, arguments)
			if len(search.recorded()) != before+1 {
				t.Errorf("%s, %s: the MCP request did not reach the search handler", row.name, tool)
				return
			}
			if row.credential || row.unproven {
				if response.Error == nil || response.Error.Code != McpCodeResultRefused ||
					(len(response.Result) != 0 && string(response.Result) != "null") || strings.Contains(response.Error.Message, string(testToolCredential)) ||
					strings.Contains(string(response.Error.Data), string(testToolCredential)) ||
					strings.Contains(response.Error.Message, row.docKey) || strings.Contains(string(response.Error.Data), row.docKey) {
					t.Errorf("%s, %s: a search result without delivery authority was not withheld safely", row.name, tool)
				}
				return
			}
			if response.Error != nil {
				t.Errorf("%s, %s: ordinary search metadata was refused at the MCP boundary, code %d", row.name, tool, response.Error.Code)
				return
			}
			testValidateWire(t, version, response.Result)
			envelope := testEnvelopeOf(t, response)
			if envelope.Trust != McpTrustOwn || envelope.Source != tool || envelope.Truncated ||
				!reflect.DeepEqual(readHit(envelope.Data), hit) {
				t.Errorf("%s, %s: the result did not retain its typed metadata, display fields and open action", row.name, tool)
			}
		}
		check("search", map[string]any{"query": "sanderling"}, func(data json.RawMessage) *sidecar.SearchToolHit {
			var result sidecar.SearchToolResult
			if err := json.Unmarshal(data, &result); err != nil || !result.Status.Complete ||
				len(result.Hits) != 1 || result.Counts.Confirmed != 1 || len(result.Coverage) != 1 ||
				result.Coverage[0] == nil || result.Coverage[0].Repo != hit.Repo ||
				result.Coverage[0].RefId != hit.RefId || result.Coverage[0].State != "searched" {
				return nil
			}
			return result.Hits[0]
		})
		check("search_agents", map[string]any{"task": "sanderling"}, func(data json.RawMessage) *sidecar.SearchToolHit {
			var result sidecar.SearchAgentsToolResult
			if err := json.Unmarshal(data, &result); err != nil || !result.Complete ||
				result.Counts.Confirmed != 1 || len(result.Groups) != 1 || result.Groups[0] == nil ||
				!result.Groups[0].Active || result.Groups[0].AgentId != search.agent ||
				result.Groups[0].Device != hit.Fields["writer"] || result.Groups[0].Member != search.member ||
				result.Groups[0].Key != search.groupKey() ||
				result.Groups[0].HitCount != 1 || len(result.Groups[0].Top) != 1 {
				return nil
			}
			return result.Groups[0].Top[0]
		})
		if env.network.runs.Tainted(env.runId) || len(env.sink.sunk()) != 0 {
			t.Errorf("%s: a read-only search changed the run or recorded a write", row.name)
		}
	}
}

type testMcpSearchDelivery struct {
	testMcpSearch
	hit           *sidecar.SearchToolHit
	agent, member string
}

func (self *testMcpSearchDelivery) groupKey() string {
	return self.hit.Network + "/" + self.hit.Fields["writer"] + "/id:" + self.agent
}

func (self *testMcpSearchDelivery) Agents(_ context.Context, env *sidecar.SearchToolEnv, _ *sidecar.SearchAgentsToolArgs) (*sidecar.SearchAgentsToolResult, error) {
	self.stateLock.Lock()
	self.envs = append(self.envs, env)
	self.stateLock.Unlock()
	return &sidecar.SearchAgentsToolResult{
		Groups: []*sidecar.SearchToolGroup{{
			Key: self.groupKey(), AgentId: self.agent,
			Device: self.hit.Fields["writer"], Member: self.member, Trust: "own", Active: true, HitCount: 1,
			Top: []*sidecar.SearchToolHit{self.hit},
		}},
		Counts:   sidecar.SearchToolCounts{Confirmed: 1, Repos: 1},
		Complete: true, Trust: "own",
	}, nil
}
