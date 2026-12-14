//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// Exercise the real daemon builders, one instruction cache entry and
// simultaneous sessions on each transport, with a separately configured ID.
func TestMcpEvsMeterSessionDaemon(t *testing.T) {
	env := newTestEvsRepoEnv(t)
	server := env.server
	const configured = "another.example/evs-read"
	if server.EnableEvsReadExtension(configured) == nil {
		t.Fatal("accepted an empty EVS registration")
	}
	NewDaemonMcpCatalog(server, nil).Install(server)
	if server.EnableEvsReadExtension(configured) == nil {
		t.Fatal("accepted a missing EVS resource")
	}
	env.resources = NewDaemonMcpResources(t.Context(), server)
	env.resources.Install()
	if err := server.EnableEvsReadExtension(configured); err != nil {
		t.Fatal(err)
	}
	env.putWith(env.general, "notes", "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
	env.setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeNetwork), HolderReachable: true})
	for _, version := range []string{"2025-11-25", "2026-07-28"} {
		legacy := testEvsClient(t, env, version, testEvsReadSettings(), false)
		compatible := testEvsClientNamed(t, env, version, configured, testEvsReadSettings(), true)
		testEvsClientRead(t, env, legacy, false)
		testEvsClientRead(t, env, compatible, true)
		testEvsClientRead(t, env, legacy, false)
	}
	choices := map[mcpEvsReadChoice]int{}
	for _, session := range server.Sessions() {
		session.stateLock.Lock()
		binding := session.evsRead
		session.stateLock.Unlock()
		if !binding.bound || binding.pending {
			t.Fatal("no completed agreement on a live session")
		}
		choices[binding.choice]++
	}
	server.stateLock.Lock()
	entries := len(server.instructionsServers)
	server.stateLock.Unlock()
	if entries != 1 || len(choices) != 3 || choices[mcpEvsReadChoice{}] != 2 ||
		choices[mcpEvsReadChoice{enabled: true}] != 1 || choices[mcpEvsReadChoice{enabled: true, discoveredVersion: "2026-07-28"}] != 1 {
		t.Fatalf("cache entries %d, session choices %v", entries, choices)
	}
}

// Invalid settings leave the server available for configuration. A valid
// configuration is immutable, including across instructions cache entries.
func TestMcpEvsMeterSessionConfiguration(t *testing.T) {
	env := newTestEvsToolEnv(t)
	for _, name := range []string{"", "/name", "vendor/", "no-slash", "vendor/two/names", "vendor/white space", "vendor/\x00", "vendor/\xff"} {
		if env.server.EnableEvsReadExtension(name) == nil {
			t.Fatalf("accepted malformed identifier %q", name)
		}
	}
	if err := env.server.EnableEvsReadExtension(testEvsReadExtension); err != nil {
		t.Fatal(err)
	}
	if env.server.EnableEvsReadExtension(testEvsReadExtension) == nil ||
		env.server.EnableEvsReadExtension("another.example/evs-read") == nil {
		t.Fatal("a second configuration replaced the original")
	}
	env.server.ServerFor("other instructions")
	if env.server.EnableEvsReadExtension("another.example/evs-read") == nil {
		t.Fatal("a configuration changed after the first SDK server")
	}
	testEvsClient(t, env, "2025-11-25", testEvsReadSettings(), true)
	frozen := newTestEvsToolEnv(t)
	frozen.server.ServerFor("")
	if frozen.server.EnableEvsReadExtension(testEvsReadExtension) == nil {
		t.Fatal("a serving legacy server was reconfigured")
	}
	testEvsClient(t, frozen, "2026-07-28", testEvsReadSettings(), false)
}

func TestMcpEvsMeterSessionGuards(t *testing.T) {
	env := newTestEvsAgreement(t)
	denied := sidecar.NewId()
	env.tools.repoKinds[denied] = protocol.RepoKind_REPO_KIND_GENERAL
	env.evs.repos[denied] = newFakeMcpEvsRepo()
	conn := env.conn("2026-07-28")
	offer := testMcpLatestMeta()
	offer[gomcp.MetaKeyClientCapabilities] = map[string]any{"extensions": map[string]any{testEvsReadExtension: testEvsReadSettings()}}
	response := conn.call("server/discover", map[string]any{"_meta": offer})
	var answer gomcp.DiscoverResult
	if response.Error != nil || json.Unmarshal(response.Result, &answer) != nil || answer.CacheScope != "private" || answer.TTLMs != 0 ||
		answer.Capabilities == nil || answer.Capabilities.Extensions[testEvsReadExtension] == nil {
		t.Fatalf("discovery %s, error %v", response.Result, response.Error)
	}
	for id, reason := range map[sidecar.Id]string{env.secret: "secret repo", denied: "does not allow"} {
		wantMcpError(t, conn.call("tools/call", map[string]any{
			"_meta": offer, "name": "evs_read", "arguments": map[string]any{"repo": id.String(), "path": "notes"},
		}), McpCodeRefused, reason)
		wantMcpError(t, conn.call("resources/read", map[string]any{
			"_meta": offer, "uri": McpEvsUri(id, "notes"),
		}), McpCodeRefused, reason)
		repo := env.evs.repos[id]
		repo.stateLock.Lock()
		reads := len(repo.readArgs)
		repo.stateLock.Unlock()
		if reads != 0 {
			t.Fatalf("%d reads after refusal", reads)
		}
	}
}

// Deterministic overlap at the SDK call boundary. A failed handshake never
// latches a choice, and a later success retains no peer-owned settings map.
func TestMcpEvsMeterSessionExchange(t *testing.T) {
	env := newTestEvsAgreement(t)
	extension := env.server.evsRead.extension
	session := new(McpSession)
	fields := testEvsReadSettings()
	caps := &gomcp.ClientCapabilities{}
	caps.AddExtension(testEvsReadExtension, fields)
	req := &gomcp.ServerRequest[*gomcp.InitializeParams]{Params: &gomcp.InitializeParams{Capabilities: caps}}
	failed := errors.New("exchange stopped")
	success := func(context.Context, string, gomcp.Request) (gomcp.Result, error) {
		return &gomcp.InitializeResult{Capabilities: &gomcp.ServerCapabilities{}}, nil
	}
	_, err := extension.exchange(t.Context(), session, "initialize", req, func(ctx context.Context, method string, request gomcp.Request) (gomcp.Result, error) {
		if _, ready := session.evsReadChoice(); ready {
			t.Fatal("visible choice before handshake completion")
		}
		if _, err := extension.exchange(ctx, session, method, request, success); err == nil {
			t.Fatal("overlapping handshake was accepted")
		}
		return nil, failed
	})
	if err != failed || session.evsRead.bound || session.evsRead.pending {
		t.Fatal("failed exchange changed the choice")
	}
	result, err := extension.exchange(t.Context(), session, "initialize", req, success)
	if err != nil {
		t.Fatal(err)
	}
	delete(fields, "requiredNullable")
	choice, ready := session.evsReadChoice()
	if !ready || !choice.enabled || !extension.offered(result.(*gomcp.InitializeResult).Capabilities.Extensions) {
		t.Fatal("a completed exchange retained peer-owned settings")
	}
}

// The legacy catalog, capabilities and cache hints are byte-for-byte the same
// when another connection on the configured server uses the new schema.
func TestMcpEvsMeterSessionLegacy(t *testing.T) {
	snapshot := func(env *testEvsToolEnv, agreedPeer bool) []byte {
		t.Helper()
		env.putWith(env.general, "notes", "abc", env.tools.identity.SidecarId, testEvsCleanProvenance())
		env.setStorage(&sidecar.SidecarStorageState{Mode: string(sidecar.StorageModeNetwork), HolderReachable: true})
		legacy := testEvsClient(t, env, "2026-07-28", nil, false)
		if agreedPeer {
			peer := testEvsClient(t, env, "2026-07-28", testEvsReadSettings(), true)
			testEvsClientRead(t, env, peer, true)
		}
		list, err := legacy.ListTools(t.Context(), nil)
		if err != nil {
			t.Fatal(err)
		}
		resource, err := legacy.ReadResource(t.Context(), &gomcp.ReadResourceParams{URI: McpEvsUri(env.general, "notes")})
		if err != nil || len(resource.Contents) != 1 {
			t.Fatalf("legacy resource %v, %v", resource, err)
		}
		testEvsReadCount(t, json.RawMessage(resource.Contents[0].Text), "3")
		raw, err := json.Marshal([]any{legacy.InitializeResult().Capabilities, list, resource.Cacheable})
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	baseline := snapshot(newTestEvsToolEnv(t), false)
	if !bytes.Equal(baseline, snapshot(newTestEvsAgreement(t), true)) {
		t.Fatal("enabling the extension changed a legacy response")
	}
}
