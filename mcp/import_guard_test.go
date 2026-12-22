//go:build !js && !ios && !android && !sdk_mobile_bind

// Check import admission through a registered MCP catalogue.
package mcp

import (
	"context"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/protocol"
)

// A dedicated import with no available authorization must stay locked.
type testMcpImportNetwork struct {
	*fakeMcpToolNetwork
}

// The enrolled host has lost its current signed authority.
func (self *testMcpImportNetwork) ProgramImportWrites() *sidecar.ProgramImportWrites {
	return &sidecar.ProgramImportWrites{}
}

// The floor of a daemon that holds an enclave reads its sponsor's settings, which takes the call's own context.
func (self *testMcpImportNetwork) McpModelFloor(ctx context.Context, networkId sidecar.Id) (sidecar.ComputeModelRule, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return self.fakeMcpToolNetwork.McpModelFloor(ctx, networkId)
}

// A known ordinary repository needs no private crossing. A mixed
// result, unknown identity or grouped private hit still needs one.
func TestProgramImportToolAdmissionSearch(t *testing.T) {
	network := newFakeMcpToolNetwork(nil)
	open, vault := sidecar.NewId(), sidecar.NewId()
	network.repoKinds[open] = protocol.RepoKind_REPO_KIND_GENERAL
	network.repoKinds[vault] = protocol.RepoKind_REPO_KIND_VAULT
	file := &sidecar.SearchToolHit{RepoId: open.String(), Doc: sidecar.SearchToolDoc{Type: "file"}}
	page := &sidecar.SearchToolResult{Hits: []*sidecar.SearchToolHit{file}}
	if mcpImportPrivateHits(network, page) {
		t.Fatal("held an ordinary result")
	}
	for _, hit := range []*sidecar.SearchToolHit{
		{RepoId: vault.String(), Doc: sidecar.SearchToolDoc{Type: "file"}},
		{RepoId: "invalid", Doc: sidecar.SearchToolDoc{Type: "file"}},
		{Doc: sidecar.SearchToolDoc{Type: "message"}},
		nil,
	} {
		page.Groups = []*sidecar.SearchToolGroup{{Top: []*sidecar.SearchToolHit{file, hit}}}
		if !mcpImportPrivateHits(network, page) || !mcpImportPrivateHits(network, &sidecar.SearchAgentsToolResult{Groups: page.Groups}) {
			t.Fatal("group bypassed private crossing")
		}
	}
}

// Exercise the actual registered catalogue and binder. The failure is
// independent of the catalogue tier, even for an ordinary read. A refused
// read is checked against the floor once more, and leaves the daemon serving.
func TestProgramImportToolAdmission(t *testing.T) {
	env := newTestToolEnv(t)
	env.daemon.hostNetwork(env.networkId, &testMcpImportNetwork{fakeMcpToolNetwork: env.tools})
	version := "2026-07-28"
	conn := env.conn(version)
	for _, name := range []string{"test_read", "test_write", "test_act"} {
		response := env.callTool(conn, version, name, map[string]any{"text": "private"})
		if response.Error == nil || response.Error.Code != McpCodeRefused {
			t.Fatalf("%s escaped unavailable import review %+v", name, response.Error)
		}
	}
}
