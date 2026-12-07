//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import "testing"

// TestEvsWriteHarnessConfigInstallGuidance checks the refusal returned by the MCP tool.
func TestEvsWriteHarnessConfigInstallGuidance(t *testing.T) {
	env := newTestEvsToolEnv(t)
	conn := env.conn("2025-11-25")
	response := env.callTool(conn, "2025-11-25", "evs_write", map[string]any{
		"repo":         env.vault.String(),
		"path":         "harness/config.json",
		"content":      "{}",
		"base_version": 0,
	})
	wantMcpError(t, response, McpCodeRefused, "MCP never writes the vault's harness config: run ur install in your own terminal")
	vault := env.evs.repos[env.vault]
	vault.stateLock.Lock()
	defer vault.stateLock.Unlock()
	if len(vault.writeArgs) != 0 || len(vault.atTips) != 0 {
		t.Fatal("the refused write reached the vault")
	}
}
