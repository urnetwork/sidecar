//go:build !js && !ios && !android && !sdk_mobile_bind

package mcp

import (
	"bytes"
	"testing"

	"github.com/urnetwork/sidecar"
)

func TestMcpExactAgentConfigToolsKeepApprovalScope(t *testing.T) {
	checkMcpAgentConfigTools(t, "apps/example/GEMINI.md", "apps/example/.github/copilot-instructions.md", "apps/example/claude.md")
}

func TestMcpAgentConfigDirectoryToolsKeepApprovalScope(t *testing.T) {
	checkMcpAgentConfigTools(t, ".agents/skills/x/SKILL.md", "apps/example/.copilot/hooks/local/start.json")
}

// Both shared edits wait for the person's decision. The same personal edits run directly.
func checkMcpAgentConfigTools(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		t.Logf("checking approval scope for %q", path)
		env := newTestEvsToolEnv(t)
		conn := env.conn("2025-11-25")
		signer := sidecar.NewId()
		env.put(env.general, path, "Existing instructions.", signer)
		env.put(env.vault, path, "Existing instructions.", signer)
		env.evs.repos[env.vault].keepAs = &signer
		operations := []struct {
			name string
			kind sidecar.SidecarActionKind
		}{
			{name: "evs_write", kind: sidecar.SidecarActionAgentConfigWrite},
			{name: "evs_delete", kind: sidecar.SidecarActionAgentConfigDelete},
		}
		for i, op := range operations {
			remove := op.kind == sidecar.SidecarActionAgentConfigDelete
			call := func(repoId sidecar.Id, base uint64) *mcpEvsWriteOut {
				args := map[string]any{"repo": repoId.String(), "path": path, "base_version": base}
				if !remove {
					args["content"] = "Use the project formatter."
				}
				out := &mcpEvsWriteOut{}
				testViewData(t, env.callTool(conn, "2025-11-25", op.name, args), out)
				return out
			}
			out := call(env.general, 3)
			if out.Status != "approval_pending" || out.ApprovalId == "" || len(env.evs.actions) != i+1 ||
				len(env.evs.effects) != i+1 || len(env.evs.repos[env.general].writes) != 0 {
				t.Fatalf("for %q, shared %s did not wait for approval before writing: %+v", path, op.name, out)
			}
			action := env.evs.actions[i]
			stored, err := sidecar.ParseStoredCanonicalAction(action.Canonical)
			if err != nil {
				t.Fatalf("for %q, read the shared %s action: %v", path, op.name, err)
			}
			if action.Kind != op.kind || stored.Action.GetPath() != path || stored.Action.GetBaseVersion() != 3 ||
				!bytes.Equal(stored.Action.GetRepoId(), env.general.Bytes()) || env.evs.effects[i].Remove != remove {
				t.Fatalf("for %q, shared %s reached the gate with the wrong action: %+v", path, op.name, stored.Action)
			}

			out = call(env.vault, uint64(3+i))
			writes := env.evs.repos[env.vault].writes
			if out.Status != "written" || len(env.evs.actions) != i+1 || len(writes) != i+1 ||
				writes[i].Path != path || writes[i].Remove != remove {
				t.Fatalf("for %q, personal %s did not keep its ordinary write path: %+v", path, op.name, out)
			}
		}
	}
}
