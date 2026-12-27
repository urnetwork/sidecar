//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

func TestHarnessExactAgentConfigToolsKeepApprovalScope(t *testing.T) {
	checkHarnessAgentConfigTools(t, "apps/example/GEMINI.md", "apps/example/.github/copilot-instructions.md", "apps/example/claude.md")
}

func TestHarnessAgentConfigDirectoryToolsKeepApprovalScope(t *testing.T) {
	checkHarnessAgentConfigTools(t, ".agents/skills/x/SKILL.md", "apps/example/.github/hooks/local/start.json")
}

// A shared repo's write and delete reach the gate and stop on denial. The same personal edits run directly.
func checkHarnessAgentConfigTools(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		t.Logf("checking approval scope for %q", path)
		network := newHarnessTestNetwork()
		gate := &testRecordingGate{answer: ErrSidecarGateDenied}
		world := newHarnessDesignTestWorld(t, network, gate, nil)
		sharedId, shared := network.addRepo(protocol.RepoKind_REPO_KIND_GENERAL)
		personalId, personal := network.addRepo(protocol.RepoKind_REPO_KIND_VAULT)
		signer := NewId()
		shared.put(path, "Existing instructions.", signer, nil)
		personal.put(path, "Existing instructions.", signer, nil)
		operations := []struct {
			name string
			kind SidecarActionKind
		}{
			{name: HarnessToolEvsWrite, kind: SidecarActionAgentConfigWrite},
			{name: HarnessToolEvsDelete, kind: SidecarActionAgentConfigDelete},
		}
		for i, op := range operations {
			remove := op.kind == SidecarActionAgentConfigDelete
			call := func(repoId Id, base uint64) (*HarnessToolResult, error) {
				args := map[string]any{"repo": repoId.String(), "path": path, "base_version": base}
				if !remove {
					args["content"] = "Use the project formatter."
				}
				encoded, err := json.Marshal(args)
				if err != nil {
					t.Fatalf("for %q, encode %s arguments: %v", path, op.name, err)
				}
				return world.call(t, op.name, string(encoded))
			}
			if _, err := call(sharedId, 3); !errors.Is(err, ErrSidecarGateDenied) {
				t.Fatalf("for %q, shared %s: want gate denial, got %v", path, op.name, err)
			}
			if len(gate.actions) != i+1 || len(shared.written()) != 0 || len(network.effects) != i+1 || network.effects[i].runs != 0 {
				t.Fatalf("for %q, shared %s did not stop before writing", path, op.name)
			}
			action := gate.actions[i]
			stored, err := ParseStoredCanonicalAction(action.Canonical)
			if err != nil {
				t.Fatalf("for %q, read the shared %s action: %v", path, op.name, err)
			}
			if action.Kind != op.kind || stored.Action.GetPath() != path || stored.Action.GetBaseVersion() != 3 ||
				!bytes.Equal(stored.Action.GetRepoId(), sharedId.Bytes()) || network.effects[i].effect.Remove != remove {
				t.Fatalf("for %q, shared %s reached the gate with the wrong action: %+v", path, op.name, stored.Action)
			}

			result, err := call(personalId, uint64(3+i))
			if err != nil {
				t.Fatalf("for %q, personal %s failed: %v", path, op.name, err)
			}
			out := &harnessEvsWriteOut{}
			harnessDesignTestEnvelope(t, result, out)
			writes := personal.written()
			if out.Status != "written" || len(gate.actions) != i+1 || len(writes) != i+1 ||
				len(writes[i].Writes) != 1 || writes[i].Writes[0].Path != path || writes[i].Writes[0].Remove != remove {
				t.Fatalf("for %q, personal %s did not keep its ordinary write path", path, op.name)
			}
		}
	}
}
