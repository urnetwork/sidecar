//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

// Exercise the actual Harness scheduler and fake clock. Only the
// workspace effect is observed by a fixture instead of editing disk.
package sidecar

import (
	"context"
	"sync/atomic"
	"testing"
)

// Keep the policy, tool registry and run state in the normal Harness.
type fileEditTestNetwork struct {
	*harnessTestNetwork
	registry *fileEditors
}

// The device and workspace must still match this fixture's editor.
func (self *fileEditTestNetwork) activeFileEdits() *fileEditors { return self.registry }

// An editor release wakes exactly the requested write. The original
// deadline and an explicit withdrawal both block a late release.
func TestFileEditorParkedWriter(t *testing.T) {
	const stopped HarnessParkedOutcome = "stopped"
	for _, want := range []HarnessParkedOutcome{HarnessParkedRan, HarnessParkedExpired, HarnessParkedWithdrawn, stopped} {
		var effects atomic.Int32
		tool := harnessLoopTool("write", "", HarnessToolTierWrite, func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			effects.Add(1)
			return &HarnessToolResult{Text: "saved", Trust: HarnessToolTrusted}, nil
		})
		network := &fileEditTestNetwork{harnessTestNetwork: newHarnessTestNetwork(), registry: &fileEditors{sessions: map[string]*fileOpenSession{}}}
		world := newHarnessTestWorld(t, nil, map[string]*HarnessToolSpec{"write": tool}, &HarnessArgs{Network: network})
		agent := world.agent(t, nil)
		log := harnessCollect(t, agent)
		held := &fileOpenSession{device: network.identity.SidecarId, holdKey: fileHoldKey{workspace: agent.(*harnessAgent).workspace, path: "notes.md"}}
		network.registry.sessions["editor"] = held
		network.registry.hold(held, true)
		world.router.script(harnessToolsCall([3]string{"put", "write", `{"path":"notes.md","content":"next"}`}), harnessTextCall("waiting"), harnessTextCall("finished"))
		harnessPromptIdle(t, agent, "write the note")
		queued := log.until(t, HarnessEventCallParked)
		view := queued[len(queued)-1].ParkedCall()
		limit := DefaultFileEditorSettings().ParkTimeout
		if view == nil || view.Row != "K-102" || view.Need != HarnessNeedFile || view.NeedOf != "notes.md" || view.ApprovalId != (Id{}) || !view.Expires.Equal(world.clock.Now().Add(limit)) || effects.Load() != 0 {
			t.Fatalf("unprotected write %+v", view)
		}
		log.until(t, HarnessEventAgentSettled)
		if err := agent.WaitForIdle(t.Context()); err != nil {
			t.Fatal(err)
		}
		var count int32
		switch want {
		case HarnessParkedRan:
			count = 1
		case HarnessParkedExpired:
			world.clock.Advance(limit)
		case HarnessParkedWithdrawn:
			if _, withdrawn := world.harness.parked.withdraw(view.AgentId, view.RunId, view.Id, Id{}); !withdrawn {
				t.Fatal("parked write could not be withdrawn")
			}
		case stopped:
			// the editor's release would run it, with nobody asked
			agent.Abort()
			want = HarnessParkedWithdrawn
		}
		network.registry.hold(held, false)
		resumed := log.until(t, HarnessEventCallResumed)
		answer := resumed[len(resumed)-1].ParkedCall()
		if want == HarnessParkedWithdrawn {
			agent.(*harnessAgent).parkedWorkers.Wait()
		}
		if answer == nil || answer.Id != view.Id || answer.Outcome != want || effects.Load() != count {
			t.Fatalf("resolution %+v with %d effects", answer, effects.Load())
		}
		if want != HarnessParkedWithdrawn {
			log.until(t, HarnessEventAgentSettled)
		}
	}
}
