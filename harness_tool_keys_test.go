//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

import "testing"

// A launch comes after everything its own agent asked for before it, and after what any agent of its workspace writes.
// Another agent's read, however long, holds up no launch (DUE-13, DESIGN-COMPUTE §35.13).
func TestHarnessAgentLaunchKeys(t *testing.T) {
	lead, helper := NewId(), NewId()
	launch := harnessCallKeys(&harnessTestTool{name: HarnessToolAgentLaunch}, []byte(`{"name":"check"}`))
	for _, sample := range []struct {
		agentId Id
		tool    string
		args    string
		waits   bool
	}{
		{agentId: helper, tool: "grep", args: `{"pattern":"needle","path":"archive"}`},
		{agentId: helper, tool: HarnessToolAgentLaunch, args: `{"name":"other"}`},
		{agentId: helper, tool: "write", args: `{"path":"notes.md"}`, waits: true},
		{agentId: helper, tool: "unknown", args: `{}`, waits: true},
		{agentId: lead, tool: "read", args: `{"path":"notes.md"}`, waits: true},
		{agentId: lead, tool: HarnessToolAgentLaunch, args: `{"name":"other"}`, waits: true},
	} {
		keys := harnessCallKeys(&harnessTestTool{name: sample.tool}, []byte(sample.args))
		// the same holds for a call that comes after the launch
		for _, calls := range [][2]struct {
			agentId Id
			keys    []HarnessToolKey
		}{
			{{agentId: sample.agentId, keys: keys}, {agentId: lead, keys: launch}},
			{{agentId: lead, keys: launch}, {agentId: sample.agentId, keys: keys}},
		} {
			queue := &harnessKeyQueue{}
			queue.reserveCall(calls[0].agentId, calls[0].keys, "earlier")
			if later := queue.reserveCall(calls[1].agentId, calls[1].keys, "later"); (len(later.earlier) != 0) != sample.waits {
				t.Errorf("a call touching %v waits for %d calls touching %v, want a wait %t", calls[1].keys, len(later.earlier), calls[0].keys, sample.waits)
			}
		}
	}
	if !harnessAllExclusive([][]HarnessToolKey{launch, launch}) {
		t.Error("a batch of launches no longer runs one at a time")
	}
}
