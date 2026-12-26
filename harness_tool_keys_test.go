//go:build !ios_extension && !sidecar_http && !js && !ios && !android && !sdk_mobile_bind

package sidecar

// The keys that order a run's tool calls (harness_tool_keys.go).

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

// A wait for an agent comes after its own agent's calls. It holds up nothing the agent it waits for does, or the two
// would wait for each other until the wait's deadline (THR-13, DESIGN-COMPUTE §34.6).
func TestHarnessAgentWaitKeys(t *testing.T) {
	lead, child := NewId(), NewId()
	for _, args := range []string{`{"agent":"child"}`, `{"agents":["child"],"mode":"all"}`} {
		wait := harnessCallKeys(&harnessTestTool{name: HarnessToolAgentWait}, []byte(args))
		for _, sample := range []struct {
			agentId Id
			tool    string
			args    string
			waits   bool
		}{
			{agentId: child, tool: harnessToolUr, args: `{"command":"git -C client commit -m Change"}`},
			{agentId: child, tool: harnessToolBash, args: `{"command":"make"}`},
			{agentId: child, tool: "write", args: `{"path":"notes.md"}`},
			{agentId: lead, tool: harnessToolUr, args: `{"command":"git commit -m Change"}`, waits: true},
		} {
			queue := &harnessKeyQueue{}
			queue.reserveCall(lead, wait, "wait")
			keys := harnessCallKeys(&harnessTestTool{name: sample.tool}, []byte(sample.args))
			if later := queue.reserveCall(sample.agentId, keys, "later"); (len(later.earlier) != 0) != sample.waits {
				t.Errorf("a call touching %v waits for %d calls touching %v, want a wait %t", keys, len(later.earlier), wait, sample.waits)
			}
		}
	}
}

// A call whose effect is the turn's own waits for no job and no other agent of its workspace, and holds neither up: a
// child that shares its parent's workspace loads a tool while the parent's build runs, and an agent whose question waits
// for the person stops nobody's work (HSTR-8, DESIGN-COMPUTE §34.6).
func TestHarnessTurnWideCallKeys(t *testing.T) {
	lead, child := NewId(), NewId()
	build := harnessCallKeys(&harnessTestTool{name: harnessToolBash}, []byte(`{"command":"cd config && make check"}`))
	unknown := harnessCallKeys(&harnessTestTool{name: "unknown"}, []byte(`{}`))
	for _, tool := range []HarnessTool{&harnessToolsLoadTool{}, &harnessAskPersonTool{}, &harnessContextEditTool{}, &harnessWorkTool{}} {
		turn := harnessCallKeys(tool, []byte(`{}`))
		for _, work := range [][]HarnessToolKey{build, unknown} {
			for _, agentId := range []Id{lead, child} {
				for _, calls := range [][2][]HarnessToolKey{{work, turn}, {turn, work}} {
					queue := &harnessKeyQueue{}
					queue.reserveCall(lead, calls[0], "earlier")
					if later := queue.reserveCall(agentId, calls[1], "later"); len(later.earlier) != 0 {
						t.Errorf("%T: a call touching %v waits for one touching %v", tool, calls[1], calls[0])
					}
				}
			}
		}
	}
}

// Commands that each begin with a cd to a directory of their own hold only that directory, so the shards of a test run at
// once. One of the same directory or below it, of the whole workspace, or that names git, comes after (DESIGN-COMPUTE §34.6).
func TestHarnessDirectoryCommandKeys(t *testing.T) {
	bash := func(command string) []HarnessToolKey {
		return harnessCallKeys(&harnessTestTool{name: harnessToolBash}, []byte(`{"command":"`+command+`"}`))
	}
	shard := bash("cd client && make check")
	for _, sample := range []struct {
		command string
		waits   bool
	}{
		{command: "cd server && make check"},
		{command: "cd server && ls | tee names.txt"},
		{command: "cd server && make check && cd ../client", waits: true},
		{command: "cd client && make check", waits: true},
		{command: "cd client/ui && make check", waits: true},
		{command: "make check", waits: true},
		{command: "cd server && git commit -m Change", waits: true},
	} {
		queue := &harnessKeyQueue{}
		queue.reserveCall(NewId(), shard, "earlier")
		if later := queue.reserveCall(NewId(), bash(sample.command), "later"); (len(later.earlier) != 0) != sample.waits {
			t.Errorf("%q waits for %d calls beside a command in client, want a wait %t", sample.command, len(later.earlier), sample.waits)
		}
	}
}
