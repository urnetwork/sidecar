//go:build !ios_extension && !sidecar_http && !js

// An event of something the run's session holds names its node there (harness_event.go), by which a view knows the two for
// one: a message, a tool's result with whether outside content wrote it, and a compaction.

package sidecar

import (
	"context"
	"testing"
)

func TestHarnessEventsNameTheirSessionEntries(t *testing.T) {
	router := newHarnessScriptedRouter(t)
	tools := map[string]*HarnessToolSpec{"fetch_page": harnessLoopTool("fetch_page", "", HarnessToolTierRead,
		func(ctx context.Context, args []byte) (*HarnessToolResult, error) {
			return &HarnessToolResult{Text: "a page's words", Trust: HarnessToolUntrusted}, nil
		})}
	world := newHarnessTestWorld(t, router, tools, nil)
	router.script(harnessToolsCall([3]string{"call_1", "fetch_page", `{}`}), harnessTextCall("read it"), harnessTextCall("The page was read."))
	agent := world.agent(t, nil)
	log := harnessCollect(t, agent)
	harnessPromptIdle(t, agent, "go")
	seen := map[string]bool{}
	roles := map[HarnessPiRole]int{}
	for _, event := range log.until(t, HarnessEventAgentSettled) {
		if event.Type != HarnessEventMessageEnd {
			continue
		}
		entry, untrusted := "", false
		event.Decode("entry", &entry)
		event.Decode("untrusted", &untrusted)
		message := event.Message()
		node := world.journal.node(agent.Run().Id(), entry)
		if node == nil || seen[entry] {
			t.Fatalf("a %s message names the entry %q", message.Role(), entry)
		}
		if held := node.Entry.Message(); held == nil {
			// the harness's own words, which the session holds as an entry of their type
			if message.Role() != HarnessPiRoleCustom || node.Entry.Type() != HarnessPiEntryCustomMessage || node.Entry.object.str("content") != message.object.str("content") {
				t.Fatalf("a %s message names an entry of type %s", message.Role(), node.Entry.Type())
			}
		} else if held.Role() != message.Role() || held.Text() != message.Text() {
			t.Fatalf("a %s message names the entry of a %s message", message.Role(), held.Role())
		}
		if untrusted != node.Untrusted || untrusted != (message.Role() == HarnessPiRoleToolResult) {
			t.Errorf("a %s message says untrusted %t", message.Role(), untrusted)
		}
		seen[entry] = true
		roles[message.Role()]++
	}
	if roles[HarnessPiRoleCustom] == 0 || roles[HarnessPiRoleUser] != 1 || roles[HarnessPiRoleAssistant] != 2 || roles[HarnessPiRoleToolResult] != 1 {
		t.Fatalf("the messages ended: %v", roles)
	}
	if err := agent.Compact(t.Context(), ""); err != nil {
		t.Fatal(err)
	}
	events := log.until(t, HarnessEventCompactionEnd)
	entry := ""
	events[len(events)-1].Decode("entry", &entry)
	if node := world.journal.node(agent.Run().Id(), entry); node == nil || seen[entry] {
		t.Fatalf("the compaction names the entry %q", entry)
	}
}
