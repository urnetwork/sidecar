//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"testing"
)

// A displayed offer gives no continuing authority. If either control
// changes before the write, the recipient sees neither a thread nor an
// EVS notification. Previously visible stale rows remain gray only when
// the underlying model is still allowed.
func TestAttachedPersonPolicyRefusal(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	vault := testAttachedVault(t, env.phone)
	network := DefaultComputeNetworkModels()
	network.Providers = []string{"harness:claude"}
	key := &HarnessModelsKeyRead{Key: &HarnessModelsKey{Allow: []string{"harness:claude"}}}
	gate := NewComputeModelGate(network, key, nil)
	choices := []*AttachedModelChoice{{Binary: "claude"}, {Binary: "codex"}, {Binary: "claude", Closed: true}}
	visible := attachedVisibleChoices(choices, gate.allowsAttached)
	if len(visible) != 2 || visible[0] != choices[0] || visible[1] != choices[2] {
		t.Fatalf("wrong offers %+v", visible)
	}
	ctx := t.Context()
	count := 0
	env.world.stateLock.Lock()
	writes := env.world.writeCount
	for repo := range env.world.repos {
		watcher := &testAgentsWatcher{prefixes: []string{""}, changes: func(*EvsRepoChange) { count += 1 }}
		env.world.watchers[repo] = append(env.world.watchers[repo], watcher)
	}
	env.world.stateLock.Unlock()
	for _, deny := range []func(*ComputeModelGate){
		func(g *ComputeModelGate) { g.teeOnly = true },
		func(g *ComputeModelGate) { g.floor = ComputeLabelAp },
		func(g *ComputeModelGate) { g.allow = []string{} },
		func(g *ComputeModelGate) { g.providers = []string{"openai"} },
		func(g *ComputeModelGate) { g.unreadable = true },
	} {
		current := *gate
		deny(&current)
		if len(attachedVisibleChoices(choices, current.allowsAttached)) != 0 {
			t.Fatal("refused offer visible")
		}
		request := &AgentAttachedRun{Op: "request", Offer: agentCardIdText(env.world.laptop) + "/session", Model: "harness/claude/claude-opus-5-5", Effort: "max", Task: "read"}
		result, err := vault.landPerson(ctx, "fix", nil, request, func(*AgentMessage) error {
			return current.allowsAttached("claude")
		})
		if result != nil || !errors.Is(err, ErrComputeModelRefused) {
			t.Fatalf("personal refusal %v, %v", result, err)
		}
	}
	if cards, err := vault.cards(ctx, nil); err != nil || len(cards) != 0 {
		t.Fatalf("cards after refusal %v, %v", cards, err)
	}
	env.world.stateLock.Lock()
	defer env.world.stateLock.Unlock()
	if env.world.writeCount != writes || count != 0 {
		t.Fatalf("refusal wrote %d messages and notified %d", env.world.writeCount-writes, count)
	}
}
