//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"context"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// One exact launch, no field selecting a program, credentials or workspace.
func TestHarnessRemoteChildOffer(t *testing.T) {
	origin := HarnessRunOrigin(NewId(), NewId(), true)
	h := &Harness{settings: DefaultHarnessSettings(), clock: newHarnessTestClock()}
	offer := &harnessChildOffer{Parent: *origin.AgentId, Card: NewId(), ParentName: "parent", Leaf: NewHarnessPiEntryId(), Depth: 2,
		Name: "child", Model: "fixture", Instructions: "read", Tools: []string{AgentToolList}, Turns: 1, Deadline: h.clock.Now().Add(time.Hour)}
	valid := func(cmd *HarnessRpcCommand) bool {
		data, err := json.Marshal(cmd)
		if err != nil {
			t.Fatal(err)
		}
		command, _, err := ParseHarnessRpcCommand(data)
		if err != nil {
			return false
		}
		command.Origin = origin
		got, err := harnessOfferedChild(command)
		return err == nil && got.valid(origin, h)
	}
	cmd, err := offer.command()
	if err != nil || !valid(cmd) {
		t.Fatalf("invalid offer %v", err)
	}
	for _, field := range []string{"workspace", "program", "files", "approval", "token", "agent", "grant", "parent_run"} {
		command, err := offer.command()
		if err != nil {
			t.Fatal(err)
		}
		if err := command.SetField(field, NewId().String()); err != nil {
			t.Fatal(err)
		}
		if valid(command) {
			t.Fatalf("accepted %s", field)
		}
	}
	for _, change := range []func(*harnessChildOffer){
		func(v *harnessChildOffer) { v.Parent = NewId() },
		func(v *harnessChildOffer) { v.Depth = h.settings.AgentDepthCount + 1 },
		func(v *harnessChildOffer) { v.Deadline = h.clock.Now() },
		func(v *harnessChildOffer) { v.Tools = nil },
		func(v *harnessChildOffer) { v.Tools = []string{AgentToolList, AgentToolList} },
		func(v *harnessChildOffer) { v.Marks = ^harnessMarkAll },
	} {
		other := *offer
		change(&other)
		if other.valid(origin, h) {
			t.Fatal("changed parent bounds accepted")
		}
	}
}

// Walk all active cards. Refuse a cycle, wrong writer, hidden ancestor,
// superseded version and a child outside the current parent's ceiling.
func TestHarnessRemoteChildChain(t *testing.T) {
	peer, writer, card := NewId(), NewId(), NewId()
	offer := &harnessChildOffer{ParentName: "parent", Depth: 3, Card: card}
	cards := map[AgentName]*AgentCardRead{
		"parent": {Card: &AgentCard{Name: "parent", AgentId: card, SidecarId: peer, Parent: "root"}, WriterSidecarId: peer, Newest: 1, Version: 1},
		"root":   {Card: &AgentCard{Name: "root", AgentId: NewId(), SidecarId: writer}, WriterSidecarId: writer, Newest: 1, Version: 1},
	}
	valid := func() bool {
		return verifyChildAncestry(t.Context(), offer, peer, func(ctx context.Context, name AgentName) (*AgentCardView, error) {
			return &AgentCardView{AgentCardRead: cards[name]}, nil
		})
	}
	if !valid() {
		t.Fatal("chain refused")
	}
	cards["root"].Card.Parent = "parent"
	if valid() {
		t.Fatal("cycle")
	}
	cards["root"].Card.Parent = ""
	cards["root"].WriterSidecarId = peer
	if valid() {
		t.Fatal("changed signer")
	}
	cards["root"].WriterSidecarId = writer
	offer.Depth = 2
	if valid() {
		t.Fatal("shortened chain")
	}
	offer.Depth = 3
	cards["parent"].Newest++
	if valid() {
		t.Fatal("superseded card")
	}
	if tools, err := childTools([]string{"read", "list"}, []string{"list", "read"}); err != nil || !slices.Equal(tools, []string{"read", "list"}) {
		t.Fatal("tool order")
	}
	if _, err := childTools([]string{"read"}, []string{"write"}); err == nil {
		t.Fatal("tool not held")
	}
}

// Cancellation and late subscribers preserve a single terminal result.
func TestHarnessRemoteChildSettlement(t *testing.T) {
	for _, cancelled := range []bool{false, true} {
		_, cancel := context.WithCancel(t.Context())
		child := &HarnessRemoteChild{cancel: cancel, done: make(chan struct{})}
		count := 0
		callback := func() {
			select {
			case <-child.Done():
			default:
				t.Fatal("early signal")
			}
			if child.Checked() == cancelled {
				t.Fatal("wrong terminal state")
			}
			count++
		}
		child.onDone(callback)
		if cancelled {
			child.Cancel()
		}
		child.settle("bounded", true)
		child.settle("replaced", false)
		child.onDone(callback)
		if count != 2 || cancelled && child.answer != "" || !cancelled && child.answer != "bounded" {
			t.Fatal("incorrect settlement")
		}
		cancel()
	}
}

// A tainted run's launch into the member's own enclave, held to the daemon's credentials: an ordinary one names no rule
// that asks, and one that carries a credential, or whose credentials do not read, is the person's.
func TestHarnessRemoteChildSendReadsTheDaemonsCredentials(t *testing.T) {
	_, runs, _ := newTestRunStoreOn(t, NewSidecarMemoryBackend())
	run, err := NewHarnessRun(t.Context(), &HarnessRunArgs{harness: &Harness{}, RunId: NewId(), AgentId: NewId(), Runs: runs})
	if err != nil {
		t.Fatal(err)
	}
	if err := run.Taint(t.Context(), RunTaintUntrustedData); err != nil {
		t.Fatal(err)
	}
	view := &harnessCrossingView{owner: &Sidecar{}, guest: NewId(), sponsor: NewId(), mode: EnclaveEgressAuto,
		pin: &bridge.AuthPin{}, enclave: &protocol.EnclaveFields{EnclaveId: NewId().Bytes(), Name: "studio", Provider: "ur", Shape: "cpu-1", Incarnation: 2}}
	held := &testSafetySecrets{credential: "fixture credential"}
	for _, check := range []struct {
		instructions string
		secrets      SafetySecretMatcher
		rules        []uint32
	}{
		{"Read the plan.", held, nil},
		{"Use fixture credential.", held, []uint32{uint32(SafetyRuleSecret)}},
		{"Read the plan.", nil, []uint32{uint32(SafetyRuleSecret)}},
	} {
		offer := &harnessChildOffer{Parent: NewId(), Card: NewId(), ParentName: "parent", Leaf: NewHarnessPiEntryId(), Depth: 2,
			Name: "child", Model: "fixture", Instructions: check.instructions, Tools: []string{AgentToolList}, Turns: 1, Deadline: time.Now().Add(time.Hour)}
		action, err := offer.sendAction(run, view, check.secrets)
		if err != nil {
			t.Fatal(err)
		}
		if rules := action.Action.GetAuto().GetRules(); !slices.Equal(rules, check.rules) {
			t.Fatalf("a launch told %q names the rules %v, want %v", check.instructions, rules, check.rules)
		}
	}
}
