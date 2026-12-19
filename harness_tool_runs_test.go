//go:build !ios_extension && !sidecar_http && !js

// The Harness reads run counts under the same member vault and size filter as the terminal.
package sidecar

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A deterministic view with an agent label originating in untrusted output.
type harnessRunSizeFixture struct {
	*harnessTestNetwork
	vault  Id
	result *SessionSizes
	reads  []SessionSizesFilter
}

// Record only calls that got past the grant.
func (self *harnessRunSizeFixture) runSizeReader() (Id, func(context.Context, *SessionSizesFilter) (*SessionSizes, error), error) {
	return self.vault, func(ctx context.Context, filter *SessionSizesFilter) (*SessionSizes, error) {
		self.reads = append(self.reads, *filter)
		return self.result, nil
	}, nil
}

// Check filtering and trust through the same tool selected by the command. A changed vault must
// never release sizes even if the old vault's grant is still present.
func TestHarnessUrRunsSizesOnly(t *testing.T) {
	network := &harnessRunSizeFixture{harnessTestNetwork: newHarnessTestNetwork(), vault: NewId()}
	network.result = &SessionSizes{LogId: network.vault, Runs: []*SessionRunSize{{RunId: NewId(), AgentLabel: "daily", NodeByteCount: 47}}, Tree: []*SessionTreeNode{{ByteCount: 954}}}
	manifest := testInferManifest()
	manifest.Models[0].Measured = true
	manifest.Models[0].HarnessStrength = HarnessStrengthWeak
	router := newHarnessScriptedRouter(t)
	router.catalog = testInferLocalCatalog(t, manifest, testInferDevice("linux/amd64", InferDeviceClassLaptop, 24, false))
	world := newHarnessTestWorld(t, router, map[string]*HarnessToolSpec{harnessToolUr: harnessToolSpecs[harnessToolUr], harnessToolRuns: harnessToolSpecs[harnessToolRuns]}, &HarnessArgs{Network: network, Router: &harnessAskModeRouter{harnessScriptedRouter: router}})
	agent := world.agent(t, &HarnessAgentSpec{Model: "local-gemma-4-e2b-off"}).(*harnessAgent)
	invoke := func(command string) (*HarnessToolResult, error) {
		resolved, err := agent.urInvocation(t.Context(), harnessToolSpecs[harnessToolUr], []byte(`{"command":"`+command+`"}`))
		if err != nil {
			return nil, err
		}
		call := NewHarnessCall(&HarnessCallArgs{Run: agent.run, Profile: HarnessProfileLocal, ToolName: resolved.spec.Name})
		out, err := harnessRunToolCall(t.Context(), call, resolved.spec, resolved.tool, resolved.args, nil)
		if err != nil {
			return nil, err
		}
		return out.result, nil
	}
	for _, option := range []string{"--tree", "--expire", "--auto-expire=on"} {
		if _, err := invoke("ur harness runs " + option); err == nil {
			t.Errorf("accepted %s", option)
		}
	}
	network.refused[protocol.AclAction_ACL_ACTION_READ] = map[Id]bool{network.vault: true}
	if _, err := invoke("ur harness runs"); !errors.Is(err, errHarnessDesignNotAllowed) || len(network.reads) != 0 {
		t.Fatalf("unauthorized read %v %#v", err, network.reads)
	}
	delete(network.refused, protocol.AclAction_ACL_ACTION_READ)
	result, err := invoke("ur harness runs --agent daily --size")
	if err != nil || len(network.reads) != 1 || !network.reads[0].BySize || network.reads[0].AgentLabel != "daily" || !agent.run.Tainted() || !strings.Contains(result.Text, "daily") || !strings.Contains(result.Text, "47") || strings.Contains(result.Text, `"tree"`) {
		t.Fatalf("result %#v, %v", result, err)
	}
	network.result.LogId = NewId()
	if _, err := invoke("ur harness runs"); !errors.Is(err, errHarnessDesignUnavailable) {
		t.Fatalf("changed vault %v", err)
	}
}
