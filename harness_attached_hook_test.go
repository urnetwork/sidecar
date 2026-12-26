//go:build sidecar_testhooks && !js && !ios && !android && !sdk_mobile_bind && !sidecar_http && !ios_extension

// What the hooks of an attached session tell the device that asked for its run (DESIGN-COMPUTE §7.12, BOT-6): mcp's
// hook.event on a host that has the run, and the run's card as the asking device reads it.

package sidecar_test

import (
	"strings"
	"testing"

	"github.com/urnetwork/sidecar"
	"github.com/urnetwork/sidecar/mcp"
	"github.com/urnetwork/sidecar/sidecartest"
)

// The daemon of one network, whose hooks bind their runs in its run store.
type testAttachedHookNetwork struct {
	networkId sidecar.Id
	store     *sidecartest.FakeStore
	runs      *sidecar.RunStore
}

func (self *testAttachedHookNetwork) ResolveNetwork(hello *sidecar.DaemonHello, network string) (sidecar.Id, error) {
	return self.networkId, nil
}

func (self *testAttachedHookNetwork) Network(networkId sidecar.Id) (mcp.McpNetwork, bool) {
	return self, networkId == self.networkId
}

func (self *testAttachedHookNetwork) Agent(hello *sidecar.DaemonHello) (*sidecar.SidecarAgent, error) {
	return nil, nil
}

func (self *testAttachedHookNetwork) Status() sidecar.SidecarStatus {
	return sidecar.SidecarStatus{State: sidecar.SidecarStateOnline}
}

func (self *testAttachedHookNetwork) Runs() (*sidecar.RunStore, error) { return self.runs, nil }

func (self *testAttachedHookNetwork) Spool() (*sidecar.Spool, error) {
	return nil, sidecar.ErrSidecarStoreLocked
}

func (self *testAttachedHookNetwork) LocalStore() sidecar.SidecarStore { return self.store.Root() }

// A permission prompt that takes no answer from ur waits on the run's card, with what it asks, until the session's own
// answer lets the tool go on. A turn that the plan's limit cut short ends the run, and the card names the limit.
func TestAttachedHooksTellTheAskingDevice(t *testing.T) {
	const answer = "as far as I got"
	for _, c := range []struct {
		harness string
		version string
	}{
		{harness: sidecartest.FakeHarnessCodex, version: "0.172.0"},
		{harness: sidecartest.FakeHarnessClaudeCode, version: "2.1.334"},
	} {
		clock := sidecartest.NewFakeClock(sidecartest.DefaultClockStart())
		table := sidecartest.NewFakeProcessTable(clock)
		network := &testAttachedHookNetwork{store: sidecartest.NewFakeStore()}
		var err error
		if network.runs, err = sidecar.NewRunStore(network.store.Root(), sidecar.DefaultSidecarSettings().Mcp, clock); err != nil {
			t.Fatal(err)
		}
		settings := mcp.NewMcpServerSettings(sidecar.DefaultSidecarSettings(), sidecar.Version)
		settings.Clock, settings.Processes = clock, table
		server := mcp.NewMcpServer(network, settings)
		harness := sidecartest.NewFakeHarness(table, 1, c.harness, "/tmp/sidecartest/attached", func(hello *sidecar.DaemonHello, payload []byte) error {
			return server.HandleHook(t.Context(), hello, network.networkId, network, &mcp.HookEventParams{
				Payload: payload, ByteCount: int64(len(payload)), Attached: &mcp.HookTaskRequest{Version: 1},
			})
		})
		run := sidecar.NewAttachedRunForTest(t, c.harness, c.version, harness.Process().Identity)
		network.networkId = run.Relay().NetworkId
		server.AttachForTest(run.Host(), run.Relay(), answer)

		if c.harness == sidecartest.FakeHarnessCodex {
			prompt := harness.Payload("session", "PermissionRequest", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "make > log"}})
			if err := harness.Hook(prompt); err != nil {
				t.Fatal(err)
			}
			if card := run.Card(t); card.State != "waiting" || card.Prompt == nil || card.Prompt.Relayed || !strings.Contains(card.Prompt.Text, "make > log") {
				t.Fatalf("%s: a prompt that waits at its session reads %+v, %+v", c.harness, card, card.Prompt)
			}
			if err := harness.ToolCall("session", false, "Bash", map[string]any{"command": "make > log"}); err != nil {
				t.Fatal(err)
			}
			if card := run.Card(t); card.State != "started" || card.Prompt != nil {
				t.Fatalf("%s: a prompt answered at its session reads %+v", c.harness, card)
			}
			continue
		}
		if err := harness.Hook(harness.Payload("session", "StopFailure", map[string]any{"error": "rate_limit"})); err != nil {
			t.Fatal(err)
		}
		if card := run.Card(t); card.State != "finished" || card.Stopped != "limit" || card.Reason != "rate_limit" || card.Result != answer {
			t.Fatalf("%s: a run its plan's limit ended reads %+v", c.harness, card)
		}
	}
}
