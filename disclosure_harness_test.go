//go:build !ios_extension && !sidecar_http && !js

package sidecar

import (
	"errors"
	"strings"
	"testing"
)

// Each binary requires its own personal receipt, independent of network grants.
func TestAttachedHarnessDisclosure(t *testing.T) {
	world := newTestDisclosureAckWorld(t)
	for _, binary := range []string{"claude", "codex", "grok", "agy", "gemini", "copilot"} {
		id := "harness:" + binary
		var required *DisclosureRequiredError
		if err := world.check.requireHarness(t.Context(), binary); !errors.As(err, &required) || required.Id != id {
			t.Fatalf("%s before review: %v", id, err)
		}
		disclosure, err := world.registry.Disclosure(id)
		if err != nil {
			t.Fatal(err)
		}
		view := NewComputeDisclosureView(disclosure, "")
		if view.Label != ComputeLabelNone || !view.Asks || view.Summary == "" || !strings.Contains(view.TerminalText(), view.Summary) {
			t.Fatalf("%s lacks its review", id)
		}
		if err := world.acks.Ack(t.Context(), testDisclosureConfirmed(id, view.Version)); err != nil {
			t.Fatal(err)
		}
		if err := world.check.requireHarness(t.Context(), binary); err != nil {
			t.Fatal(err)
		}
		tagged := world.acksOf(t, world.config.storeOf(t, world.config.tagged))
		check, err := NewComputeDisclosureCheck(&ComputeDisclosureCheckArgs{
			Registry: world.registry, Acks: tagged, Now: world.clock.Now,
			Network: testDisclosureNetworkAcks{id: view.Version},
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := check.requireHarness(t.Context(), binary); !errors.As(err, &required) {
			t.Fatalf("network grant accepted for %s: %v", id, err)
		}
	}
	for _, binary := range []string{"", "plan:chatgpt", "harness:claude", "Claude", "claude/tool"} {
		if !errors.Is(world.check.requireHarness(t.Context(), binary), ErrComputeDisclosureIdInvalid) {
			t.Errorf("accepted %q", binary)
		}
	}
}
