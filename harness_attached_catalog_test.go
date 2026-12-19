//go:build !ios_extension && !sidecar_http

package sidecar

import (
	"errors"
	"slices"
	"testing"
)

// Two efforts on one session make one task row. A stale session or a
// rejected provider stays present for display only.
func TestAttachedModelListing(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	vault := testAttachedVault(t, env.phone)
	offer := &attachedOffer{hostId: env.world.laptop, agentId: env.fix.AgentId, device: "laptop", updated: env.world.clock.Now(), session: testAttachedSession()}
	notices := &ComputeDisclosureList{Disclosures: []*ComputeDisclosureView{{Id: "harness:claude", Version: 1, Revision: 2, Locale: "en", Label: ComputeLabelNone, Asks: true, Summary: "terms", Exposed: []string{"tools"}, Private: []string{"local"}}}}
	rows := func(selector string, refused bool) []*InferModelsEntry {
		t.Helper()
		choices, err := attachedChoices(vault, testConfigId("network"), 1, []*attachedOffer{offer}, notices)
		if err != nil {
			t.Fatal(err)
		}
		return attachedModelRows(choices, selector, func(binary string) error {
			if refused || binary != "claude" {
				return errors.New("denied")
			}
			return nil
		})
	}
	current := rows("", false)
	if len(current) != 1 || len(rows("harness:codex", false)) != 0 {
		t.Fatal("filter or grouping")
	}
	row := current[0]
	if row.Kind != InferCatalogKindAttached || row.Provider != "harness:claude" || row.Label != ComputeLabelNone || row.Signed ||
		row.Unavailable != "" || row.DefaultEffort != "max" || !slices.Equal(row.Efforts, []InferEffort{"low", "max"}) ||
		row.Attached == nil || row.Attached.Display() != "Opus 5.5 · Claude Code · project on laptop" || row.Attached.Id == "" {
		t.Fatalf("unexpected task row: %+v", row)
	}
	if rows("harness:claude", true)[0].Unavailable != "model_refused" {
		t.Fatal("lost policy refusal")
	}
	offer.stale = true
	if rows("", true)[0].Unavailable != "model_refused" {
		t.Fatal("a closed session hid a policy refusal")
	}
	if rows("", false)[0].Unavailable != "session closed" {
		t.Fatal("revived stale offer")
	}
}

// A changed personal busy preference invalidates the selection even
// when the offer file and the current relay are unchanged.
func TestAttachedBusyDefaults(t *testing.T) {
	env := newTestAgentThreadEnv(t)
	vault := testAttachedVault(t, env.phone)
	offer := &attachedOffer{hostId: env.world.laptop, agentId: env.fix.AgentId, device: "laptop", updated: env.world.clock.Now(), session: testAttachedSession()}
	choices := func(busy HarnessWhenBusy) *AttachedModelChoice {
		result, err := attachedChoicesWithDefault(vault, testConfigId("network"), 1, []*attachedOffer{offer}, nil, busy)
		if err != nil || len(result) == 0 {
			t.Fatal(err)
		}
		return result[0]
	}
	automatic, queued := choices(HarnessWhenBusyAuto), choices(HarnessWhenBusyQueue)
	if automatic.Id == queued.Id || queued.busyChoice("") != "queue" || queued.busyChoice("auto") != "auto" {
		t.Fatal("stored choice not bound")
	}
}
