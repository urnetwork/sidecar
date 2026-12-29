//go:build !ios_extension && !sidecar_http && !js

// Signed synthetic configuration, a real sponsor store and an in-memory
// approval sink. These tests never create a route or contact a host.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
	"github.com/urnetwork/sidecar/protocol/bridge"
)

// Only the observation is supplied by the host. The admission and policy are
// independently checked on the sponsor's device.
type testEnclaveEgressChoices struct {
	*testEnclaveKeeperChoice
	facts   EnclaveEgressObservation
	world   *testEnclaveEgressWorld
	choices *EnclaveEgressChoices
	// what its incarnation says of its egress, nil where it doesn't answer
	report *EnclaveEgressReport
}

// The acting sponsor's filer.
func (self *testEnclaveEgressChoices) DeviceEgress() *EnclaveEgress { return self.choices.egress }

// Each request names the requested route. An exit is resolved on the device.
func (self *testEnclaveEgressChoices) ObserveEnclaveEgress(ctx context.Context, target EnclaveLifecycleTarget, choice string) (*EnclaveEgressObservation, error) {
	facts := self.facts
	facts.Choice = choice
	return &facts, nil
}

// What the incarnation says of itself, the test's own answer.
func (self *testEnclaveEgressChoices) AskEnclaveEgress(ctx context.Context, target EnclaveLifecycleTarget) *EnclaveEgressAnswer {
	return &EnclaveEgressAnswer{Report: self.report, InputKnown: self.facts.InputKnown, TookTainted: self.facts.TookTainted}
}

// An admitted running guest and a current view of the same bootstrap.
func newTestEnclaveEgressChoices(t *testing.T) *testEnclaveEgressChoices {
	t.Helper()
	test := &testEnclaveEgressChoices{testEnclaveKeeperChoice: newTestEnclaveKeeperChoice(t, false, false)}
	id := test.file.EnclaveId
	guest := test.net.incarnation("running guest")
	test.net.mustPost(test.net.sponsorDevice, bridge.SignedType_SIGNED_SIDECAR_ADMIT, test.net.enclaveAdmission(guest, test.net.member, id))
	_, args := testEnclaveBootstrap(t)
	args.NetworkId = test.net.log.State().NetworkId()
	bootstrap, err := NewEnclaveBootstrap(args, DefaultEnclaveFormatSettings())
	if err != nil {
		t.Fatal(err)
	}
	incarnation := test.file.Incarnations[0]
	incarnation.Bootstrap = bootstrap
	incarnation.SidecarId = &guest.sidecarId
	raw, err := MarshalEnclaveSettingsFile(test.file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	test.vault.put(EnclaveSettingsPath(id), test.net.sponsorDevice.sidecarId, raw)
	target, _, err := enclaveKeeperTarget(test.file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	hash := EnclaveBootstrapSha256(bootstrap)
	test.facts = EnclaveEgressObservation{
		NetworkId: args.NetworkId, Target: target, InputKnown: true,
		View: &protocol.EnclaveView{EnclaveId: id.Bytes(), Incarnation: target.Incarnation,
			State: protocol.EnclaveState_ENCLAVE_STATE_RUNNING, Provider: test.file.Provider, Label: test.file.Label,
			Shape: test.file.Shape, Role: args.Role, PricePerHour: 6_000_000, BootstrapSha256: hash[:]},
	}
	key := sha256.Sum256([]byte("synthetic gate effect"))
	test.world = &testEnclaveEgressWorld{
		effectKey: key[:],
		specs:     []*BridgeLedgerEgress{{Subject: EnclaveIdTagAtom(id), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}},
	}
	egress, err := NewEnclaveEgress(&EnclaveEgressArgs{Gate: test.world, Filer: test.world, Settings: test.launch.store})
	if err != nil {
		t.Fatal(err)
	}
	test.choices = &EnclaveEgressChoices{launch: test.launch, egress: egress, host: test, installed: test.settings.installed}
	return test
}

// The same enclave under direct, by its settings file alone.
func newTestEnclaveEgressDirect(t *testing.T) *testEnclaveEgressChoices {
	t.Helper()
	test := newTestEnclaveEgressChoices(t)
	test.world.specs = nil
	test.file.Egress, test.file.EgressOffEffectKey = string(EnclaveEgressDirect), hex.EncodeToString(test.world.effectKey)
	raw, err := MarshalEnclaveSettingsFile(test.file, DefaultEnclaveSettings())
	if err != nil {
		t.Fatal(err)
	}
	test.vault.put(EnclaveSettingsPath(test.file.EnclaveId), test.net.sponsorDevice.sidecarId, raw)
	return test
}

// The enclave's own setting can't change what a rule before it decides, and the refusal says whose rule that is and who
// removes it (ATTACH-16, QD-1704).
func TestEnclaveEgressChoicesNameTheOverridingRule(t *testing.T) {
	test := newTestEnclaveEgressChoices(t)
	id := test.file.EnclaveId
	none := bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE
	device := &BridgeLedgerEgress{Subject: test.facts.Target.SidecarId, Mode: none}
	network := &BridgeLedgerEgress{Subject: EnclaveTagAtom(), Mode: none}
	for _, c := range []struct {
		specs []*BridgeLedgerEgress
		says  string
	}{
		{specs: []*BridgeLedgerEgress{network, device}, says: "an egress rule for this enclave's device overrides the enclave's own; ask who set it, or a network admin, to remove that rule first"},
		{specs: []*BridgeLedgerEgress{network}, says: "the network's egress rule for all its enclaves overrides this enclave's own; ask a network admin to remove that rule first"},
	} {
		test.world.specs = append(slices.Clone(c.specs), &BridgeLedgerEgress{Subject: EnclaveIdTagAtom(id), Mode: none})
		// direct too: a network that holds its enclaves at none is no more opened by their sponsor's own approval
		for _, choice := range []string{"none", "auto", "direct"} {
			if _, err := test.choices.Plan(t.Context(), id, choice); !errors.Is(err, ErrEnclaveEgressRefused) || !strings.Contains(err.Error(), c.says) {
				t.Errorf("%s: want %q, got %v", choice, c.says, err)
			}
		}
	}
	test.world.specs = test.world.specs[len(test.world.specs)-1:]
	if _, err := test.choices.Plan(t.Context(), id, "none"); err != nil {
		t.Errorf("no rule before the enclave's own, and yet %v", err)
	}
}

// The network's indexer reads no settings file, so auto and direct, which only that file would give it, are refused
// rather than filed with no effect, and its card shows the none its daemon holds until a row names an exit (§11.8).
func TestEnclaveEgressChoicesOfTheIndexer(t *testing.T) {
	id, exitId := NewEnclaveId(), NewId()
	target := EnclaveLifecycleTarget{EnclaveId: id, SidecarId: NewId(), Incarnation: 1}
	file := &EnclaveSettingsFile{Version: 1, EnclaveId: id, Role: "indexer", Egress: "auto"}
	row := []*BridgeLedgerEgress{{Subject: EnclaveIdTagAtom(id), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, ExitSidecarIds: []Id{exitId}}}
	for _, c := range []struct {
		role    string
		mode    EnclaveEgressMode
		specs   []*BridgeLedgerEgress
		current EnclaveEgressMode
		refused bool
	}{
		{role: "indexer", mode: EnclaveEgressAuto, refused: true},
		{role: "indexer", mode: EnclaveEgressDirect, refused: true},
		{role: "indexer", mode: EnclaveEgressAuto, specs: row, refused: true},
		{role: "indexer", mode: EnclaveEgressExits, current: EnclaveEgressNone},
		{role: "indexer", mode: EnclaveEgressNone, current: EnclaveEgressNone},
		{role: "indexer", mode: EnclaveEgressNone, specs: row, current: EnclaveEgressExits},
		{role: "agents", mode: EnclaveEgressDirect, current: EnclaveEgressAuto},
	} {
		review := &EnclaveEgressReview{Target: target, Role: c.role, Mode: c.mode}
		err := review.policy(c.specs, file, &EnclaveEgressObservation{Target: target})
		if c.refused {
			if !errors.Is(err, ErrEnclaveEgressRefused) || !strings.Contains(err.Error(), "leaves by an exit of the network alone") {
				t.Errorf("%s of the %s: %v", c.mode, c.role, err)
			}
		} else if err != nil || review.Current != c.current {
			t.Errorf("%s of the %s under %d rows: %+v, %v", c.mode, c.role, len(c.specs), review, err)
		}
	}
}

// Only kind 5 can carry the signed warning. No refusal silently asks for a
// different decision, and a fresh kind 20 request is a separate action.
func TestEnclaveEgressChoicesSignedWarning(t *testing.T) {
	test := newTestEnclaveEgressChoices(t)
	id := test.file.EnclaveId
	test.facts.InputKnown = false
	for _, mode := range []string{"auto", "direct"} {
		if _, err := test.choices.Plan(t.Context(), id, mode); !errors.Is(err, ErrEnclaveEgressRefused) {
			t.Fatal("missing evidence", mode, err)
		}
	}
	test.facts.InputKnown = true
	test.facts.TookTainted = true
	if _, err := test.choices.Plan(t.Context(), id, "direct"); !errors.Is(err, ErrEnclaveEgressRefused) ||
		len(test.world.actions) != 0 || len(test.world.filed) != 0 {
		t.Fatal("started automatic sequence", err)
	}
	review, err := test.choices.Plan(t.Context(), id, "auto")
	if err != nil || !review.TookTainted || !strings.Contains(review.Warning, "untrusted input") {
		t.Fatal("warning", review, err)
	}
	if err := test.choices.Confirm(t.Context(), *review, SidecarActConfirmed); err != nil ||
		len(test.world.filed) != 1 || len(test.world.actions) != 0 {
		t.Fatal("filing", err)
	}
	request := test.world.filed[0]
	action, err := bridgeEgressAction(request)
	if err != nil || !action.Action.GetTookTainted() || action.Action.GetVersion() != canonicalActionVersionCompute ||
		action.Action.GetKind() != uint32(SidecarActionEgressChange) || request.recheck == nil {
		t.Fatal("warning omitted", err)
	}
	test.facts.InputKnown = false
	if err := request.recheck(t.Context()); !errors.Is(err, ErrEnclaveEgressRefused) {
		t.Fatal("changed evidence before signature", err)
	}
	test.world.specs = nil
	direct, err := test.choices.Plan(t.Context(), id, "direct")
	if err != nil || direct.TookTainted || direct.Warning != "Direct reaches the internet from the enclave's own address. Its provider can observe connection metadata. This requires a separate signed approval." {
		t.Fatal("direct review", direct, err)
	}
	if err := test.choices.Confirm(t.Context(), *direct, SidecarActConfirmed); err != nil || len(test.world.actions) != 1 || len(test.world.filed) != 1 {
		t.Fatal("independent decision", err)
	}
	stored, err := ParseStoredCanonicalAction(test.world.actions[0].Canonical)
	if err != nil || stored.Action.GetKind() != uint32(SidecarActionEnclaveEgressDirect) || stored.Action.GetTookTainted() ||
		!bytes.Equal(stored.Action.GetSubject(), test.facts.Target.SidecarId.Bytes()) || len(test.vault.written) != 1 {
		t.Fatal("kind 20", err)
	}
}

// Information changing after confirmation and before a gate decision must
// still be checked. A changed guest or changed input status cannot inherit it.
func TestEnclaveEgressChoicesPendingDecision(t *testing.T) {
	test := newTestEnclaveEgressChoices(t)
	test.world.pending = true
	review, err := test.choices.Plan(t.Context(), test.file.EnclaveId, "direct")
	if err != nil {
		t.Fatal(err)
	}
	var pending *ApprovalPendingError
	if err := test.choices.Confirm(t.Context(), *review, SidecarActConfirmed); !errors.As(err, &pending) || len(test.world.actions) != 1 {
		t.Fatal("approval", err)
	}
	test.facts.TookTainted = true
	if _, err := test.world.actions[0].Effect.Run(t.Context(), test.world.effectKey); !errors.Is(err, ErrSidecarEffectNotDone) {
		t.Fatal("taint changed", err)
	}
	test.facts.TookTainted = false
	test.facts.Target.Incarnation++
	if _, err := test.world.actions[0].Effect.Run(t.Context(), test.world.effectKey); !errors.Is(err, ErrSidecarEffectNotDone) || len(test.vault.written) != 0 {
		t.Fatal("guest changed", err)
	}
}

// A resolved exit, the exact subject, and the actor's confirmation must all
// survive the review. A replacement cannot borrow the same display name.
func TestEnclaveEgressChoicesNamedExit(t *testing.T) {
	test := newTestEnclaveEgressChoices(t)
	test.facts.ExitTagId = testConfigId("tag one")
	review, err := test.choices.Plan(t.Context(), test.file.EnclaveId, "tag:work")
	if err != nil || review.Mode != EnclaveEgressExits || review.ExitTagId != test.facts.ExitTagId {
		t.Fatal("resolved exit", review, err)
	}
	var unconfirmed SidecarActOrigin
	if err := test.choices.Confirm(t.Context(), *review, unconfirmed); !errors.Is(err, ErrSidecarGateDenied) {
		t.Fatal("unconfirmed", err)
	}
	test.facts.ExitTagId = testConfigId("tag two")
	if err := test.choices.Confirm(t.Context(), *review, SidecarActConfirmed); !errors.Is(err, ErrEnclaveSettingsConflict) || len(test.world.filed) != 0 {
		t.Fatal("changed exit", err)
	}
	test.facts.ExitTagId = review.ExitTagId
	if err := test.choices.Confirm(t.Context(), *review, SidecarActConfirmed); err != nil || len(test.world.filed) != 1 ||
		test.world.filed[0].ExitTagId != review.ExitTagId || test.world.filed[0].Subject != EnclaveIdTagAtom(test.file.EnclaveId) {
		t.Fatal("confirmed tag", err)
	}
}

// Leaving direct, with and without a row of the enclave's own beneath it. The settings file narrows first, and the check
// behind that write must know its own change: the mode is filed, not refused with the internet already off.
func TestEnclaveEgressChoicesLeavesDirect(t *testing.T) {
	exit, tag := testConfigId("exit device"), testConfigId("exit tag")
	none, auto, exits := bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_AUTO, bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS
	for _, test := range []struct {
		name    string
		choice  string
		row     *BridgeLedgerEgress
		exitId  Id
		tagId   Id
		first   EnclaveEgressMode
		filed   bridge.BridgeEgressMode
		mode    EnclaveEgressMode
		tainted bool
	}{
		{name: "none", choice: "none", first: EnclaveEgressNone, filed: none, mode: EnclaveEgressNone},
		{name: "auto", choice: "auto", first: EnclaveEgressAuto, filed: auto, mode: EnclaveEgressAuto},
		{name: "device", choice: "exit-a", exitId: exit, first: EnclaveEgressNone, filed: exits, mode: EnclaveEgressExits},
		{name: "tag", choice: "tag:work", tagId: tag, first: EnclaveEgressNone, filed: exits, mode: EnclaveEgressExits},
		// the enclave's own row stands before its settings file (§11.8's mode in force), so its exit holds until the none is filed
		{name: "none over exits", choice: "none", row: &BridgeLedgerEgress{Mode: exits, ExitSidecarIds: []Id{exit}},
			first: EnclaveEgressExits, filed: none, mode: EnclaveEgressNone},
		{name: "auto over none", choice: "auto", row: &BridgeLedgerEgress{Mode: none}, first: EnclaveEgressNone, filed: auto, mode: EnclaveEgressAuto},
		{name: "tag over a device", choice: "tag:work", tagId: tag, row: &BridgeLedgerEgress{Mode: exits, ExitSidecarIds: []Id{exit}},
			first: EnclaveEgressExits, filed: exits, mode: EnclaveEgressExits},
		// it passes none on the way, so what it took while it was offline before is said and signed
		{name: "device after input offline", choice: "exit-a", exitId: exit, first: EnclaveEgressNone, filed: exits, mode: EnclaveEgressExits, tainted: true},
	} {
		choices := newTestEnclaveEgressDirect(t)
		id := choices.file.EnclaveId
		if test.row != nil {
			row := *test.row
			row.Subject = EnclaveIdTagAtom(id)
			choices.world.specs = []*BridgeLedgerEgress{&row}
		}
		choices.facts.ExitSidecarId, choices.facts.ExitTagId, choices.facts.TookTainted = test.exitId, test.tagId, test.tainted
		review, err := choices.choices.Plan(t.Context(), id, test.choice)
		if err != nil {
			t.Fatal(test.name+":", err)
		}
		if review.Current != EnclaveEgressDirect || review.BridgeMode != test.first || review.TookTainted != test.tainted ||
			!review.Matches(choices.file.Name, id, test.choice) {
			t.Fatalf("%s: review: %+v", test.name, review)
		}
		if err := choices.choices.Confirm(t.Context(), *review, SidecarActConfirmed); err != nil {
			t.Fatal(test.name+": a move off direct was refused", err)
		}
		if len(choices.world.filed) != 1 || len(choices.world.actions) != 0 {
			t.Fatal(test.name+": filed", len(choices.world.filed), len(choices.world.actions))
		}
		filed := choices.world.filed[0]
		if filed.Subject != EnclaveIdTagAtom(id) || filed.Mode != test.filed || filed.ExitTagId != test.tagId || filed.TookTainted != test.tainted ||
			(test.exitId != Id{}) != slices.Equal(filed.ExitSidecarIds, []Id{test.exitId}) {
			t.Fatalf("%s: filed: %+v", test.name, filed)
		}
		read, err := choices.launch.store.Read(t.Context(), id)
		if err != nil {
			t.Fatal(test.name+":", err)
		}
		if read.File.Egress != string(test.mode) || read.File.EgressOffEffectKey != "" {
			t.Fatal(test.name+": the settings file says", read.File.Egress, read.File.EgressOffEffectKey)
		}
		// the approval may come later, when its check runs again
		if err := filed.recheck(t.Context()); err != nil {
			t.Fatal(test.name+": the same move no longer holds", err)
		}
		// what the enclave takes in while this move keeps it offline was never shown to the person
		if test.first == EnclaveEgressNone && test.mode != EnclaveEgressNone && !test.tainted {
			choices.facts.TookTainted = true
			if err := filed.recheck(t.Context()); !errors.Is(err, ErrEnclaveSettingsConflict) {
				t.Fatal(test.name+": input taken since was not checked", err)
			}
		}
	}
}

// A move that passes none needs the daemon's word on its input, and is refused before the internet goes off.
func TestEnclaveEgressChoicesLeavesDirectUnasked(t *testing.T) {
	choices := newTestEnclaveEgressDirect(t)
	id := choices.file.EnclaveId
	choices.facts.InputKnown = false
	choices.facts.ExitSidecarId = testConfigId("exit device")
	if _, err := choices.choices.Plan(t.Context(), id, "exit-a"); !errors.Is(err, ErrEnclaveEgressRefused) {
		t.Fatal("an exit without the daemon's word", err)
	}
	read, err := choices.launch.store.Read(t.Context(), id)
	if err != nil || read.File.Egress != string(EnclaveEgressDirect) || len(choices.world.filed) != 0 {
		t.Fatal("a refused move changed something", err)
	}
	choices.facts.ExitSidecarId = Id{}
	for _, mode := range []string{"none", "auto"} {
		if _, err := choices.choices.Plan(t.Context(), id, mode); err != nil {
			t.Fatal("a move that leaves no none", mode, err)
		}
	}
}
