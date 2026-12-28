//go:build !ios_extension && !sidecar_http && !js

package sidecar

// An enclave's internet access as it is, beside what was chosen, and a change that waits for its person
// (enclave_egress_status.go).

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"testing"

	"github.com/urnetwork/sidecar/protocol/bridge"
)

// What was chosen and what holds are told apart, and an enclave that doesn't answer has no mode of its own.
func TestEnclaveEgressStatusTellsWhatHolds(t *testing.T) {
	test := newTestEnclaveEgressChoices(t)
	id, exitId, tagId := test.file.EnclaveId, testConfigId("an exit"), testConfigId("a tag")
	exit := "sidecar:" + hex.EncodeToString(exitId.Bytes())
	test.world.exits = &BridgeEgressExits{ExitIds: []Id{exitId}, Names: map[Id]string{exitId: "office", tagId: "exits"}}
	bars := func(status *EnclaveEgressStatus) map[string]string {
		bars := map[string]string{}
		for _, option := range status.Options {
			bars[option.Choice] = option.Bar
		}
		return bars
	}
	read := func(when string) *EnclaveEgressStatus {
		t.Helper()
		status, err := test.choices.Status(t.Context(), id)
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		chosen := 0
		for _, option := range status.Options {
			if option.Chosen {
				chosen += 1
			}
		}
		if chosen != 1 {
			t.Errorf("%s: %d of its options are the chosen one", when, chosen)
		}
		return status
	}

	test.facts.InputKnown = false
	silent := read("one that doesn't answer")
	if silent.Held != nil || silent.Chosen != EnclaveEgressNone || silent.Name != test.file.Name || silent.Incarnation != test.facts.Target.Incarnation {
		t.Errorf("one that doesn't answer reads as %+v", silent)
	}
	if got := bars(silent); got["auto"] != EnclaveEgressBarUnasked || got["direct"] != EnclaveEgressBarUnasked ||
		got[exitId.String()] != EnclaveEgressBarUnasked || got["none"] != "" || len(got) != 4 {
		t.Errorf("with no word of its input: %v", got)
	}

	test.facts.InputKnown, test.facts.TookTainted = true, true
	test.report = &EnclaveEgressReport{Mode: EnclaveEgressNone}
	if got := bars(read("one that took input")); got["auto"] != "" || got[exitId.String()] != "" || got["direct"] != EnclaveEgressBarAfterInput {
		t.Errorf("after untrusted input: %v", got)
	}

	test.facts.TookTainted = false
	test.world.specs[0].Mode, test.world.specs[0].ExitSidecarIds = bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_EXITS, []Id{exitId}
	test.report = &EnclaveEgressReport{Mode: EnclaveEgressNone, Reason: EnclaveEgressReasonNotApplied}
	closed := read("one that couldn't apply its exit")
	if closed.Chosen != EnclaveEgressExits || closed.ChosenExit != exit || closed.ChosenExitName != "office" ||
		closed.Held.Mode != EnclaveEgressNone || closed.Held.Reason != EnclaveEgressReasonNotApplied || closed.HeldExitName != "" {
		t.Errorf("one that couldn't apply its exit reads as %+v, %+v", closed, closed.Held)
	}
	test.report = &EnclaveEgressReport{Mode: EnclaveEgressExits, Exit: exit}
	if held := read("one at its exit"); held.HeldExitName != "office" {
		t.Errorf("at its exit it is named %q", held.HeldExitName)
	}

	// what was chosen stays among the options where it lets nobody leave now, and so does a tag
	test.world.exits.ExitIds = nil
	if got := bars(read("an exit that went")); len(got) != 4 || got[exitId.String()] != "" {
		t.Errorf("an exit that went: %v", got)
	}
	test.world.specs[0].ExitSidecarIds, test.world.specs[0].ExitTagId = nil, tagId.Bytes()
	if tag := read("a tag"); tag.ChosenExitName != "exits" || !slices.ContainsFunc(tag.Options, func(option *EnclaveEgressOption) bool {
		return option.Choice == "tag:"+tagId.String() && option.Chosen && option.ExitName == "exits"
	}) {
		t.Errorf("a tag reads as %+v", tag)
	}

	network := &BridgeLedgerEgress{Subject: EnclaveTagAtom(), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}
	test.world.specs = []*BridgeLedgerEgress{network}
	for choice, bar := range bars(read("under the network's rule")) {
		if bar != EnclaveEgressBarPolicy {
			t.Errorf("under the network's rule %s may be taken: %q", choice, bar)
		}
	}
}

// A change waits for the person's answer and is done once, and only where it is still the act that they read. A no, and
// a caller that went, take the request back.
func TestEnclaveEgressChangeWaitsForItsPerson(t *testing.T) {
	test := newTestEnclaveEgressChoices(t)
	id := test.file.EnclaveId
	test.world.specs = nil
	test.world.pending = true
	withdrawn, asked := []Id{}, []Id{}
	test.choices.withdraw = func(approvalId Id) error {
		withdrawn = append(withdrawn, approvalId)
		return nil
	}
	plan := func(choice string) EnclaveEgressReview {
		t.Helper()
		review, err := test.choices.Plan(t.Context(), id, choice)
		if err != nil {
			t.Fatal(choice, err)
		}
		return *review
	}
	answer := func(do func() error) {
		test.choices.awaitApproval = func(ctx context.Context, approvalId Id, ask func(ctx context.Context, approvalId Id, requestSha256 string) error) error {
			asked = append(asked, approvalId)
			return do()
		}
	}

	answer(func() error { return ErrSidecarGateDenied })
	if err := test.choices.Change(t.Context(), plan("direct"), SidecarActConfirmed, nil); !errors.Is(err, ErrSidecarGateDenied) ||
		len(asked) != 1 || !slices.Equal(withdrawn, asked) || len(test.vault.written) != 0 {
		t.Fatalf("a no: %v, asked %v, took back %v", err, asked, withdrawn)
	}

	// what the person read moved on under their approval
	answer(func() error {
		test.world.pending, test.facts.TookTainted = false, true
		test.world.specs = []*BridgeLedgerEgress{{Subject: EnclaveIdTagAtom(id), Mode: bridge.BridgeEgressMode_BRIDGE_EGRESS_MODE_NONE}}
		return nil
	})
	if err := test.choices.Change(t.Context(), plan("direct"), SidecarActConfirmed, nil); err == nil || len(test.vault.written) != 0 {
		t.Fatalf("another act than they read was done: %v", err)
	}

	test.world.pending, test.facts.TookTainted, test.world.specs = true, false, nil
	answer(func() error {
		test.world.pending = false
		return nil
	})
	if err := test.choices.Change(t.Context(), plan("direct"), SidecarActConfirmed, nil); err != nil || len(asked) != 3 || len(test.vault.written) != 1 {
		t.Fatalf("a yes: %v, asked %d times, wrote %d", err, len(asked), len(test.vault.written))
	}

	var unconfirmed SidecarActOrigin
	if err := test.choices.Change(t.Context(), plan("none"), unconfirmed, nil); !errors.Is(err, ErrSidecarGateDenied) || len(asked) != 3 {
		t.Fatalf("unconfirmed: %v", err)
	}
}

// The exits that a device may choose: those the network has in force, by name, never itself, and none before one stands.
func TestBridgeFilerEgressExits(t *testing.T) {
	world := newTestBridgeFileWorld(t, false)
	exits := func(sidecarId Id) []Id {
		t.Helper()
		exits, err := world.filer.EgressExits(t.Context(), sidecarId)
		if err != nil {
			t.Fatal(err)
		}
		return exits.ExitIds
	}
	if got := exits(world.laptop.sidecarId); len(got) != 0 {
		t.Fatalf("with no exit in force: %v", got)
	}
	if _, err := world.filer.Expose(t.Context(), world.mcp(), &BridgeRouteRequest{Exit: true}); err != nil {
		t.Fatal(err)
	}
	if got := exits(world.laptop.sidecarId); !slices.Equal(got, []Id{world.hostId}) {
		t.Fatalf("with one exit in force: %v", got)
	}
	if got := exits(world.hostId); len(got) != 0 {
		t.Fatalf("an exit may leave by itself: %v", got)
	}
}
