//go:build !ios_extension && !js

package sidecar

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/urnetwork/sidecar/protocol"
)

// A legacy action stays readable, and never authorizes a new month.
// New actions resolve the default once, before sealing the approval.
func TestComputeEnclaveReserveApproval(t *testing.T) {
	legacy := testComputeStored(t, SidecarActionEnclaveCreate)
	parsed, err := ParseStoredCanonicalAction(legacy.Bytes)
	if err != nil || !bytes.Equal(parsed.Bytes, legacy.Bytes) {
		t.Fatalf("legacy: %v", err)
	}
	if on, err := EnclaveReserveChoice(parsed.Action.Enclave, int64(parsed.Action.Enclave.PricePerHour)); err != nil || on {
		t.Fatalf("legacy reserve %v, %v", on, err)
	}
	if text := testComputeRender(t, parsed, testComputeDisclosures()).Text(); strings.Contains(text, "reserve") {
		t.Fatal("older approval gained a month")
	}
	on, off := true, false
	for _, test := range []struct {
		choice  *bool
		indexer bool
		keeper  bool
		want    bool
	}{
		{choice: nil, indexer: false, keeper: false, want: false}, {choice: nil, indexer: true, keeper: false, want: true}, {choice: nil, indexer: false, keeper: true, want: true},
		{choice: &on, indexer: false, keeper: false, want: true}, {choice: &off, indexer: true, keeper: false, want: false}, {choice: &off, indexer: false, keeper: true, want: false},
	} {
		action := testComputeActions(t)[SidecarActionEnclaveCreate]
		action.Enclave.PricePerHour = 6_000_000
		if err := SetEnclaveReserveChoice(action.Enclave, test.choice, test.indexer, test.keeper); err != nil {
			t.Fatal(err)
		}
		detail := &protocol.CanonicalActionDetail5{Name: "test", Role: approvalComputeDetailRoleAgents}
		if test.indexer {
			detail.Role = approvalComputeDetailRoleIndexer
		}
		stored := testComputeBuilt(t, action, detail)
		parsed, err := ParseStoredCanonicalAction(stored.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		render := testComputeRender(t, parsed, testComputeDisclosures())
		want := "with no month reserved"
		if test.want {
			want = "and reserves $4.32 for 30 days"
		}
		if !render.Whole() || !strings.Contains(render.Meaning, want) {
			t.Fatalf("render: %q", render.Text())
		}
		fields := parsed.Action.Enclave
		if got, err := EnclaveReserveChoice(fields, 6_000_000); err != nil || got != test.want || fields.ReserveMonth == 0 {
			t.Fatalf("executing %v: %v, %v", test, got, err)
		}
		if _, err := EnclaveReserveChoice(fields, 6_000_001); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Fatal("a new price was silently accepted")
		}
	}
}

// Reject impossible scalars in the real record parser, even on a
// non-launch action that has valid enclave fields of its own.
func TestComputeEnclaveReserveRejectsWrongQuote(t *testing.T) {
	for _, test := range []struct {
		kind   SidecarActionKind
		choice uint32
		hourly uint64
		amount uint64
	}{
		{kind: SidecarActionEnclaveCreate, choice: 0, hourly: 1, amount: 720},
		{kind: SidecarActionEnclaveCreate, choice: 1, hourly: 1, amount: 719},
		{kind: SidecarActionEnclaveCreate, choice: 1, hourly: 1, amount: 721},
		{kind: SidecarActionEnclaveCreate, choice: 1, hourly: 0, amount: 0},
		{kind: SidecarActionEnclaveCreate, choice: 1, hourly: math.MaxInt64, amount: 1},
		{kind: SidecarActionEnclaveCreate, choice: 1, hourly: math.MaxUint64, amount: 720},
		{kind: SidecarActionEnclaveCreate, choice: 2, hourly: 1, amount: 720},
		{kind: SidecarActionEnclaveCreate, choice: 3, hourly: 1, amount: 0},
		{kind: SidecarActionEnclaveDelete, choice: 1, hourly: 1, amount: 720},
		{kind: SidecarActionEnclaveEgressDirect, choice: 2, hourly: 1, amount: 0},
		{kind: SidecarActionTaintedSend, choice: 1, hourly: 1, amount: 720},
	} {
		data := testComputeChanged(t, test.kind, func(action *protocol.CanonicalAction) {
			action.Enclave.PricePerHour = test.hourly
			action.Enclave.ReserveMonth = test.choice
			action.Enclave.ReserveNanoUsd = test.amount
		})
		if _, err := ParseStoredCanonicalAction(data); !errors.Is(err, ErrCanonicalActionInvalid) {
			t.Fatalf("accepted %+v: %v", test, err)
		}
	}
}

// QD-1963. Historical approval records still decode. Only Cathedral may
// omit a TEE label, and every card must say who can run commands inside.
func TestComputeEnclaveCathedralApprovalLabel(t *testing.T) {
	for _, test := range []struct {
		provider string
		label    string
		valid    bool
	}{
		{provider: EnclaveProviderCathedral, label: "", valid: true},
		{provider: EnclaveProviderCathedral, label: "AP", valid: true},
		{provider: "hippius", label: "", valid: false},
		{provider: "hippius", label: "AP", valid: true},
	} {
		data := testComputeChanged(t, SidecarActionEnclaveCreate, func(action *protocol.CanonicalAction) {
			action.Enclave.Provider = test.provider
			action.Enclave.Label = test.label
		})
		stored, err := ParseStoredCanonicalAction(data)
		if test.valid != (err == nil) {
			t.Fatalf("%+v: %v", test, err)
		}
		if test.provider == EnclaveProviderCathedral && test.label == "" {
			lines := testApprovalDisclosureLines{EnclaveCathedralDisclosureId: "as offered"}
			render := testComputeRender(t, stored, lines)
			if !render.Whole() || !strings.Contains(render.Meaning, EnclaveCathedralBadge) {
				t.Fatal(render.Text())
			}
		}
	}
}
